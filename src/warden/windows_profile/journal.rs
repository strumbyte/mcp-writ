//! Write-ahead record of one live launch's ACL grants.
//!
//! Each object is appended before its DACL is first written, so a launch that
//! is killed before its own teardown leaves enough behind for the next host
//! invocation to finish the cleanup. The owner keeps the file locked for as
//! long as it lives; an unlocked journal is one whose owner has ended.
//!
//! The journal survives the end of the process, not a power failure: appends
//! are not flushed to the device.
//!
//! The first frame holds a random key and whom the entries name under DPAPI. Each
//! later frame carries a MAC made with that key, because a DPAPI call per
//! object costs a launch that grants thousands of files several seconds.

use super::acl::PropagatedObject;
use super::recovery::{self, GrantId, Grantee};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::{FileExt, OpenOptionsExt};
use std::path::PathBuf;
use windows::Win32::Security::Cryptography::{
    BCRYPT_HMAC_SHA256_ALG_HANDLE, BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom, BCryptHash,
};
use windows::Win32::Storage::FileSystem::FILE_SHARE_READ;

pub(super) const EXTENSION: &str = "journal";
pub(super) const MAX_LEN: u64 = 64 * 1024 * 1024;
const MAGIC: &[u8] = b"mcp-writ ACL journal 2\n";
const OPEN_ATTEMPTS: usize = 4;
const SECRET_LEN: usize = 32;
const MAC_LEN: usize = 32;

type Secret = [u8; SECRET_LEN];

pub(super) fn random_bytes() -> io::Result<Secret> {
    let mut secret = [0; SECRET_LEN];
    // SAFETY: the generator only writes within the given buffer.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { BCryptGenRandom(None, &mut secret, BCRYPT_USE_SYSTEM_PREFERRED_RNG) }.ok()?;
    Ok(secret)
}

/// Binds `entries` to the frame starting at `offset`, so frames cannot be
/// changed, moved or repeated.
fn mac(secret: &Secret, offset: u64, entries: &[u8]) -> io::Result<[u8; MAC_LEN]> {
    let input = [&offset.to_le_bytes()[..], entries].concat();
    let mut mac = [0; MAC_LEN];
    // SAFETY: the algorithm is a constant pseudo-handle, and the buffers live
    // across the call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        BCryptHash(
            BCRYPT_HMAC_SHA256_ALG_HANDLE,
            Some(secret),
            &input,
            &mut mac,
        )
    }
    .ok()?;
    Ok(mac)
}

pub(super) struct GrantJournal {
    file: File,
    path: PathBuf,
    /// End of the last complete frame.
    len: u64,
    secret: Secret,
    /// A failed append left bytes after `len` that could not be removed.
    broken: bool,
}

impl GrantJournal {
    /// Reserve a locked, empty journal. Call before the profile exists: until
    /// the lock is held another invocation may take the file for an abandoned
    /// one and remove it, which is harmless only while it owes nothing.
    pub(super) fn open() -> io::Result<Self> {
        let mut last = io::Error::other("no attempt was made");
        for _ in 0..OPEN_ATTEMPTS {
            match Self::try_open() {
                Ok(journal) => return Ok(journal),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    fn try_open() -> io::Result<Self> {
        let secret = random_bytes()?;
        let path = recovery::store_directory()?
            .join(uuid::Uuid::new_v4().to_string())
            .with_extension(EXTENSION);
        // A policy may let the workload write to the store. Sharing neither
        // writes nor deletion keeps it from changing, removing or renaming
        // this journal, and Windows refuses to rename a directory that holds
        // an open file. Recovery only needs to read it.
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .share_mode(FILE_SHARE_READ.0)
            .open(&path)?;
        file.try_lock().map_err(io::Error::from)?;
        if !path.try_exists()? {
            return Err(io::Error::other("the new grant journal was removed"));
        }
        let mut journal = Self {
            file,
            path,
            len: 0,
            secret,
            broken: false,
        };
        if let Err(e) = journal.write(MAGIC) {
            journal.discard();
            return Err(e);
        }
        Ok(journal)
    }

    /// Name whom the entries will give access.
    pub(super) fn begin(&mut self, grantee: &Grantee) -> io::Result<()> {
        let header = recovery::payload_header(grantee)?;
        let blob = recovery::protect(&[&self.secret[..], &header].concat(), true)?;
        self.append(&blob)
    }

    /// Record a grant's root, preceded by the given descendants. Entries for
    /// one root accumulate across calls.
    pub(super) fn record(
        &mut self,
        root: &GrantId,
        descendants: &[PropagatedObject],
    ) -> io::Result<()> {
        let mut data = Vec::new();
        for obj in descendants {
            let directory =
                super::tree::file_is_non_reparse_directory(&obj.file).map_err(io::Error::other)?;
            root.push_related(&mut data, obj.identity, u8::from(directory) * 2);
        }
        root.push_root(&mut data);
        let mac = mac(&self.secret, self.len, &data)?;
        data.extend_from_slice(&mac);
        self.append(&data)
    }

    fn append(&mut self, body: &[u8]) -> io::Result<()> {
        let mut frame = u32::try_from(body.len())
            .map_err(io::Error::other)?
            .to_le_bytes()
            .to_vec();
        frame.extend_from_slice(body);
        self.write(&frame)
    }

    fn write(&mut self, frame: &[u8]) -> io::Result<()> {
        if self.broken {
            return Err(io::Error::other(
                "an earlier write to the grant journal failed",
            ));
        }
        let end = self.len + frame.len() as u64;
        if end > MAX_LEN {
            return Err(io::Error::other("grant journal exceeds supported size"));
        }
        let mut written = 0;
        while written < frame.len() {
            let at = self.len + written as u64;
            match self.file.seek_write(&frame[written..], at) {
                Ok(0) => return Err(self.roll_back(io::ErrorKind::WriteZero.into())),
                Ok(n) => written += n,
                Err(e) => return Err(self.roll_back(e)),
            }
        }
        self.len = end;
        Ok(())
    }

    /// Remove what a failed append wrote. A shorter frame would cover only
    /// part of it, and recovery would refuse the journal over the rest.
    fn roll_back(&mut self, error: io::Error) -> io::Error {
        if let Err(e) = self.file.set_len(self.len) {
            tracing::warn!("cannot undo a failed grant journal write: {e}");
            self.broken = true;
        }
        error
    }

    /// Remove the journal once nothing it names is owed any more, or once a
    /// recovery record has taken over. Dropping it instead leaves it for the
    /// next host invocation.
    pub(super) fn discard(self) {
        // The handle does not share deletion. Another invocation that takes
        // the journal in between repeats finished work and removes the file.
        drop(self.file);
        if let Err(e) = std::fs::remove_file(&self.path)
            && e.kind() != io::ErrorKind::NotFound
        {
            tracing::warn!("cannot remove grant journal {}: {e}", self.path.display());
        }
        if let Some(directory) = self.path.parent() {
            // Succeeds only when no other launch has an entry there.
            let _ = std::fs::remove_dir(directory);
        }
    }
}

/// Rewrite a journal as one recovery payload. `None` when it names nobody.
pub(super) fn payload(bytes: &[u8]) -> io::Result<Option<Vec<u8>>> {
    if MAGIC.starts_with(bytes) {
        // Its owner ended while creating it.
        return Ok(None);
    }
    let mut rest = bytes
        .strip_prefix(MAGIC)
        .ok_or_else(|| io::Error::other("invalid grant journal version"))?;
    let mut opened: Option<(Secret, Vec<u8>)> = None;
    let mut groups: Vec<Group> = Vec::new();
    let mut index = HashMap::new();
    // An incomplete tail is an append the owner did not live to finish. The
    // write it announces had not started either.
    while let Some((len, tail)) = rest.split_first_chunk::<4>() {
        let len = u32::from_le_bytes(*len) as usize;
        if len == 0 || tail.len() < len {
            break;
        }
        let offset = (bytes.len() - rest.len()) as u64;
        let (body, next) = tail.split_at(len);
        rest = next;
        let Some((secret, _)) = &opened else {
            let frame = recovery::protect(body, false)?;
            let (secret, header) = frame
                .split_first_chunk()
                .ok_or_else(|| io::Error::other("invalid grant journal key"))?;
            if !recovery::payload_entries(header)?.is_empty() {
                return Err(io::Error::other("invalid grant journal header"));
            }
            opened = Some((*secret, header.to_vec()));
            continue;
        };
        let (entries, tag) = body
            .split_last_chunk::<MAC_LEN>()
            .ok_or_else(|| io::Error::other("invalid grant journal entry"))?;
        if mac(secret, offset, entries)? != *tag {
            return Err(io::Error::other("a grant journal entry was changed"));
        }
        let (entries, trailing) = entries.as_chunks::<{ recovery::ENTRY_LEN }>();
        if !trailing.is_empty() {
            return Err(io::Error::other("invalid grant journal entry"));
        }
        let Some((root, descendants)) = entries.split_last() else {
            continue;
        };
        let (key, kind) = split_kind(root);
        let slot = *index.entry(key).or_insert_with(|| {
            groups.push(Group {
                root: key,
                kind,
                descendants: Vec::new(),
                seen: Default::default(),
            });
            groups.len() - 1
        });
        let group = &mut groups[slot];
        // A repeated grant can turn an exact root into a recursive one.
        group.kind = group.kind.max(kind);
        for entry in descendants {
            if group.seen.insert(*entry) {
                group.descendants.push(*entry);
            }
        }
    }
    let mut merged = opened.map(|(_, header)| header);
    if let Some(data) = &mut merged {
        for group in &groups {
            data.extend(group.descendants.iter().flatten());
            data.extend_from_slice(&group.root);
            data.push(group.kind);
        }
    }
    Ok(merged)
}

const KEY_LEN: usize = recovery::ENTRY_LEN - 1;

struct Group {
    root: [u8; KEY_LEN],
    kind: u8,
    descendants: Vec<[u8; recovery::ENTRY_LEN]>,
    seen: std::collections::HashSet<[u8; recovery::ENTRY_LEN]>,
}

fn split_kind(entry: &[u8; recovery::ENTRY_LEN]) -> ([u8; KEY_LEN], u8) {
    let mut key = [0; KEY_LEN];
    key.copy_from_slice(&entry[..KEY_LEN]);
    (key, entry[KEY_LEN])
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: Secret = [7; SECRET_LEN];

    fn start(header: &[u8]) -> Vec<u8> {
        let blob = recovery::protect(&[&SECRET[..], header].concat(), true).unwrap();
        [MAGIC, &(blob.len() as u32).to_le_bytes(), &blob].concat()
    }

    fn push(journal: &mut Vec<u8>, entries: &[Vec<u8>]) {
        let entries = entries.concat();
        let tag = mac(&SECRET, journal.len() as u64, &entries).unwrap();
        journal.extend(((entries.len() + MAC_LEN) as u32).to_le_bytes());
        journal.extend(entries);
        journal.extend(tag);
    }

    fn entry(id: u8, kind: u8) -> Vec<u8> {
        let mut entry = vec![id; KEY_LEN];
        entry.push(kind);
        entry
    }

    #[test]
    fn merges_each_root_with_every_descendant_before_it() {
        let header = recovery::payload_header(&Grantee::Profile("mcp-writ-fixture")).unwrap();
        let mut journal = start(&header);
        for group in [
            &[entry(1, 0)][..],
            &[entry(2, 1)],
            &[entry(3, 2), entry(4, 0), entry(1, 1)],
            &[entry(3, 2), entry(5, 0), entry(1, 0)],
        ] {
            push(&mut journal, group);
        }
        let expected = [
            header.clone(),
            entry(3, 2),
            entry(4, 0),
            entry(5, 0),
            entry(1, 1),
            entry(2, 1),
        ]
        .concat();
        assert_eq!(payload(&journal).unwrap().unwrap(), expected);
    }

    #[test]
    fn a_failed_append_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal");
        std::fs::write(&path, b"committed, then a torn frame").unwrap();
        let open = |write| {
            OpenOptions::new()
                .read(true)
                .write(write)
                .open(&path)
                .unwrap()
        };
        let mut journal = GrantJournal {
            file: open(true),
            path: path.clone(),
            len: 9,
            secret: SECRET,
            broken: false,
        };
        journal.roll_back(io::ErrorKind::WriteZero.into());
        assert_eq!(std::fs::read(&path).unwrap(), b"committed");
        journal.append(b"next").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"committed\x04\0\0\0next");

        // Neither the write nor the removal succeeds, so nothing may follow.
        journal.file = open(false);
        journal.append(b"lost").unwrap_err();
        journal.file = open(true);
        journal.append(b"refused").unwrap_err();
        assert_eq!(std::fs::read(&path).unwrap(), b"committed\x04\0\0\0next");
    }

    #[test]
    fn a_torn_tail_is_ignored_but_a_changed_frame_is_not() {
        let header = recovery::payload_header(&Grantee::Profile("mcp-writ-fixture")).unwrap();
        for cut in 0..=MAGIC.len() {
            assert_eq!(payload(&MAGIC[..cut]).unwrap(), None);
        }
        let whole = start(&header);
        let mut full = whole.clone();
        push(&mut full, &[entry(1, 1)]);
        for cut in whole.len()..full.len() {
            assert_eq!(payload(&full[..cut]).unwrap().unwrap(), header);
        }
        for changed in whole.len() + 4..full.len() {
            let mut journal = full.clone();
            journal[changed] ^= 1;
            assert!(payload(&journal).is_err());
        }
        // Repeating an intact frame moves it to another offset.
        let repeated = [&full[..], &full[whole.len()..]].concat();
        assert!(payload(&repeated).is_err());
    }
}

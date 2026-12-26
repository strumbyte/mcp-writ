//! Write-ahead record of one live launch's ACL grants.
//!
//! Each object is appended before its DACL is first written, so a launch that
//! is killed before its own teardown leaves enough behind for the next host
//! invocation to finish the cleanup. The owner keeps the file locked for as
//! long as it lives; an unlocked journal is one whose owner has ended.
//!
//! The journal survives the end of the process, not a power failure: appends
//! are not flushed to the device.

use super::acl::PropagatedObject;
use super::recovery::{self, GrantId};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::{FileExt, OpenOptionsExt};
use std::path::PathBuf;
use windows::Win32::Storage::FileSystem::FILE_SHARE_READ;

pub(super) const EXTENSION: &str = "journal";
pub(super) const MAX_LEN: u64 = 64 * 1024 * 1024;
const MAGIC: &[u8] = b"mcp-writ ACL journal 1\n";
const OPEN_ATTEMPTS: usize = 4;

pub(super) struct GrantJournal {
    file: File,
    path: PathBuf,
    /// End of the last complete frame.
    len: u64,
    profile: String,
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
            profile: String::new(),
        };
        if let Err(e) = journal.write(MAGIC) {
            journal.discard();
            return Err(e);
        }
        Ok(journal)
    }

    /// Name the profile this launch created.
    pub(super) fn begin(&mut self, profile: &str) -> io::Result<()> {
        self.profile = profile.to_owned();
        self.append(&recovery::payload_header(profile)?)
    }

    /// Record a grant's root, preceded by the given descendants. Entries for
    /// one root accumulate across calls.
    pub(super) fn record(
        &mut self,
        root: &GrantId,
        descendants: &[PropagatedObject],
    ) -> io::Result<()> {
        let mut data = recovery::payload_header(&self.profile)?;
        for obj in descendants {
            let directory =
                super::tree::file_is_non_reparse_directory(&obj.file).map_err(io::Error::other)?;
            root.push_related(&mut data, obj.identity, u8::from(directory) * 2);
        }
        root.push_root(&mut data);
        self.append(&data)
    }

    fn append(&mut self, payload: &[u8]) -> io::Result<()> {
        let blob = recovery::protect(payload, true)?;
        let mut frame = u32::try_from(blob.len())
            .map_err(io::Error::other)?
            .to_le_bytes()
            .to_vec();
        frame.extend_from_slice(&blob);
        self.write(&frame)
    }

    fn write(&mut self, frame: &[u8]) -> io::Result<()> {
        let end = self.len + frame.len() as u64;
        if end > MAX_LEN {
            return Err(io::Error::other("grant journal exceeds supported size"));
        }
        let mut written = 0;
        while written < frame.len() {
            // `len` advances only past complete frames, so a retry
            // overwrites whatever a failed append left behind.
            written += match self
                .file
                .seek_write(&frame[written..], self.len + written as u64)?
            {
                0 => return Err(io::ErrorKind::WriteZero.into()),
                n => n,
            };
        }
        self.len = end;
        Ok(())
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

/// Rewrite a journal as one recovery payload. `None` when it names no profile.
pub(super) fn payload(bytes: &[u8]) -> io::Result<Option<Vec<u8>>> {
    if MAGIC.starts_with(bytes) {
        // Its owner ended while creating it.
        return Ok(None);
    }
    let mut rest = bytes
        .strip_prefix(MAGIC)
        .ok_or_else(|| io::Error::other("invalid grant journal version"))?;
    let mut merged: Option<Vec<u8>> = None;
    let mut groups: Vec<Group> = Vec::new();
    let mut index = HashMap::new();
    // An incomplete tail is an append the owner did not live to finish. The
    // write it announces had not started either.
    while let Some((len, tail)) = rest.split_first_chunk::<4>() {
        let len = u32::from_le_bytes(*len) as usize;
        if len == 0 || tail.len() < len {
            break;
        }
        let (blob, next) = tail.split_at(len);
        rest = next;
        let frame = recovery::protect(blob, false)?;
        let header = merged.get_or_insert_with(|| {
            let entries = recovery::payload_entries(&frame).map_or(0, <[u8]>::len);
            frame[..frame.len() - entries].to_vec()
        });
        let entries = frame
            .strip_prefix(header.as_slice())
            .ok_or_else(|| io::Error::other("grant journal names two profiles"))?;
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

    fn frame(payload: &[u8]) -> Vec<u8> {
        let blob = recovery::protect(payload, true).unwrap();
        [&(blob.len() as u32).to_le_bytes()[..], &blob].concat()
    }

    fn entry(id: u8, kind: u8) -> Vec<u8> {
        let mut entry = vec![id; KEY_LEN];
        entry.push(kind);
        entry
    }

    #[test]
    fn merges_each_root_with_every_descendant_before_it() {
        let header = recovery::payload_header("mcp-writ-fixture").unwrap();
        let group = |entries: &[Vec<u8>]| frame(&[header.clone(), entries.concat()].concat());
        let journal = [
            MAGIC.to_vec(),
            frame(&header),
            group(&[entry(1, 0)]),
            group(&[entry(2, 1)]),
            group(&[entry(3, 2), entry(4, 0), entry(1, 1)]),
            group(&[entry(3, 2), entry(5, 0), entry(1, 0)]),
        ]
        .concat();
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
    fn a_torn_tail_is_ignored_but_a_changed_frame_is_not() {
        let header = recovery::payload_header("mcp-writ-fixture").unwrap();
        for cut in 0..=MAGIC.len() {
            assert_eq!(payload(&MAGIC[..cut]).unwrap(), None);
        }
        let whole = [MAGIC.to_vec(), frame(&header)].concat();
        let next = frame(&[header.clone(), entry(1, 1)].concat());
        for cut in 0..next.len() {
            let torn = [&whole[..], &next[..cut]].concat();
            assert_eq!(payload(&torn).unwrap().unwrap(), header);
        }
        let mut changed = [&whole[..], &next[..]].concat();
        *changed.last_mut().unwrap() ^= 1;
        assert!(payload(&changed).is_err());
    }
}

//! Retain an obstructed host CLI cleanup across process exit. The held NTFS object supplies
//! its volume GUID and file reference. Recovery reopens by those identifiers
//! and checks the identity again before changing an ACL. Guest shares have no such proof.
use super::{
    DeferredProfile, GrantedObject, OwnedSid, acl_object_identity, delete_owned_profile, journal,
    revoke_objects_reusing_completed_work,
};
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Mutex, OnceLock};
use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    CryptUnprotectData,
};
use windows::Win32::Security::Isolation::DeriveAppContainerSidFromAppContainerName;
use windows::Win32::Security::{FreeSid, PSID};
use windows::Win32::Storage::FileSystem::*;
use windows::core::HSTRING;

/// The store created in the directory mcp-writ was started in.
pub(super) const DEFAULT_STORE: &str = ".mcp-writ-appcontainer-recovery";

static HOST: AtomicBool = AtomicBool::new(false);
const MAX_RECORD: usize = 16 * 1024 * 1024;
// Writable recovery entries are open handles too. Admit them in bounded
// batches instead of letting a large record exceed the launch-wide retained
// resource budget before cleanup even starts reserving descendant pins.
const RECOVERY_WRITABLE_BATCH: usize = 1_024;
const MAGIC: &[u8] = b"mcp-writ ACL recovery 2\n";
/// The form up to 0.5.3. It only knew profiles, so it does not say which kind
/// of name follows.
const MAGIC_1: &[u8] = b"mcp-writ ACL recovery 1\n";

/// Whom the entries of a record give access.
pub(super) enum Grantee<'a> {
    /// The AppContainer of this name, which goes with the entries.
    Profile(&'a str),
    /// The holders of a SID made with [`OwnedSid::of_our_own`]. Nothing else
    /// leads back to it.
    Sid(&'a [u8]),
}

pub(super) fn host_cli() -> bool {
    HOST.load(Ordering::Relaxed)
}

/// Where this process keeps its records: the directory it was started in, or
/// the one `MCP_WRIT_ACL_RECOVERY_DIR` names. Resolved once, so a later change
/// of the current directory cannot separate a record from its cleanup.
///
/// The store is an ordinary directory with inherited permissions. Its records
/// are authenticated on their own, and a protected directory would make every
/// recursive grant above it fail its coverage check.
fn store_path() -> io::Result<&'static Path> {
    static STORE: OnceLock<PathBuf> = OnceLock::new();
    if let Some(path) = STORE.get() {
        return Ok(path);
    }
    let path = std::path::absolute(match std::env::var_os("MCP_WRIT_ACL_RECOVERY_DIR") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => PathBuf::from(DEFAULT_STORE),
    })?;
    Ok(STORE.get_or_init(|| path))
}

/// The store a host launch uses, with links resolved like the paths of a
/// directory scan. `None` where launches keep no records.
pub(crate) fn active_store() -> Option<&'static Path> {
    static RESOLVED: OnceLock<Option<PathBuf>> = OnceLock::new();
    if !host_cli() {
        return None;
    }
    RESOLVED
        .get_or_init(|| {
            let store = store_path().ok()?;
            std::fs::canonicalize(store).ok().or_else(|| {
                let parent = std::fs::canonicalize(store.parent()?).ok()?;
                Some(parent.join(store.file_name()?))
            })
        })
        .as_deref()
}

/// Whether a scanned directory entry is a recovery store: this process's own,
/// or one that another start directory left under the default name.
pub(crate) fn is_recovery_store(entry: &Path) -> bool {
    let Some(name) = entry.file_name() else {
        return false;
    };
    name.eq_ignore_ascii_case(DEFAULT_STORE)
        || active_store().is_some_and(|store| {
            // The full comparison is too slow to make for every entry.
            store
                .file_name()
                .is_some_and(|own| own.eq_ignore_ascii_case(name))
                && crate::fsoverlap::path_spellings_equal(entry, store)
        })
}

/// The store, created if missing. Its parent must already exist.
pub(super) fn store_directory() -> io::Result<&'static Path> {
    let path = store_path()?;
    let result = match std::fs::create_dir(path) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && path.is_dir() => Ok(()),
        result => result,
    };
    result.map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
    Ok(path)
}

/// CryptUnprotectData also accepts blobs made for the whole machine, which any
/// local account can produce. The scope is a flag in the blob's header, after
/// a version, the provider GUID, a master key version, and its GUID.
fn is_machine_scoped(blob: &[u8]) -> bool {
    const FLAGS_AT: usize = 4 + 16 + 4 + 16;
    blob.get(FLAGS_AT..)
        .and_then(<[u8]>::first_chunk::<4>)
        .is_none_or(|flags| u32::from_le_bytes(*flags) & CRYPTPROTECT_LOCAL_MACHINE != 0)
}

/// DPAPI binds the contents and their integrity check to this Windows user.
pub(super) fn protect(input: &[u8], encode: bool) -> io::Result<Vec<u8>> {
    if !encode && is_machine_scoped(input) {
        return Err(io::Error::other(
            "recovery data was not protected by this user",
        ));
    }
    let data = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(input.len()).map_err(io::Error::other)?,
        pbData: input.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: data is read-only for both APIs, and the system-allocated result
    // stays live until copied. Both paths free it using LocalFree.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        if encode {
            CryptProtectData(
                &data,
                None,
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )?;
        } else {
            CryptUnprotectData(
                &data,
                None,
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )?;
        }
        let bytes = if output.cbData == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec()
        };
        LocalFree(Some(HLOCAL(output.pbData.cast())));
        Ok(bytes)
    }
}

#[derive(Clone, Debug)]
pub(super) struct GrantId {
    volume: uuid::Uuid,
    identity: (u64, u64),
    propagates: bool,
}

pub(super) fn verify_ntfs(file: &File, expected_serial: u64) -> io::Result<()> {
    let mut fs_name = [0u16; 32];
    let mut serial = 0;
    // SAFETY: the mounted volume and all fixed-size out buffers are live.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        GetVolumeInformationByHandleW(
            HANDLE(file.as_raw_handle()),
            None,
            Some(&mut serial),
            None,
            None,
            Some(&mut fs_name),
        )
    }?;
    let len = fs_name
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(fs_name.len());
    if u64::from(serial) != expected_serial || String::from_utf16_lossy(&fs_name[..len]) != "NTFS" {
        return Err(io::Error::other(
            "recovery requires the original local NTFS volume",
        ));
    }
    Ok(())
}

impl GrantId {
    fn from_parts(file: &File, identity: (u64, u64), propagates: bool) -> io::Result<Self> {
        if acl_object_identity(file) != Some(identity) {
            return Err(io::Error::other("original ACL pin identity is unavailable"));
        }
        verify_ntfs(file, identity.0)?;
        let mut path = vec![0u16; 32768];
        // SAFETY: the buffer and original pin stay live through the query.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let len = unsafe {
            GetFinalPathNameByHandleW(
                HANDLE(file.as_raw_handle()),
                &mut path,
                GETFINALPATHNAMEBYHANDLE_FLAGS(VOLUME_NAME_GUID.0 | FILE_NAME_OPENED.0),
            )
        } as usize;
        if len == 0 || len >= path.len() {
            return Err(io::Error::last_os_error());
        }
        let volume = String::from_utf16_lossy(&path[..len]);
        let guid = volume
            .strip_prefix(r"\\?\Volume{")
            .and_then(|p| p.split_once("}\\"))
            .map(|(id, _)| id)
            .ok_or_else(|| io::Error::other("grant has no local volume GUID"))?;
        Ok(Self {
            volume: guid.parse().map_err(io::Error::other)?,
            identity,
            propagates,
        })
    }

    pub(super) fn from_pin(grant: &GrantedObject) -> io::Result<Self> {
        Self::from_parts(&grant.file, grant.identity, grant.propagates)
    }

    /// Identify a propagation descendant through its root's volume. The
    /// handle-relative tree walk never traverses a reparse point, so every
    /// pinned descendant is physically on the root's NTFS volume; a later
    /// same-volume rename cannot change that, and a cross-volume copy is a
    /// different object identity. Reusing the root's already extracted GUID
    /// therefore is the conversion proof — a descendant need not depend on a
    /// second pathname query that could make an otherwise recoverable pin
    /// block the durable handoff.
    fn from_propagated(root: &Self, obj: &super::acl::PropagatedObject) -> io::Result<Self> {
        if acl_object_identity(&obj.file) != Some(obj.identity) {
            return Err(io::Error::other(
                "propagated ACL pin identity is unavailable",
            ));
        }
        verify_ntfs(&obj.file, obj.identity.0)?;
        if obj.identity.0 != root.identity.0 {
            return Err(io::Error::other(
                "propagated ACL pin is not on its root's NTFS volume",
            ));
        }
        Ok(Self {
            volume: root.volume,
            identity: obj.identity,
            propagates: false,
        })
    }

    pub(super) fn push_root(&self, data: &mut Vec<u8>) {
        self.push_related(data, self.identity, u8::from(self.propagates));
    }

    /// Append an entry for an object on this root's volume.
    pub(super) fn push_related(&self, data: &mut Vec<u8>, identity: (u64, u64), kind: u8) {
        data.extend_from_slice(self.volume.as_bytes());
        data.extend_from_slice(&identity.0.to_le_bytes());
        data.extend_from_slice(&identity.1.to_le_bytes());
        data.push(kind);
    }

    fn open_volume(&self) -> io::Result<File> {
        let path = PathBuf::from(format!(r"\\?\Volume{{{}}}\", self.volume));
        let volume = OpenOptions::new()
            .access_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(path)?;
        verify_ntfs(&volume, self.identity.0)?;
        Ok(volume)
    }

    fn open_by_id(&self, access: u32) -> io::Result<Option<File>> {
        self.open_by_id_on(&self.open_volume()?, access)
    }

    /// [`Self::open_by_id`] on a volume handle from [`Self::open_volume`].
    /// Whether the object's own DACL provably no longer names `sid`.
    fn is_clean_on(&self, volume: &File, sid: PSID) -> bool {
        self.open_by_id_on(volume, READ_CONTROL.0 | FILE_READ_ATTRIBUTES.0)
            .ok()
            .flatten()
            .and_then(|file| super::acl::read_stored_dacl(HANDLE(file.as_raw_handle())).ok())
            .and_then(|stored| super::tree::stored_dacl_names_sid(&stored, sid).ok())
            == Some(false)
    }

    fn open_by_id_on(&self, volume: &File, access: u32) -> io::Result<Option<File>> {
        let id = FILE_ID_DESCRIPTOR {
            dwSize: size_of::<FILE_ID_DESCRIPTOR>() as u32,
            Type: FileIdType,
            Anonymous: FILE_ID_DESCRIPTOR_0 {
                FileId: self.identity.1 as i64,
            },
        };
        // SAFETY: OpenFileById binds this NTFS file reference, including its
        // sequence number, on the checked volume. We own the returned handle.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let file = unsafe {
            match OpenFileById(
                HANDLE(volume.as_raw_handle()),
                &id,
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ) {
                Ok(handle) => File::from_raw_handle(handle.0),
                Err(e)
                    if e.code()
                        == windows::Win32::Foundation::ERROR_FILE_NOT_FOUND.to_hresult()
                        || e.code()
                            == windows::Win32::Foundation::ERROR_INVALID_PARAMETER.to_hresult() =>
                {
                    // NTFS reports a stale file-reference number as either
                    // file-not-found or invalid-parameter depending on which
                    // sequence bits remain valid. Both are completion evidence
                    // for recovery: the object — and therefore its ACL — no
                    // longer exists on this verified volume.
                    return Ok(None);
                }
                Err(e) => return Err(e.into()),
            }
        };
        if acl_object_identity(&file) != Some(self.identity) {
            return Err(io::Error::other("reopened ACL grant identity differs"));
        }
        Ok(Some(file))
    }

    fn reopen(&self) -> io::Result<Option<GrantedObject>> {
        self.reopen_with_access(READ_CONTROL.0 | WRITE_DAC.0 | FILE_READ_ATTRIBUTES.0)
    }

    fn reopen_recursive(&self) -> io::Result<Option<GrantedObject>> {
        self.reopen_with_access(
            READ_CONTROL.0
                | WRITE_DAC.0
                | FILE_READ_ATTRIBUTES.0
                | windows::Win32::Storage::FileSystem::FILE_LIST_DIRECTORY.0,
        )
    }

    /// Reopen with only the access tree verification needs: DACL reads on
    /// every object plus enumeration of the root. No write right is
    /// requested, so a host that tightened ACLs after the grant cannot
    /// block the clean-tree proof — only actual repair work.
    fn reopen_readonly(&self) -> io::Result<Option<GrantedObject>> {
        self.reopen_with_access(
            READ_CONTROL.0
                | FILE_READ_ATTRIBUTES.0
                | windows::Win32::Storage::FileSystem::FILE_LIST_DIRECTORY.0,
        )
    }

    fn reopen_with_access(&self, access: u32) -> io::Result<Option<GrantedObject>> {
        let Some(file) = self.open_by_id(access)? else {
            return Ok(None);
        };
        let path = crate::fspriv::real_path_of(&file)?;
        Ok(Some(GrantedObject {
            file,
            path,
            identity: self.identity,
            propagates: self.propagates,
            propagated: Vec::new(),
            parked: Vec::new(),
            propagation_evidence: std::collections::HashSet::new(),
            recovery_shared_evidence: None,
        }))
    }
}

/// Reopen a propagation descendant by its durable NTFS identity through the
/// grant root's volume. This is the continuation used after a complete pin
/// releases its handle: same-volume renames cannot escape the identity, and
/// a missing file reference is already completion evidence.
pub(super) fn open_propagated_identity(
    root: &GrantedObject,
    identity: (u64, u64),
    access: u32,
) -> io::Result<Option<File>> {
    let root_id = GrantId::from_pin(root)?;
    GrantId {
        volume: root_id.volume,
        identity,
        propagates: false,
    }
    .open_by_id(access)
}

const PARKED_REOPEN_ACCESS: u32 = READ_CONTROL.0 | WRITE_DAC.0 | FILE_READ_ATTRIBUTES.0;

/// Replace the grant's descendant pins with their durable identities. The
/// pins are kept unchanged when the volume cannot reopen an object by id.
pub(super) fn park_propagated(grant: &mut GrantedObject) -> io::Result<()> {
    let Some(probe) = grant.propagated.first() else {
        return Ok(());
    };
    let root = GrantId::from_pin(grant)?;
    if GrantId::from_propagated(&root, probe)?
        .open_by_id(PARKED_REOPEN_ACCESS)?
        .is_none()
    {
        return Err(io::Error::other(
            "a pinned descendant cannot be reopened by its file reference",
        ));
    }
    let parked = grant
        .propagated
        .iter()
        .map(|obj| {
            if obj.identity.0 != root.identity.0 {
                return Err(io::Error::other(
                    "propagated ACL pin is not on its root's NTFS volume",
                ));
            }
            Ok(super::acl::ParkedObject {
                identity: obj.identity,
                path: obj.path.clone(),
                recursive: super::tree::file_is_non_reparse_directory(&obj.file)
                    .map_err(io::Error::other)?,
            })
        })
        .collect::<io::Result<Vec<_>>>()?;
    grant.propagated.clear();
    grant.parked.extend(parked);
    Ok(())
}

/// Reopen parked descendants for cleanup. An object that no longer exists
/// took its ACE with it; one that cannot be opened stays parked and is
/// reported, unless it is a file that no longer names `sid`.
pub(super) fn unpark_propagated(grant: &mut GrantedObject, sid: PSID) -> Result<(), String> {
    if grant.parked.is_empty() {
        return Ok(());
    }
    let root = GrantId::from_pin(grant).map_err(|e| e.to_string())?;
    let volume = root.open_volume().map_err(|e| e.to_string())?;
    let mut errors = Vec::new();
    for parked in std::mem::take(&mut grant.parked) {
        let id = GrantId {
            volume: root.volume,
            identity: parked.identity,
            propagates: false,
        };
        match id.open_by_id_on(&volume, PARKED_REOPEN_ACCESS) {
            Ok(Some(file)) => grant.propagated.push(super::acl::PropagatedObject {
                file,
                identity: parked.identity,
                path: parked.path,
                recursive: parked.recursive,
                complete: false,
            }),
            Ok(None) => {}
            // As in `restore`: only a file's own DACL proves that nothing is
            // owed. A directory may still hold copies further down.
            Err(_) if !parked.recursive && id.is_clean_on(&volume, sid) => {}
            Err(e) => {
                errors.push(format!("reopen {}: {e}", parked.path.display()));
                grant.parked.push(parked);
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/// The start of a recovery payload: its version and whom its entries name.
pub(super) fn payload_header(grantee: &Grantee) -> io::Result<Vec<u8>> {
    let (kind, name) = match grantee {
        Grantee::Profile(name) => (0, name.as_bytes()),
        Grantee::Sid(sid) => (1, *sid),
    };
    let mut data = MAGIC.to_vec();
    data.push(kind);
    let len = u16::try_from(name.len()).map_err(io::Error::other)?;
    data.extend_from_slice(&len.to_le_bytes());
    data.extend_from_slice(name);
    Ok(data)
}

/// Volume GUID, volume serial, file index, and the entry kind: 0 for an
/// exact object, 1 for a propagating grant root, 2 for a directory that
/// carries propagated copies.
pub(super) const ENTRY_LEN: usize = 33;

fn split_payload(data: &[u8]) -> io::Result<(Grantee<'_>, &[u8])> {
    let (kind, mut data) = match data.strip_prefix(MAGIC_1) {
        Some(rest) => (0, rest),
        None => data
            .strip_prefix(MAGIC)
            .and_then(|rest| rest.split_first())
            .map(|(kind, rest)| (*kind, rest))
            .ok_or_else(|| io::Error::other("invalid recovery record version"))?,
    };
    let mut n = [0; 2];
    data.read_exact(&mut n)?;
    let (name, entries) = data
        .split_at_checked(usize::from(u16::from_le_bytes(n)))
        .ok_or_else(|| io::Error::other("truncated recovery record"))?;
    let grantee = match kind {
        0 => Grantee::Profile(std::str::from_utf8(name).map_err(io::Error::other)?),
        1 => Grantee::Sid(name),
        _ => return Err(io::Error::other("invalid recovery record kind")),
    };
    Ok((grantee, entries))
}

/// The entries that follow a payload's header.
pub(super) fn payload_entries(data: &[u8]) -> io::Result<&[u8]> {
    split_payload(data).map(|(_, entries)| entries)
}

pub(super) fn record(profile: &DeferredProfile) -> io::Result<PathBuf> {
    let mut data = payload_header(&profile.grantee())?;
    for grant in &profile.grants {
        let root_id = GrantId::from_pin(grant)?;
        // Propagated descendants are pinned by handle in this process; across
        // a restart the only proof is the volume reference. Files restore as
        // independent object-local entries, while directories restore as
        // recursive roots because unpinned children created after propagation
        // can move with them outside the original root. Serialize them before
        // their root: revocation itself runs in reverse entry order, so the
        // root is attempted first while a later-protected descendant's ACE is
        // still visible as evidence that propagation crossed that boundary.
        // The independent entries then finish moved-out objects and
        // idempotently skip copies the root sweep already cleaned.
        for obj in &grant.propagated {
            let id = GrantId::from_propagated(&root_id, obj)?;
            let directory =
                super::tree::file_is_non_reparse_directory(&obj.file).map_err(io::Error::other)?;
            root_id.push_related(&mut data, id.identity, u8::from(directory) * 2);
        }
        for obj in &grant.parked {
            root_id.push_related(&mut data, obj.identity, u8::from(obj.recursive) * 2);
        }
        let pinned: std::collections::HashSet<_> = grant
            .propagated
            .iter()
            .map(|obj| obj.identity)
            .chain(grant.parked.iter().map(|obj| obj.identity))
            .collect();
        let mut evidence: Vec<_> = grant
            .propagation_evidence
            .iter()
            .copied()
            .filter(|identity| !pinned.contains(identity))
            .collect();
        evidence.sort_unstable();
        for identity in evidence {
            root_id.push_related(&mut data, identity, 2);
        }
        root_id.push_root(&mut data);
    }
    let protected = protect(&data, true)?;
    if protected.len() > MAX_RECORD {
        return Err(io::Error::other(
            "AppContainer recovery record exceeds supported size",
        ));
    }
    let path = store_directory()?.join(format!("{}.acl", uuid::Uuid::new_v4()));
    // Recovery ignores the temporary name, so it never sees a partial record.
    let partial = path.with_extension("tmp");
    let written =
        std::fs::write(&partial, &protected).and_then(|()| std::fs::rename(&partial, &path));
    if let Err(e) = written {
        let _ = std::fs::remove_file(&partial);
        return Err(e);
    }
    Ok(path)
}

fn restore(data: &[u8]) -> io::Result<()> {
    let invalid = || io::Error::other("invalid AppContainer recovery payload");
    let (grantee, grants) = split_payload(data)?;
    let name = match grantee {
        Grantee::Profile(name) => name,
        Grantee::Sid(bytes) => {
            let sid = OwnedSid::recorded(bytes).ok_or_else(invalid)?;
            return revoke_recorded(sid.as_psid(), grants).map_err(io::Error::other);
        }
    };
    if !name.starts_with("mcp-writ-") || name.contains('\0') || name.chars().count() > 50 {
        return Err(invalid());
    }
    // SAFETY: this uniquely allocated SID is released after the attempt;
    // the authenticated record retains the name for any subsequent retry.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sid = unsafe { DeriveAppContainerSidFromAppContainerName(&HSTRING::from(name)) }
        .map_err(|e| io::Error::other(format!("derive AppContainer SID: {e}")))?;
    // Do not delete the profile while reopen-blocked ACE work remains.
    // The next host invocation replays the same authenticated record;
    // entries that were already cleaned or deleted are idempotently
    // skipped, while the previously blocked object can then finish.
    let result = revoke_recorded(sid, grants).and_then(|()| delete_owned_profile(name));
    // SAFETY: derivation succeeded and this function is the sole owner.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let _ = FreeSid(sid);
    }
    result.map_err(io::Error::other)
}

/// Take what `sid` was given back from every object the `grants` name.
fn revoke_recorded(sid: PSID, grants: &[u8]) -> Result<(), String> {
    let (grant_ids, trailing) = grants.as_chunks::<ENTRY_LEN>();
    if !trailing.is_empty() {
        return Err("truncated AppContainer recovery entry".to_string());
    }
    let mut entries = Vec::new();
    for raw in grant_ids {
        let volume = uuid::Uuid::from_slice(&raw[..16]).map_err(|e| e.to_string())?;
        let serial = u64::from_le_bytes(raw[16..24].try_into().unwrap());
        let index = u64::from_le_bytes(raw[24..32].try_into().unwrap());
        if raw[32] > 2 {
            return Err("invalid ACL inheritance flag".to_string());
        }
        let entry_kind = raw[32];
        entries.push((
            GrantId {
                volume,
                identity: (serial, index),
                propagates: entry_kind == 1,
            },
            entry_kind,
        ));
    }
    // Recovery serializes each propagating group as recursive entries
    // followed by their root. Share that group's boundary set instead of
    // copying it into every recursive entry; entry-local evidence below is
    // only the entry's own identity, so moved directories keep independent
    // cleanup work without quadratic duplication.
    type SharedEvidence = std::sync::Arc<std::collections::HashSet<(u64, u64)>>;
    let mut shared_evidence: Vec<Option<SharedEvidence>> = vec![None; entries.len()];
    let mut group_evidence = std::collections::HashSet::new();
    let mut group_start = 0usize;
    for index in 0..entries.len() {
        let (id, entry_kind) = &entries[index];
        if *entry_kind == 2 {
            group_evidence.insert(id.identity);
        }
        if *entry_kind == 1 {
            let shared = std::sync::Arc::new(std::mem::take(&mut group_evidence));
            for slot in &mut shared_evidence[group_start..=index] {
                *slot = Some(shared.clone());
            }
            group_start = index + 1;
        }
    }
    if !group_evidence.is_empty() {
        let shared = std::sync::Arc::new(group_evidence);
        for slot in &mut shared_evidence[group_start..] {
            *slot = Some(shared.clone());
        }
    }

    let recovery_entries: Vec<_> = entries.into_iter().zip(shared_evidence).collect();
    let mut errors = Vec::new();
    // Verification coverage is cumulative across recovery entries. The
    // verifier itself reuses a directory only while its pin remains beneath
    // the covered root, so a moved object still receives its own walk.
    let mut clean_verification_coverage = std::collections::HashSet::new();
    for batch in recovery_entries.chunks(RECOVERY_WRITABLE_BATCH).rev() {
        let mut owned: Vec<GrantedObject> = Vec::new();
        let mut reopen_errors = Vec::new();
        for ((id, entry_kind), shared) in batch.iter().cloned() {
            let mut propagation_evidence = std::collections::HashSet::new();
            // Every entry is an independent unit of recovery work. A descendant
            // that cannot currently be reopened must not prevent the root (or any
            // other descendant) from being revoked in this pass; the authenticated
            // record stays on disk because this error is included in the result.
            // A file-reference miss, by contrast, is completion evidence: deleting
            // an object also destroys the ACL that recovery owed.
            //
            // Completion is inspected through a READ_CONTROL-only handle first:
            // an object whose DACL no longer names the profile SID is already
            // clean, and requiring WRITE_DAC to prove that would retain an
            // otherwise-finished entry forever on a host whose ACLs were since
            // tightened. Write access is demanded only when the ACE is actually
            // still present — the one case revocation has work to do.
            let readonly = id.open_by_id(READ_CONTROL.0 | FILE_READ_ATTRIBUTES.0);
            match readonly {
                Ok(None) => {}
                Ok(Some(file)) => {
                    let recursive_entry = entry_kind != 0;
                    if recursive_entry {
                        propagation_evidence.insert(id.identity);
                    }
                    let ace_present = super::acl::read_stored_dacl(HANDLE(file.as_raw_handle()))
                        .and_then(|stored| super::tree::stored_dacl_names_sid(&stored, sid));
                    let ace_absent = ace_present.as_ref().is_ok_and(|present| !*present);
                    match ace_present {
                        // Only a NONRECURSIVE entry may retire on its own DACL:
                        // a propagating root whose explicit ACE is already gone
                        // can still owe recursive tree work — descendants that
                        // inherited the ACE before a protection boundary appeared
                        // keep their copies until the revocation pass verifies
                        // and repairs the tree. The clean-object shortcut never
                        // applies to recursive work.
                        Ok(false) if !recursive_entry => {}
                        Ok(false) | Ok(true) => {
                            // A recursive entry whose tree is already clean must
                            // not occupy one writable recovery slot on every
                            // replay while sibling entries remain blocked. Prove
                            // it read-only first; only unproven or dirty trees
                            // proceed to the bounded writable set below.
                            if recursive_entry && ace_absent {
                                match id.reopen_readonly() {
                                    Ok(Some(mut grant)) => {
                                        grant.propagates = recursive_entry;
                                        grant.propagation_evidence = propagation_evidence.clone();
                                        grant.recovery_shared_evidence = shared.clone();
                                        // verify_propagated_revoke walks descendants;
                                        // prove the recovered root's own DACL through
                                        // this reopened handle as well. The earlier
                                        // probe used a separate handle and may be stale.
                                        let root_clean = super::acl::read_stored_dacl(HANDLE(
                                            grant.file.as_raw_handle(),
                                        ))
                                        .and_then(|stored| {
                                            super::tree::stored_dacl_names_sid(&stored, sid)
                                        });
                                        if matches!(root_clean, Ok(false))
                                            && super::tree::verify_propagated_revoke_with_coverage(
                                                &grant,
                                                sid,
                                                Some(&mut clean_verification_coverage),
                                            )
                                            .is_ok()
                                        {
                                            continue;
                                        }
                                    }
                                    Ok(None) => continue,
                                    Err(_) => {}
                                }
                            }
                            match if recursive_entry {
                                id.reopen_recursive()
                            } else {
                                id.reopen()
                            } {
                                Ok(Some(mut grant)) => {
                                    grant.propagates = recursive_entry;
                                    grant.propagation_evidence = propagation_evidence.clone();
                                    grant.recovery_shared_evidence = shared.clone();
                                    owned.push(grant);
                                }
                                Ok(None) => {}
                                Err(e) => {
                                    reopen_errors.push(format!(
                                    "reopen ACL object volume={} serial={} index={} for write: {e}",
                                    id.volume, id.identity.0, id.identity.1
                                ));
                                }
                            }
                        }
                        Err(e) => reopen_errors.push(format!(
                            "inspect ACL object volume={} serial={} index={}: {e}",
                            id.volume, id.identity.0, id.identity.1
                        )),
                    }
                }
                Err(e) => reopen_errors.push(format!(
                    "reopen ACL object volume={} serial={} index={}: {e}",
                    id.volume, id.identity.0, id.identity.1
                )),
            }
        }
        let revoke = revoke_objects_reusing_completed_work(
            &mut owned,
            sid,
            super::acl::ACL_LOCK_WAIT_TIMEOUT_MS,
        );
        errors.extend(reopen_errors);
        if let Err(e) = revoke {
            errors.push(e);
        }
        // `owned` is dropped here before the next batch is admitted. Entries
        // that still need work remain represented by the authenticated record;
        // successful entries are idempotently skipped on any later replay.
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join(", "))
    }
}

fn recover_one(path: &Path) -> io::Result<()> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)?;
    let journal = path.extension().is_some_and(|x| x == journal::EXTENSION);
    match file.try_lock() {
        Ok(()) => {}
        // The launch that owns it is still running, or another invocation is
        // already recovering it.
        Err(std::fs::TryLockError::WouldBlock) if journal => return Ok(()),
        Err(e) => return Err(io::Error::other(e)),
    }
    if journal && !path.try_exists()? {
        // Its launch finished cleanup between the open and the lock.
        return Ok(());
    }
    let max_len = if journal {
        journal::MAX_LEN
    } else {
        MAX_RECORD as u64
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
        || metadata.len() > max_len
    {
        return Err(io::Error::other("not an AppContainer recovery record"));
    }
    let mut bytes = Vec::new();
    (&file).take(max_len + 1).read_to_end(&mut bytes)?;
    if journal {
        if let Some(payload) = journal::payload(&bytes)? {
            restore(&payload)?;
        }
    } else {
        restore(&protect(&bytes, false)?)?;
    }
    // Keep the file locked through deletion so a concurrent invocation cannot
    // mistake an in-flight retry for a completed cleanup.
    std::fs::remove_file(path)
}

fn recover_directory(directory: &Path) -> io::Result<()> {
    for entry in std::fs::read_dir(directory)? {
        let path = entry?.path();
        if path
            .extension()
            .is_some_and(|x| x == "acl" || x == journal::EXTENSION)
            && let Err(e) = recover_one(&path)
        {
            // Another launch may have finished with its journal meanwhile.
            if e.kind() == io::ErrorKind::NotFound {
                continue;
            }
            eprintln!(
                "AppContainer cleanup remains unresolved in {}: {e}",
                path.display()
            );
        }
    }
    let _ = std::fs::remove_dir(directory);
    Ok(())
}

/// Host-only: a guest runner's LocalAppData and volume references may disappear
/// when its entrypoint exits. The guest retains the original handles instead.
#[doc(hidden)]
pub fn recover_host_appcontainers() {
    HOST.store(true, Ordering::Relaxed);
    let directory = match store_path() {
        Ok(path) if path.is_dir() => path,
        Ok(_) => return,
        Err(e) => {
            eprintln!("cannot locate AppContainer recovery store: {e}");
            return;
        }
    };
    let (done, outcome) = std::sync::mpsc::channel();
    let worker = std::thread::Builder::new()
        .name("acl-record-recovery".into())
        .spawn(move || {
            let _ = done.send(recover_directory(directory));
        });
    if let Err(e) = worker {
        eprintln!("cannot start AppContainer recovery: {e}");
        return;
    }
    match outcome.recv_timeout(std::time::Duration::from_secs(2)) {
        Ok(Ok(())) => {}
        Ok(Err(e)) => eprintln!("cannot inspect AppContainer recovery records: {e}"),
        Err(_) => {
            eprintln!("AppContainer recovery is still pending; its records remain on disk");
            *PENDING.lock().unwrap_or_else(|e| e.into_inner()) = Some(outcome);
        }
    }
}

/// A recovery that outlasted the foreground wait of
/// [`recover_host_appcontainers`].
static PENDING: Mutex<Option<Receiver<io::Result<()>>>> = Mutex::new(None);
const LAUNCH_WAIT: std::time::Duration = std::time::Duration::from_secs(120);

/// Let this process's own recovery finish before a launch starts writing
/// grants. Both rewrite whole trees under the machine-wide ACL mutex, so
/// running them together slows both and can exhaust their lock waits.
pub(super) fn wait_before_launch() {
    let mut pending = PENDING.lock().unwrap_or_else(|e| e.into_inner());
    let Some(outcome) = pending.take() else {
        return;
    };
    eprintln!("waiting for AppContainer recovery before this launch");
    match outcome.recv_timeout(LAUNCH_WAIT) {
        Ok(Ok(())) => {}
        Ok(Err(e)) => eprintln!("cannot inspect AppContainer recovery records: {e}"),
        Err(_) => eprintln!("AppContainer recovery is still pending; launching without it"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_scoped_data_is_refused() {
        let user = protect(b"fixture", true).unwrap();
        assert!(!is_machine_scoped(&user));
        let input = CRYPT_INTEGER_BLOB {
            cbData: 7,
            pbData: b"fixture".as_ptr().cast_mut(),
        };
        let mut output = CRYPT_INTEGER_BLOB::default();
        // SAFETY: the input is read-only and live; the system-allocated
        // result is copied before LocalFree releases it.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let mut machine = unsafe {
            CryptProtectData(
                &input,
                None,
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE,
                &mut output,
            )
            .unwrap();
            let bytes = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
            LocalFree(Some(HLOCAL(output.pbData.cast())));
            bytes
        };
        assert!(protect(&machine, false).is_err());
        // Nor does hiding the flag make it pass for this user's.
        machine[40] &= !(CRYPTPROTECT_LOCAL_MACHINE as u8);
        assert!(!is_machine_scoped(&machine));
        assert!(protect(&machine, false).is_err());
    }

    #[test]
    fn changed_recovery_payload_fails_authentication() {
        let empty = protect(&[], true).unwrap();
        assert!(protect(&empty, false).unwrap().is_empty());
        assert!(restore(&[]).is_err());
        let mut record = protect(b"owned AppContainer recovery fixture", true).unwrap();
        assert_eq!(
            protect(&record, false).unwrap(),
            b"owned AppContainer recovery fixture"
        );
        let last = record.last_mut().unwrap();
        *last ^= 1;
        assert!(protect(&record, false).is_err());
    }

    /// A record as 0.5.3 and earlier wrote it is still cleaned up.
    #[test]
    fn a_record_of_the_first_form_is_restored() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let mut sandbox = super::super::AppContainerSandbox::new("first-form").unwrap();
        let name = sandbox.profile_name.clone();
        sandbox.grant_path(&root, true).unwrap();
        let owner = sandbox.take_profile_owner();
        let mut data = MAGIC_1.to_vec();
        data.extend_from_slice(&(name.len() as u16).to_le_bytes());
        data.extend_from_slice(name.as_bytes());
        GrantId::from_pin(&owner.grants[0])
            .unwrap()
            .push_root(&mut data);
        let clean = || {
            let file = OpenOptions::new()
                .access_mode(READ_CONTROL.0)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
                .open(&root)
                .unwrap();
            let stored = super::super::acl::read_stored_dacl(HANDLE(file.as_raw_handle())).unwrap();
            !super::super::tree::stored_dacl_names_sid(&stored, owner.sid).unwrap()
        };
        assert!(!clean());
        restore(&data).unwrap();
        assert!(clean());
    }

    #[test]
    fn a_record_revokes_no_sid_but_those_made_for_grants() {
        let made = OwnedSid::of_our_own().unwrap();
        restore(&payload_header(&Grantee::Sid(&made.buffer)).unwrap()).unwrap();
        // Everyone.
        let foreign = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        for sid in [&foreign[..], &made.buffer[..47], &[]] {
            assert!(restore(&payload_header(&Grantee::Sid(sid)).unwrap()).is_err());
        }
    }
}

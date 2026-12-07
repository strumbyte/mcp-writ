//! Retain an obstructed host CLI cleanup across process exit. The held NTFS object supplies
//! its volume GUID and file reference. Recovery reopens by those identifiers
//! and checks the identity again before changing an ACL. Guest shares have no such proof.
use super::{
    DeferredProfile, GrantedObject, acl_object_identity, delete_owned_profile,
    revoke_objects_reusing_completed_work,
};
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows::Win32::Security::FreeSid;
use windows::Win32::Security::Isolation::DeriveAppContainerSidFromAppContainerName;
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{FOLDERID_LocalAppData, KF_FLAG_DEFAULT, SHGetKnownFolderPath};
use windows::core::HSTRING;

static HOST: AtomicBool = AtomicBool::new(false);
const MAX_RECORD: usize = 16 * 1024 * 1024;
// Writable recovery entries are open handles too. Admit them in bounded
// batches instead of letting a large record exceed the launch-wide retained
// resource budget before cleanup even starts reserving descendant pins.
const RECOVERY_WRITABLE_BATCH: usize = 1_024;
const MAGIC: &[u8] = b"mcp-writ ACL recovery 1\n";

pub(super) fn host_cli() -> bool {
    HOST.load(Ordering::Relaxed)
}

fn validate_trusted_directory_chain(path: &Path) -> io::Result<()> {
    // The ordinary replaceable-path opt-out does not apply to this store.
    // Validate every existing component, including `path` itself, before a
    // creation is allowed to depend on the chain.
    crate::fspriv::require_no_reparse_ancestors(path)?;
    for ancestor in path.ancestors() {
        let md = std::fs::symlink_metadata(ancestor)?;
        if !md.is_dir() || md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
            return Err(io::Error::other(format!(
                "untrusted recovery ancestor {}",
                ancestor.display()
            )));
        }
        if !crate::fspriv::path_owner_is_trusted(ancestor, true)?
            || crate::fspriv::dir_dacl_grants_replace_rights(ancestor, true)?
        {
            return Err(io::Error::other(format!(
                "untrusted recovery ancestor {}",
                ancestor.display()
            )));
        }
    }
    Ok(())
}

/// Create exactly `dir` as a child of the already validated parent handle.
/// The native relative open never re-resolves the parent by name, so the
/// owner-only DACL is applied to the same object creation produced. An
/// already-existing entry is not tightened here: changing an existing
/// store's DACL could transfer ownership of a directory this process did
/// not create.
fn create_private_store(dir: &Path, parent: &Path) -> io::Result<()> {
    use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows::Wdk::Storage::FileSystem::{
        FILE_CREATE, FILE_DIRECTORY_FILE, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
        NTCREATEFILE_CREATE_OPTIONS, NtCreateFile,
    };
    use windows::Win32::Foundation::{
        OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError, STATUS_OBJECT_NAME_COLLISION, UNICODE_STRING,
    };
    use windows::Win32::System::IO::IO_STATUS_BLOCK;

    let parent_file = OpenOptions::new()
        .access_mode(FILE_ADD_SUBDIRECTORY.0 | FILE_TRAVERSE.0)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(parent)?;
    if !crate::fspriv::opened_at_literal_path(&parent_file, parent)? {
        return Err(io::Error::other(
            "validated recovery parent changed before store creation",
        ));
    }
    let leaf = dir.file_name().ok_or_else(|| {
        io::Error::other("AppContainer recovery directory has no final component")
    })?;
    let mut units: Vec<u16> = leaf.encode_wide().collect();
    let len = u16::try_from(units.len() * 2).map_err(io::Error::other)?;
    let name = UNICODE_STRING {
        Length: len,
        MaximumLength: len,
        Buffer: windows::core::PWSTR(units.as_mut_ptr()),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: HANDLE(parent_file.as_raw_handle()),
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE,
        ..Default::default()
    };
    let mut opened = HANDLE::default();
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: the single leaf name is relative to the live validated parent
    // handle. FILE_CREATE fails rather than opening or retightening an
    // existing object; the returned handle is owned and converted to File.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let status = unsafe {
        NtCreateFile(
            &mut opened,
            FILE_ACCESS_RIGHTS(READ_CONTROL.0 | WRITE_DAC.0 | DELETE.0 | 0x0010_0000),
            &attributes,
            &mut status_block,
            None,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            FILE_SHARE_MODE((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0),
            FILE_CREATE,
            NTCREATEFILE_CREATE_OPTIONS(
                FILE_DIRECTORY_FILE.0 | FILE_OPEN_REPARSE_POINT.0 | FILE_SYNCHRONOUS_IO_NONALERT.0,
            ),
            None,
            0,
        )
    };
    if status == STATUS_OBJECT_NAME_COLLISION {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    if !status.is_ok() {
        // SAFETY: RtlNtStatusToDosError is a pure status conversion.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let dos_error = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(dos_error as i32));
    }
    // SAFETY: NtCreateFile returned a live handle whose ownership transfers
    // to this File.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let created = unsafe { File::from_raw_handle(opened.0) };
    let result = (|| {
        if !crate::fspriv::opened_at_literal_path(&created, dir)? {
            return Err(io::Error::other(
                "newly created recovery store does not match its validated parent",
            ));
        }
        crate::fspriv::restrict_handle_owner_only(&created)
    })();
    if let Err(error) = result {
        // Do not leave an inheritable-permissions store behind after a
        // tightening failure. Mark the created object through its own handle:
        // a same-spelling replacement directory is not the object this call created.
        let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: `created` is the live directory handle opened with DELETE,
        // and the disposition structure outlives the synchronous call.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            SetFileInformationByHandle(
                HANDLE(created.as_raw_handle()),
                FileDispositionInfo,
                (&disposition as *const FILE_DISPOSITION_INFO).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        }
        .map_err(|delete_error| {
            io::Error::other(format!(
                "{error}; additionally failed to mark the new recovery store for deletion: {delete_error}"
            ))
        })?;
        return Err(error);
    }
    Ok(())
}

fn private_directory(create: bool) -> io::Result<PathBuf> {
    // Tests isolate the store with a unique temporary directory. The override
    // changes ONLY the location: it flows through the identical ancestor,
    // owner, reparse-point, and DACL trust validation below — an override
    // pointing at an untrusted directory must fail exactly like a corrupted
    // default store.
    let dir = if let Some(override_dir) = std::env::var_os("MCP_WRIT_ACL_RECOVERY_DIR") {
        PathBuf::from(override_dir)
    } else {
        // SAFETY: Shell32 returns an allocated NUL-terminated known-folder path.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let base = unsafe {
            let path = SHGetKnownFolderPath(&FOLDERID_LocalAppData, KF_FLAG_DEFAULT, None)?;
            let base = std::ffi::OsString::from_wide(path.as_wide());
            CoTaskMemFree(Some(path.0.cast()));
            PathBuf::from(base)
        };
        base.join("mcp-writ-appcontainer-recovery")
    };
    if !dir.is_absolute() {
        return Err(io::Error::other(
            "AppContainer recovery directory must be absolute",
        ));
    }
    let parent = dir
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| io::Error::other("AppContainer recovery directory has no parent"))?;
    if dir.file_name().is_none() {
        return Err(io::Error::other(
            "AppContainer recovery directory has no final component",
        ));
    }
    if !create && !dir.try_exists()? {
        return Err(io::ErrorKind::NotFound.into());
    }
    if create && !dir.try_exists()? {
        // The parent and every ancestor are validated before any object is
        // created — and the parent is only opened for creation when the
        // final component is actually missing; an existing store is
        // validated directly below without touching its parent for write
        // access. Only the final store component is created, and it is
        // created relative to the validated parent handle; missing
        // intermediate components are an error rather than an unvalidated
        // create_dir_all. A collision means another creator won the race:
        // the winner's object is what the validation below then inspects.
        validate_trusted_directory_chain(parent)?;
        match create_private_store(&dir, parent) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    validate_trusted_directory_chain(&dir)
        .map_err(|e| io::Error::other(format!("untrusted AppContainer recovery directory: {e}")))?;
    Ok(dir)
}

/// DPAPI binds the contents and their integrity check to this Windows user.
fn protect(input: &[u8], encode: bool) -> io::Result<Vec<u8>> {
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
struct GrantId {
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

    fn from_pin(grant: &GrantedObject) -> io::Result<Self> {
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

    fn open_by_id(&self, access: u32) -> io::Result<Option<File>> {
        let path = PathBuf::from(format!(r"\\?\Volume{{{}}}\", self.volume));
        let volume = OpenOptions::new()
            .access_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(path)?;
        verify_ntfs(&volume, self.identity.0)?;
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

pub(super) fn record(profile: &DeferredProfile) -> io::Result<PathBuf> {
    let mut data = MAGIC.to_vec();
    let name = profile.name.as_bytes();
    data.extend_from_slice(
        &u16::try_from(name.len())
            .map_err(io::Error::other)?
            .to_le_bytes(),
    );
    data.extend_from_slice(name);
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
            data.extend_from_slice(id.volume.as_bytes());
            data.extend_from_slice(&id.identity.0.to_le_bytes());
            data.extend_from_slice(&id.identity.1.to_le_bytes());
            data.push(
                u8::from(
                    super::tree::file_is_non_reparse_directory(&obj.file)
                        .map_err(io::Error::other)?,
                ) * 2,
            );
        }
        let pinned: std::collections::HashSet<_> =
            grant.propagated.iter().map(|obj| obj.identity).collect();
        let mut evidence: Vec<_> = grant
            .propagation_evidence
            .iter()
            .copied()
            .filter(|identity| !pinned.contains(identity))
            .collect();
        evidence.sort_unstable();
        for identity in evidence {
            data.extend_from_slice(root_id.volume.as_bytes());
            data.extend_from_slice(&identity.0.to_le_bytes());
            data.extend_from_slice(&identity.1.to_le_bytes());
            data.push(2);
        }
        data.extend_from_slice(root_id.volume.as_bytes());
        data.extend_from_slice(&root_id.identity.0.to_le_bytes());
        data.extend_from_slice(&root_id.identity.1.to_le_bytes());
        data.push(u8::from(root_id.propagates));
    }
    let protected = protect(&data, true)?;
    if protected.len() > MAX_RECORD {
        return Err(io::Error::other(
            "AppContainer recovery record exceeds supported size",
        ));
    }
    let directory = private_directory(true)?;
    let path = directory.join(format!("{}.acl", uuid::Uuid::new_v4()));
    crate::fspriv::write_file_atomic(&path, &protected)?;
    Ok(path)
}

fn restore(data: &[u8]) -> io::Result<()> {
    let mut data = data
        .strip_prefix(MAGIC)
        .ok_or_else(|| io::Error::other("invalid recovery record version"))?;
    let mut n = [0; 2];
    data.read_exact(&mut n)?;
    let name_len = usize::from(u16::from_le_bytes(n));
    let (name, grants) = data
        .split_at_checked(name_len)
        .ok_or_else(|| io::Error::other("truncated recovery profile"))?;
    let name = std::str::from_utf8(name).map_err(io::Error::other)?;
    let (grant_ids, trailing) = grants.as_chunks::<33>();
    if !name.starts_with("mcp-writ-")
        || name.contains('\0')
        || name.chars().count() > 50
        || !trailing.is_empty()
    {
        return Err(io::Error::other("invalid AppContainer recovery payload"));
    }
    // SAFETY: this uniquely allocated SID is released after the attempt;
    // the authenticated record retains the name for any subsequent retry.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sid = unsafe { DeriveAppContainerSidFromAppContainerName(&HSTRING::from(name)) }
        .map_err(|e| io::Error::other(format!("derive AppContainer SID: {e}")))?;
    let mut entries = Vec::new();
    for raw in grant_ids {
        let volume = uuid::Uuid::from_slice(&raw[..16]).map_err(io::Error::other)?;
        let serial = u64::from_le_bytes(raw[16..24].try_into().unwrap());
        let index = u64::from_le_bytes(raw[24..32].try_into().unwrap());
        if raw[32] > 2 {
            return Err(io::Error::other("invalid ACL inheritance flag"));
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
        let revoke = revoke_objects_reusing_completed_work(&mut owned, sid, 250);
        errors.extend(reopen_errors);
        if let Err(e) = revoke {
            errors.push(e);
        }
        // `owned` is dropped here before the next batch is admitted. Entries
        // that still need work remain represented by the authenticated record;
        // successful entries are idempotently skipped on any later replay.
    }
    let result = if errors.is_empty() {
        delete_owned_profile(name)
    } else {
        // Do not delete the profile while reopen-blocked ACE work remains.
        // The next host invocation replays the same authenticated record;
        // entries that were already cleaned or deleted are idempotently
        // skipped, while the previously blocked object can then finish.
        Err(errors.join(", "))
    };
    // SAFETY: derivation succeeded and this function is the sole owner.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let _ = FreeSid(sid);
    }
    result.map_err(io::Error::other)
}

fn recover_one(path: &Path) -> io::Result<()> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)?;
    file.try_lock().map_err(io::Error::other)?;
    if file.metadata()?.len() > MAX_RECORD as u64
        || !crate::fspriv::handle_owner_is_trusted(&file, true)?
        || crate::fspriv::handle_dacl_grants_file_write(&file, true)?
        || !crate::fspriv::opened_at_literal_path(&file, path)?
    {
        return Err(io::Error::other("untrusted AppContainer recovery record"));
    }
    let mut bytes = Vec::new();
    (&file)
        .take(MAX_RECORD as u64 + 1)
        .read_to_end(&mut bytes)?;
    restore(&protect(&bytes, false)?)?;
    // Keep the file locked through deletion so a concurrent invocation cannot
    // mistake an in-flight retry for a completed cleanup.
    std::fs::remove_file(path)
}

/// Host-only: a guest runner's LocalAppData and volume references may disappear
/// when its entrypoint exits. The guest retains the original handles instead.
#[doc(hidden)]
pub fn recover_host_appcontainers() {
    HOST.store(true, Ordering::Relaxed);
    let directory = match private_directory(false) {
        Ok(dir) => dir,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => {
            eprintln!("cannot inspect AppContainer recovery store: {e}");
            return;
        }
    };
    let (done, outcome) = std::sync::mpsc::channel();
    let worker = std::thread::Builder::new()
        .name("acl-record-recovery".into())
        .spawn(move || {
            let attempt = (|| -> io::Result<()> {
                for entry in std::fs::read_dir(&directory)? {
                    let path = entry?.path();
                    if path.extension().is_some_and(|x| x == "acl")
                        && let Err(e) = recover_one(&path)
                    {
                        eprintln!(
                            "AppContainer cleanup remains unresolved in {}: {e}",
                            path.display()
                        );
                    }
                }
                let _ = std::fs::remove_dir(&directory);
                Ok(())
            })();
            let _ = done.send(attempt);
        });
    if let Err(e) = worker {
        eprintln!("cannot start AppContainer recovery: {e}");
        return;
    }
    match outcome.recv_timeout(std::time::Duration::from_secs(2)) {
        Ok(Ok(())) => {}
        Ok(Err(e)) => eprintln!("cannot inspect AppContainer recovery records: {e}"),
        Err(_) => eprintln!("AppContainer recovery is still pending; its records remain on disk"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}

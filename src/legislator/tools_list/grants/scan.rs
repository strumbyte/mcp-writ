//! Secret-preserving filesystem tree scanning and exact carve evidence.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Instant;

use super::SECRET_CARVE_MAX_GRANTS;

/// Reserved basenames, mirroring the `secret_paths` overlay: `.ssh`
/// and `.gnupg` are reserved as whole directories, `.env` and
/// `.env.*` (minus the documented `.env.example` exclusion) as names,
/// and `credentials` only beneath a `.aws` directory. Names compare
/// ASCII-case-insensitively like the overlay.
pub(in crate::legislator::tools_list) fn is_reserved_entry_name(
    name_lower: &str,
    inside_aws: bool,
) -> bool {
    name_lower == ".ssh"
        || name_lower == ".gnupg"
        || name_lower == ".env"
        || (name_lower.starts_with(".env.") && name_lower != ".env.example")
        || (inside_aws && name_lower == "credentials")
}

/// A symlink or reparse point: its target resolves outside the
/// spelling's own tree, so a grant on the node never covers it — such
/// entries are skipped entirely rather than granted.
pub(in crate::legislator::tools_list) fn is_reparse(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Exact files, reserved names, and directories eligible for listing.
#[derive(Debug, Default)]
pub(in crate::legislator::tools_list) struct CarvedTree {
    pub(in crate::legislator::tools_list) files: Vec<PathBuf>,
    pub(in crate::legislator::tools_list) secrets: Vec<PathBuf>,
    /// Entries whose metadata could not be read at all — the scan never
    /// proved them secret-free, so they grant nothing themselves and
    /// seal every ancestor against collapse: a recursive grant would
    /// cover the unproven entry where the exact carve never did.
    pub(in crate::legislator::tools_list) unscanned: Vec<PathBuf>,
    /// Entries the scan proved are present but which cannot themselves
    /// become exact grant evidence in a protected Windows runtime root.
    /// A directory in this list may still have a fully scanned subtree;
    /// unlike `unscanned`, that fact must not discard reachable children.
    /// It still seals recursive collapse because propagation across this
    /// object cannot be proven.
    #[cfg(windows)]
    pub(in crate::legislator::tools_list) ungrantable: Vec<PathBuf>,
    pub(in crate::legislator::tools_list) directories: Vec<PathBuf>,
    pub(in crate::legislator::tools_list) directory_identities:
        Vec<(PathBuf, crate::fspriv::FileIdentity)>,
    #[cfg(windows)]
    pub(in crate::legislator::tools_list) file_identities:
        Vec<(PathBuf, crate::fspriv::FileIdentity)>,
}

#[cfg(unix)]
pub(super) fn cap_metadata_identity(
    meta: &cap_std::fs::Metadata,
) -> Option<crate::fspriv::FileIdentity> {
    #[cfg(unix)]
    {
        use cap_std::fs::MetadataExt;
        Some(crate::fspriv::FileIdentity {
            device: meta.dev(),
            index: meta.ino(),
        })
    }
    #[cfg(windows)]
    {
        // Win32 directory enumeration metadata does not expose a file
        // reference through stable Rust. The handle-relative walk below
        // still pins every opened directory; identity comparison is
        // available on unix.
        let _ = meta;
        None
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = meta;
        None
    }
}

#[cfg(any(windows, unix))]
pub(super) fn std_metadata_identity(
    meta: &std::fs::Metadata,
) -> Option<crate::fspriv::FileIdentity> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(crate::fspriv::FileIdentity {
            device: meta.dev(),
            index: meta.ino(),
        })
    }
    #[cfg(windows)]
    {
        let _ = meta;
        None
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = meta;
        None
    }
}

#[cfg(unix)]
pub(super) fn cap_is_reparse(meta: &cap_std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use cap_std::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

#[cfg(unix)]
pub(super) fn cap_dir_identity(dir: &cap_std::fs::Dir) -> Option<crate::fspriv::FileIdentity> {
    let file = dir.try_clone().ok()?.into_std_file();
    crate::fspriv::file_identity(&file).ok()
}

/// Open a scan root as a directory object rather than as a name to be
/// re-resolved later. Windows shares delete with readers and writers,
/// matching the handle-relative child opens below.
#[cfg(any(windows, unix))]
pub(super) fn open_scan_dir(
    path: &Path,
) -> io::Result<(std::fs::File, crate::fspriv::FileIdentity)> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use windows::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
            FILE_SHARE_READ, FILE_SHARE_WRITE,
        };
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(path)?;
        if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("'{}' is a reparse point, not a directory", path.display()),
            ));
        }
        let identity = crate::fspriv::file_identity(&file)?;
        Ok((file, identity))
    }
    #[cfg(not(windows))]
    {
        crate::fspriv::open_dir_pinned(path)
    }
}

#[allow(dead_code)] // direct low-level legacy mode is exercised by tests
pub(in crate::legislator::tools_list) fn carve_dir(
    dir: &Path,
    inside_aws: bool,
    budget: &mut usize,
    tree: &mut CarvedTree,
    deadline: Option<Instant>,
) -> Result<(), String> {
    carve_dir_missing(dir, inside_aws, budget, tree, deadline, true, false, None)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn carve_dir_missing(
    dir: &Path,
    inside_aws: bool,
    budget: &mut usize,
    tree: &mut CarvedTree,
    deadline: Option<Instant>,
    missing_is_clean: bool,
    filter_ungrantable_entries: bool,
    scan_launch_image: Option<&Path>,
) -> Result<(), String> {
    let expired = || deadline.is_some_and(|d| Instant::now() >= d);
    let empty_or_expired = |expired: bool| {
        if expired {
            Err("carve deadline expired".to_string())
        } else {
            Ok(())
        }
    };
    if expired() {
        return Err("carve deadline expired".to_string());
    }
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        // The root may have vanished between resolution and walk —
        // treat it as clean so the spelled grant does what the old
        // policy did (the backends skip unopenable paths anyway).
        Err(_) if missing_is_clean => return empty_or_expired(expired()),
        Err(_) => {
            tree.unscanned.push(dir.to_path_buf());
            return empty_or_expired(expired());
        }
    };
    if is_reparse(&meta) {
        return Err(format!(
            "'{}' is a symlink/reparse point — cannot prove the carved tree secret-free",
            dir.display()
        ));
    }
    if !meta.is_dir() {
        if !missing_is_clean {
            tree.unscanned.push(dir.to_path_buf());
        }
        return empty_or_expired(expired());
    }
    let expected_identity = std_metadata_identity(&meta);
    let (file, opened_identity) = match open_scan_dir(dir) {
        Ok(opened) => opened,
        Err(e) if missing_is_clean && e.kind() == io::ErrorKind::NotFound => {
            return empty_or_expired(expired());
        }
        Err(e)
            if !missing_is_clean
                && matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                ) =>
        {
            tree.unscanned.push(dir.to_path_buf());
            return empty_or_expired(expired());
        }
        Err(e) => return Err(format!("cannot open '{}': {e}", dir.display())),
    };
    if let Some(expected_identity) = expected_identity
        && expected_identity != opened_identity
    {
        // The path changed between classification and the pinned open.
        // Scanning the opened object would silently switch trees.
        tree.unscanned.push(dir.to_path_buf());
        return empty_or_expired(expired());
    }
    #[cfg(windows)]
    {
        let emit_listing =
            !(filter_ungrantable_entries && entry_needs_unusable_acl_grant(&file, dir, true));
        let mut scan_buffer = vec![0_u64; 8192];
        scan_open_dir_windows(
            file,
            dir.to_path_buf(),
            opened_identity,
            inside_aws,
            budget,
            tree,
            deadline,
            &mut scan_buffer,
            filter_ungrantable_entries,
            scan_launch_image,
            emit_listing,
        )
    }
    #[cfg(not(windows))]
    {
        let _ = (filter_ungrantable_entries, scan_launch_image);
        let dir_handle = cap_std::fs::Dir::from_std_file(file);
        scan_open_dir(
            dir_handle,
            dir.to_path_buf(),
            opened_identity,
            inside_aws,
            budget,
            tree,
            deadline,
        )
    }
}

/// Enumerate and descend through the same open directory handle. Logical
/// paths are used only for reporting/emission; every filesystem operation
/// beneath the root is relative to the handle of its already opened parent.
#[cfg(not(windows))]
#[allow(clippy::too_many_arguments)]
pub(super) fn scan_open_dir(
    dir_handle: cap_std::fs::Dir,
    logical_dir: PathBuf,
    identity: crate::fspriv::FileIdentity,
    inside_aws: bool,
    budget: &mut usize,
    tree: &mut CarvedTree,
    deadline: Option<Instant>,
) -> Result<(), String> {
    let expired = || deadline.is_some_and(|d| Instant::now() >= d);
    if expired() {
        return Err("carve deadline expired".to_string());
    }
    let entries = match dir_handle.entries() {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            tree.unscanned.push(logical_dir);
            return if expired() {
                Err("carve deadline expired".to_string())
            } else {
                Ok(())
            };
        }
        Err(e) => {
            return Err(format!("cannot enumerate '{}': {e}", logical_dir.display()));
        }
    };
    tree.directories.push(logical_dir.clone());
    tree.directory_identities
        .push((logical_dir.clone(), identity));
    for entry in entries {
        if expired() {
            return Err("carve deadline expired".to_string());
        }
        let entry =
            entry.map_err(|e| format!("cannot enumerate '{}': {e}", logical_dir.display()))?;
        *budget = budget
            .checked_sub(1)
            .ok_or_else(|| "secret-path scan budget exhausted".to_string())?;
        let name_os = entry.file_name();
        let path = logical_dir.join(&name_os);
        let name = name_os.to_string_lossy().to_ascii_lowercase();
        if is_reserved_entry_name(&name, inside_aws) {
            tree.secrets.push(path);
            continue;
        }
        // The listing already names most types. Asking again for each file
        // took a third of the planning time under a large Homebrew prefix.
        // Everything else, unknown types included, is still looked up.
        if entry.file_type().is_ok_and(|kind| kind.is_file()) {
            tree.files.push(path);
            continue;
        }
        let meta = match entry.metadata() {
            Ok(meta) => meta,
            Err(_) => {
                tree.unscanned.push(path);
                continue;
            }
        };
        if meta.is_dir() && !cap_is_reparse(&meta) {
            let expected_identity = cap_metadata_identity(&meta);
            let child = match entry.open_dir() {
                Ok(child) => child,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                    ) =>
                {
                    tree.unscanned.push(path);
                    continue;
                }
                Err(e) => {
                    return Err(format!("cannot open '{}': {e}", path.display()));
                }
            };
            let Some(child_identity) = cap_dir_identity(&child) else {
                tree.unscanned.push(path);
                continue;
            };
            if let Some(expected_identity) = expected_identity
                && expected_identity != child_identity
            {
                tree.unscanned.push(path);
                continue;
            }
            scan_open_dir(
                child,
                path,
                child_identity,
                inside_aws || name == ".aws",
                budget,
                tree,
                deadline,
            )?;
        } else if meta.is_file() && !cap_is_reparse(&meta) {
            tree.files.push(path);
        }
        // Reparse points and links fall through ungranted — their
        // targets never were beneath the parent grant.
    }
    if expired() {
        return Err("carve deadline expired".to_string());
    }
    Ok(())
}

#[cfg(windows)]
pub(super) fn scan_entry_name(
    dir: &std::fs::File,
    buffer: &mut [u64],
) -> io::Result<Option<std::ffi::OsString>> {
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use windows::Wdk::Storage::FileSystem::{
        FILE_NAMES_INFORMATION, FileNamesInformation, NtQueryDirectoryFile,
    };
    use windows::Win32::Foundation::{HANDLE, RtlNtStatusToDosError, STATUS_NO_MORE_FILES};
    use windows::Win32::System::IO::IO_STATUS_BLOCK;
    loop {
        let mut info = IO_STATUS_BLOCK::default();
        // SAFETY: this synchronous directory handle owns the enumeration
        // cursor. The aligned buffer outlives the call and the returned
        // name length is bounds-checked before it is read.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let status = NtQueryDirectoryFile(
                HANDLE(dir.as_raw_handle() as _),
                None,
                None,
                None,
                &mut info,
                buffer.as_mut_ptr().cast(),
                size_of_val(buffer) as u32,
                FileNamesInformation,
                true,
                None,
                false,
            );
            if status == STATUS_NO_MORE_FILES {
                return Ok(None);
            }
            if !status.is_ok() {
                return Err(io::Error::from_raw_os_error(
                    RtlNtStatusToDosError(status) as i32
                ));
            }
            let offset = std::mem::offset_of!(FILE_NAMES_INFORMATION, FileName);
            if info.Information < offset || info.Information > size_of_val(buffer) {
                return Err(io::Error::other("incomplete Windows directory entry"));
            }
            let entry = buffer.as_ptr().cast::<FILE_NAMES_INFORMATION>();
            let bytes = (*entry).FileNameLength as usize;
            if bytes == 0 || !bytes.is_multiple_of(2) || bytes > info.Information - offset {
                return Err(io::Error::other("invalid Windows directory entry length"));
            }
            let units = std::slice::from_raw_parts(
                std::ptr::addr_of!((*entry).FileName).cast::<u16>(),
                bytes / 2,
            );
            let name = std::ffi::OsString::from_wide(units);
            if name == "." || name == ".." {
                continue;
            }
            if Path::new(&name).file_name() != Some(name.as_os_str()) {
                return Err(io::Error::other("invalid Windows directory entry name"));
            }
            return Ok(Some(name));
        }
    }
}

/// Open one scan child relative to its pinned parent. The final reparse
/// point is opened as an object rather than followed; callers classify the
/// opened handle, so a directory swapped for a junction cannot redirect
/// the walk into a different tree.
#[cfg(windows)]
pub(super) fn open_scan_child(
    dir: &std::fs::File,
    name: &std::ffi::OsStr,
    enumerate: bool,
) -> io::Result<std::fs::File> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows::Wdk::Storage::FileSystem::{
        FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, NtOpenFile,
    };
    use windows::Win32::Foundation::{HANDLE, RtlNtStatusToDosError, UNICODE_STRING};
    use windows::Win32::Storage::FileSystem::{
        FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, READ_CONTROL, SYNCHRONIZE,
    };
    use windows::Win32::System::IO::IO_STATUS_BLOCK;
    let mut units: Vec<u16> = name.encode_wide().collect();
    let len = u16::try_from(units.len() * 2).map_err(io::Error::other)?;
    let object_name = UNICODE_STRING {
        Length: len,
        MaximumLength: len,
        Buffer: windows::core::PWSTR(units.as_mut_ptr()),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: HANDLE(dir.as_raw_handle() as _),
        ObjectName: &object_name,
        ..Default::default()
    };
    let mut opened = HANDLE::default();
    // SAFETY: the single relative name and parent handle outlive the
    // native open. FILE_OPEN_REPARSE_POINT makes a reparse object visible
    // to the classifier instead of traversing it.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let status = NtOpenFile(
            &mut opened,
            READ_CONTROL.0
                | FILE_READ_ATTRIBUTES.0
                | SYNCHRONIZE.0
                | if enumerate { FILE_LIST_DIRECTORY.0 } else { 0 },
            &attributes,
            &mut IO_STATUS_BLOCK::default(),
            (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0,
            FILE_OPEN_REPARSE_POINT.0 | FILE_SYNCHRONOUS_IO_NONALERT.0,
        );
        if !status.is_ok() {
            return Err(io::Error::from_raw_os_error(
                RtlNtStatusToDosError(status) as i32
            ));
        }
        Ok(std::fs::File::from_raw_handle(opened.0))
    }
}

/// The object-local access the launch-token verifier requires for one
/// scanned Windows object. Directory listings use the exact mask the
/// backend grants; native image dependencies need the same read+execute
/// surface as their exact carve, while data files need only read.
#[cfg(windows)]
fn scanned_object_required_access(path: &Path, is_dir: bool) -> u32 {
    use windows::Win32::Storage::FileSystem::{
        FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
        FILE_TRAVERSE, SYNCHRONIZE,
    };
    if is_dir {
        FILE_LIST_DIRECTORY.0 | FILE_TRAVERSE.0 | FILE_READ_ATTRIBUTES.0 | SYNCHRONIZE.0
    } else if crate::warden::requires_execute_for_native_image(path) {
        FILE_GENERIC_READ.0 | FILE_GENERIC_EXECUTE.0
    } else {
        FILE_GENERIC_READ.0
    }
}

/// Whether the scanning user itself can open the object with the access
/// the AppContainer verifier will need. AppContainer access is the
/// intersection of the ordinary user/group half and the package-SID half:
/// a package ACE alone is not proof when the user half lacks read,
/// execute, or listing rights. This path open is only classification
/// evidence; it must name the same object as the pinned scan handle before
/// it counts, and the later launch-token open remains the authoritative
/// check.
#[cfg(windows)]
fn host_can_open_required_access(file: &std::fs::File, path: &Path, required: u32) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    use windows::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    let Ok(expected) = crate::fspriv::file_identity(file) else {
        return false;
    };
    let Ok(opened) = std::fs::OpenOptions::new()
        .access_mode(required)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
        .open(path)
    else {
        return false;
    };
    crate::fspriv::file_identity(&opened)
        .map(|actual| actual == expected)
        .unwrap_or(false)
}

#[cfg(windows)]
fn scan_launch_image_identity(path: &Path) -> Option<crate::fspriv::FileIdentity> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    let file = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES.0)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
        .open(path)
        .ok()?;
    crate::fspriv::file_identity(&file).ok()
}

#[cfg(windows)]
#[derive(Clone, Copy, Eq, PartialEq)]
enum ProtectedEntryAclState {
    ExistingOrGrantable,
    Unusable,
    ForeignPackageFamilyDeny,
}

#[cfg(windows)]
fn protected_entry_acl_state(
    file: &std::fs::File,
    path: &Path,
    is_dir: bool,
    exact_package_deny_fallback: bool,
) -> ProtectedEntryAclState {
    if super::collapse::host_can_write_dac(path) {
        return ProtectedEntryAclState::ExistingOrGrantable;
    }
    let required = scanned_object_required_access(path, is_dir);
    let (package_readable, exact_package_deny_readable) = if exact_package_deny_fallback {
        let package_rights =
            crate::fspriv::handle_all_application_packages_rights_by_deny_scope(file);
        (
            package_rights
                .as_ref()
                .map(|rights| rights.all_package_authority & required == required)
                .unwrap_or(false),
            package_rights
                .as_ref()
                .map(|rights| rights.exact_package_only & required == required)
                .unwrap_or(false),
        )
    } else {
        (
            crate::fspriv::handle_all_application_packages_rights(file)
                .map(|rights| rights & required == required)
                .unwrap_or(false),
            false,
        )
    };
    if package_readable {
        return if host_can_open_required_access(file, path, required) {
            ProtectedEntryAclState::ExistingOrGrantable
        } else {
            ProtectedEntryAclState::Unusable
        };
    }
    if !exact_package_deny_fallback {
        return ProtectedEntryAclState::Unusable;
    }
    if exact_package_deny_readable && host_can_open_required_access(file, path, required) {
        ProtectedEntryAclState::ForeignPackageFamilyDeny
    } else {
        ProtectedEntryAclState::Unusable
    }
}

/// True when an object inside a host-protected scan root would require an
/// ACL grant the host cannot write. An object already readable through the
/// intersection of the user token and `ALL_APPLICATION_PACKAGES` does not
/// need a DACL mutation to be reachable by a regular AppContainer, so it
/// remains exact scan/grant evidence even when it is not ACL-writable; the
/// suspended-token verifier still proves that existing access on the same
/// object before resume. A non-package object the host cannot write can
/// never be made reachable by this backend. Treating it as scanned would
/// make an optional OS-runtime subtree abort discovery during grant
/// application. The object is therefore recorded as ungrantable rather
/// than emitted; when the host can still enumerate it, the pinned walk
/// continues so reachable children keep their own exact evidence. If the
/// host cannot enumerate it, the object is also `unscanned` and its
/// unknown subtree seals collapse exactly as before.
///
/// The scan runs before the container token exists, so package readability
/// is a conservative static lower bound rather than a token simulation.
/// LPAC intentionally does not opt into package ambient access; when that
/// mode is selected the same exact entries fail closed in the launch-token
/// verifier instead of being silently reclassified here.
#[cfg(windows)]
fn entry_needs_unusable_acl_grant(file: &std::fs::File, path: &Path, is_dir: bool) -> bool {
    protected_entry_acl_state(file, path, is_dir, false)
        != ProtectedEntryAclState::ExistingOrGrantable
}

/// Windows scan walker. Unlike the locked cap-std Windows `DirEntry`
/// implementation (which re-resolves entries through an ambient parent
/// path), enumeration and every child open stay relative to the pinned
/// parent handle. The first open classifies the object itself; a directory
/// is then reopened for enumeration and identity-checked before descent.
/// An ungrantable directory is not emitted as listing evidence, but the
/// pinned walk still descends whenever the host can enumerate it so usable
/// children do not lose their exact scan bindings.
#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
pub(super) fn scan_open_dir_windows(
    dir_handle: std::fs::File,
    logical_dir: PathBuf,
    identity: crate::fspriv::FileIdentity,
    inside_aws: bool,
    budget: &mut usize,
    tree: &mut CarvedTree,
    deadline: Option<Instant>,
    scan_buffer: &mut [u64],
    filter_ungrantable_entries: bool,
    scan_launch_image: Option<&Path>,
    emit_listing: bool,
) -> Result<(), String> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let expired = || deadline.is_some_and(|d| Instant::now() >= d);
    if expired() {
        return Err("carve deadline expired".to_string());
    }
    if emit_listing {
        tree.directories.push(logical_dir.clone());
        tree.directory_identities
            .push((logical_dir.clone(), identity));
    } else {
        tree.ungrantable.push(logical_dir.clone());
    }
    let mut enumerated_any = false;
    loop {
        if expired() {
            return Err("carve deadline expired".to_string());
        }
        let name_os = match scan_entry_name(&dir_handle, scan_buffer) {
            Ok(Some(name)) => name,
            Ok(None) => break,
            Err(e) if !enumerated_any && e.kind() == io::ErrorKind::PermissionDenied => {
                if emit_listing {
                    tree.directories.pop();
                    tree.directory_identities.pop();
                }
                tree.unscanned.push(logical_dir);
                return if expired() {
                    Err("carve deadline expired".to_string())
                } else {
                    Ok(())
                };
            }
            Err(e) => {
                return Err(format!("cannot enumerate '{}': {e}", logical_dir.display()));
            }
        };
        enumerated_any = true;
        *budget = budget
            .checked_sub(1)
            .ok_or_else(|| "secret-path scan budget exhausted".to_string())?;
        let path = logical_dir.join(&name_os);
        let name = name_os.to_string_lossy().to_ascii_lowercase();
        if crate::warden::is_recovery_store(&path) {
            // Launches add and remove records here while others run, and no
            // server needs them. An exact grant on one could vanish before
            // it is applied, and a recursive grant above would reach them.
            tree.ungrantable.push(path);
            continue;
        }
        if is_reserved_entry_name(&name, inside_aws) {
            tree.secrets.push(path);
            continue;
        }
        let file = match open_scan_child(&dir_handle, &name_os, false) {
            Ok(file) => file,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                ) =>
            {
                tree.unscanned.push(path);
                continue;
            }
            Err(e) => return Err(format!("cannot open '{}': {e}", path.display())),
        };
        let meta = match file.metadata() {
            Ok(meta) => meta,
            Err(_) => {
                tree.unscanned.push(path);
                continue;
            }
        };
        let attrs = meta.file_attributes();
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            continue;
        }
        if meta.is_dir() {
            let first_identity = match crate::fspriv::file_identity(&file) {
                Ok(identity) => identity,
                Err(_) => {
                    tree.unscanned.push(path);
                    continue;
                }
            };
            let emit_child_listing =
                !(filter_ungrantable_entries && entry_needs_unusable_acl_grant(&file, &path, true));
            let child = match open_scan_child(&dir_handle, &name_os, true) {
                Ok(child) => child,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                    ) =>
                {
                    if !emit_child_listing {
                        tree.ungrantable.push(path.clone());
                    }
                    tree.unscanned.push(path);
                    continue;
                }
                Err(e) => return Err(format!("cannot open '{}': {e}", path.display())),
            };
            let child_meta = match child.metadata() {
                Ok(meta) => meta,
                Err(_) => {
                    tree.unscanned.push(path);
                    continue;
                }
            };
            let child_identity = match crate::fspriv::file_identity(&child) {
                Ok(identity) => identity,
                Err(_) => {
                    tree.unscanned.push(path);
                    continue;
                }
            };
            if child_identity != first_identity
                || child_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            {
                tree.unscanned.push(path);
                continue;
            }
            scan_open_dir_windows(
                child,
                path,
                child_identity,
                inside_aws || name == ".aws",
                budget,
                tree,
                deadline,
                scan_buffer,
                filter_ungrantable_entries,
                scan_launch_image,
                emit_child_listing,
            )?;
        } else if meta.is_file() {
            match crate::fspriv::file_identity(&file) {
                Ok(identity) => {
                    let mut emit_file = true;
                    if filter_ungrantable_entries {
                        let is_scan_launch_image = scan_launch_image.is_some_and(|image| {
                            crate::fsoverlap::path_spellings_equal(&path, image)
                                && scan_launch_image_identity(image) == Some(identity)
                        });
                        let acl_state =
                            protected_entry_acl_state(&file, &path, false, is_scan_launch_image);
                        if acl_state != ProtectedEntryAclState::ExistingOrGrantable {
                            tree.ungrantable.push(path.clone());
                            emit_file = acl_state
                                == ProtectedEntryAclState::ForeignPackageFamilyDeny
                                && is_scan_launch_image;
                        }
                    }
                    if emit_file {
                        tree.file_identities.push((path.clone(), identity));
                        tree.files.push(path);
                    }
                }
                Err(_) => tree.unscanned.push(path),
            }
        }
    }
    if expired() {
        return Err("carve deadline expired".to_string());
    }
    Ok(())
}

/// The nearest `.ssh`/`.gnupg` ancestor that reserves `path` as part
/// of a whole directory. Names compare ASCII-case-insensitively like
/// the secret overlay.
pub(super) fn reserved_dir_ancestor(path: &Path) -> Option<PathBuf> {
    // `ancestors` walks upward, so the last reserved match is the outermost
    // secret boundary. Nested reserved names must not narrow that boundary:
    // `.ssh/.env.local` is still inside `.ssh`, whose unrelated entries (for
    // example `id_rsa`) are secrets even when they do not themselves carry a
    // reserved filename.
    path.ancestors()
        .filter(|ancestor| {
            let Some(name) = ancestor.file_name() else {
                return false;
            };
            let name = name.to_string_lossy().to_ascii_lowercase();
            // `.env` and `.aws/credentials` are usually files, but the secret
            // contract is pathname-based: when such a path is a directory its
            // descendants are still beneath the reserved pathname. Evaluate
            // each ancestor in its parent's `.aws` context so a root nested
            // inside one cannot re-grant entries a parent scan never enumerated.
            let parent = ancestor.parent().unwrap_or(ancestor);
            is_reserved_entry_name(&name, inside_aws_context(parent))
        })
        .last()
        .map(Path::to_path_buf)
}

/// Whether `path` itself or one of its ancestors is inside a `.aws`
/// directory, the context in which a `credentials` entry is reserved.
pub(super) fn inside_aws_context(path: &Path) -> bool {
    path.ancestors().any(|ancestor| {
        ancestor
            .file_name()
            .map(|n| n.to_string_lossy().eq_ignore_ascii_case(".aws"))
            .unwrap_or(false)
    })
}

/// Carve one command-tree root so no reserved secret name stays
/// reachable beneath it. Returns the literal grant paths plus every
/// reserved path found (for the coverage deny check).
#[allow(dead_code)] // direct callers keep the legacy irregular-carve refusal
pub(in crate::legislator::tools_list) fn carved_grant_paths(
    root: &Path,
    budget: &mut usize,
    deadline: Option<Instant>,
) -> Result<CarvedTree, String> {
    carved_grant_paths_impl(root, budget, deadline, true, true, false, None)
}

/// Discovery-root scan mode. A root that cannot even be stat'ed is scan
/// evidence too: overlapping roots can otherwise make the disappearance
/// look clean after an earlier walk already contributed entries. The
/// irregular-exact-carve refusal stays with legacy direct callers; merged
/// planning must first get the opportunity to collapse clean subtrees
/// around a reserved secret.
pub(in crate::legislator::tools_list) fn carved_grant_paths_for_discovery(
    root: &Path,
    budget: &mut usize,
    deadline: Option<Instant>,
    allow_protected_filter: bool,
    scan_launch_image: Option<&Path>,
) -> Result<CarvedTree, String> {
    carved_grant_paths_impl(
        root,
        budget,
        deadline,
        false,
        false,
        allow_protected_filter,
        scan_launch_image,
    )
}

pub(super) fn carved_grant_paths_impl(
    root: &Path,
    budget: &mut usize,
    deadline: Option<Instant>,
    missing_is_clean: bool,
    enforce_irregular_limit: bool,
    allow_protected_filter: bool,
    scan_launch_image: Option<&Path>,
) -> Result<CarvedTree, String> {
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return Err("secret-scan deadline expired".to_string());
    }
    // A symlink or junction root resolves outside its own spelling —
    // granting `root` wholesale would grant the target's tree,
    // reserved secrets included. Carve must speak of the real tree the
    // backend reaches; a reparse that cannot be resolved fails closed
    // rather than guess (the link could also be re-pointed after this
    // walk). A root that vanished between listing and walk keeps the
    // spelled grant — nothing exists for it to hide.
    let root = match std::fs::symlink_metadata(root) {
        Ok(meta) if is_reparse(&meta) => root.canonicalize().map_err(|e| {
            format!(
                "cannot resolve reparse-point grant root '{}': {e}",
                root.display()
            )
        })?,
        _ => root.to_path_buf(),
    };
    let root = root.as_path();
    // The root's own name is part of the grant too: a root named `.env`
    // (or another reserved entry) must not become a clean-root grant merely
    // because the scanner looked only at its children. Record the root for
    // the deny pass and emit no grant for it.
    if root.file_name().is_some_and(|name| {
        is_reserved_entry_name(
            &name.to_string_lossy().to_ascii_lowercase(),
            inside_aws_context(root.parent().unwrap_or(root)),
        )
    }) {
        let secret = reserved_dir_ancestor(root).unwrap_or_else(|| root.to_path_buf());
        return Ok(CarvedTree {
            secrets: vec![secret],
            ..Default::default()
        });
    }
    // A root already inside a directory reserved as a whole cannot be
    // carved back into shape: `.ssh/settings` is still part of `.ssh`.
    // Record the reserved ancestor itself so the deny pass can catch a
    // surviving policy grant that covers the whole directory.
    if let Some(reserved) = reserved_dir_ancestor(root) {
        return Ok(CarvedTree {
            secrets: vec![reserved],
            ..Default::default()
        });
    }
    let mut tree = CarvedTree::default();
    let inside_aws = inside_aws_context(root);
    // When the caller permits protected-runtime filtering, a root the host
    // itself cannot ACL-write is characteristic of an OS/protected runtime
    // install rather than a payload tree. Such trees can contain optional
    // corners that are neither package-readable nor grantable by this user
    // (Windows PowerShell's UOPProviders module is one). Emitting their
    // exact grants would make the mandatory launch-token verifier abort
    // discovery even though no grant can ever make them reachable. Explicit
    // payload roots pass `allow_protected_filter = false`: their exact
    // grants remain mandatory and an ungrantable payload still fails closed
    // at launch instead of silently disappearing from discovery.
    #[cfg(windows)]
    let filter_ungrantable_entries =
        allow_protected_filter && !super::collapse::host_can_write_dac(root);
    #[cfg(not(windows))]
    let filter_ungrantable_entries = {
        let _ = allow_protected_filter;
        false
    };
    carve_dir_missing(
        root,
        inside_aws,
        budget,
        &mut tree,
        deadline,
        missing_is_clean,
        filter_ungrantable_entries,
        scan_launch_image,
    )?;
    if enforce_irregular_limit
        && !tree.secrets.is_empty()
        && tree.files.len() > SECRET_CARVE_MAX_GRANTS
    {
        return Err(format!(
            "carving '{}' produces {} grants — the tree is too irregular to prove secret-free",
            root.display(),
            tree.files.len()
        ));
    }
    Ok(tree)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    /// The host-access probe is classification evidence for the pinned scan
    /// object, not for whatever a racy path replacement happens to contain.
    #[test]
    fn host_access_probe_rejects_replaced_object() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        };

        let fixture = tempfile::tempdir().unwrap();
        let path = fixture.path().join("payload.txt");
        std::fs::write(&path, b"original").unwrap();
        let open_shared = |path: &Path| {
            std::fs::OpenOptions::new()
                .read(true)
                .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
                .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
                .open(path)
                .unwrap()
        };
        let original = open_shared(&path);
        let moved = fixture.path().join("moved.txt");
        std::fs::rename(&path, &moved).unwrap();
        std::fs::write(&path, b"replacement").unwrap();

        assert!(
            !host_can_open_required_access(&original, &path, FILE_GENERIC_READ.0),
            "a same-path replacement must not satisfy the pinned object's host-access proof"
        );
        let replacement = open_shared(&path);
        assert!(
            host_can_open_required_access(&replacement, &path, FILE_GENERIC_READ.0),
            "the unchanged replacement object is the positive control"
        );
    }
}

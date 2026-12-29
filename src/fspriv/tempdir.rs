//! Owner-only temporary directories for policy and build staging: a
//! directory another local principal can read or replace leaks session
//! credentials and staging artifacts, so creation applies the owner-only
//! boundary itself — mode 0700 on unix, an inheritance-protected
//! owner+SYSTEM DACL in the Windows creation call — and refuses when the
//! restriction cannot be proven.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Process-unique suffix for sibling temp names: pid + epoch nanos +
/// a process-local counter. `SystemTime` granularity is ~15.6 ms on
/// some platforms — two callers inside one tick get the same nanos —
/// so the counter carries the same-pid same-tick uniqueness the
/// timestamp cannot promise.
pub(crate) fn unique_suffix() -> String {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    format!(
        "{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    )
}

/// Create one new directory whose initial access boundary is owner-only.
///
/// Windows passes the protected DACL to `CreateDirectoryW`, so inherited
/// parent ACEs never apply to the new object even transiently. Unix passes
/// mode 0700 to `mkdir` and then verifies/tightens the result through the
/// platform restriction path. Fails closed if the directory already exists
/// or the restriction cannot be applied.
pub fn create_owner_private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(dir)?;
    }
    #[cfg(windows)]
    create_owner_private_dir_windows(dir)?;
    #[cfg(not(any(unix, windows)))]
    {
        fs::create_dir(dir)?;
    }
    if let Err(e) = restrict_owner_only(dir) {
        let _ = fs::remove_dir(dir);
        return Err(e);
    }
    Ok(())
}

/// Create a new directory under the system temp dir with owner-only access.
///
/// Fails closed if the directory already exists or permissions cannot be set.
pub fn create_private_tempdir(label: &str) -> io::Result<PathBuf> {
    create_named_tempdir(&format!("mcp-writ-{label}-{}", unique_suffix()))
}

fn create_named_tempdir(name: &str) -> io::Result<PathBuf> {
    let dir = std::env::temp_dir().join(name); // nosemgrep: rust.lang.security.temp-dir.temp-dir
    create_owner_private_dir(&dir)?;
    // Return the real spelling: `$TMPDIR` may traverse a platform link
    // (macOS `/var` → `/private/var`), and strict `O_NOFOLLOW` ancestor
    // walks on paths under this directory refuse linked components.
    dir.canonicalize().or_else(|e| {
        if cfg!(target_os = "macos") {
            // Seatbelt uses the resolved spelling in subpath rules. Refuse
            // this launch if the newly created directory cannot be resolved.
            let _ = fs::remove_dir(&dir);
            Err(e)
        } else {
            Ok(dir)
        }
    })
}

/// Ends the name of a directory whose owner holds a lock on it for as long
/// as it lives. A directory without it says nothing about its owner — an
/// earlier version made it — so [`abandoned_dirs`] leaves it alone.
#[cfg(unix)]
pub(crate) const HELD_SUFFIX: &str = ".held";

/// Create a directory with `create` and mark it as in use: the kernel drops
/// the lock on the returned handle when this process ends, however it ends.
/// Keep the handle for as long as the directory is used.
#[cfg(unix)]
pub(crate) fn create_held_dir(
    mut create: impl FnMut() -> io::Result<PathBuf>,
) -> io::Result<(PathBuf, fs::File)> {
    // A concurrent sweep can take the new directory before it is locked.
    for _ in 0..16 {
        let dir = create()?;
        let held = match fs::File::open(&dir) {
            Ok(held) => held,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                let _ = fs::remove_dir(&dir);
                return Err(e);
            }
        };
        match held.try_lock() {
            Ok(()) if still_names(&dir, &held) => return Ok((dir, held)),
            Ok(()) | Err(fs::TryLockError::WouldBlock) => {}
            Err(fs::TryLockError::Error(e)) => {
                let _ = fs::remove_dir(&dir);
                return Err(e);
            }
        }
    }
    Err(io::Error::other("new directories keep being removed"))
}

/// Whether `dir` is still the directory `held` was opened from.
#[cfg(unix)]
fn still_names(dir: &Path, held: &fs::File) -> bool {
    use std::os::unix::fs::MetadataExt;
    matches!(
        (fs::symlink_metadata(dir), held.metadata()),
        (Ok(named), Ok(held)) if (named.dev(), named.ino()) == (held.dev(), held.ino())
    )
}

/// [`create_private_tempdir`] for a directory [`abandoned_dirs`] can find
/// once this process is gone.
#[cfg(unix)]
pub(crate) fn create_held_tempdir(label: &str) -> io::Result<(PathBuf, fs::File)> {
    create_held_dir(|| {
        create_named_tempdir(&format!(
            "mcp-writ-{label}-{}{HELD_SUFFIX}",
            unique_suffix()
        ))
    })
}

/// The held directories of the current user in `parent` whose name starts
/// with `prefix` and whose owner is gone, each with the lock
/// [`take_abandoned`] took.
#[cfg(unix)]
pub(crate) fn abandoned_dirs(parent: &Path, prefix: &str) -> Vec<(PathBuf, fs::File)> {
    fs::read_dir(parent)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            let name = path.file_name()?.to_str()?;
            if !name.starts_with(prefix) || !name.ends_with(HELD_SUFFIX) {
                return None;
            }
            let held = take_abandoned(&path)?;
            Some((path, held))
        })
        .collect()
}

/// Lock `dir`, a held directory of the current user whose owner is gone,
/// so that no other process takes it at the same time. `None` when it is
/// not there, is someone else's, or is still held.
#[cfg(unix)]
pub(crate) fn take_abandoned(dir: &Path) -> Option<fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let held = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)
        .ok()?;
    // SAFETY: argument-free query.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let user = unsafe { libc::geteuid() };
    // Another sweep may have removed it before the lock.
    (held.metadata().ok()?.uid() == user && held.try_lock().is_ok() && still_names(dir, &held))
        .then_some(held)
}

/// The directory of one short-lived job, removed when dropped. A process
/// that ends without dropping it, as on Ctrl+C or a SIGKILL, leaves it
/// behind: on Unix the next job with the same label removes it.
pub(crate) struct ScratchDir {
    path: PathBuf,
    /// `None` where the filesystem has no locks: the directory is then
    /// left alone by later jobs.
    #[cfg(unix)]
    _held: Option<fs::File>,
}

impl ScratchDir {
    /// Create `mcp-writ-<label>-…` under the system temp dir, mode 0700 on
    /// Unix.
    #[cfg(unix)]
    pub(crate) fn create(label: &str) -> io::Result<Self> {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let temp = std::env::temp_dir(); // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let prefix = format!("mcp-writ-{label}-");
        for (dir, _held) in abandoned_dirs(&temp, &prefix) {
            let _ = fs::remove_dir_all(dir);
        }
        let create = |suffix: &str| {
            let dir = temp.join(format!("{prefix}{}{suffix}", unique_suffix()));
            // Exclusive create at the requested mode: the directory never
            // exists first with default (or pre-existing) permissions.
            fs::DirBuilder::new().mode(0o700).create(&dir)?;
            // The umask can take bits off the creation mode, the owner's
            // included.
            match fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)) {
                // Another job's sweep took it: `create_held_dir` finds that
                // out and asks for a new one.
                Err(e) if e.kind() != io::ErrorKind::NotFound => {
                    let _ = fs::remove_dir(&dir);
                    Err(e)
                }
                _ => Ok(dir),
            }
        };
        let (path, held) = match create_held_dir(|| create(HELD_SUFFIX)) {
            Ok((path, held)) => (path, Some(held)),
            Err(_) => (create("")?, None),
        };
        Ok(Self { path, _held: held })
    }

    /// Create `mcp-writ-<label>-…` under the system temp dir.
    #[cfg(not(unix))]
    pub(crate) fn create(label: &str) -> io::Result<Self> {
        let path = std::env::temp_dir() // nosemgrep: rust.lang.security.temp-dir.temp-dir
            .join(format!("mcp-writ-{label}-{}", unique_suffix()));
        fs::create_dir(&path)?;
        Ok(Self { path })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Restrict `dir` to the current user. Unix sets mode 0700 (and macOS
/// refuses residual extended-ACL access grants — read/list/search as
/// well as write/control, since a Darwin allow ACE overrides the mode
/// bits instead of being bounded by them); Windows refuses a final
/// link/reparse object and otherwise applies a protected DACL granting the
/// current user and SYSTEM — the session credentials staged under a sandbox
/// state directory must not be readable by other local users just because
/// the user-chosen parent happens to have a permissive ACL. A failure
/// refuses the directory rather than leaving shared-readable state behind.
pub fn restrict_owner_only(dir: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to use link/reparse temp directory '{}'",
                    dir.display()
                ),
            ));
        }
    }
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to use symlink temp directory '{}'", dir.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        let mode = fs::metadata(dir)?.permissions().mode() & 0o777;
        if mode != 0o700 {
            return Err(io::Error::other(format!(
                "failed to set owner-only permissions on '{}': mode {mode:o}",
                dir.display()
            )));
        }
        #[cfg(target_os = "macos")]
        if super::macacl::path_acl_grants_untrusted_access(dir)? {
            return Err(io::Error::other(format!(
                "failed to set owner-only permissions on '{}': its ACL grants access \
                 to an untrusted principal",
                dir.display()
            )));
        }
    }
    #[cfg(windows)]
    restrict_owner_only_windows(dir)?;
    Ok(())
}

/// Convert a Win32 error wrapped by the `windows` crate while preserving
/// the OS error kind callers rely on — in particular `AlreadyExists` from
/// `CreateDirectoryW`, which recursive creation treats as a race outcome.
#[cfg(windows)]
fn windows_io_error(context: &str, e: windows::core::Error) -> io::Error {
    let win32 = (e.code().0 as u32 & 0xFFFF) as i32;
    let kind = if win32 == 0 {
        io::ErrorKind::Other
    } else {
        io::Error::from_raw_os_error(win32).kind()
    };
    io::Error::new(kind, format!("{context}: {e}"))
}

/// A self-relative owner+SYSTEM security descriptor whose backing DACL and
/// SID storage stay alive for the creation call that uses it. The DACL is
/// freed when this guard drops; the copied self-relative descriptor remains
/// valid for the guard's lifetime either way.
#[cfg(windows)]
pub(crate) struct OwnerOnlySecurityDescriptor {
    relative: Vec<u32>,
    dacl: *mut windows::Win32::Security::ACL,
    _user: Vec<usize>,
    _system: Vec<u8>,
}

#[cfg(windows)]
impl OwnerOnlySecurityDescriptor {
    pub(crate) fn new() -> io::Result<Self> {
        let (dacl, user, system) = protected_owner_dacl()?;
        let mut owner = Self {
            relative: Vec::new(),
            dacl,
            _user: user,
            _system: system,
        };
        owner.relative = self_relative_owner_descriptor(dacl)?;
        Ok(owner)
    }

    pub(crate) fn as_ptr(&self) -> *const windows::Win32::Security::SECURITY_DESCRIPTOR {
        self.relative.as_ptr().cast()
    }
}

#[cfg(windows)]
impl Drop for OwnerOnlySecurityDescriptor {
    fn drop(&mut self) {
        if !self.dacl.is_null() {
            // SAFETY: `dacl` was allocated by SetEntriesInAclW and is freed
            // exactly once here; the self-relative descriptor owns a copy.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                let _ = windows::Win32::Foundation::LocalFree(Some(
                    windows::Win32::Foundation::HLOCAL(self.dacl.cast()),
                ));
            }
        }
    }
}

/// Copy the owner+SYSTEM absolute descriptor into the self-relative,
/// DWORD-aligned form object creation APIs consume.
#[cfg(windows)]
fn self_relative_owner_descriptor(
    dacl: *mut windows::Win32::Security::ACL,
) -> io::Result<Vec<u32>> {
    use std::ffi::c_void;

    use windows::Win32::Security::{
        InitializeSecurityDescriptor, MakeSelfRelativeSD, PSECURITY_DESCRIPTOR, SE_DACL_PROTECTED,
        SECURITY_DESCRIPTOR, SetSecurityDescriptorControl, SetSecurityDescriptorDacl,
    };
    use windows::Win32::System::SystemServices::SECURITY_DESCRIPTOR_REVISION;

    let mut descriptor = SECURITY_DESCRIPTOR::default();
    let security_descriptor = PSECURITY_DESCRIPTOR(&raw mut descriptor as *mut c_void);
    // SAFETY: `descriptor` is valid writable memory for the synchronous
    // initialization call, and the revision is the current structure revision.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { InitializeSecurityDescriptor(security_descriptor, SECURITY_DESCRIPTOR_REVISION) }
        .map_err(|e| windows_io_error("InitializeSecurityDescriptor", e))?;
    // SAFETY: `dacl` is the live ACL allocated by SetEntriesInAclW; it and
    // its referenced SID storage outlive every use of `descriptor` here.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { SetSecurityDescriptorDacl(security_descriptor, true, Some(dacl as *const _), false) }
        .map_err(|e| windows_io_error("SetSecurityDescriptorDacl", e))?;
    // SAFETY: `security_descriptor` is initialized and remains writable for
    // this synchronous control-bit update.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        SetSecurityDescriptorControl(security_descriptor, SE_DACL_PROTECTED, SE_DACL_PROTECTED)
    }
    .map_err(|e| windows_io_error("SetSecurityDescriptorControl", e))?;
    let mut relative_size = 0u32;
    // SAFETY: the null destination queries the required size without writing;
    // `relative_size` is valid writable memory.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let _ = unsafe { MakeSelfRelativeSD(security_descriptor, None, &mut relative_size) };
    if relative_size == 0 {
        return Err(io::Error::other(
            "MakeSelfRelativeSD did not report a security-descriptor size",
        ));
    }
    // A self-relative security descriptor must be DWORD-aligned.
    let mut relative = vec![0u32; (relative_size as usize).div_ceil(size_of::<u32>())];
    // SAFETY: the u32 allocation is DWORD-aligned and holds at least the
    // byte length the query just required; `security_descriptor` remains valid.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        MakeSelfRelativeSD(
            security_descriptor,
            Some(PSECURITY_DESCRIPTOR(relative.as_mut_ptr() as *mut c_void)),
            &mut relative_size,
        )
    }
    .map_err(|e| windows_io_error("MakeSelfRelativeSD", e))?;
    Ok(relative)
}

/// Create `dir` with the owner+SYSTEM protected DACL in the creation call
/// itself. Supplying the security descriptor atomically — with
/// `SE_DACL_PROTECTED` set — keeps untrusted inheritable ACEs on the parent
/// from ever applying to the new directory. A create-then-chmod sequence
/// leaves a window in which those inherited rights can be used to open
/// handles whose access survives the later DACL replacement.
#[cfg(windows)]
fn create_owner_private_dir_windows(dir: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    use windows::Win32::Security::SECURITY_ATTRIBUTES;
    use windows::Win32::Storage::FileSystem::CreateDirectoryW;
    use windows::core::PCWSTR;

    let creation_path = super::winsec::win32_long_path_spelling(dir).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("prepare '{}' for directory creation: {e}", dir.display()),
        )
    })?;
    let security_descriptor = OwnerOnlySecurityDescriptor::new()?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: security_descriptor
            .as_ptr()
            .cast::<std::ffi::c_void>()
            .cast_mut(),
        bInheritHandle: windows::core::BOOL(0),
    };
    let mut wide: Vec<u16> = creation_path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("directory path '{}' contains NUL", dir.display()),
        ));
    }
    wide.push(0);
    // SAFETY: `wide` is NUL-terminated and `attributes` plus its referenced
    // self-relative security descriptor outlive the synchronous creation call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { CreateDirectoryW(PCWSTR(wide.as_ptr()), Some(&raw const attributes)) }
        .map_err(|e| windows_io_error(&format!("CreateDirectoryW for '{}'", dir.display()), e))
}

/// Test-only access to the atomic creation half, before the idempotent
/// post-create restriction can mask whether inheritance was blocked by the
/// creation-time security descriptor.
#[cfg(all(windows, test))]
pub(crate) fn create_owner_private_dir_windows_for_test(dir: &Path) -> io::Result<()> {
    create_owner_private_dir_windows(dir)
}

/// The Windows half of [`restrict_owner_only`]: replace `dir`'s DACL with
/// a protected one — no inherited entries — granting `GENERIC_ALL` to the
/// current process's user SID and to the local SYSTEM account. SYSTEM
/// stays in so OS-level services staging under the directory (a container
/// engine reading an exported policy mount, the Sandbox host stack) are
/// not locked out of data the product itself created. The entries inherit
/// to children, so files written later — including the relay credentials
/// under `ro/` — get the same restriction.
#[cfg(windows)]
fn restrict_owner_only_windows(dir: &Path) -> io::Result<()> {
    use windows::Win32::Storage::FileSystem::{READ_CONTROL, WRITE_DAC};

    let object =
        super::winsec::open_security_object_no_final_reparse(dir, READ_CONTROL.0 | WRITE_DAC.0)?;
    restrict_handle_owner_only(&object).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("restrict '{}' to an owner-only DACL: {e}", dir.display()),
        )
    })
}

/// Build the owner+SYSTEM protected DACL shared by creation-time and
/// handle-based restriction. Returns the DACL pointer plus the SID
/// buffers that must outlive both the ACL build and its application —
/// `EXPLICIT_ACCESS` entries store `PSID` *pointers* into those
/// buffers. The caller frees the DACL with `LocalFree`.
#[cfg(windows)]
fn protected_owner_dacl() -> io::Result<(*mut windows::Win32::Security::ACL, Vec<usize>, Vec<u8>)> {
    use super::winsec::process_user_sid;
    use windows::Win32::Foundation::GENERIC_ALL;
    use windows::Win32::Security::Authorization::{
        EXPLICIT_ACCESS_W, GRANT_ACCESS, SetEntriesInAclW, TRUSTEE_IS_SID, TRUSTEE_IS_USER,
        TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
    };
    use windows::Win32::Security::{
        ACL, CONTAINER_INHERIT_ACE, CreateWellKnownSid, OBJECT_INHERIT_ACE, PSID, TOKEN_USER,
        WinLocalSystemSid,
    };
    use windows::core::PWSTR;

    let os_err = |e: windows::core::Error| io::Error::other(e.to_string());

    // The session's own user SID via the process token — the ACE must
    // name the real user (an elevated process would otherwise grant the
    // Administrators group, not the account holding the credentials).
    // SAFETY: the buffer holds a TOKEN_USER whose Sid member points
    // into `user`, which must outlive the ACL application.
    (|| {
        let user = process_user_sid()?;
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let user_sid = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };

        // SECURITY_MAX_SID_SIZE; CreateWellKnownSid fills caller memory,
        // nothing to free.
        let mut system = vec![0u8; 68];
        let mut size = system.len() as u32;
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            CreateWellKnownSid(
                WinLocalSystemSid,
                None,
                Some(PSID(system.as_mut_ptr().cast())),
                &mut size,
            )
        }
        .map_err(os_err)?;
        let system_sid = PSID(system.as_mut_ptr().cast());

        let inherit =
            windows::Win32::Security::ACE_FLAGS(CONTAINER_INHERIT_ACE.0 | OBJECT_INHERIT_ACE.0);
        let entry = |sid: PSID, trustee_type| EXPLICIT_ACCESS_W {
            grfAccessPermissions: GENERIC_ALL.0,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: inherit,
            Trustee: TRUSTEE_W {
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: trustee_type,
                ptstrName: PWSTR(sid.0 as *mut u16),
                ..Default::default()
            },
        };
        let entries = [
            entry(user_sid, TRUSTEE_IS_USER),
            entry(system_sid, TRUSTEE_IS_WELL_KNOWN_GROUP),
        ];
        let mut dacl: *mut ACL = std::ptr::null_mut();
        // A null old ACL builds a fresh list containing only our entries.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { SetEntriesInAclW(Some(&entries), None, &mut dacl) }
            .ok()
            .map_err(os_err)?;
        Ok((dacl, user, system))
    })()
}

/// [`restrict_owner_only`]'s DACL applied to an *open file handle* via
/// `SetSecurityInfo` — no path re-resolution, so a name swapped for a
/// link between validation and tightening cannot redirect the change
/// to a different object. Used for the audit sink, whose append handle
/// must itself carry the confidentiality contract.
#[cfg(windows)]
pub fn restrict_handle_owner_only(file: &fs::File) -> io::Result<()> {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{SE_FILE_OBJECT, SetSecurityInfo};
    use windows::Win32::Security::{
        DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    };

    let (dacl, _user, _system) = protected_owner_dacl()?;
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let result = unsafe {
        SetSecurityInfo(
            HANDLE(file.as_raw_handle()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(dacl),
            None,
        )
    };
    if !dacl.is_null() {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            LocalFree(Some(HLOCAL(dacl as *mut c_void)));
        }
    }
    result
        .ok()
        .map_err(|e| io::Error::other(format!("SetSecurityInfo: {e}")))
}

//! Windows security-descriptor machinery: the DACL/owner queries that
//! decide whether a path can be retargeted or rewritten by a
//! lower-trust principal, and the literal-path proofs that an open
//! handle traversed no junction/reparse substitution. Everything here
//! is `cfg(windows)` — the unix halves of the callers use permission
//! bits instead.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::handle::real_path_of;

/// Whether `path` is spelled through the Windows verbatim namespace,
/// where trailing dots and spaces are literal filename characters.
/// Ordinary Win32 spellings apply position-dependent normalization
/// instead; a `\\?\` spelling deliberately does not.
#[cfg(windows)]
pub(crate) fn windows_verbatim_path(path: &Path) -> bool {
    use std::path::{Component, Prefix};

    matches!(
        path.components().next(),
        Some(Component::Prefix(prefix))
            if matches!(
                prefix.kind(),
                Prefix::Verbatim(_) | Prefix::VerbatimUNC(_, _) | Prefix::VerbatimDisk(_)
            )
    )
}

/// Apply the trailing dot/space normalization ordinary Win32 resolution
/// performs on one component. The final component loses the whole
/// trailing dot/space run (`f...` and `f ` both name `f`); when that
/// erases the component the path names its parent instead. Intermediate
/// components are stricter literal names: spaces and multi-dot suffixes
/// do not fold there, because such directories can be created through
/// the verbatim namespace and are still reached by ordinary spellings.
/// An intermediate single terminal dot does fold: `work.\\x` traverses
/// `work`, while a multi-dot or trailing-space directory there remains a
/// distinct literal component.
#[cfg(windows)]
pub(crate) fn windows_trimmed_component(
    name: &std::ffi::OsStr,
    final_component: bool,
) -> std::ffi::OsString {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};

    let mut wide: Vec<u16> = name.encode_wide().collect();
    if final_component {
        while let Some(&last) = wide.last() {
            if last == b'.' as u16 || last == b' ' as u16 {
                wide.pop();
            } else {
                break;
            }
        }
    } else if wide.last() == Some(&(b'.' as u16))
        && wide
            .len()
            .checked_sub(2)
            .map(|index| wide[index] != b'.' as u16)
            .unwrap_or(true)
    {
        wide.pop();
    }
    std::ffi::OsString::from_wide(&wide)
}

/// Convert `path` to the spelling a direct Win32 object open can use
/// past the legacy MAX_PATH limit. This mirrors the standard library's
/// Windows `maybe_verbatim` conversion: already-verbatim spellings are
/// preserved byte-for-byte, short absolute paths are left untouched, and
/// other inputs first go through `GetFullPathNameW` so `.`/`..`, slash,
/// and trailing-dot normalization keep ordinary Win32 semantics before
/// the extended-length prefix is added.
#[cfg(windows)]
pub(crate) fn win32_long_path_spelling(path: &Path) -> io::Result<PathBuf> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};

    use windows::Win32::Storage::FileSystem::GetFullPathNameW;
    use windows::core::PCWSTR;

    // CreateDirectoryW documents a 248-character legacy directory limit;
    // using that bound for every object keeps the conversion conservative.
    const LEGACY_MAX_PATH: usize = 248;
    const SEP: u16 = b'\\' as u16;
    const ALT_SEP: u16 = b'/' as u16;
    const QUERY: u16 = b'?' as u16;
    const COLON: u16 = b':' as u16;
    const DOT: u16 = b'.' as u16;
    const U: u16 = b'U' as u16;
    const N: u16 = b'N' as u16;
    const C: u16 = b'C' as u16;
    const VERBATIM_PREFIX: &[u16] = &[SEP, SEP, QUERY, SEP];
    const NT_PREFIX: &[u16] = &[SEP, QUERY, QUERY, SEP];
    const UNC_PREFIX: &[u16] = &[SEP, SEP, QUERY, SEP, U, N, C, SEP];

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path '{}' contains NUL", path.display()),
        ));
    }
    wide.push(0);
    if wide.as_slice() == [0] || wide.starts_with(VERBATIM_PREFIX) || wide.starts_with(NT_PREFIX) {
        return Ok(path.to_path_buf());
    }
    if wide.len() < LEGACY_MAX_PATH {
        match wide.as_slice() {
            // Drive-absolute and UNC paths already carry their root. Short
            // forms can go straight to the object manager exactly as spelled.
            [drive, COLON, 0] | [drive, COLON, SEP | ALT_SEP, ..]
                if *drive != SEP && *drive != ALT_SEP =>
            {
                return Ok(path.to_path_buf());
            }
            [SEP | ALT_SEP, SEP | ALT_SEP, ..] => return Ok(path.to_path_buf()),
            _ => {}
        }
    }

    // GetFullPathNameW is lexical: it does not touch the filesystem, but it
    // applies the same Win32 normalization an un-prefixed object open would.
    // Retry with the required size when the normalized path is itself long.
    let mut capacity = 260usize;
    let absolute = loop {
        let mut buf = vec![0u16; capacity];
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let written = unsafe { GetFullPathNameW(PCWSTR(wide.as_ptr()), Some(&mut buf), None) };
        if written == 0 {
            return Err(io::Error::last_os_error());
        }
        let needed = written as usize;
        if needed >= buf.len() {
            capacity = needed.max(buf.len() + 1);
            continue;
        }
        buf.truncate(needed);
        break buf;
    };

    let (prefix, skip): (&[u16], usize) = match absolute.as_slice() {
        // C:\x => \\?\C:\x
        [_, COLON, SEP, ..] => (VERBATIM_PREFIX, 0),
        // \\.\x => \\?\x
        [SEP, SEP, DOT, SEP, ..] => (VERBATIM_PREFIX, 4),
        // Already extended or NT-native.
        [SEP, SEP, QUERY, SEP, ..] | [SEP, QUERY, QUERY, SEP, ..] => (&[], 0),
        // \\server\share\x => \\?\UNC\server\share\x
        [SEP, SEP, ..] => (UNC_PREFIX, 2),
        _ => (&[], 0),
    };
    let mut out = Vec::with_capacity(prefix.len() + absolute.len() - skip + 1);
    out.extend_from_slice(prefix);
    out.extend_from_slice(&absolute[skip..]);
    out.push(0);
    Ok(PathBuf::from(std::ffi::OsString::from_wide(
        &out[..out.len() - 1],
    )))
}

/// Open a file or directory for security-metadata access. The returned
/// handle binds the object at open time; subsequent owner/DACL queries and
/// DACL replacement use `GetSecurityInfo`/`SetSecurityInfo` on that handle
/// rather than re-resolving the path through the legacy name-based APIs.
#[cfg(windows)]
pub(crate) fn open_security_object(path: &Path, desired_access: u32) -> io::Result<fs::File> {
    open_security_object_with_flags(path, desired_access, 0)
}

#[cfg(windows)]
fn open_security_object_with_flags(
    path: &Path,
    desired_access: u32,
    extra_flags: u32,
) -> io::Result<fs::File> {
    use std::os::windows::fs::OpenOptionsExt;

    use windows::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    let spelling = win32_long_path_spelling(path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "prepare '{}' for security metadata open: {e}",
                path.display()
            ),
        )
    })?;
    fs::OpenOptions::new()
        .access_mode(desired_access)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | extra_flags)
        .open(&spelling)
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("open '{}' for security metadata: {e}", path.display()),
            )
        })
}

/// Open security metadata for mutation without following a final symlink,
/// junction, or other reparse point. Query callers keep the follow-target
/// behavior of the legacy named security APIs; mutation instead proves the
/// opened object is the literal final object before replacing its DACL.
#[cfg(windows)]
pub(crate) fn open_security_object_no_final_reparse(
    path: &Path,
    desired_access: u32,
) -> io::Result<fs::File> {
    use std::os::windows::fs::MetadataExt;

    use windows::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    };

    let object =
        open_security_object_with_flags(path, desired_access, FILE_FLAG_OPEN_REPARSE_POINT.0)?;
    if object.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("'{}' is a link/reparse point", path.display()),
        ));
    }
    Ok(object)
}

/// The SD heap allocation `GetSecurityInfo` returns must be
/// `LocalFree`d whatever the walk finds.
#[cfg(windows)]
pub(crate) struct SdGuard(pub(crate) *mut std::ffi::c_void);

#[cfg(windows)]
impl Drop for SdGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            use windows::Win32::Foundation::{HLOCAL, LocalFree};
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.0)));
            }
        }
    }
}

/// A `FindFirstFileW` search handle — `FindClose`d on every exit path
/// so an early return or unwind cannot leak the search.
#[cfg(windows)]
struct FindGuard(windows::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for FindGuard {
    fn drop(&mut self) {
        use windows::Win32::Storage::FileSystem::FindClose;
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let _ = FindClose(self.0);
        }
    }
}

/// ACE header type byte for an access-allowed ACE (`winnt.h`).
#[cfg(windows)]
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
/// Conditional allow-ACE — same layout as the plain allow-ACE, but
/// the grant is gated on a condition evaluated against the caller's
/// token at access time (`winnt.h` `ACCESS_ALLOWED_CALLBACK_ACE_TYPE`).
#[cfg(windows)]
const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 0x09;
/// Allow-ACE variants whose layout moves the trustee SID off the
/// plain-ACE offset (`winnt.h`): compound (0x04), object (0x05),
/// callback-object (0x0B).
#[cfg(windows)]
const ACCESS_ALLOWED_COMPOUND_ACE_TYPE: u8 = 0x04;
#[cfg(windows)]
const ACCESS_ALLOWED_OBJECT_ACE_TYPE: u8 = 0x05;
#[cfg(windows)]
const ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE: u8 = 0x0B;
/// `AceFlags` bit marking an ACE that never applies to the object
/// itself (`winnt.h` `INHERIT_ONLY_ACE`) — it exists only to be
/// inherited by children, so it cannot grant rights on this object.
/// `0x10` is `INHERITED_ACE` — a different flag, and one that must
/// NOT be skipped: a non-inherit-only ACE that arrived by
/// inheritance still governs access to this object.
#[cfg(windows)]
const INHERIT_ONLY_ACE: u8 = 0x08;

/// True when `sid` names an administrative principal: SYSTEM, the
/// Administrators group, or TrustedInstaller — the authorities a
/// stock install entrusts with `C:\Windows`/`C:\Program Files`.
#[cfg(windows)]
fn sid_is_admin_principal(sid: windows::Win32::Security::PSID) -> bool {
    use windows::Win32::Security::{
        IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    };

    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe {
        IsWellKnownSid(sid, WinLocalSystemSid).as_bool()
            || IsWellKnownSid(sid, WinBuiltinAdministratorsSid).as_bool()
    } {
        return true;
    }
    sid_is_trusted_installer(sid)
}

/// True when `sid` names a principal whose dangerous-rights grants a
/// driver path may carry: an administrative principal, or the
/// owner-delegating placeholders CREATOR OWNER and OWNER RIGHTS —
/// their grants resolve to the object's owner, which the caller
/// separately requires to be a trusted principal. With `caller_ok` the
/// invoking user also counts (driver paths the caller may already
/// control); administrator-only resolution passes `false`.
#[cfg(windows)]
fn trustee_sid_is_trusted(
    sid: windows::Win32::Security::PSID,
    caller_ok: bool,
) -> io::Result<bool> {
    use windows::Win32::Security::{IsWellKnownSid, WinCreatorOwnerSid};

    if sid_is_admin_principal(sid) {
        return Ok(true);
    }
    // CREATOR OWNER (well-known) and OWNER RIGHTS (S-1-3-4, not in the
    // enum) delegate to the object's owner — trusted only because the
    // owner check separately requires a trusted principal.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { IsWellKnownSid(sid, WinCreatorOwnerSid).as_bool() } || sid_is_string(sid, "S-1-3-4")
    {
        return Ok(true);
    }
    if caller_ok {
        return sid_is_current_user(sid);
    }
    Ok(false)
}

/// True when `sid` equals the SID spelled `sddl` — for principals the
/// `WELL_KNOWN_SID_TYPE` enum does not name (TrustedInstaller, OWNER
/// RIGHTS), so the comparison SID is built from its string form.
#[cfg(windows)]
fn sid_is_string(sid: windows::Win32::Security::PSID, sddl: &str) -> bool {
    use windows::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows::Win32::Security::{EqualSid, PSID};
    use windows::core::HSTRING;

    let mut other = PSID(std::ptr::null_mut());
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { ConvertStringSidToSidW(&HSTRING::from(sddl), &mut other) }.is_ok() {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let equal = unsafe { EqualSid(sid, other).map(|_| true).unwrap_or(false) };
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let _ = windows::Win32::Foundation::LocalFree(Some(
                windows::Win32::Foundation::HLOCAL(other.0),
            ));
        }
        return equal;
    }
    false
}

/// NT SERVICE\TrustedInstaller — not a WELL_KNOWN_SID_TYPE, so the
/// comparison SID is built from its string form.
#[cfg(windows)]
fn sid_is_trusted_installer(sid: windows::Win32::Security::PSID) -> bool {
    sid_is_string(
        sid,
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
    )
}

/// True when `sid` is the process token's user SID.
#[cfg(windows)]
fn sid_is_current_user(sid: windows::Win32::Security::PSID) -> io::Result<bool> {
    use windows::Win32::Security::{EqualSid, TOKEN_USER};

    let user = process_user_sid()?;
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let user_sid = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    Ok(unsafe { EqualSid(sid, user_sid).map(|_| true).unwrap_or(false) })
}

/// Walk `path`'s DACL for access-allowed ACEs that hand an *untrusted*
/// trustee any right in `rights` — every trustee outside the
/// administrator/owner set (and the caller, when `caller_ok`). Named
/// users and custom groups count: a grant to a specific non-admin
/// account is as much a replacement right as one to Everyone. A null
/// DACL pointer means unrestricted access — fail toward "untrusted
/// grant possible" rather than declaring the object safe.
#[cfg(windows)]
fn dacl_grants_untrusted(path: &Path, rights: u32, caller_ok: bool) -> io::Result<bool> {
    use windows::Win32::Storage::FileSystem::READ_CONTROL;

    let object = open_security_object(path, READ_CONTROL.0)?;
    handle_dacl_grants_untrusted(&object, rights, caller_ok)
}

/// The ACE walk shared by the path and handle DACL variants — a null
/// `dacl` is unrestricted access and answers `true` rather than
/// declaring the object safe.
#[cfg(windows)]
pub(crate) fn dacl_has_untrusted_grant(
    dacl: *mut windows::Win32::Security::ACL,
    rights: u32,
    caller_ok: bool,
) -> io::Result<bool> {
    use std::ffi::c_void;

    use windows::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACL_SIZE_INFORMATION, AclSizeInformation, GetAce, GetAclInformation,
        PSID,
    };

    if dacl.is_null() {
        return Ok(true);
    }
    let mut info = ACL_SIZE_INFORMATION::default();
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        GetAclInformation(
            dacl,
            &mut info as *mut _ as *mut c_void,
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    }
    .map_err(|e| io::Error::other(format!("GetAclInformation: {e}")))?;

    for i in 0..info.AceCount {
        let mut ace: *mut c_void = std::ptr::null_mut();
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            GetAce(dacl, i, &mut ace).map_err(|e| io::Error::other(format!("GetAce: {e}")))?;
        }
        let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
        // GetAce's contract places the ACE inside `dacl`'s buffer —
        // verify the pointer before any dereference: an ACE that
        // cannot be read cannot be proven narrow, so fail toward
        // "untrusted grant possible" the way a null DACL does.
        let acl_end = dacl.cast::<u8>().wrapping_add(info.AclBytesInUse as usize);
        if ace.is_null()
            || ace.cast::<u8>() < dacl.cast::<u8>()
            || ace
                .cast::<u8>()
                .wrapping_add(size_of::<ACCESS_ALLOWED_ACE>())
                > acl_end
        {
            return Ok(true);
        }
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ace_type = unsafe { (*ace).Header.AceType };
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe { (*ace).Header.AceFlags } & INHERIT_ONLY_ACE != 0 {
            continue;
        }
        // `Mask` sits at the same offset in every ACCESS_ALLOWED_*
        // variant, so the rights check runs before the layout differs.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let mask = unsafe { (*ace).Mask };
        if mask & rights == 0 {
            continue;
        }
        match ace_type {
            // The plain allow-ACE and the callback variant share this
            // layout. A callback ACE's grant condition is evaluated
            // against the caller's token at access time and cannot be
            // proven statically, so an applicable callback grant to an
            // untrusted trustee counts as untrusted access.
            ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE => {
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                let sid = unsafe { PSID(&raw const (*ace).SidStart as *mut c_void) };
                if !trustee_sid_is_trusted(sid, caller_ok)? {
                    return Ok(true);
                }
            }
            // Compound, object, and callback-object allow-ACEs move the
            // SID off the plain-ACE offset, so the trustee cannot be
            // inspected — a rights-bearing allow-ACE that cannot be
            // proven narrow fails toward "untrusted access possible".
            ACCESS_ALLOWED_COMPOUND_ACE_TYPE
            | ACCESS_ALLOWED_OBJECT_ACE_TYPE
            | ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE => return Ok(true),
            _ => {}
        }
    }
    Ok(false)
}

/// `GetSecurityInfo`-based variant of [`dacl_grants_untrusted`] on an
/// *open* handle — the DACL inspected is the pinned object's own, not
/// whatever the path happens to name when the caller gets to it.
#[cfg(windows)]
fn handle_dacl_grants_untrusted(file: &fs::File, rights: u32, caller_ok: bool) -> io::Result<bool> {
    use std::os::windows::io::AsRawHandle;

    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows::Win32::Security::{ACL, DACL_SECURITY_INFORMATION};

    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd = windows::Win32::Security::PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        GetSecurityInfo(
            HANDLE(file.as_raw_handle()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut dacl),
            None,
            Some(&mut sd),
        )
    }
    .ok()
    .map_err(|e| io::Error::other(format!("GetSecurityInfo: {e}")))?;
    let _sd_guard = SdGuard(sd.0);
    dacl_has_untrusted_grant(dacl, rights, caller_ok)
}

/// Generic access bits present in a mask. File objects normally receive
/// mapped DACLs from the security object write path (`0x1200a9`-style for
/// `GRGX`), but the security descriptor protocol does not require every
/// resource manager to canonicalize bits already present in an ACE.
#[cfg(windows)]
fn file_generic_bits() -> u32 {
    use windows::Win32::Foundation::{GENERIC_ALL, GENERIC_EXECUTE, GENERIC_READ, GENERIC_WRITE};

    GENERIC_ALL.0 | GENERIC_READ.0 | GENERIC_WRITE.0 | GENERIC_EXECUTE.0
}

/// Positive Allow evidence uses only explicit object-specific and standard
/// rights. Raw generic bits in a stored ACE have resource-manager-dependent
/// semantics and are not reliable proof that a file open will succeed. A
/// normalized file-object ACE stores the mapped file-specific form instead,
/// so this exclusion does not discard ordinary `GR`/`GX` grants.
#[cfg(windows)]
fn file_positive_allow_mask(mask: u32) -> u32 {
    mask & !file_generic_bits()
}

/// Map generic file access bits to the file-specific bits they would cover.
/// This is used only for deny subtraction, where treating a retained raw
/// generic mask as effective is conservative; it is not positive proof.
#[cfg(windows)]
fn file_generic_mapped_mask(mask: u32) -> u32 {
    use windows::Win32::Foundation::{GENERIC_ALL, GENERIC_EXECUTE, GENERIC_READ, GENERIC_WRITE};
    use windows::Win32::Storage::FileSystem::{
        FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    };

    let mut mapped = mask & !file_generic_bits();
    if mask & GENERIC_ALL.0 != 0 {
        mapped |= FILE_ALL_ACCESS.0;
    }
    if mask & GENERIC_READ.0 != 0 {
        mapped |= FILE_GENERIC_READ.0;
    }
    if mask & GENERIC_WRITE.0 != 0 {
        mapped |= FILE_GENERIC_WRITE.0;
    }
    if mask & GENERIC_EXECUTE.0 != 0 {
        mapped |= FILE_GENERIC_EXECUTE.0;
    }
    mapped
}

/// Whether a validated SID belongs to the application-package authority
/// (`S-1-15-*`: package, capability, and well-known package-group SIDs).
/// A deny aimed anywhere in that authority can intersect the eventual
/// AppContainer token, so a positive package-access proof must not ignore
/// it merely because it is not exactly `ALL_APPLICATION_PACKAGES`.
#[cfg(windows)]
fn sid_is_app_package_authority(sid: windows::Win32::Security::PSID) -> bool {
    use windows::Win32::Security::GetSidIdentifierAuthority;

    const SECURITY_APP_PACKAGE_AUTHORITY: [u8; 6] = [0, 0, 0, 0, 0, 15];
    // SAFETY: callers validate the SID with IsValidSid before this query.
    // The returned pointer names the fixed six-byte authority inside that
    // same valid SID allocation.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let authority = GetSidIdentifierAuthority(sid);
        !authority.is_null() && (*authority).Value == SECURITY_APP_PACKAGE_AUTHORITY
    }
}

#[cfg(windows)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ApplicationPackageDenyScope {
    AllPackageAuthority,
    ExactPackageOnly,
}

#[cfg(windows)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ApplicationPackageRightsByDenyScope {
    pub(crate) all_package_authority: u32,
    pub(crate) exact_package_only: u32,
}

/// A conservative lower bound of the file-object rights a DACL grants to
/// `ALL_APPLICATION_PACKAGES` itself. Group expansion is intentionally
/// absent: regular AppContainer tokens cannot rely on `Users` or
/// `Everyone` membership for this proof, and package/runtime DACLs name
/// the package SID directly (including through inheritance). Conditional
/// allow ACEs never count because their token-time predicate cannot be
/// evaluated here. In `AllPackageAuthority` scope, deny ACEs directed at
/// the package SID or anywhere in the application-package authority mask
/// every still-ungranted bit in ACE order: the scan does not yet know
/// which package/capability SIDs the eventual token carries, and assuming
/// a conditional deny is false would be the unsafe direction for a
/// positive proof.
#[cfg(windows)]
pub(super) fn dacl_all_application_packages_rights_with_deny_scope(
    dacl: *mut windows::Win32::Security::ACL,
    deny_scope: ApplicationPackageDenyScope,
) -> io::Result<u32> {
    use std::ffi::c_void;

    use windows::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_INHERITED_OBJECT_TYPE_PRESENT, ACE_OBJECT_TYPE_PRESENT,
        ACL_SIZE_INFORMATION, AclSizeInformation, CreateWellKnownSid, EqualSid, GetAce,
        GetAclInformation, IsValidSid, PSID, WinBuiltinAnyPackageSid,
    };
    use windows::Win32::Storage::FileSystem::FILE_ALL_ACCESS;

    const ACCESS_DENIED_ACE_TYPE: u8 = 0x01;
    const ACCESS_DENIED_OBJECT_ACE_TYPE: u8 = 0x06;
    const ACCESS_DENIED_CALLBACK_ACE_TYPE: u8 = 0x0a;
    const ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE: u8 = 0x0c;

    if dacl.is_null() {
        return Ok(FILE_ALL_ACCESS.0);
    }

    // SECURITY_MAX_SID_SIZE; CreateWellKnownSid fills caller memory and
    // does not take ownership of it.
    let mut package_sid_buf = vec![0u8; 68];
    let mut package_sid_size = package_sid_buf.len() as u32;
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        CreateWellKnownSid(
            WinBuiltinAnyPackageSid,
            None,
            Some(PSID(package_sid_buf.as_mut_ptr().cast())),
            &mut package_sid_size,
        )
    }
    .map_err(|e| io::Error::other(format!("CreateWellKnownSid: {e}")))?;
    let package_sid = PSID(package_sid_buf.as_ptr() as *mut c_void);
    let count_package_family_denies =
        matches!(deny_scope, ApplicationPackageDenyScope::AllPackageAuthority);

    let mut info = ACL_SIZE_INFORMATION::default();
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        GetAclInformation(
            dacl,
            &mut info as *mut _ as *mut c_void,
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    }
    .map_err(|e| io::Error::other(format!("GetAclInformation: {e}")))?;

    let mut granted = 0u32;
    let mut denied_before_grant = 0u32;
    let acl_end = dacl.cast::<u8>().wrapping_add(info.AclBytesInUse as usize);
    for index in 0..info.AceCount {
        let mut ace = std::mem::MaybeUninit::<*mut c_void>::uninit();
        // SAFETY: GetAce initializes its output pointer on success; the `?`
        // returns before `assume_init` when the API reports an error.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ace = unsafe {
            GetAce(dacl, index, ace.as_mut_ptr())
                .map_err(|e| io::Error::other(format!("GetAce: {e}")))?;
            ace.assume_init()
        };
        let ace_start = ace.cast::<u8>();
        // GetAce's contract places the ACE inside `dacl`'s buffer. An
        // unreadable or truncated ACE is not proof of access; report the
        // malformed shape rather than guessing from adjacent bytes.
        if ace.is_null()
            || ace_start < dacl.cast::<u8>()
            || ace_start.wrapping_add(size_of::<windows::Win32::Security::ACE_HEADER>()) > acl_end
        {
            return Err(io::Error::other("invalid ACE boundary"));
        }
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let header = unsafe {
            ace.cast::<windows::Win32::Security::ACE_HEADER>()
                .read_unaligned()
        };
        let ace_end = ace_start.wrapping_add(header.AceSize as usize);
        if (header.AceSize as usize) < size_of::<windows::Win32::Security::ACE_HEADER>()
            || ace_end > acl_end
        {
            return Err(io::Error::other("invalid ACE length"));
        }
        if header.AceFlags & INHERIT_ONLY_ACE != 0 {
            continue;
        }

        enum AceEffect {
            Allow(u32),
            Deny(u32),
            ConditionalAllow,
            ConditionalDeny(u32),
            UnknownAllow,
            Other,
        }

        let declared_sid_len = |sid: PSID| -> usize {
            // SAFETY: callers first prove that the fixed eight-byte SID
            // header is inside the containing ACE; this reads only the
            // subauthority count byte from that header.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let sub_authorities = unsafe { sid.0.cast::<u8>().add(1).read() } as usize;
            8 + sub_authorities * 4
        };

        let simple_effect =
            |effect: fn(u32) -> AceEffect, package_family_deny: bool| -> io::Result<AceEffect> {
                if (header.AceSize as usize) < size_of::<ACCESS_ALLOWED_ACE>() {
                    return Err(io::Error::other("truncated simple ACE"));
                }
                // SAFETY: the boundary check above covers the fixed simple-ACE
                // layout. The variable-length SID is not read until its fixed
                // header and declared length have both been bounded by this ACE.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                let (mask, sid) = unsafe {
                    (
                        ace_start.add(4).cast::<u32>().read_unaligned(),
                        PSID(ace_start.add(8) as *mut c_void),
                    )
                };
                if (header.AceSize as usize) < 8 + 8 {
                    return Err(io::Error::other("truncated simple ACE trustee"));
                }
                let sid_len = declared_sid_len(sid);
                if sid_len > (header.AceSize as usize) - 8 {
                    return Err(io::Error::other("ACE trustee escapes its ACE"));
                }
                // SAFETY: the declared variable SID length was checked against
                // the containing ACE before validation or comparison reads it.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                if !unsafe { IsValidSid(sid) }.as_bool() {
                    return Err(io::Error::other("invalid ACE trustee SID"));
                }
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                let exact_package = unsafe { EqualSid(sid, package_sid) }.is_ok();
                if exact_package
                    || (package_family_deny
                        && count_package_family_denies
                        && sid_is_app_package_authority(sid))
                {
                    Ok(effect(mask))
                } else {
                    Ok(AceEffect::Other)
                }
            };
        let object_effect =
            |effect: fn(u32) -> AceEffect, package_family_deny: bool| -> io::Result<AceEffect> {
                // Object ACEs are variable-layout: Header and Mask are followed
                // by Flags, then only the object-type GUIDs whose presence bits
                // are set, then the trustee SID. Reading the nominal C struct's
                // SidStart field would trust a fixed offset that is wrong for the
                // common no-GUID and one-GUID forms.
                const OBJECT_FIXED_LEN: usize = 12;
                if (header.AceSize as usize) < OBJECT_FIXED_LEN {
                    return Err(io::Error::other("truncated object ACE"));
                }
                // SAFETY: the boundary check above covers Header, Mask, and
                // Flags. All offsets are derived from the ACE's own bounded
                // length before the trustee pointer is formed.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                let (mask, flags) = unsafe {
                    (
                        ace_start.add(4).cast::<u32>().read_unaligned(),
                        ace_start.add(8).cast::<u32>().read_unaligned(),
                    )
                };
                let known_object_flags =
                    ACE_OBJECT_TYPE_PRESENT.0 | ACE_INHERITED_OBJECT_TYPE_PRESENT.0;
                if flags & !known_object_flags != 0 {
                    return Err(io::Error::other("unknown object ACE flags"));
                }
                let mut sid_offset = OBJECT_FIXED_LEN;
                if flags & ACE_OBJECT_TYPE_PRESENT.0 != 0 {
                    sid_offset += 16;
                }
                if flags & ACE_INHERITED_OBJECT_TYPE_PRESENT.0 != 0 {
                    sid_offset += 16;
                }
                if sid_offset.checked_add(8).is_none_or(|end| {
                    end > header.AceSize as usize || ace_start.wrapping_add(end) > acl_end
                }) {
                    return Err(io::Error::other("truncated object ACE trustee"));
                }
                // SAFETY: the fixed eight-byte SID header is inside this ACE,
                // so forming the pointer cannot leave the containing allocation.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                let sid = unsafe { PSID(ace_start.add(sid_offset) as *mut c_void) };
                let sid_len = declared_sid_len(sid);
                if sid_len > (header.AceSize as usize) - sid_offset {
                    return Err(io::Error::other("object ACE trustee escapes its ACE"));
                }
                // SAFETY: the declared variable SID length was checked against
                // the containing ACE before validation or comparison reads it.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                if !unsafe { IsValidSid(sid) }.as_bool() {
                    return Err(io::Error::other("invalid object ACE trustee SID"));
                }
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                let exact_package = unsafe { EqualSid(sid, package_sid) }.is_ok();
                if exact_package
                    || (package_family_deny
                        && count_package_family_denies
                        && sid_is_app_package_authority(sid))
                {
                    Ok(effect(mask))
                } else {
                    Ok(AceEffect::Other)
                }
            };

        let effect = match header.AceType {
            ACCESS_ALLOWED_ACE_TYPE => simple_effect(AceEffect::Allow, false)?,
            ACCESS_DENIED_ACE_TYPE => simple_effect(AceEffect::Deny, true)?,
            ACCESS_ALLOWED_CALLBACK_ACE_TYPE => {
                simple_effect(|_| AceEffect::ConditionalAllow, false)?
            }
            ACCESS_DENIED_CALLBACK_ACE_TYPE => simple_effect(AceEffect::ConditionalDeny, true)?,
            // Object-specific allow ACEs depend on object-type GUID
            // semantics this file-object proof does not model. They never
            // count as positive access evidence. Deny forms are still
            // parsed and applied when their trustee is the package SID —
            // ignoring one could overstate access.
            ACCESS_ALLOWED_OBJECT_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE => {
                AceEffect::UnknownAllow
            }
            ACCESS_DENIED_OBJECT_ACE_TYPE => object_effect(AceEffect::Deny, true)?,
            ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE => {
                object_effect(AceEffect::ConditionalDeny, true)?
            }
            // Compound allows embed an additional server SID before the
            // client trustee. They are vanishingly rare on file DACLs and
            // cannot be read through either simple layout; ignoring the
            // allow is the conservative direction for a positive proof.
            ACCESS_ALLOWED_COMPOUND_ACE_TYPE => AceEffect::UnknownAllow,
            // Audit/alarm ACEs do not belong in a DACL. Treat every
            // unrecognized shape as unproven rather than risk ignoring a
            // future access-denying ACE form.
            _ => return Err(io::Error::other("unknown DACL ACE type")),
        };
        match effect {
            AceEffect::Allow(mask) => {
                granted |= file_positive_allow_mask(mask) & !denied_before_grant;
            }
            AceEffect::Deny(mask) | AceEffect::ConditionalDeny(mask) => {
                denied_before_grant |= file_generic_mapped_mask(mask) & !granted;
            }
            // A conditional or uninspectable allow is not static proof.
            AceEffect::ConditionalAllow | AceEffect::UnknownAllow | AceEffect::Other => {}
        }
    }
    Ok(granted)
}

/// Positive proof of the file-object access `ALL APPLICATION PACKAGES`
/// receives from the DACL of an already open object. This is deliberately
/// not a complete token-access simulation: the launch-time AppContainer
/// token also carries the profile SID and capability SIDs, while this
/// query asks only what the well-known package group itself is granted.
/// Nor does it evaluate the ordinary user/group half of the AppContainer
/// access intersection. The result is therefore useful only as one half of
/// a conservative static lower bound; the suspended-token open remains the
/// authoritative pre-resume check.
///
/// The DACL is evaluated locally ACE-by-ACE rather than through
/// `GetEffectiveRightsFromAclW`: that API enumerates group memberships and
/// can spend hundreds of milliseconds per object on a domain-joined host,
/// which multiplies a protected runtime scan into minutes.
#[cfg(windows)]
pub(crate) fn handle_all_application_packages_rights(file: &fs::File) -> io::Result<u32> {
    with_handle_security_dacl(file, |dacl| {
        dacl_all_application_packages_rights_with_deny_scope(
            dacl,
            ApplicationPackageDenyScope::AllPackageAuthority,
        )
    })
}

#[cfg(windows)]
fn with_handle_security_dacl<T>(
    file: &fs::File,
    evaluate: impl FnOnce(*mut windows::Win32::Security::ACL) -> io::Result<T>,
) -> io::Result<T> {
    use std::os::windows::io::AsRawHandle;

    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows::Win32::Security::{ACL, DACL_SECURITY_INFORMATION};

    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd = windows::Win32::Security::PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    // SAFETY: the handle is borrowed only for the query. The returned
    // security descriptor is owned by this call and released by SdGuard
    // after the DACL-dependent evaluation completes.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        GetSecurityInfo(
            HANDLE(file.as_raw_handle()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut dacl),
            None,
            Some(&mut sd),
        )
    }
    .ok()
    .map_err(|e| io::Error::other(format!("GetSecurityInfo: {e}")))?;
    let _sd_guard = SdGuard(sd.0);
    evaluate(dacl)
}

#[cfg(windows)]
pub(crate) fn handle_all_application_packages_rights_by_deny_scope(
    file: &fs::File,
) -> io::Result<ApplicationPackageRightsByDenyScope> {
    with_handle_security_dacl(file, |dacl| {
        let all_package_authority = dacl_all_application_packages_rights_with_deny_scope(
            dacl,
            ApplicationPackageDenyScope::AllPackageAuthority,
        )?;
        let exact_package_only = dacl_all_application_packages_rights_with_deny_scope(
            dacl,
            ApplicationPackageDenyScope::ExactPackageOnly,
        )?;
        Ok(ApplicationPackageRightsByDenyScope {
            all_package_authority,
            exact_package_only,
        })
    })
}

/// Walk `dir`'s DACL for allow-ACEs that hand an untrusted trustee the
/// rights needed to *replace* a child entry — delete/delete-child or
/// ACL/ownership control. Add-only rights (FILE_ADD_FILE,
/// FILE_ADD_SUBDIRECTORY, FILE_APPEND_DATA) are deliberately absent:
/// they let a principal plant a sibling, not retarget an existing
/// component, and drive roots grant them to Authenticated Users —
/// counting them would refuse every path on the volume.
/// The rights mask [`dacl_grants_replace_rights`] checks on a
/// directory: the rights needed to *replace* a child entry —
/// delete/delete-child or ACL/ownership control. Add-only rights
/// (FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_APPEND_DATA) are
/// deliberately absent: they let a principal plant a sibling, not
/// retarget an existing component, and drive roots grant them to
/// Authenticated Users — counting them would refuse every path on the
/// volume.
#[cfg(windows)]
pub(crate) fn dir_replace_rights() -> u32 {
    use windows::Win32::Foundation::{GENERIC_ALL, GENERIC_WRITE};
    use windows::Win32::Storage::FileSystem::{DELETE, FILE_DELETE_CHILD, WRITE_DAC, WRITE_OWNER};

    DELETE.0 | FILE_DELETE_CHILD.0 | WRITE_DAC.0 | WRITE_OWNER.0 | GENERIC_WRITE.0 | GENERIC_ALL.0
}

#[cfg(windows)]
pub(crate) fn dacl_grants_replace_rights(dir: &Path, caller_ok: bool) -> io::Result<bool> {
    dacl_grants_untrusted(dir, dir_replace_rights(), caller_ok)
}

/// True when `dir`'s DACL hands an untrusted trustee the rights to
/// replace a child entry — exposed for the driver-validation walk in
/// `trusted_path`, which applies the same check to every ancestor of a
/// candidate executable. `caller_ok` selects the trust class: driver
/// resolution under administrator-only provenance passes `false` so a
/// grant to the invoking user counts as replaceable too.
#[cfg(windows)]
pub(crate) fn dir_dacl_grants_replace_rights(dir: &Path, caller_ok: bool) -> io::Result<bool> {
    dacl_grants_replace_rights(dir, caller_ok)
}

/// The rights mask [`dacl_grants_content_write`] checks on a
/// directory: unlike [`dir_replace_rights`], this is for directories whose
/// *contents* must stay operator-controlled, so add-only rights count as
/// write access too. FILE_WRITE_DATA/FILE_APPEND_DATA are the object-mask
/// aliases for FILE_ADD_FILE/FILE_ADD_SUBDIRECTORY on directories;
/// attribute/EA writes, delete/delete-child, ACL control, and the generic
/// write masks are included as write authority over the directory.
#[cfg(windows)]
pub(crate) fn dir_content_write_rights() -> u32 {
    use windows::Win32::Foundation::{GENERIC_ALL, GENERIC_WRITE};
    use windows::Win32::Storage::FileSystem::{
        DELETE, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
        FILE_WRITE_EA, WRITE_DAC, WRITE_OWNER,
    };

    DELETE.0
        | FILE_WRITE_DATA.0
        | FILE_APPEND_DATA.0
        | FILE_WRITE_EA.0
        | FILE_WRITE_ATTRIBUTES.0
        | FILE_DELETE_CHILD.0
        | WRITE_DAC.0
        | WRITE_OWNER.0
        | GENERIC_WRITE.0
        | GENERIC_ALL.0
}

/// True when `dir`'s DACL hands an untrusted trustee any write authority
/// over the directory or the entries created directly in it. This is
/// deliberately stricter than [`dir_dacl_grants_replace_rights`], which is
/// only the ancestor replacement gate: a content-addressed cache entry
/// must reject add-only grants as well as replacement rights.
#[cfg(windows)]
pub(crate) fn dacl_grants_content_write(dir: &Path, caller_ok: bool) -> io::Result<bool> {
    dacl_grants_untrusted(dir, dir_content_write_rights(), caller_ok)
}

/// The rights mask [`dacl_grants_file_write`] and its handle variant
/// check: an untrusted trustee holding any of these on an *executable*
/// can rewrite or replace the image itself — FILE_WRITE_DATA/APPEND
/// cover content mutation, DELETE covers remove-and-recreate, and
/// WRITE_DAC/WRITE_OWNER hand over the file's own protection.
#[cfg(windows)]
pub(crate) fn file_write_rights() -> u32 {
    use windows::Win32::Foundation::{GENERIC_ALL, GENERIC_WRITE};
    use windows::Win32::Storage::FileSystem::{
        DELETE, FILE_APPEND_DATA, FILE_WRITE_DATA, WRITE_DAC, WRITE_OWNER,
    };

    DELETE.0
        | FILE_WRITE_DATA.0
        | FILE_APPEND_DATA.0
        | WRITE_DAC.0
        | WRITE_OWNER.0
        | GENERIC_WRITE.0
        | GENERIC_ALL.0
}

/// File-leaf variant of [`dacl_grants_replace_rights`]. Used by
/// `trusted_path`'s driver validation on the resolved leaf (ancestors
/// take the directory mask).
#[cfg(windows)]
pub(crate) fn dacl_grants_file_write(path: &Path, caller_ok: bool) -> io::Result<bool> {
    dacl_grants_untrusted(path, file_write_rights(), caller_ok)
}

/// [`dacl_grants_file_write`] on an open handle — the pinned object's
/// own DACL, bound to the object rather than the path spelling.
#[cfg(windows)]
pub(crate) fn handle_dacl_grants_file_write(file: &fs::File, caller_ok: bool) -> io::Result<bool> {
    handle_dacl_grants_untrusted(file, file_write_rights(), caller_ok)
}

/// [`dacl_grants_replace_rights`] on an open directory handle — the
/// pinned object's own DACL, bound to the object rather than the path
/// spelling a later namespace swap could retarget.
#[cfg(windows)]
pub(crate) fn handle_dacl_grants_replace_rights(
    file: &fs::File,
    caller_ok: bool,
) -> io::Result<bool> {
    handle_dacl_grants_untrusted(file, dir_replace_rights(), caller_ok)
}

/// The owner SID the process token reports for the current user —
/// the buffer keeps the TOKEN_USER allocation alive; read the SID
/// pointer from it at the call site.
#[cfg(windows)]
pub(crate) fn process_user_sid() -> io::Result<Vec<usize>> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TokenUser};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let os_err = |e: windows::core::Error| io::Error::other(e.to_string());
    let mut token = windows::Win32::Foundation::HANDLE::default();
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.map_err(os_err)?;
    let result = (|| {
        let mut need = 0u32;
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut need) };
        let mut user = vec![0usize; (need as usize).div_ceil(size_of::<usize>())];
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                Some(user.as_mut_ptr().cast()),
                need,
                &mut need,
            )
        }
        .map_err(os_err)?;
        Ok(user)
    })();
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let _ = CloseHandle(token);
    }
    result
}

/// True when `sid` names a principal allowed to own a security-boundary
/// object: an administrative principal always; the current user only
/// when `caller_ok` (it already controls the account's own files). Any
/// *other* owner is a foreign principal that retains implicit control
/// (WRITE_DAC) over the object.
#[cfg(windows)]
fn owner_sid_is_trusted(sid: windows::Win32::Security::PSID, caller_ok: bool) -> io::Result<bool> {
    if sid_is_admin_principal(sid) {
        return Ok(true);
    }
    if caller_ok {
        return sid_is_current_user(sid);
    }
    Ok(false)
}

/// Owner check on an *open* handle (`GetSecurityInfo` — no path
/// re-resolution): true when the object's owner SID is a trusted
/// principal per [`owner_sid_is_trusted`]. The audit sink applies this
/// to refuse an existing sink a foreign user still controls; driver
/// binding passes `caller_ok = false` so a caller-owned executable is
/// not administrator provenance.
#[cfg(windows)]
pub(crate) fn handle_owner_is_trusted(file: &fs::File, caller_ok: bool) -> io::Result<bool> {
    use std::os::windows::io::AsRawHandle;

    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows::Win32::Security::{OWNER_SECURITY_INFORMATION, PSID};

    let mut owner = PSID(std::ptr::null_mut());
    let mut sd = windows::Win32::Security::PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        GetSecurityInfo(
            HANDLE(file.as_raw_handle()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut sd),
        )
    }
    .ok()
    .map_err(|e| io::Error::other(format!("GetSecurityInfo: {e}")))?;
    let _sd_guard = SdGuard(sd.0);
    if owner.0.is_null() {
        return Ok(false);
    }
    owner_sid_is_trusted(owner, caller_ok)
}

/// Validation-time owner check for a path whose caller does not already
/// hold a handle. The helper opens the object once with `READ_CONTROL` and
/// then evaluates the owner on that open handle, so the query supports
/// extended-length paths and cannot be re-resolved inside a name-based
/// security API.
#[cfg(windows)]
pub(crate) fn path_owner_is_trusted(path: &Path, caller_ok: bool) -> io::Result<bool> {
    use windows::Win32::Storage::FileSystem::READ_CONTROL;

    let object = open_security_object(path, READ_CONTROL.0)?;
    handle_owner_is_trusted(&object, caller_ok)
}

/// Windows: every existing ancestor of `path` must be a real directory
/// — a symlink/junction/mount point in the chain would redirect opens
/// outside the operator's tree. Missing components are skipped (a
/// not-yet-created level cannot redirect). This is the fast pre-check;
/// the *authoritative* proof is `opened_at_literal_path` on the final
/// handle, which the ancestor walk alone can never provide because the
/// path can be swapped between the two.
#[cfg(windows)]
pub(crate) fn require_no_reparse_ancestors(path: &Path) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    for anc in path.ancestors().skip(1) {
        match fs::symlink_metadata(anc) {
            Ok(m) if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("ancestor '{}' is a reparse point", anc.display()),
                ));
            }
            Ok(m) if !m.is_dir() => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("ancestor '{}' is not a directory", anc.display()),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Windows: the *literal* normalized spelling of `path` — absolute
/// (cwd-joined), `.`/`..` resolved lexically, `\\?\` verbatim prefix
/// stripped. Comparing [`real_path_of`]'s answer against this spelling
/// proves the open traversed no junction/symlink: any reparse point in
/// the chain would have redirected the handle's final path.
#[cfg(windows)]
pub(crate) fn literal_normalized_path(path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let spelled = crate::pathutil::lexical_normalize_path(&joined).unwrap_or(joined);
    on_disk_component_names(&spelled)
}

/// Convert an absolute local or UNC path to a verbatim spelling without
/// normalizing its components. Unlike an ordinary object open — and
/// unlike `GetFullPathNameW` — this preserves intermediate trailing-space
/// and multi-dot directory names exactly so parent enumeration sees the
/// same object ordered resolution would traverse.
#[cfg(windows)]
fn verbatim_preserving_absolute_path(path: &Path) -> Option<PathBuf> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};

    if !path.is_absolute() {
        return None;
    }
    const SEP: u16 = b'\\' as u16;
    const ALT_SEP: u16 = b'/' as u16;
    const QUERY: u16 = b'?' as u16;
    const COLON: u16 = b':' as u16;
    let wide = path
        .as_os_str()
        .encode_wide()
        .map(|c| if c == ALT_SEP { SEP } else { c })
        .collect::<Vec<_>>();
    if wide.starts_with(&[SEP, SEP, QUERY, SEP]) || wide.starts_with(&[SEP, QUERY, QUERY, SEP]) {
        return Some(PathBuf::from(std::ffi::OsString::from_wide(&wide)));
    }
    let mut out = Vec::new();
    if wide.len() >= 3 && wide[1] == COLON && wide[2] == SEP {
        out.extend([SEP, SEP, QUERY, SEP]);
        out.extend_from_slice(&wide);
    } else if wide.starts_with(&[SEP, SEP]) {
        out.extend([
            SEP,
            SEP,
            QUERY,
            SEP,
            b'U' as u16,
            b'N' as u16,
            b'C' as u16,
            SEP,
        ]);
        out.extend_from_slice(&wide[2..]);
    } else {
        return None;
    }
    Some(PathBuf::from(std::ffi::OsString::from_wide(&out)))
}

#[cfg(windows)]
fn utf16_field_text(field: &[u16]) -> Option<String> {
    let end = field.iter().position(|&c| c == 0).unwrap_or(field.len());
    (end != 0).then(|| String::from_utf16_lossy(&field[..end]))
}

#[cfg(windows)]
type ParentEntryAliases = std::collections::HashMap<String, String>;

/// The lookup key Windows parent enumeration must answer, or `None`
/// when the spelling can never be a single directory entry. Wildcard
/// characters are not literal entry names in this query API and are
/// treated as absent rather than allowed to widen the enumeration.
#[cfg(windows)]
fn on_disk_lookup_key(name: &std::ffi::OsStr) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;

    const WILDCARDS: [u16; 5] = [
        b'*' as u16,
        b'?' as u16,
        b'<' as u16,
        b'>' as u16,
        b'"' as u16,
    ];
    if name.encode_wide().any(|c| WILDCARDS.contains(&c)) {
        return None;
    }
    let wanted = name.to_string_lossy().to_lowercase();
    (!wanted.is_empty()).then_some(wanted)
}

/// Enumerate every long-name and 8.3-alternate key in `parent` once.
/// Completing the enumeration is what makes a later miss meaningful: a
/// partial scan cannot distinguish "absent" from "not reached yet", and
/// a mid-scan error makes the whole parent unproven rather than partially
/// authoritative.
#[cfg(windows)]
fn enumerate_parent_entry_aliases(parent: &Path) -> io::Result<ParentEntryAliases> {
    use windows::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES, ERROR_PATH_NOT_FOUND,
    };
    use windows::Win32::Storage::FileSystem::{FindFirstFileW, FindNextFileW, WIN32_FIND_DATAW};
    use windows::core::HSTRING;

    let Some(verbatim_parent) = verbatim_preserving_absolute_path(parent) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "parent '{}' cannot be converted to an absolute verbatim enumeration path",
                parent.display()
            ),
        ));
    };
    let pattern = verbatim_parent.join("*");
    let mut data = WIN32_FIND_DATAW::default();
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let handle = match unsafe { FindFirstFileW(&HSTRING::from(pattern.as_os_str()), &mut data) } {
        Ok(handle) => handle,
        Err(e)
            if e.code() == ERROR_FILE_NOT_FOUND.to_hresult()
                || e.code() == ERROR_PATH_NOT_FOUND.to_hresult() =>
        {
            return match std::fs::metadata(parent) {
                // The usual not-found meanings are an empty existing
                // directory or a missing ancestor; both mean there is no
                // existing alias to fold. If the supposed parent exists
                // but is not a directory, however, the spelling cannot be
                // interpreted as an absent directory entry — report the
                // component as unproven rather than silently unchecked.
                Ok(meta) if meta.is_dir() => Ok(ParentEntryAliases::new()),
                Ok(_) => Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    format!(
                        "parent '{}' is not a directory while proving its on-disk entries",
                        parent.display()
                    ),
                )),
                Err(_) => Ok(ParentEntryAliases::new()),
            };
        }
        Err(e) => {
            return Err(io::Error::other(format!(
                "cannot enumerate '{}' to prove its on-disk entries: {e}",
                parent.display()
            )));
        }
    };
    let _guard = FindGuard(handle);
    let mut entries = ParentEntryAliases::new();
    loop {
        if let Some(long) = utf16_field_text(&data.cFileName) {
            entries
                .entry(long.to_lowercase())
                .or_insert_with(|| long.clone());
            if let Some(alternate) = utf16_field_text(&data.cAlternateFileName) {
                entries
                    .entry(alternate.to_lowercase())
                    .or_insert_with(|| long.clone());
            }
        }
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        match unsafe { FindNextFileW(handle, &mut data) } {
            Ok(()) => {}
            Err(e) if e.code() == ERROR_NO_MORE_FILES.to_hresult() => return Ok(entries),
            Err(e) => {
                return Err(io::Error::other(format!(
                    "cannot finish enumerating '{}' to prove its on-disk entries: {e}",
                    parent.display()
                )));
            }
        }
    }
}

/// Per-invocation parent-enumerator cache. The map is keyed by parent
/// directory and stores either the completed alias table or the
/// enumeration error, so repeated misses remain misses while errors stay
/// distinct and fail closed. The cache is deliberately just a value owned
/// by one comparison/resolution operation — there is no static or
/// cross-launch state that could carry a stale directory snapshot into a
/// later launch.
#[cfg(windows)]
#[derive(Default)]
pub(crate) struct OnDiskEntryLookupCache {
    parents: std::collections::HashMap<PathBuf, Result<std::rc::Rc<ParentEntryAliases>, String>>,
}

#[cfg(windows)]
impl OnDiskEntryLookupCache {
    pub(crate) fn lookup(
        &mut self,
        parent: &Path,
        name: &std::ffi::OsStr,
    ) -> io::Result<Option<String>> {
        let Some(wanted) = on_disk_lookup_key(name) else {
            return Ok(None);
        };
        // Key by the same verbatim spelling the enumeration itself uses:
        // plain and canonical `\\?\` spellings of one parent then share
        // the completed scan inside this operation, while component bytes
        // (including literal trailing-space names) stay distinct.
        let key = verbatim_preserving_absolute_path(parent).unwrap_or_else(|| parent.to_path_buf());
        if !self.parents.contains_key(&key) {
            let entries = enumerate_parent_entry_aliases(parent)
                .map(std::rc::Rc::new)
                .map_err(|e| e.to_string());
            self.parents.insert(key.clone(), entries);
        }
        match self.parents.get(&key) {
            Some(Ok(entries)) => Ok(entries.get(&wanted).cloned()),
            Some(Err(error)) => Err(io::Error::other(format!(
                "cannot enumerate '{}' to prove the on-disk name of '{}': {error}",
                parent.display(),
                name.to_string_lossy()
            ))),
            None => unreachable!("the parent entry was inserted before lookup"),
        }
    }
}

/// Resolve `name` inside `parent` to the exact on-disk long entry name,
/// accepting either the long name or its 8.3 alternate name. The parent
/// is enumerated through a verbatim spelling: exact-path `FindFirstFileW`
/// would treat the queried component as the final component and fold
/// trailing spaces/multi-dot suffixes that are literal when the component
/// is intermediate in the caller's path. `parent` must already be the
/// normalized absolute directory spelling used by the caller. `Ok(None)`
/// means the entry is absent (or cannot have an alias because the parent
/// itself is absent); an enumeration error is `Err`, so security
/// comparisons can treat an unproven component as a conflict instead of
/// silently keeping the unchecked spelling.
#[cfg(windows)]
pub(crate) fn on_disk_entry_name_in_parent(
    parent: &Path,
    name: &std::ffi::OsStr,
) -> io::Result<Option<String>> {
    let Some(wanted) = on_disk_lookup_key(name) else {
        return Ok(None);
    };
    let entries = enumerate_parent_entry_aliases(parent)?;
    Ok(entries.get(&wanted).cloned())
}

/// Windows: fold each existing component of `path` to its on-disk
/// directory-entry name — the same names a `FILE_NAME_NORMALIZED`
/// handle path reports — so an 8.3 (`RUNNER~1`) or case-only variant
/// of the spelled chain still compares equal to the open handle's
/// real path. Parent enumeration keeps literal intermediate trailing
/// space/multi-dot names intact while a final component receives the
/// Win32 normalization an ordinary open applies. A junction keeps its
/// own directory-entry name here while the handle path shows the
/// reparse target, preserving the substitution proof. Components that
/// do not resolve (absent leaf, remote share, wildcard-shaped spelling)
/// keep their normalized spelling.
#[cfg(windows)]
fn on_disk_component_names(path: &Path) -> PathBuf {
    use std::path::Component;

    let verbatim = windows_verbatim_path(path);
    let components = path.components().collect::<Vec<_>>();
    let expand_existing = !components
        .iter()
        .any(|component| matches!(component, Component::ParentDir));
    let last_index = components.len().saturating_sub(1);
    let mut out = PathBuf::new();
    for (index, component) in components.into_iter().enumerate() {
        match component {
            Component::Normal(name) => {
                let normalized = if verbatim {
                    name.to_os_string()
                } else {
                    windows_trimmed_component(name, index == last_index)
                };
                if normalized.is_empty() {
                    continue;
                }
                out.push(&normalized);
                if expand_existing {
                    // Query the parent dir for this entry's on-disk
                    // name; a miss keeps the normalized component.
                    if let Some(parent) = out.parent().map(Path::to_path_buf)
                        && let Ok(Some(on_disk)) =
                            on_disk_entry_name_in_parent(&parent, &normalized)
                    {
                        out.set_file_name(on_disk);
                    }
                }
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Windows: true when the open `file`'s real path equals the literal
/// normalized spelling of `path` — i.e. opening `path` traversed no
/// junction/reparse substitution. Compared case-insensitively with
/// `\\?\`-prefix normalization, matching `FILE_NAME_NORMALIZED`'s
/// on-disk casing.
#[cfg(windows)]
pub(crate) fn opened_at_literal_path(file: &fs::File, path: &Path) -> io::Result<bool> {
    let real = real_path_of(file)?;
    let expected = literal_normalized_path(path);
    let strip = |p: &Path| -> String {
        let s = p.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            format!(r"\\{rest}")
        } else {
            s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
        }
    };
    Ok(crate::pathutil::paths_equal(
        &strip(&real),
        &strip(&expected),
    ))
}

//! macOS extended-ACL inspection for the filesystem trust checks. The
//! `libc` crate does not expose Darwin's ACL or membership translation
//! entry points, so the small boundary used here stays local to this
//! platform module.

use std::ffi::{CString, c_char, c_int, c_uint, c_void};
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

const ACL_TYPE_EXTENDED: c_uint = 0x0000_0100;
const ACL_FIRST_ENTRY: c_int = 0;
const ACL_NEXT_ENTRY: c_int = -1;
const ACL_EXTENDED_ALLOW: c_uint = 1;
const ACL_EXTENDED_DENY: c_uint = 2;
const ACL_ENTRY_ONLY_INHERIT: c_int = 1 << 8;

const ACL_READ_DATA: u64 = 1 << 1;
const ACL_EXECUTE: u64 = 1 << 3;
const ACL_READ_ATTRIBUTES: u64 = 1 << 7;
const ACL_READ_EXTATTRIBUTES: u64 = 1 << 9;
const ACL_READ_SECURITY: u64 = 1 << 11;
const ACL_SYNCHRONIZE: u64 = 1 << 20;
const ACL_NON_WRITE_MASK: u64 = ACL_READ_DATA
    | ACL_EXECUTE
    | ACL_READ_ATTRIBUTES
    | ACL_READ_EXTATTRIBUTES
    | ACL_READ_SECURITY
    | ACL_SYNCHRONIZE;

type AclT = *mut c_void;
type AclEntryT = *mut c_void;
type AclFlagsetT = *mut c_void;

unsafe extern "C" {
    fn acl_get_link_np(path: *const c_char, acl_type: c_uint) -> AclT;
    fn acl_get_entry(acl: AclT, entry_id: c_int, entry: *mut AclEntryT) -> c_int;
    fn acl_get_tag_type(entry: AclEntryT, tag_type: *mut c_uint) -> c_int;
    fn acl_get_permset_mask_np(entry: AclEntryT, mask: *mut u64) -> c_int;
    fn acl_get_flagset_np(obj: *mut c_void, flagset: *mut AclFlagsetT) -> c_int;
    fn acl_get_flag_np(flagset: AclFlagsetT, flag: c_int) -> c_int;
    fn acl_get_qualifier(entry: AclEntryT) -> *mut c_void;
    fn acl_free(object: *mut c_void) -> c_int;
    fn mbr_uid_to_uuid(uid: libc::uid_t, uuid: *mut u8) -> c_int;
}

struct AclGuard(AclT);

impl Drop for AclGuard {
    fn drop(&mut self) {
        if self.0.is_null() {
            return;
        }
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let result = unsafe { acl_free(self.0) };
        debug_assert_eq!(result, 0);
    }
}

fn last_error(operation: &str, path: &Path) -> io::Error {
    let error = io::Error::last_os_error();
    io::Error::other(format!("{operation} '{}': {error}", path.display()))
}

fn extended_acl(path: &Path) -> io::Result<Option<AclGuard>> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path '{}' contains NUL", path.display()),
        )
    })?;
    // `acl_get_link_np` differs from `acl_get_file` only at a final
    // symlink: it reads the link object's own ACL. XNU authorizes unlink
    // against that vnode's DELETE ACE before the parent directory's
    // DELETE_CHILD ACE, so following the link here would validate the
    // wrong object.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let acl = unsafe { acl_get_link_np(c_path.as_ptr(), ACL_TYPE_EXTENDED) };
    if !acl.is_null() {
        return Ok(Some(AclGuard(acl)));
    }
    let error = io::Error::last_os_error();
    // Darwin uses ENOENT both for a missing path and for an existing object
    // with no extended ACL; confirming the object avoids conflating the two.
    if error.raw_os_error() == Some(libc::ENOENT) && fs::symlink_metadata(path).is_ok() {
        return Ok(None);
    }
    Err(last_error("acl_get_link_np", path))
}

fn free_qualifier(qualifier: *mut c_void, path: &Path) -> io::Result<()> {
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { acl_free(qualifier) } != 0 {
        return Err(last_error("acl_free qualifier", path));
    }
    Ok(())
}

fn uuid_for_uid(uid: libc::uid_t, path: &Path) -> io::Result<[u8; 16]> {
    let mut uuid = [0u8; 16];
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let result = unsafe { mbr_uid_to_uuid(uid, uuid.as_mut_ptr()) };
    if result != 0 {
        let error = io::Error::from_raw_os_error(result);
        return Err(io::Error::other(format!(
            "mbr_uid_to_uuid for uid {uid} while inspecting '{}': {error}",
            path.display()
        )));
    }
    Ok(uuid)
}

fn entry_trustee_is_trusted_user(
    entry: AclEntryT,
    euid: libc::uid_t,
    path: &Path,
) -> io::Result<bool> {
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let qualifier = unsafe { acl_get_qualifier(entry) };
    if qualifier.is_null() {
        return Err(last_error("acl_get_qualifier", path));
    }
    let mut uuid = [0u8; 16];
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        ptr::copy_nonoverlapping(qualifier.cast::<u8>(), uuid.as_mut_ptr(), uuid.len());
    }
    free_qualifier(qualifier, path)?;

    if uuid == uuid_for_uid(0, path)? {
        return Ok(true);
    }
    Ok(euid != 0 && uuid == uuid_for_uid(euid, path)?)
}

fn entry_is_inherit_only(entry: AclEntryT, path: &Path) -> io::Result<bool> {
    let mut flagset: AclFlagsetT = ptr::null_mut();
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { acl_get_flagset_np(entry, &mut flagset) } != 0 {
        return Err(last_error("acl_get_flagset_np", path));
    }
    if flagset.is_null() {
        return Err(io::Error::other(format!(
            "acl_get_flagset_np returned a null flagset for '{}'",
            path.display()
        )));
    }
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    match unsafe { acl_get_flag_np(flagset, ACL_ENTRY_ONLY_INHERIT) } {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(last_error("acl_get_flag_np", path)),
    }
}

/// True when an allow entry carries any permission bit in `relevant` —
/// deny entries never widen access, and unknown tags fail closed as
/// errors. The bit test runs before the trustee lookup so a deny or a
/// grant of irrelevant rights alone cannot force the (fallible) owner
/// translation.
fn entry_grants_relevant(
    entry: AclEntryT,
    euid: libc::uid_t,
    path: &Path,
    untrusted_only: bool,
    relevant: u64,
) -> io::Result<bool> {
    let mut tag: c_uint = 0;
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { acl_get_tag_type(entry, &mut tag) } != 0 {
        return Err(last_error("acl_get_tag_type", path));
    }
    if tag == ACL_EXTENDED_DENY {
        return Ok(false);
    }
    if tag != ACL_EXTENDED_ALLOW {
        return Err(io::Error::other(format!(
            "unsupported ACL entry tag {tag} on '{}'",
            path.display()
        )));
    }
    if entry_is_inherit_only(entry, path)? {
        return Ok(false);
    }

    let mut mask: u64 = 0;
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { acl_get_permset_mask_np(entry, &mut mask) } != 0 {
        return Err(last_error("acl_get_permset_mask_np", path));
    }
    if mask & relevant == 0 {
        return Ok(false);
    }
    if !untrusted_only {
        return Ok(true);
    }
    Ok(!entry_trustee_is_trusted_user(entry, euid, path)?)
}

fn acl_grants_masked_impl(
    path: &Path,
    trusted_uid: libc::uid_t,
    untrusted_only: bool,
    relevant: u64,
) -> io::Result<bool> {
    let Some(acl) = extended_acl(path)? else {
        return Ok(false);
    };
    let mut entry_id = ACL_FIRST_ENTRY;
    loop {
        let mut entry: AclEntryT = ptr::null_mut();
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let result = unsafe { acl_get_entry(acl.0, entry_id, &mut entry) };
        if result != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINVAL) {
                break;
            }
            return Err(last_error("acl_get_entry", path));
        }
        if entry.is_null() {
            return Err(io::Error::other(format!(
                "acl_get_entry returned a null entry for '{}'",
                path.display()
            )));
        }
        if entry_grants_relevant(entry, trusted_uid, path, untrusted_only, relevant)? {
            return Ok(true);
        }
        entry_id = ACL_NEXT_ENTRY;
    }
    Ok(false)
}

fn acl_grants_masked(path: &Path, untrusted_only: bool, relevant: u64) -> io::Result<bool> {
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let euid = unsafe { libc::geteuid() };
    acl_grants_masked_impl(path, euid, untrusted_only, relevant)
}

pub(crate) fn path_acl_grants_write(path: &Path) -> io::Result<bool> {
    acl_grants_masked(path, false, !ACL_NON_WRITE_MASK)
}

pub(crate) fn path_acl_grants_untrusted_write(path: &Path) -> io::Result<bool> {
    acl_grants_masked(path, true, !ACL_NON_WRITE_MASK)
}

/// True when an extended ACL grants write or control authority to any
/// trustee other than uid 0. Unlike the generic caller-aware check, the
/// invoking user is not trusted here: policy provenance must separate the
/// operator from a workload that runs under that same uid.
pub(crate) fn path_acl_grants_nonroot_write(path: &Path) -> io::Result<bool> {
    acl_grants_masked_impl(path, 0, true, !ACL_NON_WRITE_MASK)
}

/// True when the ACL grants an untrusted trustee *any* object access —
/// read/list/search, write/control, or an unknown bit (fail-closed).
/// The only bit excluded is `ACL_SYNCHRONIZE`, which mediates no object
/// access. Owner-only directories must use this rather than the write
/// check alone: macOS evaluates an allow ACE before the mode bits, so a
/// read or list grant overrides `0700` and silently breaks the
/// confidentiality boundary the mode was supposed to enforce.
pub(crate) fn path_acl_grants_untrusted_access(path: &Path) -> io::Result<bool> {
    acl_grants_masked(path, true, !ACL_SYNCHRONIZE)
}

//! DACL shape inspection and object-local ACE update helpers.

use super::super::acl::*;
use super::super::capabilities::*;
use super::super::*;
use super::acl_object_identity;

pub(super) const WRITE_DAC_ACCESS: u32 = 0x0004_0000;

pub(in crate::warden::windows_profile) fn file_stored_access_mask(mask: u32) -> u32 {
    use windows::Win32::Storage::FileSystem::{
        FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    };
    let mut stored = mask & !(GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE);
    if mask & GENERIC_READ != 0 {
        stored |= FILE_GENERIC_READ.0;
    }
    if mask & GENERIC_WRITE != 0 {
        stored |= FILE_GENERIC_WRITE.0;
    }
    if mask & GENERIC_EXECUTE != 0 {
        stored |= FILE_GENERIC_EXECUTE.0;
    }
    stored
}

/// Whether a validated DACL already carries a simple allow ACE for `sid`
/// covering every right in `mask` — and, when `requires_inheritance` is set,
/// the inheritance flags a descendant copy must carry. A present ACE missing
/// rights is not "already applied": the copy must be rewritten rather than
/// skipped, or the grant would silently cover less than the scan proved.
pub(super) fn stored_dacl_covers_grant(
    stored: &StoredDacl,
    sid: PSID,
    mask: u32,
    requires_inheritance: bool,
    is_dir: bool,
) -> Result<bool, String> {
    if stored.dacl.is_null() {
        return Ok(false);
    }
    let validated = validate_acl(stored.dacl)?;
    let mut covered_mask = 0;
    for index in 0..validated.count() {
        let ace = validated.ace(index)?;
        if !ace_names_sid(ace, sid) {
            continue;
        }
        // SAFETY: ace_names_sid accepted the simple ACCESS_ALLOWED layout.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let (flags, ace_mask) = unsafe {
            let header = ace.as_ptr() as *const ACE_HEADER;
            let allowed = ace.as_ptr() as *const ACCESS_ALLOWED_ACE;
            (
                (*header).AceFlags,
                std::ptr::addr_of!((*allowed).Mask).read_unaligned(),
            )
        };
        let effective_on_object = flags & windows::Win32::Security::INHERIT_ONLY_ACE.0 as u8 == 0;
        let inheritance_ok = !requires_inheritance || ace_has_required_inheritance(flags, is_dir);
        if effective_on_object && inheritance_ok {
            covered_mask |= file_stored_access_mask(ace_mask);
        }
    }
    let required_mask = file_stored_access_mask(mask);
    Ok(covered_mask & required_mask == required_mask)
}

pub(super) fn stored_dacl_covers_collapsed_grant(
    stored: &StoredDacl,
    sid: PSID,
    mask: u32,
    is_dir: bool,
) -> Result<bool, String> {
    if stored.dacl.is_null() {
        return Ok(false);
    }
    let read_mask = mask & !GENERIC_EXECUTE & !FILE_TRAVERSE;
    let execute_mask = mask & (GENERIC_EXECUTE | FILE_TRAVERSE);
    let required_read = file_stored_access_mask(read_mask);
    let required_execute = file_stored_access_mask(execute_mask);
    let mut file_covers_all = false;
    let mut read_shape = false;
    let mut execute_shape = required_execute == 0;
    let mut split_read_effective = false;
    let mut split_read_inherited = false;
    let mut split_execute_effective = false;
    let mut split_execute_inherited = false;
    let validated = validate_acl(stored.dacl)?;
    for index in 0..validated.count() {
        let ace = validated.ace(index)?;
        if !ace_names_sid(ace, sid) {
            continue;
        }
        // SAFETY: ace_names_sid accepted the simple ACCESS_ALLOWED layout.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let (flags, ace_mask) = unsafe {
            let header = ace.as_ptr() as *const ACE_HEADER;
            let allowed = ace.as_ptr() as *const ACCESS_ALLOWED_ACE;
            (
                (*header).AceFlags,
                std::ptr::addr_of!((*allowed).Mask).read_unaligned(),
            )
        };
        let ace_mask = file_stored_access_mask(ace_mask);
        let inherited = flags & windows::Win32::Security::INHERITED_ACE.0 as u8 != 0;
        let effective = flags & windows::Win32::Security::INHERIT_ONLY_ACE.0 as u8 == 0;
        let propagates = flags & windows::Win32::Security::NO_PROPAGATE_INHERIT_ACE.0 as u8 == 0;
        let object_inherit = flags & windows::Win32::Security::OBJECT_INHERIT_ACE.0 as u8 != 0;
        let container_inherit =
            flags & windows::Win32::Security::CONTAINER_INHERIT_ACE.0 as u8 != 0;
        if !is_dir {
            file_covers_all |= effective
                && propagates
                && ace_mask & required_read == required_read
                && ace_mask & required_execute == required_execute;
            continue;
        }
        let read_rights =
            ace_mask & required_read == required_read && ace_mask & FILE_TRAVERSE == 0;
        let execute_rights = ace_mask & required_execute == required_execute;
        if inherited {
            split_read_effective |= effective && read_rights;
            split_execute_effective |= effective && execute_rights;
            if propagates {
                split_read_inherited |= object_inherit && container_inherit && read_rights;
                split_execute_inherited |= !object_inherit && container_inherit && execute_rights;
            }
        }
        if !effective || !propagates {
            continue;
        }
        // The collapsed directory grant contributes exactly two shapes: a
        // file-and-container inheritable read ACE that must not carry execute,
        // and a container-only execute ACE. Either shape may carry additional
        // rights, but no pair of unrelated ACEs may combine into coverage.
        if object_inherit && container_inherit && read_rights {
            read_shape = true;
        }
        if !object_inherit && container_inherit && execute_rights {
            execute_shape = true;
        }
    }
    if !is_dir {
        return Ok(file_covers_all);
    }
    Ok(
        (read_shape || (split_read_effective && split_read_inherited))
            && (execute_shape || (split_execute_effective && split_execute_inherited)),
    )
}

/// Upgrade an inspected object to a writable handle for exactly the objects
/// that need a DACL change. Prefer `ReOpenFile`, which reopens the SAME
/// object without path re-resolution. That upgrade is not universal, though:
/// on directories whose inherited DACL relies on the owner's implicit
/// WRITE_DAC rather than an explicit allow ACE, Windows can refuse the
/// re-opened handle even though a fresh object open succeeds. Fall back to
/// the same path-based no-follow open used by the protected-subtree repair;
/// every caller immediately compares the reopened object's identity with the
/// scanned object before mutating it, so a path swap cannot redirect the
/// write onto a different object.
pub(super) fn reopen_for_write(file: &std::fs::File, path: &Path) -> Result<std::fs::File, String> {
    use std::os::windows::io::FromRawHandle;
    use windows::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, ReOpenFile,
    };
    // SAFETY: `file` is a live handle to the object being mutated; the
    // returned handle is owned and closed here. Reopening binds the same
    // object — there is no pathname to swap.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let handle = unsafe {
        ReOpenFile(
            HANDLE(file.as_raw_handle() as _),
            WRITE_DAC_ACCESS | 0x0002_0000, // WRITE_DAC | READ_CONTROL
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        )
    };
    if let Ok(handle) = handle
        && !handle.is_invalid()
    {
        // Safety: the successful ReOpenFile returned an owned handle, and
        // wrapping it in File transfers ownership so Drop closes it exactly once.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        return Ok(unsafe { std::fs::File::from_raw_handle(handle.0 as _) });
    }
    open_acl_object(path, false, true)
        .map_err(|e| format!("reopen {} for WRITE_DAC: {e}", path.display()))
}

/// Boundary — children created AFTER the grant pass: they receive the
/// inheritable copy through Windows' own inheritance at creation time and are
/// never pinned, so one moved out of the root independently of every
/// propagation-time directory before teardown is outside every cleanup view
/// (the pins track only propagation-time objects). This residual is
/// structural: Windows offers no retroactive move tracking, and hooking
/// filesystem notifications for the grant's lifetime is out of scope for a
/// launch-time grant. The exposure window is bounded by the workload's own
/// lifetime — teardown sweeps everything still inside the root or beneath a
/// pinned directory that moved with it, and the ACE itself grants only this
/// profile's already-deleted AppContainer SID.
///
/// Inspect the stored DACL shape that controls subtree reachability. The
/// returned booleans are `(descend, names_sid)`. A protected directory that
/// was already protected at propagation time is a boundary Windows never
/// crossed, so neither mutation nor verification may demand a listing of it.
/// Two pieces of evidence distinguish one protected only AFTER propagation:
/// the propagation-time pin set contains the directory, or its stored DACL
/// itself carries this profile's ACE (the shape a post-grant child can
/// inherit before protection is enabled). Either evidence requires descent:
/// objects below it may carry copies even when they were created after the
/// original propagation pass and therefore have no pin of their own.
pub(super) fn tree_dacl_reachability(
    path: &Path,
    file: &std::fs::File,
    stored: &StoredDacl,
    sid: PSID,
    propagation_pins: &std::collections::HashSet<(u64, u64)>,
    shared_propagation_evidence: Option<&std::collections::HashSet<(u64, u64)>>,
) -> Result<(bool, bool), String> {
    let names_sid = stored_dacl_names_sid(stored, sid)?;
    if !stored.state.protected || !file.metadata().map_err(|e| e.to_string())?.is_dir() {
        return Ok((true, names_sid));
    }
    let identity = acl_object_identity(file).ok_or_else(|| {
        format!(
            "identify protected subtree {}: GetFileInformationByHandle failed",
            path.display()
        )
    })?;
    let propagation_crossed = names_sid
        || propagation_pins.contains(&identity)
        || shared_propagation_evidence.is_some_and(|evidence| evidence.contains(&identity));
    Ok((propagation_crossed, names_sid))
}

pub(super) fn remove_retained_ace_raw_handle(
    path: &Path,
    write_handle: HANDLE,
    sid: PSID,
) -> Result<(), String> {
    let current = read_stored_dacl(write_handle)
        .map_err(|e| format!("reread stored DACL of {}: {e}", path.display()))?;
    if current.dacl.is_null() || !stored_dacl_names_sid(&current, sid)? {
        return Ok(());
    }
    let mut acl = ordered_acl_copy(current.dacl, Some(sid), None)?;
    write_object_dacl(write_handle, acl.as_mut_ptr() as *mut ACL, current.state)
        .map_err(|e| format!("remove inherited ACE {}: {e}", path.display()))?;
    let verified = read_stored_dacl(write_handle)
        .map_err(|e| format!("verify removed ACE {}: {e}", path.display()))?;
    if stored_dacl_names_sid(&verified, sid)? {
        return Err(format!(
            "{} retains the AppContainer ACE after object-local removal",
            path.display()
        ));
    }
    Ok(())
}

pub(super) fn remove_retained_ace_write_handle(
    path: &Path,
    writable: &std::fs::File,
    sid: PSID,
) -> Result<(), String> {
    remove_retained_ace_raw_handle(path, HANDLE(writable.as_raw_handle() as _), sid)
}

pub(super) fn remove_retained_ace_object_local(
    path: &Path,
    file: &std::fs::File,
    sid: PSID,
) -> Result<(), String> {
    let identity = acl_object_identity(file)
        .ok_or_else(|| format!("identify retained ACE {}: failed", path.display()))?;
    let writable = reopen_for_write(file, path)?;
    if acl_object_identity(&writable) != Some(identity) {
        return Err(format!(
            "object changed while reopening retained ACE {}",
            path.display()
        ));
    }
    remove_retained_ace_write_handle(path, &writable, sid)
}

/// Whether a stored non-NULL DACL contains a simple allow ACE for `sid`.
/// Object-specific and callback ACEs are not decoded as grants, matching
/// the root revoke copy's preservation rule.
pub(in crate::warden::windows_profile) fn stored_dacl_names_sid(
    stored: &StoredDacl,
    sid: PSID,
) -> Result<bool, String> {
    if stored.dacl.is_null() {
        return Ok(false);
    }
    // `stored` owns the descriptor while its ACE pointers are inspected;
    // every ACE pointer comes from GetAce's own index walk.
    let validated = validate_acl(stored.dacl)?;
    (0..validated.count()).try_fold(false, |found, index| {
        let ace = validated.ace(index)?;
        Ok::<_, String>(found || ace_names_sid(ace, sid))
    })
}

#[cfg(test)]
mod tests {
    use super::super::super::acl::ace_has_required_inheritance;

    #[test]
    fn inherit_only_copies_do_not_prove_object_local_coverage() {
        let inheritable = windows::Win32::Security::INHERITED_ACE.0 as u8
            | windows::Win32::Security::OBJECT_INHERIT_ACE.0 as u8
            | windows::Win32::Security::CONTAINER_INHERIT_ACE.0 as u8;
        assert!(ace_has_required_inheritance(inheritable, true));
        assert!(!ace_has_required_inheritance(
            inheritable | windows::Win32::Security::INHERIT_ONLY_ACE.0 as u8,
            true
        ));
    }
}

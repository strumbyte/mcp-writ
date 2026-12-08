//! Tree-wide ACL propagation and post-grant verification.

use super::acl::*;
use super::capabilities::*;
use super::*;

/// `(volume serial, file index)` of an open handle — the stable object
/// identity that survives path renames.
pub(super) struct RetainedGrantResourceAccount {
    base: usize,
    pins: usize,
}

impl RetainedGrantResourceAccount {
    pub(super) fn new(base: usize, pins: usize) -> Self {
        Self { base, pins }
    }

    fn has_pin_capacity(&self) -> bool {
        self.base.saturating_add(self.pins).saturating_add(1) <= MAX_RETAINED_GRANT_RESOURCES
    }

    fn try_reserve_pin(&mut self) -> Result<(), String> {
        if !self.has_pin_capacity() {
            return Err(format!(
                "protected descendants exceed the per-launch retained-grant resource bound of {MAX_RETAINED_GRANT_RESOURCES}"
            ));
        }
        self.pins += 1;
        Ok(())
    }

    fn release_pins(&mut self, count: usize) {
        self.pins = self.pins.saturating_sub(count);
    }
}

pub(super) fn acl_object_identity(file: &std::fs::File) -> Option<(u64, u64)> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // Safety: `info` is a live, correctly-sized out-buffer.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle() as _), &mut info) }.ok()?;
    let index = ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64;
    Some((info.dwVolumeSerialNumber as u64, index))
}

/// Whether this handle is a directory the handle-relative tree walker can
/// actually descend. Directory reparse points are ACL objects but not
/// recursive cleanup roots: the walker deliberately never crosses them.
pub(super) fn file_is_non_reparse_directory(file: &std::fs::File) -> Result<bool, String> {
    use std::os::windows::fs::MetadataExt;
    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    let md = file.metadata().map_err(|e| e.to_string())?;
    Ok(md.is_dir() && md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0)
}

/// Remove every simple allow ACE naming `sid` from `grant`'s *current*
/// DACL while preserving the order of every unrelated ACE. Unlike
/// whole-snapshot DACL restore, a concurrent launch's grant and unrelated
/// ACL edits survive teardown.
/// The object's identity is re-verified first: a handle whose identity
/// changed is left untouched (and reported) rather than mutated.
pub(super) fn revoke_granted_aces(
    grant: &mut GrantedObject,
    sid: PSID,
    _lock: &AclObjectLock,
    coverage: Option<&mut std::collections::HashSet<(u64, u64)>>,
    resources: &mut RetainedGrantResourceAccount,
) -> Result<(), String> {
    let now = acl_object_identity(&grant.file)
        .ok_or_else(|| "GetFileInformationByHandle failed".to_string())?;
    if now != grant.identity {
        return Err(format!(
            "identity changed {:?} -> {:?}",
            grant.identity, now
        ));
    }
    let handle = HANDLE(grant.file.as_raw_handle() as _);

    let stored = read_stored_dacl(handle)?;
    if !stored.dacl.is_null() {
        // The stored protection and auto-inheritance bits travel with the
        // rewrite, so the object keeps the DACL state it had. Descendant
        // copies were written object-locally (never by the transitive
        // SetSecurityInfo pass), so the revoke is object-local too: no
        // unrelated ACE anywhere in the tree is rewritten in either direction.
        let mut acl = ordered_acl_copy(stored.dacl, Some(sid), None)?;
        write_object_dacl(handle, acl.as_mut_ptr() as *mut ACL, stored.state)?;
    }
    if !grant.propagates {
        return Ok(());
    }
    let result = revoke_propagated_aces_and_tree(grant, sid, coverage, resources);
    // A failure can leave earlier pins complete even though the whole revoke
    // did not finish. Reclaim those verified slots on the error path too so
    // the next retry does not spend its bounded capacity on finished work.
    compact_complete_propagated_pins(grant, resources);
    result
}

fn adopt_dirty_evidence_pins(
    grant: &mut GrantedObject,
    sid: PSID,
    resources: &mut RetainedGrantResourceAccount,
) -> Result<(), String> {
    let evidence: Vec<_> = grant.propagation_evidence.iter().copied().collect();
    for identity in evidence {
        if identity == grant.identity
            || grant.propagated.iter().any(|obj| obj.identity == identity)
            || !resources.has_pin_capacity()
        {
            continue;
        }
        let readonly_access = 0x0002_0000 | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY;
        let readonly = super::recovery::open_propagated_identity(grant, identity, readonly_access)
            .map_err(|e| format!("reopen protected boundary {identity:?} read-only: {e}"))?;
        let Some(readonly) = readonly else {
            continue;
        };
        if !file_is_non_reparse_directory(&readonly)? {
            continue;
        }
        let stored = read_stored_dacl(HANDLE(readonly.as_raw_handle() as _))?;
        let dirty = !stored.dacl.is_null() && stored_dacl_names_sid(&stored, sid)?;
        let inside_root = match (
            crate::fspriv::real_path_of(&grant.file),
            crate::fspriv::real_path_of(&readonly),
        ) {
            (Ok(root), Ok(object)) => object.starts_with(root),
            _ => false,
        };
        // In-place evidence is still reachable through the ordinary root
        // sweep. A moved-out boundary is reachable only through its identity;
        // prove it read-only first so an already-clean subtree does not cost a
        // writable pin. A dirty boundary or subtree continues through the
        // writable path below.
        if inside_root && !dirty {
            continue;
        }
        if !dirty {
            let propagation_pins: std::collections::HashSet<(u64, u64)> = grant
                .propagated
                .iter()
                .map(|obj| obj.identity)
                .chain(grant.propagation_evidence.iter().copied())
                .collect();
            if verify_tree_retained_aces(
                &readonly,
                sid,
                &propagation_pins,
                grant.recovery_shared_evidence.as_deref(),
                None,
            )
            .is_ok()
            {
                continue;
            }
        }
        drop(readonly);
        let write_access =
            WRITE_DAC_ACCESS | 0x0002_0000 | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY;
        let writable = super::recovery::open_propagated_identity(grant, identity, write_access)
            .map_err(|e| format!("reopen protected boundary {identity:?} for write: {e}"))?;
        let Some(writable) = writable else {
            continue;
        };
        let path = crate::fspriv::real_path_of(&writable).map_err(|e| e.to_string())?;
        resources.try_reserve_pin()?;
        grant.propagated.push(PropagatedObject {
            file: writable,
            identity,
            path,
            recursive: true,
            complete: false,
        });
    }
    Ok(())
}

fn revoke_propagated_aces_and_tree(
    grant: &mut GrantedObject,
    sid: PSID,
    coverage: Option<&mut std::collections::HashSet<(u64, u64)>>,
    resources: &mut RetainedGrantResourceAccount,
) -> Result<(), String> {
    compact_complete_propagated_pins(grant, resources);
    adopt_dirty_evidence_pins(grant, sid, resources)?;
    // Pinned descendants first: their handles follow same-volume renames,
    // including moves out of the original root, which a tree walk cannot see.
    for obj in grant.propagated.iter_mut().rev() {
        let now = acl_object_identity(&obj.file)
            .ok_or_else(|| format!("identify propagated object {}: failed", obj.path.display()))?;
        if now != obj.identity {
            return Err(format!(
                "propagated object identity changed {:?} -> {:?}",
                obj.identity, now
            ));
        }
        let recursive_dir = file_is_non_reparse_directory(&obj.file)?;
        if !recursive_dir {
            let handle = HANDLE(obj.file.as_raw_handle() as _);
            let stored = read_stored_dacl(handle)?;
            if !stored.dacl.is_null() {
                let mut acl = ordered_acl_copy(stored.dacl, Some(sid), None)?;
                write_object_dacl(handle, acl.as_mut_ptr() as *mut ACL, stored.state)?;
                let verified = read_stored_dacl(handle)?;
                if stored_dacl_names_sid(&verified, sid)? {
                    return Err(format!(
                        "{} retains the AppContainer ACE after object-local removal",
                        obj.path.display()
                    ));
                }
            }
            // A file or reparse object has no descendant work: once its own
            // write is verified clean the pin can be compacted before tree work.
            obj.complete = true;
        }
    }
    // File pins have no descendant work once their own write succeeds.
    // Reclaim those slots before protected-directory cleanup may need them.
    compact_complete_propagated_pins(grant, resources);
    // Children created after the grant inherit the root ACE automatically
    // and are not pinned. Sweep the tree as it is now and remove those
    // copies object-locally as well.
    remove_tree_aces_object_local(grant, sid, coverage, resources)
}

const WRITE_DAC_ACCESS: u32 = 0x0004_0000;

fn file_stored_access_mask(mask: u32) -> u32 {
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

fn ace_has_required_inheritance(flags: u8, is_dir: bool) -> bool {
    let inherited = flags & windows::Win32::Security::INHERITED_ACE.0 as u8 != 0;
    let directory_inheritance = !is_dir
        || flags
            & (windows::Win32::Security::OBJECT_INHERIT_ACE
                | windows::Win32::Security::CONTAINER_INHERIT_ACE)
                .0 as u8
            == (windows::Win32::Security::OBJECT_INHERIT_ACE
                | windows::Win32::Security::CONTAINER_INHERIT_ACE)
                .0 as u8;
    let propagates_through_children =
        flags & windows::Win32::Security::NO_PROPAGATE_INHERIT_ACE.0 as u8 == 0;
    inherited && directory_inheritance && propagates_through_children
}

/// Whether a validated DACL already carries a simple allow ACE for `sid`
/// covering every right in `mask` — and, when `requires_inheritance` is set,
/// the inheritance flags a descendant copy must carry. A present ACE missing
/// rights is not "already applied": the copy must be rewritten rather than
/// skipped, or the grant would silently cover less than the scan proved.
fn stored_dacl_covers_grant(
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
        let required_mask = file_stored_access_mask(mask);
        let rights_cover = ace_mask & required_mask == required_mask;
        let inheritance_ok = !requires_inheritance || ace_has_required_inheritance(flags, is_dir);
        if rights_cover && inheritance_ok {
            return Ok(true);
        }
    }
    Ok(false)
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
fn reopen_for_write(file: &std::fs::File, path: &Path) -> Result<std::fs::File, String> {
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

/// Copy an inheritable grant onto every propagation-reachable descendant
/// object-locally, appending every NEW object identity to `out` BEFORE the
/// object's DACL is written. `out` is the root grant's retained-pin vector:
/// identities already in it are still inspected and updated on every grant,
/// but are not charged or pinned again when aliases or repeated grants reach
/// the same object. Windows' own propagation pass (`SetSecurityInfo`) is
/// deliberately not used: it rewrites unrelated parent-inherited ACEs on
/// descendants and converts DACL control bits, neither of which a root-only
/// rollback can restore. The object-local copies preserve every unrelated ACE
/// and control bit exactly, and the write-capable pins follow each object
/// across same-volume renames — including moves out of the root, which a
/// revoke-time tree walk cannot see.
///
/// Failure keeps partial progress accountable: pins already appended to `out`
/// stay valid even when this returns `Err`, so teardown owns every copy the
/// partial pass wrote. `resource_base` must already account for the pins
/// initially present in `out`; only newly appended identities count against
/// the retained-resource bound here.
///
/// The scan opens objects read-only first. Every propagation-reachable object
/// is then upgraded through `ReOpenFile` — including an object whose DACL
/// already carries sufficient rights — because cleanup must later be able to
/// remove that ACE without depending on a path reopen. The upgrade binds the
/// same object; the DACL is reread on the writable handle before any write.
/// Protected DACLs are inheritance boundaries: with `reject_protected` the
/// walk fails closed (a collapsed grant promises whole-tree coverage);
/// otherwise the protected subtree is skipped before any NULL-DACL
/// inspection, mirroring what Windows propagation would have reached.
/// Reachable null/absent DACLs always fail: copying into them would replace a
/// shape revoke cannot restore.
pub(super) fn propagate_grant_object_local(
    root_file: &std::fs::File,
    sid: PSID,
    access_mask: u32,
    reject_protected: bool,
    resource_base: usize,
    out: &mut Vec<PropagatedObject>,
) -> Result<(), String> {
    let mut pinned: std::collections::HashSet<(u64, u64)> =
        out.iter().map(|obj| obj.identity).collect();
    let mut added = 0usize;
    walk_tree_objects_impl(root_file, 0, |path, file| {
        let handle = HANDLE(file.as_raw_handle() as _);
        let stored = read_stored_dacl(handle)
            .map_err(|e| format!("read stored DACL of {}: {e}", path.display()))?;
        // Protection delimits the subtree before the DACL shape is judged:
        // propagation cannot reach inside it, so a protected NULL DACL is
        // skipped rather than rewritten. In collapsed mode every protected
        // descendant is still a refusal, and a reachable NULL/absent DACL
        // remains irreversible.
        if stored.state.protected {
            if reject_protected {
                if stored.dacl.is_null() {
                    let kind = if stored.present { "NULL" } else { "absent" };
                    return Err(format!(
                        "{} has a {kind} DACL; an inheritable copy would replace it irreversibly",
                        path.display()
                    ));
                }
                return Err(format!(
                    "{} has SE_DACL_PROTECTED; inheritable coverage cannot reach it",
                    path.display()
                ));
            }
            return Ok(false);
        }
        if stored.dacl.is_null() {
            let kind = if stored.present { "NULL" } else { "absent" };
            return Err(format!(
                "{} has a {kind} DACL; an inheritable copy would replace it irreversibly",
                path.display()
            ));
        }
        let is_dir = file.metadata().map_err(|e| e.to_string())?.is_dir();
        let recursive_dir = file_is_non_reparse_directory(file)?;
        let identity = acl_object_identity(file)
            .ok_or_else(|| format!("identify propagated object {}: failed", path.display()))?;

        // The retained pin is not merely a clone of the read-only scan
        // handle: it must carry WRITE_DAC so a later revoke can remove the
        // ACE even when the object's path or opening rights changed after
        // propagation. Upgrade before deciding that an already-covered
        // object is cheap to retain; an ACE we cannot later remove cannot
        // be accepted as covered.
        let writable = reopen_for_write(file, path)?;
        if acl_object_identity(&writable) != Some(identity) {
            return Err(format!(
                "object changed while reopening {} for the inheritable copy",
                path.display()
            ));
        }
        let write_handle = HANDLE(writable.as_raw_handle() as _);
        let current = read_stored_dacl(write_handle)
            .map_err(|e| format!("reread stored DACL of {}: {e}", path.display()))?;
        if current.dacl.is_null() || current.state.protected {
            return Err(format!(
                "{} changed DACL shape while reopening for the inheritable copy",
                path.display()
            ));
        }
        let covered = stored_dacl_covers_grant(&current, sid, access_mask, true, is_dir)?;

        if !pinned.contains(&identity) {
            // Capacity and the pin come before the write: the object must be
            // tracked before it is mutated, or a failed pass would leave an
            // accountable ACE outside teardown's view. Aliases of an already
            // pinned identity do not consume another retained-resource slot.
            if resource_base + added + 1 > MAX_RETAINED_GRANT_RESOURCES {
                return Err(format!(
                    "propagated descendants exceed the per-launch retained-grant resource bound of {MAX_RETAINED_GRANT_RESOURCES}"
                ));
            }
            out.push(PropagatedObject {
                file: writable
                    .try_clone()
                    .map_err(|e| format!("pin propagated object {}: {e}", path.display()))?,
                identity,
                path: path.to_path_buf(),
                recursive: recursive_dir,
                complete: false,
            });
            pinned.insert(identity);
            added += 1;
        }

        if covered {
            return Ok(true);
        }
        let mut flags = windows::Win32::Security::INHERITED_ACE.0 as u8;
        if is_dir {
            flags |= (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE).0 as u8;
        }
        // Merge with what pre-existing simple inherited copies already
        // carry rather than discarding their rights: a propagated copy
        // rewritten with fewer rights than an earlier grant installed
        // would silently narrow coverage. Explicit ACEs for this SID —
        // which only this profile can have written — are left untouched;
        // only the simple inherited copies being superseded are replaced.
        let mut merged_mask = access_mask;
        let validated = validate_acl(current.dacl)?;
        for index in 0..validated.count() {
            let existing_ace = validated.ace(index)?;
            if !ace_names_sid(existing_ace, sid) {
                continue;
            }
            // SAFETY: ace_names_sid accepted the simple layout.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let (existing_flags, existing_mask) = unsafe {
                let header = existing_ace.as_ptr() as *const ACE_HEADER;
                let allowed = existing_ace.as_ptr() as *const ACCESS_ALLOWED_ACE;
                (
                    (*header).AceFlags,
                    std::ptr::addr_of!((*allowed).Mask).read_unaligned(),
                )
            };
            if existing_flags & windows::Win32::Security::INHERITED_ACE.0 as u8 != 0 {
                merged_mask |= existing_mask;
            }
        }
        let ace = access_allowed_ace_bytes(sid, merged_mask, flags)?;
        let mut acl = ordered_acl_copy_inherited_only(current.dacl, Some(sid), Some(&ace))?;
        write_object_dacl(write_handle, acl.as_mut_ptr() as *mut ACL, current.state)
            .map_err(|e| format!("write inheritable copy {}: {e}", path.display()))?;
        Ok(true)
    })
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
fn tree_dacl_reachability(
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

fn record_descended_directory_coverage(
    coverage: &mut std::collections::HashSet<(u64, u64)>,
    path: &Path,
    file: &std::fs::File,
) -> Result<(), String> {
    use std::os::windows::fs::MetadataExt;

    let md = file.metadata().map_err(|e| e.to_string())?;
    if !md.is_dir()
        || md.file_attributes()
            & windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT.0
            != 0
    {
        return Ok(());
    }
    let identity = acl_object_identity(file).ok_or_else(|| {
        format!(
            "identify recursive cleanup object {}: failed",
            path.display()
        )
    })?;
    coverage.insert(identity);
    Ok(())
}

fn remove_retained_ace_raw_handle(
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

fn remove_retained_ace_write_handle(
    path: &Path,
    writable: &std::fs::File,
    sid: PSID,
) -> Result<(), String> {
    remove_retained_ace_raw_handle(path, HANDLE(writable.as_raw_handle() as _), sid)
}

fn remove_retained_ace_object_local(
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

/// Remove every simple allow ACE naming `sid` from the tree below the grant
/// root as it is now, writing each object locally. The scan is read-first:
/// only objects whose DACL actually carries this profile's ACE are reopened
/// for writing, and the reopen binds the same object. Protected subtrees are
/// not all treated alike: a boundary Windows never propagated into is left
/// unlisted, while a boundary shown to have been reachable at/after grant
/// time is still swept object-locally.
fn retain_recursive_protected(
    grant: &mut GrantedObject,
    path: &Path,
    file: &std::fs::File,
    identity: (u64, u64),
    resources: &mut RetainedGrantResourceAccount,
) -> Result<(), String> {
    compact_complete_propagated_pins(grant, resources);
    // Record the durable identity before either retaining or mutating the
    // boundary. If the bounded pin account is full this identity is the
    // continuation that lets a later retry reopen the child directly, even
    // after finished ancestors have released their writable handles.
    grant.propagation_evidence.insert(identity);
    if let Some(obj) = grant
        .propagated
        .iter_mut()
        .find(|obj| obj.identity == identity)
    {
        obj.recursive = true;
        obj.complete = false;
        return Ok(());
    }
    let writable = reopen_for_write(file, path)?;
    if acl_object_identity(&writable) != Some(identity) {
        return Err(format!(
            "object changed while reopening protected retained ACE {}",
            path.display()
        ));
    }
    // Reserve the launch-wide slot immediately before retaining the pin.
    // The account includes root handles, pins already held by every grant,
    // and the caller's other retained grant resources — not just this one
    // grant's vector.
    resources.try_reserve_pin()?;
    grant.propagated.push(PropagatedObject {
        file: writable,
        identity,
        path: path.to_path_buf(),
        recursive: true,
        complete: false,
    });
    Ok(())
}

fn sweep_retained_aces(
    root_file: &std::fs::File,
    grant: &mut GrantedObject,
    sid: PSID,
    propagation_pins: &std::collections::HashSet<(u64, u64)>,
    shared_propagation_evidence: Option<&std::collections::HashSet<(u64, u64)>>,
    mut coverage: Option<&mut std::collections::HashSet<(u64, u64)>>,
    resources: &mut RetainedGrantResourceAccount,
) -> Result<(), String> {
    let deferred_boundary_removals =
        std::cell::RefCell::new(std::collections::HashMap::<(u64, u64), Option<HANDLE>>::new());
    let deferred_recursive_pin_removals =
        std::cell::RefCell::new(std::collections::HashMap::<(u64, u64), HANDLE>::new());
    walk_tree_objects_impl_with_completion(
        root_file,
        0,
        |path, file| {
            let handle = HANDLE(file.as_raw_handle() as _);
            let stored = read_stored_dacl(handle)
                .map_err(|e| format!("read stored DACL of {}: {e}", path.display()))?;
            let (descend, names_sid) = tree_dacl_reachability(
                path,
                file,
                &stored,
                sid,
                propagation_pins,
                shared_propagation_evidence,
            )?;
            if !descend {
                return Ok(false);
            }
            if stored.dacl.is_null() || !names_sid {
                return Ok(true);
            }
            if stored.state.protected && file_is_non_reparse_directory(file)? {
                let identity = acl_object_identity(file).ok_or_else(|| {
                    format!("identify protected retained ACE {}: failed", path.display())
                })?;
                // Record the boundary before mutation whether or not a pin
                // slot is available. With no free slot, the still-present ACE
                // is itself the durable incomplete-work marker, so the sweep
                // can make bounded progress through the scan handles without
                // adding a retained handle. A pinned boundary uses its retained
                // WRITE_DAC handle for the final marker removal; an unpinned
                // boundary falls back to the scan handle's same-object reopen.
                let already_pinned = grant.propagated.iter().any(|obj| obj.identity == identity);
                if !already_pinned && !resources.has_pin_capacity() {
                    grant.propagation_evidence.insert(identity);
                    deferred_boundary_removals
                        .borrow_mut()
                        .insert(identity, None);
                    return Ok(true);
                }
                let write_handle =
                    if retain_recursive_protected(grant, path, file, identity, resources).is_ok() {
                        grant
                            .propagated
                            .iter()
                            .find(|obj| obj.identity == identity)
                            .map(|obj| HANDLE(obj.file.as_raw_handle() as _))
                    } else {
                        // A writable reopen can fail after the object was scanned.
                        // Keep the ACE as the incomplete-work marker and continue
                        // through the scan handle; completion retries the removal
                        // after descendants and reports that failure then.
                        grant.propagation_evidence.insert(identity);
                        None
                    };
                deferred_boundary_removals
                    .borrow_mut()
                    .insert(identity, write_handle);
                return Ok(true);
            }
            if file_is_non_reparse_directory(file)? {
                let identity = acl_object_identity(file).ok_or_else(|| {
                    format!("identify retained recursive ACE {}: failed", path.display())
                })?;
                if let Some(obj) = grant
                    .propagated
                    .iter()
                    .find(|obj| obj.identity == identity && obj.recursive)
                {
                    deferred_recursive_pin_removals
                        .borrow_mut()
                        .insert(identity, HANDLE(obj.file.as_raw_handle() as _));
                    return Ok(true);
                }
            }
            remove_retained_ace_object_local(path, file, sid)?;
            Ok(true)
        },
        |path, file| {
            if let Some(identity) = acl_object_identity(file) {
                let boundary_handle = deferred_boundary_removals.borrow_mut().remove(&identity);
                if let Some(write_handle) = boundary_handle {
                    // Keep the boundary ACE in place while descendants are
                    // cleaned. If the walk stops early, that ACE remains the
                    // on-disk evidence that propagation crossed this protected
                    // directory; only a completed subtree loses it here.
                    match write_handle {
                        Some(handle) => remove_retained_ace_raw_handle(path, handle, sid)?,
                        None => remove_retained_ace_object_local(path, file, sid)?,
                    }
                } else if let Some(handle) = deferred_recursive_pin_removals
                    .borrow_mut()
                    .remove(&identity)
                {
                    // Directory completion is post-order, so this recursive
                    // root's descendants have already been swept. Removing the
                    // ACE here avoids another fixed-point sweep; an error
                    // returns before coverage is recorded, keeping the pin
                    // incomplete for a retry.
                    remove_retained_ace_raw_handle(path, handle, sid)?;
                }
            }
            if let Some(coverage) = coverage.as_deref_mut() {
                record_descended_directory_coverage(coverage, path, file)?;
            }
            Ok(())
        },
    )
}

#[cfg(test)]
static RECURSIVE_REVOKE_SWEEPS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
pub(super) fn reset_recursive_revoke_sweep_count() {
    RECURSIVE_REVOKE_SWEEPS.store(0, std::sync::atomic::Ordering::SeqCst);
}

#[cfg(test)]
pub(super) fn recursive_revoke_sweep_count() -> usize {
    RECURSIVE_REVOKE_SWEEPS.load(std::sync::atomic::Ordering::SeqCst)
}

fn compact_complete_propagated_pins(
    grant: &mut GrantedObject,
    resources: &mut RetainedGrantResourceAccount,
) {
    for obj in &grant.propagated {
        if obj.complete && obj.recursive {
            grant.propagation_evidence.insert(obj.identity);
        }
    }
    let before = grant.propagated.len();
    grant.propagated.retain(|obj| !obj.complete);
    resources.release_pins(before - grant.propagated.len());
}

fn pin_inside_root(root: &Path, obj: &PropagatedObject) -> bool {
    let Ok(pin) = crate::fspriv::real_path_of(&obj.file) else {
        return false;
    };
    pin.starts_with(root)
}

fn pin_coverage_is_current(grant: &GrantedObject, obj: &PropagatedObject) -> bool {
    // Coverage only proves the subtree state at the instant that walk
    // finished. While the pin remains beneath the grant root, the later
    // root verification walk still sees any object moved into it. Once the
    // pin itself has moved outside that root it needs its own pass: a file
    // moved into the directory after the earlier enumeration cannot be
    // found through the root anymore.
    let Ok(root) = crate::fspriv::real_path_of(&grant.file) else {
        return false;
    };
    pin_inside_root(&root, obj)
}

fn complete_covered_recursive_pins(
    grant: &mut GrantedObject,
    sid: PSID,
    coverage: &std::collections::HashSet<(u64, u64)>,
) {
    let root = crate::fspriv::real_path_of(&grant.file).ok();
    for obj in &mut grant.propagated {
        if !obj.recursive
            || !coverage.contains(&obj.identity)
            || !root
                .as_deref()
                .is_some_and(|root| pin_inside_root(root, obj))
        {
            continue;
        }
        let clean = read_stored_dacl(HANDLE(obj.file.as_raw_handle() as _))
            .and_then(|stored| stored_dacl_names_sid(&stored, sid))
            .is_ok_and(|names_sid| !names_sid);
        if clean {
            obj.complete = true;
        }
    }
}

fn sweep_recursive_pins_fixed_point(
    grant: &mut GrantedObject,
    sid: PSID,
    propagation_pins: &std::collections::HashSet<(u64, u64)>,
    shared_propagation_evidence: Option<&std::collections::HashSet<(u64, u64)>>,
    coverage: &mut std::collections::HashSet<(u64, u64)>,
    resources: &mut RetainedGrantResourceAccount,
) -> Result<(), String> {
    loop {
        complete_covered_recursive_pins(grant, sid, coverage);
        compact_complete_propagated_pins(grant, resources);
        let next = grant
            .propagated
            .iter()
            .find(|obj| obj.recursive && !obj.complete)
            .map(|obj| (obj.identity, obj.file.try_clone(), obj.path.clone()));
        let Some((identity, root_file, path)) = next else {
            // A resource-frontier deferral is recorded as dirty evidence
            // rather than as completed coverage. Once compacting an outer
            // pin opens a slot, adopt that child now instead of rediscovering
            // it through another outer-directory sweep.
            let pin_count = grant.propagated.len();
            adopt_dirty_evidence_pins(grant, sid, resources)?;
            if grant.propagated.len() == pin_count {
                break;
            }
            continue;
        };
        let root_file = root_file
            .map_err(|e| format!("pin recursive protected cleanup {}: {e}", path.display()))?;
        // Sweep descendants first and remove the recursive root's own ACE
        // only after that sweep succeeds. Until then the ACE is durable
        // on-disk evidence that propagation crossed this protected boundary,
        // so an interrupted cleanup can still find the subtree on replay.
        let result = sweep_retained_aces(
            &root_file,
            grant,
            sid,
            propagation_pins,
            shared_propagation_evidence,
            Some(&mut *coverage),
            resources,
        );
        let own_result = if result.is_ok() {
            remove_retained_ace_write_handle(&path, &root_file, sid)
        } else {
            Ok(())
        };
        complete_covered_recursive_pins(grant, sid, coverage);
        if result.is_ok()
            && own_result.is_ok()
            && let Some(obj) = grant
                .propagated
                .iter_mut()
                .find(|obj| obj.identity == identity)
        {
            obj.complete = true;
        }
        compact_complete_propagated_pins(grant, resources);
        result?;
        own_result?;
    }
    Ok(())
}

fn remove_tree_aces_object_local(
    grant: &mut GrantedObject,
    sid: PSID,
    coverage: Option<&mut std::collections::HashSet<(u64, u64)>>,
    resources: &mut RetainedGrantResourceAccount,
) -> Result<(), String> {
    #[cfg(test)]
    RECURSIVE_REVOKE_SWEEPS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let propagation_pins: std::collections::HashSet<(u64, u64)> = grant
        .propagated
        .iter()
        .map(|obj| obj.identity)
        .chain(grant.propagation_evidence.iter().copied())
        .collect();
    let shared_propagation_evidence = grant.recovery_shared_evidence.clone();
    let root_file = grant
        .file
        .try_clone()
        .map_err(|e| format!("pin recursive cleanup root {}: {e}", grant.path.display()))?;
    let mut local_coverage = std::collections::HashSet::new();
    let coverage = match coverage {
        Some(coverage) => coverage,
        None => &mut local_coverage,
    };
    // If the previous attempt stopped exactly at the resource frontier,
    // give the pins it already retained the first opportunity to finish
    // and release slots before the root sweep can meet another protected
    // directory. This ordering prevents a full account from deadlocking
    // before any existing pin is ever processed.
    if !resources.has_pin_capacity() {
        sweep_recursive_pins_fixed_point(
            grant,
            sid,
            &propagation_pins,
            shared_propagation_evidence.as_deref(),
            coverage,
            resources,
        )?;
    }
    let root_result = sweep_retained_aces(
        &root_file,
        grant,
        sid,
        &propagation_pins,
        shared_propagation_evidence.as_deref(),
        Some(&mut *coverage),
        resources,
    );
    // A directory is recorded in coverage only after its enumeration and all
    // descended children complete. Preserve that partial progress even when a
    // later sibling fails: completed pins release their slots before the next
    // retry instead of deadlocking the bounded account at the same frontier.
    complete_covered_recursive_pins(grant, sid, coverage);
    compact_complete_propagated_pins(grant, resources);
    root_result?;
    // Recursive pins can be added by the root sweep and by earlier failed
    // retries. Process the vector to a fixed point: a protected directory
    // inside a moved protected directory is retained before its own ACE is
    // removed, so its subtree remains reachable on the next iteration even
    // when every intermediate directory has left the original root.
    sweep_recursive_pins_fixed_point(
        grant,
        sid,
        &propagation_pins,
        shared_propagation_evidence.as_deref(),
        coverage,
        resources,
    )
}
/// Reopen a tree root for enumeration. When `required_access` is nonzero the
/// open itself is also the launch-token effective-access check for the root.
pub(super) fn open_verification_directory_with_access(
    path: &Path,
    required_access: u32,
) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | required_access)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(path)
}

pub(super) fn next_verification_entry(
    dir: &std::fs::File,
    buffer: &mut [u64],
) -> std::io::Result<Option<std::ffi::OsString>> {
    use std::os::windows::ffi::OsStringExt;
    use windows::Wdk::Storage::FileSystem::{
        FILE_NAMES_INFORMATION, FileNamesInformation, NtQueryDirectoryFile,
    };
    use windows::Win32::Foundation::{RtlNtStatusToDosError, STATUS_NO_MORE_FILES};
    use windows::Win32::System::IO::IO_STATUS_BLOCK;
    loop {
        let mut info = IO_STATUS_BLOCK::default();
        // SAFETY: this synchronous handle owns the enumeration cursor. The
        // aligned buffer outlives the call; its returned name is bounds checked.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let status = NtQueryDirectoryFile(
                HANDLE(dir.as_raw_handle()),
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
                return Err(std::io::Error::from_raw_os_error(
                    RtlNtStatusToDosError(status) as i32,
                ));
            }
            let offset = std::mem::offset_of!(FILE_NAMES_INFORMATION, FileName);
            if info.Information < offset || info.Information > size_of_val(buffer) {
                return Err(std::io::Error::other("incomplete Windows directory entry"));
            }
            let entry = buffer.as_ptr().cast::<FILE_NAMES_INFORMATION>();
            let bytes = (*entry).FileNameLength as usize;
            if bytes == 0 || !bytes.is_multiple_of(2) || bytes > info.Information - offset {
                return Err(std::io::Error::other(
                    "invalid Windows directory entry length",
                ));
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
                return Err(std::io::Error::other(
                    "invalid Windows directory entry name",
                ));
            }
            return Ok(Some(name));
        }
    }
}

/// Open one child relative to its already verified parent handle. When
/// `required_access` is nonzero the open itself is also that child's
/// launch-token effective-access check; no DACL mutation is performed.
pub(super) fn open_verification_entry_with_access(
    dir: &std::fs::File,
    name: &std::ffi::OsStr,
    enumerate: bool,
    required_access: u32,
) -> std::io::Result<std::fs::File> {
    use std::os::windows::{ffi::OsStrExt, io::FromRawHandle};
    use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows::Wdk::Storage::FileSystem::{
        FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, NtOpenFile,
    };
    use windows::Win32::Foundation::{RtlNtStatusToDosError, UNICODE_STRING};
    use windows::Win32::Storage::FileSystem::READ_CONTROL;
    use windows::Win32::System::IO::IO_STATUS_BLOCK;
    let mut units: Vec<u16> = name.encode_wide().collect();
    let len = u16::try_from(units.len() * 2).map_err(std::io::Error::other)?;
    let name = UNICODE_STRING {
        Length: len,
        MaximumLength: len,
        Buffer: windows::core::PWSTR(units.as_mut_ptr()),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: HANDLE(dir.as_raw_handle()),
        ObjectName: &name,
        ..Default::default()
    };
    let mut opened = HANDLE::default();
    // SAFETY: the single name is relative to the live directory; the final
    // reparse point is opened itself. All inputs outlive the native call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let status = NtOpenFile(
            &mut opened,
            READ_CONTROL.0
                | FILE_READ_ATTRIBUTES
                | SYNCHRONIZE
                | if enumerate { FILE_LIST_DIRECTORY } else { 0 }
                | required_access,
            &attributes,
            &mut IO_STATUS_BLOCK::default(),
            (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0,
            FILE_OPEN_REPARSE_POINT.0 | FILE_SYNCHRONOUS_IO_NONALERT.0,
        );
        if !status.is_ok() {
            return Err(std::io::Error::from_raw_os_error(
                RtlNtStatusToDosError(status) as i32,
            ));
        }
        Ok(std::fs::File::from_raw_handle(opened.0))
    }
}

/// Open a directory in a verified tree walk and prove that the opened
/// enumeration handle is the same object as the pinned handle the walk
/// already inspected. The path string is diagnostic only.
pub(super) fn open_tree_directory(
    path: PathBuf,
    file: &std::fs::File,
    opened: std::io::Result<std::fs::File>,
) -> Result<(PathBuf, std::fs::File), String> {
    let dir = opened.map_err(|e| format!("open directory {}: {e}", path.display()))?;
    if acl_object_identity(file).is_none_or(|id| acl_object_identity(&dir) != Some(id)) {
        return Err(format!(
            "directory identity changed during ACL tree walk: {}",
            path.display()
        ));
    }
    Ok((path, dir))
}

/// Walk every descendant of the pinned directory `root_file` using handles
/// relative to their pinned parent. Reparse points are visited as objects
/// and never traversed. `visit` runs once for every opened descendant.
pub(super) fn walk_tree_objects(
    root_file: &std::fs::File,
    mut visit: impl FnMut(&Path, &std::fs::File) -> Result<(), String>,
) -> Result<(), String> {
    walk_tree_objects_impl(root_file, 0, |path, file| visit(path, file).map(|()| true))
}

/// Verify by opening — never by writing — that the impersonated caller can
/// open the root and every currently present descendant for `required_access`.
/// The walk is intentionally re-executed rather than serialized from the
/// grant-time postflight: the grant is recursive, so objects created after
/// the propagation write need the same effective-access check when they are
/// present at launch. Disappeared entries are skipped by the shared walker;
/// replacement objects are opened as the objects they are now. This is a
/// point-in-time pre-resume proof, not subtree stability: Windows has no
/// transaction that can exclude later external ACL edits, the same residual
/// boundary every inheritable policy-directory grant already carries.
pub(super) fn verify_tree_access(
    root_file: &std::fs::File,
    root_dir: &std::fs::File,
    required_access: u32,
) -> Result<(), String> {
    let opened = root_dir.try_clone();
    walk_tree_objects_impl_with_root_open(root_file, opened, required_access, |_, _| Ok(true))
}

/// Windows image dependencies inside a discovery carve. NT ACLs do not
/// carry a Unix-style execute bit, so the scan cannot infer executability
/// from metadata; the dependency surface this backend must preserve is
/// the native image surface (`*.exe` plus DLLs/COM executables). Data
/// files keep the exact-carve read-only semantics and do not require
/// FILE_EXECUTE.
pub(crate) fn requires_execute_for_native_image(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("exe")
                || ext.eq_ignore_ascii_case("dll")
                || ext.eq_ignore_ascii_case("com")
                || ext.eq_ignore_ascii_case("pyd")
                || ext.eq_ignore_ascii_case("node")
                || ext.eq_ignore_ascii_case("ocx")
        })
}

/// Shared handle-relative tree walk. `visit` returns whether a directory
/// should be descended into; the result is ignored for files. Existing
/// callers that need the whole tree map their visitor to `true`.
pub(super) fn walk_tree_objects_impl(
    root_file: &std::fs::File,
    required_access: u32,
    visit: impl FnMut(&Path, &std::fs::File) -> Result<bool, String>,
) -> Result<(), String> {
    let root = crate::fspriv::real_path_of(root_file).map_err(|e| e.to_string())?;
    walk_tree_objects_impl_with_root_open(
        root_file,
        open_verification_directory_with_access(&root, required_access),
        required_access,
        visit,
    )
}

fn walk_tree_objects_impl_with_root_open(
    root_file: &std::fs::File,
    root_open: std::io::Result<std::fs::File>,
    required_access: u32,
    visit: impl FnMut(&Path, &std::fs::File) -> Result<bool, String>,
) -> Result<(), String> {
    walk_tree_objects_impl_with_root_open_completion(
        root_file,
        root_open,
        required_access,
        visit,
        |_, _| Ok(()),
    )
}

fn walk_tree_objects_impl_with_completion(
    root_file: &std::fs::File,
    required_access: u32,
    visit: impl FnMut(&Path, &std::fs::File) -> Result<bool, String>,
    directory_finished: impl FnMut(&Path, &std::fs::File) -> Result<(), String>,
) -> Result<(), String> {
    let root = crate::fspriv::real_path_of(root_file).map_err(|e| e.to_string())?;
    walk_tree_objects_impl_with_root_open_completion(
        root_file,
        open_verification_directory_with_access(&root, required_access),
        required_access,
        visit,
        directory_finished,
    )
}

fn walk_tree_objects_impl_with_root_open_completion(
    root_file: &std::fs::File,
    root_open: std::io::Result<std::fs::File>,
    required_access: u32,
    mut visit: impl FnMut(&Path, &std::fs::File) -> Result<bool, String>,
    mut directory_finished: impl FnMut(&Path, &std::fs::File) -> Result<(), String>,
) -> Result<(), String> {
    use std::os::windows::fs::MetadataExt;
    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    let root = crate::fspriv::real_path_of(root_file).map_err(|e| e.to_string())?;
    let mut directories = vec![open_tree_directory(root.clone(), root_file, root_open)?];
    let mut buffer = vec![0_u64; 8192];
    while let Some((parent, dir)) = directories.last() {
        let Some(name) = next_verification_entry(dir, &mut buffer)
            .map_err(|e| format!("enumerate {}: {e}", parent.display()))?
        else {
            let (finished_path, finished_dir) = directories
                .pop()
                .expect("a directory cursor is present while the walk is nonempty");
            directory_finished(&finished_path, &finished_dir)?;
            continue;
        };
        let path = parent.join(&name);
        let probe = match open_verification_entry_with_access(dir, &name, false, 0) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("inspect {}: {e}", path.display())),
        };
        let md = probe.metadata().map_err(|e| e.to_string())?;
        // Directory access includes traversal. A read-only discovery data
        // file does not: its exact grant form never requires FILE_EXECUTE,
        // and a collapsed tree must not become stricter than the scan it replaces.
        let object_required_access = if md.is_dir() || requires_execute_for_native_image(&path) {
            required_access
        } else {
            required_access & !GENERIC_EXECUTE & !FILE_TRAVERSE
        };
        let file = if object_required_access == 0 {
            probe
        } else {
            let expected_identity = acl_object_identity(&probe).ok_or_else(|| {
                format!(
                    "object identity unavailable during access verification: {}",
                    path.display()
                )
            })?;
            let verified = match open_verification_entry_with_access(
                dir,
                &name,
                false,
                object_required_access,
            ) {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("inspect {}: {e}", path.display())),
            };
            if acl_object_identity(&verified) != Some(expected_identity) {
                return Err(format!(
                    "object changed during access verification: {}",
                    path.display()
                ));
            }
            let verified_md = verified.metadata().map_err(|e| e.to_string())?;
            if verified_md.is_dir() != md.is_dir()
                || (verified_md.file_attributes() ^ md.file_attributes())
                    & FILE_ATTRIBUTE_REPARSE_POINT.0
                    != 0
            {
                return Err(format!(
                    "object type changed during access verification: {}",
                    path.display()
                ));
            }
            verified
        };
        let descend = visit(&path, &file)?;
        if descend && md.is_dir() && md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0 {
            let opened = open_verification_entry_with_access(dir, &name, true, required_access);
            let directory = match opened {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(format!(
                        "recorded directory {} vanished during ACL tree walk: {e}",
                        path.display()
                    ));
                }
                opened => open_tree_directory(path, &file, opened)?,
            };
            if directory
                .1
                .metadata()
                .map_err(|e| e.to_string())?
                .file_attributes()
                & FILE_ATTRIBUTE_REPARSE_POINT.0
                != 0
            {
                return Err(format!(
                    "directory became a reparse point during ACL tree walk: {}",
                    directory.0.display()
                ));
            }
            directories.push(directory);
        }
    }
    Ok(())
}

/// Inspect each child's stored DACL relative to its pinned parent. A
/// directory reparse point is inspected as an object and never traversed.
/// The same protected-boundary distinction as the mutation sweep applies:
/// a subtree propagation never crossed is clean by construction and must not
/// make verification depend on listing it, while a subtree shown to have
/// been reachable is inspected for retained copies.
#[cfg(test)]
pub(super) fn verify_propagated_revoke(grant: &GrantedObject, sid: PSID) -> Result<(), String> {
    verify_propagated_revoke_with_coverage(grant, sid, None)
}

fn verify_tree_retained_aces(
    root_file: &std::fs::File,
    sid: PSID,
    propagation_pins: &std::collections::HashSet<(u64, u64)>,
    shared_propagation_evidence: Option<&std::collections::HashSet<(u64, u64)>>,
    mut coverage: Option<&mut std::collections::HashSet<(u64, u64)>>,
) -> Result<(), String> {
    walk_tree_objects_impl_with_completion(
        root_file,
        0,
        |path, file| {
            let stored = read_stored_dacl(HANDLE(file.as_raw_handle() as _))
                .map_err(|e| format!("read stored DACL of {}: {e}", path.display()))?;
            let (descend, names_sid) = tree_dacl_reachability(
                path,
                file,
                &stored,
                sid,
                propagation_pins,
                shared_propagation_evidence,
            )?;
            if names_sid {
                return Err(format!(
                    "{} retains the inherited AppContainer ACE",
                    path.display()
                ));
            }
            Ok(descend)
        },
        |path, file| {
            if let Some(coverage) = coverage.as_deref_mut() {
                record_descended_directory_coverage(coverage, path, file)?;
            }
            Ok(())
        },
    )
}

pub(super) fn verify_propagated_revoke_with_coverage(
    grant: &GrantedObject,
    sid: PSID,
    coverage: Option<&mut std::collections::HashSet<(u64, u64)>>,
) -> Result<(), String> {
    if !grant.propagates || !grant.file.metadata().map_err(|e| e.to_string())?.is_dir() {
        return Ok(());
    }
    // The pinned copies are the objects this grant actually wrote. Their
    // handles follow renames, so a descendant moved out of the root — where
    // the tree walk below can no longer see it — is still checked before the
    // grant may retire.
    for obj in &grant.propagated {
        if acl_object_identity(&obj.file) != Some(obj.identity) {
            return Err(format!(
                "propagated object {} no longer matches its pin",
                obj.path.display()
            ));
        }
        let stored = read_stored_dacl(HANDLE(obj.file.as_raw_handle() as _))
            .map_err(|e| format!("read stored DACL of {}: {e}", obj.path.display()))?;
        if stored_dacl_names_sid(&stored, sid)? {
            return Err(format!(
                "{} retains the AppContainer ACE",
                obj.path.display()
            ));
        }
    }
    let propagation_pins: std::collections::HashSet<(u64, u64)> = grant
        .propagated
        .iter()
        .map(|obj| obj.identity)
        .chain(grant.propagation_evidence.iter().copied())
        .collect();
    let shared_propagation_evidence = grant.recovery_shared_evidence.as_deref();
    let mut local_coverage = std::collections::HashSet::new();
    let coverage = match coverage {
        Some(coverage) => coverage,
        None => &mut local_coverage,
    };
    verify_tree_retained_aces(
        &grant.file,
        sid,
        &propagation_pins,
        shared_propagation_evidence,
        Some(&mut *coverage),
    )?;
    let mut index = 0;
    while index < grant.propagated.len() {
        let obj = &grant.propagated[index];
        if !obj.recursive
            || (coverage.contains(&obj.identity) && pin_coverage_is_current(grant, obj))
        {
            index += 1;
            continue;
        }
        let root_file = obj.file.try_clone().map_err(|e| {
            format!(
                "pin recursive protected verification {}: {e}",
                obj.path.display()
            )
        })?;
        verify_tree_retained_aces(
            &root_file,
            sid,
            &propagation_pins,
            shared_propagation_evidence,
            None,
        )?;
        index += 1;
    }
    // Complete recursive pins release their handles so the bounded resource
    // account can make progress. Their identities remain durable recovery
    // evidence: reopen one by file reference whenever this verification walk
    // did not already cover it in place. This is what lets verification follow
    // a compacted subtree after a same-volume move outside the grant root.
    let evidence: Vec<_> = grant.propagation_evidence.iter().copied().collect();
    for identity in evidence {
        if identity == grant.identity || grant.propagated.iter().any(|obj| obj.identity == identity)
        {
            continue;
        }
        let covered = coverage.contains(&identity);
        let access = 0x0002_0000 | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY;
        let root_file = super::recovery::open_propagated_identity(grant, identity, access)
            .map_err(|e| format!("reopen compacted boundary {identity:?} for verification: {e}"))?;
        let Some(root_file) = root_file else {
            continue;
        };
        if covered {
            let inside_root = match (
                crate::fspriv::real_path_of(&grant.file),
                crate::fspriv::real_path_of(&root_file),
            ) {
                (Ok(root), Ok(object)) => object.starts_with(root),
                _ => false,
            };
            if inside_root {
                continue;
            }
        }
        let stored = read_stored_dacl(HANDLE(root_file.as_raw_handle() as _))?;
        if stored_dacl_names_sid(&stored, sid)? {
            return Err(format!(
                "compacted protected boundary {identity:?} retains the AppContainer ACE"
            ));
        }
        verify_tree_retained_aces(
            &root_file,
            sid,
            &propagation_pins,
            shared_propagation_evidence,
            None,
        )?;
    }
    Ok(())
}

/// Read one descendant's stored DACL for the collapsed-grant inheritance
/// preflight/postflight. Protected and null/absent DACLs are barriers in
/// either direction: protection keeps the ACE out, and propagation through
/// a null/absent DACL cannot be undone back to that state.
pub(super) fn read_inheritance_barrier(
    path: &Path,
    file: &std::fs::File,
) -> Result<StoredDacl, String> {
    let stored = read_stored_dacl(HANDLE(file.as_raw_handle() as _))
        .map_err(|e| format!("read stored DACL of {}: {e}", path.display()))?;
    if stored.dacl.is_null() {
        let kind = if stored.present { "NULL" } else { "absent" };
        return Err(format!(
            "{} has a {kind} DACL; inheritable propagation would replace it irreversibly",
            path.display()
        ));
    }
    if stored.state.protected {
        return Err(format!(
            "{} has SE_DACL_PROTECTED; inheritable propagation cannot cover it",
            path.display()
        ));
    }
    if !stored.state.auto_inherited {
        return Err(format!(
            "{} is not converted to automatic inheritance; propagation would change that state irreversibly",
            path.display()
        ));
    }
    Ok(stored)
}

/// Fail a collapsed recursive grant before mutation when a descendant's
/// DACL shape makes inheritance either ineffective or irreversible.
pub(super) fn ensure_collapsed_tree_inheritance_is_sound(
    root_file: &std::fs::File,
) -> Result<std::collections::HashSet<(u64, u64)>, String> {
    // The walk visits descendants only. Validate the root's DACL here as
    // well so read-only preflight fails before mutation for a NULL/absent
    // root; SE_DACL_PROTECTED on the root itself is not a propagation
    // barrier and remains permitted. The write path repeats its own root
    // DACL check after preflight, so a later change still fails closed.
    let root_path = crate::fspriv::real_path_of(root_file).map_err(|e| e.to_string())?;
    let root = read_stored_dacl(HANDLE(root_file.as_raw_handle() as _))
        .map_err(|e| format!("read stored DACL of {}: {e}", root_path.display()))?;
    if root.dacl.is_null() {
        let kind = if root.present { "NULL" } else { "absent" };
        return Err(format!(
            "{} has a {kind} DACL; inheritable propagation would replace it irreversibly",
            root_path.display()
        ));
    }
    let mut pins = std::collections::HashSet::new();
    walk_tree_objects(root_file, |path, file| {
        read_inheritance_barrier(path, file)?;
        let identity = acl_object_identity(file).ok_or_else(|| {
            format!(
                "identify {}: GetFileInformationByHandle failed",
                path.display()
            )
        })?;
        pins.insert(identity);
        Ok(())
    })?;
    Ok(pins)
}

/// Fail an inheritable policy-directory grant before mutation when a
/// propagation-reachable descendant has a NULL or absent DACL. Windows
/// propagation would turn that descendant into a DACL object carrying only
/// the inherited ACE, and revoke would leave an empty DACL rather than
/// restoring the original unrestricted/absent shape.
///
/// A protected directory is the boundary of the propagation being written:
/// Windows does not modify it or anything below it for this grant, so the
/// walk neither rejects nor descends into that subtree. This deliberately
/// weaker-than-collapsed check preserves the policy grant's existing
/// protected-subtree semantics while closing the irreversible NULL/absent
/// rewrite on the descendants propagation can actually reach.
pub(super) fn ensure_policy_tree_inheritance_is_reversible(
    root_file: &std::fs::File,
) -> Result<(), String> {
    walk_tree_objects_impl(root_file, 0, |path, file| {
        let stored = read_stored_dacl(HANDLE(file.as_raw_handle() as _))
            .map_err(|e| format!("read stored DACL of {}: {e}", path.display()))?;
        if stored.state.protected {
            return Ok(false);
        }
        if stored.dacl.is_null() {
            let kind = if stored.present { "NULL" } else { "absent" };
            return Err(format!(
                "{} has a {kind} DACL; inheritable propagation would replace it irreversibly",
                path.display()
            ));
        }
        Ok(true)
    })
}

/// Whether a stored non-NULL DACL contains a simple allow ACE for `sid`.
/// Object-specific and callback ACEs are not decoded as grants, matching
/// the root revoke copy's preservation rule.
pub(super) fn stored_dacl_names_sid(stored: &StoredDacl, sid: PSID) -> Result<bool, String> {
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

/// Remove this profile's ACEs object-locally inside regions that the root's
/// propagation cannot reach because a descendant DACL is protected. Only the
/// ACEs naming `sid` are removed; every unrelated ACE and every DACL control
/// bit (including `SE_DACL_PROTECTED` on each child) is copied through
/// unchanged. Descendants outside such a region are deliberately untouched
/// here — the normal parent propagation pass remains responsible for them.
///
/// The scan's handles are read-only. A node that needs repair is reopened
/// for WRITE_DAC and identity-checked against the scanned object before the
/// mutation, so a path swap cannot redirect the write merely because the
/// diagnostic walk used a path string. The global ACL mutex serializes this
/// read/modify/write against other mcp-writ propagation passes; external ACL
/// editors remain outside that domain and a later verification pass is the
/// point-in-time proof.
pub(super) fn repair_protected_retained_aces(
    grant: &mut GrantedObject,
    sid: PSID,
    _lock: &AclObjectLock,
    resources: &mut RetainedGrantResourceAccount,
) -> Result<(), String> {
    if !grant.propagates || !grant.file.metadata().map_err(|e| e.to_string())?.is_dir() {
        return Ok(());
    }
    let root_file = grant
        .file
        .try_clone()
        .map_err(|e| format!("pin protected repair root {}: {e}", grant.path.display()))?;
    let mut protected_roots: Vec<PathBuf> = Vec::new();
    walk_tree_objects(&root_file, |path, file| {
        let inside_protected = protected_roots.iter().any(|root| path.starts_with(root));
        let scanned_identity = acl_object_identity(file).ok_or_else(|| {
            format!(
                "identify {}: GetFileInformationByHandle failed",
                path.display()
            )
        })?;
        let stored = read_stored_dacl(HANDLE(file.as_raw_handle() as _))
            .map_err(|e| format!("read stored DACL of {}: {e}", path.display()))?;
        let protected = stored.state.protected;
        let names_sid = stored_dacl_names_sid(&stored, sid)?;
        if protected {
            protected_roots.push(path.to_path_buf());
        }
        if !(inside_protected || protected) || !names_sid {
            return Ok(());
        }
        if protected && file_is_non_reparse_directory(file)? {
            // This repair can be the first time teardown discovers the
            // boundary. Retain and record it before clearing its own ACE:
            // otherwise a later sibling error could leave descendants below
            // a now-clean protected directory outside every recursive sweep.
            retain_recursive_protected(grant, path, file, scanned_identity, resources)?;
            grant.propagation_evidence.insert(scanned_identity);
        }
        remove_retained_ace_object_local(path, file, sid)
    })
}

/// Prove after the propagation write that every descendant in the scanned
/// tree actually carries this profile's inherited ACE. `SetSecurityInfo`
/// propagating without an error is not treated as proof: handle sharing and
/// inheritance boundaries can leave individual descendants untouched, while
/// the report must not call a partial recursive grant verified.
pub(super) fn verify_collapsed_tree_propagation(
    root_file: &std::fs::File,
    sid: PSID,
    mask: u32,
) -> Result<(), String> {
    walk_tree_objects(root_file, |path, file| {
        let stored = read_inheritance_barrier(path, file)?;
        let is_dir = file
            .metadata()
            .map_err(|e| format!("inspect object type {}: {e}", path.display()))?
            .is_dir();
        let validated = validate_acl(stored.dacl)?;
        let mut inherited = false;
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
            let required_mask = file_stored_access_mask(mask);
            if ace_mask & required_mask == required_mask
                && ace_has_required_inheritance(flags, is_dir)
            {
                inherited = true;
                break;
            }
        }
        if !inherited {
            return Err(format!(
                "{} is missing the inherited AppContainer ACE",
                path.display()
            ));
        }
        Ok(())
    })
}

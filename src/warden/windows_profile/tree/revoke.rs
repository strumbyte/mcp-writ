//! Revocation, protected-subtree sweep, and retained-ACE repair.

use super::super::acl::*;
use super::super::capabilities::*;
use super::super::*;
use super::dacl::{
    WRITE_DAC_ACCESS, remove_retained_ace_object_local, remove_retained_ace_raw_handle,
    remove_retained_ace_write_handle, reopen_for_write, stored_dacl_names_sid,
    tree_dacl_reachability,
};
use super::verify::verify_tree_retained_aces;
use super::walk::{
    record_descended_directory_coverage, walk_tree_objects, walk_tree_objects_impl_with_completion,
};
use super::{
    RetainedGrantResourceAccount, acl_object_identity, file_is_non_reparse_directory,
    pin_inside_root,
};

/// Remove every simple allow ACE naming `sid` from `grant`'s *current*
/// DACL while preserving the order of every unrelated ACE. Unlike
/// whole-snapshot DACL restore, a concurrent launch's grant and unrelated
/// ACL edits survive teardown.
/// The object's identity is re-verified first: a handle whose identity
/// changed is left untouched (and reported) rather than mutated.
pub(in crate::warden::windows_profile) fn revoke_granted_aces(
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
    let root_result = if !stored.dacl.is_null() {
        // The stored protection and auto-inheritance bits travel with the
        // rewrite, so the object keeps the DACL state it had. Descendant
        // copies were written object-locally (never by the transitive
        // SetSecurityInfo pass), so the revoke is object-local too: no
        // unrelated ACE anywhere in the tree is rewritten in either direction.
        let mut acl = ordered_acl_copy(stored.dacl, Some(sid), None)?;
        write_object_dacl(handle, acl.as_mut_ptr() as *mut ACL, stored.state)
    } else {
        Ok(())
    };
    let result = if grant.propagates {
        revoke_propagated_aces_and_tree(grant, sid, coverage, resources)
    } else {
        Ok(())
    };
    // A failure can leave earlier pins complete even though the whole revoke
    // did not finish. Reclaim those verified slots on the error path too so
    // the next retry does not spend its bounded capacity on finished work.
    compact_complete_propagated_pins(grant, resources);
    match (root_result, result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(root), Ok(())) => Err(root),
        (Ok(()), Err(tree)) => Err(tree),
        (Err(root), Err(tree)) => Err(format!("{root}; {tree}")),
    }
}

fn sweep_unpinned_evidence_boundary(
    readonly: &std::fs::File,
    boundary_dirty: bool,
    grant: &mut GrantedObject,
    sid: PSID,
    resources: &mut RetainedGrantResourceAccount,
) -> Result<(), String> {
    let propagation_pins: std::collections::HashSet<(u64, u64)> = grant
        .propagated
        .iter()
        .map(|obj| obj.identity)
        .chain(grant.propagation_evidence.iter().copied())
        .collect();
    let shared_propagation_evidence = grant.recovery_shared_evidence.clone();
    let path = crate::fspriv::real_path_of(readonly).map_err(|e| e.to_string())?;
    let mut swept_coverage = std::collections::HashSet::new();
    let result = sweep_retained_aces(
        readonly,
        grant,
        sid,
        &propagation_pins,
        shared_propagation_evidence.as_deref(),
        Some(&mut swept_coverage),
        resources,
    );
    let own_result = if result.is_ok() && boundary_dirty {
        remove_retained_ace_object_local(&path, readonly, sid)
    } else {
        Ok(())
    };
    result?;
    own_result?;
    Ok(())
}

fn adopt_dirty_evidence_pins(
    grant: &mut GrantedObject,
    sid: PSID,
    root_sweep_coverage: Option<&std::collections::HashSet<(u64, u64)>>,
    resources: &mut RetainedGrantResourceAccount,
) -> Result<(), String> {
    let propagation_pins: std::collections::HashSet<(u64, u64)> = grant
        .propagated
        .iter()
        .map(|obj| obj.identity)
        .chain(grant.propagation_evidence.iter().copied())
        .collect();
    let evidence: Vec<_> = grant.propagation_evidence.iter().copied().collect();
    let mut errors = Vec::new();
    for identity in evidence {
        if identity == grant.identity || grant.propagated.iter().any(|obj| obj.identity == identity)
        {
            continue;
        }
        let outcome = (|| -> Result<(), String> {
            let readonly_access = 0x0002_0000 | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY;
            let readonly =
                super::recovery::open_propagated_identity(grant, identity, readonly_access)
                    .map_err(|e| {
                        format!("reopen protected boundary {identity:?} read-only: {e}")
                    })?;
            let Some(readonly) = readonly else {
                return Ok(());
            };
            if !file_is_non_reparse_directory(&readonly)? {
                return Ok(());
            }
            let stored = read_stored_dacl(HANDLE(readonly.as_raw_handle() as _))?;
            let dirty = !stored.dacl.is_null() && stored_dacl_names_sid(&stored, sid)?;
            // Prove an apparently clean boundary read-only first. Path
            // containment is sufficient only together with the current root
            // sweep's reached-directory coverage: an untouched protected directory
            // between the root and this evidence object would stop that sweep
            // before it could enumerate the boundary, so coverage stays absent.
            if !dirty {
                let root_swept_in_place = root_sweep_coverage
                    .is_some_and(|reached| reached.contains(&identity))
                    && crate::fspriv::real_path_of(&readonly)
                        .and_then(|path| {
                            crate::fspriv::real_path_of(&grant.file)
                                .map(|root| path.starts_with(root))
                        })
                        .unwrap_or(false);
                if root_swept_in_place
                    || verify_tree_retained_aces(
                        &readonly,
                        sid,
                        &propagation_pins,
                        grant.recovery_shared_evidence.as_deref(),
                        None,
                    )
                    .is_ok()
                {
                    return Ok(());
                }
            }
            if !resources.has_pin_capacity() {
                // A moved-out boundary cannot wait for a retained slot: no root
                // sweep will rediscover it, and finished pins may never release
                // one if the boundary itself is their remaining work. The scan
                // handle is enough to enumerate and reopen descendants for
                // object-local writes. A still-dirty boundary keeps its ACE as
                // the recovery marker until that post-order sweep completes; an
                // already-clean boundary needs no WRITE_DAC reopen at all. No
                // handle is retained and no resource-account slot is consumed.
                sweep_unpinned_evidence_boundary(&readonly, dirty, grant, sid, resources)?;
                return Ok(());
            }
            let write_access =
                WRITE_DAC_ACCESS | 0x0002_0000 | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY;
            let writable = match super::recovery::open_propagated_identity(
                grant,
                identity,
                write_access,
            ) {
                Ok(writable) => writable,
                Err(e) if !dirty => {
                    // The boundary itself has nothing to remove. Do not let a
                    // WRITE_DAC denial on that clean parent hide a dirty child
                    // whose own DACL can still be repaired through the read-only
                    // enumeration handle.
                    sweep_unpinned_evidence_boundary(&readonly, false, grant, sid, resources)
                    .map_err(|sweep| {
                        format!(
                            "reopen protected boundary {identity:?} for write: {e}; protected-child sweep: {sweep}"
                        )
                    })?;
                    return Ok(());
                }
                Err(e) => {
                    // A dirty boundary keeps its own ACE as evidence when WRITE_DAC
                    // is denied, but that denial must not strand writable descendants
                    // the read-only enumeration handle can still reach.
                    return Err(
                        match sweep_unpinned_evidence_boundary(
                            &readonly, dirty, grant, sid, resources,
                        ) {
                            Ok(()) => {
                                format!("reopen protected boundary {identity:?} for write: {e}")
                            }
                            Err(sweep) => format!(
                                "reopen protected boundary {identity:?} for write: {e}; protected-child sweep: {sweep}"
                            ),
                        },
                    );
                }
            };
            let Some(writable) = writable else {
                return Ok(());
            };
            drop(readonly);
            let path = crate::fspriv::real_path_of(&writable).map_err(|e| e.to_string())?;
            resources.try_reserve_pin()?;
            grant.propagated.push(PropagatedObject {
                file: writable,
                identity,
                path,
                recursive: true,
                complete: false,
            });
            Ok(())
        })();
        if let Err(error) = outcome {
            errors.push(format!("protected boundary {identity:?}: {error}"));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

fn clean_nonrecursive_propagated_pins(grant: &mut GrantedObject, sid: PSID) -> Result<(), String> {
    // Pinned descendants first: their handles follow same-volume renames,
    // including moves out of the original root, which a tree walk cannot see.
    // A failed pin retains its error and its incomplete bit, but must not
    // prevent the remaining reversed-order pins from being cleaned.
    let mut errors = Vec::new();
    for obj in grant.propagated.iter_mut().rev() {
        let result = (|| -> Result<(), String> {
            let now = acl_object_identity(&obj.file).ok_or_else(|| {
                format!("identify propagated object {}: failed", obj.path.display())
            })?;
            if now != obj.identity {
                return Err(format!(
                    "propagated object identity changed {:?} -> {:?}",
                    obj.identity, now
                ));
            }
            let recursive_dir = file_is_non_reparse_directory(&obj.file)?;
            if recursive_dir {
                return Ok(());
            }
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
            // A file or reparse object has no descendant work: only this
            // verified-clean object may release its pin before tree work.
            obj.complete = true;
            Ok(())
        })();
        if let Err(error) = result {
            errors.push(format!("{}: {error}", obj.path.display()));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

fn revoke_propagated_aces_and_tree(
    grant: &mut GrantedObject,
    sid: PSID,
    coverage: Option<&mut std::collections::HashSet<(u64, u64)>>,
    resources: &mut RetainedGrantResourceAccount,
) -> Result<(), String> {
    // Recursive responsibility follows the live object shape, not only the
    // shape observed when the pin was first retained. A reused or recovered
    // pin that now names an ordinary directory can own inherited ACEs on
    // children created after propagation, including after a move outside
    // the grant root, so it must enter the pinned-directory sweep rather
    // than being treated as a one-object file pin.
    for obj in &mut grant.propagated {
        if !obj.recursive && file_is_non_reparse_directory(&obj.file)? {
            obj.recursive = true;
            obj.complete = false;
        }
    }
    compact_complete_propagated_pins(grant, resources);
    // Finish writable file pins before evidence-directory adoption. An
    // unreadable or otherwise blocking directory must not keep those file
    // pins dirty, and every slot they release remains available to adoption;
    // when none is released the no-slot evidence sweep below still runs.
    let mut errors = Vec::new();
    if let Err(error) = clean_nonrecursive_propagated_pins(grant, sid) {
        errors.push(error);
    }
    compact_complete_propagated_pins(grant, resources);
    if let Err(error) = adopt_dirty_evidence_pins(grant, sid, None, resources) {
        errors.push(error);
    }
    if let Err(error) = clean_nonrecursive_propagated_pins(grant, sid) {
        errors.push(error);
    }
    // File pins have no descendant work once their own write succeeds.
    // Reclaim those slots before protected-directory cleanup may need them.
    compact_complete_propagated_pins(grant, resources);
    // Children created after the grant inherit the root ACE automatically
    // and are not pinned. Sweep the tree as it is now and remove those
    // copies object-locally as well.
    if let Err(error) = remove_tree_aces_object_local(grant, sid, coverage, resources) {
        errors.push(error);
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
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
pub(in crate::warden::windows_profile) fn reset_recursive_revoke_sweep_count() {
    RECURSIVE_REVOKE_SWEEPS.store(0, std::sync::atomic::Ordering::SeqCst);
}

#[cfg(test)]
pub(in crate::warden::windows_profile) fn recursive_revoke_sweep_count() -> usize {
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

fn complete_covered_recursive_pins(
    grant: &mut GrantedObject,
    sid: PSID,
    coverage: &std::collections::HashSet<(u64, u64)>,
    sweep_root: Option<&Path>,
) -> (std::collections::HashSet<(u64, u64)>, Vec<String>) {
    let root = crate::fspriv::real_path_of(&grant.file).ok();
    let propagation_pins: std::collections::HashSet<(u64, u64)> = grant
        .propagated
        .iter()
        .map(|obj| obj.identity)
        .chain(grant.propagation_evidence.iter().copied())
        .collect();
    let shared_propagation_evidence = grant.recovery_shared_evidence.clone();
    let mut fresh_coverage = std::collections::HashSet::new();
    let mut failed_pins = std::collections::HashSet::new();
    let mut errors = Vec::new();

    loop {
        let mut next = None;
        for (index, obj) in grant.propagated.iter().enumerate() {
            if !obj.recursive
                || obj.complete
                || !coverage.contains(&obj.identity)
                || fresh_coverage.contains(&obj.identity)
                || failed_pins.contains(&obj.identity)
            {
                continue;
            }
            // Coverage is path-relative evidence produced by one specific
            // walk. A root-pass coverage set is applicable only beneath the
            // grant root; a moved-pin sweep's coverage is applicable only
            // beneath that pin's stable sweep root.
            let applicable = match sweep_root {
                Some(sweep_root) => pin_inside_root(sweep_root, obj),
                None => root
                    .as_deref()
                    .is_some_and(|root| pin_inside_root(root, obj)),
            };
            if !applicable {
                continue;
            }
            let depth = crate::fspriv::real_path_of(&obj.file)
                .map(|path| path.components().count())
                .unwrap_or(usize::MAX);
            if next.is_none_or(|(_, best_depth)| depth < best_depth) {
                next = Some((index, depth));
            }
        }
        let Some((index, _)) = next else {
            break;
        };
        let identity = grant.propagated[index].identity;
        let mut verified_coverage = std::collections::HashSet::new();
        // Coverage is only evidence that the sweep reached this directory at
        // that time. Freshly prove the subtree before releasing the pin, but
        // retain the verification's reached-directory set: one outermost pass
        // is also the fresh proof for nested pins, rather than another full
        // subtree walk for every link in a protected-directory chain.
        if let Err(error) = verify_tree_retained_aces(
            &grant.propagated[index].file,
            sid,
            &propagation_pins,
            shared_propagation_evidence.as_deref(),
            Some(&mut verified_coverage),
        ) {
            errors.push(format!(
                "{}: {error}",
                grant.propagated[index].path.display()
            ));
            failed_pins.insert(identity);
            continue;
        }
        fresh_coverage.insert(identity);
        fresh_coverage.extend(verified_coverage);

        for obj in &mut grant.propagated {
            if !obj.recursive
                || obj.complete
                || !coverage.contains(&obj.identity)
                || !fresh_coverage.contains(&obj.identity)
                || failed_pins.contains(&obj.identity)
            {
                continue;
            }
            let applicable = match sweep_root {
                Some(sweep_root) => pin_inside_root(sweep_root, obj),
                None => root
                    .as_deref()
                    .is_some_and(|root| pin_inside_root(root, obj)),
            };
            if !applicable {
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
    (failed_pins, errors)
}

fn sweep_recursive_pins_fixed_point(
    grant: &mut GrantedObject,
    sid: PSID,
    propagation_pins: &std::collections::HashSet<(u64, u64)>,
    shared_propagation_evidence: Option<&std::collections::HashSet<(u64, u64)>>,
    coverage: &mut std::collections::HashSet<(u64, u64)>,
    root_sweep_coverage: Option<&std::collections::HashSet<(u64, u64)>>,
    initially_excluded_pins: std::collections::HashSet<(u64, u64)>,
    resources: &mut RetainedGrantResourceAccount,
) -> Result<(), String> {
    let mut excluded_pins = initially_excluded_pins;
    let mut errors = Vec::new();
    loop {
        compact_complete_propagated_pins(grant, resources);
        let next = grant
            .propagated
            .iter()
            .find(|obj| obj.recursive && !obj.complete && !excluded_pins.contains(&obj.identity))
            .map(|obj| (obj.identity, obj.file.try_clone(), obj.path.clone()));
        let Some((identity, root_file, path)) = next else {
            // A resource-frontier deferral is recorded as dirty evidence
            // rather than as completed coverage. Once compacting an outer
            // pin opens a slot, adopt that child now instead of rediscovering
            // it through another outer-directory sweep.
            let pin_count = grant.propagated.len();
            if let Err(error) =
                adopt_dirty_evidence_pins(grant, sid, root_sweep_coverage, resources)
            {
                errors.push(error);
                break;
            }
            if grant.propagated.len() == pin_count {
                break;
            }
            continue;
        };
        let root_file = match root_file {
            Ok(root_file) => root_file,
            Err(error) => {
                errors.push(format!(
                    "pin recursive protected cleanup {}: {error}",
                    path.display()
                ));
                excluded_pins.insert(identity);
                continue;
            }
        };
        // Sweep descendants first and remove the recursive root's own ACE
        // only after that sweep succeeds. Until then the ACE is durable
        // on-disk evidence that propagation crossed this protected boundary,
        // so an interrupted cleanup can still find the subtree on replay.
        let sweep_root_before = crate::fspriv::real_path_of(&root_file).ok();
        let mut sweep_coverage = std::collections::HashSet::new();
        let result = sweep_retained_aces(
            &root_file,
            grant,
            sid,
            propagation_pins,
            shared_propagation_evidence,
            Some(&mut sweep_coverage),
            resources,
        );
        coverage.extend(sweep_coverage.iter().copied());
        let sweep_root_after = crate::fspriv::real_path_of(&root_file).ok();
        let sweep_root = match (sweep_root_before, sweep_root_after) {
            (Some(before), Some(after)) if before == after => Some(after),
            _ => None,
        };
        let own_result = if result.is_ok() {
            remove_retained_ace_write_handle(&path, &root_file, sid)
        } else {
            Ok(())
        };
        let mut completion_failed = std::collections::HashSet::new();
        let completion_result = if let Some(sweep_root) = sweep_root.as_deref() {
            let (failed, completion_errors) =
                complete_covered_recursive_pins(grant, sid, &sweep_coverage, Some(sweep_root));
            completion_failed = failed;
            if completion_errors.is_empty() {
                Ok(())
            } else {
                Err(completion_errors.join("; "))
            }
        } else {
            Ok(())
        };
        if result.is_ok()
            && own_result.is_ok()
            && completion_result.is_ok()
            && let Some(obj) = grant
                .propagated
                .iter_mut()
                .find(|obj| obj.identity == identity)
        {
            obj.complete = true;
        }
        compact_complete_propagated_pins(grant, resources);
        // Verification failure is localized to the failed pin. Independent
        // pins still run in this pass, while the exclusion set guarantees the
        // selector cannot choose the same incomplete pin forever.
        excluded_pins.extend(completion_failed);
        if completion_result.is_err() {
            // The parent pin's own removal may have succeeded, but a nested
            // boundary beneath it is still unproven. Do not select either the
            // failed child or this parent again during the current attempt;
            // both stay incomplete for a later retry while independent pins
            // can still make progress now.
            excluded_pins.insert(identity);
        }
        if let Err(error) = result {
            errors.push(error);
            excluded_pins.insert(identity);
            continue;
        }
        if let Err(error) = own_result {
            errors.push(error);
            excluded_pins.insert(identity);
            continue;
        }
        if let Err(error) = completion_result {
            errors.push(error);
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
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
    let mut preliminary_errors = Vec::new();
    if !resources.has_pin_capacity()
        && let Err(error) = sweep_recursive_pins_fixed_point(
            grant,
            sid,
            &propagation_pins,
            shared_propagation_evidence.as_deref(),
            coverage,
            None,
            std::collections::HashSet::new(),
            resources,
        )
    {
        preliminary_errors.push(error);
    }
    let mut root_pass_coverage = std::collections::HashSet::new();
    let root_result = sweep_retained_aces(
        &root_file,
        grant,
        sid,
        &propagation_pins,
        shared_propagation_evidence.as_deref(),
        Some(&mut root_pass_coverage),
        resources,
    );
    coverage.extend(root_pass_coverage.iter().copied());
    // A directory is recorded in coverage only after its enumeration and all
    // descended children complete. Preserve that partial progress even when a
    // later sibling fails: completed pins release their slots before the next
    // retry instead of deadlocking the bounded account at the same frontier.
    let (completion_failed, mut errors) =
        complete_covered_recursive_pins(grant, sid, &root_pass_coverage, None);
    errors.splice(0..0, preliminary_errors);
    compact_complete_propagated_pins(grant, resources);
    root_result?;
    // Recursive pins can be added by the root sweep and by earlier failed
    // retries. Process the vector to a fixed point: a protected directory
    // inside a moved protected directory is retained before its own ACE is
    // removed, so its subtree remains reachable on the next iteration even
    // when every intermediate directory has left the original root. Pins whose
    // root-pass verification failed are already excluded from selection, so
    // the sweep can finish independent work instead of retrying one failure.
    let sweep_result = sweep_recursive_pins_fixed_point(
        grant,
        sid,
        &propagation_pins,
        shared_propagation_evidence.as_deref(),
        coverage,
        Some(&root_pass_coverage),
        completion_failed,
        resources,
    );
    if let Err(error) = sweep_result {
        errors.push(error);
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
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
pub(in crate::warden::windows_profile) fn repair_protected_retained_aces(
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
        let protected_dir = protected && file_is_non_reparse_directory(file)?;
        let names_sid = stored_dacl_names_sid(&stored, sid)?;
        if protected_dir {
            protected_roots.push(path.to_path_buf());
        }
        if !(inside_protected || protected) || !names_sid {
            return Ok(());
        }
        if protected_dir {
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

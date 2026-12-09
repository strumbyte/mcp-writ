//! Post-revoke tree verification.

use super::super::acl::*;
use super::super::capabilities::*;
use super::super::*;
use super::acl_object_identity;
use super::dacl::{stored_dacl_names_sid, tree_dacl_reachability};
use super::walk::{record_descended_directory_coverage, walk_tree_objects_impl_with_completion};

#[cfg(test)]
thread_local! {
    static VERIFY_DIRECTORY_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(in crate::warden::windows_profile) fn reset_verify_directory_visit_count() {
    VERIFY_DIRECTORY_VISITS.with(|visits| visits.set(0));
}

#[cfg(test)]
pub(in crate::warden::windows_profile) fn verify_directory_visit_count() -> usize {
    VERIFY_DIRECTORY_VISITS.with(|visits| visits.get())
}

/// Inspect each child's stored DACL relative to its pinned parent. A
/// directory reparse point is inspected as an object and never traversed.
/// The same protected-boundary distinction as the mutation sweep applies:
/// a subtree propagation never crossed is clean by construction and must not
/// make verification depend on listing it, while a subtree shown to have
/// been reachable is inspected for retained copies.
#[cfg(test)]
pub(in crate::warden::windows_profile) fn verify_propagated_revoke(
    grant: &GrantedObject,
    sid: PSID,
) -> Result<(), String> {
    verify_propagated_revoke_with_coverage(grant, sid, None)
}

pub(super) fn verify_tree_retained_aces(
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
            #[cfg(test)]
            VERIFY_DIRECTORY_VISITS.with(|visits| visits.set(visits.get() + 1));
            if let Some(coverage) = coverage.as_deref_mut() {
                record_descended_directory_coverage(coverage, path, file)?;
            }
            Ok(())
        },
    )
}

pub(in crate::warden::windows_profile) fn verify_propagated_revoke_with_coverage(
    grant: &GrantedObject,
    sid: PSID,
    coverage: Option<&mut std::collections::HashSet<(u64, u64)>>,
) -> Result<(), String> {
    verify_propagated_revoke_impl(grant, sid, coverage, None)
}

#[cfg(test)]
pub(in crate::warden::windows_profile) fn verify_propagated_revoke_with_after_root_pass_for_test(
    grant: &GrantedObject,
    sid: PSID,
    mut after_root_pass: impl FnMut(),
) -> Result<(), String> {
    verify_propagated_revoke_impl(grant, sid, None, Some(&mut after_root_pass))
}

fn verify_propagated_revoke_impl(
    grant: &GrantedObject,
    sid: PSID,
    coverage: Option<&mut std::collections::HashSet<(u64, u64)>>,
    after_root_pass: Option<&mut dyn FnMut()>,
) -> Result<(), String> {
    let root_stored = read_stored_dacl(HANDLE(grant.file.as_raw_handle() as _))
        .map_err(|e| format!("read stored DACL of {}: {e}", grant.path.display()))?;
    if stored_dacl_names_sid(&root_stored, sid)? {
        return Err(format!(
            "{} retains the AppContainer ACE",
            grant.path.display()
        ));
    }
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
    // This pass never reads coverage as proof of cleanliness. The set is
    // only exported to recovery callers after a completed scan; every pin
    // and evidence root below is still reopened and inspected independently.
    let mut root_pass_coverage = std::collections::HashSet::new();
    verify_tree_retained_aces(
        &grant.file,
        sid,
        &propagation_pins,
        shared_propagation_evidence,
        Some(&mut root_pass_coverage),
    )?;
    coverage.extend(root_pass_coverage.iter().copied());
    if let Some(after_root_pass) = after_root_pass {
        after_root_pass();
    }
    let mut index = 0;
    while index < grant.propagated.len() {
        let obj = &grant.propagated[index];
        if !obj.recursive {
            index += 1;
            continue;
        }
        let root_file = obj.file.try_clone().map_err(|e| {
            format!(
                "pin recursive protected verification {}: {e}",
                obj.path.display()
            )
        })?;
        let mut tree_coverage = std::collections::HashSet::new();
        verify_tree_retained_aces(
            &root_file,
            sid,
            &propagation_pins,
            shared_propagation_evidence,
            Some(&mut tree_coverage),
        )?;
        coverage.extend(tree_coverage.iter().copied());
        index += 1;
    }
    // Complete recursive pins release their handles so the bounded resource
    // account can make progress. Their identities remain durable recovery
    // evidence. Do not coalesce evidence roots through a completed walk: a
    // subtree can be moved into that directory after the walk but before this
    // evidence pass, and neither ancestry nor a directory timestamp can prove
    // the completed walk saw it. Reopening every evidence root is the only
    // conservative proof available here.
    let evidence: Vec<_> = grant.propagation_evidence.iter().copied().collect();
    let access = 0x0002_0000 | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY;
    for identity in evidence {
        if identity == grant.identity || grant.propagated.iter().any(|obj| obj.identity == identity)
        {
            continue;
        }
        let root_file = super::recovery::open_propagated_identity(grant, identity, access)
            .map_err(|e| format!("reopen compacted boundary {identity:?} for verification: {e}"))?;
        let Some(root_file) = root_file else {
            continue;
        };
        let stored = read_stored_dacl(HANDLE(root_file.as_raw_handle() as _))?;
        if stored_dacl_names_sid(&stored, sid)? {
            return Err(format!(
                "compacted protected boundary {identity:?} retains the AppContainer ACE"
            ));
        }
        let mut tree_coverage = std::collections::HashSet::new();
        verify_tree_retained_aces(
            &root_file,
            sid,
            &propagation_pins,
            shared_propagation_evidence,
            Some(&mut tree_coverage),
        )?;
        coverage.extend(tree_coverage.iter().copied());
    }
    Ok(())
}

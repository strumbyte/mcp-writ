//! Transactional discovery-carve planning and policy emission.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Instant;

use super::super::ToolsListError;
#[cfg(target_os = "macos")]
use super::collapse::collapse_has_replaceable_ancestry;
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
use super::collapse::{
    CarvePlan, apply_collapses, collapsed_replacement_cost, filter_unscanned_plan, select_collapses,
};
#[cfg(target_os = "macos")]
use super::cpython_framework::SharedRuntime;
#[cfg(any(target_os = "linux", test))]
use super::roots::arg_parent_dirs;
use super::roots::grant_names_dir;
#[cfg(target_os = "macos")]
use super::sbpl::{
    ByteReestimate, SbplEstimateCache, estimate_discovery_sbpl_bytes, sbpl_denied_canonical_paths,
    sbpl_exec_map_index, select_byte_collapses,
};
use super::scan::{CarvedTree, carved_grant_paths_for_discovery};
use super::secrets::deny_covered_secrets;
#[cfg(target_os = "macos")]
use super::shared_dirs::SharedDirs;
use super::spellings::{canonicalize_deepest, exact_policy_path};
use super::{DISCOVERY_EXACT_GRANT_BUDGET, SECRET_SCAN_MAX_ENTRIES};
use crate::warden::DiscoveryGrants;

/// The self-test side of the carve: the probe's argument-parent
/// `dir/**` grants leave the same secrets reachable a discovery grant
/// would, so they are carved identically — while its
/// executable-parent grant is retained when it is a separate root.
/// A shared root supplies exact executable and argument files. `deadline` bounds the walk:
/// a caller that times out an in-flight scan still stops.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn carve_arg_grants(
    policy: &mut crate::policy::Policy,
    command: &[String],
    deadline: Option<Instant>,
) -> Result<DiscoveryGrants, ToolsListError> {
    let args = arg_parent_dirs(command);
    carve_roots_with_exec_map(
        policy,
        &args,
        &[],
        deadline,
        &[],
        &std::collections::BTreeSet::new(),
        &args,
        None,
    )
}

#[cfg(test)]
pub(in crate::legislator::tools_list) fn carve_roots(
    policy: &mut crate::policy::Policy,
    parents: &[PathBuf],
    preserve: &[PathBuf],
    deadline: Option<Instant>,
) -> Result<DiscoveryGrants, ToolsListError> {
    carve_roots_with_exec_map(
        policy,
        parents,
        preserve,
        deadline,
        &[],
        &std::collections::BTreeSet::new(),
        &[],
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn carve_roots_with_exec_map(
    policy: &mut crate::policy::Policy,
    parents: &[PathBuf],
    preserve: &[PathBuf],
    deadline: Option<Instant>,
    exec_map_dirs: &[PathBuf],
    launch_links: &std::collections::BTreeSet<PathBuf>,
    payload_roots: &[PathBuf],
    scan_launch_image: Option<&Path>,
) -> Result<DiscoveryGrants, ToolsListError> {
    carve_roots_with_limit_and_exec_map(
        policy,
        parents,
        preserve,
        deadline,
        DISCOVERY_EXACT_GRANT_BUDGET,
        exec_map_dirs,
        launch_links,
        payload_roots,
        scan_launch_image,
    )
}

/// Platform-flavored budget-refusal detail. Linux and Windows absorb
/// large exact carves, so crossing their budget is a genuine resource
/// bound; macOS crosses it because the seatbelt profile compiler cannot
/// physically compile the exact tree — naming the ceiling matters more
/// than naming the count, because the pre-collapse failure mode was a
/// `sandbox-exec` that hangs forever with no diagnostic at all.
#[cfg(target_os = "macos")]
pub(super) fn grant_budget_detail(needed: usize, grant_limit: usize) -> String {
    format!(
        "discovery requires {needed} filesystem grants, more than the limit of \
         {grant_limit}, even after collapsing every directory tree that can be \
         granted as a whole"
    )
}

/// See the macOS sibling.
#[cfg(not(target_os = "macos"))]
pub(super) fn grant_budget_detail(needed: usize, grant_limit: usize) -> String {
    format!("discovery requires {needed} filesystem grants, more than the limit of {grant_limit}")
}

/// Every directory whose listing finalization will suppress, precomputed
/// once for a cost pass. Costing and collapse selection otherwise repeated
/// the same reserved-path metadata reads and prefix scans for every scanned
/// directory.
#[cfg(target_os = "linux")]
pub(super) fn linux_suppressed_listing_ancestors(
    secrets: &[PathBuf],
    unscanned: &[PathBuf],
    deadline: Option<Instant>,
) -> Result<std::collections::HashSet<PathBuf>, String> {
    let mut suppressed = std::collections::HashSet::new();
    let mut insert_ancestors = |path: &Path| {
        for ancestor in path.ancestors() {
            suppressed.insert(ancestor.to_path_buf());
        }
    };
    for secret in secrets {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("carve deadline expired".to_string());
        }
        // Type-independent: READ_DIR is inherited beneath the grant, so a
        // reserved path that is a regular file now but a directory at launch
        // would expose everything created inside it through an ancestor's
        // listing grant. Suppressing by scan-time type would make the budget
        // selection and the emitted scopes depend on a type the filesystem
        // can flip afterwards.
        insert_ancestors(secret);
    }
    for path in unscanned {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("carve deadline expired".to_string());
        }
        insert_ancestors(path);
    }
    Ok(suppressed)
}

fn merge_scanned_identities(
    merged: &mut std::collections::HashMap<PathBuf, crate::fspriv::FileIdentity>,
    scanned: &[(PathBuf, crate::fspriv::FileIdentity)],
) -> Result<(), String> {
    for (path, identity) in scanned {
        match merged.entry(path.clone()) {
            std::collections::hash_map::Entry::Occupied(entry) => {
                if *entry.get() != *identity {
                    return Err(format!(
                        "overlapping scans disagree about the identity of '{}'",
                        path.display()
                    ));
                }
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(*identity);
            }
        }
    }
    Ok(())
}

pub(super) fn merge_scanned_directory_identities(
    merged: &mut std::collections::HashMap<PathBuf, crate::fspriv::FileIdentity>,
    tree: &CarvedTree,
) -> Result<(), String> {
    merge_scanned_identities(merged, &tree.directory_identities)
}

#[cfg(windows)]
pub(super) fn scanned_object_type_conflict(
    files: &std::collections::HashMap<PathBuf, crate::fspriv::FileIdentity>,
    directories: &std::collections::HashMap<PathBuf, crate::fspriv::FileIdentity>,
) -> Option<PathBuf> {
    files
        .keys()
        .find(|path| directories.contains_key(*path))
        .cloned()
}

#[cfg(test)]
pub(in crate::legislator::tools_list) fn carve_roots_with_limit(
    policy: &mut crate::policy::Policy,
    parents: &[PathBuf],
    preserve: &[PathBuf],
    deadline: Option<Instant>,
    grant_limit: usize,
) -> Result<DiscoveryGrants, ToolsListError> {
    carve_roots_with_limit_and_exec_map(
        policy,
        parents,
        preserve,
        deadline,
        grant_limit,
        &[],
        &std::collections::BTreeSet::new(),
        &[],
        None,
    )
}

#[cfg(test)]
#[cfg(windows)]
pub(in crate::legislator::tools_list) fn carve_roots_with_payload_roots(
    policy: &mut crate::policy::Policy,
    parents: &[PathBuf],
    preserve: &[PathBuf],
    deadline: Option<Instant>,
    payload_roots: &[PathBuf],
) -> Result<DiscoveryGrants, ToolsListError> {
    carve_roots_with_exec_map(
        policy,
        parents,
        preserve,
        deadline,
        &[],
        &std::collections::BTreeSet::new(),
        payload_roots,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn carve_roots_with_limit_and_exec_map(
    policy: &mut crate::policy::Policy,
    parents: &[PathBuf],
    preserve: &[PathBuf],
    deadline: Option<Instant>,
    grant_limit: usize,
    _exec_map_dirs: &[PathBuf],
    _launch_links: &std::collections::BTreeSet<PathBuf>,
    payload_roots: &[PathBuf],
    scan_launch_image: Option<&Path>,
) -> Result<DiscoveryGrants, ToolsListError> {
    // Transactional by construction: the scan may time out or fail after
    // several roots were processed, and a partially carved policy must
    // never be reusable by a retry. Build the complete replacement first;
    // `policy` is exchanged only after the final deny pass succeeds.
    #[cfg(target_os = "macos")]
    let scan_started = std::time::SystemTime::now();
    let mut next = policy.clone();
    next.fs.read_only.retain(|entry| {
        !parents
            .iter()
            .any(|p| grant_names_dir(entry, p) && !preserve.contains(p))
    });
    let mut budget = SECRET_SCAN_MAX_ENTRIES;
    let mut secrets = Vec::new();
    let error = |parent: &Path, detail: String| {
        ToolsListError::ProcessSpawn(io::Error::other(format!(
            "cannot carve a secret-free discovery grant for '{}': {detail}",
            parent.display()
        )))
    };
    // Scan every root before planning any grant: collapsibility is a
    // property of the *merged* secret evidence — overlapping roots mean a
    // secret recorded by one root's walk can sit beneath a clean subtree
    // of another, and neither scan alone proves that corner clean.
    let mut trees = Vec::new();
    let mut unscanned = Vec::new();
    let mut unscanned_seen = std::collections::HashSet::new();
    #[cfg(windows)]
    let mut ungrantable = Vec::new();
    #[cfg(windows)]
    let mut ungrantable_seen = std::collections::HashSet::new();
    for parent in parents {
        // Protected-runtime filtering is an availability exception for
        // optional OS install corners. Argument payload roots are required
        // inputs, not optional runtime surface: an unreachable payload must
        // remain exact evidence and fail closed instead of disappearing.
        let allow_protected_filter = !payload_roots
            .iter()
            .any(|payload| crate::fsoverlap::path_spellings_equal(payload, parent));
        let tree = carved_grant_paths_for_discovery(
            parent,
            &mut budget,
            deadline,
            allow_protected_filter,
            scan_launch_image,
        )
        .map_err(|detail| error(parent, detail))?;
        secrets.extend(tree.secrets.iter().cloned());
        for path in &tree.unscanned {
            if unscanned_seen.insert(path.clone()) {
                unscanned.push(path.clone());
            }
        }
        #[cfg(windows)]
        for path in &tree.ungrantable {
            if ungrantable_seen.insert(path.clone()) {
                ungrantable.push(path.clone());
            }
        }
        trees.push((parent, tree));
    }
    let mut preserved_scan_incomplete = std::collections::HashSet::new();
    for parent in parents {
        if !preserve.contains(parent) {
            continue;
        }
        if unscanned
            .iter()
            .any(|path| path.starts_with(parent) || parent.starts_with(path))
        {
            preserved_scan_incomplete.insert(parent.clone());
            next.fs
                .read_only
                .retain(|entry| !grant_names_dir(entry, parent));
        }
    }

    // Merge the emissions exactly the way the per-root loop deduplicated
    // them: a file scanned through two overlapping roots is one grant,
    // a directory listed once stays listed once.
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    let mut plan = CarvePlan {
        files: Default::default(),
        directories: Default::default(),
        collapsed: Vec::new(),
        #[cfg(windows)]
        collapsed_exact: std::collections::HashMap::new(),
    };
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    let mut merged_files: std::collections::BTreeSet<PathBuf> = Default::default();
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    let mut scanned_directory_identities = std::collections::HashMap::new();
    #[cfg(windows)]
    let mut scanned_file_identities = std::collections::HashMap::new();
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    let mut preserved_payload_entries = Vec::new();
    for (parent, tree) in trees {
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        if payload_roots
            .iter()
            .any(|payload| crate::fsoverlap::path_spellings_equal(payload, parent))
        {
            preserved_payload_entries.extend(tree.files.iter().cloned());
            preserved_payload_entries.extend(tree.directories.iter().cloned());
        }
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        merge_scanned_directory_identities(&mut scanned_directory_identities, &tree)
            .map_err(|detail| error(parent, detail))?;
        #[cfg(windows)]
        merge_scanned_identities(&mut scanned_file_identities, &tree.file_identities)
            .map_err(|detail| error(parent, detail))?;
        let keep_parent = preserve.contains(parent)
            && !preserved_scan_incomplete.contains(parent)
            && next.fs.read_only.iter().any(|g| grant_names_dir(g, parent));
        if keep_parent {
            continue;
        }
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        {
            for directory in &tree.directories {
                exact_policy_path(directory).map_err(|detail| error(parent, detail))?;
                plan.directories.insert(directory.clone());
            }
            for file in &tree.files {
                exact_policy_path(file).map_err(|detail| error(parent, detail))?;
                plan.files.insert(file.clone());
            }
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            let _ = parent;
            merged_files.extend(tree.files);
        }
    }
    #[cfg(windows)]
    if let Some(conflict) =
        scanned_object_type_conflict(&scanned_file_identities, &scanned_directory_identities)
    {
        return Err(error(
            &conflict,
            "overlapping scans observed both a regular file and a directory".to_owned(),
        ));
    }
    // Computed in the enclosing function scope: the same suppression set
    // must reach both the cost pass inside the merge block and the linux
    // finalization loop below — a block-local binding does not.
    #[cfg(target_os = "linux")]
    let suppressed_listings = linux_suppressed_listing_ancestors(&secrets, &unscanned, deadline)
        .map_err(|detail| {
            error(
                parents
                    .first()
                    .map_or_else(|| Path::new(""), |p| p.as_path()),
                detail,
            )
        })?;
    #[cfg(target_os = "macos")]
    let watched;
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        let parent = parents
            .first()
            .map_or_else(|| Path::new(""), |p| p.as_path());
        filter_unscanned_plan(&mut plan, &unscanned, &preserved_payload_entries, deadline)
            .map_err(|detail| error(parent, detail))?;
        #[cfg(target_os = "macos")]
        let shared_runtime = SharedRuntime::for_launch(scan_launch_image, &plan);
        #[cfg(target_os = "macos")]
        let shared_dirs = SharedDirs::for_launch(scan_launch_image, &plan, scan_started);
        #[cfg(target_os = "macos")]
        let answers = std::cell::RefCell::new(std::collections::HashMap::new());
        // Every round below asks again; the spawn repeats the check itself.
        #[cfg(target_os = "macos")]
        let replaceable = |dir: &Path| {
            if let Some(answer) = answers.borrow().get(dir) {
                return *answer;
            }
            let answer = (collapse_has_replaceable_ancestry(dir) || shared_dirs.seal(dir))
                && !shared_dirs.permits(dir)
                && !shared_runtime.permits(dir);
            answers.borrow_mut().insert(dir.to_path_buf(), answer);
            answer
        };
        #[cfg(not(target_os = "macos"))]
        let replaceable = |_: &Path| false;

        // The backend resource count the plan costs: one per distinct
        // directory listing, one per exact file the policy does not already
        // spell, plus each collapsed subtree's backend-specific replacement
        // resources. Files already covered by a pre-existing grant cost
        // nothing — same rule the streaming emission applied.
        let seen: std::collections::HashSet<String> = next.fs.read_only.iter().cloned().collect();
        let uncosted = |path: &Path| exact_policy_path(path).is_ok_and(|s| seen.contains(&s));
        #[cfg(target_os = "linux")]
        let dir_costed = |path: &Path| !suppressed_listings.contains(path);
        #[cfg(not(target_os = "linux"))]
        let dir_costed = |_: &Path| true;
        let cost = |plan: &CarvePlan| -> usize {
            plan.directories.iter().filter(|d| dir_costed(d)).count()
                + plan.files.iter().filter(|f| !uncosted(f)).count()
                + plan
                    .collapsed
                    .iter()
                    .map(|c| {
                        collapsed_replacement_cost(
                            cfg!(windows),
                            uncosted(c),
                            plan.directories.contains(c),
                        )
                    })
                    .sum::<usize>()
        };
        // Blocked paths: the merged secret evidence plus every deny
        // the policy already carries — a recursive grant covering
        // either would re-allow it. Scanned paths are canonical, so
        // a deny spelled through a symlinked ancestor must compare
        // in the same shape — resolved best-effort, with the
        // spelling itself as the fallback for spellings nothing can
        // resolve (glob components resolve to nothing and simply
        // never match a scanned path, which is the fail-safe
        // direction). A missing leaf does not make the deny
        // irrelevant: the recursive grant covers entries created
        // after the scan, so a forward-looking deny inside the tree
        // must still seal it — resolution therefore reattaches the
        // missing suffix to the deepest existing ancestor.
        // Entries the scan itself could not stat block exactly the
        // same way: their subtree was never proven secret-free. Fully
        // scanned but ungrantable objects block collapse too because
        // recursive ACL propagation across them cannot be proven.
        let mut blocked: Vec<PathBuf> = secrets.clone();
        blocked.extend(unscanned.iter().cloned());
        #[cfg(windows)]
        blocked.extend(ungrantable.iter().cloned());
        // This launch creates its store after the scan if it is missing.
        #[cfg(windows)]
        blocked.extend(crate::warden::active_recovery_store().map(Path::to_path_buf));
        let mut total = cost(&plan);
        // Deny resolution touches the filesystem; keep the historical
        // count-only platforms free of that work when no count pressure
        // applies. macOS always needs the blocked set for its byte pass.
        if total > grant_limit || cfg!(target_os = "macos") {
            // Resolution touches the filesystem once per deny; a large deny
            // list must not extend an expired carve past its budget.
            for denied in &next.fs.denied_paths {
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    return Err(error(parent, "carve deadline expired".to_owned()));
                }
                blocked.push(canonicalize_deepest(Path::new(denied)));
            }
        }
        if total > grant_limit {
            let costed = |path: &Path| !uncosted(path);
            let collapses = select_collapses(
                &plan,
                &blocked,
                total,
                grant_limit,
                &costed,
                &dir_costed,
                cfg!(windows),
                &replaceable,
                deadline,
            )
            .map_err(|detail| error(parent, detail))?;
            apply_collapses(&mut plan, &collapses);
            total = cost(&plan);
            if total > grant_limit {
                let parent = parents
                    .first()
                    .map_or_else(|| Path::new(""), |p| p.as_path());
                return Err(error(parent, grant_budget_detail(total, grant_limit)));
            }
        }
        // macOS has a second, physical budget: the count of entries can
        // fit while their SBPL text cannot compile. The count pass above
        // remains unchanged; this pass only adds further collapses when
        // the renderer-shaped byte estimate crosses the seatbelt ceiling.
        // Each round re-estimates the whole plan, so shared ancestor
        // savings and subsumed nested collapses are accounted exactly in
        // the accepted state rather than accumulated speculatively.
        #[cfg(target_os = "macos")]
        {
            let parent = parents
                .first()
                .map_or_else(|| Path::new(""), |p| p.as_path());
            if deadline.is_some_and(|d| Instant::now() >= d) {
                return Err(error(parent, "carve deadline expired".to_owned()));
            }
            let ceiling = crate::warden::macos_sandbox::SBPL_COMPILE_CEILING_BYTES;
            let mut estimate_cache = SbplEstimateCache::default();
            let map_dirs = sbpl_exec_map_index(_exec_map_dirs, &mut estimate_cache);
            let denied_canon = sbpl_denied_canonical_paths(&next, &mut estimate_cache);
            let mut profile_bytes = estimate_discovery_sbpl_bytes(
                &next,
                &plan,
                &map_dirs,
                &denied_canon,
                &unscanned,
                _launch_links,
                &mut estimate_cache,
                deadline,
            )
            .map_err(|detail| error(parent, detail))?;
            while profile_bytes > ceiling {
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    return Err(error(parent, "carve deadline expired".to_owned()));
                }
                let collapses = {
                    let mut reestimate = ByteReestimate {
                        policy: &next,
                        map_dirs: &map_dirs,
                        denied_canon: &denied_canon,
                        unscanned: &unscanned,
                        launch_links: _launch_links,
                        cache: &mut estimate_cache,
                        current_bytes: profile_bytes,
                        deadline,
                    };
                    select_byte_collapses(
                        &plan,
                        &blocked,
                        &uncosted,
                        total,
                        grant_limit,
                        ceiling,
                        &replaceable,
                        &mut reestimate,
                    )
                    .map_err(|detail| error(parent, detail))?
                };
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    return Err(error(parent, "carve deadline expired".to_owned()));
                }
                if collapses.is_empty() {
                    break;
                }
                apply_collapses(&mut plan, &collapses);
                total = cost(&plan);
                profile_bytes = estimate_discovery_sbpl_bytes(
                    &next,
                    &plan,
                    &map_dirs,
                    &denied_canon,
                    &unscanned,
                    _launch_links,
                    &mut estimate_cache,
                    deadline,
                )
                .map_err(|detail| error(parent, detail))?;
            }
            // Exhaustion is deliberately not a new legislator-side
            // refusal. The remaining exact entries are the most precise
            // evidence for the backend's existing oversize-profile
            // error, and `sbpl_profile_for_spawn` stays the authoritative
            // fail-closed gate at the real compile ceiling.
            let mut snapshot = shared_runtime
                .watch(&plan.collapsed)
                .map_err(ToolsListError::RuntimeChanged)?;
            snapshot.include(
                shared_dirs
                    .watch(&plan.collapsed)
                    .map_err(ToolsListError::RuntimeChanged)?,
            );
            watched = snapshot;
        }
    }
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    let mut scopes = DiscoveryGrants::default();
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    let scopes = DiscoveryGrants::default();
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        scopes.unscanned = unscanned.iter().cloned().collect();
        #[cfg(target_os = "macos")]
        {
            scopes.watched = watched;
        }
        #[cfg(windows)]
        {
            scopes.ungrantable = ungrantable.iter().cloned().collect();
        }
    }
    let mut seen: std::collections::HashSet<String> = next.fs.read_only.iter().cloned().collect();
    #[cfg(target_os = "linux")]
    let preexisting_spellings = seen.clone();
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        for directory in &plan.directories {
            scopes.directories.insert(directory.clone());
        }
        scopes.collapsed = plan.collapsed.iter().cloned().collect();
        #[cfg(windows)]
        {
            scopes.collapsed_exact = plan.collapsed_exact.clone();
            scopes.file_identities = scanned_file_identities;
        }
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        for collapse in &plan.collapsed {
            let Some(identity) = scanned_directory_identities.get(collapse) else {
                return Err(error(
                    collapse,
                    "collapsed directory scan identity missing".to_owned(),
                ));
            };
            scopes
                .collapsed_identities
                .insert(collapse.clone(), *identity);
        }
        #[cfg(windows)]
        {
            scopes.directory_identities = scanned_directory_identities;
        }
        // Collapsed subtrees spell their recursive grant first — emission
        // order is cosmetic, but a stable one keeps profiles diffable.
        for collapse in &plan.collapsed {
            let s = exact_policy_path(collapse).map_err(|detail| error(collapse, detail))?;
            if seen.insert(s.clone()) {
                next.fs.read_only.push(s);
            }
        }
        for grant in &plan.files {
            let s = exact_policy_path(grant).map_err(|detail| error(grant, detail))?;
            scopes.files.insert(grant.clone());
            if seen.insert(s.clone()) {
                next.fs.read_only.push(s);
            }
        }
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        // No backend on this target tracks grant granularity — enforce
        // the budget on the merged exact files directly.
        let cost = merged_files
            .iter()
            .filter(|f| exact_policy_path(f).is_ok_and(|s| !seen.contains(&s)))
            .count();
        if cost > grant_limit {
            let parent = parents
                .first()
                .map_or_else(|| Path::new(""), |p| p.as_path());
            return Err(error(parent, grant_budget_detail(cost, grant_limit)));
        }
        for grant in &merged_files {
            let s = exact_policy_path(grant).map_err(|detail| error(grant, detail))?;
            if seen.insert(s.clone()) {
                next.fs.read_only.push(s);
            }
        }
    }
    // Linux READ_DIR is inherited. Emission must use exactly the conservative
    // suppression set costing used: re-reading a reserved path here could
    // observe a directory changed into a regular file and re-admit a listing
    // the budget selection never counted. Unscanned entries are already part
    // of that same set.
    #[cfg(target_os = "linux")]
    {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            let parent = parents
                .first()
                .map_or_else(|| Path::new(""), |p| p.as_path());
            return Err(error(parent, "carve deadline expired".to_owned()));
        }
        for parent in &suppressed_listings {
            scopes.directories.remove(parent);
        }
    }
    // Finalization can remove listing scopes after budget selection. Measure
    // the committed Linux shape itself before exchanging the policy: a budget
    // decision made against a pre-suppression plan must never admit a larger
    // final grant set than the backend ceiling.
    #[cfg(target_os = "linux")]
    {
        let preexisting =
            |path: &Path| exact_policy_path(path).is_ok_and(|s| preexisting_spellings.contains(&s));
        let final_total = scopes.directories.len()
            + plan.files.iter().filter(|f| !preexisting(f)).count()
            + plan
                .collapsed
                .iter()
                .map(|c| {
                    collapsed_replacement_cost(false, preexisting(c), plan.directories.contains(c))
                })
                .sum::<usize>();
        if final_total > grant_limit {
            let parent = parents
                .first()
                .map_or_else(|| Path::new(""), |p| p.as_path());
            return Err(error(parent, grant_budget_detail(final_total, grant_limit)));
        }
    }
    deny_covered_secrets(&mut next, &secrets, deadline).map_err(|detail| {
        ToolsListError::ProcessSpawn(io::Error::other(format!(
            "cannot finalize secret-free discovery grants: {detail}"
        )))
    })?;
    // The deadline bounds the whole carve, not just the walk: a scan
    // that finished inside its budget still must not commit grants
    // whose planning and coverage pass ran past the caller's limit —
    // the secret list being empty skips those passes' own checks.
    if deadline.is_some_and(|d| Instant::now() >= d) {
        let parent = parents
            .first()
            .map_or_else(|| Path::new(""), |p| p.as_path());
        return Err(error(parent, "carve deadline expired".to_owned()));
    }
    *policy = next;
    Ok(scopes)
}

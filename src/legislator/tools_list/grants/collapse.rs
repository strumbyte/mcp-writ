//! Carve-plan bookkeeping and count-driven collapse selection.

#[cfg(target_os = "macos")]
use std::io;
use std::path::{Path, PathBuf};
use std::time::Instant;

use super::spellings::{glob_pattern_seals_candidate, overlap_components};

/// The emission plan a merged scan produces before any grant is spelled:
/// exact files, directory listings, and the collapsed subtrees selected
/// under budget pressure. Keeping the plan explicit makes the cost model
/// (and its collapse) auditable without touching the policy.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
#[derive(Clone)]
pub(super) struct CarvePlan {
    /// Exact scanned files — one literal grant each.
    pub(super) files: std::collections::BTreeSet<PathBuf>,
    /// Scanned directories keeping a listing grant. Collapsed subtrees
    /// stay listed themselves; their strict descendants do not — the
    /// recursive grant already enumerates them.
    pub(super) directories: std::collections::BTreeSet<PathBuf>,
    /// Secret-free subtrees granted recursively instead of exactly.
    pub(super) collapsed: Vec<PathBuf>,
    /// Windows fallback input: the exact files first, then the directory
    /// listings each collapsed root replaced. Kept separate from the
    /// emission sets because those sets must carry only the winning form.
    #[cfg(windows)]
    pub(super) collapsed_exact: std::collections::HashMap<PathBuf, (Vec<PathBuf>, Vec<PathBuf>)>,
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(super) fn filter_unscanned_plan(
    plan: &mut CarvePlan,
    unscanned: &[PathBuf],
    preserved: &[PathBuf],
    deadline: Option<Instant>,
) -> Result<(), String> {
    if unscanned.is_empty() {
        return Ok(());
    }
    let preserved_index: std::collections::HashSet<Vec<String>> = preserved
        .iter()
        .map(|path| overlap_components(path))
        .collect();
    let mut index = std::collections::HashSet::with_capacity(unscanned.len());
    for path in unscanned {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("carve deadline expired".to_string());
        }
        index.insert(overlap_components(path));
    }
    let filter_set = |set: &mut std::collections::BTreeSet<PathBuf>| -> Result<(), String> {
        let expired = std::cell::Cell::new(false);
        {
            let mut extracting = set.extract_if(.., |path| {
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    expired.set(true);
                    true
                } else {
                    let components = overlap_components(path);
                    !preserved_index.contains(&components)
                        && (1..=components.len()).any(|len| index.contains(&components[..len]))
                }
            });
            for _ in extracting.by_ref() {
                if expired.get() {
                    break;
                }
            }
        }
        if expired.get() {
            return Err("carve deadline expired".to_string());
        }
        Ok(())
    };
    filter_set(&mut plan.files)?;
    filter_set(&mut plan.directories)?;
    Ok(())
}

#[cfg(windows)]
pub(super) fn host_can_write_dac(path: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC)
        .custom_flags(windows::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(path)
        .is_ok()
}

/// Directories collapse must never widen over blocked evidence: exact
/// blocked paths seal every scanned ancestor, while glob denies seal
/// every candidate whose recursive tree can intersect the pattern.
/// The blocked set is split once — exact entries drive only the ancestor
/// pass (the candidate comparison never answers them), and preprocessed
/// glob component vectors drive only the intersection pass (their
/// spelling's literal prefix is not evidence: `root` in `root/*/private`
/// seals through the intersection machine exactly when a match can
/// exist, not merely because it is a path prefix of the spelling).
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(super) fn sealed_collapse_dirs(
    plan: &CarvePlan,
    blocked: &[PathBuf],
    deadline: Option<Instant>,
) -> Result<std::collections::HashSet<PathBuf>, String> {
    let expired = || deadline.is_some_and(|d| Instant::now() >= d);
    let mut exact_patterns = Vec::new();
    let mut glob_patterns: Vec<Vec<String>> = Vec::new();
    for b in blocked {
        if expired() {
            return Err("carve deadline expired".to_string());
        }
        let components = overlap_components(b);
        if components.iter().any(|c| c == "*" || c == "**") {
            glob_patterns.push(components);
        } else {
            exact_patterns.push(components);
        }
    }
    #[derive(Default)]
    struct ExactPrefixNode {
        children: std::collections::HashMap<String, ExactPrefixNode>,
        terminal: bool,
        subtree_terminal: bool,
    }
    impl ExactPrefixNode {
        fn insert(&mut self, components: &[String]) {
            self.subtree_terminal = true;
            let Some((first, rest)) = components.split_first() else {
                self.terminal = true;
                return;
            };
            self.children.entry(first.clone()).or_default().insert(rest);
        }

        fn overlaps(&self, components: &[String]) -> bool {
            let mut node = self;
            if node.terminal {
                return true;
            }
            for component in components {
                let Some(next) = node.children.get(component) else {
                    return false;
                };
                node = next;
                if node.terminal {
                    return true;
                }
            }
            node.subtree_terminal
        }
    }
    let mut exact_index = ExactPrefixNode::default();
    for pattern in &exact_patterns {
        exact_index.insert(pattern);
    }
    let mut sealed = std::collections::HashSet::new();
    #[cfg(windows)]
    for dir in &plan.directories {
        if expired() {
            return Err("carve deadline expired".to_string());
        }
        if !host_can_write_dac(dir) {
            for ancestor in dir.ancestors() {
                if plan.directories.contains(ancestor) {
                    sealed.insert(ancestor.to_path_buf());
                }
            }
        }
    }
    for dir in &plan.directories {
        if expired() {
            return Err("carve deadline expired".to_string());
        }
        let candidate = overlap_components(dir);
        // An exact blocked path seals in both directions: at-or-above it
        // because the recursive grant is indivisible, and at-or-beneath it
        // because the denied object itself sits inside that recursive tree.
        // Compare the folded component form rather than Path::starts_with:
        // Windows scan spellings and canonicalized deny spellings may differ
        // only by case or verbatim prefix shape while naming one tree.
        if exact_index.overlaps(&candidate)
            || glob_patterns
                .iter()
                .any(|pattern| glob_pattern_seals_candidate(&candidate, pattern))
        {
            sealed.insert(dir.clone());
        }
    }
    Ok(sealed)
}

/// The scanned directories as a forest. Charging an entry to the directory
/// that contains it and rolling the totals up once gives every directory the
/// sum over its whole subtree without walking each entry's ancestors.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(super) struct DirectoryTree<'a> {
    /// In path order, so a directory follows everything that contains it.
    pub(super) dirs: Vec<&'a Path>,
    index: std::collections::HashMap<&'a Path, usize>,
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
impl<'a> DirectoryTree<'a> {
    pub(super) fn new(directories: &'a std::collections::BTreeSet<PathBuf>) -> Self {
        let dirs: Vec<&Path> = directories.iter().map(PathBuf::as_path).collect();
        let index = dirs.iter().enumerate().map(|(i, dir)| (*dir, i)).collect();
        Self { dirs, index }
    }

    /// The nearest scanned directory strictly above `path`.
    pub(super) fn containing(&self, path: &Path) -> Option<usize> {
        path.ancestors()
            .skip(1)
            .find_map(|a| self.index.get(a).copied())
    }

    /// Add each directory's total to every scanned directory above it.
    pub(super) fn roll_up(&self, totals: &mut [usize]) {
        for i in (0..self.dirs.len()).rev() {
            if let Some(parent) = self.containing(self.dirs[i]) {
                totals[parent] = totals[parent].saturating_add(totals[i]);
            }
        }
    }
}

/// Fold one newly selected collapse into the emission plan. A later
/// containing collapse subsumes earlier nested selections; dropping those
/// redundant recursive entries is both the correct semantics and the byte
/// accounting the next estimate will use.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(super) fn apply_collapses(plan: &mut CarvePlan, collapses: &[PathBuf]) {
    if collapses.is_empty() {
        return;
    }
    for collapse in collapses {
        if plan.collapsed.iter().any(|c| c == collapse) {
            continue;
        }
        plan.collapsed
            .retain(|existing| existing == collapse || !existing.starts_with(collapse));
        plan.collapsed.push(collapse.clone());
    }
    let collapsed_set: std::collections::HashSet<PathBuf> =
        plan.collapsed.iter().cloned().collect();
    #[cfg(windows)]
    {
        let mut exact: std::collections::HashMap<PathBuf, (Vec<PathBuf>, Vec<PathBuf>)> = plan
            .collapsed
            .iter()
            .map(|collapse| (collapse.clone(), (Vec::new(), Vec::new())))
            .collect();
        // Collapse selection rejects nested overlaps, so each exact entry
        // has at most one selected ancestor. One ancestor walk per entry
        // assigns it directly instead of rescanning the whole plan once
        // per collapse.
        for file in &plan.files {
            if let Some(root) = file.ancestors().find(|a| collapsed_set.contains(*a))
                && let Some((files, _)) = exact.get_mut(root)
            {
                files.push(file.clone());
            }
        }
        for directory in &plan.directories {
            if let Some(root) = directory.ancestors().find(|a| collapsed_set.contains(*a))
                && let Some((_, directories)) = exact.get_mut(root)
            {
                directories.push(directory.clone());
            }
        }
        plan.collapsed_exact = exact;
    }
    // Paths sort by component, so a tree directly follows its root: the last
    // outermost collapse at or before a path is the only one that can hold it.
    let mut sorted: Vec<&PathBuf> = plan.collapsed.iter().collect();
    sorted.sort();
    let mut outermost: Vec<&PathBuf> = Vec::new();
    for collapse in sorted {
        if !outermost.last().is_some_and(|o| collapse.starts_with(o)) {
            outermost.push(collapse);
        }
    }
    let covered = |path: &PathBuf| {
        let after = outermost.partition_point(|collapse| *collapse <= path);
        after > 0 && path.starts_with(outermost[after - 1])
    };
    plan.files.retain(|f| !covered(f));
    plan.directories
        .retain(|d| collapsed_set.contains(d) || !covered(d));
}

/// Select secret-free subtrees for hierarchical collapse, largest exact-
/// grant savings first, until `total` fits `grant_limit` or nothing
/// positive-saving remains. A directory is a candidate only when no
/// blocked path (a reserved secret the scan recorded, or a pre-existing
/// policy deny) sits at or beneath it — collapsing there would either
/// re-grant the secret or collide with the deny every backend enforces.
///
/// Savings are exact: collapsing `dir` removes its strict-descendant
/// listings and every exact file beneath it, and costs one recursive
/// grant, so a lone file in a flat directory never "collapses" — the
/// recursive spelling would cost the same resource while widening later
/// additions for nothing.
#[cfg(target_os = "macos")]
pub(super) fn collapse_has_replaceable_ancestry(dir: &Path) -> bool {
    match crate::fspriv::require_unreplaceable_ancestry(dir) {
        Ok(()) => false,
        // Scanned production roots exist; a synthetic unit-test path may
        // not. Disappearance is already scan evidence, while a permission
        // or ownership failure is the replaceability this gate excludes.
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

/// Backend-aligned cost of one collapsed entry. Windows retains one
/// pre-resume verification handle for every collapsed tree. Its pinned ACL
/// object costs another resource only when neither a pre-existing policy
/// spelling nor the tree's scan-time directory listing already pins that
/// same object. Other backends spend one rule for a new spelling and
/// nothing for a spelling the policy already had.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(super) fn collapsed_replacement_cost(
    windows_accounting: bool,
    preexisting: bool,
    listing_shares_acl_object: bool,
) -> usize {
    if !windows_accounting {
        return usize::from(!preexisting);
    }
    1 + usize::from(!preexisting && !listing_shares_acl_object)
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
#[allow(clippy::too_many_arguments)]
pub(super) fn select_collapses(
    plan: &CarvePlan,
    blocked: &[PathBuf],
    mut total: usize,
    grant_limit: usize,
    costed: &dyn Fn(&Path) -> bool,
    dir_costed: &dyn Fn(&Path) -> bool,
    windows_accounting: bool,
    replaceable: &dyn Fn(&Path) -> bool,
    deadline: Option<Instant>,
) -> Result<Vec<PathBuf>, String> {
    use std::collections::{BTreeSet, HashSet};
    // Upward attribution: every entry charges each of its ancestors in
    // the scanned set, so `savings` reads directly off the maps. Scan
    // paths share canonical prefix trees, so ancestor membership is
    // gapless — a dir either is or is not in the scanned forest. Only
    // entries that actually cost a grant count toward savings — a file
    // the policy already spells is free, and collapsing it away saves
    // nothing (the same accounting `cost` applies to the plan).
    let tree = DirectoryTree::new(&plan.directories);
    let mut beneath = vec![0usize; tree.dirs.len()];
    for file in plan.files.iter().filter(|f| costed(f)) {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("carve deadline expired".to_string());
        }
        if let Some(i) = tree.containing(file) {
            beneath[i] += 1;
        }
    }
    for dir in plan.directories.iter().filter(|d| dir_costed(d)) {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("carve deadline expired".to_string());
        }
        if let Some(i) = tree.containing(dir) {
            beneath[i] += 1;
        }
    }
    tree.roll_up(&mut beneath);

    let sealed = sealed_collapse_dirs(plan, blocked, deadline)?;
    let mut candidates: Vec<(usize, PathBuf)> = Vec::new();
    for (dir, savings) in plan.directories.iter().zip(beneath) {
        if sealed.contains(dir) {
            continue;
        }
        // The recursive entry replacing those listings + files costs
        // this platform's recursive replacement resources — nothing
        // when the policy already spells it — so net savings is their
        // sum minus that cost. A collapse that cannot lower the real
        // total is rejected before touching the filesystem: widening
        // later additions for nothing is never a trade.
        let entry_cost = collapsed_replacement_cost(
            windows_accounting,
            !costed(dir),
            plan.directories.contains(dir),
        );
        let Some(savings) = savings.checked_sub(entry_cost).filter(|s| *s > 0) else {
            continue;
        };
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("carve deadline expired".to_string());
        }
        candidates.push((savings, dir.clone()));
    }
    // Largest-first: ties are broken by path for a deterministic plan.
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let mut accepted: Vec<PathBuf> = Vec::new();
    let mut accepted_set: HashSet<PathBuf> = HashSet::new();
    // Path ordering is component-wise, so a directory's descendants are
    // contiguous in this set. That makes an already accepted collapse
    // inside a later containing candidate cheap to find.
    let mut accepted_order: BTreeSet<PathBuf> = BTreeSet::new();
    for (savings, dir) in candidates {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("carve deadline expired".to_string());
        }
        if total <= grant_limit {
            break;
        }
        // Candidates beneath an accepted collapse are already covered.
        // A child can sort before its parent when their replacement costs
        // differ; the parent's initial savings then double-count entries
        // the child already removed. Reject that containing candidate
        // rather than widening the tree on overlapping savings. Disjoint
        // candidates remain independent and eligible.
        let contains_accepted = accepted_order
            .range(dir.clone()..)
            .next()
            .is_some_and(|accepted| accepted.starts_with(&dir));
        if contains_accepted || dir.ancestors().skip(1).any(|a| accepted_set.contains(a)) {
            continue;
        }
        // Asked last: the answer inspects every ancestor on disk.
        if replaceable(&dir) {
            continue;
        }
        accepted_set.insert(dir.clone());
        accepted_order.insert(dir.clone());
        accepted.push(dir);
        total = total.saturating_sub(savings);
    }
    Ok(accepted)
}

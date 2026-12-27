//! macOS seatbelt-profile byte estimation and byte-driven collapse selection.

use std::path::{Path, PathBuf};
use std::time::Instant;

use super::collapse::{CarvePlan, apply_collapses, sealed_collapse_dirs};
use super::spellings::{canonicalize_deepest, exact_policy_path};

/// Fixed SBPL prologue/epilog cost the discovery plan does not control:
/// deny-default process, system-library, mach, network, and fixed
/// ancestor rules. The renderer's invariant skeleton is about 3.4 KiB
/// when a shallow tmpdir spelling is included; the actual private tmpdir
/// line and its variable-depth ancestor/read chains are charged separately
/// below, so 4 KiB is deliberately conservative rather than a precise
/// base measurement. Discovery builds no network allow rules; every
/// filesystem, discovery, exec-map, and ancestor line that varies with
/// the carve is accounted separately.
#[cfg(target_os = "macos")]
pub(super) const SBPL_FIXED_PROFILE_BYTES: usize = 4 * 1024;

/// The renderer's own SBPL escaping, leniently: paths carrying control
/// characters the strict form refuses are returned raw. Such a path
/// fails `escape_sbpl_path` at render time whatever the plan looks like,
/// so the estimate for a tree containing one never decides anything —
/// measuring it approximately cannot mislead a launch that will exist.
#[cfg(target_os = "macos")]
pub(super) fn sbpl_escape_lenient(text: &str) -> String {
    crate::warden::macos_sandbox::escape_sbpl_path(text).unwrap_or_else(|_| text.to_string())
}

/// Byte measurement is `.len()` of the same rule constructors the
/// spawn-side renderer emits — see the constructor block in
/// `macos_sandbox`. The estimate therefore tracks the rendered shape
/// exactly for every line it charges; what remains approximate is only
/// *which* lines exist (the fixed-skeleton margin and the walk-input
/// analysis), never their shape.
#[cfg(target_os = "macos")]
pub(super) fn sbpl_path_escaped(path: &Path) -> String {
    sbpl_escape_lenient(&path.to_string_lossy())
}

/// The renderer's own canonicalization rule (`canonical_grant_path`):
/// keep stripping on *any* failure, not only a missing component, and
/// fall back to the original spelling when nothing resolves. Shared
/// rather than mirrored so the estimate resolves exactly the paths the
/// renderer will. Keep this separate from the deny-sealing helper,
/// whose missing-only rule is a security comparison rather than an
/// estimate of the renderer's behavior.
#[cfg(target_os = "macos")]
pub(super) fn canonicalize_sbpl_estimate(spelled: &Path) -> PathBuf {
    PathBuf::from(crate::warden::macos_sandbox::canonical_grant_path(
        &spelled.to_string_lossy(),
    ))
}

/// Canonicalization and symlink facts are stable for one carve-planning
/// pass and otherwise dominate byte re-estimation cost. Cache them across
/// the iterative collapse passes; the scan's proof itself is already a
/// snapshot of the same tree.
#[cfg(target_os = "macos")]
#[derive(Default)]
pub(super) struct SbplEstimateCache {
    canonical: std::collections::HashMap<PathBuf, PathBuf>,
    symlinks: std::collections::HashMap<PathBuf, bool>,
    synthetic_tmpdir: Option<PathBuf>,
}

#[cfg(target_os = "macos")]
impl SbplEstimateCache {
    fn synthetic_tmpdir(&mut self) -> PathBuf {
        if let Some(cached) = &self.synthetic_tmpdir {
            return cached.clone();
        }
        let host_tmpdir = std::env::temp_dir(); // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let resolved =
            canonicalize_deepest(&host_tmpdir.join(format!("mcp-writ-sbx-{}", "9".repeat(96))));
        self.synthetic_tmpdir = Some(resolved.clone());
        resolved
    }

    fn canonical(&mut self, path: &Path) -> PathBuf {
        if let Some(cached) = self.canonical.get(path) {
            return cached.clone();
        }
        let resolved = canonicalize_sbpl_estimate(path);
        self.canonical.insert(path.to_path_buf(), resolved.clone());
        resolved
    }

    fn is_symlink(&mut self, path: &Path) -> bool {
        if let Some(cached) = self.symlinks.get(path) {
            return *cached;
        }
        let is_link = std::fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        self.symlinks.insert(path.to_path_buf(), is_link);
        is_link
    }
}

#[cfg(target_os = "macos")]
pub(super) fn exact_file_sbpl_bytes(path: &Path, exec_mappable: bool) -> usize {
    crate::warden::macos_sandbox::sbpl_exact_file_rule(&sbpl_path_escaped(path), exec_mappable)
        .len()
}

#[cfg(target_os = "macos")]
pub(super) fn read_subpath_sbpl_bytes(path: &Path) -> usize {
    crate::warden::macos_sandbox::sbpl_read_subpath_rule(&sbpl_path_escaped(path)).len()
}

#[cfg(target_os = "macos")]
pub(super) fn collapsed_read_sbpl_bytes(path: &Path) -> usize {
    crate::warden::macos_sandbox::sbpl_collapsed_read_rules(&sbpl_path_escaped(path)).len()
}

#[cfg(target_os = "macos")]
pub(super) fn directory_sbpl_bytes(path: &Path) -> usize {
    crate::warden::macos_sandbox::sbpl_directory_rule(&sbpl_path_escaped(path)).len()
}

/// Index exec-map dirs the way the renderer does: keyed by their spelled
/// (lossy) string, with the value resolved to the kernel-visible path.
#[cfg(target_os = "macos")]
pub(super) fn sbpl_exec_map_index(
    exec_map_dirs: &[PathBuf],
    cache: &mut SbplEstimateCache,
) -> std::collections::BTreeMap<String, PathBuf> {
    exec_map_dirs
        .iter()
        .map(|dir| {
            let spelled = dir.to_string_lossy().into_owned();
            let canonical = cache.canonical(Path::new(&spelled));
            (spelled, canonical)
        })
        .collect()
}

/// The outermost scanned directories — the same carved-root shape the
/// renderer uses when it narrows derived exec-map grants around a carve.
#[cfg(target_os = "macos")]
pub(super) fn carved_root_dirs(plan: &CarvePlan) -> Vec<PathBuf> {
    plan.directories
        .iter()
        .filter(|dir| {
            dir.parent()
                .is_none_or(|parent| !plan.directories.contains(parent))
        })
        .cloned()
        .collect()
}

/// Collapsed-tree/file-map intersections, mirroring the renderer: a tree
/// inside a code root intersects in full; a code root inside the tree
/// intersects as that root.
#[cfg(target_os = "macos")]
pub(super) fn collapsed_exec_intersections(
    collapsed: &Path,
    map_dirs: &std::collections::BTreeMap<String, PathBuf>,
) -> std::collections::BTreeSet<PathBuf> {
    collapsed_exec_intersections_checked(collapsed, map_dirs, None)
        .expect("a missing deadline cannot expire")
}

#[cfg(target_os = "macos")]
fn collapsed_exec_intersections_checked(
    collapsed: &Path,
    map_dirs: &std::collections::BTreeMap<String, PathBuf>,
    deadline: Option<Instant>,
) -> Result<std::collections::BTreeSet<PathBuf>, String> {
    let mut intersections = std::collections::BTreeSet::new();
    for map_dir in map_dirs.values() {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("carve deadline expired".to_string());
        }
        if collapsed.starts_with(map_dir) {
            intersections.insert(collapsed.to_path_buf());
        } else if map_dir.starts_with(collapsed) {
            intersections.insert(map_dir.clone());
        }
    }
    Ok(intersections)
}

#[cfg(target_os = "macos")]
pub(super) fn exec_map_line_bytes(canonical: &Path, exclusions: &[PathBuf]) -> usize {
    let exclusions: Vec<String> = exclusions
        .iter()
        .map(|root| sbpl_path_escaped(root))
        .collect();
    crate::warden::macos_sandbox::sbpl_exec_read_rule(&sbpl_path_escaped(canonical), &exclusions)
        .len()
}

/// One collapsed-tree/code-root intersection's `(allow file-map-executable …)`
/// line.
#[cfg(target_os = "macos")]
pub(super) fn exec_map_sbpl_bytes(intersection: &Path) -> usize {
    crate::warden::macos_sandbox::sbpl_exec_map_rule(&sbpl_path_escaped(intersection)).len()
}

/// Canonical denied spellings in the renderer's shape. Glob components
/// survive the deepest-existing reattachment just as they do in
/// `canonical_grant_path`.
#[cfg(target_os = "macos")]
pub(super) fn sbpl_denied_canonical_paths(
    policy: &crate::policy::Policy,
    cache: &mut SbplEstimateCache,
) -> Vec<String> {
    policy
        .fs
        .denied_paths
        .iter()
        .map(|denied| {
            cache
                .canonical(Path::new(denied))
                .to_string_lossy()
                .into_owned()
        })
        .collect()
}

/// Whether the renderer suppresses this directory-listing line because a
/// deny already covers the directory.
#[cfg(target_os = "macos")]
pub(super) fn directory_listing_denied(directory: &Path, denied_canon: &[String]) -> bool {
    let spelled = directory.to_string_lossy();
    denied_canon.iter().any(|denied| {
        crate::policy::validator::covers_or_same_for(
            denied,
            &spelled,
            crate::execution::TargetOs::MacOs,
        )
    })
}

/// Ancestor/symlink metadata lines induced by variable walk inputs. This
/// follows the renderer's two walks: ancestors of the resolved spelling,
/// plus the spelled chain itself with symlink hops promoted to read
/// rules. Inputs outside the carve are few; their resolution is cached.
/// Overlap with fixed system ancestors is not subtracted, keeping this an
/// overestimate rather than ever promising too little text.
#[cfg(target_os = "macos")]
pub(super) fn estimate_ancestor_sbpl_bytes(
    walk_inputs: &[String],
    launch_link_exclusions: &std::collections::BTreeSet<PathBuf>,
    cache: &mut SbplEstimateCache,
    deadline: Option<Instant>,
) -> Result<usize, String> {
    let mut ancestors = std::collections::BTreeSet::new();
    let mut links = std::collections::BTreeSet::new();
    for spelled in walk_inputs {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("carve deadline expired".to_string());
        }
        let spelled_path = Path::new(spelled);
        let canonical = cache.canonical(spelled_path);
        for ancestor in canonical.ancestors().skip(1) {
            let s = ancestor.to_string_lossy().into_owned();
            if s != "/" {
                ancestors.insert(s);
            }
        }
        for ancestor in spelled_path.ancestors() {
            if ancestor.parent().is_none() {
                continue;
            }
            let s = ancestor.to_string_lossy().into_owned();
            if cache.is_symlink(ancestor) {
                if !launch_link_exclusions.contains(ancestor) {
                    links.insert(s);
                }
            } else if ancestor != spelled_path {
                ancestors.insert(s);
            }
        }
    }
    Ok(links
        .iter()
        .map(|s| {
            crate::warden::macos_sandbox::sbpl_read_literal_rule(&sbpl_escape_lenient(s)).len()
        })
        .sum::<usize>()
        + ancestors
            .iter()
            .map(|s| {
                crate::warden::macos_sandbox::sbpl_metadata_literal_rule(&sbpl_escape_lenient(s))
                    .len()
            })
            .sum::<usize>())
}

/// Conservative upper bound of the SBPL text the current carve plan will
/// add to a discovery profile. The line shapes mirror
/// `macos_sandbox::sbpl_profile_for_spawn`; full-profile rendering cannot
/// be reused inside iterative planning because it is a spawn-side builder
/// (and re-stats every walk input for every candidate). Where an exact
/// interaction is launch-dependent, this estimate takes the larger shape:
/// each writable path is charged a possible exec-map carve-out deny.
#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
pub(super) fn estimate_discovery_sbpl_bytes(
    policy: &crate::policy::Policy,
    plan: &CarvePlan,
    map_dirs: &std::collections::BTreeMap<String, PathBuf>,
    denied_canon: &[String],
    unscanned: &[PathBuf],
    launch_links: &std::collections::BTreeSet<PathBuf>,
    cache: &mut SbplEstimateCache,
    deadline: Option<Instant>,
) -> Result<usize, String> {
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return Err("carve deadline expired".to_string());
    }
    let mut len = SBPL_FIXED_PROFILE_BYTES;
    let mut walk_inputs: Vec<String> = Vec::new();
    let carved_roots = carved_root_dirs(plan);
    // The renderer narrows derived exec-map grants around BOTH the carved
    // scan roots and unscanned evidence — an unscanned path carries no
    // grant, but the broader code root must not reintroduce recursive reads
    // over evidence the scan never proved secret-free. The estimate charges
    // the same exclusions, or it diverges from the render in both
    // directions (a skipped line when evidence covers the root entirely,
    // missing require-not text when it does not).
    let evidence_roots: Vec<PathBuf> = carved_roots
        .iter()
        .cloned()
        .chain(unscanned.iter().cloned())
        .collect();

    // Launch symlink leaves are plan-independent lines: the collapse
    // selection cannot change them, but they still occupy profile text and
    // their parents feed the ancestor walk. Charge the exact rule shape
    // plus the parent walk input the renderer derives.
    for link in launch_links {
        len = len.saturating_add(
            crate::warden::macos_sandbox::sbpl_launch_link_rule(&sbpl_path_escaped(link)).len(),
        );
        walk_inputs.push(link.to_string_lossy().into_owned());
    }

    // The private tmpdir is variable-length and, through a host TMPDIR,
    // variable-depth: it cannot hide inside the fixed-skeleton margin.
    // Charge its own read+write line, feed the spelled chain to the
    // shared ancestor walk, and charge the additional literal directory
    // reads getcwd needs on its canonical ancestor chain.
    {
        // The warden creates its own canonicalized private tmpdir after
        // policy planning, so the exact random suffix is unknowable here.
        // Its shape is not: `mcp-writ-sbx-` plus pid, epoch nanos, and a
        // small counter. A 96-digit suffix is longer than even fixed-width
        // integer components could make the real name, while every
        // ancestor byte is exact for this host's TMPDIR. Charge that upper
        // shape rather than hiding a variable-depth chain in the fixed
        // skeleton margin.
        let tmpdir_upper = cache.synthetic_tmpdir();
        len = len.saturating_add(
            crate::warden::macos_sandbox::sbpl_read_write_subpath_rule(&sbpl_path_escaped(
                &tmpdir_upper,
            ))
            .len(),
        );
        // The renderer also treats this private dir as a writable member
        // of the exec-in-writable check. Whether an exec root contains it
        // is launch-shape dependent; charge the possible last-match deny.
        len = len.saturating_add(
            crate::warden::macos_sandbox::sbpl_deny_exec_map_rule(&sbpl_path_escaped(
                &tmpdir_upper,
            ))
            .len(),
        );
        for ancestor in tmpdir_upper.ancestors().skip(1) {
            let spelled = ancestor.to_string_lossy().into_owned();
            if spelled != "/" {
                len = len.saturating_add(
                    crate::warden::macos_sandbox::sbpl_read_literal_rule(&sbpl_escape_lenient(
                        &spelled,
                    ))
                    .len(),
                );
            }
        }
        walk_inputs.push(tmpdir_upper.to_string_lossy().into_owned());
    }

    // Derived code-map lines. A carved tree containing the map dir skips
    // that line entirely at render time; a carved root beneath it adds
    // `require-not` text, which must be charged here rather than treated
    // as part of the fixed skeleton.
    for (staged, canonical) in map_dirs {
        if evidence_roots
            .iter()
            .any(|root| canonical.starts_with(root))
        {
            continue;
        }
        let exclusions: Vec<PathBuf> = evidence_roots
            .iter()
            .filter(|root| root.starts_with(canonical))
            .cloned()
            .collect();
        len = len.saturating_add(exec_map_line_bytes(canonical, &exclusions));
        walk_inputs.push(staged.clone());
    }

    // The renderer iterates the policy vector itself — including any
    // duplicate spellings it already carried — while final emission adds
    // only plan entries absent from that vector. Reproduce that shape
    // exactly rather than charging a mathematical set.
    let mut read_only = policy.fs.read_only.clone();
    let mut read_only_seen: std::collections::HashSet<String> = read_only.iter().cloned().collect();
    for file in &plan.files {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("carve deadline expired".to_string());
        }
        let spelled = exact_policy_path(file)?;
        if read_only_seen.insert(spelled.clone()) {
            read_only.push(spelled);
        }
    }
    for collapsed in &plan.collapsed {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("carve deadline expired".to_string());
        }
        let spelled = exact_policy_path(collapsed)?;
        if read_only_seen.insert(spelled.clone()) {
            read_only.push(spelled);
        }
    }
    for spelled in &read_only {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("carve deadline expired".to_string());
        }
        let path = Path::new(spelled);
        let exact = plan.files.contains(path);
        let collapsed = plan.collapsed.iter().any(|c| c.as_path() == path);
        let canonical = if exact || collapsed {
            spelled.clone()
        } else {
            cache.canonical(path).to_string_lossy().into_owned()
        };
        if exact {
            let exec_mappable = map_dirs
                .values()
                .any(|dir| Path::new(&canonical).starts_with(dir));
            len = len.saturating_add(exact_file_sbpl_bytes(Path::new(&canonical), exec_mappable));
        } else if collapsed {
            len = len.saturating_add(
                crate::warden::macos_sandbox::sbpl_collapsed_read_rules(&sbpl_escape_lenient(
                    &canonical,
                ))
                .len(),
            );
        } else {
            len = len.saturating_add(
                crate::warden::macos_sandbox::sbpl_read_subpath_rule(&sbpl_escape_lenient(
                    &canonical,
                ))
                .len(),
            );
        }
        if collapsed {
            for intersection in collapsed_exec_intersections(Path::new(&canonical), map_dirs) {
                len = len.saturating_add(exec_map_sbpl_bytes(&intersection));
            }
        }
        walk_inputs.push(spelled.clone());
    }

    // Discovery directory-listing lines. The renderer suppresses a
    // directory covered by a deny before emitting or walking it.
    for directory in &plan.directories {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("carve deadline expired".to_string());
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("carve deadline expired".to_string());
        }
        if directory_listing_denied(directory, denied_canon) {
            continue;
        }
        let spelled = exact_policy_path(directory)?;
        len = len.saturating_add(
            crate::warden::macos_sandbox::sbpl_directory_rule(&sbpl_escape_lenient(&spelled)).len(),
        );
        walk_inputs.push(spelled);
    }

    for spelled in &policy.fs.read_write {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("carve deadline expired".to_string());
        }
        let canonical = cache
            .canonical(Path::new(spelled))
            .to_string_lossy()
            .into_owned();
        len = len.saturating_add(
            crate::warden::macos_sandbox::sbpl_read_write_subpath_rule(&sbpl_escape_lenient(
                &canonical,
            ))
            .len(),
        );
        // A writable path inside an exec-map scope adds a last-match
        // file-map carve-out. Whether this one does is launch-shape
        // dependent; charging one per writable is the small conservative
        // bound for discovery's fixed writable surface.
        len = len.saturating_add(
            crate::warden::macos_sandbox::sbpl_deny_exec_map_rule(&sbpl_escape_lenient(&canonical))
                .len(),
        );
        walk_inputs.push(spelled.clone());
    }
    for spelled in &policy.fs.executable {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("carve deadline expired".to_string());
        }
        let canonical = cache
            .canonical(Path::new(spelled))
            .to_string_lossy()
            .into_owned();
        len = len.saturating_add(
            crate::warden::macos_sandbox::sbpl_exec_read_rule(
                &sbpl_escape_lenient(&canonical),
                &[],
            )
            .len(),
        );
        walk_inputs.push(spelled.clone());
    }

    len = len.saturating_add(estimate_ancestor_sbpl_bytes(
        &walk_inputs,
        launch_links,
        cache,
        deadline,
    )?);
    Ok(len)
}

/// The exact-estimation inputs a byte-collapse trial needs. `current_bytes`
/// is the whole-plan estimate the selection loop already computed for the
/// unmodified plan — the same cost model the acceptance decision uses,
/// so a trial saving measured against it can never overestimate what
/// the loop itself will observe after accepting.
#[cfg(target_os = "macos")]
pub(super) struct ByteReestimate<'a> {
    pub(super) policy: &'a crate::policy::Policy,
    pub(super) map_dirs: &'a std::collections::BTreeMap<String, PathBuf>,
    pub(super) denied_canon: &'a [String],
    pub(super) unscanned: &'a [PathBuf],
    pub(super) launch_links: &'a std::collections::BTreeSet<PathBuf>,
    pub(super) cache: &'a mut SbplEstimateCache,
    pub(super) current_bytes: usize,
    pub(super) deadline: Option<Instant>,
}

#[cfg(target_os = "macos")]
impl ByteReestimate<'_> {
    /// The whole-plan byte estimate with `collapse` tentatively applied —
    /// the exact saving the cheap additive bound cannot see (ancestor
    /// metadata lines whose sole walk inputs disappeared with the
    /// collapsed entries) falls out of the same estimator the acceptance
    /// loop re-runs, never from a speculative side calculation.
    fn trial_saving(&mut self, plan: &CarvePlan, collapse: &Path) -> Result<Option<usize>, String> {
        let mut trial = plan.clone();
        apply_collapses(&mut trial, &[collapse.to_path_buf()]);
        let bytes = estimate_discovery_sbpl_bytes(
            self.policy,
            &trial,
            self.map_dirs,
            self.denied_canon,
            self.unscanned,
            self.launch_links,
            self.cache,
            self.deadline,
        )?;
        Ok(self
            .current_bytes
            .checked_sub(bytes)
            .filter(|saving| *saving > 0))
    }
}

/// The lower-bound byte saving a collapse produces, excluding shared
/// ancestor-metadata savings (which depend on sibling paths and are
/// re-measured exactly after each accepted collapse). Exact-file rules,
/// strict-descendant directory listings, the added recursive rule, and
/// collapsed-tree exec intersections are all additive, so upward
/// attribution gives each candidate's bound in one pass. Count-neutral
/// collapses are still byte-positive here: an exact-file rule is 40
/// fixed bytes plus the filename longer than the recursive spelling.
///
/// The additive net excludes shared ancestor-metadata effects, which only
/// ever add to the saving: a positive net is a proven saving, taken largest
/// first. When no net is positive, the most plausible candidates (bounded to
/// the first few — deeper chains dominate the missing term) are re-estimated
/// exactly against the current whole-plan bytes, and the first
/// exact-positive one is selected. Candidates beyond the bound stay
/// unexamined — a miss only ever keeps the exact plan for the backend's own
/// oversize refusal, never widens a tree for nothing.
///
/// A whole-plan estimate per accepted collapse made a launch take tens of
/// seconds on trees that need many small collapses, so one call returns
/// every collapse the current scores already decide, in the order single
/// selection would take them. Collapses of disjoint trees do not change
/// each other's score. The batch stops once an upper bound of its saving
/// reaches the ceiling, so it never holds a collapse that selecting one at
/// a time would not have reached. Empty means nothing more can be saved.
#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
pub(super) fn select_byte_collapses(
    plan: &CarvePlan,
    blocked: &[PathBuf],
    preexisting: &dyn Fn(&Path) -> bool,
    count_total: usize,
    grant_limit: usize,
    ceiling: usize,
    replaceable: &dyn Fn(&Path) -> bool,
    reestimate: &mut ByteReestimate,
) -> Result<Vec<PathBuf>, String> {
    use std::collections::{BTreeSet, HashMap};
    let map_dirs = reestimate.map_dirs;
    let denied_canon = reestimate.denied_canon;
    let sealed = sealed_collapse_dirs(plan, blocked, reestimate.deadline)?;
    let mut savings_beneath: HashMap<PathBuf, usize> = HashMap::new();
    let mut count_savings_beneath: HashMap<PathBuf, usize> = HashMap::new();
    // Every ancestor-metadata line a collapse could remove names a scanned
    // directory at or beneath it.
    let mut metadata_beneath: HashMap<PathBuf, usize> = HashMap::new();
    for file in &plan.files {
        if reestimate.deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("carve deadline expired".to_string());
        }
        let mut exec_mappable = false;
        for dir in map_dirs.values() {
            if reestimate.deadline.is_some_and(|d| Instant::now() >= d) {
                return Err("carve deadline expired".to_string());
            }
            if file.starts_with(dir) {
                exec_mappable = true;
                break;
            }
        }
        let exact = exact_file_sbpl_bytes(file, exec_mappable);
        let saving = if preexisting(file) {
            // A pre-existing same-spelled entry remains as a plain
            // subpath rule after its exact classification collapses away.
            exact.saturating_sub(read_subpath_sbpl_bytes(file))
        } else {
            exact
        };
        let count_saving = usize::from(!preexisting(file));
        for ancestor in file.ancestors().skip(1) {
            if plan.directories.contains(ancestor) {
                let entry = savings_beneath.entry(ancestor.to_path_buf()).or_default();
                *entry = entry.saturating_add(saving);
                let count_entry = count_savings_beneath
                    .entry(ancestor.to_path_buf())
                    .or_default();
                *count_entry = count_entry.saturating_add(count_saving);
            }
        }
    }
    for directory in &plan.directories {
        if reestimate.deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("carve deadline expired".to_string());
        }
        let saving = if directory_listing_denied(directory, denied_canon) {
            0
        } else {
            directory_sbpl_bytes(directory)
        };
        let metadata =
            crate::warden::macos_sandbox::sbpl_metadata_literal_rule(&sbpl_path_escaped(directory))
                .len();
        for ancestor in directory.ancestors() {
            if plan.directories.contains(ancestor) {
                let entry = metadata_beneath.entry(ancestor.to_path_buf()).or_default();
                *entry = entry.saturating_add(metadata);
            }
        }
        for ancestor in directory.ancestors().skip(1) {
            if plan.directories.contains(ancestor) {
                let entry = savings_beneath.entry(ancestor.to_path_buf()).or_default();
                *entry = entry.saturating_add(saving);
                let count_entry = count_savings_beneath
                    .entry(ancestor.to_path_buf())
                    .or_default();
                *count_entry = count_entry.saturating_add(1);
            }
        }
    }
    // A containing collapse also subsumes nested recursive entries. Their
    // read rules and exec intersections vanish with them; charge both the
    // byte and count sides so the later estimate and the count budget
    // continue to describe the same plan.
    for collapsed in &plan.collapsed {
        if reestimate.deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("carve deadline expired".to_string());
        }
        let mut saving = collapsed_read_sbpl_bytes(collapsed);
        if preexisting(collapsed) {
            saving = saving.saturating_sub(read_subpath_sbpl_bytes(collapsed));
        }
        for intersection in
            collapsed_exec_intersections_checked(collapsed, map_dirs, reestimate.deadline)?
        {
            saving = saving.saturating_add(exec_map_sbpl_bytes(&intersection));
        }
        let count_saving = usize::from(!preexisting(collapsed));
        for ancestor in collapsed.ancestors().skip(1) {
            if plan.directories.contains(ancestor) {
                let entry = savings_beneath.entry(ancestor.to_path_buf()).or_default();
                *entry = entry.saturating_add(saving);
                let count_entry = count_savings_beneath
                    .entry(ancestor.to_path_buf())
                    .or_default();
                *count_entry = count_entry.saturating_add(count_saving);
            }
        }
    }
    // Every count-eligible candidate with its additive saving bound, as a
    // signed net against the recursive entry and exec intersections the
    // collapse would add. Non-positive nets are not rejected yet: the
    // bound excludes vanishing ancestor-metadata lines, so the exact
    // trial below gets the final word for the most plausible few.
    let mut candidates: Vec<(i128, PathBuf, i128)> = Vec::new();
    for dir in &plan.directories {
        if reestimate.deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("carve deadline expired".to_string());
        }
        if sealed.contains(dir) || plan.collapsed.contains(dir) {
            continue;
        }
        let added_count = usize::from(!preexisting(dir));
        let removed_count = count_savings_beneath.get(dir).copied().unwrap_or(0);
        let new_count_total = count_total as i128 + added_count as i128 - removed_count as i128;
        if new_count_total > grant_limit as i128 {
            continue;
        }
        let saved = savings_beneath.get(dir).copied().unwrap_or(0);
        let mut replacement = collapsed_read_sbpl_bytes(dir);
        for intersection in
            collapsed_exec_intersections_checked(dir, map_dirs, reestimate.deadline)?
        {
            replacement = replacement.saturating_add(exec_map_sbpl_bytes(&intersection));
        }
        // A policy entry that already spells `dir` is reclassified
        // rather than duplicated: its old plain read rule disappears
        // while the two vnode-filtered collapse rules (plus any exec
        // intersection) appear. Charge the signed byte difference;
        // treating the replacement as free can accept a collapse that
        // actually grows the profile.
        let added = if preexisting(dir) {
            let spelled = exact_policy_path(dir).unwrap_or_default();
            let occurrences = reestimate
                .policy
                .fs
                .read_only
                .iter()
                .filter(|entry| **entry == spelled)
                .count()
                .max(1) as i128;
            occurrences * (replacement as i128 - read_subpath_sbpl_bytes(dir) as i128)
        } else {
            replacement as i128
        };
        let net = saved as i128 - added;
        if reestimate.deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("carve deadline expired".to_string());
        }
        if replaceable(dir) {
            continue;
        }
        // Non-positive nets stay in the candidate list: the additive
        // bound excludes vanishing ancestor metadata, so the exact trial
        // below gets the final word for the most plausible few.
        candidates.push((
            net,
            dir.clone(),
            added_count as i128 - removed_count as i128,
        ));
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    // A positive additive net is a proven saving: the terms it leaves out
    // only ever add to it.
    let mut batch: Vec<PathBuf> = Vec::new();
    let mut batched: BTreeSet<PathBuf> = BTreeSet::new();
    let mut bytes = reestimate.current_bytes as i128;
    let mut count = count_total as i128;
    for (net, dir, count_delta) in candidates.iter().take_while(|(net, ..)| *net > 0) {
        if reestimate.deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("carve deadline expired".to_string());
        }
        // An overlapping tree is scored against entries the batch already
        // removed, so its turn comes with the next call's fresh scores.
        let overlaps = dir.ancestors().any(|a| batched.contains(a))
            || batched
                .range(dir.clone()..)
                .next()
                .is_some_and(|inner| inner.starts_with(dir));
        if bytes <= ceiling as i128 || overlaps || count + count_delta > grant_limit as i128 {
            break;
        }
        bytes -= net + metadata_beneath.get(dir).copied().unwrap_or(0) as i128;
        count += count_delta;
        batched.insert(dir.clone());
        batch.push(dir.clone());
    }
    if !batch.is_empty() {
        return Ok(batch);
    }
    // Re-estimate the whole plan with each collapse applied in additive-score
    // order and take the first exact-positive one. The trial is the acceptance
    // loop's own cost model measured against the bytes it already computed, so
    // the saving it reports can never exceed what accepting would observe.
    const EXACT_TRIAL_LIMIT: usize = 8;
    for (_, dir, _) in candidates.iter().take(EXACT_TRIAL_LIMIT) {
        if reestimate.deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("carve deadline expired".to_string());
        }
        if reestimate.trial_saving(plan, dir)?.is_some() {
            return Ok(vec![dir.clone()]);
        }
    }
    Ok(Vec::new())
}

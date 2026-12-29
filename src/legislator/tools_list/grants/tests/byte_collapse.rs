use std::path::PathBuf;

use super::super::collapse::{CarvePlan, apply_collapses, collapse_has_replaceable_ancestry};
use super::super::plan::carve_roots_with_limit;
use super::super::sbpl::{
    ByteReestimate, SbplEstimateCache, estimate_discovery_sbpl_bytes, sbpl_denied_canonical_paths,
    sbpl_exec_map_index, select_byte_collapses,
};

fn chain_dir(depth: usize) -> PathBuf {
    let mut dir = PathBuf::from("/synth/root");
    for level in 1..=depth {
        dir.push(format!("c{level}"));
    }
    dir
}

/// `/synth/root` plus the chain `c1..c5`, one exact file at the
/// bottom, and a secret sealing the scan root alone — every chain
/// directory stays a collapse candidate.
fn chain_plan() -> CarvePlan {
    let mut directories = std::collections::BTreeSet::new();
    directories.insert(PathBuf::from("/synth/root"));
    for depth in 1..=5 {
        directories.insert(chain_dir(depth));
    }
    let mut files = std::collections::BTreeSet::new();
    files.insert(chain_dir(5).join("mod.py"));
    CarvePlan {
        files,
        directories,
        collapsed: Vec::new(),
    }
}

fn blocked() -> Vec<PathBuf> {
    vec![PathBuf::from("/synth/root/secret.env")]
}

/// Synthetic exec-map roots nested at the chain bottom so every
/// chain candidate prices the same intersections into its recursive
/// grant.
fn synthetic_map_dirs(count: usize) -> Vec<PathBuf> {
    (1..=count)
        .map(|n| chain_dir(5).join(format!("map{n:02}")))
        .collect()
}

fn select_with_maps(
    plan: &CarvePlan,
    map_count: usize,
) -> (Vec<PathBuf>, usize, SbplEstimateCache) {
    let policy = crate::policy::Policy::default();
    let mut cache = SbplEstimateCache::default();
    let map_dirs = sbpl_exec_map_index(&synthetic_map_dirs(map_count), &mut cache);
    let denied_canon: Vec<String> = Vec::new();
    let current_bytes = estimate_discovery_sbpl_bytes(
        &policy,
        plan,
        &map_dirs,
        &denied_canon,
        &[],
        &std::collections::BTreeSet::new(),
        &mut cache,
        None,
    )
    .expect("synthetic plan estimates cleanly");
    let mut reestimate = ByteReestimate {
        policy: &policy,
        map_dirs: &map_dirs,
        denied_canon: &denied_canon,
        unscanned: &[],
        launch_links: &std::collections::BTreeSet::new(),
        cache: &mut cache,
        current_bytes,
        deadline: None,
    };
    let selected = select_byte_collapses(
        plan,
        &blocked(),
        &|_| false,
        0,
        usize::MAX,
        0,
        &collapse_has_replaceable_ancestry,
        &mut reestimate,
    );
    (
        selected.expect("synthetic selection computes"),
        current_bytes,
        cache,
    )
}

#[test]
fn exact_reestimate_selects_collapse_the_additive_bound_hides() {
    let plan = chain_plan();
    // Eight synthetic map roots price each chain candidate's
    // intersections well above its exact-file and listing savings,
    // so the additive bound rejects every candidate. Collapsing
    // `c1` still wins exactly: the metadata lines of `c1..c5` —
    // walk-input ancestors with no surviving input beneath them —
    // vanish with the collapsed entries.
    let (selected, current_bytes, mut cache) = select_with_maps(&plan, 8);
    assert_eq!(selected, [chain_dir(1)]);
    // The acceptance loop's own measurement confirms what the trial
    // promised: applying the selection lowers the whole-plan
    // estimate rather than merely rearranging it.
    let policy = crate::policy::Policy::default();
    let map_dirs = sbpl_exec_map_index(&synthetic_map_dirs(8), &mut cache);
    let mut accepted = plan.clone();
    apply_collapses(&mut accepted, &[chain_dir(1)]);
    let after = estimate_discovery_sbpl_bytes(
        &policy,
        &accepted,
        &map_dirs,
        &[],
        &[],
        &std::collections::BTreeSet::new(),
        &mut cache,
        None,
    )
    .expect("accepted plan estimates cleanly");
    assert!(
        after < current_bytes,
        "accepted collapse must lower the estimate: before={current_bytes} after={after}"
    );
}

#[test]
fn exact_reestimate_rejects_when_no_collapse_is_exactly_positive() {
    let plan = chain_plan();
    // Twenty map roots price the intersections so high that even the
    // vanishing-metadata saving cannot close the gap — no collapse
    // of this chain is a byte win, and selection must say so rather
    // than widen trees for nothing.
    let (selected, _, _) = select_with_maps(&plan, 20);
    assert!(selected.is_empty(), "{selected:?}");
}

#[test]
fn additive_positive_collapse_still_wins_after_exact_confirmation() {
    // The additive score only chooses trial order: the same chain without
    // any map dirs is additive-positive at every level, and the largest
    // saving — the shallowest chain directory — still wins once the
    // whole-plan trial confirms it.
    let plan = chain_plan();
    let (selected, _, _) = select_with_maps(&plan, 0);
    assert_eq!(selected, [chain_dir(1)]);
}

/// Collapse until the estimate fits `ceiling`, taking at most `per_round`
/// selections before measuring the plan again. Returns the rounds used.
fn collapse_to_fit(plan: &mut CarvePlan, ceiling: usize, per_round: usize) -> usize {
    let policy = crate::policy::Policy::default();
    let links = std::collections::BTreeSet::new();
    let mut cache = SbplEstimateCache::default();
    let map_dirs = sbpl_exec_map_index(&[], &mut cache);
    for round in 0.. {
        let current_bytes = estimate_discovery_sbpl_bytes(
            &policy,
            plan,
            &map_dirs,
            &[],
            &[],
            &links,
            &mut cache,
            None,
        )
        .unwrap();
        if current_bytes <= ceiling {
            return round;
        }
        let mut reestimate = ByteReestimate {
            policy: &policy,
            map_dirs: &map_dirs,
            denied_canon: &[],
            unscanned: &[],
            launch_links: &links,
            cache: &mut cache,
            current_bytes,
            deadline: None,
        };
        let count = plan.files.len() + plan.directories.len() + plan.collapsed.len();
        let mut selected = select_byte_collapses(
            plan,
            &blocked(),
            &|_| false,
            count,
            usize::MAX,
            ceiling,
            &collapse_has_replaceable_ancestry,
            &mut reestimate,
        )
        .unwrap();
        assert!(!selected.is_empty(), "the plan must be able to fit");
        selected.truncate(per_round);
        apply_collapses(plan, &selected);
    }
    unreachable!()
}

/// Batching is only an optimization: it must grant exactly the trees that
/// measuring after every single collapse grants, never a wider set.
#[test]
fn batched_collapses_match_selecting_one_at_a_time() {
    let mut plan = CarvePlan {
        files: Default::default(),
        directories: Default::default(),
        collapsed: Vec::new(),
    };
    let root = PathBuf::from("/synth/root");
    plan.directories.insert(root.clone());
    for package in 0..40 {
        let dir = root.join(format!("package{package:02}"));
        let nested = dir.join("nested");
        for file in 0..=package % 7 {
            plan.files.insert(dir.join(format!("m{file}.py")));
            plan.files.insert(nested.join(format!("n{file}.py")));
        }
        plan.directories.extend([dir, nested]);
    }
    for ceiling in [40_000, 30_000, 20_000] {
        let (mut single, mut batched) = (plan.clone(), plan.clone());
        let single_rounds = collapse_to_fit(&mut single, ceiling, 1);
        let batched_rounds = collapse_to_fit(&mut batched, ceiling, usize::MAX);
        assert_eq!(batched.collapsed, single.collapsed, "ceiling {ceiling}");
        assert!(!single.collapsed.is_empty(), "ceiling {ceiling}");
        assert!(
            batched_rounds * 2 <= single_rounds,
            "ceiling {ceiling}: {batched_rounds} rounds against {single_rounds}"
        );
    }
}

/// The conformance invariant the shared constructors exist for:
/// measured against the spawn-side renderer itself, the estimate
/// never promises less SBPL text than the plan really produces.
/// Underestimating is the dangerous direction — it stops the
/// collapse pressure early and the launch dies at the compile
/// ceiling instead of fitting — so pin it on both an exact plan
/// and a collapsed one, over a real tree on this host's real
/// (symlinked, on macOS) tempdir chain.
#[test]
fn estimate_never_underestimates_the_real_render() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let nested = root.join("lib").join("deep");
    std::fs::create_dir_all(&nested).unwrap();
    for n in 0..6 {
        std::fs::File::create(nested.join(format!("mod_{n}.py"))).unwrap();
    }
    std::fs::File::create(root.join("top.py")).unwrap();
    crate::fspriv::require_unreplaceable_ancestry(&root).unwrap();

    for (label, budget) in [("exact", 100usize), ("collapsed", 5usize)] {
        let mut policy = crate::policy::Policy::default();
        policy.fs.read_only = vec![format!("{}/**", nested.to_str().unwrap())];
        let mut grants = carve_roots_with_limit(
            &mut policy,
            std::slice::from_ref(&nested),
            &[],
            None,
            budget,
        )
        .unwrap();
        // An unscanned sibling next to the carved child inside the exec-map
        // root: the renderer excludes it with require-not text exactly like
        // the carved root, and the estimate must charge the same bytes.
        let unscanned = vec![root.join("lib").join("blocked-scan")];
        for path in &unscanned {
            grants.unscanned.insert(path.clone());
        }
        // Launch-link leaves occupy plan-independent profile text — long
        // interpreter-style spellings included — and their parents feed the
        // ancestor walk. The estimate must carry them or the accepted plan
        // can cross the compile ceiling only after the links land.
        let launch_links: std::collections::BTreeSet<PathBuf> = [
            root.join("venv/bin/python-with-a-rather-long-interpreter-spelling"),
            root.join("venv/bin/python3.99-with-an-even-longer-versioned-leaf-name"),
        ]
        .into_iter()
        .collect();
        grants.launch_links = launch_links.clone();
        assert_eq!(
            grants.collapsed.is_empty(),
            budget == 100,
            "{label}: unexpected collapse shape {:?}",
            grants.collapsed
        );
        if budget == 5 {
            assert!(grants.collapsed.contains(&nested));
            assert!(
                grants.files.len() + grants.directories.len() + grants.collapsed.len() <= budget,
                "the eligible collapse must bring the exact plan within budget: {:?}",
                grants.collapsed
            );
        }
        // Reconstruct the plan the final estimate described: the
        // emission derives exactly these sets from it.
        let plan = CarvePlan {
            files: grants.files.iter().cloned().collect(),
            directories: grants.directories.iter().cloned().collect(),
            collapsed: grants.collapsed.iter().cloned().collect(),
        };
        // The map root is an ancestor of the carved scan root: the renderer
        // keeps the line but narrows it with require-not exclusions — the
        // shape the estimator must mirror byte-for-byte.
        let exec_map_dirs = vec![root.join("lib")];
        let mut cache = SbplEstimateCache::default();
        let map_dirs = sbpl_exec_map_index(&exec_map_dirs, &mut cache);
        let denied_canon = sbpl_denied_canonical_paths(&policy, &mut cache);
        let estimate = estimate_discovery_sbpl_bytes(
            &policy,
            &plan,
            &map_dirs,
            &denied_canon,
            &unscanned,
            &launch_links,
            &mut cache,
            None,
        )
        .expect("the plan estimates cleanly");
        let tmpdir_fixture = tempfile::tempdir().unwrap();
        let tmpdir = tmpdir_fixture.path().to_path_buf();
        let rendered = crate::warden::macos_sandbox::generate_sbpl_for_spawn(
            &policy,
            &tmpdir.to_string_lossy(),
            &exec_map_dirs,
            Some(&grants),
        )
        .unwrap_or_else(|e| panic!("{label}: the real renderer must accept the plan: {e}"));
        assert!(
            estimate >= rendered.len(),
            "{label}: estimate {estimate} underestimates the real render of {} bytes",
            rendered.len()
        );
        // The overestimate is a bounded margin, not a blowup: the
        // fixed-skeleton reserve, the upper-shape tmpdir spelling,
        // and unshared ancestor overlaps cost a handful of KiB on a
        // small tree — an order of magnitude more means the mirror
        // drifted.
        assert!(
            estimate - rendered.len() < 64 * 1024,
            "{label}: estimate {estimate} diverged from the render of {} bytes",
            rendered.len()
        );
    }
}

/// Homebrew's programs name their libraries through links. Asks the real
/// sandbox that discovery follows a link to a file it granted, and that a
/// link opens nothing else, with exact grants and with a collapsed tree.
#[cfg(target_os = "macos")]
#[test]
fn a_link_in_a_scanned_tree_opens_only_what_is_granted() {
    use std::os::unix::fs::symlink;
    let fixture = tempfile::tempdir().unwrap();
    let base = fixture.path().canonicalize().unwrap();
    let root = base.join("prefix");
    let file = |name: &str| {
        let path = base.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"text").unwrap();
    };
    file("prefix/Cellar/lib/1.0/data");
    file("prefix/project/.env");
    file("outside/data");
    std::fs::create_dir(root.join("opt")).unwrap();
    symlink("../Cellar/lib/1.0", root.join("opt/lib")).unwrap();
    symlink("Cellar/lib/1.0/data", root.join("data")).unwrap();
    symlink("project/.env", root.join("settings")).unwrap();
    symlink("../outside", root.join("away")).unwrap();
    symlink("prefix/data", base.join("beside")).unwrap();
    let tmpdir = tempfile::tempdir().unwrap();

    for budget in [100usize, 6] {
        let mut policy = crate::policy::Policy::default();
        let roots = std::slice::from_ref(&root);
        let grants = carve_roots_with_limit(&mut policy, roots, &[], None, budget).unwrap();
        assert_eq!(grants.collapsed.is_empty(), budget == 100, "{grants:?}");
        let profile = crate::warden::macos_sandbox::generate_sbpl_for_spawn(
            &policy,
            &tmpdir.path().to_string_lossy(),
            &[],
            Some(&grants),
        )
        .unwrap();
        for (name, readable) in [
            ("prefix/Cellar/lib/1.0/data", true),
            ("prefix/opt/lib/data", true),
            ("prefix/data", true),
            ("prefix/project/.env", false),
            ("prefix/settings", false),
            ("prefix/away/data", false),
            ("beside", false),
        ] {
            let output = std::process::Command::new("/usr/bin/sandbox-exec")
                .args(["-p", &profile, "/bin/cat"])
                .arg(base.join(name))
                .current_dir("/")
                .output()
                .unwrap();
            let read = output.status.success() && output.stdout == b"text";
            assert_eq!(read, readable, "budget {budget}: {name}: {output:?}");
        }
    }
}

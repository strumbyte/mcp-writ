use std::path::{Path, PathBuf};
use std::time::Instant;

use super::super::collapse::{
    CarvePlan, collapsed_replacement_cost, filter_unscanned_plan, select_collapses,
};
use super::super::plan::merge_scanned_directory_identities;
use super::super::scan::CarvedTree;

fn identity(index: u64) -> crate::fspriv::FileIdentity {
    crate::fspriv::FileIdentity {
        device: 7,
        #[cfg(windows)]
        index: index.into(),
        #[cfg(not(windows))]
        index,
    }
}

#[test]
fn overlapping_scan_identities_must_agree() {
    let directory = PathBuf::from("scan-root");
    let first = identity(10);
    let second = identity(11);
    let mut merged = std::collections::HashMap::new();
    let mut same = CarvedTree::default();
    same.directory_identities.push((directory.clone(), first));
    assert!(merge_scanned_directory_identities(&mut merged, &same).is_ok());
    assert!(merge_scanned_directory_identities(&mut merged, &same).is_ok());
    assert_eq!(merged.get(&directory), Some(&first));

    let mut replaced = CarvedTree::default();
    replaced
        .directory_identities
        .push((directory.clone(), second));
    let err = merge_scanned_directory_identities(&mut merged, &replaced).unwrap_err();
    assert!(
        err.contains("overlapping scans disagree"),
        "unexpected error: {err}"
    );
    assert_eq!(merged.get(&directory), Some(&first));
}

#[cfg(windows)]
#[test]
fn overlapping_scan_object_types_conflict() {
    let path = PathBuf::from("scan-object");
    let files = [(path.clone(), identity(20))].into_iter().collect();
    let directories = [(path.clone(), identity(20))].into_iter().collect();
    assert_eq!(
        super::super::plan::scanned_object_type_conflict(&files, &directories),
        Some(path)
    );
}

#[test]
fn collapsed_replacement_cost_matches_backend_resource_sharing() {
    assert_eq!(collapsed_replacement_cost(true, false, false), 2);
    assert_eq!(collapsed_replacement_cost(true, false, true), 1);
    assert_eq!(collapsed_replacement_cost(true, true, false), 1);
    assert_eq!(collapsed_replacement_cost(false, false, false), 1);
    assert_eq!(collapsed_replacement_cost(false, true, false), 0);
}

fn collapse_fixture_files(dir: &Path, stem: &str, count: usize) -> Vec<PathBuf> {
    std::fs::create_dir_all(dir).unwrap();
    (0..count)
        .map(|index| {
            let file = dir.join(format!("{stem}-{index}.txt"));
            std::fs::write(&file, b"x").unwrap();
            file
        })
        .collect()
}

#[test]
fn collapse_selection_charges_a_free_child_consistently_when_choosing_its_parent() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let child = root.join("child");
    let child_files = collapse_fixture_files(&child, "child", 4);
    let plan = CarvePlan {
        files: child_files.into_iter().collect(),
        directories: [root.clone(), child.clone()].into_iter().collect(),
        collapsed: Vec::new(),
        #[cfg(windows)]
        collapsed_exact: std::collections::HashMap::new(),
    };
    let costed = |path: &Path| path != child;

    let collapses = select_collapses(
        &plan,
        &[],
        100,
        0,
        &costed,
        &|_| true,
        true,
        &|_| false,
        None,
    )
    .unwrap();
    assert_eq!(collapses, vec![root]);
}

#[test]
fn collapse_selection_accepts_a_parent_before_its_contents() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let child = root.join("child");
    let mut files = collapse_fixture_files(&child, "child", 4);
    files.extend(collapse_fixture_files(&root, "root", 3));
    let plan = CarvePlan {
        files: files.into_iter().collect(),
        directories: [root.clone(), child.clone()].into_iter().collect(),
        collapsed: Vec::new(),
        #[cfg(windows)]
        collapsed_exact: std::collections::HashMap::new(),
    };
    let costed = |path: &Path| path != child;

    let collapses = select_collapses(
        &plan,
        &[],
        100,
        0,
        &costed,
        &|_| true,
        true,
        &|_| false,
        None,
    )
    .unwrap();
    assert_eq!(collapses, vec![root]);
}

#[test]
fn collapse_selection_skips_a_directory_others_can_replace() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let first = root.join("first");
    let second = root.join("second");
    let plan = CarvePlan {
        files: [&first, &second]
            .iter()
            .flat_map(|dir| ["a", "b", "c"].map(|name| dir.join(name)))
            .collect(),
        directories: [first.clone(), second.clone()].into_iter().collect(),
        collapsed: Vec::new(),
        #[cfg(windows)]
        collapsed_exact: std::collections::HashMap::new(),
    };
    std::fs::create_dir(&first).unwrap();
    std::fs::create_dir(&second).unwrap();
    let select = |replaceable: &dyn Fn(&Path) -> bool| {
        select_collapses(
            &plan,
            &[],
            100,
            0,
            &|_| true,
            &|_| true,
            false,
            replaceable,
            None,
        )
        .unwrap()
    };
    assert_eq!(select(&|dir| dir == first), vec![second.clone()]);
    assert!(select(&|_| true).is_empty());
}

#[test]
fn collapse_selection_keeps_disjoint_candidates_eligible() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let first = root.join("first");
    let second = root.join("first-sibling");
    let mut files = collapse_fixture_files(&first, "first", 3);
    files.extend(collapse_fixture_files(&second, "second", 3));
    let plan = CarvePlan {
        files: files.into_iter().collect(),
        directories: [first.clone(), second.clone()].into_iter().collect(),
        collapsed: Vec::new(),
        #[cfg(windows)]
        collapsed_exact: std::collections::HashMap::new(),
    };
    let costed = |_: &Path| true;

    let collapses = select_collapses(
        &plan,
        &[],
        100,
        0,
        &costed,
        &|_| true,
        true,
        &|_| false,
        None,
    )
    .unwrap();
    assert_eq!(collapses.len(), 2);
    assert!(collapses.contains(&first));
    assert!(collapses.contains(&second));
}

#[test]
fn collapse_selection_charges_preexisting_replacement_cost() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let first = root.join("first");
    let second = root.join("second");
    let mut files = collapse_fixture_files(&first, "first", 3);
    files.extend(collapse_fixture_files(&second, "second", 3));
    let plan = CarvePlan {
        files: files.into_iter().collect(),
        directories: [first.clone(), second.clone()].into_iter().collect(),
        collapsed: Vec::new(),
        #[cfg(windows)]
        collapsed_exact: std::collections::HashMap::new(),
    };
    let costed = |path: &Path| path != first && path != second;

    // Each pre-existing root still adds the one Windows verification
    // handle, so the correct saving is two entries per collapse. With
    // total 4 and limit 1, selection must continue to the second
    // disjoint collapse instead of stopping after an uncharged first
    // replacement appears to fit.
    let collapses =
        select_collapses(&plan, &[], 4, 1, &costed, &|_| true, true, &|_| false, None).unwrap();
    assert_eq!(collapses.len(), 2);
    assert!(collapses.contains(&first));
    assert!(collapses.contains(&second));
}

#[test]
fn unscanned_filter_excludes_subtrees_and_honors_the_deadline() {
    let denied = PathBuf::from("root/denied");
    let sibling = PathBuf::from("root/sibling.txt");
    let prefix_sibling = PathBuf::from("root/denied.txt");
    let mut plan = CarvePlan {
        files: [
            denied.join("payload.txt"),
            sibling.clone(),
            prefix_sibling.clone(),
        ]
        .into_iter()
        .collect(),
        directories: [denied.clone(), PathBuf::from("root/other")]
            .into_iter()
            .collect(),
        collapsed: Vec::new(),
        #[cfg(windows)]
        collapsed_exact: std::collections::HashMap::new(),
    };
    filter_unscanned_plan(&mut plan, std::slice::from_ref(&denied), &[], None).unwrap();
    assert!(!plan.files.contains(&denied.join("payload.txt")));
    assert!(plan.files.contains(&sibling));
    assert!(plan.files.contains(&prefix_sibling));
    assert_eq!(plan.files.len(), 2);
    assert!(!plan.directories.contains(&denied));
    assert!(plan.directories.contains(&PathBuf::from("root/other")));

    let past = Instant::now() - std::time::Duration::from_secs(1);
    let err = filter_unscanned_plan(&mut plan, &[denied], &[], Some(past)).unwrap_err();
    assert!(err.contains("deadline"), "{err}");
}

#[test]
fn unscanned_filter_excludes_files_beneath_a_filesystem_root() {
    #[cfg(windows)]
    let roots = [PathBuf::from(r"C:\"), PathBuf::from(r"\\?\C:\")];
    #[cfg(not(windows))]
    let roots = [PathBuf::from("/")];
    for root in roots {
        let child = root.join("payload.txt");
        let mut plan = CarvePlan {
            files: [child.clone()].into_iter().collect(),
            directories: [root.clone()].into_iter().collect(),
            collapsed: Vec::new(),
            #[cfg(windows)]
            collapsed_exact: std::collections::HashMap::new(),
        };
        filter_unscanned_plan(&mut plan, &[root], &[], None).unwrap();
        assert!(plan.files.is_empty());
        assert!(plan.directories.is_empty());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn linux_budget_mirrors_final_suppressed_listings() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let secret = root.join(".ssh");
    std::fs::create_dir(&secret).unwrap();
    let clean = root.join("clean");
    std::fs::create_dir(&clean).unwrap();
    // Production-planner shape: the unsuppressed plan would cost three
    // resources (root listing, clean listing, and clean's exact file).
    // Limit 2 fits only because the reserved `.ssh` suppresses the root
    // listing during finalization; the disjoint clean listing must remain.
    std::fs::write(secret.join("id_rsa"), b"key").unwrap();
    std::fs::write(clean.join("payload.txt"), b"x").unwrap();
    let mut policy = crate::policy::Policy::default();
    let scopes = super::super::plan::carve_roots_with_limit(
        &mut policy,
        std::slice::from_ref(&root),
        &[],
        None,
        2,
    )
    .unwrap();
    assert!(!scopes.directories.contains(&root));
    assert!(scopes.directories.contains(&clean));
}

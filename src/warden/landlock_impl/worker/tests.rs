use landlock::Ruleset;

use super::*;
use crate::fspriv::ScratchDir;
use crate::policy::FsPolicy;

fn worker(read: &[String], denied: &[String]) -> Policy {
    Policy {
        version: 4,
        fs: FsPolicy {
            read_only: read.to_vec(),
            denied_paths: denied.to_vec(),
            allow_specified: true,
            ..FsPolicy::default()
        },
        ..Policy::default()
    }
}

fn ruleset() -> RulesetCreated {
    Ruleset::default()
        .handle_access(AccessFs::from_all(ABI::V3))
        .unwrap()
        .create()
        .unwrap()
        .no_new_privs(true)
}

fn reason(grants: &[ProcessGrant]) -> &str {
    grants[0].reason.as_deref().unwrap_or_default()
}

#[test]
fn what_was_swapped_in_after_the_scan_gets_no_rule() {
    let root = ScratchDir::create("landlock-swap").unwrap();
    let path = root.path().canonicalize().unwrap();
    for name in [".env", "a", "b", "c"] {
        std::fs::write(path.join(name), name).unwrap();
    }
    let text = path.display().to_string();
    let policy = worker(std::slice::from_ref(&text), &[format!("{text}/.env")]);
    let files = worker_files::prepare(&policy, &[], ScanLimits::default()).unwrap();
    std::fs::rename(path.join(".env"), path.join("a")).unwrap();
    std::fs::remove_file(path.join("b")).unwrap();
    let mut grants = Vec::new();
    add_prepared(ruleset(), &policy, &files, &mut grants).unwrap();
    assert_eq!(grants.len(), 1);
    assert!(reason(&grants).contains("2 entries changed"), "{grants:?}");
}

#[test]
fn too_many_rules_are_refused_with_the_folder() {
    let root = ScratchDir::create("landlock-many").unwrap();
    let path = root.path().canonicalize().unwrap();
    for index in 0..30 {
        std::fs::write(path.join(format!("f{index}")), "").unwrap();
    }
    std::fs::write(path.join(".env"), "").unwrap();
    let text = path.display().to_string();
    let policy = worker(std::slice::from_ref(&text), &["/**/.env".to_string()]);
    let files = worker_files::prepare(&policy, &[], ScanLimits::default()).unwrap();
    // The folder's own rule and one for each file.
    assert_eq!(files.landlock_rules(), 31);
    let text = files.too_many("Landlock rules", 31, 30);
    assert!(text.contains(&format!("'{}'", path.display())), "{text}");
    assert!(text.contains("limit of 30"), "{text}");
}

#[test]
fn a_missing_path_and_a_denied_one_get_no_rule() {
    let root = ScratchDir::create("landlock-missing").unwrap();
    let path = root.path().canonicalize().unwrap();
    std::fs::create_dir(path.join("closed")).unwrap();
    let text = path.display().to_string();
    let policy = worker(
        &[format!("{text}/absent"), format!("{text}/closed")],
        &[format!("{text}/closed")],
    );
    let mut grants = Vec::new();
    add_file_rules(ruleset(), &policy, &mut grants).unwrap();
    let states: Vec<_> = grants.iter().map(|g| g.state).collect();
    assert_eq!(states, [ControlState::Skipped, ControlState::Skipped]);
    assert!(reason(&grants).contains("does not exist"));
}

#[test]
fn only_exec_paths_start_programs() {
    let execute = BitFlags::from(AccessFs::Execute);
    assert!(rights(FsAccess::Execute).contains(execute));
    for access in [FsAccess::Read, FsAccess::ReadWrite] {
        assert!(!rights(access).contains(execute));
        assert!(rights(access).contains(BitFlags::from(AccessFs::ReadFile)));
    }
    let write = BitFlags::from(AccessFs::WriteFile);
    assert!(rights(FsAccess::ReadWrite).contains(write));
    assert!(!rights(FsAccess::Read).contains(write));
    assert!(!rights(FsAccess::Execute).contains(write));
}

#[test]
fn a_check_refuses_what_the_launch_would() {
    let root = ScratchDir::create("landlock-check").unwrap();
    let path = root.path().canonicalize().unwrap();
    for name in [".env", "a", "b"] {
        std::fs::write(path.join(name), name).unwrap();
    }
    let text = path.display().to_string();
    let policy = worker(std::slice::from_ref(&text), &[format!("{text}/.env")]);
    check_file_rules(&policy).unwrap();
    std::fs::create_dir(path.join("pub")).unwrap();
    std::fs::hard_link(path.join(".env"), path.join("pub/alias")).unwrap();
    let error = check_file_rules(&policy).unwrap_err().to_string();
    assert!(error.contains("hard link"), "{error}");
}

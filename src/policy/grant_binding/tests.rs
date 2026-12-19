use super::*;
use crate::policy::Policy;

#[test]
fn reused_file_id_is_not_sufficient_for_a_new_lifetime() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("data");
    fs::create_dir(&dir).unwrap();
    let mut policy = Policy::default();
    policy.fs.read_write.push(dir.to_str().unwrap().into());
    let spelling = &policy.fs.read_write[0];
    let reviewed = GrantBindings::capture(&policy).unwrap().unwrap();
    let id = reviewed.get(spelling).unwrap().anchor_id;
    let old_id_only = reviewed.digest("policy");
    let approved = reviewed
        .approval_digest_with("policy", |_| Ok([1; 32]))
        .unwrap();
    drop(reviewed);

    fs::rename(&dir, root.path().join("old")).unwrap();
    fs::create_dir(&dir).unwrap();
    let mut launch = GrantBindings::capture(&policy).unwrap().unwrap();
    // Simulate immediate file ID reuse independently of the test volume.
    let entry = Arc::get_mut(&mut launch)
        .unwrap()
        .entries
        .get_mut(spelling)
        .unwrap();
    entry.identity = Some(id);
    entry.anchor_id = id;
    assert_eq!(launch.digest("policy"), old_id_only);
    // The policy above is absolute-only, so the generation iteration
    // covers exactly the grant entries — the same object lifetime
    // evidence either way, just without the cwd object mixed in.
    let changed = launch
        .approval_digest_with("policy", |_| Ok([2; 32]))
        .unwrap();
    assert_ne!(changed, approved);
    assert!(
        launch
            .approval_digest_with("policy", |_| Err(io::Error::other("no generation")))
            .is_err()
    );
}

/// The working directory is authenticated exactly when a relative
/// spelling makes enforcement depend on it. An absolute-only approval
/// must survive a cwd-object change; a relative one must not.
#[test]
fn cwd_is_bound_exactly_when_a_relative_grant_exists() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("data");
    fs::create_dir(&dir).unwrap();
    let mut policy = Policy::default();
    policy.fs.read_write.push(dir.to_str().unwrap().into());

    let bindings = GrantBindings::capture(&policy).unwrap().unwrap();
    assert!(!bindings.binds_cwd());
    let digest = bindings.digest("doc");
    let mut moved = GrantBindings::capture(&policy).unwrap().unwrap();
    let cwd = &mut Arc::get_mut(&mut moved).unwrap().cwd;
    cwd.anchor_id = FileIdentity {
        device: cwd.anchor_id.device ^ 1,
        index: cwd.anchor_id.index ^ 1,
    };
    assert_eq!(
        moved.digest("doc"),
        digest,
        "an absolute-only policy authenticates no cwd state"
    );
    let saw_cwd = std::cell::Cell::new(false);
    bindings
        .approval_digest_with("doc", |file| {
            saw_cwd.set(saw_cwd.get() || std::ptr::eq(file, bindings.cwd.pin.as_ref()));
            Ok([0; 32])
        })
        .unwrap();
    assert!(
        !saw_cwd.get(),
        "the generation iteration must skip the cwd pin for absolute-only policies"
    );

    // A relative spelling resolves against the cwd object, so the same
    // mutation must invalidate the approval there. The target need not
    // exist — capture pins the nearest ancestor either way.
    let mut relative_policy = Policy::default();
    relative_policy
        .fs
        .read_write
        .push("mcp-writ-test-missing-rel/out".into());
    let rel = GrantBindings::capture(&relative_policy).unwrap().unwrap();
    assert!(rel.binds_cwd());
    let rel_digest = rel.digest("doc");
    let mut rel_moved = GrantBindings::capture(&relative_policy).unwrap().unwrap();
    let cwd = &mut Arc::get_mut(&mut rel_moved).unwrap().cwd;
    cwd.anchor_id = FileIdentity {
        device: cwd.anchor_id.device ^ 1,
        index: cwd.anchor_id.index ^ 1,
    };
    assert_ne!(
        rel_moved.digest("doc"),
        rel_digest,
        "relative grants resolve against the cwd object — its identity is authenticated"
    );
    let saw_cwd = std::cell::Cell::new(false);
    rel.approval_digest_with("doc", |file| {
        saw_cwd.set(saw_cwd.get() || std::ptr::eq(file, rel.cwd.pin.as_ref()));
        Ok([0; 32])
    })
    .unwrap();
    assert!(
        saw_cwd.get(),
        "the generation iteration must include the cwd pin when relative grants exist"
    );
}

#[test]
fn missing_grant_rejects_a_new_intermediate_redirect() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("project");
    let outside = root.path().join("outside");
    fs::create_dir(&project).unwrap();
    fs::create_dir(&outside).unwrap();
    let spelling = project
        .join("new")
        .join("output")
        .to_str()
        .unwrap()
        .to_owned();
    let mut policy = Policy::default();
    policy.fs.read_write.push(spelling.clone());
    let snapshot = GrantBindings::capture(&policy).unwrap().unwrap();
    snapshot.verify().unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, project.join("new")).unwrap();
    #[cfg(windows)]
    {
        let output = std::process::Command::new("cmd.exe")
            .current_dir(&project)
            .args(["/d", "/c", "mklink", "/J", "new", r"..\outside"])
            .output()
            .unwrap();
        if !output.status.success() {
            crate::testutil::skip_unless_required("junction fixture unavailable");
            return;
        }
    }
    // The previously pinned ancestor itself is still there. Even if the
    // final leaf is still absent, a new intermediate redirect must fail.
    assert!(snapshot.get(&spelling).unwrap().anchor_unchanged().unwrap());
    assert!(snapshot.verify().is_err());
    assert!(snapshot.approved_pattern(&spelling).is_err());
    fs::create_dir(outside.join("output")).unwrap();
    assert!(snapshot.verify().is_err());
    assert!(snapshot.approved_pattern(&spelling).is_err());
}

#[cfg(windows)]
#[test]
fn ordinary_relative_and_absolute_grants_agree_but_verbatim_dot_is_literal() {
    let root = tempfile::tempdir().unwrap();
    let cwd = root.path().canonicalize().unwrap();
    let plain = root.path().join("report.txt");
    let literal = cwd.join("report.txt.");
    fs::write(&plain, "ordinary").unwrap();
    fs::write(&literal, "verbatim").unwrap();
    let relative = bind("report.txt.", &cwd).unwrap();
    let absolute = bind(root.path().join("report.txt.").to_str().unwrap(), &cwd).unwrap();
    let verbatim = bind(literal.to_str().unwrap(), &cwd).unwrap();
    assert_eq!(relative.resolved, plain.canonicalize().unwrap());
    assert_eq!(absolute.identity, relative.identity);
    assert_eq!(verbatim.resolved, literal);
    assert_ne!(relative.identity, verbatim.identity);
    let normal = crate::pathutil::to_match_string(&relative.resolved);
    let dotted = crate::pathutil::to_match_string(&verbatim.resolved);
    assert!(!crate::pathutil::path_matches_lexical(
        &normal,
        &verbatim.resolved_pattern()
    ));
    assert!(crate::pathutil::path_matches_lexical(
        &dotted,
        &verbatim.resolved_pattern()
    ));
    assert!(!crate::pathutil::path_matches_lexical(
        &dotted,
        &relative.resolved_pattern()
    ));
}

#[test]
fn grant_patterns_can_share_a_prefix_without_granting_that_prefix() {
    let mut policy = Policy::default();
    policy.fs.executable.push("users/*/bin".into());
    policy.fs.read_write.push("users/*/data".into());
    let snapshot = GrantBindings::capture(&policy).unwrap().unwrap();
    let data = snapshot.get("users/*/data").unwrap();
    assert_eq!(data.suffix.as_deref(), Some("*/data"));
    assert!(data.resolved_pattern().ends_with("/users/*/data"));
    policy.fs.read_write.push("users/*/bin".into());
    assert!(GrantBindings::capture(&policy).is_err());
}

#[test]
fn missing_output_is_bound_to_its_ancestor_without_granting_the_parent() {
    let project = tempfile::tempdir().unwrap();
    let parent = project.path().join("parent");
    fs::create_dir(&parent).unwrap();
    let output = parent.join("new").join("out");
    let spelling = output.to_str().unwrap();
    let mut policy = Policy::default();
    policy.fs.read_write.push(spelling.into());
    let snapshot = GrantBindings::capture(&policy).unwrap().unwrap();
    let grant = snapshot.get(spelling).unwrap();
    assert!(grant.identity.is_none());
    assert_eq!(grant.anchor, parent.canonicalize().unwrap());
    assert_eq!(grant.resolved, grant.anchor.join("new").join("out"));
    assert_ne!(grant.resolved, grant.anchor);
    fs::create_dir_all(&output).unwrap();
    // An active Auditor may authorize creation under the approved parent.
    // A subsequent launch must review the new object's identity.
    assert_eq!(
        snapshot.approved_pattern(spelling).unwrap(),
        grant.resolved_pattern()
    );
    assert!(snapshot.verify().is_err());
    let updated = GrantBindings::capture(&policy).unwrap().unwrap();
    assert_ne!(snapshot.digest("doc"), updated.digest("doc"));
    // Windows prevents renaming a directory containing an open child.
    drop(updated);
    fs::rename(&parent, project.path().join("old")).unwrap();
    fs::create_dir_all(&output).unwrap();
    assert!(snapshot.approved_pattern(spelling).is_err());
}

#[test]
fn guest_app_root_is_fixed_and_parent_escapes_are_refused() {
    if crate::testutil::run_in_isolated_test_process(
        "policy::grant_binding::tests::guest_app_root_is_fixed_and_parent_escapes_are_refused",
    ) {
        return;
    }
    let old = std::env::current_dir().unwrap();
    let project = tempfile::tempdir().unwrap();
    let app = project.path().join("app");
    fs::create_dir_all(app.join("data")).unwrap();
    std::env::set_current_dir(&app).unwrap();
    let mut policy = Policy::default();
    policy.fs.read_only.push("data/**".into());
    assert!(bind_guest(&mut policy, project.path()).is_err());
    bind_guest(&mut policy, &app.canonicalize().unwrap()).unwrap();
    policy.fs.read_only = vec!["../outside/**".into()];
    assert!(GrantBindings::capture(&policy).is_err());
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("data", "alias").unwrap();
        policy.fs.read_only = vec!["alias/**".into()];
        assert!(GrantBindings::capture(&policy).is_ok());
        if crate::fspriv::launcher_uid() != 0 {
            assert!(bind_guest(&mut policy, &app.canonicalize().unwrap()).is_err());
        }
        std::os::unix::fs::symlink("absent", "dangling").unwrap();
        policy.fs.read_only = vec!["dangling/**".into()];
        assert!(GrantBindings::capture(&policy).is_err());
    }
    std::env::set_current_dir(old).unwrap();
}

#[cfg(unix)]
#[test]
fn absolute_alias_and_deny_bind_to_the_resolved_objects() {
    let root = tempfile::tempdir().unwrap();
    let alias = root.path().join("alias");
    let data = root.path().join("data");
    fs::create_dir(&data).unwrap();
    std::os::unix::fs::symlink("data", &alias).unwrap();
    let mut policy = Policy::default();
    policy
        .fs
        .denied_paths
        .push(format!("{}/*/private", alias.display()));
    let snapshot = GrantBindings::capture(&policy).unwrap().unwrap();
    if crate::fspriv::launcher_uid() != 0 {
        assert!(snapshot.require_static(None).is_err());
    }
    fs::rename(&data, root.path().join("old")).unwrap();
    fs::create_dir(&data).unwrap();
    assert!(snapshot.verify().is_err());
    assert_ne!(
        snapshot.digest("doc"),
        GrantBindings::capture(&policy)
            .unwrap()
            .unwrap()
            .digest("doc")
    );
    policy.fs.read_write.push(data.to_str().unwrap().into());
    policy.fs.executable.push(alias.to_str().unwrap().into());
    assert!(GrantBindings::capture(&policy).is_err());
}

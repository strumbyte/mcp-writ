//! Collapsed-tree and pre-resume access-check tests.

use super::super::super::acl::*;
use super::super::super::capabilities::*;
use super::super::super::tree::*;
use super::super::super::*;
use super::super::support::*;

#[test]
fn carved_grants_reject_replaced_files_directories_and_reparse_points() {
    let fixture = crate::testutil::real_tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let directory = root.join("directory");
    let file = root.join("file");
    std::fs::create_dir(&directory).unwrap();
    std::fs::write(&file, b"contents").unwrap();
    let metadata_only = "D:P(D;;WD;;;OW)(A;;FA;;;WD)";
    crate::testutil::set_dacl_from_sddl(&directory, metadata_only);
    assert_eq!(
        open_acl_object(&directory, false, true)
            .unwrap_err()
            .raw_os_error(),
        Some(5)
    );
    let mut sandbox = AppContainerSandbox::new("carved-types").unwrap();
    assert!(sandbox.grant_carved_file(&directory, false).is_err());
    assert!(sandbox.grant_directory_list(&file).is_err());
    assert!(sandbox.grant_collapsed_directory(&file).is_err());
    assert!(
        sandbox.grant_collapsed_directory(&directory).is_err(),
        "a recursive grant must not fall back to a root-only access check"
    );

    let junction = root.join("junction");
    if !crate::testutil::symlink_fixture_available(std::os::windows::fs::symlink_dir(
        &directory, &junction,
    )) {
        return;
    }
    assert!(sandbox.grant_directory_list(&junction).is_err());
    assert!(sandbox.grant_collapsed_directory(&junction).is_err());
    std::fs::write(directory.join("other.txt"), b"other").unwrap();
    // Direct access is the positive control: the same target must accept an
    // exact grant when no intermediate reparse point is involved. Only after
    // that control succeeds does a failure through the junction prove symlink
    // rejection rather than an unwritable target DACL.
    let mut direct = AppContainerSandbox::new("carved-direct-control").unwrap();
    direct
        .grant_carved_file(&directory.join("other.txt"), false)
        .expect("direct target accepts the exact grant");
    let recursive_target = root.join("recursive-target");
    std::fs::create_dir(&recursive_target).unwrap();
    direct
        .grant_collapsed_directory(&recursive_target)
        .expect("direct target accepts the recursive grant");
    direct.revoke_filesystem_grants().unwrap();
    let recursive_junction = root.join("recursive-junction");
    std::os::windows::fs::symlink_dir(&recursive_target, &recursive_junction)
        .expect("create recursive-control junction after the first symlink succeeded");
    assert!(
        sandbox
            .grant_collapsed_directory(&recursive_junction)
            .is_err(),
        "recursive access through a directory symlink must be rejected"
    );
    assert!(
        sandbox
            .grant_carved_file(&junction.join("other.txt"), false)
            .is_err()
    );
    assert!(sandbox.granted_objects.is_empty());
}

#[test]
fn discovery_grants_enforce_denies_resolved_through_a_link() {
    let fixture = crate::testutil::real_tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let target = root.join("target");
    let nested = target.join("nested");
    let scan = target.join("scan");
    let recursive = target.join("recursive");
    std::fs::create_dir(&target).unwrap();
    std::fs::create_dir(&nested).unwrap();
    std::fs::create_dir(&scan).unwrap();
    std::fs::create_dir(&recursive).unwrap();
    let payload = nested.join("payload.txt");
    std::fs::write(&payload, b"payload").unwrap();
    std::fs::write(recursive.join("child.txt"), b"child").unwrap();
    let alias = root.join("alias");
    if !crate::testutil::symlink_fixture_available(std::os::windows::fs::symlink_dir(
        &target, &alias,
    )) {
        return;
    }

    let mut control = AppContainerSandbox::new("discovery-deny-control").unwrap();
    control.grant_carved_file(&payload, false).unwrap();
    control.grant_directory_list(&scan).unwrap();
    control.grant_collapsed_directory(&recursive).unwrap();
    control.revoke_filesystem_grants().unwrap();
    // Force the exact-file grant down the WRITE_DAC-denied existing-access
    // fallback. The deny decision must precede that fallback: this object is
    // otherwise readable by the launch token without any ACL write.
    crate::testutil::set_dacl_from_sddl(&payload, "D:P(D;;WD;;;OW)(A;;FA;;;WD)");

    let exact_deny = format!("{}\\*\\payload.txt", alias.display());
    let listing_deny = alias.join("scan").to_string_lossy().into_owned();
    let recursive_deny = format!("{}\\*\\private", alias.display());
    let denies = vec![exact_deny, listing_deny, recursive_deny];
    let mut sandbox = AppContainerSandbox::new("discovery-deny-resolved").unwrap();
    sandbox.set_discovery_denied_paths(&denies);
    for result in [
        sandbox.grant_carved_file(&payload, false).map(|_| ()),
        sandbox.grant_directory_list(&scan).map(|_| ()),
        sandbox.grant_collapsed_directory(&recursive).map(|_| ()),
    ] {
        let error = result.expect_err("a resolved denied target must not receive a discovery ACE");
        assert!(
            error
                .to_string()
                .contains("overlaps an fs.denied_paths entry"),
            "{error}"
        );
    }
}

#[test]
fn collapsed_postflight_rejects_conflicting_hardlink_alias_added_after_propagation() {
    let (_fixture, fixture_root) = auto_inherit_fixture();
    let root = fixture_root.join("granted");
    std::fs::create_dir(&root).unwrap();
    let data = root.join("data.txt");
    std::fs::write(&data, b"fixture").unwrap();

    let mut sandbox = AppContainerSandbox::new("collapsed-hardlink-conflict").unwrap();
    sandbox
        .grant_collapsed_directory(&root)
        .expect("the initial single-alias tree accepts the collapsed grant");
    let image_alias = root.join("image.exe");
    std::fs::hard_link(&data, &image_alias).unwrap();

    // Both aliases' per-object coverage checks accept this one ACE: the
    // image needs execute while the data spelling merely accepts it as
    // additional rights. The only correct failure below is therefore the
    // identity/mask conflict, never a missing-ACE report from whichever
    // alias the enumeration happens to visit first.
    let object = open_acl_object(&data, true, true).unwrap();
    let handle = HANDLE(object.as_raw_handle() as _);
    let stored = read_stored_dacl(handle).unwrap();
    let without_profile = ordered_acl_copy(stored.dacl, Some(sandbox.container_sid), None).unwrap();
    let covering_ace = access_allowed_ace_bytes(
        sandbox.container_sid,
        GENERIC_READ | GENERIC_EXECUTE,
        windows::Win32::Security::INHERITED_ACE.0 as u8,
    )
    .unwrap();
    let mut acl = ordered_acl_copy(
        without_profile.as_ptr() as *mut ACL,
        None,
        Some(&covering_ace),
    )
    .unwrap();
    write_object_dacl(handle, acl.as_mut_ptr() as *mut ACL, stored.state).unwrap();

    let grant = &sandbox.granted_objects[0];
    let error = verify_collapsed_tree_propagation(
        &grant.file,
        sandbox.container_sid,
        GENERIC_READ | GENERIC_EXECUTE,
    )
    .expect_err("a data/native-image hard-link conflict must fail final verification");
    assert!(
        error.contains("requires a different collapsed access mask"),
        "{error}"
    );
    sandbox.revoke_filesystem_grants().unwrap();
}

#[test]
fn collapsed_verifier_accepts_inherited_split_aces_on_a_late_child_directory() {
    let (_fixture, tree) = auto_inherit_fixture();
    let mut sandbox = AppContainerSandbox::new("collapsed-split-inheritance").unwrap();
    sandbox
        .grant_collapsed_directory(&tree)
        .expect("collapsed grant");
    let late_dir = tree.join("late-dir");
    std::fs::create_dir(&late_dir).unwrap();

    let grant = &sandbox.granted_objects[0];
    verify_collapsed_tree_propagation(
        &grant.file,
        sandbox.container_sid,
        GENERIC_READ | GENERIC_EXECUTE,
    )
    .expect("Windows may split inherited coverage into effective and inherit-only ACEs");
    sandbox.revoke_filesystem_grants().unwrap();
}

#[test]
fn collapsed_verifier_accepts_a_synthetic_split_inherited_representation() {
    use windows::Win32::Security::{CONTAINER_INHERIT_ACE, INHERIT_ONLY_ACE, OBJECT_INHERIT_ACE};
    use windows::Win32::Storage::FileSystem::{FILE_GENERIC_EXECUTE, FILE_GENERIC_READ};

    let (_fixture, tree) = auto_inherit_fixture();
    let mut sandbox = AppContainerSandbox::new("collapsed-synthetic-split").unwrap();
    sandbox
        .grant_collapsed_directory(&tree)
        .expect("collapsed grant");
    let late_dir = tree.join("late-split-dir");
    std::fs::create_dir(&late_dir).unwrap();

    let inherited = windows::Win32::Security::INHERITED_ACE.0 as u8;
    let object = open_acl_object(&late_dir, true, true).unwrap();
    let handle = HANDLE(object.as_raw_handle() as _);
    let stored = read_stored_dacl(handle).unwrap();
    let aces = [
        access_allowed_ace_bytes(sandbox.container_sid, FILE_GENERIC_READ.0, inherited).unwrap(),
        access_allowed_ace_bytes(
            sandbox.container_sid,
            GENERIC_READ,
            inherited
                | INHERIT_ONLY_ACE.0 as u8
                | OBJECT_INHERIT_ACE.0 as u8
                | CONTAINER_INHERIT_ACE.0 as u8,
        )
        .unwrap(),
        access_allowed_ace_bytes(sandbox.container_sid, FILE_GENERIC_EXECUTE.0, inherited).unwrap(),
        access_allowed_ace_bytes(
            sandbox.container_sid,
            GENERIC_EXECUTE,
            inherited | INHERIT_ONLY_ACE.0 as u8 | CONTAINER_INHERIT_ACE.0 as u8,
        )
        .unwrap(),
    ];
    let without_profile = ordered_acl_copy(stored.dacl, Some(sandbox.container_sid), None).unwrap();
    let mut acl: Option<Vec<usize>> = None;
    for ace in &aces {
        let source = match acl.as_mut() {
            Some(copy) => copy.as_mut_ptr() as *mut ACL,
            None => without_profile.as_ptr() as *mut ACL,
        };
        acl = Some(ordered_acl_copy(source, None, Some(ace)).unwrap());
    }
    let mut acl = acl.unwrap();
    write_object_dacl(handle, acl.as_mut_ptr() as *mut ACL, stored.state).unwrap();
    let shapes = acl_sid_ace_shapes(&late_dir, &owned_sid_bytes(sandbox.container_sid));
    assert!(
        shapes
            .iter()
            .any(|(flags, _)| flags & INHERIT_ONLY_ACE.0 as u8 != 0)
            && shapes
                .iter()
                .any(|(flags, _)| flags & INHERIT_ONLY_ACE.0 as u8 == 0),
        "fixture must contain both effective and inherit-only profile ACEs: {shapes:?}"
    );
    assert!(
        shapes.iter().any(|(flags, _)| {
            *flags & INHERIT_ONLY_ACE.0 as u8 == 0
                && *flags & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE).0 as u8 == 0
        }),
        "fixture must include an effective ACE without inheritance scope flags: {shapes:?}"
    );

    let grant = &sandbox.granted_objects[0];
    verify_collapsed_tree_propagation(
        &grant.file,
        sandbox.container_sid,
        GENERIC_READ | GENERIC_EXECUTE,
    )
    .expect("the effective ACE and inherit-only propagation ACE jointly cover the grant");

    let root_file = sandbox.granted_objects[0].file.try_clone().unwrap();
    for _ in 0..2 {
        let base = sandbox.retained_grant_resource_count();
        let grant = &mut sandbox.granted_objects[0];
        propagate_grant_object_local(
            &root_file,
            sandbox.container_sid,
            GENERIC_READ | GENERIC_EXECUTE,
            true,
            base,
            &mut grant.propagated,
            &mut |_| Ok(()),
            None,
        )
        .expect("late reconciliation propagation");
    }
    assert_eq!(
        acl_sid_ace_shapes(&late_dir, &owned_sid_bytes(sandbox.container_sid)),
        shapes,
        "a covered split representation must not accumulate duplicate ACEs"
    );
    sandbox.revoke_filesystem_grants().unwrap();
}

#[test]
fn collapsed_preflight_rejects_budget_exhaustion_before_any_write() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let first = root.join("first.txt");
    let second = root.join("second.txt");
    std::fs::write(&first, b"first").unwrap();
    std::fs::write(&second, b"second").unwrap();
    let sandbox = AppContainerSandbox::new("collapsed-preflight-budget").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    let root_file = open_acl_object(&root, true, false).unwrap();
    let mut pins = Vec::new();
    let error = propagate_grant_object_local(
        &root_file,
        sandbox.container_sid,
        GENERIC_READ,
        true,
        MAX_RETAINED_GRANT_RESOURCES - 1,
        &mut pins,
        &mut |_| Ok(()),
        None,
    )
    .expect_err("two distinct descendants do not fit in one remaining slot");
    assert!(error.contains("retained-grant resource bound"), "{error}");
    assert!(pins.is_empty(), "preflight must stop before the first pin");
    for path in [&first, &second] {
        assert!(
            !acl_has_sid_bytes(path, &sid),
            "{} was written before the budget preflight failed",
            path.display()
        );
    }
}

#[test]
fn propagation_lock_time_budget_stops_before_the_first_write() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let child = root.join("child.txt");
    std::fs::write(&child, b"child").unwrap();
    let sandbox = AppContainerSandbox::new("propagation-lock-budget").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    let root_file = open_acl_object(&root, true, false).unwrap();
    let mut pins = Vec::new();
    let error = propagate_grant_object_local(
        &root_file,
        sandbox.container_sid,
        GENERIC_READ,
        true,
        0,
        &mut pins,
        &mut |_| Ok(()),
        Some(std::time::Instant::now()),
    )
    .expect_err("an expired propagation deadline must fail closed");
    assert!(error.contains("lock-time budget"), "{error}");
    assert!(pins.is_empty());
    assert!(!acl_has_sid_bytes(&root, &sid));
    assert!(!acl_has_sid_bytes(&child, &sid));
}

#[test]
fn stalled_directory_enumeration_does_not_consume_the_lock_budget() {
    const NAME: &str = "warden::windows_profile::tests::acl::collapsed::stalled_directory_enumeration_does_not_consume_the_lock_budget";
    if crate::testutil::run_in_isolated_test_process(NAME) {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    std::fs::write(root.join("child.txt"), b"child").unwrap();

    struct ReleaseHook;
    impl Drop for ReleaseHook {
        fn drop(&mut self) {
            release_directory_query_for_test();
        }
    }
    block_directory_query_for_test();
    let _release_hook = ReleaseHook;

    let worker = std::thread::spawn(move || {
        let root_file = open_acl_object(&root, true, false).unwrap();
        let mut pins = Vec::new();
        let started = std::time::Instant::now();
        let result = propagate_grant_object_local(
            &root_file,
            windows::Win32::Security::PSID(std::ptr::null_mut()),
            GENERIC_READ,
            true,
            0,
            &mut pins,
            &mut |_| Ok(()),
            Some(started + std::time::Duration::from_millis(500)),
        );
        (started.elapsed(), result, pins.len())
    });

    let entered_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while !directory_query_entered_for_test() {
        assert!(
            std::time::Instant::now() < entered_deadline,
            "the directory query worker did not reach the test hook"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let finish_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while !worker.is_finished() && std::time::Instant::now() < finish_deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let finished_while_blocked = worker.is_finished();
    release_directory_query_for_test();
    let (elapsed, result, pin_count) = worker.join().expect("propagation worker panicked");
    assert!(
        finished_while_blocked,
        "the blocked directory query still held the reconciliation path past its deadline"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "the lock-time budget was not enforced promptly: {elapsed:?}"
    );
    let error = result.expect_err("a stalled enumeration must fail closed");
    assert!(error.contains("lock-time budget"), "{error}");
    assert_eq!(pin_count, 0);
}

#[test]
fn propagation_deadline_after_a_write_retains_the_completed_pin() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let first = root.join("first.txt");
    let second = root.join("second.txt");
    std::fs::write(&first, b"first").unwrap();
    std::fs::write(&second, b"second").unwrap();
    let sandbox = AppContainerSandbox::new("propagation-deadline-pins").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    let root_file = open_acl_object(&root, true, false).unwrap();
    let mut pins = Vec::new();
    let mut recorded = Vec::new();
    force_propagation_deadline_after_write_for_test(true);
    let result = propagate_grant_object_local(
        &root_file,
        sandbox.container_sid,
        GENERIC_READ,
        true,
        0,
        &mut pins,
        &mut |new| {
            recorded.extend(new.iter().map(|pin| pin.identity));
            Ok(())
        },
        Some(std::time::Instant::now() + std::time::Duration::from_secs(60)),
    );
    force_propagation_deadline_after_write_for_test(false);
    let error =
        result.expect_err("the forced deadline must stop propagation after the first write");
    assert!(error.contains("lock-time budget"), "{error}");
    let written: Vec<_> = pins
        .iter()
        .filter(|pin| acl_handle_has_sid_bytes(&pin.file, &sid))
        .collect();
    assert_eq!(
        written.len(),
        1,
        "the completed write must stay teardown-accountable"
    );
    assert!(recorded.contains(&written[0].identity));
    assert_eq!(
        [&first, &second]
            .into_iter()
            .filter(|path| acl_has_sid_bytes(path, &sid))
            .count(),
        1,
        "only the completed object may retain the propagated ACE before cleanup"
    );

    for pin in &pins {
        let handle = HANDLE(pin.file.as_raw_handle() as _);
        let stored = read_stored_dacl(handle).unwrap();
        let mut acl = ordered_acl_copy(stored.dacl, Some(sandbox.container_sid), None).unwrap();
        write_object_dacl(handle, acl.as_mut_ptr() as *mut ACL, stored.state).unwrap();
    }
}

#[test]
fn propagation_records_every_object_before_writing_it() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    // More files than one batch holds, on both sides of a directory.
    let nested = root.join("nested");
    std::fs::create_dir(&nested).unwrap();
    for n in 0..300 {
        std::fs::write(root.join(format!("{n}.txt")), b"").unwrap();
    }
    std::fs::write(nested.join("inside.txt"), b"").unwrap();
    let sandbox = AppContainerSandbox::new("propagation-write-ahead").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    let root_file = open_acl_object(&root, true, false).unwrap();
    let propagate =
        |pins: &mut Vec<PropagatedObject>,
         record: &mut dyn FnMut(&[PropagatedObject]) -> Result<(), String>| {
            propagate_grant_object_local(
                &root_file,
                sandbox.container_sid,
                GENERIC_READ,
                false,
                0,
                pins,
                record,
                None,
            )
        };

    // A record that cannot be made stops its batch before the first write.
    let mut pins = Vec::new();
    let error = propagate(&mut pins, &mut |_| Err("record refused".into())).unwrap_err();
    assert_eq!(error, "record refused");
    assert!(pins.is_empty(), "an unrecorded pin must not be reused");
    assert!(!acl_has_sid_bytes(&nested, &sid));
    for n in 0..300 {
        assert!(!acl_has_sid_bytes(&root.join(format!("{n}.txt")), &sid));
    }

    let mut recorded = Vec::new();
    propagate(&mut pins, &mut |new| {
        assert!(
            new.iter()
                .all(|pin| !acl_handle_has_sid_bytes(&pin.file, &sid)),
            "an object was written before it was recorded"
        );
        recorded.extend(new.iter().map(|pin| pin.identity));
        Ok(())
    })
    .unwrap();
    assert_eq!(pins.len(), 302);
    assert!(recorded.iter().eq(pins.iter().map(|pin| &pin.identity)));
    assert!(
        pins.iter()
            .all(|pin| acl_handle_has_sid_bytes(&pin.file, &sid))
    );
}

#[test]
fn propagated_directory_reparse_pin_stays_object_local() {
    let (_fixture, fixture_root) = auto_inherit_fixture();
    let root = fixture_root.join("granted");
    std::fs::create_dir(&root).unwrap();
    let target = fixture_root.join("target");
    std::fs::create_dir(&target).unwrap();
    let target_file = target.join("outside.txt");
    std::fs::write(&target_file, b"outside").unwrap();
    let link = root.join("link");
    if !crate::testutil::symlink_fixture_available(std::os::windows::fs::symlink_dir(
        &target, &link,
    )) {
        return;
    }

    let mut sandbox = AppContainerSandbox::new("reparse-pin").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&root, true).unwrap();
    let link_object = open_acl_object(&link, false, true).unwrap();
    let identity = acl_object_identity(&link_object).unwrap();
    let pin = sandbox.granted_objects[0]
        .propagated
        .iter()
        .find(|obj| obj.identity == identity)
        .expect("the reparse point itself receives a propagation pin");
    assert!(
        !pin.recursive,
        "a directory reparse point must not become a recursive cleanup root"
    );
    assert!(
        acl_handle_has_sid_bytes(&link_object, &sid),
        "the reparse object itself must carry the propagated ACE"
    );
    assert!(
        !acl_has_sid_bytes(&target_file, &sid),
        "the reparse target beside the granted root must not receive the profile ACE"
    );
    sandbox.revoke_filesystem_grants().unwrap();
    assert!(
        !acl_handle_has_sid_bytes(&link_object, &sid),
        "the reparse object itself must be clean after revocation"
    );
}

#[test]
fn collapsed_directory_grant_propagates_inheritable_access() {
    let (_fixture, tree) = auto_inherit_fixture();
    let subdir = tree.join("subdir");
    std::fs::create_dir(&subdir).unwrap();
    let child = subdir.join("data.txt");
    std::fs::write(&child, b"contents").unwrap();
    let tree_before = stored_dacl_sddl(&tree);
    let child_before = stored_dacl_sddl(&child);
    let mut sandbox = AppContainerSandbox::new("test-collapsed-inherit").expect("create");
    let sid = owned_sid_bytes(sandbox.container_sid);
    assert!(
        sandbox
            .grant_collapsed_directory(&tree)
            .expect("collapsed grant")
    );
    assert!(acl_has_sid_bytes(&tree, &sid));
    assert!(
        acl_has_sid_bytes(&child, &sid),
        "the inheritable collapsed ACE must reach pre-existing children"
    );
    sandbox.revoke_filesystem_grants().unwrap();
    assert_eq!(stored_dacl_sddl(&tree), tree_before);
    assert_eq!(stored_dacl_sddl(&child), child_before);
}

/// A protected descendant is outside inheritance, so one inheritable ACE
/// on the collapsed root cannot honestly cover the scanned recursive tree.
/// The grant must refuse before writing instead of reporting a partial
/// recursive grant as verified.
#[test]
fn collapsed_directory_exact_carve_keeps_data_files_non_executable() {
    let (_fixture, tree) = auto_inherit_fixture();
    let settings = tree.join("settings.json");
    let plugin = tree.join("plugin.dll");
    std::fs::write(&settings, b"{}").unwrap();
    std::fs::write(&plugin, b"native").unwrap();
    let mut sandbox = AppContainerSandbox::new("collapsed-exact-carve").expect("create");
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox
        .grant_collapsed_directory(&tree)
        .expect("collapsed grant");

    let settings_shapes = acl_sid_ace_shapes(&settings, &sid);
    assert!(!settings_shapes.is_empty());
    assert!(
        settings_shapes
            .iter()
            .all(|(_, mask)| mask & FILE_TRAVERSE == 0),
        "existing data file must not receive FILE_EXECUTE: {settings_shapes:?}"
    );
    let plugin_shapes = acl_sid_ace_shapes(&plugin, &sid);
    assert!(
        plugin_shapes
            .iter()
            .any(|(_, mask)| mask & FILE_TRAVERSE != 0),
        "the native image must remain executable: {plugin_shapes:?}"
    );

    let later_settings = tree.join("later-settings.json");
    std::fs::write(&later_settings, b"{}").unwrap();
    let later_shapes = acl_sid_ace_shapes(&later_settings, &sid);
    assert!(!later_shapes.is_empty());
    assert!(
        later_shapes
            .iter()
            .all(|(_, mask)| mask & FILE_TRAVERSE == 0),
        "a data file created after propagation must not inherit FILE_EXECUTE: {later_shapes:?}"
    );
    sandbox.revoke_filesystem_grants().unwrap();
}

#[test]
fn collapsed_directory_grant_refuses_a_protected_descendant_before_writing() {
    let fixture = crate::testutil::real_tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let tree = root.join("tree");
    std::fs::create_dir(&tree).unwrap();
    let protected = tree.join("protected");
    std::fs::create_dir(&protected).unwrap();
    std::fs::write(protected.join("child.txt"), b"contents").unwrap();
    crate::testutil::set_dacl_from_sddl(&protected, "D:P(A;OICI;FA;;;WD)");
    let tree_before = stored_dacl_sddl(&tree);
    let protected_before = stored_dacl_sddl(&protected);

    let mut sandbox = AppContainerSandbox::new("collapsed-protected").expect("create");
    let sid = owned_sid_bytes(sandbox.container_sid);
    let error = sandbox
        .grant_collapsed_directory(&tree)
        .expect_err("a protected descendant must refuse the collapsed grant");
    assert!(error.to_string().contains("SE_DACL_PROTECTED"), "{error}");
    assert!(sandbox.granted_objects.is_empty());
    assert!(!acl_has_sid_bytes(&tree, &sid));
    assert_eq!(stored_dacl_sddl(&tree), tree_before);
    assert_eq!(stored_dacl_sddl(&protected), protected_before);
}

/// Propagation replaces a NULL DACL with an ACL containing the inherited
/// ACE, and revocation leaves an empty DACL rather than restoring NULL.
/// The recursive grant must therefore refuse before any DACL write, leaving
/// the NULL DACL unchanged when the sandbox is dropped.
#[test]
fn collapsed_directory_grant_refuses_a_null_dacl_descendant_before_writing() {
    let fixture = crate::testutil::real_tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let tree = root.join("tree");
    std::fs::create_dir(&tree).unwrap();
    let child = tree.join("child.txt");
    std::fs::write(&child, b"contents").unwrap();
    install_null_dacl(&child);
    let child_before = stored_dacl_shape(&child);
    assert!(
        child_before.0 && child_before.1,
        "fixture must carry a present-but-NULL DACL: {child_before:?}"
    );
    let tree_before = stored_dacl_sddl(&tree);

    let mut sandbox = AppContainerSandbox::new("collapsed-null-dacl").expect("create");
    let sid = owned_sid_bytes(sandbox.container_sid);
    let error = sandbox
        .grant_collapsed_directory(&tree)
        .expect_err("a NULL-DACL descendant must refuse the collapsed grant");
    assert!(error.to_string().contains("NULL DACL"), "{error}");
    assert!(sandbox.granted_objects.is_empty());
    assert!(!acl_has_sid_bytes(&tree, &sid));
    drop(sandbox);
    assert_eq!(stored_dacl_shape(&child), child_before);
    assert_eq!(stored_dacl_sddl(&tree), tree_before);
}

/// Policy directory grants did not scan their descendant trees. A NULL
/// descendant is not a protected boundary — propagation reaches and
/// irreversibly replaces it — so the grant must fail before registration
/// or the first DACL write.
#[test]
fn policy_directory_grant_refuses_a_null_dacl_descendant_before_writing() {
    let fixture = crate::testutil::real_tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let tree = root.join("tree");
    std::fs::create_dir(&tree).unwrap();
    let child = tree.join("child.txt");
    std::fs::write(&child, b"contents").unwrap();
    install_null_dacl(&child);
    let child_before = stored_dacl_shape(&child);
    let tree_before = stored_dacl_sddl(&tree);

    let mut sandbox = AppContainerSandbox::new("policy-null-dacl").expect("create");
    let sid = owned_sid_bytes(sandbox.container_sid);
    let error = sandbox
        .grant_path(&tree, true)
        .expect_err("a NULL-DACL descendant must refuse the policy grant");
    assert!(
        error.to_string().contains("policy tree preflight"),
        "{error}"
    );
    assert!(error.to_string().contains("NULL DACL"), "{error}");
    assert!(sandbox.granted_objects.is_empty());
    assert!(!acl_has_sid_bytes(&tree, &sid));
    drop(sandbox);
    assert_eq!(stored_dacl_shape(&child), child_before);
    assert_eq!(stored_dacl_sddl(&tree), tree_before);
}

/// The NULL-descendant preflight must stop at the same boundary propagation
/// itself stops at: a protected directory. In particular a NULL DACL inside
/// that subtree must not make the parent policy grant fail, because neither
/// the grant nor its revoke is permitted to rewrite that subtree.
#[test]
fn policy_tree_preflight_preserves_the_protected_subtree_boundary() {
    let fixture = crate::testutil::real_tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let tree = root.join("tree");
    std::fs::create_dir(&tree).unwrap();
    let protected = tree.join("protected");
    std::fs::create_dir(&protected).unwrap();
    let child = protected.join("child.txt");
    std::fs::write(&child, b"contents").unwrap();
    crate::testutil::set_dacl_from_sddl(&protected, "D:P(A;OICI;FA;;;WD)");
    install_null_dacl(&child);
    let child_before = stored_dacl_shape(&child);
    let protected_before = stored_dacl_sddl(&protected);

    let mut sandbox = AppContainerSandbox::new("policy-protected-null").expect("create");
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox
        .grant_path(&tree, true)
        .expect("a NULL DACL inside the protected subtree is outside propagation");
    assert!(!acl_has_sid_bytes(&protected, &sid));
    assert!(!acl_has_sid_bytes(&child, &sid));
    sandbox.revoke_filesystem_grants().unwrap();
    assert_eq!(stored_dacl_shape(&child), child_before);
    assert_eq!(stored_dacl_sddl(&protected), protected_before);
}

/// A protected subtree is outside propagation, but protection can be
/// enabled only after an earlier grant already copied the profile ACE into
/// it. Revoke cannot propagate across that boundary; teardown must repair
/// exactly those retained ACEs object-locally while preserving the
/// protection state and unrelated ACEs.
#[test]
fn revoke_repairs_retained_aces_inside_a_later_protected_subtree() {
    let (_fixture, root) = auto_inherit_fixture();
    let protected = root.join("later-protected");
    std::fs::create_dir(&protected).unwrap();
    let child = protected.join("child.txt");
    std::fs::write(&child, b"contents").unwrap();

    let mut sandbox = AppContainerSandbox::new("protected-repair").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&root, true).unwrap();
    assert!(acl_has_sid_bytes(&protected, &sid));
    assert!(acl_has_sid_bytes(&child, &sid));
    // A child created after the propagation pass inherits the ACE without
    // receiving a propagation-time pin. It is the case the protected-boundary
    // distinction must still reach after the ancestor becomes protected.
    let late_child = protected.join("late-child.txt");
    std::fs::write(&late_child, b"late fixture").unwrap();
    assert!(acl_has_sid_bytes(&late_child, &sid));

    // Copy the now-granted DACL into a protected, non-auto-inherited
    // descriptor — the shape produced when inheritance is disabled after
    // the propagation pass has already reached the directory.
    {
        let object = open_acl_object(&protected, true, true).unwrap();
        let handle = HANDLE(object.as_raw_handle() as _);
        let stored = read_stored_dacl(handle).unwrap();
        let mut copied = ordered_acl_copy(stored.dacl, None, None).unwrap();
        write_object_dacl(
            handle,
            copied.as_mut_ptr() as *mut ACL,
            DaclState {
                protected: true,
                auto_inherited: false,
            },
        )
        .unwrap();
    }
    assert!(stored_dacl_shape(&protected).2.protected);

    sandbox.revoke_filesystem_grants().unwrap();
    assert!(sandbox.granted_objects.is_empty());
    for path in [&root, &protected, &child, &late_child] {
        assert!(
            !acl_has_sid_bytes(path, &sid),
            "{} retained the profile ACE",
            path.display()
        );
    }
    let shape = stored_dacl_shape(&protected);
    assert!(
        shape.2.protected && !shape.2.auto_inherited,
        "protected copied-inheritance state must survive revoke: {shape:?}"
    );
    assert!(
        stored_dacl_sddl(&protected).contains("(A;OICIID;FA;;;WD)"),
        "the unrelated inherited Everyone ACE must survive protected repair: {}",
        stored_dacl_sddl(&protected)
    );
}

#[test]
fn collapsed_tree_access_check_is_open_only_and_preserves_explicit_deny() {
    let fixture = crate::testutil::real_tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let tree = root.join("tree");
    std::fs::create_dir(&tree).unwrap();
    let child = tree.join("child.txt");
    std::fs::write(&child, b"contents").unwrap();
    install_unprotected_dacl(&child, "D:(D;;0x21;;;WD)(A;;FA;;;WD)");
    assert!(acl_has_explicit_deny_mask(&child, DENY_READ_EXECUTE_MASK));
    let before = stored_dacl_sddl(&child);
    let pinned_root = open_acl_object(&tree, true, true).unwrap();
    let enum_root =
        open_verification_directory_with_access(&tree, GENERIC_READ | GENERIC_EXECUTE).unwrap();

    let error = verify_tree_access(&pinned_root, &enum_root, GENERIC_READ | GENERIC_EXECUTE)
        .expect_err("the explicit deny must fail the effective-access open");
    assert!(error.contains("child.txt"), "{error}");
    assert_eq!(
        stored_dacl_sddl(&child),
        before,
        "the access check must not rewrite the descendant DACL"
    );
    assert!(acl_has_explicit_deny_mask(&child, DENY_READ_EXECUTE_MASK));
}

#[test]
fn collapsed_tree_access_check_does_not_require_execute_on_read_only_files() {
    let fixture = crate::testutil::real_tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let tree = root.join("tree");
    std::fs::create_dir(&tree).unwrap();
    let child = tree.join("data.txt");
    std::fs::write(&child, b"contents").unwrap();
    // Deny FILE_EXECUTE (0x20) only. GENERIC_READ on a read-only discovery
    // file must not include that bit; directories in the same walk still
    // receive the traversal half of the collapsed grant's access mask.
    install_unprotected_dacl(&child, "D:(D;;0x20;;;WD)(A;;FA;;;WD)");
    let pinned_root = open_acl_object(&tree, true, true).unwrap();
    let enum_root =
        open_verification_directory_with_access(&tree, GENERIC_READ | GENERIC_EXECUTE).unwrap();

    verify_tree_access(&pinned_root, &enum_root, GENERIC_READ | GENERIC_EXECUTE)
        .expect("execute-only denial must not reject a read-only discovery file");
}

#[test]
fn collapsed_tree_access_check_requires_execute_on_native_images() {
    assert!(requires_execute_for_native_image(Path::new("helper.exe")));
    assert!(requires_execute_for_native_image(Path::new(
        "extension.pyd"
    )));
    assert!(requires_execute_for_native_image(Path::new("addon.node")));
    assert!(requires_execute_for_native_image(Path::new("control.OCX")));
    assert!(!requires_execute_for_native_image(Path::new("data.txt")));
    let fixture = crate::testutil::real_tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let tree = root.join("tree");
    std::fs::create_dir(&tree).unwrap();
    let child = tree.join("helper.exe");
    std::fs::write(&child, b"image").unwrap();
    install_unprotected_dacl(&child, "D:(D;;0x20;;;WD)(A;;FA;;;WD)");
    let pinned_root = open_acl_object(&tree, true, true).unwrap();
    let enum_root =
        open_verification_directory_with_access(&tree, GENERIC_READ | GENERIC_EXECUTE).unwrap();

    let error = verify_tree_access(&pinned_root, &enum_root, GENERIC_READ | GENERIC_EXECUTE)
        .expect_err("an execute-only denial must reject a native image dependency");
    assert!(error.contains("helper.exe"), "{error}");
}

/// Regression for the collapsed-postflight gap: propagation can install
/// the inherited allow ACE on a descendant while an explicit deny for a
/// group the launch token carries still makes the required open fail.
/// The launch must stop before user code resumes, and verification must
/// leave that pre-existing deny ACE untouched.
#[test]
fn collapsed_directory_launch_check_rejects_explicit_deny_without_rewriting_it() {
    let (_fixture, tree) = auto_inherit_fixture();
    let child = tree.join("child.txt");
    std::fs::write(&child, b"contents").unwrap();
    let inherited = stored_dacl_sddl(&child);
    let first_ace = inherited.find('(').expect("fixture DACL has ACEs");
    let denied = format!(
        "{}(D;;0x21;;;WD){}",
        &inherited[..first_ace],
        &inherited[first_ace..]
    );
    install_unprotected_auto_inherited_dacl(&child, &denied);

    let mut sandbox = AppContainerSandbox::new("collapsed-deny-access").expect("create");
    // Deny Everyone so the same explicit ACE is effective for the
    // AppContainer token regardless of the host's package-group membership.
    sandbox.is_lpac = false;
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox
        .grant_traverse(tree.parent().expect("fixture root has a parent"))
        .expect("grant fixture traverse");
    assert!(
        sandbox
            .grant_collapsed_directory(&tree)
            .expect("collapsed structural grant")
    );
    assert!(
        acl_has_sid_bytes(&child, &sid),
        "fixture requires the inherited allow ACE to be present"
    );
    assert!(acl_has_explicit_deny_mask(&child, DENY_READ_EXECUTE_MASK));

    let command = crate::trusted_path::system32_path("cmd.exe").unwrap();
    let error = sandbox
        .spawn(
            Some(&command),
            command.to_str().unwrap(),
            &["/d".into(), "/c".into(), "exit 0".into()],
            &Default::default(),
        )
        .err()
        .expect("the denied descendant must stop the launch before resume");
    assert_eq!(error.stage.label(), "grant-application");
    let text = error.to_string();
    assert!(text.contains("collapsed recursive access check"), "{text}");
    assert!(text.contains("child.txt"), "{text}");
    assert!(
        acl_has_explicit_deny_mask(&child, DENY_READ_EXECUTE_MASK),
        "verification is read-only and must preserve the child's explicit deny ACE"
    );
}

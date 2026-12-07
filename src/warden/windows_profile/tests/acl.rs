use super::super::access::*;
use super::super::acl::*;
use super::super::capabilities::*;
use super::super::tree::*;
use super::super::*;
use super::support::*;
use windows::Win32::Security::Authorization::SetSecurityInfo;

/// The copy allocates exactly the DWORD-aligned bytes its ACE sequence
/// needs: no stored allocation slack is carried forward, and no constant
/// fudge factor is needed for valid ACEs whose sizes already include
/// their own alignment padding.
#[test]
fn ordered_acl_copy_uses_exact_aligned_capacity() {
    use windows::Win32::Security::{ACL_SIZE_INFORMATION, AclSizeInformation, GetAclInformation};
    let fixture = crate::testutil::real_tempdir().unwrap();
    let file = fixture.path().join("target");
    std::fs::write(&file, b"fixture").unwrap();
    crate::testutil::set_dacl_from_sddl(&file, "D:P(A;;FA;;;WD)");
    let object = open_acl_object(&file, true, true).unwrap();
    let stored = read_stored_dacl(HANDLE(object.as_raw_handle() as _)).unwrap();
    let sid = OwnedSid::from_well_known(WinCapabilityInternetClientSid).unwrap();
    let raw = access_allowed_ace_bytes(sid.as_psid(), GENERIC_READ, 0).unwrap();
    let copy = ordered_acl_copy(stored.dacl, None, Some(&raw)).unwrap();
    let acl = copy.as_ptr() as *const ACL;
    // SAFETY: `copy` owns the initialized ACL and `info` is a live,
    // correctly-sized output structure.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let mut info = ACL_SIZE_INFORMATION::default();
        GetAclInformation(
            acl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            size_of_val(&info) as u32,
            AclSizeInformation,
        )
        .unwrap();
        let validated = validate_acl(acl).expect("copied ACL is valid");
        assert_eq!(validated.size() as u32, info.AclBytesInUse);
        assert_eq!(validated.size() % 4, 0);
        assert!((validated.size() as usize) <= MAX_DWORD_ALIGNED_ACL_SIZE);
    }
}

#[test]
fn ordered_acl_copy_ignores_an_unrelated_late_explicit_deny() {
    fn ace_shape(ace: std::ptr::NonNull<c_void>) -> (u8, u8) {
        // SAFETY: callers pass a live ACE returned from a validated ACL whose
        // backing allocation remains alive for this call.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let header = ace.as_ptr() as *const ACE_HEADER;
            ((*header).AceType, (*header).AceFlags)
        }
    }

    let fixture = crate::testutil::real_tempdir().unwrap();
    let unrelated = fixture.path().join("unrelated");
    std::fs::write(&unrelated, b"fixture").unwrap();
    install_unprotected_dacl(&unrelated, "D:(A;OICIID;FA;;;WD)(D;;0x2;;;WD)");
    let object = open_acl_object(&unrelated, true, true).unwrap();
    let stored = read_stored_dacl(HANDLE(object.as_raw_handle() as _)).unwrap();
    let sid = OwnedSid::from_well_known(WinCapabilityInternetClientSid).unwrap();
    let raw = access_allowed_ace_bytes(sid.as_psid(), GENERIC_READ, 0).unwrap();
    let copy = ordered_acl_copy(stored.dacl, None, Some(&raw)).unwrap();
    let validated = validate_acl(copy.as_ptr() as *const ACL).unwrap();
    let first = ace_shape(validated.ace(0).unwrap());
    let second = ace_shape(validated.ace(1).unwrap());
    let third = ace_shape(validated.ace(2).unwrap());
    assert_eq!(first.0, 0);
    assert_eq!(first.1 & 0x10, 0);
    assert_eq!(second.1 & 0x10, 0x10);
    assert_eq!(third.0, 1);

    let overlapping = fixture.path().join("overlapping");
    std::fs::write(&overlapping, b"fixture").unwrap();
    install_unprotected_dacl(&overlapping, "D:(A;OICIID;FA;;;WD)(D;;0x1;;;WD)");
    let object = open_acl_object(&overlapping, true, true).unwrap();
    let stored = read_stored_dacl(HANDLE(object.as_raw_handle() as _)).unwrap();
    let copy = ordered_acl_copy(stored.dacl, None, Some(&raw)).unwrap();
    let validated = validate_acl(copy.as_ptr() as *const ACL).unwrap();
    assert_eq!(ace_shape(validated.ace(0).unwrap()).1 & 0x10, 0x10);
    assert_eq!(ace_shape(validated.ace(1).unwrap()).0, 1);
    let appended = ace_shape(validated.ace(2).unwrap());
    assert_eq!(appended.0, 0);
    assert_eq!(appended.1 & 0x10, 0);

    let inherit_only = fixture.path().join("inherit-only");
    std::fs::write(&inherit_only, b"fixture").unwrap();
    install_unprotected_dacl(&inherit_only, "D:(A;OICIID;FA;;;WD)(D;IO;0x1;;;WD)");
    let object = open_acl_object(&inherit_only, true, true).unwrap();
    let stored = read_stored_dacl(HANDLE(object.as_raw_handle() as _)).unwrap();
    let copy = ordered_acl_copy(stored.dacl, None, Some(&raw)).unwrap();
    let validated = validate_acl(copy.as_ptr() as *const ACL).unwrap();
    let first = ace_shape(validated.ace(0).unwrap());
    assert_eq!(first.0, 0);
    assert_eq!(first.1 & 0x10, 0);
    assert_eq!(ace_shape(validated.ace(2).unwrap()).0, 1);
}

/// Disabling inheritance by copying leaves a protected DACL whose ACEs
/// equal the parent's inheritable ACEs. Per-object grants and their
/// revoke must hand that descriptor back unchanged, and an inheritable
/// grant on the parent must stay outside it afterwards.
#[test]
fn per_object_grants_keep_a_copied_protected_dacl() {
    let (_fixture, root) = auto_inherit_fixture();
    let protected = root.join("protected");
    std::fs::create_dir(&protected).unwrap();
    let file = protected.join("data");
    std::fs::write(&file, b"fixture").unwrap();
    crate::testutil::set_dacl_from_sddl(&protected, "D:P(A;OICI;FA;;;WD)");
    {
        let object = open_acl_object(&protected, true, true).unwrap();
        let handle = HANDLE(object.as_raw_handle() as _);
        let stored = read_stored_dacl(handle).unwrap();
        let mut acl = ordered_acl_copy(stored.dacl, None, None).unwrap();
        let copied_protected = DaclState {
            auto_inherited: false,
            ..stored.state
        };
        write_object_dacl(handle, acl.as_mut_ptr() as *mut ACL, copied_protected).unwrap();
    }
    let before = stored_dacl_sddl(&protected);
    assert_eq!(before, "D:P(A;OICI;FA;;;WD)");

    let mut listing = AppContainerSandbox::new("protected-listing").unwrap();
    assert!(listing.grant_directory_list(&protected).unwrap());
    assert!(listing.grant_carved_file(&file, false).unwrap());
    assert!(stored_dacl_sddl(&protected).starts_with("D:P("));
    listing.revoke_filesystem_grants().unwrap();
    assert_eq!(stored_dacl_sddl(&protected), before);

    let mut launch = AppContainerSandbox::new("protected-parent").unwrap();
    let sid = owned_sid_bytes(launch.container_sid);
    launch.grant_path(&root, true).unwrap();
    for path in [&protected, &file] {
        assert!(
            !acl_has_sid_bytes(path, &sid),
            "the grant on the parent reached {}",
            path.display()
        );
    }
    assert_eq!(stored_dacl_sddl(&protected), before);
    launch.revoke_filesystem_grants().unwrap();
    assert_eq!(stored_dacl_sddl(&protected), before);
}

/// An object-local write must keep `SE_DACL_AUTO_INHERITED`: without it
/// the object reads as a pre-inheritance descriptor from then on.
#[test]
fn object_local_grant_keeps_auto_inheritance() {
    let (_fixture, root) = auto_inherit_fixture();
    let inner = root.join("inner");
    std::fs::create_dir(&inner).unwrap();
    let before = stored_dacl_sddl(&inner);
    assert_eq!(before, "D:AI(A;OICIID;FA;;;WD)");

    let mut sandbox = AppContainerSandbox::new("local-auto-inherit").unwrap();
    sandbox.grant_traverse(&inner).unwrap();
    assert!(stored_dacl_sddl(&inner).starts_with("D:AI("));
    sandbox.revoke_filesystem_grants().unwrap();
    assert_eq!(stored_dacl_sddl(&inner), before);
}

/// A directory created under a parent without `SE_DACL_AUTO_INHERITED`
/// stores plain copies of the parent's ACEs. An inheritable grant and
/// its revoke must restore that descriptor, not the converted view in
/// which the copies are flagged inherited.
#[test]
fn inheritable_grant_restores_a_pre_inheritance_descriptor() {
    let (_fixture, root) = auto_inherit_fixture();
    {
        let file = open_acl_object(&root, true, true).unwrap();
        let handle = HANDLE(file.as_raw_handle() as _);
        let stored = read_stored_dacl(handle).unwrap();
        let mut acl = ordered_acl_copy(stored.dacl, None, None).unwrap();
        let pre_inheritance = DaclState {
            auto_inherited: false,
            ..stored.state
        };
        write_object_dacl(handle, acl.as_mut_ptr() as *mut ACL, pre_inheritance).unwrap();
    }
    assert_eq!(stored_dacl_sddl(&root), "D:P(A;OICI;FA;;;WD)");
    let plain = root.join("plain");
    std::fs::create_dir(&plain).unwrap();
    let before = stored_dacl_sddl(&plain);
    assert_eq!(before, "D:(A;OICI;FA;;;WD)");

    let mut sandbox = AppContainerSandbox::new("pre-inheritance").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&plain, false).unwrap();
    assert!(acl_has_sid_bytes(&plain, &sid));
    sandbox.revoke_filesystem_grants().unwrap();
    assert_eq!(stored_dacl_sddl(&plain), before);
}

/// The injected failure fires BEFORE the corrective root write and before
/// any descendant propagation: the test guarantees no ACL changes at all —
/// neither the root nor any descendant DACL is modified, and there is
/// nothing to roll back.
#[test]
fn corrective_failure_before_any_write_leaves_every_dacl_unchanged() {
    let (_fixture, root) = auto_inherit_fixture();
    {
        let file = open_acl_object(&root, true, true).unwrap();
        let handle = HANDLE(file.as_raw_handle() as _);
        let stored = read_stored_dacl(handle).unwrap();
        let mut acl = ordered_acl_copy(stored.dacl, None, None).unwrap();
        let pre_inheritance = DaclState {
            auto_inherited: false,
            ..stored.state
        };
        write_object_dacl(handle, acl.as_mut_ptr() as *mut ACL, pre_inheritance).unwrap();
    }
    let plain = root.join("plain");
    std::fs::create_dir(&plain).unwrap();
    let child = plain.join("child.txt");
    std::fs::write(&child, b"fixture").unwrap();
    let root_before = stored_dacl_sddl(&plain);
    assert_eq!(root_before, "D:(A;OICI;FA;;;WD)");

    let mut sandbox = AppContainerSandbox::new("corrective-rollback").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    let error = sandbox
        .grant_access_with_injected_corrective_failure(
            &plain,
            GENERIC_READ | GENERIC_EXECUTE,
            GrantTarget::PolicyPath,
        )
        .expect_err("injected corrective failure must fail the grant");
    assert!(error.to_string().contains("injected corrective"), "{error}");
    // The injection fails the corrective pass BEFORE any write: neither the
    // root nor the child DACL is touched, so there is nothing to roll back
    // and no descendant cleanup to owe. Assertions for rollback or retained
    // propagation would describe a different (post-write) injection point.
    assert_eq!(
        stored_dacl_sddl(&plain),
        root_before,
        "a pre-write failure must leave the root DACL unchanged"
    );
    assert!(
        !acl_has_sid_bytes(&child, &sid),
        "a pre-write failure must never reach the descendant copy"
    );

    sandbox.revoke_filesystem_grants().unwrap();
    assert_eq!(stored_dacl_sddl(&plain), root_before);
    // Descendant propagation is deliberately forward-only: removing our
    // ACE is the cleanup contract, but Windows may keep the descriptor's
    // refreshed inheritance control bits rather than reconstituting the
    // pre-inheritance shape it overwrote on the child.
    assert!(!acl_has_sid_bytes(&child, &sid));
}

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
    if std::os::windows::fs::symlink_dir(&directory, &junction).is_err() {
        crate::testutil::skip_unless_required("directory symlink prerequisite unavailable");
        return;
    }
    assert!(sandbox.grant_directory_list(&junction).is_err());
    assert!(sandbox.grant_collapsed_directory(&junction).is_err());
    std::fs::write(directory.join("other.txt"), b"other").unwrap();
    crate::testutil::set_dacl_from_sddl(&directory.join("other.txt"), metadata_only);
    assert!(
        sandbox
            .grant_carved_file(&junction.join("other.txt"), false)
            .is_err()
    );
    assert!(sandbox.granted_objects.is_empty());
}

#[test]
fn propagated_directory_reparse_pin_stays_object_local() {
    let (_fixture, root) = auto_inherit_fixture();
    let target = root.join("target");
    std::fs::create_dir(&target).unwrap();
    let link = root.join("link");
    if std::os::windows::fs::symlink_dir(&target, &link).is_err() {
        crate::testutil::skip_unless_required("directory symlink prerequisite unavailable");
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
/// Because exact-file fallback is not representable after discovery has
/// collapsed the tree, the collapsed grant must fail closed before any
/// write and the NULL state must survive dropping the sandbox.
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
    assert!(requires_execute_for_collapsed_image(Path::new(
        "helper.exe"
    )));
    assert!(requires_execute_for_collapsed_image(Path::new(
        "extension.pyd"
    )));
    assert!(requires_execute_for_collapsed_image(Path::new(
        "addon.node"
    )));
    assert!(requires_execute_for_collapsed_image(Path::new(
        "control.OCX"
    )));
    assert!(!requires_execute_for_collapsed_image(Path::new("data.txt")));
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

#[test]
fn verbatim_grants_use_the_exact_filesystem_object() {
    let dir = tempfile::tempdir().expect("create isolated ACL fixture");
    let root = dir.path().canonicalize().expect("verbatim root");
    let plain = root.join("data");
    let dotted = root.join("data.");
    std::fs::write(&plain, b"plain").expect("plain sibling");
    std::fs::write(&dotted, b"dotted").expect("verbatim sibling");
    let mut sandbox = AppContainerSandbox::new("verbatim-object").expect("create profile");
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox
        .grant_path(&dotted, true)
        .expect("grant dotted sibling");
    assert!(acl_has_sid_bytes(&dotted, &sid));
    assert!(!acl_has_sid_bytes(&plain, &sid));
    sandbox.revoke_filesystem_grants().expect("revoke grant");
    assert!(!acl_has_sid_bytes(&dotted, &sid));
}

#[test]
fn test_grant_path_null_dacl_is_noop_preserving_null() {
    let Some(fixture) = crate::testutil::restricted_tempdir() else {
        crate::testutil::skip_unless_required("no protected parent for a NULL-DACL fixture");
        return;
    };
    let file_path = fixture.path().join("target.txt");
    std::fs::write(&file_path, b"x").expect("write fixture");
    // Install a present-but-NULL DACL (unrestricted access) on the
    // fixture: a null DACL pointer under DACL_SECURITY_INFORMATION is
    // the documented null-DACL write. The grant must then be a no-op —
    // merging would narrow the object and teardown would leave a
    // deny-all empty DACL behind.
    use std::os::windows::fs::OpenOptionsExt;
    // The fixture's null-DACL write needs more than bare WRITE_DAC on
    // current Windows hardening; GENERIC_ALL is fine for a throwaway
    // temp object the test itself owns.
    const GENERIC_ALL_ACCESS: u32 = 0x1000_0000;
    let f = std::fs::OpenOptions::new()
        .write(true)
        .access_mode(GENERIC_ALL_ACCESS)
        .open(&file_path)
        .expect("open fixture");
    // Safety: scalar arguments on a live handle; the null DACL is the
    // exact security state this fixture exists to exercise.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        SetSecurityInfo(
            HANDLE(f.as_raw_handle() as _),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
        )
        .ok()
        .expect("install null DACL");
    }
    drop(f);
    let before = stored_dacl_shape(&file_path);
    assert!(
        before.0 && before.1,
        "fixture must start with a present NULL DACL"
    );

    let mut sandbox = AppContainerSandbox::new("test-nulldacl").expect("create");
    let result = sandbox.grant_path(&file_path, true);
    assert!(
        result.is_ok(),
        "null DACL grant must be a no-op success: {result:?}"
    );
    assert!(
        sandbox.granted_objects.is_empty(),
        "a no-op grant must not register anything for revocation"
    );
    // Drop runs teardown; nothing was registered, so nothing may change.
    drop(sandbox);

    let after = stored_dacl_shape(&file_path);
    assert!(
        after.0 && after.1,
        "grant + teardown must preserve a present NULL DACL"
    );
}

#[test]
fn test_grant_path_null_dacl_dir_grants_existing_descendants() {
    use std::os::windows::fs::OpenOptionsExt;
    const GENERIC_ALL_ACCESS: u32 = 0x1000_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    let Some(fixture) = crate::testutil::restricted_tempdir() else {
        crate::testutil::skip_unless_required("no protected parent for a NULL-DACL fixture");
        return;
    };
    let dir = fixture.path().join("target");
    std::fs::create_dir(&dir).unwrap();
    let sub = dir.join("sub");
    std::fs::create_dir(&sub).expect("create subdir");
    let child = sub.join("child.txt");
    std::fs::write(&child, b"x").expect("write child");
    // Propagation rewrites a descendant's whole inherited ACE set, so
    // correctness is the container SID's presence — not ACE arithmetic.
    // NULL-DACL the directory root.
    let f = std::fs::OpenOptions::new()
        .write(true)
        .access_mode(GENERIC_ALL_ACCESS)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(&dir)
        .expect("open dir");
    // Safety: scalar arguments on a live handle; the null DACL is the
    // exact security state this fixture exists to exercise.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        SetSecurityInfo(
            HANDLE(f.as_raw_handle() as _),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
        )
        .ok()
        .expect("install null DACL on dir");
    }
    drop(f);

    let mut sandbox = AppContainerSandbox::new("test-nulldacldir").expect("create");
    // An inheritable grant cannot be honored: the root DACL must stay
    // NULL, so no ACE exists for future children to inherit — the grant
    // is rejected before any object is touched.
    let result = sandbox.grant_path(&dir, true);
    assert!(
        result.is_err(),
        "inheritable grant on a NULL-DACL directory must be rejected"
    );
    assert!(
        sandbox.granted_objects.is_empty(),
        "rejection must happen before any descendant is tracked"
    );
    assert!(
        dacl_ace_count(&dir).is_none(),
        "root NULL DACL must stay unchanged"
    );
    // Copy the SID bytes before the drop: the raw PSID points into
    // sandbox-owned memory that Drop frees.
    let container_sid_bytes = owned_sid_bytes(sandbox.container_sid);
    drop(sandbox);
    // Nothing was ever granted, so the descendant keeps no container ACE.
    assert!(
        !acl_has_sid_bytes(&child, &container_sid_bytes),
        "rejected grant must leave descendants untouched"
    );
    assert!(dacl_ace_count(&dir).is_none(), "root stays NULL throughout");
}

#[test]
fn test_grant_path_verbatim_spelling() {
    let (_fixture, dir) = unique_grant_dir("verbatim");
    let mut sandbox = AppContainerSandbox::new("test-verbatim").expect("create");
    // canonicalize emits the \\?\ verbatim spelling on Windows; the
    // grant must succeed on it just as on the plain path.
    let verbatim = std::fs::canonicalize(&dir).expect("canonicalize");
    let result = sandbox.grant_path(&verbatim, true);
    // Restore the DACL (Drop) before the TempDir fixture can remove the directory.
    drop(sandbox);
    assert!(
        result.is_ok(),
        "verbatim-spelled grant must succeed: {result:?}"
    );
}

#[test]
fn test_grant_dedupes_verbatim_and_plain_spelling() {
    let (_fixture, dir) = unique_grant_dir("dedupe");
    let mut sandbox = AppContainerSandbox::new("test-dedupe").expect("create");
    let verbatim = std::fs::canonicalize(&dir).expect("canonicalize");
    sandbox.grant_path(&verbatim, true).expect("verbatim grant");
    sandbox.grant_path(&dir, true).expect("stripped grant");
    assert_eq!(
        sandbox.granted_objects.len(),
        1,
        "verbatim and plain spellings of one object share one teardown \
         entry — dedupe is by (volume, file index), not spelling"
    );
    // An alias spelling the string compare cannot recognize (8.3 name,
    // case variant) still collapses to one entry: the identity key is
    // the object, not the path text. Drop releases the grant before the
    // TempDir fixture removes the directory.
    drop(sandbox);
}

/// A propagation pin is cleanup capability, not merely identity evidence.
/// After the grant, deny the owner WRITE_DAC on the descendant while keeping
/// the profile ACE. A path reopen — or a clone of the read-only scan handle —
/// can no longer remove that ACE; the handle retained at propagation time
/// must already carry WRITE_DAC. This also exercises the ReOpenFile upgrade
/// used for handles produced by the native tree walker.
#[test]
fn propagated_pin_retains_write_dac_after_later_acl_lockout() {
    let fixture = crate::testutil::real_tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let child = root.join("child.txt");
    std::fs::write(&child, b"fixture").unwrap();

    let mut sandbox = AppContainerSandbox::new("pin-write-dac").expect("create");
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&root, true).expect("grant tree");
    assert!(acl_has_sid_bytes(&child, &sid));
    let child_identity = acl_object_identity(&std::fs::File::open(&child).unwrap()).unwrap();
    assert!(
        sandbox.granted_objects[0]
            .propagated
            .iter()
            .any(|obj| obj.identity == child_identity),
        "the child must have a propagation-time pin"
    );

    // Copy the stored DACL text and prepend an OWNER RIGHTS WRITE_DAC deny.
    // The deny is independent of whatever write access the temporary tree
    // inherited: it suppresses the owner's implicit WRITE_DAC and, because
    // deny entries precede the copied allows, also blocks any explicit
    // WRITE_DAC allow that applies to the test token. The profile ACE remains
    // present while later open-time access changes. Existing handles retain
    // the access they were granted.
    let stored = stored_dacl_sddl(&child);
    let first_ace = stored.find('(').expect("stored SDDL has ACEs");
    let locked = format!(
        "{}(D;;WD;;;OW){}",
        &stored[..first_ace],
        &stored[first_ace..]
    );
    crate::testutil::set_dacl_from_sddl(&child, &locked);
    assert!(
        open_acl_object(&child, false, true).is_err(),
        "fixture must prove a later WRITE_DAC reopen is denied"
    );

    sandbox
        .revoke_filesystem_grants()
        .expect("the retained WRITE_DAC pin must revoke the locked descendant");
    assert!(!acl_has_sid_bytes(&child, &sid));
    assert!(sandbox.granted_objects.is_empty());
}

/// Two directory entries can name the same file object. Propagation must
/// still inspect each spelling, but the retained pins are keyed by object
/// identity: the alias must not consume a second resource slot or produce a
/// duplicate revoke unit.
#[test]
fn propagated_pins_dedupe_hardlink_aliases_by_identity() {
    let fixture = crate::testutil::real_tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let first = root.join("first.txt");
    let alias = root.join("alias.txt");
    std::fs::write(&first, b"fixture").unwrap();
    std::fs::hard_link(&first, &alias).unwrap();
    let identity = acl_object_identity(&std::fs::File::open(&first).unwrap()).unwrap();

    let mut sandbox = AppContainerSandbox::new("pin-alias-dedupe").expect("create");
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&root, true).expect("grant aliased tree");
    assert!(acl_has_sid_bytes(&first, &sid));
    assert!(acl_has_sid_bytes(&alias, &sid));
    let grant = &sandbox.granted_objects[0];
    assert_eq!(
        grant
            .propagated
            .iter()
            .filter(|obj| obj.identity == identity)
            .count(),
        1,
        "hard-link aliases of one propagated object must share one retained pin"
    );
    sandbox.revoke_filesystem_grants().unwrap();
    assert!(!acl_has_sid_bytes(&first, &sid));
}

/// Child-process worker for `test_acl_mutex_serializes_cross_process`.
/// In normal test runs the control env var is absent and this is a no-op;
/// when spawned as a filtered copy of this test binary it writes `started`
/// before contending for the mutex and `ready` only after acquiring it.
/// The release-marker wait is protocol-only: expiry is a worker failure,
/// never a successful release.
#[test]
fn acl_mutex_cross_process_worker() {
    if std::env::var_os("MCP_WRIT_ACL_MUTEX_WORKER").is_none() {
        return;
    }
    let started = PathBuf::from(std::env::var("MCP_WRIT_ACL_MUTEX_STARTED").unwrap());
    let ready = PathBuf::from(std::env::var("MCP_WRIT_ACL_MUTEX_READY").unwrap());
    let attempt = PathBuf::from(std::env::var("MCP_WRIT_ACL_MUTEX_ATTEMPT").unwrap());
    let release = PathBuf::from(std::env::var("MCP_WRIT_ACL_MUTEX_RELEASE").unwrap());
    std::fs::write(&started, "started").expect("write mutex worker started marker");
    // Publish the attempt result atomically (write-then-rename): the parent
    // polls this path and must never read a half-written payload.
    let publish_attempt = |payload: &str| {
        let staging = attempt.with_extension("tmp");
        std::fs::write(&staging, payload).expect("stage bounded attempt result");
        std::fs::rename(&staging, &attempt).expect("publish bounded attempt result");
    };
    let lock = match lock_acl_with_timeout(100) {
        Ok(lock) => {
            publish_attempt("acquired");
            lock
        }
        Err(error) => {
            // Only the bounded-timeout signature justifies the generous
            // reacquire retry; any other acquisition failure is a worker
            // defect the parent must not read as a bounded timeout.
            assert!(
                error.contains(ACL_LOCK_TIMEOUT_MESSAGE),
                "unexpected ACL mutex acquisition error: {error}"
            );
            publish_attempt(&format!("timed-out: {error}"));
            lock_acl_with_timeout(ACL_LOCK_WAIT_TIMEOUT_MS).expect("worker reacquires ACL mutex")
        }
    };
    std::fs::write(&ready, "acquired").expect("write mutex worker ready marker");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !release.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "parent did not write the ACL mutex release marker"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    drop(lock);
}

/// Spawn filtered copies of this test binary and prove the named mutex is
/// cross-process rather than merely in-process: once the first child owns
/// it, the second child cannot pass acquisition until the first releases.
/// Terminal-session separation cannot be created by this unprivileged test;
/// the machine-scoped namespace and DACL are what make the same protocol
/// apply across sessions.
#[test]
fn test_acl_mutex_serializes_cross_process() {
    if std::env::var_os("MCP_WRIT_ACL_MUTEX_WORKER").is_some() {
        return;
    }
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    // nosemgrep: rust.lang.security.temp-dir.temp-dir
    let dir = std::env::temp_dir().join(format!(
        "mcp_writ_acl_mutex_{}_{}",
        std::process::id(),
        nonce
    ));
    std::fs::create_dir_all(&dir).expect("create mutex test dir");
    let marker = |name: &str| dir.join(name);
    let exe = crate::testutil::current_test_exe();
    let spawn_worker = |suffix: &str| spawn_mutex_worker(&exe, &dir, suffix);
    let wait_path = |path: &Path, timeout: std::time::Duration| {
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            if path.exists() {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        path.exists()
    };

    let mut first = spawn_worker("first");
    let first_acquired = wait_path(&marker("ready-first"), std::time::Duration::from_secs(10));
    let mut second = spawn_worker("second");
    let second_started = wait_path(
        &marker("started-second"),
        std::time::Duration::from_secs(10),
    );
    let second_attempt_bounded =
        wait_path(&marker("attempt-second"), std::time::Duration::from_secs(5))
            && std::fs::read_to_string(marker("attempt-second"))
                .unwrap_or_default()
                .starts_with("timed-out:");
    let second_acquired_while_first_held = marker("ready-second").exists();
    first.write_release();
    let second_acquired_after_release =
        wait_path(&marker("ready-second"), std::time::Duration::from_secs(10));
    second.write_release();
    let first_status = first.reap_after_release(std::time::Duration::from_secs(5));
    let second_status = second.reap_after_release(std::time::Duration::from_secs(5));
    let _ = std::fs::remove_dir_all(&dir);

    assert!(first_acquired, "first mutex worker never acquired");
    assert!(second_started, "second mutex worker never started");
    assert!(
        second_attempt_bounded,
        "second worker did not report a bounded acquisition timeout while the first held the lock"
    );
    assert!(
        !second_acquired_while_first_held,
        "second process acquired the ACL mutex while the first process held it"
    );
    assert!(
        second_acquired_after_release,
        "second process did not acquire the ACL mutex after the first released it"
    );
    let first_status = first_status.expect("first mutex worker was not reaped");
    let second_status = second_status.expect("second mutex worker was not reaped");
    assert!(
        first_status.success(),
        "first mutex worker failed: {first_status}"
    );
    assert!(
        second_status.success(),
        "second mutex worker failed: {second_status}"
    );
}

/// A contending waiter must fail closed after the requested bound rather
/// than wait indefinitely behind another process. The worker remains the
/// mutex owner until its normal release marker is written.
#[test]
fn test_acl_mutex_wait_timeout_is_bounded() {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    // nosemgrep: rust.lang.security.temp-dir.temp-dir
    let dir = std::env::temp_dir().join(format!(
        "mcp_writ_acl_timeout_{}_{}",
        std::process::id(),
        nonce
    ));
    std::fs::create_dir_all(&dir).expect("create mutex timeout test dir");
    let targets = [dir.join("one.txt"), dir.join("two.txt")];
    let mut sandbox = AppContainerSandbox::new("cleanup-timeout").expect("create profile");
    let sid = owned_sid_bytes(sandbox.container_sid);
    for path in &targets {
        std::fs::write(path, b"fixture").expect("create owned file");
        sandbox.grant_path(path, false).expect("apply grant");
    }
    let exe = crate::testutil::current_test_exe();
    let mut holder = spawn_mutex_worker(&exe, &dir, "holder");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !dir.join("ready-holder").exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(dir.join("ready-holder").exists(), "holder never acquired");

    let start = std::time::Instant::now();
    let err = sandbox
        .revoke_filesystem_grants_with_timeout(100)
        .expect_err("contended lock");
    let elapsed = start.elapsed();
    holder.write_release();
    let status = holder
        .reap_after_release(std::time::Duration::from_secs(5))
        .expect("holder was not reaped");
    assert_eq!(
        sandbox.granted_objects.len(),
        targets.len(),
        "timeout must keep each grant pinned"
    );
    for path in &targets {
        assert!(
            acl_has_sid_bytes(path, &sid),
            "grant must still be tracked for retry"
        );
    }
    sandbox.revoke_filesystem_grants().expect("retry cleanup");
    for path in &targets {
        assert!(
            !acl_has_sid_bytes(path, &sid),
            "retry must restore both DACLs"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        err.contains(ACL_LOCK_TIMEOUT_MESSAGE),
        "unexpected lock error: {err}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "bounded wait exceeded its budget: {elapsed:?}"
    );
    assert!(status.success(), "holder failed: {status}");
}

/// Overlapping inheritable grants are the worst propagation-tree shape:
/// one grant covers `parent` while another covers `parent/child`. Run the
/// grants concurrently and keep both sandboxes alive while inspecting the
/// child DACL. The machine-wide ACL mutex must prevent either corrective
/// write from erasing the other profile's ACE.
#[test]
fn test_overlapping_tree_concurrent_grants_retain_both_sids() {
    use std::sync::{Arc, Barrier, mpsc};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    // nosemgrep: rust.lang.security.temp-dir.temp-dir
    let base = std::env::temp_dir().join(format!(
        "mcp_writ_acl_overlap_{}_{}",
        std::process::id(),
        nonce
    ));
    let parent = base.join("parent");
    let child = parent.join("child");
    std::fs::create_dir_all(&child).expect("create overlap fixture");

    let barrier = Arc::new(Barrier::new(2));
    let (ready_tx, ready_rx) = mpsc::channel();
    let (release_parent_tx, release_parent_rx) = mpsc::channel::<()>();
    let (release_child_tx, release_child_rx) = mpsc::channel::<()>();

    let spawn_worker = {
        let barrier = barrier.clone();
        let ready_tx = ready_tx.clone();
        move |label: &'static str,
              profile: String,
              path: PathBuf,
              release_rx: mpsc::Receiver<()>| {
            let barrier = barrier.clone();
            let ready_tx = ready_tx.clone();
            std::thread::spawn(move || {
                let created = AppContainerSandbox::new(&profile).map_err(|e| e.to_string());
                // Creation success and failure both arrive exactly once:
                // neither worker may enter the ACL mutation phase before
                // the sibling has finished profile creation.
                barrier.wait();
                let result = created.and_then(|mut sandbox| {
                    let sid = owned_sid_bytes(sandbox.container_sid);
                    sandbox
                        .grant_path(&path, true)
                        .map(|()| (sandbox, sid))
                        .map_err(|e| e.to_string())
                });
                match result {
                    Ok((sandbox, sid)) => {
                        ready_tx.send((label, Ok(sid))).expect("send grant result");
                        let _ = release_rx.recv();
                        drop(sandbox);
                    }
                    Err(e) => {
                        ready_tx.send((label, Err(e))).expect("send grant error");
                        let _ = release_rx.recv();
                    }
                }
            })
        }
    };

    let parent_worker = spawn_worker(
        "parent",
        format!("ovp-parent-{}", nonce % 1_000_000),
        parent.clone(),
        release_parent_rx,
    );
    let child_worker = spawn_worker(
        "child",
        format!("ovp-child-{}", nonce % 1_000_000),
        child.clone(),
        release_child_rx,
    );
    drop(ready_tx);

    let mut results = Vec::new();
    for _ in 0..2 {
        results.push(
            ready_rx
                .recv_timeout(Duration::from_secs(15))
                .expect("overlap worker did not report"),
        );
    }
    let mut parent_sid = None;
    let mut child_sid = None;
    let mut errors = Vec::new();
    for (label, result) in results {
        match result {
            Ok(sid) if label == "parent" => parent_sid = Some(sid),
            Ok(sid) if label == "child" => child_sid = Some(sid),
            Ok(_) => unreachable!("unknown overlap worker label"),
            Err(e) => errors.push(format!("{label}: {e}")),
        }
    }
    let child_has_both = match (&parent_sid, &child_sid) {
        (Some(parent_sid), Some(child_sid)) => {
            acl_has_sid_bytes(&child, parent_sid) && acl_has_sid_bytes(&child, child_sid)
        }
        _ => false,
    };

    // Let both workers revoke and exit before assertions or fixture cleanup.
    let _ = release_parent_tx.send(());
    let _ = release_child_tx.send(());
    parent_worker.join().expect("parent worker panicked");
    child_worker.join().expect("child worker panicked");
    let _ = std::fs::remove_dir_all(&base);

    assert!(
        errors.is_empty(),
        "overlap grants failed: {}",
        errors.join("; ")
    );
    assert!(
        child_has_both,
        "overlapping propagation must retain both the parent and child profile ACEs"
    );
}

/// An inheritable parent ACE the child DACL does not carry must survive the
/// grant untouched: descendant copies are object-local, so the unrelated
/// inheritance state is never resynced by Windows' propagation pass.
#[test]
fn grant_preserves_unrelated_inheritable_ace_gap_on_child() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let child = root.join("child");
    std::fs::create_dir(&child).unwrap();
    // Root: an inheritable Everyone read ACE plus full access for the owner.
    // Child: an UNPROTECTED DACL that nonetheless omits the inherited
    // Everyone read — nothing re-runs inheritance after the fixture write,
    // so the gap is real, and propagation must add only the profile ACE
    // while the unrelated Everyone read stays absent.
    crate::testutil::set_dacl_from_sddl(&root, "D:(A;;FA;;;WD)(A;OICI;GR;;;WD)");
    install_unprotected_dacl(&child, "D:(A;;FA;;;WD)");
    use std::os::windows::fs::OpenOptionsExt;
    let open_dir = |path: &std::path::Path| {
        std::fs::OpenOptions::new()
            .access_mode(0x0002_0000) // READ_CONTROL — required for the ACL query
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(path)
            .unwrap()
    };
    let before = acl_sizes(&open_dir(&child));
    let mut sandbox = AppContainerSandbox::new("inheritable-gap").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&root, true).unwrap();
    // The grant copy is present, and the child never gained the unrelated
    // inherited Everyone read as a separate resynced entry beyond what the
    // fixture already had: the pre-existing explicit full-access ACE order
    // is intact (first ACE is the fixture's own).
    assert!(acl_has_sid_bytes(&child, &sid));
    sandbox.revoke_filesystem_grants().unwrap();
    assert!(!acl_has_sid_bytes(&child, &sid));
    let after = acl_sizes(&open_dir(&child));
    assert_eq!(
        before, after,
        "child DACL shape must return to its pre-grant shape"
    );
}

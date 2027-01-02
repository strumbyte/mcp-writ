use super::super::access::*;
use super::super::acl::*;
use super::super::capabilities::*;
use super::super::lifecycle::*;
use super::super::tree::*;
use super::super::*;
use super::support::*;
use crate::policy::default_policy;

fn remove_container_ace_object_local(path: &std::path::Path, sid: PSID) {
    let object = open_acl_object(path, true, true).unwrap();
    let handle = HANDLE(object.as_raw_handle() as _);
    let stored = read_stored_dacl(handle).unwrap();
    let mut removed = ordered_acl_copy(stored.dacl, Some(sid), None).unwrap();
    write_object_dacl(handle, removed.as_mut_ptr() as *mut ACL, stored.state).unwrap();
    let verified = read_stored_dacl(handle).unwrap();
    assert!(!stored_dacl_names_sid(&verified, sid).unwrap());
}

fn stored_package_allow_mask(path: &std::path::Path) -> u32 {
    use windows::Win32::Security::{ACCESS_ALLOWED_ACE, WinBuiltinAnyPackageSid};

    let package = OwnedSid::from_well_known(WinBuiltinAnyPackageSid).unwrap();
    use std::os::windows::fs::OpenOptionsExt;
    const READ_CONTROL_ACCESS: u32 = 0x0002_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    let object = std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL_ACCESS)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .unwrap();
    let stored = read_stored_dacl(HANDLE(object.as_raw_handle() as _)).unwrap();
    let validated = validate_acl(stored.dacl).unwrap();
    for index in 0..validated.count() {
        let ace = validated.ace(index).unwrap();
        if ace_names_sid(ace, package.as_psid()) {
            // SAFETY: `ace_names_sid` accepts only the simple ACCESS_ALLOWED
            // layout for a live ACE in this validated descriptor.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            return unsafe { (*(ace.as_ptr() as *const ACCESS_ALLOWED_ACE)).Mask };
        }
    }
    panic!(
        "{} has no ALL_APPLICATION_PACKAGES allow ACE",
        path.display()
    );
}

#[test]
fn discovery_checks_existing_permissions_before_resuming_workload() {
    let parent = tempfile::tempdir().unwrap();
    let root = parent.path().canonicalize().unwrap();
    let command = crate::trusted_path::system32_path("cmd.exe").unwrap();
    for (name, extra_ace, execute, expected) in [
        ("readable", "(A;;GR;;;AC)", false, true),
        ("read-only-exec", "(A;;GR;;;AC)", true, false),
        ("executable", "(A;;GRGX;;;AC)", true, true),
        ("host-only", "", false, false),
    ] {
        let path = root.join(name);
        std::fs::write(&path, b"dependency").unwrap();
        // OW removes the owner's implicit WRITE_DAC while retaining
        // ordinary host access (including DELETE for fixture cleanup).
        crate::testutil::set_dacl_from_sddl(
            &path,
            &format!("D:P(D;;WD;;;OW)(A;;FA;;;WD){extra_ace}"),
        );
        if !extra_ace.is_empty() {
            use windows::Win32::Storage::FileSystem::{FILE_GENERIC_EXECUTE, FILE_GENERIC_READ};

            let stored_mask = stored_package_allow_mask(&path);
            let expected_mask = FILE_GENERIC_READ.0
                | if extra_ace.contains("GX") {
                    FILE_GENERIC_EXECUTE.0
                } else {
                    0
                };
            assert_eq!(
                stored_mask, expected_mask,
                "the installed {extra_ace} ACE must be stored in file-specific form"
            );
            assert_eq!(
                stored_mask & (GENERIC_READ | GENERIC_EXECUTE),
                0,
                "the file object write path must not retain raw generic bits"
            );
        }
        {
            use windows::Win32::Storage::FileSystem::{FILE_GENERIC_EXECUTE, FILE_GENERIC_READ};

            // Compare the scan-side package proof with the real AppContainer
            // launch outcome below on the same object. `execute` is the
            // access required by this case, not merely the fixture ACE's
            // spelling, so the GR-only execute case must be negative here.
            let scan_file = std::fs::File::open(&path).unwrap();
            let package_rights =
                crate::fspriv::handle_all_application_packages_rights(&scan_file).unwrap();
            let required = FILE_GENERIC_READ.0 | if execute { FILE_GENERIC_EXECUTE.0 } else { 0 };
            if expected {
                assert_eq!(
                    package_rights & required,
                    required,
                    "scanner package proof must cover the successful AppContainer case: {package_rights:#x}"
                );
            } else {
                assert_ne!(
                    package_rights & required,
                    required,
                    "scanner package proof must reject the failing AppContainer case: {package_rights:#x}"
                );
            }
        }
        let mut sandbox = AppContainerSandbox::new("existing-access").unwrap();
        sandbox.is_lpac = false;
        let _ = sandbox.grant_traverse(&root);
        assert!(!sandbox.grant_carved_file(&path, execute).unwrap());
        let result = sandbox.spawn(
            Some(&command),
            command.to_str().unwrap(),
            &["/d".into(), "/c".into(), "exit 0".into()],
            &Default::default(),
        );
        if expected {
            let child = result.map_err(|e| e.to_string()).unwrap();
            assert!(child.wait().unwrap().success());
        } else {
            let err = result.err().expect("host-only dependency must stop launch");
            assert_eq!(err.stage.label(), "grant-application");
            assert!(err.to_string().contains(name), "{err}");
        }
    }

    // Exact directory listings use the same WRITE_DAC-free existing-access
    // path: the scan may classify a protected runtime directory as usable
    // from its live ACL, and grant application must verify that access with
    // the launch token instead of requiring an ACL mutation first.
    let directory = root.join("readable-dir");
    std::fs::create_dir(&directory).unwrap();
    crate::testutil::set_dacl_from_sddl(&directory, "D:P(D;;WD;;;OW)(A;;FA;;;WD)(A;;GRGX;;;AC)");
    let mut sandbox = AppContainerSandbox::new("existing-access-dir").unwrap();
    sandbox.is_lpac = false;
    let _ = sandbox.grant_traverse(&root);
    assert!(!sandbox.grant_directory_list(&directory).unwrap());
    let child = sandbox
        .spawn(
            Some(&command),
            command.to_str().unwrap(),
            &["/d".into(), "/c".into(), "exit 0".into()],
            &Default::default(),
        )
        .map_err(|e| e.to_string())
        .expect("an existing readable directory must not require WRITE_DAC");
    assert!(child.wait().unwrap().success());

    let denied_directory = root.join("host-only-dir");
    std::fs::create_dir(&denied_directory).unwrap();
    crate::testutil::set_dacl_from_sddl(&denied_directory, "D:P(D;;WD;;;OW)(A;;FA;;;WD)");
    let mut sandbox = AppContainerSandbox::new("existing-access-dir-denied").unwrap();
    sandbox.is_lpac = false;
    let _ = sandbox.grant_traverse(&root);
    assert!(!sandbox.grant_directory_list(&denied_directory).unwrap());
    let err = sandbox
        .spawn(
            Some(&command),
            command.to_str().unwrap(),
            &["/d".into(), "/c".into(), "exit 0".into()],
            &Default::default(),
        )
        .err()
        .expect("a host-only directory must not resume the child");
    assert_eq!(err.stage.label(), "grant-application");
    assert!(err.to_string().contains("host-only-dir"), "{err}");
}

fn protect_dacl_preserving_aces(path: &std::path::Path) {
    let object = open_acl_object(path, true, true).unwrap();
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

#[test]
fn revoke_continues_past_capacity_blocked_nested_protected_dir() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let mut sandbox = AppContainerSandbox::new("capacity-continuation").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&root, true).unwrap();

    let outer = root.join("outer");
    let nested = outer.join("nested");
    std::fs::create_dir(&outer).unwrap();
    std::fs::create_dir(&nested).unwrap();
    let child = nested.join("child.txt");
    std::fs::write(&child, b"fixture").unwrap();
    assert!(acl_has_sid_bytes(&outer, &sid));
    assert!(acl_has_sid_bytes(&nested, &sid));
    assert!(acl_has_sid_bytes(&child, &sid));
    protect_dacl_preserving_aces(&outer);
    protect_dacl_preserving_aces(&nested);

    assert_eq!(sandbox.granted_objects.len(), 1);
    // One pin slot remains: the outer protected directory can be retained,
    // but the nested one initially cannot. The nested identity must become
    // the continuation that lets the retry finish after the outer pin frees.
    let overhead = MAX_RETAINED_GRANT_RESOURCES - 2;
    revoke_objects_with_resource_overhead(
        &mut sandbox.granted_objects,
        sandbox.container_sid,
        250,
        overhead,
    )
    .unwrap();
    for path in [&outer, &nested, &child] {
        assert!(
            !acl_has_sid_bytes(path, &sid),
            "{} retains the AppContainer ACE",
            path.display()
        );
    }
}

#[test]
fn revoke_progresses_with_zero_free_pin_slots() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let mut sandbox = AppContainerSandbox::new("capacity-zero-continuation").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&root, true).unwrap();

    let outer = root.join("outer");
    let nested = outer.join("nested");
    std::fs::create_dir(&outer).unwrap();
    std::fs::create_dir(&nested).unwrap();
    let child = nested.join("child.txt");
    std::fs::write(&child, b"fixture").unwrap();
    protect_dacl_preserving_aces(&outer);
    protect_dacl_preserving_aces(&nested);

    // No pin slot remains. The scan still makes bounded progress without
    // retaining another handle because each protected boundary keeps its ACE
    // until its descendants have been cleaned.
    let overhead = MAX_RETAINED_GRANT_RESOURCES - 1;
    revoke_objects_with_resource_overhead(
        &mut sandbox.granted_objects,
        sandbox.container_sid,
        250,
        overhead,
    )
    .unwrap();
    for path in [&outer, &nested, &child] {
        assert!(
            !acl_has_sid_bytes(path, &sid),
            "{} retains the AppContainer ACE",
            path.display()
        );
    }
}

#[test]
fn compacted_evidence_identity_reopens_a_moved_protected_subtree() {
    let fixture = tempfile::tempdir().unwrap();
    let base = fixture.path().canonicalize().unwrap();
    let root = base.join("root");
    std::fs::create_dir(&root).unwrap();
    let mut sandbox = AppContainerSandbox::new("evidence-continuation").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&root, true).unwrap();

    let protected = root.join("protected");
    std::fs::create_dir(&protected).unwrap();
    let child = protected.join("child.txt");
    std::fs::write(&child, b"fixture").unwrap();
    assert!(acl_has_sid_bytes(&child, &sid));
    let identity = {
        let object = open_acl_object(&protected, true, true).unwrap();
        let identity = acl_object_identity(&object).unwrap();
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
        let stored = read_stored_dacl(handle).unwrap();
        let mut removed = ordered_acl_copy(stored.dacl, Some(sandbox.container_sid), None).unwrap();
        write_object_dacl(handle, removed.as_mut_ptr() as *mut ACL, stored.state).unwrap();
        identity
    };
    assert!(!acl_has_sid_bytes(&protected, &sid));
    assert!(acl_has_sid_bytes(&child, &sid));
    sandbox.granted_objects[0]
        .propagation_evidence
        .insert(identity);

    let moved = base.join("moved-protected");
    std::fs::rename(&protected, &moved).unwrap();
    let moved_child = moved.join("child.txt");
    assert!(
        verify_propagated_revoke(&sandbox.granted_objects[0], sandbox.container_sid).is_err(),
        "verification must follow the compacted identity outside the root"
    );
    revoke_objects(&mut sandbox.granted_objects, sandbox.container_sid, 250).unwrap();
    assert!(!acl_has_sid_bytes(&moved_child, &sid));
}

#[test]
fn moved_evidence_boundary_is_cleaned_without_a_free_pin_slot() {
    let fixture = tempfile::tempdir().unwrap();
    let base = fixture.path().canonicalize().unwrap();
    let root = base.join("root");
    std::fs::create_dir(&root).unwrap();
    let mut sandbox = AppContainerSandbox::new("moved-zero-pin-cleanup").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&root, true).unwrap();

    let protected = root.join("protected");
    std::fs::create_dir(&protected).unwrap();
    let child = protected.join("child.txt");
    std::fs::write(&child, b"fixture").unwrap();
    assert!(acl_has_sid_bytes(&child, &sid));
    let identity = {
        let object = open_acl_object(&protected, true, true).unwrap();
        let identity = acl_object_identity(&object).unwrap();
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
        let stored = read_stored_dacl(handle).unwrap();
        let mut removed = ordered_acl_copy(stored.dacl, Some(sandbox.container_sid), None).unwrap();
        write_object_dacl(handle, removed.as_mut_ptr() as *mut ACL, stored.state).unwrap();
        identity
    };
    sandbox.granted_objects[0]
        .propagation_evidence
        .insert(identity);

    let moved = base.join("moved-protected");
    std::fs::rename(&protected, &moved).unwrap();
    let moved_child = moved.join("child.txt");
    // One grant root already consumes the final retained-resource unit, so
    // adoption cannot pin the moved boundary. Teardown must still clean it
    // through identity reopen plus scan-handle object-local writes.
    revoke_objects_with_resource_overhead(
        &mut sandbox.granted_objects,
        sandbox.container_sid,
        250,
        MAX_RETAINED_GRANT_RESOURCES - 1,
    )
    .unwrap();
    assert!(!acl_has_sid_bytes(&moved_child, &sid));
}

#[test]
fn clean_write_dac_denied_evidence_parent_does_not_block_dirty_child_cleanup() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    crate::testutil::set_dacl_from_sddl(&root, "D:P(A;OICI;FA;;;WD)");
    let mut sandbox = AppContainerSandbox::new("clean-boundary-write-dac").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&root, true).unwrap();

    let shield = root.join("shield");
    std::fs::create_dir(&shield).unwrap();
    let protected = shield.join("protected");
    std::fs::create_dir(&protected).unwrap();
    let child = protected.join("child.txt");
    std::fs::write(&child, b"fixture").unwrap();
    assert!(acl_has_sid_bytes(&child, &sid));
    let child_check = {
        use std::os::windows::fs::OpenOptionsExt;
        const READ_CONTROL_ACCESS: u32 = 0x0002_0000;
        const FILE_READ_ATTRIBUTES_ACCESS: u32 = 0x0000_0080;
        std::fs::OpenOptions::new()
            .access_mode(READ_CONTROL_ACCESS | FILE_READ_ATTRIBUTES_ACCESS)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(&child)
            .unwrap()
    };
    let identity = {
        let object = open_acl_object(&protected, true, true).unwrap();
        acl_object_identity(&object).unwrap()
    };
    let child_write = open_acl_object(&child, true, true).unwrap();
    // The protected parent is already clean but refuses WRITE_DAC. Its dirty
    // child still carries the profile ACE and retains enough host access for
    // the object-local repair to remove it.
    crate::testutil::set_dacl_from_sddl(&protected, "D:P(D;;WD;;;OW)(A;;FA;;;WD)");
    assert!(!acl_has_sid_bytes(&protected, &sid));
    // The unevidenced shield is protected and clean, so the ordinary root
    // sweep cannot reach the evidenced parent behind it.
    crate::testutil::set_dacl_from_sddl(&shield, "D:P(A;OICI;FA;;;WD)");
    assert!(!acl_has_sid_bytes(&shield, &sid));
    // Keep the child dirty even though cleaning its protected parent may
    // update automatic inheritance underneath it: this explicit object-local
    // ACE is the state evidence-boundary recovery must repair.
    let stored = read_stored_dacl(HANDLE(child_write.as_raw_handle() as _)).unwrap();
    let world = OwnedSid::from_well_known(windows::Win32::Security::WinWorldSid).unwrap();
    let host_mask = 0x001F_01FF;
    let host_ace = access_allowed_ace_bytes(world.as_psid(), host_mask, 0).unwrap();
    let with_host = ordered_acl_copy(stored.dacl, None, Some(&host_ace)).unwrap();
    let child_ace = access_allowed_ace_bytes(sandbox.container_sid, GENERIC_READ, 0).unwrap();
    let mut copied =
        ordered_acl_copy(with_host.as_ptr() as *mut ACL, None, Some(&child_ace)).unwrap();
    let mut child_state = stored.state;
    child_state.protected = true;
    write_object_dacl(
        HANDLE(child_write.as_raw_handle() as _),
        copied.as_mut_ptr() as *mut ACL,
        child_state,
    )
    .unwrap();
    assert!(acl_handle_has_sid_bytes(&child_check, &sid));
    sandbox.granted_objects[0]
        .propagation_evidence
        .insert(identity);

    // Identity reopen must still find the protected parent behind the
    // unevidenced shield, while its DACL must refuse the writable reopen that
    // would otherwise make it an ordinary adopted pin; the dirty child is
    // then reachable only through the clean-parent sweep fallback.
    let readonly_access = 0x0002_0000 | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY;
    let readonly = super::super::recovery::open_propagated_identity(
        &sandbox.granted_objects[0],
        identity,
        readonly_access,
    )
    .expect("read-only identity reopen must succeed");
    assert!(readonly.is_some());
    let write_access = 0x0004_0000 | 0x0002_0000 | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY;
    assert!(
        super::super::recovery::open_propagated_identity(
            &sandbox.granted_objects[0],
            identity,
            write_access,
        )
        .is_err(),
        "the clean protected parent must refuse WRITE_DAC"
    );

    revoke_objects(&mut sandbox.granted_objects, sandbox.container_sid, 250)
        .expect("a clean parent without WRITE_DAC must not block child cleanup");
    assert!(!acl_handle_has_sid_bytes(&child_check, &sid));
}

#[test]
fn carved_file_rejects_a_same_path_replacement() {
    let fixture = tempfile::tempdir().unwrap();
    let path = fixture.path().join("payload.dll");
    std::fs::write(&path, b"original").unwrap();
    let identity = {
        let file = std::fs::File::open(&path).unwrap();
        crate::fspriv::file_identity(&file).unwrap()
    };
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, b"replacement").unwrap();

    let mut sandbox = AppContainerSandbox::new("carved-identity-reject").unwrap();
    let mut file_identities = std::collections::HashMap::new();
    file_identities.insert(path.clone(), identity);
    sandbox.set_scan_identities(Default::default(), file_identities, Default::default());
    let err = sandbox
        .grant_carved_file(&path, true)
        .expect_err("a replaced carved leaf must not receive the scan's ACE");
    assert!(
        err.to_string().contains("object changed since discovery"),
        "{err}"
    );
}

#[test]
fn policy_read_write_rejects_a_scanned_file_replacement() {
    let fixture = tempfile::tempdir().unwrap();
    let path = fixture.path().join("data.json");
    std::fs::write(&path, b"original").unwrap();
    let identity = {
        let file = std::fs::File::open(&path).unwrap();
        crate::fspriv::file_identity(&file).unwrap()
    };
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, b"replacement").unwrap();

    let mut sandbox = AppContainerSandbox::new("policy-scan-identity").unwrap();
    let mut file_identities = std::collections::HashMap::new();
    file_identities.insert(path.clone(), identity);
    sandbox.set_scan_identities(Default::default(), file_identities, Default::default());
    let err = sandbox
        .grant_path(&path, false)
        .expect_err("a replacement must not receive write access intended for the scanned file");
    assert!(
        err.to_string().contains("object changed since discovery"),
        "{err}"
    );
}

#[test]
fn carved_file_existing_access_fallback_rejects_a_same_path_replacement() {
    let fixture = tempfile::tempdir().unwrap();
    let path = fixture.path().join("payload.txt");
    std::fs::write(&path, b"original").unwrap();
    crate::testutil::set_dacl_from_sddl(&path, "D:P(D;;WD;;;OW)(A;;FA;;;WD)");
    let identity = {
        let file = std::fs::File::open(&path).unwrap();
        crate::fspriv::file_identity(&file).unwrap()
    };
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, b"replacement").unwrap();
    crate::testutil::set_dacl_from_sddl(&path, "D:P(D;;WD;;;OW)(A;;FA;;;WD)");

    let mut sandbox = AppContainerSandbox::new("carved-readonly-identity").unwrap();
    let mut file_identities = std::collections::HashMap::new();
    file_identities.insert(path.clone(), identity);
    sandbox.set_scan_identities(Default::default(), file_identities, Default::default());
    let err = sandbox
        .grant_carved_file(&path, false)
        .expect_err("the existing-access fallback must not pin a replacement");
    assert!(
        err.to_string().contains("object changed since discovery"),
        "{err}"
    );
}

#[test]
fn teardown_preserves_unverified_propagation_for_retry() {
    use std::os::windows::fs::OpenOptionsExt;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let branch = root.join("held");
    std::fs::create_dir(&branch).unwrap();
    let child = branch.join("child");
    let mut sandbox = AppContainerSandbox::new("propagation-check").unwrap();
    sandbox.grant_path(&root, true).unwrap();
    let grant = &sandbox.granted_objects[0];
    let sid = owned_sid_bytes(sandbox.container_sid);
    // The child is created only after the tree grant completed, so its ACE
    // can only have arrived through automatic inheritance — the path the
    // retry below actually exercises — rather than through the grant's own
    // propagation write. Verify that inheritance before opening the
    // exclusive branch handle that blocks the first revoke.
    std::fs::write(&child, b"owned fixture").unwrap();
    assert!(acl_has_sid_bytes(&child, &sid));
    assert!(verify_propagated_revoke(grant, sandbox.container_sid).is_err());
    let held = std::fs::OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY)
        .share_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(&branch)
        .unwrap();
    let mut sizes = Vec::new();
    for _ in 0..4 {
        let error = sandbox.revoke_filesystem_grants().unwrap_err();
        assert!(error.contains(branch.to_string_lossy().as_ref()), "{error}");
        assert!(!acl_has_sid_bytes(&root, &sid));
        assert_eq!(sandbox.granted_objects.len(), 1);
        sizes.push(acl_sizes(&sandbox.granted_objects[0].file));
    }
    drop(held);
    assert!(
        acl_has_sid_bytes(&child, &sid),
        "exclusive branch did not retain the inherited ACE"
    );
    sandbox.revoke_filesystem_grants().unwrap();
    assert!(!acl_has_sid_bytes(&child, &sid));
    assert!(sandbox.granted_objects.is_empty());
    eprintln!("Root ACL (size, bytes in use) over blocked retries: {sizes:?}");
    assert!(sizes.windows(2).all(|pairs| pairs[0] == pairs[1]));
}

#[test]
fn runtime_image_pin_rejects_a_same_path_replacement() {
    let fixture = tempfile::tempdir().unwrap();
    let path = fixture.path().join("runtime.exe");
    std::fs::write(&path, b"original").unwrap();
    let identity = {
        let file = std::fs::File::open(&path).unwrap();
        crate::fspriv::file_identity(&file).unwrap()
    };
    {
        let mut sandbox = AppContainerSandbox::new("runtime-image-pin-unchanged").unwrap();
        let mut file_identities = std::collections::HashMap::new();
        file_identities.insert(path.clone(), identity);
        sandbox.set_scan_identities(Default::default(), file_identities, Default::default());
        sandbox
            .bind_runtime_image(&path)
            .expect("the unchanged image must remain bindable");
    }
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, b"replacement").unwrap();

    let mut sandbox = AppContainerSandbox::new("runtime-image-pin-reject").unwrap();
    let mut file_identities = std::collections::HashMap::new();
    file_identities.insert(path.clone(), identity);
    sandbox.set_scan_identities(Default::default(), file_identities, Default::default());
    let err = sandbox
        .bind_runtime_image(&path)
        .expect_err("the runtime image pin itself must reject a replacement");
    assert!(
        err.to_string().contains("object changed since discovery"),
        "{err}"
    );
}

#[test]
fn kernel_checks_the_actual_process_image_object() {
    use std::os::windows::fs::OpenOptionsExt;
    use windows::Win32::Storage::FileSystem::FILE_EXECUTE;
    use windows::Win32::System::Threading::GetCurrentProcess;
    let open_image = |path| {
        std::fs::OpenOptions::new()
            .access_mode(FILE_EXECUTE.0)
            .share_mode(FILE_SHARE_READ.0)
            .open(path)
            .unwrap()
    };
    let image = open_image(crate::testutil::current_test_exe());
    let other = open_image(crate::trusted_path::system32_path("cmd.exe").unwrap());
    // SAFETY: GetCurrentProcess returns a process-lifetime pseudo handle.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let process = unsafe { GetCurrentProcess() };
    verify_process_image(process, &image).unwrap();
    assert!(verify_process_image(process, &other).is_err());
}

#[test]
fn read_only_runtime_image_requires_execute_before_resume() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let image = root.join("runtime.exe");
    std::fs::copy(
        crate::trusted_path::system32_path("cmd.exe").unwrap(),
        &image,
    )
    .unwrap();

    // Positive control: the copied image itself is a valid executable and
    // the AppContainer launch path can run it while the execute ACE exists.
    crate::testutil::set_dacl_from_sddl(&image, "D:P(D;;WD;;;OW)(A;;FA;;;WD)(A;;GRGX;;;AC)");
    let independent_dll = root.join("python312.dll");
    std::fs::write(&independent_dll, b"native dependency fixture").unwrap();
    crate::testutil::set_dacl_from_sddl(
        &independent_dll,
        "D:P(D;;WD;;;OW)(A;;FA;;;WD)(A;;GRGX;;;AC)",
    );
    let mut control = AppContainerSandbox::new("runtime-image-control").unwrap();
    control.is_lpac = false;
    control.grant_traverse(&root).unwrap();
    assert!(!control.grant_carved_file(&image, true).unwrap());
    assert!(!control.grant_carved_file(&independent_dll, true).unwrap());
    let child = control
        .spawn(
            Some(&image),
            image.to_str().unwrap(),
            &["/d".into(), "/c".into(), "exit 0".into()],
            &Default::default(),
        )
        .map_err(|e| e.to_string())
        .expect("execute-capable copied image must launch");
    assert!(child.wait().unwrap().success());
    assert_eq!(
        control
            .existing_access_results()
            .filter(|result| result.is_some_and(|checked| checked.is_ok()))
            .count(),
        2
    );
    drop(control);

    // A read-only target must stop the launch in the suspended-token access
    // verifier, not merely in CreateProcess. Keep the launch image itself
    // execute-capable (the positive control above proves it is a valid
    // executable) and make a separate copied target the object that lacks
    // execute. Then an early host/kernel rejection of the fixture cannot be
    // mistaken for the verifier evidence this test exists to produce.
    let read_only_target = root.join("read-only-target.exe");
    std::fs::copy(
        crate::trusted_path::system32_path("cmd.exe").unwrap(),
        &read_only_target,
    )
    .unwrap();
    crate::testutil::set_dacl_from_sddl(
        &read_only_target,
        "D:P(D;;WD;;;OW)(A;;FA;;;WD)(A;;GR;;;AC)",
    );
    let mut sandbox = AppContainerSandbox::new("runtime-image-access").unwrap();
    sandbox.is_lpac = false;
    sandbox.grant_traverse(&root).unwrap();
    assert!(!sandbox.grant_carved_file(&read_only_target, true).unwrap());
    let error = sandbox
        .spawn(
            Some(&image),
            image.to_str().unwrap(),
            &["/d".into(), "/c".into(), "exit 0".into()],
            &Default::default(),
        )
        .err()
        .expect("read-only AppContainer executable target must not resume");
    eprintln!(
        "Read-only executable target refused at {}: {error}",
        error.stage.label()
    );
    assert_eq!(
        error.stage.label(),
        "grant-application",
        "the suspended-token access verifier must reject execute access before resume"
    );
    assert!(
        error.to_string().contains("read-only-target.exe"),
        "verifier failure must name the read-only executable target: {error}"
    );
}

#[test]
fn nested_evidence_verification_scans_each_boundary_on_a_clean_tree() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let mut sandbox = AppContainerSandbox::new("verify-nested-evidence").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&root, true).unwrap();

    const DEPTH: usize = 8;
    let mut dirs = Vec::new();
    let mut parent = root.clone();
    for index in 0..DEPTH {
        let dir = parent.join(format!("evidence-{index}"));
        std::fs::create_dir(&dir).unwrap();
        dirs.push(dir.clone());
        parent = dir;
    }
    for dir in &dirs {
        let object = open_acl_object(dir, true, true).unwrap();
        let identity = acl_object_identity(&object).unwrap();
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
        let stored = read_stored_dacl(handle).unwrap();
        let mut removed = ordered_acl_copy(stored.dacl, Some(sandbox.container_sid), None).unwrap();
        write_object_dacl(handle, removed.as_mut_ptr() as *mut ACL, stored.state).unwrap();
        sandbox.granted_objects[0]
            .propagation_evidence
            .insert(identity);
        assert!(!acl_has_sid_bytes(dir, &sid));
    }
    let root_object = open_acl_object(&root, true, true).unwrap();
    let root_handle = HANDLE(root_object.as_raw_handle() as _);
    let stored = read_stored_dacl(root_handle).unwrap();
    let mut removed = ordered_acl_copy(stored.dacl, Some(sandbox.container_sid), None).unwrap();
    write_object_dacl(root_handle, removed.as_mut_ptr() as *mut ACL, stored.state).unwrap();
    assert!(!acl_has_sid_bytes(&root, &sid));

    reset_verify_directory_visit_count();
    verify_propagated_revoke(&sandbox.granted_objects[0], sandbox.container_sid).unwrap();
    let visits = verify_directory_visit_count();
    let expected = (DEPTH + 1) + (1..=DEPTH).sum::<usize>();
    assert_eq!(
        visits, expected,
        "each nested evidence boundary must receive its own verification scan"
    );
    sandbox.revoke_filesystem_grants().unwrap();
}

#[test]
fn verifier_rechecks_a_pin_when_a_dirty_file_moves_in_between_passes() {
    let fixture = tempfile::tempdir().unwrap();
    let base = fixture.path().canonicalize().unwrap();
    let root = base.join("root");
    let dir_a = root.join("a");
    let dir_b = root.join("b");
    std::fs::create_dir(&root).unwrap();
    std::fs::create_dir(&dir_a).unwrap();
    std::fs::create_dir(&dir_b).unwrap();
    let mut sandbox = AppContainerSandbox::new("verify-move-between-passes").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&root, true).unwrap();

    let dirty = dir_b.join("dirty.txt");
    std::fs::write(&dirty, b"dirty").unwrap();
    assert!(acl_has_sid_bytes(&dirty, &sid));
    let moved_b = base.join("b-out");
    std::fs::rename(&dir_b, &moved_b).unwrap();
    remove_container_ace_object_local(&root, sandbox.container_sid);
    remove_container_ace_object_local(&dir_a, sandbox.container_sid);
    remove_container_ace_object_local(&moved_b, sandbox.container_sid);
    let moved_dirty = moved_b.join("dirty.txt");
    assert!(acl_has_sid_bytes(&moved_dirty, &sid));
    let target = dir_a.join("dirty.txt");
    let callback_completed = std::cell::Cell::new(false);
    let result = verify_propagated_revoke_with_after_root_pass_for_test(
        &sandbox.granted_objects[0],
        sandbox.container_sid,
        || {
            std::fs::rename(&moved_dirty, &target).unwrap();
            callback_completed.set(true);
        },
    );
    assert!(
        callback_completed.get(),
        "the move callback must run before its result is meaningful"
    );
    let error = result
        .expect_err("verification must detect the ACE moved into a previously covered directory");
    assert!(
        error.contains("dirty.txt") && error.contains("retains the inherited AppContainer ACE"),
        "verification error must identify the retained ACE at its destination: {error}"
    );
    sandbox.revoke_filesystem_grants().unwrap();
}

#[test]
fn verifier_evidence_scan_detects_dirty_file_moved_after_root_pass() {
    let fixture = tempfile::tempdir().unwrap();
    let base = fixture.path().canonicalize().unwrap();
    let root = base.join("root");
    let holder = root.join("holder");
    std::fs::create_dir(&root).unwrap();
    std::fs::create_dir(&holder).unwrap();
    let mut sandbox = AppContainerSandbox::new("verify-evidence-move").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&root, true).unwrap();

    let evidence = root.join("evidence");
    std::fs::create_dir(&evidence).unwrap();
    let dirty = holder.join("dirty.txt");
    std::fs::write(&dirty, b"dirty").unwrap();
    assert!(acl_has_sid_bytes(&dirty, &sid));
    let evidence_identity = {
        let object = open_acl_object(&evidence, true, true).unwrap();
        let identity = acl_object_identity(&object).unwrap();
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
        identity
    };
    remove_container_ace_object_local(&evidence, sandbox.container_sid);
    sandbox.granted_objects[0]
        .propagation_evidence
        .insert(evidence_identity);

    let moved_holder = base.join("holder-out");
    std::fs::rename(&holder, &moved_holder).unwrap();
    remove_container_ace_object_local(&root, sandbox.container_sid);
    remove_container_ace_object_local(&moved_holder, sandbox.container_sid);
    let moved_dirty = moved_holder.join("dirty.txt");
    assert!(acl_has_sid_bytes(&moved_dirty, &sid));
    assert!(!acl_has_sid_bytes(&evidence, &sid));
    let target = evidence.join("dirty.txt");
    let callback_completed = std::cell::Cell::new(false);
    let result = verify_propagated_revoke_with_after_root_pass_for_test(
        &sandbox.granted_objects[0],
        sandbox.container_sid,
        || {
            std::fs::rename(&moved_dirty, &target).unwrap();
            callback_completed.set(true);
        },
    );
    assert!(
        callback_completed.get(),
        "the move callback must run before its result is meaningful"
    );
    let error =
        result.expect_err("the separate evidence-root scan must detect the moved dirty file");
    assert!(
        error.contains("dirty.txt") && error.contains("retains the inherited AppContainer ACE"),
        "verification error must identify the retained ACE at its destination: {error}"
    );
    sandbox.revoke_filesystem_grants().unwrap();
}

#[test]
fn revoke_cleans_child_moved_out_of_root() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap().join("root");
    std::fs::create_dir(&root).unwrap();
    let child = root.join("child");
    std::fs::create_dir(&child).unwrap();
    let file = child.join("data");
    std::fs::write(&file, b"fixture").unwrap();
    let mut sandbox = AppContainerSandbox::new("moved-child-revoke").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&root, true).unwrap();
    assert!(acl_has_sid_bytes(&file, &sid));
    // Move the file out of the pinned root on the same volume. A revoke
    // that only walks the root's current descendants would retire the grant
    // while this copy remains — the pins recorded at grant time must follow
    // the move and clean it. Moving the containing directory is a different
    // Windows operation: the filesystem refuses it while a descendant is
    // open, regardless of FILE_SHARE_DELETE, so this test exercises the
    // ancestor escape the OS actually permits.
    let moved_file = fixture.path().canonicalize().unwrap().join("moved-data");
    std::fs::rename(&file, &moved_file).unwrap();
    sandbox.revoke_filesystem_grants().unwrap();
    assert!(
        !acl_has_sid_bytes(&moved_file, &sid),
        "moved-out descendant must not retain the grant ACE"
    );
    assert!(sandbox.granted_objects.is_empty());
}

#[test]
fn revoke_cleans_post_grant_descendant_in_moved_directory() {
    let fixture = tempfile::tempdir().unwrap();
    let base = fixture.path().canonicalize().unwrap();
    let root = base.join("root");
    std::fs::create_dir(&root).unwrap();
    let child_dir = root.join("child");
    std::fs::create_dir(&child_dir).unwrap();
    let mut sandbox = AppContainerSandbox::new("moved-dir-postgrant").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&root, true).unwrap();

    // This file did not exist when propagation pinned the tree, so no
    // object-local pin can follow it. It inherits through the directory ACE;
    // teardown must sweep the pinned directory after the directory leaves the
    // original root.
    let post_grant = child_dir.join("post-grant");
    std::fs::write(&post_grant, b"fixture").unwrap();
    assert!(acl_has_sid_bytes(&post_grant, &sid));
    let moved_dir = base.join("moved-child");
    std::fs::rename(&child_dir, &moved_dir).unwrap();
    let moved_post_grant = moved_dir.join("post-grant");

    sandbox.revoke_filesystem_grants().unwrap();
    assert!(
        !acl_has_sid_bytes(&moved_post_grant, &sid),
        "post-grant descendant inside the moved directory must not retain the grant ACE"
    );
    assert!(sandbox.granted_objects.is_empty());
}

#[test]
fn overlapping_roots_revoke_before_verifying_inherited_aces() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let nested = root.join("inner");
    std::fs::create_dir(&nested).unwrap();
    let file = nested.join("data");
    std::fs::write(&file, b"fixture").unwrap();
    let mut sandbox = AppContainerSandbox::new("overlap-revoke").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&root, true).unwrap();
    sandbox.grant_path(&nested, false).unwrap();
    assert!(acl_has_sid_bytes(&file, &sid));
    sandbox.revoke_filesystem_grants().unwrap();
    for path in [&root, &nested, &file] {
        assert!(!acl_has_sid_bytes(path, &sid));
    }
}

#[tokio::test]
async fn failed_startup_keeps_profile_until_grants_can_be_verified() {
    let store = tempfile::tempdir().unwrap();
    if crate::testutil::run_in_isolated_test_process_with_env(
        "warden::windows_profile::tests::lifecycle::failed_startup_keeps_profile_until_grants_can_be_verified",
        &[("MCP_WRIT_ACL_RECOVERY_DIR", store.path().as_os_str())],
    ) {
        return;
    }
    // The recovery store is a unique temporary directory for this isolated
    // process — the normal per-user store is never touched, and the
    // temporary directory removes every record on drop.
    recover_host_appcontainers();
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap().join("granted");
    std::fs::create_dir(&root).unwrap();
    let blocked = root.join("unreadable-acl");
    std::fs::write(&blocked, b"fixture").unwrap();
    let mut sandbox = AppContainerSandbox::new("startup-retry").unwrap();
    let package = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap())
        .join("Packages")
        .join(&sandbox.profile_name);
    assert!(package.is_dir());
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&root, true).unwrap();
    crate::testutil::set_dacl_from_sddl(&blocked, "D:P(D;;RC;;;OW)(A;;FA;;;WD)");
    let absent = root.join("missing.exe");
    assert!(
        sandbox
            .spawn(
                Some(&absent),
                absent.to_str().unwrap(),
                &[],
                &Default::default()
            )
            .is_err()
    );
    drop(sandbox);
    assert!(package.is_dir(), "profile must survive failed verification");
    let outcome = tokio::time::timeout(
        std::time::Duration::from_secs(12),
        crate::warden::cleanup_executor::wait_for_exit_owners(),
    )
    .await
    .expect("bounded ACL exit drain");
    assert!(outcome.unwrap_err().contains("durably recorded"));
    assert!(
        package.is_dir(),
        "the inaccessible child has not been verified"
    );
    let moved = root.with_file_name("renamed");
    std::fs::rename(&root, &moved).unwrap();
    std::fs::create_dir(&root).unwrap();
    recover_host_appcontainers();
    assert!(
        package.is_dir(),
        "recovery must retain the profile while the moved inaccessible child blocks verification"
    );
    assert!(
        !acl_has_sid_bytes(&moved, &sid),
        "the root ACE stays removed even though the unverifiable record is retained"
    );
    std::fs::remove_file(moved.join("unreadable-acl")).unwrap();
    recover_host_appcontainers();
    assert!(!package.try_exists().unwrap());
    assert!(!acl_has_sid_bytes(&moved, &sid));
}

#[test]
fn recovery_recursively_cleans_moved_evidence_directory() {
    let store = tempfile::tempdir().unwrap();
    if crate::testutil::run_in_isolated_test_process_with_env(
        "warden::windows_profile::tests::lifecycle::recovery_recursively_cleans_moved_evidence_directory",
        &[("MCP_WRIT_ACL_RECOVERY_DIR", store.path().as_os_str())],
    ) {
        return;
    }
    recovery_recursively_cleans_evidence_directory(true);
}

#[test]
fn recovery_reuses_completed_work_for_nested_evidence_directory() {
    let store = tempfile::tempdir().unwrap();
    if crate::testutil::run_in_isolated_test_process_with_env(
        "warden::windows_profile::tests::lifecycle::recovery_reuses_completed_work_for_nested_evidence_directory",
        &[("MCP_WRIT_ACL_RECOVERY_DIR", store.path().as_os_str())],
    ) {
        return;
    }
    recovery_recursively_cleans_evidence_directory(false);
}

fn recovery_recursively_cleans_evidence_directory(move_out: bool) {
    recover_host_appcontainers();

    let fixture = tempfile::tempdir().unwrap();
    let base = fixture.path().canonicalize().unwrap();
    let root = base.join("granted");
    std::fs::create_dir(&root).unwrap();
    let mut sandbox = AppContainerSandbox::new("evidence-recursive").unwrap();
    let package = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap())
        .join("Packages")
        .join(&sandbox.profile_name);
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&root, true).unwrap();

    let protected = root.join("late-protected");
    std::fs::create_dir(&protected).unwrap();
    let child = protected.join("child.txt");
    std::fs::write(&child, b"fixture").unwrap();
    assert!(acl_has_sid_bytes(&protected, &sid));
    assert!(acl_has_sid_bytes(&child, &sid));

    let identity = {
        let object = open_acl_object(&protected, true, true).unwrap();
        let identity = acl_object_identity(&object).unwrap();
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
        let stored = read_stored_dacl(handle).unwrap();
        let mut removed = ordered_acl_copy(stored.dacl, Some(sandbox.container_sid), None).unwrap();
        write_object_dacl(handle, removed.as_mut_ptr() as *mut ACL, stored.state).unwrap();
        identity
    };
    assert!(!acl_has_sid_bytes(&protected, &sid));
    assert!(acl_has_sid_bytes(&child, &sid));
    sandbox.granted_objects[0]
        .propagation_evidence
        .insert(identity);

    let evidence = if move_out {
        let moved = base.join("moved-protected");
        std::fs::rename(&protected, &moved).unwrap();
        moved
    } else {
        protected
    };
    let evidence_child = evidence.join("child.txt");
    let mut owner = sandbox.take_profile_owner();
    owner.record_for_next_launch().unwrap();
    drop(owner);
    drop(sandbox);

    reset_recursive_revoke_sweep_count();
    recover_host_appcontainers();
    let sweeps = recursive_revoke_sweep_count();
    if move_out {
        assert!(
            sweeps >= 2,
            "the moved evidence directory must receive an independent sweep (sweeps={sweeps})"
        );
    } else {
        assert_eq!(
            sweeps, 1,
            "the in-place evidence directory must reuse the root sweep"
        );
    }
    assert!(
        !acl_has_sid_bytes(&evidence_child, &sid),
        "recovery must recursively clean the evidence directory"
    );
    assert!(!acl_has_sid_bytes(&root, &sid));
    assert!(
        !package.try_exists().unwrap(),
        "successful recovery must delete the profile"
    );
}

#[test]
fn recovery_does_not_skip_a_nested_grant_with_uncovered_evidence() {
    let store = tempfile::tempdir().unwrap();
    if crate::testutil::run_in_isolated_test_process_with_env(
        "warden::windows_profile::tests::lifecycle::recovery_does_not_skip_a_nested_grant_with_uncovered_evidence",
        &[("MCP_WRIT_ACL_RECOVERY_DIR", store.path().as_os_str())],
    ) {
        return;
    }
    recover_host_appcontainers();

    let fixture = tempfile::tempdir().unwrap();
    let base = fixture.path().canonicalize().unwrap();
    let root = base.join("root");
    let nested = root.join("nested");
    std::fs::create_dir(&root).unwrap();
    std::fs::create_dir(&nested).unwrap();
    let mut sandbox = AppContainerSandbox::new("evidence-nested-grant").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&nested, true).unwrap();
    sandbox.grant_path(&root, true).unwrap();

    let protected = nested.join("protected");
    std::fs::create_dir(&protected).unwrap();
    let child = protected.join("child.txt");
    std::fs::write(&child, b"fixture").unwrap();
    assert!(acl_has_sid_bytes(&child, &sid));
    let identity = {
        let object = open_acl_object(&protected, true, true).unwrap();
        let identity = acl_object_identity(&object).unwrap();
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
        let stored = read_stored_dacl(handle).unwrap();
        let mut removed = ordered_acl_copy(stored.dacl, Some(sandbox.container_sid), None).unwrap();
        write_object_dacl(handle, removed.as_mut_ptr() as *mut ACL, stored.state).unwrap();
        identity
    };
    assert!(!acl_has_sid_bytes(&protected, &sid));
    assert!(acl_has_sid_bytes(&child, &sid));
    sandbox.granted_objects[0]
        .propagation_evidence
        .insert(identity);

    let mut owner = sandbox.take_profile_owner();
    owner.record_for_next_launch().unwrap();
    drop(owner);
    drop(sandbox);
    recover_host_appcontainers();
    assert!(
        !acl_has_sid_bytes(&child, &sid),
        "the nested grant must not be skipped while its protected evidence is uncovered"
    );
}

const GRANT_HOLDER_DIR: &str = "MCP_WRIT_TEST_GRANT_HOLDER_DIR";

/// Another process that holds a grant on `root` until it is killed, or until
/// its `stop` file appears.
struct GrantHolder {
    child: std::process::Child,
    stop: PathBuf,
    package: PathBuf,
    sid: Vec<u8>,
    /// Of its grant on the folder `shared` beside `root`, if there is one.
    shared: Vec<u8>,
}

impl GrantHolder {
    fn start(test: &str, root: &Path) -> Self {
        let exchange = tempfile::tempdir().unwrap().keep();
        std::fs::write(exchange.join("root"), root.to_str().unwrap()).unwrap();
        // This only starts the test binary again; it decides nothing about trust.
        // nosemgrep: rust.lang.security.current-exe.current-exe
        let image = std::env::current_exe().unwrap();
        let child = std::process::Command::new(image)
            .args(["--exact", test, "--nocapture"])
            .env(GRANT_HOLDER_DIR, &exchange)
            .spawn()
            .unwrap();
        let mut holder = Self {
            child,
            stop: exchange.join("stop"),
            package: PathBuf::new(),
            sid: Vec::new(),
            shared: Vec::new(),
        };
        let ready = exchange.join("ready");
        wait_until("the grant holder is ready", || {
            assert!(holder.child.try_wait().unwrap().is_none(), "holder ended");
            ready.exists()
        });
        holder.sid = std::fs::read(exchange.join("sid")).unwrap();
        holder.shared = std::fs::read(exchange.join("shared")).unwrap_or_default();
        holder.package = std::fs::read_to_string(exchange.join("package"))
            .unwrap()
            .into();
        holder
    }

    /// The other process's side. Returns false in the test process proper.
    fn run_if_requested() -> bool {
        let Some(exchange) = std::env::var_os(GRANT_HOLDER_DIR).map(PathBuf::from) else {
            return false;
        };
        recover_host_appcontainers();
        let root = std::fs::read_to_string(exchange.join("root")).unwrap();
        let mut sandbox = AppContainerSandbox::new("grant-holder").unwrap();
        sandbox.grant_path(Path::new(&root), true).unwrap();
        sandbox.park_propagated_pins();
        let shared = Path::new(&root).with_file_name("shared");
        if shared.is_dir() {
            let key = GrantKey {
                path: shared.clone(),
                access: crate::enforcement::FsAccess::Read,
                pieces: None,
            };
            sandbox
                .use_shared_grant(&SharedGrants::default(), key, |entries| {
                    entries.grant_path(&shared, true).map(|()| None)
                })
                .unwrap();
            let sid = &sandbox.shared[0].sid().buffer;
            std::fs::write(exchange.join("shared"), sid).unwrap();
        }
        let package = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap())
            .join("Packages")
            .join(&sandbox.profile_name);
        std::fs::write(exchange.join("sid"), owned_sid_bytes(sandbox.container_sid)).unwrap();
        std::fs::write(exchange.join("package"), package.to_str().unwrap()).unwrap();
        std::fs::write(exchange.join("ready"), b"").unwrap();
        wait_until("the grant holder is released", || {
            exchange.join("stop").exists()
        });
        sandbox.revoke_filesystem_grants().unwrap();
        sandbox.delete_profile().unwrap();
        true
    }

    fn stop(&mut self) {
        std::fs::write(&self.stop, b"").unwrap();
        assert!(self.child.wait().unwrap().success());
    }
}

impl Drop for GrantHolder {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(self.stop.parent().unwrap());
    }
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !done() {
        assert!(std::time::Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[test]
fn next_launch_recovers_a_killed_launch_and_leaves_a_live_one() {
    const NAME: &str = "warden::windows_profile::tests::lifecycle::next_launch_recovers_a_killed_launch_and_leaves_a_live_one";
    if GrantHolder::run_if_requested() {
        return;
    }
    let store = tempfile::tempdir().unwrap();
    if crate::testutil::run_in_isolated_test_process_with_env(
        NAME,
        &[(
            "MCP_WRIT_ACL_RECOVERY_DIR",
            store.path().join("store").as_os_str(),
        )],
    ) {
        return;
    }
    let store = PathBuf::from(std::env::var_os("MCP_WRIT_ACL_RECOVERY_DIR").unwrap());
    let base = store.parent().unwrap().canonicalize().unwrap();
    let root = base.join("granted");
    let nested = root.join("nested");
    std::fs::create_dir_all(&nested).unwrap();
    let inside = nested.join("inside.txt");
    let leaving = nested.join("leaving.txt");
    std::fs::write(&inside, b"fixture").unwrap();
    std::fs::write(&leaving, b"fixture").unwrap();
    let shared = base.join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::write(shared.join("file"), b"fixture").unwrap();

    let mut live = GrantHolder::start(NAME, &root);
    let mut killed = GrantHolder::start(NAME, &root);
    let late = nested.join("late.txt");
    std::fs::write(&late, b"fixture").unwrap();
    let moved = base.join("moved.txt");
    std::fs::rename(&leaving, &moved).unwrap();
    let objects = [&root, &nested, &inside, &late, &moved];
    for object in objects {
        assert!(acl_has_sid_bytes(object, &killed.sid));
        assert!(acl_has_sid_bytes(object, &live.sid));
    }

    // While both run, another host invocation touches neither.
    recover_host_appcontainers();
    assert!(killed.package.is_dir());
    for object in objects {
        assert!(acl_has_sid_bytes(object, &killed.sid));
    }

    killed.child.kill().unwrap();
    killed.child.wait().unwrap();
    assert!(acl_has_sid_bytes(&root, &killed.sid));
    let shared = [shared.clone(), shared.join("file")];
    for object in &shared {
        assert!(acl_has_sid_bytes(object, &killed.shared));
        assert!(!acl_has_sid_bytes(object, &killed.sid));
    }
    recover_host_appcontainers();
    wait_until("the killed launch's profile is deleted", || {
        !killed.package.exists()
    });
    for object in objects {
        assert!(!acl_has_sid_bytes(object, &killed.sid), "{object:?}");
        assert!(acl_has_sid_bytes(object, &live.sid), "{object:?}");
    }
    for object in &shared {
        assert!(!acl_has_sid_bytes(object, &killed.shared), "{object:?}");
        assert!(acl_has_sid_bytes(object, &live.shared), "{object:?}");
    }
    assert!(live.package.is_dir());
    // One for its container, one for the grant.
    wait_until("only the live launch's journals are left", || {
        std::fs::read_dir(&store).unwrap().count() == 2
    });

    live.stop();
    for object in objects {
        assert!(!acl_has_sid_bytes(object, &live.sid), "{object:?}");
    }
    for object in &shared {
        assert!(!acl_has_sid_bytes(object, &live.shared), "{object:?}");
    }
    assert!(!live.package.exists());
    assert!(!store.exists(), "an orderly exit leaves no record behind");
}

/// A launch that ends inside a propagation pass owes the copies written so
/// far, including one on an object that has left the granted tree since.
#[test]
fn an_interrupted_propagation_is_recovered_outside_its_root() {
    const NAME: &str = "warden::windows_profile::tests::lifecycle::an_interrupted_propagation_is_recovered_outside_its_root";
    let fixture = tempfile::tempdir().unwrap();
    if crate::testutil::run_in_isolated_test_process_with_env(
        NAME,
        &[(
            "MCP_WRIT_ACL_RECOVERY_DIR",
            fixture.path().join("store").as_os_str(),
        )],
    ) {
        return;
    }
    let store = PathBuf::from(std::env::var_os("MCP_WRIT_ACL_RECOVERY_DIR").unwrap());
    let base = store.parent().unwrap().canonicalize().unwrap();
    let root = base.join("granted");
    std::fs::create_dir(&root).unwrap();
    for name in ["a.txt", "b.txt"] {
        std::fs::write(root.join(name), b"fixture").unwrap();
    }
    recover_host_appcontainers();

    let mut sandbox = AppContainerSandbox::new("interrupted-pass").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    force_propagation_deadline_after_write_for_test(true);
    let result = sandbox.grant_path(&root, true);
    force_propagation_deadline_after_write_for_test(false);
    assert!(result.is_err());
    // Dropping the owner's handles is what the end of its process does.
    drop(sandbox.take_profile_owner());

    let written: Vec<_> = ["a.txt", "b.txt"]
        .into_iter()
        .filter(|name| acl_has_sid_bytes(&root.join(name), &sid))
        .collect();
    let [written] = written[..] else {
        panic!("exactly one copy must have been written: {written:?}");
    };
    let moved = base.join("moved.txt");
    std::fs::rename(root.join(written), &moved).unwrap();
    recover_host_appcontainers();
    wait_until("the interrupted launch is recovered", || !store.exists());
    for object in [&root, &moved] {
        assert!(!acl_has_sid_bytes(object, &sid), "{object:?}");
    }
}

/// A policy may let the workload write to the directory that holds the store.
/// While the launch runs, its journal must still survive the workload.
#[test]
fn a_writable_store_does_not_expose_the_live_journal() {
    const NAME: &str = "warden::windows_profile::tests::lifecycle::a_writable_store_does_not_expose_the_live_journal";
    let fixture = tempfile::tempdir().unwrap();
    if crate::testutil::run_in_isolated_test_process_with_env(
        NAME,
        &[(
            "MCP_WRIT_ACL_RECOVERY_DIR",
            fixture.path().join("work").join("store").as_os_str(),
        )],
    ) {
        return;
    }
    let store = PathBuf::from(std::env::var_os("MCP_WRIT_ACL_RECOVERY_DIR").unwrap());
    let root = store.parent().unwrap();
    std::fs::create_dir(root).unwrap();
    recover_host_appcontainers();

    let mut sandbox = AppContainerSandbox::new("writable-store").unwrap();
    sandbox.is_lpac = false;
    let control = store.join("control.txt");
    std::fs::write(&control, b"fixture").unwrap();
    let journal = std::fs::read_dir(&store)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|x| x == "journal"))
        .unwrap();
    let _ = sandbox.grant_traverse(root.parent().unwrap());
    sandbox.grant_path(root, false).unwrap();
    sandbox.park_propagated_pins();
    // The owner's lock covers the contents, so compare what is visible of it.
    let state = |path: &Path| {
        let file = open_acl_object(path, true, false).unwrap();
        (acl_object_identity(&file), file.metadata().unwrap().len())
    };
    let before = state(&journal);

    let command = crate::trusted_path::system32_path("cmd.exe").unwrap();
    // Deleting and renaming both open the file for DELETE. cmd's own `del`
    // fails on any file here, because it looks above the granted directory.
    std::env::set_current_dir(root).unwrap();
    let journal_name = journal.strip_prefix(root).unwrap().display();
    let script = format!(
        "ren {journal_name} gone.journal & echo x>{journal_name} & echo x>>{journal_name} \
         & ren store gone & ren store\\control.txt renamed.txt"
    );
    let child = sandbox
        .spawn(
            Some(&command),
            command.to_str().unwrap(),
            &["/d".into(), "/c".into(), script],
            &Default::default(),
        )
        .map_err(|e| e.to_string())
        .unwrap();
    child.wait().unwrap();
    assert!(
        !control.exists(),
        "the workload must have had write access to the store"
    );
    assert_eq!(state(&journal), before);

    std::fs::remove_file(store.join("renamed.txt")).unwrap();
    sandbox.revoke_filesystem_grants().unwrap();
    sandbox.delete_profile().unwrap();
    assert!(!store.exists(), "the owner itself can still remove it");
    std::env::set_current_dir(root.parent().unwrap()).unwrap();
}

/// The store sits in the directory the server is started in, which policies
/// commonly grant as a whole.
#[test]
fn a_grant_may_cover_the_recovery_store() {
    const NAME: &str =
        "warden::windows_profile::tests::lifecycle::a_grant_may_cover_the_recovery_store";
    let fixture = tempfile::tempdir().unwrap();
    if crate::testutil::run_in_isolated_test_process_with_env(
        NAME,
        &[(
            "MCP_WRIT_ACL_RECOVERY_DIR",
            fixture.path().join("store").as_os_str(),
        )],
    ) {
        return;
    }
    let store = PathBuf::from(std::env::var_os("MCP_WRIT_ACL_RECOVERY_DIR").unwrap());
    let root = store.parent().unwrap();
    std::fs::write(root.join("data.txt"), b"fixture").unwrap();
    recover_host_appcontainers();

    let mut orderly = AppContainerSandbox::new("store-orderly").unwrap();
    orderly.grant_path(root, true).unwrap();
    let mut other = AppContainerSandbox::new("store-other").unwrap();
    assert_eq!(std::fs::read_dir(&store).unwrap().count(), 2);
    other.grant_collapsed_directory(root).unwrap();
    other.revoke_filesystem_grants().unwrap();
    other.delete_profile().unwrap();
    orderly.revoke_filesystem_grants().unwrap();
    orderly.delete_profile().unwrap();
    assert!(!store.exists());

    // Recovery of a journal whose own file and directory carry the ACEs.
    let mut ended = AppContainerSandbox::new("store-ended").unwrap();
    let sid = owned_sid_bytes(ended.container_sid);
    ended.grant_path(root, true).unwrap();
    ended.park_propagated_pins();
    let mut owner = ended.take_profile_owner();
    drop(owner.journal.take());
    drop(owner);
    assert!(acl_has_sid_bytes(&store, &sid));
    recover_host_appcontainers();
    wait_until("the ended launch is recovered", || !store.exists());
    assert!(!acl_has_sid_bytes(root, &sid));
    assert!(!acl_has_sid_bytes(&root.join("data.txt"), &sid));
}

#[test]
fn profile_storage_obstruction_can_be_retried_after_release() {
    use std::os::windows::fs::OpenOptionsExt;

    let mut sandbox = AppContainerSandbox::new("profile-delete-retry").unwrap();
    let package = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap())
        .join("Packages")
        .join(&sandbox.profile_name);
    let name = sandbox.profile_name.clone();
    let held = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .share_mode(0)
        .open(package.join("cleanup-fixture.txt"))
        .unwrap();
    let first = sandbox.delete_profile();
    eprintln!(
        "Profile deletion with storage held: {first:?}, exists={:?}",
        package.try_exists()
    );
    if first.is_err() {
        assert!(!sandbox.profile_deleted);
        drop(sandbox);
        assert!(package.is_dir());
        drop(held);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        while package.try_exists().unwrap() {
            assert!(
                std::time::Instant::now() < deadline,
                "profile deletion did not recover"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    } else {
        drop(held);
        drop(sandbox);
        assert!(
            !package.exists(),
            "successful deletion left the profile storage behind"
        );
    }
    delete_owned_profile(&name).unwrap();
}

#[test]
fn bounded_foreground_wait_keeps_the_blocked_profile_and_its_grant() {
    let directory = tempfile::tempdir().unwrap();
    let mut sandbox = AppContainerSandbox::new("profile-foreground-bound").unwrap();
    let package = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap())
        .join("Packages")
        .join(&sandbox.profile_name);
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(directory.path(), true).unwrap();
    let lock = lock_acl_with_timeout(ACL_LOCK_WAIT_TIMEOUT_MS).unwrap();
    let started = std::time::Instant::now();
    sandbox
        .take_profile_owner()
        .release_or_defer(std::time::Duration::from_millis(40));
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    assert!(package.is_dir());
    assert!(acl_has_sid_bytes(directory.path(), &sid));
    drop(lock);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while package.try_exists().unwrap() {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(std::time::Duration::from_millis(30));
    }
    assert!(!acl_has_sid_bytes(directory.path(), &sid));
}

#[test]
fn revoke_verifies_directory_while_share_compatible_writer_is_open() {
    use std::os::windows::fs::OpenOptionsExt;
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let subdir = root.join("writer");
    std::fs::create_dir(&subdir).unwrap();
    let child = subdir.join("data");
    std::fs::write(&child, b"owned fixture").unwrap();
    let mut sandbox = AppContainerSandbox::new("verify-writer").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&root, true).unwrap();
    assert!(acl_has_sid_bytes(&child, &sid));
    let grant = &sandbox.granted_objects[0];
    let check = GrantedObject {
        file: grant.file.try_clone().unwrap(),
        path: grant.path.clone(),
        identity: grant.identity,
        propagates: true,
        propagated: Vec::new(),
        parked: Vec::new(),
        propagation_evidence: std::collections::HashSet::new(),
        recovery_shared_evidence: None,
    };
    let open_writer = |path, access| {
        std::fs::OpenOptions::new()
            .access_mode(access)
            .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(path)
            .unwrap()
    };
    let _child_writer = open_writer(&subdir, FILE_WRITE_DATA);
    sandbox.revoke_filesystem_grants().unwrap();
    assert!(!acl_has_sid_bytes(&child, &sid));
    assert!(sandbox.granted_objects.is_empty());
    // Windows propagation may skip descendants while the root or a
    // descendant is open for DELETE. The verification cursor can
    // inspect both handles and must accept the already-clean subtree.
    let _root_writer = open_writer(&root, FILE_WRITE_DATA | DELETE);
    let _delete_writer = open_writer(&subdir, FILE_WRITE_DATA | DELETE);
    verify_propagated_revoke(&check, sandbox.container_sid).unwrap();
}

#[test]
fn verifier_directory_handle_allows_other_profiles_to_propagate() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let subdir = root.join("held");
    std::fs::create_dir(&subdir).unwrap();
    let file = subdir.join("data");
    std::fs::write(&file, b"fixture").unwrap();
    let mut a = AppContainerSandbox::new("verify-share-a").unwrap();
    let mut b = AppContainerSandbox::new("verify-share-b").unwrap();
    a.grant_path(&root, true).unwrap();
    let _held = open_verification_directory_with_access(&subdir, 0).unwrap();
    b.grant_path(&root, true).unwrap();
    let sid = owned_sid_bytes(b.container_sid);
    for path in [&subdir, &file] {
        assert!(
            acl_has_sid_bytes(path, &sid),
            "missing inherited ACE at {}",
            path.display()
        );
    }
    b.revoke_filesystem_grants().unwrap();
}

/// Replace `to` the way Node, Python and Go do. `std::fs::rename` may use
/// POSIX rename semantics, which succeed despite an open handle.
fn replace_file(from: &std::path::Path, to: &std::path::Path) -> windows::core::Result<()> {
    use windows::Win32::Storage::FileSystem::{MOVEFILE_REPLACE_EXISTING, MoveFileExW};
    use windows::core::HSTRING;
    // SAFETY: both paths are owned, NUL-terminated strings live for the call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        MoveFileExW(
            &HSTRING::from(from),
            &HSTRING::from(to),
            MOVEFILE_REPLACE_EXISTING,
        )
    }
}

/// Parked descendants can be replaced, deleted, and moved out of the root,
/// and teardown still removes every copy the grant wrote.
#[test]
fn parked_descendants_are_replaceable_and_still_revoked() {
    let fixture = crate::testutil::real_tempdir().unwrap();
    let base = fixture.path().canonicalize().unwrap();
    let root = base.join("root");
    let subdir = root.join("sub");
    std::fs::create_dir_all(&subdir).unwrap();
    let [replaced, deleted, moved, kept] =
        ["replaced", "deleted", "moved", "sub/kept"].map(|name| root.join(name));
    for path in [&replaced, &deleted, &moved, &kept] {
        std::fs::write(path, b"old").unwrap();
    }

    let mut sandbox = AppContainerSandbox::new("parked-pins").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&root, true).unwrap();
    let resources = sandbox.retained_grant_resource_count();
    let next = root.join("next");
    std::fs::write(&next, b"new").unwrap();
    assert!(
        replace_file(&next, &replaced).is_err(),
        "fixture must prove a retained handle blocks the replacement"
    );

    sandbox.park_propagated_pins();
    assert!(sandbox.granted_objects[0].propagated.is_empty());
    assert_eq!(sandbox.granted_objects[0].parked.len(), 5);
    assert_eq!(sandbox.retained_grant_resource_count(), resources);

    replace_file(&next, &replaced).expect("replace a file that existed at launch");
    std::fs::remove_file(&deleted).unwrap();
    let outside = base.join("outside");
    std::fs::rename(&moved, &outside).unwrap();
    let outside_dir = base.join("outside-dir");
    std::fs::rename(&subdir, &outside_dir).unwrap();
    let outside_kept = outside_dir.join("kept");
    assert!(acl_has_sid_bytes(&outside, &sid));
    assert!(acl_has_sid_bytes(&outside_kept, &sid));

    sandbox.revoke_filesystem_grants().unwrap();
    assert!(sandbox.granted_objects.is_empty());
    for path in [&root, &replaced, &outside, &outside_dir, &outside_kept] {
        assert!(
            !acl_has_sid_bytes(path, &sid),
            "{} retains the ACE",
            path.display()
        );
    }
}

/// A parked descendant that cannot be reopened keeps its grant unretired
/// until a later attempt succeeds.
#[test]
fn unopenable_parked_descendant_keeps_the_grant() {
    let fixture = crate::testutil::real_tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let child = root.join("child.txt");
    std::fs::write(&child, b"fixture").unwrap();
    let mut sandbox = AppContainerSandbox::new("parked-locked").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&root, true).unwrap();
    let restore = open_acl_object(&child, false, true).unwrap();
    let restore_handle = HANDLE(restore.as_raw_handle() as _);
    let original = read_stored_dacl(restore_handle).unwrap();
    let mut original_acl = ordered_acl_copy(original.dacl, None, None).unwrap();
    sandbox.park_propagated_pins();

    let stored = stored_dacl_sddl(&child);
    let first_ace = stored.find('(').unwrap();
    crate::testutil::set_dacl_from_sddl(
        &child,
        &format!(
            "{}(D;;WD;;;OW){}",
            &stored[..first_ace],
            &stored[first_ace..]
        ),
    );
    sandbox
        .revoke_filesystem_grants()
        .expect_err("cleanup must not claim an unopened descendant");
    assert_eq!(sandbox.granted_objects.len(), 1);
    assert!(acl_has_sid_bytes(&child, &sid));

    write_object_dacl(
        restore_handle,
        original_acl.as_mut_ptr() as *mut ACL,
        original.state,
    )
    .unwrap();
    sandbox.revoke_filesystem_grants().unwrap();
    assert!(!acl_has_sid_bytes(&child, &sid));
    assert!(sandbox.granted_objects.is_empty());
}

/// Somebody else already removed the grant's entry from a parked file and
/// denied changes to its DACL. Nothing is owed there.
#[test]
fn a_clean_parked_file_needs_no_write_access() {
    let fixture = crate::testutil::real_tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let child = root.join("child.txt");
    std::fs::write(&child, b"fixture").unwrap();
    let before = stored_dacl_sddl(&child);
    let mut sandbox = AppContainerSandbox::new("parked-clean").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&root, true).unwrap();
    assert!(acl_has_sid_bytes(&child, &sid));
    sandbox.park_propagated_pins();

    let first_ace = before.find('(').unwrap();
    crate::testutil::set_dacl_from_sddl(
        &child,
        &format!("D:P(D;;WD;;;OW){}", &before[first_ace..]),
    );
    assert!(!acl_has_sid_bytes(&child, &sid));
    sandbox.revoke_filesystem_grants().unwrap();
    assert!(sandbox.granted_objects.is_empty());
}

/// The record that replaces the journal names a parked descendant even when
/// it left the root and cannot be opened, and waits until it can be.
#[test]
fn recovery_waits_for_an_unopenable_parked_descendant_outside_the_root() {
    let store = tempfile::tempdir().unwrap();
    if crate::testutil::run_in_isolated_test_process_with_env(
        "warden::windows_profile::tests::lifecycle::recovery_waits_for_an_unopenable_parked_descendant_outside_the_root",
        &[("MCP_WRIT_ACL_RECOVERY_DIR", store.path().as_os_str())],
    ) {
        return;
    }
    let store = PathBuf::from(std::env::var_os("MCP_WRIT_ACL_RECOVERY_DIR").unwrap());
    let records = || {
        // Recovery removes the store with its last record.
        std::fs::read_dir(&store).map_or(0, |entries| {
            entries
                .filter(|e| e.as_ref().unwrap().path().extension() == Some("acl".as_ref()))
                .count()
        })
    };
    let fixture = crate::testutil::real_tempdir().unwrap();
    let base = fixture.path().canonicalize().unwrap();
    let root = base.join("root");
    std::fs::create_dir(&root).unwrap();
    let child = root.join("child.txt");
    std::fs::write(&child, b"fixture").unwrap();
    let mut sandbox = AppContainerSandbox::new("parked-record").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&root, true).unwrap();
    let restore = open_acl_object(&child, false, true).unwrap();
    let restore_handle = HANDLE(restore.as_raw_handle() as _);
    let original = read_stored_dacl(restore_handle).unwrap();
    let mut original_acl = ordered_acl_copy(original.dacl, None, None).unwrap();
    sandbox.park_propagated_pins();

    let outside = base.join("outside.txt");
    std::fs::rename(&child, &outside).unwrap();
    let stored = stored_dacl_sddl(&outside);
    let (head, aces) = stored.split_at(stored.find('(').unwrap());
    crate::testutil::set_dacl_from_sddl(&outside, &format!("{head}(D;;WD;;;OW){aces}"));
    sandbox
        .revoke_filesystem_grants()
        .expect_err("the moved descendant cannot be opened");
    let mut owner = sandbox.take_profile_owner();
    assert_eq!(owner.grants[0].parked.len(), 1);
    owner.record_for_next_launch().unwrap();
    drop(owner);

    recover_host_appcontainers();
    assert_eq!(records(), 1, "the record must outlive a failed reopen");
    assert!(acl_has_sid_bytes(&outside, &sid));
    assert!(!acl_has_sid_bytes(&root, &sid));

    write_object_dacl(
        restore_handle,
        original_acl.as_mut_ptr() as *mut ACL,
        original.state,
    )
    .unwrap();
    assert!(acl_has_sid_bytes(&outside, &sid));
    recover_host_appcontainers();
    assert!(!acl_has_sid_bytes(&outside, &sid));
    assert_eq!(records(), 0);
}

/// The spawn path itself releases the descendant handles.
#[test]
fn running_sandbox_does_not_block_replacing_a_granted_file() {
    use crate::warden::SpawnOptions;
    use crate::warden::windows_sandbox::{WinSpawnError, spawn_sandboxed};

    let fixture = crate::testutil::real_tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let target = root.join("memory.json");
    std::fs::write(&target, b"old").unwrap();
    let mut policy = default_policy();
    policy
        .fs
        .read_write
        .push(root.to_string_lossy().into_owned());
    let mut child = spawn_sandboxed(
        &policy,
        None,
        "cmd.exe",
        // Blocks on stdin, so the session is live during the replacement.
        &["/c".into(), "set /p line=".into()],
        &SpawnOptions::default(),
        &mut Vec::new(),
    )
    .map_err(WinSpawnError::into_warden_error)
    .expect("spawn sandboxed fixture");
    let next = root.join("next");
    std::fs::write(&next, b"new").unwrap();
    let replaced = replace_file(&next, &target);
    drop(child.stdin.take());
    child.wait().expect("wait for the fixture");
    child.finish_sandbox().expect("revoke the grants");
    replaced.expect("replace a file that existed at launch");
    assert_eq!(std::fs::read(&target).unwrap(), b"new");
}

#[tokio::test]
async fn session_finish_revokes_grants_while_another_handle_owner_exists() {
    use crate::warden::child::RunningChildInner;
    use crate::warden::windows_sandbox::{WinSpawnError, spawn_sandboxed};
    use crate::warden::{RunningChild, SpawnOptions};
    use std::sync::Arc;

    let dir = tempfile::tempdir().expect("create isolated grant target");
    let mut policy = default_policy();
    policy
        .fs
        .read_write
        .push(dir.path().to_string_lossy().into_owned());
    let child = Arc::new(
        spawn_sandboxed(
            &policy,
            None,
            "cmd.exe",
            &["/c".into(), "exit 0".into()],
            &SpawnOptions::default(),
            &mut Vec::new(),
        )
        .map_err(WinSpawnError::into_warden_error)
        .expect("spawn sandboxed fixture"),
    );
    let sid = owned_sid_bytes(
        child
            .sandbox
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .container_sid,
    );
    assert!(child.wait().expect("wait for fixture").success());
    assert!(acl_has_sid_bytes(dir.path(), &sid));
    let session_child = RunningChild {
        stdin: None,
        stdout: None,
        unotify_listener: None,
        inner: RunningChildInner::Windows(child.clone()),
        connect_proxy: None,
    };
    session_child
        .finish_windows_sandbox()
        .await
        .expect("release sandbox");
    assert!(!acl_has_sid_bytes(dir.path(), &sid));
    assert!(child.sandbox.lock().unwrap().is_none());
}

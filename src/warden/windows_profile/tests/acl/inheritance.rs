//! ACL copying, inheritance-shape, and object-local propagation tests.

use super::super::super::access::*;
use super::super::super::acl::*;
use super::super::super::capabilities::*;
use super::super::super::*;
use super::super::support::*;

/// Copy every simple stored ACE byte-for-byte, optionally excluding the
/// profile SID whose grant is under test. Comparing the remaining vector
/// preserves both unrelated ACE contents and their exact order.
fn stored_ace_bytes(path: &std::path::Path, exclude_sid: Option<PSID>) -> Vec<Vec<u8>> {
    let object = open_acl_object(path, true, true).expect("open ACE comparison fixture");
    let stored = read_stored_dacl(HANDLE(object.as_raw_handle() as _)).unwrap();
    if stored.dacl.is_null() {
        return Vec::new();
    }
    let validated = validate_acl(stored.dacl).expect("fixture ACL is valid");
    let mut aces = Vec::new();
    for index in 0..validated.count() {
        let ace = validated.ace(index).expect("read fixture ACE");
        if exclude_sid.is_some_and(|sid| ace_names_sid(ace, sid)) {
            continue;
        }
        // SAFETY: `stored` owns the validated ACL while its ACE bytes are
        // copied; AceSize bounds the simple ACE allocation being read.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let bytes = unsafe {
            let header = ace.as_ptr() as *const ACE_HEADER;
            let size = (*header).AceSize as usize;
            std::slice::from_raw_parts(ace.as_ptr() as *const u8, size).to_vec()
        };
        aces.push(bytes);
    }
    aces
}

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

#[test]
fn inherited_copy_removal_matches_the_merged_inheritance_scope() {
    fn sid_ace_shapes(acl: &[usize], sid: PSID) -> Vec<(u8, u32)> {
        let validated = validate_acl(acl.as_ptr() as *const ACL).unwrap();
        let mut shapes = Vec::new();
        for index in 0..validated.count() {
            let ace = validated.ace(index).unwrap();
            if !ace_names_sid(ace, sid) {
                continue;
            }
            // SAFETY: ace_names_sid accepted the simple ACCESS_ALLOWED layout,
            // and `acl` owns the validated memory for the duration of the read.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let (flags, mask) = unsafe {
                let header = ace.as_ptr() as *const ACE_HEADER;
                let allowed = ace.as_ptr() as *const ACCESS_ALLOWED_ACE;
                (
                    (*header).AceFlags,
                    std::ptr::addr_of!((*allowed).Mask).read_unaligned(),
                )
            };
            shapes.push((flags, mask));
        }
        shapes
    }

    let fixture = crate::testutil::real_tempdir().unwrap();
    let file = fixture.path().join("target");
    std::fs::write(&file, b"fixture").unwrap();
    crate::testutil::set_dacl_from_sddl(&file, "D:(A;;FA;;;WD)");
    let object = open_acl_object(&file, true, true).unwrap();
    let stored = read_stored_dacl(HANDLE(object.as_raw_handle() as _)).unwrap();
    let sid = OwnedSid::from_well_known(WinCapabilityInternetClientSid).unwrap();
    let inherited = windows::Win32::Security::INHERITED_ACE.0 as u8;
    let recursive_flags = inherited
        | (windows::Win32::Security::OBJECT_INHERIT_ACE
            | windows::Win32::Security::CONTAINER_INHERIT_ACE)
            .0 as u8;
    let replacement =
        access_allowed_ace_bytes(sid.as_psid(), GENERIC_READ, recursive_flags).unwrap();

    let directory_only = access_allowed_ace_bytes(sid.as_psid(), GENERIC_WRITE, inherited).unwrap();
    let with_directory_only = ordered_acl_copy(stored.dacl, None, Some(&directory_only)).unwrap();
    let copy = ordered_acl_copy_inherited_only(
        with_directory_only.as_ptr() as *mut ACL,
        Some(sid.as_psid()),
        Some(&replacement),
        true,
    )
    .unwrap();
    let shapes = sid_ace_shapes(&copy, sid.as_psid());
    assert_eq!(
        shapes.len(),
        2,
        "scope-mismatched inherited ACE was removed"
    );
    assert!(shapes.iter().any(|(flags, _)| *flags == inherited));

    let recursive_existing =
        access_allowed_ace_bytes(sid.as_psid(), GENERIC_WRITE, recursive_flags).unwrap();
    let with_recursive = ordered_acl_copy(stored.dacl, None, Some(&recursive_existing)).unwrap();
    let copy = ordered_acl_copy_inherited_only(
        with_recursive.as_ptr() as *mut ACL,
        Some(sid.as_psid()),
        Some(&replacement),
        true,
    )
    .unwrap();
    let shapes = sid_ace_shapes(&copy, sid.as_psid());
    assert_eq!(
        shapes.as_slice(),
        [(recursive_flags, GENERIC_READ)],
        "exactly one scope-matched inherited ACE remains, with the replacement mask"
    );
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
    let child_before = stored_dacl_sddl(&child);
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
    assert_eq!(
        stored_dacl_sddl(&child),
        child_before,
        "a pre-write failure must leave the child DACL's stored SDDL unchanged"
    );
    assert!(
        !acl_has_sid_bytes(&child, &sid),
        "a pre-write failure must never reach the descendant copy"
    );

    sandbox.revoke_filesystem_grants().unwrap();
    assert_eq!(stored_dacl_sddl(&plain), root_before);
    assert_eq!(stored_dacl_sddl(&child), child_before);
    // Descendant propagation is deliberately forward-only: removing our
    // ACE is the cleanup contract, but Windows may keep the descriptor's
    // refreshed inheritance control bits rather than reconstituting the
    // pre-inheritance shape it overwrote on the child.
    assert!(!acl_has_sid_bytes(&child, &sid));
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
    assert_eq!(
        stored_dacl_sddl(&child),
        "D:(A;;FA;;;WD)",
        "fixture must start with only the explicit Everyone full-access ACE"
    );
    let baseline = stored_ace_bytes(&child, None);
    let mut sandbox = AppContainerSandbox::new("inheritable-gap").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox.grant_path(&root, true).unwrap();
    // The grant copy is present. Excluding only that profile's own ACE
    // must reproduce the baseline byte-for-byte and in order: propagation
    // neither resyncs the unrelated inheritable Everyone read nor rewrites
    // the pre-existing explicit full-access ACE.
    assert!(acl_has_sid_bytes(&child, &sid));
    assert_eq!(
        stored_ace_bytes(&child, Some(sandbox.container_sid)),
        baseline,
        "the active child DACL changed beyond the profile ACE itself"
    );
    sandbox.revoke_filesystem_grants().unwrap();
    assert!(!acl_has_sid_bytes(&child, &sid));
    assert_eq!(
        stored_ace_bytes(&child, None),
        baseline,
        "child DACL contents and order must return to their pre-grant baseline"
    );
}

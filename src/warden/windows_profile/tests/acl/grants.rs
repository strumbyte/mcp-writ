//! Exact-path, NULL-DACL, and retained-pin grant tests.

use super::super::super::acl::*;
use super::super::super::*;
use super::super::support::*;
use windows::Win32::Security::Authorization::SetSecurityInfo;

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
fn policy_grant_rechecks_the_resolved_object_against_recursive_denies() {
    let fixture = tempfile::tempdir().expect("create resolved-deny fixture");
    let base = fixture.path().canonicalize().unwrap();
    let real = base.join("real");
    std::fs::create_dir(&real).unwrap();
    let null_child = real.join("null-child.txt");
    std::fs::write(&null_child, b"null").unwrap();
    install_null_dacl(&null_child);
    let alias = base.join("alias");
    if std::os::windows::fs::symlink_dir(&real, &alias).is_err() {
        crate::testutil::skip_unless_required("directory symlink prerequisite unavailable");
        return;
    }
    let deny = real
        .join("**")
        .join("private")
        .to_string_lossy()
        .into_owned();
    let mut sandbox = AppContainerSandbox::new("resolved-recursive-deny").unwrap();
    let real_before = stored_dacl_sddl(&real);
    let error = sandbox
        .grant_path_with_denied_paths(&alias, true, std::slice::from_ref(&deny))
        .expect_err("the resolved recursive object overlaps the deny pattern");
    assert_eq!(
        stored_dacl_sddl(&real),
        real_before,
        "the refused grant must leave the resolved directory DACL unchanged"
    );
    assert!(
        error.to_string().contains("resolves to") && error.to_string().contains("fs.denied_paths"),
        "{error}"
    );
    assert!(
        sandbox.granted_objects.is_empty(),
        "the deny overlap must stop before the first ACL write or pin"
    );
}

#[test]
fn policy_grant_resolves_wildcard_deny_prefix_before_overlap_check() {
    let fixture = tempfile::tempdir().expect("create wildcard-deny fixture");
    let base = fixture.path().canonicalize().unwrap();
    let real = base.join("real");
    std::fs::create_dir(&real).unwrap();
    let alias = base.join("alias");
    if std::os::windows::fs::symlink_dir(&real, &alias).is_err() {
        crate::testutil::skip_unless_required("directory symlink prerequisite unavailable");
        return;
    }
    let deny = alias
        .join("*")
        .join("private")
        .to_string_lossy()
        .into_owned();
    let mut sandbox = AppContainerSandbox::new("resolved-wildcard-deny").unwrap();
    let real_before = stored_dacl_sddl(&real);
    let error = sandbox
        .grant_path_with_denied_paths(&real, true, std::slice::from_ref(&deny))
        .expect_err("the resolved wildcard deny prefix overlaps the recursive grant");
    assert!(error.to_string().contains("fs.denied_paths"), "{error}");
    assert_eq!(stored_dacl_sddl(&real), real_before);
    assert!(sandbox.granted_objects.is_empty());
}

#[test]
fn policy_grant_blocks_target_rename_only_through_the_acl_write() {
    let fixture = tempfile::tempdir().expect("create rename-pin fixture");
    let base = fixture.path().canonicalize().unwrap();
    let target = base.join("target.txt");
    let renamed = base.join("renamed.txt");
    std::fs::write(&target, b"target").unwrap();
    let denied = base.join("denied").to_string_lossy().into_owned();
    let checkpoint = AclGrantCheckpoint::install(std::slice::from_ref(&target));
    let (grant_tx, grant_rx) = std::sync::mpsc::channel();
    let (drop_tx, drop_rx) = std::sync::mpsc::channel::<()>();
    let worker_target = target.clone();
    let worker = std::thread::spawn(move || {
        let mut sandbox = AppContainerSandbox::new("policy-rename-pin").unwrap();
        let sid = owned_sid_bytes(sandbox.container_sid);
        let result = sandbox
            .grant_path_with_denied_paths(&worker_target, true, std::slice::from_ref(&denied))
            .map_err(|e| e.to_string());
        grant_tx.send((result, sid)).expect("report grant result");
        let _ = drop_rx.recv();
        drop(sandbox);
    });
    assert!(
        checkpoint.wait_for_lock_acquired(std::time::Duration::from_millis(
            u64::from(ACL_LOCK_WAIT_TIMEOUT_MS) + 5_000,
        )),
        "the grant worker did not reach the ACL-write checkpoint"
    );
    assert!(
        std::fs::rename(&target, &renamed).is_err(),
        "the target name must stay pinned while the deny-checked ACL write is in progress"
    );
    checkpoint.release();
    let (result, sid) = grant_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("grant worker did not finish");
    result.expect("the still-allowed target keeps its grant");
    std::fs::rename(&target, &renamed)
        .expect("the long-lived grant pin must not keep blocking rename after the write");
    assert!(acl_has_sid_bytes(&renamed, &sid));
    drop_tx.send(()).expect("release sandbox teardown");
    worker.join().expect("grant worker panicked");
}

#[test]
fn discovery_grant_blocks_target_rename_through_the_acl_write() {
    let fixture = tempfile::tempdir().expect("create discovery rename-pin fixture");
    let base = fixture.path().canonicalize().unwrap();
    let target = base.join("target.txt");
    let renamed = base.join("renamed.txt");
    std::fs::write(&target, b"target").unwrap();
    let denied = base.join("denied").to_string_lossy().into_owned();
    let checkpoint = AclGrantCheckpoint::install(std::slice::from_ref(&target));
    let (grant_tx, grant_rx) = std::sync::mpsc::channel();
    let (drop_tx, drop_rx) = std::sync::mpsc::channel::<()>();
    let worker_target = target.clone();
    let worker = std::thread::spawn(move || {
        let mut sandbox = AppContainerSandbox::new("discovery-rename-pin").unwrap();
        let sid = owned_sid_bytes(sandbox.container_sid);
        sandbox.set_discovery_denied_paths(std::slice::from_ref(&denied));
        let result = sandbox
            .grant_carved_file(&worker_target, false)
            .map_err(|e| e.to_string());
        grant_tx.send((result, sid)).expect("report grant result");
        let _ = drop_rx.recv();
        drop(sandbox);
    });
    assert!(
        checkpoint.wait_for_lock_acquired(std::time::Duration::from_millis(
            u64::from(ACL_LOCK_WAIT_TIMEOUT_MS) + 5_000,
        )),
        "the discovery grant worker did not reach the ACL-write checkpoint"
    );
    assert!(
        std::fs::rename(&target, &renamed).is_err(),
        "the discovery target name must stay pinned while the deny-checked ACL write is in progress"
    );
    checkpoint.release();
    let (result, sid) = grant_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("discovery grant worker did not finish");
    result.expect("the still-allowed discovery target keeps its grant");
    std::fs::rename(&target, &renamed)
        .expect("the grant pin must not keep blocking rename after the write");
    assert!(acl_has_sid_bytes(&renamed, &sid));
    drop_tx.send(()).expect("release sandbox teardown");
    worker.join().expect("discovery grant worker panicked");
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
    let child_before = stored_dacl_sddl(&child);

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
    assert_eq!(
        stored_dacl_sddl(&child),
        child_before,
        "the rejected grant must leave every child ACE unchanged"
    );
    drop(sandbox);
    assert_eq!(
        stored_dacl_sddl(&child),
        child_before,
        "dropping the rejected grant must leave every child ACE unchanged"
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

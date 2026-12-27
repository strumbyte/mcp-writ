//! Discovery-grant and recursive-collapse tests for Windows AppContainer launches.

use crate::enforcement::{ControlState, FsAccess, GrantOrigin, GrantSubject};
use crate::policy::Policy;
use crate::testutil::stored_dacl_sddl;
use crate::warden::SpawnOptions;

use super::super::grants::resolve_windows_command_image;
use super::super::spawn::exact_fallback_grant;
use super::super::{WinApply, WinStage, grant_intents, spawn_sandboxed};
use super::require_appcontainer;

fn record_file_identity(scopes: &mut crate::warden::DiscoveryGrants, path: &std::path::Path) {
    let file = std::fs::File::open(path).expect("open scan-identity file fixture");
    let identity = crate::fspriv::file_identity(&file).expect("file scan identity");
    scopes.file_identities.insert(path.to_path_buf(), identity);
}

fn record_directory_identity(scopes: &mut crate::warden::DiscoveryGrants, path: &std::path::Path) {
    let (_pinned, identity) =
        crate::fspriv::open_dir_pinned(path).expect("directory scan identity");
    scopes
        .directory_identities
        .insert(path.to_path_buf(), identity);
}

fn added_aces(before: &str, after: &str) -> Vec<String> {
    fn aces(sddl: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = sddl;
        while let Some(start) = rest.find('(') {
            let tail = &rest[start..];
            let Some(end) = tail.find(')') else {
                break;
            };
            out.push(tail[..=end].to_owned());
            rest = &tail[end + 1..];
        }
        out
    }
    let mut before = aces(before);
    let mut added = Vec::new();
    for ace in aces(after) {
        if let Some(index) = before.iter().position(|old| *old == ace) {
            before.remove(index);
        } else {
            added.push(ace);
        }
    }
    added
}

#[test]
fn exact_fallback_acl_write_success_stays_pending_until_token_check() {
    let path = std::path::PathBuf::from(r"C:\fixture\payload.txt");
    for aborted in [false, true] {
        let grant = exact_fallback_grant(&path, false, &Ok(true), aborted);
        assert_eq!(grant.state, ControlState::Planned, "{grant:?}");
        let reason = grant.reason.as_deref().unwrap_or_default();
        assert!(reason.contains("ACL"), "{reason}");
        assert!(
            !reason.contains("existing permissions verified"),
            "{reason}"
        );
    }
    let existing = exact_fallback_grant(&path, false, &Ok(false), false);
    assert_eq!(existing.state, ControlState::Skipped, "{existing:?}");
    let failed = exact_fallback_grant(&path, false, &Err("write failed".into()), false);
    assert_eq!(failed.state, ControlState::Failed, "{failed:?}");
}

#[test]
fn discovery_grants_the_scanned_image_for_both_program_spellings() {
    let cwd = std::env::current_dir().unwrap();
    let fixture = tempfile::tempdir_in(&cwd).unwrap();
    let image = fixture.path().join("fixture.exe");
    std::fs::write(&image, b"fixture").unwrap();
    let relative = image.strip_prefix(&cwd).unwrap();
    let canonical = image.canonicalize().unwrap();
    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.files.insert(canonical.clone());
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };
    for program in [Some(relative), None] {
        let intents = grant_intents(
            &Policy::default(),
            program,
            relative.to_str().unwrap(),
            &opts,
        );
        assert!(intents.iter().any(|(grant, apply)| matches!(
            &grant.subject,
            GrantSubject::FsPath {
                access: FsAccess::Execute,
                ..
            }
        ) && matches!(apply, Some(WinApply::CarvedFile(path)) if path == &canonical)));
    }
    let unscanned = SpawnOptions {
        discovery_grants: Some(Default::default()),
        ..Default::default()
    };
    let intents = grant_intents(&Policy::default(), Some(relative), "", &unscanned);
    assert!(intents.iter().any(|(_, apply)| matches!(apply, Some(WinApply::GrantPath { path, read_only: true }) if path == relative)));
}

#[test]
fn scanned_launch_image_remains_required_when_missing_during_planning() {
    let fixture = tempfile::tempdir().unwrap();
    let missing = fixture.path().join("missing.exe");
    assert!(!missing.exists());
    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.files.insert(missing.clone());
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };
    let intents = grant_intents(
        &Policy::default(),
        Some(&missing),
        missing.to_str().unwrap(),
        &opts,
    );
    let (grant, apply) = intents
        .iter()
        .find(|(grant, _)| {
            matches!(
                &grant.subject,
                GrantSubject::FsPath {
                    access: FsAccess::Execute,
                    ..
                }
            )
        })
        .expect("scanned launch image keeps an execute intent");
    assert_eq!(grant.state, ControlState::Planned, "{grant:?}");
    assert!(
        matches!(apply, Some(WinApply::CarvedFile(path)) if path == &missing),
        "the scanned image must stay a mandatory carved binding"
    );
}

#[test]
fn discovery_exact_native_images_require_execute_access() {
    let fixture = tempfile::tempdir().unwrap();
    let dll = fixture.path().join("python312.dll");
    std::fs::write(&dll, b"native runtime dependency").unwrap();
    let dll = dll.canonicalize().unwrap();
    let dll_text = dll.to_string_lossy().into_owned();
    let data = fixture.path().join("stdlib.zip");
    std::fs::write(&data, b"data").unwrap();
    let data = data.canonicalize().unwrap();
    let data_text = data.to_string_lossy().into_owned();
    let mut policy = Policy::default();
    policy
        .fs
        .read_only
        .extend([dll_text.clone(), data_text.clone()]);
    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.files.extend([dll, data]);
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };

    let intents = grant_intents(&policy, None, "", &opts);
    let access_for = |name: &str| {
        intents
            .iter()
            .filter_map(|(grant, apply)| match (&grant.subject, apply) {
                (GrantSubject::FsPath { path, access }, Some(WinApply::CarvedFile(_)))
                    if path == name =>
                {
                    Some(*access)
                }
                _ => None,
            })
            .next()
            .unwrap_or_else(|| panic!("missing carved intent for {name}"))
    };
    assert_eq!(access_for(&dll_text), FsAccess::Execute);
    assert_eq!(access_for(&data_text), FsAccess::Read);
}

#[test]
fn collapsed_discovery_directory_uses_the_identity_checked_recursive_grant() {
    let fixture = tempfile::tempdir().unwrap();
    let collapsed = fixture.path().join("tree");
    std::fs::create_dir(&collapsed).unwrap();
    let collapsed = collapsed.canonicalize().unwrap();
    let collapsed_text = collapsed.to_string_lossy().into_owned();
    let mut policy = Policy::default();
    policy.fs.read_only.push(collapsed_text.clone());
    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.collapsed.insert(collapsed.clone());
    // A post-scan disappearance must still reach the identity-checked
    // discovery path — falling through to `path.exists()` would turn the
    // race into a silent missing-path skip instead of a launch refusal.
    std::fs::remove_dir(&collapsed).unwrap();
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };
    let intents = grant_intents(&policy, None, "", &opts);
    assert!(intents.iter().any(|(grant, apply)| {
        matches!(
            &grant.subject,
            GrantSubject::FsPath {
                path,
                access: FsAccess::Read,
            } if path == &collapsed_text
        ) && matches!(apply, Some(WinApply::CollapsedDirectory(path)) if path == &collapsed)
    }));
    assert!(!intents.iter().any(|(_, apply)| {
        matches!(apply, Some(WinApply::GrantPath { path, .. }) if path == &collapsed)
    }));
}

#[test]
fn discovery_resolution_failure_records_the_unresolved_image_and_unreached_intents() {
    if !require_appcontainer() {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let granted = fixture.path().join("data.txt");
    std::fs::write(&granted, b"fixture").unwrap();
    let granted_text = granted.to_string_lossy().into_owned();
    let command = format!(
        "mcp-writ-unresolvable-{}.exe",
        uuid::Uuid::new_v4().simple()
    );
    let mut policy = Policy::default();
    policy.fs.read_only.push(granted_text.clone());
    // A policy path spelled exactly like argv0 must keep its own outcome:
    // it is not the runtime image entry and must never receive the lookup
    // error merely because the strings compare equal.
    policy.fs.read_only.push(command.clone());
    let opts = SpawnOptions {
        discovery_grants: Some(Default::default()),
        ..Default::default()
    };
    let mut grants = Vec::new();
    let err = spawn_sandboxed(&policy, None, &command, &[], &opts, &mut grants)
        .err()
        .expect("an unresolvable discovery image must refuse the launch");
    assert_eq!(err.stage, WinStage::Grants);

    let image = grants.iter().find(|grant| {
        grant.origin == GrantOrigin::Runtime
            && matches!(
                &grant.subject,
                GrantSubject::FsPath { path, access: FsAccess::Read } if path == &command
            )
    });
    let image = image.expect("unresolved image is recorded");
    assert_eq!(image.state, ControlState::Skipped, "{image:?}");
    assert!(
        image
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("could not be resolved"),
        "{image:?}"
    );
    assert_eq!(
        grants
            .iter()
            .filter(|grant| grant.origin == GrantOrigin::Runtime
                && matches!(
                    &grant.subject,
                    GrantSubject::FsPath { path, access: FsAccess::Read } if path == &command
                ))
            .count(),
        1,
        "resolution failure must record exactly one runtime image entry: {grants:?}"
    );
    let policy_same_spelling = grants
        .iter()
        .find(|grant| {
            grant.origin == GrantOrigin::Policy
                && matches!(
                    &grant.subject,
                    GrantSubject::FsPath { path, access: FsAccess::Read } if path == &command
                )
        })
        .expect("same-spelled policy entry remains distinct");
    assert!(
        policy_same_spelling
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("path does not exist")),
        "{policy_same_spelling:?}"
    );

    let unreached = grants.iter().find(|grant| {
        matches!(
            &grant.subject,
            GrantSubject::FsPath { path, access: FsAccess::Read } if path == &granted_text
        )
    });
    let unreached = unreached.expect("policy path intent remains visible");
    assert_eq!(unreached.state, ControlState::Skipped, "{unreached:?}");
    assert!(
        unreached
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("not applied"),
        "{unreached:?}"
    );
}

#[test]
fn bare_discovery_uses_the_application_directory_image() {
    if crate::testutil::run_in_isolated_test_process(
        "warden::windows_sandbox::tests::discovery::bare_discovery_uses_the_application_directory_image",
    ) {
        return;
    }
    if !require_appcontainer() {
        return;
    }
    let current = crate::testutil::current_test_exe();
    let sibling = tempfile::Builder::new()
        .prefix("rf09-image-")
        .suffix(".exe")
        .tempfile_in(current.parent().unwrap())
        .unwrap()
        .into_temp_path();
    let fixture = tempfile::tempdir().unwrap();
    let name = sibling.file_name().unwrap().to_str().unwrap();
    let image = fixture.path().join(name);
    let command = crate::trusted_path::system32_path("cmd.exe").unwrap();
    std::fs::copy(&command, &sibling).unwrap();
    std::fs::write(&image, b"controlled, inert PATH fixture").unwrap();
    let prior = std::env::var_os("PATH").unwrap();
    let path = std::env::join_paths(
        std::iter::once(fixture.path().to_owned()).chain(std::env::split_paths(&prior)),
    )
    .unwrap();
    // SAFETY: this test runs alone in a private Windows test process.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { std::env::set_var("PATH", path) };
    let canonical = sibling.canonicalize().unwrap();
    let selected = resolve_windows_command_image(name).unwrap();
    assert_eq!(selected.selected, sibling.to_path_buf());
    assert_eq!(selected.resolved, canonical);
    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.files.insert(canonical.clone());
    record_file_identity(&mut scopes, &canonical);
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };
    let mut grants = Vec::new();
    let child = spawn_sandboxed(
        &Policy::default(),
        None,
        name,
        &["/d".into(), "/c".into(), "exit 23".into()],
        &opts,
        &mut grants,
    )
    .map_err(|e| e.to_string())
    .unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(23));
    assert!(
        grants
            .iter()
            .any(|grant| grant.origin == GrantOrigin::Runtime
                && matches!(
                    grant.subject,
                    GrantSubject::FsPath {
                        access: FsAccess::Execute,
                        ..
                    }
                )
                && grant.state == ControlState::Verified)
    );
}

#[test]
fn access_check_abort_records_each_carved_grant() {
    if !require_appcontainer() {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let files = ["readable", "denied", "unreached", "written"].map(|name| root.join(name));
    let mut policy = Policy::default();
    let mut scopes = crate::warden::DiscoveryGrants::default();
    for (i, file) in files.iter().enumerate() {
        std::fs::write(file, b"fixture").unwrap();
        if i == 3 {
            // No owner WRITE_DAC deny: the carve ACE write itself succeeds,
            // but the launch-token check either never runs (missing image) or
            // stops at the earlier denial. The grant must remain pending.
            crate::testutil::set_dacl_from_sddl(file, "D:P(A;;FA;;;WD)");
        } else {
            let packages = if i == 1 {
                ""
            } else {
                "(A;;GR;;;AC)(A;;GR;;;S-1-15-2-2)"
            };
            crate::testutil::set_dacl_from_sddl(
                file,
                &format!("D:P(D;;WD;;;OW)(A;;FA;;;WD){packages}"),
            );
        }
        policy.fs.read_only.push(file.to_str().unwrap().into());
        scopes.files.insert(file.clone());
        record_file_identity(&mut scopes, file);
    }
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };
    let cmd = crate::trusted_path::system32_path("cmd.exe").unwrap();
    for (image, expected) in [
        (
            cmd,
            [
                ControlState::Verified,
                ControlState::Failed,
                ControlState::Skipped,
                ControlState::Planned,
            ],
        ),
        (
            root.join("missing.exe"),
            [
                ControlState::Skipped,
                ControlState::Skipped,
                ControlState::Skipped,
                ControlState::Planned,
            ],
        ),
    ] {
        let mut grants = Vec::new();
        assert!(
            spawn_sandboxed(
                &policy,
                Some(&image),
                image.to_str().unwrap(),
                &[],
                &opts,
                &mut grants
            )
            .is_err()
        );
        for (path, expected) in files.iter().zip(expected) {
            let grant = grants.iter().find(|grant| matches!(&grant.subject, GrantSubject::FsPath {path: p, access: FsAccess::Read} if p == path.to_str().unwrap())).unwrap();
            assert_eq!(grant.state, expected, "{grant:?}");
            let reason = grant.reason.as_ref().unwrap();
            match expected {
                ControlState::Skipped => assert!(
                    reason.contains("require the suspended-token access check"),
                    "{reason}"
                ),
                ControlState::Failed => {
                    assert!(reason.contains(path.to_str().unwrap()), "{reason}")
                }
                ControlState::Planned => {
                    assert!(reason.contains("ACL grant written"), "{reason}")
                }
                _ => {}
            }
        }
    }
}

/// Enough grants for several checking threads: the report still ends at the
/// first failure in grant order.
#[test]
fn access_check_shared_by_threads_reports_up_to_the_first_failure() {
    if !require_appcontainer() {
        return;
    }
    const FILES: usize = 400;
    const DENIED: [usize; 2] = [150, 390];
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let files: Vec<_> = (0..FILES).map(|i| root.join(format!("f{i:03}"))).collect();
    let mut policy = Policy::default();
    let mut scopes = crate::warden::DiscoveryGrants::default();
    for (i, file) in files.iter().enumerate() {
        std::fs::write(file, b"fixture").unwrap();
        let packages = if DENIED.contains(&i) {
            ""
        } else {
            "(A;;GR;;;AC)(A;;GR;;;S-1-15-2-2)"
        };
        crate::testutil::set_dacl_from_sddl(
            file,
            &format!("D:P(D;;WD;;;OW)(A;;FA;;;WD){packages}"),
        );
        policy.fs.read_only.push(file.to_str().unwrap().into());
        scopes.files.insert(file.clone());
        record_file_identity(&mut scopes, file);
    }
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };
    let cmd = crate::trusted_path::system32_path("cmd.exe").unwrap();
    let mut grants = Vec::new();
    let error = spawn_sandboxed(
        &policy,
        Some(&cmd),
        cmd.to_str().unwrap(),
        &[],
        &opts,
        &mut grants,
    )
    .err()
    .expect("a denied file must stop the launch");
    assert!(error.to_string().contains("f150"), "{error}");
    for (i, path) in files.iter().enumerate() {
        let grant = grants
            .iter()
            .find(|grant| {
                matches!(&grant.subject, GrantSubject::FsPath { path: p, access: FsAccess::Read }
                    if p == path.to_str().unwrap())
            })
            .unwrap();
        let expected = match i.cmp(&DENIED[0]) {
            std::cmp::Ordering::Less => ControlState::Verified,
            std::cmp::Ordering::Equal => ControlState::Failed,
            std::cmp::Ordering::Greater => ControlState::Skipped,
        };
        assert_eq!(grant.state, expected, "{grant:?}");
    }
}

#[test]
fn collapsed_preflight_failure_falls_back_to_scan_time_exact_grants() {
    if !require_appcontainer() {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let protected = root.join("protected");
    std::fs::create_dir(&protected).unwrap();
    let payload = protected.join("payload.txt");
    std::fs::write(&payload, b"exact fallback").unwrap();
    let python_dll = protected.join("python312.dll");
    std::fs::write(&python_dll, b"native dependency fixture").unwrap();
    crate::testutil::set_dacl_from_sddl(&protected, "D:P(A;OICI;FA;;;WD)");

    let (_pinned, identity) = crate::fspriv::open_dir_pinned(&root).unwrap();
    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.collapsed.insert(root.clone());
    scopes.collapsed_exact.insert(
        root.clone(),
        (
            vec![payload.clone(), python_dll.clone()],
            vec![root.clone(), protected.clone()],
        ),
    );
    scopes.collapsed_identities.insert(root.clone(), identity);
    record_directory_identity(&mut scopes, &root);
    record_directory_identity(&mut scopes, &protected);
    record_file_identity(&mut scopes, &payload);
    record_file_identity(&mut scopes, &python_dll);
    let mut policy = Policy::default();
    policy
        .fs
        .read_only
        .push(root.to_string_lossy().into_owned());
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };
    let cmd = crate::trusted_path::system32_path("cmd.exe").unwrap();
    let dll_dacl_before = stored_dacl_sddl(&python_dll);
    let mut grants = Vec::new();
    let child = spawn_sandboxed(
        &policy,
        Some(&cmd),
        cmd.to_str().unwrap(),
        &["/d".into(), "/c".into(), "exit 0".into()],
        &opts,
        &mut grants,
    )
    .map_err(|e| e.to_string())
    .unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(0));

    let recursive = grants
        .iter()
        .find(|grant| {
            matches!(
                &grant.subject,
                GrantSubject::FsPath { path, access: FsAccess::Read }
                    if path == &root.to_string_lossy()
            )
        })
        .expect("collapsed recursive report entry");
    assert_eq!(recursive.state, ControlState::Skipped, "{recursive:?}");
    assert!(
        recursive
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("exact grants")),
        "{recursive:?}"
    );
    for (path, access) in [
        (&payload, FsAccess::Read),
        (&python_dll, FsAccess::Execute),
        (&protected, FsAccess::Traverse),
        (&root, FsAccess::Traverse),
    ] {
        assert!(
            grants.iter().any(|grant| matches!(
                &grant.subject,
                GrantSubject::FsPath { path: p, access: a }
                    if p == &path.to_string_lossy() && *a == access
            ) && grant
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("fallback"))),
            "missing exact fallback report for {}: {grants:?}",
            path.display()
        );
    }
    let dll_fallback = grants
        .iter()
        .find(|grant| {
            matches!(
                &grant.subject,
                GrantSubject::FsPath { path: p, access: FsAccess::Execute }
                    if p == &python_dll.to_string_lossy()
            )
        })
        .expect("python312.dll exact fallback report");
    assert_eq!(
        dll_fallback.state,
        ControlState::Verified,
        "{dll_fallback:?}"
    );
    assert!(
        dll_fallback
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("existing permissions verified")),
        "{dll_fallback:?}"
    );
    let dll_dacl_after = stored_dacl_sddl(&python_dll);
    let new_aces = added_aces(&dll_dacl_before, &dll_dacl_after);
    assert!(
        new_aces.iter().any(|ace| {
            ace.starts_with("(A;;")
                && ace.split(';').nth(2).is_some_and(|rights| {
                    if let Some(hex) = rights.strip_prefix("0x") {
                        u32::from_str_radix(hex, 16)
                            .is_ok_and(|mask| mask & (0x2000_0000 | 0x20) != 0)
                    } else {
                        rights.contains('X') || rights == "FA"
                    }
                })
        }),
        "the live DLL DACL must gain an execute-enabled allow ACE: before={dll_dacl_before} after={dll_dacl_after}"
    );
}

#[test]
fn collapsed_prewrite_failure_after_preflight_falls_back_to_exact_grants() {
    if !require_appcontainer() {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let protected = root.join("protected");
    std::fs::create_dir(&protected).unwrap();
    let payload = protected.join("payload.txt");
    std::fs::write(&payload, b"exact fallback").unwrap();

    let (_pinned, identity) = crate::fspriv::open_dir_pinned(&root).unwrap();
    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.collapsed.insert(root.clone());
    scopes.collapsed_exact.insert(
        root.clone(),
        (vec![payload.clone()], vec![root.clone(), protected.clone()]),
    );
    scopes.collapsed_identities.insert(root.clone(), identity);
    record_directory_identity(&mut scopes, &root);
    record_directory_identity(&mut scopes, &protected);
    record_file_identity(&mut scopes, &payload);
    let mut policy = Policy::default();
    policy
        .fs
        .read_only
        .push(root.to_string_lossy().into_owned());
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };
    let hook_path = protected.clone();
    crate::warden::windows_profile::set_collapsed_grant_prewrite_hook(Some(Box::new(move || {
        crate::testutil::set_dacl_from_sddl(&hook_path, "D:P(A;OICI;FA;;;WD)");
    })));
    let cmd = crate::trusted_path::system32_path("cmd.exe").unwrap();
    let mut grants = Vec::new();
    let spawned = spawn_sandboxed(
        &policy,
        Some(&cmd),
        cmd.to_str().unwrap(),
        &["/d".into(), "/c".into(), "exit 0".into()],
        &opts,
        &mut grants,
    );
    crate::warden::windows_profile::set_collapsed_grant_prewrite_hook(None);
    let child = spawned
        .map_err(|e| e.to_string())
        .expect("a pre-write recursive failure may use the scan-time exact grants");
    assert_eq!(child.wait().unwrap().code(), Some(0));
    assert!(
        grants.iter().any(|grant| {
            matches!(
                &grant.subject,
                GrantSubject::FsPath { path, access: FsAccess::Read }
                    if path == &payload.to_string_lossy()
            ) && grant
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("fallback"))
        }),
        "missing exact file fallback after the pre-write recursive failure: {grants:?}"
    );
}

#[test]
fn discovery_unscanned_launch_image_is_not_granted_or_bound() {
    let fixture = tempfile::tempdir().unwrap();
    let image = fixture.path().join("server.exe");
    std::fs::write(&image, b"fixture").unwrap();
    let image = image.canonicalize().unwrap();
    for boundary in [
        image.clone(),
        image.parent().expect("image parent").to_path_buf(),
    ] {
        let mut scopes = crate::warden::DiscoveryGrants::default();
        scopes.unscanned.insert(boundary);
        let opts = SpawnOptions {
            discovery_grants: Some(scopes),
            ..Default::default()
        };
        let intents = grant_intents(
            &Policy::default(),
            Some(&image),
            image.to_str().unwrap(),
            &opts,
        );
        let image_intents: Vec<_> = intents
            .iter()
            .filter(|(grant, _)| {
                matches!(
                    &grant.subject,
                    GrantSubject::FsPath { path, access: FsAccess::Read | FsAccess::Execute }
                        if path == &image.to_string_lossy()
                )
            })
            .collect();
        assert_eq!(image_intents.len(), 1);
        let (grant, apply) = image_intents[0];
        assert_eq!(grant.state, ControlState::Skipped, "{grant:?}");
        assert!(
            grant
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("unscanned launch image")),
            "{grant:?}"
        );
        assert!(apply.is_none(), "{grant:?}");
    }
}

#[test]
fn scanned_launch_image_beneath_unscanned_overlap_uses_exact_evidence() {
    let fixture = tempfile::tempdir().unwrap();
    let image = fixture.path().join("server.exe");
    std::fs::write(&image, b"fixture").unwrap();
    let image = image.canonicalize().unwrap();
    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes
        .unscanned
        .insert(image.parent().unwrap().to_path_buf());
    scopes.files.insert(image.clone());
    record_file_identity(&mut scopes, &image);
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };

    let intents = grant_intents(
        &Policy::default(),
        Some(&image),
        image.to_str().unwrap(),
        &opts,
    );
    let image_intents: Vec<_> = intents
        .iter()
        .filter(|(grant, _)| {
            matches!(
                &grant.subject,
                GrantSubject::FsPath { path, access: FsAccess::Read | FsAccess::Execute }
                    if path == &image.to_string_lossy()
            )
        })
        .collect();
    assert_eq!(image_intents.len(), 1);
    let (grant, apply) = image_intents[0];
    assert_eq!(grant.state, ControlState::Planned, "{grant:?}");
    assert!(
        matches!(
            &grant.subject,
            GrantSubject::FsPath {
                access: FsAccess::Execute,
                ..
            }
        ),
        "{grant:?}"
    );
    assert!(
        matches!(apply, Some(WinApply::CarvedFile(path)) if path == &image),
        "exact overlap evidence must keep the mandatory carved-image binding: {grant:?}"
    );
}

#[test]
fn unbound_image_beneath_scan_boundary_stays_ungranted() {
    let fixture = tempfile::tempdir().unwrap();
    let image = fixture.path().join("server.exe");
    let sibling = fixture.path().join("sibling.exe");
    std::fs::write(&image, b"image").unwrap();
    std::fs::write(&sibling, b"sibling").unwrap();
    let image = image.canonicalize().unwrap();
    let sibling = sibling.canonicalize().unwrap();
    for use_ungrantable in [false, true] {
        let mut scopes = crate::warden::DiscoveryGrants::default();
        let boundary = image.parent().unwrap().to_path_buf();
        if use_ungrantable {
            scopes.ungrantable.insert(boundary);
        } else {
            scopes.unscanned.insert(boundary);
        }
        scopes.files.insert(sibling.clone());
        let opts = SpawnOptions {
            discovery_grants: Some(scopes),
            ..Default::default()
        };
        let intents = grant_intents(
            &Policy::default(),
            Some(&image),
            image.to_str().unwrap(),
            &opts,
        );
        let (grant, apply) = intents
            .iter()
            .find(|(grant, _)| {
                matches!(
                    &grant.subject,
                    GrantSubject::FsPath { path, access: FsAccess::Read | FsAccess::Execute }
                        if path == &image.to_string_lossy()
                )
            })
            .expect("launch image report entry");
        assert_eq!(grant.state, ControlState::Skipped, "{grant:?}");
        assert!(apply.is_none(), "{grant:?}");
    }
}

#[test]
fn carved_image_under_unscanned_ancestor_is_independently_verified() {
    if !require_appcontainer() {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let blocked = root.join("blocked");
    std::fs::create_dir(&blocked).unwrap();
    let cmd = crate::trusted_path::system32_path("cmd.exe").unwrap();
    let image = blocked.join("cmd-copy.exe");
    std::fs::copy(&cmd, &image).unwrap();
    crate::testutil::set_dacl_from_sddl(&blocked, "D:P(D;;WD;;;OW)(A;;0x120080;;;WD)");
    crate::testutil::set_dacl_from_sddl(&image, "D:P(D;;WD;;;OW)(A;;FA;;;WD)(A;;GRGX;;;AC)");

    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.files.insert(image.clone());
    scopes.unscanned.insert(blocked.clone());
    record_file_identity(&mut scopes, &image);
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };
    let mut grants = Vec::new();
    let child = spawn_sandboxed(
        &Policy::default(),
        Some(&image),
        image.to_str().unwrap(),
        &["/d".into(), "/c".into(), "exit 0".into()],
        &opts,
        &mut grants,
    )
    .map_err(|e| e.to_string())
    .unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(0));

    let image_grant = grants
        .iter()
        .find(|grant| {
            matches!(
                &grant.subject,
                GrantSubject::FsPath { path, access: FsAccess::Execute }
                    if path == &image.to_string_lossy()
            )
        })
        .expect("carved image report entry");
    assert_eq!(image_grant.state, ControlState::Verified, "{image_grant:?}");
    assert!(
        image_grant
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("existing permissions verified")),
        "{image_grant:?}"
    );
}

#[test]
fn ungrantable_launch_image_requires_exact_scan_evidence() {
    let fixture = tempfile::tempdir().unwrap();
    let image = fixture.path().join("server.exe");
    std::fs::write(&image, b"fixture").unwrap();
    let image = image.canonicalize().unwrap();

    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.ungrantable.insert(image.clone());
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };
    let intents = grant_intents(
        &Policy::default(),
        Some(&image),
        image.to_str().unwrap(),
        &opts,
    );
    assert!(intents.iter().any(|(grant, apply)| {
        matches!(
            &grant.subject,
            GrantSubject::FsPath { path, access: FsAccess::Read }
                if path == &image.to_string_lossy()
        ) && grant.state == ControlState::Skipped
            && apply.is_none()
    }));

    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes
        .ungrantable
        .insert(image.parent().unwrap().to_path_buf());
    scopes.ungrantable.insert(image.clone());
    scopes.files.insert(image.clone());
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };
    let intents = grant_intents(
        &Policy::default(),
        Some(&image),
        image.to_str().unwrap(),
        &opts,
    );
    assert!(intents.iter().any(|(grant, apply)| {
        matches!(
            &grant.subject,
            GrantSubject::FsPath { path, access: FsAccess::Execute }
                if path == &image.to_string_lossy()
        ) && matches!(apply, Some(WinApply::CarvedFile(path)) if path == &image)
    }));
}

#[test]
fn carved_image_under_ungrantable_ancestor_is_independently_verified() {
    if !require_appcontainer() {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let blocked = root.join("blocked");
    std::fs::create_dir(&blocked).unwrap();
    let cmd = crate::trusted_path::system32_path("cmd.exe").unwrap();
    let image = blocked.join("cmd-copy.exe");
    std::fs::copy(&cmd, &image).unwrap();
    // The ancestor is enumerable and host-accessible but neither package-
    // readable nor host-WRITE_DAC writable. The exact child carries both
    // halves of existing access, so its own launch-token open is the
    // authority; the best-effort Traverse ACE on the ancestor cannot be
    // written and must not decide the launch by itself.
    crate::testutil::set_dacl_from_sddl(&blocked, "D:P(D;;WD;;;OW)(A;;FA;;;WD)");
    crate::testutil::set_dacl_from_sddl(&image, "D:P(D;;WD;;;OW)(A;;FA;;;WD)(A;;GRGX;;;AC)");

    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.files.insert(image.clone());
    scopes.ungrantable.insert(blocked.clone());
    record_file_identity(&mut scopes, &image);
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };
    let mut grants = Vec::new();
    let child = spawn_sandboxed(
        &Policy::default(),
        Some(&image),
        image.to_str().unwrap(),
        &["/d".into(), "/c".into(), "exit 0".into()],
        &opts,
        &mut grants,
    )
    .map_err(|e| e.to_string())
    .unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(0));

    let image_grant = grants
        .iter()
        .find(|grant| {
            matches!(
                &grant.subject,
                GrantSubject::FsPath { path, access: FsAccess::Execute }
                    if path == &image.to_string_lossy()
            )
        })
        .expect("carved image report entry");
    assert_eq!(image_grant.state, ControlState::Verified, "{image_grant:?}");
    assert!(
        image_grant
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("existing permissions verified")),
        "{image_grant:?}"
    );
    assert!(
        grants.iter().any(|grant| {
            matches!(
                &grant.subject,
                GrantSubject::FsPath { path, access: FsAccess::Traverse }
                    if path == &blocked.to_string_lossy()
            ) && grant.state == ControlState::Failed
        }),
        "the unwritable ancestor Traverse intent should remain a best-effort failure: {grants:?}"
    );
}

#[test]
fn foreign_package_family_deny_is_checked_with_existing_launch_token_access() {
    if crate::testutil::run_in_isolated_test_process_with_env(
        "warden::windows_sandbox::tests::discovery::foreign_package_family_deny_is_checked_with_existing_launch_token_access",
        &[("MCP_WRIT_WINDOWS_LPAC", std::ffi::OsStr::new("0"))],
    ) {
        return;
    }
    if !require_appcontainer() {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let cmd = crate::trusted_path::system32_path("cmd.exe").unwrap();
    let image_plain = fixture.path().join("cmd-copy.exe");
    std::fs::copy(&cmd, &image_plain).unwrap();
    let foreign_package_sid =
        "S-1-15-2-3624051433-2125753784-1421327430-1801930383-2724848160-1098775576-1666854775";
    crate::testutil::set_dacl_from_sddl(
        &image_plain,
        &format!("D:P(D;;WD;;;OW)(D;;GRGX;;;{foreign_package_sid})(A;;FA;;;WD)(A;;GRGX;;;AC)"),
    );
    let image = image_plain.canonicalize().unwrap();
    {
        use std::os::windows::fs::OpenOptionsExt;

        const READ_CONTROL: u32 = 0x0002_0000;
        const WRITE_DAC: u32 = 0x0004_0000;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        assert!(
            std::fs::OpenOptions::new()
                .access_mode(READ_CONTROL | WRITE_DAC)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(&image)
                .is_err(),
            "the fixture must exercise the WRITE_DAC-free existing-access path"
        );
    }
    let before = stored_dacl_sddl(&image);
    assert!(
        before.contains(foreign_package_sid),
        "the fixture DACL must carry the foreign package deny: {before}"
    );
    {
        use windows::Win32::Storage::FileSystem::{FILE_GENERIC_EXECUTE, FILE_GENERIC_READ};

        let scan_file = std::fs::File::open(&image).unwrap();
        let required = FILE_GENERIC_READ.0 | FILE_GENERIC_EXECUTE.0;
        let rights =
            crate::fspriv::handle_all_application_packages_rights_by_deny_scope(&scan_file)
                .unwrap();
        let conservative = rights.all_package_authority;
        assert_ne!(
            conservative & required,
            required,
            "the conservative scan must treat the foreign package deny as a blocker: {conservative:#x}"
        );
        let exact_only = rights.exact_package_only;
        assert_eq!(
            exact_only & required,
            required,
            "the selected-image exception must leave package read/execute for token verification: {exact_only:#x}"
        );
    }

    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.files.insert(image.clone());
    scopes.ungrantable.insert(image.clone());
    record_file_identity(&mut scopes, &image);
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };
    let mut grants = Vec::new();
    let child = spawn_sandboxed(
        &Policy::default(),
        Some(&image),
        image.to_str().unwrap(),
        &["/d".into(), "/c".into(), "exit 0".into()],
        &opts,
        &mut grants,
    )
    .map_err(|e| e.to_string())
    .unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(0));
    assert_eq!(
        stored_dacl_sddl(&image),
        before,
        "the unrelated foreign-package deny must not force an ACL mutation"
    );

    let image_grant = grants
        .iter()
        .find(|grant| {
            matches!(
                &grant.subject,
                GrantSubject::FsPath { path, access: FsAccess::Execute }
                    if path == &image.to_string_lossy()
            )
        })
        .expect("carved image report entry");
    assert_eq!(image_grant.state, ControlState::Verified, "{image_grant:?}");
    assert!(
        image_grant.reason.as_deref().is_some_and(|r| {
            r.contains("ACL grant was not written") && r.contains("existing permissions verified")
        }),
        "the image must pass by launch-token verification rather than an ACL write: {image_grant:?}"
    );
}

#[test]
fn collapsed_tree_image_still_uses_the_exact_bound_carved_file() {
    let cwd = std::env::current_dir().unwrap();
    let fixture = tempfile::tempdir_in(&cwd).unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let spelled_image = fixture.path().join("server.exe");
    std::fs::write(&spelled_image, b"fixture").unwrap();
    let relative = spelled_image.strip_prefix(&cwd).unwrap().to_path_buf();
    let image = spelled_image.canonicalize().unwrap();
    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.collapsed.insert(root.clone());
    scopes
        .collapsed_exact
        .insert(root, (vec![image.clone()], Vec::new()));
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };
    for program in [relative.as_path(), image.as_path()] {
        let intents = grant_intents(
            &Policy::default(),
            Some(program),
            program.to_str().unwrap(),
            &opts,
        );
        assert!(intents.iter().any(|(grant, apply)| matches!(
            &grant.subject,
            GrantSubject::FsPath {
                access: FsAccess::Execute,
                ..
            }
        ) && matches!(apply, Some(WinApply::CarvedFile(path)) if path == &image)));
    }
}

#[test]
fn collapsed_exact_fallback_refuses_a_replaced_root() {
    if !require_appcontainer() {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let nested = root.join("nested");
    std::fs::create_dir(&nested).unwrap();
    std::fs::write(nested.join("payload.txt"), b"recursive").unwrap();
    let identity = {
        let (pinned, identity) = crate::fspriv::open_dir_pinned(&root).unwrap();
        drop(pinned);
        identity
    };
    std::fs::remove_dir_all(&root).unwrap();
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(nested.join("payload.txt"), b"replacement").unwrap();

    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.collapsed.insert(root.clone());
    scopes.collapsed_exact.insert(
        root.clone(),
        (vec![nested.join("payload.txt")], vec![root.clone(), nested]),
    );
    scopes.collapsed_identities.insert(root.clone(), identity);
    let mut policy = Policy::default();
    policy
        .fs
        .read_only
        .push(root.to_string_lossy().into_owned());
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };
    let cmd = crate::trusted_path::system32_path("cmd.exe").unwrap();
    let mut grants = Vec::new();
    let err = spawn_sandboxed(
        &policy,
        Some(&cmd),
        cmd.to_str().unwrap(),
        &["/d".into(), "/c".into(), "exit 0".into()],
        &opts,
        &mut grants,
    )
    .err()
    .expect("a replaced collapsed root must not use pathname exact fallback");
    assert!(
        err.to_string().contains("object changed since discovery"),
        "{err}"
    );
}

#[test]
fn collapsed_exact_fallback_refuses_a_replaced_child_directory() {
    if !require_appcontainer() {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let nested = root.join("nested");
    std::fs::create_dir(&nested).unwrap();
    let payload = root.join("payload.txt");
    std::fs::write(&payload, b"recursive").unwrap();
    let protected = root.join("protected");
    std::fs::create_dir(&protected).unwrap();
    crate::testutil::set_dacl_from_sddl(&protected, "D:P(A;OICI;FA;;;WD)");

    let (_pinned, root_identity) = crate::fspriv::open_dir_pinned(&root).unwrap();
    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.collapsed.insert(root.clone());
    scopes.collapsed_exact.insert(
        root.clone(),
        (
            vec![payload.clone()],
            vec![root.clone(), nested.clone(), protected.clone()],
        ),
    );
    scopes
        .collapsed_identities
        .insert(root.clone(), root_identity);
    record_directory_identity(&mut scopes, &root);
    record_directory_identity(&mut scopes, &nested);
    record_directory_identity(&mut scopes, &protected);
    record_file_identity(&mut scopes, &payload);

    std::fs::remove_dir_all(&nested).unwrap();
    std::fs::create_dir(&nested).unwrap();

    let mut policy = Policy::default();
    policy
        .fs
        .read_only
        .push(root.to_string_lossy().into_owned());
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };
    let cmd = crate::trusted_path::system32_path("cmd.exe").unwrap();
    let mut grants = Vec::new();
    let err = spawn_sandboxed(
        &policy,
        Some(&cmd),
        cmd.to_str().unwrap(),
        &["/d".into(), "/c".into(), "exit 0".into()],
        &opts,
        &mut grants,
    )
    .err()
    .expect("a replaced exact fallback directory must refuse the launch");
    assert!(
        err.to_string().contains("object changed since discovery"),
        "{err}"
    );
    assert!(
        grants
            .iter()
            .any(|grant| grant.state == ControlState::Failed
                && matches!(
                    &grant.subject,
                    GrantSubject::FsPath {
                        path,
                        access: FsAccess::Traverse,
                    } if path == &nested.to_string_lossy()
                )),
        "the failed Traverse entry must name the replaced nested directory: {grants:?}"
    );
    assert_eq!(
        std::fs::read(&payload).unwrap(),
        b"recursive",
        "the scanned payload outside the empty nested directory must remain unchanged"
    );
}

#[test]
fn collapsed_recursive_grant_is_verified_by_the_suspended_token_check() {
    if !require_appcontainer() {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    // Pin the fixture's inheritance shape instead of inheriting the host
    // temp tree's: descendants must be auto-inherited for the recursive
    // grant preflight, and a data-drive temp root whose DACL never went
    // through automatic inheritance would otherwise force the exact-grant
    // fallback this test exists to stay off. `WD` does not cover an
    // AppContainer token, so the suspended-token check still proves the
    // propagated container ACE.
    crate::testutil::set_dacl_from_sddl(&root, "D:P(A;OICI;FA;;;WD)");
    let nested = root.join("nested");
    std::fs::create_dir(&nested).unwrap();
    std::fs::write(nested.join("payload.txt"), b"recursive").unwrap();

    let (_pinned, identity) = crate::fspriv::open_dir_pinned(&root).unwrap();
    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.collapsed.insert(root.clone());
    let payload = nested.join("payload.txt");
    scopes.collapsed_exact.insert(
        root.clone(),
        (vec![payload.clone()], vec![root.clone(), nested.clone()]),
    );
    scopes.collapsed_identities.insert(root.clone(), identity);
    record_directory_identity(&mut scopes, &root);
    record_directory_identity(&mut scopes, &nested);
    record_file_identity(&mut scopes, &payload);
    let mut policy = Policy::default();
    policy
        .fs
        .read_only
        .push(root.to_string_lossy().into_owned());
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };
    let cmd = crate::trusted_path::system32_path("cmd.exe").unwrap();
    let late_dir = root.join("late-created");
    let hook_dir = late_dir.clone();
    crate::warden::windows_profile::set_late_collapsed_reconciliation_hook(Some(Box::new(
        move || {
            std::fs::create_dir(&hook_dir).unwrap();
            std::fs::write(hook_dir.join("late.dll"), b"native").unwrap();
            std::fs::write(hook_dir.join("late.txt"), b"data").unwrap();
        },
    )));
    let mut grants = Vec::new();
    let spawned = spawn_sandboxed(
        &policy,
        Some(&cmd),
        cmd.to_str().unwrap(),
        &["/d".into(), "/c".into(), "exit 0".into()],
        &opts,
        &mut grants,
    );
    crate::warden::windows_profile::set_late_collapsed_reconciliation_hook(None);
    let child = spawned.map_err(|e| e.to_string()).unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(0));
    let recursive = grants
        .iter()
        .find(|grant| {
            matches!(
                &grant.subject,
                GrantSubject::FsPath { path, access: FsAccess::Read }
                    if path == &root.to_string_lossy()
            )
        })
        .expect("collapsed recursive report entry");
    assert_eq!(recursive.state, ControlState::Verified, "{recursive:?}");
    assert!(
        recursive
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("recursive access verified")),
        "{recursive:?}"
    );
    let ace_has_execute = |ace: &str| {
        ace.split(';').nth(2).is_some_and(|rights| {
            if let Some(hex) = rights.strip_prefix("0x") {
                u32::from_str_radix(hex, 16).is_ok_and(|mask| mask & (0x2000_0000 | 0x20) != 0)
            } else {
                rights.contains('X') || rights == "FA"
            }
        })
    };
    let profile_aces = |sddl: &str| {
        added_aces("", sddl)
            .into_iter()
            .filter(|ace| ace.contains("S-1-15-2-"))
            .collect::<Vec<_>>()
    };
    let late_dll = stored_dacl_sddl(&late_dir.join("late.dll"));
    assert!(
        profile_aces(&late_dll)
            .iter()
            .any(|ace| ace_has_execute(ace)),
        "late native image must receive an object-local execute grant: {late_dll}"
    );
    let ace_has_read = |ace: &str| {
        ace.split(';').nth(2).is_some_and(|rights| {
            if let Some(hex) = rights.strip_prefix("0x") {
                u32::from_str_radix(hex, 16).is_ok_and(|mask| mask & (0x8000_0000 | 0x1) != 0)
            } else {
                rights.contains('R') || rights == "FA"
            }
        })
    };
    let late_data = stored_dacl_sddl(&late_dir.join("late.txt"));
    assert!(
        profile_aces(&late_data).iter().any(|ace| ace_has_read(ace)),
        "late data file must receive an effective read grant: {late_data}"
    );
    assert!(
        !profile_aces(&late_data)
            .iter()
            .any(|ace| ace_has_execute(ace)),
        "late data file must remain non-executable: {late_data}"
    );
}

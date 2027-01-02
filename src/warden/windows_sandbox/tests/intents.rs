//! Policy-refusal and grant-intent tests for Windows AppContainer launches.

use crate::enforcement::{ControlState, GrantSubject};
use crate::policy::{TransportType, default_policy};
use crate::warden::SpawnOptions;

use super::super::grants::{grant_intents_for_spawn, grant_intents_for_spawn_with_selected};
use super::super::{grant_intents, spawn_sandboxed};
use super::require_appcontainer;

#[test]
fn approved_literal_uses_canonical_target_and_glob_stays_unexpanded() {
    let fixture = tempfile::tempdir().unwrap();
    let mut policy = default_policy();
    let literal = fixture.path().to_str().unwrap().to_owned();
    let glob = fixture.path().join("**").to_str().unwrap().to_owned();
    policy.fs.read_write = vec![literal.clone(), glob.clone()];
    policy.grant_bindings = crate::policy::grant_binding::GrantBindings::capture(&policy).unwrap();
    let intents = grant_intents(&policy, None, "", &SpawnOptions::default());
    let canonical = fixture.path().canonicalize().unwrap();
    assert!(intents.iter().any(|(grant, apply)| {
        matches!(&grant.subject, GrantSubject::FsPath {path, ..} if path == &literal)
            && matches!(apply, Some(super::super::WinApply::GrantPath {path, read_only: false}) if path == &canonical)
    }));
    assert!(intents.iter().any(|(grant, apply)| {
        matches!(&grant.subject, GrantSubject::FsPath {path, ..} if path == &glob)
            && grant.state == ControlState::Skipped
            && apply.is_none()
    }));
}

#[test]
fn changed_approved_grant_aborts_before_profile_or_acl_setup() {
    let fixture = tempfile::tempdir().unwrap();
    let path = fixture.path().join("data");
    std::fs::create_dir(&path).unwrap();
    let mut policy = default_policy();
    policy.fs.read_write.push(path.to_str().unwrap().into());
    policy.grant_bindings = crate::policy::grant_binding::GrantBindings::capture(&policy).unwrap();
    std::fs::rename(&path, fixture.path().join("old")).unwrap();
    std::fs::create_dir(&path).unwrap();
    let mut grants = Vec::new();
    let Err(err) = spawn_sandboxed(
        &policy,
        None,
        "cmd.exe",
        &[],
        &SpawnOptions::default(),
        &mut grants,
    ) else {
        panic!("replaced policy grant must not launch");
    };
    assert_eq!(err.stage, super::super::WinStage::PolicyCheck);
    assert!(
        err.source.to_string().contains("changed after approval"),
        "{}",
        err.source
    );
    assert!(grants.is_empty());
}

struct RestoreTestEnv(&'static str, Option<std::ffi::OsString>);
impl Drop for RestoreTestEnv {
    fn drop(&mut self) {
        // Safety: the process-env guard in LpacTestEnv outlives this restore
        // field, so no concurrent test observes the temporary LPAC value.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            match &self.1 {
                Some(value) => std::env::set_var(self.0, value),
                None => std::env::remove_var(self.0),
            }
        }
    }
}

pub(super) struct LpacTestEnv {
    _restore: RestoreTestEnv,
    _guard: std::sync::MutexGuard<'static, ()>,
}

pub(super) fn enable_lpac_for_test() -> LpacTestEnv {
    let guard = crate::warden::env::lock_process_env();
    let original = std::env::var_os("MCP_WRIT_WINDOWS_LPAC");
    // Safety: serialized by the process-env guard returned in LpacTestEnv.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::set_var("MCP_WRIT_WINDOWS_LPAC", "1");
    }
    LpacTestEnv {
        _restore: RestoreTestEnv("MCP_WRIT_WINDOWS_LPAC", original),
        _guard: guard,
    }
}

#[test]
fn open_egress_without_inbound_listen_is_rejected_before_profile_creation() {
    let mut policy = default_policy();
    policy.network.outbound.deny_all_others = false;
    policy.network.inbound.allow_listen = false;
    let mut grants = Vec::new();
    let err = match spawn_sandboxed(
        &policy,
        None,
        "cmd.exe",
        &["/c".into(), "exit".into(), "0".into()],
        &SpawnOptions::default(),
        &mut grants,
    ) {
        Ok(_) => panic!("unrestricted egress without inbound listen must not launch"),
        Err(err) => err,
    };
    assert_eq!(
        err.stage,
        crate::warden::windows_sandbox::WinStage::PolicyCheck
    );
    assert!(
        err.source
            .to_string()
            .contains("privateNetworkClientServer is bidirectional"),
        "{}",
        err.source
    );
}

#[test]
fn capabilityless_inbound_listen_is_rejected_before_profile_creation() {
    let mut policy = default_policy();
    assert!(policy.network.outbound.deny_all_others);
    policy.network.inbound.allow_listen = true;
    let mut grants = Vec::new();
    let err = match spawn_sandboxed(
        &policy,
        None,
        "cmd.exe",
        &["/c".into(), "exit".into(), "0".into()],
        &SpawnOptions::default(),
        &mut grants,
    ) {
        Ok(_) => panic!("capability-less inbound listen must not launch unverified"),
        Err(err) => err,
    };
    assert_eq!(
        err.stage,
        crate::warden::windows_sandbox::WinStage::PolicyCheck
    );
    let message = err.source.to_string();
    assert!(message.contains("client-outbound only"), "{message}");
    assert!(message.contains("host-dependent"), "{message}");
}

#[test]
fn inbound_listen_alone_does_not_request_client_loopback_exemption() {
    let mut policy = default_policy();
    policy.network.inbound.allow_listen = true;
    let intents = grant_intents(&policy, None, "cmd.exe", &SpawnOptions::default());
    assert!(
        !intents.iter().any(|(grant, _)| {
            matches!(
                &grant.subject,
                GrantSubject::Rule { kind, .. } if *kind == "loopback_exemption"
            )
        }),
        "inbound listen must not use the client-outbound exemption"
    );
}

#[test]
fn http_loopback_intent_is_visible_but_never_planned() {
    let mut policy = default_policy();
    policy.transport.type_ = TransportType::Http;
    let intents = grant_intents(&policy, None, "cmd.exe", &SpawnOptions::default());
    let loopback: Vec<_> = intents
        .iter()
        .filter(|(grant, _)| {
            matches!(
                &grant.subject,
                GrantSubject::Rule { kind, .. } if *kind == "loopback_exemption"
            )
        })
        .collect();
    assert_eq!(loopback.len(), 1);
    let (grant, apply) = loopback[0];
    assert_eq!(grant.state, ControlState::Skipped, "{grant:?}");
    assert!(
        grant
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("server-inbound"),
        "{grant:?}"
    );
    assert!(
        apply.is_none() && loopback.iter().all(|(_, apply)| apply.is_none()),
        "a refused HTTP launch must not plan the client-outbound exemption"
    );
}

#[test]
fn relative_path_selected_image_deny_refuses_before_process_creation() {
    if crate::testutil::run_in_isolated_test_process(
        "warden::windows_sandbox::tests::intents::relative_path_selected_image_deny_refuses_before_process_creation",
    ) {
        return;
    }
    if !require_appcontainer() {
        return;
    }
    let _lpac = enable_lpac_for_test();
    let fixture = tempfile::tempdir().expect("relative PATH fixture");
    let bin = fixture.path().join("blocked");
    std::fs::create_dir(&bin).expect("create relative PATH directory");
    let name = "unique-tool-rf09.exe";
    let image = bin.join(name);
    std::fs::write(&image, b"inert fixture").expect("write image fixture");
    let allowed_program = fixture.path().join("allowed-program.exe");
    std::fs::write(&allowed_program, b"inert fixture").expect("write program fixture");
    struct RestoreCwd(std::path::PathBuf);
    impl Drop for RestoreCwd {
        fn drop(&mut self) {
            std::env::set_current_dir(&self.0).expect("restore test process cwd");
        }
    }
    let _restore_cwd = RestoreCwd(std::env::current_dir().expect("capture original cwd"));
    std::env::set_current_dir(fixture.path()).expect("enter fixture cwd");
    // Safety: this test runs alone in a private Windows test process.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { std::env::set_var("PATH", "blocked") };

    let mut policy = default_policy();
    policy
        .fs
        .denied_paths
        .push(image.to_string_lossy().into_owned());
    let mut grants = Vec::new();
    let err = match spawn_sandboxed(
        &policy,
        None,
        name,
        &[],
        &SpawnOptions::default(),
        &mut grants,
    ) {
        Ok(_) => panic!("a denied cwd-anchored image alias must not launch"),
        Err(err) => err,
    };
    assert_eq!(err.stage, crate::warden::windows_sandbox::WinStage::Grants);
    let diagnostic = err.source.to_string();
    assert!(
        diagnostic.contains("denied launch image"),
        "the refusal must come from the selected-alias deny check: {diagnostic}"
    );
    assert!(
        grants
            .iter()
            .any(|grant| grant.state == ControlState::Skipped
                && grant
                    .reason
                    .as_deref()
                    .unwrap_or_default()
                    .contains("denied launch image")),
        "the image intent must remain visibly skipped: {grants:?}"
    );

    // The planner case isolates cwd anchoring: the supplied absolute program
    // is allowed and distinct, while only the cwd-anchored form of this
    // relative selected spelling is denied.
    let relative_selected = std::path::Path::new("blocked").join(name);
    let (intents, launch_image_index) = grant_intents_for_spawn_with_selected(
        &policy,
        Some(&allowed_program),
        "unrelated-argv0",
        &SpawnOptions::default(),
        Some(&relative_selected),
        None,
    );
    let image_index = launch_image_index.expect("the planner records one launch image");
    let (image, apply) = &intents[image_index];
    assert_eq!(image.state, ControlState::Skipped, "{image:?}");
    assert!(
        image
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("denied launch image"),
        "{image:?}"
    );
    assert!(apply.is_none(), "{image:?}");
    super::launch::wait_for_isolated_cleanup_owners(
        "revoking the denied relative image launch's grants",
    );
}

#[test]
fn supplied_program_launch_denies_the_command_alias() {
    if crate::testutil::run_in_isolated_test_process(
        "warden::windows_sandbox::tests::intents::supplied_program_launch_denies_the_command_alias",
    ) {
        return;
    }
    if !require_appcontainer() {
        return;
    }
    let _lpac = enable_lpac_for_test();
    let fixture = tempfile::tempdir().expect("command-alias fixture");
    let program = fixture.path().join("resolved-target.exe");
    let alias = fixture.path().join("selected-alias.exe");
    std::fs::write(&program, b"inert fixture").expect("write program fixture");
    std::fs::hard_link(&program, &alias).expect("create alias fixture");
    let alias_spelling = alias.to_string_lossy().into_owned();
    let mut policy = default_policy();
    policy.fs.denied_paths.push(alias_spelling.clone());

    let mut grants = Vec::new();
    let err = match spawn_sandboxed(
        &policy,
        Some(&program),
        &alias_spelling,
        &[],
        &SpawnOptions::default(),
        &mut grants,
    ) {
        Ok(_) => panic!("a denied command alias must not launch"),
        Err(err) => err,
    };
    assert_eq!(err.stage, crate::warden::windows_sandbox::WinStage::Grants);
    let diagnostic = err.source.to_string();
    assert!(
        diagnostic.contains("denied launch image"),
        "the refusal must come from the command-alias deny check: {diagnostic}"
    );
    // The refused launch may have handed its profile and ACL cleanup to a
    // worker; let it finish before the fixture and this process go away.
    super::launch::wait_for_isolated_cleanup_owners("revoking the denied alias launch's grants");
}

#[test]
fn deny_check_includes_a_selected_spelling_distinct_from_the_resolved_image() {
    let fixture = tempfile::tempdir().expect("selected-image fixture");
    let resolved = fixture.path().join("resolved.exe");
    let selected = fixture.path().join("selected.exe");
    std::fs::write(&resolved, b"inert fixture").expect("write resolved fixture");
    let mut policy = default_policy();
    policy
        .fs
        .denied_paths
        .push(selected.to_string_lossy().into_owned());
    let (intents, launch_image_index) = grant_intents_for_spawn_with_selected(
        &policy,
        Some(&resolved),
        "selected.exe",
        &SpawnOptions::default(),
        Some(&selected),
        None,
    );
    let image_index = launch_image_index.expect("the planner records one launch image");
    let (image, apply) = &intents[image_index];
    assert_eq!(image.state, ControlState::Skipped, "{image:?}");
    assert!(
        image
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("denied launch image"),
        "{image:?}"
    );
    assert!(apply.is_none(), "{image:?}");
}

#[test]
fn denied_launch_image_is_selected_by_the_production_planner_and_refused() {
    if crate::testutil::run_in_isolated_test_process(
        "warden::windows_sandbox::tests::intents::denied_launch_image_is_selected_by_the_production_planner_and_refused",
    ) {
        return;
    }
    if !require_appcontainer() {
        return;
    }
    let _lpac = enable_lpac_for_test();
    let exe = "C:\\fixture-deny\\app.exe";
    let missing_root = tempfile::tempdir().expect("missing-path control fixture");
    let unrelated = missing_root
        .path()
        .join("missing-control.txt")
        .to_string_lossy()
        .into_owned();
    assert!(!std::path::Path::new(&unrelated).exists());
    let mut policy = default_policy();
    policy.fs.denied_paths.push(exe.to_string());
    policy.fs.read_only.push(unrelated.clone());
    let (intents, launch_image_index) = grant_intents_for_spawn(
        &policy,
        Some(std::path::Path::new(exe)),
        "app.exe",
        &SpawnOptions::default(),
    );
    let image_index = launch_image_index.expect("the planner records one launch image");
    let (image, image_apply) = &intents[image_index];
    assert!(
        matches!(&image.subject, GrantSubject::FsPath { path, .. } if path == exe),
        "{image:?}"
    );
    assert_eq!(image.state, ControlState::Skipped, "{image:?}");
    assert!(image_apply.is_none(), "{image:?}");
    // An unrelated skipped row is the control: the launch-image index must
    // select the denied image row rather than any skipped row in the report.
    let control_row = intents
        .iter()
        .map(|(grant, _)| grant)
        .find(|grant| {
            grant.state == ControlState::Skipped
                && matches!(&grant.subject, GrantSubject::FsPath { path, .. } if path == &unrelated)
        })
        .expect("fixture missing-path control was not planned as skipped");
    assert!(
        control_row
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("path does not exist"),
        "{control_row:?}"
    );

    let mut grants = Vec::new();
    let err = match spawn_sandboxed(
        &policy,
        Some(std::path::Path::new(exe)),
        "app.exe",
        &[],
        &SpawnOptions::default(),
        &mut grants,
    ) {
        Ok(_) => panic!("a denied launch image must not reach process creation"),
        Err(err) => err,
    };
    assert_eq!(err.stage, crate::warden::windows_sandbox::WinStage::Grants);
    let diagnostic = err.source.to_string();
    assert!(
        diagnostic.contains("selected executable image intent"),
        "{diagnostic}"
    );
    assert!(
        diagnostic.contains(exe),
        "the refusal must identify the selected image: {diagnostic}"
    );
    super::launch::wait_for_isolated_cleanup_owners("revoking the denied image launch's grants");
}

#[test]
fn unrelated_skipped_rows_do_not_redirect_the_launch_image_refusal() {
    if crate::testutil::run_in_isolated_test_process(
        "warden::windows_sandbox::tests::intents::unrelated_skipped_rows_do_not_redirect_the_launch_image_refusal",
    ) {
        return;
    }
    if !require_appcontainer() {
        return;
    }
    let _lpac = enable_lpac_for_test();
    let exe = "C:\\fixture-deny\\app.exe";
    let missing_root = tempfile::tempdir().expect("missing-path control fixture");
    let control = missing_root
        .path()
        .join("missing-control.txt")
        .to_string_lossy()
        .into_owned();
    assert!(!std::path::Path::new(&control).exists());
    let mut policy = default_policy();
    policy.fs.denied_paths.push(exe.to_string());
    policy.fs.read_only.push(control.clone());
    let (intents, launch_image_index) = grant_intents_for_spawn(
        &policy,
        Some(std::path::Path::new(exe)),
        "app.exe",
        &SpawnOptions::default(),
    );
    let image_index = launch_image_index.expect("the planner records one launch image");
    assert!(
        matches!(&intents[image_index].0.subject, GrantSubject::FsPath { path, .. } if path == exe),
        "{:?}",
        intents[image_index].0
    );

    let mut grants = Vec::new();
    let err = match spawn_sandboxed(
        &policy,
        Some(std::path::Path::new(exe)),
        "app.exe",
        &[],
        &SpawnOptions::default(),
        &mut grants,
    ) {
        Ok(_) => panic!("the denied image must fail at the grants stage"),
        Err(err) => err,
    };
    assert_eq!(err.stage, crate::warden::windows_sandbox::WinStage::Grants);
    let control_row = grants
        .iter()
        .find(|grant| {
            grant.state == ControlState::Skipped
                && matches!(&grant.subject, GrantSubject::FsPath { path, .. } if path == &control)
        })
        .expect("the unrelated skipped control row must remain an ordinary skipped row");
    assert!(
        control_row
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("path does not exist"),
        "the control keeps its missing-path outcome: {control_row:?}"
    );
    assert!(
        grants.iter().any(|grant| {
            matches!(&grant.subject, GrantSubject::FsPath { path, .. } if path == exe)
        }),
        "the report must retain the production launch-image row: {grants:?}"
    );
    assert!(
        err.source.to_string().contains(exe),
        "the refusal diagnostic must identify the selected image: {}",
        err.source
    );
    super::launch::wait_for_isolated_cleanup_owners(
        "revoking the denied control-row launch's grants",
    );
}

#[test]
fn tmp_grant_is_skipped_when_a_denied_descendant_would_be_covered() {
    let fixture = tempfile::tempdir().expect("temporary tmpdir fixture");
    let tmp = fixture.path().join("tmp");
    std::fs::create_dir(&tmp).expect("create tmpdir fixture");
    let mut policy = default_policy();
    policy
        .fs
        .denied_paths
        .push(tmp.join("private").to_string_lossy().into_owned());
    let opts = SpawnOptions {
        tmpdir: Some(tmp.clone()),
        ..Default::default()
    };
    let intents = grant_intents(&policy, None, "cmd.exe", &opts);
    let tmp_spelling = tmp.to_string_lossy();
    let (grant, apply) = intents
        .iter()
        .find(|(grant, _)| {
            matches!(
                &grant.subject,
                GrantSubject::FsPath { path, access }
                    if path == &tmp_spelling && matches!(access, crate::enforcement::FsAccess::ReadWrite)
            )
        })
        .expect("the tmpdir keeps a visible report row");
    assert_eq!(grant.state, ControlState::Skipped, "{grant:?}");
    assert!(apply.is_none(), "{grant:?}");
    assert!(
        grant
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("denied descendant"),
        "{grant:?}"
    );
}

#[test]
fn tmp_grant_is_skipped_when_a_one_segment_deny_glob_reaches_beneath_it() {
    let tmp = std::path::PathBuf::from(r"C:\work\scratch");
    let mut policy = default_policy();
    policy
        .fs
        .denied_paths
        .push(r"C:\work\*\private".to_string());
    let opts = SpawnOptions {
        tmpdir: Some(tmp.clone()),
        ..Default::default()
    };
    let intents = grant_intents(&policy, None, "cmd.exe", &opts);
    let tmp_spelling = tmp.to_string_lossy();
    let (grant, apply) = intents
        .iter()
        .find(|(grant, _)| {
            matches!(
                &grant.subject,
                GrantSubject::FsPath { path, access }
                    if path == &tmp_spelling && matches!(access, crate::enforcement::FsAccess::ReadWrite)
            )
        })
        .expect("the tmpdir keeps a visible report row");
    assert_eq!(grant.state, ControlState::Skipped, "{grant:?}");
    assert!(apply.is_none(), "{grant:?}");
    assert!(
        grant
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("denied descendant"),
        "{grant:?}"
    );
}

#[test]
fn verbatim_missing_path_is_not_classified_as_a_glob() {
    let mut policy = default_policy();
    let fixture = tempfile::tempdir().expect("temporary missing-path fixture");
    let missing = fixture
        .path()
        .canonicalize()
        .expect("canonical temporary directory")
        .join("never-created.txt")
        .to_string_lossy()
        .into_owned();
    assert!(missing.starts_with("\\\\?\\"), "{missing}");
    policy.fs.read_only.push(missing.clone());
    let intents = grant_intents(&policy, None, "", &SpawnOptions::default());
    let grant = intents
        .iter()
        .map(|(grant, _)| grant)
        .find(|grant| {
            matches!(
                &grant.subject,
                GrantSubject::FsPath { path, .. } if path == &missing
            )
        })
        .expect("missing verbatim path keeps its policy intent");
    assert_eq!(grant.state, ControlState::Skipped, "{grant:?}");
    assert_eq!(
        grant.reason.as_deref(),
        Some("path does not exist; no ACL grant is attempted"),
        "{grant:?}"
    );

    let mut policy = default_policy();
    let glob = "C:\\fixture\\*.txt";
    policy.fs.read_only.push(glob.to_string());
    let intents = grant_intents(&policy, None, "", &SpawnOptions::default());
    let grant = intents
        .iter()
        .map(|(grant, _)| grant)
        .find(|grant| {
            matches!(
                &grant.subject,
                GrantSubject::FsPath { path, .. } if path == glob
            )
        })
        .expect("wildcard path keeps its policy intent");
    assert!(
        grant
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("glob pattern"),
        "{grant:?}"
    );
}

//! Policy-refusal and grant-intent tests for Windows AppContainer launches.

use crate::enforcement::{ControlState, GrantSubject};
use crate::policy::{TransportType, default_policy};
use crate::warden::SpawnOptions;

use super::super::{grant_intents, spawn_sandboxed};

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
    let (grant, apply) = intents
        .iter()
        .find(|(grant, _)| {
            matches!(
                &grant.subject,
                GrantSubject::Rule { kind, .. } if *kind == "loopback_exemption"
            )
        })
        .expect("HTTP keeps a visible loopback intent");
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
        apply.is_none(),
        "a refused HTTP launch must not plan the client-outbound exemption"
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

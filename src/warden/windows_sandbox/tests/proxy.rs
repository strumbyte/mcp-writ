//! A process that gets out only through the CONNECT proxy.

use std::io::{BufRead as _, BufReader, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::Arc;

use crate::policy::{EgressDest, EgressProto, EgressRule, Policy, default_policy};
use crate::warden::child::{NaturalExit, RunningChildInner};
use crate::warden::windows_profile::capabilities_for_policy;
use crate::warden::{EgressLaunchCtx, RunningChild, SpawnOptions};

use super::super::{Session, WinSpawnError, WinStage, spawn_sandboxed_in};
use super::intents::enable_lpac_for_test;
use super::require_appcontainer;

/// A version 4 policy that allows TCP to these ports.
fn only_to(ports: &[(IpAddr, u16)]) -> Policy {
    let mut policy = default_policy();
    policy.version = 4;
    policy.network.outbound.deny_all_others = true;
    let rule = |(ip, port): &(IpAddr, u16)| EgressRule {
        allow: true,
        dest: EgressDest::Host(ip.to_string()),
        proto: EgressProto::Tcp,
        port: Some(*port),
    };
    policy.network.outbound.egress_rules = ports.iter().map(rule).collect();
    policy
}

fn session() -> Session {
    Session {
        egress: Some(EgressLaunchCtx {
            launch_id: uuid::Uuid::now_v7(),
            upstream: None,
            audit: crate::audit_log::AuditLogger::to_tracing(),
            policy_ctx: None,
        }),
        ..Session::default()
    }
}

/// A port at `ip` where every connection gets one byte.
fn answering_port(ip: IpAddr) -> u16 {
    let listener = TcpListener::bind((ip, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = stream.write_all(b"!");
        }
    });
    port
}

#[tokio::test]
async fn what_cannot_be_kept_behind_the_proxy_does_not_start() {
    // It sets a variable that other tests read.
    if crate::testutil::run_in_isolated_test_process(
        "warden::windows_sandbox::tests::proxy::what_cannot_be_kept_behind_the_proxy_does_not_start",
    ) {
        return;
    }
    // `allow host="*"` alone would bring capabilities that go around the proxy.
    let mut everything = only_to(&[]);
    everything.network.outbound.deny_all_others = false;
    assert!(capabilities_for_policy(&everything).is_empty());
    everything.network.inbound.allow_listen = true;
    assert!(!capabilities_for_policy(&everything).is_empty());

    let policy = only_to(&[(Ipv4Addr::new(192, 0, 2, 1).into(), 443)]);
    assert!(capabilities_for_policy(&policy).is_empty());
    let refused = |session: &mut Session| {
        let started = spawn_sandboxed_in(
            &policy,
            None,
            "cmd.exe",
            &["/c".into(), "exit".into()],
            &SpawnOptions::default(),
            &mut Vec::new(),
            session,
        );
        let err = started.err().expect("it must not start");
        assert_eq!(err.stage, WinStage::PolicyCheck);
        err.source.to_string()
    };
    let reason = {
        let _env = crate::warden::lock_process_env();
        refused(&mut Session::default())
    };
    assert!(reason.contains("only for a server that 'run'"), "{reason}");
    let _lpac = enable_lpac_for_test();
    let reason = refused(&mut session());
    assert!(reason.contains("MCP_WRIT_WINDOWS_LPAC"), "{reason}");
}

/// The process reaches what its rules name, through the proxy only, and is
/// reported as lost when the proxy ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_process_behind_a_proxy_has_no_other_way_out() {
    if !require_appcontainer() {
        return;
    }
    let probe = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    probe.connect((Ipv4Addr::new(203, 0, 113, 1), 53)).unwrap();
    let ip = probe.local_addr().unwrap().ip();
    let loopback = IpAddr::from(Ipv4Addr::LOCALHOST);
    let [open, closed] = [(); 2].map(|()| answering_port(ip));
    let [here, not_here] = [(); 2].map(|()| answering_port(loopback));

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let image = root.join("server.exe");
    crate::testutil::compile_windows_fixture("windows_isolation/worker_server.rs", &image);
    let start = |mut policy: Policy, session: &mut Session| {
        policy.fs.executable = vec![image.to_string_lossy().into_owned()];
        // Other tests turn LPAC on for a while, which refuses a proxy.
        let _env = crate::warden::lock_process_env();
        spawn_sandboxed_in(
            &policy,
            Some(&image),
            &image.to_string_lossy(),
            &[root.display().to_string().replace(r"\\?\", "")],
            &SpawnOptions::default(),
            &mut Vec::new(),
            session,
        )
        .map_err(WinSpawnError::into_warden_error)
        .expect("start the server")
    };
    let foreign = |child: &super::super::WindowsChild| {
        let sandbox = child.sandbox.lock().unwrap();
        let sandbox = sandbox.as_ref().unwrap();
        sandbox.foreign_capabilities(child.process_handle).unwrap()
    };

    // The check sees the capabilities of a process that has some.
    let mut everything = only_to(&[]);
    everything.network.outbound.deny_all_others = false;
    everything.network.inbound.allow_listen = true;
    let mut other = session();
    let child = start(everything, &mut other);
    assert!(other.connect_proxy.is_none());
    assert_ne!(foreign(&child), 0);
    drop(child);

    let mut session = session();
    let mut child = start(only_to(&[(ip, open), (loopback, here)]), &mut session);
    assert_eq!(foreign(&child), 0);
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut ask = |op: &str, ip: IpAddr, port: u16| {
        writeln!(input, "{op} {}", SocketAddr::new(ip, port)).unwrap();
        input.flush().unwrap();
        let mut answer = String::new();
        output.read_line(&mut answer).unwrap();
        answer.trim_end().to_string()
    };
    for (ip, port, said) in [
        (ip, open, "ok"),
        (ip, closed, "status 403"),
        (loopback, here, "ok"),
        (loopback, not_here, "status 403"),
    ] {
        assert_eq!(ask("dial", ip, port), said, "{ip}:{port}");
        assert_ne!(ask("dial_past", ip, port), "ok", "{ip}:{port}");
    }

    let mut running = RunningChild {
        stdin: None,
        stdout: None,
        unotify_listener: None,
        inner: RunningChildInner::Windows(Arc::new(child)),
        connect_proxy: session.connect_proxy.take(),
    };
    running.connect_proxy.as_ref().unwrap().fail();
    let end = running.wait_for_natural_exit();
    let end = tokio::time::timeout(std::time::Duration::from_secs(20), end).await;
    assert!(matches!(end, Ok(NaturalExit::SupervisionLost(_))));
    running.kill().await.unwrap();
    assert!(running.egress_proxy_lost());
}

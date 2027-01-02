use super::*;

fn spawn_sh(script: &str) -> RunningChild {
    spawn_sh_with_cgroup(script, true)
}

fn spawn_sh_with_cgroup(script: &str, use_cgroup: bool) -> RunningChild {
    spawn_sh_with_stdout(script, use_cgroup, None)
}

fn spawn_sh_with_stdout(
    script: &str,
    use_cgroup: bool,
    stdout: Option<std::process::Stdio>,
) -> RunningChild {
    let mut cmd = tokio::process::Command::new("sh");
    cmd.arg("-c").arg(script);
    if let Some(stdout) = stdout {
        cmd.stdout(stdout);
    }
    // `let _` off Linux — the tag only matters to the Linux orphan
    // sweep, which attributes this session's escapees by marker value.
    let _launch_tag = apply_unix_process_group_tokio(&mut cmd);
    #[cfg(target_os = "linux")]
    let cgroup = use_cgroup
        .then(|| LifetimeCgroup::create_with_writer("test"))
        .flatten()
        .map(|(cg, writer)| {
            cg.attach_join_tokio(&mut cmd, writer, false);
            cg
        });
    #[cfg(not(target_os = "linux"))]
    let _ = use_cgroup;
    let child = cmd.spawn().expect("spawn sh");
    let pgid = child.id().unwrap_or(0);
    // Mirror the production spawn path: a supervised leader is
    // registered with its tag until teardown removes it.
    #[cfg(target_os = "linux")]
    reap::register_launch_root(pgid, _launch_tag);
    RunningChild {
        stdin: None,
        stdout: None,
        stdout_cutoff: None,
        unotify_listener: None,
        #[cfg(target_os = "linux")]
        destinations: None,
        inner: RunningChildInner::Tokio(Box::new(child)),
        pgid,
        reaped: false,
        sweep_coordinator: DescendantSweepCoordinator::new(),
        #[cfg(unix)]
        post_exit_sweep_first: None,
        #[cfg(unix)]
        post_exit_sweep_second: None,
        #[cfg(target_os = "linux")]
        lifetime_cgroup: cgroup.filter(|cg| cg.member(pgid)),
        #[cfg(target_os = "linux")]
        namespaced: None,
        #[cfg(target_os = "linux")]
        namespaced_report: None,
        #[cfg(target_os = "linux")]
        namespaced_lifetime_boundary: None,
        #[cfg(target_os = "linux")]
        guest_pid_namespace: None,
        #[cfg(target_os = "macos")]
        _tmpdir: None,
        #[cfg(target_os = "macos")]
        connect_proxy: None,
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn cgroup_leader_exit_releases_inherited_stdout_and_drains_the_last_frame() {
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    if LifetimeCgroup::create_with_writer("stdout-probe").is_none() {
        crate::testutil::skip_unless_required("no writable private cgroup for inherited stdout");
        return;
    }
    let mut policy = crate::warden::linux_spawn::tests::true_policy();
    policy.sandbox.require_lifetime_boundary = true;
    policy.syscalls.allowed.push("clock_nanosleep".into());
    let argv = [
        "/bin/sh".into(),
        "-c".into(),
        "sleep 30 & echo $!; read go; printf 'final frame\\n'; exit 23".into(),
    ];
    let mut child = crate::warden::Warden::new(policy)
        .spawn_child_async(&argv)
        .await
        .unwrap();
    assert!(child.stdout_cutoff.is_none());
    let (mut input, output) = child.take_io().unwrap();
    let mut output = BufReader::new(output);
    let mut worker = String::new();
    tokio::time::timeout(Duration::from_secs(5), output.read_line(&mut worker))
        .await
        .unwrap()
        .unwrap();
    let worker: u32 = worker.trim().parse().unwrap();
    let group = child.lifetime_cgroup.as_ref().unwrap();
    assert!(group.member(worker));
    // Wait until the background command is really sleeping. A shell child
    // that failed to exec would otherwise also have joined the cgroup.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let stat = std::fs::read_to_string(format!("/proc/{worker}/stat")).unwrap();
            if stat.contains(" (sleep) S ") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the stdout-inheriting worker did not enter its sleep");
    input.write_all(b"go\n").await.unwrap();
    let mut tail = String::new();
    let (exit, bytes) = tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(
            child.wait_for_natural_exit(),
            output.read_to_string(&mut tail)
        )
    })
    .await
    .expect("the leader's worker kept stdout open after cleanup");
    assert!(matches!(exit, NaturalExit::Exited(Ok(status)) if status.code() == Some(23)));
    assert_eq!(bytes.unwrap(), "final frame\n".len());
    assert_eq!(tail, "final frame\n");
    assert_eq!(
        child.descendant_cleanup_state(),
        DescendantCleanupState::ConfirmedEmpty
    );
}

/// Run each case as PID 1 in a fresh namespace. The leader exits before
/// teardown; its detached worker is already adopted by the runner. Assert
/// the worker's removal before the runner exits (kernel namespace shutdown
/// would otherwise conceal a missed cleanup).
#[cfg(target_os = "linux")]
#[tokio::test]
async fn guest_pid1_collects_adopted_workers() {
    use crate::warden::guest_pid_namespace::GuestPidNamespace;
    const CASE: &str = "MCP_WRIT_TEST_GUEST_PID1_CASE";
    if let Some(case) = std::env::var_os(CASE) {
        if case == "pinned-dry-run" || case == "required-cgroup-write" {
            let mut policy = crate::warden::linux_spawn::tests::true_policy();
            policy.sandbox.require_lifetime_boundary = true;
            policy.fs.read_write.push("/sys/fs/cgroup".into());
            let mut warden = crate::warden::Warden::new(policy);
            warden.guest_entrypoint = true;
            warden.pinned_launch = true;
            let pin = std::sync::Arc::new(crate::verifier::hash::SpawnPin::for_test(
                tempfile::tempfile().unwrap(),
            ));
            let observed = std::sync::Arc::downgrade(&pin);
            warden.guest_spawn_pin = Some(pin);
            let argv = ["/bin/true".into()];
            let mut child = if case == "pinned-dry-run" {
                warden.spawn_unsandboxed_async(&argv)
            } else {
                warden.spawn_child_async(&argv).await
            }
            .unwrap();
            drop(warden);
            assert!(child.owns_guest_pid_namespace());
            assert!(child.lifetime_cgroup.is_none());
            assert!(observed.upgrade().is_some());
            assert!(
                matches!(child.wait_for_natural_exit().await, NaturalExit::Exited(Ok(status)) if status.success())
            );
            drop(child);
            assert!(observed.upgrade().is_none());
            return;
        }
        if case == "shared" {
            return two_processes_share_the_guest_namespace().await;
        }
        let mut existing = std::process::Command::new("true").spawn().unwrap();
        assert!(
            GuestPidNamespace::claim(None).is_err(),
            "an existing child belongs to its original waiter"
        );
        assert!(existing.wait().unwrap().success());
        let held = std::sync::Arc::new(crate::verifier::hash::SpawnPin::for_test(
            tempfile::tempfile().unwrap(),
        ));
        let pin = std::sync::Arc::downgrade(&held);
        let mut boundary =
            GuestPidNamespace::claim(Some(held)).expect("kernel-verified guest PID 1");
        assert!(
            GuestPidNamespace::claim(None).is_err(),
            "a second launch cannot share this namespace"
        );
        if case == "expired" {
            let mut child = std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .unwrap();
            boundary.finish_before(std::time::Instant::now());
            assert!(child.try_wait().unwrap().is_none());
            child.kill().unwrap();
            child.wait().unwrap();
            drop(boundary);
            assert!(
                pin.upgrade().is_some(),
                "the timed-out owner must leave its pin with PID 1"
            );
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        // Pass the scratch path as positional data; the fixture creates it
        // through a private tempdir and uses no external filesystem paths.
        let pid_path = dir.path().join("worker.pid");
        let path = pid_path.to_str().unwrap().replace('\'', "'\\''");
        let mut child = spawn_sh_with_cgroup(
            &format!(
                "env -i PATH=/usr/bin:/bin setsid sh -c 'echo $$ > \"$1\"; exec sleep 30' sh '{path}' \
                 </dev/null >/dev/null 2>&1 & exit 23"
            ),
            false,
        );
        child.guest_pid_namespace = Some(boundary);
        let pid = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if let Ok(pid) = std::fs::read_to_string(&pid_path)
                    && let Ok(pid) = pid.trim().parse::<u32>()
                    && let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status"))
                    && status.lines().any(|line| line == "PPid:\t1")
                {
                    break pid;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("expected live worker adopted by namespace PID 1");
        if case == "natural" {
            let NaturalExit::Exited(status) = child.wait_for_natural_exit().await else {
                panic!("lost guest supervision");
            };
            assert_eq!(status.unwrap().code(), Some(23));
        } else if case == "poll" || case == "resume" {
            if case == "resume" {
                // Cancel the collector just after the leader has been reaped.
                // The still-live adoptee makes the first collection poll yield.
                let RunningChildInner::Tokio(leader) = &mut child.inner;
                assert_eq!(leader.wait().await.unwrap().code(), Some(23));
                child.reaped = true;
                tokio::select! {
                    biased;
                    _ = child.wait_for_natural_exit() => panic!("returned before collecting the worker"),
                    _ = std::future::ready(()) => {}
                }
            }
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    assert_eq!(status.code(), Some(23));
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        } else {
            assert_eq!(case, "drop");
            drop(child);
        }
        assert!(
            !std::path::Path::new(&format!("/proc/{pid}"))
                .try_exists()
                .unwrap(),
            "adopted worker still present before namespace shutdown"
        );
        return;
    }

    let flags = [
        "--user",
        "--map-root-user",
        "--pid",
        "--fork",
        "--mount-proc",
    ];
    let probe = std::process::Command::new("unshare")
        .env("LC_ALL", "C")
        .args(flags)
        .arg("true")
        .output();
    let probe = match probe {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            crate::testutil::skip_unless_required("unshare utility unavailable");
            return;
        }
        other => other.expect("run private PID namespace prerequisite"),
    };
    if !probe.status.success() {
        let error = String::from_utf8_lossy(&probe.stderr);
        if error.contains("Operation not permitted") || error.contains("No space left on device") {
            crate::testutil::skip_unless_required(&format!(
                "private PID namespace unavailable: {error}"
            ));
            return;
        }
        panic!("private PID namespace prerequisite failed: {error}");
    }
    let exe = crate::testutil::current_test_exe();
    let test = "warden::child::tests::guest_pid1_collects_adopted_workers";
    for case in [
        "natural",
        "poll",
        "resume",
        "drop",
        "expired",
        "pinned-dry-run",
        "required-cgroup-write",
        "shared",
    ] {
        // A missing kill must fail well before the fixture's own sleep ends.
        // On timeout unshare's parent-death signal also tears down the trial.
        let output = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            tokio::process::Command::new("unshare")
                .args(flags)
                .arg("--kill-child=KILL")
                .arg(&exe)
                .args(["--exact", test, "--nocapture"])
                .env(CASE, case)
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("guest left an adopted worker alive")
        .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{case}: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// Two processes of one server under PID 1. What the first leaves behind is
/// not looked for while the second is there, whose exit status and helpers
/// stay its own; the second then collects everything.
#[cfg(target_os = "linux")]
async fn two_processes_share_the_guest_namespace() {
    let dir = tempfile::tempdir().unwrap();
    // Each leaves a process of its own session, started without the tag by
    // which the sweep would know it.
    let start = |name: &str, then: &str| {
        let file = dir.path().join(name);
        let child = spawn_sh_with_cgroup(
            &format!(
                "env -i PATH=/usr/bin:/bin setsid sh -c 'echo $$ > \"$1\"; exec sleep 30' sh '{}' \
                 </dev/null >/dev/null 2>&1 & while [ ! -s '{}' ]; do sleep 0.01; done; {then}",
                file.display(),
                file.display()
            ),
            false,
        );
        (child, file)
    };
    let left = |file: &std::path::Path| {
        let pid = std::fs::read_to_string(file).unwrap();
        std::path::Path::new(&format!("/proc/{}", pid.trim())).exists()
    };
    let slot = crate::warden::guest_pid_namespace::GuestNamespaceSlot::default();
    assert!(slot.join(None).is_none(), "nothing to join yet");
    let one = slot.claim(None).expect("kernel-verified guest PID 1");
    let two = slot.join(None).expect("a second process of the server");
    let (mut first, first_left) = start("one", "exit 23");
    first.guest_pid_namespace = Some(one);
    let (mut second, second_left) = start("two", "exec sleep 30");
    second.guest_pid_namespace = Some(two);

    assert_eq!(natural_exit(&mut first).await.code(), Some(23));
    assert_eq!(
        first.descendant_cleanup_state(),
        DescendantCleanupState::ConfirmedEmpty,
        "the other process answers for the rest"
    );
    while !second_left.exists() {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    // `try_wait` also says `None` while it cleans up after an exit.
    assert!(second.polled_exit_sweep().is_none());
    assert!(second.try_wait().unwrap().is_none());
    assert!(left(&first_left) && left(&second_left));

    second.kill().await.unwrap();
    assert!(!left(&first_left) && !left(&second_left));
    first.finish_linux_descendants().await.unwrap();
    assert!(
        slot.join(None).is_none(),
        "nothing starts in a collected namespace"
    );
}

/// `wait_for_natural_exit` → the leader's own status; a supervision
/// loss fails the test (these children have no egress proxy).
async fn natural_exit(child: &mut RunningChild) -> std::process::ExitStatus {
    match child.wait_for_natural_exit().await {
        NaturalExit::Exited(status) => status.expect("natural exit status"),
        NaturalExit::SupervisionLost(detail) => {
            panic!("unexpected supervision loss: {detail}")
        }
    }
}

/// A process loses its only way out with its proxy, and is reported as lost.
/// A proxy that is stopped with the process is not.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn the_end_of_the_connect_proxy_is_a_loss_only_while_the_process_runs() {
    let proxy = || {
        let ctx = EgressLaunchCtx {
            launch_id: uuid::Uuid::now_v7(),
            upstream: None,
            audit: crate::audit_log::AuditLogger::to_tracing(),
            policy_ctx: None,
        };
        let policy = crate::policy::Policy::default();
        use crate::warden::connect_proxy::{Way, listen_here, start};
        let listeners = vec![listen_here().unwrap()];
        start(&policy, ctx, listeners, Way::Outward).unwrap().1
    };
    let warden = crate::warden::Warden::new(crate::policy::Policy::default());
    let start = |script: &str| {
        let argv = ["/bin/sh".into(), "-c".into(), script.to_string()];
        let mut child = warden.spawn_unsandboxed_async(&argv).unwrap();
        child.connect_proxy = Some(proxy());
        child
    };
    let mut child = start("exec sleep 30");
    child.connect_proxy.as_ref().unwrap().fail();
    assert!(matches!(
        child.wait_for_natural_exit().await,
        NaturalExit::SupervisionLost(_)
    ));
    assert!(child.egress_proxy_lost());
    child.kill().await.unwrap();

    // Nor does a kill hide that it had ended before.
    let mut child = start("exec sleep 30");
    child.connect_proxy.as_ref().unwrap().fail();
    while !child.connect_proxy.as_ref().unwrap().has_ended() {
        tokio::task::yield_now().await;
    }
    child.kill().await.unwrap();
    assert!(child.egress_proxy_lost());

    let mut child = start("exec sleep 30");
    child.kill().await.unwrap();
    assert!(!child.egress_proxy_lost());

    let mut child = start("exit 3");
    assert_eq!(natural_exit(&mut child).await.code(), Some(3));
    child.quiesce_proxy().await;
    assert!(!child.egress_proxy_lost());
}

/// A kill ends the proxy too, and must not hide that it had ended before.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_kill_keeps_an_earlier_loss_of_the_namespaced_proxy() {
    let warden = crate::warden::Warden::new(crate::policy::Policy::default());
    for lost in [true, false] {
        let argv = ["/bin/sh".into(), "-c".into(), "exec sleep 30".into()];
        let mut child = warden.spawn_unsandboxed_async(&argv).unwrap();
        let proxy = tokio::spawn(std::future::pending::<()>());
        if lost {
            proxy.abort();
            while !proxy.is_finished() {
                tokio::task::yield_now().await;
            }
        }
        let proxy_lost = std::sync::Arc::default();
        child.namespaced_report = Some(NamespacedReportSource {
            stats: Default::default(),
            sandbox_applied: None,
            proxy_lost: std::sync::Arc::clone(&proxy_lost),
        });
        child.namespaced = Some(Box::new(NamespacedRuntime {
            proxy,
            tun: std::fs::File::open("/dev/null").unwrap(),
            proxy_lost,
            proxy_finished: false,
        }));
        child.kill().await.unwrap();
        assert_eq!(child.egress_proxy_lost(), lost);
    }
}

/// A reaped leader frees its pid — the recorded pgid could belong
/// to a recycled group, so `signal` and the descendant sweep must
/// no longer target it.
#[tokio::test]
async fn group_signaling_stops_after_natural_exit() {
    let mut child = spawn_sh("exit 0");
    natural_exit(&mut child).await;
    tokio::time::timeout(std::time::Duration::from_secs(2), child.kill())
        .await
        .expect("kill must finish after the leader was reaped")
        .expect("repeated teardown");
    assert!(child.process_group_id().is_none());
    assert_eq!(
        child.signal(libc::SIGTERM).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
}

/// `try_wait` reaps too — the same guard must engage.
#[tokio::test]
async fn group_signaling_stops_after_try_wait() {
    let mut child = spawn_sh("exit 0");
    let status = loop {
        if let Some(s) = child.try_wait().expect("try_wait") {
            break s;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    };
    assert!(status.success());
    tokio::time::timeout(std::time::Duration::from_secs(2), child.kill())
        .await
        .expect("kill must finish after try_wait reaped the leader")
        .expect("repeated teardown");
    assert!(child.process_group_id().is_none());
    assert_eq!(
        child.signal(libc::SIGTERM).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
}

#[tokio::test]
async fn settling_an_exited_leader_waits_for_its_sweep() {
    let mut child = spawn_sh_with_cgroup("exit 23", false);
    let (release, gate) = std::sync::mpsc::channel::<()>();
    let run = child.sweep_coordinator.start(
        move || {
            let _ = gate.recv();
        },
        false,
    );
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if let Some(sweep) = child.polled_exit_sweep() {
                // Cancel a subscribed waiter as a signal or deadline could.
                tokio::select! {
                    biased;
                    _ = sweep => panic!("sweep must still be pending"),
                    _ = std::future::ready(()) => {}
                }
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("leader did not exit");
    assert!(child.try_wait().unwrap().is_none());
    assert!(!run.is_done());
    release.send(()).unwrap();
    let status = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        child.polled_exit_sweep().unwrap().await;
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            child.polled_exit_sweep().unwrap().await;
        }
    })
    .await
    .expect("released descendant sweep did not complete");
    assert_eq!(status.code(), Some(23));
    assert!(child.polled_exit_sweep().is_none());
}

/// While the leader is still alive the group must stay signalable —
/// the reaped guard must not regress descendant cleanup.
#[tokio::test]
async fn group_is_signaled_while_leader_lives() {
    let mut child = spawn_sh("sleep 30");
    assert!(child.process_group_id().is_some());
    child.signal(libc::SIGKILL).expect("signal group");
    let status = natural_exit(&mut child).await;
    assert!(status.code().is_none(), "SIGKILL leaves no exit code");
}

/// A `waitid` probe failure must surface from `try_wait`, not read
/// as "still running" forever. `SA_NOCLDWAIT` makes children exit
/// without ever becoming waitable, so the probe fails `ECHILD`
/// once the leader is gone — the exact unanswerable-probe shape
/// the guard now propagates. The disposition is process-global, so
/// the scenario runs in a re-executed copy of this test binary
/// (`MCP_WRIT_TEST_NOCLDWAIT_INNER`) and never mutates the host
/// test process. Exit codes: 0 = probe error surfaced, 2 = the
/// host did not honor SA_NOCLDWAIT (outer skips), anything else =
/// failure.
const NOCLDWAIT_INNER_ENV: &str = "MCP_WRIT_TEST_NOCLDWAIT_INNER";
const NOCLDWAIT_RC_UNSUPPORTED: i32 = 2;

#[tokio::test]
async fn try_wait_surfaces_unanswerable_waitid_probe() {
    if std::env::var_os(NOCLDWAIT_INNER_ENV).is_some() {
        noclwait_inner().await;
    }
    let exe = crate::testutil::current_test_exe();
    let out = std::process::Command::new(exe)
        .args([
            "--exact",
            "warden::child::tests::try_wait_surfaces_unanswerable_waitid_probe",
            "--test-threads=1",
        ])
        .env(NOCLDWAIT_INNER_ENV, "1")
        .output()
        .expect("spawn inner probe");
    match out.status.code() {
        Some(0) => {}
        Some(c) if c == NOCLDWAIT_RC_UNSUPPORTED => {
            eprintln!("skipping: host does not honor SA_NOCLDWAIT")
        }
        other => panic!(
            "inner probe exited {other:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        ),
    }
}

/// Inner leg of [`try_wait_surfaces_unanswerable_waitid_probe`] —
/// runs inside the re-executed binary only. Never returns: each
/// outcome is reported by process exit.
async fn noclwait_inner() -> ! {
    // SIGCHLD disposition with SA_NOCLDWAIT: children exit without
    // becoming waitable zombies.
    // SAFETY: `sigaction` is a POD struct — all-zero then the three
    // public fields assigned below names a valid disposition; the
    // handler is SIG_DFL, which is always sound.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
    sa.sa_flags = libc::SA_NOCLDWAIT;
    sa.sa_sigaction = libc::SIG_DFL;
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        libc::sigemptyset(&mut sa.sa_mask);
        if libc::sigaction(libc::SIGCHLD, &sa, std::ptr::null_mut()) != 0 {
            std::process::exit(NOCLDWAIT_RC_UNSUPPORTED);
        }
    }
    // `process::exit` below skips drops, so a cgroup would be left behind.
    let mut child = spawn_sh_with_cgroup("exit 0", false);
    for _ in 0..500 {
        match child.try_wait() {
            // The unanswerable probe surfaced — the fixed behavior.
            Err(e) if e.raw_os_error() == Some(libc::ECHILD) => std::process::exit(0),
            // A different probe failure is still a surfaced error —
            // fail rather than accept a wrong errno silently.
            Err(_) => std::process::exit(4),
            // The exited child stayed waitable — SA_NOCLDWAIT was
            // not honored on this host; outer skips.
            Ok(Some(_)) => std::process::exit(NOCLDWAIT_RC_UNSUPPORTED),
            Ok(None) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
        }
    }
    // Timed out with only "still running" answers — no verdict.
    std::process::exit(3)
}

/// Direct descendant signals must name a process instance, not just a
/// numeric pid. Signal 0 is the probe here: correct identity resolves,
/// while a mismatched start timestamp is refused before any signal can
/// reach a recycled pid.
#[test]
fn process_identity_validation_rejects_mismatched_start() {
    let mut child = std::process::Command::new("sh")
        .arg("-c")
        .arg("sleep 30")
        .spawn()
        .expect("spawn identity probe");
    let pid = child.id();
    let identity = reap::process_identity(pid).expect("process identity");
    let mismatched = reap::ProcessIdentity {
        pid,
        start: identity.start.wrapping_add(1),
    };
    let correct_probe = reap::signal_process_identity(identity, 0);
    let mismatched_probe = reap::signal_process_identity(mismatched, 0);
    let unchanged = reap::process_identity(pid) == Some(identity);
    let _ = child.kill();
    let _ = child.wait();
    assert!(correct_probe, "correct identity must be probeable");
    assert!(!mismatched_probe, "mismatched start must not be signaled");
    assert!(unchanged, "probes must not alter the live process");
}

/// The cleanup owner ends a leader that outlived its guard, and what the
/// leader started. A record whose start time names another instance of the
/// pid stops nothing and kills nothing.
#[cfg(target_os = "macos")]
#[test]
fn a_left_process_ends_with_its_tree_only_while_it_is_the_same() {
    use std::io::BufRead;
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    let mut leader = std::process::Command::new("sh")
        .args(["-c", "sleep 30 & echo $!; wait"])
        .stdout(std::process::Stdio::piped())
        .process_group(0)
        .spawn()
        .expect("spawn leader");
    let mut line = String::new();
    std::io::BufReader::new(leader.stdout.take().expect("stdout"))
        .read_line(&mut line)
        .expect("read the leader's child");
    let child: u32 = line.trim().parse().expect("the leader's child pid");
    let pid = leader.id();
    let identity = reap::process_identity(pid).expect("leader identity");
    let record = |start: u64| [pid.to_string(), start.to_string()];
    let stopped = |pid: u32| {
        let out = std::process::Command::new("ps")
            .args(["-o", "stat=", "-p", &pid.to_string()])
            .output()
            .expect("ps");
        String::from_utf8_lossy(&out.stdout).trim().starts_with('T')
    };

    reap::end_left_process(&record(identity.start.wrapping_add(1)));
    let spared = reap::process_identity(pid) == Some(identity)
        && reap::process_identity(child).is_some()
        && !stopped(pid)
        && !stopped(child);
    reap::end_left_process(&record(identity.start));
    let status = leader.wait().expect("wait leader");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while reap::process_identity(child).is_some() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let child_left = reap::process_identity(child).is_some();
    if child_left {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::kill(child as libc::pid_t, libc::SIGKILL) };
    }
    assert!(spared, "a record of another instance must touch nothing");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
    assert!(!child_left, "the leader's child outlived it");
}

/// One `/proc/<pid>/stat` line in the kernel's layout, with the three
/// fields the termination check depends on left to the caller.
#[cfg(target_os = "linux")]
fn stat_line(comm: &str, state: &str, threads: &str) -> String {
    format!(
        "4242 ({comm}) {state} 1 4242 4242 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 {threads} 0 25148375 0 0"
    )
}

/// Termination evidence is a zombie with no thread left, or a task the
/// kernel is releasing — nothing else, and never a line that does not
/// parse. `comm` is workload-controlled, so a name imitating the fields
/// behind it must not move the parse.
#[cfg(target_os = "linux")]
#[test]
fn stat_termination_requires_a_fully_exited_thread_group() {
    assert!(reap::stat_reports_terminated(&stat_line("sleep", "Z", "1")));
    assert!(reap::stat_reports_terminated(&stat_line("sleep", "X", "0")));
    // A leader that ended with `pthread_exit` while another thread runs.
    assert!(!reap::stat_reports_terminated(&stat_line(
        "python3", "Z", "2"
    )));
    for state in ["R", "S", "D", "T", "t", "I"] {
        assert!(
            !reap::stat_reports_terminated(&stat_line("sleep", state, "1")),
            "state {state} is a live process"
        );
    }
    let forged = stat_line("x) Z 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 1 (y", "S", "1");
    assert!(!reap::stat_reports_terminated(&forged));
    assert!(!reap::stat_reports_terminated("4242 (sleep) Z 1 4242"));
    assert!(!reap::stat_reports_terminated("4242 (sleep) X 1 4242"));
    assert!(!reap::stat_reports_terminated(&stat_line(
        "sleep", "Z", "many"
    )));
    assert!(!reap::stat_reports_terminated(&stat_line(
        "sleep", "X", "many"
    )));
    assert!(!reap::stat_reports_terminated("no comm on this line"));
}

/// Block until `pid`, a child of this process, has exited, and leave it
/// unreaped: `WNOWAIT` reports the exit without consuming the zombie.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn wait_until_zombie(pid: u32) {
    loop {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: `info` is a live out-buffer and `pid` is our own child.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ret = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if ret == 0 {
            return;
        }
        let error = std::io::Error::last_os_error();
        assert_eq!(
            error.raw_os_error(),
            Some(libc::EINTR),
            "waitid for the zombie probe failed: {error}"
        );
    }
}

/// A killed process that nobody has waited for keeps its process table
/// entry and start timestamp, but it is over. The teardown probe must read
/// it as exit evidence: a descendant orphaned onto this guard stays in exactly
/// this state until the guard's own wait, so reading it as a live identity
/// reported every such descendant as surviving the sweep. Nor may a signal
/// still be aimed at it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn unreaped_zombie_is_exit_evidence_not_a_live_identity() {
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn zombie probe");
    let pid = child.id();
    let identity = reap::process_identity(pid).expect("process identity");
    let running = reap::observe_process_identity(identity);
    child.kill().expect("kill zombie probe");
    wait_until_zombie(pid);
    let still_listed = reap::process_identity(pid) == Some(identity);
    let zombie = reap::observe_process_identity(identity);
    let zombie_gone = reap::process_identity_definitely_gone(identity);
    let zombie_signaled = reap::signal_process_identity(identity, 0);
    child.wait().expect("reap zombie probe");
    assert_eq!(running, reap::ProcessIdentityObservation::Same);
    assert_eq!(
        still_listed,
        cfg!(target_os = "linux"),
        "only Linux lists an unreaped zombie by its identity"
    );
    assert_eq!(zombie, reap::ProcessIdentityObservation::Exited);
    assert!(zombie_gone, "a zombie is positive evidence of exit");
    assert!(!zombie_signaled, "a terminated instance is not signaled");
    assert!(
        reap::process_identity_definitely_gone(identity),
        "the reaped pid must stay gone"
    );
}

/// `Z` is only the state of the thread-group leader. A process whose main
/// thread ended with `pthread_exit` shows it while its other threads keep
/// running, and that process must never read as gone — the teardown probe
/// would then pass over a live descendant. Python builds such a process
/// without a helper binary.
#[cfg(target_os = "linux")]
#[test]
fn zombie_leader_with_a_running_thread_is_not_exit_evidence() {
    use std::io::BufRead;

    if std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_err()
    {
        crate::testutil::skip_unless_required("python3 is unavailable");
        return;
    }
    let mut child = std::process::Command::new("python3")
        .arg("-c")
        .arg(
            "import ctypes, threading, time\n\
             threading.Thread(target=time.sleep, args=(30,)).start()\n\
             print('ready', flush=True)\n\
             ctypes.CDLL(None).pthread_exit(None)\n",
        )
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn zombie-leader probe");
    let pid = child.id();
    let identity = reap::process_identity(pid).expect("process identity");
    let mut ready = String::new();
    let _ =
        std::io::BufReader::new(child.stdout.take().expect("probe stdout")).read_line(&mut ready);
    // The leader thread exits right after the line; give it five seconds.
    let mut leader_stat = String::new();
    for _ in 0..200 {
        leader_stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        let state = leader_stat
            .rsplit_once(')')
            .and_then(|(_, tail)| tail.split_whitespace().next());
        if state == Some("Z") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let threads_alive = std::fs::read_dir(format!("/proc/{pid}/task"))
        .map(|tasks| tasks.count())
        .unwrap_or(0);
    let observed = reap::observe_process_identity(identity);
    let gone = reap::process_identity_definitely_gone(identity);
    let _ = child.kill();
    let _ = child.wait();
    if ready.trim() != "ready" || !leader_stat.contains(") Z ") || threads_alive < 2 {
        crate::testutil::skip_unless_required(&format!(
            "this python3 did not produce a zombie leader with a live thread \
             (ready={ready:?}, tasks={threads_alive}, stat={leader_stat:?})"
        ));
        return;
    }
    assert!(
        !reap::stat_reports_terminated(&leader_stat),
        "a zombie leader with live threads is not terminated: {leader_stat}"
    );
    assert_eq!(observed, reap::ProcessIdentityObservation::Same);
    assert!(!gone, "live threads must keep the identity present");
}

/// A killed process ends when it next runs, which a busy system can delay:
/// the sweep waits for it, and still names one that does not end in time.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_process_that_ends_late_is_waited_for_and_a_live_one_is_named() {
    use std::time::{Duration, Instant};
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep");
    let identity = reap::process_identity(child.id()).expect("child identity");
    let live = reap::still_present_after(vec![identity], Duration::from_millis(50));

    let killer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        child.kill().expect("kill sleep");
        child
    });
    let started = Instant::now();
    let left = reap::still_present_after(vec![identity], Duration::from_secs(20));
    let waited = started.elapsed();
    killer.join().unwrap().wait().unwrap();

    assert_eq!(live, [identity], "a live process must be named");
    assert!(left.is_empty(), "the process had ended: {left:?}");
    assert!(
        waited < Duration::from_secs(10),
        "waited on after the end: {waited:?}"
    );
}

/// While one generation is active, another teardown request must join
/// it rather than queue a second scan/signal pass; once that generation
/// completes, a later request starts a fresh one. The controlled work
/// item runs through the same coordinator path as production but blocks
/// on a channel, so serialization is deterministic instead of depending
/// on process-table scan timing.
#[tokio::test]
async fn sweep_coordinator_serializes_active_generation() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let coordinator = DescendantSweepCoordinator::new();
    let runs = std::sync::Arc::new(AtomicUsize::new(0));
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();

    let first_runs = runs.clone();
    let first = coordinator.start(
        move || {
            first_runs.fetch_add(1, Ordering::SeqCst);
            let _ = entered_tx.send(());
            let _ = release_rx.recv_timeout(std::time::Duration::from_secs(5));
        },
        false,
    );
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("first sweep generation did not start");

    let second_runs = runs.clone();
    let second = coordinator.start(
        move || {
            second_runs.fetch_add(1, Ordering::SeqCst);
        },
        false,
    );
    assert!(
        std::sync::Arc::ptr_eq(&first, &second),
        "concurrent request must join the active generation"
    );
    release_tx.send(()).expect("release first generation");
    first.wait_sync();
    second.wait_sync();
    assert_eq!(runs.load(Ordering::SeqCst), 1);
    // No async receiver existed while this generation finished. Completion
    // must still be recorded for a subscriber created only afterwards —
    // `watch::Sender::send` would drop the update in exactly that case.
    tokio::time::timeout(std::time::Duration::from_secs(1), first.wait_async())
        .await
        .expect("late async waiter must observe completion");

    let third_runs = runs.clone();
    let third = coordinator.start(
        move || {
            third_runs.fetch_add(1, Ordering::SeqCst);
        },
        false,
    );
    assert!(
        !std::sync::Arc::ptr_eq(&first, &third),
        "a request after completion must start a new generation"
    );
    third.wait_sync();
    assert_eq!(runs.load(Ordering::SeqCst), 2);
}

/// Best-effort cleanup for the integration escapee when an assertion
/// fails mid-test. The guard uses the same identity-validated signal as
/// production, so a recycled pid is never a cleanup target.
#[cfg(any(target_os = "linux", target_os = "macos"))]
struct IdentityKillGuard(reap::ProcessIdentity);

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Drop for IdentityKillGuard {
    fn drop(&mut self) {
        let _ = reap::signal_process_identity(self.0, libc::SIGKILL);
    }
}

/// `ps` process state for the zombie-aware exit poll: `None` means the
/// pid is gone; a state beginning with `Z` means it has exited but not
/// yet been reaped. Anything else is still a live process.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn process_state(pid: u32) -> Option<String> {
    let out = std::process::Command::new("ps")
        .arg("-o")
        .arg("stat=")
        .arg("-p")
        .arg(pid.to_string())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let state = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!state.is_empty()).then_some(state)
}

/// A group escapee must still be captured through its live parent link
/// and killed by the real async teardown path. The Python child leaves
/// the process group with `setsid` but remains the leader's child, so
/// group escalation alone cannot reach it; only the pre-kill ancestry
/// capture can.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn kill_captures_setsid_escapee_before_group_escalation() {
    if std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("skipping: python3 is unavailable");
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let pidfile = dir.path().join("escapee.pid");
    let script = format!(
        "python3 -c 'import os,sys,time,pathlib; os.setsid(); pathlib.Path(sys.argv[1]).write_text(str(os.getpid())); time.sleep(30)' \"{}\" & wait",
        pidfile.display()
    );
    // No cgroup: its kill sweep would reach the escapee first.
    let mut child = spawn_sh_with_cgroup(&script, false);
    let mut escapee_pid = None;
    for _ in 0..200 {
        if let Ok(text) = std::fs::read_to_string(&pidfile)
            && let Ok(pid) = text.trim().parse::<u32>()
        {
            escapee_pid = Some(pid);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let escapee_pid = escapee_pid.expect("escapee pid file did not yield a valid u32 pid");
    let escapee_identity = reap::process_identity(escapee_pid).expect("escapee identity");
    let _cleanup = IdentityKillGuard(escapee_identity);
    child.kill().await.expect("kill child tree");

    // Bounded five-second poll. `kill(pid, 0)` alone is not the success
    // condition: an exited child can remain a zombie until launchd/init
    // reaps it, and signal-zero on that zombie is not evidence that it
    // survived SIGKILL. Success is therefore exactly "pid absent" or
    // "ps reports a zombie state"; every other state is a live escapee.
    let mut last_state = None;
    let mut exited = false;
    for _ in 0..200 {
        last_state = process_state(escapee_pid);
        if last_state
            .as_deref()
            .is_none_or(|state| state.starts_with('Z'))
        {
            exited = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        exited,
        "setsid escapee pid {escapee_pid} survived teardown (last ps state: {last_state:?})"
    );
}

/// The wait publishes the leader's exit before the sweep is allowed to
/// send its first termination signal. EOF on the workload stdout remains
/// part of the assertion: the teardown that releases the pipe must not
/// make that EOF look like a relay-first close.
#[tokio::test]
async fn natural_exit_is_published_before_descendants_release_stdout() {
    const NAME: &str =
        "warden::child::tests::natural_exit_is_published_before_descendants_release_stdout";
    if crate::testutil::run_in_isolated_test_process(NAME) {
        return;
    }
    use std::io::Read;
    use std::time::Duration;

    let (mut reader, writer) = std::io::pipe().unwrap();
    let mut child = spawn_sh_with_stdout("sleep 30 & exit 5", true, Some(writer.into()));
    let observed = std::sync::Arc::new(ExitObserved::default());
    assert!(!observed.get());
    let eof = tokio::task::spawn_blocking(move || {
        let mut sink = Vec::new();
        reader.read_to_end(&mut sink).unwrap();
    });

    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    super::descendant::install_before_sweep_hook(entered_tx, release_rx);
    let before_first_signal = {
        let observed = observed.clone();
        tokio::task::spawn_blocking(move || {
            entered_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("the descendant sweep did not reach its first-signal boundary");
            observed.get()
        })
    };
    let wait = child.wait_for_natural_exit_observing(&observed);
    tokio::pin!(wait);
    tokio::pin!(before_first_signal);
    let published = tokio::select! {
        result = tokio::time::timeout(Duration::from_secs(10), &mut before_first_signal) => {
            result
                .expect("the first-signal boundary task did not finish")
                .expect("the first-signal boundary task panicked")
        }
        _exit = &mut wait => {
            panic!("the natural-exit wait finished before the sweep's first-signal boundary");
        }
    };
    assert!(
        published,
        "the sweep reached its first-signal boundary before the leader exit was published"
    );
    release_tx.send(()).unwrap();
    let exit = tokio::time::timeout(Duration::from_secs(10), &mut wait)
        .await
        .expect("the natural-exit wait did not return");
    assert!(matches!(exit, NaturalExit::Exited(Ok(status)) if status.code() == Some(5)));
    tokio::time::timeout(Duration::from_secs(10), eof)
        .await
        .expect("the leader's child kept stdout open after the wait")
        .unwrap();
}

/// A requested probe ends the pause between two exit probes — whether the
/// request came before the pause or during it — so the wait does not sit
/// out its poll interval after the relay loop found the leader gone.
#[tokio::test]
async fn requested_probe_cuts_the_poll_interval_short() {
    use std::time::{Duration, Instant};

    let observed = running::ExitObserved::default();
    observed.request_probe();
    let started = Instant::now();
    observed.next_probe(Duration::from_secs(60)).await;
    tokio::join!(observed.next_probe(Duration::from_secs(60)), async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        observed.request_probe();
    });
    let waited = started.elapsed();
    assert!(
        waited < Duration::from_secs(20),
        "the pauses ran to their intervals: {waited:?}"
    );
    // Without a request the pause is the interval.
    let started = Instant::now();
    observed.next_probe(Duration::from_millis(100)).await;
    assert!(started.elapsed() >= Duration::from_millis(100));
}

/// The detached probe answers for the leader without borrowing the child:
/// `false` while it runs, `true` once it has exited and is not yet reaped.
#[tokio::test]
async fn leader_exit_probe_follows_the_unreaped_leader() {
    use std::time::Duration;

    let mut child = spawn_sh("sleep 30");
    let exited = child.leader_exit_probe();
    assert!(!exited(), "a running leader was reported as exited");
    // SAFETY: the pid is this test's own unreaped child.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sent = unsafe { libc::kill(child.id().unwrap() as libc::pid_t, libc::SIGTERM) };
    assert_eq!(sent, 0);
    tokio::time::timeout(Duration::from_secs(10), async {
        while !exited() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the probe never saw the leader's exit");
    assert!(child.leader_has_exited().unwrap());
    let exit = child.wait_for_natural_exit().await;
    assert!(matches!(exit, NaturalExit::Exited(Ok(status)) if !status.success()));
    // Reaped: the pid may be reused, and the probe is not consulted again.
}

/// The leader's exit ends the pause between two exit probes. The fallback
/// timer is held pending under the test's control, so completion can come
/// only from the leader's pidfd on Linux or `SIGCHLD` elsewhere; the outer
/// timeout merely bounds a broken wait.
#[cfg(unix)]
#[tokio::test]
async fn leader_exit_is_noticed_before_the_poll_interval_ends() {
    use std::time::Duration;

    let mut child = spawn_sh("exec sleep 30");
    let pid = child.id().unwrap();
    #[cfg(target_os = "linux")]
    let armed = running::LeaderExitWake::open(Some(pid)).armed();
    #[cfg(not(target_os = "linux"))]
    let armed = running::ChildExitSignal::open().armed();
    if !armed {
        crate::testutil::skip_unless_required("no wake-up for the leader's exit");
        return;
    }
    let observed = ExitObserved::default();
    observed.hold_timed_probes();
    let wait = child.wait_for_natural_exit_observing(&observed);
    tokio::pin!(wait);
    let probe_wait_started = observed.probe_wait_started();
    tokio::pin!(probe_wait_started);
    tokio::select! {
        () = &mut probe_wait_started => {}
        _result = tokio::time::timeout(Duration::from_secs(10), &mut wait) => {
            panic!("the wait finished before entering its held probe pause");
        }
    }
    // SAFETY: the pid is this test's own unreaped child.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sent = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
    assert_eq!(sent, 0);
    let exit = tokio::time::timeout(Duration::from_secs(10), &mut wait)
        .await
        .expect("the natural-exit wait did not return without its fallback timer");
    assert!(
        observed.get(),
        "the wait completed without publishing the leader's exit"
    );
    assert!(matches!(exit, NaturalExit::Exited(Ok(status)) if !status.success()));
}

/// The wake-up fires once for an exited leader, which it leaves unreaped,
/// and is silent from then on — as it always is without a pidfd, where the
/// timed poll alone ends a pause.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn leader_exit_wake_fires_once_and_not_without_a_pidfd() {
    use std::time::Duration;

    let mut unarmed = running::LeaderExitWake::open(None);
    assert!(!unarmed.armed());
    assert!(
        tokio::time::timeout(Duration::from_millis(50), unarmed.exited())
            .await
            .is_err(),
        "a wake-up without a pidfd fired"
    );

    let mut child = spawn_sh("exec sleep 30");
    let pid = child.id().unwrap();
    let mut wake = running::LeaderExitWake::open(Some(pid));
    if !wake.armed() {
        crate::testutil::skip_unless_required("no pidfd for the leader's exit wake-up");
        return;
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(100), wake.exited())
            .await
            .is_err(),
        "the wake-up fired for a running leader"
    );
    // A pause that ended some other way leaves it armed for the next one.
    assert!(wake.armed());
    // SAFETY: the pid is this test's own unreaped child.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sent = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
    assert_eq!(sent, 0);
    tokio::time::timeout(Duration::from_secs(10), wake.exited())
        .await
        .expect("the leader's exit did not end the pause");
    // The probe the wake-up leads to sees the exit.
    assert!(child.leader_has_exited().unwrap());
    assert!(!wake.armed());
    assert!(
        tokio::time::timeout(Duration::from_millis(50), wake.exited())
            .await
            .is_err(),
        "the wake-up fired a second time"
    );
    let exit = child.wait_for_natural_exit().await;
    assert!(matches!(exit, NaturalExit::Exited(Ok(status)) if !status.success()));
}

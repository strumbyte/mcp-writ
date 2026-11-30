use super::*;

fn spawn_sh(script: &str) -> RunningChild {
    let mut cmd = tokio::process::Command::new("sh");
    cmd.arg("-c").arg(script);
    // `let _` off Linux — the tag only matters to the Linux orphan
    // sweep, which attributes this session's escapees by marker value.
    let _launch_tag = apply_unix_process_group_tokio(&mut cmd);
    let child = cmd.spawn().expect("spawn sh");
    let pgid = child.id().unwrap_or(0);
    // Mirror the production spawn path: a supervised leader is
    // registered with its tag until teardown removes it.
    #[cfg(target_os = "linux")]
    reap::register_launch_root(pgid, _launch_tag);
    RunningChild {
        stdin: None,
        stdout: None,
        unotify_listener: None,
        inner: RunningChildInner::Tokio(Box::new(child)),
        pgid,
        reaped: false,
        sweep_coordinator: DescendantSweepCoordinator::new(),
        #[cfg(unix)]
        post_exit_sweep_first: None,
        #[cfg(unix)]
        post_exit_sweep_second: None,
        #[cfg(target_os = "linux")]
        lifetime_cgroup: LifetimeCgroup::try_adopt("test", pgid),
        #[cfg(target_os = "linux")]
        namespaced: None,
        #[cfg(target_os = "linux")]
        namespaced_report: None,
        #[cfg(target_os = "linux")]
        namespaced_lifetime_boundary: false,
        #[cfg(target_os = "macos")]
        _tmpdir: None,
    }
}

/// `wait_for_natural_exit` → the leader's own status; a supervision
/// loss fails the test (these children are never namespaced).
async fn natural_exit(child: &mut RunningChild) -> std::process::ExitStatus {
    match child.wait_for_natural_exit().await {
        NaturalExit::Exited(status) => status.expect("natural exit status"),
        #[cfg(target_os = "linux")]
        NaturalExit::SupervisionLost(detail) => {
            panic!("unexpected supervision loss: {detail}")
        }
    }
}

/// A reaped leader frees its pid — the recorded pgid could belong
/// to a recycled group, so `signal` and the descendant sweep must
/// no longer target it.
#[tokio::test]
async fn group_signaling_stops_after_natural_exit() {
    let mut child = spawn_sh("exit 0");
    natural_exit(&mut child).await;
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
    assert!(child.process_group_id().is_none());
    assert_eq!(
        child.signal(libc::SIGTERM).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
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
    let exe = std::env::current_exe().expect("current test binary"); // nosemgrep: rust.lang.security.current-exe.current-exe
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
    let mut child = spawn_sh("exit 0");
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
    let mut child = spawn_sh(&script);
    #[cfg(target_os = "linux")]
    {
        child.lifetime_cgroup = None;
    }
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

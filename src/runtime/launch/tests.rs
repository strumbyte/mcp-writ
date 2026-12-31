use super::error::FailCtx;
use super::observations::weakened_os_tokens;
#[cfg(any(target_os = "linux", windows))]
use super::session::{LaunchFaultInjection, arm_launch_fault_injection};
use super::*;
use crate::audit_log::AuditLogger;
use crate::enforcement::{
    ControlPhase, ControlState, EnforcementObservation, ObservationBasis, SandboxBackend,
};
use crate::execution::ExecutionTarget;
use crate::policy::Policy;
#[cfg(any(target_os = "linux", windows))]
use crate::policy::{HashEntry, HashType};
#[cfg(any(target_os = "linux", windows))]
use crate::runtime::lifecycle::SessionAuditContext;
#[cfg(any(target_os = "linux", windows))]
use crate::runtime::wait::ReportTarget;
use crate::verifier::identity::LaunchIdentity;
use crate::warden::Warden;

fn obs(control: &'static str, state: ControlState) -> EnforcementObservation {
    EnforcementObservation {
        control,
        state,
        basis: ObservationBasis::MechanismResult,
        phase: ControlPhase::Spawn,
        restriction: None,
        reason: None,
    }
}

/// Every OS control verified — no weakening tokens on the record.
#[test]
fn weakened_os_tokens_silent_on_full_enforcement() {
    let observations = vec![
        obs("os.privileges", ControlState::Verified),
        obs("os.fs", ControlState::Verified),
        obs("os.net.outbound", ControlState::Verified),
        obs("launch.identity", ControlState::Verified),
        obs("rpc.tools", ControlState::Unknown),
    ];
    assert_eq!(weakened_os_tokens(&observations), "");
}

/// A tolerated partial/absent application names the affected
/// controls with the same state vocabulary the report uses.
#[test]
fn weakened_os_tokens_names_degraded_controls() {
    let observations = vec![
        obs("os.fs", ControlState::PartiallyApplied),
        obs("os.net.outbound", ControlState::NotApplied),
        obs("os.syscalls", ControlState::Verified),
    ];
    assert_eq!(
        weakened_os_tokens(&observations),
        " os.fs=partially_applied os.net.outbound=not_applied"
    );
}

/// Non-OS observations never leak into the token list, and `unknown`
/// stays silent — an observation limit is not a tolerated weakening.
#[test]
fn weakened_os_tokens_excludes_non_os_and_unknown() {
    let observations = vec![
        obs("os.sandbox", ControlState::Unknown),
        obs("os.fs", ControlState::Unknown),
        obs("launch.env", ControlState::Failed),
        obs("launch.identity", ControlState::Failed),
        obs("rpc.tools", ControlState::Failed),
    ];
    assert_eq!(weakened_os_tokens(&observations), "");
}

/// An OS control whose apply failed beside a completed spawn is a
/// weakening too — it must not read as full enforcement.
#[test]
fn weakened_os_tokens_records_failed_os_control() {
    let observations = vec![
        obs("os.fs", ControlState::Failed),
        obs("os.privileges", ControlState::Verified),
    ];
    assert_eq!(weakened_os_tokens(&observations), " os.fs=failed");
}

/// `Warden::sandbox_backend` names the mechanism this host's
/// sandboxed dispatch is bound to — the value `enforcement.backend`
/// and the `backend=` detail token report. A caller-side sandbox
/// skip maps to `SandboxBackend::None` at the call site, not here;
/// a mechanism absent on this host binds to no backend and reports
/// `None` instead.
#[test]
fn sandbox_backend_matches_platform_dispatch() {
    let warden = Warden::new(Policy::default());
    #[cfg(target_os = "linux")]
    assert_eq!(warden.sandbox_backend(), SandboxBackend::LandlockSeccomp);
    #[cfg(target_os = "macos")]
    assert_eq!(warden.sandbox_backend(), SandboxBackend::SandboxExec);
    #[cfg(target_os = "windows")]
    assert_eq!(warden.sandbox_backend(), SandboxBackend::AppContainer);
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    assert_eq!(warden.sandbox_backend(), SandboxBackend::None);

    #[cfg(target_os = "windows")]
    {
        let psec = Warden::with_windows_mechanism(
            Policy::default(),
            crate::execution::WindowsNativeMechanism::Psec,
        );
        assert_eq!(psec.sandbox_backend(), SandboxBackend::Psec);
    }

    // A requested mechanism that does not exist on this host binds
    // to no backend — the launch refuses rather than report a
    // mechanism the dispatch can never run under.
    #[cfg(not(target_os = "windows"))]
    {
        let psec = Warden::with_windows_mechanism(
            Policy::default(),
            crate::execution::WindowsNativeMechanism::Psec,
        );
        assert_eq!(psec.sandbox_backend(), SandboxBackend::None);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn only_the_guest_emitter_can_claim_pid1_on_legacy_dispatch() {
    let logger = AuditLogger::to_tracing();
    for (component, guest) in [(Emitter::Guest, true), (Emitter::Host, false)] {
        let mut policy = Policy::default();
        policy.sandbox.require_lifetime_boundary = true;
        let prepared = PreparedLaunch::new(
            LaunchConfig {
                argv: vec!["/bin/true".to_owned()],
                policy,
                fail_on: FailOn::None,
                dry_run: false,
                skip_sandbox: false,
                skip_reason: None,
                spawned_log_label: "test",
                policy_context: None,
                launch_id: None,
                workload_tmpdir: None,
                windows_mechanism: None,
                linux_mechanism: None,
                dns_upstream: None,
                component,
                max_frame_bytes: crate::framing::DEFAULT_MAX_FRAME_BYTES,
            },
            &logger,
        );
        assert!(!prepared.has_hashes);
        assert_eq!(prepared.warden.guest_entrypoint, guest);
    }
}

/// PR-26 — the legacy dispatch (`linux_mechanism: None`, the
/// in-guest runner's contract) must refuse a UDP-covered allow
/// under deny-all before spawn: the native route's socket pin
/// would make the grant dead policy. The refusal rides
/// `LaunchError::Spawn` carrying the "dead policy" evidence the
/// selection verdict produces.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn legacy_dispatch_refuses_udp_allow_under_deny_all() {
    let mut policy = Policy::default();
    policy.network.outbound.egress_rules = vec![crate::policy::EgressRule {
        allow: true,
        dest: crate::policy::EgressDest::Host("203.0.113.5".to_string()),
        proto: crate::policy::EgressProto::Udp,
        port: Some(53),
    }];
    let logger = AuditLogger::to_tracing();
    let err = launch(
        LaunchConfig {
            argv: vec!["/bin/true".to_string()],
            policy,
            fail_on: FailOn::None,
            dry_run: false,
            skip_sandbox: false,
            skip_reason: None,
            spawned_log_label: "test",
            policy_context: None,
            launch_id: None,
            workload_tmpdir: None,
            windows_mechanism: None,
            linux_mechanism: None,
            dns_upstream: None,
            component: Emitter::Host,
            max_frame_bytes: crate::framing::DEFAULT_MAX_FRAME_BYTES,
        },
        &logger,
    )
    .await
    .err()
    .expect("a UDP allow under deny-all must refuse on the legacy dispatch");
    let LaunchError {
        kind: LaunchErrorKind::Spawn { source, .. },
        report,
        ..
    } = err
    else {
        panic!("expected LaunchError::Spawn");
    };
    assert!(
        source.to_string().contains("dead policy"),
        "source: {source}"
    );
    let detail = report
        .result
        .as_ref()
        .and_then(|r| r.detail.as_deref())
        .unwrap_or("");
    assert!(
        detail.contains("linux egress policy refused"),
        "detail: {detail}"
    );
    // The target must not claim a mechanism — nothing was bound.
    assert!(
        report.target.native_linux_mechanism.is_none(),
        "refused launch must not record a bound mechanism: {:?}",
        report.target
    );
}

/// A `Some(_)` request reaches selection instead — a policy both
/// routes refuse (an IPv6 + UDP-covering allow: v6 is dropped on
/// the namespaced route and the rule is dead on the native one)
/// surfaces the selection's verdict on every host, never the
/// legacy-only gate's `linux egress policy refused` detail.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn explicit_request_uses_selection_not_the_legacy_gate() {
    let mut policy = Policy::default();
    policy.network.outbound.egress_rules = vec![crate::policy::EgressRule {
        allow: true,
        dest: crate::policy::EgressDest::Cidr("2001:db8::/32".to_string()),
        proto: crate::policy::EgressProto::Any,
        port: None,
    }];
    let logger = AuditLogger::to_tracing();
    let err = launch(
        LaunchConfig {
            argv: vec!["/bin/true".to_string()],
            policy,
            fail_on: FailOn::None,
            dry_run: false,
            skip_sandbox: false,
            skip_reason: None,
            spawned_log_label: "test",
            policy_context: None,
            launch_id: None,
            workload_tmpdir: None,
            windows_mechanism: None,
            linux_mechanism: Some(crate::execution::LinuxMechanismRequest::Auto),
            dns_upstream: None,
            component: Emitter::Host,
            max_frame_bytes: crate::framing::DEFAULT_MAX_FRAME_BYTES,
        },
        &logger,
    )
    .await
    .err()
    .expect("a policy no route satisfies must refuse pre-spawn");
    let LaunchError {
        kind: LaunchErrorKind::Spawn { .. },
        report,
        ..
    } = err
    else {
        panic!("expected LaunchError::Spawn");
    };
    let detail = report
        .result
        .as_ref()
        .and_then(|r| r.detail.as_deref())
        .unwrap_or("");
    assert!(
        detail.contains("linux egress mechanism selection refused"),
        "detail: {detail}"
    );
    assert!(
        !detail.contains("linux egress policy refused"),
        "detail: {detail}"
    );
}

/// `TakeIo` carries the already-spawned child — `into_report` must run
/// the kill → wait → drop sequence exactly once, so a stdio failure
/// can never leave the workload running behind a `failed` report.
#[tokio::test]
async fn into_report_reaps_the_take_io_child() {
    let warden = Warden::new(Policy::default());
    // A sleeper that stays alive until killed: `cmd /q` blocks reading
    // our stdin pipe on Windows, `cat` does the same on Unix. The exe
    // is spelled absolute — this spawn API takes a resolved program,
    // not a PATH lookup.
    // The spawn API takes an argv[0]-inclusive vector — `argv[0]` is
    // the process name, `argv[1..]` the real arguments (`argv[0]` alone
    // is used verbatim as the command line's first token; an empty
    // vector is refused outright).
    #[cfg(windows)]
    let (exe, argv) = (
        crate::trusted_path::system32_path("cmd.exe")
            .expect("cmd.exe must resolve from the system directory"),
        // `/d` disables cmd's AutoRun commands — a registered AutoRun
        // could otherwise change how the fixture reads stdin — and
        // `/q` turns echo off. With no command to run, cmd then blocks
        // on our stdin pipe.
        vec!["cmd.exe".to_string(), "/d".to_string(), "/q".to_string()],
    );
    #[cfg(unix)]
    let descendant_dir = tempfile::tempdir().expect("create descendant fixture directory");
    #[cfg(unix)]
    let descendant_pidfile = descendant_dir.path().join("descendant.pid");
    // Unix: make the direct child exit immediately after spawning a
    // descendant. Cleanup must not treat the leader's own exit as proof
    // that the descendant tree is gone.
    #[cfg(unix)]
    let (exe, argv) = (
        std::path::PathBuf::from("/bin/sh"),
        vec![
            "sh".to_string(),
            "-c".to_string(),
            "sleep 120 & echo $! > \"$1\"; exit 0".to_string(),
            "sh".to_string(),
            descendant_pidfile.display().to_string(),
        ],
    );
    let attempt = warden.spawn_unsandboxed_async_exe_with_report(
        &exe,
        &argv,
        &crate::warden::SpawnOptions::default(),
        "test",
        false,
    );
    let child = attempt.outcome.expect("unsandboxed spawn must succeed");
    let pid = child.id().expect("spawned child must carry a pid");
    #[cfg(unix)]
    {
        // Let the fixture reach its descendant-spawn/leader-exit point
        // before cleanup starts; otherwise the test would only repeat the
        // live-leader case.
        for _ in 0..20 {
            if descendant_pidfile.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(
            descendant_pidfile.exists(),
            "the fixture did not spawn/publish its descendant before cleanup"
        );
        for _ in 0..20 {
            if unix_leader_exited_unreaped(pid) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(
            unix_leader_exited_unreaped(pid),
            "the fixture leader did not exit before cleanup"
        );
    }
    #[cfg(unix)]
    let descendant: u32 = std::fs::read_to_string(&descendant_pidfile)
        .expect("the fixture must publish its descendant pid")
        .trim()
        .parse()
        .expect("descendant pid must be numeric");
    #[cfg(target_os = "linux")]
    let descendant_pidfd = linux_pidfd(descendant);
    #[cfg(all(unix, not(target_os = "linux")))]
    let descendant_pidfd = None::<std::os::fd::OwnedFd>;
    #[cfg(unix)]
    assert!(
        !descendant_exited(descendant, descendant_pidfd.as_ref()),
        "the descendant must be alive before cleanup"
    );
    #[cfg(unix)]
    let mut descendant_guard = DescendantCleanupGuard {
        pid: descendant,
        #[cfg(target_os = "linux")]
        pidfd: linux_pidfd(descendant),
    };
    // A `SYNCHRONIZE`-only handle to the *original* process object,
    // opened before cleanup hands the child to the error — after
    // `into_report` its signaled state tells whether that process
    // exited, which reopen-by-pid can never prove (a reused pid or a
    // surviving stray handle would still open).
    #[cfg(windows)]
    let mut exit_probe = take_io_test_exit_probe(pid);
    #[cfg(unix)]
    let mut cleanup_guard = TakeIoCleanupGuard::new(pid);
    // The fixture must be alive *and* blocked before cleanup — a child
    // that already exited would let `into_report` pass without proving
    // anything about a live workload's reap.
    #[cfg(windows)]
    assert!(
        !exit_probe.exited(),
        "the fixture child must be running (unsignaled) before into_report"
    );

    let logger = AuditLogger::to_tracing();
    let fail = FailCtx {
        workers: Vec::new(),
        audit_logger: &logger,
        launch_id: uuid::Uuid::new_v4(),
        target: ExecutionTarget::native(),
        policy_context: None,
        dry_run: false,
        backend: warden.sandbox_backend(),
        component: Emitter::Host,
    };
    let report = fail.fail(
        warden.enforcement_plan(
            None,
            "",
            &crate::warden::SpawnOptions::default(),
            Some("test"),
            false,
        ),
        Vec::new(),
        LaunchIdentity::for_launch(&argv, &[]).finish(),
        "stdio capture failed".to_string(),
    );
    let err = fail.err(
        LaunchErrorKind::TakeIo {
            child: Box::new(child),
            keeps: Box::default(),
        },
        report,
    );
    // Bound the cleanup itself: the TakeIo child blocks on stdin, so a
    // broken reap would hang here rather than fail. On timeout the
    // fixture is terminated through a fresh pid-level handle —
    // independent of whatever `into_report` left behind — so the test
    // fails without leaving a stray child running.
    let mut cleanup = Box::pin(err.into_report());
    let report = match tokio::time::timeout(std::time::Duration::from_secs(30), &mut cleanup).await
    {
        Ok(report) => report,
        Err(_) => {
            // Dropping the timed-out future drops the RunningChild it owns:
            // Unix start_kill does not reap, so the pid still names this
            // fixture when the guard unwinds; Windows cleanup uses the
            // original object handle, never a reopened pid.
            drop(cleanup);
            panic!("into_report did not reap the TakeIo child within 30s");
        }
    };

    // The guard stays armed across exactly the liveness assertion, then is
    // disarmed before later report assertions where the child is known dead.
    #[cfg(unix)]
    assert!(
        !take_io_test_process_alive(pid),
        "the TakeIo child (pid {pid}) is still running after into_report"
    );
    #[cfg(unix)]
    cleanup_guard.disarm();
    #[cfg(unix)]
    {
        let mut gone = descendant_exited(descendant, descendant_pidfd.as_ref());
        for _ in 0..20 {
            if gone {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
            gone = descendant_exited(descendant, descendant_pidfd.as_ref());
        }
        assert!(
            gone,
            "the descendant (pid {descendant}) survived direct-child cleanup"
        );
        descendant_guard.disarm();
    }
    #[cfg(windows)]
    assert!(
        exit_probe.exited(),
        "the TakeIo child (pid {pid}) is still running after into_report"
    );
    #[cfg(windows)]
    exit_probe.disarm();
    assert_eq!(
        report.result.as_ref().map(|r| r.status),
        Some("failed"),
        "the TakeIo report must still record the launch as failed"
    );
}

#[cfg(any(target_os = "linux", windows))]
async fn wait_for_descendant_pid(path: &std::path::Path) -> u32 {
    for _ in 0..200 {
        if let Ok(text) = std::fs::read_to_string(path)
            && let Ok(pid) = text.trim().parse::<u32>()
        {
            return pid;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("the blocking descendant fixture did not publish its descendant pid");
}

#[cfg(any(target_os = "linux", windows))]
struct FaultProbeFixture {
    _dir: tempfile::TempDir,
    audit_path: std::path::PathBuf,
    report_path: std::path::PathBuf,
    descendant_pid_path: std::path::PathBuf,
    #[cfg(windows)]
    exe_path: std::path::PathBuf,
    #[cfg(windows)]
    write_root: std::path::PathBuf,
    logger: AuditLogger,
    ctx: SessionAuditContext,
    config: LaunchConfig,
}

#[cfg(windows)]
fn assert_windows_sandbox_applied(report: &crate::enforcement::LaunchReport) {
    let process = report
        .observations
        .iter()
        .find(|observation| observation.control == "os.process")
        .expect("a sandboxed Windows launch must observe os.process");
    assert_eq!(process.state, ControlState::Verified);
    let fs = report
        .observations
        .iter()
        .find(|observation| observation.control == "os.fs")
        .expect("a sandboxed Windows launch must observe os.fs");
    assert!(
        matches!(fs.state, ControlState::Verified | ControlState::Unknown),
        "the Windows filesystem ACL observations must report successful DACL writes: {fs:?}"
    );
}

#[cfg(target_os = "linux")]
fn assert_linux_sandbox_applied(report: &crate::enforcement::LaunchReport) {
    for control in ["os.privileges", "os.fs", "os.syscalls"] {
        let observation = report
            .observations
            .iter()
            .find(|observation| observation.control == control)
            .unwrap_or_else(|| panic!("a sandboxed Linux launch must observe {control}"));
        assert_eq!(
            observation.state,
            ControlState::Verified,
            "the Linux {control} sandbox control must be verified: {observation:?}"
        );
    }
}

#[cfg(windows)]
struct WindowsCleanupBaseline {
    exe_path: std::path::PathBuf,
    write_root: std::path::PathBuf,
    exe_dacl: String,
    write_root_dacl: String,
    profile_prefix: String,
    profiles: std::collections::BTreeSet<String>,
}

#[cfg(windows)]
fn windows_profile_prefix(exe_path: &std::path::Path) -> String {
    let object_name = exe_path
        .file_name()
        .expect("fixture executable name")
        .to_string_lossy()
        .replace('.', "_");
    // Profile creation truncates the sandbox stem to 28 chars (the
    // 50-char AppContainer bound minus `mcp-writ-` and the 12-hex
    // suffix). The scan prefix is a true prefix of the profile name only
    // while the object name fits that stem — a longer exe name would
    // silently never match and the leak scan would pass vacuously.
    assert!(
        object_name.len() <= 28,
        "the fixture executable name must fit the 28-char AppContainer profile stem budget: {object_name}"
    );
    format!("mcp-writ-{object_name}-")
}

#[cfg(windows)]
fn windows_profile_dirs(profile_prefix: &str) -> std::collections::BTreeSet<String> {
    let Some(base) = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .map(|dir| dir.join("Packages"))
    else {
        panic!("LOCALAPPDATA must be set — without it the AppContainer profile scan cannot run");
    };
    let entries = std::fs::read_dir(&base).unwrap_or_else(|error| {
        panic!(
            "enumerate the AppContainer profile directory {}: {error}",
            base.display()
        )
    });
    entries
        .map(|entry| {
            entry
                .expect("read an AppContainer profile directory entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.starts_with(profile_prefix))
        .collect()
}

#[cfg(windows)]
fn capture_windows_cleanup_baseline(fixture: &FaultProbeFixture) -> WindowsCleanupBaseline {
    WindowsCleanupBaseline {
        exe_path: fixture.exe_path.clone(),
        write_root: fixture.write_root.clone(),
        exe_dacl: crate::testutil::stored_dacl_sddl(&fixture.exe_path),
        write_root_dacl: crate::testutil::stored_dacl_sddl(&fixture.write_root),
        profile_prefix: windows_profile_prefix(&fixture.exe_path),
        profiles: windows_profile_dirs(&windows_profile_prefix(&fixture.exe_path)),
    }
}

#[cfg(windows)]
fn assert_windows_rename_probe(path: &std::path::Path, expect_blocked: bool) {
    let probe = path.with_file_name(format!(
        "{}.rename-probe",
        path.file_name().expect("probe file name").to_string_lossy()
    ));
    assert!(
        !probe.exists(),
        "the rename-probe destination must be unique: {}",
        probe.display()
    );
    match std::fs::rename(path, &probe) {
        Ok(()) => {
            std::fs::rename(&probe, path).expect("restore the rename probe");
            assert!(
                !expect_blocked,
                "renaming {} must remain possible after pin cleanup",
                path.display()
            );
        }
        Err(error) => assert!(
            expect_blocked,
            "renaming {} must be possible after pin cleanup, got {error}",
            path.display()
        ),
    }
}

#[cfg(windows)]
fn assert_windows_cleanup_restored(baseline: &WindowsCleanupBaseline) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        let exe_dacl = crate::testutil::stored_dacl_sddl(&baseline.exe_path);
        let write_root_dacl = crate::testutil::stored_dacl_sddl(&baseline.write_root);
        let leaked_profiles = windows_profile_dirs(&baseline.profile_prefix)
            .difference(&baseline.profiles)
            .cloned()
            .collect::<Vec<_>>();
        if exe_dacl == baseline.exe_dacl
            && write_root_dacl == baseline.write_root_dacl
            && leaked_profiles.is_empty()
        {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "Windows cleanup did not restore the pre-launch state: exe_dacl={exe_dacl} expected={} write_root_dacl={write_root_dacl} expected={} leaked_profiles={leaked_profiles:?}",
            baseline.exe_dacl,
            baseline.write_root_dacl
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

#[cfg(any(target_os = "linux", windows))]
fn compile_blocking_descendant_fixture(output: &std::path::Path) {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/blocking_descendant_workload.rs");
    let compiler = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let build = std::process::Command::new(compiler)
        .arg("--edition=2021")
        .arg(source)
        .arg("-o")
        .arg(output)
        .output()
        .expect("compile the blocking descendant fixture");
    assert!(
        build.status.success(),
        "compile the blocking descendant fixture: {}",
        String::from_utf8_lossy(&build.stderr)
    );
}

#[cfg(target_os = "linux")]
fn allow_rust_fixture_syscalls(policy: &mut Policy) {
    policy.syscalls.allowed = [
        "read",
        "write",
        "close",
        "openat",
        "open",
        "newfstatat",
        "stat",
        "fstat",
        "lstat",
        "lseek",
        "mmap",
        "mprotect",
        "munmap",
        "brk",
        "rt_sigaction",
        "rt_sigprocmask",
        "rt_sigreturn",
        "ioctl",
        "pread64",
        "pwrite64",
        "readv",
        "writev",
        "getcwd",
        "chdir",
        "fcntl",
        "flock",
        "fsync",
        "dup",
        "dup2",
        "dup3",
        "pipe",
        "pipe2",
        "clone",
        "clone3",
        "execve",
        "exit",
        "exit_group",
        "wait4",
        "kill",
        "getpid",
        "getppid",
        "getuid",
        "getgid",
        "geteuid",
        "getegid",
        "setsid",
        "sigaltstack",
        "futex",
        "nanosleep",
        "clock_gettime",
        "clock_nanosleep",
        "getrandom",
        "prctl",
        "arch_prctl",
        "set_tid_address",
        "set_robust_list",
        "sched_getaffinity",
        "sched_yield",
        "madvise",
        "prlimit64",
        "rseq",
        "getdents64",
        "access",
        "readlink",
        "epoll_create1",
        "epoll_ctl",
        "epoll_pwait",
        "epoll_wait",
        "poll",
        "select",
    ]
    .iter()
    .map(|name| (*name).to_string())
    .collect();
}

#[cfg(any(target_os = "linux", windows))]
fn pinned_fixture_config(
    launch_id: uuid::Uuid,
    exe: &std::path::Path,
    descendant_pid_path: &std::path::Path,
    write_root: &std::path::Path,
) -> LaunchConfig {
    let exe_string = exe.to_string_lossy().into_owned();
    let mut policy = Policy::default();
    #[cfg(target_os = "linux")]
    allow_rust_fixture_syscalls(&mut policy);
    policy.fs.executable.push(exe_string.clone());
    #[cfg(target_os = "linux")]
    for dir in [
        "/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/proc", "/dev",
    ] {
        if std::path::Path::new(dir).is_dir() {
            policy.fs.read_only.push(dir.to_string());
        }
    }
    policy
        .fs
        .read_write
        .push(write_root.to_string_lossy().into_owned());
    policy.fs.allow_specified = true;
    policy.hash_entries.push(HashEntry {
        server_name: "blocking-descendant".to_string(),
        hash_type: HashType::Binary,
        hash_value: crate::verifier::hash::hash_file(exe)
            .expect("hash the blocking descendant fixture"),
        target: exe_string.clone(),
        approved: None,
    });
    LaunchConfig {
        argv: vec![
            exe_string,
            descendant_pid_path.to_string_lossy().into_owned(),
        ],
        policy,
        fail_on: FailOn::None,
        dry_run: false,
        skip_sandbox: false,
        skip_reason: None,
        spawned_log_label: "blocking descendant fixture spawned",
        policy_context: None,
        launch_id: Some(launch_id),
        workload_tmpdir: None,
        windows_mechanism: None,
        linux_mechanism: None,
        dns_upstream: None,
        component: Emitter::Host,
        max_frame_bytes: crate::framing::DEFAULT_MAX_FRAME_BYTES,
    }
}

#[cfg(any(target_os = "linux", windows))]
fn fault_probe_fixture() -> Option<FaultProbeFixture> {
    #[cfg(windows)]
    if !crate::testutil::require_appcontainer() {
        return None;
    }
    #[cfg(target_os = "linux")]
    if let Err(reason) = crate::warden::cgroup::probe_native_host_lifetime_prerequisites() {
        crate::testutil::skip_unless_required(&reason);
        return None;
    }
    let Some(dir) = crate::testutil::restricted_tempdir() else {
        crate::testutil::skip_unless_required(
            "no write-restricted root for the fault-injection probe",
        );
        return None;
    };
    let audit_path = dir.path().join("audit.jsonl");
    let report_path = dir.path().join("report.json");
    let exe_dir = dir.path().join("exe");
    let write_root = dir.path().join("work");
    std::fs::create_dir_all(&exe_dir).expect("create the fixture executable directory");
    std::fs::create_dir_all(&write_root).expect("create the fixture writable directory");
    let descendant_pid_path = write_root.join("descendant.pid");
    let launch_id = uuid::Uuid::now_v7();
    let unique = &launch_id.simple().to_string()[24..];
    let exe = exe_dir.join(format!(
        "blocking-leader-{unique}{}",
        std::env::consts::EXE_SUFFIX
    ));
    compile_blocking_descendant_fixture(&exe);
    let logger = AuditLogger::to_file(&audit_path).expect("open the fixture audit log");
    let ctx = SessionAuditContext::pre_policy(launch_id, Emitter::Host.as_str());
    crate::runtime::lifecycle::guard_started(&logger, &ctx, None);
    let config = pinned_fixture_config(launch_id, &exe, &descendant_pid_path, &write_root);
    Some(FaultProbeFixture {
        _dir: dir,
        audit_path,
        report_path,
        descendant_pid_path,
        #[cfg(windows)]
        exe_path: exe,
        #[cfg(windows)]
        write_root,
        logger,
        ctx,
        config,
    })
}

#[cfg(windows)]
struct FaultProcessProbe {
    child: TakeIoExitProbe,
    descendant: TakeIoExitProbe,
}

#[cfg(windows)]
impl FaultProcessProbe {
    fn new(child_pid: u32, descendant_pid: u32) -> Self {
        Self {
            child: take_io_test_exit_probe(child_pid),
            descendant: take_io_test_exit_probe(descendant_pid),
        }
    }

    fn assert_running(&self) {
        assert!(
            !self.child.exited() && !self.descendant.exited(),
            "the fixture processes must be running before cleanup"
        );
    }

    fn assert_exited(&self) {
        for _ in 0..30 {
            if self.child.exited() && self.descendant.exited() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(
            self.child.exited(),
            "the launched fixture child survived cleanup"
        );
        assert!(
            self.descendant.exited(),
            "the fixture descendant survived cleanup"
        );
    }

    fn disarm(&mut self) {
        self.child.disarm();
        self.descendant.disarm();
    }
}

#[cfg(target_os = "linux")]
struct FaultProcessProbe {
    child_pid: u32,
    descendant_pid: u32,
    descendant_pidfd: Option<std::os::fd::OwnedFd>,
    child_guard: TakeIoCleanupGuard,
    descendant_guard: DescendantCleanupGuard,
}

#[cfg(target_os = "linux")]
impl FaultProcessProbe {
    fn new(child_pid: u32, descendant_pid: u32) -> Self {
        let descendant_pidfd = linux_pidfd(descendant_pid);
        let descendant_guard = DescendantCleanupGuard {
            pid: descendant_pid,
            pidfd: linux_pidfd(descendant_pid),
        };
        Self {
            child_pid,
            descendant_pid,
            descendant_pidfd,
            child_guard: TakeIoCleanupGuard::new(child_pid),
            descendant_guard,
        }
    }

    fn descendant_exited(&self) -> bool {
        descendant_exited(self.descendant_pid, self.descendant_pidfd.as_ref())
    }

    fn assert_running(&self) {
        assert!(
            take_io_test_process_alive(self.child_pid),
            "the launched fixture child must be running before cleanup"
        );
        assert!(
            !self.descendant_exited(),
            "the fixture descendant must be running before cleanup"
        );
    }

    fn assert_exited(&self) {
        assert!(
            !take_io_test_process_alive(self.child_pid),
            "the launched fixture child survived cleanup"
        );
        for _ in 0..30 {
            if self.descendant_exited() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(
            self.descendant_exited(),
            "the fixture descendant survived cleanup"
        );
    }

    fn disarm(&mut self) {
        self.child_guard.disarm();
        self.descendant_guard.disarm();
    }
}

#[cfg(any(target_os = "linux", windows))]
fn json_member<'text, 'raw>(
    value: nojson::RawJsonValue<'text, 'raw>,
    name: &str,
) -> nojson::RawJsonValue<'text, 'raw> {
    value.to_member(name).unwrap().required().unwrap()
}

#[cfg(any(target_os = "linux", windows))]
fn report_result_fields(path: &std::path::Path) -> (String, String, String) {
    let json = std::fs::read_to_string(path).expect("read the fault-injection probe report");
    let parsed = nojson::RawJson::parse(&json).expect("parse the fault-injection probe report");
    let result = json_member(parsed.value(), "result");
    (
        json_member(result, "status")
            .as_string_str()
            .unwrap()
            .to_string(),
        json_member(result, "detail")
            .as_string_str()
            .unwrap()
            .to_string(),
        json_member(result, "exit_code")
            .as_number_str()
            .unwrap()
            .to_string(),
    )
}

#[cfg(any(target_os = "linux", windows))]
fn audit_lines(path: &std::path::Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .expect("read the fault-injection probe audit log")
        .lines()
        .map(str::to_owned)
        .collect()
}

#[cfg(any(target_os = "linux", windows))]
fn audit_event_types(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter_map(|line| {
            let start = line.find("\"event_type\":\"")? + "\"event_type\":\"".len();
            let end = line[start..].find('"')? + start;
            Some(line[start..end].to_string())
        })
        .collect()
}

// The injected probes verify pin/descendant/temporary-resource cleanup
// through a backend that can *prove* termination — the Linux lifetime
// cgroup or the Windows Job. macOS has no kernel-enforced descendant
// lifetime boundary, so the same launch there can only report the honest
// `descendant cleanup unconfirmed` suffix: running the probe on macOS
// would either fail the exact-detail assertion or, with a relaxed
// expectation, verify a weaker contract than RF-T06 requires. The
// unsandboxed macOS cleanup path itself stays covered by
// `into_report_reaps_the_take_io_child` above.
#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn injected_take_io_failure_follows_launch_error_cleanup_path() {
    if crate::testutil::run_in_isolated_test_process(
        "runtime::launch::tests::injected_take_io_failure_follows_launch_error_cleanup_path",
    ) {
        return;
    }
    let Some(fixture) = fault_probe_fixture() else {
        return;
    };
    #[cfg(windows)]
    let cleanup_baseline = capture_windows_cleanup_baseline(&fixture);
    arm_launch_fault_injection(LaunchFaultInjection::TakeIo);
    let err = launch(fixture.config, &fixture.logger)
        .await
        .err()
        .expect("the injected stdio acquisition failure must reject the launch");
    let (child_pid, pin_weak) = match &err.kind {
        LaunchErrorKind::TakeIo { child, keeps } => (
            child.id().expect("the spawned child must carry a pid"),
            keeps._spawn_pin.as_ref().map(std::sync::Arc::downgrade),
        ),
        _ => panic!(
            "expected the injected TakeIo stage, got: {}",
            err.describe()
        ),
    };
    let descendant_pid = wait_for_descendant_pid(&fixture.descendant_pid_path).await;
    let mut processes = FaultProcessProbe::new(child_pid, descendant_pid);
    processes.assert_running();
    assert!(
        pin_weak.is_some(),
        "the fixture must exercise a pinned launch"
    );
    #[cfg(windows)]
    assert_windows_rename_probe(&cleanup_baseline.exe_path, true);

    let report = err.into_report().await;

    processes.assert_exited();
    processes.disarm();
    assert!(
        pin_weak.as_ref().is_none_or(|pin| pin.upgrade().is_none()),
        "the TakeIo cleanup must not retain the launch pin"
    );
    #[cfg(windows)]
    assert_windows_rename_probe(&cleanup_baseline.exe_path, false);
    #[cfg(windows)]
    assert_windows_cleanup_restored(&cleanup_baseline);
    let result = report.result.as_ref().expect("TakeIo report result");
    assert_eq!(result.status, "failed");
    assert_eq!(
        result.detail.as_deref(),
        Some("failed to capture child process stdin/stdout")
    );
    assert_eq!(result.exit_code, Some(1));
    #[cfg(windows)]
    assert_windows_sandbox_applied(&report);
    #[cfg(target_os = "linux")]
    assert_linux_sandbox_applied(&report);
    report
        .write_to(&fixture.report_path)
        .expect("publish the TakeIo probe report");
    crate::runtime::lifecycle::launch_failed_shutdown_for_test(
        &fixture.logger,
        &fixture.ctx,
        &report,
    )
    .await;

    assert_eq!(
        report_result_fields(&fixture.report_path),
        (
            "failed".to_string(),
            "failed to capture child process stdin/stdout".to_string(),
            "1".to_string()
        )
    );
    let audit = audit_lines(&fixture.audit_path);
    assert_eq!(
        audit_event_types(&audit).join(","),
        "guard.started,hash.verified,server.error,guard.stopped"
    );
    let server_error = audit
        .iter()
        .find(|line| line.contains("\"event_type\":\"server.error\""))
        .expect("the TakeIo failure must emit one server.error");
    assert!(
        server_error.contains("failed to capture child process stdin/stdout"),
        "server.error must carry the TakeIo stage detail: {server_error}"
    );
    fixture
        ._dir
        .close()
        .expect("the TakeIo probe temporary directory must be collectable");
}

#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn injected_auditor_first_poll_failure_is_observed_by_shutdown_reporting() {
    if crate::testutil::run_in_isolated_test_process(
        "runtime::launch::tests::injected_auditor_first_poll_failure_is_observed_by_shutdown_reporting",
    ) {
        return;
    }
    let Some(fixture) = fault_probe_fixture() else {
        return;
    };
    #[cfg(windows)]
    let cleanup_baseline = capture_windows_cleanup_baseline(&fixture);
    arm_launch_fault_injection(LaunchFaultInjection::AuditorFirstPoll);
    let launched = match launch(fixture.config, &fixture.logger).await {
        Ok(launched) => launched,
        Err(err) => panic!(
            "a first-poll relay failure happens after launch publication; launch failed: {}",
            err.describe()
        ),
    };
    #[cfg(windows)]
    assert_windows_rename_probe(&cleanup_baseline.exe_path, true);
    let child_pid = launched
        .child
        .id()
        .expect("the spawned child must carry a pid");
    let descendant_pid = wait_for_descendant_pid(&fixture.descendant_pid_path).await;
    let mut processes = FaultProcessProbe::new(child_pid, descendant_pid);
    processes.assert_running();
    let pin_weak = launched
        .keeps
        ._spawn_pin
        .as_ref()
        .map(std::sync::Arc::downgrade);
    assert!(
        pin_weak.is_some(),
        "the fixture must exercise a pinned launch"
    );
    #[cfg(windows)]
    assert_windows_sandbox_applied(&launched.report);
    #[cfg(target_os = "linux")]
    assert_linux_sandbox_applied(&launched.report);
    let Launched {
        child,
        auditor_handle,
        report,
        session_audit,
        keeps,
        stop_signals,
        call_tally,
        declared_tools,
    } = launched;
    let report_target = ReportTarget {
        report,
        path: fixture.report_path.clone(),
        cross_uid_channel: false,
        guest_report_key: None,
        audit_snapshot_source: None,
        call_tally: Some(call_tally),
        declared_tools,
    };

    let code = crate::runtime::wait::wait_for_session_shutdown_code_for_test(
        crate::runtime::wait::ShutdownPolicy::Host(stop_signals),
        child,
        auditor_handle,
        fixture.logger.clone(),
        session_audit,
        Some(report_target),
        keeps,
    )
    .await;

    assert_eq!(code, 1);
    processes.assert_exited();
    processes.disarm();
    assert!(
        pin_weak.as_ref().is_none_or(|pin| pin.upgrade().is_none()),
        "the auditor-failure shutdown must not retain the launch pin"
    );
    #[cfg(windows)]
    assert_windows_rename_probe(&cleanup_baseline.exe_path, false);
    #[cfg(windows)]
    assert_windows_cleanup_restored(&cleanup_baseline);
    assert_eq!(
        report_result_fields(&fixture.report_path),
        (
            "failed".to_string(),
            "auditor relay finished first".to_string(),
            "1".to_string()
        )
    );
    let audit = audit_lines(&fixture.audit_path);
    assert_eq!(
        audit_event_types(&audit).join(","),
        "guard.started,hash.verified,session.started,server.connected,server.disconnected,session.ended,guard.stopped"
    );
    let disconnected = audit
        .iter()
        .find(|line| line.contains("\"event_type\":\"server.disconnected\""))
        .expect("the auditor failure must close the server link exactly once");
    assert!(
        disconnected.contains("reason=auditor_closed"),
        "server.disconnected must name the auditor shutdown stage: {disconnected}"
    );
    fixture
        ._dir
        .close()
        .expect("the auditor probe temporary directory must be collectable");
}

#[cfg(unix)]
struct DescendantCleanupGuard {
    pid: u32,
    #[cfg(target_os = "linux")]
    pidfd: Option<std::os::fd::OwnedFd>,
}

#[cfg(unix)]
impl DescendantCleanupGuard {
    fn disarm(&mut self) {
        self.pid = 0;
    }
}

#[cfg(unix)]
impl Drop for DescendantCleanupGuard {
    fn drop(&mut self) {
        if self.pid == 0 {
            return;
        }
        #[cfg(target_os = "linux")]
        if let Some(fd) = self.pidfd.take() {
            use std::os::fd::AsRawFd;
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null_mut::<libc::siginfo_t>(),
                    0,
                )
            };
            return;
        }
        // Without a pidfd there is no process-bound handle here. A raw
        // pid becomes unsafe as soon as the descendant exits and the
        // integer can be recycled, so — as in `TakeIoCleanupGuard` —
        // the guard is deliberately inert rather than risking an
        // unrelated process. The fixture's bounded 120 s sleep is the
        // fallback cleanup in that case.
        let _ = self.pid;
    }
}

/// Non-consuming exit notification for a direct child: WNOWAIT leaves
/// the zombie for the product's owner to reap.
#[cfg(unix)]
fn unix_leader_exited_unreaped(pid: u32) -> bool {
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
        ) == 0
            && info.si_pid() == pid as libc::pid_t
    }
}

#[cfg(target_os = "linux")]
fn linux_pidfd(pid: u32) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    (fd >= 0).then(|| unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) })
}

#[cfg(target_os = "linux")]
fn descendant_exited(pid: u32, pidfd: Option<&std::os::fd::OwnedFd>) -> bool {
    use std::os::fd::AsRawFd;
    // pidfd is the precise probe, but supported test hosts can deny or
    // lack pidfd_open. The descendant outlives the whole test deadline,
    // so the kill-0 fallback still distinguishes cleanup termination
    // from the fixture's natural exit.
    let Some(fd) = pidfd else {
        return !take_io_test_process_alive(pid);
    };
    let mut pfd = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::poll(&mut pfd, 1, 0) == 1 && pfd.revents & libc::POLLIN != 0 }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn descendant_exited(pid: u32, _pidfd: Option<&std::os::fd::OwnedFd>) -> bool {
    !take_io_test_process_alive(pid)
}

/// Whether `pid` still names a live process: signal-0 probe — a reaped
/// child fails it.
#[cfg(unix)]
fn take_io_test_process_alive(pid: u32) -> bool {
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
}

/// Unix cleanup owner for the fixture child. Once the child is moved into
/// `LaunchErrorKind::TakeIo`, the fixture no longer owns reap/termination.
/// A raw pid is therefore never signalled on platforms without a stable
/// process handle: after the product reaps the child, that integer can name
/// an unrelated reused process. Linux uses a pidfd, which remains bound to
/// the original process even after it is reaped; other Unix platforms rely
/// on the process-bound `RunningChild`/product cleanup and the guard is
/// intentionally inert rather than unsafe.
#[cfg(unix)]
struct TakeIoCleanupGuard {
    #[cfg(target_os = "linux")]
    pidfd: Option<std::os::fd::OwnedFd>,
    #[cfg(not(target_os = "linux"))]
    armed: bool,
}

#[cfg(unix)]
impl TakeIoCleanupGuard {
    fn new(pid: u32) -> Self {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::FromRawFd;
            // libc exposes the pidfd wrappers only on some libcs/targets;
            // the syscall numbers are part of the stable Linux ABI everywhere
            // this test builds.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let pidfd = (fd >= 0).then(|| unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) });
            Self { pidfd }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = pid;
            Self { armed: true }
        }
    }
    fn disarm(&mut self) {
        #[cfg(target_os = "linux")]
        {
            self.pidfd = None;
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.armed = false;
        }
    }
}

#[cfg(unix)]
impl Drop for TakeIoCleanupGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(fd) = self.pidfd.take() {
            use std::os::fd::AsRawFd;
            // pidfd_send_signal is process-bound: signalling after another
            // owner reaps the child is harmless and cannot hit a reused pid.
            // The fixture does not waitpid here because reaping ownership
            // belongs to the product cleanup path.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null_mut::<libc::siginfo_t>(),
                    0,
                );
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            // No stable process handle exists here. Do not signal the raw
            // pid: if `into_report` reaped the fixture, that integer may
            // already have been recycled by an unrelated process.
            let _ = self.armed;
        }
    }
}

/// A `SYNCHRONIZE` handle opened on the child *before* cleanup — its
/// signaled state afterwards is the exit verdict, which reopen-by-pid
/// can never prove (a reused pid or a surviving stray handle would
/// still open).
#[cfg(windows)]
struct TakeIoExitProbe {
    handle: windows::Win32::Foundation::HANDLE,
    armed: bool,
}

#[cfg(windows)]
fn take_io_test_exit_probe(pid: u32) -> TakeIoExitProbe {
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE};
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE | PROCESS_TERMINATE, false, pid) }
        .expect("the just-spawned child must open with SYNCHRONIZE|TERMINATE access");
    TakeIoExitProbe {
        handle,
        armed: true,
    }
}

#[cfg(windows)]
impl TakeIoExitProbe {
    fn disarm(&mut self) {
        self.armed = false;
    }
    /// `true` once the original process object is signaled — i.e. the
    /// child actually terminated. Independent of pid reuse and of any
    /// handle the warden itself still holds.
    fn exited(&self) -> bool {
        use windows::Win32::Foundation::WAIT_OBJECT_0;
        use windows::Win32::System::Threading::WaitForSingleObject;
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { WaitForSingleObject(self.handle, 0) == WAIT_OBJECT_0 }
    }
}

#[cfg(windows)]
impl Drop for TakeIoExitProbe {
    fn drop(&mut self) {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if self.armed {
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let _ = unsafe { windows::Win32::System::Threading::TerminateProcess(self.handle, 1) };
        }
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let _ = unsafe { windows::Win32::Foundation::CloseHandle(self.handle) };
    }
}

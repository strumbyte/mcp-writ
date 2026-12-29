//! Launch lifecycle audit records: the guard/policy/session/server
//! event bracket around a run, each correlated to the launch_id,
//! across policy errors, skip-sandbox, fail-on, and launch failure.

use std::path::Path;
use std::process::Stdio;

use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::time::{Duration, timeout};

use crate::common;
use crate::support::*;

// ─── audit lifecycle events ──────────────────────────────────────────────

/// The JSONL audit stream's event types, in file order.
fn audit_event_types(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            l.split("\"event_type\":\"")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .map(|s| s.to_string())
        })
        .collect()
}

/// Event types that bracket a launch lifecycle — the records whose
/// `correlation_id` must equal the report's `launch_id`. Per-request
/// `mcp_message.*` records carry their own request correlation.
const LIFECYCLE_TYPES: &[&str] = &[
    "guard.started",
    "policy.loaded",
    "policy.error",
    "session.started",
    "server.connected",
    "server.disconnected",
    "session.ended",
    "guard.stopped",
    "server.error",
];

fn lifecycle_lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter(|l| {
            LIFECYCLE_TYPES
                .iter()
                .any(|t| l.contains(&format!("\"event_type\":\"{t}\"")))
        })
        .map(|l| l.to_string())
        .collect()
}

fn type_index(types: &[String], t: &str) -> Option<usize> {
    types.iter().position(|x| x == t)
}

/// A completed session writes the full lifecycle bracket — started →
/// loaded → session/server open → close — each record correlated to the
/// report's launch_id, and the session's flags are on `guard.started`.
#[tokio::test]
async fn run_audit_lifecycle_brackets_session() {
    let dir = common::real_tempdir();
    let policy = write_policy(&dir);
    let audit_log = dir.path().join("audit.jsonl");
    let report_path = dir.path().join("report.json");

    let argv = common::echo_stdio_argv();
    let mut args: Vec<String> = vec![
        "--dry-run".into(),
        "--policy".into(),
        policy.to_string_lossy().into_owned(),
        "--audit-log".into(),
        audit_log.to_string_lossy().into_owned(),
        "--report".into(),
        report_path.to_string_lossy().into_owned(),
        "--".into(),
    ];
    args.extend(argv);

    let mut child = Command::new(bin())
        .arg("run")
        .args(&args)
        .env_remove("MCP_WRIT_SKIP_SANDBOX")
        .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp-writ");
    let mut stdin = child.stdin.take().expect("stdin");
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n")
        .await
        .expect("write frame");
    drop(stdin);
    let out = timeout(Duration::from_secs(TIMEOUT_SECS), child.wait_with_output())
        .await
        .expect("run timed out")
        .expect("wait mcp-writ");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The full bracket, in order. `mcp_message.allowed` records sit
    // inside it carrying their own request correlation ids.
    let types = audit_event_types(&audit_log);
    for expected in [
        "guard.started",
        "policy.loaded",
        "session.started",
        "server.connected",
        "server.disconnected",
        "session.ended",
        "guard.stopped",
    ] {
        assert!(
            types.iter().any(|t| t == expected),
            "audit log missing {expected}: {types:?}"
        );
    }
    assert!(
        type_index(&types, "guard.started") < type_index(&types, "policy.loaded"),
        "order: {types:?}"
    );
    assert!(
        type_index(&types, "policy.loaded") < type_index(&types, "session.started"),
        "order: {types:?}"
    );
    assert!(
        type_index(&types, "session.started") < type_index(&types, "server.connected"),
        "order: {types:?}"
    );
    assert!(
        type_index(&types, "server.disconnected") < type_index(&types, "session.ended"),
        "order: {types:?}"
    );
    assert!(
        type_index(&types, "session.ended") < type_index(&types, "guard.stopped"),
        "order: {types:?}"
    );

    // Every lifecycle record correlates with the report's launch_id.
    let json = read_report(&report_path);
    let launch_id = member(json.value(), "launch_id")
        .as_string_str()
        .unwrap()
        .to_string();
    let corr = format!("\"correlation_id\":\"{launch_id}\"");
    for line in lifecycle_lines(&audit_log) {
        assert!(
            line.contains(&corr),
            "lifecycle record uncorrelated: {line}"
        );
        // Every lifecycle record also stamps the emitting logger's
        // session_id — the per-process attribution when host and guest
        // JSONL streams merge under one launch id.
        assert!(
            line.contains("session_id="),
            "lifecycle record missing session_id: {line}"
        );
    }

    // Session-level flags land on guard.started; the fail_on dial and
    // policy identity land on policy.loaded. The skipped sandbox and the
    // spawn's own record agree: server.connected names the same effect.
    let started = lifecycle_lines(&audit_log)
        .into_iter()
        .find(|l| l.contains("\"event_type\":\"guard.started\""))
        .unwrap();
    assert!(started.contains("dry_run=true"), "got: {started}");
    assert!(started.contains("component=mcp-writ"), "got: {started}");
    let connected = lifecycle_lines(&audit_log)
        .into_iter()
        .find(|l| l.contains("\"event_type\":\"server.connected\""))
        .unwrap();
    assert!(connected.contains("sandbox=skipped"), "got: {connected}");
    assert!(connected.contains("(dry-run)"), "got: {connected}");
    assert!(connected.contains("backend=none"), "got: {connected}");
    // The structured `enforcement` member mirrors the same plan facts —
    // a dry-run launch skips the OS sandbox, so `backend` is `none` and
    // no `os.*` control reads as applied (`skipped` for the ones that
    // could have applied; `not_applicable`/`not_applied` for controls
    // already ineligible at plan build).
    let connected_json =
        nojson::RawJson::parse(&connected).expect("server.connected line must be JSON");
    let enf = member(connected_json.value(), "enforcement");
    assert_eq!(member(enf, "backend").as_string_str().unwrap(), "none");
    assert_eq!(member(enf, "dry_run").as_boolean_str().unwrap(), "true");
    for c in member(enf, "controls").to_array().unwrap() {
        let id = member(c, "id").as_string_str().unwrap();
        if id.starts_with("os.") {
            let state = member(c, "state").as_string_str().unwrap();
            assert_ne!(
                state, "verified",
                "dry-run os control {id} must never read applied: {connected}"
            );
            assert_ne!(
                state, "partially_applied",
                "dry-run os control {id} must never read applied: {connected}"
            );
        }
    }
    assert!(
        member(enf, "psec").kind().is_null(),
        "non-psec launch serializes enforcement.psec as null"
    );
    let loaded = std::fs::read_to_string(&audit_log)
        .unwrap()
        .lines()
        .find(|l| l.contains("\"event_type\":\"policy.loaded\""))
        .unwrap()
        .to_string();
    assert!(loaded.contains("fail_on=high"), "got: {loaded}");
    assert!(loaded.contains("\"policy_version\":\"1\""), "got: {loaded}");
    // No weakening dial was configured, so none is recorded — an absent
    // token is what "full configured control" looks like.
    assert!(!loaded.contains("allow_degraded"), "got: {loaded}");
    assert!(!loaded.contains("secret_overlay"), "got: {loaded}");

    // A server-less policy never reports "default" as the target server.
    for line in lifecycle_lines(&audit_log) {
        assert!(
            !line.contains("\"target_server\":\"default\""),
            "the default label is not a target server: {line}"
        );
    }
}

/// A workload that writes the moment it starts must not get its first
/// relay record ahead of the session bracket: `session.started` and
/// `server.connected` are queued before the relay begins to read.
#[tokio::test]
async fn relay_records_stay_inside_the_session_bracket() {
    let argv: Vec<String> = if cfg!(windows) {
        vec!["cmd".into(), "/c".into(), "echo not-json".into()]
    } else {
        vec!["sh".into(), "-c".into(), "echo not-json".into()]
    };
    // The ordering was a race, so one pass proves little: repeat it.
    for round in 0..5 {
        let dir = common::real_tempdir();
        let policy = write_policy(&dir);
        let audit_log = dir.path().join("audit.jsonl");
        let mut args: Vec<String> = vec![
            "--dry-run".into(),
            "--policy".into(),
            policy.to_string_lossy().into_owned(),
            "--audit-log".into(),
            audit_log.to_string_lossy().into_owned(),
            "--".into(),
        ];
        args.extend(argv.iter().cloned());

        let mut child = Command::new(bin())
            .arg("run")
            .args(&args)
            .env_remove("MCP_WRIT_SKIP_SANDBOX")
            .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn mcp-writ");
        // The client stays connected: the workload's own exit ends the run.
        let stdin = child.stdin.take().expect("stdin");
        let out = timeout(Duration::from_secs(TIMEOUT_SECS), child.wait_with_output())
            .await
            .expect("run timed out")
            .expect("wait mcp-writ");
        drop(stdin);
        assert_eq!(
            out.status.code(),
            Some(0),
            "round {round} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let types = audit_event_types(&audit_log);
        let index = |t: &str| {
            type_index(&types, t)
                .unwrap_or_else(|| panic!("round {round}: audit log missing {t}: {types:?}"))
        };
        let started = index("session.started");
        let connected = index("server.connected");
        let first_relay = types
            .iter()
            .position(|t| t.starts_with("mcp_message."))
            .unwrap_or_else(|| {
                panic!("round {round}: the workload's line must reach the relay: {types:?}")
            });
        assert!(
            started < connected && connected < first_relay,
            "round {round}: relay record ahead of the session bracket: {types:?}"
        );
    }
}

/// A workload whose leader exits while a child of its still holds the
/// stdout pipe ended on its own. The relay can reach EOF only because the
/// guard then ends that child, so the relay's end is not what closed the
/// session: the disconnect names the child's exit, with the leader's code
/// and no relay detail — whether the leader goes at once or after the guard
/// has been waiting for a while.
#[tokio::test]
async fn leader_exit_with_a_stdout_holding_child_is_a_child_exit() {
    let scripts: [&str; 2] = if cfg!(windows) {
        [
            r"start /b C:\Windows\System32\PING.EXE -n 60 127.0.0.1 & exit 3",
            r"start /b C:\Windows\System32\PING.EXE -n 60 127.0.0.1 & C:\Windows\System32\PING.EXE -n 2 127.0.0.1 >NUL & exit 3",
        ]
    } else {
        ["sleep 60 & exit 3", "sleep 60 & sleep 1; exit 3"]
    };
    for script in scripts {
        let dir = common::real_tempdir();
        let policy = write_policy(&dir);
        let audit_log = dir.path().join("audit.jsonl");
        let report = dir.path().join("report.json");
        let mut child = Command::new(bin())
            .arg("run")
            .args(["--dry-run", "--policy"])
            .arg(&policy)
            .arg("--audit-log")
            .arg(&audit_log)
            .arg("--report")
            .arg(&report)
            .arg("--")
            .args(if cfg!(windows) {
                ["cmd", "/c"]
            } else {
                ["sh", "-c"]
            })
            .arg(script)
            .env_remove("MCP_WRIT_SKIP_SANDBOX")
            .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn mcp-writ");
        // The client stays connected: the workload's own exit ends the run.
        let stdin = child.stdin.take().expect("stdin");
        let out = timeout(Duration::from_secs(TIMEOUT_SECS), child.wait_with_output())
            .await
            .expect("run timed out")
            .expect("wait mcp-writ");
        drop(stdin);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(3), "`{script}` stderr: {stderr}");

        let disconnected = lifecycle_lines(&audit_log)
            .into_iter()
            .find(|l| l.contains("\"event_type\":\"server.disconnected\""))
            .unwrap_or_else(|| panic!("`{script}`: no server.disconnected record"));
        assert!(
            disconnected.contains("reason=child_exited") && disconnected.contains("exit_code=3"),
            "`{script}`: {disconnected}\nstderr: {stderr}"
        );
        let json = read_report(&report);
        let result = member(json.value(), "result");
        assert_eq!(member(result, "status").as_string_str().unwrap(), "exited");
        assert_eq!(member(result, "exit_code").as_integer_str().unwrap(), "3");
        assert_eq!(
            member(result, "detail").as_raw_str(),
            "null",
            "`{script}`: the report must not blame the relay"
        );
    }
}

/// Whether the process has a handler installed for `signal`. Before that
/// the signal would end the guard by its default disposition, with no
/// teardown at all.
#[cfg(target_os = "linux")]
fn catches(pid: u32, signal: i32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find_map(|line| u64::from_str_radix(line.strip_prefix("SigCgt:")?.trim(), 16).ok())
        })
        .is_some_and(|mask| mask & (1 << (signal - 1)) != 0)
}

/// Whether `pid` still names a process that can run. An entry that is gone,
/// or that only records an exit nobody has collected yet (`Z`, or `X` while
/// the kernel releases it), does not.
#[cfg(target_os = "linux")]
fn still_running(pid: u32) -> std::io::Result<bool> {
    let stat = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    let malformed = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("malformed /proc/{pid}/stat"),
        )
    };
    let (_, tail) = stat.rsplit_once(')').ok_or_else(malformed)?;
    let state = tail.split_whitespace().next().ok_or_else(malformed)?;
    Ok(!matches!(state, "Z" | "X"))
}

/// SIGINT, SIGTERM or SIGHUP to the guard ends the whole tree of a session whose
/// leader has a child and never exits on its own, removes the session's
/// cgroup, and closes the audit bracket and the report. It says nothing
/// else about the tree: a killed child that is merely waiting to be reaped
/// must not be reported as a descendant that survived the teardown sweep.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn interrupted_session_reports_no_surviving_descendant() {
    interrupted_session(libc::SIGINT, "SIGINT", "sigint").await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn terminated_session_reports_no_surviving_descendant() {
    interrupted_session(libc::SIGTERM, "SIGTERM", "sigterm").await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn hung_up_session_reports_no_surviving_descendant() {
    interrupted_session(libc::SIGHUP, "SIGHUP", "sighup").await;
}

/// Closing the terminal that `mcp-writ run` was started from sends SIGHUP
/// and also makes its stderr unwritable. The guard must still finish the
/// audit bracket and the report.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn closed_terminal_ends_the_session() {
    use std::os::fd::{FromRawFd, OwnedFd};
    let dir = common::real_tempdir();
    let policy = write_policy(&dir);
    let audit_log = dir.path().join("audit.jsonl");
    let report = dir.path().join("report.json");
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: both descriptors are out-parameters owned below; the null
    // arguments select the defaults.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let (master, slave) = unsafe {
        assert_eq!(
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ),
            0,
            "openpty: {}",
            std::io::Error::last_os_error()
        );
        // The guard must not hold the terminal's other end open.
        assert_eq!(libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC), 0);
        assert_eq!(libc::fcntl(slave, libc::F_SETFD, libc::FD_CLOEXEC), 0);
        (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave))
    };
    let mut cmd = Command::new(bin());
    cmd.arg("run")
        .args(["--dry-run", "--policy"])
        .arg(&policy)
        .arg("--audit-log")
        .arg(&audit_log)
        .arg("--report")
        .arg(&report)
        .args(["--", "sh", "-c", "sleep 30; exit"])
        .env_remove("MCP_WRIT_SKIP_SANDBOX")
        .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
        .stdin(slave.try_clone().unwrap())
        .stdout(slave.try_clone().unwrap())
        .stderr(slave);
    // SAFETY: only async-signal-safe calls between fork and exec.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().expect("spawn mcp-writ");
    // Holds this process's copies of the terminal.
    drop(cmd);
    let guard = child.id().expect("guard pid");
    for _ in 0..(TIMEOUT_SECS * 100) {
        if catches(guard, libc::SIGHUP) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        catches(guard, libc::SIGHUP),
        "the guard never listened for SIGHUP"
    );
    drop(master);
    let status = timeout(Duration::from_secs(TIMEOUT_SECS), child.wait())
        .await
        .expect("run timed out")
        .expect("wait mcp-writ");
    assert_eq!(status.code(), Some(129));
    assert_eq!(
        audit_event_types(&audit_log).last().map(String::as_str),
        Some("guard.stopped")
    );
    let json = read_report(&report);
    let result = member(json.value(), "result");
    assert_eq!(member(result, "detail").as_string_str().unwrap(), "SIGHUP");
}

/// `nohup mcp-writ run` starts the guard with SIGHUP ignored, and the
/// session has to survive the hangup.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn ignored_hangup_does_not_end_the_session() {
    let dir = common::real_tempdir();
    let policy = write_policy(&dir);
    let audit_log = dir.path().join("audit.jsonl");
    let mut child = Command::new("sh")
        .args(["-c", "trap '' HUP; exec \"$@\"", "sh"])
        .arg(bin())
        .args(["run", "--dry-run", "--policy"])
        .arg(&policy)
        .arg("--audit-log")
        .arg(&audit_log)
        .args(["--", "cat"])
        .env_remove("MCP_WRIT_SKIP_SANDBOX")
        .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn mcp-writ");
    let guard = child.id().expect("guard pid");
    let stdin = child.stdin.take().expect("stdin");
    for _ in 0..(TIMEOUT_SECS * 100) {
        if catches(guard, libc::SIGTERM) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(catches(guard, libc::SIGTERM) && !catches(guard, libc::SIGHUP));
    // SAFETY: `guard` is our own child and has not been waited for yet.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sent = unsafe { libc::kill(guard as libc::pid_t, libc::SIGHUP) };
    assert_eq!(sent, 0, "SIGHUP to the guard failed");
    assert!(
        timeout(Duration::from_millis(300), child.wait())
            .await
            .is_err(),
        "an ignored SIGHUP ended the session"
    );
    drop(stdin);
    let status = timeout(Duration::from_secs(TIMEOUT_SECS), child.wait())
        .await
        .expect("run timed out")
        .expect("wait mcp-writ");
    assert_eq!(status.code(), Some(0));
}

#[cfg(target_os = "linux")]
async fn interrupted_session(signal: i32, name: &str, reason: &str) {
    let dir = common::real_tempdir();
    let policy = write_policy(&dir);
    let audit_log = dir.path().join("audit.jsonl");
    let report = dir.path().join("report.json");
    let pidfile = dir.path().join("workload-child.pid");
    let mut child = Command::new(bin())
        .arg("run")
        .args(["--dry-run", "--policy"])
        .arg(&policy)
        .arg("--audit-log")
        .arg(&audit_log)
        .arg("--report")
        .arg(&report)
        .args(["--", "sh", "-c", "sleep 30 & echo $! > \"$1\"; wait", "sh"])
        .arg(&pidfile)
        .env_remove("MCP_WRIT_SKIP_SANDBOX")
        .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp-writ");
    let guard = child.id().expect("guard pid");
    // The client stays connected: only the signal ends the run.
    let stdin = child.stdin.take().expect("stdin");

    // The workload's child is running and the guard can take the signal.
    let mut workload_child = None;
    for _ in 0..(TIMEOUT_SECS * 100) {
        workload_child = std::fs::read_to_string(&pidfile)
            .ok()
            .and_then(|text| text.trim().parse::<u32>().ok());
        if workload_child.is_some() && catches(guard, signal) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let workload_child = workload_child.expect("the workload did not record its child");
    assert!(
        catches(guard, signal),
        "the guard never installed its {name} handler"
    );
    // SAFETY: `guard` is our own child and has not been waited for yet.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sent = unsafe { libc::kill(guard as libc::pid_t, signal) };
    assert_eq!(sent, 0, "{name} to the guard failed");

    let out = timeout(Duration::from_secs(TIMEOUT_SECS), child.wait_with_output())
        .await
        .expect("run timed out")
        .expect("wait mcp-writ");
    drop(stdin);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let code = 128 + signal;
    assert_eq!(out.status.code(), Some(code), "stderr: {stderr}");

    let types = audit_event_types(&audit_log);
    assert!(
        types.ends_with(&[
            "server.disconnected".into(),
            "session.ended".into(),
            "guard.stopped".into()
        ]),
        "the audit bracket must close: {types:?}"
    );
    let audit = std::fs::read_to_string(&audit_log).unwrap();
    assert!(audit.contains(&format!("reason={reason} ")), "{audit}");
    let json = read_report(&report);
    let result = member(json.value(), "result");
    assert_eq!(
        member(result, "status").as_string_str().unwrap(),
        "interrupted"
    );
    assert_eq!(member(result, "detail").as_string_str().unwrap(), name);
    assert_eq!(
        member(result, "exit_code").as_integer_str().unwrap(),
        code.to_string()
    );
    // The private cgroup is named after the guard that made it.
    let leftover: Vec<_> = std::fs::read_dir("/sys/fs/cgroup")
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|entry| entry.starts_with(&format!("mcp-writ-run-{guard}-")))
        .collect();
    assert!(
        leftover.is_empty(),
        "the session left its cgroup: {leftover:?}"
    );

    // The child was killed with the tree. Its table entry can outlive the
    // guard as a zombie until whoever inherits it waits for it — and a
    // container whose PID 1 never reaps keeps it for good — so the proof is
    // that it no longer runs, not that the entry is gone.
    let mut child_stopped = false;
    for _ in 0..500 {
        match still_running(workload_child) {
            Ok(false) => {
                child_stopped = true;
                break;
            }
            Ok(true) => {}
            Err(_) => {}
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        child_stopped,
        "the workload's child {workload_child} outlived the interrupted session"
    );
    assert!(
        !stderr.contains("captured descendant identity remains"),
        "a killed child was reported as surviving the teardown sweep: {stderr}"
    );
}

/// SIGKILL gives the guard no chance to clean up. The kernel ends the server
/// with it, even one that ignores the end of its input; what the server
/// started, and the cgroup, go with the next launch.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn killed_guard_leaves_nothing_after_the_next_launch() {
    let dir = common::real_tempdir();
    let policy = write_policy(&dir);
    let launch = |args: &[&str]| {
        Command::new(bin())
            .args(["run", "--dry-run", "--policy"])
            .arg(&policy)
            .arg("--")
            .args(args)
            .env_remove("MCP_WRIT_SKIP_SANDBOX")
            .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn mcp-writ")
    };
    let pidfile = dir.path().join("pids");
    let mut guard = launch(&[
        "sh",
        "-c",
        "sleep 60 & echo $$ $! > \"$1\"; wait",
        "sh",
        pidfile.to_str().unwrap(),
    ]);
    let guard_pid = guard.id().expect("guard pid");
    let cgroups = || {
        std::fs::read_dir("/sys/fs/cgroup")
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| {
                let name = entry.file_name();
                let prefix = format!("mcp-writ-run-{guard_pid}-");
                name.to_string_lossy().starts_with(&prefix)
            })
            .count()
    };
    let stopped = async |pid: u32| {
        for _ in 0..500 {
            if matches!(still_running(pid), Ok(false)) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    };
    let mut pids = Vec::new();
    for _ in 0..(TIMEOUT_SECS * 100) {
        pids = std::fs::read_to_string(&pidfile)
            .unwrap_or_default()
            .split_whitespace()
            .map(|pid| pid.parse::<u32>().unwrap())
            .collect();
        if pids.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let [server, server_child] = pids[..] else {
        panic!("the workload did not record its processes: {pids:?}");
    };
    let has_cgroup = cgroups() == 1;

    // The client stays connected, so the end of its input does not end the
    // server.
    let stdin = guard.stdin.take();
    guard.kill().await.expect("kill the guard");
    assert!(stopped(server).await, "the server outlived its guard");
    drop(stdin);

    let next = timeout(Duration::from_secs(TIMEOUT_SECS), launch(&["true"]).wait())
        .await
        .expect("the next launch timed out")
        .expect("wait mcp-writ");
    assert_eq!(next.code(), Some(0));
    if has_cgroup {
        assert!(
            stopped(server_child).await,
            "the server's child outlived the next launch"
        );
        // A launch of a parallel test may be the one that removes it.
        let mut left = cgroups();
        for _ in 0..500 {
            if left == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            left = cgroups();
        }
        assert_eq!(left, 0, "the killed session's cgroup is still there");
    } else {
        // Without the cgroup nothing names the child as ours.
        // SAFETY: a plain signal to the test's own process.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::kill(server_child as libc::pid_t, libc::SIGKILL) };
    }
}

/// Whether `pid` still names a process that can run: not gone, and not a
/// zombie waiting to be collected.
#[cfg(target_os = "macos")]
fn running(pid: u32) -> bool {
    let out = std::process::Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .expect("ps");
    let stat = String::from_utf8_lossy(&out.stdout);
    let stat = stat.trim();
    !stat.is_empty() && !stat.starts_with('Z')
}

#[cfg(target_os = "macos")]
async fn ends(pid: u32) -> bool {
    for _ in 0..(TIMEOUT_SECS * 10) {
        if !running(pid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// A `run` whose server, started with a child, ignores the end of its input:
/// under `sandbox-exec`, or with `--dry-run` without a sandbox. Returns the
/// guard with its stdin, so that only a signal ends the session, and the
/// pids of the server and of its child.
#[cfg(target_os = "macos")]
async fn macos_session(
    dir: &tempfile::TempDir,
    sandboxed: bool,
) -> (tokio::process::Child, u32, u32) {
    use tokio::io::AsyncBufReadExt;
    let policy = write_policy(dir);
    let mut cmd = Command::new(bin());
    cmd.arg("run");
    if !sandboxed {
        cmd.arg("--dry-run");
    }
    // The guard relays the server's stderr; the sandbox lets it write
    // nothing else this test can read.
    let mut guard = cmd
        .arg("--policy")
        .arg(&policy)
        .arg("--")
        .args(["sh", "-c", "sleep 60 & echo \"pids $$ $!\" >&2; wait"])
        .env_remove("MCP_WRIT_SKIP_SANDBOX")
        .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn mcp-writ");
    let mut stderr = tokio::io::BufReader::new(guard.stderr.take().expect("stderr")).lines();
    let pids = timeout(Duration::from_secs(TIMEOUT_SECS), async {
        while let Some(line) = stderr.next_line().await.expect("read stderr") {
            let Some(rest) = line.split("pids ").nth(1) else {
                continue;
            };
            let pids: Vec<u32> = rest
                .split_whitespace()
                .filter_map(|pid| pid.parse().ok())
                .collect();
            if let [server, server_child] = pids[..] {
                return Some((server, server_child));
            }
        }
        None
    })
    .await
    .expect("the workload did not report its processes in time")
    .expect("the guard ended before the workload reported its processes");
    // Keep draining, so that the guard never blocks on a full pipe.
    tokio::spawn(async move { while let Ok(Some(_)) = stderr.next_line().await {} });
    (guard, pids.0, pids.1)
}

/// SIGKILL gives the guard no chance to clean up, and macOS has no
/// parent-death signal: the guard's cleanup owner ends the server and what
/// it started once the guard is gone, also a server that ignores the end of
/// its input. Killed with the guard, the owner leaves the server running.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn killed_guard_has_its_server_ended_by_the_cleanup_owner() {
    for (sandboxed, owner_killed_too) in [(true, false), (false, false), (true, true)] {
        let dir = common::real_tempdir();
        let (mut guard, server, server_child) = macos_session(&dir, sandboxed).await;
        let owner = common::cleanup_owner_of(guard.id().expect("guard pid") as libc::pid_t);
        if owner_killed_too {
            // SAFETY: a plain signal to a process of this test's own.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let sent = unsafe { libc::kill(owner, libc::SIGKILL) };
            assert_eq!(sent, 0, "SIGKILL to the cleanup owner");
            assert!(
                ends(owner as u32).await,
                "the cleanup owner outlived SIGKILL"
            );
        }

        // The client stays connected, so the end of its input does not end
        // the server.
        let stdin = guard.stdin.take();
        guard.kill().await.expect("kill the guard");
        if owner_killed_too {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let left = running(server) && running(server_child);
            // SAFETY: the server leads a group of its own and still runs.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { libc::kill(-(server as libc::pid_t), libc::SIGKILL) };
            assert!(left, "nothing but the cleanup owner ends the server");
        } else {
            let route = if sandboxed {
                "sandbox-exec"
            } else {
                "no sandbox"
            };
            assert!(ends(server).await, "{route}: the server outlived its guard");
            assert!(
                ends(server_child).await,
                "{route}: the server's child outlived its guard"
            );
            assert!(
                ends(owner as u32).await,
                "{route}: the cleanup owner did not end"
            );
        }
        drop(stdin);
    }
}

/// A guard that cleaned up after itself leaves its cleanup owner nothing to
/// do, and the owner ends with it.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn cleanup_owner_ends_with_a_guard_that_cleaned_up() {
    let dir = common::real_tempdir();
    let (guard, server, server_child) = macos_session(&dir, true).await;
    let guard_pid = guard.id().expect("guard pid");
    let owner = common::cleanup_owner_of(guard_pid as libc::pid_t);
    // SAFETY: `guard` is our own child and has not been waited for yet.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sent = unsafe { libc::kill(guard_pid as libc::pid_t, libc::SIGTERM) };
    assert_eq!(sent, 0, "SIGTERM to the guard");
    let out = timeout(Duration::from_secs(TIMEOUT_SECS), guard.wait_with_output())
        .await
        .expect("run timed out")
        .expect("wait mcp-writ");
    assert_eq!(out.status.code(), Some(143));
    assert!(ends(server).await, "the server outlived SIGTERM");
    assert!(
        ends(server_child).await,
        "the server's child outlived SIGTERM"
    );
    assert!(
        ends(owner as u32).await,
        "the cleanup owner outlived its guard"
    );
}

/// A signal that arrives while the session is still being set up ends it
/// like a later one. The guard listens from right before the spawn, so the
/// signals here are sent as soon as it does.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn signal_during_startup_leaves_no_workload() {
    for (round, signal) in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP]
        .into_iter()
        .cycle()
        .take(12)
        .enumerate()
    {
        let dir = common::real_tempdir();
        let policy = write_policy(&dir);
        let audit_log = dir.path().join("audit.jsonl");
        let mut child = Command::new(bin())
            .arg("run")
            .args(["--dry-run", "--policy"])
            .arg(&policy)
            .arg("--audit-log")
            .arg(&audit_log)
            .args(["--", "sh", "-c", "sleep 30; exit"])
            .arg(dir.path())
            .env_remove("MCP_WRIT_SKIP_SANDBOX")
            .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mcp-writ");
        let guard = child.id().expect("guard pid");
        let stdin = child.stdin.take().expect("stdin");
        let deadline = std::time::Instant::now() + Duration::from_secs(TIMEOUT_SECS);
        while !catches(guard, signal) {
            assert!(
                std::time::Instant::now() < deadline,
                "round {round}: the guard never listened for signal {signal}"
            );
            std::thread::sleep(Duration::from_micros(200));
        }
        // tokio drops a signal that lands between its installing the handler
        // and its creating the listener, so repeat it like a client would.
        let status = loop {
            // SAFETY: `guard` is our own child and has not been waited for yet.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let sent = unsafe { libc::kill(guard as libc::pid_t, signal) };
            assert_eq!(sent, 0, "round {round}: signal {signal} failed");
            if let Ok(status) = timeout(Duration::from_secs(1), child.wait()).await {
                break status.expect("wait mcp-writ");
            }
            assert!(
                std::time::Instant::now() < deadline,
                "round {round}: signal {signal} did not end the guard"
            );
        };
        drop(stdin);
        assert_eq!(status.code(), Some(128 + signal), "round {round}");
        assert_eq!(
            audit_event_types(&audit_log).last().map(String::as_str),
            Some("guard.stopped"),
            "round {round}"
        );
        // The workload carries this round's directory in its arguments.
        let marker = dir.path().to_str().unwrap();
        let survivors: Vec<_> = std::fs::read_dir("/proc")
            .unwrap()
            .flatten()
            .filter(|entry| {
                std::fs::read_to_string(entry.path().join("cmdline"))
                    .is_ok_and(|cmdline| cmdline.contains(marker))
            })
            .map(|entry| entry.file_name())
            .collect();
        assert!(survivors.is_empty(), "round {round}: {survivors:?}");
    }
}

/// A refused policy load still brackets the audit stream —
/// `guard.started` → `policy.error` → `guard.stopped` — under the same
/// launch_id the failed report carries.
#[tokio::test]
async fn run_audit_policy_error_is_bracketed() {
    let dir = common::real_tempdir();
    let missing = dir.path().join("no_such_policy.kdl");
    let audit_log = dir.path().join("audit.jsonl");
    let report_path = dir.path().join("report.json");

    let out = run_with_report(&[
        "--policy".into(),
        missing.to_string_lossy().into_owned(),
        "--audit-log".into(),
        audit_log.to_string_lossy().into_owned(),
        "--report".into(),
        report_path.to_string_lossy().into_owned(),
        "--".into(),
        "cat".into(),
    ])
    .await;

    assert_eq!(out.status.code(), Some(1), "refused launch exits 1");
    let json = read_report(&report_path);
    assert_eq!(
        member(member(json.value(), "result"), "status")
            .as_string_str()
            .unwrap(),
        "failed"
    );
    let launch_id = member(json.value(), "launch_id")
        .as_string_str()
        .unwrap()
        .to_string();

    let types = audit_event_types(&audit_log);
    assert_eq!(
        types,
        vec!["guard.started", "policy.error", "guard.stopped"],
        "a refused load writes exactly the abort bracket: {types:?}"
    );
    let corr = format!("\"correlation_id\":\"{launch_id}\"");
    for line in std::fs::read_to_string(&audit_log).unwrap().lines() {
        assert!(line.contains(&corr), "uncorrelated: {line}");
        assert!(line.contains("session_id="), "missing session_id: {line}");
    }
    let content = std::fs::read_to_string(&audit_log).unwrap();
    assert!(content.contains("stage=load"), "got: {content}");
    assert!(content.contains("status=aborted"), "got: {content}");
    // A refused launch never produced an effective policy.
    assert!(
        content.contains("\"policy_id\":null"),
        "policy.error carries no policy identity: {content}"
    );
}

/// `MCP_WRIT_SKIP_SANDBOX` is a recorded weakening — `guard.started`
/// names it — not just a stderr note.
#[tokio::test]
async fn run_audit_skip_sandbox_is_recorded() {
    let dir = common::real_tempdir();
    let policy = write_policy(&dir);
    let audit_log = dir.path().join("audit.jsonl");

    let argv = common::echo_stdio_argv();
    let mut args: Vec<String> = vec![
        "--policy".into(),
        policy.to_string_lossy().into_owned(),
        "--audit-log".into(),
        audit_log.to_string_lossy().into_owned(),
        "--".into(),
    ];
    args.extend(argv);

    let out = timeout(
        Duration::from_secs(TIMEOUT_SECS),
        Command::new(bin())
            .arg("run")
            .args(&args)
            .env("MCP_WRIT_SKIP_SANDBOX", "1")
            .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output(),
    )
    .await
    .expect("run timed out")
    .expect("run mcp-writ");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let content = std::fs::read_to_string(&audit_log).unwrap();
    let started = content
        .lines()
        .find(|l| l.contains("\"event_type\":\"guard.started\""))
        .expect("guard.started must exist");
    assert!(
        started.contains("sandbox=skipped via MCP_WRIT_SKIP_SANDBOX"),
        "the bypass must be on the record: {started}"
    );
    let connected = content
        .lines()
        .find(|l| l.contains("\"event_type\":\"server.connected\""))
        .expect("server.connected must exist");
    assert!(
        connected.contains("sandbox=skipped"),
        "the skipped sandbox must be visible on the spawn record: {connected}"
    );
    // Same fact on the structured member: `MCP_WRIT_SKIP_SANDBOX` means
    // `backend` is `none` — the record never implies enforcement ran.
    let connected_json =
        nojson::RawJson::parse(connected).expect("server.connected line must be JSON");
    let enf = member(connected_json.value(), "enforcement");
    assert_eq!(
        member(enf, "backend").as_string_str().unwrap(),
        "none",
        "a skipped OS sandbox must report backend=none"
    );
}

/// `sandbox allow_degraded=#true` is a configured weakening — the dial
/// lands on `policy.loaded` so a tolerated-partial launch never reads
/// as full control.
#[tokio::test]
async fn run_audit_allow_degraded_is_recorded() {
    let dir = common::real_tempdir();
    let policy_path = dir.path().join("policy.kdl");
    std::fs::write(
        &policy_path,
        // Merged into one `sandbox` node — a standalone second node
        // would be ignored by the parser.
        common::sandboxed_policy_with_sandbox("", "", "allow_degraded=#true"),
    )
    .expect("write policy");
    let audit_log = dir.path().join("audit.jsonl");

    let argv = common::echo_stdio_argv();
    let mut args: Vec<String> = vec![
        "--dry-run".into(),
        "--policy".into(),
        policy_path.to_string_lossy().into_owned(),
        "--audit-log".into(),
        audit_log.to_string_lossy().into_owned(),
        "--".into(),
    ];
    args.extend(argv);

    let out = timeout(
        Duration::from_secs(TIMEOUT_SECS),
        Command::new(bin())
            .arg("run")
            .args(&args)
            .env_remove("MCP_WRIT_SKIP_SANDBOX")
            .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output(),
    )
    .await
    .expect("run timed out")
    .expect("run mcp-writ");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let content = std::fs::read_to_string(&audit_log).unwrap();
    let loaded = content
        .lines()
        .find(|l| l.contains("\"event_type\":\"policy.loaded\""))
        .expect("policy.loaded must exist");
    assert!(loaded.contains("allow_degraded=true"), "got: {loaded}");
}

/// `defaults.filesystem` `secret-overlay #false` is a configured
/// weakening — the dial lands on `policy.loaded` so a launch without
/// the reserved-path overlay never reads as overlaid.
#[tokio::test]
async fn run_audit_secret_overlay_disabled_is_recorded() {
    let dir = common::real_tempdir();
    let policy_path = dir.path().join("policy.kdl");
    std::fs::write(
        &policy_path,
        // The shared fixture always emits `secret-overlay #true` —
        // flip that one key so the rest (syscall baseline, the host's
        // sandbox waiver node) stays identical to a runnable policy.
        common::sandboxed_policy("", "").replace("secret-overlay #true", "secret-overlay #false"),
    )
    .expect("write policy");
    let audit_log = dir.path().join("audit.jsonl");

    let argv = common::echo_stdio_argv();
    let mut args: Vec<String> = vec![
        "--dry-run".into(),
        "--policy".into(),
        policy_path.to_string_lossy().into_owned(),
        "--audit-log".into(),
        audit_log.to_string_lossy().into_owned(),
        "--".into(),
    ];
    args.extend(argv);

    let out = timeout(
        Duration::from_secs(TIMEOUT_SECS),
        Command::new(bin())
            .arg("run")
            .args(&args)
            .env_remove("MCP_WRIT_SKIP_SANDBOX")
            .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output(),
    )
    .await
    .expect("run timed out")
    .expect("run mcp-writ");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let content = std::fs::read_to_string(&audit_log).unwrap();
    let loaded = content
        .lines()
        .find(|l| l.contains("\"event_type\":\"policy.loaded\""))
        .expect("policy.loaded must exist");
    assert!(loaded.contains("secret_overlay=false"), "got: {loaded}");
}

/// `fail-on none` lands on `policy.loaded` even when the session
/// produced no findings — the dial is part of the launch's record.
#[tokio::test]
async fn run_audit_fail_on_none_is_recorded() {
    let dir = common::real_tempdir();
    let policy = write_policy(&dir);
    let audit_log = dir.path().join("audit.jsonl");

    let argv = common::echo_stdio_argv();
    let mut args: Vec<String> = vec![
        "--dry-run".into(),
        "--policy".into(),
        policy.to_string_lossy().into_owned(),
        "--audit-log".into(),
        audit_log.to_string_lossy().into_owned(),
        "--".into(),
    ];
    args.extend(argv);

    let out = timeout(
        Duration::from_secs(TIMEOUT_SECS),
        Command::new(bin())
            .arg("run")
            .args(&args)
            .env_remove("MCP_WRIT_SKIP_SANDBOX")
            .env("MCP_WRIT_FAIL_ON", "none")
            .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output(),
    )
    .await
    .expect("run timed out")
    .expect("run mcp-writ");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let content = std::fs::read_to_string(&audit_log).unwrap();
    let loaded = content
        .lines()
        .find(|l| l.contains("\"event_type\":\"policy.loaded\""))
        .expect("policy.loaded must exist");
    assert!(loaded.contains("fail_on=none"), "got: {loaded}");
}

/// A launch that fails before the session opens never silently drops
/// the bracket — `server.error` plus `guard.stopped` land, and no
/// `session.started` pretends a session ran.
#[tokio::test]
async fn run_audit_launch_failure_closes_guard_without_session() {
    let dir = common::real_tempdir();
    let policy = write_policy(&dir);
    let audit_log = dir.path().join("audit.jsonl");

    let out = run_with_report(&[
        "--policy".into(),
        policy.to_string_lossy().into_owned(),
        "--audit-log".into(),
        audit_log.to_string_lossy().into_owned(),
        "--".into(),
        "mcp-writ-definitely-not-a-real-command-xyz".into(),
    ])
    .await;

    assert_eq!(out.status.code(), Some(1), "launch failure exits 1");
    let types = audit_event_types(&audit_log);
    assert!(
        types.iter().any(|t| t == "server.error"),
        "missing server.error: {types:?}"
    );
    assert_eq!(
        types.last().map(String::as_str),
        Some("guard.stopped"),
        "the guard bracket closes last: {types:?}"
    );
    assert!(
        !types.iter().any(|t| t == "session.started"),
        "no session ran: {types:?}"
    );
    let stopped = std::fs::read_to_string(&audit_log)
        .unwrap()
        .lines()
        .find(|l| l.contains("\"event_type\":\"guard.stopped\""))
        .unwrap()
        .to_string();
    assert!(stopped.contains("status=failed"), "got: {stopped}");

    // `server.error` carries the same structured member — the failed
    // launch's plan digest, under the same correlation, naming the
    // mechanism the launch would have enforced with.
    let server_error = std::fs::read_to_string(&audit_log)
        .unwrap()
        .lines()
        .find(|l| l.contains("\"event_type\":\"server.error\""))
        .unwrap()
        .to_string();
    let parsed = nojson::RawJson::parse(&server_error).expect("server.error line must be JSON");
    let enf = member(parsed.value(), "enforcement");
    assert_eq!(enf.kind(), nojson::JsonValueKind::Object);
    let backend = member(enf, "backend").as_string_str().unwrap();
    #[cfg(target_os = "windows")]
    assert_eq!(backend, "appcontainer");
    // `auto` selects namespaced on a capable host and native elsewhere —
    // both name the launch's real backend.
    #[cfg(target_os = "linux")]
    assert!(
        ["landlock+seccomp", "namespaced"].contains(&backend),
        "unexpected linux backend: {backend}"
    );
    #[cfg(target_os = "macos")]
    assert_eq!(backend, "sandbox-exec");
    // Fallback hosts (and any future mechanism) still name a member of
    // the backend vocabulary — never an empty string.
    assert!(
        [
            "landlock+seccomp",
            "namespaced",
            "appcontainer",
            "psec",
            "sandbox-exec",
            "none"
        ]
        .contains(&backend),
        "unknown backend name: {backend}"
    );
}

/// `--report` to an unwritable destination fails before the workload
/// starts — and never exits successfully.
#[cfg(unix)]
#[tokio::test]
async fn run_report_unwritable_path_fails_before_spawn() {
    let dir = common::real_tempdir();
    let policy = write_policy(&dir);
    let audit_log = dir.path().join("audit.jsonl");
    let bad_report = dir.path().join("no_such_dir").join("report.json");
    let marker = dir.path().join("spawned_marker");

    let out = run_with_report(&[
        "--policy".into(),
        policy.to_string_lossy().into_owned(),
        "--audit-log".into(),
        audit_log.to_string_lossy().into_owned(),
        "--report".into(),
        bad_report.to_string_lossy().into_owned(),
        "--".into(),
        "sh".into(),
        "-c".into(),
        format!("touch {}", marker.display()),
    ])
    .await;

    assert_eq!(
        out.status.code(),
        Some(1),
        "an unsavable --report must never exit successfully"
    );
    assert!(
        !marker.exists(),
        "the workload must not start when --report is unsavable"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("launch report"),
        "stderr must name the report failure: {stderr}"
    );
}

//! End-to-end tests for `unotify-run` — the PR-07 Linux IP-layer PoC
//! (improvement plan §1.3(a): seccomp user-notification supervision of
//! `connect(2)`).
//!
//! Each test spawns the real `mcp-writ` binary: policy load →
//! capability probe → supervised spawn (no_new_privs + Landlock +
//! notification filter + policy seccomp) → in-process supervisor →
//! audit/report assertions. The workload is
//! `tests/fixtures/unotify/connect_probe.rs`, compiled here with the
//! toolchain's `rustc` — no extra dependencies.
//!
//! Every test skips via `common::skip_e2e_test` when the kernel lacks
//! user notification / CONTINUE — `check_support()` is the same probe
//! the command runs, so a skip mirrors the command's own refusal path.
//! Tests that start the workload also skip where the host cannot arm the
//! default lifetime boundary.
//! `MCP_WRIT_REQUIRE_E2E_TESTS=1` turns the skip into a failure, so a
//! mandatory run can never pass unexecuted.

#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

mod common;

const TEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Budget for runs whose granted connect is *emulated* by the
/// supervisor — the emulation deadline itself is 30 s, so the harness
/// must outlast it or the test kills a healthy run mid-connect.
const EMULATION_TIMEOUT: Duration = Duration::from_secs(45);

// ─── fixture / policy helpers ────────────────────────────────────────

/// Compile a `tests/fixtures/unotify/<name>.rs` probe once per test
/// binary — parallel tests must not compile to the same output path
/// concurrently, so each build runs under a `OnceLock` keyed on the
/// probe name and every caller gets the cached path.
fn fixture_named(name: &str) -> PathBuf {
    static BINS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, PathBuf>>> =
        std::sync::OnceLock::new();
    let cache = BINS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    // The lock is held across the compile: two parallel tests must not
    // compile to the same output path concurrently. Compilation is a
    // one-time cost per probe, so the serialization is harmless.
    let mut cache = cache.lock().unwrap();
    if let Some(bin) = cache.get(name) {
        return bin.clone();
    }
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/unotify-e2e");
    std::fs::create_dir_all(&dir).unwrap();
    let bin = dir.join(name);
    let src =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("tests/fixtures/unotify/{name}.rs"));
    let need = !bin.exists()
        || std::fs::metadata(&src).unwrap().modified().unwrap()
            > std::fs::metadata(&bin).unwrap().modified().unwrap();
    if need {
        let status = Command::new("rustc")
            .args(["-O", "-o"])
            .arg(&bin)
            .arg(&src)
            .status()
            .expect("rustc must exist — cargo test ran under a toolchain");
        assert!(status.success(), "fixture compile failed");
    }
    cache.insert(name.to_string(), bin.clone());
    bin
}

fn fixture() -> PathBuf {
    fixture_named("connect_probe")
}

/// A workspace-private temp dir that survives a failed run for
/// inspection (next run truncates it).
fn workdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir() // nosemgrep: rust.lang.security.temp-dir.temp-dir
        .join(format!(
            "mcp-writ-unotify-e2e-{}-{}",
            std::process::id(),
            tag
        ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Fixture policy: `deny cidr="192.0.2.0/24"` + `deny host="*"`
/// (deny-all posture) — every allow the tests use comes from the
/// dynamic allowlist snapshot. The syscall list is the Landlock-era
/// baseline plus `socket`/`connect` — connect must be syscall-allowed
/// for the notification to ever fire (an ERRNO verdict from the policy
/// filter wins over USER_NOTIF). The process/thread entries
/// (`gettid`/`kill`/`setsid`) and `futex`/`epoll_*`/`bind` keep parity
/// with the shared `common::FIXTURE_SYSCALLS_KDL` baseline so a fixture
/// that re-groups or signals its own tree still runs — wider than the
/// connect probe alone needs, but they can only affect the workload's
/// own process group, which the supervisor already kills wholesale.
fn write_policy(dir: &Path) -> PathBuf {
    write_policy_full(dir, "", "")
}

/// `write_policy` with extra `defaults` members and a `server "probe"`
/// body — environment restrictions and hash pins plug in here.
fn write_policy_full(dir: &Path, extra_defaults: &str, server_body: &str) -> PathBuf {
    let policy = dir.join("policy.kdl");
    let body = format!(
        r#"policy version=1

defaults {{
    filesystem {{
        allow "/" mode="read"
    }}
    syscalls {{
        allow "read" "write" "open" "openat" "close" "fstat" "newfstatat"
        allow "stat" "lstat" "statx" "access" "faccessat" "faccessat2" "getcwd" "mmap" "munmap"
        allow "pread64" "rt_sigaction" "rt_sigprocmask" "rt_sigreturn"
        allow "brk" "exit_group" "readv" "writev" "lseek" "ioctl" "fcntl"
        allow "getdents64" "readlink" "readlinkat" "getrandom"
        allow "clone" "clone3" "fork" "execve" "execveat" "exit" "wait4" "pipe" "pipe2" "dup" "dup2" "dup3"
        allow "getpid" "getppid" "getuid" "getgid" "geteuid" "getegid" "gettid" "kill" "setsid"
        allow "mprotect" "madvise" "sigaltstack"
        allow "futex" "clock_gettime" "clock_nanosleep" "nanosleep" "set_tid_address" "set_robust_list" "rseq"
        allow "prlimit64" "prctl" "arch_prctl" "sched_getaffinity" "sched_yield"
        allow "epoll_create1" "epoll_ctl" "epoll_wait" "epoll_pwait" "poll" "select" "pselect6"
        allow "socket" "bind" "connect" "setsockopt" "getsockopt" "getsockname" "getpeername"
    }}
    network {{
        deny cidr="192.0.2.0/24"
        deny host="*"
    }}
{extra_defaults}}}

server "probe" {{
    // Declares the 'probe' server identity so `--server probe` binds —
    // an empty named block registers nothing, and the workload is not
    // an MCP server so no tool is ever invoked.
    tool "probe"
{server_body}}}

// Top-level flat node — the shape the emitter writes and the parser
// reads. (Nested under `defaults` it is an unknown node and silently
// ignored.) Tests audit-log everything explicitly, so fail_closed can
// stay off; the publication-pause test flips on level="debug" for the
// supervisor's deferral acknowledgment.
logging fail_closed=#false
"#
    );
    std::fs::write(&policy, body).unwrap();
    policy
}

/// Write a `DynamicAllowList::export_to`-shaped snapshot granting
/// `grants` (addr → name) with a fresh 300s TTL.
fn write_allowlist(dir: &Path, grants: &[(&str, &str)]) -> PathBuf {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let entries: Vec<String> = grants
        .iter()
        .map(|(name, addr)| {
            format!(
                r#"{{"name":"{name}","addr":"{addr}","expires_at_unix_secs":{}}}"#,
                now + 300
            )
        })
        .collect();
    let path = dir.join("allowlist.json");
    std::fs::write(
        &path,
        format!(
            r#"{{"schema_version":"1.0","generated_at_unix_secs":{now},"entries":[{}]}}"#,
            entries.join(",")
        ),
    )
    .unwrap();
    path
}

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

/// Pin the fixture's bound effective policy for launch-authority
/// provenance. These legs exercise seccomp networking, not filesystem
/// provenance; the digest keeps the user-owned temporary policy precise
/// without arming the broad replaceable-path downgrade.
fn approve_fixture_policy(cmd: &mut Command, policy: &Path, server: Option<&str>) {
    let bound = mcp_writ::policy::loader::load_policy(policy)
        .expect("load fixture policy")
        .bind_to_server(server)
        .expect("bind fixture policy");
    cmd.env(
        mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV,
        mcp_writ::policy::authority::effective_hash_for_approval(&bound)
            .expect("hash fixture policy"),
    );
}

/// Run `mcp-writ unotify-run … -- <fixture> <addr>` with a hard
/// timeout — a wedged supervisor must surface as a failure, not a hang.
fn unotify_run(dir: &Path, policy: &Path, extra: &[&str], addr: &str) -> Run {
    unotify_run_within(dir, policy, extra, addr, TEST_TIMEOUT)
}

fn unotify_run_within(
    dir: &Path,
    policy: &Path,
    extra: &[&str],
    addr: &str,
    timeout: Duration,
) -> Run {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mcp-writ"));
    cmd.args(["unotify-run", "--policy"])
        .arg(policy)
        .args(["--server", "probe"])
        .args(extra)
        .arg("--")
        .arg(fixture())
        .arg(addr)
        .current_dir(dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    approve_fixture_policy(&mut cmd, policy, Some("probe"));
    run_with_timeout(&mut cmd, timeout)
}

fn run_with_timeout(cmd: &mut Command, timeout: Duration) -> Run {
    wait_with_timeout(cmd.spawn().expect("spawn mcp-writ"), timeout)
}

fn wait_with_timeout(mut child: std::process::Child, timeout: Duration) -> Run {
    fn drain(mut pipe: impl std::io::Read + Send + 'static) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            let mut s = String::new();
            std::io::Read::read_to_string(&mut pipe, &mut s).ok();
            s
        })
    }
    // Drain stdout/stderr on threads — a full pipe would block the
    // child's next write, wedge it alive, and trip a false timeout.
    let stdout_thr = drain(child.stdout.take().unwrap());
    let stderr_thr = drain(child.stderr.take().unwrap());
    let start = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            break status;
        }
        if start.elapsed() >= timeout {
            // Reap before panicking — an orphaned child keeps the
            // listener/pipe fds alive and can outlive the test.
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_thr.join();
            let _ = stderr_thr.join();
            panic!("unotify-run exceeded {timeout:?}");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    Run {
        code: status.code().unwrap_or(-1),
        stdout: stdout_thr.join().unwrap_or_default(),
        stderr: stderr_thr.join().unwrap_or_default(),
    }
}

/// Every `sandbox.network_denied` record in the audit JSONL.
fn denied_records(audit: &Path) -> Vec<String> {
    let body = std::fs::read_to_string(audit).unwrap_or_default();
    body.lines()
        .filter(|l| l.contains("sandbox.network_denied"))
        .map(|l| l.to_string())
        .collect()
}

/// Every `sandbox.network_allowed` record in the audit JSONL — the
/// allow half of the connect audit contract.
fn allowed_records(audit: &Path) -> Vec<String> {
    let body = std::fs::read_to_string(audit).unwrap_or_default();
    body.lines()
        .filter(|l| l.contains("sandbox.network_allowed"))
        .map(|l| l.to_string())
        .collect()
}

/// Whether the kernel runs the PoC. An unsupported kernel routes
/// through the common skip helper — `MCP_WRIT_REQUIRE_E2E_TESTS=1`
/// turns it into a failure instead of a silently-passing skip.
fn supported() -> bool {
    match mcp_writ::warden::unotify::check_support() {
        Ok(()) => true,
        Err(e) => {
            common::skip_e2e_test(&format!("kernel lacks unotify support: {e}"));
            false
        }
    }
}

/// `supported`, and the host can start the supervised workload. Tests of
/// a refusal that precedes the spawn need only `supported`.
fn spawn_supported() -> bool {
    supported() && common::native_boundary_or_skip()
}

// ─── tests ───────────────────────────────────────────────────────────

/// A direct-IP connect inside `deny cidr=` is refused at the IP layer
/// and audited as `layer=ip decision=deny-cidr` — the denied half of
/// the PoC contract.
#[test]
fn denied_cidr_connect_is_refused_and_audited() {
    if !spawn_supported() {
        return;
    }
    let dir = workdir("denied-cidr");
    let policy = write_policy(&dir);
    let audit = dir.join("audit.jsonl");
    let audit_arg = audit.display().to_string();
    let run = unotify_run(
        &dir,
        &policy,
        &["--audit-log", audit_arg.as_str()],
        "192.0.2.1:9",
    );
    assert_eq!(run.code, 10, "stderr: {}", run.stderr);
    assert!(
        run.stdout.contains("errno=13"),
        "expected EACCES from the workload, got: {}",
        run.stdout
    );
    let denied = denied_records(&audit);
    assert!(
        denied.iter().any(|l| l.contains("layer=ip")
            && l.contains("dest=192.0.2.1")
            && l.contains("decision=deny-cidr")),
        "audit must carry a layer=ip deny-cidr record; got {denied:?}"
    );
    assert!(
        denied.iter().all(|l| l.contains(r#""action":"denied""#)),
        "denial records must use action=denied"
    );
}

/// A connect with no matching rule is refused under deny-all as
/// `decision=not-allowed` — the same vocabulary the name layer emits.
#[test]
fn unmatched_connect_denied_under_deny_all() {
    if !spawn_supported() {
        return;
    }
    let dir = workdir("deny-all");
    let policy = write_policy(&dir);
    let audit = dir.join("audit.jsonl");
    let audit_arg = audit.display().to_string();
    let run = unotify_run(
        &dir,
        &policy,
        &["--audit-log", audit_arg.as_str()],
        "127.0.0.1:9",
    );
    assert_eq!(run.code, 10, "stderr: {}", run.stderr);
    let denied = denied_records(&audit);
    assert!(
        denied
            .iter()
            .any(|l| l.contains("decision=not-allowed") && l.contains("dest=127.0.0.1")),
        "expected a not-allowed denial for 127.0.0.1; got {denied:?}"
    );
}

/// A TTL-scoped dynamic grant (the PR-06 contract, via the exported
/// snapshot file) produces an audited `Allow` verdict the catch-all
/// would otherwise deny; the supervisor answers CONTINUE and the
/// `sandbox.network_allowed` record (`basis=allowlist-grant`) is the
/// evidence.
///
/// The granted destination must be a *non-protected* address: since the
/// SSRF guard (endpoint layer) a DNS-derived grant never authorizes
/// loopback/RFC1918/link-local/CGNAT — `127.0.0.1` would deny as
/// `protected-endpoint` before the grant is even honored. The test
/// therefore grants TEST-NET-3 (`203.0.113.9`, RFC 5737): public
/// spelling, no policy deny, unroutable in practice.
///
/// Whether the continued `connect` then completes at the kernel is a
/// separate layer: Landlock `ConnectTcp` still applies after CONTINUE,
/// and this policy expresses no netport allow — on an ABI V4 kernel the
/// probe sees EACCES (exit 10); on a kernel without Landlock net
/// enforcement the connect runs and fails unrouted/refused (exit 1 or
/// 0). Anything but ENOSYS (11) or a wedge proves the notification was
/// answered.
#[test]
fn dynamic_grant_allows_connect() {
    if !spawn_supported() {
        return;
    }
    let dir = workdir("grant");
    let policy = write_policy(&dir);
    let allowlist = write_allowlist(&dir, &[("unrouted.example", "203.0.113.9")]);
    let audit = dir.join("audit.jsonl");
    let audit_arg = audit.display().to_string();
    let allow_arg = allowlist.display().to_string();
    let run = unotify_run_within(
        &dir,
        &policy,
        &[
            "--audit-log",
            audit_arg.as_str(),
            "--allowlist",
            allow_arg.as_str(),
        ],
        "203.0.113.9:9",
        EMULATION_TIMEOUT,
    );
    // The supervisor's grant verdict answers the notification and
    // *emulates* the connect on a dup of the child socket — the probe's
    // own connect never reaches the wire, so ENOSYS (11) and a wedge
    // both fail the test.
    // Whether the kernel then completes the connect depends on
    // Landlock's `ConnectTcp` rules: this policy expresses no netport
    // allow, so an enforced ABI V4 still fails it with EACCES (10)
    // after the grant — the `sandbox.network_allowed` record below is
    // what proves the supervisor verdict, not the exit code alone.
    assert_ne!(
        run.code, 11,
        "ENOSYS means the notification channel broke; stderr: {} stdout: {}",
        run.stderr, run.stdout
    );
    // The grant path produces no denial record for the granted dest.
    let denied = denied_records(&audit);
    assert!(
        denied.iter().all(|l| !l.contains("dest=203.0.113.9")),
        "granted destination must not be denied; got {denied:?}"
    );
    // The allow verdict is audited: same layer=ip shape as a denial,
    // with the grant basis and action=allowed.
    let allowed = allowed_records(&audit);
    assert!(
        allowed.iter().any(|l| l.contains("layer=ip")
            && l.contains("dest=203.0.113.9")
            && l.contains("basis=allowlist-grant")),
        "audit must carry a layer=ip allow record for the grant; got {allowed:?}"
    );
    assert!(
        allowed.iter().all(|l| l.contains(r#""action":"allowed""#)),
        "allow records must use action=allowed"
    );
}

/// Publication-pause coverage for the file-based consumer: the
/// snapshot is *absent* when the workload's connect arrives (the
/// producer's asynchronous export has not landed yet — the cold-
/// resolution race). The readiness signal for resuming publication is
/// the *supervisor's own* deferral acknowledgment (a debug-level
/// tracing line), not anything the fixture can observe: the workload
/// cannot tell a parked connect from a slow one, and writing the
/// snapshot before the supervisor's first-pass evaluation would let
/// the connect authorize without ever exercising the deferred path.
/// Writing the snapshot after the acknowledgment must authorize that
/// very connect (`basis=allowlist-grant`), not a retried one.
///
/// Regression signal: before the publication wait existed, the
/// verdict was an immediate `EACCES` and the acknowledgment never
/// appeared.
#[test]
fn snapshot_publication_pause_does_not_deny_granted_connect() {
    if !spawn_supported() {
        return;
    }
    let dir = workdir("paused-publication");
    let policy = write_policy(&dir);
    // The acknowledgment is a debug-level tracing line — turn on debug
    // output through the policy's logging level.
    let body = std::fs::read_to_string(&policy).unwrap().replace(
        "logging fail_closed=#false",
        "logging level=\"debug\" fail_closed=#false",
    );
    std::fs::write(&policy, body).unwrap();
    let audit = dir.join("audit.jsonl");
    let audit_arg = audit.display().to_string();
    // Deliberately absent at spawn — publication is paused.
    let allowlist = dir.join("allowlist.json");
    let allow_arg = allowlist.display().to_string();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mcp-writ"));
    cmd.args(["unotify-run", "--policy"])
        .arg(&policy)
        .args(["--server", "probe"])
        .args(["--audit-log", audit_arg.as_str()])
        .args(["--allowlist", allow_arg.as_str()])
        .arg("--")
        .arg(fixture())
        .arg("203.0.113.9:9")
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    approve_fixture_policy(&mut cmd, &policy, Some("probe"));
    let mut child = cmd.spawn().expect("spawn mcp-writ");
    // stderr lines forward over a channel so the test can react to the
    // supervisor's deferral acknowledgment while the child still runs.
    let (lines_tx, lines_rx) = std::sync::mpsc::channel::<String>();
    let stderr_thr = {
        let mut pipe = std::io::BufReader::new(child.stderr.take().unwrap());
        std::thread::spawn(move || {
            let mut line = String::new();
            loop {
                line.clear();
                match std::io::BufRead::read_line(&mut pipe, &mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if lines_tx.send(line.clone()).is_err() {
                            break;
                        }
                    }
                }
            }
        })
    };
    // stdout is diagnostic-only — drained for failure messages.
    let stdout_thr = {
        let mut pipe = child.stdout.take().unwrap();
        std::thread::spawn(move || {
            let mut s = String::new();
            std::io::Read::read_to_string(&mut pipe, &mut s).ok();
            s
        })
    };

    // The acknowledgment is the synchronization point: the supervisor
    // emits it when the notification enters the deferred table, so a
    // snapshot written afterwards can only resolve through the
    // publication wait. Exit/EOF without it means the connect was
    // answered outright — the deferral path never engaged.
    const ACK: &str = "connect deferred awaiting snapshot publication";
    let wait_started = std::time::Instant::now();
    let mut saw_ack = false;
    let mut stderr_lines = Vec::new();
    while wait_started.elapsed() < Duration::from_secs(10) {
        match lines_rx.recv_timeout(Duration::from_millis(500)) {
            Ok(line) => {
                if line.contains(ACK) {
                    saw_ack = true;
                }
                stderr_lines.push(line);
                if saw_ack {
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if child.try_wait().expect("try_wait").is_some() {
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    if !saw_ack {
        let _ = child.kill();
        let _ = child.wait();
        let stdout = stdout_thr.join().unwrap_or_default();
        let _ = stderr_thr.join();
        while let Ok(line) = lines_rx.try_recv() {
            stderr_lines.push(line);
        }
        panic!(
            "supervisor never acknowledged a deferred connect — the first connect was \
             answered before the snapshot could land, or the deferral path never engaged; \
             stderr: {} stdout: {stdout}",
            stderr_lines.concat()
        );
    }

    // Publication resumes: the grant the DNS answer already carried
    // reaches the snapshot — the parked connect must now authorize.
    write_allowlist(&dir, &[("paused.example", "203.0.113.9")]);

    let run_started = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            break status;
        }
        if run_started.elapsed() >= EMULATION_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            panic!("unotify-run exceeded {EMULATION_TIMEOUT:?} after publication resumed");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let stdout = stdout_thr.join().unwrap_or_default();
    let _ = stderr_thr.join();
    while let Ok(line) = lines_rx.try_recv() {
        stderr_lines.push(line);
    }
    let stderr = stderr_lines.concat();
    let code = status.code().unwrap_or(-1);
    assert_ne!(
        code, 11,
        "ENOSYS means the notification channel broke; stderr: {stderr} stdout: {stdout}"
    );
    // The grant path produces no denial record for the granted dest.
    let denied = denied_records(&audit);
    assert!(
        denied.iter().all(|l| !l.contains("dest=203.0.113.9")),
        "publication-paused destination must not be denied; got {denied:?}"
    );
    let allowed = allowed_records(&audit);
    assert!(
        allowed.iter().any(|l| l.contains("layer=ip")
            && l.contains("dest=203.0.113.9")
            && l.contains("basis=allowlist-grant")),
        "audit must carry a layer=ip allow record for the deferred grant; got {allowed:?}"
    );
}

/// The fd-substitution attack the socket pin closes: a sibling thread
/// `dup2`s a second socket over the connecting fd *number* after the
/// supervisor pinned the object but before the emulation runs. Verdict
/// and emulation must stay glued to the pinned object. The fixture
/// witnesses both objects from inside the child: the pinned object must
/// enter the connect (a nonzero autobound local port), and the
/// substituted object must stay virgin. A supervisor that re-resolved
/// the number at emulation time would invert both.
#[test]
fn fd_substitution_after_pin_cannot_redirect_emulated_connect() {
    if !spawn_supported() {
        return;
    }
    // The pinned-object witness needs the emulated connect to reach
    // SYN-SENT — i.e. a route towards TEST-NET space. A networkless
    // host fails the connect at routing before the autobind the
    // witness reads, so probe the environment the way `supported`
    // probes the kernel.
    let probe = std::net::TcpStream::connect_timeout(
        &"203.0.113.9:9".parse().unwrap(),
        Duration::from_millis(700),
    );
    if let Err(e) = &probe
        && e.kind() != std::io::ErrorKind::TimedOut
    {
        common::skip_e2e_test(&format!("no route towards TEST-NET space: {e}"));
        return;
    }
    let dir = workdir("fd-substitution");
    let policy = write_policy(&dir);
    let body = std::fs::read_to_string(&policy).unwrap().replace(
        "logging fail_closed=#false",
        "logging level=\"debug\" fail_closed=#false",
    );
    std::fs::write(&policy, body).unwrap();
    let audit = dir.join("audit.jsonl");
    let audit_arg = audit.display().to_string();
    // Deliberately absent at spawn — publication is paused.
    let allowlist = dir.join("allowlist.json");
    let allow_arg = allowlist.display().to_string();
    let trigger = dir.join("swap-trigger");

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mcp-writ"));
    cmd.args(["unotify-run", "--policy"])
        .arg(&policy)
        .args(["--server", "probe"])
        .args(["--audit-log", audit_arg.as_str()])
        .args(["--allowlist", allow_arg.as_str()])
        .arg("--")
        .arg(fixture_named("fd_swap_probe"))
        .arg("203.0.113.9:9")
        .arg(&trigger)
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    approve_fixture_policy(&mut cmd, &policy, Some("probe"));
    let mut child = cmd.spawn().expect("spawn mcp-writ");
    // Both streams forward the lines the test reacts to: the
    // supervisor's deferral acknowledgment (stderr), the fixture's
    // substitution report and object witnesses (stdout).
    let (lines_tx, lines_rx) = std::sync::mpsc::channel::<String>();
    fn forward_interesting_lines(
        pipe: impl std::io::Read + Send + 'static,
        tx: std::sync::mpsc::Sender<String>,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            let mut pipe = std::io::BufReader::new(pipe);
            let mut line = String::new();
            loop {
                line.clear();
                match std::io::BufRead::read_line(&mut pipe, &mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let interesting = line
                            .contains("connect deferred awaiting snapshot publication")
                            || line.contains("swapped")
                            || line.contains("dup2 substitution failed")
                            || line.contains("tcp-copy=");
                        if interesting {
                            let line = line.trim_end().to_string();
                            if line.contains("deferred awaiting") {
                                let _ = tx.send("deferred".to_string());
                            } else {
                                let _ = tx.send(line);
                            }
                        }
                    }
                }
            }
        })
    }
    let stdout_thr = forward_interesting_lines(child.stdout.take().unwrap(), lines_tx.clone());
    let stderr_thr = forward_interesting_lines(child.stderr.take().unwrap(), lines_tx.clone());
    drop(lines_tx);

    // The deferral acknowledgment implies the pin already landed —
    // releasing the substitution now places it provably between pin
    // and emulation. The grant publishes only after the substitution
    // report, so the emulation provably runs after both.
    let wait_started = std::time::Instant::now();
    let mut saw_ack = false;
    let mut saw_swap = false;
    let mut published = false;
    let mut swap_error = String::new();
    let mut witness = String::new();
    while wait_started.elapsed() < Duration::from_secs(20) {
        match lines_rx.recv_timeout(Duration::from_millis(500)) {
            Ok(line) if line == "deferred" => {
                saw_ack = true;
                std::fs::write(&trigger, b"go").unwrap();
            }
            Ok(line) if line == "swapped" => {
                saw_swap = true;
                if saw_ack && !published {
                    published = true;
                    write_allowlist(&dir, &[("swap.example", "203.0.113.9")]);
                }
            }
            Ok(line) if line.contains("dup2 substitution failed") => swap_error = line,
            Ok(line) if line.contains("tcp-copy=") => {
                witness = line;
                break;
            }
            Ok(_) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if child.try_wait().expect("try_wait").is_some() {
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let run_started = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            break status;
        }
        if run_started.elapsed() >= EMULATION_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "unotify-run exceeded {EMULATION_TIMEOUT:?}; ack={saw_ack} swap={saw_swap} published={published} witness={witness}"
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let _ = stdout_thr.join();
    let _ = stderr_thr.join();
    assert!(saw_ack, "the connect must ride the publication deferral");
    assert!(
        saw_swap,
        "the fixture must report the fd substitution; fixture error: {swap_error:?}"
    );
    assert!(
        published,
        "the grant must publish only after the substitution"
    );
    assert!(
        !witness.is_empty(),
        "the fixture must report the object witnesses"
    );
    // The positive witness: the pinned TCP object entered the connect
    // (its autobound local port is nonzero) even though the fd number
    // named a UDP socket by the time the emulation ran.
    assert!(
        witness.contains("tcp-copy=connecting"),
        "the pinned object must enter the connect — got: {witness}"
    );
    // The negative witness: the substituted object was never
    // connected — a fd-number-following emulation would have initiated
    // its connect (and the autobind the witness reads).
    assert!(
        witness.contains("sub-object=virgin"),
        "the substituted object must stay untouched — got: {witness}"
    );
    assert_eq!(
        status.code().unwrap_or(-1),
        0,
        "the fixture exits once its witnesses are in"
    );

    let allowed = allowed_records(&audit);
    assert!(
        allowed.iter().any(|l| l.contains("layer=ip")
            && l.contains("proto=tcp")
            && l.contains("dest=203.0.113.9")
            && l.contains("basis=allowlist-grant")),
        "audit must record a proto=tcp allow for the pinned object; got {allowed:?}"
    );
}

/// Run the abstract-socket probe against a live listener outside the
/// sandbox, with `network` replacing the fixture policy's `deny host="*"`.
/// Returns the run, the supervisor's pid and the listener; a connect that
/// got through waits in its backlog.
fn run_abstract_probe(label: &str, network: &str) -> (Run, u32, std::os::unix::net::UnixListener) {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixListener};

    let dir = workdir(label);
    let policy = write_policy(&dir);
    let body = std::fs::read_to_string(&policy)
        .unwrap()
        .replace("policy version=1", "policy version=2")
        .replace("deny host=\"*\"", network);
    std::fs::write(&policy, body).unwrap();

    let name = format!("mcp-writ-unotify-{label}-{}", std::process::id());
    let addr = SocketAddr::from_abstract_name(&name).unwrap();
    let listener = UnixListener::bind_addr(&addr).unwrap();
    listener.set_nonblocking(true).unwrap();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mcp-writ"));
    cmd.args(["unotify-run", "--policy"])
        .arg(&policy)
        .args(["--server", "probe", "--"])
        .arg(fixture_named("unix_abstract_probe"))
        .arg(&name)
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    approve_fixture_policy(&mut cmd, &policy, Some("probe"));
    let child = cmd.spawn().expect("spawn mcp-writ");
    let supervisor_pid = child.id();
    let run = wait_with_timeout(child, TEST_TIMEOUT);
    (run, supervisor_pid, listener)
}

/// Landlock scopes the workload's abstract AF_UNIX connects to its own
/// sandbox, but the supervisor that emulates them is not scoped: it must
/// refuse them itself wherever the sandbox keeps the scope.
#[test]
fn abstract_unix_connect_cannot_leave_the_sandbox_scope() {
    if !spawn_supported() {
        return;
    }
    for (label, network) in [
        ("abstract-open", "allow host=\"*\""),
        // Without a deny-all posture `unix="*"` does not waive the scope.
        (
            "abstract-open-unix",
            "allow host=\"*\"\n        allow unix=\"*\"",
        ),
    ] {
        let (run, _, listener) = run_abstract_probe(label, network);
        assert!(
            run.stdout.contains("connect-error errno=13"),
            "{label}: stdout: {} stderr: {}",
            run.stdout,
            run.stderr
        );
        assert!(
            run.stderr.contains("unix-abstract-connect"),
            "{label}: the refusal must be audited; stderr: {}",
            run.stderr
        );
        let err = listener.accept().expect_err("no connect may arrive");
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock, "{label}");
    }
}

/// An abstract AF_UNIX connect is emulated, and the kernel records the
/// credentials of the task that runs `connect(2)`: the peer sees the
/// supervisor, not the workload. `LIMITATIONS` documents exactly this.
#[test]
fn abstract_unix_peer_credentials_name_the_supervisor() {
    use std::os::fd::AsRawFd;

    if !spawn_supported() {
        return;
    }
    // The one policy shape under which the sandbox waives the scope.
    let (run, supervisor_pid, listener) = run_abstract_probe(
        "abstract-peercred",
        "deny host=\"*\"\n        allow unix=\"*\"",
    );
    assert_eq!(run.code, 0, "stdout: {} stderr: {}", run.stdout, run.stderr);
    let workload_pid: u32 = run
        .stdout
        .lines()
        .find_map(|l| l.strip_prefix("pid="))
        .and_then(|p| p.parse().ok())
        .expect("the fixture prints its pid");

    let (peer, _) = listener.accept().expect("the connect reached the listener");
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // Safety: `cred`/`len` are live out-parameters sized for SO_PEERCRED.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let rc = unsafe {
        libc::getsockopt(
            peer.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &mut len,
        )
    };
    assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
    assert_ne!(supervisor_pid, workload_pid);
    assert_eq!(
        cred.pid as u32, supervisor_pid,
        "SO_PEERCRED names the supervisor (workload pid {workload_pid})"
    );
}

/// An expired snapshot entry is stale the moment it is written — the
/// supervisor's own clock decides, so a just-expired grant denies.
#[test]
fn expired_grant_denies() {
    if !spawn_supported() {
        return;
    }
    let dir = workdir("expired");
    let policy = write_policy(&dir);
    // Write a grant whose expiry is already in the past.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let allowlist = dir.join("allowlist.json");
    std::fs::write(
        &allowlist,
        format!(
            r#"{{"schema_version":"1.0","generated_at_unix_secs":{now},"entries":[{{"name":"stale.example","addr":"127.0.0.1","expires_at_unix_secs":{}}}]}}"#,
            now.saturating_sub(1)
        ),
    )
    .unwrap();
    let audit = dir.join("audit.jsonl");
    let audit_arg = audit.display().to_string();
    let allow_arg = allowlist.display().to_string();
    let run = unotify_run(
        &dir,
        &policy,
        &[
            "--audit-log",
            audit_arg.as_str(),
            "--allowlist",
            allow_arg.as_str(),
        ],
        "127.0.0.1:9",
    );
    assert_eq!(run.code, 10, "stderr: {}", run.stderr);
    let denied = denied_records(&audit);
    assert!(
        denied
            .iter()
            .any(|l| l.contains("decision=not-allowed") && l.contains("dest=127.0.0.1")),
        "expired grant must not allow; got {denied:?}"
    );
}

/// `--report` carries the capability block, the honest two-layer
/// egress disposition, and the supervisor counters — the machine-
/// readable statement of what enforced what.
#[test]
fn report_records_capability_and_layers() {
    if !spawn_supported() {
        return;
    }
    let dir = workdir("report");
    let policy = write_policy(&dir);
    let report = dir.join("report.json");
    let report_arg = report.display().to_string();
    let audit = dir.join("audit.jsonl");
    let audit_arg = audit.display().to_string();
    let run = unotify_run(
        &dir,
        &policy,
        &[
            "--audit-log",
            audit_arg.as_str(),
            "--report",
            report_arg.as_str(),
        ],
        "192.0.2.1:9",
    );
    assert_eq!(run.code, 10);
    let body = std::fs::read_to_string(&report).expect("report file");
    let parsed = nojson::RawJson::parse(&body).expect("report must parse");
    let cap = parsed
        .value()
        .to_member("capability")
        .unwrap()
        .required()
        .unwrap();
    assert_eq!(
        cap.to_member("mechanism")
            .unwrap()
            .required()
            .unwrap()
            .to_unquoted_string_str()
            .unwrap(),
        "seccomp-user-notif"
    );
    assert_eq!(
        cap.to_member("syscall")
            .unwrap()
            .required()
            .unwrap()
            .to_unquoted_string_str()
            .unwrap(),
        "connect"
    );
    let layers = parsed
        .value()
        .to_member("egress_layers")
        .unwrap()
        .required()
        .unwrap()
        .to_member("layers")
        .unwrap()
        .required()
        .unwrap()
        .to_array()
        .unwrap()
        .collect::<Vec<_>>();
    assert_eq!(layers.len(), 2);
    let ip_os = layers[1]
        .to_member("os")
        .unwrap()
        .required()
        .unwrap()
        .to_unquoted_string_str()
        .unwrap();
    assert!(
        ip_os.contains("seccomp-user-notif"),
        "ip layer must name the mechanism: {ip_os}"
    );
    let stats = parsed
        .value()
        .to_member("supervisor_stats")
        .unwrap()
        .required()
        .unwrap();
    let denied: u64 = stats
        .to_member("denied")
        .unwrap()
        .required()
        .unwrap()
        .as_number_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(denied, 1, "one denied connect expected");
    // Limitations are always emitted — the report self-documents the
    // PoC's ceiling (TOCTOU, connect-only, supervisor-lifetime).
    let limitations = parsed
        .value()
        .to_member("limitations")
        .unwrap()
        .required()
        .unwrap()
        .to_array()
        .unwrap()
        .count();
    assert!(limitations >= 5);
}

/// Denied connects also happen under `unotify-run` without `--server`
/// when the policy binds cleanly — smoke coverage that the launch
/// itself needs no MCP session.
#[test]
fn denied_without_explicit_server_binding() {
    if !spawn_supported() {
        return;
    }
    let dir = workdir("noserver");
    let policy = write_policy(&dir);
    let audit = dir.join("audit.jsonl");
    let audit_arg = audit.display().to_string();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mcp-writ"));
    cmd.args(["unotify-run", "--policy"])
        .arg(&policy)
        .args(["--audit-log", audit_arg.as_str()])
        .arg("--")
        .arg(fixture())
        .arg("192.0.2.1:9")
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    approve_fixture_policy(&mut cmd, &policy, None);
    let run = run_with_timeout(&mut cmd, TEST_TIMEOUT);
    assert_eq!(run.code, 10, "stderr: {}", run.stderr);
}

/// `logging fail_closed #true` without `--audit-log` refuses before the
/// workload runs — the same contract `run`/`dns-gate` enforce.
#[test]
fn fail_closed_policy_requires_audit_log() {
    if !supported() {
        return;
    }
    let dir = workdir("failclosed");
    let policy = write_policy(&dir);
    // Flip the fixture policy's `fail_closed=#false` to `#true`.
    let body = std::fs::read_to_string(&policy)
        .unwrap()
        .replace("fail_closed=#false", "fail_closed=#true");
    std::fs::write(&policy, body).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mcp-writ"));
    cmd.args(["unotify-run", "--policy"])
        .arg(&policy)
        .args(["--server", "probe"])
        .arg("--")
        .arg(fixture())
        .arg("192.0.2.1:9")
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    approve_fixture_policy(&mut cmd, &policy, Some("probe"));
    let run = run_with_timeout(&mut cmd, TEST_TIMEOUT);
    assert_eq!(run.code, 1, "stderr: {}", run.stderr);
    assert!(
        run.stderr.contains("--audit-log"),
        "expected the --audit-log requirement error, got: {}",
        run.stderr
    );
}

/// Usage error: no command after `--`.
#[test]
fn missing_command_is_a_parse_error() {
    let dir = workdir("nocommand");
    let policy = write_policy(&dir);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mcp-writ"));
    cmd.args(["unotify-run", "--policy"])
        .arg(&policy)
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let run = run_with_timeout(&mut cmd, TEST_TIMEOUT);
    assert_ne!(run.code, 0);
    assert!(
        run.stderr.contains("requires a command"),
        "stderr: {}",
        run.stderr
    );
}

/// The supervisor killing path: SIGTERM to `unotify-run` forwards to
/// the supervised group and exits with the conventional code.
#[test]
fn sigterm_terminates_supervised_child() {
    if !spawn_supported() {
        return;
    }
    let dir = workdir("sigterm");
    let policy = write_policy(&dir);
    let audit = dir.join("audit.jsonl");
    let audit_arg = audit.display().to_string();
    // The fixture connect is instant — use `sleep` as the workload so
    // the signal path is what we exercise. `sleep` needs no connect.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mcp-writ"));
    cmd.args(["unotify-run", "--policy"])
        .arg(&policy)
        .args(["--server", "probe"])
        .args(["--audit-log", audit_arg.as_str()])
        .arg("--")
        .arg("/bin/sleep")
        .arg("30")
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    approve_fixture_policy(&mut cmd, &policy, Some("probe"));
    let mut child = cmd.spawn().expect("spawn");
    std::thread::sleep(Duration::from_millis(800));
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        libc::kill(child.id() as i32, libc::SIGTERM);
    }
    let start = std::time::Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        assert!(start.elapsed() < TEST_TIMEOUT, "SIGTERM never terminated");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(143), "conventional 128+SIGTERM");
}

/// Kernel-side fail closed: drop the listener with no supervisor and
/// every pending/future `connect` returns ENOSYS — the workload can
/// never connect unenforced. Exercises the layer below the command's
/// own kill-on-supervisor-loss handling.
#[test]
fn dropped_listener_makes_connects_enosys() {
    if !spawn_supported() {
        return;
    }
    let dir = workdir("suplost");
    let policy_path = write_policy(&dir);
    let policy = mcp_writ::policy::loader::load_policy_or_default_for_target(
        Some(&policy_path),
        &mcp_writ::execution::ExecutionTarget::native(),
    )
    .unwrap()
    .bind_to_server(Some("probe"))
    .unwrap();
    let argv = [fixture().display().to_string(), "127.0.0.1:9".to_string()];
    let resolved = mcp_writ::workload::resolve_command_path(&argv[0]).expect("resolve fixture");
    let spawned = mcp_writ::warden::unotify::spawn_supervised(&policy, &argv, &resolved, None)
        .expect("spawn");
    let mut child = spawned.child;
    drop(spawned.listener);
    // No supervisor ever runs: the pending notification is answered
    // ENOSYS by the kernel on fd release → fixture exit 11.
    let start = std::time::Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if start.elapsed() > Duration::from_secs(5) {
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                libc::kill(-(child.id() as i32), libc::SIGKILL);
            }
            child.wait().unwrap();
            panic!("child survived a dropped listener — connects escaped enforcement");
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    assert_eq!(
        status.code(),
        Some(11),
        "expected ENOSYS (exit 11) from the un-answered connect"
    );
}

/// `defaults.environment` applies to the supervised spawn — the same
/// launch contract `run` honors: an allow-listed name survives into
/// the child, an unlisted parent variable is dropped.
#[test]
fn environment_allowlist_filters_child_environment() {
    if !spawn_supported() {
        return;
    }
    let dir = workdir("envallow");
    let policy = write_policy_full(
        &dir,
        "    environment {\n        allow \"MCP_WRIT_UNOTIFY_KEEP\"\n    }\n",
        "",
    );
    let audit = dir.join("audit.jsonl");
    let audit_arg = audit.display().to_string();
    let spawn = |var: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_mcp-writ"));
        cmd.args(["unotify-run", "--policy"])
            .arg(&policy)
            .args(["--server", "probe"])
            .args(["--audit-log", audit_arg.as_str()])
            .arg("--")
            .arg("printenv")
            .arg(var)
            .env("MCP_WRIT_UNOTIFY_KEEP", "keep-value")
            .env("MCP_WRIT_UNOTIFY_DROP", "drop-value")
            .current_dir(&dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        approve_fixture_policy(&mut cmd, &policy, Some("probe"));
        run_with_timeout(&mut cmd, TEST_TIMEOUT)
    };
    let kept = spawn("MCP_WRIT_UNOTIFY_KEEP");
    assert_eq!(
        kept.code, 0,
        "allow-listed var must reach the child; stderr: {}",
        kept.stderr
    );
    assert!(
        kept.stdout.contains("keep-value"),
        "printenv must show the value, got: {}",
        kept.stdout
    );
    let dropped = spawn("MCP_WRIT_UNOTIFY_DROP");
    assert_eq!(
        dropped.code, 1,
        "unlisted parent var must be dropped from the child env; stderr: {}",
        dropped.stderr
    );
}

/// A `binary-hash` entry binds the supervised spawn — the verified
/// fixture still launches (its denied connect exits 10).
#[test]
fn binary_hash_pin_launches() {
    if !spawn_supported() {
        return;
    }
    let dir = workdir("hashpin");
    let digest = mcp_writ::verifier::hash::hash_file(&fixture()).unwrap();
    let server_body = format!(
        "    binary-hash \"{digest}\" target=\"{}\"\n",
        fixture().display()
    );
    let policy = write_policy_full(&dir, "", &server_body);
    let audit = dir.join("audit.jsonl");
    let audit_arg = audit.display().to_string();
    let run = unotify_run(
        &dir,
        &policy,
        &["--audit-log", audit_arg.as_str()],
        "192.0.2.1:9",
    );
    assert_eq!(
        run.code, 10,
        "pinned fixture must launch and hit the deny; stderr: {}",
        run.stderr
    );
}

/// A `binary-hash` that does not match the launched image refuses
/// before spawn — `run`'s supply-chain refusal applies here too.
#[test]
fn binary_hash_mismatch_refuses_launch() {
    if !supported() {
        return;
    }
    let dir = workdir("hashbad");
    let bad = format!("sha256:{}", "0".repeat(64));
    let server_body = format!(
        "    binary-hash \"{bad}\" target=\"{}\"\n",
        fixture().display()
    );
    let policy = write_policy_full(&dir, "", &server_body);
    let audit = dir.join("audit.jsonl");
    let audit_arg = audit.display().to_string();
    let run = unotify_run(
        &dir,
        &policy,
        &["--audit-log", audit_arg.as_str()],
        "192.0.2.1:9",
    );
    assert_eq!(run.code, 1, "stderr: {}", run.stderr);
    assert!(
        run.stderr.contains("supply chain verification failed"),
        "expected the hash-pin refusal, got: {}",
        run.stderr
    );
}

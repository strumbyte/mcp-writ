//! Workload-hash end-to-end tests (PR5).
//!
//! `generate-policy` emits launch-target hashes inside the `server` block and
//! `run` binds and verifies those same targets:
//!   native:      `binary-hash` pins the resolved argv[0] image. Tampering
//!                with the file after drafting fails the launch closed.
//!   interpreted: `binary-hash` pins the interpreter and `entrypoint-hash`
//!                pins the first payload argument (the script). Tampering
//!                with the script fails the launch.
//!   unbindable:  `python -m`, inline eval — no hash is fabricated; the
//!                draft carries the reason as a REVIEW comment, and running
//!                an inline-eval argv against a pinned binary fails closed.
//!
//! Linux pinned sessions use the native sandbox and its cgroup boundary;
//! the `pinned_dry_run_*` cases cover the unsandboxed route's PID namespace.
//! On other hosts Warden is skipped via `--dry-run` / `MCP_WRIT_SKIP_SANDBOX` (same contract
//! as `tests/tool_enforcement_e2e.rs`); hash verification runs before spawn
//! regardless of dry-run.

use std::path::{Path, PathBuf};
use std::process::Stdio;

use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::time::{Duration, timeout};

mod common;

/// Handshake bound per round-trip. The pinned-exe path hashes and
/// snapshots the workload binary twice — a ~100MB shared-build
/// interpreter under a fully parallel `cargo test` on a small CI VM
/// can exceed 12s before the workload even starts. 30s still bounds a
/// genuine hang; `early_eof_detail` then reports status + stderr.
const TIMEOUT_SECS: u64 = 30;

// The handshake helpers close the client pipe when they return. Give the
// supervisor time to finish teardown and its final report before reading it.
async fn wait_for_session_exit(child: tokio::process::Child) {
    let out = timeout(Duration::from_secs(TIMEOUT_SECS), child.wait_with_output())
        .await
        .expect("session exited after client EOF")
        .expect("wait on mcp-writ");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn make_test_dir(label: &str) -> TempDir {
    // Root at the real temp spelling: `$TMPDIR` traverses a platform
    // link on macOS (`/var` → `/private/var`) that the guard's strict
    // `O_NOFOLLOW` ancestor walks refuse — the pinned exe, policy, and
    // report paths below are all consumed by the spawned binary.
    tempfile::Builder::new()
        .prefix(&format!("mcp_writ_workload_hash_{label}_"))
        .tempdir_in(common::real_temp_base())
        .expect("failed to create temp directory")
}

fn mcp_writ() -> PathBuf {
    common::mcp_writ_bin()
}

/// The launch-time entrypoint gate (`require_trusted_source_file`)
/// refuses a group/other-writable script — `fs::copy` preserves the
/// source's mode, which a permissive checkout (drvfs, shared trees)
/// reports as world-writable, so tighten each fixture copy to
/// owner-only.
fn restrict_script(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .expect("restrict script permissions");
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// The shared rustc artifact itself is read-only. Copy its bytes into a
/// fresh per-test file instead of copying the readonly attributes; the
/// tamper leg rewrites only that private copy and never touches the cache
/// object.
fn copy_exe_for_tamper(src: &std::path::Path, dest: &std::path::Path) {
    let bytes = std::fs::read(src).expect("read shared fixture exe");
    std::fs::write(dest, bytes).expect("write private fixture exe copy");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o700))
            .expect("make private exe copy writable and executable");
    }
}

/// `generate-policy` over `child_argv`; returns (stdout draft, stderr).
async fn generate_policy(child_argv: &[String], extra: &[&str]) -> (String, String) {
    let mut cmd = Command::new(mcp_writ());
    cmd.arg("generate-policy");
    cmd.args(extra);
    cmd.arg("--");
    cmd.args(child_argv);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let out = cmd.output().await.expect("spawn generate-policy");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        out.status.success(),
        "generate-policy failed: {stderr}\nstdout: {stdout}"
    );
    (stdout, stderr)
}

/// Write the generated draft as `<dir>/policy.kdl` and return its path.
fn write_policy(dir: &Path, content: &str) -> PathBuf {
    let path = dir.join("policy.kdl");
    std::fs::write(&path, content).expect("write policy");
    path
}

fn guard_command(policy_path: &Path, child_argv: &[String], extra: &[&str]) -> Command {
    let mut cmd = Command::new(mcp_writ());
    cmd.args([
        "run",
        "--transport",
        "stdio",
        "--policy",
        policy_path.to_str().expect("policy path utf-8"),
        "--audit-log",
        common::next_audit_log_path()
            .to_str()
            .expect("audit log path is utf-8"),
    ]);
    #[cfg(target_os = "linux")]
    cmd.args(["--linux-mechanism", "native"])
        .env_remove("MCP_WRIT_SKIP_SANDBOX");
    #[cfg(not(target_os = "linux"))]
    cmd.arg("--dry-run").env("MCP_WRIT_SKIP_SANDBOX", "1");
    cmd.args(extra);
    cmd.arg("--");
    cmd.args(child_argv);
    // Fixture policy/report paths under %TEMP% can fail the
    // replaceable-ancestry gate on hosts whose temp ACL grants another
    // principal replace access — host-ACL dependent, not what these
    // tests exercise. The entrypoint's own perms are still tightened
    // by `restrict_script` so the trust gate stays live where it can.
    cmd.env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1");
    // An approval digest inherited from the test shell would evaluate
    // these generated policies against ambient state — the digest
    // branch runs before the waiver and a mismatch refuses the launch,
    // so the outcome would depend on the operator's environment rather
    // than the fixture. Provenance here is the waiver's job; no test in
    // this suite seeds the digest through `guard_command` (the native
    // gate test builds its own command with an explicit fixture digest).
    cmd.env_remove(mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV);
    // A timed-out `wait_with_output` drops the Child mid-poll — the
    // process must not be left running.
    cmd.kill_on_drop(true);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn spawn_guard_args(
    policy_path: &Path,
    child_argv: &[String],
    extra: &[&str],
) -> tokio::process::Child {
    guard_command(policy_path, child_argv, extra)
        .spawn()
        .expect("failed to spawn mcp-writ binary - did you run `cargo build`?")
}

fn spawn_guard(policy_path: &Path, child_argv: &[String]) -> tokio::process::Child {
    spawn_guard_args(policy_path, child_argv, &[])
}

/// `spawn_guard` plus `--report <path>` — the launch report lands in the
/// file at every outcome (including pre-spawn failures).
fn spawn_guard_report(
    policy_path: &Path,
    child_argv: &[String],
    report_path: &Path,
) -> tokio::process::Child {
    spawn_guard_args(
        policy_path,
        child_argv,
        &["--report", report_path.to_str().expect("report path utf-8")],
    )
}

fn pinned_session_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        common::native_boundary_or_skip()
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

/// Whether a native launch gets as far as workload verification. On Linux
/// mechanism selection runs first and refuses the route without a mounted
/// cgroup v2 hierarchy or enforceable Landlock rules. The hierarchy need
/// not be writable: a refused verification never joins a cgroup.
fn native_verification_reachable() -> bool {
    #[cfg(target_os = "linux")]
    if !common::linux_cgroup_v2_mounted() || common::linux_below_landlock_v4() {
        common::skip_e2e_test(
            "reaching native verification requires a mounted cgroup v2 hierarchy and enforceable Landlock rules",
        );
        return false;
    }
    true
}

const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"workload-hash-e2e","version":"0.0.0"}}}"#;

/// When the guard's stdout closes early or goes silent, surface the
/// child's exit status and captured stderr so the panic names the
/// failure instead of a bare EOF/elapsed. The child is killed first so
/// a still-running workload terminates instead of being waited on.
async fn early_eof_detail(child: &mut tokio::process::Child) -> String {
    let _ = child.start_kill();
    let status = match timeout(Duration::from_secs(3), child.wait()).await {
        Ok(Ok(s)) => format!("exit status {s}"),
        Ok(Err(e)) => format!("wait error {e}"),
        Err(_) => "still running after 3s".to_string(),
    };
    let stderr = match child.stderr.take() {
        Some(mut err) => {
            let mut buf = Vec::new();
            let _ = timeout(Duration::from_secs(3), async {
                tokio::io::AsyncReadExt::read_to_end(&mut err, &mut buf).await
            })
            .await;
            String::from_utf8_lossy(&buf).into_owned()
        }
        None => String::new(),
    };
    format!("{status}; stderr: {}", stderr.trim())
}

/// Complete initialization and a client tools/list before closing stdin.
/// The Auditor issues its own listing after initialize; the client listing
/// is a round trip confirming that work finished before EOF.
async fn drive_handshake(child: &mut tokio::process::Child) -> String {
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout).lines();
    let responses = timeout(Duration::from_secs(TIMEOUT_SECS), async {
        let mut response = String::new();
        for (request, id) in [
            (INITIALIZE, "\"id\":1"),
            (
                concat!(
                    "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
                    "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}"
                ),
                "\"id\":2",
            ),
        ] {
            stdin
                .write_all(format!("{request}\n").as_bytes())
                .await
                .expect("write request");
            stdin.flush().await.expect("flush request");
            loop {
                let Some(line) = reader.next_line().await.expect("read mcp-writ stdout") else {
                    panic!("EOF before {id}: {}", early_eof_detail(child).await);
                };
                if line.starts_with("{\"jsonrpc\"") && line.contains(id) {
                    let json = nojson::RawJson::parse(&line).expect("response is JSON");
                    assert!(
                        json.value()
                            .to_member("result")
                            .unwrap()
                            .optional()
                            .is_some(),
                        "expected result for {id}: {line}"
                    );
                    response = line;
                    break;
                }
            }
        }
        response
    })
    .await;
    match responses {
        Ok(listing) => listing,
        Err(_) => panic!(
            "timed out waiting for initialize and tools/list: {}",
            early_eof_detail(child).await
        ),
    }
}

/// Launch `run` under the draft policy and drive one `initialize`; the
/// response must be a JSON-RPC result (the server answered through the
/// Auditor relay).
async fn assert_handshake_ok(policy_path: &Path, child_argv: &[String]) {
    let mut child = spawn_guard(policy_path, child_argv);
    drive_handshake(&mut child).await;
    wait_for_session_exit(child).await;
}

/// Spawn `run` and wait for it to exit on its own (verification failure
/// exits 1). Returns (exit code, stderr).
async fn spawn_and_wait(policy_path: &Path, child_argv: &[String]) -> (Option<i32>, String) {
    let child = spawn_guard(policy_path, child_argv);
    let out = timeout(Duration::from_secs(TIMEOUT_SECS), child.wait_with_output())
        .await
        .expect("run must exit after supply-chain refusal")
        .expect("wait on mcp-writ");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn hash_entry(
    policy: &mcp_writ::policy::Policy,
    hash_type: mcp_writ::policy::HashType,
) -> &mcp_writ::policy::HashEntry {
    policy
        .hash_entries
        .iter()
        .find(|e| e.hash_type == hash_type)
        .unwrap_or_else(|| panic!("{} must land in Policy.hash_entries", hash_type.as_str()))
}

/// The policy loader needs a `.kdl` file; write the draft and load it through
/// the same path `run` uses.
fn load_draft(dir: &Path, draft: &str) -> mcp_writ::policy::Policy {
    let path = write_policy(dir, draft);
    mcp_writ::policy::kdl_loader::load_kdl_policy(&path).expect("draft loads as policy")
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn pinned_native_shutdown_removes_its_staged_executable() {
    let Some(fixture) = common::compiled_open_path_fixture() else {
        return;
    };
    let dir = make_test_dir("staging_cleanup");
    let exe = dir.path().join("server");
    std::fs::copy(fixture, &exe).unwrap();
    let argv = vec![exe.to_str().unwrap().to_owned()];
    let (draft, _) = generate_policy(&argv, &["--static-only"]).await;
    assert!(draft.contains("binary-hash"));
    let policy_path = write_policy(dir.path(), &draft);
    let mut child = guard_command(&policy_path, &argv, &[])
        .env("TMPDIR", dir.path())
        .spawn()
        .expect("spawn pinned session");
    let snapshots = || {
        std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|entry| {
                let name = entry.unwrap().file_name();
                name.to_string_lossy()
                    .starts_with("mcp-writ-exec-snapshot-")
                    .then_some(name)
            })
            .count()
    };
    timeout(Duration::from_secs(TIMEOUT_SECS), async {
        while snapshots() == 0 {
            assert!(
                child.try_wait().unwrap().is_none(),
                "guard exited before staging"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("pinned session created an executable snapshot");
    drive_handshake(&mut child).await;
    let out = timeout(Duration::from_secs(TIMEOUT_SECS), child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        snapshots(),
        0,
        "guard exited with staged executable still present"
    );
}

/// Whether the host grants the namespaces a pinned dry-run needs.
#[cfg(target_os = "linux")]
fn lifetime_namespace_or_skip() -> bool {
    let probe = std::process::Command::new("unshare")
        .args(["-U", "-r", "-m", "-p", "-f", "--mount-proc", "true"])
        .output();
    let supported = probe.is_ok_and(|out| out.status.success());
    if !supported {
        common::skip_e2e_test("host refuses unprivileged user and PID namespaces");
    }
    supported
}

/// A pinned stdio server that leaves a daemon in its own session, which
/// appends to `beat` for as long as it lives, then records what it sees of
/// the host in `seen`: that file exists only once the daemon has appended.
/// Next to a `hold` file the server clears its own parent-death signal and
/// neither reads stdin nor ends by itself.
/// Returns `None` when the host cannot run the case.
#[cfg(target_os = "linux")]
async fn pinned_daemonizing_server(dir: &Path) -> Option<(PathBuf, Vec<String>)> {
    if !lifetime_namespace_or_skip() {
        return None;
    }
    let interp = interpreter_or_skip("pinned dry-run")?;
    let prelude = r#"
import os, time
here = os.path.dirname(os.path.abspath(__file__))
hold = os.path.exists(os.path.join(here, "hold"))
beating, first_beat = os.pipe()
if os.fork() == 0:
    os.close(beating)
    os.setsid()
    if os.fork() != 0:
        os._exit(0)
    for fd in (0, 1, 2):
        os.close(fd)
    while True:
        with open(os.path.join(here, "beat"), "a") as f:
            f.write(".")
        if first_beat is not None:
            os.write(first_beat, b".")
            os.close(first_beat)
            first_beat = None
        time.sleep(0.05)
os.close(first_beat)
if os.read(beating, 1) != b".":
    raise SystemExit("the daemon ended before its first append")
os.close(beating)
if hold:
    import ctypes
    if ctypes.CDLL(None).prctl(1, 0, 0, 0, 0) != 0:
        raise SystemExit("cannot clear the parent-death signal")
with open(os.path.join(here, "seen.part"), "w") as f:
    f.write(f"{os.getpid()} {os.getuid()} {os.getgid()} {os.readlink('/proc/self/ns/net')}")
os.rename(os.path.join(here, "seen.part"), os.path.join(here, "seen"))
while hold:
    time.sleep(1)
"#;
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mcp_servers/scripted_stdio.py");
    let script = dir.join("server.py");
    let body = std::fs::read_to_string(fixture).unwrap();
    let first = "from __future__ import annotations\n";
    let body = body.replacen(first, &format!("{first}{prelude}"), 1);
    std::fs::write(&script, body).unwrap();
    restrict_script(&script);
    let argv = vec![interp.to_string(), script.to_str().unwrap().to_string()];
    let (draft, _) = generate_policy(&argv, &["--static-only"]).await;
    assert!(draft.contains("binary-hash \""), "{draft}");
    Some((write_policy(dir, &draft), argv))
}

/// Wait until the server has seen its daemon's first append.
#[cfg(target_os = "linux")]
async fn wait_for_daemon(dir: &Path) {
    timeout(Duration::from_secs(TIMEOUT_SECS), async {
        while !dir.join("seen").exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the workload and its daemon started");
}

/// The daemon had started, and nothing appends to its file any more.
#[cfg(target_os = "linux")]
async fn assert_daemon_ended(dir: &Path) {
    let size = || std::fs::metadata(dir.join("beat")).map_or(0, |m| m.len());
    let before = size();
    assert!(before > 0, "the daemon never ran");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(size(), before, "a pinned workload's daemon outlived it");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn pinned_dry_run_serves_and_leaves_no_descendant() {
    use std::os::unix::fs::MetadataExt;
    let dir = make_test_dir("dry_run");
    let Some((policy, argv)) = pinned_daemonizing_server(dir.path()).await else {
        return;
    };
    let report_path = dir.path().join("launch-report.json");
    let extra = ["--dry-run", "--report", report_path.to_str().unwrap()];
    let mut child = spawn_guard_args(&policy, &argv, &extra);
    drive_handshake(&mut child).await;
    wait_for_session_exit(child).await;
    assert_daemon_ended(dir.path()).await;

    // Only the process tree is private: ids and network are the host's.
    let me = std::fs::metadata(dir.path()).unwrap();
    let net = std::fs::read_link("/proc/self/ns/net").unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.path().join("seen")).unwrap(),
        format!("1 {} {} {}", me.uid(), me.gid(), net.display())
    );
    let report = std::fs::read_to_string(&report_path).unwrap();
    assert!(report.contains("workload PID namespace"), "{report}");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn pinned_dry_run_dies_with_a_killed_supervisor() {
    let dir = make_test_dir("dry_run_killed");
    let Some((policy, argv)) = pinned_daemonizing_server(dir.path()).await else {
        return;
    };
    // The end must come from the namespace helpers: a server that read stdin
    // would also end by itself once its supervisor is gone.
    std::fs::write(dir.path().join("hold"), "").unwrap();
    let mut child = spawn_guard_args(&policy, &argv, &["--dry-run"]);
    wait_for_daemon(dir.path()).await;
    child.kill().await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_daemon_ended(dir.path()).await;
}

/// The two helpers that wait for the workload outlive its launch, so what
/// they hold open stays open for the whole session.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn pinned_dry_run_helpers_hold_no_foreign_descriptor() {
    use std::os::fd::AsRawFd;
    let dir = make_test_dir("dry_run_fds");
    let Some((policy, argv)) = pinned_daemonizing_server(dir.path()).await else {
        return;
    };
    std::fs::write(dir.path().join("hold"), "").unwrap();
    let ambient = dir.path().join("ambient");
    let file = std::fs::File::create(&ambient).unwrap();
    let mut cmd = guard_command(&policy, &argv, &["--dry-run"]);
    // SAFETY: the closure only calls `fcntl`, on a descriptor `file` owns
    // until after the spawn.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let fd = file.as_raw_fd();
        cmd.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    wait_for_daemon(dir.path()).await;

    let open_files = |pid: u32| -> Vec<(String, PathBuf)> {
        std::fs::read_dir(format!("/proc/{pid}/fd"))
            .unwrap()
            .map(|entry| entry.unwrap())
            .map(|entry| {
                (
                    entry.file_name().into_string().unwrap(),
                    std::fs::read_link(entry.path()).unwrap_or_default(),
                )
            })
            .collect()
    };
    let only_child = |pid: u32| -> u32 {
        let children = std::fs::read_dir(format!("/proc/{pid}/task"))
            .unwrap()
            .filter_map(|task| std::fs::read_to_string(task.unwrap().path().join("children")).ok())
            .collect::<String>();
        children
            .trim()
            .parse()
            .unwrap_or_else(|_| panic!("children of {pid}: {children:?}"))
    };
    let supervisor = child.id().unwrap();
    assert!(
        open_files(supervisor)
            .iter()
            .any(|(_, file)| *file == ambient),
        "the supervisor must have inherited the descriptor"
    );
    let init_parent = only_child(supervisor);
    // The helper dies with the thread that spawned it, so that thread must
    // be the one kept for the life of the process.
    let spawner = std::fs::read_dir(format!("/proc/{supervisor}/task"))
        .unwrap()
        .map(|task| task.unwrap().path())
        .find(|task| {
            std::fs::read_to_string(task.join("children"))
                .is_ok_and(|children| children.trim() == init_parent.to_string())
        })
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(spawner.join("comm"))
            .unwrap()
            .trim(),
        "writ-ns-spawn"
    );
    for helper in [init_parent, only_child(init_parent)] {
        let open = open_files(helper);
        assert!(
            open.iter()
                .all(|(fd, file)| fd != "0" && fd != "1" && *file != ambient),
            "helper {helper} holds {open:?}"
        );
    }
    child.kill().await.unwrap();
}

/// Rewrite the program interpreter of the 64-bit little-endian ELF image
/// `elf` to a path that does not exist. `None` when it names none.
#[cfg(target_os = "linux")]
fn break_elf_interpreter(elf: &mut [u8]) -> Option<()> {
    let word = |elf: &[u8], at: usize| {
        Some(u64::from_le_bytes(elf.get(at..at + 8)?.try_into().ok()?) as usize)
    };
    let half = |elf: &[u8], at: usize| {
        Some(u16::from_le_bytes([*elf.get(at)?, *elf.get(at + 1)?]) as usize)
    };
    if elf.get(..6)? != b"\x7fELF\x02\x01" {
        return None;
    }
    let (table, size, count) = (word(elf, 32)?, half(elf, 54)?, half(elf, 56)?);
    let header = (0..count)
        .map(|index| table + index * size)
        .find(|at| elf.get(*at..*at + 4) == Some(&[3, 0, 0, 0]))?;
    let (start, len) = (word(elf, header + 8)?, word(elf, header + 32)?);
    // "/xxx…" with the original length and its terminating NUL.
    elf.get_mut(start + 1..start + len - 1)?.fill(b'x');
    Some(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn pinned_dry_run_reports_a_workload_that_cannot_exec() {
    if !lifetime_namespace_or_skip() {
        return;
    }
    let dir = make_test_dir("dry_run_noexec");
    // A binary whose ELF interpreter does not exist can be hashed and
    // pinned like any other; only the exec itself fails.
    let mut image = std::fs::read("/bin/true").unwrap();
    if break_elf_interpreter(&mut image).is_none() {
        common::skip_e2e_test("/bin/true is not a dynamically linked 64-bit ELF image");
        return;
    }
    let program = dir.path().join("server");
    std::fs::write(&program, image).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
    let argv = vec![program.to_str().unwrap().to_string()];
    let (draft, _) = generate_policy(&argv, &["--static-only"]).await;
    let pinned = |line: &str| line.trim_start().starts_with("binary-hash \"sha256:");
    assert!(draft.lines().any(pinned), "{draft}");
    let policy = write_policy(dir.path(), &draft);
    let mut cmd = guard_command(&policy, &argv, &["--dry-run"]);
    let out = timeout(Duration::from_secs(TIMEOUT_SECS), cmd.output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("server spawn failed"), "{stderr}");
    let refused = format!("ERR exec errno={}", libc::ENOENT);
    assert!(stderr.contains(&refused), "{stderr}");
}

/// A launcher may ignore SIGCHLD, and the setting survives exec. The guard
/// must still see the workload end instead of waiting for it forever.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn pinned_dry_run_ends_when_the_launcher_ignores_sigchld() {
    if !lifetime_namespace_or_skip() {
        return;
    }
    let dir = make_test_dir("dry_run_sigchld");
    let argv = vec!["/bin/true".to_string()];
    let (draft, _) = generate_policy(&argv, &["--static-only"]).await;
    assert!(draft.contains("binary-hash \"sha256:"), "{draft}");
    let policy = write_policy(dir.path(), &draft);
    let mut cmd = guard_command(&policy, &argv, &["--dry-run"]);
    cmd.kill_on_drop(true);
    // SAFETY: signal(2) is async-signal-safe and touches no memory.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        cmd.pre_exec(|| {
            libc::signal(libc::SIGCHLD, libc::SIG_IGN);
            Ok(())
        });
    }
    let out = timeout(Duration::from_secs(TIMEOUT_SECS), cmd.output())
        .await
        .expect("the guard noticed that the workload ended")
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
}

#[tokio::test]
async fn native_binary_hash_binds_and_tamper_fails() {
    let Some(fixture) = common::compiled_open_path_fixture() else {
        return; // helper already reported the skip reason
    };
    let dir = make_test_dir("native");
    // Per-test copy: the tamper step must not corrupt the shared fixture.
    let exe = dir
        .path()
        .join(format!("srv{}", std::env::consts::EXE_SUFFIX));
    copy_exe_for_tamper(&fixture, &exe);
    let argv = vec![exe.to_string_lossy().into_owned()];

    let (draft, _stderr) = generate_policy(&argv, &["--static-only"]).await;
    assert!(
        draft.contains("binary-hash \"sha256:"),
        "native draft must carry binary-hash: {draft}"
    );

    let policy = load_draft(dir.path(), &draft);
    let entry = hash_entry(&policy, mcp_writ::policy::HashType::Binary);
    let canonical_exe = std::fs::canonicalize(&exe).expect("canonicalize exe");
    let expected = mcp_writ::verifier::hash::hash_file(&canonical_exe).expect("hash exe");
    assert_eq!(
        entry.hash_value, expected,
        "emitted binary-hash must equal the file's digest"
    );
    assert!(
        mcp_writ::verifier::hash::verify_hash(Path::new(&entry.target), &expected)
            .expect("target readable"),
        "binary-hash target must be the launched file"
    );

    // Static analysis of the fixture's own instructions cannot enumerate
    // loader/libc startup. Run the generated hash with its tested OS grants.
    #[cfg(target_os = "linux")]
    let draft = {
        let mut policy = policy;
        let fs = common::sandbox_fs_allows(&[], &[], &exe);
        let fixture =
            mcp_writ::policy::kdl_loader::parse_kdl_policy(&common::sandboxed_policy(&fs, ""))
                .unwrap();
        policy.fs = fixture.fs;
        policy.syscalls = fixture.syscalls;
        policy.to_kdl()
    };
    let policy_path = write_policy(dir.path(), &draft);
    if pinned_session_supported() {
        assert_handshake_ok(&policy_path, &argv).await;
    }

    if !native_verification_reachable() {
        return;
    }

    // Tamper with the pinned file: the launch must fail closed. The
    // grandchild server exits on stdin EOF after the guard dies; on Windows
    // the exe image stays locked until it does, so poll the write.
    let mut tampered = false;
    for _ in 0..(TIMEOUT_SECS * 20) {
        if std::fs::write(&exe, b"tampered workload").is_ok() {
            tampered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(tampered, "tamper exe");
    let (code, stderr) = spawn_and_wait(&policy_path, &argv).await;
    assert_eq!(
        code,
        Some(1),
        "tampered launch must exit 1, stderr: {stderr}"
    );
    assert!(
        stderr.contains("Supply chain verification failed"),
        "tampered launch must report supply-chain refusal: {stderr}"
    );
}

/// The interpreter these tests draft and launch (`py` on Windows, `python3`
/// elsewhere) is a prerequisite like the rustc fixture — absent it, the
/// generated draft simply lacks `binary-hash`, so skip instead of failing.
fn interpreter_or_skip(test: &str) -> Option<&'static str> {
    let name = if cfg!(windows) { "py" } else { "python3" };
    if mcp_writ::workload::resolve_command_path(name).is_err() {
        common::skip_e2e_test(&format!("{test}: {name} not on PATH"));
        return None;
    }
    Some(name)
}

/// `node` is a prerequisite like the python interpreter — absent it the
/// draft would simply lack pins, so skip instead of failing.
fn node_or_skip(test: &str) -> bool {
    if mcp_writ::workload::resolve_command_path("node").is_err() {
        common::skip_e2e_test(&format!("{test}: node not on PATH"));
        return false;
    }
    true
}

#[tokio::test]
async fn interpreted_entrypoint_hash_binds_and_tamper_fails() {
    let Some(interp) = interpreter_or_skip("interpreted") else {
        return;
    };
    let dir = make_test_dir("interp");
    // Per-test script copy so tampering does not touch the repo fixture.
    let script_src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/mcp_servers/scripted_stdio.py");
    let script = dir.path().join("server.py");
    std::fs::copy(&script_src, &script).expect("copy script fixture");
    restrict_script(&script);

    let argv: Vec<String> = if cfg!(windows) {
        vec![
            interp.to_string(),
            "-3".to_string(),
            script.to_string_lossy().into_owned(),
        ]
    } else {
        vec![interp.to_string(), script.to_string_lossy().into_owned()]
    };

    let (draft, _stderr) = generate_policy(&argv, &["--static-only"]).await;
    assert!(
        draft.contains("binary-hash \"sha256:"),
        "interpreted draft must pin the interpreter: {draft}"
    );
    assert!(
        draft.contains("entrypoint-hash \"sha256:"),
        "interpreted draft must pin the script: {draft}"
    );

    let policy = load_draft(dir.path(), &draft);
    let entry = hash_entry(&policy, mcp_writ::policy::HashType::Entrypoint);
    let canonical_script = std::fs::canonicalize(&script).expect("canonicalize script");
    let expected = mcp_writ::verifier::hash::hash_file(&canonical_script).expect("hash script");
    assert_eq!(
        entry.hash_value, expected,
        "emitted entrypoint-hash must equal the script's digest"
    );

    let policy_path = write_policy(dir.path(), &draft);
    if pinned_session_supported() {
        assert_handshake_ok(&policy_path, &argv).await;
    }

    if !native_verification_reachable() {
        return;
    }

    // Tamper with the script: verify_server_hashes catches the mismatch
    // before the process is even spawned. Retry briefly — Windows keeps a
    // just-exited child's files locked momentarily.
    let mut tampered = false;
    for _ in 0..(TIMEOUT_SECS * 20) {
        if std::fs::write(&script, "# tampered\n").is_ok() {
            tampered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(tampered, "tamper script");
    let (code, stderr) = spawn_and_wait(&policy_path, &argv).await;
    assert_eq!(
        code,
        Some(1),
        "tampered launch must exit 1, stderr: {stderr}"
    );
    assert!(
        stderr.contains("Supply chain verification failed"),
        "tampered launch must report supply-chain refusal: {stderr}"
    );
}

/// Windows share-mode pinning end to end: while a pinned session is
/// live, the entrypoint script cannot be overwritten, renamed, or
/// deleted — the OS itself refuses every replacement shape because the
/// guard holds the pin open without write/delete sharing. Python
/// closes the script after reading it, so the lockout can only come
/// from the held pin: that is the mechanism that makes a post-verify
/// replacement impossible rather than merely detected. The session is
/// unaffected by the attempts, and once it ends the file is mutable
/// again — proving the lockout is the session-held pin and not a
/// filesystem artifact.
#[cfg(windows)]
#[tokio::test]
async fn windows_share_pin_blocks_mid_session_replacement() {
    let Some(interp) = interpreter_or_skip("windows-share-pin") else {
        return;
    };
    let dir = make_test_dir("win_share_pin");
    let script_src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/mcp_servers/scripted_stdio.py");
    let script = dir.path().join("server.py");
    std::fs::copy(&script_src, &script).expect("copy script fixture");
    restrict_script(&script);

    let argv = vec![
        interp.to_string(),
        "-3".to_string(),
        script.to_string_lossy().into_owned(),
    ];
    let (draft, _stderr) = generate_policy(&argv, &["--static-only"]).await;
    assert!(
        draft.contains("entrypoint-hash \"sha256:"),
        "draft must pin the script: {draft}"
    );
    let policy_path = write_policy(dir.path(), &draft);
    let mut child = spawn_guard(&policy_path, &argv);

    // Drive the wire manually — unlike `drive_handshake` this keeps
    // both pipes so the session stays open across the tamper attempts.
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout).lines();
    // The response scan parses every candidate frame: the top-level
    // `id` literal must be exactly the request's — a substring probe
    // would accept `"id":1` inside `"id":11` or a string member — and
    // the result check follows `drive_handshake`: a top-level `result`
    // member proven by the parse, never a substring that a nested or
    // error-member field could satisfy. `id` is the raw JSON literal
    // (`1`, not `"\"id\":1"`).
    let round_trip =
        async |stdin: &mut tokio::process::ChildStdin,
               reader: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
               request: &str,
               id: &str,
               child: &mut tokio::process::Child| {
            stdin
                .write_all(format!("{request}\n").as_bytes())
                .await
                .expect("write request");
            stdin.flush().await.expect("flush request");
            loop {
                let Some(line) = reader.next_line().await.expect("read mcp-writ stdout") else {
                    panic!("EOF before id {id}: {}", early_eof_detail(child).await);
                };
                let Ok(json) = nojson::RawJson::parse(&line) else {
                    continue;
                };
                let response_id = json
                    .value()
                    .to_member("id")
                    .ok()
                    .and_then(|member| member.optional())
                    .map(|id_member| id_member.as_raw_str().to_string());
                if response_id.as_deref() == Some(id) {
                    assert!(
                        json.value()
                            .to_member("result")
                            .unwrap()
                            .optional()
                            .is_some(),
                        "expected a top-level result for id {id}: {line}"
                    );
                    return line;
                }
            }
        };
    timeout(Duration::from_secs(TIMEOUT_SECS), async {
        round_trip(&mut stdin, &mut reader, INITIALIZE, "1", &mut child).await;
        // The session is live and the pin is held: every replacement
        // shape must fail at the OS — overwrite, rename, delete.
        assert!(
            std::fs::write(&script, "# tampered\n").is_err(),
            "the held share pin must refuse an overwrite mid-session"
        );
        assert!(
            std::fs::rename(&script, dir.path().join("moved.py")).is_err(),
            "the held share pin must refuse a rename mid-session"
        );
        assert!(
            std::fs::remove_file(&script).is_err(),
            "the held share pin must refuse a delete mid-session"
        );
        // The blocked attempts disturbed nothing: a tools/list round
        // trip still completes through the pinned workload.
        round_trip(
            &mut stdin,
            &mut reader,
            concat!(
                "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}"
            ),
            "2",
            &mut child,
        )
        .await;
    })
    .await
    .expect("share-pin session drive timed out");

    // After client EOF the session teardown drops the pin — the same
    // write the pin refused a moment ago now succeeds.
    drop(stdin);
    wait_for_session_exit(child).await;
    let mut released = false;
    for _ in 0..(TIMEOUT_SECS * 20) {
        if std::fs::write(&script, "# mutable after session\n").is_ok() {
            released = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        released,
        "the script must be mutable once the session releases the pin"
    );
    // The mid-session rename/delete assertions only mean the pin
    // refused *delete sharing* if the very same operations succeed once
    // the pin is gone — otherwise any permanent filesystem condition
    // (an ACL, a read-only attribute) could have produced those errors
    // and the lockout would be unproven. Same control-experiment shape
    // as the write release above.
    let moved = dir.path().join("moved.py");
    std::fs::rename(&script, &moved)
        .expect("the script must rename once the session releases the pin");
    std::fs::remove_file(&moved).expect("the script must delete once the session releases the pin");
}

/// Finding-1's native Unix gate end to end: an interpreted payload
/// owned by the launcher's own uid sits inside every admitted
/// workload's replacement reach — they share that uid — so the launch
/// must be refused before spawn rather than merely detected after a
/// swap. The staged script in its user-owned temporary tree is exactly
/// that shape. The rest of this suite arms
/// `MCP_WRIT_ALLOW_REPLACEABLE_PATHS` because it exercises the pin
/// mechanism rather than placement; this leg deliberately drops the
/// waiver and spawns through the same native route, asserting the gate
/// itself fires in the wired product path. A uid-0 launcher is refused
/// for the stronger reason that ownership means nothing there — either
/// refusal message proves the fail-closed gate.
#[cfg(unix)]
#[tokio::test]
async fn unix_native_launch_refuses_replaceable_entrypoint() {
    // No `pinned_session_supported` gate here on purpose: the refusal
    // under test belongs to the pre-spawn reverify, which runs before the
    // launch joins a cgroup, so an unwritable hierarchy must not matter.
    // If the pipeline ever reorders that join ahead of verification, this
    // test failing is the signal. Only mechanism selection runs earlier.
    if !native_verification_reachable() {
        return;
    }
    let Some(interp) = interpreter_or_skip("unix-entrypoint-gate") else {
        return;
    };
    let dir = make_test_dir("unix_ep_gate");
    let script_src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/mcp_servers/scripted_stdio.py");
    let script = dir.path().join("server.py");
    std::fs::copy(&script_src, &script).expect("copy script fixture");
    restrict_script(&script);

    // cfg(unix): `interpreter_or_skip` resolves `python3` directly —
    // no py-launcher version flag the way Windows needs `-3`.
    let argv: Vec<String> = vec![interp.to_string(), script.to_string_lossy().into_owned()];
    let (draft, _stderr) = generate_policy(&argv, &["--static-only"]).await;
    assert!(
        draft.contains("entrypoint-hash \"sha256:"),
        "draft must pin the script: {draft}"
    );
    // The launch must die before spawn, so the Python runtime's `/proc`
    // baseline grant is outside this test's object. Keep it when the host
    // can authenticate its object lifetime — Linux 6.8+ supplies a unique
    // mount ID for the procfs root — but strip only that grant on older
    // kernels whose procfs exposes neither a birth time nor generation
    // evidence. Removing a grant never widens the sandbox.
    let proc_grant_can_be_approved = {
        let mut probe = mcp_writ::policy::Policy::default();
        probe.fs.read_only.push("/proc".into());
        mcp_writ::policy::authority::effective_hash_for_approval(&probe).is_ok()
    };
    let draft = if proc_grant_can_be_approved {
        draft
    } else {
        draft.replacen("        allow \"/proc\" mode=\"read\"\n", "", 1)
    };
    let policy_path = write_policy(dir.path(), &draft);

    let mut cmd = Command::new(mcp_writ());
    cmd.args([
        "run",
        "--transport",
        "stdio",
        "--policy",
        policy_path.to_str().expect("policy path utf-8"),
        "--audit-log",
        common::next_audit_log_path()
            .to_str()
            .expect("audit log path is utf-8"),
    ]);
    #[cfg(target_os = "linux")]
    cmd.args(["--linux-mechanism", "native"])
        .env_remove("MCP_WRIT_SKIP_SANDBOX");
    #[cfg(not(target_os = "linux"))]
    cmd.arg("--dry-run").env("MCP_WRIT_SKIP_SANDBOX", "1");
    cmd.arg("--");
    cmd.args(&argv);
    // Deliberately *no* MCP_WRIT_ALLOW_REPLACEABLE_PATHS: the gate under
    // test is what the waiver would switch off. Policy provenance is
    // satisfied the operator way instead — the staged copy in its
    // user-owned tree is exactly what the approval digest exists for —
    // so the launch reaches the entrypoint gate rather than dying at
    // the policy-source check first.
    let bound = mcp_writ::policy::loader::load_policy(&policy_path)
        .expect("load fixture policy")
        .bind_to_server(None)
        .expect("bind fixture policy");
    cmd.env(
        mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV,
        mcp_writ::policy::authority::effective_hash_for_approval(&bound)
            .expect("hash fixture policy"),
    );
    cmd.env_remove("MCP_WRIT_ALLOW_REPLACEABLE_PATHS");
    cmd.kill_on_drop(true);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = cmd.spawn().expect("failed to spawn mcp-writ binary");

    let out = timeout(Duration::from_secs(TIMEOUT_SECS), child.wait_with_output())
        .await
        .expect("gate-refused launch must exit promptly")
        .expect("wait on mcp-writ");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        !out.status.success(),
        "a user-controlled entrypoint must be refused on a native Unix launch: {stderr}"
    );
    assert!(
        stderr.contains("cannot prove that no admitted workload can replace entrypoint")
            || stderr.contains("runs the workload as uid 0"),
        "the refusal must come from the entrypoint immutability gate: {stderr}"
    );
}

/// The reported regression: a payload-bound `entrypoint-hash` must not
/// route the script through a snapshot spelling — Node realpaths the
/// entry point and resolves relative imports from its directory, so a
/// `/proc/self/fd/N` or staged-copy spelling kills the server before it
/// can answer `initialize`. The multi-file ESM fixture imports a
/// sibling module; only a real-path entrypoint launch can answer
/// `tools/list` with the sibling's tool. The sibling stays unpinned —
/// imports are outside the pin scope by design.
#[tokio::test]
async fn interpreted_entrypoint_hash_multifile_esm() {
    if !pinned_session_supported() {
        return;
    }
    if !node_or_skip("multifile-esm") {
        return;
    }
    let dir = make_test_dir("esm_multi");
    // Per-test copies so the pinned files sit in the test's own dir —
    // generate-policy hashes the real paths `run` will open.
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mcp_servers/esm_pkg");
    let index = dir.path().join("index.mjs");
    let tools = dir.path().join("tools.mjs");

    std::fs::copy(src.join("index.mjs"), &index).expect("copy index.mjs");
    restrict_script(&index);
    std::fs::copy(src.join("tools.mjs"), &tools).expect("copy tools.mjs");
    restrict_script(&tools);

    let argv = vec!["node".to_string(), index.to_string_lossy().into_owned()];
    let (draft, _stderr) = generate_policy(&argv, &["--static-only"]).await;
    assert!(
        draft.contains("binary-hash \"sha256:"),
        "esm draft must pin the node binary: {draft}"
    );
    assert!(
        draft.contains("entrypoint-hash \"sha256:"),
        "esm draft must pin the entry script: {draft}"
    );

    // Static discovery cannot see the sibling module's tool. The enforced
    // session needs the fixture's known tool in its published allowlist.
    #[cfg(target_os = "linux")]
    let draft = draft.replacen(
        "server \"auto-generated\" {",
        "server \"auto-generated\" {\n    tool \"echo_tool\"",
        1,
    );
    let policy_path = write_policy(dir.path(), &draft);
    let mut child = spawn_guard(&policy_path, &argv);
    let tools = drive_handshake(&mut child).await;
    assert!(
        tools.contains("echo_tool"),
        "sibling tool was absent from tools/list: {tools}"
    );
    wait_for_session_exit(child).await;
}

/// The same pinned launch on a single-file CJS server — the baseline
/// that must not regress: no imports, so any exec spelling could serve
/// it, but it still goes through the entrypoint pin's real-path launch.
#[tokio::test]
async fn interpreted_entrypoint_hash_single_file_cjs() {
    if !node_or_skip("single-file-cjs") {
        return;
    }
    let dir = make_test_dir("cjs_single");
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/mcp_servers/single_file.cjs");
    let script = dir.path().join("server.cjs");
    std::fs::copy(&src, &script).expect("copy server.cjs");
    restrict_script(&script);

    let argv = vec!["node".to_string(), script.to_string_lossy().into_owned()];
    let (draft, _stderr) = generate_policy(&argv, &["--static-only"]).await;
    assert!(
        draft.contains("entrypoint-hash \"sha256:"),
        "cjs draft must pin the entry script: {draft}"
    );

    let policy_path = write_policy(dir.path(), &draft);
    if pinned_session_supported() {
        assert_handshake_ok(&policy_path, &argv).await;
    }
}

#[tokio::test]
async fn module_and_inline_eval_emit_reason_not_fabricated_hash() {
    let Some(python0) = interpreter_or_skip("module/inline-eval") else {
        return;
    };
    let dir = make_test_dir("unbound");

    // `python -m <module>`: the module object cannot be bound from argv.
    let argv = vec![
        python0.to_string(),
        "-m".to_string(),
        "some_uninstalled_module_xyz".to_string(),
    ];
    let (draft, _stderr) = generate_policy(&argv, &["--static-only"]).await;
    assert!(
        draft.contains("// REVIEW: unbound-workload: entrypoint-hash not emitted"),
        "module launch must explain the missing pin: {draft}"
    );
    assert!(
        !draft.contains("entrypoint-hash \""),
        "module launch must not fabricate a hash: {draft}"
    );

    // `python -c '...'`: inline evaluation has no file to pin.
    let argv = vec![
        python0.to_string(),
        "-c".to_string(),
        "import sys".to_string(),
    ];
    let (draft, _stderr) = generate_policy(&argv, &["--static-only"]).await;
    assert!(
        draft.contains("// REVIEW: unbound-workload: entrypoint-hash not emitted"),
        "inline eval must explain the missing pin: {draft}"
    );
    assert!(
        !draft.contains("entrypoint-hash \""),
        "inline eval must not fabricate a hash: {draft}"
    );

    // When the interpreter itself resolved (binary-hash in the draft), `run`
    // on the inline-eval argv must refuse: inline eval is not hash-bindable.
    if draft.contains("binary-hash \"") && native_verification_reachable() {
        let policy_path = write_policy(dir.path(), &draft);
        let (code, stderr) = spawn_and_wait(&policy_path, &argv).await;
        assert_eq!(code, Some(1), "inline eval must be refused: {stderr}");
        assert!(
            stderr.contains("Supply chain verification failed"),
            "inline eval refusal must be a supply-chain failure: {stderr}"
        );
    }

    // Delegating launchers exec a command selected at run time: the draft
    // must record that the launcher pin does not bind the inner command,
    // instead of presenting the policy as fully bound.
    let argv = if cfg!(windows) {
        vec!["py".to_string(), "-3".to_string(), "server.py".to_string()]
    } else {
        vec![
            "env".to_string(),
            "FOO=1".to_string(),
            "python3".to_string(),
            "server.py".to_string(),
        ]
    };
    let (draft, _stderr) = generate_policy(&argv, &["--static-only"]).await;
    let launcher_note = if cfg!(windows) {
        "'py' selects the Python interpreter"
    } else {
        "delegating launcher 'env'"
    };
    assert!(
        draft.contains(launcher_note),
        "delegating launcher must flag the unbound selection: {draft}"
    );
}

fn member<'j>(v: nojson::RawJsonValue<'j, 'j>, key: &str) -> nojson::RawJsonValue<'j, 'j> {
    v.to_member(key)
        .unwrap_or_else(|_| panic!("member '{key}' must exist"))
        .required()
        .unwrap_or_else(|_| panic!("member '{key}' must exist"))
}

fn read_report(path: &Path) -> nojson::RawJson<'static> {
    let text = std::fs::read_to_string(path).expect("report file must exist");
    nojson::RawJson::parse(Box::leak(text.into_boxed_str())).expect("report must be valid JSON")
}

fn checks_of(pin: nojson::RawJsonValue<'_, '_>) -> Vec<String> {
    member(pin, "checks")
        .to_array()
        .unwrap()
        .map(|c| c.as_string_str().unwrap().to_string())
        .collect()
}

/// The launch report's `code_identity` records the actual scope and
/// timing of the hash pins — per pin `role` and which check points ran —
/// and what stays mutable.
#[tokio::test]
async fn report_records_code_identity_checkpoints() {
    if !pinned_session_supported() {
        return;
    }
    let Some(interp) = interpreter_or_skip("code-identity") else {
        return;
    };
    let dir = make_test_dir("identity");
    let script_src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/mcp_servers/scripted_stdio.py");
    let script = dir.path().join("server.py");
    std::fs::copy(&script_src, &script).expect("copy script fixture");
    restrict_script(&script);

    let argv: Vec<String> = if cfg!(windows) {
        vec![
            interp.to_string(),
            "-3".to_string(),
            script.to_string_lossy().into_owned(),
        ]
    } else {
        vec![interp.to_string(), script.to_string_lossy().into_owned()]
    };

    let (draft, _stderr) = generate_policy(&argv, &["--static-only"]).await;
    if !draft.contains("binary-hash \"") || !draft.contains("entrypoint-hash \"") {
        common::skip_e2e_test("code-identity: draft lacks both pins");
        return;
    }
    let policy_path = write_policy(dir.path(), &draft);
    let report_path = dir.path().join("launch-report.json");

    // A launch that reaches the session recorded every check point on
    // both pins — initial verification, binding, and the pre-spawn
    // re-verify each ran and passed.
    {
        let mut child = spawn_guard_report(&policy_path, &argv, &report_path);
        drive_handshake(&mut child).await;
        wait_for_session_exit(child).await;
    }
    let report = read_report(&report_path);
    let ci = member(report.value(), "code_identity");
    assert_eq!(
        member(ci, "kind").as_string_str().unwrap(),
        "interpreted_script"
    );
    assert!(
        member(ci, "resolved").to_unquoted_string_str().is_ok(),
        "resolved must be the (possibly escaped) executable path"
    );
    let pins: Vec<_> = member(ci, "pins").to_array().unwrap().collect();
    assert_eq!(pins.len(), 2, "binary + entrypoint pins: {pins:?}");
    let all_points = [
        "initial",
        "bind_path",
        "bind_content",
        "pre_spawn_path",
        "pre_spawn_content",
    ];
    for pin in &pins {
        let checks = checks_of(*pin);
        assert_eq!(
            checks,
            all_points.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            "pin {} must record all five check points",
            member(*pin, "type").as_string_str().unwrap()
        );
    }
    let roles: Vec<String> = pins
        .iter()
        .map(|p| member(*p, "role").as_string_str().unwrap().to_string())
        .collect();
    assert!(roles.contains(&"exec_image".to_string()), "{roles:?}");
    assert!(roles.contains(&"payload_file".to_string()), "{roles:?}");
    // The residual scope is stated, not hidden.
    assert!(member(ci, "pinned").to_array().unwrap().count() > 0);
    let mutable: Vec<String> = member(ci, "mutable")
        .to_array()
        .unwrap()
        .map(|m| m.as_string_str().unwrap().to_string())
        .collect();
    assert!(
        mutable
            .iter()
            .any(|m| m.contains("/proc/self/fd") || m.contains("share-mode")),
        "the pinned-object exec binding must be named: {mutable:?}"
    );

    // A tampered script fails at the initial verification — the failure
    // report still carries the record, and the failed pin shows only the
    // check points that actually passed.
    let mut tampered = false;
    for _ in 0..(TIMEOUT_SECS * 20) {
        if std::fs::write(&script, "# tampered\n").is_ok() {
            tampered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(tampered, "tamper script");
    let fail_report_path = dir.path().join("fail-report.json");
    let child = spawn_guard_report(&policy_path, &argv, &fail_report_path);
    let out = timeout(Duration::from_secs(TIMEOUT_SECS), child.wait_with_output())
        .await
        .expect("run must exit after supply-chain refusal")
        .expect("wait on mcp-writ");
    assert_eq!(out.status.code(), Some(1), "tampered launch must exit 1");
    let report = read_report(&fail_report_path);
    assert_eq!(
        member(member(report.value(), "result"), "status")
            .as_string_str()
            .unwrap(),
        "failed"
    );
    let ci = member(report.value(), "code_identity");
    let pins: Vec<_> = member(ci, "pins").to_array().unwrap().collect();
    let entrypoint = pins
        .iter()
        .find(|p| member(**p, "type").as_string_str().unwrap() == "entrypoint-hash")
        .expect("entrypoint pin must be present");
    assert!(
        !checks_of(*entrypoint).contains(&"pre_spawn_content".to_string()),
        "a pin that failed initial verification must not claim pre-spawn checks"
    );
}

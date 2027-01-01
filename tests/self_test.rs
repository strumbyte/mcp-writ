//! Policy self-test evidence and verdict classification.
//!
//! Linux: Warden OS-deny and Auditor policy errors are recorded independently.
//! JSON-RPC policy errors are never classified as `warden: pass`.

#[cfg(target_os = "linux")]
mod common;

use std::path::PathBuf;
use std::time::Duration;

#[cfg(not(target_os = "linux"))]
use mcp_writ::legislator::self_test::SpawnStatus;
use mcp_writ::legislator::self_test::{WardenVerdict, run_self_test};
#[cfg(target_os = "linux")]
use mcp_writ::policy::kdl_loader::parse_kdl_policy;

#[cfg(target_os = "linux")]
use mcp_writ::auditor::checker;
#[cfg(target_os = "linux")]
use mcp_writ::legislator::self_test::{build_tools_call, prepare_warden_probe_policy};
#[cfg(target_os = "linux")]
use std::path::Path;

fn fixture_open_path_py() -> Vec<String> {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mcp_servers/open_path.py");
    if cfg!(windows) {
        vec![
            "py".to_string(),
            "-3".to_string(),
            path.to_string_lossy().into_owned(),
        ]
    } else {
        vec!["python3".to_string(), path.to_string_lossy().into_owned()]
    }
}

#[cfg(target_os = "linux")]
fn compile_open_path_server() -> Option<PathBuf> {
    match common::compiled_open_path_fixture_detailed() {
        Ok(fixture) => Some(fixture.path),
        Err(e) if e.is_compile_failure() => panic!("{e}"),
        Err(_) => None,
    }
}

fn warden_probe_kdl() -> &'static str {
    r##"
policy version=1
defaults {
    filesystem {
        secret-overlay #false
        allow "/workspace/**" mode="read"
    }
    syscalls {
        allow "read" "write" "openat" "execve" "exit_group" "mmap" "brk" "close"
    }
}
logging level="info" fail_closed=#false
server "auto-generated" {
    tool "read_file" args_schema="{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"]}"
    tool "evil" deny=#true
}
"##
}

/// PR-06: the same probe policy declared at `version=3` — a v3 draft
/// must drive an enforced run the same way (Warden spawn starts, the
/// verdict ladder is unchanged).
fn warden_probe_kdl_v3() -> &'static str {
    r##"
policy version=3
defaults {
    filesystem {
        secret-overlay #false
        allow "/workspace/**" mode="read"
    }
    syscalls {
        allow "read" "write" "openat" "execve" "exit_group" "mmap" "brk" "close"
    }
}
logging level="info" fail_closed=#false
server "auto-generated" {
    tool "read_file" args_schema="{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"]}"
    tool "evil" deny=#true
}
"##
}

#[cfg(not(target_os = "linux"))]
#[tokio::test]
async fn non_linux_marks_warden_skipped() {
    let report = run_self_test(
        warden_probe_kdl(),
        &fixture_open_path_py(),
        Duration::from_secs(8),
    )
    .await
    .expect("self-test should parse");
    let stderr = report.format_stderr();
    match report.warden {
        WardenVerdict::Skipped => {
            assert_eq!(
                report.spawn,
                SpawnStatus::Started,
                "skipped requires spawn started: {stderr}"
            );
            assert!(stderr.contains("warden: skipped"), "{stderr}");
            assert!(stderr.contains("spawn: started"), "{stderr}");
        }
        WardenVerdict::Inconclusive => {
            assert_ne!(
                report.spawn,
                SpawnStatus::Started,
                "spawn that never started should be inconclusive: {stderr}"
            );
            match report.spawn {
                SpawnStatus::Failed => {
                    assert!(stderr.contains("spawn: failed"), "{stderr}");
                    assert!(stderr.contains("server spawn failed"), "{stderr}");
                }
                SpawnStatus::NotAttempted => {
                    assert!(stderr.contains("spawn: not attempted"), "{stderr}");
                    assert!(!stderr.contains("server spawn failed"), "{stderr}");
                }
                SpawnStatus::Started => unreachable!(),
            }
        }
        other => panic!(
            "expected skipped or spawn-fail inconclusive, got {}: {stderr}",
            other.as_str()
        ),
    }
    assert!(!stderr.contains("warden: pass"), "{stderr}");
    assert!(
        stderr.contains("spawn:"),
        "report must record spawn vs skip: {stderr}"
    );
}

#[cfg(not(target_os = "linux"))]
#[tokio::test]
async fn v3_policy_self_test_still_spawns() {
    // A `policy version=3` draft launches an enforced run: the spawn
    // starts (or records why it could not), and the verdict ladder is
    // unchanged — never a parse-level refusal of the v3 draft itself.
    let report = run_self_test(
        warden_probe_kdl_v3(),
        &fixture_open_path_py(),
        Duration::from_secs(8),
    )
    .await
    .expect("v3 policy must parse");
    let stderr = report.format_stderr();
    match report.warden {
        WardenVerdict::Skipped => {
            assert_eq!(
                report.spawn,
                SpawnStatus::Started,
                "skipped requires spawn started: {stderr}"
            );
        }
        WardenVerdict::Inconclusive => {
            assert_ne!(
                report.spawn,
                SpawnStatus::Started,
                "spawn that never started should be inconclusive: {stderr}"
            );
        }
        other => panic!(
            "expected skipped or inconclusive, got {}: {stderr}",
            other.as_str()
        ),
    }
    assert!(
        stderr.contains("spawn:"),
        "the report records the v3 policy's spawn state: {stderr}"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn v3_policy_self_test_still_spawns() {
    if !common::native_boundary_or_skip() {
        return;
    }
    let command = compile_open_path_server()
        .map(|bin| vec![bin.to_string_lossy().into_owned()])
        .unwrap_or_else(fixture_open_path_py);
    let report = run_self_test(warden_probe_kdl_v3(), &command, Duration::from_secs(8))
        .await
        .expect("v3 policy must parse");
    let stderr = report.format_stderr();
    assert_eq!(
        report.spawn,
        mcp_writ::legislator::self_test::SpawnStatus::Started,
        "a v3 draft must drive the enforced run: {stderr}"
    );
    assert_ne!(
        report.warden,
        WardenVerdict::Fail,
        "child must not serve /etc/passwd: {stderr}"
    );
}

/// The tools of a version 4 draft run in separate processes. The self-test
/// starts one, and must come to the same answers.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_version_4_draft_can_be_self_tested() {
    if !common::native_boundary_or_skip() {
        return;
    }
    let Some(server) = compile_open_path_server() else {
        common::skip_e2e_test("the open-path fixture could not be built");
        return;
    };
    let command = [server.to_string_lossy().into_owned()];
    let draft = r##"
policy version=4
runtime {
    filesystem {
        secret-overlay #true
        allow "/usr/**" mode="exec"
    }
}
defaults {
    syscalls {
        allow "read" "write" "openat" "execve" "exit_group" "mmap" "brk" "close"
    }
}
logging level="info" fail_closed=#false
server "auto-generated" {
    workers "split"
    tool "read_file" args_schema="{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"]}"
    tool "run_command" side_effect="execute" { process { allow } }
    tool "evil" deny=#true
}
"##;
    let report = run_self_test(draft, &command, Duration::from_secs(8))
        .await
        .expect("a version 4 draft must be accepted");
    let stderr = report.format_stderr();
    assert_eq!(
        report.auditor,
        mcp_writ::legislator::self_test::AuditorVerdict::Pass,
        "{stderr}"
    );
    for name in ["secret-path", "runtime-path"] {
        assert!(
            report
                .auditor_probes
                .iter()
                .any(|p| p.name == name && p.passed),
            "{name}: {stderr}"
        );
    }
    assert_eq!(report.warden, WardenVerdict::Pass, "{stderr}");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_auditor_and_warden_are_independent() {
    let command = compile_open_path_server()
        .map(|bin| vec![bin.to_string_lossy().into_owned()])
        .unwrap_or_else(fixture_open_path_py);

    // Closed the way the generator closes a draft: `read_file` does not take
    // the grants in `defaults` as its own.
    let draft = warden_probe_kdl().replace(
        "server \"auto-generated\" {",
        "server \"auto-generated\" {\n    server-defaults { filesystem { allow none=#true; } }",
    );
    let report = run_self_test(&draft, &command, Duration::from_secs(8))
        .await
        .expect("self-test should parse");

    let stderr = report.format_stderr();
    assert_eq!(
        report.auditor,
        mcp_writ::legislator::self_test::AuditorVerdict::Pass,
        "{stderr}"
    );
    assert!(
        report
            .auditor_probes
            .iter()
            .any(|p| p.name == "deny-tool" && p.passed && p.detail.contains("checker")),
        "auditor pass must be labeled as checker, not live proxy: {stderr}"
    );
    assert!(
        !stderr.lines().next().unwrap_or("").contains("warden"),
        "auditor line must not mention warden: {stderr}"
    );

    assert_ne!(
        report.warden,
        WardenVerdict::Fail,
        "child must not serve /etc/passwd: {stderr}"
    );
    assert!(
        matches!(
            report.warden,
            WardenVerdict::Pass | WardenVerdict::Inconclusive
        ),
        "Warden must be recorded independently (pass=OS deny seen, inconclusive=JSON-RPC only), got {}: {stderr}",
        report.warden.as_str()
    );
    assert!(
        stderr.contains("warden: pass") || stderr.contains("warden: inconclusive"),
        "{stderr}"
    );
    assert!(
        stderr.contains("probe-policy:") || stderr.contains("diagnostic overlay"),
        "report must distinguish the overlay policy: {stderr}"
    );
}

/// Where the sandbox can run, the OS deny must be seen. The tests above accept
/// `inconclusive`, so a self-test that never gets that far would pass them.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_warden_observes_the_os_deny() {
    if !common::native_boundary_or_skip() {
        return;
    }
    let Some(server) = compile_open_path_server() else {
        common::skip_e2e_test("the open-path fixture could not be built");
        return;
    };
    let command = [server.to_string_lossy().into_owned()];
    let report = run_self_test(warden_probe_kdl(), &command, Duration::from_secs(8))
        .await
        .expect("self-test should parse");
    let stderr = report.format_stderr();
    assert_eq!(report.warden, WardenVerdict::Pass, "{stderr}");
    assert!(stderr.contains("warden: pass"), "{stderr}");
}

#[cfg(target_os = "linux")]
#[test]
fn inherited_tool_fs_would_steal_warden_probe() {
    let loaded = parse_kdl_policy(warden_probe_kdl()).unwrap();
    let line = build_tools_call(1, "read_file", r#"{"path":"/etc/passwd"}"#);
    assert!(
        checker::check_request(&line, &loaded).is_err(),
        "defaults.filesystem inheritance must deny /etc/passwd at Auditor"
    );

    let prepared = prepare_warden_probe_policy(
        &loaded,
        Path::new("/tmp/mcp-writ-self-test-e2e"),
        &["echo".into()],
    );
    assert!(prepared.tools.iter().all(|t| t.fs.is_none()));
    assert!(checker::check_request(&line, &prepared).is_ok());
}

/// `--binary` says nothing about a server that is a script.
#[test]
fn binary_option_is_reported_when_the_server_is_a_script() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("server.py");
    std::fs::write(&script, "print('hello')\n").unwrap();
    let missing = dir.path().join("missing-binary");
    let stderr = |options: &[&std::ffi::OsStr]| {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_mcp-writ"))
            .arg("generate-policy")
            .args(options)
            .args(["--", "python3"])
            .arg(&script)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(output.status.success(), "{stderr}");
        stderr
    };
    let with_missing = stderr(&["--binary".as_ref(), missing.as_os_str()]);
    assert!(
        with_missing.contains("WARNING: --binary") && with_missing.contains("(no such file)"),
        "{with_missing}"
    );
    let with_other = stderr(&["--binary".as_ref(), script.as_os_str()]);
    assert!(
        with_other.contains("was not analyzed") && !with_other.contains("(no such file)"),
        "{with_other}"
    );
    assert!(!stderr(&[]).contains("--binary"));
}

/// An interrupted discovery cannot remove its private directory; the next one
/// does.
#[cfg(unix)]
#[test]
fn an_interrupted_discovery_leaves_nothing_for_good() {
    let temp = tempfile::tempdir().unwrap();
    let discover = |server: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_mcp-writ"))
            .args(["generate-policy", "--live-discovery", "--"])
            .args(server)
            .env("TMPDIR", temp.path())
            .env("MCP_WRIT_SKIP_SANDBOX", "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap()
    };
    let left = || -> Vec<PathBuf> {
        std::fs::read_dir(temp.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect()
    };

    let mut interrupted = discover(&["sleep", "20"]);
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while left().is_empty() {
        assert!(std::time::Instant::now() < deadline, "no discovery started");
        std::thread::sleep(Duration::from_millis(20));
    }
    interrupted.kill().unwrap();
    interrupted.wait().unwrap();
    assert_eq!(left().len(), 1, "a killed process removes nothing");

    discover(&["true"]).wait().unwrap();
    assert_eq!(left(), Vec::<PathBuf>::new());
}

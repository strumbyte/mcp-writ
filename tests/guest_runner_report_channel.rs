//! Regression coverage for the in-guest runner's report-channel guard:
//! a workload write grant that reaches the dedicated report mount must
//! stop the launch before the workload exists.

use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// The runner hashes its own image before anything else. A debug build
/// is over 100 MiB and hashes unoptimized, which takes several seconds
/// per runner and longer while other tests share the machine.
const RUNNER_TIMEOUT: Duration = Duration::from_secs(120);

/// Panics when the runner outlives the limit, so a slow host is not
/// reported as a missing refusal.
fn wait_for_runner(mut child: std::process::Child) -> Output {
    let deadline = Instant::now() + RUNNER_TIMEOUT;
    loop {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let output = child.wait_with_output().unwrap();
            panic!("the runner did not exit within {RUNNER_TIMEOUT:?}: {output:?}");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn policy_path_spelling(path: &std::path::Path) -> String {
    // KDL escapes Windows backslashes; forward slashes are accepted by the
    // Windows path parser and keep the fixture readable on every host.
    path.to_string_lossy().replace('\\', "/")
}

enum WriteGrantConflictTarget {
    Report,
    Audit,
}

fn run_write_grant_conflict(
    target: WriteGrantConflictTarget,
) -> (tempfile::TempDir, uuid::Uuid, Output) {
    let fixture = tempfile::tempdir().unwrap();
    let report_dir = fixture.path().join("report");
    let audit_dir = fixture.path().join("audit");
    std::fs::create_dir(&report_dir).unwrap();
    std::fs::create_dir(&audit_dir).unwrap();
    let grant_dir = match target {
        WriteGrantConflictTarget::Report => &report_dir,
        WriteGrantConflictTarget::Audit => &audit_dir,
    };
    let grant = policy_path_spelling(grant_dir);
    let policy_path = fixture.path().join("policy.kdl");
    std::fs::write(
        &policy_path,
        format!(
            "policy version=1\n\ndefaults {{\n    filesystem {{\n        allow \"{grant}/**\" mode=\"write\"\n    }}\n}}\n"
        ),
    )
    .unwrap();

    let launch_id = uuid::Uuid::now_v7();
    let runner_path = env!("CARGO_BIN_EXE_mcp-secure-runner");
    std::fs::write(
        mcp_writ::guest_report::report_key_path(&report_dir),
        "0707070707070707070707070707070707070707070707070707070707070707",
    )
    .unwrap();
    let child = Command::new(runner_path)
        .env("MCP_WRIT_POLICY_PATH", &policy_path)
        .env("MCP_WRIT_LAUNCH_ID", launch_id.to_string())
        .env("MCP_WRIT_REPORT_OUT", &report_dir)
        .env("MCP_WRIT_AUDIT_DIR", &audit_dir)
        // The conflict gate runs before command validation; a deliberately
        // nonexistent command proves the refusal does not depend on spawning
        // any workload bytes.
        .env("MCP_ORIG_ENTRYPOINT", "mcp-writ-nonexistent-workload")
        .env("MCP_ORIG_CMD", "")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let output = wait_for_runner(child);
    (fixture, launch_id, output)
}

fn assert_write_grant_conflict_evidence(
    fixture: &tempfile::TempDir,
    launch_id: uuid::Uuid,
    output: &Output,
    expected_detail: &str,
) {
    let report_dir = fixture.path().join("report");
    let audit_dir = fixture.path().join("audit");
    assert!(
        !mcp_writ::guest_report::report_key_path(&report_dir).exists(),
        "the runner must consume the one-shot report key before any workload exists"
    );
    assert!(
        !output.status.success(),
        "the conflicting launch must fail: {output:?}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(expected_detail),
        "stderr must name the write-grant conflict: {stderr}"
    );
    let report = std::fs::read_to_string(report_dir.join("report.json"))
        .expect("the early failure report must be published");
    assert!(
        report.contains(expected_detail),
        "the guest report must carry the refusal detail: {report}"
    );
    let key = mcp_writ::guest_report::parse_report_key_hex(
        "0707070707070707070707070707070707070707070707070707070707070707",
    )
    .unwrap();
    let runner_path = env!("CARGO_BIN_EXE_mcp-secure-runner");
    let runner_bytes = std::fs::read(runner_path).expect("runner bytes must be readable");
    let runner_digest = mcp_writ::container::common::sha256_hex(&runner_bytes);
    let expected = mcp_writ::guest_report::this_runner_identity(&runner_digest);
    mcp_writ::guest_report::validate_signed_guest_report_text(&report, launch_id, &expected, &key)
        .expect("the early failure report must authenticate and match the executing runner");

    let live_audit = audit_dir.join("audit.jsonl");
    let snapshot = mcp_writ::guest_report::guest_audit_snapshot_path(&report_dir);
    assert_eq!(
        std::fs::read(&snapshot).expect("audit snapshot must be published"),
        std::fs::read(&live_audit).expect("live audit must exist"),
        "the snapshot must carry the closed audit stream's bytes"
    );
    mcp_writ::container::guest_audit::validate_guest_audit_report_file(
        &snapshot,
        &report,
        mcp_writ::container::guest_audit::GuestAuditLogScope::DedicatedLaunch,
    )
    .expect("the audit snapshot must validate against the early failure report");
}

#[test]
fn runner_refuses_write_grant_covering_guest_report_channel() {
    let (fixture, launch_id, output) = run_write_grant_conflict(WriteGrantConflictTarget::Report);
    assert_write_grant_conflict_evidence(
        &fixture,
        launch_id,
        &output,
        "guest report channel conflicts with workload write grants",
    );
}

#[test]
fn runner_refuses_write_grant_covering_audit_sink() {
    let (fixture, launch_id, output) = run_write_grant_conflict(WriteGrantConflictTarget::Audit);
    assert_write_grant_conflict_evidence(
        &fixture,
        launch_id,
        &output,
        "audit log sink conflicts with workload write grants",
    );
}

#[test]
fn runner_publishes_audit_snapshot_for_an_early_abort() {
    let fixture = tempfile::tempdir().unwrap();
    let report_dir = fixture.path().join("report");
    let audit_dir = fixture.path().join("audit");
    std::fs::create_dir(&report_dir).unwrap();
    std::fs::create_dir(&audit_dir).unwrap();
    let policy_path = fixture.path().join("policy.kdl");
    std::fs::write(&policy_path, "this is not valid policy kdl ???").unwrap();

    let launch_id = uuid::Uuid::now_v7();
    let runner_path = env!("CARGO_BIN_EXE_mcp-secure-runner");
    std::fs::write(
        mcp_writ::guest_report::report_key_path(&report_dir),
        "0707070707070707070707070707070707070707070707070707070707070707",
    )
    .unwrap();
    let child = Command::new(runner_path)
        .env("MCP_WRIT_POLICY_PATH", &policy_path)
        .env("MCP_WRIT_LAUNCH_ID", launch_id.to_string())
        .env("MCP_WRIT_REPORT_OUT", &report_dir)
        .env("MCP_WRIT_AUDIT_DIR", &audit_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let output = wait_for_runner(child);

    assert!(
        !output.status.success(),
        "the invalid policy must fail the launch: {output:?}"
    );
    let live_audit = audit_dir.join("audit.jsonl");
    let snapshot = mcp_writ::guest_report::guest_audit_snapshot_path(&report_dir);
    assert_eq!(
        std::fs::read(&snapshot).expect("audit snapshot must be published"),
        std::fs::read(&live_audit).expect("live audit must exist"),
        "the snapshot must carry the closed audit stream's bytes"
    );

    let report = std::fs::read_to_string(report_dir.join("report.json"))
        .expect("the early failure report must be published");
    let key = mcp_writ::guest_report::parse_report_key_hex(
        "0707070707070707070707070707070707070707070707070707070707070707",
    )
    .unwrap();
    let runner_bytes = std::fs::read(runner_path).expect("runner bytes must be readable");
    let runner_digest = mcp_writ::container::common::sha256_hex(&runner_bytes);
    let expected = mcp_writ::guest_report::this_runner_identity(&runner_digest);
    mcp_writ::guest_report::validate_signed_guest_report_text(&report, launch_id, &expected, &key)
        .expect("the early failure report must authenticate");
    mcp_writ::container::guest_audit::validate_guest_audit_report_file(
        &snapshot,
        &report,
        mcp_writ::container::guest_audit::GuestAuditLogScope::DedicatedLaunch,
    )
    .expect("the audit snapshot must validate against the early failure report");
}

#[test]
fn runner_rejects_report_key_supplied_only_through_the_environment() {
    let fixture = tempfile::tempdir().unwrap();
    let report_dir = fixture.path().join("report");
    std::fs::create_dir(&report_dir).unwrap();

    let runner_path = env!("CARGO_BIN_EXE_mcp-secure-runner");
    let child = Command::new(runner_path)
        .env("MCP_WRIT_REPORT_OUT", &report_dir)
        .env(
            "MCP_WRIT_REPORT_KEY",
            "0707070707070707070707070707070707070707070707070707070707070707",
        )
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let output = wait_for_runner(child);

    assert!(
        !output.status.success(),
        "an environment-only report key must fail closed: {output:?}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("requires a consumable report.key file"),
        "stderr must name the missing one-shot key file: {stderr}"
    );
    assert!(
        !report_dir.join("report.json").exists(),
        "an unauthenticated failure report must not be written"
    );
}

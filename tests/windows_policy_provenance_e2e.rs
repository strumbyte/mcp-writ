//! Windows regression coverage for cross-session policy provenance.
//! AppContainer still carries the launching user's SID, so a file owned
//! by that user can be workload-planted even when the workload itself is
//! containerized. Native `run` must require administrator-controlled
//! provenance or the exact reviewed effective digest.

#![cfg(windows)]

use std::path::Path;
use std::process::Command;

mod common;

fn write_policy(dir: &Path) -> std::path::PathBuf {
    let path = dir.join("planted-policy.kdl");
    std::fs::write(
        &path,
        "policy version=1\nlogging level=\"info\" fail_closed=#false\n",
    )
    .expect("write planted policy");
    path
}

fn provenance_scrubbed_command(policy: &Path) -> Command {
    let mut cmd = Command::new(common::mcp_writ_bin());
    cmd.args(["run", "--dry-run", "--policy"])
        .arg(policy)
        .env_remove(mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV)
        .env_remove("MCP_WRIT_ALLOW_REPLACEABLE_PATHS")
        .env_remove("MCP_WRIT_ENV");
    cmd
}

fn python_write_sentinel_args(sentinel: &Path) -> Vec<String> {
    let mut argv = common::python3_script_argv("tests/fixtures/echo_stdio.py");
    argv.pop();
    argv.extend([
        "-c".to_string(),
        "import sys; open(sys.argv[1], 'w').write('x')".to_string(),
        sentinel.to_string_lossy().into_owned(),
    ]);
    argv
}

/// Read the operator-copyable approval digest through the documented
/// review surface rather than recomputing it inside the test.
fn resolve_approval_hash(policy: &Path) -> String {
    let output = Command::new(common::mcp_writ_bin())
        .args(["policy", "resolve", "--policy"])
        .arg(policy)
        .args(["--format", "json"])
        .env_remove("MCP_WRIT_ENV")
        .output()
        .expect("run policy resolve");
    assert!(
        output.status.success(),
        "policy resolve must succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("resolve output utf-8");
    let json = nojson::RawJson::parse(&stdout).expect("resolve output is JSON");
    let policy_member = json
        .value()
        .to_member("policy")
        .expect("policy member must exist")
        .required()
        .expect("policy member must exist");
    policy_member
        .to_member("hash")
        .expect("hash member must exist")
        .required()
        .expect("hash member must exist")
        .as_string_str()
        .expect("approval-grade policy hash must be present")
        .to_owned()
}

/// Simulates the second half of the Windows cross-session attack: a
/// file owned by the launching user is exactly what an AppContainer
/// workload can produce, because object ownership does not become the
/// package SID. It must not become launch authority by default.
#[test]
fn same_user_planted_policy_is_refused_before_spawn() {
    let Some(dir) = common::restricted_tempdir() else {
        common::skip_e2e_test("no write-restricted root for policy fixture");
        return;
    };
    let policy = write_policy(dir.path());
    let sentinel = dir.path().join("workload-ran");

    let output = provenance_scrubbed_command(&policy)
        .arg("--")
        .args(python_write_sentinel_args(&sentinel))
        .output()
        .expect("run mcp-writ");

    assert!(
        !output.status.success(),
        "same-user planted policy unexpectedly launched: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cannot prove operator provenance"),
        "refusal must name the provenance failure, got: {stderr}"
    );
    assert!(
        !sentinel.exists(),
        "the workload ran before the provenance refusal"
    );
}

/// The independent approval path on Windows: exact reviewed effective
/// content is operator input even when its file is user-owned, because
/// the trust decision is the digest rather than the indistinguishable
/// ownership class.
#[test]
fn operator_approved_effective_digest_allows_project_local_policy() {
    let python_available = Command::new("py")
        .args(["-3", "-I", "-S", "-c", "pass"])
        .output()
        .is_ok_and(|output| output.status.success());
    if !python_available {
        common::skip_e2e_test("Windows Python 3 runtime unavailable");
        return;
    }
    let Some(dir) = common::restricted_tempdir() else {
        common::skip_e2e_test("no write-restricted root for policy fixture");
        return;
    };
    let policy = write_policy(dir.path());
    let sentinel = dir.path().join("approved-workload-ran");
    let digest = resolve_approval_hash(&policy);

    let output = provenance_scrubbed_command(&policy)
        .env(
            mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV,
            digest,
        )
        .arg("--")
        .args(python_write_sentinel_args(&sentinel))
        .output()
        .expect("run mcp-writ");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        sentinel.exists(),
        "the approved launch never ran its workload; status={:?}, stderr={stderr}",
        output.status
    );
    assert!(
        !stderr.contains("cannot prove operator provenance"),
        "the exact approved digest must pass authority evaluation: {stderr}"
    );
}

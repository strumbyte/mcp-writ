//! End-to-end authority coverage for the real `dns-gate` command: the
//! resolver enforces a file-backed policy without spawning the workload,
//! so host-side authority must be proven after server binding and before
//! the listener starts.

use std::path::Path;
use std::process::Command;

mod common;

fn write_policy(dir: &Path) -> std::path::PathBuf {
    let path = dir.join("dns-policy.kdl");
    std::fs::write(
        &path,
        "policy version=1\nlogging level=\"info\" fail_closed=#false\n",
    )
    .expect("write dns-gate policy");
    path
}

fn resolver_approval_hash(policy: &Path) -> String {
    let loaded = mcp_writ::policy::loader::load_policy_or_default_for_resolver(Some(policy))
        .expect("load resolver policy");
    let bound = loaded.bind_to_server(None).expect("bind resolver policy");
    mcp_writ::policy::authority::effective_hash_for_approval(&bound)
        .expect("resolver approval hash")
}

fn dns_gate_command(policy: &Path, listen: &str) -> Command {
    let mut cmd = Command::new(common::mcp_writ_bin());
    cmd.args(["dns-gate", "--policy"])
        .arg(policy)
        .args(["--upstream", "127.0.0.1:53", "--listen", listen])
        .env_remove(mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV)
        .env_remove("MCP_WRIT_ALLOW_REPLACEABLE_PATHS")
        .env_remove("MCP_WRIT_ENV");
    cmd
}

/// Collect the child's output with a lifetime bound: when authority
/// evaluation is misjudged the resolver would otherwise bind its
/// ephemeral port and serve forever, and a plain `output()` waits
/// indefinitely — turning a negative-test regression into a hung job
/// rather than a failed assertion. The child is killed at the deadline
/// and the test fails with whatever it emitted.
fn output_bounded(cmd: &mut Command) -> std::process::Output {
    const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);
    let mut child = cmd
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn dns-gate");
    let deadline = std::time::Instant::now() + TIMEOUT;
    loop {
        if child.try_wait().expect("poll dns-gate").is_some() {
            return child.wait_with_output().expect("collect dns-gate output");
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let output = child
                .wait_with_output()
                .expect("collect killed dns-gate output");
            panic!(
                "dns-gate did not exit within {TIMEOUT:?} — it may have reached \
                 the serve loop; killed. stderr so far: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

/// A user-owned file is precisely what an earlier same-user sandboxed
/// workload could have planted. The resolver does not execute that
/// workload itself, but it still must not mint those bytes into
/// name-layer enforcement authority without provenance or a digest.
/// Under root the negative shape cannot exist: every fixture the test
/// creates is root-owned in a root-controlled chain, which *is* the
/// legitimate provenance shape for a host-side component — so the
/// refusal premise is exercised only by non-root runs.
#[test]
fn user_owned_policy_without_authority_is_refused_before_listen() {
    if mcp_writ::fspriv::running_as_root() {
        common::skip_e2e_test(
            "root-created fixtures are operator-controlled, so the planting shape cannot exist",
        );
        return;
    }
    let Some(dir) = common::restricted_tempdir() else {
        common::skip_e2e_test("no write-restricted root for policy fixture");
        return;
    };
    let policy = write_policy(dir.path());

    let output = output_bounded(&mut dns_gate_command(&policy, "127.0.0.1:0"));

    assert!(
        !output.status.success(),
        "user-owned policy unexpectedly started dns-gate: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cannot prove operator provenance"),
        "refusal must name the provenance failure, got: {stderr}"
    );
    assert!(
        !stderr.contains("dns gate failed"),
        "the listener stage must not be reached: {stderr}"
    );
}

/// The approval variable is a specific operator decision once present:
/// a different effective digest must fail closed for dns-gate rather
/// than being ignored because the resolver has no workload uid.
#[test]
fn mismatched_approval_digest_is_refused_before_listen() {
    let Some(dir) = common::restricted_tempdir() else {
        common::skip_e2e_test("no write-restricted root for policy fixture");
        return;
    };
    let policy = write_policy(dir.path());

    let output = output_bounded(dns_gate_command(&policy, "127.0.0.1:0").env(
        mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV,
        format!("sha256:{}", "0".repeat(64)),
    ));

    assert!(
        !output.status.success(),
        "mismatched approval unexpectedly started dns-gate: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("does not match"),
        "refusal must name the digest mismatch, got: {stderr}"
    );
    assert!(
        !stderr.contains("dns gate failed"),
        "the listener stage must not be reached: {stderr}"
    );
}

/// With the exact effective digest, the same user-owned bytes are valid
/// operator input. Keep the UDP port occupied so the service exits at
/// the bind step: reaching that error proves authority evaluation passed
/// without depending on external DNS or leaving a resolver running.
#[test]
fn approved_effective_digest_allows_dns_gate_to_reach_listen() {
    let Some(dir) = common::restricted_tempdir() else {
        common::skip_e2e_test("no write-restricted root for policy fixture");
        return;
    };
    let policy = write_policy(dir.path());
    let digest = resolver_approval_hash(&policy);
    let occupied = std::net::UdpSocket::bind("127.0.0.1:0").expect("reserve UDP test port");
    let listen = occupied.local_addr().expect("occupied port").to_string();

    let output = output_bounded(dns_gate_command(&policy, &listen).env(
        mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV,
        digest,
    ));
    drop(occupied);

    assert!(
        !output.status.success(),
        "the deliberately occupied test port must not serve: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("dns gate failed"),
        "approved authority should reach the listener bind, got: {stderr}"
    );
    assert!(
        !stderr.contains("cannot prove operator provenance") && !stderr.contains("does not match"),
        "authority must not be the failure once the exact digest is approved: {stderr}"
    );
}

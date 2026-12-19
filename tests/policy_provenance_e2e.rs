//! Unix regression coverage for cross-session policy provenance: a
//! same-uid workload can create an owner-owned file inside a write grant,
//! so native `run` must not treat that ownership class as operator input.

#![cfg(unix)]

use std::path::Path;
use std::process::Command;

mod common;

fn write_planted_policy(dir: &Path) -> std::path::PathBuf {
    let path = dir.join("planted-policy.kdl");
    std::fs::write(
        &path,
        "policy version=1\nlogging level=\"info\" fail_closed=#false\n",
    )
    .expect("write planted policy");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
        .expect("planted policy mode");
    path
}

fn provenance_scrubbed_command(policy: &Path, audit: &Path, dry_run: bool) -> Command {
    let mut cmd = Command::new(common::mcp_writ_bin());
    cmd.arg("run");
    if dry_run {
        cmd.arg("--dry-run");
    }
    cmd.args([
        "--policy",
        policy.to_str().expect("policy path utf-8"),
        "--audit-log",
        audit.to_str().expect("audit path utf-8"),
    ])
    .env_remove(mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV)
    .env_remove("MCP_WRIT_ALLOW_REPLACEABLE_PATHS")
    .env_remove("MCP_WRIT_ENV");
    cmd
}

fn shell_quote(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', "'\\''"))
}

/// Read the operator-copyable approval digest through the documented
/// review surface rather than recomputing it inside the test.
fn resolve_approval_hash(policy: &Path) -> String {
    let output = Command::new(common::mcp_writ_bin())
        .args([
            "policy",
            "resolve",
            "--policy",
            policy.to_str().expect("policy path utf-8"),
            "--format",
            "json",
        ])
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

/// Simulates the second half of the cross-session attack without needing a
/// first sandboxed workload: the file owner, mode, and placement are exactly
/// what that workload could have produced. The launch must stop before the
/// command runs — even in dry-run, where process execution is intentional.
#[test]
fn same_owner_planted_policy_is_refused_before_spawn() {
    let Some(dir) = common::restricted_tempdir() else {
        common::skip_e2e_test("no write-restricted root for policy fixture");
        return;
    };
    let policy = write_planted_policy(dir.path());
    let audit = dir.path().join("audit.jsonl");
    let sentinel = dir.path().join("workload-ran");
    let script = format!("printf x > {}", shell_quote(&sentinel));

    let output = provenance_scrubbed_command(&policy, &audit, true)
        .arg("--")
        .args(["/bin/sh", "-c", script.as_str()])
        .output()
        .expect("run mcp-writ");

    assert!(
        !output.status.success(),
        "same-owner planted policy unexpectedly launched: {}",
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

/// The independent approval path: once the operator pins the exact effective
/// digest out of band, the same project-local bytes may launch because their
/// content — not their same-uid ownership — is what is trusted.
#[test]
fn operator_approved_effective_digest_allows_project_local_policy() {
    let Some(dir) = common::restricted_tempdir() else {
        common::skip_e2e_test("no write-restricted root for policy fixture");
        return;
    };
    let policy_path = write_planted_policy(dir.path());
    let audit = dir.path().join("audit.jsonl");
    let sentinel = dir.path().join("approved-workload-ran");
    let script = format!("printf x > {}", shell_quote(&sentinel));
    let digest = resolve_approval_hash(&policy_path);

    let output = provenance_scrubbed_command(&policy_path, &audit, true)
        .env(
            mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV,
            digest,
        )
        .arg("--")
        .args(["/bin/sh", "-c", script.as_str()])
        .output()
        .expect("run mcp-writ");

    assert!(
        output.status.success(),
        "approved policy should run to workload completion: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        sentinel.exists(),
        "the approved launch never ran its workload"
    );
}

/// A mismatched approval is not merely another provenance failure mode:
/// once the operator names an exact effective policy, different bytes must
/// fail closed at the real command layer rather than fall back to ownership.
#[test]
fn mismatched_operator_digest_is_refused_before_spawn() {
    let Some(dir) = common::restricted_tempdir() else {
        common::skip_e2e_test("no write-restricted root for policy fixture");
        return;
    };
    let policy = write_planted_policy(dir.path());
    let audit = dir.path().join("audit.jsonl");

    let output = provenance_scrubbed_command(&policy, &audit, true)
        .env(
            mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV,
            format!("sha256:{}", "0".repeat(64)),
        )
        .arg("--")
        .args(["/bin/cat"])
        .output()
        .expect("run mcp-writ");

    assert!(
        !output.status.success(),
        "mismatched digest unexpectedly launched: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("does not match"),
        "refusal must name the digest mismatch, got: {stderr}"
    );
}

/// The compatibility downgrade must not rescue a malformed approval: the
/// variable's presence is itself an operator decision, and accepting a
/// misspelled value would silently weaken that decision to legacy ownership.
#[test]
fn malformed_operator_digest_precedes_the_legacy_downgrade() {
    let Some(dir) = common::restricted_tempdir() else {
        common::skip_e2e_test("no write-restricted root for policy fixture");
        return;
    };
    let policy = write_planted_policy(dir.path());
    let audit = dir.path().join("audit.jsonl");

    let output = provenance_scrubbed_command(&policy, &audit, true)
        .env(
            mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV,
            "not-a-digest",
        )
        .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
        .arg("--")
        .args(["/bin/cat"])
        .output()
        .expect("run mcp-writ");

    assert!(
        !output.status.success(),
        "malformed digest unexpectedly launched under the downgrade: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("must be sha256:<64 hex chars>"),
        "refusal must name the malformed digest, got: {stderr}"
    );
}

/// Digestless filesystem provenance also has to be positive coverage, not
/// only a unit-test abstraction: when CI provisions a root-owned policy in a
/// root-controlled store, the real launch must accept it for a non-root
/// workload. Local runs without that provisioned fixture skip through the
/// same prerequisite gate as other environment-dependent e2e legs.
#[test]
fn root_controlled_store_policy_launches_without_digest() {
    if mcp_writ::fspriv::running_as_root() {
        common::skip_e2e_test(
            "root-launched test process cannot exercise non-root workload provenance",
        );
        return;
    }
    let Ok(fixture) = std::env::var("MCP_WRIT_ROOT_STORE_POLICY_FIXTURE") else {
        common::skip_e2e_test("MCP_WRIT_ROOT_STORE_POLICY_FIXTURE is not provisioned");
        return;
    };
    let policy = std::path::PathBuf::from(fixture);
    if !policy.is_file() {
        common::skip_e2e_test("root-controlled policy fixture is absent");
        return;
    }
    let Some(dir) = common::restricted_tempdir() else {
        common::skip_e2e_test("no write-restricted root for audit fixture");
        return;
    };
    let audit = dir.path().join("audit.jsonl");

    let output = provenance_scrubbed_command(&policy, &audit, true)
        .arg("--")
        .args(["/bin/sh", "-c", "exit 0"])
        .output()
        .expect("run mcp-writ");

    assert!(
        output.status.success(),
        "root-controlled store policy must launch without a digest: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The full cross-session shape: a first, operator-approved launch lets its
/// workload write inside the granted tree; that workload plants the future
/// policy there; a second launch selecting exactly those bytes must refuse
/// before they become launch authority. The first policy is digest-approved
/// because the new provenance rules apply to its user-owned placement too.
#[test]
fn first_session_write_grant_plants_policy_second_session_refuses_it() {
    let Some(dir) = common::restricted_tempdir() else {
        common::skip_e2e_test("no write-restricted root for policy fixture");
        return;
    };
    let grant = dir.path().join("granted-tree");
    let operator = dir.path().join("operator");
    std::fs::create_dir(&grant).expect("create grant tree");
    std::fs::create_dir(&operator).expect("create operator tree");
    let first_policy = operator.join("first-policy.kdl");
    let future_policy = grant.join("future-policy.kdl");
    let audit = operator.join("audit.jsonl");
    let first_body = format!(
        r#"policy version=1

defaults {{
    filesystem {{
        allow "/" mode="read"
        allow "{}" mode="write"
    }}
    syscalls {{
        allow "read" "write" "open" "openat" "close" "fstat" "newfstatat"
        allow "stat" "lstat" "statx" "access" "faccessat" "faccessat2" "getcwd" "mmap" "munmap"
        allow "pread64" "rt_sigaction" "rt_sigprocmask" "rt_sigreturn"
        allow "brk" "exit_group" "readv" "writev" "lseek" "ioctl" "fcntl"
        allow "getdents64" "readlink" "readlinkat" "getrandom" "umask"
        allow "clone" "clone3" "fork" "execve" "execveat" "exit" "wait4" "pipe" "pipe2" "dup" "dup2" "dup3"
        allow "getpid" "getppid" "getuid" "getgid" "geteuid" "getegid" "gettid" "kill" "setsid"
        allow "mprotect" "madvise" "sigaltstack"
        allow "futex" "clock_gettime" "clock_nanosleep" "nanosleep" "set_tid_address" "set_robust_list" "rseq"
        allow "prlimit64" "prctl" "arch_prctl" "sched_getaffinity" "sched_yield"
        allow "epoll_create1" "epoll_ctl" "epoll_wait" "epoll_pwait" "poll" "select" "pselect6"
    }}
}}

sandbox allow_degraded=#true require_lifetime_boundary=#false
logging fail_closed=#false
"#,
        grant.display()
    );
    std::fs::write(&first_policy, first_body).expect("write first policy");
    let loaded = mcp_writ::policy::loader::load_policy(&first_policy).expect("load first policy");
    let bound = loaded.bind_to_server(None).expect("bind first policy");
    let digest = mcp_writ::policy::authority::effective_hash_for_approval(&bound)
        .expect("first policy approval hash");
    let plant_script = format!(
        "umask 022; printf '%s\\n' 'policy version=1' 'logging fail_closed=#false' > {}",
        shell_quote(&future_policy)
    );

    let first = provenance_scrubbed_command(&first_policy, &audit, false)
        .env(
            mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV,
            digest,
        )
        .arg("--")
        .args(["/bin/sh", "-c", plant_script.as_str()])
        .output()
        .expect("run first mcp-writ session");
    assert!(
        first.status.success(),
        "the approved first session must run its workload: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    use std::os::unix::fs::MetadataExt;
    let planted = std::fs::metadata(&future_policy)
        .expect("the first workload must plant the future policy inside its write grant");
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    assert_eq!(planted.uid(), unsafe { libc::geteuid() });
    assert_eq!(planted.mode() & 0o777, 0o644);

    let second = provenance_scrubbed_command(&future_policy, &audit, true)
        .arg("--")
        .args(["/bin/cat"])
        .output()
        .expect("run second mcp-writ session");
    assert!(
        !second.status.success(),
        "the planted future policy unexpectedly became launch authority: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(
        stderr.contains("cannot prove operator provenance"),
        "second-session refusal must name provenance, got: {stderr}"
    );
}

//! Check the digest an operator actually copies from policy resolve against
//! native run, keeping the policy file outside the mutable project tree.

#![cfg(any(unix, windows))]

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV;

mod common;

const WRITE: &str = r#"defaults {
    filesystem {
        allow "workspace-data/**" mode="write"
    }
}"#;

fn fixture(rules: &str) -> tempfile::TempDir {
    let root = common::real_tempdir();
    fs::create_dir_all(root.path().join("project/workspace-data")).unwrap();
    fs::write(
        root.path().join("policy.kdl"),
        format!("policy version=1\nlogging fail_closed=#false\n{rules}\n"),
    )
    .unwrap();
    root
}

fn cli(cwd: &Path) -> Command {
    let mut cmd = Command::new(common::mcp_writ_bin());
    cmd.current_dir(cwd)
        .env_remove("MCP_WRIT_ENV")
        .env_remove("MCP_WRIT_SKIP_SANDBOX")
        .env_remove(POLICY_APPROVAL_SHA256_ENV)
        // Permit shared temp ancestors. This must never bypass approval of
        // relative grants, even when no digest was supplied.
        .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1");
    cmd
}

fn review(cwd: &Path) -> Option<String> {
    review_field(cwd, "hash")
}

fn review_field(cwd: &Path, name: &str) -> Option<String> {
    let output = cli(cwd)
        .args(["policy", "resolve", "--format", "json", "--policy"])
        .arg(cwd.parent().unwrap().join("policy.kdl"))
        .output()
        .expect("policy resolve");
    assert!(
        output.status.success(),
        "resolve: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let json = nojson::RawJson::parse(&stdout).unwrap();
    let hash = json
        .value()
        .to_member("policy")
        .unwrap()
        .required()
        .unwrap()
        .to_member(name)
        .unwrap()
        .required()
        .unwrap();
    (!hash.kind().is_null()).then(|| hash.to_unquoted_string_str().unwrap().into_owned())
}

fn run(cwd: &Path, digest: Option<&str>, dry_run: bool) -> Output {
    let root = cwd.parent().unwrap();
    let mut cmd = cli(cwd);
    cmd.arg("run");
    if dry_run {
        cmd.arg("--dry-run");
    }
    if let Some(hash) = digest {
        cmd.env(POLICY_APPROVAL_SHA256_ENV, hash);
    }
    cmd.arg("--policy")
        .arg(root.join("policy.kdl"))
        .arg("--audit-log")
        .arg(root.join("audit.jsonl"))
        .arg("--");
    #[cfg(unix)]
    cmd.args(["/bin/sh", "-c", ": > workload-ran"]);
    #[cfg(windows)]
    cmd.args(["cmd.exe", "/d", "/c", "mkdir", "workload-ran"]);
    cmd.output().expect("run mcp-writ")
}

fn assert_refused(cwd: &Path, digest: Option<&str>, reason: &str) {
    let output = run(cwd, digest, false);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "unexpected success: {stderr}");
    assert!(
        stderr.contains("refusing launch") && stderr.contains(reason),
        "expected prelaunch refusal for {reason}: {stderr}"
    );
    assert!(!cwd.join("workload-ran").exists());
}

fn assert_approved(cwd: &Path, digest: &str) {
    // A dry run still executes the workload, without requiring an OS sandbox.
    let output = run(cwd, Some(digest), true);
    assert!(
        output.status.success() && cwd.join("workload-ran").exists(),
        "expected approved launch: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn relative_grant_requires_approval_but_new_files_do_not_invalidate_it() {
    let root = fixture(WRITE);
    let cwd = root.path().join("project");
    let digest = review(&cwd).unwrap();
    let portable = review_field(&cwd, "document_hash").unwrap();
    assert_ne!(digest, portable);
    assert_eq!(
        Path::new(&review_field(&cwd, "trusted_root").unwrap()),
        cwd.canonicalize().unwrap()
    );
    assert_refused(&cwd, Some(&portable), "does not match");
    assert_refused(&cwd, None, POLICY_APPROVAL_SHA256_ENV);
    fs::write(cwd.join("workspace-data/new.txt"), "data").unwrap();
    assert_eq!(review(&cwd).as_ref(), Some(&digest));
    assert_approved(&cwd, &digest);
}

#[test]
fn approval_cannot_move_to_a_different_project_or_a_replaced_cwd() {
    let root = fixture(WRITE);
    let cwd = root.path().join("project");
    let digest = review(&cwd).unwrap();
    let other = root.path().join("other");
    fs::create_dir_all(other.join("workspace-data")).unwrap();
    assert_ne!(review(&other).unwrap(), digest);
    assert_eq!(
        review_field(&other, "document_hash"),
        review_field(&cwd, "document_hash")
    );
    assert_refused(&other, Some(&digest), "does not match");

    // Keep the absolute spelling and the grant object, replace only the cwd.
    let old = root.path().join("previous");
    fs::rename(&cwd, &old).unwrap();
    fs::create_dir(&cwd).unwrap();
    fs::rename(old.join("workspace-data"), cwd.join("workspace-data")).unwrap();
    assert_ne!(review(&cwd).unwrap(), digest);
    assert_refused(&cwd, Some(&digest), "does not match");
}

#[test]
fn replacing_the_directory_at_the_same_path_invalidates_approval() {
    for rules in [
        WRITE,
        r#"defaults { filesystem { allow "workspace-data/**" mode="read"; }; }"#,
        r#"defaults { filesystem { allow "workspace-data/**" mode="exec"; }; }"#,
        r#"server "files" {
            tool "read_file" {
                filesystem { allow "workspace-data/*/note.txt"; }
            }
        }"#,
    ] {
        let root = fixture(rules);
        let cwd = root.path().join("project");
        let digest = review(&cwd).expect(rules);
        let target = cwd.join("workspace-data");
        fs::rename(&target, cwd.join("old-data")).unwrap();
        fs::create_dir(&target).unwrap();
        assert_ne!(review(&cwd).expect(rules), digest, "{rules}");
        assert_refused(&cwd, Some(&digest), "does not match");
    }
}

fn link_grant(cwd: &Path, target: &str) -> bool {
    let link = cwd.join("workspace-data");
    #[cfg(unix)]
    std::os::unix::fs::symlink(cwd.join(target), &link).unwrap();
    #[cfg(windows)]
    {
        // A junction needs no developer mode or elevated symlink privilege.
        let output = Command::new("cmd.exe")
            .current_dir(cwd)
            .args(["/d", "/c", "mklink", "/J", "workspace-data"])
            .arg(target.replace('/', "\\"))
            .output()
            .expect("create junction");
        if !output.status.success() {
            common::skip_e2e_test("junction creation unavailable");
            return false;
        }
    }
    assert_eq!(
        link.canonicalize().unwrap(),
        cwd.join(target).canonicalize().unwrap()
    );
    true
}

#[test]
fn redirecting_a_reviewed_grant_outside_the_project_blocks_review_and_launch() {
    let root = fixture(WRITE);
    let cwd = root.path().join("project");
    let digest = review(&cwd).unwrap();
    fs::rename(cwd.join("workspace-data"), cwd.join("saved")).unwrap();
    fs::create_dir(root.path().join("outside")).unwrap();
    if !link_grant(&cwd, "../outside") {
        return;
    }
    assert_eq!(review(&cwd), None);
    assert_refused(&cwd, Some(&digest), "workspace-data");
}

#[test]
fn internal_link_is_approvable_but_retargeting_it_needs_new_approval() {
    let root = fixture(WRITE);
    let cwd = root.path().join("project");
    fs::rename(cwd.join("workspace-data"), cwd.join("data-a")).unwrap();
    fs::create_dir(cwd.join("data-b")).unwrap();
    if !link_grant(&cwd, "data-a") {
        return;
    }
    let digest = review(&cwd).unwrap();
    fs::rename(cwd.join("workspace-data"), cwd.join("old-link")).unwrap();
    if !link_grant(&cwd, "data-b") {
        return;
    }
    let new_digest = review(&cwd).unwrap();
    assert_ne!(new_digest, digest);
    assert_refused(&cwd, Some(&digest), "does not match");
    assert_approved(&cwd, &new_digest);
}

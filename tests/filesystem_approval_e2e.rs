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

/// Environment probe for the procfs boot-evidence prerequisites,
/// implemented independently of the production generation path: statx
/// the `/proc` root and the `boot_id` object beneath it through the
/// fixed UAPI layout and compare the mount identities. The test gate
/// must decide from the environment — never from the outcome it gates
/// — so a production regression fails the test instead of skipping it.
#[cfg(target_os = "linux")]
fn proc_boot_evidence_available() -> bool {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    const STATX_INO_PROBE: libc::c_uint = 0x0000_0100;
    const STATX_MNT_ID_UNIQUE_PROBE: libc::c_uint = 0x0000_4000;
    // Fixed `struct statx` UAPI field offsets.
    const STX_MASK_OFF: usize = 0x00;
    const STX_INO_OFF: usize = 0x20;
    const STX_MNT_ID_OFF: usize = 0x90;

    fn statx_fields(fd: i32, mask: libc::c_uint) -> Option<(u32, u64, u64)> {
        let mut buf = [0u8; 0x100];
        // SAFETY: `buf` is a writable 0x100-byte statx buffer, the empty
        // path is statically valid, and AT_EMPTY_PATH queries the fd.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let rc = unsafe {
            libc::syscall(
                libc::SYS_statx,
                fd,
                c"".as_ptr(),
                libc::AT_EMPTY_PATH,
                mask,
                buf.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return None;
        }
        let stx_mask = u32::from_ne_bytes(buf[STX_MASK_OFF..STX_MASK_OFF + 4].try_into().ok()?);
        let ino = u64::from_ne_bytes(buf[STX_INO_OFF..STX_INO_OFF + 8].try_into().ok()?);
        let mnt = u64::from_ne_bytes(buf[STX_MNT_ID_OFF..STX_MNT_ID_OFF + 8].try_into().ok()?);
        Some((stx_mask, ino, mnt))
    }

    let Ok(proc) = std::fs::File::open("/proc") else {
        return false;
    };
    let mask = STATX_INO_PROBE | STATX_MNT_ID_UNIQUE_PROBE;
    let Some((root_mask, root_ino, root_mount)) = statx_fields(proc.as_raw_fd(), mask) else {
        return false;
    };
    if root_mask & mask != mask || root_ino != 1 {
        return false;
    }
    // SAFETY: the root fd stays alive for the call, the path is a static
    // NUL-terminated string, and openat does not consume the dirfd.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let raw = unsafe {
        libc::openat(
            proc.as_raw_fd(),
            c"sys/kernel/random/boot_id".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
    };
    if raw < 0 {
        return false;
    }
    // SAFETY: `raw` is the freshly returned descriptor, owned exactly once.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let boot = unsafe { OwnedFd::from_raw_fd(raw) };
    statx_fields(boot.as_raw_fd(), STATX_MNT_ID_UNIQUE_PROBE)
        .map(|(m, _, id)| {
            m & STATX_MNT_ID_UNIQUE_PROBE == STATX_MNT_ID_UNIQUE_PROBE && id == root_mount
        })
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
#[test]
fn procfs_root_grant_is_approvable_on_unique_mount_id_kernels() {
    if !proc_boot_evidence_available() {
        common::skip_e2e_test(
            "host procfs cannot supply boot evidence (no unique mount IDs or masked boot_id)",
        );
        return;
    }
    let root = fixture(r#"defaults { filesystem { allow "/proc" mode="read" } }"#);
    let cwd = root.path().join("project");
    let digest = review(&cwd).expect("procfs root approval on a host with available boot evidence");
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

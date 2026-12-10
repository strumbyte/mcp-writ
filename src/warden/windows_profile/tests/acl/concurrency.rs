//! ACL mutex and overlapping-grant concurrency tests.

use super::super::super::acl::*;
use super::super::super::*;
use super::super::support::*;

/// Child-process worker for `test_acl_mutex_serializes_cross_process`.
/// In normal test runs the control env var is absent and this is a no-op;
/// when spawned as a filtered copy of this test binary it writes `started`
/// before contending for the mutex and `ready` only after acquiring it.
/// The release-marker wait is protocol-only: expiry is a worker failure,
/// never a successful release.
#[test]
fn acl_mutex_cross_process_worker() {
    if std::env::var_os("MCP_WRIT_ACL_MUTEX_WORKER").is_none() {
        return;
    }
    let started = PathBuf::from(std::env::var("MCP_WRIT_ACL_MUTEX_STARTED").unwrap());
    let ready = PathBuf::from(std::env::var("MCP_WRIT_ACL_MUTEX_READY").unwrap());
    let attempt = PathBuf::from(std::env::var("MCP_WRIT_ACL_MUTEX_ATTEMPT").unwrap());
    let release = PathBuf::from(std::env::var("MCP_WRIT_ACL_MUTEX_RELEASE").unwrap());
    std::fs::write(&started, "started").expect("write mutex worker started marker");
    // Publish the attempt result atomically (write-then-rename): the parent
    // polls this path and must never read a half-written payload.
    let publish_attempt = |payload: &str| {
        let staging = attempt.with_extension("tmp");
        std::fs::write(&staging, payload).expect("stage bounded attempt result");
        std::fs::rename(&staging, &attempt).expect("publish bounded attempt result");
    };
    let lock = match lock_acl_with_timeout(100) {
        Ok(lock) => {
            publish_attempt("acquired");
            lock
        }
        Err(error) => {
            // Only the bounded-timeout signature justifies the generous
            // reacquire retry; any other acquisition failure is a worker
            // defect the parent must not read as a bounded timeout.
            assert!(
                error.contains(ACL_LOCK_TIMEOUT_MESSAGE),
                "unexpected ACL mutex acquisition error: {error}"
            );
            publish_attempt(&format!("timed-out: {error}"));
            lock_acl_with_timeout(ACL_LOCK_WAIT_TIMEOUT_MS).expect("worker reacquires ACL mutex")
        }
    };
    std::fs::write(&ready, "acquired").expect("write mutex worker ready marker");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !release.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "parent did not write the ACL mutex release marker"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    drop(lock);
}

/// Spawn filtered copies of this test binary and prove the named mutex is
/// cross-process rather than merely in-process: once the first child owns
/// it, the second child cannot pass acquisition until the first releases.
/// Terminal-session separation cannot be created by this unprivileged test;
/// the machine-scoped namespace and DACL are what make the same protocol
/// apply across sessions.
#[test]
fn test_acl_mutex_serializes_cross_process() {
    if std::env::var_os("MCP_WRIT_ACL_MUTEX_WORKER").is_some() {
        return;
    }
    let _fixture = tempfile::Builder::new()
        .prefix("mcp_writ_acl_mutex_")
        .tempdir()
        .expect("create mutex test dir");
    let dir = _fixture.path().to_path_buf();
    let marker = |name: &str| dir.join(name);
    let exe = crate::testutil::current_test_exe();
    let spawn_worker = |suffix: &str| spawn_mutex_worker(&exe, &dir, suffix);
    let wait_path = |path: &Path, timeout: std::time::Duration| {
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            if path.exists() {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        path.exists()
    };

    let mut first = spawn_worker("first");
    let first_acquired = wait_path(&marker("ready-first"), std::time::Duration::from_secs(10));
    let mut second = spawn_worker("second");
    let second_started = wait_path(
        &marker("started-second"),
        std::time::Duration::from_secs(10),
    );
    let second_attempt_bounded =
        wait_path(&marker("attempt-second"), std::time::Duration::from_secs(5))
            && std::fs::read_to_string(marker("attempt-second"))
                .unwrap_or_default()
                .starts_with("timed-out:");
    let second_acquired_while_first_held = marker("ready-second").exists();
    first.write_release();
    let second_acquired_after_release =
        wait_path(&marker("ready-second"), std::time::Duration::from_secs(10));
    second.write_release();
    let first_status = first.reap_after_release(std::time::Duration::from_secs(5));
    let second_status = second.reap_after_release(std::time::Duration::from_secs(5));

    assert!(first_acquired, "first mutex worker never acquired");
    assert!(second_started, "second mutex worker never started");
    assert!(
        second_attempt_bounded,
        "second worker did not report a bounded acquisition timeout while the first held the lock"
    );
    assert!(
        !second_acquired_while_first_held,
        "second process acquired the ACL mutex while the first process held it"
    );
    assert!(
        second_acquired_after_release,
        "second process did not acquire the ACL mutex after the first released it"
    );
    let first_status = first_status.expect("first mutex worker was not reaped");
    let second_status = second_status.expect("second mutex worker was not reaped");
    assert!(
        first_status.success(),
        "first mutex worker failed: {first_status}"
    );
    assert!(
        second_status.success(),
        "second mutex worker failed: {second_status}"
    );
}

/// A contending waiter must fail closed after the requested bound rather
/// than wait indefinitely behind another process. The worker remains the
/// mutex owner until its normal release marker is written.
#[test]
fn test_acl_mutex_wait_timeout_is_bounded() {
    let _fixture = tempfile::Builder::new()
        .prefix("mcp_writ_acl_timeout_")
        .tempdir()
        .expect("create mutex timeout test dir");
    let dir = _fixture.path().to_path_buf();
    let targets = [dir.join("one.txt"), dir.join("two.txt")];
    let mut sandbox = AppContainerSandbox::new("cleanup-timeout").expect("create profile");
    let sid = owned_sid_bytes(sandbox.container_sid);
    for path in &targets {
        std::fs::write(path, b"fixture").expect("create owned file");
        sandbox.grant_path(path, false).expect("apply grant");
    }
    let exe = crate::testutil::current_test_exe();
    let mut holder = spawn_mutex_worker(&exe, &dir, "holder");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !dir.join("ready-holder").exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(dir.join("ready-holder").exists(), "holder never acquired");

    let start = std::time::Instant::now();
    let revoke_result = sandbox.revoke_filesystem_grants_with_timeout(100);
    let elapsed = start.elapsed();
    holder.write_release();
    let status = holder
        .reap_after_release(std::time::Duration::from_secs(5))
        .expect("holder was not reaped");
    let err = revoke_result.expect_err("contended lock");
    assert_eq!(
        sandbox.granted_objects.len(),
        targets.len(),
        "timeout must keep each grant pinned"
    );
    for path in &targets {
        assert!(
            acl_has_sid_bytes(path, &sid),
            "grant must still be tracked for retry"
        );
    }
    sandbox.revoke_filesystem_grants().expect("retry cleanup");
    for path in &targets {
        assert!(
            !acl_has_sid_bytes(path, &sid),
            "retry must restore both DACLs"
        );
    }

    assert!(
        err.contains(ACL_LOCK_TIMEOUT_MESSAGE),
        "unexpected lock error: {err}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "bounded wait exceeded its budget: {elapsed:?}"
    );
    assert!(status.success(), "holder failed: {status}");
}

#[test]
fn acl_checkpoint_scopes_hooks_to_the_target_paths() {
    let target = PathBuf::from(r"C:\acl-checkpoint\target");
    let unrelated = PathBuf::from(r"C:\acl-checkpoint\unrelated");
    let checkpoint = AclGrantCheckpoint::install(std::slice::from_ref(&target));
    checkpoint.release();
    acl_grant_checkpoint_before_lock(&unrelated);
    acl_grant_checkpoint_before_lock(&unrelated);
    acl_grant_checkpoint_after_lock(&unrelated);
    assert!(
        !checkpoint.wait_for_overlap(std::time::Duration::from_millis(10)),
        "unrelated grant paths must not satisfy the overlap checkpoint"
    );
}

/// Overlapping inheritable grants are the worst propagation-tree shape:
/// one grant covers `parent` while another covers `parent/child`. Run the
/// grants concurrently and keep both sandboxes alive while inspecting the
/// child DACL. The machine-wide ACL mutex must prevent either corrective
/// write from erasing the other profile's ACE.
#[test]
fn test_overlapping_tree_concurrent_grants_retain_both_sids() {
    use std::sync::mpsc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let _fixture = tempfile::Builder::new()
        .prefix("mcp_writ_acl_overlap_")
        .tempdir()
        .expect("create overlap fixture");
    let base = _fixture.path().to_path_buf();
    let parent = base.join("parent");
    let child = parent.join("child");
    std::fs::create_dir_all(&child).expect("create overlap fixture");

    let (timeout_tx, timeout_rx) = mpsc::channel();
    let (ready_tx, ready_rx) = mpsc::channel();
    let (retry_parent_tx, retry_parent_rx) = mpsc::channel::<()>();
    let (retry_child_tx, retry_child_rx) = mpsc::channel::<()>();
    let (release_parent_tx, release_parent_rx) = mpsc::channel::<()>();
    let (release_child_tx, release_child_rx) = mpsc::channel::<()>();
    let acl_checkpoint = AclGrantCheckpoint::install(&[parent.clone(), child.clone()]);

    let spawn_worker = {
        let ready_tx = ready_tx.clone();
        let timeout_tx = timeout_tx.clone();
        move |label: &'static str,
              profile: String,
              path: PathBuf,
              short_timeout: bool,
              retry_rx: mpsc::Receiver<()>,
              release_rx: mpsc::Receiver<()>| {
            let ready_tx = ready_tx.clone();
            let timeout_tx = timeout_tx.clone();
            std::thread::spawn(move || {
                if short_timeout {
                    crate::warden::windows_profile::access::set_grant_acl_lock_timeout_override_for_test(
                        Some(1_000),
                    );
                }
                let created = AppContainerSandbox::new(&profile).map_err(|e| e.to_string());
                let result = created.and_then(|mut sandbox| {
                    let sid = owned_sid_bytes(sandbox.container_sid);
                    let first = sandbox.grant_path(&path, true);
                    let timed_out = first
                        .as_ref()
                        .err()
                        .is_some_and(|e| e.to_string().contains(ACL_LOCK_TIMEOUT_MESSAGE));
                    if timed_out {
                        timeout_tx
                            .send((label, first.as_ref().unwrap_err().to_string()))
                            .expect("send bounded timeout report");
                    }
                    let retry_ready =
                        !timed_out || retry_rx.recv_timeout(Duration::from_secs(15)).is_ok();
                    let result = if !retry_ready {
                        Err("controller did not signal the ACL grant retry".to_string())
                    } else if timed_out {
                        sandbox.grant_path(&path, true).map_err(|e| e.to_string())
                    } else {
                        first.map_err(|e| e.to_string())
                    };
                    result.map(|()| (sandbox, sid))
                });
                match result {
                    Ok((sandbox, sid)) => {
                        ready_tx.send((label, Ok(sid))).expect("send grant result");
                        let _ = release_rx.recv();
                        drop(sandbox);
                    }
                    Err(e) => {
                        ready_tx.send((label, Err(e))).expect("send grant error");
                        let _ = release_rx.recv();
                    }
                }
            })
        }
    };

    let parent_worker = spawn_worker(
        "parent",
        format!("ovp-parent-{}", nonce % 1_000_000),
        parent.clone(),
        false,
        retry_parent_rx,
        release_parent_rx,
    );
    // The waiter is not even created until the first worker owns the ACL
    // mutex. Its one-second budget therefore measures only the controlled
    // overlap, never an unrelated process that happened to hold the mutex
    // before this test could establish the owner.
    let lock_acquired = acl_checkpoint.wait_for_lock_acquired(Duration::from_secs(35));
    let child_worker = spawn_worker(
        "child",
        format!("ovp-child-{}", nonce % 1_000_000),
        child.clone(),
        true,
        retry_child_rx,
        release_child_rx,
    );
    drop(timeout_tx);
    drop(ready_tx);

    // The owning worker waits after acquiring the mutex until the second
    // worker has reached its lock attempt, so a missing mutex would let the
    // second enter the read/modify/write phase rather than remain blocked.
    let acl_overlap_synchronized = acl_checkpoint.wait_for_overlap(Duration::from_secs(10));
    let timeout_report = if acl_overlap_synchronized {
        timeout_rx.recv_timeout(Duration::from_secs(10)).ok()
    } else {
        None
    };
    acl_checkpoint.release();
    // A worker that did not time out simply never waits on this signal.
    // Sending both unconditionally keeps the contending worker bounded even
    // when the controller itself failed to observe the timeout report.
    let _ = retry_parent_tx.send(());
    let _ = retry_child_tx.send(());

    let mut results = Vec::new();
    let mut receive_error = None;
    for _ in 0..2 {
        match ready_rx.recv_timeout(Duration::from_secs(15)) {
            Ok(result) => results.push(result),
            Err(error) => {
                receive_error = Some(error);
                break;
            }
        }
    }
    let mut parent_sid = None;
    let mut child_sid = None;
    let mut errors = Vec::new();
    for (label, result) in results {
        match result {
            Ok(sid) if label == "parent" => parent_sid = Some(sid),
            Ok(sid) if label == "child" => child_sid = Some(sid),
            Ok(_) => unreachable!("unknown overlap worker label"),
            Err(e) => errors.push(format!("{label}: {e}")),
        }
    }
    let child_has_both = match (&parent_sid, &child_sid) {
        (Some(parent_sid), Some(child_sid)) => {
            acl_has_sid_bytes(&child, parent_sid) && acl_has_sid_bytes(&child, child_sid)
        }
        _ => false,
    };

    // Let both workers revoke and exit before assertions or fixture cleanup.
    let _ = release_parent_tx.send(());
    let _ = release_child_tx.send(());
    parent_worker.join().expect("parent worker panicked");
    child_worker.join().expect("child worker panicked");

    assert!(
        lock_acquired,
        "the overlap owner did not acquire the ACL mutex"
    );
    assert!(
        acl_overlap_synchronized,
        "workers did not overlap at the ACL mutation lock boundary"
    );
    let timeout_report = timeout_report.unwrap_or_else(|| {
        panic!("the contending grant did not report a bounded ACL mutex timeout")
    });
    assert!(
        timeout_report.1.contains(ACL_LOCK_TIMEOUT_MESSAGE),
        "unexpected contending grant error: {}",
        timeout_report.1
    );
    assert!(
        receive_error.is_none(),
        "overlap worker did not report: {receive_error:?}"
    );
    assert!(
        errors.is_empty(),
        "overlap grants failed: {}",
        errors.join("; ")
    );
    assert!(
        child_has_both,
        "overlapping propagation must retain both the parent and child profile ACEs"
    );
}

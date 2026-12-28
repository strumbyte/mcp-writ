//! Bounded child termination and deferred pin-owning cleanup for failed launches.

use crate::warden::{DescendantCleanupState, RunningChild};

use super::SessionKeeps;

/// The reap budget [`super::Launched::abort`] gives `kill → wait` — the same
/// 5-second grace `forward_signal_with_grace` uses for signal handling.
/// Past it the abort proceeds without the reap and the audit bracket
/// records `kill_unconfirmed` rather than `killed`.
const ABORT_REAP_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// Report an unresolved cleanup at this deadline. An unsupported backend
/// may then release a reaped child under its explicit best-effort waiver.
const DEFERRED_CLEANUP_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);

#[doc(hidden)]
pub async fn wait_for_retained_pins() -> Result<(), &'static str> {
    #[cfg(target_os = "linux")]
    let startup = crate::warden::namespaced::launch::wait_for_startup_owners().await;
    #[cfg(not(target_os = "linux"))]
    let startup = Ok(());
    startup.and(crate::warden::cleanup_executor::wait_for_exit_owners().await)
}

/// Shared completion state for one deferred child cleanup. Entries stay
/// visible in the registry while work is pending; a waiter cancellation
/// therefore cannot make a second waiter believe nothing is outstanding.
struct DeferredCleanup {
    completion: tokio::sync::watch::Receiver<Option<CleanupOutcome>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CleanupOutcome {
    reaped: bool,
    result: Result<(), String>,
}

/// Registration for one child-cleanup operation. The entry exists before
/// the first cleanup await, so a failing-exit drain cannot race a detached
/// owner that has not yet had a chance to register its work.
pub(super) struct CleanupRegistration {
    completion_tx: tokio::sync::watch::Sender<Option<CleanupOutcome>>,
}

impl CleanupRegistration {
    pub(super) fn complete(self, reaped: bool, result: Result<(), String>) {
        self.completion_tx
            .send_replace(Some(CleanupOutcome { reaped, result }));
    }
}

async fn release_resources(child: RunningChild, keeps: SessionKeeps) -> Result<(), String> {
    #[cfg(windows)]
    let result = child.finish_windows_sandbox().await;
    #[cfg(not(windows))]
    let result = Ok(());
    let release = move || {
        drop(child);
        drop(keeps);
    };
    #[cfg(windows)]
    let release = crate::warden::cleanup_executor::owned_work(release);
    tokio::task::spawn_blocking(release)
        .await
        .map_err(|e| format!("cleanup resource owner failed: {e}"))?;
    result
}

/// The caller's registration covers its audit/report publication. A child
/// needing longer retains a separate registration until resource release.
pub(super) async fn finish_or_defer(
    mut child: Box<RunningChild>,
    keeps: Box<SessionKeeps>,
) -> (bool, Result<(), String>) {
    if reaped_within_grace(&mut child, keeps.requires_confirmed_descendants()).await {
        (true, release_resources(*child, *keeps).await)
    } else {
        let registration = register_cleanup();
        let mut completion = registration.completion_tx.subscribe();
        defer_child_cleanup(registration, child, keeps);
        match completion.wait_for(Option::is_some).await {
            Ok(done) => {
                let outcome = done.as_ref().expect("waited for completion");
                (outcome.reaped, outcome.result.clone())
            }
            Err(_) => (
                false,
                Err("deferred owner ended before cleanup was reported".to_owned()),
            ),
        }
    }
}

pub(super) fn register_cleanup() -> CleanupRegistration {
    let (completion_tx, completion_rx) = tokio::sync::watch::channel(None);
    DEFERRED_CLEANUPS
        .lock()
        .expect("deferred cleanup registry poisoned")
        .push(std::sync::Arc::new(DeferredCleanup {
            completion: completion_rx,
        }));
    CleanupRegistration { completion_tx }
}

/// Deferred child-cleanup tasks that must complete before a failing CLI may
/// exit. `std::process::exit` would otherwise abandon both the workload and
/// the pins that keep its verified entrypoint stable.
static DEFERRED_CLEANUPS: std::sync::Mutex<Vec<std::sync::Arc<DeferredCleanup>>> =
    std::sync::Mutex::new(Vec::new());

/// Move an unconfirmed child and its session pins to a cleanup owner. The
/// task retries termination and reports within a bounded budget. Supported
/// backends keep the child and pins until the roster confirms exit.
pub(super) fn defer_child_cleanup(
    registration: CleanupRegistration,
    child: Box<RunningChild>,
    keeps: Box<SessionKeeps>,
) {
    defer_child_cleanup_with_budget(registration, child, keeps, DEFERRED_CLEANUP_BUDGET);
}

fn defer_child_cleanup_with_budget(
    registration: CleanupRegistration,
    mut child: Box<RunningChild>,
    keeps: Box<SessionKeeps>,
    budget: std::time::Duration,
) {
    let pins_required = keeps.requires_confirmed_descendants();
    #[cfg(target_os = "linux")]
    // PID 1 exiting would kill the namespace, but cannot confirm that the
    // userspace collector has finished before this shutdown barrier returns.
    let hold_process =
        pins_required || keeps.require_lifetime_boundary || child.owns_guest_pid_namespace();
    #[cfg(all(not(target_os = "linux"), not(windows)))]
    let hold_process = pins_required;
    // Even an unpinned Windows child can create deferred ACL cleanup while
    // releasing its profile after the first, bounded cleanup receipt.
    #[cfg(windows)]
    let hold_process = true;
    let exit_owner = hold_process.then(crate::warden::cleanup_executor::ExitOwner::register);
    // A shutdown caller may abandon its runtime after receiving an error.
    // Keep the owner on a process-lifetime executor so its child, backend
    // handles and entrypoint pins survive that cancellation.
    let runtime = crate::warden::cleanup_executor::handle();
    runtime.spawn(async move {
        let _exit_owner = exit_owner;
        let mut registration = Some(registration);
        let deadline = tokio::time::Instant::now() + budget;
        let mut leader_reaped = false;
        let descendants = loop {
            if !leader_reaped {
                leader_reaped = matches!(child.try_wait_after_descendant_retry(), Ok(Some(_)));
            }
            if leader_reaped {
                match child.descendant_cleanup_state() {
                    DescendantCleanupState::ConfirmedEmpty => break Ok(()),
                    // try_wait_after_descendant_retry completes both pre-reap
                    // passes on Unix before it returns the leader's status.
                    DescendantCleanupState::Unsupported if !pins_required => break Ok(()),
                    DescendantCleanupState::Unsupported if tokio::time::Instant::now() >= deadline => {
                        break Err("descendant cleanup unconfirmed: backend cannot prove exit after the bounded best-effort sweep".to_owned());
                    }
                    _ => {}
                }
            }
            if tokio::time::Instant::now() >= deadline && let Some(caller) = registration.take() {
                caller.complete(false, Err("descendant cleanup unconfirmed at deadline; cleanup owner retains process handles and pins while retrying".to_owned()));
            }
            let next = tokio::time::Instant::now() + ABORT_REAP_GRACE;
            let retry_deadline = if registration.is_some() { deadline.min(next) } else { next };
            let _ = tokio::time::timeout_at(retry_deadline, child.kill()).await;
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        };
        let resources = release_resources(*child, *keeps).await;
        let reaped = descendants.is_ok();
        let result = match (descendants, resources) {
            (Err(first), Err(second)) => Err(format!("{first}; resource release failed: {second}")),
            (descendants, resources) => descendants.and(resources),
        };
        if let Some(caller) = registration {
            caller.complete(reaped, result);
        } else if let Err(error) = result {
            tracing::error!("deferred cleanup: {error}");
        }
    });
}

/// Await every registered cleanup result. The final CLI exit separately
/// waits for pins still held on a supported backend after a failed result.
#[doc(hidden)]
pub async fn wait_for_deferred_cleanups() -> Result<(), String> {
    let mut failure = None;
    loop {
        let entries: Vec<std::sync::Arc<DeferredCleanup>> = DEFERRED_CLEANUPS
            .lock()
            .expect("deferred cleanup registry poisoned")
            .clone();
        if entries.is_empty() {
            break;
        }
        for entry in &entries {
            let mut completion = entry.completion.clone();
            match completion.wait_for(Option::is_some).await {
                Ok(done) => {
                    if let Some(CleanupOutcome { result: Err(e), .. }) = &*done {
                        failure.get_or_insert_with(|| e.clone());
                    }
                }
                Err(_) => {
                    failure.get_or_insert_with(|| {
                        "a deferred cleanup owner ended before teardown".to_owned()
                    });
                }
            }
        }
        DEFERRED_CLEANUPS
            .lock()
            .expect("deferred cleanup registry poisoned")
            .retain(|entry| {
                !entries
                    .iter()
                    .any(|snap| std::sync::Arc::ptr_eq(snap, entry))
            });
    }
    #[cfg(target_os = "linux")]
    if let Err(e) = crate::warden::namespaced::drain_startup_cleanups().await {
        failure.get_or_insert(e);
    }
    failure.map_or(Ok(()), Err)
}

/// Kill → wait a spawned child under [`ABORT_REAP_GRACE`], reporting
/// whether the reap was confirmed. `kill()` already sweeps descendants
/// and reaps on Unix, and the Windows Job terminate is synchronous —
/// but an unkillable or driver-wedged child must not hang the calling
/// teardown. A timed-out or failed kill still reaches `Drop`'s
/// best-effort `start_kill`. Shared by [`super::Launched::abort`], whose audit
/// reason depends on the outcome, and [`super::LaunchError::into_report`],
/// which must not let a wedged child hold the failure path forever.
pub(super) async fn reaped_within_grace(child: &mut RunningChild, pins_required: bool) -> bool {
    let leader_reaped = matches!(
        tokio::time::timeout(ABORT_REAP_GRACE, async {
            child.kill().await.ok()?;
            child.wait().await.ok()
        })
        .await,
        Ok(Some(_))
    );
    if !leader_reaped {
        return false;
    }
    // A reaped leader is not, by itself, descendant-cleanup evidence.
    // Confirm through the backend when it can answer; a supported live or
    // inconclusive answer keeps the child/pins in deferred cleanup. The
    // unsupported best-effort backend may complete only for unpinned
    // sessions — the final safe sweep already ran before the leader reap.
    match child.descendant_cleanup_state() {
        DescendantCleanupState::ConfirmedEmpty => true,
        DescendantCleanupState::Unsupported => !pins_required,
        DescendantCleanupState::Live | DescendantCleanupState::Unconfirmed => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    #[cfg(target_os = "linux")]
    fn test_pin() -> (
        Box<SessionKeeps>,
        std::sync::Weak<crate::verifier::hash::SpawnPin>,
    ) {
        let pin = std::sync::Arc::new(crate::verifier::hash::SpawnPin::for_test(
            tempfile::tempfile().unwrap(),
        ));
        let observer = std::sync::Arc::downgrade(&pin);
        (
            Box::new(SessionKeeps {
                _spawn_pin: Some(pin),
                ..Default::default()
            }),
            observer,
        )
    }

    #[cfg(target_os = "linux")]
    async fn reaped_child() -> RunningChild {
        let warden = crate::warden::Warden::new(crate::policy::Policy::default());
        let mut child = warden
            .spawn_unsandboxed_async(&["/bin/true".into()])
            .unwrap();
        assert!(
            matches!(child.wait_for_natural_exit().await, crate::warden::NaturalExit::Exited(Ok(status)) if status.success())
        );
        child.lifetime_cgroup = None;
        child
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn unsupported_waiver_releases_pin_and_reports_unconfirmed() {
        let child = reaped_child().await;
        assert_eq!(
            child.descendant_cleanup_state(),
            DescendantCleanupState::Unsupported
        );
        let (keeps, pin) = test_pin();
        let (completion_tx, mut result) = tokio::sync::watch::channel(None);
        defer_child_cleanup_with_budget(
            CleanupRegistration { completion_tx },
            Box::new(child),
            keeps,
            std::time::Duration::ZERO,
        );
        let done = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            result.wait_for(Option::is_some),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            matches!(&*done, Some(CleanupOutcome { reaped: false, result: Err(error) }) if error.contains("backend cannot prove exit"))
        );
        assert!(
            pin.upgrade().is_none(),
            "waived release must precede publication"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn deferred_kill_removes_real_cgroup_member_after_leader_reap() {
        use std::os::unix::process::ExitStatusExt;

        let Some((group, writer)) =
            crate::warden::cgroup::LifetimeCgroup::create_with_writer("cleanup-test")
        else {
            crate::testutil::skip_unless_required(
                "need a delegated cgroup v2 for real member signaling",
            );
            return;
        };
        // Keep an unreaped fast exit in the group: the post-spawn membership
        // proof must use its actual /proc entry even when cgroup.procs omits it.
        let mut exit = tokio::process::Command::new("/bin/true");
        group.attach_join_tokio(&mut exit, writer.try_clone().unwrap(), true);
        let mut exit = exit.spawn().unwrap();
        let pid = exit.id().unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if std::fs::read_to_string(format!("/proc/{pid}/status"))
                    .unwrap()
                    .lines()
                    .any(|line| line.starts_with("State:\tZ"))
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(group.member(pid));
        assert!(exit.wait().await.unwrap().success());
        let mut child = reaped_child().await;
        let mut member = tokio::process::Command::new("/bin/sleep");
        member.arg("30").kill_on_drop(true);
        group.attach_join_tokio(&mut member, writer, true);
        let mut member = member.spawn().unwrap();
        assert!(group.member(member.id().unwrap()));
        child.lifetime_cgroup = Some(group);
        assert_eq!(
            child.descendant_cleanup_state(),
            DescendantCleanupState::Live
        );
        let (completion_tx, mut result) = tokio::sync::watch::channel(None);
        defer_child_cleanup(
            CleanupRegistration { completion_tx },
            Box::new(child),
            Box::default(),
        );
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            result.wait_for(Option::is_some),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(result.as_ref().unwrap().reaped);
        assert_eq!(member.wait().await.unwrap().signal(), Some(libc::SIGKILL));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn guest_pid1_exit_barrier_retains_unconfirmed_cleanup() {
        const CASE: &str = "MCP_WRIT_TEST_GUEST_EXIT_BARRIER";
        if std::env::var_os(CASE).is_none() {
            let out = tokio::time::timeout(std::time::Duration::from_secs(20), tokio::process::Command::new("unshare")
                .args(["--user", "--map-root-user", "--pid", "--fork", "--mount-proc", "--kill-child=KILL"])
                .arg(crate::testutil::current_test_exe())
                .args(["--exact", "runtime::launch::cleanup::tests::guest_pid1_exit_barrier_retains_unconfirmed_cleanup", "--nocapture"])
                .env(CASE, "1")
                .env("LC_ALL", "C")
                .kill_on_drop(true)
                .output())
                .await.expect("guest PID 1 exit-barrier test timed out");
            let out = match out {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    crate::testutil::skip_unless_required("unshare is unavailable");
                    return;
                }
                out => out.unwrap(),
            };
            let stderr = String::from_utf8_lossy(&out.stderr);
            if !out.status.success()
                && stderr.starts_with("unshare: ")
                && (stderr.contains("Operation not permitted")
                    || stderr.contains("No space left on device"))
            {
                crate::testutil::skip_unless_required(&stderr);
                return;
            }
            assert!(
                out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
                "{stderr}"
            );
            return;
        }
        assert_eq!(std::process::id(), 1);
        let (keeps, observer) = test_pin();
        let mut warden = crate::warden::Warden::new(crate::policy::Policy::default());
        warden.guest_entrypoint = true;
        warden.pinned_launch = true;
        warden.guest_spawn_pin = keeps._spawn_pin.clone();
        let child = warden
            .spawn_unsandboxed_async(&["/bin/sleep".into(), "30".into()])
            .unwrap();
        drop(warden);
        assert!(child.owns_guest_pid_namespace());
        assert_eq!(
            child.descendant_cleanup_state(),
            DescendantCleanupState::Unconfirmed
        );

        // Hold the cleanup executor before its first poll so the observer
        // can distinguish registration from the eventual namespace teardown.
        let (ready, started) = tokio::sync::oneshot::channel();
        let (release, gate) = std::sync::mpsc::channel();
        crate::warden::cleanup_executor::handle().spawn(async move {
            ready.send(()).unwrap();
            gate.recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
        });
        started.await.unwrap();
        defer_child_cleanup(register_cleanup(), Box::new(child), keeps);
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(30),
                wait_for_retained_pins()
            )
            .await
            .is_err()
        );
        assert!(observer.upgrade().is_some());
        release.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(10), wait_for_retained_pins())
            .await
            .unwrap()
            .unwrap();
        assert!(observer.upgrade().is_none());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn required_unpinned_cleanup_retains_cli_and_retries_after_leader_exit() {
        if crate::testutil::run_in_isolated_test_process(
            "runtime::launch::cleanup::tests::required_unpinned_cleanup_retains_cli_and_retries_after_leader_exit",
        ) {
            return;
        }
        let warden = crate::warden::Warden::new(crate::policy::Policy::default());
        let mut child = warden
            .spawn_unsandboxed_async(&["/bin/sh".into(), "-c".into(), "exit 23".into()])
            .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let spawned_cgroup = child
            .lifetime_cgroup
            .replace(crate::warden::cgroup::LifetimeCgroup {
                dir: directory.path().to_owned(),
                fd: std::fs::File::open(directory.path()).unwrap(),
            });
        // A missing cgroup.events cannot overwrite the direct child's status.
        assert!(matches!(child.wait_for_natural_exit().await,
            crate::warden::NaturalExit::Exited(Ok(status)) if status.code() == Some(23)));
        // Removable only once the child has left it.
        drop(spawned_cgroup);
        assert!(child.finish_linux_descendants().await.is_err());
        assert_eq!(
            child.descendant_cleanup_state(),
            DescendantCleanupState::Unconfirmed
        );
        let kill = directory.path().join("cgroup.kill");
        std::fs::write(&kill, b"").unwrap();
        let (completion_tx, mut result) = tokio::sync::watch::channel(None);
        defer_child_cleanup_with_budget(
            CleanupRegistration { completion_tx },
            Box::new(child),
            Box::new(SessionKeeps {
                require_lifetime_boundary: true,
                ..Default::default()
            }),
            std::time::Duration::ZERO,
        );
        assert!(
            result
                .wait_for(Option::is_some)
                .await
                .unwrap()
                .as_ref()
                .unwrap()
                .result
                .is_err()
        );
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(20),
                wait_for_retained_pins()
            )
            .await
            .is_err()
        );
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while std::fs::read(&kill).unwrap() != b"1" {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("deferred kill did not repeat the post-reap cgroup sweep");
        std::fs::write(directory.path().join("cgroup.events"), b"populated 0\n").unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(10), wait_for_retained_pins())
            .await
            .unwrap()
            .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn inconclusive_roster_reports_failure_and_retains_pin_until_empty() {
        if crate::testutil::run_in_isolated_test_process(
            "runtime::launch::cleanup::tests::inconclusive_roster_reports_failure_and_retains_pin_until_empty",
        ) {
            return;
        }
        let mut child = reaped_child().await;
        let directory = tempfile::tempdir().unwrap();
        // Inject a directory with an unreadable roster, then publish the
        // normal cgroup.events empty evidence without touching a live cgroup.
        child.lifetime_cgroup = Some(crate::warden::cgroup::LifetimeCgroup {
            dir: directory.path().to_owned(),
            fd: std::fs::File::open(directory.path()).unwrap(),
        });
        let (keeps, pin) = test_pin();
        let (completion_tx, mut result) = tokio::sync::watch::channel(None);
        defer_child_cleanup_with_budget(
            CleanupRegistration { completion_tx },
            Box::new(child),
            keeps,
            std::time::Duration::ZERO,
        );
        let done = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            result.wait_for(Option::is_some),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            matches!(&*done, Some(CleanupOutcome { reaped: false, result: Err(error) }) if error.contains("retains process handles and pins"))
        );
        drop(done);
        assert!(pin.upgrade().is_some());
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(20),
                wait_for_retained_pins()
            )
            .await
            .is_err()
        );
        std::fs::write(directory.path().join("cgroup.events"), b"populated 0\n").unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(10), wait_for_retained_pins())
            .await
            .unwrap()
            .unwrap();
        assert!(pin.upgrade().is_none());
    }

    struct DropProbe {
        entered: std::sync::mpsc::Sender<()>,
        release: std::sync::mpsc::Receiver<()>,
    }

    impl tokio::io::AsyncRead for DropProbe {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Drop for DropProbe {
        fn drop(&mut self) {
            let _ = self.entered.send(());
            let _ = self
                .release
                .recv_timeout(std::time::Duration::from_secs(10));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deferred_completion_waits_for_child_resources_to_drop() {
        let warden = crate::warden::Warden::new(crate::policy::Policy::default());
        #[cfg(windows)]
        let argv = vec![
            crate::trusted_path::system32_path("cmd.exe")
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned(),
            "/d".into(),
            "/c".into(),
            "exit 0".into(),
        ];
        #[cfg(unix)]
        let argv = vec!["/bin/sh".into(), "-c".into(), "exit 0".into()];
        let mut child = warden.spawn_unsandboxed_async(&argv).unwrap();
        let (entered, dropping) = std::sync::mpsc::channel();
        let (release, hold) = std::sync::mpsc::channel();
        child.stdout = Some(Box::new(DropProbe {
            entered,
            release: hold,
        }));
        // Observe just this operation; other tests can drain concurrently.
        let (completion_tx, mut finished) = tokio::sync::watch::channel(None);
        defer_child_cleanup(
            CleanupRegistration { completion_tx },
            Box::new(child),
            Box::default(),
        );
        dropping
            .recv_timeout(std::time::Duration::from_secs(15))
            .expect("child Drop started");
        let early = finished.borrow().is_some();
        release.send(()).unwrap();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            finished.wait_for(Option::is_some),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            *result,
            Some(CleanupOutcome {
                reaped: true,
                result: Ok(())
            })
        );
        assert!(
            !early,
            "drain completed before the child's resources were released"
        );
    }
}

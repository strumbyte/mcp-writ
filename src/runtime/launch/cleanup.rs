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

/// A CLI must keep the process alive for outstanding pins even after an
/// inconclusive cleanup result has been published. Verified guest PID 1
/// can exit with its pins held: the kernel then tears down its namespace.
static RETAINED_PINS: std::sync::LazyLock<tokio::sync::watch::Sender<usize>> =
    std::sync::LazyLock::new(|| tokio::sync::watch::channel(0).0);

#[doc(hidden)]
pub async fn wait_for_retained_pins() {
    let mut pins = RETAINED_PINS.subscribe();
    let _ = pins.wait_for(|count| *count == 0).await;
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
    tokio::task::spawn_blocking(move || {
        drop(child);
        drop(keeps);
    })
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
    let hold_process = pins_required && !child.owns_guest_pid_namespace();
    #[cfg(not(target_os = "linux"))]
    let hold_process = pins_required;
    if hold_process {
        RETAINED_PINS.send_modify(|count| *count += 1);
    }
    // A shutdown caller may abandon its runtime after receiving an error.
    // Keep the owner on a process-lifetime executor so its child, backend
    // handles and entrypoint pins survive that cancellation.
    static OWNERS: std::sync::OnceLock<Result<tokio::runtime::Runtime, std::io::Error>> =
        std::sync::OnceLock::new();
    let runtime = match OWNERS.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("writ-cleanup")
            .enable_all()
            .build()
    }) {
        Ok(runtime) => runtime,
        Err(error) => {
            // No worker is available to prove exit. Process exit is then the
            // only safe release point for these OS-owned handles and pins.
            std::mem::forget((child, keeps));
            registration.complete(false, Err(format!("cannot start deferred cleanup owner: {error}; resources retained until process exit")));
            return;
        }
    };
    runtime.spawn(async move {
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
        if hold_process {
            RETAINED_PINS.send_modify(|count| *count -= 1);
        }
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
    async fn inconclusive_roster_reports_failure_and_retains_pin_until_empty() {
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

//! Bounded child termination and deferred pin-owning cleanup for failed launches.

use crate::warden::{DescendantCleanupState, RunningChild};

use super::SessionKeeps;

/// The reap budget [`super::Launched::abort`] gives `kill → wait` — the same
/// 5-second grace `forward_signal_with_grace` uses for signal handling.
/// Past it the abort proceeds without the reap and the audit bracket
/// records `kill_unconfirmed` rather than `killed`.
const ABORT_REAP_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// Total retry budget for pinned sessions whose backend cannot prove
/// descendant exit (no cgroup, no Job object — e.g. non-Linux Unix). The
/// evidence can never arrive, so the loop only buys extra best-effort
/// sweep passes; past the budget the pins are released with an explicit
/// degradation report instead of hanging the process forever.
const UNSUPPORTED_SWEEP_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);

/// Shared completion state for one deferred child cleanup. Entries stay
/// visible in the registry while work is pending; a waiter cancellation
/// therefore cannot make a second waiter believe nothing is outstanding.
struct DeferredCleanup {
    completion: tokio::sync::watch::Receiver<bool>,
}

/// Registration for one child-cleanup operation. The entry exists before
/// the first cleanup await, so a failing-exit drain cannot race a detached
/// owner that has not yet had a chance to register its work.
pub(super) struct CleanupRegistration {
    completion_tx: tokio::sync::watch::Sender<bool>,
}

impl CleanupRegistration {
    pub(super) fn complete(self) {
        self.completion_tx.send_replace(true);
    }
}

pub(super) fn register_cleanup() -> CleanupRegistration {
    let (completion_tx, completion_rx) = tokio::sync::watch::channel(false);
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
/// task retries termination rather than merely observing exit: Unix `kill`
/// sweeps process-group descendants before signaling, and Windows job
/// termination is retried through the same operation. The pins drop only
/// after leader exit is observed and one final bounded descendant/job
/// cleanup retry has run; an unkillable workload therefore never reopens
/// the pinned-entrypoint replace window.
pub(super) fn defer_child_cleanup(
    registration: CleanupRegistration,
    mut child: Box<RunningChild>,
    keeps: Box<SessionKeeps>,
) {
    async fn finish_confirmed_exit(child: &mut RunningChild, pins_required: bool) {
        // `try_wait`/`wait` confirm only the leader's status. Keep retrying
        // bounded termination while a supported backend still reports live
        // descendants or cannot produce its roster. An unsupported backend
        // can never answer the question at all: after the waiver-scoped
        // sweep budget below the pins are released with an explicit error —
        // an operator who waived `require_lifetime_boundary` has already
        // accepted best-effort teardown, but the cleanup must never hang
        // the process forever waiting for evidence that cannot exist.
        let mut unsupported_deadline: Option<std::time::Instant> = None;
        loop {
            match child.descendant_cleanup_state() {
                DescendantCleanupState::ConfirmedEmpty => return,
                DescendantCleanupState::Live | DescendantCleanupState::Unconfirmed => {
                    let _ = tokio::time::timeout(ABORT_REAP_GRACE, child.kill()).await;
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
                DescendantCleanupState::Unsupported if !pins_required => return,
                DescendantCleanupState::Unsupported => {
                    // Admission invariant: a launch can only reach this arm
                    // with an explicit waiver. Strict-policy supervised
                    // launches never do — Linux native requires the cgroup
                    // adoption before spawn, the namespaced route's pidns
                    // boundary is modeled as real evidence in
                    // `descendant_cleanup_state`, Windows spawns carry the
                    // mandatory Job object, and macOS refuses the supervised
                    // launch pre-spawn. What remains is
                    // `sandbox.require_lifetime_boundary=#false` or an
                    // explicitly unsandboxed (`--dry-run`/skip) launch — the
                    // operator has already accepted best-effort teardown.
                    // Unsupported can never become `ConfirmedEmpty`, so the
                    // retry is pure margin: each pass repeats the best-effort
                    // process-group sweep for `UNSUPPORTED_SWEEP_BUDGET`, then
                    // the pins are released with the degradation stated on
                    // stderr/tracing rather than silently or never.
                    let deadline = unsupported_deadline.get_or_insert_with(|| {
                        std::time::Instant::now() + UNSUPPORTED_SWEEP_BUDGET
                    });
                    if std::time::Instant::now() >= *deadline {
                        let msg = "descendant cleanup unconfirmed: this backend cannot prove \
                                   descendant exit; releasing entrypoint pins after the bounded \
                                   best-effort sweep (an orphaned descendant may outlive them)";
                        tracing::error!(target: "mcp_writ::runtime::launch", "{msg}");
                        eprintln!("cleanup warning: {msg}");
                        return;
                    }
                    let _ = tokio::time::timeout(ABORT_REAP_GRACE, child.kill()).await;
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
        }
    }

    let pins_required = keeps.requires_confirmed_descendants();
    let task = tokio::spawn(async move {
        // Neither backend's `wait` is a bounded operation here: Unix
        // `child.kill()` itself waits for the leader and Windows `wait`
        // parks a blocking thread on `WaitForSingleObject`. An unkillable
        // or driver-wedged child would therefore prevent termination from
        // being retried. Poll the non-blocking status probe instead, bound
        // every termination attempt, and loop back to another sweep when
        // the leader does not become observable.
        'cleanup: loop {
            if matches!(child.try_wait_after_descendant_retry(), Ok(Some(_))) {
                finish_confirmed_exit(&mut child, pins_required).await;
                break;
            }
            let _ = tokio::time::timeout(ABORT_REAP_GRACE, child.kill()).await;
            let deadline = std::time::Instant::now() + ABORT_REAP_GRACE;
            while std::time::Instant::now() < deadline {
                match child.try_wait_after_descendant_retry() {
                    Ok(Some(_)) => {
                        finish_confirmed_exit(&mut child, pins_required).await;
                        break 'cleanup;
                    }
                    Ok(None) => {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                    // A wait-probe error is not proof of exit. Stop polling
                    // this attempt and retry termination instead of waiting
                    // forever behind an unanswerable status.
                    Err(_) => {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        break;
                    }
                }
            }
        }
        drop(keeps);
        // Publish termination only after the retry loops above have
        // confirmed the backend state required for these pins. The
        // JoinHandle is deliberately detached: registry state, not the
        // first waiter, owns completion visibility.
        registration.complete();
    });
    drop(task);
}

/// Wait until every deferred child cleanup has confirmed termination. The
/// failing-exit path calls this after report/audit publication, preserving
/// the fast user-visible failure while making `std::process::exit` unable to
/// abandon a live workload or release its pins early. A closed completion
/// channel before `true` is an explicit cleanup failure, never a confirmed
/// drain.
#[doc(hidden)]
pub async fn wait_for_deferred_cleanups() -> Result<(), String> {
    loop {
        let entries: Vec<std::sync::Arc<DeferredCleanup>> = DEFERRED_CLEANUPS
            .lock()
            .expect("deferred cleanup registry poisoned")
            .clone();
        if entries.is_empty() {
            break;
        }
        let mut failed = false;
        for entry in &entries {
            let mut completion = entry.completion.clone();
            if !*completion.borrow() && completion.wait_for(|done| *done).await.is_err() {
                failed = true;
            }
        }
        DEFERRED_CLEANUPS
            .lock()
            .expect("deferred cleanup registry poisoned")
            .retain(|entry| {
                let in_snapshot = entries
                    .iter()
                    .any(|snap| std::sync::Arc::ptr_eq(snap, entry));
                !in_snapshot || !*entry.completion.borrow()
            });
        if failed {
            return Err(
                "a deferred child cleanup owner ended without confirming teardown".to_string(),
            );
        }
    }
    #[cfg(target_os = "linux")]
    crate::warden::namespaced::drain_startup_cleanups().await?;
    Ok(())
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

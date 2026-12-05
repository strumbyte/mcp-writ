//! Unix descendant sweep generations and their cancellation-independent completion.

#[cfg(target_os = "linux")]
use super::super::cgroup::CgroupView;
#[cfg(target_os = "linux")]
use super::reap::kill_orphan_descendants;
use super::reap::kill_unix_process_group;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use super::reap::{capture_frozen_descendants, kill_process_identities};

/// Owned inputs for one Unix descendant sweep. The sweep runs on a
/// dedicated detached thread owned by [`DescendantSweepCoordinator`]:
/// caller cancellation can abandon the wait, but never the capture/kill
/// work itself.
#[cfg(unix)]
#[derive(Clone)]
pub(super) struct DescendantSweep {
    pub(super) leader_pid: Option<u32>,
    pub(super) pgid: u32,
    pub(super) reaped: bool,
    #[cfg(target_os = "linux")]
    pub(super) lifetime_cgroup: Option<CgroupView>,
}

#[cfg(all(test, unix))]
type BeforeSweepHook = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);

#[cfg(all(test, unix))]
static BEFORE_SWEEP_HOOK: std::sync::LazyLock<std::sync::Mutex<Option<BeforeSweepHook>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(None));

/// Test-only synchronization point before a sweep's first signal. The
/// hook is consumed once, so a test can prove state already published at
/// this point and then release the detached sweep.
#[cfg(all(test, unix))]
pub(super) fn install_before_sweep_hook(
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
) {
    *BEFORE_SWEEP_HOOK.lock().unwrap() = Some((entered, release));
}

#[cfg(unix)]
impl DescendantSweep {
    /// Whether this generation has any signal work. A reaped leader
    /// forbids process-group/ancestry signaling; on macOS there is then
    /// no backend left for a retry to act on. Linux may still have the
    /// authoritative cgroup roster.
    pub(super) fn is_noop(&self) -> bool {
        if !self.reaped {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            self.lifetime_cgroup.is_none()
        }
        #[cfg(not(target_os = "linux"))]
        {
            true
        }
    }

    pub(super) fn run(self) {
        #[cfg(test)]
        if let Some((entered, release)) = BEFORE_SWEEP_HOOK.lock().unwrap().take() {
            let _ = entered.send(());
            let _ = release.recv();
        }
        // Freeze and snapshot the parent-linked tree *before* any kill
        // that can end the leader: while the leader is still up a
        // `setsid`/`setpgid` escapee is still ppid-linked and
        // collectible. Killing the leader first — the old async
        // ordering — let it reparent before the detached scan ever ran.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let descendants = if self.reaped {
            Vec::new()
        } else {
            self.leader_pid
                .map(|pid| capture_frozen_descendants(pid, self.pgid))
                .unwrap_or_default()
        };
        #[cfg(target_os = "linux")]
        if let Some(cg) = &self.lifetime_cgroup {
            // cgroup membership cannot be shed by setsid/setpgid or
            // reparenting — this is the authoritative descendant sweep.
            // A residue means members outlived the bounded drain: warn
            // rather than let teardown read as clean.
            if cg.kill_members() > 0 {
                tracing::warn!(
                    "lifetime cgroup still lists workload members after \
                     the kill sweep — orphaned descendants may outlive \
                     this teardown"
                );
            }
        }
        if self.reaped {
            return;
        }
        // The process-group kill is the first non-cgroup escalation:
        // it ends the leader and same-group members in one syscall while
        // captured escapees remain stopped. Only then are those escapees
        // killed individually, each identity-revalidated immediately
        // before SIGKILL so a recycled pid is never knowingly signaled.
        kill_unix_process_group(self.pgid);
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            kill_process_identities(&descendants);
            // A captured descendant's kill is not proven by the leader's
            // exit status or by retaining the leader zombie. Probe each
            // recorded process identity after the signal; a bounded yield
            // loop accommodates the kernel's asynchronous teardown without
            // treating absence of evidence as confirmation.
            for &identity in &descendants {
                let mut gone = super::reap::process_identity_definitely_gone(identity);
                for _ in 0..64 {
                    if gone {
                        break;
                    }
                    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                    unsafe { libc::sched_yield() };
                    gone = super::reap::process_identity_definitely_gone(identity);
                }
                if !gone {
                    tracing::warn!(
                        pid = identity.pid,
                        "captured descendant identity remains present or unreadable after the teardown sweep"
                    );
                }
            }
        }
        #[cfg(target_os = "linux")]
        if self.lifetime_cgroup.is_none() {
            // Anything orphaned onto this guard (subreaper) before or
            // during the kill, plus descendants forked between the
            // snapshot and the group kill — scoped to foreign-group
            // children so a plainly spawned child of this process is
            // never touched.
            kill_orphan_descendants(self.pgid);
        }
    }
}

/// Shared completion for one active sweep generation. Synchronous
/// teardown waits on the condvar; async teardown waits on the watch
/// channel. Neither depends on a Tokio worker staying alive, so a
/// caller timeout cannot cancel the underlying signal work.
#[cfg(unix)]
pub(in crate::warden) struct DescendantSweepRun {
    done: std::sync::Mutex<bool>,
    condvar: std::sync::Condvar,
    completion: tokio::sync::watch::Sender<bool>,
}

#[cfg(unix)]
impl DescendantSweepRun {
    fn finish(&self) {
        {
            let mut done = self.done.lock().unwrap_or_else(|e| e.into_inner());
            *done = true;
        }
        self.condvar.notify_all();
        // `send` is a no-op when no receiver currently exists. Completion
        // must instead be recorded unconditionally: many sweeps finish
        // before their async caller subscribes (or are only ever observed
        // synchronously), and a later subscriber still has to see `true`.
        self.completion.send_replace(true);
    }

    pub(super) fn wait_sync(&self) {
        let mut done = self.done.lock().unwrap_or_else(|e| e.into_inner());
        while !*done {
            done = self.condvar.wait(done).unwrap_or_else(|e| e.into_inner());
        }
    }

    pub(super) fn is_done(&self) -> bool {
        *self.completion.borrow()
    }

    pub(super) async fn wait_async(&self) {
        let mut rx = self.completion.subscribe();
        if *rx.borrow() {
            return;
        }
        // A closed channel can only mean worker teardown after a panic;
        // treat it as completion of the wait rather than parking forever.
        let _ = rx.wait_for(|done| *done).await;
    }
}

#[cfg(unix)]
struct DescendantSweepCoordinatorInner {
    active: Option<std::sync::Arc<DescendantSweepRun>>,
}

/// Per-child serializer for descendant sweeps. At most one generation
/// is active: concurrent requests share its completion, while a request
/// after completion may start a fresh generation. This is what makes
/// termination retries timeout-independent — a timed-out caller never
/// leaves overlapping scans racing the retry's signal pass.
#[cfg(unix)]
pub(in crate::warden) struct DescendantSweepCoordinator {
    inner: std::sync::Arc<std::sync::Mutex<DescendantSweepCoordinatorInner>>,
}

#[cfg(unix)]
type SweepWork = std::sync::Arc<std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>>;

/// Executes its queued sweep if Tokio drops a `spawn_blocking` closure
/// without running it (documented runtime-shutdown behavior in Tokio: the
/// returned JoinHandle can remain unresolved). The worker disarms the guard
/// as its first action; normal execution therefore still happens exactly
/// once, while closure destruction itself becomes the fallback owner.
#[cfg(unix)]
struct BlockingDropFallback {
    work: SweepWork,
    run: std::sync::Arc<DescendantSweepRun>,
    inner: std::sync::Arc<std::sync::Mutex<DescendantSweepCoordinatorInner>>,
    armed: std::sync::atomic::AtomicBool,
}

#[cfg(unix)]
impl Drop for BlockingDropFallback {
    fn drop(&mut self) {
        if !self.armed.swap(false, std::sync::atomic::Ordering::AcqRel) {
            return;
        }
        let work = self.work.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(work) = work {
            DescendantSweepCoordinator::execute(work, self.run.clone(), self.inner.clone());
        }
    }
}

#[cfg(unix)]
impl DescendantSweepCoordinator {
    pub(in crate::warden) fn new() -> Self {
        Self {
            inner: std::sync::Arc::new(std::sync::Mutex::new(DescendantSweepCoordinatorInner {
                active: None,
            })),
        }
    }

    fn execute(
        work: Box<dyn FnOnce() + Send>,
        run: std::sync::Arc<DescendantSweepRun>,
        inner: std::sync::Arc<std::sync::Mutex<DescendantSweepCoordinatorInner>>,
    ) {
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
        // The scan/signal work is complete at this point. Clear the
        // generation before publishing completion so the next caller
        // cannot join a run that is already finished merely because the
        // completion/notification ordering raced the registry update.
        {
            let mut guard = inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard
                .active
                .as_ref()
                .is_some_and(|active| std::sync::Arc::ptr_eq(active, &run))
            {
                guard.active = None;
            }
        }
        run.finish();
        if let Err(payload) = panic {
            std::panic::resume_unwind(payload);
        }
    }

    /// The generation currently occupying the coordinator, if any. Pollers
    /// use this to defer reaping while an earlier generation is still
    /// scanning/signaling, even when their cached generation handle already
    /// belongs to an older completed pass.
    pub(crate) fn active_run(&self) -> Option<std::sync::Arc<DescendantSweepRun>> {
        let guard = self.inner.lock().expect("descendant sweep mutex poisoned");
        guard.active.clone()
    }

    /// Start `work` as a new generation unless one is already active.
    /// The closure parameter keeps the coordinator testable without a
    /// process-table timing dependency: production passes exactly one
    /// `DescendantSweep::run` closure, while tests can block and release
    /// a controlled generation through this same path. `inline` is only
    /// for a generation already known to contain no signal work (a
    /// reaped macOS leader); it avoids thread churn in endless cleanup
    /// retries without weakening deduplication.
    pub(super) fn start(
        &self,
        work: impl FnOnce() + Send + 'static,
        inline: bool,
    ) -> std::sync::Arc<DescendantSweepRun> {
        let run = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(active) = &guard.active {
                return active.clone();
            }
            let (tx, _rx) = tokio::sync::watch::channel(false);
            let run = std::sync::Arc::new(DescendantSweepRun {
                done: std::sync::Mutex::new(false),
                condvar: std::sync::Condvar::new(),
                completion: tx,
            });
            guard.active = Some(run.clone());
            run
        };

        // Keep the closure recoverable if thread creation fails: unlike
        // `thread::spawn`, `Builder::spawn` returns the error but not the
        // closure it consumed. There is still only one consumer — either
        // the detached worker or the inline fallback.
        let work_slot = std::sync::Arc::new(std::sync::Mutex::new(Some(
            Box::new(work) as Box<dyn FnOnce() + Send>
        )));
        if inline {
            let work = work_slot.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(work) = work {
                Self::execute(work, run.clone(), self.inner.clone());
            }
            return run;
        }

        let thread_work = work_slot.clone();
        let thread_run = run.clone();
        let thread_inner = self.inner.clone();
        let spawned = std::thread::Builder::new()
            .name("mcpw-sweep".to_string())
            .spawn(move || {
                let work = thread_work.lock().unwrap_or_else(|e| e.into_inner()).take();
                if let Some(work) = work {
                    Self::execute(work, thread_run, thread_inner);
                }
            });
        if let Err(error) = spawned {
            if inline {
                // A generation with no signal work is already a cheap
                // metadata pass; inline execution avoids depending on
                // runtime availability during synchronous Drop.
                if let Some(work) = work_slot.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    Self::execute(work, run.clone(), self.inner.clone());
                }
            } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
                // Keep the closure in `work_slot`: either the blocking worker
                // claims it, or `BlockingDropFallback` claims it if runtime
                // shutdown discards the queued closure before execution.
                tracing::warn!(
                    "failed to spawn descendant sweep thread ({error}); using the blocking worker"
                );
                let thread_run = run.clone();
                let thread_inner = self.inner.clone();
                let fallback = std::sync::Arc::new(BlockingDropFallback {
                    work: work_slot.clone(),
                    run: thread_run.clone(),
                    inner: thread_inner.clone(),
                    armed: std::sync::atomic::AtomicBool::new(true),
                });
                handle.spawn_blocking(move || {
                    let work = work_slot.lock().unwrap_or_else(|e| e.into_inner()).take();
                    fallback
                        .armed
                        .store(false, std::sync::atomic::Ordering::Release);
                    if let Some(work) = work {
                        Self::execute(work, thread_run, thread_inner);
                    }
                });
            } else {
                // Synchronous teardown outside a runtime has no worker it
                // can borrow. Only this synchronous fallback takes the closure
                // directly; the Tokio path leaves it recoverable in the slot.
                tracing::warn!(
                    "failed to spawn descendant sweep thread outside a runtime ({error}); running inline"
                );
                if let Some(work) = work_slot.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    Self::execute(work, run.clone(), self.inner.clone());
                }
            }
        }
        run
    }
}

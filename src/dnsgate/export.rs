//! Coalesced asynchronous publication of dynamic allow-list snapshots.
//!
//! Query tasks only publish a generation number. One blocking worker performs
//! the filesystem write, so a slow or stuck export sink cannot serialize DNS
//! resolutions behind durable I/O.
//!
//! Lifecycle invariant: one live publisher per export path per process. The
//! worker's snapshot content is captured when the write runs, so writes can
//! never be stale for the *same* allow list — but a *different* list reusing
//! the path while a retired worker is still in flight would let that worker's
//! late rename overwrite the replacement's snapshot. `shutdown` deliberately
//! does not wait for the in-flight write (a stuck fsync must not hang gate
//! teardown; `drain` is the separate, deadline-bounded wait for requested
//! work), so the process-wide path registry below refuses the overlap
//! instead: reusing a path is a programming error until the previous worker
//! has actually exited — reported as a recoverable [`std::io::ErrorKind::ResourceBusy`]
//! startup error, since the path frees the moment the retired worker exits.
//! Across processes the same ordering comes for free — process exit kills
//! the worker thread, and the atomic rename either landed or did not.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;

use tokio::sync::watch;

use super::allowlist::DynamicAllowList;

/// First delay before re-attempting a failed export. A transient sink
/// error (a briefly busy filesystem, a short-lived permission race)
/// must not cost the generation it failed: the snapshot contents are
/// security authority, so a failed write is retried rather than
/// retired — but never in a tight loop, which is what the backoff is
/// for. The initial delay stays well below the unotify consumer's
/// 500 ms publication wait so one transient failure can still recover
/// inside a parked connect's window.
const EXPORT_RETRY_INITIAL: Duration = Duration::from_millis(100);
/// Cap on the retry backoff — a persistently failing sink is retried
/// indefinitely (a missing snapshot must never silently stand), but
/// never more often than this.
const EXPORT_RETRY_MAX: Duration = Duration::from_secs(5);

struct Shared {
    state: Mutex<State>,
    condvar: Condvar,
}

struct State {
    /// `None` until the first publication is requested — a startup
    /// request legitimately carries generation 0 (a fresh allow list),
    /// which a u64 cell initialized to 0 could not distinguish from
    /// "nothing requested yet".
    requested_generation: Option<u64>,
    shutdown: bool,
}

/// Export paths with a live worker in this process. Keyed by the path
/// as spelled — a best-effort in-process guard, not a filesystem
/// identity check; the operator contract (one producing gate per
/// snapshot path) is what covers differently-spelled duplicates.
fn active_export_paths() -> &'static Mutex<HashSet<PathBuf>> {
    static ACTIVE: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    ACTIVE.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Returns the path to the registry when the worker holding it exits —
/// worker exit is the precise moment no further write can be in flight,
/// because every write happens synchronously inside the worker thread.
/// Tolerates a poisoned registry lock: poisoning means the process is
/// already unwinding, and a leaked entry only ever *refuses* a later
/// overlapping publisher — the fail-safe direction.
struct PathClaim(PathBuf);

impl Drop for PathClaim {
    fn drop(&mut self) {
        if let Ok(mut active) = active_export_paths().lock() {
            active.remove(&self.0);
        }
    }
}

/// Bounded publisher for allow-list snapshots. Requests coalesce in the
/// shared generation cell: no matter how often queries publish, at most one
/// newest generation is queued for the single worker.
pub(crate) struct ExportPublisher {
    shared: Arc<Shared>,
    /// Newest generation durably exported; closes when the worker exits.
    retired: watch::Receiver<Option<u64>>,
    _worker: JoinHandle<()>,
}

impl ExportPublisher {
    /// Start publishing `allowlist` to `path`. Fails with
    /// [`std::io::ErrorKind::ResourceBusy`] when the path still has a
    /// live export worker in this process — the retirement ordering the
    /// module docs describe makes overlap a caller error, but a *recoverable*
    /// one: the path frees the moment the retired worker exits, so a
    /// gate restart can retry instead of dying on a panic in library code.
    pub(crate) fn start(allowlist: Arc<DynamicAllowList>, path: PathBuf) -> std::io::Result<Self> {
        let inserted = {
            let mut active = active_export_paths()
                .lock()
                .expect("allowlist export path registry lock poisoned");
            active.insert(path.clone())
        };
        if !inserted {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ResourceBusy,
                format!(
                    "allowlist export path '{}' already has a live export worker in this \
                     process; reusing the path before the retired worker exits would let \
                     its in-flight export overwrite the replacement snapshot",
                    path.display()
                ),
            ));
        }
        let sink_path = path.clone();
        Ok(Self::with_sink(
            move |_target| {
                let attempt = allowlist.export_to_reporting_generation(&sink_path);
                (attempt.generation, attempt.result)
            },
            Some(PathClaim(path)),
        ))
    }

    #[cfg(test)]
    pub(crate) fn with_sink_for_test(
        sink: impl FnMut(u64) -> (u64, std::io::Result<()>) + Send + 'static,
    ) -> Self {
        Self::with_sink(sink, None)
    }

    /// `claim` stays inside the worker until it exits — the path is
    /// only ever free once no write can be in flight. On a spawn
    /// failure the closure (and the claim with it) drops before the
    /// panic propagates, so a failed start never leaks the registry
    /// entry.
    fn with_sink(
        sink: impl FnMut(u64) -> (u64, std::io::Result<()>) + Send + 'static,
        claim: Option<PathClaim>,
    ) -> Self {
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                requested_generation: None,
                shutdown: false,
            }),
            condvar: Condvar::new(),
        });
        let (retired_tx, retired) = watch::channel(None);
        let worker = spawn_worker(shared.clone(), sink, retired_tx, claim);
        Self {
            shared,
            retired,
            _worker: worker,
        }
    }

    /// Publish a live-table generation. This is intentionally O(1) and never
    /// waits for the export sink: the worker coalesces generations itself.
    /// Generation 0 is meaningful — it is the empty live table a freshly
    /// started gate must publish so a predecessor's snapshot cannot keep
    /// authorizing flows under a retired policy.
    pub(crate) fn request(&self, generation: u64) {
        let mut state = self
            .shared
            .state
            .lock()
            .expect("allowlist export state lock poisoned");
        if state
            .requested_generation
            .is_none_or(|current| generation > current)
        {
            state.requested_generation = Some(generation);
            self.shared.condvar.notify_one();
        }
    }

    /// Wait until every generation requested so far is exported, for at
    /// most `deadline`. Returns `false` when it is not: the sink is stuck
    /// or keeps failing, or the worker is gone. Call before
    /// [`Self::shutdown`], which abandons work that has not started.
    pub(crate) async fn drain(&self, deadline: Duration) -> bool {
        let requested = self
            .shared
            .state
            .lock()
            .expect("allowlist export state lock poisoned")
            .requested_generation;
        let mut retired = self.retired.clone();
        tokio::time::timeout(deadline, retired.wait_for(|retired| *retired >= requested))
            .await
            .is_ok_and(|exported| exported.is_ok())
    }

    /// Stop accepting work without waiting for an in-flight sink operation.
    pub(crate) fn shutdown(&self) {
        let mut state = self
            .shared
            .state
            .lock()
            .expect("allowlist export state lock poisoned");
        state.shutdown = true;
        self.shared.condvar.notify_one();
    }
}

impl Drop for ExportPublisher {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn spawn_worker(
    shared: Arc<Shared>,
    sink: impl FnMut(u64) -> (u64, std::io::Result<()>) + Send + 'static,
    retired: watch::Sender<Option<u64>>,
    claim: Option<PathClaim>,
) -> JoinHandle<()> {
    std::thread::Builder::new()
        .name("dnsgate-export".to_string())
        .spawn(move || run_worker(shared, sink, retired, claim))
        .expect("dnsgate allowlist export worker must spawn")
}

fn run_worker(
    shared: Arc<Shared>,
    mut sink: impl FnMut(u64) -> (u64, std::io::Result<()>),
    retired: watch::Sender<Option<u64>>,
    // Held, never read: dropping it at worker exit is what releases the
    // export path — the exact moment no write can be in flight anymore.
    _claim: Option<PathClaim>,
) {
    // `None` until the first export retires — before that, even a
    // generation-0 (empty table) request is unpublished work.
    let mut retired_generation: Option<u64> = None;
    // The requested generation whose last attempt failed, plus the
    // current retry backoff. A failed generation is *not* retired:
    // retiring it would leave whatever the snapshot previously held —
    // potentially a predecessor gate's unexpired grants — standing
    // until the next live-table mutation, and a quiet gate may never
    // mutate. Instead the same generation is retried under a bounded
    // backoff, and a newer request still pre-empts the wait.
    let mut failed_target: Option<u64> = None;
    let mut retry_backoff = EXPORT_RETRY_INITIAL;
    while let Some(target) =
        wait_for_target(&shared, retired_generation, failed_target, retry_backoff)
    {
        let (generation, result) = sink(target);
        match result {
            Ok(()) => {
                retired_generation = retired_generation.max(Some(generation));
                retired.send_replace(retired_generation);
                failed_target = None;
                retry_backoff = EXPORT_RETRY_INITIAL;
            }
            Err(e) => {
                // The first failure of a generation is operator-visible;
                // its retries are debug noise until a newer generation
                // fails — a persistently broken sink must not spam the
                // error log every few seconds.
                if failed_target == Some(target) {
                    tracing::debug!(
                        generation,
                        target,
                        error = %e,
                        "dns-gate allow list export retry failed"
                    );
                } else {
                    tracing::error!(
                        generation,
                        target,
                        error = %e,
                        "dns-gate allow list export failed"
                    );
                }
                failed_target = Some(target);
                retry_backoff = (retry_backoff * 2).min(EXPORT_RETRY_MAX);
            }
        }
    }
}

fn wait_for_target(
    shared: &Shared,
    retired_generation: Option<u64>,
    failed_target: Option<u64>,
    retry_backoff: Duration,
) -> Option<u64> {
    let mut state = shared
        .state
        .lock()
        .expect("allowlist export state lock poisoned");
    loop {
        if state.shutdown {
            return None;
        }
        if let Some(requested) = state.requested_generation
            && retired_generation.is_none_or(|retired| requested > retired)
        {
            if failed_target != Some(requested) {
                return Some(requested);
            }
            // This generation already failed once — wait out the retry
            // backoff, but wake early when a newer generation (or
            // shutdown) lands: fresh work never waits behind a retry.
            let (guard, timeout) = shared
                .condvar
                .wait_timeout(state, retry_backoff)
                .expect("allowlist export state lock poisoned");
            state = guard;
            if state.shutdown {
                return None;
            }
            if timeout.timed_out() {
                return state.requested_generation.filter(|requested| {
                    retired_generation.is_none_or(|retired| *requested > retired)
                });
            }
            continue;
        }
        state = shared
            .condvar
            .wait(state)
            .expect("allowlist export state lock poisoned");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    async fn assert_worker_stops(publisher: &ExportPublisher) {
        for _ in 0..200 {
            if publisher._worker.is_finished() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("allowlist export worker did not stop");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn burst_requests_coalesce_to_bounded_exports() {
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (completed_tx, completed_rx) = mpsc::channel();
        let attempts = Arc::new(AtomicUsize::new(0));
        let sink_attempts = attempts.clone();
        let mut first_call = true;
        let publisher = ExportPublisher::with_sink_for_test(move |target| {
            sink_attempts.fetch_add(1, Ordering::SeqCst);
            if first_call {
                first_call = false;
                started_tx.send(()).expect("first export start signal");
                release_rx.recv().expect("release first export");
            }
            completed_tx.send(target).expect("completed export signal");
            (target, Ok(()))
        });

        publisher.request(1);
        started_rx
            .recv_timeout(TEST_TIMEOUT)
            .expect("first export starts");
        for generation in 2..=32 {
            publisher.request(generation);
        }
        release_tx.send(()).expect("release first export");

        assert_eq!(
            completed_rx
                .recv_timeout(TEST_TIMEOUT)
                .expect("first export completes"),
            1
        );
        assert_eq!(
            completed_rx
                .recv_timeout(TEST_TIMEOUT)
                .expect("coalesced export completes"),
            32
        );
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            2,
            "the burst must collapse into the in-flight export plus one newest export"
        );

        publisher.shutdown();
        assert_worker_stops(&publisher).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn repeat_requests_for_one_generation_export_once() {
        let (completed_tx, completed_rx) = mpsc::channel();
        let attempts = Arc::new(AtomicUsize::new(0));
        let sink_attempts = attempts.clone();
        let publisher = ExportPublisher::with_sink_for_test(move |target| {
            sink_attempts.fetch_add(1, Ordering::SeqCst);
            completed_tx.send(target).expect("completed export signal");
            (target, Ok(()))
        });

        for _ in 0..16 {
            publisher.request(1);
        }
        assert_eq!(
            completed_rx
                .recv_timeout(TEST_TIMEOUT)
                .expect("generation export completes"),
            1
        );
        publisher.shutdown();
        assert_worker_stops(&publisher).await;
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "an unchanged generation must not be written repeatedly"
        );
    }

    #[test]
    fn blocked_sink_does_not_stall_tokio_runtime_shutdown() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("test runtime must build");
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let publisher = runtime.block_on(async {
            ExportPublisher::with_sink_for_test(move |target| {
                started_tx.send(()).expect("export start signal");
                release_rx.recv().expect("release blocked export");
                (target, Ok(()))
            })
        });

        publisher.request(1);
        started_rx
            .recv_timeout(TEST_TIMEOUT)
            .expect("blocked export starts");
        publisher.shutdown();

        let (dropped_tx, dropped_rx) = mpsc::channel();
        let runtime_drop = std::thread::spawn(move || {
            drop(runtime);
            let _ = dropped_tx.send(());
        });
        if dropped_rx.recv_timeout(TEST_TIMEOUT).is_err() {
            let _ = release_tx.send(());
            let _ = dropped_rx.recv_timeout(TEST_TIMEOUT);
            panic!("tokio runtime shutdown waited for a blocked export sink");
        }
        runtime_drop.join().expect("runtime drop thread");
        release_tx.send(()).expect("release blocked export");
        for _ in 0..200 {
            if publisher._worker.is_finished() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("allowlist export worker did not stop");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn blocked_sink_does_not_stall_requests_or_shutdown() {
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (finished_tx, finished_rx) = mpsc::channel();
        let publisher = Arc::new(ExportPublisher::with_sink_for_test(move |target| {
            started_tx.send(()).expect("export start signal");
            release_rx.recv().expect("release blocked export");
            (target, Ok(()))
        }));

        publisher.request(1);
        started_rx
            .recv_timeout(TEST_TIMEOUT)
            .expect("blocked export starts");

        let requester = {
            let publisher = publisher.clone();
            std::thread::spawn(move || {
                for generation in 2..=64 {
                    publisher.request(generation);
                }
                publisher.shutdown();
                finished_tx.send(()).expect("requester completion signal");
            })
        };
        finished_rx
            .recv_timeout(TEST_TIMEOUT)
            .expect("generation publication and shutdown must not wait for the sink");
        requester.join().expect("requester thread");
        assert!(
            !publisher._worker.is_finished(),
            "the test sink must still be blocked when shutdown returns"
        );

        release_tx.send(()).expect("release blocked export");
        assert_worker_stops(&publisher).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn initial_generation_zero_request_exports() {
        // Startup publication: a fresh allow list is generation 0, and
        // requesting it must still reach the worker — otherwise a
        // replacement gate could never overwrite its predecessor's
        // snapshot until the first mutation.
        let (completed_tx, completed_rx) = mpsc::channel();
        let publisher = ExportPublisher::with_sink_for_test(move |target| {
            completed_tx.send(target).expect("completed export signal");
            (target, Ok(()))
        });

        publisher.request(0);
        assert_eq!(
            completed_rx
                .recv_timeout(TEST_TIMEOUT)
                .expect("generation-0 export completes"),
            0
        );
        publisher.shutdown();
        assert_worker_stops(&publisher).await;
    }

    /// A failed export must not retire its generation: the worker
    /// retries the same generation under backoff until the write
    /// lands — otherwise whatever the snapshot previously held
    /// (potentially a predecessor gate's unexpired grants) would keep
    /// standing until the next live-table mutation.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn failed_export_is_retried_until_success() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let (completed_tx, completed_rx) = mpsc::channel();
        let sink_attempts = attempts.clone();
        let publisher = ExportPublisher::with_sink_for_test(move |target| {
            let attempt = sink_attempts.fetch_add(1, Ordering::SeqCst);
            if attempt == 0 {
                return (target, Err(std::io::Error::other("transient sink failure")));
            }
            completed_tx.send(target).expect("completed export signal");
            (target, Ok(()))
        });

        publisher.request(1);
        assert_eq!(
            completed_rx
                .recv_timeout(TEST_TIMEOUT)
                .expect("the failed generation is retried until it lands"),
            1
        );
        publisher.shutdown();
        assert_worker_stops(&publisher).await;
    }

    /// Fresh work never waits behind a failure backoff: a newer
    /// generation requested while the worker backs off pre-empts the
    /// remaining delay. The backoff is deliberately driven long first —
    /// after the fourth failure the worker waits 1.6 s, so generation
    /// 2 completing in a fraction of that time can only be
    /// notification-driven preemption, never ordinary timeout
    /// completion (which the first-failure backoff of 200 ms could not
    /// discriminate).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn newer_generation_preempts_retry_backoff() {
        let (failed_tx, failed_rx) = mpsc::channel();
        let (completed_tx, completed_rx) = mpsc::channel();
        let failures = Arc::new(AtomicUsize::new(0));
        let sink_failures = failures.clone();
        let publisher = ExportPublisher::with_sink_for_test(move |target| {
            if target == 1 && sink_failures.load(Ordering::SeqCst) < 4 {
                sink_failures.fetch_add(1, Ordering::SeqCst);
                failed_tx.send(()).expect("failure signal");
                return (target, Err(std::io::Error::other("transient sink failure")));
            }
            completed_tx.send(target).expect("completed export signal");
            (target, Ok(()))
        });

        publisher.request(1);
        // Failure 4 doubles the backoff to 1.6 s and puts the worker
        // into the timed wait; the signal fires inside the sink, so a
        // short settling delay afterwards places the request squarely
        // inside that wait rather than racing its entry.
        for _ in 0..4 {
            failed_rx
                .recv_timeout(TEST_TIMEOUT)
                .expect("generation 1 keeps failing");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        publisher.request(2);
        let requested_at = std::time::Instant::now();
        assert_eq!(
            completed_rx
                .recv_timeout(TEST_TIMEOUT)
                .expect("the newer generation exports without waiting out the backoff"),
            2
        );
        assert!(
            requested_at.elapsed() < Duration::from_millis(800),
            "generation 2 must pre-empt the 1.6 s backoff — completing only after it \
             expired means the wait never woke for fresh work"
        );
        publisher.shutdown();
        assert_worker_stops(&publisher).await;
    }

    /// Work requested before a drain survives the shutdown that follows
    /// it, including a generation still waiting out a failed attempt.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn drain_exports_requested_work_before_shutdown() {
        let exported = Arc::new(Mutex::new(Vec::new()));
        let sink_exported = exported.clone();
        let mut first_call = true;
        let publisher = ExportPublisher::with_sink_for_test(move |target| {
            if std::mem::take(&mut first_call) {
                return (target, Err(std::io::Error::other("transient sink failure")));
            }
            sink_exported.lock().expect("export log").push(target);
            (target, Ok(()))
        });

        assert!(
            publisher.drain(TEST_TIMEOUT).await,
            "nothing requested means nothing to wait for"
        );
        publisher.request(7);
        assert!(publisher.drain(TEST_TIMEOUT).await);
        publisher.shutdown();
        assert_eq!(*exported.lock().expect("export log"), [7]);
        assert_worker_stops(&publisher).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn drain_gives_up_on_a_stuck_or_failing_sink() {
        const DEADLINE: Duration = Duration::from_millis(200);
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let stuck = ExportPublisher::with_sink_for_test(move |target| {
            let _ = release_rx.recv();
            (target, Ok(()))
        });
        let failing = ExportPublisher::with_sink_for_test(|target| {
            (
                target,
                Err(std::io::Error::other("persistent sink failure")),
            )
        });
        for publisher in [&stuck, &failing] {
            publisher.request(1);
            let drained = tokio::time::timeout(TEST_TIMEOUT, publisher.drain(DEADLINE))
                .await
                .expect("the drain must respect its deadline");
            assert!(!drained, "an unexported generation must be reported");
            publisher.shutdown();
        }
        drop(release_tx);
        assert_worker_stops(&stuck).await;
        assert_worker_stops(&failing).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn overlapping_publisher_for_one_path_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("allowlist.json");
        let first = ExportPublisher::start(Arc::new(DynamicAllowList::new(4)), path.clone())
            .expect("first publisher starts");
        // While the first worker lives, a second publisher for the
        // same path is the lifecycle bug the registry exists to catch —
        // as a recoverable busy error, not a panic: the path frees
        // when the retired worker exits, so the caller can retry.
        let err = match ExportPublisher::start(Arc::new(DynamicAllowList::new(4)), path.clone()) {
            Ok(_) => panic!("an overlapping publisher must be refused"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), std::io::ErrorKind::ResourceBusy);

        first.shutdown();
        assert_worker_stops(&first).await;
        // Worker exit is the exact point no write can be in flight —
        // the path is free again for the replacement gate.
        for attempt in 0..200 {
            match ExportPublisher::start(Arc::new(DynamicAllowList::new(4)), path.clone()) {
                Ok(replacement) => {
                    replacement.shutdown();
                    return;
                }
                Err(e) => {
                    assert_eq!(e.kind(), std::io::ErrorKind::ResourceBusy);
                    assert!(attempt < 199, "path never freed after worker exit");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }
    }
}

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
//! teardown), so the process-wide path registry below refuses the overlap
//! instead: reusing a path is a programming error until the previous worker
//! has actually exited — reported as a recoverable [`std::io::ErrorKind::ResourceBusy`]
//! startup error, since the path frees the moment the retired worker exits.
//! Across processes the same ordering comes for free — process exit kills
//! the worker thread, and the atomic rename either landed or did not.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::JoinHandle;

use super::allowlist::DynamicAllowList;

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
        let worker = spawn_worker(shared.clone(), sink, claim);
        Self {
            shared,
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
    claim: Option<PathClaim>,
) -> JoinHandle<()> {
    std::thread::Builder::new()
        .name("dnsgate-export".to_string())
        .spawn(move || run_worker(shared, sink, claim))
        .expect("dnsgate allowlist export worker must spawn")
}

fn run_worker(
    shared: Arc<Shared>,
    mut sink: impl FnMut(u64) -> (u64, std::io::Result<()>),
    // Held, never read: dropping it at worker exit is what releases the
    // export path — the exact moment no write can be in flight anymore.
    _claim: Option<PathClaim>,
) {
    // `None` until the first export retires — before that, even a
    // generation-0 (empty table) request is unpublished work.
    let mut retired_generation: Option<u64> = None;
    while let Some(target) = wait_for_target(&shared, retired_generation) {
        let (generation, result) = sink(target);
        // A failed attempt still retires the generation it observed. A
        // persistent sink failure must not turn into a tight retry loop;
        // the next live-table mutation queues publication again.
        retired_generation = retired_generation.max(Some(generation));
        if let Err(e) = result {
            retired_generation = retired_generation.max(Some(target));
            tracing::error!(
                generation,
                target,
                error = %e,
                "dns-gate allow list export failed"
            );
        }
    }
}

fn wait_for_target(shared: &Shared, retired_generation: Option<u64>) -> Option<u64> {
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
            return Some(requested);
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

//! Process-lifetime executor for confirmed child teardown.

// Every asynchronous Warden launch acquires this executor before spawning.
// Keep only a successful initialization, so a transient setup failure can
// be retried by the next launch before it creates a workload.
static OWNERS: std::sync::Mutex<Option<tokio::runtime::Handle>> = std::sync::Mutex::new(None);

/// Owners whose process handles, filesystem grants or entrypoint pins must
/// outlive a reported launch failure. Register before scheduling any retry.
#[derive(Clone, Copy, Default)]
struct ExitOwners {
    active: usize,
    failed: bool,
    #[cfg(windows)]
    recorded: bool,
}

static EXIT_OWNERS: std::sync::LazyLock<tokio::sync::watch::Sender<ExitOwners>> =
    std::sync::LazyLock::new(|| tokio::sync::watch::channel(ExitOwners::default()).0);

pub(crate) struct ExitOwner(());

impl ExitOwner {
    pub(crate) fn register() -> Self {
        EXIT_OWNERS.send_modify(|owners| owners.active += 1);
        Self(())
    }
}

impl Drop for ExitOwner {
    fn drop(&mut self) {
        EXIT_OWNERS.send_modify(|owners| {
            owners.failed |= std::thread::panicking();
            owners.active -= 1;
        });
    }
}

pub(crate) async fn wait_for_exit_owners() -> Result<(), &'static str> {
    let mut owners = EXIT_OWNERS.subscribe();
    #[cfg(windows)]
    let pending = owners.borrow().active != 0;
    #[cfg(windows)]
    if pending {
        eprintln!("CLI exit is waiting for pending cleanup owners");
        if tokio::time::timeout(
            std::time::Duration::from_secs(5),
            owners.wait_for(|state| state.active == 0),
        )
        .await
        .is_err()
        {
            eprintln!(
                "cleanup is unresolved after 5 seconds; the CLI retains its local owners until cleanup is confirmed or safely recorded"
            );
        }
    }
    let state = owners
        .wait_for(|state| state.active == 0)
        .await
        .expect("process-owned exit registry");
    #[cfg(windows)]
    if state.recorded {
        return Err(
            "AppContainer cleanup is unresolved and durably recorded for the next host invocation",
        );
    }
    if state.failed {
        Err("a cleanup worker panicked; teardown could not be confirmed")
    } else {
        #[cfg(windows)]
        if pending {
            eprintln!("CLI exit finished waiting for cleanup owners");
        }
        Ok(())
    }
}

#[cfg(windows)]
pub(super) fn record_durable_recovery() {
    EXIT_OWNERS.send_modify(|owners| owners.recorded = true);
}

/// A cancelled waiter can leave a blocking operation holding the last child
/// reference. Its destructor may register a further cleanup. Count the producer
/// before scheduling it and keep it counted through the drop of its captures.
#[cfg(any(windows, test))]
pub(crate) fn owned_work<R>(work: impl FnOnce() -> R) -> impl FnOnce() -> R {
    // A queued task may be dropped without ever running. Field drop order
    // must release its captured resources before unregistering the producer.
    struct Registered<F> {
        work: F,
        _owner: ExitOwner,
    }
    impl<F> Registered<F> {
        fn run<R>(self) -> R
        where
            F: FnOnce() -> R,
        {
            (self.work)()
        }
    }
    let registered = Registered {
        work,
        _owner: ExitOwner::register(),
    };
    move || registered.run()
}

#[cfg(windows)]
pub(crate) fn defer_windows_cleanup(work: impl FnOnce() + Send + 'static) {
    handle().spawn_blocking(owned_work(work));
}

/// Register a cleanup owner whose retry waiting is asynchronous. Use this
/// for loops that repeatedly run a bounded blocking probe: the sleeping
/// retry state must not occupy one of the blocking threads another
/// profile's cleanup callback may need.
///
/// The owner and the work future ride in one struct whose field order is
/// the destruction order: the work — which captures the child/process
/// resources — is always dropped BEFORE the exit owner unregisters, even
/// when the runtime drops the spawned task without ever polling it (an
/// unpolled future is dropped where it was captured). Counting down first
/// could otherwise let the exit drain report completion while the resource
/// destructor still had cleanup to register.
#[cfg(windows)]
pub(crate) fn defer_windows_cleanup_task(
    work: impl std::future::Future<Output = ()> + Send + 'static,
) {
    struct Registered<F> {
        work: F,
        _owner: ExitOwner,
    }
    impl<F: std::future::Future> std::future::Future for Registered<F> {
        type Output = F::Output;

        fn poll(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Self::Output> {
            // SAFETY: `work` is structurally pinned: it is never moved out
            // of `Self`, and `Self` is not `Unpin`-shifting its fields.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { self.map_unchecked_mut(|this| &mut this.work) }.poll(cx)
        }
    }
    impl<F> Unpin for Registered<F> where F: Unpin {}
    let registered = Registered {
        work,
        _owner: ExitOwner::register(),
    };
    handle().spawn(registered);
}

pub(crate) fn prepare() -> std::io::Result<()> {
    prepare_executor(&OWNERS, || {
        // Start the OS thread explicitly: thread::Builder returns resource
        // exhaustion as an error. Wait for its I/O driver before allowing exec.
        let (ready, started) = std::sync::mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("writ-cleanup".into())
            .spawn(move || {
                match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => {
                        if ready.send(Ok(runtime.handle().clone())).is_ok() {
                            runtime.block_on(std::future::pending::<()>());
                        }
                    }
                    Err(error) => {
                        let _ = ready.send(Err(error));
                    }
                }
            })?;
        started.recv().map_err(std::io::Error::other)?
    })
}

fn prepare_executor(
    owner: &std::sync::Mutex<Option<tokio::runtime::Handle>>,
    build: impl FnOnce() -> std::io::Result<tokio::runtime::Handle>,
) -> std::io::Result<()> {
    let mut owner = owner.lock().expect("cleanup executor lock poisoned");
    if owner.is_none() {
        *owner = Some(build()?);
    }
    Ok(())
}

pub(crate) fn handle() -> tokio::runtime::Handle {
    OWNERS
        .lock()
        .expect("cleanup executor lock poisoned")
        .as_ref()
        .expect("cleanup executor prepared before spawn")
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn panic_releases_exit_owner_and_reports_failed_cleanup() {
        if crate::testutil::run_in_isolated_test_process(
            "warden::cleanup_executor::tests::panic_releases_exit_owner_and_reports_failed_cleanup",
        ) {
            return;
        }
        let worker = std::thread::spawn(owned_work(|| panic!("fixture cleanup failed")));
        assert!(worker.join().is_err());
        let result =
            tokio::time::timeout(std::time::Duration::from_secs(2), wait_for_exit_owners())
                .await
                .expect("failed worker retained the exit count");
        assert!(result.unwrap_err().contains("panicked"));
    }

    #[tokio::test]
    async fn cancelled_waiter_keeps_its_producer_and_successor_counted() {
        if crate::testutil::run_in_isolated_test_process(
            "warden::cleanup_executor::tests::cancelled_waiter_keeps_its_producer_and_successor_counted",
        ) {
            return;
        }
        use std::time::Duration;
        let (continue_tx, continue_rx) = std::sync::mpsc::channel();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let producer = tokio::task::spawn_blocking(owned_work(move || {
            continue_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            std::thread::spawn(owned_work(move || {
                ready_tx.send(()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            }));
        }));
        drop(producer);
        let short = Duration::from_millis(30);
        assert!(
            tokio::time::timeout(short, wait_for_exit_owners())
                .await
                .is_err()
        );
        continue_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), ready_rx)
            .await
            .unwrap()
            .unwrap();
        assert!(
            tokio::time::timeout(short, wait_for_exit_owners())
                .await
                .is_err()
        );
        release_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), wait_for_exit_owners())
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn cleanup_executor_can_be_prepared_again_after_initialization_failure() {
        let owner = std::sync::Mutex::new(None);
        assert!(
            prepare_executor(&owner, || Err(std::io::Error::other("worker unavailable"))).is_err()
        );
        assert!(owner.lock().unwrap().is_none());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        prepare_executor(&owner, || Ok(runtime.handle().clone())).unwrap();
        prepare_executor(&owner, || panic!("replaced existing cleanup executor")).unwrap();
    }
}

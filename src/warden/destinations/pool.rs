//! Threads for calls that have to wait.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

type Job = Box<dyn FnOnce() + Send>;

/// A process that has more calls waiting at once holds up its own further
/// ones. A waiting thread costs a few pages.
const MAX_THREADS: usize = 1024;
/// How long a thread without work stays.
const IDLE: Duration = Duration::from_secs(10);

#[derive(Default)]
struct State {
    /// Every job belongs to a thread of the process that waits for it, so the
    /// process limits the length.
    jobs: VecDeque<Job>,
    threads: usize,
    idle: usize,
    closed: bool,
}

#[derive(Default)]
pub(super) struct Pool {
    state: Mutex<State>,
    changed: Condvar,
}

impl Pool {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Runs `job` on a thread, or drops it.
    pub(super) fn run(self: &Arc<Self>, job: Job) {
        let mut state = self.lock();
        if state.closed {
            drop(state);
            drop(job);
            return;
        }
        state.jobs.push_back(job);
        if state.idle >= state.jobs.len() || state.threads >= MAX_THREADS {
            self.changed.notify_one();
            return;
        }
        let own = self.clone();
        let thread = std::thread::Builder::new()
            .name("destinations-wait".to_string())
            .spawn(move || own.work());
        match thread {
            Ok(_) => state.threads += 1,
            Err(e) if state.threads == 0 => {
                tracing::warn!("no thread for a call that has to wait: {e}");
                let job = state.jobs.pop_back();
                drop(state);
                drop(job);
            }
            // One of the others gets to it.
            Err(_) => {}
        }
    }

    fn work(&self) {
        struct Gone<'a>(&'a Pool);
        impl Drop for Gone<'_> {
            fn drop(&mut self) {
                self.0.lock().threads -= 1;
                self.0.changed.notify_all();
            }
        }
        let _gone = Gone(self);
        let mut state = self.lock();
        loop {
            if let Some(job) = state.jobs.pop_front() {
                drop(state);
                job();
                state = self.lock();
                continue;
            }
            if state.closed {
                return;
            }
            state.idle += 1;
            let (woken, waited) = self
                .changed
                .wait_timeout(state, IDLE)
                .unwrap_or_else(|e| e.into_inner());
            state = woken;
            state.idle -= 1;
            if waited.timed_out() && state.jobs.is_empty() {
                return;
            }
        }
    }

    /// Takes no more jobs, drops those that have not started, and waits up to
    /// `limit` for the others.
    pub(super) fn close(&self, limit: Duration) {
        let mut state = self.lock();
        state.closed = true;
        let dropped = std::mem::take(&mut state.jobs);
        self.changed.notify_all();
        drop(state);
        drop(dropped);
        let (state, waited) = self
            .changed
            .wait_timeout_while(self.lock(), limit, |state| state.threads > 0)
            .unwrap_or_else(|e| e.into_inner());
        if waited.timed_out() && !limit.is_zero() {
            tracing::warn!("{} supervised calls did not end in time", state.threads);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;

    const SOON: Duration = Duration::from_secs(5);

    #[test]
    fn a_waiting_job_does_not_hold_up_others() {
        let pool = Arc::new(Pool::default());
        let (go, gone) = channel::<()>();
        let (said, heard) = channel();
        let first = said.clone();
        pool.run(Box::new(move || {
            let _ = gone.recv();
            first.send(1).unwrap();
        }));
        pool.run(Box::new(move || said.send(2).unwrap()));
        assert_eq!(heard.recv_timeout(SOON), Ok(2));
        drop(go);
        assert_eq!(heard.recv_timeout(SOON), Ok(1));
        pool.close(SOON);
        assert_eq!(pool.lock().threads, 0);
    }

    /// As with a server that sends to many slow clients.
    #[test]
    fn many_waiting_jobs_do_not_hold_up_others_either() {
        let pool = Arc::new(Pool::default());
        let (go, gone) = channel::<()>();
        let gone = Arc::new(Mutex::new(gone));
        for _ in 0..200 {
            let gone = gone.clone();
            pool.run(Box::new(move || {
                let _ = gone.lock().unwrap().recv();
            }));
        }
        let (said, heard) = channel();
        pool.run(Box::new(move || said.send(()).unwrap()));
        assert_eq!(heard.recv_timeout(SOON), Ok(()));
        drop(go);
        pool.close(SOON);
        assert_eq!(pool.lock().threads, 0);
    }

    #[test]
    fn a_closed_pool_drops_what_it_gets() {
        let pool = Arc::new(Pool::default());
        pool.close(SOON);
        let (said, heard) = channel::<()>();
        pool.run(Box::new(move || said.send(()).unwrap()));
        assert!(heard.recv().is_err());
    }

    #[test]
    fn a_panic_costs_one_thread_only() {
        let pool = Arc::new(Pool::default());
        pool.run(Box::new(|| panic!("expected in this test")));
        let (said, heard) = channel();
        pool.run(Box::new(move || said.send(()).unwrap()));
        assert_eq!(heard.recv_timeout(SOON), Ok(()));
        pool.close(SOON);
    }
}

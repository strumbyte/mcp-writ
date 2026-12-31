//! The server processes a session talks to. The relay names the process on
//! every write and remembers it for every request, so that an answer is
//! matched to the process that was asked.

use std::sync::Arc;

use tokio::io::AsyncWrite;
use tokio::sync::Mutex;

use super::proxy_wire::{write_child_frame, write_child_frame_epoch, write_child_frame_within};
use crate::error::AuditorError;

/// One server process of the session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct WorkerId(u16);

impl WorkerId {
    /// Handles everything that belongs to no other worker.
    pub(crate) const CONTROL: Self = Self(0);

    #[cfg(test)]
    pub(crate) const SECOND: Self = Self(1);

    /// The worker at `index` of the session's plan, the control worker first.
    pub(crate) fn at(index: usize) -> Self {
        Self(u16::try_from(index).expect("a session has at most MAX_WORKERS workers"))
    }

    pub(crate) fn index(self) -> usize {
        usize::from(self.0)
    }
}

impl std::fmt::Display for WorkerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// The standard inputs of the workers, by [`WorkerId`]. An input that was
/// closed, by [`Workers::close`] or a stalled write, takes no more frames.
pub(crate) struct Workers<W> {
    inputs: Arc<[Mutex<Option<W>>]>,
}

// `W` is behind the `Arc` and need not be `Clone`.
impl<W> Clone for Workers<W> {
    fn clone(&self) -> Self {
        Self {
            inputs: self.inputs.clone(),
        }
    }
}

impl<W> Workers<W> {
    /// A session with the control worker only.
    #[cfg(test)]
    pub(crate) fn single(input: W) -> Self {
        Self {
            inputs: Arc::new([Mutex::new(Some(input))]),
        }
    }

    /// A session of `count` workers, of which only the control worker runs.
    pub(crate) fn starting_with(control: W, count: usize) -> Self {
        let rest = (1..count).map(|_| Mutex::new(None));
        Self {
            inputs: std::iter::once(Mutex::new(Some(control)))
                .chain(rest)
                .collect(),
        }
    }

    /// Gives a worker that has just started its input.
    pub(crate) async fn open(&self, worker: WorkerId, input: W) {
        if let Some(slot) = self.inputs.get(worker.index()) {
            *slot.lock().await = Some(input);
        }
    }

    pub(crate) async fn close_one(&self, worker: WorkerId) {
        if let Some(slot) = self.inputs.get(worker.index()) {
            slot.lock().await.take();
        }
    }

    #[cfg(test)]
    pub(crate) fn pair(control: W, second: W) -> Self {
        Self {
            inputs: Arc::new([Mutex::new(Some(control)), Mutex::new(Some(second))]),
        }
    }

    /// Whether the control worker's input was dropped.
    pub(crate) async fn is_closed(&self) -> bool {
        self.inputs[0].lock().await.is_none()
    }

    /// Drops every input, which the workers see as end of file.
    pub(crate) async fn close(&self) {
        for input in self.inputs.iter() {
            input.lock().await.take();
        }
    }

    fn input(&self, worker: WorkerId) -> Result<&Mutex<Option<W>>, AuditorError> {
        self.inputs.get(worker.index()).ok_or_else(|| {
            AuditorError::Io(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "no such worker",
            ))
        })
    }
}

impl<W: AsyncWrite + Unpin> Workers<W> {
    pub(crate) async fn send(&self, to: WorkerId, frame: &str) -> Result<(), AuditorError> {
        write_child_frame(self.input(to)?, frame).await
    }

    /// [`Workers::send`] for a caller that holds the list epoch: the write is
    /// bounded in time.
    pub(crate) async fn send_in_epoch(
        &self,
        to: WorkerId,
        frame: &str,
    ) -> Result<(), AuditorError> {
        write_child_frame_epoch(self.input(to)?, frame).await
    }

    /// [`Workers::send_in_epoch`] that waits at most `wait` for its turn.
    pub(crate) async fn send_within(
        &self,
        to: WorkerId,
        frame: &str,
        wait: std::time::Duration,
    ) -> Result<(), AuditorError> {
        write_child_frame_within(self.input(to)?, frame, wait).await
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;

    use super::*;

    #[tokio::test]
    async fn a_frame_reaches_only_the_named_worker_and_close_ends_every_input() {
        let (mut control_out, control_in) = tokio::io::duplex(256);
        let (mut second_out, second_in) = tokio::io::duplex(256);
        let workers = Workers::pair(control_in, second_in);

        workers.send(WorkerId::CONTROL, "one").await.unwrap();
        workers
            .send_in_epoch(WorkerId::SECOND, "two")
            .await
            .unwrap();
        // The other relay half holds a clone; closing must still end the pipes.
        let clone = workers.clone();
        workers.close().await;

        let (mut control, mut second) = (String::new(), String::new());
        control_out.read_to_string(&mut control).await.unwrap();
        second_out.read_to_string(&mut second).await.unwrap();
        assert_eq!((control.as_str(), second.as_str()), ("one\n", "two\n"));
        assert!(clone.send(WorkerId::CONTROL, "late").await.is_err());
        assert!(clone.send(WorkerId::SECOND, "late").await.is_err());
    }

    #[tokio::test]
    async fn a_worker_the_session_does_not_have_is_an_error() {
        let (_out, input) = tokio::io::duplex(64);
        let workers = Workers::single(input);
        assert!(workers.send(WorkerId::SECOND, "{}").await.is_err());
        assert!(workers.send(WorkerId::CONTROL, "{}").await.is_ok());
    }

    #[tokio::test]
    async fn a_write_that_does_not_end_keeps_no_one_waiting() {
        let (_out, input) = tokio::io::duplex(4);
        let workers = Workers::single(input);
        let clone = workers.clone();
        let stuck =
            tokio::spawn(async move { clone.send(WorkerId::CONTROL, "does not fit").await });
        tokio::task::yield_now().await;
        let wait = std::time::Duration::from_millis(50);
        let sent = workers.send_within(WorkerId::CONTROL, "{}", wait).await;
        assert!(sent.unwrap_err().to_string().contains("does not end"));
        assert!(!stuck.is_finished());
        stuck.abort();
    }
}

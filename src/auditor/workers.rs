//! The server processes a session talks to. A session has one today; the
//! relay still names the process on every write and remembers it for every
//! request, so that an answer is matched to the process that was asked.

use std::sync::Arc;

use tokio::io::AsyncWrite;
use tokio::sync::Mutex;

use super::proxy_wire::{write_child_frame, write_child_frame_epoch};
use crate::error::AuditorError;

/// One server process of the session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct WorkerId(u16);

impl WorkerId {
    /// Handles everything that belongs to no other worker.
    pub(crate) const CONTROL: Self = Self(0);

    #[cfg(test)]
    pub(crate) const SECOND: Self = Self(1);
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
    pub(crate) fn single(input: W) -> Self {
        Self {
            inputs: Arc::new([Mutex::new(Some(input))]),
        }
    }

    #[cfg(test)]
    pub(crate) fn pair(control: W, second: W) -> Self {
        Self {
            inputs: Arc::new([Mutex::new(Some(control)), Mutex::new(Some(second))]),
        }
    }

    /// Drops every input, which the workers see as end of file.
    pub(crate) async fn close(&self) {
        for input in self.inputs.iter() {
            input.lock().await.take();
        }
    }

    fn input(&self, worker: WorkerId) -> Result<&Mutex<Option<W>>, AuditorError> {
        self.inputs.get(usize::from(worker.0)).ok_or_else(|| {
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
}

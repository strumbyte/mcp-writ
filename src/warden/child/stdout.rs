use std::future::Future;
use std::io;
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf, Take};
use tokio::sync::oneshot;

type SessionReader = Box<dyn AsyncRead + Unpin + Send>;

/// Without an exclusive descendant boundary a surviving pipe writer can keep
/// stdout open. The guard signals after observing leader exit. This reader,
/// the sole consumer, then drains exactly the bytes still in the kernel pipe.
/// Bytes the Auditor has already buffered continue through its normal path.
pub(in crate::warden) fn session_stdout(
    pipe: tokio::process::ChildStdout,
    needs_cutoff: bool,
) -> (SessionReader, Option<oneshot::Sender<()>>) {
    if !needs_cutoff {
        return (Box::new(pipe), None);
    }
    let (tx, rx) = oneshot::channel();
    (
        Box::new(ExitReader {
            pipe: pipe.take(u64::MAX),
            exited: Some(rx),
        }),
        Some(tx),
    )
}

struct ExitReader {
    pipe: Take<tokio::process::ChildStdout>,
    exited: Option<oneshot::Receiver<()>>,
}

impl AsyncRead for ExitReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(exited) = self.exited.as_mut()
            && Pin::new(exited).poll(cx).is_ready()
        {
            self.exited = None;
            // Dropping the session owner must also wake and finish this
            // reader if a descendant inherited the write end.
            let mut available: libc::c_int = 0;
            // SAFETY: the owned read end is a live pipe and FIONREAD writes one int.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            if unsafe {
                libc::ioctl(
                    self.pipe.get_ref().as_raw_fd(),
                    libc::FIONREAD,
                    &mut available,
                )
            } == -1
            {
                return Poll::Ready(Err(io::Error::last_os_error()));
            }
            self.pipe.set_limit(available as u64);
        }
        Pin::new(&mut self.pipe).poll_read(cx, buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::fd::OwnedFd;
    use std::time::Duration;

    fn pipe() -> (tokio::process::ChildStdout, std::io::PipeWriter) {
        let (reader, writer) = std::io::pipe().unwrap();
        let stdout = std::process::ChildStdout::from(OwnedFd::from(reader));
        (
            tokio::process::ChildStdout::from_std(stdout).unwrap(),
            writer,
        )
    }

    #[tokio::test]
    async fn leader_exit_drains_buffered_output_while_another_writer_remains_open() {
        let (pipe, writer) = pipe();
        let (mut reader, exited) = session_stdout(pipe, true);
        let status = std::process::Command::new("/bin/sh")
            .args(["-c", "printf 'final reply\\n'"])
            .stdout(writer.try_clone().unwrap())
            .status()
            .unwrap();
        assert!(status.success());
        exited.unwrap().send(()).unwrap();
        let mut first = [0; 1];
        reader.read_exact(&mut first).await.unwrap();
        assert_eq!(first, [b'f']);
        let mut writer = writer;
        writer.write_all(b"later writer").unwrap();
        let mut rest = String::new();
        tokio::time::timeout(Duration::from_secs(2), reader.read_to_string(&mut rest))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rest, "inal reply\n");
    }

    #[tokio::test]
    async fn cancelled_session_drains_the_final_frame_with_an_open_writer() {
        let (pipe, mut writer) = pipe();
        let (mut reader, exited) = session_stdout(pipe, true);
        let frame = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n";
        writer.write_all(frame).unwrap();
        drop(exited);
        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), reader.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, frame);
    }

    #[tokio::test]
    async fn leader_exit_wakes_idle_reader_with_an_open_writer() {
        let (pipe, _writer) = pipe();
        let (mut reader, exited) = session_stdout(pipe, true);
        let mut buf = [0; 1];
        let mut read = std::pin::pin!(reader.read(&mut buf));
        tokio::select! {
            biased;
            result = &mut read => panic!("live idle writer unexpectedly yielded {result:?}"),
            _ = std::future::ready(()) => {}
        }
        exited.unwrap().send(()).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), read)
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }
}

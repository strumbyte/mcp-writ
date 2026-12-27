//! Bounded line reading for JSON-RPC framing.
//!
//! Both the launcher and the in-sandbox runner transport one JSON-RPC
//! object per line over stdio.  [`read_line_bounded`] is the primitive:
//! newline-terminated, length-capped, lossy UTF-8.  The Auditor's proxy
//! loops use [`read_frame_bounded`] instead — same contract plus a
//! recoverable oversize outcome, so a frame that exceeds the configured
//! cap fails *that* request while the framing boundary survives and the
//! session continues on the next line. Recovery itself is bounded in
//! both bytes and time: a newline-free stream cannot keep the trusted
//! proxy draining forever.

use std::collections::VecDeque;

use tokio::io::{AsyncBufRead, AsyncBufReadExt};

mod envelope_ids;

use envelope_ids::EnvelopeIdScanner;
pub use envelope_ids::EnvelopeIds;
pub(crate) use envelope_ids::json_name_eq;

/// Default maximum UTF-8 byte length of a single JSON-RPC line,
/// excluding the newline.  Matches the bound the MCP TypeScript SDK's
/// stdio transport applies (`STDIO_DEFAULT_MAX_BUFFER_SIZE`, 10 MiB —
/// packages/core-internal/src/shared/stdio.ts); `run --max-frame-bytes`
/// overrides it for the Auditor.
pub const DEFAULT_MAX_FRAME_BYTES: usize = 10 * 1024 * 1024;

/// Bytes retained from the head and the tail of an oversized frame for
/// correlation-id recovery and diagnostics — a frame's `id` member sits
/// within a few bytes of either edge on every MCP SDK we target (the TS
/// SDK serializes `id` last), so two bounded windows recover it without
/// holding the refused frame in memory.
const OVERSIZE_WINDOW_BYTES: usize = 8 * 1024;

/// Additional frame bytes the proxy scans while looking for the newline
/// that lets it resynchronize after an oversized frame. The allowance is
/// measured after the configured frame cap, not as another frame-size
/// cap: once it is exhausted the read is a fatal framing error rather
/// than attacker-controlled work continuing indefinitely. It is sized so
/// that a server answering one call with a large file fails that call
/// alone; the scan retains only fixed-size windows and `id` literals.
pub const OVERSIZE_RECOVERY_BYTES: usize = 64 * 1024 * 1024;

/// Maximum time the proxy waits for an oversized frame's terminating
/// newline after the frame first crosses its configured cap. Continuous
/// output reaches [`OVERSIZE_RECOVERY_BYTES`] deterministically; a peer
/// that trickles bytes or stalls mid-drain hits this deadline instead.
pub const OVERSIZE_RECOVERY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Bytes kept from both ends of a frame that exceeded the configured
/// cap — the payload itself is dropped byte at a time, not buffered.
pub struct OversizeFrame {
    /// First bytes of the frame (up to `OVERSIZE_WINDOW_BYTES`).
    pub head: Vec<u8>,
    /// Last bytes of the frame, ending at the newline or EOF (up to
    /// `OVERSIZE_WINDOW_BYTES`).
    pub tail: Vec<u8>,
    /// The frame byte immediately after `head`'s retained window, when
    /// a full window exists and the frame continues past it — the
    /// context a literal scanned to `head`'s edge needs to prove it
    /// ended there. `None` while the head window is unfilled or the
    /// frame ends at its boundary.
    pub head_next: Option<u8>,
    /// Total frame length in bytes, excluding the terminating newline.
    pub bytes: usize,
    /// `false` when EOF ended the frame without a newline — the peer is
    /// gone and no next frame exists to resynchronize to.
    pub terminated: bool,
    /// Envelope `id` members, including those in the dropped middle.
    pub envelope_ids: EnvelopeIds,
}

/// One bounded read's outcome.
pub enum BoundedFrame {
    /// A complete frame within the limit — newline (and a trailing CR)
    /// stripped.
    Line(String),
    /// A frame that exceeded `max_bytes`, consumed through its
    /// terminating newline (or to EOF) so the next read resumes at a
    /// clean boundary.
    Oversize(OversizeFrame),
}

/// Errors from bounded line reading.
#[derive(Debug)]
pub enum FramingError {
    /// I/O error from the underlying reader.
    Io(std::io::Error),
    /// Frame exceeded the byte limit.
    TooLarge {
        /// Bytes observed for the frame when the error was raised —
        /// the frame's exact length when its terminating newline was
        /// already buffered, otherwise a lower bound: the read fails
        /// fast rather than draining the rest of an oversized frame.
        bytes: usize,
        /// Configured maximum.
        limit: usize,
    },
}

impl std::fmt::Display for FramingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::TooLarge { bytes, limit } => write!(
                f,
                "JSON-RPC frame exceeds the {limit}-byte limit ({bytes} bytes)"
            ),
        }
    }
}

impl std::error::Error for FramingError {}

impl From<std::io::Error> for FramingError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Convert an owned frame buffer into the public lossy UTF-8 string.
/// Valid UTF-8 keeps the vector's allocation instead of copying the
/// frame; invalid input falls back to the same lossy conversion the
/// previous borrow-and-copy path used.
fn lossy_string_from_owned(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    }
}

/// Read one newline-terminated frame.
///
/// - `Ok(None)` on EOF with no bytes buffered.
/// - `Ok(Some(BoundedFrame::Line))` for a frame within `max_bytes` —
///   the trailing newline and a `\r` are stripped.
/// - `Ok(Some(BoundedFrame::Oversize))` when the frame exceeds
///   `max_bytes` and its terminating newline arrives inside the
///   bounded recovery budget: the whole frame is consumed through that
///   newline (bounded memory — only the head/tail windows are kept) so
///   the next call starts at the following frame. EOF without a newline
///   also returns `Oversize` when it arrives inside the same budget,
///   with `terminated: false`.
/// - `Err` on underlying I/O failure, or when an oversized frame's
///   newline does not arrive within [`OVERSIZE_RECOVERY_BYTES`] after
///   the configured cap or [`OVERSIZE_RECOVERY_TIMEOUT`] after the
///   cap is first crossed. That error is fatal to the session: the
///   reader may be left mid-frame and must not be reused.
///
/// Newline-free input is accumulated until the limit is crossed, after
/// which the bounded oversize drain applies — memory, CPU, drained
/// bytes, and elapsed time all stay bounded regardless of whether a
/// newline ever arrives.
pub async fn read_frame_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<BoundedFrame>, FramingError> {
    let mut state = FrameReadState::default();
    read_frame_bounded_tracked(reader, max_bytes, &mut state).await
}

/// Caller-owned progress of a tracked frame read. A plain byte buffer
/// cannot express what a cancelled read knew: the byte count beyond the
/// head window, the oversize flip, and the recovery deadline all decide
/// how the next byte is treated, so a resume that re-created them as
/// local initializers would read the rest of the frame under different
/// rules than an uninterrupted read — a frame cancelled mid-drain would
/// come back with a fresh recovery budget and no memory of having
/// crossed the cap. The whole cursor lives here instead, and every
/// completion path resets it, so a caller observes exactly two states:
/// untouched/finished (no in-progress frame) or cancelled mid-frame
/// ([`Self::accumulated`] carries the consumed prefix). A proxy that
/// preempts the read on an abort edge hands that prefix to its drain so
/// the in-flight frame is reconstructed from prefix + remaining input
/// rather than silently lost; a proxy that re-polls the same read after
/// a spurious wakeup gets the uninterrupted read's result because
/// nothing was re-initialized.
#[derive(Default)]
pub struct FrameReadState {
    accumulated: Vec<u8>,
    tail: VecDeque<u8>,
    head_next: Option<u8>,
    total: usize,
    oversize: bool,
    drain_deadline: Option<tokio::time::Instant>,
    id_scanner: Option<EnvelopeIdScanner>,
}

impl FrameReadState {
    /// Bytes of the in-progress frame already consumed from the wire.
    /// Empty unless the last read was cancelled mid-frame — completion
    /// paths consume or finalize the buffer before returning. After the
    /// oversize flip only the head window is retained (the middle bytes
    /// are gone by design), so the prefix can be shorter than the true
    /// consumed count; frame boundaries still realign because newline
    /// positions do not depend on the dropped middle.
    pub fn accumulated(&self) -> &[u8] {
        &self.accumulated
    }

    /// Back to the no-frame-in-progress state. Completion paths do this
    /// on their way out; callers never need to.
    fn reset(&mut self) {
        self.accumulated = Vec::new();
        self.tail = VecDeque::new();
        self.head_next = None;
        self.total = 0;
        self.oversize = false;
        self.drain_deadline = None;
        self.id_scanner = None;
    }
}

/// [`read_frame_bounded`] whose in-progress cursor lives in the
/// caller's `state` instead of inside the future — see
/// [`FrameReadState`] for the cancellation and resume contract.
pub async fn read_frame_bounded_tracked<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    state: &mut FrameReadState,
) -> Result<Option<BoundedFrame>, FramingError> {
    read_frame_bounded_with_recovery(
        reader,
        max_bytes,
        OVERSIZE_RECOVERY_BYTES,
        OVERSIZE_RECOVERY_TIMEOUT,
        state,
    )
    .await
}

/// [`read_frame_bounded`] with explicit recovery budgets. Tests use
/// small values; production callers use the public constants so every
/// proxy direction applies the same ceiling.
async fn read_frame_bounded_with_recovery<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    recovery_bytes: usize,
    recovery_time: std::time::Duration,
    state: &mut FrameReadState,
) -> Result<Option<BoundedFrame>, FramingError> {
    let FrameReadState {
        accumulated: acc,
        tail,
        head_next,
        total,
        oversize,
        drain_deadline,
        id_scanner,
    } = state;
    let recovery_limit = max_bytes.saturating_add(recovery_bytes);
    loop {
        let available = match *drain_deadline {
            // Once the frame is already oversized, waiting for more of
            // it is recovery work rather than protocol progress. The
            // deadline makes a trickled or stalled newline-free drain as
            // bounded as the byte ceiling makes a continuously streaming
            // one. Dropping the partially consumed frame is correct here:
            // this timeout is a fatal framing error and the session ends.
            Some(deadline) => match tokio::time::timeout_at(deadline, reader.fill_buf()).await {
                Ok(result) => result?,
                Err(_) => {
                    return Err(FramingError::TooLarge {
                        bytes: *total,
                        limit: max_bytes,
                    });
                }
            },
            None => reader.fill_buf().await?,
        };
        if available.is_empty() {
            if *oversize {
                let frame = BoundedFrame::Oversize(OversizeFrame {
                    head: std::mem::take(acc),
                    tail: std::mem::take(tail).into(),
                    head_next: head_next.take(),
                    bytes: *total,
                    terminated: false,
                    envelope_ids: id_scanner
                        .take()
                        .map(EnvelopeIdScanner::finish)
                        .unwrap_or_default(),
                });
                state.reset();
                return Ok(Some(frame));
            }
            if acc.is_empty() {
                return Ok(None);
            }
            let line = lossy_string_from_owned(std::mem::take(acc));
            state.reset();
            return Ok(Some(BoundedFrame::Line(line)));
        }

        let nl = available.iter().position(|&b| b == b'\n');
        let seg_end = nl.unwrap_or(available.len());
        let seg = &available[..seg_end];
        let projected_total = (*total).saturating_add(seg_end);

        // The recovery allowance is a hard ceiling even when the newline
        // is already present in this buffer: a peer cannot put the
        // terminator arbitrarily far into one large chunk and make the
        // trusted side scan an unbounded rejected frame. The error is
        // fatal, so not consuming the remainder is intentional.
        if projected_total > recovery_limit {
            return Err(FramingError::TooLarge {
                bytes: projected_total,
                limit: max_bytes,
            });
        }

        if !*oversize && projected_total > max_bytes {
            *oversize = true;
            *drain_deadline = Some(tokio::time::Instant::now() + recovery_time);
            id_scanner.insert(EnvelopeIdScanner::new()).feed(acc);
            // `acc` holds every byte of the frame so far: the head is
            // its first window, and the tail seeds from its last one —
            // bytes seen before the flip still belong to the frame's
            // trailing window when it ends up oversized.
            tail.extend(
                acc[acc.len().saturating_sub(OVERSIZE_WINDOW_BYTES)..]
                    .iter()
                    .copied(),
            );
            // When `acc` already overflows the head window, the first
            // truncated byte is the lookahead past the head's edge.
            if acc.len() > OVERSIZE_WINDOW_BYTES {
                *head_next = Some(acc[OVERSIZE_WINDOW_BYTES]);
            }
            acc.truncate(OVERSIZE_WINDOW_BYTES);
        }
        if *oversize {
            // Head keeps the frame's first OVERSIZE_WINDOW_BYTES — the
            // first segment may itself cross the cap, so `acc` can
            // still have room to fill. Tail tracks the last window; a
            // frame smaller than the window lands whole in both.
            let head_room = OVERSIZE_WINDOW_BYTES.saturating_sub(acc.len());
            acc.extend_from_slice(&seg[..head_room.min(seg.len())]);
            // The first byte a full head cannot take is the lookahead
            // for literals scanned to the window boundary.
            if head_next.is_none() && seg.len() > head_room {
                *head_next = Some(seg[head_room]);
            }
            let kept = &seg[seg.len().saturating_sub(OVERSIZE_WINDOW_BYTES)..];
            let excess = (tail.len() + kept.len()).saturating_sub(OVERSIZE_WINDOW_BYTES);
            tail.drain(..excess);
            tail.extend(kept.iter().copied());
            if let Some(scanner) = id_scanner {
                scanner.feed(seg);
            }
        } else {
            acc.extend_from_slice(seg);
        }
        *total = projected_total;
        reader.consume(seg_end);

        if nl.is_some() {
            reader.consume(1);
            if *oversize {
                let frame = BoundedFrame::Oversize(OversizeFrame {
                    head: std::mem::take(acc),
                    tail: std::mem::take(tail).into(),
                    head_next: head_next.take(),
                    bytes: *total,
                    terminated: true,
                    envelope_ids: id_scanner
                        .take()
                        .map(EnvelopeIdScanner::finish)
                        .unwrap_or_default(),
                });
                state.reset();
                return Ok(Some(frame));
            }
            if acc.last() == Some(&b'\r') {
                acc.pop();
            }
            let line = lossy_string_from_owned(std::mem::take(acc));
            state.reset();
            return Ok(Some(BoundedFrame::Line(line)));
        }
    }
}

/// Read one newline-terminated line (UTF-8 lossy) with a byte cap.
///
/// Fails fast on an oversized frame: [`FramingError::TooLarge`] fires as
/// soon as the accumulated bytes cross `max_bytes`, and the rest of the
/// frame is *not* drained — every caller treats oversize as a fatal
/// protocol error, and a peer streaming a newline-free frame must not
/// get unbounded read time. Callers that need the framing boundary to
/// survive the refusal use [`read_frame_bounded`] instead.
pub async fn read_line_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, FramingError> {
    let mut acc = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if acc.is_empty() {
                return Ok(None);
            }
            // `acc` cannot exceed `max_bytes` — the accumulation guard
            // below refuses to extend past it — so this arm is a
            // fail-closed check on that invariant, not a live path.
            if acc.len() > max_bytes {
                return Err(FramingError::TooLarge {
                    bytes: acc.len(),
                    limit: max_bytes,
                });
            }
            let line = lossy_string_from_owned(acc);
            return Ok(Some(line));
        }

        if let Some(i) = available.iter().position(|&b| b == b'\n') {
            if acc.len() + i > max_bytes {
                return Err(FramingError::TooLarge {
                    bytes: acc.len() + i,
                    limit: max_bytes,
                });
            }
            acc.extend_from_slice(&available[..i]);
            reader.consume(i + 1);
            if acc.last() == Some(&b'\r') {
                acc.pop();
            }
            let line = lossy_string_from_owned(acc);
            return Ok(Some(line));
        }

        if acc.len() + available.len() > max_bytes {
            return Err(FramingError::TooLarge {
                bytes: acc.len() + available.len(),
                limit: max_bytes,
            });
        }
        let n = available.len();
        acc.extend_from_slice(available);
        reader.consume(n);
    }
}

/// `frame` as the bounded reader hands it over when only its middle is lost.
#[cfg(test)]
pub(crate) async fn oversize_frame_for_test(frame: &str) -> OversizeFrame {
    let data = format!("{frame}\n");
    let mut reader = tokio::io::BufReader::new(data.as_bytes());
    match read_frame_bounded(&mut reader, 1024).await {
        Ok(Some(BoundedFrame::Oversize(frame))) => {
            assert!(frame.head.len() + frame.tail.len() < frame.bytes);
            frame
        }
        _ => panic!("expected an oversize frame"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    async fn read(data: &[u8], max: usize) -> Result<Option<String>, FramingError> {
        let mut r = BufReader::new(data);
        read_line_bounded(&mut r, max).await
    }

    #[tokio::test]
    async fn simple_line() {
        assert_eq!(read(b"hello\n", 1024).await.unwrap(), Some("hello".into()));
    }

    #[tokio::test]
    async fn eof_without_newline() {
        assert_eq!(read(b"hello", 1024).await.unwrap(), Some("hello".into()));
    }

    #[tokio::test]
    async fn eof_empty() {
        assert_eq!(read(b"", 1024).await.unwrap(), None);
    }

    #[tokio::test]
    async fn crlf() {
        assert_eq!(
            read(b"hello\r\n", 1024).await.unwrap(),
            Some("hello".into())
        );
    }

    #[tokio::test]
    async fn exactly_at_limit() {
        let line = "x".repeat(100);
        let mut data = line.clone().into_bytes();
        data.push(b'\n');
        assert_eq!(read(&data, 100).await.unwrap(), Some(line));
    }

    #[tokio::test]
    async fn exceeds_limit() {
        let line = "x".repeat(200);
        let mut data = line.into_bytes();
        data.push(b'\n');
        match read(&data, 100).await {
            Err(FramingError::TooLarge { bytes, limit }) => {
                assert_eq!(bytes, 200);
                assert_eq!(limit, 100);
            }
            other => panic!("expected TooLarge, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn too_large_message_names_counts_not_newline() {
        let err = FramingError::TooLarge {
            bytes: 200,
            limit: 100,
        };
        assert_eq!(
            err.to_string(),
            "JSON-RPC frame exceeds the 100-byte limit (200 bytes)"
        );
    }

    #[test]
    fn valid_utf8_reuses_the_owned_frame_buffer() {
        let mut bytes = Vec::with_capacity(128);
        bytes.extend_from_slice(b"hello");
        let ptr = bytes.as_ptr();
        let capacity = bytes.capacity();
        let line = lossy_string_from_owned(bytes);
        assert_eq!(line, "hello");
        assert_eq!(line.as_ptr(), ptr);
        assert_eq!(line.capacity(), capacity);
    }

    #[test]
    fn invalid_utf8_matches_the_previous_lossy_conversion() {
        for bytes in [
            &b"abc\xFFdef"[..],
            &b"\xE3\x81"[..],
            &b"ok\xC0\xAFend"[..],
            &b"\x80\x80"[..],
        ] {
            let expected = String::from_utf8_lossy(bytes).into_owned();
            assert_eq!(lossy_string_from_owned(bytes.to_vec()), expected);
        }
    }

    #[tokio::test]
    async fn invalid_utf8_frame_uses_lossy_conversion() {
        let data = b"ab\xFFc\nnext\n";
        let mut r = BufReader::new(&data[..]);
        assert_eq!(
            read_line_bounded(&mut r, 1024).await.unwrap(),
            Some(String::from_utf8_lossy(b"ab\xFFc").into_owned())
        );
        let frame = read_frame_bounded(&mut r, 1024).await.unwrap().unwrap();
        assert!(matches!(frame, BoundedFrame::Line(line) if line == "next"));
    }

    #[tokio::test]
    async fn multibyte_limit_is_bytes_not_characters() {
        // 50 U+3042 characters are exactly 150 UTF-8 bytes: accepted at
        // a 150-byte cap and refused at 149 — never counted as 50 chars.
        let line = "あ".repeat(50);
        let mut data = line.clone().into_bytes();
        data.push(b'\n');
        assert_eq!(read(&data, 150).await.unwrap(), Some(line));
        let mut r = BufReader::new(&data[..]);
        assert!(matches!(
            read_line_bounded(&mut r, 149).await,
            Err(FramingError::TooLarge {
                bytes: 150,
                limit: 149
            })
        ));
    }

    #[tokio::test]
    async fn oversize_frame_is_drained_to_newline() {
        // An oversized line followed by a normal one: the oversized
        // frame is consumed through its newline so the next read lands
        // on a clean boundary — the session continues.
        let big = "x".repeat(200);
        let data = format!("{big}\nnext\n").into_bytes();
        let mut r = BufReader::new(&data[..]);
        let first = read_frame_bounded(&mut r, 100).await.unwrap().unwrap();
        let BoundedFrame::Oversize(f) = first else {
            panic!("expected Oversize");
        };
        assert!(f.terminated);
        assert_eq!(f.bytes, 200);
        // The frame is smaller than a window: head and tail each hold
        // it whole.
        assert_eq!(f.head, big.as_bytes());
        assert_eq!(f.tail, big.as_bytes());
        let second = read_frame_bounded(&mut r, 100).await.unwrap().unwrap();
        assert!(matches!(second, BoundedFrame::Line(l) if l == "next"));
    }

    /// A reader that hands out at most `window` bytes per `fill_buf`,
    /// forcing reads to span multiple buffer refills.
    struct Chunked<'a> {
        data: &'a [u8],
        pos: usize,
        window: usize,
    }
    impl AsyncBufRead for Chunked<'_> {
        fn poll_fill_buf(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<&[u8]>> {
            let me: &Self = &self;
            let end = (me.pos + me.window).min(me.data.len());
            std::task::Poll::Ready(Ok(&me.data[me.pos..end]))
        }
        fn consume(mut self: std::pin::Pin<&mut Self>, amt: usize) {
            self.pos += amt;
        }
    }
    impl tokio::io::AsyncRead for Chunked<'_> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let avail = &self.data[self.pos.min(self.data.len())..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.pos += n;
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn oversize_frame_spans_buffer_refills() {
        // A reader that hands out 16-byte chunks forces the overflow to
        // land mid-frame — the drain still consumes through the newline.
        let big = "x".repeat(300);
        let data = format!("{big}\nok\n").into_bytes();
        let mut r = Chunked {
            data: &data,
            pos: 0,
            window: 16,
        };
        let first = read_frame_bounded(&mut r, 64).await.unwrap().unwrap();
        let BoundedFrame::Oversize(f) = first else {
            panic!("expected Oversize");
        };
        assert!(f.terminated);
        assert_eq!(f.bytes, 300);
        assert_eq!(f.head, big.as_bytes());
        assert_eq!(f.tail, big.as_bytes());
        let second = read_frame_bounded(&mut r, 64).await.unwrap().unwrap();
        assert!(matches!(second, BoundedFrame::Line(l) if l == "ok"));
    }

    #[tokio::test]
    async fn oversize_windows_keep_head_and_tail() {
        // Head keeps the frame's first bytes, tail its last — the middle
        // is dropped without buffering it.
        let mut frame = Vec::new();
        frame.extend_from_slice(b"HEAD-");
        frame.extend(std::iter::repeat_n(b'm', 20_000));
        frame.extend_from_slice(b"-TAIL");
        let mut data = frame.clone();
        data.push(b'\n');
        let mut r = BufReader::new(&data[..]);
        let BoundedFrame::Oversize(f) = read_frame_bounded(&mut r, 4096).await.unwrap().unwrap()
        else {
            panic!("expected Oversize");
        };
        assert_eq!(&f.head[..5], b"HEAD-");
        assert_eq!(&f.tail[f.tail.len() - 5..], b"-TAIL");
        assert_eq!(f.bytes, frame.len());
    }

    #[tokio::test]
    async fn oversize_at_eof_reports_unterminated() {
        let data = "x".repeat(300).into_bytes();
        let mut r = BufReader::new(&data[..]);
        let BoundedFrame::Oversize(f) = read_frame_bounded(&mut r, 64).await.unwrap().unwrap()
        else {
            panic!("expected Oversize");
        };
        assert!(!f.terminated);
        assert_eq!(f.bytes, 300);
        // EOF already consumed everything — the next read sees None.
        assert!(read_frame_bounded(&mut r, 64).await.unwrap().is_none());
    }

    /// Poll the tracked read once against a duplex whose write side
    /// stays open: the future consumes everything written so far and
    /// then pends — the deterministic cancellation point. Returns the
    /// poll outcome; `true` when it pended mid-frame as scripted.
    async fn poll_tracked_once<R: AsyncBufRead + Unpin>(
        reader: &mut R,
        max_bytes: usize,
        state: &mut FrameReadState,
    ) -> bool {
        use std::future::Future;
        use std::task::Context;
        // The production recovery budgets are far larger than anything
        // these fixtures approach, so the plain tracked read and the
        // small-budget resume agree on the outcome — the budget only
        // sets where recovery turns fatal, never how bytes are counted.
        let fut = read_frame_bounded_tracked(reader, max_bytes, state);
        tokio::pin!(fut);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        fut.as_mut().poll(&mut cx).is_pending()
    }

    fn assert_same_oversize(a: &OversizeFrame, b: &OversizeFrame) {
        assert_eq!(a.bytes, b.bytes);
        assert_eq!(a.terminated, b.terminated);
        assert_eq!(a.head, b.head);
        assert_eq!(a.tail, b.tail);
        assert_eq!(a.head_next, b.head_next);
    }

    #[tokio::test]
    async fn cancelled_partial_line_resumes_identically_to_uninterrupted() {
        use tokio::io::AsyncWriteExt;
        let data = b"partial line payload\nnext\n".to_vec();
        let mut reference_reader = BufReader::new(&data[..]);
        let reference =
            read_frame_bounded_tracked(&mut reference_reader, 4096, &mut FrameReadState::default())
                .await
                .unwrap()
                .unwrap();

        let (mut tx, rx) = tokio::io::duplex(4096);
        let mut rx = BufReader::new(rx);
        tx.write_all(&data[..9]).await.unwrap();
        let mut state = FrameReadState::default();
        // The first attempt consumes the available prefix and pends on
        // the unwritten suffix; dropping it there is the cancellation.
        assert!(poll_tracked_once(&mut rx, 4096, &mut state).await);
        assert_eq!(state.accumulated(), &data[..9]);
        tx.write_all(&data[9..]).await.unwrap();
        let resumed = read_frame_bounded_tracked(&mut rx, 4096, &mut state)
            .await
            .unwrap()
            .unwrap();
        let (BoundedFrame::Line(a), BoundedFrame::Line(b)) = (reference, resumed) else {
            panic!("both reads must complete as lines");
        };
        assert_eq!(
            a, b,
            "a resumed partial frame must read exactly as an uninterrupted one"
        );
        // Completion reset the cursor — the next read starts clean.
        let second = read_frame_bounded_tracked(&mut rx, 4096, &mut state)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(second, BoundedFrame::Line(line) if line == "next"));
    }

    #[tokio::test]
    async fn cancelled_oversize_drain_resumes_identically_to_uninterrupted() {
        use tokio::io::AsyncWriteExt;
        // 80 payload bytes + newline against a 64 cap: the flip happens
        // mid-frame, the newline lands inside the 32-byte recovery
        // allowance. Cancelling *after* the flip is the case a plain
        // byte buffer could not represent — the byte count past the
        // head window, the oversize flag itself, and the drain deadline
        // all decide how the rest of the frame must be read.
        let data = format!("{}\nnext\n", "x".repeat(80)).into_bytes();
        let budget = std::time::Duration::from_secs(30);
        let mut reference_reader = BufReader::new(&data[..]);
        let reference = read_frame_bounded_with_recovery(
            &mut reference_reader,
            64,
            32,
            budget,
            &mut FrameReadState::default(),
        )
        .await
        .unwrap()
        .unwrap();

        let (mut tx, rx) = tokio::io::duplex(4096);
        let mut rx = BufReader::new(rx);
        // 70 bytes: past the cap, so the first attempt flips into the
        // oversize drain before pending.
        tx.write_all(&data[..70]).await.unwrap();
        let mut state = FrameReadState::default();
        assert!(poll_tracked_once(&mut rx, 64, &mut state).await);
        assert!(
            !state.accumulated().is_empty(),
            "the cancelled drain must leave its progress in the state"
        );
        tx.write_all(&data[70..]).await.unwrap();
        let resumed = read_frame_bounded_with_recovery(&mut rx, 64, 32, budget, &mut state)
            .await
            .unwrap()
            .unwrap();
        let (BoundedFrame::Oversize(a), BoundedFrame::Oversize(b)) = (reference, resumed) else {
            panic!("both reads must complete oversize");
        };
        assert_same_oversize(&a, &b);
        assert_eq!(
            b.bytes, 80,
            "the resumed drain counts every byte of the frame"
        );
        let second = read_frame_bounded_with_recovery(&mut rx, 64, 32, budget, &mut state)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(second, BoundedFrame::Line(line) if line == "next"));
    }

    #[tokio::test]
    async fn oversize_newline_inside_recovery_budget_still_resynchronizes() {
        // Explicit small budget: the newline arrives 16 bytes after the
        // frame cap is crossed, inside a 32-byte recovery allowance.
        let data = format!("{}\nnext\n", "x".repeat(80)).into_bytes();
        let mut r = BufReader::new(&data[..]);
        let BoundedFrame::Oversize(f) = read_frame_bounded_with_recovery(
            &mut r,
            64,
            32,
            std::time::Duration::from_secs(1),
            &mut FrameReadState::default(),
        )
        .await
        .unwrap()
        .unwrap() else {
            panic!("expected Oversize");
        };
        assert!(f.terminated);
        assert_eq!(f.bytes, 80);
        let second = read_frame_bounded_with_recovery(
            &mut r,
            64,
            32,
            std::time::Duration::from_secs(1),
            &mut FrameReadState::default(),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(matches!(second, BoundedFrame::Line(line) if line == "next"));
    }

    #[tokio::test]
    async fn oversize_newline_beyond_recovery_budget_is_fatal_even_when_buffered() {
        // The terminator is already in the same buffered chunk, but it
        // is outside the recovery allowance. Recovery is not a second,
        // unbounded scan merely because the bytes happen to be local.
        let data = format!("{}\nnext\n", "x".repeat(128)).into_bytes();
        let mut r = BufReader::new(&data[..]);
        match read_frame_bounded_with_recovery(
            &mut r,
            64,
            32,
            std::time::Duration::from_secs(1),
            &mut FrameReadState::default(),
        )
        .await
        {
            Err(FramingError::TooLarge { bytes, limit }) => {
                assert_eq!(bytes, 128);
                assert_eq!(limit, 64);
            }
            _ => panic!("expected fatal TooLarge"),
        }
    }

    #[tokio::test]
    async fn oversize_byte_budget_bounds_consumed_bytes() {
        // Force one 16-byte chunk per fill so consumption is observable.
        // With cap 64 and allowance 32 the reader consumes through byte
        // 96 and refuses before consuming the chunk that would cross it.
        let data = format!("{}\n", "x".repeat(1_000)).into_bytes();
        let mut r = Chunked {
            data: &data,
            pos: 0,
            window: 16,
        };
        match read_frame_bounded_with_recovery(
            &mut r,
            64,
            32,
            std::time::Duration::from_secs(1),
            &mut FrameReadState::default(),
        )
        .await
        {
            Err(FramingError::TooLarge { bytes, limit }) => {
                assert_eq!(bytes, 112);
                assert_eq!(limit, 64);
            }
            _ => panic!("expected fatal TooLarge"),
        }
        assert!(
            r.pos <= 64 + 32,
            "fatal oversize recovery consumed {} bytes beyond its budget",
            r.pos
        );
    }

    /// A reader that supplies its finite prefix and then never becomes
    /// readable again. Returning `Pending` without a wake is deliberate:
    /// only the recovery deadline can complete the wait.
    struct StallAfter<'a> {
        data: &'a [u8],
        pos: usize,
    }
    impl AsyncBufRead for StallAfter<'_> {
        fn poll_fill_buf(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<&[u8]>> {
            if self.pos < self.data.len() {
                std::task::Poll::Ready(Ok(&self.data[self.pos..]))
            } else {
                std::task::Poll::Pending
            }
        }
        fn consume(mut self: std::pin::Pin<&mut Self>, amt: usize) {
            self.pos += amt;
        }
    }
    impl tokio::io::AsyncRead for StallAfter<'_> {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    #[tokio::test]
    async fn newline_free_oversize_stall_hits_the_time_budget() {
        // The first 80 bytes cross a 64-byte cap and then the peer
        // stalls forever. A generous byte allowance must not rescue the
        // drain: the time budget is what bounds this attack shape.
        let data = "x".repeat(80).into_bytes();
        let mut r = StallAfter {
            data: &data,
            pos: 0,
        };
        let started = std::time::Instant::now();
        match read_frame_bounded_with_recovery(
            &mut r,
            64,
            1024,
            std::time::Duration::from_millis(30),
            &mut FrameReadState::default(),
        )
        .await
        {
            Err(FramingError::TooLarge { bytes, limit }) => {
                assert_eq!(bytes, 80);
                assert_eq!(limit, 64);
            }
            _ => panic!("expected fatal TooLarge"),
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "the stalled newline-free drain escaped its recovery deadline"
        );
    }

    #[tokio::test]
    async fn stalled_oversize_recovery_does_not_starve_independent_valid_traffic() {
        // Model the proxy's separate directions as two tasks. While the
        // attacker-controlled direction is parked in newline-free
        // recovery, a valid frame on the independent direction must
        // complete before the attacker's recovery deadline expires.
        let attack = "x".repeat(80).into_bytes();
        let mut stalled = StallAfter {
            data: &attack,
            pos: 0,
        };
        let attack_read = async move {
            read_frame_bounded_with_recovery(
                &mut stalled,
                64,
                1024,
                std::time::Duration::from_millis(100),
                &mut FrameReadState::default(),
            )
            .await
        };
        let valid = b"ok\n";
        let mut valid_reader = BufReader::new(&valid[..]);
        let valid_read = async move { read_frame_bounded(&mut valid_reader, 1024).await };
        let (attack_result, valid_result) = tokio::join!(attack_read, valid_read);
        assert!(matches!(
            valid_result,
            Ok(Some(BoundedFrame::Line(ref line))) if line == "ok"
        ));
        assert!(matches!(
            attack_result,
            Err(FramingError::TooLarge { limit: 64, .. })
        ));
    }

    #[tokio::test]
    async fn read_line_bounded_fails_fast_without_draining() {
        // The terminating newline sits in the same buffer, so the count
        // is exact — but the reader is left mid-frame: every caller
        // treats oversize as fatal, so nothing drains for resync.
        let mut data = "x".repeat(200).into_bytes();
        data.push(b'\n');
        data.extend_from_slice(b"next\n");
        let mut r = BufReader::new(&data[..]);
        match read_line_bounded(&mut r, 100).await {
            Err(FramingError::TooLarge { bytes, .. }) => assert_eq!(bytes, 200),
            other => panic!("expected TooLarge, got {other:?}"),
        }
        // Not drained: the next read re-encounters the oversized frame.
        assert!(matches!(
            read_line_bounded(&mut r, 100).await,
            Err(FramingError::TooLarge { .. })
        ));
    }
}

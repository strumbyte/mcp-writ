//! In-progress frame-read cancellation coverage for both proxy
//! directions: once bytes are buffered the loop commits to a frame
//! read, and a fail-closed audit failure or an abort edge observed
//! while that read is still waiting on the peer must preempt it — a
//! session already ending cannot be held hostage inside the read by
//! a peer that streamed a fragment and then stalled.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::task::{Context, Poll};

use tokio::sync::{Mutex, watch};
use uuid::Uuid;

use super::proxy_rpc;
use super::proxy_state::{CallTally, PendingToolsList, ProxyShared, VerifiedToolSet};
use super::session::RpcId;
use super::workers::WorkerId;
use crate::audit_log::{Action, AuditEvent, AuditLogger, EventType, Outcome, Severity};
use crate::error::AuditorError;
use crate::policy::Policy;

/// Small frame cap so an oversized in-progress frame costs kilobytes
/// rather than the production default's megabytes.
const TEST_MAX_FRAME_BYTES: usize = 1024;

/// Yields `bytes` once, then pends forever — dropping one `parked`
/// permit the first time it is polled empty, so the test can wait
/// until the pump is provably inside the frame read (every buffered
/// byte consumed, waiting on more) before tripping the edge. The
/// waker is registered but never woken: no further input ever
/// arrives, and the nested select's other arms are what end the read.
struct StallAfterPrefix {
    bytes: Vec<u8>,
    pos: usize,
    parked: Arc<tokio::sync::Notify>,
}

impl StallAfterPrefix {
    fn new(bytes: Vec<u8>) -> (Self, Arc<tokio::sync::Notify>) {
        let parked = Arc::new(tokio::sync::Notify::new());
        (
            Self {
                bytes,
                pos: 0,
                parked: parked.clone(),
            },
            parked,
        )
    }
}

impl tokio::io::AsyncRead for StallAfterPrefix {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.bytes.len() {
            let n = (self.bytes.len() - self.pos).min(buf.remaining());
            buf.put_slice(&self.bytes[self.pos..self.pos + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        let _ = cx.waker().clone();
        self.parked.notify_one();
        Poll::Pending
    }
}

/// A newline-free fragment already past the test frame cap: the loop
/// that commits to it is inside the oversized frame's bounded
/// recovery drain when it stalls — the exact shape of the hostile
/// stream the drain budgets exist to bound.
fn oversize_fragment() -> Vec<u8> {
    let mut bytes = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"".to_vec();
    bytes.resize(TEST_MAX_FRAME_BYTES + 512, b'a');
    bytes
}

/// Yields `memory` once, then delegates to a pipe — notifying `parked`
/// the first time the memory half is exhausted, so the test can prove
/// the pump consumed every byte of the prefix and is waiting inside
/// the frame read before it trips an edge. Whatever the test writes
/// into the returned write half afterwards is the frame's remainder —
/// unlike [`StallAfterPrefix`], this stream can still be completed.
struct MemoryThenPipe {
    memory: Vec<u8>,
    pos: usize,
    pipe: tokio::io::DuplexStream,
    parked: Arc<tokio::sync::Notify>,
}

impl MemoryThenPipe {
    fn new(memory: Vec<u8>) -> (Self, tokio::io::DuplexStream, Arc<tokio::sync::Notify>) {
        let (pipe_read, pipe_write) = tokio::io::duplex(64 * 1024);
        let parked = Arc::new(tokio::sync::Notify::new());
        (
            Self {
                memory,
                pos: 0,
                pipe: pipe_read,
                parked: parked.clone(),
            },
            pipe_write,
            parked,
        )
    }
}

impl tokio::io::AsyncRead for MemoryThenPipe {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.memory.len() {
            let n = (self.memory.len() - self.pos).min(buf.remaining());
            buf.put_slice(&self.memory[self.pos..self.pos + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        self.parked.notify_one();
        std::pin::Pin::new(&mut self.pipe).poll_read(cx, buf)
    }
}

/// Trip the logger's writer-failure latch through the real production
/// path: after `shutdown()` the intake is gone, so the next `log`
/// lands in the channel-unavailable branch that sets the flag and
/// wakes every `failure_watch` receiver.
async fn trip_audit_failure(audit: &AuditLogger) {
    audit.shutdown().await.expect("test logger shutdown");
    audit.log(AuditEvent::new(
        Uuid::now_v7(),
        EventType::SessionStarted,
        Severity::Info,
        Outcome::Success,
        Action::Observed,
    ));
}

/// A `ProxyShared` wired like the `forward::tests` / `s2c::tests`
/// fixtures, with the audit logger and frame cap chosen by the test.
/// Returns the abort sender, the client-side read half (kept alive so
/// a client-facing write never hits a broken pipe), and the shared
/// state itself.
pub(super) fn shared_for_test(
    audit: AuditLogger,
) -> (
    ProxyShared<tokio::io::DuplexStream>,
    watch::Sender<bool>,
    tokio::io::DuplexStream,
    tokio::io::DuplexStream,
) {
    let (abort_tx, _) = watch::channel(false);
    // The read half must outlive the test — a dropped reader makes
    // the matching writer fail with BrokenPipe. It is returned so a
    // test can also assert what the loop forwarded upstream.
    let (child_read, child_write) = tokio::io::duplex(64 * 1024);
    let (client_read, client_write) = tokio::io::duplex(64 * 1024);
    (
        ProxyShared {
            policy: crate::policy::prepared::PreparedPolicy::new(Policy::default()).into(),
            dry_run: false,
            fail_on: crate::verifier::fail_on::FailOn::None,
            max_frame_bytes: TEST_MAX_FRAME_BYTES,
            audit: Arc::new(audit),
            tally: Arc::new(std::sync::Mutex::new(CallTally::default())),
            session: None,
            wire: Arc::new(Mutex::new(proxy_rpc::WireState::new())),
            pending_tools_list: Arc::new(Mutex::new(PendingToolsList::new())),
            client_out: Arc::new(Mutex::new(
                Box::new(client_write) as Box<dyn tokio::io::AsyncWrite + Unpin + Send>
            )),
            workers: crate::auditor::workers::Workers::single(child_write),
            split: None,
            original_tools_list: Arc::new(Mutex::new(
                std::collections::HashMap::<RpcId, String>::new(),
            )),
            list_busy: Arc::new(AtomicBool::new(false)),
            list_kick: Arc::new(tokio::sync::Notify::new()),
            cancelled_list_id: Arc::new(Mutex::new(None)),
            held_client_list: Arc::new(Mutex::new(None)),
            internal_list_failure: Arc::new(tokio::sync::Mutex::new(None)),
            list_epoch: Arc::new(tokio::sync::Mutex::new(())),
            list_generation: Arc::new(AtomicU64::new(0)),
            verified_tools: Arc::new(std::sync::Mutex::new(VerifiedToolSet {
                generation: 0,
                names: std::collections::HashSet::new(),
            })),
            last_list_template: Arc::new(Mutex::new(String::new())),
            next_internal_id: Arc::new(AtomicU64::new(910_001)),
            init_order_warned: Arc::new(AtomicBool::new(false)),
            abort_tx: abort_tx.clone(),
        },
        abort_tx,
        client_read,
        child_read,
    )
}

/// Register a dispatched in-flight request so a response frame in the
/// opposite direction correlates through the wire table exactly as it
/// would mid-session — an uncorrelated response is denied on shape
/// rather than forwarded, so without this the forwarding assertions
/// below could never distinguish a lost prefix from a missing entry.
async fn wire_register_dispatched(
    shared: &ProxyShared<tokio::io::DuplexStream>,
    direction: crate::protocol::MessageDirection,
    id: RpcId,
    method: &str,
) {
    let entry = proxy_rpc::TrackedRequest::from_extracted(
        method,
        crate::protocol::SupportedProtocolVersion::Mcp2025November25,
        true,
        false,
        &proxy_rpc::ExtractedRequest::default(),
    );
    let mut wire = shared.wire.lock().await;
    wire.register(direction, id.clone(), entry)
        .expect("a single test registration must fit the wire budget");
    wire.mark_dispatched(direction, &id);
}

/// Read exactly `expected` from a test endpoint with a deadline — the
/// correlated-response evidence in both advisory tests is byte-exact,
/// because a forward of the complete frame is the only way the whole
/// prefix + remainder chain can reach the peer intact.
async fn read_exact_or_panic(reader: &mut tokio::io::DuplexStream, expected: &[u8], what: &str) {
    use tokio::io::AsyncReadExt;
    let mut buf = vec![0u8; expected.len()];
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        reader.read_exact(&mut buf),
    )
    .await
    .unwrap_or_else(|_| panic!("{what} must arrive after the frame completes"))
    .expect("the test endpoint must stay readable");
    assert_eq!(
        buf, expected,
        "{what} must be the complete frame byte-for-byte — a lost prefix cannot reproduce it"
    );
}
/// Server→client: a fail-closed audit failure observed while the loop
/// is parked inside an oversized frame's recovery drain must preempt
/// the read. `AuditUnavailable` — rather than the drain's own framing
/// error — proves the edge won; the recovery deadline would otherwise
/// end the same read within half a second.
#[tokio::test]
async fn s2c_audit_failure_cancels_in_progress_frame_read() {
    let audit = AuditLogger::to_tracing_with_fail_closed(true);
    let audit_trip = audit.clone();
    let (shared, _abort_tx, _client_read, _child_read) = shared_for_test(audit);
    let (child_stdout, parked) = StallAfterPrefix::new(oversize_fragment());
    let pump = tokio::spawn(super::proxy_s2c::s2c_loop(
        shared,
        WorkerId::CONTROL,
        child_stdout,
    ));
    tokio::time::timeout(std::time::Duration::from_secs(2), parked.notified())
        .await
        .expect("the loop must park inside the frame read");
    trip_audit_failure(&audit_trip).await;
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(2), pump)
        .await
        .expect("an audit failure must cancel the in-progress read")
        .expect("the pump task must not panic");
    match outcome {
        Err(AuditorError::AuditUnavailable(message)) => {
            assert!(
                message.contains("during frame read"),
                "the preemption must come from the in-progress read arm: {message}"
            );
        }
        other => panic!("expected AuditUnavailable from the cancelled read, got {other:?}"),
    }
}

/// Client→server: the same audit-failure preemption applies to the
/// client-facing direction — the edge is observed inside the nested
/// select the frame read runs in, not only at the loop top.
#[tokio::test]
async fn c2s_audit_failure_cancels_in_progress_frame_read() {
    let audit = AuditLogger::to_tracing_with_fail_closed(true);
    let audit_trip = audit.clone();
    let (shared, abort_tx, _client_read, _child_read) = shared_for_test(audit);
    let abort_rx = abort_tx.subscribe();
    let (client_input, parked) = StallAfterPrefix::new(oversize_fragment());
    let pump = tokio::spawn(super::proxy_c2s::c2s_loop(shared, abort_rx, client_input));
    tokio::time::timeout(std::time::Duration::from_secs(2), parked.notified())
        .await
        .expect("the loop must park inside the frame read");
    trip_audit_failure(&audit_trip).await;
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(2), pump)
        .await
        .expect("an audit failure must cancel the in-progress read")
        .expect("the pump task must not panic");
    match outcome {
        Err(AuditorError::AuditUnavailable(message)) => {
            assert!(
                message.contains("during frame read"),
                "the preemption must come from the in-progress read arm: {message}"
            );
        }
        other => panic!("expected AuditUnavailable from the cancelled read, got {other:?}"),
    }
}

/// Client→server: the abort edge — the session's shutdown signal —
/// observed while the loop is parked inside an in-progress frame read
/// ends the loop with `VerificationFailed` instead of waiting for a
/// peer that never finishes its frame.
#[tokio::test]
async fn c2s_abort_cancels_in_progress_frame_read() {
    let audit = AuditLogger::to_tracing_with_fail_closed(true);
    let (shared, abort_tx, _client_read, _child_read) = shared_for_test(audit);
    let abort_rx = abort_tx.subscribe();
    let (client_input, parked) = StallAfterPrefix::new(oversize_fragment());
    let pump = tokio::spawn(super::proxy_c2s::c2s_loop(shared, abort_rx, client_input));
    tokio::time::timeout(std::time::Duration::from_secs(2), parked.notified())
        .await
        .expect("the loop must park inside the frame read");
    abort_tx.send(true).expect("the loop holds a receiver");
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(2), pump)
        .await
        .expect("an abort edge must cancel the in-progress read")
        .expect("the pump task must not panic");
    match outcome {
        Err(AuditorError::VerificationFailed(_)) => {}
        other => panic!("expected VerificationFailed from the aborted read, got {other:?}"),
    }
}

/// Client→server: the abort drain must receive the bytes the preempted
/// frame read had already consumed. A tools/list the client finished
/// writing before the edge — but whose terminating newline only
/// arrives afterwards — is reconstructed from prefix + pipe and
/// answered on its own id. Without the prefix handoff the drain would
/// scan only the unparseable suffix and fall back to `id: null`, so
/// the `"id":7` response is what proves the chaining.
#[tokio::test]
async fn c2s_abort_drain_scans_preempted_frame_prefix() {
    use tokio::io::AsyncWriteExt;

    let audit = AuditLogger::to_tracing_with_fail_closed(true);
    let (shared, abort_tx, mut client_read, _child_read) = shared_for_test(audit);
    let abort_rx = abort_tx.subscribe();
    // The frame is split across the abort edge: the head is consumed
    // by the in-progress read before the edge fires; the tail only
    // reaches the pipe while the drain is scanning.
    let head = br#"{"jsonrpc":"2.0","id":7,"method":"tools/list""#.to_vec();
    let (client_input, mut pipe_write, parked) = MemoryThenPipe::new(head);
    let pump = tokio::spawn(super::proxy_c2s::c2s_loop(
        shared.clone(),
        abort_rx,
        client_input,
    ));
    tokio::time::timeout(std::time::Duration::from_secs(2), parked.notified())
        .await
        .expect("the loop must consume the frame head and park inside the read");

    // The production abort path records the listing failure before
    // firing the edge — the drain scans only when one is recorded.
    *shared.internal_list_failure.lock().await =
        Some(("test-recorded listing failure".to_string(), false));
    abort_tx.send(true).expect("the loop holds a receiver");
    pipe_write
        .write_all(b",\"params\":{}}\n")
        .await
        .expect("the drain's pipe read must accept the frame tail");

    // The drain's response to the reconstructed tools/list must echo
    // the request's own id — an `id: null` fallback would mean the
    // prefix bytes never reached the scanner.
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        tokio::io::AsyncReadExt::read(&mut client_read, &mut buf),
    )
    .await
    .expect("the drain must answer the in-flight tools/list")
    .expect("the client pipe must stay readable");
    let reply = String::from_utf8_lossy(&buf[..n]);
    assert!(
        reply.contains("\"id\":7"),
        "the answer must echo the inflight request id, not the null fallback: {reply}"
    );
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(2), pump)
        .await
        .expect("the aborted loop must end")
        .expect("the pump task must not panic");
    assert!(
        matches!(outcome, Err(AuditorError::VerificationFailed(_))),
        "the abort still ends the session: {outcome:?}"
    );
}

/// Client→server: a writer fault on a *non*-fail-closed logger
/// notifies `failure_watch` while `is_failed()` stays clear — auditing
/// is advisory, not enforced. The nested select must apply the same
/// policy check as the idle branch: the pinned frame read survives the
/// notification and completes, so the frame is processed normally
/// instead of tearing the session for a condition it is configured to
/// tolerate.
#[tokio::test]
async fn c2s_nonfatal_audit_failure_does_not_preempt_frame_read() {
    use tokio::io::AsyncWriteExt;

    let audit = AuditLogger::to_tracing_with_fail_closed(false);
    let audit_trip = audit.clone();
    let (shared, abort_tx, mut client_read, mut child_read) = shared_for_test(audit);
    let abort_rx = abort_tx.subscribe();
    // A valid correlated response split across the notification: the
    // client answers the server's in-flight request 9, and completing
    // the frame after the fault must forward it upstream byte-for-byte.
    // Prefix loss cannot reproduce that forward — the remainder alone
    // is malformed JSON answered with a client-facing error instead —
    // so the byte-exact upstream assertion is the proof the pinned read
    // kept every consumed byte. The split lands inside the id/payload
    // region rather than at a token boundary.
    let frame = br#"{"jsonrpc":"2.0","id":9,"result":{"marker":"c2s-payload-marker"}}"#;
    wire_register_dispatched(
        &shared,
        crate::protocol::MessageDirection::ServerToClient,
        RpcId::from_u64(9),
        "sampling/createMessage",
    )
    .await;
    let split = frame.len() / 2;
    let (client_input, mut pipe_write, parked) = MemoryThenPipe::new(frame[..split].to_vec());
    let pump = tokio::spawn(super::proxy_c2s::c2s_loop(
        shared.clone(),
        abort_rx,
        client_input,
    ));
    tokio::time::timeout(std::time::Duration::from_secs(2), parked.notified())
        .await
        .expect("the loop must consume the fragment and park inside the read");

    trip_audit_failure(&audit_trip).await;
    assert!(
        !shared.audit.is_failed(),
        "a non-fail-closed fault must stay advisory"
    );
    assert!(
        shared.audit.writer_failed(),
        "the raw fault latch still trips — it is what notifies the watch"
    );
    let mut remainder = frame[split..].to_vec();
    remainder.push(b'\n');
    pipe_write
        .write_all(&remainder)
        .await
        .expect("the pipe must accept the frame remainder");

    let mut expected = frame.to_vec();
    expected.push(b'\n');
    read_exact_or_panic(
        &mut child_read,
        &expected,
        "the forwarded upstream response",
    )
    .await;
    // Nothing malformed reached the client: the frame was valid, so the
    // client-facing pipe must carry no error frame. A nonblocking read
    // probe — anything already written here would mean the frame was
    // mishandled rather than forwarded.
    let mut probe = [0u8; 1];
    let stray = tokio::time::timeout(
        std::time::Duration::from_millis(150),
        tokio::io::AsyncReadExt::read(&mut client_read, &mut probe),
    )
    .await;
    assert!(
        stray.is_err(),
        "no client-facing error may answer a valid correlated frame"
    );
    pump.abort();
}

/// Server→client: the same failure-policy check applies to the
/// opposite direction — a nonfatal writer fault must not preempt the
/// in-progress read there either. Evidence is the clean EOF shutdown:
/// completing the frame and then closing the input lets the pump end
/// `Ok` only if the pinned read survived the notification, finished
/// the frame, and looped back for the next one. The pre-fix behavior —
/// an unconditional `AuditUnavailable` on the fault edge — can never
/// produce that outcome.
#[tokio::test]
async fn s2c_nonfatal_audit_failure_does_not_preempt_frame_read() {
    use tokio::io::AsyncWriteExt;

    let audit = AuditLogger::to_tracing_with_fail_closed(false);
    let audit_trip = audit.clone();
    let (shared, _abort_tx, mut client_read, _child_read) = shared_for_test(audit);
    // Same shape as the c2s leg: a valid correlated response — the
    // server answering the client's in-flight ping 7 — split across
    // the advisory notification. Completing the frame after the fault
    // must forward it to the client byte-for-byte with its id and
    // payload intact; a lost prefix turns the remainder into malformed
    // JSON that never reaches the client in this form.
    let frame = br#"{"jsonrpc":"2.0","id":7,"result":{"marker":"s2c-payload-marker"}}"#;
    wire_register_dispatched(
        &shared,
        crate::protocol::MessageDirection::ClientToServer,
        RpcId::from_u64(7),
        "ping",
    )
    .await;
    let split = frame.len() / 2;
    let (child_stdout, mut pipe_write, parked) = MemoryThenPipe::new(frame[..split].to_vec());
    let pump = tokio::spawn(super::proxy_s2c::s2c_loop(
        shared.clone(),
        WorkerId::CONTROL,
        child_stdout,
    ));
    tokio::time::timeout(std::time::Duration::from_secs(2), parked.notified())
        .await
        .expect("the loop must consume the fragment and park inside the read");

    trip_audit_failure(&audit_trip).await;
    assert!(
        !shared.audit.is_failed(),
        "a non-fail-closed fault must stay advisory"
    );
    let mut remainder = frame[split..].to_vec();
    remainder.push(b'\n');
    pipe_write
        .write_all(&remainder)
        .await
        .expect("the pipe must accept the frame remainder");

    let mut expected = frame.to_vec();
    expected.push(b'\n');
    read_exact_or_panic(&mut client_read, &expected, "the forwarded client response").await;
    // EOF after the completed frame: the surviving loop reads it as a
    // clean end-of-input and shuts down `Ok` — secondary evidence the
    // read looped back rather than tearing the session.
    drop(pipe_write);

    let outcome = tokio::time::timeout(std::time::Duration::from_secs(2), pump)
        .await
        .expect("the loop must reach EOF after completing the frame")
        .expect("the pump task must not panic");
    assert!(
        outcome.is_ok(),
        "a nonfatal audit fault must leave the session alive: {outcome:?}"
    );
}

/// Gives the session a second worker; returns what each of the two is sent.
fn with_second_worker(
    shared: &mut ProxyShared<tokio::io::DuplexStream>,
) -> (tokio::io::DuplexStream, tokio::io::DuplexStream) {
    let (control_read, control) = tokio::io::duplex(4096);
    let (second_read, second) = tokio::io::duplex(4096);
    shared.workers = super::workers::Workers::pair(control, second);
    (control_read, second_read)
}

async fn read_all(mut reader: tokio::io::DuplexStream) -> String {
    let mut text = String::new();
    let read = tokio::io::AsyncReadExt::read_to_string(&mut reader, &mut text);
    tokio::time::timeout(std::time::Duration::from_secs(2), read)
        .await
        .expect("the writer must be closed")
        .expect("the test endpoint must stay readable");
    text
}

async fn register_for_second(
    shared: &ProxyShared<tokio::io::DuplexStream>,
    direction: crate::protocol::MessageDirection,
    id: u64,
    method: &str,
) {
    let entry = proxy_rpc::TrackedRequest::from_extracted(
        method,
        crate::protocol::SupportedProtocolVersion::Mcp2025November25,
        true,
        false,
        &proxy_rpc::ExtractedRequest::default(),
    );
    let id = RpcId::from_u64(id);
    let mut wire = shared.wire.lock().await;
    wire.register(direction, id.clone(), entry.with_worker(WorkerId::SECOND))
        .unwrap();
    wire.mark_dispatched(direction, &id);
}

#[tokio::test]
async fn client_frames_about_a_request_reach_the_worker_that_has_it() {
    use crate::protocol::MessageDirection::{ClientToServer, ServerToClient};

    let audit = AuditLogger::to_tracing_with_fail_closed(false);
    let (mut shared, abort_tx, _client_read, _child_read) = shared_for_test(audit);
    let (control, second) = with_second_worker(&mut shared);
    register_for_second(&shared, ServerToClient, 9, "sampling/createMessage").await;
    register_for_second(&shared, ClientToServer, 3, "ping").await;

    let answer = r#"{"jsonrpc":"2.0","id":9,"result":{}}"#;
    let cancel = r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":3}}"#;
    let input = std::io::Cursor::new(format!("{answer}\n{cancel}\n").into_bytes());
    super::proxy_c2s::c2s_loop(shared.clone(), abort_tx.subscribe(), input)
        .await
        .unwrap();

    assert_eq!(read_all(second).await, format!("{answer}\n{cancel}\n"));
    assert_eq!(read_all(control).await, "");
}

#[tokio::test]
async fn an_answer_counts_only_from_the_worker_that_was_asked() {
    let c2s = crate::protocol::MessageDirection::ClientToServer;
    let audit = AuditLogger::to_tracing_with_fail_closed(false);
    let (mut shared, _abort_tx, mut client_read, _child_read) = shared_for_test(audit);
    let (_control, _second) = with_second_worker(&mut shared);
    register_for_second(&shared, c2s, 7, "ping").await;
    let says = |marker: &str| {
        format!("{{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{{\"from\":\"{marker}\"}}}}\n")
    };

    for (worker, marker) in [(WorkerId::CONTROL, "other"), (WorkerId::SECOND, "asked")] {
        let output = std::io::Cursor::new(says(marker).into_bytes());
        super::proxy_s2c::s2c_loop(shared.clone(), worker, output)
            .await
            .unwrap();
    }

    // The first frame the client sees is the real answer.
    read_exact_or_panic(&mut client_read, says("asked").as_bytes(), "the answer").await;
}

#[tokio::test]
async fn a_refused_server_request_is_answered_to_the_worker_that_made_it() {
    let audit = AuditLogger::to_tracing_with_fail_closed(false);
    let (mut shared, _abort_tx, _client_read, _child_read) = shared_for_test(audit);
    let (control, second) = with_second_worker(&mut shared);

    let request = br#"{"jsonrpc":"2.0","id":4,"method":"no/such","params":{}}"#;
    let mut output = request.to_vec();
    output.push(b'\n');
    super::proxy_s2c::s2c_loop(
        shared.clone(),
        WorkerId::SECOND,
        std::io::Cursor::new(output),
    )
    .await
    .unwrap();
    shared.workers.close().await;

    let refusal = read_all(second).await;
    assert!(refusal.contains("\"id\":4") && refusal.contains("\"error\""));
    assert_eq!(read_all(control).await, "");
}

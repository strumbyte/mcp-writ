//! Client→server direction of `run_proxy`: frame classification, MCP
//! decision enforcement, legacy tools/call / tools/list policy checks,
//! opt-in trajectory / Confused Deputy session accounting, and forwarding.
//!
//! Every frame is classified (request / notification / response) and
//! decided through `Policy::decide_mcp` before it crosses the wire:
//! denied requests get a JSON-RPC error, denied notifications are
//! dropped, and malformed frames are never forwarded.

use tokio::io::{AsyncBufReadExt, BufReader};

use super::checker;
use super::proxy_rpc::{self, Responder, WireFrame, WireState};
use super::proxy_state::ProxyShared;
use super::proxy_wire::{
    FrameRoot, build_jsonrpc_error, build_tools_list_error_response, envelope_ids_exhaustive,
    extract_raw_id_json, extract_tool_name_from_json, frame_too_large_message, oversize_extra,
    read_proxy_frame, read_proxy_frame_tracked, recover_id_candidates,
    recover_id_candidates_proven, recover_last_root_id_candidates, recover_method,
    recover_response_shape, response_shape_unknown, rpc_id_from_raw_id, write_client_frame,
};
use super::session::RpcId;
use super::split::{self, Admission};
use super::workers::WorkerId;
use crate::error::AuditorError;
use crate::framing::{BoundedFrame, OversizeFrame};
use crate::policy::mcp::{DenyReason, DropReason, McpVerdict};
use crate::protocol::{MessageDirection, SupportedProtocolVersion};

const C2S: MessageDirection = MessageDirection::ClientToServer;
const S2C: MessageDirection = MessageDirection::ServerToClient;
const V26: SupportedProtocolVersion = SupportedProtocolVersion::Mcp2026July28;

/// Client → Server direction.
///
/// Each stdin line is parsed once, classified, and decided. Allowed
/// requests are registered in the shared wire table so responses in the
/// opposite direction can correlate; denied ones are answered with a
/// JSON-RPC error (under `--dry-run` only observable `tools/call` policy
/// denials forward-but-tracked — every other denial stays enforced).
/// Allowed
/// notifications are forwarded; dropped ones are audited only. Responses
/// must answer a tracked server→client request or they are dropped.
pub(crate) async fn c2s_loop<W, R>(
    shared: ProxyShared<W>,
    mut abort_rx: tokio::sync::watch::Receiver<bool>,
    client_input: R,
) -> Result<(), AuditorError>
where
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
    R: tokio::io::AsyncRead + Unpin,
{
    let mut reader = BufReader::new(client_input);
    let mut fail_watch = shared.audit.failure_watch();
    // Accumulation buffer for the in-progress frame read. The tracked
    // framing read leaves it empty on every completion path, so bytes
    // here after a preemption are exactly the cancelled frame's
    // consumed prefix — the abort drain chains them ahead of the pipe
    // so a frame the client finished writing before the abort edge is
    // still seen whole.
    let mut frame_scratch = crate::framing::FrameReadState::default();

    loop {
        shared.audit.ensure_available()?;
        // Peek before committing to a frame read — the same contract the
        // S2C loop follows (F-31): `fill_buf` only peeks, so a fail/abort
        // edge observed while idle loses no input. Once bytes are
        // buffered the frame read — including an oversized frame's
        // bounded recovery drain — runs inside a nested select that a
        // fail/abort edge preempts. A fatal edge ends the session
        // outright, so the half-consumed line it strands in the reader
        // is never resynchronized against — but the abort drain still
        // receives its accumulated prefix, so a coalesced tools/list in
        // that frame is answered instead of silently lost. A *nonfatal*
        // notification (auditing degraded without enforcement, or a
        // spurious abort edge) never abandons the pinned frame future —
        // the loop re-polls the same read, so no consumed byte is lost.
        let read = tokio::select! {
            biased;
            _ = fail_watch.changed() => {
                // The writer died while the relay sat idle — a
                // fail-closed session ends here rather than
                // discovering the dead sink on the next frame.
                if shared.audit.is_failed() {
                    return Err(AuditorError::AuditUnavailable(
                        "audit writer failed while the relay was idle".into(),
                    ));
                }
                continue;
            }
            res = abort_rx.changed() => {
                if res.is_ok() && *abort_rx.borrow() {
                    tracing::error!("session aborted due to S2C verification failure; stopping C2S immediately");
                    answer_inflight_client_list(&shared, &mut reader, frame_scratch.accumulated()).await?;
                    return Err(AuditorError::VerificationFailed("session aborted on server→client verification".to_string()));
                }
                continue;
            }
            () = split_wake(&shared) => {
                resume_waiting_calls(&shared).await?;
                continue;
            }
            avail = reader.fill_buf() => match avail {
                Err(e) => return Err(AuditorError::Io(e)),
                Ok(_) => {
                    // Pin the frame read outside the inner select: when
                    // a notification edge wins but carries no fatal
                    // condition the loop re-polls the *same* future, so
                    // the partial frame it already consumed is never
                    // dropped with a cancelled read. The scope ends
                    // before the outcome is handled, releasing the
                    // reader/scratch borrows for the drain.
                    enum NestedRead {
                        Frame(Result<Option<BoundedFrame>, AuditorError>),
                        AuditDied,
                        Aborted,
                    }
                    let outcome = {
                        let frame =
                            read_proxy_frame_tracked(&mut reader, shared.max_frame_bytes, &mut frame_scratch);
                        tokio::pin!(frame);
                        loop {
                            break tokio::select! {
                                biased;
                                _ = fail_watch.changed() => {
                                    // Mirror the idle branch: only a
                                    // fatal audit failure preempts the
                                    // read — a nonfatal notification
                                    // (auditing stays advisory) falls
                                    // through and the same frame future
                                    // is polled again.
                                    if shared.audit.is_failed() {
                                        NestedRead::AuditDied
                                    } else {
                                        continue;
                                    }
                                }
                                abort = abort_rx.changed() => {
                                    if abort.is_ok() && *abort_rx.borrow() {
                                        NestedRead::Aborted
                                    } else {
                                        continue;
                                    }
                                }
                                frame = &mut frame => NestedRead::Frame(frame),
                            };
                        }
                    };
                    match outcome {
                        NestedRead::AuditDied => Err(AuditorError::AuditUnavailable(
                            "audit writer failed during frame read".into(),
                        )),
                        NestedRead::Aborted => {
                            answer_inflight_client_list(&shared, &mut reader, frame_scratch.accumulated())
                                .await?;
                            Err(AuditorError::VerificationFailed(
                                "session aborted on server→client verification".to_string(),
                            ))
                        }
                        NestedRead::Frame(frame) => frame,
                    }
                }
            },
        };

        match read {
            Ok(Some(BoundedFrame::Line(line))) => {
                // Structural gate: invalid JSON or duplicate keys never
                // reach the decision layer — the client gets an error and
                // nothing is forwarded. `parse_and_verify` is the one
                // parse this frame gets: classification, the policy
                // checker, and the session gates all share its `RawJson`
                // through the `VerifiedFrame` view instead of reparsing.
                let view = match checker::VerifiedFrame::parse_and_verify(&line) {
                    Ok(view) => view,
                    Err(checker::FrameReject::Parse) => {
                        deny_malformed(&shared, None, "invalid JSON").await?;
                        continue;
                    }
                    Err(checker::FrameReject::Checked { json, reason }) => {
                        let raw_id = extract_raw_id_json(&json);
                        deny_malformed(&shared, raw_id.as_deref().or(Some("null")), &reason)
                            .await?;
                        continue;
                    }
                };
                match proxy_rpc::classify_frame(view.value()) {
                    WireFrame::Malformed { reason, raw_id } => {
                        deny_malformed(&shared, raw_id, reason).await?;
                    }
                    WireFrame::Notification { method } => {
                        c2s_notification(&shared, &view, &method).await?;
                    }
                    WireFrame::Response { id, raw_id } => {
                        c2s_response(&shared, &view, &id, raw_id).await?;
                    }
                    WireFrame::Request { method, id, raw_id } => {
                        c2s_request(&shared, &view, &method, &id, raw_id).await?;
                    }
                }
            }
            Ok(Some(BoundedFrame::Oversize(frame))) => {
                c2s_oversize(&shared, &frame).await?;
            }
            Ok(None) => {
                // Calls that wait for their worker were made in time.
                if let Some(split) = &shared.split {
                    let deadline = tokio::time::Instant::now() + split.drain_budget();
                    while split.has_waiting() {
                        let woken = tokio::time::timeout_at(deadline, split.wake.notified());
                        if woken.await.is_err() {
                            refuse_waiting_calls(&shared, split).await?;
                            break;
                        }
                        resume_waiting_calls(&shared).await?;
                    }
                    split.close();
                }
                // AsyncWrite::shutdown is only a flush for tokio::fs::File
                // (Windows pipes). Drop the writer to deliver EOF instead.
                shared.workers.close().await;
                break;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Resolves when a call kept for later may be sendable.
async fn split_wake<W>(shared: &ProxyShared<W>) {
    match &shared.split {
        Some(split) => split.wake.notified().await,
        None => std::future::pending().await,
    }
}

/// Takes the kept calls through every check again. Those that still have to
/// wait are kept once more, in the same order.
async fn resume_waiting_calls<W>(shared: &ProxyShared<W>) -> Result<(), AuditorError>
where
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let Some(split) = &shared.split else {
        return Ok(());
    };
    for (id, frame) in split.take_waiting() {
        // It parsed when it was kept.
        let Ok(view) = checker::VerifiedFrame::parse_and_verify(&frame) else {
            continue;
        };
        if let Some(raw_id) = extract_raw_id_json(view.json()) {
            c2s_request(shared, &view, "tools/call", &id, &raw_id).await?;
        }
    }
    Ok(())
}

/// The client is gone and the calls it left could not be sent in time.
async fn refuse_waiting_calls<W>(
    shared: &ProxyShared<W>,
    split: &split::Split<W>,
) -> Result<(), AuditorError>
where
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    for (id, frame) in split.take_waiting() {
        let raw_id = split::raw_id_of(&id);
        let tool = nojson::RawJson::parse(&frame)
            .ok()
            .and_then(|json| extract_tool_name_from_json(&json));
        let reason = "the session ended before the call could be sent";
        deny_busy_tools_call(shared, &raw_id, tool.as_deref(), reason, None, false).await?;
    }
    Ok(())
}

/// Emit the client-visible error for an internally-owned listing that
/// failed on the S2C side (the post-`initialize` probe, a `list_changed`
/// revalidation — verification failure or policy rejection). The S2C
/// path only records the failure reason here; this side knows which
/// client request, if any, was coalesced behind the dead listing: one
/// already `hold_client_list`-ed, or one still in transit in this pipe
/// because the C2S pump had not run when the failure fired. A coalesced
/// request's denial echoes its own id — an `id:null` frame answers
/// nothing the client is waiting on — while a failure that emitted no
/// client-visible reply still emits `id:null` so the abort stays
/// observable. The scan window is bounded — a frame the client has not
/// written yet dies with the session, as before.
///
/// An `AsyncBufRead` that serves `prefix` bytes before delegating to
/// `inner` — the abort drain's view of a frame the preempted read had
/// already partly consumed. `fill_buf` never mixes sources in one
/// return, so a consume never straddles the boundary: while the prefix
/// is non-empty every consume applies to it alone, and once it empties
/// everything reaches the inner reader unchanged. With an empty prefix
/// the wrapper is transparent — pre-input-consumption aborts drain
/// exactly the bytes they used to.
struct PrefixedReader<'a, R> {
    prefix: &'a [u8],
    inner: &'a mut R,
}

impl<R: tokio::io::AsyncBufRead + Unpin> tokio::io::AsyncRead for PrefixedReader<'_, R> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            let n = this.prefix.len().min(buf.remaining());
            buf.put_slice(&this.prefix[..n]);
            this.prefix = &this.prefix[n..];
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut *this.inner).poll_read(cx, buf)
    }
}

impl<R: tokio::io::AsyncBufRead + Unpin> tokio::io::AsyncBufRead for PrefixedReader<'_, R> {
    fn poll_fill_buf(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<&[u8]>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            return std::task::Poll::Ready(Ok(this.prefix));
        }
        std::pin::Pin::new(&mut *this.inner).poll_fill_buf(cx)
    }

    fn consume(self: std::pin::Pin<&mut Self>, amt: usize) {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            // `fill_buf` only ever returned prefix bytes, so `amt` is
            // bounded by the prefix — a larger consume means the
            // framing layer broke its own window contract.
            this.prefix = &this.prefix[amt..];
        } else {
            std::pin::Pin::new(&mut *this.inner).consume(amt)
        }
    }
}

/// Non-listing aborts carry no recorded failure: the S2C site already
/// emitted whatever the client sees, so this returns without scanning.
///
/// `frame_prefix` carries the bytes a preempted frame read had already
/// consumed when the abort edge won: the drain scans them ahead of the
/// pipe, so a tools/list the client finished writing before the edge —
/// even one whose newline never made it into the abandoned read — is
/// reconstructed and answered rather than lost with the cancelled
/// future. An empty prefix is the pre-input-consumption case and scans
/// the pipe exactly as before.
async fn answer_inflight_client_list<W, R>(
    shared: &ProxyShared<W>,
    reader: &mut BufReader<R>,
    frame_prefix: &[u8],
) -> Result<(), AuditorError>
where
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
    R: tokio::io::AsyncRead + Unpin,
{
    // The recorded reason stays off the wire — the drain's error
    // responses are the constant text from `build_tools_list_error_response`.
    let Some((_reason, answered)) = shared.internal_list_failure.lock().await.take() else {
        return Ok(());
    };
    // An inline reply on a real request id already made the abort
    // observable — the `id: null` fallback is reserved for failures
    // that answered nothing.
    let mut emitted = answered;
    if let Some((_id, raw_id)) = shared.held_client_list.lock().await.take() {
        let response = build_tools_list_error_response(&raw_id);
        write_client_frame(&shared.client_out, &response).await?;
        emitted = true;
    }
    // The window only has to cover delivery of bytes the client already
    // flushed into the OS pipe — anything later legitimately dies with
    // the session.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(150);
    let mut drain_reader = PrefixedReader {
        prefix: frame_prefix,
        inner: reader,
    };
    loop {
        let read = match tokio::time::timeout_at(deadline, drain_reader.fill_buf()).await {
            Ok(Ok(buf)) if !buf.is_empty() => {
                // The whole frame read — not only the peek — stays inside
                // the drain deadline: a client that flushed a newline-free
                // fragment before the abort must not hold the drain open
                // past its window, so expiry stops the scan and falls
                // through to the `id: null` fallback exactly like a
                // missing frame. Frames that complete inside the window
                // are still answered on their own ids.
                match tokio::time::timeout_at(
                    deadline,
                    read_proxy_frame(&mut drain_reader, shared.max_frame_bytes),
                )
                .await
                {
                    Ok(read) => read,
                    Err(_) => break,
                }
            }
            Ok(Ok(_)) => break,
            Ok(Err(e)) => return Err(AuditorError::Io(e)),
            Err(_) => break,
        };
        let Ok(Some(BoundedFrame::Line(line))) = read else {
            break;
        };
        #[cfg(feature = "measure")]
        crate::measure::incr(&crate::measure::JSON_PARSE_CALLS, 1);
        let Ok(json) = nojson::RawJson::parse(line.trim()) else {
            continue;
        };
        if let WireFrame::Request { method, raw_id, .. } = proxy_rpc::classify_frame(json.value())
            && method == "tools/list"
        {
            let response = build_tools_list_error_response(raw_id);
            write_client_frame(&shared.client_out, &response).await?;
            emitted = true;
        }
    }
    if !emitted {
        let response = build_tools_list_error_response("null");
        write_client_frame(&shared.client_out, &response).await?;
    }
    Ok(())
}

/// A client→server frame that exceeded `max_frame_bytes`: refused
/// before parse, so the retained head/tail windows stand in for it.
///
/// A `method` member marks a request or notification. A request's
/// recovered `id` is echoed back in a JSON-RPC error — the sender gets
/// a per-request failure instead of a dead session. A frame whose
/// `method` survives but whose `id` does not is answered on `id: null`
/// unless the method names a `notifications/*` method — JSON-RPC
/// orders members freely, so a request's `id` can sit between the
/// retained windows, and answering costs a stray error on a true
/// notification where silence would hang a true request's waiter.
/// Without `method` the frame is likely a *response* to a
/// server→client request: resolved `id` candidates release that
/// request's tracked entry and an error goes to the *server* (2025
/// only — 2026 forbids client→server responses) so its request does
/// not hang. A frame that proves response shape yet correlates to
/// nothing fails the session closed while a dispatched server→client
/// request still awaits its answer — the same unattributable-response
/// posture the S2C path takes; a fully retained frame naming only
/// untracked ids is a proven orphan. A `method` recovered from a
/// *later* root of a reassembled multi-root frame never reclassifies
/// a first root proving response shape. Unidentifiable frames get an
/// `id: null` error, the same posture `deny_malformed` takes.
///
/// Nothing oversized is ever forwarded — including under `--dry-run`,
/// because dry-run observes decisions on frames the proxy still
/// possesses; here only bounded windows were retained.
async fn c2s_oversize<W>(shared: &ProxyShared<W>, frame: &OversizeFrame) -> Result<(), AuditorError>
where
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let response_shape = recover_response_shape(frame);
    let (method, method_root) = match recover_method(frame) {
        // A `method` recovered from a *later* root never reclassifies
        // the frame's own (first) root: a root proving response shape
        // consumed a response slot, so the response handling below
        // owns the frame — correlated from its own root's `id`
        // candidates, or failed closed when the conflicting roots
        // prevent attribution. A single notification root still owes
        // no answer.
        Some((_, FrameRoot::Last)) if response_shape => (None, FrameRoot::First),
        recovered => recovered
            .map(|(m, r)| (Some(m), r))
            .unwrap_or((None, FrameRoot::First)),
    };
    let ids = if method.is_some() {
        // A recovered `method` pairs only with `id` candidates from
        // the same root — on a reassembled multi-root frame another
        // root's `id` was never named by this request.
        match method_root {
            FrameRoot::First => recover_id_candidates_proven(frame),
            FrameRoot::Last => recover_last_root_id_candidates(frame),
        }
    } else {
        // `prefer_tail`: a response's `id` is serialized last by the
        // TS SDK; a request's sits ahead of `params`.
        recover_id_candidates(frame, true)
    };

    if method.is_none() && response_shape {
        // Response interpretation first: a recovered id that names a
        // tracked server→client request is answered with an error back
        // to the server (the denied-response path's existing posture).
        // Both the shape and the id must be *proven* — a client
        // request's `method` can sit in the omitted middle, so a
        // method-less frame is not by itself a response, and only
        // envelope-depth candidates count: a tail hit a nested
        // `result.id` could spell must not retire a registration.
        let mut released: Option<(String, super::proxy_rpc::TrackedRequest)> = None;
        // Distinct raw spellings resolve to the same canonical id —
        // `9` and `9.0` are both `Number("9e0")`. Repeating a lookup
        // for a canonical id already probed `None` would observe a
        // *newer* registration than the miss settled: a same-id
        // replacement registered after the miss must never be consumed
        // by a frame it postdates, so probes dedup on `RpcId` while
        // still scanning every distinct id the frame names.
        let mut probed = std::collections::HashSet::new();
        for raw in recover_id_candidates_proven(frame) {
            let Some(id) = rpc_id_from_raw_id(&raw) else {
                continue;
            };
            if !probed.insert(id.clone()) {
                continue;
            }
            // A response can race its own request's dispatch — wait on
            // the outcome bound to the registration seen first, as the
            // ordinary response path does: a cancel retiring it
            // mid-wait, or a same-id replacement following, can never
            // be handed this frame.
            if let Some(entry) =
                proxy_rpc::take_after_dispatch(&shared.wire, Responder::Client, &id, None).await
            {
                released = Some((raw, entry));
                break;
            }
        }
        if let Some((raw, entry)) = released {
            proxy_rpc::audit_decision(
                &shared.audit,
                C2S,
                "response",
                Some(entry.method.as_str()),
                Some(raw.as_str()),
                entry.version,
                McpVerdict::Deny(DenyReason::FrameTooLarge),
                false,
                shared.dry_run,
                Some(oversize_extra(frame, shared.max_frame_bytes)),
            )?;
            if !matches!(entry.version, V26) {
                let msg = format!(
                    "mcp-writ: response to '{}' rejected ({})",
                    entry.method,
                    DenyReason::FrameTooLarge.as_str(),
                );
                shared
                    .workers
                    .send(entry.worker, &build_jsonrpc_error(&raw, &msg))
                    .await?;
            }
            return Ok(());
        }
    }

    // Request, notification, or unidentifiable: audit, then answer the
    // client — requests (and unidentifiable frames) get the recovered id
    // or `null`; notifications get nothing, since a notification is
    // never owed an answer.
    let raw_id = ids
        .iter()
        .find(|raw| rpc_id_from_raw_id(raw).is_some_and(|id| !matches!(id, RpcId::Null)))
        .cloned();
    let version = shared.wire.lock().await.passive_version();
    let kind = if method.is_none() {
        // No `method` anywhere in the retained windows and no tracked
        // server request resolved — an oversized response that cannot
        // be correlated, or an unidentifiable frame.
        "response"
    } else if raw_id.is_none()
        && method
            .as_deref()
            .is_some_and(|m| m.starts_with("notifications/"))
    {
        // Only a recovered `notifications/*` method proves a dropped
        // frame owed no answer — any other method could belong to a
        // request whose `id` fell between the retained windows.
        "notification"
    } else {
        "request"
    };
    proxy_rpc::audit_decision(
        &shared.audit,
        C2S,
        kind,
        method.as_deref(),
        raw_id.as_deref(),
        version,
        McpVerdict::Deny(DenyReason::FrameTooLarge),
        false,
        shared.dry_run,
        Some(oversize_extra(frame, shared.max_frame_bytes)),
    )?;
    if kind == "notification" {
        return Ok(());
    }
    // A frame that proved response shape consumed a response slot —
    // whichever in-flight server→client request it answered may now
    // wait forever on a reply that is never coming, and its identity
    // is unprovable: candidates that resolved were already settled by
    // the matched arm above, so a fully retained frame whose usable
    // (parseable, non-null) `id`s are all untracked is a proven
    // orphan that stranded nothing it claimed. Anything else — no
    // usable id, or the real `id` lost in the dropped middle — cannot
    // be attributed, so the session fails closed and teardown settles
    // the pending requests rather than leave them hanging (2025 only:
    // 2026 forbids server→client requests, so nothing can be
    // stranded).
    if kind == "response"
        && !matches!(version, V26)
        && (response_shape || response_shape_unknown(frame))
        && shared.wire.lock().await.has_unanswered(Responder::Client)
    {
        let orphan = envelope_ids_exhaustive(frame)
            && recover_id_candidates_proven(frame)
                .iter()
                .any(|raw| rpc_id_from_raw_id(raw).is_some_and(|id| !matches!(id, RpcId::Null)));
        if !orphan {
            return Err(AuditorError::VerificationFailed(
                "oversized response could not be attributed to an in-flight request".to_string(),
            ));
        }
    }
    // A recovered response id names a request the *server* made —
    // echoing it to the client would attribute the refusal to a request
    // the client never sent, so an unmatched response errors on null.
    let error_id = if kind == "response" {
        "null"
    } else {
        raw_id.as_deref().unwrap_or("null")
    };
    write_client_frame(
        &shared.client_out,
        &build_jsonrpc_error(
            error_id,
            &frame_too_large_message("request", shared.max_frame_bytes),
        ),
    )
    .await
}

/// Malformed client frames get a JSON-RPC error (`id` echoed when
/// readable) and a `mcp_message.denied` audit event — nothing forwards.
async fn deny_malformed<W>(
    shared: &ProxyShared<W>,
    raw_id: Option<&str>,
    reason: &str,
) -> Result<(), AuditorError>
where
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    proxy_rpc::audit_decision(
        &shared.audit,
        C2S,
        "malformed",
        None,
        raw_id,
        shared
            .wire
            .lock()
            .await
            .wire_version()
            .unwrap_or(SupportedProtocolVersion::Mcp2025November25),
        McpVerdict::Deny(DenyReason::Shape),
        false,
        shared.dry_run,
        Some(format!("malformed={reason}")),
    )?;
    write_client_frame(
        &shared.client_out,
        &build_jsonrpc_error(
            raw_id.unwrap_or("null"),
            &format!("malformed JSON-RPC frame ({reason})"),
        ),
    )
    .await
}

/// One client-originated notification: decide, then forward or drop.
async fn c2s_notification<W>(
    shared: &ProxyShared<W>,
    view: &checker::VerifiedFrame<'_>,
    method: &str,
) -> Result<(), AuditorError>
where
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let ext = proxy_rpc::extract_notification(view.value(), method);
    let mut wire = shared.wire.lock().await;
    let version = wire.passive_version();
    if method == "notifications/cancelled"
        && let Some(split) = &shared.split
        && ext
            .cancel_id
            .as_ref()
            .is_some_and(|id| split.cancel_waiting(id))
    {
        // No worker has seen the call, so none is told.
        drop(wire);
        return proxy_rpc::audit_decision(
            &shared.audit,
            C2S,
            "notification",
            Some(method),
            None,
            version,
            McpVerdict::Drop(DropReason::Shape),
            false,
            shared.dry_run,
            Some("the call was cancelled before it was sent".to_string()),
        );
    }
    // A `notifications/cancelled` naming the reserved internal-request
    // namespace is consumed here — audited, never forwarded: the client
    // cannot legitimately name an id only the auditor mints, and letting
    // one reach the server would cancel a real internal request and
    // stall list revalidation mid-flight. Under --dry-run the "observe
    // but forward" rule still cannot apply — the server must not see a
    // cancel for an id it never received a request for.
    if method == "notifications/cancelled"
        && ext
            .cancel_id
            .as_ref()
            .is_some_and(RpcId::is_internal_namespace)
    {
        drop(wire);
        proxy_rpc::audit_decision(
            &shared.audit,
            C2S,
            "notification",
            Some(method),
            None,
            version,
            McpVerdict::Drop(DropReason::Shape),
            false,
            shared.dry_run,
            Some("cancel id uses the reserved internal namespace".to_string()),
        )?;
        return Ok(());
    }
    let verdict = {
        let cancel_target = ext
            .cancel_id
            .as_ref()
            .map(|id| wire.cancel_facts(C2S, id, version))
            .unwrap_or_default();
        let progress = ext
            .progress_token
            .as_ref()
            .map(|t| wire.progress(C2S, t))
            .unwrap_or_default();
        let msg = proxy_rpc::notification_message(
            version,
            C2S,
            method,
            &ext,
            cancel_target,
            progress,
            None,
            None,
        );
        shared.policy.decide_mcp(&msg, &wire.session_facts())
    };
    match verdict {
        McpVerdict::Allow(_) => {
            // A cancelled in-flight request may never see the response
            // that would close its bookkeeping — release the pending
            // entries while the wire entry still identifies the id's
            // method (on_notification_forwarded marks/removes it).
            let cancelled = if method == "notifications/cancelled" {
                ext.cancel_id.as_ref().and_then(|cancel_id| {
                    cancelled_release_for(&wire, cancel_id)
                        .map(|release| (cancel_id.clone(), release))
                })
            } else {
                None
            };
            // Before the forward retires the request the notification names.
            let worker = wire.notified_worker(method, &ext);
            wire.on_notification_forwarded(C2S, version, method, &ext);
            drop(wire);
            if let Some((cancel_id, release)) = cancelled {
                release_cancelled_bookkeeping(shared, &cancel_id, release).await;
            }
            // A `tools/list` held behind an internal listing never
            // reached the wire — cancel it by dropping the hold so the
            // settled emit does not answer a dead request.
            if method == "notifications/cancelled"
                && let Some(cancel_id) = ext.cancel_id.as_ref()
            {
                let mut held = shared.held_client_list.lock().await;
                if held.as_ref().is_some_and(|(id, _)| id == cancel_id) {
                    *held = None;
                }
            }
            proxy_rpc::audit_forwarded_decision(
                &shared.audit,
                C2S,
                "notification",
                Some(method),
                None,
                version,
                verdict,
                shared.dry_run,
                None,
            )
            .await?;
            match shared.workers.send(worker, view.frame()).await {
                Ok(()) => match &shared.split {
                    Some(split) if method == "notifications/roots/list_changed" => {
                        split::broadcast(shared, split, view.frame()).await
                    }
                    _ => Ok(()),
                },
                Err(e) => {
                    // Skipped for `DeliveryUncertain` — the complete
                    // frame may still have crossed, so "not forwarded"
                    // is unprovable.
                    if !matches!(e, AuditorError::DeliveryUncertain(_)) {
                        proxy_rpc::audit_forward_failed(
                            &shared.audit,
                            C2S,
                            "notification",
                            Some(method),
                            None,
                            version,
                            verdict,
                            shared.dry_run,
                            None,
                        );
                    }
                    Err(e)
                }
            }
        }
        McpVerdict::Drop(_) => {
            // Dropped notifications never reach the server — a dry-run
            // forward would leak a notification the policy refused to a
            // server that may act on it (a dropped `cancelled` still
            // cancels, a dropped `initialized` still arms the session).
            drop(wire);
            proxy_rpc::audit_decision(
                &shared.audit,
                C2S,
                "notification",
                Some(method),
                None,
                version,
                verdict,
                false,
                shared.dry_run,
                None,
            )?;
            Ok(())
        }
        // Notifications never produce a JSON-RPC answer — deny/undecided
        // cannot arise for them; fail closed as a drop.
        _ => {
            drop(wire);
            proxy_rpc::audit_decision(
                &shared.audit,
                C2S,
                "notification",
                Some(method),
                None,
                version,
                verdict,
                false,
                shared.dry_run,
                None,
            )?;
            Ok(())
        }
    }
}

/// Bookkeeping a forwarded `notifications/cancelled` can strand when the
/// server honours the cancel by dropping the request without responding —
/// decided while the wire entry still identifies the cancel target's
/// method (registration entries do not survive `on_notification_forwarded`
/// in a form that carries it).
#[derive(Clone, Copy)]
enum CancelledRelease {
    /// A forwarded in-flight `tools/call`: the trajectory pending call
    /// and the Confused Deputy pending list its response would close.
    ToolCall,
    /// A forwarded client `tools/list`: the busy gate, the bounded
    /// pending-id set, and the stored request template the response
    /// would consume.
    ToolsList,
}

/// Which bookkeeping a forwarded cancel must release for the request it
/// names — `None` for ids that aren't tracked or that release nothing on
/// cancellation. Internal `tools/list` requests are unreachable here —
/// their ids sit in the reserved string namespace, and client cancels
/// naming it are consumed in `c2s_notification` before this runs. The
/// `!entry.internal` guard stays as the structural backstop: internal
/// bookkeeping is never released by client traffic, and a reserved-id
/// cancel is dropped, not forwarded.
fn cancelled_release_for(wire: &WireState, cancel_id: &RpcId) -> Option<CancelledRelease> {
    let entry = wire.get(C2S, cancel_id)?;
    if entry.method == "tools/call" {
        Some(CancelledRelease::ToolCall)
    } else if entry.method == "tools/list" && !entry.internal {
        Some(CancelledRelease::ToolsList)
    } else {
        None
    }
}

/// Release the bookkeeping a forwarded cancel can strand. A `tools/call`
/// releases the session entries its response would close; a client
/// `tools/list` releases the bounded pending-id set and the stored
/// request template, then hands the cancelled id to the S2C loop, which
/// drops the dead collection and either drives a queued `list_changed`
/// revalidation or clears `list_busy` — without that handoff a cancelled
/// list leaves the gate latched (every later `tools/call` denied,
/// fail-closed degraded into a liveness failure) or, mid-`list_changed`,
/// unlatches it against a stale verified set.
async fn release_cancelled_bookkeeping<W>(
    shared: &ProxyShared<W>,
    cancel_id: &RpcId,
    release: CancelledRelease,
) where
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    match release {
        CancelledRelease::ToolCall => {
            if let Some(ref session) = shared.session {
                let mut state = session.lock().await;
                state.take_pending_list(cancel_id);
                // Cancellation is advisory — the forwarded call may
                // already have run server-side, so release it as an
                // unverified completion: its side_effect still feeds
                // trajectory deny matching, but it must not overwrite
                // the verified marker (a cancelled benign call would
                // otherwise launder `after=X` rules keyed on the real
                // predecessor). `take_pending_list` still releases the
                // deputy's pending list.
                state.release_pending_tool_call_unverified(cancel_id);
            }
        }
        CancelledRelease::ToolsList => {
            shared.pending_tools_list.lock().await.remove(cancel_id);
            // `original_tools_list` is keyed by canonical `RpcId`, so the
            // cancel's canonical id resolves the entry directly.
            shared.original_tools_list.lock().await.remove(cancel_id);
            // Hand the cancelled id to the S2C loop: it releases the
            // dead collection, then drives any queued `list_changed`
            // revalidation — or clears the busy gate when none is owed.
            // Clearing `list_busy` here would race `handle_list_changed`'s
            // `swap(true)`, so only the S2C side ever releases the gate.
            *shared.cancelled_list_id.lock().await = Some(cancel_id.clone());
            shared.list_kick.notify_one();
        }
    }
}

/// One client-originated response — must answer a tracked server→client
/// request. An uncorrelated or malformed response is dropped; when a
/// tracked request exists the proxy answers the server on the client's
/// behalf so the request does not hang (2025 only — 2026 forbids
/// client→server responses entirely).
async fn c2s_response<W>(
    shared: &ProxyShared<W>,
    view: &checker::VerifiedFrame<'_>,
    id: &RpcId,
    raw_id: &str,
) -> Result<(), AuditorError>
where
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut ext = proxy_rpc::extract_response(view.value());
    // A response can race its own request's dispatch: `s2c_request`
    // registers the (S2C,id) entry before the client write and marks it
    // dispatched only after the write lands, so a fast answer can
    // arrive in between. The wait binds to the registration it started
    // on (`seq`): a pre-write rollback frees the id, and a *new*
    // request re-registering it undispatched must neither keep this
    // waiter parked nor resolve through `answered` — the frame answers
    // the removed registration, never the replacement.
    let answered =
        proxy_rpc::answered_after_dispatch(&shared.wire, Responder::Client, id, None).await;
    let mut wire = shared.wire.lock().await;
    // The probe ran outside this guard — re-confirm the registration
    // under the id is still the one that resolved before consuming it:
    // a cancel plus same-id replacement could have interleaved.
    let answered = answered.filter(|a| wire.get(S2C, id).is_some_and(|e| e.seq == a.seq));
    // The revision a response is judged under is the answered request's —
    // the registration the `waited_seq`-bound probe resolved, never a
    // same-id replacement or an already-answered subscription sitting
    // under the id now. Absent a matched request, fall back to the
    // established wire rather than adopt a replacement's revision.
    let version = wire
        .get(S2C, id)
        .filter(|e| answered.as_ref().is_some_and(|a| a.seq == e.seq))
        .map(|e| e.version)
        .unwrap_or_else(|| wire.passive_version());
    let verdict = {
        let answered_facts = answered.as_ref().map(proxy_rpc::answered_facts);
        let msg = proxy_rpc::response_message(C2S, version, &ext, answered_facts);
        shared.policy.decide_mcp(&msg, &wire.session_facts())
    };
    match verdict {
        McpVerdict::Allow(_) => {
            // Consume only the registration the `waited_seq` probe
            // resolved — a same-id replacement or an already-answered
            // subscription under the id is not this response's request.
            let mut entry = if answered.is_some() {
                wire.take(S2C, id)
            } else {
                None
            };
            if let Some(e) = entry.as_mut() {
                let is_result = ext.has_result && !ext.is_error;
                wire.on_response_forwarded(C2S, e, &mut ext, is_result);
            }
            drop(wire);
            let worker = entry.as_ref().map_or(WorkerId::CONTROL, |e| e.worker);
            proxy_rpc::audit_forwarded_decision(
                &shared.audit,
                C2S,
                "response",
                entry.as_ref().map(|e| e.method.as_str()),
                Some(raw_id),
                version,
                verdict,
                shared.dry_run,
                None,
            )
            .await?;
            let restored = entry
                .as_ref()
                .and_then(|e| split::with_id(view.frame(), e.server_id.as_deref()?));
            let frame = restored.as_deref().unwrap_or(view.frame());
            match shared.workers.send(worker, frame).await {
                Ok(()) => Ok(()),
                Err(e) => {
                    // Skipped for `DeliveryUncertain` — the complete
                    // frame may still have crossed, so "not forwarded"
                    // is unprovable.
                    if !matches!(e, AuditorError::DeliveryUncertain(_)) {
                        proxy_rpc::audit_forward_failed(
                            &shared.audit,
                            C2S,
                            "response",
                            entry.as_ref().map(|e| e.method.as_str()),
                            Some(raw_id),
                            version,
                            verdict,
                            shared.dry_run,
                            None,
                        );
                    }
                    Err(e)
                }
            }
        }
        _ => {
            // Denied response: consume the request entry and close the
            // server's wait with an error (2025). Uncorrelated or
            // direction-illegal responses are dropped without a reply —
            // and an entry whose response already correlated (`responded`)
            // is left alone rather than consumed by a stray frame.
            let entry = if answered.is_some() {
                wire.take(S2C, id)
            } else {
                None
            };
            let version_v26 = matches!(version, V26);
            drop(wire);
            // A denied response never crosses to the server — not even
            // to be observed: a refused `elicitation`/`sampling` answer
            // still conveys the refused payload.
            proxy_rpc::audit_decision(
                &shared.audit,
                C2S,
                "response",
                entry.as_ref().map(|e| e.method.as_str()),
                Some(raw_id),
                version,
                verdict,
                false,
                shared.dry_run,
                None,
            )?;
            if let Some(entry) = entry
                && !version_v26
            {
                let msg = format!(
                    "mcp-writ: response to '{}' rejected ({})",
                    entry.method,
                    verdict.reason_code()
                );
                shared
                    .workers
                    .send(
                        entry.worker,
                        &build_jsonrpc_error(entry.server_id.as_deref().unwrap_or(raw_id), &msg),
                    )
                    .await?;
            }
            Ok(())
        }
    }
}

/// One client-originated request: revision classification, decision,
/// then method-specific legacy gates for `tools/call` and `tools/list`.
async fn c2s_request<W>(
    shared: &ProxyShared<W>,
    view: &checker::VerifiedFrame<'_>,
    method: &str,
    id: &RpcId,
    raw_id: &str,
) -> Result<(), AuditorError>
where
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let ext = proxy_rpc::extract_request(view.value(), method);

    // A null id cannot be tracked — deny outright.
    if matches!(id, RpcId::Null) {
        return deny_request(
            shared,
            view,
            method,
            id,
            raw_id,
            wire_version_or_default(shared).await,
            &ext,
            McpVerdict::Deny(DenyReason::Shape),
            "request id must not be null",
        )
        .await;
    }

    // Internal-request ids live in a reserved string namespace only the
    // auditor mints: a client request carrying one would alias an
    // in-flight internal listing's correlation key (and a later cancel
    // for it could retire that internal request). Answer with an error
    // and never forward — under --dry-run a registered+forwarded denied
    // frame would still claim the reserved id on the wire table.
    if id.is_internal_namespace() {
        let version = wire_version_or_default(shared).await;
        let verdict = McpVerdict::Deny(DenyReason::Shape);
        proxy_rpc::audit_decision(
            &shared.audit,
            C2S,
            "request",
            Some(method),
            Some(raw_id),
            version,
            verdict,
            false,
            shared.dry_run,
            request_extra(&ext),
        )?;
        let reason = DenyReason::Shape.as_str();
        return write_client_frame(
            &shared.client_out,
            &build_jsonrpc_error(
                raw_id,
                &format!("request '{method}' denied by MCP policy ({reason})"),
            ),
        )
        .await;
    }

    // A kept call holds its id like one in flight.
    if shared.split.as_ref().is_some_and(|s| s.is_waiting(id)) {
        return deny_request(
            shared,
            view,
            method,
            id,
            raw_id,
            wire_version_or_default(shared).await,
            &ext,
            McpVerdict::Deny(DenyReason::Shape),
            "request denied (duplicate in-flight request id)",
        )
        .await;
    }

    let params = ext.params();
    let (version, verdict) = {
        let wire = shared.wire.lock().await;
        let classified = wire.request_version(method, ext.meta_declares_version);
        // A classification error still records and audits under the
        // established wire revision — only a successful classification
        // may pin the frame to a version.
        let version = classified.unwrap_or_else(|_| wire.passive_version());
        let verdict = match classified {
            Err(reason) => McpVerdict::Deny(reason),
            Ok(version) => {
                let msg = proxy_rpc::request_message(version, C2S, method, &ext, &params);
                shared.policy.decide_mcp(&msg, &wire.session_facts())
            }
        };
        (version, verdict)
    };

    if let Some(split) = &shared.split
        && method == "tools/call"
        && would_forward(shared, view, method, &verdict)
    {
        // A call that is kept has to have an id that is free now, not only
        // when it is sent.
        let eligibility = shared.wire.lock().await.can_register(C2S, id);
        if let Err(reason) = eligibility {
            return deny_request(
                shared,
                view,
                method,
                id,
                raw_id,
                version,
                &ext,
                McpVerdict::Deny(DenyReason::Shape),
                &format!("request denied ({reason})"),
            )
            .await;
        }
        let tool = extract_tool_name_from_json(view.json());
        if let Some(tool) = tool.as_deref() {
            // Also a call whose worker does not start was made.
            shared.tally.lock().unwrap().record_call(tool);
        }
        match split::admit(shared, split, tool.as_deref(), id, view.frame()).await {
            Admission::Send => {}
            Admission::Kept => return Ok(()),
            Admission::Refuse(reason) => {
                return deny_busy_tools_call(shared, raw_id, tool.as_deref(), &reason, None, false)
                    .await;
            }
        }
    }

    match verdict {
        McpVerdict::Allow(_) => {
            forward_allowed(shared, view, method, id, raw_id, version, verdict, ext).await
        }
        McpVerdict::Deny(_) => {
            let message = match extract_tool_name_from_json(view.json()) {
                Some(tool) if method == "tools/call" => {
                    format!("request '{method}' tool '{tool}' denied by MCP policy")
                }
                _ => format!("request '{method}' denied by MCP policy"),
            };
            deny_request(
                shared, view, method, id, raw_id, version, &ext, verdict, &message,
            )
            .await
        }
        // Responses-only verdicts cannot arise for requests; fail closed.
        _ => {
            deny_request(
                shared,
                view,
                method,
                id,
                raw_id,
                version,
                &ext,
                McpVerdict::Deny(DenyReason::Shape),
                "undecidable request",
            )
            .await
        }
    }
}

/// Whether a call gets past the checks that need no session state. One that
/// does not must neither start a worker nor wait for one.
fn would_forward<W>(
    shared: &ProxyShared<W>,
    view: &checker::VerifiedFrame<'_>,
    method: &str,
    verdict: &McpVerdict,
) -> bool {
    match verdict {
        McpVerdict::Allow(_) => {
            shared.dry_run || checker::check_request_verified(view, &shared.policy).is_ok()
        }
        denied => shared.dry_run && dry_run_observable(method, denied),
    }
}

mod forward;

use forward::{
    deny_busy_tools_call, deny_request, dry_run_observable, forward_allowed, request_extra,
    wire_version_or_default,
};

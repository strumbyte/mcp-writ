//! What a worker writes, before the session's own rules see it: answers to
//! the Auditor's requests, and everything a worker other than the control
//! worker has no part in.

use std::sync::Arc;

use tokio::io::AsyncWrite;

use super::{C2S, LIST_CHANGED, S2C, Split, V26, announce_change, note};
use crate::auditor::proxy_rpc::{self, WireFrame};
use crate::auditor::proxy_state::ProxyShared;
use crate::auditor::proxy_wire::build_jsonrpc_error;
use crate::auditor::session::RpcId;
use crate::auditor::workers::WorkerId;
use crate::error::AuditorError;
use crate::policy::mcp::{DenyReason, McpVerdict};

pub(crate) enum Seen {
    /// The session's rules decide it.
    Pass,
    Done,
}

pub(crate) async fn look_at<W>(
    shared: &ProxyShared<W>,
    split: &Arc<Split<W>>,
    worker: WorkerId,
    value: nojson::RawJsonValue<'_, '_>,
    line: &str,
) -> Result<Seen, AuditorError>
where
    W: AsyncWrite + Unpin,
{
    if proxy_rpc::has_response_members(value) {
        return answer(shared, split, worker, value, line).await;
    }
    match proxy_rpc::classify_frame(value) {
        WireFrame::Notification { method } => {
            notification(shared, split, worker, value, &method).await
        }
        WireFrame::Request { method, raw_id, .. } => {
            if worker == WorkerId::CONTROL || split.is_ready(worker) {
                return Ok(Seen::Pass);
            }
            // The client knows nothing of this worker yet.
            let reply = if method == "ping" {
                format!(r#"{{"jsonrpc":"2.0","id":{raw_id},"result":{{}}}}"#)
            } else {
                build_jsonrpc_error(raw_id, "mcp-writ: the session is not ready for requests")
            };
            shared.workers.send(worker, &reply).await?;
            Ok(Seen::Done)
        }
        _ => Ok(Seen::Pass),
    }
}

async fn answer<W>(
    shared: &ProxyShared<W>,
    split: &Arc<Split<W>>,
    worker: WorkerId,
    value: nojson::RawJsonValue<'_, '_>,
    line: &str,
) -> Result<Seen, AuditorError> {
    let id_member = value.to_member("id").ok().and_then(|m| m.optional());
    let Some(id) = id_member.and_then(RpcId::parse_from_json) else {
        return Ok(Seen::Pass);
    };
    let elsewhere = {
        let mut state = split.state();
        if let Some(waiter) = state.asked.remove(&(worker, id.clone())) {
            let _ = waiter.send(line.to_string());
            return Ok(Seen::Done);
        }
        let slot = &mut state.slots[worker.index()];
        if slot.subscription.as_ref().is_some_and(|s| s.id == id) {
            match slot.subscription.take().and_then(|s| s.answer) {
                Some(waiter) => drop(waiter.send(Err("answered before it was acknowledged"))),
                None => {
                    drop(state);
                    note(
                        shared,
                        S2C,
                        "subscriptions/listen",
                        format!("worker={worker} subscription ended"),
                    );
                }
            }
            return Ok(Seen::Done);
        }
        // Neither was this worker's, or it would have been taken above.
        state.asked.keys().any(|(_, asked)| *asked == id)
            || state
                .slots
                .iter()
                .any(|slot| slot.subscription.as_ref().is_some_and(|s| s.id == id))
    };
    let (asked_worker, method) = {
        let wire = shared.wire.lock().await;
        let entry = wire.get(C2S, &id).filter(|entry| entry.dispatched);
        (
            entry.map(|entry| entry.worker),
            entry.map(|entry| entry.method.clone()),
        )
    };
    if elsewhere || asked_worker.is_some_and(|asked| asked != worker) {
        let reason = format!("worker {worker} answered a request that went to another worker");
        proxy_rpc::audit_decision(
            &shared.audit,
            S2C,
            "response",
            method.as_deref(),
            id_member.map(|v| v.as_raw_str()),
            shared.wire.lock().await.passive_version(),
            McpVerdict::Deny(DenyReason::Shape),
            false,
            shared.dry_run,
            Some(reason.clone()),
        )?;
        // The relay aborts on the error itself, and so keeps its reason.
        return Err(AuditorError::VerificationFailed(reason));
    }
    Ok(Seen::Pass)
}

async fn notification<W>(
    shared: &ProxyShared<W>,
    split: &Arc<Split<W>>,
    worker: WorkerId,
    value: nojson::RawJsonValue<'_, '_>,
    method: &str,
) -> Result<Seen, AuditorError> {
    let ext = proxy_rpc::extract_notification(value, method);
    if let Some(token) = &ext.progress_token {
        // Progress on a call another worker runs.
        let of = shared.wire.lock().await.progress_worker(token);
        if of.is_some_and(|of| of != worker) {
            note(shared, S2C, method, format!("worker={worker} of={of:?}"));
            return Ok(Seen::Done);
        }
    }
    if worker == WorkerId::CONTROL {
        return Ok(Seen::Pass);
    }
    let v26 = shared.wire.lock().await.passive_version() == V26;
    match method {
        "notifications/subscriptions/acknowledged" => {
            let mut state = split.state();
            if let Some(subscription) = &mut state.slots[worker.index()].subscription
                && Some(&subscription.id) == ext.subscription_id.as_ref()
                && let Some(waiter) = subscription.answer.take()
            {
                let granted = ext.ack_filters.as_ref().is_some_and(|f| {
                    f.enabled()
                        .contains(&super::SubscriptionFilter::ToolsListChanged)
                });
                let _ = waiter.send(Ok(granted));
            }
            Ok(Seen::Done)
        }
        LIST_CHANGED => {
            let ready = {
                let mut state = split.state();
                let slot = &mut state.slots[worker.index()];
                if v26 {
                    // Only the subscription made for this counts.
                    let Some(subscription) = slot
                        .subscription
                        .as_mut()
                        .filter(|s| Some(&s.id) == ext.subscription_id.as_ref())
                    else {
                        return Ok(Seen::Done);
                    };
                    if let Some(waiter) = subscription.answer.take() {
                        let _ = waiter.send(Err("notified before it was acknowledged"));
                        return Ok(Seen::Done);
                    }
                }
                slot.changed = true;
                slot.phase == super::Phase::Ready
            };
            if ready {
                announce_change(shared, split).await;
            }
            Ok(Seen::Done)
        }
        "notifications/progress"
        | "notifications/cancelled"
        | "notifications/message"
        | "notifications/elicitation/complete"
            if split.is_ready(worker) =>
        {
            Ok(Seen::Pass)
        }
        // Resources, prompts and subscriptions are the control worker's.
        _ => Ok(Seen::Done),
    }
}

impl<W> Split<W> {
    pub(super) fn is_ready(&self, worker: WorkerId) -> bool {
        self.state().slots[worker.index()].phase == super::Phase::Ready
    }
}

pub(super) fn result_of<'text, 'raw>(
    value: nojson::RawJsonValue<'text, 'raw>,
) -> Option<nojson::RawJsonValue<'text, 'raw>> {
    value.to_member("result").ok()?.optional()
}

pub(crate) fn raw_id_of(id: &RpcId) -> String {
    match id {
        RpcId::Null => "null".to_string(),
        RpcId::Number(number) => number.clone(),
        RpcId::String(text) => nojson::Json(text).to_string(),
    }
}

fn replaced(frame: &str, value: nojson::RawJsonValue<'_, '_>, with: &str) -> String {
    let start = value.position();
    let end = start + value.as_raw_str().len();
    format!("{}{with}{}", &frame[..start], &frame[end..])
}

/// `frame` with another `id`, given as JSON text.
pub(crate) fn with_id(frame: &str, id: &str) -> Option<String> {
    let json = nojson::RawJson::parse(frame).ok()?;
    let old = json.value().to_member("id").ok()?.optional()?;
    Some(replaced(frame, old, id))
}

/// A cancellation with another `params.requestId`, given as JSON text.
pub(crate) fn with_request_id(frame: &str, id: &str) -> Option<String> {
    let json = nojson::RawJson::parse(frame).ok()?;
    let params = json.value().to_member("params").ok()?.optional()?;
    let old = params.to_member("requestId").ok()?.optional()?;
    Some(replaced(frame, old, id))
}

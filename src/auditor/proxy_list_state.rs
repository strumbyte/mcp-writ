//! State transitions for one server-to-client tools/list collection.
//! Fields stay private so pagination, client correlation and queued
//! revalidation are updated together. I/O and the shared busy flag belong
//! to the relay, which must keep calls blocked until verification finishes.

use std::collections::HashSet;

use crate::auditor::session::RpcId;
use crate::auditor::workers::WorkerId;
use crate::protocol::tools_list::{MAX_PAGES, MAX_TOTAL_PAGE_BYTES, MAX_TOTAL_TOOLS};
use crate::tool_def::ToolDefinition;

/// Bound on retained listing-level result members (`resultType`,
/// `ttlMs`, `cacheScope`, vendor keys) — the emit path forwards only
/// the allowlisted subset, so retention exists solely for rebuild
/// fidelity and stays explicitly capped.
pub(super) const MAX_RESULT_EXTRAS: usize = 32;
/// Aggregate serialized bytes across all retained `result_extras`.
pub(super) const MAX_RESULT_EXTRA_BYTES: usize = 64 * 1024;
/// Cumulative parsed bytes across every page of one tools/list
/// collection — each page response can carry a full frame, so the
/// collection itself needs a byte budget separate from the page cap.
/// Shared with the Legislator discovery client.
pub(super) const MAX_LIST_PAGE_BYTES: usize = MAX_TOTAL_PAGE_BYTES;

#[derive(Default)]
pub(crate) struct S2cListState {
    /// The worker this relay half reads from, and lists the tools of.
    worker: WorkerId,
    accumulated_tools: Vec<ToolDefinition>,
    result_extras: Vec<(String, String)>,
    collecting_client_id: Option<String>,
    collecting_original: String,
    /// Internal request id awaiting its response, stored in the same
    /// canonical [`RpcId`] form the emitted `id` member serializes — a
    /// string under the reserved `INTERNAL_ID_PREFIX` namespace, so a
    /// client numeric id can never alias it and a client frame squatting
    /// on the prefix is refused before it reaches the wire.
    waiting_internal_id: Option<RpcId>,
    seen_cursors: HashSet<String>,
    page_count: usize,
    /// Aggregate bytes held by `result_extras`; charged on insertion.
    extras_bytes: usize,
    /// Cumulative parsed bytes across every page of this collection.
    page_bytes: usize,
    held_list_changed: Option<String>,
    pending_revalidate: bool,
    internal_revalidation: bool,
    last_verified: Option<String>,
    /// Listings in a row after which a worker disagreed.
    worker_rounds: u8,
}

impl S2cListState {
    #[cfg(test)]
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn for_worker(worker: WorkerId) -> Self {
        Self {
            worker,
            ..Self::default()
        }
    }

    pub(super) fn worker(&self) -> WorkerId {
        self.worker
    }

    /// Hold the latest notification and report whether a listing already
    /// in flight must finish before the queued revalidation can start.
    pub(super) fn hold_list_changed(&mut self, line: &str, already_busy: bool) -> bool {
        self.held_list_changed = Some(line.to_owned());
        let in_flight = already_busy
            || self.collecting_client_id.is_some()
            || self.waiting_internal_id.is_some()
            || !self.accumulated_tools.is_empty();
        if in_flight {
            self.pending_revalidate = true;
        }
        in_flight
    }

    pub(super) fn begin_revalidation(&mut self, template: String, internal_id: u64) {
        self.internal_revalidation = true;
        self.discard_pages();
        self.collecting_original = template;
        self.expect_internal_response(internal_id);
    }

    pub(super) fn needs_client_binding(&self) -> bool {
        self.collecting_client_id.is_none() && !self.internal_revalidation
    }

    pub(super) fn bind_client(&mut self, id: String, original: String) {
        self.collecting_client_id = Some(id);
        self.collecting_original = original;
    }

    pub(super) fn client_id(&self) -> Option<&str> {
        self.collecting_client_id.as_deref()
    }

    pub(super) fn take_client_id(&mut self) -> Option<String> {
        self.collecting_client_id.take()
    }

    pub(super) fn original_request(&self) -> &str {
        &self.collecting_original
    }

    /// True when `id` answers the in-flight internal request
    /// (pagination or revalidation), compared through the canonical
    /// [`RpcId`] — the same keying the request tracker uses. The stored
    /// id is a reserved-namespace string, so a numerically spelled client
    /// id (`910001`, `9.1e5`) resolves to a different key and can never
    /// satisfy the wait.
    pub(super) fn is_internal_response(&self, id: Option<&RpcId>) -> bool {
        self.waiting_internal_id.is_some() && self.waiting_internal_id.as_ref() == id
    }

    pub(super) fn expect_internal_response(&mut self, internal_id: u64) {
        self.waiting_internal_id = Some(RpcId::internal(internal_id));
    }

    /// Accumulate one verified page. The page cap alone does not bound
    /// memory — a single page can carry an arbitrary number of tools —
    /// so the aggregate tool count is capped too; exceeding either
    /// budget fails closed.
    pub(super) fn append_page(&mut self, tools: Vec<ToolDefinition>) -> Result<(), String> {
        self.accumulated_tools.extend(tools);
        self.page_count += 1;
        if self.page_count > MAX_PAGES {
            return Err("tools/list exceeded max page limit".to_owned());
        }
        if self.accumulated_tools.len() > MAX_TOTAL_TOOLS {
            return Err(format!(
                "tools/list exceeded max tool count ({MAX_TOTAL_TOOLS})"
            ));
        }
        Ok(())
    }

    pub(super) fn record_cursor(&mut self, cursor: &str) -> Result<(), String> {
        if !self.seen_cursors.insert(cursor.to_owned()) {
            // The cursor is server-controlled — the message lands in
            // terminal logs, so its control characters are escaped.
            return Err(format!(
                "repeated tools/list cursor '{}'",
                crate::termutil::sanitize_for_terminal(cursor)
            ));
        }
        Ok(())
    }

    /// Result-level members (`resultType`, `ttlMs`, `cacheScope`, `_meta`,
    /// vendor keys) travel beside the accumulated tools — the client-facing
    /// response is rebuilt and must forward them verbatim. Merged per key
    /// across pages: the latest page carrying a name wins.
    ///
    /// Retention is bounded in member count and aggregate bytes; a page
    /// that would overflow either fails closed — a partially recorded
    /// metadata set must never silently rebuild into the client frame.
    pub(super) fn record_result_extras(
        &mut self,
        extras: Vec<(String, String)>,
    ) -> Result<(), String> {
        for (name, raw) in extras {
            let replaced: usize = self
                .result_extras
                .iter()
                .filter(|(k, _)| *k == name)
                .map(|(k, v)| k.len() + v.len())
                .sum();
            self.result_extras.retain(|(k, _)| *k != name);
            self.extras_bytes = self.extras_bytes.saturating_sub(replaced);
            let charge = name.len() + raw.len();
            if self.extras_bytes.saturating_add(charge) > MAX_RESULT_EXTRA_BYTES
                || self.result_extras.len() >= MAX_RESULT_EXTRAS
            {
                // The listing aborts fail-closed, so a partially merged
                // page never rebuilds into the client frame.
                return Err("tools/list result metadata limit exceeded".to_owned());
            }
            self.extras_bytes += charge;
            self.result_extras.push((name, raw));
        }
        Ok(())
    }

    /// Charge a page response's serialized bytes against the
    /// collection's cumulative budget. Exceeding it fails closed —
    /// the same posture `append_page` takes for count caps.
    pub(super) fn note_page_bytes(&mut self, n: usize) -> Result<(), String> {
        self.page_bytes = self.page_bytes.saturating_add(n);
        if self.page_bytes > MAX_LIST_PAGE_BYTES {
            return Err("tools/list exceeded max accumulated bytes".to_owned());
        }
        Ok(())
    }

    /// Completing pagination does not complete verification. Keep held
    /// notifications and revalidation state until the verified result is emitted.
    pub(super) fn take_completed_pages(
        &mut self,
    ) -> (Vec<ToolDefinition>, Option<String>, Vec<(String, String)>) {
        let tools = std::mem::take(&mut self.accumulated_tools);
        let client_id = self.take_client_id();
        let extras = std::mem::take(&mut self.result_extras);
        self.discard_pages();
        (tools, client_id, extras)
    }

    /// An error discards the page buffer but preserves the client ID and
    /// revalidation context needed to correlate the error and abort safely.
    pub(super) fn discard_pages(&mut self) {
        self.accumulated_tools.clear();
        self.result_extras.clear();
        self.extras_bytes = 0;
        self.page_bytes = 0;
        self.page_count = 0;
        self.seen_cursors.clear();
        self.waiting_internal_id = None;
    }

    /// True when no listing or revalidation work is in flight — the same
    /// predicate `hold_list_changed` uses to decide whether a
    /// notification can start work immediately.
    pub(super) fn idle(&self) -> bool {
        self.collecting_client_id.is_none()
            && self.waiting_internal_id.is_none()
            && self.accumulated_tools.is_empty()
            && !self.internal_revalidation
    }

    /// Drop the half-collected client listing bound to `id` (a cancelled
    /// `tools/list` whose response can never arrive). Returns the
    /// in-flight internal pagination id it was waiting on, so the caller
    /// can retire its wire registration too.
    pub(super) fn release_collection_for(&mut self, id: &RpcId) -> Option<RpcId> {
        let bound = self
            .collecting_client_id
            .as_deref()
            .and_then(crate::auditor::proxy_wire::rpc_id_from_raw_id);
        if bound.as_ref() != Some(id) {
            return None;
        }
        let internal = self.waiting_internal_id.take();
        self.collecting_client_id = None;
        self.discard_pages();
        internal
    }

    pub(super) fn worker_rounds(&self) -> u8 {
        self.worker_rounds
    }

    pub(super) fn workers_agreed(&mut self) {
        self.worker_rounds = 0;
    }

    /// A new listing has begun in place of the one a worker disagreed with;
    /// it answers the same client request.
    pub(super) fn workers_differed(&mut self, client: Option<String>) {
        self.worker_rounds += 1;
        self.collecting_client_id = client;
    }

    pub(super) fn is_revalidating(&self) -> bool {
        self.internal_revalidation
    }

    pub(super) fn requires_abort_on_error(&self) -> bool {
        self.internal_revalidation || self.held_list_changed.is_some()
    }

    pub(super) fn has_incomplete_listing(&self) -> bool {
        self.collecting_client_id.is_some() || self.requires_abort_on_error()
    }

    /// Record the digest of a successfully verified listing. Returns the
    /// recorded digest and whether it differs from the previously recorded
    /// one — an unchanged digest means the advertised set is identical.
    pub(super) fn record_verified_digest(&mut self, digest: String) -> (&str, bool) {
        let changed = self.last_verified.as_deref() != Some(digest.as_str());
        if changed {
            self.last_verified = Some(digest);
        }
        (self.last_verified.as_deref().unwrap_or(""), changed)
    }

    pub(super) fn take_queued_revalidation(&mut self) -> bool {
        std::mem::take(&mut self.pending_revalidate)
    }

    pub(super) fn take_verified_notification(&mut self) -> Option<String> {
        self.held_list_changed.take()
    }

    pub(super) fn finish_verification(&mut self) {
        self.internal_revalidation = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_pagination_preserves_correlation_and_resets_page_limits() {
        let mut state = S2cListState::new();
        state.bind_client("\"client\"".into(), "original request".into());
        state
            .append_page(vec![ToolDefinition::new("first", "")])
            .unwrap();
        state.record_cursor("next").unwrap();
        state.expect_internal_response(910_001);
        // Canonical RpcId equality: only the reserved-namespace string id
        // resolves to the internal request — a client numeric spelling of
        // the same sequence is a different key and cannot alias it.
        assert!(state.is_internal_response(Some(&RpcId::internal(910_001))));
        assert!(!state.is_internal_response(Some(&RpcId::from_u64(910_001))));
        assert!(!state.is_internal_response(Some(&RpcId::String("910001".into()))));
        assert!(!state.is_internal_response(None));
        state
            .append_page(vec![ToolDefinition::new("second", "")])
            .unwrap();

        let (tools, client_id, _) = state.take_completed_pages();
        assert_eq!(client_id.as_deref(), Some("\"client\""));
        assert_eq!(
            tools
                .iter()
                .map(|tool| tool.name.as_str())
                .collect::<Vec<_>>(),
            ["first", "second"]
        );
        assert!(!state.is_internal_response(Some(&RpcId::internal(910_001))));
        assert!(state.needs_client_binding());
        state
            .record_cursor("next")
            .expect("cursor belongs to a new listing");
        for _ in 0..MAX_PAGES {
            state.append_page(Vec::new()).unwrap();
        }
        assert!(state.append_page(Vec::new()).is_err());
    }

    #[test]
    fn notification_before_first_client_page_requires_a_later_revalidation() {
        let mut state = S2cListState::new();
        assert!(state.hold_list_changed("first notification", true));
        state.bind_client("7".into(), "request".into());
        state.append_page(Vec::new()).unwrap();
        assert_eq!(state.take_completed_pages().1.as_deref(), Some("7"));
        assert!(state.has_incomplete_listing());
        assert!(state.take_queued_revalidation());
        assert!(!state.take_queued_revalidation());

        state.begin_revalidation("request".into(), 910_001);
        assert!(state.hold_list_changed("latest notification", true));
        state.append_page(Vec::new()).unwrap();
        assert!(state.take_completed_pages().1.is_none());
        assert!(state.take_queued_revalidation());
        state.begin_revalidation("request".into(), 910_002);
        state.append_page(Vec::new()).unwrap();
        state.take_completed_pages();
        assert!(state.is_revalidating());
        assert!(!state.take_queued_revalidation());
        assert_eq!(
            state.take_verified_notification().as_deref(),
            Some("latest notification")
        );
        assert!(state.has_incomplete_listing());
        state.finish_verification();
        assert!(!state.has_incomplete_listing());
    }

    #[test]
    fn release_collection_matches_the_bound_client_id() {
        let mut state = S2cListState::new();
        state.bind_client("7".into(), "request".into());
        state.append_page(Vec::new()).unwrap();
        let id = RpcId::from_line(r#"{"id":7}"#).unwrap();
        state.release_collection_for(&id);
        assert!(state.client_id().is_none());
        assert!(state.idle());
        // A different id must not release the live collection.
        let mut state = S2cListState::new();
        state.bind_client("9".into(), "request".into());
        assert!(state.release_collection_for(&id).is_none());
        assert_eq!(state.client_id(), Some("9"));
    }

    /// F50: retained result metadata is bounded in member count —
    /// a page carrying more distinct keys than the cap fails closed.
    #[test]
    fn result_extras_member_cap_fails_closed() {
        let mut state = S2cListState::new();
        let extras: Vec<(String, String)> = (0..MAX_RESULT_EXTRAS)
            .map(|i| (format!("k{i}"), "1".to_string()))
            .collect();
        state.record_result_extras(extras).unwrap();
        let over = vec![("one_too_many".to_string(), "1".to_string())];
        assert!(state.record_result_extras(over).is_err());
        // Replacing an existing key stays within the cap.
        let swap = vec![("k0".to_string(), "2".to_string())];
        state.record_result_extras(swap).unwrap();
    }

    /// F50: retained result metadata is bounded in aggregate bytes —
    /// a huge vendor value cannot accumulate across pages.
    #[test]
    fn result_extras_byte_cap_fails_closed() {
        let mut state = S2cListState::new();
        let big = "x".repeat(MAX_RESULT_EXTRA_BYTES);
        let extras = vec![("fat".to_string(), big)];
        assert!(state.record_result_extras(extras).is_err());
        // A small member still records.
        state
            .record_result_extras(vec![("ttlMs".to_string(), "60".to_string())])
            .unwrap();
    }

    /// F69: cumulative parsed bytes across pages are budgeted —
    /// many small pages cannot bypass the byte cap.
    #[test]
    fn page_bytes_accumulate_and_fail_closed() {
        let mut state = S2cListState::new();
        let chunk = MAX_LIST_PAGE_BYTES / 4;
        for _ in 0..4 {
            state.note_page_bytes(chunk).unwrap();
        }
        assert!(state.note_page_bytes(1).is_err());
        // A discarded collection refunds the whole budget.
        state.discard_pages();
        state.note_page_bytes(chunk).unwrap();
    }

    #[test]
    fn discard_preserves_the_context_needed_to_abort_revalidation() {
        let mut state = S2cListState::new();
        assert!(!state.hold_list_changed("notification", false));
        state.begin_revalidation("request".into(), 910_001);
        state
            .append_page(vec![ToolDefinition::new("unverified", "")])
            .unwrap();
        state.record_cursor("next").unwrap();
        assert!(state.record_cursor("next").is_err());
        state.discard_pages();
        assert!(!state.is_internal_response(Some(&RpcId::internal(910_001))));
        assert!(state.requires_abort_on_error());
        assert!(state.has_incomplete_listing());
        assert!(state.take_completed_pages().0.is_empty());
    }
}

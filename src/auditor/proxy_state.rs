//! Shared state between the client→server and server→client relay halves of
//! `run_proxy`, plus the bounded set of in-flight tools/list request ids.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use tokio::sync::{Mutex, watch};

use super::proxy_rpc::WireState;
use super::session::{RpcId, SessionState};
use super::split::Split;
use super::workers::{WorkerId, Workers};
use crate::audit_log::AuditLogger;
use crate::policy::Policy;
use crate::policy::prepared::PreparedPolicy;
use crate::verifier::fail_on::FailOn;

/// Bounded set of in-flight tools/list request ids.
///
/// Entries are removed only when the matching response arrives. At capacity,
/// new ids are rejected so unanswered ids are never discarded.
pub(crate) const MAX_PENDING_TOOLS_LIST: usize = 128;

/// Aggregate byte budget for `original_tools_list`: each retained value
/// is a full client request frame, so the cap bounds what outstanding
/// listings (and any leaked entries) can hold.
pub(crate) const MAX_ORIGINAL_TOOLS_LIST_BYTES: usize = 8 * 1024 * 1024;

/// True when tools/list verification is enforced for this session — a
/// pinned `tools-list-hash` entry or manifest scanning (`fail-on`
/// stricter than `none`). While active, `tools/call` fails closed
/// until the first verified listing publishes `list_generation > 0`.
pub(crate) fn list_verification_required(policy: &Policy, fail_on: FailOn) -> bool {
    !policy.tools_list_hashes.is_empty() || fail_on != FailOn::None
}

/// The tool-name set the last verified `tools/list` advertised to the
/// client — paired with the generation it published under.
///
/// `names` holds exactly what the client-facing response emitted: the
/// policy-visible subset in enforce mode, the full advertised set in
/// dry-run. `tools/call` is admitted only when the called name is a
/// member — a statically allowed tool the verified listing omitted is
/// refused, because the client could never have learned it was offered.
pub(crate) struct VerifiedToolSet {
    /// Same counter as `list_generation`: bumped once per verified
    /// manifest, so `generation` and `names` always move together.
    pub(crate) generation: u64,
    pub(crate) names: std::collections::HashSet<String>,
}

/// The most distinct called-tool names the tally retains — a session
/// must not grow the set without bound.
pub(crate) const MAX_TALLY_TOOLS: usize = 256;

/// The most distinct `(tool, reason)` denial pairs the tally retains.
pub(crate) const MAX_TALLY_DENIALS: usize = 256;

/// Retained-bytes budget for `called_tools`. Names are
/// client-controlled — a request can spell one up to the frame cap —
/// so the entry cap alone cannot bound what the tally holds.
pub(crate) const MAX_TALLY_TOOL_BYTES: usize = 64 * 1024;

/// Retained-bytes budget for `denied`. Reasons embed the client's
/// path spelling (raw and resolved), so a pair is far larger than a
/// bare name; a flood of giant denials starves only this budget,
/// never the called-tool set.
pub(crate) const MAX_TALLY_DENIAL_BYTES: usize = 512 * 1024;

/// Process-local session tally for the launch report's correction
/// candidates: which tools the client actually called, and the
/// substantive policy violations the tools/call gates produced
/// (tool name + the detailed audit-side reason, which names the
/// resolved target). Recording only — nothing in the proxy decides
/// differently because this exists. The denied entries deliberately
/// exclude tool-level authorization refusals (unknown/unallowed
/// tool), `args_schema` and path-traversal validation failures, and
/// session-state refusals (trajectory / confused-deputy gates):
/// those are not targets a wider grant could answer. Retention is
/// bounded by [`MAX_TALLY_TOOLS`] / [`MAX_TALLY_DENIALS`] on entry
/// count and [`MAX_TALLY_TOOL_BYTES`] / [`MAX_TALLY_DENIAL_BYTES`] on
/// retained bytes; past a cap new entries are dropped and the
/// matching `*_truncated` flag is set, so the report can state the
/// candidates are incomplete.
#[derive(Debug, Default)]
pub struct CallTally {
    pub called_tools: std::collections::BTreeSet<String>,
    pub denied: std::collections::BTreeSet<(String, String)>,
    /// Set once `called_tools` is full — later names are dropped, so
    /// a dropped tool can appear in `unused_tools` despite being
    /// called.
    pub called_tools_truncated: bool,
    /// Set once `denied` is full — later pairs are dropped.
    pub denied_truncated: bool,
}

impl CallTally {
    pub fn record_call(&mut self, tool: &str) {
        if self.called_tools.contains(tool) {
            return;
        }
        let retained: usize = self.called_tools.iter().map(String::len).sum();
        if self.called_tools.len() >= MAX_TALLY_TOOLS
            || retained + tool.len() > MAX_TALLY_TOOL_BYTES
        {
            self.called_tools_truncated = true;
            return;
        }
        self.called_tools.insert(tool.to_string());
    }

    pub fn record_denial(&mut self, tool: &str, reason: &str) {
        let entry = (tool.to_string(), reason.to_string());
        if self.denied.contains(&entry) {
            return;
        }
        let retained: usize = self
            .denied
            .iter()
            .map(|(tool, reason)| tool.len() + reason.len())
            .sum();
        if self.denied.len() >= MAX_TALLY_DENIALS
            || retained + entry.0.len() + entry.1.len() > MAX_TALLY_DENIAL_BYTES
        {
            self.denied_truncated = true;
            return;
        }
        self.denied.insert(entry);
    }
}

/// The shared handle the relay records into and the launch path
/// reads back at session end.
pub type SharedCallTally = std::sync::Arc<std::sync::Mutex<CallTally>>;

pub(crate) struct PendingToolsList {
    ids: std::collections::VecDeque<RpcId>,
}

impl PendingToolsList {
    pub(crate) fn new() -> Self {
        Self {
            ids: std::collections::VecDeque::new(),
        }
    }

    /// Record `id` until its response arrives.
    ///
    /// Returns `false` when the set is full or `id` is already in flight.
    pub(crate) fn try_insert(&mut self, id: RpcId) -> bool {
        if matches!(id, RpcId::Null) {
            return false;
        }
        if self.ids.iter().any(|existing| existing == &id) {
            return false;
        }
        if self.ids.len() >= MAX_PENDING_TOOLS_LIST {
            return false;
        }
        self.ids.push_back(id);
        true
    }

    pub(crate) fn remove(&mut self, id: &RpcId) -> bool {
        if let Some(index) = self.ids.iter().position(|existing| existing == id) {
            self.ids.remove(index);
            true
        } else {
            false
        }
    }

    /// Check membership without consuming the entry.
    pub(crate) fn contains(&self, id: &RpcId) -> bool {
        self.ids.iter().any(|existing| existing == id)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }
}

/// State shared by the two relay directions of `run_proxy`.
///
/// One instance is built per proxy session; each direction holds a clone of
/// the `Arc` fields so `list_busy`, the pending list set, and the abort
/// channel observe the same underlying state.
pub(crate) struct ProxyShared<W> {
    /// The session's bound policy plus its once-built execution view
    /// (tool index + per-tool matchers — RF05a). `Deref` chains
    /// `Arc → PreparedPolicy → Policy`, so every `shared.policy.<doc>`
    /// read sees the document unchanged while the checkers answer
    /// lookups from the index.
    pub(crate) policy: Arc<PreparedPolicy>,
    pub(crate) dry_run: bool,
    pub(crate) fail_on: FailOn,
    /// Configured JSON-RPC frame cap (`--max-frame-bytes`) applied by
    /// both relay directions' readers.
    pub(crate) max_frame_bytes: usize,
    pub(crate) audit: Arc<AuditLogger>,
    pub(crate) tally: SharedCallTally,
    /// Process-local session: Confused Deputy and/or trajectory (never requestState).
    pub(crate) session: Option<Arc<Mutex<SessionState>>>,
    /// Bidirectional MCP correlation: established revision, 2025
    /// lifecycle, negotiated capabilities, and the bounded table of
    /// in-flight requests in both directions.
    pub(crate) wire: Arc<Mutex<WireState>>,
    pub(crate) pending_tools_list: Arc<Mutex<PendingToolsList>>,
    /// Client-facing writer, boxed so tests can capture emitted frames.
    pub(crate) client_out: Arc<Mutex<Box<dyn tokio::io::AsyncWrite + Unpin + Send>>>,
    /// Where frames to the server go. Both relay directions write
    /// (internal tools/list requests use S2C).
    pub(crate) workers: Workers<W>,
    /// Present when the tools run in more than one process.
    pub(crate) split: Option<Arc<Split<W>>>,
    /// Retained `tools/list` request frames keyed by the request's
    /// canonical [`RpcId`] — a canonically-equal-but-differently-spelled
    /// response/cancel (`1` vs `1.0`) resolves the same entry, so no
    /// raw-keyed copy can leak. Values stay bounded by
    /// [`MAX_ORIGINAL_TOOLS_LIST_BYTES`].
    pub(crate) original_tools_list: Arc<Mutex<HashMap<RpcId, String>>>,
    /// Busy gate for the tools/list path: C2S raises it when a client
    /// `tools/list` registers. Only the S2C side ever clears it — when
    /// the verified emit completes, or when `resume_queued_revalidation`
    /// finds nothing queued after checking `st.idle()` and
    /// `pending_tools_list` (a gate owned by a newer listing is never
    /// lowered underneath it). C2S unwinds via `list_kick`, never a
    /// `store(false)` of its own.
    pub(crate) list_busy: Arc<AtomicBool>,
    /// C2S→S2C kick: wakes the S2C loop to drive a queued revalidation
    /// after a client `tools/list` was cancelled mid-flight.
    ///
    /// Invariant for future kick sources: a kick only *wakes* — it must
    /// never carry authority to release `list_busy`. The gate is dropped
    /// solely by `resume_queued_revalidation` after inspecting what is
    /// actually queued and which client listings are still pending, and
    /// every current kick origin (a cancelled client listing, a refused
    /// registration / failed write, a registration that lost the
    /// busy-gate CAS) either names the dead request or happens while
    /// the session is already unwinding — so a stale kick can never
    /// lower the gate underneath an unbound listing. Keep that property
    /// when adding sources: a kick that can outlive the request it was
    /// sent for needs the `cancelled_list_id` slot (or an equivalent
    /// binding) to stay safe.
    pub(crate) list_kick: Arc<tokio::sync::Notify>,
    /// Canonical id of the most recently cancelled client `tools/list`,
    /// handed to the S2C loop so it can release the half-collected state
    /// bound to that request (at most one client listing can be in
    /// flight, so a single slot suffices).
    pub(crate) cancelled_list_id: Arc<Mutex<Option<RpcId>>>,
    /// A client `tools/list` that lost the busy-gate CAS to an internal
    /// listing — the post-`initialize` probe or a `list_changed`
    /// revalidation — held rather than refused. It is never forwarded on
    /// its own: the S2C side answers it from the verified emit when the
    /// in-flight listing settles, or with an error when that listing
    /// unwinds — including the abort drain on the C2S side, which reads
    /// this slot when `internal_list_failure` is set. Single slot — a
    /// second racing listing is refused. The tuple is `(canonical id,
    /// raw id)`; the request line is not kept because the answer is
    /// rebuilt, never replayed.
    pub(crate) held_client_list: Arc<Mutex<Option<(RpcId, String)>>>,
    /// The failure detail of an internally-owned listing whose failure
    /// is aborting the session — set by the S2C side before `abort_tx`
    /// fires so the C2S abort drain can answer a coalesced client
    /// `tools/list` (held, or still in transit in the stdin pipe) under
    /// its own id instead of leaving it to EOF. The bool records
    /// whether the failing path already emitted a client-visible reply
    /// on a real request id — the drain then skips its `id: null`
    /// fallback, the abort being observable already.
    pub(crate) internal_list_failure: Arc<Mutex<Option<(String, bool)>>>,
    /// Dispatch epoch shared by the C2S `tools/call` write path and
    /// every S2C-side `list_busy` raise. The final verified-set recheck
    /// and the bounded child write run inside one hold of this mutex,
    /// and [`ProxyShared::raise_list_gate`] acquires it before raising
    /// the gate — so the gate can never flip between the recheck and
    /// the write. A call either completes its dispatch before a
    /// revalidation begins (it legitimately predates the new epoch) or
    /// observes the raised gate and unwinds; the old check-then-write
    /// ordering let a stale-generation call cross *after* `list_busy`
    /// had already gone up.
    ///
    /// It is a `tokio::sync::Mutex` because the dispatch side holds it
    /// across an `await`; a raise site only runs the atomic swap inside
    /// it, so no lock-order cycle exists (epoch → worker input → wire on
    /// the dispatch side, and nothing holds wire while acquiring the
    /// epoch; epoch alone on the raise side). The epoch-held
    /// write is bounded by `EPOCH_CHILD_WRITE_BUDGET`: the raise side
    /// is also the task draining the child's stdout, so an unbounded
    /// write into a full stdin pipe would deadlock with it. C2S-side
    /// raises (`arm_tools_list`) run on the same task as the dispatch
    /// and cannot interleave with it — they keep their plain CAS.
    pub(crate) list_epoch: Arc<Mutex<()>>,
    /// Verified tools/list generation: `0` while no verified manifest has
    /// been published, bumped once per successful verification — after
    /// the committed `tools_list.verified` record and before `list_busy`
    /// drops. When [`list_verification_required`] holds, `tools/call`
    /// captures this at admission and re-checks it (together with the
    /// busy gate, which a revalidation raises *before* it starts) right
    /// before the child write — a mismatch unwinds and denies the call.
    /// The atomic mirrors `verified_tools`'s generation for readers that
    /// only need the number; the mutexed pair is authoritative.
    pub(crate) list_generation: Arc<AtomicU64>,
    /// The (generation, advertised-name-set) pair `tools/call`
    /// authorization is bound to — updated under one lock at verified
    /// publish so an admission captures both atomically and the
    /// pre-write recheck observes the identical pair. A server cannot
    /// keep an authorized channel to a tool it omitted from the
    /// verified listing: membership in the emitted set is checked at
    /// admission, not just the generation number.
    pub(crate) verified_tools: Arc<std::sync::Mutex<VerifiedToolSet>>,
    pub(crate) last_list_template: Arc<Mutex<String>>,
    pub(crate) next_internal_id: Arc<AtomicU64>,
    /// Whether the once-per-session `init-order` stderr diagnostic was
    /// already emitted — per-request warns would flood stderr on a
    /// mis-ordering client, so only the first denial in either
    /// direction logs (the wire error repeats on every denial).
    pub(crate) init_order_warned: Arc<AtomicBool>,
    /// Cancellation signal shared between S2C and C2S to immediately abort session.
    pub(crate) abort_tx: watch::Sender<bool>,
}

impl<W> ProxyShared<W> {
    /// Raise the tools/list busy gate under the dispatch epoch —
    /// every S2C-side false→true transition goes through this so the
    /// raise can never interleave between a `tools/call`'s final
    /// verified-set recheck and its child write (see `list_epoch`).
    /// Returns the prior flag value, like `swap(true)`.
    pub(crate) async fn raise_list_gate(&self) -> bool {
        let _epoch = self.list_epoch.lock().await;
        self.list_busy.swap(true, Ordering::SeqCst)
    }

    /// Lets calls through again. A change a tool worker announced meanwhile
    /// keeps the gate up; its kick brings the next check.
    pub(crate) async fn lower_list_gate(&self) {
        let Some(split) = &self.split else {
            self.list_busy.store(false, Ordering::SeqCst);
            return;
        };
        let _epoch = self.list_epoch.lock().await;
        if !split.has_change() {
            self.list_busy.store(false, Ordering::SeqCst);
            split.wake.notify_one();
        }
    }

    /// True when `tools/call` waits for a verified `tools/list`. Tools in
    /// several processes always do: a new process is compared with it.
    pub(crate) fn needs_verified_list(&self) -> bool {
        self.split.is_some() || list_verification_required(&self.policy, self.fail_on)
    }

    /// The worker a client request goes to.
    pub(crate) fn worker_for(&self, method: &str, json: &nojson::RawJson<'_>) -> WorkerId {
        match &self.split {
            Some(split) if method == "tools/call" => {
                split.worker_of(super::proxy_wire::extract_tool_name_from_json(json).as_deref())
            }
            _ => WorkerId::CONTROL,
        }
    }

    /// Replace the session's bound policy — the only policy-swap path:
    /// re-running `PreparedPolicy::new` here is what keeps a stale
    /// index from ever being consulted against a newer document. The
    /// relay itself never replaces a session policy; test harnesses
    /// use this to shape `ProxyShared`.
    ///
    /// The swap is local to this `ProxyShared` clone: clones made
    /// before the call keep their own `Arc<PreparedPolicy>` pointing
    /// at the old view. A future production swap must either run
    /// before the shared state is cloned into the relay tasks or
    /// coordinate every clone — otherwise the directions would serve
    /// different policy generations.
    #[cfg(test)]
    pub(crate) fn set_policy(&mut self, policy: Policy) {
        self.policy = Arc::new(PreparedPolicy::new(policy));
    }
}

// Manual impl: `W` lives behind the `Arc` of `Workers`, so cloning a
// direction handle must not require `W: Clone`.
impl<W> Clone for ProxyShared<W> {
    fn clone(&self) -> Self {
        Self {
            policy: self.policy.clone(),
            dry_run: self.dry_run,
            fail_on: self.fail_on,
            max_frame_bytes: self.max_frame_bytes,
            audit: self.audit.clone(),
            tally: self.tally.clone(),
            session: self.session.clone(),
            wire: self.wire.clone(),
            pending_tools_list: self.pending_tools_list.clone(),
            client_out: self.client_out.clone(),
            workers: self.workers.clone(),
            split: self.split.clone(),
            original_tools_list: self.original_tools_list.clone(),
            list_busy: self.list_busy.clone(),
            list_kick: self.list_kick.clone(),
            cancelled_list_id: self.cancelled_list_id.clone(),
            held_client_list: self.held_client_list.clone(),
            internal_list_failure: self.internal_list_failure.clone(),
            list_epoch: self.list_epoch.clone(),
            list_generation: self.list_generation.clone(),
            verified_tools: self.verified_tools.clone(),
            last_list_template: self.last_list_template.clone(),
            next_internal_id: self.next_internal_id.clone(),
            init_order_warned: self.init_order_warned.clone(),
            abort_tx: self.abort_tx.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pending_tools_list_does_not_drop_unanswered_ids() {
        let mut pending = PendingToolsList::new();
        for i in 0..MAX_PENDING_TOOLS_LIST {
            assert!(pending.try_insert(RpcId::Number(i.to_string())));
        }
        assert!(!pending.try_insert(RpcId::String("overflow".into())));
        assert!(pending.remove(&RpcId::Number("0".into())));
        assert!(!pending.remove(&RpcId::String("overflow".into())));
        assert!(pending.try_insert(RpcId::String("overflow".into())));
        assert!(!pending.try_insert(RpcId::String("overflow".into())));
    }

    #[test]
    fn test_pending_tools_list_rejects_null_id() {
        let mut pending = PendingToolsList::new();
        assert!(!pending.try_insert(RpcId::Null));
        assert!(!pending.remove(&RpcId::Null));
        assert!(pending.try_insert(RpcId::Number("1".into())));
    }

    #[test]
    fn test_call_tally_bounds_retained_bytes() {
        // A name at the byte budget fits; the next new name — however
        // small — cannot, and the tally reports itself truncated.
        let mut tally = CallTally::default();
        let huge = "t".repeat(MAX_TALLY_TOOL_BYTES);
        tally.record_call(&huge);
        assert_eq!(tally.called_tools.len(), 1);
        tally.record_call("small");
        assert!(tally.called_tools_truncated);
        assert!(!tally.called_tools.contains("small"));
        // A repeat of a retained name still deduplicates, not truncates.
        tally.record_call(&huge);
        assert_eq!(tally.called_tools.len(), 1);

        let mut tally = CallTally::default();
        let reason = "r".repeat(MAX_TALLY_DENIAL_BYTES - 1);
        tally.record_denial("t", &reason);
        assert_eq!(tally.denied.len(), 1);
        tally.record_denial("t2", "r2");
        assert!(tally.denied_truncated);
        assert!(!tally.denied.iter().any(|(tool, _)| tool == "t2"));
    }

    #[test]
    fn test_pending_tools_list_contains_does_not_consume() {
        let mut pending = PendingToolsList::new();
        assert!(pending.try_insert(RpcId::Number("7".into())));
        assert!(pending.contains(&RpcId::Number("7".into())));
        assert!(!pending.contains(&RpcId::Number("8".into())));
        assert!(pending.contains(&RpcId::Number("7".into())));
        assert!(pending.remove(&RpcId::Number("7".into())));
        assert!(!pending.contains(&RpcId::Number("7".into())));
    }
}

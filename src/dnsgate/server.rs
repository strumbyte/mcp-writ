//! The DNS gate service: UDP+TCP listeners, the per-query policy
//! pipeline, and audit emission.
//!
//! Per-query pipeline (each step maps to a documented decision):
//!
//! 1. `parse_query` — malformed/unanswerable packets get FORMERR /
//!    NOTIMP (or are dropped when no header exists to answer).
//! 2. `name_policy::evaluate` — the workload's queried name only,
//!    through the same canonicalization + `host_matches` semantics as
//!    the Auditor's argument checks. Denied names get NXDOMAIN/REFUSED
//!    and a `sandbox.network_denied` record — committed durably before
//!    the answer under `fail_closed`.
//! 3. `upstream::forward_*` — the allowed query is rebuilt under the
//!    canonical name and relayed; the answer must echo it.
//! 4. `wire::parse_response` + `DynamicAllowList` — the answer must be
//!    fully judged before it relays: undecodable/truncated-chain
//!    answers fail closed to SERVFAIL, every alias-chain target
//!    (CNAME and DNAME) is re-evaluated through `name_policy` with
//!    deny precedence, and resolved addresses are checked against the
//!    explicit IP/CIDR denies — any refusal answers the configured
//!    refusal and mints nothing. A/AAAA records on a fully admitted
//!    chain then mint TTL-scoped grants — except endpoints in
//!    protected space, which mint only under an explicit
//!    literal/CIDR allow — and the answer is relayed verbatim (with
//!    a TC hint when it exceeds the client's UDP size).
//!
//! Nothing here inspects payload content — names, types, chain shape
//! and addresses are control-plane facts, which is all the gate needs.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;

use uuid::Uuid;

use crate::audit_log::{
    Action, AuditEvent, AuditLogger, EventType, Outcome, PolicyAuditContext, Severity,
};
use crate::error::AuditorError;

use super::allowlist::{DynamicAllowList, GrantStaging};
use super::export::ExportPublisher;
use super::name_policy::{self, Verdict};
use super::upstream::{self, ForwardError};
use super::wire;

/// Largest UDP datagram read — anything bigger is truncated by the
/// socket and fails `parse_query` (FORMERR), which is the honest answer
/// to a packet we could not fully read.
const MAX_UDP_DATAGRAM: usize = 4096;
/// Memory partition reserved for simultaneous query handling. This is
/// a fixed worst-case contract, not a measurement of ordinary use: the
/// semaphore below must keep peak attacker-shaped wire, decode, and
/// retained policy state inside it even when every query is hostile.
/// Retained grant qualifier vectors live outside this partition under
/// the allow list's own byte budget, because they can outlive the query
/// and duplicate staged keys can hold independent copies.
const INFLIGHT_MEMORY_BUDGET_BYTES: usize = 128 * 1024 * 1024;
/// Fixed per-query runtime overhead not represented in wire bytes or
/// parser state: task frames, socket/audit/policy temporaries, and
/// allocator fragmentation. This is a conservative partition, not a
/// measurement of ordinary use.
const INFLIGHT_TASK_OVERHEAD_BYTES: usize = 16 * 1024;
/// Conservative per-query worst case. The five response-sized wire
/// terms cover the client message, canonical forwarded query, UDP
/// receive scratch, retained upstream response, and transient decoded
/// RDATA copies. Name expansion is multiplied for label/String/`Arc`
/// and allocator overhead; record and observation terms cover the
/// vectors and hash sets that retain deduplicated parse state.
const MAX_INFLIGHT_QUERY_BYTES: usize = upstream::MAX_RESPONSE * 5
    + wire::MAX_EXPANDED_NAME_BYTES * 4
    + wire::MAX_RESPONSE_RECORDS * 256
    + wire::MAX_RESPONSE_OBSERVATIONS * 128
    + INFLIGHT_TASK_OVERHEAD_BYTES;
/// Concurrency the memory budget itself permits for worst-case queries.
const MEMORY_INFLIGHT_LIMIT: usize = INFLIGHT_MEMORY_BUDGET_BYTES / MAX_INFLIGHT_QUERY_BYTES;
/// Service-level concurrency ceiling. The operative limit is the lower
/// of this throughput cap and the memory-derived worst-case capacity,
/// so future parser budget changes automatically tighten admission.
const SERVICE_INFLIGHT_LIMIT: usize = 256;
/// Upper bound on in-flight queries (UDP datagrams and per-connection
/// TCP messages share it). Saturation refuses new work with REFUSED —
/// a capacity refusal, not a policy verdict.
const MAX_INFLIGHT_QUERIES: usize = if MEMORY_INFLIGHT_LIMIT < SERVICE_INFLIGHT_LIMIT {
    MEMORY_INFLIGHT_LIMIT
} else {
    SERVICE_INFLIGHT_LIMIT
};
const _: () = {
    assert!(MAX_INFLIGHT_QUERIES > 0);
    assert!(MAX_INFLIGHT_QUERIES <= MEMORY_INFLIGHT_LIMIT);
    assert!(MAX_INFLIGHT_QUERIES * MAX_INFLIGHT_QUERY_BYTES <= INFLIGHT_MEMORY_BUDGET_BYTES);
};
/// Upper bound on simultaneous TCP client connections.
const MAX_TCP_CONNECTIONS: usize = 64;
/// Idle timeout on a client TCP connection — keeps a parked connection
/// from holding its slot forever.
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Bound on draining in-flight per-datagram tasks at shutdown. Upstream
/// exchanges are already bounded by `UPSTREAM_TIMEOUT`, so this covers
/// a task stalled elsewhere (an audit commit); it is aborted after this.
const TASK_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
/// Bound on exporting already-requested allow-list generations at
/// shutdown. Slightly above the export worker's 5 s retry cap, so a sink
/// that has recovered gets one more attempt, while a stuck or persistently
/// failing one cannot hold shutdown open.
const EXPORT_DRAIN_TIMEOUT: Duration = Duration::from_secs(6);
/// Default ceiling on live name→address grants.
pub(crate) const DEFAULT_MAX_GRANTS: usize = 16_384;
/// Largest TCP message frame accepted from a client (RFC 7766 framing
/// is 16-bit; a frame under the header length can never be a query).
const MAX_TCP_FRAME: usize = 65_535;

/// The refusal RCODE the gate answers denied names with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// NXDOMAIN — the name "does not exist" (the conventional signal a
    /// filtering resolver gives; resolvers treat it as cacheable).
    Nxdomain,
    /// REFUSED — the resolver refuses service for the name.
    Refused,
}

impl Refusal {
    pub fn parse(s: &str) -> Result<Self, String> {
        if s.eq_ignore_ascii_case("nxdomain") {
            Ok(Self::Nxdomain)
        } else if s.eq_ignore_ascii_case("refused") {
            Ok(Self::Refused)
        } else {
            Err(format!(
                "invalid refusal rcode '{s}', expected nxdomain or refused"
            ))
        }
    }

    pub(crate) fn rcode(self) -> u8 {
        match self {
            Self::Nxdomain => wire::RCODE_NXDOMAIN,
            Self::Refused => wire::RCODE_REFUSED,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nxdomain => "nxdomain",
            Self::Refused => "refused",
        }
    }
}

/// Static gate configuration — parsed once at startup.
pub struct GateConfig {
    /// UDP and TCP listen address (one socket per protocol).
    pub listen: SocketAddr,
    /// Upstream resolver, an IP literal with optional port (default
    /// 53) — resolution never recurses through the gate.
    pub upstream: SocketAddr,
    /// RCODE for policy refusals.
    pub refusal: Refusal,
    /// Optional path the live allow list is exported to after registration
    /// batches. Publication is coalesced on a bounded blocking worker —
    /// the file contract for an IP-layer consumer in another process/namespace.
    pub allowlist_export: Option<PathBuf>,
    /// Live-grant ceiling for the allow list.
    pub max_grants: usize,
}

impl Default for GateConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:1053".parse().unwrap(),
            upstream: "1.1.1.1:53".parse().unwrap(),
            refusal: Refusal::Refused,
            allowlist_export: None,
            max_grants: DEFAULT_MAX_GRANTS,
        }
    }
}

/// Shared per-query state, cheap to clone into spawned tasks.
struct Core {
    config: Arc<GateConfig>,
    outbound: Arc<crate::policy::OutboundPolicy>,
    nat64_prefixes: Arc<Vec<crate::policy::host::Nat64Prefix>>,
    allowlist: Arc<DynamicAllowList>,
    allowlist_exporter: Option<ExportPublisher>,
    logger: AuditLogger,
    /// Launch correlation id stamped on every emitted record.
    launch_id: Uuid,
    /// Bound policy identity for `policy_context` / `target_server` —
    /// mirrors the lifecycle convention that a `default` id never
    /// names a server.
    policy_ctx: Option<PolicyAuditContext>,
    /// In-flight query ceiling shared by both transports.
    inflight: Arc<Semaphore>,
}

impl Core {
    fn event(
        &self,
        event_type: EventType,
        severity: Severity,
        outcome: Outcome,
        action: Action,
    ) -> AuditEvent {
        let mut event = AuditEvent::new(self.launch_id, event_type, severity, outcome, action);
        event.policy_context = self.policy_ctx.clone();
        if let Some(policy) = &self.policy_ctx
            && policy.id != "default"
        {
            event.target_server = Some(policy.id.clone());
        }
        event
    }

    /// Emit `sandbox.network_denied` — via `log_committed`, so a
    /// fail-closed logger persists the record before the refusal
    /// answer goes out (on a best-effort logger the call degrades to
    /// the ordinary non-blocking `log`). Deliberate trade-off: under
    /// fail-closed every refusal pays one flush+fsync, so a flood of
    /// denied names serializes on disk latency — bounded by
    /// `MAX_INFLIGHT_QUERIES` rather than eliminated, because
    /// durable-before-answer is the audit contract this gate exists
    /// for.
    #[allow(clippy::too_many_arguments)]
    async fn emit_denied(
        &self,
        name: &str,
        qtype: Option<u16>,
        decision: &str,
        rule: Option<&str>,
        rcode: &'static str,
        client: SocketAddr,
        extra: Option<&str>,
    ) {
        let mut event = self.event(
            EventType::SandboxNetworkDenied,
            Severity::High,
            Outcome::Failure,
            Action::Denied,
        );
        let qtype = qtype.map(wire::qtype_name).unwrap_or_else(|| "-".into());
        let mut details = format!(
            "layer=name name={name} qtype={qtype} decision={decision} rcode={rcode} client={client} session_id={}",
            self.logger.session_id()
        );
        if let Some(rule) = rule {
            details.push_str(&format!(" rule={rule}"));
        }
        if let Some(extra) = extra {
            details.push_str(&format!(" {extra}"));
        }
        event.details = Some(details);
        if let Err(e) = self.logger.log_committed(event).await {
            // The writer is already marked failed; the refusal itself
            // does not depend on the record landing.
            tracing::error!("audit commit for denied query failed: {e}");
        }
    }

    /// Emit `sandbox.network_resolved` — an allowed query's resolution
    /// outcome, including the followed CNAME chain and the minted
    /// grants. Committed (`log_committed`): under fail-closed the
    /// record must be durable before the answer returns — a resolution
    /// that cannot be recorded must not reach the workload or mint
    /// grants. `Err` = the record was not accepted; the caller answers
    /// SERVFAIL and rolls back any grants it minted.
    async fn emit_resolved(&self, obs: &ResolutionObs<'_>) -> Result<(), AuditorError> {
        let ok = obs.result == "ok";
        let mut event = self.event(
            EventType::SandboxNetworkResolved,
            Severity::Info,
            if ok {
                Outcome::Success
            } else {
                Outcome::Failure
            },
            Action::Allowed,
        );
        let mut details = format!(
            "layer=name name={} qtype={} result={} client={} session_id={}",
            obs.name,
            wire::qtype_name(obs.qtype),
            obs.result,
            obs.client,
            self.logger.session_id()
        );
        if let Some(p) = obs.parsed {
            details.push_str(&format!(" rcode={}", wire::rcode_name(p.rcode)));
            if !p.chain.is_empty() {
                details.push_str(&format!(" chain={}", p.chain.join(">")));
            }
            if p.chain_truncated {
                details.push_str(" chain_truncated=true");
            }
            if !p.addrs.is_empty() {
                let addrs: Vec<String> = p.addrs.iter().map(|(a, _)| a.to_string()).collect();
                details.push_str(&format!(" addrs=[{}]", addrs.join(",")));
            }
            if let Some(ttl) = p.min_ttl {
                details.push_str(&format!(" ttl_min={ttl}"));
            }
            if !p.decoded {
                details.push_str(" wire=partially-undecoded");
            }
        }
        if obs.grants > 0 {
            details.push_str(&format!(" grants={}", obs.grants));
        }
        if obs.grants_refused > 0 {
            details.push_str(&format!(" grants_refused={}", obs.grants_refused));
        }
        if obs.protected_refused > 0 {
            details.push_str(&format!(" protected_refused={}", obs.protected_refused));
        }
        event.details = Some(details);
        self.logger.log_committed(event).await
    }
}

/// One resolved-query observation for [`Core::emit_resolved`].
struct ResolutionObs<'a> {
    name: &'a str,
    qtype: u16,
    /// Outcome word recorded in details: `ok`, `upstream-timeout`, …
    result: &'a str,
    parsed: Option<&'a wire::ParsedResponse>,
    grants: usize,
    grants_refused: usize,
    /// Resolved addresses in protected space that no explicit
    /// literal/CIDR allow opted in — refused at mint time.
    protected_refused: usize,
    client: SocketAddr,
}

/// The query pipeline without sockets — the namespaced egress proxy
/// (PR-09) embeds the gate: UDP datagrams it intercepts are answered
/// through this core, minting grants into the *same* allow list the
/// proxy's IP layer consults. `listen` in `config` is ignored (no
/// sockets are bound); `peer` is the synthetic client address stamped
/// on audit records.
#[cfg(target_os = "linux")]
pub(crate) struct QueryCore {
    core: Core,
}

#[cfg(target_os = "linux")]
impl QueryCore {
    pub(crate) fn new(
        config: GateConfig,
        outbound: Arc<crate::policy::OutboundPolicy>,
        nat64_prefixes: Vec<crate::policy::host::Nat64Prefix>,
        allowlist: Arc<DynamicAllowList>,
        logger: AuditLogger,
        launch_id: Uuid,
        policy_ctx: Option<PolicyAuditContext>,
    ) -> std::io::Result<Self> {
        let config = Arc::new(config);
        let allowlist_exporter = config
            .allowlist_export
            .as_ref()
            .map(|path| ExportPublisher::start(allowlist.clone(), path.clone()))
            .transpose()?;
        // Same startup-publication contract as `serve`: the embedded
        // consumer reads the table in-process, but a configured export
        // is a cross-process snapshot that must not keep a predecessor
        // gate's grants alive. The write is synchronous and fail-closed
        // for the same reason — construction failing here stops the
        // namespaced launch before any flow can consult the snapshot.
        if let Some(path) = config.allowlist_export.as_ref()
            && let Err(e) = allowlist.export_to(path)
        {
            return Err(std::io::Error::new(
                e.kind(),
                format!(
                    "startup allowlist export to '{}' failed — refusing to serve while a \
                     predecessor's snapshot may still stand: {e}",
                    path.display()
                ),
            ));
        }
        if let Some(exporter) = &allowlist_exporter {
            exporter.request(allowlist.publication_generation());
        }
        Ok(Self {
            core: Core {
                config,
                outbound,
                nat64_prefixes: Arc::new(nat64_prefixes),
                allowlist,
                allowlist_exporter,
                logger,
                launch_id,
                policy_ctx,
                inflight: Arc::new(Semaphore::new(MAX_INFLIGHT_QUERIES)),
            },
        })
    }

    /// One query packet → the answer bytes, or `None` when the packet
    /// was unanswerable (Drop). `tcp` selects the upstream transport
    /// and the audit's `transport` marker.
    pub(crate) async fn answer(&self, pkt: &[u8], peer: SocketAddr, tcp: bool) -> Option<Vec<u8>> {
        let Ok(_permit) = self.core.inflight.clone().try_acquire_owned() else {
            return wire::refusal_answer(
                pkt,
                wire::parse_query(pkt).ok().as_ref(),
                wire::RCODE_REFUSED,
            );
        };
        process_query(
            pkt,
            peer,
            if tcp { Transport::Tcp } else { Transport::Udp },
            &self.core,
        )
        .await
    }
}

/// Serve the gate until `shutdown` resolves. Binds both transports on
/// `config.listen`; a bind failure fails startup (the gate either
/// serves both or says why not).
///
/// `launch_id` correlates every emitted record with the caller's audit
/// bracket; `policy_ctx` stamps the bound policy identity (a `default`
/// id is never recorded as `target_server`, matching the lifecycle
/// convention).
pub async fn serve(
    config: GateConfig,
    policy: crate::policy::Policy,
    allowlist: Arc<DynamicAllowList>,
    logger: AuditLogger,
    launch_id: Uuid,
    policy_ctx: Option<PolicyAuditContext>,
    shutdown: impl std::future::Future<Output = ()>,
) -> std::io::Result<()> {
    let config = Arc::new(config);
    let outbound = Arc::new(policy.network.outbound.clone());
    let nat64_prefixes = Arc::new(outbound.trusted_nat64_prefixes().map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid trusted NAT64 prefix configuration: {e}"),
        )
    })?);
    // Bind before starting the export worker: a bind failure fails
    // startup, and a worker created beforehand would linger as a
    // retiring publisher — holding the export-path claim against the
    // caller's immediate retry for no benefit.
    let udp = Arc::new(UdpSocket::bind(config.listen).await?);
    let tcp = TcpListener::bind(config.listen).await?;
    let allowlist_exporter = config
        .allowlist_export
        .as_ref()
        .map(|path| ExportPublisher::start(allowlist.clone(), path.clone()))
        .transpose()?;
    // Publish the startup generation even when nothing has mutated yet:
    // the file may still carry a predecessor gate's grants, and only a
    // fresh snapshot — empty or not — retires that retired-policy
    // authority. Mutation-triggered publication alone cannot cover this
    // (a quiet gate, or one whose first resolutions mint nothing, would
    // never publish).
    //
    // This one write is synchronous and fail-closed: an asynchronous
    // fire-and-forget request would let the gate start answering while
    // the predecessor's grants still stand — and a lost write would
    // leave them standing indefinitely. The snapshot is security
    // authority, so a gate that cannot publish must not start at all.
    // Only once the write has durably landed does startup continue;
    // mutation-triggered publication then stays asynchronous.
    if let Some(path) = config.allowlist_export.as_ref()
        && let Err(e) = allowlist.export_to(path)
    {
        return Err(std::io::Error::new(
            e.kind(),
            format!(
                "startup allowlist export to '{}' failed — refusing to serve while a \
                 predecessor's snapshot may still stand: {e}",
                path.display()
            ),
        ));
    }
    // The synchronous write already covered the current generation;
    // this request keeps the worker's retired state converged and
    // picks up any mutation a future refactor might allow before the
    // serve loop.
    if let Some(exporter) = &allowlist_exporter {
        exporter.request(allowlist.publication_generation());
    }
    let core = Arc::new(Core {
        config: config.clone(),
        outbound,
        nat64_prefixes,
        allowlist,
        allowlist_exporter,
        logger,
        launch_id,
        policy_ctx,
        inflight: Arc::new(Semaphore::new(MAX_INFLIGHT_QUERIES)),
    });

    tracing::info!(
        listen = %config.listen,
        upstream = %config.upstream,
        refusal = config.refusal.as_str(),
        "DNS gate listening (udp+tcp)"
    );

    tokio::pin!(shutdown);
    let tcp_conns = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));
    let mut buf = vec![0u8; MAX_UDP_DATAGRAM];
    // Fail-closed audit continuity: once `writer_failed` latches, the
    // gate can still *deny* safely but can no longer record that it
    // did — rather than serve unaudited refusals indefinitely, exit
    // like every other network supervisor (namespaced/unotify/macos
    // proxy/ebpf all terminate on `is_failed`). A best-effort logger
    // never trips `is_failed`, so this arm stays dormant there.
    let audit_watch = core.logger.clone();
    let mut fail_watch = audit_watch.failure_watch();
    // Spawned work is tracked so a stopped gate actually *stops*: TCP
    // sessions are unbounded per-connection loops that outlive `serve`
    // if detached (an audit-dead sink would keep being answered
    // around), and single-datagram UDP tasks are drained on exit so
    // "stopped" is only reported once in-flight work has finished.
    let mut tcp_tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
    let mut udp_tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
    let mut result = Ok(());
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            // Reap completed tasks as they finish — a JoinSet retains
            // every completed entry until joined, so a long-lived gate
            // would otherwise accumulate one entry per answered query.
            _ = tcp_tasks.join_next(), if !tcp_tasks.is_empty() => {}
            _ = udp_tasks.join_next(), if !udp_tasks.is_empty() => {}
            _ = async {
                loop {
                    if audit_watch.is_failed() {
                        break;
                    }
                    if fail_watch.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            } => {
                result = Err(std::io::Error::other(
                    "audit sink failed under fail-closed logging; refusing to serve unaudited",
                ));
                break;
            }
            accepted = tcp.accept() => {
                let (stream, peer) = match accepted {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!("dns-gate tcp accept failed: {e}");
                        continue;
                    }
                };
                let Ok(conn_permit) = tcp_conns.clone().try_acquire_owned() else {
                    tracing::warn!(%peer, "dns-gate tcp connection refused: at capacity");
                    drop(stream);
                    continue;
                };
                let core = core.clone();
                tcp_tasks.spawn(async move {
                    let _conn_permit = conn_permit;
                    serve_tcp_connection(stream, peer, core).await;
                });
            }
            received = udp.recv_from(&mut buf) => {
                let (n, peer) = match received {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!("dns-gate udp recv failed: {e}");
                        continue;
                    }
                };
                let pkt = buf[..n].to_vec();
                let permit = match core.inflight.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        // Saturated — refuse cheaply. Best-effort log
                        // (not committed): a capacity refusal is not a
                        // policy verdict.
                        if let Some(resp) = wire::refusal_answer(
                            &pkt,
                            wire::parse_query(&pkt).ok().as_ref(),
                            wire::RCODE_REFUSED,
                        ) {
                            let _ = udp.send_to(&resp, peer).await;
                        }
                        continue;
                    }
                };
                let core = core.clone();
                let udp = udp.clone();
                udp_tasks.spawn(async move {
                    let _permit = permit;
                    if let Some(resp) = process_query(&pkt, peer, Transport::Udp, &core).await {
                        let _ = udp.send_to(&resp, peer).await;
                    }
                });
            }
        }
    }
    // Teardown: abort the TCP sessions (unbounded loops — cancellation
    // is the only bound) and drain the per-datagram UDP tasks, aborting
    // any still running at the cap. Both sets must be empty before the
    // export drain below: it waits only for generations requested so far,
    // so a surviving query could commit a grant the snapshot never gets.
    tcp_tasks.abort_all();
    while tcp_tasks.join_next().await.is_some() {}
    drain_or_abort(&mut udp_tasks, TASK_DRAIN_TIMEOUT).await;
    // Completed queries only *requested* their export. The process may exit
    // right after `serve` returns, which would kill the detached worker, so
    // wait for the requested generations here.
    if let Some(exporter) = &core.allowlist_exporter {
        if !exporter.drain(EXPORT_DRAIN_TIMEOUT).await {
            tracing::error!(
                "dns-gate stopped before its latest allow list export landed; \
                 the snapshot may be stale"
            );
        }
        exporter.shutdown();
    }
    result
}

/// Let `tasks` finish for at most `bound`, then abort the rest. Every
/// task has stopped when this returns.
async fn drain_or_abort(tasks: &mut tokio::task::JoinSet<()>, bound: Duration) {
    let drained =
        tokio::time::timeout(bound, async { while tasks.join_next().await.is_some() {} }).await;
    if drained.is_err() {
        tracing::warn!(
            remaining = tasks.len(),
            "dns-gate aborting queries still in flight at shutdown"
        );
        tasks.shutdown().await;
    }
}

enum Transport {
    Udp,
    Tcp,
}

/// One TCP client connection: RFC 7766 length-prefixed messages,
/// answered in order until EOF, a malformed frame, or the idle
/// timeout. Each message still takes an in-flight slot so a single
/// pipelining client cannot crowd out the gate.
async fn serve_tcp_connection(mut stream: TcpStream, peer: SocketAddr, core: Arc<Core>) {
    loop {
        let frame = match tokio::time::timeout(TCP_IDLE_TIMEOUT, read_frame(&mut stream)).await {
            Ok(Some(frame)) => frame,
            _ => return,
        };
        let Ok(_permit) = core.inflight.clone().try_acquire_owned() else {
            if let Ok(q) = wire::parse_query(&frame)
                && let Some(resp) = wire::refusal_answer(&frame, Some(&q), wire::RCODE_REFUSED)
            {
                // Same budget as the read side — a client that never
                // drains must not hold its connection slot forever.
                match tokio::time::timeout(TCP_IDLE_TIMEOUT, write_frame(&mut stream, &resp)).await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) | Err(_) => return,
                }
            }
            continue;
        };
        match process_query(&frame, peer, Transport::Tcp, &core).await {
            Some(resp) => {
                match tokio::time::timeout(TCP_IDLE_TIMEOUT, write_frame(&mut stream, &resp)).await
                {
                    Ok(Ok(())) => {}
                    // Write error or a stalled client — close rather
                    // than hold the slot.
                    Ok(Err(_)) | Err(_) => return,
                }
            }
            // Unanswerable packet — close rather than desync.
            None => return,
        }
    }
}

pub(crate) async fn read_frame(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await.ok()?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if !(wire::HEADER_LEN..=MAX_TCP_FRAME).contains(&len) {
        return None;
    }
    let mut frame = vec![0u8; len];
    stream.read_exact(&mut frame).await.ok()?;
    Some(frame)
}

pub(crate) async fn write_frame(stream: &mut TcpStream, msg: &[u8]) -> std::io::Result<()> {
    let len = u16::try_from(msg.len())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "oversize answer"))?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(msg).await
}

/// Settles `process_query`'s staging token on every exit — the
/// audit-failure path drops it and the success path commits it
/// explicitly, and this guard discards the staged set when the future
/// itself is dropped mid-flight (TCP task abort on gate teardown, UDP
/// task abandonment past the drain bound, proxy-side cancellation): a
/// stranded bucket would hold its reservation against `max_grants`
/// permanently — nothing reaps staged entries.
struct StagingGuard<'a> {
    allowlist: &'a DynamicAllowList,
    staging: GrantStaging,
}

impl Drop for StagingGuard<'_> {
    fn drop(&mut self) {
        // Already-settled buckets remove nothing (`remove` on an
        // absent token is empty); a stranded one is discarded here.
        // The unwind-safe variant proceeds through a poisoned lock —
        // a second panic inside `Drop` would abort the process.
        self.allowlist.drop_staged_unwind_safe(self.staging);
    }
}

/// The full per-query pipeline. Returns the answer bytes to send, or
/// `None` when the packet was unanswerable (Drop) or the connection is
/// better closed than answered.
async fn process_query(
    pkt: &[u8],
    peer: SocketAddr,
    transport: Transport,
    core: &Core,
) -> Option<Vec<u8>> {
    let q = match wire::parse_query(pkt) {
        Ok(q) => q,
        Err(e) => {
            return match e.reject {
                wire::QueryReject::Drop => None,
                wire::QueryReject::FormErr | wire::QueryReject::NotImp => {
                    let (decision, rcode) = match e.reject {
                        wire::QueryReject::FormErr => ("protocol-error", wire::RCODE_FORMERR),
                        _ => ("protocol-error", wire::RCODE_NOTIMP),
                    };
                    core.emit_denied(
                        e.qname.as_deref().unwrap_or("-"),
                        e.qtype,
                        decision,
                        None,
                        match e.reject {
                            wire::QueryReject::FormErr => "formerr",
                            _ => "notimp",
                        },
                        peer,
                        None,
                    )
                    .await;
                    wire::refusal_answer(pkt, None, rcode)
                }
            };
        }
    };

    // The gate serves name→address resolution only — a non-IN class
    // (CHAOS, HS, ANY) is outside the name layer's scope and gets the
    // configured refusal, so the audit `rcode=` always names what the
    // wire carried.
    if q.qclass != 1 {
        core.emit_denied(
            &q.qname,
            Some(q.qtype),
            "unsupported-class",
            None,
            core.config.refusal.as_str(),
            peer,
            None,
        )
        .await;
        return wire::refusal_answer(pkt, Some(&q), core.config.refusal.rcode());
    }

    let eval = name_policy::evaluate(&core.outbound, &q.qname);
    if let Verdict::Deny(reason) = &eval.verdict {
        core.emit_denied(
            &eval.canonical,
            Some(q.qtype),
            reason.decision(),
            reason.rule(),
            core.config.refusal.as_str(),
            peer,
            None,
        )
        .await;
        return wire::refusal_answer(pkt, Some(&q), core.config.refusal.rcode());
    }

    // Fail-closed audit availability gate — an allowed answer must be
    // recordable before it goes out; refuse rather than resolve
    // unaudited. (No-op on a best-effort logger.)
    if let Err(e) = core.logger.ensure_available() {
        tracing::error!("audit unavailable, refusing allowed query (fail-closed): {e}");
        return wire::refusal_answer(pkt, Some(&q), wire::RCODE_SERVFAIL);
    }

    let Some(fwd) = wire::build_forward_query(pkt, &q, &eval.canonical) else {
        // The canonical name could not be wire-encoded — unreachable in
        // practice (canonicalization bounds the name), but never panic:
        // answer SERVFAIL and record it.
        if let Err(e) = core
            .emit_resolved(&ResolutionObs {
                name: &eval.canonical,
                qtype: q.qtype,
                result: "encode-error",
                parsed: None,
                grants: 0,
                grants_refused: 0,
                protected_refused: 0,
                client: peer,
            })
            .await
        {
            tracing::error!("audit commit for encode-error failed: {e}");
        }
        return wire::refusal_answer(pkt, Some(&q), wire::RCODE_SERVFAIL);
    };

    let resp = match transport {
        Transport::Udp => {
            upstream::forward_udp(
                core.config.upstream,
                &fwd,
                q.id,
                &eval.canonical,
                q.qtype,
                q.qclass,
            )
            .await
        }
        Transport::Tcp => {
            upstream::forward_tcp(
                core.config.upstream,
                &fwd,
                q.id,
                &eval.canonical,
                q.qtype,
                q.qclass,
            )
            .await
        }
    };
    let resp = match resp {
        Ok(r) => r,
        Err(e) => {
            let result = match e {
                ForwardError::Timeout => "upstream-timeout",
                ForwardError::Io(_) => "upstream-io-error",
                ForwardError::Mismatch => "upstream-mismatch",
            };
            if let ForwardError::Io(io) = &e {
                tracing::warn!("dns-gate upstream io error: {io}");
            }
            if let Err(ae) = core
                .emit_resolved(&ResolutionObs {
                    name: &eval.canonical,
                    qtype: q.qtype,
                    result,
                    parsed: None,
                    grants: 0,
                    grants_refused: 0,
                    protected_refused: 0,
                    client: peer,
                })
                .await
            {
                tracing::error!("audit commit for upstream-error record failed: {ae}");
            }
            return wire::refusal_answer(pkt, Some(&q), wire::RCODE_SERVFAIL);
        }
    };

    let parsed = wire::parse_response(&resp, &eval.canonical);

    // The gate relays only answers it judged completely. A response
    // whose wire form could not be fully walked or whose alias chain
    // outran the depth cap can hide records this layer never saw —
    // a denied target in the unseen tail would ride the relay to the
    // workload. Fail closed with SERVFAIL and record the reason.
    if !parsed.decoded {
        core.emit_denied(
            &eval.canonical,
            Some(q.qtype),
            "undecodable-response",
            None,
            "servfail",
            peer,
            None,
        )
        .await;
        return wire::refusal_answer(pkt, Some(&q), wire::RCODE_SERVFAIL);
    }
    if parsed.chain_truncated {
        core.emit_denied(
            &eval.canonical,
            Some(q.qtype),
            "chain-truncated",
            None,
            "servfail",
            peer,
            None,
        )
        .await;
        return wire::refusal_answer(pkt, Some(&q), wire::RCODE_SERVFAIL);
    }

    // Every alias-chain target (CNAME or DNAME-derived) is re-judged
    // through the same name-layer policy — an allowed name must not
    // smuggle a denied destination in through its chain. Deny
    // precedence applies to every hop: an explicit deny refuses, and
    // under `deny_all_others` a target no allow covers refuses the
    // answer just as an uncovered query name would.
    for member in &parsed.chain {
        let member_eval = name_policy::evaluate(&core.outbound, member);
        if let Verdict::Deny(reason) = member_eval.verdict {
            core.emit_denied(
                &eval.canonical,
                Some(q.qtype),
                reason.decision(),
                reason.rule(),
                core.config.refusal.as_str(),
                peer,
                Some(&format!("chain-target={member}")),
            )
            .await;
            return wire::refusal_answer(pkt, Some(&q), core.config.refusal.rcode());
        }
    }

    // Explicit address denies bind every spelling of a destination —
    // an answer must never hand the workload an endpoint policy
    // already forbids, whatever alias resolved to it.
    for (addr, _) in &parsed.addrs {
        if let Some((decision, rule)) = denied_addr(&core.outbound, addr, &core.nat64_prefixes) {
            core.emit_denied(
                &eval.canonical,
                Some(q.qtype),
                decision,
                Some(rule.as_str()),
                core.config.refusal.as_str(),
                peer,
                Some(&format!("resolved-addr={addr}")),
            )
            .await;
            return wire::refusal_answer(pkt, Some(&q), core.config.refusal.rcode());
        }
    }

    // Authority/additional sections are relayed verbatim too — the
    // names they reveal are checked against explicit deny rules only.
    // Allowlist non-membership must not refuse a merely referenced
    // name: delegation NS/glue point outside the allow list on every
    // ordinary response, these records mint nothing, and any query the
    // workload derives from them re-enters this gate and is judged on
    // its own. An explicit deny still fires — a response must not hand
    // the workload an endpoint the policy already forbids.
    for name in &parsed.extra_names {
        if let Verdict::Deny(reason) = name_policy::evaluate(&core.outbound, name).verdict
            && reason.rule().is_some()
        {
            core.emit_denied(
                &eval.canonical,
                Some(q.qtype),
                reason.decision(),
                reason.rule(),
                core.config.refusal.as_str(),
                peer,
                Some(&format!("section-name={name}")),
            )
            .await;
            return wire::refusal_answer(pkt, Some(&q), core.config.refusal.rcode());
        }
    }
    for addr in &parsed.extra_addrs {
        if let Some((decision, rule)) = denied_addr(&core.outbound, addr, &core.nat64_prefixes) {
            core.emit_denied(
                &eval.canonical,
                Some(q.qtype),
                decision,
                Some(rule.as_str()),
                core.config.refusal.as_str(),
                peer,
                Some(&format!("section-addr={addr}")),
            )
            .await;
            return wire::refusal_answer(pkt, Some(&q), core.config.refusal.rcode());
        }
    }

    // Fail-closed audit availability, again — the sink may have died
    // during the upstream exchange. Check BEFORE minting grants: an
    // unrecorded resolution must not leave name→address authority in
    // the allow list an IP-layer consumer trusts. (No-op on a
    // best-effort logger.)
    if let Err(e) = core.logger.ensure_available() {
        tracing::error!("audit unavailable after resolution, refusing to relay (fail-closed): {e}");
        return wire::refusal_answer(pkt, Some(&q), wire::RCODE_SERVFAIL);
    }

    // The answer mints grants under the canonical name — the chain was
    // fully judged above, and grants name what the workload asked for.
    // The lifetime is the chain-MINIMUM ttl: an address reached through
    // an alias must not outlive the alias that vended it. A zero
    // minimum expires before use — nothing is registered.
    //
    // Grants key on the judged endpoint forms consumers look up — the
    // kernel's own fold (`socket_endpoint`, unotify/namespaced) and the
    // translator-unwrapped form (`dialed_endpoint`, a proxy dial): a
    // v4-mapped or unconfigured DNS64-synthesized spelling must authorize
    // the endpoint a flow actually reaches, so both forms register when
    // they differ. A configured NAT64 spelling instead has one canonical
    // endpoint everywhere; the narrower registration below keys only it.
    //
    // An endpoint in protected space (`host::endpoint_is_protected` —
    // loopback, link-local metadata, RFC1918, CGNAT, ULA, multicast)
    // mints only when an explicit literal/CIDR `allow` names it: a
    // name allow never authorizes destinations the operator could not
    // have enumerated. The opt-in mints under the *address* rule's
    // qualifiers — the scope declared for that endpoint — not the
    // name rule's.
    let mut registered = 0usize;
    let mut refused_grants = 0usize;
    let mut protected_refused = 0usize;
    // Grants stage, never go live here: name→address authority must not
    // reach an IP-layer consumer before this resolution's audit record
    // commits — `commit_staged` publishes them on success,
    // `drop_staged` discards them on failure.
    let staging = core.allowlist.begin_staging();
    // Cancellation safety: if this future is dropped before commit —
    // an aborted task, a closed connection — the token's staged set
    // must still be released, not orphaned against `max_grants`.
    let _staged = StagingGuard {
        allowlist: &core.allowlist,
        staging,
    };
    if let Some(grant_ttl) = parsed.min_ttl.filter(|t| *t > 0) {
        for (addr, _) in &parsed.addrs {
            let socket_ep = crate::policy::host::socket_endpoint(*addr);
            let dial_ep =
                crate::policy::host::dialed_endpoint_with_prefixes(*addr, &core.nat64_prefixes);
            let quals: std::borrow::Cow<'_, [crate::policy::GrantQual]>;
            if crate::policy::host::endpoint_is_protected_with_prefixes(
                &dial_ep,
                &core.nat64_prefixes,
            ) {
                match addr_opt_in_quals(&core.outbound, &dial_ep) {
                    Some(q) => quals = std::borrow::Cow::Owned(q),
                    None => {
                        protected_refused += 1;
                        continue;
                    }
                }
            } else {
                // Every address minted from the same name shares one
                // policy evaluation. Only the allow list's retained
                // grant copies are charged; repeating the vector here
                // would add query-local amplification with no authority
                // benefit.
                quals = std::borrow::Cow::Borrowed(&eval.quals);
            }
            // A configured site-specific translation spelling has one
            // judged endpoint across every consumer: the embedded v4.
            // Registering its pre-translation v6 spelling as well would
            // leave grant authority keyed to an address the IP layer no
            // longer looks up — and would let a consumer that missed the
            // translation config accept the spelling policy never judged.
            let configured_translation = matches!(
                socket_ep,
                std::net::IpAddr::V6(v6)
                    if crate::policy::host::trusted_nat64_embedded_v4(&v6, &core.nat64_prefixes)
                        .is_some()
            );
            let candidates: &[std::net::IpAddr] = if configured_translation {
                std::slice::from_ref(&dial_ep)
            } else {
                &[socket_ep, dial_ep]
            };
            for (index, ep) in candidates.iter().enumerate() {
                // Two candidates at most — avoid allocating a dedup set
                // inside this attacker-shaped per-address loop.
                if candidates[..index].contains(ep) {
                    continue;
                }
                if core.allowlist.register_staged(
                    staging,
                    &eval.canonical,
                    *ep,
                    quals.as_ref(),
                    Duration::from_secs(u64::from(grant_ttl)),
                ) {
                    registered += 1;
                } else {
                    refused_grants += 1;
                }
            }
        }
    }
    if refused_grants > 0 {
        tracing::warn!(
            name = %eval.canonical,
            refused_grants,
            "dns-gate allow list at capacity — grants refused"
        );
    }
    // The resolution record must be durable before its answer returns —
    // and before the staged grants turn live: on commit failure nothing
    // it vended may stand, so the staged set is dropped and the answer
    // is SERVFAIL. (Provisional grants are inert anyway once
    // `writer_failed` latches — every consumer denies — but the
    // authority is dropped, not merely ignored.)
    if let Err(e) = core
        .emit_resolved(&ResolutionObs {
            name: &eval.canonical,
            qtype: q.qtype,
            result: "ok",
            parsed: Some(&parsed),
            grants: registered,
            grants_refused: refused_grants,
            protected_refused,
            client: peer,
        })
        .await
    {
        tracing::error!("audit commit for resolved answer failed, refusing (fail-closed): {e}");
        core.allowlist.drop_staged(staging);
        return wire::refusal_answer(pkt, Some(&q), wire::RCODE_SERVFAIL);
    }
    if let Some(generation) = core.allowlist.commit_staged_with_generation(staging)
        && let Some(exporter) = &core.allowlist_exporter
    {
        exporter.request(generation);
    }

    // UDP answers are capped at the client's advertised size — anything
    // bigger gets a TC hint so the client retries over TCP. Grants were
    // minted above from the full (TCP-retried) answer regardless: they
    // name the allowed query name, so a client that never retries still
    // holds only authority for a resolution it was permitted to make.
    match transport {
        Transport::Tcp => Some(resp),
        Transport::Udp => {
            let cap = q.edns_udp_size.unwrap_or(512).max(512) as usize;
            if resp.len() > cap {
                Some(wire::truncated_answer(pkt, &q))
            } else {
                Some(resp)
            }
        }
    }
}

/// The deny rule binding `addr`, or `None` — checked on every spelling
/// of the destination (the wire form plus the kernel-fold and
/// translator-unwrapped endpoints), mirroring `IpLayerEvaluator`'s
/// connect judgment: a `deny` written on any spelling wins.
fn denied_addr(
    outbound: &crate::policy::OutboundPolicy,
    addr: &std::net::IpAddr,
    nat64_prefixes: &[crate::policy::host::Nat64Prefix],
) -> Option<(&'static str, String)> {
    let mut spellings = vec![*addr];
    for ep in [
        crate::policy::host::socket_endpoint(*addr),
        crate::policy::host::dialed_endpoint_with_prefixes(*addr, nat64_prefixes),
    ] {
        if !spellings.contains(&ep) {
            spellings.push(ep);
        }
    }
    for spelled in spellings {
        if outbound.denied_hosts.iter().any(|d| d == "*") {
            return Some(("deny-host", "*".to_string()));
        }
        // A literal deny binds its exact spelling *and* — when the
        // literal is itself a translation spelling — the embedded
        // endpoint it names (`deny_literal_endpoint`), so a resolution
        // to the plain v4 form or a suffix variant cannot step around
        // a deny written on the NAT64 spelling.
        if let Some(rule) =
            outbound
                .denied_hosts
                .iter()
                .find(|d| match d.parse::<std::net::IpAddr>() {
                    Ok(rule_ip) => {
                        rule_ip == spelled
                            || crate::policy::host::deny_literal_endpoint(rule_ip, nat64_prefixes)
                                .is_some_and(|ep| ep == spelled)
                    }
                    Err(_) => false,
                })
        {
            return Some(("deny-host", rule.clone()));
        }
        if let Some(rule) = outbound
            .denied_cidrs
            .iter()
            .find(|c| crate::policy::host::cidr_contains(c, &spelled))
        {
            return Some(("deny-cidr", rule.clone()));
        }
    }
    None
}

/// The qualifiers explicit address-scoped `allow` rules declare for
/// `endpoint` — the opt-in scope under which a *protected* endpoint may
/// mint a grant. `None` when no literal/CIDR allow names it: `Host("*")`
/// and bare-port rules cover every destination without enumerating any,
/// so they cannot opt protected space in — only a destination the
/// operator wrote down by address can.
fn addr_opt_in_quals(
    outbound: &crate::policy::OutboundPolicy,
    endpoint: &std::net::IpAddr,
) -> Option<Vec<crate::policy::GrantQual>> {
    let mut quals: Vec<crate::policy::GrantQual> = outbound
        .egress_rules()
        .iter()
        .filter(|r| r.allow)
        .filter(|r| match &r.dest {
            crate::policy::EgressDest::Host(h) => {
                h.parse::<std::net::IpAddr>().ok() == Some(*endpoint)
            }
            crate::policy::EgressDest::Cidr(c) => crate::policy::host::cidr_contains(c, endpoint),
            // AF_UNIX opt-ins bind socket paths — never minted as
            // IP-layer quals.
            crate::policy::EgressDest::Unix(_) => false,
        })
        .map(|r| crate::policy::GrantQual {
            proto: r.proto,
            port: r.port,
        })
        .collect();
    quals.sort();
    quals.dedup();
    (!quals.is_empty()).then_some(quals)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::Ipv4Addr;
    use std::sync::mpsc;

    use tokio::time::timeout;

    const TEST_NAME: &str = "allowed.example";
    const TEST_ADDR: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 80);
    const TEST_QUERY_TIMEOUT: Duration = Duration::from_secs(5);

    struct ReleaseOnDrop(mpsc::Sender<()>);

    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }

    fn outbound_with(denied: &[&str], nat64: &[&str]) -> crate::policy::OutboundPolicy {
        crate::policy::OutboundPolicy {
            denied_hosts: denied.iter().map(|s| s.to_string()).collect(),
            nat64_prefixes: nat64.iter().map(|s| s.to_string()).collect(),
            ..crate::policy::OutboundPolicy::default()
        }
    }

    fn name_wire(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            out.push(u8::try_from(label.len()).expect("test label length must fit u8"));
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    fn query_packet(id: u16, name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&name_wire(name));
        out.extend_from_slice(&[0, 1, 0, 1]);
        out
    }

    fn question_end(buf: &[u8]) -> usize {
        let mut pos = 12usize;
        loop {
            let len = buf[pos] as usize;
            pos += 1;
            if len == 0 {
                return pos + 4;
            }
            pos += len;
        }
    }

    fn push_rr(out: &mut Vec<u8>, owner: &str, rtype: u16, ttl: u32, rdata: &[u8]) {
        out.extend_from_slice(&name_wire(owner));
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
    }

    fn a_response(req: &[u8], owner: &str, ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
        let qend = question_end(req);
        let mut out = Vec::new();
        out.extend_from_slice(&req[0..2]);
        out.extend_from_slice(&[0x81, 0x80]);
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&req[12..qend]);
        push_rr(&mut out, owner, 1, ttl, &ip.octets());
        out
    }

    /// Compressed repeated-CNAME attack response for `req`: after the
    /// first long target, every additional record is only fourteen wire
    /// bytes but expands both its owner and target again when decoded.
    fn compressed_duplicate_response(req: &[u8], duplicates: usize) -> Vec<u8> {
        let qend = question_end(req);
        let target = format!(
            "cdn.{}.{}.{}.example",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63)
        );
        let mut out = Vec::new();
        out.extend_from_slice(&req[0..2]);
        out.extend_from_slice(&[0x81, 0x80]);
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&(duplicates as u16).to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&req[12..qend]);

        let write_ptr = |out: &mut Vec<u8>, off: usize| {
            assert!(off < 0x3fff, "test compression offset must fit");
            out.push(0xC0 | ((off >> 8) as u8));
            out.push((off & 0xff) as u8);
        };
        let target_wire = name_wire(&target);
        let mut target_off = 0usize;
        for i in 0..duplicates {
            write_ptr(&mut out, 12);
            out.extend_from_slice(&5u16.to_be_bytes()); // CNAME
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&60u32.to_be_bytes());
            if i == 0 {
                out.extend_from_slice(&(target_wire.len() as u16).to_be_bytes());
                target_off = out.len();
                out.extend_from_slice(&target_wire);
            } else {
                out.extend_from_slice(&2u16.to_be_bytes());
                write_ptr(&mut out, target_off);
            }
        }
        out
    }

    async fn spawn_a_upstream() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("test upstream socket must bind");
        let addr = socket
            .local_addr()
            .expect("test upstream socket must have a local address");
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
                let response = a_response(&buf[..n], TEST_NAME, TEST_ADDR, 300);
                let _ = socket.send_to(&response, peer).await;
            }
        });
        (addr, task)
    }

    fn response_rcode(resp: &[u8]) -> u8 {
        resp[3] & 0x0f
    }

    fn test_core(
        upstream: SocketAddr,
        exporter: ExportPublisher,
    ) -> (Arc<Core>, Arc<DynamicAllowList>, AuditLogger) {
        let outbound = crate::policy::OutboundPolicy {
            allowed: vec![TEST_NAME.to_string()],
            ..crate::policy::OutboundPolicy::default()
        };
        let allowlist = Arc::new(DynamicAllowList::new(16));
        let logger = AuditLogger::to_tracing();
        let logger_control = logger.clone();
        let core = Arc::new(Core {
            config: Arc::new(GateConfig {
                upstream,
                allowlist_export: Some(PathBuf::from("blocked-export.json")),
                ..GateConfig::default()
            }),
            outbound: Arc::new(outbound),
            nat64_prefixes: Arc::new(Vec::new()),
            allowlist: allowlist.clone(),
            allowlist_exporter: Some(exporter),
            logger,
            launch_id: Uuid::new_v4(),
            policy_ctx: None,
            inflight: Arc::new(Semaphore::new(MAX_INFLIGHT_QUERIES)),
        });
        (core, allowlist, logger_control)
    }

    fn spawn_query(core: Arc<Core>, id: u16) -> tokio::task::JoinHandle<Option<Vec<u8>>> {
        tokio::spawn(async move {
            let query = query_packet(id, TEST_NAME);
            process_query(
                &query,
                "127.0.0.1:53000".parse().expect("test peer must parse"),
                Transport::Udp,
                &core,
            )
            .await
        })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn maximum_inflight_compressed_duplicate_responses_stay_bounded() {
        let socket = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("test upstream socket must bind");
        let upstream = socket
            .local_addr()
            .expect("test upstream socket must have a local address");
        let duplicates = wire::MAX_DUPLICATE_OBSERVATIONS * 5;
        let expected = MAX_INFLIGHT_QUERIES;
        let (received_tx, mut received_rx) = tokio::sync::watch::channel(0);
        let (release_tx, mut release_rx) = tokio::sync::mpsc::channel(1);
        let upstream_task = tokio::spawn(async move {
            let mut pending = Vec::new();
            let mut buf = vec![0u8; 2048];
            while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
                let response = compressed_duplicate_response(&buf[..n], duplicates);
                pending.push((response, peer));
                received_tx.send_replace(pending.len());
                if pending.len() == expected {
                    release_rx
                        .recv()
                        .await
                        .expect("test release channel must stay open");
                    for (response, peer) in pending {
                        let _ = socket.send_to(&response, peer).await;
                    }
                    return;
                }
            }
        });
        let exporter = ExportPublisher::with_sink_for_test(|generation| (generation, Ok(())));
        let (core, _allowlist, logger) = test_core(upstream, exporter);

        // Every query stays unanswered until the release below, but one socket
        // stands in for the upstream here: sent all at once, the queries can
        // overflow its receive buffer, and the kernel then drops some.
        const BURST: usize = 32;
        let mut tasks = tokio::task::JoinSet::new();
        for index in 0..MAX_INFLIGHT_QUERIES {
            let permit = core
                .inflight
                .clone()
                .try_acquire_owned()
                .expect("test must admit exactly the configured query capacity");
            let core = core.clone();
            tasks.spawn(async move {
                let _permit = permit;
                let query = query_packet(
                    u16::try_from(index).expect("test query id must fit u16"),
                    TEST_NAME,
                );
                process_query(
                    &query,
                    "127.0.0.1:53000".parse().expect("test peer must parse"),
                    Transport::Udp,
                    &core,
                )
                .await
            });
            let sent = index + 1;
            if sent % BURST == 0 || sent == MAX_INFLIGHT_QUERIES {
                timeout(
                    TEST_QUERY_TIMEOUT,
                    received_rx.wait_for(|received| *received == sent),
                )
                .await
                .expect("maximum concurrent queries must all reach the upstream")
                .expect("test upstream must keep running");
            }
        }
        assert_eq!(core.inflight.available_permits(), 0);
        assert!(
            core.inflight.clone().try_acquire_owned().is_err(),
            "one query beyond the memory-derived capacity must be refused admission"
        );
        release_tx
            .send(())
            .await
            .expect("test must release the upstream responses");

        let collect = async {
            let mut answered = 0usize;
            while let Some(joined) = tasks.join_next().await {
                let response = joined
                    .expect("query task must not panic")
                    .expect("attack response must still produce a SERVFAIL answer");
                assert_eq!(
                    response_rcode(&response),
                    wire::RCODE_SERVFAIL,
                    "compressed duplicate floods must fail closed"
                );
                answered += 1;
            }
            answered
        };
        let answered = timeout(Duration::from_secs(20), collect)
            .await
            .expect("maximum-concurrency attack responses must complete promptly");
        assert_eq!(answered, MAX_INFLIGHT_QUERIES);
        assert_eq!(core.inflight.available_permits(), MAX_INFLIGHT_QUERIES);

        if let Some(exporter) = &core.allowlist_exporter {
            exporter.shutdown();
        }
        let _ = logger.shutdown().await;
        upstream_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn successful_queries_do_not_wait_for_a_blocked_allowlist_export() {
        let (upstream, upstream_task) = spawn_a_upstream().await;
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_on_drop = ReleaseOnDrop(release_tx);
        let mut first_call = true;
        let exporter = ExportPublisher::with_sink_for_test(move |target| {
            if first_call {
                first_call = false;
                started_tx
                    .send(())
                    .expect("test must observe the blocked export starting");
                release_rx
                    .recv()
                    .expect("test must keep the export release channel open");
            }
            (target, Ok(()))
        });
        let (core, allowlist, logger) = test_core(upstream, exporter);

        let first = spawn_query(core.clone(), 1);
        let first_resp = timeout(TEST_QUERY_TIMEOUT, first)
            .await
            .expect("first successful query must complete")
            .expect("first query task must not panic")
            .expect("first query must receive an answer");
        assert_eq!(
            response_rcode(&first_resp),
            0,
            "first query must resolve successfully"
        );
        started_rx
            .recv_timeout(TEST_QUERY_TIMEOUT)
            .expect("first commit must start the export worker");

        let second = spawn_query(core.clone(), 2);
        let second_resp = timeout(TEST_QUERY_TIMEOUT, second)
            .await
            .expect("successful query must not wait for a blocked export")
            .expect("second query task must not panic")
            .expect("second query must receive an answer");
        assert_eq!(
            response_rcode(&second_resp),
            0,
            "second query must resolve while the first export remains blocked"
        );
        assert!(
            allowlist.is_allowed(
                &std::net::IpAddr::V4(TEST_ADDR),
                crate::policy::EgressProto::Tcp,
                443,
            ),
            "the successful query must still mint its grant"
        );

        drop(release_on_drop);
        if let Some(exporter) = &core.allowlist_exporter {
            exporter.shutdown();
        }
        let _ = logger.shutdown().await;
        upstream_task.abort();
    }

    /// `serve` returning means the process may exit, so the snapshot must
    /// already hold the grant of a query answered just before the stop.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn serve_exports_answered_grants_before_returning() {
        let (upstream, upstream_task) = spawn_a_upstream().await;
        let dir = tempfile::tempdir().expect("export fixture");
        let export = dir.path().join("allowlist.json");
        #[cfg(windows)]
        crate::fspriv::permit_replaceable_path(&export);
        // `serve` needs one port free on both transports. Spread the
        // candidates: Windows hosts can reserve whole blocks of ports for
        // one transport, and consecutive ephemeral picks all land in one.
        let listen = (20_000u16..60_000)
            .step_by(997)
            .map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
            .find(|addr| {
                std::net::UdpSocket::bind(addr).is_ok() && std::net::TcpListener::bind(addr).is_ok()
            })
            .expect("a loopback port free on UDP and TCP");
        let mut policy = crate::policy::default_policy();
        policy.network.outbound.allowed = vec![TEST_NAME.to_string()];
        let logger = AuditLogger::to_tracing();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let gate = tokio::spawn(serve(
            GateConfig {
                listen,
                upstream,
                allowlist_export: Some(export.clone()),
                ..GateConfig::default()
            },
            policy,
            Arc::new(DynamicAllowList::new(16)),
            logger.clone(),
            Uuid::new_v4(),
            None,
            async move {
                let _ = stop_rx.await;
            },
        ));

        let client = UdpSocket::bind("127.0.0.1:0").await.expect("test client");
        let query = query_packet(1, TEST_NAME);
        let mut buf = vec![0u8; 2048];
        let mut answered = false;
        // The gate may not have bound yet: resend until it answers.
        for _ in 0..50 {
            let _ = client.send_to(&query, listen).await;
            if let Ok(Ok(_)) = timeout(Duration::from_millis(200), client.recv_from(&mut buf)).await
            {
                answered = true;
                break;
            }
        }
        assert!(answered, "the gate must answer the query");
        assert_eq!(response_rcode(&buf), 0);
        stop_tx.send(()).expect("gate still running");
        gate.await.expect("gate task").expect("graceful stop");

        let snapshot = std::fs::read_to_string(&export).expect("exported snapshot");
        assert!(
            snapshot.contains(&TEST_ADDR.to_string()),
            "the answered query's grant must be exported: {snapshot}"
        );
        let _ = logger.shutdown().await;
        upstream_task.abort();
    }

    /// A query outliving the drain bound must be gone before the export
    /// drain picks its target, or its later commit would go unexported.
    #[tokio::test]
    async fn queries_outliving_the_drain_bound_are_stopped() {
        let (finished_tx, finished_rx) = tokio::sync::oneshot::channel::<()>();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel::<()>();
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let _ = finished_tx.send(());
        });
        tasks.spawn(async move {
            let _ = resume_rx.await;
        });

        drain_or_abort(&mut tasks, Duration::from_millis(100)).await;

        finished_rx
            .await
            .expect("a query finishing within the bound must complete");
        assert!(tasks.is_empty(), "every task must have been joined");
        assert!(
            resume_tx.send(()).is_err(),
            "the stalled query must no longer be able to resume"
        );
    }

    #[test]
    fn denied_addr_binds_every_form_of_a_literal_translation_deny() {
        // A resolution answer must be refused when a `deny host=` on the
        // NAT64 spelling names its embedded endpoint — the plain v4 form
        // of the same destination cannot step around it, exactly as the
        // IP-layer evaluator decides.
        let prefixes =
            crate::policy::host::parse_nat64_prefixes(&["2001:db8::/32".to_string()]).unwrap();
        let outbound = outbound_with(&["2001:db8:808:808::"], &["2001:db8::/32"]);
        // The embedded endpoint, resolved as a plain A record.
        let hit = denied_addr(&outbound, &"8.8.8.8".parse().unwrap(), &prefixes);
        assert_eq!(
            hit,
            Some(("deny-host", "2001:db8:808:808::".to_string())),
            "the plain endpoint form must hit the spelling's deny"
        );
        // A suffix-variant AAAA answer of the same endpoint.
        let hit = denied_addr(
            &outbound,
            &"2001:db8:808:808::1".parse().unwrap(),
            &prefixes,
        );
        assert!(
            matches!(hit, Some(("deny-host", _))),
            "a suffix-variant answer must hit the spelling's deny"
        );
        // An unrelated endpoint resolves free.
        let miss = denied_addr(&outbound, &"8.8.4.4".parse().unwrap(), &prefixes);
        assert!(miss.is_none(), "8.8.4.4 must not be denied: {miss:?}");
        // Without the declaration the same deny binds only the exact v6
        // spelling — the undeclared bits are plain IPv6.
        let plain = denied_addr(&outbound, &"8.8.8.8".parse().unwrap(), &[]);
        assert!(
            plain.is_none(),
            "undeclared translation must not bind the v4 endpoint: {plain:?}"
        );
    }
}

//! The loopback CONNECT proxy — the only TCP endpoint the sandboxed
//! workload can reach.
//!
//! One accept per inbound flow; each `CONNECT authority` is evaluated
//! and either spliced to a real host socket or refused with a short
//! HTTP status. The proxy is the destination-judgment point the audit
//! contract names: `sandbox.network_denied` records come from *its*
//! verdicts; what the sandbox itself denies cannot be observed.
//!
//! Evaluation order mirrors the two-layer model:
//!
//! 1. `CONNECT` authority parses to an IP literal → the IP layer
//!    alone decides (`FlowGate::verdict` — precedence is static deny,
//!    then static allow, then TTL-scoped grant, then the posture).
//!    The judged — and dialed — address is the endpoint the proxy's
//!    dial reaches: v4-mapped folds as the kernel folds, and a NAT64
//!    well-known spelling unwraps to the embedded IPv4 the dial
//!    connects to, so a v4 `deny cidr=` cannot be spelled around and
//!    a `deny` written on the v6 spelling still binds. 6to4/Teredo
//!    embed a router or client-mapped v4 — never the endpoint — so
//!    they are judged and dialed as the v6 they are. Protected
//!    destinations — loopback/link-local/unspecified/multicast, host
//!    services on this network rather than sandbox endpoints —
//!    refuse before any rule, except for the ports of this machine that
//!    a rule names where the process cannot go there by itself.
//! 2. Authority parses to a name → `dnsgate::name_policy` evaluates it
//!    (deny wins, `deny_all_others` applies). An allowed name is
//!    resolved by the proxy *outside* the sandbox — as an absolute
//!    query, so the resolver's search list cannot expand a different
//!    name than the policy judged; every returned address mints a
//!    grant under the covering allow rules' proto/port qualifiers and
//!    is then judged by the same IP layer — so a `deny cidr=` still
//!    refuses an allowed name's address, and a `proto=udp` name allow
//!    never authorizes the TCP flow.
//!
//! The payload is never inspected: after `200 Connection Established`
//! the two sockets splice raw bytes both ways.
//!
//! A program that follows `http_proxy` sends a plain `http://` request to the
//! proxy itself, as `GET http://host/path`. The authority of that URL is
//! judged in the same way. The request then goes on as the destination's own
//! server expects it ([`origin_request`]), up to the end of its [`Body`], and
//! the answer is spliced.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::dnsgate::allowlist::DynamicAllowList;
use crate::dnsgate::name_policy;
use crate::policy::{EgressProto, OutboundPolicy};
use crate::warden::flow_gate::FlowGate;
use crate::warden::ip_eval::IpVerdict;

use super::{
    DIAL_TIMEOUT, HANDSHAKE_TIMEOUT, MAX_HEAD_BYTES, MAX_PROXY_HANDSHAKES, MAX_PROXY_TUNNELS,
    PROXY_GRANT_TTL, RELAY_IDLE, RELAY_LIFETIME, RESOLVE_TIMEOUT, is_protected_dest,
};

/// Counters the report's `proxy_stats` block carries.
#[derive(Default)]
pub(crate) struct ProxyStats {
    /// Flows allowed and established.
    pub accepted: AtomicU64,
    /// Refused at the name layer (`deny host=`/`deny cidr=` on the
    /// authority name, or `deny_all_others` with no covering allow).
    pub denied_name: AtomicU64,
    /// Refused at the IP layer (literal or resolved address).
    pub denied_ip: AtomicU64,
    /// Refused by the protected-destination guard (loopback,
    /// link-local, unspecified, multicast — policy cannot allow them).
    pub denied_protected: AtomicU64,
    /// Missing/wrong `Proxy-Authorization`.
    pub denied_auth: AtomicU64,
    /// Neither `CONNECT` nor a request for an `http://` URL.
    pub rejected_method: AtomicU64,
    /// Malformed request head or authority.
    pub rejected_head: AtomicU64,
    /// Allowed name that did not resolve (or resolved empty).
    pub resolve_failed: AtomicU64,
    /// Name→IP grant registration refused — the grant table was at
    /// capacity; the allowed name's flow then denies as `not-allowed`,
    /// which this count distinguishes from a policy verdict.
    pub grant_refused: AtomicU64,
    /// Allowed verdict whose audit authorization could not be committed —
    /// the connection was refused before any dial (fail-closed).
    pub denied_audit: AtomicU64,
    /// Allowed verdict whose outward dial failed.
    pub dial_failed: AtomicU64,
    /// Connections refused at the handshake/tunnel admission caps —
    /// closed sockets with no response, counted separately from
    /// policy refusals.
    pub rejected_saturated: AtomicU64,
    /// Currently open flows.
    pub active: AtomicUsize,
    pub bytes_to_workload: AtomicU64,
    pub bytes_from_workload: AtomicU64,
}

/// Everything the accept loop needs. The listeners are bound by the
/// caller before the process starts, which has to know their port. They
/// share everything else.
pub(crate) struct ConnectProxyConfig {
    pub listeners: Vec<TcpListener>,
    /// Expected `Proxy-Authorization` credential — the client sends
    /// `Basic base64(<PROXY_USER>:<token>)` derived from the injected
    /// env URL's userinfo.
    pub expected_auth: String,
    /// Verdict + audit helper (IP layer) shared with the namespaced
    /// proxy.
    pub gate: FlowGate,
    /// The grant table `gate` consults — the proxy also *mints* into
    /// it from its own resolutions of allowed names.
    pub grants: Arc<DynamicAllowList>,
    /// The bound outbound policy — the name layer's input
    /// (`name_policy::evaluate` mirrors the Auditor's host rules).
    pub outbound: Arc<OutboundPolicy>,
    /// What the policy names of this machine, where the process cannot go
    /// there by itself. Everything else here stays refused. `gate` has to
    /// allow it too.
    pub this_machine: Vec<SocketAddr>,
    pub stats: Arc<ProxyStats>,
}

pub(crate) struct ConnectProxy {
    listeners: Vec<TcpListener>,
    /// The listener that is asked first for the next connection.
    next_listener: AtomicUsize,
    expected_auth: String,
    /// Pre-tunnel admission budget — stricter than the tunnel cap.
    handshake: Arc<tokio::sync::Semaphore>,
    /// Established-tunnel admission budget.
    tunnel: Arc<tokio::sync::Semaphore>,
    gate: Arc<FlowGate>,
    grants: Arc<DynamicAllowList>,
    outbound: Arc<OutboundPolicy>,
    this_machine: Vec<SocketAddr>,
    stats: Arc<ProxyStats>,
}

impl ConnectProxy {
    pub fn new(cfg: ConnectProxyConfig) -> Self {
        Self {
            listeners: cfg.listeners,
            next_listener: AtomicUsize::new(0),
            expected_auth: cfg.expected_auth,
            handshake: Arc::new(tokio::sync::Semaphore::new(MAX_PROXY_HANDSHAKES)),
            tunnel: Arc::new(tokio::sync::Semaphore::new(MAX_PROXY_TUNNELS)),
            gate: Arc::new(cfg.gate),
            grants: cfg.grants,
            outbound: cfg.outbound,
            this_machine: cfg.this_machine,
            stats: cfg.stats,
        }
    }

    /// Accept until the task is aborted — each admitted connection is
    /// a supervised task so one stalled client cannot block the
    /// launch. Admission is bounded: the handshake semaphore is
    /// acquired *before* any per-connection task spawns, and at
    /// capacity the socket is closed unanswered (`rejected_saturated`).
    /// Handler tasks live in a [`HandlerSet`] that aborts them when
    /// this future is dropped or the loop exits — no relay outlives
    /// the supervisor's proxy-loss shutdown.
    #[cfg(target_os = "macos")]
    pub async fn run(self: Arc<Self>) {
        self.run_until(std::future::pending()).await;
    }

    /// The next connection to any of the listeners. They take turns, so a busy
    /// one does not keep the others waiting.
    async fn accept(&self) -> io::Result<TcpStream> {
        std::future::poll_fn(|cx| {
            let first = self.next_listener.load(Ordering::Relaxed);
            for turn in 0..self.listeners.len() {
                let at = (first + turn) % self.listeners.len();
                if let std::task::Poll::Ready(accepted) = self.listeners[at].poll_accept(cx) {
                    self.next_listener.store(at + 1, Ordering::Relaxed);
                    return std::task::Poll::Ready(accepted.map(|(stream, _peer)| stream));
                }
            }
            std::task::Poll::Pending
        })
        .await
    }

    /// [`Self::run`] until `stop`. When it returns, every handler has ended.
    pub async fn run_until(self: Arc<Self>, stop: impl Future<Output = ()>) {
        let mut handlers = HandlerSet::default();
        tokio::pin!(stop);
        loop {
            // Reap finished handlers so the JoinSet stays small.
            while handlers.0.try_join_next().is_some() {}
            let accepted = tokio::select! {
                accepted = self.accept() => accepted,
                () = &mut stop => {
                    handlers.shutdown().await;
                    return;
                }
            };
            match accepted {
                Ok(stream) => {
                    let Ok(permit) = self.handshake.clone().try_acquire_owned() else {
                        self.stats
                            .rejected_saturated
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let me = self.clone();
                    handlers.0.spawn(async move {
                        me.handle_conn(stream, permit).await;
                    });
                }
                // Only the connection is gone: its program closed it before
                // it was accepted.
                Err(e) if connection_is_gone(&e) => {}
                Err(e) => {
                    // EMFILE/ENFILE is transient pressure, not a dead
                    // listener — back off briefly rather than fail the
                    // path. Every other accept failure is fatal: return
                    // so the supervisor's proxy-loss arm kills the
                    // workload rather than stranding it without egress.
                    if out_of_handles(&e) {
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        continue;
                    }
                    tracing::error!("CONNECT proxy accept failed, stopping proxy: {e}");
                    handlers.shutdown().await;
                    return;
                }
            }
        }
    }

    async fn handle_conn(
        &self,
        mut inbound: TcpStream,
        handshake_permit: tokio::sync::OwnedSemaphorePermit,
    ) {
        let (head, early) = match read_head(&mut inbound).await {
            Ok(HeadRead::Complete(head, early)) => (head, early),
            Ok(HeadRead::Oversize) => {
                self.stats.rejected_head.fetch_add(1, Ordering::Relaxed);
                let _ = inbound.write_all(RESPONSE_431).await;
                return;
            }
            Ok(HeadRead::Closed) | Err(_) => {
                self.stats.rejected_head.fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        let (method, target) = match parse_request_line(&head) {
            Some(v) => v,
            None => {
                self.stats.rejected_head.fetch_add(1, Ordering::Relaxed);
                let _ = inbound.write_all(RESPONSE_400).await;
                return;
            }
        };
        let connect = method.eq_ignore_ascii_case("connect");
        let url = http_url(target);
        if !connect && url.is_none() {
            self.stats.rejected_method.fetch_add(1, Ordering::Relaxed);
            let _ = inbound.write_all(RESPONSE_405).await;
            return;
        }
        if !head_has_auth(&head, &self.expected_auth) {
            self.stats.denied_auth.fetch_add(1, Ordering::Relaxed);
            let _ = inbound.write_all(RESPONSE_407).await;
            return;
        }
        let silent = connect && head_field(&head, "mcp-writ-answer") == Some("none");
        // What the destination gets before anything else, if not a tunnel.
        let parsed = match url {
            Some((authority, path)) if !connect => {
                parse_http_authority(authority).and_then(|dest| {
                    let (request, body) = origin_request(&head, authority, path)?;
                    Ok((dest, Some(request), body))
                })
            }
            _ => parse_connect_target(target).map(|dest| (dest, None, Body::Tunnel)),
        };
        let parsed = parsed.and_then(|(dest, request, mut body)| {
            let early = body.part_of(&early).map_err(|_| ())?;
            Ok((dest, request, body, early))
        });
        let ((host, port), request, body, early) = match parsed {
            Ok(v) => v,
            Err(()) => {
                self.stats.rejected_head.fetch_add(1, Ordering::Relaxed);
                refuse(&mut inbound, silent, RESPONSE_400).await;
                return;
            }
        };

        let candidates = match self.evaluate(host, port).await {
            Err(status) => {
                refuse(&mut inbound, silent, status).await;
                return;
            }
            Ok(c) => c,
        };

        // The connection graduated the handshake — move it onto the
        // established-tunnel budget *before* dialing so a saturated
        // tunnel refuses with 503 instead of paying a dial (and the
        // per-candidate authorize writes) for a relay that cannot run.
        // The handshake slot frees once the tunnel slot is held.
        let Ok(_tunnel_permit) = self.tunnel.clone().try_acquire_owned() else {
            self.stats
                .rejected_saturated
                .fetch_add(1, Ordering::Relaxed);
            refuse(&mut inbound, silent, RESPONSE_503).await;
            return;
        };
        drop(handshake_permit);

        // Dial the policy-allowed candidates in order — a refused
        // verdict is already audited per address; `dial_failed` and
        // the 502 fire only when every allowed candidate's connect
        // fails (a resolved set commonly contains unreachable
        // addresses a sibling candidate can cover).
        //
        // Before each dial the authorization record must be durable on
        // a fail-closed sink — an unaudited connect must not leave the
        // loopback boundary. On audit failure both sockets close with
        // no response: fail closed, not a relayable error.
        let mut dialed = None;
        for cand in &candidates {
            if self
                .gate
                .authorize(
                    EgressProto::Tcp,
                    cand.ip,
                    port,
                    cand.basis,
                    cand.rule.as_deref(),
                )
                .await
                .is_err()
            {
                self.stats.denied_audit.fetch_add(1, Ordering::Relaxed);
                return;
            }
            if let Ok(Ok(s)) = tokio::time::timeout(
                DIAL_TIMEOUT,
                TcpStream::connect(std::net::SocketAddr::new(cand.ip, port)),
            )
            .await
            {
                dialed = Some((s, cand));
                break;
            }
        }
        let Some((mut outbound, cand)) = dialed else {
            self.stats.dial_failed.fetch_add(1, Ordering::Relaxed);
            refuse(&mut inbound, silent, RESPONSE_502).await;
            return;
        };
        let begun = match &request {
            Some(request) => outbound.write_all(request).await,
            None if silent => Ok(()),
            None => inbound.write_all(RESPONSE_200).await,
        };
        if begun.is_err() {
            return;
        }
        let sent = request.map_or(0, |request| request.len()) + early.len();
        // Bytes the client already pipelined after the request head
        // (a TLS ClientHello is commonly in the same flight) forward
        // before the splice — never inspected, just relayed.
        if !early.is_empty() && outbound.write_all(early).await.is_err() {
            return;
        }
        // The flow established — the allowed record lands now so it
        // means "allowed and connected", never just "policy said yes".
        self.gate.allowed(
            EgressProto::Tcp,
            cand.ip,
            port,
            cand.basis,
            cand.rule.as_deref(),
        );
        self.stats.accepted.fetch_add(1, Ordering::Relaxed);
        self.stats.active.fetch_add(1, Ordering::Relaxed);
        self.stats
            .bytes_from_workload
            .fetch_add(sent as u64, Ordering::Relaxed);
        if let Err(e) = relay_bounded(&mut inbound, &mut outbound, body, &self.stats).await {
            tracing::debug!(dest = %cand.ip, port, "CONNECT tunnel ended with error: {e}");
        }
        self.stats.active.fetch_sub(1, Ordering::Relaxed);
    }

    /// Name→IP→protected→verdict. Returns the policy-allowed dial
    /// candidates in resolver order, or the refusal status to write —
    /// every refusal path has already emitted its audit record and
    /// bumped its counter.
    async fn evaluate(
        &self,
        host: ConnectHost,
        port: u16,
    ) -> Result<Vec<Candidate>, &'static [u8]> {
        match host {
            // A literal-IP CONNECT is judged without name-derived
            // grants: a hostname's allow does not become a reusable IP
            // grant, so a workload cannot CONNECT the bare resolved
            // address and speak to a co-hosted service under a
            // different authority (SNI/Host). Only an explicit
            // literal/CIDR allow names a raw address.
            ConnectHost::Ip(ip) => match self.evaluate_ip(ip, port, false).await {
                Some(c) => Ok(vec![c]),
                None => Err(RESPONSE_403),
            },
            ConnectHost::Name(name) => {
                let ev = name_policy::evaluate(&self.outbound, &name);
                let canonical = ev.canonical.clone();
                // No name server is asked about this machine, and a rule can
                // name it by its address.
                let here = self.this_machine_as(&canonical, port);
                let unnamed =
                    ev.verdict == name_policy::Verdict::Deny(name_policy::DenyReason::NotAllowed);
                if let name_policy::Verdict::Deny(reason) = ev.verdict
                    && !(unnamed && !here.is_empty())
                {
                    self.stats.denied_name.fetch_add(1, Ordering::Relaxed);
                    self.gate
                        .denied_name(
                            &canonical,
                            EgressProto::Tcp,
                            port,
                            reason.decision(),
                            reason.rule(),
                        )
                        .await;
                    return Err(RESPONSE_403);
                }
                let found = match here.is_empty() {
                    true => resolve_name(&canonical, port).await,
                    false => Some(here),
                };
                let ips = match found {
                    Some(v) if !v.is_empty() => v,
                    _ => {
                        self.stats.resolve_failed.fetch_add(1, Ordering::Relaxed);
                        self.gate
                            .denied_name(&canonical, EgressProto::Tcp, port, "resolve-error", None)
                            .await;
                        return Err(RESPONSE_502);
                    }
                };
                // Name allowed → the resolver vended these addresses:
                // record them as grants under the covering allow
                // rules' scope before the IP layer judges each —
                // registration must precede evaluation so an address
                // the static rules don't cover can still be allowed
                // via the allowlist-grant basis. A protected
                // destination never enters the table (it is refused
                // before the verdict regardless of grants); a
                // policy-denied address's grant is provably inert —
                // denies precede grants in `IpLayerEvaluator::evaluate`.
                // Grants key on the judged endpoint — the same form
                // `evaluate_ip` normalizes to — so a DNS64-synthesized
                // AAAA or configured NAT64 spelling mints a grant on
                // the v4 endpoint the flow will be judged as and dialed
                // to. A refusal
                // means the
                // grant table is at capacity (`PROXY_GRANT_TTL` is
                // nonzero and an allowed verdict always carries quals):
                // count and warn — the flow is then denied as
                // `not-allowed`, which must be distinguishable from a
                // policy verdict in the audit stream.
                for ip in &ips {
                    let canon = self.gate.judged_endpoint(*ip);
                    // `endpoint_is_protected`, not the narrower SSRF
                    // guard: a name-derived grant must never mint
                    // authority into RFC1918/ULA/CGNAT space — the
                    // verdict refuses them anyway, and an inert grant
                    // is a lookup the audit stream would misread.
                    if !crate::policy::host::endpoint_is_protected(&canon)
                        && !self
                            .grants
                            .register(&canonical, canon, &ev.quals, PROXY_GRANT_TTL)
                    {
                        self.stats.grant_refused.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            name = %canonical,
                            addr = %canon,
                            "name→IP grant refused (grant table at capacity) — the \
                             allowed name's flow will read as not-allowed"
                        );
                    }
                }
                // No name-layer allow record — `sandbox.network_allowed`
                // means "flow established" and lands only after the
                // dial succeeds in `handle_conn`; recording it here
                // would mark refused flows as allowed.
                let mut candidates = Vec::new();
                for ip in ips {
                    if let Some(c) = self.evaluate_ip(ip, port, true).await {
                        candidates.push(c);
                    }
                }
                // Every resolved address refused — each refusal already
                // emitted its own denied record; the reply is a single
                // refusal.
                if candidates.is_empty() {
                    Err(RESPONSE_403)
                } else {
                    Ok(candidates)
                }
            }
        }
    }

    /// IP-layer verdict for one address — the allowed [`Candidate`],
    /// or `None` after emitting its own denied record so the audit
    /// stream carries the per-destination truth. `name_grants` is true
    /// only when the CONNECT authority was an allowed *name* — grants
    /// minted from that resolution bind the dial candidates. A literal
    /// IP authority gets no grant authority (a resolved IP is not the
    /// hostname's identity).
    async fn evaluate_ip(&self, ip: IpAddr, port: u16, name_grants: bool) -> Option<Candidate> {
        // The proxy is the translator for spellings whose embedded v4
        // IS the endpoint: a v4-mapped, NAT64 well-known, or configured
        // trusted-prefix spelling dials — and is guarded as — the v4 it
        // reaches (`64:ff9b::127.0.0.1` refuses as the loopback it
        // would dial). 6to4/Teredo embed a router or client-mapped
        // v4, never the endpoint — they dial and judge as the v6 they
        // are. The verdict sees the *spelling*: its deny phase also
        // checks the endpoint, so a `deny cidr=` on either form binds,
        // while an `allow` covers only the endpoint the dial reaches.
        let endpoint = self.gate.judged_endpoint(ip);
        let named_here = self.this_machine.contains(&SocketAddr::new(endpoint, port));
        if is_protected_dest(&endpoint) && !named_here {
            self.stats.denied_protected.fetch_add(1, Ordering::Relaxed);
            self.gate
                .denied(EgressProto::Tcp, endpoint, port, "protected-dest", None)
                .await;
            return None;
        }
        let verdict = if name_grants {
            self.gate.verdict(ip, EgressProto::Tcp, port)
        } else {
            self.gate.verdict_literal(ip, EgressProto::Tcp, port)
        };
        match verdict {
            IpVerdict::Allow { basis, rule } => Some(Candidate {
                ip: endpoint,
                basis,
                rule,
            }),
            IpVerdict::Deny { decision, rule } => {
                self.stats.denied_ip.fetch_add(1, Ordering::Relaxed);
                self.gate
                    .denied(EgressProto::Tcp, ip, port, decision, rule.as_deref())
                    .await;
                None
            }
        }
    }
}

impl ConnectProxy {
    /// The addresses of this machine that `name` stands for and a rule opens
    /// at `port`.
    fn this_machine_as(&self, name: &str, port: u16) -> Vec<IpAddr> {
        let here = self.this_machine.iter();
        here.filter(|here| name == "localhost" && here.port() == port)
            .map(SocketAddr::ip)
            .collect()
    }
}

/// One policy-allowed dial target — `network_allowed` records it
/// only once its connect succeeds (the record means "flow
/// established", matching the committed-deny contract).
struct Candidate {
    ip: IpAddr,
    basis: &'static str,
    rule: Option<String>,
}

enum ConnectHost {
    Ip(IpAddr),
    Name(String),
}

const RESPONSE_200: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
const RESPONSE_400: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const RESPONSE_403: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const RESPONSE_405: &[u8] =
    b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const RESPONSE_407: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"mcp-writ\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const RESPONSE_431: &[u8] = b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const RESPONSE_502: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const RESPONSE_503: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// Whether accepting a connection failed only because it ended before.
fn connection_is_gone(e: &io::Error) -> bool {
    use io::ErrorKind::{ConnectionAborted, ConnectionReset, Interrupted};
    matches!(e.kind(), ConnectionAborted | ConnectionReset | Interrupted)
}

/// Whether accepting a connection failed only because too many are open.
fn out_of_handles(e: &io::Error) -> bool {
    #[cfg(unix)]
    let codes = [libc::EMFILE, libc::ENFILE];
    #[cfg(windows)]
    let codes = [10024, 10055]; // WSAEMFILE, WSAENOBUFS
    e.raw_os_error().is_some_and(|code| codes.contains(&code))
}

/// Per-connection handler tasks owned by [`ConnectProxy::run`].
/// Dropping the set aborts every handler — an aborted `run` future
/// (supervisor proxy-loss path) still tears the relays down — and
/// [`HandlerSet::shutdown`] aborts then drains them for a bounded,
/// joined teardown on the loop's own exit.
struct HandlerSet(tokio::task::JoinSet<()>);

impl Default for HandlerSet {
    fn default() -> Self {
        Self(tokio::task::JoinSet::new())
    }
}

impl Drop for HandlerSet {
    fn drop(&mut self) {
        self.0.abort_all();
    }
}

impl HandlerSet {
    async fn shutdown(&mut self) {
        self.0.abort_all();
        while self.0.join_next().await.is_some() {}
    }
}

/// Per-relay buffer size for the bounded splice.
const RELAY_BUF: usize = 16 * 1024;

/// Bidirectional relay with idle and absolute-lifetime deadlines —
/// `copy_bidirectional` has neither, so a tunnel that went silent
/// (or simply lives forever) would pin its slots and sockets without
/// bound. A `write_all` is bounded by the *remaining* lifetime too —
/// a peer that stops draining cannot hold the tunnel past the
/// absolute deadline. Both timers ending the relay count as a clean
/// close, not an error: the tunnel is torn down, nothing is answered
/// to the client. `a` is the workload; what it sends after the end of
/// `body` is read, so that the answer is not lost, and dropped. The bytes
/// are counted as they pass: a tunnel can also end with an error, or with
/// the whole proxy.
async fn relay_bounded(
    a: &mut TcpStream,
    b: &mut TcpStream,
    mut body: Body,
    stats: &ProxyStats,
) -> io::Result<()> {
    let mut buf_a = vec![0u8; RELAY_BUF];
    let mut buf_b = vec![0u8; RELAY_BUF];
    let mut a_open = true;
    let mut b_open = true;
    let lifetime_deadline = tokio::time::Instant::now() + RELAY_LIFETIME;
    let lifetime = tokio::time::sleep_until(lifetime_deadline);
    tokio::pin!(lifetime);
    let idle = tokio::time::sleep(RELAY_IDLE);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            res = a.read(&mut buf_a), if a_open => match res {
                Ok(0) => {
                    a_open = false;
                    let _ = b.shutdown().await;
                    if !b_open {
                        return Ok(());
                    }
                }
                Ok(n) => {
                    let part = body.part_of(&buf_a[..n])?;
                    if part.is_empty() {
                        continue;
                    }
                    match tokio::time::timeout_at(
                        lifetime_deadline,
                        b.write_all(part),
                    )
                    .await
                    {
                        Ok(res) => res?,
                        Err(_) => return Ok(()),
                    }
                    stats
                        .bytes_from_workload
                        .fetch_add(part.len() as u64, Ordering::Relaxed);
                    idle.as_mut().reset(tokio::time::Instant::now() + RELAY_IDLE);
                }
                Err(e) => return Err(e),
            },
            res = b.read(&mut buf_b), if b_open => match res {
                Ok(0) => {
                    b_open = false;
                    let _ = a.shutdown().await;
                    if !a_open {
                        return Ok(());
                    }
                }
                Ok(n) => {
                    match tokio::time::timeout_at(
                        lifetime_deadline,
                        a.write_all(&buf_b[..n]),
                    )
                    .await
                    {
                        Ok(res) => res?,
                        Err(_) => return Ok(()),
                    }
                    stats
                        .bytes_to_workload
                        .fetch_add(n as u64, Ordering::Relaxed);
                    idle.as_mut().reset(tokio::time::Instant::now() + RELAY_IDLE);
                }
                Err(e) => return Err(e),
            },
            () = &mut idle => return Ok(()),
            () = &mut lifetime => return Ok(()),
        }
    }
}

/// What is still to come of what the workload sends to one destination. A
/// tunnel has no end. A plain request has one: the next request on the
/// connection carries the credential of the proxy, and may be for another
/// destination.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Body {
    Tunnel,
    /// This many bytes.
    Length(u64),
    // The rest are places in a chunked body; the number is the size of the
    // chunk.
    Size(Option<u64>),
    Extension(u64),
    SizeEnd(u64),
    Data(u64),
    DataEnd,
    DataEndLf,
    LastEnd,
    LastEndLf,
}

impl Body {
    /// The body that the fields of a request announce. Refused is whatever a
    /// server could read in another way.
    fn announced(fields: &[(&str, &str)], version: &str) -> Result<Self, ()> {
        let all = |name: &str| {
            let fields = fields.iter().filter(|(n, _)| n.eq_ignore_ascii_case(name));
            fields.map(|(_, value)| *value).collect::<Vec<_>>()
        };
        match (&all("transfer-encoding")[..], &all("content-length")[..]) {
            ([], []) => Ok(Self::Length(0)),
            ([], [length]) if length.bytes().all(|b| b.is_ascii_digit()) => {
                length.parse().map(Self::Length).map_err(|_| ())
            }
            ([coding], []) if coding.eq_ignore_ascii_case("chunked") && version == "HTTP/1.1" => {
                Ok(Self::Size(None))
            }
            _ => Err(()),
        }
    }

    /// The bytes at the start of `next` that belong to it. A chunked body with
    /// trailer fields is an error, like a malformed one: they would have to be
    /// searched for the credential.
    fn part_of<'a>(&mut self, next: &'a [u8]) -> io::Result<&'a [u8]> {
        let mut at = 0;
        while at < next.len() {
            let rest = (next.len() - at) as u64;
            let byte = next[at];
            let (taken, then) = match (*self, byte) {
                (Self::Tunnel, _) => return Ok(next),
                (Self::Length(0), _) => break,
                (Self::Length(left), _) => (left.min(rest), Self::Length(left - left.min(rest))),
                (Self::Data(left), _) if left > rest => (rest, Self::Data(left - rest)),
                (Self::Data(left), _) => (left, Self::DataEnd),
                (Self::DataEnd, b'\r') => (1, Self::DataEndLf),
                (Self::DataEndLf, b'\n') => (1, Self::Size(None)),
                (Self::Size(Some(size)), b';') => (1, Self::Extension(size)),
                (Self::Size(Some(size)) | Self::Extension(size), b'\r') => (1, Self::SizeEnd(size)),
                (Self::Extension(_), b'\t' | b' '..=b'~' | 0x80..) => (1, *self),
                (Self::SizeEnd(0), b'\n') => (1, Self::LastEnd),
                (Self::SizeEnd(size), b'\n') => (1, Self::Data(size)),
                (Self::LastEnd, b'\r') => (1, Self::LastEndLf),
                (Self::LastEndLf, b'\n') => (1, Self::Length(0)),
                (Self::Size(size), _) => {
                    let digit = char::from(byte).to_digit(16).map(u64::from);
                    let size = size.unwrap_or(0).checked_mul(16).zip(digit);
                    let size = size.ok_or(io::ErrorKind::InvalidData)?;
                    (1, Self::Size(Some(size.0 + size.1)))
                }
                _ => return Err(io::ErrorKind::InvalidData.into()),
            };
            at += taken as usize;
            *self = then;
        }
        Ok(&next[..at])
    }
}

/// What [`read_head`] made of the connection's opening bytes.
enum HeadRead {
    /// `(head, early)` — a complete request head within the byte cap;
    /// `early` is whatever the client already pipelined past it.
    Complete(Vec<u8>, Vec<u8>),
    /// The cap was reached without a terminator — the caller can
    /// still answer 431 before closing.
    Oversize,
    /// EOF, handshake timeout, or a protocol break — the caller
    /// closes without answering.
    Closed,
}

/// Read the request head (`…\r\n\r\n`) within the byte cap and
/// handshake timeout. A [`HeadRead::Complete`] head's `early` bytes
/// are whatever the client already pipelined past the head (e.g. a
/// TLS ClientHello in the same flight) and must be relayed once the
/// tunnel opens. `Oversize` is reported separately from `Closed` so
/// the caller can still answer 431 instead of just dropping the
/// connection.
async fn read_head(stream: &mut TcpStream) -> io::Result<HeadRead> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
    loop {
        if let Some(pos) = find_head_end(&buf) {
            let rest = buf.split_off(pos);
            buf.shrink_to_fit();
            return Ok(HeadRead::Complete(buf, rest));
        }
        if buf.len() >= MAX_HEAD_BYTES {
            return Ok(HeadRead::Oversize);
        }
        // Read only up to the remaining cap — a head cannot exceed
        // MAX_HEAD_BYTES, so the buffer never grows past it and a
        // terminator can only complete inside the limit (the
        // oversize check above then fires on the next pass).
        let want = (MAX_HEAD_BYTES - buf.len()).min(chunk.len());
        let read = tokio::time::timeout_at(deadline, stream.read(&mut chunk[..want])).await;
        match read {
            Ok(Ok(0)) => return Ok(HeadRead::Closed),
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            Ok(Err(e)) => return Err(e),
            Err(_) => return Ok(HeadRead::Closed), // handshake timeout
        }
    }
}

/// Position just past `\r\n\r\n`, if present.
fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

/// `METHOD SP TARGET SP HTTP/x.y` → (method, target).
fn parse_request_line(head: &[u8]) -> Option<(&str, &str)> {
    let line_end = head.windows(2).position(|w| w == b"\r\n")?;
    let line = std::str::from_utf8(&head[..line_end]).ok()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    Some((method, target))
}

/// Whether the head carries `Proxy-Authorization:` with the expected
/// credential, which is exact.
fn head_has_auth(head: &[u8], expected: &str) -> bool {
    head_field(head, "proxy-authorization") == Some(expected)
}

/// The first value of a header, whose name may be in any case.
fn head_field<'a>(head: &'a [u8], wanted: &str) -> Option<&'a str> {
    std::str::from_utf8(head)
        .ok()?
        .split("\r\n")
        .skip(1)
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case(wanted))
        .map(|(_, value)| value.trim())
}

/// A client that asked for no answer learns of a refusal by a reset. It is a
/// program that takes the connection for one to the destination itself, and
/// would read an answer as coming from there
/// (`library/dialer.rs`).
async fn refuse(inbound: &mut TcpStream, silent: bool, status: &[u8]) {
    if silent {
        let _ = inbound.set_zero_linger();
    } else {
        let _ = inbound.write_all(status).await;
    }
}

/// `CONNECT` authority → host kind + port. Accepts `host:port`,
/// `[v6]:port`, and bare-v6 spellings where the last colon splits a
/// port off a valid literal (`::1:443` — non-standard but
/// unambiguous). Rejects missing ports, port 0, userinfo, empty
/// authorities, bracketed non-literals, and host remnants that keep a
/// colon after the port split (`2001:db8::1` is a bare-v6 address
/// missing its port, never a DNS name).
fn parse_connect_target(target: &str) -> Result<(ConnectHost, u16), ()> {
    let target = target.trim();
    if target.is_empty() || target.contains('@') {
        return Err(());
    }
    let (host, port_s) = if let Some(rest) = target.strip_prefix('[') {
        let (v6, tail) = rest.split_once(']').ok_or(())?;
        let port = tail.strip_prefix(':').ok_or(())?;
        (format!("[{v6}]"), port)
    } else {
        let (h, p) = target.rsplit_once(':').ok_or(())?;
        (h.to_string(), p)
    };
    let port: u16 = port_s.parse().map_err(|_| ())?;
    if port == 0 {
        return Err(());
    }
    let literal = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host.as_str());
    if let Ok(ip) = literal.parse::<IpAddr>() {
        return Ok((ConnectHost::Ip(ip), port));
    }
    // Only a DNS name can follow — a bracketed spelling that wasn't a
    // literal, or a remnant still carrying a colon (a bare v6 that
    // didn't split off a port), is malformed rather than resolvable.
    if host.is_empty() || host.starts_with('[') || host.contains(':') {
        return Err(());
    }
    Ok((ConnectHost::Name(host), port))
}

/// `http://authority/path` → (authority, the rest), for any other target
/// `None`.
fn http_url(target: &str) -> Option<(&str, &str)> {
    const SCHEME: &str = "http://";
    let scheme = target.get(..SCHEME.len())?;
    if !scheme.eq_ignore_ascii_case(SCHEME) {
        return None;
    }
    let rest = &target[SCHEME.len()..];
    Some(rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len())))
}

/// The authority of an `http://` URL: as for `CONNECT`, but port 80 may be
/// left out.
fn parse_http_authority(authority: &str) -> Result<(ConnectHost, u16), ()> {
    let has_port = match authority.strip_prefix('[') {
        Some(rest) => !rest.ends_with(']'),
        None => authority.contains(':'),
    };
    if has_port {
        parse_connect_target(authority)
    } else {
        parse_connect_target(&format!("{authority}:80"))
    }
}

/// The head of a request to the proxy as the destination's server gets it:
/// the URL without its authority, which becomes `Host`, and without what
/// concerns only the connection to the proxy, its credential above all. The
/// server is asked to close after its answer, because nothing more is passed
/// on to it than this request, which ends with the [`Body`].
fn origin_request(head: &[u8], authority: &str, path: &str) -> Result<(Vec<u8>, Body), ()> {
    let text = std::str::from_utf8(head).map_err(|_| ())?;
    let mut lines = text.strip_suffix("\r\n\r\n").ok_or(())?.split("\r\n");
    let mut first = lines.next().ok_or(())?.split_whitespace();
    let (method, version) = (first.next().ok_or(())?, first.nth(1).ok_or(())?);
    if path.contains('#') || first.next().is_some() {
        return Err(());
    }
    let fields = lines
        .map(|line| {
            let (name, value) = line.split_once(':').ok_or(())?;
            // Some servers take a bare CR or LF for the end of a line, and a
            // line that begins with a blank for more of the one before.
            let odd = |c: char| c.is_whitespace() || c.is_control();
            if name.is_empty() || name.contains(odd) || value.contains(['\r', '\n', '\0']) {
                return Err(());
            }
            Ok((name, value.trim()))
        })
        .collect::<Result<Vec<_>, ()>>()?;
    let body = Body::announced(&fields, version)?;
    let is = |name: &str, other: &str| name.eq_ignore_ascii_case(other);
    let for_proxy = |name: &str| {
        const ALWAYS: [&str; 6] = [
            "host",
            "connection",
            "keep-alive",
            "proxy-connection",
            "proxy-authorization",
            "upgrade",
        ];
        ALWAYS.iter().any(|other| is(name, other))
            || fields
                .iter()
                .filter(|(field, _)| is(field, "connection"))
                .flat_map(|(_, value)| value.split(','))
                // What says how long the body is always goes along.
                .any(|named| {
                    is(name, named.trim())
                        && !is(name, "content-length")
                        && !is(name, "transfer-encoding")
                })
    };
    let slash = if path.starts_with('/') { "" } else { "/" };
    let mut request = format!("{method} {slash}{path} {version}\r\nHost: {authority}\r\n");
    for (name, value) in &fields {
        if !for_proxy(name) {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    request.push_str("Connection: close\r\n\r\n");
    Ok((request.into_bytes(), body))
}

/// Resolve an allowed name through the host resolver (the proxy runs
/// outside the sandbox) into the deduplicated IP set the dial will
/// try, keeping the resolver's preference order (RFC 6724 — sorting
/// would make IPv4 win over a preferred v6). `None` = resolution
/// failed or timed out.
///
/// The query names the *absolute* form of the canonical name —
/// canonicalization strips the root dot, and a relative query would
/// let the resolver's search list expand a name the policy never
/// judged (`CONNECT payments` resolving `payments.corp.example` under
/// a `deny host="*.corp.example"` the judged name never matched). A
/// canonical name that folded to an IP literal (a WHATWG number like
/// `2130706433` the authority grammar read as a name) resolves to
/// itself — no query at all.
async fn resolve_name(name: &str, port: u16) -> Option<Vec<IpAddr>> {
    if let Ok(ip) = name.parse::<IpAddr>() {
        return Some(vec![ip]);
    }
    let absolute = format!("{name}.");
    let fut = tokio::net::lookup_host((absolute.as_str(), port));
    let addrs = tokio::time::timeout(RESOLVE_TIMEOUT, fut)
        .await
        .ok()?
        .ok()?;
    let mut seen = std::collections::HashSet::new();
    let ips: Vec<IpAddr> = addrs
        .map(|sa| sa.ip())
        .filter(|ip| seen.insert(*ip))
        .collect();
    Some(ips)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::warden::connect_proxy::{
        PROXY_USER, base64_encode, expected_auth, is_protected_dest,
    };

    // ---------------------------------------------------------------
    // parse_connect_target — the CONNECT authority grammar
    // ---------------------------------------------------------------

    fn target(s: &str) -> Result<(ConnectHost, u16), ()> {
        parse_connect_target(s)
    }

    #[test]
    fn target_name_port() {
        let (host, port) = target("api.example.com:443").unwrap();
        assert!(matches!(host, ConnectHost::Name(ref n) if n == "api.example.com"));
        assert_eq!(port, 443);
    }

    #[test]
    fn target_ipv4_literal() {
        let (host, port) = target("192.0.2.10:8080").unwrap();
        assert!(matches!(host, ConnectHost::Ip(IpAddr::V4(v4)) if v4.octets() == [192, 0, 2, 10]));
        assert_eq!(port, 8080);
    }

    #[test]
    fn target_bracketed_ipv6() {
        let (host, port) = target("[2001:db8::1]:443").unwrap();
        assert!(matches!(host, ConnectHost::Ip(IpAddr::V6(_))));
        assert_eq!(port, 443);
    }

    #[test]
    fn target_bare_ipv6_splits_last_colon() {
        // Non-standard but unambiguous: the last colon splits the port.
        let (host, port) = target("::1:8443").unwrap();
        assert!(matches!(host, ConnectHost::Ip(ip) if ip.is_loopback()));
        assert_eq!(port, 8443);
    }

    #[test]
    fn target_rejects_missing_port() {
        assert!(target("example.com").is_err());
        assert!(target("example.com:").is_err());
        assert!(target("[::1]").is_err());
    }

    #[test]
    fn target_rejects_port_zero_and_bad_ports() {
        assert!(target("example.com:0").is_err());
        assert!(target("example.com:notaport").is_err());
        assert!(target("example.com:65536").is_err());
    }

    #[test]
    fn target_rejects_userinfo_and_empty() {
        assert!(target("user@example.com:443").is_err());
        assert!(target("").is_err());
        assert!(target("  ").is_err());
        assert!(target(":443").is_err());
    }

    #[test]
    fn target_rejects_colon_remnants_and_bracketed_non_literals() {
        // After the port split, a host still carrying a colon is a
        // bare-v6 fragment (or mangle), never a DNS name — and a
        // bracketed authority that isn't a literal is malformed.
        assert!(target("2001:db8::1").is_err());
        assert!(target("::1").is_err());
        assert!(target("foo:bar:443").is_err());
        assert!(target("example.com:443:extra").is_err());
        assert!(target("[not-an-ip]:443").is_err());
        assert!(target("[]:443").is_err());
    }

    // ---------------------------------------------------------------
    // parse_request_line / find_head_end / head_has_auth
    // ---------------------------------------------------------------

    #[test]
    fn request_line_parses_connect() {
        let head = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let (m, t) = parse_request_line(head).unwrap();
        assert_eq!(m, "CONNECT");
        assert_eq!(t, "example.com:443");
    }

    #[test]
    fn only_an_http_url_is_taken_apart() {
        for (target, parts) in [
            ("http://a.test/x?y", Some(("a.test", "/x?y"))),
            ("HTTP://a.test:8080", Some(("a.test:8080", ""))),
            ("http://a.test?y", Some(("a.test", "?y"))),
            ("http://[::1]/", Some(("[::1]", "/"))),
            ("https://a.test/", None),
            ("/x", None),
            ("a.test:80", None),
            ("http:/é", None),
        ] {
            assert_eq!(http_url(target), parts, "{target}");
        }
        for (authority, port) in [
            ("a.test", 80),
            ("a.test:8080", 8080),
            ("192.0.2.1", 80),
            ("[2001:db8::1]", 80),
            ("[2001:db8::1]:81", 81),
        ] {
            assert_eq!(parse_http_authority(authority).unwrap().1, port);
        }
        for wrong in ["", "u@a.test", "a.test:", "a.test:0", "[a.test]", "[::1"] {
            assert!(parse_http_authority(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn a_request_goes_on_without_what_is_for_the_proxy() {
        let origin = |head: &str, path: &str| {
            origin_request(head.as_bytes(), "a.test", path)
                .map(|(request, _)| String::from_utf8(request).unwrap())
        };
        let head = "POST http://a.test/x HTTP/1.1\r\nHOST: other.test\r\n\
                    Proxy-Authorization: Basic c2VjcmV0\r\nproxy-connection: keep-alive\r\n\
                    Connection: keep-alive, X-Hop, Content-Length\r\nx-hop: 1\r\n\
                    Accept:*/*\r\nContent-Length: 2\r\n\r\n";
        assert_eq!(
            origin(head, "/x").unwrap(),
            "POST /x HTTP/1.1\r\nHost: a.test\r\nAccept: */*\r\n\
             Content-Length: 2\r\nConnection: close\r\n\r\n"
        );
        let bare = "GET http://a.test?y HTTP/1.0\r\n\r\n";
        assert!(origin(bare, "?y").unwrap().starts_with("GET /?y HTTP/1.0"));
        assert!(origin(bare, "/#y").is_err());
        for line in [
            "X: a\nProxy-Authorization: Basic c2VjcmV0",
            "X: a\r\n folded: b",
            "X : a",
            ": a",
            "no colon",
        ] {
            let head = format!("GET http://a.test/ HTTP/1.1\r\n{line}\r\n\r\n");
            assert!(origin(&head, "/").is_err(), "{line:?}");
        }
    }

    #[test]
    fn only_an_unambiguous_body_is_announced() {
        let announced = |fields: &[(&str, &str)]| Body::announced(fields, "HTTP/1.1");
        let chunked = ("Transfer-Encoding", "Chunked");
        assert_eq!(announced(&[("Accept", "*/*")]), Ok(Body::Length(0)));
        assert_eq!(announced(&[("content-length", "12")]), Ok(Body::Length(12)));
        assert_eq!(announced(&[chunked]), Ok(Body::Size(None)));
        assert!(Body::announced(&[chunked], "HTTP/1.0").is_err());
        for fields in [
            &[chunked, ("Content-Length", "4")][..],
            &[chunked, chunked],
            &[("Transfer-Encoding", "gzip, chunked")],
            &[("Transfer-Encoding", "")],
            &[("Content-Length", "4"), ("Content-Length", "5")],
            &[("Content-Length", "4, 4")],
            &[("Content-Length", "+4")],
            &[("Content-Length", "")],
            &[("Content-Length", "18446744073709551616")],
        ] {
            assert!(announced(fields).is_err(), "{fields:?}");
        }
    }

    /// Wherever the bytes are divided, the same ones belong to the body.
    #[test]
    fn a_body_ends_where_it_says() {
        let chunked = Body::Size(None);
        for (body, own) in [
            (Body::Length(0), ""),
            (Body::Length(4), "body"),
            (chunked, "0\r\n\r\n"),
            (
                chunked,
                "4\r\nbody\r\n00A;x=\"y\"\r\n0\r\n\r\n01234\r\n000;z\r\n\r\n",
            ),
        ] {
            let sent = format!("{own}GET / HTTP/1.1\r\n\r\n");
            for size in 1..=sent.len() {
                let mut body = body;
                let parts = sent.as_bytes().chunks(size);
                let parts: Vec<_> = parts.flat_map(|p| body.part_of(p).unwrap()).collect();
                assert_eq!(parts.len(), own.len(), "{own:?} by {size}");
                assert_eq!(body, Body::Length(0));
            }
        }
        for wrong in [
            "\r\n",
            ";x\r\n",
            "g\r\n",
            "4 \r\n",
            "4\nbody",
            "4\r\nbodyX",
            "4;x\ny",
            "0\r\nProxy-Authorization: Basic c2VjcmV0\r\n\r\n",
            "10000000000000000\r\n",
        ] {
            let mut body = chunked;
            assert!(body.part_of(wrong.as_bytes()).is_err(), "{wrong:?}");
        }
        let any = b"\x16\x03 anything\r\n\r\nGET";
        assert_eq!(Body::Tunnel.part_of(any).unwrap(), any);
    }

    #[test]
    fn request_line_rejects_malformed() {
        assert!(parse_request_line(b"CONNECT example.com\r\n\r\n").is_none());
        assert!(parse_request_line(b"CONNECT x:1 NOTHTTP\r\n\r\n").is_none());
        assert!(parse_request_line(b"garbage\r\n\r\n").is_none());
    }

    #[test]
    fn head_end_detection() {
        assert_eq!(find_head_end(b"A\r\n\r\n"), Some(5));
        assert_eq!(find_head_end(b"no end"), None);
        assert_eq!(find_head_end(b"X\r\n\r\nrest"), Some(5));
    }

    #[test]
    fn auth_header_matches_case_insensitive_name() {
        let expected = expected_auth("deadbeef");
        let head = format!("CONNECT x:1 HTTP/1.1\r\nPrOxY-AuThOrIzAtIoN: {expected}\r\n\r\n");
        assert!(head_has_auth(head.as_bytes(), &expected));
        let wrong = head.replace(&expected, "Basic Zm9v");
        assert!(!head_has_auth(wrong.as_bytes(), &expected));
        let missing = "CONNECT x:1 HTTP/1.1\r\nHost: x\r\n\r\n";
        assert!(!head_has_auth(missing.as_bytes(), &expected));
    }

    #[test]
    fn expected_auth_is_basic_user_token() {
        // base64("mcpwrit:t0ken") — fixed vector, computed independently.
        assert_eq!(base64_encode(b"mcpwrit:t0ken"), "bWNwd3JpdDp0MGtlbg==");
        assert_eq!(
            expected_auth("t0ken"),
            format!(
                "Basic {}",
                base64_encode(format!("{PROXY_USER}:t0ken").as_bytes())
            )
        );
    }

    // ---------------------------------------------------------------
    // is_protected_dest — the SSRF guard
    // ---------------------------------------------------------------

    #[test]
    fn protected_destinations_cover_loopback_linklocal_multicast() {
        for ip in [
            "127.0.0.1",
            "127.90.1.2",
            "0.0.0.0",
            "169.254.1.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "ff02::1",
            "fe80::1",
            // v4-mapped v6 spellings — they dial the mapped v4 address,
            // so they must be judged as that v4 address.
            "::ffff:127.0.0.1",
            "::ffff:7f00:1",
            "::ffff:0.0.0.0",
            "::ffff:169.254.1.1",
            "::ffff:224.0.0.1",
            // NAT64 well-known prefix — the embedded v4 is what the
            // dial actually reaches through the translator.
            "64:ff9b::127.0.0.1",
            "64:ff9b::0.0.0.0",
            "64:ff9b::169.254.1.1",
            "64:ff9b::255.255.255.255",
            // 0.0.0.0/8 beyond unspecified — "this network" space some
            // stacks route to local services.
            "0.1.2.3",
            "0.255.0.1",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(is_protected_dest(&ip), "{ip} must be protected");
        }
        for ip in [
            "93.184.216.34",
            "8.8.8.8",
            "2606:4700:4700::1111",
            "192.168.1.1",
            "10.0.0.1",
            // Transition spellings carrying an ordinary public v4 — a
            // real, policy-decidable destination, not a protected one.
            // 6to4/Teredo are judged as the v6 they spell even when the
            // embedded router/client v4 is host-side: the dial reaches
            // the v6, not the embedded address.
            "64:ff9b::8.8.8.8",
            "2002:0808:0808::",
            "2001:0000::f7f7:f7f7",
            "2002:7f00:1::",        // embeds 127.0.0.1 — a router, not the endpoint
            "2002:a9fe:101::",      // embeds 169.254.1.1 — same
            "2001:0000::80ff:fffe", // Teredo XOR → 127.0.0.1 — the client map
            "2001:0000::",          // XOR → 255.255.255.255 — same
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(
                !is_protected_dest(&ip),
                "{ip} is a policy-decidable destination, not protected"
            );
        }
    }

    // ---------------------------------------------------------------
    // evaluate_ip — canonicalization, protected-dest, verdict
    // ---------------------------------------------------------------

    #[test]
    fn only_a_lost_connection_keeps_the_proxy_running() {
        use io::ErrorKind::{ConnectionAborted, ConnectionReset, InvalidInput, PermissionDenied};
        for kind in [ConnectionAborted, ConnectionReset] {
            assert!(connection_is_gone(&kind.into()), "{kind}");
        }
        for kind in [InvalidInput, PermissionDenied] {
            assert!(!connection_is_gone(&kind.into()), "{kind}");
        }
    }

    /// A proxy instance wired for `evaluate_ip` — the listener only
    /// needs to exist, never accept.
    async fn proxy_for_test(outbound: OutboundPolicy) -> ConnectProxy {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let evaluator = crate::warden::IpLayerEvaluator::new_connect_proxy(&outbound).unwrap();
        let grants = Arc::new(DynamicAllowList::new(64));
        let gate = FlowGate::new(
            evaluator,
            grants.clone(),
            crate::audit_log::AuditLogger::to_tracing(),
            uuid::Uuid::now_v7(),
            None,
        );
        ConnectProxy::new(ConnectProxyConfig {
            listeners: vec![listener],
            expected_auth: expected_auth("t0ken"),
            gate,
            grants,
            outbound: Arc::new(outbound),
            this_machine: Vec::new(),
            stats: Arc::new(ProxyStats::default()),
        })
    }

    /// A program that keeps connecting to one address of the proxy does not
    /// shut out what comes to the other.
    #[tokio::test]
    async fn a_busy_listener_does_not_starve_the_other() {
        let mut proxy = proxy_for_test(OutboundPolicy::default()).await;
        let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
        proxy.listeners.push(other);
        let [busy, quiet] = [0, 1].map(|at: usize| proxy.listeners[at].local_addr().unwrap());
        let mut clients = Vec::new();
        for _ in 0..8 {
            clients.push(TcpStream::connect(busy).await.unwrap());
        }
        clients.push(TcpStream::connect(quiet).await.unwrap());
        for _ in 0..4 {
            // The first stays busy.
            clients.push(TcpStream::connect(busy).await.unwrap());
            if proxy.accept().await.unwrap().local_addr().unwrap() == quiet {
                return;
            }
        }
        panic!("only the busy listener was served");
    }

    #[tokio::test]
    async fn evaluate_ip_refuses_mapped_v6_loopback() {
        // `[::ffff:127.0.0.1]` dials 127.0.0.1 — it must hit the
        // protected-destination guard exactly like the v4 spelling,
        // even under an allow-everything policy.
        let mut outbound = OutboundPolicy {
            deny_all_others: false,
            ..OutboundPolicy::default()
        };
        outbound.allowed = vec!["*".to_string()];
        let proxy = proxy_for_test(outbound).await;
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert!(
            proxy.evaluate_ip(mapped, 443, true).await.is_none(),
            "a v4-mapped v6 loopback must be refused"
        );
        assert_eq!(proxy.stats.denied_protected.load(Ordering::Relaxed), 1);
        // The v4 spelling refuses identically.
        let v4: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(proxy.evaluate_ip(v4, 443, true).await.is_none());
        assert_eq!(proxy.stats.denied_protected.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn evaluate_ip_judges_mapped_v6_by_ipv4_rules() {
        // A mapped v6 spelling of an allowed CIDR's member matches the
        // IPv4 rule — canonical form reaches both the guard and the
        // verdict.
        let outbound = OutboundPolicy {
            allowed_cidrs: vec!["192.0.2.0/24".to_string()],
            ..OutboundPolicy::default()
        };
        let proxy = proxy_for_test(outbound).await;
        let mapped: IpAddr = "::ffff:192.0.2.10".parse().unwrap();
        let cand = proxy
            .evaluate_ip(mapped, 443, true)
            .await
            .expect("a mapped v6 literal must be judged against the IPv4 rules it maps to");
        assert_eq!(cand.ip, "192.0.2.10".parse::<IpAddr>().unwrap());
        // And a mapped literal outside the allowed CIDRs is denied —
        // under the canonicalized address, not the v6 spelling.
        let outside: IpAddr = "::ffff:192.0.3.10".parse().unwrap();
        assert!(proxy.evaluate_ip(outside, 443, true).await.is_none());
        assert_eq!(proxy.stats.denied_ip.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn evaluate_ip_judges_transition_spellings_by_the_embedded_v4() {
        // `CONNECT [64:ff9b::203.0.113.5]` reaches 203.0.113.5 through
        // the translator — a `deny cidr=` on the v4 endpoint must
        // refuse it. A `deny` written on the *spelling* itself
        // (`64:ff9b::/96`) binds the same way.
        let denied = OutboundPolicy {
            denied_cidrs: vec!["203.0.113.0/24".to_string()],
            deny_all_others: false,
            ..OutboundPolicy::default()
        };
        let proxy = proxy_for_test(denied).await;
        assert!(
            proxy
                .evaluate_ip("64:ff9b::cb00:7105".parse().unwrap(), 443, true)
                .await
                .is_none(),
            "a NAT64 spelling of a denied v4 must be refused"
        );
        assert_eq!(proxy.stats.denied_ip.load(Ordering::Relaxed), 1);

        let denied = OutboundPolicy {
            denied_cidrs: vec!["64:ff9b::/96".to_string()],
            deny_all_others: false,
            ..OutboundPolicy::default()
        };
        let proxy = proxy_for_test(denied).await;
        assert!(
            proxy
                .evaluate_ip("64:ff9b::808:808".parse().unwrap(), 443, true)
                .await
                .is_none(),
            "a deny written on the translation spelling must still bind"
        );

        let allowed = OutboundPolicy {
            allowed_cidrs: vec!["8.8.8.0/24".to_string()],
            deny_all_others: true,
            ..OutboundPolicy::default()
        };
        let proxy = proxy_for_test(allowed).await;
        let cand = proxy
            .evaluate_ip("64:ff9b::808:808".parse().unwrap(), 443, true)
            .await
            .expect("a NAT64 spelling of an allowed v4 must be allowed");
        // The candidate dials — and the audit records — the endpoint,
        // not the spelling that named it.
        assert_eq!(cand.ip, "8.8.8.8".parse::<IpAddr>().unwrap());
    }

    #[tokio::test]
    async fn evaluate_ip_judges_6to4_teredo_as_the_v6_they_dial() {
        // 6to4/Teredo embed a router's or client's v4 — never the TCP
        // endpoint — so a v4 `allow` must not carry the spelling and
        // the dial target is the v6 as written.
        let allowed = OutboundPolicy {
            allowed_cidrs: vec!["8.8.8.0/24".to_string()],
            deny_all_others: true,
            ..OutboundPolicy::default()
        };
        let proxy = proxy_for_test(allowed).await;
        for spelled in [
            "2002:0808:0808::",     // 6to4 of 8.8.8.8 — the site router
            "2001:0000::f7f7:f7f7", // Teredo XOR → 8.8.8.8 — client map
        ] {
            assert!(
                proxy
                    .evaluate_ip(spelled.parse().unwrap(), 443, true)
                    .await
                    .is_none(),
                "{spelled} must not match the v4 allow — it dials the v6 it spells"
            );
        }
        assert_eq!(proxy.stats.denied_ip.load(Ordering::Relaxed), 2);

        // And a v6 `allow`/`deny` on the spelling's own space applies —
        // here an open posture lets a 6to4 through as the v6 it is,
        // and the candidate's dial target is that v6.
        let open = OutboundPolicy {
            deny_all_others: false,
            ..OutboundPolicy::default()
        };
        let proxy = proxy_for_test(open).await;
        let cand = proxy
            .evaluate_ip("2002:0808:0808::".parse().unwrap(), 443, true)
            .await
            .expect("an open posture allows the v6 destination");
        assert_eq!(cand.ip, "2002:0808:0808::".parse::<IpAddr>().unwrap());
    }

    // ---------------------------------------------------------------
    // resolve_name — literal fast path, absolute query
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn resolve_name_ip_literals_resolve_to_themselves() {
        // A canonical name that folded to an IP literal — the WHATWG
        // number `2130706433` canonicalizes to `127.0.0.1` — never
        // reaches the resolver: it resolves to the literal itself so
        // the IP layer judges it like the dotted spelling.
        for literal in ["127.0.0.1", "192.0.2.9", "::1", "2001:db8::5"] {
            let ip: IpAddr = literal.parse().unwrap();
            assert_eq!(resolve_name(literal, 443).await, Some(vec![ip]));
        }
    }

    // The absolute-query half of `resolve_name` (`{name}.` so the
    // resolver's search list cannot expand a different name than the
    // policy judged) is not unit-observable without a resolver —
    // `macos_proxy_e2e` exercises it through real CONNECTs (allowed
    // names still resolve; `.invalid` still fails).

    // ---------------------------------------------------------------
    // read_head — cap, split, and early bytes
    // ---------------------------------------------------------------

    async fn write_then_shutdown(stream: &mut TcpStream, bytes: &[u8]) {
        stream.write_all(bytes).await.unwrap();
        stream.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn read_head_splits_pipelined_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let client = tokio::spawn(async move {
            let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            write_then_shutdown(&mut c, b"CONNECT x:1 HTTP/1.1\r\n\r\nEARLYBYTES").await;
        });
        let (mut server, _) = listener.accept().await.unwrap();
        let (head, early) = match read_head(&mut server).await.unwrap() {
            HeadRead::Complete(h, e) => (h, e),
            _ => panic!("expected a complete head"),
        };
        assert!(head.ends_with(b"\r\n\r\n"));
        assert_eq!(early, b"EARLYBYTES");
        client.await.unwrap();
    }

    #[tokio::test]
    async fn read_head_rejects_oversize() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let client = tokio::spawn(async move {
            let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let big = vec![b'x'; MAX_HEAD_BYTES + 16];
            write_then_shutdown(&mut c, &big).await;
        });
        let (mut server, _) = listener.accept().await.unwrap();
        assert!(matches!(
            read_head(&mut server).await.unwrap(),
            HeadRead::Oversize
        ));
        client.await.unwrap();
    }

    #[tokio::test]
    async fn read_head_enforces_the_cap_on_a_terminated_head() {
        // A head longer than MAX_HEAD_BYTES is refused even when its
        // terminator arrived — the read is capped so `\r\n\r\n` can
        // never complete past the limit. A head of exactly
        // MAX_HEAD_BYTES (terminator included) is still accepted.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let client = tokio::spawn(async move {
            let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            // 8190 bytes of head + terminator = 8194 > the cap.
            let mut over = vec![b'x'; MAX_HEAD_BYTES - 2];
            over.extend_from_slice(b"\r\n\r\n");
            write_then_shutdown(&mut c, &over).await;
        });
        let (mut server, _) = listener.accept().await.unwrap();
        assert!(matches!(
            read_head(&mut server).await.unwrap(),
            HeadRead::Oversize
        ));
        client.await.unwrap();

        let client = tokio::spawn(async move {
            let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            // 8188 bytes of head + terminator = exactly the cap.
            let mut at_cap = vec![b'x'; MAX_HEAD_BYTES - 4];
            at_cap.extend_from_slice(b"\r\n\r\n");
            write_then_shutdown(&mut c, &at_cap).await;
        });
        let (mut server, _) = listener.accept().await.unwrap();
        let head = match read_head(&mut server).await.unwrap() {
            HeadRead::Complete(h, _) => h,
            _ => panic!("a head of exactly MAX_HEAD_BYTES is valid"),
        };
        assert_eq!(head.len(), MAX_HEAD_BYTES);
        client.await.unwrap();
    }
}

//! Supervisor loop — poll the listener, inspect → revalidate →
//! evaluate → respond to each `connect` notification. Allowed
//! connects are emulated on a per-notification worker thread (the
//! blocking `connect(2)` must not stall the single loop); the
//! completion lands back on the loop through a channel + eventfd,
//! where the audit record, ID revalidation, and response stay
//! single-threaded.

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::unix::io::{AsRawFd, FromRawFd};

use crate::audit_log::{
    Action, AuditEvent, AuditLogger, EventType, Outcome, PolicyAuditContext, Severity,
};

use super::filter::CONNECT_NR;
use super::grants::{GrantSource, Grants};
use super::inspect::{
    SockDomain, SockProto, SockTarget, inspect_sockaddr, socket_domain, socket_proto,
    unix_sockaddr_is_abstract, unix_sockaddr_is_pathname,
};
use super::notif::{
    emulate_connect, notif_resp_continue, notif_resp_error, notif_resp_result, notify_id_valid,
    notify_recv, notify_send, pin_child_fd,
};
use crate::warden::ip_eval::{IpLayerEvaluator, IpVerdict};

/// Grant lookup for one supervised flow. Grants are minted on the
/// endpoint the evaluator judges — in particular a configured NAT64
/// spelling mints only its embedded v4 form — so the lookup must use
/// that same canonical endpoint while `evaluate` still sees the written
/// spelling for deny matching and audit.
pub(super) fn flow_grant_view(
    evaluator: &IpLayerEvaluator,
    grants: &mut Grants,
    dest: std::net::IpAddr,
    proto: crate::policy::EgressProto,
    port: u16,
) -> (Vec<String>, bool) {
    let endpoint = evaluator.judged_endpoint(dest);
    grants.view(&endpoint, proto, port)
}

/// What the supervisor needs: the policy projection, the grant source,
/// the audit sink and correlation context.
pub struct SupervisorConfig {
    pub evaluator: IpLayerEvaluator,
    pub grants: GrantSource,
    pub logger: AuditLogger,
    pub launch_id: uuid::Uuid,
    pub policy_context: Option<PolicyAuditContext>,
    /// Whether the child's sandbox leaves abstract `AF_UNIX` connects
    /// unscoped (see `abstract_unix_unscoped`).
    pub abstract_unix_allowed: bool,
}

/// True when the native Landlock ruleset waives abstract-socket scoping
/// for this policy: `allow unix="*"` under a deny-all posture. The
/// supervisor is outside the child's Landlock domain, so it applies the
/// same condition before connecting on the child's behalf.
pub fn abstract_unix_unscoped(outbound: &crate::policy::OutboundPolicy) -> bool {
    outbound.deny_all_others && outbound.unix_allows().iter().any(|u| u == "*")
}

/// Counters the report's capability block carries — what the
/// supervisor observably did, not a claim about every syscall.
#[derive(Debug, Default, Clone)]
pub struct SupervisorStats {
    /// Notifications received.
    pub notifications: u64,
    /// `connect` allowed by policy → emulated on the pinned socket
    /// object (never `CONTINUE` — see [`LIMITATIONS`](super::LIMITATIONS)).
    /// Includes emulations whose kernel-side `connect` returned an
    /// errno — the verdict was allow either way.
    pub emulated: u64,
    /// Allowed by policy but denied anyway because the supervisor
    /// could not obtain the child's socket fd (`pidfd_getfd`
    /// `EPERM`, etc.) — fail closed.
    pub emulation_denied: u64,
    /// Notifications for a syscall other than `connect`, continued
    /// defensively. No `connect` is ever continued.
    pub continued: u64,
    /// `connect` denied → `EACCES` sent after the audit record.
    pub denied: u64,
    /// Non-INET-family connects passed through after the socket's
    /// immutable `SO_DOMAIN` proved it is not INET — emulated on the
    /// pinned object like an allowed INET connect, never `CONTINUE`d:
    /// a resume would re-resolve the child's fd number, which a
    /// sibling could have swapped for an INET socket.
    pub noninet_skipped: u64,
    /// Non-INET-sockaddr connects refused because the fd's real domain
    /// was INET/INET6 or unverifiable — a `CONTINUE` would re-read a
    /// child-mutable buffer that may already name a denied destination —
    /// or because emulating the `AF_UNIX` address would escape the
    /// child's own sandbox (a pathname, or a scoped abstract name).
    pub noninet_denied: u64,
    /// Notifications answered with a deny because the destination
    /// could not be read or decoded (fail closed).
    pub unreadable_denied: u64,
    /// Notifications whose task died before/while answering
    /// (ID_VALID failed, or SEND raced the death) — benign.
    pub expired: u64,
    /// Denial emitted because the fail-closed audit sink was dead
    /// (an allow verdict flipped to deny).
    pub audit_unavailable_denied: u64,
    /// SEND failures other than the dead-notification race.
    pub send_errors: u64,
    /// Denied-connect audit records whose commit failed.
    pub audit_errors: u64,
}

/// Why the supervisor loop exited.
#[derive(Debug)]
pub enum SupervisorExit {
    /// The stop fd was signalled (command-initiated shutdown).
    Shutdown,
    /// The listener/loop failed — monitoring is gone. The kernel makes
    /// pending + future connects fail (`ENOSYS`), and the command kills
    /// the supervised child — fail closed.
    Lost(String),
}

/// The supervisor's exit record: reason plus the counters it reached.
pub struct SupervisorEnd {
    pub reason: SupervisorExit,
    pub stats: SupervisorStats,
}

/// A running supervisor — the blocking notification loop on a
/// `spawn_blocking` task plus the eventfd the stop side writes.
pub struct Supervisor {
    task: tokio::task::JoinHandle<SupervisorEnd>,
    stop: File,
}

/// Worker → loop completion for one emulated connect.
enum EmuOutcome {
    /// `connect(2)` ran on the pinned socket object — the kernel's
    /// result (0 or a connect errno).
    Connected { id: u64, errno: i32 },
    /// The emulation could not run at all (the pinned fd's flags could
    /// not be read) — the raw errno the worker hit (`None` = a non-os
    /// error). The pin itself cannot be the failure: it is secured at
    /// notification time, before the verdict.
    Failed { id: u64, errno: Option<i32> },
    /// The notification expired before the worker could start the
    /// connect — the kernel already released the parked syscall, so
    /// connecting now would generate network traffic for a task that
    /// is gone. The pin is dropped unconnected.
    Expired { id: u64 },
}

/// Hard bound on concurrent emulation workers — one OS thread and one
/// dup'd fd each. A workload that fires allowed-looking connects in a
/// burst must not grow the pool unboundedly: admission checks the cap
/// *before* pending state is inserted or a thread spawns, and refusal
/// is the standard fail-closed `emulation_denied` + `EACCES` path.
const MAX_EMU_WORKERS: usize = 32;

/// How long a snapshot-backed `not-allowed` connect may stay parked
/// waiting for a just-minted grant to reach the file. The DNS gate
/// publishes asynchronously (a bounded worker coalesces generations),
/// so the answer can legitimately reach the workload before the
/// snapshot does; denying that first connect on the stale read would
/// break every cold-resolution flow. The window only delays the
/// workload's own denial — the loop keeps serving other notifications
/// — and expiry falls back to the same `not-allowed` denial an
/// unsupported snapshot would have produced.
const GRANT_PUBLICATION_WAIT: std::time::Duration = std::time::Duration::from_millis(500);
/// Re-evaluation cadence while any connect waits on publication. The
/// snapshot reload itself is signature-checked, so a quiet file costs
/// one stat-family open per poll per waiting connect — bounded by
/// [`MAX_DEFERRED_CONNECTS`] and the wait above.
const GRANT_PUBLICATION_POLL: std::time::Duration = std::time::Duration::from_millis(20);
/// Hard bound on parked not-allowed connects — one small struct each.
/// Saturation degrades to the pre-wait behavior (immediate denial)
/// rather than growing memory with the workload's connect rate.
const MAX_DEFERRED_CONNECTS: usize = 32;

/// The notification identity an allow verdict acts on — `id` answers
/// the parked syscall, `pid` feeds the audit record, and `sock` is
/// the socket object pinned at notification time. The object, not the
/// child's fd number, is what emulation connects: a sibling rewriting
/// the fd table entry (`close`/`dup2`) after the pin cannot substitute
/// another socket under an already-made verdict — including across a
/// publication deferral, which is exactly why the pin rides inside
/// this struct instead of being re-acquired at emulation time. `None`
/// means the pin failed; any allow verdict then degrades to the
/// fail-closed `emulation-unavailable` denial. Bundled so the
/// first-pass and deferred paths queue emulations through one
/// signature.
struct NotifTarget {
    id: u64,
    pid: u32,
    sock: Option<std::os::unix::io::OwnedFd>,
}

/// A `not-allowed` connect parked for snapshot publication — the
/// pinned inspection results plus everything the eventual verdict
/// needs. Re-evaluating reuses the same grant view and evaluator as
/// the first pass; only the grant input can change (static rules are
/// launch-fixed), so a deferred connect can never flip into an
/// explicit-rule denial the first pass would already have made.
struct DeferredConnect {
    target: NotifTarget,
    raw: Box<[u8]>,
    fields: String,
    dest: std::net::IpAddr,
    proto: crate::policy::EgressProto,
    port: u16,
    deadline: std::time::Instant,
}

/// The loop-side context for a queued emulation — what the audit
/// record and a fall-back denial need after the worker finishes, plus
/// the worker's handle so shutdown can join every in-flight emulation.
struct PendingEmu {
    pid: u32,
    fields: String,
    basis: String,
    rule: Option<String>,
    /// Worker handle — `Option` so `take_pending` can join it while
    /// still returning the record. Joining the completed worker keeps
    /// teardown deterministic (no detached emulation outlives the
    /// supervisor).
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Supervisor {
    /// Start supervising `listener` — one blocking task per supervised
    /// launch. Must be called from inside the tokio runtime.
    pub fn start(listener: File, cfg: SupervisorConfig) -> io::Result<Self> {
        // Safety: eventfd creates a live fd; EFD_CLOEXEC keeps it out
        // of any exec'd image.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let stop_raw = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
        if stop_raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let stop = unsafe { File::from_raw_fd(stop_raw) };
        let loop_stop = stop.try_clone()?;
        // Worker completions wake the poll loop through this eventfd —
        // EFD_NONBLOCK so draining it can never stall the loop.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let done_raw = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if done_raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let done = unsafe { File::from_raw_fd(done_raw) };
        let (tx, rx) = std::sync::mpsc::channel::<EmuOutcome>();
        let task = tokio::task::spawn_blocking(move || {
            let mut sup = Loop {
                listener,
                stop: loop_stop,
                done,
                tx,
                rx,
                pending: HashMap::new(),
                deferred: HashMap::new(),
                deferred_next_scan: None,
                evaluator: cfg.evaluator,
                grants: Grants::new(cfg.grants),
                logger: cfg.logger,
                launch_id: cfg.launch_id,
                policy_ctx: cfg.policy_context,
                abstract_unix_allowed: cfg.abstract_unix_allowed,
                stats: SupervisorStats::default(),
            };
            sup.run()
        });
        Ok(Self { task, stop })
    }

    /// The supervisor's exit future for `tokio::select!` — resolves the
    /// moment the loop ends for any reason (that's the fail-closed
    /// signal the command must act on while the child lives).
    pub fn exited(&mut self) -> &mut tokio::task::JoinHandle<SupervisorEnd> {
        &mut self.task
    }

    /// Signal the loop to stop and await its exit record.
    pub async fn shutdown(self) -> SupervisorEnd {
        let byte = 1u64.to_ne_bytes();
        // Safety: `stop` is a live eventfd; 8 bytes is the eventfd write.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            libc::write(
                self.stop.as_raw_fd(),
                byte.as_ptr().cast::<std::ffi::c_void>(),
                8,
            )
        };
        match self.task.await {
            Ok(end) => end,
            Err(e) => SupervisorEnd {
                reason: SupervisorExit::Lost(format!("supervisor task join failed: {e}")),
                stats: SupervisorStats::default(),
            },
        }
    }
}

struct Loop {
    listener: File,
    stop: File,
    /// Eventfd a worker writes once per queued result — polled
    /// alongside the listener so completions are picked up promptly
    /// rather than on the 500 ms poll timeout.
    done: File,
    /// Result channel: workers `send` their [`EmuOutcome`], the loop
    /// drains `rx` whenever `done` fires.
    tx: std::sync::mpsc::Sender<EmuOutcome>,
    rx: std::sync::mpsc::Receiver<EmuOutcome>,
    /// Emulations in flight, keyed by notification id — one entry per
    /// spawned worker, consumed when its outcome drains.
    pending: HashMap<u64, PendingEmu>,
    /// Snapshot-backed `not-allowed` connects parked for publication,
    /// keyed by notification id — re-evaluated at the publication poll
    /// cadence until the grant lands or the deadline expires.
    deferred: HashMap<u64, DeferredConnect>,
    /// Earliest instant the next deferred re-evaluation is due. Every
    /// loop pass calls `service_deferred`, but a pass is also driven by
    /// *incoming notifications* — without this gate a workload spraying
    /// connects would turn each one into a full scan (and a snapshot
    /// re-stat per parked entry). The scan itself resets the clock to
    /// the publication cadence: re-reading the file more often than the
    /// producer could possibly publish is wasted work either way.
    /// `None` when the table is empty — the first insertion re-arms it.
    deferred_next_scan: Option<std::time::Instant>,
    evaluator: IpLayerEvaluator,
    grants: Grants,
    logger: AuditLogger,
    launch_id: uuid::Uuid,
    policy_ctx: Option<PolicyAuditContext>,
    stats: SupervisorStats,
    /// See [`SupervisorConfig::abstract_unix_allowed`].
    abstract_unix_allowed: bool,
}

impl Loop {
    fn run(&mut self) -> SupervisorEnd {
        let listener_fd = self.listener.as_raw_fd();
        let stop_fd = self.stop.as_raw_fd();
        let done_fd = self.done.as_raw_fd();
        loop {
            let mut pfds = [
                libc::pollfd {
                    fd: listener_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: stop_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: done_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            // Deferred connects wake the loop at the publication poll
            // cadence; the quiet loop keeps the original 500 ms tick.
            let timeout_ms = if self.deferred.is_empty() {
                500
            } else {
                GRANT_PUBLICATION_POLL.as_millis() as i32
            };
            // Safety: `pfds` is live for the call.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 3, timeout_ms) };
            if rc < 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return self.end(SupervisorExit::Lost(format!("poll failed: {e}")));
            }
            if pfds[1].revents & libc::POLLIN != 0 {
                return self.end(SupervisorExit::Shutdown);
            }
            if pfds[2].revents & libc::POLLIN != 0 {
                self.drain_worker_results();
            }
            if pfds[0].revents & libc::POLLIN != 0 {
                match notify_recv(listener_fd) {
                    Ok(notif) => self.handle(&notif),
                    Err(e) if e.raw_os_error() == Some(libc::EINTR) => continue,
                    // The pending notification expired with its task
                    // between poll and recv — nothing left to answer.
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                        self.stats.expired += 1;
                        continue;
                    }
                    // Listener dead/queue gone — monitoring is over.
                    Err(e) => {
                        return self.end(SupervisorExit::Lost(format!("NOTIF_RECV failed: {e}")));
                    }
                }
            } else if pfds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                // Error bits report regardless of `events`; without
                // POLLIN there is nothing readable and the listener is
                // dead — leave rather than spin on repeated polls.
                return self.end(SupervisorExit::Lost(format!(
                    "listener fd failed (revents={:#x})",
                    pfds[0].revents
                )));
            }
            // Parked connects re-evaluate every pass — this is also
            // what the shortened poll timeout exists for, so a quiet
            // listener still drives publication waits forward.
            self.service_deferred();
        }
    }

    /// A worker wrote its result: drain the eventfd counter, then
    /// answer every queued [`EmuOutcome`]. The 8-byte read is
    /// nonblocking (`EFD_NONBLOCK` at creation); EAGAIN just means the
    /// counter was already consumed by a previous drain.
    fn drain_worker_results(&mut self) {
        let mut buf = [0u8; 8];
        loop {
            // Safety: `buf` is live for the call; `done` is a live
            // nonblocking eventfd.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let rc = unsafe {
                libc::read(
                    self.done.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    8,
                )
            };
            if rc < 0 {
                if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
            if (rc as usize) < 8 {
                break;
            }
        }
        while let Ok(out) = self.rx.try_recv() {
            self.emulated_result(out);
        }
    }

    fn end(&mut self, reason: SupervisorExit) -> SupervisorEnd {
        // Completions that raced the exit still count — workers that
        // finish after this drain find a dead channel and drop their
        // result (their fds are self-owned; nothing here outlives them).
        while let Ok(out) = self.rx.try_recv() {
            self.emulated_result(out);
        }
        // Emulations still in flight: answer every parked notification
        // EACCES first (a parked syscall must not wait on the joins).
        for id in self.pending.keys().copied().collect::<Vec<_>>() {
            self.send_err(notif_resp_error(id, libc::EACCES));
        }
        // Publication waits never resolve once the loop is gone —
        // flush them through the same audited denial their deadline
        // expiry would have produced rather than dropping the verdict's
        // record at teardown. This runs before the worker joins for the
        // same reason the emulation answers do: a join can block for the
        // whole EMU_CONNECT_TIMEOUT, and a deferred syscall must not
        // stay parked behind it.
        for id in self.deferred.keys().copied().collect::<Vec<_>>() {
            if let Some(d) = self.deferred.remove(&id) {
                self.deny(id, d.target.pid, "not-allowed", &d.fields, None);
            }
        }
        // Then join each worker — bounded by EMU_CONNECT_TIMEOUT, so
        // teardown cannot hang on a connect the kernel never answered.
        for id in self.pending.keys().copied().collect::<Vec<_>>() {
            let _ = self.take_pending(id);
        }
        SupervisorEnd {
            reason,
            stats: std::mem::take(&mut self.stats),
        }
    }

    /// One notification: inspect → revalidate → evaluate → respond.
    fn handle(&mut self, notif: &libc::seccomp_notif) {
        self.stats.notifications += 1;
        if notif.data.nr != CONNECT_NR as i32 {
            // Defensive: the filter only emits connect, but an unknown
            // notification must never hang the task — continue it.
            self.continue_notif(notif.id);
            return;
        }
        let pid = notif.pid;
        let fd = notif.data.args[0];
        // Pin the socket object before anything else touches the
        // notification: the longer the pin is deferred, the longer a
        // sibling has to swap the fd table entry. Every probe below
        // and the eventual emulation act on this one object, so the
        // verdict's inputs and the enforced connect can never be split
        // across different sockets.
        let pin = pin_child_fd(pid, fd);
        let inspected = inspect_sockaddr(pid, notif.data.args[1], notif.data.args[2]);
        // Revalidate after the memory read, before acting on it: a
        // dead id means the task no longer waits — answering or
        // auditing a verdict for it would be wasted work.
        if !notify_id_valid(self.listener.as_raw_fd(), notif.id) {
            self.stats.expired += 1;
            return;
        }
        // The notification is live, so a pin failure is not a dead
        // task: it is a non-leader thread on a pre-6.9 kernel (no
        // PIDFD_THREAD), an EPERM credential boundary, or a sibling
        // that raced the fd closed before the pin landed. Probes
        // degrade to Unknown and an allow verdict fails closed at
        // queue time — the syscall is always answered, never parked
        // behind a fd the supervisor cannot reach.
        let target = NotifTarget {
            id: notif.id,
            pid,
            sock: pin.ok(),
        };
        match inspected {
            SockTarget::OtherFamily { family, raw } => {
                // The sockaddr bytes are child-mutable: a sibling could
                // show a non-INET family here and rewrite the buffer to
                // an INET destination before the kernel re-reads it on
                // CONTINUE. The socket's own domain is immutable, so the
                // continuation decision is made on SO_DOMAIN, not the
                // buffer's family field.
                let domain = match target.sock.as_ref() {
                    Some(sock) => socket_domain(sock.as_raw_fd()),
                    None => SockDomain::Unknown,
                };
                match domain {
                    SockDomain::Other => {
                        // A genuinely non-INET socket cannot form an
                        // INET connection no matter what the buffer is
                        // rewritten to — but `CONTINUE` would also
                        // re-resolve the child's fd *number* at resume
                        // time, and a sibling could `dup2` an INET
                        // socket into the slot between this SO_DOMAIN
                        // check and the resumed connect. Emulate on the
                        // pinned object instead: the verdict (pass) was
                        // made on the socket itself, and the response
                        // never resumes the child's mutable arguments.
                        //
                        // A pathname AF_UNIX connect is the exception:
                        // `sun_path` resolves in the *caller's* mount
                        // namespace, and the supervisor's view of that
                        // path is not the child's — emulating here would
                        // connect a filesystem location under the wrong
                        // namespace. No child-context helper exists and
                        // CONTINUE would reopen the fd-swap hole above,
                        // so pathname unix connects are denied.
                        //
                        // An abstract name resolves identically here, but
                        // Landlock's abstract-socket scope binds only the
                        // child: emulating would connect it outside its
                        // domain. Refuse unless the policy waived the scope.
                        let refusal = if unix_sockaddr_is_pathname(family, &raw) {
                            Some("unix-pathname-connect")
                        } else if !self.abstract_unix_allowed
                            && unix_sockaddr_is_abstract(family, &raw)
                        {
                            Some("unix-abstract-connect")
                        } else {
                            None
                        };
                        if let Some(basis) = refusal {
                            self.stats.noninet_denied += 1;
                            self.deny(
                                notif.id,
                                pid,
                                basis,
                                &format!("proto=? dest=? port=? family={family}"),
                                None,
                            );
                            return;
                        }
                        self.stats.noninet_skipped += 1;
                        tracing::debug!(
                            pid,
                            family,
                            "connect: non-INET family — emulated unsupervised"
                        );
                        self.queue_emulation(
                            target,
                            raw,
                            "non-inet-family",
                            &format!("proto=? dest=? port=? family={family}"),
                            None,
                        );
                    }
                    SockDomain::Inet | SockDomain::Unknown => {
                        // INET socket claiming a non-INET sockaddr, or
                        // a socket we cannot verify — the pinned bytes
                        // were never evaluated as a destination, so
                        // resume would be an unchecked connect.
                        self.stats.noninet_denied += 1;
                        self.deny(
                            notif.id,
                            pid,
                            "non-inet-sockaddr",
                            &format!("proto=? dest=? port=? family={family}"),
                            None,
                        );
                    }
                }
            }
            SockTarget::Unreadable { detail } => {
                self.stats.unreadable_denied += 1;
                self.deny(
                    notif.id,
                    pid,
                    "unreadable-dest",
                    &format!("proto=? dest=? port=? detail={detail}"),
                    None,
                );
            }
            SockTarget::Inet { dest, port, raw } => {
                let proto = match target.sock.as_ref() {
                    Some(sock) => socket_proto(sock.as_raw_fd()),
                    None => SockProto::Unknown,
                };
                let fields = format!("proto={} dest={} port={}", proto.label(), dest, port);
                // The socket's transport as a flow proto — an
                // undetermined or non-TCP/UDP protocol matches only
                // `proto=any` rules rather than guessing a transport.
                let flow_proto = match proto {
                    SockProto::Tcp => crate::policy::EgressProto::Tcp,
                    SockProto::Udp => crate::policy::EgressProto::Udp,
                    SockProto::Other | SockProto::Unknown => crate::policy::EgressProto::Any,
                };
                // Names and coverage come from one grant snapshot —
                // the verdict and its audit names stay consistent.
                let (grant_names, grant_covered) =
                    flow_grant_view(&self.evaluator, &mut self.grants, dest, flow_proto, port);
                let verdict =
                    self.evaluator
                        .evaluate(&dest, flow_proto, port, &grant_names, grant_covered);
                match verdict {
                    IpVerdict::Deny { decision, rule } => {
                        // A snapshot-backed `not-allowed` can be a
                        // publication race rather than a real refusal:
                        // the gate mints the grant before answering,
                        // but the snapshot crosses the filesystem
                        // asynchronously, so the first connect to a
                        // just-resolved address would otherwise deny
                        // on the stale read. Park the notification and
                        // re-evaluate on the poll cadence — every other
                        // decision is launch-fixed and final now, and a
                        // full wait table degrades to the pre-wait
                        // behavior rather than queueing unboundedly.
                        if decision == "not-allowed"
                            && self.grants.snapshot_backed()
                            && self.deferred.len() < MAX_DEFERRED_CONNECTS
                        {
                            self.deferred.insert(
                                notif.id,
                                DeferredConnect {
                                    target,
                                    raw,
                                    fields,
                                    dest,
                                    proto: flow_proto,
                                    port,
                                    deadline: std::time::Instant::now() + GRANT_PUBLICATION_WAIT,
                                },
                            );
                            // Arm the re-evaluation clock at insertion:
                            // the verdict was computed this instant, so
                            // even the first scan has no reason to run
                            // before one publication cadence has passed
                            // — and no incoming notification ever
                            // triggers a scan of its own.
                            self.deferred_next_scan.get_or_insert_with(|| {
                                std::time::Instant::now() + GRANT_PUBLICATION_POLL
                            });
                            // Operators (and the publication-pause e2e)
                            // read this as the deferral acknowledgment —
                            // emitted only once the notification is
                            // actually parked in the table.
                            tracing::debug!(
                                pid,
                                dest = %dest,
                                port,
                                "connect deferred awaiting snapshot publication"
                            );
                        } else {
                            self.deny(notif.id, pid, decision, &fields, rule.as_deref());
                        }
                    }
                    IpVerdict::Allow { basis, rule } => {
                        self.authorize_and_queue(target, raw, basis, &fields, rule.as_deref())
                    }
                }
            }
        }
    }

    /// One pass over the publication waits: re-evaluate each parked
    /// connect against the current snapshot — an allow resolves
    /// through the same audited path as a first-pass verdict, an
    /// expired or finally-refused wait is denied, and a dead
    /// notification is simply dropped. Passes arriving before the
    /// re-evaluation is due (every incoming notification drives one)
    /// return without touching the snapshot — the publication cadence,
    /// not the workload's notification rate, bounds the scan cost.
    fn service_deferred(&mut self) {
        if self.deferred.is_empty() {
            self.deferred_next_scan = None;
            return;
        }
        let now = std::time::Instant::now();
        if self.deferred_next_scan.is_some_and(|next| now < next) {
            return;
        }
        self.deferred_next_scan = Some(now + GRANT_PUBLICATION_POLL);
        for id in self.deferred.keys().copied().collect::<Vec<_>>() {
            if !notify_id_valid(self.listener.as_raw_fd(), id) {
                self.deferred.remove(&id);
                self.stats.expired += 1;
                continue;
            }
            let Some(d) = self.deferred.remove(&id) else {
                continue;
            };
            let (grant_names, grant_covered) =
                flow_grant_view(&self.evaluator, &mut self.grants, d.dest, d.proto, d.port);
            let verdict =
                self.evaluator
                    .evaluate(&d.dest, d.proto, d.port, &grant_names, grant_covered);
            match verdict {
                IpVerdict::Allow { basis, rule } => {
                    self.authorize_and_queue(d.target, d.raw, basis, &d.fields, rule.as_deref())
                }
                IpVerdict::Deny { decision, rule } => {
                    if decision == "not-allowed" && now < d.deadline {
                        self.deferred.insert(id, d);
                    } else {
                        self.deny(id, d.target.pid, decision, &d.fields, rule.as_deref());
                    }
                }
            }
        }
    }

    /// Authorize an allowed connect the same way on every path —
    /// first-pass or publication-deferred. Fail-closed audit ordering:
    /// the authorization record must be durable before the connect is
    /// emulated — `is_failed` alone races (a buffered record can drop
    /// *after* the check). Commit the `stage=authorize` record now; a
    /// refused commit flips the allow to an audited denial.
    fn authorize_and_queue(
        &mut self,
        target: NotifTarget,
        raw: Box<[u8]>,
        basis: &str,
        fields: &str,
        rule: Option<&str>,
    ) {
        let mut event = self.event(
            EventType::SandboxNetworkAllowed,
            Severity::Info,
            Outcome::Success,
            Action::Allowed,
        );
        let mut details = format!(
            "layer=ip {fields} pid={} stage=authorize basis={basis} session_id={}",
            target.pid,
            self.logger.session_id()
        );
        if let Some(rule) = rule {
            details.push_str(&format!(" rule={rule}"));
        }
        event.details = Some(details);
        let res = tokio::runtime::Handle::current().block_on(self.logger.log_committed(event));
        if res.is_err() {
            self.stats.audit_unavailable_denied += 1;
            self.deny(
                target.id,
                target.pid,
                "audit-unavailable",
                &format!("{fields} verdict_basis={basis}"),
                None,
            );
        } else {
            self.queue_emulation(target, raw, basis, fields, rule);
        }
    }

    /// A `sandbox.*` event stamped with the launch's policy context —
    /// the same boilerplate `dns-gate`'s `Core::event` applies.
    fn event(
        &self,
        event_type: EventType,
        severity: Severity,
        outcome: Outcome,
        action: Action,
    ) -> AuditEvent {
        let mut event = AuditEvent::new(self.launch_id, event_type, severity, outcome, action);
        event.policy_context = self.policy_ctx.clone();
        if let Some(p) = &self.policy_ctx
            && p.id != "default"
        {
            event.target_server = Some(p.id.clone());
        }
        event
    }

    /// Emit `sandbox.network_denied` through the launch's fail-closed
    /// audit path *before* answering the syscall — `log_committed` on a
    /// fail-closed logger returns after the record is durable, so the
    /// denial never lands unaudited. A commit failure does not lift the
    /// denial; the sink's `is_failed` flag flips later allows to deny.
    fn deny(&mut self, id: u64, pid: u32, decision: &str, fields: &str, rule: Option<&str>) {
        let mut event = self.event(
            EventType::SandboxNetworkDenied,
            Severity::High,
            Outcome::Failure,
            Action::Denied,
        );
        let mut details = format!(
            "layer=ip {fields} pid={pid} decision={decision} session_id={}",
            self.logger.session_id()
        );
        if let Some(rule) = rule {
            details.push_str(&format!(" rule={rule}"));
        }
        event.details = Some(details);
        let res = tokio::runtime::Handle::current().block_on(self.logger.log_committed(event));
        if let Err(e) = res {
            self.stats.audit_errors += 1;
            tracing::error!("audit commit for denied connect failed: {e}");
        }
        self.stats.denied += 1;
        self.send_err(notif_resp_error(id, libc::EACCES));
    }

    /// Allowed connect — queue its emulation on a worker thread so the
    /// blocking `connect(2)` cannot stall the notification loop. The
    /// worker takes ownership of the socket object pinned at
    /// notification time, runs `connect` on it with the pinned sockaddr
    /// bytes the verdict evaluated, and reports through `done`+channel;
    /// [`emulated_result`] audits, revalidates, and answers. The
    /// child's original syscall is never resumed, so the kernel never
    /// re-reads the child's `sockaddr` pointer — and because the worker
    /// acts on the pinned object rather than re-resolving the child's
    /// fd number, a sibling `close`/`dup2` after the verdict cannot
    /// substitute another socket either. The inspect-vs-use TOCTOU a
    /// `CONTINUE` answer would leave does not exist on this route.
    ///
    /// A missing pin or a worker that cannot even start fails closed
    /// the same way: `emulation_denied` + `EACCES`.
    fn queue_emulation(
        &mut self,
        target: NotifTarget,
        sockaddr: Box<[u8]>,
        basis: &str,
        fields: &str,
        rule: Option<&str>,
    ) {
        let id = target.id;
        let pid = target.pid;
        // The pinned socket object *is* the emulation's mandate —
        // without it an allow verdict can only fail closed.
        let Some(sock) = target.sock else {
            self.stats.emulation_denied += 1;
            self.deny(
                id,
                pid,
                "emulation-unavailable",
                &format!("{fields} basis={basis} emu_error=unpinnable-socket"),
                None,
            );
            return;
        };
        // Worker-pool admission before any state is retained or a
        // thread spawns — saturation fails closed like any other
        // emulation-unavailable refusal.
        if self.pending.len() >= MAX_EMU_WORKERS {
            self.stats.emulation_denied += 1;
            self.deny(
                id,
                pid,
                "emulation-saturated",
                &format!("{fields} basis={basis} workers={MAX_EMU_WORKERS}"),
                None,
            );
            return;
        }
        let done = match self.done.try_clone() {
            Ok(d) => d,
            Err(e) => {
                self.stats.emulation_denied += 1;
                self.deny(
                    id,
                    pid,
                    "emulation-unavailable",
                    &format!("{fields} basis={basis} dup_error={e}"),
                    None,
                );
                return;
            }
        };
        let tx = self.tx.clone();
        let listener_fd = self.listener.as_raw_fd();
        let spawned = std::thread::Builder::new()
            .name("unotify-emulate".to_string())
            .spawn(move || {
                // Revalidate immediately before connecting: the
                // notification may have expired while the worker was
                // queued or scheduled — the kernel releases the parked
                // syscall when the task dies, and a connect performed
                // afterwards would be network traffic for a task that
                // no longer exists. The check cannot close the race
                // against a death mid-connect; `emulated_result` keeps
                // its own revalidation for that window.
                let out = if !notify_id_valid(listener_fd, id) {
                    EmuOutcome::Expired { id }
                } else {
                    match emulate_connect(sock, &sockaddr) {
                        Ok(errno) => EmuOutcome::Connected { id, errno },
                        Err(e) => EmuOutcome::Failed {
                            id,
                            errno: e.raw_os_error(),
                        },
                    }
                };
                // A dead channel means the loop is gone — the result
                // is dropped, the worker owns no shared state.
                if tx.send(out).is_ok() {
                    let byte = 1u64.to_ne_bytes();
                    // Safety: `done` is a live eventfd owned by this
                    // thread; 8 bytes is the eventfd write.
                    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                    unsafe {
                        libc::write(done.as_raw_fd(), byte.as_ptr().cast::<libc::c_void>(), 8)
                    };
                }
            });
        let handle = match spawned {
            Ok(h) => h,
            Err(e) => {
                self.stats.emulation_denied += 1;
                self.deny(
                    id,
                    pid,
                    "emulation-unavailable",
                    &format!("{fields} basis={basis} dup_error={e}"),
                    None,
                );
                return;
            }
        };
        self.pending.insert(
            id,
            PendingEmu {
                pid,
                fields: fields.to_string(),
                basis: basis.to_string(),
                rule: rule.map(str::to_string),
                handle: Some(handle),
            },
        );
    }

    /// Consume one pending emulation: remove its record and join the
    /// worker. The worker already sent its outcome before the loop saw
    /// the eventfd bump, so the join waits only on thread exit.
    fn take_pending(&mut self, id: u64) -> Option<PendingEmu> {
        let mut p = self.pending.remove(&id)?;
        if let Some(h) = p.handle.take() {
            let _ = h.join();
        }
        Some(p)
    }

    /// One worker's emulation outcome:
    ///   * `connect` errno → returned to the child verbatim; the
    ///     verdict was allow either way.
    ///   * the emulation could not run (the pinned fd's flags were
    ///     unreadable) → `emulation_denied`, a fail-closed `EACCES` —
    ///     an allowed verdict never silently degrades into an
    ///     unchecked continue. There is no dead-task dup case on this
    ///     path: the object was pinned before the verdict, so the
    ///     worker never re-resolves the child's fd table.
    ///
    /// `notify_id_valid` re-runs immediately before the emulated
    /// response — the notification may have expired while the worker
    /// was blocked in `connect`.
    ///
    /// The outcome record is committed (`log_committed`) before the
    /// child is answered — the `stage=authorize` commit in `handle`
    /// covered queuing the emulation, and the *result* record must
    /// likewise be durable before a success is reported to the child's
    /// syscall. On commit failure a would-be success answers `EACCES`
    /// instead: the connect already happened, but the child must not
    /// observe success for an unaudited connect.
    /// `emu_errno=N` in details makes a policy-allowed but
    /// kernel-failed connect auditable. The record precedes the
    /// response it describes.
    fn emulated_result(&mut self, out: EmuOutcome) {
        let (id, errno) = match out {
            EmuOutcome::Connected { id, errno } => (id, errno),
            EmuOutcome::Expired { id } => {
                // The connect never ran — nothing to audit beyond the
                // authorize record already committed at queue time,
                // and nothing to answer: the kernel already released
                // the parked syscall.
                self.take_pending(id);
                self.stats.expired += 1;
                return;
            }
            EmuOutcome::Failed { id, errno } => {
                let Some(p) = self.take_pending(id) else {
                    return;
                };
                self.stats.emulation_denied += 1;
                let detail = errno.map_or_else(|| "io".to_string(), |e| e.to_string());
                self.deny(
                    id,
                    p.pid,
                    "emulation-unavailable",
                    &format!("{} basis={} emu_error={detail}", p.fields, p.basis),
                    None,
                );
                return;
            }
        };
        let Some(p) = self.take_pending(id) else {
            return;
        };
        self.stats.emulated += 1;
        let mut event = self.event(
            EventType::SandboxNetworkAllowed,
            Severity::Info,
            Outcome::Success,
            Action::Allowed,
        );
        let mut details = format!(
            "layer=ip {} pid={} stage=established basis={} emu_errno={errno} session_id={}",
            p.fields,
            p.pid,
            p.basis,
            self.logger.session_id()
        );
        if let Some(rule) = p.rule {
            details.push_str(&format!(" rule={rule}"));
        }
        event.details = Some(details);
        // The outcome record must be durable before the child learns
        // the result — a success reported on an unaudited connect is
        // the exact gap the pre-queue `authorize` commit exists to
        // close.
        let committed =
            tokio::runtime::Handle::current().block_on(self.logger.log_committed(event));
        // Revalidate before answering — the notification could have
        // expired while the worker blocked in `connect`.
        if !notify_id_valid(self.listener.as_raw_fd(), id) {
            self.stats.expired += 1;
            return;
        }
        let resp = if errno == 0 && committed.is_ok() {
            notif_resp_result(id, 0)
        } else if committed.is_err() && errno == 0 {
            // The connect succeeded but its outcome record did not —
            // report EACCES, not success, to the child.
            self.stats.audit_unavailable_denied += 1;
            notif_resp_error(id, libc::EACCES)
        } else {
            notif_resp_error(id, errno)
        };
        self.send_err(resp);
    }

    fn continue_notif(&mut self, id: u64) {
        self.send_err(notif_resp_continue(id));
    }

    fn send_err(&mut self, resp: libc::seccomp_notif_resp) {
        match notify_send(self.listener.as_raw_fd(), &resp) {
            Ok(()) => {}
            // The task died mid-answer — nothing to fail.
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT) | Some(libc::ESRCH)) => {
                self.stats.expired += 1;
            }
            Err(e) => {
                self.stats.send_errors += 1;
                tracing::warn!("NOTIF_SEND failed: {e}");
            }
        }
    }
}

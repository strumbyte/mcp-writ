//! Limits the destinations of one process where it cannot have a network
//! namespace of its own, as in a container.
//!
//! A seccomp filter reports every call of the process that can name a
//! destination to this supervisor, which judges it by the rules of the
//! process (name, address, port, TCP and UDP) and makes the call itself on
//! the socket of the process. See [`calls`].
//!
//! Needs `pidfd_getfd`, which Docker allows a container with
//! `--cap-add SYS_PTRACE`. The process itself does not get the capability.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;

use crate::dnsgate::DynamicAllowList;
use crate::dnsgate::server::{DEFAULT_MAX_GRANTS, GateConfig, QueryCore};
use crate::error::{SandboxStage, WardenError};
use crate::execution::DestinationSession;
use crate::policy::{EgressDest, EgressRule, OutboundPolicy, Policy, host};
use crate::warden::EgressLaunchCtx;
use crate::warden::flow_gate::FlowGate;
use crate::warden::ip_eval::IpLayerEvaluator;
use crate::warden::unotify::handoff::knows_killable_wait;
use crate::warden::unotify::notif::{notify_recv, read_remote};

mod calls;
mod dns;
mod filter;
mod pool;
mod remote;
mod socket;

use calls::{Call, Counters, Supervisor};

/// How long calls that are being made may take to end.
const LAST_CALLS: Duration = Duration::from_secs(2);

/// How the destinations of one process are limited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Route {
    /// Where its name server asks. Without one, port 53 is like any other.
    pub(crate) upstream: Option<std::net::SocketAddr>,
}

impl Route {
    /// For a process with the rules of `policy`. `upstream` is the name server
    /// of this machine.
    pub(crate) fn new(policy: &Policy, upstream: Option<std::net::SocketAddr>) -> Self {
        Self {
            upstream: upstream.filter(|_| uses_names(policy)),
        }
    }

    pub(super) fn filter(&self) -> Vec<libc::sock_filter> {
        filter::program(self.upstream.is_some())
    }
}

fn is_name(dest: &EgressDest) -> bool {
    matches!(dest, EgressDest::Host(name) if name != "*" && !host::host_is_ip_literal(name))
}

/// Whether the process needs a name server of its own: to look names up, or
/// because a name is denied beside something wider.
pub(super) fn uses_names(policy: &Policy) -> bool {
    let outbound = &policy.network.outbound;
    let named = |rule: &EgressRule| is_name(&rule.dest);
    !outbound.deny_all_others || outbound.egress_rules().iter().any(named)
}

/// Whether the process could ask a name server by itself.
fn reaches_name_servers(outbound: &OutboundPolicy) -> bool {
    let opens = |rule: &EgressRule| {
        rule.allow
            && !matches!(rule.dest, EgressDest::Unix(_))
            && rule.port.is_none_or(|port| port == dns::PORT)
    };
    !outbound.deny_all_others || outbound.egress_rules().iter().any(opens)
}

/// Rules of `policy` that cannot be kept on `route`.
pub(crate) fn violations(policy: &Policy, route: &Route) -> Vec<String> {
    let outbound = &policy.network.outbound;
    let mut out = Vec::new();
    for rule in outbound.egress_rules() {
        let text = rule.describe();
        if matches!(rule.dest, EgressDest::Unix(_)) {
            out.push(format!(
                "egress rule '{text}' names a Unix socket, which a process with other \
                 destinations to limit cannot be given in a container"
            ));
        } else if rule.allow && is_name(&rule.dest) && route.upstream.is_none() {
            out.push(format!(
                "egress rule '{text}' names a host, and no name server in /etc/resolv.conf can \
                 be reached"
            ));
        } else if is_name(&rule.dest) && route.upstream.is_none() && reaches_name_servers(outbound)
        {
            out.push(format!(
                "egress rule '{text}' denies a host by its name, and no name server in \
                 /etc/resolv.conf can be reached, while the other rules let the process ask one \
                 by itself"
            ));
        } else if rule.port == Some(dns::PORT) && route.upstream.is_some() {
            out.push(format!(
                "egress rule '{text}' is about port 53, where the process reaches only the name \
                 server of its own rules"
            ));
        }
    }
    // Operations submitted to a ring do not pass a seccomp filter.
    let ring = |name: &&String| {
        name.starts_with("io_uring_") && !policy.syscalls.denied.iter().any(|d| d == *name)
    };
    if let Some(name) = policy.syscalls.allowed.iter().find(ring) {
        out.push(format!(
            "syscall '{name}' can reach any destination; leave it out, or limit no destinations"
        ));
    }
    out
}

/// Why this machine, or the container it is, cannot limit destinations.
pub(crate) fn unavailable() -> Option<String> {
    let me = std::process::id();
    let probe = || -> Result<(), (&str, io::Error)> {
        let notify: u32 = libc::SECCOMP_RET_USER_NOTIF;
        // Safety: `notify` is live for the call.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let rc = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_GET_ACTION_AVAIL,
                0,
                &raw const notify,
            )
        };
        if rc != 0 {
            return Err(("seccomp notifications", io::Error::last_os_error()));
        }
        knows_killable_wait().map_err(|e| ("seccomp notifications of Linux 5.19", e))?;
        let word = 7u32;
        read_remote(me, &raw const word as u64, &mut [0u8; 4])
            .map_err(|e| ("process_vm_readv", e))?;
        // Standard input is open, or was replaced by `/dev/null` at start.
        crate::warden::unotify::notif::pin_child_fd(me, 0)
            .map(drop)
            .map_err(|e| ("pidfd_getfd", e))
    };
    let (what, e) = probe().err()?;
    Some(format!(
        "limiting the destinations of a tool needs {what}, which is not available here ({e}); \
         start the container with '--cap-add SYS_PTRACE', on Linux 5.19 or later"
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Running,
    /// No process is left that could make a call.
    Finished,
    /// It ended although the process runs on.
    Lost,
}

/// Ends with its owner.
pub(crate) struct DestinationsRuntime {
    shared: Arc<Supervisor>,
    state: watch::Receiver<State>,
    lost: AtomicBool,
}

/// What starts to answer the calls of a process, once there is the listener
/// of its [`Route::filter`]. Needs a Tokio runtime, which has to outlive the
/// process.
pub(super) fn starter(
    policy: &Policy,
    route: &Route,
    ctx: EgressLaunchCtx,
) -> impl FnOnce(OwnedFd) -> io::Result<DestinationsRuntime> + Send + use<> {
    let (outbound, route) = (policy.network.outbound.clone(), *route);
    let runtime = tokio::runtime::Handle::current();
    move |listener| {
        let _runtime = runtime.enter();
        start(outbound, &route, listener, ctx).map_err(io::Error::other)
    }
}

fn start(
    outbound: OutboundPolicy,
    route: &Route,
    listener: OwnedFd,
    ctx: EgressLaunchCtx,
) -> Result<DestinationsRuntime, WardenError> {
    let failed = |what: &str, e: String| {
        WardenError::sandbox_setup(SandboxStage::Prepare, format!("destinations: {what}: {e}"))
    };
    let evaluator =
        IpLayerEvaluator::new_namespaced(&outbound).map_err(|e| failed("network rules", e))?;
    let grants = Arc::new(DynamicAllowList::new(DEFAULT_MAX_GRANTS));
    let names = route.upstream.map(|upstream| {
        let core = QueryCore::new(
            GateConfig {
                upstream,
                ..GateConfig::default()
            },
            Arc::new(outbound),
            evaluator.nat64_prefixes().to_vec(),
            grants.clone(),
            ctx.audit.clone(),
            ctx.launch_id,
            ctx.policy_ctx.clone(),
        )?;
        dns::NameServer::start(core)
    });
    let names = names
        .transpose()
        .map_err(|e| failed("name server", e.to_string()))?;
    let over = over_event().map_err(|e| failed("eventfd", e.to_string()))?;
    let shared = Arc::new(Supervisor {
        listener,
        over,
        stopped: watch::Sender::new(false),
        runtime: tokio::runtime::Handle::current(),
        gate: FlowGate::new(
            evaluator,
            grants.clone(),
            ctx.audit,
            ctx.launch_id,
            ctx.policy_ctx,
        ),
        grants,
        names,
        pool: Arc::default(),
        redirected: Mutex::default(),
        flows: Mutex::default(),
        stats: Counters::default(),
    });
    let (tell, state) = watch::channel(State::Running);
    let own = shared.clone();
    std::thread::Builder::new()
        .name("destinations".to_string())
        .spawn(move || {
            let mut end = End(tell, State::Lost);
            end.1 = supervise(&own);
        })
        .map_err(|e| failed("no thread", e.to_string()))?;
    Ok(DestinationsRuntime {
        shared,
        state,
        lost: AtomicBool::new(false),
    })
}

fn over_event() -> io::Result<OwnedFd> {
    // Safety: a call without pointers; the descriptor is owned from here on.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        match libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) {
            -1 => Err(io::Error::last_os_error()),
            fd => Ok(OwnedFd::from_raw_fd(fd)),
        }
    }
}

/// Says how the supervisor ended, also if it panicked.
struct End(watch::Sender<State>, State);

impl Drop for End {
    fn drop(&mut self) {
        self.0.send_replace(self.1);
    }
}

/// Answers calls until nobody can make one, or it is told to stop.
fn supervise(own: &Arc<Supervisor>) -> State {
    let listener = own.listener.as_raw_fd();
    loop {
        let poll = |fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let mut fds = [poll(listener), poll(own.over.as_raw_fd())];
        // Safety: `fds` is live for the call.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            tracing::error!("waiting for supervised calls failed: {e}");
            return State::Lost;
        }
        if fds[1].revents != 0 {
            return State::Finished;
        }
        if fds[0].revents & libc::POLLIN != 0 {
            match notify_recv(listener) {
                Ok(notification) => Call::new(own, &notification).handle(),
                // The thread was gone before its call was read.
                Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::EINTR)) => {}
                Err(e) => {
                    tracing::error!("reading a supervised call failed: {e}");
                    return State::Lost;
                }
            }
        } else if fds[0].revents & libc::POLLHUP != 0 {
            return State::Finished;
        } else if fds[0].revents != 0 {
            tracing::error!("the source of supervised calls failed");
            return State::Lost;
        }
    }
}

impl DestinationsRuntime {
    /// Returns when it has ended although it was not told to, and calls of the
    /// process are no longer answered.
    pub(crate) fn failed(&self) -> impl Future<Output = ()> + Send + use<> {
        let mut state = self.state.clone();
        async move {
            let lost = state.wait_for(|state| *state == State::Lost).await.is_ok();
            if !lost {
                std::future::pending::<()>().await;
            }
        }
    }

    pub(crate) fn has_failed(&self) -> bool {
        *self.state.borrow() == State::Lost
    }

    /// Its process outlived it.
    pub(crate) fn mark_lost(&self) {
        self.lost.store(true, Ordering::Relaxed);
    }

    pub(crate) fn is_lost(&self) -> bool {
        self.lost.load(Ordering::Relaxed)
    }

    fn end(&self) {
        self.shared.stopped.send_replace(true);
        let one = 1u64;
        // Safety: writes eight live bytes.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::write(self.shared.over.as_raw_fd(), (&raw const one).cast(), 8) };
    }

    /// Nothing is judged or sent after this.
    pub(crate) async fn stop(&mut self) {
        self.end();
        let _ = self.state.wait_for(|state| *state != State::Running).await;
        let shared = self.shared.clone();
        let _ = tokio::task::spawn_blocking(move || shared.pool.close(LAST_CALLS)).await;
    }

    pub(crate) fn session(&self) -> DestinationSession {
        DestinationSession {
            supervisor_lost: self.is_lost(),
            stats: self.shared.stats.snapshot(),
        }
    }
}

impl Drop for DestinationsRuntime {
    fn drop(&mut self) {
        self.end();
        self.shared.pool.close(Duration::ZERO);
    }
}

#[cfg(test)]
mod tests;

//! Asynchronous child ownership, natural-exit observation, and teardown ordering.

#[cfg(target_os = "linux")]
use super::super::cgroup::LifetimeCgroup;
#[cfg(target_os = "macos")]
use super::super::macos_sandbox;
#[cfg(target_os = "windows")]
use super::super::windows_sandbox;
#[cfg(unix)]
use super::descendant::{DescendantSweep, DescendantSweepCoordinator, DescendantSweepRun};
#[cfg(target_os = "linux")]
use super::reap::unregister_launch_root;

/// PR-16 — the supervision state a namespaced launch owns beside the
/// child itself. The workload's *only* egress path is the TUN fd the
/// proxy reads, so the proxy task is a hard dependency of the launch:
/// its end while the leader still runs is a fail-closed loss
/// (`wait_for_natural_exit` reports `NaturalExit::SupervisionLost`),
/// never a silent degradation.
#[cfg(target_os = "linux")]
pub(crate) struct NamespacedRuntime {
    /// The egress proxy task (TUN readers + TCP/UDP/DNS pipeline).
    /// Polled by `wait_for_natural_exit`; aborted on kill/drop.
    pub proxy: tokio::task::JoinHandle<()>,
    /// The parent's TUN handle — closing it ends the proxy's reader;
    /// kept so `kill`/`drop` closes the device even when the abort
    /// raced it.
    pub tun: std::fs::File,
    /// Set when the wait loop observed the proxy's completion while
    /// the leader still ran — the report's failure detail reads it.
    /// Shared (`Arc`) so a report source cloned before the flag was
    /// set still sees it once the supervision loss lands.
    pub proxy_lost: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Whether the proxy JoinHandle has already been polled to
    /// completion by the supervision select. Tokio JoinHandles are not
    /// fused; later waits must use this recorded state rather than poll
    /// the consumed handle again.
    pub proxy_finished: bool,
}

/// Why a process is stopped whose egress proxy, or supervisor, ended before it.
pub(crate) const EGRESS_PROXY_LOST: &str =
    "egress proxy task ended while the workload was still running (fail-closed)";

/// What the egress proxy of a launch needs beside the spawn config: the
/// audit sink + correlation the proxy/DNS gate share with the session's own
/// records, and the resolved DNS upstream. Platform-neutral so `Warden`'s
/// spawn signatures need no `cfg`ed parameter; it is populated for a
/// namespaced launch on Linux, and elsewhere for a process behind the CONNECT
/// proxy.
pub struct EgressLaunchCtx {
    /// The launch's correlation id — the proxy's `network_*` and the
    /// gate's `dns_*` records carry the same id the session's
    /// `server.*`/`guard.*` records do.
    pub launch_id: uuid::Uuid,
    /// Linux only: the DNS upstream the embedded gate forwards to — the resolved
    /// `--dns-upstream`/resolv.conf value the selection recorded.
    /// `None` runs the route without the gate: port-53 flows then fall
    /// to the ordinary IP-layer evaluator (deny-all still refuses
    /// them), which is only reachable when the policy declares no
    /// name-bound rule — the selection flags a needed-but-missing
    /// upstream as a violation before this point.
    pub upstream: Option<std::net::SocketAddr>,
    /// The session audit logger — the same sink `server.*` records
    /// write, so a fail-closed audit loss kills the workload under the
    /// same watch as every other route.
    pub audit: crate::audit_log::AuditLogger,
    /// The bound-policy audit context the gate/proxy records carry.
    pub policy_ctx: Option<crate::audit_log::PolicyAuditContext>,
}

/// Descendant-cleanup evidence for a child whose leader has exited.
/// Only `ConfirmedEmpty` is proof; `Unsupported` and `Unconfirmed` are
/// distinct non-proofs so cleanup can apply the caller's pin-retention
/// policy instead of mistaking a missing/failed check for an empty tree.
#[allow(dead_code)] // supported-backend variants are Linux/Windows-only
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DescendantCleanupState {
    ConfirmedEmpty,
    Live,
    Unsupported,
    Unconfirmed,
}

/// A running child process wrapped for asynchronous proxying.
pub struct RunningChild {
    pub stdin: Option<Box<dyn tokio::io::AsyncWrite + Unpin + Send>>,
    pub stdout: Option<Box<dyn tokio::io::AsyncRead + Unpin + Send>>,
    #[cfg(unix)]
    pub(in crate::warden) stdout_cutoff: Option<tokio::sync::oneshot::Sender<()>>,
    pub(in crate::warden) inner: RunningChildInner,
    /// Process group id captured at spawn — `process_group(0)` makes it
    /// equal to the child pid, and the group outlives its leader while
    /// any descendant still belongs to it. Kept separately because a
    /// fresh `id()` read is tied to the live (unreaped) handle: a leader
    /// that exited naturally may no longer resolve, yet its descendants
    /// are still killable through the group it left behind.
    #[cfg(unix)]
    pub(in crate::warden) pgid: u32,
    /// Whether the leader has been reaped by `wait`/`try_wait`. Once
    /// reaped, the freed pid/pgid may name a recycled, unrelated
    /// process group — group signaling must stop.
    #[cfg(unix)]
    pub(in crate::warden) reaped: bool,
    /// Serializes descendant sweep generations for this launch. Retry
    /// loops may time out and ask again, but they must never overlap two
    /// process-table scans/signal passes for the same child.
    #[cfg(unix)]
    pub(in crate::warden) sweep_coordinator: DescendantSweepCoordinator,
    /// Completed/in-flight sweep generations started after the leader was
    /// observed as an unreaped zombie. `try_wait` is a polling API: it
    /// must join these generations across calls rather than start a fresh
    /// one every time the previous generation completes.
    #[cfg(unix)]
    pub(in crate::warden) post_exit_sweep_first: Option<std::sync::Arc<DescendantSweepRun>>,
    #[cfg(unix)]
    pub(in crate::warden) post_exit_sweep_second: Option<std::sync::Arc<DescendantSweepRun>>,
    /// Linux only, `Some` only when the spawn armed the seccomp
    /// user-notification stage (`spawn_child_async_unotify`): the
    /// listener fd the child's `pre_exec` handed over. The consumer
    /// takes it and answers the notifications it reports — leaving it
    /// makes the kernel fail every watched syscall `ENOSYS`.
    pub(crate) unotify_listener: Option<std::fs::File>,
    /// Linux only: answers the network calls of the process.
    #[cfg(target_os = "linux")]
    pub(crate) destinations: Option<super::super::destinations::DestinationsRuntime>,
    /// Linux only: the private cgroup v2 subtree this launch's leader
    /// was adopted into — the non-escapable descendant boundary
    /// (`cgroup.kill` covers setsid'd daemons and reparented orphans
    /// that `kill(-pgid)` cannot reach). `None` when the v2 hierarchy
    /// was absent or unwritable — teardown then relies on the
    /// group + `/proc` sweep, and the launch report's
    /// `process_lifetime` grant entry records the fallback.
    #[cfg(target_os = "linux")]
    pub(crate) lifetime_cgroup: Option<LifetimeCgroup>,
    /// Linux only: the namespaced launch's supervision side-channel —
    /// `Some` only for `linux-namespaced` spawns.
    #[cfg(target_os = "linux")]
    pub(crate) namespaced: Option<Box<NamespacedRuntime>>,
    /// Linux only: the report-facing handle on the namespaced session
    /// — cloned Arcs held separately from `namespaced` so `kill`/`drop`
    /// taking the runtime cannot take the report's evidence with it.
    #[cfg(target_os = "linux")]
    pub(crate) namespaced_report: Option<NamespacedReportSource>,
    /// The trusted forwarder and namespace PID 1, retained even after the
    /// egress proxy stops. Their pidfds allow scoped termination and reaping.
    #[cfg(target_os = "linux")]
    pub(in crate::warden) namespaced_lifetime_boundary:
        Option<super::super::namespaced::NamespaceLifetime>,
    /// Present only in the verified guest PID 1 that supervises a single
    /// workload. Its kernel child roster includes even detached adoptees.
    #[cfg(target_os = "linux")]
    pub(in crate::warden) guest_pid_namespace:
        Option<super::super::guest_pid_namespace::GuestPidNamespace>,
    #[cfg(target_os = "macos")]
    pub(in crate::warden) _tmpdir: Option<macos_sandbox::PrivateTmpDir>,
    /// The process can reach the network only through it. It stays after it
    /// was stopped, for its numbers.
    #[cfg(any(target_os = "macos", windows))]
    pub(in crate::warden) connect_proxy: Option<super::super::connect_proxy::ConnectProxyRuntime>,
}

pub(in crate::warden) enum RunningChildInner {
    Tokio(Box<tokio::process::Child>),
    #[cfg(target_os = "windows")]
    Windows(std::sync::Arc<windows_sandbox::WindowsChild>),
}
/// The result of [`RunningChild::wait_for_natural_exit`] — a natural
/// exit, or a supervision-channel loss that demands the same teardown
/// (a launch whose egress proxy ended while the workload still runs must
/// be killed, not left unenforced).
pub enum NaturalExit {
    /// The leader's own exit (or a wait error).
    Exited(std::io::Result<std::process::ExitStatus>),
    /// A hard supervision dependency ended while the workload was
    /// still alive — the string names the channel for the report.
    SupervisionLost(&'static str),
}

/// Set by [`RunningChild::wait_for_natural_exit_observing`] as soon as that
/// wait has seen the leader's own exit — before it ends the descendants that
/// may still hold the workload's stdout. A caller racing the wait against
/// the relay reads it to tell "the workload exited and the relay closed as
/// the exit was being handled" from "the relay closed first". The flag stays
/// set after a successful exit, so every child requires its own fresh
/// `ExitObserved`.
#[derive(Default)]
pub struct ExitObserved {
    seen: std::sync::atomic::AtomicBool,
    /// Cuts the wait's pause between two exit probes short.
    probe: tokio::sync::Notify,
    /// Test-only control that keeps the fallback timer pending so a wake
    /// test can distinguish the pidfd/SIGCHLD branch from timed polling.
    #[cfg(all(test, unix))]
    hold_timed_probes: std::sync::atomic::AtomicBool,
    #[cfg(all(test, unix))]
    probe_wait_started: tokio::sync::Notify,
}

impl ExitObserved {
    pub fn get(&self) -> bool {
        self.seen.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) fn set(&self) {
        self.seen.store(true, std::sync::atomic::Ordering::Release);
    }

    /// Have the wait probe the leader now rather than when its poll
    /// interval ends. For the caller that found the leader exited while the
    /// wait — the only one that reaps it — is still pausing between probes.
    pub(crate) fn request_probe(&self) {
        self.probe.notify_one();
    }

    /// Keep this instance's fallback poll timer pending. Tests use an
    /// outer timeout as the failure bound; a wake-specific assertion must
    /// not be able to pass through the timed probe it is measuring.
    #[cfg(all(test, unix))]
    pub(crate) fn hold_timed_probes(&self) {
        self.hold_timed_probes
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Completes once this instance has entered a held probe wait.
    #[cfg(all(test, unix))]
    pub(crate) async fn probe_wait_started(&self) {
        self.probe_wait_started.notified().await;
    }

    /// The pause between two exit probes: `delay`, or until
    /// [`Self::request_probe`] — a request made before the pause counts.
    #[cfg(unix)]
    pub(crate) async fn next_probe(&self, delay: std::time::Duration) {
        #[cfg(test)]
        if self
            .hold_timed_probes
            .load(std::sync::atomic::Ordering::Acquire)
        {
            self.probe_wait_started.notify_one();
            self.probe.notified().await;
            return;
        }
        let _ = tokio::time::timeout(delay, self.probe.notified()).await;
    }
}

#[cfg(target_os = "linux")]
fn linux_inner_child_id(inner: &RunningChildInner) -> Option<u32> {
    match inner {
        RunningChildInner::Tokio(child) => child.id(),
    }
}

/// The non-reaping exit probe behind [`RunningChild::exited_unreaped`],
/// by pid — see that method for the `waitid` flags and the error contract.
#[cfg(unix)]
fn pid_exited_unreaped(pid: u32) -> std::io::Result<bool> {
    loop {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ret = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
            )
        };
        if ret == 0 {
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            return Ok(unsafe { info.si_pid() } == pid as libc::pid_t);
        }
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EINTR) {
            return Err(e);
        }
    }
}

#[cfg(target_os = "linux")]
fn linux_exited_unreaped(inner: &RunningChildInner) -> std::io::Result<bool> {
    let Some(pid) = linux_inner_child_id(inner) else {
        return Ok(false);
    };
    pid_exited_unreaped(pid)
}

/// Readiness of the leader's pidfd: ends the pause between two exit probes
/// when the leader exits, so a leader whose descendants keep its stdout open
/// is not noticed only at the next poll interval. It is a wake-up and nothing
/// more — the `waitid` probe still decides, and nothing is reaped. Without a
/// pidfd (a kernel before 5.3, no free descriptor) the timed poll remains.
#[cfg(target_os = "linux")]
pub(super) struct LeaderExitWake(Option<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>>);

#[cfg(target_os = "linux")]
impl LeaderExitWake {
    pub(super) fn open(leader_pid: Option<u32>) -> Self {
        Self(leader_pid.and_then(|pid| {
            let fd = super::super::namespaced::open_pidfd(pid).ok()?;
            tokio::io::unix::AsyncFd::with_interest(fd, tokio::io::Interest::READABLE).ok()
        }))
    }

    #[cfg(test)]
    pub(super) fn armed(&self) -> bool {
        self.0.is_some()
    }

    /// Resolves once, when the kernel reports the leader's exit. Pending
    /// from then on and when there is no pidfd.
    pub(super) async fn exited(&mut self) {
        if let Some(fd) = &self.0 {
            let _ = fd.readable().await;
            // The pidfd of an exited process stays readable: disarm, so a
            // probe that does not see the exit yet falls back to the timer
            // instead of spinning.
            self.0 = None;
            return;
        }
        std::future::pending().await
    }
}

/// Where the leader has no pidfd — Unix other than Linux — Tokio's `SIGCHLD`
/// stream ends the pause between two exit probes instead. Tokio installs
/// that handler itself when it spawns a child there, so listening adds a
/// receiver and no handler. The signal says only that some child of this
/// process changed state: the `waitid` probe still decides, and nothing is
/// reaped. Without the stream the timed poll remains.
#[cfg(all(unix, not(target_os = "linux")))]
pub(super) struct ChildExitSignal(Option<tokio::signal::unix::Signal>);

#[cfg(all(unix, not(target_os = "linux")))]
impl ChildExitSignal {
    pub(super) fn open() -> Self {
        Self(tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child()).ok())
    }

    #[cfg(test)]
    pub(super) fn armed(&self) -> bool {
        self.0.is_some()
    }

    /// Resolves at each `SIGCHLD` delivered since the last one it reported.
    /// Pending without a stream, and once the stream has ended.
    pub(super) async fn signalled(&mut self) {
        if let Some(signal) = &mut self.0 {
            if signal.recv().await.is_some() {
                return;
            }
            self.0 = None;
        }
        std::future::pending().await
    }
}

#[cfg(target_os = "linux")]
fn linux_start_descendant_sweep(
    inner: &RunningChildInner,
    pgid: u32,
    reaped: bool,
    lifetime_cgroup: &Option<LifetimeCgroup>,
    sweep_coordinator: &DescendantSweepCoordinator,
) -> std::sync::Arc<DescendantSweepRun> {
    let sweep = DescendantSweep {
        leader_pid: linux_inner_child_id(inner),
        pgid,
        reaped,
        lifetime_cgroup: lifetime_cgroup.as_ref().map(|cg| cg.view()),
    };
    let inline = sweep.is_noop();
    sweep_coordinator.start(move || sweep.run(), inline)
}

#[cfg(target_os = "linux")]
async fn linux_sweep_group_after_exit(
    inner: &RunningChildInner,
    pgid: u32,
    reaped: bool,
    lifetime_cgroup: &Option<LifetimeCgroup>,
    sweep_coordinator: &DescendantSweepCoordinator,
    exit_observed: &ExitObserved,
) {
    let mut delay = std::time::Duration::from_millis(5);
    // Armed before the first probe: an exit after a probe always wakes it.
    let mut exit_wake = LeaderExitWake::open(linux_inner_child_id(inner));
    loop {
        match linux_exited_unreaped(inner) {
            Ok(true) => break,
            Ok(false) => {}
            Err(_) => return,
        }
        tokio::select! {
            () = exit_observed.next_probe(delay) => {}
            () = exit_wake.exited() => {}
        }
        delay = (delay * 2).min(std::time::Duration::from_millis(250));
    }
    // Publish before the sweep: killing the descendants is what lets the
    // relay reach EOF, and that EOF must not read as the relay closing first.
    exit_observed.set();
    linux_start_descendant_sweep(inner, pgid, reaped, lifetime_cgroup, sweep_coordinator)
        .wait_async()
        .await;
}

/// Field-split form of the unix natural wait. The namespaced select can
/// borrow the proxy handle through `self.namespaced` while this future
/// borrows only disjoint child/sweep fields, so cancellation never has
/// to move the proxy runtime out of `self` to satisfy the borrow checker.
#[cfg(target_os = "linux")]
async fn linux_wait_inner_natural_fields(
    inner: &mut RunningChildInner,
    pgid: u32,
    reaped: &mut bool,
    lifetime_cgroup: &Option<LifetimeCgroup>,
    sweep_coordinator: &DescendantSweepCoordinator,
    exit_observed: &ExitObserved,
) -> std::io::Result<std::process::ExitStatus> {
    if !*reaped {
        linux_sweep_group_after_exit(
            inner,
            pgid,
            *reaped,
            lifetime_cgroup,
            sweep_coordinator,
            exit_observed,
        )
        .await;
    }
    match inner {
        RunningChildInner::Tokio(child) => child.wait().await,
    }
}

impl RunningChild {
    /// Once the leader exits, a session without a kernel lifetime boundary
    /// can drain the remaining pipe bytes even if another writer stays open.
    pub(crate) fn finish_session_stdout(&mut self) {
        #[cfg(unix)]
        if let Some(cutoff) = self.stdout_cutoff.take() {
            let _ = cutoff.send(());
        }
    }

    pub fn take_io(
        &mut self,
    ) -> Option<(
        Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
        Box<dyn tokio::io::AsyncRead + Unpin + Send>,
    )> {
        if self.stdin.is_none() || self.stdout.is_none() {
            return None;
        }
        let stdin = self.stdin.take()?;
        let stdout = self.stdout.take()?;
        Some((stdin, stdout))
    }

    /// Take the seccomp user-notification listener this spawn armed
    /// (Linux `spawn_child_async_unotify` only — `None` everywhere
    /// else). The taker owns answering the notifications.
    pub fn take_unotify_listener(&mut self) -> Option<std::fs::File> {
        self.unotify_listener.take()
    }

    /// Completes `plan` with what the egress proxy counted. The last
    /// point at which its numbers move is the end of the child.
    pub(crate) fn record_proxy(&mut self, plan: &mut crate::enforcement::EnforcementPlan) {
        #[cfg(target_os = "linux")]
        if let Some(source) = self.namespaced_report_source()
            && let Some(mechanism) = plan.mechanism.as_mut()
        {
            let session = mechanism.namespaced.get_or_insert_with(Default::default);
            session.sandbox_applied = source.sandbox_applied;
            session.proxy_lost = source.proxy_lost.load(std::sync::atomic::Ordering::Relaxed);
            session.stats = Some(source.stats.snapshot());
        }
        #[cfg(target_os = "linux")]
        {
            self.refresh_proxy_state();
            if let Some(supervisor) = &self.destinations
                && let Some(mechanism) = plan.mechanism.as_mut()
            {
                mechanism.destinations = Some(supervisor.session());
            }
        }
        #[cfg(any(target_os = "macos", windows))]
        {
            self.refresh_proxy_state();
            if let Some(proxy) = &self.connect_proxy
                && let Some(mechanism) = plan.mechanism.as_mut()
            {
                mechanism.connect_proxy = Some(proxy.session());
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        let _ = plan;
    }

    /// Whether the egress proxy ended while the process was still running.
    pub(crate) fn egress_proxy_lost(&mut self) -> bool {
        #[cfg(target_os = "linux")]
        return self
            .namespaced_report_source()
            .is_some_and(|source| source.proxy_lost.load(std::sync::atomic::Ordering::Relaxed))
            || self.destinations.as_ref().is_some_and(|d| d.is_lost());
        #[cfg(any(target_os = "macos", windows))]
        {
            self.refresh_proxy_state();
            self.connect_proxy.as_ref().is_some_and(|p| p.is_lost())
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        false
    }

    /// The namespaced session's report source (`Some` only for a
    /// `linux-namespaced` spawn) — cloned Arcs, so the caller's handle
    /// reads the live counters until the proxy exits. Refreshes the
    /// `proxy_lost` flag from the proxy handle first, so exit paths
    /// that did not go through `wait_for_natural_exit` still report a
    /// supervision loss.
    #[cfg(target_os = "linux")]
    pub(crate) fn namespaced_report_source(&mut self) -> Option<NamespacedReportSource> {
        self.refresh_proxy_state();
        self.namespaced_report.clone()
    }

    /// Refresh `self`'s `proxy_lost` flag from the (possibly already
    /// finalized) proxy handle — used by exit paths that did not go
    /// through `wait_for_natural_exit`.
    #[cfg(target_os = "linux")]
    pub(crate) fn refresh_proxy_state(&mut self) {
        // Proxy completion is supervision loss only while the leader is
        // live; after leader exit it is ordinary teardown ordering.
        let proxy_finished = self
            .namespaced
            .as_ref()
            .is_some_and(|ns| ns.proxy.is_finished());
        let leader_live = !self.reaped && matches!(self.exited_unreaped(), Ok(false));
        if proxy_finished
            && leader_live
            && let Some(ns) = self.namespaced.as_mut()
        {
            ns.proxy_lost
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        if leader_live
            && let Some(supervisor) = &self.destinations
            && supervisor.has_failed()
        {
            supervisor.mark_lost();
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub(crate) fn refresh_proxy_state(&mut self) {
        #[cfg(any(target_os = "macos", windows))]
        if self.connect_proxy.as_ref().is_some_and(|p| p.has_ended())
            && matches!(self.leader_has_exited(), Ok(false))
            && let Some(proxy) = &self.connect_proxy
        {
            proxy.mark_lost();
        }
    }

    /// Process group id captured at spawn (`process_group(0)` ⇒ pgid ==
    /// child pid). Unlike a fresh `id()` read, this stays a valid group
    /// target after the leader has exited: the group persists while any
    /// descendant still belongs to it. A reaped leader yields `None`:
    /// the freed pid/pgid may have been recycled into an unrelated
    /// process group that must not be signaled.
    #[cfg(unix)]
    pub(super) fn process_group_id(&self) -> Option<u32> {
        (self.pgid != 0 && !self.reaped).then_some(self.pgid)
    }

    /// True when the leader has exited but not yet been reaped. The
    /// `WNOWAIT` probe reports the exit while keeping the zombie, so the
    /// pid — and the process-group id the sweep names — stays reserved
    /// until a real wait consumes it. `waitid` is the call where
    /// `WNOWAIT` is specified (its effect on `waitpid` is unspecified);
    /// under `WNOHANG` it returns 0 for both a report and "nothing to
    /// report", so `si_pid` distinguishes the two. EINTR is retried — a
    /// caught signal landing mid-probe is not evidence of state
    /// (`sweep_group_after_exit`'s poll retries the same transient state).
    /// A probe failure such as ECHILD (the pid is not, or is no longer,
    /// a waitable child) is surfaced as `Err`: it is not evidence of a
    /// still-running leader, and reporting "running" for it would loop
    /// a dead launch forever.
    #[cfg(unix)]
    fn exited_unreaped(&self) -> std::io::Result<bool> {
        let Some(pid) = self.id() else {
            return Ok(false);
        };
        pid_exited_unreaped(pid)
    }

    /// "Has the leader exited?" for a caller that cannot borrow the child
    /// because a wait future holds it — the wait loop asks it when the relay
    /// ends before [`ExitObserved`] is set. The pid is only probed while
    /// that flag is unset, i.e. before the wait reaps the leader and frees
    /// the pid. Unix only: elsewhere the probe answers `false` and the
    /// flag alone decides.
    pub(crate) fn leader_exit_probe(&self) -> impl Fn() -> bool + Send + use<> {
        #[cfg(unix)]
        let pid = if self.reaped { None } else { self.id() };
        #[cfg(windows)]
        let windows_child = match &self.inner {
            RunningChildInner::Windows(child) => Some(std::sync::Arc::clone(child)),
            _ => None,
        };
        move || {
            #[cfg(unix)]
            {
                pid.is_some_and(|pid| matches!(pid_exited_unreaped(pid), Ok(true)))
            }
            #[cfg(windows)]
            {
                windows_child
                    .as_ref()
                    .is_some_and(|child| matches!(child.try_wait(), Ok(Some(_))))
            }
            #[cfg(not(any(unix, windows)))]
            {
                false
            }
        }
    }

    /// A pending descendant sweep can mask the leader's already available
    /// status in `try_wait`. Observe that fact before forcing shutdown.
    pub(crate) fn leader_has_exited(&mut self) -> std::io::Result<bool> {
        #[cfg(unix)]
        {
            Ok(self.reaped || self.exited_unreaped()?)
        }
        #[cfg(not(unix))]
        {
            self.try_wait().map(|status| status.is_some())
        }
    }

    /// SIGKILL the child's whole process group by the pgid captured at
    /// spawn, then sweep descendants that escaped the group via
    /// `setpgid`/`setsid` while their ancestry is still inspectable.
    /// Harmless once the group is empty — the group kill is skipped
    /// once the leader has been reaped, since the freed pid/pgid could
    /// by then name a recycled group belonging to someone else.
    ///
    /// The lifetime cgroup is different: its member list is the
    /// authoritative, pid-recycle-safe record of this launch's
    /// descendants (`cgroup.kill` is atomic over the subtree, and the
    /// fallback re-verifies membership per pid). It is swept even
    /// after the leader was reaped — a reaped leader says nothing
    /// about orphaned members still alive in the cgroup.
    #[cfg(unix)]
    fn descendant_sweep(&self) -> DescendantSweep {
        DescendantSweep {
            leader_pid: self.id(),
            pgid: self.pgid,
            reaped: self.reaped,
            #[cfg(target_os = "linux")]
            lifetime_cgroup: self.lifetime_cgroup.as_ref().map(|cg| cg.view()),
        }
    }

    #[cfg(unix)]
    fn kill_descendants(&self) {
        self.start_descendant_sweep().wait_sync();
    }

    /// Start this child's sweep generation, or join the one already
    /// active. The returned completion is independent of Tokio task
    /// cancellation: a caller deadline can drop the wait future, while
    /// the detached worker still finishes the capture/kill sequence.
    #[cfg(unix)]
    fn start_descendant_sweep(&self) -> std::sync::Arc<DescendantSweepRun> {
        let sweep = self.descendant_sweep();
        let inline = sweep.is_noop();
        self.sweep_coordinator.start(move || sweep.run(), inline)
    }

    pub async fn kill(&mut self) -> std::io::Result<()> {
        // Supervision ends with the kill decision: abort the egress
        // proxy and close the TUN now — not at Drop — so a killed
        // workload's egress device dies with the kill rather than at
        // report-write time. The abort is awaited so the task cannot
        // still be mid-commit when the audit sink's teardown runs.
        // A proxy that ended before this is a loss, and no longer
        // recognizable as one after it.
        self.refresh_proxy_state();
        self.quiesce_proxy().await;
        #[cfg(target_os = "linux")]
        if let Some(lifetime) = &self.namespaced_lifetime_boundary {
            lifetime.terminate();
        }
        #[cfg(unix)]
        let result = {
            let sweep_run = self.start_descendant_sweep();
            // Signal first, then wait for the leader to become an unreaped
            // zombie. Only after the post-exit sweep passes complete may
            // `wait` reap it; reaping earlier would free the pid/pgid while
            // descendants still needed signaling.
            sweep_run.wait_async().await;
            // A completed Tokio child keeps its cached status but no longer
            // has a PID for waitid. The remaining cgroup sweep above is still
            // meaningful after a reap.
            if self.reaped {
                #[cfg(target_os = "linux")]
                self.collect_linux_descendants().await?;
                return Ok(());
            }
            {
                let RunningChildInner::Tokio(child) = &mut self.inner;
                child.start_kill()?;
            }
            let mut delay = std::time::Duration::from_millis(5);
            loop {
                match self.exited_unreaped() {
                    Ok(true) => break,
                    Ok(false) => {}
                    Err(e) => return Err(e),
                }
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(std::time::Duration::from_millis(100));
            }
            let first = self.start_descendant_sweep();
            first.wait_async().await;
            self.post_exit_sweep_first = Some(first);
            let second = self.start_descendant_sweep();
            second.wait_async().await;
            self.post_exit_sweep_second = Some(second);
            let RunningChildInner::Tokio(child) = &mut self.inner;
            child.wait().await.map(|_| ())
        };
        #[cfg(windows)]
        let result = match &mut self.inner {
            RunningChildInner::Tokio(child) => child.kill().await,
            #[cfg(target_os = "windows")]
            RunningChildInner::Windows(child) => {
                let c = child.clone();
                tokio::task::spawn_blocking(super::super::cleanup_executor::owned_work(move || {
                    c.kill()
                }))
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?
            }
        };
        #[cfg(unix)]
        if result.is_ok() {
            self.reaped = true;
            self.finish_session_stdout();
            #[cfg(target_os = "linux")]
            self.collect_linux_descendants().await?;
        }
        result
    }

    #[cfg(target_os = "linux")]
    fn collect_linux_descendants_once(
        &self,
        deadline: std::time::Instant,
    ) -> std::io::Result<bool> {
        if let Some(lifetime) = &self.namespaced_lifetime_boundary {
            lifetime.terminate();
            match lifetime.finished() {
                Ok(false) => return Ok(false),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => return Ok(false),
                Ok(true) => {}
                Err(e) => return Err(e),
            }
        }
        if let Some(boundary) = &self.guest_pid_namespace
            && !boundary.collect_before(deadline)?
        {
            return Ok(false);
        }
        match &self.lifetime_cgroup {
            Some(group) => group.view().subtree_populated().map(|live| !live),
            None => Ok(true),
        }
    }

    /// The leader must have been reaped through its Tokio handle first.
    /// Keep the boundary on the child across awaits so a cancelled wait can
    /// resume collecting the same adopted descendants with the pins held.
    #[cfg(target_os = "linux")]
    async fn collect_linux_descendants(&mut self) -> std::io::Result<()> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !self.collect_linux_descendants_once(deadline)? {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "descendant cleanup unconfirmed at deadline",
                ));
            }
            tokio::time::sleep(remaining.min(std::time::Duration::from_millis(10))).await;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn finish_linux_descendants(&mut self) -> std::io::Result<()> {
        if self.reaped {
            // The leader's wait already ran its bounded collection. Publish
            // the result now and let the independent owner continue retrying.
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(10);
            if !self.collect_linux_descendants_once(deadline)? {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "descendant cleanup still unconfirmed after leader reap",
                ));
            }
        } else if self.guest_pid_namespace.is_some()
            || self.namespaced_lifetime_boundary.is_some()
            || self.lifetime_cgroup.is_some()
        {
            // A wait error can reach final publication before a status was
            // cached. The direct child's handle must remain its only reaper.
            return self.kill().await;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn owns_guest_pid_namespace(&self) -> bool {
        self.guest_pid_namespace.is_some()
    }

    /// Wait for the child to exit without sending SIGKILL first.
    ///
    /// Use this whenever the caller must observe the child's own lifetime
    /// (`mcp-writ run` / `mcp-secure-runner` select, self-test EACCES/SIGSYS,
    /// SIGTERM/SIGINT grace). [`Self::wait`] tears down the process group and
    /// must not be polled as "wait until the MCP server exits".
    ///
    /// After a natural exit is observed the process group is still torn
    /// down: descendants the exited leader spawned (direct children,
    /// detached grandchildren) must not outlive the session. The exit is
    /// detected without reaping (`WNOWAIT` leaves the zombie) so the
    /// retained pgid still names the live group when it is signaled —
    /// the leader is reaped only afterwards. `reaped` is marked only
    /// after this sweep so no later path can signal a recycled
    /// process-group id.
    ///
    /// On a namespaced launch the wait additionally polls the egress
    /// proxy task: its completion while the leader still runs is a
    /// fail-closed supervision loss — reported as
    /// `NaturalExit::SupervisionLost` so the caller kills the tree
    /// rather than leave it without an egress enforcement point.
    pub async fn wait_for_natural_exit(&mut self) -> NaturalExit {
        let exit_observed = ExitObserved::default();
        self.wait_for_natural_exit_observing(&exit_observed).await
    }

    /// [`Self::wait_for_natural_exit`] for a caller that races this wait
    /// against the relay. `exit_observed` is set once the leader's own exit
    /// has been seen, which is before the teardown below it: ending the
    /// descendants closes the workload's stdout, so the relay can finish
    /// while this future is still collecting them. Because the flag remains
    /// set after that first successful exit, callers must pass a fresh
    /// `ExitObserved` for every child rather than reuse one across launches.
    pub async fn wait_for_natural_exit_observing(
        &mut self,
        exit_observed: &ExitObserved,
    ) -> NaturalExit {
        let result = self.wait_for_leader_exit(exit_observed).await;
        #[cfg(unix)]
        if let NaturalExit::Exited(Ok(_)) = result {
            // Also covers a leader whose exit no pre-reap probe reported.
            exit_observed.set();
            self.reaped = true;
            self.finish_session_stdout();
            #[cfg(target_os = "linux")]
            if let Err(e) = self.collect_linux_descendants().await {
                tracing::warn!("descendant collection after leader exit: {e}");
            }
        }
        result
    }

    async fn wait_for_leader_exit(&mut self, exit_observed: &ExitObserved) -> NaturalExit {
        // Namespaced launches poll the egress proxy alongside the
        // leader's exit — the proxy poll wraps the entire wait
        // (including the WNOWAIT sweep), so a dead proxy is observed
        // even while the leader lives. `ns` is taken out of `self` so
        // the select arm's borrow does not conflict with the inner
        // wait's.
        #[cfg(target_os = "linux")]
        if let Some(ns) = self.namespaced.as_mut() {
            enum NsWait {
                Status(std::io::Result<std::process::ExitStatus>),
                Lost,
            }
            if ns.proxy_finished {
                if ns.proxy_lost.load(std::sync::atomic::Ordering::Relaxed) {
                    return NaturalExit::SupervisionLost(EGRESS_PROXY_LOST);
                }
                // The first wait classified proxy completion as ordinary
                // post-exit teardown. Its JoinHandle is consumed now, so later
                // waits resume the recorded natural-exit path instead of
                // letting handle state change the classification.
                let status = linux_wait_inner_natural_fields(
                    &mut self.inner,
                    self.pgid,
                    &mut self.reaped,
                    &self.lifetime_cgroup,
                    &self.sweep_coordinator,
                    exit_observed,
                )
                .await;
                return NaturalExit::Exited(status);
            }
            let outcome = {
                tokio::select! {
                    status = linux_wait_inner_natural_fields(
                        &mut self.inner,
                        self.pgid,
                        &mut self.reaped,
                        &self.lifetime_cgroup,
                        &self.sweep_coordinator,
                        exit_observed,
                    ) => NsWait::Status(status),
                    _ = &mut ns.proxy => NsWait::Lost,
                }
            };
            if let Some(ns) = self.namespaced.as_mut()
                && matches!(outcome, NsWait::Lost)
            {
                ns.proxy_finished = true;
            }
            match outcome {
                NsWait::Lost => {
                    // A leader already observed as exited makes proxy
                    // completion part of teardown ordering, not supervision
                    // loss. Continue the sweep and return the leader status.
                    if self.reaped || matches!(self.exited_unreaped(), Ok(true)) {
                        let status = linux_wait_inner_natural_fields(
                            &mut self.inner,
                            self.pgid,
                            &mut self.reaped,
                            &self.lifetime_cgroup,
                            &self.sweep_coordinator,
                            exit_observed,
                        )
                        .await;
                        return NaturalExit::Exited(status);
                    }
                    if let Some(ns) = self.namespaced.as_ref() {
                        ns.proxy_lost
                            .store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    return NaturalExit::SupervisionLost(EGRESS_PROXY_LOST);
                }
                NsWait::Status(status) => return NaturalExit::Exited(status),
            }
        }
        #[cfg(target_os = "linux")]
        if !self.reaped {
            let failed = self.destinations.as_ref().map(|d| d.failed());
            let failed = async move {
                match failed {
                    Some(failed) => failed.await,
                    None => std::future::pending().await,
                }
            };
            let sweep = linux_sweep_group_after_exit(
                &self.inner,
                self.pgid,
                self.reaped,
                &self.lifetime_cgroup,
                &self.sweep_coordinator,
                exit_observed,
            );
            tokio::pin!(sweep);
            tokio::select! {
                () = &mut sweep => {}
                () = failed => {
                    // With the process gone, the end of its supervisor is no loss.
                    if !matches!(self.exited_unreaped(), Ok(true)) {
                        if let Some(supervisor) = &self.destinations {
                            supervisor.mark_lost();
                        }
                        return NaturalExit::SupervisionLost(EGRESS_PROXY_LOST);
                    }
                    sweep.await;
                }
            }
        }
        #[cfg(all(unix, not(target_os = "linux")))]
        if !self.reaped {
            let mut swept = false;
            #[cfg(target_os = "macos")]
            if let Some(proxy) = &self.connect_proxy {
                tokio::select! {
                    () = self.sweep_group_after_exit(exit_observed) => swept = true,
                    () = proxy.ended() => {
                        // With the process gone, the end of its proxy is no loss.
                        if !matches!(self.exited_unreaped(), Ok(true)) {
                            proxy.mark_lost();
                            return NaturalExit::SupervisionLost(EGRESS_PROXY_LOST);
                        }
                    }
                }
            }
            if !swept {
                self.sweep_group_after_exit(exit_observed).await;
            }
        }
        let status = match &mut self.inner {
            RunningChildInner::Tokio(child) => child.wait().await,
            #[cfg(target_os = "windows")]
            RunningChildInner::Windows(child) => {
                let c = child.clone();
                let mut exited = tokio::task::spawn_blocking(
                    super::super::cleanup_executor::owned_work(move || c.wait()),
                );
                let mut first = None;
                if let Some(proxy) = &self.connect_proxy {
                    tokio::select! {
                        biased;
                        status = &mut exited => first = Some(status),
                        () = proxy.ended() => {
                            // With the process gone, the end of its proxy is no loss.
                            if !matches!(child.try_wait(), Ok(Some(_))) {
                                proxy.mark_lost();
                                return NaturalExit::SupervisionLost(EGRESS_PROXY_LOST);
                            }
                        }
                    }
                }
                let exited = match first {
                    Some(status) => status,
                    None => exited.await,
                }
                .unwrap_or_else(|e| Err(std::io::Error::other(e.to_string())));
                match exited {
                    Ok(status) => {
                        // Publish before the Job is finished: ending the
                        // descendants is what lets the relay reach EOF, and
                        // that EOF must not read as the relay closing first.
                        exit_observed.set();
                        let c = child.clone();
                        // Descendants may still hold the workload's stdout.
                        // Terminating them lets the relay read buffered bytes to
                        // EOF while preserving the leader's own exit code.
                        tokio::task::spawn_blocking(super::super::cleanup_executor::owned_work(
                            move || c.finish_job().map_err(std::io::Error::other),
                        ))
                        .await
                        .unwrap_or_else(|e| Err(std::io::Error::other(e.to_string())))
                        .map(|()| status)
                    }
                    Err(e) => Err(e),
                }
            }
        };
        NaturalExit::Exited(status)
    }

    /// Stop a launch's egress proxy deterministically: abort the task
    /// and await its cancellation, then close the parent's TUN handle of
    /// a namespaced one. Wait paths call this before audit-sink
    /// teardown so a late proxy commit cannot race the channel close
    /// (a `channel_closed` commit error would read as an audit fault
    /// when it is really teardown ordering). No-op for a launch without one, and after a previous `kill`/`quiesce`
    /// already took the runtime.
    pub(crate) async fn quiesce_proxy(&mut self) {
        #[cfg(target_os = "linux")]
        {
            // Keep the runtime installed across the await: cancellation can
            // then retry the same proxy join instead of losing the handle.
            if let Some(ns) = self.namespaced.as_mut()
                && !ns.proxy.is_finished()
            {
                ns.proxy.abort();
                let _ = (&mut ns.proxy).await;
            }
            if let Some(ns) = self.namespaced.take() {
                drop(ns.tun);
            }
            if let Some(supervisor) = self.destinations.as_mut() {
                supervisor.stop().await;
            }
        }
        #[cfg(any(target_os = "macos", windows))]
        if let Some(proxy) = self.connect_proxy.as_mut() {
            proxy.stop().await;
        }
    }

    /// Poll until the leader has exited but is still an unreaped zombie,
    /// then sweep the process group while the pid — and the pgid the group
    /// kill names — is still reserved. The inner `wait` afterwards reaps
    /// the leader. An undetectable exit (e.g. reaped elsewhere) skips the
    /// sweep: a freed pgid must never be signaled.
    ///
    /// The probe is deliberately a cancellable `WNOHANG` poll rather than
    /// a blocking `waitid` on a detached thread: cancellation of this
    /// future must not leave an unowned reaper that can consume the
    /// leader behind Tokio's back and strand the later `wait`/`kill`
    /// state machine. The sweep itself still runs on the coordinated
    /// detached worker; cancelling this future abandons only the join.
    #[cfg(all(unix, not(target_os = "linux")))]
    async fn sweep_group_after_exit(&self, exit_observed: &ExitObserved) {
        let mut delay = std::time::Duration::from_millis(5);
        // Listening before the first probe: an exit after a probe always
        // signals.
        let mut child_signal = ChildExitSignal::open();
        loop {
            match self.exited_unreaped() {
                Ok(true) => break,
                Ok(false) => {}
                Err(_) => return,
            }
            tokio::select! {
                () = exit_observed.next_probe(delay) => {}
                () = child_signal.signalled() => {}
            }
            delay = (delay * 2).min(std::time::Duration::from_millis(250));
        }
        // Publish before the sweep: killing the descendants is what lets the
        // relay reach EOF, and that EOF must not read as the relay closing first.
        exit_observed.set();
        // This is an async wait path: join the coordinated worker
        // through the watch channel rather than blocking a Tokio
        // runtime worker on the condvar. Cancelling this future
        // abandons only the wait — the sweep thread still completes.
        self.start_descendant_sweep().wait_async().await;
    }

    /// Join (or start) the post-exit sweep generation for this zombie
    /// without blocking the polling thread. `second` selects the cleanup
    /// retry pass; normal polls share the first generation.
    #[cfg(unix)]
    fn post_exit_sweep_done(&mut self, second: bool) -> bool {
        if self.sweep_coordinator.active_run().is_some() {
            return false;
        }
        if second {
            if self.post_exit_sweep_second.is_none() {
                let run = self.start_descendant_sweep();
                self.post_exit_sweep_second = Some(run);
            }
            self.post_exit_sweep_second
                .as_ref()
                .is_some_and(|run| run.is_done())
        } else {
            if self.post_exit_sweep_first.is_none() {
                let run = self.start_descendant_sweep();
                self.post_exit_sweep_first = Some(run);
            }
            self.post_exit_sweep_first
                .as_ref()
                .is_some_and(|run| run.is_done())
        }
    }

    /// Non-blocking poll for a natural exit (no SIGKILL).
    ///
    /// On Unix the `WNOWAIT` probe is authoritative and the inner
    /// `try_wait` runs only when it reports the leader *exited*: a
    /// leader that exits between a "still running" probe and an
    /// unconditional inner reap would free its pid — and the pgid the
    /// sweep names — while no descendant sweep ever ran, letting
    /// detached descendants outlive the session. The probe keeps the
    /// zombie (`WNOWAIT`), so an exit that lands after the probe is
    /// reported by the next poll instead: `exited → sweep while the
    /// pgid is still pinned → reap` is the only order this method
    /// produces.
    pub fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        #[cfg(unix)]
        if !self.reaped {
            if !self.exited_unreaped()? {
                // Leader alive at probe time: report "still running"
                // rather than let the inner call reap an exit that
                // landed after the probe. The zombie the next poll
                // sees keeps the pgid reserved for the sweep. A probe
                // that could not answer at all surfaces as `Err`
                // above — it is not proof of life.
                return Ok(None);
            }
            // The zombie pins its pid — and the pgid the group kill
            // names — so the sweep provably targets this launch's
            // descendants. Polling must stay non-blocking: report pending
            // while the sweep generation runs, and reap only after it ends.
            if !self.post_exit_sweep_done(false) {
                return Ok(None);
            }
        }
        self.try_wait_inner()
    }

    /// After a pending poll, wake as soon as the observed zombie's sweep
    /// finishes. An already-finished generation can be polled immediately;
    /// a live leader or a guest still collecting adoptees needs a timed poll.
    #[cfg(unix)]
    pub(crate) fn polled_exit_sweep(&self) -> Option<impl Future<Output = ()> + Send + use<>> {
        if self.reaped || !matches!(self.exited_unreaped(), Ok(true)) {
            return None;
        }
        let run = self
            .sweep_coordinator
            .active_run()
            .or_else(|| self.post_exit_sweep_first.clone());
        Some(async move {
            if let Some(run) = run {
                run.wait_async().await;
            }
        })
    }

    /// Cleanup-path variant of [`Self::try_wait`] used when the caller is
    /// about to release session pins. On Unix the leader's unreaped zombie
    /// still pins the process-group id, so retry the descendant sweep before
    /// the inner status call reaps it; after the reap the same numeric pgid
    /// can no longer be signaled safely. The probe therefore never treats
    /// leader exit alone as descendant cleanup. Windows descendant teardown
    /// is Job-wide and is retried asynchronously by the caller's bounded
    /// `kill` attempts.
    pub(crate) fn try_wait_after_descendant_retry(
        &mut self,
    ) -> std::io::Result<Option<std::process::ExitStatus>> {
        #[cfg(unix)]
        if !self.reaped {
            if !self.exited_unreaped()? {
                return Ok(None);
            }
            // The zombie pins the pgid across both passes. A descendant
            // forked or observed between them is still inside this launch's
            // group/lineage window; once the inner call reaps the leader,
            // that numeric group must never be signaled again.
            if !self.post_exit_sweep_done(false) || !self.post_exit_sweep_done(true) {
                return Ok(None);
            }
        }
        self.try_wait_inner()
    }

    fn try_wait_inner(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        let status = match &mut self.inner {
            RunningChildInner::Tokio(child) => child.try_wait(),
            #[cfg(target_os = "windows")]
            RunningChildInner::Windows(child) => child.try_wait(),
        };
        #[cfg(unix)]
        if matches!(status, Ok(Some(_))) {
            self.reaped = true;
            self.finish_session_stdout();
            #[cfg(target_os = "linux")]
            match self.collect_linux_descendants_once(
                std::time::Instant::now() + std::time::Duration::from_millis(10),
            ) {
                // Tokio retains the leader's exit status for the next poll.
                Ok(false) => return Ok(None),
                Ok(true) => {}
                Err(e) => tracing::warn!("descendant collection after leader exit: {e}"),
            }
        }
        status
    }

    /// Tear down the process group, then reap.
    ///
    /// Do not use this to observe a live MCP server: the first poll sends
    /// SIGKILL. After [`Self::kill`] or when abandoning the child, this keeps
    /// the PID allocated until leftovers are signaled.
    pub async fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        // The sweep must finish while the leader's zombie/pid still pins
        // the pgid: it owns the group signal now, so reaping before its
        // completion would reopen the recycled-pgid window this ordering
        // exists to close.
        #[cfg(unix)]
        let sweep_run = self.start_descendant_sweep();
        let status = match &mut self.inner {
            RunningChildInner::Tokio(child) => {
                #[cfg(unix)]
                {
                    sweep_run.wait_async().await;
                    // The group kill is the primary teardown; this direct
                    // fallback is safe only because capture and group
                    // escalation have already completed.
                    let _ = child.start_kill();
                    child.wait().await
                }
                #[cfg(windows)]
                child.wait().await
            }
            #[cfg(target_os = "windows")]
            RunningChildInner::Windows(child) => {
                let c = child.clone();
                tokio::task::spawn_blocking(super::super::cleanup_executor::owned_work(move || {
                    c.wait()
                }))
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?
            }
        };
        #[cfg(unix)]
        if status.is_ok() {
            self.reaped = true;
            self.finish_session_stdout();
            #[cfg(target_os = "linux")]
            self.collect_linux_descendants().await?;
        }
        status
    }

    /// Whether the backend can prove no workload descendant remains active.
    /// Linux uses the lifetime cgroup roster when that authoritative boundary
    /// is armed; Windows uses the owning Job's active-process accounting,
    /// which aggregates nested child jobs. The process-group/macOS fallback
    /// cannot prove this condition, so it answers `false` and cleanup keeps
    /// the session pins rather than widening the entrypoint replace window.
    pub(crate) fn descendant_cleanup_state(&self) -> DescendantCleanupState {
        #[cfg(target_os = "linux")]
        {
            if let Some(boundary) = &self.guest_pid_namespace {
                if !self.reaped {
                    return DescendantCleanupState::Unconfirmed;
                }
                let deadline = std::time::Instant::now() + std::time::Duration::from_millis(10);
                return match boundary.collect_before(deadline) {
                    Ok(true) => DescendantCleanupState::ConfirmedEmpty,
                    Ok(false) => DescendantCleanupState::Live,
                    Err(_) => DescendantCleanupState::Unconfirmed,
                };
            }
            if let Some(lifetime) = &self.namespaced_lifetime_boundary {
                if !self.reaped {
                    return DescendantCleanupState::Unconfirmed;
                }
                match lifetime.finished() {
                    Ok(true) => {}
                    Ok(false) => return DescendantCleanupState::Live,
                    Err(_) => return DescendantCleanupState::Unconfirmed,
                }
            }
            match &self.lifetime_cgroup {
                Some(cg) => match cg.view().subtree_populated() {
                    Ok(false) => DescendantCleanupState::ConfirmedEmpty,
                    Ok(true) => DescendantCleanupState::Live,
                    Err(_) => DescendantCleanupState::Unconfirmed,
                },
                None if self.namespaced_lifetime_boundary.is_some() => {
                    DescendantCleanupState::ConfirmedEmpty
                }
                None => DescendantCleanupState::Unsupported,
            }
        }
        #[cfg(target_os = "windows")]
        {
            match &self.inner {
                RunningChildInner::Windows(child) => match child.active_job_processes() {
                    Ok(0) => DescendantCleanupState::ConfirmedEmpty,
                    Ok(_) => DescendantCleanupState::Live,
                    Err(_) => DescendantCleanupState::Unconfirmed,
                },
                RunningChildInner::Tokio(_) => DescendantCleanupState::Unsupported,
            }
        }
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            DescendantCleanupState::Unsupported
        }
    }

    pub fn id(&self) -> Option<u32> {
        match &self.inner {
            RunningChildInner::Tokio(child) => child.id(),
            #[cfg(target_os = "windows")]
            RunningChildInner::Windows(child) => child.id(),
        }
    }

    #[cfg(unix)]
    pub fn signal(&self, sig: i32) -> std::io::Result<()> {
        if let Some(pgid) = self.process_group_id() {
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let ret = unsafe { libc::kill(-(pgid as i32), sig) };
            if ret != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "child already reaped or has no process group",
            ))
        }
    }
}
/// The namespaced session facts the launch report finalizes with —
/// `ProxyStats` and `proxy_lost` are `Arc`-shared, so cloning the
/// handle keeps reading the live values through report-write time.
#[cfg(target_os = "linux")]
#[derive(Clone)]
pub struct NamespacedReportSource {
    pub stats: crate::warden::namespaced::ProxyStats,
    pub sandbox_applied: Option<bool>,
    /// Shared flag — `wait_for_natural_exit`/`refresh_proxy_state` set
    /// it when the proxy ended while the workload still ran.
    pub proxy_lost: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for RunningChild {
    fn drop(&mut self) {
        // A namespaced launch's supervision ends with the child: abort
        // the proxy task and close the TUN — the abort cascades through
        // `run_proxy`'s JoinSets to every sub-task (reader, writer,
        // gate, udp, backend pumps), so no detached task keeps the
        // cloned TUN fd (or its netns pin) alive. The workload's egress
        // is never left attached to an unwatched fd.
        #[cfg(target_os = "linux")]
        if let Some(ns) = self.namespaced.take() {
            ns.proxy.abort();
            drop(ns.tun);
        }
        #[cfg(unix)]
        self.kill_descendants();
        #[cfg(target_os = "linux")]
        unregister_launch_root(self.pgid);
        match &mut self.inner {
            RunningChildInner::Tokio(child) => {
                let _ = child.start_kill();
            }
            #[cfg(target_os = "windows")]
            RunningChildInner::Windows(child) => {
                let _ = child.kill();
            }
        }
        #[cfg(target_os = "linux")]
        if let Some(lifetime) = self.namespaced_lifetime_boundary.take() {
            lifetime.collect_on_drop();
        }
        // The Tokio child field drops before guest_pid_namespace. Its last
        // signal therefore runs while the leader is still pinned. The guest
        // token's Drop then reaps remaining children even on cancellation.
    }
}

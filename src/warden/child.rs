//! Child process lifecycle management.
//!
//! [`ChildProcess`] is the unified synchronous child type; [`RunningChild`]
//! wraps a spawned child for async proxying. Both preserve the wait/kill
//! contract: `wait` / `kill` / `Drop` tear down the child's process group
//! (SIGKILL on unix) before reaping. `wait_for_natural_exit` and `try_wait`
//! observe the child's own lifetime without signaling the leader — but once
//! a natural exit is observed the retained process group is still killed, so
//! descendants the leader spawned cannot outlive the session.

#[cfg(target_os = "linux")]
use super::cgroup::{CgroupView, LifetimeCgroup};
#[cfg(target_os = "macos")]
use super::macos_sandbox;
#[cfg(target_os = "windows")]
use super::windows_sandbox;

#[cfg(unix)]
mod reap;
#[cfg(all(unix, test))]
mod tests;

#[cfg(unix)]
use reap::kill_unix_process_group;
#[cfg(target_os = "linux")]
use reap::{arm_child_subreaper, kill_orphan_descendants};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use reap::{capture_frozen_descendants, kill_process_identities};

/// Freeze, capture, and kill a Unix launch tree in one ordering-safe
/// best-effort pass: descendants are identity-validated before direct
/// signals, and the group kill happens only after the capture phase.
/// macOS shares this helper outside the child module because its
/// synchronous sandbox child type has the same teardown contract.
#[cfg(target_os = "macos")]
pub(super) fn freeze_kill_unix_descendants(root_pid: u32, pgid: u32) {
    let descendants = capture_frozen_descendants(root_pid, pgid);
    kill_unix_process_group(pgid);
    kill_process_identities(&descendants);
}

/// Unregister a torn-down launch's leader pid — the orphan sweep
/// skips registered leaders, so a stale entry would shield a
/// recycled pid. `pub(crate)` for spawn paths whose post-registration
/// failure arms tear a child down outside `StdChild`/`RunningChild`.
#[cfg(target_os = "linux")]
pub(crate) fn unregister_launch_root(pid: u32) {
    reap::unregister_launch_root(pid);
}

/// `Command::spawn` + launch-root registration under the orphan-sweep
/// lock — see [`reap::spawn_and_register`]. `launch_tag` is the value
/// `apply_unix_process_*` stamped into the child's environment and
/// returned to the caller. No-op registration off unix (no orphan
/// sweep exists there).
#[cfg(unix)]
pub(crate) fn spawn_and_register<T>(
    spawn: impl FnOnce() -> std::io::Result<T>,
    pid: impl FnOnce(&T) -> u32,
    launch_tag: u64,
) -> std::io::Result<T> {
    reap::spawn_and_register(spawn, pid, launch_tag)
}

#[cfg(not(unix))]
pub(crate) fn spawn_and_register<T>(
    spawn: impl FnOnce() -> std::io::Result<T>,
    pid: impl FnOnce(&T) -> u32,
    launch_tag: u64,
) -> std::io::Result<T> {
    let _ = (pid, launch_tag);
    spawn()
}

/// A `std::process::Child` plus its per-launch lifetime boundary.
///
/// On Linux, `lifetime_cgroup` is `Some` when the launch adopted the
/// child into a private cgroup v2 subtree — teardown then sweeps the
/// whole subtree (`cgroup.kill`), which reaches descendants a
/// `setsid`/`setpgid` escape or reparenting hid from the process-group
/// kill. `None` means the boundary is unarmed (hierarchy absent or
/// unwritable) and teardown relies on the group + `/proc` sweep alone.
pub struct StdChild {
    child: std::process::Child,
    #[cfg(target_os = "linux")]
    lifetime_cgroup: Option<LifetimeCgroup>,
    /// Set once `sweep_std_descendants` has run — keeps `Drop` from
    /// re-signaling a pgid the leader's reap may already have freed.
    #[cfg(unix)]
    teardown_done: bool,
}

#[cfg(unix)]
impl Drop for StdChild {
    fn drop(&mut self) {
        // A StdChild released without wait/kill still owns its
        // descendants: run the same teardown so nothing outlives the
        // handle and the leader's registry entry cannot shield a
        // recycled pid.
        if !self.teardown_done {
            sweep_std_descendants(self, false);
        }
    }
}

impl StdChild {
    /// Wrap a just-spawned child, recording the private cgroup it
    /// joined in `pre_exec` (verified by the caller's post-spawn
    /// `member` check) — the non-escapable descendant boundary the
    /// group kill alone cannot give.
    pub(crate) fn spawned(
        child: std::process::Child,
        #[cfg(target_os = "linux")] lifetime_cgroup: Option<LifetimeCgroup>,
    ) -> Self {
        // Re-registration is redundant on spawn_and_register paths —
        // `entry().or_insert` keeps the real launch tag, so the `0`
        // here only marks a leader that was never stamped.
        #[cfg(target_os = "linux")]
        reap::register_launch_root(child.id(), 0);
        Self {
            #[cfg(target_os = "linux")]
            lifetime_cgroup,
            #[cfg(unix)]
            teardown_done: false,
            child,
        }
    }

    /// Whether this child sits behind a kernel-enforced descendant-
    /// lifetime boundary — on Linux only a `lifetime_cgroup` adoption
    /// provides one; the process-group + `/proc` fallback sweep is
    /// best-effort and does not satisfy
    /// `sandbox.require_lifetime_boundary`. Off Linux a `StdChild`
    /// carries no boundary mechanism — every route that could carry
    /// the flag refuses before spawn, so no caller exists there.
    #[cfg(target_os = "linux")]
    pub(crate) fn has_lifetime_boundary(&self) -> bool {
        self.lifetime_cgroup.is_some()
    }
}

/// Unified child process type that works across all platforms.
///
/// On macOS/Linux, the child is a standard `std::process::Child`.
/// On Windows, an AppContainer-sandboxed process uses a custom `WindowsChild`
/// because `std::process::Child` cannot be constructed from raw handles in
/// stable Rust.
pub enum ChildProcess {
    Standard(StdChild),
    #[cfg(target_os = "macos")]
    Macos(macos_sandbox::MacosChild),
    #[cfg(target_os = "windows")]
    Windows(windows_sandbox::WindowsChild),
}

pub enum ChildStdin {
    Standard(std::process::ChildStdin),
    #[cfg(target_os = "windows")]
    Windows(std::fs::File),
}

pub enum ChildStdout {
    Standard(std::process::ChildStdout),
    #[cfg(target_os = "windows")]
    Windows(std::fs::File),
}

impl ChildProcess {
    /// Wait for the child process to exit.
    ///
    /// On unix this is not a bare `wait()`: the leader's exit is first
    /// observed without reaping (`WNOWAIT` keeps the zombie so its
    /// pid/pgid stay reserved), the process group / descendant sweep /
    /// cgroup members are torn down while the leader is still pinned,
    /// and only then is the leader reaped — descendants a natural exit
    /// orphaned cannot outlive the session.
    pub fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        match self {
            ChildProcess::Standard(child) => {
                #[cfg(unix)]
                sweep_std_descendants(child, true);
                child.child.wait()
            }
            #[cfg(target_os = "macos")]
            ChildProcess::Macos(child) => child.wait(),
            #[cfg(target_os = "windows")]
            ChildProcess::Windows(child) => child.wait(),
        }
    }

    /// Forcefully terminate the child process.
    pub fn kill(&mut self) -> std::io::Result<()> {
        match self {
            ChildProcess::Standard(child) => {
                #[cfg(unix)]
                sweep_std_descendants(child, false);
                child.child.kill()
            }
            #[cfg(target_os = "macos")]
            ChildProcess::Macos(child) => child.kill(),
            #[cfg(target_os = "windows")]
            ChildProcess::Windows(child) => child.kill(),
        }
    }

    /// Get the OS-assigned process ID.
    ///
    /// Returns `None` on Windows if the process handle is invalid.
    /// On other platforms, always returns `Some`.
    pub fn id(&self) -> Option<u32> {
        match self {
            ChildProcess::Standard(child) => Some(child.child.id()),
            #[cfg(target_os = "macos")]
            ChildProcess::Macos(child) => Some(child.id()),
            #[cfg(target_os = "windows")]
            ChildProcess::Windows(child) => child.id(),
        }
    }

    /// Take the child's stdin handle, leaving `None` in its place.
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        match self {
            ChildProcess::Standard(child) => child.child.stdin.take().map(ChildStdin::Standard),
            #[cfg(target_os = "macos")]
            ChildProcess::Macos(child) => child.stdin.take().map(ChildStdin::Standard),
            #[cfg(target_os = "windows")]
            ChildProcess::Windows(child) => child.stdin.take().map(ChildStdin::Windows),
        }
    }

    /// Take the child's stdout handle, leaving `None` in its place.
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        match self {
            ChildProcess::Standard(child) => child.child.stdout.take().map(ChildStdout::Standard),
            #[cfg(target_os = "macos")]
            ChildProcess::Macos(child) => child.stdout.take().map(ChildStdout::Standard),
            #[cfg(target_os = "windows")]
            ChildProcess::Windows(child) => child.stdout.take().map(ChildStdout::Windows),
        }
    }

    /// Check if stdin is available.
    pub fn has_stdin(&self) -> bool {
        match self {
            ChildProcess::Standard(child) => child.child.stdin.is_some(),
            #[cfg(target_os = "macos")]
            ChildProcess::Macos(child) => child.stdin.is_some(),
            #[cfg(target_os = "windows")]
            ChildProcess::Windows(child) => child.stdin.is_some(),
        }
    }

    /// Check if stdout is available.
    pub fn has_stdout(&self) -> bool {
        match self {
            ChildProcess::Standard(child) => child.child.stdout.is_some(),
            #[cfg(target_os = "macos")]
            ChildProcess::Macos(child) => child.stdout.is_some(),
            #[cfg(target_os = "windows")]
            ChildProcess::Windows(child) => child.stdout.is_some(),
        }
    }
}

/// Tear down the descendants of a [`StdChild`] before its leader is
/// reaped — the synchronous-path counterpart of
/// [`RunningChild::kill_descendants`].
///
/// `wait_mode` distinguishes the two callers: `kill` signals a possibly
/// live leader's group directly, while `wait` first blocks on a
/// `WNOWAIT` exit report so the group sweep provably runs while the
/// zombie still reserves the pgid (a leader that already exited
/// naturally must not leave orphans behind, and a *reaped* leader's
/// freed pgid must never be signaled).
#[cfg(unix)]
fn sweep_std_descendants(child: &mut StdChild, wait_mode: bool) {
    let pid = child.child.id() as libc::pid_t;
    child.teardown_done = true;
    if wait_mode {
        // Block until the leader reports exit while keeping the zombie
        // — mirrors `sweep_group_after_exit`; EINTR is retried.
        loop {
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let ret = unsafe {
                libc::waitid(
                    libc::P_PID,
                    pid as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOWAIT,
                )
            };
            if ret == 0 {
                break;
            }
            if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                // Could not observe the exit (already reaped, not our
                // child): skip the sweep — the pgid may be recycled.
                #[cfg(target_os = "linux")]
                unregister_launch_root(pid as u32);
                return;
            }
        }
    }
    // Capture and freeze before the first kill on both teardown paths.
    // When the leader already exited, the zombie still pins its pgid;
    // ancestry already lost to reparenting remains the documented macOS
    // residual, but group members are still covered by the signal below.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let descendants = capture_frozen_descendants(pid as u32, pid as u32);
    #[cfg(target_os = "linux")]
    if let Some(cg) = &child.lifetime_cgroup {
        if cg.kill_members() > 0 {
            tracing::warn!(
                "lifetime cgroup still lists workload members after \
                 the kill sweep — orphaned descendants may outlive \
                 this teardown"
            );
        }
    }
    // Group escalation comes first once capture/freeze has completed:
    // the leader and same-group members can no longer fork or reparent
    // new work while the frozen escapees are killed one by one.
    kill_unix_process_group(pid as u32);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    kill_process_identities(&descendants);
    #[cfg(target_os = "linux")]
    if child.lifetime_cgroup.is_none() {
        // The leader is already gone or dying: children it orphaned are
        // reparented onto this guard (`PR_SET_CHILD_SUBREAPER`), where
        // the group-scoped orphan sweep still reaches them. The root
        // walk above covered anything still parent-linked below the
        // leader's id.
        kill_orphan_descendants(pid as u32);
    }
    // The session's teardown ran: the leader no longer needs the
    // orphan sweep's protection (or its pid could shield a recycled
    // one).
    #[cfg(target_os = "linux")]
    unregister_launch_root(pid as u32);
}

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
}

/// PR-16 — the session facts a namespaced launch needs beside the
/// spawn config: the audit sink + correlation the proxy/DNS gate share
/// with the session's own records, and the resolved DNS upstream.
/// Platform-neutral so `Warden`'s spawn signatures need no `cfg`ed
/// parameter; it is only ever populated on Linux.
pub struct NamespacedLaunchCtx {
    /// The launch's correlation id — the proxy's `network_*` and the
    /// gate's `dns_*` records carry the same id the session's
    /// `server.*`/`guard.*` records do.
    pub launch_id: uuid::Uuid,
    /// The DNS upstream the embedded gate forwards to — the resolved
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
    pub(super) inner: RunningChildInner,
    /// Process group id captured at spawn — `process_group(0)` makes it
    /// equal to the child pid, and the group outlives its leader while
    /// any descendant still belongs to it. Kept separately because a
    /// fresh `id()` read is tied to the live (unreaped) handle: a leader
    /// that exited naturally may no longer resolve, yet its descendants
    /// are still killable through the group it left behind.
    #[cfg(unix)]
    pub(super) pgid: u32,
    /// Whether the leader has been reaped by `wait`/`try_wait`. Once
    /// reaped, the freed pid/pgid may name a recycled, unrelated
    /// process group — group signaling must stop.
    #[cfg(unix)]
    pub(super) reaped: bool,
    /// Serializes descendant sweep generations for this launch. Retry
    /// loops may time out and ask again, but they must never overlap two
    /// process-table scans/signal passes for the same child.
    #[cfg(unix)]
    pub(super) sweep_coordinator: DescendantSweepCoordinator,
    /// Linux only, `Some` only when the spawn armed the seccomp
    /// user-notification stage (`spawn_child_async_unotify`): the
    /// listener fd the child's `pre_exec` handed over. The consumer
    /// takes it and answers the notifications it reports — leaving it
    /// makes the kernel fail every watched syscall `ENOSYS`.
    pub(crate) unotify_listener: Option<std::fs::File>,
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
    #[cfg(target_os = "macos")]
    pub(super) _tmpdir: Option<macos_sandbox::PrivateTmpDir>,
}

pub(super) enum RunningChildInner {
    Tokio(Box<tokio::process::Child>),
    #[cfg(target_os = "windows")]
    Windows(std::sync::Arc<windows_sandbox::WindowsChild>),
}

/// Owned inputs for one Unix descendant sweep. The sweep runs on a
/// dedicated detached thread owned by [`DescendantSweepCoordinator`]:
/// caller cancellation can abandon the wait, but never the capture/kill
/// work itself.
#[cfg(unix)]
#[derive(Clone)]
struct DescendantSweep {
    leader_pid: Option<u32>,
    pgid: u32,
    reaped: bool,
    #[cfg(target_os = "linux")]
    lifetime_cgroup: Option<CgroupView>,
}

#[cfg(unix)]
impl DescendantSweep {
    /// Whether this generation has any signal work. A reaped leader
    /// forbids process-group/ancestry signaling; on macOS there is then
    /// no backend left for a retry to act on. Linux may still have the
    /// authoritative cgroup roster.
    fn is_noop(&self) -> bool {
        if !self.reaped {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            self.lifetime_cgroup.is_none()
        }
        #[cfg(not(target_os = "linux"))]
        {
            true
        }
    }

    fn run(self) {
        // Freeze and snapshot the parent-linked tree *before* any kill
        // that can end the leader: while the leader is still up a
        // `setsid`/`setpgid` escapee is still ppid-linked and
        // collectible. Killing the leader first — the old async
        // ordering — let it reparent before the detached scan ever ran.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let descendants = if self.reaped {
            Vec::new()
        } else {
            self.leader_pid
                .map(|pid| capture_frozen_descendants(pid, self.pgid))
                .unwrap_or_default()
        };
        #[cfg(target_os = "linux")]
        if let Some(cg) = &self.lifetime_cgroup {
            // cgroup membership cannot be shed by setsid/setpgid or
            // reparenting — this is the authoritative descendant sweep.
            // A residue means members outlived the bounded drain: warn
            // rather than let teardown read as clean.
            if cg.kill_members() > 0 {
                tracing::warn!(
                    "lifetime cgroup still lists workload members after \
                     the kill sweep — orphaned descendants may outlive \
                     this teardown"
                );
            }
        }
        if self.reaped {
            return;
        }
        // The process-group kill is the first non-cgroup escalation:
        // it ends the leader and same-group members in one syscall while
        // captured escapees remain stopped. Only then are those escapees
        // killed individually, each identity-revalidated immediately
        // before SIGKILL so a recycled pid is never knowingly signaled.
        kill_unix_process_group(self.pgid);
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        kill_process_identities(&descendants);
        #[cfg(target_os = "linux")]
        if self.lifetime_cgroup.is_none() {
            // Anything orphaned onto this guard (subreaper) before or
            // during the kill, plus descendants forked between the
            // snapshot and the group kill — scoped to foreign-group
            // children so a plainly spawned child of this process is
            // never touched.
            kill_orphan_descendants(self.pgid);
        }
    }
}

/// Shared completion for one active sweep generation. Synchronous
/// teardown waits on the condvar; async teardown waits on the watch
/// channel. Neither depends on a Tokio worker staying alive, so a
/// caller timeout cannot cancel the underlying signal work.
#[cfg(unix)]
struct DescendantSweepRun {
    done: std::sync::Mutex<bool>,
    condvar: std::sync::Condvar,
    completion: tokio::sync::watch::Sender<bool>,
}

#[cfg(unix)]
impl DescendantSweepRun {
    fn finish(&self) {
        {
            let mut done = self.done.lock().unwrap_or_else(|e| e.into_inner());
            *done = true;
        }
        self.condvar.notify_all();
        // `send` is a no-op when no receiver currently exists. Completion
        // must instead be recorded unconditionally: many sweeps finish
        // before their async caller subscribes (or are only ever observed
        // synchronously), and a later subscriber still has to see `true`.
        self.completion.send_replace(true);
    }

    fn wait_sync(&self) {
        let mut done = self.done.lock().unwrap_or_else(|e| e.into_inner());
        while !*done {
            done = self.condvar.wait(done).unwrap_or_else(|e| e.into_inner());
        }
    }

    async fn wait_async(&self) {
        let mut rx = self.completion.subscribe();
        if *rx.borrow() {
            return;
        }
        // A closed channel can only mean worker teardown after a panic;
        // treat it as completion of the wait rather than parking forever.
        let _ = rx.wait_for(|done| *done).await;
    }
}

#[cfg(unix)]
struct DescendantSweepCoordinatorInner {
    active: Option<std::sync::Arc<DescendantSweepRun>>,
}

/// Per-child serializer for descendant sweeps. At most one generation
/// is active: concurrent requests share its completion, while a request
/// after completion may start a fresh generation. This is what makes
/// termination retries timeout-independent — a timed-out caller never
/// leaves overlapping scans racing the retry's signal pass.
#[cfg(unix)]
pub(super) struct DescendantSweepCoordinator {
    inner: std::sync::Arc<std::sync::Mutex<DescendantSweepCoordinatorInner>>,
}

#[cfg(unix)]
impl DescendantSweepCoordinator {
    pub(super) fn new() -> Self {
        Self {
            inner: std::sync::Arc::new(std::sync::Mutex::new(DescendantSweepCoordinatorInner {
                active: None,
            })),
        }
    }

    fn execute(
        work: Box<dyn FnOnce() + Send>,
        run: std::sync::Arc<DescendantSweepRun>,
        inner: std::sync::Arc<std::sync::Mutex<DescendantSweepCoordinatorInner>>,
    ) {
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
        // The scan/signal work is complete at this point. Clear the
        // generation before publishing completion so the next caller
        // cannot join a run that is already finished merely because the
        // completion/notification ordering raced the registry update.
        {
            let mut guard = inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard
                .active
                .as_ref()
                .is_some_and(|active| std::sync::Arc::ptr_eq(active, &run))
            {
                guard.active = None;
            }
        }
        run.finish();
        if let Err(payload) = panic {
            std::panic::resume_unwind(payload);
        }
    }

    /// Start `work` as a new generation unless one is already active.
    /// The closure parameter keeps the coordinator testable without a
    /// process-table timing dependency: production passes exactly one
    /// `DescendantSweep::run` closure, while tests can block and release
    /// a controlled generation through this same path. `inline` is only
    /// for a generation already known to contain no signal work (a
    /// reaped macOS leader); it avoids thread churn in endless cleanup
    /// retries without weakening deduplication.
    fn start(
        &self,
        work: impl FnOnce() + Send + 'static,
        inline: bool,
    ) -> std::sync::Arc<DescendantSweepRun> {
        let run = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(active) = &guard.active {
                return active.clone();
            }
            let (tx, _rx) = tokio::sync::watch::channel(false);
            let run = std::sync::Arc::new(DescendantSweepRun {
                done: std::sync::Mutex::new(false),
                condvar: std::sync::Condvar::new(),
                completion: tx,
            });
            guard.active = Some(run.clone());
            run
        };

        // Keep the closure recoverable if thread creation fails: unlike
        // `thread::spawn`, `Builder::spawn` returns the error but not the
        // closure it consumed. There is still only one consumer — either
        // the detached worker or the inline fallback.
        let work = std::sync::Arc::new(std::sync::Mutex::new(Some(
            Box::new(work) as Box<dyn FnOnce() + Send>
        )));
        if inline {
            let work = work.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(work) = work {
                Self::execute(work, run.clone(), self.inner.clone());
            }
            return run;
        }

        let thread_work = work.clone();
        let thread_run = run.clone();
        let thread_inner = self.inner.clone();
        let spawned = std::thread::Builder::new()
            .name("mcpw-sweep".to_string())
            .spawn(move || {
                let work = thread_work.lock().unwrap_or_else(|e| e.into_inner()).take();
                if let Some(work) = work {
                    Self::execute(work, thread_run, thread_inner);
                }
            });
        if let Err(error) = spawned {
            tracing::warn!(
                "failed to spawn descendant sweep thread ({error}); running the bounded sweep inline"
            );
            let work = work.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(work) = work {
                // Thread creation failure must not skip teardown or wedge
                // every waiter behind a completion that never arrives. The
                // syscall sweep itself is bounded, so inline execution is
                // the fail-closed fallback.
                Self::execute(work, run.clone(), self.inner.clone());
            }
        }
        run
    }
}

/// The result of [`RunningChild::wait_for_natural_exit`] — a natural
/// exit, or a supervision-channel loss that demands the same teardown
/// (a namespaced launch whose egress proxy ended while the workload
/// still runs must be killed, not left unenforced).
pub enum NaturalExit {
    /// The leader's own exit (or a wait error).
    Exited(std::io::Result<std::process::ExitStatus>),
    /// A hard supervision dependency ended while the workload was
    /// still alive — the string names the channel for the report.
    #[cfg(target_os = "linux")]
    SupervisionLost(&'static str),
}

impl RunningChild {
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
        if let Some(ns) = self.namespaced.as_mut()
            && ns.proxy.is_finished()
        {
            ns.proxy_lost
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Process group id captured at spawn (`process_group(0)` ⇒ pgid ==
    /// child pid). Unlike a fresh `id()` read, this stays a valid group
    /// target after the leader has exited: the group persists while any
    /// descendant still belongs to it. A reaped leader yields `None`:
    /// the freed pid/pgid may have been recycled into an unrelated
    /// process group that must not be signaled.
    #[cfg(unix)]
    fn process_group_id(&self) -> Option<u32> {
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
        // Namespaced supervision ends with the kill decision: abort the
        // proxy and close the TUN now — not at Drop — so a killed
        // workload's egress device dies with the kill rather than at
        // report-write time. The abort is awaited so the task cannot
        // still be mid-commit when the audit sink's teardown runs.
        #[cfg(target_os = "linux")]
        self.quiesce_namespaced_proxy().await;
        #[cfg(unix)]
        let sweep_run = self.start_descendant_sweep();
        let result = match &mut self.inner {
            RunningChildInner::Tokio(child) => {
                // The sweep owns descendant/group signaling. Await its
                // completion before the direct leader fallback so capture
                // can never race a leader kill; the group is SIGSTOPped
                // during that scan, so the leader is not merely left
                // running while the process table is walked.
                #[cfg(unix)]
                {
                    sweep_run.wait_async().await;
                    match child.start_kill() {
                        Ok(()) => child.wait().await.map(|_| ()),
                        Err(e) => Err(e),
                    }
                }
                #[cfg(windows)]
                child.kill().await
            }
            #[cfg(target_os = "windows")]
            RunningChildInner::Windows(child) => {
                let c = child.clone();
                tokio::task::spawn_blocking(move || c.kill())
                    .await
                    .map_err(|e| std::io::Error::other(e.to_string()))?
            }
        };
        #[cfg(unix)]
        if result.is_ok() {
            self.reaped = true;
        }
        result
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
        // Namespaced launches poll the egress proxy alongside the
        // leader's exit — the proxy poll wraps the entire wait
        // (including the WNOWAIT sweep), so a dead proxy is observed
        // even while the leader lives. `ns` is taken out of `self` so
        // the select arm's borrow does not conflict with the inner
        // wait's.
        #[cfg(target_os = "linux")]
        if self.namespaced.is_some() {
            let mut ns = self.namespaced.take().expect("checked above");
            enum NsWait {
                Status(std::io::Result<std::process::ExitStatus>),
                Lost,
            }
            let outcome = tokio::select! {
                status = self.wait_inner_natural() => NsWait::Status(status),
                _ = &mut ns.proxy => NsWait::Lost,
            };
            match outcome {
                NsWait::Lost => {
                    ns.proxy_lost
                        .store(true, std::sync::atomic::Ordering::Relaxed);
                    self.namespaced = Some(ns);
                    return NaturalExit::SupervisionLost(
                        "egress proxy task ended while the workload was still \
                         running (fail-closed)",
                    );
                }
                NsWait::Status(status) => {
                    self.namespaced = Some(ns);
                    #[cfg(unix)]
                    if status.is_ok() {
                        self.reaped = true;
                    }
                    return NaturalExit::Exited(status);
                }
            }
        }
        #[cfg(unix)]
        if !self.reaped {
            self.sweep_group_after_exit().await;
        }
        let status = match &mut self.inner {
            RunningChildInner::Tokio(child) => child.wait().await,
            #[cfg(target_os = "windows")]
            RunningChildInner::Windows(child) => {
                let c = child.clone();
                match tokio::task::spawn_blocking(move || c.wait()).await {
                    Ok(status) => status,
                    Err(e) => Err(std::io::Error::other(e.to_string())),
                }
            }
        };
        #[cfg(unix)]
        if status.is_ok() {
            self.reaped = true;
        }
        NaturalExit::Exited(status)
    }

    /// Stop a namespaced launch's egress proxy deterministically:
    /// abort the task and await its cancellation, then close the
    /// parent's TUN handle. Wait paths call this before audit-sink
    /// teardown so a late proxy commit cannot race the channel close
    /// (a `channel_closed` commit error would read as an audit fault
    /// when it is really teardown ordering). No-op on non-Linux,
    /// non-namespaced launches, and after a previous `kill`/`quiesce`
    /// already took the runtime.
    pub(crate) async fn quiesce_namespaced_proxy(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(ns) = self.namespaced.take() {
            let mut proxy = ns.proxy;
            // A finished task is already quiesced — aborting it would
            // only re-poll a completed JoinHandle. The abort cascades:
            // `run_proxy`'s JoinSets drop with its frame, aborting the
            // reader/writer/gate/udp tasks and every backend pump, so
            // no sub-task or cloned TUN fd outlives the proxy.
            if !proxy.is_finished() {
                proxy.abort();
                let _ = (&mut proxy).await;
            }
            drop(ns.tun);
        }
    }

    /// The WNOWAIT sweep + inner wait shared by [`Self::wait_for_natural_exit`]'s
    /// namespaced-select arm — identical semantics to the plain path.
    #[cfg(target_os = "linux")]
    async fn wait_inner_natural(&mut self) -> std::io::Result<std::process::ExitStatus> {
        #[cfg(unix)]
        if !self.reaped {
            self.sweep_group_after_exit().await;
        }
        match &mut self.inner {
            RunningChildInner::Tokio(child) => child.wait().await,
            #[cfg(target_os = "windows")]
            RunningChildInner::Windows(child) => {
                let c = child.clone();
                tokio::task::spawn_blocking(move || c.wait())
                    .await
                    .map_err(|e| std::io::Error::other(e.to_string()))?
            }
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
    #[cfg(unix)]
    async fn sweep_group_after_exit(&self) {
        let mut delay = std::time::Duration::from_millis(5);
        loop {
            match self.exited_unreaped() {
                Ok(true) => break,
                Ok(false) => {}
                Err(_) => return,
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(std::time::Duration::from_millis(250));
        }
        // This is an async wait path: join the coordinated worker
        // through the watch channel rather than blocking a Tokio
        // runtime worker on the condvar. Cancelling this future
        // abandons only the wait — the sweep thread still completes.
        self.start_descendant_sweep().wait_async().await;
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
            // descendants; the inner call reaps only after it ran.
            self.kill_descendants();
        }
        self.try_wait_inner()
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
            self.kill_descendants();
            self.kill_descendants();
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
                tokio::task::spawn_blocking(move || c.wait())
                    .await
                    .map_err(|e| std::io::Error::other(e.to_string()))?
            }
        };
        #[cfg(unix)]
        if status.is_ok() {
            self.reaped = true;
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
            match &self.lifetime_cgroup {
                Some(cg) => match cg.view().subtree_populated() {
                    Ok(false) => DescendantCleanupState::ConfirmedEmpty,
                    Ok(true) => DescendantCleanupState::Live,
                    Err(_) => DescendantCleanupState::Unconfirmed,
                },
                None => DescendantCleanupState::Unsupported,
            }
        }
        #[cfg(target_os = "windows")]
        {
            return match &self.inner {
                RunningChildInner::Windows(child) => match child.active_job_processes() {
                    Ok(0) => DescendantCleanupState::ConfirmedEmpty,
                    Ok(_) => DescendantCleanupState::Live,
                    Err(_) => DescendantCleanupState::Unconfirmed,
                },
                RunningChildInner::Tokio(_) => DescendantCleanupState::Unsupported,
            };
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
    pub stats: super::namespaced::ProxyStats,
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
    }
}

/// Put the child in its own process group and, on Linux, stamp the
/// per-launch lineage marker plus the subreaper arm. Returns the
/// launch tag the caller must pass to [`spawn_and_register`] so the
/// orphan sweep can attribute this session's reparented escapees by
/// marker *value*, not mere presence (off Linux the tag is `0` —
/// unused, no sweep exists).
pub(super) fn apply_unix_process_group(cmd: &mut std::process::Command) -> u64 {
    #[cfg(target_os = "linux")]
    let launch_tag = reap::launch_tag();
    #[cfg(not(target_os = "linux"))]
    let launch_tag = 0u64;
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
        #[cfg(target_os = "linux")]
        {
            // Lineage marker inherited by every workload descendant —
            // the orphan sweep's attribution signal for processes that
            // escaped the launch's process group.
            cmd.env(reap::SPAWN_TAG, launch_tag.to_string());
            // Arm the *leader* as this launch's subreaper in pre_exec:
            // workload orphans reparent to the leader while it lives,
            // so the pre-kill descendant snapshot sees even `setsid`
            // escapees under it — and another session's orphans never
            // reach this guard's own child list mid-session.
            // Best-effort: a prctl failure degrades to the guard-side
            // arm alone.
            // Safety: pre_exec closures must be async-signal-safe — a
            // scalar-arg prctl is.
            unsafe {
                cmd.pre_exec(|| {
                    let _ = libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
                    Ok(())
                });
            }
        }
    }
    // Arm once per spawn so a descendant orphaned after its leader
    // died reparents to this guard, not init — the teardown sweep can
    // still reach it.
    #[cfg(target_os = "linux")]
    arm_child_subreaper();
    let _ = cmd;
    launch_tag
}

/// Tokio variant of [`apply_unix_process_group`] — same contract, same
/// returned launch tag.
pub(super) fn apply_unix_process_group_tokio(cmd: &mut tokio::process::Command) -> u64 {
    #[cfg(target_os = "linux")]
    let launch_tag = reap::launch_tag();
    #[cfg(not(target_os = "linux"))]
    let launch_tag = 0u64;
    #[cfg(unix)]
    {
        cmd.process_group(0);
        #[cfg(target_os = "linux")]
        {
            cmd.env(reap::SPAWN_TAG, launch_tag.to_string());
            // Safety: same contract as `apply_unix_process_group`.
            unsafe {
                cmd.pre_exec(|| {
                    let _ = libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
                    Ok(())
                });
            }
        }
    }
    #[cfg(target_os = "linux")]
    arm_child_subreaper();
    let _ = cmd;
    launch_tag
}

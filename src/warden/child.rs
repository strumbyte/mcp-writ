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
use super::cgroup::LifetimeCgroup;
#[cfg(target_os = "macos")]
use super::macos_sandbox;
#[cfg(target_os = "windows")]
use super::windows_sandbox;

#[cfg(unix)]
mod descendant;
#[cfg(unix)]
mod reap;
mod running;
#[cfg(unix)]
mod stdout;
#[cfg(unix)]
pub(super) use stdout::session_stdout;
#[cfg(all(unix, test))]
mod tests;

#[cfg(unix)]
pub(in crate::warden) use descendant::DescendantSweepCoordinator;
#[cfg(unix)]
use reap::kill_unix_process_group;
#[cfg(target_os = "macos")]
pub(crate) use reap::{LEFT_PROCESS, end_left_process};
#[cfg(target_os = "linux")]
use reap::{arm_child_subreaper, kill_orphan_descendants};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use reap::{capture_frozen_descendants, kill_process_identities};

pub(crate) use running::DescendantCleanupState;
#[cfg(unix)]
pub(crate) use running::EGRESS_PROXY_LOST;
pub(in crate::warden) use running::RunningChildInner;
pub use running::{EgressLaunchCtx, ExitObserved, NaturalExit, RunningChild};
#[cfg(target_os = "linux")]
pub(crate) use running::{NamespacedReportSource, NamespacedRuntime};

/// Freeze, capture, and kill a Unix launch tree in one ordering-safe
/// best-effort pass: descendants are identity-validated before direct
/// signals, and the group kill happens only after the capture phase.
/// macOS shares this helper outside the child module because its
/// synchronous sandbox child type has the same teardown contract.
#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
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

#[cfg(target_os = "linux")]
pub(crate) fn unregister_launch_root_if_tag(pid: u32, tag: u64) {
    reap::unregister_launch_root_if_tag(pid, tag);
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
    /// Cleanup may retain a cgroup even after the leader migrates out;
    /// this bit is the last verified leader-membership fact exposed to
    /// `require_lifetime_boundary` callers.
    #[cfg(target_os = "linux")]
    lifetime_boundary: bool,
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
        #[cfg(target_os = "linux")]
        let boundary = lifetime_cgroup.is_some();
        Self::spawned_with_boundary(
            child,
            #[cfg(target_os = "linux")]
            lifetime_cgroup,
            #[cfg(target_os = "linux")]
            boundary,
        )
    }

    /// Variant for a route that revalidates leader membership after the
    /// post-spawn relay starts. The cgroup stays attached for cleanup even
    /// when `lifetime_boundary` is false: descendants that did not migrate
    /// are still reclaimed through it, while callers see the honest leader
    /// boundary state.
    pub(crate) fn spawned_with_boundary(
        child: std::process::Child,
        #[cfg(target_os = "linux")] lifetime_cgroup: Option<LifetimeCgroup>,
        #[cfg(target_os = "linux")] lifetime_boundary: bool,
    ) -> Self {
        // Re-registration is redundant on spawn_and_register paths —
        // `entry().or_insert` keeps the real launch tag, so the `0`
        // here only marks a leader that was never stamped.
        #[cfg(target_os = "linux")]
        reap::register_launch_root(child.id(), 0);
        Self {
            #[cfg(target_os = "linux")]
            lifetime_cgroup,
            #[cfg(target_os = "linux")]
            lifetime_boundary,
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
        self.lifetime_boundary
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
    if let Some(cg) = &child.lifetime_cgroup
        && cg.kill_members() > 0
    {
        tracing::warn!(
            "lifetime cgroup still lists workload members after \
                 the kill sweep — orphaned descendants may outlive \
                 this teardown"
        );
    }
    // Group escalation comes first once capture/freeze has completed:
    // the leader and same-group members can no longer fork or reparent
    // new work while the frozen escapees are killed one by one.
    kill_unix_process_group(pid as u32);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    kill_process_identities(&descendants);
    #[cfg(target_os = "linux")]
    if child.lifetime_cgroup.is_none() || !child.lifetime_boundary {
        // The leader is already gone or dying: children it orphaned are
        // reparented onto this guard (`PR_SET_CHILD_SUBREAPER`), where
        // the group-scoped orphan sweep still reaches them. The root
        // walk above covered anything still parent-linked below the
        // leader's id. A retained cgroup whose leader was not verified
        // still cleans its members, but it is not evidence that every
        // escaped descendant stayed inside that boundary.
        kill_orphan_descendants(pid as u32);
    }
    // The session's teardown ran: the leader no longer needs the
    // orphan sweep's protection (or its pid could shield a recycled
    // one).
    #[cfg(target_os = "linux")]
    unregister_launch_root(pid as u32);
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
            crate::stop_signal::end_with_guard(cmd, libc::SIGKILL);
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
            crate::stop_signal::end_with_guard(cmd.as_std_mut(), libc::SIGKILL);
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

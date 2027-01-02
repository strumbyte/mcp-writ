use std::cell::Cell;
#[cfg(unix)]
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};

#[cfg(target_os = "macos")]
use crate::enforcement::{ControlState, GrantSubject};
use crate::enforcement::{EnforcementPlan, SandboxBackend};
use crate::error::WardenError;
#[cfg(target_os = "linux")]
use crate::execution::LinuxNativeMechanism;
use crate::execution::WindowsNativeMechanism;
use crate::policy::Policy;

/// Descriptor-number type [`SpawnOptions::exec_uncloak_fds`] carries:
/// `RawFd` on unix, where fd paths exist, and an unused placeholder
/// elsewhere so the options struct stays shape-identical across
/// platforms (literals can keep `..Default::default()`).
#[cfg(unix)]
pub type SpawnFd = std::os::fd::RawFd;
/// Non-unix placeholder for [`SpawnFd`].
#[cfg(not(unix))]
pub type SpawnFd = i32;

/// Files and directory-listing scopes produced by the discovery tree walk.
#[derive(Debug, Clone, Default)]
#[doc(hidden)]
pub struct DiscoveryGrants {
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pub(crate) files: std::collections::HashSet<PathBuf>,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pub(crate) directories: std::collections::BTreeSet<PathBuf>,
    /// Paths the scan could not prove secret-free. They carry no discovery
    /// grant themselves, but exact evidence independently scanned beneath
    /// one may still bind the descendant it proves. Renderers that narrow
    /// broader runtime code roots around the carve must still exclude them.
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pub(crate) unscanned: std::collections::BTreeSet<PathBuf>,
    /// Objects a protected-root scan proved exist but cannot themselves
    /// become grant evidence. Unlike `unscanned`, their children may have
    /// been fully enumerated by the same scan. Launch-image matching treats
    /// exact scanned descendants beneath either boundary as evidence while
    /// still refusing an unbound image at or beneath one of these objects.
    #[cfg(windows)]
    pub(crate) ungrantable: std::collections::BTreeSet<PathBuf>,
    /// Symlink leaves the launch itself must traverse. They are not scan
    /// evidence — the scanner correctly never follows or grants links — but
    /// exec'ing a venv interpreter through its selected spelling requires
    /// reading this one leaf. The target still needs its own grant.
    #[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
    pub(crate) launch_links: std::collections::BTreeSet<PathBuf>,
    /// Scanned directories the carve collapsed into recursive grants
    /// under budget pressure — each one was proven secret-free down to
    /// its deepest entry, so exact-file semantics is traded for a
    /// single subtree grant the platform's profile format can afford
    /// (the macOS seatbelt compiler cannot physically compile thousands
    /// of literal rules). Membership tells a backend the entry already
    /// names the scanned canonical tree — re-resolving it could grant
    /// a different target after a link swap, exactly like the exact
    /// files above.
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pub(crate) collapsed: std::collections::HashSet<PathBuf>,
    /// Recursively granted trees that administrators can write to, as they
    /// were before the launch, with the program files whose signature was
    /// checked. Of Homebrew only the directories shared with administrators
    /// are recorded. Discovery discards the server's answer when anything
    /// differs afterwards.
    #[cfg(target_os = "macos")]
    pub(crate) watched: crate::fspriv::TreeSnapshot,
    /// Exact scan entries a collapsed root replaces. Windows keeps them
    /// as the fail-closed fallback when the recursive ACL grant cannot
    /// be proven on the tree actually present at launch time.
    #[cfg(windows)]
    pub(crate) collapsed_exact: std::collections::HashMap<PathBuf, (Vec<PathBuf>, Vec<PathBuf>)>,
    /// Scan-time object identities of collapsed directories. Linux uses
    /// them to prove the descriptor a recursive Landlock rule binds is
    /// still the directory discovery proved secret-free; Windows and
    /// macOS use them to reject a same-path replacement before launch.
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pub(crate) collapsed_identities:
        std::collections::HashMap<PathBuf, crate::fspriv::FileIdentity>,
    /// Scan-time identities of exact files, including exact entries later
    /// replaced by a collapsed root. Windows compares these before writing
    /// an object-local ACE so a same-path replacement cannot inherit the
    /// scan's evidence.
    #[cfg(windows)]
    pub(crate) file_identities: std::collections::HashMap<PathBuf, crate::fspriv::FileIdentity>,
    /// Scan-time identities of directory-listing entries, including entries
    /// retained for a collapsed root's exact fallback. Windows applies the
    /// same replacement check to those exact directories as to exact files.
    #[cfg(windows)]
    pub(crate) directory_identities:
        std::collections::HashMap<PathBuf, crate::fspriv::FileIdentity>,
}

/// Options for child spawn. `run` builds them from the policy's
/// `defaults.environment` (restriction + allow list); `EnvironmentPolicy`
/// defaults to `restrict: true`, so the child gets the restricted base
/// set even when the policy has no `environment` node — ambient
/// inheritance requires the explicit `inherit-parent #true` opt-in.
///
/// Self-test (`generate-policy --self-test`) sets `restrict_environment` and a
/// private `tmpdir` so the short-lived child matches live-discovery's restricted
/// environment without using `--unsafe-unsandboxed-discovery`.
#[derive(Debug, Clone, Default)]
pub struct SpawnOptions {
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    #[doc(hidden)]
    pub discovery_grants: Option<DiscoveryGrants>,
    /// Clear the environment except PATH (and Windows roots) plus TMPDIR and
    /// each `allowed_names` entry found in the parent environment.
    pub restrict_environment: bool,
    /// Parent-environment variable names allowed through a restricted child
    /// environment (policy `defaults.environment` allow list). Consulted only
    /// when `restrict_environment` is set; a listed name missing from the
    /// parent stays unset.
    pub allowed_names: Vec<String>,
    /// Private temporary directory exported as `TMPDIR` / `TMP` / `TEMP`.
    pub tmpdir: Option<PathBuf>,
    /// Unix-only: descriptor numbers an `FdExecPlan` duplicated with
    /// `FD_CLOEXEC` — the spawn clears the flag inside the child
    /// (`pre_exec` / init-side), so the fd spellings stay resolvable
    /// through `execve` without leaving inheritable pin descriptors in
    /// the parent (a concurrent sibling spawn would inherit them).
    /// Ignored on Windows, where fd paths do not exist.
    pub exec_uncloak_fds: Vec<SpawnFd>,
    /// Shared owners for `exec_uncloak_fds`. The numbers above are only
    /// valid while one of these handles lives; namespaced launches move
    /// the clones into the blocking worker so caller cancellation cannot
    /// close the descriptors before `pre_exec` uses them. Empty on the
    /// ordinary path because the launch future itself retains the plan.
    #[cfg(unix)]
    pub exec_uncloak_fd_owners: Vec<std::sync::Arc<std::fs::File>>,
    /// Directories whose contents the child may read *and map
    /// executable*: a pin plan's staged snapshot dirs plus the workload's
    /// derived code roots (runtime prefix, linked-dylib package dirs,
    /// payload package dir). Only meaningful where the sandbox gates
    /// `file-map-executable` (macOS SBPL); ignored elsewhere. Never
    /// grant these dirs write — a writable+executable dir is a
    /// drop-and-run channel.
    pub exec_map_dirs: Vec<PathBuf>,
    /// The program, the script it runs and the folders of its code: what a
    /// process of the server cannot do without. Those folders are, or lie
    /// in, `exec_map_dirs`; only macOS needs to know them.
    pub server_code: Vec<PathBuf>,
    /// Linux namespaced handoff: the pinned entrypoint's
    /// `(CLOEXEC-dup fd, resolved real path, sha256)` — init re-reads
    /// the pinned object through the descriptor, re-hashes it against
    /// the digest, and mounts the verified bytes over the path inside
    /// its mount namespace as defense in depth. A host-side rename can
    /// still move the dentry that bind mount follows, so the parent's
    /// root-controlled-path gate remains the immutability proof. Set from
    /// `FdExecPlan::entrypoint_bind_pin`; unused on every other route.
    pub exec_entry_pin: Option<(SpawnFd, PathBuf, String)>,
    /// Shared owner for the entrypoint descriptor in `exec_entry_pin`.
    #[cfg(unix)]
    pub exec_entry_pin_owner: Option<std::sync::Arc<std::fs::File>>,
    /// macOS staged-exe support: when the verified executable is exec'd
    /// through its relocated snapshot path, `LC_RPATH` entries spelled
    /// relative to `@executable_path`/`@loader_path` resolve against the
    /// empty staging dir — a shared build (`@rpath/libnode.N.dylib`)
    /// dies in dyld before main. These are the dirs those rpaths would
    /// have meant at the real path; the spawn exports them as
    /// `DYLD_FALLBACK_LIBRARY_PATH`, dyld's last-resort lookup consulted
    /// only after every `LC_RPATH` candidate misses. See
    /// `macos_sandbox::staged_exec_dyld_fallback_dirs`. Empty elsewhere.
    pub exec_dyld_fallback: Vec<PathBuf>,
    /// Working directory the child starts in; `None` inherits the
    /// launcher's. Applied on the Unix and `sandbox-exec` supervised
    /// routes — the Windows CreateProcess paths ignore it today.
    /// The discovery probe sets this to its private (already
    /// read-write granted) tmpdir: a deny-by-default filesystem cannot
    /// grant the caller's workspace, and under sandbox-exec an
    /// ungranted inherited cwd makes `getcwd` fail, which kills
    /// shells and subprocess machinery.
    pub cwd: Option<PathBuf>,
}

/// Unix fd-exec handoff: clear `FD_CLOEXEC` on the pin's duplicated
/// descriptors — called inside the child (a `pre_exec` closure or the
/// init-side equivalent), never in the parent. A failure aborts the
/// spawn like any other pre-exec failure.
#[cfg(unix)]
fn uncloak_exec_fds(fds: &[std::os::fd::RawFd]) -> std::io::Result<()> {
    for &fd in fds {
        // Safety: `fd` is a live descriptor owned by the parent's pin
        // plan; F_SETFD arg 0 clears FD_CLOEXEC, the only fd flag.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Parent-side snapshot of fds above stderr not in `keep` — every
/// inherited non-CLOEXEC descriptor is a capability the path rules
/// never mediated. Enumerated here where allocation is allowed; the
/// child's seal loop allocates nothing. A table that cannot be
/// inspected fails the launch: fds that cannot be listed cannot be
/// proven sealed.
#[cfg(unix)]
pub(super) fn ambient_fds_except(
    keep: &[std::os::fd::RawFd],
) -> std::io::Result<Vec<std::os::fd::RawFd>> {
    #[cfg(target_os = "linux")]
    const FD_DIR: &str = "/proc/self/fd";
    #[cfg(not(target_os = "linux"))]
    const FD_DIR: &str = "/dev/fd";
    let mut out = Vec::new();
    for entry in std::fs::read_dir(FD_DIR)? {
        let entry = entry?;
        let Ok(fd) = entry
            .file_name()
            .to_string_lossy()
            .parse::<std::os::fd::RawFd>()
        else {
            continue;
        };
        if fd > 2 && !keep.contains(&fd) {
            out.push(fd);
        }
    }
    Ok(out)
}

/// Seal `fds` — set `FD_CLOEXEC` on each; child-side, `pre_exec`-safe:
/// `fcntl` only, no allocation. Sealing instead of `close(2)` is
/// load-bearing: the runtime's spawn-error pipe may occupy a captured
/// number (it was opened after the parent's snapshot), and `close`ing
/// it would break both the parent's "EOF means exec reached"
/// synchronization and errno reporting for later `pre_exec` failures.
/// `F_SETFD` is idempotent — a recycled slot that now carries an
/// already-CLOEXEC internal fd just gets flagged again — and sealed
/// fds die at `execve` exactly as a `close` would have arranged.
/// Errors are ignored: a slot that vanished since the snapshot needs
/// no sealing.
#[cfg(unix)]
pub(super) fn seal_fds(fds: &[std::os::fd::RawFd]) {
    for &fd in fds {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
}

/// Attach a `pre_exec` hook to a tokio command that seals every
/// ambient fd except `keep` (they die at `execve`), then uncloaks the
/// `keep` pins — the spawn hygiene for arms with no sandbox bits
/// (macOS `sandbox-exec`, the unsandboxed launch arm). The fd table is
/// snapshotted in the parent before fork; the child never allocates.
#[cfg(unix)]
pub(crate) fn attach_fd_hygiene_tokio(
    cmd: &mut tokio::process::Command,
    keep: &[std::os::fd::RawFd],
) -> std::io::Result<()> {
    let seal_list = ambient_fds_except(keep)?;
    let keep_v: Vec<std::os::fd::RawFd> = keep.to_vec();
    // Safety: both captured lists are read-only after capture; the
    // closure performs `fcntl` only — no heap, no lock.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        cmd.pre_exec(move || {
            seal_fds(&seal_list);
            uncloak_exec_fds(&keep_v)
        });
    }
    Ok(())
}

/// `std::process::Command` variant of [`attach_fd_hygiene_tokio`].
#[cfg(unix)]
pub(super) fn attach_fd_hygiene(
    cmd: &mut std::process::Command,
    keep: &[std::os::fd::RawFd],
) -> std::io::Result<()> {
    let seal_list = ambient_fds_except(keep)?;
    let keep_v: Vec<std::os::fd::RawFd> = keep.to_vec();
    // Safety: same contract as `attach_fd_hygiene_tokio`.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        cmd.pre_exec(move || {
            seal_fds(&seal_list);
            uncloak_exec_fds(&keep_v)
        });
    }
    Ok(())
}

/// How enforceable the private-cgroup boundary is on this launch arm —
/// an armed cgroup is only `verified` when something restrains the
/// workload's own `cgroup.procs` writes.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
enum LifetimeGrantMode {
    /// Sandboxed launch with the Landlock fs boundary proven
    /// `FullyEnforced` — it withholds writes to a `cgroup.procs`
    /// outside the private subtree (a covering grant would have been
    /// refused or skipped adoption), so a verified join is enforced.
    /// `require_lifetime_boundary` enforces this in the child's apply;
    /// the flag-off report downgrades to [`Self::Unconfined`] whenever
    /// the recorded level falls short.
    Confined,
    /// No enforced fs boundary restrains the workload's own
    /// `cgroup.procs` writes — an unsandboxed launch, or a sandboxed
    /// one whose Landlock stage reported less than `FullyEnforced` —
    /// so on a writable hierarchy a member can migrate itself out of
    /// the subtree: the boundary is best-effort even when armed.
    Unconfined,
    /// The policy's write grants overlap the cgroup hierarchy —
    /// adoption was deliberately skipped because the boundary would be
    /// escapable by grant, not only by residual.
    GrantConflict,
}

/// The launch report's `process_lifetime` grant entry — records whether
/// the cgroup v2 descendant boundary was armed for this spawn so a
/// fallback teardown never reads as a stronger guarantee than it is.
#[cfg(target_os = "linux")]
fn lifetime_grant(
    cg: &Option<cgroup::LifetimeCgroup>,
    mode: LifetimeGrantMode,
) -> crate::enforcement::ProcessGrant {
    use crate::enforcement::{ControlState, GrantOrigin, GrantSubject, ProcessGrant};
    let (state, reason) = match (mode, cg.is_some()) {
        (LifetimeGrantMode::Confined, true) => (
            // The child wrote itself into the private cgroup in
            // `pre_exec` — before `execve`, so no descendant can ever
            // have existed outside the subtree — and the caller
            // verified membership via `/proc/<pid>/cgroup`.
            ControlState::Verified,
            "private cgroup v2 joined in pre_exec — teardown kills the \
             subtree (setsid'd daemons and reparented orphans inside it \
             included); membership verified post-spawn"
                .to_string(),
        ),
        (LifetimeGrantMode::Unconfined, true) => (
            ControlState::PartiallyApplied,
            "private cgroup v2 joined in pre_exec, but filesystem write \
             restriction is absent or degraded — the workload can write \
             a parent or sibling cgroup.procs and migrate itself out of \
             the subtree; teardown kills members only — best-effort \
             boundary"
                .to_string(),
        ),
        (LifetimeGrantMode::GrantConflict, _) => (
            ControlState::Skipped,
            "cgroup v2 boundary deliberately unarmed — a policy write \
             grant overlaps the hierarchy, so the workload could \
             migrate itself out of the private subtree"
                .to_string(),
        ),
        (_, _) => (
            ControlState::Skipped,
            "cgroup v2 unavailable or unwritable — teardown sweeps the \
             process group plus marker-attributed orphans reparented \
             onto this process; a descendant that left the group, \
             rewrote its launch lineage marker, and reparented cannot \
             be told apart from a host child and can outlive the session"
                .to_string(),
        ),
    };
    ProcessGrant {
        subject: GrantSubject::Rule {
            kind: "process_lifetime",
            name: "cgroup v2".to_string(),
        },
        origin: GrantOrigin::Runtime,
        state,
        reason: Some(reason),
    }
}

/// Per-launch cgroup v2 lifetime boundary — the subtree kill sweep
/// shared by the eBPF route's `Runtime`, every generic spawn that can
/// adopt its child into a private cgroup, and the namespaced run's
/// teardown.
#[cfg(target_os = "linux")]
pub(crate) mod cgroup;
mod child;
pub(crate) mod cleanup_executor;
#[cfg(target_os = "linux")]
pub(crate) mod destinations;
mod env;
#[cfg(target_os = "linux")]
pub(crate) mod guest_pid_namespace;
// OS-agnostic verdict core shared by the user-space egress proxies —
// compiled only where a consumer exists (Linux unotify/namespaced,
// CONNECT proxy of macOS and Windows) and for the tests of that proxy.
#[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
mod flow_gate;
#[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
pub(crate) mod ip_eval;
#[cfg(target_os = "linux")]
mod landlock_impl;
#[cfg(target_os = "linux")]
pub(crate) use landlock_impl::unmediatable_grant_dir_fs;
#[cfg(target_os = "linux")]
mod linux_spawn;
#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
#[cfg_attr(target_os = "linux", allow(dead_code))] // its tests need only the profile
pub(crate) mod macos_sandbox;
mod plan;
/// PR-07 PoC — seccomp user-notification supervision of `connect(2)`
/// for the Linux IP layer (`mcp-writ unotify-run`).
#[cfg(target_os = "linux")]
pub mod unotify;

/// PR-09 PoC — `userns+netns+mountns` + TUN + user-space TCP/UDP proxy
/// (`mcp-writ namespaced-run`). `pub(crate)`: the init/probe helpers
/// are internal entry points dispatched from `main`, not user API.
#[cfg(target_os = "linux")]
pub(crate) mod namespaced;

/// PR-16 — Linux egress-mechanism selection (`auto`/`namespaced`/
/// `native`): host-capability probe + policy-expressibility checks,
/// shared by `run` (launch) and `plan` so the diagnosis and the
/// applied setup can never diverge.
#[cfg(target_os = "linux")]
pub(crate) mod select;

/// PR-10 opt-in — cgroup eBPF `INET4/6_CONNECT` enforcement for the
/// Linux IP layer (`mcp-writ ebpf-run`).
#[cfg(target_os = "linux")]
pub mod ebpf;

/// The loopback CONNECT proxy of a process whose destinations are limited.
/// macOS and Windows use it; its tests run on every system.
#[cfg(any(target_os = "macos", windows, test))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code, unused_imports))]
pub(crate) mod connect_proxy;

/// Loopback CONNECT proxy path for macOS (`mcp-writ macos-proxy-run`, and
/// `run` for a version 4 process with limited destinations): SBPL pins outbound TCP to a loopback
/// listener that evaluates name+IP destination rules and dials
/// outward itself.
#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
// Its tests on Linux need only the library.
#[cfg_attr(target_os = "linux", allow(dead_code, unused_imports))]
pub(crate) mod macos_proxy;

/// Shared verdict helpers for the PR-11 command layer — `flow_gate`
/// and `ip_eval` stay private modules; the types are the
/// `pub(crate)` surface (Linux consumers reach them through
/// `unotify`/`namespaced`'s own re-exports and in-warden paths).
#[cfg(any(target_os = "macos", windows, test))]
pub(crate) use flow_gate::FlowGate;
#[cfg(any(target_os = "macos", windows, test))]
pub(crate) use ip_eval::IpLayerEvaluator;

/// `plan --image` records the egress correspondence table from the host
/// side — the guest mechanism is the guest report's concern.
pub(crate) use plan::{add_tools, egress_layers_guest_plan};
// `sandbox-exec` helper resolution — built for macOS launches and for
// the unit tests that exercise its validation on any Unix host.
/// The PSEC spec encoder — pure data transformation; compiled on
/// Windows (the only consumer) and in test builds everywhere so the
/// byte layout and the policy→spec refusals are unit-testable
/// off-Windows too.
#[cfg(any(target_os = "windows", test))]
mod psec_spec;
#[cfg(any(target_os = "macos", all(unix, test)))]
mod sandbox_exec;
#[cfg(unix)]
pub(crate) mod sbpl_deny;
#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
mod sbpl_elsewhere;
#[cfg(target_os = "linux")]
mod seccomp_impl;
#[cfg(target_os = "linux")]
pub(crate) mod siblings;
/// The `spawn_*` family — unsandboxed launch, sandboxed spawn, and the
/// async spawn/report pipeline — kept beside the `Warden` core so this
/// module stays the type-and-selection surface.
mod spawn;
#[cfg(target_os = "windows")]
mod windows_env;
#[cfg(target_os = "windows")]
mod windows_proc;
#[cfg(windows)]
pub(crate) use windows_proc::build_command_line;
#[cfg(target_os = "windows")]
mod windows_profile;
#[cfg(windows)]
#[doc(hidden)]
pub use windows_profile::recover_host_appcontainers;

/// Undo an inherited `SIG_IGN` for `SIGCHLD`, which survives `execve`: the
/// kernel then discards every child's exit status, and neither this process
/// nor its namespace helpers can tell that the workload ended. Call first in
/// `main`, before any child exists.
#[cfg(unix)]
#[doc(hidden)]
pub fn restore_child_exit_reporting() {
    // SAFETY: scalar arguments and the constant SIG_DFL disposition.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        libc::signal(libc::SIGCHLD, libc::SIG_DFL);
    }
}
#[cfg(windows)]
pub(crate) use windows_profile::{
    MAX_RETAINED_GRANT_RESOURCES, WINDOWS_DISCOVERY_SETUP_GRANT_RESERVE, active_recovery_store,
    is_recovery_store, requires_execute_for_native_image,
};
#[cfg(target_os = "windows")]
mod windows_psec;
#[cfg(target_os = "windows")]
mod windows_sandbox;
pub(crate) mod worker_files;
#[cfg(target_os = "windows")]
pub(crate) use windows_profile::SharedGrants;
#[cfg(target_os = "windows")]
pub(crate) use windows_sandbox::{appcontainer_policy_refusal, unenforceable_deny};

/// Why the processes of a server, each with its policy, cannot be kept apart
/// in AppContainers here.
#[cfg(windows)]
pub(crate) fn appcontainer_siblings_refusal(workers: &[(&str, &Policy)]) -> Option<String> {
    windows_sandbox::siblings_refusal(workers)
}

pub use child::{
    ChildProcess, ChildStdin, ChildStdout, EgressLaunchCtx, ExitObserved, NaturalExit,
    RunningChild, StdChild,
};
pub use plan::{SpawnAttempt, WardenReport};

pub(crate) use child::DescendantCleanupState;
pub(crate) use child::EGRESS_PROXY_LOST;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use child::NamespacedRuntime;
/// What the cleanup owner ends for a guard that got SIGKILL on macOS.
#[cfg(target_os = "macos")]
pub(crate) use child::{LEFT_PROCESS, end_left_process};
use child::{RunningChildInner, apply_unix_process_group, apply_unix_process_group_tokio};
use env::apply_spawn_env;

/// The process-env mutex unit tests outside `warden` share — env
/// mutations in tests are global, so every test that sets or reads a
/// steering env var serializes on the same lock.
#[cfg(test)]
pub(crate) use env::lock_process_env;

/// `spawn_env_pairs` for the namespaced launch (PR-09) and the
/// `namespaced-run` command's env staging — the only callers outside
/// `mod env` itself; sibling modules reach it via `super::env::` and
/// the other front-ends only need `env_block_applies`.
#[cfg(target_os = "linux")]
pub(crate) use env::spawn_env_pairs;
/// `warn_env_allowlist_gaps` — the PR-33 allowlist diagnosis every
/// launch front-end emits on stderr (names only, never values); it
/// returns the snapshot so `launch` reuses it for the audit details.
/// `env_block_applies` is the cheap `Option` predicate behind
/// `spawn_env_pairs`. Ungated: both are called on every target.
pub(crate) use env::{EnvContractReport, env_block_applies, warn_env_allowlist_gaps};

pub struct Warden {
    policy: Policy,
    /// When set, `spawn_child*` falls back to the unsandboxed spawn path.
    ///
    /// Sandboxing is applied per child, never to this (parent) process:
    /// Linux runs `no_new_privs` + Landlock + seccomp in the child's `pre_exec`
    /// (see `linux_spawn`), macOS wraps each child in `sandbox-exec`, and
    /// Windows places each child inside an AppContainer profile.
    ///
    /// `apply_sandbox()` is a deprecated no-op and never sets this flag.
    /// Unit tests set it via `mark_sandbox_applied` so `spawn_child*` takes
    /// the unsandboxed path instead of sandboxing test children.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    sandbox_applied: Cell<bool>,
    /// The native-Windows sandbox mechanism `spawn_child*` dispatches on
    /// (`--windows-mechanism`). Non-default selections are fail-closed:
    /// a mechanism absent on this host — including every
    /// `WindowsNativeMechanism` on a non-Windows host — refuses the
    /// launch instead of silently running the default path.
    windows_mechanism: WindowsNativeMechanism,
    /// PR-16 — the resolved Linux egress selection (`auto` /
    /// `--linux-mechanism`). `None` keeps the legacy dispatch (native
    /// Landlock+seccomp) for callers that never ran the selector —
    /// in-guest runners, unit tests. A stored refusal (`selected ==
    /// None`) never reaches a spawn: the launch layer refuses first.
    #[cfg(target_os = "linux")]
    linux_selection: Option<select::LinuxSelection>,
    /// Only the guest entrypoint, which runs one server, may offer its own PID
    /// namespace. The spawn path verifies kernel ownership before using it.
    #[cfg(target_os = "linux")]
    pub(crate) guest_entrypoint: bool,
    /// The launch owns a spawn pin that teardown must keep until it can
    /// confirm descendant exit. It must acquire a lifetime handle before exec.
    #[cfg(target_os = "linux")]
    pub(crate) pinned_launch: bool,
    /// The process is one of several of a server.
    #[cfg(target_os = "linux")]
    pub(crate) apart: bool,
    /// Limits the destinations of the process with a supervisor.
    #[cfg(target_os = "linux")]
    pub(crate) destinations: Option<destinations::Route>,
    /// The file grants it shares with the other processes of its server.
    #[cfg(windows)]
    pub(crate) shared_grants: Option<std::sync::Arc<SharedGrants>>,
    /// Shared by the processes of a server in a guest.
    #[cfg(target_os = "linux")]
    pub(crate) guest_namespace: std::sync::Arc<guest_pid_namespace::GuestNamespaceSlot>,
    #[cfg(target_os = "linux")]
    pub(crate) guest_spawn_pin: Option<std::sync::Arc<crate::verifier::hash::SpawnPin>>,
    /// PR-33 — the allowlist snapshot the launch bound via
    /// [`Self::set_env_contract`], keyed by the restriction it was
    /// read under: the `launch.env` observation the spawn paths
    /// produce reports this view — the same one the stderr warnings
    /// and `server.connected` details carry — rather than a second
    /// read of the parent environment, and only while the spawn
    /// options still carry that restriction. `None` for callers that
    /// never ran the warning pass; the observation re-reads as before.
    env_contract: Option<BoundEnvContract>,
}

/// The `restrict_environment`/`allowed_names` an
/// [`env::EnvContractReport`] snapshot was read under, kept beside it
/// so `env_contract_for` can prove the bound snapshot still describes
/// the spawn options in hand — a mismatch falls back to a fresh read
/// rather than reporting a diagnosis taken under a different
/// allowlist.
struct BoundEnvContract {
    restrict_environment: bool,
    allowed_names: Vec<String>,
    report: env::EnvContractReport,
}

impl Warden {
    pub fn new(policy: Policy) -> Self {
        Self::with_windows_mechanism(policy, WindowsNativeMechanism::default())
    }

    /// Whether the sandbox keeps the launched process from starting others.
    pub(crate) fn denies_child_processes(&self) -> bool {
        self.policy.denies_child_processes()
    }

    /// Why the sandbox of this process could not be set up. Nothing is started
    /// or changed.
    #[cfg(target_os = "macos")]
    pub(crate) fn start_refusal(
        &self,
        _program: Option<&Path>,
        _command: &str,
        opts: &SpawnOptions,
    ) -> Option<WardenError> {
        macos_sandbox::policy_refusal(&self.policy, opts)
    }

    /// Why PSEC, if it is the mechanism, would refuse to start this program.
    /// Nothing is started or changed.
    #[cfg(windows)]
    pub(crate) fn start_refusal(
        &self,
        program: Option<&Path>,
        command: &str,
        opts: &SpawnOptions,
    ) -> Option<WardenError> {
        (self.windows_mechanism == WindowsNativeMechanism::Psec)
            .then(|| windows_psec::policy_refusal(&self.policy, program, command, opts))
            .flatten()
    }

    /// [`Self::new`] with an explicit native Windows sandbox mechanism.
    /// The selection is fail-closed: `Psec` on a host whose capability
    /// probe fails — or on a non-Windows host — refuses the launch, it
    /// never downgrades to AppContainer.
    pub fn with_windows_mechanism(policy: Policy, mechanism: WindowsNativeMechanism) -> Self {
        Warden {
            policy,
            sandbox_applied: Cell::new(false),
            windows_mechanism: mechanism,
            #[cfg(target_os = "linux")]
            linux_selection: None,
            #[cfg(target_os = "linux")]
            guest_entrypoint: false,
            #[cfg(target_os = "linux")]
            pinned_launch: false,
            #[cfg(target_os = "linux")]
            apart: false,
            #[cfg(target_os = "linux")]
            destinations: None,
            #[cfg(windows)]
            shared_grants: None,
            #[cfg(target_os = "linux")]
            guest_namespace: Default::default(),
            #[cfg(target_os = "linux")]
            guest_spawn_pin: None,
            env_contract: None,
        }
    }

    /// Bind the allowlist snapshot `warn_env_allowlist_gaps` captured
    /// for this launch under `opts` — the same one the stderr warnings
    /// and the `server.connected` audit details report. The
    /// `launch.env` observation the spawn produces reuses it rather
    /// than re-reading the parent environment, so every diagnostic
    /// surface describes one snapshot of the consulted allowlist; the
    /// binding keys on `opts`' restriction so a snapshot can never be
    /// reported against options it did not diagnose.
    pub(crate) fn set_env_contract(
        &mut self,
        opts: &SpawnOptions,
        report: Option<env::EnvContractReport>,
    ) {
        self.env_contract = report.map(|report| BoundEnvContract {
            restrict_environment: opts.restrict_environment,
            allowed_names: opts.allowed_names.clone(),
            report,
        });
    }

    /// Bind the PR-16 Linux egress selection `run`/`plan` computed.
    /// The selection is evidence: `selected` picks the dispatch route
    /// (namespaced spawn vs native `pre_exec`), `probe`/`missing`/
    /// `violations`/`dns_upstream` flow into every plan/report the
    /// warden produces. A refused selection stays recorded (the
    /// mechanism member says what was asked and why it refused) —
    /// spawn paths refuse before dispatch.
    #[cfg(target_os = "linux")]
    pub fn set_linux_selection(&mut self, selection: select::LinuxSelection) {
        self.linux_selection = Some(selection);
    }

    /// The bound mechanism from the Linux selection — `None` when no
    /// selection ran (legacy callers) or the selection refused.
    #[cfg(target_os = "linux")]
    pub fn linux_selected_mechanism(&self) -> Option<LinuxNativeMechanism> {
        self.linux_selection
            .as_ref()
            .and_then(|s| s.target_mechanism())
    }

    /// The stored selection evidence — `Some` once the selector ran,
    /// including on a refusal (`selected == None`).
    #[cfg(target_os = "linux")]
    pub fn linux_selection(&self) -> Option<&select::LinuxSelection> {
        self.linux_selection.as_ref()
    }

    /// The plan/report `mechanism` member — `Some` whenever the Linux
    /// selector ran, so a refused selection still records its
    /// evidence; `None` for callers that never selected.
    #[cfg(target_os = "linux")]
    fn mechanism_record(&self) -> Option<crate::execution::MechanismSelection> {
        let Some(route) = &self.destinations else {
            return self.linux_selection.as_ref().map(|s| s.to_record());
        };
        Some(crate::execution::MechanismSelection {
            requested: "auto",
            selected: Some(crate::enforcement::capability::LINUX_DESTINATIONS.id),
            reason: Some(
                "Landlock limits destinations only to ports of TCP; a supervisor judges the rest"
                    .to_string(),
            ),
            missing: Vec::new(),
            violations: Vec::new(),
            dns_upstream: route.upstream.map(|upstream| upstream.to_string()),
            probe: None,
            namespaced: None,
            connect_proxy: None,
            destinations: None,
        })
    }

    /// Outside Linux only a process behind the CONNECT proxy has more to say
    /// than which system it runs on.
    #[cfg(not(target_os = "linux"))]
    fn mechanism_record(&self) -> Option<crate::execution::MechanismSelection> {
        use crate::enforcement::capability::{MACOS_CONNECT_PROXY, WINDOWS_CONNECT_PROXY};
        let (mechanism, reason) = match cfg!(windows) {
            true => (
                WINDOWS_CONNECT_PROXY,
                "an AppContainer limits no destinations; it can reach only a proxy, which judges \
                 them",
            ),
            false => (
                MACOS_CONNECT_PROXY,
                "sandbox-exec limits destinations only to ports of this machine; a proxy judges \
                 the rest",
            ),
        };
        self.uses_connect_proxy()
            .then(|| crate::execution::MechanismSelection {
                requested: "auto",
                selected: Some(mechanism.id),
                reason: Some(reason.to_string()),
                missing: Vec::new(),
                violations: Vec::new(),
                dns_upstream: None,
                probe: None,
                namespaced: None,
                connect_proxy: None,
                destinations: None,
            })
    }

    /// Whether the process needs the loopback CONNECT proxy. PSEC limits
    /// destinations by itself.
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn uses_connect_proxy(&self) -> bool {
        let os = crate::execution::TargetOs::host();
        let appcontainer = self.windows_mechanism == WindowsNativeMechanism::AppContainer;
        (cfg!(target_os = "macos") || cfg!(windows) && appcontainer)
            && crate::policy::isolation::network::proxied(&self.policy, os)
    }

    /// On non-Windows hosts a non-default `windows_mechanism` cannot
    /// exist — the refusal reason for plans and spawn paths.
    #[cfg(not(target_os = "windows"))]
    fn mechanism_unavailable_reason(&self) -> Option<&'static str> {
        if let Some(refusal) = self.isolation_refusal() {
            return Some(refusal);
        }
        (self.windows_mechanism != WindowsNativeMechanism::AppContainer).then_some(
            "the requested native Windows mechanism does not exist on this \
             host — the launch refuses, no fallback applies",
        )
    }

    /// Same guard on Windows: every mechanism name is implemented there;
    /// the keep-for-symmetry check catches a future mechanism with no
    /// host implementation rather than silently dropping it.
    #[cfg(target_os = "windows")]
    fn mechanism_unavailable_reason(&self) -> Option<&'static str> {
        self.isolation_refusal()
    }

    /// The launch path passes the permissions of one worker. A version 4
    /// policy that still has tools in it says nothing about a process.
    fn isolation_refusal(&self) -> Option<&'static str> {
        (!crate::policy::isolation::launch::is_process_policy(&self.policy)).then_some(
            "a version 4 policy was passed to the sandbox without being planned into a worker",
        )
    }

    /// The native OS sandbox backend `spawn_child*` dispatch is bound to
    /// on this host — the value `server.connected`/`server.error` records
    /// report as `enforcement.backend`. [`SandboxBackend::None`] when no
    /// such binding exists: the selected mechanism is absent on this
    /// host (the dispatch refuses rather than silently downgrade, so
    /// there is no backend to name) or the platform has no backend at
    /// all. A caller-side sandbox skip (`--dry-run`,
    /// `MCP_WRIT_SKIP_SANDBOX`, `--sandbox-unsupported`,
    /// `sandbox=disabled`) reports [`SandboxBackend::None`] itself — the
    /// caller maps it before dispatch.
    pub fn sandbox_backend(&self) -> SandboxBackend {
        if self.mechanism_unavailable_reason().is_some() {
            return SandboxBackend::None;
        }
        #[cfg(target_os = "linux")]
        {
            return match self.linux_selected_mechanism() {
                Some(LinuxNativeMechanism::Namespaced) => SandboxBackend::Namespaced,
                Some(LinuxNativeMechanism::Native) => SandboxBackend::LandlockSeccomp,
                // A selection that ran and refused binds to no backend —
                // same `None` semantics as `mechanism_unavailable_reason`.
                // A legacy warden that never selected dispatches the
                // native route.
                None if self.linux_selection.is_some() => SandboxBackend::None,
                None => SandboxBackend::LandlockSeccomp,
            };
        }
        #[cfg(target_os = "macos")]
        {
            return SandboxBackend::SandboxExec;
        }
        #[cfg(target_os = "windows")]
        {
            return match self.windows_mechanism {
                WindowsNativeMechanism::AppContainer => SandboxBackend::AppContainer,
                WindowsNativeMechanism::Psec => SandboxBackend::Psec,
            };
        }
        #[allow(unreachable_code)]
        SandboxBackend::None
    }

    /// Deprecated no-op.
    ///
    /// This method does not apply `no_new_privs`, Landlock, or seccomp.
    /// Child-process sandboxing is applied during `spawn_child`.
    #[deprecated(
        note = "sandboxing is applied to the child during spawn_child; this method is a no-op"
    )]
    pub fn apply_sandbox(&self) -> Result<(), WardenError> {
        tracing::debug!(
            "Warden: apply_sandbox is a no-op; child process sandboxing is applied during spawn_child"
        );
        Ok(())
    }

    /// The enforcement plan for a spawn under `opts` — generated by the
    /// same rule builders the spawn paths use (their artifacts are
    /// discarded). Nothing is applied and no process is spawned.
    ///
    /// `sandbox_skip` describes a deliberately unsandboxed launch
    /// (dry-run / `MCP_WRIT_SKIP_SANDBOX`): OS controls become `Skipped`
    /// and no grants are produced — the plan reflects what that launch
    /// does, which is "no OS sandbox".
    /// Whether the plan/report should describe the namespaced route —
    /// the selection's pick, or (for a refused selection) the route
    /// that was attempted/preferred: explicit `namespaced` plans
    /// namespaced, `auto` plans its namespaced preference, explicit
    /// `native` plans native. A refused selection still produces the
    /// attempted route's plan so the refusal is diagnosable.
    #[cfg(target_os = "linux")]
    fn namespaced_plan_route(&self) -> bool {
        match self.linux_selection.as_ref() {
            Some(s) => match s.selected {
                Some(LinuxNativeMechanism::Namespaced) => true,
                Some(_) => false,
                None => s.requested != crate::execution::LinuxMechanismRequest::Native,
            },
            None => false,
        }
    }

    pub fn enforcement_plan(
        &self,
        program: Option<&Path>,
        command: &str,
        opts: &SpawnOptions,
        sandbox_skip: Option<&'static str>,
        dry_run: bool,
    ) -> EnforcementPlan {
        // A requested mechanism that does not exist on this host marks
        // the OS controls Skipped with the refusal reason — the plan
        // describes what a launch would do, and this launch would refuse.
        let sandbox_skip = sandbox_skip.or_else(|| self.mechanism_unavailable_reason());
        #[cfg(target_os = "linux")]
        if self.namespaced_plan_route() {
            return plan::build_plan_namespaced(
                &self.policy,
                opts,
                sandbox_skip,
                dry_run,
                self.mechanism_record(),
            );
        }
        #[cfg(target_os = "linux")]
        if self.destinations.is_some() && sandbox_skip.is_none() {
            let mut plan =
                plan::build_plan_supervised(&self.policy, opts, dry_run, self.guest_entrypoint);
            plan.mechanism = self.mechanism_record();
            return plan;
        }
        let mut plan = plan::build_plan(
            &self.policy,
            program,
            command,
            opts,
            sandbox_skip,
            dry_run,
            self.windows_mechanism,
        );
        plan.mechanism = self.mechanism_record();
        plan
    }

    /// Access the policy associated with this Warden instance.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }
}

/// The PSEC capability probe `plan` reports as a check — `Ok` carries
/// the one-line probe detail; `Err` is the refusal reason a launch
/// would hit. Off-Windows the probe is a fixed refusal: the mechanism
/// does not exist there.
#[cfg(target_os = "windows")]
pub(crate) fn psec_capability_probe() -> Result<String, WardenError> {
    windows_psec::capability_probe().map(|p| windows_psec::probe_detail(&p))
}

#[cfg(not(target_os = "windows"))]
pub(crate) fn psec_capability_probe() -> Result<String, WardenError> {
    Err(WardenError::sandbox_setup(
        crate::error::SandboxStage::Prepare,
        "PSEC does not exist on this host — a psec launch would refuse".to_string(),
    ))
}

/// macOS CPython finds its install prefix from the exec'd image path
/// (`_NSGetExecutablePath`), not `argv[0]`: a venv's `bin/python` exec'd
/// by its resolved base-interpreter path loses `pyvenv.cfg` discovery and
/// runs as the base install. `PYTHONEXECUTABLE` is the getpath hook
/// consulted before the image path, so the child receives the caller's
/// spelled interpreter path whenever the verified image differs from it.
/// A bare `command` (no path separator) has no spelled path: it is
/// resolved through PATH, and the hit is exported only when it
/// canonicalizes to the same `program` that was hash-verified — a
/// mismatch would anchor getpath at an interpreter other than the
/// validated image, so it is left unset.
#[cfg(target_os = "macos")]
fn python_executable_override(command: &str, program: Option<&Path>) -> Option<PathBuf> {
    let program = program?;
    let spelled = Path::new(command);
    if program == spelled {
        return None;
    }
    // The verified image's file name classifies alongside the spelled
    // command — a renamed alias exec'd as CPython still needs the hook.
    if crate::workload::CommandNames::new(command, Some(program)).interpreter()
        != Some(crate::workload::InterpreterKind::Python)
    {
        return None;
    }
    if command.contains(['/', '\\']) {
        if spelled.is_absolute() {
            Some(spelled.to_path_buf())
        } else {
            std::env::current_dir().ok().map(|d| d.join(spelled))
        }
    } else {
        let hit = crate::workload::search_path(command)?;
        if crate::workload::same_file(&hit, program) {
            Some(hit)
        } else {
            tracing::warn!(
                "PYTHONEXECUTABLE not set: PATH resolution of '{command}' ({}) does not match the verified image {}",
                hit.display(),
                program.display()
            );
            None
        }
    }
}

#[cfg(test)]
mod tests;

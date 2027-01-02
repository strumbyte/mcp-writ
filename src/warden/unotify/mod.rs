//! Linux IP-layer PoC — a seccomp user-notification supervisor for
//! `connect(2)` (improvement plan PR-07).
//!
//! An opted-in launch (`mcp-writ unotify-run …`) runs the ordinary Linux
//! sandbox pipeline in the child's `pre_exec` — `no_new_privs` →
//! Landlock → *this module's notification filter* → the policy seccomp
//! program — with the notification stage inserted before the policy
//! filter on purpose: installing it needs `seccomp(2)` plus
//! `sendmsg(2)`/`close(2)` for the listener-fd handoff, syscalls the
//! policy allowlist may not grant the workload. Return-action
//! precedence is fixed by the kernel regardless of install order
//! (`ERRNO` still beats `USER_NOTIF`, `USER_NOTIF` beats `ALLOW`), so
//! the insertion changes nothing about which verdict a syscall gets.
//!
//! The child installs a filter that returns `SECCOMP_RET_USER_NOTIF`
//! for `connect`, `SECCOMP_RET_ALLOW` for everything else on the
//! native architecture, and `SECCOMP_RET_KILL_PROCESS` for a foreign
//! arch or an x32-ABI syscall number (both carry a syscall table this
//! filter's numbers do not line up with — an x32 task even reports the
//! native `arch` word, so the `nr >= 0x4000_0000` bound is what closes
//! that hole; killing it is the fail-closed answer). The kernel
//! hands the filter's listener fd to the child; the child passes it to
//! the supervisor over an `SCM_RIGHTS` socketpair before `exec`, and the
//! parent polls that fd.
//!
//! For each notification the supervisor:
//!
//! 1. reads the child's `sockaddr` with `process_vm_readv` (the
//!    documented alternative `/proc/<pid>/mem` needs the same
//!    ptrace-read capability; the PoC uses `process_vm_readv` only),
//! 2. revalidates the notification id
//!    (`SECCOMP_IOCTL_NOTIF_ID_VALID` — checked after the memory read
//!    so a task that died mid-handling is never answered or audited;
//!    a dead id means the triggering task was killed and needs no
//!    answer),
//! 3. decodes IPv4/IPv6 destination + port (a non-`AF_INET`/`AF_INET6`
//!    family is *not* an IP destination, so no IP rule is evaluated: once
//!    the pinned socket's `SO_DOMAIN` confirms it is not INET, the connect
//!    is emulated on that socket and counted — except a pathname `AF_UNIX`
//!    connect, which is refused because the path would resolve in the
//!    supervisor's mount namespace; `allow unix=` therefore does
//!    not enable them here. An abstract `AF_UNIX` connect is refused too
//!    unless the policy waives Landlock's abstract-socket scope. See
//!    [`LIMITATIONS`](crate::warden::unotify::LIMITATIONS)),
//! 4. detects the socket's transport through `getsockopt(SO_PROTOCOL)`
//!    on the pinned object for the verdict's proto input and the audit
//!    `proto` field (`"unknown"` when the fd cannot be pinned or read),
//! 5. evaluates the destination against the policy's IP-layer rules
//!    ([`IpLayerEvaluator`](crate::warden::unotify::IpLayerEvaluator))
//!    and the TTL-scoped dynamic grants
//!    ([`GrantSource`](crate::warden::unotify::GrantSource)),
//! 6. *emulates* an allowed connect rather than continuing it: the
//!    socket object itself is pinned via `pidfd_open` + `pidfd_getfd`
//!    at notification time (before the verdict — step 0, ahead of the
//!    memory read), the worker runs `connect(2)` on that same object
//!    with the pinned sockaddr bytes it evaluated, and answers with
//!    the emulated result (`val`/`error`, no `CONTINUE` flag) after
//!    emitting a buffered `sandbox.network_allowed` — so the kernel
//!    never re-reads the child's `sockaddr` pointer, and a sibling
//!    rewriting the fd table entry (`close`/`dup2`) after the pin
//!    cannot substitute another socket under an already-made verdict,
//!    even across a publication deferral. A denied connect gets an
//!    `EACCES` error after committing `sandbox.network_denied` through
//!    the launch's fail-closed audit path. `CONTINUE` (kernel ≥ 5.5)
//!    is never the answer to a `connect`; it remains only for the startup
//!    probe and, defensively, a notification for any other syscall.
//!
//! Fail-closed contract:
//!
//! - `check_support` refuses at startup when the kernel lacks user
//!   notification / `CONTINUE` — never silently degrades, regardless of
//!   `sandbox.allow_degraded` (that dial covers *Landlock* level, not
//!   this feature).
//! - Listener install or fd handoff failure aborts the spawn
//!   (`SandboxStage::Apply`/`ProcessSpawn`), not a degraded run.
//! - Supervisor death fails closed at the kernel itself: a released
//!   listener fd makes pending and future `connect` calls return
//!   `ENOSYS`; the command additionally kills the supervised child.
//! - A fail-closed audit sink that has failed flips *allowed* connects
//!   to denied — protected traffic never passes unaudited. Allowed
//!   connects are themselves recorded (`sandbox.network_allowed`,
//!   buffered like the dns-gate's allow-side records).
//! - The emulated `connect` runs against the pinned sockaddr the
//!   verdict evaluated — a child rewrite between inspection and
//!   response is inert. The residual asymmetry (incl. `MSG_FASTOPEN`
//!   connect-less sends) is documented in
//!   [`LIMITATIONS`](crate::warden::unotify::LIMITATIONS).
//!
//! `connect` needs to be present in `syscalls.allowed` for this layer
//! to ever see it: a policy filter that denies `connect` at `ERRNO`
//! wins over the notification (the deny stays denied — it is enforced
//! one layer lower, just unaudited here).

pub(in crate::warden) mod filter;
mod grants;
pub(in crate::warden) mod handoff;
mod inspect;
pub(in crate::warden) mod notif;
mod pathwatch;
mod probe;
mod report;
mod spawn;
mod supervisor;
#[cfg(test)]
mod tests;

// The evaluator moved to `crate::warden::ip_eval` when the namespaced
// and macOS CONNECT-proxy paths started sharing it — this re-export
// keeps the historical path working for Linux consumers.
pub use crate::warden::ip_eval::{IpLayerEvaluator, IpVerdict};
pub use grants::GrantSource;
pub(crate) use grants::{SnapshotGrant, load_snapshot};
pub use pathwatch::{OPEN_PATH_NRS, PathDenyWatcher};
pub use probe::check_support;
pub use report::{LIMITATIONS, ip_layer_status, report_json};
pub use spawn::{SupervisedSpawn, finish_launch_registration, spawn_supervised};
pub use supervisor::{
    Supervisor, SupervisorConfig, SupervisorEnd, SupervisorExit, SupervisorStats,
    abstract_unix_unscoped,
};

// The child-side half `linux_spawn` stores on `LinuxSandboxBits`.
pub(crate) use handoff::UnotifyChild;
// Parent-side arm — used by the self-test's supervised-open probe
// through `spawn_child_async_impl` (the returned `UnotifyParent` is
// held by inference; `recv_listener` rides on it).
pub(super) use handoff::enable_unotify;

//! PR-09 PoC — namespaced egress control:
//! `userns + netns + mountns` around the workload, a TUN as the only
//! egress device, and a user-space TCP/UDP proxy that enforces the
//! policy's structured egress rules per flow/datagram.
//!
//! Why this exists beside the PR-07 `unotify` path: `connect(2)`
//! supervision cannot see unconnected `sendto`/`sendmsg` datagrams,
//! `MSG_FASTOPEN` payloads, `io_uring` submits, or raw sockets. Inside
//! a dedicated network namespace the *only* path out is the TUN fd the
//! parent holds, so every IP packet — connected or not — crosses the
//! proxy. The proxy therefore covers what unotify cannot, and the
//! report says so instead of stretching the older mechanism's claims.
//!
//! Data plane, per protocol (IPv4+IPv6 since PR-26a; see `stack` for
//! the drop list):
//!
//! - **TCP** — every inbound SYN is DNAT-rewritten to a fixed smoltcp
//!   listener (`nat`); the accepted flow's original destination is
//!   recovered from the NAT table, evaluated by the `IpLayerEvaluator`
//!   plus the live DNS grants, then spliced to a real host socket or
//!   reset. smoltcp has no wildcard-port listen, so DNAT is the
//!   interception mechanism — the same design gVisor/tun2socks use.
//! - **UDP** — per-datagram evaluation; allowed datagrams are relayed
//!   through a real `UdpSocket` and replies are re-encapsulated onto
//!   the TUN. Port-53 datagrams never leave: they are answered by the
//!   embedded DNS gate regardless of the queried address (DNS
//!   intercept — a raw `8.8.8.8` query cannot bypass the name layer).
//! - **DNS over TCP** — port-53 TCP flows are DNAT'd to the gate's TCP
//!   listener and answered through the same pipeline.
//! - **Everything else** (ICMP, fragments, extension headers, unknown
//!   protocols) — dropped. Fail-closed by construction: a protocol the
//!   proxy does not terminate has no egress at all. Both IP families
//!   are live inside the child netns (PR-26a): v6 TCP/UDP are DNAT'd
//!   and relayed through the same tables as v4, while uninspectable
//!   v6 elements (extension-header chains, fragments, ICMPv6 — no
//!   Packet-Too-Big is needed since the proxy re-originates every
//!   flow on the host's own sockets) stay dropped.
//!
//! Process shape:
//!
//! ```text
//!   mcp-writ namespaced-run            (parent — holds tun fd + proxy)
//!     └── mcp-writ namespaced-init     (unprivileged helper, re-exec'd)
//!           unshare(USER|NET|NS) → uid_map → tun → routes →
//!           resolv.conf bind-mount → fd handoff → sandbox → exec workload
//! ```
//!
//! The init helper re-execs `/proc/self/exe` so all setup runs post-exec
//! (no post-fork allocator hazards), hands the TUN fd back over a
//! `SOCK_SEQPACKET` socketpair, and only then applies the Linux sandbox
//! bits and execs the workload. Setup failure at any stage → `ERR` on
//! the socket → the parent refuses the launch; there is no fallback to
//! a natively networked child.

// PR-29: boundary module — every `unsafe` block must carry a `// SAFETY:`
// note stating the invariant the block relies on.
#![deny(clippy::undocumented_unsafe_blocks)]

mod custody;
mod init;
mod lifetime;
pub(crate) use lifetime::NamespaceLifetime;
pub(super) use lifetime::open_pidfd;
pub(crate) mod launch;
#[allow(unused_imports)]
pub(crate) use launch::drain_startup_cleanups;
pub(crate) mod nat;
mod netlink;
mod probe;
pub(crate) mod report;
mod spawn;
pub(crate) mod stack;

pub(crate) use probe::{ProbeReport, run_probe};
pub(crate) use spawn::{Confinement, SpawnConfig, policy_memfd, spawn_namespaced_child};
// `NamespacedChild`/`NamespacedChildTokio` are the spawn result types —
// callers hold them by inference, so the names stay in `spawn`
// (private module).
#[allow(unused_imports)]
pub(crate) use spawn::{NamespacedChild, NamespacedChildTokio};
pub(crate) use stack::{ProxyConfig, ProxyStats, run_proxy};

/// `namespaced-init` / `namespaced-probe` are internal entry points the
/// parent execs on `/proc/self/exe`; `main` dispatches on them before
/// the normal CLI parse so they never appear in `--help`.
pub(crate) const INIT_SUBCOMMAND: &str = "namespaced-init";
pub(crate) const PROBE_SUBCOMMAND: &str = "namespaced-probe";

pub(crate) const CUSTODY_SUBCOMMAND: &str = "namespaced-cleanup-owner";
pub(crate) use custody::owner_entry;

/// Entry point for the internal `namespaced-init` helper — never
/// returns on success (it execs the workload).
pub(crate) fn init_entry() -> i32 {
    init::init_main()
}

/// Entry point for the internal `namespaced-probe` helper — prints the
/// capability report JSON on stdout and exits 0/1.
pub(crate) fn probe_entry() -> i32 {
    probe::probe_main()
}

/// The proxy's identity inside the netns — gateway, NAT target, and
/// the DNS nameserver the child's `resolv.conf` points at.
pub(crate) const GATEWAY_V4: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 250, 0, 1);
/// The workload's fixed address.
pub(crate) const WORKLOAD_V4: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 250, 0, 2);
/// smoltcp listener every non-DNS TCP flow is DNAT'd to.
pub(crate) const TCP_NAT_PORT: u16 = 40404;
/// smoltcp listener for DNS-over-TCP interception.
pub(crate) const DNS_TCP_NAT_PORT: u16 = 4053;
/// The proxy's v6 identity inside the netns (PR-26a). ULA space
/// (`fd00::/8`) mirroring the v4 layout — the TUN is point-to-point
/// with no NDP, so the choice needs no global uniqueness.
pub(crate) const GATEWAY_V6: std::net::Ipv6Addr =
    std::net::Ipv6Addr::new(0xfd00, 0x0250, 0, 0, 0, 0, 0, 1);
/// The workload's fixed v6 address.
pub(crate) const WORKLOAD_V6: std::net::Ipv6Addr =
    std::net::Ipv6Addr::new(0xfd00, 0x0250, 0, 0, 0, 0, 0, 2);
/// Environment variables the parent passes to the init helper. They
/// are scrubbed before the workload execs so a restricted environment
/// never leaks them.
pub(crate) mod init_env {
    pub const SOCK_FD: &str = "MCP_WRIT_NS_SOCKFD";
    pub const EXE: &str = "MCP_WRIT_NS_EXE";
    pub const POLICY: &str = "MCP_WRIT_NS_POLICY";
    /// `1` → skip the Landlock/seccomp apply (probe/debug only; the
    /// report records the skipped state honestly). A parent→init
    /// control, not ambient environment: `spawn` strips `MCP_WRIT_NS_*`
    /// from the inherited/policy-filtered env and forwards this flag
    /// only when the supervisor's own env opted in.
    pub const SKIP_SANDBOX: &str = "MCP_WRIT_NS_SKIP_SANDBOX";
    /// `1` → build only the user + mount + PID namespaces that bound
    /// the workload's lifetime: no netns/TUN, no masked trees, no
    /// Landlock/seccomp. An unsandboxed launch of a pinned workload uses
    /// it so teardown is still proven by the kernel. Set only by the
    /// spawn path, never forwarded from ambient env.
    pub const LIFETIME_ONLY: &str = "MCP_WRIT_NS_LIFETIME_ONLY";
    /// Comma-separated fd numbers the fd-scrub must keep open for the
    /// workload exec — the pin's fd-exec descriptors, uncloaked in the
    /// spawn's `pre_exec` so they survive init's own re-exec. Set only
    /// by the spawn path, never forwarded from ambient env.
    pub const KEEPFDS: &str = "MCP_WRIT_NS_KEEPFDS";
    /// fd number of a `F_DUPFD_CLOEXEC` dup of a payload-pinned
    /// entrypoint script — uncloaked by the spawn's `pre_exec` like the
    /// exe pins but *not* a `KEEPFDS` member: init re-reads the pinned
    /// object through it, re-hashes the bytes against `ENTRYPIN_SHA`,
    /// and mounts the verified copy over `ENTRYPIN_TARGET` inside its
    /// mount namespace as defense in depth. Host-side renames can
    /// still move the dentry that bind mount follows, so the parent's
    /// root-controlled-path gate remains the immutability proof. The fd
    /// scrub closes the descriptor before the workload exec. Set only
    /// by the spawn path.
    pub const ENTRYPIN_FD: &str = "MCP_WRIT_NS_ENTRYPIN_FD";
    /// The payload path the verified copy is mounted over — the
    /// resolved real path the interpreter opens (the pin's
    /// cwd-resolved argv spelling).
    pub const ENTRYPIN_TARGET: &str = "MCP_WRIT_NS_ENTRYPIN_TARGET";
    /// The `sha256:<hex>` the bytes read through `ENTRYPIN_FD` must
    /// hash to — the manifest's own entrypoint digest, so the mounted
    /// copy is the pinned content even if the object was rewritten
    /// in place after the parent's last check.
    pub const ENTRYPIN_SHA: &str = "MCP_WRIT_NS_ENTRYPIN_SHA";
    /// Fault-injection hook for the e2e supervision-loss leg: a
    /// millisecond count set on the *supervisor's* environment ends the
    /// egress proxy task that long after it starts — the same teardown
    /// a real proxy death produces (`proxy_lost`, fail-closed kill).
    /// `launch` reads it only in debug builds (`#[cfg(debug_assertions)]`),
    /// so a release binary carries neither the read nor the switch. It is
    /// never consumed by init — listing it in `ALL` keeps it out of
    /// the init/workload environment — and its only effect is the
    /// fail-closed direction, never a weakened verdict.
    pub const PROXY_KILL_AFTER_MS: &str = "MCP_WRIT_NS_PROXY_KILL_AFTER_MS";
    /// Test-only fixture hook for the conditional `/tmp` mask (PR-05):
    /// `1` on the supervisor's environment makes init take the
    /// resolv.conf bind-mount branch — covering `/tmp` with the
    /// private tmpfs — even when the host's resolver already lives
    /// under `/run`, so e2e legs pin the masking decision
    /// `tmp_mask_planned` predicts on the supervisor side. Debug
    /// builds only (`#[cfg(debug_assertions)]` on both the spawn's
    /// forward and init's read); a release binary carries neither.
    /// Listing it in `ALL` also keeps ambient values out of the
    /// workload's environment.
    pub const FORCE_TMP_MASK: &str = "MCP_WRIT_NS_FORCE_TMP_MASK";
    pub const ALL: &[&str] = &[
        SOCK_FD,
        EXE,
        POLICY,
        SKIP_SANDBOX,
        LIFETIME_ONLY,
        KEEPFDS,
        ENTRYPIN_FD,
        ENTRYPIN_TARGET,
        ENTRYPIN_SHA,
        PROXY_KILL_AFTER_MS,
        FORCE_TMP_MASK,
    ];
}

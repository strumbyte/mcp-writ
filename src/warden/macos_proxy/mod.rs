//! macOS loopback CONNECT proxy path, used by `macos-proxy-run` and by
//! `run` for a version 4 process whose destinations are limited:
//! a `sandbox-exec` profile whose only outbound TCP endpoint is a
//! loopback CONNECT proxy, plus that proxy (`connect_proxy`), which runs in
//! this process, evaluates the policy's name/IP destination rules and dials
//! outward itself.
//!
//! Why this exists beside the `sandbox-exec`-only path: SBPL remote
//! rules can express `localhost:port` endpoints and nothing else —
//! verified on macOS 26: `(remote ip)` and literal-IP `remote tcp`
//! addresses are rejected at profile load ("host must be * or
//! localhost"). Destination rules therefore stay Auditor-enforced on
//! the native path. The proxy converts that gap into a real control:
//! every outbound `connect(2)` inside the sandbox dead-ends at the
//! loopback listener, whose `CONNECT host:port` authority carries the
//! intended destination explicitly — name rules apply to the authority
//! string, IP rules to the literal or resolved address.
//!
//! What the profile denies in proxy mode:
//!
//! - **all non-loopback TCP** — kernel-`EPERM`; the only outbound
//!   endpoint is `localhost:<proxy>` (plus policy-declared
//!   `localhost:port` rules). Kernel denies are not observable to
//!   user space, so they cannot emit `sandbox.network_denied` — the
//!   audited deny is the proxy's own evaluation result.
//! - **all UDP** — no CONNECT equivalent exists; `sendto`/`connect`
//!   on datagram sockets is denied outright.
//! - **the OS resolver** — `com.apple.mDNSResponder` is not granted,
//!   so `getaddrinfo` fails inside the sandbox. A workload resolves
//!   nothing locally; it, or the library that `run` loads into it
//!   ([`library`]), hands hostnames to the proxy and the proxy
//!   resolves outside the sandbox. This is the plan's fail-closed
//!   posture: an OS-resolved name could reach an upstream DNS server
//!   the policy never judged (a covert egress channel).
//! - **loopback/private-utility CONNECT destinations at the proxy** —
//!   `CONNECT` to loopback, unspecified, link-local, or multicast
//!   addresses is refused regardless of policy: the proxy runs on the
//!   host network where those addresses name host services, not the
//!   sandbox's own loopback (SSRF guard; the workload cannot run
//!   loopback servers anyway — `network-bind` is granted only for
//!   policy-declared `allow_listen`, pinned to loopback).
//!
//! Process shape (all in the `mcp-writ` parent; the sandbox only ever
//! wraps the workload):
//!
//! ```text
//!   mcp-writ macos-proxy-run --policy p.kdl -- <workload>
//!     ├── CONNECT proxy task  (tokio listener on 127.0.0.1:port)
//!     └── sandbox-exec -p <SBPL> -- <workload>   (egress → proxy only)
//! ```
//!
//! Fail-closed ordering: helper validation, profile build, listener
//! bind, and spawn refuse before launch; proxy-task or audit-sink
//! loss kills the workload's process group rather than let it run
//! unenforced (its egress is loopback-only either way — supervision
//! is about not stranding the workload, not about a wider hole).

pub(crate) mod library;
#[cfg(target_os = "macos")]
mod report;
#[cfg(target_os = "macos")]
mod spawn;

#[cfg(target_os = "macos")]
pub(crate) use crate::warden::macos_sandbox::SpawnLiveness;
#[cfg(target_os = "macos")]
pub(crate) use report::report_json;
#[cfg(target_os = "macos")]
pub(crate) use spawn::spawn_proxy_child;

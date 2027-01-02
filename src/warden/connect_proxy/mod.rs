//! The loopback CONNECT proxy, the only way out for a process whose
//! destinations are limited, on a system that cannot limit them itself.
//! What keeps the process from going around it is the matter of each
//! system: on macOS the `sandbox-exec` profile (`macos_proxy`), on Windows an
//! AppContainer without network capabilities (`windows_listener`).
//!
//! The `CONNECT host:port` authority carries the intended destination:
//! name rules apply to the authority string, IP rules to the literal or
//! resolved address. The proxy resolves names and connects outward itself,
//! outside the sandbox.
//!
//! `CONNECT` to loopback, unspecified, link-local, or multicast addresses is
//! refused regardless of policy: the proxy runs on the host network, where
//! those addresses name services of the host (SSRF guard). Only on Windows,
//! where the process cannot go there by itself, the proxy connects to the
//! ports of this machine that a rule names.

mod proxy;
mod runtime;

pub(crate) use crate::policy::host::is_protected_dest;
pub(crate) use proxy::{ConnectProxy, ConnectProxyConfig, ProxyStats};
#[cfg(windows)]
pub(crate) use runtime::worker_proxy_env;
pub(crate) use runtime::{
    ConnectProxyRuntime, Way, apply_proxy_env, apply_worker_proxy_env, listen_here, start,
};

use std::net::SocketAddr;

/// Proxy env the workload receives. The credential is a per-launch
/// bearer token in the URL userinfo — proxy-aware clients translate it
/// into `Proxy-Authorization` automatically, and a sibling sandboxed
/// (or accidental local) client cannot piggyback the listener without
/// it. `no_proxy`/`NO_PROXY` are scrubbed so nothing bypasses the
/// proxy to a port it could otherwise reach.
pub(crate) const PROXY_ENV_VARS: &[&str] = &[
    "http_proxy",
    "HTTP_PROXY",
    "https_proxy",
    "HTTPS_PROXY",
    "all_proxy",
    "ALL_PROXY",
];

/// Username half of the injected proxy credential — the password half
/// is the per-launch token.
pub(crate) const PROXY_USER: &str = "mcpwrit";

/// TTL cap applied to name→IP grants minted from the proxy's own
/// resolutions. `getaddrinfo` does not return answer TTLs, so a grant
/// cannot inherit the real answer lifetime — a fixed cap bounds the
/// widening window (the grant only ever re-authorizes a flow to an
/// address the resolver actually vended for an allowed name). The DNS
/// gate's answer-accurate TTLs remain the stronger mechanism on paths
/// that run it.
pub(crate) const PROXY_GRANT_TTL: std::time::Duration = std::time::Duration::from_secs(300);

/// Bound on the CONNECT request head — a client sending more gets a
/// plain close; headers beyond this are a protocol violation, not a
/// bigger buffer.
pub(crate) const MAX_HEAD_BYTES: usize = 8192;

/// Per-phase timeouts so a stalled client cannot pin proxy tasks.
pub(crate) const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
pub(crate) const RESOLVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
pub(crate) const DIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Concurrent pre-tunnel connections — the stricter budget: a flood
/// of half-finished handshakes must not pin every slot before the
/// established-tunnel cap is even reached.
pub(crate) const MAX_PROXY_HANDSHAKES: usize = 64;
/// Concurrent established CONNECT tunnels — each owns two sockets, a
/// task, and relay buffers.
pub(crate) const MAX_PROXY_TUNNELS: usize = 128;
/// A tunnel idle past this is closed — silence still pins a slot and
/// both sockets.
pub(crate) const RELAY_IDLE: std::time::Duration = std::time::Duration::from_secs(300);
/// Absolute tunnel lifetime — no relay outlives its launch context.
pub(crate) const RELAY_LIFETIME: std::time::Duration = std::time::Duration::from_secs(3600);

/// The listener + credential a spawned workload is pointed at.
pub(crate) struct ProxyEndpoint {
    /// Loopback address the CONNECT proxy accepts on — injected into
    /// the sandbox of the process and its proxy env vars.
    pub addr: SocketAddr,
    /// The expected `Proxy-Authorization` credential password
    /// ([`PROXY_USER`] is the fixed username).
    pub token: String,
}

/// Generate a fresh per-launch proxy credential (32 hex chars).
pub(crate) fn new_proxy_token() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// The `Proxy-Authorization` header value a client with the injected
/// env URL sends — `Basic base64(<PROXY_USER>:<token>)`. Compared
/// byte-exact (the b64 form is canonical).
pub(crate) fn expected_auth(token: &str) -> String {
    format!(
        "Basic {}",
        base64_encode(format!("{PROXY_USER}:{token}").as_bytes())
    )
}

/// RFC 4648 base64, standard alphabet with padding — the credential
/// check needs no external crate.
pub(super) fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

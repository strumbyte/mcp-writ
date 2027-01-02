//! PSEC (Windows Process Security) expressibility: the measured v1.0
//! contract limits on egress, environment, transport, and fs spellings.
//! Shared with the launch-time warden policy-check so a policy that can
//! never be enforced fails at load, not at spawn.

use crate::error::PolicyError;
use crate::execution::{ExecutionTarget, TargetOs};
use crate::policy::{Policy, TransportType};

/// Target-OS representability: constraints the workload OS cannot express.
/// Decided by `os` — the *workload's* OS — so a Windows host can still
/// accept a policy for a Linux container guest.
/// Whether a policy `allowed`/`denied` host entry can be encoded as a
/// PSEC egress destination: only literal IPv4 addresses produce a
/// subnet rule (`IpSubnet{address, prefix_length:32}`) — the measured
/// v1.0 contract. Hostnames, wildcards and IPv6 spellings have no
/// verified representation. Shared by the validator (load-time refusal
/// for a `--windows-mechanism psec` target) and the warden's
/// policy-check stage (the same refusal for a programmatically built
/// policy that never passed through validation).
pub(crate) fn psec_ipv4_expressible(entry: &str) -> bool {
    entry.parse::<std::net::Ipv4Addr>().is_ok()
}

/// Whether a policy `cidr=` entry can be encoded as a PSEC egress
/// destination: the measured v1.0 contract wrote
/// `IpSubnet{address, prefix_length:32}` — an IPv4 `/32` is the
/// host-route form of a literal allow entry and is expressible; wider
/// prefixes and IPv6 have no verified representation and refuse.
/// Shared by this validator and the warden's policy-check stage.
pub(crate) fn psec_cidr_expressible(entry: &str) -> bool {
    matches!(
        crate::policy::host::parse_policy_cidr(entry),
        Some((std::net::IpAddr::V4(_), 32))
    )
}

/// Whether an `allowed`/`denied` entry needs the name layer — its
/// normalized form is not an IP literal, not a CIDR range spelling,
/// and not the `*` posture spelling. A port-qualified literal
/// (`10.0.0.1:443`) normalizes to a literal and is not a name; a CIDR
/// spelling (`10.0.0.0/8`) a programmatic policy can carry in `allowed`
/// is the IP layer too, so it refuses without the name-layer guidance.
///
/// Name entries have no native-Windows enforcement route at all:
/// PSEC carries no name rules and no loopback exemption, so a loopback
/// DNS gate or CONNECT proxy cannot even be reached by the workload
/// (the asymmetry with the macOS loopback-proxy path); the routes that
/// remain are a network broker in front of the sandbox or a guest
/// network (`--isolation windows-sandbox`, `--engine wslc`) where a
/// gate can be interposed on the guest's resolver path.
pub(crate) fn entry_needs_name_layer(entry: &str) -> bool {
    if entry == "*" {
        return false;
    }
    let host = crate::policy::host::analyze_policy_host(entry).0;
    host.parse::<std::net::IpAddr>().is_err()
        && crate::policy::host::parse_policy_cidr(&host).is_none()
}

/// The guidance appended to a refusal that carries name-layer entries —
/// the FQDN limit and the supported routes around it.
pub(crate) const NAME_LAYER_GUIDANCE: &str = "name-based destinations have no \
     native-Windows enforcement — PSEC has no name rules and no loopback \
     exemption, so a loopback DNS gate or CONNECT proxy cannot be reached by \
     the workload either; front it with a network broker or run it on a guest \
     network (--isolation windows-sandbox, --engine wslc) where a gate can be \
     interposed";

/// Whether a policy fs path can appear in a PSEC fs list: a literal,
/// absolute Windows path — drive-letter (`X:\…`, `X:/…`), UNC
/// (`\\server\share\…`), or the `\\?\…`/`//?/…` verbatim spellings of
/// either (the form the runtime itself emits for resolved image paths,
/// so a policy may spell a path the way a report displays it). Globs
/// are not expanded by the mechanism; a relative or drive-relative
/// spelling would resolve against an undefined base inside the
/// server-side check. Shared by this validator (load-time refusal)
/// and the warden's policy-check stage.
pub(crate) fn psec_fs_path_expressible(path: &str) -> Result<(), String> {
    // A verbatim prefix is part of the spelling, not a glob character —
    // strip it for the checks; '*'/'?' anywhere else still refuses.
    let verbatim = path
        .strip_prefix("\\\\?\\")
        .or_else(|| path.strip_prefix("//?/"));
    let stripped = verbatim.unwrap_or(path);
    if stripped.contains(['*', '?']) {
        return Err("PSEC filesystem rules are literal paths — glob \
                    characters are never expanded"
            .to_string());
    }
    // Checked by explicit Windows syntax, not `Path::is_absolute` —
    // this validation runs on every platform and the host's path rules
    // must never decide what the Windows-side server would resolve.
    let bytes = stripped.as_bytes();
    let drive_abs = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/');
    // UNC bodies must name a server and a share (`server\share[\…]`).
    // The `UNC\…` spelling is recognized only as the body of a `\\?\`
    // verbatim path — a bare `UNC\…` is a relative path whose first
    // component happens to be named "UNC".
    let unc_body = stripped
        .strip_prefix("\\\\")
        .or_else(|| stripped.strip_prefix("//"))
        .or_else(|| {
            if verbatim.is_some() {
                stripped
                    .strip_prefix("UNC\\")
                    .or_else(|| stripped.strip_prefix("UNC/"))
            } else {
                None
            }
        });
    let unc_abs = unc_body.is_some_and(unc_body_names_server_and_share);
    if !drive_abs && !unc_abs {
        return Err("PSEC filesystem rules need an absolute Windows path \
                    (drive-letter or UNC) — a relative spelling would \
                    resolve against an undefined base"
            .to_string());
    }
    Ok(())
}

/// The text after a UNC marker (`\\`, `//`, or the verbatim `UNC\` /
/// `UNC/` form) names a usable UNC target only when a server and a
/// share are both present and nonempty: `server\share[\…]`.
fn unc_body_names_server_and_share(body: &str) -> bool {
    let mut parts = body.split(['\\', '/']);
    matches!(parts.next(), Some(server) if !server.is_empty())
        && matches!(parts.next(), Some(share) if !share.is_empty())
}

pub(super) fn validate_target_network_enforcement(
    policy: &Policy,
    target: &ExecutionTarget,
) -> Result<(), PolicyError> {
    if target.workload_os != TargetOs::Windows {
        return Ok(());
    }
    if !(policy.network.outbound.deny_all_others
        && (!policy.network.outbound.allowed.is_empty()
            || !policy.network.outbound.allowed_cidrs.is_empty()
            || policy
                .network
                .outbound
                .egress_rules()
                .iter()
                .any(|r| r.allow)))
    {
        return Ok(());
    }
    // An AppContainer limits the destinations of a version 4 worker through
    // the CONNECT proxy. What that cannot keep, `isolation::network` names.
    if policy.uses_isolation()
        && target.effective_windows_mechanism()
            == Some(crate::execution::WindowsNativeMechanism::AppContainer)
    {
        return Ok(());
    }
    // A PSEC security environment *can* pin egress destinations — the
    // measured v1.0 contract accepts IPv4 subnet rules under a deny-all
    // default. Only literal IPv4 entries are expressible; every other
    // spelling refuses, naming the entries.
    if matches!(
        target.effective_windows_mechanism(),
        Some(crate::execution::WindowsNativeMechanism::Psec)
    ) {
        // A `host:port` allow entry cannot be expressed: parse-time
        // normalization folds the port into `allowed`, so without this
        // check the entry would silently widen into an every-port rule.
        // `allowed_port_qualified` holds the source spellings; only
        // entries still present (folded) in `allowed` count.
        let ported: Vec<&String> = policy
            .network
            .outbound
            .allowed_port_qualified
            .iter()
            .filter(|raw| {
                policy
                    .network
                    .outbound
                    .allowed
                    .contains(&crate::policy::host::normalize_policy_host(raw))
            })
            .collect();
        if !ported.is_empty() {
            // A port-qualified *name* entry is doubly inexpressible —
            // the port folds away and no native-Windows name layer
            // exists to carry the hostname. The refusal spells the
            // routes that do work, like the bare-name refusal below.
            let name_guidance = if ported.iter().any(|e| entry_needs_name_layer(e)) {
                format!("; {NAME_LAYER_GUIDANCE}")
            } else {
                Default::default()
            };
            return Err(PolicyError::Validation(format!(
                "PSEC egress rules pin whole IPv4 destinations — outbound \
                 allow entries {} carried an explicit port the spec cannot \
                 express; drop the port (every port to the destination is \
                 allowed) or select a different --windows-mechanism{name_guidance}",
                ported
                    .iter()
                    .map(|e| format!("'{e}'"))
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
        // A `cidr` entry carrying a `:port` qualifier is refused for the
        // same reason — normalization folded it into `allowed_cidrs`.
        let ported_cidrs: Vec<String> = policy
            .network
            .outbound
            .allowed_cidrs_port_qualified
            .iter()
            .filter(|raw| {
                crate::policy::host::analyze_policy_cidr(raw)
                    .map(|(cidr, _, _)| policy.network.outbound.allowed_cidrs.contains(&cidr))
                    .unwrap_or(false)
            })
            .map(|e| format!("'{e}'"))
            .collect();
        if !ported_cidrs.is_empty() {
            return Err(PolicyError::Validation(format!(
                "PSEC egress rules pin whole IPv4 destinations — outbound \
                 cidr entries {} carried an explicit port the spec cannot \
                 express; drop the port (every port to the destination is \
                 allowed) or select a different --windows-mechanism",
                ported_cidrs.join(", ")
            )));
        }
        // The structured rule set carries qualifiers the spelling-level
        // provenance does not: `port=` attributes, bare-port rules
        // (`allow host="443"` is a port-only grant — the emitted rule
        // covers every port), and `proto=` qualifiers (the emitted rule
        // pins TCP; other transports cannot be scoped). Every one would
        // either widen or narrow the grant, so they refuse the same way.
        let qualified: Vec<String> = policy
            .network
            .outbound
            .egress_rules()
            .iter()
            .filter(|r| r.allow && (r.port.is_some() || r.proto != crate::policy::EgressProto::Tcp))
            .map(|r| format!("'{}'", r.describe()))
            .collect();
        if !qualified.is_empty() {
            return Err(PolicyError::Validation(format!(
                "PSEC egress rules pin TCP to whole IPv4 destinations — \
                 outbound allow rules {} carry port/protocol qualifiers \
                 the spec cannot express; drop them or select a different \
                 --windows-mechanism",
                qualified.join(", ")
            )));
        }
        let bad: Vec<String> = policy
            .network
            .outbound
            .allowed
            .iter()
            .filter(|e| !psec_ipv4_expressible(e))
            .map(|e| format!("'{e}'"))
            .collect();
        if !bad.is_empty() {
            // Name entries need a name layer native Windows does not
            // have — the refusal spells the route that does work. An
            // IPv6 literal or `*` shares the refusal without the FQDN
            // note (they are not names).
            let name_guidance = if policy
                .network
                .outbound
                .allowed
                .iter()
                .any(|e| !psec_ipv4_expressible(e) && entry_needs_name_layer(e))
            {
                format!("; {NAME_LAYER_GUIDANCE}")
            } else {
                Default::default()
            };
            return Err(PolicyError::Validation(format!(
                "PSEC egress rules pin IPv4 destinations only — outbound allow \
                 entries {} are not IPv4 literals; drop them or select a \
                 different --windows-mechanism{name_guidance}",
                bad.join(", ")
            )));
        }
        let bad_cidrs: Vec<String> = policy
            .network
            .outbound
            .allowed_cidrs
            .iter()
            .filter(|e| !psec_cidr_expressible(e))
            .map(|e| format!("'{e}'"))
            .collect();
        if !bad_cidrs.is_empty() {
            return Err(PolicyError::Validation(format!(
                "PSEC egress rules pin IPv4 /32 destinations only — outbound \
                 cidr entries {} are not IPv4 host routes; drop them or \
                 select a different --windows-mechanism",
                bad_cidrs.join(", ")
            )));
        }
        // A deny that overlaps a declared allow cannot be expressed:
        // PSEC has no except-carve-out and the encoded allow would
        // silently swallow the denied share of the range. Checked on
        // the *declared* lists — a programmatically built policy has
        // not necessarily passed through deny-precedence pruning, and a
        // deny-covered allow emitted anyway would invert the deny.
        let denied_ip = policy.network.outbound.ip_layer_denies();
        let overlaps: Vec<String> = policy
            .network
            .outbound
            .allowed
            .iter()
            .filter_map(|h| {
                h.parse::<std::net::IpAddr>()
                    .ok()
                    .map(crate::policy::host::ip_literal_cidr)
            })
            .chain(policy.network.outbound.allowed_cidrs.iter().cloned())
            .filter(|allow| {
                denied_ip
                    .iter()
                    .any(|deny| crate::policy::host::cidr_intersects(deny, allow))
            })
            .map(|e| format!("'{e}'"))
            .collect();
        if overlaps.is_empty() {
            return Ok(());
        }
        return Err(PolicyError::Validation(format!(
            "PSEC egress rules cannot express a deny inside an allowed \
             destination — outbound allow entries {} overlap an IP-layer \
             deny rule; narrow the ranges or select a different \
             --windows-mechanism",
            overlaps.join(", ")
        )));
    }
    // AppContainer itself has no per-destination enforcement at all. Bare
    // IPv4 destinations can move to PSEC; name rules cannot move to any
    // native mechanism — the guidance names the routes that work.
    let name_guidance = if policy
        .network
        .outbound
        .allowed
        .iter()
        .any(|e| entry_needs_name_layer(e))
        || policy.network.outbound.egress_rules().iter().any(|r| {
            r.allow
                && matches!(&r.dest, crate::policy::EgressDest::Host(h)
                    if entry_needs_name_layer(h))
        }) {
        format!("; {NAME_LAYER_GUIDANCE}")
    } else {
        Default::default()
    };
    Err(PolicyError::Validation(format!(
        "Windows AppContainer cannot enforce per-destination outbound \
         allowlists; use an empty allow list (deny all), \
         deny_all_others=false (unrestricted), --windows-mechanism psec \
         for bare IPv4 destinations, or place a network broker in front \
         of the sandbox{name_guidance}"
    )))
}

/// Load-time refusal for requirements a PSEC launch can never satisfy —
/// the same contract `warden::psec_spec::build_launch_spec` enforces at
/// launch (`policy-check`), checked here so a `--windows-mechanism psec`
/// run fails while the policy loads, not while the process spawns.
/// `tmpdir` is deliberately absent: it is a `SpawnOptions`/CLI value,
/// not a policy field, so the launch-time check owns it.
pub(super) fn validate_psec_expressibility(
    policy: &Policy,
    target: &ExecutionTarget,
) -> Result<(), PolicyError> {
    let psec = matches!(
        target.effective_windows_mechanism(),
        Some(crate::execution::WindowsNativeMechanism::Psec)
    );
    if !psec {
        return Ok(());
    }
    if policy.environment.inherit_parent {
        return Err(PolicyError::Validation(
            "PSEC children receive a mechanism-managed environment — \
             environment inherit-parent cannot be delivered; drop it or \
             select a different --windows-mechanism"
                .to_string(),
        ));
    }
    if !policy.environment.allowed.is_empty() {
        return Err(PolicyError::Validation(format!(
            "PSEC children receive a mechanism-managed environment — \
             environment.allowed entries {} cannot be delivered; drop \
             them (a bare environment.restrict holds by construction) \
             or select a different --windows-mechanism",
            policy
                .environment
                .allowed
                .iter()
                .map(|n| format!("'{n}'"))
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    if !policy.network.outbound.deny_all_others {
        return Err(PolicyError::Validation(
            "PSEC cannot express unrestricted outbound egress — the measured \
             host applies deny-all to security-environment children and \
             `default_action: allow` did not restore connectivity; set \
             deny_all_others (with optional IPv4 allow entries) or select a \
             different --windows-mechanism"
                .to_string(),
        ));
    }
    if policy.network.inbound.allow_listen {
        return Err(PolicyError::Validation(
            "PSEC v1.0 has no ingress rules — inbound.allow_listen cannot be \
             enforced; drop it or select a different --windows-mechanism"
                .to_string(),
        ));
    }
    if matches!(policy.transport.type_, TransportType::Http) {
        return Err(PolicyError::Validation(
            "PSEC has no loopback exemption and egress rules do not exempt \
             loopback (measured) — an HTTP transport workload cannot reach \
             its listener; use stdio or select a different \
             --windows-mechanism"
                .to_string(),
        ));
    }
    // Filesystem spellings — the same per-entry contract
    // `build_launch_spec` enforces at `policy-check` (literal absolute
    // Windows paths; no globs), refused here so `run` fails at load.
    let mut bad_fs: Vec<String> = Vec::new();
    for (list, field) in [
        (&policy.fs.read_only, "fs.read_only"),
        (&policy.fs.read_write, "fs.read_write"),
        (&policy.fs.executable, "fs.executable"),
        (&policy.fs.denied_paths, "fs.denied_paths"),
    ] {
        for path in list {
            if let Err(reason) = psec_fs_path_expressible(path) {
                bad_fs.push(format!("{field} entry '{path}': {reason}"));
            }
        }
    }
    if !bad_fs.is_empty() {
        return Err(PolicyError::Validation(format!(
            "PSEC filesystem rules are literal absolute Windows paths — {}; \
             fix the entries or select a different --windows-mechanism",
            bad_fs.join("; ")
        )));
    }
    Ok(())
}

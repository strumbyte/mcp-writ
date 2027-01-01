//! Which network rules of one process a mechanism can keep.

use crate::execution::{ExecutionSubstrate, ExecutionTarget, TargetOs, WindowsNativeMechanism};
use crate::policy::{
    EgressDest, EgressProto, EgressRule, OutboundPolicy, Policy, host, host_covered_by_deny,
};

/// Why the process of `worker`, a policy made by [`super::launch::processes`]
/// or [`super::plan::plan_policy`], cannot have its network rules on `target`,
/// and what to write instead. What depends on the machine is not looked at,
/// and a policy that did not load for `target` can have more reasons. In a
/// container or virtual machine its runner decides.
pub(crate) fn refusal(worker: &Policy, target: &ExecutionTarget) -> Option<String> {
    if target.substrate != ExecutionSubstrate::Native {
        return None;
    }
    let outbound = &worker.network.outbound;
    let listens = worker.network.inbound.allow_listen;
    let closed = outbound.deny_all_others;
    let excepts = !outbound.denied_hosts.is_empty() || !outbound.denied_cidrs.is_empty();
    let only_when_open = |listener: &str| {
        format!(
            "may accept connections only if it may also connect to any destination, without \
             exceptions; remove 'inbound allow=#true', or write 'allow host=\"*\"' beside it{listener}"
        )
    };
    match (&target.workload_os, target.effective_windows_mechanism()) {
        (TargetOs::Linux, _) => listens.then(|| no_listener("Linux")),
        (TargetOs::Windows, Some(WindowsNativeMechanism::Psec)) => {
            listens.then(|| no_listener("PSEC"))
        }
        (TargetOs::Windows, _) => match (listens, closed) {
            (true, true) => Some(only_when_open("")),
            (true, false) if excepts => Some(only_when_open(" and no 'deny'")),
            // Without an allowed destination there is nothing to leave out.
            (false, false) if excepts => Some(
                "cannot be kept from single destinations: all of them or none; remove the 'deny', \
                 or list what it may reach and use --windows-mechanism psec"
                    .to_string(),
            ),
            (false, false) => Some(
                "may connect to any destination only if it may also accept connections; write \
                 'inbound allow=#true' beside 'allow host=\"*\"', in the same tool"
                    .to_string(),
            ),
            _ => None,
        },
        (TargetOs::MacOs, _) => match (listens, closed) {
            (true, true) => Some(only_when_open("")),
            (true, false) if excepts => Some(only_when_open(" and no 'deny'")),
            (false, false) if excepts => Some(
                "cannot be kept from single destinations on macOS by this build yet; remove the \
                 'deny', or list what it may reach"
                    .to_string(),
            ),
            (false, true) => {
                let rules = outbound.egress_rules();
                if let Some(reason) = local_port_denied(outbound, &rules) {
                    return Some(reason);
                }
                let beyond = rules.iter().find(|r| r.allow && !is_local_port(r))?;
                Some(format!(
                    "cannot be limited to '{}' on macOS by this build yet; only a port of this \
                     machine ('allow host=\"localhost\" port=8080') can be allowed by itself",
                    beyond.describe()
                ))
            }
            _ => None,
        },
        (TargetOs::Other(_), _) => None,
    }
}

fn no_listener(mechanism: &str) -> String {
    format!(
        "cannot be allowed to accept connections with {mechanism}; remove 'inbound allow=#true', \
         or keep it in a 'when environment=\"…\"' block for other systems"
    )
}

/// `sandbox-exec` opens a port on all loopback addresses or on none, so a
/// `deny` for one of them, or for the name, would be lost.
fn local_port_denied(outbound: &OutboundPolicy, rules: &[EgressRule]) -> Option<String> {
    let allow = rules
        .iter()
        .find(|r| r.allow && matches!(r.dest, EgressDest::Host(_)) && is_local_port(r))?;
    let denied = outbound.ip_layer_denies();
    let by_address = denied.iter().find(|deny| {
        ["127.0.0.0/8", "::1/128"]
            .iter()
            .any(|local| host::cidr_intersects(deny, local))
    });
    let by_name = || {
        let names = &mut outbound.denied_hosts.iter();
        names.find(|deny| host_covered_by_deny("localhost", deny))
    };
    let deny = by_address.or_else(by_name)?;
    Some(format!(
        "cannot be kept from '{deny}' on macOS while it may connect to '{}', which opens the port \
         on all loopback addresses; remove the 'deny' or the 'allow'",
        allow.describe()
    ))
}

/// What `sandbox-exec` can allow by itself.
fn is_local_port(rule: &EgressRule) -> bool {
    match &rule.dest {
        EgressDest::Host(host) => {
            matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1")
                && rule.port.is_some()
                && rule.proto == EgressProto::Tcp
        }
        // Refused when the policy is loaded for macOS.
        EgressDest::Unix(_) => true,
        EgressDest::Cidr(_) => false,
    }
}

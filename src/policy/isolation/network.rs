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
            (false, true) => {
                let rules = outbound.egress_rules();
                let mut allows = rules.iter().filter(|r| r.allow);
                allows.find_map(|rule| proxied_rule(rule, "Windows"))
            }
            _ => None,
        },
        (TargetOs::MacOs, _) => match (listens, closed) {
            (true, true) => Some(only_when_open("")),
            (true, false) if excepts => Some(only_when_open(" and no 'deny'")),
            (false, true) => {
                let rules = outbound.egress_rules();
                let refused = rules
                    .iter()
                    .filter(|r| r.allow)
                    .find_map(|rule| proxied_rule(rule, "macOS"));
                refused.or_else(|| local_port_denied(outbound, &rules))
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

/// Why a process on `system`, where the CONNECT proxy limits its
/// destinations, cannot be given `rule`, an `allow`, by itself.
fn proxied_rule(rule: &EgressRule, system: &str) -> Option<String> {
    if matches!(rule.dest, EgressDest::Unix(_)) || is_local_port(rule) {
        return None;
    }
    if rule.proto.covers(EgressProto::Udp) {
        return Some(format!(
            "cannot be allowed '{}' on {system}, which limits destinations only for TCP; leave \
             'proto' out",
            rule.describe()
        ));
    }
    // The proxy does not go there, and a port of this machine has to be named.
    let on_this_machine = match &rule.dest {
        EgressDest::Host(name) => {
            name == "localhost"
                || name
                    .parse()
                    .is_ok_and(|address| host::is_protected_dest(&address))
        }
        EgressDest::Cidr(range) => host::cidr_is_protected(range),
        EgressDest::Unix(_) => false,
    };
    on_this_machine.then(|| {
        format!(
            "cannot be allowed '{}' on {system}: of addresses that belong to one machine or its \
             link, only a port of this machine can be allowed, as in 'allow host=\"localhost\" \
             port=8080'",
            rule.describe()
        )
    })
}

/// Whether the process of `worker`, a policy that [`refusal`] has nothing
/// against, needs the CONNECT proxy on `os`. By itself, `sandbox-exec` can
/// open the network, close it, or open ports of this machine, and an
/// AppContainer can close it, or open it together with listening.
#[cfg(any(test, not(target_os = "linux")))]
pub(crate) fn needs_proxy(worker: &Policy, os: TargetOs) -> bool {
    let windows = os == TargetOs::Windows;
    let outbound = &worker.network.outbound;
    if !outbound.deny_all_others {
        return match windows {
            true => !worker.network.inbound.allow_listen,
            false => !opens_everything(worker),
        };
    }
    let rules = outbound.egress_rules();
    rules.iter().any(|r| {
        r.allow && !matches!(r.dest, EgressDest::Unix(_)) && (windows || !is_local_port(r))
    })
}

/// Whether the process that gets the rules of `policy` is behind the CONNECT
/// proxy on `os`, which older versions do not use there.
#[cfg(any(test, not(target_os = "linux")))]
pub(crate) fn proxied(policy: &Policy, os: TargetOs) -> bool {
    policy.uses_isolation() && needs_proxy(policy, os)
}

/// Whether `worker` may connect to every destination, without exceptions.
pub(crate) fn opens_everything(worker: &Policy) -> bool {
    let outbound = &worker.network.outbound;
    !outbound.deny_all_others
        && outbound.denied_hosts.is_empty()
        && outbound.denied_cidrs.is_empty()
}

/// Whether the process of `worker` needs a supervisor for its destinations in
/// a Linux container or virtual machine. Without one, a process there can be
/// kept to ports of TCP, to some Unix sockets, or to nothing.
pub(crate) fn needs_supervisor(worker: &Policy) -> bool {
    let outbound = &worker.network.outbound;
    let rules = outbound.egress_rules();
    let only_a_port = |rule: &EgressRule| match &rule.dest {
        EgressDest::Host(host) => {
            host == "*" && rule.port.is_some() && rule.proto == EgressProto::Tcp
        }
        EgressDest::Unix(_) => true,
        EgressDest::Cidr(_) => false,
    };
    let opens = |rule: &EgressRule| rule.allow && !matches!(rule.dest, EgressDest::Unix(_));
    !outbound.deny_all_others
        || rules.iter().any(|r| r.allow && !only_a_port(r))
        // A `deny` takes something away only from an `allow`.
        || (rules.iter().any(opens) && rules.iter().any(|r| !r.allow))
}

/// `sandbox-exec` opens a port on all loopback addresses or on none, and the
/// proxy is not asked about it, so a `deny` for one of them, or for the name,
/// would be lost.
fn local_port_denied(outbound: &OutboundPolicy, rules: &[EgressRule]) -> Option<String> {
    let allow = rules.iter().find(|r| r.allow && is_local_port(r))?;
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

/// A port of this machine: what `sandbox-exec` can allow by itself, and the
/// only thing there that the proxy connects to on Windows.
pub(crate) fn is_local_port(rule: &EgressRule) -> bool {
    match &rule.dest {
        EgressDest::Host(host) => {
            matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1")
                && rule.port.is_some()
                && rule.proto == EgressProto::Tcp
        }
        EgressDest::Unix(_) | EgressDest::Cidr(_) => false,
    }
}

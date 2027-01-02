//! From a version 4 policy to the permissions of each worker.
//!
//! This is the only place that adds permissions up. Everything it decides
//! depends on the policy and the target OS passed in, so the result for
//! every OS can be compared on one machine.

use std::collections::BTreeSet;

use crate::error::PolicyError;
use crate::execution::{ExecutionTarget, TargetOs};
use crate::policy::{
    EgressDest, EgressProto, EgressRule, FsPolicy, InboundPolicy, NetworkPolicy, OutboundPolicy,
    Policy, ToolPolicy, host,
};

use super::network::is_local_port;
use super::overlap::{NULL_DEVICE, OverlapWarning, PathSpace, read_only_arguments, rule_denied_by};
use super::{EffectiveRuntime, MAX_WORKERS, ScopedPath, WorkerMode};

/// How a report spells the permission to start child processes.
pub const CHILD_PROCESSES: &str = "start child processes";

/// The grant that `system-certificate-check` gives.
pub(crate) const CERTIFICATE_CHECKS: &str = "have macOS check certificates";

/// One worker of one server.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WorkerId {
    pub server: Option<String>,
    pub name: String,
}

/// A permission of a worker and the declarations it comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantSource {
    pub grant: String,
    pub from: Vec<String>,
}

/// A deny that leaves out a part of an allowed path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathDenial {
    pub path: String,
    pub from: Vec<String>,
    /// Kernel folders in the allowed range the deny is not kept in.
    pub not_kept_in: Vec<&'static str>,
}

/// The process one or more tools run in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerPlan {
    pub id: WorkerId,
    /// Handles every request that is not a tool call.
    pub control: bool,
    pub tools: Vec<String>,
    /// `fs`, `network` and `runtime_process` are the sum of `runtime` and
    /// this worker's tools; there are no per-tool rules left in it.
    pub process_policy: Policy,
    pub origins: Vec<GrantSource>,
    /// Denies that leave out a part of an allowed path.
    pub path_denials: Vec<PathDenial>,
    /// Destinations refused although a rule of this worker reaches them.
    pub denials: Vec<GrantSource>,
}

/// Every worker of a policy, with the findings that do not refuse it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IsolationPlan {
    pub workers: Vec<WorkerPlan>,
    pub overlaps: Vec<OverlapWarning>,
}

/// What one process may do.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Authority {
    fs: FsPolicy,
    open_egress: bool,
    rules: Vec<EgressRule>,
    denied_hosts: Vec<String>,
    denied_cidrs: Vec<String>,
    inbound: bool,
    system_certificate_check: bool,
    process: bool,
}

impl Authority {
    /// Whether every destination is open, without exceptions.
    fn reaches_everything(&self) -> bool {
        self.open_egress && self.denied_hosts.is_empty() && self.denied_cidrs.is_empty()
    }
}

/// An [`Authority`] reduced to what decides the grouping: redundant
/// entries are gone and spellings are normalized without following links,
/// so the same policy gives the same workers on every machine.
type AuthorityKey = BTreeSet<String>;

/// Plan every server of `policy` for `target`.
pub fn plan_policy(
    policy: &Policy,
    target: &ExecutionTarget,
) -> Result<IsolationPlan, PolicyError> {
    let space = PathSpace::new(target);
    let mut servers: Vec<Option<String>> = Vec::new();
    let declared = policy
        .tools
        .iter()
        .map(|t| &t.server)
        .chain(policy.isolation.iter().map(|e| &e.server));
    for server in declared {
        if !servers.contains(server) {
            servers.push(server.clone());
        }
    }
    if servers.is_empty() {
        servers.push(None);
    }
    let mut plan = IsolationPlan::default();
    for server in &servers {
        let part = plan_workers(policy, server.as_deref(), &space)?;
        plan.workers.extend(part.workers);
        plan.overlaps.extend(part.overlaps);
    }
    Ok(plan)
}

/// Plan one server, or say why its declarations cannot be kept.
pub fn plan_workers(
    policy: &Policy,
    server: Option<&str>,
    space: &PathSpace,
) -> Result<IsolationPlan, PolicyError> {
    let context = server_label(server);
    let runtime = policy.effective_runtime(server);
    let tools: Vec<&ToolPolicy> = policy
        .tools
        .iter()
        .filter(|t| t.allowed && t.server.as_deref() == server)
        .collect();
    refuse_runtime_write_over_reads(&context, &runtime, &tools, space)?;

    let isolation = policy.server_isolation(server);
    let mode = isolation.and_then(|e| e.mode);
    let groups = group_tools(&runtime, &tools, mode, space.os());
    if mode.is_none() && groups.len() > 1 {
        return Err(undeclared_split(&context, &runtime, &groups, space.os()));
    }
    if groups.len() > MAX_WORKERS {
        return Err(refusal(format!(
            "{context} needs {} workers, more than the limit of {MAX_WORKERS}; put tools that may \
             share permissions into one worker with 'worker=\"name\"'",
            groups.len()
        )));
    }

    let names = worker_names(mode, &groups);
    let authorities: Vec<Authority> = groups.iter().map(|g| authority(&runtime, g)).collect();
    let control = control_worker(
        &context,
        isolation.and_then(|e| e.control.as_deref()),
        &groups,
        &names,
        &authorities,
        space.os(),
    )?;

    let mut plan = IsolationPlan::default();
    for (index, (group, authority)) in groups.iter().zip(&authorities).enumerate() {
        let label = format!("{context}, worker '{}'", names[index]);
        refuse_denies_covered_by_others(&label, &runtime, group, space)?;
        refuse_writable_code(&label, authority, space)?;
        refuse_kernel_denies(&label, authority, space)?;
        for tool in group {
            plan.overlaps
                .extend(read_only_arguments(space, tool, group));
        }
        plan.workers.push(WorkerPlan {
            id: WorkerId {
                server: server.map(String::from),
                name: names[index].clone(),
            },
            control: index == control,
            tools: group.iter().map(|t| t.name.clone()).collect(),
            process_policy: process_policy(policy, authority),
            origins: origins(&runtime, group, authority),
            path_denials: path_denials(&runtime, group, authority, space),
            denials: denials(&runtime, group, authority),
        });
    }
    Ok(plan)
}

/// Checks that need no worker plan and hold for every target.
pub fn validate_declarations(policy: &Policy) -> Result<(), PolicyError> {
    if !policy.uses_isolation() {
        let scoped = policy.tools.iter().any(|t| {
            t.worker.is_some()
                || t.fs.as_ref().is_some_and(|fs| !fs.scoped.is_empty())
                || t.network.as_ref().is_some_and(|n| {
                    !n.scoped.is_empty()
                        || n.inbound.is_some()
                        || n.system_certificate_check.is_some()
                })
        });
        if scoped || !policy.isolation.is_empty() || policy.runtime_process.is_some() {
            return Err(refusal(
                "'runtime', 'workers', 'worker', 'argument' and a tool's 'inbound' and \
                 'system-certificate-check' require 'policy version=4'"
                    .into(),
            ));
        }
        return Ok(());
    }
    let runtime_allows = std::iter::once(&policy.fs)
        .chain(policy.server_runtime_fs())
        .flat_map(|fs| {
            fs.read_only
                .iter()
                .chain(&fs.read_write)
                .chain(&fs.executable)
        });
    for path in runtime_allows {
        check_allow_path(path, "'runtime'")?;
    }
    let runtime_denies = std::iter::once(&policy.fs)
        .chain(policy.server_runtime_fs())
        .flat_map(|fs| &fs.denied_paths);
    for path in runtime_denies {
        check_deny_path(path, "'runtime'")?;
    }
    for tool in &policy.tools {
        let context = format!("tool '{}'", tool.name);
        for fs in tool.fs.iter() {
            for path in fs.process_reads().chain(fs.process_writes()) {
                check_allow_path(path, &context)?;
            }
            let named = fs.scoped.iter().filter(|s| !s.is_allow());
            for path in fs.denied_paths.iter().chain(named.map(|s| &s.path)) {
                check_deny_path(path, &context)?;
            }
            if let Some(empty) = fs.scoped.iter().find(|s| s.path.trim().is_empty()) {
                return Err(refusal(format!(
                    "{context} has an empty path with {}",
                    empty.scope.to_kdl()
                )));
            }
        }
        if tool.worker.is_some() {
            check_worker_name(policy, tool)?;
        }
    }
    for entry in &policy.isolation {
        let context = server_label(entry.server.as_deref());
        if let Some(control) = &entry.control
            && !policy
                .tools
                .iter()
                .any(|t| t.allowed && t.server == entry.server && t.name == *control)
        {
            return Err(refusal(format!(
                "{context}: control=\"{control}\" names no allowed tool of this server"
            )));
        }
    }
    Ok(())
}

/// A name that groups nothing is a misspelling or a leftover.
fn check_worker_name(policy: &Policy, tool: &ToolPolicy) -> Result<(), PolicyError> {
    let context = server_label(tool.server.as_deref());
    let mode = policy
        .server_isolation(tool.server.as_deref())
        .and_then(|e| e.mode);
    if mode != Some(WorkerMode::Split) {
        return Err(refusal(format!(
            "{context}: tool '{}' sets 'worker', which needs workers \"split\" on the server",
            tool.name
        )));
    }
    let used = policy
        .tools
        .iter()
        .any(|t| t.allowed && t.server == tool.server && t.worker == tool.worker);
    if !used {
        return Err(refusal(format!(
            "{context}: worker \"{}\" has no allowed tool",
            tool.worker.as_deref().unwrap_or_default()
        )));
    }
    Ok(())
}

/// Grants are a path and everything below it on every OS, so `dir/**` is
/// the only wildcard an allow may use.
fn check_allow_path(path: &str, context: &str) -> Result<(), PolicyError> {
    let unified = path.replace('\\', "/");
    let unified = unified.strip_prefix("//?/").unwrap_or(&unified);
    let base = unified.strip_suffix("/**").unwrap_or(unified);
    if base.split('/').any(|part| part.contains(['*', '?'])) {
        return Err(refusal(format!(
            "{context} allows '{path}', but version 4 accepts no wildcard other than a trailing \
             '/**' in an allow; write the directory itself"
        )));
    }
    Ok(())
}

/// Two spellings of a deny that would leave out less than they seem to.
fn check_deny_path(path: &str, context: &str) -> Result<(), PolicyError> {
    let unified = path.replace('\\', "/");
    let unified = unified.strip_prefix("//?/").unwrap_or(&unified);
    let mut after_wildcard = false;
    for part in unified.split('/') {
        if part != "**" && part.contains("**") {
            return Err(refusal(format!(
                "{context} denies '{path}', but '**' stands for folders and cannot be a part of \
                 the name '{part}'; write '**' as a name of its own, as in '/dir/**/*.pem'"
            )));
        }
        if part == ".." && after_wildcard {
            return Err(refusal(format!(
                "{context} denies '{path}', but '..' cannot follow a wildcard; write the path \
                 without it"
            )));
        }
        after_wildcard |= part.contains(['*', '?']);
    }
    Ok(())
}

fn refusal(message: String) -> PolicyError {
    PolicyError::Validation(message)
}

fn server_label(server: Option<&str>) -> String {
    match server {
        Some(name) => format!("server '{name}'"),
        None => "the unnamed server".to_string(),
    }
}

/// Every worker receives `runtime`, so a write there would turn a tool's
/// read permission into write permission no matter how tools are split. A
/// named deny does not help: it never reaches the OS.
fn refuse_runtime_write_over_reads(
    context: &str,
    runtime: &EffectiveRuntime,
    tools: &[&ToolPolicy],
    space: &PathSpace,
) -> Result<(), PolicyError> {
    for write in &runtime.fs.read_write {
        for tool in tools {
            for read in tool.fs.iter().flat_map(|fs| fs.process_reads()) {
                if space.overlaps(write, read) {
                    return Err(refusal(format!(
                        "{context}: 'runtime' lets every worker write '{write}', which overlaps \
                         '{read}' that tool '{}' may only read; move the write permission to the \
                         tools that need it",
                        tool.name
                    )));
                }
            }
        }
    }
    Ok(())
}

/// A deny holds in the whole process. A tool in it without the deny would
/// lose what it may use there, whether it allows that itself or `runtime`
/// does for every tool.
fn refuse_denies_covered_by_others(
    label: &str,
    runtime: &EffectiveRuntime,
    group: &[&ToolPolicy],
    space: &PathSpace,
) -> Result<(), PolicyError> {
    let conflict = |tool: &str, deny: &str, source: &str, allow: &str| {
        refusal(format!(
            "{label}: tool '{tool}' denies '{deny}', but {source} allows '{allow}' in the same \
             process, which overlaps it"
        ))
    };
    for tool in group {
        let denied = |list: Option<&Vec<String>>, inherited: &[String]| -> Vec<String> {
            list.into_iter()
                .flatten()
                .filter(|d| !inherited.contains(d))
                .cloned()
                .collect()
        };
        let fs_denies = denied(
            tool.fs.as_ref().map(|fs| &fs.denied_paths),
            &runtime.fs.denied_paths,
        );
        let hosts = denied(
            tool.network.as_ref().map(|n| &n.denied_hosts),
            &runtime.network.outbound.denied_hosts,
        );
        let cidrs = denied(
            tool.network.as_ref().map(|n| &n.denied_cidrs),
            &runtime.network.outbound.denied_cidrs,
        );
        let dests: Vec<EgressDest> = hosts
            .into_iter()
            .map(EgressDest::Host)
            .chain(cidrs.into_iter().map(EgressDest::Cidr))
            .collect();

        for deny in &fs_denies {
            let without_it = group.iter().filter(|t| {
                t.name != tool.name
                    && !t.fs.as_ref().is_some_and(|fs| {
                        let mut denies = fs.denied_paths.iter();
                        denies.any(|d| d == deny || rule_denied_by(deny, d, space.os()))
                    })
            });
            for other in without_it {
                let own = other
                    .fs
                    .iter()
                    .flat_map(|fs| fs.process_reads().chain(fs.process_writes()));
                let shared = runtime
                    .fs
                    .allows()
                    .map(|allow| ("'runtime'".to_string(), allow));
                let mut allows = own
                    .map(|allow| (format!("tool '{}'", other.name), allow))
                    .chain(shared);
                if let Some((source, allow)) =
                    allows.find(|(_, allow)| space.deny_touches(deny, allow))
                {
                    return Err(refusal(format!(
                        "{label}: tool '{}' denies '{deny}', but {source} allows '{allow}' in the \
                         same process, which overlaps it, and tool '{}' does not have that deny; \
                         run the two in different workers, or give both the deny",
                        tool.name, other.name
                    )));
                }
            }
        }
        for deny in &dests {
            let runtime_egress = runtime_egress(runtime);
            let from_others = group
                .iter()
                .filter(|t| {
                    t.name != tool.name
                        && !t.network.as_ref().is_some_and(|n| {
                            super::dest_covered_by_deny(deny, &n.denied_hosts, &n.denied_cidrs)
                        })
                })
                .flat_map(|t| {
                    let rules = t.network.iter().flat_map(|n| n.process_allows());
                    rules.map(|r| (format!("tool '{}'", t.name), r))
                })
                .collect::<Vec<_>>();
            let allows = runtime_egress
                .into_iter()
                .map(|r| ("'runtime'".to_string(), r))
                .chain(from_others);
            for (source, allow) in allows {
                if dests_overlap(deny, &allow.dest) {
                    return Err(conflict(
                        &tool.name,
                        dest_text(deny),
                        &source,
                        &allow.describe(),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// A place that can be written and executed lets the server run programs
/// it wrote itself.
fn refuse_writable_code(
    label: &str,
    authority: &Authority,
    space: &PathSpace,
) -> Result<(), PolicyError> {
    for exec in &authority.fs.executable {
        for write in &authority.fs.read_write {
            if space.overlaps(exec, write) {
                return Err(refusal(format!(
                    "{label}: path '{exec}' (mode=\"exec\") overlaps writable path '{write}'; a \
                     writable and executable directory lets the server run programs it wrote; \
                     keep code and writable data apart"
                )));
            }
        }
    }
    Ok(())
}

/// The kernel makes up what is in `/proc` and `/sys`, so their entries
/// cannot be granted one by one.
fn refuse_kernel_denies(
    label: &str,
    authority: &Authority,
    space: &PathSpace,
) -> Result<(), PolicyError> {
    for deny in &authority.fs.denied_paths {
        let Some(dir) = space.names_inside_kernel_dir(deny) else {
            continue;
        };
        if let Some(allow) = authority.fs.allows().find(|a| space.deny_touches(deny, a)) {
            return Err(refusal(format!(
                "{label}: '{deny}' is denied and lies in '{dir}', which '{allow}' includes; a part \
                 of '{dir}' cannot be left out, so allow only the paths in it that are needed"
            )));
        }
    }
    Ok(())
}

/// The denies that leave out a part of an allowed range.
fn partial_denies<'a>(
    fs: &'a FsPolicy,
    space: &'a PathSpace,
) -> impl Iterator<Item = &'a String> + 'a {
    fs.denied_paths
        .iter()
        .filter(move |deny| fs.allows().any(|allow| space.deny_touches(deny, allow)))
}

fn open_rule() -> EgressRule {
    EgressRule {
        allow: true,
        dest: EgressDest::Host("*".into()),
        proto: EgressProto::Any,
        port: None,
    }
}

fn runtime_egress(runtime: &EffectiveRuntime) -> Vec<EgressRule> {
    let outbound = &runtime.network.outbound;
    let mut rules: Vec<EgressRule> = outbound
        .egress_rules()
        .into_iter()
        .filter(|r| r.allow)
        .collect();
    if !outbound.deny_all_others {
        rules.push(open_rule());
    }
    rules
}

fn dest_text(dest: &EgressDest) -> &str {
    match dest {
        EgressDest::Host(s) | EgressDest::Cidr(s) | EgressDest::Unix(s) => s,
    }
}

fn dest_cidr(dest: &EgressDest) -> Option<String> {
    match dest {
        EgressDest::Host(h) => h
            .parse::<std::net::IpAddr>()
            .ok()
            .map(host::ip_literal_cidr),
        EgressDest::Cidr(c) => Some(c.clone()),
        EgressDest::Unix(_) => None,
    }
}

/// Whether two destination rules can match the same peer.
fn dests_overlap(a: &EgressDest, b: &EgressDest) -> bool {
    if matches!(a, EgressDest::Unix(_)) || matches!(b, EgressDest::Unix(_)) {
        return a == b;
    }
    if dest_text(a) == "*" || dest_text(b) == "*" {
        return true;
    }
    if let (Some(a), Some(b)) = (dest_cidr(a), dest_cidr(b)) {
        return host::cidr_intersects(&a, &b);
    }
    match (a, b) {
        (EgressDest::Host(a), EgressDest::Host(b)) => {
            crate::policy::host_covered_by_deny(a, b) || crate::policy::host_covered_by_deny(b, a)
        }
        // A name and an address range are different layers.
        _ => false,
    }
}

/// Whether an allow of `outer` includes every peer of `inner`. Unlike a
/// deny, `*.example.com` does not reach `example.com` itself.
fn dest_covers(outer: &EgressDest, inner: &EgressDest) -> bool {
    if outer == inner {
        return true;
    }
    match (outer, inner) {
        (EgressDest::Unix(o), EgressDest::Unix(_)) => o == "*",
        (EgressDest::Unix(_), _) | (_, EgressDest::Unix(_)) => false,
        (EgressDest::Host(o), _) if o == "*" => true,
        (EgressDest::Host(o), EgressDest::Host(i)) => o
            .strip_prefix("*.")
            .is_some_and(|suffix| i.ends_with(&format!(".{suffix}"))),
        (EgressDest::Cidr(o), _) => dest_cidr(inner).is_some_and(|i| host::cidr_covers(o, &i)),
        _ => false,
    }
}

fn rule_covers(outer: &EgressRule, inner: &EgressRule, os: TargetOs) -> bool {
    outer.proto.covers(inner.proto)
        && (outer.port.is_none() || outer.port == inner.port)
        && dest_covers(&outer.dest, &inner.dest)
        && !(matches!(os, TargetOs::MacOs | TargetOs::Windows) && opens_more_by_name(outer, inner))
}

/// Whether `inner` can open what `outer` leaves closed where the CONNECT proxy
/// limits destinations, although that includes its destination. The proxy
/// reaches a private address only if a rule names it or its range, which `*`
/// does not, and a port of this machine is opened only for the rule that names
/// it. A `*` without a port or a `deny` beside it opens private addresses too;
/// [`authority_covers`] looks at that first.
fn opens_more_by_name(outer: &EgressRule, inner: &EgressRule) -> bool {
    let any = matches!(&outer.dest, EgressDest::Host(host) if host == "*");
    let private = || dest_cidr(&inner.dest).is_some_and(|c| host::cidr_touches_protected(&c));
    (any && private()) || (is_local_port(inner) && !is_local_port(outer))
}

fn push_new<T: PartialEq + Clone>(list: &mut Vec<T>, items: impl IntoIterator<Item = T>) {
    for item in items {
        if !list.contains(&item) {
            list.push(item);
        }
    }
}

/// `runtime` plus `tools`, spelled as declared.
fn authority(runtime: &EffectiveRuntime, tools: &[&ToolPolicy]) -> Authority {
    let mut out = Authority {
        fs: runtime.fs.clone(),
        open_egress: false,
        rules: runtime_egress(runtime),
        denied_hosts: runtime.network.outbound.denied_hosts.clone(),
        denied_cidrs: runtime.network.outbound.denied_cidrs.clone(),
        inbound: runtime.network.inbound.allow_listen,
        system_certificate_check: runtime.network.system_certificate_check,
        process: runtime.process,
    };
    for tool in tools {
        out.process |= tool.process_exec_allowed;
        if let Some(fs) = &tool.fs {
            push_new(&mut out.fs.read_only, fs.process_reads().cloned());
            push_new(&mut out.fs.read_write, fs.process_writes().cloned());
            push_new(&mut out.fs.denied_paths, fs.denied_paths.iter().cloned());
        }
        if let Some(network) = &tool.network {
            out.inbound |= network.inbound == Some(true);
            out.system_certificate_check |= network.system_certificate_check == Some(true);
            push_new(&mut out.rules, network.process_allows());
            push_new(&mut out.denied_hosts, network.denied_hosts.iter().cloned());
            push_new(&mut out.denied_cidrs, network.denied_cidrs.iter().cloned());
        }
    }
    // Write access includes reading the same path.
    let writes = &out.fs.read_write;
    out.fs.read_only.retain(|p| !writes.contains(p));
    super::prune_fs(&mut out.fs);
    let grants_any = out.fs.allows().next().is_some();
    out.fs.allow_specified |= grants_any;
    if out.rules.contains(&open_rule()) {
        out.open_egress = true;
        // Socket paths stay: an open network does not include them.
        out.rules.retain(|r| matches!(r.dest, EgressDest::Unix(_)));
    }
    // Nothing is left to get around, so macOS checks certificates anyway.
    out.system_certificate_check &= !out.reaches_everything();
    crate::policy::sort_egress_rules(&mut out.rules);
    out
}

fn process_policy(policy: &Policy, authority: &Authority) -> Policy {
    let mut out = policy.clone();
    out.tools.clear();
    out.isolation.clear();
    out.grant_bindings = None;
    out.runtime_process = Some(authority.process);
    out.fs = authority.fs.clone();
    let mut outbound = OutboundPolicy {
        denied_hosts: authority.denied_hosts.clone(),
        denied_cidrs: authority.denied_cidrs.clone(),
        deny_all_others: !authority.open_egress,
        egress_rules: authority.rules.clone(),
        nat64_prefixes: policy.network.outbound.nat64_prefixes.clone(),
        ..OutboundPolicy::default()
    };
    for rule in &authority.rules {
        match &rule.dest {
            // A wildcard rule has no flat form; see `parse_network_rules`.
            EgressDest::Host(h) if h != "*" => push_new(&mut outbound.allowed, [h.clone()]),
            EgressDest::Cidr(c) => push_new(&mut outbound.allowed_cidrs, [c.clone()]),
            _ => {}
        }
    }
    let deny = |dest| EgressRule {
        allow: false,
        dest,
        proto: EgressProto::Any,
        port: None,
    };
    outbound.egress_rules.extend(
        authority
            .denied_hosts
            .iter()
            .map(|h| deny(EgressDest::Host(h.clone())))
            .chain(
                authority
                    .denied_cidrs
                    .iter()
                    .map(|c| deny(EgressDest::Cidr(c.clone()))),
            ),
    );
    crate::policy::sort_egress_rules(&mut outbound.egress_rules);
    out.network = NetworkPolicy {
        outbound,
        inbound: InboundPolicy {
            allow_listen: authority.inbound,
        },
        system_certificate_check: authority.system_certificate_check,
    };
    out
}

/// The spelling the grouping compares. It never equates two spellings that
/// could be different places: `..` stays, relative paths stay relative,
/// and only Windows folds case.
fn key_path(path: &str, os: TargetOs) -> String {
    let mut unified = path.to_string();
    if os.separates_backslash() {
        unified = unified.replace('\\', "/").to_ascii_lowercase();
    }
    let base = match unified.strip_suffix("/**") {
        Some("") => "/",
        Some(base) => base,
        None => &unified,
    };
    let root = if base.starts_with("//") {
        "//"
    } else if base.starts_with('/') {
        "/"
    } else {
        "./"
    };
    let parts: Vec<&str> = base
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    format!("{root}{}", parts.join("/"))
}

fn key_covers(outer: &str, inner: &str) -> bool {
    if outer == inner {
        return true;
    }
    if inner.split('/').any(|p| p == "..") {
        return false;
    }
    let prefix = if outer.ends_with('/') {
        outer.to_string()
    } else {
        format!("{outer}/")
    };
    inner.starts_with(&prefix) && inner.starts_with("//") == outer.starts_with("//")
}

fn authority_key(authority: &Authority, os: TargetOs) -> AuthorityKey {
    let keyed =
        |paths: &[String]| -> BTreeSet<String> { paths.iter().map(|p| key_path(p, os)).collect() };
    let minimal = |paths: &BTreeSet<String>| -> BTreeSet<String> {
        let covered = |p: &String| paths.iter().any(|other| other != p && key_covers(other, p));
        paths.iter().filter(|p| !covered(p)).cloned().collect()
    };
    let writes = minimal(&keyed(&authority.fs.read_write));
    let execs = minimal(&keyed(&authority.fs.executable));
    let mut reads = minimal(&keyed(&authority.fs.read_only));
    // Both other modes include reading.
    reads.retain(|p| {
        !writes
            .iter()
            .chain(&execs)
            .any(|other| key_covers(other, p))
    });

    let mut key = AuthorityKey::new();
    key.extend(reads.iter().map(|p| format!("read {p}")));
    key.extend(writes.iter().map(|p| format!("write {p}")));
    key.extend(execs.iter().map(|p| format!("exec {p}")));
    if authority.open_egress {
        key.insert("connect to any destination".into());
    }
    let rules = &authority.rules;
    for (index, rule) in rules.iter().enumerate() {
        let covered = rules.iter().enumerate().any(|(other, outer)| {
            other != index
                && rule_covers(outer, rule, os)
                // Of two rules that cover each other, the first stays.
                && (!rule_covers(rule, outer, os) || other < index)
        });
        if !covered {
            key.insert(format!("connect to {}", rule.describe()));
        }
    }
    for deny in deny_dests(&authority.denied_hosts, &authority.denied_cidrs) {
        if deny_matters(authority, &deny) {
            key.insert(deny_text(&deny));
        }
    }
    let space = PathSpace::lexical(os);
    let denies = partial_denies(&authority.fs, &space).map(|deny| key_path(deny, os));
    key.extend(minimal(&denies.collect()).iter().map(|d| no_access(d)));
    if authority.inbound {
        key.insert("accept connections".into());
    }
    if authority.system_certificate_check {
        key.insert(CERTIFICATE_CHECKS.into());
    }
    if authority.process {
        key.insert(CHILD_PROCESSES.into());
    }
    key
}

fn deny_dests<'a>(
    hosts: &'a [String],
    cidrs: &'a [String],
) -> impl Iterator<Item = EgressDest> + 'a {
    let hosts = hosts.iter().cloned().map(EgressDest::Host);
    hosts.chain(cidrs.iter().cloned().map(EgressDest::Cidr))
}

/// A deny matters only where something is allowed.
fn deny_matters(authority: &Authority, deny: &EgressDest) -> bool {
    let mut rules = authority.rules.iter();
    authority.open_egress || rules.any(|r| dests_overlap(deny, &r.dest))
}

fn no_access(deny: &str) -> String {
    format!("no access to {deny}")
}

fn deny_text(deny: &EgressDest) -> String {
    format!("never connect to {}", dest_text(deny))
}

/// Whether a process with `outer` can do everything one with `inner` can.
fn authority_covers(outer: &Authority, inner: &Authority, os: TargetOs) -> bool {
    let within = |path: &str, lists: &[&Vec<String>]| {
        let path = key_path(path, os);
        lists
            .iter()
            .flat_map(|l| l.iter())
            .any(|o| key_covers(&key_path(o, os), &path))
    };
    let (o, i) = (&outer.fs, &inner.fs);
    let files = i
        .read_only
        .iter()
        .all(|p| within(p, &[&o.read_only, &o.read_write, &o.executable]))
        && i.read_write.iter().all(|p| within(p, &[&o.read_write]))
        && i.executable.iter().all(|p| within(p, &[&o.executable]))
        && {
            let space = PathSpace::lexical(os);
            o.denied_paths.iter().all(|deny| {
                i.denied_paths.iter().any(|d| rule_denied_by(deny, d, os))
                    || !i.allows().any(|allow| space.deny_touches(deny, allow))
            })
        };

    let open = outer.open_egress.then(open_rule);
    // Without a deny, macOS opens the network as a whole, and the proxy on
    // Windows all but this machine: private addresses are open on both, see
    // `IpLayerEvaluator::with_private_addresses`.
    let whole = outer.reaches_everything();
    let apart = |rule: &EgressRule| {
        matches!(rule.dest, EgressDest::Unix(_)) || (os == TargetOs::Windows && is_local_port(rule))
    };
    let reaches = |rule: &EgressRule| {
        (whole && !apart(rule))
            || outer
                .rules
                .iter()
                .chain(&open)
                .any(|r| rule_covers(r, rule, os))
    };
    let inner_allows = |dest: &EgressDest| {
        inner.open_egress || inner.rules.iter().any(|r| dests_overlap(dest, &r.dest))
    };
    // A deny of `outer` that `inner` has too, or a wider one, takes
    // nothing away from `inner`.
    let mut outer_denies = deny_dests(&outer.denied_hosts, &outer.denied_cidrs)
        .filter(|d| !super::dest_covered_by_deny(d, &inner.denied_hosts, &inner.denied_cidrs));
    let network = (outer.open_egress || !inner.open_egress)
        && inner.rules.iter().all(reaches)
        && !outer_denies.any(|d| inner_allows(&d))
        && (outer.inbound || !inner.inbound)
        && (outer.system_certificate_check || whole || !inner.system_certificate_check);
    files && network && (outer.process || !inner.process)
}

/// The tools of each worker, in declaration order.
fn group_tools<'a>(
    runtime: &EffectiveRuntime,
    tools: &[&'a ToolPolicy],
    mode: Option<WorkerMode>,
    os: TargetOs,
) -> Vec<Vec<&'a ToolPolicy>> {
    if mode == Some(WorkerMode::Shared) || tools.is_empty() {
        return vec![tools.to_vec()];
    }
    let mut groups: Vec<(Option<&str>, AuthorityKey, Vec<&ToolPolicy>)> = Vec::new();
    for tool in tools {
        let name = tool.worker.as_deref();
        let key = authority_key(&authority(runtime, &[tool]), os);
        let found = groups.iter_mut().find(|(group, group_key, _)| match name {
            Some(_) => *group == name,
            None => group.is_none() && *group_key == key,
        });
        match found {
            Some((_, _, members)) => members.push(tool),
            None => groups.push((name, key, vec![tool])),
        }
    }
    groups.into_iter().map(|(_, _, members)| members).collect()
}

fn worker_names(mode: Option<WorkerMode>, groups: &[Vec<&ToolPolicy>]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for group in groups {
        let base = match (mode, group.first()) {
            (Some(WorkerMode::Shared), _) => "shared".to_string(),
            (_, Some(tool)) => tool.worker.clone().unwrap_or_else(|| tool.name.clone()),
            (_, None) => "main".to_string(),
        };
        let taken = |name: &String| {
            names.contains(name)
                // An explicit worker name keeps its spelling.
                || groups.iter().any(|g| {
                    g[0].worker.as_ref() == Some(name) && !std::ptr::eq(g, group)
                })
        };
        let mut name = base.clone();
        let mut suffix = 2;
        while !group.is_empty() && taken(&name) {
            name = format!("{base}-{suffix}");
            suffix += 1;
        }
        names.push(name);
    }
    names
}

fn control_worker(
    context: &str,
    declared: Option<&str>,
    groups: &[Vec<&ToolPolicy>],
    names: &[String],
    authorities: &[Authority],
    os: TargetOs,
) -> Result<usize, PolicyError> {
    if let Some(tool) = declared {
        return groups
            .iter()
            .position(|g| g.iter().any(|t| t.name == tool))
            .ok_or_else(|| {
                refusal(format!(
                    "{context}: control=\"{tool}\" names no allowed tool of this server"
                ))
            });
    }
    if groups.len() == 1 {
        return Ok(0);
    }
    let mut smallest = (0..authorities.len()).filter(|&index| {
        authorities
            .iter()
            .all(|other| authority_covers(other, &authorities[index], os))
    });
    match (smallest.next(), smallest.next()) {
        (Some(index), None) => Ok(index),
        _ => Err(refusal(format!(
            "{context}: no single worker has only permissions that all others have too, so the \
             one for requests other than tool calls must be chosen: add control=\"tool name\" to \
             'workers' (workers: {})",
            names.join(", ")
        ))),
    }
}

/// The refusal for tools that differ without a declared `workers`.
fn undeclared_split(
    context: &str,
    runtime: &EffectiveRuntime,
    groups: &[Vec<&ToolPolicy>],
    os: TargetOs,
) -> PolicyError {
    let keys: Vec<AuthorityKey> = groups
        .iter()
        .map(|g| authority_key(&authority(runtime, g), os))
        .collect();
    let mut message = format!(
        "{context}: its tools need different permissions, but 'workers' is not declared. Add \
         'workers \"split\"' to run them in separate processes, or 'workers \"shared\"' to give \
         every tool all of these permissions. Workers with \"split\":"
    );
    for (group, key) in groups.iter().zip(&keys) {
        let tools: Vec<&str> = group.iter().map(|t| t.name.as_str()).collect();
        let own: Vec<&str> = key
            .iter()
            .filter(|item| !keys.iter().all(|k| k.contains(*item)))
            .map(String::as_str)
            .collect();
        let own = if own.is_empty() {
            "nothing beyond the common permissions".to_string()
        } else {
            own.join(", ")
        };
        message.push_str(&format!("\n  {}: {own}", tools.join(", ")));
    }
    refusal(message)
}

fn origins(
    runtime: &EffectiveRuntime,
    tools: &[&ToolPolicy],
    authority: &Authority,
) -> Vec<GrantSource> {
    // A deny of the worker can take a whole allow away.
    let kept = |path: &String| {
        !authority
            .fs
            .denied_paths
            .iter()
            .any(|deny| rule_denied_by(path, deny, TargetOs::host()))
    };
    let mut out: Vec<GrantSource> = Vec::new();
    let mut add = |grant: String, from: String| match out.iter_mut().find(|g| g.grant == grant) {
        Some(known) => push_new(&mut known.from, [from]),
        None => out.push(GrantSource {
            grant,
            from: vec![from],
        }),
    };
    let modes = [
        ("read", &runtime.fs.read_only),
        ("write", &runtime.fs.read_write),
        ("exec", &runtime.fs.executable),
    ];
    for (mode, paths) in modes {
        for path in paths.iter().filter(|p| kept(p)) {
            add(format!("{mode} {path}"), "runtime".into());
        }
    }
    for rule in runtime_egress(runtime) {
        add(connect_text(&rule), "runtime".into());
    }
    if runtime.network.inbound.allow_listen {
        add("accept connections".into(), "runtime".into());
    }
    if runtime.network.system_certificate_check {
        add(CERTIFICATE_CHECKS.into(), "runtime".into());
    }
    if runtime.process {
        add(CHILD_PROCESSES.into(), "runtime".into());
    }
    for tool in tools {
        let from = format!("tool '{}'", tool.name);
        if let Some(fs) = &tool.fs {
            for path in fs.read_only_paths.iter().filter(|p| kept(p)) {
                add(format!("read {path}"), from.clone());
            }
            for path in fs.read_write_paths.iter().filter(|p| kept(p)) {
                add(format!("write {path}"), from.clone());
            }
            for ScopedPath {
                path,
                access,
                scope,
            } in fs.scoped.iter().filter(|s| s.is_allow() && kept(&s.path))
            {
                let mode = if *access == super::PathAccess::Write {
                    "write"
                } else {
                    "read"
                };
                add(
                    format!("{mode} {path}"),
                    format!("{from} {}", scope.to_kdl()),
                );
            }
        }
        if let Some(network) = &tool.network {
            for rule in network.egress_rule_set().iter().filter(|r| r.allow) {
                add(connect_text(rule), from.clone());
            }
            for scoped in network.scoped_allows() {
                add(
                    connect_text(&scoped.rule),
                    format!("{from} {}", scoped.scope.to_kdl()),
                );
            }
            if network.inbound == Some(true) {
                add("accept connections".into(), from.clone());
            }
            if network.system_certificate_check == Some(true) {
                add(CERTIFICATE_CHECKS.into(), from.clone());
            }
        }
        if tool.process_exec_allowed {
            add(CHILD_PROCESSES.into(), from.clone());
        }
    }
    out
}

fn path_denials(
    runtime: &EffectiveRuntime,
    tools: &[&ToolPolicy],
    authority: &Authority,
    space: &PathSpace,
) -> Vec<PathDenial> {
    partial_denies(&authority.fs, space)
        .map(|deny| {
            let carriers = tools.iter().filter(|t| {
                let mut denies = t.fs.iter().flat_map(|fs| &fs.denied_paths);
                denies.any(|d| d == deny)
            });
            let from = if runtime.fs.denied_paths.contains(deny) {
                vec!["runtime".to_string()]
            } else {
                carriers.map(|t| format!("tool '{}'", t.name)).collect()
            };
            // One that names a place in there was refused.
            let backslash = space.os().separates_backslash();
            let floating = crate::pathutil::first_wildcard_name(deny, backslash).is_some()
                && space.names_inside_kernel_dir(deny).is_none();
            let not_kept_in = super::carve::kernel_dirs(space.os())
                .iter()
                .copied()
                .filter(|dir| {
                    floating
                        && space.deny_touches(deny, dir)
                        && authority
                            .fs
                            .allows()
                            .any(|allow| space.overlaps(allow, dir))
                })
                .collect();
            PathDenial {
                path: deny.clone(),
                from,
                not_kept_in,
            }
        })
        .collect()
}

fn denials(
    runtime: &EffectiveRuntime,
    tools: &[&ToolPolicy],
    authority: &Authority,
) -> Vec<GrantSource> {
    let of_runtime = &runtime.network.outbound;
    let mut out: Vec<GrantSource> = Vec::new();
    let mut add = |deny: EgressDest, from: String| {
        if !deny_matters(authority, &deny) {
            return;
        }
        let grant = deny_text(&deny);
        match out.iter_mut().find(|g| g.grant == grant) {
            Some(known) => push_new(&mut known.from, [from]),
            None => out.push(GrantSource {
                grant,
                from: vec![from],
            }),
        }
    };
    for deny in deny_dests(&of_runtime.denied_hosts, &of_runtime.denied_cidrs) {
        add(deny, "runtime".into());
    }
    for tool in tools {
        let Some(network) = &tool.network else {
            continue;
        };
        for deny in deny_dests(&network.denied_hosts, &network.denied_cidrs) {
            // Every tool carries the denies of `runtime`.
            let inherited = match &deny {
                EgressDest::Host(h) => of_runtime.denied_hosts.contains(h),
                EgressDest::Cidr(c) => of_runtime.denied_cidrs.contains(c),
                EgressDest::Unix(_) => false,
            };
            if !inherited {
                add(deny, format!("tool '{}'", tool.name));
            }
        }
    }
    out
}

fn connect_text(rule: &EgressRule) -> String {
    if *rule == open_rule() {
        "connect to any destination".into()
    } else {
        format!("connect to {}", rule.describe())
    }
}

impl WorkerPlan {
    /// Allowed paths that do not exist on this machine.
    pub fn missing_paths(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for path in self
            .process_policy
            .fs
            .allows()
            .filter(|p| *p != NULL_DEVICE)
        {
            let missing = crate::fsoverlap::glob_base(path)
                .is_some_and(|base| !std::path::Path::new(base).exists());
            if missing {
                push_new(&mut out, [path.clone()]);
            }
        }
        out
    }
}

//! `policy version=4` isolation: startup grants (`runtime`), argument
//! scopes on tool rules, and the split of one server's tools into
//! workers.
//!
//! Up to version 3 every tool of a server runs in one process, so the OS
//! sandbox grants the union of all tools' permissions. Version 4 separates
//! what a process may touch (`runtime` plus its own tools) from what a call
//! argument may name, and [`plan::plan_workers`] is the one place that
//! turns a policy into per-process grants.

use std::path::{Path, PathBuf};

use super::provenance::{LoadWarning, LoadWarningKind};
use super::{
    EgressDest, EgressRule, FsPolicy, FsToolPolicy, NetworkPolicy, OutboundPolicy, Policy,
    ToolNetworkPolicy, ToolPolicy,
};
use crate::error::PolicyError;
use crate::execution::{ExecutionTarget, WindowsNativeMechanism};

pub(crate) mod carve;
pub mod launch;
pub mod legacy;
pub(crate) mod network;
pub mod overlap;
pub mod plan;

/// First policy version that carries the isolation grammar.
pub const ISOLATION_VERSION: u32 = 4;

/// The most workers one server may resolve to. More is refused rather
/// than merged: merging would widen permissions without the author
/// saying so.
pub const MAX_WORKERS: usize = 8;

/// Which call arguments a tool rule applies to. A rule without an
/// `argument` property has no scope and stays in the plain lists.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArgumentScope {
    /// `argument="name"` — only the direct member `name` of
    /// `params.arguments`, compared by exact spelling.
    Named(String),
    /// `argument=#false` — the process needs it, no argument may name it.
    ProcessOnly,
}

impl ArgumentScope {
    pub fn name(&self) -> Option<&str> {
        match self {
            Self::Named(name) => Some(name),
            Self::ProcessOnly => None,
        }
    }

    /// The property as KDL spells it.
    pub fn to_kdl(&self) -> String {
        match self {
            Self::Named(name) => {
                format!("argument=\"{}\"", crate::termutil::escape_kdl_string(name))
            }
            Self::ProcessOnly => "argument=#false".to_string(),
        }
    }
}

/// What a scoped filesystem rule does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PathAccess {
    Read,
    Write,
    /// Narrows one argument. Never changes what the OS grants.
    Deny,
}

/// A tool `filesystem` rule that carries an `argument` property.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ScopedPath {
    pub path: String,
    pub access: PathAccess,
    pub scope: ArgumentScope,
}

impl ScopedPath {
    pub fn is_allow(&self) -> bool {
        self.access != PathAccess::Deny
    }

    pub fn describe(&self) -> String {
        let mode = match self.access {
            PathAccess::Read => "read",
            PathAccess::Write => "write",
            PathAccess::Deny => "deny",
        };
        format!("{mode} {} {}", self.path, self.scope.to_kdl())
    }
}

/// A tool `network` rule that carries an `argument` property.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedEgress {
    pub rule: EgressRule,
    pub scope: ArgumentScope,
}

impl ScopedEgress {
    pub fn describe(&self) -> String {
        let effect = if self.rule.allow { "allow" } else { "deny" };
        format!("{effect} {} {}", self.rule.describe(), self.scope.to_kdl())
    }
}

/// The `workers` declaration of a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerMode {
    /// One worker per distinct set of permissions.
    Split,
    /// One worker for every tool: the author accepts the union.
    Shared,
}

impl WorkerMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Split => "split",
            Self::Shared => "shared",
        }
    }
}

/// A server-level `runtime` block. The top-level block lives in
/// [`Policy::fs`], [`Policy::network`] and [`Policy::runtime_process`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeGrants {
    pub fs: FsPolicy,
    /// Rules only; the default action and listening are the options below.
    pub outbound: OutboundPolicy,
    /// `Some(true)` for a bare `allow host="*"`, `Some(false)` for a bare
    /// `deny host="*"`.
    pub open_egress: Option<bool>,
    pub inbound: Option<bool>,
    pub system_certificate_check: Option<bool>,
    pub process: Option<bool>,
    /// The block carried `replace=#true`; consumed by composition.
    pub fs_replace: bool,
    pub network_replace: bool,
    /// Some layer of this block carried `replace=#true`, so it adds
    /// nothing from the top-level `runtime` but the denies. Unlike the
    /// two flags above this outlives composition.
    pub fs_alone: bool,
    pub network_alone: bool,
}

/// The isolation declarations of one `server` block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerIsolation {
    pub server: Option<String>,
    pub mode: Option<WorkerMode>,
    pub control: Option<String>,
    pub runtime: Option<RuntimeGrants>,
}

fn union<T: Clone + PartialEq>(base: &mut Vec<T>, over: &[T]) {
    for item in over {
        if !base.contains(item) {
            base.push(item.clone());
        }
    }
}

fn union_outbound(base: &mut OutboundPolicy, over: &OutboundPolicy, replace: bool) {
    base.egress_rules = base.egress_rules();
    if replace {
        base.allowed.clear();
        base.allowed_port_qualified.clear();
        base.allowed_cidrs.clear();
        base.allowed_cidrs_port_qualified.clear();
        base.egress_rules.retain(|r| !r.allow);
    }
    union(&mut base.allowed, &over.allowed);
    union(
        &mut base.allowed_port_qualified,
        &over.allowed_port_qualified,
    );
    union(&mut base.allowed_cidrs, &over.allowed_cidrs);
    union(
        &mut base.allowed_cidrs_port_qualified,
        &over.allowed_cidrs_port_qualified,
    );
    union(&mut base.denied_hosts, &over.denied_hosts);
    union(&mut base.denied_cidrs, &over.denied_cidrs);
    union(&mut base.egress_rules, &over.egress_rules());
    super::sort_egress_rules(&mut base.egress_rules);
    super::apply_outbound_deny_precedence(base);
}

fn union_fs(base: &mut FsPolicy, over: &FsPolicy, replace: bool) {
    if replace {
        base.read_only.clear();
        base.read_write.clear();
        base.executable.clear();
    }
    union(&mut base.read_only, &over.read_only);
    union(&mut base.read_write, &over.read_write);
    union(&mut base.executable, &over.executable);
    union(&mut base.denied_paths, &over.denied_paths);
    base.allow_specified |= over.allow_specified;
    prune_fs(base);
}

/// Whether one of `denies` takes the whole allow away.
fn is_denied(allow: &str, denies: &[String]) -> bool {
    let os = crate::execution::TargetOs::host();
    denies
        .iter()
        .any(|deny| overlap::rule_denied_by(allow, deny, os))
}

/// Deny wins: a covered allow never reaches the additive OS rulesets.
fn prune_fs(fs: &mut FsPolicy) {
    let denied = &fs.denied_paths;
    let kept = |p: &String| !is_denied(p, denied);
    fs.read_only.retain(kept);
    fs.read_write.retain(kept);
    fs.executable.retain(kept);
}

impl RuntimeGrants {
    /// Compose a later document's block onto this one with the version 3
    /// rules: allows union unless the block carried `replace=#true`,
    /// denies are sticky, single values move only when declared.
    fn merge(&mut self, over: &Self) {
        union_fs(&mut self.fs, &over.fs, over.fs_replace);
        union_outbound(&mut self.outbound, &over.outbound, over.network_replace);
        if over.network_replace {
            self.open_egress = None;
            self.inbound = None;
            self.system_certificate_check = None;
        }
        self.fs_alone |= over.fs_alone;
        self.network_alone |= over.network_alone;
        self.open_egress = over.open_egress.or(self.open_egress);
        self.inbound = over.inbound.or(self.inbound);
        self.system_certificate_check = over
            .system_certificate_check
            .or(self.system_certificate_check);
        self.process = over.process.or(self.process);
        // The flag follows the block's latest writer.
        if over.fs_replace || over.fs != FsPolicy::default() {
            self.fs_replace = over.fs_replace;
        }
        if over.network_replace || over.outbound != OutboundPolicy::default() {
            self.network_replace = over.network_replace;
        }
    }

    /// The allow side of `filesystem`, spelled for the write log.
    pub(crate) fn fs_items(&self) -> Vec<String> {
        [
            ("read", &self.fs.read_only),
            ("write", &self.fs.read_write),
            ("exec", &self.fs.executable),
        ]
        .into_iter()
        .flat_map(|(mode, paths)| paths.iter().map(move |p| format!("{mode} {p}")))
        .collect()
    }

    /// The allow side of `network`, spelled for the write log.
    pub(crate) fn network_items(&self) -> Vec<String> {
        let rules = self.outbound.egress_rules();
        let mut items: Vec<String> = rules
            .iter()
            .filter(|r| r.allow)
            .map(|r| r.describe())
            .collect();
        if self.open_egress == Some(true) {
            items.push("host=*".into());
        }
        if self.inbound == Some(true) {
            items.push("inbound".into());
        }
        if self.system_certificate_check == Some(true) {
            items.push("system-certificate-check".into());
        }
        items
    }
}

/// Compose `over`'s server declarations onto `base`. `new_document` says
/// `over` starts another file: `replace=#true` flags the base still
/// carries were spent inside its own files and must not fire again.
pub(crate) fn merge_server_isolation(
    base: &mut Vec<ServerIsolation>,
    over: &[ServerIsolation],
    new_document: bool,
) {
    for entry in base.iter_mut().filter(|_| new_document) {
        if let Some(runtime) = &mut entry.runtime {
            runtime.fs_replace = false;
            runtime.network_replace = false;
        }
    }
    for entry in over {
        let Some(existing) = base.iter_mut().find(|e| e.server == entry.server) else {
            base.push(entry.clone());
            continue;
        };
        if entry.mode.is_some() {
            // `control` belongs to the `workers` node that declared it.
            existing.mode = entry.mode;
            existing.control = entry.control.clone();
        }
        match (&mut existing.runtime, &entry.runtime) {
            (Some(base), Some(over)) => base.merge(over),
            (slot @ None, Some(over)) => *slot = Some(over.clone()),
            (_, None) => {}
        }
    }
}

impl FsToolPolicy {
    /// Every read path the worker's process needs, argument-only denies
    /// excluded, `argument=#false` included.
    pub fn process_reads(&self) -> impl Iterator<Item = &String> {
        self.read_only_paths
            .iter()
            .chain(self.scoped_paths(PathAccess::Read))
    }

    /// Every write path the worker's process needs.
    pub fn process_writes(&self) -> impl Iterator<Item = &String> {
        self.read_write_paths
            .iter()
            .chain(self.scoped_paths(PathAccess::Write))
    }

    fn scoped_paths(&self, access: PathAccess) -> impl Iterator<Item = &String> {
        self.scoped
            .iter()
            .filter(move |s| s.access == access && !self.cancels(s))
            .map(|s| &s.path)
    }

    /// Whether an unnamed deny takes the whole allow away.
    fn cancels(&self, rule: &ScopedPath) -> bool {
        rule.is_allow() && is_denied(&rule.path, &self.denied_paths)
    }

    /// Whether a rule lets some argument name a path.
    pub fn has_named_allow(&self) -> bool {
        self.scoped
            .iter()
            .any(|s| s.is_allow() && s.scope.name().is_some() && !self.cancels(s))
    }

    /// Drop scoped allows an unnamed deny covers. A named deny only
    /// narrows its argument, so it never removes an OS grant. An allow for a
    /// named argument stays: without it, the argument would fall back to the
    /// unnamed allows.
    pub(crate) fn prune_scoped(&mut self) {
        let denied = &self.denied_paths;
        self.scoped
            .retain(|s| !s.is_allow() || s.scope.name().is_some() || !is_denied(&s.path, denied));
    }

    pub(crate) fn merge_scoped(&mut self, over: &[ScopedPath], replace_allows: bool) {
        if replace_allows {
            self.scoped.retain(|s| !s.is_allow());
        }
        union(&mut self.scoped, over);
        self.prune_scoped();
    }
}

impl ToolNetworkPolicy {
    /// Every allow rule the worker's process needs.
    pub fn process_allows(&self) -> Vec<EgressRule> {
        let mut rules: Vec<EgressRule> = self
            .egress_rule_set()
            .into_iter()
            .filter(|r| r.allow)
            .collect();
        for scoped in self.scoped_allows() {
            if !rules.contains(&scoped.rule) {
                rules.push(scoped.rule.clone());
            }
        }
        rules
    }

    /// The allows with a scope that no unnamed deny takes away.
    pub(crate) fn scoped_allows(&self) -> impl Iterator<Item = &ScopedEgress> {
        let covered = |s: &ScopedEgress| {
            dest_covered_by_deny(&s.rule.dest, &self.denied_hosts, &self.denied_cidrs)
        };
        self.scoped
            .iter()
            .filter(move |s| s.rule.allow && !covered(s))
    }

    pub(crate) fn has_scoped_allow(&self) -> bool {
        self.scoped.iter().any(|s| s.rule.allow)
    }

    /// As [`FsToolPolicy::prune_scoped`].
    pub(crate) fn prune_scoped(&mut self) {
        let hosts = &self.denied_hosts;
        let cidrs = &self.denied_cidrs;
        self.scoped.retain(|s| {
            !s.rule.allow
                || s.scope.name().is_some()
                || !dest_covered_by_deny(&s.rule.dest, hosts, cidrs)
        });
    }

    pub(crate) fn merge_scoped(&mut self, over: &[ScopedEgress], replace_allows: bool) {
        if replace_allows {
            self.scoped.retain(|s| !s.rule.allow);
        }
        union(&mut self.scoped, over);
        self.prune_scoped();
    }
}

fn dest_covered_by_deny(dest: &EgressDest, hosts: &[String], cidrs: &[String]) -> bool {
    match dest {
        EgressDest::Host(h) => {
            hosts.iter().any(|d| super::host_covered_by_deny(h, d))
                || h.parse::<std::net::IpAddr>().is_ok_and(|ip| {
                    cidrs
                        .iter()
                        .any(|d| super::host::cidr_covers(d, &super::host::ip_literal_cidr(ip)))
                })
        }
        EgressDest::Cidr(c) => {
            hosts.iter().any(|d| {
                d == "*"
                    || d.parse::<std::net::IpAddr>().is_ok_and(|ip| {
                        super::host::cidr_covers(&super::host::ip_literal_cidr(ip), c)
                    })
            }) || cidrs.iter().any(|d| super::host::cidr_covers(d, c))
        }
        EgressDest::Unix(_) => false,
    }
}

/// `runtime` for one server: the top-level block plus the server's own,
/// or only the denies of the former where the latter says `replace=#true`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveRuntime {
    pub fs: FsPolicy,
    pub network: NetworkPolicy,
    pub process: bool,
}

impl Policy {
    /// Whether this policy uses the version 4 grammar and semantics.
    pub fn uses_isolation(&self) -> bool {
        self.version >= ISOLATION_VERSION
    }

    /// Whether the process this policy describes must not start others. Up to
    /// version 3 no policy says so.
    pub fn denies_child_processes(&self) -> bool {
        self.uses_isolation() && self.runtime_process != Some(true)
    }

    pub fn server_isolation(&self, server: Option<&str>) -> Option<&ServerIsolation> {
        self.isolation
            .iter()
            .find(|e| e.server.as_deref() == server)
    }

    /// The startup grants every worker of `server` receives.
    pub fn effective_runtime(&self, server: Option<&str>) -> EffectiveRuntime {
        let mut runtime = EffectiveRuntime {
            fs: self.fs.clone(),
            network: self.network.clone(),
            process: self.runtime_process.unwrap_or(false),
        };
        prune_fs(&mut runtime.fs);
        if let Some(own) = self
            .server_isolation(server)
            .and_then(|e| e.runtime.as_ref())
        {
            union_fs(&mut runtime.fs, &own.fs, own.fs_alone);
            union_outbound(
                &mut runtime.network.outbound,
                &own.outbound,
                own.network_alone,
            );
            if own.network_alone {
                runtime.network.outbound.deny_all_others = true;
                runtime.network.inbound.allow_listen = false;
                runtime.network.system_certificate_check = false;
            }
            if let Some(open) = own.open_egress {
                runtime.network.outbound.deny_all_others = !open;
            }
            if let Some(listen) = own.inbound {
                runtime.network.inbound.allow_listen = listen;
            }
            if let Some(check) = own.system_certificate_check {
                runtime.network.system_certificate_check = check;
            }
            if let Some(process) = own.process {
                runtime.process = process;
            }
        }
        runtime
    }

    /// What a tool of `server` inherits when it declares no block of its
    /// own. Up to version 3 that is `defaults`. In version 4 startup
    /// grants never become argument permission, so only the denies carry
    /// over and both blocks start closed.
    pub(crate) fn tool_baseline(&self, server: Option<&str>) -> (FsPolicy, NetworkPolicy) {
        if !self.uses_isolation() {
            return (self.fs.clone(), self.network.clone());
        }
        let runtime = self.effective_runtime(server);
        let fs = FsPolicy {
            denied_paths: runtime.fs.denied_paths,
            allow_specified: true,
            ..FsPolicy::default()
        };
        let outbound = OutboundPolicy {
            egress_rules: runtime
                .network
                .outbound
                .egress_rules()
                .into_iter()
                .filter(|r| !r.allow)
                .collect(),
            denied_hosts: runtime.network.outbound.denied_hosts,
            denied_cidrs: runtime.network.outbound.denied_cidrs,
            deny_all_others: true,
            ..OutboundPolicy::default()
        };
        (
            fs,
            NetworkPolicy {
                outbound,
                ..NetworkPolicy::default()
            },
        )
    }

    /// Every path a server-level `runtime` block spells.
    pub(crate) fn server_runtime_fs(&self) -> impl Iterator<Item = &FsPolicy> {
        self.isolation
            .iter()
            .filter_map(|e| e.runtime.as_ref())
            .map(|r| &r.fs)
    }
}

/// In version 4 a tool without a rule may name nothing, so both blocks
/// always exist and are closed.
pub(crate) fn close_tool(tool: &mut ToolPolicy) {
    let fs = tool.fs.get_or_insert_default();
    fs.allow_specified = true;
    fs.prune_scoped();
    // The merge compares whole names, as the older versions do.
    let denied = &fs.denied_paths;
    for list in [
        &mut fs.allowed_paths,
        &mut fs.read_only_paths,
        &mut fs.read_write_paths,
    ] {
        list.retain(|path| !is_denied(path, denied));
    }
    let network = tool.network.get_or_insert_default();
    network.allow_specified = true;
    network.prune_scoped();
}

/// The findings about per-tool permissions that do not refuse a load:
/// what older versions share between tools, and in version 4 the
/// read-only arguments and paths the author should look at.
pub(crate) fn load_warnings(
    policy: &Policy,
    file: &Path,
    target: &ExecutionTarget,
) -> Result<Vec<LoadWarning>, PolicyError> {
    if !policy.uses_isolation() {
        return Ok(legacy::union_warnings(policy, file, target.workload_os));
    }
    let plan = plan::plan_policy(policy, target)?;
    let mut out: Vec<LoadWarning> = plan
        .overlaps
        .iter()
        .map(|overlap| {
            let (file, line) = tool_origin(policy, overlap.server.as_deref(), &overlap.tool, file);
            LoadWarning {
                kind: LoadWarningKind::WriteOverlap,
                file,
                line,
                message: overlap.message(),
            }
        })
        .collect();
    if overlap::PathSpace::new(target).resolves() {
        let mut seen: Vec<String> = Vec::new();
        for path in plan.workers.iter().flat_map(|w| w.missing_paths()) {
            if seen.contains(&path) {
                continue;
            }
            out.push(LoadWarning {
                kind: LoadWarningKind::MissingPath,
                file: file.to_path_buf(),
                line: None,
                message: format!("allowed path '{path}' does not exist; its rule is skipped"),
            });
            seen.push(path);
        }
    }
    if target.effective_windows_mechanism() == Some(WindowsNativeMechanism::AppContainer) {
        let narrower = plan.workers.iter().filter(|worker| {
            network::opens_everything(&worker.process_policy)
                && !worker.process_policy.network.inbound.allow_listen
        });
        out.extend(narrower.map(|worker| LoadWarning {
            kind: LoadWarningKind::TcpOnly,
            file: file.to_path_buf(),
            line: None,
            message: format!(
                "worker '{}' may connect to any destination, which on Windows is so only for \
                 TCP, and not for the ports of this machine",
                worker.id.name
            ),
        }));
    }
    Ok(out)
}

/// Where a tool's filesystem rules were last written.
fn tool_origin(
    policy: &Policy,
    server: Option<&str>,
    tool: &str,
    file: &Path,
) -> (PathBuf, Option<u32>) {
    let key = super::kdl_inherit::tool_key(server, tool);
    policy
        .provenance
        .as_ref()
        .and_then(|p| {
            p.field_writer(&format!("{key}.filesystem.allowed"))
                .or_else(|| p.field_writer(&key))
        })
        .map(|(file, line)| (file.to_path_buf(), line))
        .unwrap_or((file.to_path_buf(), None))
}

#[cfg(test)]
mod tests;

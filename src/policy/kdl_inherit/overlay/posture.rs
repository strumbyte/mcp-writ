use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::policy::isolation::plan::CERTIFICATE_CHECKS;
use crate::policy::provenance::{LoadWarning, LoadWarningKind};
use crate::policy::{Policy, ToolPolicy, TrajectoryRule};

/// The fail-secure settings an overlay application can move in the
/// weakening direction — captured before each merge so the merge can
/// record which postures it relaxed. An overlay applies declared
/// values symmetrically, so a declaration riding an included subtree
/// (an ancestor's or a matching `when` block's) can silently downgrade
/// a posture the including file never asked about: `confused_deputy_
/// protection #false`, `trajectory #false` or dropped trajectory
/// rules, a different non-default `logging level`, `fail_closed
/// #false`, `sandbox allow_degraded=#true`, `sandbox
/// require_lifetime_boundary` dropped back off, `secret-overlay #false`,
/// an open `allow host="*"` outbound posture, an `inbound` listener
/// grant, a `system-certificate-check` grant, or a relaxed `environment`
/// restriction. The same applies to
/// an extending file's own declarations, which the operator reviewing
/// the parent policy cannot see. Each weakening is surfaced once —
/// deferred and re-validated against the final merged policy (see
/// [`WeakenedPosture::message`]) so a later declaration that restores
/// the posture does not leave a stale warning behind.
#[derive(Debug)]
pub(in crate::policy::kdl_inherit) struct SecurityPosture {
    confused_deputy_protection: bool,
    trajectory: bool,
    trajectory_rules: Vec<TrajectoryRule>,
    logging_level: String,
    logging_fail_closed: bool,
    sandbox_allow_degraded: bool,
    sandbox_require_lifetime_boundary: bool,
    secret_overlay: bool,
    deny_all_others: bool,
    allow_listen: bool,
    system_certificate_check: bool,
    environment_restrict: bool,
    environment_allowed: Vec<String>,
    isolation: Openings,
}

/// What opens a process beyond file access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::policy::kdl_inherit) enum Opening {
    AnyDestination,
    Listen,
    CertificateCheck,
    ChildProcesses,
}

impl Opening {
    const ALL: [Self; 4] = [
        Self::AnyDestination,
        Self::Listen,
        Self::CertificateCheck,
        Self::ChildProcesses,
    ];

    /// Whether every worker of `server` has it from `runtime`.
    fn in_runtime(self, policy: &Policy, server: Option<&str>) -> bool {
        let runtime = policy.effective_runtime(server);
        match self {
            Self::AnyDestination => !runtime.network.outbound.deny_all_others,
            Self::Listen => runtime.network.inbound.allow_listen,
            Self::CertificateCheck => runtime.network.system_certificate_check,
            Self::ChildProcesses => runtime.process,
        }
    }

    /// Whether the server's own `runtime` block declares it, as opposed
    /// to receiving it from the top level.
    fn in_own_block(self, policy: &Policy, server: Option<&str>) -> bool {
        policy
            .server_isolation(server)
            .and_then(|e| e.runtime.as_ref())
            .is_some_and(|own| match self {
                Self::AnyDestination => own.open_egress == Some(true),
                Self::Listen => own.inbound == Some(true),
                Self::CertificateCheck => own.system_certificate_check == Some(true),
                Self::ChildProcesses => own.process == Some(true),
            })
    }

    /// Whether the tool asks for it itself.
    fn in_tool(self, tool: &ToolPolicy) -> bool {
        tool.allowed
            && match self {
                // A tool's `host="*"` is one of its rules, not a posture.
                Self::AnyDestination => false,
                Self::Listen => tool
                    .network
                    .as_ref()
                    .is_some_and(|n| n.inbound == Some(true)),
                Self::CertificateCheck => tool
                    .network
                    .as_ref()
                    .is_some_and(|n| n.system_certificate_check == Some(true)),
                Self::ChildProcesses => tool.process_exec_allowed,
            }
    }

    fn describe(self) -> &'static str {
        match self {
            Self::AnyDestination => "connect to any destination",
            Self::Listen => "accept connections",
            Self::CertificateCheck => CERTIFICATE_CHECKS,
            Self::ChildProcesses => "start child processes",
        }
    }
}

/// The version 4 openings a policy already has. The outbound and listener
/// posture of the top-level `runtime` is in [`SecurityPosture`].
#[derive(Debug, Default)]
struct Openings {
    /// Per declared server; `None` in the first place of the pair is an
    /// unnamed one.
    servers: Vec<(Option<String>, Vec<Opening>)>,
    /// What a server without declarations of its own gets.
    top_level: Vec<Opening>,
    tools: Vec<(Option<String>, String, Vec<Opening>)>,
}

impl Openings {
    fn capture(policy: &Policy) -> Self {
        if !policy.uses_isolation() {
            return Self::default();
        }
        let have = |test: &dyn Fn(Opening) -> bool| -> Vec<Opening> {
            Opening::ALL.into_iter().filter(|o| test(*o)).collect()
        };
        Self {
            servers: policy
                .isolation
                .iter()
                .map(|e| {
                    let server = e.server.as_deref();
                    (e.server.clone(), have(&|o| o.in_runtime(policy, server)))
                })
                .collect(),
            top_level: have(&|o| match o {
                Opening::AnyDestination => !policy.network.outbound.deny_all_others,
                Opening::Listen => policy.network.inbound.allow_listen,
                Opening::CertificateCheck => policy.network.system_certificate_check,
                Opening::ChildProcesses => policy.runtime_process == Some(true),
            }),
            tools: policy
                .tools
                .iter()
                .map(|t| (t.server.clone(), t.name.clone(), have(&|o| o.in_tool(t))))
                .collect(),
        }
    }

    fn weakened(&self, after: &Policy) -> Vec<WeakenedPosture> {
        let mut out = Vec::new();
        if !after.uses_isolation() {
            return out;
        }
        if after.runtime_process == Some(true) && !self.top_level.contains(&Opening::ChildProcesses)
        {
            out.push(WeakenedPosture::RuntimeProcess);
        }
        for entry in &after.isolation {
            let server = entry.server.as_deref();
            let before = self
                .servers
                .iter()
                .find(|(s, _)| *s == entry.server)
                .map_or(&self.top_level, |(_, openings)| openings);
            for opening in Opening::ALL {
                if !before.contains(&opening) && opening.in_own_block(after, server) {
                    out.push(WeakenedPosture::ServerRuntime(
                        entry.server.clone(),
                        opening,
                    ));
                }
            }
        }
        for (server, name, before) in &self.tools {
            let Some(tool) = find_tool(after, server.as_deref(), name) else {
                continue;
            };
            for opening in Opening::ALL {
                if !before.contains(&opening) && opening.in_tool(tool) {
                    out.push(WeakenedPosture::Tool(server.clone(), name.clone(), opening));
                }
            }
        }
        out
    }
}

fn find_tool<'a>(policy: &'a Policy, server: Option<&str>, name: &str) -> Option<&'a ToolPolicy> {
    policy
        .tools
        .iter()
        .find(|t| t.server.as_deref() == server && t.name == name)
}

impl SecurityPosture {
    pub(in crate::policy::kdl_inherit) fn capture(policy: &Policy) -> Self {
        Self {
            confused_deputy_protection: policy.confused_deputy_protection,
            trajectory: policy.trajectory,
            trajectory_rules: policy.trajectory_rules.clone(),
            logging_level: policy.logging.level.clone(),
            logging_fail_closed: policy.logging.fail_closed,
            sandbox_allow_degraded: policy.sandbox.allow_degraded,
            sandbox_require_lifetime_boundary: policy.sandbox.require_lifetime_boundary,
            secret_overlay: policy.fs.secret_overlay,
            deny_all_others: policy.network.outbound.deny_all_others,
            allow_listen: policy.network.inbound.allow_listen,
            system_certificate_check: policy.network.system_certificate_check,
            environment_restrict: policy.environment.restrict,
            environment_allowed: policy.environment.allowed.clone(),
            isolation: Openings::capture(policy),
        }
    }

    /// The weakenings `after` carries relative to this snapshot.
    /// `"info"` as the before-level means the logging level was never
    /// chosen — there is no posture to weaken (mirroring the pre-decl
    /// include clamp, which let only a non-`info` level move an
    /// `info`-level base).
    pub(in crate::policy::kdl_inherit) fn weakened(&self, after: &Policy) -> Vec<WeakenedPosture> {
        let mut weakened = Vec::new();
        if self.confused_deputy_protection && !after.confused_deputy_protection {
            weakened.push(WeakenedPosture::ConfusedDeputyProtection);
        }
        if self.trajectory && !after.trajectory {
            weakened.push(WeakenedPosture::Trajectory);
        } else if after.trajectory {
            let dropped: Vec<_> = self
                .trajectory_rules
                .iter()
                .filter(|r| !after.trajectory_rules.contains(r))
                .cloned()
                .collect();
            if !dropped.is_empty() {
                weakened.push(WeakenedPosture::TrajectoryRules(dropped));
            }
        }
        if self.logging_level != "info" && after.logging.level != self.logging_level {
            weakened.push(WeakenedPosture::LoggingLevel(self.logging_level.clone()));
        }
        if self.logging_fail_closed && !after.logging.fail_closed {
            weakened.push(WeakenedPosture::LoggingFailClosed);
        }
        if !self.sandbox_allow_degraded && after.sandbox.allow_degraded {
            weakened.push(WeakenedPosture::SandboxAllowDegraded);
        }
        if self.sandbox_require_lifetime_boundary && !after.sandbox.require_lifetime_boundary {
            weakened.push(WeakenedPosture::SandboxRequireLifetimeBoundary);
        }
        if self.secret_overlay && !after.fs.secret_overlay {
            weakened.push(WeakenedPosture::SecretOverlay);
        }
        if self.deny_all_others && !after.network.outbound.deny_all_others {
            weakened.push(WeakenedPosture::OutboundPosture);
        }
        if !self.allow_listen && after.network.inbound.allow_listen {
            weakened.push(WeakenedPosture::InboundListen);
        }
        if !self.system_certificate_check && after.network.system_certificate_check {
            weakened.push(WeakenedPosture::SystemCertificateCheck);
        }
        if self.environment_restrict && !after.environment.restrict {
            weakened.push(WeakenedPosture::EnvironmentRestrict);
        } else if self.environment_restrict
            && after.environment.restrict
            && after
                .environment
                .allowed
                .iter()
                .any(|v| !self.environment_allowed.contains(v))
        {
            // An allow list that gained names is a weakening only while
            // the restriction held on both sides — re-imposing
            // restriction on an unrestricted base is a strengthening.
            weakened.push(WeakenedPosture::EnvironmentAllowed(
                self.environment_allowed.clone(),
            ));
        }
        weakened.extend(self.isolation.weakened(after));
        weakened
    }
}

/// One weakening observed across a single overlay application. The
/// variant carries the state needed to re-validate against the final
/// merged policy — a later declaration may have restored the posture,
/// in which case the warning must not fire.
#[derive(Debug, PartialEq)]
pub(in crate::policy::kdl_inherit) enum WeakenedPosture {
    ConfusedDeputyProtection,
    /// `trajectory` flag turned off (the rules go with it).
    Trajectory,
    /// Trajectory rules dropped while the flag stayed on — the payload
    /// holds the rules lost at that merge.
    TrajectoryRules(Vec<TrajectoryRule>),
    /// `logging level` moved off an explicitly chosen level — the
    /// payload is the previous level.
    LoggingLevel(String),
    LoggingFailClosed,
    SandboxAllowDegraded,
    /// `sandbox require_lifetime_boundary=#true` lifted — launches
    /// may again run with only the best-effort descendant sweep.
    SandboxRequireLifetimeBoundary,
    SecretOverlay,
    /// `deny host="*"` posture opened to `allow host="*"`.
    OutboundPosture,
    /// `inbound allow=#true` granted where none was.
    InboundListen,
    /// `system-certificate-check allow=#true` granted where none was.
    SystemCertificateCheck,
    /// `environment` restriction lifted via `inherit-parent`.
    EnvironmentRestrict,
    /// `environment` allow list widened — the payload is the previous
    /// list, so the message names the variables still gained.
    EnvironmentAllowed(Vec<String>),
    /// The top-level `runtime` (version 4) now lets every worker start
    /// child processes.
    RuntimeProcess,
    /// A server's own `runtime` (version 4) opened up.
    ServerRuntime(Option<String>, Opening),
    /// An inherited tool (version 4) opened up.
    Tool(Option<String>, String, Opening),
}

impl WeakenedPosture {
    /// True when `other` is the same weakening variant — used by
    /// tests to locate a kind regardless of its payload.
    #[cfg(test)]
    pub(in crate::policy::kdl_inherit) fn same_kind(&self, other: &Self) -> bool {
        std::mem::discriminant(self) == std::mem::discriminant(other)
    }

    /// Warning text while the weakening is still in effect on the
    /// final merged policy — `None` once a later declaration restored
    /// the posture.
    pub(in crate::policy::kdl_inherit) fn message(&self, policy: &Policy) -> Option<String> {
        match self {
            Self::ConfusedDeputyProtection => (!policy.confused_deputy_protection)
                .then(|| "disables 'confused_deputy_protection'".to_string()),
            Self::Trajectory => {
                (!policy.trajectory).then(|| "disables 'trajectory' recording".to_string())
            }
            Self::TrajectoryRules(dropped) => {
                let still = dropped
                    .iter()
                    .filter(|r| !policy.trajectory_rules.contains(r))
                    .count();
                (still > 0).then(|| format!("drops {still} inherited 'trajectory' rule(s)"))
            }
            Self::LoggingLevel(from) => (policy.logging.level != *from).then(|| {
                format!(
                    "moves 'logging level' from '{from}' to '{}'",
                    policy.logging.level
                )
            }),
            Self::LoggingFailClosed => {
                (!policy.logging.fail_closed).then(|| "disables 'logging fail_closed'".to_string())
            }
            Self::SandboxAllowDegraded => (policy.sandbox.allow_degraded)
                .then(|| "enables 'sandbox allow_degraded'".to_string()),
            Self::SandboxRequireLifetimeBoundary => (!policy.sandbox.require_lifetime_boundary)
                .then(|| "disables 'sandbox require_lifetime_boundary'".to_string()),
            Self::SecretOverlay => {
                (!policy.fs.secret_overlay).then(|| "disables 'secret-overlay'".to_string())
            }
            Self::OutboundPosture => (!policy.network.outbound.deny_all_others)
                .then(|| "opens the outbound posture to 'allow host=\"*\"'".to_string()),
            Self::InboundListen => (policy.network.inbound.allow_listen)
                .then(|| "grants 'inbound allow=#true' listeners".to_string()),
            Self::SystemCertificateCheck => policy
                .network
                .system_certificate_check
                .then(|| "grants 'system-certificate-check allow=#true'".to_string()),
            Self::EnvironmentRestrict => (!policy.environment.restrict).then(|| {
                "lifts 'defaults.environment' restriction via 'inherit-parent'".to_string()
            }),
            Self::EnvironmentAllowed(before) => {
                let gained: Vec<_> = policy
                    .environment
                    .allowed
                    .iter()
                    .filter(|v| !before.contains(v))
                    .collect();
                (policy.environment.restrict && !gained.is_empty()).then(|| {
                    format!(
                        "widens the 'environment' allow list with {}",
                        gained
                            .iter()
                            .map(|v| format!("'{v}'"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                })
            }
            Self::RuntimeProcess => (policy.runtime_process == Some(true))
                .then(|| format!("lets every worker {}", Opening::ChildProcesses.describe())),
            Self::ServerRuntime(server, opening) => {
                opening.in_own_block(policy, server.as_deref()).then(|| {
                    format!(
                        "lets every worker of server '{}' {}",
                        server.as_deref().unwrap_or("<unnamed>"),
                        opening.describe()
                    )
                })
            }
            Self::Tool(server, name, opening) => find_tool(policy, server.as_deref(), name)
                .is_some_and(|tool| opening.in_tool(tool))
                .then(|| format!("lets tool '{name}' {}", opening.describe())),
        }
    }
}

/// Warnings deferred to the end of the whole load. Each subtree
/// returns its pending entries to the caller rather than emitting them
/// against an intermediate merge state, so every warning is evaluated
/// once — against the policy the load actually produced: a later file
/// that restores the posture or closes the listener grant leaves no
/// stale warning behind.
#[derive(Debug, Default)]
pub(in crate::policy::kdl_inherit) struct PendingWarnings {
    inbound: Vec<PathBuf>,
    weakened: Vec<(PathBuf, WeakenedPosture)>,
}

impl PendingWarnings {
    /// `path` re-declared `defaults.network` without `inbound` while a
    /// listener grant was live — warn at emit if the final policy
    /// still keeps it.
    pub(in crate::policy::kdl_inherit) fn push_inbound(&mut self, path: &Path) {
        if !self.inbound.iter().any(|p| p == path) {
            self.inbound.push(path.to_path_buf());
        }
    }

    /// `path` weakened a fail-secure posture. Each distinct loss is
    /// kept — two merge points in the same file can produce the same
    /// kind with different payloads (the doc merge and a `when` block
    /// each dropping different trajectory rules), and discarding one
    /// would hide a loss the final policy still carries. Only exact
    /// duplicates are dropped here; warnings deduplicate at `emit`,
    /// after every entry has been evaluated.
    pub(in crate::policy::kdl_inherit) fn push_weakened(
        &mut self,
        path: &Path,
        weakened: WeakenedPosture,
    ) {
        if !self
            .weakened
            .iter()
            .any(|(p, w)| p == path && *w == weakened)
        {
            self.weakened.push((path.to_path_buf(), weakened));
        }
    }

    /// A resolved subtree's pending entries join the caller's.
    pub(in crate::policy::kdl_inherit) fn absorb(&mut self, other: Self) {
        for path in other.inbound {
            self.push_inbound(&path);
        }
        for (path, weakened) in other.weakened {
            self.push_weakened(&path, weakened);
        }
    }

    /// The warnings still in effect on the final merged policy —
    /// every retained entry is evaluated first (a restored posture
    /// yields no message), then identical warnings are deduplicated so
    /// a repeated loss reports once without hiding a distinct one.
    /// The load collects them into [`LoadDiagnostics`] so `plan`,
    /// `check` and `policy resolve` carry the same warnings the
    /// enforcing loaders print.
    pub(in crate::policy::kdl_inherit) fn collect(
        &self,
        policy: &Policy,
        out: &mut Vec<LoadWarning>,
    ) {
        let mut seen = HashSet::new();
        if policy.network.inbound.allow_listen {
            for path in &self.inbound {
                if seen.insert((path.clone(), LoadWarningKind::Inbound, String::new())) {
                    out.push(LoadWarning {
                        kind: LoadWarningKind::Inbound,
                        file: path.clone(),
                        line: None,
                        message: format!(
                            "declares '{}.network' without 'inbound' — an \
                             inherited `inbound allow=#true` grant stays in effect; \
                             declare `inbound allow=#false` to refuse listeners",
                            if policy.uses_isolation() {
                                "runtime"
                            } else {
                                "defaults"
                            }
                        ),
                    });
                }
            }
        }
        for (path, weakened) in &self.weakened {
            if let Some(message) = weakened.message(policy)
                && seen.insert((path.clone(), LoadWarningKind::Posture, message.clone()))
            {
                out.push(LoadWarning {
                    kind: LoadWarningKind::Posture,
                    file: path.clone(),
                    line: None,
                    message,
                });
            }
        }
    }

    /// The warning lines still in effect on the final merged policy —
    /// every retained entry is evaluated first (a restored posture
    /// yields no message), then identical lines are deduplicated so a
    /// repeated loss prints once without hiding a distinct one.
    #[cfg(test)]
    pub(in crate::policy::kdl_inherit) fn warning_lines(&self, policy: &Policy) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut lines = Vec::new();
        for (path, weakened) in &self.weakened {
            if let Some(message) = weakened.message(policy) {
                let line = format!("'{}' {message}", path.display());
                if seen.insert(line.clone()) {
                    lines.push(line);
                }
            }
        }
        lines
    }
}

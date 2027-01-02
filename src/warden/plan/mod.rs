//! Enforcement-plan assembly — the `Policy` → leaf-model conversion the
//! module guide assigns to `warden`.
//!
//! The plan is generated from the *same normalized data* the sandbox
//! builders consume: on Linux the grants come out of
//! `prepare_linux_child_sandbox` itself; on macOS from the SBPL emitter;
//! on Windows from the shared grant intents. The plan never recomputes a
//! parallel permission table.
//!
//! The per-OS control lists and spawn observations live in sibling
//! modules (`linux`, `macos`, `windows`, `fallback`); this file keeps the
//! shared controls, the plan assembly, and the report types.

use std::path::Path;

use crate::enforcement::{
    ControlLayer, ControlPhase, ControlState, EgressLayersPlan, EgressRuleReport,
    EnforcementObservation, EnforcementPlan, ObservationBasis, PlannedControl, ToolDisposition,
};
use crate::error::WardenError;
use crate::execution::WindowsNativeMechanism;
use crate::policy::Policy;

use super::SpawnOptions;
use super::child::RunningChild;

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
mod fallback;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(test)]
mod tests;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
pub(super) use linux::{
    egress_layers_namespaced_plan, egress_layers_supervised_plan, os_controls,
    os_controls_namespaced, os_controls_supervised, os_egress_layer_status, os_limitations,
    os_limitations_namespaced, os_limitations_supervised, os_plan_grants,
    os_plan_grants_namespaced, os_spawn_observations, os_spawn_observations_namespaced,
};
#[cfg(target_os = "macos")]
pub(super) use macos::{
    macos_prepare_observation, os_controls, os_egress_layer_status, os_limitations, os_plan_grants,
    os_spawn_observations,
};
#[cfg(target_os = "windows")]
pub(super) use windows::{
    os_controls, os_egress_layer_status, os_limitations, os_plan_grants,
    unrecorded_grants_limitation, windows_spawn_outcome,
};
// No non-test caller on Windows — the spawn path consumes
// `windows_spawn_outcome`; the unit tests exercise the per-control
// mapping directly.
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub(super) use fallback::{
    os_controls, os_egress_layer_status, os_limitations, os_plan_grants, os_spawn_observations,
};
#[cfg(all(target_os = "windows", test))]
pub(super) use windows::os_spawn_observations;
/// Plan plus the apply observations recorded while spawning one child.
pub struct WardenReport {
    /// The plan the spawn was built from.
    pub plan: EnforcementPlan,
    /// What applying it observably did at spawn time.
    pub observations: Vec<EnforcementObservation>,
}

/// Result of a spawn attempt. `report` is present on success *and*
/// failure so a refused/failed launch stays describable.
pub struct SpawnAttempt {
    pub report: WardenReport,
    pub outcome: Result<RunningChild, WardenError>,
}

impl SpawnAttempt {
    pub(super) fn ok(report: WardenReport, child: RunningChild) -> Self {
        Self {
            report,
            outcome: Ok(child),
        }
    }

    pub(super) fn err(report: WardenReport, source: WardenError) -> Self {
        Self {
            report,
            outcome: Err(source),
        }
    }
}

// ---------------------------------------------------------------------------
// Small constructors
// ---------------------------------------------------------------------------

fn control(
    id: &'static str,
    layer: ControlLayer,
    mechanism: &'static str,
    state: ControlState,
    reason: Option<String>,
) -> PlannedControl {
    PlannedControl {
        id,
        layer,
        mechanism,
        state,
        reason,
    }
}

fn planned(id: &'static str, layer: ControlLayer, mechanism: &'static str) -> PlannedControl {
    control(id, layer, mechanism, ControlState::Planned, None)
}

fn observation(
    control: &'static str,
    state: ControlState,
    basis: ObservationBasis,
    phase: ControlPhase,
    reason: Option<String>,
) -> EnforcementObservation {
    EnforcementObservation {
        control,
        state,
        basis,
        phase,
        restriction: None,
        reason,
    }
}

/// Mark every still-planned OS control `Failed` — used when the sandbox
/// could not be constructed or its pipeline did not run to a spawned
/// child, so the controls cannot be effective for this launch. `stage`
/// names the failed step ("rule build failed", "sandbox pipeline
/// failed", ...).
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(super) fn fail_os_controls(controls: &mut [PlannedControl], stage: &str, err: &WardenError) {
    for c in controls.iter_mut() {
        if c.layer == ControlLayer::Os && c.state == ControlState::Planned {
            c.state = ControlState::Failed;
            c.reason = Some(format!("{stage}: {err}"));
        }
    }
}

/// Sandbox-skip mode: every OS control that could have applied becomes
/// `Skipped` with the caller's reason; `NotApplied`/`NotApplicable`
/// entries keep their build-time state (they would not apply anyway).
/// Build-time `Failed` entries downgrade too — the state that gate
/// would report (e.g. a missing execve allowance) only exists because
/// the OS pipeline runs, and a skipped launch never reaches it.
fn mark_skipped(controls: &mut [PlannedControl], reason: &str) {
    for c in controls.iter_mut() {
        if c.layer == ControlLayer::Os
            && matches!(c.state, ControlState::Planned | ControlState::Failed)
        {
            c.state = ControlState::Skipped;
            c.reason = Some(format!("OS sandbox skipped ({reason})"));
        }
    }
}

// ---------------------------------------------------------------------------
// Shared controls (launch contract + RPC layer)
// ---------------------------------------------------------------------------

/// Launch-contract and RPC-layer controls — identical on every OS.
///
/// `launch.*` entries are neither kernel nor RPC enforcement: environment
/// restriction is part of the spawn contract, identity verification ran
/// before spawn. `rpc.*` entries are enforced by the Auditor while
/// forwarding MCP traffic — never kernel-level per-tool isolation.
///
/// `private_tmpdir` is true only when the spawn path itself overrides
/// TMPDIR with a private sandbox directory (the sandboxed macOS path);
/// explicit `opts.tmpdir` overrides are handled separately.
///
/// `psec_env` is true when the child will run under a PSEC security
/// environment: its environment is mechanism-managed — no parent
/// variable propagates and no `SpawnOptions` block reaches
/// `lpEnvironment`. `environment.allowed` names and a `tmpdir`
/// override are undeliverable there — the launch refuses — so the
/// control reads `NotApplied`; a bare restriction is satisfied by
/// construction and stays `Planned`.
pub(super) fn shared_controls(
    policy: &Policy,
    opts: &SpawnOptions,
    dry_run: bool,
    private_tmpdir: bool,
    psec_env: bool,
) -> Vec<PlannedControl> {
    let mut v = Vec::new();

    v.push(if policy.hash_entries.is_empty() {
        control(
            "launch.identity",
            ControlLayer::Launch,
            "hash verify + bind + reverify",
            ControlState::Skipped,
            Some("no hash entries in policy".to_string()),
        )
    } else {
        control(
            "launch.identity",
            ControlLayer::Launch,
            "hash verify + bind + reverify",
            ControlState::Planned,
            None,
        )
    });

    // Only the sandboxed macOS path overrides TMPDIR with a private
    // sandbox directory; an unsandboxed macOS spawn keeps the parent's.
    let tmpdir_overridden = opts.tmpdir.is_some() || private_tmpdir;
    let (env_state, env_reason) = if psec_env {
        if !opts.allowed_names.is_empty() || opts.tmpdir.is_some() {
            (
                ControlState::NotApplied,
                "a PSEC child's environment is mechanism-managed — named \
                 variables and a TMPDIR override cannot be delivered; the \
                 launch refuses rather than silently dropping them"
                    .to_string(),
            )
        } else if opts.restrict_environment {
            (
                ControlState::Planned,
                "the child receives a mechanism-managed environment — no \
                 parent variable propagates, so the restriction holds by \
                 construction"
                    .to_string(),
            )
        } else {
            (
                ControlState::NotApplicable,
                "a PSEC child's environment is mechanism-managed — the \
                 parent's is not inherited (the measured contract, not a \
                 choice this launch made)"
                    .to_string(),
            )
        }
    } else {
        match (opts.restrict_environment, tmpdir_overridden) {
            (false, false) => (
                ControlState::NotApplicable,
                "the child inherits the parent environment unchanged — an explicit \
                 `environment { inherit-parent #true }` opt-in (ambient inheritance is a \
                 security downgrade: launcher variables, including secrets, reach the \
                 workload)"
                    .to_string(),
            ),
            (true, tmp_overridden) => {
                // The allowlist diagnosis is a snapshot of *this* process's
                // parent environment: `plan` and `run` can be different
                // processes, so the actual launch state is what the
                // `launch.env` observation reports — this reason describes
                // the plan-time snapshot. Names only, never values.
                let contract = super::env::env_contract_report(opts)
                    .map(|c| format!(" + {} allowlisted name(s): {}", c.consulted(), c.describe()));
                (
                    ControlState::Planned,
                    match (contract, tmp_overridden) {
                        (Some(c), true) => {
                            format!("restricted to the base set{c}; TMPDIR overridden")
                        }
                        (Some(c), false) => format!("restricted to the base set{c}"),
                        (None, true) => "restricted to the base set; TMPDIR overridden".to_string(),
                        (None, false) => "restricted to the base set".to_string(),
                    },
                )
            }
            (false, true) => (
                ControlState::Planned,
                "TMPDIR override only; the parent environment is otherwise inherited".to_string(),
            ),
        }
    };
    v.push(control(
        "launch.env",
        ControlLayer::Launch,
        "spawn env",
        env_state,
        Some(env_reason),
    ));

    let dry = dry_run.then(|| {
        "dry-run: observable tools/call denials are forwarded and logged; other violations stay blocked".to_string()
    });
    v.push(control(
        "rpc.tools",
        ControlLayer::Rpc,
        "auditor",
        ControlState::Planned,
        dry.clone(),
    ));
    v.push(control(
        "rpc.tools_list",
        ControlLayer::Rpc,
        "auditor",
        ControlState::Planned,
        dry.clone(),
    ));
    v.push(if policy.fs.secret_overlay {
        control(
            "rpc.secret_overlay",
            ControlLayer::Rpc,
            "auditor",
            ControlState::Planned,
            dry.clone(),
        )
    } else {
        control(
            "rpc.secret_overlay",
            ControlLayer::Rpc,
            "auditor",
            ControlState::Skipped,
            Some("fs secret-overlay is off in the policy".to_string()),
        )
    });
    v.push(if policy.trajectory {
        control(
            "rpc.trajectory",
            ControlLayer::Rpc,
            "auditor",
            ControlState::Planned,
            dry.clone(),
        )
    } else {
        control(
            "rpc.trajectory",
            ControlLayer::Rpc,
            "auditor",
            ControlState::Skipped,
            Some("trajectory rules not enabled (opt-in)".to_string()),
        )
    });
    v.push(if policy.confused_deputy_protection {
        control(
            "rpc.confused_deputy",
            ControlLayer::Rpc,
            "auditor",
            ControlState::Planned,
            dry,
        )
    } else {
        control(
            "rpc.confused_deputy",
            ControlLayer::Rpc,
            "auditor",
            ControlState::Skipped,
            Some("confused-deputy protection not enabled (opt-in)".to_string()),
        )
    });
    v
}

/// Declared tools with their RPC-layer dispositions — denied tools stay
/// listed so the report shows they were denied, not absent.
pub(super) fn tools_table(policy: &Policy) -> Vec<ToolDisposition> {
    policy
        .tools
        .iter()
        .map(|t| ToolDisposition {
            name: t.name.clone(),
            server: t.server.clone(),
            allowed: t.allowed,
            side_effect: t.side_effect.clone(),
            opaque: t.opaque_fields.iter().map(|f| f.source.clone()).collect(),
        })
        .collect()
}

/// Scope notes every plan carries. These are the load-bearing honest
/// statements: grants are process-wide, ambient permissions are not
/// enumerated, and a deny never surfaces as an access grant.
pub(super) fn base_limitations(policy: &Policy) -> Vec<String> {
    let mut v = vec![
        "OS grants are process-wide: a path granted for one tool is reachable by \
         every tool at kernel level; per-tool restrictions are enforced at the \
         RPC layer only."
            .to_string(),
        "The grant table lists permissions this launch's rules add; ambient \
         access outside the sandbox model (kernel-internal defaults, other \
         mechanism grants) is not enumerated."
            .to_string(),
        "Policy deny rules are enforced by the absence of an OS grant plus \
         RPC-layer argument checks; where a mechanism encodes a deny \
         explicitly (PSEC fs_deny) it appears as a `*_deny` rule record, \
         never as an access grant."
            .to_string(),
    ];
    #[cfg(target_os = "linux")]
    v.push("Pinned Linux launches require confirmed descendant teardown, including dry-run and sandbox-skip launches.".into());
    v.extend(opaque_limitation(policy));
    v
}

fn opaque_limitation(policy: &Policy) -> Option<String> {
    let mut tools = policy.tools.iter();
    tools
        .any(|t| t.allowed && !t.opaque_fields.is_empty())
        // The declared fields forward even strings that *look*
        // selector-plausible — the operator must see that the
        // unrecognized-argument refusal is waived for exactly those
        // members, and that the other classification gates still run.
        .then(|| {
            "arguments { opaque } declarations: the named argument members forward \
             free-form strings for that tool — the unrecognized-argument refusal is \
             waived for them, while secret-path and resource-shape rules still \
             evaluate their values."
                .to_string()
        })
}

/// Complete a plan the Warden built from the permissions of one worker:
/// those name no tools, `rules` does.
pub(crate) fn add_tools(plan: &mut EnforcementPlan, rules: &Policy) {
    if rules.uses_isolation() {
        plan.tools = tools_table(rules);
        plan.limitations.extend(opaque_limitation(rules));
    }
}

/// The `launch.env` observation: the env contract is applied as part of
/// the spawn call, so a successful spawn verifies it. `applied` is false
/// when no restriction/override exists — the control stays
/// `NotApplicable` in the plan and carries no observation.
///
/// `contract` is the allowlist diagnosis the reason reports — `Some`
/// only when the restriction consulted a list. `run` passes the
/// snapshot its `warn_env_allowlist_gaps` captured (bound onto the
/// warden via `set_env_contract`), so the observation, the stderr
/// warnings, and the `server.connected` details describe one parent-
/// environment read; spawn callers without a captured snapshot
/// re-read it through `env_contract_report`. Names only; values never
/// enter the report.
pub(super) fn env_observation(
    contract: Option<&super::env::EnvContractReport>,
    applied: bool,
    spawn_err: Option<String>,
) -> Option<EnforcementObservation> {
    if !applied {
        return None;
    }
    let failed = spawn_err.is_some();
    let contract_reason = contract.map(|c| {
        format!(
            "env contract: {} allowlisted name(s): {}",
            c.consulted(),
            c.describe()
        )
    });
    let reason = match (spawn_err, contract_reason) {
        (Some(e), Some(c)) => Some(format!("spawn failed: {e}; {c}")),
        (Some(e), None) => Some(format!("spawn failed: {e}")),
        (None, c) => c,
    };
    Some(observation(
        "launch.env",
        if failed {
            ControlState::Unknown
        } else {
            ControlState::Verified
        },
        ObservationBasis::SpawnResult,
        ControlPhase::Spawn,
        reason,
    ))
}
// ---------------------------------------------------------------------------
// Assembly
// ---------------------------------------------------------------------------

/// Assemble the full plan for a spawn under `opts`. `sandbox_skip` marks
/// the OS controls `Skipped` and produces no grants — the plan describes
/// what this launch *did*, and a skipped sandbox granted nothing.
pub(super) fn build_plan(
    policy: &Policy,
    program: Option<&Path>,
    command: &str,
    opts: &SpawnOptions,
    sandbox_skip: Option<&'static str>,
    dry_run: bool,
    mechanism: WindowsNativeMechanism,
) -> EnforcementPlan {
    // Only a sandboxed macOS spawn creates a private TMPDIR; a skipped
    // sandbox keeps the parent's TMPDIR.
    let private_tmpdir = cfg!(target_os = "macos") && sandbox_skip.is_none();
    let psec_env = cfg!(target_os = "windows") && mechanism == WindowsNativeMechanism::Psec;
    let mut controls = shared_controls(policy, opts, dry_run, private_tmpdir, psec_env);
    let tools = tools_table(policy);
    let mut limitations = base_limitations(policy);
    if policy.environment.inherit_parent {
        limitations.push(
            "Ambient environment inheritance is enabled (`environment { inherit-parent \
             #true }`): the child receives every launcher variable — secrets in the \
             launcher's environment reach the workload."
                .to_string(),
        );
    }
    if policy.sandbox.require_lifetime_boundary {
        limitations.push(
            "sandbox.require_lifetime_boundary (default on): supervised launches \
             refuse unless a kernel-enforced descendant-lifetime boundary is \
             established — on Linux a private cgroup v2, the namespaced launch \
             route, or the verified PID namespace of a guest that runs one server; on \
             Windows the mandatory job object; \
             platforms with no such mechanism refuse. `=#false` is the explicit \
             waiver, and unsandboxed launches (dry-run/skip) are outside the \
             flag's scope."
                .to_string(),
        );
    }
    let grants;
    match sandbox_skip {
        Some(reason) => {
            let mut os = os_controls(policy, mechanism);
            mark_skipped(&mut os, reason);
            controls.extend(os);
            grants = Vec::new();
        }
        None => {
            let mut os = os_controls(policy, mechanism);
            grants = os_plan_grants(policy, program, command, opts, &mut os, mechanism);
            controls.extend(os);
            os_limitations(policy, &mut limitations, mechanism);
        }
    }
    EnforcementPlan {
        controls,
        grants,
        tools,
        limitations,
        // A skipped sandbox applied no OS mechanism — both layers stay
        // RPC-only and the note names the skip reason, mirroring the
        // Skipped control states above.
        egress_layers: Some(match sandbox_skip {
            Some(reason) => egress_layers_skipped_plan(policy, reason),
            None => egress_layers_plan(policy, mechanism),
        }),
        mechanism: None,
    }
}

/// [`build_plan`] for a process whose destinations a supervisor limits.
#[cfg(target_os = "linux")]
pub(super) fn build_plan_supervised(
    policy: &Policy,
    opts: &SpawnOptions,
    dry_run: bool,
    guest_entrypoint: bool,
) -> EnforcementPlan {
    let mut controls = shared_controls(policy, opts, dry_run, false, false);
    let mut os = os_controls_supervised(policy);
    let discovery = opts.discovery_grants.as_ref();
    let grants = match super::linux_spawn::prepare_linux_child_sandbox_for_launch(
        policy,
        guest_entrypoint,
        discovery,
        true,
    ) {
        Ok(bits) => bits.grants,
        Err(e) => {
            fail_os_controls(&mut os, "rule build failed", &e);
            Vec::new()
        }
    };
    controls.extend(os);
    let mut limitations = base_limitations(policy);
    os_limitations(
        policy,
        &mut limitations,
        WindowsNativeMechanism::AppContainer,
    );
    os_limitations_supervised(&mut limitations);
    EnforcementPlan {
        controls,
        grants,
        tools: tools_table(policy),
        limitations,
        egress_layers: Some(egress_layers_supervised_plan(policy)),
        mechanism: None,
    }
}

/// PR-16 — the namespaced-route counterpart of [`build_plan`]: same
/// shared controls and grant-from-real-rules contract, with the
/// namespaced OS controls, egress-layer table, and limitations. The
/// `mechanism` member carries the selection record so `plan`'s output
/// names what the launch is bound to — including a refused selection
/// (the plan then describes the attempted route).
#[cfg(target_os = "linux")]
pub(super) fn build_plan_namespaced(
    policy: &Policy,
    opts: &SpawnOptions,
    sandbox_skip: Option<&'static str>,
    dry_run: bool,
    mechanism: Option<crate::execution::MechanismSelection>,
) -> EnforcementPlan {
    let mut controls = shared_controls(policy, opts, dry_run, false, false);
    let tools = tools_table(policy);
    let mut limitations = base_limitations(policy);
    if policy.environment.inherit_parent {
        limitations.push(
            "Ambient environment inheritance is enabled (`environment { inherit-parent \
             #true }`): the child receives every launcher variable — secrets in the \
             launcher's environment reach the workload."
                .to_string(),
        );
    }
    if policy.sandbox.require_lifetime_boundary {
        limitations.push(
            "sandbox.require_lifetime_boundary (default on): satisfied here — \
             the namespaced launch's own PID namespace is the boundary: \
             ns-init's death kills every member, so detached descendants \
             cannot outlive the session"
                .to_string(),
        );
    }
    // The gate task exists only when the selection resolved a DNS
    // upstream — the plan must not promise an interception point that
    // will never exist.
    let dns_gate = mechanism.as_ref().is_some_and(|m| m.dns_upstream.is_some());
    let grants;
    match sandbox_skip {
        Some(reason) => {
            let mut os = os_controls_namespaced(policy, dns_gate);
            mark_skipped(&mut os, reason);
            controls.extend(os);
            grants = Vec::new();
        }
        None => {
            let mut os = os_controls_namespaced(policy, dns_gate);
            grants = os_plan_grants_namespaced(policy, &mut os);
            controls.extend(os);
            os_limitations_namespaced(policy, &mut limitations);
        }
    }
    EnforcementPlan {
        controls,
        grants,
        tools,
        limitations,
        egress_layers: Some(match sandbox_skip {
            Some(reason) => egress_layers_skipped_plan(policy, reason),
            None => egress_layers_namespaced_plan(policy),
        }),
        mechanism,
    }
}

/// The host-rule (name layer) / cidr-rule (IP layer) correspondence
/// table: every declared outbound rule once, marked with the egress
/// layer(s) it is evaluated at, plus the per-layer disposition for the
/// selected mechanism — where a layer that reaches no OS mechanism says
/// so instead of implying coverage.
pub(super) fn egress_layers_plan(
    policy: &Policy,
    mechanism: WindowsNativeMechanism,
) -> EgressLayersPlan {
    let (name, ip) = os_egress_layer_status(policy, mechanism);
    EgressLayersPlan {
        default_action: if policy.network.outbound.deny_all_others {
            "deny_all"
        } else {
            "allow_all"
        },
        rules: egress_rule_table(policy),
        layers: vec![name, ip],
    }
}

/// The correspondence-table rows — one per declared outbound rule.
///
/// A `host=` entry is a name-layer rule; when the value is a literal IP
/// it needs no resolution, so it also stands as a static IP-layer rule
/// (`/32` / `/128`) — matching `ip_layer_allows`/`ip_layer_denies` on
/// the policy. A `cidr=` entry is an IP-layer rule.
pub(crate) fn egress_rule_table(policy: &Policy) -> Vec<EgressRuleReport> {
    let out = &policy.network.outbound;
    out.egress_rules()
        .iter()
        .map(|r| {
            let (kind, dest) = match &r.dest {
                crate::policy::EgressDest::Host(h) => ("host", h.as_str()),
                crate::policy::EgressDest::Cidr(c) => ("cidr", c.as_str()),
                // A `unix=` opt-in binds a socket path — the Landlock
                // `unix_connect` layer owns it; neither the name nor
                // the IP layer reads it.
                crate::policy::EgressDest::Unix(u) => ("unix", u.as_str()),
            };
            EgressRuleReport {
                effect: if r.allow { "allow" } else { "deny" },
                kind,
                rule: dest.to_string(),
                // Every `host=` rule is consulted when a name arrives
                // (a `*`/bare-port rule covers any name and scopes its
                // grant); at the IP layer a `cidr=` rule, a `*`
                // destination, or an IP literal is evaluated.
                name_layer: kind == "host",
                ip_layer: kind == "cidr"
                    || (kind == "host"
                        && (dest == "*" || crate::policy::host::host_is_ip_literal(dest))),
                proto: (r.allow && kind != "unix").then(|| r.proto.as_str()),
                port: if kind == "unix" { None } else { r.port },
            }
        })
        .collect()
}

/// Sandbox-skip variant of the table: the rules are still enumerated,
/// but no OS mechanism applied on either layer — the note carries the
/// skip reason instead of a mechanism disposition.
fn egress_layers_skipped_plan(policy: &Policy, reason: &'static str) -> EgressLayersPlan {
    let layer = |layer: &'static str| crate::enforcement::EgressLayerStatus {
        layer,
        rpc: "auditor",
        os: None,
        note: Some(format!(
            "OS sandbox skipped ({reason}) — no {layer}-layer destination \
             mechanism applied; rules remain RPC-layer checks"
        )),
    };
    EgressLayersPlan {
        default_action: if policy.network.outbound.deny_all_others {
            "deny_all"
        } else {
            "allow_all"
        },
        rules: egress_rule_table(policy),
        layers: vec![layer("name"), layer("ip")],
    }
}

/// `plan --image` / the host-side container report: the guest runs its
/// own warden (`mcp-secure-runner`), so neither layer's OS mechanism is
/// enumerable here — the disposition names the guest report instead of
/// claiming a mechanism this plan does not apply.
pub(crate) fn egress_layers_guest_plan(policy: &Policy) -> EgressLayersPlan {
    let layer = |layer: &'static str| crate::enforcement::EgressLayerStatus {
        layer,
        rpc: "auditor",
        os: None,
        note: Some(
            "evaluated inside the guest by mcp-secure-runner — the guest OS \
             mechanism is recorded by the guest's own report"
                .to_string(),
        ),
    };
    EgressLayersPlan {
        default_action: if policy.network.outbound.deny_all_others {
            "deny_all"
        } else {
            "allow_all"
        },
        rules: egress_rule_table(policy),
        layers: vec![layer("name"), layer("ip")],
    }
}

//! macOS controls and spawn observations — `sandbox-exec` exposes no
//! kernel-acceptance query, so the per-domain controls stay `Unknown`
//! while the launch control records the facts the mechanism produces.

use std::path::Path;

use crate::enforcement::{
    ControlLayer, ControlPhase, ControlState, EgressLayerStatus, EnforcementObservation,
    ObservationBasis, PlannedControl, ProcessGrant,
};
use crate::error::WardenError;
use crate::execution::WindowsNativeMechanism;
use crate::policy::Policy;

use super::super::SpawnOptions;
use super::super::macos_sandbox::SpawnLiveness;
use super::{control, fail_os_controls, observation, planned};

pub(crate) fn os_controls(
    policy: &Policy,
    _mechanism: WindowsNativeMechanism,
) -> Vec<PlannedControl> {
    vec![
        control(
            "os.sandbox",
            ControlLayer::Os,
            "sandbox-exec",
            ControlState::Planned,
            Some(
                "sandbox-exec launch of the generated SBPL profile; kernel \
                 acceptance of the rules is reported per domain"
                    .to_string(),
            ),
        ),
        planned("os.fs", ControlLayer::Os, "sbpl"),
        planned("os.net.outbound", ControlLayer::Os, "sbpl"),
        if !policy.network.inbound.allow_listen {
            control(
                "os.net.inbound",
                ControlLayer::Os,
                "sbpl",
                ControlState::NotApplicable,
                Some("no inbound listen requested".to_string()),
            )
        } else if policy.network.outbound.deny_all_others {
            control(
                "os.net.inbound",
                ControlLayer::Os,
                "sbpl",
                ControlState::NotApplied,
                Some("network-bind is not granted while outbound deny-all is set".to_string()),
            )
        } else {
            planned("os.net.inbound", ControlLayer::Os, "sbpl")
        },
        control(
            "os.process",
            ControlLayer::Os,
            "sbpl",
            ControlState::Planned,
            Some(
                if policy.denies_child_processes() {
                    "fixed baseline (exec/signal/sysctl/mach services); fork is not allowed"
                } else {
                    "fixed baseline (fork/exec/signal/sysctl/mach services)"
                }
                .to_string(),
            ),
        ),
        control(
            "os.syscalls",
            ControlLayer::Os,
            "seccomp",
            ControlState::NotApplicable,
            Some("no syscall allowlist mechanism on macOS".to_string()),
        ),
    ]
}

/// Build-phase observation for `os.sandbox`: the SBPL profile text and
/// the private TMPDIR were produced — that is all it verifies. Kernel
/// acceptance is a spawn-time question `sandbox-exec` cannot answer.
pub(crate) fn macos_prepare_observation(
    failure: Option<(&'static str, &WardenError)>,
) -> EnforcementObservation {
    match failure {
        None => observation(
            "os.sandbox",
            ControlState::Verified,
            ObservationBasis::VerificationRun,
            ControlPhase::Build,
            Some(
                "SBPL profile generated and private TMPDIR created; the \
                 profile contents are listed as plan grants"
                    .to_string(),
            ),
        ),
        Some((stage, e)) => observation(
            "os.sandbox",
            ControlState::Failed,
            ObservationBasis::VerificationRun,
            ControlPhase::Build,
            Some(format!("{stage}: {e}")),
        ),
    }
}

/// `sandbox-exec` does not expose whether the kernel accepted the
/// profile, so the per-domain SBPL controls stay `Unknown` after a
/// successful spawn. What *is* observable is the launcher itself: a
/// spawn error (a missing `sandbox-exec`), or an exit inside the
/// initial-exit window — a rejected profile or an un-exec'able workload
/// surfaces that way, but so does any workload that simply finishes
/// quickly. The exit status is recorded on `os.sandbox` as the child's
/// termination state; an early exit alone is not evidence the mechanism
/// failed, so the control stays `Unknown`. The domain controls never
/// upgrade on inference: an early exit says the process died, not
/// which side of profile acceptance it died on.
pub(crate) fn os_spawn_observations(
    controls: &[PlannedControl],
    spawn_err: Option<&std::io::Error>,
    liveness: Option<&SpawnLiveness>,
) -> Vec<EnforcementObservation> {
    controls
        .iter()
        .filter(|c| c.layer == ControlLayer::Os && c.state == ControlState::Planned)
        .map(|c| {
            if c.id == "os.sandbox" {
                return sandbox_exec_observation(spawn_err, liveness);
            }
            match (spawn_err, liveness) {
                (Some(e), _) => observation(
                    c.id,
                    ControlState::Failed,
                    ObservationBasis::SpawnResult,
                    ControlPhase::Spawn,
                    Some(format!(
                        "sandbox-exec could not be started: {e}; no profile was applied"
                    )),
                ),
                (None, Some(SpawnLiveness::Exited(status))) => observation(
                    c.id,
                    ControlState::Unknown,
                    ObservationBasis::SpawnResult,
                    ControlPhase::Spawn,
                    Some(format!(
                        "the process exited ({status}) inside the initial-exit \
                         window; whether the kernel had accepted the profile \
                         cannot be determined"
                    )),
                ),
                (None, Some(SpawnLiveness::Running)) => observation(
                    c.id,
                    ControlState::Unknown,
                    ObservationBasis::SpawnResult,
                    ControlPhase::Spawn,
                    Some(
                        "sandbox-exec spawned and the process kept running; \
                         in-kernel profile acceptance is not observable"
                            .to_string(),
                    ),
                ),
                (None, Some(SpawnLiveness::PollFailed)) | (None, None) => observation(
                    c.id,
                    ControlState::Unknown,
                    ObservationBasis::SpawnResult,
                    ControlPhase::Spawn,
                    Some(
                        "sandbox-exec spawned; the liveness probe failed and \
                         in-kernel profile acceptance is not observable"
                            .to_string(),
                    ),
                ),
            }
        })
        .collect()
}

/// The `os.sandbox` spawn observation: whether the `sandbox-exec` launch
/// produced a process that survived the initial-exit window. `Verified`
/// states only that fact — per-rule kernel acceptance stays on the
/// domain controls above. An exit inside the window is recorded as the
/// child's termination state but stays `Unknown`: a short-lived workload
/// ends the same way a rejected profile does, so the exit alone does not
/// establish that sandbox application failed.
fn sandbox_exec_observation(
    spawn_err: Option<&std::io::Error>,
    liveness: Option<&SpawnLiveness>,
) -> EnforcementObservation {
    match (spawn_err, liveness) {
        (Some(e), _) => observation(
            "os.sandbox",
            ControlState::Failed,
            ObservationBasis::SpawnResult,
            ControlPhase::Spawn,
            Some(format!("sandbox-exec could not be started: {e}")),
        ),
        (None, Some(SpawnLiveness::Exited(status))) => observation(
            "os.sandbox",
            ControlState::Unknown,
            ObservationBasis::SpawnResult,
            ControlPhase::Spawn,
            Some(format!(
                "the process exited ({status}) inside the initial-exit window; \
                 whether the kernel had accepted the profile cannot be determined"
            )),
        ),
        (None, Some(SpawnLiveness::Running)) => observation(
            "os.sandbox",
            ControlState::Verified,
            ObservationBasis::SpawnResult,
            ControlPhase::Spawn,
            Some(
                "sandbox-exec spawned and the process stayed running through \
                 the initial-exit window"
                    .to_string(),
            ),
        ),
        (None, Some(SpawnLiveness::PollFailed)) | (None, None) => observation(
            "os.sandbox",
            ControlState::Unknown,
            ObservationBasis::SpawnResult,
            ControlPhase::Spawn,
            Some("post-spawn liveness could not be established".to_string()),
        ),
    }
}

pub(crate) fn os_plan_grants(
    policy: &Policy,
    _program: Option<&Path>,
    _command: &str,
    opts: &SpawnOptions,
    controls: &mut [PlannedControl],
    _mechanism: WindowsNativeMechanism,
) -> Vec<ProcessGrant> {
    use super::super::macos_sandbox::{EgressProfile, planned_tmpdir, sbpl_profile_for_spawn};
    match sbpl_profile_for_spawn(
        policy,
        &planned_tmpdir(opts).to_string_lossy(),
        EgressProfile::planned(policy),
        &opts.exec_map_dirs,
        &opts.server_code,
        None,
    ) {
        Ok((_text, grants)) => grants,
        Err(e) => {
            fail_os_controls(controls, "profile build failed", &e);
            Vec::new()
        }
    }
}

/// What a process behind the CONNECT proxy cannot do, whatever its policy
/// allows.
const CONNECT_PROXY_LIMITS: &str = "the allowed destinations are reached through a proxy of \
     this process, named in HTTPS_PROXY and ALL_PROXY: the connections of a program \
     that does not use these variables can be taken to it by a library that mcp-writ loads \
     into it. What uses neither, as in a program of macOS itself that ignores the \
     variables, and UDP do not get out. Host names are not \
     resolved inside the sandbox. Loopback, link-local and multicast addresses are refused, \
     except for the ports of this machine that the policy names. A private address is refused \
     unless a rule names it or its range; a host name or '*' does not, and beside an \
     'allow host=\"*\"' for every port no rule does.";

pub(crate) fn os_limitations(
    policy: &Policy,
    out: &mut Vec<String>,
    _mechanism: WindowsNativeMechanism,
) {
    out.push(
        "sandbox-exec does not expose whether the kernel accepted the SBPL \
         profile; the report records profile generation, the spawn result, \
         and a bounded initial-exit check — the per-domain OS controls stay \
         unobserved."
            .to_string(),
    );
    let proxied =
        crate::policy::isolation::network::proxied(policy, crate::execution::TargetOs::MacOs);
    if policy.uses_isolation() {
        out.push(super::super::macos_sandbox::EXECUTE_NOT_SEPARATE.to_string());
        if proxied {
            out.push(CONNECT_PROXY_LIMITS.to_string());
        }
    }
    let certificates = super::super::macos_sandbox::certificate_check_limit(policy, proxied);
    out.extend(certificates.map(str::to_string));
}

/// Per-layer egress disposition under sandbox-exec — the strings live
/// in the `macos-sbpl` and `macos-connect-proxy` rows of [`crate::enforcement::capability`].
pub(crate) fn os_egress_layer_status(
    policy: &Policy,
    _mechanism: WindowsNativeMechanism,
) -> (EgressLayerStatus, EgressLayerStatus) {
    use crate::enforcement::capability::{MACOS_CONNECT_PROXY, MACOS_SBPL};
    if crate::policy::isolation::network::proxied(policy, crate::execution::TargetOs::MacOs) {
        MACOS_CONNECT_PROXY.egress_status()
    } else {
        MACOS_SBPL.egress_status()
    }
}

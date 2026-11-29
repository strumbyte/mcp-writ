//! Launch observation builders shared by the pipeline stages.

use crate::enforcement::{
    CodeIdentity, ControlPhase, ControlState, EnforcementObservation, ObservationBasis, PinCheck,
};

/// `launch.identity` observation: hash verification, workload binding, and
/// the pre-spawn reverify all ran to completion — a failed verification
/// never reaches this point (it aborts the launch earlier). The reason
/// keeps binding distinct from content-only verification: only pins that
/// earned the `bind_path` check bind the process, and re-verification
/// narrows the hash-to-exec window without closing it.
pub(super) fn identity_observation(identity: &CodeIdentity) -> EnforcementObservation {
    let total = identity.pins.len();
    // A pin binds the process only when its bind-path check actually
    // passed — role alone overstates it (`binary-hash` whose target is
    // not the resolved exe verifies content but binds nothing).
    let binding = identity
        .pins
        .iter()
        .filter(|p| p.checks.contains(&PinCheck::BindPath))
        .count();
    let content_only = total - binding;
    let reason = if content_only == 0 {
        format!(
            "{total} hash entries verified and bound to the launch; \
             re-verified immediately before spawn (the hash-to-exec window \
             narrows but is not closed)"
        )
    } else {
        let rest = if content_only == 1 {
            "1 entry verifies content only and does not bind the process".to_string()
        } else {
            format!("{content_only} entries verify content only and do not bind the process")
        };
        format!(
            "{binding} of {total} hash entries bind the launched process and \
             were re-verified before spawn; {rest}"
        )
    };
    EnforcementObservation {
        control: "launch.identity",
        state: ControlState::Verified,
        basis: ObservationBasis::VerificationRun,
        phase: ControlPhase::Build,
        restriction: None,
        reason: Some(reason),
    }
}

/// `launch.identity` observation for a verification that ran and failed:
/// the check did execute (`VerificationRun`), its outcome is `Failed`,
/// and `reason` carries the refused detail.
pub(super) fn identity_observation_failed(detail: &str) -> EnforcementObservation {
    EnforcementObservation {
        control: "launch.identity",
        state: ControlState::Failed,
        basis: ObservationBasis::VerificationRun,
        phase: ControlPhase::Build,
        restriction: None,
        reason: Some(detail.to_string()),
    }
}

/// `server.connected` detail tokens for OS-layer controls the launch
/// tolerated below full enforcement — one `<control>=<state>` pair per
/// `os.*` observation that came back `partially_applied`, `not_applied`,
/// or `failed` (a tolerated `allow_degraded` outcome, an unenforceable
/// rule set, a failed grant on a spawn that still completed).
/// `launch.*`/`rpc.*` observations never express kernel enforcement and
/// are filtered by the `os.` prefix; `unknown` is deliberately absent —
/// it records an observation limit (e.g. in-kernel profile acceptance),
/// not a weakening the launch accepted. Token-free therefore means only
/// *no accepted weakening was observed* — `skipped` and `not_applicable`
/// controls emit no token either, so whether a control actually
/// enforced is answered by the report's `observations`, never inferred
/// from token absence. A skipped OS sandbox is the one absence that
/// names itself: `sandbox=skipped`.
pub(super) fn weakened_os_tokens(observations: &[EnforcementObservation]) -> String {
    let mut out = String::new();
    for o in observations {
        if o.control.starts_with("os.")
            && matches!(
                o.state,
                ControlState::PartiallyApplied | ControlState::NotApplied | ControlState::Failed
            )
        {
            out.push_str(&format!(" {}={}", o.control, o.state.as_str()));
        }
    }
    out
}

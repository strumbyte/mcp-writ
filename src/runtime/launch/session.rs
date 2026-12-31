//! stdio acquisition, Auditor startup, and session/report publication.

use std::path::Path;

use crate::audit_log::{
    Action, AuditEvent, EventType, Outcome, Severity, encode_audit_field_value, now_iso8601_millis,
};
use crate::auditor::Auditor;
use crate::enforcement::{
    CodeIdentity, ControlLayer, ControlPhase, ControlState, EnforcementObservation,
    EnforcementSummary, LAUNCH_REPORT_SCHEMA_VERSION, LaunchOutcome, LaunchReport,
    ObservationBasis,
};
use crate::error::AuditorError;

use super::error::{LaunchError, LaunchErrorKind};
use super::observations::{identity_observation, weakened_os_tokens};
use super::prepared::{ExecSpelling, PreparedLaunch, Spawned};
use super::workers::{LateWorkers, Program};
use super::{Launched, SessionKeeps};

#[cfg(test)]
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LaunchFaultInjection {
    TakeIo = 1,
    AuditorFirstPoll = 2,
}

#[cfg(test)]
static LAUNCH_FAULT_INJECTION: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

// Arming exists only where the injected probes run: the probes need a
// backend that can prove descendant termination (the Linux lifetime
// cgroup or the Windows Job), so macOS — best-effort only — has no
// probe and no use for the entry point. The consumption points below
// stay compiled on every test build; unarmed they are a no-op.
#[cfg(all(test, any(target_os = "linux", windows)))]
pub(super) fn arm_launch_fault_injection(fault: LaunchFaultInjection) {
    let armed = LAUNCH_FAULT_INJECTION.compare_exchange(
        0,
        fault as u8,
        std::sync::atomic::Ordering::SeqCst,
        std::sync::atomic::Ordering::SeqCst,
    );
    assert!(
        armed.is_ok(),
        "launch fault injection is one-shot per isolated test process"
    );
}

#[cfg(test)]
fn take_launch_fault_injection(fault: LaunchFaultInjection) -> bool {
    LAUNCH_FAULT_INJECTION
        .compare_exchange(
            fault as u8,
            0,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        )
        .is_ok()
}

// Launch errors are constructed once on a failing path; keeping the typed
// report inline avoids obscuring ownership for an allocation-sensitive hot path.
#[allow(clippy::result_large_err)]
impl<'a> PreparedLaunch<'a> {
    /// stdio acquisition and session start: take the child's pipes, spawn
    /// the Auditor relay (the prepared policy moves into it), build the
    /// running report, and open the session bracket — `session.started`
    /// plus the `server.connected` spawn record. The only remaining
    /// failure is `take_io`, which hands the child back through the
    /// error for the caller to reap.
    pub(super) fn into_session(
        self,
        resolved_exe: &Path,
        #[cfg_attr(not(unix), allow(unused_variables))] exec: ExecSpelling,
        spawned: Spawned,
        code_identity: CodeIdentity,
        stop_signals: crate::stop_signal::StopSignals,
    ) -> Result<Launched, LaunchError> {
        let Spawned {
            mut child,
            plan,
            mut observations,
            env_contract,
        } = spawned;
        #[cfg(target_os = "linux")]
        let require_lifetime_boundary =
            self.policy.sandbox.require_lifetime_boundary && self.sandbox_skip_reason.is_none();
        #[cfg(not(test))]
        let io = child.take_io();
        #[cfg(test)]
        let io = if take_launch_fault_injection(LaunchFaultInjection::TakeIo) {
            None
        } else {
            child.take_io()
        };
        let (child_stdin, child_stdout) = match io {
            Some(io) => io,
            None => {
                if self.has_hashes {
                    observations.insert(0, identity_observation(&code_identity));
                }
                let report = self.fail.fail_report(
                    plan,
                    observations,
                    code_identity,
                    "failed to capture child process stdin/stdout".to_string(),
                );
                return Err(self.fail.err_deferred(
                    LaunchErrorKind::TakeIo {
                        child: Box::new(child),
                        keeps: Box::new(SessionKeeps {
                            _spawn_pin: self.spawn_pin,
                            #[cfg(target_os = "linux")]
                            require_lifetime_boundary,
                            #[cfg(all(unix, not(target_os = "linux")))]
                            _exec_staging: exec.fd_exec,
                            workers: None,
                        }),
                    },
                    report,
                ));
            }
        };

        // The bound policy's declared tools, for the report's
        // correction candidates: what this session could have called.
        let declared_tools: Vec<String> = self
            .policy
            .tools
            .iter()
            .filter(|t| t.allowed)
            .map(|t| t.name.clone())
            .collect();
        // The policy-authority branch that admitted this launch
        // (`digest`/`store`/`downgrade`) — host launches only. The
        // in-guest runner never evaluates host provenance (the decision
        // was made before export) and strips the input variables, so an
        // in-guest inference would always mislabel the launch. Computed
        // before the policy moves into the Auditor.
        let policy_authority = if matches!(self.fail.component, super::Emitter::Host) {
            crate::policy::authority::authority_method(&self.policy)
        } else {
            None
        };
        let session_audit = self.fail.session();
        let workers = (!self.workers.is_empty()).then(|| {
            LateWorkers::new(
                self.workers,
                Program {
                    exec: std::sync::Arc::new(ExecSpelling {
                        exe: exec.exe.clone(),
                        argv: exec.argv.clone(),
                        #[cfg(unix)]
                        fd_exec: exec.fd_exec.clone(),
                    }),
                    resolved: resolved_exe.to_path_buf(),
                    pin: self.spawn_pin.clone(),
                    options: self.spawn_opts.clone(),
                    skip_sandbox: self.sandbox_skip_reason,
                    dry_run: self.fail.dry_run,
                    #[cfg(target_os = "linux")]
                    require_lifetime_boundary,
                },
                self.fail.audit_logger.clone(),
                session_audit.clone(),
            )
        });
        let split = workers.as_ref().map(LateWorkers::plan);
        let auditor = Auditor::new(self.policy, self.fail.audit_logger.clone())
            .with_dry_run(self.fail.dry_run)
            .with_fail_on(self.fail_on)
            .with_max_frame_bytes(self.max_frame_bytes);
        let call_tally = auditor.call_tally();

        // Observations only the launch path can take: the pre-spawn identity
        // checks (Build phase — inserted ahead of the spawn-phase entries)
        // and placeholders for the session checks the running Auditor
        // performs — spawning the relay is not itself evidence they ran.
        if self.has_hashes {
            observations.insert(0, identity_observation(&code_identity));
        }
        let rpc_reason = if self.fail.dry_run {
            Some("dry-run: observable tools/call denials are forwarded and logged; other violations stay blocked".to_string())
        } else {
            Some("auditor relay running".to_string())
        };
        for ctrl in plan.controls.iter() {
            if ctrl.layer == ControlLayer::Rpc && ctrl.state == ControlState::Planned {
                observations.push(EnforcementObservation {
                    control: ctrl.id,
                    state: ControlState::Unknown,
                    basis: ObservationBasis::NotObserved,
                    phase: ControlPhase::Session,
                    restriction: None,
                    reason: rpc_reason.clone(),
                });
            }
        }

        let mut report = LaunchReport {
            schema_version: LAUNCH_REPORT_SCHEMA_VERSION,
            launch_id: self.fail.launch_id,
            created_at: now_iso8601_millis(),
            target: self.fail.target.clone(),
            policy: self.fail.policy_context.clone(),
            dry_run: self.fail.dry_run,
            allow_replaceable_paths: crate::fspriv::replaceable_paths_permitted(),
            plan,
            observations,
            result: None,
            code_identity: Some(code_identity),
            // `mcp-secure-runner` fills this in when it re-emits the report
            // as its own guest-side record.
            guest_runner: None,
            guest: None,
            // A native launch involves no isolation backend.
            isolation: None,
            correction_candidates: None,
            workers: self.fail.workers.clone(),
        };
        // The session is now running; the caller rewrites this with the
        // observed outcome at exit.
        report.finish(
            LaunchOutcome {
                status: "running",
                detail: None,
                exit_code: None,
            },
            None,
        );
        tracing::debug!("launch report: {}", report.to_json());

        // The audited session opens: `session.started` brackets the relay's
        // lifetime, `server.connected` records the spawn inside it. Both
        // share the launch_id correlation the report carries.
        crate::runtime::lifecycle::session_started(self.fail.audit_logger, &session_audit);
        let mut event = AuditEvent::new(
            self.fail.launch_id,
            EventType::ServerConnected,
            Severity::Info,
            Outcome::Success,
            Action::Observed,
        );
        if let Some(ctx) = &self.fail.policy_context
            && ctx.id != "default"
        {
            event.target_server = Some(ctx.id.clone());
        }
        event.policy_context = self.fail.policy_context;
        let mut details = format!(
            "spawned {} backend={}",
            resolved_exe.display(),
            self.fail.backend.as_str()
        );
        if self.fail.dry_run {
            details.push_str(" (dry-run)");
        }
        if self.sandbox_skip_reason.is_some() {
            // A skipped OS sandbox is stated on the spawn record itself —
            // `guard.started` carries the cause, this event the effect.
            details.push_str(" sandbox=skipped");
        }
        if self.env_inherit_parent {
            // Ambient environment inheritance is an explicit downgrade —
            // the spawn record names it rather than reading as neutral.
            details.push_str(" env=inherit-parent");
        }
        // The allowlist's launch-time gaps ride the same spawn record —
        // names only (the observation already carries the same list on the
        // `--report` side). Values are percent-encoded per the details
        // `k=v` convention: the validator only forbids `=`/NUL in names, so
        // an exotic-but-legal name cannot forge additional members.
        if let Some(contract) = &env_contract {
            if !contract.missing.is_empty() {
                details.push_str(&format!(
                    " env_missing={}",
                    contract
                        .missing
                        .iter()
                        .map(|n| encode_audit_field_value(n))
                        .collect::<Vec<_>>()
                        .join(",")
                ));
            }
            if !contract.path_missing.is_empty() {
                details.push_str(&format!(
                    " env_path_missing={}",
                    contract
                        .path_missing
                        .iter()
                        .map(|n| encode_audit_field_value(n))
                        .collect::<Vec<_>>()
                        .join(",")
                ));
            }
        }
        // The replaceable-paths opt-out waives a fail-closed ancestry
        // check, so an activation rides the spawn record like the other
        // launch waivers — its absence means the check stood.
        if crate::fspriv::replaceable_paths_permitted() {
            details.push_str(" allow_replaceable_paths=true");
        }
        // The authority branch rides the spawn record like the other
        // launch waivers — `allow_replaceable_paths=true` says the
        // downgrade was armed, this says it was what admitted the policy
        // (versus a digest pin or operator-controlled provenance).
        if let Some(method) = policy_authority {
            details.push_str(&format!(" policy_authority={method}"));
        }
        // The exec method a hash pin produced is part of the launch's
        // security surface: the exe image is snapshot-exec'd (`fd` on
        // Linux, `staged` on other Unix) or path-launched under the
        // share-mode pin (`path` on Windows); a payload-bound entrypoint
        // launches by `path` — an interpreter resolves its module and
        // imports from that path, which a snapshot spelling cannot carry.
        #[cfg(unix)]
        if let Some(plan) = &exec.fd_exec {
            details.push_str(&format!(" exe_exec={}", plan.exe_exec_mode()));
            if plan.entrypoint_exec_mode().is_some() {
                details.push_str(" entrypoint_exec=path");
            }
        }
        // PR-05 — a selection that fell back to native because the
        // workload resolves under a tree init masks names the blocked
        // root on the spawn record too, like the other launch waivers;
        // the plan/report `mechanism.missing` member carries the full
        // evidence list. An explicit `native` request keeps the token in
        // `missing` but not here — namespaced was never a candidate for
        // this launch, so the spawn record has no waiver to describe.
        #[cfg(target_os = "linux")]
        if let Some(sel) = self.warden.linux_selection()
            && sel.requested != crate::execution::LinuxMechanismRequest::Native
        {
            for token in &sel.missing {
                if token.starts_with("workload_masked:") {
                    details.push_str(&format!(" {token}"));
                }
            }
        }
        #[cfg(windows)]
        if let Some(pin) = &self.spawn_pin {
            // The exe launches by its real path too — the session-held
            // share-mode pin is the object binding there.
            details.push_str(" exe_exec=path");
            if pin.has_pinned_entrypoint() {
                details.push_str(" entrypoint_exec=path");
            }
        }
        // OS controls the launch tolerated below full enforcement ride the
        // same observations the report carries — not a separate computation.
        details.push_str(&weakened_os_tokens(&report.observations));
        details.push_str(&format!(
            " session_id={}",
            self.fail.audit_logger.session_id()
        ));
        event.details = Some(details);
        // The machine-readable mirror of `details`: backend, effective
        // control states, grant counts, and the PSEC digest — built from the
        // same `plan`/`observations` the report file carries.
        event.enforcement = Some(
            EnforcementSummary::build(
                &report.plan,
                &report.observations,
                self.fail.backend,
                self.fail.dry_run,
            )
            .to_json(),
        );
        self.fail.audit_logger.log(event);

        // The relay starts only after both opening records are queued: a
        // workload that writes at once must not get its first
        // `mcp_message.*` record ahead of the bracket that contains it.
        let auditor_handle = if self.fail.audit_logger.is_failed() {
            // `session.started` and `server.connected` are independent
            // nonblocking admissions. If the second one exhausted the
            // queue, that failure is already latched here: do not start
            // the relay at all, since even its first read would be
            // outside the audit bracket.
            tokio::spawn(async {
                Err(AuditorError::AuditUnavailable(
                    "audit sink failed before the relay started".to_string(),
                ))
            })
        } else {
            tokio::spawn(async move {
                #[cfg(test)]
                if take_launch_fault_injection(LaunchFaultInjection::AuditorFirstPoll) {
                    return Err(AuditorError::Io(std::io::Error::other(
                        "injected auditor relay first-poll failure",
                    )));
                }
                auditor.run_split(child_stdin, child_stdout, split).await
            })
        };

        Ok(Launched {
            child,
            auditor_handle,
            report,
            session_audit,
            keeps: SessionKeeps {
                _spawn_pin: self.spawn_pin,
                #[cfg(target_os = "linux")]
                require_lifetime_boundary,
                #[cfg(all(unix, not(target_os = "linux")))]
                _exec_staging: exec.fd_exec,
                workers,
            },
            stop_signals,
            call_tally,
            declared_tools,
        })
    }
}

//! Launch failure typing, failure-report assembly, and failure audit emission.

use crate::audit_log::{
    Action, AuditEvent, AuditLogger, EventType, Outcome, PolicyAuditContext, Severity,
    now_iso8601_millis,
};
use crate::enforcement::{
    CodeIdentity, EnforcementObservation, EnforcementPlan, EnforcementSummary,
    LAUNCH_REPORT_SCHEMA_VERSION, LaunchOutcome, LaunchReport, SandboxBackend, WorkerReport,
};
use crate::error::WardenError;
use crate::execution::ExecutionTarget;
use crate::verifier::hash::VerifyError;
use crate::warden::RunningChild;

use super::cleanup::{finish_or_defer, register_cleanup};
use super::{Emitter, SessionKeeps};

/// Which stage of [`super::launch()`] failed, with that stage's payload.
pub enum LaunchErrorKind {
    /// `resolve_launch` failed; `command` is the unresolved `argv[0]`.
    ResolveCommand {
        command: String,
        source: std::io::Error,
    },
    /// `verify_server_hashes` failed for `server_name`.
    VerifyServerHashes {
        server_name: String,
        source: VerifyError,
    },
    /// `bind_launched_workload` failed.
    BindLaunchedWorkload { source: VerifyError },
    /// `reverify_immediately_before_spawn` failed — or a spawn-side gate
    /// that re-proves the pin (`fd_exec_plan`, the Windows argv respell,
    /// the final `verify_spawn_path` check) did.
    ReverifyBeforeSpawn { source: VerifyError },
    /// The launch refused before spawn (Linux selection/dead-policy
    /// gates carry the caller's argv) or the Warden spawn itself failed
    /// (the effective argv). The `report` carries the plan the failed
    /// spawn was built from and the failure observations — a refused
    /// launch is still describable.
    Spawn {
        argv: Vec<String>,
        source: WardenError,
    },
    /// `take_io` failed; ownership of the child is returned — the
    /// already-spawned child must be reaped, which
    /// [`LaunchError::into_report`] performs in the usual kill → wait →
    /// drop order. `keeps` moves the session-boundary pins into the
    /// error so they drop *after* the reap: releasing the share-mode
    /// pin or the staged-exec dir first would reopen the replace
    /// window while the child is still being killed.
    TakeIo {
        child: Box<RunningChild>,
        keeps: Box<SessionKeeps>,
    },
}

/// Failure at one step of [`super::launch()`]. Callers print [`Self::describe`],
/// take the report with [`Self::into_report`], and close the audit
/// bracket — the per-stage wording and the `TakeIo` reap live here so
/// no caller re-implements them.
///
/// `report` is the enforcement plan this launch was built on plus a
/// `result` of `failed`, so a `--report` consumer always gets the same
/// schema for a refused or failed launch — never an empty success and
/// never an unsupported shape.
pub struct LaunchError {
    /// The failed stage and its payload.
    pub kind: LaunchErrorKind,
    /// The stage's failure report — carried by every kind uniformly, so
    /// the caller never matches variants just to reach it.
    pub report: Box<LaunchReport>,
    /// The emitting binary — `describe` renders its stderr wording.
    pub(super) component: Emitter,
    /// Present only when the stage deferred `server.error` because its
    /// detail is finalized inside `into_report` (the TakeIo cleanup state).
    failure_audit: Option<FailureAudit>,
}

impl LaunchError {
    /// The stderr line for this failure, rendered in the emitting
    /// binary's wording. [`Emitter::Guest`] prefixes every line with
    /// its component name and uses lowercase stage text; the host `run`
    /// prefixes non-hash stages `Error: ` while the hash stages keep
    /// their standalone `Supply chain verification failed…` form.
    pub fn describe(&self) -> String {
        let guest = matches!(self.component, Emitter::Guest);
        match &self.kind {
            LaunchErrorKind::ResolveCommand { command, source } => {
                if guest {
                    format!(
                        "{}: cannot resolve command '{command}': {source}",
                        self.component.as_str()
                    )
                } else {
                    format!("Error: cannot resolve command '{command}': {source}")
                }
            }
            LaunchErrorKind::VerifyServerHashes {
                server_name,
                source,
            } => {
                if guest {
                    format!(
                        "{}: supply chain verification failed for '{server_name}': {source}",
                        self.component.as_str()
                    )
                } else {
                    format!("Supply chain verification failed for '{server_name}': {source}")
                }
            }
            LaunchErrorKind::BindLaunchedWorkload { source } => {
                if guest {
                    format!(
                        "{}: supply chain verification failed: {source}",
                        self.component.as_str()
                    )
                } else {
                    format!("Supply chain verification failed: {source}")
                }
            }
            LaunchErrorKind::ReverifyBeforeSpawn { source } => {
                if guest {
                    format!(
                        "{}: supply chain verification failed at spawn: {source}",
                        self.component.as_str()
                    )
                } else {
                    format!("Supply chain verification failed at spawn: {source}")
                }
            }
            LaunchErrorKind::Spawn { argv, source } => {
                let command_name = argv.first().map(String::as_str).unwrap_or("(empty)");
                if guest {
                    format!(
                        "{}: failed to spawn child process '{command_name}' ({} args): {source}",
                        self.component.as_str(),
                        argv.len()
                    )
                } else {
                    format!("Error: failed to spawn MCP server '{command_name}': {source}")
                }
            }
            LaunchErrorKind::TakeIo { .. } => {
                if guest {
                    format!(
                        "{}: failed to capture child stdin/stdout",
                        self.component.as_str()
                    )
                } else {
                    "Error: failed to capture child process stdin/stdout".to_string()
                }
            }
        }
    }

    /// Consume the error into its failure report, reaping the child a
    /// `TakeIo` stage carries — kill → wait → drop in the order every
    /// teardown follows, so a spawned child is never left running
    /// behind a `failed` report and is never waited on twice. The
    /// variant's `keeps` stays inside `self` until it drops — after the
    /// reap — so the pins still name the verified object while the
    /// child is killed.
    pub async fn into_report(self) -> Box<LaunchReport> {
        let LaunchError {
            kind,
            report,
            failure_audit,
            ..
        } = self;
        if let LaunchErrorKind::TakeIo { child, keeps } = kind {
            // Move ownership *and report finalization* into a detached cleanup
            // task before the first cleanup await. Caller cancellation may
            // abandon the JoinHandle, but the task still emits exactly one
            // correlated server.error event; normal completion returns the
            // same finalized report to this caller.
            let fallback_report = report.clone();
            let mut report = report;
            let cleanup_registration = register_cleanup();
            let cleanup = tokio::spawn(async move {
                let (reaped, released) = finish_or_defer(child, keeps).await;
                let issue = match &released {
                    Err(e) if !reaped => Some(format!("child cleanup kill_unconfirmed; {e}")),
                    Err(e) => Some(format!("resource cleanup failed: {e}")),
                    Ok(()) if !reaped => Some("child cleanup kill_unconfirmed".to_owned()),
                    Ok(()) => None,
                };
                if let (Some(result), Some(issue)) = (report.result.as_mut(), issue) {
                    let detail = result.detail.take().unwrap_or_default();
                    result.detail = Some(format!("{detail}; {issue}"));
                }
                if let Some(audit) = failure_audit {
                    audit.emit(&report);
                }
                cleanup_registration.complete(reaped, released);
                report
            });
            return cleanup.await.unwrap_or(fallback_report);
        }
        if let Some(audit) = failure_audit {
            audit.emit(&report);
        }
        report
    }
}

/// The audit identity needed to emit a deferred failure event after a
/// stage finalizes its report detail. Used only by `TakeIo`; all other
/// stages emit through `FailCtx::fail` immediately as before.
pub(super) struct FailureAudit {
    pub(super) audit_logger: AuditLogger,
    pub(super) launch_id: uuid::Uuid,
    pub(super) policy_context: Option<PolicyAuditContext>,
    pub(super) backend: SandboxBackend,
    pub(super) dry_run: bool,
}

impl FailureAudit {
    pub(super) fn emit(&self, report: &LaunchReport) {
        let mut event = AuditEvent::new(
            self.launch_id,
            EventType::ServerError,
            Severity::High,
            Outcome::Failure,
            Action::Observed,
        );
        event.policy_context = self.policy_context.clone();
        if let Some(ctx) = &self.policy_context
            && ctx.id != "default"
        {
            event.target_server = Some(ctx.id.clone());
        }
        let mut details = format!("session_id={}", self.audit_logger.session_id());
        if let Some(detail) = report.result.as_ref().and_then(|r| r.detail.as_deref()) {
            details.push_str(&format!(" {detail}"));
        }
        event.details = Some(details);
        event.enforcement = Some(
            EnforcementSummary::build(
                &report.plan,
                &report.observations,
                self.backend,
                self.dry_run,
            )
            .to_json(),
        );
        self.audit_logger.log(event);
    }
}

/// Everything a launch failure describes itself with: the correlation
/// id, execution target, bound-policy identity, run flags, backend, the
/// emitting binary, and the audit sink the `server.error` record goes
/// to. Every stage reports through this single context, so a failure
/// report and its audit record are built identically whoever fails —
/// the report and the `server.error` event can never drift apart. The
/// session-start stage also reads it: the same id and policy identity
/// stamp `session.started`/`server.connected`.
pub(super) struct FailCtx<'a> {
    pub(super) audit_logger: &'a AuditLogger,
    pub(super) launch_id: uuid::Uuid,
    pub(super) target: ExecutionTarget,
    pub(super) policy_context: Option<PolicyAuditContext>,
    pub(super) dry_run: bool,
    pub(super) backend: SandboxBackend,
    pub(super) component: Emitter,
    /// The processes the session would have, for its report.
    pub(super) workers: Vec<WorkerReport>,
}

impl FailCtx<'_> {
    pub(super) fn session(&self) -> crate::runtime::lifecycle::SessionAuditContext {
        crate::runtime::lifecycle::SessionAuditContext {
            launch_id: self.launch_id,
            policy: self.policy_context.clone(),
            component: self.component.as_str(),
        }
    }

    /// A report for a launch that never reached a running session — the
    /// plan the launch was built on plus whatever observations the
    /// failed stage produced, and `result = failed` so a `--report`
    /// write is never an empty success — plus the `server.error` audit
    /// event correlated under the same launch id, so a failed launch is
    /// auditable under the same id and the record carries the same
    /// plan/observations the `--report` file does.
    pub(super) fn fail_report(
        &self,
        plan: EnforcementPlan,
        observations: Vec<EnforcementObservation>,
        code_identity: CodeIdentity,
        detail: String,
    ) -> Box<LaunchReport> {
        let mut report = Box::new(LaunchReport {
            schema_version: LAUNCH_REPORT_SCHEMA_VERSION,
            launch_id: self.launch_id,
            created_at: now_iso8601_millis(),
            target: self.target.clone(),
            policy: self.policy_context.clone(),
            dry_run: self.dry_run,
            allow_replaceable_paths: crate::fspriv::replaceable_paths_permitted(),
            plan,
            observations,
            result: None,
            code_identity: Some(code_identity),
            guest_runner: None,
            guest: None,
            isolation: None,
            correction_candidates: None,
            workers: self.workers.clone(),
        });
        report.finish(
            LaunchOutcome {
                status: "failed",
                detail: Some(detail),
                exit_code: Some(1),
            },
            None,
        );
        report
    }

    pub(super) fn failure_audit(&self) -> FailureAudit {
        FailureAudit {
            audit_logger: self.audit_logger.clone(),
            launch_id: self.launch_id,
            policy_context: self.policy_context.clone(),
            backend: self.backend,
            dry_run: self.dry_run,
        }
    }

    pub(super) fn fail(
        &self,
        plan: EnforcementPlan,
        observations: Vec<EnforcementObservation>,
        code_identity: CodeIdentity,
        detail: String,
    ) -> Box<LaunchReport> {
        let report = self.fail_report(plan, observations, code_identity, detail);
        self.failure_audit().emit(&report);
        report
    }

    /// Wrap a stage's payload and its failure report into the public
    /// error — `component` stamps whose stderr wording `describe`
    /// renders.
    pub(super) fn err(&self, kind: LaunchErrorKind, report: Box<LaunchReport>) -> LaunchError {
        LaunchError {
            kind,
            report,
            component: self.component,
            failure_audit: None,
        }
    }

    /// Like `err`, but `into_report` emits the single `server.error` after
    /// finalizing cleanup-dependent detail.
    pub(super) fn err_deferred(
        &self,
        kind: LaunchErrorKind,
        report: Box<LaunchReport>,
    ) -> LaunchError {
        LaunchError {
            kind,
            report,
            component: self.component,
            failure_audit: Some(self.failure_audit()),
        }
    }
}

//! Lifecycle and configuration audit events: `guard.started` /
//! `guard.stopped`, `policy.loaded` / `policy.error`, `session.started` /
//! `session.ended`, and `server.disconnected`. Both binaries emit them
//! through these helpers so a JSONL stream reconstructs the whole
//! session from a single `correlation_id` — the same launch id the
//! `--report` artifact carries — with the logger's `session_id` in
//! `details` tying the records to one process run.
//!
//! Semantics: a lifecycle record states a fact the guard observed or a
//! decision it made — never proof that an OS mechanism enforced
//! anything. Events carry `Action::Observed`; whether a kernel boundary
//! then blocked the workload is a separate property that kernel-internal
//! denials cannot report.

use std::path::Path;

use uuid::Uuid;

use crate::audit_log::{
    Action, AuditEvent, AuditLogger, EmbeddedJson, EventType, Outcome, PolicyAuditContext,
    Severity, encode_audit_field_value,
};
use crate::enforcement::{LaunchOutcome, LaunchReport, WorkerReport};
use crate::policy::Policy;

/// Identity shared by every audit record of one launch.
///
/// `launch_id` is minted by the binary before policy load so the
/// earliest failure records correlate with the launch report the same
/// way the session records do. `policy` is `None` until the policy is
/// loaded, bound, and hashed — a `policy.error` record that aborted the
/// launch therefore carries no `policy_*` fields: the policy never
/// became effective. `component` names the emitting binary on `guard.*`
/// records — the host (`mcp-writ run`) and guest (`mcp-secure-runner`)
/// JSONL sinks may be merged by a collector.
#[derive(Clone)]
pub struct SessionAuditContext {
    pub launch_id: Uuid,
    pub policy: Option<PolicyAuditContext>,
    pub component: &'static str,
}

impl SessionAuditContext {
    /// The context before policy load: the launch id and component are
    /// known, the policy identity is not.
    pub fn pre_policy(launch_id: Uuid, component: &'static str) -> Self {
        Self {
            launch_id,
            policy: None,
            component,
        }
    }
}

/// Map a launch-report status onto the audit outcome vocabulary.
/// `interrupted`/`aborted` are `Unknown` — the session did not run to a
/// success/failure result of its own.
fn outcome_of(status: &str) -> Outcome {
    match status {
        "exited" => Outcome::Success,
        "failed" => Outcome::Failure,
        _ => Outcome::Unknown,
    }
}

fn lifecycle_event(
    ctx: &SessionAuditContext,
    event_type: EventType,
    outcome: Outcome,
) -> AuditEvent {
    let mut event = AuditEvent::new(
        ctx.launch_id,
        event_type,
        Severity::Info,
        outcome,
        Action::Observed,
    );
    event.policy_context = ctx.policy.clone();
    if let Some(policy) = &ctx.policy {
        // `target_server` names the bound server identity only — the
        // "default" label a server-less policy reports is never recorded
        // there (the same convention the tools-list filter applies).
        if policy.id != "default" {
            event.target_server = Some(policy.id.clone());
        }
    }
    event
}

/// `guard.started`: the guard process opened its audit sink. Details
/// carry `component`, `pid`, and the logger `session_id`; `extra`
/// appends session-level flags the launch was configured with (e.g.
/// `sandbox=skipped via MCP_WRIT_SKIP_SANDBOX`, `dry_run=true`).
pub fn guard_started(logger: &AuditLogger, ctx: &SessionAuditContext, extra: Option<&str>) {
    let mut event = lifecycle_event(ctx, EventType::GuardStarted, Outcome::Success);
    let mut details = format!(
        "component={} pid={} session_id={}",
        ctx.component,
        std::process::id(),
        logger.session_id()
    );
    if let Some(extra) = extra {
        details.push_str(&format!(" {extra}"));
    }
    event.details = Some(details);
    logger.log(event);
}

/// `guard.stopped`: the guard is exiting. `status` mirrors the launch
/// outcome vocabulary (`exited`, `failed`, `interrupted`); pre-session
/// aborts use `aborted`. Emitted immediately before the logger shuts
/// down — it is the last record of a session. `dropped` and
/// `writer_failed` close out the sink's own loss accounting — a
/// saturated channel's counted drops and any writer fault seen up to
/// this record, so a session whose audit trail is incomplete says so
/// on its last line rather than implying completeness. (Losses after
/// this record — the bracket's own writes, a later shutdown failure —
/// cannot be reported by the record itself.)
pub fn guard_stopped(
    logger: &AuditLogger,
    ctx: &SessionAuditContext,
    status: &'static str,
    exit_code: Option<i32>,
    detail: Option<&str>,
) {
    let mut event = lifecycle_event(ctx, EventType::GuardStopped, outcome_of(status));
    let mut details = format!(
        "component={} session_id={} status={status}",
        ctx.component,
        logger.session_id()
    );
    if let Some(code) = exit_code {
        details.push_str(&format!(" exit_code={code}"));
    }
    if let Some(detail) = detail {
        details.push_str(&format!(" detail={detail}"));
    }
    details.push_str(&format!(
        " dropped={} writer_failed={}",
        logger.dropped_count(),
        logger.writer_failed()
    ));
    event.details = Some(details);
    logger.log(event);
}

/// `policy.loaded`: the effective policy was loaded and bound. The
/// `policy_*` fields carry its identity; `details` repeats
/// version/hash and adds the resolved `fail_on` dial, the logger
/// `session_id`, and the source path (or `default`), so the record
/// still shows version and dial when the context hash could not be
/// computed. `source` is an operator-supplied path string, so it is
/// percent-encoded via [`encode_audit_field_value`] — a spelling like
/// `…/secret_overlay=false/…` can never read as the disabled dial.
/// The bound `policy` also contributes its weakening dials —
/// each records a token only when set off the fail-secure default, so
/// an absent token always reads as the strict posture:
/// `sandbox.allow_degraded=#true` records `allow_degraded=true` (the
/// launch accepted a partially-enforced sandbox — without it a
/// partially-enforced spawn refuses rather than degrades);
/// `sandbox require_lifetime_boundary=#false` records
/// `require_lifetime_boundary=false` (the launch-shaping dial defaults
/// on — a supervised launch refuses without a kernel-enforced
/// descendant boundary — so only an explicit waiver is noteworthy);
/// `defaults.filesystem` `secret-overlay #false` records
/// `secret_overlay=false` (the secret-path overlay defaults on, so the
/// token appears only when the policy disabled it; its absence means
/// the overlay is in force).
pub fn policy_loaded(
    logger: &AuditLogger,
    ctx: &SessionAuditContext,
    fail_on: &str,
    policy: &Policy,
    source: &str,
) {
    let mut event = lifecycle_event(ctx, EventType::PolicyLoaded, Outcome::Success);
    let hash = ctx
        .policy
        .as_ref()
        .map(|p| p.hash.as_str())
        .unwrap_or("unavailable");
    let degraded = if policy.sandbox.allow_degraded {
        " allow_degraded=true"
    } else {
        ""
    };
    let boundary = if policy.sandbox.require_lifetime_boundary {
        ""
    } else {
        " require_lifetime_boundary=false"
    };
    let overlay = if policy.fs.secret_overlay {
        ""
    } else {
        " secret_overlay=false"
    };
    let union = tool_union_token(policy);
    event.details = Some(format!(
        "version={} hash={hash} fail_on={fail_on}{degraded}{boundary}{overlay}{union} session_id={} source={}",
        policy.version,
        logger.session_id(),
        encode_audit_field_value(source)
    ));
    logger.log(event);
}

/// Names the tools and paths whose grant reaches other tools of the
/// process (`tool_union=<tool>:<path>,…`), empty when there are none.
fn tool_union_token(policy: &Policy) -> String {
    const NAMED: usize = 8;
    let os = crate::execution::TargetOs::host();
    let findings = crate::policy::isolation::legacy::union_findings(policy, os);
    if findings.is_empty() {
        return String::new();
    }
    let mut named: Vec<String> = findings
        .iter()
        .take(NAMED)
        .map(|f| {
            format!(
                "{}:{}",
                encode_audit_field_value(&f.tool.name),
                encode_audit_field_value(f.path)
            )
        })
        .collect();
    if findings.len() > NAMED {
        named.push(format!("+{}", findings.len() - NAMED));
    }
    format!(" tool_union={}", named.join(","))
}

/// `policy.error`: policy load/validate/bind failed and the launch is
/// refused. `stage` names the step (`load`, `bind`); `details` also
/// carries the logger `session_id` before the free-form `error`. A
/// refused launch never produced an effective policy, so `policy_*`
/// fields stay null.
pub fn policy_error(
    logger: &AuditLogger,
    ctx: &SessionAuditContext,
    stage: &'static str,
    detail: &str,
) {
    let mut event = AuditEvent::new(
        ctx.launch_id,
        EventType::PolicyError,
        Severity::High,
        Outcome::Failure,
        Action::Observed,
    );
    event.details = Some(format!(
        "stage={stage} session_id={} error={detail}",
        logger.session_id()
    ));
    logger.log(event);
}

/// Build the `audit.reopened` record for a completed reopen attempt —
/// `detail = Some(error)` marks `outcome=failure`. The signal-driven
/// rotation path hands this factory to [`AuditLogger::reopen`], whose
/// writer runs it in-band: on success the record is the *new* file's
/// first — proof of the switch no queued record can overtake — and on
/// failure it lands on the surviving handle carrying `outcome=failure`
/// plus the error.
pub fn audit_reopened_event(
    ctx: &SessionAuditContext,
    session_id: &str,
    detail: Option<&str>,
) -> AuditEvent {
    let mut event = lifecycle_event(
        ctx,
        EventType::AuditReopened,
        if detail.is_some() {
            Outcome::Failure
        } else {
            Outcome::Success
        },
    );
    let mut details = format!("signal=sigusr1 session_id={session_id}");
    if let Some(d) = detail {
        details.push_str(&format!(" error={d}"));
    }
    event.details = Some(details);
    event
}

/// `session.started`: the audited session is open — the child was
/// spawned and the Auditor relay is running. Pairs with
/// `session.ended`; a launch that fails earlier emits `server.error`
/// instead.
pub fn session_started(logger: &AuditLogger, ctx: &SessionAuditContext) {
    let mut event = lifecycle_event(ctx, EventType::SessionStarted, Outcome::Success);
    event.details = Some(format!("session_id={}", logger.session_id()));
    logger.log(event);
}

/// `session.ended`: the audited session closed. `outcome` is the same
/// `LaunchOutcome` the `--report` result carries, so report and JSONL
/// state the same fact.
pub fn session_ended(logger: &AuditLogger, ctx: &SessionAuditContext, outcome: &LaunchOutcome) {
    let mut event = lifecycle_event(ctx, EventType::SessionEnded, outcome_of(outcome.status));
    let mut details = format!(
        "session_id={} status={}",
        logger.session_id(),
        outcome.status
    );
    if let Some(code) = outcome.exit_code {
        details.push_str(&format!(" exit_code={code}"));
    }
    if let Some(detail) = &outcome.detail {
        details.push_str(&format!(" detail={detail}"));
    }
    event.details = Some(details);
    logger.log(event);
}

/// `server.disconnected`: the link to the child server ended. `reason`
/// names how — `child_exited`, `auditor_closed`, `killed` (interrupted
/// or after an internal failure), `wait_error`, or the name of the signal
/// that ended the session (`sigterm`, `sigint`, `sighup`).
pub fn server_disconnected(
    logger: &AuditLogger,
    ctx: &SessionAuditContext,
    reason: &'static str,
    outcome: &LaunchOutcome,
) {
    let mut event = lifecycle_event(
        ctx,
        EventType::ServerDisconnected,
        outcome_of(outcome.status),
    );
    let mut details = format!("reason={reason} session_id={}", logger.session_id());
    if let Some(code) = outcome.exit_code {
        details.push_str(&format!(" exit_code={code}"));
    }
    event.details = Some(details);
    logger.log(event);
}

fn worker_event(
    ctx: &SessionAuditContext,
    event_type: EventType,
    outcome: Outcome,
    worker: &WorkerReport,
) -> AuditEvent {
    let mut event = lifecycle_event(ctx, event_type, outcome);
    event.worker = Some(worker.name.clone());
    event
}

/// `worker.started`: a process beside the control worker's gets calls from
/// now on. `extra` names what its sandbox lacks.
pub(crate) fn worker_started(
    logger: &AuditLogger,
    ctx: &SessionAuditContext,
    worker: &WorkerReport,
    extra: &str,
    enforcement: Option<EmbeddedJson>,
) {
    let mut event = worker_event(ctx, EventType::WorkerStarted, Outcome::Success, worker);
    event.details = Some(format!("session_id={}{extra}", logger.session_id()));
    event.enforcement = enforcement;
    logger.log(event);
}

/// `worker.stopped`: the counterpart, after its process is gone.
pub(crate) fn worker_stopped(
    logger: &AuditLogger,
    ctx: &SessionAuditContext,
    worker: &WorkerReport,
) {
    let mut event = worker_event(ctx, EventType::WorkerStopped, Outcome::Success, worker);
    let mut details = format!("session_id={}", logger.session_id());
    if let Some(code) = worker.exit_code {
        details.push_str(&format!(" exit_code={code}"));
    }
    if let Some(detail) = &worker.detail {
        details.push_str(&format!(" {detail}"));
    }
    event.details = Some(details);
    logger.log(event);
}

/// `worker.error`: a process could not be started, or was not let into the
/// session.
pub(crate) fn worker_error(
    logger: &AuditLogger,
    ctx: &SessionAuditContext,
    worker: &WorkerReport,
    enforcement: Option<EmbeddedJson>,
) {
    let mut event = worker_event(ctx, EventType::WorkerError, Outcome::Failure, worker);
    event.severity = Severity::High;
    let detail = worker.detail.as_deref().unwrap_or_default();
    event.details = Some(format!("session_id={} {detail}", logger.session_id()));
    event.enforcement = enforcement;
    logger.log(event);
}

/// Emit `server.disconnected` → `session.ended` → `guard.stopped` under
/// the launch correlation id, in that order, then flush and stop the
/// logger. Every session exit path calls this once, so a started
/// session always closes its bracket in the log.
///
/// Returns the shutdown result: `Err` when the terminal flush/join
/// failed or `writer_failed` was latched — fail-closed callers fold the
/// error into the launch outcome so a session that could not durably
/// record its traffic does not report success.
pub async fn teardown(
    logger: &AuditLogger,
    ctx: &SessionAuditContext,
    disconnect_reason: &'static str,
    outcome: &LaunchOutcome,
) -> Result<(), crate::error::AuditorError> {
    server_disconnected(logger, ctx, disconnect_reason, outcome);
    session_ended(logger, ctx, outcome);
    guard_stopped(
        logger,
        ctx,
        outcome.status,
        outcome.exit_code,
        outcome.detail.as_deref(),
    );
    logger.shutdown().await
}

/// The shared tail of a `LaunchError` caller's failure path: close the
/// guard bracket with `status=failed` under the same outcome detail the
/// report carries, flush and stop the logger, and exit 1 — so a failed
/// launch's bracket cannot drift from its report and every caller
/// terminates identically.
pub async fn launch_failed_exit(
    logger: &AuditLogger,
    ctx: &SessionAuditContext,
    report: &LaunchReport,
) -> ! {
    launch_failed_shutdown(logger, ctx, report).await;
    std::process::exit(1);
}

/// The audit-close half of [`launch_failed_exit`], exposed for callers
/// that must publish evidence copied from the just-closed audit sink
/// before they exit the process themselves.
pub async fn launch_failed_shutdown(
    logger: &AuditLogger,
    ctx: &SessionAuditContext,
    report: &LaunchReport,
) {
    guard_stopped(
        logger,
        ctx,
        "failed",
        Some(1),
        report.result.as_ref().and_then(|r| r.detail.as_deref()),
    );
    // The launch already failed — a terminal audit fault cannot lower
    // the result further. Deferred cleanup is awaited after the report and
    // audit bracket are durable, but before process exit can abandon a live
    // workload or release its entrypoint pins.
    let _ = logger.shutdown().await;
    if let Err(e) = crate::runtime::launch::wait_for_deferred_cleanups().await {
        eprintln!("cleanup drain failed: {e}");
    }
    if let Err(error) = crate::runtime::launch::wait_for_retained_pins().await {
        eprintln!("cleanup drain failed: {error}");
    }
}

// Test entry point for the launch-failure shutdown consumer. Only the
// fault-injection probes use it, and they run where a backend can prove
// descendant termination — hence the platform gate.
#[cfg(all(test, any(target_os = "linux", windows)))]
pub(crate) async fn launch_failed_shutdown_for_test(
    logger: &AuditLogger,
    ctx: &SessionAuditContext,
    report: &LaunchReport,
) {
    launch_failed_shutdown(logger, ctx, report).await;
}

/// Bracketed lifecycle record for a failure that precedes the session
/// logger — `guard.started` → `policy.error` (when `policy_stage` is
/// set) → `guard.stopped` — through a one-shot logger on `audit_log`,
/// the file the session sink would have used. With no log path the
/// records go to the tracing sink, visible only once a subscriber is
/// installed; an unopenable log path is reported on stderr and falls
/// back the same way. Callers that already failed to open the session
/// sink pass `None` — the path is known unopenable and the failure was
/// already reported, so the bracket goes straight to tracing.
pub async fn prelaunch_abort(
    audit_log: Option<&Path>,
    ctx: &SessionAuditContext,
    policy_stage: Option<&'static str>,
    detail: &str,
) {
    let logger = match audit_log {
        Some(path) => match AuditLogger::to_file_with_fail_closed(path, false) {
            Ok(logger) => logger,
            Err(e) => {
                eprintln!("Error: failed to open audit log '{}': {e}", path.display());
                AuditLogger::to_tracing()
            }
        },
        None => AuditLogger::to_tracing(),
    };
    guard_started(&logger, ctx, None);
    if let Some(stage) = policy_stage {
        policy_error(&logger, ctx, stage, detail);
    }
    guard_stopped(&logger, ctx, "aborted", Some(1), Some(detail));
    let _ = logger.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// `AuditLogger::to_file` refuses a replaceable parent — fixtures
    /// must satisfy the sink's ancestry gate, so they live under
    /// `restricted_tempdir` and skip when no restricted root exists.
    fn test_dir() -> Option<PathBuf> {
        crate::testutil::restricted_tempdir().map(|d| d.keep())
    }

    fn ctx_with_policy(policy_id: &str) -> SessionAuditContext {
        SessionAuditContext {
            launch_id: Uuid::now_v7(),
            policy: Some(PolicyAuditContext {
                id: policy_id.to_string(),
                version: "2".to_string(),
                hash: "sha256:test".to_string(),
            }),
            component: "test-component",
        }
    }

    fn read_events(path: &Path) -> Vec<String> {
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|l| l.to_string())
            .collect()
    }

    /// `teardown` writes the close bracket in order — disconnected →
    /// ended → stopped — all under the launch correlation id, and
    /// flushes the sink before returning.
    #[tokio::test]
    async fn teardown_emits_close_bracket_in_order() {
        let Some(dir) = test_dir() else {
            crate::testutil::skip_unless_required("no write-restricted root for audit fixture");
            return;
        };
        let path = dir.join("audit.jsonl");
        let logger = AuditLogger::to_file(&path).unwrap();
        let ctx = ctx_with_policy("srv");
        let outcome = LaunchOutcome {
            status: "exited",
            detail: Some("workload exited with code 0".into()),
            exit_code: Some(0),
        };

        teardown(&logger, &ctx, "child_exited", &outcome)
            .await
            .unwrap();

        let lines = read_events(&path);
        assert_eq!(lines.len(), 3, "got: {lines:?}");
        assert!(lines[0].contains("\"event_type\":\"server.disconnected\""));
        assert!(lines[0].contains("reason=child_exited"));
        assert!(lines[1].contains("\"event_type\":\"session.ended\""));
        assert!(lines[1].contains("status=exited"));
        assert!(lines[2].contains("\"event_type\":\"guard.stopped\""));
        assert!(lines[2].contains("component=test-component"));
        // The closing record closes out the sink's own loss accounting —
        // a clean session reports no drops and no writer fault.
        assert!(lines[2].contains("dropped=0"), "got: {}", lines[2]);
        assert!(
            lines[2].contains("writer_failed=false"),
            "got: {}",
            lines[2]
        );
        let corr = format!("\"correlation_id\":\"{}\"", ctx.launch_id);
        for line in &lines {
            assert!(line.contains(&corr), "wrong correlation: {line}");
            assert!(line.contains("\"outcome\":\"success\""), "got: {line}");
            // A named bound server is the target, not the policy id's
            // "default" fallback label.
            assert!(line.contains("\"target_server\":\"srv\""), "got: {line}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A server-less policy leaves `target_server` null — the "default"
    /// identity label is not a server name.
    #[tokio::test]
    async fn default_policy_id_is_not_a_target_server() {
        let Some(dir) = test_dir() else {
            crate::testutil::skip_unless_required("no write-restricted root for audit fixture");
            return;
        };
        let path = dir.join("audit.jsonl");
        let logger = AuditLogger::to_file(&path).unwrap();
        let ctx = ctx_with_policy("default");

        guard_started(&logger, &ctx, None);
        logger.shutdown().await.unwrap();

        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("\"target_server\":null"), "got: {content}");
        // …but the policy context itself is still stamped.
        assert!(content.contains("\"policy_id\":\"default\""));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `guard.started` carries component, pid, session_id, and the
    /// caller's session-level flags (sandbox bypass, dry-run).
    #[tokio::test]
    async fn guard_started_records_flags_and_identity() {
        let Some(dir) = test_dir() else {
            crate::testutil::skip_unless_required("no write-restricted root for audit fixture");
            return;
        };
        let path = dir.join("audit.jsonl");
        let logger = AuditLogger::to_file(&path).unwrap();
        let ctx = ctx_with_policy("srv");

        guard_started(
            &logger,
            &ctx,
            Some("sandbox=skipped via MCP_WRIT_SKIP_SANDBOX dry_run=true"),
        );
        logger.shutdown().await.unwrap();

        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("\"event_type\":\"guard.started\""));
        assert!(content.contains("component=test-component"));
        assert!(content.contains(&format!("pid={}", std::process::id())));
        assert!(content.contains(&format!("session_id={}", logger.session_id())));
        assert!(content.contains("sandbox=skipped via MCP_WRIT_SKIP_SANDBOX"));
        assert!(content.contains("dry_run=true"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `policy.loaded` repeats the effective policy identity and the
    /// resolved fail_on dial so the record stands alone even when the
    /// context hash could not be computed.
    #[tokio::test]
    async fn policy_loaded_records_version_dial_and_source() {
        let Some(dir) = test_dir() else {
            crate::testutil::skip_unless_required("no write-restricted root for audit fixture");
            return;
        };
        let path = dir.join("audit.jsonl");
        let logger = AuditLogger::to_file(&path).unwrap();
        let ctx = ctx_with_policy("srv");

        let policy = Policy {
            version: 2,
            ..Default::default()
        };
        policy_loaded(&logger, &ctx, "none", &policy, "/etc/mcp-secure/policy.kdl");
        logger.shutdown().await.unwrap();

        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("\"event_type\":\"policy.loaded\""));
        assert!(content.contains("\"policy_version\":\"2\""));
        assert!(content.contains("fail_on=none"), "got: {content}");
        assert!(content.contains("source=%2Fetc%2Fmcp-secure%2Fpolicy.kdl"));
        assert!(content.contains(&format!("session_id={}", logger.session_id())));
        // The strict defaults stay silent: only an opted-in weakening
        // or boundary waiver leaves a token on the record.
        assert!(!content.contains("allow_degraded"), "got: {content}");
        assert!(
            !content.contains("require_lifetime_boundary"),
            "got: {content}"
        );
        assert!(!content.contains("secret_overlay"), "got: {content}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tool_union_token_names_tools_and_paths() {
        let policy = crate::policy::kdl_loader::parse_kdl_policy(
            r#"policy version=3
            server "s" {
                tool "a b" { filesystem { allow "/data/**" } }
                tool "c" {}
            }"#,
        )
        .unwrap();
        let token = tool_union_token(&policy);
        assert_eq!(token, " tool_union=a%20b:%2Fdata%2F%2A%2A");
        assert_eq!(tool_union_token(&Policy::default()), "");
    }

    /// `sandbox.require_lifetime_boundary=#false` waives the
    /// launch-shaping dial — the record carries the waiver next to
    /// `allow_degraded` so an unbounded launch never reads as bounded.
    #[tokio::test]
    async fn policy_loaded_records_lifetime_boundary_dial() {
        let Some(dir) = test_dir() else {
            crate::testutil::skip_unless_required("no write-restricted root for audit fixture");
            return;
        };
        let path = dir.join("audit.jsonl");
        let logger = AuditLogger::to_file(&path).unwrap();
        let ctx = ctx_with_policy("srv");

        let mut policy = Policy::default();
        policy.sandbox.require_lifetime_boundary = false;
        policy_loaded(&logger, &ctx, "high", &policy, "default");
        logger.shutdown().await.unwrap();

        let content = std::fs::read_to_string(&path).unwrap();
        assert!(
            content.contains("require_lifetime_boundary=false"),
            "got: {content}"
        );
        assert!(!content.contains("allow_degraded"), "got: {content}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A policy that opted into degraded enforcement records the dial —
    /// a launch under `sandbox.allow_degraded=#true` is never shown as
    /// running under full configured control.
    #[tokio::test]
    async fn policy_loaded_records_allow_degraded_dial() {
        let Some(dir) = test_dir() else {
            crate::testutil::skip_unless_required("no write-restricted root for audit fixture");
            return;
        };
        let path = dir.join("audit.jsonl");
        let logger = AuditLogger::to_file(&path).unwrap();
        let ctx = ctx_with_policy("srv");

        let mut policy = Policy::default();
        policy.sandbox.allow_degraded = true;
        policy.sandbox.require_lifetime_boundary = false;
        policy_loaded(&logger, &ctx, "high", &policy, "default");
        logger.shutdown().await.unwrap();

        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("allow_degraded=true"), "got: {content}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A policy that disabled the secret-path overlay records the dial —
    /// a launch under `secret-overlay #false` is never shown as running
    /// with the overlay in force; the default stays silent.
    #[tokio::test]
    async fn policy_loaded_records_secret_overlay_dial() {
        let Some(dir) = test_dir() else {
            crate::testutil::skip_unless_required("no write-restricted root for audit fixture");
            return;
        };
        let path = dir.join("audit.jsonl");
        let logger = AuditLogger::to_file(&path).unwrap();
        let ctx = ctx_with_policy("srv");

        let mut policy = Policy::default();
        policy.fs.secret_overlay = false;
        policy_loaded(&logger, &ctx, "high", &policy, "default");
        logger.shutdown().await.unwrap();

        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("secret_overlay=false"), "got: {content}");

        let path_on = dir.join("audit-on.jsonl");
        let logger_on = AuditLogger::to_file(&path_on).unwrap();

        // An enabled overlay under a source path that literally spells
        // the disabled token — with a whitespace delimiter on top —
        // still records the encoded path as a single token, never the
        // bare `secret_overlay=false`.
        policy_loaded(
            &logger_on,
            &ctx,
            "high",
            &Policy::default(),
            "/pol dir/secret_overlay=false/policy.kdl",
        );
        logger_on.shutdown().await.unwrap();

        let content_on = std::fs::read_to_string(&path_on).unwrap();
        assert!(
            !content_on.contains("secret_overlay=false"),
            "got: {content_on}"
        );
        assert!(
            content_on.contains("source=%2Fpol%20dir%2Fsecret_overlay%3Dfalse%2Fpolicy.kdl"),
            "got: {content_on}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `policy.error` is a high-severity failure naming the refused
    /// stage; a refused launch carries no `policy_*` fields.
    #[tokio::test]
    async fn policy_error_marks_stage_without_policy_context() {
        let Some(dir) = test_dir() else {
            crate::testutil::skip_unless_required("no write-restricted root for audit fixture");
            return;
        };
        let path = dir.join("audit.jsonl");
        let logger = AuditLogger::to_file(&path).unwrap();
        let ctx = SessionAuditContext::pre_policy(Uuid::now_v7(), "test-component");

        policy_error(&logger, &ctx, "load", "boom");
        logger.shutdown().await.unwrap();

        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("\"event_type\":\"policy.error\""));
        assert!(content.contains("\"severity\":\"high\""));
        assert!(content.contains("\"outcome\":\"failure\""));
        assert!(content.contains("stage=load"));
        assert!(content.contains(&format!("session_id={}", logger.session_id())));
        assert!(content.contains("\"policy_id\":null"), "got: {content}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `session.started` / `session.ended` bracket the relay with the
    /// same correlation id, and the report's outcome words are reused.
    #[tokio::test]
    async fn session_bracket_shares_correlation_and_outcome() {
        let Some(dir) = test_dir() else {
            crate::testutil::skip_unless_required("no write-restricted root for audit fixture");
            return;
        };
        let path = dir.join("audit.jsonl");
        let logger = AuditLogger::to_file(&path).unwrap();
        let ctx = ctx_with_policy("srv");
        let outcome = LaunchOutcome {
            status: "failed",
            detail: Some("auditor relay failed".into()),
            exit_code: Some(1),
        };

        session_started(&logger, &ctx);
        session_ended(&logger, &ctx, &outcome);
        logger.shutdown().await.unwrap();

        let lines = read_events(&path);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("\"event_type\":\"session.started\""));
        assert!(lines[0].contains("\"outcome\":\"success\""));
        assert!(lines[1].contains("\"event_type\":\"session.ended\""));
        assert!(lines[1].contains("\"outcome\":\"failure\""));
        assert!(lines[1].contains("status=failed"));
        assert!(lines[1].contains("exit_code=1"));
        let corr = format!("\"correlation_id\":\"{}\"", ctx.launch_id);
        assert!(lines.iter().all(|l| l.contains(&corr)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A pre-session abort still lands a bracketed record on the file
    /// the session sink would have used, under the launch correlation id.
    #[tokio::test]
    async fn prelaunch_abort_writes_policy_error_bracket() {
        let Some(dir) = test_dir() else {
            crate::testutil::skip_unless_required("no write-restricted root for audit fixture");
            return;
        };
        let path = dir.join("audit.jsonl");
        let ctx = SessionAuditContext::pre_policy(Uuid::now_v7(), "test-component");

        prelaunch_abort(Some(&path), &ctx, Some("bind"), "unknown server 'x'").await;

        let lines = read_events(&path);
        assert_eq!(lines.len(), 3, "got: {lines:?}");
        assert!(lines[0].contains("\"event_type\":\"guard.started\""));
        assert!(lines[1].contains("\"event_type\":\"policy.error\""));
        assert!(lines[1].contains("stage=bind"));
        assert!(lines[2].contains("\"event_type\":\"guard.stopped\""));
        assert!(lines[2].contains("status=aborted"));
        let corr = format!("\"correlation_id\":\"{}\"", ctx.launch_id);
        assert!(lines.iter().all(|l| l.contains(&corr)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `audit.reopened` marks the rotation boundary: a success names
    /// the signal and session, a failure flips the outcome and carries
    /// the error — under the launch correlation either way.
    #[tokio::test]
    async fn audit_reopened_records_signal_and_outcome() {
        let Some(dir) = test_dir() else {
            crate::testutil::skip_unless_required("no write-restricted root for audit fixture");
            return;
        };
        let path = dir.join("audit.jsonl");
        let logger = AuditLogger::to_file(&path).unwrap();
        let ctx = ctx_with_policy("srv");

        logger.log(audit_reopened_event(&ctx, logger.session_id(), None));
        logger.log(audit_reopened_event(
            &ctx,
            logger.session_id(),
            Some("open denied"),
        ));
        logger.shutdown().await.unwrap();

        let lines = read_events(&path);
        assert_eq!(lines.len(), 2, "got: {lines:?}");
        assert!(lines[0].contains("\"event_type\":\"audit.reopened\""));
        assert!(lines[0].contains("\"event_category\":\"system\""));
        assert!(lines[0].contains("\"outcome\":\"success\""));
        assert!(lines[0].contains("signal=sigusr1"));
        assert!(lines[0].contains(&format!("session_id={}", logger.session_id())));
        assert!(lines[1].contains("\"outcome\":\"failure\""));
        assert!(lines[1].contains("error=open denied"), "got: {}", lines[1]);
        let corr = format!("\"correlation_id\":\"{}\"", ctx.launch_id);
        assert!(lines.iter().all(|l| l.contains(&corr)));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

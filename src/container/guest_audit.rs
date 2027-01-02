//! Consistency validation between the guest audit JSONL stream and the
//! guest launch report.
//!
//! Both artifacts are guest-self-reported, so this is not independent
//! attestation. It is still a useful integrity constraint: replacing or
//! truncating one artifact, replaying another launch's audit log, or
//! rewriting the report without also rewriting the audit stream now
//! produces a failed handoff instead of a plausible-looking report.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use crate::audit_log::AUDIT_SCHEMA_VERSION;

/// Largest single audit JSONL line the cross-check accepts. The audit
/// writer bounds free-form wire fields, and policy input itself is
/// bounded; this generous line cap keeps a hostile guest-writable file
/// from turning validation into an unbounded allocation while leaving
/// ample room for the structured enforcement digest.
pub const MAX_GUEST_AUDIT_LINE_BYTES: usize = 8 * 1024 * 1024;

const GRANT_STATES: [&str; 8] = [
    "planned",
    "verified",
    "partially_applied",
    "not_applied",
    "skipped",
    "unknown",
    "failed",
    "not_applicable",
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct PolicyFacts {
    id: String,
    version: String,
    hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ControlFacts {
    id: String,
    mechanism: String,
    state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MechanismFacts {
    requested: String,
    selected: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EnforcementFacts {
    dry_run: bool,
    controls: Vec<ControlFacts>,
    grants: BTreeMap<String, u64>,
    mechanism: Option<MechanismFacts>,
}

/// A process, as the report describes it.
#[derive(Debug, Clone)]
struct WorkerFacts {
    name: String,
    status: String,
    exit_code: Option<i64>,
    /// `None` when nothing was started for it, and for the control worker,
    /// whose enforcement is that of the report.
    enforcement: Option<EnforcementFacts>,
}

#[derive(Debug, Clone)]
struct ReportFacts {
    launch_id: String,
    policy: Option<PolicyFacts>,
    result_status: String,
    result_exit_code: Option<i64>,
    runner_version: String,
    enforcement: EnforcementFacts,
    control_worker: Option<WorkerFacts>,
    /// The others.
    workers: Vec<WorkerFacts>,
}

fn member<'a, 'b>(
    obj: &nojson::RawJsonValue<'a, 'b>,
    name: &str,
) -> Option<nojson::RawJsonValue<'a, 'b>> {
    obj.to_member(name).ok().and_then(|m| m.optional())
}

fn required_member<'a, 'b>(
    obj: &nojson::RawJsonValue<'a, 'b>,
    name: &str,
) -> Result<nojson::RawJsonValue<'a, 'b>, String> {
    member(obj, name).ok_or_else(|| format!("guest report/audit object lacks required '{name}'"))
}

fn object_member<'a, 'b>(
    obj: &nojson::RawJsonValue<'a, 'b>,
    name: &str,
) -> Result<nojson::RawJsonValue<'a, 'b>, String> {
    let value = required_member(obj, name)?;
    if value.kind() != nojson::JsonValueKind::Object {
        return Err(format!("'{name}' is not a JSON object"));
    }
    Ok(value)
}

fn string_member(obj: &nojson::RawJsonValue<'_, '_>, name: &str) -> Option<String> {
    member(obj, name)?
        .to_unquoted_string_str()
        .ok()
        .map(|s| s.into_owned())
        .filter(|s| !s.is_empty())
}

fn required_string(obj: &nojson::RawJsonValue<'_, '_>, name: &str) -> Result<String, String> {
    string_member(obj, name).ok_or_else(|| format!("'{name}' is missing or not a nonempty string"))
}

fn bool_member(obj: &nojson::RawJsonValue<'_, '_>, name: &str) -> Result<bool, String> {
    match member(obj, name).and_then(|v| v.as_boolean_str().ok()) {
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        _ => Err(format!("'{name}' is missing or not a boolean")),
    }
}

fn u64_member(obj: &nojson::RawJsonValue<'_, '_>, name: &str) -> Result<u64, String> {
    member(obj, name)
        .and_then(|v| v.as_number_str().ok().map(str::to_owned))
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| format!("'{name}' is missing or not an unsigned integer"))
}

fn i64_optional_member(
    obj: &nojson::RawJsonValue<'_, '_>,
    name: &str,
) -> Result<Option<i64>, String> {
    let Some(value) = member(obj, name) else {
        return Ok(None);
    };
    let text = value
        .as_number_str()
        .map_err(|_| format!("'{name}' is not a number"))?;
    text.parse::<i64>()
        .map(Some)
        .map_err(|_| format!("'{name}' is not an integer"))
}

fn zero_grant_counts() -> BTreeMap<String, u64> {
    GRANT_STATES
        .iter()
        .map(|state| ((*state).to_string(), 0))
        .collect()
}

fn extract_mechanism(
    parent: &nojson::RawJsonValue<'_, '_>,
) -> Result<Option<MechanismFacts>, String> {
    let Some(value) = member(parent, "mechanism") else {
        return Ok(None);
    };
    if value.kind() == nojson::JsonValueKind::Null {
        return Ok(None);
    }
    if value.kind() != nojson::JsonValueKind::Object {
        return Err("'mechanism' is neither null nor an object".to_string());
    }
    let requested = required_string(&value, "requested")?;
    let selected = string_member(&value, "selected");
    Ok(Some(MechanismFacts {
        requested,
        selected,
    }))
}

fn extract_enforcement_controls(
    parent: &nojson::RawJsonValue<'_, '_>,
) -> Result<Vec<ControlFacts>, String> {
    let controls = required_member(parent, "controls")?;
    let mut out = Vec::new();
    for control in controls
        .to_array()
        .map_err(|_| "'controls' is not an array".to_string())?
    {
        out.push(ControlFacts {
            id: required_string(&control, "id")?,
            mechanism: required_string(&control, "mechanism")?,
            state: required_string(&control, "state")?,
        });
    }
    Ok(out)
}

fn extract_audit_enforcement(
    parent: &nojson::RawJsonValue<'_, '_>,
) -> Result<EnforcementFacts, String> {
    let mut grants = zero_grant_counts();
    let grant_obj = object_member(parent, "grants")?;
    for state in GRANT_STATES {
        let value = u64_member(&grant_obj, state)?;
        grants.insert(state.to_string(), value);
    }
    Ok(EnforcementFacts {
        dry_run: bool_member(parent, "dry_run")?,
        controls: extract_enforcement_controls(parent)?,
        grants,
        mechanism: extract_mechanism(parent)?,
    })
}

fn extract_report_facts(report_text: &str) -> Result<ReportFacts, String> {
    let json = nojson::RawJson::parse(report_text)
        .map_err(|e| format!("guest report is not valid JSON for audit cross-check: {e}"))?;
    let root = json.value();
    if root.kind() != nojson::JsonValueKind::Object {
        return Err("guest report is not a JSON object".to_string());
    }
    let launch_id = required_string(&root, "launch_id")?;
    let runner = object_member(&root, "guest_runner")?;
    let runner_version = required_string(&runner, "version")?;
    let result = object_member(&root, "result")?;
    let result_status = required_string(&result, "status")?;
    let result_exit_code = i64_optional_member(&result, "exit_code")?;

    let policy = match member(&root, "policy") {
        Some(value) if value.kind() == nojson::JsonValueKind::Null => None,
        Some(value) => {
            if value.kind() != nojson::JsonValueKind::Object {
                return Err("guest report 'policy' is neither null nor an object".to_string());
            }
            Some(PolicyFacts {
                id: required_string(&value, "id")?,
                version: required_string(&value, "version")?,
                hash: required_string(&value, "hash")?,
            })
        }
        None => None,
    };

    let dry_run = bool_member(&root, "dry_run")?;
    let mut workers = match member(&root, "workers") {
        Some(workers) => workers
            .to_array()
            .map_err(|_| "guest report 'workers' is not an array".to_string())?
            .map(|worker| extract_worker(&worker, dry_run))
            .collect::<Result<Vec<_>, _>>()?,
        None => Vec::new(),
    }
    .into_iter();

    Ok(ReportFacts {
        launch_id,
        policy,
        result_status,
        result_exit_code,
        runner_version,
        enforcement: extract_report_enforcement(&root, dry_run)?,
        control_worker: workers.next(),
        workers: workers.collect(),
    })
}

fn extract_worker(
    worker: &nojson::RawJsonValue<'_, '_>,
    dry_run: bool,
) -> Result<WorkerFacts, String> {
    let enforcement = match member(worker, "enforcement") {
        Some(value) if value.kind() == nojson::JsonValueKind::Object => {
            Some(extract_report_enforcement(&value, dry_run)?)
        }
        _ => None,
    };
    let exit_code = match member(worker, "exit_code") {
        Some(value) if value.kind() == nojson::JsonValueKind::Null => None,
        _ => i64_optional_member(worker, "exit_code")?,
    };
    Ok(WorkerFacts {
        name: required_string(worker, "name")?,
        status: required_string(worker, "status")?,
        exit_code,
        enforcement,
    })
}

/// The digest the audit log should carry for the `plan` and the
/// `observations` of `parent`: a report, or one of its workers.
fn extract_report_enforcement(
    parent: &nojson::RawJsonValue<'_, '_>,
    dry_run: bool,
) -> Result<EnforcementFacts, String> {
    let plan = object_member(parent, "plan")?;
    let mut observation_states = Vec::new();
    let observations = required_member(parent, "observations")?;
    for observation in observations
        .to_array()
        .map_err(|_| "guest report 'observations' is not an array".to_string())?
    {
        observation_states.push((
            required_string(&observation, "control")?,
            required_string(&observation, "state")?,
        ));
    }

    let mut controls = Vec::new();
    let planned_controls = required_member(&plan, "controls")?;
    for control in planned_controls
        .to_array()
        .map_err(|_| "guest report plan 'controls' is not an array".to_string())?
    {
        let id = required_string(&control, "id")?;
        let planned_state = required_string(&control, "state")?;
        let state = observation_states
            .iter()
            .rfind(|(observed, _)| *observed == id)
            .map(|(_, state)| state.clone())
            .unwrap_or(planned_state);
        controls.push(ControlFacts {
            id,
            mechanism: required_string(&control, "mechanism")?,
            state,
        });
    }

    let mut grants = zero_grant_counts();
    let grant_array = required_member(&plan, "grants")?;
    for grant in grant_array
        .to_array()
        .map_err(|_| "guest report plan 'grants' is not an array".to_string())?
    {
        let state = required_string(&grant, "state")?;
        let Some(count) = grants.get_mut(&state) else {
            return Err(format!(
                "guest report plan grant has unknown state '{state}'"
            ));
        };
        *count += 1;
    }

    Ok(EnforcementFacts {
        dry_run,
        controls,
        grants,
        mechanism: extract_mechanism(&plan)?,
    })
}

/// Whether the audit file is a private one-launch artifact or the
/// shared append log a user may retain across launches. Shared logs can
/// legitimately contain other correlation IDs; those records are not
/// part of this launch's consistency proof, but malformed JSON still
/// fails closed because it makes the evidence stream ambiguous.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestAuditLogScope {
    /// A launch-private audit artifact. Every well-formed record must
    /// belong to the report's launch.
    DedicatedLaunch,
    /// An append-only audit file that may contain other launches.
    /// Well-formed records for other correlation IDs are ignored for
    /// ordering and bracketing, while all records for this launch must
    /// remain complete and ordered.
    SharedAppendLog,
}

#[derive(Default)]
struct AuditScan {
    lines: usize,
    first_event: Option<String>,
    last_event: Option<String>,
    session_id: Option<String>,
    guard_started: usize,
    guard_stopped: usize,
    guard_stopped_details: Option<String>,
    guard_stopped_line: Option<usize>,
    policy_loaded: usize,
    session_started: usize,
    session_ended: usize,
    server_connected: usize,
    server_disconnected: usize,
    server_error: usize,
    guard_started_line: Option<usize>,
    policy_loaded_line: Option<usize>,
    session_started_line: Option<usize>,
    session_ended_line: Option<usize>,
    server_connected_line: Option<usize>,
    server_disconnected_line: Option<usize>,
    server_error_line: Option<usize>,
    enforcement: Vec<EnforcementFacts>,
    /// By worker, in the order of the report.
    workers: Vec<WorkerScan>,
}

/// The records about one process beside the control worker's.
#[derive(Default)]
struct WorkerScan {
    started_line: Option<usize>,
    stopped_line: Option<usize>,
    error_line: Option<usize>,
    exit_code: Option<i64>,
    enforcement: Option<EnforcementFacts>,
}

fn detail_value<'a>(details: &'a str, key: &str) -> Option<&'a str> {
    // `detail=` is free-form and may itself contain spaces. The fields
    // this reads are either before it (`status`, `exit_code`) or are
    // appended after it (`dropped`, `writer_failed`), so scanning the
    // whitespace-delimited tokens is sufficient for these machine-generated
    // keys. Use the final occurrence: the terminal loss counters are
    // appended after any free-form detail text.
    details
        .split_ascii_whitespace()
        .filter_map(|token| token.strip_prefix(key))
        .next_back()
}

fn scan_policy_context(
    scan_line: usize,
    root: &nojson::RawJsonValue<'_, '_>,
    expected: Option<&PolicyFacts>,
    event_type: &str,
) -> Result<(), String> {
    let values = [
        string_member(root, "policy_id"),
        string_member(root, "policy_version"),
        string_member(root, "policy_hash"),
    ];
    if values.iter().all(Option::is_none) {
        if event_type == "policy.loaded" {
            return Err(format!(
                "audit line {scan_line} policy.loaded lacks the effective policy identity"
            ));
        }
        return Ok(());
    }
    let [Some(id), Some(version), Some(hash)] = values else {
        return Err(format!(
            "audit line {scan_line} carries a partial policy identity"
        ));
    };
    let actual = PolicyFacts { id, version, hash };
    match expected {
        Some(expected) if actual == *expected => Ok(()),
        Some(_) => Err(format!(
            "audit line {scan_line} carries a different effective policy identity"
        )),
        None => Err(format!(
            "audit line {scan_line} carries a policy identity but the report carries none"
        )),
    }
}

fn scan_audit_line(
    scan: &mut AuditScan,
    report: &ReportFacts,
    scope: GuestAuditLogScope,
    line_number: usize,
    line: &str,
) -> Result<bool, String> {
    let json = nojson::RawJson::parse(line)
        .map_err(|e| format!("audit line {line_number} is not valid JSON: {e}"))?;
    let root = json.value();
    if root.kind() != nojson::JsonValueKind::Object {
        return Err(format!("audit line {line_number} is not a JSON object"));
    }
    let schema = required_string(&root, "schema_version")?;
    if schema != AUDIT_SCHEMA_VERSION {
        return Err(format!(
            "audit line {line_number} schema_version is '{schema}', expected '{AUDIT_SCHEMA_VERSION}'"
        ));
    }
    let correlation = required_string(&root, "correlation_id")?;
    if correlation != report.launch_id {
        if scope == GuestAuditLogScope::SharedAppendLog {
            return Ok(false);
        }
        return Err(format!(
            "audit line {line_number} belongs to correlation_id '{correlation}', not this launch"
        ));
    }
    let event_id = required_string(&root, "event_id")?;
    if uuid::Uuid::parse_str(&event_id).is_err() {
        return Err(format!("audit line {line_number} has an invalid event_id"));
    }
    if string_member(&root, "timestamp").is_none() {
        return Err(format!("audit line {line_number} has no timestamp"));
    }
    let session_id = required_string(&root, "session_id")?;
    match &scan.session_id {
        Some(expected) if *expected != session_id => {
            return Err(format!(
                "audit line {line_number} mixes session_id values in one launch log"
            ));
        }
        None => scan.session_id = Some(session_id),
        _ => {}
    }
    let guard_version = required_string(&root, "guard_version")?;
    if guard_version != report.runner_version {
        return Err(format!(
            "audit line {line_number} guard_version '{guard_version}' does not match the report runner"
        ));
    }
    let event_type = required_string(&root, "event_type")?;
    scan_policy_context(
        line_number,
        &root,
        report.policy.as_ref(),
        event_type.as_str(),
    )?;

    if scan.first_event.is_none() {
        scan.first_event = Some(event_type.clone());
    }
    scan.last_event = Some(event_type.clone());
    match event_type.as_str() {
        "guard.started" => {
            scan.guard_started += 1;
            scan.guard_started_line = Some(line_number);
            let details = string_member(&root, "details").unwrap_or_default();
            if detail_value(&details, "component=") != Some("mcp-secure-runner") {
                return Err("guard.started is not from mcp-secure-runner".to_string());
            }
        }
        "guard.stopped" => {
            scan.guard_stopped += 1;
            scan.guard_stopped_details = Some(string_member(&root, "details").unwrap_or_default());
            scan.guard_stopped_line = Some(line_number);
        }
        "policy.loaded" => {
            scan.policy_loaded += 1;
            scan.policy_loaded_line = Some(line_number);
        }
        "session.started" => {
            scan.session_started += 1;
            scan.session_started_line = Some(line_number);
        }
        "session.ended" => {
            scan.session_ended += 1;
            scan.session_ended_line = Some(line_number);
        }
        "server.connected" => {
            scan.server_connected += 1;
            scan.server_connected_line = Some(line_number);
        }
        "server.disconnected" => {
            scan.server_disconnected += 1;
            scan.server_disconnected_line = Some(line_number);
        }
        "server.error" => {
            scan.server_error += 1;
            scan.server_error_line = Some(line_number);
        }
        "worker.started" | "worker.stopped" | "worker.error" => {
            scan_worker_event(scan, report, line_number, &root, &event_type)?;
            return Ok(true);
        }
        _ => {
            if let Some(name) = string_member(&root, "worker") {
                worker_index(report, line_number, &name)?;
            }
        }
    }

    if let Some(enforcement) = member(&root, "enforcement") {
        match enforcement.kind() {
            nojson::JsonValueKind::Null => {}
            nojson::JsonValueKind::Object => {
                if !scan.enforcement.is_empty() {
                    return Err(format!(
                        "audit line {line_number} carries a second enforcement digest"
                    ));
                }
                scan.enforcement
                    .push(extract_audit_enforcement(&enforcement)?);
            }
            _ => {
                return Err(format!(
                    "audit line {line_number} enforcement is neither null nor an object"
                ));
            }
        }
    }
    Ok(true)
}

/// Where the report has the worker `name`, `None` for the control worker.
fn worker_index(
    report: &ReportFacts,
    line_number: usize,
    name: &str,
) -> Result<Option<usize>, String> {
    if matches!(&report.control_worker, Some(control) if control.name == name) {
        return Ok(None);
    }
    let at = report.workers.iter().position(|w| w.name == name);
    at.map(Some).ok_or_else(|| {
        format!("audit line {line_number} is about worker '{name}', which the report does not name")
    })
}

fn scan_worker_event(
    scan: &mut AuditScan,
    report: &ReportFacts,
    line_number: usize,
    root: &nojson::RawJsonValue<'_, '_>,
    event_type: &str,
) -> Result<(), String> {
    let name = required_string(root, "worker")?;
    let Some(at) = worker_index(report, line_number, &name)? else {
        return Err(format!(
            "audit line {line_number} has '{event_type}' for the control worker"
        ));
    };
    scan.workers
        .resize_with(report.workers.len(), WorkerScan::default);
    let worker = &mut scan.workers[at];
    let line = match event_type {
        "worker.started" => &mut worker.started_line,
        "worker.stopped" => &mut worker.stopped_line,
        _ => &mut worker.error_line,
    };
    if line.replace(line_number).is_some() {
        return Err(format!(
            "audit line {line_number} has a second '{event_type}' for worker '{name}'"
        ));
    }
    if event_type == "worker.stopped" {
        let details = string_member(root, "details").unwrap_or_default();
        worker.exit_code = detail_value(&details, "exit_code=").and_then(|s| s.parse().ok());
    }
    if let Some(enforcement) = member(root, "enforcement")
        && enforcement.kind() != nojson::JsonValueKind::Null
    {
        if worker.enforcement.is_some() {
            return Err(format!(
                "audit line {line_number} carries a second enforcement digest for worker '{name}'"
            ));
        }
        worker.enforcement = Some(extract_audit_enforcement(&enforcement)?);
    }
    Ok(())
}

/// The control worker ends as the session does. When a session fails that had
/// started, its process is only gone, with an exit code of its own: see
/// `LaunchReport::finish`.
fn check_control_worker(report: &ReportFacts, session_started: bool) -> Result<(), String> {
    let Some(worker) = &report.control_worker else {
        return Ok(());
    };
    let gone = report.result_status == "failed" && session_started;
    let expected = match report.result_status.as_str() {
        "running" => "running",
        "failed" if !session_started => "failed",
        _ => "exited",
    };
    if worker.status != expected || (!gone && worker.exit_code != report.result_exit_code) {
        return Err(format!(
            "the end of the control worker '{}' does not match the report result",
            worker.name
        ));
    }
    if worker.enforcement.is_some() {
        return Err(format!(
            "the control worker '{}' has an enforcement beside that of the report",
            worker.name
        ));
    }
    Ok(())
}

/// Each worker has the records its status in the report stands for, within
/// the session.
fn finish_workers(scan: &AuditScan, report: &ReportFacts) -> Result<(), String> {
    let none = WorkerScan::default();
    for (at, worker) in report.workers.iter().enumerate() {
        let found = scan.workers.get(at).unwrap_or(&none);
        let name = &worker.name;
        let lines = (found.started_line, found.stopped_line, found.error_line);
        let (first, last) = match (worker.status.as_str(), lines) {
            ("not_started", (None, None, None)) => continue,
            ("exited", (Some(first), Some(last), None)) => (first, last),
            ("failed", (None, None, Some(line))) => (line, line),
            (status, _) => {
                return Err(format!(
                    "the report says worker '{name}' is '{status}', but the audit log has other \
                     records for it"
                ));
            }
        };
        if first > last {
            return Err(format!(
                "audit lifecycle ordering violation: worker '{name}' stopped before it started"
            ));
        }
        let (Some(connected), Some(disconnected)) =
            (scan.server_connected_line, scan.server_disconnected_line)
        else {
            return Err(format!(
                "the audit log has records of worker '{name}', but no session"
            ));
        };
        if first < connected || last > disconnected {
            return Err(format!(
                "audit lifecycle ordering violation: a record of worker '{name}' is outside the \
                 session"
            ));
        }
        if worker.status == "exited" && found.exit_code != worker.exit_code {
            return Err(format!(
                "the exit code of worker '{name}' does not match the report"
            ));
        }
        if found.enforcement != worker.enforcement {
            return Err(format!(
                "the audit enforcement digest of worker '{name}' does not match the guest report"
            ));
        }
    }
    Ok(())
}

fn compare_order(first: Option<usize>, second: Option<usize>, what: &str) -> Result<(), String> {
    if let (Some(first), Some(second)) = (first, second)
        && first >= second
    {
        return Err(format!("audit lifecycle ordering violation: {what}"));
    }
    Ok(())
}

fn finish_scan(scan: AuditScan, report: &ReportFacts) -> Result<(), String> {
    if scan.lines == 0 {
        return Err("guest audit log carries no records for this launch".to_string());
    }
    if scan.first_event.as_deref() != Some("guard.started") {
        return Err("guest audit log does not start with guard.started".to_string());
    }
    if scan.last_event.as_deref() != Some("guard.stopped") {
        return Err("guest audit log does not end with guard.stopped".to_string());
    }
    if scan.guard_started != 1 || scan.guard_stopped != 1 {
        return Err("guest audit log must contain exactly one guard start/stop pair".to_string());
    }
    if scan.session_started != scan.session_ended
        || scan.session_started != scan.server_connected
        || scan.session_started != scan.server_disconnected
    {
        return Err("guest audit session/server lifecycle brackets are inconsistent".to_string());
    }
    if scan.session_started > 1 || scan.server_error > 1 {
        return Err("guest audit log contains duplicate session lifecycle records".to_string());
    }
    if scan.session_started == 1 && scan.server_error == 1 {
        return Err(
            "guest audit log mixes server.connected and server.error launch records".to_string(),
        );
    }
    if report.result_status == "exited" && scan.session_started != 1 {
        return Err(
            "report says the workload exited, but the audit log has no completed session"
                .to_string(),
        );
    }

    compare_order(
        scan.guard_started_line,
        scan.policy_loaded_line,
        "guard.started must precede policy.loaded",
    )?;
    compare_order(
        scan.policy_loaded_line,
        scan.session_started_line,
        "policy.loaded must precede session.started",
    )?;
    compare_order(
        scan.session_started_line,
        scan.server_connected_line,
        "session.started must precede server.connected",
    )?;
    compare_order(
        scan.server_connected_line,
        scan.server_disconnected_line,
        "server.connected must precede server.disconnected",
    )?;
    compare_order(
        scan.server_disconnected_line,
        scan.session_ended_line,
        "server.disconnected must precede session.ended",
    )?;
    compare_order(
        scan.session_ended_line,
        scan.guard_stopped_line,
        "session.ended must precede guard.stopped",
    )?;
    compare_order(
        scan.policy_loaded_line,
        scan.server_error_line,
        "policy.loaded must precede server.error",
    )?;

    match (&report.policy, scan.policy_loaded) {
        (Some(_), 1) => {}
        (Some(_), _) => {
            return Err(
                "report carries an effective policy but audit lacks exactly one policy.loaded"
                    .to_string(),
            );
        }
        (None, 0) => {}
        (None, _) => {
            return Err(
                "audit carries policy.loaded but the report has no effective policy".to_string(),
            );
        }
    }

    let details = scan
        .guard_stopped_details
        .as_deref()
        .ok_or_else(|| "guest audit log lacks guard.stopped details".to_string())?;
    if detail_value(details, "component=") != Some("mcp-secure-runner") {
        return Err("guard.stopped is not from mcp-secure-runner".to_string());
    }
    if detail_value(details, "dropped=") != Some("0")
        || detail_value(details, "writer_failed=") != Some("false")
    {
        return Err("guest audit log reports dropped records or a writer failure".to_string());
    }
    let audit_status = detail_value(details, "status=")
        .ok_or_else(|| "guard.stopped carries no status".to_string())?;
    let prelaunch_aborted = report.result_status == "failed"
        && audit_status == "aborted"
        && scan.session_started == 0
        && scan.server_error == 0;
    if audit_status != report.result_status && !prelaunch_aborted {
        return Err(format!(
            "guard.stopped status '{audit_status}' does not match report result '{}'",
            report.result_status
        ));
    }
    let audit_exit = detail_value(details, "exit_code=")
        .map(|s| {
            s.parse::<i64>()
                .map_err(|_| "guard.stopped exit_code is not an integer".to_string())
        })
        .transpose()?;
    if audit_exit != report.result_exit_code {
        return Err("guard.stopped exit_code does not match the report result".to_string());
    }

    match scan.enforcement.len() {
        0 => {
            if scan.server_connected != 0 || scan.server_error != 0 {
                return Err(
                    "audit launch record lacks its structured enforcement digest".to_string(),
                );
            }
        }
        1 => {
            if scan.enforcement[0] != report.enforcement {
                return Err(
                    "audit enforcement digest does not match the guest report plan/observations"
                        .to_string(),
                );
            }
        }
        _ => {
            return Err("guest audit log contains multiple enforcement digests".to_string());
        }
    }
    check_control_worker(report, scan.session_started == 1)?;
    finish_workers(&scan, report)
}

fn for_each_limited_line<R: Read>(
    mut reader: R,
    mut consume: impl FnMut(usize, &str) -> Result<(), String>,
) -> Result<(), String> {
    let mut chunk = [0u8; 8192];
    let mut line = Vec::new();
    let mut line_number = 0usize;

    fn finish_line(
        line: &mut Vec<u8>,
        line_number: &mut usize,
        consume: &mut impl FnMut(usize, &str) -> Result<(), String>,
    ) -> Result<(), String> {
        *line_number += 1;
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        let text = std::str::from_utf8(line)
            .map_err(|e| format!("audit line {line_number} is not UTF-8: {e}"))?;
        consume(*line_number, text)?;
        line.clear();
        Ok(())
    }

    loop {
        let read = reader
            .read(&mut chunk)
            .map_err(|e| format!("could not read guest audit log: {e}"))?;
        if read == 0 {
            break;
        }
        for byte in &chunk[..read] {
            if *byte == b'\n' {
                finish_line(&mut line, &mut line_number, &mut consume)?;
            } else {
                if line.len() >= MAX_GUEST_AUDIT_LINE_BYTES {
                    return Err(format!(
                        "audit line {} exceeds the {MAX_GUEST_AUDIT_LINE_BYTES}-byte limit",
                        line_number + 1
                    ));
                }
                line.push(*byte);
            }
        }
    }
    if !line.is_empty() {
        finish_line(&mut line, &mut line_number, &mut consume)?;
    }
    Ok(())
}

/// Validate a guest audit stream against the already authenticated guest
/// report JSON. `reader` is streamed, so total log size is not held in
/// memory; individual lines remain bounded by [`MAX_GUEST_AUDIT_LINE_BYTES`].
pub fn validate_guest_audit_report<R: Read>(
    reader: R,
    report_text: &str,
    scope: GuestAuditLogScope,
) -> Result<(), String> {
    let report = extract_report_facts(report_text)?;
    let mut scan = AuditScan::default();
    for_each_limited_line(reader, |line_number, line| {
        if scan_audit_line(&mut scan, &report, scope, line_number, line)? {
            scan.lines += 1;
        }
        Ok(())
    })?;
    finish_scan(scan, &report)
}

/// Open and validate the guest audit file without following a symlinked
/// final component. The directory is guest-writable evidence output, so
/// the same final-entry discipline as the report channel applies.
pub fn validate_guest_audit_report_file(
    path: &Path,
    report_text: &str,
    scope: GuestAuditLogScope,
) -> Result<(), String> {
    // `open_file_pinned` refuses a symlink/reparse-point final component
    // without a check/open race on both Unix and Windows. The directory is
    // guest-writable evidence output, so the same final-entry discipline as
    // the report channel applies.
    let (file, _identity) = crate::fspriv::open_file_pinned(path)
        .map_err(|e| format!("guest audit log is missing, unsafe, or unreadable: {e}"))?;
    validate_guest_audit_report(file, report_text, scope)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAUNCH_ID: &str = "018f5f22-1111-7000-8000-000000000001";
    const RUNNER_VERSION: &str = "0.5.2";
    const RUNNER_SHA256: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn report_json(result_status: &str, exit_code: Option<i64>) -> String {
        let exit = exit_code
            .map(|code| code.to_string())
            .unwrap_or_else(|| "null".to_string());
        format!(
            r#"{{"schema_version":"1","launch_id":"{LAUNCH_ID}","created_at":"2026-01-01T00:00:00.000Z","target":{{}},"policy":{{"id":"default","version":"1","hash":"abc123"}},"dry_run":false,"allow_replaceable_paths":false,"plan":{{"controls":[{{"id":"os.fs","layer":"os","mechanism":"landlock","state":"planned","reason":null}}],"grants":[{{"subject":{{"kind":"private_tmpdir"}},"origin":"runtime","state":"verified","reason":null}}],"tools":[],"limitations":[],"egress_layers":null,"mechanism":null}},"observations":[{{"control":"os.fs","state":"verified","basis":"mechanism_result","phase":"spawn","reason":null}}],"result":{{"status":"{result_status}","detail":null,"exit_code":{exit}}},"code_identity":null,"guest_runner":{{"version":"{RUNNER_VERSION}","capabilities":["guest-report-1","guest-report-auth-1"],"sha256":"{RUNNER_SHA256}"}},"guest":null,"isolation":null,"correction_candidates":null}}"#
        )
    }

    fn audit_line(event_type: &str, details: Option<&str>, enforcement: Option<&str>) -> String {
        let details = details
            .map(|d| format!("\"{d}\""))
            .unwrap_or_else(|| "null".to_string());
        let enforcement = enforcement.unwrap_or("null");
        format!(
            r#"{{"schema_version":"2.0","timestamp":"2026-01-01T00:00:00.000Z","event_id":"018f5f22-1111-7000-8000-000000000002","correlation_id":"{LAUNCH_ID}","parent_event_id":null,"session_id":"session-1","event_type":"{event_type}","event_category":"session","severity":"info","severity_id":1,"outcome":"success","action":"observed","target_server":null,"target_tool":null,"request_id":null,"policy_id":"default","policy_version":"1","policy_hash":"abc123","details":{details},"enforcement":{enforcement},"guard_version":"{RUNNER_VERSION}"}}"#
        )
    }

    fn enforcement_digest(control_state: &str) -> String {
        format!(
            r#"{{"backend":"landlock+seccomp","dry_run":false,"restriction":"fully_enforced","controls_applied":1,"controls":[{{"id":"os.fs","mechanism":"landlock","state":"{control_state}"}}],"grants":{{"planned":0,"verified":1,"partially_applied":0,"not_applied":0,"skipped":0,"unknown":0,"failed":0,"not_applicable":0}},"skipped_grants":[],"mechanism":null,"psec":null}}"#
        )
    }

    fn consistent_audit() -> String {
        let enforcement = enforcement_digest("verified");
        [
            audit_line(
                "guard.started",
                Some("component=mcp-secure-runner pid=1 session_id=session-1"),
                None,
            ),
            audit_line("policy.loaded", Some("version=1 hash=abc123 fail_on=high session_id=session-1 source=policy.kdl"), None),
            audit_line("session.started", Some("session_id=session-1"), None),
            audit_line("server.connected", Some("session_id=session-1"), Some(&enforcement)),
            audit_line("server.disconnected", Some("reason=child_exited session_id=session-1 exit_code=0"), None),
            audit_line("session.ended", Some("session_id=session-1 status=exited exit_code=0"), None),
            audit_line("guard.stopped", Some("component=mcp-secure-runner session_id=session-1 status=exited exit_code=0 dropped=0 writer_failed=false"), None),
        ]
        .join("\n")
            + "\n"
    }

    #[test]
    fn consistent_audit_and_report_pass() {
        validate_guest_audit_report(
            consistent_audit().as_bytes(),
            &report_json("exited", Some(0)),
            GuestAuditLogScope::DedicatedLaunch,
        )
        .unwrap();
    }

    /// `a` is the control worker, `b` the other one.
    fn report_with_worker(status: &str, exit_code: &str, enforcement: bool) -> String {
        let enforcement = if enforcement {
            r#"{"backend":"landlock+seccomp","plan":{"controls":[{"id":"os.fs","layer":"os","mechanism":"landlock","state":"planned","reason":null}],"grants":[{"subject":{"kind":"private_tmpdir"},"origin":"runtime","state":"verified","reason":null}],"mechanism":null},"observations":[{"control":"os.fs","state":"verified"}]}"#
        } else {
            "null"
        };
        let report = report_json("exited", Some(0));
        let workers = format!(
            r#""workers":[{{"name":"a","control":true,"tools":["a"],"status":"exited","exit_code":0,"enforcement":null}},{{"name":"b","control":false,"tools":["b"],"status":"{status}","exit_code":{exit_code},"enforcement":{enforcement}}}],"result":"#
        );
        report.replacen("\"result\":", &workers, 1)
    }

    fn worker_line(
        event_type: &str,
        worker: &str,
        rest: &str,
        enforcement: Option<&str>,
    ) -> String {
        let details = format!("session_id=session-1{rest}");
        audit_line(event_type, Some(&details), enforcement).replacen(
            "\"event_type\"",
            &format!("\"worker\":\"{worker}\",\"event_type\""),
            1,
        )
    }

    /// `events` go between `server.connected` and `server.disconnected`.
    fn check_workers(events: &[String], report: &str) -> Result<(), String> {
        let mut rows: Vec<_> = consistent_audit().lines().map(str::to_string).collect();
        rows.splice(4..4, events.iter().cloned());
        let audit = rows.join("\n") + "\n";
        validate_guest_audit_report(
            audit.as_bytes(),
            report,
            GuestAuditLogScope::DedicatedLaunch,
        )
    }

    #[test]
    fn each_worker_has_the_records_of_its_status() {
        let digest = enforcement_digest("verified");
        let started = worker_line("worker.started", "b", "", Some(&digest));
        let stopped = worker_line("worker.stopped", "b", " exit_code=3", None);
        let error = worker_line("worker.error", "b", " no such file", None);
        let call = worker_line("tool.call", "b", "", None);
        let not_started = report_with_worker("not_started", "null", false);
        let exited = report_with_worker("exited", "3", true);
        let failed = report_with_worker("failed", "null", false);

        check_workers(&[], &not_started).unwrap();
        check_workers(&[started.clone(), call, stopped.clone()], &exited).unwrap();
        check_workers(std::slice::from_ref(&error), &failed).unwrap();

        let refused = [
            (vec![], &exited, "other records"),
            (vec![], &failed, "other records"),
            (vec![error.clone()], &not_started, "other records"),
            (vec![started.clone()], &exited, "other records"),
            (
                vec![started.clone(), stopped.clone(), error],
                &exited,
                "other records",
            ),
            (
                vec![stopped.clone(), started.clone()],
                &exited,
                "stopped before",
            ),
            (
                vec![started.clone(), stopped.clone(), stopped.clone()],
                &exited,
                "a second 'worker.stopped'",
            ),
            (
                vec![
                    started.clone(),
                    stopped.replace("exit_code=3", "exit_code=0"),
                ],
                &exited,
                "exit code",
            ),
            (
                vec![
                    started.replace("\"state\":\"verified\"", "\"state\":\"planned\""),
                    stopped.clone(),
                ],
                &exited,
                "digest",
            ),
        ];
        for (events, report, reason) in refused {
            let err = check_workers(&events, report).unwrap_err();
            assert!(err.contains(reason), "{reason}: {err}");
        }

        // Outside the session.
        let mut rows: Vec<_> = consistent_audit().lines().map(str::to_string).collect();
        rows.insert(3, started);
        rows.insert(5, stopped);
        let err = validate_guest_audit_report(
            (rows.join("\n") + "\n").as_bytes(),
            &exited,
            GuestAuditLogScope::DedicatedLaunch,
        )
        .unwrap_err();
        assert!(err.contains("outside the session"), "{err}");
    }

    #[test]
    fn the_control_worker_ends_as_the_session_does() {
        let session = report_with_worker("not_started", "null", false);
        let control = r#""status":"exited","exit_code":0,"enforcement":null"#;
        assert!(session.contains(control));
        for other in [
            r#""status":"failed","exit_code":0,"enforcement":null"#,
            r#""status":"exited","exit_code":99,"enforcement":null"#,
            r#""status":"exited","exit_code":null,"enforcement":null"#,
        ] {
            let err = check_workers(&[], &session.replacen(control, other, 1)).unwrap_err();
            assert!(err.contains("the end of the control worker"), "{err}");
        }
        let own = report_with_worker("exited", "3", true);
        let (_, own) = own.split_once(r#""exit_code":3,"#).unwrap();
        let (own, _) = own.split_once("}],\"result\"").unwrap();
        let other = format!(r#""status":"exited","exit_code":0,{own}"#);
        let err = check_workers(&[], &session.replacen(control, &other, 1)).unwrap_err();
        assert!(err.contains("enforcement beside"), "{err}");

        let mut report = extract_report_facts(&session).unwrap();
        report.result_status = "interrupted".to_string();
        check_control_worker(&report, true).unwrap();

        // A session that failed after its start leaves the code of the
        // process, and one that never started has none.
        report.result_status = "failed".to_string();
        report.result_exit_code = Some(1);
        check_control_worker(&report, true).unwrap();
        check_control_worker(&report, false).unwrap_err();
        let control = report.control_worker.as_mut().unwrap();
        control.status = "failed".to_string();
        control.exit_code = Some(1);
        check_control_worker(&report, false).unwrap();
        check_control_worker(&report, true).unwrap_err();
    }

    #[test]
    fn a_record_of_an_unknown_process_fails() {
        let report = report_with_worker("not_started", "null", false);
        for kind in ["worker.started", "worker.stopped", "worker.error"] {
            for (worker, report, reason) in [
                ("c", &report, "does not name"),
                ("a", &report, "for the control worker"),
                ("b", &report_json("exited", Some(0)), "does not name"),
            ] {
                let err =
                    check_workers(&[worker_line(kind, worker, "", None)], report).unwrap_err();
                assert!(err.contains(reason), "{err}");
            }
        }
        let err = check_workers(&[worker_line("tool.call", "c", "", None)], &report).unwrap_err();
        assert!(err.contains("does not name"), "{err}");
    }

    #[test]
    fn policy_loaded_without_policy_identity_fails() {
        let mut rows = consistent_audit()
            .lines()
            .map(str::to_string)
            .collect::<Vec<_>>();
        rows[1] = rows[1].replace(
            "\"policy_id\":\"default\",\"policy_version\":\"1\",\"policy_hash\":\"abc123\"",
            "\"policy_id\":null,\"policy_version\":null,\"policy_hash\":null",
        );
        let audit = rows.join("\n") + "\n";
        let err = validate_guest_audit_report(
            audit.as_bytes(),
            &report_json("exited", Some(0)),
            GuestAuditLogScope::DedicatedLaunch,
        )
        .unwrap_err();
        assert!(
            err.contains("policy.loaded lacks the effective policy identity"),
            "{err}"
        );
    }

    #[test]
    fn policy_free_guard_started_before_policy_load_is_allowed() {
        let mut rows = consistent_audit()
            .lines()
            .map(str::to_string)
            .collect::<Vec<_>>();
        rows[0] = rows[0].replace(
            "\"policy_id\":\"default\",\"policy_version\":\"1\",\"policy_hash\":\"abc123\"",
            "\"policy_id\":null,\"policy_version\":null,\"policy_hash\":null",
        );
        let audit = rows.join("\n") + "\n";
        validate_guest_audit_report(
            audit.as_bytes(),
            &report_json("exited", Some(0)),
            GuestAuditLogScope::DedicatedLaunch,
        )
        .unwrap();
    }

    #[test]
    fn wrong_correlation_id_fails() {
        let audit = consistent_audit().replace(LAUNCH_ID, "018f5f22-1111-7000-8000-000000000099");
        let err = validate_guest_audit_report(
            audit.as_bytes(),
            &report_json("exited", Some(0)),
            GuestAuditLogScope::DedicatedLaunch,
        )
        .unwrap_err();
        assert!(err.contains("correlation_id"), "{err}");
    }

    #[test]
    fn truncated_without_guard_stop_fails() {
        let audit = consistent_audit()
            .lines()
            .take(6)
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let err = validate_guest_audit_report(
            audit.as_bytes(),
            &report_json("exited", Some(0)),
            GuestAuditLogScope::DedicatedLaunch,
        )
        .unwrap_err();
        assert!(err.contains("guard.stopped"), "{err}");
    }

    #[test]
    fn terminal_status_mismatch_fails() {
        let audit = consistent_audit().replace("status=exited", "status=failed");
        let err = validate_guest_audit_report(
            audit.as_bytes(),
            &report_json("exited", Some(0)),
            GuestAuditLogScope::DedicatedLaunch,
        )
        .unwrap_err();
        assert!(err.contains("does not match report result"), "{err}");
    }

    #[test]
    fn enforcement_control_mismatch_fails() {
        let wrong = enforcement_digest("planned");
        let audit = consistent_audit().replace(&enforcement_digest("verified"), &wrong);
        let err = validate_guest_audit_report(
            audit.as_bytes(),
            &report_json("exited", Some(0)),
            GuestAuditLogScope::DedicatedLaunch,
        )
        .unwrap_err();
        assert!(err.contains("enforcement digest"), "{err}");
    }

    #[test]
    fn second_enforcement_digest_fails_when_scanned() {
        let enforcement = enforcement_digest("verified");
        let mut rows = consistent_audit()
            .lines()
            .map(str::to_string)
            .collect::<Vec<_>>();
        rows[4] = audit_line(
            "server.disconnected",
            Some("reason=child_exited session_id=session-1 exit_code=0"),
            Some(&enforcement),
        );
        let audit = rows.join("\n") + "\n";
        let err = validate_guest_audit_report(
            audit.as_bytes(),
            &report_json("exited", Some(0)),
            GuestAuditLogScope::DedicatedLaunch,
        )
        .unwrap_err();
        assert!(err.contains("second enforcement digest"), "{err}");
    }

    #[test]
    fn audit_writer_loss_fails() {
        let audit = consistent_audit().replace("writer_failed=false", "writer_failed=true");
        let err = validate_guest_audit_report(
            audit.as_bytes(),
            &report_json("exited", Some(0)),
            GuestAuditLogScope::DedicatedLaunch,
        )
        .unwrap_err();
        assert!(err.contains("dropped records or a writer failure"), "{err}");
    }

    #[test]
    fn prelaunch_abort_status_is_consistent_with_failed_report() {
        let audit = [
            audit_line(
                "guard.started",
                Some("component=mcp-secure-runner pid=1 session_id=session-1"),
                None,
            )
            .replace(
                "\"policy_id\":\"default\",\"policy_version\":\"1\",\"policy_hash\":\"abc123\"",
                "\"policy_id\":null,\"policy_version\":null,\"policy_hash\":null",
            ),
            audit_line("guard.stopped", Some("component=mcp-secure-runner session_id=session-1 status=aborted exit_code=1 dropped=0 writer_failed=false"), None)
                .replace(
                    "\"policy_id\":\"default\",\"policy_version\":\"1\",\"policy_hash\":\"abc123\"",
                    "\"policy_id\":null,\"policy_version\":null,\"policy_hash\":null",
                ),
        ]
        .join("\n")
            + "\n";
        let report = report_json("failed", Some(1)).replace(
            "\"policy\":{\"id\":\"default\",\"version\":\"1\",\"hash\":\"abc123\"}",
            "\"policy\":null",
        );
        validate_guest_audit_report(
            audit.as_bytes(),
            &report,
            GuestAuditLogScope::DedicatedLaunch,
        )
        .unwrap();
    }

    #[test]
    fn mixed_session_ids_fail() {
        let audit = consistent_audit().replacen(
            "\"session_id\":\"session-1\"",
            "\"session_id\":\"session-2\"",
            2,
        );
        let err = validate_guest_audit_report(
            audit.as_bytes(),
            &report_json("exited", Some(0)),
            GuestAuditLogScope::DedicatedLaunch,
        )
        .unwrap_err();
        assert!(err.contains("mixes session_id"), "{err}");
    }
    #[test]
    fn shared_append_log_ignores_other_launch_records() {
        let foreign = consistent_audit().replace(LAUNCH_ID, "018f5f22-1111-7000-8000-000000000099");
        let audit = format!("{foreign}{}{foreign}", consistent_audit());
        validate_guest_audit_report(
            audit.as_bytes(),
            &report_json("exited", Some(0)),
            GuestAuditLogScope::SharedAppendLog,
        )
        .unwrap();
        let err = validate_guest_audit_report(
            audit.as_bytes(),
            &report_json("exited", Some(0)),
            GuestAuditLogScope::DedicatedLaunch,
        )
        .unwrap_err();
        assert!(err.contains("correlation_id"), "{err}");
    }

    #[test]
    fn malformed_shared_log_line_fails_closed() {
        let mut audit = consistent_audit();
        audit.push_str("{not-json\n");
        let err = validate_guest_audit_report(
            audit.as_bytes(),
            &report_json("exited", Some(0)),
            GuestAuditLogScope::SharedAppendLog,
        )
        .unwrap_err();
        assert!(err.contains("not valid JSON"), "{err}");
    }

    #[test]
    fn server_error_failure_bracket_is_consistent() {
        let enforcement = enforcement_digest("verified");
        let audit = [
            audit_line(
                "guard.started",
                Some("component=mcp-secure-runner pid=1 session_id=session-1"),
                None,
            ),
            audit_line(
                "policy.loaded",
                Some("version=1 hash=abc123 fail_on=high session_id=session-1 source=policy.kdl"),
                None,
            ),
            audit_line(
                "server.error",
                Some("session_id=session-1 spawn failed"),
                Some(&enforcement),
            ),
            audit_line(
                "guard.stopped",
                Some("component=mcp-secure-runner session_id=session-1 status=failed exit_code=1 dropped=0 writer_failed=false"),
                None,
            ),
        ]
        .join("\n")
            + "\n";
        validate_guest_audit_report(
            audit.as_bytes(),
            &report_json("failed", Some(1)),
            GuestAuditLogScope::DedicatedLaunch,
        )
        .unwrap();
    }

    #[test]
    fn inverted_session_close_order_fails() {
        let lines = consistent_audit();
        let mut rows = lines.lines().map(str::to_string).collect::<Vec<_>>();
        rows.swap(4, 5);
        let audit = rows.join("\n") + "\n";
        let err = validate_guest_audit_report(
            audit.as_bytes(),
            &report_json("exited", Some(0)),
            GuestAuditLogScope::DedicatedLaunch,
        )
        .unwrap_err();
        assert!(err.contains("lifecycle ordering"), "{err}");
    }
}

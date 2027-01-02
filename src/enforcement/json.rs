//! JSON serialization of the launch-report model and `plan`
//! diagnostics via `nojson` (same style as `audit_log`).

use super::check::{
    CheckReport, MigrationRecord, PinResult, PolicyWarningRecord, ReviewMarkerRecord,
};
use super::model::*;
use super::plan::{PlanCheck, PlanReport};

// ---------------------------------------------------------------------------
// JSON serialization (nojson — same style as audit_log.rs)
// ---------------------------------------------------------------------------

/// Outputs the JSON literal `null`.
pub(super) struct JsonNull;

impl nojson::DisplayJson for JsonNull {
    fn fmt(&self, f: &mut nojson::JsonFormatter<'_, '_>) -> std::fmt::Result {
        write!(f.inner_mut(), "null")
    }
}

/// Emits already-validated JSON text verbatim. Used to embed the guest
/// report inside the host report without re-interpreting its content —
/// the caller must have parsed the text before reaching for this.
struct JsonRaw<'a>(&'a str);

impl nojson::DisplayJson for JsonRaw<'_> {
    fn fmt(&self, f: &mut nojson::JsonFormatter<'_, '_>) -> std::fmt::Result {
        write!(f.inner_mut(), "{}", self.0)
    }
}

fn write_runner_identity(
    f: &mut nojson::JsonObjectFormatter<'_, '_, '_>,
    r: &GuestRunnerIdentity,
) -> std::fmt::Result {
    f.member("version", r.version.as_str())?;
    f.member(
        "capabilities",
        nojson::array(|f| {
            for c in &r.capabilities {
                f.element(c.as_str())?;
            }
            Ok(())
        }),
    )?;
    f.member("sha256", r.sha256.as_str())
}

fn write_guest_link(
    f: &mut nojson::JsonObjectFormatter<'_, '_, '_>,
    g: &GuestReportLink,
) -> std::fmt::Result {
    f.member("state", g.state.as_str())?;
    match &g.detail {
        Some(d) => f.member("detail", d.as_str()),
        None => f.member("detail", JsonNull),
    }?;
    match &g.runner {
        Some(r) => f.member("runner", nojson::object(|f| write_runner_identity(f, r))),
        None => f.member("runner", JsonNull),
    }?;
    match &g.report_json {
        Some(j) => f.member("report", JsonRaw(j.as_str())),
        None => f.member("report", JsonNull),
    }
}

fn write_isolation(
    f: &mut nojson::JsonObjectFormatter<'_, '_, '_>,
    i: &IsolationRecord,
) -> std::fmt::Result {
    f.member("configured", i.configured.name())?;
    match i.verified {
        Some(v) => f.member("verified", v.name()),
        None => f.member("verified", JsonNull),
    }?;
    match i.unit {
        Some(u) => f.member("unit", u.name()),
        None => f.member("unit", JsonNull),
    }?;
    match &i.unit_id {
        Some(id) => f.member("unit_id", id.as_str()),
        None => f.member("unit_id", JsonNull),
    }?;
    match &i.detail {
        Some(d) => f.member("detail", d.as_str()),
        None => f.member("detail", JsonNull),
    }
}

fn write_correction_candidates(
    f: &mut nojson::JsonObjectFormatter<'_, '_, '_>,
    c: &CorrectionCandidates,
) -> std::fmt::Result {
    f.member(
        "unused_tools",
        nojson::array(|f| {
            for t in &c.unused_tools {
                f.element(t.as_str())?;
            }
            Ok(())
        }),
    )?;
    f.member(
        "denied_targets",
        nojson::array(|f| {
            for d in &c.denied_targets {
                f.element(nojson::object(|o| {
                    o.member("tool", d.tool.as_str())?;
                    o.member("reason", d.reason.as_str())
                }))?;
            }
            Ok(())
        }),
    )?;
    f.member("basis", c.basis.as_str())
}

fn write_control(
    f: &mut nojson::JsonObjectFormatter<'_, '_, '_>,
    c: &PlannedControl,
) -> std::fmt::Result {
    f.member("id", c.id)?;
    f.member("layer", c.layer.as_str())?;
    f.member("mechanism", c.mechanism)?;
    f.member("state", c.state.as_str())?;
    match &c.reason {
        Some(r) => f.member("reason", r.as_str()),
        None => f.member("reason", JsonNull),
    }
}

fn write_subject(
    f: &mut nojson::JsonObjectFormatter<'_, '_, '_>,
    s: &GrantSubject,
) -> std::fmt::Result {
    match s {
        GrantSubject::FsPath { path, access } => {
            f.member("kind", "fs_path")?;
            f.member("path", path.as_str())?;
            f.member("access", access.as_str())
        }
        GrantSubject::TcpConnect { port } => {
            f.member("kind", "tcp_connect")?;
            f.member("port", *port)
        }
        GrantSubject::Capability { name } => {
            f.member("kind", "capability")?;
            f.member("name", name.as_str())
        }
        GrantSubject::Syscall { name } => {
            f.member("kind", "syscall")?;
            f.member("name", name.as_str())
        }
        GrantSubject::PrivateTmpdir => f.member("kind", "private_tmpdir"),
        GrantSubject::Rule { kind, name } => {
            f.member("kind", *kind)?;
            f.member("name", name.as_str())
        }
    }
}

fn write_grant(
    f: &mut nojson::JsonObjectFormatter<'_, '_, '_>,
    g: &ProcessGrant,
) -> std::fmt::Result {
    f.member("subject", nojson::object(|o| write_subject(o, &g.subject)))?;
    match &g.origin {
        GrantOrigin::Tool(name) => {
            f.member(
                "origin",
                nojson::object(|o| {
                    o.member("kind", "tool")?;
                    o.member("name", name.as_str())
                }),
            )?;
        }
        origin => f.member("origin", origin.kind())?,
    }
    f.member("state", g.state.as_str())?;
    match &g.reason {
        Some(r) => f.member("reason", r.as_str()),
        None => f.member("reason", JsonNull),
    }
}

fn write_tool(
    f: &mut nojson::JsonObjectFormatter<'_, '_, '_>,
    t: &ToolDisposition,
) -> std::fmt::Result {
    f.member("name", t.name.as_str())?;
    match &t.server {
        Some(s) => f.member("server", s.as_str()),
        None => f.member("server", JsonNull),
    }?;
    f.member("allowed", t.allowed)?;
    match &t.side_effect {
        Some(s) => f.member("side_effect", s.as_str()),
        None => f.member("side_effect", JsonNull),
    }?;
    f.member(
        "opaque",
        nojson::array(|f| {
            for field in &t.opaque {
                f.element(field.as_str())?;
            }
            Ok(())
        }),
    )
}

fn write_egress_rule(
    f: &mut nojson::JsonObjectFormatter<'_, '_, '_>,
    r: &EgressRuleReport,
) -> std::fmt::Result {
    f.member("effect", r.effect)?;
    f.member("kind", r.kind)?;
    f.member("rule", r.rule.as_str())?;
    f.member("proto", r.proto)?;
    f.member("port", r.port)?;
    f.member("name_layer", r.name_layer)?;
    f.member("ip_layer", r.ip_layer)
}

fn write_egress_layer(
    f: &mut nojson::JsonObjectFormatter<'_, '_, '_>,
    l: &EgressLayerStatus,
) -> std::fmt::Result {
    f.member("layer", l.layer)?;
    f.member("rpc", l.rpc)?;
    match l.os.as_deref() {
        Some(o) => f.member("os", o),
        None => f.member("os", JsonNull),
    }?;
    match &l.note {
        Some(n) => f.member("note", n.as_str()),
        None => f.member("note", JsonNull),
    }
}

/// The `target` object — shared by the launch report and the plan
/// result so a member means the same thing in both.
fn write_target(
    f: &mut nojson::JsonObjectFormatter<'_, '_, '_>,
    t: &crate::execution::ExecutionTarget,
) -> std::fmt::Result {
    f.member("host_os", t.host_os.name())?;
    f.member("substrate_os", t.substrate_os.name())?;
    f.member("workload_os", t.workload_os.name())?;
    f.member("workload_arch", t.workload_arch.name())?;
    f.member("substrate", t.substrate.name())?;
    match t.engine {
        Some(engine) => f.member("engine", engine.name()),
        None => f.member("engine", JsonNull),
    }?;
    // The effective native-Windows mechanism — the explicit selection,
    // else the platform default (AppContainer) for a native Windows
    // target; null where no native Windows mechanism applies.
    match t.effective_windows_mechanism() {
        Some(m) => f.member("native_windows_mechanism", m.name()),
        None => f.member("native_windows_mechanism", JsonNull),
    }?;
    // The resolved native-Linux mechanism — the egress selection's
    // bound pick only. A refused selection reports null here (the
    // `linux_selection_refused` flag plus the `mechanism` member carry
    // the refusal evidence) and `sandbox_mechanism` reports null too —
    // never a mechanism that will not run.
    match t.native_linux_mechanism {
        Some(m) => f.member("native_linux_mechanism", m.name()),
        None => f.member("native_linux_mechanism", JsonNull),
    }?;
    // The catalog row id of the mechanism this target's Warden applies
    // — null for container/VM substrates, where the guest's own report
    // names the mechanism and the host never infers it. The PoC
    // `--report` payloads emit this same row id as
    // `capability.capability_id`.
    match super::capability::mechanism_for(t) {
        Some(m) => f.member("sandbox_mechanism", m.id),
        None => f.member("sandbox_mechanism", JsonNull),
    }
}

fn write_egress_layers(
    f: &mut nojson::JsonObjectFormatter<'_, '_, '_>,
    e: &EgressLayersPlan,
) -> std::fmt::Result {
    f.member("default_action", e.default_action)?;
    f.member(
        "rules",
        nojson::array(|f| {
            for r in &e.rules {
                f.element(nojson::object(|o| write_egress_rule(o, r)))?;
            }
            Ok(())
        }),
    )?;
    f.member(
        "layers",
        nojson::array(|f| {
            for l in &e.layers {
                f.element(nojson::object(|o| write_egress_layer(o, l)))?;
            }
            Ok(())
        }),
    )
}

fn write_observation(
    f: &mut nojson::JsonObjectFormatter<'_, '_, '_>,
    o: &EnforcementObservation,
) -> std::fmt::Result {
    f.member("control", o.control)?;
    f.member("state", o.state.as_str())?;
    f.member("basis", o.basis.as_str())?;
    f.member("phase", o.phase.as_str())?;
    match &o.reason {
        Some(r) => f.member("reason", r.as_str()),
        None => f.member("reason", JsonNull),
    }
}

fn write_identity_pin(
    f: &mut nojson::JsonObjectFormatter<'_, '_, '_>,
    p: &IdentityPin,
) -> std::fmt::Result {
    f.member("type", p.hash_type)?;
    f.member("target", p.target.as_str())?;
    f.member("hash", p.hash.as_str())?;
    f.member("role", p.role.as_str())?;
    f.member(
        "checks",
        nojson::array(|f| {
            for c in &p.checks {
                f.element(c.as_str())?;
            }
            Ok(())
        }),
    )
}

fn write_code_identity(
    f: &mut nojson::JsonObjectFormatter<'_, '_, '_>,
    c: &CodeIdentity,
) -> std::fmt::Result {
    f.member("kind", c.kind.as_str())?;
    match &c.resolved {
        Some(r) => f.member("resolved", r.as_str()),
        None => f.member("resolved", JsonNull),
    }?;
    f.member(
        "pins",
        nojson::array(|f| {
            for p in &c.pins {
                f.element(nojson::object(|o| write_identity_pin(o, p)))?;
            }
            Ok(())
        }),
    )?;
    f.member(
        "pinned",
        nojson::array(|f| {
            for s in &c.pinned {
                f.element(s.as_str())?;
            }
            Ok(())
        }),
    )?;
    f.member(
        "mutable",
        nojson::array(|f| {
            for s in &c.mutable {
                f.element(s.as_str())?;
            }
            Ok(())
        }),
    )
}

impl EnforcementPlan {
    fn write_json(&self, f: &mut nojson::JsonObjectFormatter<'_, '_, '_>) -> std::fmt::Result {
        f.member(
            "controls",
            nojson::array(|f| {
                for c in &self.controls {
                    f.element(nojson::object(|o| write_control(o, c)))?;
                }
                Ok(())
            }),
        )?;
        f.member(
            "grants",
            nojson::array(|f| {
                for g in &self.grants {
                    f.element(nojson::object(|o| write_grant(o, g)))?;
                }
                Ok(())
            }),
        )?;
        f.member(
            "tools",
            nojson::array(|f| {
                for t in &self.tools {
                    f.element(nojson::object(|o| write_tool(o, t)))?;
                }
                Ok(())
            }),
        )?;
        f.member(
            "limitations",
            nojson::array(|f| {
                for l in &self.limitations {
                    f.element(l.as_str())?;
                }
                Ok(())
            }),
        )?;
        match &self.egress_layers {
            Some(e) => f.member(
                "egress_layers",
                nojson::object(|o| write_egress_layers(o, e)),
            ),
            None => f.member("egress_layers", JsonNull),
        }?;
        match &self.mechanism {
            Some(m) => f.member("mechanism", nojson::object(|o| write_mechanism(o, m))),
            None => f.member("mechanism", JsonNull),
        }
    }
}

/// PR-16 — the Linux egress-selection record on an
/// [`EnforcementPlan`]: requested vs. selected mechanism plus the
/// capability/expressibility evidence behind the outcome.
fn write_mechanism(
    f: &mut nojson::JsonObjectFormatter<'_, '_, '_>,
    m: &crate::execution::MechanismSelection,
) -> std::fmt::Result {
    f.member("requested", m.requested)?;
    match m.selected {
        Some(s) => f.member("selected", s)?,
        None => f.member("selected", JsonNull)?,
    }
    match &m.reason {
        Some(r) => f.member("reason", r.as_str())?,
        None => f.member("reason", JsonNull)?,
    }
    f.member(
        "missing",
        nojson::array(|f| {
            for s in &m.missing {
                f.element(s.as_str())?;
            }
            Ok(())
        }),
    )?;
    f.member(
        "violations",
        nojson::array(|f| {
            for s in &m.violations {
                f.element(s.as_str())?;
            }
            Ok(())
        }),
    )?;
    match &m.dns_upstream {
        Some(u) => f.member("dns_upstream", u.as_str())?,
        None => f.member("dns_upstream", JsonNull)?,
    }
    match &m.probe {
        Some(p) => f.member(
            "probe",
            nojson::object(|f| {
                f.member("userns", p.userns)?;
                f.member("netns", p.netns)?;
                f.member("mountns", p.mountns)?;
                f.member("pidns", p.pidns)?;
                f.member("pidfd_open", p.pidfd_open)?;
                f.member("id_map", p.id_map)?;
                f.member("proc_mount", p.proc_mount)?;
                f.member("tun", p.tun)?;
                f.member("loopback_up", p.loopback_up)?;
                f.member("route", p.route)?;
                f.member("ipv6_stack", p.ipv6_stack)?;
                f.member("ipv6", p.ipv6)?;
                match &p.failed_stage {
                    Some(s) => f.member("failed_stage", s.as_str())?,
                    None => f.member("failed_stage", JsonNull)?,
                }
                match &p.detail {
                    Some(d) => f.member("detail", d.as_str()),
                    None => f.member("detail", JsonNull),
                }
            }),
        )?,
        None => f.member("probe", JsonNull)?,
    }
    match &m.namespaced {
        Some(n) => f.member(
            "namespaced",
            nojson::object(|f| {
                match n.sandbox_applied {
                    Some(s) => f.member("sandbox_applied", s)?,
                    None => f.member("sandbox_applied", JsonNull)?,
                }
                f.member("proxy_lost", n.proxy_lost)?;
                match &n.stats {
                    Some(s) => f.member(
                        "stats",
                        nojson::object(|f| {
                            f.member("tcp_accepted", s.tcp_accepted)?;
                            f.member("tcp_denied", s.tcp_denied)?;
                            f.member("tcp_saturated", s.tcp_saturated)?;
                            f.member("udp_flows", s.udp_flows)?;
                            f.member("udp_datagrams", s.udp_datagrams)?;
                            f.member("udp_denied", s.udp_denied)?;
                            f.member("udp_audit_suppressed", s.udp_audit_suppressed)?;
                            f.member("dns_queries", s.dns_queries)?;
                            f.member("dropped_packets", s.dropped_packets)?;
                            f.member("dropped_non_ip", s.dropped_non_ip)?;
                            f.member("dropped_v6_ext", s.dropped_v6_ext)?;
                            f.member("dropped_fragment", s.dropped_fragment)?;
                            f.member("dropped_proto", s.dropped_proto)?;
                            f.member("bytes_to_workload", s.bytes_to_workload)?;
                            f.member("bytes_from_workload", s.bytes_from_workload)
                        }),
                    ),
                    None => f.member("stats", JsonNull),
                }
            }),
        ),
        None => f.member("namespaced", JsonNull),
    }?;
    match &m.connect_proxy {
        Some(p) => f.member(
            "connect_proxy",
            nojson::object(|f| {
                f.member("proxy_lost", p.proxy_lost)?;
                f.member(
                    "stats",
                    nojson::object(|f| {
                        f.member("accepted", p.stats.accepted)?;
                        f.member("denied", p.stats.denied)?;
                        f.member("denied_protected", p.stats.denied_protected)?;
                        f.member("rejected_requests", p.stats.rejected_requests)?;
                        f.member("resolve_failed", p.stats.resolve_failed)?;
                        f.member("dial_failed", p.stats.dial_failed)?;
                        f.member("refused_by_limits", p.stats.refused_by_limits)?;
                        f.member("bytes_to_workload", p.stats.bytes_to_workload)?;
                        f.member("bytes_from_workload", p.stats.bytes_from_workload)
                    }),
                )
            }),
        ),
        None => f.member("connect_proxy", JsonNull),
    }?;
    match &m.destinations {
        Some(d) => f.member(
            "destinations",
            nojson::object(|f| {
                f.member("supervisor_lost", d.supervisor_lost)?;
                f.member(
                    "stats",
                    nojson::object(|f| {
                        f.member("tcp_allowed", d.stats.tcp_allowed)?;
                        f.member("tcp_denied", d.stats.tcp_denied)?;
                        f.member("udp_flows", d.stats.udp_flows)?;
                        f.member("udp_denied", d.stats.udp_denied)?;
                        f.member("udp_audit_suppressed", d.stats.udp_audit_suppressed)?;
                        f.member("name_server_calls", d.stats.name_server_calls)
                    }),
                )
            }),
        ),
        None => f.member("destinations", JsonNull),
    }
}

impl LaunchReport {
    /// Serialize the report as one JSON object (schema version
    /// [`LAUNCH_REPORT_SCHEMA_VERSION`]).
    pub fn to_json(&self) -> String {
        let report = self;
        let launch_id = report.launch_id.to_string();
        nojson::object(|f| {
            f.member("schema_version", report.schema_version)?;
            f.member("launch_id", launch_id.as_str())?;
            f.member("created_at", report.created_at.as_str())?;
            f.member(
                "target",
                nojson::object(|f| write_target(f, &report.target)),
            )?;
            match &report.policy {
                Some(p) => f.member(
                    "policy",
                    nojson::object(|f| {
                        f.member("id", p.id.as_str())?;
                        f.member("version", p.version.as_str())?;
                        f.member("hash", p.hash.as_str())
                    }),
                )?,
                None => f.member("policy", JsonNull)?,
            }
            f.member("dry_run", report.dry_run)?;
            f.member("allow_replaceable_paths", report.allow_replaceable_paths)?;
            f.member("plan", nojson::object(|f| report.plan.write_json(f)))?;
            f.member(
                "observations",
                nojson::array(|f| {
                    for o in &report.observations {
                        f.element(nojson::object(|o2| write_observation(o2, o)))?;
                    }
                    Ok(())
                }),
            )?;
            match &report.result {
                Some(r) => f.member(
                    "result",
                    nojson::object(|f| {
                        f.member("status", r.status)?;
                        match &r.detail {
                            Some(d) => f.member("detail", d.as_str()),
                            None => f.member("detail", JsonNull),
                        }?;
                        match r.exit_code {
                            Some(c) => f.member("exit_code", c),
                            None => f.member("exit_code", JsonNull),
                        }
                    }),
                ),
                None => f.member("result", JsonNull),
            }?;
            match &report.code_identity {
                Some(c) => f.member(
                    "code_identity",
                    nojson::object(|f| write_code_identity(f, c)),
                ),
                None => f.member("code_identity", JsonNull),
            }?;
            match &report.guest_runner {
                Some(r) => f.member(
                    "guest_runner",
                    nojson::object(|f| write_runner_identity(f, r)),
                ),
                None => f.member("guest_runner", JsonNull),
            }?;
            match &report.guest {
                Some(g) => f.member("guest", nojson::object(|f| write_guest_link(f, g))),
                None => f.member("guest", JsonNull),
            }?;
            match &report.isolation {
                Some(i) => f.member("isolation", nojson::object(|f| write_isolation(f, i))),
                None => f.member("isolation", JsonNull),
            }?;
            match &report.correction_candidates {
                Some(c) => f.member(
                    "correction_candidates",
                    nojson::object(|f| write_correction_candidates(f, c)),
                ),
                None => f.member("correction_candidates", JsonNull),
            }?;
            f.member(
                "workers",
                nojson::array(|f| {
                    for w in &report.workers {
                        f.element(nojson::object(|f| write_worker(f, w)))?;
                    }
                    Ok(())
                }),
            )
        })
        .to_string()
    }

    /// Serialize and write to `path`, replacing an existing file.
    ///
    /// `--report` semantics: every launch attempt overwrites the report
    /// path — the file always describes the most recent launch. The
    /// caller decides the exit code; a write error is never success.
    /// The write is a temp+rename publish: a symlink swapped in at
    /// `path` after the caller's pre-validation is replaced, never
    /// followed.
    pub fn write_to(&self, path: &std::path::Path) -> std::io::Result<()> {
        crate::fspriv::write_file_atomic(path, self.to_json().as_bytes())
    }
}

fn write_worker(
    f: &mut nojson::JsonObjectFormatter<'_, '_, '_>,
    w: &WorkerReport,
) -> std::fmt::Result {
    f.member("name", w.name.as_str())?;
    f.member("control", w.control)?;
    f.member("tools", &w.tools)?;
    f.member("status", w.status.as_str())?;
    f.member("detail", w.detail.as_deref())?;
    f.member("exit_code", w.exit_code)?;
    let Some(e) = &w.enforcement else {
        return f.member("enforcement", JsonNull);
    };
    f.member(
        "enforcement",
        nojson::object(|f| {
            f.member("backend", e.backend.as_str())?;
            f.member("plan", nojson::object(|f| e.plan.write_json(f)))?;
            f.member(
                "observations",
                nojson::array(|f| {
                    for o in &e.observations {
                        f.element(nojson::object(|f| write_observation(f, o)))?;
                    }
                    Ok(())
                }),
            )
        }),
    )
}

fn write_pin(f: &mut nojson::JsonObjectFormatter<'_, '_, '_>, p: &PinResult) -> std::fmt::Result {
    f.member("server", p.server.as_str())?;
    f.member("pin_type", p.pin_type)?;
    f.member("target", p.target.as_str())?;
    f.member("status", p.status.as_str())?;
    f.member("expected", p.expected.as_str())?;
    match &p.actual {
        Some(a) => f.member("actual", a.as_str()),
        None => f.member("actual", JsonNull),
    }?;
    match &p.detail {
        Some(d) => f.member("detail", d.as_str()),
        None => f.member("detail", JsonNull),
    }
}

fn write_review_marker(
    f: &mut nojson::JsonObjectFormatter<'_, '_, '_>,
    m: &ReviewMarkerRecord,
) -> std::fmt::Result {
    f.member("file", m.file.as_str())?;
    f.member("line", m.line)?;
    f.member("text", m.text.as_str())?;
    f.member("kind", m.kind)?;
    f.member("why", m.why)?;
    f.member("how", m.how)
}

fn write_policy_warning(
    f: &mut nojson::JsonObjectFormatter<'_, '_, '_>,
    w: &PolicyWarningRecord,
) -> std::fmt::Result {
    f.member("kind", w.kind.as_str())?;
    f.member("file", w.file.as_str())?;
    match w.line {
        Some(l) => f.member("line", l)?,
        None => f.member("line", JsonNull)?,
    }
    f.member("message", w.message.as_str())
}

fn write_policy_warnings(
    warnings: &[PolicyWarningRecord],
) -> impl Fn(&mut nojson::JsonArrayFormatter<'_, '_, '_>) -> std::fmt::Result + '_ {
    move |f| {
        for w in warnings {
            f.element(nojson::object(|o| write_policy_warning(o, w)))?;
        }
        Ok(())
    }
}

/// The `migration` member — `{declared_version, candidate_version,
/// status, fields[{field, declared, simulated}], reason}`. `fields` is
/// empty for `unchanged` and `simulation_failed`; `reason` is `null`
/// unless the simulated load failed.
fn write_migration(
    f: &mut nojson::JsonObjectFormatter<'_, '_, '_>,
    m: &MigrationRecord,
) -> std::fmt::Result {
    f.member("declared_version", m.declared_version)?;
    f.member("candidate_version", m.candidate_version)?;
    f.member("status", m.status.as_str())?;
    f.member(
        "fields",
        nojson::array(|f| {
            for d in &m.fields {
                f.element(nojson::object(|o| {
                    o.member("field", d.field.as_str())?;
                    o.member(
                        "declared",
                        nojson::array(|v| {
                            for i in &d.declared {
                                v.element(i.as_str())?;
                            }
                            Ok(())
                        }),
                    )?;
                    o.member(
                        "simulated",
                        nojson::array(|v| {
                            for i in &d.simulated {
                                v.element(i.as_str())?;
                            }
                            Ok(())
                        }),
                    )
                }))?;
            }
            Ok(())
        }),
    )?;
    match &m.reason {
        Some(r) => f.member("reason", r.as_str()),
        None => f.member("reason", JsonNull),
    }
}

fn write_check(f: &mut nojson::JsonObjectFormatter<'_, '_, '_>, c: &PlanCheck) -> std::fmt::Result {
    f.member("id", c.id)?;
    f.member("status", c.status.as_str())?;
    match &c.detail {
        Some(d) => f.member("detail", d.as_str()),
        None => f.member("detail", JsonNull),
    }?;
    match &c.remediation {
        Some(r) => f.member("remediation", r.as_str()),
        None => f.member("remediation", JsonNull),
    }
}

impl PlanReport {
    /// Serialize the plan result as one JSON object (schema version
    /// [`PLAN_REPORT_SCHEMA_VERSION`](crate::enforcement::PLAN_REPORT_SCHEMA_VERSION)).
    /// `reason` serializes as
    /// `{code, detail}` — both parts stay machine-readable.
    pub fn to_json(&self) -> String {
        let report = self;
        nojson::object(|f| {
            f.member("schema_version", report.schema_version)?;
            f.member("created_at", report.created_at.as_str())?;
            f.member("status", report.status.as_str())?;
            match (&report.reason_code, &report.reason) {
                (Some(code), detail) => f.member(
                    "reason",
                    nojson::object(|f| {
                        f.member("code", *code)?;
                        match detail {
                            Some(d) => f.member("detail", d.as_str()),
                            None => f.member("detail", JsonNull),
                        }
                    }),
                ),
                _ => f.member("reason", JsonNull),
            }?;
            f.member(
                "target",
                nojson::object(|f| write_target(f, &report.target)),
            )?;
            match &report.policy {
                Some(p) => f.member(
                    "policy",
                    nojson::object(|f| {
                        f.member("id", p.id.as_str())?;
                        f.member("version", p.version.as_str())?;
                        f.member("hash", p.hash.as_str())
                    }),
                )?,
                None => f.member("policy", JsonNull)?,
            }
            f.member(
                "checks",
                nojson::array(|f| {
                    for c in &report.checks {
                        f.element(nojson::object(|o| write_check(o, c)))?;
                    }
                    Ok(())
                }),
            )?;
            f.member(
                "warnings",
                nojson::array(write_policy_warnings(&report.warnings)),
            )?;
            f.member(
                "remediation",
                nojson::array(|f| {
                    for r in &report.remediation {
                        f.element(r.as_str())?;
                    }
                    Ok(())
                }),
            )?;
            match &report.plan {
                Some(p) => f.member("plan", nojson::object(|f| p.write_json(f))),
                None => f.member("plan", JsonNull),
            }?;
            write_worker_plan(f, report.worker_plan.as_ref())
        })
        .to_string()
    }
}

/// The `worker_plan` member; `null` before policy version 4.
fn write_worker_plan(
    f: &mut nojson::JsonObjectFormatter<'_, '_, '_>,
    plan: Option<&super::WorkerPlanRecord>,
) -> std::fmt::Result {
    match plan {
        Some(p) => f.member("worker_plan", nojson::object(|f| p.write_json(f))),
        None => f.member("worker_plan", JsonNull),
    }
}

impl CheckReport {
    /// Serialize the check result as one JSON object (schema version
    /// [`CHECK_REPORT_SCHEMA_VERSION`](crate::enforcement::CHECK_REPORT_SCHEMA_VERSION)).
    /// `reason` serializes as `{code, detail}` — same shape as
    /// [`PlanReport`].
    pub fn to_json(&self) -> String {
        let report = self;
        nojson::object(|f| {
            f.member("schema_version", report.schema_version)?;
            f.member("created_at", report.created_at.as_str())?;
            f.member("status", report.status.as_str())?;
            match (&report.reason_code, &report.reason) {
                (Some(code), detail) => f.member(
                    "reason",
                    nojson::object(|f| {
                        f.member("code", *code)?;
                        match detail {
                            Some(d) => f.member("detail", d.as_str()),
                            None => f.member("detail", JsonNull),
                        }
                    }),
                ),
                _ => f.member("reason", JsonNull),
            }?;
            f.member(
                "target",
                nojson::object(|f| write_target(f, &report.target)),
            )?;
            match &report.policy {
                Some(p) => f.member(
                    "policy",
                    nojson::object(|f| {
                        f.member("id", p.id.as_str())?;
                        f.member("version", p.version.as_str())?;
                        f.member("hash", p.hash.as_str())
                    }),
                )?,
                None => f.member("policy", JsonNull)?,
            }
            f.member(
                "pins",
                nojson::array(|f| {
                    for p in &report.pins {
                        f.element(nojson::object(|o| write_pin(o, p)))?;
                    }
                    Ok(())
                }),
            )?;
            f.member(
                "review_markers",
                nojson::array(|f| {
                    for m in &report.review_markers {
                        f.element(nojson::object(|o| write_review_marker(o, m)))?;
                    }
                    Ok(())
                }),
            )?;
            f.member(
                "opaque_arguments",
                nojson::array(|f| {
                    for r in &report.opaque_arguments {
                        f.element(nojson::object(|o| {
                            o.member("tool", r.tool.as_str())?;
                            o.member(
                                "fields",
                                nojson::array(|f| {
                                    for field in &r.fields {
                                        f.element(field.as_str())?;
                                    }
                                    Ok(())
                                }),
                            )
                        }))?;
                    }
                    Ok(())
                }),
            )?;
            f.member(
                "warnings",
                nojson::array(write_policy_warnings(&report.warnings)),
            )?;
            match &report.migration {
                Some(m) => f.member("migration", nojson::object(|f| write_migration(f, m))),
                None => f.member("migration", JsonNull),
            }?;
            write_worker_plan(f, report.worker_plan.as_ref())?;
            f.member(
                "remediation",
                nojson::array(|f| {
                    for r in &report.remediation {
                        f.element(r.as_str())?;
                    }
                    Ok(())
                }),
            )
        })
        .to_string()
    }
}

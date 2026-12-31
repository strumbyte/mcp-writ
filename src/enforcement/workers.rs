//! The worker layout of a `policy version=4` policy as `check` and `plan`
//! report it: which tools share a process, what that process is granted,
//! and what each sandbox mechanism can and cannot promise about it.

/// One permission of a worker and the declarations it comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerGrantRecord {
    /// `read <path>`, `write <path>`, `exec <path>`, `connect to …`,
    /// `accept connections` or `start child processes`.
    pub grant: String,
    /// `runtime`, or the tool (and argument) whose rule asks for it.
    pub from: Vec<String>,
    /// The path does not exist on this machine, so nothing is granted.
    pub skipped: bool,
}

/// A path or destination refused although a rule of the worker reaches it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerDenyRecord {
    /// `no access to <path>` or `never connect to <host or range>`.
    pub deny: String,
    /// `runtime`, or the tool that declares it.
    pub from: Vec<String>,
    /// Mechanisms under which the server may still open a matching place
    /// that appears after the launch.
    pub conditional: Vec<&'static str>,
    /// Kernel folders in the allowed range where Linux does not keep it.
    pub not_kept_in: Vec<&'static str>,
}

/// How much one mechanism has to write to start a worker here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerCountRecord {
    /// As [`MechanismOutlook::mechanism`].
    pub mechanism: &'static str,
    /// What is counted.
    pub unit: &'static str,
    /// `None` when the counting stopped; `status` says why.
    pub count: Option<usize>,
    /// `None` while no limit is known.
    pub limit: Option<usize>,
    pub status: CountStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CountStatus {
    Within,
    /// More than the limit: a launch with this mechanism is refused.
    Over,
    /// The files could not be looked at, or are not here.
    Unknown,
}

impl CountStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Within => "within",
            Self::Over => "over",
            Self::Unknown => "unknown",
        }
    }
}

impl WorkerCountRecord {
    pub fn new(
        mechanism: &'static str,
        unit: &'static str,
        count: Option<usize>,
        limit: Option<usize>,
    ) -> Self {
        let status = match (count, limit) {
            (None, _) => CountStatus::Unknown,
            (Some(count), Some(limit)) if count > limit => CountStatus::Over,
            _ => CountStatus::Within,
        };
        Self {
            mechanism,
            unit,
            count,
            limit,
            status,
        }
    }

    fn describe(&self) -> String {
        let limit = self.limit.map(|l| format!(" of {l}")).unwrap_or_default();
        match (self.count, self.status) {
            (Some(n), CountStatus::Over) => {
                format!(
                    "{} {n}{limit} {}, OVER THE LIMIT",
                    self.mechanism, self.unit
                )
            }
            (Some(n), _) => format!("{} {n}{limit} {}", self.mechanism, self.unit),
            (None, CountStatus::Over) => {
                format!("{} OVER THE LIMIT{limit} {}", self.mechanism, self.unit)
            }
            (None, _) => format!("{} {} not counted", self.mechanism, self.unit),
        }
    }
}

/// One process of a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerRecord {
    pub server: Option<String>,
    pub name: String,
    /// Handles the requests that are not tool calls.
    pub control: bool,
    pub tools: Vec<String>,
    pub grants: Vec<WorkerGrantRecord>,
    pub denies: Vec<WorkerDenyRecord>,
    /// Only `plan` counts, and only for a policy it could start. Another
    /// machine with other files gives other numbers.
    pub counts: Vec<WorkerCountRecord>,
}

/// How far a mechanism goes for one property.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OutlookStatus {
    /// The mechanism has a way to enforce it.
    Planned,
    /// Only under the conditions the note names.
    Conditional,
    /// Applied, but never confirmed on a real machine.
    Unverified,
    /// The mechanism has no setting that tells the cases apart.
    Indistinguishable,
    /// The mechanism cannot do it.
    Unsupported,
}

impl OutlookStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Conditional => "conditional",
            Self::Unverified => "unverified",
            Self::Indistinguishable => "indistinguishable",
            Self::Unsupported => "unsupported",
        }
    }
}

/// One property under one mechanism.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutlookItem {
    pub id: &'static str,
    pub status: OutlookStatus,
    /// Whether this policy relies on the property.
    pub used: bool,
    pub note: &'static str,
}

/// One of the four launch mechanisms, judged for this policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MechanismOutlook {
    /// `linux`, `macos`, `appcontainer` or `psec`.
    pub mechanism: &'static str,
    /// Why this mechanism could not carry the policy. Judged from the
    /// policy text alone, not from the machine.
    pub refusals: Vec<String>,
    pub items: Vec<OutlookItem>,
    /// Permissions the mechanism adds on its own, on top of the grants of
    /// every worker.
    pub adds: &'static [&'static str],
}

/// The `worker_plan` member of a `check` or `plan` report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerPlanRecord {
    /// Why this build does not start the policy, whatever the mechanism.
    pub launch_refusal: Option<String>,
    /// Whether overlaps were also looked for behind links. False for a
    /// target other than this machine.
    pub links_compared: bool,
    /// What the author should reconsider.
    pub notes: Vec<String>,
    pub workers: Vec<WorkerRecord>,
    pub mechanisms: Vec<MechanismOutlook>,
}

impl WorkerPlanRecord {
    /// The human summary, one line each. Policy text is not sanitized.
    pub fn summary_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        for worker in &self.workers {
            let server = worker
                .server
                .as_deref()
                .map(|s| format!(" of server '{s}'"))
                .unwrap_or_default();
            let control = if worker.control { ", control" } else { "" };
            let tools = if worker.tools.is_empty() {
                "no tools".to_string()
            } else {
                worker.tools.join(", ")
            };
            out.push(format!(
                "worker '{}'{server}{control}: {tools}",
                worker.name
            ));
            for grant in &worker.grants {
                let skipped = if grant.skipped {
                    " — skipped, does not exist"
                } else {
                    ""
                };
                out.push(format!(
                    "  {} ({}){skipped}",
                    grant.grant,
                    grant.from.join("; ")
                ));
            }
            for deny in &worker.denies {
                out.push(format!("  {} ({})", deny.deny, deny.from.join("; ")));
                if !deny.conditional.is_empty() {
                    out.push(format!(
                        "    conditional on {}: the server may open a matching place that \
                         appears after the launch",
                        deny.conditional.join(", ")
                    ));
                }
                if !deny.not_kept_in.is_empty() {
                    out.push(format!(
                        "    not kept in {} on Linux: the kernel makes up what is there",
                        deny.not_kept_in.join(" and ")
                    ));
                }
            }
        }
        for worker in self.workers.iter().filter(|w| !w.counts.is_empty()) {
            let sizes: Vec<String> = worker.counts.iter().map(|c| c.describe()).collect();
            let whose = if self.workers.len() > 1 {
                format!(" for worker '{}'", worker.name)
            } else {
                String::new()
            };
            out.push(format!(
                "with the files on this machine{whose}: {}",
                sizes.join("; ")
            ));
        }
        if !self.links_compared {
            out.push(
                "overlaps behind links were not looked for: the target is not this machine".into(),
            );
        }
        out.extend(self.notes.iter().map(|n| format!("note: {n}")));
        for outlook in &self.mechanisms {
            if outlook.refusals.is_empty() {
                out.push(format!("mechanism {}: no refusal found", outlook.mechanism));
            } else {
                out.push(format!("mechanism {}: refused", outlook.mechanism));
                out.extend(outlook.refusals.iter().map(|r| format!("  {r}")));
            }
            for item in &outlook.items {
                if item.used && item.status != OutlookStatus::Planned {
                    out.push(format!(
                        "  {} ({}): {}",
                        item.id,
                        item.status.as_str(),
                        item.note
                    ));
                }
            }
        }
        out
    }

    pub(super) fn write_json(
        &self,
        f: &mut nojson::JsonObjectFormatter<'_, '_, '_>,
    ) -> std::fmt::Result {
        f.member("launch_refusal", self.launch_refusal.as_deref())?;
        f.member("links_compared", self.links_compared)?;
        f.member("notes", &self.notes)?;
        f.member(
            "workers",
            nojson::array(|f| {
                for w in &self.workers {
                    f.element(nojson::object(|f| {
                        f.member("server", w.server.as_deref())?;
                        f.member("name", w.name.as_str())?;
                        f.member("control", w.control)?;
                        f.member("tools", &w.tools)?;
                        f.member(
                            "grants",
                            nojson::array(|f| {
                                for g in &w.grants {
                                    f.element(nojson::object(|f| {
                                        f.member("grant", g.grant.as_str())?;
                                        f.member("from", &g.from)?;
                                        f.member("skipped", g.skipped)
                                    }))?;
                                }
                                Ok(())
                            }),
                        )?;
                        f.member(
                            "denies",
                            nojson::array(|f| {
                                for d in &w.denies {
                                    f.element(nojson::object(|f| {
                                        f.member("deny", d.deny.as_str())?;
                                        f.member("from", &d.from)?;
                                        f.member("conditional", &d.conditional)?;
                                        f.member("not_kept_in", &d.not_kept_in)
                                    }))?;
                                }
                                Ok(())
                            }),
                        )?;
                        f.member(
                            "counts",
                            nojson::array(|f| {
                                for c in &w.counts {
                                    f.element(nojson::object(|f| {
                                        f.member("mechanism", c.mechanism)?;
                                        f.member("unit", c.unit)?;
                                        f.member("count", c.count)?;
                                        f.member("limit", c.limit)?;
                                        f.member("status", c.status.as_str())
                                    }))?;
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
            "mechanisms",
            nojson::array(|f| {
                for m in &self.mechanisms {
                    f.element(nojson::object(|f| {
                        f.member("mechanism", m.mechanism)?;
                        f.member("accepted", m.refusals.is_empty())?;
                        f.member("refusals", &m.refusals)?;
                        f.member(
                            "items",
                            nojson::array(|f| {
                                for i in &m.items {
                                    f.element(nojson::object(|f| {
                                        f.member("id", i.id)?;
                                        f.member("status", i.status.as_str())?;
                                        f.member("used", i.used)?;
                                        f.member("note", i.note)
                                    }))?;
                                }
                                Ok(())
                            }),
                        )?;
                        f.member(
                            "adds",
                            nojson::array(|f| {
                                for a in m.adds {
                                    f.element(*a)?;
                                }
                                Ok(())
                            }),
                        )
                    }))?;
                }
                Ok(())
            }),
        )
    }
}

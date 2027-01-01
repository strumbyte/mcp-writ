//! Builds the `worker_plan` member of `check` and `plan` reports from a
//! `policy version=4` policy.

use crate::enforcement::{
    MechanismOutlook, OutlookItem, OutlookStatus, WorkerDenyRecord, WorkerGrantRecord,
    WorkerPlanRecord, WorkerRecord,
};
use crate::error::PolicyError;
use crate::execution::{ExecutionTarget, TargetOs, WindowsNativeMechanism};
use crate::pathutil::first_wildcard_name;
use crate::policy::isolation::carve::pattern::{DenyPattern, DenyShape};
use crate::policy::isolation::launch::{ProcessPlan, check_launch};
use crate::policy::isolation::overlap::PathSpace;
use crate::policy::isolation::plan::{CHILD_PROCESSES, IsolationPlan, WorkerPlan, plan_policy};
use crate::policy::validator::validate_policy_for_target;
use crate::policy::{EgressDest, FsPolicy, Policy};

/// `None` for a policy before version 4: it has no workers to show.
pub(crate) fn record(
    policy: &Policy,
    target: &ExecutionTarget,
) -> Result<Option<WorkerPlanRecord>, PolicyError> {
    if !policy.uses_isolation() {
        return Ok(None);
    }
    let plan = plan_policy(policy, target)?;
    let space = PathSpace::new(target);
    let local = space.resolves();
    Ok(Some(WorkerPlanRecord {
        launch_refusal: check_launch(policy, target).err().map(|e| e.to_string()),
        links_compared: local,
        notes: notes(&plan, &space),
        workers: plan.workers.iter().map(|w| worker(w, local)).collect(),
        mechanisms: [
            Mechanism::Linux,
            Mechanism::Macos,
            Mechanism::AppContainer,
            Mechanism::Psec,
        ]
        .into_iter()
        .map(|m| outlook(m, policy, &plan))
        .collect(),
    }))
}

/// Add what each mechanism would have to write for each of `processes`,
/// bound to the files of this machine.
pub(crate) fn measure(record: &mut Option<WorkerPlanRecord>, processes: &[ProcessPlan]) {
    let Some(record) = record else { return };
    for process in processes {
        let mut workers = record.workers.iter_mut();
        if let Some(worker) = workers.find(|w| Some(&w.name) == process.worker.as_ref()) {
            worker.counts = crate::warden::worker_files::counts(&process.policy);
        }
    }
}

fn notes(plan: &IsolationPlan, space: &PathSpace) -> Vec<String> {
    let started_by_runtime = plan.workers.iter().any(|w| {
        w.origins
            .iter()
            .any(|g| g.grant == CHILD_PROCESSES && g.from.iter().any(|f| f == "runtime"))
    });
    let mut out = Vec::new();
    if started_by_runtime {
        out.push(
            "'runtime' lets every tool start child processes; if only the start command needs \
             it (npx, uv run), launch the server program directly and allow it per tool"
                .to_string(),
        );
    }
    let mut beyond = Vec::new();
    for worker in &plan.workers {
        let fs = &worker.process_policy.fs;
        for deny in &fs.denied_paths {
            if reaches_beyond(deny, fs, space) && !beyond.contains(&deny) {
                beyond.push(deny);
            }
        }
    }
    if !beyond.is_empty() {
        let denies: Vec<_> = beyond.iter().map(|deny| format!("'{deny}'")).collect();
        out.push(format!(
            "outside the allowed ranges, the files that a wildcard deny names are not looked up, \
             so a hard link to one of them inside an allowed range goes unnoticed: {}",
            denies.join(", ")
        ));
    }
    out
}

/// Whether the wildcard `deny` can name something outside every allowed range.
fn reaches_beyond(deny: &str, fs: &FsPolicy, space: &PathSpace) -> bool {
    // One without a wildcard, or with only a final `/**`, is looked up.
    if shape(deny) == Some(DenyShape::Literal) {
        return false;
    }
    let backslash = space.os().separates_backslash();
    let Some(start) = first_wildcard_name(deny, backslash) else {
        return false;
    };
    let folder = &deny[..start];
    let mut allows = fs.allows();
    folder.is_empty() || !allows.any(|allow| space.covers(allow, folder))
}

fn worker(plan: &WorkerPlan, local: bool) -> WorkerRecord {
    let missing = if local {
        plan.missing_paths()
    } else {
        Vec::new()
    };
    WorkerRecord {
        server: plan.id.server.clone(),
        name: plan.id.name.clone(),
        control: plan.control,
        tools: plan.tools.clone(),
        grants: plan
            .origins
            .iter()
            .map(|g| WorkerGrantRecord {
                grant: g.grant.clone(),
                from: g.from.clone(),
                skipped: ["read ", "write ", "exec "]
                    .iter()
                    .filter_map(|mode| g.grant.strip_prefix(mode))
                    .any(|path| missing.iter().any(|m| m == path)),
            })
            .collect(),
        denies: plan
            .path_denials
            .iter()
            .map(|d| WorkerDenyRecord {
                deny: format!("no access to {}", d.path),
                from: d.from.clone(),
                conditional: conditional(&d.path).to_vec(),
                not_kept_in: d.not_kept_in.clone(),
            })
            .chain(plan.denials.iter().map(|d| WorkerDenyRecord {
                deny: d.grant.clone(),
                from: d.from.clone(),
                conditional: Vec::new(),
                not_kept_in: Vec::new(),
            }))
            .collect(),
        counts: Vec::new(),
    }
}

fn shape(deny: &str) -> Option<DenyShape> {
    // The two mechanisms that differ by shape read a backslash as a part of
    // the name.
    let pattern = DenyPattern::new(deny, deny, TargetOs::Linux).ok()?;
    Some(pattern.shape())
}

/// The mechanisms that keep a deny only for what existed at launch.
fn conditional(deny: &str) -> &'static [&'static str] {
    match shape(deny) {
        Some(DenyShape::Literal) => &["appcontainer", "psec"],
        Some(DenyShape::LastName) => &["linux", "appcontainer", "psec"],
        Some(DenyShape::MiddleName) | None => &["linux", "macos", "appcontainer", "psec"],
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mechanism {
    Linux,
    Macos,
    AppContainer,
    Psec,
}

impl Mechanism {
    fn name(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Macos => "macos",
            Self::AppContainer => "appcontainer",
            Self::Psec => "psec",
        }
    }

    fn target(self) -> ExecutionTarget {
        let os = match self {
            Self::Linux => TargetOs::Linux,
            Self::Macos => TargetOs::MacOs,
            Self::AppContainer | Self::Psec => TargetOs::Windows,
        };
        let target = ExecutionTarget {
            host_os: os,
            substrate_os: os,
            workload_os: os,
            ..ExecutionTarget::native()
        };
        match self {
            Self::AppContainer => {
                target.with_native_windows_mechanism(WindowsNativeMechanism::AppContainer)
            }
            Self::Psec => target.with_native_windows_mechanism(WindowsNativeMechanism::Psec),
            _ => target,
        }
    }

    /// What the mechanism grants without being asked.
    fn adds(self) -> &'static [&'static str] {
        match self {
            Self::Linux => &[
                "a private temporary directory",
                "reading and running the launched program",
            ],
            Self::Macos => &[
                "a private temporary directory",
                "system libraries, devices and services of the fixed profile",
                "reading the folder the server's code lies in; data kept there is readable too",
                "running programs from any place",
            ],
            Self::AppContainer => &[
                "a private temporary directory",
                "every place whose existing ACL already admits all application packages",
            ],
            Self::Psec => &["places Windows itself opens to the environment"],
        }
    }
}

fn outlook(mechanism: Mechanism, policy: &Policy, plan: &IsolationPlan) -> MechanismOutlook {
    let split = plan.workers.len() > policy_servers(plan);
    let network = |test: fn(&WorkerPlan) -> bool| plan.workers.iter().any(test);
    let inbound = network(|w| w.process_policy.network.inbound.allow_listen);
    let limited = network(|w| {
        !w.denials.is_empty()
            || w.process_policy
                .network
                .outbound
                .egress_rules
                .iter()
                .any(|r| r.allow && !matches!(r.dest, EgressDest::Unix(_)))
    });
    let partial_denial = plan.workers.iter().any(|w| !w.path_denials.is_empty());
    let no_children = network(|w| w.process_policy.runtime_process != Some(true));
    let syscalls = !policy.syscalls.allowed.is_empty() || !policy.syscalls.denied.is_empty();
    let data_paths = network(|w| {
        !w.process_policy.fs.read_only.is_empty() || !w.process_policy.fs.read_write.is_empty()
    });

    use OutlookStatus::{Conditional, Indistinguishable, Planned, Unsupported, Unverified};
    // One row per property: Linux, macOS, AppContainer, PSEC.
    let column = |row: [(OutlookStatus, &'static str); 4]| row[mechanism as usize];
    let names_at_launch = (
        Conditional,
        "what a 'deny' matches at launch stays closed; what gets such a name later may be open",
    );
    let item = |id, used, row| {
        let (status, note) = column(row);
        OutlookItem {
            id,
            status,
            used,
            note,
        }
    };
    let items = vec![
        item(
            "partial_denial",
            partial_denial,
            [
                (
                    Planned,
                    "folders on the way to a denied place are granted entry by entry; what \
                     appears directly in them later is not reachable",
                ),
                (
                    Planned,
                    "a wildcard that also fixes the name of a folder on the way covers only what \
                     exists at launch",
                ),
                names_at_launch,
                names_at_launch,
            ],
        ),
        item(
            "child_process_denial",
            no_children,
            [
                (Planned, "new processes are refused, threads work"),
                (Planned, "new processes are refused, threads work"),
                (Planned, "new processes are refused, threads work"),
                (Planned, "new processes are refused, threads work"),
            ],
        ),
        item(
            "destination_limits",
            limited,
            [
                (
                    Conditional,
                    "needs the namespaced mechanism: host names, addresses and ports",
                ),
                (
                    Conditional,
                    "TCP through a proxy: host names, addresses and ports",
                ),
                (Unsupported, "all destinations or none"),
                (Conditional, "IPv4 addresses only"),
            ],
        ),
        item(
            "split",
            split,
            [
                (
                    Conditional,
                    "native needs Landlock ABI 6, and as root CAP_SETPCAP, to take away \
                     what reaches into other processes; namespaced gives each process a \
                     PID namespace",
                ),
                (
                    Conditional,
                    "a place that only other processes may use is taken out of what is read \
                     automatically; refused where it holds the server's code",
                ),
                (
                    Conditional,
                    "refused where the existing ACL of a place that only some processes may use \
                     admits all application packages",
                ),
                (
                    Planned,
                    "each process gets a security environment of its own",
                ),
            ],
        ),
        item(
            "program_launch_from_data_paths",
            data_paths,
            [
                (Planned, "refused outside mode=\"exec\""),
                (
                    Indistinguishable,
                    "a program placed in a read or write path may start",
                ),
                (Planned, "refused outside mode=\"exec\""),
                (
                    Indistinguishable,
                    "a program placed in a read or write path may start",
                ),
            ],
        ),
        item(
            "library_load_from_data_paths",
            data_paths,
            [
                (Unsupported, "a library in a readable path can be loaded"),
                (Planned, "refused outside mode=\"exec\""),
                (Unverified, "expected to be refused, not confirmed"),
                (
                    Indistinguishable,
                    "a library in a readable path may be loaded",
                ),
            ],
        ),
        item(
            "inbound",
            inbound,
            [
                (
                    Unsupported,
                    "a worker cannot be allowed to accept connections",
                ),
                (Conditional, "only together with unlimited outbound access"),
                (Conditional, "only together with unlimited outbound access"),
                (
                    Unsupported,
                    "a worker cannot be allowed to accept connections",
                ),
            ],
        ),
        item(
            "syscalls",
            syscalls,
            [
                (Planned, "enforced"),
                (Unsupported, "'defaults.syscalls' has no effect"),
                (Unsupported, "'defaults.syscalls' has no effect"),
                (Unsupported, "'defaults.syscalls' has no effect"),
            ],
        ),
        item(
            "descendant_termination",
            true,
            [
                (Planned, "confirmed at shutdown"),
                (
                    Conditional,
                    "a process that leaves the process group can remain",
                ),
                (Planned, "confirmed through the Job Object"),
                (Planned, "confirmed through the Job Object"),
            ],
        ),
    ];

    let mut refusals = Vec::new();
    if let Err(e) = validate_policy_for_target(policy, &mechanism.target()) {
        refusals.push(e.to_string());
    }
    for worker in &plan.workers {
        let network = &worker.process_policy.network;
        // One denied destination is enough to need a filter.
        let limited = network.outbound.deny_all_others || !worker.denials.is_empty();
        let reason = match (mechanism, network.inbound.allow_listen, limited) {
            (Mechanism::Linux | Mechanism::Psec, true, _) => {
                "cannot be allowed to accept connections"
            }
            (Mechanism::Macos | Mechanism::AppContainer, true, true) => {
                "may accept connections only if it may also connect to any destination, without \
                 exceptions"
            }
            // Without a listener nothing above says that the exception is lost.
            (Mechanism::AppContainer, false, true) if !worker.denials.is_empty() => {
                "cannot be kept from single destinations: all of them or none"
            }
            (Mechanism::AppContainer, false, false) => {
                "may connect to any destination only if it may also accept connections"
            }
            _ => continue,
        };
        refusals.push(format!("worker '{}' {reason}", worker.id.name));
    }
    MechanismOutlook {
        mechanism: mechanism.name(),
        refusals,
        items,
        adds: mechanism.adds(),
    }
}

/// Servers run apart in every version, so only more workers than servers
/// is a split.
fn policy_servers(plan: &IsolationPlan) -> usize {
    let mut servers: Vec<_> = plan.workers.iter().map(|w| &w.id.server).collect();
    servers.dedup();
    servers.len()
}

#[cfg(test)]
#[test]
fn a_backslash_does_not_hide_a_condition() {
    for (deny, expected) in [
        (r"/data/key\**", &["linux", "appcontainer", "psec"][..]),
        ("/data/key", &["appcontainer", "psec"]),
        (r"C:\work\key", &["appcontainer", "psec"]),
        ("/data/*/key", &["linux", "macos", "appcontainer", "psec"]),
    ] {
        assert_eq!(conditional(deny), expected, "{deny}");
    }
}

#[cfg(test)]
#[test]
fn a_wildcard_deny_that_reaches_beyond_the_ranges_is_noted() {
    let space = PathSpace::lexical(TargetOs::Linux);
    let mut fs = crate::policy::default_policy().fs;
    fs.read_only = vec!["/app".into(), "/srv/a/**".into()];
    fs.read_write.clear();
    fs.executable.clear();
    for (deny, expected) in [
        ("/home/*.pem", true),
        ("/**/.env", true),
        ("**/.env", true),
        ("/srv/*/key", true),
        ("/app/*.pem", false),
        ("/app/sub/**/.env", false),
        ("/srv/a/*.pem", false),
        ("/home/key", false),
        ("/home/keys/**", false),
    ] {
        assert_eq!(reaches_beyond(deny, &fs, &space), expected, "{deny}");
    }
}

/// Print the human summary on stderr.
pub(crate) fn print_summary(record: Option<&WorkerPlanRecord>) {
    let Some(record) = record else {
        return;
    };
    for line in record.summary_lines() {
        eprintln!("  {}", crate::termutil::sanitize_for_terminal(&line));
    }
    if let Some(refusal) = &record.launch_refusal {
        eprintln!(
            "  launch: refused — {}",
            crate::termutil::sanitize_for_terminal(refusal)
        );
    }
}

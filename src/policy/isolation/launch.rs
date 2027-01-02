//! Which version 4 policies this build can start, and with what.

use crate::error::PolicyError;
use crate::execution::{ExecutionSubstrate, ExecutionTarget, TargetOs};
use crate::guest_report::WorkerTools;
use crate::policy::Policy;

use super::plan::plan_policy;

fn refusal(message: impl Into<String>) -> PolicyError {
    PolicyError::Validation(message.into())
}

/// One process of a launch.
pub(crate) struct ProcessPlan {
    /// `None` up to version 3, which knows no workers.
    pub(crate) worker: Option<String>,
    /// The tools it runs, in version 4.
    pub(crate) tools: Vec<String>,
    /// What the OS sandbox enforces: the policy itself up to version 3, and
    /// in version 4 the permissions of this worker.
    pub(crate) policy: Policy,
}

/// The processes a launch of `policy` starts, the one that answers
/// everything but tool calls first. `policy` is bound to one server.
pub(crate) fn processes(
    policy: &Policy,
    target: &ExecutionTarget,
) -> Result<Vec<ProcessPlan>, PolicyError> {
    if !policy.uses_isolation() {
        return Ok(vec![ProcessPlan {
            worker: None,
            tools: Vec::new(),
            policy: policy.clone(),
        }]);
    }
    let mut workers = plan_policy(policy, target)?.workers;
    if workers.len() > 1
        && let Some(reason) = split_refusal(target)
    {
        let names: Vec<&str> = workers.iter().map(|w| w.id.name.as_str()).collect();
        return Err(refusal(format!(
            "the policy needs {} processes for one server ({}), and {reason}; use 'workers \
             \"shared\"' if every tool may have all of these permissions",
            workers.len(),
            names.join(", ")
        )));
    }
    if target.substrate != ExecutionSubstrate::Native {
        refuse_tool_network(policy, &target.workload_os)?;
    }
    workers.sort_by_key(|worker| !worker.control);
    let bindings: Vec<_> = (0..workers.len())
        .map(|at| {
            let others = workers.iter().enumerate().filter(|(other, _)| *other != at);
            policy.grant_bindings.as_deref()?.only_for(
                &workers[at].process_policy,
                others.map(|(_, worker)| &worker.process_policy),
            )
        })
        .collect();
    Ok(workers
        .into_iter()
        .zip(bindings)
        .map(|(worker, bindings)| ProcessPlan {
            worker: Some(worker.id.name),
            tools: worker.tools,
            policy: Policy {
                grant_bindings: bindings,
                ..worker.process_policy
            },
        })
        .collect())
}

/// Why this build does not run the tools of one server in several processes
/// on `target`. Each mechanism has more conditions, which depend on the
/// machine; in a container or virtual machine its runner looks at them.
fn split_refusal(target: &ExecutionTarget) -> Option<&'static str> {
    match target.workload_os {
        TargetOs::Linux | TargetOs::MacOs | TargetOs::Windows => None,
        TargetOs::Other(_) => Some("this build cannot run them apart on this system"),
    }
}

/// What the runner in a container or virtual machine cannot limit to a tool.
fn refuse_tool_network(policy: &Policy, guest: &TargetOs) -> Result<(), PolicyError> {
    for tool in policy.tools.iter().filter(|t| t.allowed) {
        let Some(network) = &tool.network else {
            continue;
        };
        if network.inbound == Some(true) {
            return Err(refusal(format!(
                "tool '{}' cannot be allowed to accept connections inside a container or virtual \
                 machine; remove 'inbound allow=#true'",
                tool.name
            )));
        }
        if *guest != TargetOs::Linux && !network.process_allows().is_empty() {
            return Err(refusal(format!(
                "tool '{}' allows network access, which this build can limit to a tool inside a \
                 container or virtual machine only if that runs Linux; a destination the whole \
                 server may use can be allowed in 'runtime'",
                tool.name
            )));
        }
    }
    Ok(())
}

/// Why one of `processes` cannot have its network rules on `target`, where
/// the OS has to keep them.
pub(crate) fn network_refusal<'a>(
    processes: impl IntoIterator<Item = (&'a str, &'a Policy)>,
    target: &ExecutionTarget,
) -> Option<String> {
    processes.into_iter().find_map(|(worker, policy)| {
        let reason = super::network::refusal(policy, target)?;
        Some(format!("worker '{worker}' {reason}"))
    })
}

/// Refuse a policy that this build cannot start on `target`. Without a
/// sandbox, a policy that [`network_refusal`] names can still start.
pub fn check_launch(policy: &Policy, target: &ExecutionTarget) -> Result<(), PolicyError> {
    processes(policy, target).map(drop)
}

/// [`check_launch`] for the runner inside a container, which sees a native
/// target.
pub fn check_guest_launch(policy: &Policy) -> Result<(), PolicyError> {
    if policy.uses_isolation() {
        refuse_tool_network(policy, &ExecutionTarget::native().workload_os)?;
    }
    check_launch(policy, &ExecutionTarget::native())
}

/// The workers a launch of `policy` on `target` reports, the control worker
/// first. Empty up to version 3.
pub fn workers(policy: &Policy, target: &ExecutionTarget) -> Result<Vec<WorkerTools>, PolicyError> {
    let processes = processes(policy, target)?.into_iter();
    Ok(processes
        .filter_map(|process| {
            Some(WorkerTools {
                name: process.worker?,
                tools: process.tools,
            })
        })
        .collect())
}

/// Whether a launch of `policy` on `target`, a container or virtual machine,
/// needs a runner that limits destinations there, and a container that lets it.
pub fn needs_supervisor(policy: &Policy, target: &ExecutionTarget) -> bool {
    policy.uses_isolation()
        && target.substrate != ExecutionSubstrate::Native
        && target.workload_os == TargetOs::Linux
        && processes(policy, target).is_ok_and(|all| {
            all.iter()
                .any(|process| super::network::needs_supervisor(&process.policy))
        })
}

/// For components that read the rules of older versions only.
pub fn refuse_version_4(policy: &Policy, component: &str) -> Result<(), PolicyError> {
    if policy.uses_isolation() {
        return Err(refusal(format!(
            "'{component}' does not support policy version 4; use 'run', or a version 1-3 policy"
        )));
    }
    Ok(())
}

/// Whether `policy` is one the OS sandbox can apply: anything up to version
/// 3, and in version 4 what [`processes`] returned.
pub(crate) fn is_process_policy(policy: &Policy) -> bool {
    !policy.uses_isolation()
        || (policy.tools.is_empty()
            && policy.isolation.is_empty()
            && policy.runtime_process.is_some())
}

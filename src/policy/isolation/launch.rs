//! Which version 4 policies this build can start, and with what.

use crate::error::PolicyError;
use crate::execution::{ExecutionSubstrate, ExecutionTarget, TargetOs, WindowsNativeMechanism};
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
    for tool in policy.tools.iter().filter(|t| t.allowed) {
        let Some(network) = &tool.network else {
            continue;
        };
        if !network.process_allows().is_empty() || network.inbound == Some(true) {
            return Err(refusal(format!(
                "tool '{}' allows network access, which this build cannot limit to a tool yet; \
                 a destination the whole server may use can be allowed in 'runtime'",
                tool.name
            )));
        }
    }
    workers.sort_by_key(|worker| !worker.control);
    Ok(workers
        .into_iter()
        .map(|worker| {
            let mut own = worker.process_policy;
            own.grant_bindings = policy
                .grant_bindings
                .as_deref()
                .and_then(|bindings| bindings.only_for(&own));
            ProcessPlan {
                worker: Some(worker.id.name),
                tools: worker.tools,
                policy: own,
            }
        })
        .collect())
}

/// Why this build does not run the tools of one server in several processes
/// on `target`. Linux has more conditions, which depend on the machine.
fn split_refusal(target: &ExecutionTarget) -> Option<&'static str> {
    if target.substrate != ExecutionSubstrate::Native {
        return Some("this build cannot run them apart inside a container or virtual machine yet");
    }
    match target.workload_os {
        TargetOs::Linux => None,
        TargetOs::Other(_) => Some("this build cannot run them apart on this system"),
        TargetOs::MacOs => Some(
            "on macOS it has not been confirmed on a real machine yet that the processes cannot \
             reach each other",
        ),
        TargetOs::Windows if split_under_test(target) => None,
        TargetOs::Windows => Some(
            "on Windows it has not been confirmed on a real machine yet that the processes \
             cannot reach each other",
        ),
    }
}

/// Lets a debug build run the tools of a server in several AppContainers, so
/// that tests on a real machine can show whether they stay apart.
pub(crate) const WINDOWS_SPLIT_ENV: &str = "MCP_WRIT_TEST_WINDOWS_SPLIT";

/// Whether a test asks for what is still to be confirmed.
fn split_under_test(target: &ExecutionTarget) -> bool {
    cfg!(all(windows, debug_assertions))
        && target.effective_windows_mechanism() == Some(WindowsNativeMechanism::AppContainer)
        && std::env::var_os(WINDOWS_SPLIT_ENV).is_some_and(|v| v == "1")
}

/// Refuse a policy that this build cannot start on `target`.
pub fn check_launch(policy: &Policy, target: &ExecutionTarget) -> Result<(), PolicyError> {
    processes(policy, target).map(drop)
}

/// [`check_launch`] for the runner inside a container, which sees a native
/// target.
pub fn check_guest_launch(policy: &Policy) -> Result<(), PolicyError> {
    if processes(policy, &ExecutionTarget::native())?.len() > 1 {
        return Err(refusal(
            "this runner cannot run the tools of one server in separate processes",
        ));
    }
    Ok(())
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

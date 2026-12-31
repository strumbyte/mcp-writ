//! Which version 4 policies this build can start, and with what.

use std::borrow::Cow;

use crate::error::PolicyError;
use crate::execution::ExecutionTarget;
use crate::policy::Policy;

use super::plan::plan_policy;

fn refusal(message: impl Into<String>) -> PolicyError {
    PolicyError::Validation(message.into())
}

/// The policy of the process a launch of `policy` starts: the policy itself
/// up to version 3, and in version 4 the permissions of its only worker.
/// `policy` is bound to one server.
pub(crate) fn process_policy<'a>(
    policy: &'a Policy,
    target: &ExecutionTarget,
) -> Result<Cow<'a, Policy>, PolicyError> {
    if !policy.uses_isolation() {
        return Ok(Cow::Borrowed(policy));
    }
    let mut workers = plan_policy(policy, target)?.workers;
    let worker = match workers.len() {
        1 => workers.remove(0),
        count => {
            let names: Vec<&str> = workers.iter().map(|w| w.id.name.as_str()).collect();
            return Err(refusal(format!(
                "this build cannot run the tools of one server in separate processes yet, and \
                 the policy needs {count} ({}); use 'workers \"shared\"' if every tool may have \
                 all of these permissions",
                names.join(", ")
            )));
        }
    };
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
    if !policy
        .effective_runtime(worker.id.server.as_deref())
        .process
    {
        return Err(refusal(
            "this build cannot keep a version 4 server from starting child processes yet; \
             declare 'runtime { process { allow } }' to accept that",
        ));
    }
    let mut out = worker.process_policy;
    out.grant_bindings = policy.grant_bindings.clone();
    Ok(Cow::Owned(out))
}

/// Refuse a policy that `process_policy` cannot turn into one process.
pub fn check_launch(policy: &Policy, target: &ExecutionTarget) -> Result<(), PolicyError> {
    process_policy(policy, target).map(drop)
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
/// 3, and in version 4 what [`process_policy`] returned.
pub(crate) fn is_process_policy(policy: &Policy) -> bool {
    !policy.uses_isolation()
        || (policy.tools.is_empty()
            && policy.isolation.is_empty()
            && policy.runtime_process == Some(true))
}

use std::collections::HashSet;

use super::{MAX_SUPPORTED_VERSION, MIN_SUPPORTED_VERSION, Policy, TransportType};
use crate::error::PolicyError;
use crate::execution::{ExecutionTarget, TargetOs};

mod paths;
mod psec;
#[cfg(test)]
mod tests;

pub(crate) use paths::covers_or_same_for;
#[cfg(target_os = "linux")]
pub(crate) use paths::deny_pattern_intersects_literal_recursive_grant;
#[cfg(any(target_os = "windows", target_os = "linux"))]
pub(crate) use paths::deny_pattern_intersects_recursive_grant;
#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
pub(crate) use paths::deny_pattern_intersects_recursive_grant_for;
#[cfg(target_os = "linux")]
pub(crate) use paths::deny_pattern_with_literal_prefix_covers;
pub(crate) use paths::landlock_grant_base;
pub(crate) use paths::{DenyNames, deny_can_match_below, deny_covers};
pub use paths::{covers_or_same, deny_pattern_covers, normalize_fs_pattern};
#[cfg(any(target_os = "windows", test))]
pub(crate) use psec::{
    NAME_LAYER_GUIDANCE, entry_needs_name_layer, psec_fs_path_expressible, psec_ipv4_expressible,
};
use psec::{validate_psec_expressibility, validate_target_network_enforcement};

/// Run all policy validations for the OS this process runs on.
///
/// Compatibility wrapper for native launches and the in-guest runner, where
/// the workload target is the process's own OS. Callers that know the
/// workload runs elsewhere (e.g. a container guest on another OS) must use
/// [`validate_policy_for_target`] instead.
pub fn validate_policy(policy: &Policy) -> Result<(), PolicyError> {
    validate_policy_for_target(policy, &ExecutionTarget::native())
}

/// Run all policy validations against an explicit execution target.
///
/// General consistency checks (version, duplicates, shape contracts, …) are
/// target-independent; checks about what the target OS can represent or
/// enforce — path separators, drive notation, case sensitivity, and
/// OS-specific enforcement limits — decide against `target.workload_os`,
/// never against the build host.
pub fn validate_policy_for_target(
    policy: &Policy,
    target: &ExecutionTarget,
) -> Result<(), PolicyError> {
    validate_policy_inner(policy, Some(target))
}

/// Run the document-level validations that do not depend on where the
/// workload executes.
///
/// This is the load contract for policy-evaluating components that are
/// *not* the workload's OS sandbox — e.g. the `dns-gate` resolver, which
/// is itself the enforcement for the name layer it evaluates. Checks that
/// ask whether a launch substrate can express a rule (Landlock additive
/// fs denials, AppContainer per-destination egress, PSEC expressibility)
/// are the launch path's responsibility and stay exclusive to
/// [`validate_policy_for_target`]: refusing them here would make the
/// broker unusable on exactly the hosts that need it, while accepting
/// them grants the gate only the name rules it enforces itself.
pub fn validate_policy_document(policy: &Policy) -> Result<(), PolicyError> {
    validate_policy_inner(policy, None)
}

fn validate_policy_inner(
    policy: &Policy,
    target: Option<&ExecutionTarget>,
) -> Result<(), PolicyError> {
    validate_version(policy)?;
    validate_mcp_rules(policy)?;
    validate_required_fields(policy)?;
    validate_duplicate_tools(policy)?;
    validate_paths(policy)?;
    super::isolation::plan::validate_declarations(policy)?;
    if let Some(target) = target {
        validate_subpath_denials(policy, target.workload_os)?;
        if policy.uses_isolation() {
            validate_workers(policy, target)?;
        }
    }
    validate_hash_entries(policy)?;
    validate_unix_optins(policy, target)?;
    if let Some(target) = target.filter(|_| !policy.uses_isolation()) {
        validate_target_network_enforcement(policy, target)?;
        validate_psec_expressibility(policy, target)?;
    }
    validate_per_tool_syscalls(policy)?;
    validate_nat64_prefixes(policy)?;
    validate_v3_declarations(policy)?;
    validate_per_tool_environment(policy)?;
    validate_environment_names(policy)?;
    validate_hash_workload_identity(policy)?;
    validate_side_effect_consistency(policy)?;
    validate_trajectory_requires_side_effect(policy)?;
    validate_deputy_contracts(policy)?;
    validate_opaque_declarations(policy)?;
    validate_args_schemas(policy)?;
    Ok(())
}

/// Version 4: what a target can enforce is decided per worker, on the
/// permissions that worker would really receive.
fn validate_workers(policy: &Policy, target: &ExecutionTarget) -> Result<(), PolicyError> {
    for mut worker in super::isolation::plan::plan_policy(policy, target)?.workers {
        // A server's own `runtime` only shows up in the worker.
        validate_unix_optins(&worker.process_policy, Some(target))?;
        validate_target_network_enforcement(&worker.process_policy, target)?;
        // PSEC takes literal paths and covers what is below them, which is
        // what the trailing `/**` says.
        let fs = &mut worker.process_policy.fs;
        for path in [&mut fs.read_only, &mut fs.read_write, &mut fs.executable]
            .into_iter()
            .flatten()
        {
            if let Some(base) = path
                .strip_suffix("/**")
                .or_else(|| path.strip_suffix("\\**"))
            {
                // A drive root needs its separator: `C:` is relative.
                *path = if base.ends_with(':') {
                    format!("{base}/")
                } else {
                    base.to_string()
                };
            }
        }
        // Wildcard denies become the places they match at launch. What is
        // above the wildcard is still resolved as a path.
        let backslash = target.workload_os.separates_backslash();
        fs.denied_paths.retain_mut(|path| {
            let Some(start) = crate::pathutil::first_wildcard_name(path, backslash) else {
                return true;
            };
            path.truncate(start);
            // `/**/.env` holds for the drive the server starts on, which only
            // the launch knows.
            !matches!(path.as_str(), "/" | "\\")
        });
        validate_psec_expressibility(&worker.process_policy, target)?;
    }
    Ok(())
}

/// `arguments { opaque ... }` is a schema-v2 declaration: a v1 document
/// has no closed tool shape to carry it (the parser already refuses),
/// and a programmatically built policy that sets `opaque_fields` under
/// `version < 2` must hit the same contract. `OpaqueField::parse` is
/// the only constructor, so per-entry shape is already enforced; the
/// set-level bounds are re-applied here for merges that accumulated
/// entries across documents.
fn validate_opaque_declarations(policy: &Policy) -> Result<(), PolicyError> {
    use crate::policy::opaque::MAX_OPAQUE_FIELDS;
    use std::collections::HashSet;
    for tool in &policy.tools {
        if tool.opaque_fields.is_empty() {
            continue;
        }
        if policy.version < 2 {
            return Err(PolicyError::Validation(format!(
                "'arguments' on tool '{}' requires 'policy version=2'",
                tool.name
            )));
        }
        if tool.opaque_fields.len() > MAX_OPAQUE_FIELDS {
            return Err(PolicyError::Validation(format!(
                "tool '{}' declares more than {MAX_OPAQUE_FIELDS} opaque fields",
                tool.name
            )));
        }
        let mut seen = HashSet::new();
        for field in &tool.opaque_fields {
            if !seen.insert(field.segments()) {
                return Err(PolicyError::Validation(format!(
                    "tool '{}' declares duplicate opaque field '{}'",
                    tool.name, field.source
                )));
            }
        }
    }
    Ok(())
}

/// A `deputy` block requires `confused_deputy_protection` — with the
/// feature off, the declared role/extraction rules would be silently
/// inert, which is the "configuration lost" failure mode the contract
/// forbids. It also requires schema v2 (an older parser has no closed
/// tool shape to reject it with). `DeputyPolicy::validate` re-applies the
/// structural role/rule checks so policies built without parsing hit the
/// same contract.
fn validate_deputy_contracts(policy: &Policy) -> Result<(), PolicyError> {
    for tool in &policy.tools {
        let Some(ref dep) = tool.deputy else {
            continue;
        };
        if policy.version < 2 {
            return Err(PolicyError::Validation(format!(
                "'deputy' on tool '{}' requires 'policy version=2'",
                tool.name
            )));
        }
        if !policy.confused_deputy_protection {
            return Err(PolicyError::Validation(format!(
                "tool '{}' declares 'deputy' but 'confused_deputy_protection' is not enabled",
                tool.name
            )));
        }
        dep.validate()
            .map_err(|e| PolicyError::Validation(format!("tool '{}': {e}", tool.name)))?;
    }
    Ok(())
}

/// `allow unix=` is a schema-v2, Linux-only AF_UNIX opt-in (D-2). The
/// version gate is document-level so programmatic policies get the same
/// contract; the OS check runs only when a launch target is known —
/// `validate_policy_document` callers (the dns-gate broker) never
/// evaluate socket-path grants.
fn validate_unix_optins(
    policy: &Policy,
    target: Option<&ExecutionTarget>,
) -> Result<(), PolicyError> {
    let has_unix = policy
        .network
        .outbound
        .egress_rules()
        .iter()
        .any(|r| matches!(r.dest, crate::policy::EgressDest::Unix(_)));
    if !has_unix {
        return Ok(());
    }
    if policy.version < 2 {
        return Err(PolicyError::Validation(
            "'allow unix=' requires 'policy version=2'".into(),
        ));
    }
    if let Some(target) = target
        && target.workload_os != TargetOs::Linux
    {
        return Err(PolicyError::Validation(format!(
            "'allow unix=' is a Linux-only opt-in — the {} enforcement \
             route cannot express socket-path grants",
            target.workload_os.name()
        )));
    }
    Ok(())
}

/// Trajectory matching is fail-closed on `side_effect`. An allowed tool
/// without one would skip every `after` rule.
fn validate_trajectory_requires_side_effect(policy: &Policy) -> Result<(), PolicyError> {
    if !policy.trajectory {
        return Ok(());
    }
    for tool in &policy.tools {
        if !tool.allowed {
            continue;
        }
        if tool
            .side_effect
            .as_deref()
            .is_none_or(|s| s.trim().is_empty())
        {
            return Err(PolicyError::Validation(format!(
                "trajectory is enabled but allowed tool '{}' is missing side_effect",
                tool.name
            )));
        }
    }
    Ok(())
}

/// Enforce documented `side_effect` values and their load-time contracts.
///
/// Allowed values: `read_only` / `write` / `network` / `execute`.
/// `read_only` forbids write globs (except `/dev/null`), a tool-explicit network sub-policy, and
/// process exec. `write` combined with process exec (anything other than
/// `process deny-all`) is an error up to v3. Version 4 enforces child
/// processes on their own, so a reader may start one (`git status`).
fn validate_side_effect_consistency(policy: &Policy) -> Result<(), PolicyError> {
    use crate::policy::SideEffect;

    for tool in &policy.tools {
        let Some(ref raw) = tool.side_effect else {
            continue;
        };
        let side_effect = SideEffect::parse(raw).map_err(PolicyError::Validation)?;
        match side_effect {
            SideEffect::ReadOnly => {
                if tool_has_write_glob(tool) {
                    return Err(PolicyError::Validation(format!(
                        "tool '{}' has side_effect=\"read_only\" but declares a write glob \
                         (mode=\"write\" / read_write_paths)",
                        tool.name
                    )));
                }
                if tool.network_explicit {
                    return Err(PolicyError::Validation(format!(
                        "tool '{}' has side_effect=\"read_only\" but declares a network sub-policy",
                        tool.name
                    )));
                }
                if tool.process_exec_allowed && !policy.uses_isolation() {
                    return Err(PolicyError::Validation(format!(
                        "tool '{}' has side_effect=\"read_only\" but allows process execution",
                        tool.name
                    )));
                }
            }
            SideEffect::Write => {
                if tool.process_exec_allowed && !policy.uses_isolation() {
                    return Err(PolicyError::Validation(format!(
                        "tool '{}' has side_effect=\"write\" combined with process execution; \
                         v1 is strict (process deny-all is the only allowed exec pairing)",
                        tool.name
                    )));
                }
            }
            SideEffect::Network | SideEffect::Execute => {}
        }
    }
    Ok(())
}

/// `/dev/null` does not count: a write to it changes nothing, and tools
/// inherit it from the interpreter runtime grants (Node and Python open it
/// read-write at startup). Only that exact spelling is exempt.
fn tool_has_write_glob(tool: &crate::policy::ToolPolicy) -> bool {
    tool.fs
        .as_ref()
        .is_some_and(|fs| fs.process_writes().any(|p| p != "/dev/null"))
}

/// Check that the policy version is supported: v1 (open `tool` shape) and
/// v2 (closed `tool` shape + `mcp` passage rules) both load; anything
/// else fails closed.
fn validate_version(policy: &Policy) -> Result<(), PolicyError> {
    if !(MIN_SUPPORTED_VERSION..=MAX_SUPPORTED_VERSION).contains(&policy.version) {
        return Err(PolicyError::Validation(format!(
            "unsupported policy version {}, expected {MIN_SUPPORTED_VERSION}..={MAX_SUPPORTED_VERSION}",
            policy.version,
        )));
    }
    Ok(())
}

/// `mcp` passage rules are a schema-v2 contract.
///
/// The parser already enforces this for KDL input; this guards
/// programmatically constructed policies, so a v1 `Policy` assembled
/// in code cannot smuggle `mcp` rules past the load boundary.
///
/// Atom overlap is deliberately not checked here: rules merged across
/// documents (`include`, `extends`, `when`) union per server and resolve
/// deny-first in `resolve_atoms`; same-document collisions remain a
/// `kdl_parse` load error. What remains guarded is atom reachability —
/// a programmatically built rule that expands to no ledger atom would
/// otherwise be dead weight the parser never got to reject.
fn validate_mcp_rules(policy: &Policy) -> Result<(), PolicyError> {
    if policy.mcp_rules.is_empty() {
        return Ok(());
    }
    if policy.version < 2 {
        return Err(PolicyError::Validation(
            "mcp rules require 'policy version=2'".to_string(),
        ));
    }
    for entry in &policy.mcp_rules {
        let server = entry.server_name.as_deref().unwrap_or("<unnamed>");
        for rule in entry.rules() {
            if super::mcp::method_slots(&rule.method).is_empty() {
                return Err(PolicyError::Validation(format!(
                    "unknown MCP method \"{}\" in mcp rules for server '{server}'",
                    rule.method
                )));
            }
            if rule.atoms().is_empty() {
                return Err(PolicyError::Validation(format!(
                    "mcp rule for method \"{}\" in server '{server}' targets no valid \
                     rule-key combination after protocol=/direction= filtering",
                    rule.method
                )));
            }
        }
    }
    Ok(())
}

/// Check that required fields are present and valid.
fn validate_required_fields(policy: &Policy) -> Result<(), PolicyError> {
    if matches!(policy.transport.type_, TransportType::Http)
        && policy.transport.listen_addr.is_none()
    {
        return Err(PolicyError::Validation(
            "transport type 'http' requires 'listen_addr'".to_string(),
        ));
    }

    for (i, tool) in policy.tools.iter().enumerate() {
        if tool.name.trim().is_empty() {
            return Err(PolicyError::Validation(format!(
                "tool entry at index {i} has an empty 'name'",
            )));
        }
    }

    Ok(())
}

/// Detect duplicate tool identities `(server, name)`.
fn validate_duplicate_tools(policy: &Policy) -> Result<(), PolicyError> {
    let mut seen = HashSet::new();
    for tool in &policy.tools {
        let trimmed = tool.name.trim();
        let server = tool.server.as_deref().unwrap_or("");
        let key = format!("{server}\0{trimmed}");
        if !seen.insert(key) {
            return Err(PolicyError::Validation(format!(
                "duplicate tool name '{}' for server '{}'",
                trimmed,
                if server.is_empty() {
                    "<default>"
                } else {
                    server
                },
            )));
        }
    }
    Ok(())
}

/// Validate paths in tool fs policies and global fs policy.
fn validate_paths(policy: &Policy) -> Result<(), PolicyError> {
    for tool in &policy.tools {
        if let Some(ref fs) = tool.fs {
            validate_fs_target_contract(fs, &format!("tool '{}'", tool.name))?;
            for path in &fs.allowed_paths {
                if path.trim().is_empty() {
                    return Err(PolicyError::Validation(format!(
                        "tool '{}' contains an empty 'allowed_paths' entry",
                        tool.name,
                    )));
                }
            }
            for path in &fs.denied_paths {
                if path.trim().is_empty() {
                    return Err(PolicyError::Validation(format!(
                        "tool '{}' contains an empty 'denied_paths' entry",
                        tool.name,
                    )));
                }
            }
        }
    }

    for path in &policy.fs.read_only {
        if path.trim().is_empty() {
            return Err(PolicyError::Validation(
                "fs.read_only contains an empty path".to_string(),
            ));
        }
    }
    for path in &policy.fs.read_write {
        if path.trim().is_empty() {
            return Err(PolicyError::Validation(
                "fs.read_write contains an empty path".to_string(),
            ));
        }
    }
    for path in &policy.fs.executable {
        if path.trim().is_empty() {
            return Err(PolicyError::Validation(
                "fs.executable contains an empty path".to_string(),
            ));
        }
    }

    Ok(())
}

/// The opt-in removes only a required argument, never a path restriction.
pub(crate) fn validate_fs_target_contract(
    fs: &super::FsToolPolicy,
    context: &str,
) -> Result<(), PolicyError> {
    if fs.require_path == Some(false) && !fs.allows_pathless_call() {
        return Err(PolicyError::Validation(format!(
            "{context}: filesystem require-path #false requires an explicitly empty allow-list \
             (allow none=#true); filesystem grants are not permitted on this tool"
        )));
    }
    Ok(())
}

fn grant_overlap_covers_for(covering: &str, covered: &str, os: TargetOs) -> bool {
    if os != TargetOs::Linux {
        return covers_or_same_for(covering, covered, os);
    }
    let covering = landlock_grant_base(covering).unwrap_or(covering);
    let covered = landlock_grant_base(covered).unwrap_or(covered);
    covers_or_same_for(covering, covered, os)
}

fn validate_subpath_denials(policy: &Policy, os: TargetOs) -> Result<(), PolicyError> {
    // Version 4 leaves the denied part out of a grant instead, and
    // compares the grants of each worker on its own.
    if policy.uses_isolation() {
        return Ok(());
    }
    // 1. Tool-level: allowed_paths vs denied_paths
    for tool in &policy.tools {
        if !tool.allowed {
            continue;
        }
        if let Some(ref fs) = tool.fs {
            for denied in &fs.denied_paths {
                for allowed in &fs.allowed_paths {
                    if covers_or_same_for(allowed, denied, os) {
                        return Err(PolicyError::Validation(format!(
                            "tool '{}' path '{}' is denied under allowed parent path '{}'. Landlock additive rulesets cannot carve out sub-path denials under an allowed directory",
                            tool.name, denied, allowed
                        )));
                    }
                }
                for global_allowed in policy
                    .fs
                    .read_only
                    .iter()
                    .chain(policy.fs.read_write.iter())
                    .chain(policy.fs.executable.iter())
                {
                    if covers_or_same_for(global_allowed, denied, os) {
                        return Err(PolicyError::Validation(format!(
                            "tool '{}' path '{}' is denied under global allowed parent path '{}'. Landlock additive rulesets cannot carve out sub-path denials under an allowed directory",
                            tool.name, denied, global_allowed
                        )));
                    }
                }
            }
        }
    }

    // 2. Global defaults: denied_paths vs read_only/read_write/executable
    for denied in &policy.fs.denied_paths {
        for allowed in policy
            .fs
            .read_only
            .iter()
            .chain(policy.fs.read_write.iter())
            .chain(policy.fs.executable.iter())
        {
            if covers_or_same_for(allowed, denied, os) {
                return Err(PolicyError::Validation(format!(
                    "global path '{}' is denied under global allowed parent path '{}'. Landlock additive rulesets cannot carve out sub-path denials under an allowed directory",
                    denied, allowed
                )));
            }
        }
    }

    // 3. Writable ∩ executable is a drop-and-run channel: a directory the
    // child can write that also permits mapping code lets it plant and
    // execute arbitrary binaries. Overlap in either direction rejects —
    // exec-under-write and write-under-exec both compose to the channel.
    // Tool filesystem grants merge into the same process-wide ruleset, so
    // a tool's write path is checked against global exec paths too.
    let tool_writes = policy
        .tools
        .iter()
        .filter(|t| t.allowed)
        .flat_map(|t| t.fs.iter().flat_map(|fs| fs.read_write_paths.iter()));
    for exec in &policy.fs.executable {
        for write in policy.fs.read_write.iter().chain(tool_writes.clone()) {
            if grant_overlap_covers_for(exec, write, os)
                || grant_overlap_covers_for(write, exec, os)
            {
                return Err(PolicyError::Validation(format!(
                    "path '{exec}' (mode=\"exec\") overlaps writable path '{write}': a writable+executable directory is a drop-and-run channel; keep code sources and writable data apart"
                )));
            }
        }
    }

    Ok(())
}

fn validate_per_tool_syscalls(policy: &Policy) -> Result<(), PolicyError> {
    for tool in &policy.tools {
        if tool.syscalls_explicit {
            return Err(PolicyError::Validation(format!(
                "tool '{}' declares per-tool syscalls, which are not enforced; \
                 move syscall rules to defaults.syscalls",
                tool.name
            )));
        }
    }
    Ok(())
}

/// Trusted NAT64 prefixes are security-sensitive routing facts: a bad
/// spelling must never degrade to "no translation configured". The KDL
/// parser validates the same grammar; this guards policies assembled
/// programmatically or materialized through a merge.
fn validate_nat64_prefixes(policy: &Policy) -> Result<(), PolicyError> {
    policy
        .network
        .outbound
        .trusted_nat64_prefixes()
        .map_err(|e| {
            PolicyError::Validation(format!("invalid 'nat64' prefix in defaults.network: {e}"))
        })?;
    Ok(())
}

/// `policy version=3` declarations — `deny` under `defaults.syscalls`
/// and `replace=#true` on tool sub-blocks — must not appear in a policy
/// an earlier version produced. The parser gates them for KDL input;
/// this guards policies assembled programmatically.
fn validate_v3_declarations(policy: &Policy) -> Result<(), PolicyError> {
    if policy.version >= 3 {
        return Ok(());
    }
    if !policy.syscalls.denied.is_empty() {
        return Err(PolicyError::Validation(
            "'deny' under 'defaults.syscalls' requires 'policy version=3'".into(),
        ));
    }
    if !policy.network.outbound.nat64_prefixes.is_empty() {
        return Err(PolicyError::Validation(
            "'nat64' under 'defaults.network' requires 'policy version=3'".into(),
        ));
    }
    for tool in &policy.tools {
        if tool.fs_replace || tool.network_replace || tool.syscalls_replace {
            return Err(PolicyError::Validation(format!(
                "tool '{}' carries 'replace=#true', which requires 'policy version=3'",
                tool.name
            )));
        }
    }
    Ok(())
}

/// `environment` under a tool, profile, or server-defaults is not a
/// per-tool category; only `defaults.environment` is enforced.
fn validate_per_tool_environment(policy: &Policy) -> Result<(), PolicyError> {
    for tool in &policy.tools {
        if tool.environment_explicit {
            return Err(PolicyError::Validation(format!(
                "tool '{}' declares per-tool environment, which is not enforced; \
                 move environment rules to defaults.environment",
                tool.name
            )));
        }
    }
    Ok(())
}

/// Environment variable names in `defaults.environment` must be usable in a
/// `KEY=value` pair: non-empty, no `=`, no NUL. The `inherit-parent`
/// opt-in is exclusive: under ambient inheritance an allow list is dead
/// configuration, so a state holding both is refused (the parser already
/// rejects it; this guards programmatic policies).
fn validate_environment_names(policy: &Policy) -> Result<(), PolicyError> {
    if policy.environment.inherit_parent && !policy.environment.allowed.is_empty() {
        return Err(PolicyError::Validation(
            "defaults.environment cannot combine 'inherit-parent #true' with 'allow' \
             entries — inheritance already delivers every parent variable"
                .into(),
        ));
    }
    for name in &policy.environment.allowed {
        if name.is_empty() || name.contains('=') || name.contains('\0') {
            return Err(PolicyError::Validation(format!(
                "invalid environment variable name '{}' in defaults.environment; \
                 names must be non-empty and must not contain '=' or NUL",
                name.escape_debug()
            )));
        }
    }
    Ok(())
}

fn validate_hash_workload_identity(policy: &Policy) -> Result<(), PolicyError> {
    use super::HashType;
    let file_hashes: Vec<_> = policy
        .hash_entries
        .iter()
        .filter(|e| {
            matches!(
                e.hash_type,
                HashType::Binary | HashType::Lockfile | HashType::Entrypoint
            )
        })
        .collect();
    if file_hashes.is_empty() {
        return Ok(());
    }
    let has_identity = file_hashes
        .iter()
        .any(|e| matches!(e.hash_type, HashType::Binary | HashType::Entrypoint));
    if !has_identity {
        return Err(PolicyError::Validation(
            "hash entries include lockfile hashes but no binary-hash or entrypoint-hash; \
             lockfiles are dependency evidence and cannot authorize a launched workload"
                .into(),
        ));
    }
    Ok(())
}

/// `args_schema` is a contract the Auditor enforces at call time — a
/// schema carrying constructs the evaluator cannot express must surface
/// at load, not mid-session when a call happens to hit it. Schema v2
/// refuses the load outright (v2 is the versioned contract for the full
/// supported subset); v1 keeps loading with a warning — an older policy
/// still fails closed per-call via the evaluator's own keyword guard.
///
/// `@file` references are inlined by the KDL parser when a base
/// directory exists, so loaded file contents reach this scan like
/// inline JSON. A schema still carrying `@` at this point had no
/// source directory to resolve against — parsed from a string or built
/// programmatically. v2 refuses it: the closed contract cannot carry a
/// schema the load never inspected (`Policy::inlined_schemas` resolves
/// programmatic references first). v1 keeps the skip — the Auditor's
/// call-time resolver applies its own cwd-scoped check there.
///
/// Every configured tool is scanned, including ones denied outright —
/// a schema on dead config is still a defect the author should see.
fn validate_args_schemas(policy: &Policy) -> Result<(), PolicyError> {
    for tool in &policy.tools {
        let Some(ref schema_ref) = tool.args_schema else {
            continue;
        };
        let tool_name = crate::termutil::sanitize_for_terminal(&tool.name);
        if schema_ref.trim_start().starts_with('@') {
            if policy.version >= 2 {
                return Err(PolicyError::Validation(format!(
                    "tool '{tool_name}' args_schema is an unresolved '@file' reference; \
                     policy version 2 requires the schema contents at load time — \
                     inline the JSON or resolve it via Policy::inlined_schemas"
                )));
            }
            continue;
        }
        let findings = crate::schema_spec::unsupported_schema_findings(schema_ref);
        if findings.is_empty() {
            continue;
        }
        // Findings embed schema member names and `tool.name` is policy
        // data — both are untrusted strings in a terminal-bound message.
        let detail = findings
            .iter()
            .map(|f| crate::termutil::sanitize_for_terminal(f))
            .collect::<Vec<_>>()
            .join("; ");
        if policy.version >= 2 {
            return Err(PolicyError::Validation(format!(
                "tool '{tool_name}' args_schema uses unsupported schema features: {detail}"
            )));
        }
        eprintln!(
            "Warning: tool '{tool_name}' args_schema uses unsupported schema features: {detail}; \
             tools/call arguments will fail schema validation at run time"
        );
    }
    Ok(())
}

fn validate_hash_entries(policy: &Policy) -> Result<(), PolicyError> {
    let mut seen_targets = HashSet::new();
    for entry in &policy.hash_entries {
        if entry.target.trim().is_empty() {
            return Err(PolicyError::Validation(format!(
                "hash entry for server '{}' has an empty target",
                entry.server_name
            )));
        }
        let key = format!(
            "{}:{}:{}",
            entry.server_name,
            entry.hash_type.as_str(),
            entry.target
        );
        if !seen_targets.insert(key) {
            return Err(PolicyError::Validation(format!(
                "duplicate hash target '{}' for server '{}'",
                entry.target, entry.server_name
            )));
        }
    }
    Ok(())
}

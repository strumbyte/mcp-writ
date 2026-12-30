use std::collections::HashSet;
use std::path::Path;

use super::{Policy, SchemaFileAccess};
use crate::error::PolicyError;
use crate::execution::{ExecutionTarget, TargetOs};

pub use super::kdl_parse::{parse_kdl_policy, parse_kdl_policy_with_profiles};
pub use super::provenance::LoadDiagnostics;

/// Emit the load's warnings and apply `MCP_WRIT_REPLACE_MODE` and
/// `MCP_WRIT_REVIEW_MODE` — the enforce-side half of a scanned load.
fn enforce_load_diagnostics(diag: &LoadDiagnostics) -> Result<(), PolicyError> {
    diag.emit_warnings();
    super::provenance::ReplaceMode::from_env().enforce(diag)?;
    super::review::ReviewMode::from_env().enforce(&diag.review_markers)?;
    Ok(())
}

/// Load a KDL policy file from disk, process extends/include/when directives,
/// and validate for the OS this process runs on.
///
/// This is the native-compatibility entry point: it validates against the OS
/// this process runs on. The in-guest runner goes through
/// [`super::loader::load_policy_for_target`] with `ExecutionTarget::native()`,
/// which lands here — so a host-supplied target name can never stand in for
/// guest-side checking. Use [`load_kdl_policy_for_target`] when the workload
/// runs under another OS.
pub fn load_kdl_policy(path: &Path) -> Result<Policy, PolicyError> {
    let env = std::env::var("MCP_WRIT_ENV").unwrap_or_default();
    load_kdl_policy_for_target(path, &env, &ExecutionTarget::native())
}

/// Load a KDL policy file with an explicit environment value for `when` evaluation.
/// This avoids reading MCP_WRIT_ENV from the process environment, making it
/// safe for concurrent test execution. Validates for the host OS.
pub fn load_kdl_policy_with_env(path: &Path, env: &str) -> Result<Policy, PolicyError> {
    load_kdl_policy_for_target(path, env, &ExecutionTarget::native())
}

/// Load a KDL policy file, process extends/include/when directives, and
/// validate against an explicit execution target.
///
/// Inheritance and `when` resolution are target-independent; validation
/// runs once on the fully merged policy, so inherited constraints are
/// checked under `target.workload_os` — never the build host's OS unless
/// the target says so. Load warnings print before the mode gates run,
/// so a refused load still shows what was refused.
///
/// Every launch loads its policy here, so this is also where version 4 is
/// refused until its workers are enforced; `check` and `plan` use the
/// scanned variants.
pub fn load_kdl_policy_for_target(
    path: &Path,
    env: &str,
    target: &ExecutionTarget,
) -> Result<Policy, PolicyError> {
    let (policy, diag) = load_kdl_policy_for_target_scanned(path, env, target)?;
    enforce_load_diagnostics(&diag)?;
    super::isolation::refuse_launch(&policy)?;
    Ok(policy)
}

/// Same load as [`load_kdl_policy_for_target`], but returns the
/// [`LoadDiagnostics`] — `// REVIEW` markers, schema laxity warnings,
/// replacement/posture warnings — instead of printing them or enforcing
/// `MCP_WRIT_REPLACE_MODE`/`MCP_WRIT_REVIEW_MODE`. `check` reports them
/// in-band; callers that only need the policy use the enforcing variant.
pub fn load_kdl_policy_for_target_scanned(
    path: &Path,
    env: &str,
    target: &ExecutionTarget,
) -> Result<(Policy, LoadDiagnostics), PolicyError> {
    load_kdl_policy_for_target_scanned_with_schema_access(
        path,
        env,
        target,
        SchemaFileAccess::AllowExternal,
    )
}

/// [`load_kdl_policy_for_target_scanned`] with an explicit boundary for
/// `@file` args-schema reads. Inspection commands pass
/// [`SchemaFileAccess::Confined`]; enforcement callers retain the
/// historical external-file behavior through the unqualified variant.
pub fn load_kdl_policy_for_target_scanned_with_schema_access(
    path: &Path,
    env: &str,
    target: &ExecutionTarget,
    schema_access: SchemaFileAccess,
) -> Result<(Policy, LoadDiagnostics), PolicyError> {
    load_kdl_policy_for_target_scanned_rules_with_schema_access(
        path,
        env,
        target,
        None,
        schema_access,
    )
}

/// Same scanned load as [`load_kdl_policy_for_target_scanned`], but
/// every composition merge runs under `rules` — the v2/v3
/// semantics override `policy resolve --version-diff` uses to replay
/// the same documents under the other rules version. Declaration
/// grammar and version validation still follow each file's declared
/// `policy version=`.
pub fn load_kdl_policy_for_target_scanned_rules(
    path: &Path,
    env: &str,
    target: &ExecutionTarget,
    rules: Option<u32>,
) -> Result<(Policy, LoadDiagnostics), PolicyError> {
    load_kdl_policy_for_target_scanned_rules_with_schema_access(
        path,
        env,
        target,
        rules,
        SchemaFileAccess::AllowExternal,
    )
}

/// [`load_kdl_policy_for_target_scanned_rules`] with an explicit
/// `@file` args-schema filesystem boundary.
pub fn load_kdl_policy_for_target_scanned_rules_with_schema_access(
    path: &Path,
    env: &str,
    target: &ExecutionTarget,
    rules: Option<u32>,
    schema_access: SchemaFileAccess,
) -> Result<(Policy, LoadDiagnostics), PolicyError> {
    let mut visited = HashSet::new();
    let (policy, mut diagnostics) = super::kdl_inherit::load_kdl_policy_internal_rules(
        path,
        &mut visited,
        env,
        rules,
        schema_access,
    )?;
    super::validator::validate_policy_for_target(&policy, target)?;
    let found = super::isolation::load_warnings(&policy, path, target)?;
    diagnostics.warnings.extend(found);
    Ok((policy, diagnostics))
}

/// Same scanned load as [`load_kdl_policy_for_target_scanned_rules`],
/// but validated at the document level rather than against one workload
/// target. This is the inspection contract `policy resolve` needs: the
/// approval hash it prints must be producible for every enforcement
/// surface the operator reviews — a native launch, a cross-OS guest
/// export, the `dns-gate` resolver — and those targets do not share the
/// host's enforceability limits. Refusing a name-ruled or per-destination
/// policy here would make the documented digest workflow unusable on
/// exactly the hosts that need it, while every enforcement consumer
/// re-validates for its real target at launch, export, or listener
/// startup regardless of what an inspector accepted.
pub fn load_kdl_policy_document_scanned_rules(
    path: &Path,
    env: &str,
    rules: Option<u32>,
) -> Result<(Policy, LoadDiagnostics), PolicyError> {
    load_kdl_policy_document_scanned_rules_with_schema_access(
        path,
        env,
        rules,
        SchemaFileAccess::AllowExternal,
    )
}

/// [`load_kdl_policy_document_scanned_rules`] with an explicit `@file`
/// args-schema filesystem boundary.
pub fn load_kdl_policy_document_scanned_rules_with_schema_access(
    path: &Path,
    env: &str,
    rules: Option<u32>,
    schema_access: SchemaFileAccess,
) -> Result<(Policy, LoadDiagnostics), PolicyError> {
    let mut visited = HashSet::new();
    let (policy, mut diagnostics) = super::kdl_inherit::load_kdl_policy_internal_rules(
        path,
        &mut visited,
        env,
        rules,
        schema_access,
    )?;
    super::validator::validate_policy_document(&policy)?;
    let found = super::isolation::legacy::union_warnings(&policy, path, TargetOs::host());
    diagnostics.warnings.extend(found);
    Ok((policy, diagnostics))
}

/// Load a KDL policy for a policy-evaluating component that is not the
/// workload's OS sandbox — the `dns-gate` resolver.
///
/// Inheritance and `when` resolution run identically to a launch load;
/// only the workload-side enforceability checks differ. The gate never
/// launches a workload: it is itself the name-layer enforcement the
/// AppContainer/PSEC checks say the OS lacks, and the fs/syscall layers
/// it does not touch are re-validated by whichever launch actually
/// enforces them. Refusing a name-ruled policy at the gate would deny
/// the broker the error message itself prescribes.
pub fn load_kdl_policy_for_resolver(path: &Path, env: &str) -> Result<Policy, PolicyError> {
    let mut visited = HashSet::new();
    let (policy, diagnostics) =
        super::kdl_inherit::load_kdl_policy_internal(path, &mut visited, env)?;
    super::validator::validate_policy_document(&policy)?;
    enforce_load_diagnostics(&diagnostics)?;
    super::isolation::refuse_launch(&policy)?;
    Ok(policy)
}

#[cfg(test)]
mod tests;

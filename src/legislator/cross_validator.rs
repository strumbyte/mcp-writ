use crate::inspector::elf_parser::starts_process;
use crate::inspector::profile::CapabilityProfile;
use crate::legislator::heuristics::{IntentProfile, Permission, starts_word};
use crate::legislator::sinks::ToolCapability;
use crate::linux_syscalls;

/// Result of cross-validating Capability (binary analysis) against Intent (tool definitions).
#[derive(Debug, Clone)]
pub struct CrossValidationResult {
    /// Case A, plus source-proven capabilities no Intent vouches for
    /// ([`VerdictCase::CapabilityOnly`]).
    pub allowed: Vec<PermissionVerdict>,
    /// Case B: Capability exists but no Intent requires it — excess capability.
    pub blocked: Vec<PermissionVerdict>,
    /// Case C: Intent requires it but Capability lacks evidence — suspicious
    /// or dynamic — plus [`VerdictCase::IntentOnly`] notes on proven tools and
    /// [`VerdictCase::NothingFound`].
    pub warnings: Vec<PermissionVerdict>,
}

/// A single permission verdict from cross-validation.
#[derive(Debug, Clone)]
pub struct PermissionVerdict {
    pub permission: Permission,
    pub tool_name: Option<String>,
    pub reason: String,
    pub case: VerdictCase,
}

/// Which cross-validation case produced this verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerdictCase {
    /// Capability and Intent name the same permission. `reason` spells the
    /// matching pair.
    A,
    /// Capability the Intent does not justify; the tool or class is denied.
    B,
    /// The tool's capability is unproven; the tool is denied.
    C,
    /// The source proves the capability, but no Intent agrees with it. With
    /// `mismatch`, the advertised definition points to something else;
    /// otherwise there was no definition or it gave no signal.
    CapabilityOnly { mismatch: bool },
    /// The Intent suggests a permission that a complete source scan did not
    /// find. The tool keeps the capabilities that were proven.
    IntentOnly,
    /// A complete source scan found no capability, and there is no Intent to
    /// compare. Nothing is claimed about the tool either way.
    NothingFound,
}

/// Check if the capability profile has evidence for the given permission.
fn capability_supports(cap: &CapabilityProfile, perm: &Permission) -> bool {
    match perm {
        Permission::FileRead => {
            cap.symbols.risk_flags.file_system || has_any_syscall(cap, linux_syscalls::FILE_READ)
        }
        Permission::FileWrite => {
            cap.symbols.risk_flags.file_system || has_any_syscall(cap, linux_syscalls::FILE_WRITE)
        }
        // A database is reached over a socket.
        Permission::NetworkOutbound | Permission::DatabaseAccess => {
            cap.symbols.risk_flags.network || has_any_syscall(cap, linux_syscalls::NETWORK)
        }
        Permission::ProcessExec => {
            process_imports(cap).next().is_some() || has_any_syscall(cap, linux_syscalls::PROCESS)
        }
        Permission::Unknown => false, // always Case C
    }
}

/// Imported functions that start a program or the process that will run it.
pub(crate) fn process_imports(cap: &CapabilityProfile) -> impl Iterator<Item = &str> {
    cap.symbols
        .imports
        .iter()
        .map(|i| i.name.as_str())
        .filter(|n| starts_process(n))
}

/// Check if any resolved syscall matches one of the given names.
fn has_any_syscall(cap: &CapabilityProfile, names: &[&str]) -> bool {
    cap.syscalls.iter().any(|sc| {
        sc.syscall_name
            .as_deref()
            .is_some_and(|n| names.contains(&n))
    })
}

/// Detect which "excess" capabilities exist in the binary
/// (capabilities not required by any intent).
fn detect_excess_capabilities(
    cap: &CapabilityProfile,
    intents: &[IntentProfile],
) -> Vec<(Permission, String)> {
    let mut excess = Vec::new();

    // Collect all permissions required by intents
    let all_required: Vec<&Permission> = intents
        .iter()
        .flat_map(|i| &i.required_permissions)
        .collect();

    // Check for excess process execution
    if capability_supports(cap, &Permission::ProcessExec)
        && !all_required.contains(&&Permission::ProcessExec)
    {
        let syscalls: Vec<&str> = cap
            .syscalls
            .iter()
            .filter_map(|sc| sc.syscall_name.as_deref())
            .filter(|n| linux_syscalls::PROCESS.contains(n))
            .collect();
        // A dynamically linked program makes the system call inside libc, so
        // its imports are the only trace.
        let mut functions: Vec<&str> = process_imports(cap).collect();
        functions.sort_unstable();
        functions.dedup();
        let mut found = Vec::new();
        if !syscalls.is_empty() {
            found.push(format!(
                "process execution syscalls ({})",
                syscalls.join(", ")
            ));
        }
        if !functions.is_empty() {
            found.push(format!(
                "imports that can start other programs ({})",
                functions.join(", ")
            ));
        }
        excess.push((
            Permission::ProcessExec,
            format!(
                "Binary has {} but no tool requires ProcessExec",
                found.join(" and ")
            ),
        ));
    }

    // Check for excess network
    if (has_any_syscall(cap, linux_syscalls::NETWORK) || cap.symbols.risk_flags.network)
        && !all_required.contains(&&Permission::NetworkOutbound)
        && !all_required.contains(&&Permission::DatabaseAccess)
    {
        let mut reasons = Vec::new();
        if cap.symbols.risk_flags.network {
            reasons.push("network symbols".to_string());
        }
        let net_sc: Vec<&str> = cap
            .syscalls
            .iter()
            .filter_map(|sc| sc.syscall_name.as_deref())
            .filter(|n| linux_syscalls::NETWORK.contains(n))
            .collect();
        if !net_sc.is_empty() {
            reasons.push(format!("syscalls ({})", net_sc.join(", ")));
        }
        excess.push((
            Permission::NetworkOutbound,
            format!(
                "Binary has network capabilities ({}) but no tool requires NetworkOutbound",
                reasons.join(", ")
            ),
        ));
    }

    // Check for excess file-write
    if (has_any_syscall(cap, linux_syscalls::FILE_WRITE) || cap.symbols.risk_flags.file_system)
        && !all_required.contains(&&Permission::FileWrite)
        && !all_required.contains(&&Permission::FileRead)
    {
        excess.push((
            Permission::FileWrite,
            "Binary has file system capabilities but no tool requires FileRead or FileWrite"
                .to_string(),
        ));
    }

    excess
}

/// Cross-validate Capability (from binary analysis) against Intent (from tool definitions).
///
/// Produces three categories of verdicts:
/// - **Case A** (allowed): Intent requires the permission and the binary has matching capability.
/// - **Case B** (blocked): Binary has capability but no tool requested the corresponding permission.
/// - **Case C** (warnings): Tool requests a permission not evidenced in binary capabilities.
///   The binary is one process-wide profile and its analysis can miss things,
///   so one unproven permission leaves the whole tool unproven: its other
///   permissions are not reported as allowed, or the draft would label the
///   tool by the part that happened to be found.
pub fn cross_validate(
    capability: &CapabilityProfile,
    intents: &[IntentProfile],
) -> CrossValidationResult {
    let mut allowed = Vec::new();
    let mut warnings = Vec::new();

    // For each intent, check each required permission
    for intent in intents {
        let proven = intent
            .required_permissions
            .iter()
            .all(|perm| capability_supports(capability, perm));
        for perm in &intent.required_permissions {
            if proven {
                allowed.push(PermissionVerdict {
                    permission: perm.clone(),
                    tool_name: Some(intent.tool_name.clone()),
                    reason: matched_reason(perm, perm),
                    case: VerdictCase::A,
                });
            } else if !capability_supports(capability, perm) {
                warnings.push(PermissionVerdict {
                    permission: perm.clone(),
                    tool_name: Some(intent.tool_name.clone()),
                    reason: format!(
                        "Tool '{}' requires {} but binary lacks matching capability",
                        intent.tool_name, perm
                    ),
                    case: VerdictCase::C,
                });
            }
        }
    }

    // Detect excess capabilities (Case B)
    let excess = detect_excess_capabilities(capability, intents);
    let blocked: Vec<PermissionVerdict> = excess
        .into_iter()
        .map(|(perm, reason)| PermissionVerdict {
            permission: perm,
            tool_name: None,
            reason,
            case: VerdictCase::B,
        })
        .collect();

    CrossValidationResult {
        allowed,
        blocked,
        warnings,
    }
}

fn matched_reason(capability: &Permission, intent: &Permission) -> String {
    format!("Capability({capability}) ∩ Intent({intent})")
}

/// The Intent permission that accounts for a proven source capability.
/// Writing implies reading, and database access runs over the network or, with
/// a library like `sqlite3`, on files.
fn matching_intent<'a>(
    cap: &ToolCapability,
    perm: &Permission,
    claimed: &'a [Permission],
) -> Option<&'a Permission> {
    let for_database = cap
        .database_files
        .as_ref()
        .is_some_and(|only| only.contains(perm));
    let wider = match perm {
        _ if for_database && claimed.contains(&Permission::DatabaseAccess) => {
            Some(Permission::DatabaseAccess)
        }
        Permission::FileRead => Some(Permission::FileWrite),
        Permission::NetworkOutbound => Some(Permission::DatabaseAccess),
        _ => None,
    };
    claimed
        .iter()
        .find(|c| *c == perm)
        .or_else(|| claimed.iter().find(|c| Some(*c) == wider.as_ref()))
}

/// Judge one proven source capability against what the tool advertises.
fn source_verdict(
    cap: &ToolCapability,
    perm: &Permission,
    intent: Option<&IntentProfile>,
) -> PermissionVerdict {
    let claimed = intent.map_or(&[][..], |i| i.required_permissions.as_slice());
    let (reason, case) = if let Some(claim) = matching_intent(cap, perm, claimed) {
        (matched_reason(perm, claim), VerdictCase::A)
    } else if claimed.iter().any(|c| *c != Permission::Unknown) {
        let names: Vec<&str> = claimed.iter().map(Permission::as_str).collect();
        (
            format!(
                "source has {perm}, but the advertised definition of tool '{}' suggests only {}",
                cap.tool_name,
                names.join(", ")
            ),
            VerdictCase::CapabilityOnly { mismatch: true },
        )
    } else {
        let why = if intent.is_some() {
            "the advertised definition gives no Intent signal"
        } else {
            "no advertised definition to compare"
        };
        (
            format!("Capability({perm}) proven from source; {why}"),
            VerdictCase::CapabilityOnly { mismatch: false },
        )
    };
    PermissionVerdict {
        permission: perm.clone(),
        tool_name: Some(cap.tool_name.clone()),
        reason,
        case,
    }
}

/// Whether the first word of a tool's name reads: `get_status`, `getStatus`,
/// and `get-status`, but not `getaway`.
fn is_read_named(name: &str) -> bool {
    const VERBS: &[&str] = &["get", "list", "find", "read", "fetch", "search"];
    let bytes = name.as_bytes();
    VERBS.iter().any(|verb| {
        let end = verb.len();
        bytes
            .get(..end)
            .is_some_and(|word| word.eq_ignore_ascii_case(verb.as_bytes()))
            && bytes
                .get(end)
                .is_none_or(|next| !next.is_ascii_alphanumeric() || starts_word(bytes, end))
    })
}

fn intent_claims_exec(intent: Option<&IntentProfile>) -> bool {
    intent.is_some_and(|i| i.required_permissions.contains(&Permission::ProcessExec))
}

fn read_only_claim(tool_name: &str, intent: Option<&IntentProfile>) -> bool {
    if intent_claims_exec(intent) {
        return false;
    }
    if is_read_named(tool_name) {
        return true;
    }
    match intent {
        Some(i) => {
            !i.required_permissions.is_empty()
                && i.required_permissions
                    .iter()
                    .all(|p| matches!(p, Permission::FileRead | Permission::Unknown))
        }
        None => false,
    }
}

fn push_audit_risks(cap: &ToolCapability, warnings: &mut Vec<PermissionVerdict>) {
    for risk in &cap.audit_risks {
        warnings.push(PermissionVerdict {
            permission: Permission::Unknown,
            tool_name: Some(cap.tool_name.clone()),
            reason: format!(
                "Tool '{}' has dynamic-code/deserialization audit risk ({risk}); not ProcessExec",
                cap.tool_name
            ),
            case: VerdictCase::C,
        });
    }
}

/// Cross-validate per-tool AST Capability against tools/list Intent.
///
/// ELF `CapabilityProfile` is not reshaped. Interpreters use this path so
/// CPython/Node syscalls are never treated as MCP server Capability.
pub fn cross_validate_source(
    tool_caps: &[ToolCapability],
    intents: &[IntentProfile],
) -> CrossValidationResult {
    let mut allowed = Vec::new();
    let mut blocked = Vec::new();
    let mut warnings = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for cap in tool_caps {
        seen.insert(cap.tool_name.clone());
        let intent = intents.iter().find(|i| i.tool_name == cap.tool_name);

        // Unbound tools and bound-but-incomplete tools share the
        // fail-closed branch: a partial capability (unresolvable
        // `child_process` member, unknown callee, truncated scan) must never
        // produce an allowed verdict. Case C emits the tool denied
        // pending review rather than granting its partial permissions.
        if !cap.bound || !cap.complete {
            let mut reason = cap.warning.clone().unwrap_or_else(|| {
                if !cap.bound {
                    format!(
                        "Tool '{}' is Unbound; Capability is not proven",
                        cap.tool_name
                    )
                } else {
                    format!(
                        "Tool '{}' capability analysis is incomplete; Capability is not proven",
                        cap.tool_name
                    )
                }
            });
            if !cap.permissions.is_empty() {
                let found: Vec<&str> = cap.permissions.iter().map(Permission::as_str).collect();
                reason.push_str(&format!("; found so far: {}", found.join(", ")));
            }
            warnings.push(PermissionVerdict {
                permission: Permission::Unknown,
                tool_name: Some(cap.tool_name.clone()),
                reason,
                case: VerdictCase::C,
            });
            push_audit_risks(cap, &mut warnings);
            continue;
        }

        let deny_exec = cap.permissions.contains(&Permission::ProcessExec)
            && (read_only_claim(&cap.tool_name, intent)
                || (intent.is_some() && !intent_claims_exec(intent)));

        if deny_exec {
            let claim = if read_only_claim(&cap.tool_name, intent) {
                "claims read-only/read-named intent"
            } else {
                "does not advertise running processes"
            };
            blocked.push(PermissionVerdict {
                permission: Permission::ProcessExec,
                tool_name: Some(cap.tool_name.clone()),
                reason: format!(
                    "Tool '{}' {claim} but source has ProcessExec",
                    cap.tool_name
                ),
                case: VerdictCase::B,
            });
        }

        for perm in &cap.permissions {
            if deny_exec && *perm == Permission::ProcessExec {
                continue;
            }
            allowed.push(source_verdict(cap, perm, intent));
        }

        if let Some(intent) = intent {
            for perm in &intent.required_permissions {
                let proven = cap.permissions.contains(perm)
                    || (*perm == Permission::DatabaseAccess
                        && (cap.database_files.is_some()
                            || cap.permissions.contains(&Permission::NetworkOutbound)));
                let case = if cap.permissions.is_empty() {
                    VerdictCase::C
                } else if *perm == Permission::Unknown {
                    // "No signal" is not a claim the source could contradict.
                    continue;
                } else {
                    // A complete scan that found other sinks shows the tool
                    // does not have this one.
                    VerdictCase::IntentOnly
                };
                if !proven {
                    warnings.push(PermissionVerdict {
                        permission: perm.clone(),
                        tool_name: Some(cap.tool_name.clone()),
                        reason: format!(
                            "Tool '{}' requires {} but source lacks a matching sink",
                            intent.tool_name, perm
                        ),
                        case,
                    });
                }
            }
        } else if cap.permissions.is_empty() && cap.audit_risks.is_empty() {
            warnings.push(PermissionVerdict {
                permission: Permission::Unknown,
                tool_name: Some(cap.tool_name.clone()),
                reason: format!(
                    "Tool '{}': no capability found in the source, and no advertised \
                     definition to compare",
                    cap.tool_name
                ),
                case: VerdictCase::NothingFound,
            });
        }

        push_audit_risks(cap, &mut warnings);
    }

    for intent in intents {
        if seen.contains(&intent.tool_name) {
            continue;
        }
        // An empty requirement list would otherwise produce no per-permission
        // verdict at all. The handler is still unproven, so emit one review
        // warning independent of the permission list.
        if intent.required_permissions.is_empty() {
            warnings.push(PermissionVerdict {
                permission: Permission::Unknown,
                tool_name: Some(intent.tool_name.clone()),
                reason: format!(
                    "Tool '{}' is not bound to a literal handler; Capability is not proven",
                    intent.tool_name
                ),
                case: VerdictCase::C,
            });
            continue;
        }
        for perm in &intent.required_permissions {
            warnings.push(PermissionVerdict {
                permission: perm.clone(),
                tool_name: Some(intent.tool_name.clone()),
                reason: format!(
                    "Tool '{}' is not bound to a literal handler; Capability is not proven",
                    intent.tool_name
                ),
                case: VerdictCase::C,
            });
        }
    }

    CrossValidationResult {
        allowed,
        blocked,
        warnings,
    }
}

#[cfg(test)]
mod tests;

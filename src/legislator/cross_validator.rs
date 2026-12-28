use crate::inspector::profile::CapabilityProfile;
use crate::legislator::heuristics::{IntentProfile, Permission};
use crate::legislator::sinks::ToolCapability;

/// Result of cross-validating Capability (binary analysis) against Intent (tool definitions).
#[derive(Debug, Clone)]
pub struct CrossValidationResult {
    /// Case A, plus source-proven capabilities no Intent vouches for
    /// ([`VerdictCase::CapabilityOnly`]).
    pub allowed: Vec<PermissionVerdict>,
    /// Case B: Capability exists but no Intent requires it — excess capability.
    pub blocked: Vec<PermissionVerdict>,
    /// Case C: Intent requires it but Capability lacks evidence — suspicious
    /// or dynamic — plus [`VerdictCase::IntentOnly`] notes on proven tools.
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
}

/// Syscall names that indicate file-read capability.
const FS_READ_SYSCALLS: &[&str] = &[
    "read",
    "openat",
    "open",
    "stat",
    "fstat",
    "lstat",
    "access",
    "readlink",
    "readlinkat",
    "getdents",
    "getdents64",
    "faccessat",
    "faccessat2",
    "newfstatat",
    "statx",
    "lseek",
    "pread64",
];

/// Syscall names that indicate file-write capability.
const FS_WRITE_SYSCALLS: &[&str] = &[
    "write",
    "unlink",
    "unlinkat",
    "rename",
    "renameat",
    "renameat2",
    "mkdir",
    "mkdirat",
    "rmdir",
    "creat",
    "link",
    "linkat",
    "symlink",
    "symlinkat",
    "chmod",
    "fchmod",
    "fchmodat",
    "chown",
    "fchown",
    "fchownat",
    "lchown",
    "truncate",
    "ftruncate",
    "pwrite64",
    "writev",
];

/// Syscall names that indicate network capability.
const NETWORK_SYSCALLS: &[&str] = &[
    "socket",
    "connect",
    "bind",
    "listen",
    "accept",
    "accept4",
    "sendto",
    "recvfrom",
    "sendmsg",
    "recvmsg",
    "shutdown",
    "setsockopt",
    "getsockopt",
    "socketpair",
    "getsockname",
    "getpeername",
];

/// Syscall names that indicate process execution capability.
const PROCESS_SYSCALLS: &[&str] = &["execve", "execveat", "fork", "vfork", "clone", "clone3"];

/// DB connection string patterns to look for in URLs.
const DB_URL_PATTERNS: &[&str] = &[
    "postgres://",
    "postgresql://",
    "mysql://",
    "mongodb://",
    "redis://",
    "sqlite://",
    "mssql://",
];

/// Check if the capability profile has evidence for the given permission.
fn capability_supports(cap: &CapabilityProfile, perm: &Permission) -> bool {
    match perm {
        Permission::FileRead => {
            cap.symbols.risk_flags.file_system || has_any_syscall(cap, FS_READ_SYSCALLS)
        }
        Permission::FileWrite => {
            cap.symbols.risk_flags.file_system || has_any_syscall(cap, FS_WRITE_SYSCALLS)
        }
        Permission::NetworkOutbound => {
            cap.symbols.risk_flags.network || has_any_syscall(cap, NETWORK_SYSCALLS)
        }
        Permission::ProcessExec => {
            cap.symbols.risk_flags.process || has_any_syscall(cap, PROCESS_SYSCALLS)
        }
        Permission::DatabaseAccess => has_db_url_in_strings(cap) || cap.symbols.risk_flags.network,
        Permission::Unknown => false, // always Case C
    }
}

/// Check if any resolved syscall matches one of the given names.
fn has_any_syscall(cap: &CapabilityProfile, names: &[&str]) -> bool {
    cap.syscalls.iter().any(|sc| {
        sc.syscall_name
            .as_deref()
            .is_some_and(|n| names.contains(&n))
    })
}

/// Check if any URL in the string findings matches a DB connection pattern.
fn has_db_url_in_strings(cap: &CapabilityProfile) -> bool {
    cap.strings.urls.iter().any(|url| {
        let lower = url.to_lowercase();
        DB_URL_PATTERNS.iter().any(|pat| lower.starts_with(pat))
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
    if has_any_syscall(cap, PROCESS_SYSCALLS) && !all_required.contains(&&Permission::ProcessExec) {
        let found: Vec<&str> = cap
            .syscalls
            .iter()
            .filter_map(|sc| sc.syscall_name.as_deref())
            .filter(|n| PROCESS_SYSCALLS.contains(n))
            .collect();
        excess.push((
            Permission::ProcessExec,
            format!(
                "Binary has process execution syscalls ({}) but no tool requires ProcessExec",
                found.join(", ")
            ),
        ));
    }

    // Check for excess network
    if (has_any_syscall(cap, NETWORK_SYSCALLS) || cap.symbols.risk_flags.network)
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
            .filter(|n| NETWORK_SYSCALLS.contains(n))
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
    if (has_any_syscall(cap, FS_WRITE_SYSCALLS) || cap.symbols.risk_flags.file_system)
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
/// Writing implies reading, and database access runs over the network.
fn matching_intent<'a>(perm: &Permission, claimed: &'a [Permission]) -> Option<&'a Permission> {
    let wider = match perm {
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
    let (reason, case) = if let Some(claim) = matching_intent(perm, claimed) {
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

fn is_read_named(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    const PREFIXES: &[&str] = &["get_", "list_", "find_", "read_", "fetch_", "search_"];
    const EXACT: &[&str] = &["get", "list", "find", "read", "fetch", "search"];
    PREFIXES.iter().any(|p| n.starts_with(p)) || EXACT.contains(&n.as_str())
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
            warnings.push(PermissionVerdict {
                permission: Permission::Unknown,
                tool_name: Some(cap.tool_name.clone()),
                reason: cap.warning.clone().unwrap_or_else(|| {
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
                }),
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
                        && cap.permissions.contains(&Permission::NetworkOutbound));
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

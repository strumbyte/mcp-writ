use super::*;
use crate::inspector::disasm::SyscallSite;
use crate::inspector::elf_parser::{RiskFlags, SymbolProfile};
use crate::inspector::slicer::{Resolution, ResolvedSyscall};
use crate::inspector::strings::StringFindings;
use crate::legislator::heuristics::{Confidence, IntentProfile, Permission, RiskLevel};

fn make_capability(
    risk_flags: RiskFlags,
    syscall_names: &[&str],
    urls: Vec<&str>,
    paths: Vec<&str>,
) -> CapabilityProfile {
    let syscalls: Vec<ResolvedSyscall> = syscall_names
        .iter()
        .enumerate()
        .map(|(i, name)| ResolvedSyscall {
            site: SyscallSite {
                address: 0x1000 + i as u64 * 0x10,
                offset_in_section: i as u64 * 0x10,
            },
            syscall_number: Some(i as i64),
            syscall_name: Some(name.to_string()),
            kind: crate::inspector::slicer::SyscallKind::Unix,
            resolution: Resolution::Resolved,
            resolution_detail: None,
        })
        .collect();

    CapabilityProfile {
        analysis: crate::inspector::target::AnalysisReport::analyzed_linux_x86_64(),
        symbols: SymbolProfile {
            libraries: vec![],
            imports: vec![],
            risk_flags,
            is_stripped: false,
        },
        syscalls,
        strings: StringFindings {
            urls: urls.into_iter().map(String::from).collect(),
            paths: paths.into_iter().map(String::from).collect(),
            env_vars: vec![],
            truncated: false,
        },
        risk_score: 0,
        risk_summary: vec![],
    }
}

fn make_intent(tool_name: &str, perms: Vec<Permission>) -> IntentProfile {
    IntentProfile {
        tool_name: tool_name.to_string(),
        required_permissions: perms,
        confidence: Confidence::High,
        risk_level: RiskLevel::Medium,
    }
}

// === Case A: Intent + Capability match ===

#[test]
fn test_case_a_file_read_with_fs_syscall() {
    let cap = make_capability(RiskFlags::default(), &["read", "openat"], vec![], vec![]);
    let intents = vec![make_intent("read_file", vec![Permission::FileRead])];
    let result = cross_validate(&cap, &intents);

    assert_eq!(result.allowed.len(), 1);
    assert_eq!(result.allowed[0].case, VerdictCase::A);
    assert_eq!(result.allowed[0].permission, Permission::FileRead);
    assert!(result.warnings.is_empty());
}

#[test]
fn test_case_a_file_read_with_risk_flag() {
    let cap = make_capability(
        RiskFlags {
            file_system: true,
            ..Default::default()
        },
        &[],
        vec![],
        vec![],
    );
    let intents = vec![make_intent("read_file", vec![Permission::FileRead])];
    let result = cross_validate(&cap, &intents);

    assert_eq!(result.allowed.len(), 1);
    assert_eq!(result.allowed[0].case, VerdictCase::A);
}

#[test]
fn test_case_a_network_outbound() {
    let cap = make_capability(RiskFlags::default(), &["socket", "connect"], vec![], vec![]);
    let intents = vec![make_intent("fetch_url", vec![Permission::NetworkOutbound])];
    let result = cross_validate(&cap, &intents);

    assert_eq!(result.allowed.len(), 1);
    assert_eq!(result.allowed[0].permission, Permission::NetworkOutbound);
}

#[test]
fn test_case_a_process_exec() {
    let cap = make_capability(RiskFlags::default(), &["execve"], vec![], vec![]);
    let intents = vec![make_intent(
        "execute_command",
        vec![Permission::ProcessExec],
    )];
    let result = cross_validate(&cap, &intents);

    assert_eq!(result.allowed.len(), 1);
    assert_eq!(result.allowed[0].permission, Permission::ProcessExec);
}

#[test]
fn test_case_a_database_access_via_url() {
    let cap = make_capability(
        RiskFlags::default(),
        &[],
        vec!["postgres://localhost:5432/mydb"],
        vec![],
    );
    let intents = vec![make_intent("query_db", vec![Permission::DatabaseAccess])];
    let result = cross_validate(&cap, &intents);

    assert_eq!(result.allowed.len(), 1);
    assert_eq!(result.allowed[0].permission, Permission::DatabaseAccess);
}

#[test]
fn test_case_a_database_access_via_network_flag() {
    let cap = make_capability(
        RiskFlags {
            network: true,
            ..Default::default()
        },
        &[],
        vec![],
        vec![],
    );
    let intents = vec![make_intent("query_db", vec![Permission::DatabaseAccess])];
    let result = cross_validate(&cap, &intents);

    assert_eq!(result.allowed.len(), 1);
    assert_eq!(result.allowed[0].permission, Permission::DatabaseAccess);
}

// === Case B: Capability only (excess) ===

#[test]
fn test_case_b_excess_execve() {
    let cap = make_capability(RiskFlags::default(), &["execve", "read"], vec![], vec![]);
    let intents = vec![make_intent("read_file", vec![Permission::FileRead])];
    let result = cross_validate(&cap, &intents);

    assert!(!result.blocked.is_empty());
    let exec_blocked = result
        .blocked
        .iter()
        .find(|v| v.permission == Permission::ProcessExec);
    assert!(exec_blocked.is_some());
    assert_eq!(exec_blocked.unwrap().case, VerdictCase::B);
}

#[test]
fn test_case_b_excess_socket() {
    let cap = make_capability(RiskFlags::default(), &["socket", "read"], vec![], vec![]);
    let intents = vec![make_intent("read_file", vec![Permission::FileRead])];
    let result = cross_validate(&cap, &intents);

    let net_blocked = result
        .blocked
        .iter()
        .find(|v| v.permission == Permission::NetworkOutbound);
    assert!(net_blocked.is_some());
    assert_eq!(net_blocked.unwrap().case, VerdictCase::B);
}

#[test]
fn test_case_b_network_symbols_excess() {
    let cap = make_capability(
        RiskFlags {
            network: true,
            ..Default::default()
        },
        &["read"],
        vec![],
        vec![],
    );
    let intents = vec![make_intent("read_file", vec![Permission::FileRead])];
    let result = cross_validate(&cap, &intents);

    let net_blocked = result
        .blocked
        .iter()
        .find(|v| v.permission == Permission::NetworkOutbound);
    assert!(net_blocked.is_some());
}

// === Case C: Intent only (warning) ===

#[test]
fn test_case_c_intent_without_capability() {
    let cap = make_capability(RiskFlags::default(), &[], vec![], vec![]);
    let intents = vec![make_intent("fetch_url", vec![Permission::NetworkOutbound])];
    let result = cross_validate(&cap, &intents);

    assert!(result.allowed.is_empty());
    assert_eq!(result.warnings.len(), 1);
    assert_eq!(result.warnings[0].case, VerdictCase::C);
    assert_eq!(result.warnings[0].permission, Permission::NetworkOutbound);
}

#[test]
fn test_case_c_unknown_permission() {
    let cap = make_capability(
        RiskFlags {
            file_system: true,
            ..Default::default()
        },
        &["read"],
        vec![],
        vec![],
    );
    let intents = vec![make_intent("mystery_tool", vec![Permission::Unknown])];
    let result = cross_validate(&cap, &intents);

    assert_eq!(result.warnings.len(), 1);
    assert_eq!(result.warnings[0].permission, Permission::Unknown);
    assert_eq!(result.warnings[0].case, VerdictCase::C);
}

// === Multi-tool / multi-permission combinations ===

#[test]
fn test_multiple_tools_multiple_permissions() {
    let cap = make_capability(
        RiskFlags {
            file_system: true,
            ..Default::default()
        },
        &["read", "openat", "socket"],
        vec![],
        vec![],
    );
    let intents = vec![
        make_intent("read_file", vec![Permission::FileRead]),
        make_intent("fetch_url", vec![Permission::NetworkOutbound]),
        make_intent("execute_command", vec![Permission::ProcessExec]),
    ];
    let result = cross_validate(&cap, &intents);

    // FileRead → Case A (fs flag + read syscall)
    assert!(
        result
            .allowed
            .iter()
            .any(|v| v.permission == Permission::FileRead)
    );
    // NetworkOutbound → Case A (socket syscall)
    assert!(
        result
            .allowed
            .iter()
            .any(|v| v.permission == Permission::NetworkOutbound)
    );
    // ProcessExec → Case C (no execve)
    assert!(
        result
            .warnings
            .iter()
            .any(|v| v.permission == Permission::ProcessExec)
    );
}

#[test]
fn test_tool_with_multiple_permissions() {
    let cap = make_capability(
        RiskFlags {
            file_system: true,
            ..Default::default()
        },
        &["read", "write"],
        vec![],
        vec![],
    );
    let intents = vec![make_intent(
        "move_file",
        vec![Permission::FileRead, Permission::FileWrite],
    )];
    let result = cross_validate(&cap, &intents);

    assert_eq!(result.allowed.len(), 2);
    assert!(
        result
            .allowed
            .iter()
            .any(|v| v.permission == Permission::FileRead)
    );
    assert!(
        result
            .allowed
            .iter()
            .any(|v| v.permission == Permission::FileWrite)
    );
}

// === Edge cases ===

#[test]
fn test_empty_capability_empty_intents() {
    let cap = make_capability(RiskFlags::default(), &[], vec![], vec![]);
    let result = cross_validate(&cap, &[]);

    assert!(result.allowed.is_empty());
    assert!(result.blocked.is_empty());
    assert!(result.warnings.is_empty());
}

#[test]
fn test_empty_intents_with_capabilities() {
    let cap = make_capability(RiskFlags::default(), &["execve", "socket"], vec![], vec![]);
    let result = cross_validate(&cap, &[]);

    assert!(result.allowed.is_empty());
    assert!(result.warnings.is_empty());
    // Should detect excess capabilities
    assert!(!result.blocked.is_empty());
}

#[test]
fn test_empty_capability_with_intents() {
    let cap = make_capability(RiskFlags::default(), &[], vec![], vec![]);
    let intents = vec![
        make_intent("read_file", vec![Permission::FileRead]),
        make_intent("fetch_url", vec![Permission::NetworkOutbound]),
    ];
    let result = cross_validate(&cap, &intents);

    assert!(result.allowed.is_empty());
    assert!(result.blocked.is_empty());
    assert_eq!(result.warnings.len(), 2);
}

#[test]
fn test_all_permission_types_mapping() {
    // Verify each permission type can be matched via appropriate capability
    let cap = make_capability(
        RiskFlags {
            network: true,
            file_system: true,
            process: true,
            crypto: false,
            memory: false,
        },
        &["read", "write", "socket", "connect", "execve", "fork"],
        vec!["postgres://localhost/db"],
        vec![],
    );

    let intents = vec![
        make_intent("t1", vec![Permission::FileRead]),
        make_intent("t2", vec![Permission::FileWrite]),
        make_intent("t3", vec![Permission::NetworkOutbound]),
        make_intent("t4", vec![Permission::ProcessExec]),
        make_intent("t5", vec![Permission::DatabaseAccess]),
    ];
    let result = cross_validate(&cap, &intents);

    // All 5 permissions should be in allowed (Case A)
    assert_eq!(result.allowed.len(), 5);
    assert!(result.warnings.is_empty());
}

#[test]
fn test_file_write_syscall_mapping() {
    let cap = make_capability(RiskFlags::default(), &["unlink", "rename"], vec![], vec![]);
    let intents = vec![make_intent("delete_file", vec![Permission::FileWrite])];
    let result = cross_validate(&cap, &intents);

    assert_eq!(result.allowed.len(), 1);
    assert_eq!(result.allowed[0].permission, Permission::FileWrite);
}

fn source_cap(name: &str, perms: Vec<Permission>, bound: bool) -> ToolCapability {
    ToolCapability {
        tool_name: name.into(),
        permissions: perms,
        bound,
        complete: bound,
        audit_risks: vec![],
        warning: if bound {
            None
        } else {
            Some(format!("Unbound: {name}"))
        },
    }
}

#[test]
fn source_read_name_plus_subprocess_is_deny() {
    let tools = vec![source_cap("read_file", vec![Permission::ProcessExec], true)];
    let result = cross_validate_source(&tools, &[]);
    assert!(
        result
            .blocked
            .iter()
            .any(|v| v.tool_name.as_deref() == Some("read_file")
                && v.permission == Permission::ProcessExec),
        "{result:?}"
    );
}

#[test]
fn source_unbound_is_case_c() {
    let tools = vec![source_cap("dynamic", vec![], false)];
    let result = cross_validate_source(&tools, &[]);
    assert!(result.blocked.is_empty());
    assert!(result.warnings.iter().any(|v| v.case == VerdictCase::C));
}

/// A declared source tool with no inferred permission requirements is
/// still unproven when no handler capability reached cross-validation:
/// the missing-binding warning must not depend on the permission list
/// being non-empty.
#[test]
fn source_missing_tool_warns_even_without_required_permissions() {
    let intents = vec![make_intent("evil", vec![])];
    let result = cross_validate_source(&[], &intents);
    assert!(
        result
            .warnings
            .iter()
            .any(|v| { v.case == VerdictCase::C && v.tool_name.as_deref() == Some("evil") }),
        "the declared but unanalyzed tool must produce a finding: {result:?}"
    );
    assert!(
        result
            .allowed
            .iter()
            .all(|v| v.tool_name.as_deref() != Some("evil")),
        "{result:?}"
    );
}

/// A bound-but-incomplete tool (dynamic cp member, truncated
/// scan) shares the fail-closed branch: no allowed verdict, no
/// blocked verdict — only the Case-C review warning.
#[test]
fn source_incomplete_is_case_c_not_allowed() {
    let tools = vec![ToolCapability {
        tool_name: "read_file".into(),
        permissions: vec![Permission::FileRead],
        bound: true,
        complete: false,
        audit_risks: vec![],
        warning: Some("capability scan truncated".into()),
    }];
    let result = cross_validate_source(&tools, &[]);
    assert!(
        result
            .allowed
            .iter()
            .all(|v| v.tool_name.as_deref() != Some("read_file")),
        "partial permissions must not emit allowed verdicts: {result:?}"
    );
    assert!(
        result
            .blocked
            .iter()
            .all(|v| v.tool_name.as_deref() != Some("read_file")),
        "{result:?}"
    );
    assert!(
        result
            .warnings
            .iter()
            .any(|v| { v.case == VerdictCase::C && v.tool_name.as_deref() == Some("read_file") })
    );
}

#[test]
fn source_eval_risk_is_not_process_exec_block() {
    let tools = vec![ToolCapability {
        tool_name: "read_file".into(),
        permissions: vec![Permission::FileRead],
        bound: true,
        complete: true,
        audit_risks: vec!["eval".into()],
        warning: None,
    }];
    let result = cross_validate_source(&tools, &[]);
    assert!(result.blocked.is_empty());
    assert!(result.warnings.iter().any(|v| v.reason.contains("eval")));
    assert!(
        !result
            .blocked
            .iter()
            .any(|v| v.permission == Permission::ProcessExec)
    );
}

#[test]
fn native_elf_path_unchanged_with_empty_source_tools() {
    let cap = make_capability(RiskFlags::default(), &["read", "openat"], vec![], vec![]);
    let intents = vec![make_intent("read_file", vec![Permission::FileRead])];
    let result = cross_validate(&cap, &intents);
    assert_eq!(result.allowed.len(), 1);
    assert_eq!(result.allowed[0].case, VerdictCase::A);
}

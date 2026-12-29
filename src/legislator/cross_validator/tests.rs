use super::*;
use crate::inspector::disasm::SyscallSite;
use crate::inspector::elf_parser::{RiskFlags, SymbolProfile};
use crate::inspector::slicer::{Resolution, ResolvedSyscall};
use crate::inspector::strings::StringFindings;
use crate::legislator::heuristics::{IntentProfile, Permission};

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
        database_files: None,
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
        database_files: None,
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
        database_files: None,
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

/// One unproven permission leaves a native tool unproven: labelling it by
/// the half that was found would call an exec tool `read_only`.
#[test]
fn native_partly_proven_tool_is_not_allowed() {
    let cap = make_capability(RiskFlags::default(), &["read", "openat"], vec![], vec![]);
    let intents = vec![make_intent(
        "run_report",
        vec![Permission::FileRead, Permission::ProcessExec],
    )];
    let result = cross_validate(&cap, &intents);
    assert!(result.allowed.is_empty(), "{result:?}");
    let warned: Vec<_> = result.warnings.iter().map(|v| &v.permission).collect();
    assert_eq!(warned, [&Permission::ProcessExec]);
    assert_eq!(result.warnings[0].case, VerdictCase::C);
}

/// `(case, reason)` of the single allowed verdict for one source capability.
fn source_allow(perm: Permission, intent: Option<Vec<Permission>>) -> (VerdictCase, String) {
    let tools = vec![source_cap("sync", vec![perm], true)];
    let intents: Vec<_> = intent.into_iter().map(|p| make_intent("sync", p)).collect();
    let mut result = cross_validate_source(&tools, &intents);
    assert_eq!(result.allowed.len(), 1, "{result:?}");
    let v = result.allowed.remove(0);
    (v.case, v.reason)
}

#[test]
fn source_verdict_claims_a_match_only_when_there_is_one() {
    use Permission::*;
    for (perm, intent, want) in [
        (
            FileRead,
            vec![FileRead],
            "Capability(file:read) ∩ Intent(file:read)",
        ),
        (
            FileRead,
            vec![FileWrite],
            "Capability(file:read) ∩ Intent(file:write)",
        ),
        (
            NetworkOutbound,
            vec![DatabaseAccess],
            "Capability(network:outbound) ∩ Intent(database:access)",
        ),
    ] {
        let (case, reason) = source_allow(perm, Some(intent));
        assert_eq!(case, VerdictCase::A, "{reason}");
        assert_eq!(reason, want);
    }
    for (perm, intent) in [
        (NetworkOutbound, vec![FileRead]),
        (FileWrite, vec![FileRead]),
    ] {
        let (case, reason) = source_allow(perm, Some(intent));
        assert_eq!(case, VerdictCase::CapabilityOnly { mismatch: true });
        assert!(!reason.contains('∩') && reason.contains("suggests only file:read"));
    }
    for intent in [None, Some(vec![Unknown])] {
        let (case, reason) = source_allow(NetworkOutbound, intent);
        assert_eq!(case, VerdictCase::CapabilityOnly { mismatch: false });
        assert!(!reason.contains('∩'), "{reason}");
    }
}

/// A complete scan that found some sinks refutes the rest of the Intent; one
/// that found none proves nothing.
#[test]
fn source_unmet_intent_denies_only_a_tool_with_no_proof() {
    let intents = [make_intent(
        "sync",
        vec![Permission::FileRead, Permission::NetworkOutbound],
    )];
    let some = cross_validate_source(
        &[source_cap("sync", vec![Permission::FileRead], true)],
        &intents,
    );
    let cases: Vec<_> = some.warnings.iter().map(|v| &v.case).collect();
    assert_eq!(cases, [&VerdictCase::IntentOnly], "{some:?}");
    let none = cross_validate_source(&[source_cap("sync", vec![], true)], &intents);
    assert!(none.allowed.is_empty());
    assert!(none.warnings.iter().all(|v| v.case == VerdictCase::C));
    assert_eq!(none.warnings.len(), 2);
}

/// `kill` or `prctl` alone must not vouch for a tool that runs commands,
/// and `write` alone (every stdio server has it) not for one that writes
/// files.
#[test]
fn common_calls_do_not_prove_a_capability() {
    use crate::inspector::elf_parser::{ImportSymbol, build_risk_flags, classify_symbol};
    let import = |name: &str| ImportSymbol {
        name: name.to_string(),
        library: None,
        category: classify_symbol(name),
    };
    let supports = |imports: &[&str], syscalls: &[&str], perm: Permission| {
        let mut cap = make_capability(RiskFlags::default(), syscalls, vec![], vec![]);
        cap.symbols.imports = imports.iter().map(|n| import(n)).collect();
        cap.symbols.risk_flags = build_risk_flags(&cap.symbols.imports);
        capability_supports(&cap, &perm)
    };
    let common = ["abort", "raise", "kill", "prctl", "poll", "read", "write"];
    for perm in [
        Permission::ProcessExec,
        Permission::NetworkOutbound,
        Permission::FileRead,
        Permission::FileWrite,
    ] {
        assert!(
            !supports(&common, &["read", "write", "fstat", "poll"], perm.clone()),
            "{perm}"
        );
    }
    assert!(supports(&["posix_spawn"], &[], Permission::ProcessExec));
    assert!(supports(&["getaddrinfo"], &[], Permission::NetworkOutbound));
    assert!(supports(&["fopen"], &[], Permission::FileWrite));
    assert!(supports(&[], &["openat"], Permission::FileWrite));
}

#[test]
fn database_intent_is_supported_by_socket_syscalls() {
    let cap = make_capability(RiskFlags::default(), &["socket", "connect"], vec![], vec![]);
    let result = cross_validate(&cap, &[make_intent("q", vec![Permission::DatabaseAccess])]);
    assert_eq!(result.allowed.len(), 1, "{result:?}");
    assert!(result.warnings.is_empty(), "{result:?}");
}

#[test]
fn incomplete_source_tool_says_what_was_found() {
    let mut cap = source_cap(
        "t",
        vec![Permission::FileRead, Permission::ProcessExec],
        true,
    );
    cap.complete = false;
    let result = cross_validate_source(&[cap], &[]);
    assert!(result.allowed.is_empty(), "{result:?}");
    assert!(
        result.warnings[0]
            .reason
            .ends_with("; found so far: file:read, process:exec"),
        "{result:?}"
    );
}

#[test]
fn source_tool_with_nothing_found_is_reported() {
    let result = cross_validate_source(&[source_cap("add", vec![], true)], &[]);
    assert!(result.allowed.is_empty() && result.blocked.is_empty());
    assert_eq!(result.warnings.len(), 1, "{result:?}");
    assert_eq!(result.warnings[0].case, VerdictCase::NothingFound);
}

/// The name counts by its first word, however the words are joined.
#[test]
fn source_read_name_is_found_in_every_spelling() {
    for (name, denied) in [
        ("get_status", true),
        ("getStatus", true),
        ("GetStatus", true),
        ("get-status", true),
        ("get.status", true),
        ("GETStatus", true),
        ("get", true),
        ("searchFiles", true),
        ("getaway", false),
        ("listen", false),
        ("LISTEN", false),
        ("readiness_probe", false),
        ("runStatus", false),
    ] {
        let tools = [source_cap(name, vec![Permission::ProcessExec], true)];
        let result = cross_validate_source(&tools, &[]);
        assert_eq!(!result.blocked.is_empty(), denied, "{name}: {result:?}");
        assert_eq!(result.allowed.is_empty(), denied, "{name}: {result:?}");
    }
    // A tool that says it runs commands is not denied for its name.
    let tools = [source_cap("getStatus", vec![Permission::ProcessExec], true)];
    let intents = [make_intent("getStatus", vec![Permission::ProcessExec])];
    let result = cross_validate_source(&tools, &intents);
    assert!(result.blocked.is_empty(), "{result:?}");
}

/// `sqlite3` reads and writes files, which is what a tool that advertises a
/// database then does. Files that something else in the tool uses still differ
/// from what it advertises.
#[test]
fn source_file_database_matches_database_intent() {
    let intents = [make_intent("query_notes", vec![Permission::DatabaseAccess])];
    let files = vec![Permission::FileRead, Permission::FileWrite];
    let check = |database_files: Option<Vec<Permission>>| {
        let mut cap = source_cap("query_notes", files.clone(), true);
        cap.database_files = database_files;
        let result = cross_validate_source(&[cap], &intents);
        let mismatches: Vec<_> = result
            .allowed
            .iter()
            .filter(|v| v.case == VerdictCase::CapabilityOnly { mismatch: true })
            .map(|v| v.permission.clone())
            .collect();
        (mismatches, result.warnings.len())
    };
    assert_eq!(check(Some(files.clone())), (vec![], 0));
    assert_eq!(
        check(Some(vec![Permission::FileRead])),
        (vec![Permission::FileWrite], 0)
    );
    assert_eq!(check(Some(vec![])), (files.clone(), 0));
    // No database library at all: the advertised database is missing too.
    assert_eq!(check(None), (files.clone(), 1));
}

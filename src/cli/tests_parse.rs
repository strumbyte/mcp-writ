use super::*;

/// Test helper: parses a whitespace-delimited argument string.
/// Does NOT support quoted arguments (e.g., paths with spaces).
/// This is sufficient for test cases which use simple argument patterns.
fn args(s: &str) -> impl Iterator<Item = String> + use<> {
    s.split_whitespace()
        .map(String::from)
        .collect::<Vec<_>>()
        .into_iter()
}

fn unwrap_run(result: Result<CliOutput, CliError>) -> RunArgs {
    match result.expect("should parse") {
        CliOutput::Run(args) => args,
        other => panic!("expected Run, got {other:?}"),
    }
}

fn unwrap_inspect(result: Result<CliOutput, CliError>) -> InspectArgs {
    match result.expect("should parse") {
        CliOutput::Inspect(args) => args,
        other => panic!("expected Inspect, got {other:?}"),
    }
}

fn unwrap_gen_policy(result: Result<CliOutput, CliError>) -> GenPolicyArgs {
    match result.expect("should parse") {
        CliOutput::GeneratePolicy(args) => args,
        other => panic!("expected GeneratePolicy, got {other:?}"),
    }
}

#[test]
fn test_parse_basic_run() {
    let run_args = unwrap_run(parse_from(args("mcp-writ run -- echo hello")));
    assert_eq!(run_args.transport, "stdio");
    assert!(run_args.policy.is_none());
    assert!(run_args.server.is_none());
    assert_eq!(run_args.verbose, 0);
    assert_eq!(run_args.command, vec!["echo", "hello"]);
}

#[test]
fn test_parse_with_options() {
    let run_args = unwrap_run(parse_from(args(
        "mcp-writ run --transport stdio --policy /tmp/policy.kdl -v -- my-server --flag",
    )));
    assert_eq!(run_args.transport, "stdio");
    assert_eq!(run_args.policy, Some(PathBuf::from("/tmp/policy.kdl")));
    assert_eq!(run_args.verbose, 1);
    assert_eq!(run_args.command, vec!["my-server", "--flag"]);
}

#[test]
fn test_parse_run_server_selector() {
    let run_args = unwrap_run(parse_from(args(
        "mcp-writ run --server github -- echo hello",
    )));
    assert_eq!(run_args.server.as_deref(), Some("github"));
}

#[test]
fn test_parse_dry_run_flag() {
    let run_args = unwrap_run(parse_from(args("mcp-writ run --dry-run -- echo hello")));
    assert!(run_args.dry_run);
    assert_eq!(run_args.command, vec!["echo", "hello"]);
}

#[test]
fn test_parse_without_dry_run() {
    let run_args = unwrap_run(parse_from(args("mcp-writ run -- echo hello")));
    assert!(!run_args.dry_run);
    assert!(run_args.fail_on_cli.is_none());
}

#[test]
fn test_parse_fail_on_values() {
    for (raw, expected) in [
        ("high", FailOn::High),
        ("critical", FailOn::Critical),
        ("none", FailOn::None),
    ] {
        let run_args = unwrap_run(parse_from(args(&format!(
            "mcp-writ run --fail-on {raw} -- echo hello"
        ))));
        assert_eq!(run_args.fail_on_cli, Some(expected), "cli {raw}");
    }
}

#[test]
fn test_parse_fail_on_medium_rejected() {
    let result = parse_from(args("mcp-writ run --fail-on medium -- echo hello"));
    let err = format!("{:?}", result.unwrap_err());
    assert!(err.contains("medium"), "got: {err}");
    assert!(err.contains("high, critical, or none"), "got: {err}");
}

#[test]
fn test_parse_fail_on_unknown_rejected() {
    let result = parse_from(args("mcp-writ run --fail-on low -- echo hello"));
    assert!(result.is_err(), "unknown fail-on must fail closed");
}

#[test]
fn test_parse_fail_on_missing_value() {
    let result = parse_from(args("mcp-writ run --fail-on -- echo hello"));
    let err = format!("{:?}", result.unwrap_err());
    assert!(err.contains("--fail-on requires"), "got: {err}");
}

#[test]
fn test_parse_max_frame_bytes() {
    let run_args = unwrap_run(parse_from(args(
        "mcp-writ run --max-frame-bytes 2097152 -- echo hello",
    )));
    assert_eq!(run_args.max_frame_bytes, Some(2 * 1024 * 1024));
}

#[test]
fn test_parse_max_frame_bytes_absent() {
    let run_args = unwrap_run(parse_from(args("mcp-writ run -- echo hello")));
    assert_eq!(run_args.max_frame_bytes, None);
}

#[test]
fn test_parse_max_frame_bytes_rejects_zero_and_garbage() {
    for bad in ["0", "abc", "-1", "1.5", ""] {
        let result = parse_from(args(&format!(
            "mcp-writ run --max-frame-bytes {bad} -- echo hello"
        )));
        assert!(result.is_err(), "--max-frame-bytes {bad:?} must fail");
    }
}

#[test]
fn test_parse_max_frame_bytes_missing_value() {
    let result = parse_from(args("mcp-writ run --max-frame-bytes -- echo hello"));
    let err = format!("{:?}", result.unwrap_err());
    assert!(err.contains("--max-frame-bytes requires"), "got: {err}");
}

#[test]
fn test_parse_no_fail_alias_does_not_exist() {
    let result = parse_from(args("mcp-writ run --no-fail -- echo hello"));
    assert!(result.is_err(), "--no-fail must not be accepted");
    let err = format!("{:?}", result.unwrap_err());
    assert!(
        !err.contains("fail-on none"),
        "must not alias to --fail-on none: {err}"
    );
}

#[test]
fn test_run_help_documents_fail_on_and_omits_no_fail() {
    let result = parse_from(args("mcp-writ run --help"));
    match result {
        Ok(CliOutput::Info(help)) => {
            assert!(help.contains("--fail-on"), "help missing --fail-on: {help}");
            assert!(
                help.contains("dangerous"),
                "help must mark none as dangerous: {help}"
            );
            assert!(
                help.contains("not only CC-005"),
                "help must state High blast radius: {help}"
            );
            assert!(
                !help.contains("--no-fail"),
                "help must not advertise --no-fail: {help}"
            );
        }
        other => panic!("expected Info with help text, got {other:?}"),
    }
}

#[test]
fn test_parse_dry_run_with_other_flags() {
    let run_args = unwrap_run(parse_from(args(
        "mcp-writ run --dry-run --policy /tmp/policy.kdl -v -- my-server",
    )));
    assert!(run_args.dry_run);
    assert_eq!(run_args.policy, Some(PathBuf::from("/tmp/policy.kdl")));
    assert_eq!(run_args.verbose, 1);
}

#[test]
fn test_parse_audit_log_with_path() {
    let run_args = unwrap_run(parse_from(args(
        "mcp-writ run --audit-log /tmp/audit.jsonl -- echo hello",
    )));
    assert_eq!(run_args.audit_log, Some(PathBuf::from("/tmp/audit.jsonl")));
}

#[test]
fn test_parse_audit_log_missing_value() {
    // --audit-log without a value should produce a clear CLI error
    let result = parse_from(args("mcp-writ run --audit-log -- echo hello"));
    assert!(result.is_err(), "should fail when --audit-log has no value");
    let err = format!("{:?}", result.unwrap_err());
    assert!(err.contains("--audit-log requires"), "got: {err}");
}

#[test]
fn test_parse_audit_sync_flag() {
    let run_args = unwrap_run(parse_from(args(
        "mcp-writ run --audit-log /tmp/audit.jsonl --audit-sync -- echo hello",
    )));
    assert!(run_args.audit_sync);
    assert_eq!(run_args.audit_log, Some(PathBuf::from("/tmp/audit.jsonl")));
}

#[test]
fn test_parse_audit_sync_default_off() {
    let run_args = unwrap_run(parse_from(args("mcp-writ run -- echo hello")));
    assert!(!run_args.audit_sync);
}

#[test]
fn test_parse_audit_sync_requires_audit_log() {
    // The tracing sink cannot fsync — --audit-sync without a file sink
    // is a durability promise the launch cannot keep, so it fails closed.
    let result = parse_from(args("mcp-writ run --audit-sync -- echo hello"));
    assert!(result.is_err(), "--audit-sync alone must fail");
    let err = format!("{:?}", result.unwrap_err());
    assert!(err.contains("--audit-sync requires"), "got: {err}");
}

#[test]
fn test_parse_audit_sync_windows_sandbox_reports_sandbox_reason() {
    // `--audit-sync` alone would miss --audit-log, but with
    // --isolation windows-sandbox the direct refusal is the sandbox
    // boundary — that reason must win over the secondary one.
    let result = parse_from(args(
        "mcp-writ run --isolation windows-sandbox --audit-sync -- server.exe",
    ));
    let err = format!("{:?}", result.unwrap_err());
    assert!(err.contains("windows-sandbox requires"), "got: {err}");
}

#[test]
fn test_parse_policy_missing_value() {
    let result = parse_from(args("mcp-writ run --policy -- echo hello"));
    assert!(result.is_err(), "should fail when --policy has no value");
    let err = format!("{:?}", result.unwrap_err());
    assert!(err.contains("--policy requires"), "got: {err}");
}

#[test]
fn test_parse_server_missing_value() {
    let result = parse_from(args("mcp-writ run --server -- echo hello"));
    assert!(result.is_err(), "should fail when --server has no value");
    let err = format!("{:?}", result.unwrap_err());
    assert!(err.contains("--server requires"), "got: {err}");
}

#[test]
fn test_missing_subcommand() {
    let result = parse_from(args("mcp-writ -- echo"));
    assert!(result.is_err());
}

#[test]
fn test_missing_command() {
    let result = parse_from(args("mcp-writ run"));
    let err = result.unwrap_err();
    assert!(matches!(err, CliError::MissingCommand));
}

// ---------------------------------------------------------------
// inspect subcommand tests
// ---------------------------------------------------------------

#[test]
fn test_parse_inspect_basic() {
    let a = unwrap_inspect(parse_from(args("mcp-writ inspect /tmp/binary")));
    assert_eq!(a.binary_path, PathBuf::from("/tmp/binary"));
    assert_eq!(a.format, OutputFormat::Human);
    assert!(a.output.is_none());
    assert_eq!(a.verbose, 0);
}

#[test]
fn test_parse_inspect_json_format() {
    let a = unwrap_inspect(parse_from(args(
        "mcp-writ inspect --format json /tmp/binary",
    )));
    assert_eq!(a.binary_path, PathBuf::from("/tmp/binary"));
    assert_eq!(a.format, OutputFormat::Json);
}

#[test]
fn test_parse_inspect_kdl_format() {
    let a = unwrap_inspect(parse_from(args(
        "mcp-writ inspect --format kdl /tmp/binary",
    )));
    assert_eq!(a.format, OutputFormat::Kdl);
}

#[test]
fn test_parse_inspect_with_output() {
    let a = unwrap_inspect(parse_from(args(
        "mcp-writ inspect --output /tmp/out.txt /tmp/binary",
    )));
    assert_eq!(a.output, Some(PathBuf::from("/tmp/out.txt")));
    assert_eq!(a.binary_path, PathBuf::from("/tmp/binary"));
}

#[test]
fn test_parse_inspect_verbose() {
    let a = unwrap_inspect(parse_from(args("mcp-writ inspect -v /tmp/binary")));
    assert_eq!(a.verbose, 1);
}

#[test]
fn test_parse_inspect_invalid_format() {
    let result = parse_from(args("mcp-writ inspect --format xml /tmp/binary"));
    assert!(result.is_err());
    let err = format!("{:?}", result.unwrap_err());
    assert!(err.contains("invalid output format"), "got: {err}");
}

#[test]
fn test_parse_inspect_with_project() {
    let a = unwrap_inspect(parse_from(args(
        "mcp-writ inspect --project /tmp/myproject /tmp/binary",
    )));
    assert_eq!(a.binary_path, PathBuf::from("/tmp/binary"));
    assert_eq!(a.project_dir, Some(PathBuf::from("/tmp/myproject")));
}

#[test]
fn test_parse_inspect_without_project() {
    let a = unwrap_inspect(parse_from(args("mcp-writ inspect /tmp/binary")));
    assert!(a.project_dir.is_none());
    assert!(a.command.is_empty());
}

#[test]
fn test_parse_inspect_inline_eval_via_dashdash() {
    let a = unwrap_inspect(parse_from(args("mcp-writ inspect -- python -c print(1)")));
    assert_eq!(a.binary_path, PathBuf::from("python"));
    assert_eq!(
        a.command,
        vec![
            "python".to_string(),
            "-c".to_string(),
            "print(1)".to_string()
        ]
    );
}

#[test]
fn test_parse_inspect_requires_path_or_command() {
    let result = parse_from(args("mcp-writ inspect"));
    assert!(result.is_err(), "inspect with no path and no -- command");
}

// ---------------------------------------------------------------
// generate-policy subcommand tests
// ---------------------------------------------------------------

#[test]
fn test_parse_generate_policy_basic() {
    let a = unwrap_gen_policy(parse_from(args("mcp-writ generate-policy -- echo hello")));
    assert!(a.binary_path.is_none());
    assert!(a.output.is_none());
    assert_eq!(a.verbose, 0);
    assert!(a.static_only);
    assert!(!a.unsafe_unsandboxed_discovery);
    assert!(!a.self_test);
    assert_eq!(a.command, vec!["echo", "hello"]);
    assert!(a.project_dir.is_none());
}

#[test]
fn test_parse_generate_policy_self_test() {
    let a = unwrap_gen_policy(parse_from(args(
        "mcp-writ generate-policy --self-test -- echo hello",
    )));
    assert!(a.self_test);
    assert!(a.static_only);
    assert!(!a.unsafe_unsandboxed_discovery);
}

#[test]
fn test_parse_generate_policy_with_project() {
    let a = unwrap_gen_policy(parse_from(args(
        "mcp-writ generate-policy --project /tmp/myproject -- echo hello",
    )));
    assert_eq!(a.project_dir, Some(PathBuf::from("/tmp/myproject")));
}

#[test]
fn test_parse_generate_policy_with_binary() {
    let a = unwrap_gen_policy(parse_from(args(
        "mcp-writ generate-policy --binary /tmp/bin -- echo hello",
    )));
    assert_eq!(a.binary_path, Some(PathBuf::from("/tmp/bin")));
    assert_eq!(a.command, vec!["echo", "hello"]);
}

#[test]
fn test_parse_generate_policy_with_output() {
    let a = unwrap_gen_policy(parse_from(args(
        "mcp-writ generate-policy --output /tmp/policy.kdl -- echo hello",
    )));
    assert_eq!(a.output, Some(PathBuf::from("/tmp/policy.kdl")));
}

#[test]
fn test_parse_generate_policy_verbose() {
    let a = unwrap_gen_policy(parse_from(args(
        "mcp-writ generate-policy -v -- echo hello",
    )));
    assert_eq!(a.verbose, 1);
}

#[test]
fn test_parse_generate_policy_missing_command() {
    let result = parse_from(args("mcp-writ generate-policy"));
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), CliError::MissingCommand));
}

#[test]
fn test_parse_generate_policy_live_discovery() {
    let a = unwrap_gen_policy(parse_from(args(
        "mcp-writ generate-policy --live-discovery -- echo hello",
    )));
    assert!(!a.static_only);
}

#[test]
fn test_parse_generate_policy_conflicting_discovery_flags() {
    let result = parse_from(args(
        "mcp-writ generate-policy --static-only --unsafe-unsandboxed-discovery -- echo hello",
    ));
    assert!(matches!(result, Err(CliError::Parse(_))));
}

#[test]
fn test_parse_generate_policy_best_effort_lifetime_flag() {
    // The narrower unsafe opt-out implies live discovery like its
    // sibling flag, keeping the sandbox but waiving the boundary.
    let a = unwrap_gen_policy(parse_from(args(
        "mcp-writ generate-policy --unsafe-discovery-best-effort-lifetime -- echo hello",
    )));
    assert!(!a.static_only);
    assert!(a.unsafe_discovery_best_effort_lifetime);
    assert!(!a.unsafe_unsandboxed_discovery);
}

#[test]
fn test_parse_generate_policy_best_effort_lifetime_conflicts() {
    let result = parse_from(args(
        "mcp-writ generate-policy --unsafe-unsandboxed-discovery --unsafe-discovery-best-effort-lifetime -- echo hello",
    ));
    assert!(matches!(result, Err(CliError::Parse(_))));

    let result = parse_from(args(
        "mcp-writ generate-policy --static-only --unsafe-discovery-best-effort-lifetime -- echo hello",
    ));
    assert!(matches!(result, Err(CliError::Parse(_))));
}

#[test]
fn discovery_helpers_are_command_names_and_imply_live_discovery() {
    let a = unwrap_gen_policy(parse_from(args(
        "mcp-writ generate-policy --discovery-helper git --discovery-helper=rg -- echo hello",
    )));
    assert_eq!(a.discovery_helpers, ["git", "rg"]);
    assert!(!a.static_only);

    for refused in [
        "--discovery-helper /usr/bin/git",
        "--discovery-helper=",
        "--static-only --discovery-helper git",
        "--unsafe-unsandboxed-discovery --discovery-helper git",
    ] {
        let line = format!("mcp-writ generate-policy {refused} -- echo hello");
        let result = parse_from(args(&line));
        assert!(matches!(result, Err(CliError::Parse(_))), "{refused}");
    }
}

#[test]
fn check_takes_discovery_helpers_and_reports_a_path_as_invalid() {
    let check = |line: &str| match parse_from(args(line)) {
        Ok(CliOutput::Check(a)) => a,
        _ => panic!("check never fails to parse"),
    };
    let a = check("mcp-writ check --policy p.kdl --discovery-helper git -- echo hello");
    assert_eq!(a.discovery_helpers, ["git"]);
    assert!(a.invalid_input.is_none());
    let a = check("mcp-writ check --policy p.kdl --discovery-helper ./git -- echo hello");
    assert!(a.invalid_input.is_some());
}

#[test]
fn test_parse_generate_policy_policy_version_default_is_2() {
    let a = unwrap_gen_policy(parse_from(args("mcp-writ generate-policy -- echo hello")));
    assert_eq!(a.policy_version, 2);
}

#[test]
fn test_parse_generate_policy_policy_version_3() {
    let a = unwrap_gen_policy(parse_from(args(
        "mcp-writ generate-policy --policy-version 3 -- echo hello",
    )));
    assert_eq!(a.policy_version, 3);
}

#[test]
fn test_parse_generate_policy_policy_version_4() {
    let a = unwrap_gen_policy(parse_from(args(
        "mcp-writ generate-policy --policy-version 4 -- echo hello",
    )));
    assert_eq!(a.policy_version, 4);
}

#[test]
fn test_parse_generate_policy_policy_version_rejects_other_values() {
    for value in ["0", "1", "5", "three"] {
        let result = parse_from(args(&format!(
            "mcp-writ generate-policy --policy-version {value} -- echo hello"
        )));
        assert!(
            matches!(result, Err(CliError::Parse(_))),
            "--policy-version {value} must be a parse error"
        );
    }
}

#[test]
fn test_parse_generate_policy_policy_version_requires_value() {
    let result = parse_from(args(
        "mcp-writ generate-policy --policy-version -- echo hello",
    ));
    assert!(matches!(result, Err(CliError::Parse(_))));
}

#[test]
fn test_help_includes_all_subcommands() {
    let result = parse_from(args("mcp-writ --help"));
    match result {
        Ok(CliOutput::Info(help)) => {
            assert!(help.contains("run"), "help missing 'run': {help}");
            assert!(help.contains("inspect"), "help missing 'inspect': {help}");
            assert!(
                help.contains("generate-policy"),
                "help missing 'generate-policy': {help}"
            );
            assert!(
                help.contains("run-image"),
                "help missing 'run-image': {help}"
            );
            assert!(
                help.contains("wrap-image"),
                "help missing 'wrap-image': {help}"
            );
            assert!(
                help.contains("containerize"),
                "help missing 'containerize': {help}"
            );
        }
        other => panic!("expected Info with help text, got {other:?}"),
    }
}

// ---------------------------------------------------------------
// run-image subcommand tests
// ---------------------------------------------------------------

fn unwrap_run_image(result: Result<CliOutput, CliError>) -> RunImageArgs {
    match result.expect("should parse") {
        CliOutput::RunImage(args) => args,
        other => panic!("expected RunImage, got {other:?}"),
    }
}

#[test]
fn test_parse_run_image_basic() {
    let a = unwrap_run_image(parse_from(args("mcp-writ run-image my-image:latest")));
    assert!(a.engine.is_none());
    assert_eq!(a.image, "my-image:latest");
    assert!(a.policy.is_none());
    assert!(a.log_dir.is_none());
    assert!(!a.verbose);
    assert!(!a.allow_mutable_tag);
}

#[test]
fn test_parse_run_image_allow_mutable_tag() {
    let a = unwrap_run_image(parse_from(args(
        "mcp-writ run-image --allow-mutable-tag my-image:latest",
    )));
    assert!(a.allow_mutable_tag);
}

#[test]
fn test_parse_run_image_with_engine() {
    let a = unwrap_run_image(parse_from(args(
        "mcp-writ run-image --engine docker my-image",
    )));
    assert_eq!(a.engine, Some(EngineKind::Docker));
    assert_eq!(a.image, "my-image");
}

#[test]
fn test_parse_run_image_with_policy() {
    let a = unwrap_run_image(parse_from(args(
        "mcp-writ run-image --policy /tmp/policy.kdl my-image",
    )));
    assert_eq!(a.policy, Some("/tmp/policy.kdl".to_string()));
}

#[test]
fn test_parse_run_image_with_log_dir() {
    let a = unwrap_run_image(parse_from(args(
        "mcp-writ run-image --log-dir /tmp/logs my-image",
    )));
    assert_eq!(a.log_dir, Some("/tmp/logs".to_string()));
}

#[test]
fn test_parse_run_image_verbose() {
    let a = unwrap_run_image(parse_from(args("mcp-writ run-image -v my-image")));
    assert!(a.verbose);
}

#[test]
fn test_parse_run_image_all_options() {
    let a = unwrap_run_image(parse_from(args(
        "mcp-writ run-image --engine podman --policy /p.kdl --log-dir /logs -v my-img:v2",
    )));
    assert_eq!(a.engine, Some(EngineKind::Podman));
    assert_eq!(a.image, "my-img:v2");
    assert_eq!(a.policy, Some("/p.kdl".to_string()));
    assert_eq!(a.log_dir, Some("/logs".to_string()));
    assert!(a.verbose);
}

#[test]
fn test_parse_run_image_max_frame_bytes() {
    let a = unwrap_run_image(parse_from(args(
        "mcp-writ run-image --max-frame-bytes 2097152 my-image",
    )));
    assert_eq!(a.max_frame_bytes, Some(2 * 1024 * 1024));
}

#[test]
fn test_parse_run_image_max_frame_bytes_rejects_zero_and_garbage() {
    for bad in ["0", "abc", "-1", "1.5"] {
        let result = parse_from(args(&format!(
            "mcp-writ run-image --max-frame-bytes {bad} my-image"
        )));
        assert!(result.is_err(), "--max-frame-bytes {bad:?} must fail");
    }
    let result = parse_from(args("mcp-writ run-image --max-frame-bytes my-image"));
    assert!(result.is_err(), "a missing value must fail");
}

#[test]
fn test_parse_run_image_missing_image() {
    let result = parse_from(args("mcp-writ run-image"));
    assert!(result.is_err());
}

#[test]
fn test_parse_run_image_invalid_engine() {
    let result = parse_from(args("mcp-writ run-image --engine badengine my-image"));
    assert!(result.is_err());
    let err = format!("{:?}", result.unwrap_err());
    assert!(err.contains("unknown engine kind"), "got: {err}");
}

#[test]
fn test_parse_run_image_isolation_default_is_none() {
    let a = unwrap_run_image(parse_from(args("mcp-writ run-image my-image")));
    assert!(a.isolation.is_none(), "no --isolation → default path");
}

#[test]
fn test_parse_run_image_isolation_container() {
    let a = unwrap_run_image(parse_from(args(
        "mcp-writ run-image --isolation container my-image",
    )));
    assert_eq!(
        a.isolation,
        Some(crate::execution::IsolationKind::Container)
    );
}

#[test]
fn test_parse_run_image_isolation_recognized_but_unimplemented() {
    // Recognized names parse — whether a backend implements them is a
    // launch-time decision, so `kata` parses fine here.
    let a = unwrap_run_image(parse_from(args(
        "mcp-writ run-image --isolation kata my-image",
    )));
    assert_eq!(a.isolation, Some(crate::execution::IsolationKind::Kata));
}

#[test]
fn test_parse_run_image_isolation_unknown_rejected() {
    let result = parse_from(args("mcp-writ run-image --isolation firecracker my-image"));
    assert!(result.is_err());
    let err = format!("{:?}", result.unwrap_err());
    assert!(err.contains("unknown isolation method"), "got: {err}");
}

#[test]
fn windows_sandbox_command_options_are_explicit() {
    let parsed = unwrap_run(parse_from(args(
        "mcp-writ run --isolation windows-sandbox --sandbox-payload payload --sandbox-state state --sandbox-runtime runtime --policy sandbox.kdl -- server.exe",
    )));
    assert_eq!(
        parsed.isolation,
        Some(crate::execution::IsolationKind::WindowsSandbox)
    );
    assert_eq!(parsed.sandbox.payload, Some(PathBuf::from("payload")));
    assert_eq!(parsed.command, vec!["server.exe"]);
    for command in [
        "mcp-writ run --sandbox-payload payload -- server.exe",
        "mcp-writ run --isolation kata -- server.exe",
        "mcp-writ run --isolation windows-sandbox --dry-run -- server.exe",
        "mcp-writ run --isolation windows-sandbox --audit-log file -- server.exe",
        "mcp-writ run --isolation windows-sandbox --audit-sync --audit-log file -- server.exe",
        "mcp-writ run --isolation windows-sandbox --transport http -- server.exe",
        "mcp-writ run --isolation windows-sandbox --windows-mechanism psec --sandbox-payload payload --sandbox-state state -- server.exe",
    ] {
        assert!(parse_from(args(command)).is_err(), "{command}");
    }
}

#[test]
fn test_parse_run_image_isolation_requires_value() {
    let result = parse_from(args("mcp-writ run-image --isolation"));
    assert!(result.is_err());
    let err = format!("{:?}", result.unwrap_err());
    assert!(err.contains("--isolation requires a value"), "got: {err}");
}

#[test]
fn test_parse_run_image_isolation_empty_value_rejected() {
    // An explicitly empty value is the same refusal as a missing one —
    // the same treatment `plan` gives it.
    let result = parse_from(
        ["mcp-writ", "run-image", "--isolation", "", "my-image"]
            .into_iter()
            .map(String::from),
    );
    assert!(result.is_err());
    let err = format!("{:?}", result.unwrap_err());
    assert!(err.contains("--isolation requires a value"), "got: {err}");
}

#[test]
fn test_parse_run_image_runner_binary_present() {
    let a = unwrap_run_image(parse_from(args(
        "mcp-writ run-image --runner-binary /opt/runner my-image",
    )));
    assert_eq!(a.runner_binary, Some(PathBuf::from("/opt/runner")));
}

#[test]
fn test_parse_run_image_runner_binary_absent_defers_to_host_resolution() {
    // Genuinely absent → None: launch-time resolution tries
    // MCP_SECURE_RUNNER_PATH and the packaged runners/ drop, then refuses
    // if no host-authenticated runner exists.
    let a = unwrap_run_image(parse_from(args("mcp-writ run-image my-image")));
    assert!(a.runner_binary.is_none());
}

#[test]
fn test_parse_run_image_runner_binary_requires_value() {
    let result = parse_from(args("mcp-writ run-image my-image --runner-binary"));
    assert!(result.is_err());
    let err = format!("{:?}", result.unwrap_err());
    assert!(err.contains("--runner-binary requires"), "got: {err}");
}

#[test]
fn test_parse_run_image_runner_binary_empty_value_rejected() {
    // An explicitly empty path must not collapse to `None` and silently
    // fall back — the flag was given and malformed.
    let result = parse_from(
        ["mcp-writ", "run-image", "--runner-binary", "", "my-image"]
            .into_iter()
            .map(String::from),
    );
    assert!(result.is_err());
    let err = format!("{:?}", result.unwrap_err());
    assert!(err.contains("--runner-binary requires"), "got: {err}");
}

#[test]
fn test_parse_run_image_engine_and_isolation_are_separate() {
    // The two axes parse independently: engine is the host tooling,
    // isolation is the workload boundary.
    let a = unwrap_run_image(parse_from(args(
        "mcp-writ run-image --engine podman --isolation container my-image",
    )));
    assert_eq!(a.engine, Some(EngineKind::Podman));
    assert_eq!(
        a.isolation,
        Some(crate::execution::IsolationKind::Container)
    );
}

// ---------------------------------------------------------------
// wrap-image subcommand tests
// ---------------------------------------------------------------

fn unwrap_wrap_image(result: Result<CliOutput, CliError>) -> WrapImageArgs {
    match result.expect("should parse") {
        CliOutput::WrapImage(args) => args,
        other => panic!("expected WrapImage, got {other:?}"),
    }
}

#[test]
fn test_parse_wrap_image_basic() {
    let a = unwrap_wrap_image(parse_from(args("mcp-writ wrap-image my-mcp-server:latest")));
    assert_eq!(a.image, "my-mcp-server:latest");
    assert!(a.policy.is_none());
    assert!(a.tag.is_none());
    assert!(a.engine.is_none());
    assert!(a.runner_binary.is_none());
    assert!(a.output_dockerfile.is_none());
    assert!(!a.no_cache);
}

#[test]
fn test_parse_wrap_image_with_policy() {
    let a = unwrap_wrap_image(parse_from(args(
        "mcp-writ wrap-image --policy /tmp/policy.kdl my-image",
    )));
    assert_eq!(a.policy, Some(PathBuf::from("/tmp/policy.kdl")));
    assert_eq!(a.image, "my-image");
}

#[test]
fn test_parse_wrap_image_with_tag() {
    let a = unwrap_wrap_image(parse_from(args(
        "mcp-writ wrap-image --tag my-secured:v2 my-image",
    )));
    assert_eq!(a.tag, Some("my-secured:v2".to_string()));
}

#[test]
fn test_parse_wrap_image_with_engine() {
    let a = unwrap_wrap_image(parse_from(args(
        "mcp-writ wrap-image --engine docker my-image",
    )));
    assert_eq!(a.engine, Some(EngineKind::Docker));
}

#[test]
fn test_parse_wrap_image_with_runner_binary() {
    let a = unwrap_wrap_image(parse_from(args(
        "mcp-writ wrap-image --runner-binary /usr/local/bin/mcp-secure-runner my-image",
    )));
    assert_eq!(
        a.runner_binary,
        Some(PathBuf::from("/usr/local/bin/mcp-secure-runner"))
    );
}

#[test]
fn test_parse_wrap_image_with_output_dockerfile() {
    let a = unwrap_wrap_image(parse_from(args(
        "mcp-writ wrap-image --output-dockerfile /tmp/Dockerfile my-image",
    )));
    assert_eq!(a.output_dockerfile, Some(PathBuf::from("/tmp/Dockerfile")));
}

#[test]
fn test_parse_wrap_image_runner_binary_requires_value() {
    let result = parse_from(args("mcp-writ wrap-image my-image --runner-binary"));
    assert!(result.is_err());
    let err = format!("{:?}", result.unwrap_err());
    assert!(err.contains("--runner-binary requires"), "got: {err}");
}

#[test]
fn test_parse_wrap_image_no_cache() {
    let a = unwrap_wrap_image(parse_from(args("mcp-writ wrap-image --no-cache my-image")));
    assert!(a.no_cache);
}

#[test]
fn test_parse_wrap_image_all_options() {
    let a = unwrap_wrap_image(parse_from(args(
        "mcp-writ wrap-image --policy /p.kdl --tag secured:v1 --engine podman --runner-binary /runner --output-dockerfile /out/Dockerfile --no-cache my-img:latest",
    )));
    assert_eq!(a.image, "my-img:latest");
    assert_eq!(a.policy, Some(PathBuf::from("/p.kdl")));
    assert_eq!(a.tag, Some("secured:v1".to_string()));
    assert_eq!(a.engine, Some(EngineKind::Podman));
    assert_eq!(a.runner_binary, Some(PathBuf::from("/runner")));
    assert_eq!(a.output_dockerfile, Some(PathBuf::from("/out/Dockerfile")));
    assert!(a.no_cache);
}

#[test]
fn test_parse_wrap_image_missing_image() {
    let result = parse_from(args("mcp-writ wrap-image"));
    assert!(result.is_err());
    let err = format!("{:?}", result.unwrap_err());
    assert!(err.contains("wrap-image requires an image"), "got: {err}");
}

#[test]
fn test_parse_wrap_image_invalid_engine() {
    let result = parse_from(args("mcp-writ wrap-image --engine badengine my-image"));
    assert!(result.is_err());
    let err = format!("{:?}", result.unwrap_err());
    assert!(err.contains("unknown engine kind"), "got: {err}");
}

#[test]
fn test_parse_wrap_image_short_flags() {
    let a = unwrap_wrap_image(parse_from(args(
        "mcp-writ wrap-image -p /p.kdl -t tag:v1 -e docker my-image",
    )));
    assert_eq!(a.policy, Some(PathBuf::from("/p.kdl")));
    assert_eq!(a.tag, Some("tag:v1".to_string()));
    assert_eq!(a.engine, Some(EngineKind::Docker));
    assert_eq!(a.image, "my-image");
}

#[test]
fn test_parse_wrap_image_help() {
    let result = parse_from(args("mcp-writ wrap-image --help"));
    match result {
        Ok(CliOutput::Info(help)) => {
            assert!(help.contains("policy"), "help missing 'policy': {help}");
            assert!(help.contains("tag"), "help missing 'tag': {help}");
            assert!(help.contains("engine"), "help missing 'engine': {help}");
            assert!(
                help.contains("runner-binary"),
                "help missing 'runner-binary': {help}"
            );
            assert!(
                help.contains("output-dockerfile"),
                "help missing 'output-dockerfile': {help}"
            );
            assert!(help.contains("no-cache"), "help missing 'no-cache': {help}");
            assert!(help.contains("<image>"), "help missing '<image>': {help}");
        }
        other => panic!("expected Info with help text, got {other:?}"),
    }
}

// ---------------------------------------------------------------
// containerize subcommand tests
// ---------------------------------------------------------------

fn unwrap_containerize(result: Result<CliOutput, CliError>) -> ContainerizeArgs {
    match result.expect("should parse") {
        CliOutput::Containerize(args) => args,
        other => panic!("expected Containerize, got {other:?}"),
    }
}

#[test]
fn test_parse_containerize_basic() {
    let a = unwrap_containerize(parse_from(args(
        "mcp-writ containerize --source-dir /src/myapp --policy /tmp/policy.kdl",
    )));
    assert_eq!(a.source_dir, PathBuf::from("/src/myapp"));
    assert_eq!(a.policy, PathBuf::from("/tmp/policy.kdl"));
    assert!(a.tag.is_none());
    assert!(a.base_image.is_none());
    assert!(a.engine.is_none());
    assert!(a.output_dockerfile.is_none());
}

#[test]
fn test_parse_containerize_with_tag() {
    let a = unwrap_containerize(parse_from(args(
        "mcp-writ containerize --source-dir /src --policy /p.kdl --tag my-app:v1",
    )));
    assert_eq!(a.tag, Some("my-app:v1".to_string()));
}

#[test]
fn test_parse_containerize_with_base_image() {
    let a = unwrap_containerize(parse_from(args(
        "mcp-writ containerize --source-dir /src --policy /p.kdl --base-image node:20-slim",
    )));
    assert_eq!(a.base_image, Some("node:20-slim".to_string()));
}

#[test]
fn test_parse_containerize_with_output_dockerfile() {
    let a = unwrap_containerize(parse_from(args(
        "mcp-writ containerize --source-dir /src --policy /p.kdl --output-dockerfile /tmp/Dockerfile",
    )));
    assert_eq!(a.output_dockerfile, Some(PathBuf::from("/tmp/Dockerfile")));
}

#[test]
fn test_parse_containerize_with_engine() {
    let a = unwrap_containerize(parse_from(args(
        "mcp-writ containerize --source-dir /src --policy /p.kdl --engine docker",
    )));
    assert_eq!(a.engine, Some(EngineKind::Docker));
}

#[test]
fn test_parse_containerize_invalid_engine() {
    let result = parse_from(args(
        "mcp-writ containerize --source-dir /src --policy /p.kdl --engine badengine",
    ));
    assert!(result.is_err());
    let err = format!("{:?}", result.unwrap_err());
    assert!(err.contains("unknown engine kind"), "got: {err}");
}

#[test]
fn test_parse_containerize_all_options() {
    let a = unwrap_containerize(parse_from(args(
        "mcp-writ containerize --source-dir /src/app --policy /p.kdl --tag app:v2 --base-image python:3.12-slim --engine podman --output-dockerfile /out/Dockerfile",
    )));
    assert_eq!(a.source_dir, PathBuf::from("/src/app"));
    assert_eq!(a.policy, PathBuf::from("/p.kdl"));
    assert_eq!(a.tag, Some("app:v2".to_string()));
    assert_eq!(a.base_image, Some("python:3.12-slim".to_string()));
    assert_eq!(a.engine, Some(EngineKind::Podman));
    assert_eq!(a.output_dockerfile, Some(PathBuf::from("/out/Dockerfile")));
}

#[test]
fn test_parse_containerize_short_flags() {
    let a = unwrap_containerize(parse_from(args(
        "mcp-writ containerize -s /src -p /p.kdl -t tag:v1 -b node:20 -e docker",
    )));
    assert_eq!(a.source_dir, PathBuf::from("/src"));
    assert_eq!(a.policy, PathBuf::from("/p.kdl"));
    assert_eq!(a.tag, Some("tag:v1".to_string()));
    assert_eq!(a.base_image, Some("node:20".to_string()));
    assert_eq!(a.engine, Some(EngineKind::Docker));
}

#[test]
fn test_parse_containerize_missing_source_dir() {
    let result = parse_from(args("mcp-writ containerize --policy /p.kdl"));
    assert!(result.is_err());
    let err = format!("{:?}", result.unwrap_err());
    assert!(err.contains("--source-dir"), "got: {err}");
}

#[test]
fn test_parse_containerize_missing_policy() {
    let result = parse_from(args("mcp-writ containerize --source-dir /src"));
    assert!(result.is_err());
    let err = format!("{:?}", result.unwrap_err());
    assert!(err.contains("--policy"), "got: {err}");
}

#[test]
fn test_parse_containerize_help() {
    let result = parse_from(args("mcp-writ containerize --help"));
    match result {
        Ok(CliOutput::Info(help)) => {
            assert!(
                help.contains("source-dir"),
                "help missing 'source-dir': {help}"
            );
            assert!(help.contains("policy"), "help missing 'policy': {help}");
            assert!(help.contains("tag"), "help missing 'tag': {help}");
            assert!(
                help.contains("base-image"),
                "help missing 'base-image': {help}"
            );
            assert!(help.contains("engine"), "help missing 'engine': {help}");
            assert!(
                help.contains("output-dockerfile"),
                "help missing 'output-dockerfile': {help}"
            );
        }
        other => panic!("expected Info with help text, got {other:?}"),
    }
}

// ─── plan / --report ─────────────────────────────────────────────────────

fn unwrap_plan(result: Result<CliOutput, CliError>) -> PlanArgs {
    match result.expect("should parse") {
        CliOutput::Plan(args) => args,
        other => panic!("expected Plan, got {other:?}"),
    }
}

#[test]
fn test_parse_run_report_path() {
    let run_args = unwrap_run(parse_from(args(
        "mcp-writ run --report /tmp/report.json -- echo hello",
    )));
    assert_eq!(run_args.report, Some(PathBuf::from("/tmp/report.json")));
}

#[test]
fn test_parse_run_report_requires_value() {
    let result = parse_from(args("mcp-writ run --report -- echo hello"));
    assert!(result.is_err());
    let err = format!("{:?}", result.unwrap_err());
    assert!(err.contains("--report requires"), "got: {err}");
}

#[test]
fn test_parse_run_without_report() {
    let run_args = unwrap_run(parse_from(args("mcp-writ run -- echo hello")));
    assert!(run_args.report.is_none());
}

#[test]
fn test_parse_plan_native_command() {
    let plan = unwrap_plan(parse_from(args(
        "mcp-writ plan --policy /tmp/policy.kdl -- node server.js",
    )));
    assert_eq!(plan.policy, Some(PathBuf::from("/tmp/policy.kdl")));
    assert_eq!(plan.command, vec!["node", "server.js"]);
    assert!(plan.image.is_none());
    assert!(plan.invalid_input.is_none());
}

#[test]
fn test_parse_plan_image_mode() {
    let plan = unwrap_plan(parse_from(args(
        "mcp-writ plan --engine docker --image app@sha256:abc --policy /tmp/p.kdl",
    )));
    assert_eq!(plan.engine, Some(EngineKind::Docker));
    assert_eq!(plan.image.as_deref(), Some("app@sha256:abc"));
    assert_eq!(plan.policy, Some(PathBuf::from("/tmp/p.kdl")));
    assert!(plan.runner_binary.is_none());
    assert!(plan.invalid_input.is_none());
}

#[test]
fn test_parse_plan_image_runner_binary() {
    let plan = unwrap_plan(parse_from(args(
        "mcp-writ plan --image app@sha256:abc --runner-binary /opt/mcp-secure-runner",
    )));
    assert_eq!(
        plan.runner_binary,
        Some(PathBuf::from("/opt/mcp-secure-runner"))
    );
    assert!(plan.invalid_input.is_none());
}

#[test]
fn test_parse_plan_runner_binary_without_image_is_invalid() {
    let plan = unwrap_plan(parse_from(args(
        "mcp-writ plan --runner-binary /opt/mcp-secure-runner -- node server.js",
    )));
    let msg = plan.invalid_input.expect("invalid_input must be recorded");
    assert!(msg.contains("--runner-binary"), "got: {msg}");
}

/// A malformed plan invocation is not a parser error — it is recorded for
/// the machine-readable  result (exit 2).
#[test]
fn test_parse_plan_no_target_is_invalid_not_error() {
    let plan = unwrap_plan(parse_from(args("mcp-writ plan --policy /tmp/p.kdl")));
    let msg = plan.invalid_input.expect("invalid_input must be recorded");
    assert!(msg.contains("requires a target"), "got: {msg}");
}

#[test]
fn test_parse_plan_image_and_command_is_invalid() {
    let plan = unwrap_plan(parse_from(args(
        "mcp-writ plan --image app@sha256:abc -- node server.js",
    )));
    let msg = plan.invalid_input.expect("invalid_input must be recorded");
    assert!(msg.contains("mutually exclusive"), "got: {msg}");
}

#[test]
fn test_parse_plan_isolation_image_mode() {
    let plan = unwrap_plan(parse_from(args(
        "mcp-writ plan --image app@sha256:abc --isolation kata",
    )));
    assert_eq!(plan.isolation, Some(crate::execution::IsolationKind::Kata));
    assert!(plan.invalid_input.is_none());
}

#[test]
fn test_parse_plan_isolation_without_image_is_invalid() {
    let plan = unwrap_plan(parse_from(args(
        "mcp-writ plan --isolation container -- node s.js",
    )));
    let msg = plan.invalid_input.expect("invalid_input must be recorded");
    assert!(msg.contains("--isolation"), "got: {msg}");
}

#[test]
fn test_parse_plan_isolation_bad_value_is_invalid() {
    // An unrecognized isolation value is a machine-readable `invalid`
    // result, not a parser error — same treatment as --engine.
    let plan = unwrap_plan(parse_from(args(
        "mcp-writ plan --image app@sha256:abc --isolation firecracker",
    )));
    let msg = plan.invalid_input.expect("invalid_input must be recorded");
    assert!(msg.contains("isolation"), "got: {msg}");
}

#[test]
fn test_parse_plan_isolation_empty_value_is_invalid() {
    // An explicitly empty value is an `invalid` result, same as a
    // missing one — never a silently defaulted isolation.
    let plan = unwrap_plan(parse_from(
        [
            "mcp-writ",
            "plan",
            "--image",
            "app@sha256:abc",
            "--isolation",
            "",
        ]
        .into_iter()
        .map(String::from),
    ));
    let msg = plan.invalid_input.expect("invalid_input must be recorded");
    assert!(msg.contains("--isolation requires a value"), "got: {msg}");
}

#[test]
fn test_parse_plan_engine_without_image_is_invalid() {
    let plan = unwrap_plan(parse_from(args(
        "mcp-writ plan --engine docker -- node s.js",
    )));
    let msg = plan.invalid_input.expect("invalid_input must be recorded");
    assert!(msg.contains("--engine"), "got: {msg}");
}

#[test]
fn test_parse_plan_windows_mechanism_conflicts_are_invalid() {
    // --windows-mechanism selects a native-launch mechanism: a container
    // image and a VM-boundary isolation are both incompatible with it.
    let plan = unwrap_plan(parse_from(args(
        "mcp-writ plan --windows-mechanism psec --image app@sha256:abc",
    )));
    let msg = plan.invalid_input.expect("invalid_input must be recorded");
    assert!(msg.contains("--windows-mechanism"), "got: {msg}");

    let plan = unwrap_plan(parse_from(args(
        "mcp-writ plan --windows-mechanism psec --isolation windows-sandbox --sandbox-payload payload --sandbox-state state -- server.exe",
    )));
    let msg = plan.invalid_input.expect("invalid_input must be recorded");
    assert!(msg.contains("--windows-mechanism"), "got: {msg}");
}

#[test]
fn test_parse_plan_unknown_flag_is_invalid() {
    let plan = unwrap_plan(parse_from(args("mcp-writ plan --bogus -- node s.js")));
    assert!(
        plan.invalid_input.is_some(),
        "unrecognized flags must record invalid_input"
    );
}

#[test]
fn test_parse_plan_report_path() {
    let plan = unwrap_plan(parse_from(args(
        "mcp-writ plan --report /tmp/plan.json -- node server.js",
    )));
    assert_eq!(plan.report, Some(PathBuf::from("/tmp/plan.json")));
}

#[test]
fn test_parse_plan_missing_sandbox_option_retains_report() {
    let plan = unwrap_plan(parse_from(args(
        "mcp-writ plan --report plan.json --sandbox-payload -- server.exe",
    )));
    assert_eq!(plan.report, Some(PathBuf::from("plan.json")));
    assert!(plan.invalid_input.unwrap().contains("--sandbox-payload"));
}

#[test]
fn test_parse_run_image_report_path() {
    let result = parse_from(args(
        "mcp-writ run-image --report /tmp/r.json app@sha256:aaaa",
    ));
    match result.expect("should parse") {
        CliOutput::RunImage(args) => {
            assert_eq!(args.report, Some(PathBuf::from("/tmp/r.json")));
        }
        other => panic!("expected RunImage, got {other:?}"),
    }
}

fn unwrap_dns_gate(result: Result<CliOutput, CliError>) -> DnsGateArgs {
    match result.expect("should parse") {
        CliOutput::DnsGate(args) => args,
        other => panic!("expected DnsGate, got {other:?}"),
    }
}

#[test]
fn test_parse_dns_gate_required_args() {
    let a = unwrap_dns_gate(parse_from(args(
        "mcp-writ dns-gate --policy /tmp/p.kdl --upstream 1.1.1.1",
    )));
    assert_eq!(a.policy, Some(PathBuf::from("/tmp/p.kdl")));
    assert_eq!(a.upstream, Some("1.1.1.1:53".parse().unwrap()));
    assert_eq!(a.listen, "127.0.0.1:1053".parse().unwrap());
    assert_eq!(a.refusal, crate::dnsgate::Refusal::Refused);
}

#[test]
fn test_parse_dns_gate_full() {
    let a = unwrap_dns_gate(parse_from(args(
        "mcp-writ dns-gate --policy p.kdl --upstream 9.9.9.9:5353          --listen 127.0.0.1:5353 --refuse-rcode nxdomain --server srv          --allowlist-export /tmp/al.json --audit-log /tmp/a.jsonl --audit-sync -v",
    )));
    assert_eq!(a.upstream, Some("9.9.9.9:5353".parse().unwrap()));
    assert_eq!(a.listen, "127.0.0.1:5353".parse().unwrap());
    assert_eq!(a.refusal, crate::dnsgate::Refusal::Nxdomain);
    assert_eq!(a.server.as_deref(), Some("srv"));
    assert_eq!(a.allowlist_export, Some(PathBuf::from("/tmp/al.json")));
    assert_eq!(a.audit_log, Some(PathBuf::from("/tmp/a.jsonl")));
    assert!(a.audit_sync);
    assert_eq!(a.verbose, 1);
}

#[test]
fn test_parse_dns_gate_requires_policy_and_upstream() {
    assert!(parse_from(args("mcp-writ dns-gate --upstream 1.1.1.1")).is_err());
    assert!(parse_from(args("mcp-writ dns-gate --policy p.kdl")).is_err());
}

#[test]
fn test_parse_dns_gate_verbose_counts_repetitions() {
    // `-vv` and `-v -v` both reach TRACE (verbose >= 2); a single
    // leftover `v` would surface as an unexpected-argument error.
    let a = unwrap_dns_gate(parse_from(args(
        "mcp-writ dns-gate --policy p.kdl --upstream 1.1.1.1 -vv",
    )));
    assert_eq!(a.verbose, 2);
    let a = unwrap_dns_gate(parse_from(args(
        "mcp-writ dns-gate --policy p.kdl --upstream 1.1.1.1 -v --verbose -v",
    )));
    assert_eq!(a.verbose, 3);
}

#[test]
fn test_parse_dns_gate_upstream_hostname_refused() {
    // A hostname upstream would have to resolve through the gate
    // itself — only IP literals are accepted.
    assert!(
        parse_from(args(
            "mcp-writ dns-gate --policy p.kdl --upstream dns.example.com"
        ))
        .is_err()
    );
}

#[test]
fn test_parse_dns_gate_ipv6_endpoints() {
    let a = unwrap_dns_gate(parse_from(args(
        "mcp-writ dns-gate --policy p.kdl --upstream [2606:4700:4700::1111] --listen [::1]:5353",
    )));
    assert_eq!(
        a.upstream,
        Some("[2606:4700:4700::1111]:53".parse().unwrap())
    );
    assert_eq!(a.listen, "[::1]:5353".parse().unwrap());
}

#[test]
fn test_parse_dns_gate_refuse_rcode_case_insensitive() {
    let a = unwrap_dns_gate(parse_from(args(
        "mcp-writ dns-gate --policy p.kdl --upstream 1.1.1.1 --refuse-rcode NXDOMAIN",
    )));
    assert_eq!(a.refusal, crate::dnsgate::Refusal::Nxdomain);
}

#[test]
fn test_parse_dns_gate_audit_sync_requires_log() {
    assert!(
        parse_from(args(
            "mcp-writ dns-gate --policy p.kdl --upstream 1.1.1.1 --audit-sync"
        ))
        .is_err()
    );
}

// --- ebpf-run (PR-10 opt-in) ---------------------------------------------

fn unwrap_ebpf(result: Result<CliOutput, CliError>) -> EbpfArgs {
    match result.expect("should parse") {
        CliOutput::EbpfRun(args) => args,
        other => panic!("expected EbpfRun, got {other:?}"),
    }
}

#[test]
fn test_parse_ebpf_basic() {
    let a = unwrap_ebpf(parse_from(args(
        "mcp-writ ebpf-run --policy p.kdl -- my-server --flag",
    )));
    assert_eq!(a.policy, Some(PathBuf::from("p.kdl")));
    assert_eq!(a.command, vec!["my-server", "--flag"]);
    assert!(a.allowlist.is_none());
    assert!(!a.audit_sync);
}

#[test]
fn test_parse_ebpf_all_options() {
    let a = unwrap_ebpf(parse_from(args(
        "mcp-writ ebpf-run --policy p.kdl --server s1 --allowlist al.json          --audit-log audit.jsonl --audit-sync --report r.json -v -v -- cmd",
    )));
    assert_eq!(a.server.as_deref(), Some("s1"));
    assert_eq!(a.allowlist, Some(PathBuf::from("al.json")));
    assert_eq!(a.audit_log, Some(PathBuf::from("audit.jsonl")));
    assert!(a.audit_sync);
    assert_eq!(a.report, Some(PathBuf::from("r.json")));
    assert_eq!(a.verbose, 2);
    assert_eq!(a.command, vec!["cmd"]);
}

#[test]
fn test_parse_ebpf_privileged_workload_flag() {
    let a = unwrap_ebpf(parse_from(args(
        "mcp-writ ebpf-run --privileged-workload -- cmd",
    )));
    assert!(a.privileged_workload);
    let a = unwrap_ebpf(parse_from(args("mcp-writ ebpf-run -- cmd")));
    assert!(!a.privileged_workload);
}

#[test]
fn test_parse_ebpf_requires_command() {
    assert!(parse_from(args("mcp-writ ebpf-run --policy p.kdl")).is_err());
}

#[test]
fn test_parse_ebpf_audit_sync_requires_log() {
    assert!(parse_from(args("mcp-writ ebpf-run --audit-sync -- cmd")).is_err());
}

// ---------------------------------------------------------------
// Bare-invocation coverage: every registered subcommand must
// dispatch deterministically when invoked with no arguments of its
// own. Subcommands that require arguments fail closed (`Err`);
// `plan`/`check` record `invalid_input` so the command can emit a
// machine-readable `invalid` result; `capability-matrix` takes no
// arguments at all.
// ---------------------------------------------------------------

#[test]
fn test_bare_invocations_all_subcommands() {
    // Bare `capability-matrix` must parse regardless of where its
    // `Cmd::take` sits in the registration order — pinning the N-01
    // regression where `finish()`'s last-cmd check made a later take
    // break the bare invocation.
    for (argv, must_err) in [
        ("mcp-writ run", true),
        ("mcp-writ inspect", true),
        ("mcp-writ generate-policy", true),
        ("mcp-writ run-image", true),
        ("mcp-writ wrap-image", true),
        ("mcp-writ containerize", true),
        ("mcp-writ dns-gate", true),
        ("mcp-writ unotify-run", true),
        ("mcp-writ namespaced-run", true),
        ("mcp-writ ebpf-run", true),
        ("mcp-writ macos-proxy-run", true),
        ("mcp-writ capability-matrix", false),
    ] {
        let result = parse_from(args(argv));
        assert_eq!(
            result.is_err(),
            must_err,
            "bare invocation of '{argv}' dispatched unexpectedly: {result:?}"
        );
    }
    assert!(matches!(
        parse_from(args("mcp-writ capability-matrix")).unwrap(),
        CliOutput::CapabilityMatrix
    ));

    // plan/check never Err: a malformed invocation is a recorded
    // `invalid_input` result, not a parse error.
    match parse_from(args("mcp-writ plan")) {
        Ok(CliOutput::Plan(a)) => {
            assert!(a.invalid_input.is_some(), "bare plan must be invalid")
        }
        other => panic!("bare 'mcp-writ plan' must dispatch to Plan, got {other:?}"),
    }
    match parse_from(args("mcp-writ check")) {
        Ok(CliOutput::Check(a)) => {
            assert!(a.invalid_input.is_some(), "bare check must be invalid")
        }
        other => panic!("bare 'mcp-writ check' must dispatch to Check, got {other:?}"),
    }
}

#[test]
fn test_bare_capability_matrix_rejects_stray_args() {
    let err = parse_from(args("mcp-writ capability-matrix stray")).unwrap_err();
    assert!(
        matches!(err, CliError::Parse(_)),
        "stray arg must fail: {err:?}"
    );
    let err = parse_from(args("mcp-writ capability-matrix -- cmd")).unwrap_err();
    assert!(
        matches!(err, CliError::Parse(_)),
        "trailing command must fail: {err:?}"
    );
}

#[test]
fn test_capability_matrix_help() {
    match parse_from(args("mcp-writ capability-matrix --help")) {
        Ok(CliOutput::Info(help)) => {
            assert!(help.contains("capability-matrix"), "got: {help}")
        }
        other => panic!("expected Info with help text, got {other:?}"),
    }
}

// ---------------------------------------------------------------
// Subcommand --help scoping (PR-30): each subcommand's help must show
// only its own Usage, options, positional arguments, and example —
// never the sibling "Commands:" listing. The top-level `--help` keeps
// listing every subcommand.
// ---------------------------------------------------------------

fn unwrap_help(result: Result<CliOutput, CliError>) -> String {
    match result.expect("should parse") {
        CliOutput::Info(help) => help,
        other => panic!("expected Info with help text, got {other:?}"),
    }
}

const ALL_SUBCOMMANDS: &[&str] = &[
    "run",
    "plan",
    "inspect",
    "generate-policy",
    "capability-matrix",
    "run-image",
    "wrap-image",
    "containerize",
    "dns-gate",
    "unotify-run",
    "namespaced-run",
    "ebpf-run",
    "macos-proxy-run",
    "check",
    "policy",
];

/// True when `line` is a "Commands:"-style listing entry for `name`
/// (two-space indent followed by the bare name, or the name alone in
/// full-help layout).
fn is_command_listing_line(line: &str, name: &str) -> bool {
    match line.strip_prefix("  ") {
        Some(rest) => rest == name || rest.starts_with(&format!("{name} ")),
        None => false,
    }
}

fn assert_no_sibling_commands(help: &str, self_name: &str) {
    assert!(
        !help.contains("Commands:"),
        "{self_name} --help must not render a Commands section: {help}"
    );
    for &sibling in ALL_SUBCOMMANDS.iter().filter(|name| **name != self_name) {
        assert!(
            !help
                .lines()
                .any(|line| is_command_listing_line(line, sibling)),
            "'{sibling}' must not appear as a command entry in {self_name} --help: {help}"
        );
    }
}

#[test]
fn test_run_help_shows_only_run() {
    let help = unwrap_help(parse_from(args("mcp-writ run --help")));
    assert!(
        help.contains("run [OPTIONS] -- <command> [args...]"),
        "run --help must show run's own usage line: {help}"
    );
    assert_no_sibling_commands(&help, "run");
    for opt in ["--policy", "--audit-log", "--report", "--dry-run"] {
        assert!(help.contains(opt), "run --help missing {opt}: {help}");
    }
}

#[test]
fn test_run_help_shows_quickstart_flow() {
    let help = unwrap_help(parse_from(args("mcp-writ run --help")));
    for line in [
        "mcp-writ generate-policy --live-discovery --output draft.kdl -- node server.js",
        "mcp-writ plan --policy draft.kdl -- node server.js",
        "mcp-writ run --policy draft.kdl --dry-run --audit-log audit.jsonl -- node server.js",
        "mcp-writ run --policy draft.kdl --audit-log audit.jsonl --report report.json -- node server.js",
    ] {
        assert!(
            help.contains(line),
            "run --help missing flow step {line:?}: {help}"
        );
    }
}

#[test]
fn test_generate_policy_help_shows_only_itself() {
    let help = unwrap_help(parse_from(args("mcp-writ generate-policy --help")));
    assert!(
        help.contains("generate-policy [OPTIONS] -- <command> [args...]"),
        "generate-policy --help must show its own usage line: {help}"
    );
    assert_no_sibling_commands(&help, "generate-policy");
    for opt in ["--live-discovery", "--static-only", "--output"] {
        assert!(
            help.contains(opt),
            "generate-policy --help missing {opt}: {help}"
        );
    }
    for line in [
        "mcp-writ generate-policy --live-discovery --output draft.kdl -- node server.js",
        "mcp-writ plan --policy draft.kdl -- node server.js",
        "mcp-writ run --policy draft.kdl --dry-run --audit-log audit.jsonl -- node server.js",
        "mcp-writ run --policy draft.kdl --audit-log audit.jsonl --report report.json -- node server.js",
    ] {
        assert!(
            help.contains(line),
            "generate-policy --help missing flow step {line:?}: {help}"
        );
    }
}

#[test]
fn test_check_help_shows_only_check() {
    let help = unwrap_help(parse_from(args("mcp-writ check --help")));
    assert!(
        help.contains("check [OPTIONS]"),
        "check --help must show check's own usage line: {help}"
    );
    assert_no_sibling_commands(&help, "check");
    for opt in ["--policy", "--server", "--engine", "--report"] {
        assert!(help.contains(opt), "check --help missing {opt}: {help}");
    }
}

#[test]
fn test_plan_help_shows_only_plan() {
    let help = unwrap_help(parse_from(args("mcp-writ plan --help")));
    assert!(
        help.contains("plan [OPTIONS]"),
        "plan --help must show plan's own usage line: {help}"
    );
    assert_no_sibling_commands(&help, "plan");
    for opt in ["--policy", "--image", "--engine", "--report"] {
        assert!(help.contains(opt), "plan --help missing {opt}: {help}");
    }
}

#[test]
fn test_inspect_help_shows_only_inspect() {
    let help = unwrap_help(parse_from(args("mcp-writ inspect --help")));
    assert!(
        help.contains("inspect [OPTIONS]"),
        "inspect --help must show inspect's own usage line: {help}"
    );
    assert!(
        help.contains("[<binary>]"),
        "<binary> must render as optional: {help}"
    );
    assert!(
        help.contains("either <binary> or `-- <command>` is required"),
        "help must state that one of the two targets is required: {help}"
    );
    assert_no_sibling_commands(&help, "inspect");
    for opt in ["--format", "--output", "--project"] {
        assert!(help.contains(opt), "inspect --help missing {opt}: {help}");
    }
}

#[test]
fn test_subcommand_help_documents_trailing_command() {
    // The `-- <command> [args...]` argv is split off before noargs sees
    // it, so each parser registers a help-only positional entry.
    for argv in [
        "mcp-writ run --help",
        "mcp-writ plan --help",
        "mcp-writ generate-policy --help",
        "mcp-writ check --help",
        "mcp-writ inspect --help",
    ] {
        let help = unwrap_help(parse_from(args(argv)));
        assert!(
            help.contains("<command>"),
            "{argv} must document the trailing command: {help}"
        );
    }
}

#[test]
fn test_top_level_help_keeps_commands_section() {
    let help = unwrap_help(parse_from(args("mcp-writ --help")));
    assert!(
        help.contains("Commands:"),
        "top-level --help must still list the Commands section: {help}"
    );
    for &cmd in ALL_SUBCOMMANDS {
        assert!(
            help.lines().any(|line| is_command_listing_line(line, cmd)),
            "top-level --help missing the '{cmd}' entry: {help}"
        );
    }
}

#[test]
fn test_every_subcommand_help_shows_only_itself() {
    // Regression pin for the sequential dispatch: whatever the cmd's
    // registration position, its help must scope to its own entries.
    // `policy` is the worst case — all 14 siblings are logged as
    // non-present `Cmd` entries before it.
    for &cmd in ALL_SUBCOMMANDS {
        for flag in ["--help", "-h"] {
            let help = unwrap_help(parse_from(args(&format!("mcp-writ {cmd} {flag}"))));
            assert!(
                help.contains(&format!("... {cmd}")),
                "{cmd} {flag} must render {cmd}'s own usage line: {help}"
            );
            assert_no_sibling_commands(&help, cmd);
        }
    }
}

#[test]
fn test_second_token_sibling_names_reach_the_parser() {
    // With sequential dispatch, a second token colliding with a
    // later-registered subcommand name is no longer consumed by that
    // sibling's `cmd().take()`: parsers without a positional reject it,
    // parsers with one accept it as their operand.
    for argv in ["mcp-writ run plan", "mcp-writ capability-matrix run-image"] {
        let second = argv.split_whitespace().nth(2).unwrap();
        let err = parse_from(args(argv)).unwrap_err();
        assert!(
            matches!(err, CliError::Parse(_)),
            "{argv} must be a parse error: {err:?}"
        );
        assert!(
            err.to_string()
                .contains(&format!("unexpected argument '{second}'")),
            "{argv} must name the stray token: {err}"
        );
    }

    // `plan`/`check` record the stray argument in `invalid_input`
    // rather than returning a parse error.
    for argv in ["mcp-writ check run", "mcp-writ plan run"] {
        let invalid = match parse_from(args(argv)).expect("should parse") {
            CliOutput::Check(a) => a.invalid_input,
            CliOutput::Plan(a) => a.invalid_input,
            other => panic!("{argv}: expected Check or Plan, got {other:?}"),
        };
        assert!(
            invalid
                .as_deref()
                .is_some_and(|m| m.contains("unexpected argument 'run'")),
            "{argv} must record the stray token in invalid_input: {invalid:?}"
        );
    }

    // Parsers taking a positional consume the sibling name as the
    // operand — previously it was swallowed by the sibling's cmd take.
    match parse_from(args("mcp-writ inspect policy")) {
        Ok(CliOutput::Inspect(a)) => assert_eq!(a.binary_path, PathBuf::from("policy")),
        other => panic!("expected Inspect, got {other:?}"),
    }
    match parse_from(args("mcp-writ policy run")) {
        Ok(CliOutput::PolicyResolve(a)) => assert!(
            a.invalid_input
                .as_deref()
                .is_some_and(|m| m.contains("unknown policy action 'run'")),
            "policy's invalid_input must name the unknown action: {:?}",
            a.invalid_input
        ),
        other => panic!("expected PolicyResolve, got {other:?}"),
    }
}

#[test]
fn test_external_schema_opt_in_defaults_off_and_parses() {
    match parse_from(args("mcp-writ check --policy policy.kdl")) {
        Ok(CliOutput::Check(a)) => assert!(!a.allow_external_schema),
        other => panic!("expected Check, got {other:?}"),
    }
    match parse_from(args(
        "mcp-writ check --policy policy.kdl --allow-external-schema",
    )) {
        Ok(CliOutput::Check(a)) => assert!(a.allow_external_schema),
        other => panic!("expected Check, got {other:?}"),
    }
    match parse_from(args("mcp-writ policy resolve --policy policy.kdl")) {
        Ok(CliOutput::PolicyResolve(a)) => assert!(!a.allow_external_schema),
        other => panic!("expected PolicyResolve, got {other:?}"),
    }
    match parse_from(args(
        "mcp-writ policy resolve --policy policy.kdl --allow-external-schema",
    )) {
        Ok(CliOutput::PolicyResolve(a)) => assert!(a.allow_external_schema),
        other => panic!("expected PolicyResolve, got {other:?}"),
    }
}

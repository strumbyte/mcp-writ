use crate::auditor::checker::{self, PolicyViolation};
use crate::legislator::sample_args::{
    sample_arguments, schema_names_path, top_level_path_arguments,
};
use crate::legislator::self_test::AuditorProbe;
use crate::policy::{FsToolPolicy, Policy, ToolPolicy};
use crate::protocol::parse_jsonrpc_error;

/// JSON-RPC code used by the Auditor for policy denials (`proxy.rs`).
const POLICY_VIOLATION_ERROR_CODE: i64 = -32001;

const SECRET_PATH_PROBE_KEYS: &[&str] = &["path", "file", "uri", "filepath", "filename", "target"];

/// A raw JSON literal embedded without extra quoting.
struct RawLiteral(String);

impl nojson::DisplayJson for RawLiteral {
    fn fmt(&self, f: &mut nojson::JsonFormatter<'_, '_>) -> std::fmt::Result {
        write!(f.inner_mut(), "{}", self.0)
    }
}

/// A directory of data to grant in the secret-path probe. It need not exist.
const PROBE_DATA_DIR: &str = "/workspace";

/// Run the Auditor probes against `policy` (no child required).
///
/// Uses the same `check_request` path as the proxy C2S Auditor. A probe that
/// cannot be exercised against the draft (schema accepts extra keys, no
/// filesystem argument slot) is `skipped`, not `fail`.
pub fn evaluate_auditor_probes(policy: &Policy) -> Vec<AuditorProbe> {
    let mut probes = Vec::new();
    probes.push(probe_deny_tool(policy));
    if let Some(probe) = probe_out_of_schema(policy) {
        probes.push(probe);
    }
    if policy.fs.secret_overlay {
        probes.push(probe_secret_path(policy));
    }
    probes.push(probe_runtime_path(policy));
    probes.push(probe_sample_call(policy));
    probes
}

fn probe_deny_tool(policy: &Policy) -> AuditorProbe {
    let name = policy
        .tools
        .iter()
        .find(|t| !t.allowed)
        .map(|t| t.name.as_str())
        .unwrap_or("__mcp_writ_self_test_denied");
    let line = build_tools_call(1, name, r#"{"path":"/tmp/mcp-writ-self-test"}"#);
    expect_policy_error("deny-tool", &line, policy)
}

/// The tools whose schema refuses a call that breaks it. A schema that accepts
/// every one of the attempts (no required argument, extra keys allowed) shows
/// nothing, so it is named and the next tool is tried.
fn probe_out_of_schema(policy: &Policy) -> Option<AuditorProbe> {
    const NAME: &str = "out-of-schema";
    const ATTEMPTS: [&str; 3] = [
        "{}",
        r#"{"path":1}"#,
        r#"{"__mcp_writ_not_in_schema":true}"#,
    ];
    let mut refused: Option<String> = None;
    let mut untested = Vec::new();
    let mut tested = 0usize;
    for tool in policy
        .tools
        .iter()
        .filter(|t| t.allowed && t.args_schema.is_some())
    {
        let line = ATTEMPTS
            .iter()
            .map(|args| build_tools_call(2, &tool.name, args))
            .find(|line| {
                checker::check_request(line, policy)
                    .err()
                    .is_some_and(|v| is_schema_refusal(&v))
            });
        match line {
            Some(line) => {
                tested += 1;
                refused.get_or_insert(line);
            }
            None => untested.push(tool.name.as_str()),
        }
    }
    if let Some(line) = refused {
        let mut probe = expect_policy_error(NAME, &line, policy);
        probe.detail = format!(
            "{} ({tested} tool(s)){}",
            probe.detail,
            untested_note(&untested)
        );
        return Some(probe);
    }
    (!untested.is_empty()).then(|| {
        AuditorProbe::skip(
            NAME,
            format!(
                "no args_schema rejected empty, wrong-type, or extra-key probes: {}",
                untested.join(", ")
            ),
        )
    })
}

/// The answer to one call that hands `path` to `tool`.
struct PathCall {
    key: String,
    denial: Option<PolicyViolation>,
}

/// Hand `path` to `tool` under each argument its schema names as a path, or
/// under each common name when it names none. A call the schema itself refuses
/// says nothing about the path and is left out.
fn calls_with_path(policy: &Policy, tool: &ToolPolicy, path: &str) -> Vec<PathCall> {
    let schema = tool.args_schema.as_deref();
    let mut keys = schema.map(top_level_path_arguments).unwrap_or_default();
    if keys.is_empty() {
        keys = SECRET_PATH_PROBE_KEYS
            .iter()
            .map(|k| k.to_string())
            .collect();
    }
    let mut calls = Vec::new();
    for key in keys {
        // A schema that cannot be sampled still gets the path by itself.
        let Some(args) = sample_arguments(schema, Some((&key, path)))
            .or_else(|| sample_arguments(None, Some((&key, path))))
        else {
            continue;
        };
        let line = build_tools_call(3, &tool.name, &args);
        let denial = checker::check_request(&line, policy).err();
        if !denial.as_ref().is_some_and(is_schema_refusal) {
            calls.push(PathCall { key, denial });
        }
    }
    calls
}

fn is_schema_refusal(violation: &PolicyViolation) -> bool {
    matches!(
        violation.validation_kind(),
        Some(crate::audit_log::EventType::ValidationArgumentInvalid)
    )
}

/// `policy` without the rules on destinations. A call has to fill in every
/// argument its schema requires, and a refused `url` among them would hide
/// that the path beside it was accepted.
fn without_destination_rules(policy: &Policy) -> Policy {
    let mut open = policy.clone();
    open.network = Default::default();
    open.network.outbound.deny_all_others = false;
    for tool in &mut open.tools {
        tool.network = None;
        // `read_only` refuses hosts and URLs; it says nothing about paths.
        tool.side_effect = None;
    }
    open
}

/// The end of a probe's detail: the tools that it applies to but that got no
/// call that shows how theirs is judged.
fn untested_note(untested: &[&str]) -> String {
    if untested.is_empty() {
        return String::new();
    }
    format!(
        "; not tested, because no call could be made that shows it: {}",
        untested.join(", ")
    )
}

/// Whether a call to `tool` may name a path, as far as its schema says.
fn may_take_path(tool: &ToolPolicy) -> bool {
    tool.args_schema.as_deref().is_none_or(schema_names_path)
}

/// No allowed tool may be given a secret path: not under the draft, and not
/// after its operator grants the directory the secret is in. The draft grants
/// tools no data, so only the second shows that the overlay works.
fn probe_secret_path(policy: &Policy) -> AuditorProbe {
    const NAME: &str = "secret-path";
    if !policy.tools.iter().any(|t| t.allowed) {
        return AuditorProbe::skip(NAME, "no allowed tool".to_string());
    }
    let secret = format!("{PROBE_DATA_DIR}/.ssh/id_rsa");
    let draft = without_destination_rules(policy);
    let mut granted = draft.clone();
    for tool in &mut granted.tools {
        tool.fs = Some(FsToolPolicy::new(
            vec![format!("{PROBE_DATA_DIR}/**")],
            Vec::new(),
        ));
        tool.fs_explicit = true;
    }
    let mut overlay_reason = None;
    let mut untested = Vec::new();
    for (policy, when) in [
        (&draft, "the draft"),
        (&granted, "a grant on its directory"),
    ] {
        untested.clear();
        for tool in policy.tools.iter().filter(|t| t.allowed) {
            let mut tested = false;
            for call in calls_with_path(policy, tool, &secret) {
                match call.denial {
                    None => {
                        return AuditorProbe::fail(
                            NAME,
                            format!(
                                "'{}' accepted {}={secret} under {when}",
                                tool.name, call.key
                            ),
                        );
                    }
                    Some(v) if matches!(v.kind, checker::DenialKind::SecretOverlay { .. }) => {
                        overlay_reason.get_or_insert(v.reason);
                        tested = true;
                    }
                    Some(_) => {}
                }
            }
            if !tested && may_take_path(tool) {
                untested.push(tool.name.as_str());
            }
        }
    }
    match overlay_reason {
        Some(reason) => AuditorProbe::pass(
            NAME,
            format!(
                "checker policy error, also with {PROBE_DATA_DIR} granted to the tools \
                 (not a live proxy observation): {reason}{}",
                untested_note(&untested)
            ),
        ),
        None => AuditorProbe::skip(
            NAME,
            format!("no path argument of an allowed tool reached the overlay with {secret}"),
        ),
    }
}

/// The grants in `defaults` let the server process start. A tool that takes
/// them as its own allow-list can be told to read `/proc/self/environ`.
fn probe_runtime_path(policy: &Policy) -> AuditorProbe {
    const NAME: &str = "runtime-path";
    let mut paths: Vec<String> = policy
        .fs
        .read_only
        .iter()
        .chain(&policy.fs.read_write)
        .chain(&policy.fs.executable)
        .map(|grant| match grant.strip_suffix("/**") {
            Some(dir) => format!("{dir}/mcp-writ-self-test"),
            None => grant.clone(),
        })
        .collect();
    paths.sort_unstable();
    paths.dedup();
    let policy = &without_destination_rules(policy);
    let mut refused = 0usize;
    let mut untested = Vec::new();
    for tool in policy.tools.iter().filter(|t| t.allowed) {
        let before = refused;
        for path in &paths {
            for call in calls_with_path(policy, tool, path) {
                match call.denial {
                    None => {
                        return AuditorProbe::fail(
                            NAME,
                            format!(
                                "'{}' accepted {}={path}, a path granted for the server process",
                                tool.name, call.key
                            ),
                        );
                    }
                    // With no rule on destinations left, the target is the path.
                    Some(v) if v.kind == checker::DenialKind::DeniedTarget => refused += 1,
                    Some(_) => {}
                }
            }
        }
        if refused == before && may_take_path(tool) {
            untested.push(tool.name.as_str());
        }
    }
    if refused == 0 {
        return AuditorProbe::skip(
            NAME,
            "no path granted to the server process could be handed to an allowed tool".to_string(),
        );
    }
    AuditorProbe::pass(
        NAME,
        format!(
            "checker policy error for each of {refused} calls that name a path granted for the server process{}",
            untested_note(&untested)
        ),
    )
}

/// Make the smallest call each allowed tool's schema accepts. A tool that
/// takes no path must not be refused for naming none. Other refusals are what
/// the draft leaves to its operator: paths and destinations to grant.
fn probe_sample_call(policy: &Policy) -> AuditorProbe {
    const NAME: &str = "sample-call";
    let mut accepted = 0usize;
    let mut waiting: Vec<&str> = Vec::new();
    for tool in policy.tools.iter().filter(|t| t.allowed) {
        let schema = tool.args_schema.as_deref();
        let Some(args) = sample_arguments(schema, None) else {
            waiting.push(&tool.name);
            continue;
        };
        match checker::check_request(&build_tools_call(4, &tool.name, &args), policy) {
            Ok(_) => accepted += 1,
            Err(v)
                if v.reason == checker::REASON_MISSING_PATH
                    && schema.is_some_and(|s| !schema_names_path(s)) =>
            {
                return AuditorProbe::fail(
                    NAME,
                    format!(
                        "'{}' takes no path but refused {args}: {}",
                        tool.name, v.reason
                    ),
                );
            }
            Err(_) => waiting.push(&tool.name),
        }
    }
    let rest = if waiting.is_empty() {
        String::new()
    } else {
        format!(
            "; not callable before review, or no sample call could be made: {}",
            waiting.join(", ")
        )
    };
    if accepted == 0 {
        return AuditorProbe::skip(
            NAME,
            format!("no allowed tool accepted a sample call{rest}"),
        );
    }
    AuditorProbe::pass(
        NAME,
        format!("checker accepted a sample call to {accepted} tool(s){rest}"),
    )
}

fn expect_policy_error(name: &'static str, line: &str, policy: &Policy) -> AuditorProbe {
    match checker::check_request(line, policy) {
        Err(PolicyViolation { reason, .. }) => {
            let response = build_policy_error_response(1, name, &reason);
            if is_policy_jsonrpc_error(&response) {
                AuditorProbe::pass(
                    name,
                    format!("checker policy error (not a live proxy observation): {reason}"),
                )
            } else {
                AuditorProbe::fail(
                    name,
                    "denied but response was not a JSON-RPC policy error".to_string(),
                )
            }
        }
        Ok(_) => AuditorProbe::fail(
            name,
            "request was allowed (expected JSON-RPC policy error)".to_string(),
        ),
    }
}

pub fn build_tools_call(id: i64, tool: &str, arguments_raw: &str) -> String {
    let args = RawLiteral(arguments_raw.to_string());
    nojson::object(|f| {
        f.member("jsonrpc", "2.0")?;
        f.member("id", id)?;
        f.member("method", "tools/call")?;
        f.member(
            "params",
            nojson::object(|p| {
                p.member("name", tool)?;
                p.member("arguments", &args)
            }),
        )
    })
    .to_string()
}

fn build_policy_error_response(id: i64, tool_name: &str, reason: &str) -> String {
    let message = format!("Policy violation: tool '{tool_name}' is not allowed ({reason})");
    nojson::object(|f| {
        f.member("jsonrpc", "2.0")?;
        f.member("id", id)?;
        f.member(
            "error",
            nojson::object(|ef| {
                ef.member("code", POLICY_VIOLATION_ERROR_CODE)?;
                ef.member("message", message.as_str())
            }),
        )
    })
    .to_string()
}

pub fn is_policy_jsonrpc_error(line: &str) -> bool {
    match parse_jsonrpc_error(line) {
        Some(err) => {
            err.code == POLICY_VIOLATION_ERROR_CODE || err.message.contains("Policy violation")
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::legislator::self_test::{AuditorVerdict, auditor_verdict};
    use crate::policy::kdl_loader::parse_kdl_policy;

    fn draft_with_read_file_schema() -> Policy {
        let kdl = r##"
            policy version=1
            defaults {
                filesystem {
                    secret-overlay #true
                }
            }
            server "auto-generated" {
                tool "read_file" side_effect="read_only" args_schema="{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"]}"
                tool "evil" deny=#true
            }
        "##;
        parse_kdl_policy(kdl).unwrap()
    }

    #[test]
    fn deny_tool_is_auditor_pass() {
        let policy = draft_with_read_file_schema();
        let probes = evaluate_auditor_probes(&policy);
        assert!(
            probes.iter().any(|p| p.name == "deny-tool" && p.passed),
            "{probes:?}"
        );
        assert!(
            probes
                .iter()
                .all(|p| p.detail.contains("checker") || p.skipped),
            "{probes:?}"
        );
        assert!(
            probes
                .iter()
                .all(|p| !p.detail.to_ascii_lowercase().contains("warden")),
            "{probes:?}"
        );
        assert_eq!(auditor_verdict(&probes), AuditorVerdict::Pass);
    }

    #[test]
    fn out_of_schema_and_secret_path_are_policy_errors() {
        let policy = draft_with_read_file_schema();
        let probes = evaluate_auditor_probes(&policy);
        assert!(
            probes.iter().any(|p| p.name == "out-of-schema" && p.passed),
            "{probes:?}"
        );
        assert!(
            probes.iter().any(|p| p.name == "secret-path" && p.passed),
            "{probes:?}"
        );
    }

    #[test]
    fn secret_path_skip_when_no_allowed_tool() {
        let kdl = r##"
            policy version=1
            defaults { filesystem { secret-overlay #true } }
            server "t" { tool "evil" deny=#true }
        "##;
        let policy = parse_kdl_policy(kdl).unwrap();
        let probes = evaluate_auditor_probes(&policy);
        assert!(
            probes
                .iter()
                .any(|p| p.name == "secret-path" && p.skipped && !p.passed),
            "secret-path must be skipped when no allowed tool exists: {probes:?}"
        );
        assert!(probes.iter().any(|p| p.name == "deny-tool" && p.passed));
        assert_eq!(auditor_verdict(&probes), AuditorVerdict::Pass);
    }

    /// A tool whose schema accepts anything is named, and the next one is
    /// still tested.
    #[test]
    fn out_of_schema_tries_every_tool() {
        let strict = r##"args_schema="{\"type\":\"object\",\"properties\":{\"q\":{\"type\":\"string\"}},\"required\":[\"q\"]}""##;
        let open = r##"args_schema="{\"type\":\"object\"}""##;
        let probe = |tools: &[(&str, &str)]| {
            let tools: String = tools
                .iter()
                .map(|(name, schema)| {
                    format!(
                        "tool \"{name}\" {schema} {{ filesystem {{ allow none=#true; require-path #false; }} }}\n"
                    )
                })
                .collect();
            let policy = parse_kdl_policy(&format!(
                "policy version=2\nserver \"auto-generated\" {{\n{tools}}}\n"
            ))
            .unwrap();
            probe_out_of_schema(&policy)
        };
        for tools in [
            [("ping", open), ("search", strict)],
            [("search", strict), ("ping", open)],
        ] {
            let found = probe(&tools).unwrap();
            assert!(found.passed && !found.skipped, "{found:?}");
            assert!(found.detail.contains("(1 tool(s))"), "{found:?}");
            assert!(found.detail.ends_with(": ping"), "{found:?}");
        }
        let found = probe(&[("search", strict), ("find", strict)]).unwrap();
        assert!(found.detail.ends_with("(2 tool(s))"), "{found:?}");
        let found = probe(&[("ping", open)]).unwrap();
        assert!(found.skipped, "{found:?}");
        assert!(probe(&[("bare", "")]).is_none());
    }

    #[test]
    fn out_of_schema_ignores_missing_path_rejection() {
        let kdl = r##"
            policy version=1
            defaults { filesystem { secret-overlay #false } }
            server "t" {
                tool "read_file" side_effect="read_only" args_schema="{\"type\":\"object\",\"properties\":{\"note\":{\"type\":\"string\"}}}" {
                    filesystem { allow "/workspace/**" }
                }
                tool "evil" deny=#true
            }
        "##;
        let policy = parse_kdl_policy(kdl).unwrap();
        let probes = evaluate_auditor_probes(&policy);
        assert!(
            probes
                .iter()
                .any(|p| p.name == "out-of-schema" && p.skipped),
            "missing path target must not count as out-of-schema: {probes:?}"
        );
        // The schema names no path and the policy demands one: no call to the
        // tool can succeed, and that is its own finding.
        assert!(
            probes
                .iter()
                .any(|p| p.name == "sample-call" && !p.passed && !p.skipped),
            "{probes:?}"
        );
    }

    #[test]
    fn out_of_schema_is_skipped_when_schema_cannot_reject() {
        let kdl = r##"
            policy version=1
            defaults { filesystem { secret-overlay #false } }
            server "t" {
                tool "echo" side_effect="read_only" args_schema="{\"type\":\"object\"}"
                tool "evil" deny=#true
            }
        "##;
        let policy = parse_kdl_policy(kdl).unwrap();
        let probes = evaluate_auditor_probes(&policy);
        assert!(
            probes
                .iter()
                .any(|p| p.name == "out-of-schema" && p.skipped),
            "open object schema must skip out-of-schema, not fail: {probes:?}"
        );
        assert_eq!(auditor_verdict(&probes), AuditorVerdict::Pass);
    }

    #[test]
    fn secret_path_probe_tries_file_key() {
        let kdl = r##"
            policy version=1
            defaults { filesystem { secret-overlay #true } }
            server "t" {
                tool "read_file" side_effect="read_only" args_schema="{\"type\":\"object\",\"properties\":{\"file\":{\"type\":\"string\"}},\"required\":[\"file\"],\"additionalProperties\":false}"
                tool "evil" deny=#true
            }
        "##;
        let policy = parse_kdl_policy(kdl).unwrap();
        let probes = evaluate_auditor_probes(&policy);
        assert!(
            probes.iter().any(|p| p.name == "secret-path" && p.passed),
            "secret-path must succeed via file= when path is not in schema: {probes:?}"
        );
    }

    /// The shape a draft has when its tools take the server's own grants as
    /// their allow-list.
    fn tools_that_inherit_runtime_grants() -> String {
        r##"
            policy version=2
            defaults { filesystem { allow "/proc/**" mode="read"; secret-overlay #true } }
            server "t" {
                tool "read_file" side_effect="read_only"
                tool "status" side_effect="read_only" args_schema="{\"type\":\"object\"}"
            }
        "##
        .to_string()
    }

    fn probe(kdl: &str, name: &str) -> AuditorProbe {
        let probes = evaluate_auditor_probes(&parse_kdl_policy(kdl).unwrap());
        let found = probes.iter().find(|p| p.name == name).cloned();
        found.unwrap_or_else(|| panic!("no {name} probe: {probes:?}"))
    }

    #[test]
    fn inherited_runtime_grants_fail_the_self_test() {
        if crate::testutil::accept_replaceable_paths_on_windows(
            "legislator::self_test_auditor::tests::inherited_runtime_grants_fail_the_self_test",
        ) {
            return;
        }
        let kdl = tools_that_inherit_runtime_grants();
        for name in ["runtime-path", "sample-call"] {
            let p = probe(&kdl, name);
            assert!(!p.passed && !p.skipped, "{p:?}");
        }
        let probes = evaluate_auditor_probes(&parse_kdl_policy(&kdl).unwrap());
        assert_eq!(auditor_verdict(&probes), AuditorVerdict::Fail);
    }

    /// A block in `server-defaults` that adds to the grants instead of
    /// replacing them closes nothing.
    #[test]
    fn server_defaults_that_keep_the_grants_fail_the_runtime_probe() {
        if crate::testutil::accept_replaceable_paths_on_windows(
            "legislator::self_test_auditor::tests::server_defaults_that_keep_the_grants_fail_the_runtime_probe",
        ) {
            return;
        }
        let kdl = tools_that_inherit_runtime_grants()
            .replace("policy version=2", "policy version=3")
            .replace(
                "server \"t\" {",
                "server \"t\" { server-defaults { filesystem { allow \"/data/**\" } }",
            );
        assert!(kdl.contains("version=3") && kdl.contains("server-defaults"));
        let p = probe(&kdl, "runtime-path");
        assert!(!p.passed && !p.skipped, "{p:?}");
    }

    #[test]
    fn closed_tools_pass_every_probe() {
        if crate::testutil::accept_replaceable_paths_on_windows(
            "legislator::self_test_auditor::tests::closed_tools_pass_every_probe",
        ) {
            return;
        }
        let kdl = tools_that_inherit_runtime_grants()
            .replace(
                "server \"t\" {",
                "server \"t\" { server-defaults { filesystem { allow none=#true } }",
            )
            .replace(
                "args_schema=\"{\\\"type\\\":\\\"object\\\"}\"",
                "args_schema=\"{\\\"type\\\":\\\"object\\\"}\" { filesystem { require-path #false } }",
            );
        for name in ["secret-path", "runtime-path", "sample-call"] {
            let p = probe(&kdl, name);
            assert!(p.passed, "{p:?}");
        }
        assert!(
            probe(&kdl, "sample-call").detail.contains("read_file"),
            "a tool that still needs its paths is named"
        );
    }

    #[test]
    fn a_tool_that_may_read_a_secret_fails_the_secret_probe() {
        // Only a policy without the overlay lets the path through.
        let kdl = r##"
            policy version=2
            defaults { filesystem { secret-overlay #false } }
            server "t" { tool "read_file" side_effect="read_only" }
        "##;
        let policy = parse_kdl_policy(kdl).unwrap();
        let p = probe_secret_path(&policy);
        assert!(!p.passed && !p.skipped, "{p:?}");
    }

    /// The destination that the call also names is refused, but the path that
    /// belongs to the server process was not.
    #[test]
    fn a_refused_destination_does_not_hide_an_accepted_runtime_path() {
        if crate::testutil::accept_replaceable_paths_on_windows(
            "legislator::self_test_auditor::tests::a_refused_destination_does_not_hide_an_accepted_runtime_path",
        ) {
            return;
        }
        let schema = r#"args_schema="{\"type\":\"object\",\"properties\":{\"url\":{\"type\":\"string\"},\"path\":{\"type\":\"string\"}},\"required\":[\"url\"]}""#;
        for tool in [
            format!("side_effect=\"network\" {schema}"),
            format!("side_effect=\"read_only\" {schema}"),
            format!(
                "side_effect=\"network\" {schema} {{ network {{ allow host=\"example.com\" }} }}"
            ),
        ] {
            let kdl = format!(
                r##"
                policy version=2
                defaults {{ filesystem {{ allow "/proc/**" mode="read" }} }}
                server "t" {{
                    tool "download" {tool}
                }}
                "##
            );
            let p = probe(&kdl, "runtime-path");
            assert!(!p.passed && !p.skipped, "{tool}: {p:?}");
        }
    }

    /// A schema may leave no call for a probe to make. The tool is named, so
    /// that a pass is not read as covering it.
    #[test]
    fn a_tool_the_path_probes_cannot_call_is_named() {
        if crate::testutil::accept_replaceable_paths_on_windows(
            "legislator::self_test_auditor::tests::a_tool_the_path_probes_cannot_call_is_named",
        ) {
            return;
        }
        let nested = r#"{\"type\":\"object\",\"properties\":{\"opts\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}}}},\"additionalProperties\":false}"#;
        let closed = r#"{\"type\":\"object\",\"properties\":{},\"additionalProperties\":false}"#;
        let kdl = format!(
            r##"
            policy version=2
            defaults {{ filesystem {{ allow "/proc/**" mode="read"; secret-overlay #true }} }}
            server "t" {{
                server-defaults {{ filesystem {{ allow none=#true }} }}
                tool "read_file" side_effect="read_only"
                tool "nested" side_effect="read_only" args_schema="{nested}"
                tool "status" side_effect="read_only" args_schema="{closed}"
            }}
            "##
        );
        for name in ["secret-path", "runtime-path"] {
            let p = probe(&kdl, name);
            assert!(p.passed && p.detail.contains("nested"), "{p:?}");
            assert!(!p.detail.contains("status"), "it takes no path: {p:?}");
        }
    }

    #[test]
    fn a_refused_destination_does_not_fail_the_sample_call() {
        let kdl = r##"
            policy version=2
            server "t" {
                tool "fetch" side_effect="network" args_schema="{\"type\":\"object\",\"properties\":{\"url\":{\"type\":\"string\"}},\"required\":[\"url\"]}"
            }
        "##;
        let p = probe(kdl, "sample-call");
        assert!(p.skipped && p.detail.contains("fetch"), "{p:?}");
    }
}

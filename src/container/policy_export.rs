use std::fmt;
use std::path::Path;

use crate::execution::ExecutionTarget;
use crate::policy::Policy;

/// Failure of the load/bind stages of the self-contained policy export.
///
/// Produced only by [`load_and_bind_policy`]; the later inline/emit stages
/// report [`PolicyExportError`], which this converts into.
#[derive(Debug)]
pub enum PolicyBindError {
    /// `load_policy` failed.
    Load(String),
    /// `bind_to_server` failed.
    Bind(String),
}

impl fmt::Display for PolicyBindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Load(m) => write!(f, "failed to load policy: {m}"),
            Self::Bind(m) => write!(f, "failed to bind policy to server: {m}"),
        }
    }
}

impl std::error::Error for PolicyBindError {}

impl From<PolicyBindError> for PolicyExportError {
    fn from(e: PolicyBindError) -> Self {
        match e {
            PolicyBindError::Load(m) => Self::Load(m),
            PolicyBindError::Bind(m) => Self::Bind(m),
        }
    }
}

/// Failure of one stage of the self-contained policy export.
///
/// Carries the inner error message; callers attach their own context
/// prefix when converting to their error type.
#[derive(Debug)]
pub enum PolicyExportError {
    /// `load_policy` failed.
    Load(String),
    /// `bind_to_server` failed.
    Bind(String),
    /// `inlined_schemas` failed.
    Inline(String),
    /// The emitted self-contained KDL failed its round-trip check
    /// (re-parse, target re-validation, or semantic equivalence).
    Emit(String),
}

impl fmt::Display for PolicyExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Load(m) => write!(f, "failed to load policy: {m}"),
            Self::Bind(m) => write!(f, "failed to bind policy to server: {m}"),
            Self::Inline(m) => write!(f, "failed to inline schema: {m}"),
            Self::Emit(m) => write!(f, "self-contained policy export failed: {m}"),
        }
    }
}

impl std::error::Error for PolicyExportError {}

/// Load a policy file and bind it to a single server identity.
///
/// The file is read and canonicalized on the host — a missing or
/// unreadable policy stays a host-side `Load` error — while validation
/// accepts rules the `target` workload OS can represent, so a Windows host
/// can validate a policy for a Linux container guest.
///
/// Binding selects the exact server ruleset before authority is proven:
/// the operator-approved effective digest is meaningful only for that
/// bound contract. The authority gate then runs on the host before any
/// self-contained export exists: the guest-side runner exempts the
/// host-mounted contract path from its own ancestry check, so the
/// *host-side* spelling and every file the load reached (root document,
/// `extends`/`include`, `@file` schemas) must prove operator provenance
/// here or the export mints authority from a swapped tree.
/// Does not inline schemas: callers that need to inspect the bound
/// policy (e.g. docker-manifest-hash checks) run this before inlining.
pub fn load_and_bind_policy(
    policy_path: &Path,
    server: Option<&str>,
    target: &ExecutionTarget,
) -> Result<Policy, PolicyBindError> {
    let effective_policy = crate::policy::loader::load_policy_for_target(policy_path, target)
        .map_err(|e| PolicyBindError::Load(e.to_string()))?;
    let bound = effective_policy
        .bind_to_server(server)
        .map_err(|e| PolicyBindError::Bind(e.to_string()))?;
    crate::policy::isolation::launch::check_launch(&bound, target)
        .map_err(|e| PolicyBindError::Load(e.to_string()))?;
    crate::policy::authority::require_host_side_policy_authority(&bound)
        .map_err(|e| PolicyBindError::Load(e.to_string()))?;
    Ok(bound)
}

/// Inline `@file` args_schema references relative to `base_dir` and
/// serialize the result to a self-contained KDL string.
///
/// `@file` reads are host-side lookups against `base_dir`. The emitted
/// KDL is verified to round-trip — re-parse, re-validate for `target`'s
/// workload OS, and semantic equality with the inlined policy — so a
/// control node can never be dropped silently on export.
pub fn inline_policy_to_kdl(
    bound: &Policy,
    base_dir: &Path,
    target: &ExecutionTarget,
) -> Result<String, PolicyExportError> {
    let inlined = bound
        .inlined_schemas(base_dir)
        .map_err(PolicyExportError::Inline)?;
    inlined
        .to_kdl_verified(target)
        .map_err(|e| PolicyExportError::Emit(e.to_string()))
}

/// Export a policy as a self-contained KDL string:
/// `load_policy_for_target` → `bind_to_server` → `inlined_schemas` → `to_kdl`.
///
/// The result contains no `extends` and no `@schema.json` references.
pub fn export_self_contained_kdl(
    policy_path: &Path,
    server: Option<&str>,
    target: &ExecutionTarget,
) -> Result<String, PolicyExportError> {
    let bound = load_and_bind_policy(policy_path, server, target)?;
    let base_dir = policy_path.parent().unwrap_or_else(|| Path::new("."));
    inline_policy_to_kdl(&bound, base_dir, target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::TargetOs;

    fn linux_target() -> ExecutionTarget {
        ExecutionTarget::linux_container(None, None)
    }

    fn target_with_os(os: TargetOs) -> ExecutionTarget {
        ExecutionTarget {
            workload_os: os,
            ..ExecutionTarget::native()
        }
    }

    fn windows_target() -> ExecutionTarget {
        target_with_os(TargetOs::Windows)
    }

    fn write_policy(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        path
    }

    /// `export_self_contained_kdl`/`load_and_bind_policy` refuse a
    /// replaceable policy source — fixtures must satisfy the source-
    /// trust gate, so tests live under `restricted_tempdir` and skip
    /// when the host offers no write-restricted root.
    fn fixture_dir() -> Option<tempfile::TempDir> {
        crate::testutil::restricted_tempdir()
    }

    /// Copy a checked-in policy fixture into the restricted dir — the
    /// repo checkout itself is not write-restricted on dev hosts, so
    /// the same bytes are exported from a gate-satisfying location.
    fn stage_repo_policy(dir: &Path, rel: &str, name: &str) -> std::path::PathBuf {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
        let body =
            std::fs::read_to_string(&src).unwrap_or_else(|e| panic!("read {}: {e}", src.display()));
        write_policy(dir, name, &body)
    }

    /// Pin the exact effective policy the export test is about to load.
    /// Export tests intentionally use operator-controlled digest approval:
    /// their temp fixtures are user-owned, so filesystem provenance would
    /// correctly refuse them on both Unix and Windows.
    fn approve_policy_for_target(path: &Path, target: &ExecutionTarget) {
        let policy = crate::policy::loader::load_policy_for_target(path, target)
            .unwrap()
            .bind_to_server(None)
            .unwrap();
        let digest = crate::policy::authority::document_hash_for_approval(&policy).unwrap();
        // Safety: every caller runs in an isolated test process, so no
        // sibling test can observe this process-environment mutation.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            std::env::set_var(crate::policy::authority::POLICY_APPROVAL_SHA256_ENV, digest);
        }
    }

    /// A user-owned fixture is exactly the cross-session planting shape the
    /// host-side export must not mint into guest authority without an
    /// independent provenance root. Under root the negative shape cannot
    /// exist: every fixture the test creates is root-owned in a
    /// root-controlled chain, which *is* the legitimate provenance shape
    /// for a host-side component — so the refusal premise is exercised
    /// only by non-root runs.
    #[test]
    fn user_owned_policy_without_provenance_is_refused_before_export() {
        if crate::testutil::run_in_isolated_test_process(
            "container::policy_export::tests::user_owned_policy_without_provenance_is_refused_before_export",
        ) {
            return;
        }
        if crate::fspriv::running_as_root() {
            crate::testutil::skip_unless_required(
                "root-created fixtures are operator-controlled, so the planting shape cannot exist",
            );
            return;
        }
        let Some(dir) = fixture_dir() else {
            crate::testutil::skip_unless_required("no write-restricted root for policy fixture");
            return;
        };
        let path = write_policy(dir.path(), "policy.kdl", "policy version=1\n");
        let err = export_self_contained_kdl(&path, None, &linux_target())
            .expect_err("same-user policy bytes must not become guest authority by default");
        assert!(
            err.to_string().contains("cannot prove operator provenance"),
            "{err}"
        );
    }

    /// The same user-owned bytes are legitimate when the operator pins the
    /// reviewed effective digest; a different digest must fail closed rather
    /// than fall back to filesystem provenance.
    #[test]
    fn export_honors_and_enforces_the_operator_approval_digest() {
        if crate::testutil::run_in_isolated_test_process(
            "container::policy_export::tests::export_honors_and_enforces_the_operator_approval_digest",
        ) {
            return;
        }
        let Some(dir) = fixture_dir() else {
            crate::testutil::skip_unless_required("no write-restricted root for policy fixture");
            return;
        };
        let path = write_policy(dir.path(), "policy.kdl", "policy version=1\n");
        approve_policy_for_target(&path, &linux_target());
        export_self_contained_kdl(&path, None, &linux_target())
            .expect("an exact operator-approved digest must authorize the export");

        // Safety: same isolated test process.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            std::env::set_var(
                crate::policy::authority::POLICY_APPROVAL_SHA256_ENV,
                format!("sha256:{}", "0".repeat(64)),
            );
        }
        let err = export_self_contained_kdl(&path, None, &linux_target())
            .expect_err("a mismatched approval digest must refuse the export");
        assert!(err.to_string().contains("does not match"), "{err}");
    }

    /// A per-destination allowlist (`allow host=...` while `deny_all_others`
    /// holds) is representable on a Linux guest — accepted even when the
    /// host OS doing the export is Windows. This is the core cross-target
    /// case: the guest contract, not `cfg!(windows)`, decides acceptance.
    #[test]
    fn linux_guest_accepts_per_destination_allowlist_on_any_host() {
        if crate::testutil::run_in_isolated_test_process(
            "container::policy_export::tests::linux_guest_accepts_per_destination_allowlist_on_any_host",
        ) {
            return;
        }
        let Some(dir) = fixture_dir() else {
            crate::testutil::skip_unless_required("no write-restricted root for policy fixture");
            return;
        };
        let path = write_policy(
            dir.path(),
            "policy.kdl",
            r#"policy version=1
defaults {
    network {
        allow host="api.example.com"
    }
}
server "test" {
    tool "t"
}
"#,
        );
        approve_policy_for_target(&path, &linux_target());
        export_self_contained_kdl(&path, None, &linux_target())
            .expect("per-destination allowlist must be accepted for a Linux guest");
    }

    /// The same policy must be rejected when the declared workload OS is
    /// Windows — the per-destination allowlist is not representable there.
    #[test]
    fn windows_target_rejects_per_destination_allowlist() {
        let Some(dir) = fixture_dir() else {
            crate::testutil::skip_unless_required("no write-restricted root for policy fixture");
            return;
        };
        let path = write_policy(
            dir.path(),
            "policy.kdl",
            r#"policy version=1
defaults {
    network {
        allow host="api.example.com"
    }
}
server "test" {
    tool "t"
}
"#,
        );
        let err = export_self_contained_kdl(&path, None, &windows_target())
            .expect_err("per-destination allowlist must be rejected for a Windows target");
        assert!(
            matches!(err, PolicyExportError::Load(_)),
            "expected Load error, got: {err}"
        );
    }

    /// A missing policy file is a host-side `Load` error regardless of
    /// the declared target — file existence is checked on the host.
    #[test]
    fn missing_policy_file_is_host_side_load_error_for_any_target() {
        let missing = Path::new("/nonexistent/policy.kdl");
        for target in [linux_target(), windows_target()] {
            let err = export_self_contained_kdl(missing, None, &target)
                .expect_err("missing file must fail");
            assert!(
                matches!(err, PolicyExportError::Load(_)),
                "expected Load error for target '{}', got: {err}",
                target.workload_os.name()
            );
        }
    }

    /// A missing `@schema.json` is a host-side error regardless of the
    /// declared target — `@file` references are resolved against the host
    /// filesystem while loading (the parser knows the policy's directory),
    /// so the failure surfaces as `Load`, never as a target-side
    /// representability error.
    #[test]
    fn missing_inline_schema_is_host_side_error_for_any_target() {
        let Some(dir) = fixture_dir() else {
            crate::testutil::skip_unless_required("no write-restricted root for policy fixture");
            return;
        };
        let path = write_policy(
            dir.path(),
            "policy.kdl",
            r#"policy version=1
server "test" {
    tool "t" args_schema="@schema.json"
}
"#,
        );
        for target in [linux_target(), windows_target()] {
            let err = export_self_contained_kdl(&path, None, &target)
                .expect_err("missing schema must fail");
            assert!(
                matches!(err, PolicyExportError::Load(_)),
                "expected Load error for target '{}', got: {err}",
                target.workload_os.name()
            );
        }
    }

    /// A constraint that only exists after inheritance must still be
    /// validated against the target: the child declares no network rules,
    /// the parent's per-destination allowlist must reject for a Windows
    /// target and accept for a Linux guest.
    #[test]
    fn inherited_constraint_is_validated_against_the_target() {
        if crate::testutil::run_in_isolated_test_process(
            "container::policy_export::tests::inherited_constraint_is_validated_against_the_target",
        ) {
            return;
        }
        let Some(dir) = fixture_dir() else {
            crate::testutil::skip_unless_required("no write-restricted root for policy fixture");
            return;
        };
        write_policy(
            dir.path(),
            "parent.kdl",
            r#"policy version=1
defaults {
    network {
        allow host="api.example.com"
    }
}
server "test" {
    tool "parent_tool"
}
"#,
        );
        let child = write_policy(
            dir.path(),
            "child.kdl",
            r#"policy version=1
extends "parent.kdl"
server "test" {
    tool "child_tool"
}
"#,
        );

        approve_policy_for_target(&child, &linux_target());
        export_self_contained_kdl(&child, None, &linux_target())
            .expect("inherited allowlist must be accepted for a Linux guest");
        let err = export_self_contained_kdl(&child, None, &windows_target())
            .expect_err("inherited allowlist must be rejected for a Windows target");
        assert!(
            matches!(err, PolicyExportError::Load(_)),
            "expected Load error, got: {err}"
        );
    }

    /// An explicit empty tool allow-list (`allow none=#true`) narrows the
    /// tool to *no* filesystem access despite the `/base` default — dropping
    /// it on export would silently re-widen the tool. The round-trip guard
    /// must keep it.
    #[test]
    fn explicit_empty_tool_filesystem_block_is_preserved_on_export() {
        if crate::testutil::run_in_isolated_test_process(
            "container::policy_export::tests::explicit_empty_tool_filesystem_block_is_preserved_on_export",
        ) {
            return;
        }
        let Some(dir) = fixture_dir() else {
            crate::testutil::skip_unless_required("no write-restricted root for policy fixture");
            return;
        };
        let path = write_policy(
            dir.path(),
            "policy.kdl",
            r#"policy version=1
defaults {
    filesystem {
        allow "/base" mode="read"
    }
}
server "test" {
    tool "t" {
        filesystem {
            allow none=#true
        }
    }
}
"#,
        );
        approve_policy_for_target(&path, &linux_target());
        let kdl = export_self_contained_kdl(&path, None, &linux_target()).unwrap();
        assert!(
            kdl.contains("none=#true"),
            "exported KDL lost the explicit empty allow-list:\n{kdl}"
        );
        let reparsed = crate::policy::kdl_loader::parse_kdl_policy(&kdl).unwrap();
        let tool = reparsed.tools.iter().find(|t| t.name == "t").unwrap();
        let fs = tool.fs.as_ref().expect("tool must keep a filesystem block");
        assert!(
            fs.allow_specified && fs.allowed_paths.is_empty(),
            "explicit-empty filesystem block did not round-trip: {fs:?}"
        );
    }

    /// Regression: a tool that merely inherits the default deny-all network
    /// must not gain an explicit `network` block on export — re-parsing it
    /// would mark the tool `network_explicit`, which `side_effect="read_only"`
    /// rejects. The repo's container fixture is the canonical shape.
    #[test]
    fn fixture_with_read_only_tools_exports_for_linux_guest() {
        if crate::testutil::run_in_isolated_test_process(
            "container::policy_export::tests::fixture_with_read_only_tools_exports_for_linux_guest",
        ) {
            return;
        }
        let Some(dir) = fixture_dir() else {
            crate::testutil::skip_unless_required("no write-restricted root for policy fixture");
            return;
        };
        let path = stage_repo_policy(
            dir.path(),
            "tests/fixtures/test_container_policy.kdl",
            "test_container_policy.kdl",
        );
        approve_policy_for_target(&path, &linux_target());
        let kdl = export_self_contained_kdl(&path, None, &linux_target())
            .expect("fixture policy must export for a Linux guest");
        // No tool needs a network block (the defaults posture re-parses to
        // the same deny-all state without one).
        assert!(
            !kdl.contains("network"),
            "export introduced a network block for an inheriting tool:\n{kdl}"
        );
        let reparsed = crate::policy::kdl_loader::parse_kdl_policy(&kdl).unwrap();
        for tool in &reparsed.tools {
            assert!(
                !tool.network_explicit,
                "tool '{}' gained an explicit network block on export",
                tool.name
            );
        }
    }

    /// The shipped example uses the same shape (read_only tools under a
    /// deny-all default) and must export cleanly.
    #[test]
    fn example_policy_exports_for_linux_guest() {
        if crate::testutil::run_in_isolated_test_process(
            "container::policy_export::tests::example_policy_exports_for_linux_guest",
        ) {
            return;
        }
        let Some(dir) = fixture_dir() else {
            crate::testutil::skip_unless_required("no write-restricted root for policy fixture");
            return;
        };
        let path = stage_repo_policy(dir.path(), "policy.example.kdl", "policy.example.kdl");
        approve_policy_for_target(&path, &linux_target());
        export_self_contained_kdl(&path, None, &linux_target())
            .expect("policy.example.kdl must export for a Linux guest");
    }

    /// An explicitly open outbound posture (`allow host="*"`, i.e.
    /// `deny_all_others=false`) must round-trip: omitting the block would
    /// re-parse to the deny-all default and silently tighten the policy.
    #[test]
    fn open_outbound_posture_is_preserved_on_export() {
        if crate::testutil::run_in_isolated_test_process(
            "container::policy_export::tests::open_outbound_posture_is_preserved_on_export",
        ) {
            return;
        }
        let Some(dir) = fixture_dir() else {
            crate::testutil::skip_unless_required("no write-restricted root for policy fixture");
            return;
        };
        let path = write_policy(
            dir.path(),
            "policy.kdl",
            r#"policy version=1
defaults {
    network {
        allow host="*"
    }
}
server "test" {
    tool "t"
}
"#,
        );
        approve_policy_for_target(&path, &linux_target());
        let kdl = export_self_contained_kdl(&path, None, &linux_target())
            .expect("open outbound policy must export");
        assert!(kdl.contains("allow host=\"*\""), "got:\n{kdl}");
        let reparsed = crate::policy::kdl_loader::parse_kdl_policy(&kdl).unwrap();
        assert!(
            !reparsed.network.outbound.deny_all_others,
            "deny-all silently re-enabled on export"
        );
    }

    /// PR-26 — an explicit UDP grant must round-trip with its
    /// qualifiers: `proto="udp"`, the destination, and the port. The
    /// emitted KDL re-validates for the Linux guest target, and the
    /// re-parsed rule set carries the rule unchanged (the in-guest
    /// runner refuses it pre-spawn — export's job is faithful
    /// transport, not enforcement).
    #[test]
    fn udp_allow_rule_round_trips_proto_port_and_dest() {
        if crate::testutil::run_in_isolated_test_process(
            "container::policy_export::tests::udp_allow_rule_round_trips_proto_port_and_dest",
        ) {
            return;
        }
        let Some(dir) = fixture_dir() else {
            crate::testutil::skip_unless_required("no write-restricted root for policy fixture");
            return;
        };
        let path = write_policy(
            dir.path(),
            "policy.kdl",
            r#"policy version=1
defaults {
    network {
        allow host="203.0.113.10" proto="udp" port=5353
    }
}
server "test" {
    tool "t"
}
"#,
        );
        approve_policy_for_target(&path, &linux_target());
        let kdl = export_self_contained_kdl(&path, None, &linux_target())
            .expect("a UDP allow must export for a Linux guest");
        assert!(
            kdl.contains("proto=\"udp\"") && kdl.contains("port=5353"),
            "exported KDL lost the UDP qualifiers:\n{kdl}"
        );
        let reparsed = crate::policy::kdl_loader::parse_kdl_policy(&kdl).unwrap();
        let rules = reparsed.network.outbound.egress_rules();
        let rule = rules
            .iter()
            .find(|r| r.proto == crate::policy::EgressProto::Udp)
            .expect("UDP rule must survive reparse");
        assert!(rule.allow);
        assert_eq!(rule.port, Some(5353));
        assert!(
            matches!(&rule.dest, crate::policy::EgressDest::Host(h) if h == "203.0.113.10"),
            "UDP destination did not round-trip: {rule:?}"
        );
        assert!(
            reparsed.network.outbound.deny_all_others,
            "deny-all posture must stay beside the scoped UDP grant"
        );
    }

    /// A UDP grant that only exists through `extends` must still reach
    /// the exported document — inheritance collapses before emission,
    /// so the child's export carries the parent's rule verbatim.
    #[test]
    fn udp_allow_survives_inheritance_on_export() {
        if crate::testutil::run_in_isolated_test_process(
            "container::policy_export::tests::udp_allow_survives_inheritance_on_export",
        ) {
            return;
        }
        let Some(dir) = fixture_dir() else {
            crate::testutil::skip_unless_required("no write-restricted root for policy fixture");
            return;
        };
        write_policy(
            dir.path(),
            "parent.kdl",
            r#"policy version=1
defaults {
    network {
        allow host="ntp.example.com" proto="udp" port=123
        allow host="api.example.com" port=443
    }
}
server "test" {
    tool "parent_tool"
}
"#,
        );
        let child = write_policy(
            dir.path(),
            "child.kdl",
            r#"policy version=1
extends "parent.kdl"
server "test" {
    tool "child_tool"
}
"#,
        );
        approve_policy_for_target(&child, &linux_target());
        let kdl = export_self_contained_kdl(&child, None, &linux_target())
            .expect("inherited UDP allow must export");
        let reparsed = crate::policy::kdl_loader::parse_kdl_policy(&kdl).unwrap();
        let rules = reparsed.network.outbound.egress_rules();
        let udp = rules
            .iter()
            .find(|r| r.proto == crate::policy::EgressProto::Udp)
            .expect("inherited UDP rule must survive export");
        assert_eq!(udp.port, Some(123));
        assert!(
            matches!(&udp.dest, crate::policy::EgressDest::Host(h) if h == "ntp.example.com"),
            "{udp:?}"
        );
        // …and the inherited TCP rule must NOT gain UDP coverage.
        let tcp = rules
            .iter()
            .find(
                |r| matches!(&r.dest, crate::policy::EgressDest::Host(h) if h == "api.example.com"),
            )
            .expect("inherited TCP rule must survive export");
        assert_eq!(tcp.proto, crate::policy::EgressProto::Tcp, "{tcp:?}");
        assert_eq!(tcp.port, Some(443));
    }

    /// A legacy TCP-only allow must not widen on export: re-parsing
    /// must yield `proto="tcp"`, never `udp`/`any` coverage.
    #[test]
    fn tcp_allow_does_not_gain_udp_on_export() {
        if crate::testutil::run_in_isolated_test_process(
            "container::policy_export::tests::tcp_allow_does_not_gain_udp_on_export",
        ) {
            return;
        }
        let Some(dir) = fixture_dir() else {
            crate::testutil::skip_unless_required("no write-restricted root for policy fixture");
            return;
        };
        let path = write_policy(
            dir.path(),
            "policy.kdl",
            r#"policy version=1
defaults {
    network {
        allow host="api.example.com" port=443
    }
}
server "test" {
    tool "t"
}
"#,
        );
        approve_policy_for_target(&path, &linux_target());
        let kdl = export_self_contained_kdl(&path, None, &linux_target()).unwrap();
        assert!(!kdl.contains("proto=\"udp\""), "got:\n{kdl}");
        let reparsed = crate::policy::kdl_loader::parse_kdl_policy(&kdl).unwrap();
        for r in reparsed.network.outbound.egress_rules() {
            assert!(
                !r.proto.covers(crate::policy::EgressProto::Udp),
                "TCP-only allow gained UDP coverage on export: {r:?}"
            );
        }
    }
}

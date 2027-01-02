//! PR-14 e2e: `check` drift re-verification (clean / drifted / invalid /
//! error exit codes, per-pin outcomes, `-- <command>` launch binding,
//! REVIEW markers in-band) and the `MCP_WRIT_REVIEW_MODE` load-time
//! gate (`warn` default, `refuse` strict opt-in).

// The repo-wide test helpers live in tests/common/mod.rs.
mod common;

use std::path::{Path, PathBuf};
use std::process::Stdio;

use tempfile::TempDir;
use tokio::process::Command;
use tokio::time::{Duration, timeout};

const TIMEOUT_SECS: u64 = 30;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_mcp-writ")
}

/// A small executable outside the modeled interpreter grammars. The check
/// binary itself satisfies that rule, but debug builds can be hundreds of
/// MiB; hashing one twice per test through a WSL 9p mount makes this suite
/// timeout-flaky. `env` is a native executable on Unix and is not an
/// interpreter family the workload scanner models. Windows keeps the check
/// binary: there is no universal env(1), and the target is ordinarily on a
/// native filesystem there.
fn unmodeled_launch_exe() -> PathBuf {
    if cfg!(windows) {
        return PathBuf::from(bin());
    }
    for candidate in ["/usr/bin/env", "/bin/env"] {
        let path = Path::new(candidate);
        if path.is_file() {
            return path.to_path_buf();
        }
    }
    PathBuf::from(bin())
}

fn sha256_of(path: &Path) -> String {
    mcp_writ::verifier::hash::hash_file(path).expect("hash fixture file")
}

/// Minimal loadable policy: the shared sandboxed skeleton plus `server_kdl`.
fn write_policy(dir: &TempDir, server_kdl: &str) -> PathBuf {
    let path = dir.path().join("policy.kdl");
    std::fs::write(&path, common::sandboxed_policy("", server_kdl)).expect("write policy");
    path
}

/// `server "<name>"` block carrying one `kind` pin for `target`.
/// `policy_path_str` spells the target the way KDL text needs it —
/// forward slashes, no `\\?\` prefix (a Windows `display()` spelling
/// would embed `\` escapes the parser rejects).
fn server_with_pin(name: &str, kind: &str, digest: &str, target: &Path) -> String {
    format!(
        "server \"{name}\" {{\n    tool \"probe\"\n    {kind} \"{digest}\" target=\"{}\"\n}}\n",
        common::policy_path_str(target)
    )
}

async fn run_check(args: &[String]) -> std::process::Output {
    run_check_env(args, &[]).await
}

/// `run_check` with extra environment overrides.
async fn run_check_env(args: &[String], env: &[(&str, &str)]) -> std::process::Output {
    let mut cmd = Command::new(bin());
    cmd.arg("check")
        .args(args)
        .env_remove("MCP_WRIT_REVIEW_MODE")
        .env_remove("MCP_WRIT_ENV")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    timeout(Duration::from_secs(TIMEOUT_SECS), cmd.output())
        .await
        .expect("check timed out")
        .expect("run mcp-writ check")
}

fn check_json(stdout: &[u8]) -> nojson::RawJson<'static> {
    let s = String::from_utf8(stdout.to_vec()).expect("utf8 stdout");
    let trimmed = s.trim();
    nojson::RawJson::parse(Box::leak(trimmed.to_string().into_boxed_str()))
        .expect("stdout must be the check JSON result")
}

fn member<'j>(v: nojson::RawJsonValue<'j, 'j>, key: &str) -> nojson::RawJsonValue<'j, 'j> {
    v.to_member(key)
        .unwrap_or_else(|_| panic!("member '{key}' must exist"))
        .required()
        .unwrap_or_else(|_| panic!("member '{key}' must exist"))
}

fn status_of(json: &nojson::RawJson) -> String {
    member(json.value(), "status")
        .as_string_str()
        .unwrap()
        .to_string()
}

fn reason_code_of(json: &nojson::RawJson) -> Option<String> {
    json.value()
        .to_member("reason")
        .ok()
        .and_then(|m| m.optional())
        .and_then(|r| {
            r.to_member("code")
                .ok()
                .and_then(|m| m.optional())
                .and_then(|c| c.as_string_str().ok().map(|s| s.to_string()))
        })
}

fn pin_statuses(json: &nojson::RawJson) -> Vec<String> {
    member(json.value(), "pins")
        .to_array()
        .unwrap()
        .map(|p| member(p, "status").as_string_str().unwrap().to_string())
        .collect()
}

fn policy_arg(path: &Path) -> String {
    path.display().to_string()
}

// ── clean ─────────────────────────────────────────────────────────────

#[tokio::test]
async fn check_clean_when_file_pins_match() {
    let dir = common::real_tempdir();
    let bin_file = dir.path().join("server-bin");
    let entry_file = dir.path().join("server.py");
    let lock_file = dir.path().join("requirements.txt");
    std::fs::write(&bin_file, b"binary-payload").unwrap();
    std::fs::write(&entry_file, b"print('entrypoint')").unwrap();
    std::fs::write(&lock_file, b"dep==1.0\n").unwrap();

    let server_kdl = format!(
        "server \"svc\" {{\n    tool \"probe\"\n    binary-hash \"{}\" target=\"{}\"\n    entrypoint-hash \"{}\" target=\"{}\"\n    lockfile-hash \"{}\" target=\"{}\"\n}}\n",
        sha256_of(&bin_file),
        common::policy_path_str(&bin_file),
        sha256_of(&entry_file),
        common::policy_path_str(&entry_file),
        sha256_of(&lock_file),
        common::policy_path_str(&lock_file),
    );
    let policy = write_policy(&dir, &server_kdl);

    let out = run_check(&["--policy".into(), policy_arg(&policy)]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_text(&out));
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "clean");
    assert_eq!(reason_code_of(&json), None);
    assert_eq!(
        pin_statuses(&json),
        vec!["verified", "verified", "verified"]
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("3 pin(s) verified"),
        "stderr summary must name the verified count: {}",
        stderr_text(&out)
    );
}

// ── drifted: mismatch / unreadable / unverified / review ──────────────

#[tokio::test]
async fn check_binary_mismatch_is_drifted() {
    let dir = common::real_tempdir();
    let target = dir.path().join("server-bin");
    std::fs::write(&target, b"original").unwrap();
    let policy = write_policy(
        &dir,
        &server_with_pin("svc", "binary-hash", &sha256_of(&target), &target),
    );
    // Drift after review: the artifact changed since the pin was taken.
    std::fs::write(&target, b"tampered").unwrap();

    let out = run_check(&["--policy".into(), policy_arg(&policy)]).await;
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_text(&out));
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "drifted");
    assert_eq!(reason_code_of(&json).as_deref(), Some("hash_mismatch"));
    assert_eq!(pin_statuses(&json), vec!["mismatch"]);
    // The observed digest is reported, not just the verdict.
    let pins: Vec<_> = member(json.value(), "pins").to_array().unwrap().collect();
    assert_eq!(
        member(pins[0], "pin_type").as_string_str().unwrap(),
        "binary-hash"
    );
    assert_eq!(
        member(pins[0], "actual").as_string_str().unwrap(),
        sha256_of(&target)
    );
}

#[tokio::test]
async fn check_unreadable_pin_target_is_drifted() {
    let dir = common::real_tempdir();
    let missing = dir.path().join("gone.py");
    let policy = write_policy(
        &dir,
        &server_with_pin(
            "svc",
            "entrypoint-hash",
            &format!("sha256:{}", "0".repeat(64)),
            &missing,
        ),
    );

    let out = run_check(&["--policy".into(), policy_arg(&policy)]).await;
    assert_eq!(out.status.code(), Some(1));
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "drifted");
    assert_eq!(reason_code_of(&json).as_deref(), Some("target_unreadable"));
    assert_eq!(pin_statuses(&json), vec!["unreadable"]);
}

#[tokio::test]
async fn check_tools_list_pin_without_command_is_unverified() {
    let dir = common::real_tempdir();
    let server_kdl = format!(
        "server \"svc\" {{\n    tool \"probe\"\n    tools-list-hash \"sha256:{}\"\n}}\n",
        "0".repeat(64)
    );
    let policy = write_policy(&dir, &server_kdl);

    let out = run_check(&["--policy".into(), policy_arg(&policy)]).await;
    assert_eq!(out.status.code(), Some(1));
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "drifted");
    assert_eq!(reason_code_of(&json).as_deref(), Some("pin_unverified"));
    assert_eq!(pin_statuses(&json), vec!["unverified"]);
}

#[tokio::test]
async fn check_tools_list_match_and_mismatch() {
    // The fixture serves one `read_file` tool over MCP 2025-11-25; the
    // in-test fetch computes the digest `check` must reproduce.
    const SCRIPT: &str = "tests/fixtures/mcp_servers/mcp_2025_11_25.py";
    // WSL2 exposes Windows drives as 9p mounts whose default mmap cache
    // does not retain inode identity across lookups. A Landlock rule
    // created for the scanned object then need not match the object's
    // later open. Stage the fixture under the native temp filesystem on
    // every OS: this test verifies tools/list pinning, not 9p/LSM
    // compatibility.
    let fixture = common::real_tempdir();
    let script = fixture.path().join("mcp_2025_11_25.py");
    std::fs::copy(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(SCRIPT),
        &script,
    )
    .expect("stage tools/list fixture");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o600))
            .expect("restrict staged tools/list fixture");
    }
    #[cfg(windows)]
    let argv = {
        let Some(python) = common::stage_windows_python(fixture.path()) else {
            return;
        };
        vec![python, script.to_string_lossy().into_owned()]
    };
    #[cfg(not(windows))]
    let argv = {
        if mcp_writ::workload::resolve_command_path("python3").is_err() {
            common::skip_e2e_test("check_tools_list: interpreter not on PATH");
            return;
        }
        vec!["python3".to_string(), script.to_string_lossy().into_owned()]
    };
    // Fixture fetches waive the descendant-lifetime boundary so hosts
    // without a writable cgroup v2 hierarchy (or macOS) still exercise
    // the fetch — the production default stays strict.
    let fetched = mcp_writ::legislator::tools_list::fetch_tools_list_detailed_with(
        &argv,
        None,
        &mcp_writ::legislator::tools_list::DiscoveryOptions {
            allow_best_effort_lifetime: true,
            ..Default::default()
        },
    )
    .await
    .expect("fixture tools/list fetch");
    let digest = mcp_writ::verifier::tools_diff::hash_tools_list(&fetched.tools)
        .expect("hash fetched tools list");

    let dir = common::real_tempdir();
    let policy = write_policy(
        &dir,
        &format!("server \"svc\" {{\n    tool \"probe\"\n    tools-list-hash \"{digest}\"\n}}\n"),
    );
    // check options first, then `-- <command>` as the tools/list source.
    let mut args = vec![
        "--policy".into(),
        policy_arg(&policy),
        "--unsafe-discovery-best-effort-lifetime".into(),
        "--".into(),
    ];
    args.extend(argv.iter().cloned());

    let out = run_check(&args).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_text(&out));
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "clean");
    assert_eq!(pin_statuses(&json), vec!["verified"]);

    // Same fetch source, wrong pin → drift.
    let bad_dir = common::real_tempdir();
    let bad = write_policy(
        &bad_dir,
        &format!(
            "server \"svc\" {{\n    tool \"probe\"\n    tools-list-hash \"sha256:{}\"\n}}\n",
            "f".repeat(64)
        ),
    );
    let mut args = vec![
        "--policy".into(),
        policy_arg(&bad),
        "--unsafe-discovery-best-effort-lifetime".into(),
        "--".into(),
    ];
    args.extend(argv.iter().cloned());
    let out = run_check(&args).await;
    assert_eq!(out.status.code(), Some(1));
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "drifted");
    assert_eq!(reason_code_of(&json).as_deref(), Some("hash_mismatch"));
    assert_eq!(pin_statuses(&json), vec!["mismatch"]);
}

#[tokio::test]
async fn check_review_markers_are_drift() {
    let dir = common::real_tempdir();
    let path = dir.path().join("draft.kdl");
    // One marker per classification surface: a generated-template kind,
    // another kind, and a hand-written note that stays `custom`.
    std::fs::write(
        &path,
        format!(
            "// Policy Draft - Auto-generated by MCP Writ\n\
             // REVIEW: header: all entries before deploying\n\
             {}\n\
             // REVIEW: unbound-workload: entrypoint-hash not emitted: test\n\
             // REVIEW: unbound payload npx\n",
            common::sandboxed_policy("", "server \"svc\" {\n    tool \"probe\"\n}\n")
        ),
    )
    .unwrap();

    let out = run_check(&["--policy".into(), policy_arg(&path)]).await;
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_text(&out));
    let json = check_json(&out.stdout);
    assert_eq!(
        member(json.value(), "schema_version")
            .as_string_str()
            .unwrap(),
        "1",
        "enriched markers must not move the schema version"
    );
    assert_eq!(status_of(&json), "drifted");
    assert_eq!(reason_code_of(&json).as_deref(), Some("unresolved_review"));
    let markers: Vec<_> = member(json.value(), "review_markers")
        .to_array()
        .unwrap()
        .collect();
    assert_eq!(markers.len(), 3, "header + workload + custom: {markers:?}");
    assert_eq!(
        member(markers[0], "line").as_integer_str().unwrap(),
        "2",
        "the generated header marker sits on line 2"
    );
    let kinds: Vec<_> = markers
        .iter()
        .map(|m| member(*m, "kind").as_string_str().unwrap().to_string())
        .collect();
    assert_eq!(kinds, ["header", "unbound-workload", "custom"]);
    for m in &markers {
        for field in ["why", "how"] {
            assert!(
                !member(*m, field)
                    .to_unquoted_string_str()
                    .unwrap()
                    .is_empty(),
                "{field} must carry the kind's fixed guidance: {m:?}"
            );
        }
    }
    // The custom marker keeps the generic guidance — no generated
    // template's text may leak into a hand-written note.
    assert_eq!(
        member(markers[2], "why")
            .to_unquoted_string_str()
            .unwrap()
            .as_ref(),
        "a marker matching no known generator kind — a hand-written or hand-edited note"
    );

    // stderr prints each marker's location and kind followed by the
    // kind's why and how; remediation enumerates one next action per
    // kind present.
    let stderr = stderr_text(&out);
    assert_eq!(
        stderr.matches("kind:").count(),
        3,
        "one kind line per single-marker kind: {stderr}"
    );
    assert!(
        stderr.contains("kind: unbound-workload") && stderr.contains("kind: custom"),
        "kind lines name the classification: {stderr}"
    );
    assert_eq!(
        stderr.matches("why:").count(),
        3,
        "one why per marker kind: {stderr}"
    );
    assert_eq!(
        stderr.matches("how:").count(),
        3,
        "one how per marker kind: {stderr}"
    );
    assert!(
        stderr.contains("unbound-workload: read the named reason"),
        "remediation must name the kind's next action: {stderr}"
    );
}

#[tokio::test]
async fn check_review_marker_kinds_fixture() {
    // A fixture policy carrying one marker of every known kind plus a
    // hand-written custom note — pins the JSON kind names, that every
    // entry carries the kind's fixed why/how, and that status/exit code
    // stay drifted/1.
    let dir = common::real_tempdir();
    let path = dir.path().join("draft.kdl");
    let marker_lines = [
        "// REVIEW: header: all entries before deploying",
        "// REVIEW: unbound-tool: Tool 'x' is not bound to a literal handler; Capability is not proven",
        "// REVIEW: blocked-capability: CC-001 (critical) — hidden instruction in description",
        "// REVIEW: schema-unsupported: inputSchema uses unsupported schema features ('if'); args_schema omitted",
        "// REVIEW: hash-pin-host: workload hashes pin this host's files — recompute them on the deployment host",
        "// REVIEW: regenerate-on-update: regenerate this draft when the server or its interpreter is updated",
        "// REVIEW: unbound-workload: entrypoint-hash not emitted: inline evaluation is not hash-bindable",
        "// REVIEW: syscall-analysis: syscall analysis status=partial reason=partial_coverage",
        "// REVIEW: syscall-analysis: allowlist below may be incomplete; do not deploy without manual review",
        "// REVIEW: syscall-blocked: execve detected in binary but blocked (excess capability)",
        "// REVIEW: baseline-dropped: baseline entries dropped by blocked permissions: socket, connect",
        "// REVIEW: interpreter-baseline: covers interpreter runtime needs; workload-specific",
        "// REVIEW: non-linux-abi: target uses a non-Linux syscall ABI — the entries below are",
        "// REVIEW: network-outbound: NetworkOutbound capability detected — deny-all stays the",
        "// REVIEW: datagram: datagram syscalls (sendto) — compatible with UDP but",
        "// REVIEW: hand-written note to self",
    ];
    std::fs::write(
        &path,
        format!(
            "{}\n{}\n",
            common::sandboxed_policy("", "server \"svc\" {\n    tool \"probe\"\n}\n"),
            marker_lines.join("\n")
        ),
    )
    .unwrap();

    let out = run_check(&["--policy".into(), policy_arg(&path)]).await;
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_text(&out));
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "drifted");
    assert_eq!(reason_code_of(&json).as_deref(), Some("unresolved_review"));
    let markers: Vec<_> = member(json.value(), "review_markers")
        .to_array()
        .unwrap()
        .collect();
    let kinds: Vec<_> = markers
        .iter()
        .map(|m| member(*m, "kind").as_string_str().unwrap().to_string())
        .collect();
    assert_eq!(
        kinds,
        [
            "header",
            "unbound-tool",
            "blocked-capability",
            "schema-unsupported",
            "hash-pin-host",
            "regenerate-on-update",
            "unbound-workload",
            "syscall-analysis",
            "syscall-analysis",
            "syscall-blocked",
            "baseline-dropped",
            "interpreter-baseline",
            "non-linux-abi",
            "network-outbound",
            "datagram",
            "custom",
        ]
    );
    for m in &markers {
        for field in ["why", "how"] {
            assert!(
                !member(*m, field)
                    .to_unquoted_string_str()
                    .unwrap()
                    .is_empty(),
                "{field} must carry the kind's fixed guidance: {m:?}"
            );
        }
    }

    // The two-marker kind aggregates to a count + locations + one
    // why/how; every other kind prints per-marker with its kind line.
    let stderr = stderr_text(&out);
    assert!(
        stderr.contains("syscall-analysis (2 marker(s)):"),
        "multi-marker kind must aggregate: {stderr}"
    );
    assert_eq!(
        stderr.matches("kind:").count(),
        14,
        "kind line per single-marker kind (the grouped kind's header names it): {stderr}"
    );
    assert_eq!(
        stderr.matches("why:").count(),
        15,
        "one why per kind group: {stderr}"
    );
    // Remediation enumerates one next action per kind present, in
    // first-seen order — the numbered prefix keeps a marker's own
    // `REVIEW: <kind>:` line from satisfying the assertion.
    for (n, kind) in [
        "header",
        "unbound-tool",
        "blocked-capability",
        "schema-unsupported",
        "hash-pin-host",
        "regenerate-on-update",
        "unbound-workload",
        "syscall-analysis",
        "syscall-blocked",
        "baseline-dropped",
        "interpreter-baseline",
        "non-linux-abi",
        "network-outbound",
        "datagram",
        "custom",
    ]
    .iter()
    .enumerate()
    {
        assert!(
            stderr.contains(&format!("{}. {kind}:", n + 1)),
            "remediation must list {kind:?}: {stderr}"
        );
    }
}

#[tokio::test]
async fn check_reports_markers_even_under_env_refuse() {
    // `check` is the diagnostics surface: MCP_WRIT_REVIEW_MODE=refuse
    // must not turn it into a load failure — the markers are reported
    // in-band as drift.
    let dir = common::real_tempdir();
    let path = dir.path().join("draft.kdl");
    std::fs::write(
        &path,
        format!(
            "{}\n// REVIEW: payload not bindable\n",
            common::sandboxed_policy("", "server \"svc\" {\n    tool \"probe\"\n}\n")
        ),
    )
    .unwrap();

    let out = run_check_env(
        &["--policy".into(), policy_arg(&path)],
        &[("MCP_WRIT_REVIEW_MODE", "refuse")],
    )
    .await;
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_text(&out));
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "drifted");
    assert_eq!(reason_code_of(&json).as_deref(), Some("unresolved_review"));
}

// ── invalid ───────────────────────────────────────────────────────────

#[tokio::test]
async fn check_missing_policy_file_is_invalid() {
    let dir = common::real_tempdir();
    let missing = dir.path().join("no-such.kdl");
    let out = run_check(&["--policy".into(), policy_arg(&missing)]).await;
    assert_eq!(out.status.code(), Some(2));
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "invalid");
    assert_eq!(reason_code_of(&json).as_deref(), Some("policy_not_found"));
}

#[tokio::test]
async fn check_malformed_policy_is_invalid() {
    let dir = common::real_tempdir();
    let path = dir.path().join("broken.kdl");
    std::fs::write(&path, "{{{{not kdl").unwrap();
    let out = run_check(&["--policy".into(), policy_arg(&path)]).await;
    assert_eq!(out.status.code(), Some(2));
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "invalid");
    assert_eq!(reason_code_of(&json).as_deref(), Some("policy_invalid"));
}

#[tokio::test]
async fn check_without_policy_is_invalid() {
    let out = run_check(&[]).await;
    assert_eq!(out.status.code(), Some(2));
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "invalid");
    assert_eq!(reason_code_of(&json).as_deref(), Some("invalid_input"));
}

#[tokio::test]
async fn check_multi_server_policy_requires_server_flag() {
    let dir = common::real_tempdir();
    let f1 = dir.path().join("bin-a");
    let f2 = dir.path().join("bin-b");
    std::fs::write(&f1, b"a").unwrap();
    std::fs::write(&f2, b"b").unwrap();
    let server_kdl = format!(
        "{}{}",
        server_with_pin("s1", "binary-hash", &sha256_of(&f1), &f1),
        server_with_pin("s2", "binary-hash", &sha256_of(&f2), &f2),
    );
    let policy = write_policy(&dir, &server_kdl);

    // No --server: same refusal a launch would give.
    let out = run_check(&["--policy".into(), policy_arg(&policy)]).await;
    assert_eq!(out.status.code(), Some(2));
    let json = check_json(&out.stdout);
    assert_eq!(reason_code_of(&json).as_deref(), Some("policy_bind_failed"));

    // Bound to s1: only s1's pin is re-verified.
    let out = run_check(&[
        "--policy".into(),
        policy_arg(&policy),
        "--server".into(),
        "s1".into(),
    ])
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_text(&out));
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "clean");
    assert_eq!(pin_statuses(&json), vec!["verified"]);
    let pins: Vec<_> = member(json.value(), "pins").to_array().unwrap().collect();
    assert_eq!(member(pins[0], "server").as_string_str().unwrap(), "s1");
}

// ── docker-manifest-hash ──────────────────────────────────────────────

#[tokio::test]
async fn check_docker_manifest_pin_reports_engine_state() {
    // `check` never pulls: with no engine the pin is `unverified`; with
    // an engine but no such image it is `unreadable`. Either way the
    // report is `drifted` and the pin row names its state — a CI gate
    // sees the same verdict on a bare runner and on one with docker.
    let dir = common::real_tempdir();
    let image = "mcp-writ-check-nonexistent.invalid/img:0.0.0";
    let policy = write_policy(
        &dir,
        &format!(
            "server \"svc\" {{\n    tool \"probe\"\n    docker-manifest-hash \"sha256:{}\" target=\"{image}\"\n}}\n",
            "0".repeat(64)
        ),
    );

    let out = run_check(&["--policy".into(), policy_arg(&policy)]).await;
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_text(&out));
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "drifted");
    let statuses = pin_statuses(&json);
    assert_eq!(statuses.len(), 1);
    assert!(
        statuses[0] == "unverified" || statuses[0] == "unreadable",
        "docker-manifest pin must report unverified/unreadable, got {statuses:?}"
    );
}

// ── launch binding via `-- <command>` ─────────────────────────────────

#[tokio::test]
async fn check_command_binds_binary_pin_to_launch_argv() {
    // Pin the image of the small native launch executable and pass it as
    // the launch argv: the pin binds and verifies.
    let exe = unmodeled_launch_exe();
    let dir = common::real_tempdir();
    let server_kdl = format!(
        "server \"svc\" {{\n    tool \"probe\"\n    binary-hash \"{}\" target=\"{}\"\n}}\n",
        sha256_of(&exe),
        common::policy_path_str(&exe),
    );
    let policy = write_policy(&dir, &server_kdl);

    let out = run_check(&[
        "--policy".into(),
        policy_arg(&policy),
        "--".into(),
        exe.to_string_lossy().into_owned(),
    ])
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_text(&out));
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "clean");
    assert_eq!(pin_statuses(&json), vec!["verified"]);
}

#[tokio::test]
async fn check_command_marks_binary_pin_off_the_launch_argv() {
    // The pinned file still holds its digest, but its `target=` no
    // longer names the launched executable — `run` would refuse this
    // binding, so the pin is `mismatch`, not `verified`.
    let dir = common::real_tempdir();
    let moved = dir.path().join("moved-server-bin");
    std::fs::write(&moved, b"binary-payload").unwrap();
    let policy = write_policy(
        &dir,
        &server_with_pin("svc", "binary-hash", &sha256_of(&moved), &moved),
    );

    let out = run_check(&[
        "--policy".into(),
        policy_arg(&policy),
        "--".into(),
        bin().to_string(),
    ])
    .await;
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_text(&out));
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "drifted");
    assert_eq!(reason_code_of(&json).as_deref(), Some("hash_mismatch"));
    assert_eq!(pin_statuses(&json), vec!["mismatch"]);
    let pins: Vec<_> = member(json.value(), "pins").to_array().unwrap().collect();
    // `to_unquoted_string_str` unescapes — the detail carries a Windows
    // path spelling.
    let detail = member(pins[0], "detail").to_unquoted_string_str().unwrap();
    assert!(
        detail.contains("canonicalizes"),
        "the binding failure names the path correspondence, not the content: {detail}"
    );
}

#[tokio::test]
async fn check_command_marks_entrypoint_pin_off_the_payload() {
    // An entrypoint-hash target that is neither the resolved
    // executable nor the first payload argument cannot bind — `run`
    // refuses, so the pin reports `mismatch`.
    let dir = common::real_tempdir();
    let script = dir.path().join("server.py");
    std::fs::write(&script, b"print('entrypoint')").unwrap();
    let policy = write_policy(
        &dir,
        &server_with_pin("svc", "entrypoint-hash", &sha256_of(&script), &script),
    );

    let out = run_check(&[
        "--policy".into(),
        policy_arg(&policy),
        "--".into(),
        bin().to_string(),
    ])
    .await;
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_text(&out));
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "drifted");
    assert_eq!(pin_statuses(&json), vec!["mismatch"]);
    let pins: Vec<_> = member(json.value(), "pins").to_array().unwrap().collect();
    let detail = member(pins[0], "detail").to_unquoted_string_str().unwrap();
    assert!(
        detail.contains("first payload argument"),
        "the detail names the entrypoint correspondence rule: {detail}"
    );
}

#[tokio::test]
async fn check_command_marks_payload_pin_without_interpreter_binary() {
    // `python server.py` with only an entrypoint pin on the script:
    // the pin's `target=` binds the payload argument, but nothing pins
    // the resolved interpreter — `run` refuses that binding, so the
    // pin reports `mismatch`, not `verified`.
    let name = if cfg!(windows) { "py" } else { "python3" };
    if mcp_writ::workload::resolve_command_path(name).is_err() {
        common::skip_e2e_test("payload binding: interpreter not on PATH");
        return;
    }
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/echo_stdio.py");
    let argv = common::python3_script_argv("tests/fixtures/echo_stdio.py");
    let dir = common::real_tempdir();
    let policy = write_policy(
        &dir,
        &server_with_pin("svc", "entrypoint-hash", &sha256_of(&script), &script),
    );

    let mut args = vec!["--policy".into(), policy_arg(&policy), "--".into()];
    args.extend(argv);
    let out = run_check(&args).await;
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_text(&out));
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "drifted");
    assert_eq!(reason_code_of(&json).as_deref(), Some("hash_mismatch"));
    assert_eq!(pin_statuses(&json), vec!["mismatch"]);
    let pins: Vec<_> = member(json.value(), "pins").to_array().unwrap().collect();
    let detail = member(pins[0], "detail").to_unquoted_string_str().unwrap();
    assert!(
        detail.contains("no binary-hash binds the resolved interpreter"),
        "the detail names the missing interpreter pin: {detail}"
    );
}

#[tokio::test]
async fn check_command_marks_payload_pin_on_unmodeled_executable() {
    // A payload-bound entrypoint additionally needs the resolved
    // executable's option grammar to be modeled — on an unmodeled exe
    // the payload boundary cannot be proven, so `run` refuses and the
    // pin reports `mismatch`. A binary pin on the small native executable
    // verifies and binds; the payload entrypoint fails the grammar rule.
    let exe = unmodeled_launch_exe();
    let dir = common::real_tempdir();
    let payload = dir.path().join("payload.py");
    std::fs::write(&payload, b"print('payload')").unwrap();
    let server_kdl = format!(
        "server \"svc\" {{\n    tool \"probe\"\n    binary-hash \"{}\" target=\"{}\"\n    entrypoint-hash \"{}\" target=\"{}\"\n}}\n",
        sha256_of(&exe),
        common::policy_path_str(&exe),
        sha256_of(&payload),
        common::policy_path_str(&payload),
    );
    let policy = write_policy(&dir, &server_kdl);

    let out = run_check(&[
        "--policy".into(),
        policy_arg(&policy),
        "--".into(),
        exe.to_string_lossy().into_owned(),
        payload.to_string_lossy().into_owned(),
    ])
    .await;
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_text(&out));
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "drifted");
    assert_eq!(reason_code_of(&json).as_deref(), Some("hash_mismatch"));
    // Policy order: the binary pin verifies and binds; the entrypoint
    // binds the payload but fails the modeled-grammar rule.
    assert_eq!(pin_statuses(&json), vec!["verified", "mismatch"]);
    let pins: Vec<_> = member(json.value(), "pins").to_array().unwrap().collect();
    let detail = member(pins[1], "detail").to_unquoted_string_str().unwrap();
    assert!(
        detail.contains("no modeled option grammar"),
        "the detail names the grammar rule: {detail}"
    );
}

#[tokio::test]
async fn check_command_unresolvable_leaves_identity_pin_unverified() {
    // `-- <command>` that cannot resolve cannot be binding-checked:
    // the pin reports `unverified`, never a false `verified`.
    let dir = common::real_tempdir();
    let target = dir.path().join("server-bin");
    std::fs::write(&target, b"binary-payload").unwrap();
    let policy = write_policy(
        &dir,
        &server_with_pin("svc", "binary-hash", &sha256_of(&target), &target),
    );

    let out = run_check(&[
        "--policy".into(),
        policy_arg(&policy),
        "--".into(),
        "mcp-writ-no-such-command-9f3d2".to_string(),
    ])
    .await;
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_text(&out));
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "drifted");
    assert_eq!(reason_code_of(&json).as_deref(), Some("pin_unverified"));
    assert_eq!(pin_statuses(&json), vec!["unverified"]);
}

// ── --report ──────────────────────────────────────────────────────────

#[tokio::test]
async fn check_report_goes_to_file_not_stdout() {
    let Some(dir) = common::restricted_tempdir() else {
        common::skip_e2e_test("check report: no write-restricted temp root");
        return;
    };
    let policy = write_policy(&dir, "server \"svc\" {\n    tool \"probe\"\n}\n");
    let report_path = dir.path().join("check-report.json");

    let out = run_check(&[
        "--policy".into(),
        policy_arg(&policy),
        "--report".into(),
        policy_arg(&report_path),
    ])
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_text(&out));
    assert!(
        out.stdout.is_empty(),
        "--report keeps stdout clear of the JSON result"
    );
    let text = std::fs::read_to_string(&report_path).expect("report file exists");
    let json = nojson::RawJson::parse(Box::leak(text.into_boxed_str()))
        .expect("report file must be valid JSON");
    assert_eq!(
        member(json.value(), "status").as_string_str().unwrap(),
        "clean"
    );
}

#[tokio::test]
async fn check_report_write_failure_is_error() {
    // A `--report` destination inside a directory that does not exist
    // fails the atomic write — status `error` (exit 1), and the
    // machine-readable result still lands on stdout.
    let dir = common::real_tempdir();
    let policy = write_policy(&dir, "server \"svc\" {\n    tool \"probe\"\n}\n");
    let report_path = dir.path().join("no-such-dir").join("report.json");

    let out = run_check(&[
        "--policy".into(),
        policy_arg(&policy),
        "--report".into(),
        policy_arg(&report_path),
    ])
    .await;
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_text(&out));
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "error");
    assert_eq!(
        reason_code_of(&json).as_deref(),
        Some("report_write_failed")
    );
}

// ── MCP_WRIT_REVIEW_MODE at policy load (via `plan`) ──────────────────

async fn run_plan_env(args: &[String], env: &[(&str, &str)]) -> std::process::Output {
    let mut cmd = Command::new(bin());
    cmd.arg("plan")
        .args(args)
        .env_remove("MCP_WRIT_SKIP_SANDBOX")
        .env_remove("MCP_WRIT_FAIL_ON")
        .env_remove("MCP_WRIT_REVIEW_MODE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    timeout(Duration::from_secs(TIMEOUT_SECS), cmd.output())
        .await
        .expect("plan timed out")
        .expect("run mcp-writ plan")
}

#[tokio::test]
async fn review_mode_warns_by_default_and_refuse_fails_the_load() {
    let dir = common::real_tempdir();
    let path = dir.path().join("draft.kdl");
    std::fs::write(
        &path,
        format!(
            "{}\n// REVIEW: draft marker left unresolved\n",
            common::sandboxed_policy("", "server \"svc\" {\n    tool \"probe\"\n}\n")
        ),
    )
    .unwrap();
    // The test binary itself always resolves — the plan may be `ready`
    // or `blocked` depending on sandbox availability, but never
    // `invalid`: the warn default does not fail the load.
    let plan_args = vec![
        "--policy".into(),
        policy_arg(&path),
        "--".into(),
        bin().to_string(),
    ];

    let out = run_plan_env(&plan_args, &[]).await;
    let stderr = stderr_text(&out);
    assert!(
        stderr.contains("unresolved REVIEW marker"),
        "warn default must print the marker to stderr: {stderr}"
    );
    let json = check_json(&out.stdout);
    assert_ne!(
        reason_code_of(&json).as_deref(),
        Some("policy_invalid"),
        "warn mode must not fail the load: {json:?}"
    );

    // refuse is the opt-in strict gate: the same draft fails the load.
    let out = run_plan_env(&plan_args, &[("MCP_WRIT_REVIEW_MODE", "refuse")]).await;
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr_text(&out));
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "invalid");
    assert_eq!(
        reason_code_of(&json).as_deref(),
        Some("policy_invalid"),
        "refuse must fail the load as a policy error"
    );
    let reason = member(json.value(), "reason")
        .to_member("detail")
        .unwrap()
        .required()
        .unwrap()
        .to_unquoted_string_str()
        .unwrap()
        .into_owned();
    assert!(
        reason.contains("REVIEW"),
        "refuse reason must name the markers: {reason}"
    );

    // off silences even the warning — for an intentionally kept draft.
    let out = run_plan_env(&plan_args, &[("MCP_WRIT_REVIEW_MODE", "off")]).await;
    let stderr = stderr_text(&out);
    assert!(
        !stderr.contains("unresolved REVIEW marker"),
        "off must not print the marker warning: {stderr}"
    );
    let json = check_json(&out.stdout);
    assert_ne!(
        reason_code_of(&json).as_deref(),
        Some("policy_invalid"),
        "off must not fail the load: {json:?}"
    );
}

// ── version-3 migration preview (PR-36) ──────────────────────────────

#[tokio::test]
async fn check_reports_version3_migration_diff() {
    // A v2 `extends` pair whose composition changes under v3 rules —
    // the child's `allow` replaces the base list under v2 but unions
    // under v3. `check` reports the preview in-band; status and exit
    // code do not move.
    let dir = common::real_tempdir();
    std::fs::write(
        dir.path().join("base.kdl"),
        "policy version=2\ndefaults {\n    syscalls {\n        allow \"read\" \"execve\"\n    }\n}\n",
    )
    .unwrap();
    let policy = dir.path().join("policy.kdl");
    std::fs::write(
        &policy,
        "extends \"base.kdl\"\npolicy version=2\ndefaults {\n    syscalls {\n        allow \"write\"\n    }\n}\nserver \"svc\" {\n    tool \"probe\"\n}\n",
    )
    .unwrap();

    let out = run_check(&["--policy".into(), policy_arg(&policy)]).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "migration info must not move the exit code: {}",
        stderr_text(&out)
    );
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "clean");

    let migration = member(json.value(), "migration");
    assert_eq!(
        member(migration, "declared_version")
            .as_number_str()
            .unwrap(),
        "2"
    );
    assert_eq!(
        member(migration, "candidate_version")
            .as_number_str()
            .unwrap(),
        "3"
    );
    assert_eq!(
        member(migration, "status").as_string_str().unwrap(),
        "fields_differ"
    );
    let fields: Vec<_> = member(migration, "fields").to_array().unwrap().collect();
    let entry = fields
        .iter()
        .find(|f| member(**f, "field").as_string_str().unwrap() == "defaults.syscalls.allowed")
        .expect("defaults.syscalls.allowed must be listed");
    let declared: Vec<String> = member(*entry, "declared")
        .to_array()
        .unwrap()
        .map(|v| v.as_string_str().unwrap().to_string())
        .collect();
    let simulated: Vec<String> = member(*entry, "simulated")
        .to_array()
        .unwrap()
        .map(|v| v.as_string_str().unwrap().to_string())
        .collect();
    assert_eq!(declared, vec!["write"], "v2 replaces the base list");
    assert_eq!(
        simulated,
        vec!["execve", "read", "write"],
        "v3 unions the base list"
    );

    // Two rows move, not one: the defaults list, and the same list
    // materialized onto `tool "probe"` — the tool's effective
    // `syscalls.allowed` is a distinct field in the diff.
    assert_eq!(
        fields.len(),
        2,
        "defaults.syscalls.allowed and its materialized tool copy: {fields:?}"
    );
    let stderr = stderr_text(&out);
    assert!(
        stderr.contains(
            "info: policy version 2 — 2 field(s) would compose differently under version 3 (see policy resolve --version-diff)"
        ),
        "stderr carries the one-line preview: {stderr}"
    );
}

#[tokio::test]
async fn check_reports_version3_migration_unchanged() {
    // A single-file policy has no composition to re-interpret — v3
    // rules compose it identically, and that is still reported.
    let dir = common::real_tempdir();
    let policy = write_policy(&dir, "server \"svc\" {\n    tool \"probe\"\n}\n");

    let out = run_check(&["--policy".into(), policy_arg(&policy)]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_text(&out));
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "clean");
    let migration = member(json.value(), "migration");
    assert_eq!(
        member(migration, "declared_version")
            .as_number_str()
            .unwrap(),
        "1"
    );
    assert_eq!(
        member(migration, "candidate_version")
            .as_number_str()
            .unwrap(),
        "3"
    );
    assert_eq!(
        member(migration, "status").as_string_str().unwrap(),
        "unchanged"
    );
    assert_eq!(
        member(migration, "fields").to_array().unwrap().count(),
        0,
        "unchanged carries no field rows"
    );
    assert!(
        member(migration, "reason").kind().is_null(),
        "reason is null unless the simulated load failed"
    );
    let stderr = stderr_text(&out);
    assert!(
        stderr.contains("info: policy version 1 — composes identically under version 3"),
        "stderr carries the identical-composition line: {stderr}"
    );
}

#[tokio::test]
async fn check_reports_version3_migration_simulation_failed() {
    // The v2 extends pair loads because the child's `allow` replaces
    // the base tool's filesystem allow side — deny stays accumulated,
    // and "/srv/secret" sits under no allowed path. Under v3 the allow
    // side unions instead, so the inherited deny lands under the
    // inherited "/srv" grant and the simulated load fails validation:
    // `check` reports that failure as the preview, and status and
    // exit code still do not move.
    let dir = common::real_tempdir();
    std::fs::write(
        dir.path().join("base.kdl"),
        "policy version=2\nserver \"svc\" {\n    tool \"probe\" {\n        filesystem {\n            allow \"/srv\"\n            deny \"/srv/secret\"\n        }\n    }\n}\n",
    )
    .unwrap();
    let policy = dir.path().join("policy.kdl");
    std::fs::write(
        &policy,
        "extends \"base.kdl\"\npolicy version=2\nserver \"svc\" {\n    tool \"probe\" {\n        filesystem {\n            allow \"/other\"\n        }\n    }\n}\n",
    )
    .unwrap();

    let out = run_check(&["--policy".into(), policy_arg(&policy)]).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "a failed simulation is informational, not a finding: {}",
        stderr_text(&out)
    );
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "clean");

    let migration = member(json.value(), "migration");
    assert_eq!(
        member(migration, "status").as_string_str().unwrap(),
        "simulation_failed"
    );
    assert_eq!(
        member(migration, "fields").to_array().unwrap().count(),
        0,
        "a failed simulation carries no field rows"
    );
    let reason = member(migration, "reason").as_string_str().unwrap();
    assert!(
        reason.contains("denied under allowed parent path"),
        "reason names the v3-rules load failure: {reason}"
    );

    let stderr = stderr_text(&out);
    assert!(
        stderr.contains("info: policy version 2 — simulated version 3 load failed:"),
        "stderr carries the simulation-failure line: {stderr}"
    );
}

#[tokio::test]
async fn check_v3_policy_reports_null_migration() {
    // Already on version 3 — nothing to preview: `migration` is `null`
    // and no info line is printed.
    let dir = common::real_tempdir();
    let path = dir.path().join("policy.kdl");
    std::fs::write(
        &path,
        "policy version=3\nserver \"svc\" {\n    tool \"probe\"\n}\n",
    )
    .unwrap();

    let out = run_check(&["--policy".into(), policy_arg(&path)]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_text(&out));
    let json = check_json(&out.stdout);
    let migration = member(json.value(), "migration");
    assert!(
        migration.kind().is_null(),
        "v3 policies report migration: null — got {migration:?}"
    );
    assert!(
        !stderr_text(&out).contains("info: policy version"),
        "no info line when there is nothing to migrate"
    );
}

// ── PR-06: `--policy-version` drafts + the B-02 require-path trap ────

#[tokio::test]
async fn check_v2_require_path_migration_preview_is_simulation_failed() {
    // B-02, reproduced on the generated-template shape: a v2 draft
    // whose tool spells `filesystem { allow none=#true;
    // require-path #false }` is valid as written, but under v3 union
    // rules the inherited defaults grant merges into the tool's allow
    // side — `require-path #false` then fails for want of an
    // explicitly empty allow list. The preview reports that failure
    // in-band; status and exit code do not move.
    let dir = common::real_tempdir();
    let path = dir.path().join("policy.kdl");
    std::fs::write(
        &path,
        "policy version=2\ndefaults {\n    filesystem {\n        allow \"/usr/lib\" mode=\"read\"\n    }\n}\nserver \"svc\" {\n    tool \"probe\" {\n        filesystem {\n            allow none=#true\n            require-path #false\n        }\n    }\n}\n",
    )
    .unwrap();

    let out = run_check(&["--policy".into(), policy_arg(&path)]).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "a failed simulation is informational, not a finding: {}",
        stderr_text(&out)
    );
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "clean");

    let migration = member(json.value(), "migration");
    assert_eq!(
        member(migration, "status").as_string_str().unwrap(),
        "simulation_failed"
    );
    let reason = member(migration, "reason").as_string_str().unwrap();
    assert!(
        reason.contains("require-path #false requires an explicitly empty allow-list"),
        "reason names the B-02 failure: {reason}"
    );
}

#[tokio::test]
async fn check_v3_require_path_spelling_loads_and_skips_preview() {
    // The v3-correct spelling — `replace=#true` drops the inherited
    // grant and `allow none=#true` declares the empty allow list —
    // loads clean, and as a v3 policy it reports `migration: null`.
    let dir = common::real_tempdir();
    let path = dir.path().join("policy.kdl");
    std::fs::write(
        &path,
        "policy version=3\ndefaults {\n    filesystem {\n        allow \"/usr/lib\" mode=\"read\"\n    }\n}\nserver \"svc\" {\n    tool \"probe\" {\n        filesystem replace=#true {\n            allow none=#true\n            require-path #false\n        }\n    }\n}\n",
    )
    .unwrap();

    let out = run_check(&["--policy".into(), policy_arg(&path)]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_text(&out));
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "clean");
    assert!(
        member(json.value(), "migration").kind().is_null(),
        "v3 policies report migration: null"
    );
}

#[tokio::test]
async fn generate_policy_version_3_draft_reports_null_migration() {
    // `generate-policy --policy-version 3` emits a draft `check`
    // accepts as v3 — no simulation, `migration: null`. The draft's
    // REVIEW markers still drive `drifted` (the unresolved_review
    // contract), the same as a v2 draft.
    let name = if cfg!(windows) { "py" } else { "python3" };
    if mcp_writ::workload::resolve_command_path(name).is_err() {
        common::skip_e2e_test("generate-policy v3: interpreter not on PATH");
        return;
    }
    let argv = common::python3_script_argv("tests/fixtures/echo_stdio.py");
    let Some(dir) = common::restricted_tempdir() else {
        common::skip_e2e_test("generate-policy v3: no write-restricted temp root");
        return;
    };
    let draft = dir.path().join("draft.kdl");

    let mut cmd = Command::new(bin());
    cmd.arg("generate-policy")
        .arg("--policy-version")
        .arg("3")
        .arg("--output")
        .arg(&draft)
        .arg("--")
        .args(&argv)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = timeout(Duration::from_secs(TIMEOUT_SECS), cmd.output())
        .await
        .expect("generate-policy timed out")
        .expect("run generate-policy");
    assert!(
        out.status.success(),
        "generate-policy --policy-version 3 failed: {}",
        stderr_text(&out)
    );
    assert!(
        std::fs::read_to_string(&draft)
            .unwrap()
            .contains("policy version=3"),
        "the v3 draft declares policy version=3"
    );

    let out = run_check(&["--policy".into(), policy_arg(&draft)]).await;
    let json = check_json(&out.stdout);
    assert!(
        member(json.value(), "migration").kind().is_null(),
        "the v3 draft reports migration: null"
    );
}

#[tokio::test]
async fn draft_for_unreadable_source_names_the_gap() {
    let name = if cfg!(windows) { "py" } else { "python3" };
    let dir = common::real_tempdir();
    let script = dir.path().join("server.py");
    std::fs::write(&script, b"x = '\xff\xfe'\n").unwrap();

    let mut cmd = Command::new(bin());
    cmd.args(["generate-policy", "--static-only", "--", name])
        .arg(&script)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = timeout(Duration::from_secs(TIMEOUT_SECS), cmd.output())
        .await
        .expect("generate-policy timed out")
        .expect("run generate-policy");
    assert!(out.status.success(), "stderr: {}", stderr_text(&out));
    let draft = String::from_utf8_lossy(&out.stdout);
    let marker = draft
        .lines()
        .find(|l| l.starts_with("// REVIEW: static-analysis: source "))
        .unwrap_or_else(|| panic!("no static-analysis marker: {draft}"));
    assert!(marker.contains("server.py"), "{marker}");
}

#[tokio::test]
async fn generate_policy_version_2_draft_migration_never_fails() {
    // The default draft declares `policy version=2`; `check`'s v3
    // migration preview replays it under v3 rules. A draft with no tools
    // must not come back `simulation_failed`: `fields_differ` or
    // `unchanged` are both fine. One with a tool that takes no path does,
    // as `check_v2_require_path_migration_preview_is_simulation_failed`
    // shows for the same block.
    let name = if cfg!(windows) { "py" } else { "python3" };
    if mcp_writ::workload::resolve_command_path(name).is_err() {
        common::skip_e2e_test("generate-policy v2: interpreter not on PATH");
        return;
    }
    let argv = common::python3_script_argv("tests/fixtures/echo_stdio.py");
    let Some(dir) = common::restricted_tempdir() else {
        common::skip_e2e_test("generate-policy v2: no write-restricted temp root");
        return;
    };
    let draft = dir.path().join("draft.kdl");

    let mut cmd = Command::new(bin());
    cmd.arg("generate-policy")
        .arg("--output")
        .arg(&draft)
        .arg("--")
        .args(&argv)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = timeout(Duration::from_secs(TIMEOUT_SECS), cmd.output())
        .await
        .expect("generate-policy timed out")
        .expect("run generate-policy");
    assert!(
        out.status.success(),
        "generate-policy (default v2) failed: {}",
        stderr_text(&out)
    );
    assert!(
        std::fs::read_to_string(&draft)
            .unwrap()
            .contains("policy version=2"),
        "the default draft declares policy version=2"
    );

    let out = run_check(&["--policy".into(), policy_arg(&draft)]).await;
    let json = check_json(&out.stdout);
    let migration = member(json.value(), "migration");
    assert!(
        !migration.kind().is_null(),
        "a v2 draft gets a v3 migration preview"
    );
    let status = member(migration, "status").as_string_str().unwrap();
    assert!(
        status == "fields_differ" || status == "unchanged",
        "the generated template must not drive simulation_failed, got {status}"
    );
}

/// A tool that takes no path gets a block whose v2 spelling the v3 preview
/// cannot replay. The preview only informs: `check` answers for both drafts
/// alike.
#[tokio::test]
async fn a_draft_with_a_pathless_tool_previews_as_information_only() {
    let name = if cfg!(windows) { "py" } else { "python3" };
    if mcp_writ::workload::resolve_command_path(name).is_err() {
        common::skip_e2e_test("generate-policy pathless: interpreter not on PATH");
        return;
    }
    let Some(dir) = common::restricted_tempdir() else {
        common::skip_e2e_test("generate-policy pathless: no write-restricted temp root");
        return;
    };
    let script = dir.path().join("server.py");
    std::fs::write(
        &script,
        "import subprocess\n\
         from mcp.server.fastmcp import FastMCP\n\
         mcp = FastMCP('x')\n\
         @mcp.tool()\n\
         def run_command(command: str) -> str:\n\
         \x20   \"\"\"Execute a shell command\"\"\"\n\
         \x20   return subprocess.run(command, shell=True).stdout\n",
    )
    .unwrap();

    let mut checks = Vec::new();
    for version in ["2", "3"] {
        let draft = dir.path().join(format!("draft{version}.kdl"));
        let mut cmd = Command::new(bin());
        cmd.args(["generate-policy", "--policy-version", version, "--output"])
            .arg(&draft)
            .args(["--", name])
            .arg(&script)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let out = timeout(Duration::from_secs(TIMEOUT_SECS), cmd.output())
            .await
            .expect("generate-policy timed out")
            .expect("run generate-policy");
        assert!(out.status.success(), "stderr: {}", stderr_text(&out));
        let text = std::fs::read_to_string(&draft).unwrap();
        assert!(text.contains("require-path #false } }"), "{text}");

        let out = run_check(&["--policy".into(), policy_arg(&draft)]).await;
        let json = check_json(&out.stdout);
        let migration = member(json.value(), "migration");
        if version == "2" {
            assert_eq!(
                member(migration, "status").as_string_str().unwrap(),
                "simulation_failed"
            );
        } else {
            assert!(
                migration.kind().is_null(),
                "{}",
                String::from_utf8_lossy(&out.stdout)
            );
        }
        let status = member(json.value(), "status").as_string_str().unwrap();
        checks.push((status.to_string(), out.status.code()));
    }
    assert_eq!(checks[0], checks[1], "the preview changes neither");
}

#[tokio::test]
async fn generate_policy_version_rejects_other_values() {
    let out = Command::new(bin())
        .args(["generate-policy", "--policy-version", "5", "--", "x"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .await
        .expect("run generate-policy");
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--policy-version must be 2, 3 or 4"),
        "stderr names the accepted values: {}",
        stderr_text(&out)
    );
}

// ── PR-06 D-1: tool-level `deny host="*"` shadows the block's allows ──

#[tokio::test]
async fn check_warns_on_tool_level_deny_wildcard_shadowing_allow() {
    // A tool-level `network` treats `host="*"` as an ordinary wildcard
    // rule — `deny host="*"` beside `allow` entries already covers
    // them all. `check` carries the finding in `warnings[]`; status
    // and exit code do not move.
    let dir = common::real_tempdir();
    let path = dir.path().join("policy.kdl");
    std::fs::write(
        &path,
        "policy version=2\nserver \"svc\" {\n    tool \"fetch\" {\n        network {\n            allow host=\"example.com\"\n            deny host=\"*\"\n        }\n    }\n}\n",
    )
    .unwrap();

    let out = run_check(&["--policy".into(), policy_arg(&path)]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_text(&out));
    let json = check_json(&out.stdout);
    assert_eq!(status_of(&json), "clean");

    let warnings: Vec<_> = member(json.value(), "warnings")
        .to_array()
        .unwrap()
        .collect();
    let w = warnings
        .iter()
        .find(|w| member(**w, "kind").as_string_str().unwrap() == "shadowed-allow")
        .unwrap_or_else(|| panic!("a shadowed-allow warning must be reported: {warnings:?}"));
    let message = member(*w, "message").to_unquoted_string_str().unwrap();
    assert!(
        message.contains("ordinary wildcard rule"),
        "the warning explains the rule semantics: {message}"
    );
    assert!(
        message.contains("tool 'fetch'"),
        "the warning names the tool: {message}"
    );
    assert_eq!(
        member(*w, "line").as_number_str().unwrap(),
        "6",
        "the warning points at the `deny host=\"*\"` line"
    );
}

#[tokio::test]
async fn check_no_shadowed_allow_on_defaults_posture_or_clean_rules() {
    // The defaults-level `deny host="*"` posture with allow entries is
    // the intended spelling; a tool block with only a deny or only
    // allows declares nothing contradictory — no warning.
    let dir = common::real_tempdir();
    let path = dir.path().join("policy.kdl");
    std::fs::write(
        &path,
        "policy version=2\ndefaults {\n    network {\n        allow host=\"example.com\"\n        deny host=\"*\"\n    }\n}\nserver \"svc\" {\n    tool \"closed\" {\n        network {\n            deny host=\"*\"\n        }\n    }\n    tool \"open\" {\n        network {\n            allow host=\"example.com\"\n        }\n    }\n}\n",
    )
    .unwrap();

    let out = run_check(&["--policy".into(), policy_arg(&path)]).await;
    let json = check_json(&out.stdout);
    let warnings: Vec<_> = member(json.value(), "warnings")
        .to_array()
        .unwrap()
        .collect();
    assert!(
        warnings
            .iter()
            .all(|w| member(*w, "kind").as_string_str().unwrap() != "shadowed-allow"),
        "no shadowed-allow warning expected: {warnings:?}"
    );
}

#[tokio::test]
async fn resolve_prints_tool_level_deny_wildcard_warning_on_load() {
    // The scanned load's diagnostics reach the same `emit_warnings`
    // surface the enforcing loaders call — `policy resolve --format
    // kdl` prints the `Warning:` line `run` would, while keeping the
    // finding out of the resolved document on stdout.
    let dir = common::real_tempdir();
    let path = dir.path().join("policy.kdl");
    std::fs::write(
        &path,
        "policy version=2\nserver \"svc\" {\n    tool \"fetch\" {\n        network {\n            allow host=\"example.com\"\n            deny host=\"*\"\n        }\n    }\n}\n",
    )
    .unwrap();

    let out = Command::new(bin())
        .args(["policy", "resolve", "--policy", &policy_arg(&path)])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .expect("run policy resolve");
    assert_eq!(
        out.status.code(),
        Some(0),
        "resolve succeeds — the warning is non-fatal: {}",
        stderr_text(&out)
    );
    let stderr = stderr_text(&out);
    assert!(
        stderr.contains("Warning:") && stderr.contains("ordinary wildcard rule"),
        "the load prints the warning: {stderr}"
    );
}

fn stderr_text(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

// ── policy version 4: shown, never launched ─────────────────────────

const V4_POLICY: &str = r#"
policy version=4
runtime { filesystem { allow "/usr/**" mode="exec" } }
defaults { syscalls { allow "execve" "read" "write" } }
server "files" {
    workers "split"
    tool "read_file" side_effect="read_only" {
        filesystem { allow "/work/**" }
    }
    tool "copy_file" side_effect="write" {
        filesystem {
            allow "/work/**" argument="source"
            allow "/work/out/**" mode="write" argument="destination"
        }
    }
}
"#;

#[tokio::test]
async fn check_and_plan_show_the_workers_of_a_v4_policy() {
    let dir = TempDir::new().unwrap();
    let policy = dir.path().join("policy.kdl");
    std::fs::write(&policy, V4_POLICY).unwrap();

    let check = run_check(&["--policy".into(), policy_arg(&policy)]).await;
    let plan = Command::new(bin())
        .args(["plan", "--policy", &policy_arg(&policy), "--", "server"])
        .stdin(Stdio::null())
        .output()
        .await
        .unwrap();
    assert_eq!(plan.status.code(), Some(1), "a launch is refused");
    let plan_json = check_json(&plan.stdout);
    assert_eq!(status_of(&plan_json), "blocked");
    // The tools can run apart, so only the command is missing.
    assert_eq!(
        reason_code_of(&plan_json).as_deref(),
        Some("command_not_found")
    );
    let checks = member(plan_json.value(), "checks").as_raw_str();
    assert!(checks.contains("in 2 separate processes"), "{checks}");

    for json in [check_json(&check.stdout), plan_json] {
        let record = member(json.value(), "worker_plan");
        let workers: Vec<_> = member(record, "workers").to_array().unwrap().collect();
        let names: Vec<String> = workers
            .iter()
            .map(|w| member(*w, "name").to_unquoted_string_str().unwrap().into())
            .collect();
        assert_eq!(names, ["read_file", "copy_file"]);
        assert_eq!(member(workers[0], "control").as_raw_str(), "true");
        let mechanisms: Vec<String> = member(record, "mechanisms")
            .to_array()
            .unwrap()
            .map(|m| {
                member(m, "mechanism")
                    .to_unquoted_string_str()
                    .unwrap()
                    .into()
            })
            .collect();
        assert_eq!(mechanisms, ["linux", "macos", "appcontainer", "psec"]);
        let kinds: Vec<String> = member(json.value(), "warnings")
            .to_array()
            .unwrap()
            .map(|w| member(w, "kind").to_unquoted_string_str().unwrap().into())
            .collect();
        assert!(kinds.iter().any(|k| k == "write-overlap"), "{kinds:?}");
    }
}

#[tokio::test]
async fn a_denied_destination_is_shown_with_what_enforces_it() {
    let dir = TempDir::new().unwrap();
    let policy = dir.path().join("policy.kdl");
    std::fs::write(
        &policy,
        r#"
policy version=4
runtime { network { allow host="*"; deny host="evil.example.com"; inbound allow=#true } }
server "s" { tool "a" {} }
"#,
    )
    .unwrap();
    let out = run_check(&["--policy".into(), policy_arg(&policy)]).await;
    assert!(
        stderr_text(&out).contains("never connect to evil.example.com (runtime)"),
        "{}",
        stderr_text(&out)
    );
    let json = check_json(&out.stdout);
    let record = member(json.value(), "worker_plan");
    let worker = member(record, "workers")
        .to_array()
        .unwrap()
        .next()
        .unwrap();
    let denies = member(worker, "denies").as_raw_str().to_string();
    assert_eq!(
        denies,
        r#"[{"deny":"never connect to evil.example.com","from":["runtime"],"conditional":[],"not_kept_in":[]}]"#
    );
    for mechanism in member(record, "mechanisms").to_array().unwrap() {
        assert!(
            mechanism.as_raw_str().contains("destination_limits"),
            "{}",
            mechanism.as_raw_str()
        );
        // None can listen and keep the exception.
        let refusals = member(mechanism, "refusals").as_raw_str();
        assert!(refusals.contains("accept connections"), "{refusals}");
    }
}

#[tokio::test]
async fn appcontainer_leaves_destinations_out_only_without_listening() {
    for (network, refused) in [
        // A proxy judges each connection.
        (r#"allow host="*"; deny host="evil.example.com""#, false),
        (r#"allow host="*"; deny cidr="10.0.0.0/8""#, false),
        // Nothing can be reached, so there is nothing to leave out.
        (r#"deny host="evil.example.com""#, false),
        (
            r#"allow host="*"; deny host="evil.example.com"; inbound allow=#true"#,
            true,
        ),
    ] {
        let dir = TempDir::new().unwrap();
        let policy = dir.path().join("policy.kdl");
        let text = format!(
            "policy version=4\nserver \"s\" {{ tool \"a\" {{ network {{ {network} }} }} }}\n"
        );
        std::fs::write(&policy, text).unwrap();
        let out = run_check(&["--policy".into(), policy_arg(&policy)]).await;
        let json = check_json(&out.stdout);
        let appcontainer = member(member(json.value(), "worker_plan"), "mechanisms")
            .to_array()
            .unwrap()
            .find(|m| m.as_raw_str().contains(r#""appcontainer""#))
            .unwrap();
        let refusals = member(appcontainer, "refusals").as_raw_str();
        if refused {
            assert!(refusals.contains("and no 'deny'"), "{network}: {refusals}");
        } else {
            assert_eq!(refusals, "[]", "{network}");
        }
    }
}

#[tokio::test]
async fn commands_that_launch_refuse_a_v4_policy() {
    let dir = TempDir::new().unwrap();
    let policy = dir.path().join("policy.kdl");
    std::fs::write(&policy, V4_POLICY).unwrap();
    let marker = dir.path().join("started");
    // `run` can start it; see `workers_e2e`.
    let commands: &[&str] = if cfg!(target_os = "linux") {
        &["unotify-run", "namespaced-run", "ebpf-run"]
    } else if cfg!(target_os = "macos") {
        &["macos-proxy-run"]
    } else {
        &[]
    };
    for &command in commands {
        let out = timeout(
            Duration::from_secs(TIMEOUT_SECS),
            Command::new(bin())
                .args([command, "--policy", &policy_arg(&policy)])
                .args(if command == "namespaced-run" {
                    &["--upstream", "127.0.0.1", "--"][..]
                } else {
                    &["--"]
                })
                .args(["touch", &policy_arg(&marker)])
                .stdin(Stdio::null())
                .output(),
        )
        .await
        .expect("must not hang")
        .unwrap();
        assert!(!out.status.success(), "{command}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("does not support policy version 4"),
            "{command}: {stderr}"
        );
        assert!(!marker.exists(), "{command} started the server");
    }
}

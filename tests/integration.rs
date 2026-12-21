//! Integration tests for mcp-writ.
//!
//! Uses `tests/fixtures/mcp_servers/scripted_stdio.py` as a mock MCP server
//! behind the mcp-writ guard. The proxy enforces the MCP wire contract, so
//! 2025-11-25 sessions run the initialize → initialized handshake before
//! ordinary traffic, and server responses must answer a tracked request —
//! a bare stdin→stdout echo can no longer stand in for a request/response
//! round trip.
//!
//! Warden (Landlock/seccomp) is a no-op on macOS. On Linux, `policy.example.kdl`
//! installs a seccomp allowlist that is too tight for the guard process itself
//! (it cannot spawn the echo child / run tokio). These tests therefore set
//! `MCP_WRIT_SKIP_SANDBOX` and exercise only the Auditor path.

use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::time::{Duration, timeout};

mod common;

const TIMEOUT_SECS: u64 = 10;

/// Drop guard that ensures the child process is killed even if a test panics.
struct ChildGuard(tokio::process::Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.start_kill();
    }
}

fn policy_path() -> String {
    format!("{}/policy.example.kdl", env!("CARGO_MANIFEST_DIR"))
}

/// Helper: spawn the mcp-writ binary with the scripted fixture server.
fn spawn_guard_impl(dry_run: bool, mode: &str) -> tokio::process::Child {
    spawn_guard_argv(dry_run, common::scripted_stdio_argv(mode))
}

fn spawn_guard_argv(dry_run: bool, argv: Vec<String>) -> tokio::process::Child {
    let policy = policy_path();

    let audit_log = common::next_audit_log_path();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mcp-writ"));
    #[cfg(windows)]
    common::approve_workspace_fixture(&mut cmd, std::path::Path::new(&policy), None);
    cmd.args([
        "run",
        "--transport",
        "stdio",
        "--policy",
        &policy,
        "--audit-log",
        audit_log.to_str().expect("audit log path is utf-8"),
    ]);

    if dry_run {
        cmd.arg("--dry-run");
    }

    cmd.arg("--");
    cmd.args(argv)
        .env("MCP_WRIT_SKIP_SANDBOX", "1")
        // `policy.example.kdl` carries POSIX path atoms like
        // `/home/*/.ssh/**` that drive-qualify onto the current drive on
        // Windows. A dev volume whose root grants broad replace rights
        // (e.g. `Authenticated Users: Modify` on `D:\`) fails the
        // replaceable-ancestor check and denies the tool under test.
        // These tests exercise tool enforcement, not path hardening —
        // accept the swap race like a documented group-shared
        // deployment; refusal coverage lives in fspriv/pathutil tests.
        .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn mcp-writ binary - did you run `cargo build`?")
}

/// Spawn the mcp-writ binary with the scripted fixture (`tools_call_ok`).
fn spawn_guard() -> tokio::process::Child {
    spawn_guard_impl(false, "tools_call_ok")
}

/// Spawn with `--dry-run`.
fn spawn_guard_dry_run() -> tokio::process::Child {
    spawn_guard_impl(true, "tools_call_ok")
}

/// Helper: send a JSON line and read the next JSON-RPC response line.
/// Skips non-JSON-RPC lines (tracing logs, etc.) that may appear on stdout.
///
/// Uses `starts_with("{\"jsonrpc\"")` rather than just `starts_with('{')` to
/// avoid false positives from structured tracing output that may be valid JSON
/// but is not a JSON-RPC message.
async fn send_and_recv(
    stdin: &mut tokio::process::ChildStdin,
    reader: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    request: &str,
) -> String {
    stdin
        .write_all(format!("{request}\n").as_bytes())
        .await
        .expect("failed to write request to mcp-writ stdin");
    stdin.flush().await.expect("failed to flush mcp-writ stdin");

    // Read lines until we get a JSON-RPC response (starts with {"jsonrpc").
    // This defensively skips any non-JSON-RPC output such as tracing log lines.
    timeout(Duration::from_secs(TIMEOUT_SECS), async {
        loop {
            let line = reader
                .next_line()
                .await
                .expect("IO error reading mcp-writ stdout")
                .expect("unexpected EOF on mcp-writ stdout - child process may have exited");
            if line.starts_with("{\"jsonrpc\"") {
                return line;
            }
        }
    })
    .await
    .expect("timeout waiting for JSON-RPC response from mcp-writ")
}

/// Write a notification frame (no response expected).
async fn send_notify(stdin: &mut tokio::process::ChildStdin, frame: &str) {
    stdin
        .write_all(format!("{frame}\n").as_bytes())
        .await
        .expect("failed to write notification");
    stdin.flush().await.expect("failed to flush");
}

/// 2025-11-25 handshake: initialize → initialized. Asserts the negotiated
/// result carries the 2025 revision so a fixture regression fails here.
async fn handshake_2025(
    stdin: &mut tokio::process::ChildStdin,
    reader: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
) -> String {
    let response = send_and_recv(stdin, reader, common::INIT_REQUEST).await;
    assert!(
        response.contains("\"protocolVersion\":\"2025-11-25\""),
        "initialize result must pin 2025-11-25: {response}"
    );
    send_notify(stdin, common::INITIALIZED_NOTIF).await;
    // Publish the verified listing — the generation gate denies
    // `tools/call` until a client `tools/list` has completed.
    let list = send_and_recv(
        stdin,
        reader,
        r#"{"jsonrpc":"2.0","id":"hs-list","method":"tools/list","params":{}}"#,
    )
    .await;
    assert!(
        result_text(&list),
        "handshake tools/list must verify and emit: {list}"
    );
    response
}

fn json_member<'a>(json: &'a nojson::RawJson, name: &str) -> Option<nojson::RawJsonValue<'a, 'a>> {
    json.value().to_member(name).ok()?.optional()
}

fn has_error(json: &nojson::RawJson) -> bool {
    json_member(json, "error").is_some()
}

fn result_text(response: &str) -> bool {
    let json = nojson::RawJson::parse(response).expect("valid JSON");
    json_member(&json, "result").is_some()
}

// ─── Session teardown: client EOF must terminate the proxy ───

#[tokio::test]
async fn test_client_eof_closes_server_stdin_and_exits_cleanly() {
    let mut child = ChildGuard(spawn_guard());
    let mut stdin = child.0.stdin.take().expect("stdin should be piped");
    let stdout = child.0.stdout.take().expect("stdout should be piped");
    let mut reader = BufReader::new(stdout).lines();

    // `ping` is allowed before the handshake completes.
    let request = r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}"#;
    let response = send_and_recv(&mut stdin, &mut reader, request).await;
    assert!(result_text(&response), "ping should round-trip: {response}");

    drop(stdin);
    let status = timeout(Duration::from_secs(TIMEOUT_SECS), child.0.wait())
        .await
        .expect("client EOF must not deadlock while S2C owns a stdin reference")
        .expect("wait for guard");
    assert!(status.success(), "unexpected exit: {status}");
}

// ─── Allowed tool: passes the handshake, then tools/call round-trips ───

#[tokio::test]
async fn test_allowed_tool_passes_through() {
    let mut child = spawn_guard();
    let mut stdin = child.stdin.take().expect("stdin should be piped");
    let stdout = child.stdout.take().expect("stdout should be piped");
    let _guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();

    handshake_2025(&mut stdin, &mut reader).await;

    // read_file is allowed in policy.example.kdl
    let request = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/workspace/test.txt"}}}"#;
    let response = send_and_recv(&mut stdin, &mut reader, request).await;

    assert!(
        result_text(&response),
        "read_file should return a result: {response}"
    );
    assert!(response.contains(r#""id":1"#));

    drop(stdin);
}

// ─── Denied tool: blocked with a JSON-RPC error after handshake ───

#[tokio::test]
async fn test_denied_tool_blocked() {
    let mut child = spawn_guard();
    let mut stdin = child.stdin.take().expect("stdin should be piped");
    let stdout = child.stdout.take().expect("stdout should be piped");
    let _guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();

    handshake_2025(&mut stdin, &mut reader).await;

    // exec_shell is denied in policy.example.kdl
    let request = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"exec_shell","arguments":{"cmd":"rm -rf /"}}}"#;
    let response = send_and_recv(&mut stdin, &mut reader, request).await;

    let json = nojson::RawJson::parse(&response).expect("response should be valid JSON");
    let error = json_member(&json, "error").expect("should have error field");

    let code = error
        .to_member("code")
        .expect("error.code")
        .required()
        .expect("code required")
        .as_raw_str();
    assert_eq!(code, "-32001");

    let msg = error
        .to_member("message")
        .expect("error should have 'message' field")
        .required()
        .expect("'message' field should be present")
        .as_string_str()
        .expect("error message should be a string");
    assert!(
        msg.contains("exec_shell"),
        "error message should mention the tool name"
    );

    // Verify the response id matches the request id
    let id = json
        .value()
        .to_member("id")
        .expect("response should have 'id' field")
        .required()
        .expect("'id' field should be present")
        .as_raw_str();
    assert_eq!(id, "2");

    drop(stdin);
}

// ─── Unknown tool: still blocked (fail-secure default deny) ───

#[tokio::test]
async fn test_unknown_tool_blocked() {
    let mut child = spawn_guard();
    let mut stdin = child.stdin.take().expect("stdin should be piped");
    let stdout = child.stdout.take().expect("stdout should be piped");
    let _guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();

    handshake_2025(&mut stdin, &mut reader).await;

    // "delete_everything" is not in the policy at all
    let request = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"delete_everything","arguments":{}}}"#;
    let response = send_and_recv(&mut stdin, &mut reader, request).await;

    let json = nojson::RawJson::parse(&response).expect("valid JSON");
    assert!(has_error(&json), "unknown tool should be blocked");

    let msg = json_member(&json, "error")
        .expect("error present")
        .to_member("message")
        .expect("error.message")
        .required()
        .expect("message present")
        .as_string_str()
        .expect("error message should be a string");
    assert!(msg.contains("delete_everything"));

    drop(stdin);
}

// ─── Non-tools/call: transparent within the wire rules ───

#[tokio::test]
async fn test_non_tools_call_passes_through() {
    let mut child = spawn_guard();
    let mut stdin = child.stdin.take().expect("stdin should be piped");
    let stdout = child.stdout.take().expect("stdout should be piped");
    let _guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();

    handshake_2025(&mut stdin, &mut reader).await;

    let request = r#"{"jsonrpc":"2.0","id":4,"method":"ping","params":{}}"#;
    let response = send_and_recv(&mut stdin, &mut reader, request).await;
    assert!(
        result_text(&response),
        "ping should pass through: {response}"
    );

    drop(stdin);
}

// ─── Multiple sequential requests in a single session ───

#[tokio::test]
async fn test_multiple_requests_same_session() {
    let mut child = spawn_guard();
    let mut stdin = child.stdin.take().expect("stdin should be piped");
    let stdout = child.stdout.take().expect("stdout should be piped");
    let _guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();

    handshake_2025(&mut stdin, &mut reader).await;

    // 1. Allowed tool → result
    let req1 = r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/workspace/test.txt"}}}"#;
    let resp1 = send_and_recv(&mut stdin, &mut reader, req1).await;
    assert!(result_text(&resp1), "read_file: {resp1}");

    // 2. Denied tool → error response
    let req2 = r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"exec_shell","arguments":{}}}"#;
    let resp2 = send_and_recv(&mut stdin, &mut reader, req2).await;
    assert!(resp2.contains("error"));
    assert!(resp2.contains("exec_shell"));

    // 3. Another allowed call → result (session still works). The call
    // must stay within the verified advertised set: `write_file` is
    // allowed by the policy but this fixture never advertises it, so the
    // verified-listing gate would deny it — `read_file` exercises the
    // same allowed path.
    let req3 = r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/workspace/other.txt"}}}"#;
    let resp3 = send_and_recv(&mut stdin, &mut reader, req3).await;
    assert!(result_text(&resp3), "read_file again: {resp3}");

    // 4. ping → result
    let req4 = r#"{"jsonrpc":"2.0","id":13,"method":"ping","params":{}}"#;
    let resp4 = send_and_recv(&mut stdin, &mut reader, req4).await;
    assert!(result_text(&resp4), "ping: {resp4}");

    drop(stdin);
}

// ─── Dry-run: denied tool still reaches the server ───

#[tokio::test]
async fn test_dry_run_allows_denied_tool() {
    let mut child = spawn_guard_dry_run();
    let mut stdin = child.stdin.take().expect("stdin should be piped");
    let stdout = child.stdout.take().expect("stdout should be piped");
    let _guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();

    handshake_2025(&mut stdin, &mut reader).await;

    // exec_shell is denied in policy.example.kdl, but --dry-run forwards it
    let request = r#"{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"exec_shell","arguments":{"cmd":"rm -rf /"}}}"#;
    let response = send_and_recv(&mut stdin, &mut reader, request).await;

    // The forwarded violation still gets a real JSON-RPC answer — the
    // server must not see an untracked request nor the client an orphan.
    let json = nojson::RawJson::parse(&response).expect("valid JSON");
    assert!(
        result_text(&response),
        "dry-run should forward denied tool and return its result: {response}"
    );
    assert!(
        !has_error(&json),
        "dry-run should not produce error response"
    );

    drop(stdin);
}

// ─── Dry-run: unknown tool also passes through ───

#[tokio::test]
async fn test_dry_run_allows_unknown_tool() {
    let mut child = spawn_guard_dry_run();
    let mut stdin = child.stdin.take().expect("stdin should be piped");
    let stdout = child.stdout.take().expect("stdout should be piped");
    let _guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();

    handshake_2025(&mut stdin, &mut reader).await;

    let request = r#"{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"delete_everything","arguments":{}}}"#;
    let response = send_and_recv(&mut stdin, &mut reader, request).await;

    assert!(
        result_text(&response),
        "dry-run should forward unknown tool to server: {response}"
    );

    drop(stdin);
}

// ─── Dry-run: allowed tool still passes normally ───

#[tokio::test]
async fn test_dry_run_allowed_tool_still_passes() {
    let mut child = spawn_guard_dry_run();
    let mut stdin = child.stdin.take().expect("stdin should be piped");
    let stdout = child.stdout.take().expect("stdout should be piped");
    let _guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();

    handshake_2025(&mut stdin, &mut reader).await;

    let request = r#"{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/workspace/test.txt"}}}"#;
    let response = send_and_recv(&mut stdin, &mut reader, request).await;

    assert!(result_text(&response), "read_file: {response}");

    drop(stdin);
}

fn mrtr_fixture(name: &str) -> String {
    let path = format!("{}/tests/fixtures/mrtr/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("fixture {name}: {e}"))
        .trim()
        .to_string()
}

// ─── MRTR retry still hits the tool allowlist; input_required passthrough ───

#[tokio::test]
async fn test_mrtr_retry_denied_tool_still_blocked() {
    let mut child = spawn_guard_impl(false, "input_required");
    let mut stdin = child.stdin.take().expect("stdin should be piped");
    let stdout = child.stdout.take().expect("stdout should be piped");
    let _guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();

    // Publish the verified listing on the 2026 wire — the generation
    // gate denies `tools/call` until a client `tools/list` completes.
    let list = format!(
        r#"{{"jsonrpc":"2.0","id":90,"method":"tools/list","params":{{{meta}}}}}"#,
        meta = common::META_2026,
    );
    let list = send_and_recv(&mut stdin, &mut reader, &list).await;
    assert!(result_text(&list), "prelude tools/list must verify: {list}");

    let request = mrtr_fixture("retry_denied_tool.json");
    let response = send_and_recv(&mut stdin, &mut reader, &request).await;

    let json = nojson::RawJson::parse(&response).expect("valid JSON");
    let error = json_member(&json, "error").expect("should have error field");
    let code = error
        .to_member("code")
        .expect("error.code")
        .required()
        .expect("code required")
        .as_raw_str();
    assert_eq!(code, "-32001");
    assert!(response.contains("exec_shell"));

    drop(stdin);
}

#[tokio::test]
async fn test_input_required_denied_without_rule_or_capability() {
    let mut child = spawn_guard_impl(false, "input_required");
    let mut stdin = child.stdin.take().expect("stdin should be piped");
    let stdout = child.stdout.take().expect("stdout should be piped");
    let _guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();

    // Publish the verified listing on the 2026 wire — the generation
    // gate denies `tools/call` until a client `tools/list` completes.
    let list = format!(
        r#"{{"jsonrpc":"2.0","id":90,"method":"tools/list","params":{{{meta}}}}}"#,
        meta = common::META_2026,
    );
    let list = send_and_recv(&mut stdin, &mut reader, &list).await;
    assert!(result_text(&list), "prelude tools/list must verify: {list}");

    // A 2026 tools/call gets a resultType=input_required interim result.
    // PR-11: `elicitation/create` needs an explicit `mcp` allow rule in the
    // server policy AND the original request's clientCapabilities must
    // declare `elicitation`. policy.example.kdl carries no mcp rules and
    // META_2026 declares no capabilities, so the interim result is
    // rejected end-to-end: the client sees a JSON-RPC error, never the
    // raw `input_required` payload.
    let request = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"read_file","arguments":{{"path":"/workspace/test.txt"}},{meta}}}}}"#,
        meta = common::META_2026,
    );
    let response = send_and_recv(&mut stdin, &mut reader, &request).await;
    assert!(
        !response.contains("\"resultType\":\"input_required\""),
        "input_required must not cross to the client ungated: {response}"
    );
    assert!(response.contains("-32001"), "got: {response}");

    // The session stays usable — the denied interim result consumed the
    // original RPC; a retry is an independent request under a new id.
    let retry = format!(
        r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"read_file","arguments":{{"path":"/workspace/test.txt"}},{meta}}}}}"#,
        meta = common::META_2026,
    );
    let response = send_and_recv(&mut stdin, &mut reader, &retry).await;
    assert!(
        !response.contains("\"resultType\":\"input_required\""),
        "retry gets denied the same way: {response}"
    );
    assert!(response.contains("-32001"), "got: {response}");

    drop(stdin);
}

#[tokio::test]
async fn test_mcp_2026_07_28_tools_call_with_meta_allowed_passthrough() {
    let mut child = spawn_guard();
    let mut stdin = child.stdin.take().expect("stdin should be piped");
    let stdout = child.stdout.take().expect("stdout should be piped");
    let _guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();

    // Publish the verified listing on the 2026 wire — the generation
    // gate denies `tools/call` until a client `tools/list` completes.
    let list = format!(
        r#"{{"jsonrpc":"2.0","id":90,"method":"tools/list","params":{{{meta}}}}}"#,
        meta = common::META_2026,
    );
    let list = send_and_recv(&mut stdin, &mut reader, &list).await;
    assert!(result_text(&list), "prelude tools/list must verify: {list}");

    // read_file has a filesystem contract in policy.example.kdl, so Auto denies
    // MRTR inputResponses unless the tool opts in.
    let request = mrtr_fixture("mcp_2026_07_28_tools_call_retry.json");
    let response = send_and_recv(&mut stdin, &mut reader, &request).await;
    assert!(response.contains("inputResponses"), "got: {response}");
    assert!(response.contains("-32001"), "got: {response}");

    // MCP 2026-07-28 _meta + requestState without inputResponses passes through.
    let passthrough = format!(
        r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"read_file","arguments":{{"path":"/workspace/test.txt"}},"requestState":"eyJsb2NhdGlvbiI6Ik5ldyBZb3JrIn0",{meta}}}}}"#,
        meta = common::META_2026,
    );
    let response = send_and_recv(&mut stdin, &mut reader, &passthrough).await;
    assert!(
        result_text(&response),
        "2026 tools/call should pass through: {response}"
    );

    drop(stdin);
}

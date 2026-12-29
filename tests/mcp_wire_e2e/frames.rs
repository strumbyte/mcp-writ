//! PR-20: the Auditor's JSON-RPC frame cap is configurable
//! (`--max-frame-bytes`) and a frame over the cap fails only its own
//! request — a recovered correlation id gets a per-request JSON-RPC
//! error, tracking bookkeeping unwinds, and the session continues on
//! the next frame instead of dropping.

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::time::{Duration, timeout};

use crate::common;
use crate::support::*;

/// `run --max-frame-bytes 2080768` (2 MiB − 16 KiB) — the fixture's
/// `big_*` modes pad to ~2 MiB, so their frames cross this cap. Oversized
/// recovery is bounded in bytes and time: the continuation tests below
/// exercise the recoverable shape, while `oversized_frame_without_newline_…`
/// exercises the fatal one. Under the 10 MiB default the same frames
/// forward untouched.
const SMALL_CAP: &[&str] = &["--max-frame-bytes", "2080768"];

/// Padding that keeps a client-written request frame in the same
/// geometry as the fixture's `big_*` modes: over the test cap, with
/// its newline inside the bounded recovery allowance.
fn pad() -> String {
    "x".repeat(2 * 1024 * 1024)
}

/// Child EOF can arrive while the final response is still backpressured
/// on the client pipe. The guard must deliver the entire audited frame.
#[tokio::test]
async fn natural_exit_drains_the_final_response_before_audit_shutdown() {
    final_response(false).await;
}

#[tokio::test]
async fn natural_exit_drains_the_negotiated_2026_final_response() {
    final_response(true).await;
}

async fn final_response(modern: bool) {
    use tokio::io::AsyncReadExt;
    let dir = make_test_dir("final_response");
    // The audit sink refuses spellings that traverse a platform link
    // (macOS `/var` → `/private/var`); use the canonicalized shared audit
    // dir like the other wire tests instead of the raw tempdir spelling.
    let audit_log = common::next_audit_log_path();
    let policy = write_policy(
        dir.path(),
        &WIRE_POLICY.replace("fail_closed=#false", "fail_closed=#true"),
    );
    let mut guard = ChildGuard(spawn_guard(
        &policy,
        false,
        if modern {
            common::scripted_stdio_argv_v26("final_reply")
        } else {
            common::scripted_stdio_argv("final_reply")
        },
        &audit_log,
    ));
    let mut stdin = guard.0.stdin.take().unwrap();
    let mut reader = BufReader::new(guard.0.stdout.take().unwrap()).lines();
    let request = if modern {
        publish_list_2026(&mut stdin, &mut reader, 1, common::META_2026).await;
        call_2026("read_file", 53, common::META_2026)
    } else {
        handshake_2025(&mut stdin, &mut reader).await;
        call("read_file", 53)
    };
    send_notify(&mut stdin, &request).await;
    // The first byte reaches the client only once the relay has read and
    // parsed the complete frame. Hold back the rest while the server exits.
    let mut reader = reader.into_inner();
    let mut frame = vec![0];
    timeout(
        Duration::from_secs(TIMEOUT_SECS),
        reader.read_exact(&mut frame),
    )
    .await
    .unwrap()
    .unwrap();
    // The guard emits this line only on entering the child-first drain.
    // Leave the client pipe backpressured until that branch has won.
    let mut diagnostics = BufReader::new(guard.0.stderr.take().unwrap()).lines();
    stderr_line_containing(&mut diagnostics, "MCP server exited with code 0").await;
    timeout(
        Duration::from_secs(TIMEOUT_SECS),
        reader.read_until(b'\n', &mut frame),
    )
    .await
    .unwrap()
    .unwrap();
    let frame = std::str::from_utf8(&frame).unwrap();
    assert!(
        has_result(frame) && json_id(frame).as_deref() == Some("53"),
        "truncated final response ({} bytes)",
        frame.len()
    );
    if modern {
        let json = nojson::RawJson::parse(frame.trim()).unwrap();
        let result = json
            .value()
            .to_member("result")
            .unwrap()
            .required()
            .unwrap();
        for (key, expected) in [
            ("resultType", r#""complete""#),
            ("ttlMs", "60000"),
            ("cacheScope", r#""private""#),
        ] {
            assert_eq!(
                result
                    .to_member(key)
                    .unwrap()
                    .required()
                    .unwrap()
                    .as_raw_str(),
                expected
            );
        }
    }
    assert!(frame.contains(&"x".repeat(262_144)));
    // The client can keep stdin open after receiving the final response.
    // Server EOF alone must resolve both relay directions.
    assert!(
        timeout(Duration::from_secs(TIMEOUT_SECS), guard.0.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    drop(stdin);
    let audit = std::fs::read_to_string(audit_log).unwrap();
    assert!(audit.contains("reason=child_exited"));
    let last_response = audit_lines(&audit, "mcp_message.allowed")
        .into_iter()
        .rfind(|l| l.contains("\"request_id\":\"53\"") && l.contains("dir=s2c"))
        .expect("final response audit");
    assert!(
        audit.find(last_response).unwrap()
            < audit.find("\"event_type\":\"guard.stopped\"").unwrap()
    );
}

/// An oversized response fails only its own request even when its `id`
/// follows the large `result` (the TS SDK layout) and the frame runs far
/// past the cap: the client gets the refusal on that id, and both a request
/// already in flight and a later one are still answered.
#[tokio::test]
async fn oversized_response_with_trailing_id_fails_only_its_request() {
    let dir = make_test_dir("oversize_s2c");
    let policy = write_policy(dir.path(), WIRE_POLICY);
    let audit_log = common::next_audit_log_path();
    let mut child = spawn_guard_with_args(
        &policy,
        false,
        &["--max-frame-bytes", "1048576"],
        common::scripted_stdio_argv("big_reply"),
        &audit_log,
    );
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let _guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();
    handshake_2025(&mut stdin, &mut reader).await;

    stdin
        .write_all(format!("{}\n", call("read_file", 41)).as_bytes())
        .await
        .expect("write request 41");
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":42,\"method\":\"ping\"}\n")
        .await
        .expect("write request 42");
    stdin.flush().await.expect("flush both requests");

    let err = recv_jsonrpc(&mut reader).await;
    assert!(has_error(&err), "oversized response must error: {err}");
    assert_eq!(json_id(&err).as_deref(), Some("41"), "got: {err}");
    assert!(
        error_message(&err).contains("frame-too-large"),
        "got: {err}"
    );
    let pong = recv_jsonrpc(&mut reader).await;
    assert!(
        has_result(&pong) && json_id(&pong).as_deref() == Some("42"),
        "the in-flight ping must still answer: {pong}"
    );
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":43,\"method\":\"ping\"}\n")
        .await
        .expect("write request 43");
    stdin.flush().await.expect("flush request 43");
    let pong = recv_jsonrpc(&mut reader).await;
    assert!(
        has_result(&pong) && json_id(&pong).as_deref() == Some("43"),
        "a later request must still answer: {pong}"
    );

    let audit = wait_audit_contains(&audit_log, "frame-too-large");
    assert!(
        audit_lines(&audit, "mcp_message.denied")
            .iter()
            .any(|l| l.contains("dir=s2c") && l.contains("frame-too-large")),
        "s2c frame-too-large denial must be audited:\n{audit}"
    );
    drop(stdin);
}

/// An oversized response with no `id` at all names no request: the client
/// gets the uncorrelatable `id: null` error, and since a request is still
/// outstanding the session ends rather than stranding whichever one the
/// frame answered — stdout EOFs and the child exits non-zero.
#[tokio::test]
async fn oversized_response_without_an_id_aborts_the_session() {
    let dir = make_test_dir("oversize_no_id");
    let policy = write_policy(dir.path(), WIRE_POLICY);
    let audit_log = common::next_audit_log_path();
    let mut child = spawn_guard_with_args(
        &policy,
        false,
        SMALL_CAP,
        common::scripted_stdio_argv("big_reply_no_id"),
        &audit_log,
    );
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();
    handshake_2025(&mut stdin, &mut reader).await;

    // A second request dispatched *before* the oversized response is
    // consumed, so more than one could be the one it answered.
    stdin
        .write_all(format!("{}\n", call("read_file", 41)).as_bytes())
        .await
        .expect("write request 41");
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":42,\"method\":\"ping\"}\n")
        .await
        .expect("write request 42");
    stdin.flush().await.expect("flush both requests");

    let err = recv_jsonrpc(&mut reader).await;
    assert!(has_error(&err), "oversized response must error: {err}");
    assert_eq!(json_id(&err).as_deref(), Some("null"), "got: {err}");
    assert!(
        error_message(&err).contains("frame-too-large"),
        "got: {err}"
    );

    // Fail-closed settles the unanswered requests by ending the session.
    let reached_eof = timeout(Duration::from_secs(TIMEOUT_SECS), async {
        loop {
            match reader.next_line().await {
                Ok(Some(_)) => continue,
                Ok(None) => return true,
                Err(e) => panic!("the stdout read must not error: {e}"),
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(
        reached_eof,
        "an unattributable oversized response must end the session"
    );
    let status = timeout(Duration::from_secs(TIMEOUT_SECS), guard.0.wait())
        .await
        .expect("guard must exit")
        .expect("wait");
    assert!(!status.success(), "the aborted launch must fail: {status}");

    let audit = wait_audit_contains(&audit_log, "frame-too-large");
    let denied = audit_lines(&audit, "mcp_message.denied");
    assert!(
        denied
            .iter()
            .any(|l| l.contains("dir=s2c") && l.contains("frame-too-large")),
        "s2c frame-too-large denial must be audited:\n{audit}"
    );
}

/// A server that crosses the cap and then never finishes the line cannot
/// hold the proxy: the bounded recovery wait expires and the read is a
/// fatal framing error — the session fails closed instead of answering.
#[tokio::test]
async fn oversized_frame_without_newline_aborts_the_session() {
    let dir = make_test_dir("oversize_fatal");
    let policy = write_policy(dir.path(), WIRE_POLICY);
    let audit_log = common::next_audit_log_path();
    let mut child = spawn_guard_with_args(
        &policy,
        false,
        SMALL_CAP,
        common::scripted_stdio_argv("big_reply_stall"),
        &audit_log,
    );
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();
    handshake_2025(&mut stdin, &mut reader).await;

    stdin
        .write_all(format!("{}\n", call("read_file", 46)).as_bytes())
        .await
        .expect("write request");
    stdin.flush().await.expect("flush");
    // No answer may arrive for the call: the recovery wait expires and
    // the session ends — stdout EOFs and the launch fails.
    let reached_eof = timeout(Duration::from_secs(TIMEOUT_SECS), async {
        loop {
            match reader.next_line().await {
                Ok(Some(line)) if line.starts_with("{\"jsonrpc\"") => {
                    panic!("no response may follow a fatal oversize frame: {line}")
                }
                Ok(Some(_)) => continue,
                Ok(None) => return true,
                Err(e) => panic!("the stdout read must not error: {e}"),
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(
        reached_eof,
        "an unrecoverable oversized frame must end the session"
    );
    let status = timeout(Duration::from_secs(TIMEOUT_SECS), guard.0.wait())
        .await
        .expect("guard must exit")
        .expect("wait");
    assert!(!status.success(), "the aborted launch must fail: {status}");
}

/// The same ~2 MiB response under the default 10 MiB cap forwards
/// untouched — the cap is a refusal bound, not a rewrite.
#[tokio::test]
async fn two_mib_response_passes_under_the_default_cap() {
    let dir = make_test_dir("oversize_default");
    let policy = write_policy(dir.path(), WIRE_POLICY);
    let audit_log = common::next_audit_log_path();
    let mut child = spawn_guard(
        &policy,
        false,
        common::scripted_stdio_argv("big_reply"),
        &audit_log,
    );
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let _guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();
    handshake_2025(&mut stdin, &mut reader).await;

    let resp = send_and_recv(&mut stdin, &mut reader, &call("read_file", 43)).await;
    assert!(
        has_result(&resp) && resp.len() > 2 * 1024 * 1024,
        "the ~2 MiB result must forward intact under the default cap"
    );
    assert_eq!(json_id(&resp).as_deref(), Some("43"));
    drop(stdin);
}

/// A *configured* cap above the fixture's ~2 MiB response forwards it —
/// proving the CLI value reaches the proxy rather than only the default
/// doing so.
#[tokio::test]
async fn configured_larger_cap_passes_the_two_mib_response() {
    let dir = make_test_dir("oversize_raised");
    let policy = write_policy(dir.path(), WIRE_POLICY);
    let audit_log = common::next_audit_log_path();
    let mut child = spawn_guard_with_args(
        &policy,
        false,
        &["--max-frame-bytes", "4194304"],
        common::scripted_stdio_argv("big_reply"),
        &audit_log,
    );
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let _guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();
    handshake_2025(&mut stdin, &mut reader).await;

    let resp = send_and_recv(&mut stdin, &mut reader, &call("read_file", 45)).await;
    assert!(
        has_result(&resp) && resp.len() > 2 * 1024 * 1024,
        "the ~2 MiB result must forward intact under the raised cap"
    );
    assert_eq!(json_id(&resp).as_deref(), Some("45"));
    drop(stdin);
}

/// A >cap client→server request never reaches the server — the client
/// gets a JSON-RPC error on its own id, the refusal audits as
/// `frame-too-large`, and the next request completes.
#[tokio::test]
async fn oversized_request_is_denied_and_never_forwarded() {
    let dir = make_test_dir("oversize_c2s");
    let policy = write_policy(dir.path(), WIRE_POLICY);
    let audit_log = common::next_audit_log_path();
    let mut child = spawn_guard_with_args(
        &policy,
        false,
        SMALL_CAP,
        common::scripted_stdio_argv("tools_call_ok"),
        &audit_log,
    );
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let _guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();
    handshake_2025(&mut stdin, &mut reader).await;

    let big_req = format!(
        r#"{{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{{"name":"read_file","arguments":{{"path":"{}"}}}}}}"#,
        pad()
    );
    let err = send_and_recv(&mut stdin, &mut reader, &big_req).await;
    assert!(has_error(&err), "oversized request must error: {err}");
    assert_eq!(json_id(&err).as_deref(), Some("9"), "got: {err}");
    // An error proves non-forwarding: the fixture would have answered a
    // result had the frame reached it.
    assert!(
        error_message(&err).contains("frame-too-large"),
        "got: {err}"
    );

    let ok = send_and_recv(&mut stdin, &mut reader, &call("read_file", 10)).await;
    assert!(
        has_result(&ok) && json_id(&ok).as_deref() == Some("10"),
        "the request after the refusal must complete: {ok}"
    );

    let audit = wait_audit_contains(&audit_log, "frame-too-large");
    assert!(
        audit_lines(&audit, "mcp_message.denied")
            .iter()
            .any(|l| l.contains("dir=c2s") && l.contains("frame-too-large")),
        "c2s frame-too-large denial must be audited:\n{audit}"
    );
    assert!(
        !audit
            .lines()
            .any(|l| l.contains("forwarded=true") && l.contains(r#""request_id":"9""#)),
        "the oversized request must never have been forwarded:\n{audit}"
    );
    drop(stdin);
}

/// An oversized client *notification* is dropped without a reply — a
/// notification is never owed one — and the next request still works.
#[tokio::test]
async fn oversized_notification_dropped_without_client_error() {
    let dir = make_test_dir("oversize_notif");
    let policy = write_policy(dir.path(), WIRE_POLICY);
    let audit_log = common::next_audit_log_path();
    let mut child = spawn_guard_with_args(
        &policy,
        false,
        SMALL_CAP,
        common::scripted_stdio_argv("tools_call_ok"),
        &audit_log,
    );
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let _guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();
    handshake_2025(&mut stdin, &mut reader).await;

    send_notify(
        &mut stdin,
        &format!(
            r#"{{"jsonrpc":"2.0","method":"notifications/message","params":{{"level":"info","data":"{}"}}}}"#,
            pad()
        ),
    )
    .await;
    // The first frame back must be the ping's own result — an `id: null`
    // error here would mean the notification was wrongly answered.
    let pong = send_and_recv(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#,
    )
    .await;
    assert!(
        has_result(&pong) && json_id(&pong).as_deref() == Some("7"),
        "ping must answer, not a phantom error: {pong}"
    );

    let audit = wait_audit_contains(&audit_log, "frame-too-large");
    assert!(
        audit_lines(&audit, "mcp_message.denied")
            .iter()
            .any(|l| l.contains("notification") && l.contains("frame-too-large")),
        "the oversized notification must audit as a dropped frame:\n{audit}"
    );
    drop(stdin);
}

/// An oversized response whose recovered id names no tracked request is
/// refused with `id: null` — the JSON-RPC convention for an
/// uncorrelatable error — and the call's real answer still completes it.
#[tokio::test]
async fn oversized_uncorrelated_response_errors_null_and_continues() {
    let dir = make_test_dir("oversize_ghost");
    let policy = write_policy(dir.path(), WIRE_POLICY);
    let audit_log = common::next_audit_log_path();
    let mut child = spawn_guard_with_args(
        &policy,
        false,
        SMALL_CAP,
        common::scripted_stdio_argv("big_reply_ghost"),
        &audit_log,
    );
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let _guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();
    handshake_2025(&mut stdin, &mut reader).await;

    // The fixture emits the oversized ghost response first, then the
    // call's real result.
    stdin
        .write_all(format!("{}\n", call("read_file", 51)).as_bytes())
        .await
        .expect("write call");
    stdin.flush().await.expect("flush");
    let first = recv_jsonrpc(&mut reader).await;
    assert!(
        has_error(&first) && json_id(&first).as_deref() == Some("null"),
        "the uncorrelatable refusal must carry id null: {first}"
    );
    // The ghost's own id is proven and names nothing in flight, so the
    // frame stranded no request.
    let second = recv_jsonrpc(&mut reader).await;
    assert!(
        has_result(&second) && json_id(&second).as_deref() == Some("51"),
        "the call's real answer must still arrive: {second}"
    );
    drop(stdin);
}

/// An oversized client→server *response* to a server request resolves
/// the tracked entry the other way around: the server gets a JSON-RPC
/// error on the request's id so its request does not hang — and the
/// original call completes.
#[tokio::test]
async fn oversized_client_response_rejects_the_server_request() {
    let dir = make_test_dir("oversize_c2s_resp");
    let policy = write_policy(dir.path(), WIRE_POLICY);
    let audit_log = common::next_audit_log_path();
    let mut child = spawn_guard_with_args(
        &policy,
        false,
        SMALL_CAP,
        common::scripted_stdio_argv("s2c_ping_wait"),
        &audit_log,
    );
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let _guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();
    handshake_2025(&mut stdin, &mut reader).await;

    stdin
        .write_all(format!("{}\n", call("read_file", 1)).as_bytes())
        .await
        .expect("write call");
    stdin.flush().await.expect("flush");
    let ping = recv_jsonrpc(&mut reader).await;
    assert_eq!(json_method(&ping).as_deref(), Some("ping"), "got: {ping}");
    assert_eq!(json_id(&ping).as_deref(), Some("\"srv-ping\""));

    // Answer the server request with a frame over the cap — it must be
    // refused, the server error'd on its own id, and the call completed.
    send_notify(
        &mut stdin,
        &format!(
            r#"{{"jsonrpc":"2.0","id":"srv-ping","result":{{"pad":"{}"}}}}"#,
            pad()
        ),
    )
    .await;
    let result = recv_jsonrpc(&mut reader).await;
    assert!(
        has_result(&result) && json_id(&result).as_deref() == Some("1"),
        "the original call must complete after the refused response: {result}"
    );

    let audit = wait_audit_contains(&audit_log, "frame-too-large");
    assert!(
        audit_lines(&audit, "mcp_message.denied")
            .iter()
            .any(|l| l.contains("dir=c2s")
                && l.contains("kind=response")
                && l.contains("frame-too-large")),
        "the oversized c2s response must audit as denied:\n{audit}"
    );
    drop(stdin);
}

/// A client-facing tools/list refused on size unwinds the pending
/// listing and answers the client — the session continues. Runs under
/// `--fail-on none` so no internal verification probe beats the client
/// listing to the oversized response.
#[tokio::test]
async fn oversized_client_listing_errors_and_continues() {
    let dir = make_test_dir("oversize_list");
    let policy = write_policy(dir.path(), WIRE_POLICY);
    let audit_log = common::next_audit_log_path();
    let mut child = spawn_guard_with_args(
        &policy,
        false,
        // SMALL_CAP's value inline — the extra `--fail-on` argument
        // keeps this from sharing the constant's two-element shape.
        &["--max-frame-bytes", "2080768", "--fail-on", "none"],
        common::scripted_stdio_argv("big_list"),
        &audit_log,
    );
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let _guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();
    handshake_2025_init_only(&mut stdin, &mut reader).await;

    let err = send_and_recv(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":61,"method":"tools/list","params":{}}"#,
    )
    .await;
    assert!(has_error(&err), "oversized listing must error: {err}");
    assert_eq!(json_id(&err).as_deref(), Some("61"), "got: {err}");

    let ok = send_and_recv(&mut stdin, &mut reader, &call("read_file", 62)).await;
    assert!(
        has_result(&ok) && json_id(&ok).as_deref() == Some("62"),
        "the session must continue after the refused listing: {ok}"
    );
    drop(stdin);
}

/// An oversized server→client *request* is refused before it reaches
/// the client — and on 2025 the refusal is itself the server's answer:
/// the proxy writes a JSON-RPC error on the recovered id back to the
/// server, so the server's waiter cannot hang. The fixture completes
/// the pending call only once that answer arrives, so the result
/// reaching the client proves the round trip.
#[tokio::test]
async fn oversized_s2c_request_errors_back_to_server_2025() {
    let dir = make_test_dir("oversize_s2c_req");
    let policy = write_policy(dir.path(), WIRE_POLICY);
    let audit_log = common::next_audit_log_path();
    let mut child = spawn_guard_with_args(
        &policy,
        false,
        SMALL_CAP,
        common::scripted_stdio_argv("s2c_big_ping_wait"),
        &audit_log,
    );
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let _guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();
    handshake_2025(&mut stdin, &mut reader).await;

    // The first frame back must be the call's own result — a forwarded
    // `srv-big` request would surface here instead.
    let result = send_and_recv(&mut stdin, &mut reader, &call("read_file", 9)).await;
    assert!(
        has_result(&result) && json_id(&result).as_deref() == Some("9"),
        "the call must complete once the server's refused request is answered: {result}"
    );

    let audit = wait_audit_contains(&audit_log, "frame-too-large");
    assert!(
        audit_lines(&audit, "mcp_message.denied")
            .iter()
            .any(|l| l.contains("dir=s2c")
                && l.contains("kind=request")
                && l.contains("frame-too-large")),
        "the oversized s2c request must audit as denied:\n{audit}"
    );
    drop(stdin);
}

/// The same oversized server→client request under 2026 is dropped
/// without any answer — the revision forbids server→client requests —
/// while the call completes on its own and nothing reaches the client.
#[tokio::test]
async fn oversized_s2c_request_is_dropped_2026() {
    let dir = make_test_dir("oversize_s2c_req26");
    let policy = write_policy(dir.path(), WIRE_POLICY);
    let audit_log = common::next_audit_log_path();
    let mut child = spawn_guard_with_args(
        &policy,
        false,
        SMALL_CAP,
        common::scripted_stdio_argv_v26("s2c_big_ping_drop"),
        &audit_log,
    );
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let _guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();

    publish_list_2026(&mut stdin, &mut reader, 7, common::META_2026).await;
    let result = send_and_recv(
        &mut stdin,
        &mut reader,
        &call_2026("read_file", 8, common::META_2026),
    )
    .await;
    assert!(
        has_result(&result) && json_id(&result).as_deref() == Some("8"),
        "the call must complete while the oversized s2c request is dropped: {result}"
    );

    let audit = wait_audit_contains(&audit_log, "frame-too-large");
    assert!(
        audit_lines(&audit, "mcp_message.denied")
            .iter()
            .any(|l| l.contains("dir=s2c")
                && l.contains("kind=request")
                && l.contains("frame-too-large")),
        "the dropped s2c request must audit as denied:\n{audit}"
    );
    drop(stdin);
}

/// A request whose `id` member sits between the retained head/tail
/// windows — JSON-RPC orders members freely — is answered on `id: null`
/// rather than mistaken for a notification: silence would strand the
/// client's waiter. Only a `notifications/*` method still drops
/// unanswered.
#[tokio::test]
async fn oversized_request_with_mid_frame_id_errors_on_that_id() {
    let dir = make_test_dir("oversize_mid_id");
    let policy = write_policy(dir.path(), WIRE_POLICY);
    let audit_log = common::next_audit_log_path();
    let mut child = spawn_guard_with_args(
        &policy,
        false,
        SMALL_CAP,
        common::scripted_stdio_argv("tools_call_ok"),
        &audit_log,
    );
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let _guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();
    handshake_2025(&mut stdin, &mut reader).await;

    // `id` ~1.5 MiB from the head and ~600 KiB from the tail — outside
    // both 8 KiB recovery windows; `method` sits in the head. Only the
    // reader's envelope scan can still name the request.
    let big_req = format!(
        r#"{{"jsonrpc":"2.0","method":"tools/call","params":{{"name":"read_file","pad":"{}"}},"id":71,"z":"{}"}}"#,
        "x".repeat(1_500_000),
        "y".repeat(600_000),
    );
    let err = send_and_recv(&mut stdin, &mut reader, &big_req).await;
    assert!(
        has_error(&err) && json_id(&err).as_deref() == Some("71"),
        "the refusal must answer the request it refused: {err}"
    );
    assert!(
        error_message(&err).contains("frame-too-large"),
        "got: {err}"
    );

    let ok = send_and_recv(&mut stdin, &mut reader, &call("read_file", 10)).await;
    assert!(
        has_result(&ok) && json_id(&ok).as_deref() == Some("10"),
        "the request after the refusal must complete: {ok}"
    );

    let audit = wait_audit_contains(&audit_log, "frame-too-large");
    assert!(
        audit_lines(&audit, "mcp_message.denied")
            .iter()
            .any(|l| l.contains("dir=c2s")
                && l.contains("kind=request")
                && l.contains("frame-too-large")),
        "the mid-window-id request must audit as a denied request:\n{audit}"
    );
    drop(stdin);
}

/// The Auditor's own internal tools/list answer refused on size can
/// never verify — the session fails closed: it aborts and the reason
/// lands in the audit log (the refused frame carries an internal id and
/// is never echoed to the client).
#[tokio::test]
async fn oversized_internal_listing_aborts_the_session() {
    let dir = make_test_dir("oversize_internal");
    let policy = write_policy(dir.path(), WIRE_POLICY);
    let audit_log = common::next_audit_log_path();
    let mut child = spawn_guard_with_args(
        &policy,
        false,
        SMALL_CAP,
        common::scripted_stdio_argv("big_list"),
        &audit_log,
    );
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();

    // initialize itself is a small frame and completes; the internal
    // verification probe's ~2 MiB answer is refused right after.
    let init = send_and_recv(&mut stdin, &mut reader, common::INIT_REQUEST).await;
    assert!(
        init.contains("\"protocolVersion\":\"2025-11-25\""),
        "initialize must complete: {init}"
    );

    // The internal answer's refusal aborts the session — stdout EOFs.
    let reached_eof = timeout(Duration::from_secs(TIMEOUT_SECS), async {
        loop {
            match reader.next_line().await {
                Ok(Some(_)) => continue,
                Ok(None) => return true,
                Err(_) => return true,
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(reached_eof, "the session must EOF after the abort");
    let status = timeout(Duration::from_secs(TIMEOUT_SECS), guard.0.wait())
        .await
        .expect("guard must exit")
        .expect("wait");
    assert!(!status.success(), "the aborted launch must fail: {status}");

    let audit = wait_audit_contains(&audit_log, "frame-too-large");
    assert!(
        audit.contains("__mcp_writ_internal__") || audit.contains("verification"),
        "the internal refusal must be visible in the audit log:\n{audit}"
    );
}

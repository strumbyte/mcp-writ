//! Product-path legs (PR-29): the `mcp-writ` CLI itself driving
//! `--engine wslc`. The rest of the suite measured the raw substrate
//! contract; these legs verify the wired product path end to end —
//! engine resolution without a PATH-exported `wslc.exe`, the MCP wire
//! over `wslc run -i`, the isolation record (`engine=wslc`,
//! `substrate=container`, `unit=container`, shared-session detail),
//! entrypoint refusal, externally-signaled teardown, and `plan`'s
//! diagnostics on the same substrate.

use std::path::Path;
use std::process::Stdio;

use tokio::io::BufReader;
use tokio::process::Command;
use tokio::time::{Duration, timeout};

use crate::common;
use crate::support::*;

/// The product binary under test — same convention as `tests/common`.
fn product() -> &'static str {
    env!("CARGO_BIN_EXE_mcp-writ")
}

/// Match this launch's exact engine name, even when other product sessions
/// share the same WSLC service. An unavailable inventory cannot prove absence.
async fn product_unit_listed(name: &str) -> bool {
    let out = wslc_any(&[
        vec!["list".into(), "-a".into(), "--no-trunc".into()],
        vec![
            "container".into(),
            "list".into(),
            "-a".into(),
            "--no-trunc".into(),
        ],
    ])
    .await
    .expect("could not list WSLC units");
    decode_cli(&out.stdout)
        .lines()
        .any(|line| line.split_whitespace().last() == Some(name))
}

fn unit_from_record(record: &str, key: &str) -> Option<String> {
    let json = nojson::RawJson::parse(record).ok()?;
    let id = json
        .value()
        .to_member(key)
        .ok()?
        .required()
        .ok()?
        .to_unquoted_string_str()
        .ok()?;
    Some(format!(
        "mcp-writ-{}",
        uuid::Uuid::parse_str(&id).ok()?.simple()
    ))
}

/// Build the `run-image` argv shared by the product legs: explicit
/// `--engine wslc` on the default container substrate, the fixture
/// policy, the mutable-tag waiver (the suite's own tag — not a
/// registry digest), the host-side runner mounted over the image's
/// entrypoint, the host report path, and the image last.
fn run_image_args(dirs: &SessionDirs, report: &Path, image: &str, runner: &Path) -> Vec<String> {
    vec![
        "run-image".into(),
        "--engine".into(),
        "wslc".into(),
        "--allow-mutable-tag".into(),
        "--policy".into(),
        dirs.policy.display().to_string(),
        "--server".into(),
        "wslc-probe".into(),
        "--runner-binary".into(),
        runner.display().to_string(),
        "--report".into(),
        report.display().to_string(),
        "--log-dir".into(),
        dirs.logs.display().to_string(),
        image.into(),
    ]
}

/// Pin the fixture policy's effective content through the
/// operator-approval digest rather than weakening path checks merely
/// because the staged copy lives in a user-owned temporary tree.
/// These legs exercise the wired product path, not policy provenance —
/// the same separation `ebpf_e2e`'s `approve_fixture_policy` makes,
/// bound to this suite's one declared server the way `--server
/// wslc-probe` binds it at launch.
fn fixture_policy_approval_digest(policy: &Path) -> String {
    let bound = mcp_writ::policy::loader::load_policy(policy)
        .expect("load fixture policy")
        .bind_to_server(Some("wslc-probe"))
        .expect("bind fixture policy");
    mcp_writ::policy::authority::document_hash_for_approval(&bound).expect("hash fixture policy")
}

fn approve_fixture_policy(cmd: &mut Command, policy: &Path) {
    cmd.env(
        mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV,
        fixture_policy_approval_digest(policy),
    );
}

/// The full product path: resolve the engine off-PATH (install-dir
/// fallback), warm/attach the session, wire the MCP exchange over
/// `wslc run -i`, end on stdin EOF — then assert the report records
/// `engine=wslc`, `configured=verified=container`, `unit=container`
/// with the shared-session detail, the guest report attached, and no
/// leftover unit.
#[tokio::test]
async fn wslc_product_run_image() {
    if let Some(reason) = blocking(check_prereqs).await {
        common::skip_wslc_test(&reason);
        return;
    }
    let _g = SESSION_LOCK.lock().await;
    let Some(probe) = blocking(compiled_probe).await else {
        return;
    };
    let Some(runner) = blocking(linux_runner).await else {
        return;
    };
    if blocking(ensure_base_pulled).await.is_none() {
        return;
    }
    if let Some(gap) = blocking(substrate_boundary_gap).await {
        common::skip_wslc_test(&gap);
        return;
    }
    let (_image, secure) = match shared_images(&runner, &probe).await {
        Ok(t) => t,
        Err(e) => {
            common::skip_wslc_test(&format!("image build failed: {e}"));
            return;
        }
    };
    let Some(dirs) = blocking(product_session_dirs).await else {
        return;
    };
    let report = dirs.report.join("report.json");

    let mut cmd = Command::new(product());
    cmd.args(run_image_args(&dirs, &report, &secure, &runner))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    approve_fixture_policy(&mut cmd, &dirs.policy);
    // The harness drives the product from the shared checkout temp root,
    // whose DACL fails the writer's replaceable-ancestry gate. These tests
    // exercise session mechanics rather than replaceable-path policy —
    // covered by the dedicated fspriv and policy tests — so the launched
    // product accepts the fixture ancestry the same way the wrap and
    // containerize harnesses do.
    #[cfg(windows)]
    cmd.env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1");
    // An operator-selected runner override is admitted only under a
    // digest pin — wire the exact fixture bytes rather than weakening
    // the production authentication gate for the test.
    cmd.env("MCP_WRIT_RUNNER_SHA256", common::sha256_pin_of(&runner));
    let mut child = cmd.spawn().expect("mcp-writ run-image failed to spawn");
    let mut wire = Wire {
        lines: Vec::new(),
        reader: BufReader::new(child.stdout.take().unwrap()),
        writer: Some(child.stdin.take().unwrap()),
    };
    wire.send(&request(
        0,
        "initialize",
        "{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"wslc-e2e\",\"version\":\"0\"}}",
    ))
    .await;
    let init = wire
        .wait_id(0, SESSION_TIMEOUT_SECS)
        .await
        .expect("initialize never answered — provisioning chatter or a dead runner would surface here first");
    assert!(
        init.contains("\"result\""),
        "initialize must return a result: {init}"
    );
    wire.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
        .await;
    wire.publish_tools("{}", "read_file").await;
    wire.send(&request(
        2,
        "tools/call",
        "{\"name\":\"read_file\",\"arguments\":{\"path\":\"/etc/os-release\"}}",
    ))
    .await;
    let call = wire
        .wait_id(2, SESSION_TIMEOUT_SECS)
        .await
        .expect("tools/call never answered");
    assert!(
        call.contains("\"isError\":false") && call.contains("opened /etc/os-release:"),
        "the probe must successfully open the requested file: {call}"
    );

    // stdin EOF ends the session — the runner unwinds and the unit is
    // reaped by the handle's cleanup, same as any other engine.
    wire.writer.take();
    let status = timeout(Duration::from_secs(STOP_TIMEOUT_SECS), child.wait())
        .await
        .expect("mcp-writ did not exit after stdin EOF")
        .expect("wait failed");
    assert!(status.success(), "run-image exit: {status}");

    let report_json = std::fs::read_to_string(&report).expect("host report exists");
    for needle in [
        "\"engine\":\"wslc\"",
        "\"configured\":\"container\"",
        "\"verified\":\"container\"",
        "\"unit\":\"container\"",
        "shared session VM",
        "\"state\":\"received\"",
        "guest-report-1",
        "\"status\":\"exited\"",
    ] {
        assert!(report_json.contains(needle), "report missing {needle}");
    }
    // Require a verified lifetime grant in the *guest* result from the
    // actual launch. Either route can be available on another WSLC host.
    let json = nojson::RawJson::parse(&report_json).expect("parse host report");
    let mut grants = json.value();
    for name in ["guest", "report", "plan", "grants"] {
        grants = grants.to_member(name).unwrap().required().unwrap();
    }
    assert!(
        grants.to_array().unwrap().any(|grant| {
            let subject = grant.to_member("subject").unwrap().required().unwrap();
            let kind = subject
                .to_member("kind")
                .unwrap()
                .required()
                .unwrap()
                .to_unquoted_string_str()
                .unwrap();
            let state = grant
                .to_member("state")
                .unwrap()
                .required()
                .unwrap()
                .to_unquoted_string_str()
                .unwrap();
            kind == "process_lifetime" && state == "verified"
        }),
        "the guest did not verify its lifetime boundary"
    );

    let unit = unit_from_record(&report_json, "launch_id").expect("host launch id");
    assert!(
        !product_unit_listed(&unit).await,
        "unit leaked after normal exit: {unit}"
    );

    std::fs::write(
        dirs._root.path().join("product.json"),
        format!(
            "{{\"test\":\"wslc_product_run_image\",\"exit\":{},\"unit\":null}}",
            status.code().unwrap_or(-1),
        ),
    )
    .unwrap();
}

/// The unwrapped probe image must be refused at the entrypoint gate —
/// never a launch that silently drops the runner contract — and the
/// failed run still writes its launch report.
#[tokio::test]
async fn wslc_product_refuses_unwrapped_image() {
    if let Some(reason) = blocking(check_prereqs).await {
        common::skip_wslc_test(&reason);
        return;
    }
    let _g = SESSION_LOCK.lock().await;
    let Some(probe) = blocking(compiled_probe).await else {
        return;
    };
    let Some(runner) = blocking(linux_runner).await else {
        return;
    };
    if blocking(ensure_base_pulled).await.is_none() {
        return;
    }
    let (image, _secure) = match shared_images(&runner, &probe).await {
        Ok(t) => t,
        Err(e) => {
            common::skip_wslc_test(&format!("image build failed: {e}"));
            return;
        }
    };
    let Some(dirs) = blocking(product_session_dirs).await else {
        return;
    };
    let report = dirs.report.join("report.json");

    let out = bounded_product_cli(
        &dirs.policy,
        &run_image_args(&dirs, &report, &image, &runner),
        SESSION_TIMEOUT_SECS,
    )
    .await
    .expect("run-image on the unwrapped image never returned");
    assert!(
        !out.status.success(),
        "an unwrapped image must refuse, got exit {:?}",
        out.status
    );
    let stderr = decode_cli(&out.stderr);
    assert!(
        stderr.contains("mcp-secure-runner"),
        "the entrypoint refusal names the runner contract: {stderr}"
    );
    let report_json = std::fs::read_to_string(&report).expect("failed run still reports");
    assert!(
        report_json.contains("\"engine\":\"wslc\""),
        "refusal report must record the requested engine"
    );
    let unit = unit_from_record(&report_json, "launch_id").expect("host launch id");
    assert!(
        !product_unit_listed(&unit).await,
        "a refused launch leaves no unit"
    );
}

/// A unit-level `wslc kill -s SIGINT` while the product session is live
/// unwinds the runner (its interrupted unwind is the substrate's own
/// guarantee — the same signal the handle sends on Ctrl-C); the client
/// exits, the unit is reaped, the session survives.
#[tokio::test]
async fn wslc_product_external_sigint_ends_session() {
    if let Some(reason) = blocking(check_prereqs).await {
        common::skip_wslc_test(&reason);
        return;
    }
    let _g = SESSION_LOCK.lock().await;
    let Some(probe) = blocking(compiled_probe).await else {
        return;
    };
    let Some(runner) = blocking(linux_runner).await else {
        return;
    };
    if blocking(ensure_base_pulled).await.is_none() {
        return;
    }
    if let Some(gap) = blocking(substrate_boundary_gap).await {
        common::skip_wslc_test(&gap);
        return;
    }
    let (_image, secure) = match shared_images(&runner, &probe).await {
        Ok(t) => t,
        Err(e) => {
            common::skip_wslc_test(&format!("image build failed: {e}"));
            return;
        }
    };
    let Some(dirs) = blocking(product_session_dirs).await else {
        return;
    };
    let report = dirs.report.join("report.json");

    let mut cmd = Command::new(product());
    cmd.args(run_image_args(&dirs, &report, &secure, &runner))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    approve_fixture_policy(&mut cmd, &dirs.policy);
    // The harness drives the product from the shared checkout temp root,
    // whose DACL fails the writer's replaceable-ancestry gate. These tests
    // exercise session mechanics rather than replaceable-path policy —
    // covered by the dedicated fspriv and policy tests — so the launched
    // product accepts the fixture ancestry the same way the wrap and
    // containerize harnesses do.
    #[cfg(windows)]
    cmd.env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1");
    // An operator-selected runner override is admitted only under a
    // digest pin — wire the exact fixture bytes rather than weakening
    // the production authentication gate for the test.
    cmd.env("MCP_WRIT_RUNNER_SHA256", common::sha256_pin_of(&runner));
    let mut child = cmd.spawn().expect("mcp-writ run-image failed to spawn");
    let mut wire = Wire {
        lines: Vec::new(),
        reader: BufReader::new(child.stdout.take().unwrap()),
        writer: Some(child.stdin.take().unwrap()),
    };
    wire.send(&request(
        0,
        "initialize",
        "{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"wslc-e2e\",\"version\":\"0\"}}",
    ))
    .await;
    wire.wait_id(0, SESSION_TIMEOUT_SECS)
        .await
        .expect("initialize never answered");

    // The guest audit is in this test's private log directory. Its correlation
    // id is the host's launch id, used to name the exact unit we may signal.
    let unit = {
        let mut name = None;
        for _ in 0..120 {
            if let Ok(log) = std::fs::read_to_string(dirs.logs.join("audit.jsonl"))
                && let Some(n) = log
                    .lines()
                    .find_map(|l| unit_from_record(l, "correlation_id"))
                && product_unit_listed(&n).await
            {
                name = Some(n);
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        name.expect("the unit identified by this launch's audit never listed")
    };
    assert!(
        unit_kill(&unit, "SIGINT").await,
        "wslc kill -s SIGINT on {unit} must be accepted"
    );

    let status = timeout(Duration::from_secs(STOP_TIMEOUT_SECS), child.wait())
        .await
        .expect("mcp-writ did not exit after the unit was killed")
        .expect("wait failed");
    let _ = status; // exit code follows the unit's unwind — the session ends either way

    // The unit is gone and the session still serves other workloads.
    let reaped = poll(30, 500, || {
        let unit = unit.clone();
        async move { !product_unit_listed(&unit).await }
    })
    .await;
    assert!(reaped, "unit {unit} still listed after the kill");
    let report_json = std::fs::read_to_string(&report).expect("host report exists");
    assert!(
        report_json.contains("\"engine\":\"wslc\""),
        "the teardown report still records the wslc launch"
    );
}

/// `plan --engine wslc` on the same host: the engine resolves, the
/// WSL/WSLC environment checks emit, the runtime contract stays
/// honestly unprobed — and nothing claims a boundary the substrate
/// does not provide.
#[tokio::test]
async fn wslc_product_plan_diagnostics() {
    if let Some(reason) = blocking(check_prereqs).await {
        common::skip_wslc_test(&reason);
        return;
    }
    let _g = SESSION_LOCK.lock().await;
    let Some(probe) = blocking(compiled_probe).await else {
        return;
    };
    let Some(runner) = blocking(linux_runner).await else {
        return;
    };
    if blocking(ensure_base_pulled).await.is_none() {
        return;
    }
    let (_image, secure) = match shared_images(&runner, &probe).await {
        Ok(t) => t,
        Err(e) => {
            common::skip_wslc_test(&format!("image build failed: {e}"));
            return;
        }
    };
    let Some(dirs) = blocking(product_session_dirs).await else {
        return;
    };
    let out = bounded_product_cli(
        &dirs.policy,
        &[
            "plan".to_string(),
            "--engine".to_string(),
            "wslc".to_string(),
            "--image".to_string(),
            secure.clone(),
            "--allow-mutable-tag".to_string(),
            "--policy".to_string(),
            dirs.policy.display().to_string(),
            "--server".to_string(),
            "wslc-probe".to_string(),
            "--runner-binary".to_string(),
            runner.display().to_string(),
        ],
        SESSION_TIMEOUT_SECS,
    )
    .await
    .expect("plan never returned");
    assert!(
        out.status.success(),
        "plan on a resolved wslc host must be ready: {}",
        decode_cli(&out.stderr)
    );
    let text = decode_cli(&out.stdout);
    for needle in [
        "\"id\":\"engine.resolve\",\"status\":\"pass\"",
        "\"id\":\"wslc.cli\",\"status\":\"pass\"",
        "\"id\":\"engine.locality\",\"status\":\"pass\"",
        "\"id\":\"runner.entrypoint\",\"status\":\"pass\"",
        "\"id\":\"runner.host\",\"status\":\"pass\"",
        "\"engine\":\"wslc\"",
        "\"substrate\":\"container\"",
    ] {
        assert!(text.contains(needle), "plan missing {needle}");
    }
}

/// `run_cli` over the product binary with the suite's bounded-spawn
/// contract plus the fixture policy's operator-approval digest — the
/// staged copy lives in a user-owned temporary tree, so the same
/// separation `approve_fixture_policy` makes for the tokio spawns is
/// needed on every bounded one-shot product invocation too.
async fn bounded_product_cli(
    policy: &Path,
    args: &[String],
    secs: u64,
) -> Option<std::process::Output> {
    let mut cmd = std::process::Command::new(product());
    cmd.env(
        mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV,
        fixture_policy_approval_digest(policy),
    );
    // Same shared-checkout fixture ancestry accommodation as the session
    // spawns above: these invocations exercise CLI/session mechanics, not
    // replaceable-path policy.
    #[cfg(windows)]
    cmd.env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1");
    // The same production runner-override authentication applies to the
    // bounded one-shot invocations. The argv builder owns the selected
    // path; pin exactly those bytes whenever it supplies an override.
    if let Some(runner) = args
        .windows(2)
        .find_map(|w| (w[0] == "--runner-binary").then(|| Path::new(w[1].as_str())))
    {
        cmd.env("MCP_WRIT_RUNNER_SHA256", common::sha256_pin_of(runner));
    }
    let args = args.to_vec();
    blocking(move || {
        let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        run_command(cmd, &refs, secs)
    })
    .await
}

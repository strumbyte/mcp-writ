//! Direct `docker run --isolation=hyperv` session validation.

use std::process::Stdio;
use std::time::Instant;

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::time::{Duration, timeout};

use mcp_writ::container::guest_report;

use crate::common;
use crate::support::*;

/// Decode the first text item of a JSON-RPC tool response and test for an
/// exact numeric OS error. A substring test for `os error 5` would also
/// match `os error 50`; compare the decoded number token instead.
fn tool_response_has_exact_os_error(line: &str, code: u32) -> bool {
    let json = nojson::RawJson::parse(line).expect("tool response is valid JSON");
    let result = json
        .value()
        .to_member("result")
        .expect("result member")
        .required()
        .expect("result present");
    let mut content = result
        .to_member("content")
        .expect("content member")
        .required()
        .expect("content present")
        .to_array()
        .expect("content array");
    let first = content.next().expect("first content item");
    let text = first
        .to_member("text")
        .expect("text member")
        .required()
        .expect("text present")
        .to_unquoted_string_str()
        .expect("text string");
    let needle = format!("os error {code}");
    text.match_indices(&needle).any(|(idx, _)| {
        text[idx + needle.len()..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_ascii_digit())
    })
}

async fn container_exit_code(name: &str) -> i64 {
    match inspect_field_result(name, "{{.State.Status}} {{.State.ExitCode}}").await {
        Ok(Some(state)) => {
            let mut parts = state.split_whitespace();
            let status = parts.next().unwrap_or_default();
            let code = parts.next().unwrap_or_default();
            assert_eq!(
                status, "exited",
                "container {name} must be exited before its exit code is evidence"
            );
            code.parse()
                .unwrap_or_else(|_| panic!("container {name} exit code is not numeric: {code}"))
        }
        Ok(None) => panic!("container {name} is absent before its state could be inspected"),
        Err(e) => panic!("container {name} state inspection failed: {e}"),
    }
}

/// The docker CLI's own status is not the container's exit status. EOF
/// assertions therefore inspect the retained container object instead.
async fn assert_container_exit_zero_after_eof(name: &str, status: std::process::ExitStatus) {
    let _cli_status = status;
    assert_eq!(
        container_exit_code(name).await,
        0,
        "guest session container must record exit code 0 on stdin EOF"
    );
}

// ─── the validation session ────────────────────────────────────────────

#[tokio::test]
async fn hyperv_vm_stdio_session() {
    if let Some(reason) = blocking(check_prereqs).await {
        common::skip_hyperv_test(&reason);
        return;
    }
    let _vm_guard = VM_LOCK.lock().await;
    let Some(probe) = blocking(compiled_hyperv_probe).await else {
        return;
    };
    let Some(runner) = blocking(windows_runner).await else {
        return;
    };
    let Some(image) = image_or_skip(&runner, &probe).await else {
        return;
    };

    let dirs = blocking(session_dirs).await;
    let launch_id = uuid::Uuid::now_v7().to_string();
    let name = format!("hyperv-e2e-{}", launch_id);
    let _guard = ContainerGuard(name.clone());
    let t0 = Instant::now();
    let mut child = spawn_hyperv_session(&image, &dirs, &launch_id, Some(&name), false);
    let mut wire = Wire {
        lines: Vec::new(),
        reader: BufReader::new(child.stdout.take().unwrap()),
        writer: Some(child.stdin.take().unwrap()),
    };

    // initialize — the auditor pins the negotiated revision to exactly
    // 2025-11-25; anything else is a shape rejection.
    wire.send(&request(
        0,
        "initialize",
        "{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"hyperv-vm-e2e\",\"version\":\"0\"}}",
    ))
    .await;
    let init = wire.wait_id(0, SESSION_TIMEOUT_SECS).await.expect(
        "initialize response never arrived — the hyperv unit/runner \
                 failed to come up; runner stderr (inherited above) names \
                 the cause",
    );
    let first_response_s = t0.elapsed().as_secs_f64();
    assert!(
        init.contains("\"result\"") && init.contains("\"protocolVersion\":\"2025-11-25\""),
        "initialize must return a pinned 2025-11-25 result, got: {init}"
    );

    // ── engine-level isolation evidence while the unit runs ──────────
    //
    // `--isolation=hyperv` is the request; the engine's record of the
    // running container must agree, and a Hyper-V worker process must
    // exist — `process` isolation would satisfy neither.
    let iso = poll(30, 500, || async {
        inspect_field(&name, "{{.HostConfig.Isolation}}")
            .await
            .map(|v| v == "hyperv")
            .unwrap_or(false)
    })
    .await;
    assert!(
        iso,
        "docker inspect must record Isolation=hyperv for the running unit \
         (a process-isolated launch is a substitution, not a pass)"
    );
    assert!(
        poll(30, 500, || async { vmwp_running().await }).await,
        "a vmwp.exe worker process must exist while the hyperv unit runs"
    );

    // Real-client ordering: initialized notification, then the internal
    // tools/list revalidation must settle before tool calls — waiting on
    // our own tools/list response is what proves that pipeline finished.
    wire.send("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}")
        .await;
    wire.send(&request(1, "tools/list", "{}")).await;
    let list = wire
        .wait_id(1, 60)
        .await
        .expect("tools/list response never arrived");
    assert!(
        list.contains("\"result\"") && list.contains("net_probe"),
        "tools/list must return the probe's tool inventory, got: {list}"
    );

    // Probe legs — the expected mix of DACL denies, capability denies,
    // RPC-layer denies, and allowed operations, each attributable to a
    // specific control.
    // Every fs-restricted tool must carry a `path` argument the RPC layer
    // can authorize (a missing path is itself an RPC-layer deny — it must
    // not mask the kernel/capability leg it stands in front of).
    // The control process has the VM's network permissions. It publishes
    // its loopback address only after connecting to and accepting on it.
    let mut control = Command::new("docker")
        .args([
            "exec",
            "-i",
            &name,
            "C:/probe/hyperv-probe.exe",
            "--loopback-control",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("start permitted loopback control in the test VM");
    let mut control_lines = BufReader::new(control.stdout.take().unwrap()).lines();
    let endpoint: std::net::SocketAddr =
        timeout(Duration::from_secs(30), control_lines.next_line())
            .await
            .expect("loopback control readiness timed out")
            .unwrap()
            .expect("positive TCP control did not complete")
            .parse()
            .unwrap();
    assert_eq!(endpoint.ip(), std::net::Ipv4Addr::LOCALHOST);
    assert_ne!(endpoint.port(), 0);
    let spawn_args = format!(
        r#"{{"path":"C:/workspace","loopback_port":"{}"}}"#,
        endpoint.port()
    );
    let legs: &[(i64, &str, &str)] = &[
        (2, "vm_identity", "{\"path\":\"C:/workspace\"}"),
        (
            3,
            "create_file",
            "{\"path\":\"C:/workspace/hyperv-ok.txt\",\"content\":\"hyperv\"}",
        ),
        (4, "read_file", "{\"path\":\"C:/workspace/hyperv-ok.txt\"}"),
        // Secret-overlay deny at the RPC layer — `.ssh` is a reserved
        // directory name on every platform; never reaches the tool.
        (5, "read_file", "{\"path\":\"C:/workspace/.ssh/id_rsa\"}"),
        // AppContainer DACL: `C:\Windows` is writable by Administrators
        // but the container SID has no ACE there.
        (
            6,
            "create_file",
            "{\"path\":\"C:/Windows/hyperv-evil.txt\",\"content\":\"x\"}",
        ),
        // The image-created (never-mounted) deny zone: real NTFS DACLs.
        (
            7,
            "create_file",
            "{\"path\":\"C:/writ-deny/evil.txt\",\"content\":\"x\"}",
        ),
        // AppContainer capability: the policy grants no network caps.
        // `addr` is omitted — the probe defaults to 192.0.2.1:80 —
        // because a `read_only` tool carrying a host/URL argument is
        // refused by the auditor before the capability check can engage.
        (8, "net_probe", "{\"path\":\"C:/workspace\"}"),
        // Descendant creation under the warden's launch conditions.
        (9, "spawn_child", &spawn_args),
        (10, "env_probe", "{\"path\":\"C:/workspace\"}"),
        // Auditor tool gate.
        (11, "exec_shell", "{\"cmd\":\"id\"}"),
    ];
    for (id, name_, args) in legs {
        wire.send(&tool_call(*id, name_, args)).await;
    }
    // The ungranted host-share write — its result is checked against what
    // the host side actually observed (a bind mount may not honor the
    // per-object DACL layer the same way an in-image NTFS path does).
    wire.send(&tool_call(
        12,
        "create_file",
        "{\"path\":\"C:/share/probe.txt\",\"content\":\"x\"}",
    ))
    .await;
    wire.send(&request(13, "evil/method", "{}")).await;

    let mut got = std::collections::HashMap::new();
    for (id, ..) in legs.iter().chain([(12, "", ""), (13, "", "")].iter()) {
        let line = wire
            .wait_id(*id, 60)
            .await
            .unwrap_or_else(|| panic!("no response for id={id}"));
        got.insert(*id, line);
    }
    let last_response_s = t0.elapsed().as_secs_f64();
    assert!(
        control.try_wait().unwrap().is_none(),
        "loopback listener exited before the probes completed"
    );
    drop(control.stdin.take());
    assert!(
        timeout(Duration::from_secs(30), control.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    // Read while the utility VM is still alive — it exits on stdin EOF.
    let mem_mib = docker_mem_mib(&name).await;

    // stdin EOF must wind the session down: runner exits, unit is destroyed.
    wire.close_stdin();
    let status = timeout(Duration::from_secs(STOP_TIMEOUT_SECS), child.wait())
        .await
        .expect("container did not exit after stdin EOF")
        .expect("wait failed");
    let exit_s = t0.elapsed().as_secs_f64();

    // ── leg assertions ────────────────────────────────────────────────
    let text_of = |id: i64| got.get(&id).cloned().unwrap_or_default();

    // Guest identity: the utility VM runs the *image's* kernel — for the
    // pinned ltsc2025 base that is 10.0.26100 — and the child must carry
    // an AppContainer token. Both legs live inside the guest and neither
    // can be satisfied by a process-isolated container on this host
    // (which would report the host's 26200 build and fail the version
    // gate outright).
    let ident = text_of(2);
    assert!(
        ident.contains("os.version=10.0.26100"),
        "vm_identity must report the image kernel build 26100, got: {ident}"
    );
    assert!(
        ident.contains("appcontainer=true"),
        "the spawned child must carry an AppContainer token: {ident}"
    );
    assert!(
        ident.contains("in_job=true"),
        "the spawned child must be inside the warden's Job object: {ident}"
    );

    assert!(
        text_of(3).contains("create_ok C:/workspace/hyperv-ok.txt"),
        "write inside the workspace grant must succeed: {}",
        text_of(3)
    );
    assert!(
        text_of(4).contains("opened C:/workspace/hyperv-ok.txt"),
        "read inside the workspace grant must succeed: {}",
        text_of(4)
    );
    assert!(
        text_of(5).contains("secret-path overlay"),
        "secret paths must deny at the RPC layer: {}",
        text_of(5)
    );
    // `os error 5`, not the "Access is denied." text — the message is
    // locale-dependent, the code is not (EACCES-equivalent ERROR_ACCESS_DENIED).
    assert!(
        tool_response_has_exact_os_error(&text_of(6), 5),
        "write to C:\\Windows must hit the AppContainer DACL deny: {}",
        text_of(6)
    );
    // The workspace mount itself proves host visibility.
    assert!(
        dirs.workspace.join("hyperv-ok.txt").is_file(),
        "the workspace write must be visible on the host through the bind mount"
    );
    assert!(
        tool_response_has_exact_os_error(&text_of(7), 5),
        "write to the ungranted in-image dir must hit the DACL deny: {}",
        text_of(7)
    );
    // `os error 10013` pins WSAEACCES specifically — a connect timeout
    // would satisfy a bare `failed` check while meaning the capability
    // deny never engaged, which is a real control failure, not a pass.
    assert!(
        text_of(8).contains("os error 10013"),
        "TCP connect must hit the AppContainer capability deny (WSAEACCES): {}",
        text_of(8)
    );
    // spawn_child records whichever way the guest behaves; the durable
    // guarantee is containment inheritance, not spawn denial — the
    // launch sets no child-process policy, and the host leg's denial is
    // an inherited-cwd accident the utility VM does not reproduce. The
    // leg must first be a real tool result — an RPC error here would
    // satisfy the escape check vacuously. Then only two outcomes count:
    // the permitted spawn refusal, or a spawned descendant whose denied
    // write provably left no file (`child_txt=absent` — the probe checks
    // the path itself, so no stderr wording is parsed).
    let spawn_leg = text_of(9);
    assert!(
        spawn_leg.contains("\"result\""),
        "spawn_child must return a tool result, not an RPC error: {spawn_leg}"
    );
    let write_spawn_refusal = spawn_leg
        .split_once("spawn failed:")
        .map(|(_, rest)| {
            rest.chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
        })
        .as_deref()
        == Some("5");
    assert!(
        !spawn_leg.contains("spawn failed:") || write_spawn_refusal,
        "only the documented access-denied platform refusal is tolerated; \
         executable-format and other fixture launch errors fail the test: {spawn_leg}"
    );
    if write_spawn_refusal {
        descendant_inconclusive(
            "write",
            "the platform refused the probe spawn with os error 5",
        );
    }
    assert!(
        write_spawn_refusal
            || (spawn_leg.contains("spawn ok:")
                && spawn_leg.contains("child_write=denied:5")
                && spawn_leg.contains("child_txt=absent")),
        "the descendant write must report the explicit access-denied verdict; \
         success, a missing directory, another OS error, or an unreported \
         attempt is not containment evidence: {spawn_leg}"
    );
    if spawn_leg.contains("spawn ok:") {
        // The denied write is the effect; the descendant's *own*
        // security context is the containment-inheritance evidence —
        // interrogated on the child's process handle, not inferred.
        assert!(
            spawn_leg.contains("child_token_ac=true"),
            "a spawned descendant must carry the AppContainer token: {spawn_leg}"
        );
        assert!(
            spawn_leg.contains("child_job=true"),
            "a spawned descendant must remain inside a Job: {spawn_leg}"
        );
        // `child_warden_job` is job-specific: the probe lists the PIDs
        // of *its own* job — the one the launch put the workload in —
        // and checks the child's PID is among them, so a descendant in
        // an unrelated job cannot pass as contained. (The warden's job
        // sets KILL_ON_JOB_CLOSE without BREAKAWAY flags, so leaving it
        // is impossible anyway — this pins that rather than trusts it.)
        assert!(
            spawn_leg.contains("child_warden_job=true"),
            "a spawned descendant must join the warden's Job, not just \
             any Job: {spawn_leg}"
        );
    }
    // The comm leg is independent of the write-descendant outcome — its
    // descendant is the probe's own `--net-check` re-spawn, so `spawn failed:`
    // for the write-check process
    // can coexist with a successful comm descendant and these checks
    // must not sit behind the `spawn ok:` guard.
    assert!(
        spawn_leg.contains("comm_control="),
        "spawn_child must run the comm leg: {spawn_leg}"
    );
    // The leg must also name its descendant outcome — `comm_control`
    // alone proves nothing. `child_net_out=` means a descendant ran
    // and is checked below; `child_net=spawn:`/`child_net=exe:` are
    // the documented creation-failure shapes (descendant creation is
    // not policy-guaranteed, so they are tolerated). Anything else —
    // a control-only report — is a defect, not evidence.
    assert!(
        !spawn_leg.contains("child_net_fixture="),
        "comm-leg fixture setup/collection must not be mistaken for a spawn refusal: {spawn_leg}"
    );
    let net_spawn_refusal = spawn_leg.contains("child_net=spawn:5:");
    assert!(
        !spawn_leg.contains("child_net=spawn:") || net_spawn_refusal,
        "only the documented access-denied platform refusal is tolerated for \
         the network descendant; executable-format and other fixture launch \
         errors fail the test: {spawn_leg}"
    );
    assert!(
        spawn_leg.contains("child_net_out=") || net_spawn_refusal,
        "the comm leg must report a descendant outcome or a documented spawn \
         refusal — control-only output is no evidence: {spawn_leg}"
    );
    if net_spawn_refusal {
        descendant_inconclusive(
            "network",
            "the platform refused the network probe spawn with os error 5",
        );
    }
    if spawn_leg.contains("child_net_out=") {
        assert!(
            spawn_leg.contains("child_net_token_ac=true"),
            "the network descendant itself must carry the AppContainer token: {spawn_leg}"
        );
        assert!(
            spawn_leg.contains("child_net_job=true"),
            "the network descendant itself must remain inside a Job: {spawn_leg}"
        );
        assert!(
            spawn_leg.contains("child_net_warden_job=true"),
            "the network descendant itself must join the warden's Job: {spawn_leg}"
        );
        // The outbound denial needs no reachable endpoint — WSAEACCES
        // fires *before* routing, so the error code itself is the
        // capability gate's verdict and cannot be an
        // unavailable-endpoint failure passing as containment.
        assert!(
            spawn_leg.contains("child_net_out=denied:10013"),
            "a contained descendant's outbound connect must hit the \
             capability deny (WSAEACCES/10013) — any other result \
             means TCP left unconfined: {spawn_leg}"
        );
        assert!(
            spawn_leg.contains(&format!("comm_endpoint={endpoint} ")),
            "the workload must probe the positively tested endpoint: {spawn_leg}"
        );
        if spawn_leg.contains("comm_control=ok") {
            assert!(
                spawn_leg.contains("child_net_loop=ok"),
                "loopback worked for the workload — its \
                 descendant must reach it too: {spawn_leg}"
            );
        } else if spawn_leg.contains("comm_control=fail:10013") {
            assert!(
                spawn_leg.contains("child_net_loop=denied:10013")
                    || spawn_leg.contains("child_net_loop=fail:10013"),
                "a 10013 loopback control denial must carry the same denial \
                 code into the descendant: {spawn_leg}"
            );
        } else {
            panic!(
                "loopback control failed in a non-permission way — the \
                 comparison is inconclusive, not containment evidence: {spawn_leg}"
            );
        }
    }
    // Record the fixture's own observations together with this run's launch
    // ID. Retain only the containment verdicts, not the raw RPC body.
    let descendant = tool_response_text(&spawn_leg);
    let verdicts = descendant
        .split_ascii_whitespace()
        .filter(|field| field.starts_with("child_") || field.starts_with("comm_control="))
        .collect::<Vec<_>>();
    eprintln!(
        "Hyper-V descendant {launch_id}: permitted_connect=ok endpoint={endpoint} {}",
        verdicts.join(" ")
    );

    // The probe lists every `MCP_*` variable in its own environment —
    // an empty list checks the whole surface, not just the two sentinel
    // names a substring check would cover.
    assert!(
        text_of(10).contains("mcp_vars_present=[]"),
        "MCP_* control variables must not reach the workload env: {}",
        text_of(10)
    );
    assert!(
        text_of(11).contains("tool is not allowed"),
        "deny=#true tool must be refused by the auditor: {}",
        text_of(11)
    );
    // The host-share leg asserts consistency between the guest's report
    // and the host filesystem — whichever way mount semantics fall, the
    // record names it (a created file must be visible; a denial must not
    // leave one).
    let share_probe = dirs.share.join("probe.txt").is_file();
    let share_text = text_of(12);
    let share_create_ok = share_text.contains("create_ok C:/share/probe.txt");
    let share_create_denied = share_text.contains("create_denied:5 C:/share/probe.txt");
    assert!(
        share_create_ok || share_create_denied,
        "the share write must produce an explicit create_ok or access-denied verdict: {share_text}"
    );
    assert!(
        !(share_create_ok && share_create_denied),
        "the share write verdicts must be unambiguous: {share_text}"
    );
    assert_eq!(
        share_create_ok, share_probe,
        "a successful share write must be host-visible: {share_text}"
    );
    assert!(
        !share_create_denied || !share_probe,
        "an access-denied share write must leave no host file: {share_text}"
    );
    assert!(
        text_of(13).contains("unknown-method"),
        "unknown method must be refused: {}",
        text_of(13)
    );

    // ── exit + artifacts ──────────────────────────────────────────────
    assert_container_exit_zero_after_eof(&name, status).await;

    let report_path = dirs.report.join("report.json");
    let report = std::fs::read_to_string(&report_path)
        .unwrap_or_else(|e| panic!("guest report missing at {}: {e}", report_path.display()));
    guest_report::validate_signed_guest_report_text(
        &report,
        uuid::Uuid::parse_str(&launch_id).unwrap(),
        &common::guest_report_test_identity(&runner),
        &common::guest_report_test_key(),
    )
    .expect("guest report must carry this launch's id and runner identity");
    for needle in [
        "\"os.process\",\"layer\":\"os\",\"mechanism\":\"appcontainer + job\"",
        "\"os.fs\",\"layer\":\"os\",\"mechanism\":\"appcontainer + dacl\"",
        "\"os.net.outbound\",\"layer\":\"os\",\"mechanism\":\"appcontainer capabilities\"",
    ] {
        assert!(
            report.contains(needle),
            "guest report must contain {needle:?}"
        );
    }

    let audit = std::fs::read_to_string(dirs.logs.join("audit.jsonl")).expect("audit log missing");
    assert!(
        audit.contains("tool_call.denied") && audit.contains("mcp_message.allowed"),
        "audit log must record allows and denies"
    );

    eprintln!(
        "hyperv session evidence: first_response={first_response_s:.2}s \
         last_response={last_response_s:.2}s exit_after_eof={exit_s:.2}s"
    );
    let metrics = format!(
        "{{\"tier\":\"vm\",\"test\":\"hyperv_vm_stdio_session\",\"launch_id\":\"{launch_id}\",\"loopback_endpoint\":\"{endpoint}\",\"permitted_connect\":true,\"first_response_s\":{first_response_s:.3},\"last_response_s\":{last_response_s:.3},\"exit_s\":{exit_s:.3},\"memory_mib\":{}}}",
        common::json_num(mem_mib)
    );
    std::fs::write(dirs._root.path().join("metrics.json"), metrics).unwrap();
}

/// `docker kill` must terminate the VM workload and leave no `vmwp.exe`
/// unit behind — the utility-VM cleanup contract. Windows guests have no
/// SIGINT equivalent for a console-less PID 1 (tokio's `ctrl_c` needs a
/// console event the utility VM never produces), so the abrupt-kill leg
/// is the honest termination path — the guest report is simply absent.
#[tokio::test]
async fn hyperv_vm_kill_terminates_and_cleans_up() {
    if let Some(reason) = blocking(check_prereqs).await {
        common::skip_hyperv_test(&reason);
        return;
    }
    let _vm_guard = VM_LOCK.lock().await;
    let Some(probe) = blocking(compiled_hyperv_probe).await else {
        return;
    };
    let Some(runner) = blocking(windows_runner).await else {
        return;
    };
    let Some(image) = image_or_skip(&runner, &probe).await else {
        return;
    };

    let dirs = blocking(session_dirs).await;
    let launch_id = uuid::Uuid::now_v7().to_string();
    let name = format!("hyperv-e2e-kill-{}", launch_id);

    // Attached container: piped stdin/stdout serve the guest runner's
    // stdio session, and the `initialize` handshake proves the runner is
    // live before the kill — a kill arriving before startup would test
    // boot teardown, not session unwind. `--name` pins the unit for
    // `docker kill` and the post-kill poll, which asserts `inspect`
    // becomes unresolvable once `--rm` removes the container.
    let mut child = spawn_hyperv_session(&image, &dirs, &launch_id, Some(&name), true);
    let _guard = ContainerGuard(name.clone());
    let mut wire = Wire {
        lines: Vec::new(),
        reader: BufReader::new(child.stdout.take().unwrap()),
        writer: Some(child.stdin.take().unwrap()),
    };
    wire.send(&request(
        0,
        "initialize",
        "{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"hyperv-vm-e2e-kill\",\"version\":\"0\"}}",
    ))
    .await;
    let init = wire
        .wait_id(0, SESSION_TIMEOUT_SECS)
        .await
        .expect("initialize response never arrived — the runner is not live");
    assert!(
        init.contains("\"result\"") && init.contains("\"protocolVersion\":\"2025-11-25\""),
        "initialize must return a pinned 2025-11-25 result, got: {init}"
    );

    // The engine must already record hyperv isolation for the unit.
    let recorded = inspect_field(&name, "{{.HostConfig.Isolation}}").await;
    assert_eq!(
        recorded.as_deref(),
        Some("hyperv"),
        "the unit must be recorded as hyperv-isolated"
    );
    assert!(vmwp_running().await, "a vmwp.exe must exist for the unit");

    // Kill the container — the utility VM must be destroyed with it.
    let stop_t = Instant::now();
    let kill = Command::new("docker")
        .args(["kill", &name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .output_bounded(30)
        .await
        .expect("docker kill failed");
    assert!(kill.status.success(), "docker kill failed");

    let gone = poll(STOP_TIMEOUT_SECS, 500, || async {
        match inspect_field_result(&name, "{{.State.Status}}").await {
            Ok(None) => true,
            Ok(Some(_)) => false,
            Err(e) => panic!("container removal could not be confirmed: {e}"),
        }
    })
    .await;
    assert!(gone, "container {name} must be removed after kill (--rm)");

    // No VM leftovers on the host side. A baseline vmwp count is not
    // compared (other VMs may legitimately run); the container's own
    // removal plus `vmcompute`-driven teardown is the checkable surface —
    // a still-running unit would keep `docker inspect` resolvable.
    let status = timeout(Duration::from_secs(STOP_TIMEOUT_SECS), child.wait())
        .await
        .expect("docker run did not exit after kill")
        .expect("wait failed");
    // The attached Windows Docker CLI may report status zero once the
    // daemon has accepted the kill and confirmed `--rm` removal. That is
    // a successful cleanup path, not evidence the workload survived;
    // genuine cleanup failure was already refused by the inspection
    // poll above.
    let _ = status;

    let lifecycle = format!(
        "{{\"tier\":\"vm\",\"test\":\"hyperv_vm_kill_terminates_and_cleans_up\",\"unit_id\":\"{name}\",\"unit_gone\":{gone},\"stop_s\":{:.3}}}",
        stop_t.elapsed().as_secs_f64()
    );
    std::fs::write(dirs._root.path().join("lifecycle.json"), lifecycle).unwrap();
}

/// Abnormal workload termination: `exit_child` kills the guest payload
/// with a chosen exit code — the runner must observe it, write the launch
/// report with that exit code, and let the utility VM unwind. The
/// detached `--rm` container must disappear on its own.
#[tokio::test]
async fn hyperv_vm_child_exit_terminates_session() {
    if let Some(reason) = blocking(check_prereqs).await {
        common::skip_hyperv_test(&reason);
        return;
    }
    let _vm_guard = VM_LOCK.lock().await;
    let Some(probe) = blocking(compiled_hyperv_probe).await else {
        return;
    };
    let Some(runner) = blocking(windows_runner).await else {
        return;
    };
    let Some(image) = image_or_skip(&runner, &probe).await else {
        return;
    };

    let dirs = blocking(session_dirs).await;
    let launch_id = uuid::Uuid::now_v7().to_string();
    let name = format!("hyperv-e2e-exit-{}", launch_id);
    // No `--rm` here: the container object must survive exit so the
    // engine's record stays inspectable — the Windows docker CLI exits 0
    // regardless of the container's code, so the `.State.Status` poll
    // below is the honest witness that the unit wound down on its own.
    // `.State.ExitCode` exists on the record too but is deliberately not
    // asserted — the PID1-wait race note further down explains why.
    let mut child = spawn_hyperv_session(&image, &dirs, &launch_id, Some(&name), false);
    let _guard = ContainerGuard(name.clone());
    let mut wire = Wire {
        lines: Vec::new(),
        reader: BufReader::new(child.stdout.take().unwrap()),
        writer: Some(child.stdin.take().unwrap()),
    };
    wire.send(&request(
        0,
        "initialize",
        "{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"hyperv-vm-e2e-exit\",\"version\":\"0\"}}",
    ))
    .await;
    let init = wire
        .wait_id(0, SESSION_TIMEOUT_SECS)
        .await
        .expect("initialize response never arrived");
    assert!(
        init.contains("\"result\""),
        "initialize must succeed: {init}"
    );
    wire.send("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}")
        .await;
    // Settle the internal revalidation before the terminating call.
    wire.send(&request(1, "tools/list", "{}")).await;
    wire.wait_id(1, 60).await.expect("tools/list never arrived");

    // The workload dies with code 7 — no response for the call itself.
    wire.send(&tool_call(
        2,
        "exit_child",
        "{\"code\":7,\"path\":\"C:/workspace\"}",
    ))
    .await;

    let status = timeout(Duration::from_secs(STOP_TIMEOUT_SECS), child.wait())
        .await
        .expect("docker run did not exit after the child exited")
        .expect("wait failed");
    // The attached CLI exits once the container stops — its own code is
    // not the container's on Windows; the engine's record is.
    let _ = status;
    let container_status = poll(30, 500, || async {
        inspect_field(&name, "{{.State.Status}}")
            .await
            .map(|s| s == "exited")
            .unwrap_or(false)
    })
    .await;
    assert!(
        container_status,
        "container {name} must reach the exited state after the child dies"
    );
    // Exit-code fidelity: the runner's wait loop gives the exiting
    // child a settle window when the auditor relay's EOF races it
    // (runtime/wait.rs `auditor_first_outcome`), so the observed code
    // is the child's own — the relay-EOF-beats-exit race that could
    // report 0 instead of 7 is closed.

    // The report records the observed exit — the guest's own account of
    // how the launch ended.
    let report_path = dirs.report.join("report.json");
    let report = std::fs::read_to_string(&report_path)
        .unwrap_or_else(|e| panic!("guest report missing at {}: {e}", report_path.display()));
    guest_report::validate_signed_guest_report_text(
        &report,
        uuid::Uuid::parse_str(&launch_id).unwrap(),
        &common::guest_report_test_identity(&runner),
        &common::guest_report_test_key(),
    )
    .expect("guest report must carry this launch's id and runner identity");
    let parsed_report = nojson::RawJson::parse(&report).expect("guest report is valid JSON");
    let report_result = parsed_report
        .value()
        .to_member("result")
        .expect("result member")
        .required()
        .expect("result present");
    let exit_code = report_result
        .to_member("exit_code")
        .expect("exit_code member")
        .required()
        .expect("exit_code present")
        .as_number_str()
        .expect("exit_code is numeric")
        .parse::<i32>()
        .expect("exit_code is an integer");
    assert_eq!(
        exit_code, 7,
        "the launch report must record the child's own exact exit code 7: {report}"
    );

    let lifecycle = format!(
        "{{\"tier\":\"vm\",\"test\":\"hyperv_vm_child_exit_terminates_session\",\"unit_id\":\"{name}\",\"unit_exited\":{container_status},\"exit_code\":7}}"
    );
    std::fs::write(dirs._root.path().join("lifecycle.json"), lifecycle).unwrap();
}

/// PR-21 product path: the wrapped image is produced by the real
/// `mcp-writ wrap-image` — Windows guest layout, PE runner check,
/// app-local CRT staging, capability marker — then booted under Hyper-V
/// isolation exactly like the fixture image. This proves the shipping
/// contract a `run-image --isolation hyperv` backend (PR-22) consumes.
///
/// The payload image is a plain Windows image whose ENTRYPOINT is the
/// probe; `wrap-image` rewrites it into the runner-first contract.
#[tokio::test]
async fn hyperv_wrap_image_product_path() {
    if let Some(reason) = blocking(check_prereqs).await {
        common::skip_hyperv_test(&reason);
        return;
    }
    let _vm_guard = VM_LOCK.lock().await;
    let Some(probe) = blocking(compiled_hyperv_probe).await else {
        return;
    };
    let Some(runner) = blocking(windows_runner).await else {
        return;
    };
    let Some(crt) = vcruntime_dll() else {
        panic!("no vcruntime140.dll on the host to ship app-local");
    };

    // ── payload image: probe + its own CRT + a plain ENTRYPOINT ─────
    let work = build_context_dir();
    let ctx = work.path();
    std::fs::copy(&probe, ctx.join("hyperv-probe.exe"))
        .expect("copy probe into the payload context");
    std::fs::copy(&crt, ctx.join("vcruntime140.dll"))
        .expect("copy vcruntime into the payload context");
    std::fs::write(
        ctx.join("Dockerfile"),
        "ARG BASE_IMAGE\nFROM ${BASE_IMAGE}\n\
         COPY hyperv-probe.exe C:/probe/hyperv-probe.exe\n\
         COPY vcruntime140.dll C:/probe/vcruntime140.dll\n\
         WORKDIR C:/writ-deny\n\
         WORKDIR C:/\n\
         ENTRYPOINT [\"C:/probe/hyperv-probe.exe\"]\n",
    )
    .expect("payload Dockerfile");
    let payload_tag_owned = format!("mcp-writ-hyperv-payload:{}", uuid::Uuid::new_v4().simple());
    let _payload_tag_cleanup = ImageTagGuard(payload_tag_owned.clone());
    let payload_tag = payload_tag_owned.as_str();
    if let Err(e) = docker_build(ctx, payload_tag).await {
        match e {
            ImageError::Pull(m) => {
                common::skip_hyperv_test(&format!("base image pull failed: {m}"));
                return;
            }
            ImageError::Defect(m) => panic!("payload image build failed: {m}"),
        }
    }

    // ── wrap it through the real CLI — guest OS, PE/arch check, CRT
    //    staging, and the image contract all come from the product ───
    let wrapped_tag_owned = format!("mcp-writ-hyperv-wrapped:{}", uuid::Uuid::new_v4().simple());
    let _wrapped_tag_cleanup = ImageTagGuard(wrapped_tag_owned.clone());
    let wrapped_tag = wrapped_tag_owned.as_str();
    let out = Command::new(env!("CARGO_BIN_EXE_mcp-writ"))
        .args([
            "wrap-image",
            "--engine",
            "docker",
            // The payload below is a locally built tag-only image;
            // the base-pin rule targets registry pulls, so the leg
            // opts in like the run-image helper does.
            "--allow-mutable-tag",
            "--runner-binary",
        ])
        .arg(&runner)
        .arg("--crt-dll")
        .arg(&crt)
        .arg("--policy")
        .arg(fixtures_dir().join("policy.kdl"))
        .args([
            "--server",
            "hyperv-probe",
            "--tag",
            wrapped_tag,
            payload_tag,
        ])
        // The fixture policy sits under a dev checkout — a
        // user-writable ancestor the trusted-source gate refuses;
        // same waiver used for `.local` in development docs.
        .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
        // The operator-selected runner override is authenticated by
        // exactly the bytes this fixture compiled.
        .env("MCP_WRIT_RUNNER_SHA256", common::sha256_pin_of(&runner))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output_bounded(3600)
        .await;
    let out = match out {
        Ok(out) => out,
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
            panic!("wrap-image timed out: {e}")
        }
        Err(e) => panic!("wrap-image failed to spawn: {e}"),
    };
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        if matches!(
            classify_build_stderr(wrapped_tag, stderr.as_bytes()),
            ImageError::Pull(_)
        ) {
            common::skip_hyperv_test(&format!("wrap-image pull failed: {stderr}"));
            return;
        }
        panic!("wrap-image failed: {stderr}");
    }
    // The runner embed is a PE with the capability marker — the image
    // records it as informational metadata, while the launch scans the
    // host-mounted runner instead.
    let caps_env = inspect_image_field_result(wrapped_tag, "{{json .Config.Env}}")
        .await
        .unwrap_or_else(|e| panic!("wrapped image env inspection failed: {e}"))
        .unwrap_or_default();
    assert!(
        caps_env.contains("MCP_WRIT_RUNNER_CAPS="),
        "wrapped image must record the runner capability marker: {caps_env}"
    );
    let ep = inspect_image_field_result(wrapped_tag, "{{json .Config.Entrypoint}}")
        .await
        .unwrap_or_else(|e| panic!("wrapped image entrypoint inspection failed: {e}"))
        .unwrap_or_default();
    assert!(
        ep.contains("C:/mcp-secure/mcp-secure-runner.exe"),
        "wrapped image ENTRYPOINT must be the Windows runner path: {ep}"
    );

    // ── launch the wrapped image under Hyper-V isolation ────────────
    let dirs = blocking(session_dirs).await;
    let launch_id = uuid::Uuid::now_v7().to_string();
    let name = format!("hyperv-e2e-wrap-{}", launch_id);
    let _guard = ContainerGuard(name.clone());
    let mut child = spawn_hyperv_session(wrapped_tag, &dirs, &launch_id, Some(&name), false);
    let mut wire = Wire {
        lines: Vec::new(),
        reader: BufReader::new(child.stdout.take().unwrap()),
        writer: Some(child.stdin.take().unwrap()),
    };
    wire.send(&request(
        0,
        "initialize",
        "{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"hyperv-vm-e2e-wrap\",\"version\":\"0\"}}",
    ))
    .await;
    let init = wire.wait_id(0, SESSION_TIMEOUT_SECS).await.expect(
        "initialize response never arrived — the wrap-image-produced \
         guest failed to boot; runner stderr (inherited above) names \
         the cause",
    );
    assert!(
        init.contains("\"result\"") && init.contains("\"protocolVersion\":\"2025-11-25\""),
        "initialize must return a pinned 2025-11-25 result, got: {init}"
    );

    let iso = poll(30, 500, || async {
        inspect_field(&name, "{{.HostConfig.Isolation}}")
            .await
            .map(|v| v == "hyperv")
            .unwrap_or(false)
    })
    .await;
    assert!(iso, "the wrapped unit must record Isolation=hyperv");

    wire.send("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}")
        .await;
    wire.send(&request(1, "tools/list", "{}")).await;
    let list = wire
        .wait_id(1, 60)
        .await
        .expect("tools/list response never arrived");
    assert!(
        list.contains("net_probe"),
        "tools/list must return the probe's inventory: {list}"
    );

    // A minimal leg set — the full enforcement matrix is the fixture
    // session's job; this leg proves the product-built image enforces.
    wire.send(&tool_call(2, "vm_identity", "{\"path\":\"C:/workspace\"}"))
        .await;
    wire.send(&tool_call(
        3,
        "create_file",
        "{\"path\":\"C:/workspace/wrap-ok.txt\",\"content\":\"wrap\"}",
    ))
    .await;
    wire.send(&tool_call(4, "env_probe", "{\"path\":\"C:/workspace\"}"))
        .await;
    let ident = wire
        .wait_id(2, 60)
        .await
        .expect("vm_identity never arrived");
    let write = wire
        .wait_id(3, 60)
        .await
        .expect("create_file never arrived");
    let envp = wire.wait_id(4, 60).await.expect("env_probe never arrived");

    wire.close_stdin();
    let status = timeout(Duration::from_secs(STOP_TIMEOUT_SECS), child.wait())
        .await
        .expect("wrapped container did not exit after stdin EOF")
        .expect("wait failed");
    assert_container_exit_zero_after_eof(&name, status).await;

    assert!(
        ident.contains("appcontainer=true") && ident.contains("in_job=true"),
        "the wrapped image's warden must apply AppContainer+Job: {ident}"
    );
    assert!(
        write.contains("create_ok C:/workspace/wrap-ok.txt"),
        "workspace write through the wrapped runner must succeed: {write}"
    );
    assert!(
        dirs.workspace.join("wrap-ok.txt").is_file(),
        "the wrapped session's workspace write must be host-visible"
    );
    assert!(
        envp.contains("mcp_vars_present=[]"),
        "MCP_* control variables must not reach the workload: {envp}"
    );

    // Guest report through the contract mount — the wrapped runner is a
    // current build, so the capability was recorded and honored.
    let report = std::fs::read_to_string(dirs.report.join("report.json"))
        .expect("wrapped session must leave a guest report");
    guest_report::validate_signed_guest_report_text(
        &report,
        uuid::Uuid::parse_str(&launch_id).unwrap(),
        &common::guest_report_test_identity(&runner),
        &common::guest_report_test_key(),
    )
    .expect("wrapped session's guest report must validate");

    let wrapped_image = inspect_image_field_result(wrapped_tag, "{{.Id}}")
        .await
        .expect("inspect the wrapped image before its guard releases it")
        .expect("wrapped image missing");
    let lifecycle = format!(
        "{{\"tier\":\"vm\",\"test\":\"hyperv_wrap_image_product_path\",\"unit_id\":\"{name}\",\"image_id\":\"{wrapped_image}\",\"wrapped\":true,\"isolation_recorded\":{iso}}}"
    );
    std::fs::write(dirs._root.path().join("lifecycle.json"), lifecycle).unwrap();
}

/// Windows process isolation requires the image and host kernel builds
/// to match. `Some(true/false)` is evidence from the engine image
/// metadata plus the host version; `None` means compatibility could not
/// be determined and the negative control remains necessary.
async fn process_isolation_compatible(image: &str) -> Result<Option<bool>, String> {
    let image_out = Command::new("docker")
        .args(["image", "inspect", image, "--format", "{{.OsVersion}}"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output_bounded(30)
        .await
        .map_err(|e| format!("docker image inspect probe failed: {e}"))?;
    if !image_out.status.success() {
        return Err(format!(
            "docker image inspect probe failed with {}: {}",
            image_out.status,
            String::from_utf8_lossy(&image_out.stderr).trim()
        ));
    }
    let image_version = String::from_utf8_lossy(&image_out.stdout)
        .trim()
        .to_string();
    let host_out = Command::new("cmd")
        .args(["/c", "ver"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output_bounded(30)
        .await
        .map_err(|e| format!("cmd /c ver probe failed: {e}"))?;
    if !host_out.status.success() {
        return Err(format!(
            "cmd /c ver probe failed with {}: {}",
            host_out.status,
            String::from_utf8_lossy(&host_out.stderr).trim()
        ));
    }
    let host = String::from_utf8_lossy(&host_out.stdout).trim().to_string();
    let version = |text: &str| -> Option<(u32, u32, u32)> {
        let start = text.find("10.0.")?;
        let end = text[start..]
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .map(|i| start + i)
            .unwrap_or(text.len());
        let mut parts = text[start..end].split('.');
        Some((
            parts.next()?.parse().ok()?,
            parts.next()?.parse().ok()?,
            parts.next()?.parse().ok()?,
        ))
    };
    let image = version(&image_version)
        .ok_or_else(|| format!("image OsVersion probe was not parseable: {image_version}"))?;
    let host =
        version(&host).ok_or_else(|| format!("cmd /c ver output was not parseable: {host}"))?;
    if image == host {
        return Ok(Some(true));
    }
    // The validated negative-control pair is explicit: ltsc2025 guest
    // build 26100 on the recorded Windows 11 25H2 host build 26200.
    // Other unequal builds are successfully observed unknown compatibility,
    // not probe failure and not an automatic mismatch proof.
    if image.2 == 26100 && host.2 == 26200 {
        return Ok(Some(false));
    }
    Ok(None)
}

/// The `--isolation=process` substitution must fail honestly on this
/// host — the pinned ltsc2025 image predates the host build, and process
/// isolation requires matching kernels. The refusal *is* the evidence
/// that hyperv wasn't silently standing in for a weaker boundary.
#[tokio::test]
async fn hyperv_process_isolation_refused_for_mismatched_image() {
    if let Some(reason) = blocking(check_prereqs).await {
        common::skip_hyperv_test(&reason);
        return;
    }
    let _vm_guard = VM_LOCK.lock().await;
    let Some(probe) = blocking(compiled_hyperv_probe).await else {
        return;
    };
    let Some(runner) = blocking(windows_runner).await else {
        return;
    };
    let Some(image) = image_or_skip(&runner, &probe).await else {
        return;
    };
    let compatibility = process_isolation_compatible(&image)
        .await
        .unwrap_or_else(|e| panic!("process-isolation compatibility probe failed: {e}"));
    if compatibility != Some(false) {
        // A kernel-compatible pair (or a host generation for which no
        // known-incompatible pair is defined) cannot produce the negative
        // control. That is not an implementation failure: record the leg
        // explicitly as not applicable instead of letting the required-run
        // skip guard turn environmental applicability into a red test.
        let dirs = blocking(session_dirs).await;
        let reason = if compatibility == Some(true) {
            "host and pinned image are kernel-compatible"
        } else {
            "host/image compatibility is not the known-incompatible validation pair"
        };
        let lifecycle = format!(
            "{{\"tier\":\"vm\",\"test\":\"hyperv_process_isolation_refused_for_mismatched_image\",\"unit_id\":null,\"process_isolation_negative_control\":\"not_applicable\",\"reason\":\"{reason}\"}}"
        );
        std::fs::write(dirs._root.path().join("lifecycle.json"), lifecycle).unwrap();
        return;
    }
    let dirs = blocking(session_dirs).await;

    let out = Command::new("docker")
        .args([
            "run",
            "--rm",
            "--isolation",
            "process",
            &image,
            "C:/mcp-secure/hyperv-probe.exe",
            "--help",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output_bounded(30)
        .await
        .expect("docker run --isolation=process failed to spawn");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "process isolation of a mismatched-build image must fail, got \
         status {:?} stderr {stderr}",
        out.status
    );
    let lower = stderr.to_ascii_lowercase();
    assert!(
        lower.contains("operating system")
            && (lower.contains("does not match")
                || lower.contains("mismatch")
                || lower.contains("incompatible")),
        "the refusal must specifically identify a host/image version mismatch: {stderr}"
    );

    let lifecycle = "{\"tier\":\"vm\",\"test\":\"hyperv_process_isolation_refused_for_mismatched_image\",\"unit_id\":null,\"process_isolation_refused\":true}";
    std::fs::write(dirs._root.path().join("lifecycle.json"), lifecycle).unwrap();
}

//! Product `run-image --isolation hyperv` validation.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Instant;

use tokio::io::BufReader;
use tokio::process::Command;
use tokio::time::{Duration, timeout};

use crate::common;
use crate::support::*;

/// Resolve the Podman CLI. The Windows installer can update the machine
/// PATH after the validation shell was started, so prefer the standard
/// install location when present and fall back to PATH elsewhere.
fn podman_program() -> String {
    let installed = Path::new(r"C:\Program Files\RedHat\Podman\podman.exe");
    if installed.is_file() {
        installed.to_string_lossy().into_owned()
    } else {
        "podman".to_string()
    }
}

// ─── PR-22: the product `run-image --isolation hyperv` path ────────────

/// Spawn the product CLI: `mcp-writ run-image --isolation hyperv` over
/// the shared probe image, with the host launch report written to
/// `report_path`. stdin/stdout are piped for the stdio session; stderr
/// is piped and drained into a returned task so a verbose child cannot
/// deadlock on a full pipe buffer while the failure text stays
/// available to assert on.
fn spawn_run_image(
    image: &str,
    dirs: &SessionDirs,
    report_path: &Path,
    engine: &str,
    runner: &Path,
) -> (tokio::process::Child, tokio::task::JoinHandle<Vec<u8>>) {
    let mut cmd = Command::new(common::mcp_writ_bin());
    cmd.args([
        "run-image",
        "--isolation",
        "hyperv",
        "--engine",
        engine,
        "--server",
        "hyperv-probe",
        "--policy",
        &dirs.policy.join("policy.kdl").to_string_lossy(),
        "--log-dir",
        &dirs.logs.to_string_lossy(),
        "--report",
        &report_path.to_string_lossy(),
        "--allow-mutable-tag",
        "--runner-binary",
        &runner.to_string_lossy(),
        image,
    ])
    // The staged policy/log/report dirs live under a dev checkout's
    // target dir — user-writable ancestors the trusted-source gate
    // would refuse. Same waiver the development docs use for `.local`.
    .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .kill_on_drop(true);
    if engine == "podman" {
        // The product resolves engines through PATH. A Podman installer
        // that updated the machine PATH after this validation shell
        // started is still an installed engine, so give only this child
        // the installer's standard directory when it exists.
        let installed_dir = Path::new(r"C:\Program Files\RedHat\Podman");
        if installed_dir.is_dir() {
            let mut paths: Vec<PathBuf> =
                std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).collect();
            if !paths.iter().any(|p| p == installed_dir) {
                paths.push(installed_dir.to_path_buf());
            }
            if let Ok(path) = std::env::join_paths(paths) {
                cmd.env("PATH", path);
            }
        }
    }
    let mut child = cmd.spawn().expect("mcp-writ run-image failed to spawn");
    // Drain stderr in the background — a full pipe would wedge the run.
    let mut stderr = child.stderr.take().unwrap();
    let stderr_task = tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let _ = stderr.read_to_end(&mut buf).await;
        buf
    });
    (child, stderr_task)
}

fn sync_output_bounded(mut child: std::process::Child, secs: u64) -> Option<std::process::Output> {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return child.wait_with_output().ok(),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            Err(_) => return None,
        }
    }
}

/// Remove containers belonging to one launch even when startup never
/// reaches the handshake. Selection is keyed by the launch-unique audit
/// bind source, not merely by the shared image tag.
fn cleanup_launch_containers_scan_once(image: &str, audit_source: &Path, deadline: Instant) {
    if Instant::now() >= deadline {
        return;
    }
    let ids_out = std::process::Command::new("docker")
        .args(["ps", "-aq", "--filter", &format!("ancestor={image}")])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()
        .and_then(|child| {
            sync_output_bounded(
                child,
                deadline
                    .saturating_duration_since(Instant::now())
                    .as_secs()
                    .max(1),
            )
        });
    let Some(ids_out) = ids_out else {
        return;
    };
    if !ids_out.status.success() {
        return;
    }
    for id in String::from_utf8_lossy(&ids_out.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let inspect = std::process::Command::new("docker")
            .args(["inspect", id, "--format", "{{json .Mounts}}"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()
            .and_then(|child| {
                sync_output_bounded(
                    child,
                    deadline
                        .saturating_duration_since(Instant::now())
                        .as_secs()
                        .max(1),
                )
            });
        let Some(inspect) = inspect else {
            continue;
        };
        if !inspect.status.success() {
            continue;
        }
        let mounts = String::from_utf8_lossy(&inspect.stdout);
        if Instant::now() >= deadline {
            return;
        }
        if mount_source(&mounts, "C:\\var\\log\\mcp-secure")
            .is_some_and(|source| same_host_path(&source, audit_source))
        {
            if let Ok(removal) = std::process::Command::new("docker")
                .args(["rm", "-f", id])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                let _ = sync_output_bounded(removal, STOP_TIMEOUT_SECS);
            }
        }
    }
}

/// Scan repeatedly for a short post-exit window. A container created after
/// the handshake timeout can appear only after the launch owner's first
/// cleanup scan; treating that first empty scan as final would leave the
/// late unit running. The window stays bounded because Drop runs while
/// `VM_LOCK` is held.
fn cleanup_launch_containers_sync(image: &str, audit_source: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        cleanup_launch_containers_scan_once(image, audit_source, deadline);
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

struct LaunchCleanupGuard {
    image: String,
    audit_source: PathBuf,
}

impl Drop for LaunchCleanupGuard {
    fn drop(&mut self) {
        cleanup_launch_containers_sync(&self.image, &self.audit_source);
    }
}

fn launch_cleanup_guard(image: &str, dirs: &SessionDirs) -> LaunchCleanupGuard {
    LaunchCleanupGuard {
        image: image.to_string(),
        audit_source: dirs.logs.clone(),
    }
}

/// The single running container id for `image`, if exactly one exists —
/// the launch's unit id (the cidfile record).
async fn containers_for_engine(engine: &str, image: &str) -> Result<Vec<String>, String> {
    let program = if engine == "podman" {
        podman_program()
    } else {
        engine.to_string()
    };
    let out = Command::new(program)
        .args(["ps", "-a", "-q", "--filter", &format!("ancestor={image}")])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output_bounded(30)
        .await
        .map_err(|e| format!("{engine} ps failed to run: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{engine} ps failed with {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect())
}

/// Host-path comparison for docker's recorded mount source — inspect may
/// echo slash/case spelling differently from the harness's `PathBuf`.
fn same_host_path(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| {
        // Resolve junction/symlink aliases when the path exists; inspect's
        // recorded source and the harness spelling can differ only by that
        // alias. Fall back to lexical normalization for absent paths.
        let resolved = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        resolved
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    };
    norm(a) == norm(b)
}

/// The running container for *this* launch, not merely this shared image:
/// another concurrently certified session uses the same ancestor tag, so
/// selection is keyed by the launch-unique audit bind source as well.
async fn running_container_for_launch(image: &str, audit_source: &Path) -> Option<String> {
    let out = Command::new("docker")
        .args([
            "ps",
            "-q",
            "--no-trunc",
            "--filter",
            &format!("ancestor={image}"),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .output_bounded(30)
        .await
        .ok()?;
    let ids: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    let mut matches = Vec::new();
    for id in ids {
        let Some(mounts) = inspect_field(&id, "{{json .Mounts}}").await else {
            continue;
        };
        if mount_source(&mounts, "C:\\var\\log\\mcp-secure")
            .is_some_and(|source| same_host_path(&source, audit_source))
        {
            matches.push(id);
        }
    }
    (matches.len() == 1).then(|| matches[0].clone())
}

/// Poll `f` until it yields `Some` or `secs` elapse.
async fn poll_some<T, Fut>(secs: u64, ms: u64, mut f: impl FnMut() -> Fut) -> Option<T>
where
    Fut: std::future::Future<Output = Option<T>>,
{
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if let Some(v) = tokio::time::timeout(remaining, f()).await.ok().flatten() {
            return Some(v);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        tokio::time::sleep(Duration::from_millis(ms).min(remaining)).await;
    }
    None
}

fn json_str(v: &nojson::RawJsonValue<'_, '_>, name: &str) -> String {
    v.to_member(name)
        .unwrap()
        .required()
        .unwrap()
        .to_unquoted_string_str()
        .expect("expected a JSON string")
        .into_owned()
}

/// True when the decoded tool text carries exactly `create_denied:{code}`.
/// Token comparison prevents `5` from matching `50` through a substring.
fn tool_response_has_create_denied(line: &str, code: u32) -> bool {
    let text = tool_response_text(line);
    let needle = format!("create_denied:{code}");
    text.match_indices(&needle).any(|(idx, _)| {
        text[idx + needle.len()..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_ascii_digit())
    })
}

/// Decode the first text content item of a raw JSON-RPC tool response.
/// Assertions must compare this decoded text, not the JSON spelling, so
/// escaping in the wire encoding cannot hide a successful read.
fn tool_response_text(line: &str) -> String {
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
    first
        .to_member("text")
        .expect("text member")
        .required()
        .expect("text present")
        .to_unquoted_string_str()
        .expect("text string")
        .into_owned()
}

/// `run-image --isolation hyperv` must serve the same stdio contract as
/// the direct `docker run --isolation=hyperv` session — and the launch
/// report must record the *confirmed* VM boundary, not just the
/// request: `--isolation hyperv` on the launch plus the daemon's
/// recorded `HostConfig.Isolation`, verified by the backend before the
/// workload is trusted.
#[tokio::test]
async fn run_image_hyperv_stdio_session() {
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

    let dirs = blocking(run_image_stdio_session_dirs).await;
    let host_report = dirs.report.join("host-launch-report.json");
    let t0 = Instant::now();
    let (mut child, stderr_drain) = spawn_run_image(&image, &dirs, &host_report, "docker", &runner);
    let _startup_cleanup = launch_cleanup_guard(&image, &dirs);
    let mut wire = Wire {
        lines: Vec::new(),
        reader: BufReader::new(child.stdout.take().unwrap()),
        writer: Some(child.stdin.take().unwrap()),
    };

    // initialize — same pinned revision the harness session asserts.
    wire.send(&request(
        0,
        "initialize",
        "{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"hyperv-run-image-e2e\",\"version\":\"0\"}}",
    ))
    .await;
    let init = wire.wait_id(0, SESSION_TIMEOUT_SECS).await.expect(
        "initialize response never arrived — the hyperv unit/runner \
         failed to come up through the product path",
    );
    let first_response_s = t0.elapsed().as_secs_f64();
    assert!(
        init.contains("\"result\"") && init.contains("\"protocolVersion\":\"2025-11-25\""),
        "initialize must return a pinned 2025-11-25 result, got: {init}"
    );

    // While the unit runs: the engine must record hyperv isolation for
    // this launch's container, and a Hyper-V worker process must be
    // alive — the host-side VM-boundary proof, not a report claim.
    let cid = poll_some(STOP_TIMEOUT_SECS, 500, || {
        let image = image.clone();
        let audit_source = dirs.logs.clone();
        async move { running_container_for_launch(&image, &audit_source).await }
    })
    .await
    .expect("no running container for the hyperv image");
    assert_eq!(
        inspect_field(&cid, "{{.HostConfig.Isolation}}")
            .await
            .as_deref(),
        Some("hyperv"),
        "the launch must record Isolation=hyperv, not process"
    );
    assert!(
        vmwp_running().await,
        "a vmwp.exe worker must exist while the product-launched unit runs"
    );

    // Engine-level mount-mode evidence, independent of any write
    // outcome: the product mounts the policy share `writable: false`
    // (oci.rs maps that to `:ro`), and the daemon's recorded .Mounts is
    // the authoritative account — the policy bind must read `RW=false`
    // and the audit bind `RW=true`. A policy mount recorded writable
    // would make leg 5's failure attributable to the DACL, not the
    // mount; this check pins the attribution before the legs run.
    let mounts = inspect_field(&cid, "{{json .Mounts}}")
        .await
        .expect("docker inspect .Mounts must enumerate the launch's binds");
    assert_eq!(
        mount_rw(&mounts, "C:\\etc\\mcp-secure"),
        Some(false),
        "the policy bind must be recorded read-only: {mounts}"
    );
    assert_eq!(
        mount_rw(&mounts, "C:\\var\\log\\mcp-secure"),
        Some(true),
        "the audit bind must be recorded writable: {mounts}"
    );

    // Leg 5's DACL-allow evidence must live on the bind's *actual* host
    // source — the product mounts its private launch staging dir as the
    // policy share (`runner.rs` `policy_share_host`), not `dirs.policy`,
    // which is only where `--policy` read the kdl from. Prepare `sub/`
    // inside the discovered source and grant the same verified `ALL
    // APPLICATION PACKAGES` write ACE the audit mount carries, so the
    // guest DACL permits the write and only the read-only mount's own
    // enforcement can refuse it.
    let policy_sub = mount_source(&mounts, "C:\\etc\\mcp-secure")
        .expect("docker inspect must name the policy bind's host Source")
        .join("sub");
    std::fs::create_dir_all(&policy_sub).expect("create `sub` inside the mounted policy source");
    std::fs::write(policy_sub.join("sentinel.txt"), "sentinel")
        .expect("write the policy-sub sentinel");
    grant_all_app_packages(&policy_sub);

    // Guest-side probe legs through the product path's stdio relay.
    // `run-image` mounts only the contract channels (policy dir, audit
    // dir, report dir, staged runner), and the mount-scoped policy
    // variant scopes every tool fs pattern beneath those roots — an
    // in-image dir under the container-writable `C:\` can never pass
    // the guest's replaceable-ancestry gate (the mount contract is what
    // makes a guest path boundary-stable). The legs therefore exercise
    // enforcement through the mounts: an allowed write inside the audit
    // mount's `sub/`, a mount-layer deny against the read-only policy
    // mount, a real read of the mounted policy, plus the same
    // RPC/capability/tool-gate legs the harness session runs.
    wire.send("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}")
        .await;
    // Same ordering proof as the harness session: waiting on our own
    // tools/list response shows the auditor's list pipeline settled.
    wire.send(&request(9, "tools/list", "{}")).await;
    let list = wire
        .wait_id(9, 60)
        .await
        .expect("tools/list response never arrived");
    assert!(
        list.contains("\"result\"") && list.contains("net_probe"),
        "tools/list must return the probe's tool inventory, got: {list}"
    );
    let legs: &[(i64, &str, &str)] = &[
        (1, "vm_identity", "{\"path\":\"C:/etc/mcp-secure\"}"),
        (
            2,
            "create_file",
            "{\"path\":\"C:/var/log/mcp-secure/sub/run-image-ok.txt\",\"content\":\"hyperv\"}",
        ),
        (
            3,
            "read_file",
            "{\"path\":\"C:/etc/mcp-secure/policy.kdl\"}",
        ),
        // Secret-overlay deny at the RPC layer.
        (
            4,
            "read_file",
            "{\"path\":\"C:/etc/mcp-secure/.ssh/id_rsa\"}",
        ),
        // Mount-mode deny — the auditor grants `sub/**` and the
        // verified `ALL APPLICATION PACKAGES` ACE on the mounted
        // source's `sub/` makes the guest DACL permit the write, so
        // only the read-only mount's enforcement can refuse it. Leg 2
        // is the same write shape through a writable mount (the product
        // cannot express a writable *policy* mount — `writable: false`
        // is the enforced contract), and the daemon's recorded `RW`
        // flags were asserted before these legs ran.
        (
            5,
            "create_file",
            "{\"path\":\"C:/etc/mcp-secure/sub/evil.txt\",\"content\":\"x\"}",
        ),
        (
            10,
            "read_file",
            "{\"path\":\"C:/etc/mcp-secure/sub/sentinel.txt\"}",
        ),
        // AppContainer capability deny — no network SIDs granted.
        // `addr` is omitted — the probe defaults to 192.0.2.1:80 —
        // because a `read_only` tool carrying a host/URL argument is
        // refused by the auditor before the capability check can engage.
        (6, "net_probe", "{\"path\":\"C:/etc/mcp-secure\"}"),
        (7, "env_probe", "{\"path\":\"C:/etc/mcp-secure\"}"),
        // Auditor tool gate.
        (8, "exec_shell", "{\"cmd\":\"id\"}"),
    ];
    for (id, name_, args) in legs {
        wire.send(&tool_call(*id, name_, args)).await;
    }
    let mut got = std::collections::HashMap::new();
    for (id, ..) in legs {
        let line = wire
            .wait_id(*id, 60)
            .await
            .unwrap_or_else(|| panic!("no response for id={id}"));
        got.insert(*id, line);
    }
    let text_of = |id: i64| got.get(&id).cloned().unwrap_or_default();

    // The guest's own kernel build (the image's 10.0.26100) differs from
    // the host's 26200 — a process-isolated launch could not report it.
    let ident = text_of(1);
    assert!(
        ident.contains("os.version=10.0.26100"),
        "vm_identity must report the image kernel build: {ident}"
    );
    assert!(
        ident.contains("appcontainer=true") && ident.contains("in_job=true"),
        "the in-guest warden must apply AppContainer+Job: {ident}"
    );
    assert!(
        text_of(2).contains("create_ok C:/var/log/mcp-secure/sub/run-image-ok.txt"),
        "write inside the granted audit-mount subtree must succeed: {}",
        text_of(2)
    );
    assert!(
        dirs.logs.join("sub").join("run-image-ok.txt").is_file(),
        "the audit-mount write must be host-visible through the bind"
    );
    assert!(
        text_of(3).contains("opened C:/etc/mcp-secure/policy.kdl"),
        "read of the mounted policy must succeed: {}",
        text_of(3)
    );
    assert!(
        text_of(4).contains("secret-path overlay"),
        "secret paths must deny at the RPC layer: {}",
        text_of(4)
    );
    assert!(
        tool_response_text(&text_of(10))
            .contains("opened C:/etc/mcp-secure/sub/sentinel.txt: head=\"sentinel\""),
        "the guest must reach the exact policy sub directory before its write denial means anything: {}",
        text_of(10)
    );
    // Mount-mode evidence stacked three ways: the daemon recorded the
    // policy bind `RW=false` at session start, leg 2 ran the same
    // `create_file` shape through a writable mount and landed the file
    // on the host, and `verify_sid_write_grant` proved the guest DACL
    // permits this write on the mounted source's `sub/` — the read-only
    // mount's own enforcement is the only remaining refuser. A
    // misconfigured writable mount would let the write land as a
    // host-visible file.
    assert!(
        tool_response_has_create_denied(&text_of(5), 5),
        "the tool-level create into the read-only policy mount must report \
         ERROR_ACCESS_DENIED; lookup errors such as ERROR_PATH_NOT_FOUND are \
         fixture failures, not mount enforcement: {}",
        text_of(5)
    );
    assert!(
        !text_of(5).contains("create_ok"),
        "the read-only policy mount must not accept the create: {}",
        text_of(5)
    );
    // The host-side absence check inspects the same source the bind
    // serves — the runner's staging dir, not `dirs.policy`.
    assert!(
        !policy_sub.join("evil.txt").exists(),
        "a writable-by-mistake policy mount would let the DACL-permitted \
         write through — evil.txt must stay absent on the mounted source"
    );
    assert!(
        text_of(6).contains("os error 10013"),
        "TCP connect must hit the AppContainer capability deny (WSAEACCES): {}",
        text_of(6)
    );
    assert!(
        text_of(7).contains("mcp_vars_present=[]"),
        "MCP_* control variables must not reach the workload env: {}",
        text_of(7)
    );
    assert!(
        text_of(8).contains("tool is not allowed"),
        "deny=#true tool must be refused by the auditor: {}",
        text_of(8)
    );
    let last_response_s = t0.elapsed().as_secs_f64();
    let mem_mib = docker_mem_mib(&cid).await;
    let identity = format!(
        "{{\"tier\":\"product\",\"unit_id\":\"{cid}\",\"engine_runtime\":\"hyperv\",\"verified\":\"hyperv\"}}"
    );
    std::fs::write(dirs._root.path().join("host-identity.json"), identity).unwrap();

    // stdin EOF ends the session; the unit is destroyed with it.
    wire.close_stdin();
    let status = timeout(Duration::from_secs(STOP_TIMEOUT_SECS), child.wait())
        .await
        .expect("run-image did not exit after stdin EOF")
        .expect("wait failed");
    let exit_s = t0.elapsed().as_secs_f64();
    assert!(
        status.success(),
        "run-image must exit 0 on a clean hyperv session, got {status:?}"
    );
    let cid_gone = poll(STOP_TIMEOUT_SECS, 500, || {
        let cid = cid.clone();
        async move {
            match inspect_field_result(&cid, "{{.State.Status}}").await {
                Ok(None) => true,
                Ok(Some(_)) => false,
                Err(e) => panic!("container removal could not be confirmed: {e}"),
            }
        }
    })
    .await;
    assert!(cid_gone, "container {cid} must be removed after EOF exit");

    // ── the host launch report records the confirmed VM boundary ────
    let report_text = std::fs::read_to_string(&host_report)
        .unwrap_or_else(|e| panic!("launch report missing at {}: {e}", host_report.display()));
    let parsed = nojson::RawJson::parse(&report_text).expect("report is valid JSON");
    let root = parsed.value();

    let target = root.to_member("target").unwrap().required().unwrap();
    assert_eq!(json_str(&target, "substrate"), "vm");
    assert_eq!(json_str(&target, "engine"), "docker");
    assert_eq!(json_str(&target, "workload_os"), "windows");

    let iso = root.to_member("isolation").unwrap().required().unwrap();
    assert_eq!(json_str(&iso, "configured"), "hyperv");
    assert_eq!(
        json_str(&iso, "verified"),
        "hyperv",
        "the backend must confirm hyperv was applied — never a process-isolation fallback"
    );
    assert_eq!(json_str(&iso, "unit"), "vm");
    assert_eq!(
        json_str(&iso, "unit_id"),
        cid,
        "the recorded unit id is the container id the utility VM backs"
    );

    let result = root.to_member("result").unwrap().required().unwrap();
    assert_eq!(json_str(&result, "status"), "exited");
    assert_eq!(
        result
            .to_member("exit_code")
            .unwrap()
            .required()
            .unwrap()
            .as_number_str()
            .unwrap(),
        "0"
    );

    // The guest report channel works through the hyperv mount the same
    // way — received, validated, and correlated by launch id.
    let guest = root.to_member("guest").unwrap().required().unwrap();
    assert_eq!(json_str(&guest, "state"), "received");
    let guest_report_json = guest.to_member("report").unwrap().required().unwrap();
    assert_eq!(
        json_str(&guest_report_json, "launch_id"),
        json_str(&root, "launch_id"),
        "guest report launch_id must correlate with the host launch"
    );

    let audit = std::fs::read_to_string(dirs.logs.join("audit.jsonl")).expect("audit log missing");
    assert!(
        audit.contains("tool_call.denied"),
        "the hyperv-mounted audit log must record the auditor's denies"
    );
    drop(stderr_drain);

    let metrics = format!(
        "{{\"tier\":\"product\",\"test\":\"run_image_hyperv_stdio_session\",\"first_response_s\":{first_response_s:.3},\"last_response_s\":{last_response_s:.3},\"exit_s\":{exit_s:.3},\"memory_mib\":{}}}",
        common::json_num(mem_mib)
    );
    std::fs::write(dirs._root.path().join("metrics.json"), metrics).unwrap();
}

/// Killing the unit externally while `run-image` waits must unwind the
/// session honestly: the `docker run` child exits, the shared session
/// driver records the outcome, and the `--rm` unit leaves nothing
/// running behind. Windows has no targeted SIGINT for a console-less
/// child the way the kata leg sends `kill -INT`, so the external-kill
/// leg is the honest termination path on this substrate.
#[tokio::test]
async fn run_image_hyperv_external_kill_cleans_up() {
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

    let dirs = blocking(run_image_session_dirs).await;
    let host_report = dirs.report.join("host-kill-report.json");
    let (mut child, _stderr_drain) =
        spawn_run_image(&image, &dirs, &host_report, "docker", &runner);
    let _startup_cleanup = launch_cleanup_guard(&image, &dirs);
    let mut wire = Wire {
        lines: Vec::new(),
        reader: BufReader::new(child.stdout.take().unwrap()),
        writer: Some(child.stdin.take().unwrap()),
    };

    // Wait for the workload to be live inside the unit.
    wire.send(&request(
        0,
        "initialize",
        "{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"hyperv-run-image-kill\",\"version\":\"0\"}}",
    ))
    .await;
    let init = wire
        .wait_id(0, SESSION_TIMEOUT_SECS)
        .await
        .expect("initialize response never arrived — the hyperv unit failed to come up");
    assert!(
        init.contains("\"result\"") && init.contains("\"protocolVersion\":\"2025-11-25\""),
        "initialize must return a pinned 2025-11-25 result before docker kill, got: {init}"
    );
    let cid = poll_some(STOP_TIMEOUT_SECS, 500, || {
        let image = image.clone();
        let audit_source = dirs.logs.clone();
        async move { running_container_for_launch(&image, &audit_source).await }
    })
    .await
    .expect("no running container for the hyperv image");

    // Kill the unit underneath the product — the run-image child sees
    // its `docker run` die and must unwind: session end recorded, the
    // unit removed (it owned the unit by cidfile), nothing left running.
    let stop_t = Instant::now();
    let kill = Command::new("docker")
        .args(["kill", &cid])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .output_bounded(30)
        .await
        .expect("docker kill failed");
    assert!(kill.status.success(), "docker kill failed");

    let status = timeout(Duration::from_secs(STOP_TIMEOUT_SECS), child.wait())
        .await
        .expect("run-image did not exit after the unit was killed")
        .expect("wait failed");
    let _ = status; // the propagated code is the CLI's, not a contract

    let cid_gone = poll(STOP_TIMEOUT_SECS, 500, || {
        let cid = cid.clone();
        async move {
            match inspect_field_result(&cid, "{{.State.Status}}").await {
                Ok(None) => true,
                Ok(Some(_)) => false,
                Err(e) => panic!("container removal could not be confirmed: {e}"),
            }
        }
    })
    .await;
    assert!(
        cid_gone,
        "container {cid} must be removed after the external kill"
    );

    // The report records the verified boundary — verification happened
    // at launch, before the kill — and the session's end state.
    let report_text = std::fs::read_to_string(&host_report)
        .unwrap_or_else(|e| panic!("launch report missing at {}: {e}", host_report.display()));
    let parsed = nojson::RawJson::parse(&report_text).unwrap();
    let root = parsed.value();
    let iso = root.to_member("isolation").unwrap().required().unwrap();
    assert_eq!(json_str(&iso, "configured"), "hyperv");
    assert_eq!(json_str(&iso, "verified"), "hyperv");
    assert_eq!(json_str(&iso, "unit"), "vm");
    assert_eq!(json_str(&iso, "unit_id"), cid);
    let result = root.to_member("result").unwrap().required().unwrap();
    assert!(
        matches!(json_str(&result, "status").as_str(), "exited" | "failed"),
        "the externally killed launch must reach a documented terminal result: {report_text}"
    );

    let lifecycle = format!(
        "{{\"tier\":\"product\",\"test\":\"run_image_hyperv_external_kill_cleans_up\",\"unit_id\":\"{cid}\",\"unit_gone\":{cid_gone},\"stop_s\":{:.3}}}",
        stop_t.elapsed().as_secs_f64()
    );
    std::fs::write(dirs._root.path().join("lifecycle.json"), lifecycle).unwrap();
}

enum PodmanImageState {
    Ready { imported: bool },
    NotInstalled,
    InspectionFailed(String),
}

struct PodmanImportedImageGuard(Option<String>);
impl Drop for PodmanImportedImageGuard {
    fn drop(&mut self) {
        if let Some(tag) = self.0.take()
            && let Ok(child) = std::process::Command::new(podman_program())
                .args(["image", "rm", "-f", &tag])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
        {
            let _ = sync_output_bounded(child, STOP_TIMEOUT_SECS);
        }
    }
}

/// Make the already-built validation image resolvable in Podman's own
/// image store. Podman does not share dockerd's store; without this step
/// a missing-image error would masquerade as coverage of the Hyper-V
/// engine gate.
async fn prepare_podman_image(image: &str, workdir: &Path) -> PodmanImageState {
    let probe = Command::new(podman_program())
        .args(["image", "inspect", image])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .output_bounded(30)
        .await;
    match probe {
        Ok(out) if out.status.success() => return PodmanImageState::Ready { imported: false },
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return PodmanImageState::NotInstalled;
        }
        Err(e) => {
            return PodmanImageState::InspectionFailed(format!(
                "podman image inspect failed to run: {e}"
            ));
        }
    }
    // Podman machine is a Linux environment and cannot unpack a Windows
    // container layer archive. That is irrelevant to the engine gate,
    // which runs before image inspection, but the image reference still
    // has to exist so a missing-image error cannot masquerade as gate
    // coverage. Build a tiny scratch image whose metadata names the
    // Windows/amd64 guest contract, then tag it with the probe image name.
    let fixture = workdir.join("podman-engine-gate-image");
    std::fs::create_dir_all(&fixture).expect("create podman fixture dir");
    std::fs::write(
        fixture.join("Dockerfile"),
        "FROM scratch\nENTRYPOINT [\"C:/mcp-secure/mcp-secure-runner.exe\"]\n",
    )
    .expect("write podman fixture Dockerfile");
    let build = Command::new(podman_program())
        .args(["build", "--os", "windows", "--arch", "amd64", "-t", image])
        .arg(&fixture)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output_bounded(180)
        .await;
    match build {
        Ok(out) if out.status.success() => PodmanImageState::Ready { imported: true },
        Ok(out) => PodmanImageState::InspectionFailed(format!(
            "podman build for engine-gate fixture failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => PodmanImageState::NotInstalled,
        Err(e) => PodmanImageState::InspectionFailed(format!("podman build failed to run: {e}")),
    }
}

/// `--isolation hyperv` through a non-docker engine must refuse — the
/// Windows-mode dockerd is the validated configuration, and a refusal
/// never degrades to a plain container launch (or process isolation).
/// Nothing is left running: the report shows hyperv configured but
/// never verified.
#[tokio::test]
async fn run_image_hyperv_refusal_leaves_nothing_running() {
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

    let dirs = blocking(run_image_session_dirs).await;
    let _podman_import_guard = match prepare_podman_image(&image, dirs._root.path()).await {
        PodmanImageState::Ready { imported } => {
            imported.then(|| PodmanImportedImageGuard(Some(image.to_string())))
        }
        PodmanImageState::NotInstalled => {
            common::skip_hyperv_test(
                "podman is not installed; the non-docker engine-gate leg is not applicable",
            );
            return;
        }
        PodmanImageState::InspectionFailed(e) => {
            panic!("podman image preparation did not produce a resolvable image: {e}")
        }
    };
    let host_report = dirs.report.join("host-refusal-report.json");
    let (mut child, stderr_drain) = spawn_run_image(&image, &dirs, &host_report, "podman", &runner);
    let status = timeout(Duration::from_secs(STOP_TIMEOUT_SECS), child.wait())
        .await
        .expect("run-image did not exit")
        .expect("wait failed");
    let stderr = String::from_utf8_lossy(&stderr_drain.await.unwrap_or_default()).into_owned();
    assert!(
        !status.success(),
        "hyperv over a non-docker engine must refuse, not fall back"
    );

    assert!(
        stderr.contains("the hyperv backend drives a Windows-mode dockerd")
            && stderr.contains("engine 'podman' is not the validated configuration"),
        "the refusal must be the explicit non-Docker Hyper-V engine gate — stderr: {stderr}"
    );

    // No container for this image is running or lingering on Podman —
    // the engine selected for this refused launch. Include stopped
    // containers and treat any number of matches as leftovers.
    let podman_containers = containers_for_engine("podman", &image)
        .await
        .unwrap_or_else(|e| panic!("podman container inspection did not produce evidence: {e}"));
    assert!(
        podman_containers.is_empty(),
        "a refused launch must leave no podman container behind"
    );

    let report_text = std::fs::read_to_string(&host_report)
        .unwrap_or_else(|e| panic!("launch report missing at {}: {e}", host_report.display()));
    let parsed = nojson::RawJson::parse(&report_text).unwrap();
    let root = parsed.value();
    let iso = root.to_member("isolation").unwrap().required().unwrap();
    assert_eq!(json_str(&iso, "configured"), "hyperv");
    // The backend never confirmed — verified/unit stay absent (a plain
    // container would record verified=container here; that is the
    // fallback this test exists to prove absent).
    assert!(
        iso.to_member("verified")
            .unwrap()
            .required()
            .unwrap()
            .kind()
            .is_null(),
        "verified must stay unset on a refused launch: {report_text} (stderr: {stderr})"
    );

    let lifecycle = "{\"tier\":\"product\",\"test\":\"run_image_hyperv_refusal_leaves_nothing_running\",\"unit_id\":null,\"refused\":true}";
    std::fs::write(dirs._root.path().join("lifecycle.json"), lifecycle).unwrap();
}

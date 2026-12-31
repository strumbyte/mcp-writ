use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use mcp_writ::audit_log;
use mcp_writ::container::guest_layout::{self, GuestLayout};
use mcp_writ::enforcement::{
    EnforcementPlan, GuestRunnerIdentity, LAUNCH_REPORT_SCHEMA_VERSION, LaunchOutcome, LaunchReport,
};
use mcp_writ::execution::ExecutionTarget;
use mcp_writ::guest_report;
use mcp_writ::policy::loader::load_policy_for_target;
use mcp_writ::runtime::lifecycle::{self, SessionAuditContext};
use mcp_writ::verifier::fail_on::{FailOn, NONE_STARTUP_WARNING};

/// The guest contract this build serves — selected by the OS the runner
/// is compiled for, since the runner binary is itself the guest payload
/// (a PE build runs under Windows, an ELF build under Linux).
#[cfg(windows)]
const GUEST: &GuestLayout = &guest_layout::WINDOWS;
#[cfg(not(windows))]
const GUEST: &GuestLayout = &guest_layout::LINUX;

/// Fallback policy path when `MCP_WRIT_POLICY_PATH` is not set — the
/// guest contract's default (`/etc/mcp-secure/policy.kdl` on Linux,
/// `C:/etc/mcp-secure/policy.kdl` on Windows).
fn default_policy_path() -> String {
    guest_layout::policy_file(GUEST)
}

/// Capability marker scanned from host-authenticated runner bytes by
/// `wrap-image`/`containerize` and again by `run-image` before mounting
/// them — never from the image's copy of the metadata env.
/// `#[used]` alone does not retain the string on every toolchain
/// (MSVC-linked builds garbage-collect it), so `runner_identity()`
/// additionally passes it through `black_box` — a real use the
/// optimizer cannot prove dead. The release workflow and the
/// container/hyperv e2e tests verify the marker on the real binaries,
/// so a retention regression fails loudly instead of silently
/// disabling the report channel.
#[used]
static RUNNER_CAPS_MARKER: &str = guest_report::RUNNER_CAPS_MARKER;

/// `container_e2e` guest-ABI probe env — see
/// [`guest_report::PROBE_LANDLOCK_ABI_ENV`].
///
/// The probe answer: `landlock_create_ruleset(NULL, 0,
/// LANDLOCK_CREATE_RULESET_VERSION)` returns the kernel's ABI level;
/// `-ENOSYS` (not implemented) and `-EOPNOTSUPP` (built but disabled)
/// both collapse to 0, matching `landlock::ABI::Unsupported`.
#[cfg(target_os = "linux")]
fn probe_landlock_abi() -> i32 {
    const LANDLOCK_CREATE_RULESET_VERSION: usize = 1;
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<u8>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    println!("{}", abi.max(0));
    0
}

/// Non-Linux builds still answer the probe (0 = unsupported) so a
/// wrong-arch binary reads as "probed, unsupported", never as silence.
#[cfg(not(target_os = "linux"))]
fn probe_landlock_abi() -> i32 {
    println!("0");
    0
}

static RUNNER_SHA256: OnceLock<String> = OnceLock::new();

/// Hash the runner image that is executing. On Linux the procfs magic
/// link names the executable inode even if its path was replaced after
/// exec; elsewhere `current_exe` is the portable fallback — the only
/// user-mode reference to the executing image those platforms offer.
/// The fallback is sound for the security measurement it serves here:
///
/// - The invoker is the launch contract's trusted party (the container
///   entrypoint or the VM startup/logon command), so the
///   invoker-controlled `argv[0]`/`$PATH` resolution std warns about
///   carries no attacker input — and on Windows `current_exe` is the
///   kernel-reported image path, not an invoker-influenced lookup at
///   all.
/// - Windows locks the executing image for the process lifetime: the
///   file cannot be overwritten, deleted, or renamed while it runs, so
///   re-reading its path yields the executing bytes.
/// - The digest is measured in the first statements of `main`, before
///   the workload exists. What the measurement exists to catch —
///   delivery-channel substitution such as a tampered share-to-NTFS
///   staging copy — happens before exec, and no attacker-controlled
///   code runs in the fresh guest during the measurement window.
fn executing_runner_sha256() -> Result<String, String> {
    #[cfg(target_os = "linux")]
    let path = PathBuf::from("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
    let path = std::env::current_exe() // nosemgrep: rust.lang.security.current-exe.current-exe
        .map_err(|e| format!("cannot resolve the executing runner path: {e}"))?;
    let bytes = std::fs::read(&path).map_err(|e| {
        format!(
            "cannot read the executing runner image '{}': {e}",
            path.display()
        )
    })?;
    Ok(mcp_writ::container::common::sha256_hex(&bytes))
}

fn runner_identity() -> GuestRunnerIdentity {
    // The marker bytes and this identity are the same capability claim.
    // `black_box` is the load-bearing reference: without it the literal
    // is dead-stripped (observed on MSVC builds) and host-side
    // capability scans would misread this runner as a legacy one.
    std::hint::black_box(RUNNER_CAPS_MARKER);
    guest_report::this_runner_identity(RUNNER_SHA256.get().map_or("", String::as_str))
}

/// The file `run-image` reads back through the dedicated report mount.
fn guest_report_path(report_dir: &Path) -> PathBuf {
    report_dir.join(guest_report::GUEST_REPORT_FILENAME)
}

/// Read and remove the one-shot report key file. Production launches use
/// this file because the initial process environment remains visible as
/// `/proc/<pid>/environ` on Linux even after the live environment is
/// scrubbed. Removal is part of authentication: if the key cannot be
/// deleted before the workload exists, the launch must fail closed.
fn consume_report_key_file(
    report_dir: Option<&Path>,
) -> Result<Option<guest_report::GuestReportKey>, String> {
    let Some(dir) = report_dir else {
        return Ok(None);
    };
    let path = guest_report::report_key_path(dir);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "cannot read guest report key file '{}': {e}",
                path.display()
            ));
        }
    };
    if let Err(e) = std::fs::remove_file(&path) {
        return Err(format!(
            "cannot consume guest report key file '{}': {e}",
            path.display()
        ));
    }
    let text = std::str::from_utf8(&bytes).map_err(|e| {
        format!(
            "guest report key file '{}' is not UTF-8: {e}",
            path.display()
        )
    })?;
    let key = guest_report::parse_report_key_hex(text.trim()).ok_or_else(|| {
        format!(
            "guest report key file '{}' does not contain a valid key",
            path.display()
        )
    })?;
    Ok(Some(key))
}

/// Write `report` to the guest report channel; failures go to stderr —
/// the missing file is itself the failure signal on the host side.
// The second `and_then` can fail from `set_permissions` on unix and is
// a constant `Ok` elsewhere — the lint only sees the local cfg.
#[cfg_attr(not(unix), allow(clippy::bind_instead_of_map))]
fn write_guest_report(
    report_dir: Option<&Path>,
    report_key: Option<&guest_report::GuestReportKey>,
    report: &LaunchReport,
) {
    let Some(dir) = report_dir else {
        return;
    };
    let Some(key) = report_key else {
        eprintln!("mcp-secure-runner: refusing to write an unauthenticated guest launch report");
        return;
    };
    let path = guest_report_path(dir);
    // The host can read the startup report while the runner is still live.
    // Publish the complete JSON with a rename, never an empty/partial file.
    // The MAC is embedded in the same object, so the authenticated content
    // and its authentication tag update in the same atomic rename.
    let unsigned = report.to_json();
    let signed = match guest_report::sign_guest_report_json(&unsigned, key) {
        Ok(signed) => signed,
        Err(e) => {
            eprintln!("mcp-secure-runner: failed to sign guest launch report: {e}");
            return;
        }
    };
    let written = {
        #[cfg(windows)]
        {
            // The atomic writer publishes the final object directly. Staging
            // under a second pathname and renaming it again would reintroduce
            // the namespace race the handle-relative writer exists to close.
            mcp_writ::fspriv::write_file_atomic(&path, signed.as_bytes())
        }
        #[cfg(not(windows))]
        {
            let pending = dir.join("report.pending.json");
            mcp_writ::fspriv::write_file_atomic(&pending, signed.as_bytes())
                .and_then(|()| std::fs::rename(&pending, &path))
        }
    };
    let written = written.and_then(|()| {
        // `write_to` pins mode 0600 for host-side reports, where writer
        // and reader share a uid. This channel is different: on VM
        // backends (Kata/virtiofs, Hyper-V, Apple) the guest uid maps to
        // a different host uid, so 0600 would make the published report
        // unreadable to the host consumer it exists for.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
        }
        #[cfg(not(unix))]
        {
            Ok(())
        }
    });
    if let Err(e) = written {
        eprintln!(
            "mcp-secure-runner: failed to write guest launch report '{}': {e}",
            path.display()
        );
    }
}

/// Copy the just-closed audit stream into the private report channel.
/// The live sink remains owner-only; the snapshot is the cross-uid
/// artifact the host validates.
fn publish_audit_snapshot(report_dir: Option<&Path>, audit_dir: &Path) {
    let Some(dir) = report_dir else {
        return;
    };
    let audit_path = audit_dir.join("audit.jsonl");
    if let Err(e) = guest_report::publish_guest_audit_snapshot(&audit_path, dir) {
        eprintln!(
            "mcp-secure-runner: failed to publish guest audit snapshot '{}': {e}",
            audit_path.display()
        );
    }
}

/// Close a prelaunch audit bracket, then hand its completed stream to
/// the host through the report channel.
async fn prelaunch_abort_with_snapshot(
    audit_log: Option<&Path>,
    session_audit: &SessionAuditContext,
    policy_stage: Option<&'static str>,
    detail: &str,
    report_dir: Option<&Path>,
    audit_dir: &Path,
) {
    lifecycle::prelaunch_abort(audit_log, session_audit, policy_stage, detail).await;
    publish_audit_snapshot(report_dir, audit_dir);
}

/// A minimal failure report for exits that happen before a launch plan
/// could be built — distinguishes "runner ran and failed early" from
/// "runner never produced a report" on the host side.
fn write_early_failure_report(
    report_dir: Option<&Path>,
    report_key: Option<&guest_report::GuestReportKey>,
    launch_id: uuid::Uuid,
    detail: String,
) {
    let Some(_dir) = report_dir else {
        return;
    };
    let report = LaunchReport {
        schema_version: LAUNCH_REPORT_SCHEMA_VERSION,
        launch_id,
        created_at: audit_log::now_iso8601_millis(),
        target: ExecutionTarget::native(),
        policy: None,
        dry_run: false,
        allow_replaceable_paths: false,
        plan: EnforcementPlan {
            controls: Vec::new(),
            grants: Vec::new(),
            tools: Vec::new(),
            limitations: vec![
                "guest runner exited before a launch plan could be built".to_string(),
            ],
            egress_layers: None,
            mechanism: None,
        },
        observations: Vec::new(),
        result: Some(LaunchOutcome {
            status: "failed",
            detail: Some(detail),
            exit_code: Some(1),
        }),
        // The runner exited before the launch pipeline ran — identity
        // was never assessed.
        code_identity: None,
        guest_runner: Some(runner_identity()),
        guest: None,
        // The host records the isolation it applied; the guest-side
        // report does not re-assert it.
        isolation: None,
        correction_candidates: None,
        workers: Vec::new(),
    };
    write_guest_report(report_dir, report_key, &report);
}

#[tokio::main]
async fn main() {
    #[cfg(unix)]
    mcp_writ::warden::restore_child_exit_reporting();
    // A guest entrypoint's exit permits the host to destroy the entire guest,
    // including its LocalAppData and mounted-share namespace. AppContainer
    // recovery here must retain the live owner until ACL verification finishes.
    // The guest-ABI probe answers before anything else: the probe
    // container mounts this binary as the entrypoint with no policy,
    // no report channel, and no original command to restore. Only a
    // non-empty value triggers it — `container_run_args` clears the
    // variable on production launches so an image-baked default cannot
    // divert a real run into probe mode.
    if std::env::var_os(guest_report::PROBE_LANDLOCK_ABI_ENV).is_some_and(|v| !v.is_empty()) {
        std::process::exit(probe_landlock_abi());
    }
    // The dedicated report channel and the host correlation id are read
    // first — both are stripped from the workload environment below, so
    // an inherited/baked value cannot redirect the handoff or rebind the
    // launch to a different host record.
    let report_dir = std::env::var(guest_report::REPORT_OUT_ENV)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let report_key = match consume_report_key_file(report_dir.as_deref()) {
        Ok(key) => key,
        Err(e) => {
            eprintln!("mcp-secure-runner: {e}");
            std::process::exit(1);
        }
    };
    let runner_sha256 = executing_runner_sha256();
    if let Ok(digest) = &runner_sha256 {
        let _ = RUNNER_SHA256.set(digest.clone());
    }
    if report_dir.is_some()
        && let Err(e) = &runner_sha256
    {
        eprintln!(
            "mcp-secure-runner: guest report channel requires hashing the executing runner: {e}"
        );
        std::process::exit(1);
    }
    if report_dir.is_some() && report_key.is_none() {
        // A report without the per-launch key cannot satisfy the host's
        // transport check. There is no authenticated way to report this
        // failure through that same channel, so fail closed here; the
        // host reads the absent report as a failed channel.
        eprintln!(
            "mcp-secure-runner: guest report channel requires a consumable {} file",
            guest_report::REPORT_KEY_FILENAME
        );
        std::process::exit(1);
    }
    let host_server = std::env::var("MCP_WRIT_SERVER")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    // The host passes its launch report's id so guest audit events and
    // the guest launch report correlate with it.
    let guest_launch_id = std::env::var("MCP_WRIT_LAUNCH_ID")
        .ok()
        .and_then(|s| uuid::Uuid::parse_str(s.trim()).ok());
    // The host-supplied channel paths — the mounted policy, the audit
    // log directory, and the workload's temp area. Empty values fall
    // back to the guest contract's defaults.
    let read_channel = |name: &str| -> Option<PathBuf> {
        std::env::var(name)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    };
    let policy_path =
        read_channel(GUEST.policy_path_env).unwrap_or_else(|| PathBuf::from(default_policy_path()));
    let audit_dir =
        read_channel(GUEST.audit_dir_env).unwrap_or_else(|| PathBuf::from(GUEST.log_dir));
    let workload_tmpdir =
        read_channel(GUEST.temp_dir_env).or_else(|| Some(PathBuf::from(GUEST.workload_temp)));
    // The host-mounted contract paths — the read-only policy
    // bind-mount and the writable audit/report channels — carry the
    // *host* uid, which no guest principal maps to under the
    // VM/container backends' documented uid mapping, so the
    // trusted-source ownership requirement can never be satisfied on
    // them. Exempt exactly those paths, and only those: a guest-wide
    // `MCP_WRIT_ALLOW_REPLACEABLE_PATHS` would also silence the
    // ownership and ancestry checks on the workload's entrypoint
    // script, which is image content the mount contract never covers.
    mcp_writ::fspriv::permit_replaceable_path(&policy_path);
    mcp_writ::fspriv::permit_replaceable_path(&audit_dir.join("audit.jsonl"));
    if let Some(dir) = &report_dir {
        mcp_writ::fspriv::permit_replaceable_path(&dir.join("report.pending.json"));
        mcp_writ::fspriv::permit_replaceable_path(&guest_report_path(dir));
        mcp_writ::fspriv::permit_replaceable_path(&guest_report::guest_audit_snapshot_path(dir));
    }
    // The launcher declares every host-mounted share root through
    // `MCP_WRIT_SHARE_ROOTS` (`;`-separated guest paths — `;` because
    // Windows paths carry `:`). A mapped folder or bind mount reports
    // as replaceable from in here by construction: only the host can
    // retarget it, and the host is the launch contract's trusted
    // party, so the authorization ancestry walk treats paths beneath
    // these roots as boundary-stable. Read before the strip below —
    // the variable is a contract channel, never workload input.
    if let Some(roots) = std::env::var_os("MCP_WRIT_SHARE_ROOTS") {
        for root in roots
            .to_string_lossy()
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            mcp_writ::fspriv::register_share_root(Path::new(root));
        }
    }
    // An image-baked MCP_WRIT_SKIP_SANDBOX is neutralized below, not
    // honored — but its presence is itself auditworthy, so note it for
    // `guard.started` before stripping.
    let skip_sandbox_stripped =
        std::env::var_os("MCP_WRIT_SKIP_SANDBOX").is_some_and(|v| !v.is_empty());
    // Read before the channel-variable strip below — it is one of the
    // cleared variables.
    let max_frame_bytes = std::env::var("MCP_WRIT_MAX_FRAME_BYTES")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    // The argv-logging consent is a launcher-side knob — honored below
    // when the host sets it, but an image-baked `MCP_WRIT_LOG_ARGV=1`
    // must not reach the workload or a nested launch's own consent
    // check. Capture it, then strip.
    let log_argv_consent = std::env::var_os("MCP_WRIT_LOG_ARGV").is_some_and(|v| v == "1");
    // The launcher's failure dial: `resolve_from_process_env` reads
    // `MCP_WRIT_FAIL_ON` from the process environment, and the strip
    // below removes it before the workload can see it. Evaluate now
    // and consume the Result after the policy load.
    let fail_on = FailOn::resolve_from_process_env(None);
    // SAFETY: no other threads have been spawned yet besides the tokio runtime;
    // inherited image ENV must not skip the sandbox, override the host
    // server bind, or leak the channel variables into the workload.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::remove_var("MCP_WRIT_ENV");
        std::env::remove_var("MCP_WRIT_SKIP_SANDBOX");
        std::env::remove_var("MCP_WRIT_LAUNCH_ID");
        // An inherited or image-baked global opt-out would waive the
        // trusted-source gate on the workload entrypoint too — only
        // the per-path exemptions registered above may relax it. The
        // host-native effective-policy approval is likewise not guest
        // provenance and must never steer a nested launch.
        std::env::remove_var("MCP_WRIT_ALLOW_REPLACEABLE_PATHS");
        std::env::remove_var(mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV);
        std::env::remove_var("MCP_WRIT_MAX_FRAME_BYTES");
        std::env::remove_var(guest_report::REPORT_OUT_ENV);
        std::env::remove_var(guest_report::REPORT_KEY_ENV);
        std::env::remove_var(GUEST.policy_path_env);
        std::env::remove_var(GUEST.audit_dir_env);
        std::env::remove_var(GUEST.temp_dir_env);
        // The remaining guard-contract/downgrade names — the same set
        // `warden::env::GUARD_ENV_VARS` strips from every host-side
        // workload spawn. A baked copy would let guest content steer a
        // nested launch (server bind, runner image, digest pins) or
        // re-arm an opt-out; none of them is a runner input after this
        // point.
        for var in [
            "MCP_WRIT_SERVER",
            "MCP_WRIT_FAIL_ON",
            "MCP_WRIT_PROBE_LANDLOCK_ABI",
            "MCP_WRIT_RUNNER_CAPS",
            "MCP_WRIT_WSB_HOST_IP",
            "MCP_WRIT_SHARE_ROOTS",
            "MCP_WRIT_ALLOW_REPLACEABLE_DRIVERS",
            "MCP_WRIT_LOG_ARGV",
            "MCP_WRIT_REVIEW_MODE",
            "MCP_WRIT_WINDOWS_LPAC",
            "MCP_WRIT_TEST_WINDOWS_GRANT_BARRIER",
            "MCP_WRIT_TEST_WINDOWS_GRANT_BARRIER_TIMEOUT_MS",
            "MCP_WRIT_TEST_WINDOWS_SPLIT",
            "MCP_WRIT_WSL_EXE",
            "MCP_WRIT_WSLC_EXE",
            "MCP_WRIT_REG_EXE",
            "MCP_WRIT_WSB_EXE",
            "MCP_WRIT_PWSH_EXE",
            "MCP_WRIT_DOCKER_EXE",
            "MCP_WRIT_PODMAN_EXE",
            "MCP_WRIT_BUILDAH_EXE",
            "MCP_WRIT_CONTAINER_EXE",
            "MCP_WRIT_RUNNER_SHA256",
            "MCP_WRIT_WSB_RUNNER_SHA256",
            "MCP_WRIT_WSB_RELAY_SHA256",
            "MCP_SECURE_RUNNER_PATH",
            // `namespaced::init_env::ALL` — ambient NS_* control vars
            // must not ride an image ENV into the workload either.
            "MCP_WRIT_NS_SOCKFD",
            "MCP_WRIT_NS_EXE",
            "MCP_WRIT_NS_POLICY",
            "MCP_WRIT_NS_SKIP_SANDBOX",
            "MCP_WRIT_NS_KEEPFDS",
            "MCP_WRIT_NS_ENTRYPIN_FD",
            "MCP_WRIT_NS_ENTRYPIN_TARGET",
            "MCP_WRIT_NS_ENTRYPIN_SHA",
            "MCP_WRIT_NS_PROXY_KILL_AFTER_MS",
        ] {
            std::env::remove_var(var);
        }
    }
    let launch_id = guest_launch_id.unwrap_or_else(uuid::Uuid::now_v7);
    let mut session_audit = SessionAuditContext::pre_policy(launch_id, "mcp-secure-runner");
    // The sink a prelaunch abort would use — the guest contract's audit
    // file when its directory is mounted.
    let prelaunch_audit_log = audit_dir.is_dir().then(|| audit_dir.join("audit.jsonl"));

    // 1. Load policy from the guest contract's path and re-validate it
    //    against the OS this process actually runs on (the guest OS).
    //    Whatever target name the host used at export time cannot stand in
    //    for this check.
    let policy = match load_policy_for_target(&policy_path, &ExecutionTarget::native()) {
        Ok(p) => p,
        Err(e) => {
            let detail = format!("failed to load policy: {e}");
            eprintln!("mcp-secure-runner: {detail}");
            write_early_failure_report(
                report_dir.as_deref(),
                report_key.as_ref(),
                launch_id,
                detail.clone(),
            );
            prelaunch_abort_with_snapshot(
                prelaunch_audit_log.as_deref(),
                &session_audit,
                Some("load"),
                &detail,
                report_dir.as_deref(),
                &audit_dir,
            )
            .await;
            std::process::exit(1);
        }
    };

    // The guest-side copy of the policy is only as trustworthy as the
    // path it was read from: a workload-writable staging directory
    // would let the sandboxed server replace the document between
    // host export and guest enforcement.
    if let Err(e) = mcp_writ::policy::loader::require_trusted_policy_sources(&policy) {
        let detail = format!("refusing launch: {e}");
        eprintln!("mcp-secure-runner: {detail}");
        write_early_failure_report(
            report_dir.as_deref(),
            report_key.as_ref(),
            launch_id,
            detail.clone(),
        );
        prelaunch_abort_with_snapshot(
            prelaunch_audit_log.as_deref(),
            &session_audit,
            Some("load"),
            &detail,
            report_dir.as_deref(),
            &audit_dir,
        )
        .await;
        std::process::exit(1);
    }

    // 2. Initialize tracing with policy logging level to stderr
    let log_level = mcp_writ::policy::tracing_level_from_policy(&policy.logging.level);
    mcp_writ::commands::tracing_init::init_tracing_with_level(log_level);

    tracing::info!("Policy loaded (version {})", policy.version);

    let fail_on = match fail_on {
        Ok(v) => v,
        Err(e) => {
            let detail = e.to_string();
            eprintln!("mcp-secure-runner: {e}");
            write_early_failure_report(
                report_dir.as_deref(),
                report_key.as_ref(),
                launch_id,
                detail.clone(),
            );
            prelaunch_abort_with_snapshot(
                prelaunch_audit_log.as_deref(),
                &session_audit,
                None,
                &detail,
                report_dir.as_deref(),
                &audit_dir,
            )
            .await;
            std::process::exit(1);
        }
    };
    if fail_on == FailOn::None {
        eprintln!("{NONE_STARTUP_WARNING}");
    }
    // The host's `--max-frame-bytes` arrives via the launch channel env;
    // an unreadable value must fail the launch rather than silently
    // re-widen the frame cap to the default.
    let max_frame_bytes = match max_frame_bytes.as_deref() {
        Some(v) => match v.parse::<usize>() {
            Ok(n) if n > 0 => n,
            _ => {
                let detail = format!(
                    "invalid MCP_WRIT_MAX_FRAME_BYTES '{v}' (positive byte count required)"
                );
                eprintln!("mcp-secure-runner: {detail}");
                write_early_failure_report(
                    report_dir.as_deref(),
                    report_key.as_ref(),
                    launch_id,
                    detail.clone(),
                );
                prelaunch_abort_with_snapshot(
                    prelaunch_audit_log.as_deref(),
                    &session_audit,
                    None,
                    &detail,
                    report_dir.as_deref(),
                    &audit_dir,
                )
                .await;
                std::process::exit(1);
            }
        },
        None => mcp_writ::framing::DEFAULT_MAX_FRAME_BYTES,
    };

    let mut policy = match policy.bind_to_server(host_server.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            let detail = format!("failed to bind policy to server: {e}");
            eprintln!("mcp-secure-runner: {detail}");
            write_early_failure_report(
                report_dir.as_deref(),
                report_key.as_ref(),
                launch_id,
                detail.clone(),
            );
            prelaunch_abort_with_snapshot(
                prelaunch_audit_log.as_deref(),
                &session_audit,
                Some("bind"),
                &detail,
                report_dir.as_deref(),
                &audit_dir,
            )
            .await;
            std::process::exit(1);
        }
    };
    let prepared = mcp_writ::policy::isolation::launch::check_guest_launch(&policy)
        .map_err(|e| format!("refusing launch: {e}"))
        .and_then(|()| {
            mcp_writ::policy::grant_binding::bind_guest(&mut policy, Path::new(GUEST.app_dir))
                .map_err(|e| format!("refusing guest filesystem grants: {e}"))
        });
    if let Err(detail) = prepared {
        eprintln!("mcp-secure-runner: {detail}");
        write_early_failure_report(
            report_dir.as_deref(),
            report_key.as_ref(),
            launch_id,
            detail.clone(),
        );
        prelaunch_abort_with_snapshot(
            prelaunch_audit_log.as_deref(),
            &session_audit,
            Some("bind"),
            &detail,
            report_dir.as_deref(),
            &audit_dir,
        )
        .await;
        std::process::exit(1);
    }
    let policy_context = match policy.audit_context() {
        Ok(ctx) => Some(ctx),
        Err(e) => {
            eprintln!("mcp-secure-runner: could not compute effective policy hash: {e}");
            None
        }
    };

    // 3. Read MCP_ORIG_ENTRYPOINT and MCP_ORIG_CMD environment variables
    let entrypoint_raw = std::env::var("MCP_ORIG_ENTRYPOINT").unwrap_or_default();
    let cmd_raw = std::env::var("MCP_ORIG_CMD").unwrap_or_default();

    // 4. Parse and combine into the original command line. Windows
    //    guests need the non-POSIX fallback split — `shlex` would eat
    //    backslashes out of `C:\…` paths.
    #[cfg(windows)]
    let parse_argv = mcp_writ::runtime::argv::parse_shell_or_json_windows;
    #[cfg(not(windows))]
    let parse_argv = mcp_writ::runtime::argv::parse_shell_or_json;
    let mut argv = match parse_argv(&entrypoint_raw) {
        Ok(args) => args,
        Err(e) => {
            let detail = e.to_string();
            eprintln!("mcp-secure-runner: {e}");
            write_early_failure_report(
                report_dir.as_deref(),
                report_key.as_ref(),
                launch_id,
                detail.clone(),
            );
            prelaunch_abort_with_snapshot(
                prelaunch_audit_log.as_deref(),
                &session_audit,
                None,
                &detail,
                report_dir.as_deref(),
                &audit_dir,
            )
            .await;
            std::process::exit(1);
        }
    };
    match parse_argv(&cmd_raw) {
        Ok(args) => argv.extend(args),
        Err(e) => {
            let detail = e.to_string();
            eprintln!("mcp-secure-runner: {e}");
            write_early_failure_report(
                report_dir.as_deref(),
                report_key.as_ref(),
                launch_id,
                detail.clone(),
            );
            prelaunch_abort_with_snapshot(
                prelaunch_audit_log.as_deref(),
                &session_audit,
                None,
                &detail,
                report_dir.as_deref(),
                &audit_dir,
            )
            .await;
            std::process::exit(1);
        }
    };

    if argv.is_empty() {
        let detail =
            "no command to run (MCP_ORIG_ENTRYPOINT and MCP_ORIG_CMD are both empty)".to_string();
        eprintln!("mcp-secure-runner: {detail}");
        write_early_failure_report(
            report_dir.as_deref(),
            report_key.as_ref(),
            launch_id,
            detail.clone(),
        );
        prelaunch_abort_with_snapshot(
            prelaunch_audit_log.as_deref(),
            &session_audit,
            None,
            &detail,
            report_dir.as_deref(),
            &audit_dir,
        )
        .await;
        std::process::exit(1);
    }
    // argv can carry credentials — log identity + count at INFO; the
    // full argv needs explicit `MCP_WRIT_LOG_ARGV=1` consent.
    tracing::info!(
        "Restored command: {} ({} args)",
        mcp_writ::termutil::sanitize_for_terminal(
            argv.first().map(String::as_str).unwrap_or("(empty)")
        ),
        argv.len()
    );
    if log_argv_consent {
        tracing::debug!(
            "Restored argv: {}",
            mcp_writ::termutil::sanitize_for_terminal(&format!("{argv:?}"))
        );
    }

    // Set up audit logger (file in the guest contract's log directory —
    // /var/log/mcp-secure on Linux, C:/var/log/mcp-secure on Windows —
    // overridable by the launch's channel var; stderr tracing otherwise)
    let audit_log_dir = audit_dir;
    // The report mount is writable for the runner, not for the workload.
    // A grant covering it would let the workload replace the launch's own
    // evidence directly; refuse before that workload exists.
    if let Some(dir) = &report_dir
        && let Some(conflict) =
            guest_report::guest_report_write_conflict(policy.write_grant_spellings(), dir)
    {
        let detail =
            format!("guest report channel conflicts with workload write grants: {conflict}");
        eprintln!("mcp-secure-runner: {detail}");
        write_early_failure_report(
            report_dir.as_deref(),
            report_key.as_ref(),
            launch_id,
            detail.clone(),
        );
        prelaunch_abort_with_snapshot(
            prelaunch_audit_log.as_deref(),
            &session_audit,
            None,
            &detail,
            report_dir.as_deref(),
            &audit_log_dir,
        )
        .await;
        std::process::exit(1);
    }
    // A workload whose write grants cover the audit sink can rewrite or
    // erase its own evidence — refuse before the file opens, whatever
    // logging.fail_closed says (the launch contract itself is broken).
    if audit_log_dir.is_dir() {
        let sink = audit_log_dir.join("audit.jsonl");
        if let Some(conflict) =
            mcp_writ::audit_log::audit_sink_write_conflict(policy.write_grant_spellings(), &sink)
        {
            let detail = format!("audit log sink conflicts with workload write grants: {conflict}");
            eprintln!("mcp-secure-runner: {detail}");
            write_early_failure_report(
                report_dir.as_deref(),
                report_key.as_ref(),
                launch_id,
                detail.clone(),
            );
            prelaunch_abort_with_snapshot(
                prelaunch_audit_log.as_deref(),
                &session_audit,
                None,
                &detail,
                report_dir.as_deref(),
                &audit_log_dir,
            )
            .await;
            std::process::exit(1);
        }
    }
    let audit_logger = if audit_log_dir.is_dir() {
        let log_file = audit_log_dir.join("audit.jsonl");
        match audit_log::AuditLogger::to_file_with_fail_closed(
            &log_file,
            policy.logging.fail_closed,
        ) {
            Ok(logger) => {
                tracing::info!("Audit log enabled: {}", log_file.display());
                logger
            }
            Err(e) => {
                eprintln!("mcp-secure-runner: failed to open audit log: {e}");
                if policy.logging.fail_closed {
                    let detail = format!("failed to open audit log: {e}");
                    write_early_failure_report(
                        report_dir.as_deref(),
                        report_key.as_ref(),
                        launch_id,
                        detail.clone(),
                    );
                    // `log_file` just failed to open and the failure was
                    // already reported — the abort bracket goes to the
                    // tracing sink rather than re-opening the same path.
                    lifecycle::prelaunch_abort(None, &session_audit, None, &detail).await;
                    std::process::exit(1);
                }
                audit_log::AuditLogger::to_tracing()
            }
        }
    } else if policy.logging.fail_closed {
        let detail = format!(
            "audit log directory '{}' is required when logging.fail_closed is true",
            audit_log_dir.display()
        );
        eprintln!("mcp-secure-runner: {detail}");
        write_early_failure_report(
            report_dir.as_deref(),
            report_key.as_ref(),
            launch_id,
            detail.clone(),
        );
        lifecycle::prelaunch_abort(None, &session_audit, None, &detail).await;
        std::process::exit(1);
    } else {
        audit_log::AuditLogger::to_tracing()
    };

    // The lifecycle bracket opens: `guard.started` marks the guest
    // sink's open (and whether a baked MCP_WRIT_SKIP_SANDBOX was
    // stripped rather than honored), `policy.loaded` the policy and
    // fail_on dial the launch runs under.
    session_audit.policy = policy_context.clone();
    lifecycle::guard_started(
        &audit_logger,
        &session_audit,
        skip_sandbox_stripped
            .then_some("MCP_WRIT_SKIP_SANDBOX stripped from workload env (ignored)"),
    );
    let policy_source = policy_path.display().to_string();
    lifecycle::policy_loaded(
        &audit_logger,
        &session_audit,
        fail_on.as_str(),
        &policy,
        &policy_source,
    );

    // 5. Supply chain verification, spawn, and auditor relay
    //    (shared with mcp-writ run via runtime::launch)
    let launched = match mcp_writ::runtime::launch::launch(
        mcp_writ::runtime::launch::LaunchConfig {
            argv,
            policy,
            fail_on,
            dry_run: false,
            skip_sandbox: false,
            skip_reason: None,
            spawned_log_label: "Child process spawned",
            policy_context,
            launch_id: Some(launch_id),
            workload_tmpdir,
            // The in-guest runner always uses the platform default —
            // `--windows-mechanism` is a host-native `run` selection and
            // is not part of the guest launch contract.
            windows_mechanism: None,
            // The in-guest runner keeps the legacy dispatch (`None` =
            // no egress selection at all): the Linux mechanism choice is
            // a host `run`/`plan` decision, not part of the guest launch
            // contract. The dispatch is still gated inside `launch` —
            // a UDP-covered allow under deny-all is dead policy on the
            // native route and refuses before spawn (PR-26), so a guest
            // policy carrying one fails visibly instead of launching a
            // workload whose declared grant can never apply.
            linux_mechanism: None,
            dns_upstream: None,
            component: mcp_writ::runtime::launch::Emitter::Guest,
            max_frame_bytes,
        },
        &audit_logger,
    )
    .await
    {
        Ok(l) => l,
        Err(e) => {
            eprintln!("{}", e.describe());
            let mut report = e.into_report().await;
            // The carried plan/observations plus the runner identity are
            // the guest's record of this launch — sent through the
            // dedicated channel, never through the MCP stdout relay.
            report.guest_runner = Some(runner_identity());
            eprintln!("mcp-secure-runner: launch report: {}", report.to_json());
            write_guest_report(report_dir.as_deref(), report_key.as_ref(), &report);
            // The launch already emitted `server.error`; close the guard
            // bracket with the same failed outcome the report carries,
            // then hand the completed audit stream to the host before
            // exiting.
            lifecycle::launch_failed_shutdown(&audit_logger, &session_audit, &report).await;
            publish_audit_snapshot(report_dir.as_deref(), &audit_log_dir);
            std::process::exit(1);
        }
    };

    // The guest report is finalized on every exit path (child exit,
    // signals, auditor failure) by the session shutdown handler.
    let mut report = launched.report;
    report.guest_runner = Some(runner_identity());
    write_guest_report(report_dir.as_deref(), report_key.as_ref(), &report);
    let report_target = report_dir.map(|dir| mcp_writ::runtime::wait::ReportTarget {
        report,
        path: guest_report_path(&dir),
        cross_uid_channel: true,
        guest_report_key: report_key,
        audit_snapshot_source: Some(audit_log_dir.join("audit.jsonl")),
        call_tally: Some(launched.call_tally.clone()),
        declared_tools: launched.declared_tools.clone(),
    });

    // SIGUSR1 re-opens the file audit sink — the guest-side logrotate
    // coexistence path. The binding is a per-binary opt-in ahead of the
    // shared wait loop, matching the host `run` call site; binaries that
    // do not opt in keep USR1's default terminate disposition.
    #[cfg(unix)]
    mcp_writ::runtime::wait::spawn_audit_reopen_listener(&audit_logger, &launched.session_audit);

    // 6. PID1 signal management: SIGTERM, SIGINT → forward to child, exit with child's code
    #[cfg(unix)]
    let shutdown_policy = mcp_writ::runtime::wait::ShutdownPolicy::Pid1Unix;
    #[cfg(not(unix))]
    let shutdown_policy = mcp_writ::runtime::wait::ShutdownPolicy::Pid1NonUnix;
    mcp_writ::runtime::wait::wait_for_session_shutdown(
        shutdown_policy,
        launched.child,
        launched.auditor_handle,
        audit_logger,
        launched.session_audit,
        report_target,
        launched.keeps,
    )
    .await;
}

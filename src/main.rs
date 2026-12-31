use mcp_writ::cli::{self, CliOutput};
use mcp_writ::container::options::{ContainerizeOptions, RunImageOptions, WrapOptions};
use mcp_writ::execution::ExecutionTarget;
use mcp_writ::policy::loader::load_policy_or_default_for_target;
use mcp_writ::runtime::lifecycle::{self, SessionAuditContext};
use mcp_writ::verifier::fail_on::{FailOn, NONE_STARTUP_WARNING};

fn run_image_exit_status(result: Result<i32, Box<dyn std::error::Error>>) -> i32 {
    let code = result.unwrap_or_else(|e| {
        eprintln!("Error: {e}");
        1
    });
    mcp_writ::container::backends::oci::wait_for_pending_unit_removals();
    code
}

#[test]
fn run_image_preserves_workload_and_launch_failure_status_after_drain() {
    assert_eq!(run_image_exit_status(Ok(23)), 23);
    assert_eq!(
        run_image_exit_status(Err("container launch failed".into())),
        1
    );
}

fn main() {
    #[cfg(windows)]
    mcp_writ::warden::recover_host_appcontainers();
    #[cfg(unix)]
    mcp_writ::warden::restore_child_exit_reporting();
    // Internal PR-09 helpers — `namespaced-init` (the process that
    // becomes the workload) and `namespaced-probe` (capability probe).
    // Dispatched BEFORE the tokio runtime starts: the runtime's worker
    // threads would make the process multithreaded, and
    // `unshare(CLONE_NEWUSER)` fails with EINVAL from a multithreaded
    // caller. These entry points never appear in `--help` and cannot
    // collide with real subcommands.
    #[cfg(target_os = "linux")]
    {
        let mut argv = std::env::args(); // nosemgrep: rust.lang.security.args.args
        let _exe = argv.next();
        match argv.next().as_deref() {
            Some(mcp_writ::commands::namespaced_run::INIT_SUBCOMMAND) => {
                std::process::exit(mcp_writ::commands::namespaced_run::namespaced_init_entry());
            }
            Some(mcp_writ::commands::namespaced_run::PROBE_SUBCOMMAND) => {
                std::process::exit(mcp_writ::commands::namespaced_run::namespaced_probe_entry());
            }
            Some(mcp_writ::commands::namespaced_run::CUSTODY_SUBCOMMAND) => {
                std::process::exit(mcp_writ::commands::namespaced_run::namespaced_custody_entry());
            }
            _ => {}
        }
    }
    // The process a guard starts to clean up after it should it get
    // SIGKILL; never in `--help`. Only this binary serves it, so only this
    // binary lets a guard start one.
    #[cfg(target_os = "macos")]
    {
        if std::env::args_os().nth(1).as_deref() // nosemgrep: rust.lang.security.args-os.args-os
            == Some(std::ffi::OsStr::new(mcp_writ::stop_signal::owner::SUBCOMMAND))
        {
            std::process::exit(mcp_writ::commands::cleanup_owner::entry());
        }
        mcp_writ::stop_signal::owner::allow();
    }
    // Parse and dispatch synchronous commands before constructing a
    // Tokio runtime. `inspect`, `capability-matrix`, `policy resolve`,
    // help/version output, and parse errors never await anything; paying
    // runtime startup there dominates their process-start latency.
    let output = match cli::parse_args() {
        Ok(output) => output,
        Err(e) => {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
    };
    if requires_runtime(&output) {
        run_async(output);
    } else {
        run_sync(output);
    }
}

fn requires_runtime(output: &CliOutput) -> bool {
    !matches!(
        output,
        CliOutput::Inspect(_)
            | CliOutput::CapabilityMatrix
            | CliOutput::PolicyResolve(_)
            | CliOutput::Info(_)
    )
}

fn run_sync(output: CliOutput) {
    match output {
        CliOutput::Inspect(a) => {
            mcp_writ::commands::inspect::run_inspect(a);
        }
        CliOutput::CapabilityMatrix => {
            mcp_writ::commands::capability_matrix::run_capability_matrix();
        }
        CliOutput::PolicyResolve(a) => {
            mcp_writ::commands::policy_resolve::run_policy_resolve(a);
        }
        CliOutput::Info(msg) => {
            print!("{msg}");
            std::process::exit(0);
        }
        _ => unreachable!("async command dispatched without a runtime"),
    }
}

fn run_async(output: CliOutput) {
    // Match `#[tokio::main]`'s multi-threaded, fully-enabled runtime,
    // but construct it only after synchronous commands have already
    // exited without one.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to initialize Tokio runtime");
    runtime.block_on(real_main(output));
}

async fn real_main(output: CliOutput) {
    // 1. Dispatch the commands whose implementations await.
    let args = match output {
        CliOutput::Run(a) => a,
        CliOutput::GeneratePolicy(a) => {
            mcp_writ::commands::generate_policy::run_generate_policy(a).await;
            return;
        }
        CliOutput::Plan(a) => {
            mcp_writ::commands::plan::run_plan(a).await;
        }
        CliOutput::RunImage(a) => {
            let result = mcp_writ::container::runner::run_image(&RunImageOptions::from(a)).await;
            std::process::exit(run_image_exit_status(result));
        }
        CliOutput::WrapImage(a) => {
            match mcp_writ::container::wrap::wrap_image(&WrapOptions::from(a)).await {
                Ok(result) => {
                    println!("{result}");
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    std::process::exit(1);
                }
            }
            return;
        }
        CliOutput::Containerize(a) => {
            match mcp_writ::container::containerize::containerize(&ContainerizeOptions::from(a))
                .await
            {
                Ok(result) => {
                    println!("{result}");
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    std::process::exit(1);
                }
            }
            return;
        }
        CliOutput::DnsGate(a) => {
            mcp_writ::commands::dns_gate::run_dns_gate(a).await;
        }
        CliOutput::UnotifyRun(a) => {
            mcp_writ::commands::unotify_run::run_unotify(a).await;
        }
        CliOutput::NamespacedRun(a) => {
            mcp_writ::commands::namespaced_run::run_namespaced(a).await;
        }
        CliOutput::EbpfRun(a) => {
            mcp_writ::commands::ebpf_run::run_ebpf(a).await;
        }
        CliOutput::MacosProxyRun(a) => {
            mcp_writ::commands::macos_proxy_run::run_macos_proxy(a).await;
        }
        CliOutput::Check(a) => {
            mcp_writ::commands::check::run_check(a).await;
        }
        CliOutput::Inspect(_)
        | CliOutput::CapabilityMatrix
        | CliOutput::PolicyResolve(_)
        | CliOutput::Info(_) => unreachable!("synchronous command reached the async runtime"),
    };

    if args.isolation == Some(mcp_writ::execution::IsolationKind::WindowsSandbox) {
        let fail_on = match FailOn::resolve_from_process_env(args.fail_on_cli.map(|v| v.as_str())) {
            Ok(value) => value,
            Err(e) => {
                eprintln!("Error: {e}");
                std::process::exit(1);
            }
        };
        if fail_on == FailOn::None {
            eprintln!("{NONE_STARTUP_WARNING}");
        }
        let options = mcp_writ::container::sandbox::SandboxRunOptions {
            sandbox: args.sandbox,
            policy: args.policy,
            server: args.server,
            command: args.command,
            report: args.report,
            fail_on,
            max_frame_bytes: args.max_frame_bytes,
        };
        match mcp_writ::container::sandbox::run(&options).await {
            Ok(code) => std::process::exit(code),
            Err(e) => {
                eprintln!("Error: {e}");
                std::process::exit(1);
            }
        }
    }

    // Validate the --report destination up front: an explicitly requested
    // report that cannot be written must never exit successfully — and the
    // failure must surface before the workload starts, not after it ran.
    // The file is created (truncating any previous report); every launch
    // stage then overwrites it with the current state. The probe goes
    // through the same atomic publish as the report itself so a symlink
    // planted at the destination is never followed.
    if let Some(path) = &args.report
        && let Err(e) = mcp_writ::fspriv::write_file_atomic(path, b"")
    {
        eprintln!(
            "Error: cannot write launch report to '{}': {e}",
            path.display()
        );
        std::process::exit(1);
    }

    // The launch correlation id is minted before the first fallible
    // stage so every audit record and every report — including a
    // pre-launch refusal — shares it.
    let launch_id = uuid::Uuid::now_v7();
    let mut session_audit = SessionAuditContext::pre_policy(launch_id, "mcp-writ");

    // An early exit still owes an explicitly requested --report a valid
    // JSON body: the up-front validation left a truncated (empty) file,
    // so a refused launch records a `failed` result, not a non-JSON hole.
    let report_path = args.report.clone();
    let report_dry_run = args.dry_run;
    // The launch target records the mechanism choice even for a
    // pre-launch failure report — `--windows-mechanism` must be visible
    // in the artifact a refused launch leaves behind.
    let target = match args.windows_mechanism {
        Some(m) => ExecutionTarget::native().with_native_windows_mechanism(m),
        None => ExecutionTarget::native(),
    };
    let report_target = target.clone();
    let write_prelaunch_failure =
        move |detail: String, policy: Option<mcp_writ::audit_log::PolicyAuditContext>| {
            let Some(path) = &report_path else {
                return;
            };
            let report = mcp_writ::enforcement::LaunchReport {
                schema_version: mcp_writ::enforcement::LAUNCH_REPORT_SCHEMA_VERSION,
                launch_id,
                created_at: mcp_writ::audit_log::now_iso8601_millis(),
                target: report_target.clone(),
                policy,
                dry_run: report_dry_run,
                allow_replaceable_paths: mcp_writ::fspriv::replaceable_paths_permitted(),
                plan: mcp_writ::enforcement::EnforcementPlan {
                    controls: Vec::new(),
                    grants: Vec::new(),
                    tools: Vec::new(),
                    limitations: vec![
                        "launch aborted before the enforcement plan was computed".to_string(),
                    ],
                    egress_layers: None,
                    mechanism: None,
                },
                observations: Vec::new(),
                result: Some(mcp_writ::enforcement::LaunchOutcome {
                    status: "failed",
                    detail: Some(detail),
                    exit_code: Some(1),
                }),
                // No launch pipeline ran — identity was never assessed.
                code_identity: None,
                guest_runner: None,
                guest: None,
                isolation: None,
                correction_candidates: None,
                workers: Vec::new(),
            };
            if let Err(e) = report.write_to(path) {
                eprintln!(
                    "Error: failed to write launch report to '{}': {e}",
                    path.display()
                );
            }
        };

    let fail_on = match FailOn::resolve_from_process_env(args.fail_on_cli.map(|v| v.as_str())) {
        Ok(v) => v,
        Err(e) => {
            let detail = e.to_string();
            eprintln!("Error: {e}");
            write_prelaunch_failure(detail.clone(), None);
            lifecycle::prelaunch_abort(args.audit_log.as_deref(), &session_audit, None, &detail)
                .await;
            std::process::exit(1);
        }
    };
    if fail_on == FailOn::None {
        eprintln!("{NONE_STARTUP_WARNING}");
    }

    // 2. Validate transport (MVP: stdio only)
    if args.transport != "stdio" {
        let detail = format!(
            "only 'stdio' transport is supported (got '{}')",
            args.transport
        );
        eprintln!("Error: {detail}");
        write_prelaunch_failure(detail.clone(), None);
        lifecycle::prelaunch_abort(args.audit_log.as_deref(), &session_audit, None, &detail).await;
        std::process::exit(1);
    }

    // 3. Load policy and bind to a single server identity.
    //    `mcp-writ run` spawns the workload natively, so the policy is
    //    validated against this host's OS — the native target. A refused
    //    load/bind is a `policy.error` under this launch's correlation id.
    let policy = match load_policy_or_default_for_target(args.policy.as_deref(), &target) {
        Ok(p) => p,
        Err(e) => {
            let detail = format!("failed to load policy: {e}");
            eprintln!("Error loading policy: {e}");
            write_prelaunch_failure(detail.clone(), None);
            lifecycle::prelaunch_abort(
                args.audit_log.as_deref(),
                &session_audit,
                Some("load"),
                &detail,
            )
            .await;
            std::process::exit(1);
        }
    };
    let mut policy = match policy.bind_to_server(args.server.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            let detail = format!("failed to bind policy to server: {e}");
            eprintln!("Error binding policy to server: {e}");
            write_prelaunch_failure(detail.clone(), None);
            lifecycle::prelaunch_abort(
                args.audit_log.as_deref(),
                &session_audit,
                Some("bind"),
                &detail,
            )
            .await;
            std::process::exit(1);
        }
    };
    if let Err(e) = mcp_writ::policy::isolation::launch::check_launch(&policy, &target) {
        let detail = format!("refusing launch: {e}");
        eprintln!("Error: {detail}");
        write_prelaunch_failure(detail.clone(), None);
        lifecycle::prelaunch_abort(
            args.audit_log.as_deref(),
            &session_audit,
            Some("load"),
            &detail,
        )
        .await;
        std::process::exit(1);
    }
    // Binding selects the exact server ruleset the launch will enforce;
    // only then can the operator-approved effective digest mean the same
    // bytes. The gate also proves replacement-resistant sources and, on
    // Unix, provenance independent of a same-uid workload before the
    // policy becomes launch authority.
    if let Err(e) = mcp_writ::policy::authority::authorize_native_launch(&mut policy) {
        let detail = format!("refusing launch: {e}");
        eprintln!("Error: {detail}");
        write_prelaunch_failure(detail.clone(), None);
        lifecycle::prelaunch_abort(
            args.audit_log.as_deref(),
            &session_audit,
            Some("load"),
            &detail,
        )
        .await;
        std::process::exit(1);
    }
    // Policy identity for the launch report and correlated audit events.
    // A hash failure here is diagnostic-only — never blocks the launch.
    let policy_context = match policy.audit_context() {
        Ok(ctx) => Some(ctx),
        Err(e) => {
            eprintln!("Warning: could not compute effective policy hash: {e}");
            None
        }
    };

    // Fail-closed write-grant conflicts: a grant covering a file this
    // policy load read (root document, extends/include ancestors, or an
    // @file schema) lets the workload rewrite what every later launch
    // trusts; a grant covering the --report destination lets it
    // fabricate or destroy launch evidence. Refuse before the spawn.
    let launch_write_grants = policy.write_grant_spellings();
    for source in policy.source_files() {
        if let Some(conflict) = mcp_writ::audit_log::policy_source_write_conflict(
            launch_write_grants.iter().cloned(),
            &source,
        ) {
            let detail = format!(
                "refusing launch: write grant reaches policy source '{}': {conflict}",
                source.display()
            );
            eprintln!("Error: {detail}");
            write_prelaunch_failure(detail.clone(), policy_context.clone());
            lifecycle::prelaunch_abort(args.audit_log.as_deref(), &session_audit, None, &detail)
                .await;
            std::process::exit(1);
        }
    }
    match mcp_writ::container::runner_resolve::enforcement_artifact_write_conflict(
        &launch_write_grants,
    ) {
        Ok(Some(conflict)) => {
            let detail = format!("refusing launch: {conflict}");
            eprintln!("Error: {detail}");
            write_prelaunch_failure(detail.clone(), policy_context.clone());
            lifecycle::prelaunch_abort(args.audit_log.as_deref(), &session_audit, None, &detail)
                .await;
            std::process::exit(1);
        }
        Ok(None) => {}
        Err(e) => {
            let detail = format!(
                "refusing launch: cannot prove enforcement artifacts disjoint from write grants: {e}"
            );
            eprintln!("Error: {detail}");
            write_prelaunch_failure(detail.clone(), policy_context.clone());
            lifecycle::prelaunch_abort(args.audit_log.as_deref(), &session_audit, None, &detail)
                .await;
            std::process::exit(1);
        }
    }
    if let Some(ref report) = args.report
        && let Some(conflict) =
            mcp_writ::audit_log::report_write_conflict(launch_write_grants.iter().cloned(), report)
    {
        let detail = format!("refusing --report '{}': {conflict}", report.display());
        eprintln!("Error: {detail}");
        write_prelaunch_failure(detail.clone(), policy_context.clone());
        lifecycle::prelaunch_abort(args.audit_log.as_deref(), &session_audit, None, &detail).await;
        std::process::exit(1);
    }

    // 4. Initialize tracing based on verbosity or policy.logging.level
    let trace_level = if args.verbose > 0 {
        match args.verbose {
            1 => tracing::Level::DEBUG,
            _ => tracing::Level::TRACE,
        }
    } else {
        mcp_writ::policy::tracing_level_from_policy(&policy.logging.level)
    };
    mcp_writ::commands::tracing_init::init_tracing_with_level(trace_level);
    tracing::info!("Policy loaded (version {})", policy.version);

    if policy.logging.fail_closed && args.audit_log.is_none() {
        let detail =
            "--audit-log <path> is required when logging.fail_closed is true (the default)"
                .to_string();
        eprintln!("Error: {detail}");
        write_prelaunch_failure(detail.clone(), policy_context.clone());
        lifecycle::prelaunch_abort(args.audit_log.as_deref(), &session_audit, None, &detail).await;
        std::process::exit(1);
    }

    // MCP_WRIT_SKIP_SANDBOX / --dry-run downgrade what the launch
    // enforces; the flags are read before the sink opens so
    // guard.started can record them.
    let env_skip_sandbox = std::env::var("MCP_WRIT_SKIP_SANDBOX")
        .map(|v| {
            let v = v.trim().to_lowercase();
            v == "1" || v == "true"
        })
        .unwrap_or(false);

    // 5. Initialize audit logger, then open the lifecycle bracket:
    //    `guard.started` records the sink's open (with the sandbox
    //    bypass / dry-run flags in details), `policy.loaded` the policy
    //    and fail_on dial that gate this launch.
    let audit_logger = match args.audit_log {
        Some(ref path) => {
            let sync_mode = if args.audit_sync {
                mcp_writ::audit_log::AuditSyncMode::EveryEvent
            } else {
                mcp_writ::audit_log::AuditSyncMode::Buffered
            };
            // A workload-writable audit sink can rewrite its own record;
            // refuse before the file opens.
            if let Some(conflict) =
                mcp_writ::audit_log::audit_sink_write_conflict(policy.write_grant_spellings(), path)
            {
                let detail = format!("refusing audit log '{}': {conflict}", path.display());
                eprintln!("Error: {detail}");
                write_prelaunch_failure(detail.clone(), policy_context.clone());
                lifecycle::prelaunch_abort(None, &session_audit, None, &detail).await;
                std::process::exit(1);
            }
            match mcp_writ::audit_log::AuditLogger::to_file_with_options(
                path,
                policy.logging.fail_closed,
                sync_mode,
            ) {
                Ok(logger) => logger,
                Err(e) => {
                    let detail = format!("failed to open audit log '{}': {e}", path.display());
                    eprintln!("Error: {detail}");
                    write_prelaunch_failure(detail.clone(), policy_context.clone());
                    // The sink path just failed to open and the failure
                    // was already reported — the abort bracket goes to
                    // the tracing sink rather than re-opening (and
                    // re-reporting) the same path.
                    lifecycle::prelaunch_abort(None, &session_audit, None, &detail).await;
                    std::process::exit(1);
                }
            }
        }
        None => {
            if policy.logging.fail_closed {
                let detail =
                    "--audit-log <path> is required when logging.fail_closed is true".to_string();
                eprintln!("Error: {detail}");
                write_prelaunch_failure(detail.clone(), policy_context.clone());
                lifecycle::prelaunch_abort(None, &session_audit, None, &detail).await;
                std::process::exit(1);
            }
            mcp_writ::audit_log::AuditLogger::to_tracing()
        }
    };

    session_audit.policy = policy_context.clone();
    let mut started_extra = String::new();
    if env_skip_sandbox {
        started_extra.push_str("sandbox=skipped via MCP_WRIT_SKIP_SANDBOX");
    }
    if args.dry_run {
        if !started_extra.is_empty() {
            started_extra.push(' ');
        }
        started_extra.push_str("dry_run=true");
    }
    if args.audit_sync {
        if !started_extra.is_empty() {
            started_extra.push(' ');
        }
        started_extra.push_str("audit_sync=true");
    }
    if policy.environment.inherit_parent {
        // Ambient inheritance is an explicit downgrade — warn once and
        // carry the opt-in on the session bracket.
        eprintln!(
            "Warning: environment.inherit-parent — the child inherits every launcher \
             environment variable, including secrets"
        );
        if !started_extra.is_empty() {
            started_extra.push(' ');
        }
        started_extra.push_str("env=inherit-parent");
    }
    lifecycle::guard_started(
        &audit_logger,
        &session_audit,
        (!started_extra.is_empty()).then_some(started_extra.as_str()),
    );
    let policy_source = args
        .policy
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "default".to_string());
    lifecycle::policy_loaded(
        &audit_logger,
        &session_audit,
        fail_on.as_str(),
        &policy,
        &policy_source,
    );

    // 6. Supply chain verification, spawn, and auditor relay
    //    (shared with mcp-secure-runner via runtime::launch)
    let skip_sandbox = args.dry_run || env_skip_sandbox;
    let skip_reason = if skip_sandbox {
        Some(match (args.dry_run, env_skip_sandbox) {
            (true, true) => "dry-run and MCP_WRIT_SKIP_SANDBOX",
            (true, false) => "dry-run",
            (false, true) => "MCP_WRIT_SKIP_SANDBOX",
            (false, false) => "unspecified",
        })
    } else {
        None
    };
    let launched = match mcp_writ::runtime::launch::launch(
        mcp_writ::runtime::launch::LaunchConfig {
            argv: args.command,
            policy,
            fail_on,
            dry_run: args.dry_run,
            skip_sandbox,
            skip_reason,
            spawned_log_label: "MCP server spawned",
            policy_context,
            launch_id: Some(launch_id),
            // A native run inherits the machine's temp configuration —
            // the guest contract's TMPDIR override is the runner's job.
            workload_tmpdir: None,
            windows_mechanism: args.windows_mechanism,
            // Native `run` always goes through the selector — an absent
            // flag is the `auto` request. `None` would mean the legacy
            // no-selection dispatch reserved for the in-guest runner.
            linux_mechanism: args
                .linux_mechanism
                .or(Some(mcp_writ::execution::LinuxMechanismRequest::Auto)),
            dns_upstream: args.dns_upstream,
            component: mcp_writ::runtime::launch::Emitter::Host,
            max_frame_bytes: args
                .max_frame_bytes
                .unwrap_or(mcp_writ::framing::DEFAULT_MAX_FRAME_BYTES),
        },
        &audit_logger,
    )
    .await
    {
        Ok(l) => l,
        Err(e) => {
            // Every launch failure carries the plan plus a `failed`
            // result — a `--report` write records exactly that, never an
            // empty success. The same report goes to stderr for every
            // variant, so a failure is diagnosable without --report too.
            eprintln!("{}", e.describe());
            let report = e.into_report().await;
            eprintln!("launch report: {}", report.to_json());
            if let Some(path) = &args.report {
                match report.write_to(path) {
                    Ok(()) => {
                        eprintln!("launch report (failed) written to {}", path.display())
                    }
                    Err(e2) => eprintln!(
                        "Error: failed to write launch report to '{}': {e2}",
                        path.display()
                    ),
                }
            }
            // The launch already emitted `server.error`; close the guard
            // bracket with the same failed outcome the report carries.
            lifecycle::launch_failed_exit(&audit_logger, &session_audit, &report).await;
        }
    };

    // The report reflects the running session until the wait loop
    // rewrites it with the final result.
    if let Some(path) = &args.report
        && let Err(e) = launched.report.write_to(path)
    {
        eprintln!(
            "Error: failed to write launch report to '{}': {e}",
            path.display()
        );
        // A session whose report cannot be recorded must not exit
        // successfully — kill the just-spawned child and fail now.
        launched
            .abort(
                &audit_logger,
                mcp_writ::enforcement::LaunchOutcome {
                    status: "failed",
                    detail: Some(format!("failed to write launch report: {e}")),
                    exit_code: Some(1),
                },
            )
            .await;
        // `abort` closes this audit bracket itself. If the initial reap
        // could not confirm termination, its child+pins moved to the
        // process-wide deferred cleanup registry; do not let
        // `std::process::exit` abandon that owner. When the reap succeeded
        // the registry is empty and this returns immediately.
        if let Err(e) = mcp_writ::runtime::launch::wait_for_deferred_cleanups().await {
            eprintln!("cleanup drain failed: {e}");
        }
        if let Err(error) = mcp_writ::runtime::launch::wait_for_retained_pins().await {
            eprintln!("cleanup drain failed: {error}");
        }
        std::process::exit(1);
    }
    let report_target = args
        .report
        .map(|path| mcp_writ::runtime::wait::ReportTarget {
            report: launched.report,
            path,
            cross_uid_channel: false,
            guest_report_key: None,
            audit_snapshot_source: None,
            call_tally: Some(launched.call_tally.clone()),
            declared_tools: launched.declared_tools.clone(),
        });

    // SIGUSR1 re-opens the file audit sink — the logrotate coexistence
    // path. The binding is a per-binary opt-in ahead of the shared wait
    // loop, not part of it: a command that never asks for rotation keeps
    // USR1's default terminate disposition. The listener is detached —
    // process exit ends it after the session releases its resources.
    #[cfg(unix)]
    mcp_writ::runtime::wait::spawn_audit_reopen_listener(&audit_logger, &launched.session_audit);

    // 7. Wait for child exit, auditor completion, or a stop signal. The
    //    wait loop closes the audit bracket (server.disconnected →
    //    session.ended → guard.stopped) on every exit path.
    mcp_writ::runtime::wait::wait_for_session_shutdown(
        mcp_writ::runtime::wait::ShutdownPolicy::Host(launched.stop_signals),
        launched.child,
        launched.auditor_handle,
        audit_logger,
        launched.session_audit,
        report_target,
        launched.keeps,
    )
    .await
}

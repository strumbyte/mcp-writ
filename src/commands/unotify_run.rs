//! `mcp-writ unotify-run` — the PR-07 Linux IP-layer PoC.
//!
//! Launches `-- <command>` under the ordinary Linux sandbox pipeline
//! (`no_new_privs` → Landlock → seccomp) plus a seccomp
//! user-notification filter on `connect(2)`, supervised in-process by
//! `crate::warden::unotify`. Wiring mirrors the `run`/`dns-gate`
//! pre-launch contract: policy load/bind → tracing → audit sink →
//! `guard.started`/`policy.loaded` → supervise → `guard.stopped`. The
//! command is not an MCP session — no `session.*`/`server.*` records
//! apply; allowed connects emit `sandbox.network_allowed` (buffered)
//! and denied ones `sandbox.network_denied`, both under the launch's
//! correlation id.
//!
//! The `run` launch contract applies unchanged: `argv[0]` is resolved
//! to the exec'd image (`resolve_command_path`), `defaults.environment`
//! restricts the child environment, and `binary-hash`/`entrypoint-hash`
//! pins run the verify → bind → reverify chain — a mismatch refuses
//! the launch.
//!
//! Fail-closed ordering: capability and policy checks refuse before
//! spawn; supervisor loss or a dead fail-closed audit sink kill the
//! supervised child rather than let it continue unenforced.

use crate::cli::UnotifyArgs;

/// Entry point for the `unotify-run` subcommand. Always exits the
/// process (like `run`/`dns-gate`).
pub async fn run_unotify(args: UnotifyArgs) -> ! {
    imp::run(args).await
}

#[cfg(target_os = "linux")]
mod imp {
    use std::time::Duration;

    use super::UnotifyArgs;
    use crate::runtime::lifecycle::{self, SessionAuditContext};
    use crate::verifier::fail_on::{FailOn, NONE_STARTUP_WARNING};
    use crate::warden::unotify::{
        self, GrantSource, IpLayerEvaluator, Supervisor, SupervisorConfig, SupervisorEnd,
        SupervisorExit, SupervisorStats,
    };

    /// How the supervised run ended — the select arm that fired.
    enum RunExit {
        /// The child exited on its own.
        Child(std::io::Result<std::process::Output>),
        /// The supervisor loop died — the child must be killed
        /// (its connects are already ENOSYS at the kernel).
        SupervisorLost {
            reason: String,
            stats: SupervisorStats,
        },
        /// SIGINT/SIGTERM/SIGHUP/SIGQUIT arrived — forwarded to the
        /// supervised tree.
        Signal { signo: i32, code: i32 },
        /// The fail-closed audit sink failed mid-run.
        AuditFailed,
    }

    pub async fn run(args: UnotifyArgs) -> ! {
        let launch_id = uuid::Uuid::now_v7();
        let mut session_audit = SessionAuditContext::pre_policy(launch_id, "mcp-writ-unotify");

        // An explicitly requested report that cannot be written must
        // never exit successfully — validate the destination before
        // anything runs (same contract as `run --report`).
        if let Some(path) = &args.report
            && let Err(e) = crate::fspriv::write_file_atomic(path, b"")
        {
            eprintln!("Error: cannot write report to '{}': {e}", path.display());
            std::process::exit(1);
        }
        // The report writer captures the fixed identifiers; each call
        // stamps the current state + counters. Returns `false` when an
        // explicitly requested report could not be written — the
        // caller turns a final-write failure into a non-zero exit so a
        // missing report never accompanies a success status.
        let report_path = args.report.clone();
        let allowlist_path = args.allowlist.clone();
        let write_report = move |state: &str,
                                 reason: Option<&str>,
                                 policy: Option<&crate::policy::Policy>,
                                 ctx: Option<&crate::audit_log::PolicyAuditContext>,
                                 stats: Option<&SupervisorStats>,
                                 missing: &[&'static str]| {
            let Some(path) = &report_path else {
                return true;
            };
            let body = unotify::report_json(
                launch_id,
                state,
                reason,
                policy,
                ctx,
                allowlist_path.as_deref(),
                stats,
                missing,
            );
            match crate::fspriv::write_file_atomic(path, (body + "\n").as_bytes()) {
                Ok(()) => true,
                Err(e) => {
                    eprintln!("Error: failed to write report to '{}': {e}", path.display());
                    false
                }
            }
        };

        let fail_on = match FailOn::resolve_from_process_env(None) {
            Ok(v) => v,
            Err(e) => {
                let detail = e.to_string();
                eprintln!("Error: {e}");
                write_report("failed", Some(&detail), None, None, None, &[]);
                lifecycle::prelaunch_abort(
                    args.audit_log.as_deref(),
                    &session_audit,
                    None,
                    &detail,
                )
                .await;
                std::process::exit(1);
            }
        };
        if fail_on == FailOn::None {
            eprintln!("{NONE_STARTUP_WARNING}");
        }

        // Policy load + bind — the workload launches natively, so the
        // policy validates against this host the same way `run` does.
        let policy = match crate::policy::loader::load_policy_or_default_for_target(
            args.policy.as_deref(),
            &crate::execution::ExecutionTarget::native(),
        )
        .and_then(|p| {
            crate::policy::isolation::launch::refuse_version_4(&p, "unotify-run")?;
            Ok(p)
        }) {
            Ok(p) => p,
            Err(e) => {
                let detail = format!("failed to load policy: {e}");
                eprintln!("Error loading policy: {e}");
                write_report("failed", Some(&detail), None, None, None, &[]);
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
        // Policy provenance is checked after binding below: the approval
        // digest names the exact effective policy that is about to become
        // launch authority.
        let mut policy = match policy.bind_to_server(args.server.as_deref()) {
            Ok(p) => p,
            Err(e) => {
                let detail = format!("failed to bind policy to server: {e}");
                eprintln!("Error binding policy to server: {e}");
                write_report("failed", Some(&detail), None, None, None, &[]);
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
        if let Err(e) = crate::policy::authority::authorize_native_launch(&mut policy) {
            let detail = format!("refusing launch: {e}");
            eprintln!("Error: {detail}");
            write_report("failed", Some(&detail), None, None, None, &[]);
            lifecycle::prelaunch_abort(
                args.audit_log.as_deref(),
                &session_audit,
                Some("load"),
                &detail,
            )
            .await;
            std::process::exit(1);
        }
        let policy_context = match policy.audit_context() {
            Ok(ctx) => Some(ctx),
            Err(e) => {
                eprintln!("Warning: could not compute effective policy hash: {e}");
                None
            }
        };

        // Fail-closed write-grant conflicts: a grant covering a file
        // this policy load read lets the workload rewrite what every
        // later launch trusts; a grant covering --report lets it
        // fabricate launch evidence.
        let launch_write_grants = policy.write_grant_spellings();
        for source in policy.source_files() {
            if let Some(conflict) = crate::audit_log::policy_source_write_conflict(
                launch_write_grants.iter().cloned(),
                &source,
            ) {
                let detail = format!(
                    "refusing launch: write grant reaches policy source '{}': {conflict}",
                    source.display()
                );
                eprintln!("Error: {detail}");
                write_report(
                    "failed",
                    Some(&detail),
                    Some(&policy),
                    policy_context.as_ref(),
                    None,
                    &[],
                );
                lifecycle::prelaunch_abort(
                    args.audit_log.as_deref(),
                    &session_audit,
                    None,
                    &detail,
                )
                .await;
                std::process::exit(1);
            }
        }
        match crate::container::runner_resolve::enforcement_artifact_write_conflict(
            &launch_write_grants,
        ) {
            Ok(Some(conflict)) => {
                let detail = format!("refusing launch: {conflict}");
                eprintln!("Error: {detail}");
                write_report(
                    "failed",
                    Some(&detail),
                    Some(&policy),
                    policy_context.as_ref(),
                    None,
                    &[],
                );
                lifecycle::prelaunch_abort(
                    args.audit_log.as_deref(),
                    &session_audit,
                    None,
                    &detail,
                )
                .await;
                std::process::exit(1);
            }
            Ok(None) => {}
            Err(e) => {
                let detail = format!(
                    "refusing launch: cannot prove enforcement artifacts disjoint from write grants: {e}"
                );
                eprintln!("Error: {detail}");
                write_report(
                    "failed",
                    Some(&detail),
                    Some(&policy),
                    policy_context.as_ref(),
                    None,
                    &[],
                );
                lifecycle::prelaunch_abort(
                    args.audit_log.as_deref(),
                    &session_audit,
                    None,
                    &detail,
                )
                .await;
                std::process::exit(1);
            }
        }
        if let Some(ref report) = args.report
            && let Some(conflict) =
                crate::audit_log::report_write_conflict(launch_write_grants.iter().cloned(), report)
        {
            let detail = format!("refusing --report '{}': {conflict}", report.display());
            eprintln!("Error: {detail}");
            write_report(
                "failed",
                Some(&detail),
                Some(&policy),
                policy_context.as_ref(),
                None,
                &[],
            );
            lifecycle::prelaunch_abort(None, &session_audit, None, &detail).await;
            std::process::exit(1);
        }

        let trace_level = if args.verbose > 0 {
            match args.verbose {
                1 => tracing::Level::DEBUG,
                _ => tracing::Level::TRACE,
            }
        } else {
            crate::policy::tracing_level_from_policy(&policy.logging.level)
        };
        crate::commands::tracing_init::init_tracing_with_level(trace_level);

        if policy.logging.fail_closed && args.audit_log.is_none() {
            let detail =
                "--audit-log <path> is required when logging.fail_closed is true (the default)"
                    .to_string();
            eprintln!("Error: {detail}");
            write_report(
                "failed",
                Some(&detail),
                Some(&policy),
                policy_context.as_ref(),
                None,
                &[],
            );
            lifecycle::prelaunch_abort(args.audit_log.as_deref(), &session_audit, None, &detail)
                .await;
            std::process::exit(1);
        }

        let audit_logger = match args.audit_log {
            Some(ref path) => {
                let sync_mode = if args.audit_sync {
                    crate::audit_log::AuditSyncMode::EveryEvent
                } else {
                    crate::audit_log::AuditSyncMode::Buffered
                };
                // A workload-writable audit sink can rewrite its own
                // record; refuse before the file opens.
                if let Some(conflict) = crate::audit_log::audit_sink_write_conflict(
                    policy.write_grant_spellings(),
                    path,
                ) {
                    let detail = format!("refusing audit log '{}': {conflict}", path.display());
                    eprintln!("Error: {detail}");
                    write_report(
                        "failed",
                        Some(&detail),
                        Some(&policy),
                        policy_context.as_ref(),
                        None,
                        &[],
                    );
                    lifecycle::prelaunch_abort(None, &session_audit, None, &detail).await;
                    std::process::exit(1);
                }
                match crate::audit_log::AuditLogger::to_file_with_options(
                    path,
                    policy.logging.fail_closed,
                    sync_mode,
                ) {
                    Ok(logger) => logger,
                    Err(e) => {
                        let detail = format!("failed to open audit log '{}': {e}", path.display());
                        eprintln!("Error: {detail}");
                        write_report(
                            "failed",
                            Some(&detail),
                            Some(&policy),
                            policy_context.as_ref(),
                            None,
                            &[],
                        );
                        lifecycle::prelaunch_abort(None, &session_audit, None, &detail).await;
                        std::process::exit(1);
                    }
                }
            }
            None => crate::audit_log::AuditLogger::to_tracing(),
        };

        session_audit.policy = policy_context.clone();
        let mut started_extra = String::from("unotify=true");
        if args.audit_sync {
            started_extra.push_str(" audit_sync=true");
        }
        if policy.environment.inherit_parent {
            tracing::warn!(
                "environment.inherit-parent — the child inherits every launcher \
                 environment variable, including secrets"
            );
            started_extra.push_str(" env=inherit-parent");
        }
        lifecycle::guard_started(&audit_logger, &session_audit, Some(started_extra.as_str()));
        lifecycle::policy_loaded(
            &audit_logger,
            &session_audit,
            fail_on.as_str(),
            &policy,
            &args
                .policy
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "default".into()),
        );

        // Capability probe — refuses with an explicit diagnostic when
        // the kernel lacks user notification or CONTINUE. There is no
        // silent degrade: an unsupported launch stops here, audited.
        if let Err(reason) = unotify::check_support() {
            eprintln!("Error: seccomp user notification unsupported: {reason}");
            let detail = reason.to_string();
            write_report(
                "unsupported",
                Some(&detail),
                Some(&policy),
                policy_context.as_ref(),
                None,
                &reason.requirements,
            );
            lifecycle::guard_stopped(
                &audit_logger,
                &session_audit,
                "failed",
                Some(2),
                Some(&detail),
            );
            let _ = audit_logger.shutdown().await;
            std::process::exit(2);
        }

        // The policy's IP-layer projection — refuses rules this layer
        // would silently widen (port-qualified allows).
        let evaluator = match IpLayerEvaluator::new(&policy.network.outbound) {
            Ok(e) => e,
            Err(detail) => {
                eprintln!("Error: {detail}");
                write_report(
                    "invalid-policy",
                    Some(&detail),
                    Some(&policy),
                    policy_context.as_ref(),
                    None,
                    &[],
                );
                lifecycle::guard_stopped(
                    &audit_logger,
                    &session_audit,
                    "failed",
                    Some(2),
                    Some(&detail),
                );
                let _ = audit_logger.shutdown().await;
                std::process::exit(2);
            }
        };

        // The launch contract beyond the OS sandbox — the same steps
        // `run` performs in `runtime::launch`: resolve argv[0] to the
        // executable image (the child execs it while keeping the
        // caller's argv[0] spelling), and when the policy pins hashes,
        // verify → bind → reverify so the spawned object is the checked
        // one.
        let (command_argv, resolved_exe) = match crate::workload::resolve_launch(
            &args.command[0],
            !policy.hash_entries.is_empty(),
        ) {
            Ok(resolution) => (resolution.into_argv(&args.command), resolution.exe),
            Err(e) => {
                let detail = format!("cannot resolve command '{}': {e}", args.command[0]);
                eprintln!("Error: {detail}");
                write_report(
                    "failed",
                    Some(&detail),
                    Some(&policy),
                    policy_context.as_ref(),
                    None,
                    &[],
                );
                lifecycle::guard_stopped(
                    &audit_logger,
                    &session_audit,
                    "failed",
                    Some(1),
                    Some(&detail),
                );
                let _ = audit_logger.shutdown().await;
                std::process::exit(1);
            }
        };
        let spawn_pin = if policy.hash_entries.is_empty() {
            None
        } else {
            let verify = || -> Result<crate::verifier::hash::SpawnPin, String> {
                let server_names: std::collections::HashSet<_> = policy
                    .hash_entries
                    .iter()
                    .map(|e| e.server_name.as_str())
                    .collect();
                // Verify mints a held pin per launch-identity target;
                // bind and reverify consume them — no pathname re-read.
                let mut verified = crate::verifier::hash::VerifiedWorkload::new();
                for s_name in server_names {
                    verified
                        .verify_server_hashes(s_name, &policy.hash_entries, &audit_logger)
                        .map_err(|e| {
                            format!("supply chain verification failed for '{s_name}': {e}")
                        })?;
                }
                crate::verifier::hash::bind_launched_workload(
                    &command_argv,
                    &resolved_exe,
                    &policy.hash_entries,
                    &audit_logger,
                    Some(&mut verified),
                )
                .map_err(|e| format!("supply chain verification failed: {e}"))?;
                crate::verifier::hash::reverify_immediately_before_spawn(
                    &command_argv,
                    &resolved_exe,
                    &policy.hash_entries,
                    &audit_logger,
                    Some(&mut verified),
                )
                .map_err(|e| format!("supply chain verification failed at spawn: {e}"))
            };
            match verify() {
                Ok(pin) => Some(pin),
                Err(detail) => {
                    eprintln!("Error: {detail}");
                    write_report(
                        "failed",
                        Some(&detail),
                        Some(&policy),
                        policy_context.as_ref(),
                        None,
                        &[],
                    );
                    lifecycle::guard_stopped(
                        &audit_logger,
                        &session_audit,
                        "failed",
                        Some(1),
                        Some(&detail),
                    );
                    let _ = audit_logger.shutdown().await;
                    std::process::exit(1);
                }
            }
        };

        // Without a grant source, `allow host=` name rules have no way
        // to take effect at this layer — surface that instead of
        // letting them look enforced.
        if args.allowlist.is_none() {
            let name_only_allows: Vec<&str> = policy
                .network
                .outbound
                .allowed
                .iter()
                .map(String::as_str)
                .filter(|h| *h != "*" && !crate::policy::host::host_is_ip_literal(h))
                .collect();
            if !name_only_allows.is_empty() {
                tracing::warn!(
                    rules = ?name_only_allows,
                    "allow host rules on names need a name-layer grant — no \
                     --allowlist snapshot is attached, so they stay unenforced \
                     at the IP layer"
                );
            }
        }

        // A workload-writable allowlist snapshot can rewrite the grants
        // its own egress depends on — refuse it like a workload-writable
        // audit sink. Covers the file and any replaceable ancestor.
        if let Some(ref path) = args.allowlist
            && let Some(conflict) =
                crate::audit_log::snapshot_write_conflict(policy.write_grant_spellings(), path)
        {
            let detail = format!(
                "refusing allowlist snapshot '{}': {conflict}",
                path.display()
            );
            eprintln!("Error: {detail}");
            write_report(
                "failed",
                Some(&detail),
                Some(&policy),
                policy_context.as_ref(),
                None,
                &[],
            );
            lifecycle::guard_stopped(
                &audit_logger,
                &session_audit,
                "failed",
                Some(1),
                Some(&detail),
            );
            let _ = audit_logger.shutdown().await;
            std::process::exit(1);
        }

        // Spawn the workload under the sandbox + notification filter.
        // The pin stays held across the spawn — its pre-spawn identity
        // re-check runs inside `spawn_supervised` while the verified
        // object is still open.
        let spawned = match unotify::spawn_supervised(
            &policy,
            &command_argv,
            &resolved_exe,
            spawn_pin.as_ref(),
        ) {
            Ok(s) => s,
            Err(e) => {
                let detail = format!("supervised spawn failed: {e}");
                eprintln!("Error: {detail}");
                write_report(
                    "failed",
                    Some(&detail),
                    Some(&policy),
                    policy_context.as_ref(),
                    None,
                    &[],
                );
                lifecycle::guard_stopped(
                    &audit_logger,
                    &session_audit,
                    "failed",
                    Some(1),
                    Some(&detail),
                );
                let _ = audit_logger.shutdown().await;
                std::process::exit(1);
            }
        };
        let registration_pid = spawned.child.id();
        let launch_tag = spawned.launch_tag;
        let child_pid = registration_pid as i32;
        // The wait runs on a blocking thread that owns the handle; the
        // select loop talks to the child by pid only (group signals)
        // and to this task for the exit status. The launch registration
        // ends here immediately after the leader is reaped.
        let mut wait_task = tokio::task::spawn_blocking(move || {
            let output = spawned.child.wait_with_output();
            unotify::finish_launch_registration(registration_pid, launch_tag);
            output
        });

        let mut supervisor = match Supervisor::start(
            spawned.listener,
            SupervisorConfig {
                evaluator,
                grants: match &args.allowlist {
                    Some(p) => GrantSource::SnapshotFile(p.clone()),
                    None => GrantSource::None,
                },
                logger: audit_logger.clone(),
                launch_id,
                policy_context: policy_context.clone(),
                abstract_unix_allowed: unotify::abstract_unix_unscoped(&policy.network.outbound),
            },
        ) {
            Ok(s) => s,
            Err(e) => {
                let detail = format!("supervisor start failed: {e}");
                eprintln!("Error: {detail}");
                kill_group(child_pid);
                let _ = wait_task.await;
                write_report(
                    "failed",
                    Some(&detail),
                    Some(&policy),
                    policy_context.as_ref(),
                    None,
                    &[],
                );
                lifecycle::guard_stopped(
                    &audit_logger,
                    &session_audit,
                    "failed",
                    Some(1),
                    Some(&detail),
                );
                let _ = audit_logger.shutdown().await;
                std::process::exit(1);
            }
        };
        write_report(
            "running",
            None,
            Some(&policy),
            policy_context.as_ref(),
            None,
            &[],
        );

        // Wait on: child exit | supervisor loss | signal | audit-sink
        // failure. The fail-closed arms kill the supervised tree.
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            .expect("SIGHUP handler");
        let mut sigquit = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::quit())
            .expect("SIGQUIT handler");
        let audit_watch = audit_logger.clone();
        let outcome = tokio::select! {
            res = &mut wait_task => match res {
                Ok(st) => RunExit::Child(st),
                Err(e) => RunExit::SupervisorLost {
                    reason: format!("child wait task failed: {e}"),
                    stats: SupervisorStats::default(),
                },
            },
            end = supervisor.exited() => match end {
                Ok(SupervisorEnd { reason: SupervisorExit::Lost(m), stats }) => {
                    RunExit::SupervisorLost { reason: m, stats }
                }
                Ok(SupervisorEnd { reason: SupervisorExit::Shutdown, stats }) => {
                    // The stop fd is only written by `shutdown` — a
                    // Shutdown without one is a corrupted stop signal;
                    // treat it as a lost supervisor either way.
                    RunExit::SupervisorLost {
                        reason: "supervisor exited without a stop request".to_string(),
                        stats,
                    }
                }
                Err(e) => RunExit::SupervisorLost {
                    reason: format!("supervisor task failed: {e}"),
                    stats: SupervisorStats::default(),
                },
            },
            _ = tokio::signal::ctrl_c() => RunExit::Signal { signo: libc::SIGINT, code: 130 },
            _ = sigterm.recv() => RunExit::Signal { signo: libc::SIGTERM, code: 143 },
            _ = sighup.recv() => RunExit::Signal { signo: libc::SIGHUP, code: 129 },
            _ = sigquit.recv() => RunExit::Signal { signo: libc::SIGQUIT, code: 131 },
            _ = async {
                // Event-driven, not polled: a writer fault must wake
                // the wait immediately even while the run sits idle.
                let mut fail_watch = audit_watch.failure_watch();
                loop {
                    if audit_watch.is_failed() {
                        break;
                    }
                    if fail_watch.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            } => RunExit::AuditFailed,
        };

        let (status, detail, exit_code, stats) = match outcome {
            RunExit::Child(st) => {
                // Child gone — nothing left to supervise.
                let end = supervisor.shutdown().await;
                use std::os::unix::process::ExitStatusExt;
                let code = match st {
                    Ok(out) => out
                        .status
                        .code()
                        .unwrap_or_else(|| 128 + out.status.signal().unwrap_or(0)),
                    Err(_) => 1,
                };
                ("completed", None, code, Some(end.stats))
            }
            RunExit::SupervisorLost { reason, stats } => {
                // The notification fd HUPs when the last supervised
                // task exits — the same event as the `Child` arm reached
                // through the other select arm. If the child is already
                // gone the session completed; report its own status
                // rather than a spurious supervisor loss.
                match tokio::time::timeout(Duration::from_secs(2), &mut wait_task).await {
                    Ok(Ok(Ok(out))) => {
                        use std::os::unix::process::ExitStatusExt;
                        let code = out
                            .status
                            .code()
                            .unwrap_or_else(|| 128 + out.status.signal().unwrap_or(0));
                        ("completed", None, code, Some(stats))
                    }
                    Ok(Ok(Err(e))) => {
                        let detail = format!("child wait failed: {e}");
                        ("failed", Some(detail), 1, Some(stats))
                    }
                    _ => {
                        let detail = format!("supervisor lost — supervised child killed: {reason}");
                        eprintln!("Error: {detail}");
                        kill_group(child_pid);
                        let _ = wait_task.await;
                        ("failed", Some(detail), 1, Some(stats))
                    }
                }
            }
            RunExit::Signal { signo, code } => {
                // Forward the signal to the supervised process group,
                // then give the child a moment before the hard kill.
                // A pid that never materialized must not reach
                // `kill(0)` — that would signal *this* process's own
                // group.
                if child_pid > 0 {
                    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                    unsafe {
                        libc::kill(-child_pid, signo);
                    }
                }
                if (tokio::time::timeout(Duration::from_secs(5), &mut wait_task).await).is_err() {
                    kill_group(child_pid);
                    let _ = wait_task.await;
                }
                let end = supervisor.shutdown().await;
                ("interrupted", None, code, Some(end.stats))
            }
            RunExit::AuditFailed => {
                let detail = "audit sink failed while the run was live (fail-closed): \
                     supervised child killed"
                    .to_string();
                eprintln!("Error: {detail}");
                kill_group(child_pid);
                let _ = wait_task.await;
                let end = supervisor.shutdown().await;
                ("failed", Some(detail), 1, Some(end.stats))
            }
        };

        // A requested report that cannot be written must never pair
        // with a success status — the artifact the operator asked for
        // is the run's record of what happened.
        let report_ok = write_report(
            status,
            detail.as_deref(),
            Some(&policy),
            policy_context.as_ref(),
            stats.as_ref(),
            &[],
        );
        let final_code = if report_ok { exit_code } else { 1 };
        lifecycle::guard_stopped(
            &audit_logger,
            &session_audit,
            status,
            Some(final_code),
            detail.as_deref(),
        );
        // A terminal audit flush failure must not exit successfully.
        let final_code = match audit_logger.shutdown().await {
            Err(e) => {
                tracing::error!("audit shutdown failed (fail-closed): {e}");
                if final_code == 0 { 1 } else { final_code }
            }
            Ok(()) => final_code,
        };
        std::process::exit(final_code);
    }

    /// SIGKILL the supervised process group — the child was spawned
    /// with `process_group(0)`, so `-pid` reaches the whole tree.
    fn kill_group(pid: i32) {
        // Safety: signal to a pgid/pid; ESRCH on an exited group is
        // fine. A 0 pid must not reach the calls — `kill(0)` would
        // signal *this* process's own group.
        if pid > 0 {
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
                libc::kill(pid, libc::SIGKILL);
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::UnotifyArgs;

    /// `unotify-run` compiles elsewhere for CLI/help parity but refuses
    /// to run — the mechanism is Linux seccomp user notification.
    pub async fn run(_args: UnotifyArgs) -> ! {
        eprintln!(
            "Error: `unotify-run` is a Linux-only PoC (seccomp user notification); \
             this build has no notification filter"
        );
        std::process::exit(1);
    }
}

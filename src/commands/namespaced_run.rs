//! `mcp-writ namespaced-run` — the PR-09 Linux namespaced-egress PoC.
//!
//! Launches `-- <command>` through `namespaced-init` (userns+netns+
//! mountns + TUN) and runs the in-process TCP/UDP policy proxy. Wiring
//! mirrors the `unotify-run` pre-launch contract: policy load/bind →
//! tracing → audit sink → `guard.started`/`policy.loaded` → capability
//! probe → spawn → supervise → `guard.stopped`. The command is not an
//! MCP session — no `session.*`/`server.*` records apply; allowed
//! flows emit `sandbox.network_allowed` (buffered) and denied ones
//! `sandbox.network_denied` under the launch's correlation id.
//!
//! Fail-closed ordering: capability, policy, and handshake failures
//! refuse before/instead of launch; proxy or audit-sink loss kills the
//! namespaced child rather than let it continue unenforced (its only
//! egress device dies with the fd anyway).

use crate::cli::NamespacedArgs;

/// Entry point for the `namespaced-run` subcommand. Always exits the
/// process (like `run`/`unotify-run`).
pub async fn run_namespaced(args: NamespacedArgs) -> ! {
    imp::run(args).await
}

/// Internal entry point for the init helper (`main` dispatches before
/// the CLI parse — this name never reaches `parse_args`).
#[cfg(target_os = "linux")]
pub fn namespaced_init_entry() -> i32 {
    crate::warden::namespaced::init_entry()
}

/// Internal entry point for the capability probe helper.
#[cfg(target_os = "linux")]
pub fn namespaced_probe_entry() -> i32 {
    crate::warden::namespaced::probe_entry()
}

// `pub` (not `pub(crate)`) so the binary crate's early dispatch can
// match on them — they name internal entry points, not a user CLI.
#[cfg(target_os = "linux")]
pub const INIT_SUBCOMMAND: &str = "namespaced-init";
#[cfg(target_os = "linux")]
pub const PROBE_SUBCOMMAND: &str = "namespaced-probe";

#[cfg(target_os = "linux")]
pub const CUSTODY_SUBCOMMAND: &str = crate::warden::namespaced::CUSTODY_SUBCOMMAND;

#[cfg(target_os = "linux")]
pub fn namespaced_custody_entry() -> i32 {
    crate::warden::namespaced::owner_entry()
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::NamespacedArgs;

    /// `namespaced-run` compiles elsewhere for CLI/help parity but
    /// refuses to run — the mechanism is Linux namespaces + TUN.
    pub async fn run(_args: NamespacedArgs) -> ! {
        eprintln!(
            "Error: `namespaced-run` is a Linux-only PoC (userns+netns+TUN); \
             this build has no namespace support"
        );
        std::process::exit(1);
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::sync::Arc;
    use std::time::Duration;

    use super::NamespacedArgs;
    use crate::runtime::lifecycle::{self, SessionAuditContext};
    use crate::verifier::fail_on::{FailOn, NONE_STARTUP_WARNING};
    use crate::warden::namespaced::{self, ProxyConfig, ProxyStats, SpawnConfig};
    use crate::warden::unotify::IpLayerEvaluator;

    /// How the supervised run ended — the select arm that fired.
    enum RunExit {
        /// The workload exited on its own.
        Child,
        /// SIGINT/SIGTERM/SIGHUP/SIGQUIT arrived — forwarded to the
        /// namespaced tree.
        Signal { signo: i32, code: i32 },
        /// The fail-closed audit sink failed mid-run.
        AuditFailed,
        /// The proxy task ended while the workload still runs — its
        /// egress is dead; tear down rather than strand the child.
        ProxyLost,
    }

    pub async fn run(args: NamespacedArgs) -> ! {
        let launch_id = uuid::Uuid::now_v7();
        let mut session_audit = SessionAuditContext::pre_policy(launch_id, "mcp-writ-namespaced");

        if let Some(path) = &args.report
            && let Err(e) = crate::fspriv::write_file_atomic(path, b"")
        {
            eprintln!("Error: cannot write report to '{}': {e}", path.display());
            std::process::exit(1);
        }
        let report_path = args.report.clone();
        // The probe result is captured at capability-check time so the
        // final report shows what the launch actually saw.
        let probe_state: Arc<std::sync::Mutex<Option<namespaced::ProbeReport>>> =
            Arc::new(std::sync::Mutex::new(None));
        let stats_state: Arc<std::sync::Mutex<Option<ProxyStats>>> =
            Arc::new(std::sync::Mutex::new(None));
        let sandbox_state: Arc<std::sync::Mutex<Option<bool>>> =
            Arc::new(std::sync::Mutex::new(None));
        let write_report = {
            let probe_state = probe_state.clone();
            let stats_state = stats_state.clone();
            let sandbox_state = sandbox_state.clone();
            move |state: &str,
                  reason: Option<&str>,
                  policy: Option<&crate::policy::Policy>,
                  ctx: Option<&crate::audit_log::PolicyAuditContext>| {
                let Some(path) = &report_path else {
                    return true;
                };
                let body = namespaced::report::report_json(
                    launch_id,
                    state,
                    reason,
                    policy,
                    ctx,
                    probe_state.lock().unwrap().as_ref(),
                    stats_state.lock().unwrap().as_ref(),
                    *sandbox_state.lock().unwrap(),
                );
                match crate::fspriv::write_file_atomic(path, (body + "\n").as_bytes()) {
                    Ok(()) => true,
                    Err(e) => {
                        eprintln!("Error: failed to write report to '{}': {e}", path.display());
                        false
                    }
                }
            }
        };

        let fail_on = match FailOn::resolve_from_process_env(None) {
            Ok(v) => v,
            Err(e) => {
                let detail = e.to_string();
                eprintln!("Error: {e}");
                write_report("failed", Some(&detail), None, None);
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

        // Policy load + bind — native target: the child runs on this
        // host, inside namespaces that do not change policy semantics.
        let policy = match crate::policy::loader::load_policy_or_default_for_target(
            args.policy.as_deref(),
            &crate::execution::ExecutionTarget::native(),
        )
        .and_then(|p| {
            crate::policy::isolation::launch::refuse_version_4(&p, "namespaced-run")?;
            Ok(p)
        }) {
            Ok(p) => p,
            Err(e) => {
                let detail = format!("failed to load policy: {e}");
                eprintln!("Error loading policy: {e}");
                write_report("failed", Some(&detail), None, None);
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
                write_report("failed", Some(&detail), None, None);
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
            write_report("failed", Some(&detail), None, None);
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
                        );
                        lifecycle::prelaunch_abort(None, &session_audit, None, &detail).await;
                        std::process::exit(1);
                    }
                }
            }
            None => crate::audit_log::AuditLogger::to_tracing(),
        };

        session_audit.policy = policy_context.clone();
        let mut started_extra = String::from("namespaced=true");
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

        // Capability probe — real setup in a throwaway process. Any
        // missing stage refuses: no degraded namespace exists to fall
        // back to.
        match namespaced::run_probe() {
            Ok(rep) => {
                if !rep.capable() {
                    let reason = rep
                        .reason()
                        .unwrap_or_else(|| "namespaced capability probe incomplete".into());
                    *probe_state.lock().unwrap() = Some(rep);
                    eprintln!("Error: {reason}");
                    write_report(
                        "unsupported",
                        Some(&reason),
                        Some(&policy),
                        policy_context.as_ref(),
                    );
                    lifecycle::guard_stopped(
                        &audit_logger,
                        &session_audit,
                        "failed",
                        Some(2),
                        Some(&reason),
                    );
                    let _ = audit_logger.shutdown().await;
                    std::process::exit(2);
                }
                *probe_state.lock().unwrap() = Some(rep);
            }
            Err(detail) => {
                eprintln!("Error: capability probe failed: {detail}");
                write_report(
                    "unsupported",
                    Some(&detail),
                    Some(&policy),
                    policy_context.as_ref(),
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
        }

        // The namespaced evaluator — same verdicts as unotify's,
        // without the datagram-visibility warning (this layer does see
        // every datagram).
        let evaluator = match IpLayerEvaluator::new_namespaced(&policy.network.outbound) {
            Ok(e) => e,
            Err(detail) => {
                eprintln!("Error: {detail}");
                write_report(
                    "invalid-policy",
                    Some(&detail),
                    Some(&policy),
                    policy_context.as_ref(),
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

        // Resolve argv[0] + run the hash-pin chain — same launch
        // contract as `run`/`unotify-run` (a `#!` script expands to
        // its pinned interpreter launch when hashes are configured).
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
        // The pin's identity re-check must happen while init still
        // holds the verified object — init execs `resolved_exe` and
        // the pin stays open across the whole supervised lifetime.
        let _held_spawn_pin = spawn_pin;
        // The pin's CLOEXEC dup descriptor for the *executable* is
        // uncloaked in the init spawn's pre_exec (never in the parent)
        // and kept through init's fd scrub via `MCP_WRIT_NS_KEEPFDS`,
        // so handing init a `/proc/self/fd` exe spelling makes the
        // in-namespace exec map the verified object — a pathname swap
        // after verification cannot reach it. A pinned entrypoint
        // script instead rides argv as its real path — the interpreter
        // inside the namespace opens it by name and resolves imports
        // relative to it — and the pin's verified bytes are mounted
        // over that path inside the mountns (the `entry_pin` handoff:
        // init re-hashes the pinned object and binds a staged copy).
        // That copy mount is defense in depth, not the immutability
        // proof: a host-side rename can move the dentry the bind mount
        // follows and a recreated original spelling can bypass it, so
        // the root-controlled-path gate above remains load-bearing.
        let fd_exec_plan = match &_held_spawn_pin {
            Some(pin) => match pin.fd_exec_plan(&command_argv, &resolved_exe) {
                Ok(plan) => Some(plan),
                Err(e) => {
                    let detail = format!("supply chain verification failed at spawn: {e}");
                    eprintln!("Error: {detail}");
                    write_report(
                        "failed",
                        Some(&detail),
                        Some(&policy),
                        policy_context.as_ref(),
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
            },
            None => None,
        };
        let _held_fd_exec_plan = fd_exec_plan;

        // PR-05 — the workload's own paths get the masked-root screen
        // the mechanism selection applies: the resolved executable
        // (unless it execs through the fd pin — a `/proc/self/fd/N`
        // spelling no masked tree can hide), the first payload
        // argument (pinned or not), and the pinned entrypoint.
        // Anything rooted under a tree init masks with a private
        // tmpfs (`/run` always; `/tmp` when the resolv.conf bridge
        // needs it) can never resolve inside the namespace — refuse
        // now, with the cause named, rather than let init's
        // bind-mount or the interpreter's open surface it as a bare
        // `ERR exec errno=2`.
        let visibility = crate::warden::select::workload_visibility(
            &command_argv,
            &resolved_exe,
            _held_fd_exec_plan
                .as_ref()
                .and_then(|plan| plan.entrypoint_bind_pin())
                .map(|(_, target, _)| target.to_path_buf()),
            // The plan exists iff the exe pinned — init then execs the
            // sealed memfd via `/proc/self/fd/N`, so the exe's path
            // under a masked tree is not a launch blocker.
            _held_fd_exec_plan.is_some(),
        );
        if let Some(masked) = visibility.first_masked() {
            let detail = format!(
                "refusing namespaced launch: {} '{}' is rooted under a \
                 masked tree — {}",
                masked.what,
                masked.path.display(),
                masked.masked.why
            );
            eprintln!("Error: {detail}");
            write_report(
                "failed",
                Some(&detail),
                Some(&policy),
                policy_context.as_ref(),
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

        // Effective policy → read-only memfd — init rebuilds its
        // Landlock/seccomp bits from byte-identical policy.
        let policy_kdl_fd = match namespaced::policy_memfd(&policy) {
            Ok(f) => f,
            Err(e) => {
                let detail = format!("policy serialization for init failed: {e}");
                eprintln!("Error: {detail}");
                write_report(
                    "failed",
                    Some(&detail),
                    Some(&policy),
                    policy_context.as_ref(),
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

        // The environment restriction is part of the launch contract —
        // applies identically in the namespaced child (init forwards
        // the filtered block, minus its own MCP_WRIT_NS_* vars).
        let spawn_opts = crate::warden::SpawnOptions {
            restrict_environment: policy.environment.restrict,
            allowed_names: policy.environment.allowed.clone(),
            tmpdir: None,
            ..Default::default()
        };
        // The allowlist-gap warning `run` prints — same contract, same
        // stderr surface; the `launch.env` observation records the
        // launch-time snapshot too.
        crate::warden::warn_env_allowlist_gaps(&spawn_opts);
        let env_pairs = crate::warden::spawn_env_pairs(&spawn_opts);

        // The entrypoint's exec-time guarantee is this re-check — it
        // runs last, after the plan and env are staged, immediately
        // before the init spawn the interpreter launch goes through.
        if let Some(pin) = &_held_spawn_pin
            && let Err(e) = pin.verify_spawn_path(&resolved_exe)
        {
            let detail = format!("supply chain verification failed at spawn: {e}");
            eprintln!("Error: {detail}");
            write_report(
                "failed",
                Some(&detail),
                Some(&policy),
                policy_context.as_ref(),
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

        // Spawn the init helper; complete the handshake.
        let spawn_res = {
            let (cfg_exe, cfg_argv) = match &_held_fd_exec_plan {
                Some(plan) => (plan.exe_path().to_path_buf(), plan.exec_argv(&command_argv)),
                None => (resolved_exe.clone(), command_argv.clone()),
            };
            let cfg = SpawnConfig {
                argv: cfg_argv,
                resolved_exe: cfg_exe,
                confinement: namespaced::Confinement::Sandboxed { policy_kdl_fd },
                cwd: None,
                env: env_pairs,
                exec_uncloak_fds: _held_fd_exec_plan
                    .as_ref()
                    .map(|p| p.uncloak_fds())
                    .unwrap_or_default(),
                exec_uncloak_fd_owners: _held_fd_exec_plan
                    .as_ref()
                    .map(|p| p.uncloak_fd_owners())
                    .unwrap_or_default(),
                entry_pin: _held_fd_exec_plan
                    .as_ref()
                    .and_then(|p| p.entrypoint_bind_pin())
                    .map(|(fd, p, sha)| (fd, p.to_path_buf(), sha.to_string())),
                entry_pin_owner: _held_fd_exec_plan
                    .as_ref()
                    .and_then(|p| p.entrypoint_bind_pin_owner()),
            };
            tokio::task::spawn_blocking(move || namespaced::spawn_namespaced_child(&cfg))
                .await
                .unwrap_or_else(|e| Err(format!("spawn task failed: {e}")))
        };
        let mut launched = match spawn_res {
            Ok(c) => c,
            Err(detail) => {
                eprintln!("Error: namespaced spawn failed: {detail}");
                write_report(
                    "failed",
                    Some(&detail),
                    Some(&policy),
                    policy_context.as_ref(),
                );
                lifecycle::guard_stopped(
                    &audit_logger,
                    &session_audit,
                    "failed",
                    Some(1),
                    Some(&detail),
                );
                let _ = audit_logger.shutdown().await;
                if let Err(error) = crate::runtime::launch::wait_for_retained_pins().await {
                    eprintln!("cleanup drain failed: {error}");
                }
                std::process::exit(1);
            }
        };
        let child_pid = launched.pid();
        // Joined by the direct helper before its first fork.
        let lifetime_cgroup = launched.cgroup.take();
        let lifetime_view = lifetime_cgroup.as_ref().map(|c| c.view());

        // Build the embedded DNS gate + the shared grant table the
        // proxy evaluates against — in-process, so a minted grant is
        // authoritative the moment the answer relays (no snapshot hop).
        let allowlist = Arc::new(crate::dnsgate::DynamicAllowList::new(
            crate::dnsgate::server::DEFAULT_MAX_GRANTS,
        ));
        let gate_core = match crate::dnsgate::server::QueryCore::new(
            crate::dnsgate::GateConfig {
                upstream: args.upstream.expect("upstream validated by parse"),
                refusal: crate::dnsgate::Refusal::Refused,
                allowlist_export: None,
                ..Default::default()
            },
            Arc::new(policy.network.outbound.clone()),
            evaluator.nat64_prefixes().to_vec(),
            allowlist.clone(),
            audit_logger.clone(),
            launch_id,
            policy_context.clone(),
        ) {
            Ok(core) => Arc::new(core),
            Err(e) => {
                let detail = format!("embedded DNS gate startup failed: {e}");
                eprintln!("Error: {detail}");
                write_report(
                    "failed",
                    Some(&detail),
                    Some(&policy),
                    policy_context.as_ref(),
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

        // Start the proxy before GO — a workload that starts dialing
        // before its packets have anywhere to go would just see black
        // holes, but ordering keeps the semantics exact.
        // The stats handle is shared by `Arc` — the report reads live
        // counters, so an aborted proxy still reports what it measured.
        let proxy_stats = namespaced::ProxyStats::default();
        *stats_state.lock().unwrap() = Some(proxy_stats.clone());
        // The proxy needs its own TUN handle — a clone failure (e.g.
        // EMFILE) is a launch failure, not a panic: the namespaced
        // child dies by group kill like every other refused stage.
        let proxy_tun = match launched.tun.try_clone() {
            Ok(f) => f,
            Err(e) => {
                let detail = format!("tun clone for the proxy failed: {e}");
                let detail =
                    abort_startup(&mut launched, child_pid, lifetime_view.as_ref(), detail);
                eprintln!("Error: {detail}");
                write_report(
                    "failed",
                    Some(&detail),
                    Some(&policy),
                    policy_context.as_ref(),
                );
                lifecycle::guard_stopped(
                    &audit_logger,
                    &session_audit,
                    "failed",
                    Some(1),
                    Some(&detail),
                );
                let _ = audit_logger.shutdown().await;
                if let Err(e) = launched
                    .finish_startup_abort(lifetime_cgroup, (_held_spawn_pin, _held_fd_exec_plan))
                {
                    eprintln!("namespace cleanup unconfirmed: {e}");
                }
                std::process::exit(1);
            }
        };
        let mut proxy_task = tokio::spawn({
            let stats = proxy_stats.clone();
            let cfg = ProxyConfig {
                tun: proxy_tun,
                evaluator,
                allowlist,
                gate: Some(gate_core),
                logger: audit_logger.clone(),
                launch_id,
                policy_ctx: policy_context.clone(),
            };
            async move {
                namespaced::run_proxy(cfg, stats).await;
            }
        });

        if let Err(detail) = launched.go() {
            let detail = abort_startup(&mut launched, child_pid, lifetime_view.as_ref(), detail);
            eprintln!("Error: {detail}");
            proxy_task.abort();
            write_report(
                "failed",
                Some(&detail),
                Some(&policy),
                policy_context.as_ref(),
            );
            lifecycle::guard_stopped(
                &audit_logger,
                &session_audit,
                "failed",
                Some(1),
                Some(&detail),
            );
            let _ = audit_logger.shutdown().await;
            if let Err(e) = launched
                .finish_startup_abort(lifetime_cgroup, (_held_spawn_pin, _held_fd_exec_plan))
            {
                eprintln!("namespace cleanup unconfirmed: {e}");
            }
            std::process::exit(1);
        }
        *sandbox_state.lock().unwrap() = launched.sandbox_applied.get();
        write_report("running", None, Some(&policy), policy_context.as_ref());

        // Wait on: workload exit | signal | audit-sink failure | proxy
        // loss. The failure arms kill the namespaced tree.
        // The observer never reaps or signals. The supervisor owns the child and
        // may still address its group until the single final wait below.
        let mut wait_task = tokio::task::spawn_blocking(move || {
            loop {
                // SAFETY: waitid initializes the output; WNOWAIT reserves the leader.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
                // SAFETY: child_pid identifies the owned, unreaped direct child.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                if unsafe {
                    libc::waitid(
                        libc::P_PID,
                        child_pid as libc::id_t,
                        &mut info,
                        libc::WEXITED | libc::WNOWAIT,
                    )
                } == 0
                {
                    return Ok(());
                }
                let e = std::io::Error::last_os_error();
                if e.kind() != std::io::ErrorKind::Interrupted {
                    return Err(e);
                }
            }
        });
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            .expect("SIGHUP handler");
        let mut sigquit = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::quit())
            .expect("SIGQUIT handler");
        let audit_watch = audit_logger.clone();
        let mut observed = None;
        let outcome = tokio::select! {
            res = &mut wait_task => {
                observed = Some(res);
                RunExit::Child
            },
            _ = tokio::signal::ctrl_c() => RunExit::Signal { signo: libc::SIGINT, code: 130 },
            _ = sigterm.recv() => RunExit::Signal { signo: libc::SIGTERM, code: 143 },
            _ = sighup.recv() => RunExit::Signal { signo: libc::SIGHUP, code: 129 },
            _ = sigquit.recv() => RunExit::Signal { signo: libc::SIGQUIT, code: 131 },
            _ = async {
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
            _ = &mut proxy_task => RunExit::ProxyLost,
        };

        match outcome {
            RunExit::Child => {}
            RunExit::Signal { signo, .. } => {
                // No other owner can reap the leader during this grace period.
                if child_pid > 0 {
                    // SAFETY: the unreaped leader reserves this dedicated group.
                    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                    unsafe { libc::kill(-child_pid, signo) };
                }
                observed = tokio::time::timeout(Duration::from_secs(5), &mut wait_task)
                    .await
                    .ok();
            }
            RunExit::AuditFailed | RunExit::ProxyLost => {}
        }
        let observation = match observed {
            Some(result) => result,
            None => {
                kill_group(child_pid, lifetime_view.as_ref());
                launched.lifetime.terminate();
                // This command owns the spawn pin and the only reaping handle.
                // SIGKILL delivery can precede exit (e.g. uninterruptible I/O).
                // Keep both until the real exit; there is no detached session
                // owner to take them at the end of the signal-forwarding grace.
                wait_task.await
            }
        };
        let teardown = tokio::task::spawn_blocking(move || {
            // Only a successful WNOWAIT observation proves that the numeric
            // group is still reserved. The cgroup and pidfds remain valid
            // even if observation failed or the leader has since been reaped.
            kill_group(
                if matches!(observation, Ok(Ok(()))) {
                    child_pid
                } else {
                    0
                },
                lifetime_view.as_ref(),
            );
            launched.lifetime.terminate();
            let status = launched.child.wait();
            let collected = match &status {
                Err(e) if e.raw_os_error() != Some(libc::ECHILD) => Err(std::io::Error::other(
                    "helper adoption could not be confirmed after the leader wait error",
                )),
                _ => launched.lifetime.collect_blocking(),
            };
            (status, collected)
        })
        .await;
        let (exit_code, final_state, reason) = match teardown {
            Ok((status, cleanup)) => final_outcome(outcome, status, cleanup),
            Err(e) => final_outcome(
                outcome,
                Err(std::io::Error::other(format!(
                    "child teardown task failed: {e}"
                ))),
                Err(std::io::Error::other("cleanup worker returned no result")),
            ),
        };

        // Dropping the tun fd ends the proxy's reader; abort to be
        // sure — `write_report` reads the counters itself.
        proxy_task.abort();

        // A requested report that cannot be written must never pair
        // with a success status.
        let report_ok = write_report(
            final_state,
            reason.as_deref(),
            Some(&policy),
            policy_context.as_ref(),
        );
        let final_code = if exit_code >= 0 && report_ok {
            exit_code
        } else {
            1
        };
        lifecycle::guard_stopped(
            &audit_logger,
            &session_audit,
            final_state,
            Some(final_code),
            reason.as_deref(),
        );
        // A terminal audit flush failure must not exit successfully.
        let final_code = match audit_logger.shutdown().await {
            Err(e) => {
                tracing::error!("audit shutdown failed (fail-closed): {e}");
                if final_code == 0 { 1 } else { final_code }
            }
            Ok(()) => final_code,
        };
        drop(lifetime_cgroup);
        std::process::exit(final_code);
    }

    fn final_outcome(
        outcome: RunExit,
        status: std::io::Result<std::process::ExitStatus>,
        cleanup: std::io::Result<()>,
    ) -> (i32, &'static str, Option<String>) {
        use std::os::unix::process::ExitStatusExt;
        let (mut code, mut state, mut reason) = match outcome {
            RunExit::Child => match &status {
                Ok(status) => (
                    status
                        .code()
                        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)),
                    if status.success() {
                        "stopped"
                    } else {
                        "failed"
                    },
                    status.signal().map(|s| format!("terminated by signal {s}")),
                ),
                Err(_) => (1, "failed", None),
            },
            RunExit::Signal { signo, code } => {
                (code, "stopped", Some(format!("signal {signo} forwarded")))
            }
            RunExit::AuditFailed => (
                1,
                "failed",
                Some("fail-closed audit sink failed".to_string()),
            ),
            RunExit::ProxyLost => (1, "failed", Some("egress proxy task ended".to_string())),
        };
        let mut append_failure = |detail: String| {
            if let Some(reason) = &mut reason {
                reason.push_str("; ");
                reason.push_str(&detail);
            } else {
                reason = Some(detail);
            }
            if code == 0 {
                code = 1;
            }
            state = "failed";
        };
        if let Err(e) = &status {
            append_failure(format!("child wait failed: {e}"));
        }
        if let Err(e) = cleanup {
            let observed = status
                .ok()
                .map(|s| format!("child {s}; "))
                .unwrap_or_default();
            append_failure(format!(
                "{observed}namespaced helper cleanup unconfirmed: {e}"
            ));
        }
        (code, state, reason)
    }

    fn abort_startup(
        launched: &mut crate::warden::namespaced::NamespacedChild,
        pid: i32,
        cgroup: Option<&crate::warden::cgroup::CgroupView>,
        reason: String,
    ) -> String {
        // The cgroup sweep and confirmation can be retried after the launch
        // report is published. The leader still reserves this group here.
        kill_group(pid, None);
        launched.lifetime.terminate();
        startup_abort_reason(
            reason,
            Duration::from_secs(1),
            || launched.child.try_wait().map(|status| status.is_some()),
            || {
                if !launched.lifetime.finished()? {
                    return Ok(false);
                }
                cgroup.map_or(Ok(true), |cg| cg.subtree_populated().map(|live| !live))
            },
        )
    }

    fn startup_abort_reason(
        reason: String,
        budget: Duration,
        mut try_reap: impl FnMut() -> std::io::Result<bool>,
        mut inspect: impl FnMut() -> std::io::Result<bool>,
    ) -> String {
        let deadline = std::time::Instant::now() + budget;
        loop {
            let reaped = match try_reap() {
                Ok(done) => done,
                Err(e) if e.raw_os_error() == Some(libc::ECHILD) => true,
                Err(e) => {
                    return format!(
                        "{reason}; namespace cleanup unconfirmed: child wait failed: {e}"
                    );
                }
            };
            if reaped {
                // The adopted helpers need their leader to have been reaped.
                match inspect() {
                    Ok(true) => return reason,
                    Ok(false) => {}
                    Err(e) => return format!("{reason}; namespace cleanup unconfirmed: {e}"),
                }
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return format!("{reason}; namespace cleanup unconfirmed: deadline expired");
            }
            std::thread::sleep(remaining.min(Duration::from_millis(10)));
        }
    }

    /// SIGKILL the workload's process group — init was spawned with
    /// `process_group(0)`, so `-pid` reaches the group — then sweep the
    /// private cgroup when one is armed: members that escaped the group
    /// (setsid'd daemons, reparented orphans) are still subtree members.
    /// Safe while the leader is live or an unreaped zombie (callers
    /// keep it so); once reaped, only the cgroup view is safe to sweep.
    fn kill_group(pid: i32, cg: Option<&crate::warden::cgroup::CgroupView>) {
        // `kill(0)` signals *this* process's own group — a pid that
        // never materialized must not reach the group call.
        if pid > 0 {
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { libc::kill(-pid, libc::SIGKILL) };
        }
        if let Some(cg) = cg
            && cg.kill_members() > 0
        {
            tracing::warn!(
                "namespaced lifetime cgroup still lists members after \
                 the kill sweep — orphaned descendants may outlive \
                 this teardown"
            );
        }
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn startup_abort_preserves_the_cause_and_bounds_wait_and_collection() {
            let cause = "GO handshake failed";
            assert_eq!(
                super::startup_abort_reason(cause.into(), Duration::ZERO, || Ok(true), || Ok(true)),
                cause
            );
            let wait_error = super::startup_abort_reason(
                cause.into(),
                Duration::ZERO,
                || Err(std::io::Error::other("wait error")),
                || panic!("helper adoption is unconfirmed"),
            );
            assert_eq!(
                wait_error,
                "GO handshake failed; namespace cleanup unconfirmed: child wait failed: wait error"
            );
            for reaped in [false, true] {
                let detail = super::startup_abort_reason(
                    cause.into(),
                    Duration::from_millis(10),
                    || Ok(reaped),
                    || {
                        assert!(reaped);
                        Ok(false)
                    },
                );
                assert_eq!(
                    detail,
                    "GO handshake failed; namespace cleanup unconfirmed: deadline expired"
                );
            }
            let helper_error = super::startup_abort_reason(
                cause.into(),
                Duration::ZERO,
                || Err(std::io::Error::from_raw_os_error(libc::ECHILD)),
                || Err(std::io::Error::other("collection error")),
            );
            assert_eq!(
                helper_error,
                "GO handshake failed; namespace cleanup unconfirmed: collection error"
            );
        }
        use super::*;
        use std::os::unix::process::ExitStatusExt;
        use std::process::ExitStatus;

        #[test]
        fn unconfirmed_cleanup_keeps_the_shutdown_trigger() {
            for (outcome, primary) in [
                (RunExit::AuditFailed, "fail-closed audit sink failed"),
                (RunExit::ProxyLost, "egress proxy task ended"),
            ] {
                let (code, state, reason) = final_outcome(
                    outcome,
                    Ok(ExitStatus::from_raw(23 << 8)),
                    Err(std::io::Error::other("pidfd inspection failed")),
                );
                assert_eq!((code, state), (1, "failed"));
                let reason = reason.unwrap();
                assert!(reason.starts_with(primary) && reason.contains("cleanup unconfirmed"));
            }
        }

        #[test]
        fn unconfirmed_cleanup_preserves_the_waited_child_status() {
            for (code, expected) in [(0, 1), (23, 23)] {
                let status = ExitStatus::from_raw(code << 8);
                let (exit, state, reason) = final_outcome(
                    RunExit::Child,
                    Ok(status),
                    Err(std::io::Error::other("pidfd inspection failed")),
                );
                assert_eq!((exit, state), (expected, "failed"));
                let reason = reason.unwrap();
                assert!(
                    reason.contains(&status.to_string()) && reason.contains("cleanup unconfirmed")
                );
                assert!(!reason.contains("child wait failed"));
            }
        }
    }
}

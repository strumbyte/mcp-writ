//! Native mode: `mcp-writ plan --policy <path> -- <command>` — the
//! host-side launch the warden would enforce, diagnosed without a spawn.

use crate::cli::PlanArgs;
use crate::enforcement::{
    ControlLayer, ControlState, PlanCheck, PlanCheckStatus, PlanReport, PlannedControl,
};
use crate::execution::ExecutionTarget;
use crate::workload::resolve_launch;

use super::host::{env_fail_on_check, host_os_check};
use super::report::{base_report, check, failing_check, finalize, load_policy_check};

#[cfg(any(target_os = "linux", windows))]
fn split_check(reason: String) -> PlanCheck {
    failing_check(
        "workers.split",
        reason,
        "change what the reason names, or use 'workers \"shared\"' if every tool may have all \
         of these permissions"
            .to_string(),
    )
}

/// Native mode: `mcp-writ plan --policy <path> -- <command>`.
pub(super) async fn diagnose_native(args: &PlanArgs) -> PlanReport {
    let target = match args.windows_mechanism {
        Some(m) => ExecutionTarget::native().with_native_windows_mechanism(m),
        None => ExecutionTarget::native(),
    };
    let mut report = base_report(target.clone());
    // host.os first — the report always carries which host it
    // diagnosed. Native plans never probe WSL: the diagnostic does not
    // require it, and on non-Windows hosts no Windows tool spawns.
    report.checks.push(host_os_check().await);
    let argv0 = args.command.first().cloned().unwrap_or_default();

    // policy.load
    let Some(mut policy) = load_policy_check(
        &mut report,
        args.policy.as_deref(),
        args.server.as_deref(),
        &target,
    ) else {
        return finalize(report);
    };

    report.checks.push(policy_posture_check(&policy));
    match crate::policy::grant_binding::GrantBindings::capture(&policy) {
        Ok(Some(snapshot)) => {
            let mut paths = vec![format!(
                "trusted working directory {:?}",
                snapshot.cwd.resolved
            )];
            for (name, grant) in &snapshot.entries {
                paths.push(format!(
                    "{name:?} -> {:?} ({})",
                    grant.resolved_pattern(),
                    grant.identity_label()
                ));
            }
            report.checks.push(check(
                "policy.filesystem",
                PlanCheckStatus::Pass,
                Some(paths.join(", ")),
            ));
            policy.grant_bindings = Some(snapshot);
        }
        Ok(None) => {}
        Err(reason) => {
            report.checks.push(failing_check(
                "policy.filesystem",
                reason,
                "review the grant targets in the launch working directory with policy resolve --format json".to_string(),
            ));
            return finalize(report);
        }
    }
    report.checks.push(policy_placement_check(&policy));
    let processes = match crate::policy::isolation::launch::processes(&policy, &target) {
        Ok(processes) => processes,
        Err(e) => {
            report.checks.push(failing_check(
                "policy.isolation",
                e.to_string(),
                "review 'worker_plan', and change the policy as described".to_string(),
            ));
            return finalize(report);
        }
    };
    if policy.uses_isolation() {
        crate::commands::worker_plan::measure(&mut report.worker_plan, &processes);
    }
    // The one that starts first, and answers everything but tool calls.
    let process = &processes[0].policy;
    // Each other process is judged like it, under its name.
    let named = |at: usize, detail: String| match &processes[at].worker {
        Some(worker) if processes.len() > 1 => format!("worker '{worker}': {detail}"),
        _ => detail,
    };
    report.checks.push(enforcement_artifact_check(&policy));

    // command.resolve — a missing executable blocks the launch, so it
    // blocks the plan's `ready`. With hash entries configured, `run`
    // expands a `#!` script to the interpreter launch the kernel would
    // perform — the plan resolves the same way so the reported exe is
    // the image `binary-hash` must pin.
    let launch = match resolve_launch(&argv0, !policy.hash_entries.is_empty()) {
        Ok(resolution) => {
            let detail = if resolution.argv_head.len() > 1 {
                format!(
                    "{argv0} resolves via '#!' to interpreter {} (script demoted to the payload arg)",
                    resolution.exe.display()
                )
            } else {
                format!("{argv0} resolved to {}", resolution.exe.display())
            };
            report.checks.push(check(
                "command.resolve",
                PlanCheckStatus::Pass,
                Some(detail),
            ));
            Some((resolution.into_argv(&args.command), resolution.exe))
        }
        Err(e) => {
            report.checks.push(failing_check(
                "command.resolve",
                format!("cannot resolve command '{argv0}': {e}"),
                "install the program, fix PATH, or correct the command name".to_string(),
            ));
            None
        }
    };
    let resolved = launch.as_ref().map(|(_, exe)| exe.clone());
    if process.denies_child_processes()
        && let Some(exe) = &resolved
        && let Some(note) = crate::workload::needs_child_processes(&argv0, exe)
        && let Some(plan) = &mut report.worker_plan
    {
        plan.notes.push(note);
    }

    // env.skip_sandbox — the same env var `run` honors.
    let skip_reason = if env_skip_sandbox() {
        report.checks.push(PlanCheck {
            id: "env.skip_sandbox",
            status: PlanCheckStatus::Warn,
            detail: Some(
                "MCP_WRIT_SKIP_SANDBOX is set: a launch would run without the OS sandbox"
                    .to_string(),
            ),
            remediation: Some(
                "unset MCP_WRIT_SKIP_SANDBOX to launch under the OS sandbox".to_string(),
            ),
        });
        Some("MCP_WRIT_SKIP_SANDBOX")
    } else {
        report
            .checks
            .push(check("env.skip_sandbox", PlanCheckStatus::Pass, None));
        None
    };

    // env.fail_on — the finding-abort dial `run` resolves on the host.
    // Shared with the Windows Sandbox plan, which resolves it the same
    // way before building the guest spec.
    report.checks.push(env_fail_on_check());

    // audit.config — fail-closed logging requires --audit-log at `run`
    // time. `plan` cannot verify whether a later `run` invocation
    // receives it, so the requirement is a warning that stays visible in
    // the result's remediation — `run` itself enforces it at launch.
    if policy.logging.fail_closed {
        report.checks.push(PlanCheck {
            id: "audit.config",
            status: PlanCheckStatus::Warn,
            detail: Some(
                "policy logging.fail_closed is on: `run` requires --audit-log <path>, which `plan` cannot verify".to_string(),
            ),
            remediation: Some("pass --audit-log <path> to `run`".to_string()),
        });
    } else {
        report.checks.push(check(
            "audit.config",
            PlanCheckStatus::Pass,
            Some("logging.fail_closed is off; audit events may go to tracing".to_string()),
        ));
    }

    // hash.identity — launch-target pinning coverage. The entry roles
    // stay distinct: binary-hash/entrypoint-hash bind the launched
    // process; lockfile-hash/docker-manifest-hash verify content only —
    // a policy that has only content entries would fail closed at `run`
    // (`bind_launched_workload` refuses when no identity entry exists).
    if policy.hash_entries.is_empty() {
        report.checks.push(PlanCheck {
            id: "hash.identity",
            status: PlanCheckStatus::Warn,
            detail: Some(
                "policy has no hash entries: server binaries are not integrity-pinned".to_string(),
            ),
            remediation: Some(
                "add hash entries (e.g. via `mcp-writ generate-policy`) to pin server binaries"
                    .to_string(),
            ),
        });
    } else {
        let identity_count = policy
            .hash_entries
            .iter()
            .filter(|e| {
                matches!(
                    e.hash_type,
                    crate::policy::HashType::Binary | crate::policy::HashType::Entrypoint
                )
            })
            .count();
        let content_count = policy.hash_entries.len() - identity_count;
        if identity_count == 0 {
            report.checks.push(failing_check(
                "hash.identity",
                format!(
                    "{} hash entries but no binary-hash/entrypoint-hash — \
                     lockfile-hash/docker-manifest-hash entries verify file content \
                     only and cannot bind the launched process; `run` fails closed",
                    policy.hash_entries.len()
                ),
                "add a binary-hash (plus entrypoint-hash for an interpreted workload) \
                 pinning the launch target, e.g. via `mcp-writ generate-policy`"
                    .to_string(),
            ));
        } else if let Some((argv, exe)) = launch.as_ref() {
            // Mirror `bind_launched_workload`'s interpreted-launch rules
            // so the plan predicts the refusal `run` produces.
            if crate::workload::argv_contains_inline_eval_with_exe(argv, Some(exe)) {
                report.checks.push(failing_check(
                    "hash.identity",
                    "the command line carries an inline-evaluation flag (-c/-e/--eval \
                     and family spellings) — evaluated argv text is not a \
                     hash-bindable workload; `run` refuses at binding"
                        .to_string(),
                    "launch a script file instead of evaluating argv text".to_string(),
                ));
            } else {
                use crate::policy::HashType;
                use std::path::Path;
                let payload_bound = pinned_entrypoint_spelling(&policy, argv, exe).is_some();
                let binary_covers_exe = policy.hash_entries.iter().any(|e| {
                    e.hash_type == HashType::Binary
                        && crate::workload::same_file(Path::new(&e.target), exe)
                });
                if payload_bound && !binary_covers_exe {
                    report.checks.push(failing_check(
                        "hash.identity",
                        format!(
                            "an entrypoint-hash pins the payload script but no \
                             binary-hash binds the resolved interpreter '{}' — the \
                             launch would execute an unpinned interpreter; `run` \
                             fails closed",
                            exe.display()
                        ),
                        "add a binary-hash entry for the resolved interpreter".to_string(),
                    ));
                } else if payload_bound && !crate::workload::exe_grammar_modeled(argv, Some(exe)) {
                    report.checks.push(failing_check(
                        "hash.identity",
                        format!(
                            "an entrypoint-hash pins the payload script but the resolved \
                             executable '{}' has no modeled option grammar — a renamed \
                             interpreter's payload boundary cannot be proven; `run` \
                             fails closed",
                            exe.display()
                        ),
                        "launch through a spelling that names the interpreter family \
                         (python3, node, bash, …)"
                            .to_string(),
                    ));
                } else {
                    report.checks.push(check(
                        "hash.identity",
                        PlanCheckStatus::Pass,
                        Some(format!(
                            "{identity_count} launch-target entries (binary-hash/entrypoint-hash) \
                             bind the process{}",
                            if content_count > 0 {
                                format!(
                                    "; {content_count} content-only entries \
                                     (lockfile-hash/docker-manifest-hash) verify file content \
                                     without binding the process"
                                )
                            } else {
                                String::new()
                            }
                        )),
                    ));
                }
            }
        } else {
            report.checks.push(check(
                "hash.identity",
                PlanCheckStatus::Pass,
                Some(format!(
                    "{identity_count} launch-target entries (binary-hash/entrypoint-hash) \
                     bind the process{}",
                    if content_count > 0 {
                        format!(
                            "; {content_count} content-only entries \
                             (lockfile-hash/docker-manifest-hash) verify file content \
                             without binding the process"
                        )
                    } else {
                        String::new()
                    }
                )),
            ));
        }
    }

    // windows.mechanism — an explicit selection is surfaced as its own
    // check. `psec` runs the real capability probe now (the same gate a
    // launch runs first): a host without the contract reports blocked
    // with the probe's reason, never a plan that would silently run the
    // default mechanism.
    if let Some(mechanism) = args.windows_mechanism {
        use crate::execution::WindowsNativeMechanism as M;
        match mechanism {
            M::AppContainer => report.checks.push(check(
                "windows.mechanism",
                PlanCheckStatus::Pass,
                Some(if cfg!(windows) {
                    "appcontainer — the platform default mechanism".to_string()
                } else {
                    "appcontainer — a native-Windows mechanism selection; this \
                     host's default sandbox is a different mechanism"
                        .to_string()
                }),
            )),
            M::Psec => match crate::warden::psec_capability_probe() {
                Ok(detail) => report.checks.push(check(
                    "windows.mechanism",
                    PlanCheckStatus::Pass,
                    Some(format!("psec — capability probe passed: {detail}")),
                )),
                Err(e) => report.checks.push(failing_check(
                    "windows.mechanism",
                    format!("psec capability probe failed: {e}"),
                    "select appcontainer (the default) or run on a host whose \
                     PSEC contract answers the probe — a psec launch refuses \
                     this host, it never falls back"
                        .to_string(),
                )),
            },
        }
    }

    // windows.policy — AppContainer has policy shapes `run` refuses
    // before profile creation. They are not mere per-control limitations:
    // surface the same predicate as a blocking check while keeping the
    // individual `NotApplied` controls non-fatal by themselves.
    #[cfg(target_os = "windows")]
    if skip_reason.is_none()
        && args.windows_mechanism.unwrap_or_default()
            == crate::execution::WindowsNativeMechanism::AppContainer
    {
        if let Some(reason) = crate::warden::appcontainer_policy_refusal(process) {
            let deny_all_egress = process.network.outbound.deny_all_others;
            let inbound_listen = process.network.inbound.allow_listen;
            let http_transport =
                matches!(&process.transport.type_, crate::policy::TransportType::Http);
            let remediation = if crate::warden::unenforceable_deny(process).is_some() {
                "remove the denied path, use LPAC with no deny/grant overlap, or select \
                 psec"
                    .to_string()
            } else if crate::policy::isolation::network::proxied(
                process,
                crate::execution::TargetOs::Windows,
            ) {
                match http_transport {
                    true => "use stdio transport, and leave MCP_WRIT_WINDOWS_LPAC unset",
                    false => "unset MCP_WRIT_WINDOWS_LPAC",
                }
                .to_string()
            // Mirror the runtime refusal order: the unrestricted-egress check
            // fires before HTTP, so a stdio-only suggestion must not hide the
            // network change that still has to accompany it.
            } else if !deny_all_egress && !inbound_listen {
                if http_transport {
                    "set inbound allow=#true explicitly, or use deny-all egress with inbound \
                     allow=#false; if stdio is acceptable, also use stdio transport. If HTTP \
                     or unrestricted egress without inbound listening is required, select an \
                     isolation backend that supports verified inbound loopback and directional \
                     egress"
                        .to_string()
                } else {
                    "set inbound allow=#true explicitly, or use deny-all egress with inbound \
                     allow=#false; if unrestricted egress without inbound listening is required, \
                     select an isolation backend that supports directional ingress"
                        .to_string()
                }
            } else if http_transport {
                if deny_all_egress && inbound_listen {
                    "if HTTP and listening with deny-all egress are required, select an \
                     isolation backend that supports verified inbound loopback and directional \
                     ingress with deny-all egress; if stdio is acceptable, use stdio transport \
                     and either set inbound allow=#false to retain deny-all egress or allow \
                     unrestricted egress while retaining inbound listening"
                        .to_string()
                } else {
                    "use stdio transport to retain AppContainer; if HTTP is required, select \
                     an isolation backend with verified inbound loopback support"
                        .to_string()
                }
            } else if matches!(
                &process.transport.type_,
                crate::policy::TransportType::Stdio
            ) && deny_all_egress
                && inbound_listen
            {
                "set inbound allow=#false to retain AppContainer with deny-all egress, or \
                 allow unrestricted egress while retaining inbound listening; if listening \
                 with deny-all egress is required, select an isolation backend that supports \
                 directional ingress together with deny-all egress"
                    .to_string()
            } else {
                "change the network/transport/filesystem posture to one Windows \
                 AppContainer can express, or select another isolation mechanism"
                    .to_string()
            };
            report
                .checks
                .push(failing_check("windows.policy", reason, remediation));
        } else {
            report.checks.push(check(
                "windows.policy",
                PlanCheckStatus::Pass,
                Some("the policy shape is expressible by the AppContainer launch".to_string()),
            ));
        }
    }

    // linux.mechanism — PR-16: the same selection `run` resolves,
    // surfaced as its own check so `plan` diagnoses the launch's
    // mechanism before it runs. A skipped sandbox binds no mechanism
    // — the check records that rather than a phantom selection.
    #[cfg(target_os = "linux")]
    let linux_selections = if skip_reason.is_some() {
        report.checks.push(check(
            "linux.mechanism",
            PlanCheckStatus::Pass,
            Some("sandbox skipped — no egress mechanism binds".to_string()),
        ));
        Vec::new()
    } else {
        // PR-05 — the same workload visibility `run` screens: the
        // resolved exe and payload arg rooted under a tree init masks
        // make the namespaced route unavailable for this workload.
        // An unresolved command carries no visibility — the
        // `command.resolve` check already failed above and reports
        // that cause instead.
        let visibility = launch
            .as_ref()
            .map(|(argv, exe)| {
                crate::warden::select::workload_visibility(
                    argv,
                    exe,
                    None,
                    crate::warden::select::exe_pin_fd_exec(&policy.hash_entries, exe),
                )
            })
            .unwrap_or_default();
        processes
            .iter()
            .map(|process| {
                crate::warden::select::select_linux_mechanism(
                    args.linux_mechanism.unwrap_or_default(),
                    &process.policy,
                    args.dns_upstream,
                    visibility.clone(),
                )
            })
            .collect()
    };
    #[cfg(target_os = "linux")]
    for (at, sel) in linux_selections.iter().enumerate() {
        match sel.selected {
            Some(m) => {
                // The plan report's target names the bound mechanism —
                // the same value `run`'s launch target carries.
                if at == 0 {
                    report.target = report.target.clone().with_native_linux_mechanism(m);
                }
                report.checks.push(check(
                    "linux.mechanism",
                    PlanCheckStatus::Pass,
                    Some(named(at, sel.reason.clone())),
                ));
                if processes.len() > 1
                    && m == crate::execution::LinuxNativeMechanism::Native
                    && let Some(reason) =
                        crate::warden::siblings::native_refusal(&processes[at].policy)
                {
                    report.checks.push(split_check(named(at, reason)));
                }
            }
            None => {
                // A refused selection binds no mechanism — the target
                // marks the refusal so `sandbox_mechanism` reports null
                // (matching `run`) instead of the native default.
                if at == 0 {
                    report.target = report.target.clone().with_linux_selection_refused();
                }
                let remediation = if sel
                    .missing
                    .iter()
                    .chain(sel.violations.iter())
                    .any(|s| s.contains("upstream"))
                {
                    "pass --dns-upstream <ip>[:port] or set a reachable nameserver \
                     in /etc/resolv.conf"
                        .to_string()
                } else {
                    "relax the policy's egress requirements (name/UDP/IP rules), \
                     enable the missing namespace capabilities, or choose a \
                     mechanism that satisfies them — the launch refuses rather \
                     than fall back"
                        .to_string()
                };
                report.checks.push(failing_check(
                    "linux.mechanism",
                    named(at, sel.reason.clone()),
                    remediation,
                ));
            }
        }
    }

    #[cfg(windows)]
    if processes.len() > 1
        && skip_reason.is_none()
        && args.windows_mechanism.unwrap_or_default()
            == crate::execution::WindowsNativeMechanism::AppContainer
    {
        let processes: Vec<_> = processes
            .iter()
            .map(|p| (p.worker.as_deref().unwrap_or_default(), &p.policy))
            .collect();
        if let Some(reason) = crate::warden::appcontainer_siblings_refusal(&processes) {
            report.checks.push(split_check(reason));
        }
    }

    // hash.entrypoint_placement — Unix cannot close the interpreter's
    // post-spawn reopen window with a held fd. Diagnose the same
    // root-control contract the spawn-time verifier enforces on every
    // Unix route; the namespaced copy mount is not a substitute because
    // host-side renames move the dentry a bind mount follows.
    #[cfg(unix)]
    if let Some((argv, exe)) = launch.as_ref()
        && let Some(c) = entrypoint_placement_check(&policy, argv, exe)
    {
        report.checks.push(c);
    }

    // Compute the enforcement plan — the same builders the spawn path
    // uses, so its Failed controls are exactly what a launch would fail
    // on. Nothing is applied and no process is spawned.
    let spawn_opts = crate::warden::SpawnOptions {
        restrict_environment: policy.environment.restrict,
        allowed_names: policy.environment.allowed.clone(),
        tmpdir: None,
        ..Default::default()
    };
    // The plan's grant table must name the same exec-mappable dirs the
    // real launch would derive — runtime prefix, dylib package dirs,
    // payload dir — or the report would show a launch that cannot start.
    #[cfg(target_os = "macos")]
    let spawn_opts = {
        let mut opts = spawn_opts;
        if let Some((argv, exe)) = launch.as_ref() {
            use crate::policy::HashType::{Binary, Entrypoint};
            use crate::warden::macos_sandbox::{
                EgressProfile, LAUNCH_SHELL, code_map_dirs, launched_by_shell, server_code,
            };
            opts.exec_map_dirs = code_map_dirs(exe, argv);
            opts.server_code = server_code(exe, argv, &opts.exec_map_dirs);
            // A pinned program runs from a copy, so never under its own name.
            let pinned = policy.hash_entries.iter().any(|entry| {
                matches!(entry.hash_type, Binary | Entrypoint)
                    && crate::workload::same_file(std::path::Path::new(&entry.target), exe)
            });
            let library = processes
                .iter()
                .any(|process| EgressProfile::loads_library(&process.policy));
            let renamed = launched_by_shell(exe, argv.first().map_or("", String::as_str));
            if pinned || library || renamed {
                opts.server_code.push(LAUNCH_SHELL.into());
            }
        }
        opts
    };
    #[cfg(target_os = "linux")]
    let mut linux_selections = linux_selections.into_iter();
    let mut plans = processes.iter().map(|process| {
        #[allow(unused_mut)] // only the Linux selection stamp below mutates it
        let mut warden = crate::warden::Warden::with_windows_mechanism(
            process.policy.clone(),
            args.windows_mechanism.unwrap_or_default(),
        );
        #[cfg(target_os = "linux")]
        if let Some(sel) = linux_selections.next() {
            warden.set_linux_selection(sel);
        }
        warden.enforcement_plan(resolved.as_deref(), &argv0, &spawn_opts, skip_reason, false)
    });
    let mut plan = plans.next().expect("a launch has a process");
    crate::warden::add_tools(&mut plan, &policy);

    // sandbox.mechanism — the OS controls' build outcome.
    let failed_os: Vec<String> = std::iter::once(plan.clone())
        .chain(plans)
        .enumerate()
        .flat_map(|(at, plan)| {
            let failed =
                |c: &PlannedControl| c.layer == ControlLayer::Os && c.state == ControlState::Failed;
            plan.controls
                .into_iter()
                .filter(failed)
                .map(|c| format!("{}: {}", c.id, c.reason.as_deref().unwrap_or("(no detail)")))
                .map(|detail| named(at, detail))
                .collect::<Vec<_>>()
        })
        .collect();
    if !failed_os.is_empty() {
        let detail = failed_os.join("; ");
        report.checks.push(failing_check(
            "sandbox.mechanism",
            detail.clone(),
            sandbox_remediation(&detail),
        ));
    } else {
        report.checks.push(check(
            "sandbox.mechanism",
            PlanCheckStatus::Pass,
            Some(sandbox_mechanism_detail(args.windows_mechanism)),
        ));
    }

    // A failed Landlock ruleset build is reported above; a *tolerated*
    // degraded sandbox is a warning, not a block.
    if policy.sandbox.allow_degraded {
        report.checks.push(PlanCheck {
            id: "sandbox.degraded",
            status: PlanCheckStatus::Warn,
            detail: Some(
                "sandbox.allow_degraded is on: partial enforcement is tolerated".to_string(),
            ),
            remediation: Some(
                "disable sandbox.allow_degraded to refuse degraded enforcement".to_string(),
            ),
        });
    }

    report.plan = Some(plan);
    finalize(report)
}

/// The `policy.posture` record — the bound policy's weakening dials,
/// stated whether or not any is weakened. `run` records a weakened
/// dial on `policy.loaded`; `plan` surfaces the same states before
/// the launch so a draft's posture is reviewable from the plan alone.
fn policy_posture_check(policy: &crate::policy::Policy) -> PlanCheck {
    let secret_overlay = policy.fs.secret_overlay;
    let allow_degraded = policy.sandbox.allow_degraded;
    let require_lifetime_boundary = policy.sandbox.require_lifetime_boundary;
    let detail = format!(
        "secret_overlay={secret_overlay} allow_degraded={allow_degraded} \
         require_lifetime_boundary={require_lifetime_boundary}",
    );
    if !secret_overlay || allow_degraded || !require_lifetime_boundary {
        PlanCheck {
            id: "policy.posture",
            status: PlanCheckStatus::Warn,
            detail: Some(format!(
                "{detail} — a weakening dial is set: the launch would run with reduced enforcement"
            )),
            remediation: Some(
                "if the weakening is unintended, restore the dial in the policy \
                 (secret-overlay #true, sandbox allow_degraded=#false, \
                 require_lifetime_boundary=#true) — `run` records weakened dials \
                 on policy.loaded"
                    .to_string(),
            ),
        }
    } else {
        check("policy.posture", PlanCheckStatus::Pass, Some(detail))
    }
}

/// The payload spelling an entrypoint pin binds for this launch. This
/// is the argv spelling the interpreter will reopen, not merely the
/// policy entry's target spelling — the distinction matters when one
/// is a symlink or contains a replaceable ancestor.
fn pinned_entrypoint_spelling<'a>(
    policy: &crate::policy::Policy,
    argv: &'a [String],
    exe: &std::path::Path,
) -> Option<&'a str> {
    use crate::policy::HashType;
    use std::path::Path;
    let payload_arg = crate::workload::first_payload_arg_with_exe(argv, Some(exe))?;
    policy
        .hash_entries
        .iter()
        .any(|e| {
            e.hash_type == HashType::Entrypoint
                && !crate::workload::same_file(Path::new(&e.target), exe)
                && crate::workload::same_file(Path::new(payload_arg), Path::new(&e.target))
        })
        .then_some(payload_arg)
}

/// The `hash.entrypoint_placement` record for Unix launches. User
/// ownership is not a trust boundary because every admitted workload
/// normally runs under the launcher's uid. Only a root-controlled leaf
/// and replacement chain can prove the interpreter's post-spawn reopen
/// still reads the verified bytes; the namespaced copy mount is defense
/// in depth, not a substitute.
#[cfg(unix)]
fn entrypoint_placement_check(
    policy: &crate::policy::Policy,
    argv: &[String],
    exe: &std::path::Path,
) -> Option<PlanCheck> {
    let payload = pinned_entrypoint_spelling(policy, argv, exe)?;
    let payload_path = std::path::Path::new(payload);
    if crate::fspriv::replaceable_permitted_for(payload_path) {
        return Some(PlanCheck {
            id: "hash.entrypoint_placement",
            status: PlanCheckStatus::Warn,
            detail: Some(format!(
                "entrypoint '{}' is not verified immutable — the explicit replaceable-path downgrade applies",
                payload_path.display()
            )),
            remediation: Some(
                "unset MCP_WRIT_ALLOW_REPLACEABLE_PATHS (or remove the per-path exemption) to restore root-controlled entrypoint verification"
                    .to_string(),
            ),
        });
    }
    if crate::fspriv::running_as_root() {
        return Some(failing_check(
            "hash.entrypoint_placement",
            format!(
                "entrypoint '{}' cannot be pinned safely on a Unix launch running as uid 0 — the workload can replace even root-owned files",
                payload_path.display()
            ),
            "launch unprivileged — a uid-0 launch cannot keep any entrypoint immutable".to_string(),
        ));
    }
    match crate::fspriv::require_root_controlled_file(payload_path) {
        Ok(()) => Some(check(
            "hash.entrypoint_placement",
            PlanCheckStatus::Pass,
            Some(
                "the pinned entrypoint's leaf and replacement chains are root-controlled"
                    .to_string(),
            ),
        )),
        Err(e) => Some(failing_check(
            "hash.entrypoint_placement",
            format!(
                "cannot prove that no admitted workload can replace entrypoint '{}': {e}",
                payload_path.display()
            ),
            "move it into a root-controlled store whose replacement chain is not writable by the workload uid — user ownership is inside the workload's own control domain on a Unix launch".to_string(),
        )),
    }
}

/// Whether this policy's write grants can reach the executables a later
/// launch depends on for its own enforcement. `run` refuses the overlap;
/// the plan surfaces it early because the usual repair is to narrow a
/// deliberately broad workspace grant.
fn enforcement_artifact_check(policy: &crate::policy::Policy) -> PlanCheck {
    let grants = policy.write_grant_spellings();
    match crate::container::runner_resolve::enforcement_artifact_write_conflict(&grants) {
        Ok(Some(conflict)) => PlanCheck {
            id: "enforcement.artifacts",
            status: PlanCheckStatus::Warn,
            detail: Some(conflict),
            remediation: Some(
                "narrow the write grant so it cannot reach the mcp-writ executable, \
                 sibling runner artifacts, or the runners/ auto-discovery directory — \
                 `run` refuses this launch"
                    .to_string(),
            ),
        },
        Ok(None) => check(
            "enforcement.artifacts",
            PlanCheckStatus::Pass,
            Some(
                "write grants are disjoint from the launcher, runner artifacts, and runner auto-discovery directory"
                    .to_string(),
            ),
        ),
        Err(e) => PlanCheck {
            id: "enforcement.artifacts",
            status: PlanCheckStatus::Warn,
            detail: Some(format!(
                "cannot prove enforcement artifacts disjoint from write grants: {e}"
            )),
            remediation: Some(
                "ensure the mcp-writ executable path is resolvable; `run` fails closed on this condition"
                    .to_string(),
            ),
        },
    }
}

/// The `policy.placement` record — whether the policy's own source
/// files sit where a launch can trust them: outside the ancestry the
/// trust gate refuses, and outside the write grants the policy itself
/// hands out. Both gates refuse at `run`; `plan` reports them as
/// warnings so the placement is fixable before the first launch.
fn policy_placement_check(policy: &crate::policy::Policy) -> PlanCheck {
    policy_placement_check_inner(policy, crate::fspriv::replaceable_paths_permitted())
}

fn policy_placement_check_inner(
    policy: &crate::policy::Policy,
    replaceable_permitted: bool,
) -> PlanCheck {
    if policy.source_files().is_empty() {
        return check(
            "policy.placement",
            PlanCheckStatus::Pass,
            Some("policy has no file sources (embedded default)".to_string()),
        );
    }
    // Mirror the ordinary native launch, including operator-approved
    // effective digests and Unix same-uid provenance. The authority gate
    // itself decides how MCP_WRIT_ALLOW_REPLACEABLE_PATHS applies — in
    // particular, a mismatched digest remains a refusal even when that
    // downgrade is armed.
    if let Err(e) = crate::policy::authority::check_native_snapshot(
        policy,
        policy.grant_bindings.as_deref(),
        crate::fspriv::launcher_uid(),
    ) {
        let store_guidance = if cfg!(windows) {
            "an administrator-controlled"
        } else {
            "a root-controlled"
        };
        return PlanCheck {
            id: "policy.placement",
            status: PlanCheckStatus::Warn,
            detail: Some(format!("{e}")),
            remediation: Some(format!(
                "move the policy and its extends/include files into {store_guidance} \
                 policy store, or pin the review-time effective hash in \
                 MCP_WRIT_POLICY_APPROVAL_SHA256; \
                 MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1 is the audited legacy \
                 compatibility downgrade — `run` refuses an unproven policy source"
            )),
        };
    }
    let grants = policy.write_grant_spellings();
    for source in policy.source_files() {
        if let Some(conflict) =
            crate::audit_log::policy_source_write_conflict(grants.iter().cloned(), &source)
        {
            return PlanCheck {
                id: "policy.placement",
                status: PlanCheckStatus::Warn,
                detail: Some(format!(
                    "write grant reaches policy source '{}': {conflict}",
                    source.display()
                )),
                remediation: Some(
                    "narrow the write grant so it does not cover the policy source, \
                     or move the policy outside the granted tree — `run` refuses \
                     this launch"
                        .to_string(),
                ),
            };
        }
    }
    if replaceable_permitted {
        return PlanCheck {
            id: "policy.placement",
            status: PlanCheckStatus::Warn,
            detail: Some(
                "policy sources are unverified — MCP_WRIT_ALLOW_REPLACEABLE_PATHS \
                 bypassed trusted-source verification (outside-write-grant \
                 overlap was checked and found none)"
                    .to_string(),
            ),
            remediation: Some(
                "unset MCP_WRIT_ALLOW_REPLACEABLE_PATHS to restore source \
                 verification, or keep it to accept the substitution risk — `run` \
                 records allow_replaceable_paths=true on the launch report"
                    .to_string(),
            ),
        };
    }
    check(
        "policy.placement",
        PlanCheckStatus::Pass,
        Some(
            "policy sources carry launch provenance and are outside the policy's write grants"
                .to_string(),
        ),
    )
}

/// True when `MCP_WRIT_SKIP_SANDBOX` is set truthy — the same rule
/// `run` applies, so `plan` warns about the same launch the user gets.
fn env_skip_sandbox() -> bool {
    std::env::var("MCP_WRIT_SKIP_SANDBOX")
        .map(|v| {
            let v = v.trim().to_lowercase();
            v == "1" || v == "true"
        })
        .unwrap_or(false)
}

/// Remediation hint for a failed sandbox-mechanism check.
fn sandbox_remediation(detail: &str) -> String {
    if cfg!(target_os = "linux") {
        if detail.contains("Landlock") {
            "kernel Landlock support is required (5.13+ for filesystem rules, \
             6.7+ for network rules); upgrade the kernel, or set \
             sandbox.allow_degraded to accept weaker enforcement"
                .to_string()
        } else {
            "fix the sandbox rule build error shown in the check detail".to_string()
        }
    } else if cfg!(target_os = "macos") {
        "ensure `sandbox-exec` is available on PATH and the SBPL profile builds".to_string()
    } else {
        "resolve the OS sandbox error shown in the check detail".to_string()
    }
}

/// Human detail for a passing sandbox-mechanism check.
fn sandbox_mechanism_detail(mechanism: Option<crate::execution::WindowsNativeMechanism>) -> String {
    if cfg!(target_os = "linux") {
        "kernel Landlock + seccomp rulesets build successfully".to_string()
    } else if cfg!(target_os = "macos") {
        "SBPL profile builds; kernel acceptance is verified at launch".to_string()
    } else if cfg!(target_os = "windows") {
        match mechanism {
            Some(crate::execution::WindowsNativeMechanism::Psec) => {
                "PSEC policy-to-spec translation succeeds; the security \
                 environment itself is created at launch"
                    .to_string()
            }
            _ => "AppContainer grant intents compute successfully".to_string(),
        }
    } else {
        "no OS sandbox on this platform".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With `MCP_WRIT_ALLOW_REPLACEABLE_PATHS` in force the trusted-source
    /// gate is bypassed wholesale — the result must read unverified,
    /// never "trusted". The flag is taken as a parameter so the test
    /// never mutates process-wide env state other tests observe.
    #[test]
    fn placement_reports_unverified_under_replaceable_opt_out() {
        if crate::testutil::run_in_isolated_test_process_with_env(
            "commands::plan::native::tests::placement_reports_unverified_under_replaceable_opt_out",
            &[(
                "MCP_WRIT_ALLOW_REPLACEABLE_PATHS",
                std::ffi::OsStr::new("1"),
            )],
        ) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.kdl");
        std::fs::write(&path, "policy version=2\n").unwrap();
        let policy = crate::policy::loader::load_policy(&path).unwrap();
        let c = policy_placement_check_inner(&policy, true);
        assert_eq!(c.id, "policy.placement");
        assert_eq!(c.status, PlanCheckStatus::Warn);
        assert!(
            c.detail
                .as_deref()
                .unwrap_or_default()
                .contains("unverified"),
            "got: {:?}",
            c.detail
        );
    }
}

//! Prepared launch state and the pre-resolution platform policy gates.

use std::path::{Path, PathBuf};

use crate::audit_log::AuditLogger;
use crate::enforcement::{EnforcementObservation, EnforcementPlan, SandboxBackend};
#[cfg(target_os = "linux")]
use crate::error::{SandboxStage, WardenError};
use crate::execution::ExecutionTarget;
use crate::policy::Policy;
use crate::policy::isolation::launch::process_policy;
use crate::verifier::fail_on::FailOn;
use crate::verifier::hash;
#[cfg(target_os = "linux")]
use crate::verifier::identity::LaunchIdentity;
use crate::warden::{RunningChild, Warden};

use super::LaunchConfig;
use super::error::FailCtx;
#[cfg(target_os = "linux")]
use super::error::{LaunchError, LaunchErrorKind};

/// What the spawn execs and the argv it sees — `exec_spelling`'s output.
/// The fd-exec plan (Unix) stays alive through spawn and, where its
/// staged copy must resolve at `execve`, into the session keeps.
pub(super) struct ExecSpelling {
    /// The executable image the child execs — the pinned snapshot's
    /// spelling where `fd_exec` applies, else the resolved real path.
    pub(super) exe: PathBuf,
    /// The argv the child sees — the caller's spelling, a pinned `#!`
    /// expansion, or a payload-bound entrypoint re-spelled to its
    /// resolved real path.
    pub(super) argv: Vec<String>,
    /// The snapshot-exec plan — Linux execs through an inherited
    /// descriptor and needs no retention; other Unixes exec the staged
    /// copy's path, which must resolve at execve, so the plan moves
    /// into the session keeps.
    #[cfg(unix)]
    pub(super) fd_exec: Option<hash::FdExecPlan>,
}

/// The spawn stage's output: the running child plus the report inputs
/// the spawn produced — `into_session` consumes it.
pub(super) struct Spawned {
    pub(super) child: RunningChild,
    pub(super) plan: EnforcementPlan,
    pub(super) observations: Vec<EnforcementObservation>,
    /// The allowlist snapshot `warn_env_allowlist_gaps` captured and
    /// `set_env_contract` bound onto the Warden — the `server.connected`
    /// details report its gaps verbatim.
    pub(super) env_contract: Option<crate::warden::EnvContractReport>,
}

/// The launch pipeline's prepared state — everything decided from
/// `LaunchConfig` before the workload pipeline runs: the bound Warden
/// (policy + mechanism selection + env contract), the spawn options,
/// the failure context every stage reports through, and the flags the
/// stage methods need. `launch` drives the stage methods in order;
/// each produces exactly what the next consumes, so ownership of the
/// prepared policy, the verified pins, the spawned child, and the
/// session is spelled out per stage.
pub(super) struct PreparedLaunch<'a> {
    /// The failure-report and `server.error` context.
    pub(super) fail: FailCtx<'a>,
    /// Caller-spelled argv (pre-resolution).
    pub(super) argv: Vec<String>,
    /// `argv[0]` as spelled — `resolve_command` resolves it.
    pub(super) argv0: String,
    /// `!policy.hash_entries.is_empty()` — whether identity pinning runs.
    pub(super) has_hashes: bool,
    /// The bound policy, moved into the Auditor at session start.
    pub(super) policy: Policy,
    /// What the Warden enforces: [`Self::policy`], or in version 4 the
    /// permissions of its worker.
    #[cfg(target_os = "linux")]
    pub(super) process_policy: Policy,
    /// The bound Warden — owns the mechanism selection, the env
    /// contract, and the sandbox dispatch.
    pub(super) warden: Warden,
    /// The spawn contract — env restriction plus the exec grants the
    /// `exec_spelling` stage fills in.
    pub(super) spawn_opts: crate::warden::SpawnOptions,
    /// `Some` on a deliberately unsandboxed launch, with the reason.
    pub(super) sandbox_skip_reason: Option<&'static str>,
    /// Ambient-inheritance flag — read before `policy` moves into the
    /// Auditor; the `server.connected` detail reports it.
    pub(super) env_inherit_parent: bool,
    /// The Auditor's failure dial.
    pub(super) fail_on: FailOn,
    /// First half of the post-spawn `tracing::info!`.
    pub(super) spawned_log_label: &'static str,
    /// JSON-RPC frame cap for the Auditor.
    pub(super) max_frame_bytes: usize,
    /// The reverify stage's held pins — `Some` once `verify_and_bind`
    /// mints them; moved into `SessionKeeps` at session start.
    pub(super) spawn_pin: Option<std::sync::Arc<hash::SpawnPin>>,
    /// `--linux-mechanism` request — kept for the legacy dead-policy
    /// gate; the selection itself lives on the Warden.
    #[cfg(target_os = "linux")]
    pub(super) linux_mechanism: Option<crate::execution::LinuxMechanismRequest>,
    /// A refused selection's reason — `refuse_unenforceable_linux`
    /// turns it into the launch refusal.
    #[cfg(target_os = "linux")]
    pub(super) linux_refusal: Option<String>,
    /// The argv resolution the Linux route selection screened. Reusing it
    /// for dispatch closes the race where a second PATH/shebang resolution
    /// could select a different executable after the namespaced route was
    /// chosen for the first one.
    #[cfg(target_os = "linux")]
    pub(super) route_resolution: Option<crate::workload::LaunchResolution>,
}

// The error path runs once per process — the struct stays whole rather
// than boxed.
#[allow(clippy::result_large_err)]
impl<'a> PreparedLaunch<'a> {
    /// Prepare the launch: mint the target and Warden, run the Linux
    /// egress selection (Linux only), and derive the spawn options and
    /// failure context. No workload work runs yet — argv resolution and
    /// every pin are later stages.
    pub(super) fn new(config: LaunchConfig, audit_logger: &'a AuditLogger) -> Self {
        let LaunchConfig {
            argv,
            policy,
            fail_on,
            dry_run,
            skip_sandbox,
            skip_reason,
            spawned_log_label,
            policy_context,
            launch_id,
            workload_tmpdir,
            windows_mechanism,
            linux_mechanism,
            dns_upstream,
            component,
            max_frame_bytes,
        } = config;

        let launch_id = launch_id.unwrap_or_else(uuid::Uuid::now_v7);
        #[allow(unused_mut)] // only the Linux mechanism stamp below mutates it
        let mut target = match windows_mechanism {
            Some(m) => ExecutionTarget::native().with_native_windows_mechanism(m),
            None => ExecutionTarget::native(),
        };
        let has_hashes = !policy.hash_entries.is_empty();
        let argv0 = argv.first().cloned().unwrap_or_default();

        // The sandbox gets the permissions of the process, the Auditor the
        // rules of the tools. Both callers have checked that there is one
        // process; the Warden refuses a policy that is not planned.
        let process_policy = match process_policy(&policy, &target) {
            Ok(planned) => planned.into_owned(),
            Err(e) => {
                tracing::error!("{e}");
                policy.clone()
            }
        };

        // The selected mechanism is fail-closed in the Warden: an explicit
        // non-default mechanism that cannot run refuses — it never silently
        // becomes AppContainer.
        #[allow(unused_mut)] // only the Linux `set_linux_selection` below mutates it
        let mut warden = Warden::with_windows_mechanism(
            process_policy.clone(),
            windows_mechanism.unwrap_or_default(),
        );
        #[cfg(target_os = "linux")]
        {
            warden.guest_entrypoint = matches!(component, super::Emitter::Guest);
        }
        let sandbox_skip_reason: Option<&'static str> = if skip_sandbox {
            Some(skip_reason.unwrap_or("unspecified"))
        } else {
            None
        };

        // PR-16 — resolve the Linux egress selection once, before any
        // launch work, so the dispatch, the plan, and the audit digest all
        // read the same evidence. A deliberately unsandboxed launch
        // (`--dry-run`/`MCP_WRIT_SKIP_SANDBOX`) applies no OS mechanism, so
        // no selection runs and the mechanism member stays absent. A `None`
        // request keeps the legacy dispatch with no selection at all — the
        // in-guest runner's contract; the host `run`/`plan` path always
        // passes an explicit request (`auto` by default).
        #[cfg(target_os = "linux")]
        let mut route_resolution = None;
        #[cfg(target_os = "linux")]
        let linux_selection = if sandbox_skip_reason.is_some() {
            None
        } else {
            linux_mechanism.map(|request| {
                // PR-05 — the masked-tree screen judges the same paths the
                // launch resolves below: the resolved executable and the
                // first payload arg must still resolve inside init's mount
                // namespace. A payload-bound entrypoint pin needs no
                // separate input — its path is the same normalized
                // spelling the payload arg screens, and an exe-bound pin
                // execs through `/proc/self/fd/N`. Best-effort: an
                // unresolvable argv[0] carries no visibility and the
                // launch's own resolve step reports that error instead.
                // The successful resolution is retained and dispatch reuses
                // it verbatim: a second lookup could otherwise select a
                // different executable after the route was chosen.
                route_resolution = crate::workload::resolve_launch(&argv0, has_hashes).ok();
                let visibility = route_resolution
                    .as_ref()
                    .map(|resolution| {
                        let eff_argv = resolution.into_argv(&argv);
                        // An exe a hash entry pins execs the verified
                        // snapshot through `/proc/self/fd/N` inside the
                        // namespace — its *path* is never what init opens,
                        // so the masked screen must not count it.
                        crate::warden::select::workload_visibility(
                            &eff_argv,
                            &resolution.exe,
                            None,
                            crate::warden::select::exe_pin_fd_exec(
                                &policy.hash_entries,
                                &resolution.exe,
                            ),
                        )
                    })
                    .unwrap_or_default();
                crate::warden::select::select_linux_mechanism(
                    request,
                    &process_policy,
                    dns_upstream,
                    visibility,
                )
            })
        };
        // `target` records the bound mechanism — or, on a refused
        // selection, the refused marker so `sandbox_mechanism` reports
        // null rather than claiming a mechanism that never ran.
        #[cfg(target_os = "linux")]
        if let Some(sel) = &linux_selection {
            target = match sel.selected {
                Some(m) => target.with_native_linux_mechanism(m),
                None => target.with_linux_selection_refused(),
            };
        }
        #[cfg(target_os = "linux")]
        let linux_refusal: Option<String> = linux_selection
            .as_ref()
            .filter(|s| s.selected.is_none())
            .map(|s| s.reason.clone());
        #[cfg(target_os = "linux")]
        if let Some(sel) = linux_selection {
            warden.set_linux_selection(sel);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (linux_mechanism, dns_upstream);

        // The backend the `enforcement` member reports — the mechanism the
        // launch's sandboxed dispatch is bound to (`Warden::sandbox_backend`),
        // or `none` when the launch skips the OS sandbox entirely. A
        // mechanism absent on this host binds to nothing and reports `none`
        // too — the dispatch refuses rather than run under another name.
        let backend = if sandbox_skip_reason.is_some() {
            SandboxBackend::None
        } else {
            warden.sandbox_backend()
        };
        // The environment restriction is part of the launch contract, not the OS
        // sandbox: it applies identically on the sandboxed path and when
        // `skip_sandbox` (`--dry-run` / `MCP_WRIT_SKIP_SANDBOX`) is set.
        let spawn_opts = crate::warden::SpawnOptions {
            restrict_environment: policy.environment.restrict,
            allowed_names: policy.environment.allowed.clone(),
            tmpdir: workload_tmpdir,
            ..Default::default()
        };
        // `policy` moves into `Auditor::new` at session start; the
        // ambient-inheritance flag is needed on the `server.connected`
        // record afterwards.
        let env_inherit_parent = policy.environment.inherit_parent;

        Self {
            fail: FailCtx {
                audit_logger,
                launch_id,
                target,
                policy_context,
                dry_run,
                backend,
                component,
            },
            argv,
            argv0,
            has_hashes,
            policy,
            #[cfg(target_os = "linux")]
            process_policy,
            warden,
            spawn_opts,
            sandbox_skip_reason,
            env_inherit_parent,
            fail_on,
            spawned_log_label,
            max_frame_bytes,
            spawn_pin: None,
            #[cfg(target_os = "linux")]
            linux_mechanism,
            #[cfg(target_os = "linux")]
            linux_refusal,
            #[cfg(target_os = "linux")]
            route_resolution,
        }
    }

    /// The plan a report describes: for a failed launch the same builders
    /// still run (nothing is applied), so the report shows what the launch
    /// intended to enforce, not an empty result.
    pub(super) fn launch_plan(&self, program: Option<&Path>) -> EnforcementPlan {
        let mut plan = self.warden.enforcement_plan(
            program,
            &self.argv0,
            &self.spawn_opts,
            self.sandbox_skip_reason,
            self.fail.dry_run,
        );
        crate::warden::add_tools(&mut plan, &self.policy);
        plan
    }

    /// Linux only — the two pre-resolve refusals. A refused egress
    /// selection stops the launch here: nothing is spawned and nothing
    /// falls back to the other mechanism; the report still carries the
    /// selection record via `launch_plan` (the Warden already holds the
    /// refused selection). The legacy dispatch (`linux_mechanism ==
    /// None`, the in-guest runner's contract) lands on the same native
    /// route the selection calls unenforceable, with no verdict in the
    /// middle: a UDP-covering allow under deny-all would be dead policy
    /// there (the seccomp pin denies datagram socket creation
    /// outright), and an fs grant rooted on a filesystem Landlock
    /// cannot mediate is dead the same way — as is a mandatory Landlock
    /// control the kernel ABI cannot apply at all (a declared fs grant
    /// or TCP allow on an ABI 0 kernel, a TCP allow under ABI v1-v3).
    /// Both refuse pre-spawn on the same predicates the selection
    /// reports, rather than run a workload whose declared grant never
    /// applies.
    #[cfg(target_os = "linux")]
    pub(super) fn refuse_unenforceable_linux(&self) -> Result<(), LaunchError> {
        if let Some(reason) = &self.linux_refusal {
            let detail = format!("linux egress mechanism selection refused: {reason}");
            let report = self.fail.fail(
                self.launch_plan(None),
                Vec::new(),
                LaunchIdentity::for_launch(&self.argv, &self.policy.hash_entries).finish(),
                detail,
            );
            return Err(self.fail.err(
                LaunchErrorKind::Spawn {
                    argv: self.argv.clone(),
                    source: WardenError::sandbox_setup(SandboxStage::Policy, reason.clone()),
                },
                report,
            ));
        }
        if self.linux_mechanism.is_none() && self.sandbox_skip_reason.is_none() {
            let mut dead =
                crate::warden::select::dead_udp_allows_without_selection(&self.process_policy);
            dead.extend(crate::warden::select::dead_fs_grants_without_selection(
                &self.process_policy,
            ));
            dead.extend(
                crate::warden::select::dropped_landlock_controls_without_selection(
                    &self.process_policy,
                ),
            );
            if !dead.is_empty() {
                let reason = dead.join("; ");
                let detail = format!("linux egress policy refused: {reason}");
                let report = self.fail.fail(
                    self.launch_plan(None),
                    Vec::new(),
                    LaunchIdentity::for_launch(&self.argv, &self.policy.hash_entries).finish(),
                    detail,
                );
                return Err(self.fail.err(
                    LaunchErrorKind::Spawn {
                        argv: self.argv.clone(),
                        source: WardenError::sandbox_setup(SandboxStage::Policy, reason),
                    },
                    report,
                ));
            }
        }
        Ok(())
    }
}

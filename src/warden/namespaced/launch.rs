//! PR-16 — the `run`-route namespaced launch: the productized path of
//! the PR-09 PoC, dispatched from `Warden::spawn_child_async_impl`
//! when the egress selection resolved `namespaced`.
//!
//! The sequence mirrors `namespaced-run`'s fail-closed ordering but
//! produces the shared [`SpawnAttempt`]/[`RunningChild`] shapes so the
//! rest of `run` (MCP stdio proxying, auditor, wait loop, launch
//! report) treats it like any other sandboxed spawn:
//!
//! ```text
//!   evaluator build → in-ns rule build (grants) → policy memfd →
//!   spawn namespaced-init (piped stdio, tokio child) → READY+TUN →
//!   DNS gate + TUN proxy tasks → GO → SANDBOXED → exec epoch (EOF)
//! ```
//!
//! Every failure before `RunningChild` exists kills the half-spawned
//! process group and refuses the launch — there is no path from a
//! failed namespaced launch to the native or unsandboxed routes.

use std::path::Path;
use std::sync::Arc;

use crate::enforcement::EnforcementPlan;
use crate::error::WardenError;
use crate::policy::Policy;

use super::super::child::{NamespacedRuntime, RunningChildInner};
use super::super::env::EnvContractReport;
use super::super::linux_spawn;
use super::super::plan::{self, SpawnAttempt, WardenReport};
use super::super::select::LinuxSelection;
use super::super::{
    EgressLaunchCtx, RunningChild, SpawnOptions, env_block_applies, spawn_env_pairs,
};
use super::spawn::spawn_namespaced_child_tokio;
use super::{SpawnConfig, policy_memfd};

/// Completion state for one namespaced startup cleanup. Startup cleanup is
/// process-wide evidence even though it runs before a `RunningChild` exists:
/// a failing launch may exit only after every detached owner has either
/// confirmed teardown or explicitly failed.
struct StartupCleanupEntry {
    completion: tokio::sync::watch::Receiver<bool>,
    owner: StartupOwner,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StartupOwner {
    Launch,
    Cleanup,
}

static STARTUP_CLEANUPS: std::sync::Mutex<Vec<std::sync::Arc<StartupCleanupEntry>>> =
    std::sync::Mutex::new(Vec::new());

fn register_startup_cleanup(completion: tokio::sync::watch::Receiver<bool>, owner: StartupOwner) {
    STARTUP_CLEANUPS
        .lock()
        .expect("namespaced startup cleanup registry poisoned")
        .push(std::sync::Arc::new(StartupCleanupEntry {
            completion,
            owner,
        }));
}

/// Account for a queued blocking spawn before it creates the first helper.
/// The caller and each armed handoff share this entry. A cancelled handoff
/// registers its cleanup worker before the last reference completes.
struct StartupHandoff {
    completion: tokio::sync::watch::Sender<bool>,
    accounted: std::sync::atomic::AtomicBool,
}

impl StartupHandoff {
    fn register(owner: StartupOwner) -> Arc<Self> {
        let (tx, rx) = tokio::sync::watch::channel(false);
        register_startup_cleanup(rx, owner);
        Arc::new(Self {
            completion: tx,
            accounted: false.into(),
        })
    }

    /// Either no child remains or an armed guard will register its cleanup
    /// before dropping the last handoff reference.
    fn account(&self) {
        self.accounted
            .store(true, std::sync::atomic::Ordering::Release);
    }
}

impl Drop for StartupHandoff {
    fn drop(&mut self) {
        if !self.accounted.load(std::sync::atomic::Ordering::Acquire) {
            // Closing without success keeps this failure visible to the drain.
            return;
        }
        self.completion.send_replace(true);
        STARTUP_CLEANUPS
            .lock()
            .expect("namespaced startup cleanup registry poisoned")
            .retain(|entry| !*entry.completion.borrow());
    }
}

/// Wait for every registered namespaced startup cleanup. A closed completion
/// channel before `true` is a cleanup-owner failure, not confirmation.
pub(crate) async fn drain_startup_cleanups() -> Result<(), String> {
    drain_startup_cleanups_until(tokio::time::Instant::now() + std::time::Duration::from_secs(5))
        .await
        .map_err(str::to_owned)
}

/// Called before CLI exit, after reporting any bounded drain failure.
pub(crate) async fn wait_for_startup_owners() -> Result<(), &'static str> {
    wait_for_startup_owners_with_budget(std::time::Duration::from_secs(5)).await
}

async fn wait_for_startup_owners_with_budget(
    budget: std::time::Duration,
) -> Result<(), &'static str> {
    loop {
        let pending = STARTUP_CLEANUPS
            .lock()
            .expect("namespaced startup cleanup registry poisoned")
            .iter()
            .find_map(|entry| {
                let rx = &entry.completion;
                (entry.owner == StartupOwner::Launch && !*rx.borrow() && rx.has_changed().is_ok())
                    .then(|| rx.clone())
            });
        let Some(mut pending) = pending else { break };
        let _ = pending.wait_for(|done| *done).await;
    }
    // Every producer has handed off its resources. A cleanup inspection can
    // remain impossible: give the CLI an error while its independent owner
    // keeps retrying with the original handles.
    drain_startup_cleanups_until(tokio::time::Instant::now() + budget).await
}

async fn drain_startup_cleanups_until(deadline: tokio::time::Instant) -> Result<(), &'static str> {
    const TIMEOUT: &str = "namespaced startup cleanup deadline expired; teardown unconfirmed";
    const CLOSED: &str = "a namespaced startup cleanup owner ended without confirming teardown";
    let mut first_error = None;
    loop {
        let pending: Vec<_> = {
            let mut entries = STARTUP_CLEANUPS
                .lock()
                .expect("namespaced startup cleanup registry poisoned");
            entries.retain(|entry| !*entry.completion.borrow());
            entries
                .iter()
                .filter_map(|entry| {
                    let rx = &entry.completion;
                    if rx.has_changed().is_err() {
                        // The final value is stable once all senders have closed.
                        if !*rx.borrow() {
                            first_error.get_or_insert(CLOSED);
                        }
                        None
                    } else {
                        Some(rx.clone())
                    }
                })
                .collect()
        };
        if pending.is_empty() {
            return first_error.map_or(Ok(()), Err);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(first_error.unwrap_or(TIMEOUT));
        }
        for mut completion in pending {
            match tokio::time::timeout_at(deadline, completion.wait_for(|done| *done)).await {
                Ok(Ok(_)) => {}
                Ok(Err(_)) => {
                    first_error.get_or_insert(CLOSED);
                }
                // Inspect the registry once more: another owner may have
                // closed while this one consumed the remaining budget.
                Err(_) => break,
            }
        }
    }
}

/// RAII ownership for the half-started namespaced launch while it crosses
/// blocking workers and oneshot handoffs. Dropping an armed guard starts the
/// same detached confirmation-based teardown as an explicit refusal; success
/// disarms it and returns the owned pieces for `RunningChild`.
struct NamespacedStartupGuard {
    child: Option<super::NamespacedChildTokio>,
    lifetime_cgroup: Option<super::super::cgroup::LifetimeCgroup>,
    proxy: Option<tokio::task::JoinHandle<()>>,
    handoff: Arc<StartupHandoff>,
}

impl NamespacedStartupGuard {
    fn new(mut child: super::NamespacedChildTokio, handoff: Arc<StartupHandoff>) -> Self {
        let lifetime_cgroup = child.cgroup.take();
        Self {
            child: Some(child),
            lifetime_cgroup,
            proxy: None,
            handoff,
        }
    }

    fn child(&self) -> &super::NamespacedChildTokio {
        self.child.as_ref().expect("startup child armed")
    }

    fn child_mut(&mut self) -> &mut super::NamespacedChildTokio {
        self.child.as_mut().expect("startup child armed")
    }

    fn disarm(
        mut self,
    ) -> (
        super::NamespacedChildTokio,
        Option<super::super::cgroup::LifetimeCgroup>,
        tokio::task::JoinHandle<()>,
    ) {
        (
            self.child.take().expect("startup child armed"),
            self.lifetime_cgroup.take(),
            self.proxy.take().expect("startup proxy armed"),
        )
    }

    /// Detach the armed contents into the confirmation-based cleanup owner
    /// without also triggering Drop again.
    fn start_cleanup(mut self) -> StartupCleanupWait {
        cleanup_namespaced_child(
            self.child.take().expect("startup child armed"),
            self.lifetime_cgroup.take(),
            self.proxy.take(),
        )
    }
}

impl Drop for NamespacedStartupGuard {
    fn drop(&mut self) {
        if let Some(child) = self.child.take() {
            drop(cleanup_namespaced_child(
                child,
                self.lifetime_cgroup.take(),
                self.proxy.take(),
            ));
        }
    }
}

/// Dispatch a namespaced launch from the warden's spawn path.
///
/// `program`/`argv`/`opts` are exactly what the native arm would have
/// spawned — the resolved (possibly fd-exec) image, the caller-spelled
/// argv, and the policy-derived spawn options — so the hash-pin and
/// env-restriction contracts are identical. `selection` provides the
/// mechanism evidence the plan/report carry. `env_contract` is the
/// allowlist snapshot the launch captured (`Warden::set_env_contract`)
/// — the `launch.env` observation reports it verbatim so every
/// diagnostic surface describes one parent-environment read.
///
/// Failure at any stage returns `SpawnAttempt::err` — the launch layer
/// turns it into a refusal report; nothing here ever re-dispatches a
/// weaker mechanism.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn spawn_namespaced_attempt(
    policy: &Policy,
    selection: &LinuxSelection,
    program: &Path,
    argv: &[String],
    opts: &SpawnOptions,
    dry_run: bool,
    ctx: &EgressLaunchCtx,
    env_contract: Option<&EnvContractReport>,
) -> SpawnAttempt {
    let mut controls = plan::shared_controls(policy, opts, dry_run, false, false);
    // The DNS gate exists only when an upstream resolver was resolved —
    // the control is planned as NotApplicable rather than promised.
    controls.extend(plan::os_controls_namespaced(policy, ctx.upstream.is_some()));
    let mut limitations = plan::base_limitations(policy);
    if policy.environment.inherit_parent {
        limitations.push(
            "Ambient environment inheritance is enabled (`environment { inherit-parent \
             #true }`): the child receives every launcher variable — secrets in the \
             launcher's environment reach the workload."
                .to_string(),
        );
    }
    plan::os_limitations_namespaced(policy, &mut limitations);

    let plan_of = |controls: Vec<crate::enforcement::PlannedControl>,
                   grants: Vec<crate::enforcement::ProcessGrant>| {
        EnforcementPlan {
            controls,
            grants,
            tools: plan::tools_table(policy),
            limitations: limitations.clone(),
            egress_layers: Some(plan::egress_layers_namespaced_plan(policy)),
            mechanism: Some(selection.to_record()),
        }
    };
    macro_rules! refuse {
        ($controls:expr, $grants:expr, $source:expr) => {
            return SpawnAttempt::err(
                WardenReport {
                    plan: plan_of($controls, $grants),
                    observations: Vec::new(),
                },
                $source,
            )
        };
    }

    // 1 — the namespaced egress evaluator: every destination rule the
    // proxy evaluates lives here; a build failure means the route
    // cannot express the policy (already screened by selection, but
    // re-checked at the point of use — never trust a stale screen).
    let evaluator =
        match super::super::unotify::IpLayerEvaluator::new_namespaced(&policy.network.outbound) {
            Ok(e) => e,
            Err(detail) => {
                let mut c = controls;
                plan::fail_os_controls(&mut c, "evaluator build failed", &eval_err(&detail));
                refuse!(c, Vec::new(), eval_err(&detail));
            }
        };

    // 2 — the in-namespace sandbox bits: Landlock fs rules + exact
    // port narrowing + seccomp. Their grant entries are the launch's
    // kernel grants; the proxy's destination rules are evaluator
    // config and live in the egress-layers table.
    let sandbox_bits = match linux_spawn::prepare_linux_child_sandbox_namespaced(policy) {
        Ok(bits) => bits,
        Err(source) => {
            let mut c = controls;
            plan::fail_os_controls(&mut c, "rule build failed", &source);
            refuse!(c, Vec::new(), source);
        }
    };
    let grants = sandbox_bits.grants;

    // 3 — the effective policy as a sealed read-only memfd init
    // re-loads, so its Landlock/seccomp bits build from the identical
    // bytes the parent bound.
    let policy_kdl_fd = match policy_memfd(policy) {
        Ok(f) => f,
        Err(e) => {
            let mut c = controls;
            plan::fail_os_controls(&mut c, "policy serialization failed", &spawn_err(&e));
            refuse!(
                c,
                Vec::new(),
                spawn_err(&std::io::Error::new(
                    e.kind(),
                    format!("policy serialization for init failed: {e}")
                ))
            );
        }
    };

    // PR-05 — the masked-tree screen re-run at the point of use, on
    // the exact spellings this spawn hands init: the resolved
    // executable (the fd pin's `/proc/self/fd/N` when
    // `exec_uncloak_fds` is non-empty — a spelling no masked tree can
    // hide), the first payload argument, and the pinned entrypoint's
    // mount target. The selection screens the same candidates
    // earlier; re-running here closes the selection→spawn window in
    // which a workload path could move under a tree init masks
    // (`/run` always; `/tmp` when the resolv.conf bridge needs it) —
    // never trusted stale. Anything flagged can never resolve inside
    // the namespace — refuse with the cause named rather than let
    // init's bind-mount or the interpreter's open surface it as a
    // bare ENOENT.
    let visibility = super::super::select::workload_visibility(
        argv,
        program,
        opts.exec_entry_pin
            .as_ref()
            .map(|(_, target, _)| target.clone()),
        // `exec_uncloak_fds` lists the exe pin's dup'd descriptors —
        // non-empty exactly when the exe execs through the held
        // descriptor spelling, so its host path is not evidence.
        !opts.exec_uncloak_fds.is_empty(),
    );
    if let Some(masked) = visibility.first_masked() {
        refuse!(
            controls,
            grants,
            spawn_err_msg(&format!(
                "{} '{}' is rooted under a masked tree — {}; the namespaced \
                 workload could never resolve it",
                masked.what,
                masked.path.display(),
                masked.masked.why
            ))
        );
    }

    // 4 — spawn namespaced-init; complete the READY handshake. The
    // filtered env block is built by the same `spawn_env_pairs` the
    // native arm uses — `MCP_WRIT_NS_*` control vars are stripped by
    // the spawn builder itself.
    let env = spawn_env_pairs(opts);
    let cfg = SpawnConfig {
        argv: argv.to_vec(),
        resolved_exe: program.to_path_buf(),
        confinement: super::Confinement::Sandboxed { policy_kdl_fd },
        cwd: None,
        env,
        exec_uncloak_fds: opts.exec_uncloak_fds.clone(),
        exec_uncloak_fd_owners: opts.exec_uncloak_fd_owners.clone(),
        entry_pin: opts.exec_entry_pin.clone(),
        entry_pin_owner: opts.exec_entry_pin_owner.clone(),
    };
    // The spawn + READY handshake is blocking socket work. Run it behind
    // an independent owner task rather than merely dropping a blocking
    // JoinHandle on cancellation: once init exists, someone must either
    // transfer it to the caller or prove its teardown. If this future is
    // canceled, the oneshot send fails and the owner itself kills/reaps
    // the child instead of leaving a pinned, namespace-init process
    // without a session owner.
    enum OwnedSpawn {
        Child(Box<NamespacedStartupGuard>),
        Detail(String),
    }
    let (spawn_tx, spawn_rx) = tokio::sync::oneshot::channel();
    let handoff = StartupHandoff::register(StartupOwner::Launch);
    let worker_handoff = Arc::clone(&handoff);
    tokio::spawn(async move {
        // Arm the RAII guard inside the blocking job. Even a cancelled
        // async owner can then only drop a guarded child.
        let spawned =
            tokio::task::spawn_blocking(move || match spawn_namespaced_child_tokio(&cfg) {
                Ok(child) => {
                    let guard = NamespacedStartupGuard::new(child, worker_handoff);
                    guard.handoff.account();
                    Ok(Box::new(guard))
                }
                Err(detail) => {
                    // A pre-READY child has its own registered recovery
                    // owner before the spawn reports a pending cleanup.
                    worker_handoff.account();
                    Err(detail)
                }
            })
            .await;
        let owned = match spawned {
            Ok(Ok(guard)) => OwnedSpawn::Child(guard),
            Ok(Err(detail)) => OwnedSpawn::Detail(detail),
            Err(e) => OwnedSpawn::Detail(format!("namespaced spawn task failed: {e}")),
        };
        match spawn_tx.send(owned) {
            Ok(()) => {}
            Err(OwnedSpawn::Detail(_)) => {}
            Err(OwnedSpawn::Child(_guard)) => {
                // Dropping the armed guard starts detached confirmation-based
                // cleanup; it unregisters the launch root only after reaping.
            }
        }
    });
    let mut startup_guard = match spawn_rx.await {
        Ok(OwnedSpawn::Child(c)) => c,
        Ok(OwnedSpawn::Detail(detail)) => {
            refuse!(controls, grants, spawn_err_msg(&detail));
        }
        Err(e) => {
            refuse!(
                controls,
                grants,
                spawn_err_msg(&format!("namespaced spawn owner failed: {e}"))
            );
        }
    };
    let child_pid = startup_guard.child().pid();
    // 5 — the embedded DNS gate + the shared grant table. No upstream
    // → no gate: port-53 flows then fall to the ordinary evaluator,
    // which deny-all refuses (the selection has already flagged any
    // name-bound rule as unsatisfiable without a resolver).
    let allowlist = Arc::new(crate::dnsgate::DynamicAllowList::new(
        crate::dnsgate::server::DEFAULT_MAX_GRANTS,
    ));
    let gate_core = match ctx.upstream {
        Some(upstream) => match crate::dnsgate::server::QueryCore::new(
            crate::dnsgate::GateConfig {
                upstream,
                refusal: crate::dnsgate::Refusal::Refused,
                allowlist_export: None,
                ..Default::default()
            },
            Arc::new(policy.network.outbound.clone()),
            evaluator.nat64_prefixes().to_vec(),
            allowlist.clone(),
            ctx.audit.clone(),
            ctx.launch_id,
            ctx.policy_ctx.clone(),
        ) {
            Ok(core) => Some(Arc::new(core)),
            Err(e) => {
                let cleanup = startup_guard.start_cleanup();
                let confirmed = startup_cleanup_confirmed(cleanup).await;
                refuse!(
                    controls,
                    grants,
                    spawn_err_msg(&teardown_detail(
                        &format!("embedded DNS gate startup failed: {e}"),
                        confirmed
                    ))
                );
            }
        },
        None => None,
    };

    // 6 — start the proxy before GO. A TUN clone failure is a launch
    // failure, not a panic: kill the group exactly like every other
    // refused stage.
    let tun = startup_guard
        .child_mut()
        .tun
        .take()
        .ok_or_else(|| std::io::Error::other("init handed over no TUN"))
        .and_then(|tun| Ok((tun.try_clone()?, tun)));
    let (proxy_tun, tun) = match tun {
        Ok(tuns) => tuns,
        Err(e) => {
            let cleanup = startup_guard.start_cleanup();
            let confirmed = startup_cleanup_confirmed(cleanup).await;
            refuse!(
                controls,
                grants,
                spawn_err_msg(&teardown_detail(
                    &format!("tun clone for the proxy failed: {e}"),
                    confirmed
                ))
            );
        }
    };
    let stats = super::ProxyStats::default();
    // Test-only fault injection (`tests/linux_mechanism_e2e.rs`'s
    // supervision-loss leg): a millisecond count on the supervisor's own
    // environment ends the proxy task that long after it starts. The
    // variable is only consulted in debug builds — `#[cfg]` compiles
    // the read (and the kill-switch branch) out of release binaries
    // entirely, while the e2e, which runs the dev-profile
    // `CARGO_BIN_EXE_mcp-writ`, still reaches it. Ending the task is
    // what the wait loop watches — `wait_for_natural_exit` reports the
    // supervision loss and the workload is killed fail-closed, so this
    // hook can only ever exercise the safe direction;
    // `init_env::ALL` keeps the variable itself out of the
    // init/workload environment.
    #[cfg(debug_assertions)]
    let proxy_kill_after_ms = std::env::var(super::init_env::PROXY_KILL_AFTER_MS)
        .ok()
        .and_then(|v| v.parse::<u64>().ok());
    let proxy_task = tokio::spawn({
        let stats = stats.clone();
        let logger = ctx.audit.clone();
        let policy_ctx = ctx.policy_ctx.clone();
        let launch_id = ctx.launch_id;
        async move {
            let run = super::run_proxy(
                super::ProxyConfig {
                    tun: proxy_tun,
                    evaluator,
                    allowlist,
                    gate: gate_core,
                    logger,
                    launch_id,
                    policy_ctx,
                },
                stats,
            );
            #[cfg(debug_assertions)]
            match proxy_kill_after_ms {
                Some(ms) => {
                    tracing::warn!(
                        "MCP_WRIT_NS_PROXY_KILL_AFTER_MS={ms} — the egress proxy \
                         task will self-terminate (test fault injection)"
                    );
                    tokio::select! {
                        _ = run => {}
                        _ = tokio::time::sleep(std::time::Duration::from_millis(ms)) => {}
                    }
                }
                None => run.await,
            };
            #[cfg(not(debug_assertions))]
            run.await;
        }
    });

    startup_guard.proxy = Some(proxy_task);

    // 7 — GO: init applies the sandbox and execs. The handshake read
    // is bounded by `go()`'s socket timeout; run it on the blocking
    // pool and get `launched` back either way so the refusal path can
    // still kill the group.
    enum OwnedGo {
        Child(Box<NamespacedStartupGuard>),
        Failure(String, Box<NamespacedStartupGuard>),
        Join(String),
    }
    let (go_tx, go_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let go_res = tokio::task::spawn_blocking(move || {
            let mut guard = startup_guard;
            match guard.child_mut().go() {
                Ok(()) => Ok(guard),
                Err(e) => Err((e, guard)),
            }
        })
        .await;
        let owned = match go_res {
            Ok(Ok(guard)) => OwnedGo::Child(guard),
            Ok(Err((detail, guard))) => OwnedGo::Failure(detail, guard),
            // A panic unwinds the blocking closure. The armed guard drops
            // there and starts cleanup before the panic reaches this JoinError.
            Err(e) => OwnedGo::Join(format!("namespaced GO handshake failed: {e}")),
        };
        // A closed receiver drops the unsent armed guard and starts cleanup.
        let _ = go_tx.send(owned);
    });
    let (mut launched, lifetime_cgroup, proxy_task) = match go_rx.await {
        Ok(OwnedGo::Child(guard)) => guard.disarm(),
        Ok(OwnedGo::Failure(detail, guard)) => {
            let cleanup = guard.start_cleanup();
            let confirmed = startup_cleanup_confirmed(cleanup).await;
            refuse!(
                controls,
                grants,
                spawn_err_msg(&teardown_detail(&detail, confirmed))
            );
        }
        Ok(OwnedGo::Join(detail)) => {
            // The unwound guard already detached confirmation-based cleanup;
            // no child handle remains here, so this path cannot claim a
            // confirmed reap or unregister the launch root early.
            refuse!(
                controls,
                grants,
                spawn_err_msg(&teardown_detail(&detail, false))
            );
        }
        Err(e) => {
            // A missing owner means the transfer did not complete. Any guard
            // dropped by that owner has already started cleanup; keep the
            // original owner failure as the launch error and do not unregister
            // the launch root without reap evidence.
            refuse!(
                controls,
                grants,
                spawn_err_msg(&teardown_detail(
                    &format!("namespaced GO owner failed: {e}"),
                    false
                ))
            );
        }
    };
    let sandbox_applied = launched.sandbox_applied.get();

    // 8 — observations: the in-namespace sandbox verdict comes from
    // the handshake, the proxy/gate controls from their task starts.
    // The gate only exists when an upstream resolver was configured —
    // without one there is no task to mark started.
    let mut observations = plan::os_spawn_observations_namespaced(
        &controls,
        sandbox_applied,
        true,
        ctx.upstream.is_some(),
        None,
    );
    if let Some(o) = plan::env_observation(env_contract, env_block_applies(opts), None) {
        observations.push(o);
    }

    let stdin = launched.child.stdin.take();
    let stdout = launched.child.stdout.take();
    let (stdin, stdout) = match (stdin, stdout) {
        (Some(s), Some(o)) => (s, o),
        _ => {
            let cleanup = cleanup_namespaced_child(launched, lifetime_cgroup, Some(proxy_task));
            let confirmed = startup_cleanup_confirmed(cleanup).await;
            refuse!(
                controls,
                grants,
                spawn_err_msg(&teardown_detail(
                    "failed to capture namespaced child stdin/stdout",
                    confirmed
                ))
            );
        }
    };

    let report = WardenReport {
        plan: plan_of(controls, grants),
        observations,
    };
    // One flag shared by the runtime (wait-loop/kill) and the report
    // source — a supervision loss observed on either side lands in the
    // finalized `mechanism.namespaced` member.
    let proxy_lost = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    SpawnAttempt::ok(
        report,
        RunningChild {
            stdin: Some(Box::new(stdin)),
            stdout: Some(Box::new(stdout)),
            stdout_cutoff: None,
            pgid: child_pid as u32,
            reaped: false,
            sweep_coordinator: crate::warden::child::DescendantSweepCoordinator::new(),
            #[cfg(unix)]
            post_exit_sweep_first: None,
            #[cfg(unix)]
            post_exit_sweep_second: None,
            unotify_listener: None,
            #[cfg(target_os = "linux")]
            destinations: None,
            lifetime_cgroup,
            namespaced: Some(Box::new(NamespacedRuntime {
                proxy: proxy_task,
                tun,
                proxy_lost: proxy_lost.clone(),
                proxy_finished: false,
            })),
            namespaced_report: Some(super::super::child::NamespacedReportSource {
                stats,
                sandbox_applied,
                proxy_lost,
            }),
            // Retained past proxy teardown — the pid namespace boundary is
            // what `descendant_cleanup_state` proves emptiness through.
            namespaced_lifetime_boundary: Some(launched.lifetime),
            guest_pid_namespace: None,
            inner: RunningChildInner::Tokio(Box::new(launched.child)),
        },
    )
}

/// Why [`launch_with_lifetime_boundary`] started no workload.
pub(in crate::warden) enum LifetimeLaunchError {
    /// The host could not provide the PID namespace.
    Boundary(String),
    /// The boundary stood, but the workload did not start in it.
    Spawn(String),
}

/// Start an unsandboxed workload as PID 1 of a private PID namespace, with
/// the host's files, network and ids. The workload cannot leave the
/// namespace, and the kernel ends every process in it with PID 1, so
/// teardown is provable where an unconfined cgroup is not. Blocks for the
/// bounded handshake; there is no fallback to an unbounded launch.
pub(in crate::warden) fn launch_with_lifetime_boundary(
    program: &Path,
    argv: &[String],
    opts: &SpawnOptions,
) -> Result<(RunningChild, crate::enforcement::ProcessGrant), LifetimeLaunchError> {
    let cfg = SpawnConfig {
        argv: argv.to_vec(),
        resolved_exe: program.to_path_buf(),
        confinement: super::Confinement::LifetimeOnly,
        cwd: opts.cwd.clone(),
        env: spawn_env_pairs(opts),
        exec_uncloak_fds: opts.exec_uncloak_fds.clone(),
        exec_uncloak_fd_owners: opts.exec_uncloak_fd_owners.clone(),
        // The verified copy is mounted from the masked `/run`, which this
        // route keeps as the host's. The parent's path gate is the proof.
        entry_pin: None,
        entry_pin_owner: None,
    };
    let mut launched = spawn_namespaced_child_tokio(&cfg).map_err(LifetimeLaunchError::Boundary)?;
    if let Err(detail) = launched.go() {
        // The registered owner confirms teardown; process exit drains it.
        cleanup_namespaced_child(launched, None, None);
        return Err(LifetimeLaunchError::Spawn(detail));
    }
    let (Some(stdin), Some(stdout)) = (launched.child.stdin.take(), launched.child.stdout.take())
    else {
        cleanup_namespaced_child(launched, None, None);
        return Err(LifetimeLaunchError::Spawn(
            "failed to capture child stdin/stdout".into(),
        ));
    };
    let grant = crate::enforcement::ProcessGrant {
        subject: crate::enforcement::GrantSubject::Rule {
            kind: "process_lifetime",
            name: "workload PID namespace".into(),
        },
        origin: crate::enforcement::GrantOrigin::Runtime,
        state: crate::enforcement::ControlState::Verified,
        reason: Some(
            "the unsandboxed workload is PID 1 of a private PID namespace; the kernel \
             terminates every process in it when that process exits"
                .into(),
        ),
    };
    let child = RunningChild {
        stdin: Some(Box::new(stdin)),
        stdout: Some(Box::new(stdout)),
        stdout_cutoff: None,
        pgid: launched.pid() as u32,
        reaped: false,
        sweep_coordinator: crate::warden::child::DescendantSweepCoordinator::new(),
        post_exit_sweep_first: None,
        post_exit_sweep_second: None,
        unotify_listener: None,
        #[cfg(target_os = "linux")]
        destinations: None,
        lifetime_cgroup: None,
        namespaced: None,
        namespaced_report: None,
        namespaced_lifetime_boundary: Some(launched.lifetime),
        guest_pid_namespace: None,
        inner: RunningChildInner::Tokio(Box::new(launched.child)),
    };
    Ok((child, grant))
}

/// A caller-visible teardown may wait only briefly for confirmation. The
/// cleanup itself is an independent native thread: dropping this receipt on
/// timeout never cancels that owner. The launch root therefore stays
/// registered until the detached owner observes the reap.
struct StartupCleanupWait {
    completion: tokio::sync::watch::Receiver<bool>,
}

async fn startup_cleanup_confirmed(wait: StartupCleanupWait) -> bool {
    let mut completion = wait.completion;
    matches!(
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            completion.wait_for(|done| *done)
        )
        .await,
        Ok(Ok(_))
    )
}

fn teardown_detail(detail: &str, confirmed: bool) -> String {
    if confirmed {
        detail.to_string()
    } else {
        format!("{detail}; child teardown unconfirmed")
    }
}

struct NamespacedCleanupWork {
    launched: super::NamespacedChildTokio,
    lifetime_cgroup: Option<super::super::cgroup::LifetimeCgroup>,
    proxy: Option<tokio::task::JoinHandle<()>>,
    completion: tokio::sync::watch::Sender<bool>,
}

fn run_namespaced_cleanup(mut work: NamespacedCleanupWork) {
    let pid = work.launched.pid();
    if let Some(proxy) = &work.proxy {
        proxy.abort();
    }
    let mut inspect = || {
        work.launched.lifetime.terminate();
        if let Some(cg) = &work.lifetime_cgroup {
            cg.kill_members();
        }
        let reaped = match work.launched.child.try_wait() {
            Ok(status) => status.is_some(),
            Err(e) if e.raw_os_error() == Some(libc::ECHILD) => true,
            Err(e) => return Err(e),
        };
        if reaped {
            // Reaping the leader completes adoption; only now can both
            // pidfds and the optional cgroup prove teardown.
            work.launched.lifetime.finished().and_then(|finished| {
                if !finished {
                    return Ok(false);
                }
                match &work.lifetime_cgroup {
                    Some(cg) => cg.view().subtree_populated().map(|populated| !populated),
                    None => Ok(true),
                }
            })
        } else {
            if pid > 0 {
                // SAFETY: try_wait just observed our live leader. Never
                // signal its numeric group after ECHILD or a successful reap.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                unsafe { libc::kill(-pid, libc::SIGKILL) };
            }
            let _ = work.launched.child.start_kill();
            Ok(false)
        }
    };
    // A failed inspection proves nothing about the boundary. Keep this
    // recovery owner registered and retry, including after the short
    // caller-facing receipt times out.
    recover_startup_cleanup(pid, &mut inspect);
    super::super::child::unregister_launch_root(pid as u32);
    drop(work.lifetime_cgroup.take());
    drop(work.proxy.take());
    work.completion.send_replace(true);
}

/// Only the detached owner may retry past the caller's receipt deadline.
pub(super) fn recover_startup_cleanup(
    pid: i32,
    mut inspect: impl FnMut() -> std::io::Result<bool>,
) {
    let mut reported = false;
    while let Err(e) = confirm_startup_cleanup(std::time::Duration::from_secs(5), &mut inspect) {
        if !reported {
            tracing::error!(pid, "namespaced startup cleanup awaiting confirmation: {e}");
            reported = true;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

fn confirm_startup_cleanup(
    budget: std::time::Duration,
    mut inspect: impl FnMut() -> std::io::Result<bool>,
) -> std::io::Result<()> {
    let deadline = std::time::Instant::now() + budget;
    loop {
        match inspect() {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                ) => {}
            Err(e) => return Err(e),
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "namespaced teardown unconfirmed at inspection deadline",
            ));
        }
        std::thread::sleep(remaining.min(std::time::Duration::from_millis(100)));
    }
}

/// Move a half-started namespaced child to an independent cleanup owner. A
/// native thread owns the blocking try-wait/cgroup sweep, so Tokio runtime
/// cancellation or shutdown cannot invalidate the cgroup before its sweep.
fn cleanup_namespaced_child(
    launched: super::NamespacedChildTokio,
    lifetime_cgroup: Option<super::super::cgroup::LifetimeCgroup>,
    proxy: Option<tokio::task::JoinHandle<()>>,
) -> StartupCleanupWait {
    let (completion_tx, completion_rx) = tokio::sync::watch::channel(false);
    register_startup_cleanup(completion_rx.clone(), StartupOwner::Cleanup);
    let worker = launched.cleanup_worker.clone();
    let work = NamespacedCleanupWork {
        launched,
        lifetime_cgroup,
        proxy,
        completion: completion_tx.clone(),
    };
    worker.submit(move || run_namespaced_cleanup(work));
    StartupCleanupWait {
        completion: completion_rx,
    }
}

#[cfg(test)]
pub(super) fn startup_cleanup_receipt(
    child: super::NamespacedChildTokio,
    group: super::super::cgroup::LifetimeCgroup,
) -> tokio::sync::watch::Receiver<bool> {
    cleanup_namespaced_child(child, Some(group), None).completion
}

/// Report pending cleanup to the caller after its budget. The registered
/// owner still holds the original unreaped child while fd pressure persists.
pub(super) fn registered_startup_cleanup(
    worker: StartupCleanupWorker,
    work: impl FnOnce() + Send + 'static,
    budget: std::time::Duration,
) -> std::io::Result<()> {
    let registration = StartupHandoff::register(StartupOwner::Cleanup);
    let (done, receipt) = std::sync::mpsc::channel();
    worker.submit(move || {
        work();
        registration.account();
        drop(registration);
        let _ = done.send(());
    });
    receipt.recv_timeout(budget).map_err(|e| match e {
        std::sync::mpsc::RecvTimeoutError::Timeout => std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "cleanup pending; owner retains the helper and boundary",
        ),
        std::sync::mpsc::RecvTimeoutError::Disconnected => {
            std::io::Error::other("startup cleanup owner ended without confirmation")
        }
    })
}

/// One available owner for this launch, reserved before the first helper.
/// On a successful handoff the unused sender drops and the thread exits.
/// After failure, no thread creation is needed to start the receipt timer.
#[derive(Clone)]
pub(super) struct StartupCleanupWorker(std::sync::mpsc::Sender<Box<dyn FnOnce() + Send>>);

impl StartupCleanupWorker {
    pub(super) fn reserve() -> Result<Self, String> {
        let (send, receive) = std::sync::mpsc::channel::<Box<dyn FnOnce() + Send>>();
        std::thread::Builder::new()
            .name("mcp-writ-ns-cleanup".into())
            .spawn(move || {
                if let Ok(work) = receive.recv() {
                    work();
                }
            })
            .map_err(|e| format!("cannot reserve namespaced startup cleanup: {e}"))?;
        Ok(Self(send))
    }

    fn submit(self, work: impl FnOnce() + Send + 'static) {
        self.0
            .send(Box::new(work))
            .expect("reserved cleanup worker");
    }
}

fn spawn_err(e: &std::io::Error) -> WardenError {
    WardenError::ProcessSpawn(std::io::Error::new(e.kind(), e.to_string()))
}

fn spawn_err_msg(detail: &str) -> WardenError {
    WardenError::ProcessSpawn(std::io::Error::other(detail.to_string()))
}

fn eval_err(detail: &str) -> WardenError {
    WardenError::sandbox_setup(crate::error::SandboxStage::Prepare, detail.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::{LinuxMechanismRequest, LinuxNativeMechanism};

    fn namespaced_selection() -> LinuxSelection {
        LinuxSelection {
            requested: LinuxMechanismRequest::Namespaced,
            selected: Some(LinuxNativeMechanism::Namespaced),
            reason: "test selection".to_string(),
            missing: Vec::new(),
            violations: Vec::new(),
            probe: None,
            probe_err: None,
            dns_upstream: None,
        }
    }

    fn ctx() -> EgressLaunchCtx {
        EgressLaunchCtx {
            launch_id: uuid::Uuid::new_v4(),
            upstream: None,
            audit: crate::audit_log::AuditLogger::to_tracing(),
            policy_ctx: None,
        }
    }

    /// The smallest policy the spawn's own rule builds accept —
    /// `require_execve_allowance` fails a bare `Policy::default()`
    /// before the masked screen is ever reached.
    fn spawnable_policy() -> Policy {
        let mut p = Policy::default();
        p.sandbox.allow_degraded = true;
        p
    }

    /// PR-05 — the point-of-use rescreen inside the spawn entry point
    /// itself: a workload whose payload arg sits under `/run` (the root
    /// init always masks) refuses before init ever spawns, even though
    /// the selection record presented here carries no mask evidence —
    /// the window between selection and spawn is not trusted.
    #[tokio::test]
    async fn spawn_refuses_a_payload_masked_since_selection() {
        let policy = spawnable_policy();
        let selection = namespaced_selection();
        let opts = SpawnOptions::default();
        let ctx = ctx();
        // `/run` exists on every Linux host and is always covered —
        // as a payload arg it can never resolve inside the namespace.
        let argv = vec!["true".to_string(), "/run".to_string()];
        let attempt = spawn_namespaced_attempt(
            &policy,
            &selection,
            Path::new("/bin/true"),
            &argv,
            &opts,
            false,
            &ctx,
            None,
        )
        .await;
        let err = match attempt.outcome {
            Err(err) => err,
            Ok(_) => panic!("a masked payload refuses the namespaced launch"),
        };
        assert!(
            err.to_string().contains("masked tree"),
            "the refusal names the masked-tree cause: {err}"
        );
        assert!(
            err.to_string().contains("/run"),
            "the refusal names the covered root: {err}"
        );
    }

    /// The same wiring does not flag an unmasked workload — control
    /// for the refusal above: the launch proceeds past the screen
    /// toward the real init spawn. An unprivileged environment fails
    /// that spawn with its own error, which must not be the
    /// masked-tree refusal.
    #[tokio::test]
    async fn spawn_screen_passes_an_unmasked_workload() {
        let policy = spawnable_policy();
        let selection = namespaced_selection();
        let opts = SpawnOptions::default();
        let ctx = ctx();
        let argv = vec!["true".to_string(), "/bin".to_string()];
        let attempt = spawn_namespaced_attempt(
            &policy,
            &selection,
            Path::new("/bin/true"),
            &argv,
            &opts,
            false,
            &ctx,
            None,
        )
        .await;
        if let Err(err) = attempt.outcome {
            assert!(
                !err.to_string().contains("masked tree"),
                "an unmasked workload never hits the masked-tree refusal: {err}"
            );
        }
    }

    /// An exe exec'ing through its fd pin is not evidence — the
    /// `/proc/self/fd/N` spelling resolves inside the namespace
    /// whatever the host path looked like. With the pin's fds on
    /// `exec_uncloak_fds` the fd-spelled exe stays off the screen.
    #[tokio::test]
    async fn spawn_screen_skips_the_fd_spelled_exe() {
        let policy = spawnable_policy();
        let selection = namespaced_selection();
        let opts = SpawnOptions {
            exec_uncloak_fds: vec![42],
            ..SpawnOptions::default()
        };
        let ctx = ctx();
        // The exe rides `/proc/self/fd/42`; the payload arg `/bin` is
        // unmasked — nothing on the screen may flag.
        let argv = vec!["true".to_string(), "/bin".to_string()];
        let attempt = spawn_namespaced_attempt(
            &policy,
            &selection,
            Path::new("/proc/self/fd/42"),
            &argv,
            &opts,
            false,
            &ctx,
            None,
        )
        .await;
        if let Err(err) = attempt.outcome {
            assert!(
                !err.to_string().contains("masked tree"),
                "the fd-spelled exe is not a masked-tree candidate: {err}"
            );
        }
    }
}

#[cfg(test)]
mod startup_tests {
    use super::*;

    #[test]
    fn cleanup_inspection_retries_transient_errors_and_reports_terminal_errors() {
        let mut results = [
            Err(std::io::Error::from(std::io::ErrorKind::Interrupted)),
            Ok(false),
            Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)),
            Err(std::io::Error::from(std::io::ErrorKind::InvalidData)),
        ]
        .into_iter();
        let budget = std::time::Duration::from_secs(3);
        let failure = confirm_startup_cleanup(budget, || results.next().unwrap()).unwrap_err();
        assert_eq!(failure.kind(), std::io::ErrorKind::InvalidData);
        assert!(confirm_startup_cleanup(budget, || Ok(true)).is_ok());
        assert_eq!(
            confirm_startup_cleanup(std::time::Duration::ZERO, || Ok(false))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::TimedOut
        );
    }

    #[tokio::test]
    async fn drain_waits_across_a_cancelled_spawn_handoff() {
        if crate::testutil::run_in_isolated_test_process(
            "warden::namespaced::launch::startup_tests::drain_waits_across_a_cancelled_spawn_handoff",
        ) {
            return;
        }
        let caller = StartupHandoff::register(StartupOwner::Launch);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(10);
        assert!(
            drain_startup_cleanups_until(deadline)
                .await
                .unwrap_err()
                .contains("deadline")
        );
        let worker = Arc::clone(&caller);
        drop(caller);
        let mut drain = Box::pin(drain_startup_cleanups());
        let grace = std::time::Duration::from_millis(20);
        assert!(tokio::time::timeout(grace, &mut drain).await.is_err());
        let mut exit = Box::pin(wait_for_startup_owners_with_budget(grace));
        assert!(tokio::time::timeout(grace * 2, &mut exit).await.is_err());
        let (finished, completion) = tokio::sync::watch::channel(false);
        register_startup_cleanup(completion, StartupOwner::Cleanup);
        worker.account();
        drop(worker);
        assert!(tokio::time::timeout(grace, &mut drain).await.is_err());
        assert!(exit.await.unwrap_err().contains("teardown unconfirmed"));
        finished.send_replace(true);
        tokio::time::timeout(std::time::Duration::from_secs(3), drain)
            .await
            .expect("cleanup drain completed")
            .unwrap();
        wait_for_startup_owners_with_budget(grace).await.unwrap();

        // A refusal with failed pre-READY cleanup leaves its handoff
        // unaccounted, including when the requesting future was cancelled.
        let handoff = StartupHandoff::register(StartupOwner::Launch);
        let completion = handoff.completion.subscribe();
        drop(handoff);
        let (active, receiver) = tokio::sync::watch::channel(false);
        register_startup_cleanup(receiver, StartupOwner::Cleanup);
        let mut drain = Box::pin(drain_startup_cleanups());
        assert!(tokio::time::timeout(grace, &mut drain).await.is_err());
        let deadline = tokio::time::Instant::now() + grace;
        assert!(
            drain_startup_cleanups_until(deadline)
                .await
                .unwrap_err()
                .contains("ended without confirming")
        );
        active.send_replace(true);
        assert!(
            drain
                .await
                .unwrap_err()
                .contains("ended without confirming")
        );
        for _ in 0..2 {
            assert!(drain_startup_cleanups().await.is_err());
        }
        STARTUP_CLEANUPS
            .lock()
            .unwrap()
            .retain(|entry| !entry.completion.same_channel(&completion));

        // A second owner can fail while the drain is waiting on the first.
        let (active, first) = tokio::sync::watch::channel(false);
        let (closing, second) = tokio::sync::watch::channel(false);
        register_startup_cleanup(first, StartupOwner::Cleanup);
        register_startup_cleanup(second, StartupOwner::Cleanup);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(100);
        let mut drain = Box::pin(drain_startup_cleanups_until(deadline));
        assert!(tokio::time::timeout(grace, &mut drain).await.is_err());
        drop(closing);
        assert!(
            drain
                .await
                .unwrap_err()
                .contains("ended without confirming")
        );
        active.send_replace(true);
    }
}

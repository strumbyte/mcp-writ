use crate::audit_log::{AuditLogger, PolicyAuditContext};
use crate::enforcement::{LaunchOutcome, LaunchReport};
use crate::error::AuditorError;
use crate::policy::Policy;
use crate::verifier::fail_on::FailOn;
use crate::verifier::hash;
use crate::warden::RunningChild;

mod cleanup;
mod error;
mod observations;
mod prepared;
mod session;
mod spawn;
mod verify;
mod workers;

#[doc(hidden)]
pub use cleanup::{wait_for_deferred_cleanups, wait_for_retained_pins};
pub use error::{LaunchError, LaunchErrorKind};

use cleanup::{finish_or_defer, register_cleanup};
use prepared::PreparedLaunch;

/// The binary a launch's records are emitted by. Selects both the
/// `guard.*` audit stamp and the stderr wording
/// [`LaunchError::describe`] renders, so the wording can never silently
/// follow a renamed component string.
#[derive(Clone, Copy, Debug)]
pub enum Emitter {
    /// The host `mcp-writ` CLI.
    Host,
    /// The in-guest `mcp-secure-runner`.
    Guest,
}

impl Emitter {
    /// The component name stamped onto `guard.*` lifecycle records.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Host => "mcp-writ",
            Self::Guest => "mcp-secure-runner",
        }
    }
}

/// Per-binary inputs to [`launch`].
///
/// Callers resolve policy loading, `bind_to_server`, `FailOn`, and audit-log
/// requirements before calling. `skip_sandbox` is also computed by the caller:
/// this function never reads `MCP_WRIT_SKIP_SANDBOX` itself (the container
/// runner strips that variable before launch, and reading it here would break
/// image ENV handling and tests).
pub struct LaunchConfig {
    /// Command argv as the caller spelled it; `argv[0]` is resolved and
    /// verified here. The child keeps its spelling as `argv[0]` — except
    /// under a pinned Unix `#!` expansion, which heads argv with the
    /// interpreter instead — while the resolved path is exec'd as the
    /// process image. That expansion's script argument holds the
    /// caller's spelling only while the script stays unpinned; a
    /// payload-bound entrypoint is re-spelled to its resolved real
    /// path. Must be non-empty.
    pub argv: Vec<String>,
    pub policy: Policy,
    pub fail_on: FailOn,
    /// Forwarded to `Auditor::with_dry_run` (`mcp-secure-runner` passes false).
    pub dry_run: bool,
    /// Caller-computed sandbox skip (`mcp-writ run --dry-run` or
    /// `MCP_WRIT_SKIP_SANDBOX`; `mcp-secure-runner` always passes false).
    pub skip_sandbox: bool,
    /// Reason interpolated into `sandboxing disabled ({reason})`. Expected to
    /// be set when `skip_sandbox` is true.
    pub skip_reason: Option<&'static str>,
    /// First half of the post-spawn `tracing::info!` — the message names
    /// the executable and argument count only; the full argv is emitted
    /// at debug level solely under explicit `MCP_WRIT_LOG_ARGV` consent.
    pub spawned_log_label: &'static str,
    /// Identity of the enforced (bound) policy — the bound server name (or
    /// `default` for a server-less policy), the declared policy version,
    /// and the hash of its effective `to_kdl` form. Stamped on the launch
    /// report and on the correlated `server.connected`/`server.error`
    /// audit events.
    pub policy_context: Option<PolicyAuditContext>,
    /// Launch correlation ID override. `None` mints a fresh v7 UUID; the
    /// in-guest runner passes the host-supplied `MCP_WRIT_LAUNCH_ID` so
    /// guest audit events correlate with the host's launch report.
    pub launch_id: Option<uuid::Uuid>,
    /// Guest-side directory the workload's TMPDIR/TMP/TEMP are pointed
    /// at — set by the in-guest runner from its contract env. `None`
    /// keeps the inherited variables untouched (the native `run` path).
    pub workload_tmpdir: Option<std::path::PathBuf>,
    /// `--windows-mechanism` — the native Windows sandbox mechanism the
    /// Warden dispatches on (`None` = the platform default,
    /// AppContainer). Recorded on the launch target so the report names
    /// the mechanism actually selected.
    pub windows_mechanism: Option<crate::execution::WindowsNativeMechanism>,
    /// `--linux-mechanism` — the Linux egress-mechanism request
    /// (`auto`/`namespaced`/`native`). `None` keeps the legacy dispatch —
    /// no egress selection runs and the mechanism member stays absent —
    /// for callers the host-side selector does not govern (the in-guest
    /// runner). The legacy route is still gated pre-spawn on what it
    /// cannot honor at all: a UDP-covered allow under deny-all is dead
    /// policy there and refuses the launch
    /// (`warden::select::dead_udp_allows_without_selection`). The host
    /// `run`/`plan` CLI always passes a request, defaulting to
    /// `Some(Auto)`. Only consulted on Linux native launches.
    pub linux_mechanism: Option<crate::execution::LinuxMechanismRequest>,
    /// `--dns-upstream` — the resolver the namespaced route's embedded
    /// DNS gate forwards to. `None` falls back to the first IPv4
    /// `nameserver` in `/etc/resolv.conf`; the selection records what
    /// was resolved.
    pub dns_upstream: Option<std::net::SocketAddr>,
    /// Emitting binary for `guard.*` lifecycle records — also selects
    /// the stderr wording [`LaunchError::describe`] renders.
    pub component: Emitter,
    /// `--max-frame-bytes` — the JSON-RPC frame cap both relay
    /// directions enforce (`framing::DEFAULT_MAX_FRAME_BYTES` when the
    /// caller did not override). The in-guest runner resolves it from
    /// `MCP_WRIT_MAX_FRAME_BYTES`.
    pub max_frame_bytes: usize,
}

/// A spawned MCP server child plus its running Auditor relay task.
pub struct Launched {
    pub child: RunningChild,
    pub auditor_handle: tokio::task::JoinHandle<Result<(), AuditorError>>,
    /// What this launch intended to enforce and what applying it observably
    /// did (`enforcement` module). Nothing emits it by default — a future
    /// `--report`/diagnostics surface decides where it goes; it never rides
    /// on MCP stdout.
    pub report: LaunchReport,
    /// Audit identity the session-teardown events are stamped with —
    /// passed to `wait_for_shutdown`.
    pub session_audit: crate::runtime::lifecycle::SessionAuditContext,
    /// Post-spawn resources the session owns for its whole lifetime —
    /// see [`SessionKeeps`].
    pub keeps: SessionKeeps,
    /// Listening since right before the spawn. Unregistered for a guest
    /// launch, whose runner forwards signals instead.
    pub stop_signals: crate::stop_signal::StopSignals,
    /// The Auditor's session call tally — read back at session end
    /// to compute the report's correction candidates.
    pub call_tally: crate::auditor::proxy_state::SharedCallTally,
    /// Tool names the bound policy declares (`allowed`), in policy
    /// order — the population the candidates' unused set is drawn from.
    pub declared_tools: Vec<String>,
}

/// Post-spawn resources a session holds but never reads: dropping them
/// releases their guarantee. A verified guest PID 1 also holds the spawn
/// pin so cancellation during a launch retains it through namespace teardown.
#[derive(Default)]
pub struct SessionKeeps {
    #[cfg(target_os = "linux")]
    require_lifetime_boundary: bool,
    /// The verified workload objects (executable + any payload-bound
    /// entrypoint script), held open for the session. On Windows the
    /// `FILE_SHARE_READ`-only share mode is load-bearing for the whole
    /// lifetime: a pinned entrypoint launches by its real path — the
    /// interpreter opens it *after* CreateProcess — so the held pin is
    /// what keeps that path naming the verified object; dropping it at
    /// spawn-return reopens the replace window. On Unix the held
    /// handles remain the identity anchors `verify_spawn_path` checked.
    _spawn_pin: Option<std::sync::Arc<hash::SpawnPin>>,
    /// Non-Linux Unix: the exec plan's exe spelling is the staged
    /// copy's path — it must resolve at the child's `execve`, which
    /// runs after `spawn()` returns on the fork+pre_exec path, so the
    /// plan rides the session like `_spawn_pin`. Linux needs nothing:
    /// its inherited descriptor names the snapshot, not a path.
    #[cfg(all(unix, not(target_os = "linux")))]
    _exec_staging: Option<std::sync::Arc<crate::verifier::hash::FdExecPlan>>,
    /// The processes beside the control worker's.
    workers: Option<std::sync::Arc<workers::LateWorkers>>,
}

impl SessionKeeps {
    /// End every process beside the control worker's, and complete their
    /// part of `report`. `settle` gives them a moment to end by themselves.
    pub(crate) async fn stop_workers(
        &self,
        settle: bool,
        report: Option<&mut LaunchReport>,
    ) -> Result<(), String> {
        let Some(workers) = &self.workers else {
            return Ok(());
        };
        let stopped = workers.stop(settle).await;
        if let Some(report) = report {
            report.workers.truncate(1);
            report.workers.extend(workers.reports());
        }
        stopped
    }

    /// Whether any held object makes post-exec path stability load-bearing.
    /// If no pin/staging object exists, descendant termination is a
    /// best-effort cleanliness property rather than a requirement for safely
    /// releasing session resources.
    fn requires_confirmed_descendants(&self) -> bool {
        #[cfg(all(unix, not(target_os = "linux")))]
        if self._exec_staging.is_some() {
            return true;
        }
        self._spawn_pin.is_some()
    }
}

#[cfg(any(target_os = "linux", windows))]
pub(super) async fn drain_unconfirmed_child(
    child: RunningChild,
    keeps: SessionKeeps,
) -> Result<(), String> {
    cleanup::defer_child_cleanup(register_cleanup(), Box::new(child), Box::new(keeps));
    wait_for_deferred_cleanups().await
}

impl Launched {
    /// Kill the running child, abort the Auditor relay, and close the
    /// audit bracket under `outcome` — the shared post-launch abort for
    /// a caller-side failure (e.g. an unwritable `--report`) that must
    /// not leave the workload running behind a `failed` result. The
    /// child is reaped before the relay is aborted and the bracket is
    /// closed, so nothing is waited on twice and nothing is left
    /// running. Returns once the teardown has run; the caller exits
    /// nonzero.
    pub async fn abort(self, audit_logger: &AuditLogger, outcome: LaunchOutcome) {
        // Cancellation of the caller must not strand the child, pins, relay,
        // or audit bracket after reaping has begun. Move the whole teardown
        // into an independent owner before its first await; awaiting that
        // owner is only a convenience for the uncancelled caller.
        let audit_logger = audit_logger.clone();
        let cleanup_registration = register_cleanup();
        let teardown = tokio::spawn(async move {
            let stopped = self.keeps.stop_workers(false, None).await;
            let (reaped, released) =
                finish_or_defer(Box::new(self.child), Box::new(self.keeps)).await;
            let released = stopped.and(released);
            self.auditor_handle.abort();
            // Await the aborted task — `abort()` only schedules the stop,
            // and the audit bracket below must not close while the relay
            // could still emit session events into it. An already-finished
            // task resolves immediately with its own result.
            let _ = self.auditor_handle.await;
            let audit = crate::runtime::lifecycle::teardown(
                &audit_logger,
                &self.session_audit,
                if reaped { "killed" } else { "kill_unconfirmed" },
                &outcome,
            )
            .await;
            cleanup_registration.complete(reaped, released.and(audit.map_err(|e| e.to_string())));
        });
        let _ = teardown.await;
    }
}

/// Shared sequence — each stage a `PreparedLaunch` method, in order:
/// `new` (Warden, mechanism selection, spawn options) →
/// `refuse_split` → `refuse_unenforceable_linux` (Linux only: refused
/// selection or dead legacy policy) → `resolve_command` → `verify_and_bind` (verify →
/// bind → reverify, minting the spawn pin) → `exec_spelling` (the
/// fd/staged exec plan and the spawn's exe/argv) → `refuse_workers`
/// (Windows and macOS) → `spawn` (env
/// contract, the pin's last path re-check, the Warden dispatch) →
/// `into_session` (stdio acquisition, the Auditor relay, the running
/// report, the session bracket).
///
/// A non-expanded launch keeps the caller's `argv[0]`; a pinned Unix `#!`
/// launch expands to the interpreter launch the kernel would perform, so
/// the child's `argv[0]` is the interpreter and the caller's spelling
/// moves to the script argument — preserved there only while the script
/// stays unpinned; a payload-bound entrypoint is re-spelled to its
/// resolved real path instead.
///
/// What the spawn execs splits three ways: a pinned executable image
/// runs the pinned object itself — an inherited `/proc/self/fd`
/// descriptor on Linux, an owner-only staged copy on other Unixes, the
/// real path under the share-mode pin held for the session on Windows;
/// an unpinned executable launches through its resolved path; and a
/// payload-bound entrypoint script launches through its real path so
/// the interpreter can resolve sibling/relative imports (and Node's
/// `node_modules` ancestor walk), protected on Unix by the root-controlled
/// entrypoint gate; the namespaced route's verified copy mount is defense
/// in depth only because host-side renames move the dentry a bind mount
/// follows.
///
/// Ordering is fixed: verify → bind → reverify reruns the binding
/// immediately before spawn, narrowing but not closing the
/// hash-to-exec window. The verify stage mints one held pin per
/// launch-identity target; bind and reverify re-prove those pins by
/// object identity and stamp — re-hashing only when an object provably
/// changed — so the fixed pipeline's content guarantee is the digest
/// computed through the held handle rather than repeated pathname
/// reads. `code_identity` in the report records which check points
/// each pin passed.
/// Signal waiting and shutdown are NOT part of this function.
///
/// A [`LaunchReport`] is assembled for every outcome of [`launch`]: it is
/// returned inside [`Launched`] with `result = running` (the caller
/// finalizes it at session end) and inside every [`LaunchError`] with
/// `result = failed`, so a refused or failed launch stays
/// describable in the same schema. The plan comes from the same
/// normalized rule data the spawn used, the observations from the
/// spawn's own outcome, and `launch_id` correlates them with the audit
/// events emitted here — including a `server.error` event on every
/// failure path, so a failed launch is auditable under the same id.
// The error path runs once per process — the struct stays whole rather
// than boxed.
#[allow(clippy::result_large_err)]
pub async fn launch(
    config: LaunchConfig,
    audit_logger: &AuditLogger,
) -> Result<Launched, LaunchError> {
    let component = config.component;
    let mut launch = PreparedLaunch::new(config, audit_logger);
    launch.refuse_split()?;
    #[cfg(target_os = "linux")]
    launch.refuse_unenforceable_linux()?;
    let (argv, resolved_exe) = launch.resolve_command()?;
    launch.warn_of_limits(&resolved_exe);
    let code_identity = launch.verify_and_bind(&argv, &resolved_exe)?;
    let exec = launch.exec_spelling(&argv, &resolved_exe, &code_identity)?;
    #[cfg(any(windows, target_os = "macos"))]
    launch.refuse_workers(&argv, &exec, &code_identity)?;
    let stop_signals = match component {
        Emitter::Host => crate::stop_signal::StopSignals::register(),
        Emitter::Guest => Default::default(),
    };
    let spawned = launch
        .spawn(&argv, &resolved_exe, &exec, &code_identity)
        .await?;
    launch.into_session(&resolved_exe, exec, spawned, code_identity, stop_signals)
}

#[cfg(test)]
mod tests;

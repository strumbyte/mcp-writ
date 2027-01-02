//! The final pre-spawn gates and the Warden dispatch.

use std::path::Path;

use crate::enforcement::CodeIdentity;
use crate::warden::WardenReport;

use super::error::{LaunchError, LaunchErrorKind};
use super::observations::{identity_observation, identity_observation_failed};
use super::prepared::{ExecSpelling, PreparedLaunch, Spawned};

// Launch errors are constructed once on a failing path; keeping the typed
// report inline avoids obscuring ownership for an allocation-sensitive hot path.
#[allow(clippy::result_large_err)]
impl<'a> PreparedLaunch<'a> {
    /// The last pre-spawn gates and the spawn itself: the namespaced
    /// session context (Linux), the env allowlist contract — one
    /// snapshot shared by the stderr warnings, the `server.connected`
    /// details, and the spawn's `launch.env` observation — the pin's
    /// final path-identity re-check ordered immediately against the
    /// spawn, then the Warden dispatch. Returns the running child plus
    /// the plan/observations the spawn produced.
    pub(super) async fn spawn(
        &mut self,
        argv: &[String],
        resolved_exe: &Path,
        exec: &ExecSpelling,
        code_identity: &CodeIdentity,
    ) -> Result<Spawned, LaunchError> {
        // The allowlist diagnosis for this launch — `Some` only when the
        // environment restriction consults a list — is a names-only
        // snapshot of this process's parent environment, re-read through
        // the same allowlist pass the restricted env block will be built
        // from. A missing name is recorded, never a launch refusal: it
        // lands on the `launch.env` observation, the `server.connected`
        // details, and one stderr warning per gap class (emitted by
        // warn_env_allowlist_gaps, which returns the same snapshot).
        let env_contract = crate::warden::warn_env_allowlist_gaps(&self.spawn_opts);
        // Bind that snapshot onto the warden so the `launch.env`
        // observation the spawn produces describes it verbatim — every
        // reported diagnostic then reflects the one environment read the
        // warnings and audit details already carry, never a second
        // parent-env sample that could diverge from them. The binding
        // keys on the restriction `spawn_opts` carries: a spawn whose
        // options diverged would re-read rather than misreport.
        self.warden
            .set_env_contract(&self.spawn_opts, env_contract.clone());
        for worker in &mut self.workers {
            worker
                .warden
                .set_env_contract(&self.spawn_opts, env_contract.clone());
        }
        // The last identity check before the spawn — run after the exec
        // plan/argv are built *and* after the env contract is bound, so
        // nothing remains between it and the dispatch: a retarget while
        // the warnings and contract above were computed is still caught
        // here. For a payload-bound entrypoint (which the child
        // interpreter opens by real path) this same-object + stamp
        // re-check *is* the exec-time guarantee; for the exe it pins the
        // *decision* — a retargeted path still fails the launch — while
        // the snapshot exec (or, on Windows, the share-mode pin) binds
        // the *object*.
        if let Some(pin) = &self.spawn_pin
            && let Err(source) = pin.verify_spawn_path(resolved_exe)
        {
            let detail = format!("supply chain verification failed at spawn: {source}");
            let report = self.fail.fail(
                self.launch_plan(Some(resolved_exe)),
                vec![identity_observation_failed(&detail)],
                code_identity.clone(),
                detail,
            );
            return Err(self
                .fail
                .err(LaunchErrorKind::ReverifyBeforeSpawn { source }, report));
        }
        #[cfg(target_os = "linux")]
        {
            self.warden.pinned_launch = self.spawn_pin.is_some();
            if self.warden.guest_entrypoint {
                self.warden.guest_spawn_pin = self.spawn_pin.clone();
            }
            for worker in &mut self.workers {
                worker.warden.pinned_launch = self.spawn_pin.is_some();
                worker.warden.guest_spawn_pin = self.warden.guest_spawn_pin.clone();
            }
        }
        let audit = self.fail.audit_logger;
        let audit = match self.fail.workers.first() {
            Some(worker) => audit.for_worker(&worker.name),
            None => audit.clone(),
        };
        let attempt = super::workers::spawn(
            &self.warden,
            exec,
            &self.spawn_opts,
            self.sandbox_skip_reason,
            self.fail.dry_run,
            &audit,
            &self.fail.session(),
        )
        .await;
        let WardenReport {
            mut plan,
            mut observations,
        } = attempt.report;
        crate::warden::add_tools(&mut plan, &self.policy);
        let child = match attempt.outcome {
            Ok(child) => child,
            Err(source) => {
                // Hash verification ran before the spawn attempt — record it
                // even though the launch fails here. It is a Build-phase
                // observation, so it precedes the spawn-phase ones.
                if self.has_hashes {
                    observations.insert(0, identity_observation(code_identity));
                }
                // The responsible component (Warden) and stage are inside
                // `source`; the failure helper records a `server.error`
                // audit event under the same launch_id so the JSONL log
                // carries the same fact the report does.
                let report = self.fail.fail(
                    plan,
                    observations,
                    code_identity.clone(),
                    format!("server spawn failed: {source}"),
                );
                return Err(self.fail.err(
                    LaunchErrorKind::Spawn {
                        argv: argv.to_vec(),
                        source,
                    },
                    report,
                ));
            }
        };
        // Workload argv can carry credentials (tokens, passwords, inline
        // eval strings) — INFO logs the executable identity and argument
        // count only. The complete argv stays behind explicit unsafe
        // debug consent (`MCP_WRIT_LOG_ARGV=1`) so a default deployment
        // never writes it to a log stream.
        let exe_name = argv.first().map(String::as_str).unwrap_or("(empty)");
        tracing::info!(
            "{}: {exe_name} ({} args)",
            self.spawned_log_label,
            argv.len()
        );
        if std::env::var_os("MCP_WRIT_LOG_ARGV").is_some_and(|v| v == "1") {
            tracing::debug!("{} argv: {argv:?}", self.spawned_log_label);
        }
        Ok(Spawned {
            child,
            plan,
            observations,
            env_contract,
        })
    }
}

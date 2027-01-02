//! The processes of a session beside the control worker's.
//!
//! The Auditor asks for one when its first tool is called, see
//! [`crate::auditor::split`]. Each has a thread of its own that starts it,
//! holds it, and does not leave before the process and everything it
//! started are gone.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::io::AsyncWrite;
use tokio::sync::{oneshot, watch};

use crate::audit_log::{AuditLogger, EmbeddedJson};
use crate::auditor::split::{ANSWER_BUDGET, Pending, SplitPlan, StartedWorker, WorkerLauncher};
use crate::auditor::workers::WorkerId;
use crate::enforcement::{
    EnforcementSummary, SandboxBackend, WorkerEnforcement, WorkerReport, WorkerStatus,
};
use crate::runtime::lifecycle::{self, SessionAuditContext};
use crate::verifier::hash::SpawnPin;
use crate::warden::{NaturalExit, RunningChild, SpawnAttempt, SpawnOptions, Warden, WardenReport};

use super::SessionKeeps;
use super::observations::weakened_os_tokens;
use super::prepared::ExecSpelling;

pub(super) type Input = Box<dyn AsyncWrite + Unpin + Send>;

/// How long a process may take to end by itself once its input is closed.
const SETTLE: Duration = Duration::from_millis(250);

/// A worker that is ready to be started.
pub(super) struct PreparedWorker {
    pub(super) name: String,
    pub(super) tools: Vec<String>,
    pub(super) warden: Warden,
}

/// What every process of a session is started from.
pub(super) struct Program {
    /// Verified at launch, and held since.
    pub(super) exec: Arc<ExecSpelling>,
    pub(super) resolved: PathBuf,
    pub(super) pin: Option<Arc<SpawnPin>>,
    pub(super) options: SpawnOptions,
    pub(super) skip_sandbox: Option<&'static str>,
    pub(super) dry_run: bool,
    #[cfg(target_os = "linux")]
    pub(super) require_lifetime_boundary: bool,
}

/// Starts one process of the session under `warden`.
pub(super) async fn spawn(
    warden: &Warden,
    exec: &ExecSpelling,
    options: &SpawnOptions,
    skip_sandbox: Option<&'static str>,
    dry_run: bool,
    audit: &AuditLogger,
    session: &SessionAuditContext,
) -> SpawnAttempt {
    if let Some(reason) = skip_sandbox {
        return warden.spawn_unsandboxed_async_exe_with_report(
            &exec.exe, &exec.argv, options, reason, dry_run,
        );
    }
    // Only a process with a proxy or a supervisor has a use for the context.
    #[cfg(target_os = "linux")]
    let (proxied, upstream) = (
        warden.linux_selected_mechanism()
            == Some(crate::execution::LinuxNativeMechanism::Namespaced)
            || warden.destinations.is_some(),
        warden.linux_selection().and_then(|s| s.dns_upstream),
    );
    #[cfg(not(target_os = "linux"))]
    let (proxied, upstream) = (warden.uses_connect_proxy(), None);
    let egress = proxied.then(|| crate::warden::EgressLaunchCtx {
        launch_id: session.launch_id,
        upstream,
        audit: audit.clone(),
        policy_ctx: session.policy.clone(),
    });
    warden
        .spawn_child_async_exe_with_report_ctx(&exec.exe, &exec.argv, options, dry_run, egress)
        .await
}

enum Order {
    /// The session is over: the process may end by itself first.
    Settle,
    Kill,
}

/// How a process ended.
struct Exit {
    code: Option<i32>,
    detail: Option<String>,
    /// Something it started may still be running.
    unconfirmed: bool,
}

struct Slot {
    report: WorkerReport,
    /// Until it is started.
    warden: Option<Warden>,
    order: Option<oneshot::Sender<Order>>,
    /// Closed when the thread leaves.
    done: Option<watch::Receiver<()>>,
    /// The Auditor lets it have calls.
    accepted: bool,
    exit: Option<Exit>,
}

struct Slots {
    /// The session is ending: nothing is started anymore.
    closed: bool,
    slots: Vec<Slot>,
}

pub(crate) struct LateWorkers {
    program: Program,
    audit: AuditLogger,
    session: SessionAuditContext,
    runtime: tokio::runtime::Handle,
    slots: Mutex<Slots>,
}

impl LateWorkers {
    pub(super) fn new(
        workers: Vec<PreparedWorker>,
        program: Program,
        audit: AuditLogger,
        session: SessionAuditContext,
    ) -> Arc<Self> {
        let slots = workers
            .into_iter()
            .map(|worker| Slot {
                report: WorkerReport::new(worker.name, worker.tools),
                warden: Some(worker.warden),
                order: None,
                done: None,
                accepted: false,
                exit: None,
            })
            .collect();
        Arc::new(Self {
            program,
            audit,
            session,
            runtime: tokio::runtime::Handle::current(),
            slots: Mutex::new(Slots {
                closed: false,
                slots,
            }),
        })
    }

    /// What the Auditor needs to know about them.
    pub(super) fn plan(self: &Arc<Self>) -> SplitPlan<Input> {
        let slots = self.lock();
        let routes = slots
            .slots
            .iter()
            .enumerate()
            .flat_map(|(at, slot)| {
                let id = WorkerId::at(at + 1);
                slot.report.tools.iter().map(move |t| (t.clone(), id))
            })
            .collect();
        SplitPlan {
            routes,
            workers: slots.slots.len() + 1,
            launcher: Arc::new(Launcher(self.clone())),
            answer_budget: ANSWER_BUDGET,
        }
    }

    pub(super) fn reports(&self) -> Vec<WorkerReport> {
        self.lock().slots.iter().map(|s| s.report.clone()).collect()
    }

    fn lock(&self) -> MutexGuard<'_, Slots> {
        self.slots.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Runs `with` on the worker, which is never the control worker.
    fn slot<T>(&self, worker: WorkerId, with: impl FnOnce(&mut Slot) -> T) -> T {
        with(&mut self.lock().slots[worker.index() - 1])
    }

    fn start(self: Arc<Self>, worker: WorkerId) -> Pending<Result<StartedWorker<Input>, String>> {
        let (order, orders) = oneshot::channel();
        let (done, finished) = watch::channel(());
        let warden = {
            let mut slots = self.lock();
            let closed = slots.closed;
            let slot = &mut slots.slots[worker.index() - 1];
            match slot.warden.take() {
                Some(warden) if !closed => {
                    slot.order = Some(order);
                    slot.done = Some(finished);
                    warden
                }
                _ => return Box::pin(async { Err("the session is ending".to_string()) }),
            }
        };
        let (reply, started) = oneshot::channel();
        let runtime = self.runtime.clone();
        let own = self.clone();
        // Not a thread of the runtime: the process may be tied to the one
        // that started it, and starting it may take long.
        let thread = std::thread::Builder::new()
            .name(format!("worker-{worker}"))
            .spawn(move || {
                let _done = done;
                let exit = runtime.block_on(own.hold(worker, warden, reply, orders));
                own.slot(worker, |slot| slot.exit = Some(exit));
                own.record_end(worker);
            });
        if let Err(e) = thread {
            self.slot(worker, |slot| slot.done = None);
            return Box::pin(async move { Err(format!("no thread for the process: {e}")) });
        }
        Box::pin(async move {
            started
                .await
                .unwrap_or_else(|_| Err("starting the process failed".to_string()))
        })
    }

    /// The life of one process.
    async fn hold(
        &self,
        worker: WorkerId,
        warden: Warden,
        reply: oneshot::Sender<Result<StartedWorker<Input>, String>>,
        orders: oneshot::Receiver<Order>,
    ) -> Exit {
        let program = &self.program;
        let refused = |reason: String| Exit {
            code: None,
            detail: Some(reason),
            unconfirmed: false,
        };
        if let Some(pin) = &program.pin
            && let Err(e) = pin.verify_spawn_path(&program.resolved)
        {
            let reason = format!("supply chain verification failed: {e}");
            let _ = reply.send(Err(reason.clone()));
            return refused(reason);
        }
        // What the launch saw may have changed since.
        if let Some(bindings) = &warden.policy().grant_bindings {
            bindings.scans.forget();
        }
        let SpawnAttempt {
            report: WardenReport { plan, observations },
            outcome,
        } = spawn(
            &warden,
            &program.exec,
            &program.options,
            program.skip_sandbox,
            program.dry_run,
            &self.slot(worker, |slot| self.audit.for_worker(&slot.report.name)),
            &self.session,
        )
        .await;
        let enforcement = WorkerEnforcement {
            backend: match program.skip_sandbox {
                Some(_) => SandboxBackend::None,
                None => warden.sandbox_backend(),
            },
            plan,
            observations,
        };
        self.slot(worker, |slot| slot.report.enforcement = Some(enforcement));
        let mut child = match outcome {
            Ok(child) => child,
            Err(e) => {
                let _ = reply.send(Err(e.to_string()));
                return refused(e.to_string());
            }
        };
        let (end, ended) = oneshot::channel::<()>();
        let taken = child.take_io();
        let heard = match taken {
            Some((input, output)) => reply
                .send(Ok(StartedWorker {
                    input,
                    output,
                    ended,
                }))
                .is_ok(),
            None => {
                let _ = reply.send(Err("the process has no input or output".to_string()));
                false
            }
        };
        let natural = if heard {
            tokio::select! {
                exit = child.wait_for_natural_exit() => Some(exit),
                order = orders => match order {
                    Ok(Order::Settle) => {
                        tokio::time::timeout(SETTLE, child.wait_for_natural_exit()).await.ok()
                    }
                    Ok(Order::Kill) | Err(_) => None,
                },
            }
        } else {
            None
        };
        // Its numbers move until the proxy is stopped, and stopping it is not
        // a loss of the proxy.
        #[cfg(unix)]
        child.refresh_proxy_state();
        child.quiesce_proxy().await;
        self.slot(worker, |slot| {
            if let Some(enforcement) = &mut slot.report.enforcement {
                child.record_proxy(&mut enforcement.plan);
            }
        });
        let (code, mut detail) = match natural {
            Some(NaturalExit::Exited(Ok(status))) => (
                Some(crate::runtime::wait::observed_exit_code(&status)),
                None,
            ),
            Some(NaturalExit::Exited(Err(e))) => (None, Some(format!("wait failed: {e}"))),
            #[cfg(unix)]
            Some(NaturalExit::SupervisionLost(reason)) => (None, Some(reason.to_string())),
            None => (None, Some("stopped with the session".to_string())),
        };
        // The Auditor learns of the end now, not after the cleanup.
        drop(end);
        let (confirmed, released) = self.release(child).await;
        if let Err(e) = released {
            detail = Some(match detail {
                Some(detail) => format!("{detail}; cleanup failed: {e}"),
                None => format!("cleanup failed: {e}"),
            });
        }
        Exit {
            code,
            detail,
            unconfirmed: !confirmed,
        }
    }

    async fn release(&self, child: RunningChild) -> (bool, Result<(), String>) {
        let keeps = SessionKeeps {
            #[cfg(target_os = "linux")]
            require_lifetime_boundary: self.program.require_lifetime_boundary,
            _spawn_pin: self.program.pin.clone(),
            ..Default::default()
        };
        super::finish_or_defer(Box::new(child), Box::new(keeps)).await
    }

    /// Writes `worker.stopped` once an accepted worker is gone.
    fn record_end(&self, worker: WorkerId) {
        self.slot(worker, |slot| {
            let Some(exit) = &slot.exit else { return };
            if slot.accepted && slot.report.status == WorkerStatus::Running {
                slot.report.status = WorkerStatus::Exited;
                slot.report.exit_code = exit.code;
                slot.report.detail = exit.detail.clone();
                lifecycle::worker_stopped(&self.audit, &self.session, &slot.report);
            }
        });
    }

    fn summary(&self, report: &WorkerReport) -> Option<EmbeddedJson> {
        let e = report.enforcement.as_ref()?;
        let dry_run = self.program.dry_run;
        Some(EnforcementSummary::build(&e.plan, &e.observations, e.backend, dry_run).to_json())
    }

    fn accept(&self, worker: WorkerId) {
        self.slot(worker, |slot| {
            // The session may have ended it while the Auditor was deciding.
            if slot.report.status != WorkerStatus::NotStarted {
                return;
            }
            slot.accepted = true;
            slot.report.status = WorkerStatus::Running;
            let mut details = String::new();
            if self.program.skip_sandbox.is_some() {
                details.push_str(" sandbox=skipped");
            }
            if let Some(enforcement) = &slot.report.enforcement {
                details.push_str(&weakened_os_tokens(&enforcement.observations));
            }
            let summary = self.summary(&slot.report);
            lifecycle::worker_started(&self.audit, &self.session, &slot.report, &details, summary);
        });
        // It may have ended in the meantime.
        self.record_end(worker);
    }

    fn fail(&self, worker: WorkerId, reason: &str) {
        self.slot(worker, |slot| {
            if slot.report.status != WorkerStatus::NotStarted {
                return;
            }
            slot.report.status = WorkerStatus::Failed;
            slot.report.detail = Some(reason.to_string());
            slot.report.exit_code = slot.exit.as_ref().and_then(|exit| exit.code);
            let summary = self.summary(&slot.report);
            lifecycle::worker_error(&self.audit, &self.session, &slot.report, summary);
        });
    }

    /// Ends the process. The result resolves when its thread is done with it.
    fn end(&self, worker: WorkerId, order: Order) -> Pending<()> {
        let (sender, done) = self.slot(worker, |slot| (slot.order.take(), slot.done.clone()));
        if let Some(sender) = sender {
            let _ = sender.send(order);
        }
        Box::pin(async move {
            if let Some(mut done) = done {
                // An error is what is waited for: the thread let go of it.
                let _ = done.changed().await;
            }
        })
    }

    /// Ends every worker of the session, at once. `settle` lets a process
    /// end by itself, for a session that ended in order. The error names
    /// the workers of which something may still be running.
    pub(crate) async fn stop(&self, settle: bool) -> Result<(), String> {
        let count = {
            let mut slots = self.lock();
            slots.closed = true;
            slots.slots.len()
        };
        // Every order goes out before the first wait.
        let waits: Vec<_> = (1..=count)
            .map(WorkerId::at)
            .map(|worker| {
                let order = if settle { Order::Settle } else { Order::Kill };
                (worker, self.end(worker, order))
            })
            .collect();
        let mut unconfirmed = Vec::new();
        for (worker, wait) in waits {
            wait.await;
            self.slot(worker, |slot| {
                if slot.done.is_some() && slot.exit.is_none() {
                    slot.exit = Some(Exit {
                        code: None,
                        detail: Some("the thread of the process ended unexpectedly".to_string()),
                        unconfirmed: true,
                    });
                }
            });
            self.record_end(worker);
            let was_starting = self.slot(worker, |slot| slot.done.is_some() && !slot.accepted);
            if was_starting {
                self.fail(worker, "the session ended before the worker was ready");
            }
            self.slot(worker, |slot| {
                if slot.exit.as_ref().is_some_and(|exit| exit.unconfirmed) {
                    unconfirmed.push(slot.report.name.clone());
                }
            });
        }
        if unconfirmed.is_empty() {
            return Ok(());
        }
        Err(format!(
            "the end of these workers is unconfirmed: {}",
            unconfirmed.join(", ")
        ))
    }
}

struct Launcher(Arc<LateWorkers>);

impl WorkerLauncher<Input> for Launcher {
    fn start(&self, worker: WorkerId) -> Pending<Result<StartedWorker<Input>, String>> {
        self.0.clone().start(worker)
    }

    fn accepted(&self, worker: WorkerId) {
        self.0.accept(worker);
    }

    fn rejected(&self, worker: WorkerId, reason: &str) -> Pending<()> {
        let workers = self.0.clone();
        let reason = reason.to_string();
        Box::pin(async move {
            workers.end(worker, Order::Kill).await;
            workers.fail(worker, &reason);
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_worker_that_was_given_up_is_not_let_in_later() {
        let program = Program {
            exec: Arc::new(ExecSpelling {
                exe: PathBuf::from("server"),
                argv: Vec::new(),
                #[cfg(unix)]
                fd_exec: None,
            }),
            resolved: PathBuf::from("server"),
            pin: None,
            options: SpawnOptions::default(),
            skip_sandbox: None,
            dry_run: false,
            #[cfg(target_os = "linux")]
            require_lifetime_boundary: false,
        };
        let worker = PreparedWorker {
            name: "b".to_string(),
            tools: Vec::new(),
            warden: Warden::new(crate::policy::Policy::default()),
        };
        let session = SessionAuditContext::pre_policy(uuid::Uuid::now_v7(), "test");
        let workers = LateWorkers::new(vec![worker], program, AuditLogger::to_tracing(), session);
        workers.fail(WorkerId::SECOND, "the session ended");
        workers.accept(WorkerId::SECOND);
        assert_eq!(workers.reports()[0].status, WorkerStatus::Failed);
        assert!(!workers.slot(WorkerId::SECOND, |slot| slot.accepted));
    }
}

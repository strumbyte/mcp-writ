use std::path::{Path, PathBuf};

use tokio::task::JoinHandle;

use crate::audit_log::AuditLogger;
use crate::enforcement::{LaunchOutcome, LaunchReport};
use crate::error::AuditorError;
use crate::runtime::lifecycle::{self, SessionAuditContext};
use crate::warden::{ExitObserved, RunningChild};

/// How [`wait_for_shutdown`] reacts to termination signals.
pub enum ShutdownPolicy {
    /// Host `mcp-writ run`: ctrl_c, SIGTERM or SIGHUP kills the child
    /// immediately, exit 130/143/129. No grace period: MCP clients follow SIGTERM with
    /// SIGKILL, and a guard killed mid-grace leaves the workload running.
    Host(StopSignals),
    /// Container PID1 on Unix: forward SIGTERM/SIGINT to the child, allow a
    /// fixed grace period, then SIGKILL. Exit 143/130 or the child's own code.
    #[cfg(unix)]
    Pid1Unix,
    /// Container PID1 on non-Unix: ctrl_c kills the child, exit 130.
    Pid1NonUnix,
}

/// An explicitly requested (`--report <path>`) launch report destination.
///
/// `report` starts as the launch-time [`LaunchReport`] (`result = running`)
/// and is finalized with the observed outcome on every exit path — a
/// session's final result is recorded in the same schema as its plan.
pub struct ReportTarget {
    pub report: LaunchReport,
    pub path: PathBuf,
    /// `path` is the cross-uid guest→host report channel: on VM backends
    /// (Kata/virtiofs, Hyper-V, Apple) the guest uid maps to a different
    /// host uid, so the usual 0600 publish mode would leave the file
    /// unreadable to the host consumer it exists for. When set, the
    /// finished file is relaxed to 0644.
    pub cross_uid_channel: bool,
    /// Per-launch key for the in-guest report channel. Host-native
    /// reports are unsigned operator artifacts and leave this `None`;
    /// a guest report rewrite must re-sign the finalized object or the
    /// host-side transport check would read it as a replacement.
    pub guest_report_key: Option<crate::guest_report::GuestReportKey>,
    /// Live guest audit sink copied into the report channel after the
    /// audit lifecycle closes and before the final report is published.
    /// Host-native reports leave this `None`.
    pub audit_snapshot_source: Option<PathBuf>,
    /// The Auditor's session call tally, when the launch had one —
    /// `finalize_report` computes the report's correction candidates
    /// from it together with `declared_tools`.
    pub call_tally: Option<crate::auditor::proxy_state::SharedCallTally>,
    /// Tool names the bound policy declares (`allowed`), in policy order.
    pub declared_tools: Vec<String>,
}

impl ReportTarget {
    /// Set `result` to `outcome`, write the JSON to `path` (replacing any
    /// existing file — each launch overwrites its report), and print a
    /// one-line human summary on stderr. The JSON never goes to stdout.
    ///
    /// Returns the process exit code to use: `code` when the write
    /// succeeded, `1` when it failed — an explicitly requested report that
    /// could not be saved must never exit successfully.
    // The closure is an `and_then` on unix (it can fail from
    // `set_permissions`) and a constant `Ok` elsewhere — the lint only
    // sees the local cfg.
    #[cfg_attr(not(unix), allow(clippy::bind_instead_of_map))]
    pub fn finish(mut self, outcome: LaunchOutcome, code: i32) -> i32 {
        let status = outcome.status;
        self.report.result = Some(outcome);
        if let Some(source) = &self.audit_snapshot_source {
            let report_dir = self
                .path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            if let Err(e) = crate::guest_report::publish_guest_audit_snapshot(source, report_dir) {
                eprintln!(
                    "Error: failed to publish guest audit snapshot from '{}': {e}",
                    source.display()
                );
            }
        }
        let unsigned = self.report.to_json();
        let json = match self.guest_report_key {
            Some(key) => crate::guest_report::sign_guest_report_json(&unsigned, &key)
                .map_err(std::io::Error::other),
            None => Ok(unsigned),
        };
        let written = json
            .and_then(|json| crate::fspriv::write_file_atomic(&self.path, json.as_bytes()))
            .and_then(|()| {
                if self.cross_uid_channel {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o644))
                    }
                    #[cfg(not(unix))]
                    {
                        Ok(())
                    }
                } else {
                    Ok(())
                }
            });
        match written {
            Ok(()) => {
                eprintln!(
                    "launch report ({status}) written to {}",
                    self.path.display()
                );
                code
            }
            Err(e) => {
                eprintln!(
                    "Error: failed to write launch report to '{}': {e}",
                    self.path.display()
                );
                1
            }
        }
    }
}

/// Apply `outcome` to `target` and return the exit code to exit with.
///
/// PR-16 — a namespaced launch's session facts (`sandbox_applied`,
/// the proxy's final counters, a supervision loss) are stamped onto
/// the plan's `mechanism.namespaced` member here, at the last point
/// the counters can still move. The stats/`proxy_lost` handles are
/// `Arc`-shared, so a `kill`ed or dropped child still reports the
/// proxy's final values.
fn finalize_report(
    mut target: Option<ReportTarget>,
    outcome: LaunchOutcome,
    code: i32,
    child: &mut RunningChild,
) -> i32 {
    #[cfg(target_os = "linux")]
    if let (Some(t), Some(src)) = (target.as_mut(), child.namespaced_report_source())
        && let Some(mech) = t.report.plan.mechanism.as_mut()
    {
        let sess = mech.namespaced.get_or_insert_with(Default::default);
        sess.sandbox_applied = src.sandbox_applied;
        sess.proxy_lost = src.proxy_lost.load(std::sync::atomic::Ordering::Relaxed);
        sess.stats = Some(src.stats.snapshot());
    }
    let _ = child;
    if let Some(t) = target.as_mut()
        && let Some(tally) = t.call_tally.clone()
    {
        let snapshot = tally.lock().unwrap();
        // A truncated called-tool tally cannot distinguish "never
        // called" from "dropped by the cap" — unused_tools is omitted
        // rather than presenting a dropped tool as definitely unused.
        let unused_tools: Vec<String> = if snapshot.called_tools_truncated {
            Vec::new()
        } else {
            t.declared_tools
                .iter()
                .filter(|name| !snapshot.called_tools.contains(*name))
                .cloned()
                .collect()
        };
        let mut basis = format!(
            "computed from this session's tools/call traffic ({} mode); unused_tools were declared for the bound server but never called during the session",
            if t.report.dry_run {
                "dry-run"
            } else {
                "enforced"
            }
        );
        if snapshot.called_tools_truncated {
            basis.push_str(
                "; the called-tool tally hit its retention cap, so unused_tools is \
                 omitted — a called name dropped by the cap cannot be told apart \
                 from one never called",
            );
        }
        if snapshot.denied_truncated {
            basis.push_str(
                "; denied_targets hit the session tally's retention cap and is truncated",
            );
        }
        t.report.correction_candidates = Some(crate::enforcement::CorrectionCandidates {
            unused_tools,
            denied_targets: snapshot
                .denied
                .iter()
                .map(|(tool, reason)| crate::enforcement::DeniedTarget {
                    tool: tool.clone(),
                    reason: reason.clone(),
                })
                .collect(),
            basis,
        });
    }
    match target {
        Some(t) => t.finish(outcome, code),
        None => code,
    }
}

/// Grace period for PID1 signal forwarding before SIGKILL (fixed at 5s).
#[cfg(unix)]
const SIGNAL_GRACE_PERIOD: std::time::Duration = std::time::Duration::from_secs(5);

/// Settle window after the auditor relay finishes first: the relay's EOF
/// is usually *caused by* the child exiting (its stdout closed), so the
/// child's own exit is typically observable within a few scheduler ticks.
/// Without this window a natural nonzero exit races the relay completion
/// and gets recorded as the auditor's `0` — the PID1 race observed on the
/// non-Unix runner path (Windows guests), where no init/reaper ordering
/// guarantees the exit is seen first. Bounded short: when the child is
/// genuinely still running (host-side stdin EOF with the server up), the
/// kill must not stall shutdown.
const AUDITOR_SETTLE_WINDOW: std::time::Duration = std::time::Duration::from_millis(250);

/// Poll `child` for an already-observable natural exit within
/// [`AUDITOR_SETTLE_WINDOW`]. `Some(status)` means the workload's own exit
/// was observed — report that code, not the relay's. `None` means the
/// child is still running (or the poll failed) and the caller kills it
/// as before.
async fn settled_exit_status(child: &mut RunningChild) -> Option<std::process::ExitStatus> {
    let deadline = std::time::Instant::now() + AUDITOR_SETTLE_WINDOW;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {}
            Err(_) => return None,
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        #[cfg(unix)]
        if let Some(sweep) = child.polled_exit_sweep() {
            tokio::time::timeout_at(deadline.into(), sweep).await.ok()?;
            continue;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// Resolve the auditor-first arm once the settle window has closed.
/// `settled` is the child's exit observed within the window — adopted
/// as the launch's code only when the relay itself finished cleanly: an
/// auditor error must not be laundered into success by a child's timely
/// `0`, so a failed relay keeps its own `1` and reports `failed`.
/// A still-running child is killed and the relay's code reported, as
/// before the settle window existed.
async fn settle_outcome(
    child: &mut RunningChild,
    relay_code: i32,
    settled: Option<std::process::ExitStatus>,
) -> (i32, LaunchOutcome) {
    let settled = match settled {
        None if child.leader_has_exited().unwrap_or(false) => {
            // The deadline may have elapsed during the sweep of an already
            // exited leader. Reap it without discarding its original status.
            let natural_exit = child.wait_for_natural_exit().await;
            #[cfg(not(target_os = "linux"))]
            let crate::warden::NaturalExit::Exited(status) = natural_exit;
            #[cfg(target_os = "linux")]
            let status = match natural_exit {
                crate::warden::NaturalExit::Exited(status) => status,
                crate::warden::NaturalExit::SupervisionLost(reason) => {
                    Err(std::io::Error::other(reason))
                }
            };
            match status {
                Ok(status) => Some(status),
                Err(e) => {
                    return (
                        1,
                        LaunchOutcome {
                            status: "failed",
                            detail: Some(format!("cleanup of exited workload unconfirmed: {e}")),
                            exit_code: Some(1),
                        },
                    );
                }
            }
        }
        status => status,
    };
    if let Some(status) = settled {
        let child_code = observed_exit_code(&status);
        if relay_code == 0 {
            return (
                child_code,
                LaunchOutcome {
                    status: "exited",
                    detail: Some(format!(
                        "workload exited with code {child_code} (auditor relay closed at exit)"
                    )),
                    exit_code: Some(child_code),
                },
            );
        }
        return (
            relay_code,
            LaunchOutcome {
                status: "failed",
                detail: Some(format!(
                    "auditor relay failed (workload exited with code {child_code})"
                )),
                exit_code: Some(relay_code),
            },
        );
    }
    let _ = child.kill().await;
    let _ = child.wait().await;
    (
        relay_code,
        LaunchOutcome {
            status: if relay_code == 0 { "exited" } else { "failed" },
            detail: Some("auditor relay finished first".to_string()),
            exit_code: Some(relay_code),
        },
    )
}

async fn settle_relay_exit(child: &mut RunningChild, relay_code: i32) -> (i32, LaunchOutcome) {
    #[cfg(target_os = "linux")]
    if namespaced_proxy_lost(child) {
        return supervision_lost_settlement();
    }
    let settled = settled_exit_status(child).await;
    let settled_result = settle_outcome(child, relay_code, settled).await;
    #[cfg(target_os = "linux")]
    if namespaced_proxy_lost(child) {
        return supervision_lost_settlement();
    }
    settled_result
}

#[cfg(target_os = "linux")]
fn supervision_lost_settlement() -> (i32, LaunchOutcome) {
    (
        1,
        LaunchOutcome {
            status: "failed",
            detail: Some(NAMESPACED_PROXY_LOST.to_string()),
            exit_code: Some(1),
        },
    )
}

/// Resolve when the audit writer fails durably — the wake comes from
/// `failure_watch` rather than polling, so an idle wait loop observes
/// a dead sink the moment it happens. `is_failed()` re-gates on
/// `fail_closed`: a best-effort logger's fault wakes the watch but is
/// not a session fatal, and the loop resumes waiting.
async fn audit_failure_wakes(logger: &AuditLogger, rx: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        if logger.is_failed() {
            return;
        }
        if rx.changed().await.is_err() {
            // The sender lives inside the same `Arc` the logger holds,
            // so a closed watch is unreachable — park forever rather
            // than spin if it ever does happen.
            std::future::pending::<()>().await;
        }
    }
}

/// Fold the teardown's audit-shutdown result into the exit decision:
/// a session whose closing records could not durably flush must not
/// exit successfully. A success (`exited`) downgrades to `failed`/`1`;
/// an already-failed or interrupted outcome keeps its status and code
/// (both nonzero already) but records the audit fault in `detail`.
fn fold_audit_shutdown(
    outcome: LaunchOutcome,
    code: i32,
    audit: Result<(), AuditorError>,
) -> (i32, LaunchOutcome) {
    match audit {
        Ok(()) => (code, outcome),
        Err(e) => {
            tracing::error!("audit shutdown failed (fail-closed): {e}");
            let detail = match outcome.detail {
                Some(d) => format!("{d}; audit shutdown failed: {e}"),
                None => format!("audit shutdown failed: {e}"),
            };
            if outcome.status == "exited" {
                (
                    1,
                    LaunchOutcome {
                        status: "failed",
                        detail: Some(detail),
                        exit_code: Some(1),
                    },
                )
            } else {
                (
                    code,
                    LaunchOutcome {
                        status: outcome.status,
                        detail: Some(detail),
                        exit_code: outcome.exit_code,
                    },
                )
            }
        }
    }
}

struct ShutdownSession {
    audit: SessionAuditContext,
    keeps: crate::runtime::launch::SessionKeeps,
}

/// Send stderr to `/dev/null` once nobody can read it any more, as after a
/// terminal hangup. `eprintln!` panics on a stream it cannot write to, and
/// the session still has its audit bracket and report to finish.
#[cfg(unix)]
fn discard_dead_stderr() {
    use std::os::fd::AsRawFd;
    let mut stderr = libc::pollfd {
        fd: libc::STDERR_FILENO,
        events: 0,
        revents: 0,
    };
    // SAFETY: one live `pollfd`, and a zero timeout.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let ready = unsafe { libc::poll(&mut stderr, 1, 0) };
    if ready == 1
        && stderr.revents & (libc::POLLERR | libc::POLLHUP) != 0
        && let Ok(null) = std::fs::OpenOptions::new().write(true).open("/dev/null")
    {
        // SAFETY: `null` is open for the call; fd 2 is this process's stderr.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::dup2(null.as_raw_fd(), libc::STDERR_FILENO) };
    }
}

/// Finalize the session while its child and resource owners are still live.
async fn finish_session(
    mut child: RunningChild,
    audit_logger: &AuditLogger,
    session: ShutdownSession,
    reason: &'static str,
    report: Option<ReportTarget>,
    outcome: LaunchOutcome,
    code: i32,
) -> i32 {
    #[cfg(unix)]
    discard_dead_stderr();
    #[cfg(target_os = "linux")]
    let cleanup = child
        .finish_linux_descendants()
        .await
        .map_err(|e| format!("descendant cleanup failed: {e}"));
    #[cfg(windows)]
    let cleanup = child
        .finish_windows_sandbox()
        .await
        .map_err(|e| format!("Windows sandbox cleanup failed: {e}"));
    #[cfg(any(target_os = "linux", windows))]
    let retry_cleanup = cleanup.is_err()
        && child.descendant_cleanup_state()
            != crate::warden::DescendantCleanupState::ConfirmedEmpty;
    #[cfg(any(target_os = "linux", windows))]
    let (outcome, code) = match cleanup {
        Ok(()) => (outcome, code),
        Err(error) => {
            let detail = match outcome.detail {
                Some(detail) => format!("{detail}; {error}"),
                None if outcome.status == "exited" => {
                    format!("workload exited with code {code}; {error}")
                }
                None => error,
            };
            eprintln!("{detail}");
            (
                LaunchOutcome {
                    status: "failed",
                    detail: Some(detail),
                    exit_code: Some(1),
                },
                1,
            )
        }
    };
    let audit = lifecycle::teardown(audit_logger, &session.audit, reason, &outcome).await;
    let (code, outcome) = fold_audit_shutdown(outcome, code, audit);
    let code = finalize_report(report, outcome, code, &mut child);
    #[cfg(any(target_os = "linux", windows))]
    if retry_cleanup {
        // Publish the failure with its pins held. The independent owner
        // retains them if the backend still cannot confirm termination.
        if let Err(e) = crate::runtime::launch::drain_unconfirmed_child(child, session.keeps).await
        {
            eprintln!("child cleanup failed: {e}");
        }
        return code;
    }
    drop(child);
    drop(session.keeps);
    code
}

/// Fail-closed audit loss during a live session: kill the workload and
/// exit nonzero. A session that cannot record its traffic must not
/// keep running unrecorded.
async fn audit_failed_exit(
    mut child: RunningChild,
    relay: &mut JoinHandle<Result<(), AuditorError>>,
    audit_logger: AuditLogger,
    session: ShutdownSession,
    report: Option<ReportTarget>,
) -> i32 {
    eprintln!("Error: audit sink failed while the session was live (fail-closed): workload killed");
    let _ = child.kill().await;
    let _ = child.wait().await;
    let outcome = LaunchOutcome {
        status: "failed",
        detail: Some("audit writer failed during live session".to_string()),
        exit_code: Some(1),
    };
    abort_relay(relay).await;
    finish_session(
        child,
        &audit_logger,
        session,
        "audit_failed",
        report,
        outcome,
        1,
    )
    .await
}

/// PR-16 — a namespaced launch's egress proxy ending while the
/// workload still runs is a supervision loss: kill the workload
/// (fail-closed), record the session outcome, exit nonzero. There is
/// no degraded mode to continue under — the TUN is the workload's
/// only egress and its evaluator is gone.
#[cfg(target_os = "linux")]
const NAMESPACED_PROXY_LOST: &str = "egress proxy task ended while the workload was still \
                                     running (fail-closed)";

#[cfg(target_os = "linux")]
fn namespaced_proxy_lost(child: &mut RunningChild) -> bool {
    child
        .namespaced_report_source()
        .is_some_and(|source| source.proxy_lost.load(std::sync::atomic::Ordering::Relaxed))
}

#[cfg(target_os = "linux")]
async fn supervision_lost_exit(
    mut child: RunningChild,
    relay: &mut JoinHandle<Result<(), AuditorError>>,
    audit_logger: AuditLogger,
    session: ShutdownSession,
    report: Option<ReportTarget>,
    reason: &'static str,
) -> i32 {
    eprintln!("Error: {reason} — workload killed");
    let _ = child.kill().await;
    let outcome = LaunchOutcome {
        status: "failed",
        detail: Some(reason.to_string()),
        exit_code: Some(1),
    };
    abort_relay(relay).await;
    finish_session(
        child,
        &audit_logger,
        session,
        "supervision_lost",
        report,
        outcome,
        1,
    )
    .await
}

/// SIGUSR1 → reopen the file audit sink, so an external rotator
/// (`postrotate kill -USR1 <guard pid>`) can swap the file underneath
/// the guard without a stop/start. This is a per-binary opt-in invoked
/// ahead of [`wait_for_shutdown`] by the durable-session callers —
/// `run` (host) and `mcp-secure-runner` (PID1) — never inside the
/// shared wait loop itself, so a command that does not ask for
/// rotation (the PoC commands) keeps SIGUSR1's default disposition:
/// terminate. The detached task drains the signal stream for the
/// session's life: each receipt asks the writer to flush+fsync,
/// re-resolve the path through the sink's trust-boundary open, and
/// swap handles. The writer then emits `audit.reopened`
/// in-band — the new file's first record on success, an
/// `outcome=failure` record on the surviving handle on error — before
/// acknowledging the reopen, so the marker is durable when `reopen()`
/// resolves and cannot be overtaken by queued records or shed by a
/// saturated channel (a fail-closed session still aborts via the
/// `failure_watch` arm on a reopen failure, as with any sink fault).
/// SIGHUP stays a termination signal — exit `129` —
/// precisely because rotation must not look like a hangup.
#[cfg(unix)]
pub fn spawn_audit_reopen_listener(audit_logger: &AuditLogger, session: &SessionAuditContext) {
    use tokio::signal::unix::{SignalKind, signal};
    // A session without a file sink has nothing to reopen — leave
    // USR1 at its default disposition (terminate) instead of binding a
    // listener that would swallow the signal into a `reopen()` no-op.
    if !audit_logger.has_file_sink() {
        return;
    }
    let Ok(mut sigusr1) = signal(SignalKind::user_defined1()) else {
        // A failed registration leaves USR1 at its default disposition
        // (terminate) — the session still runs exactly as it did
        // before the reopen path existed.
        return;
    };
    let logger = audit_logger.clone();
    let ctx = session.clone();
    tokio::spawn(async move {
        while sigusr1.recv().await.is_some() {
            let marker_ctx = ctx.clone();
            let marker_logger = logger.clone();
            // The writer emits the marker in-band before replying, so
            // the only path left here is a request that never reached a
            // live writer — the sink itself is already latched dead.
            if let Err(e) = logger
                .reopen(Box::new(move |err| {
                    lifecycle::audit_reopened_event(
                        &marker_ctx,
                        marker_logger.session_id(),
                        err.as_deref(),
                    )
                }))
                .await
            {
                tracing::error!("Audit reopen request failed: {e}");
            }
        }
    });
}

/// A signal that ends the host / non-Unix-PID1 session.
struct StopSignal {
    name: &'static str,
    /// `reason=` of the `server.disconnected` record.
    reason: &'static str,
    code: i32,
}

const INTERRUPT: StopSignal = StopSignal {
    name: "SIGINT",
    reason: "sigint",
    code: 130,
};

#[cfg(unix)]
const TERMINATE: StopSignal = StopSignal {
    name: "SIGTERM",
    reason: "sigterm",
    code: 143,
};

#[cfg(unix)]
const HANGUP: StopSignal = StopSignal {
    name: "SIGHUP",
    reason: "sighup",
    code: 129,
};

/// Whether SIGHUP is ignored, as `nohup` leaves it for the guard it starts.
#[cfg(unix)]
fn hangup_ignored() -> bool {
    // SAFETY: `sigaction` is a POD struct for which all-zero is valid; a
    // null new action only reads the current one into it.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let mut current: libc::sigaction = std::mem::zeroed();
        libc::sigaction(libc::SIGHUP, std::ptr::null(), &mut current) == 0
            && current.sa_sigaction == libc::SIG_IGN
    }
}

/// The signals the host / non-Unix-PID1 loop ends on. [`launch`] registers
/// them right before it spawns the server, so one that arrives while the
/// session is still being set up is held for the wait loop instead of
/// ending the guard over a running server.
///
/// A Unix signal that is not registered keeps its default disposition.
///
/// [`launch`]: crate::runtime::launch::launch
#[derive(Default)]
pub struct StopSignals {
    #[cfg(unix)]
    sigint: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    sigterm: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    sighup: Option<tokio::signal::unix::Signal>,
}

impl StopSignals {
    #[cfg(unix)]
    pub(crate) fn register() -> Self {
        use tokio::signal::unix::{SignalKind, signal};
        let listen = |kind| {
            signal(kind)
                .inspect_err(|e| tracing::warn!("cannot listen for {kind:?}: {e}"))
                .ok()
        };
        Self {
            sigint: listen(SignalKind::interrupt()),
            sigterm: listen(SignalKind::terminate()),
            sighup: (!hangup_ignored())
                .then(|| listen(SignalKind::hangup()))
                .flatten(),
        }
    }

    #[cfg(not(unix))]
    pub(crate) fn register() -> Self {
        Self {}
    }

    #[cfg(unix)]
    async fn recv(&mut self) -> &'static StopSignal {
        async fn next(signal: &mut Option<tokio::signal::unix::Signal>) {
            match signal {
                Some(signal) => {
                    signal.recv().await;
                }
                None => std::future::pending().await,
            }
        }
        tokio::select! {
            _ = next(&mut self.sigint) => &INTERRUPT,
            _ = next(&mut self.sigterm) => &TERMINATE,
            _ = next(&mut self.sighup) => &HANGUP,
        }
    }

    #[cfg(not(unix))]
    async fn recv(&mut self) -> &'static StopSignal {
        let _ = tokio::signal::ctrl_c().await;
        &INTERRUPT
    }
}

/// Shared signal shutdown for the host / non-Unix-PID1 loop — used both
/// when the signal wins the main `select!` and when it arrives inside
/// the auditor-first settle window (the relay's win must not swallow
/// the signal).
async fn interrupt_exit(
    signal: &StopSignal,
    mut child: RunningChild,
    relay: &mut JoinHandle<Result<(), AuditorError>>,
    audit_logger: AuditLogger,
    labels: &WaitLabels,
    session: ShutdownSession,
    report: Option<ReportTarget>,
) -> i32 {
    if labels.interrupt {
        tracing::info!("Received {}, terminating MCP server", signal.name);
    }
    let _ = child.kill().await;
    let outcome = LaunchOutcome {
        status: "interrupted",
        detail: Some(signal.name.to_string()),
        exit_code: Some(signal.code),
    };
    abort_relay(relay).await;
    finish_session(
        child,
        &audit_logger,
        session,
        signal.reason,
        report,
        outcome,
        signal.code,
    )
    .await
}

/// Per-binary stderr/tracing wording for the shared wait loop.
struct WaitLabels {
    /// Emit `tracing::info!("Auditor relay finished")` on clean auditor exit.
    auditor_finished: bool,
    /// Emit `tracing::info!("{label} with code {code}")` on natural child exit.
    child_exited: Option<&'static str>,
    /// `eprintln!("{prefix}: {e}")` when waiting on the child fails.
    wait_error: &'static str,
    /// Emit `tracing::info!("Received {signal}, terminating MCP server")`
    /// before killing the child.
    interrupt: bool,
}

const HOST_LABELS: WaitLabels = WaitLabels {
    auditor_finished: true,
    child_exited: Some("MCP server exited"),
    wait_error: "Error waiting for MCP server",
    interrupt: true,
};

const PID1_LABELS: WaitLabels = WaitLabels {
    auditor_finished: false,
    child_exited: None,
    wait_error: "mcp-secure-runner: error waiting for child",
    interrupt: false,
};

#[cfg(unix)]
const PID1_UNIX_LABELS: WaitLabels = WaitLabels {
    auditor_finished: true,
    child_exited: Some("Child exited"),
    wait_error: "mcp-secure-runner: error waiting for child",
    // Signals are forwarded, not handled by the interrupt arm.
    interrupt: false,
};

/// Wait for the auditor relay, natural child exit, or a termination signal,
/// then shut down the audit logger, finalize any `--report` destination,
/// and exit the process.
///
/// `session` carries the launch's audit identity — every exit path emits
/// `server.disconnected` → `session.ended` → `guard.stopped` under it
/// before the logger shuts down, so a started session always closes its
/// bracket in the JSONL stream. `report` is `Some` only when the caller
/// requested `--report <path>`; on every exit path the session's final
/// `result` is written to it and a write failure turns a
/// would-be-success exit into `1`.
pub async fn wait_for_shutdown(
    policy: ShutdownPolicy,
    child: RunningChild,
    auditor_handle: JoinHandle<Result<(), AuditorError>>,
    audit_logger: AuditLogger,
    session: SessionAuditContext,
    report: Option<ReportTarget>,
) -> ! {
    wait_for_session_shutdown(
        policy,
        child,
        auditor_handle,
        audit_logger,
        session,
        report,
        Default::default(),
    )
    .await
}

/// Keep the launch pins until shutdown has closed the workload, then release
/// staging files before exiting (process::exit skips Rust destructors).
pub async fn wait_for_session_shutdown(
    policy: ShutdownPolicy,
    child: RunningChild,
    auditor_handle: JoinHandle<Result<(), AuditorError>>,
    audit_logger: AuditLogger,
    session: SessionAuditContext,
    report: Option<ReportTarget>,
    keeps: crate::runtime::launch::SessionKeeps,
) -> ! {
    let code = wait_for_session_shutdown_code(
        policy,
        child,
        auditor_handle,
        audit_logger,
        session,
        report,
        keeps,
    )
    .await;
    std::process::exit(code);
}

async fn wait_for_session_shutdown_code(
    policy: ShutdownPolicy,
    child: RunningChild,
    auditor_handle: JoinHandle<Result<(), AuditorError>>,
    audit_logger: AuditLogger,
    session: SessionAuditContext,
    report: Option<ReportTarget>,
    keeps: crate::runtime::launch::SessionKeeps,
) -> i32 {
    let session = ShutdownSession {
        audit: session,
        keeps,
    };
    let code = match policy {
        ShutdownPolicy::Host(stop) => {
            wait_interruptible(
                stop,
                child,
                auditor_handle,
                audit_logger,
                &HOST_LABELS,
                session,
                report,
            )
            .await
        }
        #[cfg(unix)]
        ShutdownPolicy::Pid1Unix => {
            wait_pid1_unix(child, auditor_handle, audit_logger, session, report).await
        }
        ShutdownPolicy::Pid1NonUnix => {
            wait_interruptible(
                StopSignals::register(),
                child,
                auditor_handle,
                audit_logger,
                &PID1_LABELS,
                session,
                report,
            )
            .await
        }
    };
    let producers = crate::runtime::launch::wait_for_deferred_cleanups().await;
    let owners = crate::runtime::launch::wait_for_retained_pins().await;
    if let Err(e) = producers.and(owners.map_err(str::to_owned)) {
        eprintln!("cleanup drain failed: {e}");
        return 1;
    }
    code
}

// Test entry point for the session shutdown consumer, used by the
// fault-injection probes — platform-gated for the same reason as
// `arm_launch_fault_injection`.
#[cfg(all(test, any(target_os = "linux", windows)))]
pub(crate) async fn wait_for_session_shutdown_code_for_test(
    policy: ShutdownPolicy,
    child: RunningChild,
    auditor_handle: JoinHandle<Result<(), AuditorError>>,
    audit_logger: AuditLogger,
    session: SessionAuditContext,
    report: Option<ReportTarget>,
    keeps: crate::runtime::launch::SessionKeeps,
) -> i32 {
    wait_for_session_shutdown_code(
        policy,
        child,
        auditor_handle,
        audit_logger,
        session,
        report,
        keeps,
    )
    .await
}

type RelayResult = Result<Result<(), AuditorError>, tokio::task::JoinError>;

/// A relay result consumed by the wait's arbitration while the leader's
/// exit takes precedence. A Tokio `JoinHandle` panics when polled again
/// after yielding its result, so the child-first arm's drain must receive
/// that result here instead of polling the finished handle a second time.
#[derive(Default)]
struct WithheldRelayResult(std::sync::Mutex<Option<RelayResult>>);

impl WithheldRelayResult {
    fn put(&self, result: RelayResult) {
        *self.0.lock().unwrap() = Some(result);
    }

    fn take(&self) -> Option<RelayResult> {
        self.0.lock().unwrap().take()
    }

    fn is_withheld(&self) -> bool {
        self.0.lock().unwrap().is_some()
    }
}

/// The relay's result for the wait loop's `select!`, withheld while the
/// workload's own exit is what ends the session:
///
/// - the natural-exit wait has already seen the exit (`exit_observed`). The
///   child-first arm then owns the session's end: it ends the descendants —
///   which is what closes the relay's stream — and drains the relay itself;
/// - or the relay ended during the wait and `leader_exited` reports the
///   leader gone. The natural-exit wait is asked to probe for that same exit
///   now instead of at its next poll interval, and the relay's end is left
///   for it to drain.
///
/// Letting the relay's completion win in either case would report a workload
/// that exited on its own as `auditor_closed`.
///
/// The leader probe runs once more after the handle poll as well: the relay
/// task runs on another worker and can complete between the pre-poll
/// `is_finished` check and the poll that then returns its output. A result
/// consumed in that window is stored in `withheld` for the child-first arm;
/// the handle itself cannot be polled for it again.
///
/// The wait loops poll this first (`biased`), and a relay that had already
/// finished when the wait began keeps its arm: a session that was over
/// before the guard started waiting reports the relay's end, with the
/// workload's code in `detail`. "When the wait began" is exactly the
/// first poll's `is_finished` observation — a completion that lands
/// between that check and the poll consuming it is arbitrated as an
/// in-flight completion (withheld when the leader is gone), since the
/// leader's exit is by then a confirmed fact and the relay's end is
/// almost certainly its consequence rather than an independent close.
fn relay_unless_exit_observed<'a>(
    relay: &'a mut JoinHandle<Result<(), AuditorError>>,
    exit_observed: &'a ExitObserved,
    withheld: &'a WithheldRelayResult,
    leader_exited: impl Fn() -> bool + 'a,
) -> impl Future<Output = RelayResult> + 'a {
    let mut waiting = false;
    std::future::poll_fn(move |cx| {
        if exit_observed.get() || withheld.is_withheld() {
            return std::task::Poll::Pending;
        }
        let first_poll = !waiting;
        waiting = true;
        let finished_before_poll = relay.is_finished();
        if !first_poll && finished_before_poll && leader_exited() {
            // No waker is registered for the relay here: the wait's own
            // completion is what ends the `select!` from now on.
            exit_observed.request_probe();
            return std::task::Poll::Pending;
        }
        let result = std::pin::Pin::new(&mut *relay).poll(cx);
        let std::task::Poll::Ready(result) = result else {
            return std::task::Poll::Pending;
        };
        if !(first_poll && finished_before_poll) && leader_exited() {
            // Same deliberate no-waker case as the pre-poll arbitration,
            // except the output has already been consumed and must be
            // retained for the child-first drain.
            withheld.put(result);
            exit_observed.request_probe();
            return std::task::Poll::Pending;
        }
        std::task::Poll::Ready(result)
    })
}

/// Host / non-Unix PID1 wait: auditor, natural child exit, or a stop signal.
async fn wait_interruptible(
    mut stop: StopSignals,
    mut child: RunningChild,
    mut auditor_handle: JoinHandle<Result<(), AuditorError>>,
    audit_logger: AuditLogger,
    labels: &WaitLabels,
    session: ShutdownSession,
    report: Option<ReportTarget>,
) -> i32 {
    let mut fail_watch = audit_logger.failure_watch();
    let audit_watch = audit_logger.clone();
    let exit_observed = ExitObserved::default();
    let withheld_relay = WithheldRelayResult::default();
    let leader_exited = child.leader_exit_probe();
    tokio::select! {
        // The relay is polled first — see `relay_unless_exit_observed`.
        biased;
        result = relay_unless_exit_observed(
            &mut auditor_handle,
            &exit_observed,
            &withheld_relay,
            leader_exited,
        ) => {
            #[cfg(target_os = "linux")]
            if namespaced_proxy_lost(&mut child) {
                return supervision_lost_exit(
                    child,
                    &mut auditor_handle,
                    audit_logger,
                    session,
                    report,
                    NAMESPACED_PROXY_LOST,
                )
                .await;
            }
            if audit_logger.is_failed() {
                return audit_failed_exit(child, &mut auditor_handle, audit_logger, session, report)
                    .await;
            }
            let relay_code = auditor_exit_code(result, labels.auditor_finished);
            // Keep the interrupt monitored through the settle window —
            // the relay's win must not swallow a concurrent signal.
            tokio::select! {
                (code, outcome) = settle_relay_exit(&mut child, relay_code) => {
                    child.quiesce_namespaced_proxy().await;
                    finish_session(child, &audit_logger, session, "auditor_closed", report, outcome, code).await
                }
                signal = stop.recv() => {
                    interrupt_exit(signal, child, &mut auditor_handle, audit_logger, labels, session, report).await
                }
            }
        }
        status = child.wait_for_natural_exit_observing(&exit_observed) => {
            match status {
                crate::warden::NaturalExit::Exited(Ok(s)) => {
                    child.quiesce_namespaced_proxy().await;
                    let (code, outcome) = tokio::select! {
                        result = drain_after_child_exit(
                            &mut auditor_handle,
                            &withheld_relay,
                            &mut child,
                            s,
                            labels.child_exited,
                        ) => result,
                        signal = stop.recv() => {
                            return interrupt_exit(signal, child, &mut auditor_handle, audit_logger, labels, session, report).await;
                        }
                    };
                    finish_session(child, &audit_logger, session, "child_exited", report, outcome, code).await
                }
                crate::warden::NaturalExit::Exited(Err(e)) => {
                    eprintln!("{}: {e}", labels.wait_error);
                    abort_relay(&mut auditor_handle).await;
                    let outcome = LaunchOutcome {
                        status: "failed",
                        detail: Some(format!("error waiting for child: {e}")),
                        exit_code: Some(1),
                    };
                    child.quiesce_namespaced_proxy().await;
                    finish_session(child, &audit_logger, session, "wait_error", report, outcome, 1).await
                }
                #[cfg(target_os = "linux")]
                crate::warden::NaturalExit::SupervisionLost(reason) => {
                    supervision_lost_exit(child, &mut auditor_handle, audit_logger, session, report, reason).await
                }
            }
        }
        signal = stop.recv() => {
            interrupt_exit(signal, child, &mut auditor_handle, audit_logger, labels, session, report).await
        }
        _ = audit_failure_wakes(&audit_watch, &mut fail_watch) => {
            audit_failed_exit(child, &mut auditor_handle, audit_logger, session, report).await
        }
    }
}

/// Unix PID1 wait: auditor, natural child exit, SIGTERM, or SIGINT.
/// Signals are forwarded to the child with a fixed grace period.
#[cfg(unix)]
async fn wait_pid1_unix(
    mut child: RunningChild,
    mut auditor_handle: JoinHandle<Result<(), AuditorError>>,
    audit_logger: AuditLogger,
    session: ShutdownSession,
    report: Option<ReportTarget>,
) -> i32 {
    use tokio::signal::unix::{SignalKind, signal};

    let mut sigterm = signal(SignalKind::terminate()).expect("failed to register SIGTERM handler");
    let mut sigint = signal(SignalKind::interrupt()).expect("failed to register SIGINT handler");
    let mut fail_watch = audit_logger.failure_watch();
    let audit_watch = audit_logger.clone();
    let exit_observed = ExitObserved::default();
    let withheld_relay = WithheldRelayResult::default();
    let leader_exited = child.leader_exit_probe();

    tokio::select! {
        // The relay is polled first — see `relay_unless_exit_observed`.
        biased;
        result = relay_unless_exit_observed(
            &mut auditor_handle,
            &exit_observed,
            &withheld_relay,
            leader_exited,
        ) => {
            #[cfg(target_os = "linux")]
            if namespaced_proxy_lost(&mut child) {
                return supervision_lost_exit(
                    child,
                    &mut auditor_handle,
                    audit_logger,
                    session,
                    report,
                    NAMESPACED_PROXY_LOST,
                )
                .await;
            }
            if audit_logger.is_failed() {
                return audit_failed_exit(child, &mut auditor_handle, audit_logger, session, report)
                    .await;
            }
            let relay_code = auditor_exit_code(result, PID1_UNIX_LABELS.auditor_finished);
            // Keep both signals monitored through the settle window —
            // the relay's win must not swallow a concurrent SIGTERM/
            // SIGINT; they take the same forward-and-report path.
            tokio::select! {
                (code, outcome) = settle_relay_exit(&mut child, relay_code) => {
                    child.quiesce_namespaced_proxy().await;
                    finish_session(child, &audit_logger, session, "auditor_closed", report, outcome, code).await
                }
                _ = sigterm.recv() => {
                    signal_forward_exit(child, &mut auditor_handle, libc::SIGTERM, "SIGTERM", audit_logger, session, report)
                        .await
                }
                _ = sigint.recv() => {
                    signal_forward_exit(child, &mut auditor_handle, libc::SIGINT, "SIGINT", audit_logger, session, report)
                        .await
                }
            }
        }
        status = child.wait_for_natural_exit_observing(&exit_observed) => {
            match status {
                crate::warden::NaturalExit::Exited(Ok(s)) => {
                    child.quiesce_namespaced_proxy().await;
                    let (code, outcome) = tokio::select! {
                        result = drain_after_child_exit(
                            &mut auditor_handle,
                            &withheld_relay,
                            &mut child,
                            s,
                            PID1_UNIX_LABELS.child_exited,
                        ) => result,
                        _ = sigterm.recv() => {
                            return signal_forward_exit(child, &mut auditor_handle, libc::SIGTERM, "SIGTERM", audit_logger, session, report).await;
                        }
                        _ = sigint.recv() => {
                            return signal_forward_exit(child, &mut auditor_handle, libc::SIGINT, "SIGINT", audit_logger, session, report).await;
                        }
                    };
                    finish_session(child, &audit_logger, session, "child_exited", report, outcome, code).await
                }
                crate::warden::NaturalExit::Exited(Err(e)) => {
                    eprintln!("{}: {e}", PID1_UNIX_LABELS.wait_error);
                    abort_relay(&mut auditor_handle).await;
                    let outcome = LaunchOutcome {
                        status: "failed",
                        detail: Some(format!("error waiting for child: {e}")),
                        exit_code: Some(1),
                    };
                    child.quiesce_namespaced_proxy().await;
                    finish_session(child, &audit_logger, session, "wait_error", report, outcome, 1).await
                }
                #[cfg(target_os = "linux")]
                crate::warden::NaturalExit::SupervisionLost(reason) => {
                    supervision_lost_exit(child, &mut auditor_handle, audit_logger, session, report, reason).await
                }
            }
        }
        _ = sigterm.recv() => {
            signal_forward_exit(child, &mut auditor_handle, libc::SIGTERM, "SIGTERM", audit_logger, session, report).await
        }
        _ = sigint.recv() => {
            signal_forward_exit(child, &mut auditor_handle, libc::SIGINT, "SIGINT", audit_logger, session, report).await
        }
        _ = audit_failure_wakes(&audit_watch, &mut fail_watch) => {
            audit_failed_exit(child, &mut auditor_handle, audit_logger, session, report).await
        }
    }
}

async fn abort_relay(relay: &mut JoinHandle<Result<(), AuditorError>>) {
    // The auditor-first arm may already have consumed this JoinHandle.
    if !relay.is_finished() {
        relay.abort();
        let _ = relay.await;
    }
}

/// A workload can exit while its final response is still buffered in the
/// pipe. Let the relay deliver and audit it before closing the audit sink.
/// A client that never reads must not keep a dead workload's guard forever.
async fn drain_after_child_exit(
    relay: &mut JoinHandle<Result<(), AuditorError>>,
    withheld: &WithheldRelayResult,
    child: &mut RunningChild,
    status: std::process::ExitStatus,
    label: Option<&str>,
) -> (i32, LaunchOutcome) {
    child.finish_session_stdout();
    let child_code = observed_exit_code(&status);
    if let Some(label) = label {
        tracing::info!("{label} with code {child_code}");
    }
    let drained = match withheld.take() {
        // Arbitration may already have consumed the completed handle while
        // yielding the session end to this child-first arm.
        Some(result) => Some(result),
        None => match tokio::time::timeout(std::time::Duration::from_secs(5), &mut *relay).await {
            Ok(result) => Some(result),
            Err(_) => {
                abort_relay(relay).await;
                None
            }
        },
    };
    let failure = match drained {
        Some(Ok(Ok(()))) => None,
        Some(Ok(Err(error))) => {
            tracing::error!("Auditor error after workload exit: {error}");
            Some(format!("auditor relay failed after workload exit: {error}"))
        }
        Some(Err(error)) => {
            tracing::error!("Auditor task panicked after workload exit: {error}");
            Some(format!(
                "auditor relay task failed after workload exit: {error}"
            ))
        }
        None => Some("timed out draining the auditor relay after workload exit".to_string()),
    };
    let code = if failure.is_some() { 1 } else { child_code };
    (
        code,
        LaunchOutcome {
            status: if failure.is_some() {
                "failed"
            } else {
                "exited"
            },
            detail: failure.map(|reason| format!("{reason} (workload exit code {child_code})")),
            exit_code: Some(code),
        },
    )
}

/// Shared signal-forward shutdown for the PID1 loop — used both when
/// the signal wins the main `select!` and when it arrives inside the
/// auditor-first settle window.
#[cfg(unix)]
async fn signal_forward_exit(
    mut child: RunningChild,
    relay: &mut JoinHandle<Result<(), AuditorError>>,
    sig: i32,
    sig_name: &'static str,
    audit_logger: AuditLogger,
    session: ShutdownSession,
    report: Option<ReportTarget>,
) -> i32 {
    let (status, natural) = forward_signal_with_grace(&mut child, sig, sig_name).await;
    child.quiesce_namespaced_proxy().await;
    // A grace-expired SIGKILL reports the signal's policy code —
    // never the observed 137 the kill itself produced.
    let code = match (status, natural) {
        (Ok(s), true) => observed_exit_code(&s),
        _ => 128 + sig,
    };
    let outcome = LaunchOutcome {
        status: "interrupted",
        detail: Some(format!("{sig_name} forwarded to child")),
        exit_code: Some(code),
    };
    // The disconnect reason lowercases the signal name
    // (`sigterm`/`sigint`) — the forwarded signal ended the link.
    let reason = if sig == libc::SIGTERM {
        "sigterm"
    } else {
        "sigint"
    };
    abort_relay(relay).await;
    finish_session(child, &audit_logger, session, reason, report, outcome, code).await
}

/// Exit code reflecting what was actually observed for a naturally exited
/// child. A signal death reports `128 + signal` instead of a bare `1` so a
/// seccomp/Landlock kill (SIGSYS/SIGKILL) is not mistaken for an ordinary
/// application error.
fn observed_exit_code(status: &std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            tracing::info!("child terminated by signal {sig}");
            return 128 + sig;
        }
    }
    1
}

/// Map an auditor JoinHandle result to an exit code.
fn auditor_exit_code(
    result: Result<Result<(), AuditorError>, tokio::task::JoinError>,
    log_finished: bool,
) -> i32 {
    match result {
        Ok(Ok(())) => {
            if log_finished {
                tracing::info!("Auditor relay finished");
            }
            0
        }
        Ok(Err(e)) => {
            tracing::error!("Auditor error: {e}");
            1
        }
        Err(e) => {
            tracing::error!("Auditor task panicked: {e}");
            1
        }
    }
}

/// Forward `sig` to the child's process group, wait up to the grace period
/// for a natural exit, then SIGKILL and reap. The bool reports whether the
/// child exited on its own within the grace period — `false` means SIGKILL
/// ended it and the status is the kill's, not the workload's.
#[cfg(unix)]
async fn forward_signal_with_grace(
    child: &mut RunningChild,
    sig: i32,
    sig_name: &'static str,
) -> (std::io::Result<std::process::ExitStatus>, bool) {
    tracing::info!("Received {sig_name}, forwarding to child");
    let _ = child.signal(sig);
    let wait_result =
        tokio::time::timeout(SIGNAL_GRACE_PERIOD, child.wait_for_natural_exit()).await;
    match wait_result {
        Ok(crate::warden::NaturalExit::Exited(s)) => (s, true),
        // The supervision channel died mid-grace — the kill below is
        // already the required response; the session outcome records
        // the loss via `result.detail` downstream.
        #[cfg(target_os = "linux")]
        Ok(crate::warden::NaturalExit::SupervisionLost(reason)) => {
            tracing::error!("{reason}");
            let _ = child.kill().await;
            (child.wait().await, false)
        }
        Err(_) => {
            tracing::warn!("Child did not exit within grace period, sending SIGKILL");
            let _ = child.kill().await;
            (child.wait().await, false)
        }
    }
}

#[cfg(test)]
mod tests {
    /// A guest report is rewritten at session end. The rewrite must
    /// authenticate the finalized object again; publishing the unsigned
    /// `LaunchReport::write_to` serialization would read as a replaced
    /// report to the host-side transport check. The finalized audit
    /// snapshot is published before that report.
    #[test]
    fn finish_resigns_report_and_publishes_audit_snapshot() {
        use crate::enforcement::{
            EnforcementPlan, GuestRunnerIdentity, LAUNCH_REPORT_SCHEMA_VERSION, LaunchOutcome,
            LaunchReport,
        };
        use crate::execution::ExecutionTarget;

        let launch_id = uuid::Uuid::now_v7();
        let key = [7u8; crate::guest_report::REPORT_KEY_LEN];
        let identity = GuestRunnerIdentity {
            version: env!("CARGO_PKG_VERSION").to_string(),
            capabilities: vec![
                crate::guest_report::GUEST_REPORT_CAP.to_string(),
                crate::guest_report::GUEST_REPORT_AUTH_CAP.to_string(),
            ],
            sha256: "a".repeat(64),
        };
        let report = LaunchReport {
            schema_version: LAUNCH_REPORT_SCHEMA_VERSION,
            launch_id,
            created_at: crate::audit_log::now_iso8601_millis(),
            target: ExecutionTarget::native(),
            policy: None,
            dry_run: false,
            allow_replaceable_paths: false,
            plan: EnforcementPlan {
                controls: Vec::new(),
                grants: Vec::new(),
                tools: Vec::new(),
                limitations: Vec::new(),
                egress_layers: None,
                mechanism: None,
            },
            observations: Vec::new(),
            result: None,
            code_identity: None,
            guest_runner: Some(identity.clone()),
            guest: None,
            isolation: None,
            correction_candidates: None,
        };
        let dir = tempfile::tempdir().unwrap();
        let audit_dir = dir.path().join("logs");
        std::fs::create_dir(&audit_dir).unwrap();
        let audit_source = audit_dir.join("audit.jsonl");
        std::fs::write(&audit_source, b"audit-record\n").unwrap();
        let path = dir.path().join("report.json");
        #[cfg(windows)]
        {
            crate::fspriv::permit_replaceable_path(&path);
            crate::fspriv::permit_replaceable_path(
                &crate::guest_report::guest_audit_snapshot_path(dir.path()),
            );
        }
        let target = super::ReportTarget {
            report,
            path: path.clone(),
            cross_uid_channel: true,
            guest_report_key: Some(key),
            audit_snapshot_source: Some(audit_source),
            call_tally: None,
            declared_tools: Vec::new(),
        };
        let code = target.finish(
            LaunchOutcome {
                status: "exited",
                detail: None,
                exit_code: Some(0),
            },
            0,
        );
        assert_eq!(code, 0);
        let text = std::fs::read_to_string(&path).unwrap();
        crate::guest_report::validate_signed_guest_report_text(&text, launch_id, &identity, &key)
            .expect("the finalized guest report must authenticate");
        assert!(text.contains("\"status\":\"exited\""));
        let snapshot = crate::guest_report::guest_audit_snapshot_path(dir.path());
        assert_eq!(std::fs::read(&snapshot).unwrap(), b"audit-record\n");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "current_thread")]
    async fn signal_forward_exit_quiesces_the_namespaced_proxy() {
        let warden = crate::warden::Warden::new(crate::policy::Policy::default());
        let mut child = warden
            .spawn_unsandboxed_async(&["/bin/sh".into(), "-c".into(), "exec sleep 30".into()])
            .unwrap();
        let proxy = tokio::spawn(std::future::pending::<()>());
        tokio::task::yield_now().await;
        let proxy_state = proxy.abort_handle();
        child.namespaced = Some(Box::new(crate::warden::NamespacedRuntime {
            proxy,
            tun: std::fs::File::open("/dev/null").unwrap(),
            proxy_lost: Default::default(),
            proxy_finished: false,
        }));
        let mut relay = tokio::spawn(async {
            std::future::pending::<Result<(), crate::error::AuditorError>>().await
        });
        let session = super::ShutdownSession {
            audit: crate::runtime::lifecycle::SessionAuditContext::pre_policy(
                uuid::Uuid::now_v7(),
                "test",
            ),
            keeps: Default::default(),
        };
        let code = super::signal_forward_exit(
            child,
            &mut relay,
            libc::SIGTERM,
            "SIGTERM",
            crate::audit_log::AuditLogger::to_tracing(),
            session,
            None,
        )
        .await;
        assert_eq!(code, 128 + libc::SIGTERM);
        assert!(proxy_state.is_finished());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn expired_settle_recovers_the_exited_leaders_status() {
        let warden = crate::warden::Warden::new(crate::policy::Policy::default());
        let mut child = warden
            .spawn_unsandboxed_async(&["/bin/sh".into(), "-c".into(), "exit 23".into()])
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !child.leader_has_exited().unwrap() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let (code, outcome) = super::settle_outcome(&mut child, 0, None).await;
        assert_eq!(
            (code, outcome.status, outcome.exit_code),
            (23, "exited", Some(23))
        );
    }

    /// Poll `future` once without registering a real waker.
    fn poll_once<F: Future>(future: std::pin::Pin<&mut F>) -> std::task::Poll<F::Output> {
        future.poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
    }

    async fn finished_relay() -> tokio::task::JoinHandle<Result<(), crate::error::AuditorError>> {
        let relay = tokio::spawn(async { Ok(()) });
        while !relay.is_finished() {
            tokio::task::yield_now().await;
        }
        relay
    }

    /// A relay that was already over when the wait began is reported as
    /// such, even though the workload has exited by then as well.
    #[tokio::test]
    async fn relay_finished_before_the_wait_keeps_its_arm() {
        let mut relay = finished_relay().await;
        let observed = crate::warden::ExitObserved::default();
        let withheld = super::WithheldRelayResult::default();
        let mut first = std::pin::pin!(super::relay_unless_exit_observed(
            &mut relay,
            &observed,
            &withheld,
            || true
        ));
        assert!(matches!(
            poll_once(first.as_mut()),
            std::task::Poll::Ready(Ok(Ok(())))
        ));
    }

    /// Once the wait is under way, a relay that ends after the leader has
    /// exited is left to the child-first arm; one that ends while the
    /// workload still runs is the relay closing first.
    #[tokio::test]
    async fn relay_ending_during_the_wait_yields_only_while_the_leader_runs() {
        for leader_exited in [true, false] {
            let (release, held) = tokio::sync::oneshot::channel::<()>();
            let mut relay = tokio::spawn(async move {
                let _ = held.await;
                Ok(())
            });
            let task = relay.abort_handle();
            let observed = crate::warden::ExitObserved::default();
            let withheld = super::WithheldRelayResult::default();
            {
                let mut first = std::pin::pin!(super::relay_unless_exit_observed(
                    &mut relay,
                    &observed,
                    &withheld,
                    move || leader_exited
                ));
                assert!(poll_once(first.as_mut()).is_pending());
                release.send(()).unwrap();
                tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    while !task.is_finished() {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("the relay task never finished");
                match poll_once(first.as_mut()) {
                    std::task::Poll::Pending => {
                        assert!(leader_exited, "a relay that closed first was withheld")
                    }
                    std::task::Poll::Ready(result) => {
                        assert!(!leader_exited, "the relay's end hid the workload's exit");
                        result.unwrap().unwrap();
                    }
                }
            }
            // Withholding the relay hands the session's end to the wait, so
            // the wait is told to look for the exit now; a relay that closed
            // first asks for nothing.
            #[cfg(unix)]
            if leader_exited {
                tokio::time::timeout(
                    std::time::Duration::from_secs(20),
                    observed.next_probe(std::time::Duration::from_secs(3600)),
                )
                .await
                .expect("the wait was not asked to probe");
            } else {
                let pause = std::time::Duration::from_millis(100);
                let started = std::time::Instant::now();
                observed.next_probe(pause).await;
                assert!(
                    started.elapsed() >= pause,
                    "a probe was requested for a running leader"
                );
            }
            if leader_exited {
                // Withheld, not consumed: the child-first arm still drains it.
                (&mut relay).await.unwrap().unwrap();
            }
        }
    }

    /// A leader exit landing between the pre-poll probe and the handle's
    /// Ready result still takes precedence. That Ready output is consumed by
    /// the same poll, so it must be retained for the drain instead of being
    /// left in a handle Tokio would panic on polling again.
    #[tokio::test]
    async fn relay_ready_is_arbitrated_again_after_the_poll() {
        let (release, held) = tokio::sync::oneshot::channel::<()>();
        let mut relay = tokio::spawn(async move {
            let _ = held.await;
            Ok(())
        });
        let task = relay.abort_handle();
        let observed = crate::warden::ExitObserved::default();
        let withheld = super::WithheldRelayResult::default();
        let probes = std::sync::atomic::AtomicUsize::new(0);
        {
            let mut first = std::pin::pin!(super::relay_unless_exit_observed(
                &mut relay,
                &observed,
                &withheld,
                || probes.fetch_add(1, std::sync::atomic::Ordering::SeqCst) != 0
            ));
            assert!(poll_once(first.as_mut()).is_pending());
            release.send(()).unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                while !task.is_finished() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the relay task never finished");
            // The first leader probe below is the pre-poll check and answers
            // "running"; the post-poll arbitration probe answers "exited".
            assert!(poll_once(first.as_mut()).is_pending());
        }
        assert_eq!(probes.load(std::sync::atomic::Ordering::SeqCst), 2);
        withheld
            .take()
            .expect("the consumed relay result was not retained")
            .unwrap()
            .unwrap();
    }

    /// The child-first drain must use a result arbitration already consumed;
    /// re-polling the completed Tokio handle is not a valid fallback.
    #[cfg(unix)]
    #[tokio::test]
    async fn drain_prefers_the_withheld_relay_result() {
        let (release, held) = tokio::sync::oneshot::channel::<()>();
        let mut relay = tokio::spawn(async move {
            let _ = held.await;
            Ok(())
        });
        let withheld = super::WithheldRelayResult::default();
        withheld.put(Ok(Ok(())));
        let warden = crate::warden::Warden::new(crate::policy::Policy::default());
        let mut child = warden
            .spawn_unsandboxed_async(&["/bin/sh".into(), "-c".into(), "sleep 30".into()])
            .unwrap();
        let status = std::process::Command::new("sh")
            .args(["-c", "exit 19"])
            .status()
            .expect("spawn status donor");
        let drained = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            super::drain_after_child_exit(&mut relay, &withheld, &mut child, status, None),
        )
        .await;
        let _ = child.kill().await;
        release.send(()).unwrap();
        (&mut relay).await.unwrap().unwrap();
        let (code, outcome) = drained.expect("the withheld relay result was not drained");
        assert_eq!(
            (code, outcome.status, outcome.exit_code),
            (19, "exited", Some(19))
        );
    }

    /// After the natural-exit wait has seen the leader's exit the relay's
    /// result stays with the child-first arm, whatever the probe answers.
    #[tokio::test]
    async fn relay_result_is_withheld_once_the_exit_was_observed() {
        let mut relay = finished_relay().await;
        let observed = crate::warden::ExitObserved::default();
        let withheld = super::WithheldRelayResult::default();
        observed.set();
        {
            let mut first = std::pin::pin!(super::relay_unless_exit_observed(
                &mut relay,
                &observed,
                &withheld,
                || false
            ));
            assert!(poll_once(first.as_mut()).is_pending());
            assert!(poll_once(first.as_mut()).is_pending());
        }
        (&mut relay).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn abnormal_exit_joins_pending_or_already_consumed_relay() {
        let (held, released) = tokio::sync::oneshot::channel::<()>();
        let mut task = tokio::spawn(async move {
            let _held = held;
            std::future::pending().await
        });
        super::abort_relay(&mut task).await;
        assert!(task.is_finished());
        assert!(released.await.is_err());

        let mut completed = tokio::spawn(async { Ok(()) });
        (&mut completed).await.unwrap().unwrap();
        super::abort_relay(&mut completed).await;
    }

    /// `observed_exit_code` must report the observed signal as `128 + sig`,
    /// not collapse a signal death to exit code 1.
    #[cfg(unix)]
    #[test]
    fn signal_death_reports_128_plus_signal() {
        let status = std::process::Command::new("sh")
            .args(["-c", "kill -9 $$"])
            .status()
            .expect("spawn sh");
        assert!(status.code().is_none(), "killed by signal has no code");
        assert_eq!(super::observed_exit_code(&status), 128 + 9);
    }

    /// A natural child exit code propagates unchanged.
    #[cfg(unix)]
    #[test]
    fn natural_exit_code_propagates() {
        let status = std::process::Command::new("sh")
            .args(["-c", "exit 7"])
            .status()
            .expect("spawn sh");
        assert_eq!(super::observed_exit_code(&status), 7);
    }

    /// A natural child exit code propagates unchanged (Windows).
    #[cfg(windows)]
    #[test]
    fn natural_exit_code_propagates() {
        let status = std::process::Command::new("cmd")
            .args(["/c", "exit", "7"])
            .status()
            .expect("spawn cmd");
        assert_eq!(super::observed_exit_code(&status), 7);
    }
}

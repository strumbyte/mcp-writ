use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};

use super::proxy_c2s;
use super::proxy_s2c;
use super::proxy_state::{PendingToolsList, ProxyShared};
use super::session::SessionState;
use super::split::{Split, SplitPlan};
use super::workers::{WorkerId, Workers};
use crate::audit_log::AuditLogger;
use crate::error::AuditorError;
use crate::policy::prepared::PreparedPolicy;
use crate::verifier::fail_on::FailOn;

/// Run the bidirectional JSON-RPC proxy between client (our stdin/stdout) and
/// server (child process stdin/stdout).
///
/// Client→Server: each line is parsed with nojson, checked by the policy checker.
///   - Allowed messages are forwarded to the server.
///   - Denied tools/call messages produce a JSON-RPC error response to the client.
///
/// Server→Client: lines are forwarded to the client, except tools/list
///   traffic, which is collected, verified, and re-emitted via
///   `proxy_tools_list` (responses to internally emitted pagination /
///   list_changed revalidation requests are consumed, never echoed).
///
/// All tools/call requests are recorded in the audit log.
#[expect(clippy::too_many_arguments)]
pub(crate) async fn run_proxy<W, R>(
    policy: Arc<PreparedPolicy>,
    dry_run: bool,
    fail_on: FailOn,
    max_frame_bytes: usize,
    audit_logger: Arc<AuditLogger>,
    tally: super::proxy_state::SharedCallTally,
    child_stdin: W,
    child_stdout: R,
    split: Option<SplitPlan<W>>,
) -> Result<(), AuditorError>
where
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    if audit_logger.is_failed() {
        return Err(AuditorError::AuditUnavailable(
            "audit writer failed before the relay started".into(),
        ));
    }
    // Cancellation signal shared between S2C and C2S to immediately abort session
    let (abort_tx, abort_rx) = tokio::sync::watch::channel(false);

    // Process-local session: Confused Deputy and/or trajectory (never requestState).
    let session = if policy.confused_deputy_protection || policy.trajectory {
        Some(Arc::new(tokio::sync::Mutex::new(SessionState::new())))
    } else {
        None
    };
    let workers = split.as_ref().map_or(1, |plan| plan.workers);
    let (split, starts) = split.map(Split::new).unzip();
    let shared = ProxyShared {
        policy,
        dry_run,
        fail_on,
        max_frame_bytes,
        audit: audit_logger,
        tally,
        session,
        wire: Arc::new(tokio::sync::Mutex::new(super::proxy_rpc::WireState::new())),
        pending_tools_list: Arc::new(tokio::sync::Mutex::new(PendingToolsList::new())),
        client_out: Arc::new(tokio::sync::Mutex::new(
            Box::new(tokio::io::stdout()) as Box<dyn tokio::io::AsyncWrite + Unpin + Send>
        )),
        workers: Workers::starting_with(child_stdin, workers),
        split,
        original_tools_list: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        list_busy: Arc::new(AtomicBool::new(false)),
        list_kick: Arc::new(tokio::sync::Notify::new()),
        cancelled_list_id: Arc::new(tokio::sync::Mutex::new(None)),
        held_client_list: Arc::new(tokio::sync::Mutex::new(None)),
        internal_list_failure: Arc::new(tokio::sync::Mutex::new(None)),
        list_epoch: Arc::new(tokio::sync::Mutex::new(())),
        list_generation: Arc::new(AtomicU64::new(0)),
        verified_tools: Arc::new(std::sync::Mutex::new(super::proxy_state::VerifiedToolSet {
            generation: 0,
            names: std::collections::HashSet::new(),
        })),
        last_list_template: Arc::new(tokio::sync::Mutex::new(String::new())),
        next_internal_id: Arc::new(AtomicU64::new(910_001)),
        init_order_warned: Arc::new(AtomicBool::new(false)),
        abort_tx,
    };

    relay(shared, starts, abort_rx, tokio::io::stdin(), child_stdout).await
}

/// Runs both directions of a session until one of them ends it.
pub(super) async fn relay<W, C, R>(
    shared: ProxyShared<W>,
    starts: Option<tokio::sync::mpsc::UnboundedReceiver<WorkerId>>,
    abort_rx: tokio::sync::watch::Receiver<bool>,
    client_input: C,
    child_stdout: R,
) -> Result<(), AuditorError>
where
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
    C: tokio::io::AsyncRead + Unpin,
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    let abort_tx = shared.abort_tx.clone();
    let shared_c2s = shared.clone();
    let shared_s2c = shared;

    // Client → Server direction
    let client_to_server = proxy_c2s::c2s_loop(shared_c2s, abort_rx, client_input);

    // Server → Client direction
    let server_to_client = async {
        let control = proxy_s2c::s2c_loop(shared_s2c.clone(), WorkerId::CONTROL, child_stdout);
        let Some((split, starts)) = shared_s2c.split.clone().zip(starts) else {
            return control.await;
        };
        let others = super::split::run(shared_s2c.clone(), split, starts);
        tokio::pin!(control, others);
        // The control worker's end is the session's, except that the others
        // may still be answering when the client has closed its side.
        tokio::select! {
            ended = &mut control => {
                ended?;
                if !shared_s2c.workers.is_closed().await {
                    return Ok(());
                }
                others.await
            }
            ended = &mut others => {
                ended?;
                control.await
            }
        }
    };

    tokio::pin!(client_to_server);
    tokio::pin!(server_to_client);

    // Bi-directional abort propagation via tokio::select!
    let (c2s_result, s2c_result) = tokio::select! {
        res = &mut server_to_client => {
            match res {
                Ok(()) => {
                    // Normal server completion is not a policy violation.
                    (Ok(()), Ok(()))
                }
                Err(e) => {
                    if matches!(
                        e,
                        AuditorError::PolicyViolation(_) | AuditorError::VerificationFailed(_)
                    ) {
                        abort_tx.send(true).ok();
                        // Drive C2S through its abort arm: a client
                        // tools/list coalesced behind the dead listing —
                        // held, or still in transit in the stdin pipe —
                        // gets its denial before the session ends.
                        // Bounded so a wedged reader cannot stall the
                        // report.
                        let _ = tokio::time::timeout(
                            std::time::Duration::from_millis(250),
                            &mut client_to_server,
                        )
                        .await;
                    }
                    (Ok(()), Err(e))
                }
            }
        }
        res = &mut client_to_server => {
            match res {
                Ok(()) => {
                    let s2c_res = server_to_client.await;
                    (Ok(()), s2c_res)
                }
                Err(e) => {
                    abort_tx.send(true).ok();
                    (Err(e), Ok(()))
                }
            }
        }
    };

    // When both c2s (client→server) and s2c (server→client) fail,
    // if s2c is a policy violation, prioritize reporting the policy violation.
    match (c2s_result, s2c_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(e), Ok(())) => Err(e),
        (Ok(()), Err(e)) => Err(e),
        (Err(c2s_err), Err(s2c_err)) => {
            if matches!(
                s2c_err,
                AuditorError::PolicyViolation(_) | AuditorError::VerificationFailed(_)
            ) {
                Err(s2c_err)
            } else {
                tracing::error!(
                    "server→client also failed: {}",
                    crate::termutil::sanitize_for_terminal(&s2c_err.to_string())
                );
                Err(c2s_err)
            }
        }
    }
}

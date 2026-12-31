pub mod checker;
pub mod proxy;
pub(crate) mod proxy_c2s;
mod proxy_list_state;
#[cfg(test)]
mod proxy_loop_tests;
pub(crate) mod proxy_rpc;
pub(crate) mod proxy_s2c;
pub(crate) mod proxy_state;
pub(crate) mod proxy_tools_list;
pub(crate) mod proxy_wire;
pub mod schema_validator;
pub mod session;
pub(crate) mod split;
pub(crate) mod workers;

use std::sync::Arc;

use crate::error::AuditorError;
use crate::policy::Policy;
use crate::verifier::fail_on::FailOn;

pub struct Auditor {
    /// The finalized policy plus its once-built execution view —
    /// the tool-name index and per-tool matchers the checkers and the
    /// tools/list filter share (RF05a).
    policy: Arc<crate::policy::prepared::PreparedPolicy>,
    dry_run: bool,
    fail_on: FailOn,
    /// JSON-RPC frame cap applied by both relay directions
    /// (`run --max-frame-bytes`; default [`crate::framing::DEFAULT_MAX_FRAME_BYTES`]).
    max_frame_bytes: usize,
    audit_logger: Arc<crate::audit_log::AuditLogger>,
    tally: crate::auditor::proxy_state::SharedCallTally,
}

impl Auditor {
    pub fn new(policy: Policy, audit_logger: crate::audit_log::AuditLogger) -> Self {
        Self {
            // The tool set is final here — the session's execution view
            // is prepared exactly once.
            policy: Arc::new(crate::policy::prepared::PreparedPolicy::new(policy)),
            dry_run: false,
            fail_on: FailOn::DEFAULT,
            max_frame_bytes: crate::framing::DEFAULT_MAX_FRAME_BYTES,
            audit_logger: Arc::new(audit_logger),
            tally: std::sync::Arc::new(std::sync::Mutex::new(
                crate::auditor::proxy_state::CallTally::default(),
            )),
        }
    }

    pub fn with_dry_run(mut self, dry_run: bool) -> Self {
        self.dry_run = dry_run;
        self
    }

    pub fn with_fail_on(mut self, fail_on: FailOn) -> Self {
        self.fail_on = fail_on;
        self
    }

    pub fn with_max_frame_bytes(mut self, max_frame_bytes: usize) -> Self {
        self.max_frame_bytes = max_frame_bytes;
        self
    }

    /// The session call tally the relay records into — the launch
    /// path reads it back when the session ends to compute the
    /// report's correction candidates.
    pub fn call_tally(&self) -> crate::auditor::proxy_state::SharedCallTally {
        self.tally.clone()
    }

    pub async fn run<W, R>(&self, child_stdin: W, child_stdout: R) -> Result<(), AuditorError>
    where
        W: tokio::io::AsyncWrite + Unpin + Send + 'static,
        R: tokio::io::AsyncRead + Unpin + Send + 'static,
    {
        self.run_split(child_stdin, child_stdout, None).await
    }

    /// [`Auditor::run`] with the control worker's pipes, for a session that
    /// may start further workers.
    pub(crate) async fn run_split<W, R>(
        &self,
        child_stdin: W,
        child_stdout: R,
        split: Option<split::SplitPlan<W>>,
    ) -> Result<(), AuditorError>
    where
        W: tokio::io::AsyncWrite + Unpin + Send + 'static,
        R: tokio::io::AsyncRead + Unpin + Send + 'static,
    {
        proxy::run_proxy(
            self.policy.clone(),
            self.dry_run,
            self.fail_on,
            self.max_frame_bytes,
            self.audit_logger.clone(),
            self.tally.clone(),
            child_stdin,
            child_stdout,
            split,
        )
        .await
    }
}

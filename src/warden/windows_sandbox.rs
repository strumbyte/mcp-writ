//! Windows AppContainer sandbox implementation.
//!
//! Creates an AppContainer sandbox for MCP server processes.
//! This module is only compiled on Windows via `#[cfg(target_os = "windows")]`.
//!
//! # Architecture
//!
//! The default is a regular AppContainer token:
//! - Additive filesystem grants only: per-directory ACL writes widen
//!   access but cannot subtract it — objects carrying
//!   `ALL_APPLICATION_PACKAGES` ACEs stay readable regardless of the
//!   grant list, and `fs.denied_paths` entries are unenforceable
//!   (launches carrying them refuse; see `unenforceable_deny`)
//! - Network uses coarse capability SIDs (internetClient, etc.), or, for a
//!   version 4 worker with limited destinations, none and the CONNECT proxy
//! - Loopback (localhost) is blocked by default — important for MCP servers
//!
//! `MCP_WRIT_WINDOWS_LPAC=1` switches to LPAC (Less Privileged AppContainer),
//! which additionally opts out of `ALL_APPLICATION_PACKAGES`. That removes
//! the ambient package access — so uncovered deny entries hold — but
//! breaks real interpreters: the Winsock catalog and other system
//! resources rely on `ALL_APPLICATION_PACKAGES` ACEs, so Node dies at
//! `WSAStartup` — and a non-elevated user cannot ACL-grant registry keys.
//!
//! # Module layout
//!
//! - `windows_profile`: profile lifecycle — `AppContainerSandbox`, capability
//!   SIDs, path ACL grants, loopback exemption
//! - `windows_proc`: process creation — pipes, handle inheritance,
//!   `CreateProcessW`, kill-on-close Job, `WindowsChild`
//! - `windows_env`: UTF-16 environment block encoding
//!
//! # Safety
//!
//! This module contains `unsafe` blocks for Win32 FFI calls (~15-25 blocks).
//! All unsafe code is confined to the `windows_*` modules with safe public
//! wrappers.

use std::path::PathBuf;

use crate::error::WardenError;
use crate::execution::TargetOs;
use crate::policy::isolation::network::proxied;
use crate::policy::validator::covers_or_same_for;
use crate::policy::{Policy, TransportType};

use super::windows_profile::lpac_enabled;

pub use super::windows_proc::WindowsChild;
pub use super::windows_profile::AppContainerSandbox;

mod grants;
mod spawn;
mod worker;

#[cfg(test)]
pub(super) use grants::grant_intents;
pub(super) use grants::planned_intents;
pub use spawn::spawn_sandboxed;
pub(super) use spawn::{Session, spawn_sandboxed_in};
pub(super) use worker::{prepare as prepare_worker, siblings_refusal};

// ─────────────────────────────────────────────────────────────────────────────
// Pipeline stages and abort error
// ─────────────────────────────────────────────────────────────────────────────

/// The stage of the Windows sandboxed-spawn pipeline a [`WinSpawnError`]
/// occurred at. The pipeline aborts on the first failed *mandatory*
/// stage, so a failure at stage N proves the stages before it ran and
/// the stages after it never did — the per-stage outcomes never collapse
/// into one ambiguous "sandbox failed".
///
/// Best-effort grant intents (per-path DACL writes) cannot fail the
/// pipeline: they mark only their own grant entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WinStage {
    /// The PSEC capability probe ran — `processmodel.dll` presence,
    /// contract exports, schema-version support, the support query. A
    /// failure here is a refusal: nothing ever went live.
    Probe,
    /// Policy→spec translation for the PSEC path refused an
    /// inexpressible requirement (undeliverable environment, unrestricted
    /// egress, HTTP transport, non-IPv4 destination, glob path).
    PolicyCheck,
    /// `CreateProcessSecurityEnvironment` built the environment handle
    /// from the encoded spec — the server-side fs/egress ruleset exists
    /// after this stage, before any process does.
    EnvironmentCreate,
    /// `CreateAppContainerProfile` produced the container profile/SID.
    Profile,
    /// The mandatory grant intents ran: capability SID creation and
    /// (for HTTP transport) the loopback exemption launch. Per-path
    /// DACL writes are best-effort inside this stage.
    Grants,
    /// The CONNECT proxy of the worker listens where only it can connect.
    Proxy,
    /// Stdio pipes, handle inheritance, and the proc-thread attribute
    /// list (security capabilities, LPAC opt-out, handle list).
    ProcessSetup,
    /// `CreateProcessW` created the suspended process inside the
    /// container. Failure here is `WardenError::ProcessSpawn`: which
    /// input of the fused call (attributes, image, environment) was
    /// rejected is undetermined.
    CreateProcess,
    /// The kill-on-close Job object was created and its limit flags set
    /// (`CreateJobObjectW` + `SetInformationJobObject`) — preparation of
    /// the teardown mechanism, before any process is assigned.
    JobSetup,
    /// The suspended process was assigned to the Job
    /// (`AssignProcessToJobObject`).
    Job,
    /// `ResumeThread` started execution — the launch went live.
    Resume,
}

impl WinStage {
    /// Stable label used in report reasons and log records.
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Probe => "capability-probe",
            Self::PolicyCheck => "policy-check",
            Self::EnvironmentCreate => "environment-create",
            Self::Profile => "profile-creation",
            Self::Grants => "grant-application",
            Self::Proxy => "connect-proxy",
            Self::ProcessSetup => "process-setup",
            Self::CreateProcess => "create-process",
            Self::JobSetup => "job-setup",
            Self::Job => "job-assignment",
            Self::Resume => "execution-start",
        }
    }
}

/// A sandbox-pipeline abort: the stage it failed at plus the original
/// error. `stage` is always identified; `source` keeps the original
/// [`WardenError`] (a `SandboxSetup` with its own coarse stage, or
/// `ProcessSpawn` for `CreateProcessW` where the failing input is
/// undetermined).
pub(super) struct WinSpawnError {
    pub stage: WinStage,
    pub source: WardenError,
}

impl std::fmt::Display for WinSpawnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({} stage)", self.source, self.stage.label())
    }
}

impl WinSpawnError {
    /// Collapse into the [`WardenError`] a spawn caller receives. The
    /// pipeline stage label is folded into the error text so the
    /// propagated error alone still names where the launch died — the
    /// coarse [`SandboxStage`](crate::error::SandboxStage) inside
    /// `source` reports only `policy`/`prepare`/`apply`.
    pub(super) fn into_warden_error(self) -> WardenError {
        match self.source {
            WardenError::SandboxSetup { stage, detail } => WardenError::SandboxSetup {
                stage,
                detail: format!("{}: {detail}", self.stage.label()),
            },
            // `ProcessSpawn` carries a bare io::Error: wrap it so the
            // message keeps the `create-process` label and the original
            // os-error text; `kind()` is preserved, the raw code stays
            // in the message.
            WardenError::ProcessSpawn(e) => WardenError::ProcessSpawn(std::io::Error::new(
                e.kind(),
                format!("{e} ({} stage)", self.stage.label()),
            )),
            changed @ WardenError::ScannedPathChanged { .. } => changed,
        }
    }
}

/// One grant's apply step inside the sandbox pipeline. `None` marks a
/// record-only entry (skipped at intent time — nothing to apply).
pub(super) enum WinApply {
    Capability(&'static str),
    GrantPath {
        path: PathBuf,
        read_only: bool,
    },
    CarvedFile(PathBuf),
    ListDirectory(PathBuf),
    CollapsedDirectory(PathBuf),
    Traverse(PathBuf),
    /// A path of a version 4 worker.
    Worker(worker::WorkerGrant),
}

/// Whether the regular-AppContainer grant model can deliver the policy's
/// `denied_paths`. Additive DACL ACEs can only widen access, never
/// subtract it:
///
/// - **regular AppContainer**: the token keeps `ALL_APPLICATION_PACKAGES`,
///   so package-readable objects are ambient-accessible regardless of
///   any grant list — a deny on them is unenforceable;
/// - **LPAC**: ambient package access is gone, so an uncovered deny
///   holds, but a denied path sitting at or under an applied grant
///   (read_only or read_write) still wins access through the parent's
///   ACE — the overlap cannot be expressed without deny ACEs on the
///   object itself. The reverse overlap is different: a deny that
///   *covers* a grant is enforceable — `grant_intents` applies
///   deny-wins trimming so the covered grant is recorded `Skipped`
///   and produces no ACE.
///
/// A version 4 worker is granted around its denies; [`prepare_worker`]
/// refuses the places that are open anyway.
///
/// Returns the deny spelling that makes the launch dishonest, or `None`
/// when every deny provably holds.
pub(crate) fn unenforceable_deny(policy: &Policy) -> Option<&str> {
    if policy.fs.denied_paths.is_empty() || policy.uses_isolation() {
        return None;
    }
    if !lpac_enabled() {
        return policy.fs.denied_paths.first().map(String::as_str);
    }
    for deny in &policy.fs.denied_paths {
        for grant in policy
            .fs
            .read_only
            .iter()
            .chain(&policy.fs.read_write)
            .chain(&policy.fs.executable)
        {
            // Only "deny at-or-under a grant" is unexpressible — the
            // grant's ACE would still deliver the denied subtree.
            if covers_or_same_for(grant, deny, TargetOs::Windows) {
                return Some(deny);
            }
        }
    }
    None
}

/// Return the first policy requirement this backend cannot honestly enforce.
///
/// `None` means these policy-shape checks found no reason to refuse the
/// launch. It is not a filesystem access guarantee: individual grants can
/// still be skipped, fail to write, or require later token verification.
pub(crate) fn appcontainer_policy_refusal(policy: &Policy) -> Option<String> {
    if let Some(deny) = unenforceable_deny(policy) {
        return Some(format!(
            "fs.denied_paths entry {deny:?} cannot be enforced by a \
             regular AppContainer: additive ACL grants cannot \
             subtract access, and ALL_APPLICATION_PACKAGES ambient \
             access survives under a non-LPAC token — use LPAC \
             (MCP_WRIT_WINDOWS_LPAC=1) with no deny/grant overlap, \
             or --windows-mechanism psec"
        ));
    }
    let proxied = proxied(policy, TargetOs::Windows);
    if proxied && lpac_enabled() {
        return Some(
            "the destinations of a worker cannot be limited with LPAC \
             (MCP_WRIT_WINDOWS_LPAC=1), where programs cannot use sockets; leave it unset"
                .to_string(),
        );
    }
    if !proxied && !policy.network.outbound.deny_all_others && !policy.network.inbound.allow_listen
    {
        return Some(
            "Windows AppContainer cannot express unrestricted outbound egress with inbound.allow_listen=false: privateNetworkClientServer is bidirectional, no client-only private-network capability exists, and this backend installs no independent ingress deny filter; use deny-all egress, allow inbound explicitly, or select another isolation mechanism".to_string(),
        );
    }
    if matches!(policy.transport.type_, TransportType::Http) {
        return Some(
            "Windows AppContainer cannot prove host-reachable server-inbound loopback for HTTP transport: CheckNetIsolation LoopbackExempt -a is client-outbound only and the direction-correct -is mode (a continuously-running helper) is not implemented in this backend; use stdio transport or a mechanism with verified inbound loopback support".to_string(),
        );
    }
    if policy.network.outbound.deny_all_others && policy.network.inbound.allow_listen {
        return Some(
            "Windows AppContainer cannot express a capability-less localhost listener directionally: CheckNetIsolation LoopbackExempt -a is client-outbound only and would violate deny-all egress, while server-inbound -is requires a continuously-running helper and its capability-less behavior is host-dependent and unverified in this backend; use a mechanism with directional ingress/loopback support or disable inbound.listen".to_string(),
        );
    }
    None
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests;

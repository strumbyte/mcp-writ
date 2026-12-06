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
//! - Network uses coarse capability SIDs (internetClient, etc.)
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

use std::path::{Path, PathBuf};

use crate::enforcement::{ControlState, FsAccess, GrantOrigin, GrantSubject, ProcessGrant};
use crate::error::{SandboxStage, WardenError};
use crate::execution::TargetOs;
use crate::policy::validator::covers_or_same_for;
use crate::policy::{Policy, TransportType};

use super::SpawnOptions;
use super::windows_profile::{capabilities_for_policy, lpac_enabled};

pub use super::windows_proc::WindowsChild;
pub use super::windows_profile::AppContainerSandbox;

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
        }
    }
}

/// One grant's apply step inside the sandbox pipeline. `None` marks a
/// record-only entry (skipped at intent time — nothing to apply).
pub(super) enum WinApply {
    Capability(&'static str),
    GrantPath { path: PathBuf, read_only: bool },
    CarvedFile(PathBuf),
    ListDirectory(PathBuf),
    CollapsedDirectory(PathBuf),
    Traverse(PathBuf),
    Loopback,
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
/// Returns the deny spelling that makes the launch dishonest, or `None`
/// when every deny provably holds.
pub(super) fn unenforceable_deny(policy: &Policy) -> Option<&str> {
    if policy.fs.denied_paths.is_empty() {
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

/// Deny-wins coverage for one grant spelling: a grant covered by a
/// `denied_paths` entry contributes nothing — the policy semantics
/// already prune it (`deny_pattern_covers`), and an additive ACE would
/// re-allow it — so [`grant_intents`] records it `Skipped` instead of
/// applying it.
fn deny_covered_grant(policy: &Policy, spelling: &str) -> bool {
    policy
        .fs
        .denied_paths
        .iter()
        .any(|d| crate::policy::validator::deny_pattern_covers(d, spelling))
}

/// The grant intents the spawn pipeline applies, in application order —
/// capabilities → policy fs paths → tmpdir → executable image + parent
/// traversal → loopback. Both the spawn path and the plan-only report
/// enumerate the same intents; the spawn path additionally applies each
/// and records the outcome on the grant entry.
pub(super) fn grant_intents(
    policy: &Policy,
    program: Option<&Path>,
    command: &str,
    opts: &SpawnOptions,
) -> Vec<(ProcessGrant, Option<WinApply>)> {
    let mut out: Vec<(ProcessGrant, Option<WinApply>)> = Vec::new();
    let mut push = |subject: GrantSubject,
                    origin: GrantOrigin,
                    state: ControlState,
                    reason: Option<String>,
                    apply: Option<WinApply>| {
        out.push((
            ProcessGrant {
                subject,
                origin,
                state,
                reason,
            },
            apply,
        ));
    };

    // Network capabilities based on policy (all-or-none; the AppContainer
    // model cannot express per-destination rules — those stay RPC-layer).
    for cap in capabilities_for_policy(policy) {
        push(
            GrantSubject::Capability {
                name: cap.to_string(),
            },
            GrantOrigin::Policy,
            ControlState::Planned,
            None,
            Some(WinApply::Capability(cap)),
        );
    }

    // Per-destination outbound entries are kept visible: AppContainer
    // capabilities are all-or-none and cannot pin a destination, so the
    // entry is applied nowhere — it is enforced at the RPC layer only.
    // (A `deny_all_others` + nonempty `allowed` policy is rejected at
    // load for a Windows target; surviving entries here come from an
    // unrestricted-outbound policy.)
    for dest in &policy.network.outbound.allowed {
        push(
            GrantSubject::Rule {
                kind: "net_destination",
                name: dest.clone(),
            },
            GrantOrigin::Policy,
            ControlState::Skipped,
            Some(
                "AppContainer cannot express per-destination rules — this \
                 entry is enforced at the RPC layer only"
                    .to_string(),
            ),
            None,
        );
    }
    for cidr in &policy.network.outbound.allowed_cidrs {
        push(
            GrantSubject::Rule {
                kind: "net_destination_cidr",
                name: cidr.clone(),
            },
            GrantOrigin::Policy,
            ControlState::Skipped,
            Some(
                "AppContainer cannot express per-destination rules — this \
                 IP-layer entry is enforced at the RPC layer only"
                    .to_string(),
            ),
            None,
        );
    }

    // Filesystem paths. Best-effort like the executable/traverse grants
    // below: a failed grant never widens access, but it does not guarantee
    // denial either — effective access still follows the object's existing
    // ACL — and system locations (`C:\Program Files`, `C:\Windows`)
    // are covered by ALL_APPLICATION_PACKAGES ACEs that a non-elevated
    // user cannot modify anyway (SetNamedSecurityInfoW returns
    // ERROR_ACCESS_DENIED). Access problems surface at the operation.
    for (list, access, read_only) in [
        (&policy.fs.read_only, FsAccess::Read, true),
        (&policy.fs.read_write, FsAccess::ReadWrite, false),
        // The read-only ACE includes execution. Existing permissions on a
        // carved target must independently satisfy the reported access.
        (&policy.fs.executable, FsAccess::Execute, true),
    ] {
        for path_str in list {
            let path = Path::new(path_str);
            let subject = GrantSubject::FsPath {
                path: path_str.clone(),
                access,
            };
            if deny_covered_grant(policy, path_str) {
                push(
                    subject,
                    GrantOrigin::Policy,
                    ControlState::Skipped,
                    Some(
                        "covered by an fs.denied_paths entry — deny wins, so no \
                         ACL grant is attempted"
                            .to_string(),
                    ),
                    None,
                );
                continue;
            }
            if read_only
                && opts
                    .discovery_grants
                    .as_ref()
                    .is_some_and(|g| g.files.contains(path))
            {
                push(
                    subject,
                    GrantOrigin::Policy,
                    ControlState::Planned,
                    Some("exact file from the discovery scan".to_string()),
                    Some(WinApply::CarvedFile(path.to_path_buf())),
                );
            } else if read_only
                && opts
                    .discovery_grants
                    .as_ref()
                    .is_some_and(|g| g.collapsed.contains(path))
            {
                push(
                    subject,
                    GrantOrigin::Policy,
                    ControlState::Planned,
                    Some("collapsed recursive directory from the discovery scan".to_string()),
                    Some(WinApply::CollapsedDirectory(path.to_path_buf())),
                );
            } else if path.exists() {
                push(
                    subject,
                    GrantOrigin::Policy,
                    ControlState::Planned,
                    None,
                    Some(WinApply::GrantPath {
                        path: path.to_path_buf(),
                        read_only,
                    }),
                );
            } else {
                // Glob spellings never `exists()` as literal paths —
                // report them as unexpanded patterns, not missing files.
                let reason = if path_str.contains(['*', '?']) {
                    "glob pattern; Windows DACL grants do not expand glob patterns".to_string()
                } else {
                    "path does not exist; no ACL grant is attempted".to_string()
                };
                push(
                    subject,
                    GrantOrigin::Policy,
                    ControlState::Skipped,
                    Some(reason),
                    None,
                );
            }
        }
    }
    if let Some(scopes) = &opts.discovery_grants {
        for directory in &scopes.directories {
            if !deny_covered_grant(policy, &directory.to_string_lossy()) {
                push(
                    GrantSubject::FsPath {
                        path: directory.to_string_lossy().into_owned(),
                        access: FsAccess::Traverse,
                    },
                    GrantOrigin::Runtime,
                    ControlState::Planned,
                    Some(
                        "enumerate this scanned discovery directory without inheritable access"
                            .to_string(),
                    ),
                    Some(WinApply::ListDirectory(directory.clone())),
                );
            }
        }
    }
    if let Some(tmp) = opts.tmpdir.as_deref() {
        let subject = GrantSubject::FsPath {
            path: tmp.to_string_lossy().into_owned(),
            access: FsAccess::ReadWrite,
        };
        if deny_covered_grant(policy, &tmp.to_string_lossy()) {
            push(
                subject,
                GrantOrigin::Runtime,
                ControlState::Skipped,
                Some(
                    "covered by an fs.denied_paths entry — deny wins, so no \
                     ACL grant is attempted"
                        .to_string(),
                ),
                None,
            );
        } else if tmp.exists() {
            push(
                subject,
                GrantOrigin::Runtime,
                ControlState::Planned,
                Some("private TMPDIR".to_string()),
                Some(WinApply::GrantPath {
                    path: tmp.to_path_buf(),
                    read_only: false,
                }),
            );
        } else {
            push(
                subject,
                GrantOrigin::Runtime,
                ControlState::Skipped,
                Some("tmpdir does not exist; no ACL grant is attempted".to_string()),
                None,
            );
        }
    }

    // The launch image must be readable/executable inside the container
    // and its parent directory traversable — the policy grant list names
    // data paths, not the image itself. Best-effort: a grant fails on
    // filesystems without DACLs or on objects whose security descriptor
    // the user cannot modify (e.g. System32), where the default
    // traverse-bypass still applies; CreateProcessW remains the
    // authoritative check.
    let exe = match program {
        Some(p) => Some(p.to_path_buf()),
        None => match crate::workload::resolve_command_path(command) {
            Ok(p) => Some(p),
            Err(e) => {
                // The intent existed even when nothing can be applied:
                // an unresolvable argv0 is recorded, not dropped.
                push(
                    GrantSubject::FsPath {
                        path: command.to_string(),
                        access: FsAccess::Read,
                    },
                    GrantOrigin::Runtime,
                    ControlState::Skipped,
                    Some(format!("executable image could not be resolved: {e}")),
                    None,
                );
                None
            }
        },
    };
    if let Some(mut exe) = exe {
        // PATH resolution can fall back to the selected spelling (including a
        // relative PATH entry). Use a canonical spelling only if the discovery
        // scan actually recorded it. A scanned image in ordinary Win32
        // spelling must keep its handle check even if a component changes.
        let use_carved_image = opts.discovery_grants.as_ref().is_some_and(|scopes| {
            if exe.is_absolute() && scopes.files.contains(&exe) {
                return true;
            }
            if let Ok(canonical) = exe.canonicalize()
                && scopes.files.contains(&canonical)
            {
                exe = canonical;
                return true;
            }
            if exe.is_absolute()
                && let Some(scanned) = scopes
                    .files
                    .iter()
                    .find(|p| crate::verifier::hash::simplify_verbatim((*p).clone()) == exe)
            {
                exe = scanned.clone();
                return true;
            }
            // A collapse removes scanned exact files from `scopes.files`,
            // but Windows retains the pre-collapse exact entries for
            // fallback. The launch image must still be bound and checked
            // as an exact object even when its parent tree collapsed.
            for (files, _) in scopes.collapsed_exact.values() {
                if files.contains(&exe) {
                    return true;
                }
                if let Ok(canonical) = exe.canonicalize()
                    && files.contains(&canonical)
                {
                    exe = canonical;
                    return true;
                }
                if let Some(scanned) = files
                    .iter()
                    .find(|p| crate::verifier::hash::simplify_verbatim((*p).clone()) == exe)
                {
                    exe = scanned.clone();
                    return true;
                }
            }
            false
        });
        let subject = GrantSubject::FsPath {
            path: exe.to_string_lossy().into_owned(),
            // Windows can create a suspended AppContainer process using
            // the host's image access. Check the carved image with the
            // launch token before allowing its primary thread to resume.
            access: if use_carved_image {
                FsAccess::Execute
            } else {
                FsAccess::Read
            },
        };
        if deny_covered_grant(policy, &exe.to_string_lossy()) {
            // Deny-wins trims the image grant too — the launch then
            // fails at CreateProcessW, which is the deny doing its job.
            push(
                subject,
                GrantOrigin::Runtime,
                ControlState::Skipped,
                Some(
                    "covered by an fs.denied_paths entry — deny wins, so no \
                     ACL grant is attempted"
                        .to_string(),
                ),
                None,
            );
        } else if exe.is_file() {
            push(
                subject,
                GrantOrigin::Runtime,
                ControlState::Planned,
                Some("executable image".to_string()),
                Some(if use_carved_image {
                    WinApply::CarvedFile(exe.clone())
                } else {
                    WinApply::GrantPath {
                        path: exe.clone(),
                        read_only: true,
                    }
                }),
            );
            if let Some(parent) = exe.parent().filter(|p| p.is_dir()) {
                push(
                    GrantSubject::FsPath {
                        path: parent.to_string_lossy().into_owned(),
                        access: FsAccess::Traverse,
                    },
                    GrantOrigin::Runtime,
                    ControlState::Planned,
                    Some("ancestor of the executable image".to_string()),
                    Some(WinApply::Traverse(parent.to_path_buf())),
                );
            }
        } else {
            push(
                subject,
                GrantOrigin::Runtime,
                ControlState::Skipped,
                Some("resolved executable is not a file".to_string()),
                None,
            );
        }
    }

    // Deny entries are never applied as DACL work — additive ACEs cannot
    // subtract. They are enumerated as visible `Skipped` records so the
    // report names each denial this launch did not enforce; a
    // `spawn_sandboxed` call carrying them refuses at `policy-check`
    // before the profile exists (see `denies_enforceable`).
    for path_str in &policy.fs.denied_paths {
        push(
            GrantSubject::Rule {
                kind: "fs_deny",
                name: path_str.clone(),
            },
            GrantOrigin::Policy,
            ControlState::Skipped,
            Some(
                "regular AppContainer applies additive ACL grants only; \
                 explicit denies are not enforced — refused unless LPAC \
                 mode makes ambient access absent"
                    .to_string(),
            ),
            None,
        );
    }

    // Loopback exemption for HTTP transport. `CheckNetIsolation
    // LoopbackExempt -a` is the client-outbound exemption; server-inbound
    // loopback is the separate continuously-running `-is` mode. Do not use
    // the client exemption to satisfy `inbound.allow_listen` — under a
    // deny-all egress policy that would open exactly the container-initiated
    // loopback access the policy denies while still not proving the listener
    // reachable. `spawn_sandboxed` refuses the capability-less listener shape
    // until a direction-correct inbound mechanism is implemented and verified.
    if matches!(policy.transport.type_, TransportType::Http) {
        push(
            GrantSubject::Rule {
                kind: "loopback_exemption",
                name: "localhost".to_string(),
            },
            GrantOrigin::Runtime,
            ControlState::Planned,
            Some("HTTP transport requires loopback".to_string()),
            Some(WinApply::Loopback),
        );
    }

    // Every granted path gets traverse-only intents on its ancestors.
    // Consumers that resolve paths — git's realpath-ing ownership check,
    // `realpath(3)`, `Path.resolve` — stat each component on the way
    // down, and bypass-traverse does not cover an object's own
    // attribute read. The ACE is metadata-only (FILE_TRAVERSE +
    // FILE_READ_ATTRIBUTES, non-inherited): the sandboxed child can
    // pass through and stat the ancestor but can neither list it nor
    // read its children, so no sibling or profile content is exposed.
    let mut seen: std::collections::HashSet<PathBuf> = out
        .iter()
        .filter_map(|(_, apply)| match apply {
            Some(
                WinApply::GrantPath { path, .. }
                | WinApply::Traverse(path)
                | WinApply::CarvedFile(path)
                | WinApply::ListDirectory(path)
                | WinApply::CollapsedDirectory(path),
            ) => Some(path.clone()),
            _ => None,
        })
        .collect();
    let mut ancestors: Vec<PathBuf> = Vec::new();
    for (_, apply) in &out {
        let Some(
            WinApply::GrantPath { path, .. }
            | WinApply::CarvedFile(path)
            | WinApply::ListDirectory(path)
            | WinApply::CollapsedDirectory(path),
        ) = apply
        else {
            continue;
        };
        for ancestor in path.ancestors().skip(1) {
            if !ancestor.as_os_str().is_empty() && !seen.contains(ancestor) && ancestor.is_dir() {
                seen.insert(ancestor.to_path_buf());
                ancestors.push(ancestor.to_path_buf());
            }
        }
    }
    for ancestor in ancestors {
        out.push((
            ProcessGrant {
                subject: GrantSubject::FsPath {
                    path: ancestor.to_string_lossy().into_owned(),
                    access: FsAccess::Traverse,
                },
                origin: GrantOrigin::Runtime,
                state: ControlState::Planned,
                reason: Some(
                    "ancestor of a granted path — metadata-only so \
                     realpath-style consumers can stat through"
                        .to_string(),
                ),
            },
            Some(WinApply::Traverse(ancestor)),
        ));
    }

    out
}

type ExactFallbackOutcome = (PathBuf, bool, Result<bool, String>);

fn exact_fallback_grant(
    path: &Path,
    is_directory: bool,
    outcome: &Result<bool, String>,
    aborted: bool,
) -> ProcessGrant {
    let access = if is_directory {
        FsAccess::Traverse
    } else {
        FsAccess::Read
    };
    let (state, reason) = match outcome {
        Ok(true) if aborted => (
            ControlState::Planned,
            "exact scan grant ACL was written before the abort, but the suspended-token access check did not run; teardown revokes its ACL".to_string(),
        ),
        Ok(true) => (
            ControlState::Planned,
            "exact scan grant ACL written as the recursive-collapse fallback".to_string(),
        ),
        Ok(false) if aborted => (
            ControlState::Skipped,
            "exact fallback ACL grant was not written; the launch aborted before the suspended-token access check".to_string(),
        ),
        Ok(false) => (
            ControlState::Skipped,
            "exact fallback ACL grant was not written; existing permissions require the suspended-token access check".to_string(),
        ),
        Err(error) => (ControlState::Failed, error.clone()),
    };
    ProcessGrant {
        subject: GrantSubject::FsPath {
            path: path.to_string_lossy().into_owned(),
            access,
        },
        origin: GrantOrigin::Runtime,
        state,
        reason: Some(reason),
    }
}

fn push_aborted_exact_fallback(
    pending: &mut Vec<ProcessGrant>,
    exact_fallback: &mut Vec<ExactFallbackOutcome>,
) {
    for (path, is_directory, outcome) in exact_fallback.drain(..) {
        pending.push(exact_fallback_grant(&path, is_directory, &outcome, true));
    }
}

/// Create and configure a sandboxed child process from a Policy.
///
/// This is the primary entry point called from `Warden::spawn_child()`.
///
/// The pipeline:
/// 1. Create an AppContainer sandbox profile
/// 2. Add network capabilities based on policy
/// 3. Grant filesystem paths (read-only and read-write) from policy
/// 4. Enable loopback if HTTP transport is configured
/// 5. Spawn the child process inside the sandbox
///
/// `program` selects the executable image independently of `command` (the
/// child's `argv[0]`) — used to exec a verified canonical path when
/// `argv[0]` is a symlink.
///
/// `grants_out` receives one [`ProcessGrant`] per applied intent — with
/// the entry's own outcome (`Verified`/`Failed`/`Skipped`) — so the
/// launch report describes exactly the DACL/capability writes this spawn
/// attempted. Entries are appended even when the pipeline aborts — the
/// intents a `Grants`-stage abort left unreached are recorded `Skipped`,
/// so 'planned but never applied' stays distinct from 'not an intent'.
///
/// An `Err` carries the [`WinStage`] the pipeline died at: every earlier
/// mandatory stage provably ran, every later stage provably did not, and
/// the partially constructed launch (suspended process, profile, handles)
/// was cleaned up under the existing ownership rules — `SpawnCleanup`,
/// `AppContainerSandbox::drop`, `WindowsChild::drop`.
pub fn spawn_sandboxed(
    policy: &Policy,
    program: Option<&Path>,
    command: &str,
    args: &[String],
    opts: &SpawnOptions,
    grants_out: &mut Vec<ProcessGrant>,
) -> Result<WindowsChild, WinSpawnError> {
    // A deny the grant model cannot deliver must refuse the launch —
    // launching would silently run with the denied path still readable.
    if let Some(deny) = unenforceable_deny(policy) {
        return Err(WinSpawnError {
            stage: WinStage::PolicyCheck,
            source: WardenError::sandbox_setup(
                SandboxStage::Policy,
                format!(
                    "fs.denied_paths entry {deny:?} cannot be enforced by a \
                     regular AppContainer: additive ACL grants cannot \
                     subtract access, and ALL_APPLICATION_PACKAGES ambient \
                     access survives under a non-LPAC token — use LPAC \
                     (MCP_WRIT_WINDOWS_LPAC=1) with no deny/grant overlap, \
                     or --windows-mechanism psec"
                ),
            ),
        });
    }

    // Windows has no client-only private-network AppContainer capability.
    // `privateNetworkClientServer` is required for private-network egress but
    // is bidirectional, and this backend installs no independent ingress deny
    // filter. When the policy forbids listening, silently carrying that
    // capability would violate the ingress boundary; silently omitting it
    // would deny allowed egress. Reject the unexpressible combination before
    // creating the profile.
    if !policy.network.outbound.deny_all_others && !policy.network.inbound.allow_listen {
        return Err(WinSpawnError {
            stage: WinStage::PolicyCheck,
            source: WardenError::sandbox_setup(
                SandboxStage::Policy,
                "Windows AppContainer cannot express unrestricted outbound egress with inbound.allow_listen=false: privateNetworkClientServer is bidirectional, no client-only private-network capability exists, and this backend installs no independent ingress deny filter; use deny-all egress, allow inbound explicitly, or select another isolation mechanism".to_string(),
            ),
        });
    }

    // HTTP transport means the container is the SERVER of a loopback
    // connection the host initiates — server-inbound loopback. The only
    // exemption this backend applies (`LoopbackExempt -a`) is documented as
    // the client-outbound direction, so applying it can never prove the
    // listener reachable; the direction-correct `-is` mode is a
    // continuously-running helper this backend does not implement. Treating
    // the client exemption as proof would resume a child whose transport
    // endpoint the host may be unable to reach, so refuse before profile
    // creation rather than launch an unverifiable server.
    if matches!(policy.transport.type_, TransportType::Http) {
        return Err(WinSpawnError {
            stage: WinStage::PolicyCheck,
            source: WardenError::sandbox_setup(
                SandboxStage::Policy,
                "Windows AppContainer cannot prove host-reachable server-inbound loopback for HTTP transport: CheckNetIsolation LoopbackExempt -a is client-outbound only and the direction-correct -is mode (a continuously-running helper) is not implemented in this backend; use stdio transport or a mechanism with verified inbound loopback support".to_string(),
            ),
        });
    }

    // A capability-less deny-all container has no non-loopback inbound path,
    // so an allowed listener is necessarily a localhost listener. The only
    // exemption this backend currently applies (`LoopbackExempt -a`) is
    // client-outbound: using it here would violate deny-all egress while still
    // leaving server-inbound unproven. The direction-correct `-is` mode is a
    // continuously-running helper whose capability-less behavior is host-
    // dependent and unverified on this backend, so refuse before resuming a
    // child whose listener could be unreachable.
    if policy.network.outbound.deny_all_others && policy.network.inbound.allow_listen {
        return Err(WinSpawnError {
            stage: WinStage::PolicyCheck,
            source: WardenError::sandbox_setup(
                SandboxStage::Policy,
                "Windows AppContainer cannot express a capability-less localhost listener directionally: CheckNetIsolation LoopbackExempt -a is client-outbound only and would violate deny-all egress, while server-inbound -is requires a continuously-running helper and its capability-less behavior is host-dependent and unverified in this backend; use a mechanism with directional ingress/loopback support or disable inbound.listen".to_string(),
            ),
        });
    }

    // Generate a unique sandbox name from the command
    let sanitized_cmd = command
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(command)
        .replace('.', "_");
    // Concurrent launches in one process share its pid, and a stale profile
    // can survive a crashed earlier process — pid-only naming is neither
    // isolated nor cleanup-safe. A random per-launch suffix keeps each
    // profile owned by exactly this launch.
    let unique = uuid::Uuid::new_v4().simple().to_string();
    let sandbox_name = format!("{sanitized_cmd}-{}", &unique[..12]);

    let mut sandbox = AppContainerSandbox::new(&sandbox_name).map_err(|e| {
        let err = WinSpawnError {
            stage: WinStage::Profile,
            source: e,
        };
        tracing::warn!(
            "Warden: sandbox pipeline aborted at the {} stage: {}",
            err.stage.label(),
            err.source
        );
        err
    })?;

    if let Some(scopes) = opts.discovery_grants.as_ref() {
        sandbox.set_collapsed_scan_identities(scopes.collapsed_identities.clone());
    }

    // Bind the same PATH selection to the grant and to lpApplicationName.
    // CreateProcessW's implicit executable search has a different order.
    let resolved;
    let program = if program.is_none() && opts.discovery_grants.is_some() {
        resolved = crate::workload::resolve_command_path(command)
            .map(crate::verifier::hash::discovery_image_spelling)
            .map_err(|error| WinSpawnError {
                stage: WinStage::Grants,
                source: WardenError::ProcessSpawn(error),
            })?;
        Some(resolved.as_path())
    } else {
        program
    };
    let intents = grant_intents(policy, program, command, opts);
    let mut pending: Vec<ProcessGrant> = Vec::with_capacity(intents.len());
    let mut existing_access = Vec::new();
    let mut collapsed_access = Vec::new();
    let mut intents = intents.into_iter();
    for (mut grant, apply) in intents.by_ref() {
        let Some(apply) = apply else {
            pending.push(grant);
            continue;
        };
        // `enable_loopback` reports whether the exemption was actually
        // applied: `Ok(false)` means CheckNetIsolation ran but exited
        // nonzero — the launch stays nonfatal but the grant is `Unknown`,
        // not `Verified`. Other intents report `Ok(true)` on success.
        let mut exact_fallback = Vec::new();
        let result = match &apply {
            WinApply::Capability(name) => sandbox.add_capability(name).map(|_| true),
            WinApply::GrantPath { path, read_only } => {
                sandbox.grant_path(path, *read_only).map(|_| true)
            }
            WinApply::Traverse(path) => sandbox.grant_traverse(path).map(|_| true),
            WinApply::CarvedFile(path) => {
                let executable = matches!(
                    grant.subject,
                    GrantSubject::FsPath {
                        access: FsAccess::Execute,
                        ..
                    }
                );
                let bound = if executable && grant.origin == GrantOrigin::Runtime {
                    sandbox.bind_runtime_image(path)
                } else {
                    Ok(())
                };
                bound.and_then(|()| sandbox.grant_carved_file(path, executable))
            }
            WinApply::ListDirectory(path) => sandbox.grant_directory_list(path),
            WinApply::CollapsedDirectory(path) => {
                let preflight = sandbox.preflight_collapsed_directory(path);
                let preflight_failed = preflight.is_err();
                let collapsed = match preflight {
                    Err(error) => Err(error),
                    Ok(()) => sandbox.grant_collapsed_directory(path),
                };
                let root_identity_matches = || {
                    opts.discovery_grants
                        .as_ref()
                        .and_then(|scopes| scopes.collapsed_identities.get(path))
                        .is_some_and(|expected| {
                            crate::fspriv::open_dir_pinned(path)
                                .map(|(file, current)| {
                                    drop(file);
                                    current == *expected
                                })
                                .unwrap_or(false)
                        })
                };
                if preflight_failed
                    && collapsed.is_err()
                    && root_identity_matches()
                    && let Some((files, directories)) = opts
                        .discovery_grants
                        .as_ref()
                        .and_then(|scopes| scopes.collapsed_exact.get(path))
                {
                    // Exact discovery grants are the pre-collapse plan for
                    // this same scan. If recursive ACL verification cannot
                    // prove the tree, apply only those scan-time literals;
                    // a partial exact fallback remains a mandatory failure.
                    let exact = (|| -> Result<bool, WardenError> {
                        let mut complete = true;
                        for directory in directories {
                            match sandbox.grant_directory_list(directory) {
                                Ok(applied) => {
                                    complete &= applied;
                                    exact_fallback.push((directory.clone(), true, Ok(applied)));
                                }
                                Err(error) => {
                                    exact_fallback.push((
                                        directory.clone(),
                                        true,
                                        Err(error.to_string()),
                                    ));
                                    return Err(error);
                                }
                            }
                        }
                        for file in files {
                            match sandbox.grant_carved_file(file, false) {
                                Ok(applied) => {
                                    complete &= applied;
                                    exact_fallback.push((file.clone(), false, Ok(applied)));
                                }
                                Err(error) => {
                                    exact_fallback.push((
                                        file.clone(),
                                        false,
                                        Err(error.to_string()),
                                    ));
                                    return Err(error);
                                }
                            }
                        }
                        Ok(complete)
                    })();
                    match exact {
                        Ok(applied) if root_identity_matches() => Ok(applied),
                        Ok(_) => {
                            push_aborted_exact_fallback(&mut pending, &mut exact_fallback);
                            Err(WardenError::sandbox_setup(
                                SandboxStage::Apply,
                                format!(
                                    "collapsed discovery tree '{}' changed before launch",
                                    path.display()
                                ),
                            ))
                        }
                        Err(exact_error) => {
                            push_aborted_exact_fallback(&mut pending, &mut exact_fallback);
                            Err(exact_error)
                        }
                    }
                } else {
                    collapsed
                }
            }
            WinApply::Loopback => sandbox.enable_loopback(),
        };
        match result {
            Ok(applied) => {
                if !exact_fallback.is_empty() {
                    grant.state = ControlState::Skipped;
                    grant.reason = Some(
                        "recursive ACL grant was not applied; scan-time exact grants were used"
                            .into(),
                    );
                    pending.push(grant);
                    for (path, is_directory, outcome) in exact_fallback.drain(..) {
                        let index = grants_out.len() + pending.len();
                        // Every successful exact grant — written ACE or
                        // existing-access fallback — queues exactly one
                        // pre-resume verification check, in processing order.
                        // Indices must mirror that order exactly or check
                        // results would land on the wrong report entries.
                        if let Ok(applied) = &outcome {
                            existing_access.push((index, *applied));
                        }
                        pending.push(exact_fallback_grant(&path, is_directory, &outcome, false));
                    }
                    continue;
                }
                if applied {
                    if matches!(apply, WinApply::CollapsedDirectory(_)) {
                        collapsed_access.push(grants_out.len() + pending.len());
                    } else if matches!(apply, WinApply::CarvedFile(_) | WinApply::ListDirectory(_))
                    {
                        // ACE-write success is not effective-access proof:
                        // an explicit deny can still win, and the launch-token
                        // check may never run when process creation aborts.
                        // Record the write in the reason but keep the grant
                        // pending until `Some(Ok(()))` arrives from the
                        // suspended-token check; `None` must not upgrade it.
                        existing_access.push((grants_out.len() + pending.len(), true));
                        grant.state = ControlState::Planned;
                        grant.reason = Some("ACL grant written".into());
                    } else {
                        grant.state = ControlState::Verified;
                    }
                } else if matches!(
                    apply,
                    WinApply::CarvedFile(_)
                        | WinApply::ListDirectory(_)
                        | WinApply::CollapsedDirectory(_)
                ) {
                    existing_access.push((grants_out.len() + pending.len(), false));
                    grant.state = ControlState::Skipped;
                    grant.reason = Some(
                        "ACL grant was not written; existing permissions require the suspended-token access check".into(),
                    );
                } else {
                    grant.state = ControlState::Unknown;
                    grant.reason = Some("loopback exemption was not confirmed".to_string());
                }
                pending.push(grant);
            }
            Err(e) => {
                grant.state = ControlState::Failed;
                grant.reason = Some(e.to_string());
                pending.push(grant);
                match apply {
                    // Discovery must refuse changed types and reparse targets
                    // before launch. Drop also revokes preceding grants on
                    // every other mandatory-stage failure.
                    WinApply::Capability(_)
                    | WinApply::Loopback
                    | WinApply::ListDirectory(_)
                    | WinApply::CollapsedDirectory(_)
                    | WinApply::CarvedFile(_) => {
                        // Record the intents the abort leaves unreached —
                        // they were planned but never applied, which the
                        // report must distinguish from intents that never
                        // existed. Record-only entries keep the state
                        // they were created with.
                        for (mut unreached, apply) in intents.by_ref() {
                            if apply.is_some() {
                                unreached.state = ControlState::Skipped;
                                unreached.reason = Some(format!(
                                    "not applied — the pipeline aborted at \
                                     the {} stage",
                                    WinStage::Grants.label()
                                ));
                            }
                            pending.push(unreached);
                        }
                        grants_out.extend(pending);
                        let err = WinSpawnError {
                            stage: WinStage::Grants,
                            source: e,
                        };
                        tracing::warn!(
                            "Warden: sandbox pipeline aborted at the {} stage: {}",
                            err.stage.label(),
                            err.source
                        );
                        return Err(err);
                    }
                    // ACL grant failures stay best-effort — the requested
                    // access is not guaranteed, but a pre-existing ACE may
                    // still allow it; the grant is recorded Failed.
                    WinApply::GrantPath { path, read_only } => {
                        tracing::warn!(
                            "{} ACL grant failed for '{}': {e}",
                            if read_only { "read" } else { "read-write" },
                            path.display()
                        );
                    }
                    WinApply::Traverse(path) => {
                        tracing::warn!("traverse ACL grant failed for '{}': {e}", path.display());
                    }
                }
            }
        }
    }
    grants_out.extend(pending);

    // Spawn the sandboxed process. A spawn error carries its pipeline
    // stage; `AppContainerSandbox::drop` still restores the granted DACLs
    // and deletes the profile on the way out.
    let spawned = sandbox.spawn(program, command, args, opts);
    for ((index, acl_written), result) in existing_access
        .into_iter()
        .zip(sandbox.existing_access_results())
    {
        match result {
            Some(Ok(())) => {
                let verification =
                    "existing permissions verified with the AppContainer token before execution";
                let reason = if acl_written {
                    match grants_out[index].reason.take() {
                        Some(write) if !write.is_empty() => format!("{write}; {verification}"),
                        _ => format!("ACL grant written; {verification}"),
                    }
                } else {
                    verification.to_string()
                };
                grants_out[index].state = ControlState::Verified;
                grants_out[index].reason = Some(reason);
            }
            Some(Err(e)) => {
                grants_out[index].state = ControlState::Failed;
                grants_out[index].reason = Some(e.clone());
            }
            None => {}
        }
    }
    for (index, result) in collapsed_access
        .into_iter()
        .zip(sandbox.collapsed_access_results())
    {
        match result {
            Some(Ok(())) => {
                grants_out[index].state = ControlState::Verified;
                grants_out[index].reason = Some(
                    "recursive access verified with the AppContainer token before execution".into(),
                );
            }
            Some(Err(e)) => {
                grants_out[index].state = ControlState::Failed;
                grants_out[index].reason = Some(e.clone());
            }
            // A tree the token check never reached stays in its original
            // planned/unverified state.
            None => {}
        }
    }
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) => {
            tracing::warn!(
                "Warden: sandbox pipeline aborted at the {} stage: {}",
                e.stage.label(),
                e.source
            );
            return Err(e);
        }
    };

    // Transfer sandbox ownership to the child so the AppContainer profile
    // stays alive for the lifetime of the child process. The profile is
    // deleted when WindowsChild is dropped (after the process exits).
    *child.sandbox.get_mut().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(sandbox));

    Ok(child)
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests;

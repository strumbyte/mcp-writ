//! Side-effecting Windows AppContainer spawn pipeline.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::enforcement::{ControlState, FsAccess, GrantOrigin, GrantSubject, ProcessGrant};
use crate::error::{SandboxStage, WardenError};
use crate::execution::TargetOs;
use crate::policy::Policy;
use crate::policy::isolation::network::{is_local_port, proxied};
use crate::policy::validator::DenyNames;
use crate::warden::EgressLaunchCtx;

use super::super::SpawnOptions;
use super::super::connect_proxy::{self, ConnectProxyRuntime};
use super::super::windows_profile::{RecordGap, SharedGrants};
use super::super::worker_files::WorkerFiles;
use super::grants::{
    grant_intents_for_spawn_with_selected, grant_intents_with_resolution_failure,
    resolve_windows_command_image,
};
use super::{
    AppContainerSandbox, WinApply, WinSpawnError, WinStage, WindowsChild,
    appcontainer_policy_refusal, prepare_worker,
};

type ExactFallbackOutcome = (PathBuf, bool, Result<bool, String>);

/// Default release wait of the debug grant barrier. Integration tests
/// override it through `WINDOWS_GRANT_BARRIER_TIMEOUT_ENV` so exercising
/// the timeout path does not cost the full half minute.
#[cfg(debug_assertions)]
const GRANT_BARRIER_RELEASE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

#[cfg(debug_assertions)]
fn grant_barrier_release_timeout() -> std::time::Duration {
    std::env::var(super::super::env::WINDOWS_GRANT_BARRIER_TIMEOUT_ENV)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map(std::time::Duration::from_millis)
        .unwrap_or(GRANT_BARRIER_RELEASE_TIMEOUT)
}

/// Poll the release path until it exists or `timeout` elapses. Kept free
/// of process-global state so the wait itself is unit-testable; the
/// environment-reading wrapper below is covered end to end by the
/// windows-isolation integration tests.
#[cfg(debug_assertions)]
fn wait_for_grant_release_file(release: &Path, timeout: std::time::Duration) -> Result<(), String> {
    const POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(10);
    let start = std::time::Instant::now();
    while !release.exists() {
        if start.elapsed() >= timeout {
            return Err(format!(
                "{} was not released within {timeout:?}",
                super::super::env::WINDOWS_GRANT_BARRIER_ENV,
            ));
        }
        std::thread::sleep(POLL_INTERVAL);
    }
    Ok(())
}

/// Integration tests cannot use `cfg(test)` hooks inside the spawned product
/// binary. In debug builds this optional barrier publishes the exact point at
/// which grant application has finished but process creation has not started;
/// the test then releases it through a file it owns. The configured path is
/// only polled for existence, never written by the product.
#[cfg(debug_assertions)]
fn wait_for_windows_grant_test_barrier() -> Result<(), String> {
    let Some(release) = std::env::var_os(super::super::env::WINDOWS_GRANT_BARRIER_ENV) else {
        return Ok(());
    };
    eprintln!("Windows grant application complete; waiting for test barrier release");
    wait_for_grant_release_file(&PathBuf::from(release), grant_barrier_release_timeout())
}

/// Select one collapsed root's retained exact entries. Exact map keys win;
/// spelling-folded aliases are accepted only when unambiguous — unlike scan
/// identities, whose value is the same object evidence under either spelling,
/// two alias keys can retain different exact lists, so iteration order must
/// never choose one sibling's fallback for another.
fn collapsed_exact_for_path<'a>(
    collapsed_exact: &'a std::collections::HashMap<PathBuf, (Vec<PathBuf>, Vec<PathBuf>)>,
    path: &Path,
) -> Option<&'a (Vec<PathBuf>, Vec<PathBuf>)> {
    if let Some(exact) = collapsed_exact.get(path) {
        return Some(exact);
    }
    let mut matcher = crate::fsoverlap::SpellingMatcher::new(path);
    let mut folded = collapsed_exact
        .iter()
        .filter(|(scan_path, _)| matcher.matches(scan_path));
    let (_, exact) = folded.next()?;
    if folded.next().is_some() {
        return None;
    }
    Some(exact)
}

pub(super) fn exact_fallback_grant(
    path: &Path,
    is_directory: bool,
    outcome: &Result<bool, String>,
    aborted: bool,
) -> ProcessGrant {
    let access = if is_directory {
        FsAccess::Traverse
    } else if crate::warden::windows_profile::requires_execute_for_native_image(path) {
        FsAccess::Execute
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

/// Record the full intent list when executable discovery itself fails before
/// any grant application. `grant_intents` supplies the unresolved-image entry;
/// every applyable policy/runtime intent is then marked as planned work the
/// abort never reached rather than disappearing from the launch report.
fn record_discovery_resolution_failure_intents(
    policy: &Policy,
    command: &str,
    resolution_error: &str,
    opts: &SpawnOptions,
    worker: Option<&WorkerFiles>,
    grants_out: &mut Vec<ProcessGrant>,
) {
    // The planner receives the authoritative lookup failure explicitly: no
    // placeholder image path is invented, and entries already skipped for
    // their own reasons keep those reasons untouched.
    let (intents, _) =
        grant_intents_with_resolution_failure(policy, command, resolution_error, opts, worker);
    for (mut unreached, apply) in intents {
        if apply.is_some() {
            unreached.state = ControlState::Skipped;
            unreached.reason = Some(format!(
                "not applied — the pipeline aborted at the {} stage",
                WinStage::Grants.label()
            ));
        }
        grants_out.push(unreached);
    }
}

/// Create and configure a sandboxed child process from a Policy.
///
/// This is the primary entry point called from `Warden::spawn_child()`.
///
/// The pipeline:
/// 1. Refuse a policy the AppContainer model cannot enforce — including
///    HTTP transport — before any profile exists
/// 2. Create an AppContainer sandbox profile
/// 3. Add network capabilities and filesystem grants selected by policy
///    and discovery
/// 4. Spawn the child suspended, verify mandatory token access, then
///    resume it inside the sandbox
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
    let mut session = Session::default();
    spawn_sandboxed_in(
        policy,
        program,
        command,
        args,
        opts,
        grants_out,
        &mut session,
    )
}

/// What a launch shares with the session it belongs to.
#[derive(Default)]
pub(in crate::warden) struct Session {
    /// Set where the server runs in several processes.
    pub(in crate::warden) siblings: Option<Arc<SharedGrants>>,
    /// Handed out: why crash recovery could not record this launch's grants.
    /// It is filled on failed launches too: their grants stay in place until
    /// the cleanup owner has revoked them.
    pub(in crate::warden) record_gap: RecordGap,
    /// What the CONNECT proxy needs, for a launch that has one.
    pub(in crate::warden) egress: Option<EgressLaunchCtx>,
    /// Handed out: the proxy of a process that was started behind one.
    pub(in crate::warden) connect_proxy: Option<ConnectProxyRuntime>,
}

/// Starts the proxy that only processes of `sandbox` reach, and notes what the
/// process has to know about it.
fn start_proxy(
    policy: &Policy,
    egress: EgressLaunchCtx,
    sandbox: &mut AppContainerSandbox,
) -> Result<ConnectProxyRuntime, WardenError> {
    let listeners = sandbox.listen_for_proxy()?;
    let (endpoint, proxy) =
        connect_proxy::start(policy, egress, listeners, connect_proxy::Way::Everywhere)?;
    let rules = policy.network.outbound.egress_rules();
    let names_a_port = rules.iter().any(|r| r.allow && is_local_port(r));
    sandbox.proxy_env = connect_proxy::worker_proxy_env(&endpoint, !names_a_port);
    Ok(proxy)
}

/// [`spawn_sandboxed`] as a part of `session`.
pub(in crate::warden) fn spawn_sandboxed_in(
    policy: &Policy,
    program: Option<&Path>,
    command: &str,
    args: &[String],
    opts: &SpawnOptions,
    grants_out: &mut Vec<ProcessGrant>,
    session: &mut Session,
) -> Result<WindowsChild, WinSpawnError> {
    // A policy shape the grant/capability model cannot deliver must
    // refuse the launch before creating the profile.
    if let Some(reason) = appcontainer_policy_refusal(policy) {
        return Err(WinSpawnError {
            stage: WinStage::PolicyCheck,
            source: WardenError::sandbox_setup(SandboxStage::Policy, reason),
        });
    }
    let egress = proxied(policy, TargetOs::Windows)
        .then(|| {
            session.egress.take().ok_or_else(|| WinSpawnError {
                stage: WinStage::PolicyCheck,
                source: WardenError::sandbox_setup(
                    SandboxStage::Policy,
                    "destinations can be limited on Windows only for a server that 'run' starts",
                ),
            })
        })
        .transpose()?;

    let pins =
        crate::policy::grant_binding::windows::LaunchPins::acquire(policy).map_err(|reason| {
            WinSpawnError {
                stage: WinStage::PolicyCheck,
                source: WardenError::sandbox_setup(SandboxStage::Policy, reason),
            }
        })?;

    // Nothing is created while the files of a version 4 worker can still be
    // refused.
    let worker = policy
        .uses_isolation()
        .then(|| prepare_worker(policy, opts.tmpdir.as_deref()))
        .transpose()
        .map_err(|source| WinSpawnError {
            stage: WinStage::PolicyCheck,
            source,
        })?;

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
    sandbox.launch_pins = pins;
    sandbox.no_children = policy.denies_child_processes();
    session.record_gap = RecordGap::clone(&sandbox.record_gap);
    sandbox.siblings = session.siblings.clone();
    // Check the approved deny targets even if a mutable alias changes
    // while ACLs are being applied. Keep the original spellings too.
    let mut denies = policy.fs.denied_paths.clone();
    if let Some(bindings) = policy.grant_bindings.as_deref() {
        for spelling in &policy.fs.denied_paths {
            if let Some(bound) = bindings.get(spelling) {
                let resolved = bound.resolved_pattern();
                if resolved != *spelling {
                    denies.push(resolved);
                }
            }
        }
    }
    let names = if policy.uses_isolation() {
        DenyNames::Partial
    } else {
        DenyNames::Whole
    };
    sandbox.set_discovery_denied_paths(&denies, names);

    if let Some(scopes) = opts.discovery_grants.as_ref() {
        sandbox.set_scan_identities(
            scopes.collapsed_identities.clone(),
            scopes.file_identities.clone(),
            scopes.directory_identities.clone(),
        );
    }

    // Bind one PATH selection to grant planning, deny evaluation, and
    // lpApplicationName. CreateProcessW's implicit executable search has a
    // different order, so it is never allowed to re-select the image.
    let resolved;
    let mut selected_image = None;
    let program = if program.is_none() {
        match resolve_windows_command_image(command) {
            Ok(image) => {
                selected_image = Some(image.selected);
                resolved = crate::verifier::hash::discovery_image_spelling(image.resolved);
                Some(resolved.as_path())
            }
            Err(error) => {
                record_discovery_resolution_failure_intents(
                    policy,
                    command,
                    &error.to_string(),
                    opts,
                    worker.as_ref(),
                    grants_out,
                );
                return Err(WinSpawnError {
                    stage: WinStage::Grants,
                    source: WardenError::ProcessSpawn(error),
                });
            }
        }
    } else {
        program
    };
    let (intents, launch_image_index) = grant_intents_for_spawn_with_selected(
        policy,
        program,
        command,
        opts,
        selected_image.as_deref(),
        worker.as_ref(),
    );
    let mut pending: Vec<ProcessGrant> = Vec::with_capacity(intents.len());
    let mut existing_access = Vec::new();
    let mut collapsed_access = Vec::new();
    let mut intents = intents.into_iter().enumerate();
    let mut suppressed_launch_image = None;
    for (intent_index, (mut grant, apply)) in intents.by_ref() {
        let is_launch_image = Some(intent_index) == launch_image_index;
        let Some(apply) = apply else {
            if is_launch_image {
                suppressed_launch_image = Some(grant.clone());
            }
            pending.push(grant);
            continue;
        };
        // Apply helpers report whether they had to establish access:
        // `Ok(false)` means existing access already satisfied the intent.
        // The pre-resume token checks below decide how that evidence is
        // reported; it is never silently treated as a fresh ACL write.
        let mut exact_fallback = Vec::new();
        let mut worker_reason = None;
        let result = match &apply {
            WinApply::Capability(name) => sandbox.add_capability(name).map(|_| true),
            WinApply::GrantPath { path, read_only } => sandbox
                .grant_path_with_denied_paths(path, *read_only, &denies)
                .map(|_| true),
            WinApply::Traverse(path) => sandbox.grant_traverse(path).map(|_| true),
            WinApply::Worker(files) => files.apply(&mut sandbox).map(|reason| {
                worker_reason = reason;
                true
            }),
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
                        .and_then(|scopes| {
                            crate::warden::windows_profile::scan_identity_for_path(
                                &scopes.collapsed_identities,
                                path,
                            )
                        })
                        .is_some_and(|expected| {
                            crate::fspriv::open_dir_pinned(path)
                                .map(|(file, current)| {
                                    drop(file);
                                    current == *expected
                                })
                                .unwrap_or(false)
                        })
                };
                let prewrite_collapsed_failure = collapsed.is_err()
                    && (preflight_failed || !sandbox.last_collapsed_grant_mutated());
                if prewrite_collapsed_failure
                    && root_identity_matches()
                    && let Some((files, directories)) = opts
                        .discovery_grants
                        .as_ref()
                        .and_then(|scopes| collapsed_exact_for_path(&scopes.collapsed_exact, path))
                    && (!files.is_empty() || !directories.is_empty())
                {
                    // Exact discovery grants are the pre-collapse plan for
                    // this same scan. If recursive ACL verification cannot
                    // prove the tree, apply only those scan-time literals;
                    // a partial exact fallback remains a mandatory failure.
                    // Each entry's own write/existing-access outcome is
                    // recorded in `exact_fallback`, and the reporting branch
                    // below keys on that vector — an aggregate boolean would
                    // carry no meaning here, so the closure propagates only
                    // completion versus the first error.
                    let exact = (|| -> Result<(), WardenError> {
                        for directory in directories {
                            match sandbox.grant_directory_list(directory) {
                                Ok(applied) => {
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
                            let executable =
                                crate::warden::windows_profile::requires_execute_for_native_image(
                                    file,
                                );
                            match sandbox.grant_carved_file(file, executable) {
                                Ok(applied) => {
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
                        Ok(())
                    })();
                    match exact {
                        Ok(()) if root_identity_matches() => Ok(true),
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
                        if let Some((reason, complete)) = worker_reason {
                            grant.reason = Some(reason);
                            if !complete {
                                grant.state = ControlState::PartiallyApplied;
                            }
                        }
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
                let binding_failure = matches!(
                    &e,
                    WardenError::SandboxSetup {
                        stage: SandboxStage::Policy,
                        ..
                    }
                );
                match apply {
                    // An existing package ACE may already cover this path.
                    // Keep ordinary ACL errors best-effort, never a failure
                    // to verify the approved object.
                    WinApply::GrantPath { path, read_only } if !binding_failure => {
                        tracing::warn!(
                            "{} ACL grant failed for '{}': {e}",
                            if read_only { "read" } else { "read-write" },
                            path.display()
                        );
                    }
                    WinApply::Worker(files) if !binding_failure => {
                        tracing::warn!("ACL grant failed for '{}': {e}", files.path().display());
                    }
                    WinApply::Traverse(path) if !binding_failure => {
                        tracing::warn!("traverse ACL grant failed for '{}': {e}", path.display());
                    }
                    // Discovery must refuse changed types and reparse targets
                    // before launch. Drop also revokes preceding grants on
                    // every other mandatory-stage failure.
                    _ => {
                        // Record the intents the abort leaves unreached —
                        // they were planned but never applied, which the
                        // report must distinguish from intents that never
                        // existed. Record-only entries keep the state
                        // they were created with.
                        for (_, (mut unreached, apply)) in intents.by_ref() {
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
                }
            }
        }
    }
    grants_out.extend(pending);
    if let Some(grant) = suppressed_launch_image {
        let reason = grant.reason.as_deref().unwrap_or("no reason recorded");
        let image = match &grant.subject {
            GrantSubject::FsPath { path, .. } => path.as_str(),
            _ => "<not a filesystem image>",
        };
        return Err(WinSpawnError {
            stage: WinStage::Grants,
            source: WardenError::sandbox_setup(
                SandboxStage::Apply,
                format!("selected executable image intent '{image}' was skipped: {reason}"),
            ),
        });
    }

    #[cfg(debug_assertions)]
    if let Err(error) = wait_for_windows_grant_test_barrier() {
        let err = WinSpawnError {
            stage: WinStage::Grants,
            source: WardenError::sandbox_setup(SandboxStage::Apply, error),
        };
        tracing::warn!(
            "Warden: sandbox pipeline aborted at the {} stage: {}",
            err.stage.label(),
            err.source
        );
        return Err(err);
    }

    sandbox.behind_proxy = egress.is_some();
    let proxy = egress
        .map(|egress| start_proxy(policy, egress, &mut sandbox))
        .transpose()
        .map_err(|source| WinSpawnError {
            stage: WinStage::Proxy,
            source,
        })?;

    // Spawn the sandboxed process. A spawn error carries its pipeline
    // stage; `AppContainerSandbox::drop` still restores the granted DACLs
    // and deletes the profile on the way out.
    let spawned = sandbox.spawn(program, command, args, opts);
    if spawned.is_ok() {
        session.connect_proxy = proxy;
    }
    // AppContainer grants live on the pinned ACL objects. Once applied,
    // the launch-time name reservations must not prevent ordinary renames.
    sandbox.launch_pins = Default::default();
    for ((index, acl_written), result) in existing_access
        .into_iter()
        .zip(sandbox.existing_access_results())
    {
        match result {
            Some(Ok(())) => {
                let verification =
                    "existing permissions verified with the AppContainer token before execution";
                // Exact-fallback rows initially explain that a suspended-token
                // access check is pending. Keep the exact-fallback provenance,
                // replace only that pending wording with the verification result,
                // and include ACL-write detail solely when a write happened.
                let prior = grants_out[index].reason.take().unwrap_or_default();
                let provenance = prior
                    .strip_suffix("; existing permissions require the suspended-token access check")
                    .unwrap_or(&prior)
                    .to_string();
                let detail = if acl_written {
                    if provenance.is_empty() {
                        "ACL grant written".to_string()
                    } else {
                        provenance
                    }
                } else {
                    provenance
                };
                let reason = if detail.is_empty() {
                    verification.to_string()
                } else {
                    format!("{detail}; {verification}")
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

#[cfg(test)]
mod tests {
    use super::collapsed_exact_for_path;
    use std::path::PathBuf;

    #[test]
    fn collapsed_exact_alias_lookup_is_exact_first_and_never_ordered() {
        let plain = PathBuf::from(r"C:\root");
        let verbatim = PathBuf::from("\\\\?\\C:\\root");
        let exact = (vec![PathBuf::from(r"C:\root\exact")], Vec::new());
        let alias = (vec![PathBuf::from(r"C:\root\alias")], Vec::new());
        let mut map = std::collections::HashMap::new();
        map.insert(plain.clone(), exact.clone());
        map.insert(verbatim.clone(), alias.clone());

        assert_eq!(
            collapsed_exact_for_path(&map, &plain).map(|entries| &entries.0),
            Some(&exact.0)
        );

        let mut one_alias = std::collections::HashMap::new();
        one_alias.insert(verbatim, alias.clone());
        assert_eq!(
            collapsed_exact_for_path(&one_alias, &plain).map(|entries| &entries.0),
            Some(&alias.0)
        );

        let query = PathBuf::from(r"C:\ROOT");
        assert!(
            collapsed_exact_for_path(&map, &query).is_none(),
            "multiple folded aliases are ambiguous and must fail closed"
        );
    }

    #[cfg(debug_assertions)]
    mod grant_barrier {
        use super::super::wait_for_grant_release_file;
        use std::time::{Duration, Instant};

        #[test]
        fn existing_release_file_passes_immediately() {
            let tmp = crate::testutil::real_tempdir().expect("tempdir");
            let release = tmp.path().join("release");
            std::fs::write(&release, b"release").unwrap();
            let start = Instant::now();
            wait_for_grant_release_file(&release, Duration::from_millis(1))
                .expect("a pre-existing release file passes even a minimal timeout");
            assert!(
                start.elapsed() < Duration::from_secs(1),
                "a pre-existing release file must not wait out the timeout"
            );
        }

        #[test]
        fn late_release_file_is_observed() {
            let tmp = crate::testutil::real_tempdir().expect("tempdir");
            let release = tmp.path().join("release");
            let writer = std::thread::spawn({
                let release = release.clone();
                move || {
                    std::thread::sleep(Duration::from_millis(150));
                    std::fs::write(release, b"release").unwrap();
                }
            });
            wait_for_grant_release_file(&release, Duration::from_secs(10))
                .expect("a release written during the wait must be observed");
            writer.join().unwrap();
        }

        #[test]
        fn missing_release_file_times_out_naming_the_barrier() {
            let tmp = crate::testutil::real_tempdir().expect("tempdir");
            let release = tmp.path().join("release");
            let timeout = Duration::from_millis(300);
            let start = Instant::now();
            let error = wait_for_grant_release_file(&release, timeout)
                .expect_err("a release file that never appears must time out");
            let elapsed = start.elapsed();
            assert!(
                error.contains(crate::warden::env::WINDOWS_GRANT_BARRIER_ENV),
                "the timeout error must name the barrier control variable: {error}"
            );
            assert!(
                elapsed >= timeout,
                "the wait returned before its timeout: {elapsed:?}"
            );
            assert!(
                elapsed < timeout + Duration::from_secs(5),
                "the wait overran its timeout: {elapsed:?}"
            );
        }
    }
}

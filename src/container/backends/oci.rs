//! The OCI container backend — the existing `run -i --rm` launch
//! expressed through the isolation contract.
//!
//! The container engine keeps owning image build/inspect; this adapter
//! translates a typed [`LaunchSpec`] into `<engine> run` arguments and
//! exposes the spawned CLI child as an [`IsolationHandle`]. The unit it
//! isolates is one container per launch; the substrate-assigned id is
//! recorded through the `--cidfile` the spec carries.

use std::path::PathBuf;

use super::{
    BackendCapabilities, BackendError, IsolationBackend, IsolationCheck, IsolationHandle,
    LaunchSpec, SessionStdio,
};
use crate::container::engine::{BoxFuture, ContainerEngine};
use crate::execution::{IsolationKind, IsolationUnit, TargetOs};

/// The OCI backend's declared capability set: engine-driven `run` on
/// any host OS the engine supports, a Linux guest contract (the
/// embedded `mcp-secure-runner` is a Linux ELF), stdio pipes, host path
/// shares for the policy/log/report channels, termination via the
/// engine CLI, and a unit id recorded through `--cidfile`.
pub(crate) const OCI_CAPABILITIES: BackendCapabilities = BackendCapabilities {
    host_os: &[TargetOs::Linux, TargetOs::MacOs, TargetOs::Windows],
    guest_os: &[TargetOs::Linux],
    oci_image: true,
    argv_command: false,
    stdio_pipes: true,
    terminate: true,
    host_shares: true,
    resource_limits: true,
    observations: &["engine-info", "guest-report-mount", "unit-id-file"],
};

/// `IsolationKind::Container` over a resolved container engine.
pub struct OciBackend {
    /// Shared with the launch handle so its `kill`/`rm`/`inspect`
    /// lifecycle commands also spawn through the bound, identity-
    /// re-verified driver — never a bare program spelling.
    engine: std::sync::Arc<dyn ContainerEngine>,
}

impl OciBackend {
    pub fn new(engine: Box<dyn ContainerEngine>) -> Self {
        Self {
            engine: engine.into(),
        }
    }
}

impl IsolationBackend for OciBackend {
    fn kind(&self) -> IsolationKind {
        IsolationKind::Container
    }

    fn capabilities(&self) -> BackendCapabilities {
        OCI_CAPABILITIES
    }

    fn check<'a>(
        &'a self,
        spec: &'a LaunchSpec,
    ) -> BoxFuture<'a, Result<IsolationCheck, BackendError>> {
        Box::pin(async move {
            // The backend confirms exactly the isolation it implements.
            // A spec for another method — or a combination the OCI runner
            // contract cannot express — refuses rather than degrading.
            if spec.isolation != IsolationKind::Container {
                return Err(BackendError::Unsupported(format!(
                    "the OCI backend cannot provide '{}' isolation",
                    spec.isolation.name()
                )));
            }
            if spec.image.is_none() || spec.command.is_some() {
                return Err(BackendError::Unsupported(
                    "the OCI backend requires an image-defined workload".to_string(),
                ));
            }
            if spec.guest_os != TargetOs::Linux {
                return Err(BackendError::Unsupported(format!(
                    "the OCI launch contract carries a Linux guest entrypoint \
                     (/usr/local/bin/mcp-secure-runner); a {} guest needs its own \
                     backend",
                    spec.guest_os.name()
                )));
            }
            if self.engine.name() == "wslc"
                && spec.guest_arch != crate::execution::TargetArch::host()
            {
                // The wslc session VM runs the host's architecture —
                // the validated contract is Windows x86-64 →
                // linux/amd64 with no binfmt bridge, so a foreign-arch
                // image refuses here rather than dying at exec inside
                // the session.
                return Err(BackendError::Unsupported(format!(
                    "the wslc session VM runs the host's {} architecture — \
                     image architecture '{}' has no emulation bridge in the \
                     validated contract",
                    crate::execution::TargetArch::host().name(),
                    spec.guest_arch.name()
                )));
            }
            let detail = if self.engine.name() == "wslc" {
                // The session VM is shared substrate plumbing, not a
                // per-unit boundary — the record says so rather than
                // letting `unit=container` imply a dedicated VM.
                "engine: wslc (shared session VM — substrate plumbing, unit=container)".to_string()
            } else {
                format!("engine: {}", self.engine.name())
            };
            Ok(IsolationCheck {
                verified: IsolationKind::Container,
                unit: IsolationUnit::Container,
                detail: Some(detail),
            })
        })
    }

    fn launch<'a>(
        &'a self,
        spec: &'a LaunchSpec,
    ) -> BoxFuture<'a, Result<Box<dyn IsolationHandle>, BackendError>> {
        Box::pin(async move {
            let image = spec.image.as_deref().ok_or_else(|| {
                BackendError::Unsupported(
                    "the OCI backend requires an image-defined workload".to_string(),
                )
            })?;
            // On Windows, pin prevention comes before detection: the
            // input files and every ancestor directory are held with
            // read-only sharing from before verification until unit
            // removal is confirmed. The engine and verifier can still read
            // them, but an ordinary write/rename/replace is refused by
            // the filesystem rather than merely observed afterwards.
            #[cfg(windows)]
            let share_guards = super::lock_share_paths(spec)?;
            #[cfg(not(windows))]
            let share_guards = Vec::new();
            // Arm the parent-directory watch before the identity check
            // so the covered window spans verify→mount-resolve entirely
            // — an event on a pinned leaf refuses the launch even when
            // the path itself is back in place by the time a check runs.
            let mut watch = super::begin_share_pin_watch(spec)?;
            // Pinned writable shares (the log mount) are re-opened and
            // identity-checked before their spelling reaches the engine
            // — a replaced path must not be bound into the guest.
            super::verify_share_pins(spec)?;
            let options = spec_run_options(spec);
            let option_refs: Vec<&str> = options.iter().map(String::as_str).collect();
            let removal = UnitRemovalWorker::shared()?;
            let child = self.engine.run(image, &option_refs, true).await?;
            let mut handle = EngineRunHandle::attach_with_share_guards(
                child,
                self.engine.clone(),
                removal,
                spec.unit_id_file.clone(),
                spec.unit_name.clone(),
                None,
                share_guards,
            )
            .await;
            // `attach` can return before the substrate has finished
            // creating the unit, so this drain only covers what already
            // landed; the watch lives on in the handle and drains once
            // more when the session takes stdio — by then the mount has
            // resolved, and a repoint that slipped between the two
            // checks is caught with the same refusal. The second path
            // check here still wins cheaply when a replacement is left
            // in place.
            if let Err(e) = watch.drain().and_then(|()| super::verify_share_pins(spec)) {
                return Err(match handle.cleanup().await {
                    Ok(()) => e,
                    Err(c) => BackendError::CleanupFailed(format!(
                        "{e}; the refused unit could not be proven gone: {c}"
                    )),
                });
            }
            handle.share_watch = Some(watch);
            handle.graceful_signal = self.engine.interrupt_signal();
            Ok(Box::new(handle) as Box<dyn IsolationHandle>)
        })
    }
}

/// Render a share's host path for `-v`. The runner canonicalizes share
/// sources, which on Windows yields verbatim `\\?\C:\…` spellings — the
/// engine's volume parser refuses those (`invalid volume
/// specification`), so the mountable form strips the verbatim prefix
/// (`\\?\C:\…` → `C:\…`, `\\?\UNC\s\…` → `\\s\…`). Non-verbatim paths —
/// and every path on non-Windows hosts — pass through unchanged.
fn host_share_path(host: &std::path::Path) -> String {
    let s = host.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        s.into_owned()
    }
}

/// Render the typed launch spec into `<engine> run` option arguments:
/// one share becomes `-v host:guest[:ro]`, one env pair `-e K=V`, and
/// `unit_id_file` becomes `--cidfile`. The hardened prefix and the
/// trailing image are assembled by
/// [`crate::container::engine::container_run_args`].
///
/// The `--entrypoint` override is part of the spec render, not the
/// prefix: the runner path is the guest contract's
/// ([`crate::container::guest_layout`]) — `/usr/local/bin/…` on Linux,
/// `C:/mcp-secure/…` on Windows — never a literal the launch could
/// point at the wrong guest. A guest OS without a contract renders no
/// override (the backend's `check` already refused it).
pub(crate) fn spec_run_options(spec: &LaunchSpec) -> Vec<String> {
    let mut options = Vec::new();
    if let Some(layout) = crate::container::guest_layout::for_guest_os(spec.guest_os) {
        options.push("--entrypoint".to_string());
        options.push(layout.runner_path.to_string());
    }
    for share in &spec.shares {
        options.push("-v".to_string());
        let mut mount = format!("{}:{}", host_share_path(&share.host), share.guest);
        if !share.writable {
            mount.push_str(":ro");
        }
        options.push(mount);
    }
    for (key, value) in &spec.env {
        options.push("-e".to_string());
        options.push(format!("{key}={value}"));
    }
    // Record the container id so an interrupted run can still remove
    // the container (`--rm` alone only cleans up on a normal exit).
    if let Some(path) = &spec.unit_id_file {
        options.push("--cidfile".to_string());
        options.push(path.display().to_string());
    }
    // The caller-known name: the cidfile only lands after the unit is
    // created, so a cancellation inside that gap needs an identity the
    // host already holds for `rm`/`inspect`.
    if let Some(name) = &spec.unit_name {
        options.push("--name".to_string());
        options.push(name.clone());
    }
    if spec.allow_ptrace {
        options.push("--cap-add".to_string());
        options.push("SYS_PTRACE".to_string());
    }
    options
}

/// Bound on `<engine> rm -f` teardown — the async `cleanup` wait and
/// the last-resort `Drop` give the engine CLI at most this long; a
/// wedged CLI must not stall session teardown or pin the dropping
/// thread.
const RM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Bound on the graceful-signal unwind — the substrate's preferred
/// unit signal (`wslc kill -s SIGINT <unit>`) gets this long to let the
/// workload's own teardown (the runner's interrupted report) finish
/// before the CLI client is killed. A unit that ignores the signal
/// falls through to the hard stop.
const SIGNAL_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// Bound on the post-`rm` removal check — `rm` returning is the engine
/// having *accepted* the delete, not the unit being gone (a timed-out
/// CLI keeps the deletion in flight). `inspect` is polled until it
/// stops resolving the unit; removal is only reported once the id is
/// unresolvable.
const REMOVAL_CONFIRM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Delay before the last-resort worker retries a removal it could not
/// confirm. A job is requeued instead of dropped because it owns the
/// share locks until the unit is proven gone.
const REMOVAL_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(1);

/// Bound on one `inspect` probe during the removal check — a wedged
/// CLI must not stall teardown, so each probe is killed and retried
/// until [`REMOVAL_CONFIRM_TIMEOUT`] elapses.
const INSPECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// How long `take_stdio` waits for proof the unit exists — a published
/// cidfile or a successful inspect — before draining the share watch.
/// The mount resolves during unit creation, so ending the watch
/// without that signal would leave a gap where the spelled path could
/// still be repointed unobserved.
const UNIT_READY_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The launch handle for an engine-driven unit — owns the engine CLI
/// child, the `--cidfile` path, and rm-by-id cleanup. Shared by the
/// backends that drive `<engine> run`: the OCI container path, the
/// kata VM path (`docker run --runtime kata` — the shim names its
/// `sandbox-<id>` VM after the container id the same `--cidfile`
/// records, and `rm -f <id>` tears the VM down identically), and the
/// wslc session-VM container path. On wslc the recorded id is a hex
/// container id the lifecycle commands accept directly — verified on
/// wslc 3.0.1.0 (`kill -s SIGKILL`/`rm -f`/`inspect` by the cidfile id
/// all resolve the unit; an unknown id answers
/// `WSLC_E_CONTAINER_NOT_FOUND`).
pub(crate) struct EngineRunHandle {
    child: tokio::process::Child,
    /// First guest byte consumed to confirm an otherwise ambiguous Apple start.
    pub(super) stdout_prefix: Option<u8>,
    /// The engine the lifecycle commands (`kill`, `rm`, `inspect`)
    /// spawn — an `Arc` so the handle's later teardowns still go
    /// through the bound driver's identity re-verification rather than
    /// reopening a stale program spelling.
    engine: std::sync::Arc<dyn ContainerEngine>,
    removal: &'static UnitRemovalWorker,
    cid_path: Option<PathBuf>,
    unit_id: Option<String>,
    /// The caller-generated `--name` — known before launch, so teardown
    /// can name the unit even when the cidfile id was never published
    /// (cancellation inside the create/publish gap).
    unit_name: Option<String>,
    /// The substrate's preferred unit signal for Ctrl-C teardown —
    /// `Some` sends `<engine> kill -s <sig> <unit>` and gives the unit
    /// [`SIGNAL_GRACE`] to unwind before the CLI client is killed;
    /// `None` leaves the client kill + `rm -f` as the whole stop path.
    pub(crate) graceful_signal: Option<&'static str>,
    /// The launch-window repoint detector for pinned shares —
    /// `take_stdio` drains it once more so a swap landing between
    /// `attach` and actual unit creation still refuses the session.
    pub(crate) share_watch: Option<super::SharePinWatch>,
    /// Windows input/path locks held until the unit is removed (empty on
    /// other hosts). The mounts spell host paths, but these handles keep
    /// the pinned input bytes immutable and their directory resolution
    /// chain unrepointable while the isolated unit exists in this process.
    share_guards: Vec<std::fs::File>,
    #[cfg(windows)]
    pub(super) guarded_owner: Option<guarded_cleanup::GuardedOwner>,
    cleaned: bool,
}

impl EngineRunHandle {
    /// Wrap a spawned `<engine> run` child. With `verified_unit_id`
    /// (Apple's pre-start-inspected unit) that id is authoritative and
    /// no cidfile poll runs; without one, wait briefly for the substrate
    /// to record the id — the `--cidfile` appears when the unit is
    /// created, which races the spawn return. A substrate that never
    /// writes one leaves `unit_id` empty rather than stalling the launch.
    /// Windows launches that hold pinned-share locks must use
    /// [`Self::attach_with_share_guards`] instead.
    pub(crate) async fn attach(
        child: tokio::process::Child,
        engine: std::sync::Arc<dyn ContainerEngine>,
        removal: &'static UnitRemovalWorker,
        cid_path: Option<PathBuf>,
        unit_name: Option<String>,
        verified_unit_id: Option<String>,
    ) -> Self {
        Self::attach_with_share_guards(
            child,
            engine,
            removal,
            cid_path,
            unit_name,
            verified_unit_id,
            Vec::new(),
        )
        .await
    }

    /// [`attach`] with the Windows share locks moved into the handle before
    /// its first await. Cancellation during the cidfile poll therefore drops
    /// a handle that already owns the locks and can hand them to teardown.
    pub(crate) async fn attach_with_share_guards(
        child: tokio::process::Child,
        engine: std::sync::Arc<dyn ContainerEngine>,
        removal: &'static UnitRemovalWorker,
        cid_path: Option<PathBuf>,
        unit_name: Option<String>,
        verified_unit_id: Option<String>,
        share_guards: Vec<std::fs::File>,
    ) -> Self {
        let verified = verified_unit_id.is_some();
        let mut handle = Self {
            child,
            stdout_prefix: None,
            engine,
            removal,
            // An inspected id stays authoritative through cleanup, including
            // if the substrate later rewrites or removes the cidfile.
            cid_path: if verified { None } else { cid_path },
            unit_id: verified_unit_id,
            unit_name,
            graceful_signal: None,
            share_watch: None,
            share_guards,
            #[cfg(windows)]
            guarded_owner: None,
            cleaned: false,
        };
        // A backend-verified id is authoritative: polling the cidfile could
        // only replace it with an unverified substrate spelling. Backends
        // without that proof still use the cidfile as before.
        if !verified {
            handle.wait_for_unit_id().await;
        }
        handle
    }

    /// Bounded poll for the substrate-written unit id — the `--cidfile`
    /// appears when the container is created, which races the spawn
    /// return. A substrate that never writes one yields `None`.
    async fn wait_for_unit_id(&mut self) {
        if self.unit_id.is_some() {
            return;
        }
        let Some(path) = &self.cid_path else {
            return;
        };
        for _ in 0..40 {
            if let Ok(id) = std::fs::read_to_string(path) {
                let id = id.trim().to_string();
                if !id.is_empty() {
                    self.unit_id = Some(id);
                    return;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    }

    /// The recorded unit id, or a fresh read of the id file — used by
    /// cleanup for units whose id only landed after launch returned.
    fn recorded_unit_id(&self) -> Option<String> {
        self.unit_id.clone().or_else(|| {
            self.cid_path.as_ref().and_then(|p| {
                std::fs::read_to_string(p)
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
        })
    }

    /// The identity lifecycle commands name the unit by: the recorded
    /// substrate id when known, else the caller-generated `--name`.
    /// `kill`, `rm`, and `inspect` all resolve an owned name the same
    /// as the recorded id on every engine this handle wraps (verified
    /// on wslc 3.0.1.0), so the name is a complete fallback for the
    /// cancel-before-publish gap.
    fn unit_identity(&self) -> Option<String> {
        self.recorded_unit_id().or_else(|| self.unit_name.clone())
    }

    /// `rm` returning is not removal — a timed-out CLI keeps the
    /// deletion in flight, and an engine that accepted the request can
    /// still leave the unit resolvable. Removal is only confirmed once
    /// the engine confirms the id is absent. Most engines return an
    /// explicit not-found marker. WSLC can return an empty inspect array
    /// and localized stderr; a second query checks its stopped and
    /// running units. An unreachable engine leaves removal unconfirmed.
    async fn confirm_removed(&self, id: &str) -> Result<(), BackendError> {
        let deadline = std::time::Instant::now() + REMOVAL_CONFIRM_TIMEOUT;
        loop {
            let observation = if self.engine.name() == "wslc" {
                let engine = self.engine.clone();
                let id = id.to_owned();
                let mut probe = tokio::task::spawn_blocking(move || {
                    Self::unit_absent_blocking(&id, &*engine, deadline)
                });
                match tokio::time::timeout_at(deadline.into(), &mut probe).await {
                    Ok(Ok(result)) => result,
                    Ok(Err(e)) => Err(format!("inspect task failed: {e}")),
                    Err(_) => {
                        // Cancel if queued. An already-running probe closes both
                        // pipes and reaps its CLI under the same absolute deadline.
                        probe.abort();
                        Err("inspect timed out".to_string())
                    }
                }
            } else {
                self.inspect_absence(id).await
            };
            let unconfirmed = match observation {
                Ok(true) => return Ok(()),
                Ok(false) => None,
                Err(msg) => Some(msg),
            };
            if std::time::Instant::now() >= deadline {
                return Err(BackendError::CleanupFailed(match unconfirmed {
                    Some(msg) => format!(
                        "container unit {id} removal unconfirmed after `rm -f` (inspect: {msg})"
                    ),
                    None => format!("container unit {id} still resolvable after `rm -f`"),
                }));
            }
            tokio::time::sleep(
                (deadline - std::time::Instant::now()).min(std::time::Duration::from_millis(50)),
            )
            .await;
        }
    }

    fn inspect_unit_args<'a>(engine: &dyn ContainerEngine, id: &'a str) -> Vec<&'a str> {
        if engine.name() == "docker" {
            vec!["container", "inspect", id]
        } else {
            vec!["inspect", id]
        }
    }

    async fn inspect_absence(&self, id: &str) -> Result<bool, String> {
        match self.engine.driver_command() {
            // A driver whose identity no longer verifies cannot
            // answer inspect at all — the unit stays unconfirmed.
            Err(e) => Err(format!("inspect failed to run: {e}")),
            Ok(mut cmd) => {
                cmd.args(Self::inspect_unit_args(&*self.engine, id));
                let inspect = crate::container::engine::bounded_cmd_output(&mut cmd, false);
                match tokio::time::timeout(INSPECT_TIMEOUT, inspect).await {
                    // Only a not-found answer proves the unit is gone.
                    Ok(Ok(out))
                        if !out.status.success()
                            && crate::container::common::inspect_error_is_absent(
                                &String::from_utf8_lossy(&out.stderr),
                            ) =>
                    {
                        Ok(true)
                    }
                    Ok(Ok(out)) if !out.status.success() => {
                        let stderr = String::from_utf8_lossy(&out.stderr);
                        let stderr = stderr.trim();
                        Err(if stderr.is_empty() {
                            "inspect exited non-zero".to_string()
                        } else {
                            stderr.to_string()
                        })
                    }
                    // Still resolvable — removal has not landed yet.
                    Ok(Ok(_)) => Ok(false),
                    Ok(Err(e)) => Err(format!("inspect failed to run: {e}")),
                    Err(_) => Err("inspect timed out".to_string()),
                }
            }
        }
    }

    /// Synchronous existence probe for `take_stdio` — `true` only when
    /// `<cli> inspect <id>` exits 0 within [`INSPECT_TIMEOUT`], meaning
    /// the unit provably exists (created, running, or stopped). A
    /// failed, absent, timed-out, or unspawnable probe answers `false`
    /// so the caller keeps waiting instead of trusting an unanswerable
    /// signal.
    fn unit_present_blocking(engine: &dyn ContainerEngine, args: &[&str]) -> bool {
        // An unverifiable or unspawnable driver answers `false` — the
        // caller keeps waiting rather than trusting a substitute.
        let deadline = std::time::Instant::now() + INSPECT_TIMEOUT;
        let Ok(mut cmd) = engine.driver_std_command() else {
            return false;
        };
        let Ok(reaper) = crate::container::engine::ProbeReaper::shared() else {
            return false;
        };
        let Ok(mut inspect) = cmd
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        else {
            return false;
        };
        loop {
            match inspect.try_wait() {
                Ok(Some(status)) => {
                    let _ = inspect.wait();
                    return status.success();
                }
                Ok(None) if std::time::Instant::now() >= deadline => {
                    reaper.kill_and_reap_by(inspect, deadline);
                    return false;
                }
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(25)),
                Err(_) => {
                    reaper.kill_and_reap_by(inspect, deadline);
                    return false;
                }
            }
        }
    }

    fn unit_absent_blocking(
        id: &str,
        engine: &dyn ContainerEngine,
        deadline: std::time::Instant,
    ) -> Result<bool, String> {
        if engine.name() == "wslc" {
            return Self::wslc_unit_absent(engine, id, deadline);
        }
        let out = engine
            .driver_std_command()
            .and_then(|cmd| {
                crate::container::engine::removal_cli_output(
                    cmd,
                    &Self::inspect_unit_args(engine, id),
                    deadline.min(std::time::Instant::now() + INSPECT_TIMEOUT),
                )
            })
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            return Ok(false);
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        if crate::container::common::inspect_error_is_absent(&stderr) {
            return Ok(true);
        }
        Err(format!("inspect exited {}: {}", out.status, stderr.trim()))
    }

    /// WSLC 3.0.5 returns exit 1, an empty JSON array, and localized
    /// diagnostics for an absent unit. Confirm the identity against a
    /// separate inventory before accepting that ambiguous inspect result.
    fn wslc_unit_absent(
        engine: &dyn ContainerEngine,
        id: &str,
        deadline: std::time::Instant,
    ) -> Result<bool, String> {
        let cmd = engine.driver_std_command().map_err(|e| e.to_string())?;
        let inspect_deadline = deadline.min(std::time::Instant::now() + INSPECT_TIMEOUT);
        let out =
            crate::container::engine::removal_cli_output(cmd, &["inspect", id], inspect_deadline)
                .map_err(|e| format!("inspect failed: {e}"))?;
        if out.status.success() {
            return Ok(false);
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        if crate::container::common::inspect_error_is_absent(&stderr) {
            return Ok(true);
        }
        if out.status.code() != Some(1) || out.stdout.trim_ascii() != b"[]" {
            return Err(format!("inspect exited {}: {}", out.status, stderr.trim()));
        }
        // The cidfile supplies a full ID; the other supported identity is
        // the generated --name. Bound inventory size even on a busy session.
        let filter = if id.len() == 64 && id.bytes().all(|c| c.is_ascii_hexdigit()) {
            format!("id={id}")
        } else if id.starts_with("mcp-writ-") {
            format!("name={id}")
        } else {
            return Err("unknown unit identity".into());
        };
        let out = crate::container::engine::removal_cli_output(
            engine.driver_std_command().map_err(|e| e.to_string())?,
            &[
                "list",
                "--all",
                "--no-trunc",
                "--format",
                "json",
                "--filter",
                &filter,
            ],
            deadline,
        )
        .map_err(|e| format!("inventory failed: {e}"))?;
        if !out.status.success() || !out.stderr.trim_ascii().is_empty() {
            return Err(format!(
                "inventory exited {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        std::str::from_utf8(&out.stdout)
            .ok()
            .and_then(|rows| wslc_inventory_omits(rows, id))
            .ok_or_else(|| "invalid WSLC inventory".into())
    }
}

impl IsolationHandle for EngineRunHandle {
    fn unit_id(&self) -> Option<String> {
        // Read through to the id file — a `--cidfile` that landed after
        // launch's bounded poll still reports the real unit id.
        self.recorded_unit_id()
    }

    fn take_stdio(&mut self) -> Result<SessionStdio, BackendError> {
        // The mount resolves while the unit is created, which races
        // `attach`'s return — end the launch-window watch only once the
        // unit provably exists (a published cidfile, or an inspect that
        // resolves it), bounded by [`UNIT_READY_WAIT`]. A spec without
        // a unit identity can never produce that signal and is refused
        // outright. Then the final drain runs: a repoint that slipped
        // between `attach` and create still refuses before the first
        // byte flows — the driver's error path runs the usual cleanup.
        // A spec with no unit identity at all can never produce the
        // signal — refuse upfront; a cidfile-only spec still can (the
        // daemon may publish it inside this window), so it polls on.
        if self.unit_id.is_none() && self.cid_path.is_none() && self.unit_name.is_none() {
            return Err(BackendError::LaunchFailed(
                "container unit has no trackable identity — its mount cannot be proven resolved"
                    .into(),
            ));
        }
        let deadline = std::time::Instant::now() + UNIT_READY_WAIT;
        loop {
            if self.recorded_unit_id().is_some() {
                break;
            }
            if let Some(name) = &self.unit_name
                && Self::unit_present_blocking(
                    &*self.engine,
                    &Self::inspect_unit_args(&*self.engine, name),
                )
            {
                break;
            }
            if std::time::Instant::now() >= deadline {
                return Err(BackendError::LaunchFailed(format!(
                    "container unit was not observable within {}s — the share mount cannot be proven resolved",
                    UNIT_READY_WAIT.as_secs()
                )));
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        if let Some(watch) = &mut self.share_watch {
            watch.drain()?;
        }
        let stdin =
            self.child.stdin.take().ok_or_else(|| {
                BackendError::LaunchFailed("container stdin was not captured".into())
            })?;
        let stdout = self.child.stdout.take().ok_or_else(|| {
            BackendError::LaunchFailed("container stdout was not captured".into())
        })?;
        Ok(SessionStdio {
            stdin: Box::new(stdin),
            stdout: match self.stdout_prefix.take() {
                Some(byte) => Box::new(tokio::io::AsyncReadExt::chain(
                    std::io::Cursor::new([byte]),
                    stdout,
                )),
                None => Box::new(stdout),
            },
        })
    }

    fn wait_exit(&mut self) -> BoxFuture<'_, Result<i32, BackendError>> {
        Box::pin(async move {
            let status = self.child.wait().await.map_err(|e| {
                BackendError::LaunchFailed(format!("failed to wait for container: {e}"))
            })?;
            Ok(status.code().unwrap_or(1))
        })
    }

    fn terminate(&mut self) -> BoxFuture<'_, Result<(), BackendError>> {
        Box::pin(async move {
            // A substrate whose unit survives its CLI client's death —
            // wslc's session-VM units — gets the graceful unit signal
            // first so the workload's own teardown (the runner's
            // interrupted report) still runs; then the usual client
            // kill + rm-by-id hard stop applies. The wslc `kill`
            // accepts the cidfile-recorded id the same as the owned
            // `--name` (verified on wslc 3.0.1.0). Signal or wait
            // failures never gate: the hard stop always follows.
            if let Some(signal) = self.graceful_signal
                && let Some(unit) = self.unit_identity()
                && let Ok(mut cmd) = self.engine.driver_command()
            {
                cmd.args(["kill", "-s", signal, &unit]);
                let sig = crate::container::engine::bounded_cmd_output(&mut cmd, false);
                let _ = tokio::time::timeout(RM_TIMEOUT, sig).await;
                let _ = tokio::time::timeout(SIGNAL_GRACE, self.child.wait()).await;
            }
            // Killing the engine CLI leaves the container itself running
            // under the daemon — `cleanup` removes it by the recorded id.
            match self.child.kill().await {
                // An already-exited child is not a terminate failure.
                Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => Ok(()),
                other => other.map_err(BackendError::Io),
            }
        })
    }

    fn cleanup(&mut self) -> BoxFuture<'_, Result<(), BackendError>> {
        Box::pin(async move {
            if self.cleaned {
                return Ok(());
            }
            #[cfg(windows)]
            if let Some(owner) = &mut self.guarded_owner {
                owner.cleanup().await?;
                self.share_guards.clear();
                self.cleaned = true;
                return Ok(());
            }
            // Terminate the engine CLI first — a launch that failed
            // before a unit id was recorded still leaves the CLI child
            // running. Idempotent when `terminate` already killed it.
            let _ = self.child.start_kill();
            // Recheck publication once the client is stopped: the
            // cidfile may land only when the daemon finishes creating
            // the unit, which races the client's death. The caller-known
            // `--name` covers a unit whose id never publishes at all.
            self.wait_for_unit_id().await;
            let Some(id) = self.unit_identity() else {
                // No identity at all means nothing to `rm` or `inspect`
                // — removal cannot be proven, so this is an error and
                // `cleaned` stays false for `Drop` to retry.
                return Err(BackendError::CleanupFailed(
                    "no container unit identity recorded (cidfile unpublished, \
                     no --name); a detached unit may still be running"
                        .to_string(),
                ));
            };
            // Bound the wait on the engine CLI — a timed-out `rm`
            // keeps running detached, so the unit is still released.
            // An unverifiable driver cannot run the removal; the
            // confirm below then fails closed rather than trusting a
            // substitute.
            if let Ok(mut cmd) = self.engine.driver_command() {
                cmd.args(["rm", "-f", &id]);
                let rm = crate::container::engine::bounded_cmd_output(&mut cmd, false);
                let _ = tokio::time::timeout(RM_TIMEOUT, rm).await;
            }
            // Removal is only reported once `inspect` stops resolving
            // the unit — a still-resolvable id is a cleanup failure the
            // caller hears about, and `cleaned` stays false so `Drop`
            // retries the teardown rather than leaking the unit. The
            // pathname/content locks are released only after that proof;
            // on failure they stay owned for a retry or worker handoff.
            match self.confirm_removed(&id).await {
                Ok(()) => {
                    self.share_guards.clear();
                    self.cleaned = true;
                    Ok(())
                }
                Err(e) => Err(e),
            }
        })
    }
}

/// Locks for a unit whose identity never became known cannot be released
/// on a schedule: with nothing to `rm` or `inspect`, removal can never be
/// proven. Retaining them for the process lifetime is the fail-closed
/// residue of that already-erroring teardown path.
#[cfg(windows)]
static UNTRACKABLE_SHARE_GUARDS: std::sync::Mutex<Vec<std::fs::File>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(windows)]
fn retain_untrackable_share_guards(guards: Vec<std::fs::File>) {
    if !guards.is_empty() {
        UNTRACKABLE_SHARE_GUARDS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(guards);
    }
}

/// Cancellation hands the bound engine, unit identity, and share locks to
/// a worker independent of the runtime which drove the session.
impl Drop for EngineRunHandle {
    fn drop(&mut self) {
        if self.cleaned {
            return;
        }
        #[cfg(windows)]
        if self.guarded_owner.is_some() {
            let _ = self.child.start_kill();
            // Closing the lease releases the pre-established owner to do
            // identity-bound cleanup. It already holds the original locks.
            return;
        }
        let _ = self.child.start_kill();
        let id = self.unit_identity();
        if id.is_none() {
            tracing::warn!(
                "container unit identity never recorded (cidfile unpublished, \
                 no --name) — a detached engine unit may be running"
            );
        }
        let share_guards = std::mem::take(&mut self.share_guards);
        if let Some(id) = id {
            self.removal
                .schedule_with_share_guards(self.engine.clone(), id, share_guards);
        } else {
            #[cfg(windows)]
            retain_untrackable_share_guards(share_guards);
        }
    }
}

/// Process-owned queue: a cancelled owner can hand off its unit even
/// during launch runtime shutdown. I/O runs outside the queue lock.
pub(crate) struct UnitRemovalWorker {
    jobs: std::sync::Mutex<std::collections::VecDeque<UnitRemoval>>,
    ready: std::sync::Condvar,
}

static PENDING_REMOVALS: std::sync::Mutex<usize> = std::sync::Mutex::new(0);
static REMOVALS_COMPLETE: std::sync::Condvar = std::sync::Condvar::new();

/// Includes jobs already dequeued by the worker and detached Apple creates
/// that can still hand off a removal after their caller was cancelled.
pub fn wait_for_pending_unit_removals() {
    // Include a cancelled Apple create (30s), its cleanup, and the fallback.
    if !drain_removals(std::time::Duration::from_secs(60)) {
        eprintln!("timed out waiting for container teardown; unit removal remains unconfirmed");
    }
}

fn drain_removals(timeout: std::time::Duration) -> bool {
    let count = PENDING_REMOVALS.lock().unwrap_or_else(|e| e.into_inner());
    let (count, _) = REMOVALS_COMPLETE
        .wait_timeout_while(count, timeout, |n| *n != 0)
        .unwrap_or_else(|e| e.into_inner());
    *count == 0
}

pub(super) struct PendingUnitRemoval;

impl PendingUnitRemoval {
    pub(super) fn register() -> Self {
        *PENDING_REMOVALS.lock().unwrap_or_else(|e| e.into_inner()) += 1;
        Self
    }
}

impl Drop for PendingUnitRemoval {
    fn drop(&mut self) {
        let mut count = PENDING_REMOVALS.lock().unwrap_or_else(|e| e.into_inner());
        *count -= 1;
        if *count == 0 {
            REMOVALS_COMPLETE.notify_all();
        }
    }
}

struct UnitRemoval {
    engine: std::sync::Arc<dyn ContainerEngine>,
    id: String,
    retry_at: std::time::Instant,
    // Fields drop in declaration order: the locks close before the
    // pending count is released, so a drain can never observe completion
    // while this job's guards are still being dropped.
    _share_guards: Vec<std::fs::File>,
    _pending: PendingUnitRemoval,
}

impl UnitRemovalWorker {
    pub(super) fn shared() -> std::io::Result<&'static Self> {
        static WORKER: UnitRemovalWorker = UnitRemovalWorker {
            jobs: std::sync::Mutex::new(std::collections::VecDeque::new()),
            ready: std::sync::Condvar::new(),
        };
        static STARTED: std::sync::Mutex<bool> = std::sync::Mutex::new(false);
        let mut started = STARTED.lock().unwrap_or_else(|e| e.into_inner());
        if !*started {
            std::thread::Builder::new()
                .name("container-unit-removal".into())
                .spawn(|| WORKER.run())?;
            *started = true;
        }
        Ok(&WORKER)
    }

    pub(super) fn schedule(&self, engine: std::sync::Arc<dyn ContainerEngine>, id: String) {
        self.schedule_with_share_guards(engine, id, Vec::new());
    }

    fn schedule_with_share_guards(
        &self,
        engine: std::sync::Arc<dyn ContainerEngine>,
        id: String,
        share_guards: Vec<std::fs::File>,
    ) {
        self.enqueue(UnitRemoval {
            engine,
            id,
            retry_at: std::time::Instant::now(),
            _share_guards: share_guards,
            _pending: PendingUnitRemoval::register(),
        });
    }

    /// Insert in retry-time order so an immediate teardown is not stuck
    /// behind a job waiting out its retry delay.
    fn enqueue(&self, job: UnitRemoval) {
        let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        let position = jobs
            .iter()
            .position(|queued| queued.retry_at > job.retry_at)
            .unwrap_or(jobs.len());
        jobs.insert(position, job);
        drop(jobs);
        self.ready.notify_one();
    }

    fn next_job(&self) -> UnitRemoval {
        let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let Some(front) = jobs.front() else {
                jobs = self.ready.wait(jobs).unwrap_or_else(|e| e.into_inner());
                continue;
            };
            let delay = front
                .retry_at
                .saturating_duration_since(std::time::Instant::now());
            if delay.is_zero() {
                return jobs
                    .pop_front()
                    .expect("the queue is nonempty under the lock");
            }
            let (guard, _) = self
                .ready
                .wait_timeout(jobs, delay)
                .unwrap_or_else(|e| e.into_inner());
            jobs = guard;
        }
    }

    fn run(&self) {
        loop {
            let mut job = self.next_job();
            let removed = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                EngineRunHandle::remove_unit_blocking(&*job.engine, &job.id)
            })) {
                Ok(removed) => removed,
                Err(_) => {
                    tracing::error!("container unit {} removal worker panicked", job.id);
                    false
                }
            };
            if removed {
                continue;
            }
            // Dropping the job would release its share locks while removal
            // is unproven. Keep ownership in the queue and retry instead.
            job.retry_at = std::time::Instant::now() + REMOVAL_RETRY_DELAY;
            self.enqueue(job);
        }
    }
}

/// Remove a container no handle owns any more. `true` once it is proven
/// absent.
#[cfg(unix)]
pub(crate) fn remove_unit(engine: &dyn ContainerEngine, unit: &str) -> bool {
    EngineRunHandle::remove_unit_blocking(engine, unit)
}

impl EngineRunHandle {
    /// Bounded synchronous removal for an owner dropped during an async
    /// operation, both before and after the unit has an attached CLI.
    fn remove_unit_blocking(engine: &dyn ContainerEngine, id: &str) -> bool {
        let deadline = std::time::Instant::now() + RM_TIMEOUT + REMOVAL_CONFIRM_TIMEOUT;
        let mut remove = true;
        while std::time::Instant::now() < deadline {
            if remove {
                let cmd = match engine.driver_std_command() {
                    Ok(cmd) => cmd,
                    Err(e) => {
                        tracing::warn!(
                            "container unit {id} teardown failed driver verification: {e}"
                        );
                        return false;
                    }
                };
                // An inconclusive inspect can suppress another rm only if the
                // daemon acknowledged this deletion. Absence still needs proof.
                remove = !crate::container::engine::removal_cli_output(
                    cmd,
                    &["rm", "-f", id],
                    deadline.min(std::time::Instant::now() + RM_TIMEOUT),
                )
                .is_ok_and(|out| out.status.success());
            }
            match Self::unit_absent_blocking(id, engine, deadline) {
                Ok(true) => return true,
                Ok(false) => remove = true,
                Err(_) => {}
            }
            std::thread::sleep(
                deadline
                    .saturating_duration_since(std::time::Instant::now())
                    .min(std::time::Duration::from_millis(100)),
            );
        }
        tracing::warn!("container unit {id} removal remained unconfirmed at the teardown deadline");
        false
    }
}

/// WSLC emits one JSON object per container and no records for an empty
/// session. Both columns must be present on every row, including stopped units.
fn wslc_inventory_omits(rows: &str, unit: &str) -> Option<bool> {
    if unit.is_empty() {
        return None;
    }
    let mut absent = true;
    for row in rows.lines() {
        let record = nojson::RawJson::parse(row).ok()?;
        let field = |key| {
            record
                .value()
                .to_member(key)
                .ok()?
                .optional()?
                .to_unquoted_string_str()
                .ok()
        };
        let id = field("ID")?;
        if id.len() != 64 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        absent &= !id.starts_with(unit);
        for name in field("Names")?.split(',') {
            let name = name.trim().trim_start_matches('/');
            if name.is_empty() {
                return None;
            }
            absent &= name != unit;
        }
    }
    Some(absent)
}

#[cfg(windows)]
pub(super) mod guarded_cleanup;
#[cfg(test)]
mod tests;

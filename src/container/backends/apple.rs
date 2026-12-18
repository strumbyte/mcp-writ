//! The Apple `container` backend — `IsolationKind::AppleContainer`
//! provided through Apple's `container` CLI on macOS.
//!
//! Scope is deliberately the configuration PR-18 validated on real
//! hardware (`docs/validation/apple-container.md`): a **macOS 26+
//! Apple Silicon host**, Apple's `container` CLI on PATH (the validated
//! line is 1.5.x), the `container-apiserver` service running, and a
//! **Linux/arm64** OCI image workload. `container run` boots one
//! Virtualization.framework VM per unit — the isolation unit is the VM;
//! the recorded unit id is the container id the `--cidfile` captures
//! and the `container-runtime-linux --uuid <id>` process is named
//! after, so the shared `EngineRunHandle`'s `--cidfile`/`rm -f`
//! teardown applies unchanged.
//!
//! Nothing falls back: a missing CLI, a stopped service, an
//! unvalidated version, a non-Linux/foreign-arch image, or a missing
//! guest kernel all refuse before launch — never a silent `runc`
//! container, never a native run. amd64 images are refused rather than
//! launched under Rosetta translation: translation is emulation, not
//! the validated boundary.

use super::oci::{EngineRunHandle, PendingUnitRemoval, UnitRemovalWorker};
use super::{
    BackendCapabilities, BackendError, IsolationBackend, IsolationCheck, IsolationHandle,
    LaunchSpec,
};
use crate::container::engine::{BoxFuture, ContainerEngine, EngineError, bounded_cmd_output};
use crate::execution::{IsolationKind, IsolationUnit, TargetArch, TargetOs};

mod prereq;

pub(crate) use prereq::{ApplePrereqFailure, prereq_remediation, probe};

/// The substrate driver CLI — Apple's `container` tool, a literal
/// `container` binary on PATH. It is not a container *engine*: there is
/// no daemon in the docker sense — `container run` asks
/// `container-apiserver` to boot one Virtualization.framework Linux VM
/// per unit.
pub(crate) const APPLE_CLI: &str = "container";

/// The per-unit runtime process the substrate spawns — one
/// `container-runtime-linux --uuid <id>` process per running VM;
/// recorded in diagnostics as the VM evidence.
const APPLE_RUNTIME_NAME: &str = "container-runtime-linux";

/// The apiserver identity `container system status` must report —
/// proof the CLI on PATH is driving Apple's service and not a
/// lookalike binary of the same name.
const APPLE_SERVER_APP: &str = "container-apiserver";

/// The validated `container` CLI/apiserver line — the 1.5.x series this
/// backend was built and exercised against
/// (docs/validation/apple-container.md). A different major version is
/// unvalidated: it refuses rather than assuming flag/JSON compatibility.
const SUPPORTED_MAJOR: u64 = 1;
const MIN_MINOR: u64 = 5;

/// Minimum macOS major the substrate supports — `container` requires
/// macOS 26 (Tahoe); `system status` reports the host as
/// `"Version 26.x.y (Build …)"`.
const MIN_MACOS_MAJOR: u64 = 26;

/// Bound on each `container system …` probe call — a wedged apiserver
/// must not stall `check`/`plan` indefinitely.
const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The apple backend's declared capability set: a macOS host only (the
/// Virtualization.framework substrate is Apple-only), the same Linux
/// guest contract as the OCI path (`mcp-secure-runner` is a Linux ELF),
/// stdio pipes over an attached `container run -i` (the substrate has
/// no detached stdio path — `run -d` closes the workload's stdin), host
/// path shares, termination via `container rm -f`, and the `--cidfile`
/// unit-id record. The guest kernel — and therefore the Landlock/seccomp
/// ABIs the in-guest runner applies — is pinned by the installation's
/// recorded kernel, which the host cannot re-point per launch.
pub(crate) const APPLE_CAPABILITIES: BackendCapabilities = BackendCapabilities {
    host_os: &[TargetOs::MacOs],
    guest_os: &[TargetOs::Linux],
    oci_image: true,
    argv_command: false,
    stdio_pipes: true,
    terminate: true,
    host_shares: true,
    resource_limits: true,
    observations: &[
        "system-status",
        "system-properties",
        "guest-report-mount",
        "unit-id-file",
    ],
};

/// The `container` CLI driver — the apple backend's substrate access.
///
/// This is *not* an OCI engine: `build` is refused (the product
/// contract launches pre-built images — `container build` exists on
/// the CLI but is not wired into this launch contract), `inspect`
/// returns Apple's own record shape (`variants[]` — parsed by
/// `inspect::parse_inspect_json`), and `info` is
/// `container system status --format json`.
pub struct AppleContainerEngine {
    /// The driver bound at [`AppleContainerEngine::resolve`] — the
    /// validated canonical path *plus* the pinned file identity. Every
    /// subprocess re-verifies that identity before spawning, so a
    /// binary replaced after resolution fails closed rather than
    /// running under the resolved name.
    exe: crate::trusted_path::BoundDriver,
}

/// A missing record requires an explicit absence answer from the bound CLI.
async fn inspect_unit(engine: &dyn ContainerEngine, unit: &str) -> Result<Option<Vec<u8>>, String> {
    let mut inspect = engine
        .driver_command()
        .map_err(|e| format!("cannot build the unit inspection command: {e}"))?;
    inspect.args(["inspect", unit]);
    let check = bounded_cmd_output(&mut inspect, true);
    let check = tokio::time::timeout(std::time::Duration::from_secs(5), check)
        .await
        .map_err(|_| "unit inspection timed out".to_string())?
        .map_err(|e| format!("unit inspection failed: {e}"))?;
    if check.status.success() {
        return Ok(Some(check.stdout));
    }
    if crate::container::common::inspect_error_is_absent(&String::from_utf8_lossy(&check.stderr)) {
        return Ok(None);
    }
    let stderr = String::from_utf8_lossy(&check.stderr);
    Err(format!(
        "unit inspection did not prove absence: {}",
        stderr.trim()
    ))
}

/// Removal of a created unit whose verification or start failed before an
/// [`EngineRunHandle`] existed to own teardown. `Ok` means a forced removal
/// completed and the unit no longer resolves; every failure, timeout, or
/// inconclusive inspection is an error so the caller cannot leak it silently.
async fn remove_created_unit(engine: &dyn ContainerEngine, unit: &str) -> Result<(), String> {
    let mut cmd = engine
        .driver_command()
        .map_err(|e| format!("cannot build the unit-removal command: {e}"))?;
    cmd.args(["rm", "-f", unit]);
    let rm = bounded_cmd_output(&mut cmd, false);
    let rm = tokio::time::timeout(std::time::Duration::from_secs(10), rm)
        .await
        .map_err(|_| "unit removal timed out".to_string())?
        .map_err(|e| format!("unit removal command failed: {e}"))?;
    if !rm.status.success() {
        // `rm` may itself report the already-removed unit as absent; only an
        // inspect-shaped absence answer proves that fact. Otherwise preserve
        // the removal failure rather than treating an unanswerable cleanup as
        // success.
        if matches!(inspect_unit(engine, unit).await, Ok(None)) {
            return Ok(());
        }
        return Err(format!(
            "unit removal failed: {}",
            String::from_utf8_lossy(&rm.stderr)
        ));
    }
    match inspect_unit(engine, unit).await? {
        None => Ok(()),
        Some(_) => Err("the unit still resolves after removal".to_string()),
    }
}

/// Apple's freshly created unit is already inspectable but stopped. Its
/// start date is set after the init process starts and survives normal stop.
fn was_started(record: &[u8]) -> Option<bool> {
    let json = nojson::RawJson::parse(std::str::from_utf8(record).ok()?).ok()?;
    let unit = json.value().to_array().ok()?.next()?;
    let status = unit.to_member("status").ok()?.required().ok()?;
    let state = status
        .to_member("state")
        .ok()?
        .required()
        .ok()?
        .to_unquoted_string_str()
        .ok()?;
    if state == "running" {
        return Some(true);
    }
    if state != "stopped" {
        return None;
    }
    let Some(started) = status.to_member("startedDate").ok()?.optional() else {
        return Some(false);
    };
    // Apple's inspect encoder uses ISO 8601 UTC, with seconds precision.
    static START_DATE: std::sync::LazyLock<regex_lite::Regex> = std::sync::LazyLock::new(|| {
        regex_lite::Regex::new(r"^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z$").unwrap()
    });
    START_DATE
        .is_match(&started.to_unquoted_string_str().ok()?)
        .then_some(true)
}

/// Distinguish an attached client that failed to start the stopped unit from
/// a workload whose output and exit code are already waiting in the pipes.
async fn confirm_attached_start(
    engine: &dyn ContainerEngine,
    unit: &str,
    child: &mut tokio::process::Child,
) -> Result<Option<u8>, BackendError> {
    // Start may include a cold VM boot. A failing client is re-inspected
    // after exit so a read racing the final state transition cannot reject
    // a legitimate short-lived workload.
    use tokio::time::{Duration, Instant, sleep_until, timeout_at};
    let mut deadline = Instant::now() + Duration::from_secs(120);
    let timeout =
        || BackendError::LaunchFailed("timed out confirming attached container startup".into());
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(timeout());
        }
        let exit = child.try_wait()?;
        if exit.is_some() {
            // A transient service error can outlast the attached process.
            // Leave its pipes untouched until the retained record answers.
            deadline = deadline.min(now + Duration::from_secs(10));
        }
        match timeout_at(deadline, inspect_unit(engine, unit))
            .await
            .map_err(|_| timeout())?
        {
            Ok(Some(bytes)) => match (was_started(&bytes), exit) {
                (Some(true), _) => return Ok(None),
                (Some(false), Some(status)) => {
                    // A service restart reloads stopped snapshots without a
                    // start date. Attached start returns success only after
                    // waiting for init. Its progress and errors go to stderr,
                    // so a workload byte is also positive startup evidence.
                    if status.success() {
                        return Ok(None);
                    }
                    if let Some(stdout) = child.stdout.as_mut() {
                        use tokio::io::AsyncReadExt;
                        let mut byte = [0];
                        if matches!(
                            timeout_at(deadline, stdout.read(&mut byte)).await,
                            Ok(Ok(1))
                        ) {
                            return Ok(Some(byte[0]));
                        }
                    }
                    return Err(BackendError::LaunchFailed(
                        "attached container start exited before guest startup was confirmed: unit did not record a start".into()
                    ));
                }
                _ => {}
            },
            Ok(None) => {
                return Err(BackendError::LaunchFailed(format!(
                    "created unit {unit} disappeared before guest startup was confirmed"
                )));
            }
            Err(_) => {}
        }
        sleep_until(deadline.min(Instant::now() + Duration::from_millis(50))).await;
    }
}

/// Owns the stopped unit until its attached session takes over teardown.
struct CreatedUnit {
    engine: std::sync::Arc<dyn ContainerEngine>,
    removal: &'static UnitRemovalWorker,
    id: String,
    owned: bool,
    _pending: PendingUnitRemoval,
}

impl CreatedUnit {
    async fn create(
        engine: std::sync::Arc<dyn ContainerEngine>,
        image: String,
        options: Vec<String>,
    ) -> Result<Self, BackendError> {
        // Registration can complete at the service after the caller cancels.
        // Let create settle (including its deadline/partial-registration
        // cleanup) and return an owner, even if nobody still awaits its id.
        // A blocking task with its own I/O driver can finish this work while
        // the caller's runtime shuts down. No workload is started here.
        let removal = UnitRemovalWorker::shared()?;
        let pending = PendingUnitRemoval::register();
        tokio::task::spawn_blocking(move || -> Result<Self, EngineError> {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let options: Vec<&str> = options.iter().map(String::as_str).collect();
            let id = runtime.block_on(engine.create_unit(&image, &options))?;
            Ok(Self {
                engine,
                removal,
                id,
                owned: true,
                _pending: pending,
            })
        })
        .await
        .map_err(|e| BackendError::LaunchFailed(format!("container create task failed: {e}")))?
        .map_err(Into::into)
    }

    async fn fail(mut self, primary: BackendError) -> BackendError {
        match remove_created_unit(&*self.engine, &self.id).await {
            Ok(()) => {
                self.owned = false;
                primary
            }
            Err(e) => BackendError::CleanupFailed(format!(
                "{primary}; the created unit could not be proven gone: {e}"
            )),
        }
    }
}

impl Drop for CreatedUnit {
    fn drop(&mut self) {
        if self.owned {
            self.removal.schedule(self.engine.clone(), self.id.clone());
        }
    }
}

impl AppleContainerEngine {
    /// Resolve `container` to a bound executable — the one moment PATH
    /// is consulted, under the administrator provenance class: a hit
    /// in a caller-managed directory refuses rather than falling
    /// through (the same-name shadow is the substitution this
    /// resolution exists to close), and `MCP_WRIT_CONTAINER_EXE`
    /// supplies an explicit path instead.
    pub fn resolve() -> Result<Self, EngineError> {
        let exe = crate::trusted_path::resolve_cli(APPLE_CLI).map_err(EngineError::NotAvailable)?;
        Ok(Self { exe })
    }
}

/// Resolve the substrate driver — Apple's `container` CLI resolved to
/// a trusted path, or a `NotAvailable` refusal. Never silently selects
/// another tool: this backend launches through Apple's CLI only.
pub(crate) fn resolve_engine() -> Result<Box<dyn ContainerEngine>, EngineError> {
    crate::container::engine::try_engine(AppleContainerEngine::resolve()?)
}

/// `container run` arguments for a launch, excluding the driver name —
/// the same hardened launch contract as the OCI path (attached stdio,
/// `--rm` self-removal, cleared channel env) rendered for the Apple
/// CLI's own flag set; the runner `--entrypoint` arrives with the spec
/// options, whose render owns the guest-contract path. There is no
/// `--no-healthcheck` here — docker-specific flags are not carried over
/// blindly, and no docker-only hardening flag is silently skipped
/// without reason: Apple's CLI has no healthcheck concept to disable.
pub(crate) fn apple_run_args(options: &[String], image: &str) -> Vec<String> {
    apple_args(&["run", "-i", "--rm"], options, image)
}

fn apple_args(prefix: &[&str], options: &[String], image: &str) -> Vec<String> {
    let mut args: Vec<String> = prefix.iter().map(|s| (*s).to_owned()).collect();
    args.extend([
        // No `--entrypoint` here — the spec options carry the guest
        // contract's runner path (`backends::oci::spec_run_options`).
        "-e".to_string(),
        "MCP_WRIT_ENV=".to_string(),
        "-e".to_string(),
        "MCP_WRIT_SKIP_SANDBOX=".to_string(),
        "-e".to_string(),
        "MCP_WRIT_SERVER=".to_string(),
        // Clear an image-baked fail-on override: the runner resolves its
        // startup-failure policy from the process environment.
        "-e".to_string(),
        "MCP_WRIT_FAIL_ON=".to_string(),
        // Clear an image-baked launch correlation ID: a guest audit event
        // must correlate with the host launch that spawned it, never with
        // a value baked into the image.
        "-e".to_string(),
        "MCP_WRIT_LAUNCH_ID=".to_string(),
        // Clear an image-baked report redirect target: the guest report
        // channel is only the host-mounted directory `options` re-sets.
        "-e".to_string(),
        format!("{}=", crate::container::guest_report::REPORT_OUT_ENV),
        // Clear an image-baked probe flag: an empty value never triggers
        // the guest ABI probe, so this cannot divert a production launch.
        "-e".to_string(),
        format!(
            "{}=",
            crate::container::guest_report::PROBE_LANDLOCK_ABI_ENV
        ),
        // Clear an image-baked frame-cap override — the guest Auditor's
        // bound is the host launch's `options` value, not the image's.
        "-e".to_string(),
        "MCP_WRIT_MAX_FRAME_BYTES=".to_string(),
    ]);
    // Same reasoning as `container_run_args`: the channel path vars must
    // not survive into the workload's environment from a baked image ENV.
    // The downgrade/boundary knobs and the host-native approval digest are
    // cleared the same way — only the launch's explicit settings may arm
    // them, and host policy provenance never becomes guest authority.
    for var in [
        crate::container::guest_layout::LINUX.policy_path_env,
        crate::container::guest_layout::LINUX.audit_dir_env,
        crate::container::guest_layout::LINUX.temp_dir_env,
        "MCP_WRIT_ALLOW_REPLACEABLE_PATHS",
        crate::policy::authority::POLICY_APPROVAL_SHA256_ENV,
        "MCP_WRIT_SHARE_ROOTS",
    ] {
        args.push("-e".to_string());
        args.push(format!("{var}="));
    }
    args.extend(options.iter().cloned());
    args.push(image.to_string());
    args
}

/// `container create` arguments for the same launch. Apple's CLI accepts
/// the run contract's process/resource/management flags on `create` too;
/// Keep the inspected unit record until explicit teardown. A guest that
/// exits before the first status poll still leaves its recorded start date.
pub(crate) fn apple_create_args(options: &[String], image: &str) -> Vec<String> {
    apple_args(&["create", "-i"], options, image)
}

/// `container run` options for an apple launch: the `--platform` pin
/// first — it keeps the launched VM on the validated native boundary
/// (an unpinned multi-arch image could otherwise resolve a foreign
/// arch the substrate would boot under Rosetta translation) — then the
/// shared spec options (shares, env, `--cidfile`).
pub(crate) fn run_options(spec: &LaunchSpec) -> Vec<String> {
    let mut options = vec![
        "--platform".to_string(),
        format!("linux/{}", spec.guest_arch.oci_name()),
    ];
    options.extend(super::oci::spec_run_options(spec));
    options
}

/// `IsolationKind::AppleContainer` over the `container` CLI driver —
/// one Virtualization.framework Linux VM per launched unit.
pub struct AppleContainerBackend {
    /// Shared with the launch handle so its `kill`/`rm`/`inspect`
    /// lifecycle commands also spawn through the bound, identity-
    /// re-verified driver — never a bare program spelling.
    engine: std::sync::Arc<dyn ContainerEngine>,
}

impl AppleContainerBackend {
    pub fn new(engine: Box<dyn ContainerEngine>) -> Self {
        Self {
            engine: engine.into(),
        }
    }
}

fn unit_image_digest(stdout: &str) -> Option<String> {
    let json = nojson::RawJson::parse(stdout).ok()?;
    let mut arr = json.value().to_array().ok()?;
    let root = arr.next()?;
    root.to_member("configuration")
        .ok()
        .and_then(|m| m.optional())
        .and_then(|c| c.to_member("image").ok().and_then(|m| m.optional()))
        .and_then(|i| i.to_member("descriptor").ok().and_then(|m| m.optional()))
        .and_then(|d| d.to_member("digest").ok().and_then(|m| m.optional()))
        .and_then(|d| d.to_unquoted_string_str().ok())
        .map(|s| s.into_owned())
}

impl AppleContainerEngine {
    /// Create the unit without starting its init process. The CLI prints
    /// the created unit id on stdout; progress output stays off that
    /// stream, so the final non-empty line is the id.
    async fn create_stopped_unit(&self, image: &str, args: &[&str]) -> Result<String, EngineError> {
        let option_owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let argv = apple_create_args(&option_owned, image);
        let mut cmd = self.exe.tokio_command()?;
        cmd.args(&argv);
        let named = args
            .windows(2)
            .find_map(|w| (w[0] == "--name").then(|| w[1].to_string()));
        let cidfile = args
            .windows(2)
            .find_map(|w| (w[0] == "--cidfile").then(|| w[1].to_string()));
        // A pre-existing cidfile is not evidence that *this* create
        // registered a unit. Compare content before crediting it as a
        // cleanup identity; only a newly written/changed id can belong
        // to this attempt.
        let cidfile_before = cidfile
            .as_ref()
            .and_then(|path| std::fs::read_to_string(path).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let output = match tokio::time::timeout(
            std::time::Duration::from_secs(30),
            bounded_cmd_output(&mut cmd, true),
        )
        .await
        {
            Ok(output) => output?,
            Err(_) => {
                // Cancellation kills the CLI child, but apiserver-side
                // registration may already have landed — and may land only
                // after that first cleanup pass. Keep the reserved name and
                // cidfile identities owned for a short settle window,
                // refreshing the cidfile and retrying until every identity
                // is confirmed absent. A unit registered late is therefore
                // removed rather than orphaned behind the deadline report.
                let deadline = "container create exceeded the 30s completion deadline".to_string();
                let settle_until = std::time::Instant::now() + std::time::Duration::from_secs(2);
                let mut cleanup_failures = Vec::new();
                loop {
                    let mut units = std::collections::BTreeSet::new();
                    if let Some(unit) = &named {
                        units.insert(unit.clone());
                    }
                    if let Some(path) = &cidfile
                        && let Ok(id) = std::fs::read_to_string(path)
                    {
                        let id = id.trim();
                        if !id.is_empty() && cidfile_before.as_deref() != Some(id) {
                            units.insert(id.to_string());
                        }
                    }
                    cleanup_failures.clear();
                    for unit in units {
                        if matches!(inspect_unit(self, &unit).await, Ok(None)) {
                            continue;
                        }
                        if let Err(cleanup) = remove_created_unit(self, &unit).await {
                            cleanup_failures.push(format!("unit '{unit}': {cleanup}"));
                        }
                    }
                    if std::time::Instant::now() >= settle_until {
                        break;
                    }
                    // An absent answer is not settle proof: apiserver-side
                    // registration can land after it. Keep the identities
                    // owned for the whole settle window and re-check.
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
                return Err(if cleanup_failures.is_empty() {
                    EngineError::CommandFailed {
                        engine: APPLE_CLI.into(),
                        message: deadline,
                    }
                } else {
                    EngineError::CleanupFailed(format!(
                        "{deadline}; cleanup of the partially created unit failed: {}",
                        cleanup_failures.join("; ")
                    ))
                });
            }
        };
        if !output.status.success() {
            let message = String::from_utf8_lossy(&output.stderr).into_owned();
            // A failed create can still have registered the unit before
            // reporting a bootstrap error. Positive evidence of registration
            // is the printed id or a published cidfile. The requested name is
            // only a cleanup identity for non-duplicate failures: when the CLI
            // rejected the name as already present, that name belongs to the
            // pre-existing unit and must survive this attempt's cleanup.
            let printed = String::from_utf8_lossy(&output.stdout)
                .lines()
                .rev()
                .map(str::trim)
                .find(|line| !line.is_empty())
                .map(str::to_string);
            let lower = message.to_ascii_lowercase();
            let duplicate_name = lower.contains("container already exists")
                || lower.contains("already in use")
                || lower.contains("duplicate");
            let mut units = printed
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>();
            if let Some(path) = &cidfile
                && let Ok(id) = std::fs::read_to_string(path)
            {
                let id = id.trim();
                if !id.is_empty() && cidfile_before.as_deref() != Some(id) {
                    units.insert(id.to_string());
                }
            }
            if !duplicate_name {
                units.extend(named);
            }
            let mut cleanup_failures = Vec::new();
            for unit in units {
                if let Err(cleanup) = remove_created_unit(self, &unit).await {
                    cleanup_failures.push(format!("unit '{unit}': {cleanup}"));
                }
            }
            return Err(if cleanup_failures.is_empty() {
                EngineError::CommandFailed {
                    engine: APPLE_CLI.into(),
                    message,
                }
            } else {
                EngineError::CleanupFailed(format!(
                    "{message}; cleanup of the partially created unit failed: {}",
                    cleanup_failures.join("; ")
                ))
            });
        }
        let printed = String::from_utf8_lossy(&output.stdout)
            .lines()
            .rev()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .map(str::to_string);
        if let Some(unit) = printed {
            return Ok(unit);
        }
        // A zero-exit create without a printed id is ambiguous: the
        // apiserver may still have registered the requested/new-cidfile
        // identity. Clean those identities before returning the failure.
        let message = "container create succeeded without printing a unit id".to_string();
        let mut units = named.into_iter().collect::<std::collections::BTreeSet<_>>();
        if let Some(path) = &cidfile
            && let Ok(id) = std::fs::read_to_string(path)
        {
            let id = id.trim();
            if !id.is_empty() && cidfile_before.as_deref() != Some(id) {
                units.insert(id.to_string());
            }
        }
        let mut cleanup_failures = Vec::new();
        for unit in units {
            if let Err(cleanup) = remove_created_unit(self, &unit).await {
                cleanup_failures.push(format!("unit '{unit}': {cleanup}"));
            }
        }
        Err(if cleanup_failures.is_empty() {
            EngineError::CommandFailed {
                engine: APPLE_CLI.into(),
                message,
            }
        } else {
            EngineError::CleanupFailed(format!(
                "{message}; cleanup of the ambiguously registered unit failed: {}",
                cleanup_failures.join("; ")
            ))
        })
    }

    /// Start a created unit with the session attached. `-a` attaches
    /// stdout/stderr and `-i` attaches stdin; unlike a detached start,
    /// the CLI does not print the unit id onto the workload stream.
    async fn start_created_unit(&self, unit: &str) -> Result<tokio::process::Child, EngineError> {
        let mut cmd = self.exe.tokio_command()?;
        cmd.args(["start", "-a", "-i", unit]);
        cmd.stdin(std::process::Stdio::piped());
        cmd.stdout(std::process::Stdio::piped());
        // stderr is relayed through the terminal sanitizer — the CLI's
        // progress/diagnostic lines stay visible, a piped stderr cannot
        // deadlock the session, and image-controlled text cannot inject
        // terminal controls. The attached workload stderr is multiplexed
        // by the CLI's own stdio protocol, not this process-level stream.
        cmd.kill_on_drop(true);
        crate::container::engine::spawn_with_terminal_safe_stderr(&mut cmd)
            .map_err(EngineError::from)
    }
}

impl ContainerEngine for AppleContainerEngine {
    fn name(&self) -> &str {
        APPLE_CLI
    }

    fn program(&self) -> &str {
        self.exe.program()
    }

    fn driver_command(&self) -> std::io::Result<tokio::process::Command> {
        self.exe.tokio_command()
    }

    fn driver_std_command(&self) -> std::io::Result<std::process::Command> {
        self.exe.std_command()
    }

    fn unit_image_matches<'a>(
        &'a self,
        unit: &'a str,
        expected_digest: &'a str,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let Ok(mut cmd) = self.exe.tokio_command() else {
                return false;
            };
            cmd.args(["inspect", unit]);
            // `bounded_cmd_output` drains both pipes while the CLI runs;
            // the outer deadline drops the future on timeout, and the
            // command's kill-on-drop then reaps the inspect instead of
            // parking the async launch path.
            let output = match tokio::time::timeout(
                std::time::Duration::from_secs(3),
                bounded_cmd_output(&mut cmd, true),
            )
            .await
            {
                Ok(Ok(output)) => output,
                _ => return false,
            };
            output.status.success()
                && unit_image_digest(&String::from_utf8_lossy(&output.stdout)).as_deref()
                    == Some(expected_digest)
        })
    }

    /// The apple substrate is a launch runtime, not a builder — the
    /// product contract runs pre-built OCI images. `container build`
    /// exists on the CLI but is deliberately not wired into this
    /// contract, so a build request is an explicit refusal rather than
    /// an untested path.
    fn build<'a>(
        &'a self,
        _dockerfile_path: &'a str,
        _tag: &'a str,
        _context_dir: &'a str,
        _no_cache: bool,
    ) -> BoxFuture<'a, Result<(), EngineError>> {
        Box::pin(async move {
            Err(EngineError::Unsupported(
                "the apple container backend launches pre-built OCI images — build \
                 with `container build` or an OCI engine, then `run-image`"
                    .to_string(),
            ))
        })
    }

    fn inspect<'a>(&'a self, image: &'a str) -> BoxFuture<'a, Result<String, EngineError>> {
        Box::pin(async move {
            let mut cmd = self.exe.tokio_command()?;
            cmd.args(["image", "inspect", image]);
            // A caller timeout drops this future — the spawned CLI must
            // die with it rather than leaking as an orphan.
            let output = bounded_cmd_output(&mut cmd, true).await?;
            if !output.status.success() {
                return Err(EngineError::CommandFailed {
                    engine: APPLE_CLI.into(),
                    message: String::from_utf8_lossy(&output.stderr).into_owned(),
                });
            }
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        })
    }

    /// Same refusal as `build` — the apple substrate launches pre-built
    /// images; it does not manage image tags on this contract.
    fn tag<'a>(
        &'a self,
        _source: &'a str,
        _target: &'a str,
    ) -> BoxFuture<'a, Result<(), EngineError>> {
        Box::pin(async move {
            Err(EngineError::Unsupported(
                "the apple container backend launches pre-built OCI images — image \
                 tagging is outside its contract"
                    .to_string(),
            ))
        })
    }

    /// See [`Self::tag`] — image management stays outside the apple
    /// launch contract.
    fn remove_image<'a>(&'a self, _image: &'a str) -> BoxFuture<'a, Result<(), EngineError>> {
        Box::pin(async move {
            Err(EngineError::Unsupported(
                "the apple container backend launches pre-built OCI images — image \
                 removal is outside its contract"
                    .to_string(),
            ))
        })
    }

    /// `container system status --format json` is this driver's "info"
    /// — the substrate record (`status`, apiserver identity, host) the
    /// probe gates on, and the response shape
    /// `engine_info_os("container", …)` reads.
    fn info<'a>(&'a self) -> BoxFuture<'a, Result<String, EngineError>> {
        Box::pin(async move {
            let mut cmd = self.exe.tokio_command()?;
            cmd.args(["system", "status", "--format", "json"]);
            // A caller timeout drops this future — the spawned CLI must
            // die with it rather than leaking as an orphan.
            let output = bounded_cmd_output(&mut cmd, true).await?;
            if !output.status.success() {
                return Err(EngineError::CommandFailed {
                    engine: APPLE_CLI.into(),
                    message: String::from_utf8_lossy(&output.stderr).into_owned(),
                });
            }
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        })
    }

    /// `container run` with attached, piped stdio — the substrate has
    /// no detached stdio path (`run -d` closes the workload's stdin),
    /// so the session is always the spawned child's pipes.
    fn run<'a>(
        &'a self,
        image: &'a str,
        args: &'a [&'a str],
        stdin_pipe: bool,
    ) -> BoxFuture<'a, Result<tokio::process::Child, EngineError>> {
        Box::pin(async move {
            let option_owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
            let argv = apple_run_args(&option_owned, image);
            let mut cmd = self.exe.tokio_command()?;
            cmd.args(&argv);
            if stdin_pipe {
                cmd.stdin(std::process::Stdio::piped());
            }
            cmd.stdout(std::process::Stdio::piped());
            // stderr is relayed through the terminal sanitizer — the
            // CLI's progress/diagnostic lines stay visible without giving
            // image-controlled text a terminal-control channel, and the
            // drained pipe cannot deadlock the guest.
            crate::container::engine::spawn_with_terminal_safe_stderr(&mut cmd)
                .map_err(EngineError::from)
        })
    }

    fn create_unit<'a>(
        &'a self,
        image: &'a str,
        args: &'a [&'a str],
    ) -> BoxFuture<'a, Result<String, EngineError>> {
        Box::pin(async move { self.create_stopped_unit(image, args).await })
    }

    fn start_unit<'a>(
        &'a self,
        unit: &'a str,
    ) -> BoxFuture<'a, Result<tokio::process::Child, EngineError>> {
        Box::pin(async move { self.start_created_unit(unit).await })
    }

    fn is_available(&self) -> bool {
        crate::container::engine::bounded_driver_output(&self.exe, &["--version"])
            .map(|o| {
                o.status.success() && crate::container::engine::version_answers_as(&o, APPLE_CLI)
            })
            .unwrap_or(false)
    }
}

impl IsolationBackend for AppleContainerBackend {
    fn kind(&self) -> IsolationKind {
        IsolationKind::AppleContainer
    }

    fn capabilities(&self) -> BackendCapabilities {
        APPLE_CAPABILITIES
    }

    fn check<'a>(
        &'a self,
        spec: &'a LaunchSpec,
    ) -> BoxFuture<'a, Result<IsolationCheck, BackendError>> {
        Box::pin(async move {
            // The backend confirms exactly the isolation it implements —
            // a spec for another method refuses rather than degrading.
            if spec.isolation != IsolationKind::AppleContainer {
                return Err(BackendError::Unsupported(format!(
                    "the apple container backend cannot provide '{}' isolation",
                    spec.isolation.name()
                )));
            }
            if spec.image.is_none() || spec.command.is_some() {
                return Err(BackendError::Unsupported(
                    "the apple container backend requires an image-defined workload".to_string(),
                ));
            }
            if spec.guest_os != TargetOs::Linux {
                return Err(BackendError::Unsupported(format!(
                    "the apple launch contract carries the same Linux guest \
                     entrypoint (/usr/local/bin/mcp-secure-runner) as the \
                     container path — and the substrate runs Linux guests only; \
                     a {} guest needs its own backend",
                    spec.guest_os.name()
                )));
            }
            // The VM boots a native-arch guest kernel. Unlike the OCI
            // substrate — which may negotiate a foreign arch via
            // binfmt/qemu-user — the only foreign-arch path here is
            // Rosetta translation, which is explicitly not the validated
            // boundary: refuse rather than launch into emulation.
            if spec.guest_arch != TargetArch::host() {
                return Err(BackendError::Unsupported(format!(
                    "the apple `container` VM launches native-arch images — image \
                     architecture '{}' on a {} host would run only under Rosetta \
                     translation, which is not the validated isolation boundary",
                    spec.guest_arch.name(),
                    TargetArch::host().name()
                )));
            }
            let detail = probe(&*self.engine)
                .await
                .map_err(ApplePrereqFailure::into_backend_error)?;
            Ok(IsolationCheck {
                verified: IsolationKind::AppleContainer,
                unit: IsolationUnit::Vm,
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
                    "the apple container backend requires an image-defined workload".to_string(),
                )
            })?;
            super::verify_share_pins(spec)?;
            let mut options = run_options(spec);
            // A cidfile-only spec still needs a caller-known identity.
            // Reserve the unique name before create so timeout/failure
            // cleanup can name a late-registered unit even before the
            // substrate publishes the cidfile.
            let generated_name = spec
                .unit_name
                .is_none()
                .then(|| format!("mcp-writ-{}", uuid::Uuid::now_v7().simple()));
            if let Some(name) = &generated_name {
                options.push("--name".to_string());
                options.push(name.clone());
            }
            let unit_name = spec.unit_name.clone().or(generated_name);
            let expected_digest = spec
                .authorized_image_digest
                .as_deref()
                .filter(|d| crate::container::image_ref::is_sha256_digest(d))
                .ok_or_else(|| {
                    BackendError::LaunchFailed(
                        "the launch spec carries no authorized image descriptor digest".to_string(),
                    )
                })?;
            let mut unit =
                CreatedUnit::create(self.engine.clone(), image.to_owned(), options).await?;
            if let Some(name) = &unit_name
                && name != &unit.id
            {
                let error = BackendError::LaunchFailed(format!(
                    "container create returned unit '{}' instead of the requested '{name}'",
                    unit.id
                ));
                return Err(unit.fail(error).await);
            }
            // Verify the created unit itself while it is still stopped:
            // `start` below launches the same unit record rather than
            // re-resolving the mutable tag. The digest is the one the
            // caller's initial policy check authorized — never a fresh
            // inspect of that tag at launch time.
            if !self
                .engine
                .unit_image_matches(&unit.id, expected_digest)
                .await
            {
                return Err(unit.fail(BackendError::LaunchFailed(
                    "container unit image does not match the authorized digest — refusing the substituted image".into()
                )).await);
            }
            // Apple stores mount spellings in the stopped unit and the
            // VM resolves them as startup binds the shares. Re-open and
            // compare every pinned share at that point: an object or input
            // replaced after create must not be mounted under the pinned
            // share's identity.
            if let Err(e) = super::verify_share_pins(spec) {
                return Err(unit.fail(e).await);
            }
            let mut child = match self.engine.start_unit(&unit.id).await {
                Ok(child) => child,
                Err(e) => return Err(unit.fail(e.into()).await),
            };
            let stdout_prefix =
                match confirm_attached_start(&*unit.engine, &unit.id, &mut child).await {
                    Ok(prefix) => prefix,
                    Err(e) => {
                        drop(child);
                        return Err(unit.fail(e).await);
                    }
                };
            // The CLI is attached. Its stdout and exit code belong to the
            // session even when the workload exits immediately.
            let mut handle = EngineRunHandle::attach(
                child,
                // The shared engine — the handle's lifecycle
                // commands (`kill`/`rm`/`inspect`) spawn through
                // the bound, identity-verified driver, so a CLI
                // replaced after launch can never answer teardown.
                self.engine.clone(),
                unit.removal,
                spec.unit_id_file.clone(),
                unit_name,
                Some(unit.id.clone()),
            )
            .await;
            handle.stdout_prefix = stdout_prefix;
            unit.owned = false;
            Ok(Box::new(handle) as Box<dyn IsolationHandle>)
        })
    }
}

#[cfg(test)]
mod tests;

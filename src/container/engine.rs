use std::fmt;
use std::pin::Pin;
use std::process::Command as StdCommand;
use std::str::FromStr;

mod buildah;
mod docker;
mod podman;
#[cfg(any(test, windows))]
mod wslc;

#[cfg(test)]
mod tests;

pub use buildah::BuildahEngine;
pub use docker::DockerEngine;
pub use podman::PodmanEngine;
#[cfg(any(test, windows))]
pub use wslc::WslcEngine;

/// Type alias for boxed futures, used to support async methods on trait objects.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

// ---------------------------------------------------------------------------
// EngineError
// ---------------------------------------------------------------------------

/// Errors from container engine operations.
#[derive(Debug)]
pub enum EngineError {
    /// Container CLI command exited with a non-zero status.
    CommandFailed { engine: String, message: String },
    /// The requested operation is not supported by this engine.
    Unsupported(String),
    /// A unit/resource the operation created could not be proven removed.
    /// This stays distinct from the operation's own failure so backend
    /// callers can propagate their cleanup-failure contract instead of
    /// releasing session resources as though the refusal were ordinary.
    CleanupFailed(String),
    /// No container engine was found on PATH.
    NotFound,
    /// The engine kind string could not be parsed.
    UnknownKind(String),
    /// The specified engine CLI is not available on PATH.
    NotAvailable(String),
    /// An IO error occurred while spawning or communicating with a process.
    Io(std::io::Error),
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CommandFailed { engine, message } => {
                write!(f, "{engine} command failed: {message}")
            }
            Self::Unsupported(msg) => write!(f, "unsupported operation: {msg}"),
            Self::CleanupFailed(msg) => write!(f, "cleanup failed: {msg}"),
            Self::NotFound => write!(f, "no container engine found on PATH"),
            Self::UnknownKind(s) => write!(f, "unknown engine kind: {s}"),
            Self::NotAvailable(name) => write!(f, "engine not available on PATH: '{name}'"),
            Self::Io(e) => write!(f, "IO error: {e}"),
        }
    }
}

impl std::error::Error for EngineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for EngineError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

// ---------------------------------------------------------------------------
// ContainerEngine trait
// ---------------------------------------------------------------------------

/// Abstraction over container engines (Docker, Podman, Buildah, and
/// the WSL Containers `wslc` CLI on a Windows host).
///
/// Async methods return [`BoxFuture`] so the trait can be used as a trait object
/// (`Box<dyn ContainerEngine + Send + Sync>`).
pub trait ContainerEngine: Send + Sync {
    /// Human-readable engine name (e.g. `"docker"`, `"podman"`, `"buildah"`,
    /// `"wslc"`).
    fn name(&self) -> &str;

    /// The program subprocesses spawn for this engine's CLI —
    /// `name()` unless the binary resolves by path: a stock
    /// `wslc.exe` lives in the WSL install dir, not on PATH, so the
    /// wslc engine carries its resolved full path while the recorded
    /// identity stays `wslc`.
    ///
    /// Display/argv spelling only — spawning goes through
    /// [`driver_command`](Self::driver_command) so the bound file
    /// identity is re-verified first; a `program()` string carried to
    /// `Command::new` elsewhere would reopen the path unchecked.
    fn program(&self) -> &str {
        self.name()
    }

    /// A spawnable command on this engine's bound driver —
    /// `BoundDriver` re-verifies the file identity at construction, so
    /// a CLI replaced since resolution fails closed here instead of
    /// executing with launcher privileges. Backends that must spawn
    /// the engine CLI directly (monitoring, attestation, teardown)
    /// use this — never `Command::new(engine.program())`. The default
    /// implementation serves test engines, which carry no pin.
    fn driver_command(&self) -> std::io::Result<tokio::process::Command> {
        Ok(tokio::process::Command::new(self.program()))
    }

    /// [`driver_command`](Self::driver_command) for blocking spawns.
    fn driver_std_command(&self) -> std::io::Result<StdCommand> {
        Ok(StdCommand::new(self.program()))
    }

    /// Freeze the Windows Docker endpoint that will receive this guarded
    /// launch. Every unit command and cleanup owner must use that endpoint.
    #[cfg(windows)]
    fn bind_hyperv_daemon(&self) -> BoxFuture<'_, Result<Box<dyn ContainerEngine>, EngineError>> {
        Box::pin(async {
            Err(EngineError::Unsupported(
                "Hyper-V requires a bound Docker daemon".into(),
            ))
        })
    }

    fn guarded_daemon(&self) -> Option<(&str, &str)> {
        None
    }

    /// The unit-level signal this substrate prefers for Ctrl-C
    /// teardown before the CLI client is killed —
    /// `<engine> kill -s <signal> <unit>` runs first so the workload's
    /// own teardown (the runner's interrupted report) can still
    /// execute; a bare `rm -f` hard-kills it. `None` leaves the
    /// CLI-client kill plus `rm -f` as the whole stop path.
    fn interrupt_signal(&self) -> Option<&'static str> {
        None
    }

    /// Build a container image from a Dockerfile. `no_cache` adds the
    /// dialect's disable-cache flag (`--no-cache`). The build carries
    /// the engine's own subcommand (`build`, `bud`); the exit-code
    /// contract is each engine's own — a dialect that can exit 0 on
    /// failure (wslc) is caught by the caller's post-build `inspect`,
    /// not by this status alone.
    fn build<'a>(
        &'a self,
        dockerfile_path: &'a str,
        tag: &'a str,
        context_dir: &'a str,
        no_cache: bool,
    ) -> BoxFuture<'a, Result<(), EngineError>>;

    /// Inspect a container image, returning the raw JSON output.
    fn inspect<'a>(&'a self, image: &'a str) -> BoxFuture<'a, Result<String, EngineError>>;

    /// Tag `source` as `target` — an additional reference to the same
    /// image (each engine's `tag`/`image tag` dialect). `build_image`
    /// builds under a unique temporary tag and only associates the
    /// verified product with the requested tag through this call.
    fn tag<'a>(
        &'a self,
        source: &'a str,
        target: &'a str,
    ) -> BoxFuture<'a, Result<(), EngineError>>;

    /// Remove the `image` reference — an untag when other names still
    /// point at the same image (each engine's `rm`/`rmi`/`image rm`
    /// dialect). `build_image` drops its temporary tag through it.
    /// Implementations must confirm the removal fact — see
    /// `confirm_image_removed`: an exit-0 `rm` is the engine having
    /// accepted the request, not the reference being gone.
    fn remove_image<'a>(&'a self, image: &'a str) -> BoxFuture<'a, Result<(), EngineError>>;

    /// Engine daemon info as raw JSON (`<cli> info`) — used to record the
    /// substrate OS the container actually runs on and to spot remote
    /// endpoints before host paths are bind-mounted.
    fn info<'a>(&'a self) -> BoxFuture<'a, Result<String, EngineError>>;

    /// Run a container from an image. When `stdin_pipe` is `true`, stdin is piped
    /// so the caller can write to it.
    fn run<'a>(
        &'a self,
        image: &'a str,
        args: &'a [&'a str],
        stdin_pipe: bool,
    ) -> BoxFuture<'a, Result<tokio::process::Child, EngineError>>;

    /// Create a unit without starting its init process, returning the
    /// substrate's unit id. Engines whose CLI has no create/start split
    /// keep the default refusal; the attached `run` path remains their
    /// contract.
    fn create_unit<'a>(
        &'a self,
        _image: &'a str,
        _args: &'a [&'a str],
    ) -> BoxFuture<'a, Result<String, EngineError>> {
        Box::pin(async move {
            Err(EngineError::Unsupported(
                "this engine has no create-without-start launch step".to_string(),
            ))
        })
    }

    /// Start a previously created unit with attached stdin/stdout.
    fn start_unit<'a>(
        &'a self,
        _unit: &'a str,
    ) -> BoxFuture<'a, Result<tokio::process::Child, EngineError>> {
        Box::pin(async move {
            Err(EngineError::Unsupported(
                "this engine has no attached start step for a created unit".to_string(),
            ))
        })
    }

    /// Whether a created unit's recorded image descriptor matches the
    /// digest inspected before launch. Substrates that cannot launch by
    /// a local digest spelling use this post-create fact as the binding
    /// check; engines that launch digest spellings directly leave the
    /// default fail-closed answer unused. The probe is asynchronous and
    /// deadline-bound by the implementation — launch must never block an
    /// executor thread inside a synchronous inspect.
    fn unit_image_matches<'a>(
        &'a self,
        _unit: &'a str,
        _expected_digest: &'a str,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async move { false })
    }

    /// Check whether the engine CLI binary exists on PATH.
    fn is_available(&self) -> bool;
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// The removal fact after an `rm` dialect exited 0 — `inspect` no
/// longer resolving the reference. An exit-0 `rm` is the engine having
/// *accepted* the delete, not the reference being gone (the same
/// fake-success dialect `build` already guards against): a reference
/// that still resolves after a reported-success removal is a removal
/// failure, not silent success.
///
/// Only an `inspect` error carrying a not-found marker confirms
/// removal — a CLI launch failure, daemon connection error, or any
/// unanswerable `inspect` propagates because it proves nothing about
/// the reference. A bare-object answer (buildah) resolves; an array
/// answer resolves only when non-empty (wslc answers `[]` for an
/// absent tag at exit 0). An unparseable answer is treated as
/// resolving — an engine whose inspect cannot be understood cannot be
/// trusted to have deleted anything.
pub(crate) async fn confirm_image_removed(
    engine: &dyn ContainerEngine,
    image: &str,
) -> Result<(), EngineError> {
    match engine.inspect(image).await {
        Err(EngineError::CommandFailed { ref message, .. })
            if crate::container::common::inspect_error_is_absent(message) =>
        {
            Ok(())
        }
        Err(e) => Err(e),
        Ok(json) => {
            let resolves = nojson::RawJson::parse(&json)
                .ok()
                .map(|j| match j.value().to_array() {
                    Ok(mut arr) => arr.next().is_some(),
                    Err(_) => true,
                })
                .unwrap_or(true);
            if resolves {
                Err(EngineError::CommandFailed {
                    engine: engine.name().into(),
                    message: format!("image rm reported success but '{image}' still resolves"),
                })
            } else {
                Ok(())
            }
        }
    }
}

/// Arguments passed to `docker`/`podman run`, excluding the engine binary name.
///
/// Production `spawn_container_run` uses this sequence. Tests should call this
/// helper rather than copying the argument list. The `--entrypoint` override
/// is *not* part of this prefix — the guest contract's runner path differs
/// per guest OS, so the spec options carry it (see
/// [`crate::container::backends::oci::spec_run_options`]).
pub(crate) fn container_run_args(options: &[String], image: &str) -> Vec<String> {
    container_run_args_ext(&[], options, image)
}

/// [`container_run_args`] with engine-specific hardening flags spliced
/// into the launch prefix right after `--no-healthcheck` — the way an
/// engine whose `run` dialect needs extra pins expresses them (wslc
/// adds `--pull never` and an owned `--name` there).
pub(crate) fn container_run_args_ext(
    extra_prefix: &[String],
    options: &[String],
    image: &str,
) -> Vec<String> {
    let mut args = vec![
        "run".to_string(),
        "-i".to_string(),
        "--rm".to_string(),
        "--no-healthcheck".to_string(),
    ];
    args.extend(extra_prefix.iter().cloned());
    args.extend([
        "-e".to_string(),
        "MCP_WRIT_ENV=".to_string(),
        "-e".to_string(),
        "MCP_WRIT_SKIP_SANDBOX=".to_string(),
        "-e".to_string(),
        "MCP_WRIT_SERVER=".to_string(),
        // Clear an image-baked fail-on override: the runner resolves its
        // startup-failure policy from the process environment, so a baked
        // `MCP_WRIT_FAIL_ON=none` would silently disable the checks.
        "-e".to_string(),
        "MCP_WRIT_FAIL_ON=".to_string(),
        // Clear an image-baked launch correlation ID: a guest audit event
        // must correlate with the host launch that spawned it, never with
        // a value baked into the image (an explicit `-e` in `options`
        // re-sets it for `--report` launches).
        "-e".to_string(),
        "MCP_WRIT_LAUNCH_ID=".to_string(),
        // Clear an image-baked report redirect target: the guest report
        // channel is only the host-mounted directory `options` re-sets.
        "-e".to_string(),
        format!("{}=", crate::guest_report::REPORT_OUT_ENV),
        // Clear an image-baked report key: only the host-generated
        // per-launch value in `options` may authenticate this launch's
        // report channel.
        "-e".to_string(),
        format!("{}=", crate::guest_report::REPORT_KEY_ENV),
        // Clear an image-baked probe flag: an empty value never triggers
        // the guest ABI probe, so this cannot divert a production launch.
        "-e".to_string(),
        format!("{}=", crate::guest_report::PROBE_LANDLOCK_ABI_ENV),
        // Clear an image-baked frame-cap override: the guest Auditor's
        // bound is the host launch's choice (`-e` in `options` re-sets
        // it for `--max-frame-bytes`), never the image's.
        "-e".to_string(),
        "MCP_WRIT_MAX_FRAME_BYTES=".to_string(),
    ]);
    // The guest-contract channel paths (policy mount, audit dir, workload
    // temp) are channel vars too — a baked value could redirect the runner
    // to a hostile in-image path, so every launch clears them; `options`
    // re-sets the mount-backed values. The trusted-source opt-out and the
    // host-side policy approval digest are cleared the same way: only
    // this launch's explicit setting may arm the documented downgrade, and
    // host provenance input never becomes guest policy authority.
    // `MCP_WRIT_SHARE_ROOTS`
    // likewise: an image-baked `/` would register the whole guest fs as
    // a mount boundary and silence the ancestry check — only the
    // launcher's declared mounts may arrive here.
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

/// Spawn an engine CLI whose stderr must stay visible without becoming a
/// terminal-control injection channel. Piping without draining can deadlock
/// the CLI, so the pipe is drained line-wise onto the host stderr through the
/// terminal sanitizer; control sequences become text instead of reaching the
/// operator's terminal.
pub(crate) fn spawn_with_terminal_safe_stderr(
    cmd: &mut tokio::process::Command,
) -> std::io::Result<tokio::process::Child> {
    cmd.stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn()?;
    if let Some(stderr) = child.stderr.take() {
        crate::termutil::relay_child_stderr(stderr);
    }
    Ok(child)
}

/// Shared implementation for `ContainerEngine::run` used by Docker and Podman.
fn spawn_container_run<'a>(
    engine: &'a dyn ContainerEngine,
    image: &'a str,
    options: &'a [&'a str],
    stdin_pipe: bool,
) -> BoxFuture<'a, Result<tokio::process::Child, EngineError>> {
    Box::pin(async move {
        let option_owned: Vec<String> = options.iter().map(|s| (*s).to_string()).collect();
        let args = container_run_args(&option_owned, image);
        // `tokio_command` re-verifies the bound identity at spawn — a
        // driver swapped since resolution refuses instead of launching
        // the workload under a substituted binary.
        let mut cmd = engine.driver_command()?;
        cmd.args(&args);
        if stdin_pipe {
            cmd.stdin(std::process::Stdio::piped());
        }
        cmd.stdout(std::process::Stdio::piped());
        // The CLI forwards SIGTERM to the container, and `--rm` removes it.
        #[cfg(target_os = "linux")]
        crate::stop_signal::end_with_guard(cmd.as_std_mut(), libc::SIGTERM);
        spawn_with_terminal_safe_stderr(&mut cmd).map_err(EngineError::from)
    })
}

/// Per-stream byte budget for ordinary engine-CLI output — build log
/// tails and error text. A CLI past this is a flood, not an answer;
/// the tail is kept because failure text lands at the end.
const CLI_OUTPUT_CAP: usize = 1024 * 1024;
/// Head budget for JSON answers (`info`/`inspect`) — the document is
/// parsed whole, so the cap rejects oversize *before* allocation and
/// parse rather than after.
const CLI_JSON_CAP: usize = 4 * 1024 * 1024;
/// Post-exit deadline for drain-task collection — a descendant still
/// holding a pipe write-end must not park collection forever.
const CLI_COLLECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Drain `s` to EOF keeping only the last `cap` bytes — the tail is
/// where a CLI's failure text lives.
async fn drain_tail(mut s: impl tokio::io::AsyncRead + Unpin, cap: usize) -> Vec<u8> {
    use tokio::io::AsyncReadExt;
    let mut kept: std::collections::VecDeque<u8> = std::collections::VecDeque::with_capacity(cap);
    let mut buf = [0u8; 16 * 1024];
    loop {
        match s.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if n >= cap {
                    kept.clear();
                    kept.extend(&buf[n - cap..n]);
                } else {
                    kept.extend(&buf[..n]);
                    while kept.len() > cap {
                        kept.pop_front();
                    }
                }
            }
        }
    }
    kept.into_iter().collect()
}

/// Drain `s` to EOF keeping the head `cap` bytes — `Err` on overflow:
/// an oversized JSON answer is refused before any parse sees it.
async fn drain_head(
    mut s: impl tokio::io::AsyncRead + Unpin,
    cap: usize,
) -> std::io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut kept = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        match s.read(&mut buf).await {
            Ok(0) => return Ok(kept),
            Ok(n) => {
                if kept.len() + n > cap {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("output exceeded the {cap} byte cap"),
                    ));
                }
                kept.extend_from_slice(&buf[..n]);
            }
            Err(e) => return Err(e),
        }
    }
}

/// Collect one drain task under the post-exit deadline — a killed or
/// exited child's pipes still have to EOF; a descendant holding one
/// open yields `None` rather than a parked wait.
async fn collect_drain<T>(task: tokio::task::JoinHandle<T>) -> Option<T>
where
    T: Send + 'static,
{
    match tokio::time::timeout(CLI_COLLECT_TIMEOUT, task).await {
        Ok(joined) => joined.ok(),
        Err(_) => None,
    }
}

/// `cmd` (argv already set) spawned with piped streams, drained
/// concurrently under per-stream byte budgets, waited, and reaped —
/// the async counterpart of [`bounded_cli_output`]. `kill_on_drop`
/// rides along so a dropped caller future kills the CLI rather than
/// orphaning it. `head_json` selects the drain policy: `false` keeps
/// the *tail* of both streams (build/remove CLIs — failure text is at
/// the end); `true` keeps stdout's *head* and fails on overflow
/// (JSON answers are parsed whole, so oversize must refuse before
/// allocation). stderr is tail-kept either way.
pub(crate) async fn bounded_cmd_output(
    cmd: &mut tokio::process::Command,
    head_json: bool,
) -> std::io::Result<std::process::Output> {
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd.spawn()?;
    let mut out = child.stdout.take().expect("stdout piped");
    let mut err = child.stderr.take().expect("stderr piped");
    let out_task = tokio::spawn(async move {
        if head_json {
            drain_head(&mut out, CLI_JSON_CAP).await
        } else {
            Ok(drain_tail(&mut out, CLI_OUTPUT_CAP).await)
        }
    });
    let err_task = tokio::spawn(async move { drain_tail(&mut err, CLI_OUTPUT_CAP).await });
    let status = child.wait().await?;
    let stdout = collect_drain(out_task)
        .await
        .transpose()?
        .unwrap_or_default();
    let stderr = collect_drain(err_task).await.unwrap_or_default();
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

/// `<cli> info` raw JSON shared by the engine implementations.
///
/// `format` selects the JSON output mode where the CLI needs one —
/// docker takes a Go template (`--format '{{json .}}'`), podman accepts
/// the `json` keyword. `None` passes no flag: `buildah info` already
/// emits JSON by default, and its `--format` requires a `{{...}}` Go
/// template — a bare `json` keyword is rejected as "invalid format".
/// Callers parse the result with [`engine_info_os`] or kata's runtime
/// probe, so a plain-text `info` answer is unusable here.
async fn run_info(
    driver: &crate::trusted_path::BoundDriver,
    format: Option<&str>,
) -> Result<String, EngineError> {
    let mut cmd = driver.tokio_command()?;
    cmd.arg("info");
    if let Some(format) = format {
        cmd.args(["--format", format]);
    }
    let output = bounded_cmd_output(&mut cmd, true).await?;
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    // The exit code alone is not the success fact — wslc reports CLI
    // errors with a 0 exit — so a non-JSON answer fails here the same
    // way a nonzero exit does, quoting whichever stream complained.
    if !output.status.success() || !text.trim_start().starts_with('{') {
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        return Err(EngineError::CommandFailed {
            engine: driver.program().into(),
            message: if stderr.trim().is_empty() {
                text.trim().to_string()
            } else {
                stderr
            },
        });
    }
    Ok(text)
}

/// The `<engine> <subcmd> -f <dockerfile> -t <tag> --network=none [--no-cache] <ctx>`
/// argv — the OCI build dialect docker/podman/wslc share; buildah
/// passes `bud` for `subcmd`. `--network=none` denies build-time
/// networking outright: generated Dockerfiles carry no `RUN`, but the
/// flag stays as the invariant's enforcement if one ever is added —
/// build steps must never reach the network. `--no-cache` sits after
/// the tag, before the context dir, matching the production build line.
fn image_build_args(
    subcmd: &str,
    dockerfile_path: &str,
    tag: &str,
    context_dir: &str,
    no_cache: bool,
) -> Vec<String> {
    let mut args = vec![
        subcmd.to_string(),
        "-f".to_string(),
        dockerfile_path.to_string(),
        "-t".to_string(),
        tag.to_string(),
        "--network=none".to_string(),
    ];
    if no_cache {
        args.push("--no-cache".to_string());
    }
    args.push(context_dir.to_string());
    args
}

/// `<cli> <args…>` shared by the engine `build`/`tag`/`remove_image`
/// implementations — `cli` is the bound driver (identity re-verified
/// inside `tokio_command`), `name` the engine identity error text
/// reports. A nonzero exit is `CommandFailed` quoting stderr; engines
/// whose CLI can exit 0 on a failed command (wslc) are the caller's
/// problem — verify with `inspect`.
async fn run_cli_args<S: AsRef<str>>(
    cli: &crate::trusted_path::BoundDriver,
    name: &str,
    args: &[S],
) -> Result<(), EngineError> {
    let mut cmd = cli.tokio_command()?;
    cmd.args(args.iter().map(|a| a.as_ref()));
    // Tail-bounded drains — a build flood cannot grow memory, and the
    // failure text a nonzero exit quotes is at the stream's end.
    let output = bounded_cmd_output(&mut cmd, false).await?;
    if !output.status.success() {
        return Err(EngineError::CommandFailed {
            engine: name.into(),
            message: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    Ok(())
}

/// `<cli> <subcmd> -f <dockerfile> -t <tag> --network=none [--no-cache] <ctx>`
/// shared by the engine `build` implementations.
async fn run_image_build(
    cli: &crate::trusted_path::BoundDriver,
    name: &str,
    subcmd: &str,
    dockerfile_path: &str,
    tag: &str,
    context_dir: &str,
    no_cache: bool,
) -> Result<(), EngineError> {
    run_cli_args(
        cli,
        name,
        &image_build_args(subcmd, dockerfile_path, tag, context_dir, no_cache),
    )
    .await
}

/// Bound on a synchronous engine-CLI probe — `resolve_engine` and
/// `is_available` are sync callers, so the probe polls `try_wait`
/// instead of awaiting; a wedged CLI is killed rather than stalling
/// `run-image`/`plan`/`wrap-image` past the deadline. The budget is
/// the `plan` diagnostics layer's probe timeout.
const CLI_PROBE_TIMEOUT: std::time::Duration = crate::container::windows_probe::PROBE_TIMEOUT;

/// Bound on pipe drain after the probed CLI has exited — healthy pipes
/// close at exit, so this only bounds descendants holding a write end.
/// Kept separate from [`CLI_PROBE_TIMEOUT`]: an answer that arrived just
/// inside the probe deadline must not exhaust the drain budget too.
const CLI_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Per-stream output cap for a synchronous probe — a `--version`
/// answer is a line; anything past this is a flood, not a fact.
const CLI_PROBE_OUTPUT_CAP: u64 = 64 * 1024;

#[cfg(unix)]
use std::os::fd::AsRawFd as PipeHandle;
#[cfg(windows)]
use std::os::windows::io::AsRawHandle as PipeHandle;

/// The next read must not block: a driver descendant may still own the
/// write end after the CLI exits. Only this probe consumes the read end.
#[cfg(windows)]
pub(super) fn ready_pipe_bytes(
    pipe: &impl PipeHandle,
    limit: usize,
) -> std::io::Result<Option<usize>> {
    use windows::Win32::Foundation::{ERROR_BROKEN_PIPE, HANDLE};
    use windows::Win32::System::Pipes::PeekNamedPipe;
    let mut available = 0;
    // SAFETY: pipe owns the live read handle and available is writable.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    match unsafe {
        PeekNamedPipe(
            HANDLE(pipe.as_raw_handle()),
            None,
            0,
            None,
            Some(&mut available),
            None,
        )
    } {
        Ok(()) => Ok((available > 0).then(|| limit.min(available as usize))),
        Err(e) if e.code() == windows::core::HRESULT::from_win32(ERROR_BROKEN_PIPE.0) => {
            Ok(Some(0))
        }
        Err(e) => Err(std::io::Error::other(e)),
    }
}

#[cfg(unix)]
fn ready_pipe_bytes(pipe: &impl PipeHandle, limit: usize) -> std::io::Result<Option<usize>> {
    let mut poll = libc::pollfd {
        fd: pipe.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: poll receives exactly one initialized pollfd and a zero timeout.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    match unsafe { libc::poll(&mut poll, 1, 0) } {
        -1 => {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                Ok(None)
            } else {
                Err(e)
            }
        }
        0 => Ok(None),
        _ => Ok(Some(limit)),
    }
}

fn collect_ready_bytes<T: PipeHandle + std::io::Read>(
    pipe: &mut Option<T>,
    output: &mut Vec<u8>,
) -> std::io::Result<()> {
    let Some(reader) = pipe.as_mut() else {
        return Ok(());
    };
    let mut buf = [0; 8192];
    let Some(limit) = ready_pipe_bytes(reader, buf.len())? else {
        return Ok(());
    };
    if limit == 0 {
        *pipe = None;
        return Ok(());
    }
    match reader.read(&mut buf[..limit]) {
        Ok(0) => *pipe = None,
        Ok(n) if output.len() + n >= CLI_PROBE_OUTPUT_CAP as usize => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "CLI output reached its verification limit",
            ));
        }
        Ok(n) => output.extend_from_slice(&buf[..n]),
        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
        Err(e) => return Err(e),
    }
    Ok(())
}

/// Collect complete output under the existing lifecycle deadline, including
/// pipe EOF. No reader thread is left waiting for inherited handles.
pub(crate) fn removal_cli_output(
    mut cmd: StdCommand,
    args: &[&str],
    deadline: std::time::Instant,
) -> std::io::Result<std::process::Output> {
    if std::time::Instant::now() >= deadline {
        return Err(std::io::ErrorKind::TimedOut.into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }
    let reaper = ProbeReaper::shared()?;
    let child = cmd
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    collect_removal_output(child, deadline, reaper)
}

fn collect_removal_output(
    mut child: std::process::Child,
    deadline: std::time::Instant,
    reaper: &ProbeReaper,
) -> std::io::Result<std::process::Output> {
    let (mut out, mut err) = (child.stdout.take(), child.stderr.take());
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let result = (|| loop {
        if std::time::Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "removal probe deadline elapsed",
            ));
        }
        collect_ready_bytes(&mut out, &mut stdout)?;
        collect_ready_bytes(&mut err, &mut stderr)?;
        if let Some(status) = child.try_wait()?
            && out.is_none()
            && err.is_none()
        {
            return Ok(std::process::Output {
                status,
                stdout,
                stderr,
            });
        }
        std::thread::sleep(
            deadline
                .saturating_duration_since(std::time::Instant::now())
                .min(std::time::Duration::from_millis(5)),
        );
    })();
    if result.is_err() {
        reaper.kill_and_reap_by(child, deadline);
    }
    result
}

/// A kill request need not make the child immediately waitable. Keep ownership
/// for a later reap without extending the caller's deadline.
pub(super) struct ProbeReaper {
    children: std::sync::Mutex<Vec<std::process::Child>>,
    ready: std::sync::Condvar,
}

impl ProbeReaper {
    pub(super) fn shared() -> std::io::Result<&'static Self> {
        static REAPER: ProbeReaper = ProbeReaper {
            children: std::sync::Mutex::new(Vec::new()),
            ready: std::sync::Condvar::new(),
        };
        static STARTED: std::sync::Mutex<bool> = std::sync::Mutex::new(false);
        let mut started = STARTED.lock().unwrap_or_else(|e| e.into_inner());
        if !*started {
            std::thread::Builder::new()
                .name("container-probe-reaper".into())
                .spawn(|| REAPER.run())?;
            *started = true;
        }
        Ok(&REAPER)
    }

    fn run(&self) {
        let mut children = self.children.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            children = self
                .ready
                .wait_while(children, |v| v.is_empty())
                .unwrap_or_else(|e| e.into_inner());
            children.retain_mut(|child| !matches!(child.try_wait(), Ok(Some(_))));
            if !children.is_empty() {
                children = self
                    .ready
                    .wait_timeout(children, std::time::Duration::from_millis(25))
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
        }
    }

    pub(super) fn kill_and_reap_by(
        &self,
        mut child: std::process::Child,
        deadline: std::time::Instant,
    ) {
        let _ = child.kill();
        self.reap_by(child, deadline);
    }

    fn reap_by(&self, mut child: std::process::Child, deadline: std::time::Instant) {
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) if std::time::Instant::now() < deadline => std::thread::sleep(
                    deadline
                        .saturating_duration_since(std::time::Instant::now())
                        .min(std::time::Duration::from_millis(5)),
                ),
                _ => break,
            }
        }
        self.children
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(child);
        self.ready.notify_one();
    }
}

/// Drain a piped child stream on a reader thread — the synchronous
/// counterpart of `run_probe`'s joined read futures. The collected
/// bytes arrive on the returned channel once the pipe hits EOF (or the
/// cap); a descendant that inherited and still holds the write end
/// leaves the reader blocked, which is why collection after the
/// child's exit stays deadline-bounded rather than joining.
fn drain_pipe(
    pipe: Option<impl std::io::Read + Send + 'static>,
) -> std::sync::mpsc::Receiver<Vec<u8>> {
    use std::io::Read;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(s) = pipe {
            let _ = s.take(CLI_PROBE_OUTPUT_CAP).read_to_end(&mut buf);
        }
        let _ = tx.send(buf);
    });
    rx
}

/// `prog args` with a bounded wait and capped stream reads — the
/// synchronous counterpart of
/// [`crate::container::windows_probe::run_probe`] for the engine
/// resolution paths that cannot await. Both pipes drain concurrently
/// while the child runs; on timeout the child is killed and reaped;
/// on exit the collected output is received within the same deadline —
/// a descendant holding a pipe open can never park the probe.
/// Raw-spelling variant retained for the probe-machinery tests;
/// production callers spawn through [`bounded_driver_output`].
#[cfg(test)]
pub(crate) fn bounded_cli_output(
    prog: &str,
    args: &[&str],
) -> std::io::Result<std::process::Output> {
    bounded_cli_output_cmd(StdCommand::new(prog), args)
}

/// [`bounded_cli_output`] on a bound driver — `std_command` re-verifies
/// the pinned file identity first, so an executable replaced since
/// resolution fails closed before spawn rather than answering the
/// probe as a substitute.
pub(crate) fn bounded_driver_output(
    driver: &crate::trusted_path::BoundDriver,
    args: &[&str],
) -> std::io::Result<std::process::Output> {
    bounded_cli_output_cmd(driver.std_command()?, args)
}

fn bounded_cli_output_cmd(
    mut cmd: StdCommand,
    args: &[&str],
) -> std::io::Result<std::process::Output> {
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW — a
        // console-attached probe must not pop a window.
    }
    let mut child = match cmd.spawn() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(e),
        Err(_) => {
            // A spawn can fail transiently under load — fork/descendant
            // limits trip on contention, not on the CLI itself. One
            // retry absorbs it; a genuinely broken CLI fails the same
            // way again and a wedged one still meets the probe deadline.
            std::thread::sleep(std::time::Duration::from_millis(75));
            cmd.spawn()?
        }
        Ok(child) => child,
    };
    let out_rx = drain_pipe(child.stdout.take());
    let err_rx = drain_pipe(child.stderr.take());
    let deadline = std::time::Instant::now() + CLI_PROBE_TIMEOUT;
    let status = loop {
        match child.try_wait()? {
            Some(status) => break status,
            None if std::time::Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("no answer within {}s", CLI_PROBE_TIMEOUT.as_secs()),
                ));
            }
            None => std::thread::sleep(std::time::Duration::from_millis(25)),
        }
    };
    // The child exited; the readers finish on pipe EOF. A descendant
    // still holding a write end must not park collection, so the drain
    // gets its own short deadline measured from the exit — reusing the
    // probe deadline here would let a healthy-but-slow CLI that answered
    // near the boundary leave zero drain budget and read as a wedge.
    let drain_deadline = std::time::Instant::now() + CLI_DRAIN_TIMEOUT;
    let collect = |rx: std::sync::mpsc::Receiver<Vec<u8>>| -> std::io::Result<Vec<u8>> {
        match rx.recv_timeout(drain_deadline.saturating_duration_since(std::time::Instant::now())) {
            Ok(buf) => Ok(buf),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!(
                    "pipe held open past the {}s drain deadline",
                    CLI_DRAIN_TIMEOUT.as_secs()
                ),
            )),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Err(std::io::Error::other("pipe reader died"))
            }
        }
    };
    Ok(std::process::Output {
        status,
        stdout: collect(out_rx)?,
        stderr: collect(err_rx)?,
    })
}

/// A resolved CLI's `--version` answer names the tool itself — a
/// `<name> version …` line or a bare `<name> <ver>` line. The
/// trusted-path resolution binds the *file*; this binds the
/// *program*: a binary that answers as a different tool is not the
/// driver its resolved filename claims, so availability probes match
/// the answer's shape, not the exit code alone.
pub(crate) fn version_answers_as(out: &std::process::Output, name: &str) -> bool {
    let text = String::from_utf8_lossy(&out.stdout);
    let lower = text.trim_start().to_lowercase();
    lower.starts_with(&format!("{name} version")) || lower.starts_with(&format!("{name} "))
}

/// The engine host's OS from `<cli> info` JSON: Docker's top-level
/// `OSType`, Podman/Buildah `host.os`. For Apple's `container` CLI the
/// "info" JSON is `container system status --format json` — the
/// substrate is per-unit Linux VMs whenever the response carries the
/// service `status` field (running-state is gated separately by the
/// backend's own probe). `None` when the field is absent or names no
/// known target — never silently claims the CLI host's OS.
pub fn engine_info_os(engine_name: &str, info_json: &str) -> Option<crate::execution::TargetOs> {
    let json = nojson::RawJson::parse(info_json).ok()?;
    let root = json.value();
    let raw = match engine_name {
        "docker" => root
            .to_member("OSType")
            .ok()
            .and_then(|m| m.optional())
            .and_then(|v| v.to_unquoted_string_str().ok())
            .map(|s| s.into_owned()),
        "podman" | "buildah" => root
            .to_member("host")
            .ok()
            .and_then(|m| m.optional())
            .and_then(|h| {
                h.to_member("os")
                    .ok()
                    .and_then(|m| m.optional())
                    .and_then(|v| v.to_unquoted_string_str().ok())
                    .map(|s| s.into_owned())
            }),
        // The `container` substrate runs one Linux VM per unit — the
        // workload OS is Linux by construction; the `status` member is
        // just proof the response is Apple's service record, not an
        // unrelated JSON blob a foreign CLI of the same name produced.
        "container" => root
            .to_member("status")
            .ok()
            .and_then(|m| m.optional())
            .and_then(|v| v.to_unquoted_string_str().ok())
            .map(|_| "linux".to_string()),
        // `wslc info --format json` answers `{Client:{…}, Server:{…}}` —
        // the workload is a Linux container in the shared session VM by
        // construction; `Server.SessionManagerVersion` is proof the
        // answer is the wslc session manager, not a foreign blob.
        "wslc" => root
            .to_member("Server")
            .ok()
            .and_then(|m| m.optional())
            .and_then(|s| {
                s.to_member("SessionManagerVersion")
                    .ok()
                    .and_then(|m| m.optional())
            })
            .map(|_| "linux".to_string()),
        _ => None,
    }?;
    crate::execution::TargetOs::parse(&raw).ok()
}

/// Check that `engine` is available on PATH, returning it boxed or
/// [`EngineError::NotAvailable`] if the CLI cannot be found.
pub(crate) fn try_engine(
    engine: impl ContainerEngine + 'static,
) -> Result<Box<dyn ContainerEngine>, EngineError> {
    if !engine.is_available() {
        return Err(EngineError::NotAvailable(engine.name().to_string()));
    }
    Ok(Box::new(engine))
}

// ---------------------------------------------------------------------------
// EngineKind
// ---------------------------------------------------------------------------

/// Enumeration of supported container engine kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineKind {
    Docker,
    Podman,
    Buildah,
    /// WSL Containers (`wslc.exe`) — the WSL-session container driver on
    /// Windows hosts, explicit `--engine wslc` selection only: never in
    /// [`detect_engine`]'s auto-pick order and never a substitute for a
    /// `hyperv` or native request. The validated contract is the wslc
    /// 3.0.x line (≥ 3.0.1) on a Windows x86-64 host running a
    /// linux/amd64 guest in the shared session VM.
    Wslc,
}

impl FromStr for EngineKind {
    type Err = EngineError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "docker" => Ok(Self::Docker),
            "podman" => Ok(Self::Podman),
            "buildah" => Ok(Self::Buildah),
            // The CLI the substrate exposes is `wslc.exe`; its
            // `container.exe` alias is intentionally *not* accepted —
            // that name belongs to Apple's substrate driver, and
            // equating the two by name would mislabel the boundary.
            "wslc" => Ok(Self::Wslc),
            _ => Err(EngineError::UnknownKind(s.to_string())),
        }
    }
}

/// Conversion to the leaf engine identity carried by
/// [`crate::execution::ExecutionTarget`]. Keeping it here is what lets
/// `execution` stay a layer-0 module with no `container` dependency.
impl From<EngineKind> for crate::execution::EngineName {
    fn from(kind: EngineKind) -> Self {
        match kind {
            EngineKind::Docker => Self::Docker,
            EngineKind::Podman => Self::Podman,
            EngineKind::Buildah => Self::Buildah,
            EngineKind::Wslc => Self::Wslc,
        }
    }
}

// ---------------------------------------------------------------------------
// detect_engine / resolve_engine
// ---------------------------------------------------------------------------

/// Detect the first available container engine.
///
/// Checks in order: docker → podman → buildah. Each candidate is
/// resolved once to a validated canonical path (a rejected resolution
/// moves on to the next *name*, never to a later PATH hit of the same
/// name). `wslc` is deliberately absent — it is an explicit
/// `--engine wslc` choice on a Windows host (validated line pinned at
/// resolve), never an implicit substitute.
type EngineCtor = fn() -> Result<Box<dyn ContainerEngine>, EngineError>;

pub fn detect_engine() -> Option<Box<dyn ContainerEngine>> {
    let candidates: [EngineCtor; 3] = [
        || DockerEngine::resolve().map(|e| Box::new(e) as Box<dyn ContainerEngine>),
        || PodmanEngine::resolve().map(|e| Box::new(e) as Box<dyn ContainerEngine>),
        || BuildahEngine::resolve().map(|e| Box::new(e) as Box<dyn ContainerEngine>),
    ];
    candidates
        .into_iter()
        .filter_map(|resolve| resolve().ok())
        .find(|engine| engine.is_available())
}

/// Resolve a container engine by explicit kind, or auto-detect if `None`.
///
/// When a specific kind is requested, verifies that the CLI resolves to
/// a trusted path and answers before returning the engine. Returns
/// [`EngineError::NotAvailable`] if not found.
pub fn resolve_engine(kind: Option<EngineKind>) -> Result<Box<dyn ContainerEngine>, EngineError> {
    match kind {
        None => detect_engine().ok_or(EngineError::NotFound),
        Some(EngineKind::Docker) => try_engine(DockerEngine::resolve()?),
        Some(EngineKind::Podman) => try_engine(PodmanEngine::resolve()?),
        Some(EngineKind::Buildah) => try_engine(BuildahEngine::resolve()?),
        Some(EngineKind::Wslc) => wslc_engine(),
    }
}

/// The WSL Containers engine — Windows-host only: the Store-WSL CLI
/// runs on Windows. Test builds keep the resolver on every host so
/// fixtures (`MCP_WRIT_WSLC_EXE`) exercise the whole engine; a
/// production non-Windows host gets a clean unsupported refusal —
/// never a different engine substituted.
#[cfg(any(test, windows))]
fn wslc_engine() -> Result<Box<dyn ContainerEngine>, EngineError> {
    WslcEngine::new().map(|e| Box::new(e) as Box<dyn ContainerEngine>)
}

/// See the Windows arm — an off-Windows production host has no wslc
/// launch path at all.
#[cfg(not(any(test, windows)))]
fn wslc_engine() -> Result<Box<dyn ContainerEngine>, EngineError> {
    Err(EngineError::Unsupported(
        "engine 'wslc' (WSL Containers) requires a Windows host".to_string(),
    ))
}

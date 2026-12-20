//! Shared Hyper-V fixture, image, session, wire, and host-evidence harness.

use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Instant;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::time::{Duration, timeout};

use mcp_writ::container::guest_report;

use crate::common;

/// A Hyper-V unit boot takes seconds, and a Server Core layer pull on a
/// cold cache takes minutes; budgets cover the slow path without turning
/// a hang into a pass.
pub(crate) const SESSION_TIMEOUT_SECS: u64 = 300;
pub(crate) const STOP_TIMEOUT_SECS: u64 = 120;

/// Run at most one Hyper-V unit at a time: each launch boots a utility
/// VM with its own memory footprint.
pub(crate) static VM_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Bound one spawned CLI operation. `kill_on_drop` handles cancellation;
/// this adds the complementary deadline so a wedged daemon/CLI cannot pin
/// the VM lock forever merely because the test future itself stayed alive.
pub(crate) trait CommandOutputBounded {
    fn output_bounded(
        &mut self,
        secs: u64,
    ) -> impl std::future::Future<Output = std::io::Result<std::process::Output>> + Send + '_;
}

impl CommandOutputBounded for Command {
    async fn output_bounded(&mut self, secs: u64) -> std::io::Result<std::process::Output> {
        match timeout(Duration::from_secs(secs), self.output()).await {
            Ok(result) => result,
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("command timed out after {secs}s"),
            )),
        }
    }
}

/// Server Core LTSC2025 pinned by digest — the guest image of the
/// recorded validation run (docs/validation/windows-hyperv.md). Server
/// Core carries the full Win32 surface the warden needs
/// (AppContainer/Job/registry APIs, `cmd.exe`); Nano Server is
/// deliberately not the acceptance baseline.
///
/// The image's kernel is 10.0.26100 — older than the recorded host's
/// 26200 — which is exactly what Hyper-V isolation is for (process
/// isolation would refuse the mismatch).
pub(crate) const BASE_IMAGE_PINNED: &str = "mcr.microsoft.com/windows/servercore@sha256:e18a49cbc074dfaa8e106296d51cebd62bbf6effb999f134a5c48eed1c2334e1";

/// Decode the first text content item of a raw JSON-RPC tool response.
/// Assertions must compare this decoded text, not the JSON spelling, so
/// escaping in the wire encoding cannot hide a successful read.
pub(crate) fn tool_response_text(line: &str) -> String {
    let json = nojson::RawJson::parse(line).expect("tool response is valid JSON");
    let result = json
        .value()
        .to_member("result")
        .expect("result member")
        .required()
        .expect("result present");
    let mut content = result
        .to_member("content")
        .expect("content member")
        .required()
        .expect("content present")
        .to_array()
        .expect("content array");
    let first = content.next().expect("first content item");
    first
        .to_member("text")
        .expect("text member")
        .required()
        .expect("text present")
        .to_unquoted_string_str()
        .expect("text string")
        .into_owned()
}

pub(crate) fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hyperv")
}

/// Record descendant-containment evidence as inconclusive without
/// letting it masquerade as a pass. The certification host sets
/// `MCP_WRIT_REQUIRE_HYPERV_TESTS=1`; there the descendant probe must
/// actually run, so an inconclusive platform refusal fails the test.
pub(crate) fn descendant_inconclusive(leg: &str, reason: &str) {
    assert!(
        std::env::var("MCP_WRIT_REQUIRE_HYPERV_TESTS").as_deref() != Ok("1"),
        "{leg} descendant validation is required on the certification host: {reason}"
    );
    eprintln!("INCONCLUSIVE: {leg} descendant validation did not run: {reason}");
}

// ─── prerequisites ─────────────────────────────────────────────────────

/// Run a blocking step (subprocess probe, fixture compile, dir setup)
/// off the async runtime — same convention as `kata_vm_e2e.rs`. A panic
/// inside (e.g. a `MCP_WRIT_REQUIRE_*` assertion in `skip_hyperv_test`)
/// is re-raised on the test task so required-test failures are never
/// swallowed into a skip.
pub(crate) async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    match tokio::task::spawn_blocking(f).await {
        Ok(v) => v,
        Err(e) => std::panic::resume_unwind(e.into_panic()),
    }
}

/// The engine must be a Windows `dockerd` — `docker info` reports the
/// daemon's OS, not the CLI's. 5 s bound like `common::docker_available`.
pub(crate) fn docker_engine_is_windows() -> bool {
    let child = StdCommand::new("docker")
        .args(["info", "--format", "{{.OSType}}"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    match child {
        Ok(mut child) => {
            let start = Instant::now();
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => {
                        let mut s = String::new();
                        use std::io::Read;
                        let _ = child.stdout.take().unwrap().read_to_string(&mut s);
                        break s.trim().eq_ignore_ascii_case("windows");
                    }
                    Ok(None) => {
                        if start.elapsed().as_secs() > 5 {
                            let _ = child.kill();
                            let _ = child.wait();
                            break false;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(100));
                    }
                    Err(_) => break false,
                }
            }
        }
        Err(_) => false,
    }
}

pub(crate) fn check_prereqs() -> Option<String> {
    if !cfg!(windows) {
        return Some(
            "host is not Windows — Hyper-V isolated Windows containers \
                     require a Windows docker engine"
                .into(),
        );
    }
    // The pinned guest image is windows/amd64 and the probe/runner
    // binaries are host-built — an ARM64 host would produce binaries
    // the image cannot run, so arch gates alongside the OS check.
    if !cfg!(target_arch = "x86_64") {
        return Some("host is not x86_64 — the pinned guest image is windows/amd64".into());
    }
    if !common::docker_available() {
        return Some("docker daemon unavailable".into());
    }
    if !docker_engine_is_windows() {
        return Some("docker engine is not in Windows containers mode (OSType != windows)".into());
    }
    None
}

/// Bound a synchronous fixture/teardown CLI wait. On expiry the CLI is
/// terminated and reaped before the error is reported, so a wedged child
/// cannot pin `VM_LOCK` indefinitely.
fn sync_wait_bounded(
    mut child: std::process::Child,
    timeout: std::time::Duration,
    what: &str,
) -> Result<std::process::ExitStatus, String> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{what} timed out"));
            }
            Err(e) => return Err(format!("{what} wait failed: {e}")),
        }
    }
}

// ─── fixture build ─────────────────────────────────────────────────────

/// Compile `hyperv_probe_server.rs` once per test binary with plain
/// rustc — same contract as `common::compiled_open_path_fixture`. The
/// probe needs Win32 FFI (`TokenIsAppContainer` etc.) declared inline —
/// no external crates — so a bare `rustc` suffices.
struct ProbeInner {
    /// Owner of the compilation directory. It drops when the last active
    /// test/image-build consumer drops its `CompiledProbe`, removing the
    /// temporary tree instead of leaking it through `TempDir::keep`.
    _dir: tempfile::TempDir,
    path: PathBuf,
}

/// Shared handle to the compiled probe. The cache stores only a weak
/// reference: concurrent consumers share one compilation, but once the
/// last consumer finishes the owning tempdir is deleted.
pub(crate) struct CompiledProbe {
    inner: Arc<ProbeInner>,
}

impl std::ops::Deref for CompiledProbe {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.inner.path
    }
}

impl AsRef<Path> for CompiledProbe {
    fn as_ref(&self) -> &Path {
        &self.inner.path
    }
}

pub(crate) fn compiled_hyperv_probe() -> Option<CompiledProbe> {
    static FIXTURE: OnceLock<Mutex<Weak<ProbeInner>>> = OnceLock::new();
    let cache = FIXTURE.get_or_init(|| Mutex::new(Weak::new()));
    if let Some(inner) = cache.lock().ok()?.upgrade() {
        return Some(CompiledProbe { inner });
    }
    let src = fixtures_dir().join("hyperv_probe_server.rs");
    let dir = match tempfile::Builder::new()
        .prefix("mcp_writ_hyperv_probe_")
        .tempdir()
    {
        Ok(d) => d,
        Err(e) => {
            common::skip_hyperv_test(&format!("probe tempdir failed: {e}"));
            return None;
        }
    };
    let out = dir.path().join("hyperv-probe.exe");
    let child = StdCommand::new("rustc")
        .args(["--edition", "2024", "-O", "-o"])
        .arg(&out)
        .arg(&src)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn();
    let status = match child {
        Ok(child) => sync_wait_bounded(
            child,
            std::time::Duration::from_secs(120),
            "rustc hyperv_probe_server.rs",
        ),
        Err(e) => Err(format!("rustc unavailable: {e}")),
    };
    match status {
        Ok(s) if s.success() && out.exists() => {
            let inner = Arc::new(ProbeInner {
                _dir: dir,
                path: out,
            });
            if let Ok(mut cache) = cache.lock() {
                *cache = Arc::downgrade(&inner);
            }
            Some(CompiledProbe { inner })
        }
        Ok(s) => {
            common::skip_hyperv_test(&format!("rustc hyperv_probe_server.rs failed: {s}"));
            None
        }
        Err(e) => {
            common::skip_hyperv_test(&e);
            None
        }
    }
}

/// Windows PE runner. The PE check mirrors the kata test's ELF check —
/// a non-PE runner here means the host cannot produce the guest binary —
/// and the runner must carry the `MCP_WRIT_RUNNER_CAPS` marker the same
/// way `linux_runner` requires: the marker is a byte scan, so it applies
/// to a PE unchanged.
pub(crate) fn windows_runner() -> Option<PathBuf> {
    let path = PathBuf::from(env!("CARGO_BIN_EXE_mcp-secure-runner"));
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) => {
            common::skip_hyperv_test(&format!("mcp-secure-runner is unreadable: {e}"));
            return None;
        }
    };
    if bytes.len() < 2 || bytes[..2] != *b"MZ" {
        common::skip_hyperv_test("mcp-secure-runner is not a Windows PE binary");
        return None;
    }
    if guest_report::scan_runner_caps(&bytes).is_none() {
        common::skip_hyperv_test("runner has no MCP_WRIT_RUNNER_CAPS marker");
        return None;
    }
    Some(path)
}

// ─── image build ───────────────────────────────────────────────────────

/// Build-context tempdir scoped to `build_image`: `docker build` copies
/// the context to the daemon, so nothing referenced later needs it — a
/// raw `PathBuf` would leak `mcp_writ_hyperv_img_*` under %TEMP% per run.
pub(crate) fn build_context_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("mcp_writ_hyperv_img_")
        .tempdir()
        .expect("image build context tempdir")
}

/// Why the probe image could not be built. Split deliberately: only a
/// base-image pull failure is an environment gap worth a skip — every
/// other failure (Dockerfile defect, missing context file, daemon error
/// the fixture owns) is a test failure. Treating build defects as skips
/// would report a broken fixture as "prerequisite missing" and silently
/// erase the whole validation.
#[derive(Clone)]
pub(crate) enum ImageError {
    /// The pinned base could not be pulled (network/registry) — an
    /// environment gap, safe to skip on.
    Pull(String),
    /// Everything else the fixture owns — never skippable.
    Defect(String),
}

/// Build stderr naming a pull/registry failure — the only kind of build
/// failure attributable to the environment rather than the fixture.
pub(crate) fn classify_build_stderr(tag: &str, stderr: &[u8]) -> ImageError {
    let msg = String::from_utf8_lossy(stderr);
    let lower = msg.to_lowercase();
    const PULL_HINTS: &[&str] = &[
        "failed to resolve reference",
        "pull access denied",
        "manifest unknown",
        "dial tcp",
        "i/o timeout",
        "tls handshake timeout",
        "no such host",
        "temporary failure in name resolution",
        "connection refused",
        "network is unreachable",
        "net/http",
        "service unavailable",
        "failed to fetch",
    ];
    // A network-shaped string alone is not pull evidence: daemon
    // connection failures and timeouts can carry the same hints before
    // the pull phase is ever reached. The pinned base reference (or an
    // explicit pull/manifest resolution message naming it) is required
    // before a build failure may become skippable environmental evidence.
    let pinned = BASE_IMAGE_PINNED.to_ascii_lowercase();
    let names_pinned_pull = lower.contains(&pinned)
        && (lower.contains("pull")
            || lower.contains("resolve reference")
            || lower.contains("manifest")
            || lower.contains("failed to fetch"));
    if names_pinned_pull && PULL_HINTS.iter().any(|h| lower.contains(h)) {
        ImageError::Pull(format!("docker build {tag} failed: {}", msg.trim()))
    } else {
        ImageError::Defect(format!("docker build {tag} failed: {}", msg.trim()))
    }
}

/// Pull the pinned base independently so network/registry unavailability
/// is the only skippable phase. Once the exact pinned base is local, a
/// later COPY-only `docker build` failure is a fixture/product defect —
/// never something a daemon error can relabel as environmental.
async fn docker_pull_base() -> Result<(), ImageError> {
    let inspect = Command::new("docker")
        .args(["image", "inspect", BASE_IMAGE_PINNED])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output_bounded(30)
        .await
        .map_err(|e| ImageError::Defect(format!("docker image inspect failed to run: {e}")))?;
    if inspect.status.success() {
        return Ok(());
    }
    let inspect_stderr = String::from_utf8_lossy(&inspect.stderr).to_ascii_lowercase();
    if !inspect_stderr.contains("no such image") && !inspect_stderr.contains("not found") {
        return Err(ImageError::Defect(format!(
            "docker image inspect for the pinned base failed: {}",
            inspect_stderr.trim()
        )));
    }
    let out = Command::new("docker")
        .args(["pull", BASE_IMAGE_PINNED])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output_bounded(3600)
        .await
        .map_err(|e| ImageError::Defect(format!("docker pull failed to run: {e}")))?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
    // Retrieval of the pinned upstream image is the optional environmental
    // prerequisite. Docker CLI/daemon health failures are local defects and
    // must fail the test rather than masquerade as network unavailability.
    let retrieval_failure = stderr.contains("manifest unknown")
        || stderr.contains("not found")
        || stderr.contains("unauthorized")
        || stderr.contains("pull access denied")
        || stderr.contains("timeout")
        || stderr.contains("timed out")
        || stderr.contains("temporary failure")
        || stderr.contains("connection reset")
        || stderr.contains("no such host")
        || stderr.contains("network is unreachable")
        || stderr.contains("tls handshake timeout")
        || stderr.contains("i/o timeout");
    let kind = if retrieval_failure {
        ImageError::Pull
    } else {
        ImageError::Defect
    };
    Err(kind(format!(
        "docker pull {BASE_IMAGE_PINNED} failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    )))
}

pub(crate) async fn docker_build(context: &Path, tag: &str) -> Result<(), ImageError> {
    docker_build_with_args(context, tag, &[]).await
}

pub(crate) async fn docker_build_with_args(
    context: &Path,
    tag: &str,
    extra_build_args: &[String],
) -> Result<(), ImageError> {
    docker_pull_base().await?;
    let mut cmd = Command::new("docker");
    cmd.args(["build", "--isolation", "hyperv"])
        .args(["--build-arg", &format!("BASE_IMAGE={BASE_IMAGE_PINNED}")]);
    for a in extra_build_args {
        cmd.args(["--build-arg", a]);
    }
    cmd.args(["-t", tag, "-f"])
        .arg(context.join("Dockerfile"))
        .arg(context);
    let out = cmd
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        // A dropped future must kill the CLI — otherwise an interrupted
        // build keeps running detached. The build's one deadline is the
        // pull-dominated one-hour budget.
        .kill_on_drop(true)
        .output_bounded(3600)
        .await
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::TimedOut {
                ImageError::Defect(
                    "docker build timed out after the pinned base pull phase".to_string(),
                )
            } else {
                ImageError::Defect(format!("docker build failed to run: {e}"))
            }
        })?;
    if out.status.success() {
        Ok(())
    } else {
        Err(ImageError::Defect(format!(
            "docker build {tag} failed after the pinned base was pulled: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

/// The probe image mirrors the product's wrap contract: the probe is the
/// payload, `mcp-secure-runner` is PID 1, the policy is baked in, and the
/// launch still mounts a fresh policy copy — the same dual-channel shape
/// as the kata harness. Returns the secure image tag.
pub(crate) async fn build_image(runner: &Path, probe: &Path) -> Result<String, ImageError> {
    let work = build_context_dir();
    let ctx = work.path();
    let copy_defect = |e: std::io::Error| ImageError::Defect(e.to_string());
    std::fs::copy(runner, ctx.join("mcp-secure-runner.exe")).map_err(copy_defect)?;
    std::fs::copy(probe, ctx.join("hyperv-probe.exe")).map_err(copy_defect)?;
    std::fs::copy(fixtures_dir().join("policy.kdl"), ctx.join("policy.kdl"))
        .map_err(copy_defect)?;
    std::fs::copy(fixtures_dir().join("Dockerfile"), ctx.join("Dockerfile"))
        .map_err(copy_defect)?;
    let crt = vcruntime_dll().ok_or_else(|| {
        ImageError::Defect("no vcruntime140.dll on the host to ship app-local".to_string())
    })?;
    std::fs::copy(crt, ctx.join("vcruntime140.dll")).map_err(copy_defect)?;
    // Record the runner's capability marker as informational image
    // metadata — the same contract `wrap-image`/`containerize` emit.
    // Launch-time capability is scanned from the host-mounted runner.
    let caps = guest_report::scan_runner_caps(&std::fs::read(runner).map_err(copy_defect)?)
        .ok_or_else(|| ImageError::Defect("runner has no MCP_WRIT_RUNNER_CAPS marker".into()))?;
    let tag = format!("mcp-writ-hyperv-probe:{}", uuid::Uuid::new_v4().simple());
    docker_build_with_args(ctx, &tag, &[format!("RUNNER_CAPS={}", caps.env_value())]).await?;
    Ok(tag)
}

/// Server Core does not carry the MSVC CRT (`VCRUNTIME140.dll`); an
/// MSVC-built exe fails loader lock there. Ship the redistributable
/// app-local: prefer the host's System32 copy (present wherever MSVC
/// binaries already run), else the VS/BuildTools redist drop.
pub(crate) fn vcruntime_dll() -> Option<PathBuf> {
    let sys32 = PathBuf::from(r"C:\Windows\System32\vcruntime140.dll");
    if sys32.is_file() {
        return Some(sys32);
    }
    for root in [
        r"C:\Program Files (x86)\Microsoft Visual Studio",
        r"C:\Program Files\Microsoft Visual Studio",
    ] {
        let Ok(editions) = std::fs::read_dir(root) else {
            continue;
        };
        for edition in editions.flatten() {
            let Ok(products) = std::fs::read_dir(edition.path()) else {
                continue;
            };
            for product in products.flatten() {
                let redist = product.path().join(r"VC\Redist\MSVC");
                let Ok(versions) = std::fs::read_dir(&redist) else {
                    continue;
                };
                for version in versions.flatten() {
                    let Ok(cabinet) = std::fs::read_dir(version.path().join("x64")) else {
                        continue;
                    };
                    for dir in cabinet.flatten() {
                        let dll = dir.path().join("vcruntime140.dll");
                        if dll.is_file() {
                            return Some(dll);
                        }
                    }
                }
            }
        }
    }
    None
}

struct SharedImageInner {
    tag: String,
}

impl Drop for SharedImageInner {
    fn drop(&mut self) {
        // The cache holds only a weak reference. When the last test-owned
        // handle drops, this single owner removes the tag; individual test
        // cleanup never removes it while another test still uses it.
        if let Ok(child) = StdCommand::new("docker")
            .args(["image", "rm", "-f", &self.tag])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            let _ = sync_wait_bounded(
                child,
                std::time::Duration::from_secs(STOP_TIMEOUT_SECS),
                "docker image rm",
            );
        }
    }
}

/// Cloneable test-owned handle to the shared image. The image tag itself is
/// owned by `SharedImageInner` and removed only when the last handle drops.
#[derive(Clone)]
pub(crate) struct SharedImage(std::sync::Arc<SharedImageInner>);

impl std::ops::Deref for SharedImage {
    type Target = str;
    fn deref(&self) -> &Self::Target {
        &self.0.tag
    }
}

impl std::fmt::Display for SharedImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0.tag)
    }
}

static IMAGE_CACHE: tokio::sync::Mutex<Option<Weak<SharedImageInner>>> =
    tokio::sync::Mutex::const_new(None);

pub(crate) async fn shared_image(runner: &Path, probe: &Path) -> Result<SharedImage, ImageError> {
    let mut cache = IMAGE_CACHE.lock().await;
    if let Some(inner) = cache.as_ref().and_then(Weak::upgrade) {
        return Ok(SharedImage(inner));
    }
    let tag = build_image(runner, probe).await?;
    let inner = std::sync::Arc::new(SharedImageInner { tag });
    *cache = Some(std::sync::Arc::downgrade(&inner));
    Ok(SharedImage(inner))
}

/// Build the probe image or resolve the gate: a base-image pull failure
/// is a missing prerequisite (skip); any other build failure is a
/// fixture defect and must fail the test — never be silenced into a skip.
pub(crate) async fn image_or_skip(runner: &Path, probe: &Path) -> Option<SharedImage> {
    match shared_image(runner, probe).await {
        Ok(tag) => Some(tag),
        Err(ImageError::Pull(e)) => {
            common::skip_hyperv_test(&format!("base image pull failed: {e}"));
            None
        }
        Err(ImageError::Defect(e)) => panic!("hyperv probe image build failed: {e}"),
    }
}

// ─── session driver ────────────────────────────────────────────────────

pub(crate) struct SessionDirs {
    pub(crate) _root: tempfile::TempDir,
    pub(crate) policy: PathBuf,
    pub(crate) workspace: PathBuf,
    pub(crate) logs: PathBuf,
    pub(crate) report: PathBuf,
    pub(crate) share: PathBuf,
}

/// Evidence the validation job retains per session: guest + host launch
/// reports, the audit trail, and the test's own metrics / lifecycle /
/// host-identity records — never staged executables, the workspace's
/// arbitrary writes, or RPC bodies.
pub(crate) const SESSION_EVIDENCE: &[&str] = &[
    "metrics.json",
    "lifecycle.json",
    "host-identity.json",
    "report/report.json",
    "report/host-launch-report.json",
    "report/host-kill-report.json",
    "report/host-refusal-report.json",
    "logs/audit.jsonl",
];

impl Drop for SessionDirs {
    fn drop(&mut self) {
        common::copy_session_evidence(
            "MCP_WRIT_HYPERV_EVIDENCE_DIR",
            self._root.path(),
            SESSION_EVIDENCE,
        );
    }
}

/// Scratch root: the validation job's `MCP_WRIT_HYPERV_TEST_ROOT`, else
/// `target/hyperv-tests` under the checkout.
pub(crate) fn test_root() -> PathBuf {
    common::vm_test_root("MCP_WRIT_HYPERV_TEST_ROOT", "hyperv-tests")
}

/// Host directories that become the guest's mounts. Windows bind mounts
/// take `C:\host\dir:C:\guest\dir` — forward slashes are accepted on both
/// sides but kept Windows-native for the -v parser.
pub(crate) fn session_dirs() -> SessionDirs {
    session_dirs_in(&test_root())
}

pub(crate) fn session_dirs_in(parent: &Path) -> SessionDirs {
    let root = tempfile::Builder::new()
        .prefix("mcp_writ_hyperv_run_")
        .tempdir_in(parent)
        .expect("session tempdir");
    let policy = root.path().join("policydir");
    let workspace = root.path().join("workspace");
    let logs = root.path().join("logs");
    let report = root.path().join("report");
    let share = root.path().join("share");
    for d in [&policy, &workspace, &logs, &report, &share] {
        std::fs::create_dir_all(d).expect("session dir");
    }
    std::fs::copy(fixtures_dir().join("policy.kdl"), policy.join("policy.kdl"))
        .expect("copy policy");
    SessionDirs {
        _root: root,
        policy,
        workspace,
        logs,
        report,
        share,
    }
}

/// Session dirs for the `run-image` legs under a write-restricted
/// ancestry. `run-image` pins `--log-dir` and walks every ancestor for
/// untrusted replace access — a dev checkout's `target/` grants it
/// (`Authenticated Users: Modify` by construction), so the launch's
/// mount gate refuses the scratch root the harness sessions use. The
/// user profile admits write only to the owner and trusted services.
pub(crate) fn run_image_session_dirs() -> SessionDirs {
    let profile = std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .expect("USERPROFILE must be set for the run-image session dirs");
    let parent = profile.join(".mcp-writ").join("hyperv-tests");
    std::fs::create_dir_all(&parent).expect("create run-image session root");
    let dirs = session_dirs_in(&parent);
    // The launch mounts only the contract channels, so the mount-scoped
    // policy variant replaces the copied harness policy — see
    // `policy-run-image.kdl` for why in-image grants cannot resolve on
    // a Windows guest.
    std::fs::copy(
        fixtures_dir().join("policy-run-image.kdl"),
        dirs.policy.join("policy.kdl"),
    )
    .expect("copy run-image policy");
    // The policy mount's host source is NOT `dirs.policy`: the runner
    // exports the bound policy into its private launch staging dir and
    // binds that read-only (`runner.rs` `policy_share_host`). Leg 5's
    // matching `sub/` + ACE prep therefore happens in the stdio session
    // against the daemon-recorded mount `Source`, not here.
    dirs
}

/// Session dirs for the stdio test, including the writable audit-mount
/// subtree only that test uses. The external-kill test intentionally does
/// not depend on icacls/DACL verification to reach `docker kill`.
pub(crate) fn run_image_stdio_session_dirs() -> SessionDirs {
    let dirs = run_image_session_dirs();
    // The allowed-write leg targets `sub/` inside the writable audit
    // mount — `dirs.logs` is that bind's actual host source (the launch
    // pins and mounts it as-is), so the dir must exist before launch
    // for the guest to see it. The guest sees the host object's DACL
    // through the bind, and the workload's AppContainer SID has no ACE
    // on `sub/` — without a grant every write dies at the DACL layer
    // and mount mode is never reached. A host-side `ALL APPLICATION
    // PACKAGES` ACE — a group the non-LPAC token keeps — makes DACL
    // allow the write, and `verify_sid_write_grant` asserts that ACE
    // on `sub/` so "guest DACL allows it" is verified, not assumed.
    std::fs::create_dir_all(dirs.logs.join("sub")).expect("create audit-mount sub");
    grant_all_app_packages(&dirs.logs.join("sub"));
    dirs
}

/// Grant `ALL APPLICATION PACKAGES` modify on `dir`, spelled as a SID
/// so the grant is locale-independent. The outcome is verified through
/// the security-descriptor API rather than icacls's localized output —
/// the command's exit status is checked, then the DACL is walked for
/// the trustee's write-allowing ACE.
#[cfg(windows)]
pub(crate) fn grant_all_app_packages(dir: &Path) {
    let out = StdCommand::new("icacls")
        .arg(dir)
        .args(["/grant", "*S-1-15-2-1:(OI)(CI)(M)"])
        .output()
        .expect("icacls must spawn on a Windows host");
    assert!(
        out.status.success(),
        "icacls grant on {} failed: {}{}",
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    verify_sid_write_grant(dir, "S-1-15-2-1");
}

/// `GetNamedSecurityInfoW`'s heap allocation and any SID built by
/// `ConvertStringSidToSidW` are `LocalFree`d on every path.
#[cfg(windows)]
pub(crate) struct LocalFreeGuard(*mut std::ffi::c_void);

#[cfg(windows)]
impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
        use windows::Win32::Foundation::{HLOCAL, LocalFree};
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.0)));
        }
    }
}

/// Structured proof that `dir`'s DACL carries an access-allowed ACE
/// handing the `sddl` trustee write rights — `GetNamedSecurityInfoW` +
/// `GetAce` + `EqualSid`, no localized tool output involved.
#[cfg(windows)]
pub(crate) fn verify_sid_write_grant(dir: &Path, sddl: &str) {
    use std::ffi::c_void;

    use windows::Win32::Security::Authorization::{
        ConvertStringSidToSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation, PSECURITY_DESCRIPTOR, PSID,
    };
    use windows::core::HSTRING;

    let mut trustee = PSID(std::ptr::null_mut());
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { ConvertStringSidToSidW(&HSTRING::from(sddl), &mut trustee) }
        .expect("the SDDL trustee SID must parse");
    let _trustee_guard = LocalFreeGuard(trustee.0);

    let name = dir.to_string_lossy();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        GetNamedSecurityInfoW(
            &HSTRING::from(name.as_ref()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut dacl),
            None,
            &mut sd,
        )
    }
    .ok()
    .unwrap_or_else(|e| panic!("GetNamedSecurityInfoW on {}: {e}", dir.display()));
    let _sd_guard = LocalFreeGuard(sd.0);
    assert!(
        !dacl.is_null(),
        "a null DACL is unrestricted — the fixture dir must carry a real DACL"
    );
    let mut info = ACL_SIZE_INFORMATION::default();
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        GetAclInformation(
            dacl,
            &mut info as *mut _ as *mut c_void,
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    }
    .expect("GetAclInformation on the fixture dir DACL");

    // An (M) grant expands to specific rights; FILE_WRITE_DATA (0x2,
    // FILE_ADD_FILE on a directory) is the bit the create_file leg
    // needs. Only ACEs that apply to `dir` itself count — an
    // inherit-only ACE grants children, not this object.
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0x00;
    const ACCESS_DENIED_ACE_TYPE: u8 = 0x01;
    const INHERIT_ONLY_ACE: u8 = 0x08;
    const FILE_WRITE_DATA_BIT: u32 = 0x2;
    let acl_end = dacl.cast::<u8>().wrapping_add(info.AclBytesInUse as usize);
    let mut granted = false;
    let mut denied = false;
    for i in 0..info.AceCount {
        let mut ace: *mut c_void = std::ptr::null_mut();
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { GetAce(dacl, i, &mut ace) }.expect("GetAce inside the DACL bounds");
        let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
        if ace.is_null()
            || ace.cast::<u8>() < dacl.cast::<u8>()
            || ace
                .cast::<u8>()
                .wrapping_add(size_of::<ACCESS_ALLOWED_ACE>())
                > acl_end
        {
            continue;
        }
        let (ace_type, ace_flags, mask) =
            unsafe { ((*ace).Header.AceType, (*ace).Header.AceFlags, (*ace).Mask) }; // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if ace_flags & INHERIT_ONLY_ACE != 0 || mask & FILE_WRITE_DATA_BIT == 0 {
            continue;
        }
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let sid = unsafe { PSID(&raw const (*ace).SidStart as *mut c_void) };
        let matching_trustee = if ace_type == ACCESS_ALLOWED_ACE_TYPE {
            // SAFETY: both SID pointers are live for this bounded DACL scan.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { EqualSid(sid, trustee) }.is_ok()
        } else {
            false
        };
        if ace_type == ACCESS_DENIED_ACE_TYPE {
            // A deny ACE anywhere in the DACL can take precedence in the
            // workload token's effective access. The fixture does not model
            // group membership here, so treat any write-deny as invalidating
            // the control rather than letting a matching allow ACE pass alone.
            denied = true;
        } else if matching_trustee {
            granted = true;
        }
    }
    assert!(
        granted,
        "the {sddl} write-allowing ACE is missing from {}'s DACL",
        dir.display()
    );
    assert!(
        !denied,
        "a {sddl} write-deny ACE on {} means the allow ACE does not prove effective write access",
        dir.display()
    );
}

#[cfg(not(windows))]
pub(crate) fn grant_all_app_packages(_dir: &Path) {}

/// Extract one mount's typed `RW`/`Source` fields from `{{json .Mounts}}`
/// — slash/case-normalized because inspect echoes the `-v` spelling the
/// launch passed. JSON keeps a Windows source containing `;` intact, which
/// the old delimiter rendering could not.
pub(crate) fn mount_entry(mounts: &str, guest_path: &str) -> Option<(bool, String)> {
    let want = guest_path.replace('/', "\\");
    let json = nojson::RawJson::parse(mounts).ok()?;
    for mount in json.value().to_array().ok()? {
        let dest = mount
            .to_member("Destination")
            .ok()
            .and_then(|m| m.optional())
            .and_then(|v| v.to_unquoted_string_str().ok())?;
        if !dest.replace('/', "\\").eq_ignore_ascii_case(&want) {
            continue;
        }
        let rw = mount
            .to_member("RW")
            .ok()
            .and_then(|m| m.optional())
            .and_then(|v| v.as_boolean_str().ok())?
            == "true";
        let source = mount
            .to_member("Source")
            .ok()
            .and_then(|m| m.optional())
            .and_then(|v| v.to_unquoted_string_str().ok())?
            .into_owned();
        return Some((rw, source));
    }
    None
}

pub(crate) fn mount_rw(mounts: &str, guest_path: &str) -> Option<bool> {
    mount_entry(mounts, guest_path).map(|(rw, _)| rw)
}

/// The bind's host `Source` — for the product's policy mount this is
/// the runner's private launch staging dir, not the harness policy dir
/// the `--policy` file came from.
pub(crate) fn mount_source(mounts: &str, guest_path: &str) -> Option<PathBuf> {
    mount_entry(mounts, guest_path).map(|(_, s)| PathBuf::from(s))
}

/// `-v` argument `host:guest`. `display()` emits `C:\…`-style paths on
/// Windows; the docker CLI parses drive-letter sources fine.
pub(crate) fn mount(host: &Path, guest: &str) -> String {
    format!("{}:{guest}", host.display())
}

/// Read-only `-v` — the product marks the policy bind `writable: false`
/// (oci.rs maps that to `:ro`), and the harness must replicate it: bind
/// mounts bypass the AppContainer DACL layer, so an RW policy mount
/// would let the guest rewrite the host's policy file.
pub(crate) fn mount_ro(host: &Path, guest: &str) -> String {
    format!("{}:ro", mount(host, guest))
}

/// Spawn `docker run --isolation=hyperv` replicating the product's
/// `run-image` argument shape: policy share, audit + report mounts,
/// workspace, launch id env. `--rm` owns container cleanup; the utility
/// VM itself is torn down by vmcompute on exit.
///
/// `--user ContainerAdministrator` pins the guest identity so DACL-grant
/// writes succeed and deny legs are attributable: an administrator could
/// reach the denied paths; the AppContainer child cannot.
pub(crate) fn spawn_hyperv_session(
    image: &str,
    dirs: &SessionDirs,
    launch_id: &str,
    name: Option<&str>,
    auto_remove: bool,
) -> tokio::process::Child {
    guest_report::stage_report_key(&dirs.report, &common::guest_report_test_key())
        .expect("stage guest report key");
    let mut cmd = Command::new("docker");
    // Mirrors `container_run_args`: `-i --rm --no-healthcheck`, the
    // channel-var clears, then the launch's own options.
    cmd.args(["run", "-i", "--no-healthcheck", "--isolation", "hyperv"]);
    if auto_remove {
        cmd.arg("--rm");
    }
    if let Some(name) = name {
        cmd.args(["--name", name]);
    }
    cmd.args([
        "--user",
        "ContainerAdministrator",
        "-e",
        "MCP_WRIT_ENV=",
        "-e",
        "MCP_WRIT_SKIP_SANDBOX=",
        "-e",
        "MCP_WRIT_FAIL_ON=",
        "-e",
        "MCP_WRIT_SERVER=hyperv-probe",
        "-e",
        &format!("MCP_WRIT_LAUNCH_ID={launch_id}"),
        "-e",
        &format!("{}=", guest_report::PROBE_LANDLOCK_ABI_ENV),
        // The guest-side report mount path spelled the Windows way — a
        // root-relative `/run/...` only resolves to C: while the runner's
        // cwd sits on the C: drive; the explicit drive letter does not
        // depend on that accident.
        "-e",
        &format!(
            "{}=C:\\run\\mcp-secure\\report",
            guest_report::REPORT_OUT_ENV
        ),
        // `MCP_WRIT_SHARE_ROOTS` is the launch channel the product's
        // `container_run_args` fills from the mount list — the harness
        // replicates that contract by hand. Every tool-arg path under a
        // listed root skips the replaceable-ancestry walk, which the
        // utility VM's C:\ root DACL could never pass. `C:\share` and
        // the in-image dirs the legs exercise (`C:\writ-deny`,
        // `C:\Windows`) are declared for the same reason: a denied leg
        // must reach the DACL layer to record `os error 5`, and only
        // the guest workload — never the host — could retarget them.
        // `C:\mcp-secure`/`C:\probe`/`C:\etc\mcp-secure` cover the image
        // content the launch binds (entrypoint exe, runner dir, policy
        // tree).
        "-e",
        "MCP_WRIT_SHARE_ROOTS=C:\\workspace;C:\\share;C:\\writ-deny;C:\\Windows;C:\\mcp-secure;C:\\probe;C:\\etc\\mcp-secure",
    ]);
    cmd.args([
        "-v",
        &mount_ro(&dirs.policy, "C:\\etc\\mcp-secure"),
        "-v",
        &mount(&dirs.workspace, "C:\\workspace"),
        "-v",
        &mount(&dirs.logs, "C:\\var\\log\\mcp-secure"),
        "-v",
        &mount(&dirs.report, "C:\\run\\mcp-secure\\report"),
        // An ungranted host share: whether the AppContainer DACL layer can
        // deny a bind-mounted path is itself part of the validation.
        "-v",
        &mount(&dirs.share, "C:\\share"),
        image,
    ]);
    // stderr inherits the test's own (container_e2e convention): the
    // runner's tracing is diagnostic on failure, and a piped stderr that
    // nobody drains can deadlock the guest once the pipe buffer fills.
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .expect("docker run --isolation=hyperv failed to spawn")
}

/// One request/response round-trip tracked by id; responses may arrive
/// out of order, so buffered lines are kept for later lookups.
pub(crate) struct Wire {
    pub(crate) lines: Vec<String>,
    pub(crate) reader: BufReader<tokio::process::ChildStdout>,
    pub(crate) writer: Option<tokio::process::ChildStdin>,
}

impl Wire {
    pub(crate) async fn send(&mut self, line: &str) {
        let w = self.writer.as_mut().expect("stdin is still open");
        w.write_all(line.as_bytes()).await.expect("write request");
        w.write_all(b"\n").await.expect("write newline");
        w.flush().await.expect("flush request");
    }

    /// Read until a response for `id` arrives; earlier lines are kept in
    /// the buffer so out-of-order responses are still found.
    pub(crate) async fn wait_id(&mut self, id: i64, secs: u64) -> Option<String> {
        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            if let Some(pos) = self.lines.iter().position(|l| frame_id(l) == Some(id)) {
                return Some(self.lines.remove(pos));
            }
            let remaining = deadline.checked_duration_since(Instant::now())?;
            let mut buf = String::new();
            match timeout(remaining, self.reader.read_line(&mut buf)).await {
                Ok(Ok(0)) => return None, // EOF
                Ok(Ok(_)) => self.lines.push(buf),
                Ok(Err(_)) | Err(_) => return None, // read error or deadline hit
            }
        }
    }

    /// Signal EOF on stdin while keeping `self` — and therefore the
    /// stdout reader — alive. Dropping the reader before `child.wait()`
    /// would close the stdout pipe early: a late write from the guest
    /// could then EPIPE the docker CLI into a nonzero exit status.
    pub(crate) fn close_stdin(&mut self) {
        drop(self.writer.take());
    }
}

pub(crate) fn frame_id(line: &str) -> Option<i64> {
    mcp_writ::protocol::jsonrpc_id_as_i64(line)
}

pub(crate) fn request(id: i64, method: &str, params: &str) -> String {
    format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"{method}\",\"params\":{params}}}")
}

pub(crate) fn tool_call(id: i64, name: &str, args: &str) -> String {
    request(
        id,
        "tools/call",
        &format!("{{\"name\":\"{name}\",\"arguments\":{args}}}"),
    )
}

// ─── host-side evidence helpers ────────────────────────────────────────

/// `docker inspect` field for `name`, or `None` when the container is
/// gone — used for both the isolation record and teardown checks.
/// Inspect a container field with distinct outcomes: `Ok(None)` means
/// the engine confirmed the object is absent, while `Err` means the
/// inspection itself never produced evidence (spawn failure, daemon
/// connection failure, or another inspect error).
pub(crate) async fn inspect_field_result(
    name: &str,
    format: &str,
) -> Result<Option<String>, String> {
    let output = Command::new("docker")
        .args(["container", "inspect", name, "--format", format])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output_bounded(30)
        .await
        .map_err(|e| format!("docker inspect failed to run: {e}"))?;
    if output.status.success() {
        let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if value.is_empty() {
            return Err(format!(
                "docker inspect succeeded for {name} but the requested field was empty"
            ));
        }
        return Ok(Some(value));
    }
    let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
    if stderr.contains("no such container") || stderr.contains("no such object") {
        Ok(None)
    } else {
        Err(format!(
            "docker inspect failed with {}: {}",
            output.status,
            stderr.trim()
        ))
    }
}

pub(crate) async fn inspect_field(name: &str, format: &str) -> Option<String> {
    inspect_field_result(name, format).await.ok().flatten()
}

/// Image-specific inspection. Container inspection must never satisfy an
/// image-metadata assertion merely because the engine resolved the same
/// object name differently.
pub(crate) async fn inspect_image_field_result(
    image: &str,
    format: &str,
) -> Result<Option<String>, String> {
    let output = Command::new("docker")
        .args(["image", "inspect", image, "--format", format])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output_bounded(30)
        .await
        .map_err(|e| format!("docker image inspect failed to run: {e}"))?;
    if output.status.success() {
        let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if value.is_empty() {
            return Err(format!(
                "docker image inspect succeeded for {image} but the requested field was empty"
            ));
        }
        return Ok(Some(value));
    }
    let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
    if stderr.contains("no such image") {
        Ok(None)
    } else {
        Err(format!(
            "docker image inspect failed with {}: {}",
            output.status,
            stderr.trim()
        ))
    }
}

/// `docker stats --no-stream` memory usage (MiB) for `name` — the
/// utility VM's accounting. `None` when unreadable: the metric is
/// supplemental to the session assertions, not a gate.
pub(crate) async fn docker_mem_mib(name: &str) -> Option<f64> {
    let out = Command::new("docker")
        .args(["stats", name, "--no-stream", "--format", "{{.MemUsage}}"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .output_bounded(30)
        .await
        .ok()?;
    // "12.34MiB / 2GiB" — take the usage side and normalise the unit.
    let usage = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let first = usage.split('/').next()?.trim().to_string();
    let num: String = first
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let value: f64 = num.parse().ok()?;
    let mib = match first[num.len()..].trim_start().to_lowercase().as_str() {
        "b" => value / (1024.0 * 1024.0),
        "kib" => value / 1024.0,
        "gib" => value * 1024.0,
        _ => value,
    };
    Some(mib)
}

/// True while at least one `vmwp.exe` (Hyper-V worker process) exists —
/// the utility-VM analogue of the kata test's QEMU check. Windows has no
/// `pgrep`; `tasklist /FI` is the image-name filter shipped on every
/// supported build.
pub(crate) async fn vmwp_running() -> bool {
    Command::new("tasklist")
        .args(["/FI", "IMAGENAME eq vmwp.exe", "/NH"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .output_bounded(30)
        .await
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("vmwp.exe"))
        .unwrap_or(false)
}

/// Poll `f` until it holds or `secs` elapse — VM boot/teardown speed
/// varies with host load, so lifecycle checks must not rely on fixed
/// sleeps.
pub(crate) async fn poll<Fut>(secs: u64, ms: u64, mut f: impl FnMut() -> Fut) -> bool
where
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if tokio::time::timeout(remaining, f()).await.unwrap_or(false) {
            return true;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        tokio::time::sleep(Duration::from_millis(ms).min(remaining)).await;
    }
    false
}

/// Remove exactly one invocation-owned image tag on drop. Tag lifetimes
/// in the wrap-image test otherwise leak uniquely named images whenever
/// an assertion fails mid-test.
pub(crate) struct ImageTagGuard(pub(crate) String);

impl Drop for ImageTagGuard {
    fn drop(&mut self) {
        let Ok(child) = StdCommand::new("docker")
            .args(["image", "rm", "-f", &self.0])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return;
        };
        let _ = sync_wait_bounded(
            child,
            std::time::Duration::from_secs(STOP_TIMEOUT_SECS),
            "docker image rm",
        );
    }
}

/// Removes the named container on drop — including on panic — so a
/// failed assertion cannot leave a running utility VM behind.
pub(crate) struct ContainerGuard(pub(crate) String);

impl Drop for ContainerGuard {
    fn drop(&mut self) {
        // Poll with a deadline instead of blocking on .status(): a wedged
        // docker daemon must not hang the test process inside Drop.
        let removal = StdCommand::new("docker")
            .args(["rm", "-f", &self.0])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())
            .and_then(|child| {
                sync_wait_bounded(
                    child,
                    std::time::Duration::from_secs(STOP_TIMEOUT_SECS),
                    "docker rm -f",
                )
            });
        let mut removal_failed = match removal {
            Ok(status) if status.success() => false,
            Ok(status) => {
                eprintln!("docker rm -f {} exited with {status}", self.0);
                true
            }
            Err(e) => {
                eprintln!("docker rm -f {} did not complete: {e}", self.0);
                true
            }
        };
        if removal_failed {
            // A removal error is acceptable only when the engine explicitly
            // confirms the object is already absent. Otherwise report the
            // leftover without panicking during unwinding.
            let inspect = StdCommand::new("docker")
                .args(["container", "inspect", &self.0])
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| e.to_string())
                .and_then(|child| {
                    sync_wait_bounded(
                        child,
                        std::time::Duration::from_secs(STOP_TIMEOUT_SECS),
                        "docker container inspect",
                    )
                });
            match inspect {
                Ok(status) if !status.success() => removal_failed = false,
                Ok(_) => eprintln!("container {} survived docker rm -f", self.0),
                Err(e) => eprintln!("container {} absence could not be confirmed: {e}", self.0),
            }
        }
        let _ = removal_failed;
    }
}

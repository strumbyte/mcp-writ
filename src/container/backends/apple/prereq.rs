//! Validated-host prerequisite probing for the Apple `container` substrate.

use super::{
    APPLE_CLI, APPLE_RUNTIME_NAME, APPLE_SERVER_APP, BackendError, MIN_MACOS_MAJOR, MIN_MINOR,
    PROBE_TIMEOUT, SUPPORTED_MAJOR,
};
use crate::container::engine::{BoxFuture, ContainerEngine, EngineError, bounded_cmd_output};
use crate::execution::{TargetArch, TargetOs};

/// Which validated-configuration prerequisite an apple probe failed
/// on — the stable tags `plan` maps to remediation text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ApplePrereq {
    /// The CLI host OS is not macOS — the substrate is an Apple
    /// Virtualization.framework product.
    HostOs,
    /// The host is not arm64 Apple Silicon — the validated path runs
    /// native arm64 guests only.
    HostArch,
    /// The resolved driver is not Apple's `container` CLI, or `system
    /// status` reports a foreign apiserver identity.
    Driver,
    /// `container system status` / `system property list` failed or
    /// timed out — the substrate cannot be probed.
    SystemProbe,
    /// The apiserver answered but is not `running` — the service needs
    /// `container system start`, which mcp-writ never runs itself.
    SystemStopped,
    /// macOS is older than the substrate's minimum (26), or the host
    /// version could not be determined.
    HostVersion,
    /// CLI or apiserver version is outside the validated 1.5.x line.
    Version,
    /// `system property list` records no guest kernel — the substrate
    /// cannot boot a VM.
    Kernel,
}

/// A refused apple prerequisite: which check failed plus the human
/// detail `check`/`plan` surface.
#[derive(Debug)]
pub(crate) struct ApplePrereqFailure {
    pub prereq: ApplePrereq,
    pub detail: String,
}

impl ApplePrereqFailure {
    fn new(prereq: ApplePrereq, detail: String) -> Self {
        Self { prereq, detail }
    }

    /// Map to the launch-refusal error: a failed substrate probe is a
    /// launch-path failure; an absent prerequisite is an unsuitable
    /// environment, which refuses as `Unsupported` (never a fallback).
    pub(super) fn into_backend_error(self) -> BackendError {
        match self.prereq {
            ApplePrereq::SystemProbe => BackendError::LaunchFailed(self.detail),
            _ => BackendError::Unsupported(self.detail),
        }
    }
}

/// Remediation text for a refused prerequisite — the host-side fix,
/// which `plan` reports. mcp-writ never repairs the host itself.
pub(crate) fn prereq_remediation(prereq: ApplePrereq) -> String {
    match prereq {
        ApplePrereq::HostOs => "apple-container isolation needs a macOS Apple Silicon \
             host — run from the Mac that hosts the `container` service"
            .to_string(),
        ApplePrereq::HostArch => "the apple `container` substrate runs native arm64 \
             Linux guests — use a Mac on Apple Silicon"
            .to_string(),
        ApplePrereq::Driver => "install Apple's `container` tool so `container` \
             resolves on PATH (macOS 26+: `brew install container`, or the \
             GitHub release — see docs/validation/apple-container.md)"
            .to_string(),
        ApplePrereq::SystemProbe => {
            "repair the `container` installation so `container system status` answers".to_string()
        }
        ApplePrereq::SystemStopped => {
            "run `container system start` to bring container-apiserver up, then re-run".to_string()
        }
        ApplePrereq::HostVersion => {
            "the apple `container` substrate needs macOS 26 or later — upgrade the host OS"
                .to_string()
        }
        ApplePrereq::Version => "validated `container` CLI/apiserver versions are the \
             1.5.x line — install a supported release (see \
             docs/validation/apple-container.md)"
            .to_string(),
        ApplePrereq::Kernel => "reinstall `container` — no guest kernel is recorded in \
             `container system property list`"
            .to_string(),
    }
}

/// `major.minor` of a `container` version string ("1.5.0" — trailing
/// components and suffixes ignored); `None` when unparseable.
pub(super) fn parse_version(raw: &str) -> Option<(u64, u64)> {
    let mut parts = raw.trim().split(|c: char| !c.is_ascii_digit());
    let major: u64 = parts.next()?.parse().ok()?;
    let minor: u64 = parts.next()?.parse().ok()?;
    Some((major, minor))
}

/// The macOS major version from `system status`'s
/// `host.operatingSystem` ("Version 26.6.2 (Build 25G83)") — the first
/// whitespace-separated token whose leading `.`-segment is fully
/// numeric. `None` when the field carries no numeric version atom.
pub(super) fn macos_major(host_os: &str) -> Option<u64> {
    host_os
        .split_whitespace()
        .find_map(|token| token.split('.').next()?.parse::<u64>().ok())
}

/// `container system status --format json`, distilled to the members
/// the probe gates on.
#[derive(Debug)]
pub(super) struct SystemStatus {
    pub(super) status: Option<String>,
    pub(super) server_app: Option<String>,
    pub(super) server_version: Option<String>,
    pub(super) client_version: Option<String>,
    pub(super) host_arch: Option<String>,
    pub(super) host_os: Option<String>,
}

fn member_str(value: &nojson::RawJsonValue<'_, '_>, name: &str) -> Option<String> {
    value
        .to_member(name)
        .ok()
        .and_then(|m| m.optional())
        .and_then(|v| v.to_unquoted_string_str().ok())
        .map(|s| s.into_owned())
}

pub(super) fn parse_system_status(json_str: &str) -> Result<SystemStatus, ApplePrereqFailure> {
    let json = nojson::RawJson::parse(json_str).map_err(|e| {
        ApplePrereqFailure::new(
            ApplePrereq::SystemProbe,
            format!("`container system status` is not valid JSON: {e}"),
        )
    })?;
    let root = json.value();
    let nested = |obj: &str, name: &str| -> Option<String> {
        root.to_member(obj)
            .ok()
            .and_then(|m| m.optional())
            .and_then(|o| member_str(&o, name))
    };
    Ok(SystemStatus {
        status: member_str(&root, "status"),
        server_app: nested("server", "appName"),
        server_version: nested("server", "version"),
        client_version: nested("client", "version"),
        host_arch: nested("host", "architecture"),
        host_os: nested("host", "operatingSystem"),
    })
}

/// `(binaryPath, digest)` of the guest kernel configuration recorded in
/// `container system property list`. `Err` means the property response
/// itself is malformed JSON (an apiserver probe failure); `Ok(None)` means
/// valid JSON that lacks the required kernel fields. These values are
/// configuration evidence, not independent proof that the referenced file
/// is installed or that a particular runtime selected it.
pub(super) fn kernel_detail(props_json: &str) -> Result<Option<(String, String)>, String> {
    let json = nojson::RawJson::parse(props_json)
        .map_err(|e| format!("`container system property list` is not valid JSON: {e}"))?;
    let Some(kernel) = json
        .value()
        .to_member("kernel")
        .ok()
        .and_then(|m| m.optional())
    else {
        return Ok(None);
    };
    let Some(digest) = member_str(&kernel, "digest") else {
        return Ok(None);
    };
    let path = member_str(&kernel, "binaryPath").unwrap_or_else(|| "<unrecorded>".to_string());
    Ok(Some((path, digest)))
}

/// `container system property list --format json` — the substrate's own
/// configuration record (guest kernel, VM defaults). `cmd` arrives
/// already bound and identity-verified by `driver_command`.
async fn system_properties(mut cmd: tokio::process::Command) -> Result<String, EngineError> {
    cmd.args(["system", "property", "list", "--format", "json"]);
    // A caller timeout drops this future — the spawned CLI must die
    // with it rather than leaking as an orphan.
    let output = bounded_cmd_output(&mut cmd, true).await?;
    if !output.status.success() {
        return Err(EngineError::CommandFailed {
            engine: APPLE_CLI.into(),
            message: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Probe the validated-configuration prerequisites shared by `check`
/// and `plan`'s `apple.system` diagnostic. Read-only: two bounded
/// `container system …` calls — nothing is installed, started, or
/// reconfigured.
///
/// `run-image` and `plan` already probe `engine.info()` once for the
/// substrate-OS record; the repeat here is deliberate — the backend's
/// evidence is its own bounded read, not data threaded through a
/// caller whose contract hands over only the spec. Both calls share
/// the [`PROBE_TIMEOUT`] bound.
///
/// On success returns the launch-record detail string (driver/server
/// versions, per-unit runtime, guest kernel). Failure names the
/// refused prerequisite; a launch never proceeds on an unverified
/// apple stack, and never degrades to another backend.
pub(crate) async fn probe(engine: &dyn ContainerEngine) -> Result<String, ApplePrereqFailure> {
    let properties = match engine.driver_command() {
        Ok(cmd) => {
            Box::pin(system_properties(cmd)) as BoxFuture<'static, Result<String, EngineError>>
        }
        Err(e) => Box::pin(async move { Err(e.into()) }),
    };
    probe_with(engine, properties).await
}

/// [`probe`] with the properties read injected — tests exercise the
/// gating logic without a real apiserver.
pub(super) async fn probe_with(
    engine: &dyn ContainerEngine,
    properties: BoxFuture<'static, Result<String, EngineError>>,
) -> Result<String, ApplePrereqFailure> {
    let fail = ApplePrereqFailure::new;

    if TargetOs::host() != TargetOs::MacOs {
        return Err(fail(
            ApplePrereq::HostOs,
            format!(
                "apple-container isolation needs a macOS host — the substrate is \
                 Apple's Virtualization.framework; this host is '{}'",
                TargetOs::host().name()
            ),
        ));
    }
    if TargetArch::host() != TargetArch::Aarch64 {
        return Err(fail(
            ApplePrereq::HostArch,
            format!(
                "the apple `container` substrate launches native arm64 Linux guests \
                 — this host is '{}'",
                TargetArch::host().name()
            ),
        ));
    }
    if engine.name() != APPLE_CLI {
        return Err(fail(
            ApplePrereq::Driver,
            format!(
                "the apple container backend launches through Apple's `container` CLI \
                 — driver '{}' is not the substrate CLI",
                engine.name()
            ),
        ));
    }

    let status_json = match tokio::time::timeout(PROBE_TIMEOUT, engine.info()).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return Err(fail(
                ApplePrereq::SystemProbe,
                format!("`container system status` failed: {e}"),
            ));
        }
        Err(_) => {
            return Err(fail(
                ApplePrereq::SystemProbe,
                format!(
                    "`container system status` did not answer within {}s",
                    PROBE_TIMEOUT.as_secs()
                ),
            ));
        }
    };
    let status = parse_system_status(&status_json)?;
    match status.status.as_deref() {
        Some("running") => {}
        Some(other) => {
            return Err(fail(
                ApplePrereq::SystemStopped,
                format!(
                    "container-apiserver is '{other}' — the substrate is not running \
                     (`container system start` brings it up)"
                ),
            ));
        }
        None => {
            return Err(fail(
                ApplePrereq::SystemProbe,
                "`container system status` JSON carries no `status` field".to_string(),
            ));
        }
    }
    if status.server_app.as_deref() != Some(APPLE_SERVER_APP) {
        return Err(fail(
            ApplePrereq::Driver,
            format!(
                "`container system status` reports server '{}' — not Apple's \
                 {APPLE_SERVER_APP}; the `container` on PATH is not driving the \
                 apple substrate",
                status.server_app.as_deref().unwrap_or("<absent>")
            ),
        ));
    }
    if status.host_arch.as_deref() != Some("arm64") {
        return Err(fail(
            ApplePrereq::HostArch,
            format!(
                "the substrate reports host architecture '{}' — the validated \
                 path is Apple Silicon (arm64)",
                status.host_arch.as_deref().unwrap_or("<absent>")
            ),
        ));
    }
    match status.host_os.as_deref().and_then(macos_major) {
        Some(major) if major >= MIN_MACOS_MAJOR => {}
        Some(major) => {
            return Err(fail(
                ApplePrereq::HostVersion,
                format!(
                    "the apple `container` substrate needs macOS {MIN_MACOS_MAJOR}+ — \
                     this host reports major version {major}"
                ),
            ));
        }
        None => {
            return Err(fail(
                ApplePrereq::HostVersion,
                format!(
                    "the host macOS version could not be determined from `container \
                     system status` ('{}' — need macOS {MIN_MACOS_MAJOR}+)",
                    status.host_os.as_deref().unwrap_or("<absent>")
                ),
            ));
        }
    }
    for (label, raw) in [
        ("CLI", status.client_version.as_deref()),
        ("apiserver", status.server_version.as_deref()),
    ] {
        if !raw
            .and_then(parse_version)
            .is_some_and(|(major, minor)| major == SUPPORTED_MAJOR && minor == MIN_MINOR)
        {
            return Err(fail(
                ApplePrereq::Version,
                format!(
                    "the `container` {label} version '{}' is outside the validated \
                     {SUPPORTED_MAJOR}.{MIN_MINOR}.x line",
                    raw.unwrap_or("<absent>")
                ),
            ));
        }
    }

    let props_json = match tokio::time::timeout(PROBE_TIMEOUT, properties).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return Err(fail(
                ApplePrereq::SystemProbe,
                format!("`container system property list` failed: {e}"),
            ));
        }
        Err(_) => {
            return Err(fail(
                ApplePrereq::SystemProbe,
                format!(
                    "`container system property list` did not answer within {}s",
                    PROBE_TIMEOUT.as_secs()
                ),
            ));
        }
    };
    let (kernel_path, kernel_digest) = match kernel_detail(&props_json) {
        Err(detail) => return Err(fail(ApplePrereq::SystemProbe, detail)),
        Ok(None) => {
            return Err(fail(
                ApplePrereq::Kernel,
                "`container system property list` records no guest kernel — the \
                 substrate cannot boot a VM"
                    .to_string(),
            ));
        }
        Ok(Some(kernel)) => kernel,
    };

    Ok(format!(
        "driver: {} {} (apiserver {}); runtime: {APPLE_RUNTIME_NAME} — one \
         Virtualization.framework VM per unit; guest kernel configuration: {} ({}); host: {} {}",
        APPLE_CLI,
        status.client_version.as_deref().unwrap_or("?"),
        status.server_version.as_deref().unwrap_or("?"),
        kernel_path,
        kernel_digest,
        status.host_os.as_deref().unwrap_or("macOS ?"),
        status.host_arch.as_deref().unwrap_or("?"),
    ))
}

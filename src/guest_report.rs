//! Guest-side launch-report channel and runner capability detection.
//!
//! The container contract is a guest whose PID 1 is
//! `mcp-secure-runner` — a statically-linked ELF on Linux images, a PE
//! on Windows images ([`crate::container::guest_layout`] selects the
//! per-OS contract). Guest-side controls (OS sandbox, auditor, RPC
//! enforcement) are not observable from the host, so the runner writes
//! its own [`crate::enforcement::LaunchReport`] into a dedicated
//! bind-mounted directory and the host attaches it — verbatim and marked
//! as guest-self-reported — to its own launch report.
//!
//! Capability discovery works across OS/arch without executing the
//! runner: the runner binary embeds a NUL-terminated
//! `MCP_WRIT_RUNNER_CAPS:` marker scanned from host-authenticated runner
//! bytes by `wrap-image`/`containerize` and again by `run-image` before
//! those bytes are mounted. Generated images also record the marker as a
//! `MCP_WRIT_RUNNER_CAPS` env entry, but that entry is workload-controlled
//! compatibility metadata only: it is never runner authority, never decides
//! report capability, and never participates in report validation. A host
//! runner with no parseable marker is treated as a *legacy* runner — never
//! as "unknown but probably capable".

use std::path::Path;
use std::time::{Duration, Instant};

use sha2::Digest;

use crate::enforcement::GuestRunnerIdentity;
use crate::execution::{TargetArch, TargetOs};

/// Guest-side mount point for the report handoff directory. Kept
/// separate from the read-only policy mount (`/etc/mcp-secure`) and the
/// optional audit-log mount (`/var/log/mcp-secure`): the runner writes
/// the report and its audit-evidence snapshot here, everything else it
/// only reads.
pub const GUEST_REPORT_MOUNT_PATH: &str = "/run/mcp-secure/report";

/// File name the runner writes inside the report mount.
pub const GUEST_REPORT_FILENAME: &str = "report.json";

/// File name of the point-in-time audit copy the runner publishes inside
/// the report mount. The live audit sink stays owner-only; this snapshot
/// is the cross-uid handoff the host validates.
pub const GUEST_AUDIT_SNAPSHOT_FILENAME: &str = "audit.jsonl";

/// Runtime env var carrying the report directory to the runner. Cleared
/// by `container_run_args` like every other `MCP_WRIT_*` channel var so
/// an image cannot bake a redirection target in.
pub const REPORT_OUT_ENV: &str = "MCP_WRIT_REPORT_OUT";

/// Legacy environment name for the per-launch report authentication key.
/// Launchers still clear and redact this name so image metadata or a
/// manual direct launch cannot smuggle the secret through the runner's
/// initial environment, but the runner no longer accepts it as a key
/// source: [`REPORT_KEY_FILENAME`] is the only operative handoff. The key
/// makes accidental or write-only replacement of the report detectable,
/// but it is transport hardening rather than a true attestation root:
/// the runner and workload share the guest, so a sufficiently powerful
/// guest compromise can recover or bypass it.
pub const REPORT_KEY_ENV: &str = "MCP_WRIT_REPORT_KEY";

/// Byte length of the per-launch report authentication key.
pub const REPORT_KEY_LEN: usize = 32;

/// One-shot key file staged inside the report handoff directory. The
/// runner reads and deletes it before the workload exists, so the secret
/// does not remain visible through the runner's initial environment
/// (`/proc/<pid>/environ` on Linux) or a launch configuration file.
pub const REPORT_KEY_FILENAME: &str = "report.key";

/// Path of [`REPORT_KEY_FILENAME`] inside a report handoff directory.
pub fn report_key_path(dir: &Path) -> std::path::PathBuf {
    dir.join(REPORT_KEY_FILENAME)
}

/// Path of [`GUEST_AUDIT_SNAPSHOT_FILENAME`] inside a report handoff
/// directory.
pub fn guest_audit_snapshot_path(dir: &Path) -> std::path::PathBuf {
    dir.join(GUEST_AUDIT_SNAPSHOT_FILENAME)
}

/// Publish a point-in-time copy of the guest audit stream into the
/// report handoff directory. The copy is streamed from a no-follow open
/// of the live sink and installed atomically; the live sink's owner-only
/// permissions are not propagated. On Unix the snapshot is relaxed to
/// 0644 for the same cross-uid reason as the report itself, while the
/// launch-private parent directory remains the host-side confidentiality
/// boundary.
pub fn publish_guest_audit_snapshot(
    audit_path: &Path,
    report_dir: &Path,
) -> std::io::Result<std::path::PathBuf> {
    let snapshot = guest_audit_snapshot_path(report_dir);
    crate::fspriv::copy_file_atomic(audit_path, &snapshot)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&snapshot, std::fs::Permissions::from_mode(0o644))?;
    }
    Ok(snapshot)
}

/// Stage `key` for the runner's one-shot file handoff. VM shares can
/// map the guest writer to a different host uid, so the file is relaxed
/// to 0644 on Unix just like the report itself; the launch-private parent
/// directory remains the host-side confidentiality boundary, and the
/// runner deletes this file before any workload process exists.
// The permissions closure is fallible on Unix and a constant `Ok`
// elsewhere, so the lint only sees one cfg.
#[cfg_attr(not(unix), allow(clippy::bind_instead_of_map))]
pub fn stage_report_key(dir: &Path, key: &GuestReportKey) -> std::io::Result<()> {
    let path = report_key_path(dir);
    crate::fspriv::write_file_atomic(&path, report_key_hex(key).as_bytes()).and_then(|()| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
        }
        #[cfg(not(unix))]
        {
            Ok(())
        }
    })
}

/// The per-launch report authentication key. A type alias keeps the
/// contract explicit without exposing a third-party secret type.
pub type GuestReportKey = [u8; REPORT_KEY_LEN];

/// `container_e2e` guest-ABI probe: when this variable is set to a
/// non-empty value the runner prints the guest kernel's Landlock ABI
/// level (0 when unsupported) and exits — before policy load, env
/// scrub, or identity handling. The harness mounts the binary into a
/// container as a scratch entrypoint so the answer measures the kernel
/// the workload would actually run on. `container_run_args` clears it
/// (an empty value never triggers the probe) so an image-baked default
/// cannot switch a production launch into probe mode.
pub const PROBE_LANDLOCK_ABI_ENV: &str = "MCP_WRIT_PROBE_LANDLOCK_ABI";

/// Image `ENV` name on which generated images record runner capabilities
/// as informational build metadata. The value is image-controlled and is
/// never accepted as enforcement or attestation authority.
pub const RUNNER_CAPS_ENV: &str = "MCP_WRIT_RUNNER_CAPS";

/// Prefix of the capability marker embedded in the runner binary.
pub const RUNNER_CAPS_MARKER_PREFIX: &str = "MCP_WRIT_RUNNER_CAPS:";

/// Capability token claiming the dedicated report channel (v1).
pub const GUEST_REPORT_CAP: &str = "guest-report-1";

/// Capability token claiming per-launch authenticated report transport.
pub const GUEST_REPORT_AUTH_CAP: &str = "guest-report-auth-1";

/// Capability token claiming that the runner runs the tools of one server in
/// separate processes, and reports each of them.
pub const WORKERS_CAP: &str = "workers-1";

/// Capability token claiming that the runner limits the destinations of each
/// process by name, address and port.
pub const DESTINATIONS_CAP: &str = "destinations-1";

/// Hard cap on a guest report file — reports are validated, not trusted.
pub const MAX_GUEST_REPORT_BYTES: u64 = 8 * 1024 * 1024;

/// Bounded wait for the report file after the container exits: the guest
/// process has already exited, so this only covers delayed mount
/// visibility, not runner latency. Tests use a short deadline so the
/// missing/late-arrival paths stay cheap to exercise.
#[cfg(not(test))]
pub(crate) const GUEST_REPORT_WAIT: Duration = Duration::from_secs(3);
#[cfg(test)]
pub(crate) const GUEST_REPORT_WAIT: Duration = Duration::from_millis(250);

/// Bounded wait for the Windows Sandbox *startup* report. `sandbox`'s
/// pre-session collect gates MCP forwarding on the guest runner's first
/// report write — the window includes runner startup and guest-control
/// setup inside a just-booted VM, far more than delayed mount visibility,
/// so it gets a wider deadline than the post-exit poll. Fail-closed in
/// both cases: a slow guest fails the launch instead of forwarding early.
#[cfg(not(test))]
pub(crate) const GUEST_REPORT_STARTUP_WAIT: Duration = Duration::from_secs(30);
#[cfg(test)]
pub(crate) const GUEST_REPORT_STARTUP_WAIT: Duration = Duration::from_millis(250);

/// Byte cap on the scanned marker value in a runner binary.
const MARKER_VALUE_LIMIT: usize = 1024;

/// The capability marker this workspace's runner embeds — prefix, JSON
/// body, NUL terminator. The host scans runner binaries for this exact
/// byte sequence.
pub const RUNNER_CAPS_MARKER: &str = concat!(
    "MCP_WRIT_RUNNER_CAPS:{\"v\":\"",
    env!("CARGO_PKG_VERSION"),
    "\",\"caps\":[\"guest-report-1\",\"guest-report-auth-1\",\"workers-1\",\"destinations-1\"]}\0"
);

/// Capabilities a runner binary claims, scanned from the marker in
/// host-authenticated bytes.
#[derive(Debug, Clone, PartialEq)]
pub struct RunnerCaps {
    /// Runner crate version (`v` field of the marker JSON).
    pub version: String,
    /// Claimed capability tokens (`caps` array).
    pub capabilities: Vec<String>,
}

impl RunnerCaps {
    /// Whether the runner claims the dedicated report channel.
    pub fn guest_report_capable(&self) -> bool {
        self.capabilities.iter().any(|c| c == GUEST_REPORT_CAP)
    }

    /// Whether the runner claims authenticated report transport.
    pub fn guest_report_auth_capable(&self) -> bool {
        self.capabilities.iter().any(|c| c == GUEST_REPORT_AUTH_CAP)
    }

    /// Whether the runner claims separate processes for the tools of a server.
    pub fn workers_capable(&self) -> bool {
        self.capabilities.iter().any(|c| c == WORKERS_CAP)
    }

    /// Whether the runner claims limits of destinations for each process.
    pub fn destinations_capable(&self) -> bool {
        self.capabilities.iter().any(|c| c == DESTINATIONS_CAP)
    }

    /// Canonical JSON value recorded on built images as informational
    /// metadata.
    pub fn env_value(&self) -> String {
        nojson::object(|f| {
            f.member("v", self.version.as_str())?;
            f.member(
                "caps",
                nojson::array(|f| {
                    for c in &self.capabilities {
                        f.element(c.as_str())?;
                    }
                    Ok(())
                }),
            )
        })
        .to_string()
    }

    /// The identity recorded on guest-written reports and on the host
    /// report's `guest.runner` member. `sha256` is the lowercase hex digest
    /// of the runner bytes whose execution this identity describes.
    pub fn identity_with_digest(&self, sha256: &str) -> GuestRunnerIdentity {
        GuestRunnerIdentity {
            version: self.version.clone(),
            capabilities: self.capabilities.clone(),
            sha256: sha256.to_string(),
        }
    }
}

/// Why the runner with `caps` cannot start a server in `workers` processes.
pub fn workers_refusal(caps: Option<&RunnerCaps>, workers: usize) -> Option<String> {
    if workers < 2 || caps.is_some_and(RunnerCaps::workers_capable) {
        return None;
    }
    Some(format!(
        "the policy needs {workers} processes for one server, and the selected \
         mcp-secure-runner does not support that ({WORKERS_CAP}); use the runner of this release"
    ))
}

/// Why the runner with `caps` cannot start a policy that `needs` limits of
/// destinations for a process.
pub fn destinations_refusal(caps: Option<&RunnerCaps>, needs: bool) -> Option<String> {
    if !needs || caps.is_some_and(RunnerCaps::destinations_capable) {
        return None;
    }
    Some(format!(
        "the policy limits network destinations, and the selected mcp-secure-runner does not \
         support that ({DESTINATIONS_CAP}); use the runner of this release"
    ))
}

/// The capability declaration of the runner this build produces — the
/// same values [`RUNNER_CAPS_MARKER`] embeds in the binary. `sha256` is the
/// lowercase hex digest of the executing runner bytes.
pub fn this_runner_identity(sha256: &str) -> GuestRunnerIdentity {
    GuestRunnerIdentity {
        version: env!("CARGO_PKG_VERSION").to_string(),
        capabilities: vec![
            GUEST_REPORT_CAP.to_string(),
            GUEST_REPORT_AUTH_CAP.to_string(),
            WORKERS_CAP.to_string(),
            DESTINATIONS_CAP.to_string(),
        ],
        sha256: sha256.to_string(),
    }
}

/// Generate a fresh per-launch report key. UUID v4 generation uses the
/// operating system's CSPRNG; two UUIDs provide ample key material even
/// though their version/variant bits are fixed.
pub fn generate_report_key() -> GuestReportKey {
    let mut key = [0u8; REPORT_KEY_LEN];
    key[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    key[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    key
}

/// Lowercase-hex encode bytes for channel transport and JSON output.
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Encode a report key in the hexadecimal form stored in
/// [`REPORT_KEY_FILENAME`].
pub fn report_key_hex(key: &GuestReportKey) -> String {
    hex_encode(key)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Parse the hexadecimal form stored in [`REPORT_KEY_FILENAME`].
pub fn parse_report_key_hex(text: &str) -> Option<GuestReportKey> {
    let bytes = text.as_bytes();
    if bytes.len() != REPORT_KEY_LEN * 2 {
        return None;
    }
    let mut key = [0u8; REPORT_KEY_LEN];
    for (index, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        key[index] = (hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?;
    }
    Some(key)
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    // RFC 2104 HMAC over SHA-256. Keys longer than the block are hashed
    // first; shorter keys are zero-padded to the block size.
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha2::Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = key_block;
    let mut opad = key_block;
    for index in 0..64 {
        ipad[index] ^= 0x36;
        opad[index] ^= 0x5c;
    }

    let mut inner = sha2::Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = sha2::Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in left.iter().zip(right) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Sign the compact report serialization produced by
/// [`crate::enforcement::LaunchReport::to_json`]. The authenticated
/// message is the report object up to (but excluding) its closing brace;
/// the integrity member is then appended as the final member. Embedding
/// the MAC in the same JSON object keeps the report's atomic rename
/// publish atomic for the authentication data as well — unlike a
/// two-file report/MAC pair, the host can never read a new report with
/// an old MAC.
pub fn sign_guest_report_json(unsigned: &str, key: &GuestReportKey) -> Result<String, String> {
    if !unsigned.starts_with('{') || !unsigned.ends_with('}') || unsigned.len() < 2 {
        return Err("unsigned guest report is not a compact JSON object".to_string());
    }
    let payload = &unsigned[..unsigned.len() - 1];
    let mac = hex_encode(&hmac_sha256(key, payload.as_bytes()));
    let mut signed = String::with_capacity(payload.len() + mac.len() + 64);
    signed.push_str(payload);
    signed.push_str(",\"integrity\":{\"alg\":\"hmac-sha256\",\"mac\":\"");
    signed.push_str(&mac);
    signed.push_str("\"}}");
    Ok(signed)
}

/// Verify the embedded per-launch report MAC. Verification is over the
/// exact compact byte serialization covered by
/// [`sign_guest_report_json`], not a JSON canonicalization: both ends are
/// produced by this crate's deterministic `nojson` writer.
pub fn verify_guest_report_integrity(text: &str, key: &GuestReportKey) -> Result<(), String> {
    const INFIX: &str = ",\"integrity\":{\"alg\":\"hmac-sha256\",\"mac\":\"";
    const MAC_HEX_LEN: usize = 64;
    let pos = text
        .rfind(INFIX)
        .ok_or_else(|| "guest report carries no recognized integrity member".to_string())?;
    let payload = &text[..pos];
    let mac_start = pos + INFIX.len();
    let mac_end = mac_start + MAC_HEX_LEN;
    if text.len() < mac_end {
        return Err("guest report integrity member is truncated".to_string());
    }
    let supplied_mac_bytes = text
        .as_bytes()
        .get(mac_start..mac_end)
        .ok_or_else(|| "guest report integrity member is truncated".to_string())?;
    if !supplied_mac_bytes.iter().all(|b| b.is_ascii_hexdigit()) {
        return Err("guest report integrity MAC is not hexadecimal".to_string());
    }
    let supplied = std::str::from_utf8(supplied_mac_bytes)
        .map_err(|_| "guest report integrity MAC is not hexadecimal".to_string())?;
    if text.get(mac_end..) != Some("\"}}") {
        return Err("guest report integrity member is not the final member".to_string());
    }

    // Guard against a byte sequence that merely looks like the suffix
    // inside a string: the parsed object must really carry the same
    // top-level integrity member.
    let json = nojson::RawJson::parse(text)
        .map_err(|e| format!("signed guest report is not valid JSON: {e}"))?;
    let integrity = json
        .value()
        .to_member("integrity")
        .ok()
        .and_then(|m| m.optional())
        .ok_or_else(|| "guest report carries no integrity object".to_string())?;
    let alg = string_member(&integrity, "alg")
        .ok_or_else(|| "guest report integrity member has no algorithm".to_string())?;
    if alg != "hmac-sha256" {
        return Err(format!(
            "unsupported guest report integrity algorithm '{alg}'"
        ));
    }
    let embedded = string_member(&integrity, "mac")
        .ok_or_else(|| "guest report integrity member has no MAC".to_string())?;
    if embedded != supplied {
        return Err("guest report integrity encoding is inconsistent".to_string());
    }

    let expected = hmac_sha256(key, payload.as_bytes());
    let supplied_mac = parse_fixed_hex_32(supplied)
        .ok_or_else(|| "guest report integrity MAC is malformed".to_string())?;
    if !constant_time_eq(&expected, &supplied_mac) {
        return Err("guest report integrity MAC does not match this launch".to_string());
    }
    Ok(())
}

fn parse_fixed_hex_32(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        out[index] = (hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?;
    }
    Some(out)
}

/// Find the NUL-terminated `MCP_WRIT_RUNNER_CAPS:` marker in a runner
/// binary and parse its JSON body — the first parseable occurrence wins;
/// an unparseable one does not mask a later valid copy. `None` only when
/// no occurrence parses — the legacy-runner case, not an error.
pub fn scan_runner_caps(binary: &[u8]) -> Option<RunnerCaps> {
    let prefix = RUNNER_CAPS_MARKER_PREFIX.as_bytes();
    let mut offset = 0;
    while let Some(pos) = binary[offset..]
        .windows(prefix.len())
        .position(|w| w == prefix)
    {
        let start = offset + pos + prefix.len();
        let rest = &binary[start..];
        // Search only the capped window for the NUL terminator — a marker
        // must not scan the rest of a large binary.
        let window = &rest[..rest.len().min(MARKER_VALUE_LIMIT)];
        let end = window.iter().position(|&b| b == 0).unwrap_or(window.len());
        if let Ok(text) = std::str::from_utf8(&rest[..end])
            && let Some(caps) = parse_caps_json(text)
        {
            return Some(caps);
        }
        // Malformed marker — resume just past the prefix (not past the
        // scanned value) so a valid marker nested inside this hit's
        // window is still found. `offset` only advances, so the whole
        // scan stays linear; the capped window above bounds the extra
        // per-marker work this rescan costs.
        offset = start;
    }
    None
}

/// Parse `{"v": "...", "caps": ["...", ...]}` — tolerant of unknown keys
/// and string arrays only.
fn parse_caps_json(text: &str) -> Option<RunnerCaps> {
    let json = nojson::RawJson::parse(text).ok()?;
    let root = json.value();
    if root.kind() != nojson::JsonValueKind::Object {
        return None;
    }
    let version = string_member(&root, "v")?;
    let caps_val = root.to_member("caps").ok().and_then(|m| m.optional())?;
    let mut capabilities = Vec::new();
    for el in caps_val.to_array().ok()? {
        capabilities.push(el.to_unquoted_string_str().ok()?.into_owned());
    }
    Some(RunnerCaps {
        version,
        capabilities,
    })
}

/// Decide the workload OS from the inspected image and map it to the
/// guest contract's OS — `linux` and `windows` both have a guest
/// contract (`container::guest_layout`); the isolation backend decides
/// whether it can actually launch the guest. An undeterminable or
/// foreign OS is refused rather than assumed into either contract.
pub fn check_guest_image_os(os: Option<&str>) -> Result<TargetOs, String> {
    match os.map(|s| s.trim().to_ascii_lowercase()) {
        Some(os) if os == "linux" => Ok(TargetOs::Linux),
        Some(os) if os == "windows" => Ok(TargetOs::Windows),
        Some(os) => Err(format!(
            "unsupported image OS '{os}': the runner contract covers linux and windows guests"
        )),
        None => Err(
            "image OS could not be determined; the runner contract needs a linux or windows guest"
                .to_string(),
        ),
    }
}

/// Map an image-reported architecture to a `TargetArch`, preserving
/// unknown names (`arm/v7`, `ppc64le`, …) instead of collapsing them.
pub fn image_target_arch(arch: Option<&str>) -> TargetArch {
    match arch.map(|s| s.trim().to_ascii_lowercase()) {
        Some(a) if a == "amd64" || a == "x86_64" => TargetArch::X86_64,
        Some(a) if a == "arm64" || a == "aarch64" => TargetArch::Aarch64,
        Some(a) => TargetArch::Other(a),
        None => TargetArch::Other("unknown".to_string()),
    }
}

/// Detect a remote engine endpoint configured via the standard
/// endpoint env vars (`DOCKER_HOST`, `CONTAINER_HOST`, `CONTAINER_SSHKEY`).
/// Bind mounts of host temp paths cannot reach a daemon on another
/// machine, so a remote endpoint is refused before any mount is built.
/// Context-based remotes that never touch these vars stay a documented
/// limitation — the spawn fails naturally instead of mounting the wrong
/// host's paths.
pub fn remote_daemon_hint(engine_name: &str) -> Option<String> {
    remote_daemon_hint_for(engine_name, |var| std::env::var(var).ok())
}

fn remote_daemon_hint_for(
    engine_name: &str,
    lookup: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    let vars: &[&str] = match engine_name {
        "docker" => &["DOCKER_HOST"],
        "podman" => &["CONTAINER_HOST", "CONTAINER_SSHKEY"],
        _ => &[],
    };
    for var in vars {
        let Some(value) = lookup(var) else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        if *var == "CONTAINER_SSHKEY" {
            return Some(format!(
                "{var} is set: the podman endpoint is a remote ssh host"
            ));
        }
        for scheme in ["tcp://", "ssh://", "http://", "https://"] {
            if value.to_ascii_lowercase().starts_with(scheme) {
                return Some(format!(
                    "{var}={value} points at a remote daemon; host bind mounts cannot reach it"
                ));
            }
        }
    }
    None
}

/// `Some(conflict)` when the dedicated guest report file falls under a
/// write grant the workload will receive. The channel is mounted writable
/// so the runner can publish into it; that must never become write
/// authority for the workload whose launch the report evidences.
pub fn guest_report_write_conflict(
    write_grants: impl IntoIterator<Item = String>,
    report_dir: &Path,
) -> Option<String> {
    let write_grants: Vec<String> = write_grants.into_iter().collect();
    crate::audit_log::protected_path_write_conflict(
        write_grants.iter().cloned(),
        &report_dir.join(GUEST_REPORT_FILENAME),
        "launch report",
    )
    .or_else(|| {
        crate::audit_log::protected_path_write_conflict(
            write_grants,
            &guest_audit_snapshot_path(report_dir),
            "guest audit snapshot",
        )
    })
}

/// Result of collecting the guest report file after container exit.
#[derive(Debug, Clone, PartialEq)]
pub enum GuestReportRead {
    /// Validated report JSON (verbatim text).
    Received(String),
    /// No file appeared within the bounded wait.
    Missing(String),
    /// A file existed but failed validation.
    Invalid(String),
}

/// Read and validate `report.json` written by the in-guest runner.
///
/// The bounded wait covers delayed mount visibility only — the guest
/// process already exited when this runs. The size cap plus content
/// checks (launch id, host-scanned runner identity, schema) keep a hostile
/// or crashing workload from flooding or trivially spoofing the record;
/// the content itself stays guest-self-reported regardless.
pub async fn read_guest_report(
    dir: &Path,
    launch_id: uuid::Uuid,
    expected_runner: &GuestRunnerIdentity,
    report_key: &GuestReportKey,
) -> GuestReportRead {
    read_guest_report_within(
        dir,
        launch_id,
        expected_runner,
        report_key,
        GUEST_REPORT_WAIT,
    )
    .await
}

/// [`read_guest_report`] with a caller-chosen appearance deadline — the
/// sandbox startup gate needs more than the post-exit mount-visibility
/// poll because the guest runner is still setting up its controls.
pub async fn read_guest_report_within(
    dir: &Path,
    launch_id: uuid::Uuid,
    expected_runner: &GuestRunnerIdentity,
    report_key: &GuestReportKey,
    wait: Duration,
) -> GuestReportRead {
    let path = dir.join(GUEST_REPORT_FILENAME);
    let deadline = Instant::now() + wait;
    let file_len = loop {
        // The report area is guest-writable: a symlink or special file
        // there is not a report, and a symlink must never be followed
        // into host paths. symlink_metadata inspects the entry itself.
        match std::fs::symlink_metadata(&path) {
            Ok(m) if m.file_type().is_symlink() => {
                return GuestReportRead::Invalid(
                    "report path is a symlink; refusing to follow it".to_string(),
                );
            }
            Ok(m) if m.is_file() => break m.len(),
            Ok(_) => {
                return GuestReportRead::Invalid(
                    "report path exists but is not a regular file".to_string(),
                );
            }
            Err(_) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(_) => {
                return GuestReportRead::Missing(format!(
                    "no {GUEST_REPORT_FILENAME} appeared in the report mount within {}ms",
                    wait.as_millis()
                ));
            }
        }
    };
    if file_len > MAX_GUEST_REPORT_BYTES {
        return GuestReportRead::Invalid(format!(
            "report file exceeds the {MAX_GUEST_REPORT_BYTES}-byte limit"
        ));
    }
    // The declared length already passed the cap, but the read is still
    // limited to one byte past the limit in case the file grew between
    // the metadata check and the open. The guest-writable report area
    // can be re-pointed in that window: O_NOFOLLOW refuses a symlinked
    // entry and O_NONBLOCK keeps a fifo or device node from blocking
    // the open itself, then fstat on the descriptor — not the path —
    // proves the regular file the lstat above saw.
    let file = {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        match opts.open(&path) {
            Ok(f) => f,
            Err(e) => {
                return GuestReportRead::Invalid(format!("could not open report file: {e}"));
            }
        }
    };
    match file.metadata() {
        Ok(m) if m.is_file() => {}
        Ok(_) => {
            return GuestReportRead::Invalid(
                "report path exists but is not a regular file".to_string(),
            );
        }
        Err(e) => {
            return GuestReportRead::Invalid(format!("could not stat report file: {e}"));
        }
    }
    let mut limited = std::io::Read::take(file, MAX_GUEST_REPORT_BYTES + 1);
    let mut bytes = Vec::new();
    if let Err(e) = std::io::Read::read_to_end(&mut limited, &mut bytes) {
        return GuestReportRead::Invalid(format!("could not read report file: {e}"));
    }
    if bytes.len() as u64 > MAX_GUEST_REPORT_BYTES {
        return GuestReportRead::Invalid(format!(
            "report file exceeds the {MAX_GUEST_REPORT_BYTES}-byte limit"
        ));
    }
    let text = match String::from_utf8(bytes) {
        Ok(t) => t,
        Err(e) => {
            return GuestReportRead::Invalid(format!("report file is not UTF-8: {e}"));
        }
    };
    match validate_signed_guest_report_text(&text, launch_id, expected_runner, report_key) {
        Ok(()) => GuestReportRead::Received(text),
        Err(detail) => GuestReportRead::Invalid(detail),
    }
}

/// Validate a guest report file's content: schema version, the launch id
/// this host issued, and a runner self-declaration consistent with the
/// host-authenticated runner bytes selected for this launch. Any mismatch is
/// `Err(detail)` — the file was transported but cannot be trusted as this
/// launch's record.
pub fn validate_guest_report_text(
    text: &str,
    launch_id: uuid::Uuid,
    expected_runner: &GuestRunnerIdentity,
) -> Result<(), String> {
    let json =
        nojson::RawJson::parse(text).map_err(|e| format!("guest report is not valid JSON: {e}"))?;
    let root = json.value();
    if root.kind() != nojson::JsonValueKind::Object {
        return Err("guest report is not a JSON object".to_string());
    }
    match string_member(&root, "schema_version").as_deref() {
        // Version 2 adds the workers, see `validate_workers`.
        Some("1" | crate::enforcement::LAUNCH_REPORT_SCHEMA_VERSION) => {}
        other => {
            return Err(format!(
                "guest report schema_version is {other:?}, expected \"1\" or \"{}\"",
                crate::enforcement::LAUNCH_REPORT_SCHEMA_VERSION
            ));
        }
    }
    match string_member(&root, "launch_id") {
        Some(id) if id == launch_id.to_string() => {}
        Some(id) => {
            return Err(format!("guest report carries a different launch_id ({id})"));
        }
        None => return Err("guest report carries no launch_id".to_string()),
    }
    let runner = root
        .to_member("guest_runner")
        .ok()
        .and_then(|m| m.optional())
        .ok_or_else(|| "guest report carries no guest_runner identity".to_string())?;
    let version = string_member(&runner, "version")
        .ok_or_else(|| "guest_runner identity has no version".to_string())?;
    if expected_runner.version != version {
        return Err(format!(
            "guest runner version '{version}' does not match the host-authenticated \
             runner's '{}'",
            expected_runner.version
        ));
    }
    let caps = runner
        .to_member("capabilities")
        .ok()
        .and_then(|m| m.optional())
        .ok_or_else(|| "guest_runner identity has no capabilities array".to_string())?;
    let mut actual_caps = Vec::new();
    for element in caps
        .to_array()
        .map_err(|_| "guest_runner capabilities is not an array".to_string())?
    {
        actual_caps.push(
            element
                .to_unquoted_string_str()
                .map_err(|_| "guest_runner capabilities contains a non-string".to_string())?
                .into_owned(),
        );
    }
    if actual_caps != expected_runner.capabilities {
        return Err(
            "guest runner capabilities do not exactly match the host-authenticated runner's"
                .to_string(),
        );
    }
    let sha256 = string_member(&runner, "sha256")
        .ok_or_else(|| "guest_runner identity has no sha256".to_string())?;
    if sha256 != expected_runner.sha256 {
        return Err(
            "guest runner sha256 does not match the host-authenticated runner bytes".to_string(),
        );
    }
    Ok(())
}

/// A process of a launch as its report names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerTools {
    pub name: String,
    pub tools: Vec<String>,
}

/// Whether the report names the processes this host's policy asks for, each
/// with its tools and the control worker first. Only a launch that failed
/// may name none: the runner refused before it had planned them.
pub fn validate_workers(text: &str, expected: &[WorkerTools]) -> Result<(), String> {
    let json =
        nojson::RawJson::parse(text).map_err(|e| format!("guest report is not valid JSON: {e}"))?;
    let root = json.value();
    let workers = match root.to_member("workers").ok().and_then(|m| m.optional()) {
        Some(workers) => workers
            .to_array()
            .map_err(|_| "guest report 'workers' is not an array".to_string())?
            .collect(),
        None => Vec::new(),
    };
    if workers.is_empty() && !expected.is_empty() {
        let result = root.to_member("result").ok().and_then(|m| m.optional());
        let status = result.and_then(|result| string_member(&result, "status"));
        if status.as_deref() == Some("failed") {
            return Ok(());
        }
    }
    if workers.len() != expected.len() {
        return Err(format!(
            "guest report names {} workers, but the policy has {}",
            workers.len(),
            expected.len()
        ));
    }
    for (at, (worker, expected)) in workers.iter().zip(expected).enumerate() {
        let name = string_member(worker, "name").unwrap_or_default();
        let control = worker.to_member("control").ok().and_then(|m| m.optional());
        let control = control.and_then(|c| c.as_boolean_str().ok());
        let tools = worker.to_member("tools").ok().and_then(|m| m.optional());
        let tools: Option<Vec<String>> = tools.and_then(|tools| {
            let tools = tools.to_array().ok()?;
            tools
                .map(|t| Some(t.to_unquoted_string_str().ok()?.into_owned()))
                .collect()
        });
        if name != expected.name
            || control != Some(if at == 0 { "true" } else { "false" })
            || tools.as_ref() != Some(&expected.tools)
        {
            return Err(format!(
                "guest report worker {} ('{name}') is not the policy's worker '{}' with its tools",
                at + 1,
                expected.name
            ));
        }
    }
    Ok(())
}

/// Validate both the per-launch transport MAC and the report content.
/// With [`validate_workers`], this is the complete predicate harnesses can
/// use when they launched the runner directly rather than through
/// `run-image`'s collection path.
pub fn validate_signed_guest_report_text(
    text: &str,
    launch_id: uuid::Uuid,
    expected_runner: &GuestRunnerIdentity,
    report_key: &GuestReportKey,
) -> Result<(), String> {
    verify_guest_report_integrity(text, report_key)?;
    validate_guest_report_text(text, launch_id, expected_runner)
}

/// Decode a string member of `obj`, tolerating a missing or `null` value.
fn string_member(obj: &nojson::RawJsonValue<'_, '_>, name: &str) -> Option<String> {
    let v = obj.to_member(name).ok().and_then(|m| m.optional())?;
    v.to_unquoted_string_str()
        .ok()
        .map(|s| s.into_owned())
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps_json(v: &str, caps: &str) -> String {
        format!("{{\"v\":\"{v}\",\"caps\":[{caps}]}}")
    }

    #[test]
    fn scan_finds_marker_in_binary_blob() {
        let mut blob = b"\x7fELF noise".to_vec();
        blob.extend_from_slice(RUNNER_CAPS_MARKER.as_bytes());
        blob.extend_from_slice(b" more \x01\x02 binary");
        let caps = scan_runner_caps(&blob).expect("marker should be found");
        assert_eq!(caps.version, env!("CARGO_PKG_VERSION"));
        assert!(caps.guest_report_capable());
        assert!(caps.guest_report_auth_capable());
    }

    #[test]
    fn scan_skips_unparseable_marker_for_later_valid_one() {
        let mut blob = RUNNER_CAPS_MARKER_PREFIX.as_bytes().to_vec();
        blob.extend_from_slice(b"truncated-or-garbage\0 filler ");
        blob.extend_from_slice(RUNNER_CAPS_MARKER.as_bytes());
        blob.extend_from_slice(b"\x01\x02 tail");
        let caps = scan_runner_caps(&blob).expect("later valid marker wins");
        assert!(caps.guest_report_capable());
    }

    #[test]
    fn scan_absent_marker_is_none() {
        assert_eq!(scan_runner_caps(b"#!/bin/sh\nexec \"$@\"\n"), None);
        // Truncated marker body (no NUL, no JSON) is also a miss.
        let mut blob = RUNNER_CAPS_MARKER_PREFIX.as_bytes().to_vec();
        blob.extend_from_slice(b"{\"v\":");
        assert_eq!(scan_runner_caps(&blob), None);
    }

    #[test]
    fn caps_value_roundtrip() {
        let caps = RunnerCaps {
            version: "0.5.0".to_string(),
            capabilities: vec![
                GUEST_REPORT_CAP.to_string(),
                GUEST_REPORT_AUTH_CAP.to_string(),
            ],
        };
        let parsed = parse_caps_json(&caps.env_value()).expect("capability value parses");
        assert_eq!(parsed, caps);
        assert_eq!(
            parsed.identity_with_digest(TEST_RUNNER_SHA256).version,
            "0.5.0"
        );
    }

    #[test]
    fn caps_without_guest_report_capability() {
        let caps = parse_caps_json(&caps_json("1.0", "\"other-cap\"")).unwrap();
        assert!(!caps.guest_report_capable());
    }

    #[test]
    fn guest_os_gate() {
        assert_eq!(check_guest_image_os(Some("linux")), Ok(TargetOs::Linux));
        assert_eq!(check_guest_image_os(Some(" Linux ")), Ok(TargetOs::Linux));
        assert_eq!(check_guest_image_os(Some("windows")), Ok(TargetOs::Windows));
        assert_eq!(
            check_guest_image_os(Some(" WINDOWS ")),
            Ok(TargetOs::Windows)
        );
        let o = check_guest_image_os(Some("freebsd")).unwrap_err();
        assert!(o.contains("unsupported image OS"), "{o}");
        let n = check_guest_image_os(None).unwrap_err();
        assert!(n.contains("could not be determined"), "{n}");
    }

    #[test]
    fn image_arch_mapping() {
        assert_eq!(image_target_arch(Some("amd64")), TargetArch::X86_64);
        assert_eq!(image_target_arch(Some("arm64")), TargetArch::Aarch64);
        assert_eq!(
            image_target_arch(Some("arm/v7")),
            TargetArch::Other("arm/v7".to_string())
        );
        assert_eq!(
            image_target_arch(None),
            TargetArch::Other("unknown".to_string())
        );
    }

    #[test]
    fn remote_hint_schemes() {
        let get = |v: &str| match v {
            "DOCKER_HOST" => Some("tcp://192.0.2.10:2375".to_string()),
            _ => None,
        };
        assert!(remote_daemon_hint_for("docker", get).is_some());

        let local = |v: &str| match v {
            "DOCKER_HOST" => Some("unix:///var/run/docker.sock".to_string()),
            _ => None,
        };
        assert_eq!(remote_daemon_hint_for("docker", local), None);
        assert_eq!(remote_daemon_hint_for("docker", |_| None), None);

        let ssh = |v: &str| match v {
            "CONTAINER_SSHKEY" => Some("/home/u/.ssh/id".to_string()),
            _ => None,
        };
        assert!(remote_daemon_hint_for("podman", ssh).is_some());

        let ssh_host = |v: &str| match v {
            "CONTAINER_HOST" => Some("ssh://u@build/run/podman.sock".to_string()),
            _ => None,
        };
        assert!(remote_daemon_hint_for("podman", ssh_host).is_some());
    }

    #[test]
    fn report_key_hex_roundtrips() {
        let key = generate_report_key();
        let encoded = report_key_hex(&key);
        assert_eq!(encoded.len(), REPORT_KEY_LEN * 2);
        assert_eq!(parse_report_key_hex(&encoded), Some(key));
        assert_eq!(parse_report_key_hex("abcd"), None);
    }

    #[test]
    fn audit_snapshot_publication_copies_bytes_without_reopening_source() {
        let dir = tempfile::tempdir().unwrap();
        let audit_dir = dir.path().join("logs");
        let report_dir = dir.path().join("report");
        std::fs::create_dir(&audit_dir).unwrap();
        std::fs::create_dir(&report_dir).unwrap();
        let audit = audit_dir.join("audit.jsonl");
        std::fs::write(&audit, b"audit-record\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&audit, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        #[cfg(windows)]
        crate::fspriv::permit_replaceable_path(&report_dir.join(GUEST_AUDIT_SNAPSHOT_FILENAME));
        let snapshot = publish_guest_audit_snapshot(&audit, &report_dir).unwrap();
        assert_eq!(snapshot, report_dir.join(GUEST_AUDIT_SNAPSHOT_FILENAME));
        assert_eq!(std::fs::read(&snapshot).unwrap(), b"audit-record\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let snapshot_mode = std::fs::metadata(&snapshot).unwrap().permissions().mode() & 0o777;
            let source_mode = std::fs::metadata(&audit).unwrap().permissions().mode() & 0o777;
            assert_eq!(snapshot_mode, 0o644, "snapshot mode was {snapshot_mode:o}");
            assert_eq!(source_mode, 0o600, "source mode was {source_mode:o}");
        }
    }

    #[test]
    fn hmac_matches_rfc4231_vectors() {
        let expected =
            parse_fixed_hex_32("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
                .unwrap();
        assert_eq!(hmac_sha256(&[0x0b; 20], b"Hi There"), expected);

        let expected =
            parse_fixed_hex_32("773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe")
                .unwrap();
        assert_eq!(hmac_sha256(&[0xaa; 20], &[0xdd; 50]), expected);
    }

    #[test]
    fn signed_report_verifies_and_tampering_fails() {
        let key = [7u8; REPORT_KEY_LEN];
        let unsigned = "{\"schema_version\":\"1\",\"launch_id\":\"abc\"}";
        let signed = sign_guest_report_json(unsigned, &key).unwrap();
        verify_guest_report_integrity(&signed, &key).unwrap();
        assert!(signed.contains("\"integrity\":{\"alg\":\"hmac-sha256\",\"mac\":\""));

        let tampered = signed.replace("\"abc\"", "\"def\"");
        let err = verify_guest_report_integrity(&tampered, &key).unwrap_err();
        assert!(err.contains("does not match"), "{err}");

        let wrong_key = [8u8; REPORT_KEY_LEN];
        assert!(verify_guest_report_integrity(&signed, &wrong_key).is_err());
        assert!(verify_guest_report_integrity(unsigned, &key).is_err());
    }

    fn expected_caps(version: &str) -> RunnerCaps {
        RunnerCaps {
            version: version.to_string(),
            capabilities: vec![
                GUEST_REPORT_CAP.to_string(),
                GUEST_REPORT_AUTH_CAP.to_string(),
            ],
        }
    }

    const TEST_RUNNER_SHA256: &str =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn expected_identity(version: &str) -> GuestRunnerIdentity {
        expected_caps(version).identity_with_digest(TEST_RUNNER_SHA256)
    }

    fn test_key() -> GuestReportKey {
        [7u8; REPORT_KEY_LEN]
    }

    fn guest_report_json(launch_id: &str, version: &str) -> String {
        format!(
            "{{\"schema_version\":\"1\",\"launch_id\":\"{launch_id}\",\
             \"guest_runner\":{{\"version\":\"{version}\",\"capabilities\":[\"{GUEST_REPORT_CAP}\",\"{GUEST_REPORT_AUTH_CAP}\"],\"sha256\":\"{TEST_RUNNER_SHA256}\"}}}}"
        )
    }

    fn signed_guest_report_json(launch_id: &str, version: &str, key: &GuestReportKey) -> String {
        sign_guest_report_json(&guest_report_json(launch_id, version), key).unwrap()
    }

    #[test]
    fn validate_accepts_matching_report() {
        let id = uuid::Uuid::now_v7().to_string();
        let text = guest_report_json(&id, "0.5.0");
        let uuid = uuid::Uuid::parse_str(&id).unwrap();
        validate_guest_report_text(&text, uuid, &expected_identity("0.5.0")).unwrap();
    }

    /// A hostile image can declare any version in ENV and echo it in a
    /// self-written report, but attestation is anchored in the host-mounted
    /// runner's scanned version instead.
    #[test]
    fn validate_rejects_image_env_echo_instead_of_host_runner_version() {
        let id = uuid::Uuid::now_v7();
        let text = guest_report_json(&id.to_string(), "9.9.9-image-env");
        let err = validate_guest_report_text(&text, id, &expected_identity("0.5.0")).unwrap_err();
        assert!(err.contains("host-authenticated runner"), "{err}");
    }

    #[test]
    fn validate_rejects_wrong_launch_id() {
        let text = guest_report_json(&uuid::Uuid::now_v7().to_string(), "0.5.0");
        let err =
            validate_guest_report_text(&text, uuid::Uuid::now_v7(), &expected_identity("0.5.0"))
                .unwrap_err();
        assert!(err.contains("different launch_id"), "{err}");
    }

    #[test]
    fn report_channel_under_write_grant_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let report_dir = dir.path().join("report");
        std::fs::create_dir(&report_dir).unwrap();
        let grants = vec![report_dir.to_string_lossy().into_owned()];
        let conflict = guest_report_write_conflict(grants, &report_dir);
        assert!(conflict.is_some(), "a writable report channel must refuse");
    }

    #[test]
    fn audit_snapshot_file_write_grant_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let report_dir = dir.path().join("report");
        std::fs::create_dir(&report_dir).unwrap();
        let grants = vec![
            guest_audit_snapshot_path(&report_dir)
                .to_string_lossy()
                .into_owned(),
        ];
        let conflict = guest_report_write_conflict(grants, &report_dir);
        assert!(
            conflict.is_some(),
            "a writable audit snapshot must refuse the launch"
        );
    }

    #[test]
    fn report_channel_outside_write_grants_is_clean() {
        let dir = tempfile::tempdir().unwrap();
        let report_dir = dir.path().join("report");
        let workload_dir = dir.path().join("workload");
        std::fs::create_dir(&report_dir).unwrap();
        std::fs::create_dir(&workload_dir).unwrap();
        let grants = vec![workload_dir.to_string_lossy().into_owned()];
        assert!(guest_report_write_conflict(grants, &report_dir).is_none());
    }

    #[test]
    fn report_channel_glob_write_grant_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let report_dir = dir.path().join("report");
        std::fs::create_dir(&report_dir).unwrap();
        let grants = vec![format!("{}/**", report_dir.display())];
        let conflict = guest_report_write_conflict(grants, &report_dir);
        assert!(conflict.is_some(), "a recursive write grant must refuse");
    }

    #[test]
    fn validate_rejects_runner_version_mismatch() {
        let id = uuid::Uuid::now_v7();
        let text = guest_report_json(&id.to_string(), "0.4.0");
        let err = validate_guest_report_text(&text, id, &expected_identity("0.5.0")).unwrap_err();
        assert!(err.contains("does not match"), "{err}");
    }

    #[test]
    fn validate_rejects_runner_capabilities_mismatch() {
        let id = uuid::Uuid::now_v7();
        let text = guest_report_json(&id.to_string(), "0.5.0");
        let mut expected = expected_identity("0.5.0");
        expected.capabilities.push("extra-capability".to_string());
        let err = validate_guest_report_text(&text, id, &expected).unwrap_err();
        assert!(err.contains("capabilities do not exactly match"), "{err}");
    }

    #[test]
    fn validate_rejects_runner_digest_mismatch() {
        let id = uuid::Uuid::now_v7();
        let text = guest_report_json(&id.to_string(), "0.5.0");
        let mut expected = expected_identity("0.5.0");
        expected.sha256 = "b".repeat(64);
        let err = validate_guest_report_text(&text, id, &expected).unwrap_err();
        assert!(err.contains("sha256 does not match"), "{err}");
    }

    #[test]
    fn a_report_names_the_workers_of_the_policy() {
        let worker = |name: &str, tools: &[&str]| WorkerTools {
            name: name.to_string(),
            tools: tools.iter().map(|t| t.to_string()).collect(),
        };
        let two = [worker("a", &["a"]), worker("b", &["b", "c"])];
        let report = |workers: &str, status: &str| {
            format!(r#"{{"workers":[{workers}],"result":{{"status":"{status}"}}}}"#)
        };
        let a = r#"{"name":"a","control":true,"tools":["a"]}"#;
        let b = r#"{"name":"b","control":false,"tools":["b","c"]}"#;
        let both = format!("{a},{b}");
        validate_workers(&report(&both, "exited"), &two).unwrap();
        validate_workers(&report(a, "exited"), &two[..1]).unwrap();
        // Up to version 3 there are none, and an older runner has no member.
        validate_workers(&report("", "exited"), &[]).unwrap();
        validate_workers("{}", &[]).unwrap();
        // Refused before they were planned.
        validate_workers(&report("", "failed"), &two).unwrap();
        for (workers, expected) in [
            ("".to_string(), &two[..]),
            (a.to_string(), &two[..]),
            (both.clone(), &two[..1]),
            (both.clone(), &[]),
            (format!("{b},{a}"), &two[..]),
            (both.replace("\"b\",\"c\"", "\"b\""), &two[..]),
            (both.replace("false", "true"), &two[..]),
            ("{},{}".to_string(), &two[..]),
        ] {
            validate_workers(&report(&workers, "exited"), expected).unwrap_err();
        }
    }

    #[test]
    fn only_a_runner_that_says_so_runs_several_processes() {
        let caps = scan_runner_caps(RUNNER_CAPS_MARKER.as_bytes()).unwrap();
        assert_eq!(caps.capabilities, this_runner_identity("").capabilities);
        assert_eq!(workers_refusal(Some(&caps), 3), None);
        let old = expected_caps("0.5.0");
        assert_eq!(workers_refusal(Some(&old), 1), None);
        assert_eq!(workers_refusal(None, 1), None);
        for caps in [Some(&old), None] {
            assert!(workers_refusal(caps, 2).unwrap().contains("2 processes"));
        }

        assert_eq!(destinations_refusal(Some(&caps), true), None);
        for caps in [Some(&old), None] {
            assert_eq!(destinations_refusal(caps, false), None);
            let refusal = destinations_refusal(caps, true).unwrap();
            assert!(refusal.contains(DESTINATIONS_CAP), "{refusal}");
        }
    }

    #[test]
    fn validate_rejects_bad_schema_and_format() {
        let id = uuid::Uuid::now_v7();
        let bad_schema = guest_report_json(&id.to_string(), "0.5.0")
            .replace("\"schema_version\":\"1\"", "\"schema_version\":\"3\"");
        assert!(validate_guest_report_text(&bad_schema, id, &expected_identity("0.5.0")).is_err());
        assert!(validate_guest_report_text("[1,2]", id, &expected_identity("0.5.0")).is_err());
        assert!(validate_guest_report_text("not json", id, &expected_identity("0.5.0")).is_err());
        // No capability claim → not a report-capable writer.
        let no_cap = format!(
            "{{\"schema_version\":\"1\",\"launch_id\":\"{id}\",\
             \"guest_runner\":{{\"version\":\"0.5.0\",\"capabilities\":[]}}}}"
        );
        assert!(validate_guest_report_text(&no_cap, id, &expected_identity("0.5.0")).is_err());
    }

    #[tokio::test]
    async fn read_accepts_valid_report_file() {
        let dir = tempfile::tempdir().unwrap();
        let id = uuid::Uuid::now_v7();
        let key = test_key();
        std::fs::write(
            dir.path().join(GUEST_REPORT_FILENAME),
            signed_guest_report_json(&id.to_string(), "0.5.0", &key),
        )
        .unwrap();
        let read = read_guest_report(dir.path(), id, &expected_identity("0.5.0"), &key).await;
        assert!(matches!(read, GuestReportRead::Received(_)), "{read:?}");
    }

    #[tokio::test]
    async fn read_rejects_tampered_signed_report() {
        let dir = tempfile::tempdir().unwrap();
        let id = uuid::Uuid::now_v7();
        let key = test_key();
        let signed = signed_guest_report_json(&id.to_string(), "0.5.0", &key);
        let tampered = signed.replace("\"schema_version\":\"1\"", "\"schema_version\":\"1\" ");
        std::fs::write(dir.path().join(GUEST_REPORT_FILENAME), tampered).unwrap();
        let read = read_guest_report(dir.path(), id, &expected_identity("0.5.0"), &key).await;
        match read {
            GuestReportRead::Invalid(d) => assert!(d.contains("integrity"), "{d}"),
            other => panic!("a tampered report must be refused, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn read_rejects_mac_ending_inside_multibyte_character() {
        let dir = tempfile::tempdir().unwrap();
        let id = uuid::Uuid::now_v7();
        let key = test_key();
        let mut malformed = String::from("{\"schema_version\":\"1\"");
        malformed.push_str(",\"integrity\":{\"alg\":\"hmac-sha256\",\"mac\":\"");
        malformed.push_str(&"a".repeat(63));
        malformed.push('é');
        malformed.push_str("\"}}");
        std::fs::write(dir.path().join(GUEST_REPORT_FILENAME), malformed).unwrap();
        let read = read_guest_report(dir.path(), id, &expected_identity("0.5.0"), &key).await;
        match read {
            GuestReportRead::Invalid(d) => assert!(d.contains("not hexadecimal"), "{d}"),
            other => panic!("a non-ASCII MAC must be refused, got {other:?}"),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn read_rejects_symlink_report() {
        let dir = tempfile::tempdir().unwrap();
        let id = uuid::Uuid::now_v7();
        std::os::unix::fs::symlink("/etc/hostname", dir.path().join(GUEST_REPORT_FILENAME))
            .unwrap();
        let read =
            read_guest_report(dir.path(), id, &expected_identity("0.5.0"), &test_key()).await;
        match read {
            GuestReportRead::Invalid(d) => assert!(d.contains("symlink"), "{d}"),
            other => panic!("symlink must be refused, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn read_rejects_non_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let id = uuid::Uuid::now_v7();
        std::fs::create_dir(dir.path().join(GUEST_REPORT_FILENAME)).unwrap();
        let read =
            read_guest_report(dir.path(), id, &expected_identity("0.5.0"), &test_key()).await;
        match read {
            GuestReportRead::Invalid(d) => assert!(d.contains("regular file"), "{d}"),
            other => panic!("a directory must be refused, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn read_rejects_oversized_report() {
        let dir = tempfile::tempdir().unwrap();
        let id = uuid::Uuid::now_v7();
        let mut bytes = vec![b' '; MAX_GUEST_REPORT_BYTES as usize - 10];
        bytes.extend_from_slice(b"01234567890");
        std::fs::write(dir.path().join(GUEST_REPORT_FILENAME), bytes).unwrap();
        let read =
            read_guest_report(dir.path(), id, &expected_identity("0.5.0"), &test_key()).await;
        match read {
            GuestReportRead::Invalid(d) => assert!(d.contains("limit"), "{d}"),
            other => panic!("oversized report must be refused, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn read_missing_after_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let read = read_guest_report(
            dir.path(),
            uuid::Uuid::now_v7(),
            &expected_identity("0.5.0"),
            &test_key(),
        )
        .await;
        match read {
            GuestReportRead::Missing(d) => {
                assert!(d.contains(GUEST_REPORT_FILENAME), "{d}")
            }
            other => panic!("an absent report must read as missing, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn read_picks_up_late_arriving_report() {
        // The deadline covers delayed mount visibility: a file landing
        // inside the wait window is still collected. The window must
        // outlast CI scheduler/disk jitter on the writer thread's short
        // sleep — a tight deadline flakes the test, not the contract.
        let dir = tempfile::tempdir().unwrap();
        let id = uuid::Uuid::now_v7();
        let path = dir.path().join(GUEST_REPORT_FILENAME);
        let key = test_key();
        let text = signed_guest_report_json(&id.to_string(), "0.5.0", &key);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            std::fs::write(path, text).unwrap();
        });
        let read = read_guest_report_within(
            dir.path(),
            id,
            &expected_identity("0.5.0"),
            &key,
            Duration::from_secs(2),
        )
        .await;
        assert!(matches!(read, GuestReportRead::Received(_)), "{read:?}");
    }
}

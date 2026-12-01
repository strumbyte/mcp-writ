//! Windows/WSL environment probes behind `plan`'s version and
//! capability checks (PR-27).
//!
//! Every probe here is a **bounded read**: a fixed deadline, a capped
//! output read, and queries only — `--version`, `query`, `-l -v`,
//! `Get-AppxPackage`. Nothing runs `wsl --update`, enables a Windows
//! feature, starts a distro/VM/session, pulls an image, or elevates;
//! when a fact can only be proven by starting something (a WSLC
//! session, a distro's live kernel), the caller's check reports it as
//! unverified rather than guessing.
//!
//! The report keeps three evidence tiers distinct and never merges
//! them:
//!
//! - **presence** — `wsl.exe`/`wslc.exe` resolved at a trusted path —
//!   the Store-WSL install dir or `System32`, never PATH (or the
//!   CurrentVersion key answered) — the binary/registry artifact.
//! - **version facts** — what the CLI actually reported: the WSL
//!   *product* version and packaged guest kernel (`wsl --version`),
//!   each distro's WSL-1/2 *mode* (`wsl -l -v` — a distro property,
//!   never the product version), the `wslc.exe` version string, the
//!   Windows Sandbox *Store package* version (`Get-AppxPackage`, kept
//!   separate from the `wsb.exe` client string the backend gate
//!   validates), and the host edition/build/arch.
//! - **runtime contract** — session/container start, stdio, the real
//!   API surface. Not probed by `plan`; recorded as unverified.
//!
//! `wslc.exe` is resolved by that name only — never the `container.exe`
//! alias, which names Apple's substrate driver and must not be
//! conflated with it.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncReadExt;

/// Bound on each diagnostic subprocess — a wedged CLI must not stall
/// `plan`.
/// `pub(crate)` so the engine layer's synchronous CLI probes
/// (`engine::bounded_driver_output`) share the same 5 s budget.
pub(crate) const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// Per-stream output cap — version/listing output is small; a flood
/// stays bounded.
const OUTPUT_CAP: u64 = 64 * 1024;

/// Executable overrides for the diagnostics harness — same pattern as
/// `MCP_WRIT_WSB_EXE`. Each points a probe at a fixture binary instead
/// of the trusted-path resolution; unset on a production host. They steer
/// *every* probe that honors them — on a real Windows host an override
/// also shapes the `host.os` record, so a plan report kept as launch
/// evidence is only as trustworthy as the environment that produced it.
pub const WSL_EXE_ENV: &str = "MCP_WRIT_WSL_EXE";
pub const WSLC_EXE_ENV: &str = "MCP_WRIT_WSLC_EXE";
pub const REG_EXE_ENV: &str = "MCP_WRIT_REG_EXE";
pub const PWSH_EXE_ENV: &str = "MCP_WRIT_PWSH_EXE";

/// The minimum WSL product version that ships `wslc.exe` — Microsoft's
/// documented floor for WSL Containers is WSL ≥ 2.9.3; the first
/// verification baseline this project plans to adopt is 3.0.1.
pub const WSLC_MIN_WSL: (u64, u64, u64) = (2, 9, 3);

/// What one bounded read-only probe observed. The tiers stay distinct
/// in a report: absence at a trusted location is not a launch failure,
/// a launch failure is not an answer, and an answer is not a verified
/// runtime contract.
#[derive(Debug)]
pub enum ProbeOutcome {
    /// The executable did not resolve — a trusted-path/registry absence.
    Absent,
    /// Spawn failed, the deadline elapsed, output overflowed, or the
    /// process exited non-zero — the contract was not exercised.
    Failed(String),
    /// Exited 0; the payload is decoded stdout (UTF-16 aware), capped.
    Answered(String),
}

/// A diagnostics override resolves only through the same contract a
/// trusted driver resolution does — validated and *bound* under the
/// caller class (the setter already controls the process's own
/// files). The environment variable authenticates *intent* (someone
/// set it), not *the target*: an arbitrary planted path is reported
/// absent, never run.
fn override_exe(env_var: &str) -> Option<crate::trusted_path::BoundDriver> {
    let path = PathBuf::from(std::env::var_os(env_var)?);
    crate::trusted_path::bind_driver(&path, crate::trusted_path::DriverTrust::Caller).ok()
}

/// Resolve an OS-owned probe helper to a *bound* trusted executable:
/// the diagnostics override when set, else the first of `candidates`
/// that binds *under the administrator provenance class* —
/// admin-writable install roots and `System32` spellings only, never
/// PATH or the current directory. A helper found through
/// caller-mutable search order (or merely owned by the caller) would
/// run with the launcher's host authority before any sandbox exists,
/// so a caller-managed shadow is worth less than an honest *absent*:
/// the presence tier means a resolved entity at a location a non-admin
/// principal cannot rewrite — and the [`BoundDriver`] pin re-verifies
/// that object at every probe spawn, so a helper swapped between
/// resolution and spawn is a `Failed`, not a substitute answer.
fn helper_exe(env_var: &str, candidates: Vec<PathBuf>) -> Option<crate::trusted_path::BoundDriver> {
    if std::env::var_os(env_var).is_some() {
        return override_exe(env_var);
    }
    // Discovered install-root/System32 spellings need administrator
    // provenance; the unsafe opt-out (fixture rigs, developer
    // installs) downgrades to the caller class here too, so a staged
    // caller-owned install root exercises the same resolution logic.
    let trust = crate::trusted_path::driver_trust(None);
    candidates
        .into_iter()
        .find_map(|p| crate::trusted_path::bind_driver(&p, trust).ok())
}

/// The `wsl.exe` binary, bound — `MCP_WRIT_WSL_EXE` overrides for
/// fixtures; otherwise the Store-WSL install root then `System32`.
/// PATH is never consulted: the `%LOCALAPPDATA%\WindowsApps`
/// app-execution alias that puts `wsl.exe` on PATH is per-user-
/// writable, which is exactly the substitution this resolution
/// refuses.
pub fn find_wsl() -> Option<crate::trusted_path::BoundDriver> {
    helper_exe(
        WSL_EXE_ENV,
        [
            crate::trusted_path::wsl_install_dir().map(|d| d.join("wsl.exe")),
            crate::trusted_path::system32_path("wsl.exe"),
        ]
        .into_iter()
        .flatten()
        .collect(),
    )
}

/// The `wslc.exe` binary, bound — `MCP_WRIT_WSLC_EXE` overrides for
/// fixtures; otherwise the Store-WSL install dir only — a stock
/// payload drops `wslc.exe` under `%ProgramFiles%\WSL` without
/// exporting it to PATH, and a PATH-visible `wslc.exe` is not a stock
/// artifact to trust. The `container` alias is never tried: that name
/// is Apple's substrate driver, not WSL Containers.
pub fn find_wslc() -> Option<crate::trusted_path::BoundDriver> {
    helper_exe(
        WSLC_EXE_ENV,
        crate::trusted_path::wsl_install_dir()
            .map(|d| vec![d.join("wslc.exe")])
            .unwrap_or_default(),
    )
}

/// The wslc CLI line this build's launch contract is validated on —
/// the PR-28 evidence base is wslc **3.0.x** from 3.0.1 up (WSL
/// 3.0.1). A major/minor drift is a new, unverified contract: the CLI
/// dialect, session model, and stdio behavior were verified on that
/// line only, so another version refuses at engine resolve.
pub const WSLC_VALIDATED_MAJOR: u64 = 3;
/// See [`WSLC_VALIDATED_MAJOR`].
pub const WSLC_VALIDATED_MINOR: u64 = 0;
/// See [`WSLC_VALIDATED_MAJOR`].
pub const WSLC_VALIDATED_PATCH: u64 = 1;

/// Parse the version `wslc --version` prints (`wslc 3.0.1.0`) — the
/// first plain dotted tuple in the answer as `(major, minor, patch)`;
/// a fourth (build) component is ignored. `None` on any other shape —
/// an unrecognized answer never yields a guessed version.
pub fn parse_wslc_version(text: &str) -> Option<(u64, u64, u64)> {
    fn component(part: &str) -> Option<u64> {
        // `wslc --version` uses semver-shaped answers on some builds
        // (`3.0.5+abc123`). Build metadata / prerelease suffixes are not
        // part of the numeric release triple the capability gate compares.
        let end = part.find(['+', '-']).unwrap_or(part.len());
        part[..end].parse::<u64>().ok()
    }
    text.split_whitespace().find_map(|tok| {
        let mut parts = tok.split('.');
        let triple: Option<Vec<u64>> = (0..3).map(|_| parts.next().and_then(component)).collect();
        let v = triple?;
        Some((v[0], v[1], v[2]))
    })
}

/// Whether a `wslc --version` tuple is on the validated line — see
/// [`WSLC_VALIDATED_MAJOR`]. The gate is on the CLI's own version
/// (which rides the WSL package version), distinct from
/// [`WSLC_MIN_WSL`]'s *product* floor, which only says whether wslc
/// ships at all.
pub fn wslc_version_supported(v: (u64, u64, u64)) -> bool {
    v.0 == WSLC_VALIDATED_MAJOR && v.1 == WSLC_VALIDATED_MINOR && v.2 >= WSLC_VALIDATED_PATCH
}

/// `wsl.exe --version` — the product/kernel version contract. Inbox
/// WSL exits non-zero on `--version`: a `Failed`, not an `Absent` —
/// presence of the binary and the version contract stay separate.
pub async fn wsl_version(exe: &crate::trusted_path::BoundDriver) -> ProbeOutcome {
    run_probe(exe, &["--version"]).await
}

/// `wsl.exe -l -v` — the registered distros and each one's WSL-1/2
/// mode. Read-only: it lists registrations without launching anything.
pub async fn wsl_distros(exe: &crate::trusted_path::BoundDriver) -> ProbeOutcome {
    run_probe(exe, &["-l", "-v"]).await
}

/// `wslc.exe --version` — the WSL Containers CLI's self-reported
/// version. An answered CLI is still only the presence/version tier —
/// the runtime contract stays unprobed.
pub async fn wslc_version(exe: &crate::trusted_path::BoundDriver) -> ProbeOutcome {
    run_probe(exe, &["--version"]).await
}

/// The current Store package identity, with the older spelling as fallback.
/// The management CLI lookup and the version probe must select the same package.
pub const WSB_STORE_PACKAGE_QUERY: &str = "@(Get-AppxPackage -Name 'MicrosoftWindows.WindowsSandbox'; \
     Get-AppxPackage -Name 'Microsoft.WindowsSandbox*') | Select-Object -First 1";

/// `powershell Get-AppxPackage` — the Windows Sandbox *Store package*
/// name/version, a separate record from the `wsb.exe --version` client
/// string the backend prerequisite validates.
pub async fn wsb_store_version() -> ProbeOutcome {
    let Some(exe) = helper_exe(
        PWSH_EXE_ENV,
        crate::trusted_path::system32_path("WindowsPowerShell/v1.0/powershell.exe")
            .into_iter()
            .collect(),
    ) else {
        return ProbeOutcome::Absent;
    };
    run_probe(
        &exe,
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!("{WSB_STORE_PACKAGE_QUERY} | ForEach-Object {{ $_.Name + ' ' + $_.Version }}"),
        ],
    )
    .await
}

/// `reg query` the CurrentVersion key — the host's edition, display
/// version, and build (`CurrentBuild` + `UBR`). One bounded read-only
/// spawn on Windows; `Absent` elsewhere.
pub async fn host_edition() -> ProbeOutcome {
    let Some(exe) = helper_exe(
        REG_EXE_ENV,
        crate::trusted_path::system32_path("reg.exe")
            .into_iter()
            .collect(),
    ) else {
        return ProbeOutcome::Absent;
    };
    run_probe(
        &exe,
        &[
            "query",
            "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
        ],
    )
    .await
}

/// Run `exe args` read-only with bounded wall time and capped streams.
/// `WSL_UTF8=1` asks `wsl.exe` for UTF-8 on builds that honor it; the
/// decoder still accepts the UTF-16 replies other builds emit.
/// `pub(crate)` so the wslc engine's session-list probe shares the
/// same bounded-read contract instead of re-implementing it.
///
/// The bound driver's identity is re-verified before spawn — a helper
/// swapped or rewritten between resolution and this call is a
/// `Failed`, never a substitute answer.
pub(crate) async fn run_probe(
    exe: &crate::trusted_path::BoundDriver,
    args: &[&str],
) -> ProbeOutcome {
    let mut command = match exe.tokio_command() {
        Ok(command) => command,
        Err(e) => {
            return ProbeOutcome::Failed(format!("driver re-verification failed: {e}"));
        }
    };
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("WSL_UTF8", "1")
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => return ProbeOutcome::Failed(format!("spawn failed: {e}")),
    };
    let Some(stdout) = child.stdout.take() else {
        return ProbeOutcome::Failed("missing probe stdout".into());
    };
    let Some(stderr) = child.stderr.take() else {
        return ProbeOutcome::Failed("missing probe stderr".into());
    };
    let mut stdout = stdout.take(OUTPUT_CAP + 1);
    let mut stderr = stderr.take(OUTPUT_CAP + 1);
    let mut out = Vec::new();
    let mut err = Vec::new();
    // A stream flooding past the cap must end the probe *now*: a writer
    // that keeps producing blocks on the pipe we stopped draining, so
    // parking on `wait()` would misreport the overflow as a timeout.
    // Encoding overflow as the join's error arm lets `try_join!` fail
    // fast — the child is killed without waiting for its exit.
    enum Stop {
        Io(std::io::Error),
        OverCap,
    }
    let wait = async { child.wait().await.map_err(Stop::Io) };
    let read_out = async {
        match stdout.read_to_end(&mut out).await {
            Ok(_) if out.len() > OUTPUT_CAP as usize => Err(Stop::OverCap),
            Ok(_) => Ok(()),
            Err(e) => Err(Stop::Io(e)),
        }
    };
    let read_err = async {
        match stderr.read_to_end(&mut err).await {
            Ok(_) if err.len() > OUTPUT_CAP as usize => Err(Stop::OverCap),
            Ok(_) => Ok(()),
            Err(e) => Err(Stop::Io(e)),
        }
    };
    let joined = tokio::time::timeout(PROBE_TIMEOUT, async {
        tokio::try_join!(wait, read_out, read_err)
    })
    .await;
    let (status, _, _) = match joined {
        Ok(Ok(joined)) => joined,
        Ok(Err(Stop::OverCap)) => {
            let _ = child.kill().await;
            return ProbeOutcome::Failed(format!("output exceeds {} KiB", OUTPUT_CAP / 1024));
        }
        Ok(Err(Stop::Io(e))) => {
            let _ = child.kill().await;
            return ProbeOutcome::Failed(format!("read failed: {e}"));
        }
        Err(_) => {
            let _ = child.kill().await;
            return ProbeOutcome::Failed(format!("no answer within {}s", PROBE_TIMEOUT.as_secs()));
        }
    };
    if !status.success() {
        // stderr is the usual failure channel, but some CLIs print
        // their error on stdout — quote whichever stream answered.
        // The "exited" prefix marks the non-zero-exit case for callers
        // that classify failures by cause.
        let tail = decode_cli_text(&err).trim().to_string();
        let tail = if tail.is_empty() {
            decode_cli_text(&out).trim().to_string()
        } else {
            tail
        };
        return ProbeOutcome::Failed(if tail.is_empty() {
            format!("exited {status}")
        } else {
            format!("exited {status}: {}", abbreviate(&tail, 200))
        });
    }
    ProbeOutcome::Answered(decode_cli_text(&out))
}

/// Decode probe output that may be UTF-16 — some `wsl.exe` replies are
/// UTF-16LE when piped, even with `WSL_UTF8` set on older builds. A BOM
/// wins; otherwise a NUL-byte density in the first bytes selects
/// UTF-16LE (the only flavor wsl emits); anything else is UTF-8.
pub fn decode_cli_text(bytes: &[u8]) -> String {
    if let Some(body) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return decode_utf16_le(body);
    }
    if let Some(body) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        let units: Vec<u16> = body
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let sample = bytes.len().min(256);
    if sample >= 8 {
        let zeros = bytes[..sample].iter().filter(|&&b| b == 0).count();
        // A UTF-16LE ASCII-heavy stream is ~50% NUL bytes; UTF-8 has
        // none. The loose threshold keeps CJK-heavy UTF-16 covered —
        // the ASCII scaffolding (labels, digits) still zeroes out.
        if zeros * 4 > sample {
            return decode_utf16_le(bytes);
        }
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn decode_utf16_le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16_lossy(&units).replace('\0', "")
}

/// The fields `wsl --version` carries — every one optional; an
/// unrecognized layout simply records nothing rather than claiming a
/// version.
#[derive(Debug, Default)]
pub struct WslVersion {
    /// `WSL version:` — the *product* (Store package) version, e.g.
    /// "3.0.1". Never a distro's WSL-1/2 mode.
    pub product: Option<String>,
    /// `Kernel version:` — the packaged WSL2 guest kernel.
    pub kernel: Option<String>,
    /// `Windows version:` — the host build as WSL reports it.
    pub windows: Option<String>,
}

/// Parse `wsl --version` output — `Key: value` lines. Labels are
/// matched on stable substrings (`wsl`, `kernel`, `windows`) rather
/// than the full English label so localized output still parses; an
/// unknown shape yields all-`None`, which the caller must not read as
/// a version.
pub fn parse_wsl_version(text: &str) -> WslVersion {
    let mut parsed = WslVersion::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim().to_lowercase();
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        if key.contains("kernel") || key.contains("カーネル") {
            parsed.kernel = Some(value.to_string());
        } else if key.contains("wsl") {
            // "WSL version" / "WSL バージョン" — the product line.
            // `wslg` (and any other wsl* component) is not the product.
            if key.contains("wslg") {
                continue;
            }
            if parsed.product.is_none() {
                parsed.product = Some(value.to_string());
            }
        } else if key.contains("windows") {
            parsed.windows = Some(value.to_string());
        }
    }
    parsed
}

/// One `wsl -l -v` row — the per-distro *mode* (1 or 2), which is a
/// distro property and never the WSL product version.
#[derive(Debug)]
pub struct WslDistro {
    pub name: String,
    /// The distro's WSL mode — 1 or 2. `None` only via parse paths
    /// that never reach construction; kept as the column's value.
    pub mode: Option<u8>,
    /// The `*` marker — the default distro.
    pub is_default: bool,
}

/// Parse `wsl -l -v` output positionally: a data row ends in the mode
/// digit (1|2); anything else — the localized header ("NAME STATE
/// VERSION", "名前 状態 バージョン", …) or prose — is skipped. Names
/// may contain spaces; state is a single localized token the report
/// does not record.
pub fn parse_wsl_distros(text: &str) -> Vec<WslDistro> {
    let mut distros = Vec::new();
    for line in text.lines() {
        let mut fields: Vec<&str> = line.split_whitespace().collect();
        if fields.is_empty() {
            continue;
        }
        let mut is_default = false;
        if fields.first() == Some(&"*") {
            is_default = true;
            fields.remove(0);
        }
        let Some(mode) = fields
            .last()
            .and_then(|s| s.parse::<u8>().ok())
            .filter(|m| matches!(m, 1 | 2))
        else {
            continue;
        };
        let name = match fields.len() {
            0 | 1 => continue,
            2 => fields[0].to_string(),
            _ => fields[..fields.len() - 2].join(" "),
        };
        if name.is_empty() {
            continue;
        }
        distros.push(WslDistro {
            name,
            mode: Some(mode),
            is_default,
        });
    }
    distros
}

/// True when `wsl -l -v` output holds at least one row-shaped line —
/// a `*` default marker, or ≥2 fields ending in a numeric one where the
/// mode column sits. The "no installed distributions" guidance wsl
/// prints when nothing is registered is prose, not row-shaped, so an
/// empty [`parse_wsl_distros`] over prose means zero distros — not an
/// unrecognized format. A row whose mode column is non-numeric is
/// indistinguishable from prose; only a numeric tail or `*` counts.
pub fn has_row_like_lines(text: &str) -> bool {
    text.lines().any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.first() == Some(&"*") {
            return true;
        }
        fields.len() >= 2 && fields.last().is_some_and(|s| s.parse::<u32>().is_ok())
    })
}

/// Windows edition facts from `reg query` of the CurrentVersion key —
/// value names and the `REG_SZ`/`REG_DWORD` type columns are stable
/// ASCII on every locale; only the value text is localized.
#[derive(Debug, Default)]
pub struct WindowsEdition {
    /// `ProductName` — e.g. "Windows 11 Pro".
    pub product_name: Option<String>,
    /// `EditionID` — e.g. "Professional".
    pub edition_id: Option<String>,
    /// `DisplayVersion` — e.g. "25H2".
    pub display_version: Option<String>,
    /// `CurrentBuild` — e.g. "26200".
    pub current_build: Option<String>,
    /// `UBR` (update build revision) — e.g. 9457.
    pub ubr: Option<u32>,
}

impl WindowsEdition {
    /// `CurrentBuild.UBR` — the "26200.9457" form evidence cites.
    pub fn build(&self) -> Option<String> {
        match (&self.current_build, self.ubr) {
            (Some(build), Some(ubr)) => Some(format!("{build}.{ubr}")),
            (Some(build), None) => Some(build.clone()),
            _ => None,
        }
    }
}

/// Parse a `reg query` dump of `HKLM\SOFTWARE\Microsoft\Windows NT\
/// CurrentVersion`: `<name> <REG_*> <value>` rows.
pub fn parse_current_version_key(text: &str) -> WindowsEdition {
    let mut out = WindowsEdition::default();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let (Some(name), Some(ty)) = (fields.next(), fields.next()) else {
            continue;
        };
        let value = fields.collect::<Vec<_>>().join(" ");
        match (name, ty) {
            ("ProductName", "REG_SZ") => out.product_name = Some(value),
            ("EditionID", "REG_SZ") => out.edition_id = Some(value),
            ("DisplayVersion", "REG_SZ") => out.display_version = Some(value),
            ("CurrentBuild", "REG_SZ") => out.current_build = Some(value),
            ("UBR", "REG_DWORD") => {
                out.ubr = u32::from_str_radix(value.trim_start_matches("0x"), 16).ok();
            }
            _ => {}
        }
    }
    out
}

/// Numeric dotted-version floor check — `None` when the text is not a
/// plain numeric tuple (an unparseable version never proves a floor).
pub fn version_at_least(text: &str, minimum: (u64, u64, u64)) -> Option<bool> {
    let mut parts = Vec::new();
    for comp in text.trim().split('.') {
        match comp.parse::<u64>() {
            Ok(n) => parts.push(n),
            Err(_) => return None,
        }
    }
    if !(2..=4).contains(&parts.len()) {
        return None;
    }
    Some((parts[0], parts[1], parts.get(2).copied().unwrap_or(0)) >= minimum)
}

/// Truncate a probe detail for the check line — keeps one line, caps
/// the length so a noisy answer can't flood the report.
pub fn abbreviate(text: &str, max: usize) -> String {
    let mut out: String = text.chars().take(max).collect();
    if text.chars().count() > max {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16le(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    }

    #[cfg(windows)]
    #[test]
    fn store_query_finds_current_and_legacy_sandbox_registrations() {
        let script = format!(
            "function Get-AppxPackage($Name) {{ \
                 $registered | Where-Object {{ $_ -like $Name }} \
             }}; \
             foreach ($registered in 'MicrosoftWindows.WindowsSandbox', \
                 'Microsoft.WindowsSandbox', 'Unrelated.Package') {{ \
                 {WSB_STORE_PACKAGE_QUERY} \
             }}"
        );
        let powershell =
            crate::trusted_path::system32_path("WindowsPowerShell/v1.0/powershell.exe")
                .expect("Windows system directory");
        let output = std::process::Command::new(powershell)
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
            .expect("run Store lookup with synthetic package registrations");
        assert!(
            output.status.success(),
            "{}",
            decode_cli_text(&output.stderr)
        );
        assert_eq!(
            decode_cli_text(&output.stdout).lines().collect::<Vec<_>>(),
            [
                "MicrosoftWindows.WindowsSandbox",
                "Microsoft.WindowsSandbox"
            ]
        );
    }

    #[test]
    fn decode_cli_text_handles_utf8_and_utf16() {
        assert_eq!(
            decode_cli_text(b"WSL version: 3.0.1\n"),
            "WSL version: 3.0.1\n"
        );
        assert_eq!(decode_cli_text(b""), "");
        let with_bom = [&[0xFF, 0xFE], utf16le("abc").as_slice()].concat();
        assert_eq!(decode_cli_text(&with_bom), "abc");
        assert_eq!(
            decode_cli_text(&utf16le("WSL version: 3.0.1\r\n")),
            "WSL version: 3.0.1\r\n"
        );
        let ja = utf16le("WSL バージョン: 3.0.1\r\nカーネル バージョン: 5.15\r\n");
        let decoded = decode_cli_text(&ja);
        assert!(decoded.contains("WSL"), "{decoded}");
        assert!(decoded.contains("3.0.1"), "{decoded}");
    }

    #[test]
    fn parse_wsl_version_extracts_product_kernel_windows() {
        let text = "WSL version: 3.0.1\r\nKernel version: 6.6.36.3-1\r\n\
                    WSLg version: 1.0.65\r\nMSRDC version: 1.2.5716\r\n\
                    Windows version: 10.0.26200.9457\r\n";
        let v = parse_wsl_version(text);
        assert_eq!(v.product.as_deref(), Some("3.0.1"));
        assert_eq!(v.kernel.as_deref(), Some("6.6.36.3-1"));
        assert_eq!(v.windows.as_deref(), Some("10.0.26200.9457"));
    }

    #[test]
    fn parse_wsl_version_japanese_labels() {
        let v = parse_wsl_version(
            "WSL バージョン: 2.4.12.0\nカーネル バージョン: 5.15.167.4-1\nWindows バージョン: 10.0.22631\n",
        );
        assert_eq!(v.product.as_deref(), Some("2.4.12.0"));
        assert_eq!(v.kernel.as_deref(), Some("5.15.167.4-1"));
        assert_eq!(v.windows.as_deref(), Some("10.0.22631"));
    }

    #[test]
    fn parse_wsl_version_unknown_shape_claims_nothing() {
        let v = parse_wsl_version("garbage\nno version here\n");
        assert!(v.product.is_none() && v.kernel.is_none() && v.windows.is_none());
        let v = parse_wsl_version("");
        assert!(v.product.is_none());
    }

    #[test]
    fn parse_wsl_distros_positional_and_localized() {
        let text = "  NAME              STATE     VERSION\r\n* Ubuntu-24.04      Running   2\r\n  docker-desktop    Stopped   2\r\n  legacy            Stopped   1\r\n";
        let d = parse_wsl_distros(text);
        assert_eq!(d.len(), 3);
        assert!(d[0].is_default && d[0].name == "Ubuntu-24.04" && d[0].mode == Some(2));
        assert_eq!(d[2].mode, Some(1));
        // Japanese header + state are still skipped structurally.
        let ja = "  名前              状態      バージョン\r\n* Ubuntu            実行中     2\r\n";
        let d = parse_wsl_distros(ja);
        assert_eq!(d.len(), 1);
        assert!(d[0].is_default && d[0].mode == Some(2));
        // Empty and garbage inputs claim no distros.
        assert!(parse_wsl_distros("").is_empty());
        assert!(parse_wsl_distros("random prose\nno digits here\n").is_empty());
    }

    #[test]
    fn has_row_like_lines_distinguishes_rows_from_prose() {
        assert!(has_row_like_lines("* Ubuntu-24.04    Running   2"));
        // A numeric tail where the mode column sits is row-shaped even
        // when the mode value is not 1|2 — that is the unparseable case
        // the caller warns on.
        assert!(has_row_like_lines("  broken    Stopped   9"));
        assert!(has_row_like_lines("*"));
        // A header and the zero-distro guidance prose are not rows.
        assert!(!has_row_like_lines("  NAME            STATE     VERSION"));
        assert!(!has_row_like_lines(
            "Windows Subsystem for Linux has no installed distributions.\n\
             Distributions can be installed by visiting the Microsoft Store:\n\
             https://aka.ms/wslstore"
        ));
        assert!(!has_row_like_lines(""));
        assert!(!has_row_like_lines("   \n\t\n  "));
    }

    #[test]
    fn parse_current_version_key_records_edition_build() {
        let text = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\r\n\
                    \r\n    ProductName    REG_SZ    Windows 11 Pro\r\n\
                    \x20   EditionID    REG_SZ    Professional\r\n\
                    \x20   DisplayVersion    REG_SZ    25H2\r\n\
                    \x20   CurrentBuild    REG_SZ    26200\r\n\
                    \x20   UBR    REG_DWORD    0x24f1\r\n";
        let e = parse_current_version_key(text);
        assert_eq!(e.product_name.as_deref(), Some("Windows 11 Pro"));
        assert_eq!(e.edition_id.as_deref(), Some("Professional"));
        assert_eq!(e.display_version.as_deref(), Some("25H2"));
        assert_eq!(e.build().as_deref(), Some("26200.9457"));
        assert!(parse_current_version_key("").product_name.is_none());
    }

    #[test]
    fn parse_wslc_version_extracts_the_first_tuple() {
        assert_eq!(parse_wslc_version("wslc 3.0.1.0"), Some((3, 0, 1)));
        assert_eq!(parse_wslc_version("wslc 2.4.12.0"), Some((2, 4, 12)));
        assert_eq!(parse_wslc_version("wslc: 3.0.1"), Some((3, 0, 1)));
        assert_eq!(
            parse_wslc_version("wslc version 3.0.5+abc1234"),
            Some((3, 0, 5))
        );
        // A leading token that is not numeric is skipped for the one
        // that is.
        assert_eq!(
            parse_wslc_version("WSL Containers\nwslc version 3.0.1"),
            Some((3, 0, 1))
        );
        // No tuple → no claimed version.
        assert_eq!(parse_wslc_version(""), None);
        assert_eq!(parse_wslc_version("no digits here"), None);
        assert_eq!(parse_wslc_version("wslc unknown"), None);
    }

    #[test]
    fn wslc_version_supported_pins_the_validated_line() {
        // The PR-28 evidence base is wslc 3.0.x ≥ 3.0.1 — patch drift
        // on the line is accepted, every other shape refuses.
        assert!(wslc_version_supported((3, 0, 1)));
        assert!(wslc_version_supported((3, 0, 9)));
        assert!(!wslc_version_supported((3, 0, 0)));
        assert!(!wslc_version_supported((3, 1, 0)));
        assert!(!wslc_version_supported((2, 9, 3)));
        assert!(!wslc_version_supported((4, 0, 0)));
    }

    #[test]
    fn find_wslc_override_is_the_whole_resolution() {
        let _env = crate::warden::lock_process_env();
        // A set override naming a missing file reads as absent — never
        // a fall-through to a real install location.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            std::env::set_var(WSLC_EXE_ENV, r"C:\definitely-not-present\wslc.exe");
        }
        assert!(find_wslc().is_none());
        // A relative override is absent too — never a cwd/PATH lookup.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            std::env::set_var(WSLC_EXE_ENV, "wslc.exe");
        }
        assert!(find_wslc().is_none());
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            std::env::remove_var(WSLC_EXE_ENV);
        }
    }

    /// A PATH-only `wslc.exe` never resolves — the per-user app
    /// execution alias that puts Windows tools on PATH is exactly the
    /// substitution channel trusted resolution refuses. Only the
    /// override or the admin-writable install dir count.
    #[test]
    fn find_wslc_ignores_path_only_hits() {
        let _env = crate::warden::lock_process_env();
        let path_dir = tempfile::tempdir().unwrap();
        std::fs::write(path_dir.path().join("wslc.exe"), b"x").unwrap();
        let pf = tempfile::tempdir().unwrap();
        let old_path = std::env::var_os("PATH").unwrap_or_default();
        let old_pf = std::env::var_os("ProgramFiles");
        let mut split: Vec<PathBuf> = std::env::split_paths(&old_path).collect();
        split.insert(0, path_dir.path().to_path_buf());
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            std::env::set_var("PATH", std::env::join_paths(&split).unwrap());
            std::env::set_var("ProgramFiles", pf.path());
        }
        assert!(find_wslc().is_none());
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            std::env::set_var("PATH", &old_path);
            match old_pf {
                Some(v) => std::env::set_var("ProgramFiles", v),
                None => std::env::remove_var("ProgramFiles"),
            }
        }
    }

    /// The admin-writable install dir is the trusted spelling — a
    /// `wslc.exe` under `%ProgramFiles%\WSL` resolves without a PATH
    /// lookup. The fixture install root is caller-owned by
    /// construction (a tempdir cannot fabricate admin provenance), so
    /// the resolution runs under the unsafe opt-out's caller class —
    /// the same downgrade a developer install uses.
    #[test]
    fn find_wslc_resolves_the_install_dir() {
        let _env = crate::warden::lock_process_env();
        // Caller-class resolution walks every ancestor, so a host
        // whose shared temp hierarchy grants replace rights to other
        // named principals refuses the whole tree — skip there rather
        // than assert an impossible pass.
        if !crate::trusted_path::ambient_temp_passes_caller("wsl-probe") {
            return;
        }
        let pf = crate::fspriv::create_private_tempdir("wsl-probe").unwrap();
        let wsl_dir = pf.join("WSL");
        std::fs::create_dir_all(&wsl_dir).unwrap();
        let exe = wsl_dir.join("wslc.exe");
        std::fs::write(&exe, b"x").unwrap();
        #[cfg(unix)]
        {
            // Trusted resolution requires the executable bit — a
            // resolved helper is a runnable image, not a data file.
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let old_pf = std::env::var_os("ProgramFiles");
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            std::env::set_var("ProgramFiles", &pf);
            std::env::set_var(crate::trusted_path::ALLOW_REPLACEABLE_DRIVERS_ENV, "1");
        }
        // Binding returns the canonical spelling — tempdirs may sit
        // behind a symlinked component (macOS /var → /private/var).
        assert_eq!(
            find_wslc().map(|b| b.path().to_path_buf()),
            Some(exe.canonicalize().unwrap())
        );
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            std::env::remove_var(crate::trusted_path::ALLOW_REPLACEABLE_DRIVERS_ENV);
            match old_pf {
                Some(v) => std::env::set_var("ProgramFiles", v),
                None => std::env::remove_var("ProgramFiles"),
            }
        }
        let _ = std::fs::remove_dir_all(&pf);
    }

    #[test]
    fn version_floor_compares_numeric_tuples() {
        assert_eq!(version_at_least("3.0.1", WSLC_MIN_WSL), Some(true));
        assert_eq!(version_at_least("2.9.3", WSLC_MIN_WSL), Some(true));
        assert_eq!(version_at_least("2.9.4.1", WSLC_MIN_WSL), Some(true));
        assert_eq!(version_at_least("2.4.12.0", WSLC_MIN_WSL), Some(false));
        assert_eq!(version_at_least("unknown", WSLC_MIN_WSL), None);
        assert_eq!(version_at_least("", WSLC_MIN_WSL), None);
    }
}

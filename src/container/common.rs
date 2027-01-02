use std::path::{Path, PathBuf};

use crate::container::engine::{ContainerEngine, EngineKind, resolve_engine};
use crate::container::guest_layout::GuestLayout;
use crate::container::runner_resolve::{resolve_runner_binary, resolve_runner_binary_if_present};
use crate::error::{ContainerError, McpWritError};
use crate::execution::{TargetArch, TargetOs};

/// Result of copying a path into a build context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyOutcome {
    /// The file or directory was copied.
    Copied,
    /// The path was a symlink and was not copied.
    SkippedSymlink,
}

/// What the runner binary's executable format is — the guest OS it can
/// serve follows from the bytes, not the filename it was found under.
#[derive(Debug)]
pub enum RunnerFormat {
    /// A statically-linked ELF — the Linux guest contract. Dynamic
    /// ELFs are refused inside `analyze_runner_binary`, so reaching
    /// this variant means the static check already passed.
    Elf {
        /// The ELF header's machine architecture.
        arch: TargetArch,
    },
    /// A PE image — the Windows guest contract — plus the MSVC
    /// redistributable DLL names its import table depends on (the set
    /// the image must ship app-local; empty for crt-static/MinGW
    /// builds).
    Pe {
        /// The COFF header's machine architecture.
        arch: TargetArch,
        /// MSVC redist DLLs the image must carry next to the exe.
        redist_dlls: Vec<String>,
    },
    /// Neither ELF nor PE — the capability-marker scan still ran, but
    /// no guest OS can be proven from the bytes.
    Unknown,
}

/// Result of inspecting a runner binary on disk.
#[derive(Debug)]
pub struct RunnerAnalysis {
    /// The executable format the guest must match.
    pub format: RunnerFormat,
    /// Capability marker scanned from the binary. `None` means a
    /// pre-report-channel runner. Image builds may record the value as
    /// informational metadata, but `run-image` decides capability only
    /// from the host-authenticated bytes it mounts.
    pub caps: Option<crate::guest_report::RunnerCaps>,
}

/// Largest artifact a staged launch/build will carry — generous
/// headroom over the ~20 MiB release binaries while refusing an
/// unbounded copy a hostile source could make us stage.
const ARTIFACT_MAX_BYTES: u64 = 256 * 1024 * 1024;

/// A binary artifact bound to the exact bytes validation read.
///
/// Runner, relay, and CRT paths were previously validated once and then
/// reopened by name for staging — a concurrent writer could swap the
/// path's object in between and ship bytes that never passed the
/// format/arch/marker checks. `BoundArtifact` closes that: the file is
/// opened once without following a final-component link, validation
/// runs on the returned buffer, and every staged copy is written from
/// that same buffer and re-hashed before the engine or sandbox sees it.
#[derive(Debug)]
pub struct BoundArtifact {
    /// Where `bytes` were read — diagnostic text only; never reopened.
    pub source: PathBuf,
    /// The validated content — staging writes exactly these bytes.
    pub bytes: std::sync::Arc<Vec<u8>>,
    /// Lowercase hex SHA-256 of `bytes`; compared against the staged
    /// copy before launch and against operator digest pins.
    pub digest: String,
}

impl BoundArtifact {
    /// Read `path` once — never following a final-component link — and
    /// bind the bytes. A link, non-regular entry, oversized file, or IO
    /// error is a hard failure: callers must never fall back to an
    /// unbound read.
    pub fn bind(path: &Path, label: &str) -> Result<Self, McpWritError> {
        let bytes = crate::fspriv::read_no_follow_bounded(path, ARTIFACT_MAX_BYTES)
            .map_err(|e| -> McpWritError {
                ContainerError::BuildFailed(format!(
                    "failed to read {label} '{}': {e}",
                    path.display()
                ))
                .into()
            })?
            .ok_or_else(|| -> McpWritError {
                ContainerError::BuildFailed(format!(
                    "{label} '{}' is a link or non-regular file — refusing to \
                     stage bytes that could escape validation",
                    path.display()
                ))
                .into()
            })?;
        Ok(Self::from_bytes(path.to_path_buf(), bytes))
    }

    /// [`Self::bind`] for artifacts the installation itself
    /// authenticates: provenance is proven against the same open object
    /// the bytes stream from — leaf facts off the open handle, ancestry
    /// off the handle's real path — never against whatever the spelling
    /// resolves to in a later, separate re-traversal. A raced or
    /// retargeted path therefore cannot authenticate bytes validation
    /// never saw, and an unchanged trusted installation is accepted
    /// exactly as before.
    pub fn bind_trusted(path: &Path, label: &str) -> Result<Self, McpWritError> {
        let bytes = crate::fspriv::read_trusted_source_no_follow_bounded(path, ARTIFACT_MAX_BYTES)
            .map_err(|e| -> McpWritError {
                ContainerError::BuildFailed(format!(
                    "failed to read {label} '{}' from a trusted installation source: {e}",
                    path.display()
                ))
                .into()
            })?
            .ok_or_else(|| -> McpWritError {
                ContainerError::BuildFailed(format!(
                    "{label} '{}' is a link or non-regular file — refusing to \
                     stage bytes that could escape validation",
                    path.display()
                ))
                .into()
            })?;
        Ok(Self::from_bytes(path.to_path_buf(), bytes))
    }

    /// [`Self::bind`] plus the handle-bound containment proof
    /// [`crate::fspriv::safe_copy_file`] performs: the opened object's
    /// real path must resolve inside `canonical_root`.
    pub fn bind_in(path: &Path, label: &str, canonical_root: &Path) -> Result<Self, McpWritError> {
        let bytes =
            crate::fspriv::read_no_follow_bounded_in(path, ARTIFACT_MAX_BYTES, canonical_root)
                .map_err(|e| -> McpWritError {
                    ContainerError::BuildFailed(format!(
                        "failed to read {label} '{}': {e}",
                        path.display()
                    ))
                    .into()
                })?;
        Ok(Self::from_bytes(path.to_path_buf(), bytes))
    }

    /// Wrap already-read bytes — for tests and for callers that loaded
    /// the buffer through an equally binding channel.
    pub fn from_bytes(source: PathBuf, bytes: Vec<u8>) -> Self {
        let digest = sha256_hex(&bytes);
        Self {
            source,
            bytes: std::sync::Arc::new(bytes),
            digest,
        }
    }

    /// The source's basename — the name staged copies are written
    /// under (Dockerfile `COPY` names, app-local CRT placement).
    pub fn file_name(&self) -> String {
        self.source
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    /// Write `bytes` to `dst` and prove the staged file still hashes to
    /// `digest` — a destination swapped or corrupted between write and
    /// read-back fails closed instead of reaching a build context,
    /// bind mount, or sandbox share.
    pub fn stage_to(&self, dst: &Path, executable: bool) -> Result<(), McpWritError> {
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent).map_err(|e| -> McpWritError {
                ContainerError::BuildFailed(format!(
                    "failed to create staging dir for '{}': {e}",
                    dst.display()
                ))
                .into()
            })?;
        }
        // Atomic create-new+rename: a planted link at `dst` is replaced
        // outright rather than written through to an attacker-chosen
        // target.
        crate::fspriv::write_file_atomic(dst, &self.bytes[..]).map_err(|e| -> McpWritError {
            ContainerError::BuildFailed(format!("failed to stage '{}': {e}", dst.display())).into()
        })?;
        #[cfg(not(unix))]
        let _ = executable;
        #[cfg(unix)]
        if executable {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dst, std::fs::Permissions::from_mode(0o755)).map_err(
                |e| -> McpWritError {
                    ContainerError::BuildFailed(format!(
                        "failed to mark staged '{}' executable: {e}",
                        dst.display()
                    ))
                    .into()
                },
            )?;
        }
        let staged = std::fs::read(dst).map_err(|e| -> McpWritError {
            ContainerError::BuildFailed(format!(
                "failed to re-read staged '{}': {e}",
                dst.display()
            ))
            .into()
        })?;
        if sha256_hex(&staged) != self.digest {
            return Err(ContainerError::BuildFailed(format!(
                "staged '{}' does not match the validated artifact '{}' — \
                 the copy was swapped or corrupted before launch",
                dst.display(),
                self.source.display(),
            ))
            .into());
        }
        Ok(())
    }
}

/// Compute `bytes`' SHA-256 as lowercase hex — the bare `sha256sum`
/// spelling operator digest pins use.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Refuse `artifact` when the operator set `env_name` to an approved
/// SHA-256 that the bound bytes don't match. The embedded
/// version/capability markers authenticate compatibility, not
/// provenance — anyone can stamp them into a forged binary — so a
/// configured digest pin is the cryptographic anchor. An unparsable or
/// mismatched pin fails closed; an unset variable skips the check.
pub fn check_digest_pin(artifact: &BoundArtifact, env_name: &str) -> Result<(), McpWritError> {
    let Some(raw) = std::env::var_os(env_name) else {
        return Ok(());
    };
    let text = raw.to_string_lossy();
    let pin = text.trim().trim_start_matches("sha256:");
    if pin.is_empty() {
        return Ok(());
    }
    let wellformed = pin.len() == 64 && pin.bytes().all(|b| b.is_ascii_hexdigit());
    if !wellformed || !pin.eq_ignore_ascii_case(&artifact.digest) {
        return Err(ContainerError::BuildFailed(format!(
            "'{}' digest {} does not match the {env_name} pin{}",
            artifact.source.display(),
            artifact.digest,
            if wellformed {
                String::new()
            } else {
                format!(" (the pin '{pin}' is not a 64-digit hex SHA-256)")
            },
        ))
        .into());
    }
    Ok(())
}

/// A runner binary bound to the bytes its analysis validated —
/// staging and mounts consume [`BoundArtifact::bytes`], never a
/// reopened path.
#[derive(Debug)]
pub struct BoundRunner {
    /// The bound runner bytes + identity.
    pub artifact: BoundArtifact,
    /// Format/capability analysis of `artifact.bytes`.
    pub analysis: RunnerAnalysis,
}

/// Resolve the container engine for a build flow.
pub fn resolve_engine_for_build(
    engine_kind: Option<EngineKind>,
) -> Result<(String, Box<dyn ContainerEngine>), McpWritError> {
    let engine = resolve_engine(engine_kind).map_err(|e| {
        ContainerError::BuildFailed(format!("failed to resolve container engine: {e}"))
    })?;
    let engine_name = engine.name().to_string();
    Ok((engine_name, engine))
}

/// Resolve a runner binary for `layout`'s guest and check that what was
/// found can actually execute there: a Linux guest needs a static ELF,
/// a Windows guest a PE — a cross-format pick (or an arch mismatch
/// between the runner and the image) fails the build instead of
/// producing an image that dies in `execve`/`CreateProcess` at launch.
pub fn resolve_runner_checked(
    runner_binary: Option<&Path>,
    layout: &GuestLayout,
    guest_arch: &TargetArch,
) -> Result<BoundRunner, McpWritError> {
    let path = resolve_runner_binary(runner_binary, layout, guest_arch)?;
    let override_runner = runner_binary.is_some()
        || std::env::var("MCP_SECURE_RUNNER_PATH")
            .map(|value| !value.trim().is_empty())
            .unwrap_or(false);
    validate_resolved_runner(&path, layout, guest_arch, override_runner)
}

/// [`resolve_runner_checked`] preserving the difference between "no
/// auto-discovered runner exists" and "a discovered runner failed
/// validation". `run-image` refuses the launch in the former case; accepting
/// the latter as the same absence would silently skip a poisoned artifact.
pub fn resolve_runner_checked_if_present(
    runner_binary: Option<&Path>,
    layout: &GuestLayout,
    guest_arch: &TargetArch,
) -> Result<Option<BoundRunner>, McpWritError> {
    let Some(path) = resolve_runner_binary_if_present(runner_binary, layout, guest_arch)? else {
        return Ok(None);
    };
    let override_runner = runner_binary.is_some()
        || std::env::var("MCP_SECURE_RUNNER_PATH")
            .map(|value| !value.trim().is_empty())
            .unwrap_or(false);
    validate_resolved_runner(&path, layout, guest_arch, override_runner).map(Some)
}

/// Validate one already-resolved runner path. `override_runner` marks
/// operator-selected bytes (`--runner-binary` or `MCP_SECURE_RUNNER_PATH`):
/// those must carry the approved digest because their path provenance is
/// not the packaged installation's provenance.
fn validate_resolved_runner(
    path: &Path,
    layout: &GuestLayout,
    guest_arch: &TargetArch,
    override_runner: bool,
) -> Result<BoundRunner, McpWritError> {
    let pinned = digest_pin_configured("MCP_WRIT_RUNNER_SHA256");
    if override_runner && !pinned {
        return Err(ContainerError::BuildFailed(format!(
            "runner override '{}' requires an MCP_WRIT_RUNNER_SHA256 digest pin; \
             installation-path provenance cannot authenticate an operator-selected override. \
             Compute the pin with `sha256sum '{}'` (`shasum -a 256` on macOS) and export it as \
             MCP_WRIT_RUNNER_SHA256=sha256:<hex>",
            path.display(),
            path.display()
        ))
        .into());
    }
    // A digest pin authenticates the bytes wherever they live, so the
    // plain bind suffices. Without one the installation itself is the
    // authority and the provenance proof must cover the very object the
    // bytes stream from — validating whatever the path resolves to in a
    // separate later re-traversal would let a raced spelling bless bytes
    // the check never saw.
    let artifact = if pinned {
        BoundArtifact::bind(path, "runner binary")?
    } else {
        BoundArtifact::bind_trusted(path, "runner binary").map_err(|e| -> McpWritError {
            ContainerError::BuildFailed(format!(
                "{e} — or configure an MCP_WRIT_RUNNER_SHA256 digest pin to \
                 authenticate the runner independent of its installation path"
            ))
            .into()
        })?
    };
    let analysis = analyze_runner_bytes(path, &artifact.bytes)?;
    check_runner_for_guest(path, &analysis, layout, guest_arch)?;
    check_digest_pin(&artifact, "MCP_WRIT_RUNNER_SHA256")?;
    Ok(BoundRunner { artifact, analysis })
}

/// Whether the operator supplied a non-empty digest pin value. A
/// malformed non-empty value still counts as configured: the pin check
/// below must reject it rather than silently falling back to path
/// provenance.
fn digest_pin_configured(env_name: &str) -> bool {
    std::env::var_os(env_name).is_some_and(|raw| {
        !raw.to_string_lossy()
            .trim()
            .trim_start_matches("sha256:")
            .is_empty()
    })
}

/// The runner's format must match the guest it will serve. `Unknown`
/// format is refused: compatibility markers are forgeable bytes, so only
/// a parseable executable format can establish that the artifact can be
/// the guest's entrypoint at all.
fn check_runner_for_guest(
    path: &Path,
    analysis: &RunnerAnalysis,
    layout: &GuestLayout,
    guest_arch: &TargetArch,
) -> Result<(), McpWritError> {
    let runner_arch = match (&analysis.format, layout.guest_os) {
        (RunnerFormat::Elf { arch }, TargetOs::Linux) => arch,
        (RunnerFormat::Pe { arch, .. }, TargetOs::Windows) => arch,
        (RunnerFormat::Elf { .. }, other) => {
            return Err(ContainerError::BuildFailed(format!(
                "runner '{}' is an ELF but the image's guest OS is {} — \
                 that guest needs a {} runner; copy the right \
                 artifact or pass --runner-binary",
                path.display(),
                other.name(),
                other.name(),
            ))
            .into());
        }
        (RunnerFormat::Pe { .. }, other) => {
            return Err(ContainerError::BuildFailed(format!(
                "runner '{}' is a Windows PE but the image's guest OS is {} — \
                 that guest needs a {} runner; copy the right \
                 artifact or pass --runner-binary",
                path.display(),
                other.name(),
                other.name(),
            ))
            .into());
        }
        (RunnerFormat::Unknown, os) => {
            return Err(ContainerError::BuildFailed(format!(
                "runner '{}' is neither a parseable ELF nor PE — unknown \
                 executable formats are not accepted for a {} guest; use \
                 the matching release runner or pass --runner-binary",
                path.display(),
                os.name(),
            ))
            .into());
        }
    };
    // Known-vs-known arch mismatches are an exec failure waiting to
    // happen — refuse. An `Other` on either side warns but does not
    // block (e.g. an i386 PE is still loadable under amd64 WOW64).
    if !matches!(runner_arch, TargetArch::Other(_))
        && !matches!(guest_arch, TargetArch::Other(_))
        && runner_arch != guest_arch
    {
        return Err(ContainerError::BuildFailed(format!(
            "runner '{}' targets {} but the image's guest architecture is \
             {} — build or fetch a runner for the image arch",
            path.display(),
            runner_arch.name(),
            guest_arch.name(),
        ))
        .into());
    }
    if runner_arch != guest_arch {
        tracing::warn!(
            path = %path.display(),
            runner_arch = %runner_arch.name(),
            guest_arch = %guest_arch.name(),
            "runner/image architecture could not be fully matched \
             (unverified combination)"
        );
    }
    Ok(())
}

/// Read the runner binary once and analyze the bytes. Callers that
/// later stage the runner use [`resolve_runner_checked`] instead so the
/// staged copy provably carries these same bytes.
pub fn analyze_runner_binary(path: &Path) -> Result<RunnerAnalysis, McpWritError> {
    let artifact = BoundArtifact::bind(path, "runner binary")?;
    analyze_runner_bytes(path, &artifact.bytes)
}

/// Analyze runner `data` (read under `path`'s name, for diagnostics):
/// fail closed on a dynamically linked ELF, parse a PE for arch +
/// redist imports, and scan for the `MCP_WRIT_RUNNER_CAPS` capability
/// marker. A missing marker is a legacy runner, not an error.
pub fn analyze_runner_bytes(path: &Path, data: &[u8]) -> Result<RunnerAnalysis, McpWritError> {
    let caps = crate::guest_report::scan_runner_caps(data);
    let format = if data.starts_with(b"\x7fELF") {
        match goblin::elf::Elf::parse(data) {
            Ok(elf) => {
                if elf.interpreter.is_some() {
                    return Err(ContainerError::BuildFailed(format!(
                        "mcp-secure-runner '{}' must be a statically linked ELF \
                         (dynamic interpreter present)",
                        path.display()
                    ))
                    .into());
                }
                RunnerFormat::Elf {
                    arch: elf_arch(elf.header.e_machine),
                }
            }
            Err(e) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %e,
                    "runner has ELF magic but does not parse; format stays unknown"
                );
                RunnerFormat::Unknown
            }
        }
    } else if data.starts_with(b"MZ") {
        match goblin::pe::PE::parse(data) {
            Ok(pe) => {
                let machine = pe.header.coff_header.machine;
                RunnerFormat::Pe {
                    arch: crate::pe_magic::pe_arch(data).unwrap_or_else(|| {
                        TargetArch::Other(format!("pe-machine-0x{machine:04x}"))
                    }),
                    redist_dlls: crate::pe_magic::required_redist_dlls(data).unwrap_or_default(),
                }
            }
            Err(e) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %e,
                    "runner has MZ magic but is not a parseable PE; format stays unknown"
                );
                RunnerFormat::Unknown
            }
        }
    } else {
        tracing::warn!(
            path = %path.display(),
            "runner is neither ELF nor PE; format stays unknown"
        );
        RunnerFormat::Unknown
    };
    Ok(RunnerAnalysis { format, caps })
}

/// ELF machine field → [`TargetArch`]; an unlisted machine keeps its
/// number so the record names what was actually found.
fn elf_arch(machine: u16) -> TargetArch {
    match machine {
        goblin::elf::header::EM_X86_64 => TargetArch::X86_64,
        goblin::elf::header::EM_AARCH64 => TargetArch::Aarch64,
        other => TargetArch::Other(format!("elf-machine-{other}")),
    }
}

/// Decide which MSVC CRT DLLs (if any) a Windows-guest build must ship
/// app-local, and where each comes from. Each returned artifact is
/// bound to the bytes that passed validation — the generated
/// Dockerfile `COPY`s each next to the runner exe under its basename.
///
/// Resolution order per required DLL name:
/// 1. `explicit` paths given on the command line (`--crt-dll`, matched
///    by file name),
/// 2. `runners/crt/<name>` next to the current executable — the packaged
///    location a release artifact can carry,
/// 3. the host's `System32` copy (a Windows host that already runs the
///    MSVC-built runner has it).
///
/// A PE that needs a DLL none of these can supply fails the build —
/// shipping the image would produce a guest that dies in loader lock
/// (`STATUS_DLL_NOT_FOUND` on Server Core). Non-Windows guests and PEs
/// with no redist imports return empty.
///
/// Every candidate is bound once under no-follow semantics and must
/// parse as a PE of the guest's architecture — a swapped-in script,
/// foreign-arch DLL, or link-to-secret never reaches the build
/// context; an explicit `--crt-dll` that fails those checks is a hard
/// error, a bundled/System32 candidate falls through to the next
/// location.
pub fn stage_crt_dlls(
    layout: &GuestLayout,
    analysis: &RunnerAnalysis,
    guest_arch: &TargetArch,
    explicit: &[PathBuf],
) -> Result<Vec<BoundArtifact>, ContainerError> {
    if layout.guest_os != TargetOs::Windows {
        if !explicit.is_empty() {
            return Err(ContainerError::BuildFailed(format!(
                "--crt-dll only applies to windows-guest images; this image's \
                 guest OS is '{}' — remove the option",
                layout.guest_os.name()
            )));
        }
        return Ok(Vec::new());
    }
    let needed = match &analysis.format {
        RunnerFormat::Pe { redist_dlls, .. } => redist_dlls.clone(),
        // An unrecognized runner format cannot be checked — warn rather
        // than assume it is self-contained.
        _ => {
            tracing::warn!(
                "runner format unverified for the windows guest; \
                 if it imports the MSVC CRT the image needs --crt-dll"
            );
            Vec::new()
        }
    };
    if needed.is_empty() {
        return Ok(Vec::new());
    }
    let mut staged: Vec<BoundArtifact> = Vec::new();
    let mut missing: Vec<String> = Vec::new();
    for dll in &needed {
        match find_crt_dll(dll, explicit, guest_arch)? {
            Some(found) => staged.push(found),
            None => missing.push(dll.clone()),
        }
    }
    if !missing.is_empty() {
        return Err(ContainerError::BuildFailed(format!(
            "the windows runner imports {} but no copy is available — \
             provide each with --crt-dll <path>, or place them at \
             runners/crt/ next to the mcp-writ binary",
            missing.join(", "),
        )));
    }
    Ok(staged)
}

/// Bind one CRT candidate and prove it is a PE of the guest's
/// architecture — the staged copy must carry exactly these bytes.
fn bind_crt_dll(path: &Path, guest_arch: &TargetArch) -> Result<BoundArtifact, ContainerError> {
    let bound = BoundArtifact::bind(path, "CRT redistributable")
        .map_err(|e| ContainerError::BuildFailed(e.to_string()))?;
    match crate::pe_magic::pe_arch(&bound.bytes) {
        Some(arch) if arch == *guest_arch => Ok(bound),
        Some(other) => Err(ContainerError::BuildFailed(format!(
            "CRT DLL '{}' targets {} but the guest architecture is {} — \
             the guest loader would refuse it",
            path.display(),
            other.name(),
            guest_arch.name(),
        ))),
        None => Err(ContainerError::BuildFailed(format!(
            "CRT DLL '{}' is not a parseable PE — refusing to stage \
             unverified bytes into the image",
            path.display(),
        ))),
    }
}

/// The directories [`find_crt_dll`] consults, in order — every
/// eligible CRT lookup location, existing or not: the packaged
/// `runners/crt/` drop beside the CLI and, on Windows, the host
/// `System32`. A writable share covering any of them plants bytes a
/// later launch binds, so callers protecting trusted input (the
/// `--log-dir` overlap check) name the directories themselves —
/// absent candidates and DLLs only a later runner imports stay
/// covered.
pub(crate) fn crt_lookup_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() // nosemgrep: rust.lang.security.current-exe.current-exe
        && let Some(dir) = exe.parent()
    {
        dirs.push(dir.join("runners").join("crt"));
    }
    if cfg!(windows) {
        dirs.push(PathBuf::from(r"C:\Windows\System32"));
    }
    dirs
}

/// Locate one redistributable DLL by name: `explicit` first, then the
/// packaged `runners/crt/` drop, then the host's `System32`. Explicit
/// candidates that fail binding or PE validation are hard errors;
/// discovered candidates fall through to the next location.
fn find_crt_dll(
    name: &str,
    explicit: &[PathBuf],
    guest_arch: &TargetArch,
) -> Result<Option<BoundArtifact>, ContainerError> {
    for p in explicit {
        if p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case(name))
            && p.is_file()
        {
            return bind_crt_dll(p, guest_arch).map(Some);
        }
    }
    for p in crt_lookup_dirs().iter().map(|d| d.join(name)) {
        if p.is_file()
            && let Ok(bound) = bind_crt_dll(&p, guest_arch)
        {
            return Ok(Some(bound));
        }
    }
    Ok(None)
}

/// Validate that a policy file exists on disk.
pub fn validate_policy_path(
    policy: Option<&Path>,
    default_name: &str,
) -> Result<PathBuf, ContainerError> {
    let policy_path = match policy {
        Some(p) => p.to_path_buf(),
        None => PathBuf::from(default_name),
    };
    if !policy_path.exists() {
        return Err(ContainerError::BuildFailed(format!(
            "policy file not found: {}\n\
             Specify a policy file with --policy <path> or create {} in the current directory",
            policy_path.display(),
            default_name,
        )));
    }
    Ok(policy_path)
}

/// A temporary build context directory that cleans up on drop.
pub struct BuildContext {
    dir: PathBuf,
}

impl BuildContext {
    /// Create a new temporary build context directory.
    pub fn new(label: &str) -> Result<Self, ContainerError> {
        let dir = crate::fspriv::create_private_tempdir(label).map_err(|e| {
            ContainerError::BuildFailed(format!("failed to create build context dir: {e}"))
        })?;
        Ok(Self { dir })
    }

    /// The path to the build context directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Copy the runner binary into the build context under the name the
    /// guest layout's Dockerfile COPY instruction sources it as
    /// (`mcp-secure-runner` on Linux, `mcp-secure-runner.exe` on
    /// Windows — the generated Dockerfile and this name must agree).
    /// The staged bytes are the ones `resolve_runner_checked`
    /// validated, and the staged digest is re-verified before return.
    pub fn copy_runner(
        &self,
        runner: &BoundRunner,
        context_name: &str,
    ) -> Result<(), ContainerError> {
        runner
            .artifact
            .stage_to(&self.dir.join(context_name), true)
            .map_err(|e| ContainerError::BuildFailed(e.to_string()))
    }

    /// Stage a bound artifact's validated bytes into the build context
    /// under `name` — used for the app-local CRT DLLs.
    pub fn stage_artifact(
        &self,
        artifact: &BoundArtifact,
        name: &str,
    ) -> Result<(), ContainerError> {
        artifact
            .stage_to(&self.dir.join(name), false)
            .map_err(|e| ContainerError::BuildFailed(e.to_string()))
    }

    /// Export a self-contained effective policy into the build context as `policy.kdl`.
    ///
    /// `target` is the guest execution target the embedded policy is
    /// validated against (e.g. [`crate::execution::ExecutionTarget::linux_container`]);
    /// host-side file checks still apply to `policy_path` itself.
    pub fn copy_policy(
        &self,
        policy_path: &Path,
        target: &crate::execution::ExecutionTarget,
    ) -> Result<(), ContainerError> {
        self.copy_policy_for_server(policy_path, None, target, None)
    }

    /// Bind the policy to `server` before inlining it into the image, whose
    /// runner has `runner_caps`.
    pub fn copy_policy_for_server(
        &self,
        policy_path: &Path,
        server: Option<&str>,
        target: &crate::execution::ExecutionTarget,
        runner_caps: Option<&crate::guest_report::RunnerCaps>,
    ) -> Result<(), ContainerError> {
        use crate::container::policy_export::{inline_policy_to_kdl, load_and_bind_policy};
        let failed = ContainerError::BuildFailed;
        let bound =
            load_and_bind_policy(policy_path, server, target).map_err(|e| failed(e.to_string()))?;
        let workers = crate::policy::isolation::launch::workers(&bound, target)
            .map_err(|e| failed(e.to_string()))?;
        let limits = crate::policy::isolation::launch::needs_supervisor(&bound, target);
        let refusal = crate::guest_report::workers_refusal(runner_caps, workers.len())
            .or_else(|| crate::guest_report::destinations_refusal(runner_caps, limits));
        if let Some(reason) = refusal {
            return Err(failed(reason));
        }
        let base_dir = policy_path.parent().unwrap_or_else(|| Path::new("."));
        let self_contained_kdl =
            inline_policy_to_kdl(&bound, base_dir, target).map_err(|e| failed(e.to_string()))?;
        let dst = self.dir.join("policy.kdl");
        std::fs::write(&dst, self_contained_kdl).map_err(|e| {
            ContainerError::BuildFailed(format!(
                "failed to write self-contained policy file to build context: {e}"
            ))
        })?;
        Ok(())
    }

    /// Copy an arbitrary file or directory into the build context.
    /// Symlinks are safely skipped to avoid leaking out-of-tree files.
    pub fn copy_file(&self, src: &Path, name: &str) -> Result<CopyOutcome, ContainerError> {
        let meta = std::fs::symlink_metadata(src).map_err(|e| {
            ContainerError::BuildFailed(format!(
                "failed to read metadata for '{}': {e}",
                src.display()
            ))
        })?;

        if meta.file_type().is_symlink() {
            tracing::warn!(
                "Skipping symlink '{}' to prevent path traversal into build context",
                src.display()
            );
            return Ok(CopyOutcome::SkippedSymlink);
        }

        let dst = self.dir.join(name);
        if meta.is_dir() {
            copy_dir_recursive(src, &dst)?;
        } else {
            std::fs::copy(src, &dst).map_err(|e| {
                ContainerError::BuildFailed(format!(
                    "failed to copy '{}' to build context: {e}",
                    src.display()
                ))
            })?;
        }
        Ok(CopyOutcome::Copied)
    }

    /// Write the Dockerfile content into the build context.
    pub fn write_dockerfile(&self, content: &str) -> Result<PathBuf, ContainerError> {
        let path = self.dir.join("Dockerfile");
        std::fs::write(&path, content)
            .map_err(|e| ContainerError::BuildFailed(format!("failed to write Dockerfile: {e}")))?;
        Ok(path)
    }

    /// Clean up the build context directory eagerly.
    ///
    /// This is optional — `Drop` will clean up automatically — but allows
    /// callers to reclaim disk space before continuing.
    pub fn cleanup(self) {
        // Drop impl handles the actual removal.
        drop(self);
    }
}

impl Drop for BuildContext {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Recursively copy a directory tree.
///
/// Staging cannot be raced out of the source tree: each copied file is
/// opened without following a final-component link and proven to resolve
/// inside the canonicalized `src` before its bytes stream from that same
/// open handle, and a hard-linked file copies only when the tree accounts
/// for every name its object carries (`fspriv::safe_copy_dir`). Links
/// and other non-regular entries are skipped — never followed — which
/// also prevents:
/// - Infinite loops from circular symlinks
/// - Path traversal attacks via symlinks pointing outside the source tree
/// - Errors from broken (dangling) symlinks
///
/// Staging budgets for recursive source copies — 50k entries, 4 GiB
/// aggregate (charged on bytes actually streamed), 512 MiB per file.
const MAX_STAGE_ENTRIES: u64 = 50_000;
const MAX_STAGE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_STAGE_FILE_BYTES: u64 = 512 * 1024 * 1024;

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), ContainerError> {
    let root = crate::fspriv::canonical_root(src).map_err(|e| {
        ContainerError::BuildFailed(format!(
            "failed to canonicalize source directory '{}': {e}",
            src.display()
        ))
    })?;
    // Mandatory staging budgets: bounded entries, aggregate bytes
    // charged on actual copied length, and a per-file ceiling.
    let mut budget =
        crate::fspriv::CopyBudget::new(MAX_STAGE_ENTRIES, MAX_STAGE_BYTES, MAX_STAGE_FILE_BYTES);
    crate::fspriv::safe_copy_dir(
        src,
        dst,
        &root,
        0,
        &|name| crate::fspriv::should_skip_build_entry(name),
        &mut budget,
    )
    .map_err(|e| ContainerError::BuildFailed(format!("failed to stage '{}': {e}", src.display())))
}

/// Returns the appropriate build subcommand for the given container engine.
/// - "buildah" -> "bud"
/// - "docker" / "podman" / others -> "build"
pub fn get_build_subcommand(engine_name: &str) -> &'static str {
    if engine_name == "buildah" {
        "bud"
    } else {
        "build"
    }
}

/// The name a generated `FROM` gives the inspected base image.
pub struct BuildBase {
    pub from: String,
    /// The image that `from` has to be a temporary tag of during the build.
    tagged: Option<String>,
}

impl BuildBase {
    /// `bound` is the immutable reference of the inspected image. Docker's
    /// BuildKit looks an image up in a registry when `FROM` names its id, or a
    /// digest, even if only the local store has it. It does find a local tag,
    /// so such an image gets a random one that nothing else moves.
    ///
    /// A digest that differs from the image id came from a registry. With the
    /// containerd image store the two are equal, also for a local image.
    pub fn new(engine_name: &str, bound: String, image_id: Option<&str>) -> Self {
        let digest = bound.split_once('@').map(|(_, digest)| digest);
        match image_id {
            Some(id) if engine_name == "docker" && digest.is_none_or(|d| d == id) => Self {
                from: format!("mcp-writ-base-{}:tmp", uuid::Uuid::now_v7().simple()),
                tagged: Some(id.to_string()),
            },
            _ => Self::bound(bound),
        }
    }

    pub fn bound(reference: String) -> Self {
        Self {
            from: reference,
            tagged: None,
        }
    }

    async fn add_tag(&self, engine: &dyn ContainerEngine) -> Result<(), ContainerError> {
        let Some(image) = &self.tagged else {
            return Ok(());
        };
        let inspected = engine.inspect(image).await.map_err(|e| {
            ContainerError::BuildFailed(format!("cannot inspect the base image '{image}': {e}"))
        })?;
        if !image_has_name(&inspected) {
            return Err(ContainerError::BuildFailed(format!(
                "the base image has no name, and removing the build's temporary one would \
                 delete it — name it first: docker image tag {image} <name>:<tag>"
            )));
        }
        engine.tag(image, &self.from).await.map_err(|e| {
            ContainerError::BuildFailed(format!("cannot tag the base image for the build: {e}"))
        })
    }

    async fn remove_tag(&self, engine: &dyn ContainerEngine) -> Result<(), ContainerError> {
        if self.tagged.is_none() {
            return Ok(());
        }
        engine.remove_image(&self.from).await.map_err(|e| {
            ContainerError::BuildFailed(format!(
                "removing the base image's temporary tag '{}' failed: {e}",
                self.from
            ))
        })
    }
}

/// Build a container image using the resolved engine, with optional `--no-cache`.
///
/// The build goes through [`ContainerEngine::build`] — each engine owns
/// its subcommand dialect (`build`/`bud`) and spawned program (a
/// resolved full path when the CLI is not on PATH — wslc.exe lives in
/// the WSL install dir). The build lands on a fresh temporary tag no
/// earlier image can already carry: an engine whose CLI can print a
/// build error and still exit 0 (wslc) must never let a pre-existing
/// image under `tag` count as this build's output. The image under the
/// unique tag is the success fact — verified by `image inspect` — and
/// only then is it associated with the requested tag.
pub async fn build_image(
    engine: &dyn ContainerEngine,
    base: &BuildBase,
    dockerfile_path: &Path,
    tag: &str,
    context_dir: &Path,
    no_cache: bool,
) -> Result<(), ContainerError> {
    let engine_name = engine.name();
    let build_tag = format!(
        "mcp-writ-build-{}:tmp",
        &uuid::Uuid::now_v7().simple().to_string()[..12]
    );
    base.add_tag(engine).await?;
    let built = engine
        .build(
            &dockerfile_path.display().to_string(),
            &build_tag,
            &context_dir.display().to_string(),
            no_cache,
        )
        .await
        .map_err(|e| match e {
            crate::container::engine::EngineError::Io(io) => ContainerError::BuildFailed(format!(
                "failed to run '{engine_name} {}': {io}",
                get_build_subcommand(engine_name)
            )),
            other => ContainerError::BuildFailed(format!(
                "{other}\n\nTip: try '{engine_name} image prune' to free up disk space"
            )),
        });
    // Before `tag` is set: it may be the base image's only other name, and the
    // image would be deleted with its last one.
    let untagged = base.remove_tag(engine).await;
    built?;

    // The image under the unique tag is the success fact — an exit-0
    // fake failure cannot fake a tag that never existed before. Every
    // failure path from here still drops the temporary name.
    let post_build = async {
        let built_json = engine.inspect(&build_tag).await.map_err(|e| {
            ContainerError::BuildFailed(format!(
                "{engine_name} build exited 0 but image '{build_tag}' did not \
                 materialize — treated as a failed build ({e})\n\nTip: try \
                 '{engine_name} image prune' to free up disk space"
            ))
        })?;
        // wslc's inspect answers an absent tag with `[]` at exit 0 — the
        // record must carry the produced image's `Id`, and that same `Id`
        // must appear under `tag` after tagging or a stale image answered.
        let built_id = if engine_name == "wslc" {
            Some(inspect_image_id(&built_json).ok_or_else(|| {
                ContainerError::BuildFailed(format!(
                    "wslc build exited 0 but image '{build_tag}' did not materialize \
                     — treated as a failed build\n\nTip: try '{engine_name} \
                     image prune' to free up disk space"
                ))
            })?)
        } else {
            None
        };

        engine.tag(&build_tag, tag).await.map_err(|e| {
            ContainerError::BuildFailed(format!(
                "{engine_name} image tag '{build_tag}' → '{tag}' failed: {e}"
            ))
        })?;

        if let Some(built_id) = built_id {
            let tagged_json = engine.inspect(tag).await.map_err(|e| {
                ContainerError::BuildFailed(format!(
                    "wslc image '{tag}' did not resolve after tagging: {e}"
                ))
            })?;
            if inspect_image_id(&tagged_json).as_deref() != Some(built_id.as_str()) {
                return Err(ContainerError::BuildFailed(format!(
                    "the image tagged '{tag}' is not this build's output (expected \
                     id {built_id}) — a stale image may answer for that tag"
                )));
            }
        }
        Ok(())
    }
    .await;

    // Drop the temporary name on every exit path — an untag, since
    // `tag` keeps the image under the requested name. Best-effort: a
    // removal failure reports only when nothing else failed, never
    // masking the original tagging or identity-mismatch error.
    let removed = engine.remove_image(&build_tag).await.map_err(|e| {
        ContainerError::BuildFailed(format!(
            "image built and tagged '{tag}', but removing temporary tag \
             '{build_tag}' failed: {e}"
        ))
    });
    post_build.and(removed).and(untagged)
}

/// The `[0].Id`/`Id` member of an `image inspect` answer — `None` when
/// the answer carries no record (wslc replies `[]` for an absent tag
/// at exit 0) or no `Id` member. Used to prove a build's image exists
/// and that a tag association landed on the same image.
fn inspect_image_id(json_str: &str) -> Option<String> {
    let json = nojson::RawJson::parse(json_str).ok()?;
    let root = json.value();
    // Docker/podman/wslc answer `[{...}]`; buildah a bare `{...}`.
    let record = match root.to_array() {
        Ok(mut arr) => arr.next()?,
        Err(_) => root,
    };
    record
        .to_member("Id")
        .ok()
        .and_then(|m| m.optional())
        .and_then(|v| v.to_unquoted_string_str().ok())
        .map(|s| s.into_owned())
}

/// Whether an `image inspect` answer lists a tag or a repository digest.
fn image_has_name(json_str: &str) -> bool {
    let Ok(json) = nojson::RawJson::parse(json_str) else {
        return false;
    };
    let Some(record) = json.value().to_array().ok().and_then(|mut a| a.next()) else {
        return false;
    };
    ["RepoTags", "RepoDigests"].iter().any(|member| {
        let names = record.to_member(member).ok().and_then(|m| m.optional());
        names
            .and_then(|names| names.to_array().ok())
            .into_iter()
            .flatten()
            .filter_map(|name| name.to_unquoted_string_str().ok())
            .any(|name| !name.starts_with("<none>"))
    })
}

/// Whether an `inspect` CLI error text specifically means "the
/// inspected reference does not exist" — the only failure that proves
/// a removal. The markers name the inspected *object kind* as absent;
/// anything broader would swallow unrelated failures — a missing
/// executable ("no such file or directory"), a daemon socket error
/// ("cannot find the file"), or a DNS failure ("host not known") —
/// and misreport them as confirmed deletion. Unknown errors stay
/// "not absent". Matched case-insensitively across the engines this
/// crate drives:
/// - docker: `Error: No such object: <id>`, `No such image`, `No such container`
/// - podman: `no such container`, `no such image`, `image not known`
/// - buildah: `error locating item`, `image not known`
/// - wslc: `WSLC_E_CONTAINER_NOT_FOUND` / `WSLC_E_IMAGE_NOT_FOUND`
pub(crate) fn inspect_error_is_absent(text: &str) -> bool {
    let text = text.to_lowercase();
    [
        "no such object",
        "no such container",
        "no such image",
        "image not known",
        "error locating item",
        "container_not_found",
        "container not found",
        "image_not_found",
    ]
    .iter()
    .any(|marker| text.contains(marker))
}

/// The wslc session VM runs Linux guests on the host's architecture —
/// a non-Linux guest contract has no wslc build path, so the build
/// flows refuse it at entry rather than producing an image that can
/// never launch under the same engine (a Windows guest's contract is
/// the docker/hyperv path, not wslc).
pub fn refuse_wslc_non_linux_guest(
    engine_name: &str,
    layout: &GuestLayout,
) -> Result<(), ContainerError> {
    if engine_name == "wslc" && layout.guest_os != TargetOs::Linux {
        return Err(ContainerError::BuildFailed(format!(
            "the wslc engine launches Linux guests only — a {} image has no \
             wslc guest contract (a Windows guest's validated path is docker \
             in Windows-containers mode, not wslc)",
            layout.guest_os.name()
        )));
    }
    Ok(())
}

/// Write a Dockerfile to disk (for --output-dockerfile mode). The
/// atomic writer replaces a planted link at the destination rather
/// than following it — operator-selected output paths get the same
/// hardening as policy/report publication.
pub fn write_dockerfile_to_path(output_path: &Path, content: &str) -> Result<(), ContainerError> {
    crate::fspriv::write_file_atomic(output_path, content.as_bytes()).map_err(|e| {
        ContainerError::DockerfileGeneration(format!(
            "failed to write Dockerfile to '{}': {e}",
            output_path.display()
        ))
    })
}

#[cfg(test)]
mod tests;

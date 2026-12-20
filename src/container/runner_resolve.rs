use std::path::{Path, PathBuf};

use crate::container::guest_layout::{self, GuestLayout};
use crate::error::{ContainerError, McpWritError};
use crate::execution::TargetArch;

/// Architecture spellings the runner lookup accepts, in search order —
/// the OCI-style tag is the released name, the Rust spelling the alias.
fn arch_aliases(arch: &TargetArch) -> Vec<String> {
    match arch {
        TargetArch::X86_64 => vec!["amd64".to_string(), "x86_64".to_string()],
        TargetArch::Aarch64 => vec!["arm64".to_string(), "aarch64".to_string()],
        TargetArch::Other(name) => vec![name.clone()],
    }
}

/// Candidate runner filenames for a guest layout/arch pair — the
/// released dist name first, then alias spellings. Empty when the pair
/// is one we do not name a runner for at all.
fn runner_candidate_names(layout: &GuestLayout, arch: &TargetArch) -> Vec<String> {
    arch_aliases(arch)
        .iter()
        .map(|a| format!("{}-{a}{}", layout.runner_stem, layout.exe_suffix))
        .collect()
}

/// Check if a file has executable permission (Unix only).
#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(meta) => meta.permissions().mode() & 0o111 != 0,
        Err(_) => false,
    }
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.exists()
}

/// Presence probe of one runner candidate: `Absent` is the only
/// outcome a selection leg may fall through — anything present must
/// then prove usable.
enum CandidateStatus {
    /// No entry exists at the path at all.
    Absent,
    /// A resolvable, executable, readable entry exists.
    Usable,
}

/// Probe one runner candidate path shared by every selection leg of
/// the resolver: only genuine absence reports [`CandidateStatus::Absent`].
/// A present-but-broken artifact — a dangling symlink (present yet
/// unresolvable), an unexecutable or unreadable file, or an entry whose
/// inspection itself fails — is an error rather than a skip: silently
/// passing over it would demote the launch to a fallback runner the
/// operator never selected. `context` names the selection source in
/// diagnostics.
fn probe_runner_candidate(path: &Path, context: &str) -> Result<CandidateStatus, McpWritError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(CandidateStatus::Absent),
        Err(e) => {
            return Err(ContainerError::RunnerResolve(format!(
                "{context} cannot be inspected: {}: {e}",
                path.display(),
            ))
            .into());
        }
    };
    // `exists` follows the link: a symlink whose target cannot be
    // resolved is present but unusable, never absent.
    if meta.file_type().is_symlink() && !path.exists() {
        return Err(ContainerError::RunnerResolve(format!(
            "{context} is a dangling symlink: {}",
            path.display(),
        ))
        .into());
    }
    if !is_executable(path) {
        return Err(ContainerError::RunnerResolve(format!(
            "{context} is not executable: {}. Run: chmod +x {}",
            path.display(),
            path.display(),
        ))
        .into());
    }
    // Validation reads the bytes; surface an unreadable candidate at
    // resolution rather than as a later read failure.
    if let Err(e) = std::fs::File::open(path) {
        return Err(ContainerError::RunnerResolve(format!(
            "{context} is not readable: {}: {e}",
            path.display(),
        ))
        .into());
    }
    Ok(CandidateStatus::Usable)
}

/// The explicit-path leg of [`resolve_runner_binary`]: exists +
/// executable checks. Unlike the full resolver this needs no guest
/// layout or arch, so callers can run it before the engine inspect —
/// a bad `--runner-binary` fails fast instead of surfacing as (or
/// hiding behind) a container-engine error.
pub fn check_explicit_runner_binary(path: &Path) -> Result<PathBuf, McpWritError> {
    match probe_runner_candidate(path, "specified runner binary")? {
        CandidateStatus::Absent => Err(ContainerError::RunnerResolve(format!(
            "specified runner binary not found: {}",
            path.display(),
        ))
        .into()),
        CandidateStatus::Usable => Ok(path.to_path_buf()),
    }
}

/// Resolve the path to the mcp-secure-runner binary for a guest.
///
/// The runner executes *inside* the guest, so the lookup key is the
/// image's declared guest OS/arch — not the CLI host's: a Windows image
/// needs `mcp-secure-runner-windows-<arch>.exe` regardless of what OS
/// the build itself runs on.
///
/// Priority:
/// 1. If `explicit_path` is `Some`, use that path (with existence + executable checks).
/// 2. If `MCP_SECURE_RUNNER_PATH` environment variable is set, use that path.
/// 3. Otherwise, look for `runners/mcp-secure-runner-<os>-<arch>[.exe]` next to the
///    current mcp-writ binary (accepting both amd64/x86_64 spellings).
/// 4. If not found, return an error with download instructions.
pub fn resolve_runner_binary(
    explicit_path: Option<&Path>,
    layout: &GuestLayout,
    arch: &TargetArch,
) -> Result<PathBuf, McpWritError> {
    if let Some(path) = resolve_runner_binary_if_present(explicit_path, layout, arch)? {
        return Ok(path);
    }

    let current_exe = std::env::current_exe() // nosemgrep: rust.lang.security.current-exe.current-exe
        .map_err(|e| {
            ContainerError::RunnerResolve(format!(
                "failed to determine current executable path: {e}"
            ))
        })?;
    let exe_dir = current_exe.parent().ok_or_else(|| {
        ContainerError::RunnerResolve("current executable has no parent directory".to_string())
    })?;
    let default_runner_path = expected_runner_path(exe_dir, layout, arch)?;
    // Not found - provide helpful error message
    Err(ContainerError::RunnerResolve(format!(
        "mcp-secure-runner binary for a {} guest ({}) not found.\n\
         Searched: {}\n\
         \n\
         To obtain it:\n\
         1. Download from GitHub Releases: https://github.com/strumbyte/mcp-writ/releases\n\
         2. Place the binary at: {}\n\
         3. Or specify explicitly: mcp-writ wrap-image --runner-binary /path/to/runner <image>\n\
         4. Or set MCP_SECURE_RUNNER_PATH environment variable",
        layout.guest_os.name(),
        arch.name(),
        default_runner_path.display(),
        default_runner_path.display(),
    ))
    .into())
}

/// [`resolve_runner_binary`] with the auto-discovery absence case kept
/// distinct: `Ok(None)` means no candidate file exists, while a candidate
/// that exists but cannot be trusted or executed remains an error. That
/// distinction matters to `run-image`: absence is a fail-closed missing-runner
/// refusal, but a present invalid runner must never be silently skipped.
pub fn resolve_runner_binary_if_present(
    explicit_path: Option<&Path>,
    layout: &GuestLayout,
    arch: &TargetArch,
) -> Result<Option<PathBuf>, McpWritError> {
    if let Some(path) = explicit_path {
        return check_explicit_runner_binary(path).map(Some);
    }

    // Check MCP_SECURE_RUNNER_PATH environment variable
    if let Ok(env_val) = std::env::var("MCP_SECURE_RUNNER_PATH") {
        let env_path = Path::new(env_val.trim());
        if !env_path.as_os_str().is_empty() {
            match probe_runner_candidate(
                env_path,
                "runner binary specified by MCP_SECURE_RUNNER_PATH",
            )? {
                CandidateStatus::Absent => {
                    return Err(ContainerError::RunnerResolve(format!(
                        "runner binary specified by MCP_SECURE_RUNNER_PATH not found: {}",
                        env_path.display(),
                    ))
                    .into());
                }
                CandidateStatus::Usable => return Ok(Some(env_path.to_path_buf())),
            }
        }
    }

    let candidate_names = runner_candidate_names(layout, arch);
    if candidate_names.is_empty() {
        return Err(ContainerError::RunnerResolve(format!(
            "no runner is shipped for a {} guest on architecture '{}' — \
             provide a suitable binary with --runner-binary",
            layout.guest_os.name(),
            arch.name(),
        ))
        .into());
    }

    // Auto-detect: look next to the current binary only.
    let current_exe = std::env::current_exe() // nosemgrep: rust.lang.security.current-exe.current-exe
        .map_err(|e| {
            ContainerError::RunnerResolve(format!(
                "failed to determine current executable path: {e}"
            ))
        })?;

    let exe_dir = current_exe.parent().ok_or_else(|| {
        ContainerError::RunnerResolve("current executable has no parent directory".to_string())
    })?;

    let candidate_dirs = [exe_dir.join("runners")];

    scan_runner_candidates(&candidate_dirs, &candidate_names)
}

/// The auto-discovery scan of [`resolve_runner_binary_if_present`]:
/// only a genuinely absent candidate may fall through to the next spelling
/// (`Ok(None)` when none exists). A directory entry that exists but cannot
/// serve — a dangling symlink, an unexecutable or unreadable file, or
/// one whose inspection itself fails — is a present-but-broken artifact
/// and must error rather than be silently skipped: skipping it would
/// let a planted broken entry mask the failure mode the launch is
/// supposed to see, or quietly demote the launch to a runner the
/// operator never selected.
fn scan_runner_candidates(
    candidate_dirs: &[PathBuf],
    candidate_names: &[String],
) -> Result<Option<PathBuf>, McpWritError> {
    for dir in candidate_dirs {
        for name in candidate_names {
            let p = dir.join(name);
            match probe_runner_candidate(&p, "runner binary candidate")? {
                // Genuine absence is the only outcome that falls through
                // to the next candidate — and to `Ok(None)` when none exists.
                CandidateStatus::Absent => continue,
                CandidateStatus::Usable => return Ok(Some(p)),
            }
        }
    }
    Ok(None)
}

/// Build the expected runner binary path for a given exe directory (for testing/display).
///
/// Returns the released dist name (`{stem}-{arch-tag}{ext}`); an
/// unshipped guest/arch pair is an error rather than a fabricated path.
pub fn expected_runner_path(
    exe_dir: &Path,
    layout: &GuestLayout,
    arch: &TargetArch,
) -> Result<PathBuf, ContainerError> {
    let name = guest_layout::runner_dist_name(layout, arch).ok_or_else(|| {
        ContainerError::RunnerResolve(format!(
            "no runner is shipped for a {} guest on architecture '{}'",
            layout.guest_os.name(),
            arch.name(),
        ))
    })?;
    Ok(exe_dir.join("runners").join(name))
}

/// Host paths whose substitution would turn a later launch's own
/// enforcement against it. `files` are protected individually; the
/// runner directory is additionally protected as a reserved tree so an
/// exact leaf grant cannot wait for a future runner name to appear.
#[derive(Debug)]
pub struct EnforcementArtifactPaths {
    /// The running `mcp-writ` executable.
    pub current_executable: PathBuf,
    /// Sibling `runners/` auto-discovery tree.
    pub runner_directory: PathBuf,
    /// Individual enforcement executables and runner names to protect.
    pub files: Vec<PathBuf>,
}

/// Resolve the enforcement artifacts every native write grant must not
/// reach: this executable, the sibling runner tree and every runner name
/// resolution may later accept, the Windows Sandbox helper artifacts
/// beside the CLI, and a runner explicitly configured in this process
/// environment. A future ad-hoc `--runner-binary` cannot be known here;
/// such overrides still carry the launch-time provenance and digest
/// checks of the resolver itself.
pub fn enforcement_artifact_paths() -> Result<EnforcementArtifactPaths, ContainerError> {
    let current_exe = std::env::current_exe() // nosemgrep: rust.lang.security.current-exe.current-exe
        .map_err(|e| {
            ContainerError::RunnerResolve(format!(
                "failed to determine current executable path: {e}"
            ))
        })?;
    // Normalize exactly the way the runner resolver treats the same
    // variable: a non-UTF-8 value is unreadable there and counts as
    // unset, surrounding whitespace is trimmed, and an empty remainder
    // falls back to auto-discovery. Admission must protect the path
    // resolution actually selects — a whitespace-padded spelling that
    // protected the literal value would leave the trimmed target open.
    let configured = std::env::var("MCP_SECURE_RUNNER_PATH")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    Ok(enforcement_artifact_paths_for(
        &current_exe,
        configured.as_deref(),
    ))
}

/// [`enforcement_artifact_paths`] with its host inputs explicit — kept
/// separate so tests can exercise the path set without depending on the
/// test binary's own installation location.
pub fn enforcement_artifact_paths_for(
    current_executable: &Path,
    configured_runner: Option<&Path>,
) -> EnforcementArtifactPaths {
    let exe_dir = current_executable.parent().unwrap_or_else(|| Path::new(""));
    let runner_directory = exe_dir.join("runners");
    // Expected runner names come first: when one broad installation
    // grant covers both the CLI and the future runner, the refusal should
    // name the runner path the operator must reserve rather than stop at
    // the launcher executable.
    let mut files = Vec::new();
    for layout in [&guest_layout::LINUX, &guest_layout::WINDOWS] {
        for arch in [TargetArch::X86_64, TargetArch::Aarch64] {
            for name in runner_candidate_names(layout, &arch) {
                files.push(runner_directory.join(name));
            }
        }
    }
    files.push(exe_dir.join("mcp-secure-runner.exe"));
    files.push(exe_dir.join("mcp-writ-wsb-relay.exe"));
    if let Some(path) = configured_runner {
        files.push(path.to_path_buf());
    }
    files.push(current_executable.to_path_buf());
    files.dedup();
    EnforcementArtifactPaths {
        current_executable: current_executable.to_path_buf(),
        runner_directory,
        files,
    }
}

/// First write-grant conflict with the host enforcement artifacts, if
/// any. This is the launch-admission counterpart of the runner resolver:
/// validation there is meaningless when the current workload can replace
/// the bytes a later launch will validate.
pub fn enforcement_artifact_write_conflict(
    write_grants: &[String],
) -> Result<Option<String>, ContainerError> {
    let paths = enforcement_artifact_paths()?;
    Ok(enforcement_artifact_write_conflict_for(
        write_grants,
        &paths,
    ))
}

fn enforcement_artifact_write_conflict_for(
    write_grants: &[String],
    paths: &EnforcementArtifactPaths,
) -> Option<String> {
    for path in &paths.files {
        if let Some(conflict) = crate::audit_log::enforcement_artifact_write_conflict(
            write_grants.iter().cloned(),
            path,
        ) {
            return Some(format!(
                "write grant reaches enforcement artifact '{}': {conflict}",
                path.display()
            ));
        }
    }
    if let Some(conflict) = crate::audit_log::runner_tree_write_conflict(
        write_grants.iter().cloned(),
        &paths.runner_directory,
    ) {
        return Some(format!(
            "write grant overlaps runner auto-discovery directory '{}': {conflict}",
            paths.runner_directory.display()
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::guest_layout::{LINUX, WINDOWS};
    use std::fs;

    /// Create a unique temporary directory under std::env::temp_dir().
    /// Returns the path. Caller is responsible for cleanup.
    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mcp_writ_test_{label}_{}",
            crate::fspriv::unique_suffix()
        )); // nosemgrep: rust.lang.security.temp-dir.temp-dir
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn host_arch() -> TargetArch {
        TargetArch::host()
    }

    // -- runner_candidate_names ------------------------------------------------

    #[test]
    fn candidate_names_linux() {
        let names = runner_candidate_names(&LINUX, &TargetArch::X86_64);
        assert_eq!(
            names,
            vec![
                "mcp-secure-runner-linux-amd64".to_string(),
                "mcp-secure-runner-linux-x86_64".to_string()
            ]
        );
        let arm = runner_candidate_names(&LINUX, &TargetArch::Aarch64);
        assert_eq!(
            arm,
            vec![
                "mcp-secure-runner-linux-arm64".to_string(),
                "mcp-secure-runner-linux-aarch64".to_string()
            ]
        );
    }

    #[test]
    fn candidate_names_windows_carry_exe() {
        let names = runner_candidate_names(&WINDOWS, &TargetArch::X86_64);
        assert_eq!(
            names,
            vec![
                "mcp-secure-runner-windows-amd64.exe".to_string(),
                "mcp-secure-runner-windows-x86_64.exe".to_string()
            ]
        );
    }

    #[test]
    fn candidate_names_other_arch_passthrough() {
        let names = runner_candidate_names(&LINUX, &TargetArch::Other("riscv64".to_string()));
        assert_eq!(names, vec!["mcp-secure-runner-linux-riscv64".to_string()]);
    }

    // -- explicit path: exists and executable ---------------------------------

    #[test]
    fn test_explicit_path_exists_executable() {
        let dir = make_temp_dir("explicit_ok");
        let runner = dir.join("my-runner");
        fs::write(&runner, "#!/bin/sh\n").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let result = resolve_runner_binary(Some(&runner), &LINUX, &host_arch());
        assert!(result.is_ok(), "expected Ok, got: {result:?}");
        assert_eq!(result.unwrap(), runner);

        let _ = fs::remove_dir_all(&dir);
    }

    // -- explicit path: not found ---------------------------------------------

    #[test]
    fn test_explicit_path_not_found() {
        let path = Path::new("/nonexistent/path/to/runner");
        let result = resolve_runner_binary(Some(path), &LINUX, &host_arch());
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("not found"),
            "error should mention 'not found': {err}"
        );
        assert!(
            err.contains("/nonexistent/path/to/runner"),
            "error should contain the path: {err}"
        );
    }

    // -- explicit path: not executable (Unix) ---------------------------------

    #[cfg(unix)]
    #[test]
    fn test_explicit_path_not_executable() {
        let dir = make_temp_dir("explicit_noexec");
        let runner = dir.join("my-runner");
        fs::write(&runner, "#!/bin/sh\n").unwrap();

        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&runner, fs::Permissions::from_mode(0o644)).unwrap();

        let result = resolve_runner_binary(Some(&runner), &LINUX, &host_arch());
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("not executable"),
            "error should mention 'not executable': {err}"
        );
        assert!(
            err.contains("chmod +x"),
            "error should suggest chmod +x: {err}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    // -- explicit path: dangling symlink is an error, never absence -----------

    fn symlink_file(target: &Path, link: &Path) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link)
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(target, link)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (target, link);
            Err(std::io::Error::other("symlinks unsupported on this OS"))
        }
    }

    /// A dangling symlink selected as the runner is a present-but-broken
    /// artifact: the public resolver must surface `Err`, never treat it
    /// as absent and fall through to a fallback the operator did not choose.
    #[test]
    fn test_explicit_dangling_symlink_errors() {
        let dir = make_temp_dir("explicit_dangling");
        let link = dir.join("dangling-runner");
        if !crate::testutil::symlink_fixture_available(symlink_file(
            &dir.join("missing-target"),
            &link,
        )) {
            let _ = fs::remove_dir_all(&dir);
            return;
        }

        let result = resolve_runner_binary(Some(&link), &LINUX, &host_arch());
        assert!(result.is_err(), "a dangling symlink must error: {result:?}");
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("dangling symlink"),
            "the error must name the dangling symlink: {err}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    /// An unreadable regular file errors at the resolver surface rather
    /// than surfacing later as a validation read failure.
    #[cfg(unix)]
    #[test]
    fn test_explicit_unreadable_candidate_errors() {
        if crate::fspriv::running_as_root() {
            crate::testutil::skip_unless_required("root bypasses mode-bit read denial");
            return;
        }
        let dir = make_temp_dir("explicit_unreadable");
        let runner = dir.join("unreadable-runner");
        fs::write(&runner, "#!/bin/sh\n").unwrap();
        // Executable but not readable: passes the executable check and
        // reaches the readability probe.
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&runner, fs::Permissions::from_mode(0o111)).unwrap();

        let result = resolve_runner_binary(Some(&runner), &LINUX, &host_arch());
        assert!(
            result.is_err(),
            "an unreadable candidate must error: {result:?}"
        );
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("not readable"),
            "the error must name the readability failure: {err}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    /// Windows unreadability is DACL-shaped: an empty DACL grants no
    /// principal any access, so the readability probe must fail even
    /// though the entry exists and `is_executable` is trivially true.
    #[cfg(windows)]
    #[test]
    fn test_explicit_unreadable_candidate_errors() {
        let dir = make_temp_dir("explicit_unreadable");
        let runner = dir.join("unreadable-runner.exe");
        fs::write(&runner, b"MZ").unwrap();
        crate::testutil::set_dacl_from_sddl(&runner, "D:P");

        let result = resolve_runner_binary(Some(&runner), &WINDOWS, &TargetArch::X86_64);
        assert!(
            result.is_err(),
            "an unreadable candidate must error: {result:?}"
        );
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("not readable"),
            "the error must name the readability failure: {err}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    // -- auto-detect scan: presence semantics ---------------------------------

    /// Only genuine absence falls through: an empty scan tree reports
    /// `Ok(None)`, which the launcher then treats as a fail-closed
    /// missing-runner refusal.
    #[test]
    fn test_scan_absent_candidates_report_none() {
        let dir = make_temp_dir("scan_absent");
        let runners = dir.join("runners");
        fs::create_dir_all(&runners).unwrap();
        let names = runner_candidate_names(&LINUX, &TargetArch::X86_64);

        let result = scan_runner_candidates(&[runners], &names).unwrap();
        assert_eq!(result, None, "absent candidates must report Ok(None)");

        let _ = fs::remove_dir_all(&dir);
    }

    /// A dangling symlink inside the auto-discovery tree is not absent:
    /// the scan must error rather than skip to the next candidate or to
    /// a missing-runner outcome.
    #[test]
    fn test_scan_dangling_symlink_errors() {
        let dir = make_temp_dir("scan_dangling");
        let runners = dir.join("runners");
        fs::create_dir_all(&runners).unwrap();
        let names = runner_candidate_names(&LINUX, &TargetArch::X86_64);
        let link = runners.join(&names[0]);
        if !crate::testutil::symlink_fixture_available(symlink_file(
            &runners.join("missing-target"),
            &link,
        )) {
            let _ = fs::remove_dir_all(&dir);
            return;
        }

        let result = scan_runner_candidates(&[runners], &names);
        assert!(
            result.is_err(),
            "a dangling symlink candidate must error, not fall through: {result:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    /// A usable candidate is still selected — the stricter presence
    /// handling must not refuse a working installation.
    #[test]
    fn test_scan_usable_candidate_is_selected() {
        let dir = make_temp_dir("scan_usable");
        let runners = dir.join("runners");
        fs::create_dir_all(&runners).unwrap();
        let names = runner_candidate_names(&LINUX, &TargetArch::X86_64);
        let runner = runners.join(&names[0]);
        fs::write(&runner, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let result = scan_runner_candidates(std::slice::from_ref(&runners), &names).unwrap();
        assert_eq!(result, Some(runner));

        let _ = fs::remove_dir_all(&dir);
    }

    // -- auto-detect: runner found in runners/ dir ----------------------------

    #[test]
    fn test_auto_detect_expected_path() {
        let dir = make_temp_dir("autodetect");
        let runners_dir = dir.join("runners");
        fs::create_dir_all(&runners_dir).unwrap();

        let runner_path = expected_runner_path(&dir, &LINUX, &host_arch())
            .expect("expected_runner_path should succeed on supported arch");
        fs::write(&runner_path, "#!/bin/sh\n").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&runner_path, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let name = runner_path.file_name().unwrap().to_string_lossy();
        assert!(name.starts_with("mcp-secure-runner-linux-"), "got {name}");

        let _ = fs::remove_dir_all(&dir);
    }

    // -- auto-detect: not found → descriptive error ---------------------------

    #[test]
    fn test_auto_detect_not_found_error() {
        // When no explicit path is given and current_exe() is used,
        // the runner directory next to the test binary won't have it.
        let result = resolve_runner_binary(None, &LINUX, &host_arch());
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("not found"),
            "error should mention 'not found': {err}"
        );
        assert!(
            err.contains("mcp-secure-runner"),
            "error should mention binary name: {err}"
        );
        assert!(
            err.contains("Download from GitHub"),
            "error should include download instructions: {err}"
        );
        assert!(
            err.contains("--runner-binary"),
            "error should mention --runner-binary flag: {err}"
        );
        assert!(
            err.contains("linux"),
            "error names the guest OS it searched for: {err}"
        );
    }

    #[test]
    fn test_auto_detect_windows_names_windows_runner() {
        // The search must name the windows artifact — never a linux one —
        // when the guest is windows, even on a linux test host.
        let result = resolve_runner_binary(None, &WINDOWS, &TargetArch::X86_64);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("windows"),
            "error names the windows guest: {err}"
        );
        assert!(
            err.contains("mcp-secure-runner-windows-amd64.exe"),
            "error names the searched filename: {err}"
        );
        assert!(!err.contains("mcp-secure-runner-linux"), "got: {err}");
    }

    // -- expected_runner_path -------------------------------------------------

    #[test]
    fn test_expected_runner_path_format() {
        let dir = Path::new("/usr/local/bin");
        let path = expected_runner_path(dir, &LINUX, &TargetArch::X86_64)
            .expect("amd64 linux runner is shipped");
        assert_eq!(
            path,
            PathBuf::from("/usr/local/bin/runners/mcp-secure-runner-linux-amd64")
        );
    }

    #[test]
    fn test_expected_runner_path_windows() {
        let dir = Path::new("C:/Tools");
        let path = expected_runner_path(dir, &WINDOWS, &TargetArch::X86_64)
            .expect("amd64 windows runner is shipped");
        assert!(path.ends_with("runners/mcp-secure-runner-windows-amd64.exe"));
    }

    #[test]
    fn test_expected_runner_path_unshipped_pair() {
        let dir = Path::new("/usr/local/bin");
        assert!(
            expected_runner_path(dir, &WINDOWS, &TargetArch::Aarch64).is_err(),
            "windows/arm64 is not shipped"
        );
    }

    // -- enforcement artifact write-overlap -----------------------------------

    #[test]
    fn installation_parent_grant_names_expected_runner_path() {
        let dir = make_temp_dir("artifact_parent_grant");
        let artifacts = enforcement_artifact_paths_for(&dir.join(host_exe_name()), None);
        let grants = vec![dir.to_string_lossy().into_owned()];

        let conflict = enforcement_artifact_write_conflict_for(&grants, &artifacts)
            .expect("an installation-parent write grant must conflict");
        let expected = expected_runner_path(&dir, &LINUX, &TargetArch::X86_64).unwrap();
        assert!(
            conflict.contains(&expected.display().to_string()),
            "the refusal must name the expected runner path '{expected:?}': {conflict}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exact_leaf_grant_inside_reserved_runner_tree_conflicts() {
        let dir = make_temp_dir("artifact_leaf_grant");
        let artifacts = enforcement_artifact_paths_for(&dir.join(host_exe_name()), None);
        // Not one of the x86_64/aarch64 release spellings: only reserving
        // the tree in both directions catches a future/alias runner name.
        let leaf = artifacts
            .runner_directory
            .join("mcp-secure-runner-linux-riscv64");
        let grants = vec![leaf.to_string_lossy().into_owned()];

        let conflict = enforcement_artifact_write_conflict_for(&grants, &artifacts)
            .expect("a leaf grant inside the reserved runner tree must conflict");
        assert!(
            conflict.contains("runner auto-discovery directory"),
            "the tree reservation must be explicit: {conflict}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn disjoint_workload_grant_leaves_enforcement_artifacts_clean() {
        let dir = make_temp_dir("artifact_disjoint_grant");
        let workload = dir.join("workload");
        fs::create_dir_all(&workload).unwrap();
        let install = dir.join("install");
        fs::create_dir_all(&install).unwrap();
        let artifacts = enforcement_artifact_paths_for(&install.join(host_exe_name()), None);
        let grants = vec![workload.to_string_lossy().into_owned()];

        assert_eq!(
            enforcement_artifact_write_conflict_for(&grants, &artifacts),
            None
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn artifact_inventory_includes_runner_names_helpers_and_override() {
        let dir = make_temp_dir("artifact_inventory");
        let configured = dir.join("custom-runner");
        let artifacts =
            enforcement_artifact_paths_for(&dir.join(host_exe_name()), Some(configured.as_path()));

        assert!(
            artifacts.files.contains(
                &artifacts
                    .runner_directory
                    .join("mcp-secure-runner-linux-amd64")
            )
        );
        assert!(
            artifacts.files.contains(
                &artifacts
                    .runner_directory
                    .join("mcp-secure-runner-windows-amd64.exe")
            )
        );
        assert!(
            artifacts
                .files
                .contains(&dir.join("mcp-writ-wsb-relay.exe"))
        );
        assert!(artifacts.files.contains(&configured));
        assert!(artifacts.files.contains(&dir.join(host_exe_name())));

        let _ = fs::remove_dir_all(&dir);
    }

    /// The admission inventory must protect the path the resolver
    /// actually selects: surrounding whitespace is trimmed identically
    /// in both, so a padded `MCP_SECURE_RUNNER_PATH` protects the
    /// trimmed target rather than the literal padded spelling.
    #[test]
    fn enforcement_inventory_trims_configured_runner_like_the_resolver() {
        const NAME: &str = "container::runner_resolve::tests::enforcement_inventory_trims_configured_runner_like_the_resolver";
        if crate::testutil::run_in_isolated_test_process_with_env(
            NAME,
            &[(
                "MCP_SECURE_RUNNER_PATH",
                std::ffi::OsStr::new("  padded-runner-target  "),
            )],
        ) {
            return;
        }
        let paths = enforcement_artifact_paths().unwrap();
        assert!(
            paths
                .files
                .iter()
                .any(|p| p.as_os_str() == "padded-runner-target"),
            "the trimmed spelling must be protected: {:?}",
            paths.files
        );
        assert!(
            !paths
                .files
                .iter()
                .any(|p| p.as_os_str().to_string_lossy().starts_with(' ')),
            "the whitespace-padded spelling itself must not be what is protected: {:?}",
            paths.files
        );
    }

    /// Values without surrounding whitespace flow through unchanged —
    /// the normalization must not rename ordinary spellings.
    #[test]
    fn enforcement_inventory_preserves_unpadded_configured_runner() {
        const NAME: &str = "container::runner_resolve::tests::enforcement_inventory_preserves_unpadded_configured_runner";
        if crate::testutil::run_in_isolated_test_process_with_env(
            NAME,
            &[(
                "MCP_SECURE_RUNNER_PATH",
                std::ffi::OsStr::new("plain-runner-target"),
            )],
        ) {
            return;
        }
        let paths = enforcement_artifact_paths().unwrap();
        assert!(
            paths
                .files
                .iter()
                .any(|p| p.as_os_str() == "plain-runner-target"),
            "the exact spelling must be protected: {:?}",
            paths.files
        );
    }

    fn host_exe_name() -> &'static str {
        if cfg!(windows) {
            "mcp-writ.exe"
        } else {
            "mcp-writ"
        }
    }

    // -- is_executable --------------------------------------------------------

    #[cfg(unix)]
    #[test]
    fn test_is_executable_true() {
        let dir = make_temp_dir("is_exec_true");
        let file = dir.join("exec_file");
        fs::write(&file, "#!/bin/sh\n").unwrap();

        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();

        assert!(is_executable(&file));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn test_is_executable_false() {
        let dir = make_temp_dir("is_exec_false");
        let file = dir.join("noexec_file");
        fs::write(&file, "data\n").unwrap();

        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();

        assert!(!is_executable(&file));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_is_executable_nonexistent() {
        assert!(!is_executable(Path::new("/nonexistent/file")));
    }
}

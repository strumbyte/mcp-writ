//! End-to-end tests for container-based mcp-writ.
//!
//! Tests the full flow: build base image → wrap with mcp-secure-runner → run → verify behavior.
//! Missing prerequisites skip locally and fail when MCP_WRIT_REQUIRE_CONTAINER_TESTS=1.

mod common;

use std::path::PathBuf;
use std::process::{Command as StdCommand, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

static DOCKER_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::time::{Duration, timeout};

const TIMEOUT_SECS: u64 = 30;
const BUILD_TIMEOUT_SECS: u64 = 600; // 10 min for Docker-based binary build
const TEST_IMAGE_PREFIX: &str = "mcp-writ-test";
// The fixture's runtime base image. The guest runner mounted into it is
// a statically linked ELF (`get_linux_runner` guarantees that), so the
// base's userland only needs to run the workload, not the runner.
const BASE_OS_IMAGE: &str = "debian:trixie-slim";

// Global flag to check engine availability once per test run
static ENGINE_AVAILABLE: AtomicBool = AtomicBool::new(false);
static ENGINE_CHECKED: AtomicBool = AtomicBool::new(false);

/// Drop guard that ensures the child process is killed even if a test panics.
struct ChildGuard(tokio::process::Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.start_kill();
    }
}

/// Check if a container engine (Docker or Podman) is available AND its daemon is running.
///
/// Uses `info` (not `--version`) to verify daemon connectivity, because `--version`
/// only checks the CLI binary and succeeds even when the daemon is stopped.
/// Uses a 5-second timeout to avoid hanging if the daemon is unresponsive.
///
/// This is a synchronous function that performs blocking I/O. For async contexts,
/// use `has_container_engine_async()` instead.
fn has_container_engine() -> bool {
    // Check once per test run
    if ENGINE_CHECKED.load(Ordering::SeqCst) {
        return ENGINE_AVAILABLE.load(Ordering::SeqCst);
    }

    let check_daemon_with_timeout = |cmd: &str| -> bool {
        // Use `info` to verify both CLI existence AND daemon connectivity.
        // `--version` only checks the CLI binary; `info` requires a running daemon.
        let child = StdCommand::new(cmd)
            .arg("info")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();

        match child {
            Ok(mut child) => {
                // Use a 5-second timeout
                let start = std::time::Instant::now();
                loop {
                    match child.try_wait() {
                        Ok(Some(status)) => break status.success(),
                        Ok(None) => {
                            if start.elapsed().as_secs() > 5 {
                                let _ = child.kill();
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
    };

    let available = check_daemon_with_timeout("docker") || check_daemon_with_timeout("podman");

    ENGINE_AVAILABLE.store(available, Ordering::SeqCst);
    ENGINE_CHECKED.store(true, Ordering::SeqCst);
    available
}

/// Async wrapper for `has_container_engine()` that runs the blocking check
/// in a `spawn_blocking` closure to avoid blocking the async runtime.
///
/// Uses the same ENGINE_CHECKED and ENGINE_AVAILABLE atomics to preserve
/// the once-only check semantics.
pub async fn has_container_engine_async() -> bool {
    // Fast path: already checked
    if ENGINE_CHECKED.load(Ordering::SeqCst) {
        return ENGINE_AVAILABLE.load(Ordering::SeqCst);
    }

    // Run the blocking check in spawn_blocking
    tokio::task::spawn_blocking(has_container_engine)
        .await
        .unwrap_or(false)
}

/// Get the available container engine command (docker or podman).
///
/// Relies on `has_container_engine_async()` having already verified daemon connectivity.
/// The preference check uses `--version` (CLI-only) since the daemon was already
/// confirmed responsive by `has_container_engine_async()`.
///
/// This is an async function that avoids blocking the async runtime.
pub async fn get_engine_cmd() -> Option<&'static str> {
    if !has_container_engine_async().await {
        return None;
    }

    // Prefer docker, fall back to podman.
    // Safe to use --version here because has_container_engine_async() already verified
    // the daemon is running via `info`.
    // Run the blocking command check in spawn_blocking
    tokio::task::spawn_blocking(|| {
        // Use `info` to verify daemon connectivity, matching has_container_engine()
        if StdCommand::new("docker")
            .arg("info")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            Some("docker")
        } else if StdCommand::new("podman")
            .arg("info")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            Some("podman")
        } else {
            None
        }
    })
    .await
    .unwrap_or(None)
}

/// Generate a unique test image name.
fn unique_image_name(suffix: &str) -> String {
    format!("{}-{}-{}", TEST_IMAGE_PREFIX, suffix, unique_hex_id())
}

/// Path to test fixtures directory.
fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// Path to the built mcp-secure-runner binary.
fn runner_binary_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_mcp-secure-runner"))
}

/// The Landlock ABI the runner's ruleset requires (kernel 6.7+).
const REQUIRED_LANDLOCK_ABI: u8 = 4;

/// Copy the shared container policy into `dst`, appending
/// `sandbox allow_degraded` only when the guest kernel is provably below
/// the required Landlock ABI.
///
/// When a probe pair (`image`, `runner`) is given, the runner's own
/// probe mode is executed *inside a container of that image* and its
/// reported ABI decides — a direct syscall answer from the kernel the
/// workload will run on, so a Docker Desktop / podman-machine VM kernel
/// that compiles Landlock out is measured, not inferred. A failed,
/// timed-out, or unparsed probe returns `None` and is never treated as
/// proof Landlock is missing: the fallback asks the engine for its
/// kernel *version*, which can only degrade provably-old (< 6.7) kernels.
/// Mirrors the conditional in real_servers_e2e::host_policy.
async fn copy_test_policy(
    dst: &std::path::Path,
    engine: &str,
    probe: Option<(&str, &std::path::Path)>,
) -> Result<(), String> {
    let mut text = std::fs::read_to_string(fixtures_dir().join("test_container_policy.kdl"))
        .map_err(|e| format!("failed to read test policy: {e}"))?;
    let degraded = match probe {
        Some((image, runner)) => match guest_landlock_abi(engine, image, runner).await {
            Some(abi) => abi < REQUIRED_LANDLOCK_ABI,
            None => container_kernel_below_landlock_v4(engine).await,
        },
        None => container_kernel_below_landlock_v4(engine).await,
    };
    // `require_lifetime_boundary` also needs a writable cgroup v2
    // hierarchy — an unprivileged container sees the delegated slice
    // read-only (or a private cgroupns root whose cgroup.procs the
    // guest root cannot write). Probe the real environment rather than
    // infer it from the image. Undetermined reads as "cannot arm" —
    // the waiver an operator must declare, never a silent skip.
    let boundary_ok = match probe {
        Some((image, _)) => guest_lifetime_boundary_usable(engine, image)
            .await
            .unwrap_or(false),
        None => false,
    };
    let mut props = String::new();
    if degraded {
        props.push_str(" allow_degraded=#true");
    }
    // A degraded kernel cannot meet the boundary either (the fs rule
    // pinning a member cgroup needs full enforcement), so both waivers
    // ride together there.
    if degraded || !boundary_ok {
        props.push_str(" require_lifetime_boundary=#false");
    }
    if !props.is_empty() {
        text.push_str(&format!("sandbox{props}\n"));
    }
    std::fs::write(dst, text).map_err(|e| format!("failed to write test policy: {e}"))
}

/// Whether a container of `image` can arm the kernel-enforced
/// descendant-lifetime boundary: create a private cgroup under the v2
/// root and migrate a member into it. The probe runs `/bin/sh` — which
/// the fixture base image ships — under the same default run flags the
/// test containers use, so its answer tracks the real guest: an
/// unprivileged container's read-only cgroupfs answers false.
/// `None` means undetermined (CLI failure, timeout, non-zero exit).
async fn guest_lifetime_boundary_usable(engine: &str, image: &str) -> Option<bool> {
    let out = timeout(
        Duration::from_secs(TIMEOUT_SECS),
        Command::new(engine)
            .args([
                "run",
                "--rm",
                "--entrypoint",
                "/bin/sh",
                image,
                "-c",
                "d=/sys/fs/cgroup/mcp-writ-probe-$$; \
                 test -f /sys/fs/cgroup/cgroup.controllers && mkdir \"$d\" || exit 1; \
                 sleep 30 & p=$!; \
                 echo $p > \"$d/cgroup.procs\"; rc=$?; \
                 kill $p 2>/dev/null; wait 2>/dev/null; \
                 rmdir \"$d\" 2>/dev/null; exit $rc",
            ])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    Some(out.status.success())
}

/// Measure the guest kernel's Landlock ABI: run the runner binary's
/// probe mode inside a container of `image` — the same kernel the
/// secure image's workload lands on. `None` means "undetermined"
/// (CLI failure, timeout, non-zero exit, unparsed output) and must not
/// be read as "Landlock unavailable".
async fn guest_landlock_abi(
    engine: &str,
    image: &str,
    runner_path: &std::path::Path,
) -> Option<u8> {
    let out = timeout(
        Duration::from_secs(TIMEOUT_SECS),
        Command::new(engine)
            .args([
                "run",
                "--rm",
                "-v",
                &format!("{}:/mcp-probe-runner:ro", runner_path.display()),
                "-e",
                "MCP_WRIT_PROBE_LANDLOCK_ABI=1",
                "--entrypoint",
                "/mcp-probe-runner",
                image,
            ])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

/// Ask the engine for its kernel version — `<cli> info` reports the
/// server side, which is the kernel the launched container runs on.
/// An unanswered, failed, or unparsable probe reads as a modern kernel:
/// `allow_degraded` only loosens enforcement, so an undetermined version
/// must not add it. Kept as the fallback for the guest-ABI probe — a
/// < 6.7 kernel is positive evidence for ABI < V4.
async fn container_kernel_below_landlock_v4(engine: &str) -> bool {
    let format = match engine {
        "docker" => "{{.KernelVersion}}",
        "podman" => "{{.Host.Kernel}}",
        _ => return false,
    };
    let out = timeout(
        Duration::from_secs(5),
        Command::new(engine)
            .args(["info", "--format", format])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output(),
    )
    .await;
    match out {
        Ok(Ok(o)) if o.status.success() => {
            common::kernel_release_below_landlock_v4(String::from_utf8_lossy(&o.stdout).trim())
        }
        _ => false,
    }
}

/// Test-only artifact parent. `tempfile` creates the child atomically with an
/// unpredictable name, so the shared temp root itself is not a trust decision.
fn os_temp_parent() -> PathBuf {
    // nosemgrep: rust.lang.security.temp-dir.temp-dir
    std::env::temp_dir()
}

/// Create a temporary directory for test artifacts.
fn create_temp_dir() -> std::io::Result<PathBuf> {
    // On Windows a user %TEMP% can carry untrusted AppContainer-SID ACEs
    // that the launch's trusted-source gate refuses by design — the
    // write-restricted profile root keeps launched policy/share paths
    // acceptable without waiving the gate. Docker build contexts work
    // the same under either root.
    let base = if cfg!(windows) {
        std::env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .map(|p| p.join(".mcp-writ").join("container-tests"))
            .unwrap_or_else(os_temp_parent)
    } else {
        os_temp_parent()
    };
    std::fs::create_dir_all(&base)?;
    let mut builder = tempfile::Builder::new();
    builder.prefix("mcp-writ-test-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let temp_dir = builder.tempdir_in(&base)?.keep();
    Ok(temp_dir)
}

/// Owns a test-created directory and removes it on drop. The runner
/// build context (with its vendored dependency tree) and the
/// extracted-binary output dir live under the trusted profile root —
/// not OS temp — so nothing reaps them unless a guard is held.
struct TestDirGuard(PathBuf);

impl TestDirGuard {
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TestDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Generate a unique hex string from the current nanosecond timestamp.
fn unique_hex_id() -> String {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{:x}", timestamp)
}

/// Check if a file is an ELF binary (Linux executable).
fn is_elf_binary(path: &std::path::Path) -> bool {
    std::fs::read(path)
        .map(|b| b.len() >= 4 && b[0..4] == [0x7f, b'E', b'L', b'F'])
        .unwrap_or(false)
}

/// The newest `GLIBC_m.n` version a dynamically-linked ELF requires —
/// read from the `.gnu.version_r` (VERNEED) records' aux-name strings,
/// so `GLIBC_*` text elsewhere in the file cannot affect runner
/// selection. `None` when the file is not a parseable ELF or has no
/// verneed table — a static or musl build names no `GLIBC_*` versions
/// and runs on any userland.
fn required_glibc(path: &std::path::Path) -> Option<(u32, u32)> {
    let bytes = std::fs::read(path).ok()?;
    common::elf_verneed_glibc(&bytes)
}

/// A minimal ELF64-LE image carrying `.dynstr`, `.gnu.version_r`
/// (verneed/vernaux records over name offsets into `dynstr`), and
/// `.shstrtab` — enough for `required_glibc` to walk real records.
fn elf_with_verneed(dynstr: &[u8], verneeds: &[(u32, &[u32])]) -> Vec<u8> {
    let shstrtab: &[u8] = b"\0.dynstr\0.gnu.version_r\0.shstrtab\0";
    let dynstr_off = 64usize;
    let vn_off = dynstr_off + dynstr.len();
    let mut vn = Vec::new();
    for (i, (file, names)) in verneeds.iter().enumerate() {
        vn.extend_from_slice(&1u16.to_le_bytes()); // vn_version
        vn.extend_from_slice(&(names.len() as u16).to_le_bytes()); // vn_cnt
        vn.extend_from_slice(&file.to_le_bytes()); // vn_file
        vn.extend_from_slice(&16u32.to_le_bytes()); // vn_aux
        let next = if i + 1 == verneeds.len() {
            0
        } else {
            16 + names.len() * 16
        };
        vn.extend_from_slice(&(next as u32).to_le_bytes()); // vn_next
        for (j, name) in names.iter().enumerate() {
            vn.extend_from_slice(&0u32.to_le_bytes()); // vna_hash
            vn.extend_from_slice(&0u16.to_le_bytes()); // vna_flags
            vn.extend_from_slice(&0u16.to_le_bytes()); // vna_other
            vn.extend_from_slice(&name.to_le_bytes()); // vna_name
            let next: u32 = if j + 1 == names.len() { 0 } else { 16 };
            vn.extend_from_slice(&next.to_le_bytes()); // vna_next
        }
    }
    let strtab_off = vn_off + vn.len();
    let shoff = strtab_off + shstrtab.len();
    let mut elf = vec![0u8; shoff + 4 * 64];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[0x28..0x30].copy_from_slice(&(shoff as u64).to_le_bytes()); // e_shoff
    elf[0x3A..0x3C].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    elf[0x3C..0x3E].copy_from_slice(&4u16.to_le_bytes()); // e_shnum
    elf[0x3E..0x40].copy_from_slice(&3u16.to_le_bytes()); // e_shstrndx
    elf[dynstr_off..dynstr_off + dynstr.len()].copy_from_slice(dynstr);
    elf[vn_off..vn_off + vn.len()].copy_from_slice(&vn);
    elf[strtab_off..strtab_off + shstrtab.len()].copy_from_slice(shstrtab);
    let mut shdr = |idx: usize, name: u32, ty: u32, off: usize, size: usize, link: u32| {
        let b = shoff + idx * 64;
        elf[b..b + 4].copy_from_slice(&name.to_le_bytes()); // sh_name
        elf[b + 4..b + 8].copy_from_slice(&ty.to_le_bytes()); // sh_type
        elf[b + 24..b + 32].copy_from_slice(&(off as u64).to_le_bytes()); // sh_offset
        elf[b + 32..b + 40].copy_from_slice(&(size as u64).to_le_bytes()); // sh_size
        elf[b + 40..b + 44].copy_from_slice(&link.to_le_bytes()); // sh_link
    };
    shdr(1, 1, 3, dynstr_off, dynstr.len(), 0); // .dynstr (STRTAB)
    shdr(2, 9, 0x6fff_fffe, vn_off, vn.len(), 1); // .gnu.version_r → .dynstr
    shdr(3, 24, 3, strtab_off, shstrtab.len(), 0); // .shstrtab (STRTAB)
    elf
}

#[test]
fn required_glibc_reads_newest_version_ref() {
    let dir = std::env::temp_dir().join(format!("mcp-writ-glibc-{}", unique_hex_id())); // nosemgrep: rust.lang.security.temp-dir.temp-dir
    std::fs::create_dir_all(&dir).unwrap();
    // .dynstr: "libc.so.6"@1, "GLIBC_2.17"@11, "GLIBC_2.38"@22,
    // "GLIBC_PRIVATE"@33, "libm.so.6"@47, "GLIBC_2.35"@57 — two
    // verneed records so the vn_next chain is exercised, and a
    // non-version GLIBC_* name that must not parse.
    let dynstr: &[u8] =
        b"\0libc.so.6\0GLIBC_2.17\0GLIBC_2.38\0GLIBC_PRIVATE\0libm.so.6\0GLIBC_2.35\0";
    let bin = dir.join("runner");
    std::fs::write(
        &bin,
        elf_with_verneed(dynstr, &[(1, &[11, 22, 33]), (47, &[57])]),
    )
    .unwrap();
    assert_eq!(required_glibc(&bin), Some((2, 38)));

    // `GLIBC_*` text outside the verneed names must not count — this
    // copy carries "GLIBC_9.9" in ELF-header padding a whole-file scan
    // would pick up.
    let mut decoy = elf_with_verneed(dynstr, &[(1, &[11])]);
    decoy[8..18].copy_from_slice(b"GLIBC_9.9\0");
    let bin2 = dir.join("runner-decoy");
    std::fs::write(&bin2, &decoy).unwrap();
    assert_eq!(required_glibc(&bin2), Some((2, 17)));

    // No verneed table (static/musl), non-ELF, and missing files all
    // assert no requirement.
    let no_vn = dir.join("static");
    std::fs::write(&no_vn, elf_with_verneed(dynstr, &[])).unwrap();
    assert_eq!(required_glibc(&no_vn), None);
    let text = dir.join("text");
    std::fs::write(&text, b"no ELF here GLIBC_9.9").unwrap();
    assert_eq!(required_glibc(&text), None);
    assert_eq!(required_glibc(&dir.join("missing")), None);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Recursively copy a directory tree.
fn copy_dir_recursive(src: &std::path::Path, dst: &std::path::Path) -> Result<(), String> {
    for entry in std::fs::read_dir(src).map_err(|e| format!("read dir {}: {e}", src.display()))? {
        let entry = entry.map_err(|e| format!("dir entry: {e}"))?;
        let dest = dst.join(entry.file_name());
        if entry
            .file_type()
            .map_err(|e| format!("file type: {e}"))?
            .is_dir()
        {
            std::fs::create_dir_all(&dest).map_err(|e| format!("mkdir: {e}"))?;
            copy_dir_recursive(&entry.path(), &dest)?;
        } else {
            std::fs::copy(entry.path(), &dest).map_err(|e| format!("copy: {e}"))?;
        }
    }
    Ok(())
}

/// Assert that a resolved runner binary carries the embedded
/// `MCP_WRIT_RUNNER_CAPS` marker — `wrap-image` records it on the image
/// and `run-image --report` refuses a runner without one. `#[used]` is
/// best-effort: a toolchain/linker change can silently drop the string,
/// which would turn every built image "legacy" with no error anywhere.
/// Checking the real artifact here makes that regression a test failure.
fn verify_runner_caps_marker(binary: PathBuf) -> Result<PathBuf, String> {
    let bytes =
        std::fs::read(&binary).map_err(|e| format!("read runner {}: {e}", binary.display()))?;
    let caps = mcp_writ::guest_report::scan_runner_caps(&bytes).unwrap_or_else(|| {
        panic!(
            "runner {} has no MCP_WRIT_RUNNER_CAPS marker",
            binary.display()
        )
    });
    assert!(
        caps.guest_report_capable(),
        "runner {} must claim the guest-report capability: {caps:?}",
        binary.display()
    );
    Ok(binary)
}

/// Get a Linux-compatible mcp-secure-runner binary.
///
/// The runner doubles as the `--runner-binary` host-side mount, which
/// `run-image` accepts only as a statically linked ELF
/// (`analyze_runner_binary` refuses a dynamic interpreter). On Linux
/// the native cargo-built binary is used when it already passes that
/// check — a plain debug/release build links glibc dynamically and
/// takes the in-Docker static build below. On other platforms (macOS,
/// Windows) the binary is always built inside a Docker container.
/// Returns the runner path plus the output-dir guard the caller must
/// keep alive until its binary consumer finishes — `None` when the
/// native binary was used and nothing was staged.
async fn get_linux_runner(engine: &str) -> Result<(PathBuf, Option<TestDirGuard>), String> {
    let native = runner_binary_path();
    if is_elf_binary(&native) {
        // A statically linked native runner is usable as-is. Anything
        // else — typically a dynamically linked host build — must go
        // through the in-Docker static build or the guest launch path
        // refuses it before the container starts.
        match mcp_writ::container::common::analyze_runner_binary(&native) {
            Ok(_) => return verify_runner_caps_marker(native).map(|p| (p, None)),
            Err(e) => eprintln!(
                "[container_e2e] host runner rejected ({e}) — \
                 building a static runner in Docker"
            ),
        }
    }

    // Non-Linux host, or a host runner that is not a static ELF:
    // build inside Docker with a static CRT so the result is a
    // statically linked ELF.
    let project_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    // The guard owns the build context — including the vendored
    // dependency tree — so every early return below (vendor failure,
    // docker build failure, extraction failure) still cleans it.
    let build_dir = TestDirGuard(create_temp_dir().map_err(|e| format!("temp dir: {e}"))?);
    let temp_dir = build_dir.0.clone();

    // Vendor dependencies (runs on host, uses local cargo cache)
    let vendor_dir = temp_dir.join("vendor");
    let vendor_out = StdCommand::new("cargo")
        .args(["vendor", &vendor_dir.to_string_lossy()])
        .current_dir(&project_dir)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("cargo vendor failed: {e}"))?;
    if !vendor_out.status.success() {
        return Err(format!(
            "cargo vendor failed: {}",
            String::from_utf8_lossy(&vendor_out.stderr)
        ));
    }

    let src_dir = temp_dir.join("src");
    std::fs::create_dir_all(&src_dir).map_err(|e| format!("mkdir src: {e}"))?;
    copy_dir_recursive(&project_dir.join("src"), &src_dir)?;

    // `include_str!` in `legislator/policy_generator.rs` embeds the
    // interpreter runtime baselines from `examples/policies/runtime/` —
    // the vendored build fails without them in the context.
    let examples_dir = temp_dir.join("examples");
    std::fs::create_dir_all(&examples_dir).map_err(|e| format!("mkdir examples: {e}"))?;
    copy_dir_recursive(&project_dir.join("examples"), &examples_dir)?;

    std::fs::copy(project_dir.join("Cargo.toml"), temp_dir.join("Cargo.toml"))
        .map_err(|e| format!("copy Cargo.toml: {e}"))?;
    std::fs::copy(project_dir.join("Cargo.lock"), temp_dir.join("Cargo.lock"))
        .map_err(|e| format!("copy Cargo.lock: {e}"))?;

    // The root manifest lists `fuzz` and `bench` as workspace members,
    // so their manifests (and the target sources they point at) must
    // exist in the context or cargo fails workspace resolution before
    // compiling.
    for member in ["fuzz", "bench"] {
        let member_dir = temp_dir.join(member);
        std::fs::create_dir_all(&member_dir).map_err(|e| format!("mkdir {member}: {e}"))?;
        copy_dir_recursive(&project_dir.join(member), &member_dir)?;
    }

    // Write Dockerfile — `+crt-static` on the GNU target produces a
    // statically linked (static-pie) runner, which the guest launch path
    // (`analyze_runner_binary`) requires of `--runner-binary`. musl is
    // not used: the crate's libc call sites are glibc-typed today.
    let dockerfile = r#"FROM rust:1-bookworm AS builder
WORKDIR /build
COPY vendor/ /vendor/
COPY src/ src/
COPY examples/ examples/
COPY fuzz/ fuzz/
COPY bench/ bench/
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p .cargo && \
    printf '[source.crates-io]\nreplace-with = "vendored-sources"\n\n[source.vendored-sources]\ndirectory = "/vendor"\n' > .cargo/config.toml && \
    RUSTFLAGS="-C target-feature=+crt-static" \
    cargo build --release --bin mcp-secure-runner --target x86_64-unknown-linux-gnu
"#;
    std::fs::write(temp_dir.join("Dockerfile"), dockerfile)
        .map_err(|e| format!("write Dockerfile: {e}"))?;

    // Docker build — kill_on_drop so a timed-out or aborted future
    // kills the CLI instead of detaching a `docker build` that keeps
    // writing daemon-side cache for hours.
    let build_image = unique_image_name("runner-build");
    let build_result = timeout(
        Duration::from_secs(BUILD_TIMEOUT_SECS),
        Command::new(engine)
            .args(["build", "-t", &build_image, "."])
            .current_dir(&temp_dir)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| format!("Docker build timed out after {BUILD_TIMEOUT_SECS}s"))?
    .map_err(|e| format!("Docker build failed: {e}"))?;

    if !build_result.status.success() {
        return Err(format!(
            "Docker build failed: {}",
            String::from_utf8_lossy(&build_result.stderr)
        ));
    }

    // Extract binary from the build image. The output dir is returned
    // to the caller inside a guard — it lives under the trusted profile
    // root (not OS temp), so the caller's guard, held until its binary
    // consumer finishes, is the only cleanup owner.
    let output_dir = TestDirGuard(create_temp_dir().map_err(|e| format!("output dir: {e}"))?);
    let container_name = unique_image_name("extract");
    let _ = Command::new(engine)
        .args(["create", "--name", &container_name, &build_image])
        .output()
        .await;
    let cp_result = Command::new(engine)
        .args([
            "cp",
            &format!(
                "{container_name}:/build/target/x86_64-unknown-linux-gnu/release/mcp-secure-runner"
            ),
            &output_dir.0.to_string_lossy(),
        ])
        .output()
        .await
        .map_err(|e| format!("docker cp failed: {e}"))?;
    let _ = Command::new(engine)
        .args(["rm", &container_name])
        .output()
        .await;
    let _ = Command::new(engine)
        .args(["rmi", "-f", &build_image])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .await;

    if !cp_result.status.success() {
        return Err("failed to extract binary from Docker image".to_string());
    }

    let binary = output_dir.0.join("mcp-secure-runner");
    if !binary.exists() {
        return Err("binary not found after extraction".to_string());
    }

    // build_dir drops here and removes the whole build context
    // (vendor tree included); output_dir moves to the caller, whose
    // guard drops it once the binary's consumer is done.
    verify_runner_caps_marker(binary).map(|p| (p, Some(output_dir)))
}

/// Build a minimal base image with echo_server.sh as entrypoint.
async fn build_base_echo_image(engine: &str, image_name: &str) -> Result<(), String> {
    let temp_dir =
        TestDirGuard(create_temp_dir().map_err(|e| format!("failed to create temp dir: {e}"))?);
    let dockerfile_path = temp_dir.path().join("Dockerfile");
    let echo_script_path = temp_dir.path().join("echo_server.sh");
    let policy_path = temp_dir.path().join("policy.kdl");

    // Copy echo_server.sh to temp dir
    let src_echo = fixtures_dir().join("echo_server.sh");
    std::fs::copy(&src_echo, &echo_script_path)
        .map_err(|e| format!("failed to copy echo_server.sh: {e}"))?;

    // Copy test policy — the guest-ABI probe cannot run yet (no image to
    // host it), so this copy uses the engine-kernel fallback only.
    copy_test_policy(&policy_path, engine, None).await?;

    // Create Dockerfile for base image
    let dockerfile = format!(
        r#"FROM {BASE_OS_IMAGE}
COPY echo_server.sh /usr/local/bin/echo_server.sh
RUN chmod +x /usr/local/bin/echo_server.sh
ENTRYPOINT ["/bin/sh", "/usr/local/bin/echo_server.sh"]
"#
    );
    std::fs::write(&dockerfile_path, dockerfile)
        .map_err(|e| format!("failed to write Dockerfile: {e}"))?;

    // Build the base image with timeout (force BuildKit — the legacy
    // builder emits malformed inspect records on containerd-store
    // daemons: empty Os/Architecture and a null Config; kill_on_drop so
    // a timed-out future kills the CLI instead of detaching an orphan
    // `docker build`).
    let build_result = timeout(
        Duration::from_secs(TIMEOUT_SECS),
        Command::new(engine)
            .args(["build", "-t", image_name, "."])
            .env("DOCKER_BUILDKIT", "1")
            .current_dir(temp_dir.path())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|e| format!("{} build timed out after {}s: {}", engine, TIMEOUT_SECS, e))?;

    let output = build_result.map_err(|e| format!("failed to run {} build: {}", engine, e))?;

    if !output.status.success() {
        return Err(format!(
            "{} build failed: {}",
            engine,
            String::from_utf8_lossy(&output.stderr)
        ));
    }

    // The guard removes the build context on success and failure.
    Ok(())
}

/// Build a secure wrapper image using mcp-secure-runner.
///
/// `runner_caps_env` records the runner's capability marker on the image
/// the way `wrap-image`/`containerize` do — informational metadata only;
/// `run-image --report` scans the host-mounted runner instead.
async fn build_secure_image(
    engine: &str,
    base_image: &str,
    secure_image: &str,
    runner_path: &std::path::Path,
    runner_caps_env: Option<&str>,
) -> Result<(), String> {
    let temp_dir =
        TestDirGuard(create_temp_dir().map_err(|e| format!("failed to create temp dir: {e}"))?);

    let runner_src = runner_path;
    let runner_name = "mcp-secure-runner";
    let runner_dest = temp_dir.path().join(runner_name);

    std::fs::copy(runner_src, &runner_dest)
        .map_err(|e| format!("failed to copy mcp-secure-runner: {e}"))?;

    let policy_dest = temp_dir.path().join("policy.kdl");
    // The probe runs the runner inside the just-built base image — the
    // same kernel and userland lineage the secure image will run on.
    copy_test_policy(&policy_dest, engine, Some((base_image, runner_path))).await?;

    // Create wrapper Dockerfile
    let caps_line = runner_caps_env
        .map(|caps| {
            format!(
                "ENV MCP_WRIT_RUNNER_CAPS=\"{}\"\n",
                caps.replace('"', "\\\"")
            )
        })
        .unwrap_or_default();
    let dockerfile = format!(
        r#"FROM {}
COPY {} /usr/local/bin/mcp-secure-runner
COPY policy.kdl /etc/mcp-secure/policy.kdl
RUN mkdir -p /var/log/mcp-secure /workspace
ENV MCP_ORIG_ENTRYPOINT="[\"/bin/sh\",\"/usr/local/bin/echo_server.sh\"]" MCP_ORIG_CMD=""
{}ENTRYPOINT ["/usr/local/bin/mcp-secure-runner"]
"#,
        base_image, runner_name, caps_line
    );

    let dockerfile_path = temp_dir.path().join("Dockerfile");
    std::fs::write(&dockerfile_path, dockerfile)
        .map_err(|e| format!("failed to write Dockerfile: {e}"))?;

    // Build secure image with timeout (force BuildKit — the legacy
    // builder emits malformed inspect records on containerd-store
    // daemons: empty Os/Architecture and a null Config; kill_on_drop so
    // a timed-out future kills the CLI instead of detaching an orphan
    // `docker build`).
    let build_result = timeout(
        Duration::from_secs(TIMEOUT_SECS),
        Command::new(engine)
            .args(["build", "-t", secure_image, "."])
            .env("DOCKER_BUILDKIT", "1")
            .current_dir(temp_dir.path())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|e| format!("{} build timed out after {}s: {}", engine, TIMEOUT_SECS, e))?;

    let output = build_result.map_err(|e| format!("failed to run {} build: {}", engine, e))?;

    if !output.status.success() {
        return Err(format!(
            "{} build failed: {}",
            engine,
            String::from_utf8_lossy(&output.stderr)
        ));
    }

    // The guard removes the build context on success and failure.
    Ok(())
}

/// Delete an image by name.
async fn delete_image(engine: &str, image: &str) {
    let _ = Command::new(engine)
        .args(["rmi", "-f", image])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
}

/// Helper: send a JSON line and read the next JSON-RPC response line.
async fn send_and_recv(
    stdin: &mut tokio::process::ChildStdin,
    reader: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    request: &str,
) -> String {
    stdin
        .write_all(format!("{request}\n").as_bytes())
        .await
        .expect("failed to write request");
    stdin.flush().await.expect("failed to flush");

    timeout(Duration::from_secs(TIMEOUT_SECS), async {
        loop {
            let line = reader
                .next_line()
                .await
                .expect("IO error")
                .expect("unexpected EOF");
            if line.starts_with("{\"jsonrpc\"") {
                return line;
            }
        }
    })
    .await
    .expect("timeout waiting for JSON-RPC response")
}

/// 2025-11-25 session open: initialize → initialized → a client-facing
/// tools/list that only answers once the auditor's internal revalidation
/// of the advertised set has settled. A `tools/call` sent before this
/// point is denied `init-order` — the wire contract applies inside the
/// container exactly as on the host.
async fn session_handshake(
    stdin: &mut tokio::process::ChildStdin,
    reader: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
) {
    let init = send_and_recv(stdin, reader, common::INIT_REQUEST).await;
    assert!(
        init.contains("\"protocolVersion\":\"2025-11-25\""),
        "initialize must complete: {init}"
    );
    stdin
        .write_all(format!("{}\n", common::INITIALIZED_NOTIF).as_bytes())
        .await
        .expect("write initialized");
    stdin.flush().await.expect("flush initialized");
    let list = send_and_recv(
        stdin,
        reader,
        r#"{"jsonrpc":"2.0","id":0,"method":"tools/list","params":{}}"#,
    )
    .await;
    assert!(
        list.contains("\"result\"") && list.contains("read_file"),
        "tools/list must answer the policy-allowed inventory: {list}"
    );
}

/// `result.content[0].text` of a tools/call response — the fixture packs
/// the request line there (a request-shaped echo cannot travel
/// server→client under the wire contract, so the echo lives in a result).
fn result_text(response: &str) -> Option<String> {
    let json = nojson::RawJson::parse(response).expect("response should be valid JSON");
    let content = json
        .value()
        .to_member("result")
        .ok()?
        .optional()?
        .to_member("content")
        .ok()?
        .optional()?;
    content
        .to_array()
        .ok()?
        .next()?
        .to_member("text")
        .ok()?
        .optional()?
        .to_unquoted_string_str()
        .ok()
        .map(|s| s.into_owned())
}

// ─── Test 1: Allowed tool passes through ─────────────────────────────────────

#[tokio::test]
async fn test_container_build_and_run_allowed_tool() {
    let _lock = DOCKER_LOCK.lock().await;
    let Some(engine) = get_engine_cmd().await else {
        common::skip_container_test("no container engine");
        return;
    };

    // Get a Linux-compatible runner binary
    let (runner_path, _runner_dir) = match get_linux_runner(engine).await {
        Ok(v) => v,
        Err(e) => {
            common::skip_container_test(&format!("failed to get Linux runner: {e}"));
            return;
        }
    };

    let base_image = unique_image_name("base");
    let secure_image = unique_image_name("secure");

    // Build base image
    if let Err(e) = build_base_echo_image(engine, &base_image).await {
        common::skip_container_test(&format!("failed to build base image: {e}"));
        return;
    }

    // Build secure image
    if let Err(e) = build_secure_image(engine, &base_image, &secure_image, &runner_path, None).await
    {
        delete_image(engine, &base_image).await;
        common::skip_container_test(&format!("failed to build secure image: {e}"));
        return;
    }

    // Run container
    let child_result = Command::new(engine)
        .args(["run", "-i", "--rm", &secure_image])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn();

    let mut child = match child_result {
        Ok(c) => c,
        Err(e) => {
            delete_image(engine, &base_image).await;
            delete_image(engine, &secure_image).await;
            panic!("failed to spawn container: {e}");
        }
    };

    let mut stdin = child.stdin.take().expect("stdin should be piped");
    let stdout = child.stdout.take().expect("stdout should be piped");
    let _guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();

    session_handshake(&mut stdin, &mut reader).await;

    // read_file is allowed in test policy: the fixture answers a result
    // whose text echoes the request line — the same pass-through evidence
    // a verbatim echo gave before the wire contract existed.
    let request = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/workspace/test.txt"}}}"#;
    let response = send_and_recv(&mut stdin, &mut reader, request).await;

    assert_eq!(
        result_text(&response).as_deref(),
        Some(request),
        "allowed tool call must reach the server: {response}"
    );

    drop(stdin);

    // Cleanup
    delete_image(engine, &base_image).await;
    delete_image(engine, &secure_image).await;
}

// ─── Test 2: Blocked tool returns JSON-RPC error ─────────────────────────────

#[tokio::test]
async fn test_container_run_blocked_tool() {
    let _lock = DOCKER_LOCK.lock().await;
    let Some(engine) = get_engine_cmd().await else {
        common::skip_container_test("no container engine");
        return;
    };

    // Get a Linux-compatible runner binary
    let (runner_path, _runner_dir) = match get_linux_runner(engine).await {
        Ok(v) => v,
        Err(e) => {
            common::skip_container_test(&format!("failed to get Linux runner: {e}"));
            return;
        }
    };

    let base_image = unique_image_name("base");
    let secure_image = unique_image_name("secure");

    if let Err(e) = build_base_echo_image(engine, &base_image).await {
        common::skip_container_test(&format!("failed to build base image: {e}"));
        return;
    }

    if let Err(e) = build_secure_image(engine, &base_image, &secure_image, &runner_path, None).await
    {
        delete_image(engine, &base_image).await;
        common::skip_container_test(&format!("failed to build secure image: {e}"));
        return;
    }

    let child_result = Command::new(engine)
        .args(["run", "-i", "--rm", &secure_image])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn();

    let mut child = match child_result {
        Ok(c) => c,
        Err(e) => {
            delete_image(engine, &base_image).await;
            delete_image(engine, &secure_image).await;
            panic!("failed to spawn container: {e}");
        }
    };

    let mut stdin = child.stdin.take().expect("stdin should be piped");
    let stdout = child.stdout.take().expect("stdout should be piped");
    let _guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();

    session_handshake(&mut stdin, &mut reader).await;

    // exec_shell is denied in test policy — the denial must name the tool
    // (a policy rejection, not a wire-ordering rejection).
    let request = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"exec_shell","arguments":{"cmd":"rm -rf /"}}}"#;
    let response = send_and_recv(&mut stdin, &mut reader, request).await;

    // Should be an error response
    assert_ne!(response, request);

    let json = nojson::RawJson::parse(&response).expect("response should be valid JSON");
    let has_error = json
        .value()
        .to_member("error")
        .ok()
        .and_then(|m| m.optional())
        .is_some();
    assert!(has_error, "blocked tool should return error response");

    // Verify error message mentions the tool name
    let msg = json
        .value()
        .to_member("error")
        .expect("response should have 'error' field")
        .required()
        .expect("'error' field should be present")
        .to_member("message")
        .expect("error should have 'message' field")
        .required()
        .expect("'message' field should be present")
        .as_string_str()
        .expect("error message should be a string");
    assert!(
        msg.contains("exec_shell"),
        "error message should mention the tool name"
    );

    drop(stdin);

    delete_image(engine, &base_image).await;
    delete_image(engine, &secure_image).await;
}

// ─── Test 3: ENTRYPOINT/CMD preserved in env vars ────────────────────────────

#[tokio::test]
async fn test_container_entrypoint_cmd_preserved() {
    let _lock = DOCKER_LOCK.lock().await;
    let Some(engine) = get_engine_cmd().await else {
        common::skip_container_test("no container engine");
        return;
    };

    // Get a Linux-compatible runner binary
    let (runner_path, _runner_dir) = match get_linux_runner(engine).await {
        Ok(v) => v,
        Err(e) => {
            common::skip_container_test(&format!("failed to get Linux runner: {e}"));
            return;
        }
    };

    let base_image = unique_image_name("base");
    let secure_image = unique_image_name("secure");

    if let Err(e) = build_base_echo_image(engine, &base_image).await {
        common::skip_container_test(&format!("failed to build base image: {e}"));
        return;
    }

    if let Err(e) = build_secure_image(engine, &base_image, &secure_image, &runner_path, None).await
    {
        delete_image(engine, &base_image).await;
        common::skip_container_test(&format!("failed to build secure image: {e}"));
        return;
    }

    // Inspect the secure image to verify env vars
    let output = Command::new(engine)
        .args([
            "image",
            "inspect",
            &secure_image,
            "--format",
            "{{.Config.Env}}",
        ])
        .output()
        .await
        .expect("failed to inspect image");

    let env_output = String::from_utf8_lossy(&output.stdout).to_string();

    // Should contain both MCP_ORIG_ENTRYPOINT and MCP_ORIG_CMD
    assert!(
        env_output.contains("MCP_ORIG_ENTRYPOINT") && env_output.contains("MCP_ORIG_CMD"),
        "image should have both MCP_ORIG_ENTRYPOINT and MCP_ORIG_CMD env vars, got: {}",
        env_output
    );

    delete_image(engine, &base_image).await;
    delete_image(engine, &secure_image).await;
}

// ─── Test 4: run-image --report attaches the validated guest report ──────────

#[tokio::test]
async fn test_container_run_image_guest_report_attached() {
    let _lock = DOCKER_LOCK.lock().await;
    let Some(launch) = ReportLaunch::prepare().await else {
        return;
    };
    let report_path = &launch.report_path;
    let mut child = launch
        .command()
        .stderr(Stdio::inherit())
        .spawn()
        .expect("failed to spawn mcp-writ run-image");

    let mut stdin = child.stdin.take().expect("stdin should be piped");
    let stdout = child.stdout.take().expect("stdout should be piped");
    let mut child = ChildGuard(child);
    let mut reader = BufReader::new(stdout).lines();

    session_handshake(&mut stdin, &mut reader).await;

    // The session still serves plain JSON-RPC on stdout.
    let request = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/workspace/test.txt"}}}"#;
    let response = send_and_recv(&mut stdin, &mut reader, request).await;
    assert_eq!(
        result_text(&response).as_deref(),
        Some(request),
        "allowed tool call must reach the server: {response}"
    );

    drop(stdin);
    let status = timeout(Duration::from_secs(120), child.0.wait())
        .await
        .expect("run-image did not exit after stdin EOF")
        .expect("failed to wait on run-image");

    let report_text = std::fs::read_to_string(report_path)
        .unwrap_or_else(|e| panic!("report should exist at {:?}: {e}", report_path));
    let report = nojson::RawJson::parse(&report_text).expect("report should be valid JSON");
    let root = report.value();

    let member_str = |m: &nojson::RawJsonValue<'_, '_>| -> String {
        m.to_unquoted_string_str()
            .expect("expected a JSON string")
            .into_owned()
    };

    // Target identities stay distinct: workload is the Linux guest.
    let target = root.to_member("target").unwrap().required().unwrap();
    assert_eq!(
        member_str(&target.to_member("workload_os").unwrap().required().unwrap()),
        "linux"
    );
    assert_eq!(
        member_str(&target.to_member("substrate").unwrap().required().unwrap()),
        "container"
    );

    // The guest report link is validated, attached verbatim, and keyed by
    // the host launch id — never a host-side observation.
    let launch_id = member_str(&root.to_member("launch_id").unwrap().required().unwrap());
    let guest = root
        .to_member("guest")
        .unwrap()
        .required()
        .expect("report should carry a guest link");
    assert_eq!(
        member_str(&guest.to_member("state").unwrap().required().unwrap()),
        "received",
        "run-image exited {status:?}; guest state should be received"
    );
    let guest_report = guest
        .to_member("report")
        .unwrap()
        .required()
        .expect("guest.report should embed the validated report");
    assert_eq!(
        member_str(
            &guest_report
                .to_member("launch_id")
                .unwrap()
                .required()
                .unwrap()
        ),
        launch_id,
        "guest launch_id must correlate with the host launch"
    );

    // The host-written report's top-level `guest_runner` stays null —
    // that slot is the guest writer's own declaration and lives inside
    // the attached report at guest.report.guest_runner. The identity the
    // host scanned from the mounted host-authenticated runner sits at
    // guest.runner.
    assert!(
        root.to_member("guest_runner")
            .unwrap()
            .required()
            .unwrap()
            .kind()
            .is_null(),
        "host report's guest_runner must be null — it is the guest writer slot"
    );
    let guest_runner = guest_report
        .to_member("guest_runner")
        .unwrap()
        .required()
        .expect("the guest report should carry the runner's self-declared identity");
    let caps = guest_runner
        .to_member("capabilities")
        .unwrap()
        .required()
        .unwrap();
    let cap_names: Vec<String> = caps
        .to_array()
        .unwrap()
        .map(|el| {
            el.to_unquoted_string_str()
                .expect("capability should be a string")
                .into_owned()
        })
        .collect();
    assert!(
        cap_names.iter().any(|c| c == "guest-report-1"),
        "runner capabilities should include guest-report-1: {cap_names:?}"
    );

    launch.delete_images().await;
}

/// A signal ends the session and leaves nothing behind: not the container,
/// not the staged launch files, and no unfinished report. SIGHUP comes with
/// a stderr nobody reads any more, as when the terminal is closed.
#[cfg(unix)]
#[tokio::test]
async fn test_container_run_image_signal_cleans_up() {
    let _lock = DOCKER_LOCK.lock().await;
    let Some(launch) = ReportLaunch::prepare().await else {
        return;
    };
    for (signal, name) in [
        (libc::SIGINT, "SIGINT"),
        (libc::SIGTERM, "SIGTERM"),
        (libc::SIGHUP, "SIGHUP"),
    ] {
        let child = launch
            .command()
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to spawn mcp-writ run-image");
        let mut child = ChildGuard(child);
        let mut stdin = child.0.stdin.take().expect("stdin should be piped");
        let mut reader = BufReader::new(child.0.stdout.take().unwrap()).lines();
        session_handshake(&mut stdin, &mut reader).await;
        assert_eq!(launch.containers().await.len(), 1, "{name}: not running");

        let stderr = child.0.stderr.take();
        if signal == libc::SIGHUP {
            drop(stderr);
        }
        send_signal(&child.0, signal);
        launch.assert_ended_by(&mut child.0, signal, name).await;
    }
    launch.delete_images().await;
}

/// A signal that arrives while the container is still being started is not
/// lost, and the container does not outlive the launch.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_container_run_image_signal_during_startup_cleans_up() {
    let _lock = DOCKER_LOCK.lock().await;
    let Some(launch) = ReportLaunch::prepare().await else {
        return;
    };
    for (signal, name) in [
        (libc::SIGINT, "SIGINT"),
        (libc::SIGTERM, "SIGTERM"),
        (libc::SIGHUP, "SIGHUP"),
    ] {
        let child = launch
            .command()
            .stderr(Stdio::inherit())
            .spawn()
            .expect("failed to spawn mcp-writ run-image");
        let mut child = ChildGuard(child);
        let _stdin = child.0.stdin.take();
        // The staged files are created once the signals are handled, and
        // well before the engine is asked for the container.
        timeout(Duration::from_secs(TIMEOUT_SECS), async {
            while launch.staged_files().is_empty() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{name}: the launch staged nothing"));
        send_signal(&child.0, signal);
        launch.assert_ended_by(&mut child.0, signal, name).await;
    }
    launch.delete_images().await;
}

/// SIGKILL gives the guard no chance to clean up. The engine CLI then ends
/// even a container that ignores the end of its input; the next launch
/// removes the staged files, and the container if the CLI was killed too.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_container_run_image_killed_guard_is_cleaned_up() {
    let _lock = DOCKER_LOCK.lock().await;
    let Some(launch) = ReportLaunch::prepare().await else {
        return;
    };
    for with_cli in [false, true] {
        let child = launch
            .command()
            .process_group(0)
            .stderr(Stdio::inherit())
            .spawn()
            .expect("failed to spawn mcp-writ run-image");
        let mut child = ChildGuard(child);
        let mut stdin = child.0.stdin.take().expect("stdin should be piped");
        let mut reader = BufReader::new(child.0.stdout.take().unwrap()).lines();
        session_handshake(&mut stdin, &mut reader).await;
        let request = r#"{"jsonrpc":"2.0","id":90,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/workspace/outlive-stdin"}}}"#;
        let response = send_and_recv(&mut stdin, &mut reader, request).await;
        assert!(
            result_text(&response).is_some_and(|text| text.contains("outlive-stdin")),
            "the server should have got the request: {response}"
        );

        let guard = child.0.id().expect("run-image is still running") as libc::pid_t;
        // SAFETY: our own child, not waited for yet, and the group it leads.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let sent = unsafe { libc::kill(if with_cli { -guard } else { guard }, libc::SIGKILL) };
        assert_eq!(sent, 0);
        child.0.wait().await.unwrap();
        drop(stdin);
        if with_cli {
            // Longer than a server that ends with its input takes.
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert_eq!(launch.containers().await.len(), 1, "nothing to clean up");
        } else {
            timeout(Duration::from_secs(TIMEOUT_SECS), async {
                while !launch.containers().await.is_empty() {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            })
            .await
            .expect("the container outlived its killed guard");
        }
        assert_eq!(launch.staged_files().len(), 1);

        let mut next = ChildGuard(
            launch
                .command()
                .stderr(Stdio::inherit())
                .spawn()
                .expect("failed to spawn mcp-writ run-image"),
        );
        let mut stdin = next.0.stdin.take().expect("stdin should be piped");
        let mut reader = BufReader::new(next.0.stdout.take().unwrap()).lines();
        session_handshake(&mut stdin, &mut reader).await;
        assert_eq!(launch.containers().await.len(), 1, "only its own container");
        assert_eq!(launch.staged_files().len(), 1, "only its own files");
        send_signal(&next.0, libc::SIGTERM);
        launch
            .assert_ended_by(&mut next.0, libc::SIGTERM, "SIGTERM")
            .await;
    }
    launch.delete_images().await;
}

/// SIGKILL gives the guard no chance to clean up. On macOS its cleanup
/// owner, in a process group of its own, then removes even a container that
/// ignores the end of its input, and the staged files, whether the engine
/// CLI was killed too or not. If the owner was killed as well, the next
/// launch removes them.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn test_container_run_image_killed_guard_is_cleaned_up_by_its_owner() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Killed {
        Guard,
        GuardAndCli,
        OwnerAndGuard,
    }
    let _lock = DOCKER_LOCK.lock().await;
    let Some(launch) = ReportLaunch::prepare().await else {
        return;
    };
    for killed in [Killed::Guard, Killed::GuardAndCli, Killed::OwnerAndGuard] {
        let child = launch
            .command()
            .process_group(0)
            .stderr(Stdio::inherit())
            .spawn()
            .expect("failed to spawn mcp-writ run-image");
        let mut child = ChildGuard(child);
        let mut stdin = child.0.stdin.take().expect("stdin should be piped");
        let mut reader = BufReader::new(child.0.stdout.take().unwrap()).lines();
        session_handshake(&mut stdin, &mut reader).await;
        let request = r#"{"jsonrpc":"2.0","id":90,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/workspace/outlive-stdin"}}}"#;
        let response = send_and_recv(&mut stdin, &mut reader, request).await;
        assert!(
            result_text(&response).is_some_and(|text| text.contains("outlive-stdin")),
            "{killed:?}: the server should have got the request: {response}"
        );

        let guard = child.0.id().expect("run-image is still running") as libc::pid_t;
        let owner = common::cleanup_owner_of(guard);
        let kill = |pid: libc::pid_t| {
            // SAFETY: a process this test started, or the group it leads.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let sent = unsafe { libc::kill(pid, libc::SIGKILL) };
            assert_eq!(sent, 0, "{killed:?}: kill {pid}");
        };
        match killed {
            Killed::Guard => kill(guard),
            Killed::GuardAndCli => kill(-guard),
            Killed::OwnerAndGuard => {
                kill(owner);
                kill(guard);
            }
        }
        child.0.wait().await.unwrap();
        drop(stdin);
        if killed == Killed::OwnerAndGuard {
            // Longer than a server that ends with its input takes.
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert_eq!(launch.containers().await.len(), 1, "nothing to clean up");
            assert_eq!(launch.staged_files().len(), 1);
        } else {
            timeout(Duration::from_secs(TIMEOUT_SECS), async {
                while !launch.containers().await.is_empty() || !launch.staged_files().is_empty() {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{killed:?}: the launch outlived its killed guard"));
        }

        let mut next = ChildGuard(
            launch
                .command()
                .stderr(Stdio::inherit())
                .spawn()
                .expect("failed to spawn mcp-writ run-image"),
        );
        let mut stdin = next.0.stdin.take().expect("stdin should be piped");
        let mut reader = BufReader::new(next.0.stdout.take().unwrap()).lines();
        session_handshake(&mut stdin, &mut reader).await;
        assert_eq!(launch.containers().await.len(), 1, "only its own container");
        assert_eq!(launch.staged_files().len(), 1, "only its own files");
        send_signal(&next.0, libc::SIGTERM);
        launch
            .assert_ended_by(&mut next.0, libc::SIGTERM, "SIGTERM")
            .await;
    }
    launch.delete_images().await;
}

#[cfg(unix)]
fn send_signal(child: &tokio::process::Child, signal: i32) {
    let pid = child.id().expect("run-image is still running");
    // SAFETY: `child` is our own child and has not been waited for yet.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sent = unsafe { libc::kill(pid as libc::pid_t, signal) };
    assert_eq!(sent, 0, "signal {signal} failed");
}

/// The secure image and the launch inputs of a `run-image --report` run.
struct ReportLaunch {
    engine: &'static str,
    runner_path: PathBuf,
    runner_pin: String,
    _runner_dir: Option<TestDirGuard>,
    base_image: String,
    secure_image: String,
    temp_dir: TestDirGuard,
    report_path: PathBuf,
    policy_path: PathBuf,
}

impl ReportLaunch {
    /// `None` when a prerequisite is missing and the test is skipped.
    async fn prepare() -> Option<Self> {
        let Some(engine) = get_engine_cmd().await else {
            common::skip_container_test("no container engine");
            return None;
        };

        let (runner_path, runner_dir) = match get_linux_runner(engine).await {
            Ok(v) => v,
            Err(e) => {
                common::skip_container_test(&format!("failed to get Linux runner: {e}"));
                return None;
            }
        };

        let base_image = unique_image_name("base");
        let secure_image = unique_image_name("secure");

        if let Err(e) = build_base_echo_image(engine, &base_image).await {
            common::skip_container_test(&format!("failed to build base image: {e}"));
            return None;
        }

        // Record the runner's capability the way wrap-image would — the marker
        // claim and the in-binary marker carry the same version.
        let caps_json = format!(
            "{{\"v\":\"{}\",\"caps\":[\"guest-report-1\"]}}",
            env!("CARGO_PKG_VERSION")
        );
        if let Err(e) = build_secure_image(
            engine,
            &base_image,
            &secure_image,
            &runner_path,
            Some(&caps_json),
        )
        .await
        {
            delete_image(engine, &base_image).await;
            common::skip_container_test(&format!("failed to build secure image: {e}"));
            return None;
        }

        let temp_dir = match create_temp_dir() {
            Ok(d) => TestDirGuard(d),
            Err(e) => {
                delete_image(engine, &base_image).await;
                delete_image(engine, &secure_image).await;
                panic!("failed to create temp dir: {e}");
            }
        };
        let launch = Self {
            engine,
            runner_pin: common::sha256_pin_of(&runner_path),
            runner_path,
            _runner_dir: runner_dir,
            base_image,
            secure_image,
            report_path: temp_dir.path().join("report.json"),
            policy_path: temp_dir.path().join("policy.kdl"),
            temp_dir,
        };
        std::fs::create_dir_all(launch.log_dir()).unwrap();
        std::fs::create_dir_all(launch.staging_dir()).unwrap();
        if let Err(e) = copy_test_policy(
            &launch.policy_path,
            engine,
            Some((&launch.secure_image, &launch.runner_path)),
        )
        .await
        {
            launch.delete_images().await;
            panic!("failed to write policy: {e}");
        }
        Some(launch)
    }

    fn log_dir(&self) -> PathBuf {
        self.temp_dir.path().join("logs")
    }

    /// The launch's own temporary directory, so that a test sees what the
    /// launch leaves there.
    fn staging_dir(&self) -> PathBuf {
        self.temp_dir.path().join("staging")
    }

    /// `run-image` with piped stdin and stdout.
    fn command(&self) -> Command {
        let mut command = Command::new(common::mcp_writ_bin());
        command
            .args([
                "run-image",
                "--engine",
                self.engine,
                "--policy",
                &self.policy_path.to_string_lossy(),
                "--log-dir",
                &self.log_dir().to_string_lossy(),
                "--report",
                &self.report_path.to_string_lossy(),
                "--allow-mutable-tag",
                "--runner-binary",
                &self.runner_path.to_string_lossy(),
                &self.secure_image,
            ])
            // The fixture policy lives in a user-owned temporary tree and an
            // operator-selected runner override requires a digest pin — wire
            // both production-accurate authorities or the launch gates refuse
            // before the container substrate is ever reached.
            .env(
                mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV,
                common::fixture_document_digest(&self.policy_path, Some("test-server")),
            )
            .env("MCP_WRIT_RUNNER_SHA256", &self.runner_pin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        #[cfg(unix)]
        command.env("TMPDIR", self.staging_dir());
        command
    }

    #[cfg(unix)]
    fn staged_files(&self) -> Vec<PathBuf> {
        std::fs::read_dir(self.staging_dir())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect()
    }

    /// Ids of the secure image's containers, running or not.
    #[cfg(unix)]
    async fn containers(&self) -> Vec<String> {
        let filter = format!("ancestor={}", self.secure_image);
        let out = Command::new(self.engine)
            .args(["ps", "-aq", "--filter", &filter])
            .output()
            .await
            .expect("list containers");
        assert!(out.status.success(), "{out:?}");
        let ids = String::from_utf8(out.stdout).unwrap();
        ids.lines().map(str::to_string).collect()
    }

    /// `child` ends with `128 + signal`, reports it, and leaves nothing.
    #[cfg(unix)]
    async fn assert_ended_by(&self, child: &mut tokio::process::Child, signal: i32, name: &str) {
        let status = timeout(Duration::from_secs(TIMEOUT_SECS), child.wait())
            .await
            .unwrap_or_else(|_| panic!("{name}: run-image did not end"))
            .expect("failed to wait on run-image");
        let left = self.containers().await;
        for id in &left {
            let _ = Command::new(self.engine)
                .args(["rm", "-f", id])
                .output()
                .await;
        }
        assert_eq!(status.code(), Some(128 + signal), "{name}: {status:?}");
        assert!(left.is_empty(), "{name}: containers left: {left:?}");
        let staged = self.staged_files();
        assert!(staged.is_empty(), "{name}: files left: {staged:?}");

        let text = std::fs::read_to_string(&self.report_path).expect("read report");
        let report = nojson::RawJson::parse(&text).expect("report should be valid JSON");
        let result = report
            .value()
            .to_member("result")
            .unwrap()
            .required()
            .unwrap();
        let member = |key| result.to_member(key).unwrap().required().unwrap();
        let text = |key| member(key).to_unquoted_string_str().unwrap().into_owned();
        assert_eq!(text("status"), "interrupted", "{name}");
        assert!(text("detail").contains(name), "{name}: {}", text("detail"));
        assert_eq!(member("exit_code").as_raw_str(), (128 + signal).to_string());
    }

    async fn delete_images(&self) {
        delete_image(self.engine, &self.base_image).await;
        delete_image(self.engine, &self.secure_image).await;
    }
}

// ─── The tools of one server in separate processes ───────────────────────────

/// What the processes of the server may reach, beside their tools.
#[cfg(target_os = "linux")]
const WORKER_POLICY: &str = r#"policy version=4
defaults { syscalls {
    allow "read" "write" "close" "openat" "open" "newfstatat" "stat" "fstat" "lstat" "statx"
    allow "lseek" "mmap" "mprotect" "munmap" "mremap" "brk" "rt_sigaction" "rt_sigprocmask"
    allow "rt_sigreturn" "ioctl" "pread64" "readv" "writev" "getcwd" "fcntl" "pipe2" "execve"
    allow "exit" "exit_group" "kill" "getpid" "getppid" "gettid" "sigaltstack" "futex" "clock_gettime"
    allow "getrandom" "prctl" "arch_prctl" "set_tid_address" "set_robust_list" "sched_getaffinity"
    allow "madvise" "prlimit64" "rseq" "getdents64" "access" "faccessat" "readlink" "readlinkat"
    allow "uname" "sysinfo" "poll"
} }
runtime { filesystem { allow "/usr/local/bin/worker-server" mode="exec"; } }
server "test-server" {
    workers "split" control="a"
    tool "a" { filesystem { allow "/srv/t/a" mode="write" argument=#false } }
    tool "b" { filesystem { allow "/srv/t/b" argument=#false } }
    tool "c" { filesystem { allow "/srv/t/c" argument=#false } }
}
"#;

#[cfg(target_os = "linux")]
impl ReportLaunch {
    /// A server whose tools need a process each. In the image of the second
    /// name, `b` describes its tools in another way than the others.
    async fn prepare_workers() -> Option<Self> {
        let Some(engine) = get_engine_cmd().await else {
            common::skip_container_test("no container engine");
            return None;
        };
        let (runner_path, runner_dir) = match get_linux_runner(engine).await {
            Ok(v) => v,
            Err(e) => {
                common::skip_container_test(&format!("failed to get Linux runner: {e}"));
                return None;
            }
        };
        let temp_dir = TestDirGuard(create_temp_dir().expect("temp dir"));
        let context = temp_dir.path().join("context");
        std::fs::create_dir(&context).unwrap();
        let built = StdCommand::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .args(["--edition=2021", "-C", "target-feature=+crt-static", "-o"])
            .arg(context.join("worker-server"))
            .arg(fixtures_dir().join("windows_isolation/worker_server.rs"))
            .output()
            .expect("run rustc");
        let errors = String::from_utf8_lossy(&built.stderr);
        assert!(built.status.success(), "{errors}");

        let images = [unique_image_name("workers"), unique_image_name("mismatch")];
        for (image, cmd) in images.iter().zip(["", r#"[\"mismatch\"]"#]) {
            let dockerfile = format!(
                r#"FROM {BASE_OS_IMAGE}
COPY worker-server /usr/local/bin/worker-server
RUN mkdir -p /var/log/mcp-secure /srv/t/a /srv/t/b /srv/t/c && touch /srv/t/a/file /srv/t/b/file /srv/t/c/file
ENV MCP_ORIG_ENTRYPOINT="[\"/usr/local/bin/worker-server\",\"/srv/t\"]" MCP_ORIG_CMD="{cmd}"
ENTRYPOINT ["/usr/local/bin/mcp-secure-runner"]
"#
            );
            std::fs::write(context.join("Dockerfile"), dockerfile).unwrap();
            let out = timeout(
                Duration::from_secs(TIMEOUT_SECS),
                Command::new(engine)
                    .args(["build", "-t", image, "."])
                    .env("DOCKER_BUILDKIT", "1")
                    .current_dir(&context)
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .expect("the build ends")
            .expect("run the build");
            let errors = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{errors}");
        }
        let [secure_image, base_image] = images;
        let launch = Self {
            engine,
            runner_pin: common::sha256_pin_of(&runner_path),
            runner_path,
            _runner_dir: runner_dir,
            base_image,
            secure_image,
            report_path: temp_dir.path().join("report.json"),
            policy_path: temp_dir.path().join("policy.kdl"),
            temp_dir,
        };
        std::fs::create_dir_all(launch.log_dir()).unwrap();
        std::fs::create_dir_all(launch.staging_dir()).unwrap();
        std::fs::write(&launch.policy_path, WORKER_POLICY).unwrap();
        Some(launch)
    }

    /// Runs one session with these tool calls, whose answers it returns: the
    /// process that answered with what it said, or the error. `FIRST` stands
    /// for the process that answered the first call.
    async fn talk(&self, calls: &[(&str, &str)]) -> (Vec<(String, String)>, String, String) {
        for entry in std::fs::read_dir(self.log_dir()).unwrap() {
            std::fs::remove_file(entry.unwrap().path()).unwrap();
        }
        let _ = std::fs::remove_file(&self.report_path);
        let mut child = self
            .command()
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("start run-image");
        let mut input = child.stdin.take().unwrap();
        let mut frames = vec![
            common::INIT_REQUEST.to_string(),
            common::INITIALIZED_NOTIF.to_string(),
            r#"{"jsonrpc":"2.0","id":0,"method":"tools/list","params":{}}"#.to_string(),
        ];
        frames.extend(calls.iter().enumerate().map(|(at, (tool, arguments))| {
            format!(
                r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"name":"{tool}","arguments":{{{arguments}}}}}}}"#,
                at + 1
            )
        }));
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut answers: Vec<String> = Vec::new();
        for frame in frames {
            let frame = match answers.get(2) {
                Some(answer) => frame.replace("FIRST", &answered(answer).0),
                None => frame,
            };
            // The guard may be gone already; the answer then stays away.
            let _ = input.write_all(format!("{frame}\n").as_bytes()).await;
            if !frame.contains("\"id\"") {
                continue;
            }
            let line = timeout(Duration::from_secs(TIMEOUT_SECS), lines.next_line())
                .await
                .expect("an answer");
            let Ok(Some(line)) = line else {
                break;
            };
            answers.push(line);
        }
        drop(input);
        let out = timeout(Duration::from_secs(TIMEOUT_SECS), child.wait_with_output())
            .await
            .expect("the session ends")
            .unwrap();
        let errors = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{errors}");
        assert_eq!(answers.len(), calls.len() + 2, "{errors}");
        let said = answers
            .iter()
            .skip(2)
            .map(|answer| answered(answer))
            .collect();
        let report = std::fs::read_to_string(&self.report_path).expect("read report");
        let logs = std::fs::read_dir(self.log_dir()).unwrap();
        let audit = logs
            .map(|entry| std::fs::read_to_string(entry.unwrap().path()).unwrap())
            .collect();
        (said, report, audit)
    }
}

/// The process that gave this answer with what it said, or the error.
#[cfg(target_os = "linux")]
fn answered(answer: &str) -> (String, String) {
    if answer.contains("\"error\"") {
        return (String::new(), answer.to_string());
    }
    // The guard may put a text of its own before that of the server.
    let text = answer.rsplit("\"text\"").next().unwrap();
    let text = text.split('"').nth(1).unwrap();
    let (pid, said) = text.split_once(' ').unwrap_or_else(|| panic!("{answer}"));
    (pid.to_string(), said.to_string())
}

/// Status of each worker in the guest's report, which the host accepted.
#[cfg(target_os = "linux")]
fn guest_workers(report: &str) -> Vec<String> {
    let report = nojson::RawJson::parse(report).expect("report should be valid JSON");
    fn member<'a>(value: nojson::RawJsonValue<'a, 'a>, name: &str) -> nojson::RawJsonValue<'a, 'a> {
        value.to_member(name).unwrap().required().unwrap()
    }
    let guest = member(report.value(), "guest");
    let text = |value| {
        nojson::RawJsonValue::to_unquoted_string_str(value)
            .unwrap()
            .into_owned()
    };
    assert_eq!(text(member(guest, "state")), "received");
    let workers = member(member(guest, "report"), "workers");
    workers
        .to_array()
        .unwrap()
        .map(|w| format!("{} {}", text(member(w, "name")), text(member(w, "status"))))
        .collect()
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_container_runs_tools_in_separate_processes() {
    let _lock = DOCKER_LOCK.lock().await;
    let Some(mut launch) = ReportLaunch::prepare_workers().await else {
        return;
    };
    let read = |name: &str| format!(r#""op":"read","name":"{name}""#);
    let [a, b] = [read("a"), read("b")];

    // The others are not started before their tools are called.
    let (said, report, audit) = launch.talk(&[("a", &a), ("a", &b)]).await;
    assert_eq!([&*said[0].1, &*said[1].1], ["ok", "PermissionError"]);
    assert_eq!(
        guest_workers(&report),
        ["a exited", "b not_started", "c not_started"]
    );
    assert!(!audit.contains("\"worker."), "{audit}");

    // They share the PID namespace, but no signal passes between them.
    let calls = [
        ("a", &*a),
        ("b", &b),
        ("b", &a),
        ("a", &b),
        ("b", r#""op":"kill","pid":FIRST"#),
    ];
    let (said, report, audit) = launch.talk(&calls).await;
    let results: Vec<_> = said.iter().map(|(_, said)| said.as_str()).collect();
    let refused = "PermissionError";
    assert_eq!(results, ["ok", "ok", refused, refused, refused]);
    assert_eq!(said[1].0, said[2].0);
    assert_ne!(said[0].0, said[1].0, "another process has the other tool");
    assert_eq!(
        guest_workers(&report),
        ["a exited", "b exited", "c not_started"]
    );
    assert!(audit.contains("worker.started") && audit.contains("worker.stopped"));

    // The second does not fit the first, which goes on.
    std::mem::swap(&mut launch.base_image, &mut launch.secure_image);
    let calls = [("b", &*b), ("a", &a), ("c", ""), ("b", &b), ("a", &b)];
    let (said, report, audit) = launch.talk(&calls).await;
    assert_eq!([&*said[0].0, &*said[3].0], ["", ""], "{said:?}");
    assert_eq!([&*said[1].1, &*said[4].1], ["ok", "PermissionError"]);
    assert_eq!(guest_workers(&report), ["a exited", "b failed", "c exited"]);
    assert!(audit.contains("worker.error"), "{audit}");
    launch.delete_images().await;
}

/// Each tool reaches only what it may, by address, port and protocol, and
/// can look up only the names it may use.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_container_limits_destinations_of_separate_processes() {
    let _lock = DOCKER_LOCK.lock().await;
    let Some(launch) = ReportLaunch::prepare_workers().await else {
        return;
    };
    // An address of this machine that a container reaches too.
    let probe = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    probe.connect("192.0.2.1:9").unwrap();
    let here = probe.local_addr().unwrap().ip();
    let listener = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let tcp = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let _ = std::io::Write::write_all(&mut stream.unwrap(), b"x");
        }
    });
    let echo = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let udp = echo.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut data = [0; 16];
        while let Ok((len, from)) = echo.recv_from(&mut data) {
            let _ = echo.send_to(&data[..len], from);
        }
    });

    let mut policy = WORKER_POLICY.replace(
        r#"allow "uname""#,
        r#"allow "socket" "connect" "bind" "sendto" "sendmsg" "sendmmsg" "recvfrom" "recvmsg"
    allow "setsockopt" "getsockopt" "getsockname" "getpeername" "uname""#,
    );
    for (tool, rules) in [
        (
            "a",
            format!(r#"allow cidr="{here}/32" port={tcp} argument=#false"#),
        ),
        (
            "b",
            format!(
                r#"allow cidr="{here}/32" port={udp} proto="udp" argument=#false
        allow host="example.com" port=443 argument=#false"#
            ),
        ),
    ] {
        let start = format!(r#"tool "{tool}" {{ "#);
        assert!(policy.contains(&start));
        policy = policy.replace(&start, &format!("{start}network {{ {rules} }}\n"));
    }
    std::fs::write(&launch.policy_path, policy).unwrap();

    // In hexadecimal digits, for the guard would refuse the call by itself.
    let to = |op: &str, to: String| {
        let hex: String = to.bytes().map(|b| format!("{b:02x}")).collect();
        format!(r#""op":"{op}","hex":"{hex}""#)
    };
    let stream = to("dial", format!("{here}:{tcp}"));
    let datagram = to("datagram", format!("{here}:{udp}"));
    let allowed = to("dial_plain", "example.com:443".to_string());
    let other = to("dial_plain", "example.org:443".to_string());
    let bounding = to("bounding", "19".to_string());
    let calls = [
        ("a", &*stream),
        ("a", &datagram),
        ("b", &stream),
        ("b", &datagram),
        ("c", &stream),
        ("c", &datagram),
        ("b", &allowed),
        ("b", &other),
        ("a", &bounding),
    ];
    let (said, report, audit) = launch.talk(&calls).await;
    let results: Vec<_> = said.iter().map(|(_, said)| said.as_str()).collect();
    let refused = "PermissionError";
    assert_eq!(
        results[..6],
        ["ok", refused, refused, "ok", refused, refused],
        "{audit}"
    );
    // Whether the name exists depends on where this runs.
    let lookup = |name: &str| {
        let name = format!("name={name}");
        let mut lines = audit.lines().filter(|line| line.contains(&name));
        lines
            .next()
            .unwrap_or_else(|| panic!("{audit}"))
            .to_string()
    };
    assert!(lookup("example.com").contains(r#""action":"allowed""#));
    assert!(lookup("example.org").contains(r#""action":"denied""#));
    // The runner has CAP_SYS_PTRACE, and the processes do not.
    assert_eq!(results[8], "0", "{results:?}");
    assert_eq!(guest_workers(&report), ["a exited", "b exited", "c exited"]);
    assert!(report.contains("linux-destinations"), "{report}");
    launch.delete_images().await;
}

// ─── Test 5: run-image --report refuses a legacy runner ──────────────────────

#[tokio::test]
async fn test_container_run_image_report_refuses_legacy_runner() {
    let _lock = DOCKER_LOCK.lock().await;
    let Some(engine) = get_engine_cmd().await else {
        common::skip_container_test("no container engine");
        return;
    };

    let base_image = unique_image_name("base");
    let secure_image = unique_image_name("legacy");

    if let Err(e) = build_base_echo_image(engine, &base_image).await {
        common::skip_container_test(&format!("failed to build base image: {e}"));
        return;
    }

    // A "legacy" runner: real guest-format runner bytes with the
    // capability marker patched out. The image records no
    // MCP_WRIT_RUNNER_CAPS either, but that metadata is not the gate —
    // run-image scans the host-mounted bytes and cannot tell them from a
    // pre-report-channel runner. The fixture cannot be a bare shell
    // script: runner validation (digest pin, then format/arch checks)
    // runs before the capability gate this test asserts on, and unknown
    // executable formats are refused there — a script would never reach
    // the report-capability refusal.
    let (real_runner, _runner_guard) = match get_linux_runner(engine).await {
        Ok(v) => v,
        Err(e) => {
            delete_image(engine, &base_image).await;
            common::skip_container_test(&format!("failed to get Linux runner: {e}"));
            return;
        }
    };
    let fake_dir = match create_temp_dir() {
        Ok(d) => TestDirGuard(d),
        Err(e) => {
            delete_image(engine, &base_image).await;
            panic!("failed to create temp dir: {e}");
        }
    };
    let fake_runner = fake_dir.path().join("fake-runner");
    let mut runner_bytes = std::fs::read(&real_runner)
        .unwrap_or_else(|e| panic!("failed to read runner {}: {e}", real_runner.display()));
    // Neutralize every marker prefix: the capability scan is byte-level,
    // so flipping the magic leaves a valid static ELF of the right
    // architecture that no longer advertises capabilities — exactly what
    // a pre-report-channel runner looks like.
    let magic = mcp_writ::guest_report::RUNNER_CAPS_MARKER_PREFIX.as_bytes();
    assert!(
        runner_bytes.windows(magic.len()).any(|w| w == magic),
        "linux runner should carry the capability marker before patching"
    );
    let mut i = 0;
    while i + magic.len() <= runner_bytes.len() {
        if runner_bytes[i..i + magic.len()] == *magic {
            runner_bytes[i] = b'X';
            i += magic.len();
        } else {
            i += 1;
        }
    }
    assert!(
        mcp_writ::guest_report::scan_runner_caps(&runner_bytes).is_none(),
        "marker patching must leave no scannable capability marker"
    );
    std::fs::write(&fake_runner, &runner_bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake_runner, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    if let Err(e) = build_secure_image(engine, &base_image, &secure_image, &fake_runner, None).await
    {
        delete_image(engine, &base_image).await;
        common::skip_container_test(&format!("failed to build legacy image: {e}"));
        return;
    }

    let temp_dir = match create_temp_dir() {
        Ok(d) => TestDirGuard(d),
        Err(e) => {
            delete_image(engine, &base_image).await;
            delete_image(engine, &secure_image).await;
            panic!("failed to create temp dir: {e}");
        }
    };
    let report_path = temp_dir.path().join("report.json");
    let policy_path = temp_dir.path().join("policy.kdl");
    // No ABI probe for the launch policy — the kernel-version fallback
    // is sufficient for a launch that must be refused before the
    // container starts.
    if let Err(e) = copy_test_policy(&policy_path, engine, None).await {
        delete_image(engine, &base_image).await;
        delete_image(engine, &secure_image).await;
        panic!("failed to write policy: {e}");
    }

    let bin = common::mcp_writ_bin();
    let output = Command::new(&bin)
        .args([
            "run-image",
            "--engine",
            engine,
            "--policy",
            &policy_path.to_string_lossy(),
            "--report",
            &report_path.to_string_lossy(),
            "--allow-mutable-tag",
            "--runner-binary",
            &fake_runner.to_string_lossy(),
            &secure_image,
        ])
        // Negative leg or not, the policy-provenance and runner-digest
        // gates evaluate first — wire both so the launch reaches the
        // capability validation this test actually asserts on.
        .env(
            mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV,
            common::fixture_document_digest(&policy_path, Some("test-server")),
        )
        .env(
            "MCP_WRIT_RUNNER_SHA256",
            common::sha256_pin_of(&fake_runner),
        )
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .await
        .expect("failed to run mcp-writ run-image");

    assert!(
        !output.status.success(),
        "run-image --report must refuse a runner without the report capability"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cannot produce an authenticated guest launch report"),
        "refusal should name the missing capability: {stderr}"
    );

    delete_image(engine, &base_image).await;
    delete_image(engine, &secure_image).await;
}

// ─── Test 6: Verify skip behavior when no engine ─────────────────────────────

#[tokio::test]
async fn test_container_no_engine_skip() {
    let _lock = DOCKER_LOCK.lock().await;
    // This test verifies that the skip mechanism works correctly.
    // If an engine IS available, we simulate "no engine" by checking the flag directly.
    // If no engine is available, the test should simply pass (skip verification).

    if has_container_engine_async().await {
        // Engine is available, so verify the skip logic would work
        // by checking that get_engine_cmd() returns Some
        let engine = get_engine_cmd().await;
        assert!(engine.is_some(), "engine should be available");

        // The skip behavior is verified by other tests returning early
        // when get_engine_cmd() returns None
        println!("Engine available: skip mechanism verified");
    } else {
        // No engine available - this is the skip path
        common::skip_container_test("no container engine");
        // Test passes by returning early
    }
}

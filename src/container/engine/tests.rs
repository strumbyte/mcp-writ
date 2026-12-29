//! Unit tests for the engine layer — kind parsing, shared argv/probe
//! helpers, per-engine identities, resolution, and error display.

use super::*;

// -- EngineKind::from_str -------------------------------------------------

#[test]
fn engine_kind_from_str_docker() {
    assert_eq!(EngineKind::from_str("docker").unwrap(), EngineKind::Docker);
    assert_eq!(EngineKind::from_str("Docker").unwrap(), EngineKind::Docker);
    assert_eq!(EngineKind::from_str("DOCKER").unwrap(), EngineKind::Docker);
}

#[test]
fn engine_kind_from_str_podman() {
    assert_eq!(EngineKind::from_str("podman").unwrap(), EngineKind::Podman);
    assert_eq!(EngineKind::from_str("Podman").unwrap(), EngineKind::Podman);
}

#[test]
fn engine_kind_from_str_buildah() {
    assert_eq!(
        EngineKind::from_str("buildah").unwrap(),
        EngineKind::Buildah
    );
    assert_eq!(
        EngineKind::from_str("BUILDAH").unwrap(),
        EngineKind::Buildah
    );
}

#[test]
fn engine_kind_from_str_invalid() {
    let err = EngineKind::from_str("containerd").unwrap_err();
    match err {
        EngineError::UnknownKind(s) => assert_eq!(s, "containerd"),
        other => panic!("expected UnknownKind, got: {other}"),
    }
}

#[test]
fn engine_kind_from_str_wslc_recognized_but_not_aliased() {
    // `wslc` parses — the vocabulary knows the candidate. WSLC's
    // `container.exe` alias stays a parse error: it is not the
    // wslc CLI name, and `container` belongs to Apple's driver.
    assert_eq!(EngineKind::from_str("wslc").unwrap(), EngineKind::Wslc);
    assert_eq!(EngineKind::from_str("WSLC").unwrap(), EngineKind::Wslc);
    assert!(matches!(
        EngineKind::from_str("container"),
        Err(EngineError::UnknownKind(_))
    ));
    assert!(matches!(
        EngineKind::from_str("wsl-containers"),
        Err(EngineError::UnknownKind(_))
    ));
}

// -- engine_info_os -------------------------------------------------

#[test]
fn engine_info_os_recognizes_apple_status_shape() {
    let status = r#"{"status":"running","host":{"architecture":"arm64"}}"#;
    assert_eq!(
        engine_info_os("container", status),
        Some(crate::execution::TargetOs::Linux)
    );
    // A foreign CLI's JSON without Apple's `status` member is not
    // the apple substrate — the OS stays unknown rather than guessed.
    assert_eq!(engine_info_os("container", r#"{"OSType":"linux"}"#), None);
    assert_eq!(engine_info_os("container", "not json"), None);
}

// -- Engine names ---------------------------------------------------------

#[test]
fn docker_engine_name() {
    let engine = DockerEngine::for_test("docker");
    assert_eq!(engine.name(), "docker");
}

#[test]
fn podman_engine_name() {
    let engine = PodmanEngine::for_test("podman");
    assert_eq!(engine.name(), "podman");
}

#[test]
fn buildah_engine_name() {
    let engine = BuildahEngine::for_test("buildah");
    assert_eq!(engine.name(), "buildah");
}

// -- BuildahEngine::run returns Unsupported -------------------------------

#[tokio::test]
async fn buildah_run_returns_unsupported() {
    let engine = BuildahEngine::for_test("buildah");
    let result = engine.run("some-image:latest", &["--help"], false).await;
    assert!(result.is_err());
    match result.unwrap_err() {
        EngineError::Unsupported(msg) => {
            assert!(msg.contains("buildah"), "message should mention buildah");
        }
        other => panic!("expected Unsupported, got: {other}"),
    }
}

// -- resolve_engine -------------------------------------------------------

#[test]
fn resolve_engine_explicit_docker() {
    // With availability check, result depends on environment.
    let result = resolve_engine(Some(EngineKind::Docker));
    match result {
        Ok(engine) => assert_eq!(engine.name(), "docker"),
        Err(EngineError::NotAvailable(name)) => assert!(name.contains("docker"), "{name}"),
        Err(other) => panic!("unexpected error: {other}"),
    }
}

#[test]
fn resolve_engine_explicit_podman() {
    let result = resolve_engine(Some(EngineKind::Podman));
    match result {
        Ok(engine) => assert_eq!(engine.name(), "podman"),
        Err(EngineError::NotAvailable(name)) => assert!(name.contains("podman"), "{name}"),
        Err(other) => panic!("unexpected error: {other}"),
    }
}

#[test]
fn resolve_engine_explicit_buildah() {
    let result = resolve_engine(Some(EngineKind::Buildah));
    match result {
        Ok(engine) => assert_eq!(engine.name(), "buildah"),
        Err(EngineError::NotAvailable(name)) => assert!(name.contains("buildah"), "{name}"),
        Err(other) => panic!("unexpected error: {other}"),
    }
}

// -- WslcEngine -------------------------------------------------------

/// The `<subcmd> -f df -t tag --network=none [--no-cache] ctx` argument
/// order the engine build impls share — build networking is always
/// denied, `--no-cache` sits between the flags and the context dir, and
/// `bud` swaps the subcommand.
#[test]
fn image_build_args_place_no_cache_before_context() {
    assert_eq!(
        image_build_args("build", "df", "img:tag", "ctx", true),
        [
            "build",
            "-f",
            "df",
            "-t",
            "img:tag",
            "--network=none",
            "--no-cache",
            "ctx"
        ]
    );
    assert_eq!(
        image_build_args("bud", "df", "img:tag", "ctx", false),
        ["bud", "-f", "df", "-t", "img:tag", "--network=none", "ctx"]
    );
}

/// A stub CLI, removed with its directory when dropped.
struct CliStub(std::path::PathBuf);

impl std::ops::Deref for CliStub {
    type Target = std::path::Path;

    fn deref(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for CliStub {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
    }
}

/// A stub CLI printing `body`'s command output — `.cmd` on Windows
/// (std spawns batch files through cmd.exe), a shell script
/// elsewhere. The stub must live under an owner-only directory: an
/// ambient temp dir can inherit write grants to other named
/// principals, and the Caller-class override path resolution refuses
/// those — exactly as it refuses them for real operator overrides.
fn cli_stub(body: &str) -> CliStub {
    let dir = crate::fspriv::create_private_tempdir("cli-stub").unwrap();
    #[cfg(windows)]
    let (name, script) = ("stub.cmd", format!("{body}\r\n"));
    #[cfg(not(windows))]
    let (name, script) = ("stub.sh", format!("#!/bin/sh\n{body}\n"));
    let path = dir.join(name);
    std::fs::write(&path, script).unwrap();
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms).unwrap();
    }
    CliStub(path)
}

/// A wedged CLI is bounded, not waited on forever —
/// `is_available`/`resolve_engine` are sync callers, so the probe
/// polls `try_wait` and kills the child at the deadline rather than
/// parking on a hung process.
#[test]
fn bounded_cli_output_times_out_a_wedged_cli() {
    // timeout.exe needs a console stdin — the bounded spawn pipes it,
    // so the stub must wedge without reading input (ping's ~1s/send
    // interval gives a console-free hang on any Windows image).
    #[cfg(windows)]
    let stub = cli_stub("@ping -n 30 127.0.0.1 >nul");
    #[cfg(not(windows))]
    let stub = cli_stub("sleep 60");
    let started = std::time::Instant::now();
    let result = bounded_cli_output(stub.to_str().unwrap(), &["--version"]);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(20),
        "a wedged CLI must not stall the probe past its deadline"
    );
    match result {
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::TimedOut),
        Ok(out) => panic!("a wedged CLI must not answer: {out:?}"),
    }
}

/// The same bounded spawn returns a healthy CLI's answer — version
/// text on stdout, success status.
#[test]
fn bounded_cli_output_reads_the_answer() {
    #[cfg(windows)]
    let stub = cli_stub("@echo wslc 3.0.1.0");
    #[cfg(not(windows))]
    let stub = cli_stub("echo wslc 3.0.1.0");
    let out = bounded_cli_output(stub.to_str().unwrap(), &["--version"]).expect("the stub answers");
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("wslc 3.0.1.0"));
}

/// The driver exits after spawning a process that retains stderr. A
/// partial (even empty) inventory must not be accepted at the deadline.
#[test]
fn removal_probe_honors_deadline_through_inherited_pipes() {
    use std::time::{Duration, Instant};
    const CASE: &str = "MCP_WRIT_TEST_REMOVAL_PIPE_CASE";
    const ROOT: &str = "MCP_WRIT_TEST_REMOVAL_PIPE_ROOT";
    let args = [
        "--exact",
        "container::engine::tests::removal_probe_honors_deadline_through_inherited_pipes",
        "--nocapture",
    ];
    let worker = || StdCommand::new(crate::testutil::current_test_exe());
    match std::env::var(CASE).as_deref() {
        Ok("driver") => {
            let _holder = worker()
                .args(args)
                .env(CASE, "hold")
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap();
            std::process::exit(0);
        }
        Ok("hold") => {
            let root = std::path::PathBuf::from(std::env::var_os(ROOT).unwrap());
            std::fs::write(root.join("ready"), "").unwrap();
            let limit = Instant::now() + Duration::from_secs(10);
            while !root.join("release").is_file() && Instant::now() < limit {
                std::thread::sleep(Duration::from_millis(10));
            }
            std::fs::write(root.join("done"), "").unwrap();
            // The parent closed the pipes; do not let the test harness print to them.
            std::process::exit(0);
        }
        _ => {}
    }
    let root = tempfile::tempdir().unwrap();
    let mut cmd = worker();
    cmd.env(CASE, "driver").env(ROOT, root.path());
    let start = Instant::now();
    let result = removal_cli_output(cmd, &args, start + Duration::from_secs(2));
    let elapsed = start.elapsed();
    let held = root.path().join("ready").is_file() && !root.path().join("done").exists();
    std::fs::write(root.path().join("release"), "").unwrap();
    let limit = Instant::now() + Duration::from_secs(5);
    while held && !root.path().join("done").is_file() && Instant::now() < limit {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        held && root.path().join("done").is_file(),
        "holder ran and stopped"
    );
    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    assert!(
        elapsed < Duration::from_secs(4),
        "deadline was extended: {elapsed:?}"
    );
}

#[cfg(windows)]
#[test]
fn removal_probe_times_out_with_a_pending_synchronous_stderr_write() {
    use std::io::Write;
    use std::os::windows::io::AsHandle;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    const ROOT: &str = "MCP_WRIT_SYNC_PIPE_ROOT";
    const STAGE: &str = "MCP_WRIT_SYNC_PIPE_STAGE";
    let args = [
        "--exact",
        "container::engine::tests::removal_probe_times_out_with_a_pending_synchronous_stderr_write",
        "--nocapture",
    ];
    let stage = std::env::var(STAGE);
    if stage.is_err() {
        // A synchronous Windows pipe call has no in-process timeout. Supervise
        // the measuring process independently of both peeks and the writer.
        let mut measure = StdCommand::new(crate::testutil::current_test_exe())
            .args(args)
            .env(STAGE, "measure")
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            if let Some(status) = measure.try_wait().unwrap() {
                assert!(status.success(), "pipe measurement failed: {status}");
                return;
            }
            if Instant::now() >= deadline {
                let _ = measure.kill();
                let _ = measure.wait();
                panic!("pipe measurement exceeded the external watchdog deadline");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    if let Some(root) = std::env::var_os(ROOT) {
        let root = std::path::PathBuf::from(root);
        if stage.as_deref() == Ok("driver") {
            let _writer = StdCommand::new(crate::testutil::current_test_exe())
                .args(args)
                .env(STAGE, "writer")
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            // The driver's exit is the condition under test; its descendant
            // owns stderr until the parent releases the last reader.
            std::process::exit(0);
        } else {
            // The large synchronous write cannot complete before a reader
            // drains the pipe. Abort this fixture if the probe itself stalls.
            std::thread::spawn(|| {
                std::thread::sleep(Duration::from_secs(10));
                std::process::exit(2);
            });
            let _ = std::io::stderr().lock().write_all(&vec![b'w'; 1024 * 1024]);
            std::fs::write(root.join("write-returned"), []).unwrap();
        }
        std::process::exit(0);
    }
    let reaper = ProbeReaper::shared().unwrap();
    let root = tempfile::tempdir().unwrap();
    let mut child = StdCommand::new(crate::testutil::current_test_exe())
        .args(args)
        .env(ROOT, root.path())
        .env(STAGE, "driver")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pipe = child.stderr.as_ref().unwrap();
    // Keep the read end alive after collection returns. Closing this handle
    // below releases the pending write, independently of the probe deadline.
    let held_reader = pipe.as_handle().try_clone_to_owned().unwrap();
    let setup = Instant::now();
    let setup_deadline = setup + Duration::from_secs(5);
    let mut max_peek = Duration::ZERO;
    loop {
        let peek = Instant::now();
        let available = ready_pipe_bytes(pipe, 1).unwrap();
        max_peek = max_peek.max(peek.elapsed());
        if available == Some(1) {
            break;
        }
        assert!(
            Instant::now() < setup_deadline,
            "writer never entered the pipe"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        max_peek < Duration::from_secs(1),
        "setup peek: {max_peek:?}"
    );
    let setup_elapsed = setup.elapsed();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "driver failed: {status}");
            break;
        }
        assert!(Instant::now() < setup_deadline, "driver did not exit");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!root.path().join("write-returned").exists());
    let start = Instant::now();
    let result = collect_removal_output(child, start + Duration::from_millis(20), reaper);
    let elapsed = start.elapsed();
    eprintln!("setup {setup_elapsed:?}, longest setup peek {max_peek:?}, collection {elapsed:?}");
    let still_pending = !root.path().join("write-returned").exists();
    drop(held_reader);
    let end = Instant::now() + Duration::from_secs(3);
    while !root.path().join("write-returned").exists() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(still_pending && root.path().join("write-returned").exists());
    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    assert!(
        elapsed < Duration::from_secs(1),
        "deadline was extended: {elapsed:?}"
    );
}

#[test]
fn probe_reaper_does_not_wait_for_a_child_past_its_deadline() {
    use std::time::{Duration, Instant};
    const ROOT: &str = "MCP_WRIT_TEST_DELAYED_REAP";
    if let Some(root) = std::env::var_os(ROOT) {
        let root = std::path::PathBuf::from(root);
        std::fs::write(root.join("ready"), []).unwrap();
        let limit = Instant::now() + Duration::from_secs(10);
        while !root.join("release").exists() && Instant::now() < limit {
            std::thread::sleep(Duration::from_millis(5));
        }
        std::fs::write(root.join("done"), []).unwrap();
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let reaper = ProbeReaper::shared().unwrap();
    let child = StdCommand::new(crate::testutil::current_test_exe())
        .args([
            "--exact",
            "container::engine::tests::probe_reaper_does_not_wait_for_a_child_past_its_deadline",
        ])
        .env(ROOT, dir.path())
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let wait_for = |name: &str| {
        let limit = Instant::now() + Duration::from_secs(5);
        while !dir.path().join(name).exists() {
            assert!(Instant::now() < limit, "fixture did not reach {name}");
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    wait_for("ready");
    let pid = child.id();
    let pending = || {
        reaper
            .children
            .lock()
            .unwrap()
            .iter()
            .any(|child| child.id() == pid)
    };
    let start = Instant::now();
    reaper.reap_by(child, start + Duration::from_millis(30));
    let elapsed = start.elapsed();
    assert!(!dir.path().join("done").exists());
    assert!(pending(), "the reaper still owns the live child");
    std::fs::write(dir.path().join("release"), []).unwrap();
    wait_for("done");
    let limit = Instant::now() + Duration::from_secs(5);
    while pending() {
        assert!(Instant::now() < limit, "the exited child was not reaped");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(elapsed < Duration::from_secs(1), "reap took {elapsed:?}");
}

#[test]
fn removal_probe_rejects_partial_output_and_expired_deadlines() {
    use std::io::Write;
    use std::time::{Duration, Instant};
    const PAYLOAD: &str = "MCP_WRIT_TEST_REMOVAL_PROBE_BYTES";
    if let Some(bytes) = std::env::var_os(PAYLOAD) {
        let count: usize = bytes.to_str().unwrap().parse().unwrap();
        std::io::stderr()
            .lock()
            .write_all(&vec![b'x'; count])
            .unwrap();
        std::process::exit(0);
    }
    let expired = removal_cli_output(
        StdCommand::new("missing-mcp-writ-removal-probe"),
        &[],
        Instant::now(),
    )
    .unwrap_err();
    assert_eq!(expired.kind(), std::io::ErrorKind::TimedOut);

    let exe = crate::testutil::current_test_exe();
    let probe = |count: usize| {
        let mut cmd = StdCommand::new(&exe);
        cmd.env(PAYLOAD, count.to_string());
        removal_cli_output(
            cmd,
            &[
                "--exact",
                "container::engine::tests::removal_probe_rejects_partial_output_and_expired_deadlines",
                "--nocapture",
            ],
            Instant::now() + Duration::from_secs(5),
        )
    };
    let out = probe(65_535).unwrap();
    assert!(out.status.success());
    assert_eq!(out.stderr, vec![b'x'; 65_535]);
    let overflow = probe(65_536).unwrap_err();
    assert_eq!(overflow.kind(), std::io::ErrorKind::InvalidData);
}

/// A stub `wslc` CLI answering `--version` with `wslc <ver>` —
/// the fixture ignores every argument.
fn wslc_stub(version: &str) -> CliStub {
    #[cfg(windows)]
    let body = format!("@echo wslc {version}");
    #[cfg(not(windows))]
    let body = format!("echo wslc {version}");
    cli_stub(&body)
}

/// Explicit-only resolution: the stub answering the validated line
/// resolves to a wslc engine whose identity is `wslc` while the
/// spawned program is the resolved path — never an auto-pick.
#[test]
fn resolve_engine_wslc_resolves_the_validated_line() {
    let _env = crate::warden::lock_process_env();
    if !crate::trusted_path::ambient_temp_passes_caller("wslc-engine") {
        return;
    }
    let stub = wslc_stub("3.0.1.0");
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::set_var(crate::container::windows_probe::WSLC_EXE_ENV, &*stub);
    }
    let engine = resolve_engine(Some(EngineKind::Wslc)).expect("the validated-line stub resolves");
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::remove_var(crate::container::windows_probe::WSLC_EXE_ENV);
    }
    assert_eq!(engine.name(), "wslc");
    // Driver-path validation returns the canonical spelling — tempdirs
    // may sit behind a symlinked component (macOS /var → /private/var)
    // or an 8.3 short name (Windows RUNNER~1 → runneradmin).
    let canonical_stub = stub.canonicalize().unwrap();
    assert_eq!(engine.program(), canonical_stub.to_string_lossy().as_ref());
    assert_eq!(engine.interrupt_signal(), Some("SIGINT"));
    assert!(engine.is_available());
}

/// A version off the validated line is an Unsupported refusal —
/// never a silent launch on an unverified contract.
#[test]
fn resolve_engine_wslc_refuses_an_unvalidated_version() {
    let _env = crate::warden::lock_process_env();
    if !crate::trusted_path::ambient_temp_passes_caller("wslc-engine") {
        return;
    }
    for version in ["2.9.3.0", "3.1.0.0", "4.0.0.0", "3.0.0.0"] {
        let stub = wslc_stub(version);
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            std::env::set_var(crate::container::windows_probe::WSLC_EXE_ENV, &*stub);
        }
        let result = resolve_engine(Some(EngineKind::Wslc));
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            std::env::remove_var(crate::container::windows_probe::WSLC_EXE_ENV);
        }
        match result {
            Err(EngineError::Unsupported(msg)) => {
                assert!(msg.contains("wslc"), "version {version}: {msg}");
                assert!(msg.contains("3.0"), "names the validated line: {msg}");
            }
            Ok(_) => panic!("version {version} must not resolve"),
            Err(other) => panic!("version {version}: expected Unsupported, got: {other}"),
        }
    }
}

/// No resolvable wslc is a distinct NotAvailable — the binary is
/// absent, not unsupported; the refusal is never a substitute
/// engine.
#[test]
fn resolve_engine_wslc_absent_is_not_available() {
    let _env = crate::warden::lock_process_env();
    // The override naming a missing file reads as absent — and
    // overrides the stock install path, so the refusal is
    // deterministic on every host.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::set_var(
            crate::container::windows_probe::WSLC_EXE_ENV,
            r"C:\definitely-not-present\wslc.exe",
        );
    }
    let result = resolve_engine(Some(EngineKind::Wslc));
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::remove_var(crate::container::windows_probe::WSLC_EXE_ENV);
    }
    match result {
        Err(EngineError::NotAvailable(msg)) => {
            assert!(msg.contains("wslc"), "got: {msg}");
        }
        Ok(_) => panic!("an absent wslc must not resolve"),
        Err(other) => panic!("expected NotAvailable, got: {other}"),
    }
}

/// The wslc run-dialect pins: `--pull never` (a launch never
/// fetches — pull progress on stdout would corrupt the wire) and
/// an owned `--name`, spliced after `--no-healthcheck` and before
/// the env-clear list; spec options and the image keep their tail
/// positions.
#[test]
fn wslc_run_prefix_pins_pull_and_name() {
    let prefix = [
        "--pull".to_string(),
        "never".to_string(),
        "--name".to_string(),
        "unit-1".to_string(),
    ];
    let args = container_run_args_ext(&prefix, &["-e".to_string(), "K=V".to_string()], "img");
    assert_eq!(
        &args[..8],
        &[
            "run",
            "-i",
            "--rm",
            "--no-healthcheck",
            "--pull",
            "never",
            "--name",
            "unit-1"
        ]
    );
    assert_eq!(args[8], "-e");
    assert_eq!(args[9], "MCP_WRIT_ENV=");
    assert_eq!(args.last().unwrap(), "img");
    let env_pos = args.iter().position(|a| a == "K=V").unwrap();
    let cid_pos = args.iter().position(|a| a == "--pull").unwrap();
    assert!(env_pos > cid_pos, "spec options stay after the pins");
}

/// `wslc info --format json` — the `Server` member is the
/// session-manager signature; the substrate OS is linux by
/// construction, and a blob without `Server` claims nothing.
#[test]
fn engine_info_os_recognizes_wslc_server_shape() {
    let info = r#"{"Client":{"Version":"3.0.1.0"},"Server":{"SessionManagerVersion":"3.0.1","Sessions":[]}}"#;
    assert_eq!(
        engine_info_os("wslc", info),
        Some(crate::execution::TargetOs::Linux)
    );
    // A foreign CLI's docker-shaped blob is not the wslc answer.
    assert_eq!(engine_info_os("wslc", r#"{"OSType":"linux"}"#), None);
    assert_eq!(engine_info_os("wslc", "not json"), None);
}

/// `is_available` re-runs the version probe+gate: a stub on the
/// line answers true; an old line, a garbage answer, or a missing
/// binary answers false.
#[test]
fn wslc_is_available_reprobes_the_validated_line() {
    let good = wslc_stub("3.0.2.0");
    assert!(WslcEngine::for_test(good.to_str().unwrap()).is_available());
    let old = wslc_stub("2.4.12.0");
    assert!(!WslcEngine::for_test(old.to_str().unwrap()).is_available());
    assert!(!WslcEngine::for_test(r"C:\no\wslc.exe").is_available());
}

#[test]
fn resolve_engine_unavailable_returns_not_available() {
    // At least one of these engines is likely unavailable in the test env.
    // Verify that NotAvailable is returned (not a panic or wrong variant).
    let kinds = [EngineKind::Docker, EngineKind::Podman, EngineKind::Buildah];
    for kind in kinds {
        let result = resolve_engine(Some(kind));
        match &result {
            Ok(engine) => {
                // Engine is installed; verify it reports available
                assert!(engine.is_available());
            }
            Err(EngineError::NotAvailable(name)) => {
                assert!(!name.is_empty(), "engine name in error should not be empty");
            }
            Err(other) => panic!("expected Ok or NotAvailable for {kind:?}, got: {other}"),
        }
    }
}

// -- EngineError display --------------------------------------------------

#[test]
fn engine_error_display() {
    let err = EngineError::NotFound;
    assert_eq!(err.to_string(), "no container engine found on PATH");

    let err = EngineError::CommandFailed {
        engine: "docker".into(),
        message: "exit code 1".into(),
    };
    assert!(err.to_string().contains("docker"));
    assert!(err.to_string().contains("exit code 1"));

    let err = EngineError::UnknownKind("runc".into());
    assert!(err.to_string().contains("runc"));

    let err = EngineError::Unsupported("not implemented".into());
    assert!(err.to_string().contains("not implemented"));

    let err = EngineError::NotAvailable("podman".into());
    assert!(err.to_string().contains("podman"));
    assert!(err.to_string().contains("not available"));
}

// -- is_available does not panic ------------------------------------------

#[test]
fn is_available_does_not_panic() {
    // Verify the function runs without panicking, regardless of CLI presence
    let _ = DockerEngine::for_test("docker").is_available();
    let _ = PodmanEngine::for_test("podman").is_available();
    let _ = BuildahEngine::for_test("buildah").is_available();
}

// -- Trusted driver resolution (F5/F6) --------------------------------------

/// A caller-owned PATH hit is not administrator provenance — the
/// default `Admin` class refuses it outright, before the binary ever
/// executes (the scan's exact scenario: a fake driver in a
/// caller-writable dir must never run as the isolation boundary's
/// setup tool). The explicit unsafe opt-out restores the
/// pre-hardening `Caller` class and binds the hit, and an explicit
/// `MCP_WRIT_<NAME>_EXE` override binds under the caller class too —
/// both are operator intent, never ambient PATH behavior.
#[cfg(unix)]
#[test]
fn resolve_cli_refuses_a_caller_managed_path_hit_by_default() {
    use std::os::unix::fs::PermissionsExt;
    let _env = crate::warden::lock_process_env();
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("mcpwrit-fake-docker");
    std::fs::write(&exe, "#!/bin/sh\necho fake\n").unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    let old_path = std::env::var_os("PATH").unwrap_or_default();
    let mut split: Vec<std::path::PathBuf> = std::env::split_paths(&old_path).collect();
    split.insert(0, dir.path().to_path_buf());
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::set_var("PATH", std::env::join_paths(&split).unwrap());
    }
    let result = crate::trusted_path::resolve_cli("mcpwrit-fake-docker");
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::set_var("PATH", &old_path);
    }
    if !crate::fspriv::running_as_root() {
        result.expect_err("a caller-owned PATH hit must refuse under Admin");
    }
    // Under euid 0 the outcome is environment-dependent: the caller-owned
    // leaf is root-owned, but an ancestor like a world-writable /tmp is
    // still an Admin gap — so no assertion is meaningful for root.
    // The unsafe development opt-out binds the same hit under the
    // caller class — never silently, always the operator's choice.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::set_var(crate::trusted_path::ALLOW_REPLACEABLE_DRIVERS_ENV, "1");
        std::env::set_var("PATH", std::env::join_paths(&split).unwrap());
    }
    let resolved = crate::trusted_path::resolve_cli("mcpwrit-fake-docker");
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::remove_var(crate::trusted_path::ALLOW_REPLACEABLE_DRIVERS_ENV);
        std::env::set_var("PATH", &old_path);
    }
    let bound = resolved.expect("the unsafe opt-out binds a caller-managed hit");
    assert_eq!(bound.path(), exe.canonicalize().unwrap().as_path());
    assert!(bound.path().is_absolute());
}

/// An explicit `MCP_WRIT_<NAME>_EXE` override supplies the driver path
/// — it replaces PATH resolution entirely and binds under the caller
/// class (the setter already controls the process's files).
#[cfg(unix)]
#[test]
fn resolve_cli_binds_the_explicit_override_path() {
    use std::os::unix::fs::PermissionsExt;
    let _env = crate::warden::lock_process_env();
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("mcpwrit-override-tool");
    std::fs::write(&exe, "#!/bin/sh\necho fake\n").unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::set_var("MCP_WRIT_MCPWRIT-OVERRIDE-TOOL_EXE", &exe);
    }
    let resolved = crate::trusted_path::resolve_cli("mcpwrit-override-tool");
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::remove_var("MCP_WRIT_MCPWRIT-OVERRIDE-TOOL_EXE");
    }
    let bound = resolved.expect("an explicit override path binds");
    assert_eq!(bound.path(), exe.canonicalize().unwrap().as_path());
}

/// The same-name shadow is the attack: a  in a world-writable
/// (non-sticky) directory is rejected outright — resolution never
/// falls through to the next PATH entry to find a "better" hit.
#[cfg(unix)]
#[test]
fn resolve_cli_refuses_a_shadow_in_a_world_writable_dir() {
    use std::os::unix::fs::PermissionsExt;
    let _env = crate::warden::lock_process_env();
    let shadow_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(shadow_dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
    let shadow = shadow_dir.path().join("mcpwrit-shadowed-tool");
    std::fs::write(&shadow, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&shadow, std::fs::Permissions::from_mode(0o755)).unwrap();
    // A *valid* hit sits later on PATH: the refusal must not reach it.
    let good_dir = tempfile::tempdir().unwrap();
    let good = good_dir.path().join("mcpwrit-shadowed-tool");
    std::fs::write(&good, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o755)).unwrap();
    let old_path = std::env::var_os("PATH").unwrap_or_default();
    let mut split: Vec<std::path::PathBuf> = std::env::split_paths(&old_path).collect();
    split.insert(0, shadow_dir.path().to_path_buf());
    split.insert(1, good_dir.path().to_path_buf());
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::set_var("PATH", std::env::join_paths(&split).unwrap());
    }
    let result = crate::trusted_path::resolve_cli("mcpwrit-shadowed-tool");
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::set_var("PATH", &old_path);
    }
    let err = result.expect_err("a world-writable shadow dir must refuse");
    assert!(err.contains("mcpwrit-shadowed-tool"), "{err}");
}

/// A resolved path is not the whole identity — the version answer
/// must name the tool. A binary that answers as a different program
/// (or not at all) is not the driver its filename claims.
#[test]
fn version_answers_as_binds_the_program_identity() {
    #[cfg(unix)]
    let out = |text: &str| {
        use std::os::unix::process::ExitStatusExt;
        std::process::Output {
            status: std::process::ExitStatus::from_raw(0),
            stdout: text.as_bytes().to_vec(),
            stderr: Vec::new(),
        }
    };
    #[cfg(windows)]
    let out = |text: &str| {
        use std::os::windows::process::ExitStatusExt;
        std::process::Output {
            status: std::process::ExitStatus::from_raw(0),
            stdout: text.as_bytes().to_vec(),
            stderr: Vec::new(),
        }
    };
    assert!(version_answers_as(
        &out("Docker version 28.4.0, build abc"),
        "docker"
    ));
    assert!(version_answers_as(&out("podman version 5.4.0"), "podman"));
    assert!(version_answers_as(
        &out("buildah version 1.40.1"),
        "buildah"
    ));
    assert!(version_answers_as(&out("container 1.5.0"), "container"));
    // A different tool's answer does not pass as the resolved driver.
    assert!(!version_answers_as(&out("containerd v2.0.0"), "container"));
    assert!(!version_answers_as(&out("podman version 5.4.0"), "docker"));
    assert!(!version_answers_as(&out(""), "docker"));
}

//! Apple container backend unit tests.

use super::prereq::{
    ApplePrereq, kernel_detail, macos_major, parse_system_status, parse_version, probe_with,
};
use super::*;
use crate::stop_signal::INTERRUPT;

// Exercise the real create/inspect/start commands and session driver on every
// host. The fixture only manages a marker in this test's temporary directory.
fn launch_fixture(dir: &std::path::Path) -> (AppleContainerBackend, LaunchSpec) {
    let exe = dir.join(format!("container{}", std::env::consts::EXE_SUFFIX));
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/apple_container/mock_cli.rs");
    let compiler = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let output = std::process::Command::new(compiler)
        .arg("--edition=2024")
        .arg(source)
        .arg("-o")
        .arg(&exe)
        .output()
        .expect("compile mock Apple CLI");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let engine = AppleContainerEngine {
        exe: crate::trusted_path::BoundDriver::for_test(exe.to_str().unwrap()),
    };
    let mut launch = spec("local-image");
    launch.authorized_image_digest = Some(format!("sha256:{}", "a".repeat(64)));
    launch.unit_name = Some("owned-unit".into());
    (AppleContainerBackend::new(Box::new(engine)), launch)
}

#[tokio::test]
async fn short_lived_workloads_relay_stdout_and_actual_exit_code() {
    use tokio::io::AsyncReadExt;
    let dir = tempfile::tempdir().unwrap();
    let (backend, mut launch) = launch_fixture(dir.path());
    let cidfile = dir.path().join("cid");
    launch.unit_id_file = Some(cidfile.clone());
    for (code, expected, reloaded) in [
        (0, "workload output", false),
        (7, "workload output", true),
        (0, "", true),
        (1, "", false),
    ] {
        let reload_marker = dir.path().join("reloaded");
        if reloaded {
            std::fs::write(&reload_marker, []).unwrap();
        } else {
            let _ = std::fs::remove_file(reload_marker);
        }
        if code == 7 {
            for marker in ["first-inspect-error", "second-inspect-error"] {
                std::fs::write(dir.path().join(marker), []).unwrap();
            }
        }
        if expected.is_empty() {
            std::fs::write(dir.path().join("silent"), []).unwrap();
        }
        std::fs::write(dir.path().join("exit-code"), code.to_string()).unwrap();
        let mut handle = backend
            .launch(&launch)
            .await
            .expect("launch attached workload");
        // The verified id remains authoritative if the cidfile later changes.
        std::fs::write(&cidfile, "another-unit").unwrap();
        let (out, mut captured) = tokio::io::duplex(128);
        let result = super::super::drive_session_io(
            handle.as_mut(),
            tokio::io::empty(),
            out,
            std::future::pending(),
        )
        .await
        .unwrap();
        assert_eq!(result, super::super::SessionEnd::Exited(code));
        let mut text = String::new();
        captured.read_to_string(&mut text).await.unwrap();
        assert_eq!(text.trim_end(), expected);
        assert!(!dir.path().join("second-inspect-error").exists());
        assert!(!dir.path().join("unit").exists());
    }
    std::fs::write(dir.path().join("start-error"), []).unwrap();
    assert!(
        matches!(backend.launch(&launch).await, Err(BackendError::LaunchFailed(s))
        if s.contains("before guest startup"))
    );
    assert!(!dir.path().join("unit").exists());
}

async fn wait_for_marker(path: &std::path::Path) {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while !path.exists() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("mock Apple CLI reached the expected stage");
}

#[tokio::test]
async fn cancelling_create_or_verification_removes_the_unit_without_starting_it() {
    let dir = tempfile::tempdir().unwrap();
    let (backend, launch) = launch_fixture(dir.path());
    let backend = std::sync::Arc::new(backend);
    let launch = std::sync::Arc::new(launch);
    for stage in ["create", "inspect"] {
        std::fs::write(dir.path().join("pause"), stage).unwrap();
        let task = tokio::spawn({
            let backend = backend.clone();
            let launch = launch.clone();
            async move { backend.launch(&launch).await }
        });
        wait_for_marker(&dir.path().join("paused")).await;
        task.abort();
        assert!(matches!(task.await, Err(e) if e.is_cancelled()));
        let mut drain =
            tokio::task::spawn_blocking(super::super::oci::wait_for_pending_unit_removals);
        if stage == "create" {
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(100), &mut drain)
                    .await
                    .is_err()
            );
        }
        std::fs::remove_file(dir.path().join("pause")).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(15), drain)
            .await
            .unwrap()
            .unwrap();
        assert!(dir.path().join("absence-confirmed").exists());
        assert!(dir.path().join("removed").exists());
        assert!(!dir.path().join("unit").exists());
        assert!(!dir.path().join("started").exists());
        std::fs::remove_file(dir.path().join("paused")).unwrap();
        std::fs::remove_file(dir.path().join("removed")).unwrap();
        std::fs::remove_file(dir.path().join("absence-confirmed")).unwrap();
    }
}

#[tokio::test]
async fn dropping_a_live_attached_session_closes_the_cli_and_removes_the_unit() {
    use tokio::io::AsyncReadExt;
    let dir = tempfile::tempdir().unwrap();
    let (backend, launch) = launch_fixture(dir.path());
    std::fs::write(dir.path().join("pause"), "start").unwrap();
    let mut handle = backend.launch(&launch).await.unwrap();
    let mut stdio = handle.take_stdio().unwrap();
    wait_for_marker(&dir.path().join("paused")).await;
    drop(handle);
    let mut text = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        stdio.stdout.read_to_string(&mut text),
    )
    .await
    .expect("dropping the handle must end the attached client")
    .unwrap();
    assert_eq!(text.trim_end(), "workload output");
    wait_for_marker(&dir.path().join("absence-confirmed")).await;
    assert!(!dir.path().join("unit").exists());

    let mut interrupted = backend.launch(&launch).await.unwrap();
    assert!(!dir.path().join("absence-confirmed").exists());
    let end = super::super::drive_session_io(
        interrupted.as_mut(),
        tokio::io::empty(),
        tokio::io::sink(),
        std::future::ready(&INTERRUPT),
    )
    .await
    .unwrap();
    assert_eq!(end, super::super::SessionEnd::Interrupted(&INTERRUPT));
    assert!(dir.path().join("absence-confirmed").exists());
    assert!(!dir.path().join("unit").exists());
}

#[test]
fn stopped_unit_requires_a_recorded_start_date() {
    for invalid in ["null", "true", "3", r#""""#, r#""invalid""#] {
        let record = format!(r#"[{{"status":{{"state":"stopped","startedDate":{invalid}}}}}]"#);
        assert_ne!(was_started(record.as_bytes()), Some(true));
    }
}

#[test]
fn refused_attached_start_reports_failure_and_cleanup_outlives_the_runtime() {
    let dir = tempfile::tempdir().unwrap();
    let (backend, launch) = launch_fixture(dir.path());
    let marker = |name| dir.path().join(name);
    std::fs::write(marker("start-error"), []).unwrap();
    std::fs::write(marker("rm-error-once"), []).unwrap();
    std::fs::write(marker("rm-error-twice"), []).unwrap();
    std::fs::write(marker("pause"), "rm").unwrap();
    let (result, recv) = std::sync::mpsc::channel();
    let launched = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let outcome = rt.block_on(backend.launch(&launch));
        drop(rt);
        result.send(outcome.err()).unwrap();
    });
    let failure = recv.recv_timeout(std::time::Duration::from_secs(5));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(wait_for_marker(&marker("paused")));
    assert_eq!(std::fs::read_to_string(marker("paused")).unwrap(), "rm");
    assert!(marker("unit").exists());
    assert!(!marker("removed").exists());
    assert!(!marker("rm-error-twice").exists());
    std::fs::remove_file(marker("pause")).unwrap();
    launched.join().unwrap();
    assert!(
        matches!(failure.unwrap(), Some(BackendError::CleanupFailed(s))
        if s.contains("before guest startup") && s.contains("could not be proven gone"))
    );
    rt.block_on(wait_for_marker(&marker("absence-confirmed")));
    assert!(!marker("started").exists());
    assert!(!marker("unit").exists());
}

fn spec(image: &str) -> LaunchSpec {
    LaunchSpec {
        isolation: IsolationKind::AppleContainer,
        image: Some(image.to_string()),
        authorized_image_digest: None,
        command: None,
        guest_os: TargetOs::Linux,
        guest_arch: TargetArch::host(),
        image_os_version: None,
        shares: Vec::new(),
        env: Vec::new(),
        unit_id_file: None,
        unit_name: None,
        allow_ptrace: false,
    }
}

/// A canned driver for probe tests: a name plus the
/// `system status` JSON (or error) it returns. Every other engine
/// method is unreachable — the probe must stay read-only.
struct StubEngine {
    name: &'static str,
    info: Result<String, EngineError>,
}

impl StubEngine {
    fn container(status_json: &str) -> Self {
        Self {
            name: APPLE_CLI,
            info: Ok(status_json.to_string()),
        }
    }
}

impl ContainerEngine for StubEngine {
    fn name(&self) -> &str {
        self.name
    }
    fn build<'a>(
        &'a self,
        _d: &'a str,
        _t: &'a str,
        _c: &'a str,
        _n: bool,
    ) -> BoxFuture<'a, Result<(), EngineError>> {
        unreachable!("the apple probe never builds")
    }
    fn inspect<'a>(&'a self, _i: &'a str) -> BoxFuture<'a, Result<String, EngineError>> {
        unreachable!("the apple probe never inspects")
    }
    fn tag<'a>(&'a self, _s: &'a str, _t: &'a str) -> BoxFuture<'a, Result<(), EngineError>> {
        unreachable!("the apple probe never tags")
    }
    fn remove_image<'a>(&'a self, _i: &'a str) -> BoxFuture<'a, Result<(), EngineError>> {
        unreachable!("the apple probe never removes images")
    }
    fn info<'a>(&'a self) -> BoxFuture<'a, Result<String, EngineError>> {
        let info = match &self.info {
            Ok(s) => Ok(s.clone()),
            Err(_) => Err(EngineError::CommandFailed {
                engine: self.name.to_string(),
                message: "stub info failure".to_string(),
            }),
        };
        Box::pin(async move { info })
    }
    fn run<'a>(
        &'a self,
        _i: &'a str,
        _a: &'a [&'a str],
        _s: bool,
    ) -> BoxFuture<'a, Result<tokio::process::Child, EngineError>> {
        unreachable!("check() refusals happen before launch")
    }
    fn is_available(&self) -> bool {
        true
    }
}

/// A `container system status` record in the validated shape; each
/// field is injectable so the probe's gates are exercised one at a
/// time.
fn system_status(
    status: &str,
    server_app: &str,
    client_v: &str,
    server_v: &str,
    arch: &str,
    os: &str,
) -> String {
    format!(
        r#"{{"client":{{"appName":"container","version":"{client_v}"}},
             "server":{{"appName":"{server_app}","version":"{server_v}"}},
             "host":{{"architecture":"{arch}","operatingSystem":"{os}","cpus":8}},
             "status":"{status}"}}"#
    )
}

/// The validated status record — all gates pass.
fn good_status() -> String {
    system_status(
        "running",
        APPLE_SERVER_APP,
        "1.5.0",
        "1.5.0",
        "arm64",
        "Version 26.6.2 (Build 25G83)",
    )
}

/// A `system property list` record with a guest kernel.
fn props_with_kernel() -> BoxFuture<'static, Result<String, EngineError>> {
    Box::pin(async {
        Ok(r#"{"kernel":{"binaryPath":"opt/kata/share/kata-containers/vmlinux-6.18.35-197-debug","digest":"sha256:8736c054"},"container":{"cpus":4,"memory":"1gb"}}"#.to_string())
    })
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn props_failed() -> BoxFuture<'static, Result<String, EngineError>> {
    Box::pin(async {
        Err(EngineError::CommandFailed {
            engine: APPLE_CLI.to_string(),
            message: "stub properties failure".to_string(),
        })
    })
}

// -- small parsers ---------------------------------------------------

#[test]
fn unit_image_digest_reads_the_recorded_image_descriptor() {
    // Apple 1.5 records the image reference descriptor here. For an
    // unchanged multi-platform image this is the OCI index digest —
    // the same digest level `container image inspect` reports at
    // `configuration.descriptor.digest` — not the selected arm64
    // manifest digest.
    let json = r#"[{"configuration":{"image":{"descriptor":{"digest":"sha256:index","mediaType":"application/vnd.oci.image.index.v1+json"}}}}]"#;
    assert_eq!(unit_image_digest(json).as_deref(), Some("sha256:index"));
    assert_eq!(unit_image_digest("[]"), None);
    assert_eq!(unit_image_digest("not json"), None);
}

#[test]
fn version_parses_dotted_and_rejects_garbage() {
    assert_eq!(parse_version("1.5.0"), Some((1, 5)));
    assert_eq!(parse_version("1.10.2"), Some((1, 10)));
    assert_eq!(parse_version("2.0"), Some((2, 0)));
    assert_eq!(parse_version(""), None);
    assert_eq!(parse_version("release"), None);
    assert_eq!(parse_version("1"), None);
}

#[test]
fn macos_major_reads_version_token() {
    assert_eq!(macos_major("Version 26.6.2 (Build 25G83)"), Some(26));
    assert_eq!(macos_major("Version 15.7 (Build 24G222)"), Some(15));
    // Non-version strings carry no numeric version atom — the gate
    // refuses them as undeterminable rather than guessing.
    assert_eq!(macos_major("unknown"), None);
    // A bare build tag is not a version ("25G83" does not parse).
    assert_eq!(macos_major("Build 25G83"), None);
}

#[test]
fn system_status_parses_nested_members() {
    let status = parse_system_status(&good_status()).expect("parses");
    assert_eq!(status.status.as_deref(), Some("running"));
    assert_eq!(status.server_app.as_deref(), Some(APPLE_SERVER_APP));
    assert_eq!(status.client_version.as_deref(), Some("1.5.0"));
    assert_eq!(status.host_arch.as_deref(), Some("arm64"));
    assert_eq!(
        status.host_os.as_deref(),
        Some("Version 26.6.2 (Build 25G83)")
    );
}

#[test]
fn system_status_rejects_non_json() {
    let err = parse_system_status("not json").unwrap_err();
    assert_eq!(err.prereq, ApplePrereq::SystemProbe);
}

#[test]
fn kernel_detail_reads_path_and_digest() {
    let props = r#"{"kernel":{"binaryPath":"opt/kata/share/vmlinux","digest":"sha256:abc"}}"#;
    let (path, digest) = kernel_detail(props)
        .expect("valid properties json")
        .expect("kernel recorded");
    assert_eq!(path, "opt/kata/share/vmlinux");
    assert_eq!(digest, "sha256:abc");
}

#[test]
fn kernel_detail_missing_or_malformed() {
    assert!(kernel_detail("not json").is_err());
    assert_eq!(kernel_detail("{}").unwrap(), None);
    // A kernel entry without a digest is not usable evidence.
    assert_eq!(
        kernel_detail(r#"{"kernel":{"binaryPath":"vmlinux"}}"#).unwrap(),
        None
    );
}

// -- spec-shape refusals (run before any substrate probe) -------------

#[tokio::test]
async fn check_rejects_foreign_isolation() {
    let backend = AppleContainerBackend::new(Box::new(StubEngine::container("")));
    let mut spec = spec("img");
    spec.isolation = IsolationKind::Container;
    let err = backend.check(&spec).await.unwrap_err();
    match err {
        BackendError::Unsupported(msg) => assert!(msg.contains("container"), "got: {msg}"),
        other => panic!("expected Unsupported, got: {other}"),
    }
}

#[tokio::test]
async fn check_rejects_argv_only_workload() {
    let backend = AppleContainerBackend::new(Box::new(StubEngine::container("")));
    let mut spec = spec("img");
    spec.image = None;
    spec.command = Some(vec!["server".to_string()]);
    let err = backend.check(&spec).await.unwrap_err();
    match err {
        BackendError::Unsupported(msg) => {
            assert!(
                msg.contains("requires an image-defined workload"),
                "got: {msg}"
            )
        }
        other => panic!("expected the image-required refusal, got: {other}"),
    }
}

#[tokio::test]
async fn check_rejects_non_linux_guest() {
    let backend = AppleContainerBackend::new(Box::new(StubEngine::container("")));
    let mut spec = spec("img");
    spec.guest_os = TargetOs::Windows;
    let err = backend.check(&spec).await.unwrap_err();
    match err {
        BackendError::Unsupported(msg) => assert!(msg.contains("windows"), "got: {msg}"),
        other => panic!("expected Unsupported, got: {other}"),
    }
}

/// The VM's guest kernel is host-arch — a foreign-arch image is
/// refused (Rosetta translation is not the validated boundary)
/// rather than launched into emulation.
#[tokio::test]
async fn check_rejects_foreign_arch() {
    let backend = AppleContainerBackend::new(Box::new(StubEngine::container("")));
    let mut spec = spec("img");
    spec.guest_arch = match TargetArch::host() {
        TargetArch::Aarch64 => TargetArch::X86_64,
        _ => TargetArch::Aarch64,
    };
    let err = backend.check(&spec).await.unwrap_err();
    match err {
        BackendError::Unsupported(msg) => {
            assert!(msg.contains("Rosetta"), "got: {msg}")
        }
        other => panic!("expected Unsupported, got: {other}"),
    }
}

// -- prerequisite probe (stub engine; properties injected) ------------

/// On a non-macOS (or non-arm64) host every probe refuses at the
/// host gates — deterministic regardless of driver state.
#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
#[tokio::test]
async fn probe_refuses_non_apple_silicon_host() {
    let stub = StubEngine::container(&good_status());
    let err = probe_with(&stub, props_with_kernel()).await.unwrap_err();
    assert!(
        matches!(err.prereq, ApplePrereq::HostOs | ApplePrereq::HostArch),
        "got: {:?}",
        err.prereq
    );
}

/// Probe internals on macOS arm64 only — the host gates precede
/// them, so these assertions cannot run elsewhere.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod macos_probe {
    use super::*;

    #[tokio::test]
    async fn probe_passes_on_the_validated_shape() {
        let stub = StubEngine::container(&good_status());
        let detail = probe_with(&stub, props_with_kernel())
            .await
            .expect("probe passes");
        assert!(detail.contains("driver: container 1.5.0"), "got: {detail}");
        assert!(
            detail.contains(APPLE_RUNTIME_NAME),
            "the per-VM runtime is part of the evidence: {detail}"
        );
        assert!(detail.contains("sha256:8736c054"), "got: {detail}");
        assert!(detail.contains("vmlinux-6.18.35"), "got: {detail}");
    }

    #[tokio::test]
    async fn probe_refuses_foreign_driver() {
        let stub = StubEngine {
            name: "docker",
            info: Ok(good_status()),
        };
        let err = probe_with(&stub, props_with_kernel()).await.unwrap_err();
        assert_eq!(err.prereq, ApplePrereq::Driver);
        assert!(err.detail.contains("docker"), "got: {}", err.detail);
    }

    #[tokio::test]
    async fn probe_refuses_unprobeable_substrate() {
        let stub = StubEngine {
            name: APPLE_CLI,
            info: Err(EngineError::CommandFailed {
                engine: APPLE_CLI.to_string(),
                message: "apiserver unreachable".to_string(),
            }),
        };
        let err = probe_with(&stub, props_with_kernel()).await.unwrap_err();
        assert_eq!(err.prereq, ApplePrereq::SystemProbe);
        // A substrate that cannot be probed is a launch-path
        // failure, not an unsuitable-environment refusal.
        assert!(matches!(
            err.into_backend_error(),
            BackendError::LaunchFailed(_)
        ));
    }

    #[tokio::test]
    async fn probe_refuses_stopped_substrate() {
        let stub = StubEngine::container(&system_status(
            "stopped",
            APPLE_SERVER_APP,
            "1.5.0",
            "1.5.0",
            "arm64",
            "Version 26.6.2 (Build 25G83)",
        ));
        let err = probe_with(&stub, props_with_kernel()).await.unwrap_err();
        assert_eq!(err.prereq, ApplePrereq::SystemStopped);
        assert!(err.detail.contains("stopped"), "got: {}", err.detail);
        // A missing prerequisite is an unsuitable-environment
        // refusal (Unsupported), not a launch failure.
        assert!(matches!(
            err.into_backend_error(),
            BackendError::Unsupported(_)
        ));
    }

    #[tokio::test]
    async fn probe_refuses_foreign_apiserver_identity() {
        let stub = StubEngine::container(&system_status(
            "running",
            "dockerd",
            "1.5.0",
            "1.5.0",
            "arm64",
            "Version 26.6.2 (Build 25G83)",
        ));
        let err = probe_with(&stub, props_with_kernel()).await.unwrap_err();
        assert_eq!(err.prereq, ApplePrereq::Driver);
        assert!(err.detail.contains("dockerd"), "got: {}", err.detail);
    }

    #[tokio::test]
    async fn probe_refuses_foreign_host_arch() {
        let stub = StubEngine::container(&system_status(
            "running",
            APPLE_SERVER_APP,
            "1.5.0",
            "1.5.0",
            "x86_64",
            "Version 26.6.2 (Build 25G83)",
        ));
        let err = probe_with(&stub, props_with_kernel()).await.unwrap_err();
        assert_eq!(err.prereq, ApplePrereq::HostArch);
    }

    #[tokio::test]
    async fn probe_refuses_old_macos() {
        let stub = StubEngine::container(&system_status(
            "running",
            APPLE_SERVER_APP,
            "1.5.0",
            "1.5.0",
            "arm64",
            "Version 15.7 (Build 24G222)",
        ));
        let err = probe_with(&stub, props_with_kernel()).await.unwrap_err();
        assert_eq!(err.prereq, ApplePrereq::HostVersion);
        assert!(err.detail.contains("15"), "got: {}", err.detail);
    }

    #[tokio::test]
    async fn probe_refuses_unsupported_versions() {
        for v in ["0.9.0", "1.4.0", "1.6.0", "2.0.0", "garbage"] {
            let stub = StubEngine::container(&system_status(
                "running",
                APPLE_SERVER_APP,
                v,
                "1.5.0",
                "arm64",
                "Version 26.6.2 (Build 25G83)",
            ));
            let err = probe_with(&stub, props_with_kernel()).await.unwrap_err();
            assert_eq!(err.prereq, ApplePrereq::Version, "version {v}");
            assert!(err.detail.contains(v), "got: {}", err.detail);
        }
        // The apiserver's version gates identically, in both directions.
        for v in ["1.4.0", "1.6.1"] {
            let stub = StubEngine::container(&system_status(
                "running",
                APPLE_SERVER_APP,
                "1.5.0",
                v,
                "arm64",
                "Version 26.6.2 (Build 25G83)",
            ));
            let err = probe_with(&stub, props_with_kernel()).await.unwrap_err();
            assert_eq!(err.prereq, ApplePrereq::Version, "apiserver version {v}");
        }
        // Patch releases inside the validated minor line remain supported.
        let stub = StubEngine::container(&system_status(
            "running",
            APPLE_SERVER_APP,
            "1.5.2",
            "1.5.3",
            "arm64",
            "Version 26.6.2 (Build 25G83)",
        ));
        assert!(probe_with(&stub, props_with_kernel()).await.is_ok());
    }

    #[tokio::test]
    async fn probe_refuses_missing_guest_kernel() {
        let stub = StubEngine::container(&good_status());
        let no_kernel: BoxFuture<'static, Result<String, EngineError>> =
            Box::pin(async { Ok(r#"{"container":{"cpus":4}}"#.to_string()) });
        let err = probe_with(&stub, no_kernel).await.unwrap_err();
        assert_eq!(err.prereq, ApplePrereq::Kernel);
    }

    #[tokio::test]
    async fn probe_refuses_unprobeable_properties() {
        let stub = StubEngine::container(&good_status());
        let err = probe_with(&stub, props_failed()).await.unwrap_err();
        assert_eq!(err.prereq, ApplePrereq::SystemProbe);
    }
}

// -- run arguments ----------------------------------------------------

#[test]
fn run_args_use_the_apple_flag_set() {
    let args = apple_run_args(&[], "img");
    // The hardened contract is preserved — attached stdio, `--rm`
    // self-removal, cleared channel env. The runner `--entrypoint`
    // is not in this prefix: the spec options render it per guest
    // contract (the apple path is a Linux guest).
    assert_eq!(&args[..3], ["run", "-i", "--rm"]);
    assert_eq!(args.last().unwrap(), "img");
    assert!(args.iter().any(|a| a == "MCP_WRIT_ENV="));
    assert!(args.iter().any(|a| a == "MCP_WRIT_FAIL_ON="));
    assert!(args.iter().any(|a| a == "MCP_WRIT_LAUNCH_ID="));
    assert!(args.iter().any(|a| a == "MCP_WRIT_REPORT_OUT="));
    assert!(args.iter().any(|a| a == "MCP_WRIT_PROBE_LANDLOCK_ABI="));
    assert!(args.iter().any(|a| a == "MCP_WRIT_POLICY_PATH="));
    assert!(args.iter().any(|a| a == "MCP_WRIT_AUDIT_DIR="));
    assert!(args.iter().any(|a| a == "MCP_WRIT_TEMP_DIR="));
    assert!(args.iter().any(|a| a == "MCP_WRIT_POLICY_APPROVAL_SHA256="));
    // Docker-specific flags are not carried over: Apple's CLI has no
    // `--no-healthcheck`.
    assert!(
        !args.iter().any(|a| a == "--no-healthcheck"),
        "the apple flag set never borrows docker-only flags: {args:?}"
    );
}

#[test]
fn run_options_pin_platform_first() {
    let mut spec = spec("img");
    spec.shares.push(super::super::ShareMount {
        host: std::path::PathBuf::from("/tmp/policy.kdl"),
        guest: "/etc/mcp-secure/policy.kdl".to_string(),
        writable: false,
        pin: None,
    });
    spec.unit_id_file = Some(std::path::PathBuf::from("/tmp/u.id"));
    let options = run_options(&spec);
    // `--platform linux/<host-arch>` is the substrate selector — it
    // leads the option list so it can never be lost under the
    // shared spec options.
    assert_eq!(
        options[..2],
        [
            "--platform".to_string(),
            format!("linux/{}", TargetArch::host().oci_name())
        ]
    );
    assert!(
        options
            .iter()
            .any(|a| a == "/tmp/policy.kdl:/etc/mcp-secure/policy.kdl:ro"),
        "the fixture policy source must mount at its guest destination read-only: {options:?}"
    );
    assert!(options.iter().any(|a| a == "--cidfile"));
}

#[test]
fn apple_capabilities_declared() {
    let caps = AppleContainerBackend::new(Box::new(StubEngine::container(""))).capabilities();
    assert!(caps.oci_image && !caps.argv_command);
    assert!(caps.stdio_pipes && caps.terminate && caps.host_shares);
    assert_eq!(caps.host_os, &[TargetOs::MacOs]);
    assert_eq!(caps.guest_os, &[TargetOs::Linux]);
    assert_eq!(IsolationKind::AppleContainer.unit(), IsolationUnit::Vm);
    assert_eq!(
        IsolationKind::AppleContainer.substrate(),
        crate::execution::ExecutionSubstrate::Vm
    );
}

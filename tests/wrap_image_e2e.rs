//! E2E tests for the `wrap-image` subcommand.
//!
//! Missing prerequisites skip locally and fail when MCP_WRIT_REQUIRE_CONTAINER_TESTS=1.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

static DOCKER_LOCK: Mutex<()> = Mutex::new(());

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Prepare the image before wrap-image inspects it.
fn ensure_alpine_image() {
    common::ensure_docker_image("alpine:3.19");
}

/// Create a uniquely named temp directory. Caller must clean up.
fn make_test_dir(label: &str) -> PathBuf {
    let id = std::process::id();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("mcp_writ_wrap_e2e_{label}_{id}_{ts}")); // nosemgrep: rust.lang.security.temp-dir.temp-dir
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Write a minimal KDL policy file into the given directory.
fn write_policy(dir: &Path, content: &str) -> PathBuf {
    let path = dir.join("policy.kdl");
    fs::write(&path, content).unwrap();
    path
}

/// Create a fake runner binary.
/// This is used when the real mcp-secure-runner is not needed for the test
/// (e.g., --output-dockerfile or build-only tests).
fn create_fake_runner(dir: &Path) -> PathBuf {
    let runner = dir.join("fake-runner");
    common::write_fake_linux_runner(&runner, b"");
    runner
}

/// Run `mcp-writ wrap-image` with the given arguments and return (stdout, stderr, exit_code).
///
/// Every invocation passes `--allow-mutable-tag`: the suite exercises
/// wrap mechanics with tag-only fixtures (`alpine:3.19`), not the
/// digest-pinning gate itself.
///
/// The harness wires the two production-accurate launch authorities for
/// fixture paths that exist: the runner digest pin an operator-selected
/// `--runner-binary` always requires, and the document approval digest
/// for the user-owned temporary policy — without them the launch gates
/// refuse before the wrap mechanics under test are ever reached. Legs
/// that pass deliberately nonexistent paths keep them unpinned so the
/// resolution failure surfaces instead.
fn run_wrap_image(args: &[&str]) -> (String, String, i32) {
    let bin = common::mcp_writ_bin();
    let mut cmd_args = vec!["wrap-image"];
    cmd_args.extend_from_slice(args);
    cmd_args.push("--allow-mutable-tag");

    let mut cmd = Command::new(&bin);
    cmd.args(&cmd_args);
    // Windows fixture output can live in a group-shared CI temp root; these
    // tests exercise wrap mechanics, not replaceable-path policy. Unix
    // fixtures retain the production gate because its sticky shared-temp
    // exception already models the deployment rule.
    if cfg!(windows) {
        cmd.env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1");
    }
    for (flag, set) in [
        ("--runner-binary", "MCP_WRIT_RUNNER_SHA256"),
        (
            "--policy",
            mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV,
        ),
    ] {
        if let Some(pos) = args.iter().position(|a| *a == flag)
            && let Some(value) = args.get(pos + 1)
        {
            let path = Path::new(value);
            if path.is_file() {
                let pin = if flag == "--runner-binary" {
                    common::sha256_pin_of(path)
                } else {
                    common::fixture_document_digest(path, None)
                };
                cmd.env(set, pin);
            }
        }
    }

    let output = cmd
        .output()
        .unwrap_or_else(|e| panic!("failed to run mcp-writ: {e}"));

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let code = output.status.code().unwrap_or(-1);
    (stdout, stderr, code)
}

// ─── Docker-independent tests ────────────────────────────────────────────────

#[test]
fn test_wrap_image_no_args_shows_error() {
    let bin = common::mcp_writ_bin();
    let output = Command::new(&bin).args(["wrap-image"]).output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "should fail without image argument"
    );
    assert!(
        stderr.contains("image") || stderr.contains("required") || stderr.contains("usage"),
        "stderr should mention missing image: {stderr}"
    );
}

#[test]
fn test_wrap_image_help_flag() {
    let bin = common::mcp_writ_bin();
    let output = Command::new(&bin)
        .args(["wrap-image", "--help"])
        .output()
        .unwrap();
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("wrap-image")
            || combined.contains("USAGE")
            || combined.contains("usage")
            || combined.contains("--policy")
            || combined.contains("--tag"),
        "help should mention wrap-image options: {combined}"
    );
}

#[test]
fn test_wrap_image_runner_not_found_error() {
    // The runner resolve runs after `inspect image`, so this needs a
    // reachable engine — without one the failure is the inspect error,
    // not the runner check.
    if !common::docker_available() {
        common::skip_container_test("Docker not available");
        return;
    }
    // Without --runner-binary and no runners/ directory, should fail with a descriptive error.
    let (_stdout, stderr, code) = run_wrap_image(&[
        "--runner-binary",
        "/nonexistent/path/to/runner",
        "alpine:3.19",
    ]);
    assert_ne!(code, 0, "should fail with nonexistent runner");
    assert!(
        stderr.contains("not found"),
        "stderr should mention runner not found: {stderr}"
    );
}

#[cfg(unix)]
#[test]
fn test_wrap_image_runner_not_executable() {
    let dir = make_test_dir("runner_noexec");
    let runner = dir.join("runner-noexec");
    fs::write(&runner, "not executable").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&runner, fs::Permissions::from_mode(0o644)).unwrap();
    }

    let (_stdout, stderr, code) =
        run_wrap_image(&["--runner-binary", runner.to_str().unwrap(), "alpine:3.19"]);
    assert_ne!(code, 0, "should fail with non-executable runner");
    assert!(
        stderr.contains("not executable") || stderr.contains("chmod"),
        "stderr should mention not executable: {stderr}"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ─── Docker-required tests ───────────────────────────────────────────────────

#[test]
fn test_output_dockerfile_records_runner_caps() {
    let _lock = DOCKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !common::docker_available() {
        common::skip_container_test("Docker not available");
        return;
    }

    ensure_alpine_image();

    // A fake runner carrying the NUL-terminated capability marker — the
    // scan is byte-level, so the marker can follow the ELF header.
    let dir = make_test_dir("output_df_caps");
    let runner = dir.join("fake-runner");
    common::write_fake_linux_runner(
        &runner,
        b"MCP_WRIT_RUNNER_CAPS:{\"v\":\"9.9.9-test\",\"caps\":[\"guest-report-1\"]}\0",
    );
    let output_path = dir.join("Dockerfile.out");

    let (_stdout, stderr, code) = run_wrap_image(&[
        "--runner-binary",
        runner.to_str().unwrap(),
        "--output-dockerfile",
        output_path.to_str().unwrap(),
        "alpine:3.19",
    ]);

    assert_eq!(code, 0, "should succeed: stderr={stderr}");
    let content = fs::read_to_string(&output_path).unwrap();
    assert!(
        content.contains("MCP_WRIT_RUNNER_CAPS=") && content.contains("guest-report-1"),
        "Dockerfile should record the runner's caps env: {content}"
    );
    assert!(
        stderr.contains("guest report capability recorded"),
        "stderr should note the recorded capability: {stderr}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_output_dockerfile_legacy_runner_note() {
    let _lock = DOCKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !common::docker_available() {
        common::skip_container_test("Docker not available");
        return;
    }

    ensure_alpine_image();

    let dir = make_test_dir("output_df_legacy");
    let runner = create_fake_runner(&dir);
    let output_path = dir.join("Dockerfile.out");

    let (_stdout, stderr, code) = run_wrap_image(&[
        "--runner-binary",
        runner.to_str().unwrap(),
        "--output-dockerfile",
        output_path.to_str().unwrap(),
        "alpine:3.19",
    ]);

    // Generation is still allowed — the artifact records an empty caps
    // env and the note warns that run-image --report will refuse.
    assert_eq!(code, 0, "should succeed: stderr={stderr}");
    let content = fs::read_to_string(&output_path).unwrap();
    assert!(
        content.contains("MCP_WRIT_RUNNER_CAPS=\"\""),
        "Dockerfile should record an empty caps env for a legacy runner: {content}"
    );
    assert!(
        stderr.contains("run-image --report will refuse"),
        "stderr should note the missing capability: {stderr}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_output_dockerfile_generates_file() {
    let _lock = DOCKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !common::docker_available() {
        common::skip_container_test("Docker not available");
        return;
    }

    ensure_alpine_image();

    let dir = make_test_dir("output_df");
    let runner = create_fake_runner(&dir);
    let output_path = dir.join("Dockerfile.out");

    let (_stdout, stderr, code) = run_wrap_image(&[
        "--runner-binary",
        runner.to_str().unwrap(),
        "--output-dockerfile",
        output_path.to_str().unwrap(),
        "alpine:3.19",
    ]);

    assert_eq!(code, 0, "should succeed: stderr={stderr}");
    assert!(output_path.exists(), "Dockerfile should be written");

    let content = fs::read_to_string(&output_path).unwrap();
    // `--allow-mutable-tag` binds the tag to its inspected digest, so the
    // emitted FROM is `alpine@sha256:…` rather than the literal tag.
    assert!(
        content.contains("FROM alpine@sha256:"),
        "Dockerfile should contain a digest-pinned FROM: {content}"
    );
    assert!(
        content.contains("COPY mcp-secure-runner /usr/local/bin/mcp-secure-runner"),
        "Dockerfile should COPY runner: {content}"
    );
    assert!(
        content.contains("COPY policy.kdl /etc/mcp-secure/policy.kdl"),
        "Dockerfile should COPY policy: {content}"
    );
    assert!(
        content.contains("ENTRYPOINT [\"/usr/local/bin/mcp-secure-runner\"]"),
        "Dockerfile should set ENTRYPOINT: {content}"
    );
    assert!(
        content.contains("MCP_WRIT_FAIL_ON=\"\""),
        "Dockerfile must clear MCP_WRIT_FAIL_ON: {content}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_output_dockerfile_no_build() {
    let _lock = DOCKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !common::docker_available() {
        common::skip_container_test("Docker not available");
        return;
    }

    ensure_alpine_image();

    let dir = make_test_dir("output_df_no_build");
    let runner = create_fake_runner(&dir);
    let output_path = dir.join("Dockerfile.out");

    // The --output-dockerfile flag should cause it to NOT build an image.
    // We verify the Dockerfile is written and there's no image build attempt
    // (would fail anyway since the runner is fake).
    let (_stdout, stderr, code) = run_wrap_image(&[
        "--runner-binary",
        runner.to_str().unwrap(),
        "--output-dockerfile",
        output_path.to_str().unwrap(),
        "alpine:3.19",
    ]);

    assert_eq!(code, 0, "should succeed without building: stderr={stderr}");
    assert!(output_path.exists(), "Dockerfile should exist");

    // Verify the success message mentions Dockerfile
    assert!(
        stderr.contains("Dockerfile") || _stdout.contains("Dockerfile"),
        "output should mention Dockerfile: stdout={_stdout}, stderr={stderr}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_output_dockerfile_captures_entrypoint_and_cmd() {
    let _lock = DOCKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !common::docker_available() {
        common::skip_container_test("Docker not available");
        return;
    }

    ensure_alpine_image();

    let dir = make_test_dir("output_df_entrypoint");
    let runner = create_fake_runner(&dir);
    let output_path = dir.join("Dockerfile.out");

    // Use an image that has both ENTRYPOINT and CMD set.
    // alpine:3.19 has CMD ["/bin/sh"] and no ENTRYPOINT.
    let (_stdout, stderr, code) = run_wrap_image(&[
        "--runner-binary",
        runner.to_str().unwrap(),
        "--output-dockerfile",
        output_path.to_str().unwrap(),
        "alpine:3.19",
    ]);

    assert_eq!(code, 0, "should succeed: stderr={stderr}");

    let content = fs::read_to_string(&output_path).unwrap();
    // alpine has CMD ["/bin/sh"], no ENTRYPOINT
    assert!(
        content.contains("MCP_ORIG_ENTRYPOINT=\"\""),
        "ENTRYPOINT should be empty for alpine: {content}"
    );
    assert!(
        content.contains("MCP_ORIG_CMD="),
        "CMD env should be set: {content}"
    );
    // alpine's CMD is ["/bin/sh"]
    assert!(
        content.contains("/bin/sh"),
        "CMD should include /bin/sh for alpine: {content}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_output_dockerfile_with_custom_policy() {
    let _lock = DOCKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !common::docker_available() {
        common::skip_container_test("Docker not available");
        return;
    }

    ensure_alpine_image();

    let dir = make_test_dir("output_df_custom_policy");
    let runner = create_fake_runner(&dir);
    let output_path = dir.join("Dockerfile.out");

    // --policy is only used for the build step, not --output-dockerfile.
    // With --output-dockerfile, it should succeed regardless of policy existence.
    let (_stdout, stderr, code) = run_wrap_image(&[
        "--runner-binary",
        runner.to_str().unwrap(),
        "--output-dockerfile",
        output_path.to_str().unwrap(),
        "--policy",
        "/nonexistent/policy.kdl",
        "alpine:3.19",
    ]);

    assert_eq!(
        code, 0,
        "output-dockerfile should not need policy file: stderr={stderr}"
    );
    assert!(output_path.exists(), "Dockerfile should be written");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wrap_image_build_missing_policy() {
    let _lock = DOCKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !common::docker_available() {
        common::skip_container_test("Docker not available");
        return;
    }

    ensure_alpine_image();

    let dir = make_test_dir("build_no_policy");
    let runner = create_fake_runner(&dir);

    // Without --output-dockerfile, it tries to build → needs policy file.
    // Default is ./policy.kdl which doesn't exist in temp dir.
    let (_stdout, stderr, code) = run_wrap_image(&[
        "--runner-binary",
        runner.to_str().unwrap(),
        "--policy",
        dir.join("nonexistent.kdl").to_str().unwrap(),
        "alpine:3.19",
    ]);

    assert_ne!(code, 0, "should fail without policy file");
    assert!(
        stderr.contains("not found") || stderr.contains("policy"),
        "stderr should mention missing policy: {stderr}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wrap_image_build_full_flow() {
    let _lock = DOCKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !common::docker_available() {
        common::skip_container_test("Docker not available");
        return;
    }

    ensure_alpine_image();

    let dir = make_test_dir("build_full");
    let runner = create_fake_runner(&dir);
    let policy_path = write_policy(
        &dir,
        r#"
        policy version=1
        server "test" {
            tool "echo_tool"
        }
    "#,
    );

    let tag = format!("mcp-writ-test-wrap:{}", std::process::id());

    let (_stdout, stderr, code) = run_wrap_image(&[
        "--runner-binary",
        runner.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--tag",
        &tag,
        "alpine:3.19",
    ]);

    assert_eq!(code, 0, "build should succeed: stderr={stderr}");

    // Verify image was created
    let inspect_output = Command::new("docker")
        .args(["image", "inspect", &tag])
        .output()
        .unwrap();
    assert!(
        inspect_output.status.success(),
        "built image should exist: {}",
        String::from_utf8_lossy(&inspect_output.stderr)
    );

    // Verify image has the runner binary at expected path
    let run_output = Command::new("docker")
        .args([
            "run",
            "--rm",
            "--entrypoint",
            "ls",
            &tag,
            "/usr/local/bin/mcp-secure-runner",
        ])
        .output()
        .unwrap();
    assert!(
        run_output.status.success(),
        "runner should be in image: {}",
        String::from_utf8_lossy(&run_output.stderr)
    );

    // Verify policy file is in the image
    let policy_check = Command::new("docker")
        .args([
            "run",
            "--rm",
            "--entrypoint",
            "cat",
            &tag,
            "/etc/mcp-secure/policy.kdl",
        ])
        .output()
        .unwrap();
    assert!(
        policy_check.status.success(),
        "policy should be in image: {}",
        String::from_utf8_lossy(&policy_check.stderr)
    );
    let policy_content = String::from_utf8_lossy(&policy_check.stdout);
    assert!(
        policy_content.contains("echo_tool"),
        "policy should contain echo_tool: {policy_content}"
    );

    // Clean up: remove the test image
    let _ = Command::new("docker").args(["rmi", "-f", &tag]).output();

    let _ = fs::remove_dir_all(&dir);
}

/// An image that no registry has is what most users wrap. Its temporary name
/// goes away after the build, and the image itself stays.
#[test]
fn test_wrap_image_of_a_local_image() {
    let _lock = DOCKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !common::docker_available() {
        common::skip_container_test("Docker not available");
        return;
    }
    ensure_alpine_image();

    let docker = |args: &[&str]| {
        let output = Command::new("docker").args(args).output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "docker {args:?}: {stderr}");
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    };
    let dir = make_test_dir("local_base");
    let runner = create_fake_runner(&dir);
    let policy_path = write_policy(&dir, "policy version=1\n");
    let context = dir.join("base");
    fs::create_dir_all(&context).unwrap();
    fs::write(context.join("marker"), "local base").unwrap();
    fs::write(
        context.join("Dockerfile"),
        "FROM alpine:3.19\nCOPY marker /marker\n",
    )
    .unwrap();
    let base = format!("mcp-writ-test-local:{}", std::process::id());
    let tag = format!("mcp-writ-test-local-wrapped:{}", std::process::id());
    docker(&["build", "-t", &base, context.to_str().unwrap()]);
    let base_id = docker(&["image", "inspect", "--format", "{{.Id}}", &base]);
    let temporary_tags = || {
        let filter = "reference=mcp-writ-base-*";
        docker(&[
            "image",
            "ls",
            "--filter",
            filter,
            "--format",
            "{{.Repository}}",
        ])
    };
    let tags_before = temporary_tags();

    // The second build takes over the only name of the base image.
    for output in [&tag, &base] {
        let (_, stderr, code) = run_wrap_image(&[
            "--runner-binary",
            runner.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--tag",
            output,
            &base,
        ]);
        assert_eq!(code, 0, "build should succeed: stderr={stderr}");
        let marker = docker(&["run", "--rm", "--entrypoint", "cat", output, "/marker"]);
        assert_eq!(marker, "local base");
        docker(&["image", "inspect", &base_id]);
        for name in temporary_tags().lines() {
            assert!(tags_before.contains(name), "{name} was left behind");
        }
    }

    docker(&["image", "rm", &tag, &base]);
    let _ = Command::new("docker")
        .args(["image", "rm", &base_id])
        .output();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wrap_image_default_tag() {
    let _lock = DOCKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !common::docker_available() {
        common::skip_container_test("Docker not available");
        return;
    }

    ensure_alpine_image();

    let dir = make_test_dir("default_tag");
    let runner = create_fake_runner(&dir);
    let _policy_path = write_policy(&dir, "policy version=1\n");

    let output_df = dir.join("Dockerfile.out");

    // Use --output-dockerfile to avoid actually building
    // Just check the stdout/stderr message for the default tag generation.
    // The default tag logic is: <image>-secured:latest (stripping existing tag)
    // Use a real image with a tag to verify FROM line and default tag derivation.
    // (Previously used "my-mcp-server:v2.1" which doesn't exist locally,
    //  causing inspect to fail.)
    let (_stdout, stderr, code) = run_wrap_image(&[
        "--runner-binary",
        runner.to_str().unwrap(),
        "--output-dockerfile",
        output_df.to_str().unwrap(),
        "alpine:3.19",
    ]);

    assert_eq!(code, 0, "should succeed: stderr={stderr}");

    // The --output-dockerfile path doesn't produce the tag in output,
    // but the Dockerfile should reference the original image — bound to
    // its inspected digest under --allow-mutable-tag.
    let content = fs::read_to_string(&output_df).unwrap();
    assert!(
        content.contains("FROM alpine@sha256:"),
        "Dockerfile should reference source image: {content}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wrap_image_build_with_no_cache() {
    let _lock = DOCKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !common::docker_available() {
        common::skip_container_test("Docker not available");
        return;
    }

    ensure_alpine_image();

    let dir = make_test_dir("no_cache");
    let runner = create_fake_runner(&dir);
    let policy_path = write_policy(&dir, "policy version=1\n");

    let tag = format!("mcp-writ-test-nocache:{}", std::process::id());

    let (_stdout, stderr, code) = run_wrap_image(&[
        "--runner-binary",
        runner.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--tag",
        &tag,
        "--no-cache",
        "alpine:3.19",
    ]);

    assert_eq!(
        code, 0,
        "build with --no-cache should succeed: stderr={stderr}"
    );

    // Clean up
    let _ = Command::new("docker").args(["rmi", "-f", &tag]).output();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wrap_image_build_with_engine_docker() {
    let _lock = DOCKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !common::docker_available() {
        common::skip_container_test("Docker not available");
        return;
    }

    ensure_alpine_image();

    let dir = make_test_dir("engine_docker");
    let runner = create_fake_runner(&dir);
    let policy_path = write_policy(&dir, "policy version=1\n");

    let tag = format!("mcp-writ-test-engine:{}", std::process::id());

    let (_stdout, stderr, code) = run_wrap_image(&[
        "--runner-binary",
        runner.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--tag",
        &tag,
        "--engine",
        "docker",
        "alpine:3.19",
    ]);

    assert_eq!(
        code, 0,
        "build with --engine docker should succeed: stderr={stderr}"
    );

    // Clean up
    let _ = Command::new("docker").args(["rmi", "-f", &tag]).output();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wrap_image_build_invalid_engine() {
    let (_stdout, stderr, code) = run_wrap_image(&["--engine", "containerd", "alpine:3.19"]);

    assert_ne!(code, 0, "should fail with invalid engine");
    assert!(
        stderr.contains("containerd") || stderr.contains("unknown") || stderr.contains("engine"),
        "stderr should mention invalid engine: {stderr}"
    );
}

#[test]
fn test_wrap_image_entrypoint_is_runner() {
    let _lock = DOCKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !common::docker_available() {
        common::skip_container_test("Docker not available");
        return;
    }

    ensure_alpine_image();

    let dir = make_test_dir("entrypoint_runner");
    let runner = create_fake_runner(&dir);
    let policy_path = write_policy(&dir, "policy version=1\n");

    let tag = format!("mcp-writ-test-entrypoint:{}", std::process::id());

    let (_stdout, stderr, code) = run_wrap_image(&[
        "--runner-binary",
        runner.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--tag",
        &tag,
        "alpine:3.19",
    ]);

    assert_eq!(code, 0, "build should succeed: stderr={stderr}");

    // Inspect the built image to verify ENTRYPOINT
    let inspect = Command::new("docker")
        .args(["image", "inspect", &tag])
        .output()
        .unwrap();
    assert!(inspect.status.success());
    let inspect_json = String::from_utf8_lossy(&inspect.stdout);
    assert!(
        inspect_json.contains("/usr/local/bin/mcp-secure-runner"),
        "ENTRYPOINT should be mcp-secure-runner: {inspect_json}"
    );

    // Clean up
    let _ = Command::new("docker").args(["rmi", "-f", &tag]).output();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wrap_image_preserves_env_vars() {
    let _lock = DOCKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !common::docker_available() {
        common::skip_container_test("Docker not available");
        return;
    }

    ensure_alpine_image();

    let dir = make_test_dir("env_vars");
    let runner = create_fake_runner(&dir);
    let policy_path = write_policy(&dir, "policy version=1\n");

    let tag = format!("mcp-writ-test-env:{}", std::process::id());

    let (_stdout, stderr, code) = run_wrap_image(&[
        "--runner-binary",
        runner.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--tag",
        &tag,
        "alpine:3.19",
    ]);

    assert_eq!(code, 0, "build should succeed: stderr={stderr}");

    // Check that MCP_ORIG_ENTRYPOINT and MCP_ORIG_CMD env vars exist
    let env_output = Command::new("docker")
        .args(["run", "--rm", "--entrypoint", "env", &tag])
        .output()
        .unwrap();
    let env_str = String::from_utf8_lossy(&env_output.stdout);
    assert!(
        env_str.contains("MCP_ORIG_ENTRYPOINT="),
        "should have MCP_ORIG_ENTRYPOINT env var: {env_str}"
    );
    assert!(
        env_str.contains("MCP_ORIG_CMD="),
        "should have MCP_ORIG_CMD env var: {env_str}"
    );

    // Clean up
    let _ = Command::new("docker").args(["rmi", "-f", &tag]).output();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wrap_image_inspect_nonexistent_image() {
    let _lock = DOCKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !common::docker_available() {
        common::skip_container_test("Docker not available");
        return;
    }

    let dir = make_test_dir("nonexistent_image");
    let runner = create_fake_runner(&dir);
    let output_path = dir.join("Dockerfile.out");

    // Use a non-existent image - inspect should fail
    let (_stdout, stderr, code) = run_wrap_image(&[
        "--runner-binary",
        runner.to_str().unwrap(),
        "--output-dockerfile",
        output_path.to_str().unwrap(),
        "nonexistent-image-xyzzy:v999",
    ]);

    assert_ne!(code, 0, "should fail with nonexistent image");
    assert!(
        stderr.contains("inspect")
            || stderr.contains("No such image")
            || stderr.contains("nonexistent"),
        "stderr should mention inspect failure: {stderr}"
    );

    let _ = fs::remove_dir_all(&dir);
}

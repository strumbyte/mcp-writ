use crate::container::common::{
    BuildBase, BuildContext, build_image, refuse_wslc_non_linux_guest, resolve_engine_for_build,
    resolve_runner_checked, stage_crt_dlls, validate_policy_path, write_dockerfile_to_path,
};
use crate::container::dockerfile::{DockerfileTemplate, EntrypointValue};
use crate::container::guest_layout;
use crate::container::inspect::inspect_image;
use crate::container::options::WrapOptions;
use crate::container::presenter::BuildOutcome;
use crate::error::ContainerError;
use crate::execution::{EngineName, TargetOs};

/// Execute the full wrap-image flow: inspect → Dockerfile → build → tag.
///
/// The generated image's contract follows the *image's* guest OS — a
/// Windows base produces the Windows layout (C:/ paths, COPY-only build,
/// app-local CRT), a Linux base the OCI one. An undeterminable or
/// unsupported guest OS is refused rather than assumed.
///
/// Returns a [`BuildOutcome`] on success:
/// - For builds: `Built` carrying the output image tag.
/// - For `--output-dockerfile`: `DockerfileWritten` with the output path.
pub async fn wrap_image(options: &WrapOptions) -> Result<BuildOutcome, ContainerError> {
    // 0. The base reference must be digest-pinned — or carry the
    //    explicit mutable-tag downgrade: a mutable tag can re-resolve
    //    between this inspection and the engine build, so the generated
    //    `FROM` below binds the inspected object instead.
    if !options.allow_mutable_tag
        && !crate::container::runner::image_ref_is_digest_pinned(&options.image)
    {
        return Err(ContainerError::BuildFailed(
            "refusing tag-only base image; pin with @sha256:<digest> or pass \
             --allow-mutable-tag"
                .to_string(),
        ));
    }

    // 0b. An explicit --runner-binary fails fast on missing/executable
    //     checks before the engine is touched — its validity does not
    //     depend on the guest arch the inspect below resolves, and a
    //     missing or wedged engine must not mask the input error.
    if let Some(ref runner) = options.runner_binary {
        crate::container::runner_resolve::check_explicit_runner_binary(runner)
            .map_err(|e| ContainerError::BuildFailed(e.to_string()))?;
    }

    // 1. Resolve the container engine, then inspect the source image —
    //    its declared OS picks the guest contract before anything else
    //    is resolved, so a windows image never ends up with the linux
    //    runner.
    let (engine_name, engine) = resolve_engine_for_build(options.engine)
        .map_err(|e| ContainerError::BuildFailed(e.to_string()))?;
    let metadata = inspect_image(engine.as_ref(), &options.image).await?;
    // Inherited ONBUILD triggers would execute inside the wrapper build —
    // where the staged runner and bound policy are readable context — so
    // a base carrying any is refused before anything is staged or emitted.
    crate::container::inspect::refuse_inherited_onbuild(&metadata, &options.image)?;
    // Bind the base to the inspected object: `repo@<digest>` when the
    // registry records one, the engine's immutable image id otherwise —
    // and refuse when neither exists rather than emitting a `FROM` that
    // re-resolves the mutable tag at build time.
    let base_ref = crate::container::image_ref::immutable_image_ref(&options.image, &metadata)
        .ok_or_else(|| {
            ContainerError::BuildFailed(
                "cannot bind the base image to an immutable reference — inspect \
                 reported neither a repo digest nor an image id"
                    .to_string(),
            )
        })?;
    if base_ref != options.image {
        eprintln!(
            "[wrap-image] base image '{}' resolved to '{base_ref}'",
            options.image
        );
    }
    let base = if options.output_dockerfile.is_some() {
        BuildBase::bound(base_ref)
    } else {
        let image_id = metadata.image_id.as_deref();
        BuildBase::new(&engine_name, base_ref, image_id)
    };
    let layout =
        guest_layout::for_image_os(metadata.os.as_deref()).map_err(ContainerError::BuildFailed)?;
    // The wslc session VM runs Linux guests only — a non-Linux guest
    // contract has no wslc build path, refused at entry.
    refuse_wslc_non_linux_guest(&engine_name, layout)?;
    let guest_arch = crate::guest_report::image_target_arch(metadata.architecture.as_deref());

    // 2. Resolve + type-check the runner for *this* guest — a PE for a
    //    Windows image, a static ELF for a Linux one; a cross-format or
    //    cross-arch pick fails here instead of in the guest. The bound
    //    bytes are what the build context stages — a source swapped
    //    after this check can never reach the image.
    let runner = resolve_runner_checked(options.runner_binary.as_deref(), layout, &guest_arch)
        .map_err(|e| ContainerError::BuildFailed(e.to_string()))?;
    let runner_caps = runner
        .analysis
        .caps
        .as_ref()
        .map(|c| c.env_value())
        .unwrap_or_default();

    // 3. A Windows guest whose runner imports the MSVC redist must ship
    //    the DLLs app-local — Server Core carries no VCRUNTIME140.
    let crt_dlls = stage_crt_dlls(layout, &runner.analysis, &guest_arch, &options.crt_dlls)?;

    // 4. Convert metadata to EntrypointValue
    let orig_entrypoint = vec_to_entrypoint(&metadata.entrypoint);
    let orig_cmd = vec_to_entrypoint(&metadata.cmd);

    // 5. Generate Dockerfile content — the embedded runner's capability
    // marker is recorded on the image env as informational build metadata.
    // Launch-time capability still comes only from the host-mounted runner.
    let crt_names: Vec<String> = crt_dlls.iter().map(|a| a.file_name()).collect();
    let tmpl = DockerfileTemplate {
        base_image: base.from.clone(),
        runner_path: layout.runner_context_name.to_string(),
        policy_path: "policy.kdl".to_string(),
        orig_entrypoint,
        orig_cmd,
        runner_caps,
        guest: layout,
        crt_dlls: crt_names,
    };
    let dockerfile_content = tmpl.generate()?;

    // 6. --output-dockerfile: write Dockerfile and return (no build).
    // The runner was still resolved and scanned, so the same capability
    // note the build path prints applies to the generated file.
    if let Some(ref output_path) = options.output_dockerfile {
        // `--server` binds the policy when it is materialized into the
        // build context — nothing is bound on the emit-only path.
        if let Some(ref server) = options.server {
            eprintln!(
                "[wrap-image] note: --server '{server}' has no effect with \
                 --output-dockerfile (no policy is bound on the emit-only path)"
            );
        }
        if engine_name == "docker" && !base.from.contains('@') {
            eprintln!(
                "[wrap-image] note: '{}' is in no registry, so FROM names its image id, \
                 which BuildKit cannot find — put a tag of the image there to build",
                options.image
            );
        }
        write_dockerfile_to_path(output_path, &dockerfile_content)?;
        eprintln!("{}", runner_capability_note(&runner.analysis.caps));
        return Ok(BuildOutcome::DockerfileWritten {
            path: output_path.clone(),
        });
    }

    // 7. Resolve policy path (default: ./policy.kdl) and bind it for the
    //    *guest's* OS — the substrate OS probe is skipped; the guest
    //    contract decides what the policy must satisfy.
    let policy_path = validate_policy_path(options.policy.as_deref(), "policy.kdl")?;
    let guest_target = match layout.guest_os {
        TargetOs::Windows => crate::execution::ExecutionTarget::windows_vm_guest(
            EngineName::from_name(&engine_name),
            None,
            guest_arch.clone(),
        ),
        _ => crate::execution::ExecutionTarget::linux_container(
            EngineName::from_name(&engine_name),
            None,
        ),
    };

    // 8. Create build context and populate it
    let ctx = BuildContext::new("wrap")?;
    ctx.copy_runner(&runner, layout.runner_context_name)?;
    ctx.copy_policy_for_server(
        &policy_path,
        options.server.as_deref(),
        &guest_target,
        runner.analysis.caps.as_ref(),
    )?;
    for dll in &crt_dlls {
        let name = dll.file_name();
        if name.is_empty() {
            return Err(ContainerError::BuildFailed(format!(
                "bad CRT filename '{}'",
                dll.source.display()
            )));
        }
        ctx.stage_artifact(dll, &name)?;
    }
    let dockerfile_path = ctx.write_dockerfile(&dockerfile_content)?;

    // 9. Determine output tag
    let tag = options
        .tag
        .clone()
        .unwrap_or_else(|| make_default_tag(&options.image));

    // 10. Build image
    let build_result = build_image(
        engine.as_ref(),
        &base,
        &dockerfile_path,
        &tag,
        ctx.dir(),
        options.no_cache,
    )
    .await;

    // 11. Clean up temp dir (runs on both success and failure)
    ctx.cleanup();
    build_result?;

    eprintln!("{}", runner_capability_note(&runner.analysis.caps));
    Ok(BuildOutcome::Built { tag })
}

/// Human note recording what the built image's runner can report —
/// generation success is not an observation of applied controls.
pub fn runner_capability_note(caps: &Option<crate::guest_report::RunnerCaps>) -> String {
    match caps {
        Some(c) if c.guest_report_capable() => format!(
            "runner v{}: guest report capability recorded as image metadata",
            c.version
        ),
        Some(c) => format!(
            "runner v{}: no guest report capability (run-image --report will refuse this runner)",
            c.version
        ),
        None => "runner: no capability marker (legacy; run-image --report will refuse this runner)"
            .to_string(),
    }
}

/// Convert `Option<Vec<String>>` to [`EntrypointValue`].
fn vec_to_entrypoint(v: &Option<Vec<String>>) -> EntrypointValue {
    match v {
        Some(parts) if !parts.is_empty() => EntrypointValue::Exec(parts.clone()),
        _ => EntrypointValue::None,
    }
}

/// Generate the default output tag: `<base>-secured:latest`.
///
/// Strips the existing tag (if any) while preserving registry/port prefixes.
fn make_default_tag(image: &str) -> String {
    // Find the image name segment (after the last '/')
    let last_slash = image.rfind('/').map(|p| p + 1).unwrap_or(0);
    let name_segment = &image[last_slash..];

    // Handle both :tag and @sha256:digest
    let base = if let Some(at_pos) = name_segment.find('@') {
        &image[..last_slash + at_pos]
    } else if let Some(colon_in_name) = name_segment.find(':') {
        &image[..last_slash + colon_in_name]
    } else {
        image
    };

    format!("{base}-secured:latest")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::dockerfile::DockerfileTemplate;

    // -- make_default_tag -----------------------------------------------------

    #[test]
    fn test_default_tag_with_tag() {
        assert_eq!(
            make_default_tag("my-image:latest"),
            "my-image-secured:latest"
        );
    }

    #[test]
    fn test_default_tag_without_tag() {
        assert_eq!(make_default_tag("my-image"), "my-image-secured:latest");
    }

    #[test]
    fn test_default_tag_with_version() {
        assert_eq!(make_default_tag("my-image:v2.1"), "my-image-secured:latest");
    }

    #[test]
    fn test_default_tag_with_registry() {
        assert_eq!(
            make_default_tag("registry.example.com/my-image:v2"),
            "registry.example.com/my-image-secured:latest"
        );
    }

    #[test]
    fn test_default_tag_with_registry_port() {
        assert_eq!(
            make_default_tag("localhost:5000/my-image:v1"),
            "localhost:5000/my-image-secured:latest"
        );
    }

    #[test]
    fn test_default_tag_with_registry_port_no_tag() {
        assert_eq!(
            make_default_tag("localhost:5000/my-image"),
            "localhost:5000/my-image-secured:latest"
        );
    }

    #[test]
    fn test_default_tag_with_nested_path() {
        assert_eq!(
            make_default_tag("ghcr.io/org/repo/image:sha-abc123"),
            "ghcr.io/org/repo/image-secured:latest"
        );
    }

    // -- vec_to_entrypoint ----------------------------------------------------

    #[test]
    fn test_vec_to_entrypoint_some_values() {
        let v = Some(vec!["node".to_string(), "server.js".to_string()]);
        match vec_to_entrypoint(&v) {
            EntrypointValue::Exec(parts) => {
                assert_eq!(parts, vec!["node", "server.js"]);
            }
            other => panic!("expected Exec, got {other:?}"),
        }
    }

    #[test]
    fn test_vec_to_entrypoint_single_value() {
        let v = Some(vec!["/docker-entrypoint.sh".to_string()]);
        match vec_to_entrypoint(&v) {
            EntrypointValue::Exec(parts) => {
                assert_eq!(parts, vec!["/docker-entrypoint.sh"]);
            }
            other => panic!("expected Exec, got {other:?}"),
        }
    }

    #[test]
    fn test_vec_to_entrypoint_empty_vec() {
        let v = Some(vec![]);
        match vec_to_entrypoint(&v) {
            EntrypointValue::None => {}
            other => panic!("expected None for empty vec, got {other:?}"),
        }
    }

    #[test]
    fn test_vec_to_entrypoint_none() {
        let v: Option<Vec<String>> = None;
        match vec_to_entrypoint(&v) {
            EntrypointValue::None => {}
            other => panic!("expected None, got {other:?}"),
        }
    }

    // -- Dockerfile generation integration ------------------------------------

    #[test]
    fn test_dockerfile_generation_with_entrypoint_and_cmd() {
        let tmpl = DockerfileTemplate {
            base_image: "my-mcp-server:latest".to_string(),
            runner_path: "mcp-secure-runner".to_string(),
            policy_path: "policy.kdl".to_string(),
            orig_entrypoint: EntrypointValue::Exec(vec![
                "node".to_string(),
                "server.js".to_string(),
            ]),
            orig_cmd: EntrypointValue::Exec(vec!["--port".to_string(), "8080".to_string()]),
            runner_caps: String::new(),
            guest: &crate::container::guest_layout::LINUX,
            crt_dlls: vec![],
        };
        let content = tmpl.generate().unwrap();

        assert!(content.contains("FROM my-mcp-server:latest"));
        assert!(content.contains("COPY mcp-secure-runner /usr/local/bin/mcp-secure-runner"));
        assert!(content.contains("COPY policy.kdl /etc/mcp-secure/policy.kdl"));
        assert!(content.contains("MCP_ORIG_ENTRYPOINT="));
        assert!(content.contains("MCP_ORIG_CMD="));
        assert!(content.contains("ENTRYPOINT [\"/usr/local/bin/mcp-secure-runner\"]"));
        assert!(content.contains("HEALTHCHECK NONE"));
        assert!(content.contains("MCP_WRIT_ENV=\"\""));
        assert!(content.contains("MCP_WRIT_SERVER=\"\""));
        assert!(content.contains("MCP_WRIT_FAIL_ON=\"\""));
    }

    #[test]
    fn test_dockerfile_generation_no_entrypoint_no_cmd() {
        let tmpl = DockerfileTemplate {
            base_image: "alpine:3.19".to_string(),
            runner_path: "mcp-secure-runner".to_string(),
            policy_path: "policy.kdl".to_string(),
            orig_entrypoint: EntrypointValue::None,
            orig_cmd: EntrypointValue::None,
            runner_caps: String::new(),
            guest: &crate::container::guest_layout::LINUX,
            crt_dlls: vec![],
        };
        let content = tmpl.generate().unwrap();

        assert!(content.contains("FROM alpine:3.19"));
        assert!(content.contains("MCP_ORIG_ENTRYPOINT=\"\""));
        assert!(content.contains("MCP_ORIG_CMD=\"\""));
    }

    // -- output-dockerfile file write -----------------------------------------

    #[test]
    fn test_output_dockerfile_write() {
        let dir = std::env::temp_dir().join("mcp_writ_test_output_df"); // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let _ = std::fs::create_dir_all(&dir);
        let output_path = dir.join("Dockerfile.test");

        let tmpl = DockerfileTemplate {
            base_image: "test-image:v1".to_string(),
            runner_path: "mcp-secure-runner".to_string(),
            policy_path: "policy.kdl".to_string(),
            orig_entrypoint: EntrypointValue::Exec(vec!["python".to_string()]),
            orig_cmd: EntrypointValue::Exec(vec!["app.py".to_string()]),
            runner_caps: String::new(),
            guest: &crate::container::guest_layout::LINUX,
            crt_dlls: vec![],
        };
        let content = tmpl.generate().unwrap();

        std::fs::write(&output_path, &content).unwrap();
        let read_back = std::fs::read_to_string(&output_path).unwrap();
        assert_eq!(read_back, content);
        assert!(read_back.contains("FROM test-image:v1"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    // -- build_image command construction (buildah vs docker/podman) -----------
    // Tests for the get_build_subcommand helper function exported from common.rs.

    #[test]
    fn test_buildah_uses_bud_subcmd() {
        assert_eq!(
            crate::container::common::get_build_subcommand("buildah"),
            "bud"
        );
    }

    #[test]
    fn test_docker_uses_build_subcmd() {
        assert_eq!(
            crate::container::common::get_build_subcommand("docker"),
            "build"
        );
    }

    #[test]
    fn test_podman_uses_build_subcmd() {
        assert_eq!(
            crate::container::common::get_build_subcommand("podman"),
            "build"
        );
    }
}

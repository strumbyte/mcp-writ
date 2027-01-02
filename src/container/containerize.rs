use std::path::Path;

use crate::container::common::{
    BuildBase, BuildContext, build_image, refuse_wslc_non_linux_guest, resolve_engine_for_build,
    resolve_runner_checked, validate_policy_path, write_dockerfile_to_path,
};
use crate::container::containerize_dockerfile::{ContainerizeDockerfileTemplate, CopyEntry};
use crate::container::guest_layout::{self, GuestLayout};
use crate::container::options::ContainerizeOptions;
use crate::container::presenter::{BuildOutcome, format_project_hints_stderr};
use crate::container::runtime_detect::RuntimeType;
use crate::elf_magic::looks_like_elf;
use crate::error::ContainerError;
use crate::execution::{EngineName, TargetOs};

/// Execute the containerize flow: detect runtime → Dockerfile → build → tag.
///
/// Returns a [`BuildOutcome`] on success:
/// - For builds: `Built` carrying the output image tag.
/// - For `--output-dockerfile`: `DockerfileWritten` with the output path.
pub async fn containerize(options: &ContainerizeOptions) -> Result<BuildOutcome, ContainerError> {
    // 1. Validate source directory exists
    if !options.source_dir.exists() || !options.source_dir.is_dir() {
        return Err(ContainerError::BuildFailed(format!(
            "source directory not found or is not a directory: {}",
            options.source_dir.display()
        )));
    }

    // 2b. Analyze project for permission hints (advisory)
    let project_hint = crate::legislator::project_hints::analyze_project(&options.source_dir);
    let hints_stderr = format_project_hints_stderr(&project_hint);
    if !hints_stderr.is_empty() {
        eprint!("{hints_stderr}");
    }

    // A user-supplied tag-only base is refused by default — the same
    // contract `run-image` applies: pin with @sha256:<digest>, or pass
    // --allow-mutable-tag so the tag is resolved once and the generated
    // FROM binds the resolved digest. (The auto-detected bases are the
    // tool's own curated refs — they are pinned through inspect below
    // when the engine can see them, not operator input to downgrade.)
    let user_base_is_tag = options
        .base_image
        .as_deref()
        .is_some_and(|b| !crate::container::runner::image_ref_is_digest_pinned(b));
    if user_base_is_tag && !options.allow_mutable_tag {
        return Err(ContainerError::BuildFailed(
            "refusing tag-only --base-image; pin with @sha256:<digest> or pass \
             --allow-mutable-tag"
                .to_string(),
        ));
    }

    // --output-dockerfile: emit the contract and stop. No engine or
    // runner is resolved on this path — the Linux guest contract is the
    // generated default (windows guests need the engine's base-image
    // inspect to pick their layout; the build path below does that).
    if let Some(ref output_path) = options.output_dockerfile {
        // `--crt-dll` supplies MSVC redists for a *Windows* guest — a
        // contract this path can never emit. Refuse rather than
        // silently drop the copies the caller asked for.
        if !options.crt_dlls.is_empty() {
            return Err(ContainerError::DockerfileGeneration(
                "--crt-dll cannot be used with --output-dockerfile: the emit-only path \
                 always generates the Linux guest contract — the guest OS is only \
                 known once the engine inspects the base image on the build path"
                    .to_string(),
            ));
        }
        // `--server` binds the policy when it is materialized into the
        // build context — nothing is bound on the emit-only path.
        if let Some(ref server) = options.server {
            eprintln!(
                "[containerize] note: --server '{server}' has no effect with \
                 --output-dockerfile (no policy is bound on the emit-only path)"
            );
        }
        let layout = &guest_layout::LINUX;
        let runtime_info =
            detect_runtime_from_source(&options.source_dir, options.base_image.as_deref(), layout)?;
        require_command(&runtime_info, &options.source_dir)?;
        note_dependencies(&runtime_info, &options.source_dir);
        // The emit-only path runs no engine inspect — whatever spelling
        // lands in FROM is verbatim, so a mutable base must be flagged
        // rather than implied pinned, and inherited ONBUILD triggers go
        // unverified (the build path inspects the base and refuses it
        // when it carries any).
        if !crate::container::runner::image_ref_is_digest_pinned(&runtime_info.base_image) {
            eprintln!(
                "[containerize] note: base image '{}' is a mutable tag — the \
                 emitted FROM is not digest-pinned (the emit-only path runs no inspect)",
                runtime_info.base_image
            );
        }
        eprintln!(
            "[containerize] note: the emit-only path does not inspect the base image — \
             a base carrying ONBUILD triggers executes them when the emitted Dockerfile \
             is built; the build path refuses such bases"
        );
        let mut extra_copies = collect_source_copies(&options.source_dir, layout)?;
        if runtime_info.runtime_type == RuntimeType::Native {
            for copy in &mut extra_copies {
                copy.executable = runtime_info.command.first() == Some(&copy.dst);
            }
        }
        let dockerfile_content =
            containerize_dockerfile(&runtime_info, extra_copies, "", layout, &[])?;
        write_dockerfile_to_path(output_path, &dockerfile_content)?;
        return Ok(BuildOutcome::DockerfileWritten {
            path: output_path.clone(),
        });
    }

    // 5. Runtime detection runs once against the Linux contract to pick
    //    the default base image; an explicit --base-image overrides it.
    //    The guest layout is then decided by *inspecting that base* —
    //    the generated image's contract follows the guest, not the
    //    build host.
    let (engine_name, engine) = resolve_engine_for_build(options.engine)
        .map_err(|e| ContainerError::BuildFailed(e.to_string()))?;

    let preliminary = detect_runtime_from_source(
        &options.source_dir,
        options.base_image.as_deref(),
        &guest_layout::LINUX,
    )?;
    let probe_base = preliminary.base_image.clone();

    // The base must be inspectable locally: inherited `Config.OnBuild`
    // triggers execute inside our build context — where the source tree,
    // runner, and bound policy are all staged readable — so an image we
    // cannot inspect is refused rather than given a default contract.
    // A tag-only base has the additional mutable-binding check below.
    let (layout, guest_arch, build_base) =
        match crate::container::inspect::inspect_image(engine.as_ref(), &probe_base).await {
            Ok(meta) => {
                crate::container::inspect::refuse_inherited_onbuild(&meta, &probe_base)?;
                let layout = guest_layout::for_image_os(meta.os.as_deref())
                    .map_err(ContainerError::BuildFailed)?;
                let arch = crate::guest_report::image_target_arch(meta.architecture.as_deref());
                // Bind the generated FROM to the inspected object —
                // a mutable tag could re-resolve between here and the
                // engine build.
                let bound = crate::container::image_ref::immutable_image_ref(&probe_base, &meta)
                    .ok_or_else(|| {
                        ContainerError::BuildFailed(format!(
                            "cannot bind base image '{probe_base}' to an immutable \
                                 reference — inspect reported neither a repo digest nor \
                                 an image id"
                        ))
                    })?;
                if bound != probe_base {
                    eprintln!("[containerize] base image '{probe_base}' resolved to '{bound}'");
                }
                let image_id = meta.image_id.as_deref();
                let base = BuildBase::new(&engine_name, bound, image_id);
                (layout, arch, base)
            }
            Err(e) => {
                // Fail closed: an uninspected base could carry ONBUILD
                // triggers that run with the whole private source tree
                // in their build context, and its guest OS/immutable
                // binding are unknown too.
                return Err(ContainerError::BuildFailed(format!(
                    "cannot inspect base image '{probe_base}': {e}; pull it locally \
                     first — an uninspected base could carry inherited ONBUILD \
                     triggers that execute during the build with access to the \
                     staged source"
                )));
            }
        };
    // A Windows base re-runs detection under its own layout so native
    // PEs are found and command paths spell the guest's filesystem.
    let mut runtime_info = if layout.guest_os == TargetOs::Linux {
        preliminary
    } else {
        detect_runtime_from_source(&options.source_dir, options.base_image.as_deref(), layout)?
    };
    require_command(&runtime_info, &options.source_dir)?;
    note_dependencies(&runtime_info, &options.source_dir);
    // The generated FROM names the inspected image, never the mutable
    // tag it was resolved from.
    runtime_info.base_image = build_base.from.clone();

    // 5b. The wslc session VM runs Linux guests only — a Windows base
    //     has no wslc guest contract, refused at entry.
    refuse_wslc_non_linux_guest(&engine_name, layout)?;

    // 6. Resolve + type-check the runner for *this* guest — a PE for a
    //    Windows image, a static ELF for a Linux one. The bound bytes
    //    are what the build context stages — a swapped source can never
    //    reach the image.
    let runner = resolve_runner_checked(None, layout, &guest_arch)
        .map_err(|e| ContainerError::BuildFailed(e.to_string()))?;
    let runner_caps = runner
        .analysis
        .caps
        .as_ref()
        .map(|c| c.env_value())
        .unwrap_or_default();

    // 6b. A Windows guest whose runner imports the MSVC redist needs the
    //     DLLs app-local — Server Core ships none. `--crt-dll` supplies
    //     copies the packaged drop and System32 did not.
    let crt_dlls = crate::container::common::stage_crt_dlls(
        layout,
        &runner.analysis,
        &guest_arch,
        &options.crt_dlls,
    )?;

    // 7. Validate policy path and bind it for the *guest's* OS — the
    //    substrate OS probe is skipped (the guest contract decides).
    let policy_path = validate_policy_path(Some(&options.policy), "policy.kdl")?;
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

    // The staged tree holds only what belongs in the image, so it is copied
    // as a whole and no file name has to pass through the Dockerfile.
    let extra_copies = vec![CopyEntry {
        src: "source/".to_string(),
        dst: format!("{}/", layout.app_dir),
        executable: false,
    }];

    // 8. Create build context and populate it
    let ctx = BuildContext::new("containerize")?;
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

    // Copy source directory contents into context
    copy_source_to_context(&options.source_dir, &ctx)?;
    #[cfg(unix)]
    if runtime_info.runtime_type == RuntimeType::Native {
        make_executable(&ctx.dir().join("source"), &runtime_info.command, layout)?;
    }

    let crt_names: Vec<String> = crt_dlls.iter().map(|a| a.file_name()).collect();
    let dockerfile_content = containerize_dockerfile(
        &runtime_info,
        extra_copies,
        &runner_caps,
        layout,
        &crt_names,
    )?;
    let dockerfile_path = ctx.write_dockerfile(&dockerfile_content)?;

    // 9. Determine output tag
    let tag = options
        .tag
        .clone()
        .unwrap_or_else(|| make_containerize_tag(&options.source_dir));

    // 10. Build image
    let build_result = build_image(
        engine.as_ref(),
        &build_base,
        &dockerfile_path,
        &tag,
        ctx.dir(),
        false, // no --no-cache for containerize
    )
    .await;

    // 11. Clean up temp dir (runs on both success and failure)
    ctx.cleanup();
    build_result?;

    eprintln!(
        "{}",
        crate::container::wrap::runner_capability_note(&runner.analysis.caps)
    );
    Ok(BuildOutcome::Built { tag })
}

/// Build the containerize Dockerfile text from the detected runtime info.
fn containerize_dockerfile(
    runtime_info: &SourceRuntimeInfo,
    extra_copies: Vec<CopyEntry>,
    runner_caps: &str,
    layout: &'static GuestLayout,
    crt_dlls: &[String],
) -> Result<String, ContainerError> {
    ContainerizeDockerfileTemplate {
        runtime_type: runtime_info.runtime_type.clone(),
        base_image: runtime_info.base_image.clone(),
        runner_path: layout.runner_context_name.to_string(),
        policy_path: "policy.kdl".to_string(),
        command: runtime_info.command.clone(),
        extra_copies,
        runner_caps: runner_caps.to_string(),
        guest: layout,
        crt_dlls: crt_dlls.to_vec(),
    }
    .generate()
}

/// Runtime detection result for source directory analysis.
#[derive(Debug)]
struct SourceRuntimeInfo {
    runtime_type: RuntimeType,
    base_image: String,
    command: Vec<String>,
}

/// Detect runtime from a source directory by examining its contents.
///
/// If `base_image_override` is provided, skip detection and use it
/// directly. `layout` controls the guest-side path spellings and which
/// binary format counts as "native" (ELF for a Linux guest, PE for a
/// Windows one) — a Windows-based image detects its workload exe
/// rather than silently producing `/app/…` paths.
fn detect_runtime_from_source(
    source_dir: &Path,
    base_image_override: Option<&str>,
    layout: &GuestLayout,
) -> Result<SourceRuntimeInfo, ContainerError> {
    // If base image is explicitly set, try to detect runtime type but use provided image
    if let Some(base) = base_image_override {
        let (rt, cmd) = infer_runtime_from_dir(source_dir, layout);
        return Ok(SourceRuntimeInfo {
            runtime_type: rt,
            base_image: base.to_string(),
            command: cmd,
        });
    }

    let (rt, cmd) = infer_runtime_from_dir(source_dir, layout);
    let base_image = match rt {
        RuntimeType::NodeJs => "node:22-slim".to_string(),
        RuntimeType::Python => "python:3.13-slim".to_string(),
        RuntimeType::Native => match layout.guest_os {
            // Windows guests have no curated runtime base — an MSVC/PE
            // workload needs an explicit Windows base (e.g. Server Core)
            // rather than a linux default that cannot run it.
            TargetOs::Windows => {
                return Err(ContainerError::RuntimeDetect(format!(
                    "source directory '{}' contains a native Windows binary; \
                     pass --base-image with a Windows Server Core image",
                    source_dir.display()
                )));
            }
            _ => "debian:bookworm-slim".to_string(),
        },
        RuntimeType::Unknown => {
            return Err(ContainerError::RuntimeDetect(format!(
                "cannot detect runtime for source directory '{}': it has {}; \
                 a Windows binary needs --base-image with a Windows image",
                source_dir.display(),
                NO_SERVER_FOUND
            )));
        }
    };

    Ok(SourceRuntimeInfo {
        runtime_type: rt,
        base_image,
        command: cmd,
    })
}

const NO_SERVER_FOUND: &str = "no package.json, no requirements.txt, pyproject.toml or \
     setup.py, no main.py, app.py, server.py or __main__.py, and no native binary";

/// Refuse a source tree in which nothing to start was found. A base image
/// alone cannot make up for that.
fn require_command(info: &SourceRuntimeInfo, source_dir: &Path) -> Result<(), ContainerError> {
    if !info.command.is_empty() {
        return Ok(());
    }
    let reason = match info.runtime_type {
        RuntimeType::NodeJs if let Some(problem) = package_json_problem(source_dir) => {
            format!("Node.js cannot start with this package.json: {problem}")
        }
        RuntimeType::NodeJs if package_json_is_too_large(source_dir) => {
            "package.json is larger than 1 MiB, so its `main` and `bin` are not read, and \
             there is no index.js — add one that starts the server"
                .to_string()
        }
        RuntimeType::NodeJs => {
            "package.json has no `main` that names a file of the image and no `bin` that \
             `npx .` can start, and there is no index.js — build the project first, or add \
             one of them"
                .to_string()
        }
        RuntimeType::Python => "it has no main.py, app.py, server.py or __main__.py, and no \
             app/__main__.py — add one that starts the server"
            .to_string(),
        _ => format!("it has {NO_SERVER_FOUND} the base image can run"),
    };
    Err(ContainerError::RuntimeDetect(format!(
        "cannot detect the server command for source directory '{}': {reason}",
        source_dir.display()
    )))
}

/// Say that the packages the server needs have to come from the base image.
fn note_dependencies(info: &SourceRuntimeInfo, source_dir: &Path) {
    if may_need_packages(&info.runtime_type, source_dir) {
        eprintln!(
            "[containerize] note: no packages are installed, and node_modules and \
             virtualenvs are not copied — what the server depends on must already be in \
             base image '{}'",
            info.base_image
        );
    }
}

/// Whether the server may depend on packages: `false` only where its manifest
/// lists none, or for a native binary.
fn may_need_packages(runtime: &RuntimeType, source_dir: &Path) -> bool {
    match runtime {
        RuntimeType::NodeJs => read_package_json(source_dir, |json| {
            let dependencies = json.to_member("dependencies").ok()?.optional()?;
            Some(dependencies.to_object().ok()?.next().is_some())
        })
        .unwrap_or(false),
        RuntimeType::Python => {
            let is_requirement = |line: &str| !line.is_empty() && !line.starts_with('#');
            source_dir.join("pyproject.toml").exists()
                || source_dir.join("setup.py").exists()
                || crate::fspriv::read_text_bounded(
                    &source_dir.join("requirements.txt"),
                    MAX_PACKAGE_JSON_BYTES,
                )
                .map_or(true, |text| text.lines().map(str::trim).any(is_requirement))
        }
        _ => false,
    }
}

/// Infer runtime type and default command from source directory contents.
/// `layout` supplies the guest-side app directory and the native-binary
/// magic (ELF vs PE) the guest can actually execute.
fn infer_runtime_from_dir(source_dir: &Path, layout: &GuestLayout) -> (RuntimeType, Vec<String>) {
    let app = layout.app_dir;
    let has_python_manifest = ["pyproject.toml", "setup.py", "requirements.txt"]
        .iter()
        .any(|name| source_dir.join(name).exists());
    // Check for Node.js indicators
    if source_dir.join("package.json").exists() {
        if let Some(command) = node_command(source_dir, app) {
            return (RuntimeType::NodeJs, command);
        }
        // A Python project may have a package.json for its tools alone.
        let for_tools =
            || package_json_problem(source_dir).is_none() && !package_names_server(source_dir);
        if (has_python_manifest || for_tools())
            && let Some(command) = python_command(source_dir, app)
        {
            return (RuntimeType::Python, command);
        }
        return (RuntimeType::NodeJs, vec![]);
    }

    // Check for Python indicators
    if has_python_manifest {
        let command = python_command(source_dir, app).unwrap_or_default();
        return (RuntimeType::Python, command);
    }

    // Check for a native binary the guest can execute.
    if let Some(binary) = find_native_binary_in_dir(source_dir, layout.guest_os) {
        let name = binary
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("server");
        return (RuntimeType::Native, vec![format!("{app}/{name}")]);
    }

    // A script needs no manifest.
    if let Some(command) = python_command(source_dir, app) {
        return (RuntimeType::Python, command);
    }

    (RuntimeType::Unknown, vec![])
}

/// Source-staging budgets — charged against the bytes actually copied
/// (not pre-open metadata) so growth mid-staging cannot slip the cap.
const MAX_SOURCE_ENTRIES: u64 = 50_000;
const MAX_SOURCE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_SOURCE_FILE_BYTES: u64 = 512 * 1024 * 1024;

/// Largest package.json the runtime probe will parse — the manifest
/// is supplier-controlled input read before isolation, so it goes
/// through the bounded reader instead of an unlimited `read_to_string`.
const MAX_PACKAGE_JSON_BYTES: u64 = 1024 * 1024;

/// The first of `main`, `bin` and Node's default index.js that is there. An
/// unbuilt project names files that are not. Node starts nothing beside a
/// package.json that it cannot parse.
fn node_command(source_dir: &Path, app: &str) -> Option<Vec<String>> {
    if package_json_problem(source_dir).is_some() {
        return None;
    }
    let main = read_package_json_main(source_dir);
    if let Some(main) = main.filter(|main| node_finds(source_dir, main)) {
        return Some(vec!["node".to_string(), format!("{app}/{main}")]);
    }
    if npx_finds(source_dir) {
        return Some(vec!["npx".to_string(), ".".to_string()]);
    }
    node_finds(source_dir, "index.js").then(|| vec!["node".to_string(), format!("{app}/index.js")])
}

/// Whether `node <path>` finds a file in the image: the path itself, with an
/// extension that Node adds, or a directory with an entry of its own.
fn node_finds(source_dir: &Path, path: &str) -> bool {
    let is_file = |path: &str| is_copied_file(source_dir, path);
    let path = path.trim_end_matches('/');
    is_file(path)
        || ["js", "json", "node"]
            .iter()
            .any(|extension| is_file(&format!("{path}.{extension}")))
        || is_file(&format!("{path}/index.js"))
        || !matches!(path, "" | ".") && is_file(&format!("{path}/package.json"))
}

/// Whether `path` in the source tree is a file that the image gets. Symbolic
/// links and some names are not copied. `..` is resolved as Node does it,
/// without a look at the file system.
fn is_copied_file(source_dir: &Path, path: &str) -> bool {
    let mut names = Vec::new();
    for name in path.split('/') {
        match name {
            "" | "." => {}
            ".." if names.pop().is_none() => return false,
            ".." => {}
            name => names.push(name),
        }
    }
    let mut file = source_dir.to_path_buf();
    for name in names {
        file.push(name);
        if crate::fspriv::should_skip_build_entry(name) || file.is_symlink() {
            return false;
        }
    }
    file.is_file()
}

/// Whether `npx .` finds an executable. npm needs a package name, and starts
/// the `bin` that all commands share or else the one with that name. It does
/// not look into `directories.bin`.
fn npx_finds(source_dir: &Path) -> bool {
    read_package_json(source_dir, |json| {
        let name = json.to_member("name").ok()?.optional()?;
        let name = name.to_unquoted_string_str().ok()?;
        let command = name.rsplit('/').next()?;
        let bin = json.to_member("bin").ok()?.optional()?;
        let Ok(commands) = bin.to_object() else {
            let path = bin.to_unquoted_string_str().ok()?;
            return Some(is_copied_file(source_dir, &path));
        };
        let mut shared: Option<String> = None;
        let mut named = None;
        let mut differ = false;
        for (key, path) in commands {
            let Ok(path) = path.to_unquoted_string_str() else {
                continue;
            };
            let path = path.trim_start_matches("./").to_string();
            if key.to_unquoted_string_str().is_ok_and(|key| key == command) {
                named = Some(path.clone());
            }
            differ |= shared.as_ref().is_some_and(|shared| *shared != path);
            shared = Some(path);
        }
        let started = if differ { named } else { shared };
        Some(is_copied_file(source_dir, &started?))
    })
    .unwrap_or(false)
}

/// Whether package.json has a `main` or `bin`, be the file there or not.
fn package_names_server(source_dir: &Path) -> bool {
    let has = |json: nojson::RawJsonValue<'_, '_>, field| {
        json.to_member(field)
            .is_ok_and(|member| member.optional().is_some())
    };
    read_package_json(source_dir, |json| {
        Some(has(json, "main") || has(json, "bin"))
    })
    .unwrap_or(false)
}

/// The "main" field of package.json.
fn read_package_json_main(source_dir: &Path) -> Option<String> {
    read_package_json(source_dir, |json| {
        let main = json.to_member("main").ok()?.optional()?;
        Some(main.to_unquoted_string_str().ok()?.into_owned())
    })
}

fn read_package_json<T>(
    source_dir: &Path,
    read: impl FnOnce(nojson::RawJsonValue<'_, '_>) -> Option<T>,
) -> Option<T> {
    let content = package_json_text(source_dir).ok()?;
    let json = nojson::RawJson::parse(&content).ok()?;
    read(json.value())
}

/// The text of package.json. Node and npm both ignore a byte order mark.
fn package_json_text(source_dir: &Path) -> std::io::Result<String> {
    let path = source_dir.join("package.json");
    let mut text = crate::fspriv::read_text_bounded(&path, MAX_PACKAGE_JSON_BYTES)?;
    if text.starts_with('\u{feff}') {
        text.drain(..'\u{feff}'.len_utf8());
    }
    Ok(text)
}

/// Whether package.json is over the limit of what is read here. Node.js has no
/// such limit.
fn package_json_is_too_large(source_dir: &Path) -> bool {
    std::fs::metadata(source_dir.join("package.json"))
        .is_ok_and(|file| file.len() > MAX_PACKAGE_JSON_BYTES)
}

/// Why Node.js refuses the package.json that the image gets, if it does.
fn package_json_problem(source_dir: &Path) -> Option<String> {
    if !is_copied_file(source_dir, "package.json") || package_json_is_too_large(source_dir) {
        return None;
    }
    let text = match package_json_text(source_dir) {
        Ok(text) => text,
        Err(e) => return Some(format!("it cannot be read: {e}")),
    };
    match nojson::RawJson::parse(&text) {
        Ok(json) if json.value().to_object().is_ok() => None,
        Ok(_) => Some("it is not a JSON object".to_string()),
        Err(e) => {
            let before = text.get(..e.position()).unwrap_or(&text);
            let line = before.matches('\n').count() + 1;
            Some(format!("it is not valid JSON (line {line})"))
        }
    }
}

/// The command for a Python script with a common name, or an `app` package.
fn python_command(source_dir: &Path, app: &str) -> Option<Vec<String>> {
    for name in ["main.py", "app.py", "server.py", "__main__.py"] {
        if is_copied_file(source_dir, name) {
            return Some(vec!["python".to_string(), format!("{app}/{name}")]);
        }
    }
    let package = is_copied_file(source_dir, "app/__main__.py");
    package.then(|| ["python", "-m", "app"].map(str::to_string).to_vec())
}

/// Try to find a native binary the guest can execute in the source
/// directory (non-recursive): ELF for a Linux guest, PE for a Windows
/// one — a Windows workload is never pointed at an ELF it cannot run.
/// One with the exec bit comes first: object files and the like lack it.
fn find_native_binary_in_dir(source_dir: &Path, guest_os: TargetOs) -> Option<std::path::PathBuf> {
    let is_server = |entry: &std::fs::DirEntry| {
        let path = entry.path();
        if !is_copied_file(source_dir, &entry.file_name().to_string_lossy()) {
            return false;
        }
        // A library, such as a Python extension module, is no server.
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        match guest_os {
            TargetOs::Windows => {
                !name.ends_with(".dll")
                    && !name.ends_with(".pyd")
                    && crate::pe_magic::looks_like_pe(&path)
            }
            _ => !name.ends_with(".so") && !name.contains(".so.") && looks_like_elf(&path),
        }
    };
    std::fs::read_dir(source_dir)
        .ok()?
        .flatten()
        .filter(is_server)
        .map(|entry| entry.path())
        .min_by_key(|path| (!has_exec_bit(path), path.clone()))
}

fn has_exec_bit(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        path.metadata()
            .is_ok_and(|meta| meta.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        true
    }
}

/// Collect files from source directory into CopyEntry list.
fn collect_source_copies(
    source_dir: &Path,
    layout: &GuestLayout,
) -> Result<Vec<CopyEntry>, ContainerError> {
    let mut copies = Vec::new();

    let entries = std::fs::read_dir(source_dir).map_err(|e| {
        ContainerError::BuildFailed(format!(
            "failed to read source directory '{}': {e}",
            source_dir.display()
        ))
    })?;

    for entry in entries {
        let entry = entry.map_err(|e| {
            ContainerError::BuildFailed(format!("failed to read directory entry: {e}"))
        })?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy().to_string();

        // Skip common build artifacts and hidden directories
        if crate::fspriv::should_skip_build_entry(&name_str) {
            continue;
        }

        // Only emit COPY instructions for paths that would actually be copied.
        // A skipped symlink must not produce a corresponding COPY line.
        if entry
            .path()
            .symlink_metadata()
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false)
        {
            continue;
        }

        copies.push(CopyEntry {
            src: format!("source/{name_str}"),
            dst: format!("{}/{name_str}", layout.app_dir),
            executable: false,
        });
    }

    Ok(copies)
}

/// Copy the source directory contents into the build context under "source/".
///
/// The untrusted tree cannot redirect the copy mid-walk: each file is
/// opened without following its final-component link and proven to
/// resolve inside the canonicalized `source_dir` before its bytes are
/// read from that open handle, and multiply-linked files copy only when
/// the tree accounts for every name the object carries — a hard link
/// planted to out-of-tree content fails the build (`fspriv::safe_copy_dir`).
fn copy_source_to_context(source_dir: &Path, ctx: &BuildContext) -> Result<(), ContainerError> {
    let ctx_source = ctx.dir().join("source");
    let root = crate::fspriv::canonical_root(source_dir).map_err(|e| {
        ContainerError::BuildFailed(format!(
            "failed to canonicalize source directory '{}': {e}",
            source_dir.display()
        ))
    })?;
    // The untrusted tree is staged before isolation: entry count,
    // aggregate bytes, and per-file size are all hard limits charged
    // against the bytes actually streamed, and a budget failure drops
    // the build context (which deletes the partial copy).
    let mut budget =
        crate::fspriv::CopyBudget::new(MAX_SOURCE_ENTRIES, MAX_SOURCE_BYTES, MAX_SOURCE_FILE_BYTES);
    crate::fspriv::safe_copy_dir(
        source_dir,
        &ctx_source,
        &root,
        0,
        &|name| crate::fspriv::should_skip_build_entry(name),
        &mut budget,
    )
    .map_err(|e| {
        ContainerError::BuildFailed(format!(
            "failed to stage source directory '{}': {e}",
            source_dir.display()
        ))
    })
}

/// Set the exec bit that the staged server binary may lack.
#[cfg(unix)]
fn make_executable(
    staged: &Path,
    command: &[String],
    layout: &GuestLayout,
) -> Result<(), ContainerError> {
    use std::os::unix::fs::PermissionsExt;
    let name = command
        .first()
        .and_then(|path| path.strip_prefix(layout.app_dir))
        .map(|name| name.trim_start_matches('/'));
    let Some(name) = name else { return Ok(()) };
    let binary = staged.join(name);
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).map_err(|e| {
        ContainerError::BuildFailed(format!(
            "cannot make '{}' executable: {e}",
            binary.display()
        ))
    })
}

/// Generate a default tag for containerize: `<dir-name>-secured:latest`.
/// An image name takes only lowercase ASCII letters and digits, with single
/// separators between them.
fn make_containerize_tag(source_dir: &Path) -> String {
    let name = source_dir
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let mut tag = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            tag.push(c);
        } else if tag.ends_with(|last: char| last.is_ascii_alphanumeric()) {
            tag.push(if matches!(c, '.' | '_') { c } else { '-' });
        } else if c == '-' && tag.ends_with('-') || c == '_' && is_one_underscore(&tag) {
            tag.push(c);
        }
    }
    let tag = match tag.trim_end_matches(['.', '_', '-']) {
        "" => "mcp-server",
        tag => tag,
    };
    format!("{tag}-secured:latest")
}

fn is_one_underscore(tag: &str) -> bool {
    tag.ends_with('_') && !tag.ends_with("__")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn make_temp_dir(label: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mcp_writ_containerize_test_{label}_{}",
            crate::fspriv::unique_suffix()
        )); // nosemgrep: rust.lang.security.temp-dir.temp-dir
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    // -- infer_runtime_from_dir -----------------------------------------------

    #[test]
    fn test_detect_nodejs_from_package_json() {
        let dir = make_temp_dir("detect_node");
        fs::write(
            dir.join("package.json"),
            r#"{"name":"test","main":"server.js"}"#,
        )
        .unwrap();
        fs::write(dir.join("server.js"), "").unwrap();

        let (rt, cmd) = infer_runtime_from_dir(&dir, &guest_layout::LINUX);
        assert_eq!(rt, RuntimeType::NodeJs);
        assert_eq!(cmd, vec!["node", "/app/server.js"]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_detect_nodejs_no_main() {
        let dir = make_temp_dir("detect_node_no_main");
        fs::write(dir.join("package.json"), r#"{"name":"test"}"#).unwrap();

        let (rt, cmd) = infer_runtime_from_dir(&dir, &guest_layout::LINUX);
        assert_eq!(rt, RuntimeType::NodeJs);
        assert!(cmd.is_empty(), "{cmd:?}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_package_starts_the_first_file_that_is_there() {
        let dir = make_temp_dir("detect_node_start");
        for file in ["m.js", "cli.js", "lib/index.js", "node_modules/x/x.js"] {
            fs::create_dir_all(dir.join(file).parent().unwrap()).unwrap();
            fs::write(dir.join(file), "").unwrap();
        }
        let command = |package: &str| {
            fs::write(dir.join("package.json"), package).unwrap();
            let info = detect_runtime_from_source(&dir, None, &guest_layout::LINUX).unwrap();
            assert_eq!(info.runtime_type, RuntimeType::NodeJs, "{package}");
            (require_command(&info, &dir).is_ok(), info.command.join(" "))
        };
        let nothing_there = [
            "{}",
            r#"{"directories":{}}"#,
            r#"{"main":"dist/index.js"}"#,
            r#"{"main":"node_modules/x/x.js"}"#,
            r#"{"main":"../m.js"}"#,
            r#"{"name":"t","bin":"dist/cli.js"}"#,
            r#"{"name":"t","bin":{"a":"dist/cli.js"}}"#,
            // `npx .` cannot start these.
            r#"{"bin":"cli.js"}"#,
            r#"{"name":"t","bin":{"a":"dist/cli.js","b":"./cli.js"}}"#,
            r#"{"name":"t","directories":{"bin":"lib"}}"#,
        ];
        for package in nothing_there {
            assert_eq!(command(package), (false, String::new()), "{package}");
        }
        assert_eq!(command(r#"{"main":"."}"#), (false, String::new()));
        for (package, expected) in [
            (r#"{"main":"m.js","bin":"cli.js"}"#, "node /app/m.js"),
            (r#"{"main":"./m.js"}"#, "node /app/./m.js"),
            (r#"{"main":"m"}"#, "node /app/m"),
            (r#"{"main":"lib"}"#, "node /app/lib"),
            (r#"{"main":"m.js/"}"#, "node /app/m.js/"),
            (r#"{"main":"dist/../m.js"}"#, "node /app/dist/../m.js"),
            (r#"{"name":"t","main":"dist/a.js","bin":"cli.js"}"#, "npx ."),
            (r#"{"name":"t","bin":{"a":"cli.js"}}"#, "npx ."),
            (
                r#"{"name":"t","bin":{"a":"cli.js","b":"./cli.js"}}"#,
                "npx .",
            ),
            (
                r#"{"name":"@s/t","bin":{"a":"dist/a.js","t":"cli.js"}}"#,
                "npx .",
            ),
        ] {
            assert_eq!(command(package), (true, expected.into()), "{package}");
        }

        fs::write(dir.join("index.js"), "").unwrap();
        for package in nothing_there {
            let expected = (true, "node /app/index.js".to_string());
            assert_eq!(command(package), expected, "{package}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_python_project_needs_a_script_or_an_app_package() {
        for manifest in ["requirements.txt", "pyproject.toml", "setup.py"] {
            let dir = make_temp_dir("detect_python_start");
            fs::write(dir.join(manifest), "").unwrap();
            fs::create_dir(dir.join("app")).unwrap();
            fs::write(dir.join("app").join("__init__.py"), "").unwrap();
            let info = detect_runtime_from_source(&dir, None, &guest_layout::LINUX).unwrap();
            assert_eq!(info.runtime_type, RuntimeType::Python);
            let err = require_command(&info, &dir).unwrap_err().to_string();
            assert!(err.contains("app/__main__.py"), "{err}");

            fs::write(dir.join("app").join("__main__.py"), "").unwrap();
            let info = detect_runtime_from_source(&dir, None, &guest_layout::LINUX).unwrap();
            assert_eq!(info.command, ["python", "-m", "app"]);
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_is_not_copied_and_so_not_started() {
        use std::os::unix::fs::symlink;
        let dir = make_temp_dir("detect_symlink");
        let elsewhere = make_temp_dir("detect_symlink_target");
        for file in ["__main__.py", "index.js"] {
            fs::write(elsewhere.join(file), "").unwrap();
        }
        fs::write(elsewhere.join("native"), b"\x7fELF\0\0\0\0").unwrap();
        symlink(&elsewhere, dir.join("app")).unwrap();
        for link in ["native", "server.py", "index.js"] {
            let target = if link == "native" { link } else { "index.js" };
            symlink(elsewhere.join(target), dir.join(link)).unwrap();
        }
        assert_eq!(
            infer_runtime_from_dir(&dir, &guest_layout::LINUX),
            (RuntimeType::Unknown, vec![])
        );
        for package in ["{}", r#"{"main":"index.js"}"#, r#"{"main":"app"}"#] {
            fs::write(dir.join("package.json"), package).unwrap();
            let (_, cmd) = infer_runtime_from_dir(&dir, &guest_layout::LINUX);
            assert!(cmd.is_empty(), "{package}: {cmd:?}");
        }
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&elsewhere);
    }

    #[test]
    fn a_broken_package_json_is_named_as_the_reason() {
        let dir = make_temp_dir("detect_broken_json");
        let package = |json: &[u8]| fs::write(dir.join("package.json"), json).unwrap();
        let detect = || {
            let info = detect_runtime_from_source(&dir, Some("img"), &guest_layout::LINUX).unwrap();
            require_command(&info, &dir)
                .map(|()| info.command.join(" "))
                .map_err(|e| e.to_string())
        };
        fs::write(dir.join("index.js"), "").unwrap();
        fs::write(dir.join("s.js"), "").unwrap();
        // Node and npm take a file that begins with a byte order mark.
        package(b"\xef\xbb\xbf{\"main\":\"s.js\"}");
        assert_eq!(detect().unwrap(), "node /app/s.js");
        for (json, reason) in [
            (
                &b"{\n  \"main\": \"s.js\",\n}"[..],
                "not valid JSON (line 3)",
            ),
            (b"", "not valid JSON (line 1)"),
            (b"[]", "not a JSON object"),
            (b"\xff\xfe{\0}\0", "cannot be read"),
        ] {
            package(json);
            let error = detect().unwrap_err();
            assert!(error.contains(reason), "{error}");
        }
        // It may be the package.json of a server, unless Python has its own.
        fs::write(dir.join("server.py"), "").unwrap();
        assert!(detect().is_err());
        fs::write(dir.join("requirements.txt"), "").unwrap();
        assert_eq!(detect().unwrap(), "python /app/server.py");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_large_package_json_is_not_reported_as_broken() {
        let dir = make_temp_dir("detect_large_json");
        let spaces = " ".repeat(MAX_PACKAGE_JSON_BYTES as usize);
        fs::write(dir.join("package.json"), format!("{{{spaces}}}")).unwrap();
        let detect =
            || detect_runtime_from_source(&dir, Some("img"), &guest_layout::LINUX).unwrap();
        let error = require_command(&detect(), &dir).unwrap_err().to_string();
        assert!(error.contains("larger than 1 MiB"), "{error}");
        fs::write(dir.join("index.js"), "").unwrap();
        assert_eq!(detect().command, ["node", "/app/index.js"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_package_json_for_tools_does_not_hide_a_python_server() {
        let dir = make_temp_dir("detect_mixed");
        let runtime = || infer_runtime_from_dir(&dir, &guest_layout::LINUX).0;
        let package = |json: &str| fs::write(dir.join("package.json"), json).unwrap();
        fs::write(dir.join("server.py"), "").unwrap();
        package(r#"{"devDependencies":{"prettier":"3"}}"#);
        assert_eq!(runtime(), RuntimeType::Python);
        // An unbuilt Node project with a script beside it.
        package(r#"{"main":"dist/index.js"}"#);
        assert_eq!(runtime(), RuntimeType::NodeJs);
        // `npm init` writes a `main` whether the file is there or not.
        fs::write(dir.join("requirements.txt"), "mcp").unwrap();
        assert_eq!(runtime(), RuntimeType::Python);
        fs::create_dir(dir.join("dist")).unwrap();
        fs::write(dir.join("dist/index.js"), "").unwrap();
        assert_eq!(runtime(), RuntimeType::NodeJs);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_server_binary_becomes_executable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = make_temp_dir("detect_exec_bit");
        let mode = |name: &str| fs::metadata(dir.join(name)).unwrap().permissions().mode();
        let set = |name: &str, mode| {
            fs::write(dir.join(name), b"\x7fELF\0\0\0\0").unwrap();
            fs::set_permissions(dir.join(name), fs::Permissions::from_mode(mode)).unwrap();
        };
        let command = || infer_runtime_from_dir(&dir, &guest_layout::LINUX).1;
        set("a.o", 0o644);
        set("server", 0o755);
        assert_eq!(command(), ["/app/server"]);
        set("server", 0o644);
        fs::remove_file(dir.join("a.o")).unwrap();
        make_executable(&dir, &command(), &guest_layout::LINUX).unwrap();
        assert_eq!(mode("server") & 0o777, 0o755);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_python_script_needs_no_manifest() {
        let dir = make_temp_dir("detect_python_bare");
        fs::write(dir.join("server.py"), "").unwrap();
        let info = detect_runtime_from_source(&dir, None, &guest_layout::LINUX).unwrap();
        assert_eq!(info.runtime_type, RuntimeType::Python);
        assert_eq!(info.command, ["python", "/app/server.py"]);
        assert!(require_command(&info, &dir).is_ok());

        for library in ["_cffi_backend.cpython-312-x86_64-linux-gnu.so", "libz.so.1"] {
            fs::write(dir.join(library), b"\x7fELF\0\0\0\0").unwrap();
        }
        let (rt, _) = infer_runtime_from_dir(&dir, &guest_layout::LINUX);
        assert_eq!(rt, RuntimeType::Python);

        fs::write(dir.join("native"), b"\x7fELF\0\0\0\0").unwrap();
        let (rt, _) = infer_runtime_from_dir(&dir, &guest_layout::LINUX);
        assert_eq!(rt, RuntimeType::Native);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn packages_are_expected_unless_the_manifest_lists_none() {
        let dir = make_temp_dir("dependencies");
        for (package, expected) in [
            (r#"{"name":"t"}"#, false),
            (r#"{"dependencies":{},"devDependencies":{"a":"1"}}"#, false),
            (r#"{"dependencies":{"a":"1"}}"#, true),
        ] {
            fs::write(dir.join("package.json"), package).unwrap();
            let found = may_need_packages(&RuntimeType::NodeJs, &dir);
            assert_eq!(found, expected, "{package}");
        }
        assert!(may_need_packages(&RuntimeType::Python, &dir));
        for (requirements, expected) in [("# none\n\n", false), ("# one\nmcp==1\n", true)] {
            fs::write(dir.join("requirements.txt"), requirements).unwrap();
            let found = may_need_packages(&RuntimeType::Python, &dir);
            assert_eq!(found, expected, "{requirements}");
        }
        fs::write(dir.join("requirements.txt"), "").unwrap();
        fs::write(dir.join("pyproject.toml"), "").unwrap();
        assert!(may_need_packages(&RuntimeType::Python, &dir));
        assert!(!may_need_packages(&RuntimeType::Native, &dir));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_detect_python_from_requirements() {
        let dir = make_temp_dir("detect_python_req");
        fs::write(dir.join("requirements.txt"), "flask\n").unwrap();
        fs::write(dir.join("app.py"), "print('hi')").unwrap();

        let (rt, cmd) = infer_runtime_from_dir(&dir, &guest_layout::LINUX);
        assert_eq!(rt, RuntimeType::Python);
        assert_eq!(cmd, vec!["python", "/app/app.py"]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_detect_python_from_pyproject() {
        let dir = make_temp_dir("detect_python_pyp");
        fs::write(dir.join("pyproject.toml"), "[project]\nname=\"test\"\n").unwrap();
        fs::write(dir.join("main.py"), "print('hi')").unwrap();

        let (rt, cmd) = infer_runtime_from_dir(&dir, &guest_layout::LINUX);
        assert_eq!(rt, RuntimeType::Python);
        assert_eq!(cmd, vec!["python", "/app/main.py"]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_detect_python_no_entry() {
        let dir = make_temp_dir("detect_python_no_entry");
        fs::write(dir.join("setup.py"), "").unwrap();

        let (rt, cmd) = infer_runtime_from_dir(&dir, &guest_layout::LINUX);
        assert_eq!(rt, RuntimeType::Python);
        assert!(cmd.is_empty(), "{cmd:?}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_detect_native_elf() {
        let dir = make_temp_dir("detect_native");
        let mut data = vec![0x7f, b'E', b'L', b'F'];
        data.extend_from_slice(&[0u8; 60]);
        fs::write(dir.join("my-server"), &data).unwrap();

        let (rt, cmd) = infer_runtime_from_dir(&dir, &guest_layout::LINUX);
        assert_eq!(rt, RuntimeType::Native);
        assert_eq!(cmd, vec!["/app/my-server"]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_detect_unknown() {
        let dir = make_temp_dir("detect_unknown");
        fs::write(dir.join("README.md"), "hello").unwrap();

        let (rt, _cmd) = infer_runtime_from_dir(&dir, &guest_layout::LINUX);
        assert_eq!(rt, RuntimeType::Unknown);

        let _ = fs::remove_dir_all(&dir);
    }

    // -- detect_runtime_from_source -------------------------------------------

    #[test]
    fn test_detect_runtime_with_override() {
        let dir = make_temp_dir("detect_override");
        fs::write(dir.join("README.md"), "hello").unwrap();

        let result = detect_runtime_from_source(&dir, Some("custom:latest"), &guest_layout::LINUX);
        assert!(result.is_ok());
        let info = result.unwrap();
        assert_eq!(info.base_image, "custom:latest");
        let err = require_command(&info, &dir).unwrap_err().to_string();
        assert!(err.contains("cannot detect the server command"), "{err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_detect_runtime_unknown_errors() {
        let dir = make_temp_dir("detect_unknown_err");
        fs::write(dir.join("README.md"), "hello").unwrap();

        let result = detect_runtime_from_source(&dir, None, &guest_layout::LINUX);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("cannot detect runtime"));
        assert!(err.contains("--base-image"));

        let _ = fs::remove_dir_all(&dir);
    }

    // -- collect_source_copies ------------------------------------------------

    #[test]
    fn test_collect_source_copies_skips_hidden() {
        let dir = make_temp_dir("collect_skip");
        fs::write(dir.join("app.js"), "").unwrap();
        fs::write(dir.join(".env"), "SECRET=x").unwrap();
        fs::create_dir_all(dir.join("node_modules/pkg")).unwrap();
        fs::write(dir.join("node_modules/pkg/index.js"), "").unwrap();

        let copies = collect_source_copies(&dir, &guest_layout::LINUX).unwrap();
        let names: Vec<&str> = copies.iter().map(|c| c.src.as_str()).collect();
        assert!(names.contains(&"source/app.js"));
        assert!(!names.iter().any(|n| n.contains(".env")));
        assert!(!names.iter().any(|n| n.contains("node_modules")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_collect_source_copies_includes_files() {
        let dir = make_temp_dir("collect_files");
        fs::write(dir.join("server.py"), "").unwrap();
        fs::write(dir.join("config.yaml"), "").unwrap();

        let copies = collect_source_copies(&dir, &guest_layout::LINUX).unwrap();
        assert_eq!(copies.len(), 2);

        let _ = fs::remove_dir_all(&dir);
    }

    // -- make_containerize_tag ------------------------------------------------

    #[test]
    fn test_make_containerize_tag() {
        let tag = make_containerize_tag(Path::new("/home/user/my-mcp-server"));
        assert_eq!(tag, "my-mcp-server-secured:latest");
    }

    #[test]
    fn a_default_tag_is_always_a_valid_image_name() {
        for (dir, name) in [
            ("MyServer", "myserver"),
            ("my server", "my-server"),
            ("a.b_c__d--e", "a.b_c__d--e"),
            ("a..b___c._d", "a.b__c.d"),
            ("_x (1)_", "x-1"),
            ("日本語", "mcp-server"),
            ("日本語app", "app"),
            (".", "mcp-server"),
        ] {
            let tag = make_containerize_tag(Path::new(dir));
            assert_eq!(tag, format!("{name}-secured:latest"), "{dir}");
        }
    }

    #[test]
    fn test_make_containerize_tag_simple() {
        let tag = make_containerize_tag(Path::new("myapp"));
        assert_eq!(tag, "myapp-secured:latest");
    }

    // -- command_from_package_json --------------------------------------------

    #[test]
    fn test_read_package_json_main_exists() {
        let dir = make_temp_dir("pkg_main");
        fs::write(dir.join("package.json"), r#"{"main":"index.js"}"#).unwrap();
        assert_eq!(read_package_json_main(&dir), Some("index.js".to_string()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_read_package_json_main_missing() {
        let dir = make_temp_dir("pkg_no_main");
        fs::write(dir.join("package.json"), r#"{"name":"test"}"#).unwrap();
        assert_eq!(read_package_json_main(&dir), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_read_package_json_not_found() {
        let dir = make_temp_dir("pkg_not_found");
        assert_eq!(read_package_json_main(&dir), None);
        let _ = fs::remove_dir_all(&dir);
    }

    // -- looks_like_elf ---------------------------------------------------------

    #[test]
    fn test_looks_like_elf_true() {
        let dir = make_temp_dir("is_elf_true");
        let path = dir.join("binary");
        let mut data = vec![0x7f, b'E', b'L', b'F'];
        data.extend_from_slice(&[0u8; 60]);
        fs::write(&path, &data).unwrap();
        assert!(looks_like_elf(&path));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_looks_like_elf_false() {
        let dir = make_temp_dir("is_elf_false");
        let path = dir.join("script.sh");
        fs::write(&path, "#!/bin/bash\n").unwrap();
        assert!(!looks_like_elf(&path));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_looks_like_elf_nonexistent() {
        assert!(!looks_like_elf(Path::new("/nonexistent/path")));
    }
}

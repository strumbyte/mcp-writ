use std::path::PathBuf;

use crate::container::engine::EngineKind;
use crate::execution::IsolationKind;

use super::{CliOutput, PlanArgs};

/// Record `msg` as the parse/semantic failure the `plan` command reports
/// as status `invalid` (exit 2).
fn invalid_args(mut args: PlanArgs, msg: String) -> CliOutput {
    args.invalid_input = Some(msg);
    CliOutput::Plan(args)
}

/// Parse `plan` arguments.
///
/// `plan` has two mutually exclusive modes:
///   native: `mcp-writ plan --policy <path> -- <command> [args...]`
///   image:  `mcp-writ plan --engine <engine> --image <ref> [--policy <path>]`
///
/// Unlike the other subcommands, this parser never returns `Err`: a
/// malformed invocation is a *result*, not a usage error — it is recorded
/// in `PlanArgs::invalid_input` so the command can emit the
/// machine-readable `invalid` status with exit code 2. `--help` output is
/// still honored via [`CliOutput::Info`].
pub(super) fn parse_plan_args(
    mut raw: noargs::RawArgs,
    command: Vec<String>,
) -> Result<CliOutput, crate::error::CliError> {
    let mut args = PlanArgs::default();
    let mut missing_value = None;
    match super::parse_run::parse_sandbox_options(&mut raw) {
        Ok(options) => args.sandbox = options,
        Err(e) => missing_value = Some(e.to_string()),
    }
    // A missing option value is deferred, not an early return: every
    // option — including --report — is parsed and stored before the
    // first error is reported, so an `invalid` result still honors a
    // requested report destination.

    // --policy <path> (optional)
    let policy_taken = noargs::opt("policy")
        .short('p')
        .doc("Path to policy file")
        .take(&mut raw);
    if policy_taken.is_value_present() && !policy_taken.value().is_empty() {
        args.policy = Some(PathBuf::from(policy_taken.value()));
    } else if policy_taken.is_present() {
        missing_value.get_or_insert_with(|| "--policy requires a file path".to_string());
    }

    // --server <name> (optional)
    let server_taken = noargs::opt("server")
        .doc("Server identity to bind from a multi-server policy")
        .take(&mut raw);
    if server_taken.is_value_present() && !server_taken.value().is_empty() {
        args.server = Some(server_taken.value().to_string());
    } else if server_taken.is_present() {
        missing_value.get_or_insert_with(|| "--server requires a server name".to_string());
    }

    // --engine docker|podman|buildah|wslc (image mode only). `wslc` is an
    // implemented engine — plan's wsl.* / wslc.* checks record the host's
    // WSL environment (presence, version facts, unprobed runtime) for it.
    let engine_taken = noargs::opt("engine")
        .short('e')
        .doc(
            "Container engine: docker, podman, buildah, or wslc (auto-detect if \
             omitted; wslc is a Windows-host explicit choice — WSL Containers \
             session VM, linux/amd64 guest, validated wslc 3.0.x line)",
        )
        .take(&mut raw);
    let mut engine_error = None;
    if engine_taken.is_value_present() {
        match engine_taken.value().parse::<EngineKind>() {
            Ok(e) => args.engine = Some(e),
            Err(e) => engine_error = Some(e.to_string()),
        }
    } else if engine_taken.is_present() {
        missing_value.get_or_insert_with(|| {
            "--engine requires a value: docker, podman, buildah, or wslc".to_string()
        });
    }

    // --isolation <kind> (image mode only). Parsed like --engine: the
    // vocabulary recognizes every kind, and whether a backend implements
    // it is a plan check — `diagnose` reports the unimplemented method as
    // blocked, never as a plan that would silently run normally.
    let isolation_taken = noargs::opt("isolation")
        .doc(
            "Isolation method for the workload (image mode): container \
             (default); kata (Linux host, docker with the kata runtime \
             registered); apple-container (macOS 26+ on Apple Silicon, \
             Apple's `container` tool running, linux/arm64 image); hyperv \
             (Windows x86-64 host, docker engine in Windows-containers mode, \
             windows/amd64 image not newer than the host build); \
             windows-sandbox uses a command payload with --sandbox-payload and --sandbox-state",
        )
        .take(&mut raw);
    let mut isolation_error = None;
    if isolation_taken.is_value_present() && !isolation_taken.value().is_empty() {
        match IsolationKind::parse(isolation_taken.value()) {
            Ok(k) => args.isolation = Some(k),
            Err(e) => isolation_error = Some(e),
        }
    } else if isolation_taken.is_present() {
        missing_value.get_or_insert_with(|| {
            "--isolation requires a value: container, kata, apple-container, \
             hyperv, or windows-sandbox"
                .to_string()
        });
    }

    // --windows-mechanism <appcontainer|psec> (native mode only)
    let mech_taken = noargs::opt("windows-mechanism")
        .doc(
            "Native Windows sandbox mechanism (native mode): appcontainer \
             (default) or psec (conditional — capability-probed per launch, \
             never falls back)",
        )
        .take(&mut raw);
    let mut mech_error = None;
    if mech_taken.is_value_present() {
        match crate::execution::WindowsNativeMechanism::parse(mech_taken.value()) {
            Ok(m) => args.windows_mechanism = Some(m),
            Err(e) => mech_error = Some(e),
        }
    } else if mech_taken.is_present() {
        missing_value.get_or_insert_with(|| {
            "--windows-mechanism requires a value: appcontainer or psec".to_string()
        });
    }

    // --linux-mechanism <auto|namespaced|native> (native mode only)
    let linux_mech_taken = noargs::opt("linux-mechanism")
        .doc(
            "Linux egress mechanism (native mode): auto (default), namespaced \
             (userns+netns TUN proxy), or native (Landlock+seccomp). The plan \
             reports what the selection would bind and why",
        )
        .take(&mut raw);
    let mut linux_mech_error = None;
    if linux_mech_taken.is_value_present() {
        match crate::execution::LinuxMechanismRequest::parse(linux_mech_taken.value()) {
            Ok(m) => args.linux_mechanism = Some(m),
            Err(e) => linux_mech_error = Some(e),
        }
    } else if linux_mech_taken.is_present() {
        missing_value.get_or_insert_with(|| {
            "--linux-mechanism requires a value: auto, namespaced, or native".to_string()
        });
    }

    // --dns-upstream <ip>[:port] — the resolver the namespaced route's
    // embedded DNS gate would forward to (default: resolv.conf).
    let dns_upstream_taken = noargs::opt("dns-upstream")
        .doc(
            "DNS resolver the namespaced route's embedded gate forwards to \
             (IP literal, default port 53; default: first dialable nameserver \
             in /etc/resolv.conf)",
        )
        .take(&mut raw);
    let mut dns_upstream_error = None;
    if dns_upstream_taken.is_value_present() {
        match super::parse_dns_gate::parse_ip_endpoint(dns_upstream_taken.value(), 53) {
            Ok(a) => args.dns_upstream = Some(a),
            Err(e) => dns_upstream_error = Some(e),
        }
    } else if dns_upstream_taken.is_present() {
        missing_value
            .get_or_insert_with(|| "--dns-upstream requires a value: <ip>[:port]".to_string());
    }

    // --image <ref> (image mode)
    let image_taken = noargs::opt("image")
        .doc("Container image reference to plan a run-image for")
        .take(&mut raw);
    if image_taken.is_value_present() && !image_taken.value().is_empty() {
        args.image = Some(image_taken.value().to_string());
    } else if image_taken.is_present() {
        missing_value.get_or_insert_with(|| "--image requires an image reference".to_string());
    }

    // --allow-mutable-tag (image mode only)
    args.allow_mutable_tag = noargs::flag("allow-mutable-tag")
        .doc("Allow a tag-only image reference (default: require @sha256:<digest>)")
        .take(&mut raw)
        .is_present();

    // --runner-binary <path> (image mode only) — the host-authenticated
    // runner whose bytes the planned launch would mount. Image-contained
    // runner bytes are never a substitute.
    let runner_taken = noargs::opt("runner-binary")
        .doc(
            "Host-side mcp-secure-runner to evaluate for the image launch \
             (default: MCP_SECURE_RUNNER_PATH, then the packaged runners/ drop)",
        )
        .take(&mut raw);
    if runner_taken.is_value_present() && !runner_taken.value().is_empty() {
        args.runner_binary = Some(PathBuf::from(runner_taken.value()));
    } else if runner_taken.is_present() {
        missing_value.get_or_insert_with(|| {
            "--runner-binary requires a path to the mcp-secure-runner binary".to_string()
        });
    }

    // --report <path> (optional; default: the JSON result goes to stdout)
    let report_taken = noargs::opt("report")
        .doc("Write the plan result JSON to this path instead of stdout")
        .take(&mut raw);
    if report_taken.is_value_present() && !report_taken.value().is_empty() {
        args.report = Some(PathBuf::from(report_taken.value()));
    } else if report_taken.is_present() {
        missing_value.get_or_insert_with(|| "--report requires a file path".to_string());
    }

    // -v / --verbose
    args.verbose = if noargs::flag("verbose")
        .short('v')
        .doc("Increase log verbosity")
        .take(&mut raw)
        .is_present()
    {
        1u8
    } else {
        0u8
    };

    args.command = command;

    // A missing option value is reported before leftover-argument and
    // bad-value errors — the same precedence the early returns gave.
    if let Some(msg) = missing_value {
        return Ok(invalid_args(args, msg));
    }

    // Help-only positional for `-- <command> [args...]`: `parse_from`
    // splits the trailing argv off before noargs sees it, so this entry
    // exists purely to document it — in help mode `Arg::take` consumes
    // nothing and real parsing still reads the pre-split `command`.
    if raw.metadata().help_mode {
        noargs::arg("[-- <command> [args...]]")
            .doc("The native-launch command and its arguments (alternative to --image)")
            .take(&mut raw);
    }

    // Unknown/malformed flags surface here — for `plan` they are a
    // machine-readable `invalid` result, not a usage error. `--help`
    // still produces help text.
    match raw.finish() {
        Ok(Some(help)) => return Ok(CliOutput::Info(help)),
        Ok(None) => {}
        Err(e) => {
            return Ok(invalid_args(args, format!("unrecognized arguments: {e:?}")));
        }
    }

    if let Some(e) = engine_error {
        return Ok(invalid_args(args, format!("invalid --engine value: {e}")));
    }
    if let Some(e) = isolation_error {
        return Ok(invalid_args(
            args,
            format!("invalid --isolation value: {e}"),
        ));
    }
    if let Some(e) = mech_error {
        return Ok(invalid_args(
            args,
            format!("invalid --windows-mechanism value: {e}"),
        ));
    }
    if let Some(e) = linux_mech_error {
        return Ok(invalid_args(
            args,
            format!("invalid --linux-mechanism value: {e}"),
        ));
    }
    if let Some(e) = dns_upstream_error {
        return Ok(invalid_args(
            args,
            format!("invalid --dns-upstream value: {e}"),
        ));
    }

    // Mode selection: --image and a trailing command are mutually
    // exclusive; exactly one is required.
    match (args.image.is_some(), args.command.is_empty()) {
        (true, false) => {
            return Ok(invalid_args(
                args,
                "--image and -- <command> are mutually exclusive: plan targets \
                 either a native command or a container image"
                    .to_string(),
            ));
        }
        (false, true) => {
            return Ok(invalid_args(
                args,
                "plan requires a target: -- <command> for a native launch or \
                 --image <ref> for a container image"
                    .to_string(),
            ));
        }
        _ => {}
    }
    if args.engine.is_some() && args.image.is_none() {
        return Ok(invalid_args(
            args,
            "--engine only applies together with --image".to_string(),
        ));
    }
    if args
        .isolation
        .is_some_and(|k| k != IsolationKind::WindowsSandbox)
        && args.image.is_none()
    {
        return Ok(invalid_args(
            args,
            "--isolation only applies together with --image".to_string(),
        ));
    }
    if args.isolation != Some(IsolationKind::WindowsSandbox)
        && (args.sandbox.payload.is_some()
            || args.sandbox.state_dir.is_some()
            || args.sandbox.runtime_dir.is_some())
    {
        return Ok(invalid_args(
            args,
            "--sandbox-* requires --isolation windows-sandbox".into(),
        ));
    }
    if args.allow_mutable_tag && args.image.is_none() {
        return Ok(invalid_args(
            args,
            "--allow-mutable-tag only applies together with --image".to_string(),
        ));
    }
    if args.runner_binary.is_some() && args.image.is_none() {
        return Ok(invalid_args(
            args,
            "--runner-binary only applies together with --image".to_string(),
        ));
    }
    if args.windows_mechanism.is_some() && args.image.is_some() {
        return Ok(invalid_args(
            args,
            "--windows-mechanism selects a native-launch mechanism; it does \
             not apply to --image (a container/VM substrate)"
                .to_string(),
        ));
    }
    if args.windows_mechanism.is_some() && args.isolation == Some(IsolationKind::WindowsSandbox) {
        return Ok(invalid_args(
            args,
            "--windows-mechanism selects a native-launch mechanism; it cannot \
             be combined with --isolation windows-sandbox (a VM boundary)"
                .to_string(),
        ));
    }
    if args.image.is_some() && (args.linux_mechanism.is_some() || args.dns_upstream.is_some()) {
        return Ok(invalid_args(
            args,
            "--linux-mechanism/--dns-upstream select native-launch egress \
             controls; they do not apply to --image (a container/VM substrate)"
                .to_string(),
        ));
    }
    if args.isolation == Some(IsolationKind::WindowsSandbox)
        && (args.linux_mechanism.is_some() || args.dns_upstream.is_some())
    {
        return Ok(invalid_args(
            args,
            "--linux-mechanism/--dns-upstream select native-launch egress \
             controls; they cannot be combined with --isolation \
             windows-sandbox (a VM boundary)"
                .to_string(),
        ));
    }
    // The Linux egress controls name a Linux-only mechanism — on any
    // other host they would be parsed, stored, and silently ignored.
    // Refuse instead: a request that cannot take effect must error.
    #[cfg(not(target_os = "linux"))]
    if args.linux_mechanism.is_some() || args.dns_upstream.is_some() {
        return Ok(invalid_args(
            args,
            "--linux-mechanism/--dns-upstream configure the Linux egress \
             selection; this host has no Linux mechanism to select"
                .to_string(),
        ));
    }

    Ok(CliOutput::Plan(args))
}

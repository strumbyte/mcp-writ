use std::path::{Path, PathBuf};

use crate::container::backends::{self, LaunchSpec, ShareMount, SharePin};
use crate::container::engine::{ContainerEngine, EngineError, EngineKind, resolve_engine};
use crate::container::guest_audit::{self, GuestAuditLogScope};
use crate::container::options::RunImageOptions;
use crate::container::policy_export::{self, PolicyBindError};
use crate::enforcement::{
    ControlLayer, ControlPhase, ControlState, EnforcementObservation, EnforcementPlan,
    GuestReportLink, GuestReportState, GuestRunnerIdentity, IsolationRecord,
    LAUNCH_REPORT_SCHEMA_VERSION, LaunchOutcome, LaunchReport, ObservationBasis, PlannedControl,
    ToolDisposition,
};
use crate::execution::{ExecutionTarget, IsolationKind, TargetOs};
use crate::guest_report::{self, GuestReportRead};
use crate::stop_signal::{StopSignal, StopSignals};

/// True when the image reference is pinned to an immutable digest.
pub fn image_ref_is_digest_pinned(image: &str) -> bool {
    image.contains("@sha256:")
}

/// Private temp dir carrying every host-side handoff artifact for one
/// launch — the exported policy, the guest report mount, and the
/// container id file. A unit whose removal failed may still use this tree.
struct TempLaunchDir {
    dir: PathBuf,
    retain: bool,
    /// Its lock tells [`remove_abandoned_launches`] that the launch lives.
    #[cfg(target_os = "linux")]
    _held: std::fs::File,
}

/// The name a launch gives its container.
fn unit_name(launch_id: uuid::Uuid) -> String {
    format!("mcp-writ-{}", launch_id.simple())
}

/// Remove the containers and the staged files of `run-image` launches that
/// were killed, or that could not confirm their own cleanup. Files whose
/// container is not proven gone stay for the next launch.
#[cfg(target_os = "linux")]
fn remove_abandoned_launches(engine: &dyn ContainerEngine) {
    let temp = std::env::temp_dir(); // nosemgrep: rust.lang.security.temp-dir.temp-dir
    let prefix = format!("mcp-writ-run-image-{}-", engine.name());
    for (dir, _held) in crate::fspriv::abandoned_dirs(&temp, &prefix) {
        // Any program of this user can create such a directory, so it may
        // name nothing but a launch's container.
        let Some(launch_id) = dir
            .file_name()
            .and_then(|name| name.to_str()?.strip_prefix(&prefix)?.split('-').next())
            .and_then(|id| uuid::Uuid::try_parse(id).ok())
        else {
            continue;
        };
        if !backends::oci::remove_unit(engine, &unit_name(launch_id)) {
            eprintln!(
                "[run-image] a killed launch's container may still run; its files stay at {}",
                dir.display()
            );
            // An engine that does not answer is slow to fail.
            break;
        }
        if let Err(e) = std::fs::remove_dir_all(&dir) {
            eprintln!("[run-image] cannot remove {}: {e}", dir.display());
        }
    }
}

impl TempLaunchDir {
    #[cfg(target_os = "linux")]
    fn new(engine: &str, launch_id: uuid::Uuid) -> Result<Self, std::io::Error> {
        let label = format!("run-image-{engine}-{}", launch_id.simple());
        let (dir, held) = crate::fspriv::create_held_tempdir(&label)?;
        Ok(Self {
            dir,
            retain: false,
            _held: held,
        })
    }

    #[cfg(not(target_os = "linux"))]
    fn new(_engine: &str, _launch_id: uuid::Uuid) -> Result<Self, std::io::Error> {
        let dir = crate::fspriv::create_private_tempdir("run-launch")?;
        Ok(Self { dir, retain: false })
    }

    fn backend_error(&mut self, error: backends::BackendError) -> String {
        if matches!(error, backends::BackendError::CleanupFailed(_)) {
            self.retain = true;
            return format!(
                "{error}; staged launch files retained at {}",
                self.dir.display()
            );
        }
        error.to_string()
    }

    /// Directory the exported policy is written into. Windows
    /// containers mount directories rather than single files, so the
    /// policy lives under its own subdirectory and the guest contract
    /// mounts either the file (Linux) or the directory (Windows).
    fn policy_dir(&self) -> PathBuf {
        self.dir.join("policy")
    }

    /// Full path of the exported policy file inside [`Self::policy_dir`].
    fn policy_path(&self) -> PathBuf {
        self.policy_dir().join("policy.kdl")
    }

    /// Staging directory for a host-resolved runner on guests whose
    /// engines bind directories rather than single files — the runner
    /// copy inside it lands at the guest's runner path.
    fn runner_dir(&self) -> PathBuf {
        self.dir.join("runner")
    }

    /// Mount point source for the guest report channel (created on
    /// demand — only when the runner can produce a report).
    fn report_dir(&self) -> PathBuf {
        self.dir.join("report")
    }

    /// Private audit-evidence mount used when the operator did not
    /// supply `--log-dir`. The report cross-check needs a launch-private
    /// audit stream even when no persistent host log was requested.
    fn audit_dir(&self) -> PathBuf {
        self.dir.join("audit")
    }

    /// File the engine records the container id in (`--cidfile`), used
    /// to remove the container when the launch is interrupted.
    fn cid_path(&self) -> PathBuf {
        self.dir.join("container.id")
    }
}

impl Drop for TempLaunchDir {
    fn drop(&mut self) {
        if !self.retain {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

/// Host-side record of a `run-image` launch: the launch-layer controls
/// the host sets up, the observations it can honestly take, the bound
/// policy's tool table (enforced in the guest), and the guest report
/// handoff outcome.
struct HostRunRec {
    launch_id: uuid::Uuid,
    target: ExecutionTarget,
    policy: Option<crate::audit_log::PolicyAuditContext>,
    controls: Vec<PlannedControl>,
    tools: Vec<ToolDisposition>,
    observations: Vec<EnforcementObservation>,
    /// The stage currently in flight — named in the failed result.
    stage: &'static str,
    /// Runner identity scanned from the host-authenticated runner bytes.
    guest_runner: Option<GuestRunnerIdentity>,
    guest_state: GuestReportState,
    guest_detail: Option<String>,
    /// Verbatim validated guest report JSON.
    guest_report_json: Option<String>,
    /// The signal that ended the wait — reported as `interrupted`.
    interrupted: Option<&'static StopSignal>,
    /// What the launch's hash pins bound — the image identity record is
    /// assembled at the image-reference stage and completed once the
    /// bound policy's `docker-manifest-hash` pins are known.
    identity: Option<crate::enforcement::CodeIdentity>,
    /// The configured vs. backend-confirmed isolation boundary — kept
    /// distinct from the engine record and the guest report so the
    /// report shows the request, the applied boundary, and the guest's
    /// own claims as separate facts.
    isolation: IsolationRecord,
}

impl HostRunRec {
    fn new(engine_name: Option<crate::execution::EngineName>, isolation: IsolationKind) -> Self {
        let launch_control = |id: &'static str| PlannedControl {
            id,
            layer: ControlLayer::Launch,
            mechanism: "container launch",
            state: ControlState::Planned,
            reason: None,
        };
        let mut target = ExecutionTarget::linux_container(engine_name, None);
        // Substrate and workload OS follow the isolation method — the
        // same contract `plan --image`'s `image_target` records (a
        // Windows-scoped method is not the Linux container contract);
        // the image metadata re-stamps the OS once it is inspected.
        target.substrate = isolation.substrate();
        target.workload_os = isolation.guest_os();
        if !backends::engine_backed(isolation) {
            // A substrate not driven through a container engine records
            // no engine identity (same contract `plan --image` uses).
            target.engine = None;
        }
        Self {
            launch_id: uuid::Uuid::now_v7(),
            target,
            policy: None,
            controls: vec![
                PlannedControl {
                    id: "launch.isolation",
                    layer: ControlLayer::Launch,
                    mechanism: "isolation backend",
                    state: ControlState::Planned,
                    reason: Some(
                        "the workload boundary the launch is confined to; \
                         --isolation selects it, the backend confirms it"
                            .to_string(),
                    ),
                },
                launch_control("launch.engine"),
                launch_control("launch.image"),
                launch_control("launch.runner"),
                launch_control("launch.policy"),
                launch_control("launch.container"),
                PlannedControl {
                    id: "launch.guest_report",
                    layer: ControlLayer::Launch,
                    mechanism: "dedicated report mount",
                    state: ControlState::Planned,
                    reason: Some(
                        "the in-guest runner writes its own launch report into the \
                         dedicated mount when --report is requested; the host authenticates \
                         it and cross-checks it against the guest audit stream"
                            .to_string(),
                    ),
                },
                PlannedControl {
                    id: "rpc.guest",
                    layer: ControlLayer::Rpc,
                    mechanism: "mcp-secure-runner (guest)",
                    state: ControlState::Planned,
                    reason: Some(
                        "the in-guest auditor enforces tool policy; the host does not observe it"
                            .to_string(),
                    ),
                },
            ],
            tools: Vec::new(),
            observations: Vec::new(),
            stage: "startup",
            guest_runner: None,
            guest_state: GuestReportState::NotRequested,
            guest_detail: None,
            guest_report_json: None,
            interrupted: None,
            identity: None,
            isolation: IsolationRecord {
                configured: isolation,
                verified: None,
                unit: None,
                unit_id: None,
                detail: None,
            },
        }
    }

    fn observe(
        &mut self,
        control: &'static str,
        state: ControlState,
        basis: ObservationBasis,
        phase: ControlPhase,
        reason: Option<String>,
    ) {
        if state == ControlState::Failed {
            for c in self.controls.iter_mut() {
                if c.id == control {
                    c.state = ControlState::Failed;
                    c.reason = reason.clone();
                }
            }
        }
        self.observations.push(EnforcementObservation {
            control,
            state,
            basis,
            phase,
            restriction: None,
            reason,
        });
    }

    /// Assemble the final report — plan, host observations, and the
    /// session result in the same schema a native `run --report` emits.
    fn into_report(self, outcome: LaunchOutcome) -> LaunchReport {
        LaunchReport {
            schema_version: LAUNCH_REPORT_SCHEMA_VERSION,
            launch_id: self.launch_id,
            created_at: crate::audit_log::now_iso8601_millis(),
            target: self.target,
            policy: self.policy,
            dry_run: false,
            allow_replaceable_paths: false,
            plan: EnforcementPlan {
                controls: self.controls,
                grants: Vec::new(),
                tools: self.tools,
                limitations: vec![
                    "host-side launch report: guest-side grants and sandbox \
                     observations are produced by mcp-secure-runner inside the \
                     guest (a container, or a VM under --isolation kata); \
                     rpc.guest stays unobserved from the host"
                        .to_string(),
                ],
                egress_layers: None,
                // The mechanism member names a host-native selection —
                // a container launch leaves it to the guest report.
                mechanism: None,
            },
            observations: self.observations,
            result: Some(outcome),
            code_identity: self.identity,
            // The host writes this report — `guest_runner` stays empty;
            // the guest's own writer identity lives inside the attached
            // guest report.
            guest_runner: None,
            guest: Some(GuestReportLink {
                state: self.guest_state,
                detail: self.guest_detail,
                runner: self.guest_runner,
                report_json: self.guest_report_json,
            }),
            isolation: Some(self.isolation),
            correction_candidates: None,
        }
    }
}

/// Run a container image with policy and log volume mounts.
///
/// The launch goes through the isolation-backend contract
/// ([`crate::container::backends`]): the `--isolation` method resolves to
/// a backend — `container` (default) is the OCI engine path, `kata` the
/// engine-driven Kata VM boundary — which confirms the spec, spawns the
/// workload, and hands its handle to the shared session driver that
/// relays stdin/stdout between the host and the workload. On workload
/// exit, the process exits with its exit code.
///
/// With `options.report` set, a host-side [`LaunchReport`] is written at
/// every outcome — including failures — in the same schema `run --report`
/// uses. A report that cannot be written makes the run fail: an
/// explicitly requested report never exits successfully without it.
///
/// Returns the workload's exit code for `exited`/`interrupted` outcomes —
/// the same code the report records in `result.exit_code` — so the caller
/// can exit with it. `Err` is reserved for runner-side failures (a refused
/// launch, engine/substrate errors, a report that cannot be written),
/// which exit with 1.
pub async fn run_image(options: &RunImageOptions) -> Result<i32, Box<dyn std::error::Error>> {
    // Validate the report destination before any engine/daemon work: an
    // explicitly requested report that cannot be saved must never end
    // successfully, and must not surface only after the container ran.
    // The file is created/truncated up front — the same rule `run`
    // applies — so a crashed launch never leaves a stale success report
    // behind to be misread as the latest outcome. `write_file_atomic`
    // is used (not a direct open): a final-component symlink at `path`
    // is *replaced* by the rename rather than followed through to its
    // target.
    if let Some(path) = &options.report
        && let Err(e) = crate::fspriv::write_file_atomic(path, b"")
    {
        return Err(format!("cannot write launch report to '{}': {e}", path.display()).into());
    }

    // The isolation method is selected separately from the engine —
    // `container` (default) is the existing OCI path; a method no
    // backend implements is refused inside the run, never aliased to a
    // normal container or a native run.
    let isolation = options.isolation.unwrap_or(IsolationKind::Container);
    let mut rec = HostRunRec::new(
        options.engine.map(crate::execution::EngineName::from),
        isolation,
    );
    let outcome = run_image_inner(options, &mut rec).await;

    #[cfg(unix)]
    crate::stop_signal::discard_dead_stderr();

    let outcome = match (outcome, rec.interrupted) {
        (Ok(code), _) => LaunchOutcome {
            status: "exited",
            detail: None,
            exit_code: Some(code),
        },
        (Err(e), Some(signal)) => LaunchOutcome {
            status: "interrupted",
            detail: Some(format!("{}: {e}", rec.stage)),
            exit_code: Some(signal.code),
        },
        (Err(e), None) => LaunchOutcome {
            status: "failed",
            detail: Some(format!("{}: {e}", rec.stage)),
            exit_code: Some(1),
        },
    };
    // A workload that ran to an outcome carries its own exit code — the
    // process exits with it rather than flattening nonzero codes into an
    // error. Only runner-side failures stay errors; an absent code can
    // never pass for success.
    let result = match outcome.status {
        "exited" | "interrupted" => Ok(outcome.exit_code.unwrap_or(1)),
        _ => Err(outcome.detail.clone().unwrap_or_default().into()),
    };

    if let Some(path) = &options.report {
        let status = outcome.status;
        match rec.into_report(outcome).write_to(path) {
            Ok(()) => eprintln!("launch report ({status}) written to {}", path.display()),
            Err(e) => {
                eprintln!("failed to write launch report to '{}': {e}", path.display());
                // The report was explicitly requested — do not let a
                // write failure pass as success.
                return Err(format!("failed to write launch report: {e}").into());
            }
        }
    }
    result
}

/// The `run-image` flow; `rec` accumulates the plan/observations the
/// driver serializes on both success and failure.
async fn run_image_inner(
    options: &RunImageOptions,
    rec: &mut HostRunRec,
) -> Result<i32, Box<dyn std::error::Error>> {
    // 0. The isolation method is a separate selection from the engine.
    //    A method no backend implements — or one whose declared host-OS
    //    scope excludes this host — is refused before any engine work;
    //    an unusable isolation is never an implicit fallback to a normal
    //    container or a native run.
    rec.stage = "resolve isolation";
    let refusal = match backends::capabilities_for(rec.isolation.configured) {
        None => Some(format!(
            "isolation method '{}' is not implemented in this build \
             (implemented: {})",
            rec.isolation.configured.name(),
            backends::implemented_names()
        )),
        Some(caps) if !caps.oci_image => Some(format!(
            "isolation method '{}' requires a command payload; use run --isolation windows-sandbox",
            rec.isolation.configured.name()
        )),
        Some(caps) if !caps.host_os.contains(&TargetOs::host()) => Some(format!(
            "isolation method '{}' is not supported on this host OS ({}) — \
             declared host OSs: {}",
            rec.isolation.configured.name(),
            TargetOs::host().name(),
            caps.host_os
                .iter()
                .map(|o| o.name())
                .collect::<Vec<_>>()
                .join(", ")
        )),
        Some(_) => None,
    };
    if let Some(detail) = refusal {
        rec.isolation.detail = Some(detail.clone());
        rec.observe(
            "launch.isolation",
            ControlState::Failed,
            ObservationBasis::MechanismResult,
            ControlPhase::Build,
            Some(detail.clone()),
        );
        return Err(detail.into());
    }

    // 1. Resolve the launch driver and probe the substrate it runs on —
    //    an `--engine` container engine for engine-backed kinds, the
    //    substrate's own CLI for the rest (apple's `container` tool). The
    //    substrate host (Docker Desktop VM, remote daemon, …) is not the
    //    CLI host, and an unprobeable OS stays `unknown` rather than
    //    borrowing the host's.
    rec.stage = "resolve engine";
    let engine =
        resolve_launch_engine(options.engine, rec.isolation.configured).inspect_err(|e| {
            rec.observe(
                "launch.engine",
                ControlState::Failed,
                ObservationBasis::MechanismResult,
                ControlPhase::Build,
                Some(format!("no usable launch driver: {e}")),
            );
        })?;
    run_image_inner_with_engine(options, rec, engine).await
}

/// The engine-bound portion of the `run-image` flow. Keeping the resolved
/// driver as a parameter lets tests exercise admission and launch-refusal
/// decisions without depending on a host container installation.
async fn run_image_inner_with_engine(
    options: &RunImageOptions,
    rec: &mut HostRunRec,
    engine: Box<dyn ContainerEngine>,
) -> Result<i32, Box<dyn std::error::Error>> {
    #[cfg(windows)]
    let engine = if rec.isolation.configured == IsolationKind::HyperV && engine.name() == "docker" {
        engine.bind_hyperv_daemon().await.inspect_err(|e| {
            rec.observe(
                "launch.engine",
                ControlState::Failed,
                ObservationBasis::MechanismResult,
                ControlPhase::Build,
                Some(format!("cannot bind Windows Docker daemon: {e}")),
            )
        })?
    } else {
        engine
    };
    let engine_name = engine.name().to_string();
    rec.target.engine = crate::execution::EngineName::from_name(&engine_name);
    if let Ok(Ok(info)) =
        tokio::time::timeout(std::time::Duration::from_secs(5), engine.info()).await
        && let Some(os) = crate::container::engine::engine_info_os(&engine_name, &info)
    {
        rec.target.substrate_os = os;
    }
    rec.observe(
        "launch.engine",
        ControlState::Verified,
        ObservationBasis::MechanismResult,
        ControlPhase::Build,
        Some(format!(
            "resolved to {engine_name} (substrate {})",
            rec.target.substrate_os.name()
        )),
    );

    // Host bind mounts (policy, logs, report area) can only reach a
    // daemon on this machine — a remote endpoint would silently mount
    // the wrong host's paths, so refuse up front.
    rec.stage = "check engine locality";
    if let Some(reason) = guest_report::remote_daemon_hint(&engine_name) {
        rec.observe(
            "launch.engine",
            ControlState::Failed,
            ObservationBasis::MechanismResult,
            ControlPhase::Build,
            Some(reason.clone()),
        );
        return Err(format!("refusing to launch: {reason}").into());
    }

    if options.verbose {
        eprintln!("[run-image] engine: {}", engine_name);
    }

    rec.stage = "validate image reference";
    // The image-reference shape is knowable before the policy loads —
    // record the kind now; the pins fill in once the bound policy and
    // the digest check are in.
    let digest_pinned = image_ref_is_digest_pinned(&options.image);
    // `None`: the policy's pins are not bound yet — the record must not
    // claim "no pins" before the policy is seen.
    rec.identity = Some(crate::verifier::identity::for_image(
        &options.image,
        digest_pinned,
        None,
        None,
        options.allow_mutable_tag,
    ));
    if !options.allow_mutable_tag && !digest_pinned {
        rec.observe(
            "launch.image",
            ControlState::Failed,
            ObservationBasis::MechanismResult,
            ControlPhase::Build,
            Some("image reference is not digest-pinned".to_string()),
        );
        return Err(
            "refusing tag-only image reference; pin with @sha256:<digest> or pass --allow-mutable-tag"
                .into(),
        );
    }

    rec.stage = "inspect image";
    let meta = crate::container::inspect::inspect_image(engine.as_ref(), &options.image)
        .await
        .map_err(|e| {
            rec.observe(
                "launch.image",
                ControlState::Failed,
                ObservationBasis::MechanismResult,
                ControlPhase::Build,
                Some(format!("inspect failed: {e}")),
            );
            format!("failed to inspect image: {e}")
        })?;

    // The workload's OS is the image's guest OS — never the CLI host's.
    // Windows-target images pass this stage and reach the isolation-
    // backend check, where only `hyperv` declares windows guests; an
    // undeterminable OS is refused here rather than assumed Linux.
    rec.stage = "check guest OS";
    match guest_report::check_guest_image_os(meta.os.as_deref()) {
        Ok(os) => rec.target.workload_os = os,
        Err(e) => {
            rec.observe(
                "launch.image",
                ControlState::Failed,
                ObservationBasis::MechanismResult,
                ControlPhase::Build,
                Some(e.clone()),
            );
            return Err(e.into());
        }
    }
    rec.target.workload_arch = guest_report::image_target_arch(meta.architecture.as_deref());
    rec.observe(
        "launch.image",
        ControlState::Verified,
        ObservationBasis::MechanismResult,
        ControlPhase::Build,
        Some(format!(
            "image metadata inspected (os {}, arch {})",
            meta.os.as_deref().unwrap_or("unknown"),
            meta.architecture.as_deref().unwrap_or("unknown"),
        )),
    );

    // The guest contract the launch mounts and the in-guest runner must
    // agree on — path spellings come from the image's guest OS, never a
    // hardcoded literal.
    let layout = crate::container::guest_layout::for_guest_os(rec.target.workload_os)
        .ok_or("no guest contract for the image's OS")?;

    rec.stage = "check runner entrypoint";
    let entrypoint = meta.entrypoint.as_deref().unwrap_or(&[]);
    if entrypoint.first().map(String::as_str) != Some(layout.runner_path) {
        rec.observe(
            "launch.runner",
            ControlState::Failed,
            ObservationBasis::MechanismResult,
            ControlPhase::Build,
            Some(format!("ENTRYPOINT[0] is not {}", layout.runner_path)),
        );
        return Err(format!(
            "image ENTRYPOINT[0] must be {} (wrap or containerize the image first)",
            layout.runner_path
        )
        .into());
    }
    rec.observe(
        "launch.runner",
        ControlState::Verified,
        ObservationBasis::MechanismResult,
        ControlPhase::Build,
        None,
    );

    // Runner capability and the `--report` gate are decided after the
    // policy stage so runner-resolution failures are recorded with the
    // bound-policy context already present in the launch report.

    // 2. Resolve policy file and generate self-contained KDL.
    //
    // The policy is accepted against the *guest's* target — never the
    // CLI host OS — and re-validated inside the guest by the runner.
    // For a Linux image that is the linux_container target; a Windows
    // guest validates against windows_vm_guest — the hyperv backend is
    // what makes that target launchable.
    let guest_target = match rec.target.workload_os {
        TargetOs::Windows => crate::execution::ExecutionTarget::windows_vm_guest(
            crate::execution::EngineName::from_name(&engine_name),
            // The substrate OS is not consulted for policy validation —
            // skip the `<cli> info` probe and record it as unknown.
            None,
            rec.target.workload_arch.clone(),
        ),
        _ => crate::execution::ExecutionTarget::linux_container(
            crate::execution::EngineName::from_name(&engine_name),
            None,
        ),
    };
    rec.stage = "load policy";
    let policy_path = options
        .policy
        .as_deref()
        .unwrap_or_else(|| std::path::Path::new("./policy.kdl"));
    let policy_canonical = match std::fs::canonicalize(policy_path) {
        Ok(p) => p,
        Err(e) => {
            let msg = format!("policy file '{}': {e}", policy_path.display());
            rec.observe(
                "launch.policy",
                ControlState::Failed,
                ObservationBasis::MechanismResult,
                ControlPhase::Build,
                Some(msg.clone()),
            );
            return Err(msg.into());
        }
    };
    let base_dir = policy_canonical
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    let bound = policy_export::load_and_bind_policy(
        &policy_canonical,
        options.server.as_deref(),
        &guest_target,
    )
    .map_err(|e| {
        rec.observe(
            "launch.policy",
            ControlState::Failed,
            ObservationBasis::MechanismResult,
            ControlPhase::Build,
            Some(e.to_string()),
        );
        match e {
            PolicyBindError::Load(m) => {
                format!("failed to load policy '{}': {m}", policy_path.display())
            }
            PolicyBindError::Bind(m) => format!("failed to bind policy to server: {m}"),
        }
    })?;
    rec.policy = bound.audit_context().ok();
    rec.tools = bound
        .tools
        .iter()
        .map(|t| ToolDisposition {
            name: t.name.clone(),
            server: t.server.clone(),
            allowed: t.allowed,
            side_effect: t.side_effect.clone(),
            opaque: t.opaque_fields.iter().map(|f| f.source.clone()).collect(),
        })
        .collect();
    let docker_hashes: Vec<_> = bound
        .hash_entries
        .iter()
        .filter(|e| e.hash_type == crate::policy::HashType::DockerManifest)
        .collect();
    let digest_matched = meta
        .digest
        .as_deref()
        .is_some_and(|actual| docker_hashes.iter().any(|e| e.hash_value == actual));
    // The image pins join the record once the bound policy exists —
    // `image_inspect` marks the pins whose own digest matched.
    rec.identity = Some(crate::verifier::identity::for_image(
        &options.image,
        digest_pinned,
        Some(&bound.hash_entries),
        meta.digest.as_deref(),
        options.allow_mutable_tag,
    ));
    if !docker_hashes.is_empty() {
        let actual = meta.digest.as_deref().unwrap_or("");
        if !digest_matched {
            rec.observe(
                "launch.image",
                ControlState::Failed,
                ObservationBasis::VerificationRun,
                ControlPhase::Build,
                Some("image digest does not match the policy's docker-manifest-hash".to_string()),
            );
            return Err(format!(
                "image digest '{}' does not match any docker-manifest-hash in the policy",
                if actual.is_empty() {
                    "(missing)"
                } else {
                    actual
                }
            )
            .into());
        }
    }

    // Bind the launch to the inspected object, not to the tag the CLI
    // was given: a mutable tag can re-resolve to different bytes
    // between this inspection and the engine's `run`. The immutable
    // reference is `repo@<inspected digest>`, or the engine-provided
    // image id for a digest-less store entry; a launch that can form
    // neither refuses rather than letting a re-resolvable name through.
    rec.stage = "bind image identity";
    // Apple Container 1.5.0 cannot resolve a synthesized `repo@digest`
    // for a locally-built tagged image without contacting the registry
    // (verified: inspect/create of `mcp-writ-apple-secure@sha256:…` tries
    // docker.io and fails unauthenticated). It does accept a digest spelling
    // when that spelling is the local image's stored name — the distroless
    // fixture — but not as a generic immutable re-spelling. Apple therefore
    // keeps the exact inspected local spelling; every other engine uses the
    // immutable reference. The Apple digest requirement remains because the
    // stopped unit is verified against the inspected descriptor digest.
    let launch_image =
        if rec.isolation.configured == crate::execution::IsolationKind::AppleContainer {
            if meta
                .digest
                .as_deref()
                .is_none_or(|d| !crate::container::image_ref::is_sha256_digest(d))
            {
                rec.observe(
                    "launch.image",
                    ControlState::Failed,
                    ObservationBasis::MechanismResult,
                    ControlPhase::Build,
                    Some("apple image inspect reported no descriptor digest".to_string()),
                );
                return Err(
                    "cannot verify the apple launch image — inspect reported no descriptor digest"
                        .into(),
                );
            }
            options.image.clone()
        } else {
            match crate::container::image_ref::immutable_image_ref(&options.image, &meta) {
                Some(reference) => reference,
                None => {
                    rec.observe(
                        "launch.image",
                        ControlState::Failed,
                        ObservationBasis::MechanismResult,
                        ControlPhase::Build,
                        Some("no immutable image binding (digest or image id)".to_string()),
                    );
                    return Err("cannot bind the launch to an immutable image reference — \
                     inspect reported neither a repo digest nor an image id"
                        .into());
                }
            }
        };
    if launch_image != options.image && options.verbose {
        eprintln!("[run-image] image bound to {launch_image}");
    }

    // Guest-runner trust. `layout.runner_path` is the entrypoint
    // contract, but the bytes at that path inside the image are
    // image-controlled: a digest pin admits the workload image; it does
    // not authenticate an enforcement component embedded in that same
    // untrusted artifact. Guest enforcement must execute code the host
    // authenticated, so a host-resolved runner is mandatory on every
    // launch. It is mounted read-only over the entrypoint and its
    // capability marker is scanned from host bytes — never from image
    // ENV or any other workload-controlled metadata.
    rec.stage = "resolve guest runner";
    let resolve_checked = |explicit: Option<&std::path::Path>| {
        crate::container::common::resolve_runner_checked(
            explicit,
            layout,
            &rec.target.workload_arch,
        )
    };
    let host_runner = match &options.runner_binary {
        Some(path) => resolve_checked(Some(path.as_path()))
            .map(Some)
            .map_err(|e| format!("--runner-binary: {e}")),
        None => {
            // An explicitly set MCP_SECURE_RUNNER_PATH is asserted
            // config — a bad value is an error, not a silent fall-through
            // to auto-discovery. Likewise, a file that exists but fails
            // format, provenance, or digest validation must fail closed
            // rather than be skipped as though no runner were present.
            let env_set = std::env::var_os("MCP_SECURE_RUNNER_PATH").is_some_and(|v| !v.is_empty());
            crate::container::common::resolve_runner_checked_if_present(
                None,
                layout,
                &rec.target.workload_arch,
            )
            .map_err(|e| {
                if env_set {
                    format!("MCP_SECURE_RUNNER_PATH: {e}")
                } else {
                    format!("auto-discovered mcp-secure-runner is unusable: {e}")
                }
            })
        }
    };
    let host_runner = match host_runner {
        Ok(runner) => runner,
        Err(detail) => {
            // Every runner-resolution failure branch — explicit path,
            // environment override, or the auto-discovery digest/format/
            // provenance checks — records `launch.runner` as failed
            // before returning, mirroring the verified observation a
            // successful selection emits below.
            rec.observe(
                "launch.runner",
                ControlState::Failed,
                ObservationBasis::MechanismResult,
                ControlPhase::Build,
                Some(detail.clone()),
            );
            return Err(detail.into());
        }
    };
    let (host_authenticated_runner, runner_caps) = match host_runner {
        Some(runner) => {
            let caps = runner.analysis.caps.clone();
            (runner, caps)
        }
        None => {
            let detail = format!(
                "no host-authenticated mcp-secure-runner for a {} guest on '{}' is \
                 available (install runners/<dist-name> next to the mcp-writ binary, \
                 or pass --runner-binary / set MCP_SECURE_RUNNER_PATH together with \
                 MCP_WRIT_RUNNER_SHA256); image-contained runners and image metadata \
                 are not enforcement authority — refusing launch",
                layout.guest_os.name(),
                rec.target.workload_arch.name(),
            );
            rec.observe(
                "launch.runner",
                ControlState::Failed,
                ObservationBasis::MechanismResult,
                ControlPhase::Build,
                Some(detail.clone()),
            );
            return Err(detail.into());
        }
    };
    let host_runner_sha256 = host_authenticated_runner.artifact.digest.clone();
    rec.guest_runner = runner_caps
        .as_ref()
        .map(|c| c.identity_with_digest(&host_runner_sha256));
    rec.observe(
        "launch.runner",
        ControlState::Verified,
        ObservationBasis::MechanismResult,
        ControlPhase::Build,
        Some(
            "guest runner is a host-authenticated binary mounted read-only over \
             the image entrypoint"
                .to_string(),
        ),
    );

    // Runner capability decides the report channel and is scanned only
    // from the mounted host-authenticated binary. `--report` on a runner
    // that cannot produce a guest report is refused before the container
    // launches.
    rec.stage = "check runner capability";
    let report_capable = runner_caps
        .as_ref()
        .map(|c| c.guest_report_capable())
        .unwrap_or(false);
    let report_auth_capable = runner_caps
        .as_ref()
        .map(|c| c.guest_report_auth_capable())
        .unwrap_or(false);
    if options.report.is_some() && !(report_capable && report_auth_capable) {
        let detail = "the launch's host-authenticated mcp-secure-runner cannot produce an \
             authenticated guest launch report; supply a current runner via --runner-binary \
             or MCP_SECURE_RUNNER_PATH"
            .to_string();
        rec.guest_state = GuestReportState::UnsupportedRunner;
        rec.guest_detail = Some(detail.clone());
        rec.observe(
            "launch.guest_report",
            ControlState::Failed,
            ObservationBasis::MechanismResult,
            ControlPhase::Build,
            Some(detail.clone()),
        );
        return Err(detail.into());
    }
    let want_guest_report = options.report.is_some() && report_capable && report_auth_capable;
    // A legacy runner launches as before — the run is allowed, but the
    // guest-side record stays unobserved rather than assumed.
    if !report_capable {
        eprintln!(
            "[run-image] note: {}",
            crate::container::wrap::runner_capability_note(&runner_caps)
        );
    }

    let self_contained_kdl =
        match policy_export::inline_policy_to_kdl(&bound, base_dir, &guest_target) {
            Ok(kdl) => kdl,
            Err(e) => {
                rec.observe(
                    "launch.policy",
                    ControlState::Failed,
                    ObservationBasis::MechanismResult,
                    ControlPhase::Build,
                    Some(e.to_string()),
                );
                return Err(e.to_string().into());
            }
        };
    // The control verifies only once the export itself succeeded — a
    // canonicalize/bind/inline failure records Failed instead of
    // leaving launch.policy Planned or prematurely Verified.
    rec.observe(
        "launch.policy",
        ControlState::Verified,
        ObservationBasis::MechanismResult,
        ControlPhase::Build,
        Some("policy bound and exported self-contained".to_string()),
    );

    #[cfg(target_os = "linux")]
    remove_abandoned_launches(engine.as_ref());

    // From here on there is something to clean up: a signal that arrives
    // before the wait is held for it, by which time the container has an
    // identity to remove it by.
    let mut stop = StopSignals::register();

    // One private temp dir carries the exported policy, the guest
    // report mount, and the container id file.
    let mut temp_dir = TempLaunchDir::new(&engine_name, rec.launch_id)
        .map_err(|e| format!("failed to create temp dir for policy: {e}"))?;
    let temp_policy_dir = temp_dir.policy_dir();
    std::fs::create_dir(&temp_policy_dir)
        .map_err(|e| format!("failed to create policy dir for mount: {e}"))?;
    let temp_policy_path = temp_dir.policy_path();
    std::fs::write(&temp_policy_path, self_contained_kdl)
        .map_err(|e| format!("failed to write self-contained policy: {e}"))?;
    let policy_abs = std::fs::canonicalize(&temp_policy_path)
        .map_err(|e| format!("failed to canonicalize temp policy path: {e}"))?;
    // Windows container engines bind directories, not single files —
    // mount the policy's directory at the contract path instead.
    let policy_share_host = std::fs::canonicalize(&temp_policy_dir)
        .map_err(|e| format!("failed to canonicalize temp policy dir: {e}"))?;

    // The report handoff directory is only created when the runner can
    // fill it — an empty mount would look like a report channel that
    // silently produced nothing.
    let report_dir_abs = if want_guest_report {
        let dir = temp_dir.report_dir();
        std::fs::create_dir(&dir).map_err(|e| format!("failed to create guest report dir: {e}"))?;
        Some(dir)
    } else {
        None
    };
    let report_key = want_guest_report.then(guest_report::generate_report_key);
    // Hand the report key to the runner as a one-shot file inside the
    // private report share, never as an environment value: a Linux
    // workload could otherwise still read it from the runner's initial
    // `/proc/<pid>/environ` after the runner scrubs its live environment.
    // The runner consumes and deletes the file before the workload exists.
    if let (Some(report_dir), Some(key)) = (&report_dir_abs, report_key.as_ref()) {
        guest_report::stage_report_key(report_dir, key)
            .map_err(|e| format!("failed to stage guest report key: {e}"))?;
    }
    // The report consistency proof needs the runner's audit stream even
    // when the operator did not ask for a persistent `--log-dir`. In
    // that case mount a launch-private directory at the same guest
    // contract path; it disappears with the launch staging tree after
    // validation. An operator-supplied log directory remains the audit
    // source instead and is validated as a shared append log.
    let internal_audit_dir_abs = if want_guest_report && options.log_dir.is_none() {
        let dir = temp_dir.audit_dir();
        std::fs::create_dir(&dir)
            .map_err(|e| format!("failed to create guest audit evidence dir: {e}"))?;
        Some(dir)
    } else {
        None
    };
    // A mounted channel that produced nothing is `missing`, not
    // `received` — set the pending state now and let collection prove it.
    if want_guest_report {
        rec.guest_state = GuestReportState::Missing;
    }

    // The Windows-guest CRT redistributables bind before the log-share
    // overlap check: the lookup's eligible directories join the
    // sensitive set below, and the staging step uses these already-bound
    // bytes rather than re-reading a path the share could have
    // rewritten in the meantime.
    let crt_dlls = if layout.guest_os == TargetOs::Windows {
        crate::container::common::stage_crt_dlls(
            layout,
            &host_authenticated_runner.analysis,
            &rec.target.workload_arch,
            &[],
        )
        .map_err(|e| e.to_string())?
    } else {
        Vec::new()
    };

    // 3. Resolve optional log directory. The directory is pinned by an
    //    open handle plus platform identity — the path mounted into the
    //    guest must still name the verified object at launch, and its
    //    parent must not let a lower-trust principal replace it
    //    (a renamed-away log dir would bind a different host path into
    //    the guest's writable mount).
    let log_dir_pin = match &options.log_dir {
        Some(dir) => {
            let log_path = PathBuf::from(dir);
            if !log_path.exists() {
                std::fs::create_dir_all(&log_path)
                    .map_err(|e| format!("failed to create log dir '{}': {e}", dir))?;
            }
            let canonical = std::fs::canonicalize(&log_path)
                .map_err(|e| format!("log directory '{}': {e}", dir))?;
            crate::fspriv::require_parent_write_restricted(&canonical)
                .map_err(|e| format!("log directory '{}': {e}", canonical.display()))?;
            let pinned = crate::fspriv::PinnedDir::pin(&canonical)
                .map_err(|e| format!("log directory '{}': {e}", canonical.display()))?;
            // The guest's writable audit mount must not coincide with or
            // enclose a launch artifact — a log dir equal to, beneath, or
            // above the launch tempdir (exported policy, runner staging,
            // report handoff, cidfile), the source policy, the runner
            // source, or the report file would let the workload rewrite
            // launch evidence. Both sides reduce through
            // `resolve_grant_spelling` so a relative or dotted artifact
            // spelling and a not-yet-created report file compare as the
            // real objects they name — and each artifact's *spelled*
            // form is walked ancestor-by-ancestor, so a configured path
            // that reaches its object through a symlink inside the
            // share refuses even when the resolved target sits outside.
            // `canonicalize` spells the dir `\\?\`-verbatim on Windows;
            // `resolve_grant_spelling` keeps that spelling intact — the
            // prefix's `?` is namespace syntax, not a glob — so the
            // resolved form names the same object the pin holds.
            let Some(log_resolved) =
                crate::fsoverlap::resolve_grant_spelling(&canonical.to_string_lossy())
            else {
                return Err(format!(
                    "refusing --log-dir '{}': cannot resolve it for the overlap check",
                    canonical.display()
                )
                .into());
            };
            let mut sensitive: Vec<PathBuf> = vec![temp_dir.dir.clone(), policy_canonical.clone()];
            // Every file the policy load read — extends/include
            // ancestors and @file schemas — is launch input a later
            // launch re-reads; a writable share covering one would let
            // the workload rewrite what it runs under next.
            sensitive.extend(bound.source_files());
            if let Some(report) = &options.report {
                sensitive.push(report.clone());
            }
            if let Some(runner) = &options.runner_binary {
                sensitive.push(runner.clone());
            }
            // The resolved runner's host source is trusted executable
            // input a later launch re-reads — spelled via
            // --runner-binary, selected by MCP_SECURE_RUNNER_PATH, or
            // discovered in the CLI-adjacent `runners/` dir. A writable
            // share covering it (or the running CLI's own image, which
            // auto-resolution also consults) would let the workload
            // substitute the bytes the *next* launch trusts.
            sensitive.push(host_authenticated_runner.artifact.source.clone());
            // Every eligible CRT lookup directory — present or not —
            // is trusted input a later Windows-guest launch binds
            // app-local: a writable share covering one plants DLLs a
            // future runner stages, including names only that runner
            // imports. The bound artifacts' sources name the bytes this
            // launch itself approved.
            sensitive.extend(crate::container::common::crt_lookup_dirs());
            sensitive.extend(crt_dlls.iter().map(|dll| dll.source.clone()));
            push_current_exe(
                &mut sensitive,
                std::env::current_exe(), // nosemgrep: rust.lang.security.current-exe.current-exe
            )?;
            for artifact in &sensitive {
                if log_share_conflicts_artifact(&log_resolved, artifact) {
                    return Err(format!(
                        "refusing --log-dir '{}': it overlaps launch artifact '{}'",
                        canonical.display(),
                        artifact.display()
                    )
                    .into());
                }
            }
            Some(pinned)
        }
        None => None,
    };
    let audit_evidence_dir = log_dir_pin
        .as_ref()
        .map(|pinned| pinned.path.clone())
        .or_else(|| internal_audit_dir_abs.clone());
    let audit_evidence_scope = if options.log_dir.is_some() {
        GuestAuditLogScope::SharedAppendLog
    } else {
        GuestAuditLogScope::DedicatedLaunch
    };

    // 4. The typed launch spec the backend translates into its own
    //    argument shape — shares, channel env vars, and the unit-id
    //    record — never a string list assembled by the caller.
    //
    //    The policy/runner/report shares are launch-private, but private
    //    ownership is only a DACL boundary — it does not detect a concurrent
    //    same-uid host process renaming or rewriting the staged input after
    //    validation. They therefore carry object/content pins: file shares
    //    re-verify identity and bytes, input directory shares additionally
    //    re-verify their staged file manifest, and output directories pin
    //    the directory object itself. The remaining backend/host-dependent
    //    race window is documented with the share-pin watch contract.
    let policy_mount = if layout.guest_os == TargetOs::Windows {
        // Windows containers take directory binds, so the mount source
        // is the policy's own subdirectory and the guest path is the
        // directory the runner reads `policy.kdl` out of.
        ShareMount {
            host: policy_share_host.clone(),
            guest: layout.policy_dir.to_string(),
            writable: false,
            pin: Some(
                backends::pin_input_directory_share(&policy_share_host)
                    .map_err(|e| format!("failed to pin staged policy directory: {e}"))?,
            ),
        }
    } else {
        ShareMount {
            host: policy_abs.clone(),
            guest: crate::container::guest_layout::policy_file(layout),
            writable: false,
            pin: Some(
                backends::pin_file_share(&policy_abs)
                    .map_err(|e| format!("failed to pin staged policy file: {e}"))?,
            ),
        }
    };
    let mut spec = LaunchSpec {
        isolation: rec.isolation.configured,
        image: Some(launch_image),
        // The digest the initial inspect/policy check authorized. The
        // apple backend cannot spell a local image by digest and verifies
        // the created unit against this exact value before starting it.
        authorized_image_digest: meta.digest.clone(),
        command: None,
        guest_os: rec.target.workload_os,
        guest_arch: rec.target.workload_arch.clone(),
        image_os_version: meta.os_version.clone(),
        shares: vec![policy_mount],
        env: Vec::new(),
        unit_id_file: Some(temp_dir.cid_path()),
        // A unit name the host knows before launch: the cidfile only
        // publishes the substrate id *after* creation, so a cancellation
        // inside that gap would leave a detached, unnameable unit. The
        // launch id is a fresh uuid, making the name unique per launch.
        unit_name: Some(unit_name(rec.launch_id)),
    };
    // The guest runner itself: a host-resolved binary is mounted
    // read-only over the image's entrypoint path — the bytes at that
    // path inside the image are never executed. The validated bytes are
    // staged into the private launch directory first so a source swapped
    // after validation can never reach the mount. Windows container
    // engines bind directories, not files, so the runner is staged
    // under its own directory with the CRT redistributables its PE
    // imports (app-local placement — Server Core carries none) and
    // mounted at the runner's guest dir; Linux mounts the staged file.
    // The guest executes the staged copy — never the source path:
    // what was analyzed is what is mounted, and the staged digest
    // is re-verified before the share is handed to the engine.
    let (guest_dir, guest_name) = crate::container::guest_layout::runner_dir_and_name(layout);
    let stage = temp_dir.runner_dir();
    std::fs::create_dir(&stage).map_err(|e| format!("failed to create runner staging dir: {e}"))?;
    host_authenticated_runner
        .artifact
        .stage_to(&stage.join(guest_name), true)
        .map_err(|e| format!("failed to stage validated runner: {e}"))?;
    if layout.guest_os == TargetOs::Windows {
        for dll in &crt_dlls {
            let name = dll.file_name();
            if name.is_empty() {
                return Err(format!("bad CRT DLL path '{}'", dll.source.display()).into());
            }
            dll.stage_to(&stage.join(&name), false)
                .map_err(|e| format!("failed to stage CRT DLL '{name}': {e}"))?;
        }
        let stage_abs = std::fs::canonicalize(&stage)
            .map_err(|e| format!("failed to canonicalize runner staging dir: {e}"))?;
        let pin = backends::pin_input_directory_share(&stage_abs)
            .map_err(|e| format!("failed to pin staged runner directory: {e}"))?;
        spec.shares.push(ShareMount {
            host: stage_abs,
            guest: guest_dir.to_string(),
            writable: false,
            pin: Some(pin),
        });
    } else {
        let staged = std::fs::canonicalize(stage.join(guest_name))
            .map_err(|e| format!("failed to canonicalize staged runner binary: {e}"))?;
        let pin = backends::pin_file_share(&staged)
            .map_err(|e| format!("failed to pin staged runner file: {e}"))?;
        spec.shares.push(ShareMount {
            host: staged,
            guest: layout.runner_path.to_string(),
            writable: false,
            pin: Some(pin),
        });
    }
    if let Some(pinned) = &log_dir_pin {
        // The share carries the pinned identity: a backend that writes
        // into or maps this directory re-verifies it is still the same
        // object first (the pin in `log_dir_pin` also re-checks at
        // last-mile in `run_image_inner`).
        spec.shares.push(ShareMount {
            host: pinned.path.clone(),
            guest: layout.log_dir.to_string(),
            writable: true,
            pin: Some(SharePin::Directory {
                identity: pinned.identity(),
                entries: None,
            }),
        });
        spec.env
            .push((layout.audit_dir_env.to_string(), layout.log_dir.to_string()));
    } else if let Some(audit_dir) = &internal_audit_dir_abs {
        let pin = backends::pin_output_directory_share(audit_dir)
            .map_err(|e| format!("failed to pin guest audit evidence directory: {e}"))?;
        spec.shares.push(ShareMount {
            host: audit_dir.clone(),
            guest: layout.log_dir.to_string(),
            writable: true,
            pin: Some(pin),
        });
        spec.env
            .push((layout.audit_dir_env.to_string(), layout.log_dir.to_string()));
    }
    // The dedicated guest-report handoff area: a private host directory
    // mounted at a fixed guest path — the runner writes report.json
    // there, the host reads it back after the container exits. Kept
    // separate from the read-only policy mount and the log mount.
    if let Some(report_dir) = &report_dir_abs {
        let pin = backends::pin_output_directory_share(report_dir)
            .map_err(|e| format!("failed to pin guest report directory: {e}"))?;
        spec.shares.push(ShareMount {
            host: report_dir.clone(),
            guest: layout.report_dir.to_string(),
            writable: true,
            pin: Some(pin),
        });
        spec.env.push((
            guest_report::REPORT_OUT_ENV.to_string(),
            layout.report_dir.to_string(),
        ));
        // The key is deliberately absent from this environment surface.
        // `report.key` in the mounted handoff directory is the production
        // transport; `container_run_args` still clears the legacy env name
        // so image metadata cannot influence a nested/direct runner.
    }
    // Every host-mounted share root the guest sees. A bind mount
    // reports as replaceable from inside by construction — only the
    // host can retarget it, which is the mount contract — so policy
    // grants beneath these roots could never pass the runner's
    // authorization ancestry check. Declaring them lets the runner
    // treat paths under a mount as boundary-stable; the variable is a
    // launch channel, stripped before the workload spawns.
    let share_roots = spec
        .shares
        .iter()
        .map(|s| s.guest.clone())
        .collect::<Vec<_>>()
        .join(";");
    if !share_roots.is_empty() {
        spec.env
            .push(("MCP_WRIT_SHARE_ROOTS".to_string(), share_roots));
    }
    // Point the runner at the mounted policy file — the explicit
    // channel keeps the in-guest default from depending on the guest's
    // working directory.
    spec.env.push((
        layout.policy_path_env.to_string(),
        crate::container::guest_layout::policy_file(layout),
    ));
    // No MCP_WRIT_ALLOW_REPLACEABLE_PATHS here: the guest-wide opt-out
    // would also silence the trusted-source gate on the workload's
    // entrypoint script. The runner instead exempts only its
    // host-mounted contract paths (policy, audit, report) via
    // `fspriv::permit_replaceable_path` — `container_run_args` still
    // clears the name so an image-baked value cannot arm the global
    // downgrade.
    spec.env.push((
        layout.temp_dir_env.to_string(),
        layout.workload_temp.to_string(),
    ));
    if let Some(name) = &options.server {
        spec.env.push(("MCP_WRIT_SERVER".to_string(), name.clone()));
    }
    // The host's `--max-frame-bytes` reaches the guest runner through
    // the launch channel; the launch args already cleared any
    // image-baked value so only this launch's setting survives.
    if let Some(max_frame_bytes) = options.max_frame_bytes {
        spec.env.push((
            "MCP_WRIT_MAX_FRAME_BYTES".to_string(),
            max_frame_bytes.to_string(),
        ));
    }
    // Correlate the guest runner's launch/audit records with this host's
    // report — the runner reads it before stripping the variable from the
    // workload environment.
    if options.report.is_some() {
        spec.env
            .push(("MCP_WRIT_LAUNCH_ID".to_string(), rec.launch_id.to_string()));
    }

    if options.verbose {
        // The rendered options come from the backend that will launch —
        // kata prepends its runtime selection, apple its `--platform`
        // pin, to the shared spec options.
        let rendered = backends::run_options(&spec);
        let rendered = rendered
            .iter()
            .map(|arg| {
                if arg.starts_with(&format!("{}=", guest_report::REPORT_KEY_ENV)) {
                    format!("{}=<redacted>", guest_report::REPORT_KEY_ENV)
                } else {
                    arg.clone()
                }
            })
            .collect::<Vec<_>>();
        eprintln!(
            "[run-image] {} run -i --rm {} {}",
            engine_name,
            rendered.join(" "),
            options.image
        );
    }

    // 5. Resolve the isolation backend and confirm it applies exactly the
    //    requested boundary for this spec — a refusal or a mismatched
    //    confirmation leaves nothing running and never degrades to a
    //    weaker isolation.
    rec.stage = "check isolation backend";
    let backend = match backends::resolve_backend(rec.isolation.configured, engine) {
        Ok(b) => b,
        Err(e) => {
            let detail = e.to_string();
            rec.isolation.detail = Some(detail.clone());
            rec.observe(
                "launch.isolation",
                ControlState::Failed,
                ObservationBasis::MechanismResult,
                ControlPhase::Build,
                Some(detail.clone()),
            );
            return Err(detail.into());
        }
    };
    let confirmed = match backend.check(&spec).await {
        Ok(c) => c,
        Err(e) => {
            let detail = e.to_string();
            rec.isolation.detail = Some(detail.clone());
            rec.observe(
                "launch.isolation",
                ControlState::Failed,
                ObservationBasis::MechanismResult,
                ControlPhase::Build,
                Some(detail.clone()),
            );
            return Err(detail.into());
        }
    };
    if let Err(e) = backends::ensure_confirmed(&spec, &confirmed) {
        let detail = e.to_string();
        rec.isolation.detail = Some(detail.clone());
        rec.observe(
            "launch.isolation",
            ControlState::Failed,
            ObservationBasis::MechanismResult,
            ControlPhase::Build,
            Some(detail.clone()),
        );
        return Err(detail.into());
    }
    // What the record reports is the *confirmed* isolation — distinct
    // from the configured request it was checked against.
    rec.isolation.verified = Some(confirmed.verified);
    rec.isolation.unit = Some(confirmed.unit);
    rec.isolation.detail = confirmed.detail.clone();
    rec.observe(
        "launch.isolation",
        ControlState::Verified,
        ObservationBasis::MechanismResult,
        ControlPhase::Build,
        Some(format!(
            "{} isolation confirmed (unit: {})",
            confirmed.verified.name(),
            confirmed.unit.name()
        )),
    );

    rec.stage = "spawn container";
    // Last-mile identity check: the mounted log directory must still be
    // the pinned object — a rename-swap in the check→launch window would
    // expose a different host path to the guest's writable mount.
    if let Some(pinned) = &log_dir_pin {
        pinned.verify_current().map_err(|e| {
            rec.observe(
                "launch.mounts",
                ControlState::Failed,
                ObservationBasis::VerificationRun,
                ControlPhase::Spawn,
                Some(format!("log directory identity changed: {e}")),
            );
            format!("log directory verification failed: {e}")
        })?;
    }
    let mut handle = backend.launch(&spec).await.map_err(|e| {
        let e = temp_dir.backend_error(e);
        rec.observe(
            "launch.container",
            ControlState::Failed,
            ObservationBasis::SpawnResult,
            ControlPhase::Spawn,
            Some(format!("container spawn failed: {e}")),
        );
        format!("failed to run container with {engine_name}: {e}")
    })?;
    // The substrate-assigned unit identifier (container id) is recorded
    // alongside the launch id so the boundary is traceable.
    rec.isolation.unit_id = handle.unit_id();
    rec.observe(
        "launch.container",
        ControlState::Verified,
        ObservationBasis::SpawnResult,
        ControlPhase::Spawn,
        Some("container spawned".to_string()),
    );
    // Guest-side enforcement cannot be observed from the host: the record
    // stays honest — not applied, not absent, unknown. A collected guest
    // report is self-reported data attached under `guest`, never a
    // host-verified `rpc.guest` observation.
    rec.observations.push(EnforcementObservation {
        control: "rpc.guest",
        state: ControlState::Unknown,
        basis: ObservationBasis::NotObserved,
        phase: ControlPhase::Session,
        restriction: None,
        reason: Some(
            "guest-side enforcement runs inside the guest (a container, or a \
             VM under --isolation kata); the host does not observe it (the \
             mounted audit log and, for report-capable runners, the guest \
             report attachment carry the guest's own record under the same \
             launch_id)"
                .to_string(),
        ),
    });

    // 6. The shared session driver owns the stdin/stdout relay, the wait,
    //    the interrupt path, and resource cleanup — identical across
    //    backends. An interrupt asks the backend to terminate, removes the
    //    unit by its recorded id, and reports `interrupted`; a partial
    //    failure still releases what the launch created.
    rec.stage = "wait for container";
    let session_end = backends::drive_stdio_session(handle.as_mut(), &mut stop).await;
    // The substrate may have written the unit id after launch's bounded
    // poll — refresh the record now that the session has settled so a
    // late id is still reported on every end path.
    if rec.isolation.unit_id.is_none() {
        rec.isolation.unit_id = handle.unit_id();
    }
    let code = match session_end {
        Ok(backends::SessionEnd::Exited(code)) => code,
        Ok(backends::SessionEnd::Interrupted(signal)) => {
            rec.interrupted = Some(signal);
            return Err(format!("interrupted by {}", signal.name).into());
        }
        Err(e) => {
            return Err(format!("container session failed: {}", temp_dir.backend_error(e)).into());
        }
    };

    // 7. Collect the guest's own launch report through the dedicated
    // mount. A missing or unvalidatable file is a failed channel — the
    // run cannot succeed while a required report is absent.
    if let Some(report_dir) = &report_dir_abs {
        rec.stage = "collect guest report";
        let expected_runner = rec
            .guest_runner
            .as_ref()
            .expect("a mounted report-capable runner always carries a host-derived identity");
        let report_key = report_key
            .as_ref()
            .expect("a mounted report channel always carries a per-launch key");
        let read =
            guest_report::read_guest_report(report_dir, rec.launch_id, expected_runner, report_key)
                .await;
        match read {
            GuestReportRead::Received(text) => {
                let audit_dir = audit_evidence_dir
                    .as_ref()
                    .expect("a mounted report channel always carries a guest audit evidence mount");
                let audit_path = guest_audit_validation_path(report_dir, audit_dir);
                match guest_audit::validate_guest_audit_report_file(
                    &audit_path,
                    &text,
                    audit_evidence_scope,
                ) {
                    Ok(()) => {
                        rec.guest_state = GuestReportState::Received;
                        rec.guest_report_json = Some(text);
                        rec.observe(
                            "launch.guest_report",
                            ControlState::Verified,
                            ObservationBasis::VerificationRun,
                            ControlPhase::Session,
                            Some(
                                "guest report received via the dedicated mount, authenticated, \
                                 and cross-checked against the guest audit stream"
                                    .to_string(),
                            ),
                        );
                    }
                    Err(detail) => {
                        let detail = format!(
                            "guest audit/report consistency check failed for '{}': {detail}",
                            audit_path.display()
                        );
                        rec.guest_state = GuestReportState::Invalid;
                        rec.guest_detail = Some(detail.clone());
                        rec.guest_report_json = Some(text);
                        rec.observe(
                            "launch.guest_report",
                            ControlState::Failed,
                            ObservationBasis::VerificationRun,
                            ControlPhase::Session,
                            Some(detail.clone()),
                        );
                        return Err(detail.into());
                    }
                }
            }
            GuestReportRead::Missing(detail) => {
                rec.guest_state = GuestReportState::Missing;
                rec.guest_detail = Some(detail.clone());
                rec.observe(
                    "launch.guest_report",
                    ControlState::Failed,
                    ObservationBasis::VerificationRun,
                    ControlPhase::Session,
                    Some(detail.clone()),
                );
                return Err(detail.into());
            }
            GuestReportRead::Invalid(detail) => {
                rec.guest_state = GuestReportState::Invalid;
                rec.guest_detail = Some(detail.clone());
                rec.observe(
                    "launch.guest_report",
                    ControlState::Failed,
                    ObservationBasis::VerificationRun,
                    ControlPhase::Session,
                    Some(detail.clone()),
                );
                return Err(detail.into());
            }
        }
    }

    Ok(code)
}

/// Choose the audit artifact the host validates for this report channel.
/// Current runners publish a cross-uid snapshot beside the report. The
/// original sink remains the compatibility fallback when no snapshot
/// entry exists; any present or inaccessible snapshot entry is validated
/// instead of being silently bypassed.
fn guest_audit_validation_path(report_dir: &Path, audit_dir: &Path) -> PathBuf {
    let snapshot = guest_report::guest_audit_snapshot_path(report_dir);
    match std::fs::symlink_metadata(&snapshot) {
        Ok(_) => snapshot,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => audit_dir.join("audit.jsonl"),
        Err(_) => snapshot,
    }
}

/// One entry of the `--log-dir` overlap set: `true` when the canonical
/// share root `log_resolved` and `artifact` overlap — in either
/// direction, and in either spelling of the artifact. The resolved
/// comparison alone misses a configured spelling that reaches its
/// object through a symlinked ancestor *inside* the share: it resolves
/// outside today, yet the workload can repoint the link and seize the
/// location the next launch reads through that same spelling. The same
/// hold applies to a link the resolution merely *traverses*: a chain
/// like `outside/alias → share/mid → real` ends outside and spells no
/// share path lexically, yet `share/mid` is the repointable hop.
/// `runner.artifact.source`, `--runner-binary`, and `--report` all keep
/// their configured forms here — each spelled ancestor is resolved
/// separately so the check holds however the share itself was spelled.
fn log_share_conflicts_artifact(log_resolved: &Path, artifact: &Path) -> bool {
    // The artifact encloses the share — real objects only.
    let resolved = crate::fsoverlap::resolve_grant_spelling(&artifact.to_string_lossy())
        .unwrap_or_else(|| artifact.to_path_buf());
    if crate::fsoverlap::path_covers(&resolved, log_resolved) {
        return true;
    }
    // The share reaches the artifact — the resolved object, or any
    // ancestor of the spelled path resolving inside it, or any
    // component the resolution itself traverses inside it.
    crate::fsoverlap::absolutize_lexical(artifact)
        .ancestors()
        .any(|a| {
            let real = crate::fsoverlap::resolve_grant_spelling(&a.to_string_lossy())
                .unwrap_or_else(|| a.to_path_buf());
            crate::fsoverlap::path_covers(log_resolved, &real)
        })
        || crate::fsoverlap::resolution_enters_or_unproven(log_resolved, artifact)
}

/// The running CLI's own image joins `sensitive` — runner
/// auto-resolution consults `runners/` beside it, so a share covering
/// it would let the workload substitute bytes a later launch trusts.
/// A `current_exe` failure aborts the launch: omitting the entry would
/// silently skip its overlap check.
fn push_current_exe(
    sensitive: &mut Vec<PathBuf>,
    exe: std::io::Result<PathBuf>,
) -> Result<(), String> {
    let exe = exe.map_err(|e| format!("cannot establish the running executable's path: {e}"))?;
    sensitive.push(exe);
    Ok(())
}

/// The CLI that drives the launch's substrate: a `--engine` container
/// engine for engine-backed kinds; the substrate's own driver CLI for
/// the rest — Apple's `container` tool for `apple-container`. For a
/// substrate-driven kind an explicit `--engine` is refused rather than
/// silently ignored: the flag would change nothing about the launch,
/// and a refused flag the user believed applied is worse than an error.
/// An engine-backed kind also refuses an `--engine` it cannot be driven
/// by — wslc drives the `container` substrate only, so `wslc` paired
/// with a VM method (kata/hyperv) refuses here rather than resolving
/// and failing one check later.
fn resolve_launch_engine(
    engine: Option<EngineKind>,
    isolation: IsolationKind,
) -> Result<Box<dyn ContainerEngine>, EngineError> {
    if backends::engine_backed(isolation) {
        if let Some(kind) = engine
            && !backends::engine_kind_applies(kind, isolation)
        {
            return Err(EngineError::Unsupported(format!(
                "--engine {} does not apply to --isolation {} — wslc (WSL \
                 Containers) only drives --isolation container on a Windows \
                 host; this method's validated engine contract is docker",
                crate::execution::EngineName::from(kind).name(),
                isolation.name()
            )));
        }
        return resolve_engine(engine);
    }
    if engine.is_some() {
        return Err(EngineError::Unsupported(format!(
            "--engine does not apply to --isolation {} — the launch is \
             driven by the substrate's own CLI",
            isolation.name()
        )));
    }
    backends::substrate_engine(isolation).unwrap_or(Err(EngineError::NotFound))
}
#[cfg(test)]
mod tests;

use super::*;

#[cfg(target_os = "linux")]
fn cleanup_child_after_relay_failure(
    child: std::process::Child,
    lifetime_cgroup: Option<cgroup::LifetimeCgroup>,
    lifetime_boundary: bool,
) {
    let mut child = ChildProcess::Standard(child::StdChild::spawned_with_boundary(
        child,
        lifetime_cgroup,
        lifetime_boundary,
    ));
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(not(target_os = "linux"))]
fn cleanup_child_after_relay_failure(child: std::process::Child) {
    let mut child = ChildProcess::Standard(child::StdChild::spawned(child));
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn pinned_lifetime_cannot_waive_its_cleanup_handle() {
    let mut warden = Warden::new(crate::policy::Policy::default());
    assert!(
        warden
            .guest_lifetime_fallback(None, false, None)
            .unwrap()
            .is_none()
    );
    warden.pinned_launch = true;
    assert!(
        warden
            .guest_lifetime_fallback(None, false, None)
            .err()
            .expect("pinned workload must require a lifetime boundary")
            .to_string()
            .contains("pinned workload")
    );
}

#[cfg(all(test, target_os = "linux"))]
#[tokio::test]
async fn pinned_unsandboxed_host_never_runs_without_its_boundary() {
    // The test binary answers the helper re-exec without a handshake, like
    // a host that cannot build the namespace.
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("ran");
    let mut warden = Warden::new(crate::policy::Policy::default());
    warden.pinned_launch = true;
    let argv = ["/usr/bin/touch".into(), marker.to_str().unwrap().into()];
    let Err(error) = warden.spawn_unsandboxed_async(&argv) else {
        panic!("pinned host launch accepted without a lifetime boundary");
    };
    assert!(error.to_string().contains("pinned workload: "), "{error}");
    assert!(!marker.exists());
}

#[cfg(all(test, target_os = "linux"))]
#[tokio::test]
async fn pinned_unsandboxed_service_manager_child_cannot_claim_guest_boundary() {
    if std::process::id() == 1 {
        // A container may start the test binary as init. Run the assertion
        // in its service child in that environment too.
        let status = std::process::Command::new(crate::testutil::current_test_exe())
            .args(["--exact", "warden::spawn::pinned_unsandboxed_service_manager_child_cannot_claim_guest_boundary"])
            .status().unwrap();
        assert!(status.success());
        return;
    }
    let mut warden = Warden::new(crate::policy::Policy::default());
    warden.pinned_launch = true;
    warden.guest_entrypoint = true;
    let Err(error) = warden.spawn_unsandboxed_async(&["/bin/true".into()]) else {
        panic!("unverified guest entrypoint accepted");
    };
    assert!(error.to_string().contains("guest runner is not PID 1"));
}

/// Whether this host can build the native sandbox under the default
/// `require_lifetime_boundary`. Reports the skip itself.
#[cfg(all(test, target_os = "linux"))]
pub(super) fn native_boundary_buildable() -> bool {
    let buildable = landlock_impl::kernel_abi() >= 4
        && Path::new(cgroup::CGROUP_ROOT)
            .join("cgroup.controllers")
            .is_file();
    if !buildable {
        crate::testutil::skip_unless_required(
            "host case needs Landlock ABI 4 and a mounted cgroup v2",
        );
    }
    buildable
}

#[cfg(all(test, target_os = "linux"))]
#[tokio::test]
async fn required_host_boundary_reports_conflicting_grant() {
    if !native_boundary_buildable() {
        return;
    }
    let mut policy = crate::policy::Policy::default();
    policy.sandbox.require_lifetime_boundary = true;
    policy.syscalls.allowed.push("execve".into());
    policy.fs.read_write.push("/sys/fs/cgroup".into());
    let warden = Warden::new(policy);
    let Err(error) = warden.spawn_child_async(&["/bin/true".into()]).await else {
        panic!("host launch accepted with conflicting cgroup write grant");
    };
    assert!(
        error
            .to_string()
            .contains("overlaps the cgroup v2 hierarchy"),
        "{error}"
    );
}

impl Warden {
    #[cfg(target_os = "linux")]
    fn guest_lifetime_fallback(
        &self,
        cgroup: Option<&cgroup::LifetimeCgroup>,
        required_by_policy: bool,
        cgroup_obstacle: Option<&str>,
    ) -> Result<Option<guest_pid_namespace::GuestPidNamespace>, WardenError> {
        // Where one process of the server is collected with the namespace, all
        // are: its collector ends whatever it finds there.
        if let Some(boundary) = self.guest_namespace.join(self.guest_spawn_pin.clone()) {
            return Ok(Some(boundary));
        }
        if (!required_by_policy && !self.pinned_launch) || cgroup.is_some() {
            return Ok(None);
        }
        let reason = if self.guest_entrypoint {
            match self.guest_namespace.claim(self.guest_spawn_pin.clone()) {
                Ok(boundary) => return Ok(Some(boundary)),
                Err(e) => format!("; guest PID namespace unavailable: {e}"),
            }
        } else {
            String::new()
        };
        let requirement = if self.pinned_launch {
            "pinned workload"
        } else {
            "sandbox.require_lifetime_boundary"
        };
        let cgroup_obstacle =
            cgroup_obstacle.unwrap_or("cgroup v2 hierarchy unavailable or unwritable");
        Err(WardenError::sandbox_setup(
            crate::error::SandboxStage::Policy,
            format!(
                "{requirement}: {cgroup_obstacle}{reason} — no kernel-enforced descendant-lifetime boundary is available for this launch, so it is refused"
            ),
        ))
    }

    /// Spawn a child process with the sandbox applied to the child.
    ///
    /// - Linux: Landlock + seccomp applied in `pre_exec` (does not break parent proxy)
    /// - Windows: AppContainer sandbox, or a PSEC security environment
    ///   when `--windows-mechanism psec` was selected
    /// - macOS: sandbox-exec
    ///
    /// A non-default Windows mechanism on a non-Windows host refuses —
    /// the mechanism cannot silently downgrade to the platform default.
    pub fn spawn_child(&self, command: &str, args: &[String]) -> Result<ChildProcess, WardenError> {
        if self.sandbox_applied.get() {
            return self.spawn_unsandboxed(command, args);
        }
        if let Some(reason) = self.mechanism_unavailable_reason() {
            return Err(WardenError::sandbox_setup(
                crate::error::SandboxStage::Prepare,
                reason,
            ));
        }

        #[cfg(target_os = "macos")]
        {
            // macOS has no kernel-enforced descendant-lifetime boundary
            // (no cgroup, no subreaper) — under `require_lifetime_boundary`
            // the supervised launch is refused before the helper even
            // spawns, rather than run on the best-effort sweep alone.
            if self.policy.sandbox.require_lifetime_boundary {
                return Err(WardenError::sandbox_setup(
                    crate::error::SandboxStage::Policy,
                    "sandbox.require_lifetime_boundary: macOS provides no \
                     kernel-enforced descendant-lifetime boundary — the \
                     supervised launch is refused rather than run unbounded",
                ));
            }
            // `sandbox-exec` does not expose whether the kernel accepted
            // the profile — this states the spawn mechanism, not kernel
            // confirmation.
            let child = macos_sandbox::spawn_sandboxed(&self.policy, command, args)
                .map(ChildProcess::Macos)?;
            tracing::info!(
                "Warden: child spawned via sandbox-exec; in-kernel profile \
                 acceptance is not observable"
            );
            Ok(child)
        }

        #[cfg(target_os = "windows")]
        {
            let mut grants = Vec::new();
            let spawned = match self.windows_mechanism {
                WindowsNativeMechanism::AppContainer => windows_sandbox::spawn_sandboxed(
                    &self.policy,
                    None,
                    command,
                    args,
                    &SpawnOptions::default(),
                    &mut grants,
                ),
                WindowsNativeMechanism::Psec => windows_psec::spawn_sandboxed(
                    &self.policy,
                    None,
                    command,
                    args,
                    &SpawnOptions::default(),
                    &mut grants,
                ),
            };
            let child = spawned
                .map_err(|e| e.into_warden_error())
                .map(ChildProcess::Windows)?;
            tracing::info!(
                "Warden: child spawned under mechanism={} (CreateProcessW is \
                 authoritative)",
                self.windows_mechanism.name()
            );
            Ok(child)
        }

        #[cfg(target_os = "linux")]
        {
            let mut sandbox_bits = linux_spawn::prepare_linux_child_sandbox(&self.policy)?;
            let mut cmd = std::process::Command::new(command);
            cmd.args(args)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                // The workload's stderr is attacker-controlled — pipe
                // it through the sanitized relay, never raw to the
                // terminal.
                .stderr(std::process::Stdio::piped());
            let launch_tag = apply_unix_process_group(&mut cmd);
            // The lifetime cgroup is created *before* spawn so the
            // child joins it in `pre_exec` — no window where the
            // workload can fork outside the subtree, which the
            // post-spawn `try_adopt` write left open. Under
            // `require_lifetime_boundary` the join goes through the
            // apply pipeline's CGROUP stage (a failed write aborts the
            // spawn pre-exec); otherwise a best-effort hook runs it
            // and the post-spawn membership check below decides.
            let lifetime_cgroup = match cgroup::cgroup_write_grant_conflict(
                self.policy.write_grant_spellings(),
                "escape the descendant-lifetime boundary",
            ) {
                // A write grant covering the hierarchy makes any armed
                // cgroup escapable — under the flag that refuses the
                // launch; otherwise adoption is skipped rather than
                // recording a hollow boundary.
                Some(conflict) if self.policy.sandbox.require_lifetime_boundary => {
                    return Err(WardenError::sandbox_setup(
                        crate::error::SandboxStage::Policy,
                        format!("sandbox.require_lifetime_boundary: {conflict}"),
                    ));
                }
                Some(_) => None,
                None => cgroup::LifetimeCgroup::create_with_writer("run").map(|(cg, writer)| {
                    if self.policy.sandbox.require_lifetime_boundary {
                        sandbox_bits.cgroup_procs = Some(writer);
                    } else {
                        cg.attach_join(&mut cmd, writer, false);
                    }
                    cg
                }),
            };
            // `require_lifetime_boundary` with no writable hierarchy
            // has no boundary to attach at all — refuse before spawn
            // rather than creating a child only to tear it down.
            if self.policy.sandbox.require_lifetime_boundary && lifetime_cgroup.is_none() {
                return Err(WardenError::sandbox_setup(
                    crate::error::SandboxStage::Policy,
                    "sandbox.require_lifetime_boundary: cgroup v2 hierarchy \
                     unavailable or unwritable — no kernel-enforced \
                     descendant-lifetime boundary is available for this \
                     launch, so it is refused",
                ));
            }
            let apply_record = linux_spawn::attach_linux_pre_exec(&mut cmd, sandbox_bits);

            let spawned = child::spawn_and_register(|| cmd.spawn(), |c| c.id(), launch_tag);
            // The shared record holds the kernel-reported apply result
            // the pre-exec child wrote. This sync path has no launch
            // report to feed it to (`spawn_child_async_impl` does), so
            // it stays diagnostic — except a failed stage beside a
            // successful spawn, which the record contract says cannot
            // be produced honestly and is surfaced at warn level.
            if let Some(snap) = apply_record.as_ref().map(|r| r.snapshot()) {
                // Same predicate `linux_control_observation` applies: a
                // recorded failure is honest only beside a failed spawn
                // with `stage == failed_stage - 1`.
                let inconsistent = snap.failed_stage != linux_spawn::stage::NONE
                    && (spawned.is_ok() || snap.stage.checked_add(1) != Some(snap.failed_stage));
                if inconsistent {
                    tracing::warn!(
                        stage = snap.stage,
                        failed_stage = snap.failed_stage,
                        landlock = snap.landlock,
                        landlock_abi = snap.landlock_abi,
                        errno = snap.errno,
                        "Warden: inconsistent Linux child apply record \
                         (a recorded failure cannot pair with this spawn result)"
                    );
                } else {
                    tracing::debug!(
                        stage = snap.stage,
                        failed_stage = snap.failed_stage,
                        landlock = snap.landlock,
                        landlock_abi = snap.landlock_abi,
                        errno = snap.errno,
                        "Warden: Linux child apply record"
                    );
                }
            }
            let child = (|| {
                let mut c = spawned.map_err(WardenError::ProcessSpawn)?;
                // Verify adoption once, immediately after spawn, but keep
                // the cgroup handle even when the leader is no longer a
                // member: descendants that did not migrate still belong to
                // this launch's cleanup boundary. Membership remains the
                // boundary report; ownership is the cleanup fact.
                let leader_in_cgroup = lifetime_cgroup.as_ref().is_some_and(|cg| cg.member(c.id()));
                if let Some(err) = c.stderr.take()
                    && let Err(error) = crate::termutil::relay_child_stderr_blocking(err)
                {
                    cleanup_child_after_relay_failure(c, lifetime_cgroup, leader_in_cgroup);
                    return Err(WardenError::ProcessSpawn(error));
                }
                let std_child =
                    child::StdChild::spawned_with_boundary(c, lifetime_cgroup, leader_in_cgroup);
                // `require_lifetime_boundary` refuses a launch that
                // runs on the best-effort sweep alone — the child
                // was already spawned, so tear it down the same way
                // any post-spawn failure does.
                if self.policy.sandbox.require_lifetime_boundary
                    && !std_child.has_lifetime_boundary()
                {
                    let mut proc = ChildProcess::Standard(std_child);
                    let _ = proc.kill();
                    // Reap the leader — `kill` only signals; leaving
                    // the zombie behind would keep the guard's child
                    // table dirty for the rest of the session.
                    let _ = proc.wait();
                    return Err(WardenError::sandbox_setup(
                        crate::error::SandboxStage::Policy,
                        "sandbox.require_lifetime_boundary: private cgroup \
                         v2 adoption failed — no kernel-enforced \
                         descendant-lifetime boundary is available for \
                         this launch, so it is refused",
                    ));
                }
                Ok(ChildProcess::Standard(std_child))
            })()?;
            // Spawn returning means the pre_exec hooks ran: no_new_privs,
            // Landlock restrict_self (fail-closed), seccomp apply.
            tracing::info!("Warden: spawned child with Linux sandbox applied in pre_exec");
            Ok(child)
        }

        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            // Fail closed: a `spawn_child` result must mean a sandboxed
            // child. Unconstrained execution on an unsupported platform
            // is only reachable through the explicitly-named
            // `spawn_unsandboxed` API.
            let _ = (command, args);
            Err(WardenError::sandbox_setup(
                crate::error::SandboxStage::Prepare,
                "no OS sandbox mechanism on this platform; refusing to \
                 spawn unconstrained (use spawn_unsandboxed for a \
                 documented unsandboxed launch)",
            ))
        }
    }

    /// Spawn a child process without applying any sandbox (dry-run or debug).
    pub fn spawn_unsandboxed(
        &self,
        command: &str,
        args: &[String],
    ) -> Result<ChildProcess, WardenError> {
        tracing::info!("Warden: sandbox skipped (dry-run or skip requested)");
        // `require_lifetime_boundary` does not gate this route — an
        // explicitly unsandboxed launch already waived every other
        // enforcement, so the flag's scope is supervised launches only.
        // The cgroup arming below stays best-effort (a failed join
        // degrades to the lineage sweep rather than refusing).
        let mut cmd = std::process::Command::new(command);
        cmd.args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            // Unsandboxed does not mean trusted — the workload's
            // stderr still crosses to the terminal sanitized.
            .stderr(std::process::Stdio::piped());
        let launch_tag = apply_unix_process_group(&mut cmd);
        // The cgroup must exist (and its `cgroup.procs` writer be open)
        // *before* the fd-hygiene snapshot so the writer lands in the
        // child's seal list — it stays writable for the pre-exec join
        // and dies at `execve`, never reaching the workload. The join
        // itself runs in `pre_exec`, closing the spawn→adopt window a
        // post-spawn `try_adopt` would leave.
        #[cfg(target_os = "linux")]
        let lifetime_cgroup =
            cgroup::LifetimeCgroup::create_with_writer("run").map(|(cg, writer)| {
                // Best-effort by design: the unsandboxed route is
                // outside `require_lifetime_boundary`'s scope, so a
                // failed join degrades rather than refusing.
                cg.attach_join(&mut cmd, writer, false);
                cg
            });
        // No sandbox does not mean the launcher's ambient descriptors
        // should leak — the child seals everything above stdio before
        // exec drops them.
        #[cfg(unix)]
        attach_fd_hygiene(&mut cmd, &[]).map_err(|e| {
            WardenError::sandbox_setup(crate::error::SandboxStage::Prepare, e.to_string())
        })?;
        child::spawn_and_register(|| cmd.spawn(), |c| c.id(), launch_tag)
            .map_err(WardenError::ProcessSpawn)
            .and_then(|mut c| {
                if let Some(err) = c.stderr.take()
                    && let Err(error) = crate::termutil::relay_child_stderr_blocking(err)
                {
                    #[cfg(target_os = "linux")]
                    {
                        let boundary = lifetime_cgroup.as_ref().is_some_and(|cg| cg.member(c.id()));
                        cleanup_child_after_relay_failure(c, lifetime_cgroup, boundary);
                    }
                    #[cfg(not(target_os = "linux"))]
                    cleanup_child_after_relay_failure(c);
                    return Err(WardenError::ProcessSpawn(error));
                }
                #[cfg(target_os = "linux")]
                let boundary = lifetime_cgroup.as_ref().is_some_and(|cg| cg.member(c.id()));
                let std_child = child::StdChild::spawned_with_boundary(
                    c,
                    #[cfg(target_os = "linux")]
                    lifetime_cgroup,
                    #[cfg(target_os = "linux")]
                    boundary,
                );
                Ok(ChildProcess::Standard(std_child))
            })
    }

    /// Spawn a sandboxed child process and wrap it for async I/O.
    pub async fn spawn_child_async(&self, argv: &[String]) -> Result<RunningChild, WardenError> {
        self.spawn_child_async_with(argv, &SpawnOptions::default())
            .await
    }

    /// Same as [`Self::spawn_child_async`] with environment / TMPDIR options.
    pub async fn spawn_child_async_with(
        &self,
        argv: &[String],
        opts: &SpawnOptions,
    ) -> Result<RunningChild, WardenError> {
        self.spawn_child_async_impl(None, argv, opts, false, None, None)
            .await
            .outcome
    }

    /// Linux only: like [`Self::spawn_child_async_with`], but also arms
    /// the seccomp user-notification stage for `unotify_nrs` — the
    /// child's `pre_exec` installs the notification filter and hands
    /// the listener fd back. The caller owns answering the
    /// notifications; an unanswered notification leaves the triggering
    /// task suspended, and a dropped listener makes the kernel fail
    /// every watched syscall `ENOSYS`.
    ///
    /// Arming or handoff failure fails the spawn rather than falling
    /// back to an unsupervised child.
    #[cfg(target_os = "linux")]
    pub async fn spawn_child_async_unotify(
        &self,
        argv: &[String],
        opts: &SpawnOptions,
        unotify_nrs: &[u32],
    ) -> Result<(RunningChild, std::fs::File), WardenError> {
        let mut child = self
            .spawn_child_async_impl(None, argv, opts, false, Some(unotify_nrs), None)
            .await
            .outcome?;
        let listener = child.take_unotify_listener().ok_or_else(|| {
            WardenError::sandbox_setup(
                crate::error::SandboxStage::Apply,
                "unotify-armed spawn returned without a listener fd",
            )
        })?;
        Ok((child, listener))
    }

    /// Spawn a sandboxed child that execs `program` — the verified
    /// executable — while the child's own `argv[0]` keeps the caller's
    /// spelling (`CommandExt::arg0` semantics: `arg0` on Unix,
    /// `lpApplicationName` on Windows).
    ///
    /// Use this when `argv[0]` names a symlink whose resolved target was
    /// verified: exec runs the hashed file while the child still sees the
    /// link path (a venv `bin/python` locates `pyvenv.cfg` through
    /// `argv[0]`). Where a platform cannot express the separation, the
    /// child sees `program` as its `argv[0]`; on macOS, where CPython
    /// ignores `argv[0]`, the spelled path is also exported as
    /// `PYTHONEXECUTABLE` (see `python_executable_override`).
    pub async fn spawn_child_async_exe(
        &self,
        program: &Path,
        argv: &[String],
    ) -> Result<RunningChild, WardenError> {
        self.spawn_child_async_exe_with(program, argv, &SpawnOptions::default())
            .await
    }

    /// [`Self::spawn_child_async_exe`] with environment / TMPDIR options.
    /// The environment restriction is part of the launch contract, so the
    /// caller passes the policy-derived options on every spawn — including
    /// the unsandboxed variants used for dry-run / `MCP_WRIT_SKIP_SANDBOX`.
    pub async fn spawn_child_async_exe_with(
        &self,
        program: &Path,
        argv: &[String],
        opts: &SpawnOptions,
    ) -> Result<RunningChild, WardenError> {
        self.spawn_child_async_impl(Some(program), argv, opts, false, None, None)
            .await
            .outcome
    }

    /// [`Self::spawn_child_async_exe_with`] that also returns the
    /// enforcement report: the plan the spawn was built from plus the
    /// apply observations taken while spawning. `dry_run` only affects the
    /// report's RPC-control notes — the auditor decides whether violations
    /// block.
    pub async fn spawn_child_async_exe_with_report(
        &self,
        program: &Path,
        argv: &[String],
        opts: &SpawnOptions,
        dry_run: bool,
    ) -> SpawnAttempt {
        self.spawn_child_async_impl(Some(program), argv, opts, dry_run, None, None)
            .await
    }

    /// [`Self::spawn_child_async_exe_with_report`] with the namespaced
    /// session context — `ns_ctx` carries the audit sink, correlation
    /// id, and resolved DNS upstream the proxy/gate share. It is read
    /// only when the Linux selection resolved `namespaced`; `None`
    /// there is a dispatch error (fail-closed refusal), and `Some`
    /// under any other selection is ignored.
    pub async fn spawn_child_async_exe_with_report_ctx(
        &self,
        program: &Path,
        argv: &[String],
        opts: &SpawnOptions,
        dry_run: bool,
        ns_ctx: Option<EgressLaunchCtx>,
    ) -> SpawnAttempt {
        self.spawn_child_async_impl(Some(program), argv, opts, dry_run, None, ns_ctx)
            .await
    }

    /// The env contract a spawn-side `launch.env` observation reports:
    /// the snapshot bound by [`Self::set_env_contract`] when the launch
    /// captured one *for these options* — the same view the stderr
    /// warnings and `server.connected` details carry — else a fresh
    /// parent-env read, both for callers that never ran the warning
    /// pass and for a spawn whose restriction no longer matches the
    /// bound snapshot's, so the observation always reflects the
    /// allowlist this child is actually filtered with.
    fn env_contract_for(&self, opts: &SpawnOptions) -> Option<env::EnvContractReport> {
        self.env_contract
            .as_ref()
            .filter(|bound| {
                bound.restrict_environment == opts.restrict_environment
                    && bound.allowed_names == opts.allowed_names
            })
            .map(|bound| bound.report.clone())
            .or_else(|| env::env_contract_report(opts))
    }

    async fn spawn_child_async_impl(
        &self,
        program: Option<&Path>,
        argv: &[String],
        opts: &SpawnOptions,
        dry_run: bool,
        unotify_nrs: Option<&[u32]>,
        ns_ctx: Option<EgressLaunchCtx>,
    ) -> SpawnAttempt {
        // Consulted only by the Linux arms — the seccomp
        // user-notification stage and the namespaced launch context
        // do not exist elsewhere.
        let _ = unotify_nrs;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = ns_ctx;
        if argv.is_empty() {
            return SpawnAttempt::err(
                WardenReport {
                    // Rejected before any sandbox work: OS controls read
                    // `Skipped`, never `Failed` by an unrelated ruleset
                    // build (on Linux `build_plan` would otherwise run
                    // Landlock/seccomp construction here). The plan goes
                    // through `enforcement_plan` so the Linux selection
                    // record travels with the refusal.
                    plan: self.enforcement_plan(
                        program,
                        "",
                        opts,
                        Some("launch rejected: empty argv"),
                        dry_run,
                    ),
                    observations: Vec::new(),
                },
                WardenError::ProcessSpawn(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "command argv cannot be empty",
                )),
            );
        }
        if self.sandbox_applied.get() {
            return self.spawn_unsandboxed_async_impl(
                program,
                argv,
                opts,
                "sandbox_applied flag (test hook)",
                dry_run,
            );
        }
        let command = &argv[0];
        let args = &argv[1..];

        // A mechanism that does not exist on this host refuses — it must
        // never silently run the platform default under a different
        // guarantee set.
        if let Err(error) = super::cleanup_executor::prepare() {
            let reason = "deferred cleanup executor unavailable";
            let report = WardenReport {
                plan: self.enforcement_plan(program, command, opts, Some(reason), dry_run),
                observations: Vec::new(),
            };
            return SpawnAttempt::err(
                report,
                WardenError::sandbox_setup(
                    crate::error::SandboxStage::Prepare,
                    format!("{reason}: {error}"),
                ),
            );
        }
        if let Some(reason) = self.mechanism_unavailable_reason() {
            let report = WardenReport {
                plan: self.enforcement_plan(program, command, opts, Some(reason), dry_run),
                observations: Vec::new(),
            };
            return SpawnAttempt::err(
                report,
                WardenError::sandbox_setup(crate::error::SandboxStage::Prepare, reason),
            );
        }

        #[cfg(target_os = "windows")]
        {
            let psec_env = self.windows_mechanism == WindowsNativeMechanism::Psec;
            let mut controls = plan::shared_controls(&self.policy, opts, dry_run, false, psec_env);
            controls.extend(plan::os_controls(&self.policy, self.windows_mechanism));
            let mut limitations = plan::base_limitations(&self.policy);
            plan::os_limitations(&self.policy, &mut limitations, self.windows_mechanism);
            let mut grants = Vec::new();
            let mut session = windows_sandbox::Session {
                siblings: self.shared_grants.clone(),
                egress: ns_ctx,
                ..Default::default()
            };
            // Observations are taken from the spawn path alone: it owns
            // the whole OS-control pipeline (capability probe, policy
            // translation, environment/profile, CreateProcessW), so its
            // result is the mechanism result. The post-spawn stdio
            // capture below is not part of OS enforcement and must not
            // mark controls Failed.
            let spawned = match self.windows_mechanism {
                WindowsNativeMechanism::AppContainer => windows_sandbox::spawn_sandboxed_in(
                    &self.policy,
                    program,
                    command,
                    args,
                    opts,
                    &mut grants,
                    &mut session,
                ),
                WindowsNativeMechanism::Psec => windows_psec::spawn_sandboxed(
                    &self.policy,
                    program,
                    command,
                    args,
                    opts,
                    &mut grants,
                ),
            };
            if let Some(reason) = session.record_gap.get() {
                limitations.push(plan::unrecorded_grants_limitation(reason));
            }
            let spawn_err = spawned.as_ref().err().map(|e| e.to_string());
            // `windows_spawn_outcome` generates the observations while
            // the controls are still `Planned` — failing the plan first
            // would leave a setup abort with failed controls and no
            // per-control evidence — and only then marks the plan for a
            // provable pre-`CreateProcessW` (`Policy`/`Prepare` sourced)
            // construction failure. Post-create stages keep their
            // per-control outcomes in the observations alone.
            let mut observations = plan::windows_spawn_outcome(
                &mut controls,
                &grants,
                spawned.as_ref().err(),
                self.windows_mechanism,
            );
            // Under PSEC the env block is mechanism-managed — the
            // restriction contract applies by construction; the encoded
            // SpawnOptions block never reaches `lpEnvironment`.
            let env_applied = if psec_env {
                opts.restrict_environment
            } else {
                env_block_applies(opts)
            };
            if let Some(o) =
                plan::env_observation(self.env_contract_for(opts).as_ref(), env_applied, spawn_err)
            {
                observations.push(o);
            }
            let report = WardenReport {
                plan: EnforcementPlan {
                    mechanism: self.mechanism_record(),
                    controls,
                    grants,
                    tools: plan::tools_table(&self.policy),
                    limitations,
                    egress_layers: Some(plan::egress_layers_plan(
                        &self.policy,
                        self.windows_mechanism,
                    )),
                },
                observations,
            };
            match spawned {
                Ok(mut win_child) => {
                    tracing::info!(
                        "Warden: child created under mechanism={} (CreateProcessW is \
                         authoritative)",
                        self.windows_mechanism.name()
                    );
                    // CreateProcessW already ran inside the AppContainer;
                    // only the stdio plumbing can still fail here.
                    let stdin = win_child.stdin.take().ok_or_else(|| {
                        WardenError::ProcessSpawn(std::io::Error::other(
                            "failed to capture child stdin",
                        ))
                    });
                    let stdout = win_child.stdout.take().ok_or_else(|| {
                        WardenError::ProcessSpawn(std::io::Error::other(
                            "failed to capture child stdout",
                        ))
                    });
                    match (stdin, stdout) {
                        (Ok(stdin_file), Ok(stdout_file)) => {
                            let async_stdin = tokio::fs::File::from_std(stdin_file);
                            let async_stdout = tokio::fs::File::from_std(stdout_file);
                            SpawnAttempt::ok(
                                report,
                                RunningChild {
                                    stdin: Some(Box::new(async_stdin)),
                                    stdout: Some(Box::new(async_stdout)),
                                    unotify_listener: None,
                                    #[cfg(target_os = "linux")]
                                    destinations: None,
                                    inner: RunningChildInner::Windows(std::sync::Arc::new(
                                        win_child,
                                    )),
                                    connect_proxy: session.connect_proxy.take(),
                                },
                            )
                        }
                        (Err(e), _) | (_, Err(e)) => {
                            // The spawned AppContainer process must not
                            // outlive a stdio-capture failure.
                            let _ = win_child.kill();
                            SpawnAttempt::err(report, e)
                        }
                    }
                }
                Err(e) => SpawnAttempt::err(report, e.into_warden_error()),
            }
        }

        #[cfg(target_os = "macos")]
        {
            let mut controls = plan::shared_controls(&self.policy, opts, dry_run, true, false);
            controls.extend(plan::os_controls(&self.policy, self.windows_mechanism));
            let mut limitations = plan::base_limitations(&self.policy);
            plan::os_limitations(&self.policy, &mut limitations, self.windows_mechanism);
            let mut observations = Vec::new();

            // Prepare the helper path, profile and private TMPDIR; a
            // failure here is a construction failure — OS controls are
            // marked Failed in the plan and the build observation
            // carries the stage detail. `sandbox-exec` is invoked by its
            // validated absolute path only — `PATH` order can never
            // substitute a fake helper that skips the profile.
            type Prepared = Result<
                (
                    PathBuf,
                    macos_sandbox::PrivateTmpDir,
                    (&'static str, std::ffi::OsString),
                    Vec<crate::enforcement::ProcessGrant>,
                ),
                (&'static str, WardenError),
            >;
            let mut connect_proxy = None;
            let prepared = (|| -> Prepared {
                // The policy refusal reuses the same report arm as a
                // prepare failure: macOS carries no descendant-lifetime
                // boundary mechanism, so `require_lifetime_boundary`
                // stops the launch before the helper spawns.
                if self.policy.sandbox.require_lifetime_boundary {
                    return Err((
                        "no kernel-enforced descendant-lifetime boundary on macOS",
                        WardenError::sandbox_setup(
                            crate::error::SandboxStage::Policy,
                            "sandbox.require_lifetime_boundary: macOS provides \
                             no kernel-enforced descendant-lifetime boundary \
                             — the supervised launch is refused rather than \
                             run unbounded",
                        ),
                    ));
                }
                let helper = sandbox_exec::sandbox_exec_path()
                    .map_err(|e| ("sandbox-exec helper validation failed", e))?;
                let tmpdir = macos_sandbox::create_private_tmpdir()
                    .map_err(|e| ("private tmpdir creation failed", e))?;
                if let Some(scopes) = opts.discovery_grants.as_ref() {
                    for collapsed in &scopes.collapsed {
                        let result = (|| -> Result<(), WardenError> {
                            let expected =
                                scopes.collapsed_identities.get(collapsed).ok_or_else(|| {
                                    WardenError::sandbox_setup(
                                        crate::error::SandboxStage::Prepare,
                                        format!(
                                            "collapsed discovery scan identity missing for '{}'",
                                            collapsed.display()
                                        ),
                                    )
                                })?;
                            // The planner identified these as the launched
                            // python.org CPython or Homebrew before accepting
                            // administrators as writers.
                            let ancestry = if scopes.watched.is_of(collapsed) {
                                collapsed.ancestors().try_for_each(|dir| {
                                    crate::fspriv::require_writable_by_admins_at_most(
                                        dir,
                                        crate::fspriv::MACOS_ADMIN_GID,
                                    )
                                })
                            } else {
                                crate::fspriv::require_unreplaceable_ancestry(collapsed)
                            };
                            ancestry.map_err(
                                |e| {
                                    WardenError::sandbox_setup(
                                        crate::error::SandboxStage::Prepare,
                                        format!(
                                            "collapsed discovery tree '{}' ancestry is replaceable before launch: {e}",
                                            collapsed.display()
                                        ),
                                    )
                                },
                            )?;
                            let (file, current) = crate::fspriv::open_dir_pinned(collapsed)
                                .map_err(|e| {
                                    WardenError::sandbox_setup(
                                        crate::error::SandboxStage::Prepare,
                                        format!(
                                            "open collapsed discovery tree '{}': {e}",
                                            collapsed.display()
                                        ),
                                    )
                                })?;
                            drop(file);
                            if &current != expected {
                                return Err(WardenError::sandbox_setup(
                                    crate::error::SandboxStage::Prepare,
                                    format!(
                                        "collapsed discovery tree '{}' changed before launch",
                                        collapsed.display()
                                    ),
                                ));
                            }
                            Ok(())
                        })();
                        if let Err(e) = result {
                            return Err(("collapsed discovery identity validation failed", e));
                        }
                    }
                }
                let egress = if self.uses_connect_proxy() {
                    let started = ns_ctx
                        .ok_or_else(|| {
                            WardenError::sandbox_setup(
                                crate::error::SandboxStage::Policy,
                                "destinations can be limited on macOS only for a server that \
                                 'run' starts",
                            )
                        })
                        .and_then(|ctx| {
                            use super::connect_proxy::{Way, listen_here, start};
                            start(&self.policy, ctx, vec![listen_here()?], Way::Outward)
                        })
                        .map_err(|e| ("the CONNECT proxy could not be started", e))?;
                    let proxy_port = started.0.addr.port();
                    let library = &mut connect_proxy.insert(started).1.library;
                    // A process that may start no other needs no relays.
                    let env = crate::warden::env::spawn_env_pairs(opts)
                        .unwrap_or_else(|| std::env::vars_os().collect());
                    let path = env.iter().find(|(name, _)| name == "PATH");
                    let path = path.filter(|_| !self.policy.denies_child_processes());
                    let path = path.map(|(_, path)| path.as_os_str());
                    *library = super::macos_proxy::library::Library::write(path)
                        .map_err(|e| ("the library for the CONNECT proxy is missing", e))?;
                    macos_sandbox::EgressProfile::ConnectProxy {
                        proxy_port,
                        library: library.as_ref().map(|library| library.path()),
                    }
                } else {
                    macos_sandbox::EgressProfile::Native
                };
                let (sbpl, mut grants) = macos_sandbox::sbpl_profile_for_spawn(
                    &self.policy,
                    tmpdir.path().to_string_lossy().as_ref(),
                    egress,
                    &opts.exec_map_dirs,
                    &opts.server_code,
                    opts.discovery_grants.as_ref(),
                )
                .map_err(|e| ("profile build failed", e))?;
                let profile = tmpdir
                    .profile_argument(sbpl, opts.discovery_grants.is_some())
                    .map_err(|e| ("profile staging failed", e))?;
                // The private directory now exists on disk — the creation
                // half of this grant is verified (its sandbox coverage is
                // part of the unobservable profile acceptance).
                for g in &mut grants {
                    if matches!(g.subject, GrantSubject::PrivateTmpdir) {
                        g.state = ControlState::Verified;
                    }
                }
                Ok((helper, tmpdir, profile, grants))
            })();
            let (helper, tmpdir, (profile_flag, profile_arg), grants) = match prepared {
                Ok(v) => {
                    observations.push(plan::macos_prepare_observation(None));
                    v
                }
                Err((stage, source)) => {
                    plan::fail_os_controls(&mut controls, stage, &source);
                    observations.push(plan::macos_prepare_observation(Some((stage, &source))));
                    let report = WardenReport {
                        plan: EnforcementPlan {
                            mechanism: self.mechanism_record(),
                            controls,
                            grants: Vec::new(),
                            tools: plan::tools_table(&self.policy),
                            limitations,
                            egress_layers: Some(plan::egress_layers_plan(
                                &self.policy,
                                self.windows_mechanism,
                            )),
                        },
                        observations,
                    };
                    return SpawnAttempt::err(report, source);
                }
            };
            let mut cmd = tokio::process::Command::new(&helper);
            cmd.arg(profile_flag).arg(profile_arg).arg("--");
            // sandbox-exec re-execs the given path with argv[0] equal to
            // that path, so a distinct verified executable goes through
            // bash `exec -a` — `apply_exec_a_wrapper` keeps the wrapper
            // args, ordering, and DYLD fallback re-export identical on
            // every `sandbox-exec` route.
            let mut env_opts = opts.clone();
            if env_opts.tmpdir.is_none() {
                env_opts.tmpdir = Some(tmpdir.path().to_path_buf());
            }
            let library = connect_proxy.as_ref().and_then(|(_, p)| p.library.as_ref());
            match library.zip(program) {
                Some((library, program)) => {
                    let library = library.path();
                    let env = crate::warden::env::spawn_env_pairs(&env_opts)
                        .unwrap_or_else(|| std::env::vars_os().collect());
                    let (launch, named) = super::macos_proxy::library::launch_with(
                        &library,
                        program,
                        command,
                        args,
                        &env,
                        opts.cwd.is_none(),
                    );
                    let library = named.then_some(&*library);
                    macos_sandbox::apply_library_wrapper(&mut cmd, &launch, library, opts);
                }
                None => macos_sandbox::apply_exec_a_wrapper(&mut cmd, program, command, args, opts),
            }
            cmd.stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                // The sandbox-exec helper shares the workload's stderr
                // — attacker-controlled bytes must cross sanitized,
                // never raw to the terminal.
                .stderr(std::process::Stdio::piped());
            apply_spawn_env(&mut cmd, &env_opts);
            if let Some(path) = library.and_then(|library| library.search_path()) {
                cmd.env("PATH", path);
            }
            let connect_proxy = connect_proxy.map(|(endpoint, runtime)| {
                let rules = self.policy.network.outbound.egress_rules();
                let direct_loopback = rules
                    .iter()
                    .any(|r| r.allow && crate::policy::isolation::network::is_local_port(r));
                super::connect_proxy::apply_worker_proxy_env(&mut cmd, &endpoint, direct_loopback);
                runtime
            });
            if let Some(dir) = &opts.cwd {
                cmd.current_dir(dir);
            }
            let env_applied = env_block_applies(&env_opts);
            if let Some(exe) = python_executable_override(command, program) {
                cmd.env("PYTHONEXECUTABLE", exe);
            }
            let launch_tag = apply_unix_process_group_tokio(&mut cmd);
            // fd hygiene + fd-exec handoff: the child's pre_exec seals
            // every ambient descriptor above stdio, then uncloaks the
            // pin's dup'd descriptors so they survive sandbox-exec's
            // re-exec plus the workload exec. The parent-side fd-table
            // snapshot is a prepare stage — a table that cannot be
            // inspected aborts the launch rather than leaking fds the
            // profile never mediated.
            if let Err(e) = attach_fd_hygiene_tokio(&mut cmd, &opts.exec_uncloak_fds) {
                let source =
                    WardenError::sandbox_setup(crate::error::SandboxStage::Prepare, e.to_string());
                plan::fail_os_controls(&mut controls, "ambient fd enumeration failed", &source);
                observations.push(plan::macos_prepare_observation(Some((
                    "ambient fd enumeration failed",
                    &source,
                ))));
                let report = WardenReport {
                    plan: EnforcementPlan {
                        mechanism: self.mechanism_record(),
                        controls,
                        grants,
                        tools: plan::tools_table(&self.policy),
                        limitations,
                        egress_layers: Some(plan::egress_layers_plan(
                            &self.policy,
                            self.windows_mechanism,
                        )),
                    },
                    observations,
                };
                return SpawnAttempt::err(report, source);
            }
            let mut spawned =
                child::spawn_and_register(|| cmd.spawn(), |c| c.id().unwrap_or(0), launch_tag);
            // Pin the pid before the liveness probe: the probe reaps a
            // leader that exits inside the window, after which `id()`
            // can no longer resolve — and the pgid (`process_group(0)`
            // ⇒ equal to the pid) must survive for group cleanup.
            #[cfg(unix)]
            let spawned_pid = spawned
                .as_ref()
                .ok()
                .and_then(|child| child.id())
                .unwrap_or(0);
            // `spawn()` proves only that the sandbox-exec binary ran: a
            // rejected profile or an un-exec'able workload exits the
            // process within milliseconds, so a bounded liveness probe is
            // the only post-spawn evidence available. It is recorded on
            // `os.sandbox`; per-rule kernel acceptance stays unobserved,
            // and an early exit alone cannot be told apart from a
            // workload that finished quickly.
            let liveness = match spawned.as_mut() {
                Ok(child) => Some(macos_sandbox::initial_exit_check(child).await),
                Err(_) => None,
            };
            if let Some(macos_sandbox::SpawnLiveness::Exited(status)) = &liveness {
                tracing::warn!(
                    "Warden: sandbox-exec child exited ({status}) inside the \
                     initial-exit window — profile rejection, exec failure, \
                     or a workload that simply finished quickly all surface \
                     this way"
                );
            }
            let spawn_err = spawned.as_ref().err().map(|e| e.to_string());
            observations.extend(plan::os_spawn_observations(
                &controls,
                spawned.as_ref().err(),
                liveness.as_ref(),
            ));
            if let Some(o) = plan::env_observation(
                self.env_contract_for(&env_opts).as_ref(),
                env_applied,
                spawn_err,
            ) {
                observations.push(o);
            }
            let report = WardenReport {
                plan: EnforcementPlan {
                    mechanism: self.mechanism_record(),
                    controls,
                    grants,
                    tools: plan::tools_table(&self.policy),
                    limitations,
                    egress_layers: Some(plan::egress_layers_plan(
                        &self.policy,
                        self.windows_mechanism,
                    )),
                },
                observations,
            };
            match spawned {
                Ok(mut child) => {
                    tracing::info!(
                        "Warden: child spawned via sandbox-exec; in-kernel profile \
                         acceptance is not observable"
                    );
                    let stdin = child.stdin.take().ok_or_else(|| {
                        WardenError::ProcessSpawn(std::io::Error::other(
                            "failed to capture child stdin",
                        ))
                    });
                    let stdout = child.stdout.take().ok_or_else(|| {
                        WardenError::ProcessSpawn(std::io::Error::other(
                            "failed to capture child stdout",
                        ))
                    });
                    if let Some(err) = child.stderr.take() {
                        crate::termutil::relay_child_stderr(err);
                    }
                    let stdout = stdout.map(|pipe| child::session_stdout(pipe, true));
                    match (stdin, stdout) {
                        (Ok(stdin), Ok((stdout, stdout_cutoff))) => SpawnAttempt::ok(
                            report,
                            RunningChild {
                                stdin: Some(Box::new(stdin)),
                                stdout: Some(stdout),
                                stdout_cutoff,
                                unotify_listener: None,
                                #[cfg(target_os = "linux")]
                                destinations: None,
                                #[cfg(unix)]
                                pgid: spawned_pid,
                                #[cfg(unix)]
                                // `initial_exit_check` already reaped a
                                // leader that exited inside its window —
                                // marking it here keeps `kill_descendants`
                                // from ever signaling the freed pgid.
                                reaped: matches!(
                                    liveness,
                                    Some(macos_sandbox::SpawnLiveness::Exited(_))
                                ),
                                sweep_coordinator: child::DescendantSweepCoordinator::new(),
                                #[cfg(unix)]
                                post_exit_sweep_first: None,
                                #[cfg(unix)]
                                post_exit_sweep_second: None,
                                inner: RunningChildInner::Tokio(Box::new(child)),
                                _tmpdir: Some(tmpdir),
                                connect_proxy,
                            },
                        ),
                        (Err(e), _) | (_, Err(e)) => {
                            // Same contract as the Linux arm: the child
                            // owns its process group; ESRCH on an exited
                            // group is fine. A pid that never
                            // materialized (0) must not reach the calls —
                            // `kill(0)` would signal *this* process's own
                            // group.
                            if spawned_pid > 0 {
                                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                                unsafe {
                                    libc::kill(-(spawned_pid as libc::pid_t), libc::SIGKILL);
                                    libc::kill(spawned_pid as libc::pid_t, libc::SIGKILL);
                                }
                            }
                            let _ = child.kill().await;
                            SpawnAttempt::err(report, e)
                        }
                    }
                }
                Err(e) => SpawnAttempt::err(report, WardenError::ProcessSpawn(e)),
            }
        }

        #[cfg(target_os = "linux")]
        {
            // PR-16 dispatch: a `namespaced` selection takes the
            // userns+netns+TUN+proxy route — same fail-closed refusal
            // semantics as every other mechanism (an error is a launch
            // refusal, never a fallback to this native arm).
            if self.linux_selected_mechanism() == Some(LinuxNativeMechanism::Namespaced) {
                let Some(program) = program else {
                    return SpawnAttempt::err(
                        WardenReport {
                            plan: self.enforcement_plan(
                                None,
                                command,
                                opts,
                                Some("namespaced dispatch requires a resolved program"),
                                dry_run,
                            ),
                            observations: Vec::new(),
                        },
                        WardenError::sandbox_setup(
                            crate::error::SandboxStage::Prepare,
                            "namespaced dispatch requires a resolved program",
                        ),
                    );
                };
                let Some(ctx) = ns_ctx else {
                    return SpawnAttempt::err(
                        WardenReport {
                            plan: self.enforcement_plan(
                                Some(program),
                                command,
                                opts,
                                Some("namespaced dispatch requires the launch context"),
                                dry_run,
                            ),
                            observations: Vec::new(),
                        },
                        WardenError::sandbox_setup(
                            crate::error::SandboxStage::Prepare,
                            "namespaced dispatch requires the launch context",
                        ),
                    );
                };
                let env_contract = self.env_contract_for(opts);
                return namespaced::launch::spawn_namespaced_attempt(
                    &self.policy,
                    self.linux_selection
                        .as_ref()
                        .expect("selected mechanism implies a stored selection"),
                    program,
                    argv,
                    opts,
                    dry_run,
                    &ctx,
                    env_contract.as_ref(),
                )
                .await;
            }

            let mut controls = plan::shared_controls(&self.policy, opts, dry_run, false, false);
            let mut limitations = plan::base_limitations(&self.policy);
            plan::os_limitations(&self.policy, &mut limitations, self.windows_mechanism);
            let egress_layers = if self.destinations.is_some() {
                controls.extend(plan::os_controls_supervised(&self.policy));
                plan::os_limitations_supervised(&mut limitations);
                plan::egress_layers_supervised_plan(&self.policy)
            } else {
                controls.extend(plan::os_controls(&self.policy, self.windows_mechanism));
                plan::egress_layers_plan(&self.policy, self.windows_mechanism)
            };

            let mut sandbox_bits = match linux_spawn::prepare_linux_child_sandbox_for_launch(
                &self.policy,
                self.guest_entrypoint,
                opts.discovery_grants.as_ref(),
                self.destinations.is_some(),
            ) {
                Ok(bits) => bits,
                Err(source) => {
                    plan::fail_os_controls(&mut controls, "rule build failed", &source);
                    let report = WardenReport {
                        plan: EnforcementPlan {
                            mechanism: self.mechanism_record(),
                            controls,
                            grants: Vec::new(),
                            tools: plan::tools_table(&self.policy),
                            limitations,
                            egress_layers: Some(egress_layers),
                        },
                        observations: Vec::new(),
                    };
                    return SpawnAttempt::err(report, source);
                }
            };
            // Opt-in: arm the user-notification stage — the filter is
            // installed in `pre_exec` between Landlock and the policy
            // seccomp program, and the listener fd is collected after
            // the spawn below. Arming failure fails the launch rather
            // than silently running unsupervised.
            let mut unotify_parent = None;
            let mut supervised = None;
            let armed = match (&self.destinations, ns_ctx, unotify_nrs) {
                (Some(route), Some(ctx), None) => {
                    let start = destinations::starter(&self.policy, route, ctx);
                    unotify::handoff::enable_pulled(&mut sandbox_bits, route.filter(), start)
                        .map(|pull| supervised = Some(pull))
                        .map_err(WardenError::ProcessSpawn)
                }
                (Some(_), _, _) => Err(WardenError::sandbox_setup(
                    crate::error::SandboxStage::Prepare,
                    "limiting destinations requires the launch context, and no other supervisor",
                )),
                (None, _, Some(nrs)) if !nrs.is_empty() => {
                    unotify::enable_unotify(&mut sandbox_bits, nrs)
                        .map(|parent| unotify_parent = Some(parent))
                }
                (None, _, _) => Ok(()),
            };
            if let Err(source) = armed {
                plan::fail_os_controls(&mut controls, "unotify arm failed", &source);
                let report = WardenReport {
                    plan: EnforcementPlan {
                        mechanism: self.mechanism_record(),
                        controls,
                        grants: std::mem::take(&mut sandbox_bits.grants),
                        tools: plan::tools_table(&self.policy),
                        limitations,
                        egress_layers: Some(egress_layers),
                    },
                    observations: Vec::new(),
                };
                return SpawnAttempt::err(report, source);
            }
            // What reaches into the supervisor reaches every destination.
            sandbox_bits.apart = self.apart || supervised.is_some();
            let grants = std::mem::take(&mut sandbox_bits.grants);
            let mut cmd = match program {
                Some(p) => {
                    let mut c = tokio::process::Command::new(p);
                    // Exec the verified image while the child reads
                    // `command` as its own argv[0].
                    c.arg0(command);
                    c
                }
                None => tokio::process::Command::new(command),
            };
            cmd.args(args)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                // The workload's stderr is attacker-controlled — pipe
                // it through the sanitized relay, never raw to the
                // terminal.
                .stderr(std::process::Stdio::piped());
            apply_spawn_env(&mut cmd, opts);
            if let Some(dir) = &opts.cwd {
                cmd.current_dir(dir);
            }
            let env_applied = env_block_applies(opts);
            let launch_tag = apply_unix_process_group_tokio(&mut cmd);
            // fd-exec handoff: the pin's CLOEXEC dups uncloak inside the
            // child's apply pipeline (before the policy seccomp filter
            // can deny `fcntl`).
            sandbox_bits.exec_uncloak_fds = opts.exec_uncloak_fds.clone();
            // PR-18: the `restrict_self` level alone cannot say which
            // rights were requested — the report lists them.
            let requested_rights = sandbox_bits.requested_rights.clone();
            // Same in-child join contract as the sync arm: the cgroup
            // exists before spawn and the child writes its own pid in
            // `pre_exec`, so no descendant can be born outside the
            // subtree. `require_lifetime_boundary` routes the write
            // through the apply pipeline (hard-fail); otherwise a
            // best-effort hook does it and the membership check below
            // decides.
            // A conflicting write grant rules out this cgroup. A guest may
            // still satisfy a required boundary with its own PID namespace.
            let mut boundary_conflict = cgroup::cgroup_write_grant_conflict(
                self.policy.write_grant_spellings(),
                "escape the descendant-lifetime boundary",
            );
            if self.guest_entrypoint
                && (self.policy.sandbox.require_lifetime_boundary || self.pinned_launch)
                && boundary_conflict.is_none()
                && landlock_impl::kernel_abi() < 4
            {
                boundary_conflict =
                    Some("the Landlock ABI cannot confine a cgroup boundary".into());
            }
            let mut grant_mode = LifetimeGrantMode::Confined;
            let lifetime_cgroup = match &boundary_conflict {
                Some(_) => {
                    grant_mode = LifetimeGrantMode::GrantConflict;
                    None
                }
                None => cgroup::LifetimeCgroup::create_with_writer("run").map(|(cg, writer)| {
                    if self.policy.sandbox.require_lifetime_boundary || self.pinned_launch {
                        // A pinned cgroup must restrain migration even when the policy
                        // otherwise accepts a degraded Landlock ruleset.
                        sandbox_bits.require_lifetime_boundary = true;
                        sandbox_bits.cgroup_procs = Some(writer);
                    } else {
                        cg.attach_join_tokio(&mut cmd, writer, false);
                    }
                    cg
                }),
            };
            let guest_pid_namespace = match self.guest_lifetime_fallback(
                lifetime_cgroup.as_ref(),
                self.policy.sandbox.require_lifetime_boundary,
                boundary_conflict.as_deref(),
            ) {
                Ok(boundary) => boundary,
                Err(source) => {
                    plan::fail_os_controls(&mut controls, "lifetime boundary unavailable", &source);
                    let report = WardenReport {
                        plan: EnforcementPlan {
                            mechanism: self.mechanism_record(),
                            controls,
                            grants,
                            tools: plan::tools_table(&self.policy),
                            limitations,
                            egress_layers: Some(egress_layers),
                        },
                        observations: Vec::new(),
                    };
                    return SpawnAttempt::err(report, source);
                }
            };
            let must_confirm_cgroup = sandbox_bits.require_lifetime_boundary;
            let apply_record = linux_spawn::attach_linux_pre_exec_tokio(&mut cmd, sandbox_bits);
            let spawned = if must_confirm_cgroup && apply_record.is_none() {
                Err(std::io::Error::other(
                    "cannot verify the required cgroup confinement without the child apply record",
                ))
            } else {
                child::spawn_and_register(|| cmd.spawn(), |c| c.id().unwrap_or(0), launch_tag)
            };
            // A supervisor that could not start has stopped the child before
            // its program ran, and knows better than the child why.
            let (spawned, supervisor) = match (spawned, supervised.map(|pull| pull.finish())) {
                (Err(_), Some(Err(e))) if e.kind() != std::io::ErrorKind::UnexpectedEof => {
                    (Err(e), None)
                }
                both => both,
            };
            // The pre-exec child's own apply record — readable now that
            // spawn returned, unforgeable by the exec'd workload.
            let apply_snapshot = apply_record.as_ref().map(|r| r.snapshot());
            let spawn_err = spawned.as_ref().err().map(|e| e.to_string());
            let mut observations = plan::os_spawn_observations(
                &self.policy,
                &controls,
                apply_snapshot.as_ref(),
                spawned.as_ref().err(),
                Some(requested_rights.as_str()),
            );
            if let Some(o) =
                plan::env_observation(self.env_contract_for(opts).as_ref(), env_applied, spawn_err)
            {
                observations.push(o);
            }
            let mut report = WardenReport {
                plan: EnforcementPlan {
                    mechanism: self.mechanism_record(),
                    controls,
                    grants,
                    tools: plan::tools_table(&self.policy),
                    limitations,
                    egress_layers: Some(egress_layers),
                },
                observations,
            };
            match spawned {
                Ok(mut child) => {
                    // Spawn returning means the pre_exec hooks ran:
                    // no_new_privs, Landlock restrict_self (fail-closed),
                    // seccomp apply.
                    tracing::info!("Warden: spawned child with Linux sandbox applied in pre_exec");
                    let stdin = child.stdin.take().ok_or_else(|| {
                        WardenError::ProcessSpawn(std::io::Error::other(
                            "failed to capture child stdin",
                        ))
                    });
                    let stdout = child.stdout.take().ok_or_else(|| {
                        WardenError::ProcessSpawn(std::io::Error::other(
                            "failed to capture child stdout",
                        ))
                    });
                    if let Some(err) = child.stderr.take() {
                        crate::termutil::relay_child_stderr(err);
                    }
                    match (stdin, stdout) {
                        (Ok(stdin), Ok(stdout)) => {
                            // Collect the notification listener the
                            // child's pre_exec handed over. A spawn
                            // that armed the stage but cannot receive
                            // the fd is failed, not left supervised-None.
                            let received = match (unotify_parent, supervisor) {
                                (Some(parent), _) => parent
                                    .recv_listener()
                                    .map(|listener| (Some(listener), None))
                                    .map_err(WardenError::ProcessSpawn),
                                (None, Some(started)) => started
                                    .map(|runtime| (None, Some(runtime)))
                                    .map_err(WardenError::ProcessSpawn),
                                (None, None) => Ok((None, None)),
                            };
                            let (unotify_listener, destinations) = match received {
                                Ok(received) => received,
                                Err(e) => {
                                    let pid = child.id().unwrap_or(0) as libc::pid_t;
                                    // Safety: the child owns its process
                                    // group (set at spawn); -ESRCH on an
                                    // exited group is fine. A 0 pid must not
                                    // reach the calls — `kill(0)` would signal
                                    // *this* process's own group.
                                    if pid > 0 {
                                        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                                        unsafe {
                                            libc::kill(-pid, libc::SIGKILL);
                                            libc::kill(pid, libc::SIGKILL);
                                        }
                                    }
                                    let _ = child.kill().await;
                                    // The launch never left the spawn
                                    // boundary — a stale registration would
                                    // shield a recycled pid.
                                    child::unregister_launch_root(pid as u32);
                                    return SpawnAttempt::err(report, e);
                                }
                            };
                            // The join already ran in the child's
                            // `pre_exec` — membership is the proof; a
                            // failed best-effort write reads as
                            // `skipped` (fallback sweep), never as a
                            // boundary that is not there.
                            let lifetime_cgroup =
                                lifetime_cgroup.filter(|cg| cg.member(child.id().unwrap_or(0)));
                            // `Verified` requires the member's own
                            // `cgroup.procs` writes to be restrained —
                            // only a `FullyEnforced` Landlock stage
                            // proves that. A degraded/absent ruleset
                            // (or an unreadable apply record) leaves
                            // ambient write access, so the armed
                            // boundary reports `PartiallyApplied`, not
                            // `Verified`.
                            let grant_mode = match grant_mode {
                                LifetimeGrantMode::Confined
                                    if apply_snapshot.map(|s| s.landlock)
                                        != Some(linux_spawn::landlock_level::FULL) =>
                                {
                                    LifetimeGrantMode::Unconfined
                                }
                                m => m,
                            };
                            let grant = match &guest_pid_namespace {
                                Some(boundary) => boundary.grant(),
                                None => lifetime_grant(&lifetime_cgroup, grant_mode),
                            };
                            let verified_boundary =
                                grant.state == crate::enforcement::ControlState::Verified;
                            report.plan.grants.push(grant);
                            // A cgroup selected before spawn must also prove
                            // membership afterwards. The guest PID namespace,
                            // when selected, was already claimed before spawn.
                            if (self.policy.sandbox.require_lifetime_boundary || self.pinned_launch)
                                && !verified_boundary
                            {
                                let pid = child.id().unwrap_or(0) as libc::pid_t;
                                if pid > 0 {
                                    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                                    unsafe {
                                        libc::kill(-pid, libc::SIGKILL);
                                        libc::kill(pid, libc::SIGKILL);
                                    }
                                }
                                let _ = child.kill().await;
                                child::unregister_launch_root(pid as u32);
                                return SpawnAttempt::err(
                                    report,
                                    WardenError::sandbox_setup(
                                        crate::error::SandboxStage::Policy,
                                        "required private cgroup v2 adoption failed — \
                                         no kernel-enforced descendant-lifetime \
                                         boundary is available for this launch, \
                                         so it is refused",
                                    ),
                                );
                            }
                            // What it left behind in a shared namespace ends
                            // with the session, and may hold the pipe so long.
                            let shared = self.apart && guest_pid_namespace.is_some();
                            let (stdout, stdout_cutoff) =
                                child::session_stdout(stdout, shared || !verified_boundary);
                            SpawnAttempt::ok(
                                report,
                                RunningChild {
                                    stdin: Some(Box::new(stdin)),
                                    stdout: Some(stdout),
                                    stdout_cutoff,
                                    #[cfg(unix)]
                                    pgid: child.id().unwrap_or(0),
                                    #[cfg(unix)]
                                    reaped: false,
                                    #[cfg(unix)]
                                    sweep_coordinator: child::DescendantSweepCoordinator::new(),
                                    #[cfg(unix)]
                                    post_exit_sweep_first: None,
                                    #[cfg(unix)]
                                    post_exit_sweep_second: None,
                                    unotify_listener,
                                    #[cfg(target_os = "linux")]
                                    destinations,
                                    lifetime_cgroup,
                                    guest_pid_namespace,
                                    namespaced: None,
                                    namespaced_report: None,
                                    namespaced_lifetime_boundary: None,
                                    inner: RunningChildInner::Tokio(Box::new(child)),
                                },
                            )
                        }
                        (Err(e), _) | (_, Err(e)) => {
                            let pid = child.id().unwrap_or(0) as libc::pid_t;
                            // Safety: same contract as the listener-recv
                            // failure arm — the child owns its process
                            // group; ESRCH on an exited group is fine.
                            // A 0 pid must not reach the calls —
                            // `kill(0)` would signal *this* process's
                            // own group. When unotify is armed the child
                            // may already be parked on a watched
                            // syscall, so leaving it running is not an
                            // option either way.
                            if pid > 0 {
                                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                                unsafe {
                                    libc::kill(-pid, libc::SIGKILL);
                                    libc::kill(pid, libc::SIGKILL);
                                }
                            }
                            let _ = child.kill().await;
                            child::unregister_launch_root(pid as u32);
                            SpawnAttempt::err(report, e)
                        }
                    }
                }
                Err(e) => SpawnAttempt::err(report, WardenError::ProcessSpawn(e)),
            }
        }

        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            // Fail closed: the sandboxed-spawn API cannot silently
            // downgrade to ambient host authority on an unsupported
            // platform — refuse with a report that states why, and
            // leave unsandboxed execution to the explicitly-named API.
            let reason = "no OS sandbox mechanism on this platform; \
                          refusing to spawn unconstrained (use \
                          spawn_unsandboxed_async for a documented \
                          unsandboxed launch)";
            let report = WardenReport {
                plan: plan::build_plan(
                    &self.policy,
                    program,
                    command,
                    opts,
                    Some(reason),
                    dry_run,
                    self.windows_mechanism,
                ),
                observations: Vec::new(),
            };
            SpawnAttempt::err(
                report,
                WardenError::sandbox_setup(crate::error::SandboxStage::Prepare, reason),
            )
        }
    }

    /// Spawn an unsandboxed child process and wrap it for async I/O.
    pub fn spawn_unsandboxed_async(&self, argv: &[String]) -> Result<RunningChild, WardenError> {
        self.spawn_unsandboxed_async_with(argv, &SpawnOptions::default())
    }

    /// Same as [`Self::spawn_unsandboxed_async`] with environment / TMPDIR options.
    pub fn spawn_unsandboxed_async_with(
        &self,
        argv: &[String],
        opts: &SpawnOptions,
    ) -> Result<RunningChild, WardenError> {
        self.spawn_unsandboxed_async_impl(None, argv, opts, "unsandboxed spawn requested", false)
            .outcome
    }

    /// Unsandboxed variant of [`Self::spawn_child_async_exe`].
    pub fn spawn_unsandboxed_async_exe(
        &self,
        program: &Path,
        argv: &[String],
    ) -> Result<RunningChild, WardenError> {
        self.spawn_unsandboxed_async_exe_with(program, argv, &SpawnOptions::default())
    }

    /// Unsandboxed variant of [`Self::spawn_child_async_exe_with`]. The
    /// environment restriction still applies — only the OS sandbox is
    /// skipped.
    pub fn spawn_unsandboxed_async_exe_with(
        &self,
        program: &Path,
        argv: &[String],
        opts: &SpawnOptions,
    ) -> Result<RunningChild, WardenError> {
        self.spawn_unsandboxed_async_impl(
            Some(program),
            argv,
            opts,
            "unsandboxed spawn requested",
            false,
        )
        .outcome
    }

    /// [`Self::spawn_unsandboxed_async_exe_with`] that also returns the
    /// enforcement report — its OS controls are `Skipped` with `reason`
    /// (e.g. `dry-run`, `MCP_WRIT_SKIP_SANDBOX`) and it carries no
    /// sandbox grants.
    pub fn spawn_unsandboxed_async_exe_with_report(
        &self,
        program: &Path,
        argv: &[String],
        opts: &SpawnOptions,
        reason: &'static str,
        dry_run: bool,
    ) -> SpawnAttempt {
        self.spawn_unsandboxed_async_impl(Some(program), argv, opts, reason, dry_run)
    }

    fn spawn_unsandboxed_async_impl(
        &self,
        program: Option<&Path>,
        argv: &[String],
        opts: &SpawnOptions,
        skip_reason: &'static str,
        dry_run: bool,
    ) -> SpawnAttempt {
        let plan_report = || WardenReport {
            plan: plan::build_plan(
                &self.policy,
                program,
                argv.first().map(String::as_str).unwrap_or(""),
                opts,
                Some(skip_reason),
                dry_run,
                self.windows_mechanism,
            ),
            observations: Vec::new(),
        };
        if argv.is_empty() {
            return SpawnAttempt::err(
                plan_report(),
                WardenError::ProcessSpawn(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "command argv cannot be empty",
                )),
            );
        }
        tracing::info!("Warden: sandbox skipped ({skip_reason})");
        if let Err(error) = super::cleanup_executor::prepare() {
            return SpawnAttempt::err(
                plan_report(),
                WardenError::sandbox_setup(
                    crate::error::SandboxStage::Prepare,
                    format!("deferred cleanup executor unavailable: {error}"),
                ),
            );
        }

        // Windows: keep the verified image (lpApplicationName) separate
        // from the caller's argv[0], exactly like the sandboxed path —
        // Command cannot express the split on this platform.
        #[cfg(target_os = "windows")]
        if let Some(p) = program {
            // The env observation reflects the `CreateProcessW` result
            // alone; post-spawn stdio capture is not part of the env
            // contract and must not mark it unobserved.
            let spawned = windows_proc::spawn_unsandboxed(Some(p), &argv[0], &argv[1..], opts);
            let mut report = plan_report();
            if let Some(o) = plan::env_observation(
                self.env_contract_for(opts).as_ref(),
                env_block_applies(opts),
                spawned.as_ref().err().map(|e| e.to_string()),
            ) {
                report.observations.push(o);
            }
            return match spawned {
                Ok(mut win_child) => {
                    let stdin = win_child.stdin.take().ok_or_else(|| {
                        WardenError::ProcessSpawn(std::io::Error::other(
                            "failed to capture child stdin",
                        ))
                    });
                    let stdout = win_child.stdout.take().ok_or_else(|| {
                        WardenError::ProcessSpawn(std::io::Error::other(
                            "failed to capture child stdout",
                        ))
                    });
                    match (stdin, stdout) {
                        (Ok(stdin_file), Ok(stdout_file)) => {
                            let async_stdin = tokio::fs::File::from_std(stdin_file);
                            let async_stdout = tokio::fs::File::from_std(stdout_file);
                            SpawnAttempt::ok(
                                report,
                                RunningChild {
                                    stdin: Some(Box::new(async_stdin)),
                                    stdout: Some(Box::new(async_stdout)),
                                    unotify_listener: None,
                                    #[cfg(target_os = "linux")]
                                    destinations: None,
                                    inner: RunningChildInner::Windows(std::sync::Arc::new(
                                        win_child,
                                    )),
                                    connect_proxy: None,
                                },
                            )
                        }
                        (Err(e), _) | (_, Err(e)) => {
                            let _ = win_child.kill();
                            SpawnAttempt::err(report, e)
                        }
                    }
                }
                Err(source) => SpawnAttempt::err(report, source),
            };
        }

        // A pinned workload still needs teardown the kernel can prove. This
        // child holds the launcher's credentials and could write any cgroup
        // file the launcher can, so on a host only a PID namespace of its own
        // qualifies. A guest runner is already PID 1 of one (below).
        #[cfg(target_os = "linux")]
        if self.pinned_launch && !self.guest_entrypoint {
            use namespaced::launch::{LifetimeLaunchError, launch_with_lifetime_boundary};
            let program = program.unwrap_or(Path::new(&argv[0]));
            let launched = launch_with_lifetime_boundary(program, argv, opts);
            let mut report = plan_report();
            let launched = match launched {
                Err(LifetimeLaunchError::Boundary(detail)) => {
                    return SpawnAttempt::err(
                        report,
                        WardenError::sandbox_setup(
                            crate::error::SandboxStage::Policy,
                            format!(
                                "pinned workload: {detail} — no kernel-enforced \
                                 descendant-lifetime boundary is available for this \
                                 launch, so it is refused"
                            ),
                        ),
                    );
                }
                Err(LifetimeLaunchError::Spawn(detail)) => Err(detail),
                Ok(launched) => Ok(launched),
            };
            if let Some(o) = plan::env_observation(
                self.env_contract_for(opts).as_ref(),
                env_block_applies(opts),
                launched.as_ref().err().cloned(),
            ) {
                report.observations.push(o);
            }
            return match launched {
                Ok((child, grant)) => {
                    report.plan.grants.push(grant);
                    SpawnAttempt::ok(report, child)
                }
                Err(detail) => SpawnAttempt::err(
                    report,
                    WardenError::ProcessSpawn(std::io::Error::other(detail)),
                ),
            };
        }

        // An explicitly unsandboxed launch waives supervised sandbox policy.
        // A pinned executable still needs an independent cleanup owner.
        let mut cmd = match program {
            Some(p) => {
                #[allow(unused_mut)]
                let mut c = tokio::process::Command::new(p);
                // arg0 is Unix-only; the Windows Some branch returned
                // above, so this arm is unreachable there.
                #[cfg(unix)]
                c.arg0(argv[0].as_str());
                c
            }
            None => tokio::process::Command::new(&argv[0]),
        };
        cmd.args(&argv[1..])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            // Same contract on the unsandboxed arm: attacker-controlled
            // stderr crosses to the terminal sanitized.
            .stderr(std::process::Stdio::piped());
        apply_spawn_env(&mut cmd, opts);
        if let Some(dir) = &opts.cwd {
            cmd.current_dir(dir);
        }
        #[cfg(target_os = "macos")]
        if let Some(exe) = python_executable_override(&argv[0], program) {
            cmd.env("PYTHONEXECUTABLE", exe);
        }
        // `spawn_and_register` consumes the tag only on unix — the
        // underscore keeps the unused binding quiet off unix.
        let _launch_tag = apply_unix_process_group_tokio(&mut cmd);
        // This child inherits the launcher's credentials and can write any
        // cgroup files writable by the launcher. Only an independent guest
        // PID namespace can certify teardown for a pinned unsandboxed run.
        #[cfg(target_os = "linux")]
        let lifetime_cgroup = if self.pinned_launch {
            None
        } else {
            cgroup::LifetimeCgroup::create_with_writer("run").map(|(cg, writer)| {
                cg.attach_join_tokio(&mut cmd, writer, false);
                cg
            })
        };
        #[cfg(target_os = "linux")]
        let guest_pid_namespace = match self.guest_lifetime_fallback(
            lifetime_cgroup.as_ref(),
            false,
            Some("an unconfined cgroup cannot certify descendant termination"),
        ) {
            Ok(boundary) => boundary,
            Err(e) => return SpawnAttempt::err(plan_report(), e),
        };
        // fd hygiene + fd-exec handoff on the unsandboxed arm: no
        // sandbox does not mean the launcher's ambient descriptors
        // should leak — the child seals everything above stdio except
        // the fd-exec pins, which it uncloaks in the same pre_exec.
        #[cfg(unix)]
        let spawned = match attach_fd_hygiene_tokio(&mut cmd, &opts.exec_uncloak_fds) {
            Ok(()) => {
                child::spawn_and_register(|| cmd.spawn(), |c| c.id().unwrap_or(0), _launch_tag)
            }
            Err(e) => Err(e),
        };
        #[cfg(not(unix))]
        let spawned = cmd.spawn();
        let mut report = plan_report();
        if let Some(o) = plan::env_observation(
            self.env_contract_for(opts).as_ref(),
            env_block_applies(opts),
            spawned.as_ref().err().map(|e| e.to_string()),
        ) {
            report.observations.push(o);
        }
        match spawned {
            Ok(mut child) => {
                let stdin = child.stdin.take().ok_or_else(|| {
                    WardenError::ProcessSpawn(std::io::Error::other(
                        "failed to capture child stdin",
                    ))
                });
                let stdout = child.stdout.take().ok_or_else(|| {
                    WardenError::ProcessSpawn(std::io::Error::other(
                        "failed to capture child stdout",
                    ))
                });
                if let Some(err) = child.stderr.take() {
                    crate::termutil::relay_child_stderr(err);
                }
                match (stdin, stdout) {
                    (Ok(stdin), Ok(stdout)) => {
                        #[cfg(target_os = "linux")]
                        {
                            let lifetime_cgroup =
                                lifetime_cgroup.filter(|cg| cg.member(child.id().unwrap_or(0)));
                            report.plan.grants.push(match &guest_pid_namespace {
                                Some(boundary) => boundary.grant(),
                                None => {
                                    lifetime_grant(&lifetime_cgroup, LifetimeGrantMode::Unconfined)
                                }
                            });
                            let (stdout, stdout_cutoff) = child::session_stdout(
                                stdout,
                                self.apart || guest_pid_namespace.is_none(),
                            );
                            SpawnAttempt::ok(
                                report,
                                RunningChild {
                                    stdin: Some(Box::new(stdin)),
                                    stdout: Some(stdout),
                                    stdout_cutoff,
                                    pgid: child.id().unwrap_or(0),
                                    reaped: false,
                                    #[cfg(unix)]
                                    sweep_coordinator: child::DescendantSweepCoordinator::new(),
                                    #[cfg(unix)]
                                    post_exit_sweep_first: None,
                                    #[cfg(unix)]
                                    post_exit_sweep_second: None,
                                    unotify_listener: None,
                                    #[cfg(target_os = "linux")]
                                    destinations: None,
                                    lifetime_cgroup,
                                    guest_pid_namespace,
                                    namespaced: None,
                                    namespaced_report: None,
                                    namespaced_lifetime_boundary: None,
                                    inner: RunningChildInner::Tokio(Box::new(child)),
                                },
                            )
                        }
                        #[cfg(not(target_os = "linux"))]
                        {
                            #[cfg(unix)]
                            let (stdout, stdout_cutoff) = child::session_stdout(stdout, true);
                            #[cfg(not(unix))]
                            let stdout = Box::new(stdout);
                            SpawnAttempt::ok(
                                report,
                                RunningChild {
                                    stdin: Some(Box::new(stdin)),
                                    stdout: Some(stdout),
                                    #[cfg(unix)]
                                    stdout_cutoff,
                                    #[cfg(unix)]
                                    pgid: child.id().unwrap_or(0),
                                    #[cfg(unix)]
                                    reaped: false,
                                    #[cfg(unix)]
                                    sweep_coordinator: child::DescendantSweepCoordinator::new(),
                                    #[cfg(unix)]
                                    post_exit_sweep_first: None,
                                    #[cfg(unix)]
                                    post_exit_sweep_second: None,
                                    unotify_listener: None,
                                    #[cfg(target_os = "linux")]
                                    destinations: None,
                                    inner: RunningChildInner::Tokio(Box::new(child)),
                                    #[cfg(target_os = "macos")]
                                    _tmpdir: None,
                                    #[cfg(any(target_os = "macos", windows))]
                                    connect_proxy: None,
                                },
                            )
                        }
                    }
                    (Err(e), _) | (_, Err(e)) => {
                        // A spawned child whose stdio we cannot capture
                        // is still our responsibility — kill it (and its
                        // group, where it owns one) before erroring out.
                        // This path is sync, so `start_kill` delivers
                        // SIGKILL without an async reap.
                        #[cfg(unix)]
                        {
                            let pid = child.id().unwrap_or(0) as libc::pid_t;
                            // A 0 pid must not reach the calls —
                            // `kill(0)` would signal *this* process's
                            // own group.
                            if pid > 0 {
                                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                                unsafe {
                                    libc::kill(-pid, libc::SIGKILL);
                                    libc::kill(pid, libc::SIGKILL);
                                }
                            }
                            // Sync context: reap via raw waitpid so the
                            // registration outlives the child's reap —
                            // EINTR is retried (a caught signal mid-wait
                            // is not a reap report) and ECHILD means
                            // already collected. The `pid > 0` guard
                            // doubles as the waitpid guard (pid 0 would
                            // wait on any child in this process's own
                            // group).
                            // SAFETY: pid guarded > 0; null status is
                            // allowed; only ever our own child.
                            #[cfg(target_os = "linux")]
                            if pid > 0 {
                                loop {
                                    let ret =
                                        unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) }; // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                                    if ret == pid {
                                        break;
                                    }
                                    let err = std::io::Error::last_os_error().raw_os_error();
                                    if err == Some(libc::EINTR) {
                                        continue;
                                    }
                                    break;
                                }
                            }
                            // The launch never left the spawn boundary
                            // — its registration must not outlive it.
                            #[cfg(target_os = "linux")]
                            child::unregister_launch_root(pid as u32);
                        }
                        let _ = child.start_kill();
                        SpawnAttempt::err(report, e)
                    }
                }
            }
            Err(e) => SpawnAttempt::err(report, WardenError::ProcessSpawn(e)),
        }
    }
}

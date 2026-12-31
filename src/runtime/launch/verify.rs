//! Command resolution, workload identity verification, and exec spelling.

use std::path::{Path, PathBuf};

use crate::enforcement::CodeIdentity;
#[cfg(windows)]
use crate::error::{SandboxStage, WardenError};
use crate::verifier::hash;
use crate::verifier::identity::LaunchIdentity;

use super::error::{LaunchError, LaunchErrorKind};
use super::observations::identity_observation_failed;
use super::prepared::{ExecSpelling, PreparedLaunch};

// Launch errors are constructed once on a failing path; keeping the typed
// report inline avoids obscuring ownership for an allocation-sensitive hot path.
#[allow(clippy::result_large_err)]
impl<'a> PreparedLaunch<'a> {
    /// Where the policy allows no child processes: a server that cannot start
    /// without one only exits, so say why beforehand.
    /// Say too where nothing has shown yet that several processes stay apart.
    pub(super) fn warn_of_limits(&self, exe: &Path) {
        if self.sandbox_skip_reason.is_some() {
            return;
        }
        if !self.workers.is_empty()
            && let Some(text) = self.warden.unconfirmed_split()
        {
            tracing::warn!("{text}");
        }
        if !self.warden.denies_child_processes() {
            return;
        }
        if let Some(text) = self.warden.unconfirmed_child_ban() {
            tracing::warn!("{text}");
        }
        if let Some(note) = crate::workload::needs_child_processes(&self.argv0, exe) {
            tracing::warn!("{note}");
        }
    }

    /// Resolve `argv[0]` to the exec image. When the policy pins
    /// workload identity (`has_hashes`), a `#!` script expands to the
    /// interpreter-plus-script launch the kernel would perform: the
    /// interpreter becomes the resolved executable `binary-hash` binds,
    /// and the script the payload `entrypoint-hash` binds — no
    /// kernel-selected interpreter runs unpinned. Unpinned launches
    /// keep the historical direct-exec contract.
    pub(super) fn resolve_command(&self) -> Result<(Vec<String>, PathBuf), LaunchError> {
        #[cfg(target_os = "linux")]
        if let Some(resolution) = &self.route_resolution {
            return Ok((resolution.into_argv(&self.argv), resolution.exe.clone()));
        }
        match crate::workload::resolve_launch(&self.argv0, self.has_hashes) {
            Ok(resolution) => {
                #[cfg(target_os = "linux")]
                if self.route_resolution.is_none()
                    && self.warden.linux_selected_mechanism()
                        == Some(crate::execution::LinuxNativeMechanism::Namespaced)
                {
                    let eff_argv = resolution.into_argv(&self.argv);
                    let visibility = crate::warden::select::workload_visibility(
                        &eff_argv,
                        &resolution.exe,
                        None,
                        crate::warden::select::exe_pin_fd_exec(
                            &self.policy.hash_entries,
                            &resolution.exe,
                        ),
                    );
                    if let Some(masked) = visibility.first_masked() {
                        let detail = format!(
                            "cannot resolve command '{}' under the selected namespaced route: {} '{}' resolves under a masked tree (workload_masked:{})",
                            self.argv0,
                            masked.what,
                            masked.path.display(),
                            masked.masked.root
                        );
                        let report = self.fail.fail(
                            self.launch_plan(Some(&resolution.exe)),
                            Vec::new(),
                            LaunchIdentity::for_launch(&self.argv, &self.policy.hash_entries)
                                .finish(),
                            detail.clone(),
                        );
                        return Err(self.fail.err(
                            LaunchErrorKind::ResolveCommand {
                                command: self.argv0.clone(),
                                source: std::io::Error::new(
                                    std::io::ErrorKind::PermissionDenied,
                                    format!(
                                        "{} '{}' resolves under a masked tree (workload_masked:{})",
                                        masked.what,
                                        masked.path.display(),
                                        masked.masked.root
                                    ),
                                ),
                            },
                            report,
                        ));
                    }
                }
                Ok((resolution.into_argv(&self.argv), resolution.exe))
            }
            Err(source) => {
                let detail = format!("cannot resolve command '{}': {source}", self.argv0);
                let report = self.fail.fail(
                    self.launch_plan(None),
                    Vec::new(),
                    LaunchIdentity::for_launch(&self.argv, &self.policy.hash_entries).finish(),
                    detail,
                );
                Err(self.fail.err(
                    LaunchErrorKind::ResolveCommand {
                        command: self.argv0.clone(),
                        source,
                    },
                    report,
                ))
            }
        }
    }

    /// verify → bind → reverify: the held-pin workload is minted per
    /// server name, bound to the launch argv, and re-proved immediately
    /// before spawn — minting the `SpawnPin` `exec_spelling` and
    /// `verify_spawn_path` consume and the session keeps. Returns the
    /// code-identity record (including on the no-hashes path, where it
    /// only marks the resolved executable).
    pub(super) fn verify_and_bind(
        &mut self,
        argv: &[String],
        resolved_exe: &Path,
    ) -> Result<CodeIdentity, LaunchError> {
        // The code-identity record accumulates which check points each
        // hash pin passed — built over the effective launch argv so an
        // expanded shebang launch reports as the interpreted shape it is.
        let mut identity = LaunchIdentity::for_launch(argv, &self.policy.hash_entries);
        identity.set_resolved(resolved_exe);
        if !self.has_hashes {
            return Ok(identity.finish());
        }
        let server_names: std::collections::HashSet<_> = self
            .policy
            .hash_entries
            .iter()
            .map(|e| e.server_name.as_str())
            .collect();
        // The verify stage mints a held pin per binary/entrypoint
        // target; bind and reverify consume the workload's pins
        // instead of re-reading the targets by path.
        let mut verified = hash::VerifiedWorkload::new();
        for s_name in server_names {
            match verified.verify_server_hashes(
                s_name,
                &self.policy.hash_entries,
                self.fail.audit_logger,
            ) {
                Ok(_) => identity.mark_server_verified(s_name),
                Err(source) => {
                    identity.mark_server_failed(s_name, &source);
                    let detail =
                        format!("supply chain verification failed for '{s_name}': {source}");
                    let report = self.fail.fail(
                        self.launch_plan(Some(resolved_exe)),
                        vec![identity_observation_failed(&detail)],
                        identity.finish(),
                        detail,
                    );
                    return Err(self.fail.err(
                        LaunchErrorKind::VerifyServerHashes {
                            server_name: s_name.to_string(),
                            source,
                        },
                        report,
                    ));
                }
            }
        }
        if let Err(source) = hash::bind_launched_workload(
            argv,
            resolved_exe,
            &self.policy.hash_entries,
            self.fail.audit_logger,
            Some(&mut verified),
        ) {
            let detail = format!("supply chain verification failed: {source}");
            let report = self.fail.fail(
                self.launch_plan(Some(resolved_exe)),
                vec![identity_observation_failed(&detail)],
                identity.finish(),
                detail,
            );
            return Err(self
                .fail
                .err(LaunchErrorKind::BindLaunchedWorkload { source }, report));
        }
        identity.mark_bound();
        match hash::reverify_immediately_before_spawn(
            argv,
            resolved_exe,
            &self.policy.hash_entries,
            self.fail.audit_logger,
            Some(&mut verified),
        ) {
            Ok(pin) => self.spawn_pin = Some(std::sync::Arc::new(pin)),
            Err(source) => {
                let detail = format!("supply chain verification failed at spawn: {source}");
                let report = self.fail.fail(
                    self.launch_plan(Some(resolved_exe)),
                    vec![identity_observation_failed(&detail)],
                    identity.finish(),
                    detail,
                );
                return Err(self
                    .fail
                    .err(LaunchErrorKind::ReverifyBeforeSpawn { source }, report));
            }
        }
        identity.mark_reverified();
        // Hash verification, binding, and the pre-spawn reverify all ran
        // to completion — the identity control is verified for this launch.
        Ok(identity.finish())
    }

    /// What the spawn execs and how argv reaches it: the executable
    /// execs the pinned snapshot on Unix (a `/proc/self/fd` descriptor
    /// spelling on Linux, an owner-only staged copy elsewhere), a
    /// payload-bound entrypoint launches by its real path — re-spelled
    /// into argv on Windows — and macOS derives the code-map dirs dyld
    /// needs. `spawn_opts` gains the fd/dir grants the plan requires.
    pub(super) fn exec_spelling(
        &mut self,
        argv: &[String],
        resolved_exe: &Path,
        code_identity: &CodeIdentity,
    ) -> Result<ExecSpelling, LaunchError> {
        if let Some(reason) = self.sandbox_skip_reason {
            tracing::warn!("sandboxing disabled ({reason})");
        }
        // Unix: the executable execs the pinned object's snapshot — a
        // `/proc/self/fd` descriptor spelling on Linux, the staged copy's
        // owner-only path on Unixes without an exec'able fd directory. A
        // pinned entrypoint script keeps its *real path* instead: the
        // interpreter opens it by name, realpaths it, and resolves sibling
        // and relative imports from its directory, which neither the memfd
        // pseudo-path nor a staged copy in an empty dir can carry. The
        // plan holds the snapshot backing and must stay alive until the
        // child has exec'd (Linux: spawn return; path-exec: the session —
        // it lands in `SessionKeeps`).
        #[cfg(unix)]
        let fd_exec_plan = match &self.spawn_pin {
            Some(pin) => match pin.fd_exec_plan(argv, resolved_exe) {
                Ok(plan) => Some(std::sync::Arc::new(plan)),
                Err(source) => {
                    let detail = format!("supply chain verification failed at spawn: {source}");
                    let report = self.fail.fail(
                        self.launch_plan(Some(resolved_exe)),
                        vec![identity_observation_failed(&detail)],
                        code_identity.clone(),
                        detail,
                    );
                    return Err(self
                        .fail
                        .err(LaunchErrorKind::ReverifyBeforeSpawn { source }, report));
                }
            },
            None => None,
        };
        #[cfg(unix)]
        let (exe, spawn_argv) = match &fd_exec_plan {
            Some(plan) => {
                // The dup'd pin descriptors stay CLOEXEC in the parent; the
                // spawn clears the flag inside the child's pre_exec. The
                // staged dirs name the paths a sandboxed child must be
                // granted to exec/read the snapshots (no fd spelling on
                // macOS); empty on Linux. The entrypoint pin's fd+path ride
                // `exec_entry_pin` so the namespaced dispatch can hand init
                // the descriptor it bind-mounts over the payload path —
                // inert on every other route.
                self.spawn_opts.exec_uncloak_fds = plan.uncloak_fds();
                #[cfg(target_os = "linux")]
                {
                    self.spawn_opts.exec_uncloak_fd_owners = plan.uncloak_fd_owners();
                    self.spawn_opts.exec_entry_pin_owner = plan.entrypoint_bind_pin_owner();
                }
                self.spawn_opts.exec_map_dirs = plan.staged_dirs().to_vec();
                self.spawn_opts.exec_entry_pin = plan
                    .entrypoint_bind_pin()
                    .map(|(fd, p, sha)| (fd, p.to_path_buf(), sha.to_string()));
                (plan.exe_path().to_path_buf(), plan.exec_argv(argv))
            }
            None => (resolved_exe.to_path_buf(), argv.to_vec()),
        };
        // macOS: dyld needs file-map-executable on every non-system library
        // it loads — derive the dirs the workload legitimately maps code
        // from (runtime prefix, linked-dylib package dirs, payload package
        // dir) so the sandboxed child can actually start. Independent of
        // pinning: an unpinned Homebrew interpreter needs the same grants.
        #[cfg(target_os = "macos")]
        {
            use crate::warden::macos_sandbox::{code_map_dirs, server_code};
            let code = code_map_dirs(resolved_exe, argv);
            self.spawn_opts.server_code = server_code(resolved_exe, argv, &code);
            self.spawn_opts.exec_map_dirs.extend(code);
            self.refuse_lost_code(argv, code_identity)?;
            // The staged exe relocates `@executable_path`-relative rpaths
            // to the staging dir; the derived dirs restore the real install
            // prefix as dyld's fallback so a shared build (`libnode.dylib`)
            // still links. Deps resolve from their real locations — runtime
            // code is unpinned, same as interpreter imports.
            if let Some(plan) = &fd_exec_plan {
                self.spawn_opts.exec_dyld_fallback =
                    crate::warden::macos_sandbox::staged_exec_dyld_fallback_dirs(
                        plan.exe_path(),
                        resolved_exe,
                    );
            }
        }
        // Windows: a payload-bound entrypoint launches through its real
        // path — the interpreter opens it by name *after* CreateProcess and
        // resolves sibling/relative imports from its directory, so a staged
        // copy cannot carry the launch. `entrypoint_exec_argv` re-spells
        // the payload arg to the resolved path the pin verified; the
        // share-mode pin rides `SessionKeeps` for the session so the path
        // the interpreter re-opens still names the verified object.
        #[cfg(windows)]
        let spawn_argv = match &self.spawn_pin {
            Some(pin) => match pin.entrypoint_exec_argv(argv, resolved_exe) {
                Ok(argv) => argv,
                Err(source) => {
                    let detail = format!("supply chain verification failed at spawn: {source}");
                    let report = self.fail.fail(
                        self.launch_plan(Some(resolved_exe)),
                        vec![identity_observation_failed(&detail)],
                        code_identity.clone(),
                        detail,
                    );
                    return Err(self
                        .fail
                        .err(LaunchErrorKind::ReverifyBeforeSpawn { source }, report));
                }
            },
            None => argv.to_vec(),
        };
        #[cfg(windows)]
        let exe = resolved_exe.to_path_buf();
        #[cfg(all(not(unix), not(windows)))]
        let (exe, spawn_argv) = (resolved_exe.to_path_buf(), argv.to_vec());
        Ok(ExecSpelling {
            exe,
            argv: spawn_argv,
            #[cfg(unix)]
            fd_exec: fd_exec_plan,
        })
    }

    /// Refuse before anything is started where PSEC could not start one of the
    /// processes of the server, one that starts later too. For AppContainer
    /// `refuse_split` has done so.
    #[cfg(windows)]
    pub(super) fn refuse_psec_workers(
        &self,
        argv: &[String],
        exec: &ExecSpelling,
        code_identity: &CodeIdentity,
    ) -> Result<(), LaunchError> {
        // The start of a single process checks the same.
        if self.sandbox_skip_reason.is_some() || self.workers.is_empty() {
            return Ok(());
        }
        let control = self.fail.workers.first().map_or("", |w| w.name.as_str());
        let others = self.workers.iter().map(|w| (w.name.as_str(), &w.warden));
        for (name, warden) in std::iter::once((control, &self.warden)).chain(others) {
            let command = exec.argv.first().map_or("", String::as_str);
            let refused = warden.psec_refusal(Some(&exec.exe), command, &self.spawn_opts);
            if let Some(refused) = refused {
                let source = WardenError::sandbox_setup(
                    SandboxStage::Policy,
                    format!("worker '{name}': {refused}"),
                );
                let report = self.fail.fail(
                    self.launch_plan(Some(&exec.exe)),
                    Vec::new(),
                    code_identity.clone(),
                    format!("the tools cannot run in separate processes here: {source}"),
                );
                let argv = argv.to_vec();
                return Err(self
                    .fail
                    .err(LaunchErrorKind::Spawn { argv, source }, report));
            }
        }
        Ok(())
    }

    /// Refuse before anything is started where a process of the server, one
    /// that starts later too, could not read the server's own code.
    #[cfg(target_os = "macos")]
    fn refuse_lost_code(
        &self,
        argv: &[String],
        code_identity: &CodeIdentity,
    ) -> Result<(), LaunchError> {
        if self.sandbox_skip_reason.is_some() {
            return Ok(());
        }
        let wardens = std::iter::once(&self.warden).chain(self.workers.iter().map(|w| &w.warden));
        for warden in wardens {
            let code = &self.spawn_opts.server_code;
            let lost = crate::warden::macos_sandbox::places_of_others(warden.policy(), &[], code);
            if let Err(source) = lost {
                let report = self.fail.fail(
                    self.launch_plan(None),
                    Vec::new(),
                    code_identity.clone(),
                    format!("the tools cannot run in separate processes here: {source}"),
                );
                let argv = argv.to_vec();
                return Err(self
                    .fail
                    .err(LaunchErrorKind::Spawn { argv, source }, report));
            }
        }
        Ok(())
    }
}

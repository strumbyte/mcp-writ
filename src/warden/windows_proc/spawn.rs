//! AppContainer/PSEC process-spawn pipeline.

use super::*;

/// PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = ProcThreadAttributeValue(9, FALSE, TRUE, FALSE)
/// = 9 | 0x20000 = 0x20009
const PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES: usize = 0x0002_0009;

/// PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY
/// = ProcThreadAttributeValue(15, FALSE, TRUE, FALSE) = 15 | 0x20000 = 0x2000F
const PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY: usize = 0x0002_000F;

/// Opt out of ALL_APPLICATION_PACKAGES group (enables LPAC).
const PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT: u32 = 0x0000_0001;

/// PROC_THREAD_ATTRIBUTE_HANDLE_LIST = ProcThreadAttributeValue(2, FALSE, TRUE, FALSE)
/// = 2 | 0x20000 = 0x20002
const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;

/// PROC_THREAD_ATTRIBUTE_SECURITY_ENVIRONMENT
/// = ProcThreadAttributeValue(35, FALSE, TRUE, FALSE) = 35 | 0x20000 = 0x20023
///
/// Carries the PSEC environment handle `CreateProcessSecurityEnvironment`
/// produced — mutually exclusive with SECURITY_CAPABILITIES (the
/// environment supplies the child's token; the AppContainer attribute is
/// absent on this path).
const PROC_THREAD_ATTRIBUTE_SECURITY_ENVIRONMENT: usize = 0x0002_0023;

/// PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY
/// = ProcThreadAttributeValue(14, FALSE, TRUE, FALSE) = 14 | 0x20000 = 0x2000E
const PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY: usize = 0x0002_000E;

/// The process may not create others.
const PROCESS_CREATION_CHILD_PROCESS_RESTRICTED: u32 = 0x0000_0001;

/// Closes pipe handles and an initialized attribute list unless ownership
/// has been transferred to a successful `WindowsChild`.
struct SpawnCleanup {
    stdin_read: Option<HANDLE>,
    stdin_write: Option<HANDLE>,
    stdout_read: Option<HANDLE>,
    stdout_write: Option<HANDLE>,
    stderr_read: Option<HANDLE>,
    stderr_write: Option<HANDLE>,
}

impl Drop for SpawnCleanup {
    fn drop(&mut self) {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            for handle in [
                self.stdin_read.take(),
                self.stdin_write.take(),
                self.stdout_read.take(),
                self.stdout_write.take(),
                self.stderr_read.take(),
                self.stderr_write.take(),
            ]
            .into_iter()
            .flatten()
            {
                let _ = CloseHandle(handle);
            }
        }
    }
}

/// Backing buffer of the initialized `LPPROC_THREAD_ATTRIBUTE_LIST`.
/// This guard is deliberately separate from the pipe guard: it must be
/// declared only after every attribute payload (`sec_caps`, LPAC policy,
/// security environment handle value, and inherited-handle vector) so Rust's
/// reverse drop order deletes the list before any pointed-at payload dies.
struct AttrListCleanup {
    attr_list_buf: Option<Vec<u8>>,
}

impl AttrListCleanup {
    fn delete_attr_list(&mut self) {
        if let Some(mut buf) = self.attr_list_buf.take() {
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                DeleteProcThreadAttributeList(LPPROC_THREAD_ATTRIBUTE_LIST(
                    buf.as_mut_ptr().cast(),
                ));
            }
        }
    }
}

impl Drop for AttrListCleanup {
    fn drop(&mut self) {
        self.delete_attr_list();
    }
}

impl AppContainerSandbox {
    /// Spawn a process inside this AppContainer sandbox.
    ///
    /// `Err` can be returned before teardown completes when Job assignment
    /// fails and the termination wait times out. In that case deferred
    /// cleanup retains the process and sandbox ownership until termination
    /// is confirmed.
    ///
    /// The child process inherits the sandbox constraints. stdin/stdout are
    /// piped for JSON-RPC interception; stderr is inherited for diagnostics.
    /// `program` selects the executable image (lpApplicationName) when the
    /// verified path differs from the caller's `argv[0]` spelling; the
    /// command line's first token always keeps `command`.
    pub(in crate::warden) fn spawn(
        &mut self,
        program: Option<&Path>,
        command: &str,
        args: &[String],
        opts: &SpawnOptions,
    ) -> Result<WindowsChild, WinSpawnError> {
        // Single-use enforcement: a verification failure consumes the launch
        // token checks (the cloned handles and their result slots), so a
        // retried spawn on the same sandbox would resume without rerunning
        // them. Callers retrying a launch build a fresh sandbox instead.
        if self.spawn_attempted {
            return Err(WinSpawnError {
                stage: WinStage::Grants,
                source: WardenError::sandbox_setup(
                    crate::error::SandboxStage::Apply,
                    "AppContainer sandbox is single-use; build a fresh sandbox to retry",
                ),
            });
        }
        self.spawn_attempted = true;
        let no_children = self.no_children;
        spawn_inner(
            Some(self),
            None,
            program,
            command,
            args,
            Some(opts),
            no_children,
        )
    }
}

/// Transfer the last WindowsChild owner to a cleanup worker. The worker uses
/// the same finish_job/finish_sandbox path as synchronous finalization, so a
/// failed TerminateJobObject request is retried through try_kill and an empty
/// accounting sample is never sufficient while retained descendants or Job
/// lifetime evidence remain unresolved. Handles are closed only after that
/// exact confirmation; the shell is then disarmed so its Drop does not defer
/// the same ownership a second time. `spawn_inner` prepares that executor
/// before constructing any child, so this submission never depends on an
/// unprepared process-global executor.
pub(super) fn defer_child_teardown(owner: super::WindowsChild) {
    super::super::cleanup_executor::defer_windows_cleanup_task(async move {
        let owner = std::sync::Arc::new(owner);
        loop {
            let attempt = owner.clone();
            let finished = tokio::task::spawn_blocking(super::super::cleanup_executor::owned_work(
                move || attempt.finish_sandbox(),
            ))
            .await;
            // `Recorded` is terminal for this retry owner exactly as it is
            // for the explicit finalizer: the durable recovery store owns
            // the remaining cleanup, so the child resources are released —
            // without converting that unresolved cleanup into success. The
            // owner loop exits here; the error stays visible through
            // finish_sandbox's own recorded-state reporting.
            if matches!(finished, Ok(Ok(())))
                || super::child::profile_cleanup_state_terminal(owner.job_handle)
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        // The last owner of this Job releases the state entry with it, so a
        // later Job object reused at the same handle value cannot inherit a
        // stale pending/recorded outcome.
        super::child::clear_profile_cleanup_state(owner.job_handle);
        let mut owner = std::sync::Arc::try_unwrap(owner)
            .map_err(|_| ())
            .expect("deferred Windows child attempts must release their owner clone");
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            if !owner.job_handle.is_invalid() {
                let _ = CloseHandle(owner.job_handle);
                owner.job_handle = HANDLE::default();
            }
            if !owner.process_handle.is_invalid() {
                let _ = CloseHandle(owner.process_handle);
                owner.process_handle = HANDLE::default();
            }
        }
        drop(owner);
    });
}

/// Retain the original process object until Windows confirms termination.
pub(super) fn terminate_suspended_child<F: FnOnce() + Send + 'static>(
    process: OwnedHandle,
    take_cleanup: impl FnOnce() -> F,
) -> std::io::Result<()> {
    fn terminate_and_wait(process: &OwnedHandle) -> std::io::Result<()> {
        let handle = HANDLE(process.as_raw_handle());
        // SAFETY: the original CreateProcess handle is owned for both calls.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            if WaitForSingleObject(handle, 0) == WAIT_OBJECT_0 {
                return Ok(());
            }
            TerminateProcess(handle, 1).map_err(win32_to_io)?;
            match WaitForSingleObject(handle, 5_000) {
                WAIT_OBJECT_0 => Ok(()),
                WAIT_TIMEOUT => Err(std::io::ErrorKind::TimedOut.into()),
                _ => Err(std::io::Error::last_os_error()),
            }
        }
    }
    if let Err(error) = terminate_and_wait(&process) {
        let cleanup = take_cleanup();
        super::super::cleanup_executor::defer_windows_cleanup(move || {
            while terminate_and_wait(&process).is_err() {
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            cleanup();
        });
        return Err(error);
    }
    Ok(())
}

/// Terminate a just-created suspended process through the same wait/defer
/// contract used by grant-check failures. `job` is closed after confirmation
/// (or by the deferred owner when confirmation itself had to be deferred).
/// The returned cleanup only runs after process termination is confirmed.
fn terminate_failed_spawn_process(
    process_handle: HANDLE,
    thread_handle: HANDLE,
    job: HANDLE,
    sandbox: Option<&mut AppContainerSandbox>,
    psec_env: Option<super::super::windows_psec::PsecEnvironment>,
) -> std::io::Result<()> {
    // SAFETY: CreateProcessW succeeded; both raw handles are uniquely owned here.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let process = unsafe {
        if !thread_handle.is_invalid() && thread_handle != HANDLE::default() {
            let _ = CloseHandle(thread_handle);
        }
        OwnedHandle::from_raw_handle(process_handle.0)
    };
    let mut sandbox = sandbox;
    let mut psec_env = psec_env;
    let job_raw = job.0 as usize;
    let result = terminate_suspended_child(process, move || {
        // take_deferred_cleanup is extraction, not merely a callback lookup:
        // dropping that closure would discard the profile owner. Extract only
        // after the synchronous wait has actually failed; on success the
        // original sandbox object still owns its grants and is cleaned by its
        // caller after termination has already been confirmed.
        let profile_cleanup: Option<Box<dyn FnOnce() + Send>> = sandbox.take().map(|profile| {
            let cleanup = profile.take_deferred_cleanup();
            Box::new(move || {
                cleanup();
            }) as _
        });
        let psec_env = psec_env.take();
        move || {
            // SAFETY: this Job handle is owned by the failed spawn path and is
            // closed only after the process object is confirmed terminated.
            // The raw handle crosses the deferred owner as an integer because
            // HANDLE is not Send; ownership and thread affinity are unchanged.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                let job = HANDLE(job_raw as *mut c_void);
                if !job.is_invalid() && job != HANDLE::default() {
                    let _ = CloseHandle(job);
                }
            }
            if let Some(cleanup) = profile_cleanup {
                cleanup();
            }
            // The security environment is creation-time input whose contract
            // this implementation treats as child-lifetime state. Whether the
            // wait finished synchronously or in this deferred owner, dropping
            // it here cannot precede confirmation.
            drop(psec_env);
        }
    });
    if result.is_ok() {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            if !job.is_invalid() && job != HANDLE::default() {
                let _ = CloseHandle(job);
            }
        }
    }
    result
}

/// Spawn a process inside a PSEC security environment — the
/// `--windows-mechanism psec` path. The environment supplies the child
/// token through its own proc-thread attribute (no
/// SECURITY_CAPABILITIES), and the child receives the
/// mechanism-managed environment: `lpEnvironment` must be `NULL` —
/// the measured contract rejects a custom block at `CreateProcessW`
/// (ERROR_ENVVAR_NOT_FOUND), so `SpawnOptions` does not reach this
/// path; env restrictions are refused upstream in `policy-check`.
pub(in crate::warden) fn spawn_inner_psec(
    env: super::super::windows_psec::PsecEnvironment,
    program: Option<&Path>,
    command: &str,
    args: &[String],
    no_children: bool,
) -> Result<WindowsChild, WinSpawnError> {
    spawn_inner(None, Some(env), program, command, args, None, no_children)
}

/// Spawn a process without an AppContainer profile, keeping the sandboxed
/// path's separation of executable image (`lpApplicationName`) from the
/// caller's `argv[0]` — `std`/`tokio` `Command` cannot express the split
/// on Windows.
pub(in crate::warden) fn spawn_unsandboxed(
    program: Option<&Path>,
    command: &str,
    args: &[String],
    opts: &SpawnOptions,
) -> Result<WindowsChild, WardenError> {
    spawn_inner(None, None, program, command, args, Some(opts), false)
        .map_err(|e| e.into_warden_error())
}

/// Shared `CreateProcessW` pipeline. `sandbox` adds the
/// SECURITY_CAPABILITIES and LPAC attributes; `None` spawns a plain child
/// (same pipes, Job, and handle-list scoping). `security_env` instead
/// adds PROC_THREAD_ATTRIBUTE_SECURITY_ENVIRONMENT — the PSEC path —
/// and is mutually exclusive with `sandbox`. `opts: None` passes
/// `lpEnvironment = NULL` (the PSEC contract); `Some(opts)` encodes
/// the caller's environment block.
///
/// `no_children` limits the Job to the one process, and restricts an
/// AppContainer process itself as well.
///
/// Errors carry the [`WinStage`] they occurred at so the launch report
/// can name exactly which of pipes/attributes, `CreateProcessW`, Job
/// setup, Job assignment, or execution start failed. When the termination
/// wait for a partially constructed child succeeds, its suspended process,
/// Job and pipes are torn down before `Err` returns; when that wait fails,
/// the deferred cleanup owner retains the process and Job until termination
/// is confirmed rather than closing them early.
pub(super) fn spawn_inner(
    mut sandbox: Option<&mut AppContainerSandbox>,
    mut security_env: Option<super::super::windows_psec::PsecEnvironment>,
    program: Option<&Path>,
    command: &str,
    args: &[String],
    opts: Option<&SpawnOptions>,
    no_children: bool,
) -> Result<WindowsChild, WinSpawnError> {
    /// Tag a setup-stage error with the pipeline stage it came from.
    fn at(stage: WinStage) -> impl FnOnce(WardenError) -> WinSpawnError {
        move |source| WinSpawnError { stage, source }
    }
    // Every WindowsChild destructor submits its final handle owner to the
    // process-lifetime cleanup executor. Prepare it before any child —
    // sandboxed, PSEC, or unsandboxed — can exist; otherwise a fresh process
    // could reach Drop with no executor and lose that owner while unwinding.
    super::super::cleanup_executor::prepare().map_err(|e| {
        at(WinStage::ProcessSetup)(WardenError::sandbox_setup(
            crate::error::SandboxStage::Prepare,
            format!("prepare Windows cleanup executor: {e}"),
        ))
    })?;
    // Build the command line (Windows requires a single string)
    let mut cmdline = build_command_line(command, args);

    // lpApplicationName: the verified executable. None would let
    // CreateProcessW resolve argv[0] itself, and an argv[0] symlink
    // would exec the unverified link.
    let app_name_utf16: Option<Vec<u16>> = program.map(|p| {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    });
    let app_name = app_name_utf16
        .as_deref()
        .map_or(windows::core::PCWSTR::null(), |s| {
            windows::core::PCWSTR(s.as_ptr())
        });

    // Build SECURITY_CAPABILITIES
    let mut cap_attrs = Vec::new();
    let sec_caps = sandbox
        .as_deref()
        .map(|s| s.build_security_capabilities(&mut cap_attrs));
    let is_lpac = sandbox.as_deref().is_some_and(|s| s.is_lpac);

    // Create pipes first so PROC_THREAD_ATTRIBUTE_HANDLE_LIST can name them.
    let (stdin_read, stdin_write) = create_pipe().map_err(at(WinStage::ProcessSetup))?;
    let mut cleanup = SpawnCleanup {
        stdin_read: Some(stdin_read),
        stdin_write: Some(stdin_write),
        stdout_read: None,
        stdout_write: None,
        stderr_read: None,
        stderr_write: None,
    };
    let (stdout_read, stdout_write) = create_pipe().map_err(at(WinStage::ProcessSetup))?;
    cleanup.stdout_read = Some(stdout_read);
    cleanup.stdout_write = Some(stdout_write);
    // stderr gets a real pipe, never a dup of ours — the workload's
    // diagnostics are attacker-controlled and cross to the terminal
    // through the sanitized relay only.
    let (stderr_read, stderr_write) = create_pipe().map_err(at(WinStage::ProcessSetup))?;
    cleanup.stderr_read = Some(stderr_read);
    cleanup.stderr_write = Some(stderr_write);
    set_handle_inheritable(stdin_read).map_err(at(WinStage::ProcessSetup))?;
    set_handle_inheritable(stdout_write).map_err(at(WinStage::ProcessSetup))?;
    set_handle_inheritable(stderr_write).map_err(at(WinStage::ProcessSetup))?;

    // Start the stderr relay before process creation. A thread-start failure
    // is then honestly a pre-create process-setup failure, and every later
    // teardown path only has to close the pipe writers the relay is reading.
    let stderr_read = cleanup
        .stderr_read
        .take()
        .expect("parent stderr pipe still owned");
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let relay_stderr = unsafe {
        use std::os::windows::io::FromRawHandle;
        std::fs::File::from_raw_handle(stderr_read.0 as std::os::windows::io::RawHandle)
    };
    crate::termutil::relay_child_stderr_blocking(relay_stderr).map_err(|error| WinSpawnError {
        stage: WinStage::ProcessSetup,
        source: WardenError::ProcessSpawn(error),
    })?;

    // The env handle the SECURITY_ENVIRONMENT attribute points at must
    // outlive `CreateProcessW` — a function-scope binding, never a
    // temporary inside an `if let` block.
    let env_handle = security_env
        .as_ref()
        .map_or(HANDLE::default(), |env| env.handle());
    let has_security_env = security_env.is_some();

    // Proc thread attributes: security caps + optional LPAC when a
    // sandbox profile exists; the PSEC environment when requested; the
    // handle list is always present.
    let restrict_children = no_children && sandbox.is_some();
    let attr_count =
        1u32 + if sandbox.is_none() {
            0
        } else if is_lpac {
            2
        } else {
            1
        } + u32::from(has_security_env)
            + u32::from(restrict_children);

    // Every payload installed into the attribute list is declared before
    // the list guard below. The guard therefore drops first on every error
    // path, deleting the list while these backing values are still alive.
    let lpac_policy = PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;
    let child_policy = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
    let inherit_handles: Vec<HANDLE> = vec![stdin_read, stdout_write, stderr_write];

    // Initialize proc thread attribute list
    let mut attr_list_size: usize = 0;

    // First call: get required size
    // Safety: InitializeProcThreadAttributeList with null buffer returns the
    // required size in attr_list_size. Expected to fail with ERROR_INSUFFICIENT_BUFFER.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let _ = InitializeProcThreadAttributeList(None, attr_count, Some(0), &mut attr_list_size);
    }

    let mut attr_list_buf = vec![0u8; attr_list_size];
    let attr_list = LPPROC_THREAD_ATTRIBUTE_LIST(attr_list_buf.as_mut_ptr().cast());

    // Second call: initialize with our buffer
    // Safety: buffer is large enough (we got the size from the first call).
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        InitializeProcThreadAttributeList(
            Some(attr_list),
            attr_count,
            Some(0),
            &mut attr_list_size,
        )
        .map_err(|e| {
            WardenError::sandbox_setup(
                crate::error::SandboxStage::Prepare,
                format!("InitializeProcThreadAttributeList: {e}"),
            )
        })
        .map_err(at(WinStage::ProcessSetup))?;
    }
    // The Vec move into the guard does not relocate the heap buffer, so
    // `attr_list` remains valid. This declaration order is the lifetime
    // contract: the guard is newer than every payload above and therefore
    // drops before any of them.
    let mut attr_cleanup = AttrListCleanup {
        attr_list_buf: Some(attr_list_buf),
    };

    // Add SECURITY_CAPABILITIES attribute (sandboxed children only)
    // Safety: sec_caps is valid for the duration of this function.
    // The attribute list takes a pointer; the pointed-to data must remain valid
    // until CreateProcessW returns.
    if let Some(sec_caps) = &sec_caps {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                Some(sec_caps as *const _ as *const c_void),
                size_of::<SECURITY_CAPABILITIES>(),
                None,
                None,
            )
            .map_err(|e| {
                WardenError::sandbox_setup(
                    crate::error::SandboxStage::Prepare,
                    format!("UpdateProcThreadAttribute (security caps): {e}"),
                )
            })
            .map_err(at(WinStage::ProcessSetup))?;
        }
    }

    // If LPAC, add ALL_APPLICATION_PACKAGES opt-out policy
    if is_lpac {
        // Safety: lpac_policy is valid for the duration of this function.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
                Some(&lpac_policy as *const u32 as *const c_void),
                size_of::<u32>(),
                None,
                None,
            )
            .map_err(|e| {
                WardenError::sandbox_setup(
                    crate::error::SandboxStage::Prepare,
                    format!("UpdateProcThreadAttribute(ALL_APPLICATION_PACKAGES_POLICY): {e}"),
                )
            })
            .map_err(at(WinStage::ProcessSetup))?;
        }
    }

    if restrict_children {
        // SAFETY: child_policy is valid for the duration of this function.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let restricted = unsafe {
            UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
                Some((&raw const child_policy).cast()),
                size_of::<u32>(),
                None,
                None,
            )
        };
        // The limit of the Job is enough without it.
        if let Err(e) = restricted {
            tracing::debug!("child process restriction is not available: {e}");
        }
    }

    // SECURITY_ENVIRONMENT attribute (PSEC children only) — the env
    // handle supplies the child's security context; `env_handle` is the
    // function-scope binding the attribute list points into.
    if has_security_env {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_ENVIRONMENT,
                Some(&env_handle as *const _ as *const c_void),
                size_of::<HANDLE>(),
                None,
                None,
            )
            .map_err(|e| {
                WardenError::sandbox_setup(
                    crate::error::SandboxStage::Prepare,
                    format!("UpdateProcThreadAttribute(SECURITY_ENVIRONMENT): {e}"),
                )
            })
            .map_err(at(WinStage::ProcessSetup))?;
        }
    }

    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            Some(inherit_handles.as_ptr() as *const c_void),
            inherit_handles.len() * size_of::<HANDLE>(),
            None,
            None,
        )
        .map_err(|e| {
            WardenError::sandbox_setup(
                crate::error::SandboxStage::Prepare,
                format!("UpdateProcThreadAttribute(HANDLE_LIST): {e}"),
            )
        })
        .map_err(at(WinStage::ProcessSetup))?;
    }

    // Set up STARTUPINFOEXW with piped handles
    let mut si_ex = STARTUPINFOEXW {
        StartupInfo: STARTUPINFOW {
            cb: size_of::<STARTUPINFOEXW>() as u32,
            ..Default::default()
        },
        lpAttributeList: attr_list,
    };

    si_ex.StartupInfo.hStdInput = stdin_read;
    si_ex.StartupInfo.hStdOutput = stdout_write;
    si_ex.StartupInfo.hStdError = stderr_write;
    si_ex.StartupInfo.dwFlags = windows::Win32::System::Threading::STARTF_USESTDHANDLES;

    let mut pi = PROCESS_INFORMATION::default();
    // `opts: None` is the PSEC contract — `lpEnvironment = NULL` (and no
    // CREATE_UNICODE_ENVIRONMENT): a custom block is rejected at
    // CreateProcessW under a security environment, so the child runs on
    // the mechanism-managed environment.
    let changes = sandbox.as_deref().map(|profile| &profile.proxy_env);
    let env_block = opts.map(|opts| encode_windows_env_block(opts, changes.unwrap_or(&Vec::new())));
    let env_ptr = env_block
        .as_ref()
        .map(|block| block.as_ptr() as *const c_void);
    let mut create_flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED;
    if env_block.is_some() {
        create_flags |= CREATE_UNICODE_ENVIRONMENT;
    }
    // SAFETY: a query without arguments; 0 means that there is no console.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if no_children && unsafe { GetConsoleCP() } == 0 {
        // A console program without one to inherit has Windows start a
        // console host, which would be the second process of the Job.
        create_flags |= DETACHED_PROCESS;
    }

    // Create the child process
    // Safety: all pointers and handles are valid for the duration of this call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let create_result = unsafe {
        CreateProcessW(
            app_name,
            Some(windows::core::PWSTR(cmdline.as_mut_ptr())),
            None,
            None,
            true, // Inherit handles
            create_flags,
            env_ptr,
            None,
            &si_ex.StartupInfo,
            &mut pi,
        )
    };

    attr_cleanup.delete_attr_list();
    if let Some(h) = cleanup.stdin_read.take() {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let _ = CloseHandle(h);
        }
    }
    if let Some(h) = cleanup.stdout_write.take() {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let _ = CloseHandle(h);
        }
    }
    if let Some(h) = cleanup.stderr_write.take() {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let _ = CloseHandle(h);
        }
    }

    create_result.map_err(|e| {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            // CreateProcessW leaves pi.hProcess/pi.hThread NULL on
            // failure; CloseHandle on such a value is an invalid-handle
            // call, so only close real handles.
            for h in [pi.hProcess, pi.hThread] {
                if !h.is_invalid() && h != HANDLE::default() {
                    let _ = CloseHandle(h);
                }
            }
        }
        // A CreateProcessW failure cannot be attributed to a specific
        // input: the sandbox attributes (SECURITY_CAPABILITIES, LPAC
        // opt-out) and the image/command line are applied in the same
        // call, so a rejected attribute and a missing executable surface
        // identically. Report it as an undetermined spawn failure, never
        // as a sandbox-apply failure.
        WinSpawnError {
            stage: WinStage::CreateProcess,
            source: WardenError::ProcessSpawn(win32_to_io(e)),
        }
    })?;

    // Check existing permissions using the launch token before user code
    // (including DLL initialization) can execute on the suspended thread.
    if let Some(profile) = sandbox.as_deref_mut()
        && let Err(source) = profile
            .check_existing_access(pi.hProcess)
            .and_then(|()| profile.check_behind_proxy(pi.hProcess))
    {
        // SAFETY: CreateProcess succeeded and the primary thread is suspended.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let process = unsafe {
            let _ = CloseHandle(pi.hThread);
            OwnedHandle::from_raw_handle(pi.hProcess.0)
        };
        let source = match terminate_suspended_child(process, || {
            let cleanup = profile.take_deferred_cleanup();
            move || {
                cleanup();
            }
        }) {
            Ok(()) => source,
            Err(cleanup) => WardenError::sandbox_setup(
                crate::error::SandboxStage::Apply,
                format!("{source}; suspended child cleanup deferred: {cleanup}"),
            ),
        };
        return Err(WinSpawnError {
            stage: WinStage::Grants,
            source,
        });
    }

    // The checks above were the last users of the descendant handles. Release
    // them before user code runs, or it could not replace a file it was
    // granted.
    if let Some(profile) = sandbox.as_deref_mut() {
        profile.park_propagated_pins();
    }

    let (job, events) = match create_kill_on_close_job(no_children) {
        Ok(parts) => parts,
        Err(source) => {
            let cleanup = terminate_failed_spawn_process(
                pi.hProcess,
                pi.hThread,
                HANDLE::default(),
                sandbox,
                security_env.take(),
            );
            let source = match cleanup {
                Ok(()) => source,
                Err(deferred) => WardenError::sandbox_setup(
                    crate::error::SandboxStage::Apply,
                    format!("{source}; suspended child cleanup deferred: {deferred}"),
                ),
            };
            return Err(WinSpawnError {
                stage: WinStage::JobSetup,
                source,
            });
        }
    };
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        if let Err(e) = AssignProcessToJobObject(job, pi.hProcess) {
            let source = WardenError::sandbox_setup(
                crate::error::SandboxStage::Apply,
                format!("AssignProcessToJobObject: {e}"),
            );
            let cleanup = terminate_failed_spawn_process(
                pi.hProcess,
                pi.hThread,
                job,
                sandbox,
                security_env.take(),
            );
            let source = match cleanup {
                Ok(()) => source,
                Err(deferred) => WardenError::sandbox_setup(
                    crate::error::SandboxStage::Apply,
                    format!("{source}; suspended child cleanup deferred: {deferred}"),
                ),
            };
            return Err(WinSpawnError {
                stage: WinStage::Job,
                source,
            });
        }
        if ResumeThread(pi.hThread) == u32::MAX {
            let e = std::io::Error::last_os_error();
            let source = WardenError::sandbox_setup(
                crate::error::SandboxStage::Apply,
                format!("ResumeThread: {e}"),
            );
            let cleanup = terminate_failed_spawn_process(
                pi.hProcess,
                pi.hThread,
                job,
                sandbox,
                security_env.take(),
            );
            let source = match cleanup {
                Ok(()) => source,
                Err(deferred) => WardenError::sandbox_setup(
                    crate::error::SandboxStage::Apply,
                    format!("{source}; suspended child cleanup deferred: {deferred}"),
                ),
            };
            return Err(WinSpawnError {
                stage: WinStage::Resume,
                source,
            });
        }
        let _ = CloseHandle(pi.hThread);
    }

    let stdin_write = cleanup
        .stdin_write
        .take()
        .expect("parent stdin pipe still owned");
    let stdout_read = cleanup
        .stdout_read
        .take()
        .expect("parent stdout pipe still owned");
    // Construct WindowsChild with the real process handle and parent-side pipe handles.
    // Safety: pi.hProcess is a valid process handle from CreateProcessW.
    // stdin_write and stdout_read are valid pipe handles owned by the parent.
    // Establishing this ownership before relay startup keeps a thread-spawn
    // panic or failure on the same kill-and-close path as every other
    // post-resume failure.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let child = unsafe {
        use std::os::windows::io::FromRawHandle;

        let stdin =
            std::fs::File::from_raw_handle(stdin_write.0 as std::os::windows::io::RawHandle);
        let stdout =
            std::fs::File::from_raw_handle(stdout_read.0 as std::os::windows::io::RawHandle);

        WindowsChild {
            process_handle: pi.hProcess,
            job_handle: job,
            events: Some(events),
            stdin: Some(stdin),
            stdout: Some(stdout),
            sandbox: std::sync::Mutex::new(None),
            _psec_env: security_env,
            kill_lock: Default::default(),
        }
    };

    Ok(child)
}

/// Create an anonymous pipe and return (read_end, write_end) handles.
///
/// Both handles are created as **non-inheritable** by default.
/// The caller must explicitly mark only child-side handles as inheritable
/// via [`set_handle_inheritable`] before passing them to `CreateProcessW`.
fn create_pipe() -> Result<(HANDLE, HANDLE), WardenError> {
    let mut read_handle = HANDLE::default();
    let mut write_handle = HANDLE::default();

    // Safety: CreatePipe creates an anonymous pipe with non-inheritable handles.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        windows::Win32::System::Pipes::CreatePipe(&mut read_handle, &mut write_handle, None, 0)
            .map_err(|e| {
                WardenError::sandbox_setup(
                    crate::error::SandboxStage::Prepare,
                    format!("CreatePipe: {e}"),
                )
            })?;
    }

    Ok((read_handle, write_handle))
}

fn create_kill_on_close_job(no_children: bool) -> Result<(HANDLE, OwnedHandle), WardenError> {
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let job = unsafe {
        CreateJobObjectW(None, None).map_err(|e| {
            WardenError::sandbox_setup(
                crate::error::SandboxStage::Prepare,
                format!("CreateJobObjectW: {e}"),
            )
        })?
    };
    let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if no_children {
        info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        info.BasicLimitInformation.ActiveProcessLimit = 1;
    }
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const c_void,
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
        .map_err(|e| {
            let _ = CloseHandle(job);
            WardenError::sandbox_setup(
                crate::error::SandboxStage::Prepare,
                format!("SetInformationJobObject: {e}"),
            )
        })?;
    }
    let port = history::associate(job).map_err(|e| {
        // SAFETY: no process has been assigned to this newly created Job.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let _ = CloseHandle(job);
        }
        WardenError::sandbox_setup(
            crate::error::SandboxStage::Prepare,
            format!("associate Job completion port: {e}"),
        )
    })?;
    Ok((job, port))
}

/// Mark a handle as inheritable by child processes.
///
/// Only child-side pipe handles should be made inheritable. Parent-side handles
/// must remain non-inheritable to prevent leakage to other child processes.
fn set_handle_inheritable(handle: HANDLE) -> Result<(), WardenError> {
    // Safety: handle is a valid handle from CreatePipe.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        SetHandleInformation(handle, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT).map_err(|e| {
            WardenError::sandbox_setup(
                crate::error::SandboxStage::Prepare,
                format!("SetHandleInformation: {e}"),
            )
        })?;
    }
    Ok(())
}

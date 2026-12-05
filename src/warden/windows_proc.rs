//! Process creation inside an AppContainer profile.
//!
//! Owns the Win32 spawn pipeline for [`AppContainerSandbox`]: anonymous
//! pipes, handle inheritance, `CreateProcessW` with proc-thread attributes,
//! the kill-on-close Job object, and [`WindowsChild`] (wait / kill / id /
//! Drop). The call order is fixed: pipes → attribute list → `CREATE_SUSPENDED`
//! → Job assign → `ResumeThread`.

mod history;

use std::ffi::c_void;
use std::mem::size_of_val;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;

use windows::Win32::Foundation::{
    CloseHandle, HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation, WAIT_FAILED, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows::Win32::Security::SECURITY_CAPABILITIES;
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation,
    QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
};
use windows::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, GetProcessId,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
    ResumeThread, STARTUPINFOEXW, STARTUPINFOW, TerminateProcess, UpdateProcThreadAttribute,
    WaitForSingleObject,
};

use crate::error::WardenError;

use super::SpawnOptions;
use super::windows_env::encode_windows_env_block;
use super::windows_profile::AppContainerSandbox;
use super::windows_sandbox::{WinSpawnError, WinStage};

/// Convert a `windows::core::Error` into `std::io::Error` for
/// [`WardenError::ProcessSpawn`]. FACILITY_WIN32 HRESULTs carry the Win32
/// error code in the low word (`0x8007xxxx`); other facilities keep the raw
/// HRESULT value as the OS error code.
fn win32_to_io(e: windows::core::Error) -> std::io::Error {
    let code = e.code().0;
    let win32 = if (code as u32) & 0xFFFF_0000 == 0x8007_0000 {
        code & 0xFFFF
    } else {
        code
    };
    std::io::Error::from_raw_os_error(win32)
}

// ─────────────────────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────────────────────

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

/// Closes pipe handles and an initialized attribute list unless ownership
/// has been transferred to a successful `WindowsChild`.
struct SpawnCleanup {
    stdin_read: Option<HANDLE>,
    stdin_write: Option<HANDLE>,
    stdout_read: Option<HANDLE>,
    stdout_write: Option<HANDLE>,
    stderr_read: Option<HANDLE>,
    stderr_write: Option<HANDLE>,
    /// Backing buffer of the initialized `LPPROC_THREAD_ATTRIBUTE_LIST`.
    /// Owned by the guard so `DeleteProcThreadAttributeList` always runs
    /// while the buffer is still alive, regardless of drop order.
    attr_list_buf: Option<Vec<u8>>,
}

impl SpawnCleanup {
    /// Delete the initialized attribute list while its backing buffer is
    /// still alive.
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

impl Drop for SpawnCleanup {
    fn drop(&mut self) {
        self.delete_attr_list();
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

impl AppContainerSandbox {
    /// Spawn a process inside this AppContainer sandbox.
    ///
    /// The child process inherits the sandbox constraints. stdin/stdout are
    /// piped for JSON-RPC interception; stderr is inherited for diagnostics.
    /// `program` selects the executable image (lpApplicationName) when the
    /// verified path differs from the caller's `argv[0]` spelling; the
    /// command line's first token always keeps `command`.
    pub(super) fn spawn(
        &mut self,
        program: Option<&Path>,
        command: &str,
        args: &[String],
        opts: &SpawnOptions,
    ) -> Result<WindowsChild, WinSpawnError> {
        spawn_inner(Some(self), None, program, command, args, Some(opts))
    }
}

/// Retain the original process object until Windows confirms termination.
fn terminate_suspended_child<F: FnOnce() + Send + 'static>(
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
        super::cleanup_executor::defer_windows_cleanup(move || {
            while terminate_and_wait(&process).is_err() {
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            cleanup();
        });
        return Err(error);
    }
    Ok(())
}

/// Spawn a process inside a PSEC security environment — the
/// `--windows-mechanism psec` path. The environment supplies the child
/// token through its own proc-thread attribute (no
/// SECURITY_CAPABILITIES), and the child receives the
/// mechanism-managed environment: `lpEnvironment` must be `NULL` —
/// the measured contract rejects a custom block at `CreateProcessW`
/// (ERROR_ENVVAR_NOT_FOUND), so `SpawnOptions` does not reach this
/// path; env restrictions are refused upstream in `policy-check`.
pub(super) fn spawn_inner_psec(
    env: HANDLE,
    program: Option<&Path>,
    command: &str,
    args: &[String],
) -> Result<WindowsChild, WinSpawnError> {
    spawn_inner(None, Some(env), program, command, args, None)
}

/// Spawn a process without an AppContainer profile, keeping the sandboxed
/// path's separation of executable image (`lpApplicationName`) from the
/// caller's `argv[0]` — `std`/`tokio` `Command` cannot express the split
/// on Windows.
pub(super) fn spawn_unsandboxed(
    program: Option<&Path>,
    command: &str,
    args: &[String],
    opts: &SpawnOptions,
) -> Result<WindowsChild, WardenError> {
    spawn_inner(None, None, program, command, args, Some(opts)).map_err(|e| e.into_warden_error())
}

/// Shared `CreateProcessW` pipeline. `sandbox` adds the
/// SECURITY_CAPABILITIES and LPAC attributes; `None` spawns a plain child
/// (same pipes, Job, and handle-list scoping). `security_env` instead
/// adds PROC_THREAD_ATTRIBUTE_SECURITY_ENVIRONMENT — the PSEC path —
/// and is mutually exclusive with `sandbox`. `opts: None` passes
/// `lpEnvironment = NULL` (the PSEC contract); `Some(opts)` encodes
/// the caller's environment block.
///
/// Errors carry the [`WinStage`] they occurred at so the launch report
/// can name exactly which of pipes/attributes, `CreateProcessW`, Job
/// setup, Job assignment, or execution start failed — the partially
/// constructed child (suspended process, Job, pipes) is always torn
/// down before `Err` returns.
fn spawn_inner(
    sandbox: Option<&mut AppContainerSandbox>,
    security_env: Option<HANDLE>,
    program: Option<&Path>,
    command: &str,
    args: &[String],
    opts: Option<&SpawnOptions>,
) -> Result<WindowsChild, WinSpawnError> {
    /// Tag a setup-stage error with the pipeline stage it came from.
    fn at(stage: WinStage) -> impl FnOnce(WardenError) -> WinSpawnError {
        move |source| WinSpawnError { stage, source }
    }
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
        attr_list_buf: None,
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

    // The env handle the SECURITY_ENVIRONMENT attribute points at must
    // outlive `CreateProcessW` — a function-scope binding, never a
    // temporary inside an `if let` block.
    let env_handle = security_env.unwrap_or_default();
    let has_security_env = security_env.is_some();

    // Proc thread attributes: security caps + optional LPAC when a
    // sandbox profile exists; the PSEC environment when requested; the
    // handle list is always present.
    let attr_count =
        1u32 + if sandbox.is_none() {
            0
        } else if is_lpac {
            2
        } else {
            1
        } + u32::from(has_security_env);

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
    // `attr_list` remains valid; ownership ensures the buffer outlives
    // every DeleteProcThreadAttributeList call.
    cleanup.attr_list_buf = Some(attr_list_buf);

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
    let lpac_policy = PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;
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

    let inherit_handles: Vec<HANDLE> = vec![stdin_read, stdout_write, stderr_write];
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
    let env_block = opts.map(encode_windows_env_block);
    let env_ptr = env_block
        .as_ref()
        .map(|block| block.as_ptr() as *const c_void);
    let mut create_flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED;
    if env_block.is_some() {
        create_flags |= CREATE_UNICODE_ENVIRONMENT;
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

    cleanup.delete_attr_list();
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
    if let Some(profile) = sandbox
        && let Err(source) = profile.check_existing_access(pi.hProcess)
    {
        // SAFETY: CreateProcess succeeded and the primary thread is suspended.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let process = unsafe {
            let _ = CloseHandle(pi.hThread);
            OwnedHandle::from_raw_handle(pi.hProcess.0)
        };
        let source = match terminate_suspended_child(process, || profile.take_deferred_cleanup()) {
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

    let (job, events) = create_kill_on_close_job()
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        .inspect_err(|_e| unsafe {
            let _ = TerminateProcess(pi.hProcess, 1);
            let _ = CloseHandle(pi.hProcess);
            let _ = CloseHandle(pi.hThread);
        })
        .map_err(at(WinStage::JobSetup))?;
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        AssignProcessToJobObject(job, pi.hProcess).map_err(|e| {
            let _ = TerminateProcess(pi.hProcess, 1);
            let _ = CloseHandle(job);
            let _ = CloseHandle(pi.hProcess);
            let _ = CloseHandle(pi.hThread);
            WinSpawnError {
                stage: WinStage::Job,
                source: WardenError::sandbox_setup(
                    crate::error::SandboxStage::Apply,
                    format!("AssignProcessToJobObject: {e}"),
                ),
            }
        })?;
        if ResumeThread(pi.hThread) == u32::MAX {
            let e = std::io::Error::last_os_error();
            let _ = TerminateProcess(pi.hProcess, 1);
            let _ = CloseHandle(job);
            let _ = CloseHandle(pi.hProcess);
            let _ = CloseHandle(pi.hThread);
            return Err(WinSpawnError {
                stage: WinStage::Resume,
                source: WardenError::sandbox_setup(
                    crate::error::SandboxStage::Apply,
                    format!("ResumeThread: {e}"),
                ),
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
    let stderr_read = cleanup
        .stderr_read
        .take()
        .expect("parent stderr pipe still owned");
    // The workload's stderr is attacker-controlled — relay it through
    // the sanitizer, never raw to the terminal.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        use std::os::windows::io::FromRawHandle;
        crate::termutil::relay_child_stderr_blocking(std::fs::File::from_raw_handle(
            stderr_read.0 as std::os::windows::io::RawHandle,
        ));
    }

    // Construct WindowsChild with the real process handle and parent-side pipe handles.
    // Safety: pi.hProcess is a valid process handle from CreateProcessW.
    // stdin_write and stdout_read are valid pipe handles owned by the parent.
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
            events,
            stdin: Some(stdin),
            stdout: Some(stdout),
            sandbox: std::sync::Mutex::new(None),
            _psec_env: None,
            kill_lock: Default::default(),
        }
    };

    Ok(child)
}

// ─────────────────────────────────────────────────────────────────────────────
// WindowsChild — custom child process wrapper
// ─────────────────────────────────────────────────────────────────────────────

/// Custom child process wrapper for Windows AppContainer sandboxes.
///
/// `std::process::Child` cannot be constructed from raw handles in stable Rust,
/// so this type provides equivalent functionality using Win32 process handles directly.
///
/// # Ownership
///
/// This struct owns the process handle and pipe handles. They are closed on `Drop`.
pub struct WindowsChild {
    process_handle: HANDLE,
    job_handle: HANDLE,
    events: OwnedHandle,
    pub stdin: Option<std::fs::File>,
    pub stdout: Option<std::fs::File>,
    /// Keeps the AppContainer sandbox profile alive until the child exits.
    /// The profile is deleted when this field is dropped.
    pub(super) sandbox: std::sync::Mutex<Option<Box<AppContainerSandbox>>>,
    /// Keeps the PSEC environment handle alive until the child exits —
    /// the environment must outlive process creation and is closed only
    /// after the process handle (the PSEC path carries no AppContainer
    /// profile, so the sandbox slot stays empty).
    pub(super) _psec_env: Option<super::windows_psec::PsecEnvironment>,
    /// Serializes Job termination calls shared through cloned Arc handles.
    /// A retry that arrives while an earlier termination is still queued or
    /// executing observes an in-progress termination without tying up
    /// another blocking worker on the same Job.
    kill_lock: std::sync::Mutex<JobTermination>,
}

#[derive(Default)]
struct JobTermination {
    history: history::History,
    roster_obtained: bool,
    terminated: bool,
    sealed_termination: bool,
    pending: Vec<u32>,
    members: std::collections::BTreeMap<u32, OwnedHandle>,
}

impl JobTermination {
    /// Keep successful pins even when another process cannot yet be opened.
    fn pin_pending(
        &mut self,
        mut pin: impl FnMut(u32) -> std::io::Result<Option<OwnedHandle>>,
    ) -> std::io::Result<()> {
        let mut result = Ok(());
        self.pending.retain(|&pid| match pin(pid) {
            Ok(handle) => {
                if let Some(handle) = handle {
                    self.members.insert(pid, handle);
                }
                false
            }
            Err(error) => {
                result = Err(error);
                true
            }
        });
        result
    }
}

// Safety: WindowsChild is Send and Sync because:
// - process_handle is a process-wide HANDLE that WaitForSingleObject and
//   TerminateProcess may use from any thread;
// - Drop runs exactly once, so the handle cannot be closed twice;
// - the PSID is owned by AppContainerSandbox and is not mutated externally.
unsafe impl Send for WindowsChild {}
unsafe impl Sync for WindowsChild {}

impl WindowsChild {
    /// Consume membership packets during long sessions. Forget a departed PID
    /// only after an independent handle wait or a confirmed disappearance.
    fn observe_running_members(&self) {
        let Ok(mut state) = self.kill_lock.try_lock() else {
            return;
        };
        if state.terminated {
            return;
        }
        let Some(leader) = self.id() else { return };
        if state.history.observe(&self.events, leader).is_err() {
            return;
        }
        let JobTermination {
            history, members, ..
        } = &mut *state;
        members.retain(|_, member| !Self::member_signaled(member).unwrap_or(false));
        history.processes.retain(|&pid, exited| {
            if members.contains_key(&pid) {
                return false;
            }
            match self.pin_job_member(pid, *exited) {
                Ok(Some(handle)) => {
                    if !Self::member_signaled(&handle).unwrap_or(false) {
                        members.insert(pid, handle);
                    }
                    false
                }
                Ok(None) => false,
                Err(_) => true,
            }
        });
    }

    /// Wait for the process to exit and return its exit status.
    pub fn wait(&self) -> std::io::Result<std::process::ExitStatus> {
        use std::os::windows::process::ExitStatusExt;

        // Safety: process_handle is a valid handle from CreateProcessW.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let wait_result = loop {
                let status = WaitForSingleObject(self.process_handle, 1000);
                if status != WAIT_TIMEOUT {
                    break status;
                }
                self.observe_running_members();
            };
            // WAIT_FAILED: the wait call itself failed (e.g. invalid handle).
            // Without this check, GetExitCodeProcess could return an inaccurate exit code.
            if wait_result == WAIT_FAILED {
                return Err(std::io::Error::last_os_error());
            }

            let mut exit_code: u32 = 0;
            GetExitCodeProcess(self.process_handle, &mut exit_code)
                .map_err(|e| std::io::Error::other(e.to_string()))?;

            Ok(std::process::ExitStatus::from_raw(exit_code))
        }
    }

    /// Non-blocking poll for a natural exit — never terminates the
    /// process. `Ok(None)` means the process is still running.
    pub fn try_wait(&self) -> std::io::Result<Option<std::process::ExitStatus>> {
        use std::os::windows::process::ExitStatusExt;

        // Safety: process_handle is a valid handle from CreateProcessW;
        // a zero timeout makes this a pure status query.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            match WaitForSingleObject(self.process_handle, 0) {
                r if r == WAIT_OBJECT_0 => {
                    let mut exit_code: u32 = 0;
                    GetExitCodeProcess(self.process_handle, &mut exit_code)
                        .map_err(|e| std::io::Error::other(e.to_string()))?;
                    Ok(Some(std::process::ExitStatus::from_raw(exit_code)))
                }
                r if r == WAIT_TIMEOUT => {
                    self.observe_running_members();
                    Ok(None)
                }
                // WAIT_FAILED and any abandoned/unexpected state surface
                // as errors — a failed wait is not "still running".
                _ => Err(std::io::Error::last_os_error()),
            }
        }
    }

    /// Forcefully terminate the process.
    pub fn kill(&self) -> std::io::Result<()> {
        match self.try_kill() {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                self.finish_job().map_err(std::io::Error::other)
            }
            result => result,
        }
    }

    fn try_kill(&self) -> std::io::Result<()> {
        let mut terminated = match self.kill_lock.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
            }
        };
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            if !self.job_handle.is_invalid() {
                let inspected = self.prepare_termination(&mut terminated);
                // A failed snapshot must not leave the workload running. If the
                // first termination preceded the seal, request it again afterwards.
                if !terminated.terminated
                    || (terminated.roster_obtained && !terminated.sealed_termination)
                {
                    let kill = TerminateJobObject(self.job_handle, 1).map_err(win32_to_io);
                    if kill.is_ok() {
                        terminated.terminated = true;
                        terminated.sealed_termination = terminated.roster_obtained;
                    }
                    return inspected.and(kill);
                }
                return inspected;
            }
            TerminateProcess(self.process_handle, 1)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
        }
        Ok(())
    }

    fn prepare_termination(&self, state: &mut JobTermination) -> std::io::Result<()> {
        let leader = self.id().ok_or_else(std::io::Error::last_os_error)?;
        if !state.roster_obtained {
            self.close_job_admission()?;
            state.pending = self.job_member_ids()?;
            state.pending.retain(|&pid| pid != leader);
            state.roster_obtained = true;
        }
        state.history.observe(&self.events, leader)?;
        // Merge new arrivals, including associations in flight when admission
        // closed and members that left the Job's current PID list naturally.
        state.pending.extend(
            state
                .history
                .processes
                .keys()
                .filter(|pid| !state.members.contains_key(pid))
                .copied(),
        );
        state.pending.retain(|pid| !state.members.contains_key(pid));
        state.pending.sort_unstable();
        state.pending.dedup();
        let observations = std::mem::take(&mut state.history.processes);
        let terminated = state.sealed_termination;
        let result = state.pin_pending(|pid| {
            self.pin_job_member(pid, terminated || observations.get(&pid) == Some(&true))
        });
        // Preserve exit evidence for any member that is still inaccessible.
        state.history.processes.extend(
            state
                .pending
                .iter()
                .filter_map(|pid| observations.get(pid).map(|exited| (*pid, *exited))),
        );
        result
    }

    fn close_job_admission(&self) -> std::io::Result<()> {
        use windows::Win32::System::JobObjects::JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        // Keep admission closed even if the last counted parent exits while
        // another association is in flight. Lowering the limit leaves current
        // members intact for the snapshot below.
        info.BasicLimitInformation.ActiveProcessLimit = 0;
        // SAFETY: the Job is owned for this call and info is initialized.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            SetInformationJobObject(
                self.job_handle,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of_val(&info) as u32,
            )
            .map_err(win32_to_io)
        }
    }

    fn job_member_ids(&self) -> std::io::Result<Vec<u32>> {
        use windows::Win32::Foundation::ERROR_MORE_DATA;
        use windows::Win32::System::JobObjects::{
            JOBOBJECT_BASIC_PROCESS_ID_LIST, JobObjectBasicProcessIdList,
        };
        // JOBOBJECT_BASIC_PROCESS_ID_LIST is two DWORDs then ULONG_PTR IDs.
        let mut list = vec![0usize; 32];
        loop {
            let bytes = u32::try_from(size_of_val(&list[..])).map_err(std::io::Error::other)?;
            // SAFETY: usize storage is aligned for both the DWORD header and IDs.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let query = unsafe {
                QueryInformationJobObject(
                    Some(self.job_handle),
                    JobObjectBasicProcessIdList,
                    list.as_mut_ptr().cast(),
                    bytes,
                    None,
                )
            };
            match query {
                Ok(()) => {
                    // SAFETY: a successful query initialized the fixed header.
                    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                    let info = unsafe { &*list.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>() };
                    let start =
                        std::mem::offset_of!(JOBOBJECT_BASIC_PROCESS_ID_LIST, ProcessIdList)
                            / size_of::<usize>();
                    let count = info.NumberOfProcessIdsInList as usize;
                    let assigned = info.NumberOfAssignedProcesses as usize;
                    if count == assigned && count <= list.len() - start {
                        return Ok(list[start..start + count]
                            .iter()
                            .map(|&pid| pid as u32)
                            .collect());
                    }
                    if assigned <= list.len() - start {
                        return Err(std::io::ErrorKind::WouldBlock.into());
                    }
                }
                Err(e) if e.code() == windows::core::HRESULT::from_win32(ERROR_MORE_DATA.0) => {}
                Err(e) => return Err(win32_to_io(e)),
            }
            list.resize(list.len() * 2, 0);
        }
    }

    fn pin_job_member(
        &self,
        pid: u32,
        termination_observed: bool,
    ) -> std::io::Result<Option<OwnedHandle>> {
        use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER};
        use windows::Win32::System::JobObjects::IsProcessInJob;
        use windows::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        };
        // SAFETY: retain the opened object through its membership check.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let handle = match OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                false,
                pid,
            ) {
                Ok(handle) => handle,
                Err(e)
                    if (e.code()
                        == windows::core::HRESULT::from_win32(ERROR_INVALID_PARAMETER.0)
                        || (termination_observed
                            && e.code()
                                == windows::core::HRESULT::from_win32(ERROR_ACCESS_DENIED.0)))
                        && !Self::system_contains_pid(pid)?
                        && !self.job_member_ids()?.contains(&pid) =>
                {
                    return Ok(None);
                }
                Err(e) => return Err(win32_to_io(e)),
            };
            let owned = OwnedHandle::from_raw_handle(handle.0);
            let mut member = windows::core::BOOL::default();
            IsProcessInJob(handle, Some(self.job_handle), &mut member).map_err(win32_to_io)?;
            Ok(member.as_bool().then_some(owned))
        }
    }

    /// A failed open alone cannot distinguish a departed process from an
    /// inspection error. Confirm disappearance independently of Job accounting.
    fn system_contains_pid(pid: u32) -> std::io::Result<bool> {
        use windows::Win32::System::ProcessStatus::K32EnumProcesses;
        let mut ids = vec![0u32; 1024];
        loop {
            let bytes = u32::try_from(size_of_val(&ids[..])).map_err(std::io::Error::other)?;
            let mut used = 0;
            // SAFETY: ids has space for bytes and used is writable.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { K32EnumProcesses(ids.as_mut_ptr(), bytes, &mut used) }
                .ok()
                .map_err(win32_to_io)?;
            if used < bytes {
                return Ok(ids[..used as usize / size_of::<u32>()].contains(&pid));
            }
            ids.resize(ids.len() * 2, 0);
        }
    }

    #[cfg(test)]
    fn job_accounting_count(&self) -> std::io::Result<u32> {
        self.job_accounting().map(|info| info.ActiveProcesses)
    }

    fn job_accounting(&self) -> std::io::Result<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION> {
        if self.job_handle.is_invalid() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "child has no job handle",
            ));
        }
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            QueryInformationJobObject(
                Some(self.job_handle),
                JobObjectBasicAccountingInformation,
                &mut info as *mut _ as *mut c_void,
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                None,
            )
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        }
        Ok(info)
    }

    fn member_signaled(member: &OwnedHandle) -> std::io::Result<bool> {
        // SAFETY: the borrowed, retained handle stays valid during the wait.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        match unsafe { WaitForSingleObject(HANDLE(member.as_raw_handle()), 0) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(std::io::Error::last_os_error()),
        }
    }

    /// Require both empty accounting and signaled handles for members
    /// observed before termination. Windows can decrement accounting first.
    pub fn active_job_processes(&self) -> std::io::Result<u32> {
        let terminated = match self.kill_lock.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                return Err(std::io::ErrorKind::WouldBlock.into());
            }
        };
        // A natural leader exit can also be observed by accounting before
        // its retained process handle signals.
        let leader_unsignaled = u32::from(self.try_wait()?.is_none());
        let mut unsignaled = terminated.pending.len() as u32;
        for member in terminated.members.values() {
            unsignaled += u32::from(!Self::member_signaled(member)?);
        }
        // Sample under the same lock as admission, after the process waits.
        let accounting = self.job_accounting()?;
        let remaining = accounting
            .ActiveProcesses
            .max(unsignaled)
            .max(leader_unsignaled);
        // The independent session cleanup check can run after a failed
        // finish_job. Empty accounting cannot complete a still-open Job.
        // Job packets can be lost. Do not infer that every member was seen
        // from a zero active count or from a quiet completion port.
        let known = terminated.history.births
            + terminated
                .history
                .rejected
                .min(u64::from(accounting.TotalTerminatedProcesses));
        if remaining == 0
            && (!terminated.sealed_termination
                || !terminated.history.processes.is_empty()
                || known != u64::from(accounting.TotalProcesses))
        {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        Ok(remaining)
    }

    /// Get the OS-assigned process ID, if the process is still running.
    pub fn id(&self) -> Option<u32> {
        // Safety: process_handle is a valid handle from CreateProcessW.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let pid = unsafe { GetProcessId(self.process_handle) };
        if pid == 0 { None } else { Some(pid) }
    }
}

impl crate::warden::RunningChild {
    /// Finish the Windows Job and restore filesystem grants before publishing
    /// the session's final result. A cancelled wait can still own an Arc to
    /// WindowsChild; cleanup cannot depend on that Arc being the last one.
    pub(crate) fn finish_windows_sandbox(
        &self,
    ) -> impl Future<Output = Result<(), String>> + Send + use<> {
        let child = match &self.inner {
            super::child::RunningChildInner::Windows(child) => Some(child.clone()),
            super::child::RunningChildInner::Tokio(_) => None,
        };
        async move {
            let Some(child) = child else { return Ok(()) };
            tokio::task::spawn_blocking(super::cleanup_executor::owned_work(move || {
                child.finish_sandbox()
            }))
            .await
            .map_err(|e| format!("join Windows sandbox cleanup: {e}"))?
        }
    }
}

impl WindowsChild {
    /// Confirm the Job is empty while retaining the handles and filesystem
    /// grants owned by the session until it finishes relaying output.
    pub(in crate::warden) fn finish_job(&self) -> Result<(), String> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            // Close admission before accepting even an initially empty Job.
            let sample = self.try_kill().and_then(|()| self.active_job_processes());
            if matches!(sample, Ok(0)) {
                return Ok(());
            }
            if std::time::Instant::now() >= deadline {
                return Err(match sample {
                    Err(e) => format!("finish Windows Job at cleanup deadline: {e}"),
                    Ok(n) => {
                        format!("Windows Job still has {n} active processes at cleanup deadline")
                    }
                });
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    pub(in crate::warden) fn finish_sandbox(&self) -> Result<(), String> {
        self.finish_job()?;
        let mut sandbox = self.sandbox.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(profile) = sandbox.as_mut() {
            // The revoke and the profile deletion are independent
            // teardowns: a grant whose verification fails — the private
            // TMPDIR removed out from under cleanup, say — must not
            // skip deleting the AppContainer profile, and a deletion
            // failure must not skip reporting the revoke state. Attempt
            // both, then report every failure. Verification itself
            // stays strict: a missing directory is never treated as
            // proof its grant was revoked — `revoke_objects` keeps the
            // unverified grant in the list and the error propagates.
            let revoke = profile.revoke_filesystem_grants();
            let delete = profile.delete_profile();
            match (revoke, delete) {
                (Ok(()), Ok(())) => {}
                (revoke, delete) => {
                    let mut details = Vec::new();
                    if let Err(e) = revoke {
                        details.push(format!("revoke filesystem grants: {e}"));
                    }
                    if let Err(e) = delete {
                        details.push(format!("delete profile: {e}"));
                    }
                    return Err(details.join("; "));
                }
            }
        }
        drop(sandbox.take());
        Ok(())
    }
}

impl Drop for WindowsChild {
    fn drop(&mut self) {
        self.stdin.take();
        self.stdout.take();
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            if !self.job_handle.is_invalid() {
                let _ = TerminateJobObject(self.job_handle, 1);
                let _ = CloseHandle(self.job_handle);
            }
            let _ = TerminateProcess(self.process_handle, 1);
            let _ = CloseHandle(self.process_handle);
        }
        drop(
            self.sandbox
                .get_mut()
                .unwrap_or_else(|e| e.into_inner())
                .take(),
        );
        // The PSEC environment closes only after the process and job
        // handles — a security environment must outlive the children it
        // produced.
        drop(self._psec_env.take());
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Helper functions
// ─────────────────────────────────────────────────────────────────────────────

/// Build a Windows command line string from command and arguments.
///
/// Windows CreateProcessW expects a single mutable UTF-16 string containing
/// the full command line. Arguments with spaces are quoted.
pub(crate) fn build_command_line(command: &str, args: &[String]) -> Vec<u16> {
    let mut cmdline = String::new();

    // Quote the command if it contains spaces
    if command.contains(' ') {
        cmdline.push('"');
        cmdline.push_str(command);
        cmdline.push('"');
    } else {
        cmdline.push_str(command);
    }

    for arg in args {
        cmdline.push(' ');
        if arg.is_empty() || arg.contains(' ') || arg.contains('\t') || arg.contains('"') {
            // Microsoft CommandLineToArgvW escaping rules:
            // - 2n   backslashes + " → n backslashes, end quoted string
            // - 2n+1 backslashes + " → n backslashes, literal "
            // - n    backslashes not before " → n literal backslashes
            cmdline.push('"');
            let chars: Vec<char> = arg.chars().collect();
            let mut i = 0;
            while i < chars.len() {
                let mut num_backslashes: usize = 0;
                while i < chars.len() && chars[i] == '\\' {
                    num_backslashes += 1;
                    i += 1;
                }
                if i == chars.len() {
                    // Trailing backslashes: double them (closing quote follows)
                    for _ in 0..num_backslashes * 2 {
                        cmdline.push('\\');
                    }
                    break;
                } else if chars[i] == '"' {
                    // Backslashes before quote: double + one more to escape the quote
                    for _ in 0..num_backslashes * 2 + 1 {
                        cmdline.push('\\');
                    }
                    cmdline.push('"');
                    i += 1;
                } else {
                    // Backslashes not before quote: literal
                    for _ in 0..num_backslashes {
                        cmdline.push('\\');
                    }
                    cmdline.push(chars[i]);
                    i += 1;
                }
            }
            cmdline.push('"');
        } else {
            cmdline.push_str(arg);
        }
    }

    // Convert to null-terminated UTF-16
    cmdline
        .encode_utf16()
        .chain(std::iter::once(0u16))
        .collect()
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

fn create_kill_on_close_job() -> Result<(HANDLE, OwnedHandle), WardenError> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suspended_cleanup_signals_independent_handle_before_return() {
        use std::os::windows::io::AsHandle;
        use std::os::windows::process::CommandExt;
        let cmd = crate::trusted_path::system32_path("cmd.exe").unwrap();
        let mut child = std::process::Command::new(cmd)
            .args(["/d", "/c", "exit", "0"])
            .creation_flags(CREATE_SUSPENDED.0)
            .spawn()
            .unwrap();
        let owned = child.as_handle().try_clone_to_owned().unwrap();
        terminate_suspended_child(owned, || || {}).unwrap();
        assert_eq!(
            child.try_wait().unwrap().expect("must be signaled").code(),
            Some(1)
        );
    }

    #[tokio::test]
    async fn suspended_cleanup_failure_defers_cli_exit_until_the_process_signals() {
        use std::os::windows::process::CommandExt;
        use std::time::Duration;
        use windows::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE};

        // The exit barrier is deliberately process-wide. Exercise it without
        // inheriting registrations created by other parallel libtest cases.
        if crate::testutil::run_in_isolated_test_process(
            "warden::windows_proc::tests::suspended_cleanup_failure_defers_cli_exit_until_the_process_signals",
        ) {
            return;
        }
        super::super::cleanup_executor::prepare().unwrap();
        let cmd = crate::trusted_path::system32_path("cmd.exe").unwrap();
        let mut child = std::process::Command::new(cmd)
            .args(["/d", "/c", "exit", "0"])
            .creation_flags(CREATE_SUSPENDED.0)
            .spawn()
            .unwrap();
        // SAFETY: the test owns the suspended child and limits this second
        // handle to waiting, reliably injecting a termination failure.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let wait_only = unsafe {
            OwnedHandle::from_raw_handle(
                OpenProcess(PROCESS_SYNCHRONIZE, false, child.id())
                    .unwrap()
                    .0,
            )
        };
        let (restored, receipt) = std::sync::mpsc::channel();
        let result = terminate_suspended_child(wait_only, || move || restored.send(()).unwrap());
        let pending = tokio::time::timeout(
            Duration::from_millis(100),
            super::super::cleanup_executor::wait_for_exit_owners(),
        )
        .await;
        assert!(matches!(
            receipt.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ));
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(result.unwrap_err().raw_os_error(), Some(5));
        assert!(
            pending.is_err(),
            "CLI exit must retain the suspended process object"
        );
        tokio::time::timeout(
            Duration::from_secs(10),
            super::super::cleanup_executor::wait_for_exit_owners(),
        )
        .await
        .expect("signaled process must release the exit barrier")
        .unwrap();
        receipt
            .try_recv()
            .expect("cleanup must finish before CLI exit");
    }

    /// An enabled `SeDebugPrivilege` opens any process whatever its DACL
    /// says, and hosted runners start elevated with it enabled. Remove it
    /// from this process so an empty DACL denies the reopen as it does for
    /// an ordinary user. The token change is process-wide: callers run in
    /// a test process of their own.
    fn drop_debug_privilege() {
        use windows::Win32::Foundation::LUID;
        use windows::Win32::Security::{
            AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_DEBUG_NAME,
            SE_PRIVILEGE_REMOVED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
        };
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        let mut token = HANDLE::default();
        let mut luid = LUID::default();
        // SAFETY: adjusts only the token of this test process.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token).unwrap();
            LookupPrivilegeValueW(None, SE_DEBUG_NAME, &mut luid).unwrap();
            let privileges = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_REMOVED,
                }],
            };
            // A token that never held the privilege has nothing to remove;
            // the call then succeeds with ERROR_NOT_ALL_ASSIGNED.
            AdjustTokenPrivileges(token, false, Some(&privileges), 0, None, None).unwrap();
            CloseHandle(token).unwrap();
        }
    }

    fn deny_reopening_fixture_process(process: HANDLE) {
        use windows::Win32::Security::Authorization::{SE_KERNEL_OBJECT, SetSecurityInfo};
        use windows::Win32::Security::{
            ACL, ACL_REVISION, DACL_SECURITY_INFORMATION, InitializeAcl,
        };
        let mut acl = ACL::default();
        // SAFETY: set an empty DACL only on the fixture process started above.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            InitializeAcl(&mut acl, size_of::<ACL>() as u32, ACL_REVISION).unwrap();
            SetSecurityInfo(
                process,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(&acl),
                None,
            )
            .ok()
            .unwrap();
        }
    }

    #[test]
    fn finish_job_uses_owned_leader_when_its_dacl_denies_reopen() {
        use windows::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE};
        if crate::testutil::run_in_isolated_test_process(
            "warden::windows_proc::tests::finish_job_uses_owned_leader_when_its_dacl_denies_reopen",
        ) {
            return;
        }
        drop_debug_privilege();
        let sort = crate::trusted_path::system32_path("sort.exe").unwrap();
        let child = spawn_unsandboxed(
            Some(&sort),
            sort.to_str().unwrap(),
            &[],
            &Default::default(),
        )
        .unwrap();
        deny_reopening_fixture_process(child.process_handle);
        // SAFETY: only query the fixture process.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let result = OpenProcess(PROCESS_SYNCHRONIZE, false, child.id().unwrap());
            assert_eq!(
                result.unwrap_err().code(),
                windows::core::HRESULT::from_win32(5)
            );
        }
        child.finish_sandbox().unwrap();
        assert!(child.try_wait().unwrap().is_some());
        assert_eq!(child.job_accounting_count().unwrap(), 0);
    }

    #[test]
    fn finish_job_confirms_associations_racing_the_last_parent_exit() {
        use std::os::windows::io::AsHandle;
        use std::os::windows::process::CommandExt;
        use std::sync::{Barrier, mpsc::sync_channel};
        let sort = crate::trusted_path::system32_path("sort.exe").unwrap();
        let mut admitted = 0;
        for round in 0..24 {
            let mut leader = spawn_unsandboxed(
                Some(&sort),
                sort.to_str().unwrap(),
                &[],
                &Default::default(),
            )
            .unwrap();
            // Keep the original handle only while admission is still possible.
            // A suspended candidate cannot exit naturally and mask early success.
            let candidate = std::process::Command::new(&sort)
                .creation_flags(CREATE_SUSPENDED.0)
                .spawn()
                .unwrap();
            let candidate_pid = candidate.id();
            let independent = candidate.as_handle().try_clone_to_owned().unwrap();
            let candidate = std::sync::Mutex::new(Some(candidate));
            let start = Barrier::new(2);
            let (tx, rx) = sync_channel(1);
            let (late, release) = sync_channel(1);
            let input = leader.stdin.take();
            let (associated, finished, observed, leader_exit) = std::thread::scope(|scope| {
                let job = &leader;
                let start_ref = &start;
                let candidate_ref = &candidate;
                let assignment = scope.spawn(move || {
                    start_ref.wait();
                    if round == 23 {
                        release.recv().unwrap();
                    }
                    // SAFETY: both fixture handles stay owned through assignment.
                    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                    let result = unsafe {
                        AssignProcessToJobObject(
                            job.job_handle,
                            HANDLE(independent.as_raw_handle()),
                        )
                    };
                    drop(independent);
                    if result.is_err() {
                        let mut rejected = candidate_ref.lock().unwrap().take().unwrap();
                        let _ = rejected.kill();
                        rejected.wait().unwrap();
                        drop(rejected);
                    }
                    tx.send(()).unwrap();
                    result
                });
                start.wait();
                if round == 0 {
                    rx.recv().unwrap();
                }
                drop(input);
                let leader_exit = (round == 23).then(|| job.wait());
                let finished = job.finish_job();
                let observed = candidate
                    .lock()
                    .unwrap()
                    .as_mut()
                    .map(std::process::Child::try_wait)
                    .transpose();
                if round == 23 {
                    late.send(()).unwrap();
                }
                (assignment.join().unwrap(), finished, observed, leader_exit)
            });
            // Release even a rejected suspended fixture before asserting on
            // the result, so a regression cannot strand the test process.
            if let Some(mut candidate) = candidate.into_inner().unwrap() {
                let _ = candidate.kill();
                candidate.wait().unwrap();
            }
            if let Some(status) = leader_exit {
                assert!(status.unwrap().success());
            }
            finished.unwrap();
            let signaled = observed.unwrap().flatten().is_some();
            match associated {
                Ok(()) => {
                    admitted += 1;
                    assert!(
                        leader
                            .kill_lock
                            .lock()
                            .unwrap()
                            .members
                            .contains_key(&candidate_pid),
                        "admitted PID missing from sealed Job snapshot, round {round}"
                    );
                    assert!(
                        signaled,
                        "admitted candidate still running after first success, round {round}"
                    );
                }
                Err(e) => {
                    assert_ne!(round, 0, "initial association failed: {e}");
                    assert!(
                        matches!(win32_to_io(e).raw_os_error(), Some(5 | 1816)),
                        "unexpected association error"
                    );
                }
            }
        }
        assert!(
            (1..24).contains(&admitted),
            "must observe both admitted and rejected associations"
        );
        eprintln!(
            "racing Job association: {admitted} admitted and signaled, {} rejected",
            24 - admitted
        );
    }

    #[test]
    fn natural_descendant_exit_signals_before_first_finish_job_success() {
        use windows::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE};
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("orphan.exe");
        crate::testutil::compile_windows_fixture("windows_isolation/orphan_fixture.rs", &image);
        let mut unsignaled_at_zero = 0usize;
        let mut absent_while_unsignaled = 0usize;
        for round in 0..24 {
            let pid_file = dir.path().join("pid");
            let started = dir.path().join("started");
            let child = spawn_unsandboxed(
                Some(&image),
                image.to_str().unwrap(),
                &[
                    "parent".into(),
                    pid_file.to_str().unwrap().into(),
                    started.to_str().unwrap().into(),
                    dir.path().join("exited").to_str().unwrap().into(),
                    "while-started".into(),
                    dir.path().join("parent-done").to_str().unwrap().into(),
                ],
                &Default::default(),
            )
            .unwrap();
            assert!(child.wait().unwrap().success());
            let pid = std::fs::read_to_string(&pid_file).unwrap().parse().unwrap();
            // SAFETY: the live fixture stays blocked until its marker is removed.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let handle = unsafe {
                OwnedHandle::from_raw_handle(
                    OpenProcess(PROCESS_SYNCHRONIZE, false, pid).unwrap().0,
                )
            };
            std::fs::remove_file(&started).unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while child.job_accounting_count().unwrap() != 0 {
                assert!(
                    std::time::Instant::now() < deadline,
                    "natural exit timed out"
                );
                std::thread::yield_now();
            }
            // SAFETY: this process object is pinned independently of the Job.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let before = unsafe { WaitForSingleObject(HANDLE(handle.as_raw_handle()), 0) };
            let roster = child.job_member_ids().unwrap();
            // A second wait brackets the roster sample, since exit can race the query.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let after = unsafe { WaitForSingleObject(HANDLE(handle.as_raw_handle()), 0) };
            assert!(matches!(before, WAIT_TIMEOUT | WAIT_OBJECT_0));
            assert!(matches!(after, WAIT_TIMEOUT | WAIT_OBJECT_0));
            unsignaled_at_zero += usize::from(before == WAIT_TIMEOUT);
            absent_while_unsignaled += usize::from(!roster.contains(&pid) && after == WAIT_TIMEOUT);
            child.finish_job().unwrap();
            // SAFETY: this independently held handle identifies that same child.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            assert_eq!(
                unsafe { WaitForSingleObject(HANDLE(handle.as_raw_handle()), 0) },
                WAIT_OBJECT_0
            );
            eprintln!(
                "natural exit {round}: descendant={pid} accounting=0 roster={roster:?} wait_before={before:?} wait_after={after:?}"
            );
        }
        if unsignaled_at_zero == 0 {
            eprintln!(
                "zero-accounting/unsignaled natural-exit window not observed; PID-list ordering inconclusive"
            );
        }
        eprintln!(
            "24 natural descendant exits: {unsignaled_at_zero} unsignaled at zero accounting, {absent_while_unsignaled} absent while unsignaled, all signaled at first successful finish"
        );
    }

    #[test]
    fn failed_admission_inspection_still_terminates_without_confirming_the_job() {
        use windows::Win32::Foundation::{DUPLICATE_HANDLE_OPTIONS, DuplicateHandle};
        use windows::Win32::System::SystemServices::JOB_OBJECT_TERMINATE;
        use windows::Win32::System::Threading::GetCurrentProcess;
        let sort = crate::trusted_path::system32_path("sort.exe").unwrap();
        let mut job = spawn_unsandboxed(
            Some(&sort),
            sort.to_str().unwrap(),
            &[],
            &Default::default(),
        )
        .unwrap();
        let original = job.job_handle;
        let mut restricted = HANDLE::default();
        // SAFETY: both Job handles remain owned in this fixture. The restricted
        // duplicate permits termination but cannot seal admission or query it.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                original,
                GetCurrentProcess(),
                &mut restricted,
                JOB_OBJECT_TERMINATE,
                false,
                DUPLICATE_HANDLE_OPTIONS(0),
            )
        }
        .unwrap();
        job.job_handle = restricted;
        let inspection = job.try_kill();
        job.job_handle = original;
        // SAFETY: the Job no longer refers to the restricted duplicate.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { CloseHandle(restricted) }.unwrap();
        assert_eq!(
            inspection.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        // SAFETY: the original process object stays owned through this wait.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        assert_eq!(
            unsafe { WaitForSingleObject(job.process_handle, 5000) },
            WAIT_OBJECT_0
        );
        assert_eq!(
            job.active_job_processes().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        job.finish_job().unwrap();
    }

    #[test]
    fn job_birth_identifies_a_member_omitted_from_the_first_roster() {
        use std::os::windows::process::CommandExt;
        use windows::Win32::Foundation::CompareObjectHandles;
        let sort = crate::trusted_path::system32_path("sort.exe").unwrap();
        let job = spawn_unsandboxed(
            Some(&sort),
            sort.to_str().unwrap(),
            &[],
            &Default::default(),
        )
        .unwrap();
        let mut descendant = std::process::Command::new(&sort)
            .creation_flags(CREATE_SUSPENDED.0)
            .spawn()
            .unwrap();
        let original = HANDLE(descendant.as_raw_handle());
        // SAFETY: the fixture owns this suspended process and the Job.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { AssignProcessToJobObject(job.job_handle, original) }.unwrap();
        job.close_job_admission().unwrap();
        // Inject an empty first roster. The membership packet from the real
        // assignment must still pin this particular unsignaled process object.
        job.kill_lock.lock().unwrap().roster_obtained = true;
        job.finish_job().unwrap();
        let mut state = job.kill_lock.lock().unwrap();
        let retained = &state.members[&descendant.id()];
        // SAFETY: both independent handles remain live for comparison and wait.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            assert!(CompareObjectHandles(original, HANDLE(retained.as_raw_handle())).as_bool());
            assert_eq!(WaitForSingleObject(original, 0), WAIT_OBJECT_0);
        }
        // A partial completion-port read can leave a birth counted, but its
        // PID still waiting to be matched to an independent process object.
        state.members.remove(&descendant.id()).unwrap();
        state.history.processes.insert(descendant.id(), false);
        drop(state);
        assert_eq!(
            job.active_job_processes().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        job.finish_job().unwrap();
        descendant.wait().unwrap();
    }

    #[test]
    fn empty_accounting_before_sealed_termination_does_not_confirm_cleanup() {
        let cmd = crate::trusted_path::system32_path("cmd.exe").unwrap();
        let job = spawn_unsandboxed(
            Some(&cmd),
            cmd.to_str().unwrap(),
            &["/d".into(), "/c".into(), "exit".into(), "0".into()],
            &Default::default(),
        )
        .unwrap();
        assert!(job.wait().unwrap().success());
        assert_eq!(job.job_accounting_count().unwrap(), 0);
        assert_eq!(
            job.active_job_processes().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        job.finish_job().unwrap();
        assert_eq!(job.active_job_processes().unwrap(), 0);
        // Even a sealed, empty Job cannot vouch for a missing lifetime record.
        job.kill_lock.lock().unwrap().history.births -= 1;
        assert_eq!(
            job.active_job_processes().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn finish_job_recovers_after_a_member_handle_was_inaccessible() {
        use std::os::windows::process::CommandExt;
        if crate::testutil::run_in_isolated_test_process(
            "warden::windows_proc::tests::finish_job_recovers_after_a_member_handle_was_inaccessible",
        ) {
            return;
        }
        drop_debug_privilege();
        let sort = crate::trusted_path::system32_path("sort.exe").unwrap();
        let job = spawn_unsandboxed(
            Some(&sort),
            sort.to_str().unwrap(),
            &[],
            &Default::default(),
        )
        .unwrap();
        let mut candidate = std::process::Command::new(&sort)
            .creation_flags(CREATE_SUSPENDED.0)
            .spawn()
            .unwrap();
        let handle = HANDLE(candidate.as_raw_handle());
        // SAFETY: both handles are held through assignment by their fixture owners.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { AssignProcessToJobObject(job.job_handle, handle) }.unwrap();
        deny_reopening_fixture_process(handle);
        let status = job.try_kill();
        {
            let state = job.kill_lock.lock().unwrap();
            assert!(state.terminated);
            assert_eq!(state.pending, [candidate.id()]);
        }
        assert_eq!(
            status.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert!(job.active_job_processes().unwrap() > 0);
        candidate.wait().unwrap();
        {
            let mut state = job.kill_lock.lock().unwrap();
            state
                .history
                .observe(&job.events, job.id().unwrap())
                .unwrap();
            eprintln!(
                "held signaled PID {} system_present={} accounting={} current_roster={:?} notifications={:?}",
                candidate.id(),
                WindowsChild::system_contains_pid(candidate.id()).unwrap(),
                job.job_accounting_count().unwrap(),
                job.job_member_ids().unwrap(),
                state.history.processes
            );
        }
        job.finish_sandbox().unwrap();
        drop(candidate);
        assert!(job.kill_lock.lock().unwrap().pending.is_empty());
        assert_eq!(job.active_job_processes().unwrap(), 0);
    }

    #[test]
    fn partial_job_snapshot_retains_pins_and_retries_only_unresolved_members() {
        let mut state = JobTermination {
            pending: vec![1, 2],
            ..Default::default()
        };
        let pin: OwnedHandle = tempfile::tempfile().unwrap().into();
        let result = state.pin_pending(|pid| {
            if pid == 1 {
                Ok(Some(pin.try_clone()?))
            } else {
                Err(std::io::ErrorKind::PermissionDenied.into())
            }
        });
        assert!(result.is_err());
        assert_eq!(state.pending, [2]);
        assert!(state.members.contains_key(&1));
        state
            .pin_pending(|pid| {
                assert_eq!(pid, 2);
                Ok(None)
            })
            .unwrap();
        assert!(state.pending.is_empty());
        assert!(state.members.contains_key(&1));
    }

    #[test]
    fn termination_pins_parent_and_child_already_in_the_job() {
        let cmd = crate::trusted_path::system32_path("cmd.exe").unwrap();
        let sort = crate::trusted_path::system32_path("sort.exe").unwrap();
        // sort waits for EOF on the still-open stdin. cmd waits for sort.
        let child = spawn_unsandboxed(
            Some(&cmd),
            cmd.to_str().unwrap(),
            &["/d".into(), "/c".into(), sort.to_str().unwrap().into()],
            &Default::default(),
        )
        .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while child.active_job_processes().unwrap() < 2 {
            assert!(
                std::time::Instant::now() < deadline,
                "both Job members must start"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        child.kill().unwrap();
        let active = child.job_accounting_count().unwrap();
        // SAFETY: the child owns this Job and the retained member handles.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let state = child.kill_lock.lock().unwrap();
            let members = &state.members;
            assert!(!members.is_empty(), "must pin the descendant separately");
            let waiting = members
                .values()
                .filter(|h| WaitForSingleObject(HANDLE(h.as_raw_handle()), 0) == WAIT_TIMEOUT)
                .count();
            eprintln!(
                "after TerminateJobObject: ActiveProcesses={active} retained={} unsignaled={waiting}",
                members.len()
            );
        }
        child.finish_job().unwrap();
        assert_eq!(child.active_job_processes().unwrap(), 0);
    }

    #[test]
    fn concurrent_kill_waits_for_job_termination() {
        use std::sync::mpsc::{RecvTimeoutError, sync_channel};
        use std::time::Duration;

        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("orphan.exe");
        crate::testutil::compile_windows_fixture("windows_isolation/orphan_fixture.rs", &image);
        let started = dir.path().join("started");
        let survived = dir.path().join("survived");
        let child = spawn_unsandboxed(
            Some(&image),
            image.to_str().unwrap(),
            &[
                "child".into(),
                started.to_str().unwrap().into(),
                survived.to_str().unwrap().into(),
                "while-started".into(),
            ],
            &SpawnOptions::default(),
        )
        .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !started.try_exists().unwrap() {
            assert!(
                std::time::Instant::now() < deadline,
                "child did not reach its wait"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(child.active_job_processes().unwrap(), 1);
        let held = child.kill_lock.lock().unwrap();
        std::thread::scope(|scope| {
            let (started_tx, started) = sync_channel(0);
            let (done_tx, done) = sync_channel(1);
            let child = &child;
            scope.spawn(move || {
                started_tx.send(()).unwrap();
                done_tx.send(child.kill()).unwrap();
            });
            started.recv().unwrap();
            assert!(matches!(
                done.recv_timeout(Duration::from_millis(80)),
                Err(RecvTimeoutError::Timeout)
            ));
            drop(held);
            done.recv_timeout(Duration::from_secs(6))
                .expect("Job kill deadline")
                .unwrap();
        });
        assert_eq!(child.wait().unwrap().code(), Some(1));
        assert_eq!(child.active_job_processes().unwrap(), 0);
    }

    /// Observe the completed parent and its live Job descendant before
    /// invoking the same finalizer the CLI uses. Keeping the Job owner alive
    /// here makes this ordering independent of host/CLI scheduling.
    #[tokio::test]
    async fn finished_workload_leaves_a_live_descendant_for_job_teardown() {
        use crate::warden::child::RunningChildInner;
        use crate::warden::windows_sandbox::spawn_sandboxed;
        use crate::warden::{RunningChild, SpawnOptions};
        use std::os::windows::io::{FromRawHandle, OwnedHandle};
        use std::sync::Arc;
        use windows::Win32::System::JobObjects::IsProcessInJob;
        use windows::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        };
        use windows::core::BOOL;

        let bin = tempfile::tempdir().expect("binary directory");
        let work = tempfile::tempdir().expect("marker directory");
        let image = bin.path().join("orphan.exe");
        crate::testutil::compile_windows_fixture("windows_isolation/orphan_fixture.rs", &image);
        let mut policy = crate::policy::default_policy();
        policy
            .fs
            .read_only
            .push(bin.path().to_string_lossy().into_owned());
        policy
            .fs
            .read_write
            .push(work.path().to_string_lossy().into_owned());
        let marker = |name| work.path().join(name).to_str().unwrap().to_owned();
        let pid_file = marker("descendant");
        let args = [
            "parent".into(),
            pid_file.clone(),
            marker("started"),
            marker("survived"),
            "while-started".into(),
            marker("parent-done"),
        ];
        let native = Arc::new(
            spawn_sandboxed(
                &policy,
                Some(&image),
                image.to_str().unwrap(),
                &args,
                &SpawnOptions::default(),
                &mut Vec::new(),
            )
            .map_err(WinSpawnError::into_warden_error)
            .expect("launch real AppContainer fixture"),
        );
        // The owning handle pins this exact parent process across all checks.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        assert_eq!(
            unsafe { WaitForSingleObject(native.process_handle, 15_000) },
            WAIT_OBJECT_0
        );
        assert!(
            native.try_wait().unwrap().unwrap().success(),
            "fixture parent must exit cleanly"
        );
        let pid = std::fs::read_to_string(&pid_file)
            .expect("descendant PID")
            .parse::<u32>()
            .unwrap();
        // Use the same process handle before and after teardown. The exact
        // Job check also rules out PID reuse between the marker and this open.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                false,
                pid,
            )
        }
        .expect("open fixture descendant");
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let _descendant = unsafe { OwnedHandle::from_raw_handle(handle.0) };
        let mut in_job = BOOL::default();
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { IsProcessInJob(handle, Some(native.job_handle), &mut in_job) }
            .expect("query exact Job");
        assert!(in_job.as_bool());
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        assert_eq!(
            unsafe { WaitForSingleObject(handle, 0) },
            WAIT_TIMEOUT,
            "descendant must still run after parent exit"
        );
        let session = RunningChild {
            stdin: None,
            stdout: None,
            unotify_listener: None,
            inner: RunningChildInner::Windows(native.clone()),
        };
        // The competing owner releases the lock without terminating the Job.
        // Finalization must retry and then observe the descendant exit.
        let contender = native.clone();
        let (ready, held) = std::sync::mpsc::sync_channel(0);
        let holder = std::thread::spawn(move || {
            let _lock = contender.kill_lock.lock().unwrap();
            ready.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(80));
        });
        held.recv().unwrap();
        let (first, retry) = tokio::join!(
            session.finish_windows_sandbox(),
            session.finish_windows_sandbox()
        );
        first.expect("product Job teardown");
        retry.expect("concurrent teardown reuses the termination request");
        holder.join().unwrap();
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        assert_eq!(
            unsafe { WaitForSingleObject(handle, 0) },
            WAIT_OBJECT_0,
            "the terminated descendant must signal its process handle"
        );
        let mut code = 0;
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { GetExitCodeProcess(handle, &mut code) }.expect("descendant exit status");
        assert_eq!(code, 1, "expected the Warden Job termination code");
        assert_eq!(native.active_job_processes().unwrap(), 0);
        assert!(!work.path().join("survived").exists());
        eprintln!(
            "orphan pid={pid} parent_exit=0 alive_after_parent_exit=true in_warden_job=true descendant_exit={code} active_job_processes=0"
        );
    }

    #[test]
    fn test_build_command_line_simple() {
        let cmdline = build_command_line("node", &["index.js".to_string()]);
        let s = String::from_utf16_lossy(
            &cmdline[..cmdline
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(cmdline.len())],
        );
        assert_eq!(s, "node index.js");
    }

    #[test]
    fn test_build_command_line_spaces_in_command() {
        let cmdline = build_command_line("C:\\Program Files\\node.exe", &[]);
        let s = String::from_utf16_lossy(&cmdline[..cmdline.len() - 1]); // strip null
        assert_eq!(s, "\"C:\\Program Files\\node.exe\"");
    }

    #[test]
    fn test_build_command_line_spaces_in_args() {
        let cmdline = build_command_line("cmd", &["hello world".to_string()]);
        let s = String::from_utf16_lossy(&cmdline[..cmdline.len() - 1]);
        assert_eq!(s, "cmd \"hello world\"");
    }

    #[test]
    fn test_build_command_line_quotes_in_args() {
        let cmdline = build_command_line("echo", &["say \"hi\"".to_string()]);
        let s = String::from_utf16_lossy(&cmdline[..cmdline.len() - 1]);
        assert_eq!(s, "echo \"say \\\"hi\\\"\"");
    }

    #[test]
    fn test_build_command_line_null_terminated() {
        let cmdline = build_command_line("test", &[]);
        assert_eq!(*cmdline.last().unwrap(), 0u16);
    }

    #[test]
    fn test_build_command_line_backslash_before_quote() {
        // Arg: a\"b (characters: a, \, ", b)
        // Backslash before quote must be doubled + quote escaped
        let cmdline = build_command_line("echo", &["a\\\"b".to_string()]);
        let s = String::from_utf16_lossy(&cmdline[..cmdline.len() - 1]);
        assert_eq!(s, "echo \"a\\\\\\\"b\"");
    }

    #[test]
    fn test_build_command_line_trailing_backslash_in_quoted_arg() {
        // Arg: "hello world\" — trailing backslash in arg that needs quoting
        // Trailing backslash must be doubled before closing quote
        let cmdline = build_command_line("cmd", &["hello world\\".to_string()]);
        let s = String::from_utf16_lossy(&cmdline[..cmdline.len() - 1]);
        assert_eq!(s, "cmd \"hello world\\\\\"");
    }

    #[test]
    fn test_build_command_line_empty_arg() {
        // Empty arg must still be represented as ""
        let cmdline = build_command_line("cmd", &["".to_string()]);
        let s = String::from_utf16_lossy(&cmdline[..cmdline.len() - 1]);
        assert_eq!(s, "cmd \"\"");
    }

    #[test]
    fn test_build_command_line_multiple_trailing_backslashes() {
        // Arg: "a b\\\\" (4 trailing backslashes + space → must double to 8)
        let cmdline = build_command_line("cmd", &["a b\\\\".to_string()]);
        let s = String::from_utf16_lossy(&cmdline[..cmdline.len() - 1]);
        assert_eq!(s, "cmd \"a b\\\\\\\\\"");
    }
}

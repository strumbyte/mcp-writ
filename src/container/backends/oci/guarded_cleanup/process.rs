//! A cleanup owner may outlive its caller indefinitely. Inheriting even an
//! unrelated write handle from the caller can keep a captured CLI pipe open.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::time::Duration;
use tokio::net::windows::named_pipe::NamedPipeServer;
use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::System::JobObjects::IsProcessInJob;
use windows::Win32::System::Pipes::GetNamedPipeClientProcessId;
use windows::Win32::System::Threading::{
    CREATE_BREAKAWAY_FROM_JOB, CREATE_NO_WINDOW, CreateProcessW, GetCurrentProcess,
    GetExitCodeProcess, PROCESS_CREATION_FLAGS, PROCESS_INFORMATION, STARTUPINFOW,
    TerminateProcess, WaitForSingleObject,
};
use windows::core::{BOOL, HSTRING, PWSTR};

pub(super) struct OwnerProcess {
    handle: OwnedHandle,
    pub(super) id: u32,
}

fn in_job(process: HANDLE) -> io::Result<bool> {
    let mut member = BOOL::default();
    // SAFETY: the process and result handles are valid for the call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { IsProcessInJob(process, None, &mut member) }?;
    Ok(member.as_bool())
}

impl OwnerProcess {
    pub(super) fn launch(script: &str, independent: bool) -> io::Result<Self> {
        let shell = crate::trusted_path::system32_exe("WindowsPowerShell/v1.0/powershell.exe")
            .ok_or_else(|| io::Error::other("cannot bind system PowerShell for Docker cleanup"))?;
        let verified = shell.std_command()?;
        let program = verified.get_program();
        let path = program.to_str().ok_or(io::ErrorKind::InvalidInput)?;
        // Windows PowerShell 5.1 cannot initialize its CLR when
        // lpApplicationName spells its System32 executable with the extended
        // drive prefix. Match std::process::Command's ordinary DOS spelling
        // for this already verified and pinned local system binary.
        let application = HSTRING::from(path.strip_prefix(r"\\?\").unwrap_or(path));
        let args = [
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ]
        .map(str::to_owned);
        let spawn = |flags: PROCESS_CREATION_FLAGS| -> io::Result<Self> {
            let mut line = crate::warden::build_command_line(path, &args);
            let startup = STARTUPINFOW {
                cb: size_of::<STARTUPINFOW>() as u32,
                ..Default::default()
            };
            let mut pi = PROCESS_INFORMATION::default();
            // SAFETY: the verified binary stays pinned. All pointers are live
            // for CreateProcessW and no parent handle may be inherited.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                CreateProcessW(
                    &application,
                    Some(PWSTR(line.as_mut_ptr())),
                    None,
                    None,
                    false,
                    flags,
                    None,
                    None,
                    &startup,
                    &mut pi,
                )
            }?;
            // SAFETY: a successful CreateProcessW returns two exclusively owned handles.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let handle = unsafe { OwnedHandle::from_raw_handle(pi.hProcess.0) };
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            drop(unsafe { OwnedHandle::from_raw_handle(pi.hThread.0) });
            Ok(Self {
                handle,
                id: pi.dwProcessId,
            })
        };
        // SAFETY: the current-process pseudo-handle remains valid.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let enclosed = independent && in_job(unsafe { GetCurrentProcess() })?;
        let owner = if enclosed {
            match spawn(CREATE_NO_WINDOW | CREATE_BREAKAWAY_FROM_JOB) {
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => spawn(CREATE_NO_WINDOW)?,
                other => other?,
            }
        } else {
            spawn(CREATE_NO_WINDOW)?
        };
        if independent {
            match in_job(owner.raw()) {
                Ok(false) => {}
                result => {
                    let _ = owner.start_kill();
                    result?;
                    return Err(io::Error::other(
                        "Docker cleanup owner is still contained by a Windows Job",
                    ));
                }
            }
        }
        Ok(owner)
    }

    pub(super) fn raw(&self) -> HANDLE {
        HANDLE(self.handle.as_raw_handle())
    }

    pub(super) fn verify_peer(&self, channel: &NamedPipeServer) -> io::Result<()> {
        let mut peer = 0;
        // SAFETY: the server is connected and owns the handle for the entire call.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { GetNamedPipeClientProcessId(HANDLE(channel.as_raw_handle()), &mut peer) }?;
        if peer != self.id {
            return Err(io::Error::other("unexpected Docker cleanup pipe client"));
        }
        Ok(())
    }

    pub(super) fn try_wait(&self) -> io::Result<Option<u32>> {
        // SAFETY: the duplicated process handle stays live through both calls.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        match unsafe { WaitForSingleObject(self.raw(), 0) } {
            WAIT_TIMEOUT => Ok(None),
            WAIT_OBJECT_0 => {
                let mut code = 0;
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                unsafe { GetExitCodeProcess(self.raw(), &mut code) }?;
                Ok(Some(code))
            }
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub(super) async fn wait(&self) -> io::Result<u32> {
        loop {
            if let Some(code) = self.try_wait()? {
                return Ok(code);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    pub(super) fn start_kill(&self) -> io::Result<()> {
        // SAFETY: this handle identifies the helper created by launch.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { TerminateProcess(self.raw(), 1) }?;
        Ok(())
    }

    pub(super) fn cancel_before_create(&self) {
        let _ = self.start_kill();
        // Termination is asynchronous. Let Windows close the duplicated pins
        // before returning a definitive no-submit result to a retrying caller.
        // SAFETY: the helper process handle remains owned for this bounded wait.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { WaitForSingleObject(self.raw(), 1000) };
    }
}

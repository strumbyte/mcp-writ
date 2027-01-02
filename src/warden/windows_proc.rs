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
use windows::Win32::System::Console::GetConsoleCP;
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicAccountingInformation,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject,
};
use windows::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DETACHED_PROCESS,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, GetProcessId,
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

mod child;
mod spawn;

pub(super) use spawn::{spawn_inner_psec, spawn_unsandboxed};

/// Custom child process wrapper for Windows AppContainer sandboxes.
///
/// `std::process::Child` cannot be constructed from raw handles in stable Rust,
/// so this type provides equivalent functionality using Win32 process handles directly.
///
/// # Ownership
///
/// This struct owns the process handle and pipe handles. They are closed on `Drop`.
pub struct WindowsChild {
    pub(in crate::warden) process_handle: HANDLE,
    job_handle: HANDLE,
    events: Option<OwnedHandle>,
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
    empty_confirmed: bool,
    pending: Vec<u32>,
    /// Process sequence numbers captured while the same object was still a
    /// confirmed Job member. A bare PID cannot prove that a later reopen is
    /// the same Windows process generation.
    generations: std::collections::BTreeMap<u32, u64>,
    members: std::collections::BTreeMap<u32, OwnedHandle>,
}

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

#[cfg(test)]
mod tests;

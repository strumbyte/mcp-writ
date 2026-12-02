//! Job PID lists contain only current members. Keep the identities reported
//! since the first assignment so a naturally departing member cannot disappear
//! between the first teardown snapshot and the wait on its process object.
use std::collections::BTreeMap;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use windows::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, WAIT_TIMEOUT};
use windows::Win32::System::IO::{
    CreateIoCompletionPort, GetQueuedCompletionStatusEx, OVERLAPPED_ENTRY,
};
use windows::Win32::System::JobObjects::{
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT, JobObjectAssociateCompletionPortInformation,
    SetInformationJobObject,
};
use windows::Win32::System::SystemServices::{
    JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS, JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT,
    JOB_OBJECT_MSG_EXIT_PROCESS, JOB_OBJECT_MSG_NEW_PROCESS,
};

pub(super) fn associate(job: HANDLE) -> io::Result<OwnedHandle> {
    // SAFETY: the port and Job are owned here and the Job has no members yet.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let handle = CreateIoCompletionPort(INVALID_HANDLE_VALUE, None, 0, u32::MAX)
            .map_err(super::win32_to_io)?;
        let port = OwnedHandle::from_raw_handle(handle.0);
        let association = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
            CompletionKey: std::ptr::null_mut(),
            CompletionPort: handle,
        };
        SetInformationJobObject(
            job,
            JobObjectAssociateCompletionPortInformation,
            (&association as *const JOBOBJECT_ASSOCIATE_COMPLETION_PORT).cast(),
            size_of_val(&association) as u32,
        )
        .map_err(super::win32_to_io)?;
        Ok(port)
    }
}

#[derive(Default)]
pub(super) struct History {
    pub(super) births: u64,
    pub(super) rejected: u64,
    /// Value is true when an exit notification was also received. Notification
    /// alone never replaces a wait on an accessible original process object.
    pub(super) processes: BTreeMap<u32, bool>,
}

impl History {
    pub(super) fn observe(&mut self, port: &OwnedHandle, leader: u32) -> io::Result<()> {
        let mut entries = [OVERLAPPED_ENTRY::default(); 64];
        // Bounded per poll, including when a running workload is still creating
        // children. Lifetime accounting below detects a partial notification set.
        for _ in 0..64 {
            let mut count = 0;
            // SAFETY: the port is private to the Job. The overlapped field of
            // a Job notification is a numeric PID and is never dereferenced.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let result = unsafe {
                GetQueuedCompletionStatusEx(
                    HANDLE(port.as_raw_handle()),
                    &mut entries,
                    &mut count,
                    0,
                    false,
                )
            };
            if let Err(e) = result {
                let e = super::win32_to_io(e);
                if e.raw_os_error() == Some(WAIT_TIMEOUT.0 as i32) {
                    break;
                }
                return Err(e);
            }
            for entry in &entries[..count as usize] {
                let pid = entry.lpOverlapped as usize as u32;
                match entry.dwNumberOfBytesTransferred {
                    JOB_OBJECT_MSG_NEW_PROCESS => {
                        self.births += 1;
                        if pid != leader {
                            self.processes.insert(pid, false);
                        }
                    }
                    JOB_OBJECT_MSG_EXIT_PROCESS | JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS
                        if pid != leader =>
                    {
                        self.processes.insert(pid, true);
                    }
                    JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT => self.rejected += 1,
                    _ => {}
                }
            }
            if (count as usize) < entries.len() {
                break;
            }
        }
        Ok(())
    }
}

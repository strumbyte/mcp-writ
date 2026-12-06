//! Windows child-process ownership and Job lifecycle.

use super::*;

/// Job-owned deferred profile revocations whose outcome has not yet reached
/// this process. The key is the live Job handle value: the handle itself is
/// retained until the deferred owner finishes, so it cannot be reused while
/// its entry is present. Presence means "not confirmed complete" — a later
/// finalization attempt must not turn the empty sandbox slot into success.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ProfileCleanupState {
    Pending,
    /// Cleanup ownership moved to the durable recovery store. This is not
    /// success, but it is terminal for this in-process retry owner.
    Recorded,
}

static PENDING_PROFILE_CLEANUPS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<usize, ProfileCleanupState>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

fn profile_cleanup_key(job: HANDLE) -> usize {
    job.0 as usize
}

fn profile_cleanup_state(job: HANDLE) -> Option<ProfileCleanupState> {
    PENDING_PROFILE_CLEANUPS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&profile_cleanup_key(job))
        .copied()
}

fn profile_cleanup_pending(job: HANDLE) -> bool {
    profile_cleanup_state(job) == Some(ProfileCleanupState::Pending)
}

fn profile_cleanup_recorded(job: HANDLE) -> bool {
    profile_cleanup_state(job) == Some(ProfileCleanupState::Recorded)
}

fn mark_profile_cleanup_pending(job: HANDLE) -> usize {
    let key = profile_cleanup_key(job);
    PENDING_PROFILE_CLEANUPS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key, ProfileCleanupState::Pending);
    key
}

pub(super) fn profile_cleanup_state_terminal(job: HANDLE) -> bool {
    profile_cleanup_recorded(job)
}

pub(super) fn clear_profile_cleanup_state(job: HANDLE) {
    PENDING_PROFILE_CLEANUPS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&profile_cleanup_key(job));
}

fn record_profile_cleanup_terminal(key: usize) {
    PENDING_PROFILE_CLEANUPS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key, ProfileCleanupState::Recorded);
}

fn clear_profile_cleanup_pending(key: usize) {
    PENDING_PROFILE_CLEANUPS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&key);
}

/// One locked view of the Job population. `Empty` means both Job accounting
/// and the live roster were empty in this sample; it is only one sample, not
/// yet a completion proof.
enum JobPopulation {
    Empty,
    Occupied(u32),
}

/// Test-only acknowledgement channel for proving that a caller actually
/// observed `kill_lock` contention. Keyed by the live Job handle value so
/// parallel tests do not observe each other's contention; tests unregister
/// through a guard even when they unwind.
#[cfg(test)]
static KILL_CONTENTION_ACKNOWLEDGMENTS: std::sync::LazyLock<
    std::sync::Mutex<
        std::collections::BTreeMap<usize, std::sync::mpsc::SyncSender<std::thread::ThreadId>>,
    >,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::BTreeMap::new()));

#[cfg(test)]
pub(super) fn register_kill_contention_acknowledgment(
    job: HANDLE,
    acknowledge: std::sync::mpsc::SyncSender<std::thread::ThreadId>,
) {
    KILL_CONTENTION_ACKNOWLEDGMENTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(job.0 as usize, acknowledge);
}

#[cfg(test)]
pub(super) fn unregister_kill_contention_acknowledgment(job: HANDLE) {
    KILL_CONTENTION_ACKNOWLEDGMENTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(&(job.0 as usize));
}

#[cfg(test)]
fn acknowledge_kill_contention(job: HANDLE) {
    let acknowledgments = KILL_CONTENTION_ACKNOWLEDGMENTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(acknowledge) = acknowledgments.get(&(job.0 as usize)) {
        // The channel is only a synchronization edge for the test. Never
        // block or fail teardown if the test has already stopped listening.
        let _ = acknowledge.try_send(std::thread::current().id());
    }
}

/// Test-only fault injection for a Job birth packet lost before the first
/// teardown observation. The filter removes only the birth side effect for
/// the registered PID; a later exit packet for that PID remains visible and
/// can exercise the retry path that must reacquire the member identity.
#[cfg(test)]
static SUPPRESSED_JOB_BIRTHS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::BTreeMap<usize, std::collections::BTreeSet<u32>>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::BTreeMap::new()));

#[cfg(test)]
pub(super) fn suppress_job_birth_for_test(job: HANDLE, pid: u32) {
    SUPPRESSED_JOB_BIRTHS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .entry(job.0 as usize)
        .or_default()
        .insert(pid);
}

#[cfg(test)]
pub(super) fn clear_job_birth_suppression_for_test(job: HANDLE) {
    SUPPRESSED_JOB_BIRTHS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(&(job.0 as usize));
}

#[cfg(test)]
fn suppress_registered_job_births(
    job: HANDLE,
    history: &mut super::history::History,
    births_before: u64,
) {
    let suppressed = SUPPRESSED_JOB_BIRTHS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let Some(pids) = suppressed.get(&(job.0 as usize)) else {
        return;
    };
    for &pid in pids {
        let Some(exited) = history.processes.get(&pid).copied() else {
            continue;
        };
        if history.births > births_before {
            history.births -= 1;
        }
        // A false entry is birth-only evidence and disappears with the
        // suppressed packet. A true entry is also exit evidence, which is
        // exactly the later observation the retry test must keep.
        if !exited {
            history.processes.remove(&pid);
        }
    }
}

impl JobTermination {
    /// Keep successful pins even when another process cannot yet be opened.
    /// `Ok(None)` is only for independently confirmed disappearance; an
    /// unconfirmed generation must be reported as an error so the observed
    /// member remains pending instead of being removed before its original
    /// process object is known to have signaled.
    pub(super) fn pin_pending(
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
        if state
            .history
            .observe(
                self.events.as_ref().expect("live child completion port"),
                leader,
            )
            .is_err()
        {
            return;
        }
        self.capture_confirmed_generations(&mut state);
        let JobTermination {
            history,
            generations,
            members,
            ..
        } = &mut *state;
        members.retain(|_, member| !Self::member_signaled(member).unwrap_or(false));
        history.processes.retain(|&pid, exited| {
            if members.contains_key(&pid) {
                return false;
            }
            let expected_generation = generations.get(&pid).copied();
            match self.pin_job_member(pid, *exited, expected_generation) {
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
        generations
            .retain(|pid, _| history.processes.contains_key(pid) && !members.contains_key(pid));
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

    pub(super) fn try_kill(&self) -> std::io::Result<()> {
        let mut terminated = match self.kill_lock.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                #[cfg(test)]
                acknowledge_kill_contention(self.job_handle);
                return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
            }
        };
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            if !self.job_handle.is_invalid() {
                let inspected = self.prepare_termination(&mut terminated);
                // A failed snapshot must not leave the workload running, and a
                // process whose association completes after an earlier terminate
                // request must not survive merely because that request already
                // landed. Reissue the termination on every cleanup retry; the
                // operation is idempotent for already-terminated members.
                let kill = TerminateJobObject(self.job_handle, 1).map_err(win32_to_io);
                if kill.is_ok() {
                    terminated.terminated = true;
                    terminated.sealed_termination = terminated.roster_obtained;
                }
                return inspected.and(kill);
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
        #[cfg(test)]
        let births_before = state.history.births;
        state.history.observe(
            self.events.as_ref().expect("live child completion port"),
            leader,
        )?;
        #[cfg(test)]
        suppress_registered_job_births(self.job_handle, &mut state.history, births_before);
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
        // Capture process generations before TerminateJobObject runs. Once a
        // member has exited and its PID can be recycled, no later OpenProcess
        // can retroactively prove which generation the PID named.
        self.capture_confirmed_generations(state);
        let observations = std::mem::take(&mut state.history.processes);
        let terminated = state.sealed_termination;
        let generations = state.generations.clone();
        let result = state.pin_pending(|pid| {
            self.pin_job_member(
                pid,
                terminated || observations.get(&pid) == Some(&true),
                generations.get(&pid).copied(),
            )
        });
        // Preserve exit evidence for any member that is still inaccessible.
        state.history.processes.extend(
            state
                .pending
                .iter()
                .filter_map(|pid| observations.get(pid).map(|exited| (*pid, *exited))),
        );
        state
            .generations
            .retain(|pid, _| state.pending.contains(pid) && !state.members.contains_key(pid));
        result
    }

    pub(super) fn close_job_admission(&self) -> std::io::Result<()> {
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

    pub(super) fn job_member_ids(&self) -> std::io::Result<Vec<u32>> {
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

    /// Query the per-boot process generation. Unlike a PID, this sequence
    /// number is not recycled, so a later reopen can be tied back to a
    /// generation captured while the object was still a confirmed Job member.
    pub(super) fn process_sequence_number(process: HANDLE) -> std::io::Result<u64> {
        use windows::Wdk::System::Threading::{NtQueryInformationProcess, PROCESSINFOCLASS};
        use windows::Win32::Foundation::RtlNtStatusToDosError;
        const PROCESS_SEQUENCE_NUMBER: PROCESSINFOCLASS = PROCESSINFOCLASS(92);
        let mut sequence = 0u64;
        // SAFETY: the process handle is live for the query and the output
        // points at initialized, writable storage of the documented size.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let status = unsafe {
            NtQueryInformationProcess(
                process,
                PROCESS_SEQUENCE_NUMBER,
                (&mut sequence as *mut u64).cast(),
                size_of::<u64>() as u32,
                std::ptr::null_mut(),
            )
        };
        if status.is_ok() {
            Ok(sequence)
        } else {
            // SAFETY: the status value was just returned by the kernel query.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let dos_error = unsafe { RtlNtStatusToDosError(status) };
            Err(std::io::Error::from_raw_os_error(dos_error as i32))
        }
    }

    /// Capture a PID's generation only when the opened object is still a
    /// member of this Job. An unconfirmed reopen proves nothing because the
    /// PID may already have been recycled outside the Job.
    pub(super) fn confirmed_member_generation(&self, pid: u32) -> std::io::Result<Option<u64>> {
        use windows::Win32::Foundation::ERROR_INVALID_PARAMETER;
        use windows::Win32::System::JobObjects::IsProcessInJob;
        use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
        // SAFETY: the opened object stays alive through both kernel queries.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let handle = match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                Ok(handle) => handle,
                Err(e)
                    if e.code()
                        == windows::core::HRESULT::from_win32(ERROR_INVALID_PARAMETER.0) =>
                {
                    return Ok(None);
                }
                Err(e) => return Err(win32_to_io(e)),
            };
            let _owned = OwnedHandle::from_raw_handle(handle.0);
            let mut member = windows::core::BOOL::default();
            IsProcessInJob(handle, Some(self.job_handle), &mut member).map_err(win32_to_io)?;
            if !member.as_bool() {
                return Ok(None);
            }
            Self::process_sequence_number(handle).map(Some)
        }
    }

    /// Best-effort generation capture. Failure simply leaves no generation
    /// evidence; acceptance below then refuses to rely on exit evidence alone.
    fn capture_confirmed_generations(&self, state: &mut JobTermination) {
        let candidates: std::collections::BTreeSet<u32> = state
            .pending
            .iter()
            .chain(state.history.processes.keys())
            .copied()
            .filter(|pid| !state.members.contains_key(pid) && !state.generations.contains_key(pid))
            .collect();
        for pid in candidates {
            if let Ok(Some(sequence)) = self.confirmed_member_generation(pid) {
                state.generations.insert(pid, sequence);
            }
        }
    }

    pub(super) fn pin_job_member(
        &self,
        pid: u32,
        termination_observed: bool,
        expected_generation: Option<u64>,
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
            // An exited process can already have left the Job roster when its
            // completion packet is observed. The packet still does not identify
            // this reopened object: PID reuse can make it name a different,
            // live process generation. Retain an already-confirmed member, or
            // a terminating object whose non-recycled sequence number matches
            // evidence captured while that generation was still in the Job.
            let original_terminating = match (termination_observed, expected_generation) {
                (true, Some(expected)) if !member.as_bool() => {
                    Self::process_sequence_number(handle)? == expected
                }
                _ => false,
            };
            if member.as_bool() || original_terminating {
                Ok(Some(owned))
            } else {
                // Do not treat this reopen as proof of departure. Windows
                // provides no supported ordering guarantee between removal
                // from the Job and signaling of the original process object,
                // and PID reuse can make this handle belong to a different
                // generation. Keep the observed member pending instead of
                // dropping it from cleanup accounting.
                Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    format!("process {pid} left the Job before its generation could be confirmed"),
                ))
            }
        }
    }

    /// A failed open alone cannot distinguish a departed process from an
    /// inspection error. Confirm disappearance independently of Job accounting.
    pub(super) fn system_contains_pid(pid: u32) -> std::io::Result<bool> {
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
    pub(super) fn job_accounting_count(&self) -> std::io::Result<u32> {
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

    fn try_lock_termination(&self) -> std::io::Result<std::sync::MutexGuard<'_, JobTermination>> {
        match self.kill_lock.try_lock() {
            Ok(guard) => Ok(guard),
            Err(std::sync::TryLockError::Poisoned(e)) => Ok(e.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => Err(std::io::ErrorKind::WouldBlock.into()),
        }
    }

    /// Take one population sample with `kill_lock` already held. An empty
    /// result is only that sample: callers decide how many independent empty
    /// samples constitute their own completion proof.
    fn job_population_sample_locked(
        &self,
        terminated: &mut JobTermination,
    ) -> std::io::Result<JobPopulation> {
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
        if remaining != 0 {
            return Ok(JobPopulation::Occupied(remaining));
        }
        if !terminated.sealed_termination {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        if !self.job_member_ids()?.is_empty() {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        Ok(JobPopulation::Empty)
    }

    /// Take one population sample without consuming the Job-local shared
    /// confirmation. Finalizers use this to build a proof that is local to
    /// the finalizer. The sample still maintains the older shared probe used
    /// by `active_job_processes`: empty arms it, while an error or observed
    /// population invalidates it fail-closed.
    fn job_population_sample(&self) -> std::io::Result<JobPopulation> {
        let mut terminated = self.try_lock_termination()?;
        let sample = self.job_population_sample_locked(&mut terminated);
        terminated.empty_confirmed = matches!(&sample, Ok(JobPopulation::Empty));
        sample
    }

    /// Require signaled handles for every observed member, then confirm an
    /// empty Job through two independent views rather than zero accounting
    /// alone. Admission is sealed before the first sample; a sample that is
    /// empty in both the accounting and the live roster only arms the proof,
    /// and the next cleanup retry must observe the same empty state before
    /// success. This covers a member whose birth or exit completion packet
    /// was lost without trusting one point-in-time counter. Retained handles
    /// still dominate both views, so a signaled process object remains a
    /// separate requirement.
    pub fn active_job_processes(&self) -> std::io::Result<u32> {
        let mut terminated = self.try_lock_termination()?;
        match self.job_population_sample_locked(&mut terminated) {
            Err(error) => {
                terminated.empty_confirmed = false;
                Err(error)
            }
            Ok(JobPopulation::Occupied(remaining)) => {
                terminated.empty_confirmed = false;
                Ok(remaining)
            }
            Ok(JobPopulation::Empty) => {
                if !terminated.empty_confirmed {
                    terminated.empty_confirmed = true;
                    return Err(std::io::ErrorKind::WouldBlock.into());
                }
                Ok(0)
            }
        }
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
            super::super::child::RunningChildInner::Windows(child) => Some(child.clone()),
            super::super::child::RunningChildInner::Tokio(_) => None,
        };
        async move {
            let Some(child) = child else { return Ok(()) };
            tokio::task::spawn_blocking(super::super::cleanup_executor::owned_work(move || {
                let result = child.finish_sandbox();
                if result.is_err() {
                    // Register recovery before this blocking attempt returns:
                    // once spawn_blocking starts it cannot be cancelled with
                    // the awaiting publisher, so cancellation cannot strand an
                    // already-observed cleanup failure. The retry owner holds
                    // its own Arc rather than depending on output relaying or
                    // the session object dropping last.
                    let retry = child.clone();
                    super::super::cleanup_executor::defer_windows_cleanup_task(async move {
                        loop {
                            let attempt = retry.clone();
                            let finished = tokio::task::spawn_blocking(
                                super::super::cleanup_executor::owned_work(move || {
                                    attempt.finish_sandbox()
                                }),
                            )
                            .await;
                            if matches!(finished, Ok(Ok(())))
                                || profile_cleanup_recorded(retry.job_handle)
                            {
                                break;
                            }
                            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                        }
                    });
                }
                result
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
        // Windows documents no barrier that drains an association already in
        // progress when ActiveProcessLimit is lowered. The PID roster is only
        // a point-in-time view, so one roster sample cannot prove that such an
        // association did not commit just afterwards. Job accounting is the
        // independent view: Windows documents that the active-process count
        // increments when an association is attempted, so an attempt still
        // charged to the Job is not invisible merely because the roster query
        // missed it. Because the exact kernel ordering is still not a
        // documented drain, one empty pair is never accepted; finalization
        // requires a quiet window of at least three empty samples spanning 25
        // milliseconds, and try_kill reissues termination on every pass. The
        // window is still defense-in-depth rather than a documented proof for
        // every ordering: Win32 exposes no stronger barrier while untrusted
        // in-Job creators can start inheriting children.
        //
        // The quiet-window state is deliberately local to this finalizer. A
        // concurrent finalizer can observe a live member, invalidate the
        // shared proof, and re-arm it while this finalizer is asleep. Combining
        // that new shared confirmation with this finalizer's older timestamp
        // would certify a window that contained the live member; each
        // finalizer therefore consumes only empty samples it observed itself.
        let mut first_empty: Option<std::time::Instant> = None;
        let mut empty_samples = 0u32;
        loop {
            // Close admission before accepting even an initially empty Job.
            let sample = self.try_kill().and_then(|()| {
                self.job_population_sample()
                    .map(|population| match population {
                        JobPopulation::Empty => 0,
                        JobPopulation::Occupied(remaining) => remaining,
                    })
            });
            match sample {
                Ok(0) => {
                    empty_samples += 1;
                    let first = first_empty.get_or_insert_with(std::time::Instant::now);
                    if empty_samples >= 3 && first.elapsed() >= std::time::Duration::from_millis(25)
                    {
                        return Ok(());
                    }
                }
                _ => {
                    first_empty = None;
                    empty_samples = 0;
                }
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
        if profile_cleanup_pending(self.job_handle) {
            return Err(
                "filesystem grant cleanup is still pending in the deferred retry owner".to_owned(),
            );
        }
        if profile_cleanup_recorded(self.job_handle) {
            return Err(
                "filesystem grant cleanup is unresolved and durably recorded for the next host invocation"
                    .to_owned(),
            );
        }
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
                    // The Job is already confirmed empty at this point, so the
                    // child no longer needs to pin the whole profile object.
                    // Move name/SID/remaining grant pins to the profile cleanup
                    // owner, whose retry loop can durably record an obstruction;
                    // a Job termination failure, by contrast, keeps the child
                    // owner because only that owner can finish the tree first.
                    let error = details.join("; ");
                    let cleanup = profile.take_deferred_cleanup();
                    drop(sandbox.take());
                    let key = mark_profile_cleanup_pending(self.job_handle);
                    super::super::cleanup_executor::defer_windows_cleanup(move || {
                        if cleanup() {
                            clear_profile_cleanup_pending(key);
                        } else {
                            // A false return means the obstruction was durably
                            // recorded and the profile owner no longer exists in
                            // this process. Publish that terminal handoff: a
                            // later finalizer still cannot report success, but
                            // the child retry owner can stop instead of holding
                            // the Job and process handles forever.
                            record_profile_cleanup_terminal(key);
                        }
                    });
                    return Err(format!(
                        "{error}; cleanup transferred for retry; do not report complete"
                    ));
                }
            }
        }
        drop(sandbox.take());
        Ok(())
    }
}

impl Drop for WindowsChild {
    fn drop(&mut self) {
        if self.process_handle.is_invalid() && self.job_handle.is_invalid() {
            return;
        }
        // Move the complete owner, not a projection of it. The deferred worker
        // can then use finish_job()/finish_sandbox() themselves: termination is
        // retried, completion-port history is drained, retained member handles
        // must signal, and zero Job accounting alone is never accepted as proof.
        let owner = WindowsChild {
            process_handle: std::mem::take(&mut self.process_handle),
            job_handle: std::mem::take(&mut self.job_handle),
            events: self.events.take(),
            stdin: self.stdin.take(),
            stdout: self.stdout.take(),
            sandbox: std::mem::replace(&mut self.sandbox, std::sync::Mutex::new(None)),
            _psec_env: self._psec_env.take(),
            kill_lock: std::mem::take(&mut self.kill_lock),
        };
        // Preserve the prompt termination request Drop used to make, but keep
        // ownership when that request cannot immediately prove completion.
        // try_kill is non-blocking; finish_job in the deferred owner retries
        // it and applies the strict tree-confirmation rules.
        let _ = owner.try_kill();
        super::spawn::defer_child_teardown(owner);
    }
}

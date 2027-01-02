use super::spawn::terminate_suspended_child;
use super::*;

/// Decode the complete command-line payload after proving that the vector
/// has exactly one terminator and that the terminator is its final code unit.
fn command_line_payload(cmdline: &[u16]) -> String {
    assert!(
        cmdline.ends_with(&[0]),
        "command line must end in the single UTF-16 terminator"
    );
    let payload = &cmdline[..cmdline.len() - 1];
    assert!(
        !payload.contains(&0),
        "command-line payload contains an interior UTF-16 NUL"
    );
    String::from_utf16(payload).expect("command line must be well-formed UTF-16")
}

/// Own a fixture process together with a termination-capable clone of its
/// original handle. `std::process::Child` drop only closes that handle; this
/// guard actively terminates and waits during assertion/unwind cleanup.
struct SuspendedProcessGuard {
    child: std::process::Child,
    terminate: Option<OwnedHandle>,
}

impl SuspendedProcessGuard {
    fn own(mut child: std::process::Child) -> Self {
        use std::os::windows::io::AsHandle;
        let terminate = match child.as_handle().try_clone_to_owned() {
            Ok(terminate) => terminate,
            Err(error) => {
                let kill = child.kill();
                if kill.is_ok() {
                    let _ = child.wait();
                }
                panic!("clone termination-capable fixture handle: {error}; cleanup kill: {kill:?}");
            }
        };
        Self {
            child,
            terminate: Some(terminate),
        }
    }

    fn spawn(command: &mut std::process::Command) -> Self {
        use std::os::windows::process::CommandExt;

        // A termination failure must be deferrable even when the fixture is
        // the first Windows cleanup user in this test process.
        super::super::cleanup_executor::prepare().expect("prepare fixture cleanup executor");
        Self::own(
            command
                .creation_flags(CREATE_SUSPENDED.0)
                .spawn()
                .expect("spawn suspended fixture process"),
        )
    }

    fn spawn_started(command: &mut std::process::Command) -> Self {
        super::super::cleanup_executor::prepare().expect("prepare fixture cleanup executor");
        Self::own(command.spawn().expect("spawn started fixture process"))
    }
}

impl std::ops::Deref for SuspendedProcessGuard {
    type Target = std::process::Child;

    fn deref(&self) -> &Self::Target {
        &self.child
    }
}

impl std::ops::DerefMut for SuspendedProcessGuard {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.child
    }
}

impl Drop for SuspendedProcessGuard {
    fn drop(&mut self) {
        let Some(terminate) = self.terminate.take() else {
            return;
        };
        match terminate_suspended_child(terminate, || || {}) {
            Ok(()) => {
                let _ = self.child.wait();
            }
            Err(error) => {
                // terminate_suspended_child keeps the termination-capable
                // handle in its deferred owner until the process object does
                // signal. Report the handoff rather than closing the handle
                // early or panicking over an already-terminating fixture.
                eprintln!("suspended fixture cleanup deferred until exit is confirmed: {error}");
            }
        }
    }
}

const CRITICAL_START_ENV: &str = "MCP_WRIT_WINDOWS_KILL_CRITICAL_START";
const CRITICAL_END_ENV: &str = "MCP_WRIT_WINDOWS_KILL_CRITICAL_END";
const CRITICAL_RELEASE_ENV: &str = "MCP_WRIT_WINDOWS_KILL_CRITICAL_RELEASE";

/// Arrive at the start barrier and wait for the parent's release. The parent
/// sets its monotonic deadline at the release instant, so the measured
/// critical section never includes worker startup or scheduling noise — and
/// no wall-clock comparison is involved anywhere.
fn critical_section_barrier() {
    if let Some(path) = std::env::var_os(CRITICAL_START_ENV) {
        std::fs::write(path, "critical").expect("mark critical section start");
    }
    if let Some(release) = std::env::var_os(CRITICAL_RELEASE_ENV) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !std::path::Path::new(&release).try_exists().unwrap_or(false) {
            assert!(
                std::time::Instant::now() < deadline,
                "parent never released the critical-section barrier"
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }
}

fn mark_critical_section_end() {
    if let Some(path) = std::env::var_os(CRITICAL_END_ENV) {
        std::fs::write(path, "done").expect("mark critical section end");
    }
}

/// Run one test in a worker process and enforce the critical deadline in the
/// parent. The in-scope receiver cannot rescue a worker that wedges before
/// sending, because `std::thread::scope` joins that worker while unwinding.
/// Output goes to files rather than pipes so a surviving fixture cannot hold
/// a pipe open and deadlock the watchdog itself.
fn run_in_isolated_test_process_with_critical_watchdog(name: &str) -> bool {
    const MARKER: &str = "MCP_WRIT_ISOLATED_LIBTEST";
    if std::env::var(MARKER).as_deref() == Ok(name) {
        return false;
    }

    let control = tempfile::tempdir().expect("watchdog control directory");
    let critical = control.path().join("critical-start");
    let critical_end = control.path().join("critical-end");
    let critical_release = control.path().join("critical-release");
    let stdout_path = control.path().join("stdout");
    let stderr_path = control.path().join("stderr");
    let stdout = std::fs::File::create(&stdout_path).expect("watchdog stdout file");
    let stderr = std::fs::File::create(&stderr_path).expect("watchdog stderr file");
    let mut command = std::process::Command::new(crate::testutil::current_test_exe());
    command
        .args(["--exact", name, "--nocapture"])
        .env(MARKER, name)
        .env(CRITICAL_START_ENV, critical.as_os_str())
        .env(CRITICAL_END_ENV, critical_end.as_os_str())
        .env(CRITICAL_RELEASE_ENV, critical_release.as_os_str())
        .stdout(std::process::Stdio::from(stdout))
        .stderr(std::process::Stdio::from(stderr));
    let mut worker = command.spawn().expect("spawn isolated test worker");

    #[derive(Clone, Copy)]
    enum WatchdogPhase {
        WaitingForCriticalStart {
            startup_deadline: std::time::Instant,
        },
        Critical {
            deadline: std::time::Instant,
        },
        CriticalEnded {
            exit_deadline: std::time::Instant,
        },
    }

    let mut phase = WatchdogPhase::WaitingForCriticalStart {
        startup_deadline: std::time::Instant::now() + std::time::Duration::from_secs(60),
    };
    let mut final_status = None;
    let timeout = loop {
        let now = std::time::Instant::now();
        match phase {
            WatchdogPhase::WaitingForCriticalStart { startup_deadline } => {
                // The startup deadline is checked before publishing the
                // release, and the critical-section clock starts when the
                // parent first observes the worker inside the section. The
                // release write is therefore part of the bounded critical
                // interval rather than extra time granted by a delayed parent.
                // The phase transition itself is what prevents a second
                // release or a later re-arm of the startup deadline.
                if now >= startup_deadline {
                    break Some("worker did not enter its critical section");
                }
                if critical.try_exists().unwrap_or(false) {
                    let release_at = std::time::Instant::now();
                    if release_at >= startup_deadline {
                        break Some("worker did not enter its critical section");
                    }
                    std::fs::write(&critical_release, "go").expect("release critical barrier");
                    phase = WatchdogPhase::Critical {
                        deadline: release_at + std::time::Duration::from_secs(6),
                    };
                } else if worker
                    .try_wait()
                    .expect("poll isolated test worker")
                    .is_some()
                {
                    break Some("worker exited before entering its critical section");
                }
            }
            WatchdogPhase::Critical { deadline } => {
                // Expiry wins over a marker first observed in the same poll:
                // an acknowledgment after the monotonic deadline is not timely.
                if now >= deadline {
                    break Some("critical section exceeded the six-second deadline");
                }
                // Once the measured section has started, process exit is not
                // success until a timely end acknowledgment has been observed.
                // Check the marker before `try_wait` so a worker that wrote it
                // and then exited is not rejected merely because this poll saw
                // the exit first.
                if critical_end.try_exists().unwrap_or(false) {
                    let acknowledged_at = std::time::Instant::now();
                    if acknowledged_at >= deadline {
                        break Some("critical section exceeded the six-second deadline");
                    }
                    phase = WatchdogPhase::CriticalEnded {
                        exit_deadline: acknowledged_at + std::time::Duration::from_secs(30),
                    };
                } else if worker
                    .try_wait()
                    .expect("poll isolated test worker")
                    .is_some()
                {
                    // The acknowledgment can land between the first marker
                    // check and process reaping. Recheck it before treating
                    // the exit as unacknowledged, but measure that recheck
                    // against the same monotonic deadline as the first read.
                    if critical_end.try_exists().unwrap_or(false) {
                        let acknowledged_at = std::time::Instant::now();
                        if acknowledged_at >= deadline {
                            break Some("critical section exceeded the six-second deadline");
                        }
                        phase = WatchdogPhase::CriticalEnded {
                            exit_deadline: acknowledged_at + std::time::Duration::from_secs(30),
                        };
                    } else {
                        break Some(
                            "worker exited before a timely critical-section acknowledgment",
                        );
                    }
                }
            }
            WatchdogPhase::CriticalEnded { exit_deadline } => {
                // The remainder of the test is outside the measured critical
                // section, but it still has a separate bound: a wedged worker
                // must not keep the parent watchdog alive forever.
                if now >= exit_deadline {
                    break Some("worker did not exit after its critical section");
                }
                if let Some(status) = worker.try_wait().expect("poll isolated test worker") {
                    let completed_at = std::time::Instant::now();
                    if completed_at >= exit_deadline {
                        break Some("worker did not exit after its critical section");
                    }
                    final_status = Some(status);
                    break None;
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    };

    if let Some(reason) = timeout {
        // Reap only when the kill request was accepted. A failed kill can
        // leave the worker live — this watchdog thread IS the outer
        // deadline, and chaining an unbounded wait behind it would re-create
        // the exact hang the watchdog exists to bound. In the failure case
        // the panic below exits the test process, which orphans rather than
        // joins the worker.
        let mut termination = String::new();
        if worker.kill().is_ok() {
            let kill_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                if worker
                    .try_wait()
                    .expect("poll killed isolated test worker")
                    .is_some()
                {
                    break;
                }
                if std::time::Instant::now() >= kill_deadline {
                    termination = "; worker was not terminated".to_string();
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
        let stdout_bytes = std::fs::read(&stdout_path).unwrap_or_default();
        let stderr_bytes = std::fs::read(&stderr_path).unwrap_or_default();
        let stdout = String::from_utf8_lossy(&stdout_bytes);
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        panic!(
            "{name}: watchdog killed isolated worker: {reason}{termination}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }

    let status = final_status.expect("worker exit status");
    let stdout_bytes = std::fs::read(&stdout_path).unwrap_or_default();
    let stderr_bytes = std::fs::read(&stderr_path).unwrap_or_default();
    let stdout = String::from_utf8_lossy(&stdout_bytes);
    let stderr = String::from_utf8_lossy(&stderr_bytes);
    assert!(
        status.success() && stdout.contains("1 passed"),
        "{name}: isolated worker failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    true
}

fn install_kill_contention_acknowledgment(
    child: &WindowsChild,
) -> (
    std::sync::mpsc::Receiver<std::thread::ThreadId>,
    KillContentionAcknowledgment,
) {
    let (acknowledge, observed) = std::sync::mpsc::sync_channel(1);
    super::child::register_kill_contention_acknowledgment(child.job_handle, acknowledge);
    (observed, KillContentionAcknowledgment(child.job_handle))
}

struct KillContentionAcknowledgment(HANDLE);

impl Drop for KillContentionAcknowledgment {
    fn drop(&mut self) {
        super::child::unregister_kill_contention_acknowledgment(self.0);
    }
}

fn suppress_job_birth(child: &WindowsChild, pid: u32) -> JobBirthSuppression {
    super::child::suppress_job_birth_for_test(child.job_handle, pid);
    JobBirthSuppression(child.job_handle)
}

struct JobBirthSuppression(HANDLE);

impl Drop for JobBirthSuppression {
    fn drop(&mut self) {
        super::child::clear_job_birth_suppression_for_test(self.0);
    }
}

#[test]
fn suspended_cleanup_signals_independent_handle_before_return() {
    use std::os::windows::io::AsHandle;
    let cmd = crate::trusted_path::system32_path("cmd.exe").unwrap();
    let mut command = std::process::Command::new(cmd);
    command.args(["/d", "/c", "exit", "0"]);
    let mut child = SuspendedProcessGuard::spawn(&mut command);
    let owned = child.as_handle().try_clone_to_owned().unwrap();
    terminate_suspended_child(owned, || || {}).unwrap();
    assert_eq!(
        child.try_wait().unwrap().expect("must be signaled").code(),
        Some(1)
    );
}

#[tokio::test]
async fn suspended_cleanup_failure_defers_cli_exit_until_the_process_signals() {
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
    let mut command = std::process::Command::new(cmd);
    command.args(["/d", "/c", "exit", "0"]);
    let mut child = SuspendedProcessGuard::spawn(&mut command);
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
    use windows::Win32::Security::{ACL, ACL_REVISION, DACL_SECURITY_INFORMATION, InitializeAcl};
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
        let mut command = std::process::Command::new(&sort);
        let candidate = SuspendedProcessGuard::spawn(&mut command);
        let candidate_pid = candidate.id();
        let independent = candidate.as_handle().try_clone_to_owned().unwrap();
        let candidate = std::sync::Mutex::new(Some(candidate));
        let start = Barrier::new(2);
        let (tx, rx) = sync_channel(1);
        let (late, release) = sync_channel(1);
        let input = leader.stdin.take();
        let (associated, finished, observed, leader_exit) = std::thread::scope(|scope| {
            // Move the release sender into the scoped coordinator. If that
            // coordinator panics before the normal send, unwinding drops this
            // owner and the assignment worker observes a disconnect instead
            // of waiting forever while `scope` tries to join it.
            let late = late;
            let job = &leader;
            let start_ref = &start;
            let candidate_ref = &candidate;
            let assignment = scope.spawn(move || {
                start_ref.wait();
                if round == 23 && release.recv().is_err() {
                    if let Some(mut rejected) = candidate_ref.lock().unwrap().take() {
                        let _ = rejected.kill();
                        let _ = rejected.wait();
                    }
                    return Ok(());
                }
                // SAFETY: both fixture handles stay owned through assignment.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                let result = unsafe {
                    AssignProcessToJobObject(job.job_handle, HANDLE(independent.as_raw_handle()))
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
                .map(|candidate| candidate.try_wait())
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
            OwnedHandle::from_raw_handle(OpenProcess(PROCESS_SYNCHRONIZE, false, pid).unwrap().0)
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
    use windows::Win32::Foundation::CompareObjectHandles;
    let sort = crate::trusted_path::system32_path("sort.exe").unwrap();
    let job = spawn_unsandboxed(
        Some(&sort),
        sort.to_str().unwrap(),
        &[],
        &Default::default(),
    )
    .unwrap();
    let mut command = std::process::Command::new(&sort);
    let mut descendant = SuspendedProcessGuard::spawn(&mut command);
    let original = HANDLE(descendant.as_raw_handle());
    // SAFETY: the fixture owns this suspended process and the Job.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { AssignProcessToJobObject(job.job_handle, original) }.unwrap();
    job.close_job_admission().unwrap();
    // Inject an empty first roster. The membership packet from the real
    // assignment must still pin this particular unsignaled process object.
    job.kill_lock.lock().unwrap().roster_obtained = true;
    job.finish_job().unwrap();
    let state = job.kill_lock.lock().unwrap();
    let retained = &state.members[&descendant.id()];
    // SAFETY: both independent handles remain live for comparison and wait.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        assert!(CompareObjectHandles(original, HANDLE(retained.as_raw_handle())).as_bool());
        assert_eq!(WaitForSingleObject(original, 0), WAIT_OBJECT_0);
    }
    drop(state);
    descendant.wait().unwrap();
}

#[test]
fn missing_job_birth_exit_evidence_does_not_pin_an_unconfirmed_process() {
    if crate::testutil::run_in_isolated_test_process(
        "warden::windows_proc::tests::missing_job_birth_exit_evidence_does_not_pin_an_unconfirmed_process",
    ) {
        return;
    }
    let sort = crate::trusted_path::system32_path("sort.exe").unwrap();
    let job = spawn_unsandboxed(
        Some(&sort),
        sort.to_str().unwrap(),
        &[],
        &Default::default(),
    )
    .unwrap();
    let mut command = std::process::Command::new(&sort);
    command.stdin(std::process::Stdio::piped());
    let mut descendant = SuspendedProcessGuard::spawn_started(&mut command);
    let descendant_pid = descendant.id();
    let original = HANDLE(descendant.as_raw_handle());
    // SAFETY: the fixture owns this started process and the Job.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { AssignProcessToJobObject(job.job_handle, original) }.unwrap();
    job.close_job_admission().unwrap();
    drop(descendant.stdin.take());
    descendant.wait().unwrap();
    // Inject an incomplete first roster and suppress the birth side effect.
    // The remaining exit packet proves that some generation of this PID left
    // the Job, but it cannot prove that a later OpenProcess reacquired that
    // same generation rather than a recycled PID outside the Job.
    job.kill_lock.lock().unwrap().roster_obtained = true;
    let _suppressed_birth = suppress_job_birth(&job, descendant_pid);

    job.finish_job().unwrap();
    // SAFETY: the fixture guard still owns the original process object.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    assert_eq!(
        unsafe { WaitForSingleObject(original, 0) },
        WAIT_OBJECT_0,
        "the fixture descendant itself must have exited"
    );
    let state = job.kill_lock.lock().unwrap();
    if let Some(retained) = state.members.get(&descendant_pid) {
        // Retention is race-dependent here: a still-associated object may be
        // confirmed directly, while an already-disassociated one needs the
        // member-confirmed generation captured before termination. Either way
        // it must be this fixture's original object, never merely the same PID.
        // SAFETY: both independent handles remain live for comparison.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            assert!(
                windows::Win32::Foundation::CompareObjectHandles(
                    original,
                    HANDLE(retained.as_raw_handle())
                )
                .as_bool()
            );
        }
    }
    assert!(state.pending.is_empty());
}

#[test]
fn exit_evidence_does_not_pin_a_nonmember_process_generation() {
    let sort = crate::trusted_path::system32_path("sort.exe").unwrap();
    let job = spawn_unsandboxed(
        Some(&sort),
        sort.to_str().unwrap(),
        &[],
        &Default::default(),
    )
    .unwrap();
    let mut command = std::process::Command::new(&sort);
    let candidate = SuspendedProcessGuard::spawn(&mut command);
    // This is the PID-reuse shape in its starkest form: exit evidence names
    // the numeric PID, but the object opened for it was never the Job member
    // whose exit was observed. Without member-confirmed generation evidence
    // the handle must be dropped rather than retained as a false positive.
    let error = job.pin_job_member(candidate.id(), true, None).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    assert!(
        job.pin_job_member(candidate.id(), true, Some(u64::MAX))
            .unwrap()
            .is_none(),
        "a confirmed generation mismatch retires the stale exit observation"
    );
    let mut state = JobTermination {
        pending: vec![candidate.id()],
        ..Default::default()
    };
    let result = state.pin_pending(|pid| job.pin_job_member(pid, true, None));
    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    assert_eq!(state.pending, [candidate.id()]);
    assert!(!state.members.contains_key(&candidate.id()));
    state
        .pin_pending(|pid| job.pin_job_member(pid, true, Some(u64::MAX)))
        .unwrap();
    assert!(state.pending.is_empty());
    assert!(!state.members.contains_key(&candidate.id()));
}

#[test]
fn member_generation_capture_matches_the_opened_process_object() {
    let sort = crate::trusted_path::system32_path("sort.exe").unwrap();
    let job = spawn_unsandboxed(
        Some(&sort),
        sort.to_str().unwrap(),
        &[],
        &Default::default(),
    )
    .unwrap();
    let mut command = std::process::Command::new(&sort);
    let candidate = SuspendedProcessGuard::spawn(&mut command);
    let process = HANDLE(candidate.as_raw_handle());
    // SAFETY: the fixture owns this suspended process and the Job.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { AssignProcessToJobObject(job.job_handle, process) }.unwrap();
    let captured = job
        .confirmed_member_generation(candidate.id())
        .unwrap()
        .expect("a live assigned member must yield generation evidence");
    let direct = WindowsChild::process_sequence_number(process).unwrap();
    assert_eq!(captured, direct);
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
    // The process handle is signaled shortly before the Job's count drops.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while job.job_accounting_count().unwrap() != 0 {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(
        job.active_job_processes().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    job.finish_job().unwrap();
    assert_eq!(job.active_job_processes().unwrap(), 0);
    // A missing birth packet cannot strand cleanup once admission is sealed:
    // the retry must independently confirm empty accounting and an empty live
    // roster. The first post-mutation sample only arms that proof.
    job.kill_lock.lock().unwrap().history.processes.clear();
    job.kill_lock.lock().unwrap().empty_confirmed = false;
    assert_eq!(
        job.active_job_processes().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    job.finish_job().unwrap();
    assert_eq!(job.active_job_processes().unwrap(), 0);
}

#[test]
fn finish_job_recovers_after_a_member_handle_was_inaccessible() {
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
    let mut command = std::process::Command::new(&sort);
    let mut candidate = SuspendedProcessGuard::spawn(&mut command);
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
            .observe(job.events.as_ref().unwrap(), job.id().unwrap())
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
    // The completion-port exit bit alone does not clear this pending PID:
    // `pin_job_member` treats ACCESS_DENIED as departure only after the PID
    // has disappeared independently of both the process enum and Job roster.
    // Release the original fixture handles before finalization so that
    // disappearance evidence can become true instead of requiring a reopen.
    drop(candidate);
    job.finish_sandbox().unwrap();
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
    use std::sync::mpsc::sync_channel;
    use std::time::Duration;

    if run_in_isolated_test_process_with_critical_watchdog(
        "warden::windows_proc::tests::concurrent_kill_waits_for_job_termination",
    ) {
        return;
    }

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
    let (contention_observed, contention_ack) = install_kill_contention_acknowledgment(&child);
    std::thread::scope(|scope| {
        let (done_tx, done) = sync_channel(1);
        let child = &child;
        scope.spawn(move || {
            done_tx.send(child.kill()).unwrap();
        });
        contention_observed
            .recv_timeout(Duration::from_secs(5))
            .expect("kill worker must observe kill_lock contention");
        assert!(
            matches!(done.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty)),
            "kill completed before the contending lock was released"
        );
        drop(contention_ack);
        // The measured critical section starts when the parent releases the
        // barrier — the parent sets its monotonic deadline at that same
        // instant. A worker that remains blocked cannot hold `scope` hostage
        // and hide the deadline failure.
        critical_section_barrier();
        drop(held);
        done.recv_timeout(Duration::from_secs(6))
            .expect("Job kill deadline")
            .unwrap();
        mark_critical_section_end();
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

    if !crate::testutil::require_appcontainer() {
        return;
    }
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
        connect_proxy: None,
    };
    // The competing owner releases the lock without terminating the Job.
    // Finalization must retry and then observe the descendant exit.
    let contender = native.clone();
    let (ready, held) = std::sync::mpsc::sync_channel(0);
    let (release, released) = std::sync::mpsc::sync_channel(0);
    let holder = std::thread::spawn(move || {
        let _lock = contender.kill_lock.lock().unwrap();
        ready.send(()).unwrap();
        released.recv().unwrap();
    });
    held.recv().unwrap();
    let (contention_observed, contention_ack) = install_kill_contention_acknowledgment(&native);
    let first = tokio::spawn(session.finish_windows_sandbox());
    let retry = tokio::spawn(session.finish_windows_sandbox());
    let acknowledgement = tokio::task::spawn_blocking(move || {
        // A finalizer can retry its lock acquisition and acknowledge twice;
        // duplicates are not evidence the other finalizer ever arrived.
        // Collect until two distinct worker threads have reported in.
        let first = contention_observed.recv()?;
        loop {
            let second = contention_observed.recv()?;
            if second != first {
                return Ok::<_, std::sync::mpsc::RecvError>((first, second));
            }
        }
    });
    let (first_ack, second_ack) =
        tokio::time::timeout(std::time::Duration::from_secs(5), acknowledgement)
            .await
            .expect("both finalizers must observe kill_lock contention")
            .expect("join contention acknowledgement")
            .expect("contention acknowledgement channel");
    assert_ne!(
        first_ack, second_ack,
        "each finalizer must independently reach the contended Job lock"
    );
    assert!(
        !first.is_finished() && !retry.is_finished(),
        "a finalizer completed while the contending Job lock was still held"
    );
    drop(contention_ack);
    release.send(()).unwrap();
    first
        .await
        .expect("join product Job teardown")
        .expect("product Job teardown");
    retry
        .await
        .expect("join concurrent teardown")
        .expect("concurrent teardown reuses the termination request");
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
    let s = command_line_payload(&cmdline);
    assert_eq!(s, "node index.js");
}

#[test]
fn test_build_command_line_spaces_in_command() {
    let cmdline = build_command_line("C:\\Program Files\\node.exe", &[]);
    let s = command_line_payload(&cmdline);
    assert_eq!(s, "\"C:\\Program Files\\node.exe\"");
}

#[test]
fn test_build_command_line_spaces_in_args() {
    let cmdline = build_command_line("cmd", &["hello world".to_string()]);
    let s = command_line_payload(&cmdline);
    assert_eq!(s, "cmd \"hello world\"");
}

#[test]
fn test_build_command_line_quotes_in_args() {
    let cmdline = build_command_line("echo", &["say \"hi\"".to_string()]);
    let s = command_line_payload(&cmdline);
    assert_eq!(s, "echo \"say \\\"hi\\\"\"");
}

#[test]
fn test_build_command_line_null_terminated() {
    let cmdline = build_command_line("test", &[]);
    assert_eq!(command_line_payload(&cmdline), "test");
}

#[test]
fn test_build_command_line_backslash_before_quote() {
    // Arg: a\"b (characters: a, \, ", b)
    // Backslash before quote must be doubled + quote escaped
    let cmdline = build_command_line("echo", &["a\\\"b".to_string()]);
    let s = command_line_payload(&cmdline);
    assert_eq!(s, "echo \"a\\\\\\\"b\"");
}

#[test]
fn test_build_command_line_trailing_backslash_in_quoted_arg() {
    // Arg: "hello world\" — trailing backslash in arg that needs quoting
    // Trailing backslash must be doubled before closing quote
    let cmdline = build_command_line("cmd", &["hello world\\".to_string()]);
    let s = command_line_payload(&cmdline);
    assert_eq!(s, "cmd \"hello world\\\\\"");
}

#[test]
fn test_build_command_line_empty_arg() {
    // Empty arg must still be represented as ""
    let cmdline = build_command_line("cmd", &["".to_string()]);
    let s = command_line_payload(&cmdline);
    assert_eq!(s, "cmd \"\"");
}

#[test]
fn test_build_command_line_multiple_trailing_backslashes() {
    // Arg: "a b\\\\" (4 trailing backslashes + space → must double to 8)
    let cmdline = build_command_line("cmd", &["a b\\\\".to_string()]);
    let s = command_line_payload(&cmdline);
    assert_eq!(s, "cmd \"a b\\\\\\\\\"");
}

/// The string form of `sid`. The conversion result is a LocalAlloc-owned
/// buffer, freed before return.
fn sid_text(sid: windows::Win32::Security::PSID) -> String {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;

    let mut text = windows::core::PWSTR::null();
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { ConvertSidToStringSidW(sid, &mut text) }.expect("format SID");
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sid_text = unsafe { text.to_string() }.expect("SID text is UTF-16");
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let _ = LocalFree(Some(HLOCAL(text.0.cast())));
    }
    sid_text
}

/// The AppContainer SID string carried by the token of `process`, or `None`
/// when that token is not an AppContainer token at all.
fn appcontainer_sid_of(process: HANDLE) -> Option<String> {
    use windows::Win32::Security::{
        GetTokenInformation, TOKEN_APPCONTAINER_INFORMATION, TOKEN_QUERY, TokenAppContainerSid,
        TokenIsAppContainer,
    };
    use windows::Win32::System::Threading::OpenProcessToken;

    let mut token = HANDLE::default();
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }.expect("open process token");
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let _token = unsafe { OwnedHandle::from_raw_handle(token.0) };
    let mut is_appcontainer = 0u32;
    let mut returned = 0u32;
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        GetTokenInformation(
            token,
            TokenIsAppContainer,
            Some(std::ptr::from_mut(&mut is_appcontainer).cast()),
            size_of_val(&is_appcontainer) as u32,
            &mut returned,
        )
    }
    .expect("query TokenIsAppContainer");
    if is_appcontainer == 0 {
        return None;
    }
    // usize-backed storage keeps the returned structure pointer-aligned.
    let mut buf = vec![0usize; 256usize.div_ceil(size_of::<usize>())];
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        GetTokenInformation(
            token,
            TokenAppContainerSid,
            Some(buf.as_mut_ptr().cast()),
            size_of_val(buf.as_slice()) as u32,
            &mut returned,
        )
    }
    .expect("query TokenAppContainerSid");
    // SAFETY: the successful query wrote a TOKEN_APPCONTAINER_INFORMATION
    // whose SID pointer refers into `buf`, which outlives the conversion.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_APPCONTAINER_INFORMATION>()).TokenAppContainer };
    Some(sid_text(sid))
}

/// The string form of every capability SID carried by the token of
/// `process`. Capabilities the launch installs are not token groups —
/// they surface only through the `TokenCapabilities` class — so this is
/// the direct evidence they reached the launched token and were
/// inherited into a spawned descendant, evidence the loopback positive
/// control cannot give since same-package loopback bypasses the
/// capability gate.
fn token_capability_sids_of(process: HANDLE) -> Vec<String> {
    use windows::Win32::Security::{
        GetTokenInformation, SID_AND_ATTRIBUTES, TOKEN_GROUPS, TOKEN_QUERY, TokenCapabilities,
    };
    use windows::Win32::System::Threading::OpenProcessToken;

    let mut token = HANDLE::default();
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }.expect("open process token");
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let _token = unsafe { OwnedHandle::from_raw_handle(token.0) };
    let mut need = 0u32;
    // The sizing call writes the required length to `need`. A token
    // holding no capabilities answers the class with no required size:
    // the capability set is empty.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let _ = unsafe { GetTokenInformation(token, TokenCapabilities, None, 0, &mut need) };
    if need == 0 {
        return Vec::new();
    }
    // usize-backed storage keeps the returned structure pointer-aligned.
    // The answer has TOKEN_GROUPS layout.
    let mut buf = vec![0usize; (need as usize).div_ceil(size_of::<usize>())];
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        GetTokenInformation(
            token,
            TokenCapabilities,
            Some(buf.as_mut_ptr().cast()),
            need,
            &mut need,
        )
    }
    .expect("query TokenCapabilities");
    // SAFETY: the successful query wrote a TOKEN_GROUPS header whose
    // `GroupCount` entries lie contiguously past the header inside the
    // `need` bytes the kernel reported; each SID pointer refers into
    // `buf`, which outlives the conversion.
    let base = buf.as_ptr().cast::<u8>();
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let count = unsafe { (*base.cast::<TOKEN_GROUPS>()).GroupCount } as usize;
    let entries = std::mem::offset_of!(TOKEN_GROUPS, Groups);
    let stride = size_of::<SID_AND_ATTRIBUTES>();
    assert!(
        entries + count * stride <= need as usize,
        "malformed TokenCapabilities answer: {count} groups in {need} bytes"
    );
    (0..count)
        .map(|i| {
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let entry = unsafe { base.add(entries + i * stride).cast::<SID_AND_ATTRIBUTES>() };
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            sid_text(unsafe { (*entry).Sid })
        })
        .collect()
}

const LOOPBACK_CONTROL: &str = "loopback-control";

/// Launch the descendant fixture, interrogate the parked descendant's own
/// security context, then release its attempts and return its write,
/// outbound-connect, and optional listener-accept verdicts.
fn run_descendant_probe(
    policy: &crate::policy::Policy,
    image: &Path,
    target: &Path,
    outbound: &str,
) -> (String, String, Option<String>) {
    use crate::warden::windows_sandbox::spawn_sandboxed;
    use std::io::BufRead;
    use std::time::{Duration, Instant};
    use windows::Win32::System::JobObjects::IsProcessInJob;
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    };
    use windows::core::BOOL;

    let mut native = spawn_sandboxed(
        policy,
        Some(image),
        image.to_str().expect("fixture image path"),
        &[
            "parent".into(),
            target.to_str().expect("fixture target path").into(),
            outbound.into(),
        ],
        &SpawnOptions::default(),
        &mut Vec::new(),
    )
    .map_err(WinSpawnError::into_warden_error)
    .expect("launch descendant fixture in the AppContainer");
    let stdout = native.stdout.take().expect("fixture stdout");
    let (line_tx, line_rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines() {
            if line_tx.send(line).is_err() {
                break;
            }
        }
    });
    let next_line = |what: &str| {
        line_rx
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|e| panic!("fixture never reported {what}: {e}"))
            .unwrap_or_else(|e| panic!("read fixture {what}: {e}"))
    };

    let announced = next_line("its descendant");
    let pid = announced
        .strip_prefix("descendant_pid=")
        .unwrap_or_else(|| panic!("the fixture must create its descendant, got {announced:?}"))
        .parse::<u32>()
        .expect("descendant PID");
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
    // The exact-Job membership also rules out PID reuse between the
    // fixture's report and this open.
    let mut in_job = BOOL::default();
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { IsProcessInJob(handle, Some(native.job_handle), &mut in_job) }
        .expect("query the warden's Job");
    assert!(
        in_job.as_bool(),
        "a spawned descendant must stay in the warden's Job"
    );
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    assert_eq!(
        unsafe { WaitForSingleObject(handle, 0) },
        WAIT_TIMEOUT,
        "the descendant must still be parked while it is inspected"
    );
    let leader_sid = appcontainer_sid_of(native.process_handle)
        .expect("the launched workload must run under an AppContainer token");
    assert_eq!(
        appcontainer_sid_of(handle).as_deref(),
        Some(leader_sid.as_str()),
        "a spawned descendant must carry the workload's own AppContainer token"
    );
    // Capability inheritance needs direct token evidence: the loopback
    // positive control cannot observe it, since same-package loopback
    // bypasses the capability gate — and no network probe can observe an
    // over-grant either, since a private-network capability does not
    // change the TEST-NET denial. The token's capability set must equal
    // the policy's selection exactly: equality on the leader proves the
    // launch really installed SECURITY_CAPABILITIES, equality on the
    // descendant proves inheritance, and comparing the whole set —
    // including the empty selection of the contained launches — rejects
    // capabilities silently dropped and capabilities silently added.
    let mut expected_capabilities: Vec<String> =
        crate::warden::windows_profile::capabilities_for_policy(policy)
            .iter()
            .map(|name| {
                crate::warden::windows_profile::capability_sid_string(name)
                    .unwrap_or_else(|| panic!("capability {name} must have a well-known SID"))
            })
            .collect();
    expected_capabilities.sort();
    expected_capabilities.dedup();
    let mut leader_caps = token_capability_sids_of(native.process_handle);
    leader_caps.sort();
    leader_caps.dedup();
    let mut descendant_caps = token_capability_sids_of(handle);
    descendant_caps.sort();
    descendant_caps.dedup();
    assert_eq!(
        leader_caps, expected_capabilities,
        "the workload leader must carry exactly the policy's capabilities"
    );
    assert_eq!(
        descendant_caps, expected_capabilities,
        "a spawned descendant must inherit exactly the policy's capabilities"
    );

    drop(native.stdin.take()); // EOF releases the descendant's attempts.
    let verdict = next_line("the descendant's write verdict");
    let net_verdict = next_line("the descendant's outbound verdict");
    let control_verdict =
        (outbound == LOOPBACK_CONTROL).then(|| next_line("the control listener's accept verdict"));
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        match native.try_wait().expect("wait for descendant fixture") {
            Some(status) => break status,
            None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(25)),
            None => {
                let killed = native.kill();
                panic!("descendant fixture did not exit; kill result: {killed:?}");
            }
        }
    };
    assert!(
        status.success(),
        "descendant fixture failed: {status}, verdict={verdict:?} {net_verdict:?} \
         control={control_verdict:?}"
    );
    reader.join().expect("join fixture stdout reader");
    (verdict, net_verdict, control_verdict)
}

/// The part of the ban that every mechanism uses: a Job of one process.
#[test]
fn a_job_of_one_process_leaves_threads_and_refuses_children() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("server.exe");
    crate::testutil::compile_windows_fixture("windows_isolation/child_process_fixture.rs", &image);
    for no_children in [true, false] {
        let mut child = spawn::spawn_inner(
            None,
            None,
            Some(&image),
            &image.to_string_lossy(),
            &[],
            Some(&SpawnOptions::default()),
            no_children,
        )
        .map_err(WinSpawnError::into_warden_error)
        .expect("start the server");
        drop(child.stdin.take());
        let text = std::io::read_to_string(child.stdout.take().unwrap()).unwrap();
        assert!(text.contains("thread=ok"), "{no_children}: {text}");
        assert!(!no_children || text.contains("child=fail:"), "{text}");
        assert!(no_children || text.contains("child=ok"), "{text}");
    }
}

/// A process the workload spawns is contained exactly like the workload:
/// same AppContainer token, same Job, no write outside the policy, and no
/// outbound connection without the network capability.
/// Each denial has a positive control — the granted write proves the
/// descendant is really created and really attempts the operation, and the
/// network-capable launch proves the descendant can complete a real TCP
/// connection accepted by the fixture's listener.
#[test]
fn spawned_descendant_inherits_appcontainer_job_and_denials() {
    if !crate::testutil::require_appcontainer() {
        return;
    }
    let bin = tempfile::tempdir().expect("binary directory");
    let granted_dir = tempfile::tempdir().expect("granted directory");
    let outside_dir = tempfile::tempdir().expect("ungranted directory");
    let image = bin.path().join("descendant.exe");
    crate::testutil::compile_windows_fixture(
        "windows_isolation/descendant_write_fixture.rs",
        &image,
    );
    let mut policy = crate::policy::default_policy();
    policy
        .fs
        .read_only
        .push(bin.path().to_string_lossy().into_owned());
    policy
        .fs
        .read_write
        .push(granted_dir.path().to_string_lossy().into_owned());
    assert!(
        crate::warden::windows_profile::capabilities_for_policy(&policy).is_empty(),
        "the contained launch must hold no network capability"
    );

    // TEST-NET-1 (RFC 5737): never a real peer. The capability gate
    // answers before routing, so no reachable endpoint is needed.
    let denied_outbound = "192.0.2.1:80";
    let granted = granted_dir.path().join("descendant.txt");
    let (write, net, _) = run_descendant_probe(&policy, &image, &granted, denied_outbound);
    assert_eq!(write, "child_write=ok");
    assert_eq!(net, "child_net_out=denied:10013");
    assert_eq!(
        std::fs::read(&granted).expect("granted descendant write"),
        b"descendant"
    );

    let outside = outside_dir.path().join("descendant.txt");
    let (write, net, _) = run_descendant_probe(&policy, &image, &outside, denied_outbound);
    assert_eq!(write, "child_write=denied:5");
    assert_eq!(net, "child_net_out=denied:10013");
    assert!(
        !outside.exists(),
        "a denied descendant create must leave no file"
    );

    // Network control: a network-capable descendant must complete a real TCP
    // connection accepted by the fixture's listener. A refusal or timeout is
    // not a positive control, even when its error differs from the capability
    // denial. Windows blocks AppContainer-to-host loopback independently of
    // these capabilities, so the fixture puts that listener inside the same
    // AppContainer package. Same-package loopback bypasses the capability
    // gate: this control validates the connect/reporting path, while the
    // exact 10013 probes above remain the capability-denial assertions and
    // the token-group inspection in `run_descendant_probe` proves the
    // capabilities really reached — and were inherited into — both tokens.
    let mut open_policy = policy.clone();
    open_policy.network.outbound.deny_all_others = false;
    open_policy.network.inbound.allow_listen = true;
    assert!(
        !crate::warden::windows_profile::capabilities_for_policy(&open_policy).is_empty(),
        "the control launch must hold network capabilities"
    );
    let control = granted_dir.path().join("control.txt");
    let (write, net, accept) =
        run_descendant_probe(&open_policy, &image, &control, LOOPBACK_CONTROL);
    assert_eq!(write, "child_write=ok");
    assert_eq!(
        net, "child_net_out=ok",
        "with the network capability the descendant must connect to the listener"
    );
    assert_eq!(
        accept.as_deref(),
        Some("control_accept=ok"),
        "the control listener must accept the descendant's connection"
    );
}

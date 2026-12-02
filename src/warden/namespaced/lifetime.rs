//! Kernel identities for the two descendants created by namespaced-init.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

pub(crate) struct NamespaceLifetime {
    pub(super) forwarder: OwnedFd,
    pub(super) init: OwnedFd,
}

/// Called by the trusted helper before it hands control to workload code.
pub(in crate::warden) fn open_pidfd(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: scalar arguments; pidfd_open returns a fresh descriptor.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: on success the returned descriptor is exclusively owned here.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

impl NamespaceLifetime {
    pub(crate) fn terminate(&self) {
        for fd in [&self.init, &self.forwarder] {
            // SAFETY: fd identifies this launch's process even after PID reuse.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                );
            }
        }
    }

    /// Call only after reaping the direct helper. Its forwarder and PID 1
    /// have either been collected by their parents or reparented to our
    /// subreaper. Check in parent-first order so adoption has finished when
    /// we consume PID 1. PID 1 finishes exiting only after the kernel tears
    /// down its namespace, even if the workload changed process group.
    pub(crate) fn finished(&self) -> io::Result<bool> {
        Ok(reap_exited(&self.forwarder)? && reap_exited(&self.init)?)
    }

    pub(crate) fn collect_blocking(&self) -> io::Result<()> {
        self.terminate();
        wait_for_pidfds(|| self.finished())
    }

    /// A caller may drop a RunningChild before waiting. The dedicated
    /// worker still owns both pidfds while adoption and reaping finish.
    pub(crate) fn collect_on_drop(self) {
        self.terminate();
        if matches!(self.finished(), Ok(true)) {
            return;
        }
        let lifetime = std::sync::Arc::new(self);
        let worker = lifetime.clone();
        let collect = |owner: &Self| {
            if let Err(e) = owner.collect_blocking() {
                tracing::error!("namespaced helper collection failed: {e}");
            }
        };
        if std::thread::Builder::new()
            .name("mcp-writ-pidns-reap".to_string())
            .spawn(move || collect(&worker))
            .is_err()
        {
            collect(&lifetime);
        }
    }
}

fn wait_for_pidfds(mut finished: impl FnMut() -> io::Result<bool>) -> io::Result<()> {
    loop {
        match finished() {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(e) if retryable_group_scan(&e) => {}
            Err(e) => return Err(e),
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// Before READY only trusted helpers can exist, all in the original group.
/// Leave its leader waitable until all other members have exited and any
/// adopted zombies have been collected. The caller then reaps the leader.
pub(super) fn terminate_before_ready(leader: u32) -> io::Result<()> {
    terminate_before_ready_with(leader, scan_group_members)
}

fn terminate_before_ready_with(
    leader: u32,
    mut scan: impl FnMut(libc::pid_t) -> io::Result<bool>,
) -> io::Result<()> {
    let pid = libc::pid_t::try_from(leader)
        .ok()
        .filter(|&pid| pid > 0)
        .ok_or_else(|| io::Error::other("invalid namespaced helper PID"))?;
    // A permanent inspection failure can be retried. Confirm the direct
    // child remains ours before signaling its numeric group on each retry.
    // SAFETY: waitid fills this buffer; WNOWAIT never consumes its status.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: positive child PID, writable output and non-consuming flags.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe {
        libc::waitid(
            libc::P_PID,
            leader,
            &mut info,
            libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the caller still owns the unreaped child and its dedicated group.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::kill(-pid, libc::SIGKILL) };
    loop {
        // SAFETY: positive owned child PID, live output, valid wait flags.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe {
            libc::waitid(
                libc::P_PID,
                leader,
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        } == 0
        {
            break;
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
    loop {
        match scan(pid) {
            Ok(false) => return Ok(()),
            Ok(true) => {}
            Err(e) if retryable_group_scan(&e) => {}
            Err(e) => return Err(e),
        }
        // A trusted helper could have been forking during the first
        // delivery. The retained leader still reserves this group.
        // SAFETY: pid remains the PGID of the unreaped direct child.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::kill(-pid, libc::SIGKILL) };
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

// Retry after releasing the directory and pidfds from this sweep. Keeping
// the direct child unreaped reserves its PGID until adoption is complete.
fn retryable_group_scan(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::EINTR)
    )
}

fn scan_group_members(pid: libc::pid_t) -> io::Result<bool> {
    let mut candidates = Vec::new();
    for entry in std::fs::read_dir("/proc")? {
        let entry = entry?;
        if let Some(other) = entry.file_name().to_str().and_then(|s| s.parse().ok())
            && other != pid
            && process_group(other)? == Some(pid)
        {
            candidates.push(other);
        }
    }
    // Drop the directory descriptor before allocating pidfds, so even one
    // available slot suffices for a complete sweep.
    let found = !candidates.is_empty();
    for other in candidates {
        let fd = match open_pidfd(other as u32) {
            Ok(fd) => fd,
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => continue,
            Err(e) => return Err(e),
        };
        // Recheck after opening: another process may have reused the PID.
        if process_group(other)? == Some(pid) {
            reap_exited(&fd)?;
        }
    }
    Ok(found)
}

fn process_group(pid: libc::pid_t) -> io::Result<Option<libc::pid_t>> {
    // SAFETY: getpgid only inspects a scalar process ID.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let pgid = unsafe { libc::getpgid(pid) };
    if pgid >= 0 {
        return Ok(Some(pgid));
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::ESRCH) {
        Ok(None)
    } else {
        Err(e)
    }
}

pub(super) fn reap_exited(fd: &OwnedFd) -> io::Result<bool> {
    let mut pfd = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: pfd names one valid pollfd, and zero timeout is nonblocking.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::poll(&mut pfd, 1, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if pfd.revents & (libc::POLLIN | libc::POLLHUP) == 0 {
        return Ok(false);
    }
    // SAFETY: info is an initialized output buffer. P_PIDFD selects only
    // this process instance and leaves unrelated child statuses untouched.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: info lives through the call; the flags select exited children.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe {
        libc::waitid(
            libc::P_PIDFD,
            fd.as_raw_fd() as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOHANG,
        )
    } < 0
    {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::ECHILD) {
            return Err(e);
        }
        // During a cancelled launch another parent may still own this
        // zombie. A pidfd has Pid -1 once its process has been reaped.
        // Newer kernels also publish that distinction directly as HUP.
        if pfd.revents & libc::POLLHUP != 0 {
            return Ok(true);
        }
        let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))?;
        return fdinfo_confirms_reaped(&info);
    }
    // SAFETY: waitid initialized the SIGCHLD fields of its output buffer.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    Ok(unsafe { info.si_pid() } != 0)
}

fn fdinfo_confirms_reaped(info: &str) -> io::Result<bool> {
    info.lines()
        .find_map(|l| l.strip_prefix("Pid:"))
        .map(|value| value.trim() == "-1")
        .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "pidfd status lacks Pid"))
}

#[cfg(test)]
pub(super) fn pidfd_lifecycle_supported() -> bool {
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let fd = open_pidfd(child.id());
    child.wait().unwrap();
    match fd.and_then(|fd| reap_exited(&fd)) {
        Ok(true) => return true,
        Ok(false) => {}
        Err(e)
            if e.kind() == io::ErrorKind::Unsupported
                || matches!(
                    e.raw_os_error(),
                    Some(libc::ENOSYS | libc::EINVAL | libc::EPERM | libc::EACCES | libc::ENOENT)
                ) => {}
        Err(e) => panic!("checking pidfd lifecycle: {e}"),
    }
    crate::testutil::skip_unless_required(
        "runner lacks pidfd_open, waitid(P_PIDFD), or post-reap pidfd evidence",
    );
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    #[test]
    fn only_detached_pidfd_identity_confirms_reap_without_hup() {
        assert!(!fdinfo_confirms_reaped("Pid:\t42\nNSpid:\t42").unwrap());
        assert!(fdinfo_confirms_reaped("Pid:\t-1\nNSpid:\t-1").unwrap());
        assert_eq!(
            fdinfo_confirms_reaped("flags:\t02000002")
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
    }

    #[test]
    fn group_lookup_reports_our_group_and_treats_an_absent_pid_as_gone() {
        let mut child = Command::new("true").spawn().unwrap();
        assert!(process_group(std::process::id() as _).unwrap().is_some());
        let pid = child.id() as _;
        child.wait().unwrap();
        assert!(process_group(pid).unwrap().is_none());
    }

    #[test]
    fn group_scan_retries_descriptor_pressure_and_interruptions() {
        for errno in [libc::EMFILE, libc::ENFILE, libc::EINTR] {
            assert!(retryable_group_scan(&io::Error::from_raw_os_error(errno)));
        }
        assert!(!retryable_group_scan(&io::Error::from_raw_os_error(
            libc::EACCES
        )));
    }

    #[test]
    fn pidfd_collection_retries_exhaustion_and_preserves_permanent_errors() {
        let mut observed = [Err(io::Error::from_raw_os_error(libc::EMFILE)), Ok(true)].into_iter();
        wait_for_pidfds(|| observed.next().unwrap()).unwrap();
        assert_eq!(
            wait_for_pidfds(|| Err(io::Error::from_raw_os_error(libc::EPERM)))
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EPERM)
        );
    }

    #[test]
    fn pre_ready_error_reaps_only_its_adopted_helper() {
        if !pidfd_lifecycle_supported() {
            return;
        }
        let mut cmd = Command::new("sh");
        // The normal launcher arms the subreaper, stamps a fresh process
        // group and registers the leader. Keep it alive until the test
        // observes its child, mirroring a half-finished READY handshake.
        let tag = crate::warden::child::apply_unix_process_group(&mut cmd);
        let mut leader = crate::warden::child::spawn_and_register(
            || {
                cmd.args(["-c", "sleep 5 & echo $!; wait"])
                    .stdout(Stdio::piped())
                    .spawn()
            },
            std::process::Child::id,
            tag,
        )
        .unwrap();
        let id = leader.id();
        let mut line = String::new();
        BufReader::new(leader.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let helper = line.trim().parse::<u32>().unwrap();
        let mut unrelated = Command::new("sh").args(["-c", "exit 37"]).spawn().unwrap();

        let mut descriptor_limit_hit = false;
        terminate_before_ready_with(id, |group| {
            if !descriptor_limit_hit {
                descriptor_limit_hit = true;
                return Err(io::Error::from_raw_os_error(libc::EMFILE));
            }
            scan_group_members(group)
        })
        .unwrap();
        assert!(descriptor_limit_hit);
        let status = leader.wait().unwrap();
        crate::warden::child::unregister_launch_root(id);
        assert!(!status.success());
        assert_eq!(unrelated.wait().unwrap().code(), Some(37));
        assert!(!std::path::Path::new(&format!("/proc/{helper}")).exists());
    }

    #[tokio::test]
    async fn pre_ready_cleanup_under_sustained_emfile_keeps_the_waitable_leader() {
        if !pidfd_lifecycle_supported() {
            return;
        }
        const CASE: &str = "MCP_WRIT_TEST_PRE_READY_EMFILE";
        if std::env::var_os(CASE).is_none() {
            // Limit descriptors only in this isolated test process.
            let output = tokio::time::timeout(std::time::Duration::from_secs(15),
                tokio::process::Command::new(crate::testutil::current_test_exe())
                    .args(["--exact", "warden::namespaced::lifetime::tests::pre_ready_cleanup_under_sustained_emfile_keeps_the_waitable_leader", "--nocapture"])
                    .env(CASE, "1").kill_on_drop(true).output()).await.unwrap().unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let mut cmd = Command::new("sh");
        let tag = crate::warden::child::apply_unix_process_group(&mut cmd);
        let mut leader = crate::warden::child::spawn_and_register(
            || {
                cmd.args(["-c", "sleep 10 & echo $!; wait"])
                    .stdout(Stdio::piped())
                    .spawn()
            },
            std::process::Child::id,
            tag,
        )
        .unwrap();
        let id = leader.id();
        let mut line = String::new();
        BufReader::new(leader.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let descendant: u32 = line.trim().parse().unwrap();
        let worker = super::super::launch::StartupCleanupWorker::reserve().unwrap();
        let cap = libc::rlimit {
            rlim_cur: 64,
            rlim_max: 64,
        };
        // SAFETY: the fixed limit is valid and applies to this subprocess.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &cap) }, 0);
        let mut held = Vec::new();
        loop {
            match std::fs::File::open("/dev/null") {
                Ok(file) => held.push(file),
                Err(e) if e.raw_os_error() == Some(libc::EMFILE) => break,
                Err(e) => panic!("{e}"),
            }
        }
        let pending = super::super::launch::registered_startup_cleanup(
            worker,
            move || {
                terminate_before_ready(id).unwrap();
                assert!(!leader.wait().unwrap().success());
                crate::warden::child::unregister_launch_root(id);
            },
            std::time::Duration::from_millis(100),
        );
        assert_eq!(pending.unwrap_err().kind(), io::ErrorKind::TimedOut);
        let short = std::time::Duration::from_millis(50);
        assert!(
            tokio::time::timeout(short, super::super::launch::wait_for_startup_owners())
                .await
                .is_err()
        );
        // WNOWAIT verifies that the recovery owner still reserves the group.
        // SAFETY: positive child PID and valid writable siginfo output.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        assert_eq!(
            // SAFETY: id is the known direct child; info is writable and
            // WNOWAIT leaves its exit status for the registered owner.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                libc::waitid(
                    libc::P_PID,
                    id,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            },
            0
        );
        // SAFETY: waitid initialized the SIGCHLD fields above.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        assert_eq!(unsafe { info.si_pid() }, id as i32);
        // The same single slot must suffice first for /proc and then pidfd_open.
        drop(held.pop().unwrap());
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            super::super::launch::drain_startup_cleanups(),
        )
        .await
        .expect("pre-READY owner did not finish before the deadline")
        .unwrap();
        drop(held);
        assert!(!std::path::Path::new(&format!("/proc/{descendant}")).exists());
    }

    #[tokio::test]
    async fn session_exit_collects_owned_helpers_before_returning_status() {
        if !pidfd_lifecycle_supported() {
            return;
        }
        use crate::warden::child::NamespacedRuntime;
        use crate::warden::{NaturalExit, Warden};

        for poll in [false, true] {
            let warden = Warden::new(crate::policy::Policy::default());
            let mut leader = warden
                .spawn_unsandboxed_async(&["sh".into(), "-c".into(), "exit 23".into()])
                .unwrap();
            let mut forwarder = Command::new("sleep").arg("10").spawn().unwrap();
            let mut init = Command::new("sleep").arg("10").spawn().unwrap();
            leader.namespaced_lifetime_boundary = Some(NamespaceLifetime {
                forwarder: open_pidfd(forwarder.id()).unwrap(),
                init: open_pidfd(init.id()).unwrap(),
            });
            leader.namespaced = Some(Box::new(NamespacedRuntime {
                proxy: tokio::spawn(std::future::pending()),
                tun: std::fs::File::open("/dev/null").unwrap(),
                proxy_lost: Default::default(),
                proxy_finished: false,
            }));
            let status = if poll {
                loop {
                    if let Some(status) = leader.try_wait().unwrap() {
                        break status;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
            } else {
                let NaturalExit::Exited(status) = leader.wait_for_natural_exit().await else {
                    panic!("unexpected supervision loss")
                };
                status.unwrap()
            };
            assert_eq!(status.code(), Some(23));
            for helper in [&mut forwarder, &mut init] {
                assert_eq!(
                    helper.try_wait().unwrap_err().raw_os_error(),
                    Some(libc::ECHILD)
                );
            }
        }
    }

    #[test]
    fn pidfds_wait_for_both_processes_and_consume_their_status() {
        if !pidfd_lifecycle_supported() {
            return;
        }
        let child = || Command::new("sleep").arg("5").spawn().unwrap();
        let mut forwarder = child();
        let mut init = child();
        let ids = NamespaceLifetime {
            forwarder: open_pidfd(forwarder.id()).unwrap(),
            init: open_pidfd(init.id()).unwrap(),
        };
        forwarder.kill().unwrap();
        forwarder.wait().unwrap();
        assert!(!ids.finished().unwrap());
        ids.collect_blocking().unwrap();
        assert!(ids.finished().unwrap());
        assert_eq!(init.wait().unwrap_err().raw_os_error(), Some(libc::ECHILD));
    }
}

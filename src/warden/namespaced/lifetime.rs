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
        loop {
            match self.finished() {
                Ok(true) => return Ok(()),
                Ok(false) => std::thread::sleep(std::time::Duration::from_millis(10)),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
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
    // SAFETY: the caller still owns the unreaped child and its dedicated group.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::kill(-pid, libc::SIGKILL) };
    // SAFETY: waitid fills this buffer, and WNOWAIT preserves the group ID.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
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
    let mut found = false;
    for entry in std::fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(other) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<libc::pid_t>().ok())
        else {
            continue;
        };
        // SAFETY: getpgid observes a scalar PID without signaling it.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if other == pid || unsafe { libc::getpgid(other) } != pid {
            continue;
        }
        found = true;
        let fd = match open_pidfd(other as u32) {
            Ok(fd) => fd,
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => continue,
            Err(e) => return Err(e),
        };
        // Recheck after opening: another process may have reused the PID.
        // SAFETY: the unreaped leader still reserves this process group.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe { libc::getpgid(other) } == pid {
            reap_exited(&fd)?;
        }
    }
    Ok(found)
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

    fn pidfd_lifecycle_supported() -> bool {
        let mut child = Command::new("true").spawn().unwrap();
        let fd = open_pidfd(child.id());
        child.wait().unwrap();
        match fd.and_then(|fd| reap_exited(&fd)) {
            Ok(true) => return true,
            Ok(false) => {}
            Err(e)
                if e.kind() == io::ErrorKind::Unsupported
                    || matches!(
                        e.raw_os_error(),
                        Some(
                            libc::ENOSYS | libc::EINVAL | libc::EPERM | libc::EACCES | libc::ENOENT
                        )
                    ) => {}
            Err(e) => panic!("checking pidfd lifecycle: {e}"),
        }
        crate::testutil::skip_unless_required(
            "runner lacks pidfd_open, waitid(P_PIDFD), or post-reap pidfd evidence",
        );
        false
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

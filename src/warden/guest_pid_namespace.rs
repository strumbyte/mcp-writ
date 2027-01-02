//! The private PID namespace of a guest that runs one server and whose runner
//! is init. Linux adopts orphaned descendants into PID 1 and kills the
//! namespace when PID 1 exits. This owner also collects descendants *before*
//! releasing pins.
//!
//! The processes of a server share the namespace, and an adopted process does
//! not say whose it was. So the last of them collects what all of them left.

use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use super::namespaced::open_pidfd;
use crate::enforcement::{ControlState, GrantOrigin, GrantSubject, ProcessGrant};

static CLAIMED: AtomicBool = AtomicBool::new(false);

/// One process's part in the namespace.
pub(super) struct GuestPidNamespace {
    shared: Arc<Shared>,
    /// Its leader is gone, and it no longer counts as a member.
    left: AtomicBool,
    pin: Option<Arc<crate::verifier::hash::SpawnPin>>,
}

struct Shared {
    /// Processes that were started, or are about to be, and not waited for.
    members: Mutex<usize>,
    collected: AtomicBool,
    proc_task_children: bool,
}

/// Where the processes of one server find the namespace the first of them
/// has claimed.
#[derive(Default)]
pub(crate) struct GuestNamespaceSlot(Mutex<Option<Arc<Shared>>>);

impl GuestNamespaceSlot {
    /// A part in a namespace that another process of the server uses now.
    pub(super) fn join(
        &self,
        pin: Option<Arc<crate::verifier::hash::SpawnPin>>,
    ) -> Option<GuestPidNamespace> {
        let slot = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let shared = slot.as_ref()?;
        let mut members = shared.members();
        if *members == 0 {
            return None;
        }
        *members += 1;
        Some(GuestPidNamespace {
            shared: shared.clone(),
            left: AtomicBool::new(false),
            pin,
        })
    }

    /// Only the guest entry point of a single server opts into this scope.
    pub(super) fn claim(
        &self,
        pin: Option<Arc<crate::verifier::hash::SpawnPin>>,
    ) -> io::Result<GuestPidNamespace> {
        let boundary = GuestPidNamespace::claim(pin)?;
        let mut slot = self.0.lock().unwrap_or_else(|e| e.into_inner());
        *slot = Some(boundary.shared.clone());
        Ok(boundary)
    }
}

impl Shared {
    fn members(&self) -> std::sync::MutexGuard<'_, usize> {
        self.members.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl GuestPidNamespace {
    /// A namespace without a process yet, for the first one.
    pub(super) fn claim(pin: Option<Arc<crate::verifier::hash::SpawnPin>>) -> io::Result<Self> {
        if std::process::id() != 1 {
            return Err(io::Error::other("guest runner is not PID 1"));
        }
        let procfs = File::open("/proc")?;
        let ns = File::open("/proc/self/ns/pid")?;
        let ns_meta = ns.metadata()?;
        let init_ns = fs::metadata("/proc/1/ns/pid")?;
        // SAFETY: NS_GET_NSTYPE takes only the open namespace handle.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ns_type = unsafe { libc::ioctl(ns.as_raw_fd(), libc::NS_GET_NSTYPE) };
        // Linux's nsfs UAPI reserves the initial namespace inodes below
        // fs/proc/generic.c's PROC_DYNAMIC_FIRST. Accept only dynamically
        // allocated PID namespaces and a proc mount showing our PID view.
        if fs_type(&procfs)? != libc::PROC_SUPER_MAGIC as _
            || fs_type(&ns)? != libc::NSFS_MAGIC as _
            || ns_type != libc::CLONE_NEWPID
            || ns_meta.ino() < 0xf000_0000
            || ns_meta.ino() != init_ns.ino()
            || ns_meta.dev() != init_ns.dev()
            || fs::read_link("/proc/self")? != std::path::Path::new("1")
        {
            return Err(io::Error::other(
                "cannot verify a private guest PID namespace",
            ));
        }
        // The workload can run as a different UID. Require kernel signal
        // authority over that child, kernel child lists, and pidfd support.
        let status = fs::read_to_string("/proc/self/status")?;
        let caps = status
            .lines()
            .find_map(|line| u64::from_str_radix(line.strip_prefix("CapEff:")?.trim(), 16).ok());
        if caps.is_none_or(|mask| mask & (1 << 5) == 0) {
            return Err(io::Error::other("guest PID 1 lacks CAP_KILL"));
        }
        // CONFIG_PROC_CHILDREN is optional (including on Kata guest kernels).
        // Without task child lists, enumeration requires a complete PID view.
        let proc_task_children = match fs::read_to_string("/proc/thread-self/children") {
            Ok(_) => true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if !unrestricted_proc_view(&fs::read_to_string("/proc/self/mounts")?) {
                    return Err(io::Error::other("guest procfs hides process IDs"));
                }
                false
            }
            Err(e) => return Err(e),
        };
        let own_fd = open_pidfd(1)?;
        child_probe(&own_fd)?;
        signal(&own_fd, 0)?;
        // WNOWAIT preserves the status of any child belonging to another
        // caller. Claim a fresh namespace once for this runner's lifetime.
        if wait_child(libc::P_ALL, 0)?.is_some() {
            return Err(io::Error::other("guest PID 1 already has children"));
        }
        for entry in fs::read_dir("/proc")? {
            if let Some(pid) = entry?
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
                && pid != 1
            {
                return Err(io::Error::other("guest PID namespace is already in use"));
            }
        }
        CLAIMED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| io::Error::other("guest PID namespace already claimed"))?;
        Ok(Self {
            shared: Arc::new(Shared {
                members: Mutex::new(1),
                collected: AtomicBool::new(false),
                proc_task_children,
            }),
            left: AtomicBool::new(false),
            pin,
        })
    }

    pub(super) fn grant(&self) -> ProcessGrant {
        ProcessGrant {
            subject: GrantSubject::Rule {
                kind: "process_lifetime",
                name: "guest PID namespace".into(),
            },
            origin: GrantOrigin::Runtime,
            state: ControlState::Verified,
            reason: Some("the runner is PID 1 of a private PID namespace; orphaned descendants are adopted and reaped before release, and the kernel terminates the namespace on runner exit".into()),
        }
    }

    /// Signal only this init's own direct children; killing each generation
    /// causes the next one to be adopted even if it created a new session.
    fn terminate(&self) -> io::Result<()> {
        if !self.shared.proc_task_children {
            for entry in fs::read_dir("/proc")? {
                if let Some(pid) = entry?.file_name().to_str().and_then(|s| s.parse().ok())
                    && pid != 1
                {
                    kill_if_child(pid)?;
                }
            }
            return Ok(());
        }
        for task in fs::read_dir("/proc/self/task")? {
            let path = task?.path().join("children");
            let children = match fs::read_to_string(path) {
                // The Tokio runtime may retire a worker in between the
                // task enumeration and opening its kernel children list.
                Err(e) if matches!(e.raw_os_error(), Some(libc::ESRCH | libc::ENOENT)) => continue,
                other => other?,
            };
            for child in children.split_ascii_whitespace() {
                kill_if_child(child.parse().map_err(io::Error::other)?)?;
            }
        }
        Ok(())
    }

    /// Whether another process of the server is still there. From then on
    /// this one is not counted.
    fn others_remain(&self) -> bool {
        let mut members = self.shared.members();
        if !self.left.swap(true, Ordering::AcqRel) {
            *members -= 1;
        }
        *members > 0
    }

    /// Called after the direct workload's exit status has been consumed or
    /// its wait owner has been dropped. Only ECHILD proves the tree is empty.
    ///
    /// While another process of the server is there, its exit status and its
    /// descendants are not touched: that one collects them in the end.
    pub(super) fn collect_before(&self, deadline: std::time::Instant) -> io::Result<bool> {
        if self.others_remain() || self.shared.collected.load(Ordering::Acquire) {
            return Ok(true);
        }
        loop {
            // Drop also bounds a continuous stream of waitable descendants
            // or interrupted waits within a single collection pass.
            if std::time::Instant::now() >= deadline {
                return Ok(false);
            }
            // SAFETY: no status buffer requested. Include clone children that
            // use a termination signal other than SIGCHLD (or none).
            let pid =
                unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG | libc::__WALL) }; // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            if pid > 0 {
                continue;
            }
            if pid == 0 {
                self.terminate()?;
                return Ok(false);
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ECHILD) => {
                    self.shared.collected.store(true, Ordering::Release);
                    return Ok(true);
                }
                Some(libc::EINTR) => continue,
                _ => return Err(err),
            }
        }
    }
    pub(super) fn finish_before(&mut self, deadline: std::time::Instant) {
        let mut warned = false;
        loop {
            match self.collect_before(deadline) {
                Ok(true) => return,
                Err(e) if !warned => {
                    tracing::error!("guest PID namespace collection failed: {e}");
                    warned = true;
                }
                _ => {}
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                // The namespace can be claimed only once. Once its last
                // collector is gone, the kernel tears down remaining members
                // when PID 1 exits; its pin must live for that same lifetime.
                static EXIT_PIN: std::sync::OnceLock<Arc<crate::verifier::hash::SpawnPin>> =
                    std::sync::OnceLock::new();
                if let Some(pin) = self.pin.take() {
                    let _ = EXIT_PIN.set(pin);
                }
                tracing::error!(
                    "guest PID namespace collection timed out; kernel teardown on PID 1 exit remains pending"
                );
                return;
            }
            std::thread::sleep(remaining.min(std::time::Duration::from_millis(10)));
        }
    }
}

impl Drop for GuestPidNamespace {
    fn drop(&mut self) {
        // Covers cancellation after spawn but before RunningChild is published.
        // A successful runtime teardown already drained the owner.
        self.finish_before(std::time::Instant::now() + std::time::Duration::from_secs(5));
    }
}

fn fs_type(file: &File) -> io::Result<libc::c_long> {
    let mut buf = std::mem::MaybeUninit::uninit();
    // SAFETY: fstatfs initializes the live output buffer on success.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::fstatfs(file.as_raw_fd(), buf.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatfs succeeded.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    Ok(unsafe { buf.assume_init() }.f_type as _)
}

/// None means the kernel confirmed ECHILD; otherwise a child exists, with
/// or without a pending exit event. WNOWAIT never steals a direct wait.
fn wait_child(kind: libc::idtype_t, id: libc::id_t) -> io::Result<Option<()>> {
    let mut info = std::mem::MaybeUninit::uninit();
    loop {
        // SAFETY: the kernel receives a writable siginfo_t buffer.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe {
            libc::waitid(
                kind,
                id,
                info.as_mut_ptr(),
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT | libc::__WALL,
            )
        } == 0
        {
            return Ok(Some(()));
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::ECHILD) => return Ok(None),
            Some(libc::EINTR) => continue,
            _ => return Err(error),
        }
    }
}

fn child_probe(fd: &OwnedFd) -> io::Result<bool> {
    Ok(wait_child(libc::P_PIDFD, fd.as_raw_fd() as _)?.is_some())
}

/// When task child lists are unavailable, reject hidden-PID proc mounts.
/// Require every entry mounted at /proc to agree, including stacked mounts.
fn unrestricted_proc_view(mounts: &str) -> bool {
    let mut found = false;
    for line in mounts.lines() {
        let mut fields = line.split_ascii_whitespace();
        if fields.nth(1) == Some("/proc") {
            if fields.next() != Some("proc")
                || !fields.next().is_some_and(|options| {
                    options.split(',').all(|option| {
                        option
                            .strip_prefix("hidepid=")
                            .is_none_or(|v| matches!(v, "0" | "off"))
                    })
                })
            {
                return false;
            }
            found = true;
        }
    }
    found
}

fn kill_if_child(pid: u32) -> io::Result<()> {
    let fd = match open_pidfd(pid) {
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => return Ok(()),
        other => other?,
    };
    // Enumeration is only a hint. The wait probe proves this exact pinned
    // process belongs to our waiter even if a PID was recycled in between.
    if child_probe(&fd)? {
        signal(&fd, libc::SIGKILL)?;
    }
    Ok(())
}

fn signal(fd: &OwnedFd, sig: i32) -> io::Result<()> {
    // SAFETY: the descriptor pins the exact process, with no siginfo payload.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let r = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            sig,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if r == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::unrestricted_proc_view;

    #[test]
    fn proc_pid_scan_requires_visible_proc_mount() {
        let visible = "proc /proc proc rw,nosuid,nodev,hidepid=off 0 0";
        assert!(unrestricted_proc_view(visible));
        assert!(unrestricted_proc_view("proc /proc proc rw 0 0"));
        assert!(!unrestricted_proc_view("proc /elsewhere proc rw 0 0"));
        assert!(!unrestricted_proc_view("dev /proc tmpfs rw 0 0"));
        for mode in ["1", "2", "invisible", "ptraceable"] {
            let mounts = format!("{visible}\nproc /proc proc rw,hidepid={mode} 0 0");
            assert!(!unrestricted_proc_view(&mounts));
        }
    }
}

//! Child-side apply (`pre_exec` — no allocation, syscalls only) and the
//! `SCM_RIGHTS` listener-fd handoff to the parent.

use std::fs::File;
use std::io::{self, Read, Write};
use std::mem::size_of;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

use crate::error::{SandboxStage, WardenError};
use crate::warden::linux_spawn::LinuxSandboxBits;

use super::filter::{AUDIT_ARCH_NATIVE, notify_program};

/// `msg_control` storage for the `SCM_RIGHTS` send/recv — a `u8` array
/// is only byte-aligned, but `CMSG_FIRSTHDR`/`CMSG_DATA` compute a
/// `*mut cmsghdr` into it; the union gives the buffer `cmsghdr`
/// alignment while `bytes` keeps the byte-level size/address view.
union CmsgBuf {
    bytes: [u8; 64],
    _align: libc::cmsghdr,
}

/// What the `pre_exec` child installs: the notification filter plus the
/// socketpair end the listener fd is handed to the parent through.
/// `program` was allocated in the parent — the child only reads it.
pub(crate) struct UnotifyChild {
    program: Vec<libc::sock_filter>,
    handoff: Handoff,
}

enum Handoff {
    /// The child sends the fd. Its filter must not watch `sendmsg`.
    Sent(RawFd),
    /// A thread of the parent takes it: see [`enable_pulled`].
    Pulled(OwnedFd),
}

/// Since Linux 5.19: once the supervisor has read a notification, only a
/// fatal signal ends the wait for its answer. Without it a signal makes the
/// kernel start the call again, and a supervisor that makes the calls itself
/// would send the same data twice. Such a supervisor needs it.
const FLAG_WAIT_KILLABLE_RECV: libc::c_ulong = 1 << 5;

/// Parent side of the listener handoff — the other end of the
/// socketpair. `recv_listener` collects the fd the child sent once
/// `spawn()` has returned.
pub(in crate::warden) struct UnotifyParent {
    pub(super) sock: File,
}

/// `seccomp(SECCOMP_SET_MODE_FILTER, NEW_LISTENER, prog)` — returns the
/// notification listener fd. Syscall-only; safe in `pre_exec`.
pub(super) fn install_listener(program: &[libc::sock_filter]) -> io::Result<RawFd> {
    install(program, 0)
}

fn install(program: &[libc::sock_filter], flags: libc::c_ulong) -> io::Result<RawFd> {
    let fprog = libc::sock_fprog {
        len: program.len() as libc::c_ushort,
        filter: program.as_ptr() as *mut libc::sock_filter,
    };
    // Safety: `fprog` points at `program`, live for the call; the
    // returned fd is owned by the caller.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let fd = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_NEW_LISTENER | flags,
            &fprog,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd as RawFd)
}

/// Whether this kernel has [`FLAG_WAIT_KILLABLE_RECV`]. Installs nothing.
pub(in crate::warden) fn knows_killable_wait() -> io::Result<()> {
    let flags = libc::SECCOMP_FILTER_FLAG_NEW_LISTENER | FLAG_WAIT_KILLABLE_RECV;
    let nothing = std::ptr::null::<libc::sock_fprog>();
    // Safety: the kernel looks at the flags first, and then finds no filter.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            flags,
            nothing,
        )
    };
    match io::Error::last_os_error() {
        e if e.raw_os_error() == Some(libc::EFAULT) => Ok(()),
        e => Err(e),
    }
}

/// Send `listener` over `sock` as `SCM_RIGHTS` ancillary data (one
/// dummy byte of payload). No allocation; `pre_exec`-safe.
pub(in crate::warden) fn send_listener(sock: RawFd, listener: RawFd) -> io::Result<()> {
    let mut byte = [0u8; 1];
    let iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let mut control = CmsgBuf { bytes: [0u8; 64] };
    // Safety: `msg` points at live locals; `control` is large enough
    // for one SCM_RIGHTS fd (CMSG_SPACE(4) == 24 on LP64).
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &iov as *const _ as *mut _;
        msg.msg_iovlen = 1;
        msg.msg_control = control.bytes.as_mut_ptr().cast();
        // `msg_controllen`/`cmsg_len` are `size_t` on glibc and
        // `socklen_t` on musl — `as _` lands each field's own width.
        msg.msg_controllen = control.bytes.len() as _;
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as u32) as _;
        std::ptr::write(libc::CMSG_DATA(cmsg).cast::<RawFd>(), listener);
        msg.msg_controllen = libc::CMSG_SPACE(size_of::<RawFd>() as u32) as _;
        if libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

impl UnotifyChild {
    /// The `pre_exec` step: install the notification filter (listener
    /// fd returned by the kernel), hand it to the parent, close the
    /// child's copy — the fd survives in the parent, and the filter's
    /// notification state survives `exec`.
    pub(crate) fn apply(&self) -> io::Result<()> {
        let (listener, sent) = match &self.handoff {
            Handoff::Sent(sock) => {
                let listener = install_listener(&self.program)?;
                (listener, send_listener(*sock, listener))
            }
            Handoff::Pulled(sock) => {
                let listener = install(&self.program, FLAG_WAIT_KILLABLE_RECV)?;
                (listener, offer(sock.as_raw_fd(), listener))
            }
        };
        // Closing our copy is safe: the parent holds a reference from
        // SCM_RIGHTS and the kernel keeps the notification object
        // alive for the filter. A send failure still reports below.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::close(listener) };
        sent
    }
}

/// Arm the notification stage on a prepared sandbox: build the
/// handoff socketpair and stage the child-side artifacts.
/// `watched_nrs` is the syscall-number set the filter notifies on
/// (native arch — see [`notify_program`]). Parent-side, allocation-ful
/// — call before `attach_linux_pre_exec*`.
pub(in crate::warden) fn enable_unotify(
    bits: &mut LinuxSandboxBits,
    watched_nrs: &[u32],
) -> Result<UnotifyParent, WardenError> {
    if AUDIT_ARCH_NATIVE == 0 {
        return Err(WardenError::sandbox_setup(
            SandboxStage::Prepare,
            "seccomp user-notification PoC is built only for x86_64/aarch64",
        ));
    }
    // Build the program before any fd is opened — an empty or
    // oversized watch list overflows the u8 BPF jump offsets (see
    // [`notify_program`]), so it is refused here rather than silently
    // mis-wiring the filter.
    let program = notify_program(watched_nrs).ok_or_else(|| {
        WardenError::sandbox_setup(
            SandboxStage::Prepare,
            format!(
                "seccomp user-notification watch list must be 1-249 syscall numbers (got {})",
                watched_nrs.len()
            ),
        )
    })?;
    let mut pair = [0 as RawFd; 2];
    // Safety: standard socketpair; `pair` receives two owned fds.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            0,
            pair.as_mut_ptr(),
        )
    };
    if rc < 0 {
        return Err(WardenError::sandbox_setup(
            SandboxStage::Prepare,
            format!(
                "seccomp user-notification socketpair failed: {}",
                io::Error::last_os_error()
            ),
        ));
    }
    bits.unotify = Some(UnotifyChild {
        program,
        handoff: Handoff::Sent(pair[0]),
    });
    // Safety: `pair[1]` is a live fd owned by this call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sock = unsafe { File::from_raw_fd(pair[1]) };
    Ok(UnotifyParent { sock })
}

impl UnotifyParent {
    /// Receive the listener fd the child's `pre_exec` sent. Bounded by
    /// a poll timeout — a spawn that succeeded without handing the fd
    /// over is a bug, but the error must surface rather than hang.
    pub(in crate::warden) fn recv_listener(&self) -> io::Result<File> {
        let fd = self.sock.as_raw_fd();
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // Safety: `pfd` lives for the call.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let rc = unsafe { libc::poll(&mut pfd, 1, 10_000) };
        if rc <= 0 {
            return Err(if rc == 0 {
                io::Error::new(io::ErrorKind::TimedOut, "listener handoff timed out")
            } else {
                io::Error::last_os_error()
            });
        }
        let mut byte = [0u8; 1];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: 1,
        };
        let mut control = CmsgBuf { bytes: [0u8; 64] };
        // Safety: same layout the child wrote; `control` fits one fd.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov as *mut _;
            msg.msg_iovlen = 1;
            msg.msg_control = control.bytes.as_mut_ptr().cast();
            // `msg_controllen`/`cmsg_len` are `size_t` on glibc and
            // `socklen_t` on musl — `as _` lands the field width, and
            // the length checks below compare in u64 where either
            // width fits.
            msg.msg_controllen = control.bytes.len() as _;
            let n = libc::recvmsg(fd, &mut msg, libc::MSG_CMSG_CLOEXEC);
            if n <= 0 {
                return Err(if n == 0 {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "handoff socket closed")
                } else {
                    io::Error::last_os_error()
                });
            }
            // A truncated or undersized control block can never carry a
            // complete fd — reject before trusting the cmsg layout.
            if msg.msg_flags & libc::MSG_CTRUNC != 0
                || (msg.msg_controllen as u64) < libc::CMSG_LEN(size_of::<RawFd>() as u32) as u64
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "listener handoff control data truncated",
                ));
            }
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if cmsg.is_null()
                || (*cmsg).cmsg_level != libc::SOL_SOCKET
                || (*cmsg).cmsg_type != libc::SCM_RIGHTS
                || ((*cmsg).cmsg_len as u64) < libc::CMSG_LEN(size_of::<RawFd>() as u32) as u64
            {
                // A datagram without an fd is a diagnostic byte the
                // child sent instead of the listener (e.g. `b'N'` when
                // it could not set no_new_privs) — surface it.
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "listener handoff carried no fd (diagnostic byte {:?})",
                        byte[0] as char
                    ),
                ));
            }
            let listener = libc::CMSG_DATA(cmsg).cast::<RawFd>().read_unaligned();
            Ok(File::from_raw_fd(listener))
        }
    }
}

/// Tells the parent which fd to take, and waits until it has. Plain `read`
/// and `write`: the filter already watches `sendmsg`. No allocation.
fn offer(sock: RawFd, listener: RawFd) -> io::Result<()> {
    let mut said = [0u8; 8];
    said[..4].copy_from_slice(&std::process::id().to_ne_bytes());
    said[4..].copy_from_slice(&listener.to_ne_bytes());
    // Safety: `said` is live for the call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::write(sock, said.as_ptr().cast(), said.len()) } != said.len() as isize {
        return Err(io::Error::last_os_error());
    }
    let mut errno = [0u8; 4];
    loop {
        // Safety: `errno` is live for the call.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let n = unsafe { libc::read(sock, errno.as_mut_ptr().cast(), errno.len()) };
        if n == errno.len() as isize {
            break;
        }
        let e = io::Error::last_os_error();
        if n < 0 && e.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(io::Error::from_raw_os_error(libc::EPIPE));
    }
    match i32::from_ne_bytes(errno) {
        0 => Ok(()),
        errno => Err(io::Error::from_raw_os_error(errno)),
    }
}

/// Parent side of [`enable_pulled`].
pub(in crate::warden) struct UnotifyPull<T> {
    sock: std::sync::Arc<UnixStream>,
    thread: Option<std::thread::JoinHandle<io::Result<T>>>,
}

/// Arms `program` like [`enable_unotify`], for a filter that watches
/// `sendmsg` too: the child cannot send the listener then, as nobody would
/// answer the notification. It waits in `pre_exec` instead, until a thread of
/// this process has taken the fd with `pidfd_getfd` and `start` has returned.
/// So the program runs only if there is somebody to answer its calls.
pub(in crate::warden) fn enable_pulled<T: Send + 'static>(
    bits: &mut LinuxSandboxBits,
    program: Vec<libc::sock_filter>,
    start: impl FnOnce(OwnedFd) -> io::Result<T> + Send + 'static,
) -> io::Result<UnotifyPull<T>> {
    let (ours, childs) = UnixStream::pair()?;
    let ours = std::sync::Arc::new(ours);
    let thread = std::thread::Builder::new()
        .name("unotify-handoff".to_string())
        .spawn({
            let ours = ours.clone();
            move || {
                let _closes = Closes(&ours);
                take_offered(&ours, start)
            }
        })?;
    bits.unotify = Some(UnotifyChild {
        program,
        handoff: Handoff::Pulled(childs.into()),
    });
    Ok(UnotifyPull {
        sock: ours,
        thread: Some(thread),
    })
}

/// Ends the wait of the child, also after a panic.
struct Closes<'a>(&'a UnixStream);

impl Drop for Closes<'_> {
    fn drop(&mut self) {
        let _ = self.0.shutdown(std::net::Shutdown::Both);
    }
}

fn take_offered<T>(
    sock: &UnixStream,
    start: impl FnOnce(OwnedFd) -> io::Result<T>,
) -> io::Result<T> {
    let (mut from, mut to) = (sock, sock);
    let mut said = [0u8; 8];
    from.read_exact(&mut said)?;
    let pid = u32::from_ne_bytes([said[0], said[1], said[2], said[3]]);
    let fd = u32::from_ne_bytes([said[4], said[5], said[6], said[7]]);
    let started = super::notif::pin_child_fd(pid, u64::from(fd)).and_then(start);
    let errno = match &started {
        Ok(_) => 0,
        Err(e) => e.raw_os_error().unwrap_or(libc::EIO),
    };
    to.write_all(&errno.to_ne_bytes())?;
    started
}

impl<T> UnotifyPull<T> {
    /// What `start` returned, once the child was started or was not.
    /// `UnexpectedEof` means that the child did not get that far.
    pub(in crate::warden) fn finish(mut self) -> io::Result<T> {
        // Ends a thread that the child never told anything.
        let _ = self.sock.shutdown(std::net::Shutdown::Read);
        let thread = self.thread.take().expect("taken only here and in drop");
        thread
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("the listener handoff panicked")))
    }
}

impl<T> Drop for UnotifyPull<T> {
    fn drop(&mut self) {
        let _ = self.sock.shutdown(std::net::Shutdown::Both);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

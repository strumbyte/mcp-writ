//! The memory and descriptors of a supervised process.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

use crate::warden::unotify::notif::{pin_child_fd, read_remote};

/// What the kernel accepts in one call (`UIO_MAXIOV`).
pub(super) const MAX_PARTS: usize = 1024;
/// `struct msghdr` and `struct mmsghdr` of a 64-bit kernel.
pub(super) const MSGHDR: usize = 56;
pub(super) const MMSGHDR: usize = 64;

/// The header of a message, as the kernel would read it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Header {
    pub(super) name: u64,
    pub(super) name_len: i32,
    pub(super) parts: u64,
    pub(super) part_count: u64,
    pub(super) control: u64,
    pub(super) control_len: u64,
}

impl Header {
    pub(super) fn read(pid: u32, at: u64) -> Result<Self, i32> {
        let mut raw = [0u8; MSGHDR];
        read(pid, at, &mut raw)?;
        Ok(Self::parse(&raw))
    }

    pub(super) fn parse(raw: &[u8; MSGHDR]) -> Self {
        let long = |at: usize| u64::from_ne_bytes(raw[at..at + 8].try_into().expect("8 bytes"));
        Self {
            name: long(0),
            name_len: i32::from_ne_bytes(raw[8..12].try_into().expect("4 bytes")),
            parts: long(16),
            part_count: long(24),
            control: long(32),
            control_len: long(40),
        }
    }

    /// The kernel cuts a longer address off at `sockaddr_storage`.
    pub(super) fn read_name(&self, pid: u32) -> Result<Option<Vec<u8>>, i32> {
        if self.name == 0 || self.name_len == 0 {
            return Ok(None);
        }
        if self.name_len < 0 {
            return Err(libc::EINVAL);
        }
        read_vec(pid, self.name, (self.name_len as usize).min(128)).map(Some)
    }
}

/// Buffers in the memory of a process.
#[derive(Clone, Debug, Default)]
pub(super) struct Parts(pub(super) Vec<(u64, usize)>);

impl Parts {
    pub(super) fn one(at: u64, len: u64) -> Self {
        Self(vec![(at, usize::try_from(len).unwrap_or(usize::MAX))])
    }

    pub(super) fn read(pid: u32, header: &Header) -> Result<Self, i32> {
        let count = usize::try_from(header.part_count).unwrap_or(usize::MAX);
        if count > MAX_PARTS {
            return Err(libc::EMSGSIZE);
        }
        let raw = read_vec(pid, header.parts, count * 16)?;
        let (fields, _) = raw.as_chunks::<8>();
        let parts = fields.as_chunks::<2>().0.iter().map(|[at, len]| {
            let len = isize::try_from(u64::from_ne_bytes(*len)).map_err(|_| libc::EINVAL)?;
            Ok((u64::from_ne_bytes(*at), len as usize))
        });
        parts.collect::<Result<_, i32>>().map(Self)
    }

    /// The kernel does not move more than this in one call.
    pub(super) fn len(&self) -> usize {
        let all = self.0.iter().fold(0usize, |n, p| n.saturating_add(p.1));
        all.min(0x7fff_f000)
    }

    /// The pieces of `len` bytes after the first `from`.
    fn window(&self, from: usize, len: usize) -> Vec<libc::iovec> {
        let (mut skip, mut left) = (from, len);
        let mut out = Vec::new();
        for &(at, size) in &self.0 {
            let (at, size) = (at.wrapping_add(skip.min(size) as u64), {
                let rest = size.saturating_sub(skip);
                skip = skip.saturating_sub(size);
                rest.min(left)
            });
            if size > 0 {
                out.push(libc::iovec {
                    iov_base: at as usize as *mut libc::c_void,
                    iov_len: size,
                });
                left -= size;
            }
        }
        out
    }

    pub(super) fn copy_in(&self, pid: u32, from: usize, len: usize) -> Result<Vec<u8>, i32> {
        let mut out = vec![0u8; len];
        if len > 0 {
            transfer(pid, out.as_mut_ptr(), len, &self.window(from, len), false)?;
        }
        Ok(out)
    }

    /// Fills the buffers with as much of `data` as fits.
    pub(super) fn copy_out(&self, pid: u32, data: &[u8]) -> Result<(), i32> {
        let len = data.len().min(self.len());
        if len == 0 {
            return Ok(());
        }
        let ours = data.as_ptr().cast_mut();
        transfer(pid, ours, len, &self.window(0, len), true)
    }
}

/// `process_vm_readv`, or `process_vm_writev` if `out`, which only reads `ours`.
fn transfer(
    pid: u32,
    ours: *mut u8,
    len: usize,
    theirs: &[libc::iovec],
    out: bool,
) -> Result<(), i32> {
    let local = libc::iovec {
        iov_base: ours.cast(),
        iov_len: len,
    };
    let call = if out {
        libc::SYS_process_vm_writev
    } else {
        libc::SYS_process_vm_readv
    };
    // All of them `unsigned long`: see `read_remote`.
    let (one, count, flags): (libc::c_ulong, libc::c_ulong, libc::c_ulong) =
        (1, theirs.len() as libc::c_ulong, 0);
    // Safety: `ours` has `len` bytes; the kernel checks the other side.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let n = unsafe {
        libc::syscall(
            call,
            pid as libc::pid_t,
            &raw const local,
            one,
            theirs.as_ptr(),
            count,
            flags,
        )
    };
    if n < 0 {
        return Err(errno());
    }
    if n as usize != len {
        return Err(libc::EFAULT);
    }
    Ok(())
}

pub(super) fn read(pid: u32, at: u64, into: &mut [u8]) -> Result<(), i32> {
    read_remote(pid, at, into).map_err(|e| match e.raw_os_error() {
        Some(libc::EIO) | None => libc::EFAULT,
        Some(errno) => errno,
    })
}

pub(super) fn read_vec(pid: u32, at: u64, len: usize) -> Result<Vec<u8>, i32> {
    let mut out = vec![0u8; len];
    if len > 0 {
        read(pid, at, &mut out)?;
    }
    Ok(out)
}

pub(super) fn write(pid: u32, at: u64, data: &[u8]) -> Result<(), i32> {
    Parts::one(at, data.len() as u64).copy_out(pid, data)
}

/// The open file behind descriptor `fd` of thread `tid`. Whatever the process
/// does to its descriptors after this, the result stays the same file.
pub(super) fn pin(tid: u32, fd: u64) -> Result<OwnedFd, i32> {
    // Before Linux 6.9 only the first thread of a process can be opened. The
    // threads of a process share their descriptors, unless one left on
    // purpose: then another file of the same process is judged and used.
    let pinned = pin_child_fd(tid, fd).or_else(|e| match e.raw_os_error() {
        Some(libc::EINVAL | libc::ENOENT | libc::ESRCH) => match leader(tid) {
            Some(pid) if pid != tid => pin_child_fd(pid, fd),
            _ => Err(e),
        },
        _ => Err(e),
    });
    pinned.map_err(|e| match e.raw_os_error() {
        Some(libc::EBADF) => libc::EBADF,
        _ => libc::EACCES,
    })
}

/// The first thread of the process that `tid` belongs to.
pub(super) fn leader(tid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{tid}/status")).ok()?;
    let line = status.lines().find_map(|l| l.strip_prefix("Tgid:"))?;
    line.trim().parse().ok()
}

/// What a message carries beside its data.
#[derive(Debug, Default)]
pub(super) struct Control {
    /// Laid out for the kernel, with descriptors of this process.
    pub(super) bytes: Vec<u8>,
    /// Open as long as `bytes` names them.
    _files: Vec<OwnedFd>,
}

impl Control {
    /// `local` is for a socket that only reaches the process itself.
    pub(super) fn read(tid: u32, header: &Header, local: bool) -> Result<Self, i32> {
        if header.control == 0 || header.control_len == 0 {
            return Ok(Self::default());
        }
        // More than the kernel takes by default.
        if header.control_len > 64 * 1024 {
            return Err(libc::ENOBUFS);
        }
        let raw = read_vec(tid, header.control, header.control_len as usize)?;
        Self::translate(raw, local, |fd| pin(tid, fd))
    }

    fn translate(
        mut bytes: Vec<u8>,
        local: bool,
        mut pin: impl FnMut(u64) -> Result<OwnedFd, i32>,
    ) -> Result<Self, i32> {
        const HEAD: usize = 16;
        let mut files = Vec::new();
        let mut at = 0;
        while bytes.len() - at >= HEAD {
            let int = |bytes: &[u8], at: usize| {
                i32::from_ne_bytes(bytes[at..at + 4].try_into().expect("4 bytes"))
            };
            let len = u64::from_ne_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
            let len = usize::try_from(len).map_err(|_| libc::EINVAL)?;
            if len < HEAD || len > bytes.len() - at {
                return Err(libc::EINVAL);
            }
            let kind = (int(&bytes, at + 8), int(&bytes, at + 12));
            if local && kind == (libc::SOL_SOCKET, libc::SCM_RIGHTS) {
                for fd in (at + HEAD..at + len - (len - HEAD) % 4).step_by(4) {
                    let file = pin(int(&bytes, fd) as u32 as u64)?;
                    bytes[fd..fd + 4].copy_from_slice(&file.as_raw_fd().to_ne_bytes());
                    files.push(file);
                }
            } else if local || !HARMLESS.contains(&kind) {
                return Err(libc::EPERM);
            }
            at = (at + len).next_multiple_of(8).min(bytes.len());
        }
        Ok(Self {
            bytes,
            _files: files,
        })
    }
}

/// Options of a datagram that leave its destination alone. A route through
/// other hosts (`IP_RETOPTS`, `IPV6_RTHDR`) would not.
const HARMLESS: &[(i32, i32)] = &[
    (libc::IPPROTO_IP, libc::IP_TOS),
    (libc::IPPROTO_IP, libc::IP_TTL),
    (libc::IPPROTO_IP, libc::IP_PKTINFO),
    (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO),
    (libc::IPPROTO_IPV6, libc::IPV6_HOPLIMIT),
    (libc::IPPROTO_IPV6, libc::IPV6_TCLASS),
    (libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG),
    (libc::SOL_UDP, libc::UDP_SEGMENT),
];

pub(super) fn errno() -> i32 {
    io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_spans_the_buffers() {
        let parts = Parts(vec![(100, 4), (0, 0), (200, 10), (300, 5)]);
        assert_eq!(parts.len(), 19);
        let window = |from, len| -> Vec<(usize, usize)> {
            let window = parts.window(from, len);
            window
                .iter()
                .map(|v| (v.iov_base as usize, v.iov_len))
                .collect()
        };
        assert_eq!(window(0, 19), [(100, 4), (200, 10), (300, 5)]);
        assert_eq!(window(2, 5), [(102, 2), (200, 3)]);
        assert_eq!(window(4, 10), [(200, 10)]);
        assert_eq!(window(16, 3), [(302, 3)]);
    }

    #[test]
    fn own_memory_goes_both_ways() {
        let me = std::process::id();
        let (a, mut b) = ([1u8, 2, 3], [0u8; 4]);
        let from = Parts(vec![(a.as_ptr() as u64, 3), (a.as_ptr() as u64, 1)]);
        assert_eq!(from.copy_in(me, 1, 3).unwrap(), [2, 3, 1]);
        let to = Parts::one(b.as_mut_ptr() as u64, 4);
        to.copy_out(me, &[9, 8]).unwrap();
        assert_eq!(std::hint::black_box(b), [9, 8, 0, 0]);
        assert_eq!(Parts::one(8, 4).copy_in(me, 0, 4), Err(libc::EFAULT));
    }

    fn control(level: i32, kind: i32, data: &[u8]) -> Vec<u8> {
        let mut out = (16 + data.len() as u64).to_ne_bytes().to_vec();
        out.extend(level.to_ne_bytes());
        out.extend(kind.to_ne_bytes());
        out.extend(data);
        out.resize(out.len().next_multiple_of(8), 0);
        out
    }

    #[test]
    fn a_datagram_keeps_only_harmless_options() {
        let refuse = |fd: u64| -> Result<OwnedFd, i32> { panic!("pinned {fd}") };
        let ttl = control(libc::IPPROTO_IP, libc::IP_TTL, &64i32.to_ne_bytes());
        let kept = Control::translate(ttl.clone(), false, refuse).unwrap();
        assert_eq!(kept.bytes, ttl);
        for (level, kind) in [
            (libc::IPPROTO_IP, libc::IP_RETOPTS),
            (libc::IPPROTO_IPV6, libc::IPV6_RTHDR),
            (libc::SOL_SOCKET, libc::SCM_RIGHTS),
            (libc::SOL_SOCKET, libc::SCM_CREDENTIALS),
        ] {
            // Also behind one that is fine.
            let bytes = [ttl.clone(), control(level, kind, &[0; 4])].concat();
            let refused = Control::translate(bytes, false, refuse);
            assert_eq!(refused.unwrap_err(), libc::EPERM, "{level} {kind}");
        }
        let mut short = ttl;
        short[0] = 200;
        let refused = Control::translate(short, false, refuse);
        assert_eq!(refused.unwrap_err(), libc::EINVAL);
    }

    #[test]
    fn passed_descriptors_are_translated() {
        let asked = std::cell::RefCell::new(Vec::new());
        let data = [7i32.to_ne_bytes(), 9i32.to_ne_bytes()].concat();
        let bytes = control(libc::SOL_SOCKET, libc::SCM_RIGHTS, &data);
        let out = Control::translate(bytes, true, |fd| {
            asked.borrow_mut().push(fd);
            Ok(std::fs::File::open("/dev/null").unwrap().into())
        })
        .unwrap();
        assert_eq!(*asked.borrow(), [7, 9]);
        let (named, _) = out.bytes[16..24].as_chunks();
        let named: Vec<i32> = named.iter().map(|b| i32::from_ne_bytes(*b)).collect();
        let files: Vec<i32> = out._files.iter().map(AsRawFd::as_raw_fd).collect();
        assert_eq!(named, files);
    }
}

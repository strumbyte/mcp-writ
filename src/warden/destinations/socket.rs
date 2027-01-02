//! Sockets of a supervised process, and the addresses it names.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::time::Duration;

use super::remote::{self, Control, errno};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Tcp,
    Udp,
    /// One end of a `socketpair`: its filter lets a process create no other
    /// socket of this family.
    Local,
    Other,
}

/// A socket of the process, held by this one.
pub(super) struct Socket {
    pub(super) fd: OwnedFd,
    pub(super) kind: Kind,
    pub(super) v6: bool,
    /// What is sent in one call arrives as one piece, or not at all.
    pub(super) whole: bool,
    /// Stays the same for all descriptors of the socket.
    pub(super) cookie: u64,
    /// The thread that named it, and the descriptor it used.
    pub(super) at: (u32, u64),
}

impl Socket {
    /// Descriptor `at.1` of thread `at.0`.
    pub(super) fn pin(at: (u32, u64)) -> Result<Self, i32> {
        let fd = remote::pin(at.0, at.1)?;
        let raw = fd.as_raw_fd();
        let domain: i32 = option(raw, libc::SOL_SOCKET, libc::SO_DOMAIN)?;
        let protocol: i32 = option(raw, libc::SOL_SOCKET, libc::SO_PROTOCOL)?;
        let kind = match (domain, protocol) {
            (libc::AF_INET | libc::AF_INET6, libc::IPPROTO_TCP) => Kind::Tcp,
            (libc::AF_INET | libc::AF_INET6, libc::IPPROTO_UDP) => Kind::Udp,
            (libc::AF_UNIX, _) => Kind::Local,
            _ => Kind::Other,
        };
        Ok(Self {
            kind,
            v6: domain == libc::AF_INET6,
            whole: option::<i32>(raw, libc::SOL_SOCKET, libc::SO_TYPE)? != libc::SOCK_STREAM,
            cookie: option(raw, libc::SOL_SOCKET, libc::SO_COOKIE)?,
            fd,
            at,
        })
    }

    pub(super) fn raw(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Whether the process expects its calls on the socket to wait.
    pub(super) fn waits(&self, flags: i32) -> bool {
        flags & libc::MSG_DONTWAIT == 0 && status_flags(self.raw()) & libc::O_NONBLOCK == 0
    }

    /// `SO_RCVTIMEO` or `SO_SNDTIMEO`.
    pub(super) fn timeout(&self, name: i32) -> Option<Duration> {
        let limit: [i64; 2] = option(self.raw(), libc::SOL_SOCKET, name).ok()?;
        let limit = Duration::from_secs(u64::try_from(limit[0]).ok()?)
            + Duration::from_micros(u64::try_from(limit[1]).ok()?);
        (!limit.is_zero()).then_some(limit)
    }

    /// `connect`, which never waits: then it is `EINPROGRESS`.
    pub(super) fn connect(&self, to: &RawAddr) -> i32 {
        let before = status_flags(self.raw());
        let waits = before & libc::O_NONBLOCK == 0;
        if waits {
            // Another thread of the process can see this for a moment.
            set_status_flags(self.raw(), before | libc::O_NONBLOCK);
        }
        // Safety: `to` has the length it gives.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let rc = unsafe { libc::connect(self.raw(), to.bytes.as_ptr().cast(), to.len) };
        let result = if rc == 0 { 0 } else { errno() };
        if waits {
            set_status_flags(self.raw(), before);
        }
        result
    }

    /// `sendmsg`, which never waits and raises no signal.
    pub(super) fn send(
        &self,
        to: Option<&RawAddr>,
        data: &[u8],
        control: &Control,
        flags: i32,
    ) -> Result<usize, i32> {
        let part = libc::iovec {
            iov_base: data.as_ptr().cast_mut().cast(),
            iov_len: data.len(),
        };
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = (&raw const part).cast_mut();
        message.msg_iovlen = 1;
        if let Some(to) = to {
            message.msg_name = to.bytes.as_ptr().cast_mut().cast();
            message.msg_namelen = to.len;
        }
        if !control.bytes.is_empty() {
            message.msg_control = control.bytes.as_ptr().cast_mut().cast();
            message.msg_controllen = control.bytes.len() as _;
        }
        let flags = flags | libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL;
        // Safety: `message` names live buffers, which the call only reads.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let n = unsafe { libc::sendmsg(self.raw(), &message, flags) };
        usize::try_from(n).map_err(|_| errno())
    }

    /// `recvmsg` without control messages, which never waits.
    pub(super) fn receive(&self, len: usize, flags: i32) -> Result<Received, i32> {
        let mut data = vec![0u8; len];
        let mut from = RawAddr::default();
        let part = libc::iovec {
            iov_base: data.as_mut_ptr().cast(),
            iov_len: len,
        };
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = (&raw const part).cast_mut();
        message.msg_iovlen = 1;
        message.msg_name = from.bytes.as_mut_ptr().cast();
        message.msg_namelen = from.bytes.len() as u32;
        // Safety: `message` names live buffers of the lengths given.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let n = unsafe { libc::recvmsg(self.raw(), &mut message, flags | libc::MSG_DONTWAIT) };
        let result = usize::try_from(n).map_err(|_| errno())?;
        from.len = message.msg_namelen.min(from.bytes.len() as u32);
        // With `MSG_TRUNC` the result can be longer than the buffer.
        data.truncate(result);
        Ok(Received {
            data,
            result,
            from,
            flags: message.msg_flags,
        })
    }
}

pub(super) struct Received {
    pub(super) data: Vec<u8>,
    pub(super) result: usize,
    pub(super) from: RawAddr,
    pub(super) flags: i32,
}

/// An option of fixed size.
fn option<T: Copy + Default>(fd: RawFd, level: i32, name: i32) -> Result<T, i32> {
    let mut value = T::default();
    let mut len = size_of::<T>() as libc::socklen_t;
    // Safety: `value` has the length given.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let rc = unsafe { libc::getsockopt(fd, level, name, (&raw mut value).cast(), &mut len) };
    if rc == 0 { Ok(value) } else { Err(errno()) }
}

fn status_flags(fd: RawFd) -> i32 {
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::fcntl(fd, libc::F_GETFL) }
}

fn set_status_flags(fd: RawFd, flags: i32) {
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::fcntl(fd, libc::F_SETFL, flags) };
}

/// An address in the layout of the kernel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct RawAddr {
    bytes: [u8; 28],
    len: libc::socklen_t,
}

impl RawAddr {
    /// Takes the destination of a socket away.
    pub(super) fn none() -> Self {
        Self {
            len: 16,
            ..Self::default()
        }
    }

    pub(super) fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
}

/// A destination. What is judged and what the kernel gets are made from this
/// one value, never from the bytes of the process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Place {
    /// An IPv4 address also if it was written as `::ffff:a.b.c.d`.
    pub(super) ip: IpAddr,
    pub(super) port: u16,
    /// The interface of a link-local address.
    scope: u32,
}

impl Place {
    /// For a socket of the family `v6`.
    pub(super) fn raw(&self, v6: bool) -> RawAddr {
        let mut out = RawAddr::default();
        out.bytes[2..4].copy_from_slice(&self.port.to_be_bytes());
        let ip = match (self.ip, v6) {
            (IpAddr::V4(ip), false) => {
                out.bytes[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
                out.bytes[4..8].copy_from_slice(&ip.octets());
                out.len = 16;
                return out;
            }
            (IpAddr::V4(ip), true) => ip.to_ipv6_mapped(),
            (IpAddr::V6(ip), _) => ip,
        };
        out.bytes[..2].copy_from_slice(&(libc::AF_INET6 as u16).to_ne_bytes());
        out.bytes[8..24].copy_from_slice(&ip.octets());
        out.bytes[24..28].copy_from_slice(&self.scope.to_ne_bytes());
        out.len = 28;
        out
    }
}

impl From<SocketAddr> for Place {
    fn from(at: SocketAddr) -> Self {
        Self {
            ip: at.ip(),
            port: at.port(),
            scope: 0,
        }
    }
}

/// What the bytes of an address mean to a socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Named {
    To(Place),
    /// `AF_UNSPEC`.
    Nothing,
}

/// Reads an address as the kernel would for a TCP or UDP socket. `sending` is
/// false for `connect`.
pub(super) fn parse(bytes: &[u8], kind: Kind, v6: bool, sending: bool) -> Result<Named, i32> {
    let Some((family, rest)) = bytes.split_first_chunk::<2>() else {
        return Err(libc::EINVAL);
    };
    let port = |rest: &[u8]| u16::from_be_bytes([rest[0], rest[1]]);
    let (ip, port, scope) = match i32::from(u16::from_ne_bytes(*family)) {
        // To a send on an IPv4 socket this is an IPv4 address.
        libc::AF_UNSPEC if v6 || !sending => return Ok(Named::Nothing),
        libc::AF_INET | libc::AF_UNSPEC => {
            if v6 && kind == Kind::Tcp {
                return Err(libc::EAFNOSUPPORT);
            }
            let rest = rest.get(..14).ok_or(libc::EINVAL)?;
            let ip = Ipv4Addr::new(rest[2], rest[3], rest[4], rest[5]);
            (IpAddr::V4(ip), port(rest), 0)
        }
        libc::AF_INET6 => {
            if !v6 {
                return Err(libc::EAFNOSUPPORT);
            }
            // The oldest layout ends before the scope.
            let rest = rest.get(..22).ok_or(libc::EINVAL)?;
            let octets: [u8; 16] = rest[6..22].try_into().expect("16 bytes");
            let ip = Ipv6Addr::from(octets);
            let scope = bytes
                .get(24..28)
                .filter(|_| ip.is_unicast_link_local() || ip.is_multicast())
                .map_or(0, |s| u32::from_ne_bytes(s.try_into().expect("4 bytes")));
            let folded = ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4);
            (folded, port(rest), scope)
        }
        _ => return Err(libc::EAFNOSUPPORT),
    };
    // The kernel takes "no address" for this machine.
    let ip = match ip {
        IpAddr::V4(ip) if ip.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
        IpAddr::V6(ip) if ip.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
        ip => ip,
    };
    Ok(Named::To(Place { ip, port, scope }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place(at: &str) -> Place {
        Place::from(at.parse::<SocketAddr>().unwrap())
    }

    #[test]
    fn an_address_is_read_back_as_it_was_written() {
        for (at, v6) in [
            ("192.0.2.1:443", false),
            ("192.0.2.1:443", true),
            ("[2001:db8::1]:53", true),
        ] {
            let raw = place(at).raw(v6);
            for kind in [Kind::Tcp, Kind::Udp] {
                let read = parse(raw.bytes(), kind, v6, true);
                assert_eq!(read, Ok(Named::To(place(at))), "{at}");
            }
        }
    }

    #[test]
    fn no_address_is_this_machine() {
        for (at, v6, means) in [
            ("0.0.0.0:80", false, "127.0.0.1:80"),
            ("0.0.0.0:80", true, "127.0.0.1:80"),
            ("[::]:80", true, "[::1]:80"),
        ] {
            let read = parse(place(at).raw(v6).bytes(), Kind::Udp, v6, true);
            assert_eq!(read, Ok(Named::To(place(means))), "{at}");
        }
    }

    #[test]
    fn families_follow_the_kernel() {
        let v4 = place("192.0.2.1:443").raw(false);
        let v6 = place("[2001:db8::1]:443").raw(true);
        let refused = Err(libc::EAFNOSUPPORT);
        assert_eq!(parse(v6.bytes(), Kind::Udp, false, true), refused);
        assert_eq!(parse(v4.bytes(), Kind::Tcp, true, false), refused);
        assert_eq!(parse(&[1, 0, b'/'], Kind::Udp, false, true), refused);

        // `AF_UNSPEC` names an address only to a send on an IPv4 socket.
        let mut unspecific = v4.bytes().to_vec();
        unspecific[..2].fill(0);
        let read = |v6, sending| parse(&unspecific, Kind::Udp, v6, sending);
        assert_eq!(read(false, true), Ok(Named::To(place("192.0.2.1:443"))));
        assert_eq!(read(true, true), Ok(Named::Nothing));
        assert_eq!(read(false, false), Ok(Named::Nothing));

        let short = Err(libc::EINVAL);
        assert_eq!(parse(&v4.bytes()[..8], Kind::Udp, false, true), short);
        assert_eq!(parse(&v6.bytes()[..20], Kind::Udp, true, true), short);
        assert_eq!(parse(&[2], Kind::Udp, false, true), short);
    }

    /// A scope selects an interface, so it is kept only where it has to be.
    #[test]
    fn only_a_link_local_address_keeps_its_scope() {
        for (ip, kept) in [("fe80::1", 3), ("2001:db8::1", 0)] {
            let named = Place {
                ip: ip.parse().unwrap(),
                port: 1,
                scope: 3,
            };
            let Ok(Named::To(read)) = parse(named.raw(true).bytes(), Kind::Udp, true, true) else {
                panic!("not read: {ip}");
            };
            assert_eq!(read.scope, kept, "{ip}");
        }
    }
}

//! Takes the TCP connections of a program that knows nothing of proxies to
//! the proxy of its process.
//!
//! On macOS `sandbox-exec` lets a process reach only its proxy. Loaded into a
//! program with `DYLD_INSERT_LIBRARIES`, this library stands in for these:
//!
//! - `getaddrinfo` gives each name an address of its own from 198.18.0.0/15,
//!   which is set aside for tests of networks. Nothing is looked up.
//! - `connect` to such an address, or to any other outside this machine, asks
//!   the proxy for the name or address instead.
//! - The functions that start a program see to it that the library stays with
//!   that one too (`start.rs`).
//!
//! It is no protection and needs none: the sandbox is what closes every other
//! way, and the proxy judges what it is asked for. Without the library, or in
//! a program that goes past it, a connection fails.
//!
//! No part of mcp-writ itself: `build.rs` builds it with nothing but `rustc`,
//! and mcp-writ carries the result (`../library.rs`). It also builds for
//! Linux, where `LD_PRELOAD` loads it, to test it without a Mac.

mod handoff;
mod start;

use std::collections::HashMap;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::io::Error;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Mutex, OnceLock};

/// The numbers that the two systems do not share.
#[cfg(target_os = "macos")]
mod os {
    pub const AF_INET6: i32 = 30;
    pub const SOL_SOCKET: i32 = 0xffff;
    pub const SO_TYPE: i32 = 0x1008;
    pub const SO_ERROR: i32 = 0x1007;
    pub const IPV6_V6ONLY: i32 = 27;
    pub const O_NONBLOCK: i32 = 0x4;
    pub const EINPROGRESS: i32 = 36;
    pub const ECONNREFUSED: i32 = 61;
    pub const EAI_NONAME: i32 = 8;
    /// A closed connection is told by the result, not by a signal.
    pub const MSG_NOSIGNAL: i32 = 0x80000;
    pub const AI_NUMERICSERV: i32 = 0x1000;
}
#[cfg(target_os = "linux")]
mod os {
    pub const AF_INET6: i32 = 10;
    pub const SOL_SOCKET: i32 = 1;
    pub const SO_TYPE: i32 = 3;
    pub const SO_ERROR: i32 = 4;
    pub const IPV6_V6ONLY: i32 = 26;
    pub const O_NONBLOCK: i32 = 0x800;
    pub const EINPROGRESS: i32 = 115;
    pub const ECONNREFUSED: i32 = 111;
    pub const EAI_NONAME: i32 = -2;
    pub const MSG_NOSIGNAL: i32 = 0x4000;
    pub const AI_NUMERICSERV: i32 = 0x400;
}
use os::*;

const AF_UNSPEC: i32 = 0;
const AF_INET: i32 = 2;
const SOCK_STREAM: i32 = 1;
const IPPROTO_IPV6: i32 = 41;
const F_GETFL: i32 = 3;
const AI_CANONNAME: i32 = 2;
const AI_NUMERICHOST: i32 = 4;
const EPERM: i32 = 1;
const EINTR: i32 = 4;
const POLLOUT: i16 = 4;

/// The start of `addrinfo`, which is the same on both systems. The rest holds
/// pointers, which are zero in a hint.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Hints {
    flags: c_int,
    family: c_int,
    socktype: c_int,
    protocol: c_int,
    rest: [usize; 4],
}

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

unsafe extern "C" {
    fn getsockopt(fd: c_int, level: c_int, name: c_int, value: *mut c_void, len: *mut u32)
    -> c_int;
    fn setsockopt(fd: c_int, level: c_int, name: c_int, value: *const c_void, len: u32) -> c_int;
    fn fcntl(fd: c_int, command: c_int, ...) -> c_int;
    fn poll(fds: *mut PollFd, count: usize, timeout: c_int) -> c_int;
    fn send(fd: c_int, data: *const c_void, len: usize, flags: c_int) -> isize;
    fn recv(fd: c_int, data: *mut c_void, len: usize, flags: c_int) -> isize;
}

/// The functions that this library stands in for.
mod real {
    use super::{Hints, c_char, c_int, c_void};
    pub type Connect = unsafe extern "C" fn(c_int, *const c_void, u32) -> c_int;
    pub type GetAddrInfo =
        unsafe extern "C" fn(*const c_char, *const c_char, *const Hints, *mut *mut c_void) -> c_int;

    /// dyld leaves the calls of the library itself alone.
    #[cfg(target_os = "macos")]
    pub mod symbols {
        use super::{Hints, c_char, c_int, c_void};
        unsafe extern "C" {
            pub fn connect(fd: c_int, address: *const c_void, len: u32) -> c_int;
            pub fn getaddrinfo(
                host: *const c_char,
                service: *const c_char,
                hints: *const Hints,
                found: *mut *mut c_void,
            ) -> c_int;
        }
    }

    #[cfg(target_os = "macos")]
    pub fn connect() -> Connect {
        symbols::connect
    }

    #[cfg(target_os = "macos")]
    pub fn getaddrinfo() -> GetAddrInfo {
        symbols::getaddrinfo
    }

    #[cfg(target_os = "linux")]
    pub fn next(name: &std::ffi::CStr) -> *mut c_void {
        unsafe extern "C" {
            fn dlsym(handle: *mut c_void, name: *const c_char) -> *mut c_void;
        }
        const RTLD_NEXT: isize = -1;
        // SAFETY: `name` is a C string, and the handle one that dlsym knows.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let found = unsafe { dlsym(RTLD_NEXT as *mut c_void, name.as_ptr()) };
        assert!(!found.is_null());
        found
    }

    #[cfg(target_os = "linux")]
    pub fn connect() -> Connect {
        // SAFETY: this is the type that the C library gives the function.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { std::mem::transmute::<*mut c_void, Connect>(next(c"connect")) }
    }

    #[cfg(target_os = "linux")]
    pub fn getaddrinfo() -> GetAddrInfo {
        // SAFETY: as above.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { std::mem::transmute::<*mut c_void, GetAddrInfo>(next(c"getaddrinfo")) }
    }
}

struct Proxy {
    address: SocketAddr,
    /// `Basic …`
    credential: String,
}

fn proxy() -> Option<&'static Proxy> {
    static PROXY: OnceLock<Option<Proxy>> = OnceLock::new();
    PROXY
        .get_or_init(|| {
            let url = std::env::var("HTTPS_PROXY").ok()?;
            let (user, address) = url.strip_prefix("http://")?.rsplit_once('@')?;
            Some(Proxy {
                address: address.trim_end_matches('/').parse().ok()?,
                credential: format!("Basic {}", base64(user.as_bytes())),
            })
        })
        .as_ref()
}

fn base64(data: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let bits = (0..3).fold(0, |bits, at| {
            bits << 8 | u32::from(chunk.get(at).copied().unwrap_or(0))
        });
        for at in 0..4 {
            out.push(if at > chunk.len() {
                '='
            } else {
                DIGITS[(bits >> (18 - 6 * at) & 63) as usize] as char
            });
        }
    }
    out
}

/// The names that this process asked for. Their place is their address.
#[derive(Default)]
struct Names {
    places: HashMap<String, u32>,
    names: Vec<String>,
}

const FIRST: u32 = u32::from_be_bytes([198, 18, 0, 1]);
const COUNT: u32 = 0x1_fffe;

static NAMES: Mutex<Option<Names>> = Mutex::new(None);

fn address_for(name: &str) -> Option<Ipv4Addr> {
    let mut names = NAMES.lock().ok()?;
    let names = names.get_or_insert_default();
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let place = match names.places.get(&name) {
        Some(place) => *place,
        None => {
            let place = u32::try_from(names.names.len())
                .ok()
                .filter(|at| *at < COUNT)?;
            names.places.insert(name.clone(), place);
            names.names.push(name);
            place
        }
    };
    Some(Ipv4Addr::from(FIRST + place))
}

fn name_at(address: Ipv4Addr) -> Option<String> {
    let place = u32::from(address).checked_sub(FIRST)?;
    let names = NAMES.lock().ok()?;
    names.as_ref()?.names.get(place as usize).cloned()
}

fn set_errno(number: c_int) {
    unsafe extern "C" {
        #[cfg_attr(target_os = "macos", link_name = "__error")]
        #[cfg_attr(target_os = "linux", link_name = "__errno_location")]
        fn errno() -> *mut c_int;
    }
    // SAFETY: the C library gives each thread a place for its number.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { *errno() = number }
}

fn last_errno() -> c_int {
    Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// An Internet address as `connect` takes it, if it is one.
///
/// # Safety
/// `address` has to point to `len` bytes.
unsafe fn read_address(address: *const c_void, len: u32) -> Option<SocketAddr> {
    if address.is_null() || len < 16 {
        return None;
    }
    // SAFETY: the caller promises that the bytes are there.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let bytes = unsafe { std::slice::from_raw_parts(address.cast::<u8>(), len as usize) };
    #[cfg(target_os = "macos")]
    let family = i32::from(bytes[1]);
    #[cfg(target_os = "linux")]
    let family = i32::from(u16::from_ne_bytes([bytes[0], bytes[1]]));
    let port = u16::from_be_bytes([bytes[2], bytes[3]]);
    let ip = match family {
        AF_INET => IpAddr::from(<[u8; 4]>::try_from(&bytes[4..8]).ok()?),
        AF_INET6 => IpAddr::from(<[u8; 16]>::try_from(bytes.get(8..24)?).ok()?),
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// As `connect` takes it: for an IPv6 socket, an IPv4 address in its IPv6 form.
fn write_address(address: SocketAddr, v6: bool) -> ([u8; 28], u32) {
    let mut bytes = [0; 28];
    let (family, len) = if v6 { (AF_INET6, 28) } else { (AF_INET, 16) };
    #[cfg(target_os = "macos")]
    {
        bytes[0] = len as u8;
        bytes[1] = family as u8;
    }
    #[cfg(target_os = "linux")]
    bytes[..2].copy_from_slice(&(family as u16).to_ne_bytes());
    bytes[2..4].copy_from_slice(&address.port().to_be_bytes());
    match address.ip() {
        IpAddr::V4(ip) if v6 => bytes[8..24].copy_from_slice(&ip.to_ipv6_mapped().octets()),
        IpAddr::V4(ip) => bytes[4..8].copy_from_slice(&ip.octets()),
        IpAddr::V6(ip) => bytes[8..24].copy_from_slice(&ip.octets()),
    }
    (bytes, len)
}

fn option(fd: c_int, name: c_int) -> Option<c_int> {
    let mut value: c_int = 0;
    let mut len = 4;
    // SAFETY: both point to variables of the size that is given.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let result = unsafe { getsockopt(fd, SOL_SOCKET, name, (&raw mut value).cast(), &mut len) };
    (result == 0).then_some(value)
}

/// Who the proxy is to be asked for, or `None` if the connection is none of
/// its business: to this machine, or not TCP.
fn wanted(fd: c_int, to: SocketAddr) -> Option<String> {
    let ip = to.ip().to_canonical();
    if ip.is_loopback() || ip.is_unspecified() || option(fd, SO_TYPE) != Some(SOCK_STREAM) {
        return None;
    }
    let port = to.port();
    if let IpAddr::V4(v4) = ip
        && let Some(name) = name_at(v4)
    {
        return Some(format!("{name}:{port}"));
    }
    Some(SocketAddr::new(ip, port).to_string())
}

/// Connects `fd` to the proxy and has it connect on to `wanted`. The error is
/// what `connect` leaves in `errno`.
fn dial(fd: c_int, v6: bool, proxy: &Proxy, wanted: &str) -> Result<(), c_int> {
    if v6 {
        let off: c_int = 0;
        // SAFETY: points to a variable of the size that is given.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, (&raw const off).cast(), 4) };
    }
    let (address, len) = write_address(proxy.address, v6);
    // SAFETY: points to `len` bytes.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { real::connect()(fd, address.as_ptr().cast(), len) } != 0 {
        let error = last_errno();
        if error != EINPROGRESS && error != EINTR {
            return Err(error);
        }
        // The proxy is on this machine, so this is over at once.
        let mut wait = PollFd {
            fd,
            events: POLLOUT,
            revents: 0,
        };
        // SAFETY: points to one entry.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ready = unsafe { poll(&mut wait, 1, 5000) };
        let error = option(fd, SO_ERROR).unwrap_or(ECONNREFUSED);
        if ready != 1 || error != 0 {
            return Err(if error == 0 { ECONNREFUSED } else { error });
        }
    }
    // SAFETY: asks for the flags of a descriptor.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let waits = unsafe { fcntl(fd, F_GETFL) } & O_NONBLOCK == 0;
    // A program that must not wait for the answer cannot be given one: it
    // would take it for the first bytes of the other side.
    let silent = if waits {
        ""
    } else {
        "Mcp-Writ-Answer: none\r\n"
    };
    let head = format!(
        "CONNECT {wanted} HTTP/1.1\r\nProxy-Authorization: {}\r\n{silent}\r\n",
        proxy.credential
    );
    // SAFETY: points to the bytes of `head`. The socket is new, so that there
    // is room for all of them.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sent = unsafe { send(fd, head.as_ptr().cast(), head.len(), MSG_NOSIGNAL) };
    if sent != head.len() as isize {
        return Err(ECONNREFUSED);
    }
    if !waits {
        return Ok(());
    }
    // One byte at a time, because what follows belongs to the program.
    let mut answer = Vec::new();
    while !answer.ends_with(b"\r\n\r\n") {
        let mut byte = 0_u8;
        // SAFETY: points to one byte.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        match unsafe { recv(fd, (&raw mut byte).cast(), 1, 0) } {
            1 if answer.len() < 1024 => answer.push(byte),
            -1 if last_errno() == EINTR => {}
            _ => return Err(ECONNREFUSED),
        }
    }
    match answer.get(9..12) {
        Some(b"200") => Ok(()),
        // As for a connection that the sandbox refuses.
        Some(b"403") => Err(EPERM),
        _ => Err(ECONNREFUSED),
    }
}

/// # Safety
/// As for `connect`.
#[cfg_attr(target_os = "linux", unsafe(export_name = "connect"))]
unsafe extern "C" fn connect_through_proxy(fd: c_int, address: *const c_void, len: u32) -> c_int {
    // SAFETY: what the caller promises `connect`.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let to = unsafe { read_address(address, len) };
    let asked = to.and_then(|to| Some((to.is_ipv6(), proxy()?, wanted(fd, to)?)));
    let Some((v6, proxy, wanted)) = asked else {
        // SAFETY: as above.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        return unsafe { real::connect()(fd, address, len) };
    };
    match dial(fd, v6, proxy, &wanted) {
        Ok(()) => 0,
        Err(number) => {
            set_errno(number);
            -1
        }
    }
}

/// What to look up in place of `host`: an address, for which the system needs
/// no help. `Ok(None)` leaves the call as it is.
fn stand_in(host: &str, family: c_int) -> Result<Option<(IpAddr, bool)>, ()> {
    // An IPv6 address may name its interface.
    if host.parse::<IpAddr>().is_ok() || host.contains(':') {
        return Ok(None);
    }
    let name = host.trim_end_matches('.').to_ascii_lowercase();
    if name == "localhost" || name.ends_with(".localhost") {
        let ip = match family {
            AF_INET6 => IpAddr::from(Ipv6Addr::LOCALHOST),
            _ => IpAddr::from(Ipv4Addr::LOCALHOST),
        };
        return Ok(Some((ip, true)));
    }
    // `1`, `127.1` and the like are addresses too.
    let numeric = name.split('.').next_back().is_some_and(|last| {
        last.starts_with("0x") || last.bytes().all(|b| b.is_ascii_digit()) && !last.is_empty()
    });
    if numeric {
        return Ok(None);
    }
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-_.".contains(&b);
    if name.is_empty() || name.len() > 253 || !name.bytes().all(plain) || family == AF_INET6 {
        return Err(());
    }
    address_for(&name)
        .map(|ip| Some((ip.into(), false)))
        .ok_or(())
}

/// # Safety
/// As for `getaddrinfo`.
#[cfg_attr(target_os = "linux", unsafe(export_name = "getaddrinfo"))]
unsafe extern "C" fn getaddrinfo_by_name(
    host: *const c_char,
    service: *const c_char,
    hints: *const Hints,
    found: *mut *mut c_void,
) -> c_int {
    // SAFETY: what the caller promises `getaddrinfo`.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let lookup = |host, hints| unsafe { real::getaddrinfo()(host, service, hints, found) };
    if host.is_null() || proxy().is_none() {
        return lookup(host, hints);
    }
    // SAFETY: as above; hints are optional.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let (name, mut asked) = unsafe {
        let asked = hints.as_ref().map(|hints| Hints {
            rest: [0; 4],
            ..*hints
        });
        (CStr::from_ptr(host), asked.unwrap_or_default())
    };
    if asked.flags & AI_NUMERICHOST != 0 {
        // No name is wanted.
        return lookup(host, hints);
    }
    let stand_in = match name.to_str() {
        Ok(name) => stand_in(name, asked.family),
        Err(_) => Err(()),
    };
    match stand_in {
        Ok(None) => lookup(host, hints),
        Ok(Some((ip, local))) => {
            if asked.family == AF_UNSPEC || !local {
                asked.family = AF_INET;
            }
            // The others are about what a name leads to.
            asked.flags = asked.flags & (AI_CANONNAME | AI_NUMERICSERV) | AI_NUMERICHOST;
            match CString::new(ip.to_string()) {
                Ok(ip) => lookup(ip.as_ptr(), &asked),
                Err(_) => EAI_NONAME,
            }
        }
        Err(()) => EAI_NONAME,
    }
}

/// How dyld is told which function takes the place of which.
#[cfg(target_os = "macos")]
#[repr(C)]
struct Interpose(*const c_void, *const c_void);
// SAFETY: two addresses that nothing writes to.
#[cfg(target_os = "macos")]
unsafe impl Sync for Interpose {}

#[cfg(target_os = "macos")]
mod interpose {
    use super::real::symbols;
    use super::start::{self, symbols as starts};
    use super::*;
    #[used]
    #[unsafe(link_section = "__DATA,__interpose,interposing,no_dead_strip")]
    static CONNECT: Interpose = Interpose(
        connect_through_proxy as *const c_void,
        symbols::connect as *const c_void,
    );
    #[used]
    #[unsafe(link_section = "__DATA,__interpose,interposing,no_dead_strip")]
    static GETADDRINFO: Interpose = Interpose(
        getaddrinfo_by_name as *const c_void,
        symbols::getaddrinfo as *const c_void,
    );
    #[used]
    #[unsafe(link_section = "__DATA,__interpose,interposing,no_dead_strip")]
    static STARTS: [Interpose; 5] = [
        Interpose(
            start::execve as *const c_void,
            starts::execve as *const c_void,
        ),
        Interpose(
            start::execv as *const c_void,
            starts::execv as *const c_void,
        ),
        Interpose(
            start::execvp as *const c_void,
            starts::execvp as *const c_void,
        ),
        Interpose(
            start::posix_spawn as *const c_void,
            starts::posix_spawn as *const c_void,
        ),
        Interpose(
            start::posix_spawnp as *const c_void,
            starts::posix_spawnp as *const c_void,
        ),
    ];
}

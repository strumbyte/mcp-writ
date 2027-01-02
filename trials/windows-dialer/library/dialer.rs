//! Takes the TCP connections of a program that knows nothing of proxies to
//! the proxy of its process, on Windows. Chapter 3 of
//! `docs/windows-destinations.ja.md`; what `macos_proxy/library/dialer.rs` is
//! for macOS.
//!
//! - The functions that look up a name give it an address of its own from
//!   198.18.0.0/15, which is set aside for tests of networks. Nothing is
//!   looked up.
//! - The functions that connect ask the proxy for the name or address instead.
//! - The functions that start a program load this library into that one too.
//!
//! It is no protection and needs none: the AppContainer is what closes every
//! other way, and the proxy judges what it is asked for.

mod hook;
mod start;

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString, c_char, c_void};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

const AF_UNSPEC: i32 = 0;
const AF_INET: i32 = 2;
const AF_INET6: i32 = 23;
const SOCK_STREAM: i32 = 1;
const SOL_SOCKET: i32 = 0xffff;
const SO_TYPE: i32 = 0x1008;
const SO_ERROR: i32 = 0x1007;
const AI_CANONNAME: i32 = 2;
const AI_NUMERICHOST: i32 = 4;
const AI_NUMERICSERV: i32 = 8;
const WSAEACCES: i32 = 10013;
const WSAEWOULDBLOCK: i32 = 10035;
const WSAECONNREFUSED: i32 = 10061;
const WSAHOST_NOT_FOUND: i32 = 11001;
const SIO_GET_EXTENSION_FUNCTION_POINTER: u32 = 0xc800_0006;
/// 25a207b9-ddf3-4660-8ee9-76e58c74063e
const WSAID_CONNECTEX: [u8; 16] = [
    0xb9, 0x07, 0xa2, 0x25, 0xf3, 0xdd, 0x60, 0x46, 0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e,
];

/// The start of `addrinfo` and its kin. The rest is zero in a hint.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Hints {
    flags: i32,
    family: i32,
    socktype: i32,
    protocol: i32,
    rest: [usize; 4],
}

#[repr(C)]
struct FdSet {
    count: u32,
    sockets: [usize; 64],
}

#[repr(C)]
struct Wait {
    seconds: i32,
    micros: i32,
}

type ConnectEx = unsafe extern "system" fn(
    usize,
    *const c_void,
    i32,
    *const c_void,
    u32,
    *mut u32,
    *mut c_void,
) -> i32;

// The calls of this library itself go to Windows: `hook` leaves it alone.
#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSAConnect(
        socket: usize,
        address: *const c_void,
        len: i32,
        from_caller: *const c_void,
        to_caller: *mut c_void,
        quality: *const c_void,
        group_quality: *const c_void,
    ) -> i32;
    #[allow(clashing_extern_declarations)]
    fn WSAIoctl(
        socket: usize,
        code: u32,
        input: *const c_void,
        input_len: u32,
        output: *mut c_void,
        output_len: u32,
        returned: *mut u32,
        overlapped: *mut c_void,
        done: *const c_void,
    ) -> i32;
    fn WSAGetLastError() -> i32;
    fn WSASetLastError(error: i32);
    fn connect(socket: usize, address: *const c_void, len: i32) -> i32;
    fn getsockopt(socket: usize, level: i32, name: i32, value: *mut c_void, len: *mut i32) -> i32;
    fn send(socket: usize, data: *const c_void, len: i32, flags: i32) -> i32;
    fn recv(socket: usize, data: *mut c_void, len: i32, flags: i32) -> i32;
    fn select(
        count: i32,
        read: *mut FdSet,
        write: *mut FdSet,
        failed: *mut FdSet,
        wait: *const Wait,
    ) -> i32;
    fn gethostbyname(name: *const c_char) -> *mut c_void;
    fn getaddrinfo(
        host: *const c_char,
        service: *const c_char,
        hints: *const Hints,
        found: *mut *mut c_void,
    ) -> i32;
    fn GetAddrInfoW(
        host: *const u16,
        service: *const u16,
        hints: *const Hints,
        found: *mut *mut c_void,
    ) -> i32;
    fn GetAddrInfoExW(
        host: *const u16,
        service: *const u16,
        space: u32,
        provider: *const c_void,
        hints: *const Hints,
        found: *mut *mut c_void,
        timeout: *const c_void,
        overlapped: *mut c_void,
        done: *const c_void,
        cancel: *mut c_void,
    ) -> i32;
}

struct Proxy {
    port: u16,
    /// `Basic …`
    credential: String,
    /// The ports of this machine that are asked of the proxy. A connection to
    /// any other stays inside the AppContainer.
    local_ports: Vec<u16>,
}

fn proxy() -> Option<&'static Proxy> {
    static PROXY: OnceLock<Option<Proxy>> = OnceLock::new();
    PROXY
        .get_or_init(|| {
            let url = std::env::var("HTTPS_PROXY").ok()?;
            let (user, address) = url.strip_prefix("http://")?.rsplit_once('@')?;
            let address: SocketAddr = address.trim_end_matches('/').parse().ok()?;
            let ports = std::env::var("MCP_WRIT_LOCAL_PORTS").unwrap_or_default();
            Some(Proxy {
                port: address.port(),
                credential: format!("Basic {}", base64(user.as_bytes())),
                local_ports: ports.split(',').filter_map(|p| p.parse().ok()).collect(),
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
    let place = match names.places.get(name) {
        Some(place) => *place,
        None => {
            let place = u32::try_from(names.names.len())
                .ok()
                .filter(|at| *at < COUNT)?;
            names.places.insert(name.to_string(), place);
            names.names.push(name.to_string());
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

/// An Internet address as `connect` takes it, if it is one.
///
/// # Safety
/// `address` has to point to `len` bytes.
unsafe fn read_address(address: *const c_void, len: i32) -> Option<SocketAddr> {
    if address.is_null() || len < 16 {
        return None;
    }
    // SAFETY: the caller promises that the bytes are there.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let bytes = unsafe { std::slice::from_raw_parts(address.cast::<u8>(), len as usize) };
    let port = u16::from_be_bytes([bytes[2], bytes[3]]);
    let ip = match i32::from(u16::from_ne_bytes([bytes[0], bytes[1]])) {
        AF_INET => IpAddr::from(<[u8; 4]>::try_from(&bytes[4..8]).ok()?),
        AF_INET6 => IpAddr::from(<[u8; 16]>::try_from(bytes.get(8..24)?).ok()?),
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// The proxy listens on both addresses of this machine, so that a socket of
/// either kind reaches it as it is.
fn proxy_address(port: u16, v6: bool) -> ([u8; 28], i32) {
    let mut bytes = [0; 28];
    let (family, len) = if v6 { (AF_INET6, 28) } else { (AF_INET, 16) };
    bytes[..2].copy_from_slice(&(family as u16).to_ne_bytes());
    bytes[2..4].copy_from_slice(&port.to_be_bytes());
    if v6 {
        bytes[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
    } else {
        bytes[4..8].copy_from_slice(&Ipv4Addr::LOCALHOST.octets());
    }
    (bytes, len)
}

fn option(socket: usize, name: i32) -> Option<i32> {
    let (mut value, mut len) = (0_i32, 4);
    // SAFETY: both point to variables of the size that is given.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let result = unsafe { getsockopt(socket, SOL_SOCKET, name, (&raw mut value).cast(), &mut len) };
    (result == 0).then_some(value)
}

/// What a connection is turned into.
struct Call {
    proxy: &'static Proxy,
    v6: bool,
    /// Who the proxy is asked for.
    wanted: String,
}

impl Call {
    /// `None` if the connection is none of the proxy's business.
    ///
    /// # Safety
    /// `address` has to point to `len` bytes.
    unsafe fn new(socket: usize, address: *const c_void, len: i32) -> Option<Self> {
        // SAFETY: what the caller promises.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let to = unsafe { read_address(address, len) }?;
        let proxy = proxy()?;
        let (ip, port) = (to.ip().to_canonical(), to.port());
        // Windows itself refuses to connect to 0.0.0.0.
        if ip.is_unspecified() || ip.is_loopback() && !proxy.local_ports.contains(&port) {
            return None;
        }
        // A proxy that is asked for itself would only ask itself.
        if ip.is_loopback() && port == proxy.port || option(socket, SO_TYPE) != Some(SOCK_STREAM) {
            return None;
        }
        let name = match ip {
            _ if ip.is_loopback() => Some("localhost".to_string()),
            IpAddr::V4(v4) => name_at(v4),
            IpAddr::V6(_) => None,
        };
        Some(Self {
            proxy,
            v6: to.is_ipv6(),
            wanted: match name {
                Some(name) => format!("{name}:{port}"),
                None => SocketAddr::new(ip, port).to_string(),
            },
        })
    }

    /// A program that does not wait for the answer cannot be given one: it
    /// would take it for the first bytes of the other side.
    fn head(&self, silent: bool) -> String {
        let silent = if silent {
            "Mcp-Writ-Answer: none\r\n"
        } else {
            ""
        };
        format!(
            "CONNECT {} HTTP/1.1\r\nProxy-Authorization: {}\r\n{silent}\r\n",
            self.wanted, self.proxy.credential
        )
    }

    /// Connects `socket`. The error is what `connect` leaves behind.
    fn dial(&self, socket: usize) -> Result<(), i32> {
        let (address, len) = proxy_address(self.proxy.port, self.v6);
        // Windows does not tell whether a socket waits. This does.
        let mut silent = false;
        // SAFETY: points to `len` bytes; the rest takes only numbers.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            if connect(socket, address.as_ptr().cast(), len) != 0 {
                match WSAGetLastError() {
                    WSAEWOULDBLOCK => silent = true,
                    error => return Err(error),
                }
            }
        }
        if silent {
            wait_until_connected(socket)?;
        }
        let head = self.head(silent);
        // SAFETY: points to the bytes of `head`. The socket is new, so that
        // there is room for all of them.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let sent = unsafe { send(socket, head.as_ptr().cast(), head.len() as i32, 0) };
        if sent != head.len() as i32 {
            return Err(WSAECONNREFUSED);
        }
        if silent {
            return Ok(());
        }
        // One byte at a time, because what follows belongs to the program.
        let mut answer = Vec::new();
        while !answer.ends_with(b"\r\n\r\n") {
            let mut byte = 0_u8;
            // SAFETY: points to one byte.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            match unsafe { recv(socket, (&raw mut byte).cast(), 1, 0) } {
                1 if answer.len() < 1024 => answer.push(byte),
                _ => return Err(WSAECONNREFUSED),
            }
        }
        match answer.get(9..12) {
            Some(b"200") => Ok(()),
            // As for a connection that the AppContainer refuses.
            Some(b"403") => Err(WSAEACCES),
            _ => Err(WSAECONNREFUSED),
        }
    }
}

/// The proxy is on this machine, so this is over at once.
fn wait_until_connected(socket: usize) -> Result<(), i32> {
    let mut sockets = [0; 64];
    sockets[0] = socket;
    let set = || FdSet { count: 1, sockets };
    let (mut ready, mut failed) = (set(), set());
    let wait = Wait {
        seconds: 5,
        micros: 0,
    };
    // SAFETY: points to variables of this function.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let count = unsafe { select(0, std::ptr::null_mut(), &mut ready, &mut failed, &wait) };
    if count > 0 && ready.count == 1 {
        return Ok(());
    }
    Err(option(socket, SO_ERROR)
        .filter(|error| *error != 0)
        .unwrap_or(WSAECONNREFUSED))
}

fn finish(result: Result<(), i32>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(error) => {
            // SAFETY: takes a number.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { WSASetLastError(error) };
            -1
        }
    }
}

/// # Safety
/// As for `connect`.
unsafe extern "system" fn new_connect(socket: usize, address: *const c_void, len: i32) -> i32 {
    // SAFETY: what the caller promises `connect`.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        match Call::new(socket, address, len) {
            Some(call) => finish(call.dial(socket)),
            None => connect(socket, address, len),
        }
    }
}

/// # Safety
/// As for `WSAConnect`.
unsafe extern "system" fn new_wsa_connect(
    socket: usize,
    address: *const c_void,
    len: i32,
    from_caller: *const c_void,
    to_caller: *mut c_void,
    quality: *const c_void,
    group_quality: *const c_void,
) -> i32 {
    // SAFETY: what the caller promises `WSAConnect`. The rest is of no use to
    // TCP.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        match Call::new(socket, address, len) {
            Some(call) => finish(call.dial(socket)),
            None => WSAConnect(
                socket,
                address,
                len,
                from_caller,
                to_caller,
                quality,
                group_quality,
            ),
        }
    }
}

/// What Windows gave for `ConnectEx`.
static CONNECT_EX: AtomicUsize = AtomicUsize::new(0);

/// Hands out `new_connect_ex` where a program asks for `ConnectEx`.
///
/// # Safety
/// As for `WSAIoctl`.
unsafe extern "system" fn new_wsa_ioctl(
    socket: usize,
    code: u32,
    input: *const c_void,
    input_len: u32,
    output: *mut c_void,
    output_len: u32,
    returned: *mut u32,
    overlapped: *mut c_void,
    done: *const c_void,
) -> i32 {
    // SAFETY: what the caller promises `WSAIoctl`. What is read and written
    // has the size that the caller gave.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let result = WSAIoctl(
            socket, code, input, input_len, output, output_len, returned, overlapped, done,
        );
        if result == 0
            && code == SIO_GET_EXTENSION_FUNCTION_POINTER
            && input_len as usize >= WSAID_CONNECTEX.len()
            && output_len as usize >= size_of::<usize>()
            && input.cast::<[u8; 16]>().read_unaligned() == WSAID_CONNECTEX
        {
            let place = output.cast::<usize>();
            CONNECT_EX.store(place.read_unaligned(), Ordering::Release);
            place.write_unaligned(new_connect_ex as *const () as usize);
        }
        result
    }
}

type Kept<T> = Mutex<Option<HashSet<&'static [T]>>>;

/// A copy that is never freed, because Windows may read it after the call is
/// over. There is one for each destination, not for each connection.
fn keep<T: Copy + Eq + Hash>(kept: &Kept<T>, data: &[T]) -> &'static [T] {
    let mut kept = kept.lock().unwrap_or_else(|e| e.into_inner());
    let kept = kept.get_or_insert_default();
    if let Some(known) = kept.get(data) {
        return known;
    }
    let new: &'static [T] = data.to_vec().leak();
    kept.insert(new);
    new
}

/// Sends the request along with the connection. The program hears about the
/// end of it as of any other.
///
/// # Safety
/// As for `ConnectEx`.
unsafe extern "system" fn new_connect_ex(
    socket: usize,
    address: *const c_void,
    len: i32,
    data: *const c_void,
    data_len: u32,
    sent: *mut u32,
    overlapped: *mut c_void,
) -> i32 {
    // SAFETY: nothing but `new_wsa_ioctl` hands this function out, after it
    // stored what has this type. The rest is what the caller promises.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let real: ConnectEx = std::mem::transmute(CONNECT_EX.load(Ordering::Acquire));
        let Some(call) = Call::new(socket, address, len) else {
            return real(socket, address, len, data, data_len, sent, overlapped);
        };
        let (to, to_len) = proxy_address(call.proxy.port, call.v6);
        let head = call.head(true);
        let first: &[u8] = if data.is_null() || data_len == 0 {
            static HEADS: Kept<u8> = Mutex::new(None);
            keep(&HEADS, head.as_bytes())
        } else {
            // Hardly any program sends something here.
            let data = std::slice::from_raw_parts(data.cast::<u8>(), data_len as usize);
            [head.as_bytes(), data].concat().leak()
        };
        real(
            socket,
            to.as_ptr().cast(),
            to_len,
            first.as_ptr().cast(),
            first.len() as u32,
            sent,
            overlapped,
        )
    }
}

/// What to look up in place of a name: an address, for which Windows needs no
/// help.
#[derive(Debug, PartialEq)]
enum Lookup {
    /// Leaves the call as it is.
    AsItIs,
    /// The address, and whether it is this machine's.
    Instead(IpAddr, bool),
    Unknown,
}

fn stand_in(host: &str, family: i32) -> Lookup {
    // An IPv6 address may name its interface.
    if host.is_empty() || host.parse::<IpAddr>().is_ok() || host.contains(':') {
        return Lookup::AsItIs;
    }
    let name = host.trim_end_matches('.').to_ascii_lowercase();
    if name == "localhost" || name.ends_with(".localhost") {
        return Lookup::Instead(
            match family {
                AF_INET6 => Ipv6Addr::LOCALHOST.into(),
                _ => Ipv4Addr::LOCALHOST.into(),
            },
            true,
        );
    }
    // `1`, `127.1` and the like are addresses too.
    let numeric = name.split('.').next_back().is_some_and(|last| {
        last.starts_with("0x") || last.bytes().all(|b| b.is_ascii_digit()) && !last.is_empty()
    });
    if numeric {
        return Lookup::AsItIs;
    }
    // The name of this machine leads to this machine.
    if std::env::var("COMPUTERNAME").is_ok_and(|own| own.eq_ignore_ascii_case(&name)) {
        return Lookup::AsItIs;
    }
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-_.".contains(&b);
    if name.is_empty() || name.len() > 253 || !name.bytes().all(plain) || family == AF_INET6 {
        return Lookup::Unknown;
    }
    match address_for(&name) {
        Some(ip) => Lookup::Instead(ip.into(), false),
        None => Lookup::Unknown,
    }
}

/// What the two plain functions do with a name. `lookup` calls the one that
/// this stands in for, with an address in place of the name if there is one.
fn look_up(
    name: Option<String>,
    hints: Option<&Hints>,
    lookup: impl FnOnce(Option<(String, Hints)>) -> i32,
) -> i32 {
    let mut asked = hints.map_or_else(Hints::default, |hints| Hints {
        rest: [0; 4],
        ..*hints
    });
    if proxy().is_none() || asked.flags & AI_NUMERICHOST != 0 {
        return lookup(None);
    }
    let Some(name) = name else {
        return WSAHOST_NOT_FOUND;
    };
    match stand_in(&name, asked.family) {
        Lookup::AsItIs => lookup(None),
        Lookup::Unknown => WSAHOST_NOT_FOUND,
        Lookup::Instead(ip, local) => {
            if asked.family == AF_UNSPEC || !local {
                asked.family = AF_INET;
            }
            // The others are about what a name leads to.
            asked.flags = asked.flags & (AI_CANONNAME | AI_NUMERICSERV) | AI_NUMERICHOST;
            lookup(Some((ip.to_string(), asked)))
        }
    }
}

/// # Safety
/// `text` has to end in a zero.
unsafe fn read_wide(text: *const u16) -> Option<String> {
    // SAFETY: what the caller promises.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let units = unsafe {
        let len = (0..).take_while(|at| *text.add(*at) != 0).count();
        std::slice::from_raw_parts(text, len)
    };
    String::from_utf16(units).ok()
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// # Safety
/// As for `getaddrinfo`.
unsafe extern "system" fn new_getaddrinfo(
    host: *const c_char,
    service: *const c_char,
    hints: *const Hints,
    found: *mut *mut c_void,
) -> i32 {
    // SAFETY: what the caller promises `getaddrinfo`.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        if host.is_null() {
            return getaddrinfo(host, service, hints, found);
        }
        let name = CStr::from_ptr(host).to_str().ok().map(str::to_string);
        look_up(name, hints.as_ref(), |instead| match instead {
            Some((ip, hints)) => match CString::new(ip) {
                Ok(ip) => getaddrinfo(ip.as_ptr(), service, &hints, found),
                Err(_) => WSAHOST_NOT_FOUND,
            },
            None => getaddrinfo(host, service, hints, found),
        })
    }
}

/// # Safety
/// As for `GetAddrInfoW`.
unsafe extern "system" fn new_get_addr_info_w(
    host: *const u16,
    service: *const u16,
    hints: *const Hints,
    found: *mut *mut c_void,
) -> i32 {
    // SAFETY: what the caller promises `GetAddrInfoW`.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        if host.is_null() {
            return GetAddrInfoW(host, service, hints, found);
        }
        look_up(read_wide(host), hints.as_ref(), |instead| match instead {
            Some((ip, hints)) => GetAddrInfoW(wide(&ip).as_ptr(), service, &hints, found),
            None => GetAddrInfoW(host, service, hints, found),
        })
    }
}

/// The address in place of a name for the functions that take no flags for
/// it.
fn address_instead(name: Option<String>, family: i32) -> Result<Option<String>, i32> {
    if proxy().is_none() {
        return Ok(None);
    }
    let name = name.ok_or(WSAHOST_NOT_FOUND)?;
    match stand_in(&name, family) {
        Lookup::AsItIs => Ok(None),
        Lookup::Instead(ip, _) => Ok(Some(ip.to_string())),
        Lookup::Unknown => Err(WSAHOST_NOT_FOUND),
    }
}

/// # Safety
/// As for `GetAddrInfoExW`.
unsafe extern "system" fn new_get_addr_info_ex_w(
    host: *const u16,
    service: *const u16,
    space: u32,
    provider: *const c_void,
    hints: *const Hints,
    found: *mut *mut c_void,
    timeout: *const c_void,
    overlapped: *mut c_void,
    done: *const c_void,
    cancel: *mut c_void,
) -> i32 {
    // SAFETY: what the caller promises `GetAddrInfoExW`.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let family = hints.as_ref().map_or(AF_UNSPEC, |hints| hints.family);
        let name = if host.is_null() {
            Some(String::new())
        } else {
            read_wide(host)
        };
        static ADDRESSES: Kept<u16> = Mutex::new(None);
        let instead = match address_instead(name, family) {
            Ok(Some(ip)) => keep(&ADDRESSES, &wide(&ip)).as_ptr(),
            Ok(None) => host,
            Err(error) => {
                WSASetLastError(error);
                return error;
            }
        };
        GetAddrInfoExW(
            instead, service, space, provider, hints, found, timeout, overlapped, done, cancel,
        )
    }
}

/// # Safety
/// As for `gethostbyname`.
unsafe extern "system" fn new_gethostbyname(name: *const c_char) -> *mut c_void {
    // SAFETY: what the caller promises `gethostbyname`.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        if name.is_null() {
            return gethostbyname(name);
        }
        let text = CStr::from_ptr(name).to_str().ok().map(str::to_string);
        match address_instead(text, AF_INET) {
            Ok(Some(ip)) => gethostbyname(format!("{ip}\0").as_ptr().cast()),
            Ok(None) => gethostbyname(name),
            Err(error) => {
                WSASetLastError(error);
                std::ptr::null_mut()
            }
        }
    }
}

/// Runs when the library is loaded, before the program itself.
#[unsafe(no_mangle)]
extern "system" fn DllMain(own: *mut c_void, reason: u32, _: *mut c_void) -> i32 {
    const DLL_PROCESS_ATTACH: u32 = 1;
    // Without a proxy there is nothing to do, and the calls stay as they are.
    if reason == DLL_PROCESS_ATTACH && proxy().is_some() {
        start::set_own(own);
        hook::replace(
            own,
            &[
                ("ws2_32.dll", c"connect", new_connect as *const c_void),
                (
                    "ws2_32.dll",
                    c"WSAConnect",
                    new_wsa_connect as *const c_void,
                ),
                ("ws2_32.dll", c"WSAIoctl", new_wsa_ioctl as *const c_void),
                (
                    "ws2_32.dll",
                    c"getaddrinfo",
                    new_getaddrinfo as *const c_void,
                ),
                (
                    "ws2_32.dll",
                    c"GetAddrInfoW",
                    new_get_addr_info_w as *const c_void,
                ),
                (
                    "ws2_32.dll",
                    c"GetAddrInfoExW",
                    new_get_addr_info_ex_w as *const c_void,
                ),
                (
                    "ws2_32.dll",
                    c"gethostbyname",
                    new_gethostbyname as *const c_void,
                ),
            ],
        );
        hook::replace(own, &start::functions());
    }
    1
}

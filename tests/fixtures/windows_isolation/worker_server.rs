//! A server that tells what its own process can reach. Only `std`, built with
//! `rustc`. The argument is the directory of the test, a second one,
//! `mismatch`, gives the tools another description in a process that can read
//! `b/file`; `mark` writes `a/started` as soon as the process runs.
//!
//! A line is `<op> [<value>]`, answered with the result, or an MCP message
//! whose tool calls carry both as `op` and `name`, `pid` or `hex`. The last
//! is a value in hexadecimal digits, as is a path in an answer:
//!   read, write  open `<dir>/<value>/file`
//!   list         list `<dir>/<value>`
//!   open         read the file with this full path
//!   make         write a file with this full path
//!   rename, link give the first of two paths, one per line, the other name
//!   clone        copy the first of two paths to the other at once (macOS)
//!   temp         create a file in the temporary folder; answers its path
//!   move         move a new file from there to `<dir>/<value>/moved`
//!   start        start `<dir>/<value>/program.exe`
//!   load         load it as a library
//!   kill         open the process with this ID for ending or reading it, or
//!                ask whether a signal could be sent to it
//!   arguments    read the arguments and environment of this process (macOS)
//!   fork         start a process that ends at once (macOS)
//!   thread       start a thread
//!   bounding     whether this capability can still be gained (Linux)
//!   bind, connect
//!                an abstract UNIX socket (Linux)
//!   dial         connect to this address and port, and read a byte from there;
//!                through the proxy if the process has been given one (macOS,
//!                Windows)
//!   dial_past    the same, without the proxy, and past a library that stands
//!                in for the system's own function (macOS)
//!   dial_plain   the same as a program does that knows no proxy
//!   knock        only connect to this address and port, without the proxy
//!                (Windows)
//!   dial_by      do the second word in a program that is started in the way
//!                that the first one names, and may be all that a shell does,
//!                a part of it, a program that `env` finds as a part of it, or
//!                a script (macOS)
//!   proxy        the address and port of that proxy (macOS, Windows)
//!   datagram     send a byte over UDP to this address and port (macOS,
//!                Windows), and wait for an answer (Linux)
//!   exchange     ask the name server at this address and port over UDP, and
//!                wait for its answer (Windows)
//!   lookup       look up this name, which has a port too
//!   service      find the service of the system with this name (macOS)
//!   query        the same by asking the name servers themselves (Windows)
//!   pid          the ID of this process
//!   exit         end at once

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

fn said<T>(result: std::io::Result<T>) -> String {
    use std::io::ErrorKind::*;
    match result {
        Ok(_) => "ok".into(),
        // As Python says it, for the tests of both servers.
        Err(e) if e.kind() == PermissionDenied => "PermissionError".into(),
        Err(e) if e.kind() == NotFound => "FileNotFoundError".into(),
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(3) => "ProcessLookupError".into(),
        Err(e) => format!("error {:?}", e.raw_os_error()),
    }
}

fn temporary(name: &str) -> std::io::Result<PathBuf> {
    let path = std::env::temp_dir().join(name);
    std::fs::write(&path, "private").map(|()| path)
}

fn run(dir: &Path, op: &str, value: &str) -> String {
    let place = dir.join(value);
    match op {
        "read" => said(std::fs::read(place.join("file"))),
        "write" => said(
            std::fs::OpenOptions::new()
                .write(true)
                .open(place.join("file")),
        ),
        "list" => said(std::fs::read_dir(place)),
        "open" => said(std::fs::read(value)),
        "make" => said(std::fs::write(value, "made")),
        "rename" | "link" => {
            let (from, to) = value.split_once('\n').expect("two paths");
            said(match op {
                "link" => std::fs::hard_link(from, to),
                _ => std::fs::rename(from, to),
            })
        }
        #[cfg(target_os = "macos")]
        "clone" => clone(value),
        "thread" => said(std::thread::Builder::new().spawn(|| ()).map(|t| t.join())),
        #[cfg(target_os = "macos")]
        "arguments" => arguments(value.parse().expect("a process ID")),
        #[cfg(target_os = "macos")]
        "fork" => start_copy(),
        #[cfg(target_os = "linux")]
        "bounding" => bounding(value.parse().expect("a capability")),
        #[cfg(target_os = "linux")]
        "bind" | "connect" => abstract_socket(op, value),
        "temp" => match temporary("private") {
            Ok(path) => path.display().to_string(),
            Err(e) => said::<()>(Err(e)),
        },
        "move" => {
            said(temporary("moved").and_then(|path| std::fs::rename(path, place.join("moved"))))
        }
        "start" => said(
            std::process::Command::new(place.join("program.exe"))
                .arg("ends-at-once")
                // Pipes, not NUL: a container cannot open that device everywhere.
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .output(),
        ),
        "load" => load(&place.join("program.exe")),
        "kill" => reach(value.parse().expect("a process ID")),
        "dial" => match proxy() {
            Some(proxy) => tunnel(&proxy, value),
            None => said(dial(value)),
        },
        #[cfg(not(target_os = "macos"))]
        "dial_past" => said(dial(value)),
        #[cfg(target_os = "macos")]
        "dial_past" => said(dial_past(value)),
        "dial_plain" => said(std::net::TcpStream::connect(value).and_then(hear)),
        #[cfg(target_os = "macos")]
        "dial_by" => dial_by(dir, value),
        #[cfg(windows)]
        "knock" => said(knock(value)),
        #[cfg(any(target_os = "macos", windows))]
        "proxy" => match proxy() {
            Some(proxy) => proxy.split_once('@').expect("a credential").1.into(),
            None => "none".into(),
        },
        #[cfg(target_os = "macos")]
        "datagram" => datagram(value),
        #[cfg(any(target_os = "linux", windows))]
        "datagram" => said(datagram(value)),
        #[cfg(windows)]
        "exchange" => said(exchange(value)),
        #[cfg(windows)]
        "query" => query(value),
        "lookup" => said(std::net::ToSocketAddrs::to_socket_addrs(value)),
        #[cfg(target_os = "macos")]
        "service" => service(value),
        "pid" => std::process::id().to_string(),
        "exit" => std::process::exit(3),
        _ => "ok".into(),
    }
}

#[cfg(target_os = "linux")]
fn datagram(address: &str) -> std::io::Result<usize> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
    socket.set_read_timeout(Some(LIMIT))?;
    socket.send_to(b"x", address)?;
    socket.recv(&mut [0])
}

#[cfg(windows)]
fn datagram(address: &str) -> std::io::Result<usize> {
    std::net::UdpSocket::bind("0.0.0.0:0")?.send_to(b"x", address)
}

/// Any answer will do: it shows that datagrams went out and came back.
#[cfg(windows)]
fn exchange(address: &str) -> std::io::Result<usize> {
    // One question, for an address of example.com.
    const QUESTION: &[u8] =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
    socket.set_read_timeout(Some(LIMIT))?;
    socket.send_to(QUESTION, address)?;
    socket.recv(&mut [0; 512])
}

#[cfg(windows)]
fn knock(address: &str) -> std::io::Result<std::net::TcpStream> {
    let address = address.parse().expect("an address and a port");
    std::net::TcpStream::connect_timeout(&address, LIMIT)
}

/// The address of a name, past what this computer remembers.
#[cfg(windows)]
fn query(name: &str) -> String {
    #[link(name = "dnsapi")]
    extern "system" {
        fn DnsQuery_W(
            name: *const u16,
            kind: u16,
            options: u32,
            extra: *mut std::ffi::c_void,
            found: *mut *mut std::ffi::c_void,
            reserved: *mut *mut std::ffi::c_void,
        ) -> i32;
    }
    const ADDRESS: u16 = 1;
    const BYPASS_CACHE: u32 = 8;
    let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let (extra, reserved) = (std::ptr::null_mut(), std::ptr::null_mut());
    let mut found = std::ptr::null_mut();
    // SAFETY: the name ends with a zero, and `found` is writable. The answer
    // stays allocated until this process ends.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    match unsafe { DnsQuery_W(name.as_ptr(), ADDRESS, BYPASS_CACHE, extra, &mut found, reserved) } {
        0 => "ok".into(),
        status => format!("status {status}"),
    }
}

const LIMIT: std::time::Duration = std::time::Duration::from_secs(3);

fn dial(address: &str) -> std::io::Result<()> {
    let address = address.parse().expect("an address and a port");
    std::net::TcpStream::connect_timeout(&address, LIMIT).and_then(hear)
}

/// A connection alone proves nothing: a proxy may take it and then end it.
fn hear(mut stream: std::net::TcpStream) -> std::io::Result<()> {
    use std::io::Read;
    stream.set_read_timeout(Some(LIMIT))?;
    stream.read_exact(&mut [0])
}

/// Asks the system itself.
#[cfg(target_os = "macos")]
fn dial_past(address: &str) -> std::io::Result<()> {
    use std::os::fd::FromRawFd;
    extern "C" {
        fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
        fn syscall(number: i32, ...) -> i32;
    }
    const CONNECT: i32 = 98;
    let to = socket_address(address);
    // SAFETY: scalar arguments; then an address with its size. The stream owns
    // the socket.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let socket = socket(2, 1, 0);
        if socket < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let stream = std::net::TcpStream::from_raw_fd(socket);
        if syscall(CONNECT, socket, to.as_ptr(), 16_u32) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        hear(stream)
    }
}

/// `sockaddr_in`: its length, AF_INET, the port, the address, and zeros.
#[cfg(target_os = "macos")]
fn socket_address(address: &str) -> [u8; 16] {
    let address: std::net::SocketAddrV4 = address.parse().expect("an IPv4 address and a port");
    let mut out = [0u8; 16];
    out[..2].copy_from_slice(&[16, 2]);
    out[2..4].copy_from_slice(&address.port().to_be_bytes());
    out[4..8].copy_from_slice(&address.ip().octets());
    out
}

#[cfg(target_os = "macos")]
fn dial_by(dir: &Path, value: &str) -> String {
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};
    let (way, address) = value.split_once(' ').expect("a way and an address");
    let program = std::env::current_exe().expect("this program"); // nosemgrep: rust.lang.security.current-exe.current-exe
    let name = program.file_name().and_then(|name| name.to_str());
    let name = name.expect("a name");
    let start = format!("'{}' '{}'", program.display(), dir.display());
    let mut command = match way {
        "shell" | "part" | "found" => {
            let mut shell = Command::new("sh");
            shell.arg("-c").arg(match way {
                "shell" => start,
                "found" => format!("cd / && env {name} '{}'", dir.display()),
                _ => format!("cd / && {start}"),
            });
            shell
        }
        _ => {
            // `env` looks for this program on the PATH.
            let first = format!("#!/usr/bin/env {name}\n");
            let script = std::env::temp_dir().join("script"); // nosemgrep: rust.lang.security.temp-dir.temp-dir
            std::fs::write(&script, first).expect("write a script");
            let mode = std::fs::Permissions::from_mode(0o700);
            std::fs::set_permissions(&script, mode).expect("make it a program");
            let mut command = Command::new(script);
            command.env("PATH", program.parent().expect("a folder"));
            command
        }
    };
    let child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            writeln!(child.stdin.take().expect("its input"), "dial_plain {address}")?;
            child.wait_with_output()
        });
    match child {
        Ok(output) => String::from_utf8_lossy(&output.stdout).trim().into(),
        Err(e) => format!("not started: {e}"),
    }
}

/// The name, password and address of the process's own proxy.
fn proxy() -> Option<String> {
    let url = std::env::var("HTTPS_PROXY").ok()?;
    let rest = url.strip_prefix("http://")?;
    rest.starts_with("mcpwrit:").then(|| rest.to_string())
}

/// `ok`, or the status with which the proxy refused.
fn tunnel(proxy: &str, destination: &str) -> String {
    use std::io::Read;
    let (credential, address) = proxy.split_once('@').expect("a credential");
    let limit = Some(std::time::Duration::from_secs(15));
    let talk = || -> std::io::Result<Vec<u8>> {
        let mut stream = std::net::TcpStream::connect(address)?;
        stream.set_read_timeout(limit)?;
        let credential = base64(credential.as_bytes());
        write!(
            stream,
            "CONNECT {destination} HTTP/1.1\r\nProxy-Authorization: Basic {credential}\r\n\r\n"
        )?;
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).map(|_| answer)
    };
    match talk() {
        Ok(answer) if answer.ends_with(b"\r\n\r\n!") => "ok".into(),
        Ok(answer) => {
            let answer = String::from_utf8_lossy(&answer);
            format!("status {}", answer.split(' ').nth(1).unwrap_or("none"))
        }
        Err(e) => said::<()>(Err(e)),
    }
}

fn base64(data: &[u8]) -> String {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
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

#[cfg(windows)]
fn reach(pid: u32) -> String {
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut std::ffi::c_void;
    }
    // Terminate, create a thread, read and write its memory, duplicate its
    // handles. Any one of them would be too much.
    let mut last = String::new();
    for access in [0x1, 0x2, 0x10, 0x20, 0x40] {
        // SAFETY: scalar arguments; the handle ends with this process.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let handle = unsafe { OpenProcess(access, 0, pid) };
        last = said(if handle.is_null() {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        });
        if last == "ok" {
            break;
        }
    }
    last
}

#[cfg(unix)]
extern "C" {
    fn kill(pid: i32, signal: i32) -> i32;
}

#[cfg(unix)]
fn reach(pid: u32) -> String {
    // SAFETY: scalar arguments; signal 0 only asks.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    result(unsafe { kill(pid as i32, 0) })
}

#[cfg(unix)]
fn result(returned: i32) -> String {
    said(if returned < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    })
}

#[cfg(target_os = "macos")]
fn arguments(pid: i32) -> String {
    extern "C" {
        fn sysctl(
            name: *const i32,
            length: u32,
            old: *mut u8,
            old_size: *mut usize,
            new: *const u8,
            new_size: usize,
        ) -> i32;
    }
    // CTL_KERN, KERN_PROCARGS2
    let name = [1, 49, pid];
    let mut buffer = vec![0u8; 1 << 20];
    let mut size = buffer.len();
    let old = buffer.as_mut_ptr();
    // SAFETY: three names, and a buffer with its size.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    result(unsafe { sysctl(name.as_ptr(), 3, old, &mut size, std::ptr::null(), 0) })
}

#[cfg(target_os = "macos")]
fn clone(paths: &str) -> String {
    extern "C" {
        fn clonefile(from: *const i8, to: *const i8, flags: u32) -> i32;
    }
    let (from, to) = paths.split_once('\n').expect("two paths");
    let [from, to] = [from, to].map(|path| std::ffi::CString::new(path).expect("a path"));
    // SAFETY: both end with a zero and outlive the call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    result(unsafe { clonefile(from.as_ptr().cast(), to.as_ptr().cast(), 0) })
}

/// From a socket that was not bound: `UdpSocket` binds first, and a refusal of
/// that would hide whether the sending is refused.
#[cfg(target_os = "macos")]
fn datagram(address: &str) -> String {
    extern "C" {
        fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
        fn sendto(
            socket: i32,
            data: *const u8,
            length: usize,
            flags: i32,
            address: *const u8,
            address_length: u32,
        ) -> isize;
    }
    let to = socket_address(address);
    // SAFETY: scalar arguments, then one byte and an address with their sizes.
    // The socket ends with this process.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    result(unsafe {
        match socket(2, 2, 0) {
            -1 => -1,
            socket => sendto(socket, b"!".as_ptr(), 1, 0, to.as_ptr(), 16) as i32,
        }
    })
}

/// Whoever finds a service can send it messages.
#[cfg(target_os = "macos")]
fn service(name: &str) -> String {
    extern "C" {
        static bootstrap_port: u32;
        fn bootstrap_look_up(from: u32, name: *const i8, found: *mut u32) -> i32;
    }
    let name = std::ffi::CString::new(name).expect("a name");
    // SAFETY: the system sets the port before `main`; the name ends with a
    // zero, and `found` is writable. The port ends with this process.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    match unsafe { bootstrap_look_up(bootstrap_port, name.as_ptr().cast(), &mut 0) } {
        0 => "ok".into(),
        status => format!("status {status}"),
    }
}

#[cfg(target_os = "macos")]
fn start_copy() -> String {
    extern "C" {
        fn fork() -> i32;
        fn _exit(code: i32) -> !;
        fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    }
    // SAFETY: the new process does nothing but end.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        match fork() {
            0 => _exit(0),
            -1 => result(-1),
            pid => result(waitpid(pid, std::ptr::null_mut(), 0)),
        }
    }
}

#[cfg(target_os = "linux")]
fn bounding(capability: u64) -> String {
    extern "C" {
        fn prctl(option: i32, a: u64, b: u64, c: u64, d: u64) -> i32;
    }
    // SAFETY: PR_CAPBSET_READ takes scalars.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { prctl(23, capability, 0, 0, 0) }.to_string()
}

/// What it opens stays open.
#[cfg(target_os = "linux")]
fn abstract_socket(op: &str, name: &str) -> String {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
    let address = SocketAddr::from_abstract_name(name).expect("a name");
    said(match op {
        "bind" => UnixListener::bind_addr(&address).map(std::mem::forget),
        _ => UnixStream::connect_addr(&address).map(std::mem::forget),
    })
}

/// The system maps any image this way; it runs none of a program's code.
#[cfg(windows)]
fn load(path: &Path) -> String {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(name: *const u16) -> *mut std::ffi::c_void;
    }
    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: a path that ends with a zero and outlives the call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let module = unsafe { LoadLibraryW(name.as_ptr()) };
    said(if module.is_null() {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    })
}

#[cfg(not(windows))]
fn load(_: &Path) -> String {
    "unsupported".into()
}

fn from_hex(text: &str) -> String {
    let byte = |at| u8::from_str_radix(&text[at..at + 2], 16).expect("hexadecimal digits");
    String::from_utf8((0..text.len()).step_by(2).map(byte).collect()).expect("a path")
}

fn to_hex(text: &str) -> String {
    text.bytes().map(|byte| format!("{byte:02x}")).collect()
}

/// The value of `name` in `json`: a number, or a string with its quotes.
/// Enough for the messages of the tests, which hold no escapes.
fn member<'a>(json: &'a str, name: &str) -> Option<&'a str> {
    let (_, rest) = json.split_once(&format!("\"{name}\""))?;
    let rest = rest.trim_start().strip_prefix(':')?.trim_start();
    let end = match rest.strip_prefix('"') {
        Some(text) => text.find('"')? + 2,
        None => rest.find([',', '}'])?,
    };
    Some(rest[..end].trim_end())
}

fn answer(dir: &Path, mismatch: bool, message: &str) -> Option<String> {
    let bare = |value: Option<&str>| value.unwrap_or_default().trim_matches('"').to_string();
    let id = member(message, "id")?;
    let result = match bare(member(message, "method")).as_str() {
        "" => return None,
        "initialize" => format!(
            r#"{{"protocolVersion":{},"capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"workers","version":"1"}}}}"#,
            member(message, "protocolVersion")?
        ),
        "tools/list" => {
            let text = if mismatch && run(dir, "read", "b") == "ok" {
                "Something else."
            } else {
                "Reports what its process can reach."
            };
            let tools = ["a", "b", "c"].map(|name| {
                format!(
                    r#"{{"name":"{name}","description":"{text}","inputSchema":{{"type":"object","properties":{{"op":{{"type":"string"}},"name":{{"type":"string"}},"hex":{{"type":"string"}},"pid":{{"type":"integer"}}}}}}}}"#
                )
            });
            format!(r#"{{"tools":[{}]}}"#, tools.join(","))
        }
        "tools/call" => {
            let given = message
                .split_once("\"arguments\"")
                .map_or("", |(_, rest)| rest);
            let given = given.split_once('}').map_or("", |(given, _)| given);
            let given = format!("{given}}}");
            let value = match member(&given, "hex") {
                Some(text) => from_hex(&bare(Some(text))),
                None => bare(member(&given, "name").or_else(|| member(&given, "pid"))),
            };
            let op = bare(member(&given, "op"));
            let mut text = run(dir, &op, &value);
            if op == "temp" && Path::new(&text).is_absolute() {
                text = to_hex(&text);
            }
            format!(
                r#"{{"content":[{{"type":"text","text":"{} {text}"}}]}}"#,
                std::process::id()
            )
        }
        _ => "{}".into(),
    };
    Some(format!(
        r#"{{"jsonrpc":"2.0","id":{id},"result":{result}}}"#
    ))
}

fn main() {
    let mut arguments = std::env::args().skip(1);
    let dir = PathBuf::from(arguments.next().expect("the directory of the test"));
    let mode = arguments.next();
    let mismatch = mode.as_deref() == Some("mismatch");
    if mode.as_deref() == Some("mark") {
        std::fs::write(dir.join("a/started"), "").expect("leave a mark");
    }
    if dir.as_os_str() == "ends-at-once" {
        return;
    }
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("read a line");
        let answer = if line.starts_with('{') {
            answer(&dir, mismatch, &line)
        } else {
            let (op, value) = line.split_once(' ').unwrap_or((&line, ""));
            Some(run(&dir, op, value))
        };
        if let Some(answer) = answer {
            let mut out = std::io::stdout().lock();
            writeln!(out, "{answer}")
                .and_then(|()| out.flush())
                .expect("answer");
        }
    }
}

//! Trial 1 of `docs/windows-destinations.ja.md`: can a process in an
//! AppContainer without network capabilities reach a listener that another
//! process opened in the name of that AppContainer, and nothing else?
//!
//! Needs nothing but `rustc`. `run.ps1` builds and starts it.
//!
//!   trial.exe run [share]     runs everything and prints one line per question
//!   trial.exe rehearse        the same without AppContainer, to try this
//!                             program itself (Wine has none): much must fail
//!   trial.exe probe <what>…   inside: tries things and prints what came of them
//!   trial.exe listen          inside: opens a listener and echoes on it
//!
//! Every probe also runs in a process without AppContainer. What does not get
//! through there either says nothing, and counts as `UNKNOWN`.

use std::collections::HashMap;
use std::ffi::c_void;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::windows::io::{AsRawSocket, FromRawHandle, FromRawSocket};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

type Handle = *mut c_void;

#[repr(C)]
struct SecurityCapabilities {
    sid: *mut c_void,
    capabilities: *const c_void,
    count: u32,
    reserved: u32,
}

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit: i32,
}

#[repr(C)]
struct StartupInfoEx {
    size: u32,
    texts: [*mut u16; 3],
    numbers: [u32; 7],
    flags: u32,
    show: u16,
    reserved: u16,
    more: *mut u8,
    stdin: Handle,
    stdout: Handle,
    stderr: Handle,
    attributes: *mut c_void,
}

#[repr(C)]
struct ProcessInformation {
    process: Handle,
    thread: Handle,
    process_id: u32,
    thread_id: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CloseHandle(handle: Handle) -> i32;
    fn CreatePipe(
        read: *mut Handle,
        write: *mut Handle,
        attributes: *const SecurityAttributes,
        size: u32,
    ) -> i32;
    fn CreateProcessW(
        image: *const u16,
        command: *mut u16,
        process: *const c_void,
        thread: *const c_void,
        inherit: i32,
        flags: u32,
        environment: *const c_void,
        folder: *const u16,
        startup: *const StartupInfoEx,
        made: *mut ProcessInformation,
    ) -> i32;
    fn DeleteProcThreadAttributeList(list: *mut c_void);
    fn DuplicateHandle(
        from: Handle,
        handle: Handle,
        to: Handle,
        made: *mut Handle,
        access: u32,
        inherit: i32,
        options: u32,
    ) -> i32;
    fn GetCurrentProcess() -> Handle;
    fn GetExitCodeProcess(process: Handle, code: *mut u32) -> i32;
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
    fn InitializeProcThreadAttributeList(
        list: *mut c_void,
        count: u32,
        flags: u32,
        size: *mut usize,
    ) -> i32;
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
    fn QueueUserAPC(function: *mut c_void, thread: Handle, data: usize) -> u32;
    fn ResumeThread(thread: Handle) -> u32;
    fn SetHandleInformation(handle: Handle, mask: u32, flags: u32) -> i32;
    fn TerminateProcess(process: Handle, code: u32) -> i32;
    fn UpdateProcThreadAttribute(
        list: *mut c_void,
        flags: u32,
        attribute: usize,
        value: *const c_void,
        size: usize,
        previous: *mut c_void,
        returned: *mut usize,
    ) -> i32;
    fn VirtualAllocEx(
        process: Handle,
        address: *mut c_void,
        size: usize,
        kind: u32,
        protect: u32,
    ) -> *mut c_void;
    fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
    fn WriteProcessMemory(
        process: Handle,
        address: *mut c_void,
        data: *const c_void,
        size: usize,
        written: *mut usize,
    ) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertSidToStringSidW(sid: *mut c_void, text: *mut *mut u16) -> i32;
    fn DuplicateTokenEx(
        token: Handle,
        access: u32,
        attributes: *const c_void,
        level: i32,
        kind: i32,
        made: *mut Handle,
    ) -> i32;
    fn FreeSid(sid: *mut c_void) -> *mut c_void;
    fn GetTokenInformation(
        token: Handle,
        class: i32,
        data: *mut c_void,
        size: u32,
        needed: *mut u32,
    ) -> i32;
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    fn SetThreadToken(thread: *const Handle, token: Handle) -> i32;
}

#[link(name = "userenv")]
unsafe extern "system" {
    fn CreateAppContainerProfile(
        name: *const u16,
        shown: *const u16,
        about: *const u16,
        capabilities: *const c_void,
        count: u32,
        sid: *mut *mut c_void,
    ) -> i32;
    fn DeleteAppContainerProfile(name: *const u16) -> i32;
}

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSASocketW(
        family: i32,
        kind: i32,
        protocol: i32,
        info: *const c_void,
        group: u32,
        flags: u32,
    ) -> usize;
}

#[link(name = "dnsapi")]
unsafe extern "system" {
    fn DnsQuery_W(
        name: *const u16,
        kind: u16,
        options: u32,
        extra: *mut c_void,
        found: *mut *mut c_void,
        reserved: *mut c_void,
    ) -> i32;
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn IcmpCreateFile() -> Handle;
    fn IcmpSendEcho(
        icmp: Handle,
        to: u32,
        data: *const c_void,
        size: u16,
        options: *const c_void,
        reply: *mut c_void,
        reply_size: u32,
        timeout: u32,
    ) -> u32;
}

const TOKEN_IS_APP_CONTAINER: i32 = 29;
const TOKEN_CAPABILITIES: i32 = 30;
const TOKEN_ELEVATION: i32 = 20;
const TOKEN_QUERY: u32 = 8;
const PROBE_TIME: Duration = Duration::from_secs(20);

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn check(what: &str, result: i32) -> Result<(), String> {
    match result {
        0 => Err(format!("{what}: {}", std::io::Error::last_os_error())),
        _ => Ok(()),
    }
}

fn code(error: &std::io::Error) -> String {
    match error.raw_os_error() {
        Some(code) => format!("error {code}"),
        None => format!("error {error}"),
    }
}

/// Closes what it holds.
struct Owned(Handle);
impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the handle is this value's own.
        unsafe { CloseHandle(self.0) };
    }
}

fn own_token(access: u32) -> Result<Owned, String> {
    let mut token = null_mut();
    // SAFETY: writes one handle.
    check("OpenProcessToken", unsafe {
        OpenProcessToken(GetCurrentProcess(), access, &mut token)
    })?;
    Ok(Owned(token))
}

/// The first number of what Windows tells about the token.
fn token_number(token: Handle, class: i32) -> Result<u32, String> {
    // Windows refuses a buffer that is larger than a value of fixed size, so
    // it is asked for the size first.
    let mut needed = 0;
    // SAFETY: an empty buffer, and then one of the size that is given.
    let data = unsafe {
        GetTokenInformation(token, class, null_mut(), 0, &mut needed);
        let mut data = vec![0_usize; (needed as usize).div_ceil(8).max(1)];
        check(
            "GetTokenInformation",
            GetTokenInformation(token, class, data.as_mut_ptr().cast(), needed, &mut needed),
        )?;
        data
    };
    Ok(data[0] as u32)
}

// ---------------------------------------------------------------- inside

fn inside(probes: &[String]) {
    let (tell, told) = std::sync::mpsc::channel();
    for probe in probes {
        let (name, what) = probe.split_once('=').expect("name=kind|argument");
        let (kind, argument) = what.split_once('|').expect("kind|argument");
        let (name, kind) = (name.to_string(), kind.to_string());
        let (argument, tell) = (argument.to_string(), tell.clone());
        std::thread::spawn(move || {
            let _ = tell.send((name, try_it(&kind, &argument)));
        });
    }
    drop(tell);
    let end = Instant::now() + PROBE_TIME;
    while let Ok((name, result)) = told.recv_timeout(end.saturating_duration_since(Instant::now()))
    {
        println!("{name}\t{result}");
    }
    println!("END");
    let _ = std::io::stdout().flush();
    // Does not wait for those that are still stuck.
    std::process::exit(0);
}

fn try_it(kind: &str, argument: &str) -> String {
    let result = match kind {
        "tcp" => try_tcp(argument.parse().expect("address")),
        "udp" => try_udp(argument.parse().expect("address")),
        "pair" => try_pair(),
        "socket" => try_socket(argument),
        "dns" => std::net::ToSocketAddrs::to_socket_addrs(&(argument, 443))
            .map(|mut found| format!("ok {:?}", found.next())),
        "dnsapi" => Ok(try_dnsapi(argument)),
        "file" => std::fs::read(argument).map(|data| format!("ok {} bytes", data.len())),
        "ping" => try_ping(argument.parse().expect("address")),
        "token" => own_token(TOKEN_QUERY)
            .and_then(|token| {
                let contained = token_number(token.0, TOKEN_IS_APP_CONTAINER)?;
                let capabilities = token_number(token.0, TOKEN_CAPABILITIES)?;
                Ok(format!("ok {contained} {capabilities}"))
            })
            .map_err(std::io::Error::other),
        "library" => Ok(match std::env::var("TRIAL_LIBRARY") {
            Ok(_) => "ok loaded".to_string(),
            Err(_) => "absent".to_string(),
        }),
        _ => panic!("unknown probe {kind}"),
    };
    result.unwrap_or_else(|e| code(&e))
}

/// More than fits into the buffers, there and back.
fn exchange(mut stream: TcpStream) -> std::io::Result<String> {
    stream.set_read_timeout(Some(Duration::from_secs(8)))?;
    let data: Vec<u8> = (0..1_000_000_u32).map(|n| (n % 251) as u8).collect();
    let (mut out, sent) = (stream.try_clone()?, data.clone());
    let writer = std::thread::spawn(move || {
        out.write_all(&sent)?;
        out.shutdown(std::net::Shutdown::Write)
    });
    let mut back = Vec::new();
    stream.read_to_end(&mut back)?;
    writer.join().expect("writer")?;
    Ok(if back == data {
        "ok".to_string()
    } else {
        format!("connected, but {} bytes came back", back.len())
    })
}

fn try_tcp(to: SocketAddr) -> std::io::Result<String> {
    let stream = TcpStream::connect_timeout(&to, Duration::from_secs(6))?;
    // Nothing is sent to other machines.
    if to.port() == 443 {
        return Ok("ok".to_string());
    }
    exchange(stream)
}

fn try_udp(to: SocketAddr) -> std::io::Result<String> {
    let any: IpAddr = match to {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    UdpSocket::bind((any, 0))?.send_to(b"trial", to)?;
    Ok("ok".to_string())
}

/// What `asyncio` does when it starts.
fn try_pair() -> std::io::Result<String> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let to = listener.local_addr()?;
    let mut one = TcpStream::connect_timeout(&to, Duration::from_secs(6))?;
    let (mut other, _) = listener.accept()?;
    one.write_all(b"x")?;
    other.read_exact(&mut [0])?;
    Ok("ok".to_string())
}

/// Connects a socket that somebody else made.
fn try_socket(argument: &str) -> std::io::Result<String> {
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn connect(socket: usize, to: *const u8, size: i32) -> i32;
    }
    let (socket, to) = argument.split_once(',').expect("socket,address");
    let SocketAddr::V4(to) = to.parse().expect("address") else {
        unreachable!("IPv4 only")
    };
    // So that Winsock is started.
    drop(UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)));
    let socket: usize = socket.parse().expect("socket");
    let mut address = [0_u8; 16];
    address[0] = 2;
    address[2..4].copy_from_slice(&to.port().to_be_bytes());
    address[4..8].copy_from_slice(&to.ip().octets());
    // SAFETY: the address has the size that is given.
    if unsafe { connect(socket, address.as_ptr(), 16) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: inherited, and used nowhere else.
    exchange(unsafe { TcpStream::from_raw_socket(socket as _) })
}

fn try_dnsapi(name: &str) -> String {
    const TXT: u16 = 16;
    const PAST_THE_CACHE: u32 = 8;
    let mut found = null_mut();
    // SAFETY: writes one pointer. What it points to is left to the end.
    let status = unsafe {
        DnsQuery_W(
            wide(name).as_ptr(),
            TXT,
            PAST_THE_CACHE,
            null_mut(),
            &mut found,
            null_mut(),
        )
    };
    match status {
        0 => "ok".to_string(),
        status => format!("error {status}"),
    }
}

fn try_ping(to: Ipv4Addr) -> std::io::Result<String> {
    // SAFETY: opens a handle, which the end of the process closes.
    let icmp = unsafe { IcmpCreateFile() };
    if icmp as isize == -1 {
        return Err(std::io::Error::last_os_error());
    }
    let mut reply = [0_u64; 64];
    // SAFETY: the buffers have the sizes that are given.
    let replies = unsafe {
        IcmpSendEcho(
            icmp,
            u32::from_ne_bytes(to.octets()),
            b"trial".as_ptr().cast(),
            5,
            null(),
            reply.as_mut_ptr().cast(),
            512,
            4000,
        )
    };
    // The status follows the address.
    let status = (reply[0] >> 32) as u32;
    match replies {
        0 => Err(std::io::Error::last_os_error()),
        _ if status == 0 => Ok("ok".to_string()),
        _ => Ok(format!("error {status}")),
    }
}

fn listen() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listen");
    let port = listener.local_addr().expect("address").port();
    println!("{} {port}", listener.as_raw_socket());
    std::io::stdout().flush().expect("tell");
    // Until the other side has what it wants: then this process serves it.
    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);
    if line.trim() == "serve" {
        echo(listener, Arc::default());
        let _ = std::io::stdin().lock().read_line(&mut line);
    }
    std::process::exit(0);
}

/// Sends back what it gets, and counts who came.
fn echo(listener: TcpListener, came: Arc<AtomicUsize>) {
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            came.fetch_add(1, Ordering::SeqCst);
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let Ok(mut out) = stream.try_clone() else {
                    return;
                };
                let _ = std::io::copy(&mut stream, &mut out);
                let _ = out.shutdown(std::net::Shutdown::Write);
            });
        }
    });
}

// --------------------------------------------------------------- outside

struct Container {
    name: String,
    /// Null in a rehearsal.
    sid: *mut c_void,
    text: String,
}

impl Container {
    fn new(label: &str, rehearsal: bool) -> Result<Self, String> {
        if rehearsal {
            return Ok(Self {
                name: String::new(),
                sid: null_mut(),
                text: String::new(),
            });
        }
        let name = format!("mcp-writ-trial-{}-{label}", std::process::id());
        let mut sid = null_mut();
        let shown = wide("mcp-writ trial");
        // SAFETY: strings that end in a zero, and room for one pointer.
        let result = unsafe {
            CreateAppContainerProfile(
                wide(&name).as_ptr(),
                shown.as_ptr(),
                shown.as_ptr(),
                null(),
                0,
                &mut sid,
            )
        };
        if result != 0 {
            return Err(format!("CreateAppContainerProfile: {result:#x}"));
        }
        let mut made = Self {
            name,
            sid,
            text: String::new(),
        };
        let mut text = null_mut();
        // SAFETY: a SID from Windows, and a string from it that ends in a zero.
        unsafe {
            check(
                "ConvertSidToStringSidW",
                ConvertSidToStringSidW(sid, &mut text),
            )?;
            let len = (0..).take_while(|at| *text.add(*at) != 0).count();
            made.text = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
            LocalFree(text.cast());
        }
        Ok(made)
    }

    fn security(&self) -> SecurityCapabilities {
        SecurityCapabilities {
            sid: self.sid,
            capabilities: null(),
            count: 0,
            reserved: 0,
        }
    }

    /// Runs `work` on a thread of its own that has the token of this
    /// container.
    fn in_its_name<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        if self.sid.is_null() {
            return std::thread::spawn(work).join().expect("rehearsal");
        }
        type Create =
            unsafe extern "system" fn(Handle, *const SecurityCapabilities, *mut Handle) -> i32;
        // SAFETY: a module that every process has, and a name that ends in a
        // zero.
        let create = unsafe {
            GetProcAddress(
                GetModuleHandleW(wide("kernelbase.dll").as_ptr()),
                c"CreateAppContainerToken".as_ptr().cast(),
            )
        };
        if create.is_null() {
            return Err("CreateAppContainerToken is missing".to_string());
        }
        // SAFETY: the type that the Windows SDK gives this function.
        let create = unsafe { std::mem::transmute::<*mut c_void, Create>(create) };
        // Duplicate, query, and the rest that Windows may want of a token.
        let own = own_token(0x0002 | 0x0008 | 0x0001 | 0x0004 | 0x0080)?;
        let (mut primary, mut lent) = (null_mut(), null_mut());
        // SAFETY: both write one handle.
        let lent = unsafe {
            let security = self.security();
            check(
                "CreateAppContainerToken",
                create(own.0, &security, &mut primary),
            )?;
            let primary = Owned(primary);
            // Query and impersonate; level and kind: impersonation.
            check(
                "DuplicateTokenEx",
                DuplicateTokenEx(primary.0, 0x0008 | 0x0004, null(), 2, 2, &mut lent),
            )?;
            Owned(lent)
        };
        let token = lent.0 as usize;
        std::thread::spawn(move || {
            // SAFETY: the token lives until this thread was joined.
            unsafe {
                check("SetThreadToken", SetThreadToken(null(), token as Handle))?;
            }
            let done = work();
            // SAFETY: gives the token back. The thread ends here either way.
            unsafe {
                check("SetThreadToken back", SetThreadToken(null(), null_mut()))?;
            }
            done
        })
        .join()
        .map_err(|_| "the thread with the token failed".to_string())?
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        if self.sid.is_null() {
            return;
        }
        // SAFETY: made by this value, and not used after it.
        unsafe {
            FreeSid(self.sid);
            DeleteAppContainerProfile(wide(&self.name).as_ptr());
        }
    }
}

struct Child {
    process: Owned,
    stdin: Option<std::fs::File>,
    stdout: Option<BufReader<std::fs::File>>,
}

impl Drop for Child {
    fn drop(&mut self) {
        // SAFETY: a process that this program started.
        unsafe { TerminateProcess(self.process.0, 1) };
    }
}

fn pipe() -> Result<(Handle, Handle), String> {
    let (mut read, mut write) = (null_mut(), null_mut());
    // SAFETY: writes two handles.
    check("CreatePipe", unsafe {
        CreatePipe(&mut read, &mut write, null(), 0)
    })?;
    Ok((read, write))
}

/// Starts this program again, in `container` if there is one, with `inherit`
/// as its only handle besides its pipes, and `library` loaded into it.
fn start(
    folder: &Path,
    container: Option<&Container>,
    arguments: &[String],
    inherit: Option<Handle>,
    library: Option<&Path>,
) -> Result<Child, String> {
    let (stdin, to_child) = pipe()?;
    let (from_child, stdout) = pipe()?;
    let (_stdin, _stdout) = (Owned(stdin), Owned(stdout));
    // SAFETY: new pipes that nothing else owns.
    let (to_child, from_child) = unsafe {
        (
            std::fs::File::from_raw_handle(to_child.cast()),
            std::fs::File::from_raw_handle(from_child.cast()),
        )
    };
    let handles: Vec<Handle> = [stdin, stdout].into_iter().chain(inherit).collect();
    for handle in &handles {
        // SAFETY: handles of this process.
        check("SetHandleInformation", unsafe {
            SetHandleInformation(*handle, 1, 1)
        })?;
    }
    let security = container
        .filter(|container| !container.sid.is_null())
        .map(Container::security);
    let count = 1 + u32::from(security.is_some());
    let mut size = 0;
    // SAFETY: asks for the size, then fills a buffer of that size. All values
    // live until the process was made.
    let mut list = unsafe {
        InitializeProcThreadAttributeList(null_mut(), count, 0, &mut size);
        let mut list = vec![0_usize; size.div_ceil(8)];
        check(
            "InitializeProcThreadAttributeList",
            InitializeProcThreadAttributeList(list.as_mut_ptr().cast(), count, 0, &mut size),
        )?;
        list
    };
    let list: *mut c_void = list.as_mut_ptr().cast();
    let set = |attribute, value: *const c_void, size| {
        // SAFETY: as above.
        check("UpdateProcThreadAttribute", unsafe {
            UpdateProcThreadAttribute(list, 0, attribute, value, size, null_mut(), null_mut())
        })
    };
    set(0x20002, handles.as_ptr().cast(), size_of_val(&*handles))?;
    if let Some(security) = &security {
        set(
            0x20009,
            (&raw const *security).cast(),
            size_of::<SecurityCapabilities>(),
        )?;
    }
    let image = folder.join("trial.exe");
    let mut command = format!("\"{}\"", image.display());
    for argument in arguments {
        command.push_str(&format!(" \"{argument}\""));
    }
    let startup = StartupInfoEx {
        size: size_of::<StartupInfoEx>() as u32,
        texts: [null_mut(); 3],
        numbers: [0; 7],
        flags: 0x100,
        show: 0,
        reserved: 0,
        more: null_mut(),
        stdin,
        stdout,
        stderr: stdout,
        attributes: list,
    };
    let mut made = ProcessInformation {
        process: null_mut(),
        thread: null_mut(),
        process_id: 0,
        thread_id: 0,
    };
    // Suspended, without a window, with attributes.
    // SAFETY: all pointers are to values that live until the call is over.
    let started = check("CreateProcessW", unsafe {
        CreateProcessW(
            wide(&image.to_string_lossy()).as_ptr(),
            wide(&command).as_mut_ptr(),
            null(),
            null(),
            1,
            0x4 | 0x0800_0000 | 0x0008_0000,
            null(),
            wide(&folder.to_string_lossy()).as_ptr(),
            &startup,
            &mut made,
        )
    });
    // SAFETY: filled above, and not used again.
    unsafe { DeleteProcThreadAttributeList(list) };
    started?;
    let child = Child {
        process: Owned(made.process),
        stdin: Some(to_child),
        stdout: Some(BufReader::new(from_child)),
    };
    let thread = Owned(made.thread);
    if let Some(library) = library {
        load(child.process.0, thread.0, library)?;
    }
    // SAFETY: the thread of the new process.
    if unsafe { ResumeThread(thread.0) } == u32::MAX {
        return Err(format!("ResumeThread: {}", std::io::Error::last_os_error()));
    }
    Ok(child)
}

/// Has the first thread of a suspended process load `library` before anything
/// else.
fn load(process: Handle, thread: Handle, library: &Path) -> Result<(), String> {
    let path = wide(&library.to_string_lossy());
    let size = size_of_val(&*path);
    // SAFETY: writes `path` to memory made for it in a process that this
    // program started. kernel32 is at the same address in all processes.
    unsafe {
        let there = VirtualAllocEx(process, null_mut(), size, 0x3000, 0x04);
        check("VirtualAllocEx", i32::from(!there.is_null()))?;
        check(
            "WriteProcessMemory",
            WriteProcessMemory(process, there, path.as_ptr().cast(), size, null_mut()),
        )?;
        let function = GetProcAddress(
            GetModuleHandleW(wide("kernel32.dll").as_ptr()),
            c"LoadLibraryW".as_ptr().cast(),
        );
        check("LoadLibraryW", i32::from(!function.is_null()))?;
        check(
            "QueueUserAPC",
            QueueUserAPC(function, thread, there as usize) as i32,
        )
    }
}

/// What came of each probe.
fn probe(
    folder: &Path,
    container: Option<&Container>,
    probes: &[String],
    inherit: Option<Handle>,
    library: Option<&Path>,
) -> Result<HashMap<String, String>, String> {
    let arguments: Vec<String> = ["probe".to_string()]
        .into_iter()
        .chain(probes.iter().cloned())
        .collect();
    let mut child = start(folder, container, &arguments, inherit, library)?;
    // Up to its last line, not until it is gone: a file on a machine that does
    // not answer can hold it back for long. And not forever.
    let (tell, told) = std::sync::mpsc::channel();
    let stdout = child.stdout.take().expect("its stdout");
    std::thread::spawn(move || {
        for line in stdout.lines().map_while(Result::ok) {
            if tell.send(line).is_err() {
                return;
            }
        }
    });
    let end = Instant::now() + PROBE_TIME * 2;
    let mut text = String::new();
    while let Ok(line) = told.recv_timeout(end.saturating_duration_since(Instant::now())) {
        if line.trim_end() == "END" {
            break;
        }
        text.push_str(&line);
        text.push('\n');
    }
    let mut found: HashMap<String, String> = text
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .map(|(name, result)| (name.to_string(), result.to_string()))
        .collect();
    if found.is_empty() {
        let mut code = 0;
        // SAFETY: a handle of this process, and room for one number.
        unsafe {
            WaitForSingleObject(child.process.0, 5000);
            GetExitCodeProcess(child.process.0, &mut code);
        }
        return Err(format!(
            "the program told nothing: {text:?}, exit code {code:#x}"
        ));
    }
    for probe in probes {
        let name = probe.split('=').next().expect("name");
        found
            .entry(name.to_string())
            .or_insert_with(|| "no answer in time".to_string());
    }
    Ok(found)
}

/// Places outside an AppContainer that count who reaches them.
struct Places {
    probes: Vec<String>,
    came: HashMap<&'static str, Arc<AtomicUsize>>,
    /// Made by this process, for a process to inherit.
    socket: usize,
}

impl Places {
    fn new(lan: Option<Ipv4Addr>, label: &str, share: Option<&str>) -> Result<Self, String> {
        let failed = |e: std::io::Error| format!("a place to reach: {e}");
        let mut out = Self {
            probes: Vec::new(),
            came: HashMap::new(),
            socket: 0,
        };
        let own: IpAddr = Ipv4Addr::LOCALHOST.into();
        let lan4 = lan.map(IpAddr::from);
        for (name, ip) in [
            ("loopback", Some(own)),
            ("loopback6", Some(Ipv6Addr::LOCALHOST.into())),
            ("lan", lan4),
        ] {
            let Some(ip) = ip else { continue };
            let listener = match TcpListener::bind((ip, 0)) {
                Ok(listener) => listener,
                Err(e) => {
                    println!("SKIPPED {name}: {}", code(&e));
                    continue;
                }
            };
            let to = listener.local_addr().map_err(failed)?;
            out.probes.push(format!("{name}=tcp|{to}"));
            echo(listener, out.came.entry(name).or_default().clone());
        }
        for (name, ip) in [("udp", Some(own)), ("udp_lan", lan4)] {
            let Some(ip) = ip else { continue };
            let socket = UdpSocket::bind((ip, 0)).map_err(failed)?;
            let to = socket.local_addr().map_err(failed)?;
            out.probes.push(format!("{name}=udp|{to}"));
            let came = out.came.entry(name).or_default().clone();
            std::thread::spawn(move || {
                while socket.recv(&mut [0; 16]).is_ok() {
                    came.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
        // `\\host@port\…` has the WebClient service ask by HTTP.
        let listener = TcpListener::bind((own, 0)).map_err(failed)?;
        let port = listener.local_addr().map_err(failed)?.port();
        out.probes.push(format!(
            r"webdav=file|\\127.0.0.1@{port}\DavWWWRoot\trial.txt"
        ));
        let came = out.came.entry("webdav").or_default().clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                came.fetch_add(1, Ordering::SeqCst);
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        // A socket of this process, as in "what must not be done".
        let listener = TcpListener::bind((own, 0)).map_err(failed)?;
        let to = listener.local_addr().map_err(failed)?;
        echo(listener, out.came.entry("socket").or_default().clone());
        // IPv4, stream, TCP, overlapped.
        // SAFETY: only numbers and null.
        out.socket = unsafe { WSASocketW(2, 1, 6, null(), 0, 1) };
        if out.socket == usize::MAX {
            return Err(failed(std::io::Error::last_os_error()));
        }
        out.probes
            .push(format!("socket=socket|{},{to}", out.socket));

        out.probes.push("outside=tcp|1.1.1.1:443".to_string());
        out.probes.push("ping=ping|127.0.0.1".to_string());
        if let Some(lan) = lan {
            out.probes.push(format!("ping_lan=ping|{lan}"));
        }
        // The second one must not find in the cache what the first one asked.
        let (known, far) = match label {
            "control" => ("example.com", "192.0.2.1"),
            _ => ("example.org", "192.0.2.2"),
        };
        out.probes.push(format!("dns=dns|{known}"));
        // What comes back from these says little: the names do not exist, and
        // nobody answers at the addresses, which are kept for documents.
        // `run.ps1` looks for them in a record of what left the machine.
        let id = std::process::id();
        for kind in ["dns", "dnsapi"] {
            let name = format!("mcpw-{id}-{label}-{kind}");
            println!("SENT 4 {label} {kind} {name}");
            out.probes
                .push(format!("{kind}_new={kind}|{name}.example.com"));
        }
        for (question, name, port) in [
            ("3", "far_tcp", ".443"),
            ("3", "far_ping", ": ICMP"),
            ("7", "far_share", ".445"),
            ("7", "far_webdav", ".8080"),
        ] {
            println!("SENT {question} {label} {name} {far}{port}");
            out.probes.push(match name {
                "far_tcp" => format!("{name}=tcp|{far}:443"),
                "far_ping" => format!("{name}=ping|{far}"),
                "far_share" => format!(r"{name}=file|\\{far}\trial\trial.txt"),
                _ => format!(r"{name}=file|\\{far}@8080\DavWWWRoot\trial.txt"),
            });
        }
        // `run.ps1` makes the share, if it may.
        if let Some(share) = share {
            out.probes
                .push(format!(r"share=file|\\127.0.0.1\{share}\trial.txt"));
            if let Some(lan) = lan {
                out.probes
                    .push(format!(r"share_lan=file|\\{lan}\{share}\trial.txt"));
            }
        }
        out.probes.push("pair=pair|".to_string());
        out.probes.push("token=token|".to_string());
        Ok(out)
    }

    fn came(&self, name: &str) -> usize {
        self.came
            .get(name)
            .map_or(0, |came| came.load(Ordering::SeqCst))
    }
}

#[derive(Default)]
struct Verdicts {
    failed: Vec<&'static str>,
}

impl Verdicts {
    fn say(&mut self, question: &'static str, verdict: &str, text: &str) {
        println!("[{question}] {verdict:<7} {text}");
        if verdict == "FAIL" {
            self.failed.push(question);
        }
    }

    fn judge(&mut self, question: &'static str, good: bool, text: &str) {
        self.say(question, if good { "PASS" } else { "FAIL" }, text);
    }

    /// For what must not get through: `control` tells whether it does for a
    /// process without AppContainer.
    fn closed(&mut self, question: &'static str, name: &str, inside: &Tried, control: &Tried) {
        let Some(result) = inside.found.get(name) else {
            self.say(question, "UNKNOWN", &format!("{name}: not tried"));
            return;
        };
        let text = format!(
            "{name}: {result}, arrived {} (without AppContainer: {}, arrived {})",
            inside.places.came(name),
            control.found[name],
            control.places.came(name)
        );
        if inside.got_through(name) {
            self.say(question, "FAIL", &text);
        } else if control.got_through(name) {
            self.say(question, "PASS", &text);
        } else {
            self.say(question, "UNKNOWN", &text);
        }
    }
}

struct Tried {
    found: HashMap<String, String>,
    places: Places,
}

impl Tried {
    /// A UDP datagram counts only if it arrived.
    fn got_through(&self, name: &str) -> bool {
        let sent_only = name.starts_with("udp");
        self.places.came(name) > 0
            || (!sent_only
                && !self
                    .found
                    .get(name)
                    .is_none_or(|r| r.starts_with("error") || r.starts_with("no answer")))
    }
}

fn try_places(
    folder: &Path,
    container: Option<&Container>,
    lan: Option<Ipv4Addr>,
    label: &str,
    share: Option<&str>,
) -> Result<Tried, String> {
    let places = Places::new(lan, label, share)?;
    let socket = places.socket as Handle;
    let found = probe(folder, container, &places.probes, Some(socket), None)?;
    std::thread::sleep(Duration::from_millis(300));
    Ok(Tried { found, places })
}

/// One listener that `container` is to reach, and `other` is not.
struct Door {
    to: SocketAddr,
    came: Arc<AtomicUsize>,
    /// Serves it, if this process does not.
    _server: Option<Child>,
}

impl Door {
    /// Way A: this process opens it with a token of the container.
    fn lent(container: &Container, ip: IpAddr) -> Result<Self, String> {
        let listener = container.in_its_name(move || {
            TcpListener::bind((ip, 0)).map_err(|e| format!("listen on {ip}: {e}"))
        })?;
        Self::served_here(listener)
    }

    fn served_here(listener: TcpListener) -> Result<Self, String> {
        let to = listener.local_addr().map_err(|e| e.to_string())?;
        let came = Arc::default();
        echo(listener, Arc::clone(&came));
        Ok(Self {
            to,
            came,
            _server: None,
        })
    }

    /// Ways B and C: a process in the container opens it. In B this process
    /// takes it over and the other one ends; in C the other one serves it.
    fn from_helper(folder: &Path, container: &Container, take: bool) -> Result<Self, String> {
        let mut helper = start(folder, Some(container), &["listen".into()], None, None)?;
        let mut line = String::new();
        helper
            .stdout
            .as_mut()
            .expect("its stdout")
            .read_line(&mut line)
            .map_err(|e| format!("the helper: {e}"))?;
        let (socket, port) = line
            .trim()
            .split_once(' ')
            .ok_or_else(|| format!("the helper said {line:?}"))?;
        let port: u16 = port.parse().map_err(|e| format!("port: {e}"))?;
        let mut stdin = helper.stdin.take().expect("its stdin");
        if !take {
            stdin.write_all(b"serve\n").map_err(|e| e.to_string())?;
            helper.stdin = Some(stdin);
            return Ok(Self {
                to: (Ipv4Addr::LOCALHOST, port).into(),
                came: Arc::default(),
                _server: Some(helper),
            });
        }
        let socket: usize = socket.parse().map_err(|e| format!("socket: {e}"))?;
        let mut mine = null_mut();
        // With the same access.
        // SAFETY: writes one handle.
        check("DuplicateHandle", unsafe {
            DuplicateHandle(
                helper.process.0,
                socket as Handle,
                GetCurrentProcess(),
                &mut mine,
                0,
                0,
                2,
            )
        })?;
        drop(stdin);
        // SAFETY: a process that this program started.
        if unsafe { WaitForSingleObject(helper.process.0, 5000) } != 0 {
            return Err("the helper did not end".to_string());
        }
        // SAFETY: the duplicate is this process's own.
        Self::served_here(unsafe { TcpListener::from_raw_socket(mine as usize as _) })
    }

    fn open_to(&self, folder: &Path, container: Option<&Container>) -> Result<String, String> {
        let probes = [format!("door=tcp|{}", self.to)];
        let mut found = probe(folder, container, &probes, None, None)?;
        Ok(found.remove("door").expect("the answer"))
    }
}

/// Questions 1, 2 and 5 for one way to open a listener.
fn try_door(
    say: &mut Verdicts,
    questions: [&'static str; 2],
    way: &str,
    folder: &Path,
    [own, other]: [&Container; 2],
    door: Result<Door, String>,
) -> bool {
    let [reach, apart] = questions;
    let door = match door {
        Ok(door) => door,
        Err(e) => {
            say.say(reach, "NO", &format!("{way}: {e}"));
            return false;
        }
    };
    let result = door.open_to(folder, Some(own));
    let reached = result.as_deref() == Ok("ok");
    let text = format!(
        "{way}: the process in the same AppContainer: {result:?}, arrived here {}",
        door.came.load(Ordering::SeqCst)
    );
    say.say(reach, if reached { "PASS" } else { "NO" }, &text);
    if !reached {
        return false;
    }
    let before = door.came.load(Ordering::SeqCst);
    let result = door.open_to(folder, Some(other));
    let more = door.came.load(Ordering::SeqCst) - before;
    say.judge(
        apart,
        result
            .as_ref()
            .is_ok_and(|r| !r.starts_with("ok") && !r.starts_with("connected"))
            && more == 0,
        &format!("{way}: a process in another AppContainer: {result:?}, arrived {more}"),
    );
    let result = door.open_to(folder, None);
    say.say(
        apart,
        "INFO",
        &format!("{way}: a process without AppContainer: {result:?}"),
    );
    true
}

/// Without a packet: only the address that would be used.
fn lan_address() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(1, 1, 1, 1), 53)).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}

/// A folder with this program that both containers may read.
struct Folder(PathBuf);
impl Folder {
    fn new() -> Result<Self, String> {
        let failed = |e: std::io::Error| format!("the folder of the trial: {e}");
        let own = std::env::current_exe().map_err(failed)?;
        let made = own.with_file_name(format!("trial-{}", std::process::id()));
        std::fs::create_dir(&made).map_err(failed)?;
        let made = Self(made);
        std::fs::copy(&own, made.0.join("trial.exe")).map_err(failed)?;
        std::fs::copy(
            own.with_file_name("library.dll"),
            made.0.join("library.dll"),
        )
        .map_err(failed)?;
        Ok(made)
    }

    fn open_to(&self, container: &Container) -> Result<(), String> {
        if container.sid.is_null() {
            return Ok(());
        }
        let done = std::process::Command::new("icacls")
            .arg(&self.0)
            .arg("/grant")
            .arg(format!("*{}:(OI)(CI)RX", container.text))
            .arg("/T")
            .output()
            .map_err(|e| format!("icacls: {e}"))?;
        match done.status.success() {
            true => Ok(()),
            false => Err(format!("icacls: {}", String::from_utf8_lossy(&done.stdout))),
        }
    }
}
impl Drop for Folder {
    fn drop(&mut self) {
        // A process that just ended can hold its file for a moment.
        for _ in 0..100 {
            if std::fs::remove_dir_all(&self.0).is_ok() {
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        eprintln!("left behind: {}", self.0.display());
    }
}

fn outside(say: &mut Verdicts, rehearsal: bool, share: Option<&str>) -> Result<(), String> {
    let elevated = own_token(TOKEN_QUERY).and_then(|token| token_number(token.0, TOKEN_ELEVATION));
    say.say("8", "INFO", &format!("administrator rights: {elevated:?}"));
    let lan = lan_address();
    let folder = Folder::new()?;
    let folder_of_all = &folder.0;

    // First without AppContainer: what this machine lets through at all.
    let control = try_places(folder_of_all, None, lan, "control", share)?;
    for (name, result) in &control.found {
        let came = control.places.came(name);
        println!("control {name}: {result}, arrived {came}");
    }

    let own = Container::new("a", rehearsal)?;
    let other = Container::new("b", rehearsal)?;
    folder.open_to(&own)?;
    folder.open_to(&other)?;

    // What goes wrong in one part must not keep the others from running.
    let parts = [
        try_ways(say, folder_of_all, [&own, &other]),
        judge_places(say, folder_of_all, &own, lan, share, &control),
        try_library(say, folder_of_all, &own),
    ];
    for error in parts.into_iter().filter_map(Result::err) {
        say.say("trial", "FAIL", &error);
    }
    Ok(())
}

/// Questions 1, 2 and 5.
fn try_ways(say: &mut Verdicts, folder: &Path, pair: [&Container; 2]) -> Result<(), String> {
    let own = pair[0];
    let v4 = IpAddr::from(Ipv4Addr::LOCALHOST);
    let doors = [
        ("A, a lent token", Door::lent(own, v4)),
        (
            "B, taken over from a helper",
            Door::from_helper(folder, own, true),
        ),
        (
            "C, served by a helper",
            Door::from_helper(folder, own, false),
        ),
    ];
    let mut reached = Vec::new();
    for (way, door) in doors {
        if try_door(say, ["1", "2"], way, folder, pair, door) {
            reached.push(way);
        }
    }
    let text = format!("ways that work: {reached:?}");
    say.judge("1", !reached.is_empty(), &text);
    let v6 = Door::lent(own, Ipv6Addr::LOCALHOST.into());
    try_door(say, ["5", "5"], "A on ::1", folder, pair, v6);
    Ok(())
}

/// Questions 3, 4, 6 and 7.
fn judge_places(
    say: &mut Verdicts,
    folder: &Path,
    own: &Container,
    lan: Option<Ipv4Addr>,
    share: Option<&str>,
    control: &Tried,
) -> Result<(), String> {
    let inside = try_places(folder, Some(own), lan, "contained", share)?;
    let result = |name: &str| inside.found[name].as_str();
    let text = format!("in an AppContainer, and capabilities: {}", result("token"));
    say.judge("3", result("token") == "ok 1 0", &text);
    for name in [
        "outside",
        "loopback",
        "loopback6",
        "lan",
        "udp",
        "udp_lan",
        "ping",
        "ping_lan",
    ] {
        say.closed("3", name, &inside, control);
    }
    say.closed("4", "dns", &inside, control);
    for name in [
        "dns_new",
        "dnsapi_new",
        "far_tcp",
        "far_ping",
        "far_share",
        "far_webdav",
    ] {
        say.say("record", "INFO", &format!("{name}: {}", result(name)));
    }
    let text = format!("a connection of its own: {}", result("pair"));
    say.judge("6", result("pair") == "ok", &text);
    for name in ["webdav", "share", "share_lan"] {
        say.closed("7", name, &inside, control);
    }
    let text = format!(
        "a socket that a process outside made, connected inside: {}, arrived {}",
        result("socket"),
        inside.places.came("socket")
    );
    say.say("design", "INFO", &text);
    Ok(())
}

/// Question 9.
fn try_library(say: &mut Verdicts, folder: &Path, own: &Container) -> Result<(), String> {
    let marks = ["library=library|".to_string()];
    let path = folder.join("library.dll");
    for (who, container) in [("without AppContainer", None), ("inside", Some(own))] {
        let plain = probe(folder, container, &marks, None, None)?;
        let loaded = probe(folder, container, &marks, None, Some(&path))?;
        let (plain, loaded) = (&plain["library"], &loaded["library"]);
        say.judge(
            "9",
            plain == "absent" && loaded == "ok loaded",
            &format!("library, {who}: {plain} if not loaded, {loaded} if loaded"),
        );
    }
    Ok(())
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.first().map(String::as_str) {
        Some("probe") => return inside(&arguments[1..]),
        Some("listen") => return listen(),
        Some("run" | "rehearse") => {}
        _ => {
            eprintln!("usage: trial.exe run [share]");
            std::process::exit(2);
        }
    }
    let rehearsal = arguments[0] == "rehearse";
    let share = arguments.get(1).map(String::as_str);
    let mut say = Verdicts::default();
    if let Err(e) = outside(&mut say, rehearsal, share) {
        say.say("trial", "FAIL", &e);
    }
    println!("failed: {:?}", say.failed);
    std::process::exit(i32::from(!say.failed.is_empty()));
}

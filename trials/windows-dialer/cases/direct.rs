//! Calls the functions that no program of the other cases uses. Each line
//! that this prints is "ok" or "FAIL", and a name.

use std::ffi::{c_char, c_void};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::windows::io::FromRawSocket;
use std::ptr::{null, null_mut};

#[repr(C)]
struct Found {
    flags: i32,
    family: i32,
    socktype: i32,
    protocol: i32,
    len: usize,
    name: *const c_void,
    address: *const u8,
}

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn GetAddrInfoExW(
        host: *const u16,
        service: *const u16,
        space: u32,
        provider: *const c_void,
        hints: *const c_void,
        found: *mut *const Found,
        timeout: *const c_void,
        overlapped: *mut c_void,
        done: *const c_void,
        cancel: *mut c_void,
    ) -> i32;
    fn GetAddrInfoExOverlappedResult(overlapped: *mut c_void) -> i32;
    fn WSAConnect(
        socket: usize,
        address: *const u8,
        len: i32,
        a: *const c_void,
        b: *const c_void,
        c: *const c_void,
        d: *const c_void,
    ) -> i32;
    fn WSASocketW(a: i32, b: i32, c: i32, d: *const c_void, e: u32, f: u32) -> usize;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateEventW(a: *const c_void, manual: i32, set: i32, name: *const u16) -> *mut c_void;
    fn CreateProcessA(
        image: *const c_char,
        command: *mut u8,
        a: *const c_void,
        b: *const c_void,
        inherit: i32,
        flags: u32,
        environment: *const c_void,
        folder: *const c_char,
        startup: *const c_void,
        made: *mut [usize; 3],
    ) -> i32;
    fn GetExitCodeProcess(process: usize, code: *mut u32) -> i32;
    fn WaitForSingleObject(handle: usize, milliseconds: u32) -> u32;
}

fn check(name: &str, good: bool) {
    println!("{} direct {name}", if good { "ok" } else { "FAIL" });
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// Greets a server that speaks first, at an address that a lookup gave.
unsafe fn reaches(found: *const Found) -> bool {
    if found.is_null() {
        return false;
    }
    // SAFETY: what Windows gave, and a new socket.
    unsafe {
        let socket = WSASocketW(2, 1, 6, null(), 0, 1);
        let found = &*found;
        if WSAConnect(
            socket,
            found.address,
            found.len as i32,
            null(),
            null(),
            null(),
            null(),
        ) != 0
        {
            return false;
        }
        let mut stream = TcpStream::from_raw_socket(socket as _);
        let _ = stream.write_all(b"hi\r\n");
        let mut all = String::new();
        stream.read_to_string(&mut all).is_ok() && all == "220 ready\r\n250 hi\r\n"
    }
}

fn main() {
    let mut own = std::env::current_exe().expect("own path").into_os_string();
    if std::env::args().len() > 1 {
        let reached = TcpStream::connect(("api.trial.test", 80)).is_ok();
        std::process::exit(if reached { 7 } else { 8 });
    }
    // So that Winsock is started.
    drop(std::net::UdpSocket::bind("0.0.0.0:0"));
    let (name, service) = (wide("mail.trial.test"), wide("25"));
    let mut found = null();
    // SAFETY: strings that end in a zero, and variables that outlive the calls.
    unsafe {
        let mut look = |overlapped: *mut c_void| {
            GetAddrInfoExW(
                name.as_ptr(),
                service.as_ptr(),
                0,
                null(),
                null(),
                &mut found,
                null(),
                overlapped,
                null(),
                null_mut(),
            )
        };
        let result = look(null_mut());
        check(
            "GetAddrInfoExW and WSAConnect",
            result == 0 && reaches(found),
        );

        let event = CreateEventW(null(), 1, 0, null());
        let mut overlapped = [0_usize, 0, 0, event as usize];
        let mut found = null();
        let mut result = GetAddrInfoExW(
            name.as_ptr(),
            service.as_ptr(),
            0,
            null(),
            null(),
            &mut found,
            null(),
            overlapped.as_mut_ptr().cast(),
            null(),
            null_mut(),
        );
        if result == 997 {
            WaitForSingleObject(event as usize, 5000);
            result = GetAddrInfoExOverlappedResult(overlapped.as_mut_ptr().cast());
        }
        check("GetAddrInfoExW, later", result == 0 && reaches(found));

        own.push(" child\0");
        let mut command = format!("\"{}", own.to_string_lossy()).replacen(" child", "\" child", 1);
        let startup = [104_usize, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut made = [0; 3];
        let mut code = 0;
        let started = CreateProcessA(
            null(),
            command.as_mut_ptr(),
            null(),
            null(),
            0,
            0,
            null(),
            null(),
            startup.as_ptr().cast(),
            &mut made,
        );
        WaitForSingleObject(made[0], 10000);
        GetExitCodeProcess(made[0], &mut code);
        check("CreateProcessA", started != 0 && code == 7);
    }
}

//! Starts a program with the library loaded into it.
//!
//!   launch.exe <library.dll> <program> [arguments…]
//!
//! It loads the library itself and then starts the program as anyone would.
//! The library does the rest, in the way that mcp-writ is to do it.

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::process::{Command, Stdio};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryW(path: *const u16) -> *mut c_void;
}

fn main() {
    let mut arguments = std::env::args_os().skip(1);
    let library = arguments.next().expect("library");
    let program = arguments.next().expect("program");
    let path: Vec<u16> = library.encode_wide().chain([0]).collect();
    // SAFETY: a string that ends in a zero.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let loaded = unsafe { LoadLibraryW(path.as_ptr()) };
    assert!(!loaded.is_null(), "{}", std::io::Error::last_os_error());
    let mut child = Command::new(program)
        .args(arguments)
        // Node.js cannot write to what Wine makes of a pipe of Linux.
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the program");
    let mut errors = child.stderr.take().expect("its errors");
    std::thread::spawn(move || std::io::copy(&mut errors, &mut std::io::stderr()));
    let mut out = child.stdout.take().expect("its output");
    std::io::copy(&mut out, &mut std::io::stdout()).expect("pass it on");
    let status = child.wait().expect("wait for the program");
    std::process::exit(status.code().unwrap_or(1));
}

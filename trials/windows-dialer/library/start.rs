//! Loads this library into the programs that a program starts.

use super::hook::Replacement;
use super::wide;
use std::ffi::c_void;
use std::ptr::null_mut;
use std::sync::OnceLock;

type Handle = *mut c_void;

const CREATE_SUSPENDED: u32 = 4;
const MEM_COMMIT_AND_RESERVE: u32 = 0x3000;
const PAGE_READWRITE: u32 = 4;

#[repr(C)]
struct Started {
    process: Handle,
    thread: Handle,
    process_id: u32,
    thread_id: u32,
}

// As `CreateProcessW`, and as `CreateProcessA` with texts of bytes. What they
// point to is left to Windows.
macro_rules! create {
    ($( $name:ident ( $($token:ident)? ) )*) => {
        $( fn $name(
            $($token: Handle,)?
            image: *const c_void,
            command: *mut c_void,
            process: *const c_void,
            thread: *const c_void,
            inherit: i32,
            flags: u32,
            environment: *const c_void,
            folder: *const c_void,
            startup: *const c_void,
            started: *mut Started,
        ) -> i32; )*
    };
}

#[link(name = "kernel32")]
unsafe extern "system" {
    create! { CreateProcessW() CreateProcessA() }
    fn GetLastError() -> u32;
    fn GetModuleFileNameW(module: Handle, name: *mut u16, size: u32) -> u32;
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
    fn IsWow64Process(process: Handle, is: *mut i32) -> i32;
    fn QueueUserAPC(function: *mut c_void, thread: Handle, data: usize) -> u32;
    fn ResumeThread(thread: Handle) -> u32;
    fn SetLastError(error: u32);
    fn VirtualAllocEx(
        process: Handle,
        address: *mut c_void,
        size: usize,
        kind: u32,
        protect: u32,
    ) -> *mut c_void;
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
    create! { CreateProcessAsUserW(token) }
}

/// The path of this library, for the next process.
static PATH: OnceLock<Vec<u16>> = OnceLock::new();

pub fn set_own(own: Handle) {
    let mut path = vec![0_u16; 32_768];
    // SAFETY: the buffer has the size that is given.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let len = unsafe { GetModuleFileNameW(own, path.as_mut_ptr(), 32_768) } as usize;
    path.truncate(len);
    path.push(0);
    if len > 0 {
        let _ = PATH.set(path);
    }
}

/// Has the first thread of a new process, which does not run yet, load the
/// library before anything else. If that cannot be, the program runs without.
///
/// # Safety
/// The handles have to be those of such a process.
unsafe fn load(started: &Started) -> Option<()> {
    let path = PATH.get()?;
    let size = size_of_val(&**path);
    // SAFETY: writes `path` to memory made for it. kernel32 is at the same
    // address in all processes.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        // A program of 32 bits cannot load it.
        let mut other = 0;
        if IsWow64Process(started.process, &mut other) == 0 || other != 0 {
            return None;
        }
        let place = VirtualAllocEx(
            started.process,
            null_mut(),
            size,
            MEM_COMMIT_AND_RESERVE,
            PAGE_READWRITE,
        );
        if place.is_null()
            || WriteProcessMemory(
                started.process,
                place,
                path.as_ptr().cast(),
                size,
                null_mut(),
            ) == 0
        {
            return None;
        }
        let kernel32 = GetModuleHandleW(wide("kernel32.dll").as_ptr());
        let function = GetProcAddress(kernel32, c"LoadLibraryW".as_ptr().cast());
        (!function.is_null() && QueueUserAPC(function, started.thread, place as usize) != 0)
            .then_some(())
    }
}

/// # Safety
/// `create` has to start a process with the flags that it gets, and fill what
/// `started` points to.
unsafe fn start(flags: u32, started: *mut Started, create: impl FnOnce(u32) -> i32) -> i32 {
    let result = create(flags | CREATE_SUSPENDED);
    if result == 0 || started.is_null() {
        return result;
    }
    // SAFETY: what the caller promises.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let error = GetLastError();
        let started = &*started;
        load(started);
        if flags & CREATE_SUSPENDED == 0 {
            ResumeThread(started.thread);
        }
        SetLastError(error);
    }
    result
}

macro_rules! replacement {
    ($( $new:ident $name:ident ( $($token:ident)? ) )*) => {
        $(
            /// # Safety
            /// As for the function whose place it takes.
            unsafe extern "system" fn $new(
                $($token: Handle,)?
                image: *const c_void,
                command: *mut c_void,
                process: *const c_void,
                thread: *const c_void,
                inherit: i32,
                flags: u32,
                environment: *const c_void,
                folder: *const c_void,
                startup: *const c_void,
                started: *mut Started,
            ) -> i32 {
                // SAFETY: what the caller promises that function.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                unsafe {
                    start(flags, started, |flags| {
                        $name(
                            $($token,)?
                            image, command, process, thread, inherit, flags, environment,
                            folder, startup, started,
                        )
                    })
                }
            }
        )*
    };
}

replacement! {
    new_create_process_w CreateProcessW()
    new_create_process_a CreateProcessA()
    new_create_process_as_user_w CreateProcessAsUserW(token)
}

pub fn functions() -> [Replacement; 7] {
    let wide = new_create_process_w as *const c_void;
    let bytes = new_create_process_a as *const c_void;
    let as_user = new_create_process_as_user_w as *const c_void;
    // A program may have any of them from either.
    [
        ("kernel32.dll", c"CreateProcessW", wide),
        ("kernel32.dll", c"CreateProcessA", bytes),
        ("kernel32.dll", c"CreateProcessAsUserW", as_user),
        ("kernelbase.dll", c"CreateProcessW", wide),
        ("kernelbase.dll", c"CreateProcessA", bytes),
        ("kernelbase.dll", c"CreateProcessAsUserW", as_user),
        ("advapi32.dll", c"CreateProcessAsUserW", as_user),
    ]
}

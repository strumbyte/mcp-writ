//! Loaded into a process by `main.rs`. It leaves a mark there, which the
//! program finds only if this ran before its `main`.

use std::ffi::c_void;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetEnvironmentVariableW(name: *const u16, value: *const u16) -> i32;
}

#[unsafe(no_mangle)]
extern "system" fn DllMain(_module: *mut c_void, reason: u32, _: *mut c_void) -> i32 {
    if reason == 1 {
        let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
        // SAFETY: both are strings that end in a zero.
        unsafe {
            SetEnvironmentVariableW(wide("TRIAL_LIBRARY").as_ptr(), wide("loaded").as_ptr());
        }
    }
    1
}

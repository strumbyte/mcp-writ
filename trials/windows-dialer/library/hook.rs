//! Puts functions of this library in the place of others, in the tables that
//! programs call through. No code is rewritten.
//!
//! - What is loaded already has the address in its import table.
//! - What comes later, and who asks `GetProcAddress`, takes it from the export
//!   table of the DLL that has the function.

use std::ffi::{CStr, c_void};
use std::ptr::null_mut;

/// A DLL, the name of a function in it, and what takes its place.
pub type Replacement = (&'static str, &'static CStr, *const c_void);

const PAGE_READWRITE: u32 = 4;
const PAGE_EXECUTE_READ: u32 = 0x20;
const MEM_COMMIT_AND_RESERVE: u32 = 0x3000;
const EXPORTS: usize = 0;
const IMPORTS: usize = 1;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn GetModuleHandleW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    fn K32EnumProcessModules(
        process: *mut c_void,
        modules: *mut *mut c_void,
        size: u32,
        needed: *mut u32,
    ) -> i32;
    fn VirtualAlloc(address: *const c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
    fn VirtualProtect(address: *const c_void, size: usize, protect: u32, old: *mut u32) -> i32;
}

/// A DLL or program in memory, as its headers describe it.
#[derive(Clone, Copy)]
struct Image(*const u8);

impl Image {
    /// # Safety
    /// `at` has to be inside of the image.
    unsafe fn read<T: Copy>(self, at: usize) -> T {
        // SAFETY: what the caller promises.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { self.0.add(at).cast::<T>().read_unaligned() }
    }

    /// Where a directory is, and how long.
    ///
    /// # Safety
    /// This has to be a module that stays loaded, as all of the following.
    unsafe fn directory(self, number: usize) -> Option<(usize, usize)> {
        // SAFETY: the headers are as Windows loaded them.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            if self.read::<u16>(0) != 0x5a4d {
                return None;
            }
            let header = self.read::<u32>(0x3c) as usize;
            // The signature, and the kind of the header that follows: 64 bits.
            if self.read::<u32>(header) != 0x4550 || self.read::<u16>(header + 24) != 0x20b {
                return None;
            }
            let count = self.read::<u32>(header + 24 + 108) as usize;
            let entry = header + 24 + 112 + number * 8;
            let (at, len) = (self.read::<u32>(entry), self.read::<u32>(entry + 4));
            (number < count && at != 0).then_some((at as usize, len as usize))
        }
    }

    /// Replaces addresses in the import tables.
    unsafe fn change_imports(self, changes: &[(usize, usize)]) {
        // SAFETY: as above. The tables end in a zero.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let Some((mut at, _)) = self.directory(IMPORTS) else {
                return;
            };
            loop {
                let (name, table) = (self.read::<u32>(at + 12), self.read::<u32>(at + 16));
                if name == 0 || table == 0 {
                    return;
                }
                for entry in (table as usize..).step_by(8) {
                    let address = self.read::<usize>(entry);
                    if address == 0 {
                        break;
                    }
                    if let Some((_, new)) = changes.iter().find(|(old, _)| *old == address) {
                        write(self.0.add(entry).cast(), *new);
                    }
                }
                at += 20;
            }
        }
    }

    /// Replaces an address in the export table, which holds distances of 32
    /// bits from the start of the image.
    unsafe fn change_export(self, old: usize, new: usize) {
        // SAFETY: as above.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let Some((at, _)) = self.directory(EXPORTS) else {
                return;
            };
            let (Ok(old), Ok(new)) = (
                u32::try_from(old.wrapping_sub(self.0 as usize)),
                u32::try_from(new.wrapping_sub(self.0 as usize)),
            ) else {
                return;
            };
            let count = self.read::<u32>(at + 20) as usize;
            let table = self.read::<u32>(at + 28) as usize;
            for entry in (table..).step_by(4).take(count) {
                if self.read::<u32>(entry) == old {
                    write(self.0.add(entry).cast(), new);
                }
            }
        }
    }
}

/// Writes to a table that is read-only.
///
/// # Safety
/// `place` has to be inside of a loaded module.
unsafe fn write<T>(place: *const T, value: T) {
    let mut before = 0;
    // SAFETY: what the caller promises. Nothing else runs yet.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        if VirtualProtect(place.cast(), size_of::<T>(), PAGE_READWRITE, &mut before) != 0 {
            place.cast_mut().write(value);
            VirtualProtect(place.cast(), size_of::<T>(), before, &mut before);
        }
    }
}

/// Jumps to `targets` from a place that the export table of `image` can name:
/// behind it, and not farther than 32 bits tell.
fn jumps(image: Image, targets: &[*const c_void]) -> Option<Vec<usize>> {
    #[cfg(target_arch = "x86_64")]
    const JUMP: [u8; 8] = [0xff, 0x25, 2, 0, 0, 0, 0xcc, 0xcc]; // jmp [rip + 2]
    #[cfg(target_arch = "aarch64")]
    const JUMP: [u8; 8] = [0x50, 0, 0, 0x58, 0, 2, 0x1f, 0xd6]; // ldr x16, +8; br x16
    const STEP: usize = 0x10_0000;
    let size = targets.len() * 16;
    let first = (image.0 as usize).next_multiple_of(STEP);
    // SAFETY: asks for new memory, and writes to it alone.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let page = (1..4000)
            .map(|step| {
                let place = (first + step * STEP) as *const c_void;
                VirtualAlloc(place, size, MEM_COMMIT_AND_RESERVE, PAGE_READWRITE).cast::<u8>()
            })
            .find(|page| !page.is_null())?;
        let mut places = Vec::new();
        for (number, target) in targets.iter().enumerate() {
            let place = page.add(number * 16);
            place.cast::<[u8; 8]>().write(JUMP);
            place.add(8).cast::<usize>().write(*target as usize);
            places.push(place as usize);
        }
        let mut before = 0;
        (VirtualProtect(page.cast(), size, PAGE_EXECUTE_READ, &mut before) != 0).then_some(places)
    }
}

fn modules() -> Vec<*mut c_void> {
    let mut modules = vec![null_mut(); 1024];
    let mut needed = 0;
    // SAFETY: the buffer has the size that is given.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let result = unsafe {
        K32EnumProcessModules(
            GetCurrentProcess(),
            modules.as_mut_ptr(),
            size_of_val(&*modules) as u32,
            &mut needed,
        )
    };
    modules.truncate(if result == 0 { 0 } else { needed as usize / 8 });
    modules
}

fn module(name: &str) -> *mut c_void {
    // SAFETY: a string that ends in a zero.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { GetModuleHandleW(super::wide(name).as_ptr()) }
}

/// Has everything but this library, `own`, call what `replacements` name.
/// Called once for each DLL, while nothing else runs.
pub fn replace(own: *mut c_void, replacements: &[Replacement]) {
    let mut changes = Vec::new();
    let mut dlls: Vec<&str> = replacements.iter().map(|(dll, ..)| *dll).collect();
    dlls.dedup();
    for dll in dlls {
        let image = module(dll);
        if image.is_null() {
            continue;
        }
        // SAFETY: a module that Windows keeps, and names that end in a zero.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let (old, new): (Vec<usize>, Vec<*const c_void>) = replacements
            .iter()
            .filter(|(of, ..)| *of == dll)
            .map(|(_, name, new)| {
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                let old = unsafe { GetProcAddress(image, name.as_ptr().cast()) };
                (old as usize, *new)
            })
            .filter(|(old, _)| *old != 0)
            .unzip();
        if let Some(jumps) = jumps(Image(image.cast()), &new) {
            for (old, jump) in old.iter().zip(jumps) {
                // SAFETY: as above.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                unsafe { Image(image.cast()).change_export(*old, jump) };
            }
        }
        changes.extend(old.into_iter().zip(new.into_iter().map(|new| new as usize)));
    }
    // kernel32 reaches the same functions of kernelbase, and is what this
    // library calls: it would come back here.
    let kernel32 = module("kernel32.dll");
    for module in modules() {
        if module != own && module != kernel32 {
            // SAFETY: a module of this process, where nothing else runs yet.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { Image(module.cast()).change_imports(&changes) };
        }
    }
}

//! Extra evidence for the gap between review and launch. An inode or
//! file ID alone is only unique while the review handle remains open.
use std::fs::File;
use std::io;
use std::time::UNIX_EPOCH;

use sha2::{Digest, Sha256};

pub(super) fn read(file: &File) -> io::Result<[u8; 32]> {
    let mut h = Sha256::new();
    #[cfg(target_os = "linux")]
    let has_generation = add_export_handle(file, &mut h);
    #[cfg(target_os = "macos")]
    let has_generation = {
        use std::os::macos::fs::MetadataExt;
        let generation = file.metadata()?.st_gen();
        h.update(generation.to_le_bytes());
        generation != 0
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let has_generation = false;

    // A filesystem's birth time distinguishes lifetimes without changing
    // when an approved directory gains children. Never use mtime or ctime.
    // Some filesystems expose an export handle but no birth time.
    match file.metadata()?.created() {
        Ok(created) => {
            let elapsed = created.duration_since(UNIX_EPOCH);
            h.update([u8::from(elapsed.is_err())]);
            h.update(
                elapsed
                    .unwrap_or_else(|e| e.duration())
                    .as_nanos()
                    .to_le_bytes(),
            );
        }
        Err(_) if has_generation => {}
        Err(e) => return Err(e),
    }
    Ok(h.finalize().into())
}

#[cfg(target_os = "linux")]
fn add_export_handle(file: &File, h: &mut Sha256) -> bool {
    use std::os::fd::AsRawFd;

    // Linux export handles can carry an inode generation even when two
    // objects have the same inode and a coarse birth timestamp.
    #[repr(C)]
    struct Handle {
        header: libc::file_handle,
        bytes: [u8; libc::MAX_HANDLE_SZ as usize],
    }
    let mut handle = Handle {
        header: libc::file_handle {
            handle_bytes: libc::MAX_HANDLE_SZ as u32,
            handle_type: 0,
            f_handle: [],
        },
        bytes: [0; libc::MAX_HANDLE_SZ as usize],
    };
    let mut mount = 0;
    // SAFETY: AT_EMPTY_PATH queries the pinned descriptor. The C header
    // is followed by handle_bytes writable bytes in the same allocation.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let rc = unsafe {
        libc::name_to_handle_at(
            file.as_raw_fd(),
            c"".as_ptr(),
            std::ptr::addr_of_mut!(handle).cast(),
            &mut mount,
            libc::AT_EMPTY_PATH,
        )
    };
    let len = handle.header.handle_bytes as usize;
    if rc != 0 || len == 0 || len > handle.bytes.len() {
        return false;
    }
    h.update(handle.header.handle_type.to_le_bytes());
    h.update(handle.header.handle_bytes.to_le_bytes());
    h.update(&handle.bytes[..len]);
    true
}

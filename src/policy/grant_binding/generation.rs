//! Extra evidence for the gap between review and launch. An inode or
//! file ID alone is only unique while the review handle remains open.
use std::fs::File;
use std::io;
use std::time::UNIX_EPOCH;

use sha2::{Digest, Sha256};

pub(super) fn read(file: &File) -> io::Result<[u8; 32]> {
    let mut h = Sha256::new();
    #[cfg(target_os = "linux")]
    let mut has_generation = add_export_handle(file, &mut h);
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
        Err(e) => {
            #[cfg(target_os = "linux")]
            {
                has_generation = has_generation || add_proc_root_unique_mount(file, &mut h);
            }
            if !has_generation {
                return Err(e);
            }
        }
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

/// `STATX_INO` and `STATX_MNT_ID_UNIQUE` from
/// `include/uapi/linux/stat.h`. `libc` 0.2.189 does not expose them for
/// every supported Linux C library.
#[cfg(target_os = "linux")]
const STATX_INO: libc::c_uint = 0x0000_0100;
#[cfg(target_os = "linux")]
const STATX_MNT_ID_UNIQUE: libc::c_uint = 0x0000_4000;
/// `PROCFS_ROOT_INO` from `include/uapi/linux/fs.h`: the procfs root
/// inode number is part of the kernel's userspace ABI.
#[cfg(target_os = "linux")]
const PROCFS_ROOT_INO: u64 = 1;

#[cfg(target_os = "linux")]
#[repr(C)]
struct LinuxStatxTimestamp {
    tv_sec: i64,
    tv_nsec: u32,
    reserved: i32,
}

/// The Linux `struct statx` UAPI. `libc` exposes it only for some C
/// libraries, while the direct syscall ABI is fixed across the Linux
/// targets this crate builds. Every `u64` member sits on a naturally
/// 8-aligned offset even where the C ABI aligns `u64` to 4 (32-bit
/// x86/ARM), so the layout coincides across targets; `align(8)` pins
/// the struct's own alignment to the kernel's, and the compile-time
/// assertions below fail the build on any target where that reasoning
/// ever stops holding.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
#[repr(C, align(8))]
struct LinuxStatx {
    stx_mask: u32,
    stx_blksize: u32,
    stx_attributes: u64,
    stx_nlink: u32,
    stx_uid: u32,
    stx_gid: u32,
    stx_mode: u16,
    spare0: [u16; 1],
    stx_ino: u64,
    stx_size: u64,
    stx_blocks: u64,
    stx_attributes_mask: u64,
    stx_atime: LinuxStatxTimestamp,
    stx_btime: LinuxStatxTimestamp,
    stx_ctime: LinuxStatxTimestamp,
    stx_mtime: LinuxStatxTimestamp,
    stx_rdev_major: u32,
    stx_rdev_minor: u32,
    stx_dev_major: u32,
    stx_dev_minor: u32,
    stx_mnt_id: u64,
    stx_dio_mem_align: u32,
    stx_dio_offset_align: u32,
    stx_subvol: u64,
    stx_atomic_write_unit_min: u32,
    stx_atomic_write_unit_max: u32,
    stx_atomic_write_segments_max: u32,
    stx_dio_read_offset_align: u32,
    stx_atomic_write_unit_max_opt: u32,
    spare2: [u32; 1],
    spare3: [u64; 8],
}

#[cfg(target_os = "linux")]
const _: () = assert!(
    std::mem::size_of::<LinuxStatx>() == 0x100,
    "Linux statx UAPI layout size mismatch"
);
#[cfg(target_os = "linux")]
const _: () = assert!(
    std::mem::offset_of!(LinuxStatx, stx_mnt_id) == 0x90,
    "Linux statx unique mount ID offset mismatch"
);

/// Add mount-lifetime evidence for a procfs root. The root inode cannot be
/// replaced within one procfs mount. A unique mount ID is not reused while
/// the system is running, and the boot ID keeps the evidence distinct when
/// the next boot necessarily creates a fresh procfs. Other procfs entries
/// are dynamic and do not get this fallback.
#[cfg(target_os = "linux")]
fn add_proc_root_unique_mount(file: &File, h: &mut Sha256) -> bool {
    let Some(mount) = proc_root_unique_mount_id(file) else {
        return false;
    };
    let Some(boot_id) = proc_boot_id(file, mount) else {
        return false;
    };
    h.update(b"mcp-writ/procfs-root-mount-boot/v1");
    h.update(mount.to_le_bytes());
    h.update((boot_id.len() as u64).to_le_bytes());
    h.update(boot_id);
    true
}

#[cfg(target_os = "linux")]
fn proc_root_unique_mount_id(file: &File) -> Option<u64> {
    if !is_procfs(file) {
        return None;
    }
    let mask = STATX_INO | STATX_MNT_ID_UNIQUE;
    let stx = statx(file, mask)?;
    if stx.stx_mask & mask != mask || stx.stx_ino != PROCFS_ROOT_INO {
        return None;
    }
    Some(stx.stx_mnt_id)
}

/// Read the boot ID below the pinned procfs root itself. A procfs object
/// cannot survive a reboot, so the boot-lifetime unique mount ID alone
/// would not distinguish the fresh root created by the next boot.
///
/// The read is boot evidence only while the object lives in the pinned
/// root's own mount. A path walk can cross a mount below the root — a
/// UUID-shaped file bind-mounted over `boot_id` — and every such object
/// carries a different unique mount ID, so the bytes must be rejected
/// unless the statx mount identity matches `expected_mount` exactly.
#[cfg(target_os = "linux")]
fn proc_boot_id(file: &File, expected_mount: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    const BOOT_ID_MAX: usize = 128;
    const UUID_LEN: usize = 36;
    const UUID_DASHES: [usize; 4] = [8, 13, 18, 23];

    // SAFETY: the procfs root fd stays alive for the call, the path is a
    // static NUL-terminated string, and openat does not consume the dirfd.
    // O_NONBLOCK keeps a hostile object behind the path — a FIFO
    // bind-mounted over boot_id — from blocking the probe inside openat
    // before the mount-identity check can reject it; the flag is a no-op
    // for the genuine regular file.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let raw = unsafe {
        libc::openat(
            file.as_raw_fd(),
            c"sys/kernel/random/boot_id".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
    };
    if raw < 0 {
        return None;
    }
    // SAFETY: `raw` is the freshly returned descriptor and ownership is
    // transferred into OwnedFd exactly once.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let boot_file = std::fs::File::from(fd);
    let stx = statx(&boot_file, STATX_MNT_ID_UNIQUE)?;
    if stx.stx_mask & STATX_MNT_ID_UNIQUE != STATX_MNT_ID_UNIQUE || stx.stx_mnt_id != expected_mount
    {
        return None;
    }
    let mut boot_id = Vec::new();
    boot_file
        .take((BOOT_ID_MAX + 1) as u64)
        .read_to_end(&mut boot_id)
        .ok()?;
    if boot_id.len() > BOOT_ID_MAX {
        return None;
    }
    // The kernel emits one UUID line. Accepting exactly that shape avoids
    // treating arbitrary readable state beneath procfs as boot evidence.
    let text = std::str::from_utf8(&boot_id).ok()?;
    let uuid = text.strip_suffix('\n')?;
    if uuid.len() != UUID_LEN {
        return None;
    }
    let valid = uuid.bytes().enumerate().all(|(index, byte)| {
        if UUID_DASHES.contains(&index) {
            byte == b'-'
        } else {
            byte.is_ascii_hexdigit()
        }
    });
    valid.then_some(boot_id)
}

#[cfg(target_os = "linux")]
fn statx(file: &File, mask: libc::c_uint) -> Option<LinuxStatx> {
    use std::os::fd::AsRawFd;

    // SAFETY: LinuxStatx is a C integer aggregate for which the all-zero
    // bit pattern is valid.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let mut stx = unsafe { std::mem::zeroed::<LinuxStatx>() };
    // SAFETY: `file` outlives the call, the empty C string is statically
    // valid, and `stx` is a writable buffer with the fixed UAPI layout
    // asserted above. AT_EMPTY_PATH queries the pinned descriptor itself.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let rc = unsafe {
        libc::syscall(
            libc::SYS_statx,
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            mask,
            std::ptr::addr_of_mut!(stx),
        )
    };
    (rc == 0).then_some(stx)
}

#[cfg(target_os = "linux")]
fn is_procfs(file: &File) -> bool {
    use std::os::fd::AsRawFd;

    // SAFETY: libc::statfs is a C integer aggregate for which the
    // all-zero bit pattern is valid.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let mut st = unsafe { std::mem::zeroed::<libc::statfs>() };
    // SAFETY: the fd borrow is alive for the call and `st` is a valid,
    // sized output buffer; fstatfs only writes through that pointer.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::fstatfs(file.as_raw_fd(), &mut st) } != 0 {
        return false;
    }
    let fs_type: libc::c_long = st.f_type as _;
    fs_type == libc::PROC_SUPER_MAGIC as libc::c_long
}

//! Access an object's own permissions already give to every AppContainer.
//!
//! Grants only add access. A denied place that is open to "all application
//! packages" stays open whatever the policy says.

use std::os::windows::fs::OpenOptionsExt;

use super::acl::*;
use super::tree::file_stored_access_mask;
use super::*;

const READ_CONTROL: u32 = 0x0002_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
/// Read, write and append data; for a folder list, add a file and add a
/// folder.
const DATA: u32 = 0x1 | 0x2 | 0x4;
/// The first of them.
const READ: u32 = 0x1;
/// Run a file, or pass through a folder.
const EXECUTE: u32 = 0x20;
/// Delete what is in a folder.
const DELETE_CHILD: u32 = 0x40;
/// Change the permissions or the owner, and so gain the rest.
const CONTROL: u32 = 0x4_0000 | 0x8_0000;

/// `S-1-15-2-1`, all application packages, or `S-1-15-2-2`, which also
/// reaches packages that opted out of the first.
fn packages(last: u32) -> Vec<u32> {
    let mut sid = vec![1, 2, 0, 0, 0, 0, 0, 15];
    sid.extend(2u32.to_le_bytes());
    sid.extend(last.to_le_bytes());
    sid.as_chunks::<4>()
        .0
        .iter()
        .map(|b| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
        .collect()
}

/// Whether this user may use the content of `path`. An AppContainer gets
/// nothing its user does not have, so if not, no server can either.
pub(in crate::warden) fn usable_by_user(path: &Path) -> bool {
    let is_dir = std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir());
    let last = if is_dir { DELETE_CHILD } else { EXECUTE };
    let delete = capabilities::DELETE;
    [0x1, 0x2, 0x4, last, delete, 0x4_0000, 0x8_0000]
        .into_iter()
        .any(|right| {
            let opened = std::fs::OpenOptions::new()
                .access_mode(right)
                .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
                .custom_flags(
                    FILE_FLAG_BACKUP_SEMANTICS.0
                        | windows::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT.0,
                )
                .open(path);
            // Any other error says nothing about the permissions.
            !opened.is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
        })
}

/// How the permissions of a path let any AppContainer use its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::warden) enum PackageAccess {
    None,
    /// Read or run it.
    Read,
    /// Change it as well, or its permissions.
    Write,
}

/// What `path` lets every AppContainer do. Entries that take access away are
/// not counted, so the answer may be too careful. For a folder, what files in
/// it inherit counts too.
pub(in crate::warden) fn package_access(path: &Path, lpac: bool) -> std::io::Result<PackageAccess> {
    let file = std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL | capabilities::FILE_READ_ATTRIBUTES)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
        .custom_flags(
            FILE_FLAG_BACKUP_SEMANTICS.0
                | windows::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT.0,
        )
        .open(path)?;
    let is_dir = file.metadata()?.is_dir();
    let stored =
        read_stored_dacl(HANDLE(file.as_raw_handle() as _)).map_err(std::io::Error::other)?;
    if stored.dacl.is_null() {
        return Ok(PackageAccess::Write);
    }
    let mut access = PackageAccess::None;
    let sids = if lpac {
        vec![packages(2)]
    } else {
        vec![packages(1), packages(2)]
    };
    let acl = validate_acl(stored.dacl).map_err(std::io::Error::other)?;
    for index in 0..acl.count() {
        let ace = acl.ace(index).map_err(std::io::Error::other)?;
        if !sids
            .iter()
            .any(|sid| ace_names_sid(ace, PSID(sid.as_ptr() as *mut c_void)))
        {
            continue;
        }
        // SAFETY: ace_names_sid accepted the simple ACCESS_ALLOWED layout.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let (flags, mask) = unsafe {
            let header = ace.as_ptr() as *const ACE_HEADER;
            let allowed = ace.as_ptr() as *const ACCESS_ALLOWED_ACE;
            (
                u32::from((*header).AceFlags),
                std::ptr::addr_of!((*allowed).Mask).read_unaligned(),
            )
        };
        let for_files = flags & OBJECT_INHERIT_ACE.0 != 0;
        if !is_dir && flags & windows::Win32::Security::INHERIT_ONLY_ACE.0 != 0 {
            continue;
        }
        let mut content = DATA | CONTROL | capabilities::DELETE;
        if is_dir {
            content |= DELETE_CHILD;
        }
        if !is_dir || for_files {
            content |= EXECUTE;
        }
        let given = file_stored_access_mask(mask) & content;
        access = access.max(match given & !(READ | EXECUTE) {
            _ if mask & GENERIC_ALL != 0 => PackageAccess::Write,
            0 if given == 0 => PackageAccess::None,
            0 => PackageAccess::Read,
            _ => PackageAccess::Write,
        });
    }
    Ok(access)
}

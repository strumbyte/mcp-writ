//! Access an object's own permissions already give to every AppContainer, or
//! to every one with some capability.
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

/// Entries that allow access, beside the simple one: the type byte of
/// `ACCESS_ALLOWED_CALLBACK_ACE`, which has a condition, and of the forms that
/// do not have the SID right after the mask.
const ALLOWED_ON_CONDITION: u8 = 0x9;
const ALLOWED_COMPOUND: u8 = 0x4;
const ALLOWED_OBJECT: u8 = 0x5;
const ALLOWED_OBJECT_ON_CONDITION: u8 = 0xb;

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

/// The SIDs in the token of a container that permissions on this machine may
/// name. Its own, and those made for grants, are new with each launch.
pub(in crate::warden) struct ContainerSids {
    packages: Vec<Vec<u32>>,
    capabilities: Vec<OwnedSid>,
}

impl ContainerSids {
    pub(in crate::warden) fn new(lpac: bool, capabilities: &[&str]) -> Result<Self, WardenError> {
        let known = |name: &&str| {
            let kind = capabilities::lookup_capability(name).ok_or_else(|| {
                WardenError::sandbox_setup(
                    SandboxStage::Prepare,
                    format!("unknown capability '{name}'"),
                )
            })?;
            OwnedSid::from_well_known(kind)
        };
        Ok(Self {
            packages: if lpac {
                vec![packages(2)]
            } else {
                vec![packages(1), packages(2)]
            },
            capabilities: capabilities.iter().map(known).collect::<Result<_, _>>()?,
        })
    }

    /// Whether the entry may allow one of these SIDs something. A condition
    /// is taken as met, and an entry that has its SID in another place as
    /// naming one of these.
    pub(super) fn may_be_allowed_by(&self, ace: std::ptr::NonNull<c_void>) -> bool {
        // SAFETY: the entry comes from a validated list, so its header is readable.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let (kind, size) = unsafe {
            let header = ace.as_ptr() as *const ACE_HEADER;
            ((*header).AceType, usize::from((*header).AceSize))
        };
        match kind {
            ACCESS_ALLOWED_ACE_TYPE | ALLOWED_ON_CONDITION => {}
            ALLOWED_COMPOUND | ALLOWED_OBJECT | ALLOWED_OBJECT_ON_CONDITION => return true,
            _ => return false,
        }
        let packages = self.packages.iter();
        let packages = packages.map(|sid| PSID(sid.as_ptr() as *mut c_void));
        let mut sids = packages.chain(self.capabilities.iter().map(|sid| sid.as_psid()));
        sids.any(|sid| {
            // SAFETY: both forms have the SID right after the mask, and the size
            // says that one as long as `sid`, which `self` owns, fits there.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                let start = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
                size >= start + GetLengthSid(sid) as usize
                    && EqualSid(PSID(ace.as_ptr().cast::<u8>().add(start).cast()), sid).is_ok()
            }
        })
    }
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

/// How a container may use the content of a path. A set: none of the three
/// includes another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::warden) struct PackageAccess(u8);

impl PackageAccess {
    pub(in crate::warden) const NONE: Self = Self(0);
    pub(in crate::warden) const READ: Self = Self(1);
    /// Run it, or load it as a library.
    pub(in crate::warden) const EXECUTE: Self = Self(2);
    /// Change or delete it.
    pub(in crate::warden) const WRITE: Self = Self(4);
    pub(in crate::warden) const ALL: Self = Self(7);

    pub(in crate::warden) fn and(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub(in crate::warden) fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    pub(in crate::warden) fn overlaps(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }
}

/// What the permissions of `path` let a container with these SIDs do. Entries
/// that take access away are not counted and conditions are taken as met, so
/// the answer may be too careful. For a folder, what files in it inherit
/// counts too.
pub(in crate::warden) fn package_access(
    path: &Path,
    sids: &ContainerSids,
) -> std::io::Result<PackageAccess> {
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
        return Ok(PackageAccess::ALL);
    }
    let mut access = PackageAccess::NONE;
    let acl = validate_acl(stored.dacl).map_err(std::io::Error::other)?;
    for index in 0..acl.count() {
        let ace = acl.ace(index).map_err(std::io::Error::other)?;
        if !sids.may_be_allowed_by(ace) {
            continue;
        }
        // SAFETY: every form that may_be_allowed_by accepts has the mask right after the header.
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
        // Who may change the permissions or the owner can take the rest.
        if mask & GENERIC_ALL != 0 || given & CONTROL != 0 {
            return Ok(PackageAccess::ALL);
        }
        for (right, open) in [
            (READ, PackageAccess::READ),
            (EXECUTE, PackageAccess::EXECUTE),
            (!(READ | EXECUTE), PackageAccess::WRITE),
        ] {
            if given & right != 0 {
                access = access.and(open);
            }
        }
    }
    Ok(access)
}

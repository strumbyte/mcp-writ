//! The file system calls the scan makes. Nothing here follows a link in
//! the last component.

use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::path::Path;

use crate::fspriv::FileIdentity;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Dir,
    /// Everything that is neither a folder nor a link.
    File,
    Link,
}

pub(super) struct Entry {
    pub(super) name: OsString,
    pub(super) kind: Kind,
}

pub(super) struct Object {
    pub(super) identity: FileIdentity,
    pub(super) kind: Kind,
    pub(super) links: u64,
}

/// Why a folder's content stays unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Closed {
    /// Another user's folder this user cannot enter. Neither can the server.
    #[cfg_attr(windows, expect(dead_code))]
    Foreign,
    /// The server could still reach what is inside: by changing the mode of
    /// its own folder, or by opening a name it knows.
    Reachable,
}

pub(super) enum Opened {
    Dir(Listing),
    Closed(Closed),
    /// The folder went away, or something else took its name.
    Gone,
}

pub(super) struct Listing {
    pub(super) identity: FileIdentity,
    file: File,
}

fn absent(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

#[cfg(unix)]
mod imp {
    use super::*;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    fn kind_of(file_type: std::fs::FileType) -> Kind {
        if file_type.is_dir() {
            Kind::Dir
        } else if file_type.is_symlink() {
            Kind::Link
        } else {
            Kind::File
        }
    }

    pub(in super::super) fn object(path: &Path) -> io::Result<Object> {
        let meta = std::fs::symlink_metadata(path)?;
        Ok(Object {
            identity: FileIdentity {
                device: meta.dev(),
                index: meta.ino(),
            },
            kind: kind_of(meta.file_type()),
            links: meta.nlink(),
        })
    }

    fn can_enter(path: &Path) -> io::Result<bool> {
        let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
        let (cwd, flags) = (libc::AT_FDCWD, libc::AT_EACCESS);
        // SAFETY: `path` is a valid NUL-terminated string for the call.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let rc = unsafe { libc::faccessat(cwd, path.as_ptr(), libc::X_OK, flags) };
        if rc == 0 {
            return Ok(true);
        }
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::PermissionDenied {
            Ok(false)
        } else {
            Err(e)
        }
    }

    fn closed(path: &Path) -> io::Result<Opened> {
        if can_enter(path)? {
            return Ok(Opened::Closed(Closed::Reachable));
        }
        // SAFETY: geteuid has no preconditions and never fails.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let user = unsafe { libc::geteuid() };
        let owner = std::fs::symlink_metadata(path)?.uid();
        Ok(Opened::Closed(if owner == user {
            Closed::Reachable
        } else {
            Closed::Foreign
        }))
    }

    pub(in super::super) fn open(path: &Path) -> io::Result<Opened> {
        match crate::fspriv::open_dir_pinned(path) {
            // Readable, but nothing inside can be reached by name.
            Ok(_) if !can_enter(path)? => closed(path),
            Ok((file, identity)) => Ok(Opened::Dir(Listing { identity, file })),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => closed(path),
            Err(e) if absent(&e) || e.raw_os_error() == Some(libc::ELOOP) => Ok(Opened::Gone),
            Err(e) => Err(e),
        }
    }

    impl Listing {
        /// Read the names through the opened folder, not through its path.
        pub(in super::super) fn for_each(
            self,
            _path: &Path,
            mut each: impl FnMut(Entry) -> Result<(), super::super::ScanError>,
        ) -> Result<io::Result<()>, super::super::ScanError> {
            let entries = match cap_std::fs::Dir::from_std_file(self.file).entries() {
                Ok(entries) => entries,
                Err(e) => return Ok(Err(e)),
            };
            for entry in entries {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(e) => return Ok(Err(e)),
                };
                // Some file systems leave the type out of the listing; the
                // library then asks for it.
                let kind = match entry.file_type() {
                    Ok(t) if t.is_dir() => Kind::Dir,
                    Ok(t) if t.is_symlink() => Kind::Link,
                    Ok(_) => Kind::File,
                    Err(e) if absent(&e) => continue,
                    Err(e) => return Ok(Err(e)),
                };
                each(Entry {
                    name: entry.file_name(),
                    kind,
                })?;
            }
            Ok(Ok(()))
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    const REPARSE_POINT: u32 = 0x400;

    fn kind_of(meta: &std::fs::Metadata) -> Kind {
        if meta.file_attributes() & REPARSE_POINT != 0 {
            Kind::Link
        } else if meta.is_dir() {
            Kind::Dir
        } else {
            Kind::File
        }
    }

    pub(in super::super) fn object(path: &Path) -> io::Result<Object> {
        let file = std::fs::OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES.0)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(path)?;
        Ok(Object {
            identity: crate::fspriv::file_identity(&file)?,
            kind: kind_of(&file.metadata()?),
            links: crate::fspriv::link_count(&file)?,
        })
    }

    pub(in super::super) fn open(path: &Path) -> io::Result<Opened> {
        let opened = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(path);
        match opened {
            Ok(file) => {
                if kind_of(&file.metadata()?) != Kind::Dir {
                    return Ok(Opened::Gone);
                }
                let identity = crate::fspriv::file_identity(&file)?;
                Ok(Opened::Dir(Listing { identity, file }))
            }
            // A folder that cannot be listed may still open the files in it:
            // every user holds the right to pass through folders.
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                Ok(Opened::Closed(Closed::Reachable))
            }
            Err(e) if absent(&e) => Ok(Opened::Gone),
            Err(e) => Err(e),
        }
    }

    impl Listing {
        /// Read the names by path, and check afterwards that the path still
        /// named the opened folder.
        pub(in super::super) fn for_each(
            self,
            path: &Path,
            mut each: impl FnMut(Entry) -> Result<(), super::super::ScanError>,
        ) -> Result<io::Result<()>, super::super::ScanError> {
            let entries = match std::fs::read_dir(path) {
                Ok(entries) => entries,
                Err(e) => return Ok(Err(e)),
            };
            for entry in entries {
                let read = entry.and_then(|entry| {
                    let kind = kind_of(&entry.metadata()?);
                    Ok((entry.file_name(), kind))
                });
                match read {
                    Ok((name, kind)) => each(Entry { name, kind })?,
                    Err(e) => return Ok(Err(e)),
                }
            }
            let now = match object(path) {
                Ok(now) => now,
                Err(e) => return Ok(Err(e)),
            };
            drop(self.file);
            if now.identity != self.identity {
                return Ok(Err(io::Error::other(
                    "the folder was replaced while it was read",
                )));
            }
            Ok(Ok(()))
        }
    }
}

pub(super) use imp::{object, open};

pub(super) fn is_absent(e: &io::Error) -> bool {
    absent(e)
}

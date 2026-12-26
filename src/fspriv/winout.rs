//! Windows output publication through a pinned parent-directory handle.
//! The checked directory object, not its path spelling, anchors temporary
//! creation, rename, validation, and cleanup so an ancestor junction swap
//! cannot redirect a report after validation.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Publish through the handle-relative Windows primitive. `write` receives
/// the temporary file and must produce the complete replacement contents
/// before the object is renamed over the destination leaf.
pub(crate) fn write_file_atomic_windows(
    path: &Path,
    write: impl FnOnce(&mut fs::File) -> io::Result<()>,
) -> io::Result<()> {
    write_file_atomic_windows_impl(path, write, || Ok(()), || Ok(()), |_| Ok(()), || Ok(()))
}

/// Test-only barrier after the parent has been validated and pinned but
/// before the temporary object is created. Race-focused tests use it to
/// swap ancestry deterministically rather than depending on scheduler timing.
#[cfg(test)]
pub(crate) fn write_file_atomic_windows_with_probe(
    path: &Path,
    write: impl FnOnce(&mut fs::File) -> io::Result<()>,
    after_parent_open: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    write_file_atomic_windows_impl(
        path,
        write,
        || Ok(()),
        after_parent_open,
        |_| Ok(()),
        || Ok(()),
    )
}

/// Test-only barriers after ancestry validation, before temporary creation,
/// immediately after it, and after the object-bound rename. Race-focused
/// tests use them to inspect the initial object or swap ancestry
/// deterministically rather than depending on scheduler timing.
#[cfg(test)]
pub(crate) fn write_file_atomic_windows_with_probes(
    path: &Path,
    write: impl FnOnce(&mut fs::File) -> io::Result<()>,
    after_validation: impl FnOnce() -> io::Result<()>,
    after_parent_open: impl FnOnce() -> io::Result<()>,
    after_create: impl FnOnce(&fs::File) -> io::Result<()>,
    after_rename: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    write_file_atomic_windows_impl(
        path,
        write,
        after_validation,
        after_parent_open,
        after_create,
        after_rename,
    )
}

fn write_file_atomic_windows_impl(
    path: &Path,
    write: impl FnOnce(&mut fs::File) -> io::Result<()>,
    after_validation: impl FnOnce() -> io::Result<()>,
    after_parent_open: impl FnOnce() -> io::Result<()>,
    after_create: impl FnOnce(&fs::File) -> io::Result<()>,
    after_rename: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let absolute = absolute_output_path(path)?;
    // Decided once, for this output only. An exemption is keyed by the
    // spelling it was registered under, so a relative registration matches
    // the caller's `path` and an absolute one may match only `absolute`.
    let replaceable = super::pinned::replaceable_permitted_for(path)
        || super::pinned::replaceable_permitted_for(&absolute);
    let leaf = output_leaf(&absolute)?;
    let parent = absolute.parent().map(Path::to_path_buf).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("'{}' has no parent directory", path.display()),
        )
    })?;

    // The pathname walk is a pre-check and policy boundary, not the object
    // pin: every existing ancestor must be reparse-free and must withhold
    // replace rights from lower-trust principals before an output is worth
    // publishing there. The operations below nevertheless bind the parent
    // handle so even a successful post-check swap cannot redirect effects.
    if !replaceable {
        super::winsec::require_no_reparse_ancestors(&absolute)?;
        super::pinned::require_parent_write_restricted(&absolute)?;
    }
    after_validation()?;

    let parent_handle = open_output_parent(&parent)?;
    if !super::winsec::opened_at_literal_path(&parent_handle, &parent)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "output parent '{}' resolved outside its literal path",
                parent.display()
            ),
        ));
    }
    if !replaceable {
        validate_pinned_parent(&absolute, &parent, &parent_handle)?;
    }

    after_parent_open()?;

    let tmp_leaf = temporary_leaf(&leaf);
    // Publication supplies the owner+SYSTEM DACL in the creation call
    // itself, so an inherited broad ACE never gets even a transient handle
    // on report bytes. The replaceable-paths opt-out still tries that
    // protection, but may fall back to the historical unadorned creation
    // for a share that rejects supplied security descriptors.
    let creation_security = match super::tempdir::OwnerOnlySecurityDescriptor::new() {
        Ok(security) => Some(security),
        Err(_) if replaceable => None,
        Err(e) => return Err(e),
    };
    let mut output =
        match CreatedOutput::create(&parent_handle, &tmp_leaf, creation_security.as_ref()) {
            Ok(output) => output,
            Err(e)
                if replaceable
                    && creation_security.is_some()
                    && e.kind() != io::ErrorKind::AlreadyExists =>
            {
                CreatedOutput::create(&parent_handle, &tmp_leaf, None)?
            }
            Err(e) => return Err(e),
        };
    let result = (|| -> io::Result<()> {
        after_create(&output.file)?;
        // The creation-time DACL is still tightened here before any report
        // bytes are written: creation supplies the initial boundary, while
        // this handle-based pass proves the filesystem retained it. Under
        // the replaceable-paths opt-out a share that cannot store a DACL
        // runs untightened — the documented downgrade shared with the
        // path-based implementation.
        if let Err(e) = super::tempdir::restrict_handle_owner_only(&output.file)
            && !replaceable
        {
            return Err(e);
        }
        write(&mut output.file)?;
        output.file.sync_data()?;
        // Captured before the rename: the volume-local index number a
        // rename never changes. Some filesystems (the 9p bridges the Unix
        // implementation documents) cannot resolve a renamed object's
        // *name* at all, so the proofs below bind object identity and a
        // fresh leaf-relative open instead of the renamed handle's path.
        let ours = file_index(&output.file).map_err(|e| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "cannot prove the output object identity for '{}': {e}",
                    path.display()
                ),
            )
        })?;
        rename_file_replacing_at(&output.file, &parent_handle, &leaf)?;
        after_rename()?;
        // Object proof first: whatever the leaf now names inside the
        // pinned directory object must *be* the object just written. The
        // fresh open binds the pinned directory itself, so identity
        // equality is the whole proof — a leaf swapped in after the
        // rename, or a rename that missed the pinned parent, surfaces as
        // a mismatch or a failed open without any path re-resolution.
        let proof = open_leaf_at(&parent_handle, &leaf).map_err(|e| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "renamed output '{}' is absent beneath its pinned parent: {e}",
                    path.display()
                ),
            )
        })?;
        let theirs = file_index(&proof).map_err(|e| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "cannot prove the destination leaf identity of '{}': {e}",
                    path.display()
                ),
            )
        })?;
        if theirs != ours {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "renamed output '{}' was swapped at its destination leaf",
                    path.display()
                ),
            ));
        }
        // The literal-path proof remains defense in depth for the operator
        // spelling — run on the fresh handle, which was never the renamed
        // object and whose name resolution therefore works even on
        // filesystems that cannot name a renamed handle.
        if !super::winsec::opened_at_literal_path(&proof, &absolute)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "rename destination '{}' resolved outside its literal path",
                    path.display()
                ),
            ));
        }
        Ok(())
    })();
    if result.is_ok() {
        output.disarm_cleanup();
    }
    result
}

fn absolute_output_path(path: &Path) -> io::Result<PathBuf> {
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "output path is empty",
        ));
    }
    // `std::path::absolute` applies Win32's drive-relative and `.`/`..`
    // lexical rules without touching the filesystem; verbatim spellings are
    // deliberately left unchanged.
    std::path::absolute(path)
}

/// The leaf spelling native relative creation must use. Ordinary Win32
/// spellings trim trailing dots and spaces in the final component, while a
/// verbatim spelling deliberately treats them as literal filename characters.
fn output_leaf(path: &Path) -> io::Result<OsString> {
    use std::os::windows::ffi::OsStrExt;

    let name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("'{}' has no final file name", path.display()),
        )
    })?;
    let verbatim = super::winsec::windows_verbatim_path(path);
    let leaf = if verbatim {
        name.to_os_string()
    } else {
        super::winsec::windows_trimmed_component(name, true)
    };
    if leaf.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("'{}' has no final file name", path.display()),
        ));
    }
    let wide: Vec<u16> = leaf.as_os_str().encode_wide().collect();
    if wide.is_empty() || wide.len() * 2 > u16::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("output leaf in '{}' is too long", path.display()),
        ));
    }
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("output leaf in '{}' contains NUL", path.display()),
        ));
    }
    // `:` is the NTFS/Win32 stream separator, not a file leaf character:
    // native relative creation would interpret `report.json:stream` as a
    // stream on an implicitly created base file, and the temp-leaf rename
    // then fails mid-publication — after the base file already exists,
    // violating the writer's failure atomicity. This writer publishes
    // file leaves only, so the rejection is unconditional — including for
    // verbatim spellings, which opt out of Win32's compatibility
    // transforms but never asked for stream semantics either.
    if wide.contains(&(':' as u16)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "output leaf in '{}' contains ':' — a stream separator, not a file leaf",
                path.display()
            ),
        ));
    }
    if !verbatim && windows_forbidden_leaf_character(&wide) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "output leaf in '{}' contains a character Win32 reserves",
                path.display()
            ),
        ));
    }
    if !verbatim && windows_reserved_leaf(&leaf) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "output leaf in '{}' names a reserved Win32 device",
                path.display()
            ),
        ));
    }
    Ok(leaf)
}

/// Characters a plain Win32 file name cannot contain. Native relative opens
/// do not apply the Win32 compatibility transform themselves, so the object-
/// bound writer rejects them explicitly instead of silently creating names a
/// pathname write could never have produced. Verbatim paths keep the raw NT
/// namespace semantics callers explicitly requested.
fn windows_forbidden_leaf_character(leaf: &[u16]) -> bool {
    leaf.iter().any(|unit| {
        (0x01..=0x1f).contains(unit)
            || *unit == '<' as u16
            || *unit == '>' as u16
            || *unit == '"' as u16
            || *unit == '|' as u16
            || *unit == '?' as u16
            || *unit == '*' as u16
    })
}

/// Native relative opens do not apply Win32's device-namespace rewriting,
/// so a non-verbatim leaf that Win32 would have interpreted as a device is
/// rejected instead of silently becoming a literal file.
fn windows_reserved_leaf(name: &OsStr) -> bool {
    use std::os::windows::ffi::OsStrExt;

    let wide: Vec<u16> = name.encode_wide().collect();
    let stem_end = wide
        .iter()
        .skip(1)
        .position(|unit| *unit == b'.' as u16)
        .map(|position| position + 1)
        .unwrap_or(wide.len());
    let stem = &wide[..stem_end];
    [
        "CON", "PRN", "AUX", "NUL", "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
        "COM8", "COM9", "COM¹", "COM²", "COM³", "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5",
        "LPT6", "LPT7", "LPT8", "LPT9", "LPT¹", "LPT²", "LPT³",
    ]
    .iter()
    .any(|reserved| wide_stem_matches(stem, reserved))
}

fn wide_stem_matches(stem: &[u16], expected: &str) -> bool {
    fn ascii_lower(unit: u16) -> u16 {
        if (b'A' as u16..=b'Z' as u16).contains(&unit) {
            unit + (b'a' as u16 - b'A' as u16)
        } else {
            unit
        }
    }

    let expected: Vec<u16> = expected.encode_utf16().collect();
    stem.len() == expected.len()
        && stem
            .iter()
            .zip(&expected)
            .all(|(&actual, &expected)| ascii_lower(actual) == ascii_lower(expected))
}

fn temporary_leaf(leaf: &OsStr) -> OsString {
    let mut tmp = leaf.to_os_string();
    tmp.push(format!(".tmp-{}", super::tempdir::unique_suffix()));
    tmp
}

/// Open the output parent as a directory object, not as a spelling to be
/// resolved again. Delete sharing is intentional: object identity, not
/// immobility of the namespace entry, is the security boundary (the same
/// model as a pinned Unix directory descriptor).
fn open_output_parent(parent: &Path) -> io::Result<fs::File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    use windows::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE,
        READ_CONTROL,
    };

    let file = fs::OpenOptions::new()
        .access_mode(FILE_TRAVERSE.0 | FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(parent)?;
    let meta = file.metadata()?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("'{}' is a reparse point, not a directory", parent.display()),
        ));
    }
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("'{}' is not a directory", parent.display()),
        ));
    }
    Ok(file)
}

/// Validate the pinned parent object and the true ancestry it reports. The
/// owner/DACL facts come off the open handle; the higher-ancestor DACL walk
/// uses the handle's real path rather than trusting the spelling alone.
/// Callers skip this for an output carrying the replaceable-path exemption.
fn validate_pinned_parent(display_path: &Path, parent: &Path, dir: &fs::File) -> io::Result<()> {
    if !super::winsec::handle_owner_is_trusted(dir, true)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to publish '{}': output parent '{}' is owned by an untrusted \
                 principal (set MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1 to accept)",
                display_path.display(),
                parent.display()
            ),
        ));
    }
    if super::winsec::handle_dacl_grants_replace_rights(dir, true)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to publish '{}': output parent '{}' grants replace access to an \
                 untrusted principal (set MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1 to accept)",
                display_path.display(),
                parent.display()
            ),
        ));
    }
    let real = super::handle::real_path_of(dir)?;
    super::winsec::require_no_reparse_ancestors(&real)?;
    super::pinned::require_parent_write_restricted(&real)
}

/// Convert an NT status to the closest Win32-flavored `io::Error`, keeping
/// name-collision creation failures distinguishable for callers.
fn nt_error(status: windows::Win32::Foundation::NTSTATUS) -> io::Error {
    use windows::Win32::Foundation::{RtlNtStatusToDosError, STATUS_OBJECT_NAME_COLLISION};

    if status == STATUS_OBJECT_NAME_COLLISION {
        return io::ErrorKind::AlreadyExists.into();
    }
    // SAFETY: RtlNtStatusToDosError is a pure status conversion.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let dos_error = unsafe { RtlNtStatusToDosError(status) };
    io::Error::from_raw_os_error(dos_error as i32)
}

/// Create `name` relative to the live parent handle with create-new
/// semantics. The NT object-manager lookup never re-resolves the parent by
/// its path spelling.
fn create_file_at(
    dir: &fs::File,
    name: &OsStr,
    security_descriptor: Option<&super::tempdir::OwnerOnlySecurityDescriptor>,
) -> io::Result<fs::File> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};

    use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows::Wdk::Storage::FileSystem::{
        FILE_CREATE, FILE_NON_DIRECTORY_FILE, FILE_SYNCHRONOUS_IO_NONALERT,
        NTCREATEFILE_CREATE_OPTIONS, NtCreateFile,
    };
    use windows::Win32::Foundation::{OBJ_CASE_INSENSITIVE, UNICODE_STRING};
    use windows::Win32::Storage::FileSystem::{
        DELETE, FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_MODE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, READ_CONTROL, WRITE_DAC,
    };
    use windows::Win32::System::IO::IO_STATUS_BLOCK;

    let mut units: Vec<u16> = name.encode_wide().collect();
    let byte_len = u16::try_from(units.len() * 2).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "relative file name is too long",
        )
    })?;
    let object_name = UNICODE_STRING {
        Length: byte_len,
        MaximumLength: byte_len,
        Buffer: windows::core::PWSTR(units.as_mut_ptr()),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: windows::Win32::Foundation::HANDLE(dir.as_raw_handle()),
        ObjectName: &object_name,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: security_descriptor.map_or_else(
            std::ptr::null,
            super::tempdir::OwnerOnlySecurityDescriptor::as_ptr,
        ),
        ..Default::default()
    };
    let mut opened = windows::Win32::Foundation::HANDLE::default();
    let mut status_block = IO_STATUS_BLOCK::default();
    // WRITE_DAC serves the post-creation DACL-tightening pass. The
    // no-descriptor fallback exists for shares that deny ACL changes, and
    // there the tightening failure is already the tolerated downgrade the
    // replaceable-paths opt-out documents — so WRITE_DAC buys nothing
    // while requesting it can itself fail the open. Only the
    // descriptor-carrying creation keeps it.
    let desired_access = FILE_GENERIC_WRITE.0 | DELETE.0 | READ_CONTROL.0 | FILE_READ_ATTRIBUTES.0;
    let desired_access = if security_descriptor.is_some() {
        desired_access | WRITE_DAC.0
    } else {
        desired_access
    };
    // SAFETY: `attributes` names one leaf relative to the live directory
    // handle; `units`, `object_name`, `status_block`, and the optional
    // security descriptor outlive the synchronous call. FILE_CREATE refuses
    // to open an existing entry. On success the returned handle is owned
    // and transferred to `File` below.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let status = unsafe {
        NtCreateFile(
            &mut opened,
            FILE_ACCESS_RIGHTS(desired_access),
            &attributes,
            &mut status_block,
            None,
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_MODE(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0),
            FILE_CREATE,
            NTCREATEFILE_CREATE_OPTIONS(FILE_NON_DIRECTORY_FILE.0 | FILE_SYNCHRONOUS_IO_NONALERT.0),
            None,
            0,
        )
    };
    if !status.is_ok() {
        return Err(nt_error(status));
    }
    // SAFETY: NtCreateFile returned a live handle whose ownership transfers
    // to this File; it is closed when the File drops.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    Ok(unsafe { fs::File::from_raw_handle(opened.0) })
}

/// Rename the open file object to `name` beneath the pinned parent `dir`.
/// `RootDirectory` is set explicitly rather than relying on the null-handle
/// same-directory contract: if the temporary object is moved into another
/// directory before the rename, a null root would place the destination
/// leaf there, while the pinned root re-anchors the object into the
/// validated directory. Neither source nor destination parent is resolved
/// through a raceable pathname.
fn rename_file_replacing_at(file: &fs::File, dir: &fs::File, name: &OsStr) -> io::Result<()> {
    use std::mem::offset_of;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;

    use windows::Wdk::Storage::FileSystem::{
        FILE_RENAME_INFORMATION, FILE_RENAME_POSIX_SEMANTICS, FILE_RENAME_REPLACE_IF_EXISTS,
        FileRenameInformation, FileRenameInformationEx, NtSetInformationFile,
    };
    use windows::Win32::Foundation::{HANDLE, STATUS_ACCESS_DENIED};
    use windows::Win32::System::IO::IO_STATUS_BLOCK;

    let wide: Vec<u16> = name.encode_wide().collect();
    let byte_len = u32::try_from(wide.len() * 2)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "rename file name is too long"))?;
    let name_offset = offset_of!(FILE_RENAME_INFORMATION, FileName);
    // Keep a NUL after the counted name: FileNameLength is authoritative,
    // but some filesystems historically insisted on termination anyway. The
    // API contract requires sizeof(FILE_RENAME_INFORMATION) plus the counted
    // name bytes rather than the tighter offset-based length.
    let buffer_size = size_of::<FILE_RENAME_INFORMATION>() + byte_len as usize + size_of::<u16>();
    let mut storage = vec![0u64; buffer_size.div_ceil(size_of::<u64>())];
    let info = storage.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: `storage` is zeroed, aligned for FILE_RENAME_INFORMATION, and
    // large enough for the variable-length name. The source file handle,
    // pinned parent handle, status block, and source name outlive every
    // synchronous call below. ReplaceIfExists is required for atomic
    // publication semantics; the file handle carries DELETE access from
    // creation. RootDirectory pins the destination to the validated parent
    // object — the same storage carries it into the POSIX-semantics retry.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let mut status = unsafe {
        (*info).Anonymous.ReplaceIfExists = true;
        (*info).RootDirectory = HANDLE(dir.as_raw_handle());
        (*info).FileNameLength = byte_len;
        std::ptr::copy_nonoverlapping(
            wide.as_ptr(),
            storage
                .as_mut_ptr()
                .cast::<u8>()
                .add(name_offset)
                .cast::<u16>(),
            wide.len(),
        );
        NtSetInformationFile(
            HANDLE(file.as_raw_handle()),
            &mut status_block,
            info.cast(),
            buffer_size as u32,
            FileRenameInformation,
        )
    };
    if status == STATUS_ACCESS_DENIED {
        // Match the `MoveFileExW` compatibility path: a destination that is
        // read-only or open with delete sharing can still be replaced when
        // the filesystem supports POSIX rename semantics. The original
        // access-denied result is retained when this stronger form is
        // unavailable or also refused.
        // SAFETY: the same live storage now carries the union's Flags form;
        // every referenced buffer remains valid for this synchronous call.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let retry = unsafe {
            (*info).Anonymous.Flags = FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS;
            NtSetInformationFile(
                HANDLE(file.as_raw_handle()),
                &mut status_block,
                info.cast(),
                buffer_size as u32,
                FileRenameInformationEx,
            )
        };
        if retry.is_ok() {
            status = retry;
        }
    }
    if !status.is_ok() {
        return Err(nt_error(status));
    }
    Ok(())
}

/// The object's volume-local index number — the identity a rename never
/// changes. Unlike a handle's *path*, this query still answers on
/// filesystems whose name resolution breaks for renamed objects (the 9p
/// bridges the Unix implementation documents), and it answers about the
/// object itself rather than any namespace spelling of it.
fn file_index(file: &fs::File) -> io::Result<i64> {
    use std::os::windows::io::AsRawHandle;

    use windows::Wdk::Storage::FileSystem::{
        FILE_INTERNAL_INFORMATION, FileInternalInformation, NtQueryInformationFile,
    };
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::IO::IO_STATUS_BLOCK;

    let mut info = FILE_INTERNAL_INFORMATION::default();
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: `file` is a live handle and both output structures outlive
    // the synchronous call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let status = unsafe {
        NtQueryInformationFile(
            HANDLE(file.as_raw_handle()),
            &mut status_block,
            (&mut info as *mut FILE_INTERNAL_INFORMATION).cast(),
            size_of::<FILE_INTERNAL_INFORMATION>() as u32,
            FileInternalInformation,
        )
    };
    if !status.is_ok() {
        return Err(nt_error(status));
    }
    // MS-FSCC 2.1.9 reserves two "MUST be ignored" values: 0 for file
    // systems that do not support 64-bit file IDs (WebDAV redirectors,
    // some SMB servers answer it for *every* file), and all-ones for
    // files whose unique ID cannot be established (ReFS files whose real
    // ID is 128-bit). Compared naively, either sentinel would make every
    // pair of files look identical and vacuously satisfy the post-rename
    // identity proof exactly where no proof exists. Treat both as "no
    // identity available" so publication fails closed instead.
    let index = info.IndexNumber;
    if index == 0 || index == -1 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the filesystem did not provide a usable object identity",
        ));
    }
    Ok(index)
}

/// Open `name` — which must already exist — relative to the live parent
/// handle, for attributes only. The object bound by this open is whatever
/// the leaf entry names *inside the pinned directory object*: comparing
/// its identity against the written object proves what the leaf is
/// without either side's path spelling ever being resolved again.
fn open_leaf_at(dir: &fs::File, name: &OsStr) -> io::Result<fs::File> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};

    use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows::Wdk::Storage::FileSystem::{
        FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT,
        NTCREATEFILE_CREATE_OPTIONS, NtCreateFile,
    };
    use windows::Win32::Foundation::{OBJ_CASE_INSENSITIVE, UNICODE_STRING};
    use windows::Win32::Storage::FileSystem::{
        FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_NORMAL, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
        FILE_SHARE_MODE, FILE_SHARE_READ, FILE_SHARE_WRITE, SYNCHRONIZE,
    };
    use windows::Win32::System::IO::IO_STATUS_BLOCK;

    let mut units: Vec<u16> = name.encode_wide().collect();
    let byte_len = u16::try_from(units.len() * 2).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "relative file name is too long",
        )
    })?;
    let object_name = UNICODE_STRING {
        Length: byte_len,
        MaximumLength: byte_len,
        Buffer: windows::core::PWSTR(units.as_mut_ptr()),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: windows::Win32::Foundation::HANDLE(dir.as_raw_handle()),
        ObjectName: &object_name,
        Attributes: OBJ_CASE_INSENSITIVE,
        ..Default::default()
    };
    let mut opened = windows::Win32::Foundation::HANDLE::default();
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: `attributes` names one leaf relative to the live directory
    // handle; `units`, `object_name`, and `status_block` outlive the
    // synchronous call. FILE_OPEN never creates. On success the returned
    // handle is owned and transferred to `File` below.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let status = unsafe {
        NtCreateFile(
            &mut opened,
            FILE_ACCESS_RIGHTS(FILE_READ_ATTRIBUTES.0 | SYNCHRONIZE.0),
            &attributes,
            &mut status_block,
            None,
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_MODE(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0),
            FILE_OPEN,
            NTCREATEFILE_CREATE_OPTIONS(FILE_NON_DIRECTORY_FILE.0 | FILE_SYNCHRONOUS_IO_NONALERT.0),
            None,
            0,
        )
    };
    if !status.is_ok() {
        return Err(nt_error(status));
    }
    // SAFETY: NtCreateFile returned a live handle whose ownership transfers
    // to this File; it is closed when the File drops.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    Ok(unsafe { fs::File::from_raw_handle(opened.0) })
}

/// Mark the object itself for deletion through its open handle. Cleanup
/// never performs another pathname lookup, so a namespace race cannot make
/// it remove a same-named foreign file.
fn delete_open_file(file: &fs::File) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;

    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
    };

    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: `file` is the live object opened with DELETE access, and the
    // disposition structure outlives the synchronous call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        SetFileInformationByHandle(
            HANDLE(file.as_raw_handle()),
            FileDispositionInfo,
            (&disposition as *const FILE_DISPOSITION_INFO).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
        .map_err(|e| windows_io_error("mark unpublished output for deletion", e))?;
    }
    Ok(())
}

/// A created temporary object that remains owned by this publication until
/// every post-rename proof succeeds. Dropping it while armed deletes exactly
/// the created object — before rename it is the temp file, after rename it
/// is the placed replacement — never a path re-resolution.
struct CreatedOutput {
    file: fs::File,
    cleanup_on_drop: bool,
}

impl CreatedOutput {
    fn create(
        dir: &fs::File,
        name: &OsStr,
        security_descriptor: Option<&super::tempdir::OwnerOnlySecurityDescriptor>,
    ) -> io::Result<Self> {
        Ok(Self {
            file: create_file_at(dir, name, security_descriptor)?,
            cleanup_on_drop: true,
        })
    }

    fn disarm_cleanup(&mut self) {
        self.cleanup_on_drop = false;
    }
}

impl Drop for CreatedOutput {
    fn drop(&mut self) {
        if self.cleanup_on_drop {
            let _ = delete_open_file(&self.file);
        }
    }
}

/// Convert a Win32 error wrapped by the `windows` crate while preserving
/// the OS error kind callers rely on.
fn windows_io_error(context: &str, e: windows::core::Error) -> io::Error {
    let win32 = (e.code().0 as u32 & 0xFFFF) as i32;
    let kind = if win32 == 0 {
        io::ErrorKind::Other
    } else {
        io::Error::from_raw_os_error(win32).kind()
    };
    io::Error::new(kind, format!("{context}: {e}"))
}

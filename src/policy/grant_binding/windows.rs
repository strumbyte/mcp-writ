//! Windows object pins for approved filesystem grants.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf, Prefix};

use windows::Win32::Foundation::HANDLE;
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_EXECUTE, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_DATA,
};

use crate::fspriv::{FileIdentity, file_identity, real_path_of};
use crate::policy::Policy;

fn disk(path: &Path) -> io::Result<u8> {
    if let Some(Component::Prefix(prefix)) = path.components().next()
        && let Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) = prefix.kind()
        && path.has_root()
        && drive.is_ascii_alphabetic()
    {
        return Ok(drive);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("unsupported Windows grant target '{}'", path.display()),
    ))
}

/// Inspect the drive's DOS-device link locally. A mapped network drive
/// has a drive letter too; probing its filesystem to decide whether it is
/// local would already be a network access.
fn local_root(drive: u8) -> io::Result<PathBuf> {
    use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
    use windows::core::HSTRING;

    let name = format!("{}:", char::from(drive));
    let mut target = [0u16; 1024];
    // SAFETY: the name and bounded, writable buffer live through the call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { QueryDosDeviceW(&HSTRING::from(name.as_str()), Some(&mut target)) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // Only the first mapping is current. Unknown redirectors and SUBST
    // aliases cannot prove a local volume without following another link.
    let end = target.iter().position(|c| *c == 0).unwrap_or(target.len());
    let device = String::from_utf16_lossy(&target[..end]).to_ascii_lowercase();
    if ![
        r"\device\harddiskvolume",
        r"\device\cdrom",
        r"\device\ramdisk",
    ]
    .iter()
    .any(|prefix| {
        device
            .strip_prefix(prefix)
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
    }) {
        return Err(io::Error::other(format!(
            "grant drive {name} is not a known local volume"
        )));
    }
    Ok(PathBuf::from(format!(r"{device}\")))
}

/// Open a verified volume device or exactly one child of an open directory.
/// Neither a renamed ancestor nor a replaced DOS drive mapping can redirect
/// the latter lookup. An unexpected intermediate reparse fails in the kernel.
fn open_local(parent: Option<&File>, name: &OsStr, access: u32, share: u32) -> io::Result<File> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows::Wdk::Storage::FileSystem::{
        FILE_OPEN_NO_RECALL, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, NtOpenFile,
    };
    use windows::Win32::Foundation::{
        OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, RtlNtStatusToDosError, UNICODE_STRING,
    };
    use windows::Win32::Storage::FileSystem::SYNCHRONIZE;
    use windows::Win32::System::IO::IO_STATUS_BLOCK;

    let mut units: Vec<u16> = name.encode_wide().collect();
    let len = u16::try_from(units.len() * 2).map_err(io::Error::other)?;
    let object_name = UNICODE_STRING {
        Length: len,
        MaximumLength: len,
        Buffer: windows::core::PWSTR(units.as_mut_ptr()),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.map_or_else(HANDLE::default, |f| HANDLE(f.as_raw_handle())),
        ObjectName: &object_name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        ..Default::default()
    };
    let mut opened = HANDLE::default();
    // SAFETY: all buffers and the optional parent outlive the synchronous
    // call. A successful open transfers its only owned handle to File.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let status = NtOpenFile(
            &mut opened,
            access | FILE_READ_ATTRIBUTES.0 | SYNCHRONIZE.0,
            &attributes,
            &mut IO_STATUS_BLOCK::default(),
            share,
            FILE_OPEN_REPARSE_POINT.0 | FILE_OPEN_NO_RECALL.0 | FILE_SYNCHRONOUS_IO_NONALERT.0,
        );
        if !status.is_ok() {
            return Err(io::Error::from_raw_os_error(
                RtlNtStatusToDosError(status) as i32
            ));
        }
        Ok(File::from_raw_handle(opened.0))
    }
}

/// Read the substitute name on the same handle we classified. Reopening
/// the link by path here would reintroduce a second, unguarded lookup.
fn read_target(file: &File) -> io::Result<PathBuf> {
    use windows::Win32::Storage::FileSystem::MAXIMUM_REPARSE_DATA_BUFFER_SIZE;
    use windows::Win32::System::IO::DeviceIoControl;
    use windows::Win32::System::SystemServices::{
        IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK,
    };
    const FSCTL_GET_REPARSE_POINT: u32 = 0x0009_00a8;
    let mut data = vec![0u16; MAXIMUM_REPARSE_DATA_BUFFER_SIZE as usize / 2];
    let mut bytes = 0;
    // SAFETY: data has exactly the advertised capacity and the synchronous
    // handle and byte count remain live until the call completes.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        DeviceIoControl(
            HANDLE(file.as_raw_handle()),
            FSCTL_GET_REPARSE_POINT,
            None,
            0,
            Some(data.as_mut_ptr().cast()),
            MAXIMUM_REPARSE_DATA_BUFFER_SIZE,
            Some(&mut bytes),
            None,
        )
        .map_err(io::Error::other)?;
    }
    // REPARSE_DATA_BUFFER offsets are in bytes relative to PathBuffer.
    let malformed = || io::Error::other("unsupported or malformed grant reparse point");
    if bytes < 16 || u32::from(data[2]) + 8 != bytes {
        return Err(malformed());
    }
    let tag = u32::from(data[0]) | u32::from(data[1]) << 16;
    let (header, relative) = match tag {
        IO_REPARSE_TAG_MOUNT_POINT => (16, false),
        IO_REPARSE_TAG_SYMLINK if bytes >= 20 && data[8] <= 1 && data[9] == 0 => (20, data[8] == 1),
        _ => return Err(malformed()),
    };
    let start = header + usize::from(data[4]);
    let end = start + usize::from(data[5]);
    if (start | end) & 1 != 0 || end > bytes as usize || start == end {
        return Err(malformed());
    }
    let target = String::from_utf16(&data[start / 2..end / 2]).map_err(|_| malformed())?;
    if target.contains(['\0', '/']) {
        return Err(malformed());
    }
    if relative {
        let path = PathBuf::from(target);
        if path.has_root() || matches!(path.components().next(), Some(Component::Prefix(_))) {
            return Err(malformed());
        }
        return Ok(path);
    }
    let dos = target.strip_prefix(r"\??\").ok_or_else(malformed)?;
    Ok(PathBuf::from(format!(r"\\?\{dos}")))
}

fn local_components(path: &Path) -> io::Result<(u8, Vec<OsString>)> {
    let drive = disk(path)?;
    let verbatim = crate::fspriv::windows_verbatim_path(path);
    let absolute = std::path::absolute(path)?;
    if disk(&absolute)? != drive {
        return Err(io::Error::other(
            "Windows grant changed drives while normalizing",
        ));
    }
    let mut parts = absolute.components().skip(2).peekable();
    let mut names = Vec::new();
    while let Some(part) = parts.next() {
        let Component::Normal(name) = part else {
            return Err(io::Error::other("ambiguous Windows grant component"));
        };
        let name = if verbatim {
            name.to_owned()
        } else {
            crate::fspriv::windows_trimmed_component(name, parts.peek().is_none())
        };
        if name.is_empty() || name.to_string_lossy().contains([':', '\\', '/', '\0']) {
            return Err(io::Error::other(
                "unexpected device or stream in Windows grant",
            ));
        }
        names.push(name);
    }
    Ok((drive, names))
}

enum Entry {
    Object(File),
    Link(PathBuf),
}

fn lookup(parent: &File, name: &OsStr) -> io::Result<Entry> {
    let file = open_local(
        Some(parent),
        name,
        0,
        (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0,
    )?;
    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return read_target(&file).map(Entry::Link);
    }
    Ok(Entry::Object(file))
}

type Resolution = (PathBuf, File, Vec<OsString>, bool);

/// Return the nearest existing ancestor, the handle proving its identity,
/// the missing suffix and whether the authored path was free of links.
pub(super) fn resolve(path: &Path) -> io::Result<Resolution> {
    resolve_with(path, lookup)
}

fn resolve_with(
    path: &Path,
    mut child: impl FnMut(&File, &OsStr) -> io::Result<Entry>,
) -> io::Result<Resolution> {
    let (mut drive, mut names) = local_components(path)?;
    let mut may_be_missing = names.len();
    'resolve: for links in 0..64 {
        let root = local_root(drive)?;
        let mut dir = open_local(
            None,
            root.as_os_str(),
            0,
            (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0,
        )?;
        for (index, name) in names.iter().enumerate() {
            match child(&dir, name) {
                Ok(Entry::Object(file)) => dir = file,
                Ok(Entry::Link(target)) => {
                    let target = if target.is_absolute() {
                        target
                    } else {
                        real_path_of(&dir)?.join(target)
                    };
                    let (volume, mut redirected) = local_components(&target)?;
                    let tail = &names[index + 1..];
                    // A missing path named by a link is a dangling link,
                    // not an optional output directory.
                    may_be_missing = may_be_missing.min(tail.len());
                    redirected.extend_from_slice(tail);
                    names = redirected;
                    drive = volume;
                    continue 'resolve;
                }
                Err(e)
                    if e.kind() == io::ErrorKind::NotFound
                        && names.len() - index <= may_be_missing =>
                {
                    return Ok((
                        real_path_of(&dir)?,
                        dir,
                        names[index..].to_vec(),
                        links == 0,
                    ));
                }
                Err(e) => return Err(e),
            }
        }
        return Ok((real_path_of(&dir)?, dir, Vec::new(), links == 0));
    }
    Err(io::Error::other(
        "too many links in Windows filesystem grant",
    ))
}

fn check_canonical(file: &File, path: &Path) -> io::Result<()> {
    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
        || real_path_of(file)? != path
    {
        return Err(io::Error::other(format!(
            "canonical grant path '{}' changed or contains a reparse point",
            path.display()
        )));
    }
    Ok(())
}

/// Omitting SHARE_DELETE only stops rename for a share-checked open.
/// Attribute-only access does not participate in that check. Try listing
/// (reading), traversal (execution), then write-only data access.
fn pin_name(path: &Path, parent: Option<&File>) -> io::Result<File> {
    let root;
    let name = match parent {
        Some(_) => path
            .file_name()
            .ok_or_else(|| io::Error::other("missing grant component"))?,
        None => {
            root = local_root(disk(path)?)?;
            root.as_os_str()
        }
    };
    let share = (FILE_SHARE_READ | FILE_SHARE_WRITE).0;
    for access in [FILE_READ_DATA.0, FILE_EXECUTE.0, FILE_WRITE_DATA.0] {
        match open_local(parent, name, access, share) {
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => continue,
            Ok(file) => {
                check_canonical(&file, path)?;
                return Ok(file);
            }
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "cannot protect grant path '{}' against rename",
            path.display()
        ),
    ))
}

/// PSEC consumes names. AppContainer also derives traversal intents from
/// each name. Protect each canonical chain from the root down before
/// either backend starts applying grants, sharing pins on common parents.
#[derive(Default)]
pub(crate) struct LaunchPins(HashMap<PathBuf, File>);

impl LaunchPins {
    fn pin_chain(&mut self, path: &Path, kind: &str) -> Result<(), String> {
        let chain: Vec<_> = path
            .ancestors()
            .take_while(|p| !self.0.contains_key(*p))
            .collect();
        for component in chain.into_iter().rev() {
            let parent = component.parent().map(|p| &self.0[p]);
            let file = pin_name(component, parent).map_err(|e| {
                format!("cannot pin {kind} component '{}': {e}", component.display())
            })?;
            self.0.insert(component.to_owned(), file);
        }
        Ok(())
    }

    /// Pin a runtime dependency whose bytes were already scanned from a
    /// live handle. Unlike policy grants there is no approval-time binding,
    /// so the scanned identity itself is the replacement detector.
    pub(crate) fn pin_runtime_file(
        &mut self,
        path: &Path,
        expected: FileIdentity,
    ) -> Result<(), String> {
        self.pin_chain(path, "runtime PE dependency")?;
        let Some(pin) = self.0.get(path) else {
            return Err(format!(
                "cannot pin runtime PE dependency '{}'",
                path.display()
            ));
        };
        if file_identity(pin).map_err(|e| e.to_string())? != expected {
            return Err(format!(
                "runtime PE dependency '{}' changed before launch",
                path.display()
            ));
        }
        Ok(())
    }

    /// Keep folders from being renamed while the pins live.
    pub(crate) fn pin_folders(&mut self, folders: &[PathBuf]) -> Result<(), String> {
        folders
            .iter()
            .try_for_each(|folder| self.pin_chain(folder, "folder above a denied place"))
    }

    pub(crate) fn acquire(policy: &Policy) -> Result<Self, String> {
        let mut pins = Self::default();
        let Some(bindings) = policy.grant_bindings.as_deref() else {
            return Ok(pins);
        };
        bindings.verify()?;
        for spelling in policy
            .fs
            .read_only
            .iter()
            .chain(&policy.fs.read_write)
            .chain(&policy.fs.executable)
            .chain(&policy.fs.denied_paths)
        {
            let Some(grant) = bindings.get(spelling) else {
                // Additional runtime grants have their own binding rules.
                continue;
            };
            // Neither Windows backend expands wildcards or grants missing
            // targets. Never turn their fixed prefix into a recursive grant.
            // In version 4 `dir/**` is `dir` with what is below it.
            let whole = match grant.suffix.as_deref() {
                None => true,
                Some(suffix) => policy.uses_isolation() && suffix == "**",
            };
            let Some(expected) = grant.identity.filter(|_| whole) else {
                continue;
            };
            let path = &grant.resolved;
            pins.pin_chain(path, "approved filesystem grant")?;
            // Compare both live handles with the value used for approval.
            if file_identity(&grant.pin).map_err(|e| e.to_string())? != expected
                || file_identity(&pins.0[path]).map_err(|e| e.to_string())? != expected
            {
                return Err(format!(
                    "approved filesystem grant '{spelling}' changed before launch"
                ));
            }
        }
        Ok(pins)
    }

    /// The planner uses the handle's canonical name. Other callers can
    /// supply the ordinary drive spelling of the same name. Normalize
    /// spelling only: never resolve a mutable alias to select a pin.
    fn find(&self, path: &Path) -> Option<(&PathBuf, &File)> {
        self.0.get_key_value(path).or_else(|| {
            if self.0.is_empty() || crate::fspriv::windows_verbatim_path(path) {
                return None;
            }
            let key_for = |candidate: &Path| {
                let (drive, names) = local_components(candidate).ok()?;
                let mut key = PathBuf::from(format!(r"\\?\{}:\", char::from(drive)));
                key.extend(names);
                Some(key)
            };
            let key = key_for(path)?;
            self.0.get_key_value(&key).or_else(|| {
                let on_disk = crate::fspriv::literal_normalized_path(path);
                let key = key_for(&on_disk)?;
                self.0.get_key_value(&key)
            })
        })
    }

    pub(crate) fn contains(&self, path: &Path) -> bool {
        self.find(path).is_some()
    }

    /// Verify the actual handle used to read and write the DACL.
    pub(crate) fn verify_acl_target(&self, path: &Path, file: &File) -> io::Result<()> {
        if let Some((canonical, pin)) = self.find(path) {
            if file_identity(pin)? != file_identity(file)? {
                return Err(io::Error::other("object identity mismatch"));
            }
            check_canonical(file, canonical)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::grant_binding::GrantBindings;

    #[test]
    fn grant_preflight_rejects_remote_and_device_names_before_lookup() {
        for path in [
            r"\\server\share\project",
            r"\\?\UNC\server\share\project",
            r"\\.\pipe\example",
            r"\\?\GLOBALROOT\Device\Example",
            r"C:relative",
        ] {
            assert_eq!(
                resolve(Path::new(path)).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "{path}"
            );
        }
    }

    #[test]
    fn grant_pins_hold_each_name_and_check_the_acl_handle() {
        let fixture = tempfile::tempdir().unwrap();
        let parent = fixture.path().join("approved");
        let file = parent.join("data.txt");
        let other = fixture.path().join("other.txt");
        std::fs::create_dir(&parent).unwrap();
        std::fs::write(&file, b"approved").unwrap();
        std::fs::write(&other, b"unapproved").unwrap();
        let mut policy = Policy::default();
        policy.fs.read_write.push(file.to_str().unwrap().into());
        policy.grant_bindings = GrantBindings::capture(&policy).unwrap();
        let pins = LaunchPins::acquire(&policy).unwrap();
        let canonical = file.canonicalize().unwrap();
        assert!(pins.contains(&canonical));
        assert!(pins.contains(&file));
        assert!(pins.contains(canonical.parent().unwrap()));
        let case_variant = fixture.path().join("APPROVED").join("DATA.TXT");
        assert!(
            pins.contains(&case_variant),
            "a case-only spelling variant must resolve to the same pin"
        );
        pins.verify_acl_target(&canonical, &File::open(&file).unwrap())
            .unwrap();
        assert!(
            pins.verify_acl_target(&canonical, &File::open(&other).unwrap())
                .is_err()
        );
        assert!(
            pins.verify_acl_target(&file, &File::open(&other).unwrap())
                .is_err()
        );
        let moved = fixture.path().join("moved");
        assert!(std::fs::rename(&file, &moved).is_err());
        assert!(std::fs::rename(&parent, &moved).is_err());
        drop(pins);
        std::fs::rename(&file, &moved).unwrap();
        std::fs::write(&file, b"replacement").unwrap();
        assert!(LaunchPins::acquire(&policy).is_err());
    }

    #[test]
    fn runtime_file_pinning_rejects_replacement_before_launch() {
        let fixture = tempfile::tempdir().unwrap();
        std::fs::write(fixture.path().join("dependency.dll"), b"scanned dependency").unwrap();
        let path = fixture
            .path()
            .join("dependency.dll")
            .canonicalize()
            .unwrap();
        let scanned = File::open(&path).unwrap();
        let scanned_identity = file_identity(&scanned).unwrap();
        drop(scanned);

        let mut unchanged = LaunchPins::default();
        unchanged.pin_runtime_file(&path, scanned_identity).unwrap();
        drop(unchanged);

        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"replacement").unwrap();
        let mut pins = LaunchPins::default();
        let err = pins
            .pin_runtime_file(&path, scanned_identity)
            .expect_err("a replacement object must not receive the scanned grant");
        assert!(err.contains("changed before launch"), "{err}");
    }

    #[test]
    fn canonical_grant_pin_refuses_final_and_intermediate_junctions() {
        let fixture = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(fixture.path().join("real/data")).unwrap();
        let output = std::process::Command::new("cmd.exe")
            .current_dir(fixture.path())
            .args(["/d", "/c", "mklink", "/J", "alias", "real"])
            .output()
            .unwrap();
        if !output.status.success() {
            crate::testutil::skip_unless_required("junction fixture unavailable");
            return;
        }
        let root = fixture.path().canonicalize().unwrap();
        // Review may follow an explicitly approved local junction. It
        // must pin the resolved object, never the mutable junction itself.
        let alias = root.join("alias").join("data");
        let canonical = root.join("real").join("data");
        let (resolved, file, tail, direct) = resolve(&alias).unwrap();
        assert_eq!(resolved, canonical);
        assert!(!direct && tail.is_empty());
        let mut policy = Policy::default();
        policy.fs.read_only.push(alias.to_str().unwrap().into());
        policy.grant_bindings = GrantBindings::capture(&policy).unwrap();
        let pins = LaunchPins::acquire(&policy).unwrap();
        assert!(pins.contains(&canonical));
        pins.verify_acl_target(&canonical, &file).unwrap();
        let (_, other, _, _) = resolve(&root).unwrap();
        assert!(pins.verify_acl_target(&canonical, &other).is_err());
        let link = lookup(&other, OsStr::new("alias")).unwrap();
        assert!(matches!(link, Entry::Link(_)));
        assert!(pin_name(&root.join("alias"), Some(&other)).is_err());
    }

    #[test]
    fn changed_component_stops_before_remote_lookup() {
        let fixture = tempfile::tempdir().unwrap();
        let candidate = fixture.path().join("approved");
        std::fs::create_dir(&candidate).unwrap();
        let path = candidate.join("data");
        // A prior review saw a local directory. The mocked next component
        // open now sees a replacement redirecting the rest of the walk.
        assert!(resolve(&path).unwrap().3);
        let mut replaced = false;
        let mut remote_lookups = 0;
        let err = resolve_with(&path, |parent, name| {
            if replaced {
                remote_lookups += 1;
                return Err(io::Error::other("unexpected remote lookup"));
            }
            if name == "approved" {
                replaced = true;
                return Ok(Entry::Link(PathBuf::from(r"\\?\UNC\server\share")));
            }
            lookup(parent, name)
        })
        .unwrap_err();
        assert!(replaced);
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(remote_lookups, 0);
    }
}

//! Binding for the Windows-registered and Store-signed Sandbox management CLI.

use super::{BoundDriver, bound_from_open_file, open_driver_pin, program_files_dir};
use crate::fspriv;
use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::SystemTime;
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, GetFileAttributesW, INVALID_FILE_ATTRIBUTES,
    READ_CONTROL,
};
use windows::core::HSTRING;

/// The caller authenticates the full name, publisher, origin and install
/// directory against Windows package registration. This second step checks
/// the actual objects used by CreateProcess, independently of that record.
pub(crate) fn bind_wsb_store_driver(
    install_dir: &Path,
    full_name: &str,
) -> Result<BoundDriver, String> {
    let program_files = program_files_dir().ok_or("cannot locate the system Program Files")?;
    let store = program_files.join("WindowsApps");
    if Path::new(full_name).file_name() != Some(OsStr::new(full_name))
        || install_dir != store.join(full_name)
    {
        return Err("registered Windows Sandbox path is outside the system package store".into());
    }
    let bind = || -> io::Result<BoundDriver> {
        for ancestor in program_files.ancestors() {
            require_admin_directory(ancestor)?;
        }
        check_store_acl(&store)?;
        let package = pin_package_directory(install_dir)?;
        require_admin_directory(install_dir)?;
        if fspriv::handle_dacl_grants_file_write(&package, false)? {
            return Err(io::Error::other(
                "package directory grants untrusted write access",
            ));
        }
        let cli = install_dir.join("wsb.exe");
        let (file, identity) = open_driver_pin(&cli)?;
        let md = file.metadata()?;
        if !md.is_file()
            || !fspriv::opened_at_literal_path(&file, &cli)?
            || !fspriv::handle_owner_is_trusted(&file, false)?
            || fspriv::handle_dacl_grants_file_write(&file, false)?
        {
            return Err(io::Error::other(
                "wsb.exe failed its path, owner or DACL check",
            ));
        }
        let resolved = fspriv::real_path_of(&file)?;
        let mut driver =
            bound_from_open_file(resolved, file, identity, md).map_err(io::Error::other)?;
        driver.store_package = Some(PackagePin {
            modified: package.metadata()?.modified()?,
            dir: package,
        });
        Ok(driver)
    };
    bind().map_err(|e| {
        format!(
            "cannot bind Windows Sandbox at '{}': {e}",
            install_dir.display()
        )
    })
}

fn require_admin_directory(path: &Path) -> io::Result<()> {
    if !fspriv::path_owner_is_trusted(path, false)?
        || fspriv::dir_dacl_grants_replace_rights(path, false)?
    {
        return Err(io::Error::other(format!(
            "untrusted directory '{}'",
            path.display()
        )));
    }
    Ok(())
}

fn check_store_acl(store: &Path) -> io::Result<()> {
    // The directory entry in the trusted Program Files parent is inspectable
    // even when opening WindowsApps itself requires elevation.
    // SAFETY: the input is a live, NUL-terminated Windows path.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let attrs = unsafe { GetFileAttributesW(&HSTRING::from(store.as_os_str())) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return Err(io::Error::last_os_error());
    }
    if attrs & (FILE_ATTRIBUTE_DIRECTORY.0 | FILE_ATTRIBUTE_REPARSE_POINT.0)
        != FILE_ATTRIBUTE_DIRECTORY.0
    {
        return Err(io::Error::other(
            "system package store is not a plain directory",
        ));
    }
    // Windows can deny READ_CONTROL on the system package store even while
    // granting it on the installed package. Only that specific denial is
    // covered by the OS's signed, staged package provenance. If the ACL
    // can be read, the normal administrator owner and DACL checks must pass.
    match OpenOptions::new()
        .access_mode(READ_CONTROL.0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(store)
    {
        Ok(_store) => require_admin_directory(store),
        Err(e) if e.raw_os_error() == Some(5) => Ok(()),
        Err(e) => Err(e),
    }
}

fn pin_package_directory(path: &Path) -> io::Result<File> {
    let dir = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)?;
    let md = dir.metadata()?;
    if !md.is_dir()
        || md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
        || !fspriv::opened_at_literal_path(&dir, path)?
    {
        return Err(io::Error::other(
            "package directory is not at its registered literal path",
        ));
    }
    Ok(dir)
}

#[derive(Debug)]
pub(super) struct PackagePin {
    dir: File,
    modified: SystemTime,
}

impl PackagePin {
    /// A hard link could match the pinned executable in a different directory.
    /// Prove its sibling files still resolve inside the bound package as well.
    pub(super) fn verify(&self, path: &Path) -> io::Result<()> {
        let current = pin_package_directory(path)?;
        if fspriv::file_identity(&current)? != fspriv::file_identity(&self.dir)?
            || current.metadata()?.modified()? != self.modified
        {
            return Err(io::Error::other(
                "Windows Sandbox package directory changed",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_binding_rejects_an_unregistered_location_or_full_name_traversal() {
        let dir = tempfile::tempdir().unwrap();
        assert!(bind_wsb_store_driver(dir.path(), "MicrosoftWindows.WindowsSandbox").is_err());
        let store = program_files_dir().unwrap().join("WindowsApps");
        let escape = r"..\other";
        assert!(bind_wsb_store_driver(&store.join(escape), escape).is_err());
    }

    #[test]
    fn readable_store_granting_untrusted_delete_child_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let tool = super::super::system32_exe("icacls.exe").unwrap();
        let result = tool
            .std_command()
            .unwrap()
            .arg(dir.path())
            .args(["/grant", "*S-1-5-12:(DC)"])
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        assert!(fspriv::dir_dacl_grants_replace_rights(dir.path(), false).unwrap());
        assert!(check_store_acl(dir.path()).is_err());
    }

    #[test]
    fn package_pin_prevents_renaming_until_released() {
        let root = tempfile::tempdir().unwrap();
        let package = root.path().join("package");
        let moved = root.path().join("moved");
        std::fs::create_dir(&package).unwrap();
        let pin = pin_package_directory(&package).unwrap();
        assert!(std::fs::rename(&package, &moved).is_err());
        drop(pin);
        std::fs::rename(package, moved).unwrap();
    }

    #[test]
    fn package_pin_refuses_another_directory() {
        let actual = tempfile::tempdir().unwrap();
        let alternate = tempfile::tempdir().unwrap();
        let dir = pin_package_directory(actual.path()).unwrap();
        let pin = PackagePin {
            modified: dir.metadata().unwrap().modified().unwrap(),
            dir,
        };
        pin.verify(actual.path()).unwrap();
        assert!(pin.verify(alternate.path()).is_err());
    }
}

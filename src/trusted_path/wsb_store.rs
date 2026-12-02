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
    if !install_dir.is_absolute()
        || Path::new(full_name).file_name() != Some(OsStr::new(full_name))
        || install_dir.file_name() != Some(OsStr::new(full_name))
    {
        return Err(
            "Windows Sandbox install directory does not match the registered package".into(),
        );
    }
    if install_dir != store.join(full_name) {
        return bind_acl_checked_wsb_package(install_dir);
    }
    let bind = || -> io::Result<BoundDriver> {
        for ancestor in program_files.ancestors() {
            require_admin_directory(ancestor)?;
        }
        check_store_acl(&store)?;
        let package = pin_package_directory(install_dir)?;
        require_admin_directory(install_dir)?;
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
        driver.store_package = Some(PackagePin::new(package)?);
        Ok(driver)
    };
    bind().map_err(|e| {
        format!(
            "cannot bind Windows Sandbox at '{}': {e}",
            install_dir.display()
        )
    })
}

/// Older packages and alternate volumes require full administrator ACL
/// provenance. Pin the package and prepare the same restricted environment.
pub(crate) fn bind_acl_checked_wsb_package(install_dir: &Path) -> Result<BoundDriver, String> {
    let dir = pin_package_directory(install_dir).map_err(|e| e.to_string())?;
    let mut driver = super::bind_driver(&install_dir.join("wsb.exe"), super::DriverTrust::Admin)?;
    driver.store_package = Some(PackagePin::new(dir).map_err(|e| e.to_string())?);
    Ok(driver)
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
    fn new(dir: File) -> io::Result<Self> {
        // Ordinary driver binding protects the existing executable. Its
        // package must also exclude untrusted writes to sibling entries.
        if fspriv::handle_dacl_grants_file_write(&dir, false)? {
            return Err(io::Error::other(
                "package directory grants untrusted write access",
            ));
        }
        Ok(Self {
            modified: dir.metadata()?.modified()?,
            dir,
        })
    }

    /// A hard link could match the pinned executable in a different directory.
    /// Validate its parent against the installed package. Windows deployment
    /// protects the signed package contents and its registered dependencies;
    /// the directory timestamp alone cannot authenticate individual DLLs.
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

    /// wsb.exe hosts the packaged .NET runtime. In addition to the protected
    /// install and system directories, Windows DLL searches can consult the
    /// working directory and PATH. The runtime can also use startup hooks and
    /// profilers from its environment. Supply only the management CLI's paths.
    pub(super) fn prepare_command(
        &self,
        mut cmd: std::process::Command,
    ) -> io::Result<std::process::Command> {
        let system =
            super::system_dir().ok_or_else(|| io::Error::other("cannot locate System32"))?;
        let windows = system
            .parent()
            .ok_or_else(|| io::Error::other("cannot locate the Windows directory"))?;
        cmd.current_dir(fspriv::real_path_of(&self.dir)?)
            .env_clear()
            .env("SystemRoot", windows)
            .env("WINDIR", windows)
            .env("PATH", &system);
        for name in ["TMP", "TEMP"] {
            if let Some(value) = std::env::var_os(name) {
                cmd.env(name, value);
            }
        }
        Ok(cmd)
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
    fn package_pin_rejects_an_add_only_directory_grant() {
        let dir = tempfile::tempdir().unwrap();
        crate::testutil::set_dacl_from_sddl(dir.path(), "D:P(A;;FA;;;OW)(A;;FA;;;SY)");
        PackagePin::new(pin_package_directory(dir.path()).unwrap()).unwrap();
        crate::testutil::set_dacl_from_sddl(
            dir.path(),
            "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;0x2;;;S-1-5-12)",
        );
        assert!(!fspriv::dir_dacl_grants_replace_rights(dir.path(), false).unwrap());
        let error = PackagePin::new(pin_package_directory(dir.path()).unwrap()).unwrap_err();
        assert!(error.to_string().contains("untrusted write access"));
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
        pin.verify(&actual.path().canonicalize().unwrap()).unwrap();
        assert!(pin.verify(alternate.path()).is_err());
    }

    #[test]
    #[ignore = "requires the installed Windows Sandbox Store package"]
    fn registered_store_cli_verifies_and_runs_as_current_user() {
        use windows::Management::Deployment::{PackageManager, PackageTypes};
        let family = HSTRING::from("MicrosoftWindows.WindowsSandbox_cw5n1h2txyewy");
        let packages = PackageManager::new()
            .unwrap()
            .FindPackagesByUserSecurityIdPackageFamilyNameWithPackageTypes(
                &HSTRING::new(),
                &family,
                PackageTypes::Main,
            )
            .unwrap();
        let package = packages.First().unwrap().Current().unwrap();
        let location = std::path::PathBuf::from(package.InstalledPath().unwrap().to_os_string());
        let full_name = package.Id().unwrap().FullName().unwrap().to_string();
        let bound = bind_wsb_store_driver(&location, &full_name).unwrap();
        let mut cmd = bound.std_command().unwrap();
        assert_eq!(
            cmd.get_current_dir(),
            Some(location.canonicalize().unwrap().as_path())
        );
        assert!(cmd.get_envs().all(|(key, _)| matches!(
            key.to_str(),
            Some("SystemRoot" | "WINDIR" | "PATH" | "TMP" | "TEMP")
        )));
        let out = cmd.args(["list", "--raw"]).output().unwrap();
        assert!(out.status.success(), "{out:?}");
        assert!(
            String::from_utf8(out.stdout)
                .unwrap()
                .contains("WindowsSandboxEnvironments")
        );
    }
}

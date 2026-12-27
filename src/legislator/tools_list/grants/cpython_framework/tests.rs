use std::cell::Cell;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use super::*;

thread_local! {
    static SIGNATURE_CHECKS: Cell<usize> = const { Cell::new(0) };
}

fn signed(_: &[PathBuf]) -> Result<(), String> {
    SIGNATURE_CHECKS.set(SIGNATURE_CHECKS.get() + 1);
    Ok(())
}

fn unsigned(_: &[PathBuf]) -> Result<(), String> {
    Err("not signed".to_owned())
}

/// `Library/Frameworks/Python.framework` in a private directory, laid out and
/// left group-writable the way python.org's installer does.
struct Fixture {
    _dir: tempfile::TempDir,
    framework: PathBuf,
    root: PathBuf,
    image: PathBuf,
    /// The group the fixture's directories belong to.
    gid: u32,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let framework = dir
            .path()
            .canonicalize()
            .unwrap()
            .join("Library/Frameworks/Python.framework");
        let root = framework.join("Versions/3.12");
        for sub in [
            "bin",
            "lib/python3.12/site-packages/pkg",
            "Resources/Python.app/Contents/MacOS",
        ] {
            fs::create_dir_all(root.join(sub)).unwrap();
        }
        fs::create_dir_all(framework.join("Versions/3.11/lib")).unwrap();
        let image = root.join("bin/python3.12");
        fs::write(&image, b"").unwrap();
        fs::write(root.join("Python"), b"").unwrap();
        fs::write(root.join("Resources/Python.app/Contents/MacOS/Python"), b"").unwrap();
        fs::write(root.join("lib/python3.12/os.py"), b"").unwrap();
        fs::write(root.join("lib/python3.12/site-packages/pkg/a.py"), b"").unwrap();
        let fixture = Self {
            gid: fs::metadata(&framework).unwrap().gid(),
            _dir: dir,
            framework,
            root,
            image,
        };
        for shared in fixture.shared_dirs() {
            set_mode(&shared, 0o775);
        }
        fixture
    }

    fn shared_dirs(&self) -> Vec<PathBuf> {
        let snapshot = TreeSnapshot::take(std::slice::from_ref(&self.framework)).unwrap();
        snapshot.directories().map(Path::to_path_buf).collect()
    }

    fn plan(&self) -> CarvePlan {
        let snapshot = TreeSnapshot::take(std::slice::from_ref(&self.framework)).unwrap();
        CarvePlan {
            files: snapshot.files().map(Path::to_path_buf).collect(),
            directories: snapshot.directories().map(Path::to_path_buf).collect(),
            collapsed: Vec::new(),
        }
    }

    fn runtime_for(&self, image: &Path, verify: VerifySignatures) -> SharedRuntime {
        SharedRuntime::new(&self.framework, self.gid, verify, Some(image), &self.plan())
    }

    fn runtime(&self) -> SharedRuntime {
        self.runtime_for(&self.image, signed)
    }
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn only_a_numbered_version_directory_is_a_runtime() {
    let of = |image: &str| version_root(Path::new(FRAMEWORK), Path::new(image));
    let root = PathBuf::from("/Library/Frameworks/Python.framework/Versions/3.12");
    assert_eq!(
        of(&format!("{}/bin/python3.12", root.display())),
        Some(root)
    );
    for image in [
        "/Library/Frameworks/Python.framework/Versions/Current/bin/python3",
        "/Library/Frameworks/Python.framework/Versions/3.12",
        "/Library/Frameworks/Python.framework/Versions/3.13t/bin/python3",
        "/Library/Frameworks/PythonT.framework/Versions/3.13/bin/python3",
        "/opt/homebrew/Frameworks/Python.framework/Versions/3.12/bin/python3.12",
        "/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/bin/python3.9",
        "/usr/bin/python3",
        "",
    ] {
        assert_eq!(of(image), None, "{image}");
    }
}

#[test]
fn the_launched_version_is_permitted_and_checked_once() {
    let fixture = Fixture::new();
    SIGNATURE_CHECKS.set(0);
    let runtime = fixture.runtime();
    assert!(!runtime.permits(&fixture.framework));
    assert!(!runtime.permits(&fixture.framework.join("Versions/3.11")));
    assert_eq!(
        SIGNATURE_CHECKS.get(),
        0,
        "nothing asked for the runtime yet"
    );
    for dir in fixture.shared_dirs() {
        assert_eq!(
            runtime.permits(&dir),
            dir.starts_with(&fixture.root),
            "{}",
            dir.display()
        );
    }
    assert_eq!(SIGNATURE_CHECKS.get(), 1);
}

#[test]
fn a_failed_signature_check_permits_nothing() {
    let fixture = Fixture::new();
    let runtime = fixture.runtime_for(&fixture.image, unsigned);
    assert!(!runtime.permits(&fixture.root.join("lib")));
}

/// A link elsewhere is not the program; a link into the framework is resolved
/// by the launch before it gets here.
#[test]
fn the_image_itself_must_be_in_the_framework() {
    let fixture = Fixture::new();
    let outside = fixture.framework.with_file_name("python3.12");
    fs::write(&outside, b"").unwrap();
    let link = fixture.root.join("bin/python3");
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    for image in [&outside, &link] {
        let runtime = fixture.runtime_for(image, signed);
        assert!(!runtime.permits(&fixture.root.join("lib")));
    }
}

#[test]
fn writers_other_than_the_administrators_are_refused() {
    let fixture = Fixture::new();
    let lib = fixture.root.join("lib");

    let other_group = SharedRuntime::new(
        &fixture.framework,
        fixture.gid + 1,
        signed,
        Some(&fixture.image),
        &fixture.plan(),
    );
    // Root's own group always qualifies, and is the fixture's when run as root.
    assert_eq!(other_group.permits(&lib), fixture.gid == 0);

    for dir in [
        fixture.root.clone(),
        fixture.framework.join("Versions"),
        fixture.framework.clone(),
        fixture.framework.parent().unwrap().to_path_buf(),
    ] {
        let mode = fs::metadata(&dir).unwrap().mode() & 0o7777;
        set_mode(&dir, 0o777);
        assert!(!fixture.runtime().permits(&lib), "{}", dir.display());
        set_mode(&dir, mode);
    }
    assert!(fixture.runtime().permits(&lib));
}

#[test]
fn a_world_writable_directory_seals_what_it_contains_and_what_contains_it() {
    let fixture = Fixture::new();
    let packages = fixture.root.join("lib/python3.12/site-packages");
    set_mode(&packages, 0o777);
    let runtime = fixture.runtime();
    for (dir, permitted) in [
        (fixture.root.clone(), false),
        (fixture.root.join("lib"), false),
        (packages.clone(), false),
        (packages.join("pkg"), false),
        (fixture.root.join("bin"), true),
    ] {
        assert_eq!(runtime.permits(&dir), permitted, "{}", dir.display());
    }
}

#[test]
fn a_change_after_the_scan_is_noticed() {
    let fixture = Fixture::new();
    let lib = fixture.root.join("lib");
    let granted = std::slice::from_ref(&lib);

    let runtime = fixture.runtime();
    assert!(runtime.permits(&lib));
    let watched = runtime.watch(granted).unwrap();
    assert_eq!(watched.changed_path(), None);
    // Not granted whole, so not compared.
    fs::write(fixture.root.join("bin/added"), b"").unwrap();
    assert_eq!(watched.changed_path(), None);
    let secret = lib.join("python3.12/.env");
    fs::write(&secret, b"").unwrap();
    assert_eq!(watched.changed_path(), Some(secret.clone()));

    // Added between the scan and the snapshot.
    assert_eq!(runtime.watch(granted).unwrap_err(), secret);
}

#[test]
fn a_directory_opened_to_others_after_the_proof_is_noticed() {
    let fixture = Fixture::new();
    let lib = fixture.root.join("lib");
    let packages = lib.join("python3.12/site-packages");
    let runtime = fixture.runtime();
    assert!(runtime.permits(&lib));
    set_mode(&packages, 0o777);
    assert_eq!(runtime.watch(&[lib]).unwrap_err(), packages);
}

/// The program files count from before the signature check, granted whole or
/// not.
#[test]
fn a_replaced_program_is_noticed() {
    let fixture = Fixture::new();
    for program in programs(&fixture.root, &fixture.image) {
        let runtime = fixture.runtime();
        let lib = fixture.root.join("lib");
        assert!(runtime.permits(&lib));
        let file = if program.is_dir() {
            program.join("Contents/MacOS/Python")
        } else {
            program
        };
        fs::write(&file, b"replaced").unwrap();
        let watched = runtime.watch(std::slice::from_ref(&lib)).unwrap();
        assert!(watched.is_of(&lib));
        assert_eq!(watched.changed_path(), Some(file));
    }
}

#[test]
fn a_runtime_without_its_program_files_does_not_qualify() {
    let fixture = Fixture::new();
    fs::remove_file(fixture.root.join("Python")).unwrap();
    assert!(!fixture.runtime().permits(&fixture.root.join("lib")));
}

#[test]
fn an_unused_exception_watches_nothing() {
    let fixture = Fixture::new();
    let watched = fixture
        .runtime()
        .watch(std::slice::from_ref(&fixture.root))
        .unwrap();
    assert_eq!(watched.directories().count(), 0);
}

/// Valid signatures of somebody else, and no signature at all.
#[cfg(target_os = "macos")]
#[test]
fn code_signed_by_others_is_refused() {
    let refusal = verify_signature(Path::new("/bin/ls")).unwrap_err();
    assert!(refusal.contains("requirement"), "{refusal}");
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("python3.12");
    fs::write(&script, b"#!/bin/sh\n").unwrap();
    assert!(verify_signature(&script).is_err());
}

/// Runs against whatever python.org releases the host has; the real-server
/// tests need one on macOS and fail when it does not qualify.
#[cfg(target_os = "macos")]
#[test]
fn installed_python_org_releases_qualify() {
    let Ok(versions) = fs::read_dir(Path::new(FRAMEWORK).join("Versions")) else {
        eprintln!("no python.org Python on this host");
        return;
    };
    for version in versions {
        let root = version.unwrap().path();
        let name = root.file_name().unwrap().to_string_lossy().into_owned();
        let image = root.join(format!("bin/python{name}"));
        if version_root(Path::new(FRAMEWORK), &image).is_some() && image.exists() {
            verify_signatures(&programs(&root, &image)).unwrap();
            for dir in root.ancestors().take_while(|a| a.starts_with(FRAMEWORK)) {
                let gid = crate::fspriv::MACOS_ADMIN_GID;
                crate::fspriv::require_writable_by_admins_at_most(dir, gid).unwrap();
            }
        }
    }
}

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

use super::*;

/// A small Homebrew in a private directory, its shared directories left
/// group-writable the way its installer does.
struct Fixture {
    _dir: tempfile::TempDir,
    prefix: PathBuf,
    image: PathBuf,
    /// The group that stands for the administrators.
    gid: u32,
}

const SHARED: [&str; 3] = ["Cellar", "lib", "var"];

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().canonicalize().unwrap().join("homebrew");
        for sub in ["Cellar/node/1.0/bin", "lib/node_modules", "var/db"] {
            fs::create_dir_all(prefix.join(sub)).unwrap();
        }
        let image = prefix.join("Cellar/node/1.0/bin/node");
        fs::write(&image, b"").unwrap();
        fs::write(prefix.join("var/db/log"), b"").unwrap();
        // Group 0 counts as root, so a test run by root needs another one.
        let gid = fs::metadata(&prefix).unwrap().gid().max(1);
        let fixture = Self {
            _dir: dir,
            prefix,
            image,
            gid,
        };
        for shared in SHARED {
            let shared = fixture.prefix.join(shared);
            std::os::unix::fs::chown(&shared, None, Some(gid)).unwrap();
            set_mode(&shared, 0o775);
        }
        // Change times must lie before the start of the scan.
        std::thread::sleep(std::time::Duration::from_millis(20));
        fixture
    }

    fn at(&self, path: &str) -> PathBuf {
        self.prefix.join(path)
    }

    fn dirs_for(&self, image: &Path) -> SharedDirs {
        let snapshot = TreeSnapshot::take(std::slice::from_ref(&self.prefix)).unwrap();
        let plan = CarvePlan {
            files: snapshot.files().map(Path::to_path_buf).collect(),
            directories: snapshot.directories().map(Path::to_path_buf).collect(),
            collapsed: Vec::new(),
        };
        let now = SystemTime::now();
        SharedDirs::new(&self.prefix, self.gid, Some(image), &plan, now)
    }

    fn dirs(&self) -> SharedDirs {
        self.dirs_for(&self.image)
    }
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn a_shared_directory_seals_itself_and_what_contains_it() {
    let brew = Fixture::new();
    let dirs = brew.dirs();
    for (dir, sealed) in [
        ("", true),
        ("Cellar", true),
        ("Cellar/node", false),
        ("lib/node_modules", false),
        ("var", true),
    ] {
        assert_eq!(dirs.seal(&brew.at(dir)), sealed, "{dir}");
    }
}

#[test]
fn the_launched_homebrew_may_be_shared_with_administrators_only() {
    let brew = Fixture::new();
    let everything = ["", "Cellar", "Cellar/node/1.0", "lib/node_modules"];
    let dirs = brew.dirs();
    assert!(everything.iter().all(|dir| dirs.permits(&brew.at(dir))));
    assert!(!dirs.permits(brew.prefix.parent().unwrap()));

    // The program must be Homebrew's, not only linked from there.
    let other = brew.prefix.parent().unwrap().join("node");
    fs::write(&other, b"").unwrap();
    symlink(&other, brew.at("node")).unwrap();
    for image in [&other, &brew.at("node")] {
        let dirs = brew.dirs_for(image);
        assert!(!everything.iter().any(|dir| dirs.permits(&brew.at(dir))));
    }

    // Anyone else who can write refuses what is in the directory and what
    // contains it.
    set_mode(&brew.at("Cellar"), 0o777);
    let dirs = brew.dirs();
    for (dir, permitted) in [
        ("", false),
        ("Cellar", false),
        ("Cellar/node/1.0", false),
        ("lib", true),
    ] {
        assert_eq!(dirs.permits(&brew.at(dir)), permitted, "{dir}");
    }
}

#[test]
fn a_change_an_administrator_can_make_is_noticed() {
    let brew = Fixture::new();
    let watch = || brew.dirs().watch(std::slice::from_ref(&brew.prefix));
    let before = watch().unwrap();
    assert!(before.is_of(&brew.prefix) && before.is_of(&brew.at("Cellar/node")));

    // What the user's own services write is no reason to discard an answer.
    fs::write(brew.at("var/db/log"), b"more").unwrap();
    fs::write(brew.at("var/db/new"), b"").unwrap();
    assert_eq!(before.changed_path(), None);

    fs::create_dir(brew.at("Cellar/added")).unwrap();
    assert_eq!(before.changed_path(), Some(brew.at("Cellar")));

    // A package swapped for another one of the same name.
    std::thread::sleep(std::time::Duration::from_millis(20));
    let before = watch().unwrap();
    fs::rename(brew.at("lib/node_modules"), brew.at("old")).unwrap();
    fs::create_dir(brew.at("lib/node_modules")).unwrap();
    assert_eq!(before.changed_path(), Some(brew.at("lib")));

    fs::remove_dir_all(brew.at("var")).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    let before = watch().unwrap();
    fs::remove_dir_all(brew.at("Cellar")).unwrap();
    assert_eq!(before.changed_path(), Some(brew.at("Cellar")));
}

#[test]
fn a_change_during_the_scan_is_noticed() {
    let brew = Fixture::new();
    let dirs = brew.dirs();
    // Linux stamps a change with a clock that can lag some milliseconds
    // behind the one the start of the scan is read from.
    std::thread::sleep(std::time::Duration::from_millis(20));
    fs::create_dir(brew.at("Cellar/added")).unwrap();
    let watch = |dir: &str| dirs.watch(&[brew.at(dir)]).map(|_| ());
    assert_eq!(watch("Cellar/node"), Err(brew.at("Cellar")));
    assert_eq!(watch("lib"), Ok(()));
}

/// Under pressure to save grants, a directory others can write to still gets
/// no grant that covers what they add.
#[cfg(target_os = "macos")]
#[test]
fn a_carve_never_grants_a_shared_directory_whole() {
    let brew = Fixture::new();
    fs::create_dir(brew.at("own")).unwrap();
    for dir in ["Cellar/node/1.0/bin", "lib", "own"] {
        for n in 0..10 {
            fs::write(brew.at(dir).join(format!("f{n}")), b"").unwrap();
        }
    }
    let mut policy = crate::policy::Policy::default();
    let roots = std::slice::from_ref(&brew.prefix);
    let limit = 35;
    let grants =
        super::super::plan::carve_roots_with_limit(&mut policy, roots, &[], None, limit).unwrap();
    assert_eq!(grants.collapsed, [brew.at("own")].into());
}

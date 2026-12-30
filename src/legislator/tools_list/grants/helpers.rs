//! Read and execute access for the helper commands the user names with
//! `--discovery-helper`.
//!
//! Homebrew's `bin` holds only links into its package store, which discovery
//! does not grant: the store also holds unrelated software and its data. A
//! named helper adds what its own package needs to run and the directories of
//! the libraries it links, nothing else. Homebrew's store can be modified by
//! the user, so each file in it costs one grant out of a limited number; whole
//! packages of `git` and its libraries, mostly manuals and translations, do not
//! fit.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use super::scan::reserved_dir_ancestor;

/// Configuration a helper cannot start without, below the Homebrew prefix.
/// git exits when it may not look at its system configuration.
const HOMEBREW_CONFIG: &[(&str, &str)] = &[("git", "etc/gitconfig")];

#[derive(Debug, Default, PartialEq)]
pub(super) struct HelperGrants {
    /// Directories the server may read and run code from.
    pub(super) roots: Vec<PathBuf>,
    /// Links followed on the way there, and configuration files. Each grants
    /// only itself, never what a directory in its place contains.
    pub(super) links: BTreeSet<PathBuf>,
}

impl HelperGrants {
    fn resolve(&mut self, spelled: &Path) -> Result<PathBuf, String> {
        follow(spelled, &mut self.links)
            .map_err(|e| format!("cannot resolve '{}': {e}", spelled.display()))
    }

    /// Links and secrets are looked at together: the scan that keeps secrets
    /// out of the other grants never sees this path.
    fn add_config(&mut self, config: PathBuf) {
        let mut found = BTreeSet::new();
        match follow(&config, &mut found) {
            Ok(real) if real.is_file() => {
                found.insert(real);
            }
            Ok(_) => return,
            // Granted even when missing: git must be able to see that it is.
            Err(_) => {
                found.insert(config);
            }
        }
        if !found.iter().any(|p| reserved_dir_ancestor(p).is_some()) {
            self.links.extend(found);
        }
    }

    /// Grant the directory `file` is in.
    fn add_own_dir(&mut self, file: &Path) -> Result<(), String> {
        let dir = file.parent().filter(|dir| !is_shared(dir)).ok_or_else(|| {
            format!(
                "'{}' is not in a directory of its own that could be granted",
                file.display()
            )
        })?;
        self.add_root(dir.to_path_buf());
        Ok(())
    }

    fn add_root(&mut self, root: PathBuf) {
        if !self.roots.iter().any(|known| root.starts_with(known)) {
            self.roots.push(root);
        }
    }

    /// Grant the parts of a package its programs use, leaving out the
    /// documentation and the translations.
    fn add_package(&mut self, package: &Path) -> Result<(), String> {
        let share = package.join("share");
        for dir in subdirectories(package)? {
            if dir != share {
                self.add_root(dir);
            }
        }
        if share.is_dir() {
            for dir in subdirectories(&share)? {
                let unused = ["doc", "info", "locale", "man"];
                if !dir
                    .file_name()
                    .is_some_and(|n| unused.iter().any(|u| n == *u))
                {
                    self.add_root(dir);
                }
            }
        }
        Ok(())
    }
}

/// The real directories in `dir`, in a stable order. Links are left out.
fn subdirectories(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let read = || -> std::io::Result<Vec<PathBuf>> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                found.push(entry.path());
            }
        }
        found.sort();
        Ok(found)
    };
    read().map_err(|e| format!("cannot list '{}': {e}", dir.display()))
}

/// `selected` is where each named command was found on `PATH`. `libraries`
/// lists the non-system libraries a program links, as it spells them.
pub(super) fn helper_grants(
    selected: &[(String, PathBuf)],
    libraries: impl Fn(&Path) -> Vec<PathBuf>,
) -> Result<HelperGrants, String> {
    let mut grants = HelperGrants::default();
    for (name, spelled) in selected {
        let image = grants
            .resolve(spelled)
            .and_then(|image| {
                match package_of(&image) {
                    Some(package) if image.parent() != Some(&package) => {
                        grants.add_package(&package)?;
                    }
                    _ => grants.add_own_dir(&image)?,
                }
                Ok(image)
            })
            .map_err(|e| format!("discovery helper '{name}': {e}"))?;
        for library in libraries(&image) {
            grants
                .resolve(&library)
                .and_then(|real| grants.add_own_dir(&real))
                .map_err(|e| format!("library of discovery helper '{name}': {e}"))?;
        }
        if let Some(prefix) = homebrew_prefix(&image) {
            for (_, config) in HOMEBREW_CONFIG.iter().filter(|(helper, _)| helper == name) {
                grants.add_config(prefix.join(config));
            }
        }
    }
    Ok(grants)
}

fn homebrew_prefix(real: &Path) -> Option<&Path> {
    real.ancestors()
        .find(|a| a.file_name().is_some_and(|n| n == "Cellar"))
        .and_then(Path::parent)
}

/// The versioned package `real` belongs to.
fn package_of(real: &Path) -> Option<PathBuf> {
    let depth = match homebrew_prefix(real) {
        // <prefix>/Cellar/<name>/<version>
        Some(prefix) => prefix.components().count() + 3,
        // /nix/store/<package>
        None if real.starts_with("/nix/store") => 4,
        None => return None,
    };
    (real.components().count() > depth).then(|| real.components().take(depth).collect())
}

/// Whether unrelated files are likely to be below `dir`.
fn is_shared(dir: &Path) -> bool {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    dir.components().count() < 3
        || dir == Path::new("/nix/store")
        || home.is_some_and(|home| home.canonicalize().unwrap_or(home).starts_with(dir))
}

/// The links that the directory arguments of a command lead through. The
/// server opens its directory as spelled, and the grant of the real one does
/// not cover a link to it.
pub(super) fn directory_arg_links(command: &[String]) -> BTreeSet<PathBuf> {
    let mut links = BTreeSet::new();
    for arg in command.iter().skip(1) {
        let path = Path::new(arg);
        let mut found = BTreeSet::new();
        if path.is_absolute() && path.is_dir() && follow(path, &mut found).is_ok() {
            links.extend(found);
        }
    }
    links.retain(|link| reserved_dir_ancestor(link).is_none());
    links
}

/// Resolve `path` like the kernel does and record every link on the way, each
/// under its real parent directory.
fn follow(path: &Path, links: &mut BTreeSet<PathBuf>) -> std::io::Result<PathBuf> {
    let mut real = PathBuf::new();
    let mut rest: Vec<PathBuf> = vec![path.to_path_buf()];
    let mut hops = 0;
    while let Some(next) = rest.pop() {
        let mut components = next.components();
        let Some(first) = components.next() else {
            continue;
        };
        rest.push(components.as_path().to_path_buf());
        match first {
            Component::RootDir | Component::Prefix(_) => real.push(first),
            Component::CurDir => {}
            Component::ParentDir => {
                real.pop();
            }
            Component::Normal(name) => {
                real.push(name);
                if !std::fs::symlink_metadata(&real)?.file_type().is_symlink() {
                    continue;
                }
                hops += 1;
                if hops > 40 {
                    return Err(std::io::Error::other("too many links"));
                }
                let target = std::fs::read_link(&real)?;
                links.insert(real.clone());
                real.pop();
                if target.is_absolute() {
                    real = PathBuf::new();
                }
                rest.push(target);
            }
        }
    }
    Ok(real)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    struct Homebrew {
        _dir: tempfile::TempDir,
        prefix: PathBuf,
    }

    impl Homebrew {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let prefix = dir.path().canonicalize().unwrap().join("homebrew");
            for sub in [
                "bin",
                "opt",
                "Cellar/git/2.0/bin",
                "Cellar/git/2.0/libexec/git-core",
                "Cellar/git/2.0/share/doc/git-doc",
                "Cellar/git/2.0/share/git-core/templates",
                "Cellar/git/2.0/share/locale/ja",
                "Cellar/git/2.0/share/man/man1",
                "Cellar/pcre2/10.1/lib",
                "Cellar/pcre2/10.1/share/doc",
                "Cellar/other/1.0/bin",
            ] {
                fs::create_dir_all(prefix.join(sub)).unwrap();
            }
            fs::write(prefix.join("Cellar/git/2.0/bin/git"), "").unwrap();
            fs::write(prefix.join("Cellar/pcre2/10.1/lib/libpcre2.dylib"), "").unwrap();
            symlink("../Cellar/git/2.0/bin/git", prefix.join("bin/git")).unwrap();
            symlink("../Cellar/pcre2/10.1", prefix.join("opt/pcre2")).unwrap();
            Self { _dir: dir, prefix }
        }

        fn at(&self, path: &str) -> PathBuf {
            self.prefix.join(path)
        }
    }

    #[test]
    fn a_helper_adds_what_it_runs_and_its_libraries_only() {
        let brew = Homebrew::new();
        let grants = helper_grants(&[("git".into(), brew.at("bin/git"))], |image| {
            assert_eq!(image, brew.at("Cellar/git/2.0/bin/git"));
            vec![brew.at("opt/pcre2/lib/libpcre2.dylib")]
        })
        .unwrap();
        assert_eq!(
            grants,
            HelperGrants {
                roots: vec![
                    brew.at("Cellar/git/2.0/bin"),
                    brew.at("Cellar/git/2.0/libexec"),
                    brew.at("Cellar/git/2.0/share/git-core"),
                    brew.at("Cellar/pcre2/10.1/lib"),
                ],
                links: [
                    brew.at("bin/git"),
                    brew.at("etc/gitconfig"),
                    brew.at("opt/pcre2"),
                ]
                .into(),
            }
        );
    }

    #[test]
    fn a_program_outside_a_package_store_adds_only_its_directory() {
        let brew = Homebrew::new();
        fs::create_dir_all(brew.at("tools/bin")).unwrap();
        fs::write(brew.at("tools/bin/git"), "").unwrap();
        let grants =
            helper_grants(&[("git".into(), brew.at("tools/bin/git"))], |_| Vec::new()).unwrap();
        assert_eq!(grants.roots, [brew.at("tools/bin")]);
        assert_eq!(grants.links, BTreeSet::new());
    }

    #[test]
    fn directories_shared_with_unrelated_files_are_refused() {
        let mut grants = HelperGrants::default();
        assert!(grants.add_own_dir(Path::new("/opt/tool")).is_err());
        assert!(grants.add_own_dir(Path::new("/nix/store/tool")).is_err());
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
            && let Ok(home) = home.canonicalize()
        {
            assert!(grants.add_own_dir(&home.join("tool")).is_err());
        }
        assert_eq!(grants, HelperGrants::default());
    }

    #[test]
    fn packages_are_versioned_directories_in_a_store() {
        for (file, package) in [
            ("/nix/store/abc-git/bin/git", Some("/nix/store/abc-git")),
            ("/nix/store/git", None),
            (
                "/opt/x/Cellar/git/2.0/bin/git",
                Some("/opt/x/Cellar/git/2.0"),
            ),
            ("/opt/x/Cellar/git/2.0", None),
            ("/opt/x/bin/git", None),
        ] {
            assert_eq!(package_of(Path::new(file)), package.map(PathBuf::from));
        }
    }

    #[test]
    fn a_configuration_file_is_granted_but_a_directory_in_its_place_is_not() {
        let brew = Homebrew::new();
        let config = brew.at("etc/gitconfig");
        let links = || {
            let mut grants = HelperGrants::default();
            grants.add_config(config.clone());
            assert_eq!(grants.roots, Vec::<PathBuf>::new());
            grants.links
        };
        fs::create_dir_all(brew.at("shared")).unwrap();
        fs::create_dir(brew.at("etc")).unwrap();
        fs::write(brew.at("shared/gitconfig"), "").unwrap();
        symlink("../shared/gitconfig", &config).unwrap();
        assert_eq!(
            links(),
            [config.clone(), brew.at("shared/gitconfig")].into()
        );

        // Neither a secret nor a link to one, even through another link.
        fs::write(brew.at("Cellar/git/2.0/bin/.env"), "").unwrap();
        symlink("../Cellar/git/2.0/bin/.env", brew.at("shared/alias")).unwrap();
        for target in ["../Cellar/git/2.0/bin/.env", "../shared/alias"] {
            fs::remove_file(&config).unwrap();
            symlink(target, &config).unwrap();
            assert_eq!(links(), BTreeSet::new(), "{target}");
        }

        fs::remove_file(&config).unwrap();
        fs::create_dir(&config).unwrap();
        assert_eq!(links(), BTreeSet::new());
    }

    #[test]
    fn missing_and_circular_paths_are_errors() {
        let brew = Homebrew::new();
        symlink("loop", brew.at("bin/loop")).unwrap();
        for name in ["loop", "missing"] {
            let found = [(name.to_owned(), brew.at("bin").join(name))];
            assert!(helper_grants(&found, |_| Vec::new()).is_err());
        }
    }

    #[test]
    fn links_to_a_directory_argument_are_readable() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap();
        fs::create_dir_all(home.join("docs")).unwrap();
        fs::create_dir(home.join(".ssh")).unwrap();
        fs::write(home.join("file"), "").unwrap();
        symlink("docs", home.join("b")).unwrap();
        symlink(home.join("b"), home.join("a")).unwrap();
        symlink("file", home.join("f")).unwrap();
        symlink("missing", home.join("m")).unwrap();
        symlink("../docs", home.join(".ssh/d")).unwrap();
        let links = |names: &[&str]| {
            let mut command = vec!["server".to_string()];
            command.extend(names.iter().map(|n| home.join(n).display().to_string()));
            directory_arg_links(&command)
        };
        assert_eq!(links(&["a"]), [home.join("a"), home.join("b")].into());
        assert_eq!(links(&["docs", "f", "m", ".ssh/d"]), BTreeSet::new());
    }
}

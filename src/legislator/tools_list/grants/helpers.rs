//! Read and execute access for the helper commands the user names with
//! `--discovery-helper`.
//!
//! Homebrew's `bin` holds only links into its package store, which discovery
//! does not grant: the store also holds unrelated software and its data. A
//! named helper adds its own package and the libraries it links, nothing else.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

/// Configuration a helper cannot start without, below the Homebrew prefix.
/// git exits when it may not look at its system configuration.
const HOMEBREW_CONFIG: &[(&str, &str)] = &[("git", "etc/gitconfig")];

#[derive(Debug, Default, PartialEq)]
pub(super) struct HelperGrants {
    /// Directories the server may read and run code from.
    pub(super) roots: Vec<PathBuf>,
    /// Links followed on the way there; each grants only itself.
    pub(super) links: BTreeSet<PathBuf>,
    pub(super) files: Vec<PathBuf>,
}

impl HelperGrants {
    fn add(&mut self, spelled: &Path) -> Result<PathBuf, String> {
        let real = follow(spelled, &mut self.links)
            .map_err(|e| format!("cannot resolve '{}': {e}", spelled.display()))?;
        let root = package_dir(&real).ok_or_else(|| {
            format!(
                "'{}' is not in a directory of its own that could be granted",
                real.display()
            )
        })?;
        if !self.roots.contains(&root) {
            self.roots.push(root);
        }
        Ok(real)
    }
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
            .add(spelled)
            .map_err(|e| format!("discovery helper '{name}': {e}"))?;
        for library in libraries(&image) {
            grants
                .add(&library)
                .map_err(|e| format!("library of discovery helper '{name}': {e}"))?;
        }
        if let Some(prefix) = homebrew_prefix(&image) {
            grants.files.extend(
                HOMEBREW_CONFIG
                    .iter()
                    .filter(|(helper, _)| helper == name)
                    .map(|(_, config)| prefix.join(config)),
            );
        }
    }
    Ok(grants)
}

fn homebrew_prefix(real: &Path) -> Option<&Path> {
    real.ancestors()
        .find(|a| a.file_name().is_some_and(|n| n == "Cellar"))
        .and_then(Path::parent)
}

/// The versioned package `real` belongs to, or else its own directory.
fn package_dir(real: &Path) -> Option<PathBuf> {
    if let Some(prefix) = homebrew_prefix(real) {
        // <prefix>/Cellar/<name>/<version>/…
        let depth = prefix.components().count() + 3;
        if real.components().count() > depth {
            return Some(real.components().take(depth).collect());
        }
    }
    let store = Path::new("/nix/store");
    if real.starts_with(store) && real.components().count() > 4 {
        return Some(real.components().take(4).collect());
    }
    let dir = real.parent()?;
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let shared = dir.components().count() < 3
        || home.is_some_and(|home| home.canonicalize().unwrap_or(home).starts_with(dir));
    (!shared).then(|| dir.to_path_buf())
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
                "Cellar/pcre2/10.1/lib",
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
    fn a_helper_adds_its_own_package_and_its_libraries_only() {
        let brew = Homebrew::new();
        let grants = helper_grants(&[("git".into(), brew.at("bin/git"))], |image| {
            assert_eq!(image, brew.at("Cellar/git/2.0/bin/git"));
            vec![brew.at("opt/pcre2/lib/libpcre2.dylib")]
        })
        .unwrap();
        assert_eq!(
            grants,
            HelperGrants {
                roots: vec![brew.at("Cellar/git/2.0"), brew.at("Cellar/pcre2/10.1")],
                links: [brew.at("bin/git"), brew.at("opt/pcre2")].into(),
                files: vec![brew.at("etc/gitconfig")],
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
        assert_eq!(grants.files, Vec::<PathBuf>::new());
    }

    #[test]
    fn directories_shared_with_unrelated_files_are_refused() {
        assert_eq!(package_dir(Path::new("/opt/tool")), None);
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
            && let Ok(home) = home.canonicalize()
        {
            assert_eq!(package_dir(&home.join("tool")), None);
        }
        assert_eq!(
            package_dir(Path::new("/nix/store/abc-git/bin/git")),
            Some("/nix/store/abc-git".into())
        );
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
}

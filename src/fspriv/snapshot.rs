//! Metadata snapshot of directory trees, to notice a change made between two
//! points in time.

use std::collections::BTreeMap;
use std::fs;
use std::io;
#[cfg(any(target_os = "macos", test))]
use std::path::Path;
use std::path::PathBuf;

/// What identifies one entry's state. A link is recorded itself, not its
/// target.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Stamp {
    is_dir: bool,
    is_file: bool,
    len: u64,
    modified: Option<std::time::SystemTime>,
    /// Device, inode, mode, owner, and the change time, which a writer
    /// cannot set back.
    #[cfg(unix)]
    object: (u64, u64, u32, u32, u32, i64, i64),
}

impl Stamp {
    fn of(meta: &fs::Metadata) -> Self {
        Self {
            is_dir: meta.is_dir(),
            is_file: meta.is_file(),
            len: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            object: {
                use std::os::unix::fs::MetadataExt;
                (
                    meta.dev(),
                    meta.ino(),
                    meta.mode(),
                    meta.uid(),
                    meta.gid(),
                    meta.ctime(),
                    meta.ctime_nsec(),
                )
            },
        }
    }
}

/// The entries of some trees at one point in time.
#[derive(Debug, Clone, Default)]
pub(crate) struct TreeSnapshot {
    roots: Vec<PathBuf>,
    /// Directories recorded without what is in them.
    alone: Vec<PathBuf>,
    entries: BTreeMap<PathBuf, Stamp>,
}

impl TreeSnapshot {
    pub(crate) fn take(roots: &[PathBuf]) -> io::Result<Self> {
        let mut entries = BTreeMap::new();
        let mut pending = roots.to_vec();
        while let Some(path) = pending.pop() {
            let meta = fs::symlink_metadata(&path)?;
            if meta.is_dir() {
                for entry in fs::read_dir(&path)? {
                    pending.push(entry?.path());
                }
            }
            entries.insert(path, Stamp::of(&meta));
        }
        Ok(Self {
            roots: roots.to_vec(),
            alone: Vec::new(),
            entries,
        })
    }

    /// Record `directories` without what is in them. That still notices an
    /// entry added to one, removed or replaced, but no change inside an entry.
    /// `Err` names a directory that cannot be read.
    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn take_alone(
        directories: impl IntoIterator<Item = PathBuf>,
    ) -> Result<Self, PathBuf> {
        let mut snapshot = Self {
            alone: directories.into_iter().collect(),
            ..Self::default()
        };
        snapshot.stamp_alone()?;
        Ok(snapshot)
    }

    fn stamp_alone(&mut self) -> Result<(), PathBuf> {
        for dir in &self.alone {
            let meta = fs::symlink_metadata(dir).map_err(|_| dir.clone())?;
            self.entries.insert(dir.clone(), Stamp::of(&meta));
        }
        Ok(())
    }

    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn directories(&self) -> impl Iterator<Item = &Path> {
        self.entries
            .iter()
            .filter(|(_, stamp)| stamp.is_dir)
            .map(|(path, _)| path.as_path())
    }

    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn files(&self) -> impl Iterator<Item = &Path> {
        self.entries
            .iter()
            .filter(|(_, stamp)| stamp.is_file)
            .map(|(path, _)| path.as_path())
    }

    /// Whether `path` is one of the trees this was taken of, or contains or
    /// is in a directory that was recorded alone.
    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn is_of(&self, path: &Path) -> bool {
        self.roots.iter().any(|root| root == path)
            || (self.alone.iter()).any(|dir| dir.starts_with(path) || path.starts_with(dir))
    }

    /// Add the entries of another snapshot. Where both hold an entry, the
    /// one from `earlier` stays.
    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn include(&mut self, earlier: Self) {
        self.roots.extend(earlier.roots);
        self.alone.extend(earlier.alone);
        self.entries.extend(earlier.entries);
    }

    /// The first path that is new, gone, or different now. `None` when the
    /// trees are as they were. A tree that can no longer be read has changed.
    pub(crate) fn changed_path(&self) -> Option<PathBuf> {
        let mut now = match Self::take(&self.roots) {
            Ok(now) => now,
            Err(_) => return self.roots.first().cloned(),
        };
        now.alone.clone_from(&self.alone);
        if let Err(gone) = now.stamp_alone() {
            return Some(gone);
        }
        // A new entry also changes its directory; name the entry.
        now.entries
            .keys()
            .find(|path| !self.entries.contains_key(*path))
            .or_else(|| {
                self.entries
                    .keys()
                    .find(|path| !now.entries.contains_key(*path))
            })
            .or_else(|| {
                self.entries
                    .iter()
                    .find(|(path, stamp)| now.entries.get(*path) != Some(*stamp))
                    .map(|(path, _)| path)
            })
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_a_new_a_removed_and_a_changed_entry() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let nested = root.join("nested");
        fs::create_dir(&nested).unwrap();
        let kept = nested.join("kept.py");
        fs::write(&kept, b"one").unwrap();
        let take = || TreeSnapshot::take(std::slice::from_ref(&root)).unwrap();

        let before = take();
        assert_eq!(before.changed_path(), None);
        assert!(before.files().eq([kept.as_path()]));
        assert!(before.directories().eq([root.as_path(), nested.as_path()]));

        let added = nested.join("added.pyc");
        fs::write(&added, b"").unwrap();
        assert_eq!(before.changed_path(), Some(added.clone()));

        let before = take();
        fs::remove_file(&added).unwrap();
        assert_eq!(before.changed_path(), Some(added));

        let before = take();
        fs::write(&kept, b"other").unwrap();
        assert_eq!(before.changed_path(), Some(kept));

        let before = take();
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(before.changed_path(), Some(root));
        assert_eq!(TreeSnapshot::default().changed_path(), None);
    }

    #[test]
    fn an_included_earlier_state_wins() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("python");
        fs::write(&file, b"one").unwrap();
        let earlier = TreeSnapshot::take(std::slice::from_ref(&file)).unwrap();
        fs::write(&file, b"other").unwrap();
        let mut snapshot = TreeSnapshot::take(&[dir.path().to_path_buf()]).unwrap();
        assert_eq!(snapshot.changed_path(), None);
        snapshot.include(earlier);
        assert!(snapshot.is_of(dir.path()) && snapshot.is_of(&file));
        assert_eq!(snapshot.changed_path(), Some(file));
    }

    #[test]
    fn a_directory_recorded_alone_ignores_what_changes_inside_its_entries() {
        let dir = tempfile::tempdir().unwrap();
        let shared = dir.path().join("shared");
        let nested = shared.join("nested");
        fs::create_dir_all(&nested).unwrap();
        let snapshot = TreeSnapshot::take_alone([shared.clone()]).unwrap();
        assert!([dir.path(), &shared, &nested].map(|p| snapshot.is_of(p)) == [true; 3]);
        assert!(!snapshot.is_of(&dir.path().join("other")));

        fs::write(nested.join("log"), b"").unwrap();
        assert_eq!(snapshot.changed_path(), None);

        #[cfg(unix)]
        {
            std::thread::sleep(std::time::Duration::from_millis(20));
            fs::write(shared.join("added"), b"").unwrap();
            assert_eq!(snapshot.changed_path(), Some(shared.clone()));
        }

        fs::remove_dir_all(&shared).unwrap();
        assert_eq!(snapshot.changed_path(), Some(shared.clone()));
        assert_eq!(
            TreeSnapshot::take_alone([shared.clone()]).err(),
            Some(shared)
        );
    }

    /// Same length and a restored modification time still count as a change.
    #[cfg(unix)]
    #[test]
    fn a_restored_modification_time_does_not_hide_a_change() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("module.py");
        fs::write(&file, b"one").unwrap();
        let modified = fs::metadata(&file).unwrap().modified().unwrap();
        let before = TreeSnapshot::take(&[dir.path().to_path_buf()]).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(&file, b"two").unwrap();
        fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(modified)
            .unwrap();
        assert_eq!(before.changed_path(), Some(file));
    }
}

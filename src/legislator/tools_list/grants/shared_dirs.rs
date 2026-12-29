//! Directories that someone besides root and the user can write to.
//!
//! A tree is granted whole only without any of them, since the secret scan
//! says nothing about what others add to it later. Homebrew is an exception:
//! it leaves `Cellar`, `lib` and a few more writable by the `admin` group and
//! holds too many files to name one by one. When the launched program is
//! Homebrew's, such a directory is accepted and watched instead. Everything
//! below belongs to the user alone, so another administrator has to change a
//! watched directory to add or replace anything.

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use super::collapse::CarvePlan;
use crate::fspriv::TreeSnapshot;

#[cfg(target_os = "macos")]
const HOMEBREW: &str = "/opt/homebrew";

/// Who can write to a directory besides root and the user.
#[derive(Clone, Copy, PartialEq)]
enum Writers {
    Administrators,
    Others,
}

pub(super) struct SharedDirs {
    /// The Homebrew the launched program is from.
    homebrew: Option<PathBuf>,
    admin_gid: u32,
    scan_started: SystemTime,
    directories: BTreeSet<PathBuf>,
    /// Computed on first use, so a plan that fits exactly never pays for it.
    shared: OnceCell<BTreeMap<PathBuf, Writers>>,
}

impl SharedDirs {
    /// `plan` must still hold every scanned entry, before any collapse.
    #[cfg(target_os = "macos")]
    pub(super) fn for_launch(
        image: Option<&Path>,
        plan: &CarvePlan,
        scan_started: SystemTime,
    ) -> Self {
        let admin_gid = crate::fspriv::MACOS_ADMIN_GID;
        Self::new(Path::new(HOMEBREW), admin_gid, image, plan, scan_started)
    }

    fn new(
        homebrew: &Path,
        admin_gid: u32,
        image: Option<&Path>,
        plan: &CarvePlan,
        scan_started: SystemTime,
    ) -> Self {
        // Only the real file's own location counts, never a link's.
        let launched = image
            .and_then(|image| image.canonicalize().ok())
            .is_some_and(|image| image.starts_with(homebrew))
            && crate::fspriv::require_parent_write_restricted(homebrew).is_ok();
        Self {
            homebrew: launched.then(|| homebrew.to_path_buf()),
            admin_gid,
            scan_started,
            directories: plan.directories.clone(),
            shared: OnceCell::new(),
        }
    }

    fn writers(&self, dir: &Path) -> Option<Writers> {
        use crate::fspriv::require_writable_by_admins_at_most as require;
        const ROOT_GID: u32 = 0;
        if crate::fspriv::replaceable_permitted_for(dir) || require(dir, ROOT_GID).is_ok() {
            None
        } else if require(dir, self.admin_gid).is_ok() {
            Some(Writers::Administrators)
        } else {
            Some(Writers::Others)
        }
    }

    /// The shared directories in `dir`, itself included.
    fn within<'a>(&'a self, dir: &'a Path) -> impl Iterator<Item = (&'a Path, Writers)> {
        self.shared
            .get_or_init(|| {
                let shared = |dir: &PathBuf| Some((dir.clone(), self.writers(dir)?));
                self.directories.iter().filter_map(shared).collect()
            })
            .range::<Path, _>((Bound::Included(dir), Bound::Unbounded))
            .take_while(move |(shared, _)| shared.starts_with(dir))
            .map(|(shared, writers)| (shared.as_path(), *writers))
    }

    /// Whether others can add to `dir` or to a directory in it.
    pub(super) fn seal(&self, dir: &Path) -> bool {
        self.within(dir).next().is_some()
    }

    /// The shared directories a grant of `dir` as a whole depends on, or
    /// `None` when `dir` is not part of the launched Homebrew.
    fn homebrew_shared(&self, dir: &Path) -> Option<Vec<(PathBuf, Writers)>> {
        let homebrew = self.homebrew.as_ref().filter(|h| dir.starts_with(h))?;
        let above = dir
            .ancestors()
            .skip(1)
            .take_while(|above| above.starts_with(homebrew))
            .filter_map(|above| Some((above.to_path_buf(), self.writers(above)?)));
        let within = self.within(dir).map(|(dir, w)| (dir.to_path_buf(), w));
        Some(above.chain(within).collect())
    }

    /// Whether `dir` may be granted whole although administrators can write
    /// to it.
    pub(super) fn permits(&self, dir: &Path) -> bool {
        self.homebrew_shared(dir)
            .is_some_and(|shared| shared.iter().all(|(_, w)| *w == Writers::Administrators))
    }

    /// Record the shared directories the granted trees depend on, for a
    /// comparison after the launch. `Err` names one that changed since the
    /// scan began.
    pub(super) fn watch(&self, collapsed: &[PathBuf]) -> Result<TreeSnapshot, PathBuf> {
        let shared: BTreeSet<PathBuf> = collapsed
            .iter()
            .filter_map(|dir| self.homebrew_shared(dir))
            .flatten()
            .map(|(dir, _)| dir)
            .collect();
        let snapshot = TreeSnapshot::take_alone(shared.iter().cloned())?;
        // Checking after the snapshot leaves no gap: a later change shows up
        // against it. A writer cannot set the change time back.
        match shared.into_iter().find(|dir| {
            changed_at(dir).is_none_or(|changed| changed >= self.scan_started)
                || self.writers(dir) == Some(Writers::Others)
        }) {
            Some(dir) => Err(dir),
            None => Ok(snapshot),
        }
    }
}

fn changed_at(dir: &Path) -> Option<SystemTime> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(dir).ok()?;
    let since_epoch = std::time::Duration::new(
        meta.ctime().try_into().ok()?,
        meta.ctime_nsec().try_into().ok()?,
    );
    SystemTime::UNIX_EPOCH.checked_add(since_epoch)
}

#[cfg(test)]
mod tests;

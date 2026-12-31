//! The file grants of a version 4 worker, resolved on this machine.
//!
//! Every launch mechanism starts from this one list, so what a policy
//! allows and leaves out does not depend on the OS. Only the way a denied
//! part is kept out differs: see [`crate::policy::isolation::carve`].

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::enforcement::{
    ControlState, CountStatus, FsAccess, GrantOrigin, GrantSubject, ProcessGrant, WorkerCountRecord,
};
use crate::error::{SandboxStage, WardenError};
use crate::execution::{TargetOs, WindowsNativeMechanism};
use crate::policy::Policy;
use crate::policy::grant_binding::GrantBindings;
use crate::policy::isolation::carve::pattern::DenyPattern;
use crate::policy::isolation::carve::{
    Coverage, Piece, PieceKind, Scan, ScanError, ScanLimits, busiest_text, count_objects, scan,
};

pub(crate) struct WorkerFiles {
    pub(crate) grants: Vec<FileGrant>,
    pub(crate) scan: Arc<Scan>,
}

pub(crate) struct FileGrant {
    /// As the policy spells it.
    pub(crate) spelling: String,
    pub(crate) access: FsAccess,
    pub(crate) place: Place,
}

pub(crate) enum Place {
    /// Nothing is there, so no mechanism adds a rule.
    Missing,
    Found {
        /// Links resolved.
        path: PathBuf,
        coverage: Coverage,
    },
}

impl FileGrant {
    /// Why nothing is granted for it.
    pub(crate) fn withheld(&self) -> Option<&'static str> {
        match self.place {
            Place::Missing => Some("does not exist"),
            Place::Found {
                coverage: Coverage::Nothing,
                ..
            } => Some("denied, or its content cannot be inspected"),
            Place::Found { .. } => None,
        }
    }
}

/// The denies of a worker, resolved like its grants.
pub(crate) fn denies(policy: &Policy) -> Result<Vec<DenyPattern>, String> {
    let bindings = policy.grant_bindings.as_deref();
    policy
        .fs
        .denied_paths
        .iter()
        .map(
            |spelling| match bindings.and_then(|bindings| bindings.get(spelling)) {
                Some(bound) => {
                    DenyPattern::new(spelling, &bound.resolved_pattern(), TargetOs::host())
                }
                None => DenyPattern::resolve(spelling),
            },
        )
        .collect()
}

/// Where a grant leads, or `None` when nothing is there.
fn locate(bindings: Option<&GrantBindings>, spelling: &str) -> Option<PathBuf> {
    if let Some(bound) = bindings.and_then(|bindings| bindings.get(spelling)) {
        return bound.identity.is_some().then(|| bound.resolved.clone());
    }
    let path = crate::fsoverlap::resolve_grant_spelling(spelling)?;
    std::fs::symlink_metadata(&path).is_ok().then_some(path)
}

/// Resolve the grants of `policy`, a worker's own, and scan them for denied
/// places. `added` are the ranges the mechanism lets the worker read without
/// a rule; a deny holds in them too.
pub(crate) fn prepare(
    policy: &Policy,
    added: &[PathBuf],
    limits: ScanLimits,
) -> Result<WorkerFiles, WardenError> {
    let refuse = |stage, detail: String| WardenError::sandbox_setup(stage, detail);
    let bindings = policy.grant_bindings.as_deref();
    let verify = || match bindings {
        Some(bindings) => bindings
            .verify()
            .map_err(|e| refuse(SandboxStage::Policy, e)),
        None => Ok(()),
    };
    verify()?;
    let fs = &policy.fs;
    let listed = fs
        .read_only
        .iter()
        .map(|p| (p, FsAccess::Read))
        .chain(fs.executable.iter().map(|p| (p, FsAccess::Execute)))
        .chain(fs.read_write.iter().map(|p| (p, FsAccess::ReadWrite)));
    let located: Vec<(&String, FsAccess, Option<PathBuf>)> = listed
        .map(|(spelling, access)| (spelling, access, locate(bindings, spelling)))
        .collect();
    let mut ranges: Vec<PathBuf> = located
        .iter()
        .filter_map(|(_, _, path)| path.clone())
        .collect();
    ranges.extend_from_slice(added);
    let denies = denies(policy).map_err(|e| refuse(SandboxStage::Policy, e))?;
    let scan = match bindings {
        Some(bindings) => bindings.scans.scan(&ranges, denies, limits),
        None => scan(&ranges, denies, limits).map(|scan| (Arc::new(scan), true)),
    }
    .map_err(|e| refuse(SandboxStage::Prepare, e.to_string()))?;
    let (scan, first) = scan;
    // The names must still lead where they led before the scan.
    verify()?;
    let grants = located
        .into_iter()
        .map(|(spelling, access, path)| FileGrant {
            spelling: spelling.clone(),
            access,
            place: match path {
                None => Place::Missing,
                Some(path) => Place::Found {
                    coverage: scan.coverage(&path),
                    path,
                },
            },
        })
        .collect();
    let files = WorkerFiles { grants, scan };
    if first {
        files.warn(policy);
    }
    Ok(files)
}

/// Only Linux has shown that a denied part of an allowed range stays closed.
pub(crate) fn unconfirmed_denies(policy: &Policy) -> Option<&'static str> {
    let any = policy.uses_isolation() && !policy.fs.denied_paths.is_empty();
    (any && !cfg!(target_os = "linux")).then_some(
        "'deny' inside an allowed range is applied, but has not been confirmed on a real machine \
         with this mechanism, so do not rely on it",
    )
}

/// Linux and AppContainer have shown that the processes of a server stay
/// apart, and that one without the permission cannot start others.
fn confirmed(windows: WindowsNativeMechanism) -> bool {
    cfg!(target_os = "linux") || (cfg!(windows) && windows == WindowsNativeMechanism::AppContainer)
}

pub(crate) fn unconfirmed_split(windows: WindowsNativeMechanism) -> Option<&'static str> {
    (!confirmed(windows)).then_some(
        "the tools run in separate processes, but it has not been confirmed on a real machine \
         with this mechanism that these cannot reach each other, so do not rely on it",
    )
}

pub(crate) fn unconfirmed_child_ban(
    policy: &Policy,
    windows: WindowsNativeMechanism,
) -> Option<&'static str> {
    (policy.denies_child_processes() && !confirmed(windows)).then_some(
        "child processes are refused, but this has not been confirmed on a real machine with this \
         mechanism, so do not rely on it",
    )
}

/// How many Landlock rules one worker may have. The kernel takes more, but
/// each costs start time.
pub(crate) const MAX_LANDLOCK_RULES: usize = 100_000;

/// How many files and folders an AppContainer launch may write ACL entries
/// to for one worker. Each keeps a handle open until the server ends; 1,024
/// of the 32,768 handles are kept for what the launch itself needs.
pub(crate) const MAX_ACL_WRITES: usize = 31_744;

/// Largest SBPL text handed to `sandbox-exec`. The compiler stall was
/// measured on macOS 26 at roughly 700 KB — ~716 KB of literal rules
/// still compiles, ~740 KB hangs `sandbox-exec` forever with the child
/// never starting. 640 KiB keeps a wide margin under the measured
/// compile-side of that boundary; a profile this large is refused with
/// a bounded error rather than discovered as an infinite hang.
pub(crate) const MAX_PROFILE_BYTES: usize = 640 * 1024;

/// How many places of one kind a report names.
const NAMED_PLACES: usize = 20;

#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) fn pieces_reason(path: &Path, pieces: &[Piece], changed: usize) -> String {
    let folders = pieces
        .iter()
        .filter(|piece| piece.kind == PieceKind::List)
        .count();
    let mut reason = format!(
        "a deny reaches into '{}': {folders} folder(s) are granted entry by entry, {} grants; \
         entries that appear directly in them later are not reachable",
        path.display(),
        pieces.len()
    );
    if changed > 0 {
        reason.push_str(&format!(
            "; {changed} entries changed since the scan and got no grant"
        ));
    }
    reason
}

/// What each mechanism would have to write for the worker `policy`. Every
/// mechanism is counted from the same scan.
pub(crate) fn counts(policy: &Policy) -> Vec<WorkerCountRecord> {
    let limits = ScanLimits::default();
    // Without the scan the launch is refused, and `plan` says why elsewhere.
    let files = prepare(policy, &[], limits).ok();
    let files = files.as_ref();
    let mut acl = WorkerCountRecord::new("appcontainer", "ACL entries", None, Some(MAX_ACL_WRITES));
    match files.map(|files| files.acl_writes(limits)) {
        Some(Ok(count)) => {
            acl = WorkerCountRecord::new(acl.mechanism, acl.unit, Some(count), acl.limit);
        }
        Some(Err(ScanError::TooMany { .. })) => acl.status = CountStatus::Over,
        _ => {}
    }
    vec![
        WorkerCountRecord::new(
            "linux",
            "Landlock rules",
            files.map(WorkerFiles::landlock_rules),
            Some(MAX_LANDLOCK_RULES),
        ),
        WorkerCountRecord::new(
            "macos",
            "bytes of path rules",
            files.and_then(WorkerFiles::profile_bytes),
            Some(MAX_PROFILE_BYTES),
        ),
        acl,
        WorkerCountRecord::new(
            "psec",
            "denied places",
            files.map(|files| files.scan.denied.len() + files.scan.excluded.len()),
            None,
        ),
    ]
}

impl WorkerFiles {
    /// [`FileGrant::withheld`] of the grant with this spelling.
    #[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
    pub(crate) fn withheld(&self, spelling: &str) -> Option<&'static str> {
        let grant = self.grants.iter().find(|g| g.spelling == spelling)?;
        grant.withheld()
    }

    /// The deny that covers `path`, as the policy spells it.
    #[cfg(any(windows, test))]
    pub(crate) fn denial_of(&self, path: &Path) -> Option<&str> {
        let path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        self.scan
            .denies()
            .iter()
            .find(|deny| deny.covers_path(&path))
            .map(|deny| deny.spelling.as_str())
    }

    /// How many ACL entries AppContainer needs: one for every file and
    /// folder that stays readable. This reads all ranges again.
    pub(crate) fn acl_writes(&self, limits: ScanLimits) -> Result<usize, ScanError> {
        let mut count = 0;
        for grant in &self.grants {
            if let (None, Place::Found { path, .. }) = (grant.withheld(), &grant.place) {
                count += count_objects(&self.scan, std::slice::from_ref(path), limits)?;
            }
        }
        Ok(count)
    }

    /// About how many bytes the rules of the paths take in a macOS profile.
    #[cfg(unix)]
    fn profile_bytes(&self) -> Option<usize> {
        // `(allow file-read* file-map-executable (subpath ""))` and the like.
        const RULE: usize = 64;
        let found = |grant: &FileGrant| match &grant.place {
            Place::Found { path, .. } => Some(path.clone()),
            Place::Missing => None,
        };
        let writable: Vec<PathBuf> = self
            .grants
            .iter()
            .filter(|grant| grant.access == FsAccess::ReadWrite)
            .filter_map(found)
            .collect();
        let denied = super::sbpl_deny::deny_rules(&self.scan, &writable).ok()?;
        let allowed: usize = self
            .grants
            .iter()
            .filter_map(found)
            .map(|path| path.as_os_str().len() + RULE)
            .sum();
        Some(denied.len() + allowed)
    }

    #[cfg(not(unix))]
    fn profile_bytes(&self) -> Option<usize> {
        None
    }

    /// How many rules Landlock needs. Counted without merging equal ones.
    pub(crate) fn landlock_rules(&self) -> usize {
        self.grants
            .iter()
            .map(|grant| match &grant.place {
                Place::Found {
                    coverage: Coverage::Whole,
                    ..
                } => 1,
                Place::Found {
                    coverage: Coverage::Pieces(pieces),
                    ..
                } => pieces.len(),
                _ => 0,
            })
            .sum()
    }

    #[cfg_attr(target_os = "macos", allow(dead_code))]
    pub(crate) fn too_many(&self, what: &str, count: usize, limit: usize) -> String {
        let mut folders: Vec<(PathBuf, usize)> = self
            .scan
            .split_folders()
            .into_iter()
            .map(|(path, count)| (path.to_path_buf(), count))
            .collect();
        folders.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
        folders.truncate(3);
        format!(
            "the worker needs {count} {what}, more than the limit of {limit}; allow a smaller \
             range, or move what is denied out of the folders with the most entries: {}",
            busiest_text(&folders)
        )
    }

    /// What the scan left out or could not look at.
    pub(crate) fn notes(&self) -> Vec<ProcessGrant> {
        let mut out = Vec::new();
        let mut note = |kind, places: Vec<String>, state, reason: &str| {
            let rest = places.len().saturating_sub(NAMED_PLACES);
            for (index, name) in places.into_iter().take(NAMED_PLACES).enumerate() {
                let mut reason = reason.to_string();
                if rest > 0 && index + 1 == NAMED_PLACES {
                    reason.push_str(&format!("; {rest} more like it"));
                }
                out.push(ProcessGrant {
                    subject: GrantSubject::Rule { kind, name },
                    origin: GrantOrigin::Runtime,
                    state,
                    reason: Some(reason),
                });
            }
        };
        let names = |paths: &std::collections::BTreeSet<PathBuf>| {
            paths.iter().map(|p| p.display().to_string()).collect()
        };
        let scan = &self.scan;
        note(
            "fs_excluded",
            names(&scan.excluded),
            ControlState::Skipped,
            "left out of the allowed range: the folder cannot be listed, but the server could \
             still open files in it",
        );
        note(
            "fs_foreign",
            names(&scan.foreign),
            ControlState::Planned,
            "not inspected: another user's folder this user cannot enter; if its mode changes, \
             a denied place in it becomes readable",
        );
        note(
            "fs_unverified",
            names(&scan.unverified),
            ControlState::Skipped,
            "a denied folder that cannot be read: hard links to files in it are not detected",
        );
        note(
            "fs_kernel",
            names(&scan.kernel),
            ControlState::Planned,
            "a wildcard deny is not kept in this kernel folder",
        );
        note(
            "fs_denied_target",
            scan.link_targets
                .iter()
                .map(|(link, target)| format!("{} -> {}", link.display(), target.display()))
                .collect(),
            ControlState::Skipped,
            "the target of a denied link is denied too",
        );
        out
    }

    /// Tell the operator what the scan could not check.
    fn warn(&self, policy: &Policy) {
        for grant in &self.grants {
            if let Some(reason) = grant.withheld() {
                tracing::warn!("no access to '{}': {reason}", grant.spelling);
            }
        }
        if let Some(text) = unconfirmed_denies(policy) {
            tracing::warn!("{text}");
        }
        for (paths, what) in [
            (
                &self.scan.excluded,
                "cannot be listed and is left out of the allowed range",
            ),
            (
                &self.scan.unverified,
                "is denied but cannot be read, so hard links into it are not detected",
            ),
        ] {
            for path in paths.iter().take(NAMED_PLACES) {
                tracing::warn!("'{}' {what}", path.display());
            }
        }
    }
}

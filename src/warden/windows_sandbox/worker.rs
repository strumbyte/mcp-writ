//! File permissions of a version 4 worker as ACL entries.
//!
//! Entries only add access. A folder that leads to a denied place therefore
//! gets no entry its content inherits: each thing found in it does, and the
//! folder itself may only be listed.

use std::path::{Path, PathBuf};

use crate::enforcement::{ControlState, FsAccess, GrantOrigin, GrantSubject, ProcessGrant};
use crate::error::{SandboxStage, WardenError};
use crate::policy::Policy;
use crate::policy::isolation::carve::{Coverage, Piece, PieceKind, ScanLimits};
use crate::warden::worker_files::{self, MAX_ACL_WRITES, Place, WorkerFiles};

use super::super::windows_profile::{
    ContainerSids, GrantKey, GrantNote, PackageAccess, capabilities_for_policy, lpac_enabled,
    package_access, usable_by_user,
};
use super::{AppContainerSandbox, WinApply};

/// One path of the policy, or the private temporary folder.
pub(in crate::warden) struct WorkerGrant {
    path: PathBuf,
    access: FsAccess,
    /// `None` grants the whole range.
    pieces: Option<Vec<Piece>>,
    /// Only one process may use the place.
    own: bool,
}

impl WorkerGrant {
    /// A folder of one process.
    pub(super) fn own(path: PathBuf, access: FsAccess) -> Self {
        Self {
            path,
            access,
            pieces: None,
            own: true,
        }
    }

    pub(super) fn path(&self) -> &PathBuf {
        &self.path
    }

    /// Write the entries. Returns what the report should say about a range
    /// granted piece by piece, and whether every piece got its entry. A
    /// failed entry leaves its place closed.
    pub(super) fn apply(
        &self,
        sandbox: &mut AppContainerSandbox,
    ) -> Result<GrantNote, WardenError> {
        let siblings = match sandbox.siblings.clone() {
            Some(siblings) if !self.own => siblings,
            _ => return self.write(sandbox),
        };
        let key = GrantKey {
            path: self.path.clone(),
            access: self.access,
            pieces: self.pieces.clone(),
        };
        sandbox.use_shared_grant(&siblings, key, |entries| self.write(entries))
    }

    fn write(&self, sandbox: &mut AppContainerSandbox) -> Result<GrantNote, WardenError> {
        let Some(pieces) = &self.pieces else {
            let kind = if self.path.is_dir() {
                PieceKind::Tree
            } else {
                PieceKind::File
            };
            sandbox.grant_worker_object(&self.path, kind, None, self.access)?;
            return Ok(None);
        };
        let mut changed = 0;
        let mut failed: Option<(usize, String)> = None;
        for piece in pieces {
            match sandbox.grant_worker_object(
                &piece.path,
                piece.kind,
                Some(piece.identity),
                self.access,
            ) {
                Ok(()) => {}
                Err(WardenError::ScannedPathChanged { .. }) => changed += 1,
                // The approved object is another one now.
                Err(
                    e @ WardenError::SandboxSetup {
                        stage: SandboxStage::Policy,
                        ..
                    },
                ) => return Err(e),
                Err(e) => failed.get_or_insert_with(|| (0, e.to_string())).0 += 1,
            }
        }
        let reason = worker_files::pieces_reason(&self.path, pieces, changed);
        match failed {
            None => Ok(Some((reason, changed == 0))),
            Some((count, first)) => Err(WardenError::sandbox_setup(
                SandboxStage::Apply,
                format!("{reason}; {count} of them failed, first: {first}"),
            )),
        }
    }
}

/// Why `path` would not stay closed to a process with these SIDs that must
/// not have any of `closed`, if so.
fn open_place(path: &Path, sids: &ContainerSids, closed: PackageAccess) -> Option<String> {
    match package_access(path, sids) {
        Ok(access) if !access.overlaps(closed) => None,
        Ok(_) => Some(
            "is open to every AppContainer by its own permissions (ALL APPLICATION PACKAGES), or \
             to every one that may use the network, which a policy cannot take away; change its \
             permissions, or use --windows-mechanism psec"
                .to_string(),
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && !usable_by_user(path) => None,
        Err(e) => Some(format!(
            "may be open to every AppContainer: its permissions cannot be read: {e}"
        )),
    }
}

/// Resolve and scan the files of a worker, and refuse what entries that only
/// add access cannot keep closed.
pub(in crate::warden) fn prepare(
    policy: &Policy,
    tmpdir: Option<&Path>,
) -> Result<WorkerFiles, WardenError> {
    let refuse = |detail: String| WardenError::sandbox_setup(SandboxStage::Policy, detail);
    let files = worker_files::prepare(policy, &[], ScanLimits::default())?;
    if let Some(tmp) = tmpdir
        && let Some(deny) = files.denial_of(tmp)
    {
        return Err(refuse(format!(
            "the deny '{deny}' covers '{}', the private temporary folder",
            tmp.display()
        )));
    }
    let writes = files
        .acl_writes(ScanLimits::default())
        .map_err(|e| WardenError::sandbox_setup(SandboxStage::Prepare, e.to_string()))?;
    if writes > MAX_ACL_WRITES {
        return Err(WardenError::sandbox_setup(
            SandboxStage::Prepare,
            files.too_many("ACL entries", writes, MAX_ACL_WRITES),
        ));
    }
    let sids = ContainerSids::new(lpac_enabled(), &capabilities_for_policy(policy))?;
    // Below a denied folder too: a file there can have permissions of its own.
    let mut open = None;
    let unlisted = files
        .scan
        .each_denied(ScanLimits::default(), |path| {
            if open.is_none() {
                open = open_place(path, &sids, PackageAccess::ALL)
                    .map(|problem| (path.to_path_buf(), problem));
            }
        })
        .map_err(|e| WardenError::sandbox_setup(SandboxStage::Prepare, e.to_string()))?;
    // Outside the allowed ranges this is reported, see `intents`: a deny
    // written there as a precaution should not stop every launch.
    let hidden = || {
        let folder = unlisted.into_iter().find(|folder| {
            files.grants.iter().any(|grant| {
                matches!(&grant.place, Place::Found { path, .. } if folder.starts_with(path))
            })
        })?;
        let problem = "cannot be listed, so it may hold a file that is open to every AppContainer \
                       by its own permissions; allow a range without it, make it readable, or use \
                       --windows-mechanism psec";
        Some((folder, problem.to_string()))
    };
    if let Some((path, problem)) = open.or_else(hidden) {
        return Err(refuse(format!(
            "'{}', denied by '{}', {problem}",
            path.display(),
            files.denial_of(&path).unwrap_or_default()
        )));
    }
    Ok(files)
}

/// Check every process of a server before the first one starts, and refuse
/// what one of them could use although the policy allows it only to another.
pub(in crate::warden) fn siblings_refusal(workers: &[(&str, &Policy)]) -> Option<String> {
    let named = |name: &str, detail: String| format!("worker '{name}': {detail}");
    let mut all = Vec::new();
    for (name, policy) in workers {
        match prepare(policy, None) {
            Ok(files) => all.push((*name, files)),
            Err(e) => return Some(named(name, e.to_string())),
        }
    }
    // Of the capabilities of all of them, though each could have fewer.
    let mut capabilities: Vec<_> = workers
        .iter()
        .flat_map(|(_, policy)| capabilities_for_policy(policy))
        .collect();
    capabilities.sort_unstable();
    capabilities.dedup();
    let sids = match ContainerSids::new(lpac_enabled(), &capabilities) {
        Ok(sids) => sids,
        Err(e) => return Some(e.to_string()),
    };
    let may = |files: &WorkerFiles, path: &Path| {
        let given = files.grants.iter().filter(|g| g.withheld().is_none());
        let access = given.filter_map(|grant| match &grant.place {
            Place::Found { path: root, .. } if files.scan.reaches(root, path) => {
                Some(needed(grant.access))
            }
            _ => None,
        });
        access.fold(PackageAccess::NONE, PackageAccess::and)
    };
    let others = |at: usize| {
        let others = all
            .iter()
            .enumerate()
            .filter(move |(other, _)| *other != at);
        others.map(|(_, (_, files))| files)
    };
    // The access to `path` that some process other than `at` must not have:
    // any, or what only `at` gets.
    let closed = |at: usize, given: PackageAccess, path: &Path| {
        let closed = others(at).map(|files| match may(files, path) {
            PackageAccess::NONE => PackageAccess::ALL,
            access => given.without(access),
        });
        closed.fold(PackageAccess::NONE, PackageAccess::and)
    };
    let nothing = |access: PackageAccess| access == PackageAccess::NONE;
    for (at, (name, files)) in all.iter().enumerate() {
        for grant in files.grants.iter().filter(|g| g.withheld().is_none()) {
            let Place::Found { path, .. } = &grant.place else {
                continue;
            };
            let closed = |path: &Path| closed(at, needed(grant.access), path);
            // What holds here holds below it, except in what was taken out of
            // the range of another process.
            let taken_out = |files: &WorkerFiles| {
                let mut folders = files.scan.excluded.iter();
                folders.any(|folder| folder.starts_with(path))
            };
            if nothing(closed(path)) && !others(at).any(taken_out) {
                continue;
            }
            let mut open = None;
            let unlisted = files
                .scan
                .each_allowed(path, ScanLimits::default(), |path| {
                    let closed = closed(path);
                    if open.is_none() && !nothing(closed) {
                        open = open_place(path, &sids, closed)
                            .map(|problem| (path.to_owned(), problem));
                    }
                });
            let hidden = match unlisted {
                Ok(folders) => folders.into_iter().find(|folder| !nothing(closed(folder))),
                Err(e) => return Some(named(name, e.to_string())),
            };
            let hidden = hidden.map(|folder| {
                let problem = "cannot be listed, so it may hold a file that is open to every \
                               AppContainer by its own permissions";
                (folder, problem.to_string())
            });
            if let Some((place, problem)) = open.or(hidden) {
                return Some(named(
                    name,
                    format!(
                        "'{}', which not every process of the server may use this way, {problem}; \
                         allowing it in 'runtime' or using 'workers \"shared\"' also avoids this",
                        place.display()
                    ),
                ));
            }
        }
    }
    None
}

fn needed(access: FsAccess) -> PackageAccess {
    PackageAccess::READ.and(match access {
        FsAccess::ReadWrite => PackageAccess::WRITE,
        FsAccess::Execute => PackageAccess::EXECUTE,
        FsAccess::Read | FsAccess::Traverse => PackageAccess::NONE,
    })
}

pub(super) fn intents(files: &WorkerFiles) -> Vec<(ProcessGrant, Option<WinApply>)> {
    let mut out = Vec::new();
    for grant in &files.grants {
        let mut push = |state, reason, apply| {
            let subject = GrantSubject::FsPath {
                path: grant.spelling.clone(),
                access: grant.access,
            };
            let record = ProcessGrant {
                subject,
                origin: GrantOrigin::Policy,
                state,
                reason,
            };
            out.push((record, apply));
        };
        if let Some(reason) = grant.withheld() {
            push(ControlState::Skipped, Some(reason.to_string()), None);
            continue;
        }
        let Place::Found { path, coverage } = &grant.place else {
            continue;
        };
        let (reason, pieces) = match coverage {
            Coverage::Nothing => continue,
            Coverage::Whole => (None, None),
            Coverage::Pieces(pieces) => (
                Some(worker_files::pieces_reason(path, pieces, 0)),
                Some(pieces.clone()),
            ),
        };
        push(
            ControlState::Planned,
            reason,
            Some(WinApply::Worker(WorkerGrant {
                path: path.clone(),
                access: grant.access,
                pieces,
                own: false,
            })),
        );
    }
    out.extend(files.notes().into_iter().map(|mut note| {
        if let (
            GrantSubject::Rule {
                kind: "fs_unverified",
                ..
            },
            Some(reason),
        ) = (&note.subject, &mut note.reason)
        {
            reason.push_str(", nor files that their own permissions open to every AppContainer");
        }
        (note, None)
    }));
    out
}

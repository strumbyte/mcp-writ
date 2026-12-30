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

use super::super::windows_profile::{lpac_enabled, open_to_packages};
use super::{AppContainerSandbox, WinApply};

/// One path of the policy, or the private temporary folder.
pub(in crate::warden) struct WorkerGrant {
    path: PathBuf,
    access: FsAccess,
    /// `None` grants the whole range.
    pieces: Option<Vec<Piece>>,
}

impl WorkerGrant {
    pub(super) fn whole(path: PathBuf, access: FsAccess) -> Self {
        Self {
            path,
            access,
            pieces: None,
        }
    }

    pub(super) fn path(&self) -> &PathBuf {
        &self.path
    }

    /// Write the entries. Returns what the report should say about a range
    /// granted piece by piece. A failed entry leaves its place closed.
    pub(super) fn apply(
        &self,
        sandbox: &mut AppContainerSandbox,
    ) -> Result<Option<String>, WardenError> {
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
            None => Ok(Some(reason)),
            Some((count, first)) => Err(WardenError::sandbox_setup(
                SandboxStage::Apply,
                format!("{reason}; {count} of them failed, first: {first}"),
            )),
        }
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
    for place in &files.scan.denied {
        let denied = &files.scan.denies()[place.deny].spelling;
        match open_to_packages(&place.path, lpac_enabled()) {
            Ok(false) => {}
            Ok(true) => {
                return Err(refuse(format!(
                    "'{}', denied by '{denied}', is open to every AppContainer by its own \
                     permissions (ALL APPLICATION PACKAGES), which a policy cannot take away; \
                     change its permissions, or use --windows-mechanism psec",
                    place.path.display()
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            // Whoever may not even read the permissions is not its owner.
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => tracing::warn!(
                "cannot check whether '{}', denied by '{denied}', is open to every AppContainer: \
                 {e}",
                place.path.display()
            ),
            Err(e) => {
                return Err(refuse(format!(
                    "cannot read the permissions of '{}', denied by '{denied}': {e}",
                    place.path.display()
                )));
            }
        }
    }
    Ok(files)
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
            })),
        );
    }
    out.extend(files.notes().into_iter().map(|note| (note, None)));
    out
}

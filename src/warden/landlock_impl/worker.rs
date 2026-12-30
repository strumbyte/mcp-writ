//! File rules of a version 4 worker.
//!
//! The policy passed in holds the sum for one worker and no tools. A
//! folder that leads to a denied place gets no rule for its whole range:
//! every entry found in it does, and the folder itself may only be listed.

use std::collections::HashSet;
use std::path::PathBuf;

use landlock::{ABI, AccessFs, BitFlags, RulesetCreated, RulesetCreatedAttr};

use super::{fs_grant, open_discovery_object, open_landlock_path, path_beneath};
use crate::enforcement::{ControlState, FsAccess, GrantOrigin, ProcessGrant};
use crate::error::{SandboxStage, WardenError};
use crate::policy::Policy;
use crate::policy::isolation::carve::{Coverage, Piece, PieceKind, ScanLimits};
use crate::warden::worker_files::{self, MAX_LANDLOCK_RULES, Place, WorkerFiles};

/// `read` and `write` leave out `Execute`: only `mode="exec"` starts
/// programs.
fn rights(access: FsAccess) -> BitFlags<AccessFs> {
    let read = AccessFs::from_read(ABI::V3);
    match access {
        FsAccess::Execute => read,
        FsAccess::ReadWrite => {
            (read & !BitFlags::from(AccessFs::Execute)) | AccessFs::from_write(ABI::V3)
        }
        FsAccess::Read | FsAccess::Traverse => read & !BitFlags::from(AccessFs::Execute),
    }
}

fn failed(what: &str, e: impl std::fmt::Display) -> WardenError {
    WardenError::sandbox_setup(
        SandboxStage::Prepare,
        format!("Landlock: failed to add a rule for '{what}': {e}"),
    )
}

pub(super) fn add_file_rules(
    ruleset: RulesetCreated,
    policy: &Policy,
    grants: &mut Vec<ProcessGrant>,
) -> Result<RulesetCreated, WardenError> {
    let files = worker_files::prepare(policy, &[], ScanLimits::default())?;
    add_prepared(ruleset, policy, &files, grants)
}

/// The second half of [`add_file_rules`]. The scan is over; what it found
/// may have changed since.
pub(super) fn add_prepared(
    mut ruleset: RulesetCreated,
    policy: &Policy,
    files: &WorkerFiles,
    grants: &mut Vec<ProcessGrant>,
) -> Result<RulesetCreated, WardenError> {
    let rules = files.landlock_rules();
    if rules > MAX_LANDLOCK_RULES {
        return Err(WardenError::sandbox_setup(
            SandboxStage::Prepare,
            files.too_many("Landlock rules", rules, MAX_LANDLOCK_RULES),
        ));
    }
    let bindings = policy.grant_bindings.as_deref();
    let mut added: HashSet<(PathBuf, FsAccess)> = HashSet::new();
    for grant in &files.grants {
        let spelling = grant.spelling.as_str();
        let record = |state, reason: Option<String>| {
            fs_grant(spelling, grant.access, GrantOrigin::Policy, state, reason)
        };
        let (path, coverage) = match &grant.place {
            Place::Missing => {
                tracing::warn!("Landlock: skipping '{spelling}': it does not exist");
                grants.push(record(
                    ControlState::Skipped,
                    Some("does not exist".to_string()),
                ));
                continue;
            }
            Place::Found { path, coverage } => (path, coverage),
        };
        match coverage {
            Coverage::Nothing => {
                grants.push(record(
                    ControlState::Skipped,
                    Some("denied, or its content cannot be inspected".to_string()),
                ));
            }
            Coverage::Whole => {
                let (fd, resolved) =
                    open_landlock_path(bindings, spelling).map_err(|e| failed(spelling, e))?;
                ruleset = ruleset
                    .add_rule(path_beneath(fd, rights(grant.access))?)
                    .map_err(|e| failed(spelling, e))?;
                grants.push(record(
                    ControlState::Planned,
                    super::grant_reason(spelling, &resolved),
                ));
            }
            Coverage::Pieces(pieces) => {
                let mut changed = 0;
                for piece in pieces {
                    let Piece {
                        path,
                        identity,
                        kind,
                    } = piece;
                    let access = match kind {
                        PieceKind::List => FsAccess::Traverse,
                        PieceKind::Tree | PieceKind::File => grant.access,
                    };
                    if !added.insert((path.clone(), access)) {
                        continue;
                    }
                    let directory = *kind != PieceKind::File;
                    let fd = match open_discovery_object(path, directory, Some(*identity)) {
                        Ok(fd) => fd,
                        // Whatever has this name now was not looked at.
                        Err(WardenError::ScannedPathChanged { .. }) => {
                            changed += 1;
                            continue;
                        }
                        Err(e) => return Err(e),
                    };
                    let rights = match kind {
                        PieceKind::List => AccessFs::ReadDir.into(),
                        PieceKind::Tree | PieceKind::File => rights(access),
                    };
                    ruleset = ruleset
                        .add_rule(path_beneath(fd, rights)?)
                        .map_err(|e| failed(&path.display().to_string(), e))?;
                }
                grants.push(record(
                    ControlState::Planned,
                    Some(worker_files::pieces_reason(path, pieces, changed)),
                ));
            }
        }
    }
    grants.extend(files.notes());
    Ok(ruleset)
}

#[cfg(test)]
mod tests;

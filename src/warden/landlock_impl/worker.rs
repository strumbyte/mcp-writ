//! File rules of a version 4 worker.
//!
//! The policy passed in holds the sum for one worker and no tools. A
//! folder that leads to a denied place gets no rule for its whole range:
//! every entry found in it does, and the folder itself may only be listed.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

use landlock::{
    ABI, Access as _, AccessFs, BitFlags, PathBeneath, Ruleset, RulesetAttr, RulesetCreated,
    RulesetCreatedAttr,
};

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

/// The deny of `policy` that covers `path`, as it is written.
pub(super) fn denial_of(policy: &Policy, path: &Path) -> Result<Option<String>, WardenError> {
    let denies = worker_files::denies(policy)
        .map_err(|e| WardenError::sandbox_setup(SandboxStage::Policy, e))?;
    if denies.is_empty() {
        return Ok(None);
    }
    let places = names_of(path)?;
    let covering = denies
        .into_iter()
        .find(|deny| places.iter().any(|place| deny.covers_path(place)));
    Ok(covering.map(|deny| deny.spelling))
}

/// Every name of the file at `path` that the links on the way give it, and
/// these links. A denied link denies what it leads to.
fn names_of(path: &Path) -> Result<Vec<PathBuf>, WardenError> {
    let mut way = Way {
        passed: Vec::new(),
        links: 0,
    };
    let Some(mut names) = way.follow(Vec::new(), path) else {
        return Err(WardenError::sandbox_setup(
            SandboxStage::Prepare,
            format!(
                "'{}' leads through too many links to compare it with the denied paths",
                path.display()
            ),
        ));
    };
    names.append(&mut way.passed);
    Ok(names)
}

struct Way {
    /// The links it led through, by all their names.
    passed: Vec<PathBuf>,
    links: usize,
}

impl Way {
    /// As many as the kernel follows.
    const LINKS: usize = 40;
    /// Each link can double the names.
    const NAMES: usize = 1024;

    /// The names of what `path` is, seen from the folder with the names `at`.
    /// `None` if there are too many.
    fn follow(&mut self, mut at: Vec<PathBuf>, path: &Path) -> Option<Vec<PathBuf>> {
        for part in path.components() {
            match part {
                Component::RootDir => at = vec![PathBuf::from("/")],
                Component::ParentDir => {
                    // The folder above a link is not above what it leads to.
                    at.retain(|name| std::fs::read_link(name).is_err());
                    for name in &mut at {
                        name.pop();
                    }
                }
                Component::Normal(entry) => {
                    let folder = at.clone();
                    for name in &mut at {
                        name.push(entry);
                    }
                    let target = at.first().and_then(|name| std::fs::read_link(name).ok());
                    // The kernel opens nothing behind more links than that.
                    if let Some(target) = target.filter(|_| self.links < Self::LINKS) {
                        self.links += 1;
                        self.passed.extend(at.iter().cloned());
                        at.extend(self.follow(folder, &target)?);
                    }
                }
                Component::CurDir | Component::Prefix(_) => {}
            }
            at.sort();
            at.dedup();
            if at.len() > Self::NAMES {
                return None;
            }
        }
        Some(at)
    }
}

/// Whether [`add_file_rules`] could add its rules, without the cost of
/// adding them: of a folder granted entry by entry, only one entry on each
/// filesystem is tried. The launch itself tries them all.
pub(in crate::warden) fn check_file_rules(policy: &Policy) -> Result<(), WardenError> {
    let files = worker_files::prepare(policy, &[], ScanLimits::default())?;
    let ruleset = Ruleset::default()
        .handle_access(AccessFs::from_all(ABI::V3))
        .and_then(|ruleset| ruleset.create())
        .map_err(|e| failed("a check", e))?;
    add(ruleset, policy, &files, &mut Vec::new(), true).map(|_| ())
}

/// The second half of [`add_file_rules`]. The scan is over; what it found
/// may have changed since.
pub(super) fn add_prepared(
    ruleset: RulesetCreated,
    policy: &Policy,
    files: &WorkerFiles,
    grants: &mut Vec<ProcessGrant>,
) -> Result<RulesetCreated, WardenError> {
    add(ruleset, policy, files, grants, false)
}

fn add(
    mut ruleset: RulesetCreated,
    policy: &Policy,
    files: &WorkerFiles,
    grants: &mut Vec<ProcessGrant>,
    sample: bool,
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
    // The filesystems Landlock was found to work on.
    let mut devices: HashSet<u64> = HashSet::new();
    for grant in &files.grants {
        let spelling = grant.spelling.as_str();
        let record = |state, reason: Option<String>| {
            fs_grant(spelling, grant.access, GrantOrigin::Policy, state, reason)
        };
        if let Some(reason) = grant.withheld() {
            grants.push(record(ControlState::Skipped, Some(reason.to_string())));
            continue;
        }
        let Place::Found { path, coverage } = &grant.place else {
            continue;
        };
        match coverage {
            Coverage::Nothing => {}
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
                    if sample && devices.contains(&piece.identity.device) {
                        continue;
                    }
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
                    // Asked once for each filesystem: there can be many entries.
                    let rule = if devices.contains(&identity.device) {
                        let file = AccessFs::from_file(ABI::V9);
                        PathBeneath::new(fd, if directory { rights } else { rights & file })
                    } else {
                        path_beneath(fd, rights)?
                    };
                    devices.insert(identity.device);
                    ruleset = ruleset
                        .add_rule(rule)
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

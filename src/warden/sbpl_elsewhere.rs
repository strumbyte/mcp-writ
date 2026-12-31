//! What a macOS process must not read although it lies in a range that every
//! process gets without asking: the places that only other processes of the
//! same server are allowed.
//!
//! Such a range, the folder of the server's code for example, is read-only,
//! so only a place inside one needs a rule. Everything else stays closed by
//! default.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::sbpl_deny::{CLOSED, place_filter};
use crate::error::{SandboxStage, WardenError};
use crate::execution::TargetOs;
use crate::policy::isolation::carve::pattern::DenyPattern;
use crate::policy::isolation::carve::{Scan, ScanError, ScanLimits};
use crate::policy::validator::covers_or_same_for;

/// The ranges of a process, links resolved.
pub(crate) struct Ranges<'a> {
    /// What the policy allows it.
    pub(crate) own: &'a [String],
    /// Read by every process: the system's folders, which a place that
    /// holds one of them cannot close.
    pub(crate) system: &'a [&'a str],
    /// Added at launch for the code of the server.
    pub(crate) added: &'a [String],
    /// The program, its script and the folders of its code.
    pub(crate) server: &'a [String],
}

/// A place to close, with its spelling in the policy.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ClosedPlace {
    pub(crate) spelling: String,
    pub(crate) path: String,
}

fn covers(outer: &str, inner: &str) -> bool {
    covers_or_same_for(outer, inner, TargetOs::MacOs)
}

/// Which of the places `elsewhere` (spelling and path) have to be closed. An
/// error where the server could not start without one of them.
pub(crate) fn closed_places(
    elsewhere: &BTreeMap<String, String>,
    ranges: &Ranges<'_>,
) -> Result<Vec<ClosedPlace>, WardenError> {
    let mut out = Vec::new();
    for (spelling, path) in elsewhere {
        let allowed = |inner: &str| ranges.own.iter().any(|own| covers(own, inner));
        if allowed(path) {
            continue;
        }
        let kept: Vec<_> = ranges.system.iter().filter(|s| covers(path, s)).collect();
        if let Some(code) = ranges.server.iter().find(|code| {
            covers(path, code) && !allowed(code) && !kept.iter().any(|s| covers(s, code))
        }) {
            return Err(WardenError::sandbox_setup(
                SandboxStage::Policy,
                format!(
                    "'{spelling}' is allowed to another process of the server only, but every \
                     process needs '{code}' in it to run the server; allow the folder of the \
                     server's code in 'runtime' with mode=\"exec\", or keep the data elsewhere"
                ),
            ));
        }
        let system = ranges.system.iter().copied();
        let mut open = system.chain(ranges.added.iter().map(String::as_str));
        if kept.is_empty() && open.any(|range| covers(range, path)) {
            out.push(ClosedPlace {
                spelling: spelling.clone(),
                path: path.clone(),
            });
        }
    }
    Ok(out)
}

/// The rules that close `places`, followed by those of `allowed`, each with
/// its path, that lie in one of them: the last matching rule wins.
pub(crate) fn rules(
    places: &[ClosedPlace],
    allowed: &[(String, String)],
) -> Result<String, WardenError> {
    let mut out = String::new();
    for place in places {
        let deny = DenyPattern::new(&place.spelling, &place.path, TargetOs::MacOs)
            .map_err(|e| WardenError::sandbox_setup(SandboxStage::Policy, e))?;
        out.push_str(&format!("(deny {CLOSED} {})\n", place_filter(&deny)?));
    }
    for (path, rule) in allowed {
        if places.iter().any(|place| covers(&place.path, path)) {
            out.push_str(rule);
        }
    }
    Ok(out)
}

/// Refuse when a file in one of `places` has another name, a hard link, that
/// the process can read in what it is `allowed`, each with its rule. Returns
/// the folders in `places` that could not be searched. The folders of the
/// system are left out: only the administrator can put a name there.
pub(crate) fn refuse_second_names(
    scan: &Scan,
    places: &[ClosedPlace],
    allowed: &[(String, String)],
    limits: ScanLimits,
) -> Result<BTreeSet<PathBuf>, WardenError> {
    if places.is_empty() {
        return Ok(BTreeSet::new());
    }
    let in_place = |path: &str| places.iter().any(|place| covers(&place.path, path));
    // What `rules` allows again.
    let again: Vec<&str> = allowed
        .iter()
        .map(|(path, _)| path.as_str())
        .filter(|path| in_place(path))
        .collect();
    // A folder that holds such a place is not closed as a whole.
    let closed = |path: &Path| {
        let path = crate::pathutil::to_match_string(path);
        in_place(&path)
            && !again
                .iter()
                .any(|open| covers(open, &path) || covers(&path, open))
    };
    let ranges: Vec<PathBuf> = allowed.iter().map(|(path, _)| path.into()).collect();
    let files = places.iter().map(|place| PathBuf::from(&place.path));
    scan.refuse_names_outside(files, &ranges, &closed, limits)
        .map_err(|e| {
            let what = match e {
                ScanError::HardLink { denied, alias } => format!(
                    "'{}' is allowed to another process of the server only, but can also be read \
                     as '{}', a hard link that this process reaches; remove the link, or deny \
                     that name to the tools of this process",
                    denied.display(),
                    alias.display()
                ),
                e => format!("looking for hard links to what only other processes may use: {e}"),
            };
            WardenError::sandbox_setup(SandboxStage::Policy, what)
        })
}

#[cfg(test)]
mod tests;

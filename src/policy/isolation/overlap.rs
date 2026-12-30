//! Path comparison for grants, and the check for arguments that are meant
//! to be read-only but can reach a place the worker may write.

use std::cell::RefCell;
use std::collections::HashMap;

use crate::execution::{ExecutionSubstrate, ExecutionTarget, TargetOs};
use crate::policy::validator::{DenyNames, covers_or_same_for, deny_can_match_below, deny_covers};
use crate::policy::{FsToolPolicy, ToolPolicy};

use super::{ArgumentScope, PathAccess};

/// A write to `/dev/null` changes nothing, so it is never an overlap.
pub(super) const NULL_DEVICE: &str = "/dev/null";

/// Whether the version 4 deny `deny` includes all that `rule`, an allow or
/// another deny, spells.
pub(super) fn rule_denied_by(rule: &str, deny: &str, os: TargetOs) -> bool {
    deny_covers(deny, rule, os, DenyNames::PartialOfRule)
}

/// Compares grant spellings for one target.
///
/// When the workload runs on this machine the comparison also follows
/// links, and an overlap in either the resolved or the spelled form
/// counts. For another target only the spelling is known.
pub struct PathSpace {
    os: TargetOs,
    resolves: bool,
    forms: RefCell<HashMap<String, Vec<String>>>,
}

impl PathSpace {
    pub fn new(target: &ExecutionTarget) -> Self {
        Self {
            os: target.workload_os,
            resolves: target.substrate == ExecutionSubstrate::Native
                && target.workload_os == TargetOs::host(),
            forms: RefCell::default(),
        }
    }

    /// Spelling-only comparison under `os`.
    pub fn lexical(os: TargetOs) -> Self {
        Self {
            os,
            resolves: false,
            forms: RefCell::default(),
        }
    }

    pub fn os(&self) -> TargetOs {
        self.os
    }

    /// Whether links were followed.
    pub fn resolves(&self) -> bool {
        self.resolves
    }

    /// The comparable forms of a path: resolved, then as spelled.
    fn forms(&self, spelling: &str) -> Vec<String> {
        if !self.resolves {
            return vec![spelling.to_string()];
        }
        self.forms
            .borrow_mut()
            .entry(spelling.to_string())
            .or_insert_with(|| match crate::fsoverlap::grant_spellings(spelling) {
                Some((resolved, lexical)) => vec![
                    crate::pathutil::to_match_string(&resolved),
                    crate::pathutil::to_match_string(&lexical),
                ],
                None => vec![spelling.to_string(); 2],
            })
            .clone()
    }

    /// [`forms`](Self::forms) of a deny pattern: only the part before the
    /// first wildcard names a place, the rest stays a pattern.
    fn deny_forms(&self, deny: &str) -> Vec<String> {
        if !self.resolves {
            return vec![deny.to_string()];
        }
        let backslash = self.os.separates_backslash();
        let separator = |c: char| c == '/' || (c == '\\' && backslash);
        let Some(start) = crate::pathutil::first_wildcard_name(deny, backslash) else {
            return self.forms(deny);
        };
        let (place, pattern) = deny.split_at(start);
        if place.is_empty() {
            // Not tied to a place: the spelling stands for both.
            return vec![deny.to_string(); 2];
        }
        let place = match place.trim_end_matches(separator) {
            "" => "/",
            trimmed => trimmed,
        };
        self.forms(place)
            .iter()
            .map(|form| format!("{}/{pattern}", form.trim_end_matches('/')))
            .collect()
    }

    /// The parts both grants reach, one per form in which they overlap.
    fn intersections(&self, a: &str, b: &str) -> Vec<String> {
        self.forms(a)
            .into_iter()
            .zip(self.forms(b))
            .filter_map(|(a, b)| {
                if covers_or_same_for(&a, &b, self.os) {
                    Some(b)
                } else if covers_or_same_for(&b, &a, self.os) {
                    Some(a)
                } else {
                    None
                }
            })
            .collect()
    }

    pub fn overlaps(&self, a: &str, b: &str) -> bool {
        a != NULL_DEVICE && b != NULL_DEVICE && !self.intersections(a, b).is_empty()
    }

    /// Whether `outer` includes `inner`, in either form.
    pub fn covers(&self, outer: &str, inner: &str) -> bool {
        self.forms(outer)
            .iter()
            .zip(self.forms(inner))
            .any(|(outer, inner)| covers_or_same_for(outer, &inner, self.os))
    }

    /// Whether the deny pattern and the grant can name the same path, in
    /// either direction.
    pub fn deny_touches(&self, deny: &str, grant: &str) -> bool {
        self.deny_forms(deny)
            .iter()
            .zip(self.forms(grant))
            .any(|(deny, grant)| {
                let names = DenyNames::PartialOfRule;
                deny_covers(deny, &grant, self.os, names)
                    || deny_can_match_below(deny, &grant, self.os, names)
            })
    }

    /// The kernel folder a deny names something in, such as `/proc` for
    /// `/proc/*/environ`. The folder as a whole can be denied.
    pub(super) fn names_inside_kernel_dir(&self, deny: &str) -> Option<&'static str> {
        self.deny_forms(deny).iter().find_map(|form| {
            let mut place = form.as_str();
            while let Some(shorter) = place.strip_suffix("/**") {
                place = shorter;
            }
            let dir = super::carve::kernel_dir(place, self.os)?;
            (place.trim_end_matches('/') != dir).then_some(dir)
        })
    }

    /// Whether `denies` remove everything `read` and `write` share: the
    /// place itself, and with it everything below.
    fn removed(&self, read: &str, write: &str, denies: &[&str]) -> bool {
        self.intersections(read, write).iter().all(|shared| {
            let shared = shared
                .strip_suffix("/**")
                .or_else(|| shared.strip_suffix("\\**"))
                .unwrap_or(shared);
            denies.iter().any(|deny| {
                self.deny_forms(deny)
                    .iter()
                    .any(|deny| rule_denied_by(shared, deny, self.os))
            })
        })
    }
}

/// An argument that only has read permission, although the OS lets the
/// worker write to a place it may name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlapWarning {
    pub server: Option<String>,
    pub tool: String,
    /// `None` for the arguments without a rule of their own.
    pub argument: Option<String>,
    pub read: String,
    pub write: String,
    /// The tool that declared the writable path.
    pub writer: String,
}

impl OverlapWarning {
    pub fn message(&self) -> String {
        let argument = match &self.argument {
            Some(name) => format!("argument '{name}'"),
            None => "an argument without its own rule".to_string(),
        };
        let source = if self.writer == self.tool {
            "the same tool".to_string()
        } else {
            format!("tool '{}' in the same worker", self.writer)
        };
        let fix = match &self.argument {
            Some(name) => format!(
                "add 'deny \"{}\" argument=\"{name}\"' to refuse it there",
                self.write
            ),
            None => "name the argument on the rules to separate them".to_string(),
        };
        format!(
            "tool '{}': {argument} may read '{}', which overlaps '{}' that {source} may write; \
             the server can write to a file named there. To rule that out, {fix}",
            self.tool, self.read, self.write
        )
    }
}

/// The read-only arguments of `tool` that `writers` can still write to.
/// `writers` holds the tools of one worker, `tool` among them.
pub(super) fn read_only_arguments(
    space: &PathSpace,
    tool: &ToolPolicy,
    writers: &[&ToolPolicy],
) -> Vec<OverlapWarning> {
    let Some(fs) = &tool.fs else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (argument, reads) in read_only_sets(fs) {
        let mut denies: Vec<&str> = fs.denied_paths.iter().map(String::as_str).collect();
        denies.extend(
            fs.scoped
                .iter()
                .filter(|s| s.access == PathAccess::Deny && s.scope.name() == argument)
                .map(|s| s.path.as_str()),
        );
        for read in reads {
            // The tool's own paths first: a place both may write is the
            // tool's own doing.
            let own = writers.iter().filter(|w| w.name == tool.name);
            let others = writers.iter().filter(|w| w.name != tool.name);
            for writer in own.chain(others) {
                for write in writer.fs.iter().flat_map(FsToolPolicy::process_writes) {
                    if !space.overlaps(read, write) || space.removed(read, write, &denies) {
                        continue;
                    }
                    let warning = OverlapWarning {
                        server: tool.server.clone(),
                        tool: tool.name.clone(),
                        argument: argument.map(String::from),
                        read: read.to_string(),
                        write: write.clone(),
                        writer: writer.name.clone(),
                    };
                    let known = out.iter().any(|w: &OverlapWarning| {
                        w.argument == warning.argument
                            && w.read == warning.read
                            && w.write == warning.write
                    });
                    if !known {
                        out.push(warning);
                    }
                }
            }
        }
    }
    out
}

/// Per argument, the paths it may name — only for arguments whose every
/// allow is a read. The unnamed entry stands for all other arguments.
fn read_only_sets(fs: &FsToolPolicy) -> Vec<(Option<&str>, Vec<&str>)> {
    let mut names: Vec<&str> = fs.scoped.iter().filter_map(|s| s.scope.name()).collect();
    names.sort_unstable();
    names.dedup();
    let unnamed_reads: Vec<&str> = fs.read_only_paths.iter().map(String::as_str).collect();
    let unnamed_writes = fs.read_write_paths.iter().any(|p| p != NULL_DEVICE);
    let mut out = Vec::new();
    if !unnamed_writes && !unnamed_reads.is_empty() {
        out.push((None, unnamed_reads.clone()));
    }
    for name in names {
        let scope = ArgumentScope::Named(name.to_string());
        let allows: Vec<_> = fs
            .scoped
            .iter()
            .filter(|s| s.is_allow() && s.scope == scope)
            .collect();
        let only_reads = allows
            .iter()
            .all(|s| s.access == PathAccess::Read || s.path == NULL_DEVICE);
        if allows.is_empty() {
            // Only denies: the argument keeps the unnamed allows.
            if !unnamed_writes && !unnamed_reads.is_empty() {
                out.push((Some(name), unnamed_reads.clone()));
            }
        } else if only_reads {
            out.push((Some(name), allows.iter().map(|s| s.path.as_str()).collect()));
        }
    }
    out
}

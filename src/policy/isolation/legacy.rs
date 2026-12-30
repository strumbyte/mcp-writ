//! What a version 1-3 policy grants beyond what a tool declares. Those
//! versions run every tool of a server in one process; nothing here
//! changes a decision, it only says so.

use std::path::Path;

use crate::execution::TargetOs;
use crate::policy::provenance::{LoadWarning, LoadWarningKind};
use crate::policy::{Policy, ToolPolicy};

use super::overlap::{NULL_DEVICE, PathSpace};

/// How many tool names one warning spells out.
const NAMED_TOOLS: usize = 5;

/// A tool whose declared path is worth a warning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnionFinding<'a> {
    pub tool: &'a ToolPolicy,
    pub path: &'a str,
    pub detail: UnionDetail<'a>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnionDetail<'a> {
    /// The tool's allow also reaches `tools`, which do not declare it.
    Shared {
        mode: &'static str,
        tools: Vec<&'a str>,
    },
    /// `defaults` lets the process write where the tool only reads.
    Writable { by: &'a str },
}

impl UnionFinding<'_> {
    fn message(&self) -> String {
        let (tool, path) = (&self.tool.name, self.path);
        match &self.detail {
            UnionDetail::Shared { mode, tools } => format!(
                "tool '{tool}' allows {mode} on '{path}', and the OS grants it to the whole \
                 server process, so tools that do not declare it can use it too: {}",
                name_list(tools)
            ),
            UnionDetail::Writable { by } => format!(
                "tool '{tool}' declares '{path}' as mode=\"read\", but 'defaults.filesystem' \
                 lets the whole server process write '{by}'"
            ),
        }
    }
}

pub fn union_findings(policy: &Policy, os: TargetOs) -> Vec<UnionFinding<'_>> {
    if policy.uses_isolation() {
        return Vec::new();
    }
    let space = PathSpace::lexical(os);
    let tools: Vec<&ToolPolicy> = policy.tools.iter().filter(|t| t.allowed).collect();
    let mut out = Vec::new();
    for tool in &tools {
        let Some(fs) = tool.fs.as_ref().filter(|_| tool.fs_explicit) else {
            continue;
        };
        let modes = [
            ("read", &fs.read_only_paths),
            ("write", &fs.read_write_paths),
        ];
        // Only Linux hands a tool's paths to the OS in these versions.
        let granted = modes.into_iter().filter(|_| os == TargetOs::Linux);
        for (mode, paths) in granted {
            for path in paths.iter().filter(|p| *p != NULL_DEVICE) {
                let gaining: Vec<&str> = tools
                    .iter()
                    .filter(|t| t.server == tool.server && t.name != tool.name)
                    .filter(|t| !declares(policy, t, path, mode == "write", os))
                    .map(|t| t.name.as_str())
                    .collect();
                if !gaining.is_empty() {
                    out.push(UnionFinding {
                        tool,
                        path,
                        detail: UnionDetail::Shared {
                            mode,
                            tools: gaining,
                        },
                    });
                }
            }
        }
        // Inherited defaults come as a whole. If one is missing for any
        // other reason than a deny, the tool replaced them and every path
        // is its own declaration.
        let defaults = policy.fs.read_only.iter().chain(&policy.fs.read_write);
        let inherits = defaults
            .filter(|p| {
                let mut denies = fs.denied_paths.iter();
                !denies.any(|d| crate::policy::validator::deny_pattern_covers(d, p))
            })
            .all(|p| fs.allowed_paths.contains(p));
        for path in &fs.read_only_paths {
            if inherits && policy.fs.read_only.contains(path) {
                continue;
            }
            let writable = policy.fs.read_write.iter();
            for by in writable.filter(|write| space.overlaps(path, write)) {
                out.push(UnionFinding {
                    tool,
                    path,
                    detail: UnionDetail::Writable { by },
                });
            }
        }
    }
    out
}

pub fn union_warnings(policy: &Policy, file: &Path, os: TargetOs) -> Vec<LoadWarning> {
    union_findings(policy, os)
        .iter()
        .map(|finding| {
            let tool = finding.tool;
            let (file, line) = super::tool_origin(policy, tool.server.as_deref(), &tool.name, file);
            LoadWarning {
                kind: LoadWarningKind::ToolUnion,
                file,
                line,
                message: finding.message(),
            }
        })
        .collect()
}

/// Whether `tool` itself, or the defaults every tool runs under, already
/// includes the grant.
fn declares(policy: &Policy, tool: &ToolPolicy, path: &str, write: bool, os: TargetOs) -> bool {
    let covers = |list: &[String]| {
        list.iter()
            .any(|grant| crate::policy::validator::covers_or_same_for(grant, path, os))
    };
    let own = tool.fs.as_ref();
    let writes =
        covers(&policy.fs.read_write) || own.is_some_and(|fs| covers(&fs.read_write_paths));
    if write {
        return writes;
    }
    writes
        || covers(&policy.fs.read_only)
        || covers(&policy.fs.executable)
        || own.is_some_and(|fs| covers(&fs.read_only_paths) || covers(&fs.allowed_paths))
}

fn name_list(names: &[&str]) -> String {
    let shown = names.len().min(NAMED_TOOLS);
    let mut out = names[..shown]
        .iter()
        .map(|n| format!("'{n}'"))
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > shown {
        out.push_str(&format!(" and {} more", names.len() - shown));
    }
    out
}

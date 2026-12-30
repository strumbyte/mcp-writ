//! Finds the `allow` paths a `deny` leaves without effect.
//!
//! Deny wins, so such an allow disappears while the documents are parsed
//! and merged. This reads the declarations themselves, which still name
//! the line of both rules. Rules a tool takes from a `profile` are left
//! out.

use std::path::{Path, PathBuf};

use kdl::{KdlDocument, KdlNode};

use super::overlay::node_line;
use crate::execution::TargetOs;
use crate::policy::isolation::ISOLATION_VERSION;
use crate::policy::provenance::{LoadWarning, LoadWarningKind};
use crate::policy::validator::{DenyNames, deny_covers};

/// Where a rule is declared. `None` is wider than any name.
#[derive(Clone, PartialEq, Eq)]
struct Scope {
    server: Option<String>,
    tool: Option<String>,
}

impl Scope {
    fn contains(&self, other: &Self) -> bool {
        let wider = |a: &Option<String>, b: &Option<String>| a.is_none() || a == b;
        wider(&self.server, &other.server) && wider(&self.tool, &other.tool)
    }
}

struct Rule {
    scope: Scope,
    path: String,
    /// How the version of its document reads the names of a deny.
    names: DenyNames,
    file: PathBuf,
    line: Option<u32>,
}

/// The path rules of one load, in the order they are composed.
#[derive(Default)]
pub(super) struct PathRules {
    allows: Vec<Rule>,
    denies: Vec<Rule>,
    /// Blocks that do not take over the allows of wider ones.
    alone: Vec<Scope>,
}

fn children<'a>(node: &'a KdlNode, name: &'a str) -> impl Iterator<Item = &'a KdlNode> {
    node.children()
        .into_iter()
        .flat_map(|c| c.nodes())
        .filter(move |n| n.name().value() == name)
}

impl PathRules {
    /// Read one document and its `when` blocks for `env`. `version` selects
    /// how its allow lists compose.
    pub(super) fn read(
        &mut self,
        doc: &KdlDocument,
        env: &str,
        file: &Path,
        content: &str,
        version: u32,
    ) {
        self.read_nodes(doc, file, content, version);
        for node in doc.nodes().iter().filter(|n| n.name().value() == "when") {
            if node.get("environment").and_then(|v| v.as_string()) == Some(env)
                && let Some(children) = node.children()
            {
                self.read_nodes(children, file, content, version);
            }
        }
    }

    fn read_nodes(&mut self, doc: &KdlDocument, file: &Path, content: &str, version: u32) {
        let mut block = |node: &KdlNode, server: Option<&str>, tool: Option<&str>| {
            let scope = Scope {
                server: server.map(str::to_string),
                tool: tool.map(str::to_string),
            };
            for fs in children(node, "filesystem") {
                self.read_block(fs, &scope, file, content, version);
            }
        };
        for node in doc.nodes() {
            match node.name().value() {
                "defaults" | "runtime" => block(node, None, None),
                "server" => {
                    let server = node.get(0).and_then(|v| v.as_string()).unwrap_or_default();
                    for name in ["server-defaults", "runtime"] {
                        children(node, name).for_each(|n| block(n, Some(server), None));
                    }
                    for tool in children(node, "tool") {
                        let name = tool.get(0).and_then(|v| v.as_string()).unwrap_or_default();
                        block(tool, Some(server), Some(name));
                    }
                }
                _ => {}
            }
        }
    }

    fn read_block(
        &mut self,
        fs: &KdlNode,
        scope: &Scope,
        file: &Path,
        content: &str,
        version: u32,
    ) {
        let names = if version < ISOLATION_VERSION {
            DenyNames::Whole
        } else {
            DenyNames::PartialOfRule
        };
        let rules = |name| {
            children(fs, name).filter_map(|node| {
                Some(Rule {
                    scope: scope.clone(),
                    path: node.get(0)?.as_string()?.to_string(),
                    names,
                    file: file.to_path_buf(),
                    line: node_line(content, node),
                })
            })
        };
        let replace = if version < 3 {
            children(fs, "allow").next().is_some()
        } else {
            fs.get("replace").and_then(|v| v.as_bool()) == Some(true)
        };
        if replace {
            self.allows.retain(|rule| rule.scope != *scope);
            // From version 4 on, a tool is never without what `runtime` allows.
            if version < ISOLATION_VERSION || scope.tool.is_none() {
                self.alone.push(scope.clone());
            }
        }
        self.allows.extend(rules("allow"));
        // A deny for one argument takes nothing away from the others.
        self.denies.extend(
            children(fs, "deny")
                .zip(rules("deny"))
                .filter(|(node, _)| node.get("argument").is_none())
                .map(|(_, rule)| rule),
        );
    }

    /// One warning for each allow, naming the first deny that covers it.
    pub(super) fn warnings(&self) -> Vec<LoadWarning> {
        let mut out: Vec<LoadWarning> = Vec::new();
        for allow in &self.allows {
            let cancels = |deny: &&Rule| {
                let applies = deny.scope.contains(&allow.scope)
                    || (allow.scope.contains(&deny.scope)
                        && !self
                            .alone
                            .iter()
                            .any(|s| *s != allow.scope && s.contains(&deny.scope)));
                applies && deny_covers(&deny.path, &allow.path, TargetOs::host(), deny.names)
            };
            let everywhere = |deny: &&Rule| deny.scope.contains(&allow.scope);
            let mut found: Vec<&Rule> = self.denies.iter().filter(cancels).collect();
            // A deny of the same reach says it all.
            if let Some(whole) = found.iter().copied().find(|d| everywhere(d)) {
                found = vec![whole];
            }
            for deny in found {
                let place = match (&deny.scope.tool, everywhere(&deny)) {
                    (Some(tool), false) => format!(" for tool '{tool}'"),
                    (None, false) => format!(
                        " for server '{}'",
                        deny.scope.server.as_deref().unwrap_or_default()
                    ),
                    _ => String::new(),
                };
                let line = deny.line.map(|l| format!(":{l}")).unwrap_or_default();
                let warning = LoadWarning {
                    kind: LoadWarningKind::CancelledAllow,
                    file: allow.file.clone(),
                    line: allow.line,
                    message: format!(
                        "allow \"{}\" has no effect{place}: deny \"{}\" at {}{line} covers it",
                        allow.path,
                        deny.path,
                        deny.file.display()
                    ),
                };
                if !out.contains(&warning) {
                    out.push(warning);
                }
            }
        }
        out
    }
}

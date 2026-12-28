//! Name-resolution records shared by the Python and JS/TS source analyzers.
//!
//! A sink scan alone can only report what it recognizes. These records carry
//! the other half: every module-level name a handler can reach, so a name that
//! resolves to nothing the analyzer understands marks the tool incomplete
//! instead of disappearing.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::Range;

use crate::legislator::heuristics::Permission;

/// What an imported name stands for: `from os import path as p` binds `p` to
/// module `os`, members `["path"]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ImportTarget {
    pub(crate) module: String,
    pub(crate) members: Vec<String>,
}

impl ImportTarget {
    pub(crate) fn new(module: impl Into<String>, members: Vec<String>) -> Self {
        Self {
            module: module.into(),
            members,
        }
    }

    pub(crate) fn with_members(&self, extra: &[String]) -> Self {
        let mut members = self.members.clone();
        members.extend_from_slice(extra);
        Self::new(self.module.clone(), members)
    }

    pub(crate) fn dotted(&self) -> String {
        let mut out = self.module.clone();
        for m in &self.members {
            out.push('.');
            out.push_str(m);
        }
        out
    }
}

/// Member name standing for an access that is not a plain literal name
/// (`fs[op]`, a nested destructuring pattern). No table lists it, so it always
/// classifies as unresolved.
pub(crate) const COMPUTED_MEMBER: &str = "[computed]";

/// One identifier read in a code unit, with the literal member chain after it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct NameRef {
    pub(crate) root: String,
    pub(crate) members: Vec<String>,
    /// The name is called, constructed, or has a member read — as opposed to a
    /// bare mention such as a type annotation or a plain argument.
    pub(crate) used: bool,
}

impl NameRef {
    pub(crate) fn dotted(&self) -> String {
        ImportTarget::new(self.root.clone(), self.members.clone()).dotted()
    }
}

/// Everything one code unit refers to.
#[derive(Debug, Clone, Default)]
pub(crate) struct UnitRefs {
    /// Ordered, so names sharing a root are adjacent and warnings are stable.
    pub(crate) names: BTreeSet<NameRef>,
    /// Names bound inside the unit: parameters, assignments, loop variables.
    pub(crate) locals: HashSet<String>,
    /// Names bound only in a scope inside the unit (a comprehension, a lambda,
    /// a nested function): elsewhere in the unit they still mean the file's
    /// own definition, if there is one.
    pub(crate) nested_locals: HashSet<String>,
    /// Modules loaded inline with a literal specifier (`require("fs").rm`).
    pub(crate) modules: Vec<ImportTarget>,
    /// Capabilities proven by a method name alone (`p.read_text()`).
    pub(crate) perms: Vec<Permission>,
    /// Constructs with no resolvable target.
    pub(crate) unresolved: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnitKind {
    /// A whole class: every method and its base-class list are scanned, so
    /// `self.x` / `this.x` inside it is covered.
    Class,
    /// The right-hand side of a variable declaration or assignment.
    Initializer,
}

#[derive(Debug, Clone)]
pub(crate) struct CodeUnit {
    pub(crate) range: Range<usize>,
    pub(crate) kind: UnitKind,
    /// Visible from any function in the file: declared at top level, or
    /// assigned to such a name from elsewhere.
    pub(crate) file_visible: bool,
}

/// Names a file defines outside its function table.
#[derive(Debug, Default)]
pub(crate) struct FileScope {
    pub(crate) imports: HashMap<String, Vec<ImportTarget>>,
    pub(crate) units: Vec<CodeUnit>,
    pub(crate) units_by_name: HashMap<String, Vec<usize>>,
    /// A cap or the work budget stopped collection — later declarations were
    /// never seen, so no lookup in this scope proves anything.
    pub(crate) truncated: bool,
}

/// Declarations hold ranges, not copies, so this only bounds table size.
const MAX_SCOPE_DECLARATIONS: usize = 65_536;
/// Different modules one name may be imported from (`try: import a as x` /
/// `except ImportError: import b as x`).
const MAX_TARGETS_PER_NAME: usize = 16;

impl FileScope {
    fn has_room(&mut self) -> bool {
        if self.units.len() + self.imports.len() >= MAX_SCOPE_DECLARATIONS {
            self.truncated = true;
        }
        !self.truncated
    }

    pub(crate) fn add_import(&mut self, name: String, target: ImportTarget) {
        if !self.has_room() {
            return;
        }
        let targets = self.imports.entry(name).or_default();
        if targets.contains(&target) {
            return;
        }
        if targets.len() >= MAX_TARGETS_PER_NAME {
            self.truncated = true;
            return;
        }
        targets.push(target);
    }

    pub(crate) fn add_unit(&mut self, names: Vec<String>, unit: CodeUnit) {
        if names.is_empty() || !self.has_room() {
            return;
        }
        let idx = self.units.len();
        self.units.push(unit);
        for name in names {
            self.units_by_name.entry(name).or_default().push(idx);
        }
    }

    /// Units `name` can refer to: the file-visible ones, or — for a closure
    /// variable of an enclosing function — the nested ones.
    pub(crate) fn lookup_units(&self, name: &str) -> Vec<usize> {
        let Some(all) = self.units_by_name.get(name) else {
            return Vec::new();
        };
        let visible: Vec<usize> = all
            .iter()
            .copied()
            .filter(|&i| self.units[i].file_visible)
            .collect();
        if visible.is_empty() {
            all.clone()
        } else {
            visible
        }
    }
}

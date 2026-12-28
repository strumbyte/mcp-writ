//! Name-resolution records shared by the Python and JS/TS source analyzers.
//!
//! A sink scan alone can only report what it recognizes. These records carry
//! the other half: every module-level name a handler can reach, so a name that
//! resolves to nothing the analyzer understands marks the tool incomplete
//! instead of disappearing.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use crate::legislator::heuristics::Permission;
use crate::legislator::source_bind::SourceFunction;

/// What an imported name stands for: `from os import path as p` binds `p` to
/// module `os`, members `["path"]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ImportTarget<'a> {
    pub(crate) module: &'a str,
    pub(crate) members: Vec<&'a str>,
}

impl<'a> ImportTarget<'a> {
    pub(crate) fn new(module: &'a str, members: Vec<&'a str>) -> Self {
        Self { module, members }
    }

    pub(crate) fn with_members(&self, extra: &[&'a str]) -> Self {
        Self::new(self.module, [&self.members, extra].concat())
    }

    pub(crate) fn dotted(&self) -> String {
        dotted(self.module, &self.members)
    }
}

/// Member name standing for an access that is not a plain literal name
/// (`fs[op]`, a nested destructuring pattern). No table lists it, so it always
/// classifies as unresolved.
pub(crate) const COMPUTED_MEMBER: &str = "[computed]";

/// Last member of a module, or of a part of it, that `const name = …` receives:
/// what is done with it is seen at each use of that name.
pub(crate) const DECLARED_MODULE: &str = "[module]";

/// One identifier read in a code unit, with the literal member chain after it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct NameRef<'a> {
    pub(crate) root: &'a str,
    pub(crate) members: Vec<&'a str>,
    /// The name is called, constructed, or has a member read — as opposed to a
    /// bare mention such as a type annotation or a plain argument.
    pub(crate) used: bool,
}

impl NameRef<'_> {
    pub(crate) fn dotted(&self) -> String {
        dotted(self.root, &self.members)
    }
}

fn dotted(root: &str, members: &[&str]) -> String {
    let mut out =
        String::with_capacity(root.len() + members.iter().map(|m| m.len() + 1).sum::<usize>());
    out.push_str(root);
    for member in members.iter().filter(|m| **m != DECLARED_MODULE) {
        out.push('.');
        out.push_str(member);
    }
    out
}

/// Everything one code unit refers to. Lists may repeat an entry.
#[derive(Debug, Default)]
pub(crate) struct UnitRefs<'a> {
    pub(crate) names: Vec<NameRef<'a>>,
    /// Names bound inside the unit: parameters, assignments, loop variables.
    pub(crate) locals: Vec<&'a str>,
    /// Names bound only in a scope inside the unit (a comprehension, a lambda,
    /// a nested function): elsewhere in the unit they still mean the file's
    /// own definition, if there is one.
    pub(crate) nested_locals: Vec<&'a str>,
    /// Modules loaded inline with a literal specifier (`require("fs").rm`).
    pub(crate) modules: Vec<ImportTarget<'a>>,
    /// Capabilities proven by a method name alone (`p.read_text()`).
    pub(crate) perms: Vec<Permission>,
    /// Names in the parameters' type annotations.
    pub(crate) types: Vec<&'a str>,
    /// Dynamic code and deserialization, for review.
    pub(crate) risks: Vec<&'static str>,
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
    /// A value that a function writes into an object it did not create. Names
    /// that the file does not define are that function's variables.
    Stored,
}

#[derive(Debug, Clone)]
pub(crate) struct CodeUnit {
    pub(crate) range: Range<usize>,
    pub(crate) kind: UnitKind,
    /// Visible from any function in the file: declared at top level, or
    /// assigned to such a name from elsewhere.
    pub(crate) file_visible: bool,
}

/// `name = …` or `name.member = …`. With `only_if_defined`, a name that the
/// file defines nowhere is left alone: it is a function's own variable, or a
/// builtin that keeps its meaning.
pub(crate) struct Write<'a> {
    pub(crate) name: &'a str,
    pub(crate) only_if_defined: bool,
    pub(crate) unit: CodeUnit,
}

/// What a file gives one name.
#[derive(Debug, Default)]
pub(crate) struct Definitions<'a> {
    pub(crate) imports: Vec<ImportTarget<'a>>,
    /// Indices into [`FileScope::functions`].
    pub(crate) functions: Vec<usize>,
    /// Indices into [`FileScope::units`].
    pub(crate) units: Vec<usize>,
    /// Units assigned to `self.name` in Python.
    pub(crate) attributes: Vec<usize>,
    /// Declared at file level, even if no value is given there.
    file_declared: bool,
    /// A TypeScript type: whatever is read from the name runs nothing.
    pub(crate) type_only: bool,
}

/// Everything a file defines.
#[derive(Debug, Default)]
pub(crate) struct FileScope<'a> {
    pub(crate) functions: &'a [SourceFunction],
    pub(crate) units: Vec<CodeUnit>,
    names: HashMap<&'a str, Definitions<'a>>,
    imports: usize,
    /// Where a declaration's value names a module, as in `const x = fs`.
    pub(crate) declared_modules: HashSet<usize>,
    /// A cap or the work budget stopped collection — later declarations were
    /// never seen, so no lookup in this scope proves anything.
    pub(crate) truncated: bool,
}

/// Declarations hold ranges, not copies, so this only bounds table size.
const MAX_SCOPE_DECLARATIONS: usize = 65_536;
/// Different modules one name may be imported from (`try: import a as x` /
/// `except ImportError: import b as x`).
const MAX_TARGETS_PER_NAME: usize = 16;

impl<'a> FileScope<'a> {
    pub(crate) fn new(functions: &'a [SourceFunction]) -> Self {
        let mut scope = Self {
            functions,
            ..Self::default()
        };
        for (idx, f) in functions.iter().enumerate() {
            scope.names.entry(&f.name).or_default().functions.push(idx);
        }
        scope
    }

    pub(crate) fn get(&self, name: &str) -> Option<&Definitions<'a>> {
        self.names.get(name)
    }

    /// The modules `name` is imported from; empty if it is not.
    pub(crate) fn imports_of(&self, name: &str) -> &[ImportTarget<'a>] {
        self.get(name).map_or(&[], |d| &d.imports)
    }

    fn has_room(&mut self) -> bool {
        if self.units.len() + self.imports >= MAX_SCOPE_DECLARATIONS {
            self.truncated = true;
        }
        !self.truncated
    }

    pub(crate) fn add_import(&mut self, name: &'a str, target: ImportTarget<'a>) {
        if !self.has_room() {
            return;
        }
        let targets = &mut self.names.entry(name).or_default().imports;
        if targets.contains(&target) {
            return;
        }
        if targets.len() >= MAX_TARGETS_PER_NAME {
            self.truncated = true;
            return;
        }
        targets.push(target);
        self.imports += 1;
    }

    pub(crate) fn add_type(&mut self, name: &'a str) {
        self.names.entry(name).or_default().type_only = true;
    }

    /// `let name;` at file level, whatever is assigned to it later.
    pub(crate) fn declare_at_file_level(&mut self, name: &'a str) {
        self.names.entry(name).or_default().file_declared = true;
    }

    /// Add what the file assigns to, or writes into, names declared elsewhere.
    pub(crate) fn add_writes(&mut self, writes: Vec<Write<'a>>) {
        // Judged first, so that one write does not make the next file-level.
        let of_file: Vec<Option<bool>> = writes
            .iter()
            .map(|w| self.get(w.name).map(|d| self.file_level(d)))
            .collect();
        for (mut write, of_file) in writes.into_iter().zip(of_file) {
            if write.only_if_defined && of_file.is_none() {
                continue;
            }
            write.unit.file_visible |= of_file.unwrap_or(false);
            self.add_unit(&[write.name], write.unit);
        }
    }

    pub(crate) fn add_unit(&mut self, names: &[&'a str], unit: CodeUnit) {
        self.add_attribute_unit(names, &[], unit);
    }

    /// Add code reached by the plain `names` and as `self.name` by the
    /// `attributes`.
    pub(crate) fn add_attribute_unit(
        &mut self,
        names: &[&'a str],
        attributes: &[&'a str],
        unit: CodeUnit,
    ) {
        if (names.is_empty() && attributes.is_empty()) || !self.has_room() {
            return;
        }
        let idx = self.units.len();
        self.units.push(unit);
        for name in names {
            self.names.entry(name).or_default().units.push(idx);
        }
        for name in attributes {
            self.names.entry(name).or_default().attributes.push(idx);
        }
    }

    /// `global name`: what any function assigns to it is file-level.
    pub(crate) fn make_global(&mut self, name: &str) {
        for &idx in self.names.get(name).map_or(&[][..], |d| &d.units) {
            self.units[idx].file_visible = true;
        }
    }

    /// Whether the name is defined at file level, other than by import.
    pub(crate) fn file_level(&self, defined: &Definitions<'_>) -> bool {
        defined
            .functions
            .iter()
            .any(|&i| self.functions[i].top_level)
            || defined.units.iter().any(|&i| self.units[i].file_visible)
            || defined.file_declared
    }

    /// Function definitions the name can refer to: a file-level one shadows
    /// same-named helpers nested in unrelated functions.
    pub(crate) fn functions_of(&self, defined: &Definitions<'_>) -> Vec<usize> {
        preferred(&defined.functions, |i| self.functions[i].top_level)
    }

    /// Units the name can refer to: the file-visible ones, or — for a closure
    /// variable of an enclosing function — the nested ones.
    pub(crate) fn units_of(&self, defined: &Definitions<'_>) -> Vec<usize> {
        preferred(&defined.units, |i| self.units[i].file_visible)
    }
}

/// The entries of `all` that are `first`, or all if none is.
fn preferred(all: &[usize], first: impl Fn(usize) -> bool) -> Vec<usize> {
    let chosen: Vec<usize> = all.iter().copied().filter(|&i| first(i)).collect();
    if chosen.is_empty() {
        all.to_vec()
    } else {
        chosen
    }
}

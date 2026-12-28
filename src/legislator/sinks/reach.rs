//! Everything a handler can reach inside its own file.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use super::names::{Reach, is_reflective, js_global, js_import, python_builtin, python_import};
use super::python::scan_python_sinks;
use super::{merge_perms, push_perm, push_risk, scan_js_sinks};
use crate::legislator::heuristics::Permission;
use crate::legislator::js_bind::{ChildProcessBindings, js_unit_refs};
use crate::legislator::py_bind::python_unit_refs;
use crate::legislator::refs::{FileScope, NameRef, UnitKind, UnitRefs};
use crate::legislator::source_bind::{FunctionFlavor, InterpreterKind, SourceFunction};

/// Cumulative scan work budget (bytes scanned) for one source analysis:
/// bindings × reachable code would otherwise multiply attacker-sized bodies
/// into quadratic work. Exhaustion marks the affected tools incomplete.
pub(super) const MAX_SCAN_WORK_BYTES: u64 = 256 * 1024 * 1024;

/// Charges for visiting an already-scanned unit from one more tool, and for
/// following each of its edges.
const VISIT_COST: usize = 64;
const EDGE_COST: usize = 16;

/// How many unresolved names are kept per unit, and spelled out in a warning.
const MAX_KEPT_UNRESOLVED: usize = 32;
const MAX_NAMED_UNRESOLVED: usize = 5;
const MAX_NAME_CHARS: usize = 60;

pub(super) struct ScanCache {
    /// Scan results keyed by text *identity* — `(data pointer, len, flavor)` —
    /// never by content: handler bodies are `Rc<str>` shared between bindings
    /// and the function table, and initializers are slices of the one source,
    /// so equal pointers with equal lengths are the same text. Hashing the
    /// text itself would do attacker-sized work outside the budget.
    pub(super) bodies: HashMap<(usize, usize, FunctionFlavor), Rc<UnitScan>>,
    /// Bytes of scanning left before the analysis declares itself partial.
    pub(super) work_left: u64,
}

impl ScanCache {
    pub(super) fn new() -> Self {
        Self {
            bodies: HashMap::new(),
            work_left: MAX_SCAN_WORK_BYTES,
        }
    }

    /// Spend `n` bytes of scan work; returns false once the budget is gone —
    /// the caller marks *its own* tool incomplete rather than treating the
    /// partial result as proven.
    fn spend(&mut self, n: usize) -> bool {
        crate::legislator::js_bind::spend_scan_work(&mut self.work_left, n)
    }
}

/// File-level facts every handler scan shares.
pub(super) struct FileContext<'a> {
    pub(super) language: InterpreterKind,
    pub(super) source: &'a str,
    pub(super) functions: &'a [SourceFunction],
    functions_by_name: HashMap<&'a str, Vec<usize>>,
    pub(super) scope: &'a FileScope,
    pub(super) cp_bindings: Option<&'a Rc<ChildProcessBindings>>,
}

impl<'a> FileContext<'a> {
    pub(super) fn new(
        language: InterpreterKind,
        source: &'a str,
        functions: &'a [SourceFunction],
        scope: &'a FileScope,
        cp_bindings: Option<&'a Rc<ChildProcessBindings>>,
    ) -> Self {
        let mut functions_by_name: HashMap<&str, Vec<usize>> = HashMap::new();
        for (idx, f) in functions.iter().enumerate() {
            functions_by_name.entry(&f.name).or_default().push(idx);
        }
        Self {
            language,
            source,
            functions,
            functions_by_name,
            scope,
            cp_bindings,
        }
    }

    /// Whether the file defines `name` at file level, other than by import.
    fn defines(&self, name: &str) -> bool {
        self.functions_by_name
            .get(name)
            .is_some_and(|all| all.iter().any(|&i| self.functions[i].top_level))
            || self
                .scope
                .units_by_name
                .get(name)
                .is_some_and(|all| all.iter().any(|&i| self.scope.units[i].file_visible))
    }

    /// Function definitions `name` can refer to: a file-level one shadows
    /// same-named helpers nested in unrelated functions.
    fn functions_named(&self, name: &str) -> Vec<usize> {
        let Some(all) = self.functions_by_name.get(name) else {
            return Vec::new();
        };
        let top: Vec<usize> = all
            .iter()
            .copied()
            .filter(|&i| self.functions[i].top_level)
            .collect();
        if top.is_empty() { all.clone() } else { top }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum UnitId {
    Function(usize),
    /// Index into [`FileScope::units`].
    Declaration(usize),
}

/// One piece of code, scanned on its own.
#[derive(Default)]
pub(super) struct UnitScan {
    perms: Vec<Permission>,
    risks: Vec<String>,
    /// A `child_process` receiver carried a member access the analyzer could
    /// not resolve.
    dynamic_cp: bool,
    /// `child_process` is mentioned; the tool is only proven if the binding
    /// analysis turned that into an exec capability.
    mentions_cp: bool,
    /// File-local code this unit refers to.
    next: Vec<UnitId>,
    /// Names the analyzer cannot account for.
    unresolved: BTreeSet<String>,
}

/// A handler plus everything it reaches.
#[derive(Default)]
pub(super) struct ToolScan {
    pub(super) perms: Vec<Permission>,
    pub(super) risks: Vec<String>,
    pub(super) dynamic_cp: bool,
    /// The work budget ran out before every reachable unit was scanned.
    pub(super) hit_limit: bool,
    pub(super) unresolved: Vec<String>,
}

impl ToolScan {
    /// `a, b, … and N more`, for the tool's warning.
    pub(super) fn unresolved_summary(&self) -> Option<String> {
        if self.unresolved.is_empty() {
            return None;
        }
        let shown: Vec<String> = self
            .unresolved
            .iter()
            .take(MAX_NAMED_UNRESOLVED)
            .map(|n| format!("`{n}`"))
            .collect();
        let more = if self.unresolved.len() > shown.len() {
            " and others"
        } else {
            ""
        };
        Some(format!(
            "cannot determine what {}{more} can do",
            shown.join(", ")
        ))
    }
}

pub(super) struct Handler<'a> {
    pub(super) body: &'a str,
    pub(super) params: &'a str,
    pub(super) flavor: FunctionFlavor,
    /// The registered name, when it did not resolve to a function body. The
    /// handler is then whatever this name refers to.
    pub(super) unresolved_name: Option<&'a str>,
}

/// Scan `handler` and, transitively, every same-file function, class, and
/// variable initializer it refers to.
pub(super) fn scan_handler(
    handler: &Handler<'_>,
    file: &FileContext<'_>,
    cache: &mut ScanCache,
) -> ToolScan {
    let mut tool = ToolScan::default();
    let mut seen = HashSet::new();
    let mut queue = Vec::new();
    let mut mentions_cp = false;
    let mut unresolved = BTreeSet::new();

    let root = match handler.unresolved_name {
        Some(name) => {
            let mut refs = UnitRefs::default();
            refs.names.insert(NameRef {
                root: name.to_string(),
                members: Vec::new(),
                used: true,
            });
            let mut scan = UnitScan::default();
            resolve(refs, None, file, &mut scan);
            Some(Rc::new(scan))
        }
        None => scan_unit(
            handler.body,
            handler.params,
            handler.flavor,
            None,
            file,
            cache,
        ),
    };
    let mut current = root;
    loop {
        let Some(unit) = current else {
            tool.hit_limit = true;
            break;
        };
        merge_perms(&mut tool.perms, unit.perms.clone());
        for r in &unit.risks {
            push_risk(&mut tool.risks, r);
        }
        tool.dynamic_cp |= unit.dynamic_cp;
        mentions_cp |= unit.mentions_cp;
        unresolved.extend(unit.unresolved.iter().cloned());
        queue.extend(unit.next.iter().copied().filter(|id| seen.insert(*id)));

        let Some(id) = queue.pop() else {
            break;
        };
        if !cache.spend(VISIT_COST + unit.next.len() * EDGE_COST) {
            tool.hit_limit = true;
            break;
        }
        current = match id {
            UnitId::Function(i) => {
                let f = &file.functions[i];
                scan_unit(&f.body, &f.params, f.function_flavor, None, file, cache)
            }
            UnitId::Declaration(i) => {
                let unit = &file.scope.units[i];
                let text = &file.source[unit.range.clone()];
                let flavor = if text.trim_start().starts_with("async") {
                    FunctionFlavor::ASYNC
                } else {
                    FunctionFlavor::NORMAL
                };
                scan_unit(text, "", flavor, Some(unit.kind), file, cache)
            }
        };
    }
    if mentions_cp && !tool.perms.contains(&Permission::ProcessExec) {
        unresolved.insert("child_process".to_string());
    }
    tool.unresolved = unresolved.into_iter().collect();
    tool
}

/// `None` when the budget cannot cover the text.
fn scan_unit(
    body: &str,
    params: &str,
    flavor: FunctionFlavor,
    kind: Option<UnitKind>,
    file: &FileContext<'_>,
    cache: &mut ScanCache,
) -> Option<Rc<UnitScan>> {
    let key = (body.as_ptr() as usize, body.len(), flavor);
    if let Some(hit) = cache.bodies.get(&key) {
        return Some(Rc::clone(hit));
    }
    // One charge for the sink scan, one for the reference scan. A result is
    // cached only when both ran, so a cache hit is always a full scan.
    if !cache.spend(body.len()) || !cache.spend(body.len() + params.len()) {
        return None;
    }
    let mut scan = UnitScan::default();
    let refs = match file.language {
        InterpreterKind::Python => {
            (scan.perms, scan.risks) = scan_python_sinks(body);
            python_unit_refs(body, params, kind)
        }
        InterpreterKind::Node | InterpreterKind::Npx => {
            let blanked = crate::legislator::js_bind::blank_inert_js(body, flavor);
            (scan.perms, scan.risks, scan.dynamic_cp) = scan_js_sinks(
                body,
                &blanked,
                file.cp_bindings,
                flavor,
                &mut cache.work_left,
            );
            js_unit_refs(body, &blanked, params, &mut cache.work_left)?
        }
    };
    resolve(refs, kind, file, &mut scan);
    let scan = Rc::new(scan);
    cache.bodies.insert(key, Rc::clone(&scan));
    Some(scan)
}

/// Attribute every name in `refs` to file-local code, a known capability, or
/// the unresolved list.
fn resolve(mut refs: UnitRefs, kind: Option<UnitKind>, file: &FileContext<'_>, out: &mut UnitScan) {
    merge_perms(&mut out.perms, std::mem::take(&mut refs.perms));
    for name in &refs.unresolved {
        push_unresolved(out, name);
    }
    for target in &refs.modules {
        apply_import(target, file.language, out);
    }
    // Names sharing a root are adjacent; follow each root's code once.
    let mut followed: Option<&str> = None;
    for name in &refs.names {
        if let Some(root) = resolve_name(name, &refs, kind, file, followed, out) {
            followed = Some(root);
        }
    }
    out.next.sort_unstable();
    out.next.dedup();
}

/// Returns the name's root when it refers to file-local code. `followed` is
/// the last root returned; its code is already in `out.next`.
fn resolve_name<'n>(
    name: &'n NameRef,
    refs: &UnitRefs,
    kind: Option<UnitKind>,
    file: &FileContext<'_>,
    followed: Option<&str>,
    out: &mut UnitScan,
) -> Option<&'n str> {
    let root = name.root.as_str();
    let python = file.language == InterpreterKind::Python;
    if (python && matches!(root, "self" | "cls")) || (!python && root == "this") {
        // A class or object literal is scanned whole, with everything its own
        // `this` can name; a lone method is not. (The Python reader drops
        // `self` inside a class itself.)
        if python || kind.is_none() {
            resolve_instance_member(name, file, out);
        }
        return None;
    }
    // An import is honoured even when the name also looks local: which one
    // wins depends on scoping this scanner does not model. In Python the file
    // may define the name too (`except ImportError: def loads…`).
    let imported = file.scope.imports.get(root);
    if let Some(targets) = imported {
        for target in targets {
            apply_import(&target.with_members(&name.members), file.language, out);
        }
        if !python || !file.defines(root) {
            return None;
        }
    }
    if python && name.members.iter().any(|m| m == "open") {
        push_unresolved(out, ".open()");
    }
    if imported.is_none() {
        let known = || {
            file.defines(root) || is_reflective(file.language, root) || {
                python && python_builtin(root) != Reach::Unknown
            }
        };
        if refs.locals.contains(root) || (refs.nested_locals.contains(root) && !known()) {
            return None;
        }
    }
    if followed == Some(root) {
        return followed.map(|_| root);
    }
    let functions = file.functions_named(root);
    let units = file.scope.lookup_units(root);
    if !functions.is_empty() || !units.is_empty() {
        out.next.extend(functions.into_iter().map(UnitId::Function));
        out.next.extend(units.into_iter().map(UnitId::Declaration));
        return Some(root);
    }
    let reach = if python {
        python_builtin(root)
    } else {
        js_global(root, &name.members)
    };
    // A bare mention of an undefined name (a type annotation, a value of an
    // enclosing function passed along) executes nothing by itself — unless
    // the name is a way to run code, which must not travel under an alias.
    if name.used {
        apply(reach, &name.dotted(), out);
    } else if is_reflective(file.language, root) {
        push_unresolved(out, root);
    } else if reach != Reach::Unknown {
        apply(reach, root, out);
    }
    None
}

/// `self.run()` in a method that is scanned on its own.
fn resolve_instance_member(name: &NameRef, file: &FileContext<'_>, out: &mut UnitScan) {
    let Some(member) = name.members.first() else {
        return;
    };
    let mut found = false;
    if file.language == InterpreterKind::Python {
        for &i in file
            .functions_by_name
            .get(member.as_str())
            .into_iter()
            .flatten()
        {
            if !file.functions[i].top_level {
                out.next.push(UnitId::Function(i));
                found = true;
            }
        }
        for i in file.scope.lookup_units(&format!("self.{member}")) {
            out.next.push(UnitId::Declaration(i));
            found = true;
        }
    }
    if !found {
        push_unresolved(out, &name.dotted());
    }
}

fn apply_import(
    target: &crate::legislator::refs::ImportTarget,
    language: InterpreterKind,
    out: &mut UnitScan,
) {
    let reach = match language {
        InterpreterKind::Python => python_import(target),
        InterpreterKind::Node | InterpreterKind::Npx => js_import(target),
    };
    apply(reach, &target.dotted(), out);
}

fn apply(reach: Reach, name: &str, out: &mut UnitScan) {
    match reach {
        Reach::Inert => {}
        Reach::Needs(perms) => {
            for p in perms {
                push_perm(&mut out.perms, p.clone());
            }
        }
        Reach::ChildProcess => out.mentions_cp = true,
        Reach::Unknown => push_unresolved(out, name),
    }
}

fn push_unresolved(out: &mut UnitScan, name: &str) {
    if out.unresolved.len() >= MAX_KEPT_UNRESOLVED {
        return;
    }
    let mut shown: String = name.chars().take(MAX_NAME_CHARS).collect();
    if shown.len() < name.len() {
        shown.push('…');
    }
    out.unresolved.insert(shown);
}

//! Everything a handler can reach inside its own file.

use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::Range;
use std::rc::Rc;

use super::names::{Reach, is_reflective, js_global, js_import, python_builtin, python_import};
use super::{merge, push_new, scan_js_sinks};
use crate::legislator::heuristics::Permission;
use crate::legislator::js_bind::{ChildProcessBindings, JsFile, js_unit_refs};
use crate::legislator::py_bind::{PyFile, python_unit_refs};
use crate::legislator::refs::{Definitions, FileScope, ImportTarget, NameRef, UnitKind, UnitRefs};
use crate::legislator::source_bind::FunctionFlavor;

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
    /// Scan results by where the code is: `(start, end, flavor)`. Hashing the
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

/// The file, as its language's reader left it.
#[derive(Clone, Copy)]
pub(super) enum Code<'a> {
    Python(&'a PyFile<'a>),
    Js {
        file: &'a JsFile<'a>,
        cp: &'a Rc<ChildProcessBindings>,
    },
}

/// File-level facts every handler scan shares.
pub(super) struct FileContext<'a> {
    pub(super) code: Code<'a>,
    pub(super) scope: &'a FileScope<'a>,
}

impl FileContext<'_> {
    fn is_python(&self) -> bool {
        matches!(self.code, Code::Python(_))
    }

    /// How a declaration's own code starts out: `async () => …`.
    fn declaration_flavor(&self, range: Range<usize>) -> FunctionFlavor {
        match self.code {
            Code::Js { file, .. } if file.scan[range.clone()].trim_start().starts_with("async") => {
                FunctionFlavor::ASYNC
            }
            _ => FunctionFlavor::NORMAL,
        }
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
    risks: Vec<&'static str>,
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
    pub(super) risks: Vec<&'static str>,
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
    pub(super) body: Range<usize>,
    pub(super) params: Range<usize>,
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
            refs.names.push(NameRef {
                root: name,
                members: Vec::new(),
                used: true,
            });
            let mut scan = UnitScan::default();
            resolve(refs, None, file, &mut scan);
            Some(Rc::new(scan))
        }
        None => scan_unit(
            handler.body.clone(),
            handler.params.clone(),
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
        merge(&mut tool.perms, &unit.perms);
        merge(&mut tool.risks, &unit.risks);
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
                let f = &file.scope.functions[i];
                let (body, params) = (f.body.clone(), f.params.clone());
                scan_unit(body, params, f.function_flavor, None, file, cache)
            }
            UnitId::Declaration(i) => {
                let unit = &file.scope.units[i];
                let flavor = file.declaration_flavor(unit.range.clone());
                scan_unit(
                    unit.range.clone(),
                    0..0,
                    flavor,
                    Some(unit.kind),
                    file,
                    cache,
                )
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
    body: Range<usize>,
    params: Range<usize>,
    flavor: FunctionFlavor,
    kind: Option<UnitKind>,
    file: &FileContext<'_>,
    cache: &mut ScanCache,
) -> Option<Rc<UnitScan>> {
    let key = (body.start, body.end, flavor);
    if let Some(hit) = cache.bodies.get(&key) {
        return Some(Rc::clone(hit));
    }
    // One charge for the sink scan, one for the reference scan. A result is
    // cached only when both ran, so a cache hit is always a full scan.
    if !cache.spend(body.len()) || !cache.spend(body.len() + params.len()) {
        return None;
    }
    let mut scan = UnitScan::default();
    let refs = match file.code {
        Code::Python(source) => python_unit_refs(source, file.scope, body, params, kind),
        Code::Js { file: source, cp } => {
            (scan.perms, scan.risks, scan.dynamic_cp) = scan_js_sinks(
                &source.source[body.clone()],
                &source.scan[body.clone()],
                cp,
                flavor,
                &mut cache.work_left,
            );
            js_unit_refs(source, file.scope, body, params, &mut cache.work_left)?
        }
    };
    resolve(refs, kind, file, &mut scan);
    let scan = Rc::new(scan);
    cache.bodies.insert(key, Rc::clone(&scan));
    Some(scan)
}

/// Any total order groups equal names; this one seldom reads their text.
fn by_length(a: &str, b: &str) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// Attribute every name in `refs` to file-local code, a known capability, or
/// the unresolved list.
fn resolve(
    mut refs: UnitRefs<'_>,
    kind: Option<UnitKind>,
    file: &FileContext<'_>,
    out: &mut UnitScan,
) {
    refs.locals.sort_unstable_by(|a, b| by_length(a, b));
    refs.nested_locals.sort_unstable_by(|a, b| by_length(a, b));
    refs.names.sort_unstable_by(|a, b| {
        by_length(a.root, b.root).then_with(|| (&a.members, a.used).cmp(&(&b.members, b.used)))
    });
    refs.names.dedup();
    merge(&mut out.perms, &refs.perms);
    merge(&mut out.risks, &refs.risks);
    for name in &refs.unresolved {
        push_unresolved(out, name);
    }
    for target in &refs.modules {
        apply_import(target, file.is_python(), out);
    }
    for uses in refs.names.chunk_by(|a, b| a.root == b.root) {
        resolve_root(uses, &refs, kind, file, out);
    }
    // What a parameter's methods do is known when its class is in this file.
    for defined in refs.types.iter().filter_map(|name| file.scope.get(name)) {
        out.next.extend(
            defined
                .units
                .iter()
                .copied()
                .filter(|&i| file.scope.units[i].kind == UnitKind::Class)
                .map(UnitId::Declaration),
        );
    }
    out.next.sort_unstable();
    out.next.dedup();
}

/// Resolve `uses`, the names a unit reads that share a root.
fn resolve_root(
    uses: &[NameRef<'_>],
    refs: &UnitRefs<'_>,
    kind: Option<UnitKind>,
    file: &FileContext<'_>,
    out: &mut UnitScan,
) {
    let root = uses[0].root;
    let python = file.is_python();
    if (python && matches!(root, "self" | "cls")) || (!python && root == "this") {
        // A class or object literal is scanned whole, with everything its own
        // `this` can name; a lone method is not. (The Python reader drops
        // `self` inside a class itself.)
        if python || kind.is_none() {
            for name in uses {
                resolve_instance_member(name, file, out);
            }
        }
        return;
    }
    // An import is honoured even when the name also looks local: which one
    // wins depends on scoping this scanner does not model. In Python the file
    // may define the name too (`except ImportError: def loads…`).
    let scope = file.scope;
    let nothing = Definitions::default();
    let defined = scope.get(root).unwrap_or(&nothing);
    if defined.type_only
        && defined.imports.is_empty()
        && defined.functions.is_empty()
        && defined.units.is_empty()
    {
        return;
    }
    let imported = !defined.imports.is_empty();
    if imported {
        for target in &defined.imports {
            for name in uses {
                apply_import(&target.with_members(&name.members), python, out);
            }
        }
        if !python || !scope.file_level(defined) {
            return;
        }
    }
    if python && uses.iter().any(|name| name.members.contains(&"open")) {
        push_unresolved(out, ".open()");
    }
    if !imported {
        let known = || {
            scope.file_level(defined)
                || is_reflective(python, root)
                || if python {
                    python_builtin(root) != Reach::Unknown
                } else {
                    js_global(root, &[]) != Reach::Unknown
                }
        };
        let among = |names: &[&str]| names.binary_search_by(|n| by_length(n, root)).is_ok();
        if among(&refs.locals) || (among(&refs.nested_locals) && !known()) {
            return;
        }
    }
    let functions = scope.functions_of(defined);
    let mut units = scope.units_of(defined);
    if kind == Some(UnitKind::Stored) {
        units.retain(|&i| scope.units[i].file_visible);
    }
    if !functions.is_empty() || !units.is_empty() {
        out.next.extend(functions.into_iter().map(UnitId::Function));
        out.next.extend(units.into_iter().map(UnitId::Declaration));
        return;
    }
    let reflective = is_reflective(python, root);
    let builtin = python.then(|| python_builtin(root));
    for name in uses {
        let reach = builtin
            .clone()
            .unwrap_or_else(|| js_global(root, &name.members));
        if kind == Some(UnitKind::Stored) && reach == Reach::Unknown && !reflective {
            continue;
        }
        if name.used {
            apply(reach, || name.dotted(), out);
        } else if reflective {
            // A way to run code must not travel under an alias.
            push_unresolved(out, root);
        } else if reach != Reach::Unknown || python {
            // A bare mention hands the value to other code. In TypeScript it
            // may also be a type, which runs nothing and is not reported.
            apply(reach, || root.to_string(), out);
        }
    }
}

/// `self.run()` in a method that is scanned on its own.
fn resolve_instance_member(name: &NameRef<'_>, file: &FileContext<'_>, out: &mut UnitScan) {
    let Some(member) = name.members.first() else {
        return;
    };
    let mut found = false;
    if file.is_python()
        && let Some(defined) = file.scope.get(member)
    {
        for &i in &defined.functions {
            if !file.scope.functions[i].top_level {
                out.next.push(UnitId::Function(i));
                found = true;
            }
        }
        for &i in &defined.attributes {
            out.next.push(UnitId::Declaration(i));
            found = true;
        }
    }
    if !found {
        push_unresolved(out, &name.dotted());
    }
}

fn apply_import(target: &ImportTarget<'_>, python: bool, out: &mut UnitScan) {
    let reach = if python {
        python_import(target)
    } else {
        js_import(target)
    };
    apply(reach, || target.dotted(), out);
}

/// `name` spells what was read, for a warning.
fn apply(reach: Reach, name: impl Fn() -> String, out: &mut UnitScan) {
    match reach {
        Reach::Inert => {}
        Reach::Needs(perms) => {
            merge(&mut out.perms, perms);
        }
        Reach::ChildProcess => out.mentions_cp = true,
        Reach::Unknown => {
            let name = name();
            if matches!(
                name.as_str(),
                "pickle.load" | "pickle.loads" | "pickle.Unpickler"
            ) {
                push_new(&mut out.risks, "pickle.loads");
            }
            push_unresolved(out, &name);
        }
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

use std::collections::HashSet;

use super::lex::{
    JsScan, SlashScanContext, find_matching, ident_continue_at, ident_continue_before,
    is_line_or_block_comment, scan_js_expression_until, skip_closing_parens, skip_opening_parens,
    skip_ws_and_comments, slice_at, spend_scan_work, take_ident, take_string,
};

use super::scan::{JsFile, closer, skip_ws};

mod usage;

#[cfg(test)]
pub(crate) use usage::body_has_child_process_exec;
pub(crate) use usage::js_scan_cp_usage_with_function;
#[cfg(test)]
pub(crate) use usage::{CpScan, js_scan_cp_usage};
use usage::{promisify_callee_end, promisify_cp_call_close};

/// Names that refer to the Node `child_process` module or its named exports.
#[derive(Debug, Clone, Default)]
pub struct ChildProcessBindings {
    pub module_aliases: HashSet<String>,
    pub imported_fns: HashSet<String>,
    /// Local names bound to a `child_process` member access the
    /// analyzer could not resolve — `const f = cp[name]` or a computed
    /// destructure `const { [k]: f } = require("child_process")`. Any
    /// call or member use of one is an unresolved dynamic invocation:
    /// the tool it appears in is unproven, never "clean".
    pub dynamic_fns: HashSet<String>,
    /// The whole-file scan ran out of scan-work budget before reaching
    /// the end of the source — later import or require declarations
    /// were never seen, so these sets are a subset of the true
    /// bindings. Callers must treat every scan using this table as
    /// unproven, never clean.
    pub scan_incomplete: bool,
}

impl ChildProcessBindings {
    /// Whether `body` holds one of the names. Without one, nothing in it can
    /// use `child_process`.
    fn mentioned_in(&self, body: &str, work_left: &mut u64) -> bool {
        const MAX_SEARCHED_NAMES: usize = 32;
        let names = [&self.module_aliases, &self.imported_fns, &self.dynamic_fns];
        let count: usize = names.iter().map(|set| set.len()).sum();
        count > MAX_SEARCHED_NAMES
            || !spend_scan_work(work_left, body.len())
            || names.into_iter().flatten().any(|name| {
                body.match_indices(name.as_str()).any(|(at, _)| {
                    !ident_continue_before(body, at) && !ident_continue_at(body, at + name.len())
                })
            })
    }
}

/// Conservative heap-footprint estimate of a bindings table. `.then`
/// callback handling forks the table per callback and `classify_cp_rhs`
/// copies it per promisify declarator, so the copy is attacker-controlled
/// CPU *and* memory that must count against the scan-work budget.
pub(super) fn cp_bindings_heap_bytes(bindings: &ChildProcessBindings) -> usize {
    cp_sets_heap_bytes(
        &bindings.module_aliases,
        &bindings.imported_fns,
        &bindings.dynamic_fns,
    )
}

/// The same heap-footprint estimate for three loose sets — used to
/// charge a copy *before* cloning it, so an exhausted budget skips the
/// clone instead of accounting it after the fact.
fn cp_sets_heap_bytes(
    aliases: &HashSet<String>,
    imported: &HashSet<String>,
    dynamic: &HashSet<String>,
) -> usize {
    fn set_bytes(set: &HashSet<String>) -> usize {
        // String header + heap bytes + a share of the hash table slot.
        set.iter()
            .map(|s| s.len() + std::mem::size_of::<String>() + 48)
            .sum()
    }
    set_bytes(aliases) + set_bytes(imported) + set_bytes(dynamic)
}

const CP_METHODS: &[&str] = &[
    "exec",
    "execFile",
    "execFileSync",
    "execSync",
    "spawn",
    "spawnSync",
    "fork",
];

fn is_child_process_module(spec: &str) -> bool {
    matches!(
        spec,
        "child_process"
            | "node:child_process"
            | "child_process/promises"
            | "node:child_process/promises"
    )
}

fn is_cp_method(name: &str) -> bool {
    CP_METHODS.contains(&name)
}

/// ESM interop / promises namespace: `cp.default.execFile(` / `cp.promises.exec(`.
fn is_cp_namespace_hop(name: &str) -> bool {
    name == "promises" || name == "default"
}

fn skip_js_atom(scan: &mut JsScan, source: &str, slash_ctx: &mut SlashScanContext) -> bool {
    if scan.skip_inert_with_context(source, slash_ctx) {
        return true;
    }
    if source.as_bytes().get(scan.i) == Some(&b'/') && !is_line_or_block_comment(source, scan.i) {
        scan.bump_with_context(source, slash_ctx);
        return true;
    }
    false
}

#[cfg(test)]
pub(crate) fn child_process_bindings(source: &str) -> ChildProcessBindings {
    child_process_bindings_with_work(&JsFile::new(source), &mut (64 * 1024 * 1024))
}

/// Collect `require` / `import` aliases for `child_process` from a whole file,
/// against a caller-owned scan-work budget.
/// The byte-wise pass charges its length and every forward scan it
/// triggers charges the span walked: nested declarators (`const a =
/// () => { const b = …`) re-scan their enclosing RHS once per nesting
/// level, so input length alone never accounted for the real work.
/// Exhaustion stops the scan early and marks the table
/// `scan_incomplete` — a subset of the true bindings must never read
/// as a proven-clean file.
pub(crate) fn child_process_bindings_with_work(
    file: &JsFile<'_>,
    work_left: &mut u64,
) -> ChildProcessBindings {
    let source = file.source;
    let mut module_aliases = HashSet::new();
    module_aliases.insert("child_process".to_string());
    let mut imported_fns = HashSet::new();
    let mut dynamic_fns = HashSet::new();
    if !source.contains("child_process") {
        // Nothing to bind but the locals of computed destructuring keys.
        collect_computed_destructures(&file.scan, &mut dynamic_fns);
        return ChildProcessBindings {
            module_aliases,
            dynamic_fns,
            ..ChildProcessBindings::default()
        };
    }
    let mut scan = JsScan::new();
    let mut slash_ctx = SlashScanContext::statement();
    spend_scan_work(work_left, source.len());
    let mut scan_incomplete = false;
    while scan.i < source.len() {
        if *work_left == 0 {
            scan_incomplete = true;
            break;
        }
        if skip_js_atom(&mut scan, source, &mut slash_ctx) {
            continue;
        }
        if let Some((ident, next)) = take_ident(source, scan.i) {
            match ident {
                "const" | "let" | "var" => {
                    collect_require_binding(
                        source,
                        next,
                        &mut module_aliases,
                        &mut imported_fns,
                        &mut dynamic_fns,
                        work_left,
                    );
                    scan.advance_to_with_context(source, next, &mut slash_ctx);
                }
                "import" => {
                    collect_import_binding(
                        source,
                        next,
                        &mut module_aliases,
                        &mut imported_fns,
                        &mut dynamic_fns,
                        work_left,
                    );
                    scan.advance_to_with_context(source, next, &mut slash_ctx);
                }
                _ => scan.advance_to_with_context(source, next, &mut slash_ctx),
            }
            continue;
        }
        scan.bump_with_context(source, &mut slash_ctx);
    }
    ChildProcessBindings {
        module_aliases,
        imported_fns,
        dynamic_fns,
        scan_incomplete,
    }
}

fn collect_require_binding(
    source: &str,
    after_kw: usize,
    aliases: &mut HashSet<String>,
    imported: &mut HashSet<String>,
    dynamic: &mut HashSet<String>,
    work_left: &mut u64,
) {
    let mut i = skip_ws_and_comments(source, after_kw);
    loop {
        if *work_left == 0 {
            // Stop spending unbudgeted work on further declarators —
            // the outer scan marks the table scan_incomplete when it
            // resumes and finds the budget gone.
            return;
        }
        if source.as_bytes().get(i) == Some(&b'{') {
            let Some(close) = find_matching(source, i, '{', '}') else {
                spend_scan_work(work_left, source.len() - i);
                return;
            };
            spend_scan_work(work_left, close + 1 - i);
            let inner = &source[i + 1..close];
            let names = parse_import_list(inner);
            let after = skip_ws_and_comments(source, close + 1);
            if !source[after..].starts_with('=') {
                return;
            }
            let rhs_start = skip_ws_and_comments(source, after + 1);
            let after_eq = skip_opening_parens(source, rhs_start);
            match classify_cp_rhs(source, after_eq, aliases, imported, dynamic, work_left)
                .map(|(rhs, _)| rhs)
            {
                Some(CpRhs::Module | CpRhs::PromisesNs) => {
                    absorb_cp_imports(&names, aliases, imported);
                }
                Some(CpRhs::Unresolved) => {
                    // `const {…} = cp[name]` — every destructured local
                    // could be a CP method.
                    for n in &names {
                        dynamic.insert(n.local.clone());
                    }
                }
                _ => {}
            }
            // A computed destructure key (`const { [k]: f } = …`) binds
            // its locals to members the parse cannot name — they are
            // dynamic regardless of the RHS shape.
            if inner.contains('[') {
                computed_destructure_locals(inner, dynamic);
            }
            let rhs_end = scan_js_expression_until(source, rhs_start);
            spend_scan_work(work_left, rhs_end - rhs_start);
            i = skip_ws_and_comments(source, rhs_end);
        } else {
            let Some((name, after_name)) = take_ident(source, i) else {
                return;
            };
            let after = skip_ws_and_comments(source, after_name);
            if source[after..].starts_with('=') {
                let rhs_start = skip_ws_and_comments(source, after + 1);
                let after_eq = skip_opening_parens(source, rhs_start);
                match classify_cp_rhs(source, after_eq, aliases, imported, dynamic, work_left)
                    .map(|(rhs, _)| rhs)
                {
                    Some(CpRhs::Module | CpRhs::PromisesNs) => {
                        aliases.insert(name.to_string());
                    }
                    Some(CpRhs::Method) => {
                        imported.insert(name.to_string());
                    }
                    Some(CpRhs::Unresolved) => {
                        dynamic.insert(name.to_string());
                    }
                    None => {}
                }
                let rhs_end = scan_js_expression_until(source, rhs_start);
                spend_scan_work(work_left, rhs_end - rhs_start);
                i = skip_ws_and_comments(source, rhs_end);
            } else {
                i = after;
            }
        }
        if source.as_bytes().get(i) == Some(&b',') {
            i = skip_ws_and_comments(source, i + 1);
            continue;
        }
        return;
    }
}

/// `const { [key]: name } = …` anywhere in a blanked file.
fn collect_computed_destructures(scan: &str, dynamic: &mut HashSet<String>) {
    for keyword in ["const", "let", "var"] {
        for (at, _) in scan.match_indices(keyword) {
            let open = skip_ws(scan, at + keyword.len());
            if scan.as_bytes().get(open) == Some(&b'{')
                && let Some(close) = closer(scan, open)
            {
                let inner = &scan[open + 1..close];
                if inner.contains('[') {
                    computed_destructure_locals(inner, dynamic);
                }
            }
        }
    }
}

/// `{ [key]: local }` — each computed-key destructure binds `local`
/// to a member the parse cannot name.
fn computed_destructure_locals(inner: &str, dynamic: &mut HashSet<String>) {
    for part in inner.split(',') {
        let Some((key, local)) = part.split_once(':') else {
            continue;
        };
        if !key.contains('[') {
            continue;
        }
        if let Some(name) = simple_ident(local) {
            dynamic.insert(name);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CpRhs {
    /// `require("child_process")` / `child_process` — member calls like `cp.execFile(`.
    Module,
    /// `.promises` namespace — still a module-like receiver.
    PromisesNs,
    /// `.execFile` / `.exec` / … — local name is a bare-callable imported function.
    Method,
    /// `cp[name]` — a member access the analyzer cannot resolve; the
    /// bound local is a `dynamic_fns` entry, not a proven alias.
    Unresolved,
}

fn computed_member_start(source: &str, at: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut i = skip_ws_and_comments(source, at);
    if bytes.get(i) == Some(&b'?') && bytes.get(i + 1) == Some(&b'.') {
        i = skip_ws_and_comments(source, i + 2);
    }
    (bytes.get(i) == Some(&b'[')).then_some(i)
}

fn computed_member_end(source: &str, at: usize, work_left: &mut u64) -> Option<usize> {
    let i = computed_member_start(source, at)?;
    let Some(close) = find_matching(source, i, '[', ']') else {
        spend_scan_work(work_left, source.len().saturating_sub(i));
        return None;
    };
    if !spend_scan_work(work_left, close + 1 - i) {
        return None;
    }
    Some(close + 1)
}

fn classify_cp_rhs(
    source: &str,
    i: usize,
    aliases: &HashSet<String>,
    imported: &HashSet<String>,
    dynamic: &HashSet<String>,
    work_left: &mut u64,
) -> Option<(CpRhs, usize)> {
    if let Some(after_mod) = cp_module_expr_at(source, i) {
        return classify_after_cp_module(source, after_mod, work_left);
    }
    if promisify_callee_end(source, i).is_some() {
        // The per-declarator copy is attacker-sized work — charge it
        // *before* cloning, or `aliases × declarators` multiplies clone
        // cost outside the budget: a failed charge skips the copies
        // entirely. The outer scan marks the table scan_incomplete
        // once the exhausted budget surfaces there.
        if !spend_scan_work(work_left, cp_sets_heap_bytes(aliases, imported, dynamic)) {
            return None;
        }
        let tmp = ChildProcessBindings {
            module_aliases: aliases.clone(),
            imported_fns: imported.clone(),
            dynamic_fns: dynamic.clone(),
            scan_incomplete: false,
        };
        match promisify_cp_call_close(source, i, &tmp, work_left) {
            Some((close, CpMember::Exec)) => return Some((CpRhs::Method, close + 1)),
            Some((close, CpMember::Unresolved)) => {
                return Some((CpRhs::Unresolved, close + 1));
            }
            _ => {}
        }
    }
    let (ident, after_ident) = take_ident(source, i)?;
    if aliases.contains(ident) {
        return classify_after_cp_module(source, after_ident, work_left);
    }
    // A re-alias carries the source's provenance: a dynamically-bound
    // name stays unresolvable (`const g = f` where `f = cp[name]` —
    // including as a destructure's source), an imported method name
    // stays a bare callable (`const g = execFile`).
    if dynamic.contains(ident) {
        return Some((CpRhs::Unresolved, after_ident));
    }
    if imported.contains(ident) {
        return Some((CpRhs::Method, after_ident));
    }
    None
}

fn classify_after_cp_module(
    source: &str,
    after_mod: usize,
    work_left: &mut u64,
) -> Option<(CpRhs, usize)> {
    let after = skip_closing_parens(source, skip_ws_and_comments(source, after_mod));
    let Some((mut member, mut after_member)) = take_member_name(source, after) else {
        // `cp[name]` — a computed member the parse cannot name: the
        // bound local is dynamically opaque, not the module.
        if computed_member_start(source, after).is_some() {
            let end = computed_member_end(source, after, work_left)?;
            return Some((CpRhs::Unresolved, end));
        }
        return Some((CpRhs::Module, after));
    };
    // Same hops as `member_cp_usage`: `.default` / `.promises` in any order/count.
    while is_cp_namespace_hop(&member) {
        match take_member_name(source, after_member) {
            Some((next, next_after)) => {
                member = next;
                after_member = next_after;
            }
            None => {
                if computed_member_start(source, after_member).is_some() {
                    let end = computed_member_end(source, after_member, work_left)?;
                    return Some((CpRhs::Unresolved, end));
                }
                return Some((CpRhs::PromisesNs, after_member));
            }
        }
    }
    if is_cp_method(&member) {
        Some((CpRhs::Method, after_member))
    } else {
        None
    }
}

fn take_member_name(source: &str, at: usize) -> Option<(String, usize)> {
    let bytes = source.as_bytes();
    let mut i = skip_ws_and_comments(source, at);
    if bytes.get(i) == Some(&b'?') && bytes.get(i + 1) == Some(&b'.') {
        i = skip_ws_and_comments(source, i + 2);
    } else if bytes.get(i) == Some(&b'.') {
        i = skip_ws_and_comments(source, i + 1);
    } else if bytes.get(i) != Some(&b'[') {
        return None;
    }
    if bytes.get(i) == Some(&b'[') {
        let inner = skip_ws_and_comments(source, i + 1);
        let (name, after_name) = take_string(source, inner)?;
        let i = skip_ws_and_comments(source, after_name);
        if bytes.get(i) != Some(&b']') {
            return None;
        }
        return Some((name, i + 1));
    }
    take_ident(source, i).map(|(name, end)| (name.to_string(), end))
}

fn collect_import_binding(
    source: &str,
    after_import: usize,
    aliases: &mut HashSet<String>,
    imported: &mut HashSet<String>,
    dynamic: &mut HashSet<String>,
    work_left: &mut u64,
) {
    let i = skip_ws_and_comments(source, after_import);
    if let Some((alias, after_alias)) = take_star_as_alias(source, i) {
        if import_from_cp_module(source, after_alias) {
            aliases.insert(alias);
        }
        return;
    }

    let (default_local, after_default) = match take_ident(source, i) {
        Some((name, after)) => (Some(name), after),
        None => (None, i),
    };
    let mut i = skip_ws_and_comments(source, after_default);
    if source.as_bytes().get(i) == Some(&b',') {
        i = skip_ws_and_comments(source, i + 1);
    }

    if let Some((alias, after_alias)) = take_star_as_alias(source, i) {
        if import_from_cp_module(source, after_alias) {
            bind_default_import(default_local, aliases, imported);
            aliases.insert(alias);
        }
        return;
    }
    if source.as_bytes().get(i) == Some(&b'{') {
        let Some(close) = find_matching(source, i, '{', '}') else {
            spend_scan_work(work_left, source.len() - i);
            return;
        };
        spend_scan_work(work_left, close + 1 - i);
        let inner = &source[i + 1..close];
        let names = parse_import_list(inner);
        if import_from_cp_module(source, close + 1) {
            bind_default_import(default_local, aliases, imported);
            absorb_cp_imports(&names, aliases, imported);
        }
        // `import { [k]: f }` is not valid JS — but the tolerant scan
        // still records its locals as dynamic rather than dropping
        // them into a name it made up.
        if inner.contains('[') {
            computed_destructure_locals(inner, dynamic);
        }
        return;
    }
    if let Some(name) = default_local
        && import_from_cp_module(source, after_default)
    {
        bind_default_import(Some(name), aliases, imported);
    }
}

fn take_star_as_alias(source: &str, i: usize) -> Option<(String, usize)> {
    if !slice_at(source, i).starts_with('*') {
        return None;
    }
    let after_star = skip_ws_and_comments(source, i + 1);
    let (as_kw, after_as) = take_ident(source, after_star)?;
    if as_kw != "as" {
        return None;
    }
    let after_as = skip_ws_and_comments(source, after_as);
    take_ident(source, after_as).map(|(name, end)| (name.to_string(), end))
}

fn bind_default_import(
    name: Option<&str>,
    aliases: &mut HashSet<String>,
    imported: &mut HashSet<String>,
) {
    let Some(name) = name else {
        return;
    };
    aliases.insert(name.to_string());
    // `import execFile from "…"` / `{ default as execFile }` used bare.
    if is_cp_method(name) {
        imported.insert(name.to_string());
    }
}

fn import_from_cp_module(source: &str, from_i: usize) -> bool {
    let i = skip_ws_and_comments(source, from_i);
    let Some((from_kw, after_from)) = take_ident(source, i) else {
        return false;
    };
    if from_kw != "from" {
        return false;
    }
    let i = skip_ws_and_comments(source, after_from);
    take_string(source, i).is_some_and(|(spec, _)| is_child_process_module(&spec))
}

/// `require("child_process")` / `await import("child_process")` / `import("node:child_process")`.
fn cp_module_expr_at(source: &str, i: usize) -> Option<usize> {
    let i = skip_ws_and_comments(source, i);
    require_module_at(source, i).or_else(|| dynamic_import_module_at(source, i))
}

fn dynamic_import_module_at(source: &str, i: usize) -> Option<usize> {
    let mut i = skip_ws_and_comments(source, i);
    if let Some((ident, after)) = take_ident(source, i) {
        if ident == "await" {
            i = skip_ws_and_comments(source, after);
        } else if ident == "import" {
            return import_call_module_at(source, i);
        } else {
            return None;
        }
    }
    let (ident, _) = take_ident(source, i)?;
    if ident != "import" {
        return None;
    }
    import_call_module_at(source, i)
}

fn import_call_module_at(source: &str, at_import: usize) -> Option<usize> {
    let (ident, after_ident) = take_ident(source, at_import)?;
    if ident != "import" {
        return None;
    }
    let i = skip_ws_and_comments(source, after_ident);
    let bytes = source.as_bytes();
    if bytes.get(i) != Some(&b'(') {
        return None;
    }
    let i = skip_ws_and_comments(source, i + 1);
    let (spec, after_spec) = take_string(source, i)?;
    if !is_child_process_module(&spec) {
        return None;
    }
    let i = skip_ws_and_comments(source, after_spec);
    if bytes.get(i) == Some(&b')') {
        Some(i + 1)
    } else {
        None
    }
}

fn require_module_at(source: &str, i: usize) -> Option<usize> {
    require_spec_matching(source, i, is_child_process_module)
}

fn require_spec_at(source: &str, i: usize, specs: &[&str]) -> Option<usize> {
    require_spec_matching(source, i, |spec| specs.contains(&spec))
}

fn require_spec_matching(source: &str, i: usize, ok: impl Fn(&str) -> bool) -> Option<usize> {
    let i = skip_ws_and_comments(source, i);
    let (ident, after) = take_ident(source, i)?;
    if ident != "require" {
        return None;
    }
    let i = skip_ws_and_comments(source, after);
    let bytes = source.as_bytes();
    if bytes.get(i) != Some(&b'(') {
        return None;
    }
    let i = skip_ws_and_comments(source, i + 1);
    let (spec, after_spec) = take_string(source, i)?;
    if !ok(&spec) {
        return None;
    }
    let i = skip_ws_and_comments(source, after_spec);
    if bytes.get(i) == Some(&b')') {
        Some(i + 1)
    } else {
        None
    }
}

#[derive(Debug, Clone)]
struct ImportedName {
    local: String,
    original: String,
    /// `...rest` — binds the remaining exports as one namespace-like
    /// object (a module alias), never a single imported function.
    rest: bool,
}

fn parse_import_list(inner: &str) -> Vec<ImportedName> {
    let mut out = Vec::new();
    for part in inner.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some(rest) = part.strip_prefix("...")
            && let Some(local) = simple_ident(rest)
        {
            out.push(ImportedName {
                local: local.clone(),
                original: local,
                rest: true,
            });
            continue;
        }
        if let Some((orig, local)) = split_cjs_rename(part) {
            out.push(ImportedName {
                local,
                original: orig,
                rest: false,
            });
            continue;
        }
        let tokens: Vec<&str> = part.split_whitespace().collect();
        let (local, original) = match tokens.as_slice() {
            [name] => ((*name).to_string(), (*name).to_string()),
            [orig, "as", alias, ..] => ((*alias).to_string(), (*orig).to_string()),
            other => {
                let first = other.first().copied().unwrap_or("");
                (first.to_string(), first.to_string())
            }
        };
        if !local.is_empty() {
            out.push(ImportedName {
                local,
                original,
                rest: false,
            });
        }
    }
    out
}

/// CJS destructure rename: `{ execFile: run }` → local `run`, original `execFile`.
fn split_cjs_rename(part: &str) -> Option<(String, String)> {
    let (orig, local) = part.split_once(':')?;
    let orig = simple_ident(orig)?;
    let local = simple_ident(local)?;
    Some((orig, local))
}

fn simple_ident(s: &str) -> Option<String> {
    let i = skip_ws_and_comments(s, 0);
    let (name, end) = take_ident(s, i)?;
    if skip_ws_and_comments(s, end) == s.len() {
        Some(name.to_string())
    } else {
        None
    }
}

/// `promises` / `default` / `...rest` are namespaces (`cp.execFile`),
/// not bare callables.
/// `{ default as execFile }` still allows a bare call when the local name is a CP method.
fn absorb_cp_imports(
    names: &[ImportedName],
    aliases: &mut HashSet<String>,
    imported: &mut HashSet<String>,
) {
    for n in names {
        if n.rest || n.original == "promises" {
            aliases.insert(n.local.clone());
        } else if n.original == "default" {
            bind_default_import(Some(&n.local), aliases, imported);
        } else if is_cp_method(&n.original) {
            imported.insert(n.local.clone());
        }
    }
}

/// The tri-state verdict for one `child_process` receiver member
/// access — whether it is provably a cp exec/spawn/fork method, or a
/// form the analyzer cannot prove either way (non-literal computed
/// key, computed subscript on a method object). `Unresolved` is *not*
/// "no exec": the containing scan reports the body unproven.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CpMember {
    Exec,
    Unresolved,
    No,
}

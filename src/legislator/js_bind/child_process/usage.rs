use std::collections::HashSet;
use std::rc::Rc;

use crate::legislator::source_bind::FunctionFlavor;

use super::super::lex::{
    JsScan, SlashScanContext, brace_block_span_with_function, find_matching, is_invoked,
    next_index, preceded_by_dot, scan_js_expression_until, scan_js_expression_until_with_function,
    scan_js_initializer_until_with_function, skip_closing_parens, skip_member_named,
    skip_ws_and_comments, slice_at, spend_scan_work, take_fn_adapter, take_ident, take_string,
};
use super::{
    ChildProcessBindings, CpMember, ImportedName, absorb_cp_imports, child_process_bindings,
    collect_require_binding, cp_bindings_heap_bytes, cp_module_expr_at, is_cp_method,
    is_cp_namespace_hop, parse_import_list, require_spec_at, skip_js_atom,
};

/// What one body proved about its `child_process` use.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct CpScan {
    /// A provable `child_process` exec/spawn/fork invocation (or
    /// uninvoked reference inside a promisify/Reflect wrapper).
    pub exec: bool,
    /// A `child_process` receiver carried a member access or the body
    /// called a dynamically-bound cp name the analyzer cannot resolve
    /// (`cp[name](…)`, `cp?.[k](…)`, `const f = cp[name]; f(…)`). The
    /// body's capability is unproven — its tool stays denied pending
    /// review, never silently clean.
    pub unresolved: bool,
}

/// Fallback scan-work budget for the standalone entry points
/// (`body_has_child_process_exec`, unit tests). The production pipeline
/// scans under the shared per-file budget in `sinks::ScanCache`
/// instead: a per-body cap alone would still let body count multiply
/// total scan work past any file-level bound.
const MAX_CP_SCAN_WORK_BYTES: u64 = 64 * 1024 * 1024;

/// True when `body` calls `child_process` exec/spawn/fork (not RegExp.exec / pool.spawn).
///
/// A `true` result means either that child-process usage was found or
/// that the scan could not prove it absent: when the file-level
/// binding scan is incomplete its alias table is a subset of the true
/// bindings, so no clean answer is proven and the wrapper fails
/// closed. Computed member keys (`child_process[name](…)`) are not
/// "no exec" either — this convenience wrapper answers only the
/// `exec` half; the `unresolved` half lives on `js_scan_cp_usage`,
/// which the capability pipeline consults to keep the tool denied.
///
/// Prefer `js_scan_cp_usage` with a bindings table computed once per
/// file — this convenience wrapper reparses `file_source` on every
/// call, which is quadratic across a per-binding scan loop.
pub fn body_has_child_process_exec(body: &str, file_source: &str) -> bool {
    let bindings = Rc::new(child_process_bindings(file_source));
    if bindings.scan_incomplete {
        // The binding scan never reached the end of the file — aliases
        // may be missing, so a negative answer would be unproven.
        return true;
    }
    let mut work_left = MAX_CP_SCAN_WORK_BYTES;
    js_scan_cp_usage_with_function(body, &bindings, FunctionFlavor::NORMAL, &mut work_left).exec
}

/// [`body_has_child_process_exec`] against an already-parsed binding
/// table — `child_process_bindings(file_source)` computed once, then
/// reused for every function body scanned in that file.
#[cfg(test)]
pub(crate) fn js_scan_cp_usage(body: &str, bindings: &ChildProcessBindings) -> CpScan {
    let bindings = Rc::new(bindings.clone());
    let mut work_left = MAX_CP_SCAN_WORK_BYTES;
    js_scan_cp_usage_with_function(body, &bindings, FunctionFlavor::NORMAL, &mut work_left)
}

/// Scan one body for `child_process` use, charging every byte walked —
/// the byte-wise passes *and* the forward scans they trigger — to
/// `work_left`. The forward scans are the amplification the budget
/// exists for: each scan position can start a member-chain or
/// adapter-chain walk that re-reads the bytes ahead, so nested
/// receivers (`util.promisify(util.promisify(…)`,
/// `.bind(cp.exec).bind(cp.exec)…`) otherwise cost quadratic time
/// while no per-input charge ever fires. Exhaustion sets `unresolved`
/// — the body's capability is unproven, never silently clean.
pub(crate) fn js_scan_cp_usage_with_function(
    body: &str,
    bindings: &Rc<ChildProcessBindings>,
    function_flavor: FunctionFlavor,
    work_left: &mut u64,
) -> CpScan {
    struct ScanWork {
        start: usize,
        end: usize,
        bindings: Rc<ChildProcessBindings>,
        function_flavor: FunctionFlavor,
    }

    let mut out = CpScan::default();
    let mut pending = vec![ScanWork {
        start: 0,
        end: body.len(),
        bindings: Rc::clone(bindings),
        function_flavor,
    }];
    while let Some(work) = pending.pop() {
        if out.exec && out.unresolved {
            break;
        }
        // The byte-wise pass over this work item. Every forward scan
        // the pass triggers charges itself on top of this.
        let scan_len = work.end.saturating_sub(work.start);
        if !spend_scan_work(work_left, scan_len) {
            out.unresolved = true;
            break;
        }
        let Some(text) = body.get(work.start..work.end) else {
            continue;
        };
        let bindings = work.bindings;
        let mut scan = JsScan::new();
        let mut slash_ctx = SlashScanContext::statement_with_initial_function(work.function_flavor);
        while scan.i < text.len() && !(out.exec && out.unresolved) {
            if *work_left == 0 {
                // A forward scan exhausted the budget mid-pass: the
                // partial answers collected so far are unproven.
                out.unresolved = true;
                break;
            }
            if skip_js_atom(&mut scan, text, &mut slash_ctx) {
                continue;
            }
            match reflect_or_proto_cp_usage(text, scan.i, &bindings, work_left) {
                CpMember::Exec => out.exec = true,
                CpMember::Unresolved => out.unresolved = true,
                CpMember::No => {}
            }
            if out.exec && out.unresolved {
                break;
            }
            match promisify_cp_invoked(text, scan.i, &bindings, work_left) {
                CpMember::Exec => out.exec = true,
                CpMember::Unresolved => out.unresolved = true,
                CpMember::No => {}
            }
            if let Some(after_mod) = cp_module_expr_at(text, scan.i) {
                let after = skip_closing_parens(text, skip_ws_and_comments(text, after_mod));
                match member_cp_usage(text, after, true, work_left) {
                    CpMember::Exec => out.exec = true,
                    CpMember::Unresolved => out.unresolved = true,
                    CpMember::No => {}
                }
                if let Some(cb) = then_callback_body(text, after, work_left) {
                    let Some(extra) = then_callback_bindings(text, &cb, &bindings, work_left)
                    else {
                        slash_ctx.note_inert();
                        scan.i = after_mod;
                        continue;
                    };
                    pending.push(ScanWork {
                        start: work.start + cb.body_start,
                        end: work.start + cb.body_end,
                        bindings: Rc::clone(&extra),
                        function_flavor: cb.function_flavor,
                    });
                    for (start, end) in cb.param_initializers.iter().rev() {
                        pending.push(ScanWork {
                            start: work.start + start,
                            end: work.start + end,
                            bindings: Rc::clone(&extra),
                            function_flavor: cb.function_flavor,
                        });
                    }
                    slash_ctx.note_inert();
                    scan.i = cb.after;
                } else {
                    slash_ctx.note_inert();
                    scan.i = after_mod;
                }
                continue;
            }
            if let Some((ident, after_ident)) = take_ident(text, scan.i) {
                let after = skip_ws_and_comments(text, after_ident);
                // A name can sit in several sets — `import execFile from
                // "child_process"` is both a module alias and a bare
                // callable — so member lookup first, bare-call lookup when
                // the member access proves nothing.
                let mut member = if bindings.module_aliases.contains(&ident) {
                    member_cp_usage(text, after, true, work_left)
                } else {
                    CpMember::No
                };
                if member == CpMember::No && !preceded_by_dot(text, scan.i) {
                    if bindings.dynamic_fns.contains(&ident)
                        && dynamic_fn_used(text, after, work_left)
                    {
                        member = CpMember::Unresolved;
                    } else if bindings.imported_fns.contains(&ident)
                        && is_invoked(text, after, work_left)
                    {
                        member = CpMember::Exec;
                    }
                }
                match member {
                    CpMember::Exec => out.exec = true,
                    CpMember::Unresolved => out.unresolved = true,
                    CpMember::No => {}
                }
                scan.advance_to_with_context(text, after_ident, &mut slash_ctx);
                continue;
            }
            scan.bump_with_context(text, &mut slash_ctx);
        }
    }
    out
}

/// `f` — a name bound to an unresolvable cp member — is called or has
/// a member extracted. Either way the cp side of the body is
/// unproven (the local could be `exec`, the `promises` namespace, or
/// anything else).
fn dynamic_fn_used(source: &str, after: usize, work_left: &mut u64) -> bool {
    let bytes = source.as_bytes();
    if matches!(bytes.get(after), Some(b'.') | Some(b'[')) {
        return true;
    }
    if bytes.get(after) == Some(&b'?') && bytes.get(after + 1) == Some(&b'.') {
        return true;
    }
    is_invoked(source, after, work_left)
}

/// `[`, or `?.[` — a member subscript whose key is not a static
/// string.
fn next_is_computed_member(source: &str, at: usize) -> bool {
    let bytes = source.as_bytes();
    if bytes.get(at) == Some(&b'[') {
        return true;
    }
    bytes.get(at) == Some(&b'?')
        && bytes.get(at + 1) == Some(&b'.')
        && bytes.get(skip_ws_and_comments(source, at + 2)) == Some(&b'[')
}

/// After a `child_process` receiver: `.exec(`, `?.exec(`, `.default.execFile(`, `.promises.execFile(`, `["execFile"](` —
/// or `[name]`/`?.[k]`, which cannot be proven either way.
///
/// The walk's span is charged to `work_left`: the outer scans restart
/// the walk at every position inside the chain, so the bytes walked
/// here — not just the receiver token — are what the budget must see.
fn member_cp_usage(source: &str, at: usize, require_call: bool, work_left: &mut u64) -> CpMember {
    let bytes = source.as_bytes();
    let start = at;
    let mut at = at;
    let mut end = at;
    let result = 'walk: {
        loop {
            let mut i = skip_ws_and_comments(source, at);
            if bytes.get(i) == Some(&b'?') && bytes.get(i + 1) == Some(&b'.') {
                i = skip_ws_and_comments(source, i + 2);
            } else if bytes.get(i) == Some(&b'.') {
                i = skip_ws_and_comments(source, i + 1);
            } else if bytes.get(i) != Some(&b'[') {
                break 'walk CpMember::No;
            }
            end = end.max(i);
            let (method, after_method) = if bytes.get(i) == Some(&b'[') {
                let inner = skip_ws_and_comments(source, i + 1);
                let Some((name, after_name)) = take_string(source, inner) else {
                    // `cp[name]` — a computed key on a cp receiver; the member it
                    // picks is unprovable. Only an unterminated quoted key means
                    // take_string scanned to the end of input; a non-string key
                    // (`cp[name]`, `cp[expr]`) fails on its first byte and scans
                    // nothing, so charging the remaining body would let a few
                    // benign computed accesses burn the whole budget.
                    if matches!(bytes.get(inner), Some(b'"') | Some(b'\'')) {
                        end = source.len();
                    }
                    break 'walk CpMember::Unresolved;
                };
                let close = skip_ws_and_comments(source, after_name);
                end = end.max(close);
                if bytes.get(close) != Some(&b']') {
                    break 'walk CpMember::Unresolved;
                }
                (name, close + 1)
            } else {
                let Some(member) = take_ident(source, i) else {
                    break 'walk CpMember::No;
                };
                member
            };
            let after_method = skip_ws_and_comments(source, after_method);
            end = end.max(after_method);
            if is_cp_namespace_hop(&method) {
                at = after_method;
                continue;
            }
            if !is_cp_method(&method) {
                break 'walk CpMember::No;
            }
            // `is_invoked`'s adapter walk resolves `["call"]`-style literal
            // spellings — what remains under `[`/`?.[` is a computed property
            // of the method object (`call`/`apply`/`bind` cannot be ruled
            // out), which is unprovable rather than clean.
            if is_invoked(source, after_method, work_left) {
                break 'walk CpMember::Exec;
            }
            if next_is_computed_member(source, after_method) {
                break 'walk CpMember::Unresolved;
            }
            break 'walk if require_call {
                CpMember::No
            } else {
                CpMember::Exec
            };
        }
    };
    spend_scan_work(work_left, end.saturating_sub(start));
    result
}

fn promisify_cp_invoked(
    source: &str,
    i: usize,
    bindings: &ChildProcessBindings,
    work_left: &mut u64,
) -> CpMember {
    let Some((close, member)) = promisify_cp_call_close(source, i, bindings, work_left) else {
        return CpMember::No;
    };
    if member == CpMember::Unresolved {
        return CpMember::Unresolved;
    }
    if is_invoked(source, skip_ws_and_comments(source, close + 1), work_left) {
        CpMember::Exec
    } else {
        CpMember::No
    }
}

pub(super) fn promisify_cp_call_close(
    source: &str,
    i: usize,
    bindings: &ChildProcessBindings,
    work_left: &mut u64,
) -> Option<(usize, CpMember)> {
    let after_name = promisify_callee_end(source, i)?;
    let i = skip_ws_and_comments(source, after_name);
    if source.as_bytes().get(i) != Some(&b'(') {
        return None;
    }
    let Some(close) = find_matching(source, i, '(', ')') else {
        // An unterminated paren scanned to the end of input.
        spend_scan_work(work_left, source.len() - i);
        return None;
    };
    // find_matching walked the whole paren span — the same bytes are
    // re-walked at every position nested inside, so the span is what
    // the budget must see. The args pass below charges itself on top.
    spend_scan_work(work_left, close + 1 - i);
    match args_ref_cp_usage(&source[i + 1..close], bindings, work_left) {
        CpMember::No => None,
        member => Some((close, member)),
    }
}

pub(super) fn promisify_callee_end(source: &str, i: usize) -> Option<usize> {
    let i = skip_ws_and_comments(source, i);
    if let Some(after_req) = require_spec_at(source, i, &["util", "node:util"]) {
        return skip_member_named(source, skip_ws_and_comments(source, after_req), "promisify");
    }
    let (ident, after_ident) = take_ident(source, i)?;
    if ident == "promisify" {
        return Some(after_ident);
    }
    if ident == "util" {
        return skip_member_named(
            source,
            skip_ws_and_comments(source, after_ident),
            "promisify",
        );
    }
    None
}

fn args_ref_cp_usage(args: &str, bindings: &ChildProcessBindings, work_left: &mut u64) -> CpMember {
    // One byte-wise pass over the args; the forward scans it triggers
    // (member walks, invoke checks) charge themselves inside the loop.
    spend_scan_work(work_left, args.len());
    let mut scan = JsScan::new();
    let mut slash_ctx = SlashScanContext::default();
    let mut out = CpMember::No;
    while scan.i < args.len() {
        if *work_left == 0 {
            return CpMember::Unresolved;
        }
        if skip_js_atom(&mut scan, args, &mut slash_ctx) {
            continue;
        }
        if let Some(after_mod) = cp_module_expr_at(args, scan.i) {
            let after = skip_closing_parens(args, skip_ws_and_comments(args, after_mod));
            match member_cp_usage(args, after, false, work_left) {
                CpMember::Exec => return CpMember::Exec,
                CpMember::Unresolved => out = CpMember::Unresolved,
                CpMember::No => {}
            }
            slash_ctx.note_inert();
            scan.i = after_mod;
            continue;
        }
        if let Some((ident, after_ident)) = take_ident(args, scan.i) {
            let after = skip_ws_and_comments(args, after_ident);
            let mut member = if bindings.module_aliases.contains(&ident) {
                member_cp_usage(args, after, false, work_left)
            } else {
                CpMember::No
            };
            if member == CpMember::No && !preceded_by_dot(args, scan.i) {
                if bindings.dynamic_fns.contains(&ident) {
                    // `promisify(f)` / `Reflect.apply(f, …)` where `f` is a
                    // dynamically-bound cp member — the wrapped callable
                    // could be exec.
                    member = CpMember::Unresolved;
                } else if bindings.imported_fns.contains(&ident) {
                    member = CpMember::Exec;
                }
            }
            match member {
                CpMember::Exec => return CpMember::Exec,
                CpMember::Unresolved => out = CpMember::Unresolved,
                CpMember::No => {}
            }
            scan.advance_to_with_context(args, after_ident, &mut slash_ctx);
            continue;
        }
        scan.bump_with_context(args, &mut slash_ctx);
    }
    out
}

fn then_callback_body(
    body: &str,
    after_import: usize,
    work_left: &mut u64,
) -> Option<ThenCallbackBody> {
    let after_then = skip_member_named(body, after_import, "then")?;
    let i = skip_ws_and_comments(body, after_then);
    if body.as_bytes().get(i) != Some(&b'(') {
        return None;
    }
    let i = skip_ws_and_comments(body, i + 1);
    take_callback_param_and_body(body, i, work_left)
}

/// Bindings for one `.then` callback: the incoming table plus the
/// callback parameter and any cp-looking assignments in the callback
/// prologue. The fork copies all three sets, so both the copy's heap
/// footprint and the prologue scan are charged to the budget —
/// otherwise `aliases × callbacks` multiplies clone work (and the
/// queue's live memory) quadratically outside any per-input charge.
fn then_callback_bindings(
    body: &str,
    cb: &ThenCallbackBody,
    bindings: &Rc<ChildProcessBindings>,
    work_left: &mut u64,
) -> Option<Rc<ChildProcessBindings>> {
    if !spend_scan_work(work_left, cp_bindings_heap_bytes(bindings)) {
        return None;
    }
    fn total_entries(bindings: &ChildProcessBindings) -> usize {
        bindings.module_aliases.len() + bindings.imported_fns.len() + bindings.dynamic_fns.len()
    }
    let mut extra = (**bindings).clone();
    let entries_before = total_entries(&extra);
    match &cb.param {
        ThenFirstParam::ModuleAlias(alias) => {
            extra.module_aliases.insert(alias.clone());
        }
        ThenFirstParam::Destructure(names) => {
            absorb_cp_imports(names, &mut extra.module_aliases, &mut extra.imported_fns);
        }
    }
    let prologue = body.get(cb.body_start..cb.body_end)?;
    spend_scan_work(work_left, prologue.len());
    collect_assign_bindings(
        prologue,
        &mut extra.module_aliases,
        &mut extra.imported_fns,
        &mut extra.dynamic_fns,
        work_left,
    );
    // Most callbacks add nothing — reuse the parent's allocation rather
    // than piling identical deep copies into the scan queue. (Inserts
    // only ever grow these sets, so unchanged len means unchanged
    // contents.)
    if total_entries(&extra) == entries_before {
        return Some(Rc::clone(bindings));
    }
    Some(Rc::new(extra))
}

/// `const run = m.default.promises.execFile` inside a `.then` callback.
fn collect_assign_bindings(
    source: &str,
    aliases: &mut HashSet<String>,
    imported: &mut HashSet<String>,
    dynamic: &mut HashSet<String>,
    work_left: &mut u64,
) {
    let mut i = 0;
    while i < source.len() {
        i = skip_ws_and_comments(source, i);
        if i >= source.len() {
            break;
        }
        if let Some((ident, next)) = take_ident(source, i) {
            if matches!(ident.as_str(), "const" | "let" | "var") {
                collect_require_binding(source, next, aliases, imported, dynamic, work_left);
            }
            i = next;
            continue;
        }
        i = next_index(source, i);
    }
}

#[derive(Debug, Clone)]
enum ThenFirstParam {
    ModuleAlias(String),
    Destructure(Vec<ImportedName>),
}

struct ThenCallbackBody {
    param: ThenFirstParam,
    param_initializers: Vec<(usize, usize)>,
    body_start: usize,
    body_end: usize,
    after: usize,
    function_flavor: FunctionFlavor,
}

/// Extract the callback parameter list and body span. Every forward
/// scan here is charged to `work_left`: the scan retries this
/// extraction at every position of a `.then` chain, so the spans are
/// re-read once per position and the budget must see each pass.
fn take_callback_param_and_body(
    source: &str,
    mut i: usize,
    work_left: &mut u64,
) -> Option<ThenCallbackBody> {
    i = skip_ws_and_comments(source, i);
    let mut is_async = false;
    if let Some((kw, next)) = take_ident(source, i)
        && kw == "async"
    {
        is_async = true;
        i = skip_ws_and_comments(source, next);
    }
    let bytes = source.as_bytes();
    let mut is_generator = false;
    let is_fn = if let Some((kw, next)) = take_ident(source, i) {
        if kw == "function" {
            i = skip_ws_and_comments(source, next);
            if bytes.get(i) == Some(&b'*') {
                is_generator = true;
                i = skip_ws_and_comments(source, i + 1);
            }
            if let Some((_, next_name)) = take_ident(source, i) {
                i = skip_ws_and_comments(source, next_name);
            }
            true
        } else {
            false
        }
    } else {
        false
    };
    let base_flavor = if is_async {
        FunctionFlavor::ASYNC
    } else {
        FunctionFlavor::NORMAL
    };
    let function_flavor = if is_generator {
        base_flavor.with_generator()
    } else {
        base_flavor
    };
    let param;
    let param_initializers;
    if bytes.get(i) == Some(&b'(') {
        let Some(close) = find_matching(source, i, '(', ')') else {
            spend_scan_work(work_left, source.len() - i);
            return None;
        };
        spend_scan_work(work_left, close + 1 - i);
        let inner_start = i + 1;
        let inner = &source[inner_start..close];
        param = first_then_param(inner)?;
        param_initializers =
            collect_param_initializers(inner, inner_start, function_flavor, work_left)?;
        i = skip_ws_and_comments(source, close + 1);
    } else if !is_fn {
        let (a, next) = take_ident(source, i)?;
        param = ThenFirstParam::ModuleAlias(a);
        param_initializers = Vec::new();
        i = skip_ws_and_comments(source, next);
    } else {
        return None;
    }
    let (body_start, body_end, after) = if is_fn {
        if bytes.get(i) != Some(&b'{') {
            return None;
        }
        let Some(span) = brace_block_span_with_function(source, i, Some(function_flavor)) else {
            spend_scan_work(work_left, source.len() - i);
            return None;
        };
        spend_scan_work(work_left, span.end - i);
        (span.body_start, span.body_end, span.end)
    } else {
        if !slice_at(source, i).starts_with("=>") {
            return None;
        }
        i = skip_ws_and_comments(source, i + 2);
        if bytes.get(i) == Some(&b'{') {
            let Some(span) = brace_block_span_with_function(source, i, Some(function_flavor))
            else {
                spend_scan_work(work_left, source.len() - i);
                return None;
            };
            spend_scan_work(work_left, span.end - i);
            (span.body_start, span.body_end, span.end)
        } else {
            let end = scan_js_expression_until_with_function(source, i, Some(function_flavor));
            spend_scan_work(work_left, end - i);
            source.get(i..end)?;
            (i, end, end)
        }
    };
    Some(ThenCallbackBody {
        param,
        param_initializers,
        body_start,
        body_end,
        after,
        function_flavor,
    })
}

fn first_then_param(inner: &str) -> Option<ThenFirstParam> {
    let i = skip_ws_and_comments(inner, 0);
    if inner.as_bytes().get(i) == Some(&b'{') {
        let close = find_matching(inner, i, '{', '}')?;
        let names = parse_import_list(&inner[i + 1..close]);
        if names.is_empty() {
            return None;
        }
        return Some(ThenFirstParam::Destructure(names));
    }
    take_ident(inner, i).map(|(n, _)| ThenFirstParam::ModuleAlias(n))
}

fn collect_param_initializers(
    inner: &str,
    inner_start: usize,
    function_flavor: FunctionFlavor,
    work_left: &mut u64,
) -> Option<Vec<(usize, usize)>> {
    if !spend_scan_work(work_left, inner.len()) {
        return None;
    }
    let mut spans = Vec::new();
    let mut scan = JsScan::new();
    let mut slash_ctx = SlashScanContext::default();
    while scan.i < inner.len() {
        if scan.skip_inert_with_context(inner, &mut slash_ctx) {
            continue;
        }
        if inner.as_bytes().get(scan.i) == Some(&b'=') && is_param_initializer_equals(inner, scan.i)
        {
            let start = skip_ws_and_comments(inner, scan.i + 1);
            let end = scan_js_initializer_until_with_function(inner, start, Some(function_flavor));
            if !spend_scan_work(work_left, end.saturating_sub(start)) {
                return None;
            }
            if end > start {
                spans.push((inner_start + start, inner_start + end));
            }
            scan.advance_to_with_context(inner, end, &mut slash_ctx);
            continue;
        }
        scan.bump_with_context(inner, &mut slash_ctx);
    }
    Some(spans)
}

fn is_param_initializer_equals(source: &str, i: usize) -> bool {
    let bytes = source.as_bytes();
    bytes.get(i + 1) != Some(&b'=')
        && bytes.get(i + 1) != Some(&b'>')
        && i.checked_sub(1)
            .and_then(|prev| bytes.get(prev))
            .is_none_or(|prev| !matches!(prev, b'=' | b'!' | b'<' | b'>'))
}

fn reflect_or_proto_cp_usage(
    source: &str,
    i: usize,
    bindings: &ChildProcessBindings,
    work_left: &mut u64,
) -> CpMember {
    if let Some(at_paren) = reflect_apply_call_paren(source, i) {
        return first_arg_cp_usage(source, at_paren, bindings, work_left);
    }
    if let Some(at_paren) = function_proto_double_adapter_paren(source, i) {
        return first_arg_cp_usage(source, at_paren, bindings, work_left);
    }
    CpMember::No
}

fn reflect_apply_call_paren(source: &str, i: usize) -> Option<usize> {
    let i = skip_ws_and_comments(source, i);
    let (ident, after) = take_ident(source, i)?;
    if ident != "Reflect" {
        return None;
    }
    let after = skip_ws_and_comments(source, after);
    let after_name = skip_member_named(source, after, "apply")
        .or_else(|| skip_member_named(source, after, "call"))?;
    let after = skip_ws_and_comments(source, after_name);
    if source.as_bytes().get(after) == Some(&b'(') {
        Some(after)
    } else {
        None
    }
}

fn function_proto_double_adapter_paren(source: &str, i: usize) -> Option<usize> {
    let i = skip_ws_and_comments(source, i);
    let (ident, after) = take_ident(source, i)?;
    if ident != "Function" {
        return None;
    }
    let after_proto = skip_member_named(source, skip_ws_and_comments(source, after), "prototype")?;
    let (_, after_a1) = take_fn_adapter(source, skip_ws_and_comments(source, after_proto))?;
    let (_, after_a2) = take_fn_adapter(source, skip_ws_and_comments(source, after_a1))?;
    let after = skip_ws_and_comments(source, after_a2);
    if source.as_bytes().get(after) == Some(&b'(') {
        Some(after)
    } else {
        None
    }
}

fn first_arg_cp_usage(
    source: &str,
    at_paren: usize,
    bindings: &ChildProcessBindings,
    work_left: &mut u64,
) -> CpMember {
    if source.as_bytes().get(at_paren) != Some(&b'(') {
        return CpMember::No;
    }
    let Some(close) = find_matching(source, at_paren, '(', ')') else {
        // An unterminated paren scanned to the end of input.
        spend_scan_work(work_left, source.len() - at_paren);
        return CpMember::No;
    };
    // find_matching and the expression scan below each walk the paren
    // span — re-read at every position nested inside — and the args
    // pass charges itself on top.
    spend_scan_work(work_left, close + 1 - at_paren);
    let inner = &source[at_paren + 1..close];
    let start = skip_ws_and_comments(inner, 0);
    let end = scan_js_expression_until(inner, start);
    spend_scan_work(work_left, end - start);
    let first = inner.get(start..end).unwrap_or("").trim();
    if first.is_empty() {
        CpMember::No
    } else {
        args_ref_cp_usage(first, bindings, work_left)
    }
}

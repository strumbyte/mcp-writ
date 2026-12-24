use std::borrow::Cow;
use std::collections::HashSet;
use std::rc::Rc;

use crate::legislator::source_bind::FunctionFlavor;

use super::super::lex::{
    JsScan, SlashScanContext, brace_block_span_with_function, find_matching, ident_continue_before,
    is_invoked, is_line_or_block_comment, next_index, preceded_by_dot, scan_js_expression_until,
    scan_js_expression_until_with_function, scan_js_initializer_until_with_function,
    skip_angle_type_assertion, skip_angle_type_assertion_at_expression_start, skip_closing_parens,
    skip_member_named, skip_opening_parens, skip_quoted, skip_template_literal,
    skip_ws_and_comments, slice_at, spend_scan_work, take_fn_adapter, take_ident, take_string,
    type_prefix_end,
};
use super::{
    ChildProcessBindings, CpMember, CpRhs, ImportedName, absorb_cp_imports, child_process_bindings,
    classify_cp_rhs, collect_require_binding, cp_bindings_heap_bytes, cp_module_expr_at,
    is_cp_method, is_cp_namespace_hop, parse_import_list, require_spec_at, skip_js_atom,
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

#[derive(Clone)]
enum ScanSource<'a> {
    Borrowed(&'a str),
    Owned(Rc<str>),
}

impl ScanSource<'_> {
    fn as_str(&self) -> &str {
        match self {
            Self::Borrowed(source) => source,
            Self::Owned(source) => source.as_ref(),
        }
    }
}

fn mask_type_ranges(expression: &str, type_ranges: &[(usize, usize)]) -> String {
    let mut bytes = expression.as_bytes().to_vec();
    for &(start, end) in type_ranges {
        let start = start.min(bytes.len());
        let end = end.min(bytes.len());
        if start >= end || !expression.is_char_boundary(start) || !expression.is_char_boundary(end)
        {
            continue;
        }
        for byte in &mut bytes[start..end] {
            if !matches!(*byte, b'\n' | b'\r') {
                *byte = b' ';
            }
        }
    }
    String::from_utf8(bytes).expect("blanking type ranges with ASCII spaces preserves UTF-8")
}

fn initializer_expression<'a>(
    source: &'a str,
    initializer: &ParamInitializer,
    work_left: &mut u64,
) -> Option<Cow<'a, str>> {
    let expression = source.get(initializer.start..initializer.end)?;
    if initializer.relative_type_ranges.is_empty() {
        return Some(Cow::Borrowed(expression));
    }
    if !spend_scan_work(work_left, expression.len().saturating_mul(2)) {
        return None;
    }
    Some(Cow::Owned(mask_type_ranges(
        expression,
        &initializer.relative_type_ranges,
    )))
}

struct ScanWork<'a> {
    source: ScanSource<'a>,
    start: usize,
    end: usize,
    bindings: Rc<ChildProcessBindings>,
    function_flavor: FunctionFlavor,
    expression_start: bool,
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
    let mut out = CpScan::default();
    let mut pending = vec![ScanWork {
        source: ScanSource::Borrowed(body),
        start: 0,
        end: body.len(),
        bindings: Rc::clone(bindings),
        function_flavor,
        expression_start: false,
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
        let Some(text) = work.source.as_str().get(work.start..work.end) else {
            continue;
        };
        let bindings = work.bindings;
        let mut scan = JsScan::new();
        let mut slash_ctx = if work.expression_start {
            SlashScanContext::expression_with_initial_function(work.function_flavor)
        } else {
            SlashScanContext::statement_with_initial_function(work.function_flavor)
        };
        let mut paren_stack: Vec<(usize, CpScan, usize)> = Vec::new();
        while scan.i < text.len() && (!(out.exec && out.unresolved) || !paren_stack.is_empty()) {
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
            if out.exec && out.unresolved && paren_stack.is_empty() {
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
                    if cb.param_scan_unresolved {
                        out.unresolved = true;
                    }
                    let Some(scan_bindings) =
                        then_callback_bindings(text, &cb, &bindings, work_left)
                    else {
                        slash_ctx.note_inert();
                        scan.i = after_mod;
                        continue;
                    };
                    if scan_bindings.unresolved {
                        out.unresolved = true;
                    }
                    pending.push(ScanWork {
                        source: work.source.clone(),
                        start: work.start + cb.body_start,
                        end: work.start + cb.body_end,
                        bindings: Rc::clone(&scan_bindings.body),
                        function_flavor: cb.function_flavor,
                        expression_start: false,
                    });
                    for index in (0..cb.param_initializers.len()).rev() {
                        let initializer = &cb.param_initializers[index];
                        let initializer_bindings = &scan_bindings.initializers[index];
                        let Some(expression) = initializer_expression(text, initializer, work_left)
                        else {
                            out.unresolved = true;
                            continue;
                        };
                        match expression {
                            Cow::Borrowed(_) => pending.push(ScanWork {
                                source: work.source.clone(),
                                start: work.start + initializer.start,
                                end: work.start + initializer.end,
                                bindings: Rc::clone(initializer_bindings),
                                function_flavor: cb.function_flavor,
                                expression_start: true,
                            }),
                            Cow::Owned(masked) => {
                                let end = masked.len();
                                pending.push(ScanWork {
                                    source: ScanSource::Owned(Rc::from(masked)),
                                    start: 0,
                                    end,
                                    bindings: Rc::clone(initializer_bindings),
                                    function_flavor: cb.function_flavor,
                                    expression_start: true,
                                });
                            }
                        }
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
                if matches!(ident.as_str(), "async" | "function")
                    && let Some(scope) = nested_param_scope_at(text, scan.i, &bindings, work_left)
                {
                    let (after, unresolved) = queue_nested_param_scope(
                        scope,
                        text,
                        &work.source,
                        work.start,
                        &bindings,
                        &mut pending,
                        work_left,
                    );
                    out.unresolved |= unresolved;
                    slash_ctx.note_inert();
                    scan.i = after;
                    continue;
                }
                if binding_has_cp_name(&bindings, &ident)
                    && slice_at(text, after).starts_with("=>")
                    && let Some(scope) = nested_param_scope_at(text, scan.i, &bindings, work_left)
                {
                    let (after, unresolved) = queue_nested_param_scope(
                        scope,
                        text,
                        &work.source,
                        work.start,
                        &bindings,
                        &mut pending,
                        work_left,
                    );
                    out.unresolved |= unresolved;
                    slash_ctx.note_inert();
                    scan.i = after;
                    continue;
                }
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
            match text.as_bytes()[scan.i] {
                b'(' => {
                    paren_stack.push((scan.i, out, pending.len()));
                }
                b')' => {
                    let arrow = skip_ws_and_comments(text, scan.i + 1);
                    if let Some((open, before_params, pending_before_params)) = paren_stack.pop()
                        && slice_at(text, arrow).starts_with("=>")
                        && let Some(scope) = nested_param_scope_at(text, open, &bindings, work_left)
                    {
                        out = before_params;
                        pending.truncate(pending_before_params);
                        let (after, unresolved) = queue_nested_param_scope(
                            scope,
                            text,
                            &work.source,
                            work.start,
                            &bindings,
                            &mut pending,
                            work_left,
                        );
                        out.unresolved |= unresolved;
                        slash_ctx.note_inert();
                        scan.i = after;
                        continue;
                    }
                }
                _ => {}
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

struct NestedParamScope {
    body_start: usize,
    body_end: usize,
    after: usize,
    param_names: HashSet<String>,
    initializers: Vec<ParamInitializer>,
    scan_unresolved: bool,
    function_flavor: FunctionFlavor,
}

fn binding_has_cp_name(bindings: &ChildProcessBindings, name: &str) -> bool {
    bindings.module_aliases.contains(name)
        || bindings.imported_fns.contains(name)
        || bindings.dynamic_fns.contains(name)
}

fn bindings_without_shadowed(
    bindings: &Rc<ChildProcessBindings>,
    shadowed: &HashSet<String>,
    work_left: &mut u64,
) -> Option<Rc<ChildProcessBindings>> {
    if shadowed.is_empty()
        || !shadowed
            .iter()
            .any(|name| binding_has_cp_name(bindings, name))
    {
        return Some(Rc::clone(bindings));
    }
    if !spend_scan_work(work_left, cp_bindings_heap_bytes(bindings)) {
        return None;
    }
    let mut narrowed = (**bindings).clone();
    for name in shadowed {
        narrowed.module_aliases.remove(name);
        narrowed.imported_fns.remove(name);
        narrowed.dynamic_fns.remove(name);
    }
    Some(Rc::new(narrowed))
}

fn nested_param_scope_at(
    source: &str,
    start: usize,
    bindings: &Rc<ChildProcessBindings>,
    work_left: &mut u64,
) -> Option<NestedParamScope> {
    let cb = take_callback_param_and_body(source, start, work_left)?;
    let shadows_cp = cb
        .param_bound_names
        .iter()
        .any(|name| binding_has_cp_name(bindings, name));
    let has_defaults = cb
        .param_initializers
        .iter()
        .any(|initializer| matches!(&initializer.kind, ParamInitializerKind::Default(_)));
    if !shadows_cp && !has_defaults {
        return None;
    }
    let ThenCallbackBody {
        param_bound_names,
        param_initializers,
        param_scan_unresolved,
        body_start,
        body_end,
        after,
        function_flavor,
        ..
    } = cb;
    Some(NestedParamScope {
        body_start,
        body_end,
        after,
        param_names: param_bound_names,
        initializers: param_initializers,
        scan_unresolved: param_scan_unresolved,
        function_flavor,
    })
}

fn queue_nested_scope_work<'a>(
    pending: &mut Vec<ScanWork<'a>>,
    work_source: &ScanSource<'a>,
    work_start: usize,
    text: &str,
    scope: &NestedParamScope,
    bindings: &ParamDefaultScanBindings,
    work_left: &mut u64,
) -> bool {
    pending.push(ScanWork {
        source: work_source.clone(),
        start: work_start + scope.body_start,
        end: work_start + scope.body_end,
        bindings: Rc::clone(&bindings.after_defaults),
        function_flavor: scope.function_flavor,
        expression_start: false,
    });
    let mut unresolved = false;
    for index in (0..scope.initializers.len()).rev() {
        let initializer = &scope.initializers[index];
        let initializer_bindings = &bindings.initializers[index];
        let Some(expression) = initializer_expression(text, initializer, work_left) else {
            unresolved = true;
            continue;
        };
        match expression {
            Cow::Borrowed(_) => pending.push(ScanWork {
                source: work_source.clone(),
                start: work_start + initializer.start,
                end: work_start + initializer.end,
                bindings: Rc::clone(initializer_bindings),
                function_flavor: scope.function_flavor,
                expression_start: true,
            }),
            Cow::Owned(masked) => {
                let end = masked.len();
                pending.push(ScanWork {
                    source: ScanSource::Owned(Rc::from(masked)),
                    start: 0,
                    end,
                    bindings: Rc::clone(initializer_bindings),
                    function_flavor: scope.function_flavor,
                    expression_start: true,
                });
            }
        }
    }
    unresolved
}

fn queue_nested_param_scope<'a>(
    scope: NestedParamScope,
    text: &str,
    work_source: &ScanSource<'a>,
    work_start: usize,
    bindings: &Rc<ChildProcessBindings>,
    pending: &mut Vec<ScanWork<'a>>,
    work_left: &mut u64,
) -> (usize, bool) {
    let after = scope.after;
    let mut unresolved = scope.scan_unresolved;
    let Some(narrowed) = bindings_without_shadowed(bindings, &scope.param_names, work_left) else {
        return (after, true);
    };
    let Some(default_bindings) = scan_param_default_bindings(
        text,
        &scope.initializers,
        narrowed,
        scope.function_flavor,
        work_left,
    ) else {
        return (after, true);
    };
    unresolved |= default_bindings.unresolved;
    unresolved |= queue_nested_scope_work(
        pending,
        work_source,
        work_start,
        text,
        &scope,
        &default_bindings,
        work_left,
    );
    (after, unresolved)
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

struct ThenCallbackScanBindings {
    body: Rc<ChildProcessBindings>,
    initializers: Vec<Rc<ChildProcessBindings>>,
    unresolved: bool,
}

fn consume_balanced_call(source: &str, open: usize, work_left: &mut u64) -> Option<usize> {
    if source.as_bytes().get(open) != Some(&b'(') {
        return None;
    }
    let Some(close) = find_matching(source, open, '(', ')') else {
        spend_scan_work(work_left, source.len().saturating_sub(open));
        return None;
    };
    if !spend_scan_work(work_left, close + 1 - open) {
        return None;
    }
    Some(close + 1)
}

fn call_open_at(source: &str, i: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    if bytes.get(i) == Some(&b'(') {
        return Some(i);
    }
    if bytes.get(i) == Some(&b'?') && bytes.get(i + 1) == Some(&b'.') {
        let open = skip_ws_and_comments(source, i + 2);
        return (bytes.get(open) == Some(&b'(')).then_some(open);
    }
    None
}

fn invocation_postfix_end(
    source: &str,
    mut at: usize,
    end: usize,
    work_left: &mut u64,
) -> Option<usize> {
    loop {
        at = skip_ws_and_comments(source, at);
        if let Some(open) = call_open_at(source, at) {
            let after_call = consume_balanced_call(source, open, work_left)?;
            return (after_call <= end).then_some(after_call);
        }
        let (adapter, after_adapter) = take_fn_adapter(source, at)?;
        let open = skip_ws_and_comments(source, after_adapter);
        let after_call = consume_balanced_call(source, open, work_left)?;
        if after_call > end {
            return None;
        }
        match adapter.as_str() {
            "call" | "apply" => return Some(after_call),
            "bind" => at = after_call,
            _ => return None,
        }
    }
}

fn consume_type_assertion(source: &str, start: usize, work_left: &mut u64) -> Option<usize> {
    let start = skip_ws_and_comments(source, start);
    let end = type_prefix_end(source, start, source.len())?;
    if end <= start || !spend_scan_work(work_left, end - start) {
        return None;
    }
    Some(end)
}

fn cp_alias_postfix_is_complete(source: &str, mut at: usize, work_left: &mut u64) -> bool {
    loop {
        at = skip_ws_and_comments(source, at);
        while source.as_bytes().get(at) == Some(&b')') {
            at = skip_ws_and_comments(source, at + 1);
        }
        if at >= source.len() {
            return true;
        }
        if source.as_bytes().get(at) == Some(&b'!') && source.as_bytes().get(at + 1) != Some(&b'=')
        {
            at += 1;
            continue;
        }
        if source.as_bytes().get(at) == Some(&b'<') {
            let Some(after_type) = skip_angle_type_assertion(source, at) else {
                return false;
            };
            at = after_type;
            continue;
        }
        if let Some((adapter, after_adapter)) = take_fn_adapter(source, at) {
            if adapter != "bind" {
                return false;
            }
            let open = skip_ws_and_comments(source, after_adapter);
            let Some(after_call) = consume_balanced_call(source, open, work_left) else {
                return false;
            };
            at = after_call;
            continue;
        }
        if let Some((keyword, after_keyword)) = take_ident(source, at)
            && matches!(keyword.as_str(), "as" | "satisfies")
        {
            let Some(after_type) = consume_type_assertion(source, after_keyword, work_left) else {
                return false;
            };
            at = after_type;
            continue;
        }
        return false;
    }
}

fn classify_complete_cp_rhs(
    source: &str,
    start: usize,
    aliases: &HashSet<String>,
    imported: &HashSet<String>,
    dynamic: &HashSet<String>,
    work_left: &mut u64,
) -> Option<CpRhs> {
    let (rhs, core_end) = classify_cp_rhs(source, start, aliases, imported, dynamic, work_left)?;
    cp_alias_postfix_is_complete(source, core_end, work_left).then_some(rhs)
}

fn insert_default_binding(
    current: &mut Rc<ChildProcessBindings>,
    rhs: CpRhs,
    name: &str,
    work_left: &mut u64,
) -> Option<()> {
    let already_bound = match rhs {
        CpRhs::Module | CpRhs::PromisesNs => current.module_aliases.contains(name),
        CpRhs::Method => current.imported_fns.contains(name),
        CpRhs::Unresolved => current.dynamic_fns.contains(name),
    };
    if already_bound {
        return Some(());
    }
    if !spend_scan_work(work_left, cp_bindings_heap_bytes(current)) {
        return None;
    }
    let mut next = (**current).clone();
    match rhs {
        CpRhs::Module | CpRhs::PromisesNs => {
            next.module_aliases.insert(name.to_string());
        }
        CpRhs::Method => {
            next.imported_fns.insert(name.to_string());
        }
        CpRhs::Unresolved => {
            next.dynamic_fns.insert(name.to_string());
        }
    }
    *current = Rc::new(next);
    Some(())
}

fn param_default_rhs_invokes_cp(
    expression: &str,
    bindings: &ChildProcessBindings,
    work_left: &mut u64,
) -> bool {
    let start = skip_opening_parens(expression, skip_ws_and_comments(expression, 0));
    if let Some(after_mod) = cp_module_expr_at(expression, start) {
        let after = skip_closing_parens(expression, skip_ws_and_comments(expression, after_mod));
        return member_cp_usage(expression, after, true, work_left) == CpMember::Exec;
    }
    let Some((ident, after_ident)) = take_ident(expression, start) else {
        return false;
    };
    let after = skip_ws_and_comments(expression, after_ident);
    if bindings.module_aliases.contains(&ident) {
        return member_cp_usage(expression, after, true, work_left) == CpMember::Exec;
    }
    bindings.imported_fns.contains(&ident) && is_invoked(expression, after, work_left)
}

fn is_object_key_position(
    source: &str,
    after_ident: usize,
    previous_significant: Option<u8>,
) -> bool {
    if source
        .as_bytes()
        .get(skip_ws_and_comments(source, after_ident))
        != Some(&b':')
    {
        return false;
    }
    matches!(previous_significant, Some(b'{' | b','))
}

fn param_default_has_uninvoked_cp_reference(
    expression: &str,
    bindings: &ChildProcessBindings,
    function_flavor: FunctionFlavor,
    work_left: &mut u64,
) -> bool {
    if !spend_scan_work(work_left, expression.len()) {
        return true;
    }
    let mut scan = JsScan::new();
    let mut slash_ctx = SlashScanContext::statement_with_initial_function(function_flavor);
    let mut previous_significant = None;
    while scan.i < expression.len() {
        if *work_left == 0 {
            return true;
        }
        let atom_start = scan.i;
        if skip_js_atom(&mut scan, expression, &mut slash_ctx) {
            if expression.as_bytes().get(atom_start).is_some_and(|byte| {
                !byte.is_ascii_whitespace() && !is_line_or_block_comment(expression, atom_start)
            }) {
                previous_significant = expression.as_bytes().get(atom_start).copied();
            }
            continue;
        }
        let start = scan.i;
        if let Some(after_mod) = cp_module_expr_at(expression, start) {
            if !param_default_rhs_invokes_cp(slice_at(expression, start), bindings, work_left) {
                return true;
            }
            scan.advance_to_with_context(expression, after_mod, &mut slash_ctx);
            previous_significant = Some(0);
            continue;
        }
        if let Some((ident, after_ident)) = take_ident(expression, start) {
            if !preceded_by_dot(expression, start)
                && (bindings.module_aliases.contains(&ident)
                    || bindings.imported_fns.contains(&ident)
                    || bindings.dynamic_fns.contains(&ident))
                && !is_object_key_position(expression, after_ident, previous_significant)
                && (bindings.dynamic_fns.contains(&ident)
                    || !param_default_rhs_invokes_cp(
                        slice_at(expression, start),
                        bindings,
                        work_left,
                    ))
            {
                return true;
            }
            scan.advance_to_with_context(expression, after_ident, &mut slash_ctx);
            previous_significant = Some(0);
            continue;
        }
        let byte = expression.as_bytes()[scan.i];
        scan.bump_with_context(expression, &mut slash_ctx);
        previous_significant = Some(byte);
    }
    false
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LowOperatorKind {
    Assignment,
    ConditionalQuestion,
    ConditionalColon,
    Logical,
}

#[derive(Clone, Copy)]
struct LowOperator {
    kind: LowOperatorKind,
    at: usize,
    len: usize,
}

impl LowOperator {
    fn is_logical_assignment(&self) -> bool {
        self.kind == LowOperatorKind::Logical && self.len == 3
    }
}

struct LowOperatorScan {
    operators: Vec<LowOperator>,
    first_assignment: Option<usize>,
    ambiguous: bool,
}

struct ArrowBodyScanDepth {
    conditional: usize,
    delimiter: i32,
}

impl LowOperatorScan {
    fn ambiguous() -> Self {
        Self {
            operators: Vec::new(),
            first_assignment: None,
            ambiguous: true,
        }
    }
}

fn logical_assignment_operator_len_at(source: &str, i: usize) -> Option<usize> {
    let rest = slice_at(source, i);
    const LOGICAL_OPERATORS: &[&str] = &["||=", "&&=", "??="];
    for operator in LOGICAL_OPERATORS {
        if rest.starts_with(operator) {
            return Some(operator.len());
        }
    }
    None
}

fn assignment_operator_len_at(source: &str, i: usize) -> Option<usize> {
    let rest = slice_at(source, i);
    const COMPOUND_OPERATORS: &[&str] = &[
        ">>>=", "**=", "<<=", ">>=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
    ];
    for operator in COMPOUND_OPERATORS {
        if rest.starts_with(operator) {
            return Some(operator.len());
        }
    }
    if !rest.starts_with('=') || rest.starts_with("==") || rest.starts_with("=>") {
        return None;
    }
    if i.checked_sub(1)
        .and_then(|index| source.as_bytes().get(index))
        .is_some_and(|previous| b"=!<>+-*/%&|^?".contains(previous))
    {
        return None;
    }
    Some(1)
}

fn conditional_question_at(source: &str, i: usize) -> bool {
    let bytes = source.as_bytes();
    if bytes.get(i) != Some(&b'?') {
        return false;
    }
    match bytes.get(i + 1) {
        Some(b'?') => false,
        Some(b'.') => bytes.get(i + 2).is_some_and(|byte| byte.is_ascii_digit()),
        _ => true,
    }
}

fn note_ascii_operator(slash_ctx: &mut SlashScanContext, source: &str, start: usize, len: usize) {
    for index in start..start + len {
        slash_ctx.note_byte(source.as_bytes()[index]);
    }
}

/// Returns where the whitespace and comments that end at `at` begin, or `at` when there are none.
///
/// `trivia` holds the ranges the forward scan skipped, in source order. Reading backwards from the
/// text alone could not tell a comment from a string or regex literal that ends the same way.
fn preceding_trivia_start(trivia: &[(usize, usize)], at: usize) -> usize {
    trivia
        .binary_search_by_key(&at, |&(_, end)| end)
        .map_or(at, |index| trivia[index].0)
}

fn open_paren_can_be_arrow_params(
    source: &str,
    scan_start: usize,
    open: usize,
    trivia: &[(usize, usize)],
    work_left: &mut u64,
) -> bool {
    let bytes = source.as_bytes();
    let at = preceding_trivia_start(trivia, open);
    if !spend_scan_work(work_left, open - at) {
        return false;
    }
    if at <= scan_start {
        return true;
    }
    let previous = bytes[at - 1];
    if previous.is_ascii_alphanumeric() || matches!(previous, b'_' | b'$') {
        let mut start = at - 1;
        while start > scan_start {
            let c = bytes[start - 1];
            if !c.is_ascii_alphanumeric() && !matches!(c, b'_' | b'$') {
                break;
            }
            start -= 1;
        }
        if !spend_scan_work(work_left, at - start) {
            return false;
        }
        let before = preceding_trivia_start(trivia, start);
        if !spend_scan_work(work_left, start - before) {
            return false;
        }
        let preceded_by_dot = before > scan_start && bytes[before - 1] == b'.';
        let preceded_by_unicode_ident = start > scan_start && !bytes[start - 1].is_ascii();
        return source.get(start..at) == Some("async")
            && !preceded_by_dot
            && !preceded_by_unicode_ident;
    }
    match previous {
        b'?' => !matches!(
            at.checked_sub(2).and_then(|before| bytes.get(before)),
            Some(b'.' | b'?')
        ),
        b':' | b',' | b'(' | b'[' | b'{' => true,
        b'=' => !matches!(
            at.checked_sub(2).and_then(|before| bytes.get(before)),
            Some(b'=' | b'!' | b'<' | b'>')
        ),
        b'>' => at.checked_sub(2).and_then(|before| bytes.get(before)) == Some(&b'='),
        _ => false,
    }
}

fn closed_paren_is_arrow_params(
    source: &str,
    scan_start: usize,
    (open, close): (usize, usize),
    trivia: &[(usize, usize)],
    function_flavor: FunctionFlavor,
    work_left: &mut u64,
) -> bool {
    if !open_paren_can_be_arrow_params(source, scan_start, open, trivia, work_left) {
        return false;
    }
    let Some(inner) = source.get(open + 1..close) else {
        return false;
    };
    collect_param_initializers(inner, open + 1, function_flavor, work_left)
        .is_some_and(|scan| !scan.unresolved)
}

fn conditional_separator_ahead(
    expression: &str,
    start: usize,
    end: usize,
    function_flavor: FunctionFlavor,
    work_left: &mut u64,
) -> bool {
    if start >= end || !spend_scan_work(work_left, end - start) {
        return false;
    }
    let bytes = expression.as_bytes();
    let mut slash_ctx = SlashScanContext::expression_with_initial_function(function_flavor);
    let mut nested_questions = 0usize;
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut brace = 0i32;
    let mut paren_opens: Vec<usize> = Vec::new();
    let mut previous_close_paren: Option<(usize, usize)> = None;
    let mut trivia: Vec<(usize, usize)> = Vec::new();
    let mut i = start;
    while i < end {
        if !bytes[i].is_ascii() {
            let Some(c) = expression.get(i..).and_then(|rest| rest.chars().next()) else {
                return false;
            };
            slash_ctx.note_char(c);
            previous_close_paren = None;
            i += c.len_utf8();
            continue;
        }
        let c = bytes[i];
        if c.is_ascii_whitespace() || is_line_or_block_comment(expression, i) {
            slash_ctx.note_trivia();
            let next = skip_ws_and_comments(expression, i).min(end);
            trivia.push((i, next));
            i = next;
            continue;
        }
        if c == b'/' {
            let next = slash_ctx.skip_regex_or_slash(expression, i);
            if next > end {
                return false;
            }
            previous_close_paren = None;
            i = next;
            continue;
        }
        if matches!(c, b'"' | b'\'') {
            slash_ctx.note_inert();
            let next = skip_quoted(expression, i);
            if next > end {
                return false;
            }
            previous_close_paren = None;
            i = next;
            continue;
        }
        if c == b'`' {
            slash_ctx.note_inert();
            let next = skip_template_literal(expression, i);
            if next > end {
                return false;
            }
            previous_close_paren = None;
            i = next;
            continue;
        }
        let depth0 = paren == 0 && bracket == 0 && brace == 0;
        if depth0 && c == b'?' && bytes.get(i + 1) == Some(&b'?') {
            note_ascii_operator(&mut slash_ctx, expression, i, 2);
            previous_close_paren = None;
            i += 2;
            continue;
        }
        if depth0 && c == b'?' && conditional_question_at(expression, i) {
            nested_questions += 1;
            note_ascii_operator(&mut slash_ctx, expression, i, 1);
            previous_close_paren = None;
            i += 1;
            continue;
        }
        if depth0
            && c == b':'
            && let Some(parens) = previous_close_paren
            && closed_paren_is_arrow_params(
                expression,
                start,
                parens,
                &trivia,
                function_flavor,
                work_left,
            )
        {
            let type_scan = scan_arrow_return_type_annotation(expression, i + 1);
            if !spend_scan_work(work_left, type_scan.end.saturating_sub(i)) {
                return false;
            }
            if !type_scan.unresolved
                && type_scan.end.saturating_add(2) <= end
                && slice_at(expression, type_scan.end).starts_with("=>")
            {
                slash_ctx.note_inert();
                previous_close_paren = None;
                i = type_scan.end;
                continue;
            }
        }
        if depth0 && c == b':' {
            if nested_questions == 0 {
                return true;
            }
            nested_questions -= 1;
            note_ascii_operator(&mut slash_ctx, expression, i, 1);
            previous_close_paren = None;
            i += 1;
            continue;
        }
        let mut closed_paren_open = None;
        match c {
            b'(' => {
                paren_opens.push(i);
                paren += 1;
            }
            b')' => {
                if paren == 0 {
                    return false;
                }
                closed_paren_open = paren_opens.pop();
                paren -= 1;
            }
            b'[' => bracket += 1,
            b']' => {
                if bracket == 0 {
                    return false;
                }
                bracket -= 1;
            }
            b'{' => brace += 1,
            b'}' => {
                if brace == 0 {
                    return false;
                }
                brace -= 1;
            }
            _ => {}
        }
        previous_close_paren = closed_paren_open.map(|open| (open, i));
        slash_ctx.note_byte(c);
        i += 1;
    }
    false
}

fn scan_low_operators(
    expression: &str,
    start: usize,
    end: usize,
    function_flavor: FunctionFlavor,
    work_left: &mut u64,
) -> Option<LowOperatorScan> {
    let bytes = expression.as_bytes();
    let mut slash_ctx = SlashScanContext::expression_with_initial_function(function_flavor);
    let mut operators = Vec::new();
    let mut first_assignment = None;
    let mut arrow_body_depths: Vec<ArrowBodyScanDepth> = Vec::new();
    let mut conditional_depth = 0usize;
    let mut paren_opens: Vec<usize> = Vec::new();
    let mut previous_close_paren: Option<(usize, usize)> = None;
    let mut trivia: Vec<(usize, usize)> = Vec::new();
    let mut opaque = false;
    let mut angle_ambiguous = false;
    let mut i = start;
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut brace = 0i32;
    while i < end {
        if !bytes[i].is_ascii() {
            let c = expression.get(i..)?.chars().next()?;
            slash_ctx.note_char(c);
            previous_close_paren = None;
            i += c.len_utf8();
            continue;
        }
        let c = bytes[i];
        if c.is_ascii_whitespace() || is_line_or_block_comment(expression, i) {
            slash_ctx.note_trivia();
            let next = skip_ws_and_comments(expression, i);
            if next > end {
                spend_scan_work(work_left, next - end);
            }
            let next = next.min(end);
            trivia.push((i, next));
            i = next;
            continue;
        }
        if c == b'/' {
            let next = slash_ctx.skip_regex_or_slash(expression, i);
            if next > end {
                spend_scan_work(work_left, next - end);
                return None;
            }
            previous_close_paren = None;
            i = next;
            continue;
        }
        if matches!(c, b'"' | b'\'') {
            slash_ctx.note_inert();
            let next = skip_quoted(expression, i);
            if next > end {
                spend_scan_work(work_left, next - end);
                return None;
            }
            previous_close_paren = None;
            i = next;
            continue;
        }
        if c == b'`' {
            slash_ctx.note_inert();
            let next = skip_template_literal(expression, i);
            if next > end {
                spend_scan_work(work_left, next - end);
                return None;
            }
            previous_close_paren = None;
            i = next;
            continue;
        }
        let depth0 = paren == 0 && bracket == 0 && brace == 0;
        if depth0 && c == b'<' {
            if let Some(after_type) = skip_angle_type_assertion(expression, i) {
                if !spend_scan_work(work_left, after_type - i) || after_type > end {
                    return None;
                }
                slash_ctx.note_inert();
                previous_close_paren = None;
                i = after_type;
                continue;
            }
            angle_ambiguous = true;
        }
        if depth0
            && matches!(c, b'a' | b's')
            && !ident_continue_before(expression, i)
            && !preceded_by_dot(expression, i)
            && let Some((keyword, after_keyword)) = take_ident(expression, i)
            && matches!(keyword.as_str(), "as" | "satisfies")
        {
            let type_start = skip_ws_and_comments(expression, after_keyword);
            let Some(type_end) = type_prefix_end(expression, type_start, end) else {
                spend_scan_work(work_left, end.saturating_sub(type_start));
                return Some(LowOperatorScan::ambiguous());
            };
            if !spend_scan_work(work_left, type_end.saturating_sub(type_start)) {
                return None;
            }
            let after_type = skip_ws_and_comments(expression, type_end);
            if let Some((next, _)) = take_ident(expression, after_type)
                && next == "extends"
            {
                return Some(LowOperatorScan::ambiguous());
            }
            slash_ctx.note_inert();
            previous_close_paren = None;
            i = type_end;
            continue;
        }
        if c == b'=' && bytes.get(i + 1) == Some(&b'>') {
            let body_start = skip_ws_and_comments(expression, i + 2);
            if body_start >= end || bytes.get(body_start) != Some(&b'{') {
                arrow_body_depths.push(ArrowBodyScanDepth {
                    conditional: conditional_depth,
                    delimiter: paren + bracket + brace,
                });
            }
            note_ascii_operator(&mut slash_ctx, expression, i, 2);
            previous_close_paren = None;
            i += 2;
            continue;
        }
        if let Some(len) = logical_assignment_operator_len_at(expression, i) {
            if arrow_body_depths.is_empty() {
                if !depth0 && first_assignment.is_none() {
                    first_assignment = Some(i);
                }
                if depth0 {
                    operators.push(LowOperator {
                        kind: LowOperatorKind::Logical,
                        at: i,
                        len,
                    });
                }
            }
            note_ascii_operator(&mut slash_ctx, expression, i, len);
            previous_close_paren = None;
            i += len;
            continue;
        }
        if let Some(len) = assignment_operator_len_at(expression, i) {
            if arrow_body_depths.is_empty() {
                if first_assignment.is_none() {
                    first_assignment = Some(i);
                }
                if depth0 {
                    operators.push(LowOperator {
                        kind: LowOperatorKind::Assignment,
                        at: i,
                        len,
                    });
                }
            }
            note_ascii_operator(&mut slash_ctx, expression, i, len);
            previous_close_paren = None;
            i += len;
            continue;
        }
        if depth0
            && c == b':'
            && let Some(parens) = previous_close_paren
            && closed_paren_is_arrow_params(
                expression,
                start,
                parens,
                &trivia,
                function_flavor,
                work_left,
            )
        {
            let type_scan = scan_arrow_return_type_annotation(expression, i + 1);
            if !spend_scan_work(work_left, type_scan.end.saturating_sub(i)) {
                return None;
            }
            if !type_scan.unresolved
                && type_scan.end.saturating_add(2) <= end
                && slice_at(expression, type_scan.end).starts_with("=>")
                && (conditional_depth == 0
                    || conditional_separator_ahead(
                        expression,
                        type_scan.end + 2,
                        end,
                        function_flavor,
                        work_left,
                    ))
            {
                slash_ctx.note_inert();
                previous_close_paren = None;
                i = type_scan.end;
                continue;
            }
        }
        if depth0 {
            if c == b',' {
                opaque = true;
            }
            let token = match c {
                b'?' if bytes.get(i + 1) == Some(&b'?') => Some((LowOperatorKind::Logical, 2)),
                b'&' if bytes.get(i + 1) == Some(&b'&') => Some((LowOperatorKind::Logical, 2)),
                b'|' if bytes.get(i + 1) == Some(&b'|') => Some((LowOperatorKind::Logical, 2)),
                b'?' if conditional_question_at(expression, i) => {
                    Some((LowOperatorKind::ConditionalQuestion, 1))
                }
                b':' => Some((LowOperatorKind::ConditionalColon, 1)),
                _ => None,
            };
            if let Some((kind, len)) = token {
                let inside_arrow_body = match kind {
                    LowOperatorKind::ConditionalQuestion => {
                        let inside_arrow_body = !arrow_body_depths.is_empty();
                        conditional_depth += 1;
                        inside_arrow_body
                    }
                    LowOperatorKind::ConditionalColon => {
                        while arrow_body_depths
                            .last()
                            .is_some_and(|depth| depth.conditional == conditional_depth)
                        {
                            arrow_body_depths.pop();
                        }
                        conditional_depth = conditional_depth.saturating_sub(1);
                        !arrow_body_depths.is_empty()
                    }
                    _ => !arrow_body_depths.is_empty(),
                };
                if !inside_arrow_body {
                    operators.push(LowOperator { kind, at: i, len });
                }
                note_ascii_operator(&mut slash_ctx, expression, i, len);
                previous_close_paren = None;
                i += len;
                continue;
            }
        }
        let mut closed_paren_open = None;
        match c {
            b'(' => {
                paren_opens.push(i);
                paren += 1;
            }
            b')' => {
                if paren == 0 {
                    return None;
                }
                closed_paren_open = paren_opens.pop();
                paren -= 1;
            }
            b'[' => bracket += 1,
            b']' => {
                if bracket == 0 {
                    return None;
                }
                bracket -= 1;
            }
            b'{' => brace += 1,
            b'}' => {
                if brace == 0 {
                    return None;
                }
                brace -= 1;
            }
            _ => {}
        }
        previous_close_paren = closed_paren_open.map(|open| (open, i));
        let delimiter_depth = paren + bracket + brace;
        while arrow_body_depths.last().is_some_and(|depth| {
            delimiter_depth < depth.delimiter || (c == b',' && delimiter_depth == depth.delimiter)
        }) {
            arrow_body_depths.pop();
        }
        slash_ctx.note_byte(c);
        i += 1;
    }
    if paren != 0 || bracket != 0 || brace != 0 {
        return None;
    }
    Some(LowOperatorScan {
        ambiguous: opaque || (angle_ambiguous && !operators.is_empty()),
        operators,
        first_assignment,
    })
}

fn trim_expression_range(source: &str, start: usize, mut end: usize) -> (usize, usize) {
    let start = skip_ws_and_comments(source, start).min(end);
    while end > start && source.as_bytes()[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    (start, end)
}

fn cp_preserving_postfix(source: &str, mut at: usize, end: usize, work_left: &mut u64) -> bool {
    loop {
        at = skip_ws_and_comments(source, at);
        if at >= end {
            return true;
        }
        if source.as_bytes().get(at) == Some(&b'!') && source.as_bytes().get(at + 1) != Some(&b'=')
        {
            at += 1;
            continue;
        }
        if let Some((adapter, after_adapter)) = take_fn_adapter(source, at) {
            if adapter != "bind" {
                return false;
            }
            let open = skip_ws_and_comments(source, after_adapter);
            let Some(after_call) = consume_balanced_call(source, open, work_left) else {
                return false;
            };
            if after_call > end {
                return false;
            }
            at = after_call;
            continue;
        }
        if let Some((keyword, after_keyword)) = take_ident(source, at)
            && matches!(keyword.as_str(), "as" | "satisfies")
        {
            let type_start = skip_ws_and_comments(source, after_keyword);
            let Some(type_end) = type_prefix_end(source, type_start, end) else {
                spend_scan_work(work_left, end.saturating_sub(type_start));
                return false;
            };
            if !spend_scan_work(work_left, type_end.saturating_sub(at)) {
                return false;
            }
            at = type_end;
            continue;
        }
        return false;
    }
}

fn transparent_paren_range(
    source: &str,
    start: usize,
    end: usize,
    work_left: &mut u64,
) -> Option<(usize, usize)> {
    if source.as_bytes().get(start) != Some(&b'(') {
        return None;
    }
    let Some(close) = find_matching(source, start, '(', ')') else {
        spend_scan_work(work_left, source.len().saturating_sub(start));
        return None;
    };
    if !spend_scan_work(work_left, close + 1 - start) {
        return None;
    }
    if close + 1 > end {
        return None;
    }
    if close + 1 == end || cp_preserving_postfix(source, close + 1, end, work_left) {
        return Some((start + 1, close));
    }
    None
}

fn opaque_default_can_supply_cp_reference(
    expression: &str,
    start: usize,
    end: usize,
    bindings: &ChildProcessBindings,
    function_flavor: FunctionFlavor,
    work_left: &mut u64,
) -> bool {
    let Some(fragment) = expression.get(start..end) else {
        return true;
    };
    param_default_has_uninvoked_cp_reference(fragment, bindings, function_flavor, work_left)
}

struct InvokedConciseArrowBody {
    body_start: usize,
    body_end: usize,
    param_bound_names: HashSet<String>,
    param_initializers: Vec<ParamInitializer>,
    function_flavor: FunctionFlavor,
}

fn invoked_concise_arrow_body_range(
    fragment: &str,
    work_left: &mut u64,
) -> Option<InvokedConciseArrowBody> {
    let open = skip_ws_and_comments(fragment, 0);
    if fragment.as_bytes().get(open) != Some(&b'(') {
        return None;
    }
    let Some(close) = find_matching(fragment, open, '(', ')') else {
        spend_scan_work(work_left, fragment.len().saturating_sub(open));
        return None;
    };
    if close >= fragment.len() || !spend_scan_work(work_left, close + 1 - open) {
        return None;
    }
    let arrow_start = skip_ws_and_comments(fragment, open + 1);
    let callback = take_callback_param_and_body(fragment, arrow_start, work_left)?;
    if callback.after != close || callback.body_end != callback.after {
        return None;
    }
    let invocation_end = invocation_postfix_end(fragment, close + 1, fragment.len(), work_left)?;
    if !cp_preserving_postfix(fragment, invocation_end, fragment.len(), work_left) {
        return None;
    }
    Some(InvokedConciseArrowBody {
        body_start: callback.body_start,
        body_end: callback.body_end,
        param_bound_names: callback.param_bound_names,
        param_initializers: callback.param_initializers,
        function_flavor: callback.function_flavor,
    })
}

fn cp_leaf_can_supply_cp_reference(
    expression: &str,
    start: usize,
    end: usize,
    bindings: &ChildProcessBindings,
    work_left: &mut u64,
) -> bool {
    if !spend_scan_work(work_left, end.saturating_sub(start)) {
        return true;
    }
    let Some(fragment) = expression.get(start..end) else {
        return true;
    };
    let mut classify_start = skip_opening_parens(fragment, skip_ws_and_comments(fragment, 0));
    while let Some(after_type) = skip_angle_type_assertion(fragment, classify_start) {
        if !spend_scan_work(work_left, after_type.saturating_sub(classify_start)) {
            return true;
        }
        classify_start = skip_opening_parens(fragment, after_type);
    }
    classify_complete_cp_rhs(
        fragment,
        classify_start,
        &bindings.module_aliases,
        &bindings.imported_fns,
        &bindings.dynamic_fns,
        work_left,
    )
    .is_some()
}

fn conditional_colon_index(operators: &[LowOperator], question_index: usize) -> Option<usize> {
    let mut nested_questions = 0usize;
    for (index, operator) in operators.iter().enumerate().skip(question_index + 1) {
        match operator.kind {
            LowOperatorKind::ConditionalQuestion => nested_questions += 1,
            LowOperatorKind::ConditionalColon if nested_questions == 0 => return Some(index),
            LowOperatorKind::ConditionalColon => nested_questions -= 1,
            _ => {}
        }
    }
    None
}

fn param_default_can_supply_cp_reference(
    root_expression: &str,
    bindings: &Rc<ChildProcessBindings>,
    function_flavor: FunctionFlavor,
    work_left: &mut u64,
) -> bool {
    let mut expressions = vec![Rc::new(Cow::Borrowed(root_expression))];
    let mut pending = vec![(
        0usize,
        0usize,
        root_expression.len(),
        Rc::clone(bindings),
        function_flavor,
    )];
    while let Some((expression_index, mut start, mut end, range_bindings, range_function_flavor)) =
        pending.pop()
    {
        let expression_cow = Rc::clone(&expressions[expression_index]);
        let expression: &str = expression_cow.as_ref().as_ref();
        if !spend_scan_work(work_left, end.saturating_sub(start)) {
            return true;
        }
        loop {
            (start, end) = trim_expression_range(expression, start, end);
            if start >= end {
                break;
            }
            let mut stripped = false;
            if let Some(after_type) =
                skip_angle_type_assertion_at_expression_start(expression, start)
            {
                if !spend_scan_work(work_left, after_type - start) || after_type > end {
                    return true;
                }
                start = skip_ws_and_comments(expression, after_type).min(end);
                stripped = true;
            }
            if start < end
                && let Some((inner_start, inner_end)) =
                    transparent_paren_range(expression, start, end, work_left)
            {
                start = inner_start;
                end = inner_end;
                stripped = true;
            }
            if !stripped {
                break;
            }
        }
        if start >= end {
            continue;
        }
        let Some(scan) =
            scan_low_operators(expression, start, end, range_function_flavor, work_left)
        else {
            if opaque_default_can_supply_cp_reference(
                expression,
                start,
                end,
                range_bindings.as_ref(),
                range_function_flavor,
                work_left,
            ) {
                return true;
            }
            continue;
        };
        if scan.ambiguous {
            if opaque_default_can_supply_cp_reference(
                expression,
                start,
                end,
                range_bindings.as_ref(),
                range_function_flavor,
                work_left,
            ) {
                return true;
            }
            continue;
        }
        let operators = scan.operators.as_slice();
        let question_operator = operators
            .iter()
            .enumerate()
            .find(|(_, operator)| operator.kind == LowOperatorKind::ConditionalQuestion);
        if let Some(assignment) = operators
            .iter()
            .find(|operator| operator.kind == LowOperatorKind::Assignment)
            && question_operator.is_none_or(|(_, question)| assignment.at < question.at)
        {
            pending.push((
                expression_index,
                assignment.at + assignment.len,
                end,
                Rc::clone(&range_bindings),
                range_function_flavor,
            ));
            continue;
        }
        let logical_assignment_before_question = question_operator.is_some_and(|(_, question)| {
            operators
                .iter()
                .any(|operator| operator.is_logical_assignment() && operator.at < question.at)
        });
        if !logical_assignment_before_question
            && let Some((question_index, question)) = question_operator
        {
            if scan
                .first_assignment
                .is_some_and(|assignment| assignment < question.at)
            {
                if opaque_default_can_supply_cp_reference(
                    expression,
                    start,
                    end,
                    range_bindings.as_ref(),
                    range_function_flavor,
                    work_left,
                ) {
                    return true;
                }
                continue;
            }
            let Some(colon_index) = conditional_colon_index(operators, question_index) else {
                if opaque_default_can_supply_cp_reference(
                    expression,
                    start,
                    end,
                    range_bindings.as_ref(),
                    range_function_flavor,
                    work_left,
                ) {
                    return true;
                }
                continue;
            };
            let colon = operators[colon_index];
            pending.push((
                expression_index,
                colon.at + colon.len,
                end,
                Rc::clone(&range_bindings),
                range_function_flavor,
            ));
            pending.push((
                expression_index,
                question.at + question.len,
                colon.at,
                Rc::clone(&range_bindings),
                range_function_flavor,
            ));
            continue;
        }
        if let Some(logical_assignment) = operators
            .iter()
            .find(|operator| operator.is_logical_assignment())
        {
            pending.push((
                expression_index,
                start,
                logical_assignment.at,
                Rc::clone(&range_bindings),
                range_function_flavor,
            ));
            pending.push((
                expression_index,
                logical_assignment.at + logical_assignment.len,
                end,
                Rc::clone(&range_bindings),
                range_function_flavor,
            ));
            continue;
        }
        let mut has_logical = false;
        let mut operand_start = start;
        for logical in operators
            .iter()
            .filter(|operator| operator.kind == LowOperatorKind::Logical)
        {
            has_logical = true;
            pending.push((
                expression_index,
                operand_start,
                logical.at,
                Rc::clone(&range_bindings),
                range_function_flavor,
            ));
            operand_start = logical.at + logical.len;
        }
        if has_logical {
            pending.push((
                expression_index,
                operand_start,
                end,
                Rc::clone(&range_bindings),
                range_function_flavor,
            ));
            continue;
        }
        if let Some(fragment) = expression.get(start..end)
            && let Some(body) = invoked_concise_arrow_body_range(fragment, work_left)
        {
            let Some(narrowed_bindings) =
                bindings_without_shadowed(&range_bindings, &body.param_bound_names, work_left)
            else {
                return true;
            };
            for initializer in &body.param_initializers {
                if initializer.start > initializer.end || initializer.end > fragment.len() {
                    return true;
                }
                let initializer_start = start + initializer.start;
                let initializer_end = start + initializer.end;
                let Some(raw_initializer) = fragment.get(initializer.start..initializer.end) else {
                    return true;
                };
                if initializer.relative_type_ranges.is_empty() {
                    if !param_default_has_uninvoked_cp_reference(
                        raw_initializer,
                        narrowed_bindings.as_ref(),
                        body.function_flavor,
                        work_left,
                    ) {
                        continue;
                    }
                    pending.push((
                        expression_index,
                        initializer_start,
                        initializer_end,
                        Rc::clone(&narrowed_bindings),
                        body.function_flavor,
                    ));
                    continue;
                }
                if !spend_scan_work(work_left, raw_initializer.len().saturating_mul(2)) {
                    return true;
                }
                let masked_initializer =
                    mask_type_ranges(raw_initializer, &initializer.relative_type_ranges);
                if !param_default_has_uninvoked_cp_reference(
                    masked_initializer.as_str(),
                    narrowed_bindings.as_ref(),
                    body.function_flavor,
                    work_left,
                ) {
                    continue;
                }
                let masked_len = masked_initializer.len();
                expressions.push(Rc::new(Cow::Owned(masked_initializer)));
                pending.push((
                    expressions.len() - 1,
                    0,
                    masked_len,
                    Rc::clone(&narrowed_bindings),
                    body.function_flavor,
                ));
            }
            pending.push((
                expression_index,
                start + body.body_start,
                start + body.body_end,
                narrowed_bindings,
                body.function_flavor,
            ));
            continue;
        }
        if cp_leaf_can_supply_cp_reference(
            expression,
            start,
            end,
            range_bindings.as_ref(),
            work_left,
        ) {
            return true;
        }
    }
    false
}

struct ParamDefaultScanBindings {
    after_defaults: Rc<ChildProcessBindings>,
    initializers: Vec<Rc<ChildProcessBindings>>,
    unresolved: bool,
}

fn scan_param_default_bindings(
    source: &str,
    initializers: &[ParamInitializer],
    base: Rc<ChildProcessBindings>,
    function_flavor: FunctionFlavor,
    work_left: &mut u64,
) -> Option<ParamDefaultScanBindings> {
    let mut current = base;
    let mut initializer_bindings = Vec::with_capacity(initializers.len());
    let mut defaults_unresolved = false;
    for initializer in initializers {
        initializer_bindings.push(Rc::clone(&current));
        let ParamInitializerKind::Default(target) = &initializer.kind else {
            continue;
        };
        let expression = initializer_expression(source, initializer, work_left)?;
        let expression_text = expression.as_ref();
        if !spend_scan_work(work_left, expression_text.len()) {
            return None;
        }
        let mut classify_start =
            skip_opening_parens(expression_text, skip_ws_and_comments(expression_text, 0));
        while let Some(after_type) = skip_angle_type_assertion(expression_text, classify_start) {
            classify_start = skip_opening_parens(expression_text, after_type);
        }
        let rhs = classify_complete_cp_rhs(
            expression_text,
            classify_start,
            &current.module_aliases,
            &current.imported_fns,
            &current.dynamic_fns,
            work_left,
        );
        match target {
            DefaultBinding::Simple(name) => {
                if let Some(rhs) = rhs {
                    insert_default_binding(&mut current, rhs, name, work_left)?;
                } else if param_default_can_supply_cp_reference(
                    expression_text,
                    &current,
                    function_flavor,
                    work_left,
                ) {
                    defaults_unresolved = true;
                }
            }
            DefaultBinding::Unbindable => {
                if param_default_has_uninvoked_cp_reference(
                    expression_text,
                    &current,
                    function_flavor,
                    work_left,
                ) {
                    defaults_unresolved = true;
                }
            }
        }
    }
    Some(ParamDefaultScanBindings {
        after_defaults: current,
        initializers: initializer_bindings,
        unresolved: defaults_unresolved,
    })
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
) -> Option<ThenCallbackScanBindings> {
    if !spend_scan_work(work_left, cp_bindings_heap_bytes(bindings)) {
        return None;
    }
    fn total_entries(bindings: &ChildProcessBindings) -> usize {
        bindings.module_aliases.len() + bindings.imported_fns.len() + bindings.dynamic_fns.len()
    }
    let mut extra = (**bindings).clone();
    for name in &cb.param_bound_names {
        extra.module_aliases.remove(name);
        extra.imported_fns.remove(name);
        extra.dynamic_fns.remove(name);
    }
    match &cb.param {
        Some(ThenFirstParam::ModuleAlias(alias)) => {
            extra.module_aliases.insert(alias.clone());
        }
        Some(ThenFirstParam::Destructure(names)) => {
            absorb_cp_imports(names, &mut extra.module_aliases, &mut extra.imported_fns);
        }
        None => {}
    }
    // Most callbacks add nothing — reuse the parent's allocation rather
    // than piling identical deep copies into the scan queue.
    let matches_parent = extra.module_aliases == bindings.module_aliases
        && extra.imported_fns == bindings.imported_fns
        && extra.dynamic_fns == bindings.dynamic_fns;
    let current = if matches_parent {
        Rc::clone(bindings)
    } else {
        Rc::new(extra)
    };
    let ParamDefaultScanBindings {
        after_defaults,
        initializers: initializer_bindings,
        unresolved: defaults_unresolved,
    } = scan_param_default_bindings(
        body,
        &cb.param_initializers,
        current,
        cb.function_flavor,
        work_left,
    )?;
    let current = after_defaults;
    let prologue = body.get(cb.body_start..cb.body_end)?;
    if !spend_scan_work(work_left, prologue.len()) {
        return None;
    }
    let entries_before_body = total_entries(&current);
    if !spend_scan_work(work_left, cp_bindings_heap_bytes(&current)) {
        return None;
    }
    let mut body_extra = (*current).clone();
    collect_assign_bindings(
        prologue,
        &mut body_extra.module_aliases,
        &mut body_extra.imported_fns,
        &mut body_extra.dynamic_fns,
        work_left,
    );
    let body = if total_entries(&body_extra) == entries_before_body {
        current
    } else {
        Rc::new(body_extra)
    };
    Some(ThenCallbackScanBindings {
        body,
        initializers: initializer_bindings,
        unresolved: defaults_unresolved,
    })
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

enum DefaultBinding {
    Simple(String),
    Unbindable,
}

enum ParamInitializerKind {
    ComputedKey,
    Default(DefaultBinding),
}

struct ParamInitializer {
    start: usize,
    end: usize,
    relative_type_ranges: Vec<(usize, usize)>,
    kind: ParamInitializerKind,
}

struct ThenCallbackBody {
    param: Option<ThenFirstParam>,
    param_initializers: Vec<ParamInitializer>,
    param_bound_names: HashSet<String>,
    param_scan_unresolved: bool,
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
    let mut function_name = None;
    let is_fn = if let Some((kw, next)) = take_ident(source, i) {
        if kw == "function" {
            i = skip_ws_and_comments(source, next);
            if bytes.get(i) == Some(&b'*') {
                is_generator = true;
                i = skip_ws_and_comments(source, i + 1);
            }
            if let Some((name, next_name)) = take_ident(source, i) {
                function_name = Some(name);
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
    let mut param_bound_names;
    let mut param_scan_unresolved;
    if bytes.get(i) == Some(&b'(') {
        let Some(close) = find_matching(source, i, '(', ')') else {
            spend_scan_work(work_left, source.len() - i);
            return None;
        };
        spend_scan_work(work_left, close + 1 - i);
        let inner_start = i + 1;
        let inner = &source[inner_start..close];
        param = first_then_param(inner);
        let param_scan =
            collect_param_initializers(inner, inner_start, function_flavor, work_left)?;
        param_initializers = param_scan.initializers;
        param_bound_names = param_scan.bound_names;
        param_scan_unresolved = param_scan.unresolved;
        i = skip_ws_and_comments(source, close + 1);
    } else if !is_fn {
        let (a, next) = take_ident(source, i)?;
        param_bound_names = HashSet::from([a.clone()]);
        param = Some(ThenFirstParam::ModuleAlias(a));
        param_initializers = Vec::new();
        param_scan_unresolved = false;
        i = skip_ws_and_comments(source, next);
    } else {
        return None;
    }
    if let Some(name) = function_name {
        param_bound_names.insert(name);
    }
    if !is_fn && bytes.get(i) == Some(&b':') {
        let type_scan = scan_arrow_return_type_annotation(source, i + 1);
        if !spend_scan_work(work_left, type_scan.end.saturating_sub(i)) {
            return None;
        }
        param_scan_unresolved |= type_scan.unresolved;
        i = skip_ws_and_comments(source, type_scan.end);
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
        param_bound_names,
        param_scan_unresolved,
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

struct ParamInitializerScan {
    initializers: Vec<ParamInitializer>,
    bound_names: HashSet<String>,
    unresolved: bool,
}

const MAX_PATTERN_DEPTH: usize = 64;

struct ParamInitializerCollector<'a> {
    inner: &'a str,
    inner_start: usize,
    function_flavor: FunctionFlavor,
    initializers: Vec<ParamInitializer>,
    bound_names: HashSet<String>,
    unresolved: bool,
}

impl ParamInitializerCollector<'_> {
    fn byte(&self, i: usize) -> Option<u8> {
        self.inner.as_bytes().get(i).copied()
    }

    fn skip_ws(&self, i: usize) -> usize {
        skip_ws_and_comments(self.inner, i)
    }

    fn finish(self) -> ParamInitializerScan {
        ParamInitializerScan {
            initializers: self.initializers,
            bound_names: self.bound_names,
            unresolved: self.unresolved,
        }
    }

    fn scan_param_list(&mut self, work_left: &mut u64) -> Option<()> {
        let mut i = 0;
        while i < self.inner.len() {
            i = self.skip_ws(i);
            if i >= self.inner.len() {
                break;
            }
            if self.byte(i) == Some(b',') {
                i += 1;
                continue;
            }
            let is_rest = slice_at(self.inner, i).starts_with("...");
            if is_rest {
                i = self.skip_ws(i + 3);
            }
            let (target_end, target_name) = self.scan_binding_target(i, work_left)?;
            i = self.skip_ws(target_end);
            if !is_rest && self.byte(i) == Some(b'?') {
                i = self.skip_ws(i + 1);
            }
            if self.byte(i) == Some(b':') {
                let type_scan = scan_param_type_annotation(self.inner, i + 1);
                self.unresolved |= type_scan.unresolved;
                i = self.skip_ws(type_scan.end);
            }
            if !is_rest && self.byte(i) == Some(b'=') {
                let binding = match target_name {
                    Some(name) => DefaultBinding::Simple(name),
                    None => DefaultBinding::Unbindable,
                };
                i = self.scan_initializer(i, binding, work_left)?;
            }
            i = self.skip_ws(i);
            if self.byte(i) == Some(b',') {
                i += 1;
                continue;
            }
            if i < self.inner.len() {
                self.unresolved = true;
                i = next_index(self.inner, i);
            }
        }
        Some(())
    }

    fn scan_binding_target(
        &mut self,
        i: usize,
        work_left: &mut u64,
    ) -> Option<(usize, Option<String>)> {
        match self.byte(i) {
            Some(b'{') => self
                .scan_pattern_target(i, '{', '}', 0, work_left)
                .map(|end| (end, None)),
            Some(b'[') => self
                .scan_pattern_target(i, '[', ']', 0, work_left)
                .map(|end| (end, None)),
            _ => {
                if let Some((name, end)) = take_ident(self.inner, i) {
                    self.bound_names.insert(name.clone());
                    Some((end, Some(name)))
                } else {
                    self.unresolved = true;
                    Some((next_index(self.inner, i), None))
                }
            }
        }
    }

    fn scan_pattern_target(
        &mut self,
        open: usize,
        open_ch: char,
        close_ch: char,
        depth: usize,
        work_left: &mut u64,
    ) -> Option<usize> {
        let close = find_matching(self.inner, open, open_ch, close_ch);
        let scanned_end = close.map_or(self.inner.len(), |close| close + 1);
        if !spend_scan_work(work_left, scanned_end.saturating_sub(open)) {
            return None;
        }
        let Some(close) = close else {
            self.unresolved = true;
            return Some(self.inner.len());
        };
        if close > open + 1 {
            self.collect_pattern_spans(open, close, open_ch, depth, work_left)?;
        }
        Some(close + 1)
    }

    fn collect_pattern_spans(
        &mut self,
        open: usize,
        close: usize,
        open_ch: char,
        depth: usize,
        work_left: &mut u64,
    ) -> Option<()> {
        if depth >= MAX_PATTERN_DEPTH {
            self.unresolved = true;
            return Some(());
        }
        let mut i = open + 1;
        while i < close {
            i = self.skip_ws(i);
            if i >= close {
                break;
            }
            if self.byte(i) == Some(b',') {
                i += 1;
                continue;
            }
            if slice_at(self.inner, i).starts_with("...") {
                i = self.scan_rest_binding_target(self.skip_ws(i + 3), depth, work_left)?;
            } else if open_ch == '{' {
                i = self.scan_object_property(i, depth, work_left)?;
            } else {
                i = self.scan_binding_element(i, depth, work_left)?;
            }
            i = self.skip_ws(i);
            if self.byte(i) == Some(b',') {
                i += 1;
                continue;
            }
            if i < close {
                self.unresolved = true;
                i = next_index(self.inner, i);
            }
        }
        Some(())
    }

    fn scan_object_property(
        &mut self,
        i: usize,
        depth: usize,
        work_left: &mut u64,
    ) -> Option<usize> {
        let mut i = self.skip_ws(i);
        if self.byte(i) == Some(b'[') {
            let start = self.skip_ws(i + 1);
            let scan = scan_js_initializer_until_with_function(
                self.inner,
                start,
                Some(self.function_flavor),
            );
            if !spend_scan_work(work_left, scan.scanned_end.saturating_sub(start)) {
                return None;
            }
            self.unresolved |= scan.unresolved;
            if scan.end > start {
                self.push_executable_expression(
                    start,
                    scan.end,
                    &scan.type_ranges,
                    ParamInitializerKind::ComputedKey,
                );
            } else {
                self.unresolved = true;
            }
            if self.byte(scan.end) != Some(b']') {
                self.unresolved = true;
                return Some(scan.end.max(i + 1));
            }
            i = self.skip_ws(scan.end + 1);
            if self.byte(i) != Some(b':') {
                self.unresolved = true;
                return Some(i);
            }
            return self.scan_binding_element(i + 1, depth, work_left);
        }
        let (after_name, is_shorthand_ident, shorthand_name) =
            if let Some((name, end)) = take_ident(self.inner, i) {
                (end, true, Some(name))
            } else if matches!(self.byte(i), Some(b'"') | Some(b'\'')) {
                (skip_quoted(self.inner, i), false, None)
            } else if let Some(end) = self.take_numeric_property_name(i) {
                (end, false, None)
            } else {
                self.unresolved = true;
                return Some(next_index(self.inner, i));
            };
        i = self.skip_ws(after_name);
        if self.byte(i) == Some(b':') {
            return self.scan_binding_element(i + 1, depth, work_left);
        }
        if is_shorthand_ident && let Some(name) = &shorthand_name {
            self.bound_names.insert(name.clone());
        }
        if !is_shorthand_ident {
            self.unresolved = true;
        }
        if self.byte(i) == Some(b'=') {
            let binding = match shorthand_name {
                Some(name) => DefaultBinding::Simple(name),
                None => DefaultBinding::Unbindable,
            };
            i = self.scan_initializer(i, binding, work_left)?;
        }
        Some(i)
    }

    fn take_numeric_property_name(&self, i: usize) -> Option<usize> {
        let bytes = self.inner.as_bytes();
        if !bytes.get(i).is_some_and(|b| b.is_ascii_digit()) {
            return None;
        }
        let mut end = i + 1;
        while let Some(&b) = bytes.get(end) {
            let exponent_sign =
                matches!(b, b'+' | b'-') && matches!(bytes.get(end - 1), Some(b'e' | b'E'));
            if !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_') || exponent_sign) {
                break;
            }
            end += 1;
        }
        Some(end)
    }

    fn scan_binding_element(
        &mut self,
        i: usize,
        depth: usize,
        work_left: &mut u64,
    ) -> Option<usize> {
        let mut i = self.skip_ws(i);
        let mut target_name = None;
        match self.byte(i) {
            Some(b'{') => {
                i = self.scan_pattern_target(i, '{', '}', depth + 1, work_left)?;
            }
            Some(b'[') => {
                i = self.scan_pattern_target(i, '[', ']', depth + 1, work_left)?;
            }
            _ => {
                if let Some((name, end)) = take_ident(self.inner, i) {
                    self.bound_names.insert(name.clone());
                    target_name = Some(name);
                    i = end;
                } else {
                    self.unresolved = true;
                    i = next_index(self.inner, i);
                }
            }
        }
        i = self.skip_ws(i);
        if self.byte(i) == Some(b'=') {
            let binding = match target_name {
                Some(name) => DefaultBinding::Simple(name),
                None => DefaultBinding::Unbindable,
            };
            i = self.scan_initializer(i, binding, work_left)?;
        }
        Some(i)
    }

    fn scan_rest_binding_target(
        &mut self,
        i: usize,
        depth: usize,
        work_left: &mut u64,
    ) -> Option<usize> {
        let i = self.skip_ws(i);
        match self.byte(i) {
            Some(b'{') => self.scan_pattern_target(i, '{', '}', depth + 1, work_left),
            Some(b'[') => self.scan_pattern_target(i, '[', ']', depth + 1, work_left),
            _ => {
                if let Some((name, end)) = take_ident(self.inner, i) {
                    self.bound_names.insert(name);
                    Some(end)
                } else {
                    self.unresolved = true;
                    Some(next_index(self.inner, i))
                }
            }
        }
    }

    fn push_executable_expression(
        &mut self,
        start: usize,
        end: usize,
        type_ranges: &[(usize, usize)],
        kind: ParamInitializerKind,
    ) {
        let mut relative_type_ranges = Vec::new();
        for &(type_start, type_end) in type_ranges {
            let type_start = type_start.max(start);
            let type_end = type_end.min(end);
            if type_start < type_end {
                relative_type_ranges.push((type_start - start, type_end - start));
            }
        }
        self.initializers.push(ParamInitializer {
            start: self.inner_start + start,
            end: self.inner_start + end,
            relative_type_ranges,
            kind,
        });
    }

    fn scan_initializer(
        &mut self,
        equals: usize,
        binding: DefaultBinding,
        work_left: &mut u64,
    ) -> Option<usize> {
        let start = self.skip_ws(equals + 1);
        let scan =
            scan_js_initializer_until_with_function(self.inner, start, Some(self.function_flavor));
        if !spend_scan_work(work_left, scan.scanned_end.saturating_sub(start)) {
            return None;
        }
        self.unresolved |= scan.unresolved;
        if scan.end > start {
            self.push_executable_expression(
                start,
                scan.end,
                &scan.type_ranges,
                ParamInitializerKind::Default(binding),
            );
        }
        Some(scan.end.max(equals + 1))
    }
}

struct ParamTypeScan {
    end: usize,
    unresolved: bool,
}

fn scan_param_type_annotation(source: &str, start: usize) -> ParamTypeScan {
    scan_type_annotation(source, start, false)
}

fn scan_arrow_return_type_annotation(source: &str, start: usize) -> ParamTypeScan {
    scan_type_annotation(source, start, true)
}

fn scan_type_annotation(source: &str, start: usize, arrow_is_end: bool) -> ParamTypeScan {
    let bytes = source.as_bytes();
    let mut i = start;
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut angle = 0i32;
    let mut brace = 0i32;
    let mut invalid_equals = false;
    let mut type_fn_prefix = arrow_is_end;
    let mut type_fn_abstract = false;
    let mut type_fn_new = false;
    let mut type_fn_paren = false;
    let mut type_fn_param_invalid = false;
    let mut type_fn_param_before_colon = false;
    let mut type_fn_param_seen_binding = false;
    let mut type_fn_param_default = false;
    let mut expect_type_arrow = false;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() || is_line_or_block_comment(source, i) {
            i = skip_ws_and_comments(source, i);
            continue;
        }
        if !bytes[i].is_ascii() {
            i = next_index(source, i);
            continue;
        }
        let c = bytes[i];
        let depth0 = paren == 0 && bracket == 0 && angle == 0 && brace == 0;
        if arrow_is_end && depth0 && matches!(c, b'?' | b':') {
            type_fn_prefix = true;
            type_fn_abstract = false;
            type_fn_new = false;
        }
        if expect_type_arrow && depth0 && c != b'=' {
            expect_type_arrow = false;
        }
        if type_fn_prefix && depth0 {
            match c {
                b'(' => {
                    type_fn_paren = true;
                    type_fn_param_invalid = false;
                    type_fn_param_before_colon = true;
                    type_fn_param_seen_binding = false;
                    type_fn_param_default = false;
                    type_fn_prefix = false;
                }
                b'<' => {}
                _ => {
                    if let Some((ident, end)) = take_ident(source, i) {
                        match ident.as_str() {
                            "abstract" if !type_fn_abstract && !type_fn_new => {
                                type_fn_abstract = true;
                            }
                            "new" if !type_fn_new => {
                                type_fn_new = true;
                            }
                            _ => type_fn_prefix = false,
                        }
                        i = end;
                        continue;
                    }
                    type_fn_prefix = false;
                }
            }
        }
        let type_param_item =
            type_fn_paren && paren == 1 && bracket == 0 && angle == 0 && brace == 0;
        if type_param_item && c != b')' && !type_fn_param_invalid {
            if c == b',' {
                type_fn_param_before_colon = true;
                type_fn_param_seen_binding = false;
                type_fn_param_default = false;
            } else if !type_fn_param_default && type_fn_param_before_colon {
                let ident_token_start = matches!(c, b'_' | b'$') || c.is_ascii_alphabetic();
                match c {
                    b':' => type_fn_param_before_colon = false,
                    b'?' | b'.' => {}
                    b'=' => type_fn_param_default = true,
                    b'{' | b'[' => {
                        if type_fn_param_seen_binding {
                            type_fn_param_invalid = true;
                        }
                        type_fn_param_seen_binding = true;
                    }
                    _ if ident_token_start => {
                        if !ident_continue_before(source, i) {
                            if type_fn_param_seen_binding {
                                type_fn_param_invalid = true;
                            }
                            type_fn_param_seen_binding = true;
                        }
                    }
                    _ => type_fn_param_invalid = true,
                }
            }
        }
        if c == b'=' && bytes.get(i + 1) == Some(&b'>') {
            if arrow_is_end && depth0 {
                if expect_type_arrow {
                    expect_type_arrow = false;
                    type_fn_prefix = true;
                    type_fn_abstract = false;
                    type_fn_new = false;
                } else {
                    return ParamTypeScan {
                        end: i,
                        unresolved: invalid_equals,
                    };
                }
            }
            i += 2;
            continue;
        }
        if depth0 && c == b',' {
            return ParamTypeScan {
                end: i,
                unresolved: invalid_equals,
            };
        }
        if depth0 && c == b'=' {
            return ParamTypeScan {
                end: i,
                unresolved: invalid_equals,
            };
        }
        match c {
            b'"' | b'\'' => i = skip_quoted(source, i),
            b'`' => i = skip_template_literal(source, i),
            b'(' => {
                paren += 1;
                i += 1;
            }
            b')' => {
                if paren == 0 {
                    return ParamTypeScan {
                        end: i,
                        unresolved: true,
                    };
                }
                paren -= 1;
                if type_fn_paren && paren == 0 {
                    type_fn_paren = false;
                    expect_type_arrow = !type_fn_param_invalid;
                }
                i += 1;
            }
            b'[' => {
                bracket += 1;
                i += 1;
            }
            b']' => {
                if bracket == 0 {
                    return ParamTypeScan {
                        end: i,
                        unresolved: true,
                    };
                }
                bracket -= 1;
                i += 1;
            }
            b'{' => {
                brace += 1;
                i += 1;
            }
            b'}' => {
                if brace == 0 {
                    return ParamTypeScan {
                        end: i,
                        unresolved: true,
                    };
                }
                brace -= 1;
                i += 1;
            }
            b'<' => {
                angle += 1;
                i += 1;
            }
            b'>' => {
                if angle == 0 {
                    return ParamTypeScan {
                        end: i,
                        unresolved: true,
                    };
                }
                angle -= 1;
                i += 1;
            }
            b'=' => {
                if angle == 0 {
                    invalid_equals = true;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    ParamTypeScan {
        end: i,
        unresolved: invalid_equals || paren != 0 || bracket != 0 || angle != 0 || brace != 0,
    }
}

fn collect_param_initializers(
    inner: &str,
    inner_start: usize,
    function_flavor: FunctionFlavor,
    work_left: &mut u64,
) -> Option<ParamInitializerScan> {
    if !spend_scan_work(work_left, inner.len()) {
        return None;
    }
    let mut collector = ParamInitializerCollector {
        inner,
        inner_start,
        function_flavor,
        initializers: Vec::new(),
        bound_names: HashSet::new(),
        unresolved: false,
    };
    collector.scan_param_list(work_left)?;
    Some(collector.finish())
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

use std::rc::Rc;

use crate::legislator::source_bind::{FunctionFlavor, MAX_SOURCE_FUNCTIONS, SourceFunction};

use super::super::lex::work::{charge, exhausted, walk};
use super::super::lex::{
    JsScan, SlashScanContext, brace_block_span_with_function, find_matching, ident_continue_at,
    ident_continue_before, is_ident_start, is_line_or_block_comment, read_ident, scan_unicode_char,
    skip_inert_js, skip_quoted, skip_template_literal, skip_ws_and_comments, take_ident,
    type_args_end,
};
use super::RetainedBodyBudget;

#[cfg(test)]
pub(crate) fn extract_functions(source: &str) -> Vec<SourceFunction> {
    let mut budget =
        RetainedBodyBudget::new(crate::legislator::source_bind::MAX_FUNCTION_BODY_BYTES);
    extract_functions_with_budget(source, &mut budget).functions
}

pub(super) struct FunctionExtraction {
    pub(super) functions: Vec<SourceFunction>,
    pub(super) ambiguous_top_level_await_slash: bool,
}

pub(super) fn extract_functions_with_budget(
    source: &str,
    budget: &mut RetainedBodyBudget,
) -> FunctionExtraction {
    let mut out = Vec::new();
    let bytes = source.as_bytes();
    let mut scan = JsScan::new();
    let mut slash_ctx = SlashScanContext::statement();
    // Brace depth at the scan cursor — a declaration's `top_level` flag
    // marks helpers nested inside a callback or block: still collected
    // for sink inlining, but not alternatives for a file-level handler
    // binding.
    let mut depth = 0u32;
    while scan.i < bytes.len() {
        if out.len() >= MAX_SOURCE_FUNCTIONS {
            break;
        }
        if scan.skip_inert_with_context(source, &mut slash_ctx) {
            continue;
        }
        if let Some((name, body_start, form, function_flavor)) =
            match_fn_decl(source, scan.i, slash_ctx.in_statement_position())
            && body_start < bytes.len()
            && bytes[body_start] == b'{'
        {
            // The None arm is defensive — `body_start` was just checked to
            // be `{`. It preserves the old extractor's empty-body fallback
            // without materializing a copy merely to measure it.
            let (inner_start, inner_end, end) =
                match brace_block_span_with_function(source, body_start, Some(function_flavor)) {
                    Some(span) => (span.body_start, span.body_end, span.end),
                    None => (body_start, body_start, body_start),
                };
            // From the declaration's start: which part is the parameter list
            // depends on the form, and extra names there do no harm.
            let head = &source[scan.i..body_start];
            let body_len = inner_end.saturating_sub(inner_start);
            if !budget.charge(body_len + head.len()) {
                break;
            }
            out.push(SourceFunction {
                name,
                body: Rc::from(&source[inner_start..inner_end]),
                params: Rc::from(head),
                top_level: depth == 0,
                function_flavor,
            });
            match form {
                ExtractedFunctionForm::Declaration => slash_ctx.note_statement_construct(),
                ExtractedFunctionForm::Expression => slash_ctx.note_inert(),
            }
            scan.i = end;
            continue;
        }
        match bytes[scan.i] {
            b'{' => depth = depth.saturating_add(1),
            b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        // A regex literal is skipped whole: its braces never reach
        // the depth count and `function`-lookalike text inside it
        // cannot produce a false declaration. A `/` that is not a
        // regex start advances one byte, same as `bump`.
        scan.bump_with_context(source, &mut slash_ctx);
    }
    FunctionExtraction {
        functions: out,
        ambiguous_top_level_await_slash: slash_ctx.saw_ambiguous_top_level_await_slash(),
    }
}

#[derive(Clone, Copy)]
enum ExtractedFunctionForm {
    Declaration,
    Expression,
}

fn match_fn_decl(
    source: &str,
    i: usize,
    statement_position: bool,
) -> Option<(String, usize, ExtractedFunctionForm, FunctionFlavor)> {
    let rest = source.get(i..)?;
    let before_ok = i == 0 || !ident_continue_before(source, i);
    if !before_ok {
        return None;
    }
    let mut head_at = i;
    let mut function_flavor = FunctionFlavor::NORMAL;
    if let Some((kw, async_end)) = take_ident(source, head_at)
        && kw == "async"
    {
        let after_async = skip_ws_and_comments(source, async_end);
        if take_ident(source, after_async).is_some_and(|(kw, _)| kw == "function") {
            function_flavor = FunctionFlavor::ASYNC;
            head_at = after_async;
        }
    }
    if let Some((kw, function_end)) = take_ident(source, head_at)
        && kw == "function"
    {
        let mut name_at = skip_ws_and_comments(source, function_end);
        if source.as_bytes().get(name_at) == Some(&b'*') {
            function_flavor = function_flavor.with_generator();
            name_at = skip_ws_and_comments(source, name_at + 1);
        }
        let (name, name_end) = read_ident(source, name_at);
        if !name.is_empty()
            && let Some(brace) = function_body_brace_after_name(source, name_end)
        {
            let form = if statement_position {
                ExtractedFunctionForm::Declaration
            } else {
                ExtractedFunctionForm::Expression
            };
            return Some((name, brace, form, function_flavor));
        }
    }
    for prefix in ["const ", "let ", "var "] {
        if let Some(after_kw) = rest.strip_prefix(prefix) {
            let kw_at = i + prefix.len();
            let trimmed = after_kw.trim_start();
            let trim_off = after_kw.len() - trimmed.len();
            let name_at = kw_at + trim_off;
            let (name, name_end) = read_ident(source, name_at);
            if name.is_empty() {
                continue;
            }
            // The `{` must open *this* declarator's function body — an
            // unbounded forward search bleeds into a later statement
            // (`const cp = require("child_process")\nfunction f() {…}`)
            // and would attach that statement's body to this name.
            let mut from = name_end;
            while let Some(brace) = declarator_body_brace(source, from) {
                // The head is read again for every candidate brace.
                charge(brace - name_end);
                if let Some(function_flavor) = declarator_rhs_fn_flavor(&source[name_end..brace]) {
                    return Some((
                        name,
                        brace,
                        ExtractedFunctionForm::Expression,
                        function_flavor,
                    ));
                }
                // `(a): {T} =>` — a `{` opening a return-type object
                // literal is not the body; skip to its `}` so the
                // real body brace still gets probed.
                from = type_brace_close(source, brace).map_or(brace + 1, |c| c + 1);
            }
        }
    }
    None
}

/// First `{` inside the same declarator statement, or `None` when a
/// boundary (`;`, a top-level `,` or `}`) ends it first. Braces nested
/// inside `(`/`[` (call args, array literals, destructured params) do
/// not count.
fn declarator_body_brace(source: &str, name_end: usize) -> Option<usize> {
    if exhausted() {
        return None;
    }
    let (end, found) = declarator_brace_or_boundary(source, name_end);
    charge(end - name_end);
    found.then_some(end)
}

/// Where the search stopped, and whether that is at a body brace.
fn declarator_brace_or_boundary(source: &str, name_end: usize) -> (usize, bool) {
    let bytes = source.as_bytes();
    let mut i = name_end;
    let mut depth = 0i32;
    while i < bytes.len() {
        match bytes[i] {
            b'"' | b'\'' => {
                i = skip_quoted(source, i);
                continue;
            }
            b'`' => {
                i = skip_template_literal(source, i);
                continue;
            }
            b'/' if is_line_or_block_comment(source, i) => {
                i = skip_inert_js(source, i);
                continue;
            }
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            b'{' if depth == 0 => return (i, true),
            b';' | b',' | b'}' if depth == 0 => return (i, false),
            _ => {}
        }
        i += 1;
    }
    (bytes.len(), false)
}

/// `between` (the `name`…`{` span) is this declarator's function head
/// iff it holds `=` whose RHS opens a function or arrow head —
/// `function`, `async`, or a parameter list ending in `=>`. Anything
/// else (`require(…)`, a literal, another statement's tokens) means
/// the `{` belongs to a different statement.
fn declarator_rhs_fn_flavor(between: &str) -> Option<FunctionFlavor> {
    let eq = between.find('=')?;
    let rhs = between[eq + 1..].trim_start();
    if rhs.starts_with("=>") {
        return Some(FunctionFlavor::NORMAL);
    }
    // `function`/`async` must be whole identifiers — `functional` or
    // `async_foo` is an ordinary value, not a function head.
    if starts_with_ident(rhs, "function") {
        let flavor = if function_keyword_has_generator_star(rhs, 0) {
            FunctionFlavor::GENERATOR
        } else {
            FunctionFlavor::NORMAL
        };
        return Some(flavor);
    }
    if starts_with_ident(rhs, "async") {
        let flavor = if async_function_has_generator_star(rhs) {
            FunctionFlavor::ASYNC_GENERATOR
        } else {
            FunctionFlavor::ASYNC
        };
        return Some(flavor);
    }
    // An arrow head is the *complete* RHS: a parameter head ending in
    // `=>`. Anything past the `=>` is expression body — a later
    // statement's `=>` text (`x = a => a` newline `g = function()`)
    // must not back-attribute the `{` that follows to this name.
    let head = rhs.trim_end().strip_suffix("=>")?;
    arrow_param_head(head.trim_end()).then_some(FunctionFlavor::NORMAL)
}

fn function_keyword_has_generator_star(rhs: &str, function_start: usize) -> bool {
    let after_kw = skip_ws_and_comments(rhs, function_start + "function".len());
    rhs.as_bytes().get(after_kw) == Some(&b'*')
}

fn async_function_has_generator_star(rhs: &str) -> bool {
    let function_start = skip_ws_and_comments(rhs, "async".len());
    let Some(rest) = rhs.get(function_start..) else {
        return false;
    };
    starts_with_ident(rest, "function") && function_keyword_has_generator_star(rhs, function_start)
}

/// `brace` opens a return-type object literal when the text before it
/// spells `) :` — return the type's matching `}` then. A `{` after
/// anything else (a label, ternary colon, object key) is not a type
/// head, so the caller keeps the ordinary `brace + 1` retry.
fn type_brace_close(source: &str, brace: usize) -> Option<usize> {
    fn prev_non_ws(source: &str, mut i: usize) -> Option<usize> {
        loop {
            i = i.checked_sub(1)?;
            if !source.as_bytes()[i].is_ascii_whitespace() {
                return Some(i);
            }
        }
    }
    let colon = prev_non_ws(source, brace)?;
    if source.as_bytes()[colon] != b':' {
        return None;
    }
    if prev_non_ws(source, colon).is_none_or(|p| source.as_bytes()[p] != b')') {
        return None;
    }
    find_matching(source, brace, '{', '}')
}

/// `s` begins with `kw` as a whole identifier — the next character is not
/// an identifier continuation (or is absent).
fn starts_with_ident(s: &str, kw: &str) -> bool {
    s.strip_prefix(kw).is_some() && !ident_continue_at(s, kw.len())
}

/// The text before an arrow's `=>`: a balanced `(`/`[`/`{` parameter
/// list, optionally followed by a TypeScript return-type annotation
/// (`(a): T`), or one bare-identifier parameter.
fn arrow_param_head(head: &str) -> bool {
    let Some(close) = (match head.chars().next() {
        Some('(') => find_matching(head, 0, '(', ')'),
        Some('[') => find_matching(head, 0, '[', ']'),
        Some('{') => find_matching(head, 0, '{', '}'),
        Some(c) if is_ident_start(c) => {
            return take_ident(head, 0).is_some_and(|(_, end)| end == head.len());
        }
        _ => return false,
    }) else {
        return false;
    };
    if close == head.len() - 1 {
        return true;
    }
    // `: T` between the parameter list and `=>`: a TS return-type
    // annotation is the only allowed text there. skip_ts_type bounds
    // the type exactly, so trailing non-type tokens still reject.
    let colon = skip_ws_and_comments(head, close + 1);
    if head.as_bytes().get(colon) != Some(&b':') {
        return false;
    }
    let type_start = skip_ws_and_comments(head, colon + 1);
    if type_start >= head.len() {
        return false;
    }
    skip_ws_and_comments(head, skip_ts_type(head, type_start)) == head.len()
}

/// `{` of the function body: skip destructuring `{` in the parameter list, then
/// TypeScript return types, newlines, and comments. Does not search for a later
/// `{`, so a different declaration's body cannot be attached to this name.
pub(super) fn function_body_brace_after_name(source: &str, name_end: usize) -> Option<usize> {
    let mut i = skip_ws_and_comments(source, name_end);
    if let Some(end) = type_args_end(source, i) {
        i = skip_ws_and_comments(source, end);
    }
    if source.as_bytes().get(i) != Some(&b'(') {
        return None;
    }
    let close = find_matching(source, i, '(', ')')?;
    let mut i = skip_ws_and_comments(source, close + 1);
    if source.as_bytes().get(i) == Some(&b':') {
        i = skip_ts_type(source, i + 1);
        i = skip_ws_and_comments(source, i);
    }
    if source.as_bytes().get(i) == Some(&b'{') {
        Some(i)
    } else {
        None
    }
}

/// Skip a TypeScript type so the following `{` is the function body, not an
/// object type or a later declaration.
fn skip_ts_type(source: &str, start: usize) -> usize {
    skip_ts_type_impl(source, start, false)
}

/// Skip a TypeScript return-type annotation up to its owning arrow. A nested
/// function type can itself contain `=>`; this heuristic stops at the first
/// top-level arrow, which covers ordinary annotations and never makes a
/// previously unclassified callback less resolvable.
pub(super) fn skip_ts_type_before_arrow(source: &str, start: usize) -> usize {
    skip_ts_type_impl(source, start, true)
}

fn skip_ts_type_impl(source: &str, start: usize, stop_at_arrow: bool) -> usize {
    walk(source, start, || ts_type_end(source, start, stop_at_arrow))
}

fn ts_type_end(source: &str, start: usize, stop_at_arrow: bool) -> usize {
    let bytes = source.as_bytes();
    let mut i = start;
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut angle = 0i32;
    let mut brace = 0i32;
    let mut seen_atom = false;
    let mut slash_ctx = SlashScanContext::default();
    loop {
        let before_trivia = i;
        i = skip_ws_and_comments(source, i);
        if i > before_trivia {
            slash_ctx.note_trivia();
        }
        if i >= bytes.len() {
            return i;
        }
        let b = bytes[i];
        let depth0 = paren == 0 && bracket == 0 && angle == 0 && brace == 0;
        if depth0 && b == b'{' && seen_atom {
            return i;
        }
        if depth0 && matches!(b, b';' | b',' | b')') {
            return i;
        }
        match b {
            b'"' | b'\'' => {
                slash_ctx.note_inert();
                i = skip_quoted(source, i);
                seen_atom = true;
            }
            b'`' => {
                slash_ctx.note_inert();
                i = skip_template_literal(source, i);
                seen_atom = true;
            }
            b'/' => i = slash_ctx.skip_regex_or_slash(source, i),
            b'(' => {
                slash_ctx.note_byte(b);
                paren += 1;
                i += 1;
            }
            b')' => {
                if paren == 0 {
                    return i;
                }
                slash_ctx.note_byte(b);
                paren -= 1;
                i += 1;
                seen_atom = true;
            }
            b'[' => {
                slash_ctx.note_byte(b);
                bracket += 1;
                i += 1;
            }
            b']' => {
                if bracket == 0 {
                    return i;
                }
                slash_ctx.note_byte(b);
                bracket -= 1;
                i += 1;
                seen_atom = true;
            }
            b'{' => {
                slash_ctx.note_brace_open();
                brace += 1;
                i += 1;
            }
            b'}' => {
                if brace == 0 {
                    return i;
                }
                slash_ctx.note_brace_close();
                brace -= 1;
                i += 1;
                seen_atom = true;
            }
            b'<' => {
                slash_ctx.note_byte(b);
                angle += 1;
                i += 1;
            }
            b'>' => {
                if angle == 0 {
                    return i;
                }
                slash_ctx.note_byte(b);
                angle -= 1;
                i += 1;
                seen_atom = true;
            }
            b'|' | b'&' | b'?' | b':' => {
                slash_ctx.note_byte(b);
                seen_atom = false;
                i += 1;
            }
            b'=' if bytes.get(i + 1) == Some(&b'>') => {
                if stop_at_arrow && depth0 {
                    return i;
                }
                slash_ctx.note_byte(b'=');
                slash_ctx.note_byte(b'>');
                seen_atom = false;
                i += 2;
            }
            _ => {
                if let Some((ident, next)) = take_ident(source, i) {
                    if depth0 && seen_atom && is_fn_body_stop_ident(&ident) {
                        return i;
                    }
                    for c in source[i..next].chars() {
                        slash_ctx.note_char(c);
                    }
                    seen_atom = true;
                    i = next;
                } else if b.is_ascii() {
                    slash_ctx.note_byte(b);
                    i += 1;
                } else {
                    i = scan_unicode_char(source, i, &mut slash_ctx);
                }
            }
        }
    }
}

fn is_fn_body_stop_ident(name: &str) -> bool {
    matches!(
        name,
        "function"
            | "async"
            | "const"
            | "let"
            | "var"
            | "class"
            | "export"
            | "import"
            | "return"
            | "interface"
            | "type"
            | "enum"
            | "declare"
    )
}

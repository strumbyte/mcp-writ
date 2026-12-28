use std::rc::Rc;

use crate::legislator::source_bind::{
    FunctionFlavor, MAX_FUNCTION_BODY_BYTES, MAX_JS_BIND_PARSE_WORK_BYTES, MAX_TOOL_BINDINGS,
    SourceFunction, ToolBinding,
};

use super::lex::{
    JsScan, SlashScanContext, brace_block_span_with_function, find_matching, ident_continue_at,
    ident_continue_before, scan_js_expression_until, scan_js_expression_until_with_function,
    scan_unicode_char, skip_quoted, skip_template_literal, skip_ws_and_comments, take_ident,
    type_args_end,
};

mod functions;
#[cfg(test)]
pub(crate) use functions::extract_functions;
use functions::{
    extract_functions_with_budget, function_body_brace_after_name, skip_ts_type_before_arrow,
};

/// Retained handler copies are substrings of the input. If no copied bodies
/// overlap, their total is already below the input size; allowing two
/// input-sized copies covers bounded overlap while keeping retention linear
/// instead of merely capped at the absolute 32 MiB ceiling.
const RETAINED_BODY_INPUT_MULTIPLIER: usize = 2;
/// The argument splitter and classifier are bounded linear passes. Eight
/// input-sized charge units leave headroom for those passes and their small
/// constant-factor rescans while keeping nested overlapping parses linear.
const PARSE_WORK_INPUT_MULTIPLIER: usize = 8;

/// Aggregate byte budget for handler bodies retained by one JS analysis.
/// A failed charge never partially retains the body; the caller surfaces the
/// exhaustion as an Unbound analysis record.
struct RetainedBodyBudget {
    limit: usize,
    bytes_left: usize,
    exhausted: bool,
}

impl RetainedBodyBudget {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            bytes_left: limit,
            exhausted: false,
        }
    }

    fn charge(&mut self, bytes: usize) -> bool {
        if bytes > self.bytes_left {
            self.exhausted = true;
            return false;
        }
        self.bytes_left -= bytes;
        true
    }
}

/// Binding-parser budgets shared by every registration discovered in one
/// source. The parse-work leg bounds overlapping nested-call rescans; the
/// retained-body leg bounds copies that outlive the parse.
struct BindBudgets {
    retained_body: RetainedBodyBudget,
    parse_work_limit: usize,
    parse_work_left: usize,
    parse_exhausted: bool,
}

impl BindBudgets {
    fn new(parse_work_limit: usize, retained_body_limit: usize) -> Self {
        Self {
            retained_body: RetainedBodyBudget::new(retained_body_limit),
            parse_work_limit,
            parse_work_left: parse_work_limit,
            parse_exhausted: false,
        }
    }

    fn spend_parse(&mut self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        if bytes > self.parse_work_left {
            self.parse_work_left = 0;
            self.parse_exhausted = true;
            return false;
        }
        self.parse_work_left -= bytes;
        true
    }
}

#[cfg(test)]
pub(crate) fn bind_js(source: &str) -> Vec<ToolBinding> {
    bind_js_with_functions(source).0
}

/// Shallow JS/TS binder: literal `server.tool("name"` / `registerTool("name"`.
/// Template literals and non-literal first arguments are Unbound. Nested
/// registration parsing and retained callback copies are budgeted linearly in
/// the input size; budget exhaustion is returned as an Unbound diagnostic
/// rather than silently truncating analysis.
///
/// Returns the bindings and the same extracted-function table the bind
/// resolution used, so identifier handlers share one allocation and one
/// aggregate retained-body budget instead of being extracted twice.
pub(crate) fn bind_js_with_functions(source: &str) -> (Vec<ToolBinding>, Vec<SourceFunction>) {
    bind_js_with_limits(
        source,
        MAX_JS_BIND_PARSE_WORK_BYTES.min(source.len().saturating_mul(PARSE_WORK_INPUT_MULTIPLIER)),
        MAX_FUNCTION_BODY_BYTES.min(source.len().saturating_mul(RETAINED_BODY_INPUT_MULTIPLIER)),
    )
}

fn bind_js_with_limits(
    source: &str,
    parse_work_limit: usize,
    retained_body_limit: usize,
) -> (Vec<ToolBinding>, Vec<SourceFunction>) {
    let mut budgets = BindBudgets::new(parse_work_limit, retained_body_limit);
    let extraction = extract_functions_with_budget(source, &mut budgets.retained_body);
    let ambiguous_top_level_await_slash = extraction.ambiguous_top_level_await_slash;
    let functions = extraction.functions;
    let mut bindings = Vec::new();
    let mut notes = Vec::new();
    if ambiguous_top_level_await_slash {
        notes.push(
            "top-level await followed by `/` is ambiguous between a regex literal and division; analysis is incomplete"
                .to_string(),
        );
    }
    let mut scan = JsScan::new();
    // Same token context as the extractor: a quote inside a regex literal
    // must not open a string that swallows the registrations after it.
    let mut slash_ctx = SlashScanContext::statement();
    let bytes = source.as_bytes();
    while scan.i < bytes.len() {
        if scan.skip_inert_with_context(source, &mut slash_ctx) {
            continue;
        }
        if let Some((kind, start)) = match_tool_call(source, scan.i) {
            let after = match kind {
                CallKind::DotTool => start + ".tool".len(),
                CallKind::RegisterTool => start + "registerTool".len(),
            };
            // `registerTool<Args>("name", …)` names its type arguments first.
            let mut open = skip_ws_and_comments(source, after);
            if let Some(end) = type_args_end(source, open) {
                open = skip_ws_and_comments(source, end);
            }
            if bytes.get(open) == Some(&b'(') {
                let args = &source[open + 1..];
                if bindings.len() >= MAX_TOOL_BINDINGS {
                    notes.push(format!(
                        "the {MAX_TOOL_BINDINGS}-binding limit was reached; later \
                         registrations were not analyzed"
                    ));
                    break;
                }
                bindings.push(parse_js_tool_args(args, &functions, &mut budgets));
                scan.advance_to_with_context(source, open + 1, &mut slash_ctx);
                if budgets.parse_exhausted {
                    notes.push(format!(
                        "the {}-byte JavaScript registration parse work budget was \
                         exhausted; analysis is incomplete",
                        budgets.parse_work_limit
                    ));
                    break;
                }
                continue;
            }
        }
        scan.bump_with_context(source, &mut slash_ctx);
    }
    if budgets.retained_body.exhausted {
        notes.push(format!(
            "the {}-byte aggregate retained-body budget was exhausted; affected \
             handlers are Unbound",
            budgets.retained_body.limit
        ));
    }
    if !notes.is_empty() {
        // Analysis-level truncation record: appended after every retained
        // binding so it can never displace one — downstream it is an Unbound
        // ToolCapability, surfacing as a finding rather than silent loss.
        bindings.push(ToolBinding {
            tool_name: "<unbound>".into(),
            function_name: None,
            body: Rc::default(),
            params: Rc::default(),
            bound: false,
            warning: Some(notes.join("; ")),
            function_flavor: FunctionFlavor::NORMAL,
        });
    }
    (bindings, functions)
}

#[derive(Clone, Copy)]
enum CallKind {
    DotTool,
    RegisterTool,
}

fn match_tool_call(source: &str, i: usize) -> Option<(CallKind, usize)> {
    let rest = source.get(i..)?;
    if rest.starts_with(".tool") {
        let after = i + ".tool".len();
        if !ident_continue_at(source, after) {
            return Some((CallKind::DotTool, i));
        }
    }
    if rest.starts_with("registerTool") {
        let before_ok = i == 0 || !ident_continue_before(source, i);
        let after = i + "registerTool".len();
        if before_ok && !ident_continue_at(source, after) {
            return Some((CallKind::RegisterTool, i));
        }
    }
    None
}

fn parse_js_tool_args(
    after_paren: &str,
    functions: &[SourceFunction],
    budgets: &mut BindBudgets,
) -> ToolBinding {
    let trimmed = after_paren.trim_start();
    match take_js_string_literal(trimmed) {
        Some((name, after_name)) => {
            let cb = callback_from_args(after_name, functions, budgets);
            ToolBinding {
                tool_name: name,
                function_name: cb.fn_name,
                body: cb.body,
                params: cb.params,
                bound: cb.warning.is_none(),
                warning: cb.warning,
                function_flavor: cb.function_flavor,
            }
        }
        None => {
            let reason = if trimmed.starts_with('`') {
                "Unbound: template literal tool name"
            } else {
                "Unbound: tool name is not a string literal"
            };
            ToolBinding {
                tool_name: "<unbound>".into(),
                function_name: None,
                body: Rc::default(),
                params: Rc::default(),
                bound: false,
                warning: Some(reason.into()),
                function_flavor: FunctionFlavor::NORMAL,
            }
        }
    }
}

fn take_js_string_literal(s: &str) -> Option<(String, &str)> {
    let s = s.trim_start();
    let quote = s.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let mut out = String::new();
    let mut idx = 1;
    let bytes = s.as_bytes();
    while idx < bytes.len() {
        let c = bytes[idx];
        if c == b'\\' {
            return None;
        }
        if c == quote as u8 {
            return Some((out, &s[idx + 1..]));
        }
        out.push(s[idx..].chars().next()?);
        idx += s[idx..].chars().next()?.len_utf8();
    }
    None
}

/// The handler half of a `tool`/`registerTool` call. `warning` set means
/// the callback expression was *compound* — a logical/conditional/comma/
/// member/call form whose runtime target cannot be proven — so the
/// binding is marked Unbound for review instead of attributing the wrong
/// function body to the tool.
struct CallbackBind {
    fn_name: Option<String>,
    body: Rc<str>,
    /// Text before the body: the parameter list, with its arrow or keyword.
    params: Rc<str>,
    warning: Option<String>,
    function_flavor: FunctionFlavor,
}

/// How one top-level argument classifies for the callback position.
enum ArgClass {
    /// Nothing between the commas/parens.
    Empty,
    /// Provably not function-valued: `{`/`[` literal, string, template,
    /// number, unary literal, or a keyword literal (`null`, `this`, …).
    NonCallback,
    /// A bare identifier — the handler reference resolves by name.
    Ident(String),
    /// A `function`/`async function` expression or an arrow function —
    /// the body slice to analyze.
    Inline {
        /// Start of the parameter list (or `function` keyword).
        head_start: usize,
        body_start: usize,
        body_end: usize,
        function_flavor: FunctionFlavor,
    },
    /// Everything else (member access, call, `?:`, `||`, `&&`, `,`,
    /// `new`, unary, …) — the runtime target is ambiguous.
    Compound,
}

/// Top-level argument ranges plus the byte offset the split scan reached.
/// The scan length is parser work independent of how small the resulting
/// ranges are: skipping a large string or callback still consumed those bytes.
struct TopLevelArgs {
    ranges: Vec<(usize, usize)>,
    scanned_end: usize,
}

/// Split `after_name` — the text between the tool-name literal and the
/// call's closing `)` — into top-level argument ranges. Strings,
/// templates, and regex literals are skipped so commas inside them do
/// not split.
fn top_level_args(src: &str) -> TopLevelArgs {
    let bytes = src.as_bytes();
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut i = 0;
    let mut arg_start = 0;
    let mut slash_ctx = SlashScanContext::default();
    while i < bytes.len() && out.len() < 64 {
        if !bytes[i].is_ascii() {
            i = scan_unicode_char(src, i, &mut slash_ctx);
            continue;
        }
        match bytes[i] {
            b'(' | b'[' => {
                slash_ctx.note_byte(bytes[i]);
                depth += 1;
                i += 1;
            }
            b'{' => {
                slash_ctx.note_brace_open();
                depth += 1;
                i += 1;
            }
            b')' | b']' => {
                if depth == 0 {
                    break; // the call's own closer ends the arg list
                }
                slash_ctx.note_byte(bytes[i]);
                depth -= 1;
                i += 1;
            }
            b'}' => {
                if depth == 0 {
                    break; // the call's own closer ends the arg list
                }
                slash_ctx.note_brace_close();
                depth -= 1;
                i += 1;
            }
            b',' if depth == 0 => {
                slash_ctx.note_byte(bytes[i]);
                out.push((arg_start, i));
                arg_start = i + 1;
                i += 1;
            }
            b'"' | b'\'' => {
                slash_ctx.note_inert();
                i = skip_quoted(src, i);
            }
            b'`' => {
                slash_ctx.note_inert();
                i = skip_template_literal(src, i);
            }
            b'/' => i = slash_ctx.skip_regex_or_slash(src, i),
            b => {
                slash_ctx.note_byte(b);
                i += 1;
            }
        }
    }
    // Trailing arg: normally ends at the call's `)` (the break above);
    // a malformed or regex-eaten tail still classifies — as Compound.
    out.push((arg_start, i.min(bytes.len())));
    TopLevelArgs {
        ranges: out,
        scanned_end: i.min(bytes.len()),
    }
}

/// Classify the argument in `src[lo..hi]` — the callback binding only
/// accepts forms whose runtime target is unambiguous.
fn classify_arg(src: &str, lo: usize, hi: usize) -> ArgClass {
    let Some(src) = src.get(..hi) else {
        return ArgClass::Compound;
    };
    /// The consumed expression must reach the end of the argument —
    /// trailing text means the callback is part of a compound form.
    fn is_whole(src: &str, consumed: usize, hi: usize) -> bool {
        skip_ws_and_comments(src, consumed) >= hi
    }
    /// `=>` directly ahead? On success returns the callback body slice.
    fn arrow_body(src: &str, head_start: usize, i: usize, hi: usize) -> Option<ArgClass> {
        let bytes = src.as_bytes();
        let mut i = skip_ws_and_comments(src, i);
        if bytes.get(i) == Some(&b':') {
            // TypeScript return-type annotation between params and `=>`.
            i = skip_ws_and_comments(src, skip_ts_type_before_arrow(src, i + 1));
        }
        if bytes.get(i) != Some(&b'=') || bytes.get(i + 1) != Some(&b'>') {
            return None;
        }
        let body = skip_ws_and_comments(src, i + 2);
        if body >= src.len() {
            return Some(ArgClass::Compound);
        }
        let (body_start, body_end) = if src.as_bytes()[body] == b'{' {
            (
                body,
                brace_block_end_or_start(src, body, FunctionFlavor::NORMAL),
            )
        } else {
            (body, scan_js_expression_until(src, body))
        };
        if is_whole(src, body_end, hi) {
            Some(ArgClass::Inline {
                head_start,
                body_start,
                body_end,
                function_flavor: FunctionFlavor::NORMAL,
            })
        } else {
            Some(ArgClass::Compound)
        }
    }

    let bytes = src.as_bytes();
    let i = skip_ws_and_comments(src, lo);
    if i >= hi {
        return ArgClass::Empty;
    }
    match bytes[i] {
        // Literals and obvious non-callback primaries.
        b'{' | b'[' | b'"' | b'\'' | b'`' | b'0'..=b'9' | b'-' | b'+' | b'!' | b'~' => {
            ArgClass::NonCallback
        }
        // `(` opens either arrow params or a parenthesized expression.
        b'(' => match find_matching(src, i, '(', ')') {
            Some(close) => arrow_body(src, i, close + 1, hi).unwrap_or(ArgClass::Compound),
            None => ArgClass::Compound,
        },
        _ => {
            let Some((ident, next)) = take_ident(src, i) else {
                return ArgClass::Compound;
            };
            match ident.as_str() {
                // Keyword literals are not function-valued.
                "null" | "true" | "false" | "undefined" | "this" | "NaN" | "Infinity" => {
                    ArgClass::NonCallback
                }
                "async" => {
                    let j = skip_ws_and_comments(src, next);
                    match take_ident(src, j).map(|(k, _)| k).as_deref() {
                        Some("function") => classify_fn_expr(src, j, hi, FunctionFlavor::ASYNC),
                        _ => classify_arrow_head(src, j, hi, FunctionFlavor::ASYNC),
                    }
                }
                "function" => classify_fn_expr(src, i, hi, FunctionFlavor::NORMAL),
                // Prefix operators / `new` make the target compound.
                "new" | "typeof" | "delete" | "await" | "yield" | "void" => ArgClass::Compound,
                _ => {
                    if is_whole(src, next, hi) {
                        ArgClass::Ident(ident)
                    } else {
                        // `x => …` or `x: T => …` — a bare-param arrow.
                        classify_arrow_head(src, i, hi, FunctionFlavor::NORMAL)
                    }
                }
            }
        }
    }
}

/// End of a brace-block scan. Unterminated blocks end at EOF inside
/// `brace_block_span`; the start fallback only preserves the old extractor's
/// defensive behavior if the checked opening-brace invariant is ever broken.
fn brace_block_end_or_start(src: &str, start: usize, flavor: FunctionFlavor) -> usize {
    brace_block_span_with_function(src, start, Some(flavor)).map_or(start, |span| span.end)
}

/// `function`/`async function` expression: the keyword is at `kw_at`.
/// Returns `Inline` with the `{…}` body slice when the expression is the
/// whole argument, `Compound` otherwise.
fn classify_fn_expr(src: &str, kw_at: usize, hi: usize, base_flavor: FunctionFlavor) -> ArgClass {
    let after_kw = kw_at + "function".len();
    let mut i = skip_ws_and_comments(src, after_kw);
    let is_generator = src.as_bytes().get(i) == Some(&b'*');
    if is_generator {
        i = skip_ws_and_comments(src, i + 1);
    }
    // Optional function name.
    let name_end = match take_ident(src, i) {
        Some((_, end)) => end,
        None => i,
    };
    let Some(brace) = function_body_brace_after_name(src, name_end) else {
        return ArgClass::Compound;
    };
    let function_flavor = if is_generator {
        base_flavor.with_generator()
    } else {
        base_flavor
    };
    let end = brace_block_end_or_start(src, brace, function_flavor);
    if skip_ws_and_comments(src, end) >= hi {
        ArgClass::Inline {
            head_start: kw_at,
            body_start: brace,
            body_end: end,
            function_flavor,
        }
    } else {
        ArgClass::Compound
    }
}

/// Arrow head starting at `head_at`: `<ident> =>` or `(<params>) =>`,
/// each optionally preceded by `async` already consumed and optionally
/// followed by a TS return-type annotation.
fn classify_arrow_head(
    src: &str,
    head_at: usize,
    hi: usize,
    function_flavor: FunctionFlavor,
) -> ArgClass {
    let bytes = src.as_bytes();
    let i = skip_ws_and_comments(src, head_at);
    if i >= bytes.len() {
        return ArgClass::Compound;
    }
    let after_params = match bytes[i] {
        b'(' => match find_matching(src, i, '(', ')') {
            Some(close) => close + 1,
            None => return ArgClass::Compound,
        },
        _ => match take_ident(src, i) {
            Some((_, end)) => end,
            None => return ArgClass::Compound,
        },
    };
    let mut j = skip_ws_and_comments(src, after_params);
    if bytes.get(j) == Some(&b':') {
        // `x: T => …` / `(p): T => …` — TS annotation before the arrow.
        j = skip_ws_and_comments(src, skip_ts_type_before_arrow(src, j + 1));
    }
    if bytes.get(j) == Some(&b'=') && bytes.get(j + 1) == Some(&b'>') {
        let body = skip_ws_and_comments(src, j + 2);
        let (body_start, body_end) = if bytes.get(body) == Some(&b'{') {
            (body, brace_block_end_or_start(src, body, function_flavor))
        } else {
            (
                body,
                scan_js_expression_until_with_function(src, body, Some(function_flavor)),
            )
        };
        if body_start <= body_end && skip_ws_and_comments(src, body_end) >= hi {
            return ArgClass::Inline {
                head_start: i,
                body_start,
                body_end,
                function_flavor,
            };
        }
    }
    ArgClass::Compound
}

fn parse_work_budget_bind(limit: usize) -> CallbackBind {
    CallbackBind {
        fn_name: None,
        body: Rc::default(),
        params: Rc::default(),
        warning: Some(format!(
            "Unbound: JavaScript registration parsing exceeded the {limit}-byte \
             parse work budget; analysis is incomplete"
        )),
        function_flavor: FunctionFlavor::NORMAL,
    }
}

/// Resolve one provably function-valued argument. A duplicate-definition or
/// budget warning means the runtime handler is not proven, so the binding is
/// Unbound rather than first-match attributed.
fn resolve_callback_class(
    class: &ArgClass,
    after_name: &str,
    functions: &[SourceFunction],
    body_budget: &mut RetainedBodyBudget,
) -> Option<CallbackBind> {
    match class {
        ArgClass::Ident(name) => {
            // File-scope declarations win — a same-named helper nested in
            // another scope is a different variable, not an alternative
            // definition. A name defined only in a nested scope is likewise
            // unprovable: the binding is Unbound with an empty body for review
            // rather than borrowing a body the identifier cannot resolve to.
            let mut top = functions.iter().filter(|f| f.name == *name && f.top_level);
            let mut nested = functions.iter().filter(|f| f.name == *name && !f.top_level);
            let (body, params, dup, function_flavor) = match top.next() {
                Some(_) if top.next().is_some() => (
                    Rc::default(),
                    Rc::default(),
                    Some(format!(
                        "Unbound: function '{name}' is defined more than once — the \
                         registered handler cannot be proven"
                    )),
                    FunctionFlavor::NORMAL,
                ),
                Some(f) => (
                    Rc::clone(&f.body),
                    Rc::clone(&f.params),
                    None,
                    f.function_flavor,
                ),
                None if nested.next().is_some() => (
                    Rc::default(),
                    Rc::default(),
                    Some(format!(
                        "Unbound: function '{name}' is defined only in a nested scope — \
                         the registered handler cannot be proven"
                    )),
                    FunctionFlavor::NORMAL,
                ),
                // Not a function definition in this file: an import, a
                // wrapped or concise-arrow variable. The capability scan
                // resolves the name and fails closed when it cannot.
                None => (Rc::default(), Rc::default(), None, FunctionFlavor::NORMAL),
            };
            Some(CallbackBind {
                fn_name: Some(name.clone()),
                body,
                params,
                warning: dup,
                function_flavor,
            })
        }
        ArgClass::Inline {
            head_start,
            body_start,
            body_end,
            function_flavor,
        } => {
            // A `{…}` body slice carries its braces; the scanned body is the
            // block's interior. Charge the exact retained bytes before the
            // `Rc` copies them — overlapping nested bodies must never allocate
            // first and meet the aggregate budget afterwards.
            let raw = after_name[*body_start..*body_end].trim();
            let inner = raw
                .strip_prefix('{')
                .and_then(|r| r.strip_suffix('}'))
                .unwrap_or(raw);
            let head = &after_name[*head_start..*body_start];
            if body_budget.charge(inner.len() + head.len()) {
                Some(CallbackBind {
                    fn_name: None,
                    body: Rc::from(inner),
                    params: Rc::from(head),
                    warning: None,
                    function_flavor: *function_flavor,
                })
            } else {
                Some(CallbackBind {
                    fn_name: None,
                    body: Rc::default(),
                    params: Rc::default(),
                    warning: Some(format!(
                        "Unbound: inline callback body would exceed the {}-byte aggregate \
                         retained-body budget; the handler cannot be proven",
                        body_budget.limit
                    )),
                    function_flavor: *function_flavor,
                })
            }
        }
        _ => None,
    }
}

/// Resolve the tool's handler argument. Only a single identifier, a
/// `function` expression, or an arrow function is a provable target;
/// compound expressions mark the binding Unbound with a review warning
/// rather than guessing which of the combined names is the handler.
fn callback_from_args(
    after_name: &str,
    functions: &[SourceFunction],
    budgets: &mut BindBudgets,
) -> CallbackBind {
    const AMBIGUOUS: &str = "Unbound: ambiguous callback expression — the handler \
        target is not a plain identifier or function/arrow expression; review required";
    const NO_HANDLER: &str = "Unbound: the registration has no handler argument; review required";

    let args = top_level_args(after_name);
    // The splitter scanned every byte up to `scanned_end`; classification can
    // walk each disjoint argument once more. Charging both keeps overlapping
    // nested registration parses inside the work budget even when their
    // callback is Compound and no body is ever retained.
    if !budgets.spend_parse(args.scanned_end) {
        return parse_work_budget_bind(budgets.parse_work_limit);
    }
    let mut classes = Vec::with_capacity(args.ranges.len());
    for &(lo, hi) in &args.ranges {
        if !budgets.spend_parse(hi.saturating_sub(lo)) {
            return parse_work_budget_bind(budgets.parse_work_limit);
        }
        classes.push(classify_arg(after_name, lo, hi));
    }
    // The handler occupies the last argument position; a config object or
    // options literal there means the callback sits one position earlier.
    let unproven = |reason: &str| CallbackBind {
        fn_name: None,
        body: Rc::default(),
        params: Rc::default(),
        warning: Some(reason.into()),
        function_flavor: FunctionFlavor::NORMAL,
    };
    match classes
        .last()
        .expect("top_level_args always returns the trailing argument")
    {
        last @ (ArgClass::Ident(_) | ArgClass::Inline { .. }) => {
            resolve_callback_class(last, after_name, functions, &mut budgets.retained_body)
                .expect("the branch only matches resolvable callback forms")
        }
        ArgClass::Compound => unproven(AMBIGUOUS),
        _ => {
            // Last arg is a literal/empty: look one position back for a
            // single unambiguous callback form.
            let earlier = &classes[..classes.len() - 1];
            let callbackish: Vec<&ArgClass> = earlier
                .iter()
                .filter(|c| matches!(c, ArgClass::Ident(_) | ArgClass::Inline { .. }))
                .collect();
            if callbackish.len() == 1 && earlier.iter().all(|c| !matches!(c, ArgClass::Compound)) {
                resolve_callback_class(
                    callbackish[0],
                    after_name,
                    functions,
                    &mut budgets.retained_body,
                )
                .expect("callbackish only contains resolvable callback forms")
            } else if callbackish.is_empty()
                && earlier
                    .iter()
                    .all(|c| matches!(c, ArgClass::Empty | ArgClass::NonCallback))
            {
                unproven(NO_HANDLER)
            } else {
                unproven(AMBIGUOUS)
            }
        }
    }
}

#[cfg(test)]
mod tests;

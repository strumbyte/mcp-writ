use std::ops::Range;

use crate::legislator::source_bind::{
    FunctionFlavor, MAX_FUNCTION_BODY_BYTES, MAX_JS_BIND_PARSE_WORK_BYTES, MAX_TOOL_BINDINGS,
    SourceFunction, ToolBinding,
};

use super::lex::{skip_ws_and_comments, take_ident};
use super::scan::{
    JsFile, group_end, is_ident_byte, next_char, plain_string, skip_type_args, skip_ws,
    split_commas,
};

mod functions;
use functions::{extract_functions_with_budget, function_value};

/// Bodies that do not overlap sum to less than the input. Twice the input
/// covers bounded overlap and keeps the later scans of them linear.
const RETAINED_BODY_INPUT_MULTIPLIER: usize = 2;
/// The argument splitter and classifier are bounded linear passes. Eight
/// input-sized charge units leave headroom for those passes and their small
/// constant-factor rescans while keeping nested overlapping parses linear.
const PARSE_WORK_INPUT_MULTIPLIER: usize = 8;

/// Aggregate byte budget for handler bodies retained by one JS analysis.
/// A failed charge drops the whole body; the caller surfaces the exhaustion
/// as an Unbound analysis record.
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
/// retained-body leg bounds the scans that follow.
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

/// Shallow JS/TS binder: literal `server.tool("name"` / `registerTool("name"`.
/// Template literals and non-literal first arguments are Unbound. Nested
/// registration parsing and retained callback bodies are budgeted linearly in
/// the input size; budget exhaustion is returned as an Unbound diagnostic
/// rather than silently truncating analysis.
///
/// Returns the bindings and the same extracted-function table the bind
/// resolution used, so identifier handlers share one allocation and one
/// aggregate retained-body budget instead of being extracted twice.
pub(crate) fn bind_js(file: &JsFile<'_>) -> (Vec<ToolBinding>, Vec<SourceFunction>) {
    let len = file.source.len();
    bind_js_with_limits(
        file,
        MAX_JS_BIND_PARSE_WORK_BYTES.min(len.saturating_mul(PARSE_WORK_INPUT_MULTIPLIER)),
        MAX_FUNCTION_BODY_BYTES.min(len.saturating_mul(RETAINED_BODY_INPUT_MULTIPLIER)),
    )
}

fn bind_js_with_limits(
    file: &JsFile<'_>,
    parse_work_limit: usize,
    retained_body_limit: usize,
) -> (Vec<ToolBinding>, Vec<SourceFunction>) {
    let scan = file.scan.as_str();
    let bytes = scan.as_bytes();
    let mut budgets = BindBudgets::new(parse_work_limit, retained_body_limit);
    let functions = extract_functions_with_budget(file, &mut budgets.retained_body);
    let mut bindings = Vec::new();
    let mut notes = Vec::new();
    if file.ambiguous_top_level_await_slash {
        notes.push(
            "top-level await followed by `/` is ambiguous between a regex literal and division; analysis is incomplete"
                .to_string(),
        );
    }
    let mut i = 0;
    while i < bytes.len() {
        if !is_ident_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let Some((word, end)) = take_ident(scan, i) else {
            i = next_char(scan, i);
            continue;
        };
        let registers = word == "registerTool" || (word == "tool" && scan[..i].ends_with('.'));
        i = end;
        if !registers {
            continue;
        }
        // `registerTool<Args>("name", …)` names its type arguments first.
        let open = skip_type_args(scan, end);
        if bytes.get(open) != Some(&b'(') {
            continue;
        }
        if bindings.len() >= MAX_TOOL_BINDINGS {
            notes.push(format!(
                "the {MAX_TOOL_BINDINGS}-binding limit was reached; later \
                 registrations were not analyzed"
            ));
            break;
        }
        bindings.push(parse_js_tool_args(file, open + 1, &functions, &mut budgets));
        i = open + 1;
        if budgets.parse_exhausted {
            notes.push(format!(
                "the {}-byte JavaScript registration parse work budget was \
                 exhausted; analysis is incomplete",
                budgets.parse_work_limit
            ));
            break;
        }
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
            body: 0..0,
            params: 0..0,
            bound: false,
            warning: Some(notes.join("; ")),
            function_flavor: FunctionFlavor::NORMAL,
        });
    }
    (bindings, functions)
}

fn parse_js_tool_args(
    file: &JsFile<'_>,
    args_at: usize,
    functions: &[SourceFunction],
    budgets: &mut BindBudgets,
) -> ToolBinding {
    let at = skip_ws_and_comments(file.source, args_at);
    match plain_string(file.source, at) {
        Some((name, name_end)) => {
            let cb = callback_from_args(file, name_end, functions, budgets);
            ToolBinding {
                tool_name: name.into(),
                function_name: cb.fn_name,
                body: cb.body,
                params: cb.params,
                bound: cb.warning.is_none(),
                warning: cb.warning,
                function_flavor: cb.function_flavor,
            }
        }
        None => {
            let reason = if file.source.as_bytes().get(at) == Some(&b'`') {
                "Unbound: template literal tool name"
            } else {
                "Unbound: tool name is not a string literal"
            };
            ToolBinding {
                tool_name: "<unbound>".into(),
                function_name: None,
                body: 0..0,
                params: 0..0,
                bound: false,
                warning: Some(reason.into()),
                function_flavor: FunctionFlavor::NORMAL,
            }
        }
    }
}

/// The handler half of a `tool`/`registerTool` call. `warning` set means
/// the callback expression was *compound* — a logical/conditional/comma/
/// member/call form whose runtime target cannot be proven — so the
/// binding is marked Unbound for review instead of attributing the wrong
/// function body to the tool.
struct CallbackBind {
    fn_name: Option<String>,
    body: Range<usize>,
    /// The parameter list.
    params: Range<usize>,
    warning: Option<String>,
    function_flavor: FunctionFlavor,
}

/// How one top-level argument classifies for the callback position.
enum ArgClass<'a> {
    /// Nothing, or provably not function-valued: `{`/`[` literal, string,
    /// template, number, unary literal, or a keyword literal (`null`,
    /// `this`, …).
    NonCallback,
    /// A bare identifier — the handler reference resolves by name.
    Ident(&'a str),
    /// A `function`/`async function` expression or an arrow function —
    /// the body slice to analyze.
    Inline {
        params: Range<usize>,
        /// The body, with the braces of a block.
        body: Range<usize>,
        function_flavor: FunctionFlavor,
    },
    /// Everything else (member access, call, `?:`, `||`, `&&`, `,`,
    /// `new`, unary, …) — the runtime target is ambiguous.
    Compound,
}

/// Arguments looked at in one call; the last one holds whatever follows.
const MAX_ARGS: usize = 64;

/// Classify an argument — the callback binding only accepts forms whose
/// runtime target is unambiguous.
fn classify_arg<'a>(file: &'a JsFile<'_>, arg: Range<usize>) -> ArgClass<'a> {
    // An argument ends at a comma or at the call's closer, so nothing in it
    // can be read as part of the next one.
    let scan = &file.scan[..arg.end];
    let at = skip_ws_and_comments(file.source, arg.start);
    if at >= arg.end {
        return ArgClass::NonCallback;
    }
    // Literals are blank in `scan`.
    match file.source.as_bytes()[at] {
        b'{' | b'[' | b'"' | b'\'' | b'`' | b'0'..=b'9' | b'-' | b'+' | b'!' | b'~' => {
            return ArgClass::NonCallback;
        }
        _ => {}
    }
    if let Some(function) = function_value(scan, at) {
        let start = function.body;
        let end = if scan.as_bytes().get(start) == Some(&b'{') {
            group_end(scan, start)
        } else {
            arg.end
        };
        // Text after a block makes the function part of a compound form.
        return if start < arg.end && skip_ws(scan, end) >= arg.end {
            ArgClass::Inline {
                params: function.params,
                body: start..end,
                function_flavor: function.flavor,
            }
        } else {
            ArgClass::Compound
        };
    }
    match take_ident(scan, at) {
        Some(("null" | "true" | "false" | "undefined" | "this" | "NaN" | "Infinity", _)) => {
            ArgClass::NonCallback
        }
        Some((name, end)) if skip_ws(scan, end) >= arg.end => ArgClass::Ident(name),
        _ => ArgClass::Compound,
    }
}

fn parse_work_budget_bind(limit: usize) -> CallbackBind {
    CallbackBind {
        fn_name: None,
        body: 0..0,
        params: 0..0,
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
    class: &ArgClass<'_>,
    source: &str,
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
                    0..0,
                    0..0,
                    Some(format!(
                        "Unbound: function '{name}' is defined more than once — the \
                         registered handler cannot be proven"
                    )),
                    FunctionFlavor::NORMAL,
                ),
                Some(f) => (f.body.clone(), f.params.clone(), None, f.function_flavor),
                None if nested.next().is_some() => (
                    0..0,
                    0..0,
                    Some(format!(
                        "Unbound: function '{name}' is defined only in a nested scope — \
                         the registered handler cannot be proven"
                    )),
                    FunctionFlavor::NORMAL,
                ),
                // Not a function definition in this file: an import, a
                // wrapped or concise-arrow variable. The capability scan
                // resolves the name and fails closed when it cannot.
                None => (0..0, 0..0, None, FunctionFlavor::NORMAL),
            };
            Some(CallbackBind {
                fn_name: Some(name.to_string()),
                body,
                params,
                warning: dup,
                function_flavor,
            })
        }
        ArgClass::Inline {
            params,
            body,
            function_flavor,
        } => {
            // A `{…}` body slice carries its braces; the scanned body is the
            // block's interior.
            let raw = source[body.clone()].trim();
            let inner = raw
                .strip_prefix('{')
                .and_then(|r| r.strip_suffix('}'))
                .unwrap_or(raw);
            // `inner` is a part of `source`.
            let inner_at = inner.as_ptr() as usize - source.as_ptr() as usize;
            let params = params.clone();
            let body = inner_at..inner_at + inner.len();
            if body_budget.charge(body.len() + params.len()) {
                Some(CallbackBind {
                    fn_name: None,
                    body,
                    params,
                    warning: None,
                    function_flavor: *function_flavor,
                })
            } else {
                Some(CallbackBind {
                    fn_name: None,
                    body: 0..0,
                    params: 0..0,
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
    file: &JsFile<'_>,
    name_end: usize,
    functions: &[SourceFunction],
    budgets: &mut BindBudgets,
) -> CallbackBind {
    const AMBIGUOUS: &str = "Unbound: ambiguous callback expression — the handler \
        target is not a plain identifier or function/arrow expression; review required";
    const NO_HANDLER: &str = "Unbound: the registration has no handler argument; review required";

    // From the comma after the name.
    let (args, scanned_end) = split_commas(&file.scan, name_end, file.scan.len(), MAX_ARGS);
    // The splitter scanned every byte up to `scanned_end`; classification can
    // walk each disjoint argument once more. Charging both keeps overlapping
    // nested registration parses inside the work budget even when their
    // callback is Compound and no body is ever retained.
    if !budgets.spend_parse(scanned_end - name_end) {
        return parse_work_budget_bind(budgets.parse_work_limit);
    }
    let mut classes = Vec::with_capacity(args.len());
    for arg in args {
        if !budgets.spend_parse(arg.len()) {
            return parse_work_budget_bind(budgets.parse_work_limit);
        }
        classes.push(classify_arg(file, arg));
    }
    // The handler occupies the last argument position; a config object or
    // options literal there means the callback sits one position earlier.
    let unproven = |reason: &str| CallbackBind {
        fn_name: None,
        body: 0..0,
        params: 0..0,
        warning: Some(reason.into()),
        function_flavor: FunctionFlavor::NORMAL,
    };
    match classes
        .last()
        .expect("the split always returns the trailing argument")
    {
        last @ (ArgClass::Ident(_) | ArgClass::Inline { .. }) => {
            resolve_callback_class(last, file.source, functions, &mut budgets.retained_body)
                .expect("the branch only matches resolvable callback forms")
        }
        ArgClass::Compound => unproven(AMBIGUOUS),
        _ => {
            // Last arg is a literal/empty: look one position back for a
            // single unambiguous callback form.
            let earlier = &classes[..classes.len() - 1];
            let callbackish: Vec<&ArgClass<'_>> = earlier
                .iter()
                .filter(|c| matches!(c, ArgClass::Ident(_) | ArgClass::Inline { .. }))
                .collect();
            if callbackish.len() == 1 && earlier.iter().all(|c| !matches!(c, ArgClass::Compound)) {
                resolve_callback_class(
                    callbackish[0],
                    file.source,
                    functions,
                    &mut budgets.retained_body,
                )
                .expect("callbackish only contains resolvable callback forms")
            } else if callbackish.is_empty()
                && earlier.iter().all(|c| matches!(c, ArgClass::NonCallback))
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

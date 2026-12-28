use std::ops::Range;

use crate::legislator::source_bind::{FunctionFlavor, MAX_SOURCE_FUNCTIONS, SourceFunction};

use super::super::lex::{skip_ws_and_comments, take_ident};
use super::super::scan::{
    JsFile, annotation_end, closer, is_arrow, is_assign_eq, is_ident_byte, next_char,
    return_type_end, skip_type_args, skip_ws,
};
use super::RetainedBodyBudget;

/// Every named function with a `{…}` body, except those inside another one:
/// they are part of its body. Reading stops at a declaration or byte cap.
pub(super) fn extract_functions_with_budget(
    file: &JsFile<'_>,
    budget: &mut RetainedBodyBudget,
) -> Vec<SourceFunction> {
    let scan = file.scan.as_str();
    let mut out = Vec::new();
    let bytes = scan.as_bytes();
    // Brace depth at the scan cursor — a declaration's `top_level` flag
    // marks helpers nested inside a callback or block: still collected
    // for sink inlining, but not alternatives for a file-level handler
    // binding.
    let mut depth = 0u32;
    let mut i = 0;
    while i < bytes.len() && out.len() < MAX_SOURCE_FUNCTIONS {
        if !is_ident_byte(bytes[i]) {
            match bytes[i] {
                b'{' => depth = depth.saturating_add(1),
                b'}' => depth = depth.saturating_sub(1),
                _ => {}
            }
            i += 1;
            continue;
        }
        let Some((word, end)) = take_ident(scan, i) else {
            if bytes[i].is_ascii_digit() {
                // `1e5`: the letter starts no name.
                while bytes.get(i).is_some_and(u8::is_ascii_alphanumeric) {
                    i += 1;
                }
            } else {
                i = next_char(scan, i);
            }
            continue;
        };
        let found = match word {
            "async" | "function" => function_declaration(scan, i),
            "const" | "let" | "var" => function_variable(file, end),
            _ => None,
        };
        let Some((name, function)) = found else {
            i = end;
            continue;
        };
        let (body, body_end) = braced(scan, function.body);
        if !budget.charge(body.len() + function.params.len()) {
            break;
        }
        out.push(SourceFunction {
            name: name.to_string(),
            body,
            params: function.params,
            top_level: depth == 0,
            function_flavor: function.flavor,
        });
        i = body_end;
    }
    out
}

/// The parts of a function or arrow function.
pub(super) struct Function {
    /// Inside the parentheses, or the one bare parameter.
    pub(super) params: Range<usize>,
    /// Where the body starts: its `{`, or an arrow function's expression.
    pub(super) body: usize,
    pub(super) flavor: FunctionFlavor,
}

/// The inside of the `{…}` at `open`, and its end. One that is never closed
/// reaches to the end of the file.
fn braced(scan: &str, open: usize) -> (Range<usize>, usize) {
    match closer(scan, open) {
        Some(close) => (open + 1..close, close + 1),
        None => (open + 1..scan.len(), scan.len()),
    }
}

/// `[async] function [*] name(…) {`
fn function_declaration(scan: &str, at: usize) -> Option<(&str, Function)> {
    let (after_kw, flavor) = function_keyword(scan, at)?;
    let (name, name_end) = take_ident(scan, after_kw)?;
    Some((name, params_and_body(scan, name_end, flavor)?))
}

/// `[async] function [*] [name](…) {` as a value, or an arrow function.
pub(super) fn function_value(scan: &str, at: usize) -> Option<Function> {
    let Some((after_kw, flavor)) = function_keyword(scan, at) else {
        return arrow_function(scan, at);
    };
    let name_end = take_ident(scan, after_kw).map_or(after_kw, |(_, end)| end);
    params_and_body(scan, name_end, flavor)
}

/// `[async] function [*]`: the end of it with the blanks after, and the flavor.
fn function_keyword(scan: &str, at: usize) -> Option<(usize, FunctionFlavor)> {
    let (mut word, mut end) = take_ident(scan, at)?;
    let mut flavor = FunctionFlavor::NORMAL;
    if word == "async" {
        flavor = FunctionFlavor::ASYNC;
        (word, end) = take_ident(scan, skip_ws(scan, end))?;
    }
    if word != "function" {
        return None;
    }
    let mut i = skip_ws(scan, end);
    if scan.as_bytes().get(i) == Some(&b'*') {
        flavor = flavor.with_generator();
        i = skip_ws(scan, i + 1);
    }
    Some((i, flavor))
}

/// What follows the name: type parameters, the parameter list, a return type,
/// and the `{` of the body. A later declaration's `{` is never taken for it.
fn params_and_body(scan: &str, name_end: usize, flavor: FunctionFlavor) -> Option<Function> {
    let open = skip_type_args(scan, name_end);
    if scan.as_bytes().get(open) != Some(&b'(') {
        return None;
    }
    let close = closer(scan, open)?;
    let after = skip_ws(scan, close + 1);
    let body = match scan.as_bytes().get(after)? {
        b'{' => after,
        b':' => return_type_end(scan, after + 1, false)?,
        _ => return None,
    };
    Some(Function {
        params: open + 1..close,
        body,
        flavor,
    })
}

/// `name = <function or arrow function with a braced body>` after `const`,
/// `let`, or `var`.
fn function_variable<'a>(file: &'a JsFile<'_>, at: usize) -> Option<(&'a str, Function)> {
    let scan = file.scan.as_str();
    let (name, name_end) = take_ident(scan, skip_ws(scan, at))?;
    let mut i = skip_ws(scan, name_end);
    if scan.as_bytes().get(i) == Some(&b':') {
        i = annotation_end(scan, i);
    }
    if !is_assign_eq(scan.as_bytes(), i) {
        return None;
    }
    // In the original: a blanked literal is a value, and what follows it is
    // another statement.
    let value = skip_ws_and_comments(file.source, i + 1);
    let function = function_value(scan, value)?;
    (scan.as_bytes().get(function.body) == Some(&b'{')).then_some((name, function))
}

fn arrow_function(scan: &str, at: usize) -> Option<Function> {
    let bytes = scan.as_bytes();
    let mut i = at;
    let mut flavor = FunctionFlavor::NORMAL;
    if let Some(("async", end)) = take_ident(scan, at) {
        let next = skip_ws(scan, end);
        // `async => …` has a parameter of that name.
        if !is_arrow(bytes, next) {
            flavor = FunctionFlavor::ASYNC;
            i = next;
        }
    }
    i = skip_type_args(scan, i);
    let params;
    if bytes.get(i) == Some(&b'(') {
        let close = closer(scan, i)?;
        params = i + 1..close;
        i = skip_ws(scan, close + 1);
        if bytes.get(i) == Some(&b':') {
            i = return_type_end(scan, i + 1, true)?;
        }
    } else {
        let (_, end) = take_ident(scan, i)?;
        params = i..end;
        i = skip_ws(scan, end);
    }
    is_arrow(bytes, i).then(|| Function {
        params,
        body: skip_ws(scan, i + 2),
        flavor,
    })
}

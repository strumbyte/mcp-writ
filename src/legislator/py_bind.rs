use std::rc::Rc;

use crate::legislator::source_bind::{
    FunctionFlavor, MAX_FUNCTION_BODY_BYTES, MAX_SOURCE_FUNCTIONS, MAX_TOOL_BINDINGS,
    SourceFunction, ToolBinding,
};

mod strings;
pub(crate) use strings::{
    py_string_kind_at, skip_fstring_static, skip_py_quoted_end, strip_py_strings_and_comments,
};

/// Bind literal decorators and `add_tool` calls without executing Python.
/// This bounded scanner avoids a full interpreter/parser dependency; dynamic
/// registrations remain unresolved and need manual review.
pub fn bind_python(source: &str) -> Vec<ToolBinding> {
    let functions = extract_functions(source);
    let mut bindings = Vec::new();
    let mut notes = Vec::new();
    collect_decorator_bindings(source, &functions, &mut bindings, &mut notes);
    collect_add_tool_bindings(source, &functions, &mut bindings, &mut notes);
    if !notes.is_empty() {
        // Analysis-level truncation record: appended after every
        // retained binding so it can never displace one — downstream it
        // is an Unbound ToolCapability, surfacing as a finding in
        // `cross_validate_source` rather than a note folded onto a
        // bound binding.
        bindings.push(ToolBinding {
            tool_name: "<unbound>".into(),
            function_name: None,
            body: Rc::default(),
            bound: false,
            warning: Some(notes.join("; ")),
            function_flavor: FunctionFlavor::NORMAL,
        });
    }
    bindings
}

pub fn extract_functions(source: &str) -> Vec<SourceFunction> {
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::new();
    let mut body_bytes = 0usize;
    let mut i = 0;
    while i < lines.len() {
        if out.len() >= MAX_SOURCE_FUNCTIONS || body_bytes >= MAX_FUNCTION_BODY_BYTES {
            break;
        }
        let trimmed = lines[i].trim_start();
        if let Some(name) = def_name(trimmed) {
            let def_indent = indent_width(lines[i]);
            let (body, next) = function_body(&lines, i, def_indent);
            body_bytes += body.len();
            out.push(SourceFunction {
                name,
                body: Rc::from(body),
                top_level: def_indent == 0,
                function_flavor: FunctionFlavor::NORMAL,
            });
            i = next;
            continue;
        }
        i += 1;
    }
    out
}

fn def_name(trimmed: &str) -> Option<String> {
    let rest = if let Some(r) = trimmed.strip_prefix("async def ") {
        r
    } else {
        trimmed.strip_prefix("def ")?
    };
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() || !is_ident_start(name.chars().next()?) {
        return None;
    }
    Some(name)
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn indent_width(line: &str) -> usize {
    line.chars().take_while(|c| *c == ' ' || *c == '\t').count()
}

fn function_body(lines: &[&str], def_idx: usize, def_indent: usize) -> (String, usize) {
    let mut i = def_idx + 1;
    while i < lines.len() {
        let t = lines[i].trim();
        if t.is_empty() || t.starts_with('#') {
            i += 1;
            continue;
        }
        break;
    }
    if i >= lines.len() {
        return (String::new(), i);
    }
    let body_indent = indent_width(lines[i]);
    if body_indent <= def_indent {
        return (String::new(), i);
    }
    let mut body = String::new();
    while i < lines.len() {
        let raw = lines[i];
        let t = raw.trim();
        if t.is_empty() {
            body.push('\n');
            i += 1;
            continue;
        }
        if indent_width(raw) < body_indent {
            break;
        }
        if !body.is_empty() {
            body.push('\n');
        }
        body.push_str(raw);
        i += 1;
    }
    (body, i)
}

/// Collects decorator bindings into `out`, pushing truncation
/// diagnostics into `notes`: the pending-overflow note when a decorator
/// run overran `pending`, and the shared output-cap note when `out`
/// itself fills and later decorators/registrations go unanalyzed. The
/// caller emits the joined notes as a separate analysis-level record
/// after every retained binding, so they reach `cross_validate_source`
/// as an Unbound finding without ever holding an `out` slot a retained
/// binding still needs.
fn collect_decorator_bindings(
    source: &str,
    functions: &[SourceFunction],
    out: &mut Vec<ToolBinding>,
    notes: &mut Vec<String>,
) {
    let lines: Vec<&str> = source.lines().collect();
    let mut pending: Vec<String> = Vec::new();
    // `pending` shares the output cap it feeds: every entry is an owned
    // `String`, so a `def`-less decorator run would otherwise stack one
    // allocation per attacker line long before the binding check can
    // fire. The flag is analysis-level: once any run overflows, the
    // single returned note covers the analysis — it is never cleared.
    let mut pending_capped = false;
    let mut i = 0;
    while i < lines.len() {
        let trimmed = lines[i].trim_start();
        if let Some(deco) = take_tool_decorator(&lines, &mut i) {
            if pending.len() >= MAX_TOOL_BINDINGS {
                pending_capped = true;
                continue;
            }
            pending.push(deco);
            continue;
        }
        if trimmed.starts_with('@') {
            i += 1;
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        if out.len() >= MAX_TOOL_BINDINGS {
            emit_pending_cap_note(notes, pending_capped);
            note_once(notes, output_cap_note());
            return;
        }
        if let Some(fn_name) = def_name(trimmed) {
            // A name `def`'d more than once is not a provable handler:
            // which definition the runtime registered depends on
            // evaluation order, so the binding is Unbound (deny by
            // default downstream) rather than first-match attributed.
            let (body, dup) = unique_function_body(functions, &fn_name);
            for deco in pending.drain(..) {
                if out.len() >= MAX_TOOL_BINDINGS {
                    emit_pending_cap_note(notes, pending_capped);
                    note_once(notes, output_cap_note());
                    return;
                }
                let mut binding = binding_from_decorator(&deco, &fn_name, &body);
                if let Some(ref reason) = dup {
                    binding.bound = false;
                    binding.warning = Some(reason.clone());
                }
                out.push(binding);
            }
            i += 1;
            continue;
        }
        pending.clear();
        i += 1;
    }
    emit_pending_cap_note(notes, pending_capped);
}

/// The pending-overflow diagnostic — pushed once when any decorator run
/// overran `pending` during the analysis.
fn emit_pending_cap_note(notes: &mut Vec<String>, capped: bool) {
    if capped {
        notes.push(format!(
            "Unbound: tool-decorator run exceeds the {MAX_TOOL_BINDINGS}-binding \
             limit; the rest of the run was not analyzed"
        ));
    }
}

/// The output-cap diagnostic — whichever collector fills `out` first
/// emits it, so it must be identical for `note_once` to dedupe.
fn output_cap_note() -> String {
    format!(
        "the {MAX_TOOL_BINDINGS}-binding limit was reached; later \
         decorators/registrations were not analyzed"
    )
}

/// Push `note` only when `notes` does not already carry it verbatim.
fn note_once(notes: &mut Vec<String>, note: String) {
    if !notes.iter().any(|n| n.as_str() == note) {
        notes.push(note);
    }
}

/// The single definition's body, or a duplicate-definition reason.
/// `Ok(None)` body also covers "not defined here" — an imported handler
/// is a legitimate miss the caller binds with an empty body; duplicates
/// are the ambiguous case and come back as the `Some(reason)` warning.
fn unique_function_body(functions: &[SourceFunction], name: &str) -> (Rc<str>, Option<String>) {
    let mut matches = functions.iter().filter(|f| f.name == name);
    match matches.next() {
        Some(_) if matches.next().is_some() => (
            Rc::default(),
            Some(format!(
                "Unbound: function '{name}' is defined more than once — the \
                 registered handler cannot be proven"
            )),
        ),
        Some(f) => (Rc::clone(&f.body), None),
        None => (Rc::default(), None),
    }
}

fn take_tool_decorator(lines: &[&str], i: &mut usize) -> Option<String> {
    let trimmed = lines.get(*i)?.trim_start();
    if !is_tool_decorator_start(trimmed) {
        return None;
    }
    let mut text = trimmed.to_string();
    *i += 1;
    if !trimmed.contains('(') {
        return Some(text);
    }
    while paren_balance(&text) > 0 && *i < lines.len() {
        text.push(' ');
        text.push_str(lines[*i].trim());
        *i += 1;
    }
    Some(text)
}

fn is_tool_decorator_start(trimmed: &str) -> bool {
    let rest = match trimmed.strip_prefix('@') {
        Some(r) => r,
        None => return false,
    };
    let ident: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if ident.is_empty() {
        return false;
    }
    rest[ident.len()..].starts_with(".tool")
}

fn paren_balance(s: &str) -> i32 {
    let mut n = 0i32;
    for c in s.chars() {
        if c == '(' {
            n += 1;
        } else if c == ')' {
            n -= 1;
        }
    }
    n
}

fn binding_from_decorator(deco: &str, fn_name: &str, body: &Rc<str>) -> ToolBinding {
    match decorator_tool_name(deco, fn_name) {
        DecoratorName::Literal(name) => ToolBinding {
            tool_name: name,
            function_name: Some(fn_name.to_string()),
            body: Rc::clone(body),
            bound: true,
            warning: None,
            function_flavor: FunctionFlavor::NORMAL,
        },
        DecoratorName::Unbound(reason) => ToolBinding {
            tool_name: fn_name.to_string(),
            function_name: Some(fn_name.to_string()),
            body: Rc::clone(body),
            bound: false,
            warning: Some(reason),
            function_flavor: FunctionFlavor::NORMAL,
        },
    }
}

enum DecoratorName {
    Literal(String),
    Unbound(String),
}

fn decorator_tool_name(deco: &str, fn_name: &str) -> DecoratorName {
    let Some(open) = deco.find('(') else {
        return DecoratorName::Literal(fn_name.to_string());
    };
    let close = deco.rfind(')').unwrap_or(deco.len());
    if close <= open {
        return DecoratorName::Literal(fn_name.to_string());
    }
    let inner = deco[open + 1..close].trim();
    if inner.is_empty() {
        return DecoratorName::Literal(fn_name.to_string());
    }
    if let Some(lit) = named_string_kwarg(inner, "name") {
        return DecoratorName::Literal(lit);
    }
    if has_name_kwarg(inner) {
        return DecoratorName::Unbound(format!("Unbound: dynamic tool name in decorator ({deco})"));
    }
    DecoratorName::Literal(fn_name.to_string())
}

fn has_name_kwarg(inner: &str) -> bool {
    named_kwarg_value(inner, "name").is_some()
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn named_string_kwarg(inner: &str, key: &str) -> Option<String> {
    let value = named_kwarg_value(inner, key)?;
    take_plain_string_literal(value)
}

fn named_kwarg_value<'a>(inner: &'a str, key: &str) -> Option<&'a str> {
    for (i, _) in inner.char_indices() {
        if inner[i..].starts_with(key) {
            let before_ok = i == 0 || !is_ident_byte(inner.as_bytes()[i - 1]);
            let after = i + key.len();
            if before_ok && inner.is_char_boundary(after) {
                let rest = inner[after..].trim_start();
                if let Some(eq) = rest.strip_prefix('=') {
                    return Some(eq.trim_start());
                }
            }
        }
    }
    None
}

fn take_plain_string_literal(s: &str) -> Option<String> {
    let s = s.trim_start();
    let quote = s.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    if s.starts_with("'''") || s.starts_with("\"\"\"") || s.starts_with("f") || s.starts_with("F") {
        return None;
    }
    let mut out = String::new();
    let mut chars = s[1..].chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            return None;
        }
        if c == quote {
            let rest = chars.as_str().trim_start();
            if rest.is_empty() || rest.starts_with(',') || rest.starts_with('#') {
                return Some(out);
            }
            return None;
        }
        out.push(c);
    }
    None
}

fn collect_add_tool_bindings(
    source: &str,
    functions: &[SourceFunction],
    out: &mut Vec<ToolBinding>,
    notes: &mut Vec<String>,
) {
    let scan = strip_py_strings_and_comments(source);
    let bytes = scan.as_bytes();
    let needle = b"add_tool";
    let mut i = 0;
    while i + needle.len() < bytes.len() {
        if out.len() >= MAX_TOOL_BINDINGS {
            note_once(notes, output_cap_note());
            return;
        }
        if &bytes[i..i + needle.len()] == needle {
            let before_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            let after = i + needle.len();
            let after_ok = after >= bytes.len() || !is_ident_byte(bytes[after]);
            if before_ok && after_ok {
                let rest = source[after..].trim_start();
                if let Some(args) = rest.strip_prefix('(') {
                    out.push(parse_add_tool_args(args, functions));
                }
            }
        }
        i += 1;
    }
}

fn parse_add_tool_args(after_paren: &str, functions: &[SourceFunction]) -> ToolBinding {
    let trimmed = after_paren.trim_start();
    if let Some(name) = take_plain_string_literal(trimmed) {
        let after_str = skip_string_literal(trimmed);
        let after_comma = after_str
            .trim_start()
            .strip_prefix(',')
            .unwrap_or("")
            .trim_start();
        let fn_name = leading_ident(after_comma);
        let (body, dup) = fn_name
            .as_ref()
            .map(|n| unique_function_body(functions, n))
            .unwrap_or_default();
        return ToolBinding {
            tool_name: name,
            function_name: fn_name,
            body,
            bound: dup.is_none(),
            warning: dup,
            function_flavor: FunctionFlavor::NORMAL,
        };
    }
    ToolBinding {
        tool_name: "<unbound>".into(),
        function_name: None,
        body: Rc::default(),
        bound: false,
        warning: Some("Unbound: add_tool first argument is not a string literal".into()),
        function_flavor: FunctionFlavor::NORMAL,
    }
}

fn skip_string_literal(s: &str) -> &str {
    let s = s.trim_start();
    let quote = match s.chars().next() {
        Some(q) if q == '"' || q == '\'' => q,
        _ => return s,
    };
    let mut idx = 1;
    let bytes = s.as_bytes();
    while idx < bytes.len() {
        if bytes[idx] == b'\\' {
            idx += 2;
            continue;
        }
        if bytes[idx] == quote as u8 {
            return &s[idx + 1..];
        }
        idx += 1;
    }
    &s[s.len()..]
}

fn leading_ident(s: &str) -> Option<String> {
    let s = s.trim_start();
    let mut out = String::new();
    for c in s.chars() {
        if out.is_empty() {
            if !is_ident_start(c) {
                return None;
            }
            out.push(c);
        } else if c.is_ascii_alphanumeric() || c == '_' {
            out.push(c);
        } else {
            break;
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

#[cfg(test)]
mod tests;

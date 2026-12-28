use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::legislator::source_bind::{
    FunctionFlavor, MAX_FUNCTION_BODY_BYTES, MAX_SOURCE_FUNCTIONS, MAX_TOOL_BINDINGS,
    SourceFunction, ToolBinding,
};

mod blocks;
mod refs;
mod strings;
use blocks::{
    Block, BlockKind, PyFile, find_at_depth0, is_assign_eq, skip_blank, split_args, word_at,
};
pub(crate) use refs::{python_scope, python_unit_refs};
pub(crate) use strings::{
    py_string_kind_at, skip_fstring_static, skip_py_quoted_end, strip_py_strings_and_comments,
};

#[cfg(test)]
pub(crate) fn bind_python(source: &str) -> Vec<ToolBinding> {
    bind_python_with_functions(source).0
}

#[cfg(test)]
pub(crate) fn extract_functions(source: &str) -> Vec<SourceFunction> {
    functions_of(source, &PyFile::parse(source)).functions
}

/// Bind literal decorators and `add_tool` calls without executing Python, and
/// return the function table they were resolved against, from one parse.
/// This bounded scanner avoids a full interpreter/parser dependency; dynamic
/// registrations remain unresolved and need manual review.
pub(crate) fn bind_python_with_functions(source: &str) -> (Vec<ToolBinding>, Vec<SourceFunction>) {
    let file = PyFile::parse(source);
    let table = functions_of(source, &file);
    let mut bindings = Vec::new();
    let mut notes = Vec::new();
    collect_decorator_bindings(source, &file, &table, &mut bindings, &mut notes);
    collect_add_tool_bindings(source, &file, &table.functions, &mut bindings, &mut notes);
    if table.truncated {
        notes.push(format!(
            "the {MAX_SOURCE_FUNCTIONS}-function / {MAX_FUNCTION_BODY_BYTES}-byte function-table \
             limit was reached; later functions were not analyzed"
        ));
    }
    if !notes.is_empty() {
        // Analysis-level truncation record: appended after every
        // retained binding so it can never displace one — downstream it
        // is an Unbound ToolCapability, surfacing as a finding in
        // `cross_validate_source` rather than a note folded onto a
        // bound binding.
        bindings.push(unbound("<unbound>".into(), None, notes.join("; ")));
    }
    (bindings, table.functions)
}

fn unbound(tool_name: String, function_name: Option<String>, warning: String) -> ToolBinding {
    ToolBinding {
        tool_name,
        function_name,
        body: Rc::default(),
        params: Rc::default(),
        bound: false,
        warning: Some(warning),
        function_flavor: FunctionFlavor::NORMAL,
    }
}

struct FunctionTable {
    functions: Vec<SourceFunction>,
    /// Header line index → position in `functions`.
    by_line: HashMap<usize, usize>,
    /// How many definitions share a name at the same visibility.
    definitions: HashMap<(String, bool), usize>,
    /// A cap stopped extraction before the end of the file.
    truncated: bool,
}

/// Every `def` in the file, nested ones included — a handler registered
/// inside a factory function is as real as a top-level one.
fn functions_of(source: &str, file: &PyFile) -> FunctionTable {
    let mut table = FunctionTable {
        functions: Vec::new(),
        by_line: HashMap::new(),
        definitions: HashMap::new(),
        truncated: false,
    };
    let mut bytes_left = MAX_FUNCTION_BODY_BYTES;
    // `global go` before a nested `def go` defines the file-level name.
    let globals: HashSet<&str> = (0..file.lines.len())
        .filter_map(|i| file.line_text(i).strip_prefix("global "))
        .flat_map(|names| names.split(',').map(str::trim))
        .collect();
    for block in file.blocks.iter().filter(|b| b.kind == BlockKind::Def) {
        let header = file.header_start(block)..block.params.end;
        let retained = block.body.len() + header.len();
        if table.functions.len() >= MAX_SOURCE_FUNCTIONS || retained > bytes_left {
            table.truncated = true;
            break;
        }
        bytes_left -= retained;
        let top_level = !block.nested || globals.contains(block.name.as_str());
        *table
            .definitions
            .entry((block.name.clone(), top_level))
            .or_default() += 1;
        table.by_line.insert(block.line, table.functions.len());
        table.functions.push(SourceFunction {
            name: block.name.clone(),
            body: Rc::from(&source[block.body.clone()]),
            params: Rc::from(&source[header]),
            top_level,
            function_flavor: FunctionFlavor::NORMAL,
        });
    }
    table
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
    file: &PyFile,
    table: &FunctionTable,
    out: &mut Vec<ToolBinding>,
    notes: &mut Vec<String>,
) {
    // `pending` shares the output cap it feeds, so a `def`-less decorator
    // run cannot grow it without bound. The flag is analysis-level: once any
    // run overflows, the single returned note covers the analysis — it is
    // never cleared.
    let mut pending: Vec<DecoratorName> = Vec::new();
    let mut pending_capped = false;
    let by_line: HashMap<usize, &Block> = file.blocks.iter().map(|b| (b.line, b)).collect();
    for idx in 0..file.lines.len() {
        if file.line_text(idx).starts_with('@') {
            if let Some(name) = tool_decorator_name(source, file, idx) {
                if pending.len() >= MAX_TOOL_BINDINGS {
                    pending_capped = true;
                } else {
                    pending.push(name);
                }
            }
            continue;
        }
        if pending.is_empty() {
            continue;
        }
        let Some(&block) = by_line.get(&idx) else {
            pending.clear();
            continue;
        };
        for name in pending.drain(..) {
            if out.len() >= MAX_TOOL_BINDINGS {
                emit_pending_cap_note(notes, pending_capped);
                note_once(notes, output_cap_note());
                return;
            }
            out.push(match block.kind {
                BlockKind::Def => decorated_binding(name, &block.name, idx, table),
                BlockKind::Class => unbound(
                    block.name.clone(),
                    None,
                    "Unbound: a class is registered as a tool; review required".into(),
                ),
            });
        }
    }
    emit_pending_cap_note(notes, pending_capped);
}

fn decorated_binding(
    name: DecoratorName,
    fn_name: &str,
    line: usize,
    table: &FunctionTable,
) -> ToolBinding {
    let (tool_name, mut warning) = match name {
        DecoratorName::FunctionName => (fn_name.to_string(), None),
        DecoratorName::Literal(name) => (name, None),
        DecoratorName::Unbound(reason) => (fn_name.to_string(), Some(reason)),
    };
    let function = table.by_line.get(&line).map(|&i| &table.functions[i]);
    // A name `def`'d more than once is not a provable handler: which
    // definition the runtime registered depends on evaluation order, so the
    // binding is Unbound (deny by default downstream).
    if let Some(f) = function
        && table
            .definitions
            .get(&(f.name.clone(), f.top_level))
            .is_some_and(|&n| n > 1)
    {
        warning = Some(duplicate_definition_note(fn_name));
    }
    if function.is_none_or(|f| f.body.trim().is_empty()) {
        warning.get_or_insert_with(|| {
            format!("Unbound: the body of handler '{fn_name}' could not be located")
        });
    }
    ToolBinding {
        tool_name,
        function_name: Some(fn_name.to_string()),
        body: function.map(|f| Rc::clone(&f.body)).unwrap_or_default(),
        params: function.map(|f| Rc::clone(&f.params)).unwrap_or_default(),
        bound: warning.is_none(),
        warning,
        function_flavor: FunctionFlavor::NORMAL,
    }
}

fn duplicate_definition_note(name: &str) -> String {
    format!(
        "Unbound: function '{name}' is defined more than once — the \
         registered handler cannot be proven"
    )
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

enum DecoratorName {
    /// No name argument — the tool is named after the function.
    FunctionName,
    Literal(String),
    Unbound(String),
}

/// Offset just past the callee of a `@….tool` / `@….tool(…)` decorator, or
/// `None` for any other decorator.
fn tool_decorator_end(text: &str) -> Option<usize> {
    let (mut word, mut at) = word_at(text, skip_blank(text, 1))?;
    loop {
        let mut next = skip_blank(text, at);
        // `@get_server().tool`, `@servers[0].tool`
        while matches!(text.as_bytes().get(next), Some(b'(' | b'[')) {
            next = skip_blank(text, find_at_depth0(text, next + 1, |_, _| false) + 1);
        }
        if text.as_bytes().get(next) != Some(&b'.') {
            return (word == "tool").then_some(skip_blank(text, at));
        }
        (word, at) = word_at(text, skip_blank(text, next + 1))?;
    }
}

/// The tool name a `@….tool` / `@….tool(…)` decorator registers, or `None`
/// for any other decorator.
fn tool_decorator_name(source: &str, file: &PyFile, line: usize) -> Option<DecoratorName> {
    let text = file.line_text(line);
    let base = file.lines[line].range.start;
    let at = tool_decorator_end(text)?;
    if text.as_bytes().get(at) != Some(&b'(') {
        return Some(DecoratorName::FunctionName);
    }
    let close = find_at_depth0(text, at + 1, |_, _| false);
    let dynamic = || {
        let shown: String = source[base..base + close.min(text.len())]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(200)
            .collect();
        DecoratorName::Unbound(format!("Unbound: dynamic tool name in decorator ({shown})"))
    };
    let literal = |value: std::ops::Range<usize>| {
        take_plain_string_literal(&source[base + value.start..base + value.end])
            .map_or_else(dynamic, DecoratorName::Literal)
    };
    let mut found = DecoratorName::FunctionName;
    for (n, arg) in split_args(text, at + 1..close).into_iter().enumerate() {
        let from = skip_blank(text, arg.start).min(arg.end);
        // Strings are masked, so blank text may still be a string argument.
        if source[base + arg.start..base + arg.end].trim().is_empty() {
            continue;
        }
        if text[from..arg.end].starts_with("**") {
            // The unpacked mapping may carry `name`.
            return Some(dynamic());
        }
        let eq = find_at_depth0(&text[..arg.end], from, is_assign_eq);
        if eq < arg.end {
            if text[from..eq].trim() == "name" {
                return Some(literal(eq + 1..arg.end));
            }
        } else if n == 0 {
            found = literal(arg);
        }
    }
    Some(found)
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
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
        if c == '\n' {
            return None;
        }
        out.push(c);
    }
    None
}

fn collect_add_tool_bindings(
    source: &str,
    file: &PyFile,
    functions: &[SourceFunction],
    out: &mut Vec<ToolBinding>,
    notes: &mut Vec<String>,
) {
    let scan = file.scan.as_str();
    for (at, needle) in scan.match_indices("add_tool") {
        let after = at + needle.len();
        let whole_word = (at == 0 || !is_ident_byte(scan.as_bytes()[at - 1]))
            && scan
                .as_bytes()
                .get(after)
                .is_none_or(|&b| !is_ident_byte(b));
        let open = skip_blank(scan, after);
        let defined = scan[..at].trim_end().ends_with("def");
        if !whole_word || defined || scan.as_bytes().get(open) != Some(&b'(') {
            continue;
        }
        if out.len() >= MAX_TOOL_BINDINGS {
            note_once(notes, output_cap_note());
            return;
        }
        out.push(add_tool_binding(source, scan, open + 1, functions));
    }
}

/// `add_tool("name", handler)`: `at` is just past the opening parenthesis.
fn add_tool_binding(
    source: &str,
    scan: &str,
    at: usize,
    functions: &[SourceFunction],
) -> ToolBinding {
    // Neither argument is located by matching brackets: a run of nested
    // unclosed calls would rescan to end of file once per call.
    let Some(name) = take_plain_string_literal(&source[at..]) else {
        return unbound(
            "<unbound>".into(),
            None,
            "Unbound: add_tool first argument is not a string literal".into(),
        );
    };
    // The literal is blank in the masked copy, so the next code byte is the
    // separator and the handler follows it.
    let bytes = scan.as_bytes();
    let comma = skip_blank(scan, at);
    let handler = if bytes.get(comma) == Some(&b',') {
        word_at(scan, skip_blank(scan, comma + 1))
            .filter(|&(_, end)| matches!(bytes.get(skip_blank(scan, end)), Some(b',' | b')')))
    } else {
        None
    };
    let Some((handler, _)) = handler else {
        return unbound(
            name,
            None,
            "Unbound: add_tool handler is not a plain function name; review required".into(),
        );
    };
    let mut top = functions
        .iter()
        .filter(|f| f.name == handler && f.top_level);
    let function = top.next();
    if top.next().is_some() {
        return unbound(
            name,
            Some(handler.to_string()),
            duplicate_definition_note(handler),
        );
    }
    // A handler with no top-level definition keeps an empty body here; the
    // capability scan resolves the name itself and marks the tool incomplete
    // when that fails.
    ToolBinding {
        tool_name: name,
        function_name: Some(handler.to_string()),
        body: function.map(|f| Rc::clone(&f.body)).unwrap_or_default(),
        params: function.map(|f| Rc::clone(&f.params)).unwrap_or_default(),
        bound: true,
        warning: None,
        function_flavor: FunctionFlavor::NORMAL,
    }
}

#[cfg(test)]
mod tests;

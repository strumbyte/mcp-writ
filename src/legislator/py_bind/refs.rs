//! Which names a Python code unit refers to, and what the file binds them to.

use std::ops::Range;

use super::blocks::{
    BlockKind, PyFile, block_head, find_at_depth0, is_assign_eq, is_word_char, logical_lines,
    params_open, skip_blank, split_args, word_at,
};
use super::{strip_py_strings_and_comments, tool_decorator_end};
use crate::legislator::heuristics::Permission;
use crate::legislator::refs::{CodeUnit, FileScope, ImportTarget, NameRef, UnitKind, UnitRefs};

/// Imports, classes, and assignments of a whole file.
pub(crate) fn python_scope(source: &str) -> FileScope {
    let file = PyFile::parse(source);
    let mut scope = FileScope::default();
    let mut globals = Vec::new();
    for block in file.blocks.iter().filter(|b| b.kind == BlockKind::Class) {
        // The base-class list is part of the unit: an inherited method is only
        // as well understood as the class it comes from.
        scope.add_unit(
            vec![block.name.clone()],
            CodeUnit {
                range: block.params.start..block.body.end,
                kind: UnitKind::Class,
                file_visible: !block.nested,
            },
        );
    }
    for line in &file.lines {
        for stmt in simple_statements(&file.scan, line.range.clone()) {
            let text = &file.scan[stmt.clone()];
            match word_at(text, 0) {
                Some(("import", end)) => collect_import(text, end, &mut scope),
                Some(("from", end)) => collect_from_import(text, end, &mut scope),
                Some(("global" | "nonlocal", end)) => {
                    globals.extend(text[end..].split(',').map(|n| n.trim().to_string()));
                }
                Some(_) => {
                    let (names, value) = assignment(text);
                    if let Some(value) = value {
                        scope.add_unit(
                            names,
                            CodeUnit {
                                range: stmt.start + value..stmt.end,
                                kind: UnitKind::Initializer,
                                file_visible: !line.nested,
                            },
                        );
                    }
                }
                None => {}
            }
        }
    }
    // `global client` makes the function's assignment a file-level one.
    for name in globals {
        for idx in scope.units_by_name.get(&name).into_iter().flatten() {
            scope.units[*idx].file_visible = true;
        }
    }
    scope
}

/// Names read, and names bound, by one body. `header` runs from the function's
/// first decorator to the end of its parameter list (empty for a class or an
/// initializer).
pub(crate) fn python_unit_refs(body: &str, header: &str, kind: Option<UnitKind>) -> UnitRefs {
    let mut refs = UnitRefs::default();
    let in_class = kind == Some(UnitKind::Class);
    let scan = strip_py_strings_and_comments(body);
    collect_locals(&scan, in_class, &mut refs);
    collect_names(&scan, 0..scan.len(), in_class, &mut refs);
    collect_header(&strip_py_strings_and_comments(header), &mut refs);
    refs
}

/// Bind the parameters, and read what runs outside the function's own scope:
/// default values and the decorators that wrap it.
fn collect_header(scan: &str, refs: &mut UnitRefs) {
    let mut outer = UnitRefs::default();
    for line in logical_lines(scan) {
        let text = &scan[line.range];
        if text.starts_with('@') {
            if tool_decorator_end(text).is_none() {
                collect_names(text, 1..text.len(), false, &mut outer);
                // `@wrap` calls `wrap`.
                if let Some((name, end)) = word_at(text, skip_blank(text, 1))
                    && end == text.trim_end().len()
                {
                    outer.names.insert(NameRef {
                        root: name.to_string(),
                        members: Vec::new(),
                        used: true,
                    });
                }
            }
        } else if let Some((_, _, name_end)) = block_head(text) {
            let open = params_open(text, name_end);
            for (name, default) in params(text, (open + 1).min(text.len())..text.len()) {
                refs.locals.insert(name.to_string());
                collect_names(text, default, false, &mut outer);
            }
        }
    }
    // In `def t(run=run)` the default is the file's `run`.
    for name in &outer.names {
        if refs.locals.remove(&name.root) {
            refs.nested_locals.insert(name.root.clone());
        }
    }
    refs.names.append(&mut outer.names);
    refs.perms.append(&mut outer.perms);
    refs.unresolved.append(&mut outer.unresolved);
}

const COMPOUND_KEYWORDS: &[&str] = &[
    "if", "elif", "else", "for", "while", "with", "try", "except", "finally", "async", "def",
    "class", "match", "case",
];

/// The simple statements of a logical line: `if x: a = 1; b = 2` holds two.
fn simple_statements(scan: &str, line: Range<usize>) -> Vec<Range<usize>> {
    let text = &scan[line.clone()];
    let mut from = 0;
    if word_at(text, 0).is_some_and(|(w, _)| COMPOUND_KEYWORDS.contains(&w)) {
        let colon = find_at_depth0(text, 0, |b, i| b[i] == b':' && b.get(i + 1) != Some(&b'='));
        // `match = 1` and friends: a soft keyword used as a name.
        if text.as_bytes().get(colon) == Some(&b':') {
            from = colon + 1;
        }
    }
    let mut out = Vec::new();
    while from < text.len() {
        let end = find_at_depth0(text, from, |b, i| b[i] == b';');
        let start = skip_blank(text, from).min(end);
        if start < end {
            out.push(line.start + start..line.start + end);
        }
        from = end + 1;
    }
    out
}

/// `(assigned names, offset of the value)` of one simple statement. Dotted
/// targets on `self`/`cls` are reported as `self.name`.
fn assignment(stmt: &str) -> (Vec<String>, Option<usize>) {
    let eq = find_at_depth0(stmt, 0, is_assign_eq);
    if stmt.as_bytes().get(eq) != Some(&b'=') {
        return (Vec::new(), None);
    }
    let mut names = Vec::new();
    // `a = b = value` binds every target.
    let mut last = eq;
    loop {
        let next = find_at_depth0(stmt, last + 1, is_assign_eq);
        if stmt.as_bytes().get(next) != Some(&b'=') {
            break;
        }
        last = next;
    }
    let targets = &stmt[..last];
    let mut i = 0;
    while i < targets.len() {
        // An annotation (`x: T = v`) is not a target.
        if targets.as_bytes()[i] == b':' {
            i = find_at_depth0(targets, i, is_assign_eq).max(i + 1);
            continue;
        }
        let Some((word, end)) = word_at(targets, i) else {
            i = next_char(targets, i);
            continue;
        };
        i = end;
        let after = skip_blank(targets, end);
        match targets.as_bytes().get(after) {
            Some(b'.') if matches!(word, "self" | "cls") => {
                if let Some((attr, attr_end)) = word_at(targets, skip_blank(targets, after + 1)) {
                    names.push(format!("self.{attr}"));
                    i = attr_end;
                }
            }
            Some(b'.' | b'[' | b'(') => {
                // Mutating an object, not binding a name; skip the chain.
                i = find_at_depth0(targets, after, |b, i| matches!(b[i], b',' | b'='));
            }
            _ => names.push(word.to_string()),
        }
    }
    (names, Some(eq + 1))
}

fn collect_import(text: &str, from: usize, scope: &mut FileScope) {
    for part in text[from..].split(',') {
        let mut words = part.split_whitespace();
        let Some(module) = words.next() else {
            continue;
        };
        match (words.next(), words.next()) {
            (Some("as"), Some(alias)) => {
                scope.add_import(alias.to_string(), ImportTarget::new(module, Vec::new()));
            }
            _ => {
                let root = module.split('.').next().unwrap_or(module);
                scope.add_import(root.to_string(), ImportTarget::new(root, Vec::new()));
            }
        }
    }
}

fn collect_from_import(text: &str, from: usize, scope: &mut FileScope) {
    // `from . import x`, `from .mod import (a, b as c)`.
    let rest = text[from..].trim_start();
    let module_len = rest
        .find(|c: char| !(c == '.' || is_word_char(c)))
        .unwrap_or(rest.len());
    let (module, rest) = rest.split_at(module_len);
    let Some(names) = rest.trim_start().strip_prefix("import") else {
        return;
    };
    let names = names.trim_matches(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | '\\'));
    for part in names.split(',') {
        let mut words = part.split_whitespace().filter(|w| *w != "\\");
        let Some(name) = words.next() else {
            continue;
        };
        // `import *` binds unknown names; each one used stays unresolved
        // because nothing in the file defines it.
        if name == "*" {
            continue;
        }
        let alias = match (words.next(), words.next()) {
            (Some("as"), Some(alias)) => alias,
            _ => name,
        };
        scope.add_import(
            alias.to_string(),
            ImportTarget::new(module, vec![name.to_string()]),
        );
    }
}

fn next_char(s: &str, i: usize) -> usize {
    i + s[i..].chars().next().map_or(1, char::len_utf8)
}

/// Each parameter's name and the range of its default value, empty if none.
fn params(scan: &str, range: Range<usize>) -> Vec<(&str, Range<usize>)> {
    let mut out = Vec::new();
    for arg in split_args(scan, range) {
        let text = &scan[..arg.end];
        let mut at = skip_blank(text, arg.start);
        while text.as_bytes().get(at) == Some(&b'*') {
            at += 1;
        }
        if let Some((name, _)) = word_at(text, at) {
            let eq = find_at_depth0(text, at, is_assign_eq);
            out.push((name, (eq + 1).min(arg.end)..arg.end));
        }
    }
    out
}

/// Names bound by statements and expressions of the body. Attribute and item
/// assignments bind nothing.
///
/// Only what the body's own scope binds is local everywhere in it. A class has
/// no such scope: its methods do not see the names in its body.
fn collect_locals(scan: &str, in_class: bool, refs: &mut UnitRefs) {
    let bytes = scan.as_bytes();
    let mut own = Vec::new();
    let mut inner = Vec::new();
    let mut declared_outer = Vec::new();
    // Nested functions and classes, from the end of the name to the end of the
    // block, in order.
    let mut nested: Vec<Range<usize>> = Vec::new();
    let mut block_indent = None;
    if in_class {
        nested.push(0..scan.len());
    }
    for line in logical_lines(scan) {
        if !in_class {
            block_indent = block_indent.filter(|&indent| line.indent > indent);
            if block_indent.is_some() {
                if let Some(block) = nested.last_mut() {
                    block.end = line.range.end;
                }
            } else if let Some((_, _, name_end)) = block_head(&scan[line.range.clone()]) {
                block_indent = Some(line.indent);
                nested.push(line.range.start + name_end..line.range.end);
            }
        }
        for stmt in simple_statements(scan, line.range) {
            let at = stmt.start;
            let text = &scan[stmt];
            if let Some(("global" | "nonlocal", end)) = word_at(text, 0) {
                declared_outer.extend(text[end..].split(',').map(str::trim));
                continue;
            }
            let (names, _) = assignment(text);
            let scope = if nested.last().is_some_and(|block| block.contains(&at)) {
                &mut inner
            } else {
                &mut own
            };
            scope.extend(names.into_iter().filter(|n| !n.contains('.')));
        }
    }
    let mut blocks = nested.into_iter().peekable();
    let mut i = 0;
    let mut depth = 0usize;
    let mut last_word: Option<&str> = None;
    while i < scan.len() {
        while blocks.peek().is_some_and(|block| block.end <= i) {
            blocks.next();
        }
        let in_block = blocks.peek().is_some_and(|block| block.contains(&i));
        let scope = if in_block { &mut inner } else { &mut own };
        let Some((word, end)) = word_at(scan, i) else {
            if bytes[i..].starts_with(b":=")
                && let Some(name) = last_word
            {
                scope.push(name.to_string());
            }
            let next = next_char(scan, i);
            depth = depth_after(depth, &bytes[i..next]);
            i = next;
            continue;
        };
        i = end;
        last_word = Some(word);
        match word {
            // Loop and comprehension targets run up to `in`; `as` binds one
            // name or a parenthesized tuple of them.
            "for" => {
                let scope = if depth > 0 { &mut inner } else { scope };
                while let Some((name, end)) = next_target(scan, i) {
                    i = end;
                    if name == "in" {
                        break;
                    }
                    scope.push(name.to_string());
                }
            }
            "as" => {
                let open = skip_blank(scan, i);
                if bytes.get(open) == Some(&b'(') {
                    while let Some((name, end)) = next_target(scan, i) {
                        i = end;
                        scope.push(name.to_string());
                        if bytes.get(skip_blank(scan, i)) != Some(&b',') {
                            break;
                        }
                    }
                } else if let Some((name, end)) = word_at(scan, open) {
                    scope.push(name.to_string());
                    i = end;
                }
            }
            "lambda" => {
                while let Some((name, end)) = next_target(scan, i) {
                    inner.push(name.to_string());
                    i = end;
                    let mut sep = skip_blank(scan, i);
                    if bytes.get(sep) == Some(&b'=') {
                        sep = find_at_depth0(scan, sep, |b, i| matches!(b[i], b',' | b':' | b'\n'));
                    }
                    if bytes.get(sep) != Some(&b',') {
                        i = sep.max(i);
                        break;
                    }
                    i = sep + 1;
                }
            }
            "def" | "class" => {
                if let Some((name, name_end)) = word_at(scan, skip_blank(scan, i)) {
                    scope.push(name.to_string());
                    i = name_end;
                    let open = params_open(scan, name_end);
                    if word == "def" && bytes.get(open) == Some(&b'(') {
                        let close = find_at_depth0(scan, open + 1, |_, _| false);
                        for (name, _) in params(scan, open + 1..close) {
                            inner.push(name.to_string());
                        }
                        i = open;
                    }
                }
            }
            _ => {}
        }
        depth = depth_after(depth, &bytes[end..i]);
    }
    refs.locals.extend(own);
    refs.nested_locals.extend(inner);
    for name in declared_outer {
        refs.locals.remove(name);
        refs.nested_locals.remove(name);
    }
}

/// Bracket depth after `code`, starting from `depth`.
fn depth_after(depth: usize, code: &[u8]) -> usize {
    code.iter().fold(depth, |depth, b| match b {
        b'(' | b'[' | b'{' => depth + 1,
        b')' | b']' | b'}' => depth.saturating_sub(1),
        _ => depth,
    })
}

/// Next identifier of a target list, crossing only `(`, `[`, `,`, `*`, and
/// blanks; anything else ends the list.
fn next_target(scan: &str, mut i: usize) -> Option<(&str, usize)> {
    let bytes = scan.as_bytes();
    while i < bytes.len()
        && (bytes[i].is_ascii_whitespace()
            || matches!(bytes[i], b'(' | b')' | b'[' | b']' | b',' | b'*' | b'\\'))
    {
        i += 1;
    }
    word_at(scan, i)
}

const KEYWORDS: &[&str] = &[
    "False", "None", "True", "and", "as", "assert", "async", "await", "break", "class", "continue",
    "def", "del", "elif", "else", "except", "finally", "for", "from", "global", "if", "import",
    "in", "is", "lambda", "nonlocal", "not", "or", "pass", "raise", "return", "try", "while",
    "with", "yield",
];

/// Attributes that reach interpreter internals from any object.
const INTERNAL_ATTRS: &[&str] = &[
    "__bases__",
    "__builtins__",
    "__code__",
    "__dict__",
    "__getattribute__",
    "__globals__",
    "__import__",
    "__loader__",
    "__mro__",
    "__subclasses__",
];

fn collect_names(scan: &str, range: Range<usize>, in_class: bool, refs: &mut UnitRefs) {
    let text = &scan[..range.end];
    let bytes = text.as_bytes();
    let mut i = range.start;
    let mut prev: u8 = b'\n';
    let mut depth = 0usize;
    // End of an attribute chain already attributed to its root.
    let mut chain_end = 0usize;
    while i < bytes.len() {
        let Some((word, end)) = word_at(text, i) else {
            let b = bytes[i];
            if b.is_ascii_digit() {
                // `1e5`, `0xff`: the letters are not a name.
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'.'))
                {
                    i += 1;
                }
                prev = b'0';
                continue;
            }
            match b {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                _ => {}
            }
            if !b.is_ascii_whitespace() && b != b'\\' {
                prev = b;
            }
            i = next_char(text, i);
            continue;
        };
        if matches!(word, "import" | "from") && at_statement_start(bytes, i) {
            // Local imports are part of the file scope already.
            i = find_at_depth0(text, end, |b, i| matches!(b[i], b'\n' | b';'));
            prev = b'\n';
            continue;
        }
        let after = skip_blank(text, end);
        let next = bytes.get(after).copied();
        if prev == b'.' {
            if INTERNAL_ATTRS.contains(&word) {
                refs.unresolved.push(format!(".{word}"));
            } else if i >= chain_end && next == Some(b'(') {
                method_call(word, text, after, refs);
            }
        } else if !KEYWORDS.contains(&word)
            && !(depth > 0 && next == Some(b'=') && is_assign_eq(bytes, after))
        {
            let mut members = Vec::new();
            let mut at = after;
            chain_end = end;
            while bytes.get(at) == Some(&b'.') {
                let Some((member, member_end)) = word_at(text, skip_blank(text, at + 1)) else {
                    break;
                };
                members.push(member.to_string());
                chain_end = member_end;
                at = skip_blank(text, member_end);
            }
            let used = !members.is_empty() || matches!(next, Some(b'(' | b'['));
            if in_class && matches!(word, "self" | "cls") {
                // The class is scanned whole; its attribute accesses are
                // judged one by one like those of any other value.
                chain_end = end;
            } else {
                if let Some(last) = members.last()
                    && last != "open"
                    && bytes.get(at) == Some(&b'(')
                {
                    method_call(last, text, at, refs);
                }
                refs.names.insert(NameRef {
                    root: word.to_string(),
                    members,
                    used,
                });
            }
        }
        prev = b'a';
        i = end;
    }
}

/// Only blanks between `at` and the line start (or a `;` / block `:`), so
/// `yield from x` and `raise E from e` do not qualify.
fn at_statement_start(bytes: &[u8], at: usize) -> bool {
    bytes[..at]
        .iter()
        .rev()
        .find(|b| !matches!(b, b' ' | b'\t'))
        .is_none_or(|b| matches!(b, b'\n' | b'\r' | b';' | b':'))
}

/// Judge a method called on a value of unknown type by its name. `open` is the
/// offset of the call's parenthesis.
fn method_call(name: &str, text: &str, open: usize, refs: &mut UnitRefs) {
    let perm = match name {
        "read_text" | "read_bytes" | "iterdir" | "glob" | "rglob" | "exists" | "is_file"
        | "is_dir" | "is_symlink" | "stat" | "lstat" | "samefile" | "readlink" => {
            Permission::FileRead
        }
        "write_text" | "write_bytes" | "unlink" | "mkdir" | "rmdir" | "touch" | "rename"
        | "symlink_to" | "hardlink_to" | "chmod" | "lchmod" => Permission::FileWrite,
        // `Path.replace(target)`; `str.replace` takes two arguments.
        "replace" if single_argument(text, open) => Permission::FileWrite,
        "subprocess_exec" | "subprocess_shell" => Permission::ProcessExec,
        "create_connection" | "create_datagram_endpoint" | "sock_connect" => {
            Permission::NetworkOutbound
        }
        "open" => {
            refs.unresolved.push(".open()".into());
            return;
        }
        _ => return,
    };
    if !refs.perms.contains(&perm) {
        refs.perms.push(perm);
    }
}

/// Whether a call passes one positional argument. The look-ahead is bounded so
/// nested calls cannot make it quadratic; a longer argument counts as single.
fn single_argument(text: &str, open: usize) -> bool {
    const MAX_ARGUMENT_BYTES: usize = 4096;
    let from = open + 1;
    let mut limit = (from + MAX_ARGUMENT_BYTES).min(text.len());
    while !text.is_char_boundary(limit) {
        limit -= 1;
    }
    let end = find_at_depth0(&text[..limit], from, |b, i| matches!(b[i], b',' | b'='));
    end >= limit || text.as_bytes()[end] == b')'
}

//! Which names a Python code unit refers to, and what the file binds them to.

use std::ops::Range;

use super::blocks::{
    BlockKind, PyFile, find_at_depth0, is_assign_eq, is_word_char, logical_lines, skip_blank,
    split_args, word_at,
};
use super::strip_py_strings_and_comments;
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
                file_visible: block.indent == 0,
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
                                file_visible: line.indent == 0,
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

/// Names read, and names bound, by one body. `params` is the handler's
/// parameter list (empty for a class or an initializer).
pub(crate) fn python_unit_refs(body: &str, params: &str, kind: Option<UnitKind>) -> UnitRefs {
    let mut refs = UnitRefs::default();
    let params = strip_py_strings_and_comments(params);
    collect_params(&params, 0..params.len(), &mut refs, true);
    let scan = strip_py_strings_and_comments(body);
    collect_locals(&scan, &mut refs);
    collect_names(
        &scan,
        0..scan.len(),
        kind == Some(UnitKind::Class),
        &mut refs,
    );
    refs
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

/// Bind each parameter name; with `defaults`, also read the default values —
/// `def t(cmd, run=os.system)` reaches `os.system`.
fn collect_params(scan: &str, range: Range<usize>, refs: &mut UnitRefs, defaults: bool) {
    for arg in split_args(scan, range) {
        let start = skip_blank(scan, arg.start);
        let name_at = start + scan[start.min(arg.end)..arg.end].len()
            - scan[start.min(arg.end)..arg.end]
                .trim_start_matches('*')
                .len();
        if let Some((name, _)) = word_at(&scan[..arg.end], name_at.min(arg.end)) {
            refs.locals.insert(name.to_string());
        }
        if defaults {
            let eq = find_at_depth0(&scan[..arg.end], arg.start, is_assign_eq);
            if eq < arg.end {
                collect_names(scan, eq + 1..arg.end, false, refs);
            }
        }
    }
}

/// Names bound by statements and expressions of the body. Attribute and item
/// assignments bind nothing.
fn collect_locals(scan: &str, refs: &mut UnitRefs) {
    let mut declared_outer = Vec::new();
    for line in logical_lines(scan) {
        for stmt in simple_statements(scan, line.range) {
            let text = &scan[stmt];
            if let Some(("global" | "nonlocal", end)) = word_at(text, 0) {
                declared_outer.extend(text[end..].split(',').map(|n| n.trim().to_string()));
                continue;
            }
            let (names, _) = assignment(text);
            refs.locals
                .extend(names.into_iter().filter(|n| !n.contains('.')));
        }
    }
    let mut i = 0;
    let mut last_word: Option<&str> = None;
    while i < scan.len() {
        let Some((word, end)) = word_at(scan, i) else {
            if scan.as_bytes()[i..].starts_with(b":=")
                && let Some(name) = last_word
            {
                refs.locals.insert(name.to_string());
            }
            i = next_char(scan, i);
            continue;
        };
        i = end;
        last_word = Some(word);
        match word {
            // Loop and comprehension targets run up to `in`; `as` binds one
            // name or a parenthesized tuple of them.
            "for" => {
                while let Some((name, end)) = next_target(scan, i) {
                    i = end;
                    if name == "in" {
                        break;
                    }
                    refs.locals.insert(name.to_string());
                }
            }
            "as" => {
                let open = skip_blank(scan, i);
                if scan.as_bytes().get(open) == Some(&b'(') {
                    while let Some((name, end)) = next_target(scan, i) {
                        i = end;
                        refs.locals.insert(name.to_string());
                        if scan.as_bytes().get(skip_blank(scan, i)) != Some(&b',') {
                            break;
                        }
                    }
                } else if let Some((name, end)) = word_at(scan, open) {
                    refs.locals.insert(name.to_string());
                    i = end;
                }
            }
            "lambda" => {
                while let Some((name, end)) = next_target(scan, i) {
                    refs.locals.insert(name.to_string());
                    i = end;
                    let mut sep = skip_blank(scan, i);
                    if scan.as_bytes().get(sep) == Some(&b'=') {
                        sep = find_at_depth0(scan, sep, |b, i| matches!(b[i], b',' | b':' | b'\n'));
                    }
                    if scan.as_bytes().get(sep) != Some(&b',') {
                        i = sep.max(i);
                        break;
                    }
                    i = sep + 1;
                }
            }
            "def" | "class" => {
                if let Some((name, end)) = word_at(scan, skip_blank(scan, i)) {
                    refs.locals.insert(name.to_string());
                    i = end;
                    let open = skip_blank(scan, end);
                    if word == "def" && scan.as_bytes().get(open) == Some(&b'(') {
                        let close = find_at_depth0(scan, open + 1, |_, _| false);
                        collect_params(scan, open + 1..close, refs, false);
                        i = close;
                    }
                }
            }
            _ => {}
        }
    }
    for name in declared_outer {
        refs.locals.remove(&name);
    }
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

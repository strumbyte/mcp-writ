//! Which names a Python code unit refers to, and what the file binds them to.

use std::ops::Range;

use super::blocks::{
    BlockKind, PyFile, block_head, find_at_depth0, is_assign_eq, params_open, skip_blank,
    split_args, word_at,
};
use super::tool_decorator_end;
use crate::legislator::heuristics::Permission;
use crate::legislator::refs::{CodeUnit, FileScope, ImportTarget, NameRef, UnitKind, UnitRefs};
use crate::legislator::source_bind::SourceFunction;
use crate::legislator::words::Words;

/// Imports, classes, and assignments of a whole file.
pub(crate) fn python_scope<'a>(
    file: &'a PyFile<'_>,
    functions: &'a [SourceFunction],
) -> FileScope<'a> {
    let mut scope = FileScope::new(functions);
    let mut globals = Vec::new();
    let mut mutated = Vec::new();
    for block in file.blocks.iter().filter(|b| b.kind == BlockKind::Class) {
        // The base-class list is part of the unit: an inherited method is only
        // as well understood as the class it comes from.
        scope.add_unit(
            &[file.name(block)],
            CodeUnit {
                range: block.params.start..block.body.end,
                kind: UnitKind::Class,
                file_visible: !block.nested,
            },
        );
    }
    for line in &file.lines {
        for stmt in line.statements(&file.scan) {
            let text = &file.scan[..stmt.end];
            match word_at(text, stmt.start) {
                Some(("import", end)) => collect_import(text, end, &mut scope),
                Some(("from", end)) => collect_from_import(text, end, &mut scope),
                Some(("global" | "nonlocal", end)) => {
                    globals.extend(text[end..].split(',').map(str::trim));
                }
                Some(_) => {
                    let assigned = line
                        .assigns_at(&file.scan, &stmt)
                        .map(|equals| assignment(text, stmt.start, equals, line.chained))
                        .or_else(|| stored(text, stmt.start));
                    let Some(assigned) = assigned else {
                        continue;
                    };
                    let mut unit = CodeUnit {
                        range: assigned.value..stmt.end,
                        kind: UnitKind::Initializer,
                        file_visible: !line.nested,
                    };
                    scope.add_attribute_unit(&assigned.bound, &assigned.attributes, unit.clone());
                    if line.nested {
                        unit.kind = UnitKind::Stored;
                    }
                    for name in assigned.changed {
                        mutated.push((name, scope.units.len()));
                        scope.add_unit(&[name], unit.clone());
                    }
                }
                None => {}
            }
        }
    }
    // `global client` makes the function's assignment a file-level one, and
    // `OPS["run"] = run` in a function changes the file's `OPS`.
    for name in globals {
        scope.make_global(name);
    }
    for (name, idx) in mutated {
        let of_file = scope.get(name).is_some_and(|d| scope.file_level(d));
        if let Some(unit) = scope.units.get_mut(idx) {
            unit.file_visible |= of_file;
        }
    }
    scope
}

/// Names read, and names bound, by one body. `header` runs from the function's
/// first decorator to the end of its parameter list (empty for a class or an
/// initializer).
pub(crate) fn python_unit_refs<'f>(
    file: &'f PyFile<'_>,
    scope: &'f FileScope<'f>,
    body: Range<usize>,
    header: Range<usize>,
    kind: Option<UnitKind>,
) -> UnitRefs<'f> {
    let mut reader = UnitReader {
        file,
        scope,
        in_class: kind == Some(UnitKind::Class),
        refs: UnitRefs::default(),
    };
    reader.read_body(body);
    let mut refs = std::mem::take(&mut reader.refs);

    // Default values and the decorators that wrap the function run outside
    // its own scope: in `def t(run=run)` the default is the file's `run`.
    reader.in_class = false;
    let params = reader.read_header(header);
    let mut outer = reader.refs;
    for name in params {
        if outer.names.iter().any(|n| n.root == name) {
            refs.nested_locals.push(name);
        } else {
            refs.locals.push(name);
        }
    }
    refs.names.append(&mut outer.names);
    refs.types.append(&mut outer.types);
    refs.perms.append(&mut outer.perms);
    refs.risks.append(&mut outer.risks);
    refs.unresolved.append(&mut outer.unresolved);
    refs
}

struct Assignment<'a> {
    bound: Vec<&'a str>,
    /// Attributes of `self` or `cls`.
    attributes: Vec<&'a str>,
    /// Names of objects it writes into (`x.a = …`, `x[k] = …`).
    changed: Vec<&'a str>,
    /// Offset of the value.
    value: usize,
}

/// The assignment that the simple statement from `start` to the end of `text`
/// makes. `equals` is its first `=`; `chained` says there may be more.
fn assignment(text: &str, start: usize, equals: usize, chained: bool) -> Assignment<'_> {
    // `a = b = value` binds every target; `f = lambda x=1: x` only `f`.
    let mut last = equals;
    let mut more = chained;
    while more {
        let next = find_at_depth0(text, last + 1, is_assign_eq);
        more =
            text.as_bytes().get(next) == Some(&b'=') && !has_word(text, last + 1..next, "lambda");
        if more {
            last = next;
        }
    }
    let mut out = Assignment {
        bound: Vec::new(),
        attributes: Vec::new(),
        changed: Vec::new(),
        value: equals + 1,
    };
    let targets = &text[..last];
    let bytes = targets.as_bytes();
    let mut i = start;
    while i < targets.len() {
        // An annotation (`x: T = v`) is not a target.
        if bytes[i] == b':' {
            i = find_at_depth0(targets, i, is_assign_eq).max(i + 1);
            continue;
        }
        let Some((word, end)) = word_at(targets, i) else {
            i += 1;
            continue;
        };
        i = end;
        let after = skip_blank(targets, end);
        match bytes.get(after) {
            Some(b'.') if matches!(word, "self" | "cls") => {
                if let Some((attr, attr_end)) = word_at(targets, skip_blank(targets, after + 1)) {
                    out.attributes.push(attr);
                    // `self.tools[name] = …` binds no `name`.
                    i = find_at_depth0(targets, attr_end, |b, i| {
                        matches!(b[i], b',' | b'=' | b':')
                    });
                }
            }
            Some(b'.' | b'[' | b'(') => {
                out.changed.push(word);
                i = find_at_depth0(targets, after, |b, i| matches!(b[i], b',' | b'='));
            }
            _ => out.bound.push(word),
        }
    }
    out
}

/// `tools.append(run)`, `ops.update(run=run)`: a call that puts its arguments
/// into the object.
fn stored(text: &str, start: usize) -> Option<Assignment<'_>> {
    let (name, end) = word_at(text, start)?;
    let dot = skip_blank(text, end);
    if text.as_bytes().get(dot) != Some(&b'.') {
        return None;
    }
    let (method, end) = word_at(text, skip_blank(text, dot + 1))?;
    let open = skip_blank(text, end);
    let stores = matches!(
        method,
        "add" | "append" | "extend" | "insert" | "register" | "setdefault" | "update"
    );
    (stores && text.as_bytes().get(open) == Some(&b'(')).then(|| Assignment {
        bound: Vec::new(),
        attributes: Vec::new(),
        changed: vec![name],
        value: open,
    })
}

fn has_word(text: &str, range: Range<usize>, word: &str) -> bool {
    let text = &text[..range.end];
    let mut i = range.start;
    while i < text.len() {
        match word_at(text, i) {
            Some((found, _)) if found == word => return true,
            Some((_, end)) => i = end,
            None => i += 1,
        }
    }
    false
}

fn collect_import<'a>(text: &'a str, from: usize, scope: &mut FileScope<'a>) {
    for part in text[from..].split(',') {
        let mut words = part.split_whitespace();
        let Some(module) = words.next() else {
            continue;
        };
        match (words.next(), words.next()) {
            (Some("as"), Some(alias)) => {
                scope.add_import(alias, ImportTarget::new(module, Vec::new()));
            }
            _ => {
                let root = module.split('.').next().unwrap_or(module);
                scope.add_import(root, ImportTarget::new(root, Vec::new()));
            }
        }
    }
}

fn collect_from_import<'a>(text: &'a str, from: usize, scope: &mut FileScope<'a>) {
    // `from . import x`, `from .mod import (a, b as c)`.
    let rest = text[from..].trim_start();
    let module_len = rest
        .find(|c: char| !(c == '.' || c == '_' || c.is_alphanumeric()))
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
        scope.add_import(alias, ImportTarget::new(module, vec![name]));
    }
}

struct Param<'a> {
    name: &'a str,
    /// Empty if there is none.
    annotation: Range<usize>,
    default: Range<usize>,
}

fn params(scan: &str, range: Range<usize>) -> Vec<Param<'_>> {
    let mut out = Vec::new();
    for arg in split_args(scan, range) {
        let text = &scan[..arg.end];
        let mut at = skip_blank(text, arg.start);
        while text.as_bytes().get(at) == Some(&b'*') {
            at += 1;
        }
        if let Some((name, end)) = word_at(text, at) {
            let eq = find_at_depth0(text, at, is_assign_eq);
            out.push(Param {
                name,
                annotation: end..eq,
                default: (eq + 1).min(arg.end)..arg.end,
            });
        }
    }
    out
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

static KEYWORDS: Words<128> = Words::new(
    "\
    False None True and as assert async await break class continue def del elif else \
    except finally for from global if import in is lambda nonlocal not or pass raise \
    return try while with yield",
);

/// Attributes that say something about a value of unknown type: `r` reads a
/// file, `w` writes one, `x` runs a program, `n` uses the network, `?` reaches
/// interpreter internals or code this file does not show, `*` depends on use.
static ATTRIBUTES: Words<128> = Words::new(
    "\
    __bases__=? __builtins__=? __code__=? __dict__=? __getattribute__=? __globals__=? \
    __import__=? __loader__=? __mro__=? __subclasses__=? call_tool=? chmod=w copy=* \
    copy_into=w create_connection=n create_datagram_endpoint=n create_server=n \
    create_unix_connection=n create_unix_server=n eval=* exec=* exists=r glob=r \
    hardlink_to=w is_dir=r is_file=r is_symlink=r iterdir=r lchmod=w \
    lifespan_context=? lstat=r mkdir=w move=w move_into=w open=* read_bytes=r \
    read_text=r readlink=r rename=w replace=* rglob=r rmdir=w samefile=r stat=r \
    subprocess_exec=x subprocess_shell=x symlink_to=w touch=w unlink=w walk=r \
    write_bytes=w write_text=w",
);

/// Look-ahead for the arguments of one call. Nested calls are each read, so
/// without a bound the work would grow with the square of the input.
const MAX_ARGUMENT_BYTES: usize = 1024;

struct UnitReader<'f, 'a> {
    file: &'f PyFile<'a>,
    scope: &'f FileScope<'f>,
    /// A class has no scope that its methods see, and is scanned whole.
    in_class: bool,
    refs: UnitRefs<'f>,
}

impl<'f> UnitReader<'f, '_> {
    /// A name bound by the body's own scope is local everywhere in it; one
    /// bound in a scope inside it (`nested`) is not.
    fn bind(&mut self, name: &'f str, nested: bool) {
        let names = if nested {
            &mut self.refs.nested_locals
        } else {
            &mut self.refs.locals
        };
        names.push(name);
    }

    fn unresolved(&mut self, name: String) {
        self.refs.unresolved.push(name);
    }

    fn needs(&mut self, perm: Permission) {
        if !self.refs.perms.contains(&perm) {
            self.refs.perms.push(perm);
        }
    }

    fn name(&mut self, root: &'f str, members: Vec<&'f str>, used: bool) {
        self.refs.names.push(NameRef {
            root,
            members,
            used,
        });
    }

    fn read_body(&mut self, mut body: Range<usize>) {
        let file = self.file;
        let scan = file.scan.as_str();
        if self.in_class {
            // The base-class list comes first; its keywords bind nothing.
            if body.start > 0 && scan.as_bytes()[body.start - 1] == b'(' {
                let bases = body.start..find_at_depth0(scan, body.start, |_, _| false);
                body.start = (bases.end + 1).min(body.end);
                self.read_args(bases);
            }
            if scan.as_bytes().get(body.start) == Some(&b':') {
                body.start += 1;
            }
        }
        let mut outer = Vec::new();
        // Indentation of the nested function or class around the line.
        let mut block: Option<usize> = None;
        for line in file.lines_in(body) {
            let indent = line.indent;
            block = block.filter(|&b| indent > b);
            if let Some((kind, name, name_end)) = block_head(&scan[line.range.clone()]) {
                self.bind(name, self.in_class || block.is_some());
                block = block.or(Some(indent));
                if kind == BlockKind::Def {
                    let text = &scan[..line.range.end];
                    let open = params_open(text, line.range.start + name_end);
                    if text.as_bytes().get(open) == Some(&b'(') {
                        let close = find_at_depth0(text, open + 1, |_, _| false);
                        for param in params(text, open + 1..close) {
                            self.bind(param.name, true);
                        }
                    }
                }
            }
            let nested = self.in_class || block.is_some();
            let header = line.range.start..line.header_end;
            match word_at(scan, header.start) {
                _ if header.is_empty() => {}
                Some(("case", end)) => {
                    self.bind_pattern(end..header.end, nested);
                    self.read_code(end..header.end, nested);
                }
                Some(("match", end)) => self.read_code(end..header.end, nested),
                _ => self.read_code(header, nested),
            }
            for stmt in line.statements(scan) {
                let text = &scan[..stmt.end];
                match word_at(text, stmt.start) {
                    // Local imports are part of the file scope already.
                    Some(("import" | "from", _)) => continue,
                    Some(("global" | "nonlocal", end)) => {
                        outer.extend(text[end..].split(',').map(str::trim));
                        continue;
                    }
                    _ => {}
                }
                if let Some(equals) = line.assigns_at(scan, &stmt) {
                    let assigned = assignment(text, stmt.start, equals, line.chained);
                    for name in assigned.bound {
                        self.bind(name, nested);
                    }
                }
                self.read_code(stmt, nested);
            }
        }
        if !outer.is_empty() {
            self.refs.locals.retain(|n| !outer.contains(n));
            self.refs.nested_locals.retain(|n| !outer.contains(n));
        }
    }

    /// Read decorators and default values. Returns the parameter names.
    fn read_header(&mut self, header: Range<usize>) -> Vec<&'f str> {
        let file = self.file;
        let scan = file.scan.as_str();
        let mut names = Vec::new();
        for line in file.lines_in(header) {
            let line = line.range;
            let text = &scan[..line.end];
            if text.as_bytes()[line.start] == b'@' {
                if tool_decorator_end(&text[line.start..]).is_none() {
                    self.read_code(line.start + 1..line.end, false);
                    // `@wrap` calls `wrap`.
                    if let Some((name, end)) = word_at(text, skip_blank(text, line.start + 1))
                        && skip_blank(text, end) == line.end
                    {
                        self.name(name, Vec::new(), true);
                    }
                }
            } else if let Some((_, _, name_end)) = block_head(&text[line.start..]) {
                let open = params_open(text, line.start + name_end);
                for param in params(text, (open + 1).min(line.end)..line.end) {
                    names.push(param.name);
                    self.read_code(param.default, false);
                    let mut i = param.annotation.start;
                    while i < param.annotation.end {
                        if let Some((word, end)) = word_at(&text[..param.annotation.end], i) {
                            self.refs.types.push(word);
                            i = end;
                        } else {
                            i += 1;
                        }
                    }
                }
            }
        }
        names
    }

    /// Read call arguments given without their parentheses.
    fn read_args(&mut self, args: Range<usize>) {
        for arg in split_args(&self.file.scan, args) {
            let eq = find_at_depth0(&self.file.scan[..arg.end], arg.start, is_assign_eq);
            let value = if eq < arg.end { eq + 1 } else { arg.start };
            self.read_code(value..arg.end, true);
        }
    }

    /// Bind the captures of a `case` pattern.
    fn bind_pattern(&mut self, pattern: Range<usize>, nested: bool) {
        let text = &self.file.scan[..pattern.end];
        let mut i = pattern.start;
        while i < text.len() {
            let Some((word, end)) = word_at(text, i) else {
                i += 1;
                continue;
            };
            if word == "if" {
                return;
            }
            let attribute = text[..i].trim_end().ends_with('.');
            i = end;
            let next = text.as_bytes().get(skip_blank(text, end));
            if !attribute && !matches!(next, Some(b'.' | b'(' | b'=')) {
                self.bind(word, nested);
            }
        }
    }

    /// Bind the targets that follow `for`, `as`, or `lambda` at `i`. Returns
    /// how far it read.
    fn bind_after(
        &mut self,
        word: &str,
        text: &'f str,
        mut i: usize,
        scope: (bool, bool),
    ) -> usize {
        let bytes = text.as_bytes();
        let (nested, in_brackets) = scope;
        match word {
            // A comprehension has a scope of its own.
            "for" => {
                while let Some((name, end)) = next_target(text, i) {
                    i = end;
                    if name == "in" {
                        break;
                    }
                    self.bind(name, nested || in_brackets);
                }
            }
            // One name, or a parenthesized tuple of them.
            "as" => {
                let open = skip_blank(text, i);
                if bytes.get(open) != Some(&b'(') {
                    if let Some((name, end)) = word_at(text, open) {
                        self.bind(name, nested);
                        i = end;
                    }
                    return i;
                }
                while let Some((name, end)) = next_target(text, i) {
                    self.bind(name, nested);
                    i = end;
                    if bytes.get(skip_blank(text, i)) != Some(&b',') {
                        break;
                    }
                }
            }
            "lambda" => {
                while let Some((name, end)) = next_target(text, i) {
                    self.bind(name, true);
                    i = skip_blank(text, end);
                    if bytes.get(i) == Some(&b'=') {
                        i = find_at_depth0(text, i, |b, i| matches!(b[i], b',' | b':'));
                    }
                    if bytes.get(i) != Some(&b',') {
                        break;
                    }
                }
            }
            _ => {}
        }
        i
    }

    /// Record every name in `range`, which holds whole statements or
    /// expressions.
    fn read_code(&mut self, range: Range<usize>, nested: bool) {
        let file = self.file;
        let text = &file.scan[..range.end];
        let bytes = text.as_bytes();
        let mut i = range.start;
        let mut prev = b'\n';
        let mut depth = 0usize;
        let mut last_word = "";
        // End of the attribute chain of the last root, and of the last target
        // list.
        let mut chain_end = 0usize;
        let mut chain_root = "";
        let mut bound_end = 0usize;
        while i < bytes.len() {
            // A blanked docstring is one long run of blanks.
            if bytes[i..].starts_with(&[b' '; 32]) {
                i += 32;
                continue;
            }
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
                    b':' if bytes.get(i + 1) == Some(&b'=') => self.bind(last_word, nested),
                    _ => {}
                }
                if !b.is_ascii_whitespace() && b != b'\\' {
                    prev = b;
                }
                i += 1;
                continue;
            };
            let after = skip_blank(text, end);
            let next = bytes.get(after).copied();
            let call = (next == Some(b'(')).then_some(after);
            if prev == b'.' {
                let root = (i < chain_end).then_some(chain_root);
                self.attribute(word, text, call, root);
            } else if KEYWORDS.contains(word) {
                if i >= bound_end {
                    bound_end = self.bind_after(word, text, end, (nested, depth > 0));
                }
            } else if !(depth > 0 && is_keyword_argument(bytes, after)) {
                let mut members = Vec::new();
                let mut at = after;
                chain_end = end;
                chain_root = word;
                while bytes.get(at) == Some(&b'.') {
                    let Some((member, member_end)) = word_at(text, skip_blank(text, at + 1)) else {
                        break;
                    };
                    members.push(member);
                    chain_end = member_end;
                    at = skip_blank(text, member_end);
                }
                if self.in_class && matches!(word, "self" | "cls") {
                    // The class is scanned whole; its attribute accesses are
                    // judged one by one like those of any other value.
                    chain_end = end;
                } else {
                    let used = !members.is_empty() || matches!(next, Some(b'(' | b'['));
                    self.builtin(word, &members, text, call);
                    self.name(word, members, used);
                }
                if word == "getattr"
                    && let Some(open) = call
                    && let Some(read) = self.getattr_call(text, open)
                {
                    // Past the object, which is named with its attribute.
                    depth += 1;
                    prev = b'a';
                    i = read;
                    continue;
                }
            }
            prev = b'a';
            last_word = word;
            i = end;
        }
    }

    /// Builtins whose effect depends on how they are used.
    fn builtin(&mut self, name: &str, members: &[&str], text: &str, call: Option<usize>) {
        match (name, call) {
            ("open", Some(open)) => self.open_call(text, open),
            ("open", None) if !members.is_empty() => self.unresolved("open".into()),
            ("eval", Some(_)) => self.refs.risks.push("eval"),
            ("exec", Some(_)) => self.refs.risks.push("exec"),
            _ => {}
        }
    }

    /// Argument ranges of the call whose parenthesis is at `open`, or `None`
    /// when it does not end within the look-ahead.
    fn arguments(text: &str, open: usize) -> Option<Vec<Range<usize>>> {
        let limit = text.floor_char_boundary(open + MAX_ARGUMENT_BYTES);
        let text = &text[..limit];
        let args = split_args(text, open + 1..limit);
        args.last()
            .is_some_and(|last| last.end < limit)
            .then_some(args)
    }

    /// The text of a plain string literal that is all of `arg`.
    fn literal(&self, arg: Range<usize>) -> Option<&'f str> {
        if !self.file.scan[arg.clone()].trim().is_empty() {
            return None;
        }
        let text = self.file.source[arg].trim();
        let quote = text.chars().next().filter(|c| matches!(c, '"' | '\''))?;
        let (value, rest) = text[1..].split_once(quote)?;
        (rest.is_empty() && !value.contains('\\')).then_some(value)
    }

    /// Whether `arg` holds more than blanks and comments.
    fn given(&self, arg: &Range<usize>) -> bool {
        !self.file.scan[arg.clone()].trim().is_empty()
            || self.file.source[arg.clone()]
                .lines()
                .map(str::trim)
                .any(|line| !line.is_empty() && !line.starts_with('#'))
    }

    /// Whether `name` is imported from `pathlib`, or not imported.
    fn may_be_path(&self, name: &str) -> bool {
        let imports = self.scope.imports_of(name);
        imports.is_empty() || imports.iter().any(|t| t.module == "pathlib")
    }

    /// `open(path, mode)`: a mode that is not a literal may be any.
    fn open_call(&mut self, text: &str, open: usize) {
        let Some(args) = Self::arguments(text, open) else {
            self.needs(Permission::FileRead);
            self.needs(Permission::FileWrite);
            return;
        };
        let mut mode = None;
        let mut unpacked = false;
        for (n, arg) in args.into_iter().enumerate() {
            let start = skip_blank(text, arg.start).min(arg.end);
            let eq = find_at_depth0(&text[..arg.end], start, is_assign_eq);
            if text[start..arg.end].starts_with('*') {
                unpacked = true;
            } else if eq < arg.end {
                if text[start..eq].trim_end() == "mode" {
                    mode = Some(eq + 1..arg.end);
                }
            } else if n == 1 && !unpacked && self.given(&arg) {
                mode = Some(arg);
            }
        }
        let writes = match mode {
            Some(mode) => self
                .literal(mode)
                .is_none_or(|m| m.contains(['w', 'a', 'x', '+'])),
            // Unpacked arguments may carry a mode.
            None => unpacked,
        };
        self.needs(if writes {
            Permission::FileWrite
        } else {
            Permission::FileRead
        });
    }

    /// `getattr(os, "system")` is `os.system`.
    /// Returns the end of the object when it is a plain name.
    fn getattr_call(&mut self, text: &'f str, open: usize) -> Option<usize> {
        let args = Self::arguments(text, open).unwrap_or_default();
        let name = args.get(1).and_then(|name| self.literal(name.clone()));
        let Some(name) = name else {
            self.unresolved("getattr()".into());
            return None;
        };
        self.attribute(name, text, None, None);
        let (root, end) = word_at(text, skip_blank(text, args[0].start))?;
        if skip_blank(text, end) != args[0].end {
            return None;
        }
        // A class is scanned whole, so its own attributes are known.
        if !(self.in_class && matches!(root, "self" | "cls")) {
            self.name(root, vec![name], true);
        }
        Some(args[0].end)
    }

    /// Judge an attribute of a value of unknown type by its name, called or
    /// passed on. `root` is the name whose attribute chain it is in, if any.
    fn attribute(&mut self, name: &str, text: &str, call: Option<usize>, root: Option<&str>) {
        let perm = match ATTRIBUTES.get(name) {
            Some("r") => Permission::FileRead,
            Some("w") => Permission::FileWrite,
            Some("x") => Permission::ProcessExec,
            Some("n") => Permission::NetworkOutbound,
            Some("?") => {
                self.unresolved(format!(".{name}"));
                return;
            }
            Some(_) => match name {
                "replace" if self.replaces_file(text, call, root) => Permission::FileWrite,
                // `Path.copy(target)`; `dict.copy` takes no argument.
                "copy"
                    if call.is_some_and(|open| text.as_bytes().get(open + 1) != Some(&b')'))
                        && root.is_none_or(|root| self.may_be_path(root)) =>
                {
                    Permission::FileWrite
                }
                "eval" if call.is_some() => {
                    self.refs.risks.push("eval");
                    return;
                }
                "exec" if call.is_some() => {
                    self.refs.risks.push("exec");
                    return;
                }
                "open"
                    if root.is_none_or(|r| {
                        !self.scope.imports_of(r).is_empty() && self.may_be_path(r)
                    }) =>
                {
                    self.unresolved(".open()".into());
                    return;
                }
                _ => return,
            },
            None if name.starts_with("sock_") => Permission::NetworkOutbound,
            None => return,
        };
        self.needs(perm);
    }
    /// `Path.replace(target)` moves a file; `str.replace` takes two arguments.
    /// Without a call the method is passed on, for either use.
    fn replaces_file(&self, text: &str, call: Option<usize>, root: Option<&str>) -> bool {
        if root.is_some_and(|r| !self.scope.imports_of(r).is_empty()) {
            return root.is_some_and(|r| self.may_be_path(r));
        }
        let Some(args) = call.map(|open| Self::arguments(text, open)) else {
            return true;
        };
        let Some(args) = args else {
            return true;
        };
        let first = &args[0];
        let eq = find_at_depth0(&text[..first.end], first.start, is_assign_eq);
        if eq < first.end {
            return text[first.start..eq].trim() == "target";
        }
        self.given(first) && !args.get(1).is_some_and(|second| self.given(second))
    }
}

/// `name=value` in a call, as opposed to `f"{name=}"`.
fn is_keyword_argument(bytes: &[u8], at: usize) -> bool {
    bytes.get(at) == Some(&b'=')
        && is_assign_eq(bytes, at)
        && !bytes[at + 1..]
            .iter()
            .find(|b| !b.is_ascii_whitespace())
            .is_some_and(|&b| b == b'}')
}

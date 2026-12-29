//! Which names a JS/TS code unit refers to, and what the file binds them to.
//!
//! Both passes run on the blanked copy in [`JsFile`], whose byte offsets match
//! the original; literal module specifiers and computed member names are read
//! back from the original text at the same offset.

use std::collections::HashSet;
use std::ops::Range;

use crate::legislator::source_bind::SourceFunction;

use super::lex::{
    is_ident_continue_char, read_ident, skip_ws_and_comments, spend_scan_work, take_ident,
    type_args_end,
};
use super::scan::{
    JsFile, annotation_end, group_end, is_arrow, is_assign_eq, is_ident_byte, next_char, part_end,
    plain_string, return_type_end, skip_ws, split_commas, starts_statement,
};
use crate::legislator::refs::{
    COMPUTED_MEMBER, CodeUnit, DECLARED_MODULE, FileScope, ImportTarget, NameRef, UnitKind,
    UnitRefs, Write,
};

// ----- File scope -----

/// Imports, classes, and variable initializers of a whole file.
pub(crate) fn js_scope<'a>(
    file: &'a JsFile<'_>,
    functions: &'a [SourceFunction],
    work_left: &mut u64,
) -> FileScope<'a> {
    let mut scope = FileScope::new(functions);
    if !spend_scan_work(work_left, file.source.len()) {
        scope.truncated = true;
        return scope;
    }
    let mut reader = ScopeReader {
        source: file.source,
        scan: &file.scan,
        scope,
        writes: Vec::new(),
        declarators: HashSet::new(),
        work_left,
        depth: 0,
    };
    reader.read();
    reader.scope.add_writes(reader.writes);
    reader.scope
}

struct ScopeReader<'a, 'w> {
    source: &'a str,
    scan: &'a str,
    scope: FileScope<'a>,
    writes: Vec<Write<'a>>,
    /// Where the `=` of the later names in `let a = 1, b: T = 2` is, and that
    /// of a name with a type: it assigns to no name declared elsewhere.
    declarators: HashSet<usize>,
    work_left: &'w mut u64,
    depth: usize,
}

impl<'a> ScopeReader<'a, '_> {
    fn read(&mut self) {
        let bytes = self.scan.as_bytes();
        let mut i = 0;
        let mut prev = b';';
        let mut prev_word = "";
        while i < bytes.len() && !self.scope.truncated {
            let Some((word, end)) = take_ident(self.scan, i) else {
                match bytes[i] {
                    b'{' => self.depth += 1,
                    b'}' => self.depth = self.depth.saturating_sub(1),
                    _ => {}
                }
                if !bytes[i].is_ascii_whitespace() {
                    prev = bytes[i];
                }
                i = next_char(self.scan, i);
                continue;
            };
            if prev != b'.' {
                match word {
                    "import" => self.import_statement(end),
                    "const" | "let" | "var" => {
                        // An exported name can be reached through a namespace.
                        self.declaration(end, prev == b'a' && prev_word == "export");
                    }
                    "class" | "enum" | "namespace" => self.class(end),
                    // A plain reassignment (`client = new Client()`), which
                    // may set a file-level variable from any function.
                    _ if self.assigns_at(skip_ws(self.scan, end))
                        && !(prev == b'a'
                            && matches!(prev_word, "const" | "let" | "type" | "var")) =>
                    {
                        let value = skip_ws(self.scan, end) + 1;
                        self.bind(Target::Name(word), value, true);
                    }
                    _ => self.write_into(word, end),
                }
            }
            prev = b'a';
            prev_word = word;
            i = end;
        }
    }

    fn assigns_at(&self, at: usize) -> bool {
        is_assign_eq(self.scan.as_bytes(), at) && !self.declarators.contains(&at)
    }

    /// `ops.run = …`, `ops["run"] = …`, `ops.set("run", …)`, and
    /// `Object.assign(ops, …)`.
    fn write_into(&mut self, mut name: &'a str, name_end: usize) {
        let bytes = self.scan.as_bytes();
        let mut end = name_end;
        let mut member = "";
        let mut written = None;
        while written.is_none() {
            let i = skip_ws(self.scan, end);
            match bytes.get(i) {
                Some(b'.') => {
                    let Some((word, word_end)) = take_ident(self.scan, skip_ws(self.scan, i + 1))
                    else {
                        return;
                    };
                    (member, end) = (word, word_end);
                }
                Some(b'[') => (member, end) = ("[]", group_end(self.scan, i)),
                _ if member.is_empty() => return,
                Some(b'(') => {
                    let args = i + 1..group_end(self.scan, i).max(i + 2) - 1;
                    if (name, member) == ("Object", "assign") {
                        let at = skip_ws(self.scan, args.start);
                        let Some((target, _)) = take_ident(self.scan, at) else {
                            return;
                        };
                        name = target;
                    } else if !matches!(member, "add" | "push" | "set" | "splice" | "unshift") {
                        return;
                    }
                    written = Some(args);
                }
                // `??=`, `||=`, `&&=`
                Some(b'?' | b'|' | b'&') if bytes.get(i + 2) == Some(&b'=') => {
                    written = Some(i + 3..self.expression_end(i + 3));
                }
                Some(b'=') if is_assign_eq(bytes, i) => {
                    written = Some(i + 1..self.expression_end(i + 1));
                }
                _ => return,
            }
        }
        let range = written.unwrap_or_default();
        if !spend_scan_work(self.work_left, range.end - name_end) {
            self.scope.truncated = true;
            return;
        }
        let file_visible = self.depth == 0;
        let kind = if file_visible {
            UnitKind::Initializer
        } else {
            UnitKind::Stored
        };
        self.writes.push(Write {
            name,
            only_if_defined: true,
            unit: CodeUnit {
                range,
                kind,
                file_visible,
            },
        });
    }

    /// `import d, * as ns, { a as b } from "m"`.
    fn import_statement(&mut self, at: usize) {
        let scan = self.scan;
        let bytes = scan.as_bytes();
        let mut i = skip_ws(scan, at);
        let mut names: Vec<(&str, Option<&str>)> = Vec::new();
        let mut type_only = false;
        loop {
            i = skip_ws(scan, i);
            match bytes.get(i) {
                Some(b',') => i += 1,
                // Only a default name precedes it.
                Some(b'*') if names.len() < 2 => {
                    let Some((_, end)) = take_ident(scan, skip_ws(scan, i + 1)) else {
                        return;
                    };
                    let Some((name, end)) = take_ident(scan, skip_ws(scan, end)) else {
                        return;
                    };
                    names.push((name, None));
                    i = end;
                }
                Some(b'{') => {
                    let end = group_end(scan, i);
                    if !spend_scan_work(self.work_left, end - i) {
                        self.scope.truncated = true;
                        return;
                    }
                    for part in scan[i + 1..end.saturating_sub(1).max(i + 1)].split(',') {
                        let words: Vec<&str> = part.split_whitespace().collect();
                        match words[..] {
                            ["type", .., name] if words[1] != "as" => self.scope.add_type(name),
                            [name] => names.push((name, Some(name))),
                            [name, "as", alias] => names.push((alias, Some(name))),
                            _ => {}
                        }
                    }
                    i = end;
                }
                _ => {
                    let Some((word, end)) = take_ident(scan, i) else {
                        return;
                    };
                    i = end;
                    match word {
                        "from" if !names.is_empty() || type_only => break,
                        "type" if names.is_empty() => type_only = true,
                        // At most one default name precedes `from`.
                        _ if !names.is_empty() => return,
                        _ => names.push((word, Some("default"))),
                    }
                }
            }
        }
        if type_only {
            for (name, _) in names {
                self.scope.add_type(name);
            }
            return;
        }
        if let Some((module, _)) = plain_string(self.source, skip_ws(self.source, i)) {
            for (name, member) in names {
                self.scope.add_import(
                    name,
                    ImportTarget::new(module, member.into_iter().collect()),
                );
            }
        }
    }

    fn class(&mut self, at: usize) {
        let Some((name, end)) = take_ident(self.scan, skip_ws(self.scan, at)) else {
            return;
        };
        let close = match self.scan[end..].find('{') {
            Some(open) => group_end(self.scan, end + open),
            None => self.scan.len(),
        };
        if !spend_scan_work(self.work_left, close - end) {
            self.scope.truncated = true;
            return;
        }
        // Starts after the name, so the `extends` clause is part of the unit.
        self.scope.add_unit(
            &[name],
            CodeUnit {
                range: end..close,
                kind: UnitKind::Class,
                file_visible: self.depth == 0,
            },
        );
    }

    /// The declarators after `const` / `let` / `var`.
    fn declaration(&mut self, at: usize, exported: bool) {
        let mut i = at;
        let mut first = true;
        loop {
            i = skip_ws(self.scan, i);
            let (target, end) = match self.scan.as_bytes().get(i) {
                Some(b'{' | b'[') => {
                    let end = group_end(self.scan, i);
                    if !spend_scan_work(self.work_left, end - i) {
                        self.scope.truncated = true;
                        return;
                    }
                    (Target::Pattern(i..end), end)
                }
                _ => match take_ident(self.scan, i) {
                    Some((name, end)) => {
                        if self.depth == 0 {
                            self.scope.declare_at_file_level(name);
                        }
                        (Target::Name(name), end)
                    }
                    None => return,
                },
            };
            let Some(next) = self.declarator_value(end) else {
                return;
            };
            i = match next {
                Declarator::Value(at) => {
                    // `const name =` is known by its keyword.
                    if !first || at - 1 != skip_ws(self.scan, end) {
                        self.declarators.insert(at - 1);
                    }
                    let end = self.bind(target, at, false);
                    if !exported && let Some((_, module_at)) = self.module_value(at..end) {
                        self.scope.declared_modules.insert(module_at);
                    }
                    skip_ws(self.scan, end)
                }
                Declarator::NoValue(at) => at,
            };
            if self.scan.as_bytes().get(i) != Some(&b',') {
                return;
            }
            i += 1;
            first = false;
        }
    }

    /// Step over an optional `!` and type annotation to the `=` or `,`.
    fn declarator_value(&mut self, at: usize) -> Option<Declarator> {
        let bytes = self.scan.as_bytes();
        let mut i = skip_ws(self.scan, at);
        if bytes.get(i) == Some(&b'!') {
            i = skip_ws(self.scan, i + 1);
        }
        if bytes.get(i) == Some(&b':') {
            let start = i;
            i = annotation_end(self.scan, i);
            if !spend_scan_work(self.work_left, i - start) {
                self.scope.truncated = true;
                return None;
            }
        }
        match bytes.get(i) {
            Some(b'=') if is_assign_eq(bytes, i) => Some(Declarator::Value(i + 1)),
            Some(b',') => Some(Declarator::NoValue(i)),
            _ => None,
        }
    }

    /// Record what `target` is bound to by the expression at `at`; returns
    /// the expression's end.
    fn bind(&mut self, target: Target<'a>, at: usize, reassigned: bool) -> usize {
        let end = self.expression_end(at);
        if !spend_scan_work(self.work_left, end - at) {
            self.scope.truncated = true;
            return end;
        }
        if let Some((import, _)) = self.module_value(at..end) {
            match target {
                Target::Name(name) => self.scope.add_import(name, import),
                Target::Pattern(range) => self.bind_module_pattern(range, &import),
            }
            return end;
        }
        let unit = CodeUnit {
            range: at..end,
            kind: UnitKind::Initializer,
            file_visible: self.depth == 0,
        };
        match target {
            Target::Name(name) if reassigned => self.writes.push(Write {
                name,
                only_if_defined: false,
                unit,
            }),
            Target::Name(name) => self.scope.add_unit(&[name], unit),
            Target::Pattern(range) => self.scope.add_unit(&pattern_names(self.scan, range), unit),
        }
        end
    }

    /// `{ a, b: c, ...rest }` destructured from a module.
    fn bind_module_pattern(&mut self, range: Range<usize>, import: &ImportTarget<'a>) {
        if self.scan.as_bytes()[range.start] != b'{' {
            for name in pattern_names(self.scan, range) {
                self.scope
                    .add_import(name, import.with_members(&[COMPUTED_MEMBER]));
            }
            return;
        }
        let end = range.end.saturating_sub(1).max(range.start + 1);
        for part in split_commas(self.scan, range.start + 1, end, usize::MAX).0 {
            let at = skip_ws(self.scan, part.start);
            if self.scan[at.min(part.end)..part.end].starts_with("...") {
                if let Some((name, _)) = take_ident(self.scan, at + 3) {
                    self.scope.add_import(name, import.clone());
                }
                continue;
            }
            let simple = take_ident(self.scan, at).filter(|&(_, e)| e <= part.end);
            let (key, after) = match simple {
                Some((key, key_end)) => (key, skip_ws(self.scan, key_end)),
                None => (COMPUTED_MEMBER, part.start),
            };
            let renamed = after < part.end && self.scan.as_bytes()[after] == b':';
            let value = skip_ws(self.scan, after + 1);
            let local = if renamed {
                take_ident(self.scan, value)
                    .filter(|&(_, e)| e <= part.end)
                    .map(|(n, _)| n)
            } else {
                (key != COMPUTED_MEMBER).then_some(key)
            };
            match local {
                Some(name) => self
                    .scope
                    .add_import(name, import.with_members(std::slice::from_ref(&key))),
                // Nested or computed: the names are known, their source not.
                None => {
                    for name in pattern_names(self.scan, part) {
                        self.scope
                            .add_import(name, import.with_members(&[COMPUTED_MEMBER]));
                    }
                }
            }
        }
    }

    /// The module an initializer stands for: `require("m").x`, its bundler
    /// interop wrappers, `await import("m")`, or a member chain on a name
    /// that is itself an import.
    fn module_value(&self, range: Range<usize>) -> Option<(ImportTarget<'a>, usize)> {
        let scan = &self.scan[..range.end];
        let mut i = skip_ws(scan, range.start);
        let mut open = 0usize;
        let (mut import, module_at) = loop {
            if scan.as_bytes().get(i) == Some(&b'(') {
                open += 1;
                i = skip_ws(scan, i + 1);
                continue;
            }
            let (word, end) = take_ident(scan, i)?;
            let after = skip_ws(scan, end);
            match word {
                "await" => i = after,
                "require" | "import" if scan.as_bytes().get(after) == Some(&b'(') => {
                    let at = i;
                    // The specifier is blank in `scan`; step to it in the source.
                    let literal = skip_ws(self.source, after + 1);
                    let (module, end) = plain_string(self.source, literal)?;
                    i = skip_ws(scan, end);
                    if scan.as_bytes().get(i) != Some(&b')') {
                        return None;
                    }
                    i += 1;
                    break (ImportTarget::new(module, Vec::new()), at);
                }
                "__importStar"
                | "__importDefault"
                | "__toESM"
                | "_interopRequireDefault"
                | "_interopRequireWildcard" => i = after,
                _ => match self.scope.imports_of(word) {
                    [only] => {
                        let at = i;
                        i = end;
                        break (only.clone(), at);
                    }
                    _ => return None,
                },
            }
        };
        loop {
            i = skip_ws(scan, i);
            match scan.as_bytes().get(i) {
                None => return Some((import, module_at)),
                Some(b';') if skip_ws(scan, i + 1) >= scan.len() => {
                    return Some((import, module_at));
                }
                Some(b')') if open > 0 => {
                    open -= 1;
                    i += 1;
                }
                // `__toESM(require("m"), 1)`
                Some(b',') if open > 0 => {
                    i = skip_ws(scan, i + 1);
                    while scan.as_bytes().get(i).is_some_and(u8::is_ascii_digit) {
                        i += 1;
                    }
                }
                Some(b'.') => {
                    let (member, end) = take_ident(scan, skip_ws(scan, i + 1))?;
                    import.members.push(member);
                    i = end;
                }
                _ => return None,
            }
        }
    }

    /// End of the expression starting at `at`: a `,`, `;`, or closer at depth
    /// 0, or a newline where a new statement begins.
    fn expression_end(&self, at: usize) -> usize {
        let bytes = self.scan.as_bytes();
        let mut depth = 0usize;
        let mut i = at;
        while i < bytes.len() {
            match bytes[i] {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' if depth == 0 => return i,
                b')' | b']' | b'}' => depth -= 1,
                b',' | b';' if depth == 0 => return i,
                b'\n' if depth == 0 => {
                    let next = skip_ws(self.scan, i);
                    if self.newline_ends_statement(at, i, next) {
                        return i;
                    }
                    i = next;
                    continue;
                }
                _ => {}
            }
            i += 1;
        }
        bytes.len()
    }

    fn newline_ends_statement(&self, start: usize, newline: usize, next: usize) -> bool {
        let scan = self.scan.as_bytes();
        let next_word = take_ident(self.scan, next).map_or("", |(word, _)| word);
        let Some(last) = (start..newline)
            .rev()
            .find(|&p| !scan[p].is_ascii_whitespace())
        else {
            // A blanked literal is a finished value; a comment is nothing.
            return skip_ws_and_comments(self.source, start) < newline
                && !continues_expression(scan.get(next), next_word);
        };
        let literal = skip_ws_and_comments(self.source, last + 1) < newline;
        let value_ends = literal
            || is_ident_byte(scan[last])
            || matches!(scan[last], b')' | b']' | b'}')
            || matches!(&scan[start..=last], [.., b'+', b'+'] | [.., b'-', b'-']);
        value_ends && !continues_expression(scan.get(next), next_word)
    }
}

/// Whether a line that starts like this goes on with the expression before it.
fn continues_expression(next: Option<&u8>, word: &str) -> bool {
    matches!(word, "as" | "in" | "instanceof" | "satisfies")
        || matches!(
            next,
            Some(
                b'.' | b'?'
                    | b':'
                    | b'+'
                    | b'-'
                    | b'*'
                    | b'%'
                    | b'&'
                    | b'|'
                    | b'^'
                    | b'='
                    | b'<'
                    | b'>'
                    | b'('
                    | b'['
                    | b','
            )
        )
}

enum Target<'a> {
    Name(&'a str),
    Pattern(Range<usize>),
}

enum Declarator {
    Value(usize),
    NoValue(usize),
}

/// The names bound by a destructuring pattern or a parameter list, without
/// the keys, type annotations, and default values in it. A key that is
/// computed adds [`COMPUTED_MEMBER`].
fn pattern_names(scan: &str, range: Range<usize>) -> Vec<&str> {
    let bytes = scan.as_bytes();
    let mut out = Vec::new();
    // Whether each open bracket is a `{`.
    let mut in_object: Vec<bool> = Vec::new();
    let mut prev = b',';
    let mut i = range.start;
    while i < range.end {
        let b = bytes[i];
        let object = in_object.last() == Some(&true);
        if let Some((word, end)) = take_ident(scan, i) {
            i = end;
            if !(object && bytes.get(skip_ws(scan, end)) == Some(&b':')) {
                out.push(word);
            }
            prev = b'a';
            continue;
        }
        match b {
            // `{ [key]: name }`
            b'[' if object && matches!(prev, b'{' | b',') => {
                out.push(COMPUTED_MEMBER);
                i = group_end(scan, i);
                continue;
            }
            b'{' | b'[' | b'(' => in_object.push(b == b'{'),
            b'}' | b']' | b')' => {
                in_object.pop();
            }
            b'=' => {
                i = part_end(scan, i + 1, range.end);
                continue;
            }
            b':' if !object => {
                i = annotation_end(scan, i);
                continue;
            }
            _ => {}
        }
        if !b.is_ascii_whitespace() {
            prev = b;
        }
        i = next_char(scan, i);
    }
    out
}

// ----- Unit references -----

fn is_keyword(word: &str) -> bool {
    matches!(
        word,
        "abstract"
            | "as"
            | "async"
            | "await"
            | "break"
            | "case"
            | "catch"
            | "class"
            | "const"
            | "continue"
            | "debugger"
            | "declare"
            | "default"
            | "delete"
            | "do"
            | "else"
            | "enum"
            | "export"
            | "extends"
            | "false"
            | "finally"
            | "for"
            | "function"
            | "get"
            | "if"
            | "implements"
            | "in"
            | "instanceof"
            | "interface"
            | "keyof"
            | "let"
            | "new"
            | "null"
            | "of"
            | "override"
            | "private"
            | "protected"
            | "public"
            | "readonly"
            | "return"
            | "satisfies"
            | "set"
            | "static"
            | "super"
            | "switch"
            | "throw"
            | "true"
            | "try"
            | "type"
            | "typeof"
            | "var"
            | "void"
            | "while"
            | "with"
            | "yield"
    )
}

/// Entries of [`is_keyword`] that are also legal function and variable names.
fn is_contextual(word: &str) -> bool {
    matches!(
        word,
        "abstract"
            | "as"
            | "async"
            | "declare"
            | "get"
            | "implements"
            | "interface"
            | "keyof"
            | "of"
            | "override"
            | "private"
            | "protected"
            | "public"
            | "readonly"
            | "satisfies"
            | "set"
            | "static"
            | "type"
    )
}

/// Keywords that take a parenthesized head followed by a block.
fn is_control_head(word: &str) -> bool {
    matches!(word, "for" | "if" | "switch" | "while" | "with")
}

/// An open `(`: where it is, and — when it directly follows a name — the
/// reference held back until we know whether this is a call or a method
/// definition.
struct Paren<'a> {
    open: usize,
    /// How many names had been read before it.
    names: usize,
    control: bool,
    /// It calls the member that this index names.
    index: Option<Index>,
    callee: Option<NameRef<'a>>,
}

/// `[…]` with anything but one literal in it.
#[derive(Clone, Copy)]
struct Index {
    end: usize,
    /// It follows a name alone, as in `table[key]`.
    of_name: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScopeKind {
    Block,
    Function,
    /// The head of a `for`; what it declares is visible in the body too.
    For,
    /// An arrow function without braces. `open_ended` once a line break may
    /// have ended it.
    Arrow {
        open_ended: bool,
    },
}

/// Code that has names of its own.
struct Scope<'a> {
    kind: ScopeKind,
    /// How many brackets are open inside it.
    depth: usize,
    /// How many names had been read before it, parameter list included.
    names: usize,
    bound: Vec<&'a str>,
}

/// Names read, and names bound, by one body, whose parameter list is `head`.
/// Returns `None` when the work budget runs out.
pub(crate) fn js_unit_refs<'a>(
    file: &'a JsFile<'_>,
    file_scope: &FileScope<'_>,
    body: Range<usize>,
    head: Range<usize>,
    work_left: &mut u64,
) -> Option<UnitRefs<'a>> {
    let mut refs = UnitRefs::default();
    let head_scan = &file.scan[head.clone()];
    // Default values run on every call: `(cmd, run = execSync) => …`.
    let defaults = (0..head_scan.len()).any(|i| is_assign_eq(head_scan.as_bytes(), i));
    refs.locals = pattern_names(head_scan, 0..head_scan.len());
    if refs.locals.contains(&COMPUTED_MEMBER) {
        refs.unresolved.push(COMPUTED_MEMBER.into());
    }
    for part in [defaults.then_some(head), Some(body)].into_iter().flatten() {
        let mut reader = UnitReader {
            start: part.start,
            body: &file.source[part.clone()],
            scan: &file.scan[part],
            file_scope,
            work_left,
            refs,
            parens: Vec::new(),
            brackets: Vec::new(),
            index: None,
            scopes: Vec::new(),
            head: None,
            depth: 0,
            conditionals: Vec::new(),
            declaration: None,
        };
        reader.read()?;
        refs = reader.refs;
    }
    Some(refs)
}

struct UnitReader<'a, 'w> {
    /// Where `body` is in the file.
    start: usize,
    body: &'a str,
    /// `body` blanked.
    scan: &'a str,
    file_scope: &'w FileScope<'w>,
    work_left: &'w mut u64,
    refs: UnitRefs<'a>,
    parens: Vec<Paren<'a>>,
    /// The open `[`: where each is, and whether it follows a name alone.
    brackets: Vec<(usize, bool)>,
    /// The index closed last.
    index: Option<Index>,
    scopes: Vec<Scope<'a>>,
    /// The parameters, or `for` declarations, of the block that follows.
    head: Option<(usize, Vec<&'a str>)>,
    /// Open brackets of any kind.
    depth: usize,
    /// Depths at which a `?` waits for its `:`.
    conditionals: Vec<usize>,
    /// `let a, b`: at which depth the next comma is followed by a name, and
    /// whether the keyword is `var`.
    declaration: Option<(usize, bool)>,
}

impl<'a> UnitReader<'a, '_> {
    fn read(&mut self) -> Option<()> {
        let scan = self.scan;
        let bytes = scan.as_bytes();
        let mut i = 0;
        let mut prev = b';';
        let mut prev_end = 0;
        let mut prev_word = "";
        // The name just read, if nothing but blanks has followed it.
        let mut pending: Option<NameRef<'a>> = None;
        // The next name is bound by a declaration rather than read.
        let mut declaring = false;
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_whitespace() {
                // The whole gap at once: a blanked comment is blanks as well.
                let next = skip_ws(scan, i);
                if let Some(line_end) = bytes[i..next].iter().position(|&b| b == b'\n') {
                    self.line_break(prev, prev_end, i + line_end);
                }
                i = next;
                continue;
            }
            if b.is_ascii_digit() {
                // `1e5`, `0xff`, `10n`: the letters are not a name.
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.') {
                    i += 1;
                }
                prev = b'0';
                prev_end = i;
                continue;
            }
            let callee = pending.take();
            let ident = take_ident(scan, i);
            if b != b'(' || ident.is_some() {
                self.refs.names.extend(callee);
            } else {
                self.parens.push(Paren {
                    open: i,
                    names: self.refs.names.len(),
                    control: prev == b'a' && is_control_head(prev_word),
                    index: self.index_before(i),
                    callee,
                });
            }
            let Some((word, end)) = ident else {
                let next = self.punctuation(b, i, prev, prev_word)?;
                // `function* name`
                declaring &= b == b'*';
                prev = b;
                i = next;
                prev_end = next;
                continue;
            };
            let after = skip_ws(scan, end);
            let next = bytes.get(after).copied();
            let member = prev == b'.' && !scan[..i].trim_end().ends_with("...");
            let listed = self.declaration.filter(|&(depth, _)| depth == self.depth);
            if word == "constructor" && !member && next != Some(b'(') {
                // `const { constructor: f } = x`
                self.refs.unresolved.push(".constructor".into());
            }
            if member {
                if matches!(word, "constructor" | "__proto__") && !only_identifies(scan, after) {
                    self.refs.unresolved.push(format!(".{word}"));
                }
            } else if (declaring || (prev == b',' && listed.is_some())) && !is_keyword(word) {
                let hoisted = listed.is_some_and(|(_, var)| var);
                self.bind([word], hoisted)?;
                if next == Some(b':') {
                    // `const x: T = …` — the annotation runs nothing.
                    let value = annotation_end(scan, after);
                    self.spend(value - after)?;
                    prev = b'a';
                    prev_word = word;
                    declaring = false;
                    i = value;
                    prev_end = value;
                    continue;
                }
            } else if matches!(word, "const" | "let" | "var") {
                self.declaration = Some((self.depth, word == "var"));
                if matches!(next, Some(b'{' | b'[')) {
                    self.bind_pattern(after, word == "var")?;
                }
            } else if matches!(word, "require" | "import") && next == Some(b'(') {
                let declared = self.declares_module(i);
                inline_module(self.body, scan, after, declared, &mut self.refs);
            } else if is_arrow(bytes, after) {
                self.head = Some((self.refs.names.len(), vec![word]));
            } else if is_keyword(word) || word == "import" {
                if starts_statement(word) && listed.is_some() {
                    self.declaration = None;
                }
                // `get(url)` may call a function of that name. Marked unused, so
                // it is followed when the file defines it and ignored otherwise.
                if is_contextual(word) && matches!(next, Some(b'(' | b'.')) {
                    pending = Some(NameRef {
                        root: word,
                        members: Vec::new(),
                        used: false,
                    });
                }
            } else if !is_plain_key(prev, next, bytes, after) {
                let (mut members, chain_end) = member_chain(self.body, scan, end);
                if self.declares_module(i) {
                    members.push(DECLARED_MODULE);
                }
                let called = bytes.get(skip_ws(scan, chain_end)) == Some(&b'(');
                // `run(shell)` hands `shell` to code that may call it.
                let passed = !self.parens.is_empty()
                    && matches!(prev, b'(' | b',')
                    && matches!(next, Some(b',' | b')'));
                let name = NameRef {
                    used: !members.is_empty()
                        || passed
                        || next == Some(b'(')
                        || type_args_end(scan, after)
                            .is_some_and(|e| bytes.get(skip_ws(scan, e)) == Some(&b'('))
                        || bytes[after..].starts_with(b"?.")
                        || (prev == b'a' && prev_word == "new"),
                    root: word,
                    members,
                };
                // A type position mentions a name without running it.
                let in_type = prev == b'a'
                    && matches!(
                        prev_word,
                        "as" | "satisfies" | "keyof" | "typeof" | "implements"
                    )
                    && !called;
                if !in_type {
                    if name.members.is_empty() {
                        pending = Some(name);
                    } else {
                        self.refs.names.push(name);
                    }
                }
            }
            declaring = !member && declares_name(scan, word, after, prev, prev_word);
            prev = b'a';
            prev_word = word;
            i = end;
            prev_end = end;
        }
        self.refs.names.extend(pending);
        self.refs
            .names
            .extend(self.parens.drain(..).filter_map(|p| p.callee));
        while let Some(scope) = self.scopes.pop() {
            self.end_scope(scope)?;
        }
        Some(())
    }

    /// Any other character; returns where to go on.
    fn punctuation(&mut self, b: u8, i: usize, prev: u8, prev_word: &str) -> Option<usize> {
        let scan = self.scan;
        let bytes = scan.as_bytes();
        let listed = self.declaration.filter(|&(depth, _)| depth == self.depth);
        match b {
            b'(' => {
                self.depth += 1;
                if prev == b'a' && prev_word == "for" {
                    self.open_scope(ScopeKind::For, self.refs.names.len(), Vec::new());
                }
            }
            b')' => {
                let for_head = self
                    .scopes
                    .pop_if(|s| s.kind == ScopeKind::For && s.depth == self.depth);
                self.close()?;
                if let Some(paren) = self.parens.pop() {
                    return self.close_paren(paren, i, for_head);
                }
            }
            b'{' | b'[' => {
                if b == b'[' && names_a_code_constructor(self.body, i + 1) {
                    self.refs.unresolved.push(".constructor".into());
                }
                if prev == b','
                    && let Some((_, var)) = listed
                {
                    self.bind_pattern(i, var)?;
                }
                self.depth += 1;
                if b == b'[' {
                    let base = scan[..i].trim_end();
                    let base = base.strip_suffix("?.").unwrap_or(base).trim_end();
                    let before = base.trim_end_matches(is_ident_continue_char);
                    let of_name = before.len() < base.len() && !before.trim_end().ends_with('.');
                    self.brackets.push((i, of_name));
                }
                if b == b'{' {
                    let (kind, names, bound) = match self.head.take() {
                        Some((names, bound)) => (ScopeKind::Function, names, bound),
                        None => (ScopeKind::Block, self.refs.names.len(), Vec::new()),
                    };
                    self.open_scope(kind, names, bound);
                }
            }
            b']' => {
                if let Some((open, of_name)) = self.brackets.pop() {
                    let end = i + 1;
                    self.index =
                        (!is_literal(&self.body[open + 1..i])).then_some(Index { end, of_name });
                }
                self.close()?;
            }
            b'}' => self.close()?,
            b'=' if is_arrow(bytes, i) => {
                let body = skip_ws(scan, i + 2);
                if bytes.get(body) != Some(&b'{')
                    && let Some((names, bound)) = self.head.take()
                {
                    self.open_scope(ScopeKind::Arrow { open_ended: false }, names, bound);
                }
                return Some(i + 2);
            }
            b'?' if !matches!(bytes.get(i + 1), Some(b'.' | b'?')) && prev != b'?' => {
                // `a?: T` and `a?, b` only say that a parameter is optional.
                if !matches!(bytes.get(skip_ws(scan, i + 1)), Some(b':' | b',' | b')')) {
                    self.conditionals.push(self.depth);
                }
            }
            b':' => {
                self.conditionals.pop_if(|at| *at == self.depth);
            }
            b',' => self.end_arrows()?,
            b';' => {
                self.end_arrows()?;
                self.conditionals.retain(|&at| at < self.depth);
                if listed.is_some() {
                    self.declaration = None;
                }
            }
            _ => {}
        }
        Some(next_char(scan, i))
    }

    /// The index whose member the `(` at `at` calls: `x[k](`, `x[k]?.(`,
    /// `x[k].call(`.
    fn index_before(&self, at: usize) -> Option<Index> {
        let mut before = self.scan[..at].trim_end();
        for method in ["call", "apply", "bind"] {
            if let Some(rest) = before.strip_suffix(method)
                && rest.trim_end().ends_with('.')
            {
                before = rest.trim_end().trim_end_matches(['?', '.']);
            }
        }
        let before = before.strip_suffix("?.").unwrap_or(before).trim_end();
        let before = before.strip_suffix('!').unwrap_or(before).trim_end();
        self.index.filter(|index| index.end == before.len())
    }

    /// Whether the module named at `i` is a declaration's value.
    fn declares_module(&self, i: usize) -> bool {
        self.file_scope.declared_modules.contains(&(self.start + i))
    }

    fn spend(&mut self, bytes: usize) -> Option<()> {
        spend_scan_work(self.work_left, bytes).then_some(())
    }

    fn open_scope(&mut self, kind: ScopeKind, names: usize, bound: Vec<&'a str>) {
        self.scopes.push(Scope {
            kind,
            depth: self.depth,
            names,
            bound,
        });
    }

    /// Bind names where the reader is. `var` ignores blocks.
    fn bind(&mut self, names: impl IntoIterator<Item = &'a str>, var: bool) -> Option<()> {
        if var {
            self.spend(self.scopes.len())?;
        }
        let scope = self
            .scopes
            .iter_mut()
            .rev()
            .find(|s| !var || matches!(s.kind, ScopeKind::Function | ScopeKind::Arrow { .. }));
        match scope {
            Some(scope) => scope.bound.extend(names),
            None => self.refs.locals.extend(names),
        }
        Some(())
    }

    /// The names of a pattern. `{ [key]: f }` binds what may be anything.
    fn pattern(&mut self, range: Range<usize>) -> Vec<&'a str> {
        let names = pattern_names(self.scan, range);
        if names.contains(&COMPUTED_MEMBER) {
            self.refs.unresolved.push(COMPUTED_MEMBER.into());
        }
        names
    }

    /// Bind the names of the `{…}` or `[…]` at `open`.
    fn bind_pattern(&mut self, open: usize, var: bool) -> Option<()> {
        let close = group_end(self.scan, open);
        self.spend(close - open)?;
        let names = self.pattern(open..close);
        self.bind(names, var)
    }

    /// A bracket was closed.
    fn close(&mut self) -> Option<()> {
        self.depth = self.depth.saturating_sub(1);
        self.conditionals.retain(|&at| at <= self.depth);
        self.declaration = self.declaration.filter(|&(at, _)| at <= self.depth);
        while let Some(scope) = self.scopes.pop_if(|s| s.depth > self.depth) {
            self.end_scope(scope)?;
        }
        Some(())
    }

    /// A `,` or `;` ends the arrow functions whose body it follows.
    fn end_arrows(&mut self) -> Option<()> {
        while let Some(scope) = self
            .scopes
            .pop_if(|s| s.depth == self.depth && matches!(s.kind, ScopeKind::Arrow { .. }))
        {
            self.end_scope(scope)?;
        }
        Some(())
    }

    /// The names a scope binds mean nothing outside it, and nothing in the
    /// file. An import is kept, as `const fs = require("fs")` may be here.
    fn end_scope(&mut self, mut scope: Scope<'a>) -> Option<()> {
        if scope.bound.is_empty() {
            return Some(());
        }
        if scope.kind == (ScopeKind::Arrow { open_ended: true }) {
            // Names after it may be the file's own.
            self.refs.nested_locals.append(&mut scope.bound);
            return Some(());
        }
        const COST_PER_NAME: usize = 16;
        self.spend(self.refs.names.len().saturating_sub(scope.names) * COST_PER_NAME)?;
        scope.bound.sort_unstable();
        let names = &mut self.refs.names;
        let mut kept = scope.names;
        for at in scope.names..names.len() {
            let root = names[at].root;
            if scope.bound.binary_search(&root).is_err()
                || !self.file_scope.imports_of(root).is_empty()
            {
                names.swap(kept, at);
                kept += 1;
            }
        }
        names.truncate(kept);
        Some(())
    }

    /// A line break at `at`, after a token `prev` that ended at `prev_end`.
    fn line_break(&mut self, prev: u8, prev_end: usize, at: usize) {
        let running = |s: &Scope<'_>| s.kind == ScopeKind::Arrow { open_ended: false };
        if !self.scopes.last().is_some_and(running) {
            return;
        }
        // A blanked literal is a value too.
        let value_ends = is_ident_byte(prev)
            || matches!(prev, b')' | b']' | b'}')
            || skip_ws_and_comments(self.body, prev_end) < at;
        if !value_ends {
            return;
        }
        let next = skip_ws(self.scan, at);
        let next_word = take_ident(self.scan, next).map_or("", |(word, _)| word);
        if continues_expression(self.scan.as_bytes().get(next), next_word) {
            return;
        }
        for scope in self.scopes.iter_mut().rev() {
            if scope.depth != self.depth || !running(scope) {
                break;
            }
            scope.kind = ScopeKind::Arrow { open_ended: true };
        }
    }

    /// Decide what a finished `( … )` was: a parameter list binds its names, a
    /// call keeps its callee. Returns where to go on.
    fn close_paren(
        &mut self,
        paren: Paren<'a>,
        close: usize,
        for_head: Option<Scope<'a>>,
    ) -> Option<usize> {
        let bytes = self.scan.as_bytes();
        let after = skip_ws(self.scan, close + 1);
        let block = bytes.get(after) == Some(&b'{');
        if paren.control {
            if let Some(scope) = for_head {
                if block {
                    self.head = Some((scope.names, scope.bound));
                } else {
                    // Its body is one statement, whose end is not looked for.
                    self.refs.nested_locals.extend(scope.bound);
                }
            }
            return Some(close + 1);
        }
        // `c ? (a) : b` has no parameters.
        let conditional = self.conditionals.last() == Some(&self.depth);
        let body = match bytes.get(after) {
            Some(b':') if !conditional => return_type_end(self.scan, after + 1, true),
            _ if block || is_arrow(bytes, after) => Some(after),
            _ => None,
        };
        let arrow = body.is_some_and(|at| is_arrow(bytes, at));
        // `async (…) => …` calls nothing.
        if let Some(mut callee) = paren.callee.filter(|_| !arrow) {
            // `name(…) { … }` defines a method called `name`.
            callee.used &= body.is_none();
            self.refs.names.push(callee);
        }
        // On a function, a member named at run time may be `constructor`: called
        // with text, it returns that text as a function. A table of functions
        // (`table[key](x)`) has no such member.
        if let Some(index) = paren.index
            && body.is_none()
            && (!index.of_name || bytes.get(after) == Some(&b'('))
            && !self.body[paren.open + 1..close].trim_start().is_empty()
        {
            self.refs.unresolved.push("[computed](…)".into());
        }
        if body.is_some() {
            self.spend(close - paren.open)?;
            let params = paren.open + 1..close;
            if !self.scan[params.clone()].contains(['=', '(']) {
                // Without default values nothing in it runs.
                self.refs.names.truncate(paren.names);
            }
            let names = self.pattern(params);
            self.head = Some((paren.names, names));
        }
        Some(body.unwrap_or(close + 1))
    }
}

/// Whether `word` declares the name at `after`. `type`, `interface`, and
/// `enum` are ordinary names as well.
fn declares_name(scan: &str, word: &str, after: usize, prev: u8, prev_word: &str) -> bool {
    match word {
        "const" | "let" | "var" | "function" | "class" => true,
        "enum" | "interface" | "type" => {
            let starts = matches!(prev, b';' | b'{' | b'}' | b')')
                || (prev == b'a' && !matches!(prev_word, "return" | "of" | "in" | "typeof"));
            starts
                && take_ident(scan, after).is_some_and(|(_, end)| {
                    let rest = &scan[skip_ws(scan, end)..];
                    match word {
                        "type" => rest.starts_with(['=', '<']),
                        _ => rest.starts_with(['{', '<']) || rest.starts_with("extends"),
                    }
                })
        }
        _ => false,
    }
}

/// `x.constructor.name` and `x.constructor === X` only look at the class;
/// anything else can get from it to `Function`, which runs text as code.
fn only_identifies(scan: &str, after: usize) -> bool {
    let rest = &scan[after..];
    let name = rest
        .strip_prefix("?.")
        .or_else(|| rest.strip_prefix('.'))
        .and_then(|member| take_ident(member, 0));
    matches!(name, Some(("name", _))) || rest.starts_with("==") || rest.starts_with("!=")
}

/// `["constructor"]`, whose literal starts at `at` or after blanks.
fn names_a_code_constructor(body: &str, at: usize) -> bool {
    matches!(
        plain_string(body, skip_ws(body, at)),
        Some(("constructor" | "__proto__", _))
    )
}

/// Whether `text` is one number or plain string.
fn is_literal(text: &str) -> bool {
    let text = text.trim();
    plain_string(text, 0).is_some_and(|(_, end)| end == text.len())
        || (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
}

/// `{ name: value }` — an object key, not a read of `name`. The `?` of a
/// conditional never precedes a key.
fn is_plain_key(prev: u8, next: Option<u8>, bytes: &[u8], after: usize) -> bool {
    next == Some(b':') && bytes.get(after + 1) != Some(&b':') && matches!(prev, b'{' | b',')
}

/// Literal member names following an identifier: `.a`, `?.a`, `!.a`, `["a"]`.
/// A computed one ends the chain as [`COMPUTED_MEMBER`].
fn member_chain<'a>(body: &'a str, scan: &'a str, mut end: usize) -> (Vec<&'a str>, usize) {
    let bytes = scan.as_bytes();
    let mut members = Vec::new();
    loop {
        let mut i = skip_ws(scan, end);
        if bytes.get(i) == Some(&b'!') && bytes.get(i + 1) != Some(&b'=') {
            i = skip_ws(scan, i + 1);
        }
        let mut dotted = false;
        if bytes.get(i) == Some(&b'?') && bytes.get(i + 1) == Some(&b'.') {
            i = skip_ws(scan, i + 2);
            dotted = true;
        } else if bytes.get(i) == Some(&b'.') && bytes.get(i + 1) != Some(&b'.') {
            i = skip_ws(scan, i + 1);
            dotted = true;
        }
        if bytes.get(i) == Some(&b'[') {
            let at = skip_ws(body, i + 1);
            let literal =
                plain_string(body, at).filter(|&(_, e)| bytes.get(skip_ws(scan, e)) == Some(&b']'));
            match literal {
                Some((name, e)) => {
                    members.push(name);
                    end = skip_ws(scan, e) + 1;
                }
                None => {
                    members.push(COMPUTED_MEMBER);
                    return (members, end);
                }
            }
            continue;
        }
        if !dotted {
            return (members, end);
        }
        let (name, name_end) = read_ident_at(scan, i);
        if name.is_empty() {
            return (members, end);
        }
        members.push(name);
        end = name_end;
    }
}

fn read_ident_at(scan: &str, at: usize) -> (&str, usize) {
    if at >= scan.len() {
        return ("", at);
    }
    read_ident(scan, at)
}

/// `require("fs").rmSync` / `(await import("fs")).rm` in expression position.
fn inline_module<'a>(
    body: &'a str,
    scan: &'a str,
    open: usize,
    declared: bool,
    refs: &mut UnitRefs<'a>,
) {
    let bytes = scan.as_bytes();
    let at = skip_ws(body, open + 1);
    let literal =
        plain_string(body, at).filter(|&(_, e)| bytes.get(skip_ws(scan, e)) == Some(&b')'));
    let Some((module, end)) = literal else {
        refs.unresolved.push("dynamic module load".into());
        return;
    };
    let mut end = skip_ws(scan, end) + 1;
    while bytes.get(skip_ws(scan, end)) == Some(&b')') {
        end = skip_ws(scan, end) + 1;
    }
    let (mut members, _) = member_chain(body, scan, end);
    if declared {
        members.push(DECLARED_MODULE);
    }
    refs.modules.push(ImportTarget::new(module, members));
}

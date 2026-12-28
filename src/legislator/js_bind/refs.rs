//! Which names a JS/TS code unit refers to, and what the file binds them to.
//!
//! Both passes run on the blanked copy from [`blank_inert_js`], whose byte
//! offsets match the original; literal module specifiers and computed member
//! names are read back from the original text at the same offset.

use std::ops::Range;

use crate::legislator::source_bind::SourceFunction;

use super::lex::{read_ident, spend_scan_work, take_ident, take_string, type_args_end};
use crate::legislator::refs::{
    COMPUTED_MEMBER, CodeUnit, FileScope, ImportTarget, NameRef, UnitKind, UnitRefs,
};

fn skip_ws(s: &str, mut i: usize) -> usize {
    let bytes = s.as_bytes();
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

/// The quoted literal at `at` and its end. `None` when it has an escape: its
/// text is then not what it spells.
fn plain_string(source: &str, at: usize) -> Option<(&str, usize)> {
    let (_, end) = take_string(source, at)?;
    let text = &source[at + 1..end - 1];
    (!text.contains('\\')).then_some((text, end))
}

fn next_char(s: &str, i: usize) -> usize {
    i + s[i..].chars().next().map_or(1, char::len_utf8)
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$') || !b.is_ascii()
}

/// End of the bracket group opening at `open` (offset past its closer).
fn group_end(scan: &str, open: usize) -> usize {
    let bytes = scan.as_bytes();
    let mut depth = 0usize;
    let mut i = open;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    bytes.len()
}

/// `=` that assigns — not `==`, `=>`, `<=`, `>=`, or `!=`.
fn is_assign_eq(b: &[u8], i: usize) -> bool {
    b.get(i) == Some(&b'=')
        && !matches!(b.get(i + 1), Some(b'=' | b'>'))
        && !matches!(
            i.checked_sub(1).map(|p| b[p]),
            Some(b'=' | b'<' | b'>' | b'!')
        )
}

// ----- File scope -----

/// Imports, classes, and variable initializers of a whole file.
///
/// `scan` is `source` blanked.
pub(crate) fn js_scope<'a>(
    source: &'a str,
    scan: &'a str,
    functions: &'a [SourceFunction],
    work_left: &mut u64,
) -> FileScope<'a> {
    let mut scope = FileScope::new(functions);
    if !spend_scan_work(work_left, source.len().saturating_mul(2)) {
        scope.truncated = true;
        return scope;
    }
    let mut reader = ScopeReader {
        source,
        scan,
        scope,
        work_left,
        depth: 0,
    };
    reader.read();
    reader.scope
}

struct ScopeReader<'a, 'w> {
    source: &'a str,
    scan: &'a str,
    scope: FileScope<'a>,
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
                    "const" | "let" | "var" => self.declaration(end),
                    "class" | "enum" | "namespace" => self.class(end),
                    // A plain reassignment (`client = new Client()`), which
                    // may set a file-level variable from any function.
                    _ if is_assign_eq(bytes, skip_ws(self.scan, end))
                        && !(prev == b'a' && prev_word == "type") =>
                    {
                        let value = skip_ws(self.scan, end) + 1;
                        self.bind(Target::Name(word), value, true);
                    }
                    _ => {}
                }
            }
            prev = b'a';
            prev_word = word;
            i = end;
        }
    }

    /// `import d, * as ns, { a as b } from "m"`. Type-only imports bind no
    /// value and are left undefined.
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
                Some(b'*') => {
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
                            ["type", ..] if words.len() > 1 && words[1] != "as" => {}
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
    fn declaration(&mut self, at: usize) {
        let mut i = at;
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
                    Some((name, end)) => (Target::Name(name), end),
                    None => return,
                },
            };
            let Some(next) = self.declarator_value(end) else {
                return;
            };
            i = match next {
                Declarator::Value(at) => {
                    let end = self.bind(target, at, false);
                    skip_ws(self.scan, end)
                }
                Declarator::NoValue(at) => at,
            };
            if self.scan.as_bytes().get(i) != Some(&b',') {
                return;
            }
            i += 1;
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
        if let Some(import) = self.module_value(at..end) {
            match target {
                Target::Name(name) => self.scope.add_import(name, import),
                Target::Pattern(range) => self.bind_module_pattern(range, &import),
            }
            return end;
        }
        let names = match target {
            Target::Name(name) => vec![name],
            Target::Pattern(range) => pattern_names(self.scan, range),
        };
        self.scope.add_unit(
            &names,
            CodeUnit {
                range: at..end,
                kind: UnitKind::Initializer,
                file_visible: reassigned || self.depth == 0,
            },
        );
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
        for part in split_top_level(self.scan, range.start + 1..end) {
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
    fn module_value(&self, range: Range<usize>) -> Option<ImportTarget<'a>> {
        let scan = &self.scan[..range.end];
        let mut i = skip_ws(scan, range.start);
        let mut open = 0usize;
        let mut import = loop {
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
                    // The specifier is blank in `scan`; step to it in the source.
                    let at = skip_ws(self.source, after + 1);
                    let (module, end) = plain_string(self.source, at)?;
                    i = skip_ws(scan, end);
                    if scan.as_bytes().get(i) != Some(&b')') {
                        return None;
                    }
                    i += 1;
                    break ImportTarget::new(module, Vec::new());
                }
                "__importStar"
                | "__importDefault"
                | "__toESM"
                | "_interopRequireDefault"
                | "_interopRequireWildcard" => i = after,
                _ => match self.scope.imports_of(word) {
                    [only] => {
                        i = end;
                        break only.clone();
                    }
                    _ => return None,
                },
            }
        };
        loop {
            i = skip_ws(scan, i);
            match scan.as_bytes().get(i) {
                None => return Some(import),
                Some(b';') if skip_ws(scan, i + 1) >= scan.len() => return Some(import),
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
        let source = self.source.as_bytes();
        let scan = self.scan.as_bytes();
        if take_ident(self.scan, next).is_some_and(|(w, _)| {
            matches!(
                w,
                "class"
                    | "const"
                    | "export"
                    | "for"
                    | "if"
                    | "import"
                    | "let"
                    | "return"
                    | "switch"
                    | "throw"
                    | "try"
                    | "var"
                    | "while"
            )
        }) && scan[start..newline]
            .iter()
            .any(|b| !b.is_ascii_whitespace())
        {
            return true;
        }
        // The last thing on the line, reading blanked literals from the
        // original: `= "text"` is a finished value, a bare `=` is not.
        let Some(last) = (start..newline)
            .rev()
            .find(|&p| !source[p].is_ascii_whitespace())
        else {
            return false;
        };
        let value_ends = if scan[last].is_ascii_whitespace() {
            matches!(source[last], b'"' | b'\'' | b'`')
        } else {
            is_ident_byte(scan[last]) || matches!(scan[last], b')' | b']' | b'}')
        };
        let continues = match scan.get(next) {
            None => false,
            Some(b) if b.is_ascii_whitespace() => false,
            Some(b) => matches!(
                b,
                b'.' | b'?'
                    | b':'
                    | b'+'
                    | b'-'
                    | b'*'
                    | b'/'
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
            ),
        };
        value_ends && !continues
    }
}

/// End of the type annotation whose `:` is at `at`: the `=`, `,`, `;`, or
/// closer that follows it.
fn annotation_end(scan: &str, at: usize) -> usize {
    let bytes = scan.as_bytes();
    let mut depth = 0usize;
    let mut i = at + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' | b'<' => depth += 1,
            // `=>` inside a function type is not a closer.
            b'>' if bytes[i - 1] == b'=' => {}
            b')' | b']' | b'}' | b'>' if depth > 0 => depth -= 1,
            b')' | b']' | b'}' | b',' | b';' if depth == 0 => return i,
            b'=' if depth == 0 && is_assign_eq(bytes, i) => return i,
            _ => {}
        }
        i += 1;
    }
    bytes.len()
}

enum Target<'a> {
    Name(&'a str),
    Pattern(Range<usize>),
}

enum Declarator {
    Value(usize),
    NoValue(usize),
}

fn split_top_level(scan: &str, range: Range<usize>) -> Vec<Range<usize>> {
    let bytes = scan.as_bytes();
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = range.start;
    for i in range.clone() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                out.push(start..i);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(start..range.end);
    out
}

/// Every identifier in a destructuring pattern or parameter list. Keys and
/// default values are included, which can only hide an *undefined* name —
/// imports are resolved before locals.
fn pattern_names(scan: &str, range: Range<usize>) -> Vec<&str> {
    let mut out = Vec::new();
    let mut i = range.start;
    let mut prev = 0u8;
    while i < range.end {
        if let Some((word, end)) = take_ident(scan, i) {
            if prev != b'.' || scan[..i].ends_with("...") {
                out.push(word);
            }
            prev = b'a';
            i = end;
        } else {
            if !scan.as_bytes()[i].is_ascii_whitespace() {
                prev = scan.as_bytes()[i];
            }
            i = next_char(scan, i);
        }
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

/// Entries of [`KEYWORDS`] that are also legal function and variable names.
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
    control: bool,
    callee: Option<NameRef<'a>>,
}

/// Names read, and names bound, by one body. `head` is the text before it
/// (parameter list, arrow head). Returns `None` when the work budget runs out.
pub(crate) fn js_unit_refs<'a>(
    source: &'a str,
    scan: &'a str,
    body: Range<usize>,
    head: Range<usize>,
    work_left: &mut u64,
) -> Option<UnitRefs<'a>> {
    let mut refs = UnitRefs::default();
    let (head, head_scan) = (&source[head.clone()], &scan[head]);
    let (body, scan) = (&source[body.clone()], &scan[body]);
    // Default values run on every call: `(cmd, run = execSync) => …`.
    if (0..head_scan.len()).any(|i| is_assign_eq(head_scan.as_bytes(), i)) {
        read_unit(head, head_scan, work_left, &mut refs)?;
    }
    refs.locals
        .extend(pattern_names(head_scan, 0..head_scan.len()));
    read_unit(body, scan, work_left, &mut refs)?;
    Some(refs)
}

fn read_unit<'a>(
    body: &'a str,
    scan: &'a str,
    work_left: &mut u64,
    refs: &mut UnitRefs<'a>,
) -> Option<()> {
    let bytes = scan.as_bytes();
    let mut parens: Vec<Paren> = Vec::new();
    let mut i = 0;
    let mut prev = b';';
    let mut prev_word = "";
    // The name just read, if nothing but blanks has followed it.
    let mut pending: Option<NameRef<'_>> = None;
    // The next name is bound by a declaration rather than read.
    let mut declaring = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b.is_ascii_digit() {
            // `1e5`, `0xff`, `10n`: the letters are not a name.
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.') {
                i += 1;
            }
            prev = b'0';
            continue;
        }
        let Some((word, end)) = take_ident(scan, i) else {
            match b {
                b'(' => parens.push(Paren {
                    open: i,
                    control: prev == b'a' && is_control_head(prev_word),
                    callee: pending.take(),
                }),
                b')' => {
                    if let Some(paren) = parens.pop() {
                        close_paren(scan, paren, i, work_left, refs)?;
                    }
                }
                _ => {}
            }
            if let Some(name) = pending.take() {
                refs.names.push(name);
            }
            // `function* name`
            declaring &= b == b'*';
            prev = b;
            i = next_char(scan, i);
            continue;
        };
        if let Some(name) = pending.take() {
            refs.names.push(name);
        }
        let after = skip_ws(scan, end);
        let next = bytes.get(after).copied();
        let member = prev == b'.' && !scan[..i].trim_end().ends_with("...");
        if member {
            if matches!(word, "constructor" | "__proto__") && next == Some(b'(') {
                refs.unresolved.push(format!(".{word}"));
            }
        } else if declaring && !is_keyword(word) {
            refs.locals.push(word);
            if next == Some(b':') {
                // `const x: T = …` — the annotation runs nothing.
                let value = annotation_end(scan, after);
                if !spend_scan_work(work_left, value - after) {
                    return None;
                }
                prev = b'a';
                prev_word = word;
                declaring = false;
                i = value;
                continue;
            }
        } else if matches!(word, "const" | "let" | "var") {
            if matches!(next, Some(b'{' | b'[')) {
                let close = group_end(scan, after);
                if !spend_scan_work(work_left, close - after) {
                    return None;
                }
                refs.locals.extend(pattern_names(scan, after..close));
            }
        } else if matches!(word, "require" | "import") && next == Some(b'(') {
            inline_module(body, scan, after, refs);
        } else if next == Some(b'=')
            && prev == b','
            && is_assign_eq(bytes, after)
            && parens.is_empty()
        {
            // `const a = 1, b = 2`
            refs.locals.push(word);
        } else if is_arrow(bytes, after) {
            refs.locals.push(word);
        } else if is_keyword(word) || word == "import" {
            // `get(url)` may call a function of that name. Marked unused, so
            // it is followed when the file defines it and ignored otherwise.
            if is_contextual(word) && matches!(next, Some(b'(' | b'.')) {
                refs.names.push(NameRef {
                    root: word,
                    members: Vec::new(),
                    used: false,
                });
            }
        } else if !is_plain_key(prev, next, bytes, after) {
            let (members, chain_end) = member_chain(body, scan, end);
            let called = bytes.get(skip_ws(scan, chain_end)) == Some(&b'(');
            let name = NameRef {
                used: !members.is_empty()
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
                    refs.names.push(name);
                }
            }
        }
        declaring = matches!(
            word,
            "const" | "let" | "var" | "function" | "class" | "enum" | "interface" | "type"
        ) && !member
            // `type` and friends are also ordinary names.
            && !matches!(next, Some(b'.' | b'=' | b'(' | b')' | b',' | b';'));
        prev = b'a';
        prev_word = word;
        i = end;
    }
    if let Some(name) = pending {
        refs.names.push(name);
    }
    refs.names
        .extend(parens.into_iter().filter_map(|p| p.callee));
    Some(())
}

fn is_arrow(bytes: &[u8], at: usize) -> bool {
    bytes.get(at) == Some(&b'=') && bytes.get(at + 1) == Some(&b'>')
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
fn inline_module<'a>(body: &'a str, scan: &'a str, open: usize, refs: &mut UnitRefs<'a>) {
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
    let (members, _) = member_chain(body, scan, end);
    refs.modules.push(ImportTarget::new(module, members));
}

/// Decide what a finished `( … )` was: a parameter list binds its names, a
/// call keeps its callee.
fn close_paren<'a>(
    scan: &'a str,
    paren: Paren<'a>,
    close: usize,
    work_left: &mut u64,
    refs: &mut UnitRefs<'a>,
) -> Option<()> {
    let bytes = scan.as_bytes();
    let after = skip_ws(scan, close + 1);
    let is_params = !paren.control
        && match bytes.get(after) {
            Some(b'{') => true,
            Some(b':') => return_type_then_body(scan, after + 1),
            _ => is_arrow(bytes, after),
        };
    if let Some(mut callee) = paren.callee {
        // `name(…) { … }` defines a method called `name`.
        callee.used &= !is_params;
        refs.names.push(callee);
    }
    if is_params {
        if !spend_scan_work(work_left, close - paren.open) {
            return None;
        }
        refs.locals
            .extend(pattern_names(scan, paren.open + 1..close));
    }
    Some(())
}

/// `: T =>` or `: T {` after a parameter list. The look-ahead is bounded; a
/// longer return type leaves the parameters unbound, which can only make a
/// name unresolved.
fn return_type_then_body(scan: &str, from: usize) -> bool {
    const MAX_RETURN_TYPE_BYTES: usize = 512;
    let bytes = scan.as_bytes();
    let mut depth = 0usize;
    let mut seen = false;
    for i in from..bytes.len().min(from + MAX_RETURN_TYPE_BYTES) {
        match bytes[i] {
            b'=' if depth == 0 => return seen && is_arrow(bytes, i),
            b'{' if depth == 0 && seen => return true,
            b'(' | b'[' | b'{' | b'<' => depth += 1,
            b'>' if bytes[i - 1] == b'=' => {}
            b')' | b']' | b'}' | b'>' => {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
                seen = true;
            }
            b';' | b',' if depth == 0 => return false,
            b if is_ident_byte(b) => seen = true,
            _ => {}
        }
    }
    false
}

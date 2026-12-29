//! The blanked copy of a JS/TS file, and helpers that read it.
//!
//! Telling code from comments, strings, templates, and regular expressions
//! needs the token context of everything before, so it is done once per file.
//! In the copy only code is left, and every bracket is a bracket: the helpers
//! here need no context and can start anywhere.

use std::ops::Range;

use super::lex::work::{charge, exhausted, walk};
use super::lex::{
    line_end, regex_end, string_end, take_ident, template_text_end, type_args_end, word_end,
    ws_and_comments_end,
};

/// A JS/TS source file.
pub(crate) struct JsFile<'a> {
    pub(crate) source: &'a str,
    /// `source` with comments and literals blanked, at the same offsets. The
    /// `${…}` of a template is kept as `(…)`, and a division as `%`, so that
    /// no `/` is left to be taken for a regular expression.
    pub(crate) scan: String,
    /// A `/` or a quote in the file can be read in two ways, so code may have
    /// been taken for text.
    pub(crate) ambiguous: bool,
}

/// What [`JsFile::ambiguous`] means for the tools of the file.
pub(crate) const AMBIGUOUS_NOTE: &str =
    "a `/` or a quote in the file can be read in two ways; analysis is incomplete";

/// What a `/` would be after the token just read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Slash {
    Regex,
    Division,
    /// `} /` depends on what the braces were; `await`, `yield`, and `of` are
    /// also names; `<` and `>` may be type arguments.
    Unclear,
}

/// What came before the byte being read.
#[derive(Clone, Copy)]
struct Before {
    slash: Slash,
    /// The word `for`, `if`, `while`, or `with`, whose `(…)` a statement
    /// follows.
    control: bool,
    /// The `.` or `#` before a member name, which is never a keyword.
    member: bool,
    /// A line break, with only blanks after it.
    line_break: bool,
    /// The byte before, if it was punctuation right before this one and not
    /// the second of `++` or `--`; and what a `/` there would have been.
    byte: u8,
    byte_slash: Slash,
}

impl<'a> JsFile<'a> {
    /// `types`: the file is TypeScript without JSX, by its name.
    pub(crate) fn new(source: &'a str, types: bool) -> Self {
        let bytes = source.as_bytes();
        let mut buf = bytes.to_vec();
        let mut ambiguous = false;
        let mut before = Before {
            slash: Slash::Regex,
            control: false,
            member: false,
            line_break: true,
            byte: 0,
            byte_slash: Slash::Regex,
        };
        // Whether each open `(` follows a control word.
        let mut parens: Vec<bool> = Vec::new();
        // Open braces in each template's `${…}`.
        let mut templates: Vec<usize> = Vec::new();
        // No `/` before this closes a regular expression.
        let mut unclosed_until = 0;
        let mut i = 0;
        if source.starts_with("#!") {
            i = line_end(source, 0);
            blank(&mut buf[..i]);
        }
        while i < bytes.len() {
            let start = i;
            let b = bytes[i];
            i = ws_and_comments_end(source, i);
            if i > start {
                blank(&mut buf[start..i]);
                let line_end = start + line_end(&source[start..i], 0);
                if line_end < i {
                    before.line_break = true;
                    buf[line_end] = b'\n';
                }
                before.byte = 0;
                continue;
            }
            if before.line_break && matches!(b, b'+' | b'-') {
                // `++` does not apply to a value on the line before.
                before.slash = Slash::Regex;
            }
            let was = before;
            before = Before {
                slash: Slash::Division,
                control: false,
                member: false,
                line_break: false,
                byte: 0,
                byte_slash: was.slash,
            };
            if b == b'`' || (b == b'}' && templates.last() == Some(&0)) {
                i = template_text_end(source, i + 1);
                blank(&mut buf[start..i]);
                if b == b'}' {
                    templates.pop();
                    buf[start] = b')';
                }
                if bytes[..i].ends_with(b"${") {
                    templates.push(0);
                    buf[i - 1] = b'(';
                    before.slash = Slash::Regex;
                }
                continue;
            }
            if matches!(b, b'"' | b'\'') {
                match string_end(source, i) {
                    Some(end) => {
                        blank(&mut buf[i..end]);
                        i = end;
                    }
                    None => {
                        ambiguous = true;
                        i += 1;
                    }
                }
                continue;
            }
            if is_ident_byte(b) {
                i = word_end(source, i);
                if was.member {
                    continue;
                }
                match &source[start..i] {
                    "for" | "if" | "while" | "with" => before.control = true,
                    "case" | "default" | "delete" | "do" | "else" | "extends" | "in"
                    | "instanceof" | "new" | "return" | "throw" | "typeof" | "void" => {
                        before.slash = Slash::Regex;
                    }
                    word @ ("await" | "of" | "yield") => {
                        // `for await (…)`
                        before.control = word == "await" && was.control;
                        before.slash = Slash::Unclear;
                    }
                    _ => {}
                }
                continue;
            }
            i += 1;
            before.byte = b;
            before.slash = match b {
                b'/' => {
                    ambiguous |= was.slash == Slash::Unclear;
                    let regex = (was.slash != Slash::Division && start >= unclosed_until)
                        .then(|| regex_end(source, start));
                    if let Some(Ok(end)) = regex {
                        blank(&mut buf[start..end]);
                        i = end;
                        before.byte = 0;
                        Slash::Division
                    } else {
                        // Read as a division, the code after it stays visible.
                        if let Some(Err(line_end)) = regex {
                            ambiguous = true;
                            unclosed_until = line_end;
                        }
                        buf[start] = b'%';
                        Slash::Regex
                    }
                }
                b'(' => {
                    parens.push(was.control);
                    Slash::Regex
                }
                b')' if parens.pop() == Some(true) => Slash::Regex,
                b')' | b']' => Slash::Division,
                b'{' => {
                    if let Some(depth) = templates.last_mut() {
                        *depth += 1;
                    }
                    Slash::Regex
                }
                b'}' => {
                    if let Some(depth) = templates.last_mut() {
                        *depth -= 1;
                    }
                    Slash::Unclear
                }
                // `...typeof x` is a keyword again.
                b'.' if bytes[..i].ends_with(b"...") => Slash::Regex,
                b'.' | b'#' => {
                    before.member = true;
                    Slash::Division
                }
                // Like `<!--` below, but only at the start of a line.
                b'-' if was.line_break && source[start..].starts_with("-->") => {
                    ambiguous = true;
                    Slash::Regex
                }
                // `x++ / 2`, but `++/a/.lastIndex`.
                b'+' | b'-' if was.byte == b => {
                    before.byte = 0;
                    was.byte_slash
                }
                // `x! / 2` in TypeScript. On a new line `!` is a prefix.
                b'!' if !was.line_break => was.slash,
                b'<' => {
                    // Where a value must come this is JSX, whose text is neither
                    // quotes nor comments. `<!--` is a line comment in a script.
                    ambiguous |= (!types && was.slash != Slash::Division && was.byte != b'<')
                        || source[start..].starts_with("<!--");
                    Slash::Unclear
                }
                b'>' if was.byte != b'=' => Slash::Unclear,
                // An escape in a name: `\u{61}return` is not `return`.
                b'\\' => {
                    ambiguous = true;
                    Slash::Division
                }
                _ => Slash::Regex,
            };
        }
        Self {
            source,
            scan: String::from_utf8(buf).expect("literals and comments are whole characters"),
            ambiguous,
        }
    }
}

fn blank(bytes: &mut [u8]) {
    for b in bytes {
        if *b != b'\n' {
            *b = b' ';
        }
    }
}

pub(super) fn skip_ws(s: &str, mut i: usize) -> usize {
    let bytes = s.as_bytes();
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

pub(super) fn next_char(s: &str, i: usize) -> usize {
    i + s[i..].chars().next().map_or(1, char::len_utf8)
}

/// Any part of a non-ASCII character counts as part of a name.
pub(super) fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$') || !b.is_ascii()
}

/// The quoted literal at `at` and its end. `None` when it has an escape: its
/// text is then not what it spells.
pub(super) fn plain_string(source: &str, at: usize) -> Option<(&str, usize)> {
    let end = string_end(source, at)?;
    let text = &source[at + 1..end - 1];
    (!text.contains('\\')).then_some((text, end))
}

/// The closer of the bracket opening at `open`. Other kinds of brackets are
/// not looked at, so a stray one does not cut a body short.
pub(super) fn closer(scan: &str, open: usize) -> Option<usize> {
    if exhausted() {
        return None;
    }
    let bytes = scan.as_bytes();
    let opener = bytes[open];
    let close = match opener {
        b'(' => b')',
        b'[' => b']',
        _ => b'}',
    };
    let mut depth = 0usize;
    let found = bytes[open..].iter().position(|&b| {
        if b == opener {
            depth += 1;
        } else if b == close {
            depth -= 1;
        }
        depth == 0
    });
    charge(found.unwrap_or(bytes.len() - open));
    found.map(|at| open + at)
}

/// End of the bracket group opening at `open` (offset past its closer).
pub(super) fn group_end(scan: &str, open: usize) -> usize {
    closer(scan, open).map_or(scan.len(), |at| at + 1)
}

/// `=` that assigns — not `==`, `=>`, `<=`, `>=`, or `!=`.
pub(super) fn is_assign_eq(b: &[u8], i: usize) -> bool {
    b.get(i) == Some(&b'=')
        && !matches!(b.get(i + 1), Some(b'=' | b'>'))
        && !matches!(
            i.checked_sub(1).map(|p| b[p]),
            Some(b'=' | b'<' | b'>' | b'!')
        )
}

pub(super) fn is_arrow(bytes: &[u8], at: usize) -> bool {
    bytes.get(at) == Some(&b'=') && bytes.get(at + 1) == Some(&b'>')
}

/// The next comma outside brackets, or the closer of the group `at` lies in;
/// `end` if neither comes first.
pub(super) fn part_end(scan: &str, at: usize, end: usize) -> usize {
    let bytes = scan.as_bytes();
    let mut depth = 0usize;
    let mut i = at;
    while i < end {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' | b',' if depth == 0 => break,
            b')' | b']' | b'}' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    charge(i - at);
    i
}

/// Split at the commas outside brackets, up to `end` or the closer of the
/// group `at` lies in. Also returns where that was. The last of `max` parts
/// is followed by whatever is left.
pub(super) fn split_commas(
    scan: &str,
    mut at: usize,
    end: usize,
    max: usize,
) -> (Vec<Range<usize>>, usize) {
    let mut out = Vec::new();
    loop {
        let stop = part_end(scan, at, end);
        out.push(at..stop);
        if stop >= end || scan.as_bytes()[stop] != b',' || out.len() >= max {
            return (out, stop);
        }
        at = stop + 1;
    }
}

/// End of the type annotation whose `:` is at `at`: the `=`, `,`, `;`, or
/// closer that follows it.
pub(super) fn annotation_end(scan: &str, at: usize) -> usize {
    walk(scan, at, || read_annotation(scan, at))
}

fn read_annotation(scan: &str, at: usize) -> usize {
    let bytes = scan.as_bytes();
    let mut depth = 0usize;
    let mut i = at + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' | b'<' => depth += 1,
            // `=>` inside a function type is not a closer.
            b'>' if bytes[i - 1] == b'=' => {}
            b')' | b']' | b'}' | b'>' if depth > 0 => depth -= 1,
            b')' | b']' | b'}' | b',' | b';' if depth == 0 => break,
            b'=' if depth == 0 && is_assign_eq(bytes, i) => break,
            _ => {}
        }
        i += 1;
    }
    i
}

/// Where a function's return type, starting at `from`, ends: at the `{` of the
/// body or, when `arrow`, at the `=>`. `None` when neither follows, and for a
/// type too long to be one.
pub(super) fn return_type_end(scan: &str, from: usize, arrow: bool) -> Option<usize> {
    const MAX_RETURN_TYPE_BYTES: usize = 4096;
    let bytes = scan.as_bytes();
    let mut depth = 0usize;
    // The type is complete as far as it was read, so a `{` opens the body.
    let mut seen = false;
    // `A extends B ? C : D`: how many `:` may follow.
    let mut conditions = 0usize;
    let mut i = from;
    let end = bytes.len().min(from + MAX_RETURN_TYPE_BYTES);
    while i < end {
        charge(1);
        let b = bytes[i];
        match b {
            b'=' if is_arrow(bytes, i) => {
                if depth == 0 && arrow {
                    return seen.then_some(i);
                }
                seen = false;
                i += 1;
            }
            b'{' if depth == 0 && seen => return Some(i),
            b'(' | b'[' | b'{' | b'<' => depth += 1,
            b')' | b']' | b'}' | b'>' => {
                depth = depth.checked_sub(1)?;
                seen = true;
            }
            b';' | b',' | b'=' if depth == 0 => return None,
            b'?' if depth == 0 => {
                conditions += 1;
                seen = false;
            }
            b':' if depth == 0 => {
                conditions = conditions.checked_sub(1)?;
                seen = false;
            }
            b'|' | b'&' | b'?' | b':' => seen = false,
            _ if depth == 0 && is_ident_byte(b) => {
                let (word, word_end) = take_ident(scan, i).unwrap_or(("", next_char(scan, i)));
                if seen && starts_statement(word) {
                    return None;
                }
                seen = !matches!(word, "extends" | "is" | "keyof" | "typeof" | "readonly");
                i = word_end;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Words that cannot continue a type or an expression on a new line.
pub(super) fn starts_statement(word: &str) -> bool {
    matches!(
        word,
        "async"
            | "class"
            | "const"
            | "declare"
            | "do"
            | "enum"
            | "export"
            | "for"
            | "function"
            | "if"
            | "import"
            | "interface"
            | "let"
            | "return"
            | "switch"
            | "throw"
            | "try"
            | "type"
            | "var"
            | "while"
    )
}

/// Skip a `<…>` list at `at` and the blanks after it, if there is one.
pub(super) fn skip_type_args(scan: &str, at: usize) -> usize {
    let at = skip_ws(scan, at);
    type_args_end(scan, at).map_or(at, |end| skip_ws(scan, end))
}

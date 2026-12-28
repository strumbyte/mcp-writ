//! The blanked copy of a JS/TS file, and helpers that read it.
//!
//! Telling code from comments, strings, templates, and regular expressions
//! needs the token context of everything before, so it is done once per file.
//! In the copy only code is left, and every bracket is a bracket: the helpers
//! here need no context and can start anywhere.

use std::ops::Range;

use super::lex::work::{charge, exhausted, walk};
use super::lex::{
    JsScan, SlashScanContext, interpolation_started, is_line_or_block_comment, string_end,
    take_ident, type_args_end,
};

/// A JS/TS source file.
pub(crate) struct JsFile<'a> {
    pub(crate) source: &'a str,
    /// `source` with comments and literals blanked, at the same offsets. The
    /// `${…}` of a template is kept as `(…)`, and a division as `%`, so that
    /// no `/` is left to be taken for a regular expression.
    pub(crate) scan: String,
    /// A top-level `await` is directly followed by `/`. Without knowing
    /// whether this is a module or a script that slash is ambiguous, so code
    /// after it may have been taken for text.
    pub(crate) ambiguous_top_level_await_slash: bool,
    /// A `/` in regex position was never closed on its line.
    pub(crate) unclosed_regex: bool,
}

impl<'a> JsFile<'a> {
    pub(crate) fn new(source: &'a str) -> Self {
        let mut buf = source.as_bytes().to_vec();
        let mut scan = JsScan::new();
        let mut slash_ctx = SlashScanContext::statement();
        while scan.i < source.len() {
            let start = scan.i;
            let in_template = scan.in_template_static() || buf[start] == b'`';
            if scan.skip_inert_with_context(source, &mut slash_ctx) {
                blank(&mut buf[start..scan.i]);
                if in_template && interpolation_started(source, scan.i) {
                    buf[scan.i - 1] = b'(';
                }
                continue;
            }
            match buf[start] {
                b'/' if !is_line_or_block_comment(source, start) => {
                    scan.bump_with_context(source, &mut slash_ctx);
                    if scan.i > start + 1 {
                        blank(&mut buf[start..scan.i]);
                    } else {
                        buf[start] = b'%';
                    }
                }
                b'}' => {
                    scan.bump_with_context(source, &mut slash_ctx);
                    if scan.in_template_static() {
                        buf[start] = b')';
                    }
                }
                _ => scan.bump_word_with_context(source, source.len(), &mut slash_ctx),
            }
        }
        Self {
            source,
            scan: String::from_utf8(buf).expect("literals and comments are whole characters"),
            ambiguous_top_level_await_slash: slash_ctx.saw_ambiguous_top_level_await_slash(),
            unclosed_regex: slash_ctx.saw_unclosed_regex(),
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

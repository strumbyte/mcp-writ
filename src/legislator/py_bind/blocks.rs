//! Logical lines and indentation blocks of a Python source.
//!
//! Everything here works on the masked copy, whose byte offsets match the
//! original: brackets in strings cannot change nesting, and text inside a
//! triple-quoted string cannot look like code.

use std::ops::Range;

use super::is_ident_byte;
use super::strings::mask_strings_and_comments;

/// One statement line, joined across brackets and `\` continuations.
#[derive(Debug, Clone)]
pub(super) struct LogicalLine {
    /// First byte of code through the end (excluding the newline).
    pub(super) range: Range<usize>,
    /// Offset of the physical line it starts on.
    line_start: usize,
    pub(super) indent: usize,
    /// Inside a `def` or `class`; an `if` or `try` does not count.
    pub(super) nested: bool,
    /// Where the simple statements start: after the `:` of a compound one.
    pub(super) header_end: usize,
    /// Has a `;` outside brackets.
    semicolon: bool,
    /// The first `=` after the header that assigns.
    equals: Option<usize>,
    /// More than one `=` of the line assigns.
    pub(super) chained: bool,
}

impl LogicalLine {
    /// The simple statements: `if x: a = 1; b = 2` holds two.
    pub(super) fn statements(&self, scan: &str) -> impl Iterator<Item = Range<usize>> {
        let text = &scan[..self.range.end];
        let semicolon = self.semicolon;
        let mut from = self.header_end;
        std::iter::from_fn(move || {
            while from < text.len() {
                let end = if semicolon {
                    find_at_depth0(text, from, |b, i| b[i] == b';')
                } else {
                    text.len()
                };
                let start = skip_blank(text, from).min(end);
                from = end + 1;
                if start < end {
                    return Some(start..end);
                }
            }
            None
        })
    }

    /// The first `=` that assigns in one of the line's statements.
    pub(super) fn assigns_at(&self, scan: &str, statement: &Range<usize>) -> Option<usize> {
        let first = self.equals?;
        if first >= statement.end {
            return None;
        }
        if first >= statement.start {
            return Some(first);
        }
        let at = find_at_depth0(&scan[..statement.end], statement.start, is_assign_eq);
        (scan.as_bytes()[..statement.end].get(at) == Some(&b'=')).then_some(at)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BlockKind {
    Def,
    Class,
}

#[derive(Debug, Clone)]
pub(super) struct Block {
    pub(super) kind: BlockKind,
    pub(super) name: Range<usize>,
    /// Index of the header in [`PyFile::lines`].
    pub(super) line: usize,
    pub(super) indent: usize,
    /// Inside another `def` or `class`.
    pub(super) nested: bool,
    /// Parameter list (or base-class list), without the parentheses.
    pub(super) params: Range<usize>,
    /// Text after the header's `:` up to the next line at the same or a
    /// shallower indentation.
    pub(super) body: Range<usize>,
}

/// A source file, its masked copy, and its structure. Everything the analysis
/// needs refers to it by byte range, so it is read once.
pub(crate) struct PyFile<'a> {
    pub(crate) source: &'a str,
    /// `source` with strings and comments blanked, at the same offsets.
    pub(crate) scan: String,
    pub(super) lines: Vec<LogicalLine>,
    pub(super) blocks: Vec<Block>,
}

impl<'a> PyFile<'a> {
    pub(crate) fn parse(source: &'a str) -> Self {
        let scan = mask_strings_and_comments(source);
        let mut lines = logical_lines(source, &scan);
        let blocks = blocks(&scan, &mut lines);
        Self {
            source,
            scan,
            lines,
            blocks,
        }
    }

    pub(super) fn line_text(&self, idx: usize) -> &str {
        &self.scan[self.lines[idx].range.clone()]
    }

    pub(super) fn name(&self, block: &Block) -> &str {
        &self.scan[block.name.clone()]
    }

    /// Start of the first decorator of the block, or of the block itself.
    pub(super) fn header_start(&self, block: &Block) -> usize {
        let mut first = block.line;
        while first > 0 && self.line_text(first - 1).starts_with('@') {
            first -= 1;
        }
        self.lines[first].range.start
    }

    /// The logical lines in `range`; the first and last may be cut short.
    pub(super) fn lines_in(&self, range: Range<usize>) -> impl Iterator<Item = LogicalLine> {
        let first = self.lines.partition_point(|l| l.range.end <= range.start);
        self.lines[first..]
            .iter()
            .take_while(move |l| l.range.start < range.end)
            .filter_map(move |l| {
                let end = l.range.end.min(range.end);
                let start = skip_blank(&self.scan, l.range.start.max(range.start));
                (start < end).then(|| LogicalLine {
                    range: start..end,
                    header_end: l.header_end.max(start),
                    ..l.clone()
                })
            })
    }
}

/// Identifier (or number-free word) starting at `at`, with its end offset.
/// Outside strings Python has no other use for non-ASCII characters.
pub(super) fn word_at(s: &str, at: usize) -> Option<(&str, usize)> {
    let rest = s.as_bytes().get(at..)?;
    if !is_ident_byte(*rest.first()?) || rest[0].is_ascii_digit() {
        return None;
    }
    let len = rest
        .iter()
        .position(|&b| !is_ident_byte(b))
        .unwrap_or(rest.len());
    Some((&s[at..at + len], at + len))
}

/// Skip blanks inside one logical line, including `\` continuations.
pub(super) fn skip_blank(s: &str, mut i: usize) -> usize {
    let bytes = s.as_bytes();
    while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'\\') {
        i += 1;
    }
    i
}

/// First byte at bracket depth 0 in `s[from..]` for which `want` holds, or the
/// first closer that ends the enclosing bracket.
pub(super) fn find_at_depth0(s: &str, from: usize, want: impl Fn(&[u8], usize) -> bool) -> usize {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut i = from;
    while i < bytes.len() {
        if depth == 0 && want(bytes, i) {
            return i;
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                if depth == 0 {
                    return i;
                }
                depth -= 1;
            }
            _ => {}
        }
        i += 1;
    }
    bytes.len()
}

/// Split `range` of `s` at top-level commas.
pub(super) fn split_args(s: &str, range: Range<usize>) -> Vec<Range<usize>> {
    let text = &s[..range.end];
    let mut out = Vec::new();
    let mut start = range.start;
    loop {
        let end = find_at_depth0(text, start, |b, i| b[i] == b',');
        out.push(start..end);
        if text.as_bytes().get(end) != Some(&b',') {
            return out;
        }
        start = end + 1;
    }
}

/// `=` that assigns — not `==`, `<=`, `>=`, `!=`, or `:=`.
pub(super) fn is_assign_eq(b: &[u8], i: usize) -> bool {
    b[i] == b'='
        && b.get(i + 1) != Some(&b'=')
        && !matches!(
            i.checked_sub(1).map(|p| b[p]),
            Some(b'=' | b'<' | b'>' | b'!' | b':')
        )
}

fn logical_lines(source: &str, scan: &str) -> Vec<LogicalLine> {
    let bytes = scan.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let line_start = i;
        // A blanked docstring is one long run of blanks.
        while bytes[i..].starts_with(&[b' '; 32]) {
            i += 32;
        }
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\x0c' | b'\r') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'\n' {
            i += 1;
            continue;
        }
        let start = i;
        // A leading string literal is blank in `scan` but not indentation.
        let indent = source.as_bytes()[line_start..start]
            .iter()
            .take_while(|b| b.is_ascii_whitespace())
            .count();
        let (mut semicolon, mut chained, mut colon, mut equals) = (false, false, None, None);
        let mut depth = 0usize;
        loop {
            // Most bytes are of no interest here; in brackets, only these are.
            let bracket = |b: &u8| matches!(b, b'(' | b')' | b'[' | b']' | b'{' | b'}');
            let ends_part = |b: &u8| bracket(b) || matches!(b, b'\n' | b'\\' | b'=' | b':' | b';');
            let mut rest = bytes[i..].iter();
            let next = if depth > 0 {
                rest.position(bracket)
            } else {
                rest.position(ends_part)
            };
            i += next.unwrap_or(bytes.len() - i);
            if i >= bytes.len() {
                break;
            }
            match bytes[i] {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                b';' => semicolon = true,
                b':' if colon.is_none() && bytes.get(i + 1) != Some(&b'=') => {
                    colon = Some(i);
                }
                b'=' if is_assign_eq(bytes, i) => {
                    chained |= equals.is_some();
                    equals = equals.or(Some(i));
                }
                b'\\' if bytes.get(i + 1) == Some(&b'\n') => i += 1,
                b'\\' if bytes.get(i + 1..i + 3) == Some(b"\r\n") => i += 2,
                b'\n' => break,
                _ => {}
            }
            i += 1;
        }
        let end = i.min(bytes.len());
        // Without a `:`, `match = 1` and friends: a keyword used as a name.
        let header_end = match colon {
            Some(colon) if is_compound(&scan[start..end]) => colon + 1,
            _ => start,
        };
        if equals.is_some_and(|at| at < header_end) {
            let at = find_at_depth0(&scan[..end], header_end, is_assign_eq);
            equals = (at < end && bytes[at] == b'=').then_some(at);
        }
        out.push(LogicalLine {
            range: start..end,
            line_start,
            indent,
            nested: false,
            header_end,
            semicolon,
            equals,
            chained,
        });
        i = end + 1;
    }
    out
}

fn is_compound(line: &str) -> bool {
    word_at(line, 0).is_some_and(|(word, _)| {
        matches!(
            word,
            "async"
                | "case"
                | "class"
                | "def"
                | "elif"
                | "else"
                | "except"
                | "finally"
                | "for"
                | "if"
                | "match"
                | "try"
                | "while"
                | "with"
        )
    })
}

/// `(kind, name, end of name)` when `text` starts a `def` or `class`.
pub(super) fn block_head(text: &str) -> Option<(BlockKind, &str, usize)> {
    let (mut word, mut end) = word_at(text, 0)?;
    if word == "async" {
        (word, end) = word_at(text, skip_blank(text, end))?;
    }
    let kind = match word {
        "def" => BlockKind::Def,
        "class" => BlockKind::Class,
        _ => return None,
    };
    let (name, name_end) = word_at(text, skip_blank(text, end))?;
    Some((kind, name, name_end))
}

/// Offset of the parameter (or base-class) list's `(` or, without one, of what
/// follows the name and its type parameters.
pub(super) fn params_open(text: &str, name_end: usize) -> usize {
    let at = skip_blank(text, name_end);
    if text.as_bytes().get(at) == Some(&b'[') {
        // PEP 695 type parameters.
        return skip_blank(text, find_at_depth0(text, at + 1, |_, _| false) + 1);
    }
    at
}

fn blocks(scan: &str, lines: &mut [LogicalLine]) -> Vec<Block> {
    let mut out: Vec<Block> = Vec::new();
    let mut open: Vec<usize> = Vec::new();
    for (idx, line) in lines.iter_mut().enumerate() {
        while let Some(&top) = open.last() {
            if out[top].indent < line.indent {
                break;
            }
            out[top].body.end = line.line_start;
            open.pop();
        }
        line.nested = !open.is_empty();
        let base = line.range.start;
        let text = &scan[line.range.clone()];
        let Some((kind, name, name_end)) = block_head(text) else {
            continue;
        };
        let at = params_open(text, name_end);
        let mut params = at..at;
        if text.as_bytes().get(at) == Some(&b'(') {
            let close = find_at_depth0(text, at + 1, |_, _| false);
            params = at + 1..close;
        }
        if line.header_end < base + at {
            // Not a complete header — leave the name undefined so a handler
            // that needs it stays unproven.
            continue;
        }
        open.push(out.len());
        out.push(Block {
            kind,
            name: base + name_end - name.len()..base + name_end,
            line: idx,
            indent: line.indent,
            nested: line.nested,
            params: base + params.start..base + params.end,
            // An unclosed block runs to end of file.
            body: line.header_end..scan.len(),
        });
    }
    out
}

//! Logical lines and indentation blocks of a Python source.
//!
//! Everything here works on the masked copy from
//! [`strip_py_strings_and_comments`], whose byte offsets match the original:
//! brackets in strings cannot change nesting, and text inside a triple-quoted
//! string cannot look like code.

use std::ops::Range;

use super::strings::strip_py_strings_and_comments;

/// One statement line, joined across brackets and `\` continuations.
#[derive(Debug, Clone)]
pub(super) struct LogicalLine {
    /// First non-blank byte through the end (excluding the newline).
    pub(super) range: Range<usize>,
    pub(super) indent: usize,
    /// Inside a `def` or `class`; an `if` or `try` does not count.
    pub(super) nested: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BlockKind {
    Def,
    Class,
}

#[derive(Debug, Clone)]
pub(super) struct Block {
    pub(super) kind: BlockKind,
    pub(super) name: String,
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

pub(super) struct PyFile {
    pub(super) scan: String,
    pub(super) lines: Vec<LogicalLine>,
    pub(super) blocks: Vec<Block>,
}

impl PyFile {
    pub(super) fn parse(source: &str) -> Self {
        let scan = strip_py_strings_and_comments(source);
        let mut lines = logical_lines(&scan);
        let blocks = blocks(&scan, &mut lines);
        Self {
            scan,
            lines,
            blocks,
        }
    }

    pub(super) fn line_text(&self, idx: usize) -> &str {
        &self.scan[self.lines[idx].range.clone()]
    }

    /// Start of the first decorator of the block, or of the block itself.
    pub(super) fn header_start(&self, block: &Block) -> usize {
        let mut first = block.line;
        while first > 0 && self.line_text(first - 1).starts_with('@') {
            first -= 1;
        }
        self.lines[first].range.start
    }
}

pub(super) fn is_word_char(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

/// Identifier (or number-free word) starting at `at`, with its end offset.
pub(super) fn word_at(s: &str, at: usize) -> Option<(&str, usize)> {
    let rest = s.get(at..)?;
    let first = rest.chars().next()?;
    if first != '_' && !first.is_alphabetic() {
        return None;
    }
    let len = rest.find(|c| !is_word_char(c)).unwrap_or(rest.len());
    Some((&rest[..len], at + len))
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

pub(super) fn logical_lines(scan: &str) -> Vec<LogicalLine> {
    let bytes = scan.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let line_start = i;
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
        let mut depth = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                b'\\' if bytes.get(i + 1) == Some(&b'\n') => i += 1,
                b'\\' if bytes.get(i + 1..i + 3) == Some(b"\r\n") => i += 2,
                b'\n' if depth == 0 => break,
                _ => {}
            }
            i += 1;
        }
        let end = i.min(bytes.len());
        out.push(LogicalLine {
            range: start..end,
            indent: start - line_start,
            nested: false,
        });
        i = end + 1;
    }
    out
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
            out[top].body.end = line.range.start - line.indent;
            open.pop();
        }
        line.nested = !open.is_empty();
        let base = line.range.start;
        let text = &scan[line.range.clone()];
        let Some((kind, name, name_end)) = block_head(text) else {
            continue;
        };
        let mut at = params_open(text, name_end);
        let mut params = at..at;
        if text.as_bytes().get(at) == Some(&b'(') {
            let close = find_at_depth0(text, at + 1, |_, _| false);
            params = at + 1..close;
            at = close + 1;
        }
        let colon = find_at_depth0(text, at.min(text.len()), |b, i| b[i] == b':');
        if text.as_bytes().get(colon) != Some(&b':') {
            // Not a complete header — leave the name undefined so a handler
            // that needs it stays unproven.
            continue;
        }
        open.push(out.len());
        out.push(Block {
            kind,
            name: name.to_string(),
            line: idx,
            indent: line.indent,
            nested: line.nested,
            params: base + params.start..base + params.end,
            // An unclosed block runs to end of file.
            body: base + colon + 1..scan.len(),
        });
    }
    out
}

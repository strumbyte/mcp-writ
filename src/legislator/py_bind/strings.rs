//! Masking of string literals and comments.

use super::is_ident_byte;

/// How deep f-strings and their `{expr}` fields may nest. Past it an f-string
/// is masked whole, so deep nesting cannot exhaust the stack and string text
/// never reads as code.
pub(super) const MAX_PY_STRING_NEST: usize = 64;

/// Copy of `source` with string literals and comments replaced by blanks, at
/// unchanged offsets. The `{expr}` fields of f-strings and t-strings stay:
/// they are code.
pub(super) fn mask_strings_and_comments(source: &str) -> String {
    let mut masked = source.as_bytes().to_vec();
    mask_code(source.as_bytes(), &mut masked, 0, None);
    // Only whole literals and comments were replaced, byte by byte.
    String::from_utf8(masked).unwrap_or_default()
}

/// Line breaks go too: a statement does not end inside a literal.
fn blank(out: &mut [u8], from: usize, to: usize) {
    out[from..to].fill(b' ');
}

/// Mask from `i` to the end of the file or, inside an f-string field nested
/// `field` deep, to just past the `}` or format-spec `:` that ends its
/// expression.
fn mask_code(src: &[u8], out: &mut [u8], mut i: usize, field: Option<usize>) -> usize {
    let mut depth = 0usize;
    // Most bytes are of no interest here; outside a field, brackets are not.
    let starts_text = |b: &u8| matches!(b, b'#' | b'"' | b'\'');
    let ends_field = |b: &u8| {
        starts_text(b) || matches!(b, b'(' | b')' | b'[' | b']' | b'{' | b'}' | b':' | b'!')
    };
    loop {
        let mut rest = src[i..].iter();
        let next = match field {
            None => rest.position(starts_text),
            Some(_) => rest.position(ends_field),
        };
        i += next.unwrap_or(src.len() - i);
        if i == src.len() {
            return i;
        }
        match src[i] {
            b'#' => {
                let end = line_end(src, i);
                blank(out, i, end);
                i = end;
                continue;
            }
            b'"' | b'\'' => {
                i = mask_literal(src, out, i, field.unwrap_or(0));
                continue;
            }
            b'(' | b'[' | b'{' => depth += 1,
            b'}' | b':' if depth == 0 => return i + 1,
            // `!r`: a conversion, not a name.
            b'!' if depth == 0 && src.get(i + 1) != Some(&b'=') => {
                let end = (i + 2).min(src.len());
                if src[i..end].is_ascii() {
                    blank(out, i, end);
                }
            }
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
}

fn line_end(src: &[u8], from: usize) -> usize {
    src[from..]
        .iter()
        .position(|&b| b == b'\n')
        .map_or(src.len(), |n| from + n)
}

#[derive(Clone, Copy)]
struct Literal {
    quote: u8,
    triple: bool,
    raw: bool,
}

/// Mask the literal whose opening quote is at `quote_at`, prefix included.
/// Returns the offset past it.
fn mask_literal(src: &[u8], out: &mut [u8], quote_at: usize, nest: usize) -> usize {
    let prefix_len = src[..quote_at]
        .iter()
        .rev()
        .take_while(|&&b| is_ident_byte(b))
        .take(3)
        .count();
    let prefix = &src[quote_at - prefix_len..quote_at];
    let has = |c: u8| prefix.iter().any(|b| b.eq_ignore_ascii_case(&c));
    // `r`, `b`, `u`, `f`, `t`, and `r` with one of `b`, `f`, `t`.
    let known = match prefix.len() {
        0 => true,
        1 => has(b'r') || has(b'b') || has(b'u') || has(b'f') || has(b't'),
        2 => has(b'r') && (has(b'b') || has(b'f') || has(b't')),
        _ => false,
    };
    let quote = src[quote_at];
    let literal = Literal {
        quote,
        triple: src.get(quote_at + 1..quote_at + 3) == Some(&[quote, quote]),
        raw: known && has(b'r'),
    };
    let formatted = known && (has(b'f') || has(b't')) && nest < MAX_PY_STRING_NEST;
    let mut from = if known {
        quote_at - prefix_len
    } else {
        quote_at
    };
    let mut i = quote_at + if literal.triple { 3 } else { 1 };
    // Format specs the text is inside of: `{x:{width}}`.
    let mut specs = 0usize;
    loop {
        let end = text_end(src, i, literal, formatted, specs > 0);
        blank(out, from, end.at);
        match end.stop {
            Stop::Closed => return end.at,
            Stop::Field => {
                i = mask_code(src, out, end.at + 1, Some(nest + 1));
                if src[i - 1] == b':' {
                    specs += 1;
                }
            }
            Stop::SpecEnd => {
                specs -= 1;
                i = end.at + 1;
            }
        }
        from = i;
    }
}

enum Stop {
    /// Past the closing quote, or where an unclosed literal ends.
    Closed,
    /// At the `{` of a replacement field.
    Field,
    /// At the `}` that ends a field's format spec.
    SpecEnd,
}

struct TextEnd {
    at: usize,
    stop: Stop,
}

/// Where the literal text starting at `i` ends.
fn text_end(src: &[u8], mut i: usize, lit: Literal, formatted: bool, in_spec: bool) -> TextEnd {
    let at = |at: usize, stop: Stop| TextEnd { at, stop };
    while let Some(&b) = src.get(i) {
        match b {
            b'\\' => {
                let next = src.get(i + 1);
                if formatted && next == Some(&b'{') {
                    // A lone backslash; the field after it is code.
                    i += 1;
                } else if formatted && !lit.raw && src[i..].starts_with(b"\\N{") {
                    i += src[i..].iter().position(|&b| b == b'}').unwrap_or(1) + 1;
                } else {
                    i += 1 + usize::from(next.is_some());
                }
            }
            b'{' if formatted => {
                if in_spec || src.get(i + 1) != Some(&b'{') {
                    return at(i, Stop::Field);
                }
                i += 2;
            }
            b'}' if in_spec => return at(i, Stop::SpecEnd),
            b'\n' if !lit.triple => return at(i, Stop::Closed),
            _ if b == lit.quote => {
                if !lit.triple {
                    return at(i + 1, Stop::Closed);
                }
                if src.get(i + 1..i + 3) == Some(&[b, b]) {
                    return at(i + 3, Stop::Closed);
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    at(src.len(), Stop::Closed)
}

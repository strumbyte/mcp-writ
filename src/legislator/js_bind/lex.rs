//! Lexical pieces of JS/TS, shared by the binder and the name reader.

pub(super) mod work;
use work::{charge, walk};

/// Spend `bytes` of scan work from a byte budget; returns false once the
/// budget is gone. Every forward scan charges the span it walks, not just the
/// length of its input, because overlapping scans multiply work quadratically.
/// Once the budget is gone the analysis is unproven.
pub(crate) fn spend_scan_work(work_left: &mut u64, bytes: usize) -> bool {
    let bytes = bytes as u64;
    if *work_left < bytes {
        *work_left = 0;
        return false;
    }
    *work_left -= bytes;
    true
}

/// End of the `<…>` type-argument or type-parameter list opening at `at`.
/// The look-ahead is bounded, so a run of `<` cannot make callers quadratic;
/// a comparison or an over-long list is `None`.
pub(super) fn type_args_end(source: &str, at: usize) -> Option<usize> {
    const MAX_TYPE_ARGS_BYTES: usize = 1024;
    let bytes = source.as_bytes();
    if bytes.get(at) != Some(&b'<') {
        return None;
    }
    let mut angle = 0usize;
    let mut other = 0usize;
    for i in at..bytes.len().min(at + MAX_TYPE_ARGS_BYTES) {
        charge(1);
        match bytes[i] {
            b'<' => angle += 1,
            // `=>` inside a function type is not a closer.
            b'>' if bytes[i - 1] == b'=' => {}
            b'>' => {
                angle -= 1;
                if angle == 0 {
                    return (other == 0).then_some(i + 1);
                }
            }
            b'(' | b'[' | b'{' => other += 1,
            b')' | b']' | b'}' => other = other.checked_sub(1)?,
            b';' if other == 0 => return None,
            _ => {}
        }
    }
    None
}

/// End of the regex literal opening at `start`, or `Err` with the end of the
/// line when no `/` closes it there.
pub(super) fn regex_end(source: &str, start: usize) -> Result<usize, usize> {
    let bytes = source.as_bytes();
    let mut i = start + 1;
    let mut escaped = false;
    let mut clazz = false;
    while i < bytes.len() {
        let c = bytes[i];
        if matches!(c, b'\n' | b'\r') {
            // A regex literal cannot span lines, escaped or not.
            break;
        }
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if c == b'\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if c == b'[' {
            clazz = true;
        } else if c == b']' {
            clazz = false;
        } else if c == b'/' && !clazz {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            return Ok(i);
        }
        i += 1;
    }
    Err(i)
}

pub(super) fn skip_ws_and_comments(source: &str, i: usize) -> usize {
    walk(source, i, || ws_and_comments_end(source, i))
}

/// Where the line at `i` ends, by any of the four line breaks of JavaScript.
pub(super) fn line_end(source: &str, i: usize) -> usize {
    source[i..]
        .find(['\n', '\r', '\u{2028}', '\u{2029}'])
        .map_or(source.len(), |len| i + len)
}

pub(super) fn ws_and_comments_end(source: &str, mut i: usize) -> usize {
    let bytes = source.as_bytes();
    while i < bytes.len() {
        let rest = &source[i..];
        i += match bytes[i] {
            b if b.is_ascii_whitespace() => 1,
            b'/' if rest.starts_with("//") => line_end(rest, 0),
            b'/' if rest.starts_with("/*") => {
                rest[2..].find("*/").map_or(rest.len(), |len| len + 4)
            }
            b if !b.is_ascii() => match rest.chars().next() {
                Some(c) if c.is_whitespace() || c == '\u{feff}' => c.len_utf8(),
                _ => return i,
            },
            _ => return i,
        };
    }
    i
}

/// End of the run of name characters at `start`, or of the one other
/// character there.
pub(super) fn word_end(source: &str, start: usize) -> usize {
    let rest = &source[start..];
    let ascii = rest.bytes().position(|b| !is_ident_byte(b));
    let Some(len) = ascii.filter(|&len| !rest.as_bytes()[len].is_ascii()) else {
        return start + ascii.unwrap_or(rest.len());
    };
    rest.char_indices()
        .find(|&(at, c)| at >= len.max(1) && !is_ident_continue_char(c))
        .map_or(source.len(), |(at, _)| start + at)
}

pub(super) fn take_ident(source: &str, start: usize) -> Option<(&str, usize)> {
    if start >= source.len() {
        return None;
    }
    let c = source.get(start..)?.chars().next()?;
    if !is_ident_start(c) {
        return None;
    }
    Some(read_ident(source, start))
}

/// End of the quoted literal at `start`; `None` if there is none or nothing
/// closes it on its line.
pub(super) fn string_end(source: &str, start: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let quote = *bytes.get(start)?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let mut i = start + 1;
    while i < bytes.len() && !matches!(bytes[i], b'\n' | b'\r') && bytes[i] != quote {
        // An escaped line break continues the literal.
        i += match &bytes[i..] {
            [b'\\', b'\r', b'\n', ..] => 3,
            [b'\\', ..] => 2,
            _ => 1,
        };
    }
    charge(i - start);
    (bytes.get(i) == Some(&quote)).then_some(i + 1)
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

pub(super) fn is_ident_continue_char(c: char) -> bool {
    c == '$'
        || c == '_'
        || c == '\u{200c}'
        || c == '\u{200d}'
        || unicode_id_start::is_id_start(c)
        || unicode_id_start::is_id_continue(c)
}

/// Where the template text at `i` ends: past its closing backtick, or past
/// the `${` of an interpolation.
pub(super) fn template_text_end(src: &str, mut i: usize) -> usize {
    let bytes = src.as_bytes();
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 1,
            b'`' => return i + 1,
            b'$' if bytes.get(i + 1) == Some(&b'{') => return i + 2,
            _ => {}
        }
        i += 1;
    }
    src.len()
}

pub(super) fn is_ident_start(c: char) -> bool {
    c == '_' || c == '$' || unicode_id_start::is_id_start(c)
}

pub(crate) fn read_ident(src: &str, start: usize) -> (&str, usize) {
    let mut end = start;
    for (idx, c) in src[start..].char_indices() {
        if idx == 0 {
            if !is_ident_start(c) {
                return ("", start + 1);
            }
            end = start + c.len_utf8();
            continue;
        }
        if is_ident_continue_char(c) {
            end = start + idx + c.len_utf8();
        } else {
            break;
        }
    }
    (&src[start..end], end)
}

#[cfg(test)]
mod tests;

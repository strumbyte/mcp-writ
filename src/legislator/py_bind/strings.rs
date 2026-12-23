use super::{is_ident_byte, is_ident_start};

/// Shared bound on the `f-string ↔ {expr}` mutual recursion — deeply
/// nested f-strings must not exhaust the host stack. Past the bound an
/// f-string's `{expr}` can no longer be scanned without recursion, so
/// the whole literal blanks (plain literals mask at any depth): the
/// walk degrades coverage, never correctness — string text never emits
/// as visible code.
pub(super) const MAX_PY_STRING_NEST: usize = 64;

/// Replace string literals and comments with spaces so scanners ignore them.
///
/// f-string / fr-string literal text is blanked, but `{...}` replacement
/// expressions are kept so sinks inside interpolations stay visible.
pub(crate) fn strip_py_strings_and_comments(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    mask_py_code(source, 0, source.len(), &mut out, false, 0);
    out
}

fn mask_py_code(
    src: &str,
    mut i: usize,
    end: usize,
    out: &mut String,
    until_rbrace: bool,
    nest: usize,
) -> usize {
    let bytes = src.as_bytes();
    let mut depth = if until_rbrace { 1 } else { 0 };
    while i < end {
        if until_rbrace && depth == 0 {
            return i;
        }
        if bytes[i] == b'#' {
            i = blank_py_comment(src, i, out);
            continue;
        }
        if let Some(kind) = py_string_kind_at(src, i) {
            // Only the f-string ↔ `{expr}` descent is depth-bounded;
            // a plain literal still masks at the bound. An f-string at
            // the bound blanks whole — its `{expr}` cannot be scanned
            // without recursion, and emitting the bytes would let
            // string text read as code.
            if kind.is_fstring && nest < MAX_PY_STRING_NEST {
                i = mask_py_fstring(src, kind, out, nest);
            } else {
                i = blank_py_quoted(src, kind, out);
            }
            continue;
        }
        let c = src[i..].chars().next().unwrap_or('\0');
        if until_rbrace {
            if c == '{' {
                depth += 1;
            } else if c == '}' {
                depth -= 1;
                out.push('}');
                i += 1;
                if depth == 0 {
                    return i;
                }
                continue;
            }
        }
        out.push(c);
        i += c.len_utf8();
    }
    i
}

pub(crate) struct PyStringKind {
    pub(crate) prefix_at: usize,
    pub(crate) quote_at: usize,
    pub(crate) quote: u8,
    pub(crate) triple: bool,
    pub(crate) is_fstring: bool,
}

impl PyStringKind {
    pub(crate) fn body_start(&self) -> usize {
        if self.triple {
            self.quote_at + 3
        } else {
            self.quote_at + 1
        }
    }
}

pub(crate) fn py_string_kind_at(src: &str, i: usize) -> Option<PyStringKind> {
    let bytes = src.as_bytes();
    if i >= bytes.len() {
        return None;
    }
    let ident_start = i == 0 || !is_ident_byte(bytes[i - 1]);
    let (quote_at, is_fstring) = if ident_start && is_ident_start(bytes[i] as char) {
        let mut j = i;
        while j < bytes.len() && is_ident_byte(bytes[j]) {
            j += 1;
        }
        let prefix = &src[i..j];
        if !is_py_string_prefix(prefix) {
            return quote_kind_at(src, i, false);
        }
        if bytes.get(j) != Some(&b'"') && bytes.get(j) != Some(&b'\'') {
            return None;
        }
        (j, is_py_fstring_prefix(prefix))
    } else {
        return quote_kind_at(src, i, false);
    };
    quote_kind_from(src, i, quote_at, is_fstring)
}

fn quote_kind_at(src: &str, i: usize, is_fstring: bool) -> Option<PyStringKind> {
    quote_kind_from(src, i, i, is_fstring)
}

fn quote_kind_from(
    src: &str,
    prefix_at: usize,
    quote_at: usize,
    is_fstring: bool,
) -> Option<PyStringKind> {
    let bytes = src.as_bytes();
    let quote = *bytes.get(quote_at)?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let triple =
        quote_at + 2 < bytes.len() && bytes[quote_at + 1] == quote && bytes[quote_at + 2] == quote;
    Some(PyStringKind {
        prefix_at,
        quote_at,
        quote,
        triple,
        is_fstring,
    })
}

pub(crate) fn is_py_string_prefix(prefix: &str) -> bool {
    matches!(
        prefix.to_ascii_lowercase().as_str(),
        "r" | "u" | "f" | "b" | "fr" | "rf" | "br" | "rb"
    )
}

pub(crate) fn is_py_fstring_prefix(prefix: &str) -> bool {
    let lower = prefix.to_ascii_lowercase();
    lower.contains('f') && !lower.contains('b')
}

fn blank_py_comment(src: &str, start: usize, out: &mut String) -> usize {
    let bytes = src.as_bytes();
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            out.push('\n');
            return i + 1;
        }
        out.push(' ');
        i += 1;
    }
    i
}

fn emit_spaces(out: &mut String, src: &str, from: usize, to: usize) {
    let bytes = src.as_bytes();
    let to = to.min(bytes.len());
    let from = from.min(to);
    for &b in &bytes[from..to] {
        out.push(if b == b'\n' { '\n' } else { ' ' });
    }
}

fn blank_py_quoted(src: &str, kind: PyStringKind, out: &mut String) -> usize {
    emit_spaces(out, src, kind.prefix_at, kind.quote_at);
    let end = skip_py_quoted_end(src, kind.quote_at, kind.quote, kind.triple);
    emit_spaces(out, src, kind.quote_at, end);
    end
}

pub(crate) fn skip_py_quoted_end(src: &str, quote_at: usize, quote: u8, triple: bool) -> usize {
    let bytes = src.as_bytes();
    let mut i = if triple { quote_at + 3 } else { quote_at + 1 };
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 1;
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        if triple {
            if i + 2 < bytes.len()
                && bytes[i] == quote
                && bytes[i + 1] == quote
                && bytes[i + 2] == quote
            {
                return i + 3;
            }
            i += 1;
        } else if bytes[i] == quote {
            return i + 1;
        } else if bytes[i] == b'\n' {
            return i;
        } else {
            i += 1;
        }
    }
    bytes.len()
}

/// Skip f-string literal text. If `stop_at_interp`, return at `{` so the caller
/// can scan the replacement expression. `{{` is literal.
pub(crate) fn skip_fstring_static(
    src: &str,
    start: usize,
    quote: u8,
    triple: bool,
    stop_at_interp: bool,
) -> usize {
    let bytes = src.as_bytes();
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 1;
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'{' && bytes.get(i + 1) == Some(&b'{') {
            i += 2;
            continue;
        }
        if bytes[i] == b'}' && bytes.get(i + 1) == Some(&b'}') {
            i += 2;
            continue;
        }
        if stop_at_interp && bytes[i] == b'{' {
            return i;
        }
        if triple {
            if i + 2 < bytes.len()
                && bytes[i] == quote
                && bytes[i + 1] == quote
                && bytes[i + 2] == quote
            {
                return i + 3;
            }
            i += 1;
        } else if bytes[i] == quote {
            return i + 1;
        } else if bytes[i] == b'\n' {
            return i;
        } else {
            i += 1;
        }
    }
    bytes.len()
}

fn mask_py_fstring(src: &str, kind: PyStringKind, out: &mut String, nest: usize) -> usize {
    emit_spaces(out, src, kind.prefix_at, kind.quote_at);
    emit_spaces(out, src, kind.quote_at, kind.body_start());
    let mut i = kind.body_start();
    loop {
        let n = skip_fstring_static(src, i, kind.quote, kind.triple, true);
        emit_spaces(out, src, i, n);
        if src.as_bytes().get(n) == Some(&b'{') {
            out.push('{');
            i = mask_py_code(src, n + 1, src.len(), out, true, nest + 1);
            continue;
        }
        return n;
    }
}

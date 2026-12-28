//! Shared JS/TS scanners used by child_process detection and the binder.

use crate::legislator::source_bind::FunctionFlavor;

mod context;
pub(super) mod work;
pub(super) use context::SlashScanContext;
use work::{charge, exhausted, search, walk};

/// Spend `bytes` of scan work from a byte budget; returns false once
/// the budget is gone. Every forward scan in the analyzers charges the
/// span it walks — not just its input length — because overlapping
/// scans otherwise multiply work quadratically without any per-input
/// charge ever seeing it (a `.bind(cp.exec)` chain of depth N is
/// re-walked at each of its N positions). Once the budget is exhausted
/// the caller must treat the analysis as unproven and fail closed.
pub(crate) fn spend_scan_work(work_left: &mut u64, bytes: usize) -> bool {
    let bytes = bytes as u64;
    if *work_left < bytes {
        *work_left = 0;
        return false;
    }
    *work_left -= bytes;
    true
}

/// Advance past whitespace, comments, and quoted strings.
///
/// Template literals skip static text only. A `${` interpolation is left at the
/// expression so callers can scan it as JavaScript.
pub(super) fn skip_inert_js(source: &str, i: usize) -> usize {
    let after_ws = skip_ws_and_comments(source, i);
    if after_ws > i {
        return after_ws;
    }
    let Some(b) = source.as_bytes().get(i).copied() else {
        return i;
    };
    match b {
        b'"' | b'\'' => take_string(source, i)
            .map(|(_, end)| end)
            .unwrap_or_else(|| next_index(source, i)),
        b'`' => skip_template(source, i, true),
        _ => i,
    }
}

/// Code cursor that resumes template-static text after `${...}` interpolations.
pub(super) struct JsScan {
    pub i: usize,
    /// Brace-depth of the current `${` interpolation per nested template.
    /// `0` means the cursor is in that template's static text.
    frames: Vec<i32>,
}

impl JsScan {
    pub(super) fn new() -> Self {
        Self {
            i: 0,
            frames: Vec::new(),
        }
    }

    fn in_template_static(&self) -> bool {
        self.frames.last() == Some(&0)
    }

    /// Skip comments, strings, and template-static text. Returns true if `i` moved.
    pub(super) fn skip_inert(&mut self, source: &str) -> bool {
        let start = self.i;
        if self.in_template_static() {
            let n = skip_template(source, self.i, false);
            if interpolation_started(source, n) {
                if let Some(depth) = self.frames.last_mut() {
                    *depth = 1;
                }
            } else {
                self.frames.pop();
            }
            self.i = n;
            return n > start;
        }

        let n = skip_inert_js(source, self.i);
        if n > start {
            if source.as_bytes().get(start) == Some(&b'`') && interpolation_started(source, n) {
                self.frames.push(1);
            }
            self.i = n;
            return true;
        }
        false
    }

    pub(super) fn skip_inert_with_context(
        &mut self,
        source: &str,
        slash_ctx: &mut SlashScanContext,
    ) -> bool {
        let start = self.i;
        let in_template_static = self.in_template_static();
        if !self.skip_inert(source) {
            return false;
        }
        if in_template_static {
            if interpolation_started(source, self.i) {
                slash_ctx.note_template_interpolation_open();
            } else {
                slash_ctx.note_inert();
            }
            return true;
        }
        let Some(&b) = source.as_bytes().get(start) else {
            return true;
        };
        if b.is_ascii_whitespace() || is_line_or_block_comment(source, start) {
            slash_ctx.note_trivia();
        } else if b == b'`' && interpolation_started(source, self.i) {
            slash_ctx.note_template_interpolation_open();
        } else {
            slash_ctx.note_inert();
        }
        true
    }

    pub(super) fn bump_with_context(&mut self, source: &str, slash_ctx: &mut SlashScanContext) {
        let Some(&b) = source.as_bytes().get(self.i) else {
            return;
        };
        if b == b'/' {
            self.i = slash_ctx.skip_regex_or_slash(source, self.i);
            return;
        }
        if b.is_ascii() {
            match b {
                b'{' => slash_ctx.note_brace_open(),
                b'}' => slash_ctx.note_brace_close(),
                _ => slash_ctx.note_byte(b),
            }
        } else if let Some(c) = source.get(self.i..).and_then(|rest| rest.chars().next()) {
            slash_ctx.note_char(c);
        }
        self.bump(source);
    }

    pub(super) fn advance_to_with_context(
        &mut self,
        source: &str,
        target: usize,
        slash_ctx: &mut SlashScanContext,
    ) {
        let target = target.min(source.len());
        while self.i < target {
            if self.skip_inert_with_context(source, slash_ctx) {
                continue;
            }
            self.bump_with_context(source, slash_ctx);
        }
    }

    pub(super) fn bump(&mut self, source: &str) {
        let Some(&b) = source.as_bytes().get(self.i) else {
            return;
        };
        if let Some(depth) = self.frames.last_mut()
            && *depth > 0
        {
            match b {
                b'{' => *depth += 1,
                b'}' => *depth -= 1,
                _ => {}
            }
        }
        self.i = next_index(source, self.i);
    }
}

fn interpolation_started(src: &str, i: usize) -> bool {
    i >= 2
        && src.is_char_boundary(i - 2)
        && src.as_bytes()[i - 2] == b'$'
        && src.as_bytes()[i - 1] == b'{'
}

pub(super) fn next_index(source: &str, i: usize) -> usize {
    source
        .get(i..)
        .and_then(|s| s.chars().next())
        .map(|c| i + c.len_utf8())
        .unwrap_or_else(|| i.saturating_add(1).min(source.len()))
}

pub(super) fn slice_at(source: &str, i: usize) -> &str {
    source.get(i..).unwrap_or("")
}

pub(super) fn skip_opening_parens(source: &str, mut i: usize) -> usize {
    loop {
        i = skip_ws_and_comments(source, i);
        if source.as_bytes().get(i) == Some(&b'(') {
            i += 1;
            continue;
        }
        return i;
    }
}

pub(super) fn skip_closing_parens(source: &str, mut i: usize) -> usize {
    loop {
        i = skip_ws_and_comments(source, i);
        if source.as_bytes().get(i) == Some(&b')') {
            i += 1;
            continue;
        }
        return i;
    }
}

pub(super) fn find_matching(source: &str, start: usize, open: char, close: char) -> Option<usize> {
    find_matching_bounded(source, start, source.len(), open, close)
}

fn find_matching_bounded(
    source: &str,
    start: usize,
    end: usize,
    open: char,
    close: char,
) -> Option<usize> {
    let source = source.get(..end).unwrap_or(source);
    if source.as_bytes().get(start) != Some(&(open as u8)) {
        return None;
    }
    search(
        source,
        start,
        || find_matching_in(source, start, open, close),
        |close| *close,
    )
}

fn find_matching_in(source: &str, start: usize, open: char, close: char) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut depth = 0i32;
    let mut i = start;
    let mut slash_ctx = SlashScanContext::default();
    while i < bytes.len() {
        if !bytes[i].is_ascii() {
            i = scan_unicode_char(source, i, &mut slash_ctx);
            continue;
        }
        if bytes[i].is_ascii_whitespace() {
            slash_ctx.note_byte(bytes[i]);
            i = skip_ws_and_comments(source, i);
            continue;
        }
        if is_line_or_block_comment(source, i) {
            i = slash_ctx.skip_regex_or_slash(source, i);
            continue;
        }
        if let Some((_, next)) = take_string(source, i) {
            slash_ctx.note_inert();
            i = next;
            continue;
        }
        if bytes[i] == b'`' {
            slash_ctx.note_inert();
            i = skip_template_literal_with_context(source, i, &slash_ctx);
            continue;
        }
        if bytes[i] == b'/' {
            i = slash_ctx.skip_regex_or_slash(source, i);
            continue;
        }
        let b = bytes[i];
        let c = b as char;
        if c == open {
            depth += 1;
        } else if c == close {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        match b {
            b'{' => slash_ctx.note_brace_open(),
            b'}' => slash_ctx.note_brace_close(),
            _ => slash_ctx.note_byte(b),
        }
        i += 1;
    }
    None
}

pub(super) fn skip_member_named(source: &str, at: usize, want: &str) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut i = skip_ws_and_comments(source, at);
    if bytes.get(i) == Some(&b'?') && bytes.get(i + 1) == Some(&b'.') {
        i = skip_ws_and_comments(source, i + 2);
    } else if bytes.get(i) == Some(&b'.') {
        i = skip_ws_and_comments(source, i + 1);
    } else if bytes.get(i) != Some(&b'[') {
        return None;
    }
    if bytes.get(i) == Some(&b'[') {
        let inner = skip_ws_and_comments(source, i + 1);
        let (name, after_name) = take_string(source, inner)?;
        if name != want {
            return None;
        }
        let i = skip_ws_and_comments(source, after_name);
        if bytes.get(i) != Some(&b']') {
            return None;
        }
        return Some(i + 1);
    }
    let (name, after) = take_ident(source, i)?;
    if name == want { Some(after) } else { None }
}

pub(super) fn is_call_open(source: &str, i: usize) -> bool {
    let bytes = source.as_bytes();
    if bytes.get(i) == Some(&b'(') {
        return true;
    }
    if bytes.get(i) == Some(&b'?') && bytes.get(i + 1) == Some(&b'.') {
        let after = skip_ws_and_comments(source, i + 2);
        return bytes.get(after) == Some(&b'(');
    }
    false
}

/// After a CP method or `promisify(...)`: `(` / `.call(` / `.apply(` / `.bind(...)(`.
///
/// Also treats comma-unwrap grouping as transparent so
/// `(0, child_process.exec)(` / `(0, importedFn)(` count as invokes.
///
/// The adapter walk is charged to `work_left` hop by hop: callers
/// invoke this once per scan position, so a `.bind(cp.exec)` chain is
/// re-walked at every position inside it — quadratic work the budget
/// must see. On exhaustion the walk stops early; the caller's budget
/// check then fails the scan closed, so the partial answer is never
/// treated as proven.
pub(super) fn is_invoked(source: &str, at: usize, work_left: &mut u64) -> bool {
    let mut at = at;
    loop {
        let i = skip_closing_parens(source, skip_ws_and_comments(source, at));
        if is_call_open(source, i) {
            return true;
        }
        let Some((adapter, after_adapter)) = take_fn_adapter(source, i) else {
            return false;
        };
        let after = skip_ws_and_comments(source, after_adapter);
        if source.as_bytes().get(after) != Some(&b'(') {
            return false;
        }
        let Some(close) = find_matching(source, after, '(', ')') else {
            // A failed match walked to the end of input — that walk is
            // attacker-sized work too, or one unmatched adapter per
            // scan position multiplies into quadratic uncharged
            // scanning. The walk already happened, so the spend result
            // is moot here; the caller's budget check fails the scan
            // closed once it fires.
            spend_scan_work(work_left, source.len().saturating_sub(after));
            return false;
        };
        if !spend_scan_work(work_left, close + 1 - at) {
            return false;
        }
        let next = skip_ws_and_comments(source, close + 1);
        match adapter.as_str() {
            "call" | "apply" => return true,
            "bind" => at = next,
            _ => return false,
        }
    }
}

pub(super) fn take_fn_adapter(source: &str, at: usize) -> Option<(String, usize)> {
    let bytes = source.as_bytes();
    let mut i = skip_ws_and_comments(source, at);
    if bytes.get(i) == Some(&b'?') && bytes.get(i + 1) == Some(&b'.') {
        i = skip_ws_and_comments(source, i + 2);
    } else if bytes.get(i) == Some(&b'.') {
        i = skip_ws_and_comments(source, i + 1);
    } else if bytes.get(i) != Some(&b'[') {
        return None;
    }
    let (name, after) = if bytes.get(i) == Some(&b'[') {
        let inner = skip_ws_and_comments(source, i + 1);
        let (name, after_name) = take_string(source, inner)?;
        let i = skip_ws_and_comments(source, after_name);
        if bytes.get(i) != Some(&b']') {
            return None;
        }
        (name, i + 1)
    } else {
        take_ident(source, i)?
    };
    match name.as_str() {
        "bind" | "call" | "apply" => Some((name, after)),
        _ => None,
    }
}

pub(super) fn preceded_by_dot(source: &str, ident_at: usize) -> bool {
    let mut j = ident_at;
    while j > 0 {
        j -= 1;
        let c = source.as_bytes()[j];
        if c.is_ascii_whitespace() {
            continue;
        }
        return c == b'.';
    }
    false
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

pub(super) fn is_line_or_block_comment(source: &str, i: usize) -> bool {
    slice_at(source, i).starts_with("//") || slice_at(source, i).starts_with("/*")
}

/// End of the regex literal opening at `start`, or `Err` with the end of the
/// line when no `/` closes it there.
pub(super) fn skip_regex_literal(source: &str, start: usize) -> Result<usize, usize> {
    let end = regex_literal_end(source, start);
    let (Ok(at) | Err(at)) = end;
    charge(at - start);
    end
}

fn regex_literal_end(source: &str, start: usize) -> Result<usize, usize> {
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

fn ws_and_comments_end(source: &str, mut i: usize) -> usize {
    let bytes = source.as_bytes();
    loop {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && !source.is_char_boundary(i) {
            i += 1;
            continue;
        }
        if slice_at(source, i).starts_with("//") {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if slice_at(source, i).starts_with("/*") {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 < bytes.len() {
                i += 2;
            } else {
                i = bytes.len();
            }
            continue;
        }
        return i;
    }
}

pub(super) fn take_ident(source: &str, start: usize) -> Option<(String, usize)> {
    if start >= source.len() {
        return None;
    }
    let c = source.get(start..)?.chars().next()?;
    if !is_ident_start(c) {
        return None;
    }
    let (name, end) = read_ident(source, start);
    if name.is_empty() {
        None
    } else {
        Some((name, end))
    }
}

pub(super) fn take_string(source: &str, start: usize) -> Option<(String, usize)> {
    let bytes = source.as_bytes();
    let quote = *bytes.get(start)?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    search(
        source,
        start,
        || string_literal(source, start, quote),
        |(_, end)| *end,
    )
}

fn string_literal(source: &str, start: usize, quote: u8) -> Option<(String, usize)> {
    let bytes = source.as_bytes();
    let mut out = String::new();
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            // The escaped unit is a whole char, not two bytes — a
            // multi-byte scalar after the backslash must not leave `i`
            // mid-sequence (the `source[i..]` slices below panic on a
            // non-boundary).
            i += 1;
            if i < bytes.len() {
                i += source[i..].chars().next()?.len_utf8();
            }
            continue;
        }
        if bytes[i] == quote {
            return Some((out, i + 1));
        }
        out.push(source[i..].chars().next()?);
        i += source[i..].chars().next()?.len_utf8();
    }
    None
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn is_ident_continue_char(c: char) -> bool {
    c == '$'
        || c == '_'
        || c == '\u{200c}'
        || c == '\u{200d}'
        || unicode_id_start::is_id_start(c)
        || unicode_id_start::is_id_continue(c)
}

pub(super) fn ident_continue_at(source: &str, pos: usize) -> bool {
    source
        .get(pos..)
        .and_then(|rest| rest.chars().next())
        .is_some_and(is_ident_continue_char)
}

pub(super) fn ident_continue_before(source: &str, pos: usize) -> bool {
    source
        .get(..pos)
        .and_then(|prefix| prefix.chars().next_back())
        .is_some_and(is_ident_continue_char)
}

pub(super) fn scan_unicode_char(src: &str, i: usize, slash_ctx: &mut SlashScanContext) -> usize {
    let Some(c) = src.get(i..).and_then(|rest| rest.chars().next()) else {
        return i + 1;
    };
    slash_ctx.note_char(c);
    i + c.len_utf8()
}

pub(super) fn skip_quoted(src: &str, start: usize) -> usize {
    walk(src, start, || quoted_end(src, start))
}

fn quoted_end(src: &str, start: usize) -> usize {
    let quote = src.as_bytes()[start];
    let mut i = start + 1;
    let bytes = src.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == quote {
            return i + 1;
        }
        i += 1;
    }
    src.len()
}

/// Skip template-static text.
///
/// `from_opener` is true when `start` is the opening backtick. After `${...}`,
/// call with `from_opener = false` so a following backtick is the closer, not a
/// new template.
pub(super) fn skip_template(src: &str, start: usize, from_opener: bool) -> usize {
    walk(src, start, || template_text_end(src, start, from_opener))
}

fn template_text_end(src: &str, start: usize, from_opener: bool) -> usize {
    let bytes = src.as_bytes();
    let mut i = start;
    if from_opener && bytes.get(i) == Some(&b'`') {
        i += 1;
    }
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 1;
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'`' {
            return i + 1;
        }
        if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'{') {
            return i + 2;
        }
        i += 1;
    }
    src.len()
}

/// Shared bound on the `template ↔ interpolation` mutual recursion — a
/// pathological `` `${`a${`b${…`}`}` `` input must not exhaust the host
/// stack. Past the bound a nested backtick is walked as an ordinary
/// expression byte instead of recurring: the skip degrades but stays
/// bounded, and the bytes remain inside the expression scan.
const MAX_TEMPLATE_NEST: usize = 64;

/// Skip a whole template literal, including interpolations, as one atom.
pub(super) fn skip_template_literal(src: &str, start: usize) -> usize {
    skip_template_literal_depth(src, start, 0, None)
}

fn skip_template_literal_with_context(
    src: &str,
    start: usize,
    slash_ctx: &SlashScanContext,
) -> usize {
    skip_template_literal_depth(src, start, 0, slash_ctx.current_function_flavor())
}

fn skip_template_literal_depth(
    src: &str,
    start: usize,
    nest: usize,
    initial_function: Option<FunctionFlavor>,
) -> usize {
    let mut i = start;
    let mut from_opener = true;
    loop {
        if i >= src.len() {
            return i;
        }
        let next = skip_template(src, i, from_opener);
        if next <= i {
            return next_index(src, i);
        }
        i = next;
        if interpolation_started(src, i) {
            i = skip_interpolation_expr(src, i, nest, initial_function);
            from_opener = false;
            continue;
        }
        return i;
    }
}

fn skip_interpolation_expr(
    src: &str,
    start: usize,
    nest: usize,
    initial_function: Option<FunctionFlavor>,
) -> usize {
    walk(src, start, || {
        interpolation_end(src, start, nest, initial_function)
    })
}

fn interpolation_end(
    src: &str,
    start: usize,
    nest: usize,
    initial_function: Option<FunctionFlavor>,
) -> usize {
    let bytes = src.as_bytes();
    let mut i = start;
    let mut depth = 1i32;
    let mut slash_ctx = match initial_function {
        Some(function) => SlashScanContext::expression_with_initial_function(function),
        None => SlashScanContext::default(),
    };
    while i < bytes.len() && depth > 0 {
        if !bytes[i].is_ascii() {
            i = scan_unicode_char(src, i, &mut slash_ctx);
            continue;
        }
        match bytes[i] {
            b'/' => i = slash_ctx.skip_regex_or_slash(src, i),
            b'\'' | b'"' => {
                slash_ctx.note_inert();
                i = skip_quoted(src, i);
            }
            b'`' => {
                slash_ctx.note_inert();
                i = if nest < MAX_TEMPLATE_NEST {
                    skip_template_literal_depth(
                        src,
                        i,
                        nest + 1,
                        slash_ctx.current_function_flavor(),
                    )
                } else {
                    i + 1
                };
            }
            b'{' => {
                slash_ctx.note_brace_open();
                depth += 1;
                i += 1;
            }
            b'}' => {
                slash_ctx.note_brace_close();
                depth -= 1;
                i += 1;
            }
            b => {
                slash_ctx.note_byte(b);
                i += 1;
            }
        }
    }
    i
}

#[derive(Debug, Clone, Copy)]
pub(super) struct BraceBlockSpan {
    pub(super) body_start: usize,
    pub(super) body_end: usize,
    pub(super) end: usize,
}

pub(super) fn brace_block_span_with_function(
    src: &str,
    start: usize,
    initial_function: Option<FunctionFlavor>,
) -> Option<BraceBlockSpan> {
    let bytes = src.as_bytes();
    if start >= bytes.len() || bytes[start] != b'{' {
        return None;
    }
    let (end, closed) = if exhausted() {
        (src.len(), false)
    } else {
        scan_brace_block(src, start, initial_function)
    };
    charge(end - start);
    Some(BraceBlockSpan {
        body_start: start + 1,
        body_end: if closed { end - 1 } else { end },
        end,
    })
}

fn scan_brace_block(
    src: &str,
    start: usize,
    initial_function: Option<FunctionFlavor>,
) -> (usize, bool) {
    let bytes = src.as_bytes();
    let mut depth = 0i32;
    let mut i = start;
    let mut slash_ctx = match initial_function {
        Some(function) => SlashScanContext::statement_with_initial_function(function),
        None => SlashScanContext::statement(),
    };
    while i < bytes.len() {
        if !bytes[i].is_ascii() {
            i = scan_unicode_char(src, i, &mut slash_ctx);
            continue;
        }
        let c = bytes[i];
        if c == b'"' || c == b'\'' {
            slash_ctx.note_inert();
            i = skip_quoted(src, i);
            continue;
        }
        if c == b'`' {
            slash_ctx.note_inert();
            i = skip_template_literal_with_context(src, i, &slash_ctx);
            continue;
        }
        if c == b'/' {
            i = slash_ctx.skip_regex_or_slash(src, i);
            continue;
        }
        if c == b'{' {
            slash_ctx.note_brace_open();
            depth += 1;
        } else if c == b'}' {
            slash_ctx.note_brace_close();
            depth -= 1;
            if depth == 0 {
                return (i + 1, true);
            }
        } else {
            slash_ctx.note_byte(c);
        }
        i += 1;
    }
    (src.len(), false)
}

pub(super) fn is_ident_start(c: char) -> bool {
    c == '_' || c == '$' || unicode_id_start::is_id_start(c)
}

pub(crate) fn read_ident(src: &str, start: usize) -> (String, usize) {
    let mut end = start;
    for (idx, c) in src[start..].char_indices() {
        if idx == 0 {
            if !is_ident_start(c) {
                return (String::new(), start + 1);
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
    (src[start..end].to_string(), end)
}

/// Walk an expression until `,`, `)`, or `;` at paren/bracket/brace depth 0.
pub(super) fn scan_js_expression_until(src: &str, start: usize) -> usize {
    scan_js_expression_until_with_function(src, start, None)
}

pub(super) fn scan_js_expression_until_with_function(
    src: &str,
    start: usize,
    initial_function: Option<FunctionFlavor>,
) -> usize {
    scan_js_expression_until_impl(src, start, initial_function, false).end
}

pub(super) struct JsInitializerScan {
    pub(super) end: usize,
    pub(super) scanned_end: usize,
    pub(super) unresolved: bool,
    pub(super) type_ranges: Vec<(usize, usize)>,
}

pub(super) fn scan_js_initializer_until_with_function(
    src: &str,
    start: usize,
    initial_function: Option<FunctionFlavor>,
) -> JsInitializerScan {
    scan_js_expression_until_impl(src, start, initial_function, true)
}

struct TypeArgsCloseScan {
    close: Option<usize>,
    followed_by_call: bool,
    invalid_equals: bool,
    scanned_end: usize,
}

const MAX_TYPE_ARGS_DEPTH: usize = 64;

struct TypeArgsTypeParser<'a> {
    src: &'a str,
    end: usize,
    i: usize,
}

const MAX_TYPE_PARSE_DEPTH: usize = 32;

impl TypeArgsTypeParser<'_> {
    fn skip_ws(&mut self) {
        self.i = skip_ws_and_comments(self.src, self.i);
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.src.as_bytes().get(self.i).copied()
    }

    fn consume(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn parse_list(&mut self) -> bool {
        if !self.parse_type(0) {
            return false;
        }
        while self.consume(b',') {
            if !self.parse_type(0) {
                return false;
            }
        }
        self.skip_ws();
        self.i == self.end
    }

    fn parse_type(&mut self, depth: usize) -> bool {
        if depth > MAX_TYPE_PARSE_DEPTH || !self.parse_primary_type(depth) {
            return false;
        }
        loop {
            self.skip_ws();
            if !matches!(self.peek(), Some(b'|' | b'&')) {
                return true;
            }
            self.i += 1;
            if !self.parse_primary_type(depth) {
                return false;
            }
        }
    }

    fn parse_primary_type(&mut self, depth: usize) -> bool {
        self.skip_ws();
        let parsed = if matches!(self.peek(), Some(b'{')) {
            self.parse_object_type(depth)
        } else if matches!(self.peek(), Some(b'(')) {
            if self.paren_is_function_type() {
                self.parse_function_type(depth)
            } else {
                self.parse_parenthesized_type(depth)
            }
        } else if matches!(self.peek(), Some(b'<')) {
            self.parse_generic_function_type(depth)
        } else if matches!(self.peek(), Some(b'[')) {
            self.parse_tuple_type(depth)
        } else if matches!(self.peek(), Some(b'"') | Some(b'\'')) {
            self.parse_string_literal()
        } else if matches!(self.peek(), Some(b'0'..=b'9' | b'-')) {
            self.parse_numeric_literal()
        } else {
            self.parse_type_reference(depth)
        };
        if !parsed {
            return false;
        }
        while self.consume_array_suffix() {}
        true
    }

    fn consume_array_suffix(&mut self) -> bool {
        let save = self.i;
        self.skip_ws();
        if self.src.as_bytes().get(self.i) != Some(&b'[') {
            self.i = save;
            return false;
        }
        let after = skip_ws_and_comments(self.src, self.i + 1);
        if self.src.as_bytes().get(after) != Some(&b']') {
            self.i = save;
            return false;
        }
        self.i = after + 1;
        true
    }

    fn parse_string_literal(&mut self) -> bool {
        self.skip_ws();
        let end = skip_quoted(self.src, self.i);
        if end > self.end {
            return false;
        }
        self.i = end;
        true
    }

    fn parse_numeric_literal(&mut self) -> bool {
        self.skip_ws();
        let bytes = self.src.as_bytes();
        if bytes.get(self.i) == Some(&b'-') {
            self.i += 1;
            self.skip_ws();
        }
        if !bytes.get(self.i).is_some_and(|b| b.is_ascii_digit()) {
            return false;
        }
        self.i += 1;
        while self.i < self.end {
            let b = bytes[self.i];
            let exponent_sign =
                matches!(b, b'+' | b'-') && matches!(bytes.get(self.i - 1), Some(b'e' | b'E'));
            if !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_') || exponent_sign) {
                break;
            }
            self.i += 1;
        }
        true
    }

    fn parse_type_name(&mut self) -> bool {
        self.skip_ws();
        let Some((ident, end)) = take_ident(self.src, self.i) else {
            return false;
        };
        if matches!(ident.as_str(), "new" | "class" | "function" | "import") {
            return false;
        }
        self.i = end;
        true
    }

    fn parse_type_reference(&mut self, depth: usize) -> bool {
        if !self.parse_type_name() {
            return false;
        }
        loop {
            self.skip_ws();
            if self.consume(b'.') {
                if !self.parse_type_name() {
                    return false;
                }
                continue;
            }
            if self.consume(b'<') {
                if depth >= MAX_TYPE_PARSE_DEPTH || !self.parse_type(depth + 1) {
                    return false;
                }
                while self.consume(b',') {
                    if !self.parse_type(depth + 1) {
                        return false;
                    }
                }
                if !self.consume(b'>') {
                    return false;
                }
                continue;
            }
            return true;
        }
    }

    fn parse_type_params(&mut self, depth: usize) -> bool {
        if depth >= MAX_TYPE_PARSE_DEPTH || !self.consume(b'<') {
            return false;
        }
        loop {
            self.skip_ws();
            let Some((_, end)) = take_ident(self.src, self.i) else {
                return false;
            };
            self.i = end;
            if self.consume(b'=') && !self.parse_type(depth + 1) {
                return false;
            }
            if self.consume(b'>') {
                return true;
            }
            if !self.consume(b',') {
                return false;
            }
        }
    }

    fn parse_generic_function_type(&mut self, depth: usize) -> bool {
        if !self.parse_type_params(depth) || !self.consume(b'(') {
            return false;
        }
        self.parse_method_params(depth)
            && self.consume(b')')
            && self.consume_arrow()
            && self.parse_type(depth + 1)
    }

    fn consume_arrow(&mut self) -> bool {
        self.skip_ws();
        if self.src.as_bytes().get(self.i) == Some(&b'=')
            && self.src.as_bytes().get(self.i + 1) == Some(&b'>')
        {
            self.i += 2;
            true
        } else {
            false
        }
    }

    fn paren_is_function_type(&self) -> bool {
        let Some(close) = find_matching_bounded(self.src, self.i, self.end, '(', ')') else {
            return false;
        };
        let after = skip_ws_and_comments(self.src, close + 1);
        self.src.as_bytes().get(after) == Some(&b'=')
            && self.src.as_bytes().get(after + 1) == Some(&b'>')
    }

    fn parse_function_type(&mut self, depth: usize) -> bool {
        if depth >= MAX_TYPE_PARSE_DEPTH || !self.consume(b'(') {
            return false;
        }
        self.parse_method_params(depth)
            && self.consume(b')')
            && self.consume_arrow()
            && self.parse_type(depth + 1)
    }

    fn parse_parenthesized_type(&mut self, depth: usize) -> bool {
        if depth >= MAX_TYPE_PARSE_DEPTH || !self.consume(b'(') {
            return false;
        }
        self.parse_type(depth + 1) && self.consume(b')')
    }

    fn parse_tuple_type(&mut self, depth: usize) -> bool {
        if depth >= MAX_TYPE_PARSE_DEPTH || !self.consume(b'[') {
            return false;
        }
        if self.consume(b']') {
            return true;
        }
        loop {
            if !self.parse_type(depth + 1) {
                return false;
            }
            if self.consume(b']') {
                return true;
            }
            if !self.consume(b',') {
                return false;
            }
            if self.consume(b']') {
                return true;
            }
        }
    }

    fn parse_object_key(&mut self) -> bool {
        self.skip_ws();
        if let Some((_, end)) = take_ident(self.src, self.i) {
            self.i = end;
            return true;
        }
        if matches!(self.peek(), Some(b'"') | Some(b'\'')) {
            return self.parse_string_literal();
        }
        matches!(self.peek(), Some(b'0'..=b'9')) && self.parse_numeric_literal()
    }

    fn parse_object_member(&mut self, depth: usize) -> bool {
        if !self.parse_object_key() {
            return false;
        }
        self.consume(b'?');
        if self.consume(b'(') {
            if !self.parse_method_params(depth) || !self.consume(b')') {
                return false;
            }
            if !self.consume(b':') {
                return false;
            }
            return self.parse_type(depth + 1);
        }
        self.consume(b':') && self.parse_type(depth + 1)
    }

    fn parse_method_params(&mut self, depth: usize) -> bool {
        self.skip_ws();
        if self.peek() == Some(b')') {
            return true;
        }
        loop {
            self.skip_ws();
            let Some((_, end)) = take_ident(self.src, self.i) else {
                return false;
            };
            self.i = end;
            self.consume(b'?');
            if !self.consume(b':') || !self.parse_type(depth + 1) {
                return false;
            }
            if !self.consume(b',') {
                self.skip_ws();
                return self.peek() == Some(b')');
            }
        }
    }

    fn parse_object_type(&mut self, depth: usize) -> bool {
        if depth >= MAX_TYPE_PARSE_DEPTH || !self.consume(b'{') {
            return false;
        }
        loop {
            self.skip_ws();
            if self.consume(b'}') {
                return true;
            }
            if self.consume(b',') || self.consume(b';') {
                continue;
            }
            if !self.parse_object_member(depth + 1) {
                return false;
            }
            if self.consume(b',') || self.consume(b';') {
                continue;
            }
            if self.consume(b'}') {
                return true;
            }
        }
    }
}

fn type_args_are_supported_types(src: &str, open: usize, close: usize) -> bool {
    let mut parser = TypeArgsTypeParser {
        src,
        end: close,
        i: open + 1,
    };
    parser.parse_list()
}

pub(super) fn type_prefix_end(src: &str, start: usize, end: usize) -> Option<usize> {
    if start >= end || end > src.len() {
        return None;
    }
    let mut parser = TypeArgsTypeParser { src, end, i: start };
    if !parser.parse_type(0) {
        return None;
    }
    parser.skip_ws();
    Some(parser.i)
}

fn scan_type_args_close(
    src: &str,
    start: usize,
    angle_at_comma: usize,
    allow_type_defaults: bool,
) -> TypeArgsCloseScan {
    let scan = type_args_close(src, start, angle_at_comma, allow_type_defaults);
    charge(scan.scanned_end.saturating_sub(start));
    scan
}

fn type_args_close(
    src: &str,
    start: usize,
    angle_at_comma: usize,
    allow_type_defaults: bool,
) -> TypeArgsCloseScan {
    let bytes = src.as_bytes();
    if angle_at_comma == 0 || angle_at_comma > MAX_TYPE_ARGS_DEPTH {
        return TypeArgsCloseScan {
            close: None,
            followed_by_call: false,
            invalid_equals: false,
            scanned_end: start,
        };
    }
    let mut i = start;
    let mut angle_depths = [0usize; MAX_TYPE_ARGS_DEPTH];
    let mut angle_len = angle_at_comma;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut invalid_equals = false;
    let mut scanned_end = start;
    while i < bytes.len() {
        scanned_end = scanned_end.max(i);
        if bytes[i].is_ascii_whitespace() || is_line_or_block_comment(src, i) {
            i = skip_ws_and_comments(src, i);
            continue;
        }
        if !bytes[i].is_ascii() {
            i = next_index(src, i);
            continue;
        }
        match bytes[i] {
            b'\'' | b'"' => {
                i = skip_quoted(src, i);
            }
            b'`' => {
                i = skip_template_literal(src, i);
            }
            b'=' if bytes.get(i + 1) == Some(&b'>') => {
                i += 2;
            }
            b'=' => {
                if angle_len == angle_at_comma && !allow_type_defaults {
                    invalid_equals = true;
                    scanned_end = scanned_end.max(i + 1);
                    break;
                }
                i += 1;
            }
            b'<' => {
                if angle_len == MAX_TYPE_ARGS_DEPTH {
                    scanned_end = scanned_end.max(i + 1);
                    break;
                }
                angle_depths[angle_len] = paren + bracket + brace;
                angle_len += 1;
                i += 1;
            }
            b'>' => {
                let depth = paren + bracket + brace;
                if angle_len == 0 || angle_depths[angle_len - 1] != depth {
                    scanned_end = scanned_end.max(i + 1);
                    break;
                }
                angle_len -= 1;
                i += 1;
                if angle_len == 0 {
                    let after = skip_ws_and_comments(src, i);
                    return TypeArgsCloseScan {
                        close: Some(i - 1),
                        followed_by_call: bytes.get(after) == Some(&b'('),
                        invalid_equals,
                        scanned_end: scanned_end.max(after),
                    };
                }
            }
            b'(' => {
                paren += 1;
                i += 1;
            }
            b')' => {
                scanned_end = scanned_end.max(i + 1);
                if paren == 0 {
                    break;
                }
                paren -= 1;
                let depth = paren + bracket + brace;
                if angle_depths[..angle_len].iter().any(|open| *open > depth) {
                    break;
                }
                i += 1;
            }
            b'[' => {
                bracket += 1;
                i += 1;
            }
            b']' => {
                scanned_end = scanned_end.max(i + 1);
                if bracket == 0 {
                    break;
                }
                bracket -= 1;
                let depth = paren + bracket + brace;
                if angle_depths[..angle_len].iter().any(|open| *open > depth) {
                    break;
                }
                i += 1;
            }
            b'{' => {
                brace += 1;
                i += 1;
            }
            b'}' => {
                scanned_end = scanned_end.max(i + 1);
                if brace == 0 {
                    break;
                }
                brace -= 1;
                let depth = paren + bracket + brace;
                if angle_depths[..angle_len].iter().any(|open| *open > depth) {
                    break;
                }
                i += 1;
            }
            b';' if paren == 0 && bracket == 0 && brace == 0 => {
                scanned_end = scanned_end.max(i + 1);
                break;
            }
            _ => {
                i += 1;
            }
        }
    }
    TypeArgsCloseScan {
        close: None,
        followed_by_call: false,
        invalid_equals,
        scanned_end: scanned_end.max(i),
    }
}

fn skip_angle_type_assertion_impl(
    source: &str,
    start: usize,
    allow_parenthesized_operand: bool,
) -> Option<usize> {
    if source.as_bytes().get(start) != Some(&b'<') {
        return None;
    }
    let scan = scan_type_args_close(source, start + 1, 1, true);
    let close = scan.close?;
    if !type_args_are_supported_types(source, start, close) {
        return None;
    }
    let after = skip_ws_and_comments(source, close + 1);
    if !allow_parenthesized_operand && source.as_bytes().get(after) == Some(&b'(') {
        return None;
    }
    Some(after)
}

pub(super) fn skip_angle_type_assertion(source: &str, start: usize) -> Option<usize> {
    skip_angle_type_assertion_impl(source, start, false)
}

pub(super) fn skip_angle_type_assertion_at_expression_start(
    source: &str,
    start: usize,
) -> Option<usize> {
    skip_angle_type_assertion_impl(source, start, true)
}

fn comma_proves_param_boundary(src: &str, start: usize) -> bool {
    let bytes = src.as_bytes();
    let mut i = skip_ws_and_comments(src, start);
    if slice_at(src, i).starts_with("...") {
        i = skip_ws_and_comments(src, i + 3);
    }
    if matches!(bytes.get(i), Some(b'{') | Some(b'[')) {
        return true;
    }
    let Some((_, end)) = take_ident(src, i) else {
        return false;
    };
    let after = skip_ws_and_comments(src, end);
    matches!(
        bytes.get(after),
        None | Some(b',') | Some(b'=') | Some(b':') | Some(b'?') | Some(b')')
    )
}

fn initializer_starts_type_params(src: &str, start: usize) -> bool {
    let mut i = skip_ws_and_comments(src, start);
    if let Some((ident, end)) = take_ident(src, i)
        && ident == "async"
    {
        i = skip_ws_and_comments(src, end);
    }
    if src.as_bytes().get(i) != Some(&b'<') {
        return false;
    }
    let after_open = skip_ws_and_comments(src, i + 1);
    take_ident(src, after_open).is_some()
}

fn scan_js_expression_until_impl(
    src: &str,
    start: usize,
    initial_function: Option<FunctionFlavor>,
    close_ends_expression: bool,
) -> JsInitializerScan {
    if exhausted() {
        return JsInitializerScan {
            end: src.len(),
            scanned_end: src.len(),
            unresolved: true,
            type_ranges: Vec::new(),
        };
    }
    let scan = scan_js_expression(src, start, initial_function, close_ends_expression);
    charge(scan.scanned_end.saturating_sub(start));
    scan
}

fn scan_js_expression(
    src: &str,
    start: usize,
    initial_function: Option<FunctionFlavor>,
    close_ends_expression: bool,
) -> JsInitializerScan {
    let bytes = src.as_bytes();
    let mut i = start;
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut brace = 0i32;
    let mut angle = 0usize;
    let mut type_args_open = None;
    let mut type_ranges = Vec::new();
    let mut scanned_end = start;
    let mut starts_type_params =
        close_ends_expression && initializer_starts_type_params(src, start);
    let mut type_params_unfinished_evidence = false;
    let mut slash_ctx = match initial_function {
        Some(function) => SlashScanContext::expression_with_initial_function(function),
        None => SlashScanContext::default(),
    };
    while i < bytes.len() {
        if !bytes[i].is_ascii() {
            i = scan_unicode_char(src, i, &mut slash_ctx);
            continue;
        }
        let c = bytes[i];
        if starts_type_params
            && angle == 1
            && paren == 0
            && bracket == 0
            && brace == 0
            && !type_params_unfinished_evidence
        {
            let preceded_by_equals_or_bang = matches!(
                i.checked_sub(1).and_then(|prev| bytes.get(prev)),
                Some(b'=' | b'!')
            );
            if c == b'='
                && !preceded_by_equals_or_bang
                && !matches!(bytes.get(i + 1), Some(b'=' | b'>'))
            {
                type_params_unfinished_evidence = true;
            } else if !ident_continue_before(src, i)
                && let Some((ident, _)) = take_ident(src, i)
                && matches!(ident.as_str(), "extends" | "const")
            {
                type_params_unfinished_evidence = true;
            }
        }
        let at_end = c == b','
            || c == b')'
            || c == b';'
            || (close_ends_expression && matches!(c, b']' | b'}'));
        if paren == 0 && bracket == 0 && brace == 0 && at_end {
            if close_ends_expression && c == b',' && angle != 0 {
                let type_args = scan_type_args_close(src, i + 1, angle, starts_type_params);
                scanned_end = scanned_end.max(type_args.scanned_end);
                if let Some(close) = type_args.close
                    && type_args.followed_by_call
                    && !type_args.invalid_equals
                {
                    if !starts_type_params
                        && let Some(open) = type_args_open
                        && type_args_are_supported_types(src, open, close)
                    {
                        type_ranges.push((open, close + 1));
                    }
                    slash_ctx.note_inert();
                    i = close + 1;
                    angle = 0;
                    type_args_open = None;
                    starts_type_params = false;
                    continue;
                }
                let unresolved = type_args.close.is_some()
                    || (starts_type_params && type_params_unfinished_evidence)
                    || !comma_proves_param_boundary(src, i + 1);
                return JsInitializerScan {
                    end: i,
                    scanned_end: scanned_end.max(i),
                    unresolved,
                    type_ranges,
                };
            }
            return JsInitializerScan {
                end: i,
                scanned_end: scanned_end.max(i),
                unresolved: starts_type_params && type_params_unfinished_evidence,
                type_ranges,
            };
        }
        match c {
            b'/' => {
                i = slash_ctx.skip_regex_or_slash(src, i);
            }
            b'\'' | b'"' => {
                slash_ctx.note_inert();
                i = skip_quoted(src, i);
            }
            b'`' => {
                slash_ctx.note_inert();
                i = skip_template_literal_with_context(src, i, &slash_ctx);
            }
            b'(' => {
                slash_ctx.note_byte(c);
                paren += 1;
                i += 1;
            }
            b')' => {
                slash_ctx.note_byte(c);
                paren -= 1;
                i += 1;
            }
            b'[' => {
                slash_ctx.note_byte(c);
                bracket += 1;
                i += 1;
            }
            b']' => {
                slash_ctx.note_byte(c);
                bracket -= 1;
                i += 1;
            }
            b'{' => {
                slash_ctx.note_brace_open();
                brace += 1;
                i += 1;
            }
            b'}' => {
                slash_ctx.note_brace_close();
                brace -= 1;
                i += 1;
            }
            b'<' => {
                slash_ctx.note_byte(c);
                if close_ends_expression {
                    if angle == 0 {
                        type_args_open = Some(i);
                    }
                    angle += 1;
                }
                i += 1;
            }
            b'>' => {
                slash_ctx.note_byte(c);
                if close_ends_expression
                    && i.checked_sub(1).and_then(|prev| bytes.get(prev)) != Some(&b'=')
                {
                    angle = angle.saturating_sub(1);
                    if angle == 0 {
                        let after = skip_ws_and_comments(src, i + 1);
                        if !starts_type_params
                            && bytes.get(after) == Some(&b'(')
                            && let Some(open) = type_args_open
                            && type_args_are_supported_types(src, open, i)
                        {
                            type_ranges.push((open, i + 1));
                        }
                        type_args_open = None;
                        if starts_type_params {
                            scanned_end = scanned_end.max(after);
                            if bytes.get(after) == Some(&b'(') {
                                starts_type_params = false;
                            }
                        }
                    }
                }
                i += 1;
            }
            _ => {
                slash_ctx.note_byte(c);
                i += 1;
            }
        }
    }
    JsInitializerScan {
        end: i,
        scanned_end: scanned_end.max(i),
        unresolved: starts_type_params && type_params_unfinished_evidence,
        type_ranges,
    }
}

/// Blank comments, string literals, regex literals, and template-static
/// text to spaces (newlines kept), returning a position-preserving copy
/// of `source` in which only real code survives — including the
/// expressions inside `` `${` `}`` interpolations, which execute.
///
/// The byte-wise stripper this replaces did not know regex literals: a
/// regex containing `//` or a quote (`/'/`/`/"/`) blanked real
/// subsequent code as a phantom comment or string, hiding sinks like
/// `writeFileSync` from the scan. It also blanked template literals
/// wholesale, hiding `` `${writeFileSync(f, d)}` `` even though the
/// interpolation runs. Regex/division disambiguation uses the same
/// [`SlashScanContext`] token context as the binder, so the two never
/// disagree about what is a regex.
pub(crate) fn blank_inert_js(source: &str, initial_function: FunctionFlavor) -> String {
    fn blank(buf: &mut [u8], start: usize, end: usize) {
        let end = end.min(buf.len());
        for b in buf.iter_mut().take(end).skip(start) {
            if *b != b'\n' {
                *b = b' ';
            }
        }
    }

    let mut buf = source.as_bytes().to_vec();
    let mut scan = JsScan::new();
    let mut slash_ctx = SlashScanContext::statement_with_initial_function(initial_function);
    while scan.i < source.len() {
        let start = scan.i;
        if scan.skip_inert_with_context(source, &mut slash_ctx) {
            blank(&mut buf, start, scan.i);
            continue;
        }
        let Some(&b) = source.as_bytes().get(scan.i) else {
            break;
        };
        if b == b'/' && !is_line_or_block_comment(source, scan.i) {
            scan.bump_with_context(source, &mut slash_ctx);
            // A regex advances past the whole literal; a division slash
            // is one byte. Blanked either way when it spans more than
            // the slash itself — division operands stay visible.
            if scan.i > start + 1 {
                blank(&mut buf, start, scan.i);
            }
            continue;
        }
        scan.bump_with_context(source, &mut slash_ctx);
    }
    // Code regions are copied verbatim and blanking never splits a
    // multi-byte scalar (delimiters are ASCII), so the buffer is valid
    // UTF-8; lossy conversion only matters for a pathological split,
    // where the ASCII token search is unaffected anyway.
    String::from_utf8_lossy(&buf).into_owned()
}

#[cfg(test)]
mod tests;

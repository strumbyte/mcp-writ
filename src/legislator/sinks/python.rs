use crate::legislator::heuristics::Permission;
use crate::legislator::py_bind::{
    py_string_kind_at, skip_fstring_static, skip_py_quoted_end, strip_py_strings_and_comments,
};

use super::{contains_call, is_ident_byte, push_perm, push_risk};

pub(super) fn scan_python_sinks(body: &str) -> (Vec<Permission>, Vec<String>) {
    let scan = strip_py_strings_and_comments(body);
    let mut perms = Vec::new();
    let mut risks = Vec::new();

    let opens = open_modes(body);
    if opens.write {
        push_perm(&mut perms, Permission::FileWrite);
    }
    if opens.read || contains_substr(&scan, "Path.read") {
        push_perm(&mut perms, Permission::FileRead);
    }
    if contains_substr(&scan, "Path.write")
        || contains_substr(&scan, ".write_text(")
        || contains_substr(&scan, ".write_bytes(")
    {
        push_perm(&mut perms, Permission::FileWrite);
    }

    if contains_ident_then_dot(&scan, "subprocess")
        || contains_attr_call(&scan, "os", "system")
        || contains_attr_call(&scan, "os", "popen")
        || contains_os_exec(&scan)
    {
        push_perm(&mut perms, Permission::ProcessExec);
    }

    // `urllib.parse` and `urllib.error` open no connection.
    if scan.match_indices("urllib").any(|(at, m)| {
        !scan[at + m.len()..].starts_with(".parse") && !scan[at + m.len()..].starts_with(".error")
    }) || contains_substr(&scan, "urlopen")
        || contains_substr(&scan, "requests.")
        || contains_substr(&scan, "httpx")
        || contains_substr(&scan, "socket.")
    {
        push_perm(&mut perms, Permission::NetworkOutbound);
    }

    if contains_call(&scan, "eval") {
        push_risk(&mut risks, "eval");
    }
    if contains_call(&scan, "exec") {
        push_risk(&mut risks, "exec");
    }
    if contains_substr(&scan, "pickle.loads") || contains_substr(&scan, "pickle.load(") {
        push_risk(&mut risks, "pickle.loads");
    }

    (perms, risks)
}

/// `subprocess.run` / `subprocess . check_output` — not `subprocess_helper`.
fn contains_ident_then_dot(s: &str, name: &str) -> bool {
    let bytes = s.as_bytes();
    let n = name.as_bytes();
    let mut i = 0;
    while i + n.len() < bytes.len() {
        if &bytes[i..i + n.len()] == n {
            let before_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            let after = i + n.len();
            if before_ok {
                let rest = s[after..].trim_start();
                if rest.starts_with('.') {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn contains_substr(s: &str, pat: &str) -> bool {
    s.contains(pat)
}

fn contains_attr_call(s: &str, obj: &str, attr: &str) -> bool {
    let pat = format!("{obj}.{attr}");
    let bytes = s.as_bytes();
    let n = pat.as_bytes();
    let mut i = 0;
    while i + n.len() <= bytes.len() {
        if &bytes[i..i + n.len()] == n {
            let before_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            let after = i + n.len();
            if before_ok {
                let rest = s[after..].trim_start();
                if rest.starts_with('(') {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn contains_os_exec(s: &str) -> bool {
    const NAMES: &[&str] = &[
        "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe",
    ];
    NAMES.iter().any(|n| contains_attr_call(s, "os", n))
}

#[derive(Default)]
struct OpenModes {
    read: bool,
    write: bool,
}

/// How the `open(…)` calls in `s` may access files.
///
/// Arguments of nested calls are read once per level, so
/// `open(open(open(…` would cost the square of its length. Past the
/// allowance the remaining modes are unknown, which counts as both.
fn open_modes(s: &str) -> OpenModes {
    const ARGUMENT_WORK_MULTIPLIER: usize = 8;
    let mut work_left = s.len().saturating_mul(ARGUMENT_WORK_MULTIPLIER);
    let mut modes = OpenModes::default();
    let bytes = s.as_bytes();
    let needle = b"open";
    let mut scan = PyScan::new();
    while scan.i + needle.len() <= bytes.len() && !(modes.read && modes.write) {
        if scan.skip_inert(s) {
            continue;
        }
        if &bytes[scan.i..scan.i + needle.len()] == needle {
            let before_ok = scan.i == 0 || !is_ident_byte(bytes[scan.i - 1]);
            let after = scan.i + needle.len();
            let after_ok = after == bytes.len() || !is_ident_byte(bytes[after]);
            if before_ok && after_ok && !scan.preceded_by_dot() {
                let rest_start = skip_py_ws(s, after);
                if bytes.get(rest_start) == Some(&b'(') {
                    let args = paren_args(&s[rest_start + 1..]);
                    if args.len() > work_left {
                        return OpenModes {
                            read: true,
                            write: true,
                        };
                    }
                    work_left -= args.len();
                    if mode_implies_write(args) {
                        modes.write = true;
                    } else {
                        modes.read = true;
                    }
                }
            }
        }
        scan.bump(s);
    }
    modes
}

fn skip_py_ws(s: &str, mut i: usize) -> usize {
    let bytes = s.as_bytes();
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn next_py_index(s: &str, i: usize) -> usize {
    s.get(i..)
        .and_then(|rest| rest.chars().next())
        .map(|c| i + c.len_utf8())
        .unwrap_or_else(|| i.saturating_add(1).min(s.len()))
}

struct FStringFrame {
    quote: u8,
    triple: bool,
    interp_depth: i32,
}

struct PyScan {
    i: usize,
    /// Last non-whitespace code byte consumed. Comments never update it;
    /// a skipped string token leaves its closing quote. Used by
    /// `preceded_by_dot` so `.` inside comments/strings cannot leak.
    prev: Option<u8>,
    fstrings: Vec<FStringFrame>,
}

impl PyScan {
    fn new() -> Self {
        Self {
            i: 0,
            prev: None,
            fstrings: Vec::new(),
        }
    }

    /// True when the previous non-whitespace code byte is `.` (`fp.open`,
    /// `Path(p).open`, `p . open`). Attribute receivers are not builtin `open`.
    fn preceded_by_dot(&self) -> bool {
        self.prev == Some(b'.')
    }

    fn in_fstring_static(&self) -> bool {
        self.fstrings.last().is_some_and(|f| f.interp_depth == 0)
    }

    fn in_fstring_interp(&self) -> bool {
        self.fstrings.last().is_some_and(|f| f.interp_depth > 0)
    }

    fn skip_inert(&mut self, src: &str) -> bool {
        let start = self.i;
        if self.in_fstring_static() {
            let frame = self.fstrings.last().expect("f-string frame");
            let n = skip_fstring_static(src, self.i, frame.quote, frame.triple);
            if src.as_bytes().get(n) == Some(&b'{') {
                if let Some(frame) = self.fstrings.last_mut() {
                    frame.interp_depth = 1;
                }
                self.i = n + 1;
                self.prev = Some(b'{');
                return true;
            }
            let quote = self.fstrings.pop().expect("f-string frame").quote;
            self.i = n;
            if n > start {
                self.prev = Some(quote);
            }
            return n > start;
        }

        if src.as_bytes().get(self.i) == Some(&b'#') {
            let mut j = self.i + 1;
            let bytes = src.as_bytes();
            while j < bytes.len() && bytes[j] != b'\n' {
                j += 1;
            }
            self.i = j;
            return true;
        }
        if let Some(kind) = py_string_kind_at(src, self.i) {
            if kind.is_fstring {
                self.fstrings.push(FStringFrame {
                    quote: kind.quote,
                    triple: kind.triple,
                    interp_depth: 0,
                });
                self.i = kind.body_start();
                return true;
            }
            self.i = skip_py_quoted_end(src, kind.quote_at, kind.quote, kind.triple);
            self.prev = Some(kind.quote);
            return true;
        }
        false
    }

    fn bump(&mut self, src: &str) {
        let Some(&b) = src.as_bytes().get(self.i) else {
            return;
        };
        if let Some(frame) = self.fstrings.last_mut()
            && frame.interp_depth > 0
        {
            match b {
                b'{' => frame.interp_depth += 1,
                b'}' => frame.interp_depth -= 1,
                _ => {}
            }
        }
        if !b.is_ascii_whitespace() {
            self.prev = Some(b);
        }
        self.i = next_py_index(src, self.i);
    }
}

fn paren_args(after_open: &str) -> &str {
    let mut scan = PyScan::new();
    let mut depth = 1i32;
    while scan.i < after_open.len() && depth > 0 {
        if scan.skip_inert(after_open) {
            continue;
        }
        let Some(&b) = after_open.as_bytes().get(scan.i) else {
            break;
        };
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                break;
            }
        }
        scan.bump(after_open);
    }
    &after_open[..scan.i]
}

fn mode_implies_write(args: &str) -> bool {
    if let Some(comma) = top_level_comma(args) {
        let second = args[comma + 1..].trim_start();
        if let Some(mode) = take_quoted(second) {
            return mode_chars_write(&mode);
        }
        // A positional mode that is not a literal (`open(p, mode)`) may be
        // anything. A keyword or a trailing comma leaves the default mode.
        let value = second
            .split(['(', '[', ',', '"', '\''])
            .next()
            .unwrap_or("");
        let is_keyword = value.contains('=') && !value.contains("==");
        if !second.is_empty() && !is_keyword {
            return true;
        }
    }
    if has_mode_kwarg(args) {
        if let Some(mode) = named_mode_literal(args) {
            return mode_chars_write(&mode);
        }
        // Unknown mode expression — fail-secure: treat as write-capable.
        return true;
    }
    // Unpacked arguments may carry a mode.
    args.contains('*') && {
        let code = strip_py_strings_and_comments(args);
        code.trim_start().starts_with('*') || code.contains("**")
    }
}

fn mode_chars_write(mode: &str) -> bool {
    mode.contains('w') || mode.contains('a') || mode.contains('x') || mode.contains('+')
}

/// First `,` at bracket depth 0 outside string literals, comments, and
/// f-string interpolations. `open("a,b", "w")` must skip the comma inside
/// the filename; `open(f"{a,b}", "w")` must skip the interpolation comma.
fn top_level_comma(args: &str) -> Option<usize> {
    let mut scan = PyScan::new();
    let mut depth = 0i32;
    while scan.i < args.len() {
        if scan.skip_inert(args) {
            continue;
        }
        if !scan.in_fstring_interp() {
            match args.as_bytes()[scan.i] {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => return Some(scan.i),
                _ => {}
            }
        }
        scan.bump(args);
    }
    None
}

fn has_mode_kwarg(args: &str) -> bool {
    mode_kwarg_value_start(args).is_some()
}

fn named_mode_literal(args: &str) -> Option<String> {
    take_quoted(mode_kwarg_value_start(args)?)
}

/// Value after `mode=` at bracket depth 0, skipping string contents.
/// A `mode=` inside a filename (`open("mode=w.txt")`) or nested call is
/// not a keyword argument.
fn mode_kwarg_value_start(args: &str) -> Option<&str> {
    let bytes = args.as_bytes();
    let needle = b"mode";
    let mut scan = PyScan::new();
    let mut depth = 0i32;
    while scan.i + needle.len() <= bytes.len() {
        if scan.skip_inert(args) {
            continue;
        }
        if !scan.in_fstring_interp() {
            match bytes[scan.i] {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                _ => {}
            }
            if depth == 0 && &bytes[scan.i..scan.i + needle.len()] == needle {
                let before_ok = scan.i == 0 || !is_ident_byte(bytes[scan.i - 1]);
                let after = scan.i + needle.len();
                let after_ok = after == bytes.len() || !is_ident_byte(bytes[after]);
                if before_ok && after_ok {
                    let rest = args[after..].trim_start();
                    if let Some(eq) = rest.strip_prefix('=') {
                        return Some(eq);
                    }
                }
            }
        }
        scan.bump(args);
    }
    None
}

fn take_quoted(s: &str) -> Option<String> {
    let s = s.trim_start();
    let q = s.chars().next()?;
    if q != '"' && q != '\'' {
        return None;
    }
    let mut out = String::new();
    let mut escaped = false;
    for c in s[1..].chars() {
        if escaped {
            out.push(c);
            escaped = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
            continue;
        }
        if c == q {
            return Some(out);
        }
        out.push(c);
    }
    None
}

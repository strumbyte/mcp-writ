//! Incremental recovery of an oversized frame's envelope `id` members, and
//! of whether the envelope is a response.
//!
//! The bounded reader drops the middle of a frame it refuses, but an
//! `id` serialized after a large `result` (the MCP TypeScript SDK's
//! member order) is only provably an envelope member when depth was
//! counted from the frame's first byte. This scanner counts it while the
//! bytes stream past, retaining a few small literals and no payload.

/// Longest raw `id` literal kept. A longer one leaves the scan incomplete.
const MAX_ID_LITERAL_BYTES: usize = 4 * 1024;

/// `id` members kept per frame. A duplicate-key frame exceeding this
/// leaves the scan incomplete.
const MAX_ID_LITERALS: usize = 16;

/// Containers open at once. A frame nested deeper leaves the scan incomplete.
const MAX_DEPTH: usize = 4 * 1024;

/// Longest spelling of `result`: every character written as `\uXXXX`.
const MAX_NAME_BYTES: usize = 36;

/// The scalar `id` members of an oversized frame's first root object.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvelopeIds {
    /// Raw JSON literals in document order.
    pub literals: Vec<String>,
    /// Whether the first root has a `result` or `error` member.
    pub response: bool,
    /// Whether every envelope member of the first root was inspected.
    /// `false` when the root never closed, a bound was hit, or the bytes
    /// were not JSON, so an `id` may be missing from `literals`.
    pub complete: bool,
    /// Whether one of this scanner's own bounds stopped it. The frame may be
    /// valid JSON with members it never saw, a `result` included.
    pub gave_up: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Before the first root's opening byte.
    Start,
    /// Between tokens.
    Structure,
    /// Inside a string; `escaped` when the previous byte was a backslash.
    Text { escaped: bool },
    /// After an envelope `id`, `result` or `error` name, before its `:`.
    Colon { id: bool },
    /// After that `:`, before the value.
    Value,
    /// Inside an unquoted `id` value.
    Scalar,
    /// The first root closed.
    Closed,
    /// Not a JSON object, or a bound was exceeded.
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Capture {
    None,
    Name,
    Id,
}

/// Byte-at-a-time scanner; feed it the frame from its first byte.
#[derive(Debug)]
pub(super) struct EnvelopeIdScanner {
    state: State,
    /// The closing byte each open container needs, outermost first.
    open: Vec<u8>,
    /// At depth 1, whether the next string is a member name.
    expect_name: bool,
    capture: Capture,
    buffer: Vec<u8>,
    ids: Vec<String>,
    response: bool,
    gave_up: bool,
}

impl EnvelopeIdScanner {
    pub(super) fn new() -> Self {
        Self {
            state: State::Start,
            open: Vec::new(),
            expect_name: false,
            capture: Capture::None,
            buffer: Vec::new(),
            ids: Vec::new(),
            response: false,
            gave_up: false,
        }
    }

    pub(super) fn feed(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            if matches!(self.state, State::Closed | State::Failed) {
                return;
            }
            self.step(byte);
        }
    }

    pub(super) fn finish(self) -> EnvelopeIds {
        EnvelopeIds {
            complete: self.state == State::Closed,
            literals: self.ids,
            response: self.response,
            gave_up: self.gave_up,
        }
    }

    fn give_up(&mut self) {
        self.gave_up = true;
        self.state = State::Failed;
    }

    fn step(&mut self, byte: u8) {
        match self.state {
            State::Start => match byte {
                b'{' => {
                    self.open.push(b'}');
                    self.expect_name = true;
                    self.state = State::Structure;
                }
                _ if byte.is_ascii_whitespace() => {}
                _ => self.state = State::Failed,
            },
            State::Structure => self.structure(byte),
            State::Text { escaped } => self.text(byte, escaped),
            State::Colon { id } => match byte {
                b':' if id => self.state = State::Value,
                b':' => {
                    self.response = true;
                    self.state = State::Structure;
                }
                _ if byte.is_ascii_whitespace() => {}
                _ => self.state = State::Failed,
            },
            State::Value => match byte {
                _ if byte.is_ascii_whitespace() => {}
                b'"' => {
                    self.capture = Capture::Id;
                    self.buffer.clear();
                    self.buffer.push(byte);
                    self.state = State::Text { escaped: false };
                }
                b'{' | b'[' | b'}' | b']' | b',' | b':' => {
                    // A structured or missing value names no request.
                    self.state = State::Structure;
                    self.structure(byte);
                }
                _ => {
                    self.buffer.clear();
                    self.buffer.push(byte);
                    self.state = State::Scalar;
                }
            },
            State::Scalar => {
                if byte.is_ascii_whitespace() || matches!(byte, b',' | b'}' | b']') {
                    self.store_id();
                    if self.state != State::Failed {
                        self.state = State::Structure;
                        self.structure(byte);
                    }
                } else {
                    self.capture_id_byte(byte);
                }
            }
            State::Closed | State::Failed => {}
        }
    }

    fn structure(&mut self, byte: u8) {
        match byte {
            b'"' => {
                self.capture = if self.open.len() == 1 && self.expect_name {
                    self.expect_name = false;
                    self.buffer.clear();
                    Capture::Name
                } else {
                    Capture::None
                };
                self.state = State::Text { escaped: false };
            }
            b'{' | b'[' if self.open.len() == MAX_DEPTH => self.give_up(),
            b'{' => self.open.push(b'}'),
            b'[' => self.open.push(b']'),
            b'}' | b']' => {
                // A mismatched closer proves nothing about the real depth.
                if self.open.pop() != Some(byte) {
                    self.state = State::Failed;
                } else if self.open.is_empty() {
                    self.state = State::Closed;
                }
            }
            b',' if self.open.len() == 1 => self.expect_name = true,
            b':' if self.open.len() == 1 && self.expect_name => self.state = State::Failed,
            // A backslash outside a string is not JSON: from here on the
            // string boundaries, and so the depth, cannot be trusted.
            b'\\' => self.state = State::Failed,
            _ => {}
        }
    }

    fn text(&mut self, byte: u8, escaped: bool) {
        if byte == b'"' && !escaped {
            match self.capture {
                Capture::Name if json_name_eq(&self.buffer, "id") => {
                    self.state = State::Colon { id: true };
                }
                Capture::Name
                    if ["result", "error"]
                        .iter()
                        .any(|name| json_name_eq(&self.buffer, name)) =>
                {
                    self.state = State::Colon { id: false };
                }
                Capture::Id => {
                    self.buffer.push(byte);
                    self.store_id();
                    if self.state != State::Failed {
                        self.state = State::Structure;
                    }
                }
                Capture::Name | Capture::None => self.state = State::Structure,
            }
            self.capture = Capture::None;
            return;
        }
        match self.capture {
            Capture::None => {}
            Capture::Name => {
                if self.buffer.len() == MAX_NAME_BYTES {
                    self.capture = Capture::None;
                } else {
                    self.buffer.push(byte);
                }
            }
            Capture::Id => {
                self.capture_id_byte(byte);
                if self.state == State::Failed {
                    return;
                }
            }
        }
        self.state = State::Text {
            escaped: byte == b'\\' && !escaped,
        };
    }

    fn capture_id_byte(&mut self, byte: u8) {
        if self.buffer.len() == MAX_ID_LITERAL_BYTES {
            self.give_up();
        } else {
            self.buffer.push(byte);
        }
    }

    fn store_id(&mut self) {
        // Strict UTF-8: replacement characters could alias a tracked id.
        match std::str::from_utf8(&self.buffer) {
            Ok(literal) if self.ids.len() < MAX_ID_LITERALS => self.ids.push(literal.to_owned()),
            Ok(_) => self.give_up(),
            Err(_) => self.state = State::Failed,
        }
        self.buffer.clear();
    }
}

/// A member name's inner bytes equal `name`: byte-for-byte when no
/// escapes appear, else compared decoded — `\uXXXX` and the
/// single-character escapes resolve first, so `"i\u0064"` is `id`.
/// A name that fails decode can never equal the ASCII vocabulary the
/// callers probe (`id`, `method`, `result`, `error`, `jsonrpc`).
pub(crate) fn json_name_eq(inner: &[u8], name: &str) -> bool {
    if !inner.contains(&b'\\') {
        return inner == name.as_bytes();
    }
    decode_member_name(inner).is_some_and(|d| d == name.as_bytes())
}

/// Decode a JSON string's inner bytes — `\"` `\\` `\/` `\b` `\f` `\n`
/// `\r` `\t` and `\uXXXX`. `None` on malformed escapes, truncated
/// `\uXXXX`, or a surrogate half (a lone surrogate cannot spell an
/// ASCII member name).
fn decode_member_name(inner: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(inner.len());
    let mut i = 0usize;
    while i < inner.len() {
        if inner[i] == b'\\' {
            let esc = *inner.get(i + 1)?;
            match esc {
                b'"' => out.push(b'"'),
                b'\\' => out.push(b'\\'),
                b'/' => out.push(b'/'),
                b'b' => out.push(0x08),
                b'f' => out.push(0x0C),
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'u' => {
                    let hex = inner.get(i + 2..i + 6)?;
                    let cp = u16::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?;
                    let ch = char::from_u32(cp as u32)?;
                    let mut enc = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut enc).as_bytes());
                    i += 4;
                }
                _ => return None,
            }
            i += 2;
        } else {
            out.push(inner[i]);
            i += 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(frame: &str) -> EnvelopeIds {
        let mut whole = EnvelopeIdScanner::new();
        whole.feed(frame.as_bytes());
        let whole = whole.finish();
        // Segment boundaries must never change the result.
        let mut split = EnvelopeIdScanner::new();
        for byte in frame.as_bytes() {
            split.feed(std::slice::from_ref(byte));
        }
        assert_eq!(whole, split.finish(), "byte-wise feed differs for {frame}");
        whole
    }

    #[track_caller]
    fn assert_scan(frame: &str, literals: &[&str], complete: bool) {
        let found = scan(frame);
        assert_eq!(found.literals, literals, "{frame}");
        assert_eq!(found.complete, complete, "{frame}");
    }

    #[test]
    fn envelope_ids_are_found_in_any_position() {
        assert_scan(r#"{"id":7,"result":{}}"#, &["7"], true);
        assert_scan(r#"{"result":{},"jsonrpc":"2.0","id":7}"#, &["7"], true);
        assert_scan(
            r#" { "result" : [1,{}] , "id" : "a\"b" } "#,
            &[r#""a\"b""#],
            true,
        );
        assert_scan(r#"{"result":1,"\u0069d":-1.5e3}"#, &["-1.5e3"], true);
        assert_scan(r#"{"id":null,"error":{}}"#, &["null"], true);
        assert_scan(r#"{"id":1,"id":2}"#, &["1", "2"], true);
    }

    #[test]
    fn nested_and_quoted_ids_are_not_envelope_members() {
        assert_scan(r#"{"result":{"id":9,"x":[{"id":8}]}}"#, &[], true);
        assert_scan(r#"{"result":"\",\"id\":9,\"","id":1}"#, &["1"], true);
        assert_scan(r#"{"x":"id","id":3}"#, &["3"], true);
        assert_scan(r#"{"id":{"id":4},"result":1}"#, &[], true);
        assert_scan(r#"{"identity":5,"i":6}"#, &[], true);
        // A second root never lends its id to the first.
        assert_scan(r#"{"result":1}{"id":5}"#, &[], true);
    }

    #[test]
    fn an_unproven_envelope_is_incomplete() {
        // The trailing brace closes `result`, not the root.
        assert_scan(r#"{"result":{"x":1,"id":5}"#, &[], false);
        assert_scan(r#"{"result":"cut"#, &[], false);
        assert_scan(r#"{"result":1,"id":12"#, &[], false);
        assert_scan(r#"[{"id":5}]"#, &[], false);
        assert_scan(r#"{"a":\"id":5}"#, &[], false);
        assert_scan("", &[], false);
        // Each closer must match the container it closes.
        assert_scan(r#"{"result":[},"id":5}"#, &[], false);
        assert_scan(r#"{"result":{],"id":5}"#, &[], false);
        assert_scan(r#"{"id":5,"result":1]"#, &["5"], false);
        assert_scan(r#"{"id":5]"#, &["5"], false);
        // A member needs a name.
        assert_scan(r#"{"result":1,:"id":5}"#, &[], false);
        assert_scan(r#"{:"id":5}"#, &[], false);
    }

    #[test]
    fn only_an_envelope_result_or_error_marks_a_response() {
        for (frame, response) in [
            (r#"{"id":1,"result":{}}"#, true),
            (r#"{"id":1,"error" : {}}"#, true),
            (r#"{"\u0072\u0065\u0073\u0075\u006c\u0074":1}"#, true),
            (r#"{"method":"x","params":{"result":1,"error":2}}"#, false),
            (r#"{"note":"result","id":1}"#, false),
            (r#"{"results":1}"#, false),
            (r#"{"result"}"#, false),
            (r#"{"id":1}{"result":1}"#, false),
        ] {
            assert_eq!(scan(frame).response, response, "{frame}");
        }
    }

    #[test]
    fn retained_literals_are_bounded() {
        let long = format!(r#"{{"id":"{}"}}"#, "x".repeat(MAX_ID_LITERAL_BYTES));
        assert_scan(&long, &[], false);
        let many = format!("{{{}}}", vec![r#""id":1"#; MAX_ID_LITERALS + 1].join(","));
        let found = scan(&many);
        assert_eq!(found.literals.len(), MAX_ID_LITERALS);
        assert!(!found.complete);
        let nested = |depth: usize| {
            let (open, close) = ("[".repeat(depth), "]".repeat(depth));
            format!(r#"{{"result":{open}{close},"id":1}}"#)
        };
        assert_scan(&nested(MAX_DEPTH - 1), &["1"], true);
        assert_scan(&nested(MAX_DEPTH), &[], false);
        for (frame, gave_up) in [
            (long, true),
            (many, true),
            (nested(MAX_DEPTH), true),
            (nested(MAX_DEPTH - 1), false),
            ("not json".to_string(), false),
        ] {
            assert_eq!(scan(&frame).gave_up, gave_up);
        }
    }

    #[test]
    fn invalid_utf8_in_an_id_is_never_recovered() {
        let mut scanner = EnvelopeIdScanner::new();
        scanner.feed(b"{\"id\":\"\xff\"}");
        assert_eq!(scanner.finish(), EnvelopeIds::default());
    }
}

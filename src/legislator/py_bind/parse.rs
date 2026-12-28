//! Syntax tree of a Python source, within limits on stack and memory.
//!
//! Ruff's parser recurses once per nesting level and never gives up, so an
//! input such as 100,000 opening parentheses would overflow the stack and
//! abort the process. Its lexer does not recurse; a first pass over the real
//! tokens bounds the nesting before the parser runs.

use ruff_python_ast::token::TokenKind;
use ruff_python_ast::{ModModule, PySourceType};
use ruff_python_parser::{Mode, lexer, parse_unchecked_source};

/// Constructs open at one point of an expression: brackets, operators, member
/// accesses, calls. CPython stops at 200 brackets, and at a few thousand
/// chained operators.
const MAX_EXPRESSION_NESTING: usize = 4_000;
/// Nested indentation levels. CPython stops at 100.
const MAX_INDENT_NESTING: usize = 1_000;
/// A token costs up to 90 bytes of tokens and tree, so this is about 180 MB.
/// An 8 MB source file has about a million tokens.
const MAX_TOKENS: usize = 2_000_000;
/// One level of nesting takes at most 8 KiB of stack in a debug build. Only
/// the pages in use are backed by memory.
const PARSER_STACK_BYTES: usize = 64 * 1024 * 1024;

pub(crate) struct Parsed {
    pub(crate) module: ModModule,
    /// Set when the file is not valid Python. The tree then holds what the
    /// parser recovered, which may lack code.
    pub(crate) syntax_error: Option<String>,
}

impl Parsed {
    /// Call this on a thread with enough stack; see [`with_parsed`].
    pub(crate) fn new(source: &str) -> Result<Self, String> {
        check_limits(source)?;
        let parsed = parse_unchecked_source(source, PySourceType::Python);
        let syntax_error = parsed.errors().first().map(|e| {
            let at = usize::from(e.location.start()).min(source.len());
            let line = source.as_bytes()[..at]
                .iter()
                .filter(|&&b| b == b'\n')
                .count()
                + 1;
            format!(
                "line {line} is not valid Python 3 ({}); analysis is incomplete",
                e.error
            )
        });
        Ok(Self {
            module: parsed.into_syntax(),
            syntax_error,
        })
    }
}

/// Parse `source` and hand the tree to `read` on a thread with a large stack:
/// walking and dropping a deep tree recurse like parsing it.
///
/// `Err` says why the file cannot be analyzed at all.
pub(crate) fn with_parsed<T: Send>(
    source: &str,
    read: impl FnOnce(&Parsed) -> T + Send,
) -> Result<T, String> {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("python-parser".into())
            .stack_size(PARSER_STACK_BYTES)
            .spawn_scoped(scope, || Parsed::new(source).map(|parsed| read(&parsed)))
            .map_err(|e| format!("cannot start the Python parser: {e}"))?
            .join()
            .unwrap_or_else(|_| Err("the Python parser failed on this file".into()))
    })
}

fn check_limits(source: &str) -> Result<(), String> {
    let mut lexer = lexer::lex(source, Mode::Module);
    let mut nesting = Nesting::default();
    for _ in 0..MAX_TOKENS {
        let kind = lexer.next_token();
        if kind == TokenKind::EndOfFile {
            return if indent_nesting(source) > MAX_INDENT_NESTING {
                Err(too_deep())
            } else {
                Ok(())
            };
        }
        nesting.add(kind);
        if nesting.total > MAX_EXPRESSION_NESTING {
            return Err(too_deep());
        }
    }
    Err(format!(
        "the file has more than {MAX_TOKENS} tokens and was not analyzed"
    ))
}

fn too_deep() -> String {
    "the file nests code too deeply and was not analyzed".into()
}

/// Upper bound on the expression depth the parser can reach at a token.
///
/// It must also hold for broken code, where the parser recovers in its own
/// way: whatever valid code would not contain ends nothing here.
#[derive(Default)]
struct Nesting {
    total: usize,
    statement: Level,
    /// Open brackets with the token that closes each.
    brackets: Vec<(TokenKind, Level)>,
    /// The logical line has a keyword that starts a block. The parser may take
    /// the rest of the line for its body.
    block: bool,
}

/// What is open between the enclosing bracket and the current token.
#[derive(Default)]
struct Level {
    chain: usize,
    /// Lambdas whose parameter list, which may hold commas, has not ended.
    lambdas: usize,
    /// `yield a, b` takes the commas after it.
    yields: bool,
}

impl Nesting {
    fn top(&mut self) -> &mut Level {
        match self.brackets.last_mut() {
            Some((_, level)) => level,
            None => &mut self.statement,
        }
    }

    /// A list item or statement ended; the next one starts at the same depth.
    fn end_item(&mut self) {
        if !self.block && self.top().lambdas == 0 {
            let level = std::mem::take(self.top());
            self.total -= level.chain;
        }
    }

    fn open(&mut self, closer: TokenKind) {
        self.total += 1;
        self.brackets.push((closer, Level::default()));
    }

    fn close(&mut self, closer: TokenKind) {
        if let Some((_, level)) = self.brackets.pop_if(|(expected, _)| *expected == closer) {
            if self.block {
                self.top().chain += level.chain + 1;
            } else {
                self.total -= level.chain + 1;
            }
        }
        // `f()()()` nests to the left.
        self.extend_chain();
    }

    fn extend_chain(&mut self) {
        self.total += 1;
        self.top().chain += 1;
    }

    fn add(&mut self, kind: TokenKind) {
        use TokenKind as T;
        match kind {
            T::Lpar => self.open(T::Rpar),
            T::Lsqb => self.open(T::Rsqb),
            T::Lbrace => self.open(T::Rbrace),
            T::FStringStart => self.open(T::FStringEnd),
            T::TStringStart => self.open(T::TStringEnd),
            T::Rpar | T::Rsqb | T::Rbrace | T::FStringEnd | T::TStringEnd => self.close(kind),
            T::Newline => {
                if self.brackets.is_empty() && self.statement.lambdas == 0 {
                    *self = Self::default();
                }
            }
            T::Semi if self.brackets.is_empty() => self.end_item(),
            T::Comma if self.brackets.is_empty() => {}
            T::Comma => {
                if !self.top().yields {
                    self.end_item();
                }
            }
            T::Yield => {
                self.extend_chain();
                self.top().yields = true;
            }
            T::While | T::With | T::Try | T::Def | T::Class | T::Except | T::Finally | T::Elif => {
                self.extend_chain();
                self.block = true;
            }
            T::Lambda => {
                self.extend_chain();
                self.top().lambdas += 1;
            }
            T::Colon => {
                self.extend_chain();
                let level = self.top();
                level.lambdas = level.lambdas.saturating_sub(1);
            }
            T::Identifier
            | T::Int
            | T::Float
            | T::Complex
            | T::String
            | T::FStringMiddle
            | T::TStringMiddle
            | T::True
            | T::False
            | T::None
            | T::Comment
            | T::NonLogicalNewline
            | T::Indent
            | T::Dedent => {}
            _ => self.extend_chain(),
        }
    }
}

/// Upper bound on nested indentation. Read from the text, because the parser
/// recovers from an unclosed bracket by treating the lines after it as
/// statements, which the lexer alone does not.
fn indent_nesting(source: &str) -> usize {
    let mut open: Vec<usize> = Vec::new();
    let mut deepest = 0;
    for line in source.split(['\n', '\r']) {
        let text = line.trim_start_matches([' ', '\t', '\x0c']);
        let width = line.len() - text.len();
        if text.is_empty() {
            continue;
        }
        while open.last().is_some_and(|&w| w >= width) {
            open.pop();
        }
        if width > 0 {
            open.push(width);
        }
        deepest = deepest.max(open.len());
    }
    deepest
}

#[cfg(test)]
mod tests;

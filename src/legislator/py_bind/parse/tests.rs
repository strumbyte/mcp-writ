use super::*;

fn count_statements(source: &str) -> Result<(usize, bool), String> {
    with_parsed(source, |p| (p.module.body.len(), p.syntax_error.is_some()))
}

/// `open`, repeated, then a value, then `close` repeated.
fn nested(open: &str, close: &str, depth: usize) -> String {
    format!("x = {}1{}\n", open.repeat(depth), close.repeat(depth))
}

const NESTING_FORMS: &[(&str, &str)] = &[
    ("(", ")"),
    ("[", "]"),
    ("{1: ", "}"),
    ("f(", ")"),
    ("f(a, ", ")"),
    ("[", " for a in b]"),
    ("f'{", "}'"),
    ("lambda: ", ""),
    ("lambda a, b=1: ", ""),
    ("-", ""),
    ("not ", ""),
    ("1 if a else ", ""),
    ("1 ** ", ""),
    ("1 + ", ""),
    ("", ".a"),
    ("", "()"),
    ("", "[0]"),
    ("", ".a(b)"),
];

/// Far past any limit, the file is refused instead of overflowing the stack.
#[test]
fn deep_nesting_is_refused() {
    for (open, close) in NESTING_FORMS {
        let result = count_statements(&nested(open, close, 100_000));
        assert_eq!(result, Err(too_deep()), "{open}…{close}");
        // Also when the brackets never close.
        let result = count_statements(&nested(open, "", 100_000));
        assert!(result.is_err() || open.is_empty(), "{open}…");
    }
    let mut indented = String::new();
    for depth in 0..2_000 {
        indented.push_str(&format!("{}if x:\n", " ".repeat(depth)));
    }
    assert_eq!(count_statements(&indented), Err(too_deep()));
}

/// Broken code the parser recovers from while staying nested, although its
/// brackets, commas, and line ends look like the nesting ended.
#[test]
fn deep_nesting_in_broken_code_is_refused() {
    for unit in [
        "'x' }\n f( ",
        "lambda ; while or ",
        "\n lambda ? ",
        ", }\" \n = f( ",
        "await a, ? \n yield ",
    ] {
        let source = format!("x = ( {}", unit.repeat(100_000));
        assert_eq!(count_statements(&source), Err(too_deep()), "{unit}");
    }
}

/// Just below the limit, the parser stack is large enough to parse, walk, and
/// drop the tree, in a debug build too.
#[test]
fn nesting_below_the_limit_fits_the_stack() {
    for (open, close) in NESTING_FORMS {
        let deepest = (1..=MAX_EXPRESSION_NESTING)
            .rev()
            .step_by(7)
            .find(|&n| check_limits(&nested(open, close, n)).is_ok())
            .unwrap();
        assert!(deepest >= 500, "{open}…{close}: {deepest}");
        let source = format!("def t():\n    {}", nested(open, close, deepest));
        let tools = with_parsed(&source, |parsed| {
            let file = super::super::PyFile::new(&source, parsed);
            file.functions[0].unit().refs().names.len()
        });
        assert!(tools.is_ok(), "{open}…{close}");
    }
    let mut indented = String::new();
    for depth in 0..MAX_INDENT_NESTING {
        indented.push_str(&format!("{}if x:\n", " ".repeat(depth)));
    }
    indented.push_str(&format!("{}pass\n", " ".repeat(MAX_INDENT_NESTING)));
    assert_eq!(count_statements(&indented), Ok((1, false)));
}

/// Length alone is not nesting.
#[test]
fn long_flat_code_is_accepted() {
    for source in [
        format!("x = [{}]\n", "-1, ".repeat(20_000)),
        format!("x = [{}]\n", "f(a + b), ".repeat(20_000)),
        format!("x = [{}]\n", "lambda a, b: a + b, ".repeat(20_000)),
        format!("x = {{{}}}\n", "a: b, ".repeat(20_000)),
        format!("x = {}1\n", "1, ".repeat(20_000)),
        "a = b + c; ".repeat(20_000),
        "x = f(a)\n".repeat(20_000),
        format!("x = (\n{})\n", "    'text'\n".repeat(20_000)),
        "def f(a: int, b=(1, 2)):\n    return a\n".repeat(20_000),
        "class C(A, B):\n    x: int = 1\n".repeat(20_000),
        "with open(a) as f, g() as (h, i):\n    yield a, b\n".repeat(20_000),
        "try:\n    f(a)\nexcept (A, B) as e:\n    x = f'{a:{b}}'\n".repeat(20_000),
        format!("if x:\n    pass\n{}", "elif y:\n    pass\n".repeat(5_000)),
    ] {
        let result = count_statements(&source);
        assert!(
            matches!(result, Ok((_, false))),
            "{result:?}: {}",
            &source[..40]
        );
    }
}

#[test]
fn too_many_tokens_are_refused() {
    let source = "a\n".repeat(MAX_TOKENS / 2 + 1);
    let error = count_statements(&source).unwrap_err();
    assert!(error.contains("tokens"), "{error}");
}

#[test]
fn syntax_errors_name_the_line() {
    let error = |source: &str| with_parsed(source, |p| p.syntax_error.clone()).unwrap();
    assert_eq!(error("x = 1\n"), None);
    assert_eq!(error("\u{feff}x = 1\r\ny = 2\r\n"), None);
    assert_eq!(
        error("#!/usr/bin/env python3\n# -*- coding: utf-8 -*-\n"),
        None
    );
    let python2 = error("x = 1\nprint \"a\"\n").unwrap();
    assert!(
        python2.starts_with("line 2 is not valid Python 3"),
        "{python2}"
    );
}

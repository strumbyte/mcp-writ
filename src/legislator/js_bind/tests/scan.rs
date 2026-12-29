use super::JsFile;

/// Each `/` divides: what follows stays code, and nothing is in doubt.
#[test]
fn slash_after_a_value_divides() {
    for src in [
        "myreturn / 2",
        "lowercase / 2",
        "returnπ / 2",
        "πreturn/2",
        "π\u{200d}return / 2",
        "obj.return / 2",
        "obj?.typeof / 2",
        "obj.await / 2",
        "this.#of / 2",
        "obj.if (x) / 2",
        "async / 2",
        "(count) / 2",
        "wrap(if_(x)) / 2",
        "xs[0] / 2",
        "1. / 2",
        "count++ / 2",
        "obj.return-- / 2",
        "count++ + 1 / 2",
        "n! / 2",
        "xs[0]!! / 2",
        "(count)! / 2",
        "x /= 2",
        "a / b / c / d",
    ] {
        let file = JsFile::new(src, false);
        assert_eq!(file.scan, src.replace('/', "%"));
        assert!(!file.ambiguous, "{src}");
    }
    let file_scan = |src| JsFile::new(src, false).scan;
    assert_eq!(file_scan("'a' / 2"), "    % 2");
    assert_eq!(file_scan("`a` / 2"), "    % 2");
    assert_eq!(file_scan("/a/ / 2"), "    % 2");
    assert_eq!(file_scan("x /* = */ / 2"), "x         % 2");
}

/// Each `/` opens a regular expression, and nothing is in doubt.
#[test]
fn slash_where_a_value_must_come_opens_a_regex() {
    const REGEX: &str = r#"/[)}/"'`]\//gi"#;
    for before in [
        "",
        "x = ",
        "f(",
        "[...",
        "!",
        "!!",
        "a != ",
        "a !== ",
        "x && ",
        "c ? ",
        "x\n!",
        "count = ++ ",
        "x\n++",
        "a % ",
        "return ",
        "return",
        "return\u{2003}",
        "return // why\n",
        "return /* why */ ",
        "case ",
        "typeof ",
        "[...typeof ",
        "(x) => ",
        "if (f(x)) ",
        "if (x) !",
        "while (x) ",
        "with (x) ",
        "for (const [x] of xs) ",
        "for await (x of xs) ",
        "if (x) a(); else ",
        "do ",
        "{ ",
        "; ",
    ] {
        let src = format!("{before}{REGEX}.test(y) / z");
        let file = JsFile::new(&src, false);
        let after = &file.scan[before.len() + REGEX.len()..];
        assert_eq!(after, ".test(y) % z", "{src}");
        let regex = &file.scan[before.len()..before.len() + REGEX.len()];
        assert_eq!(regex.trim(), "", "{src}");
        assert!(!file.ambiguous, "{src}");
    }
}

/// What the `/`, quote, or mark is depends on more than the scan knows.
#[test]
fn doubtful_slashes_and_quotes_are_reported() {
    for src in [
        "if (x) {} /a/.test(y)",
        "x = {} / 2",
        "await /a/",
        "await /* note */ /a/",
        "yield / 2",
        "for (x of /a/.y) {}",
        "of / 2",
        "a > /b/",
        "x = <p>//{f()}</p>",
        "if (x) {} <p>'{f()}'</p>",
        // Nothing closes these on their line.
        "x = 'a\nb'",
        "x = /a\n/",
        // Comments in a script, code in a module.
        "x <!-- `\ny()",
        "--> `\ny()",
        "x\n /* */ --> `\ny()",
        // Not the keyword `return`.
        "\\u{61}return / 2",
    ] {
        assert!(JsFile::new(src, false).ambiguous, "{src}");
    }
    let generic = "x = <T>(a: T) => a";
    assert!(JsFile::new(generic, false).ambiguous);
    assert!(!JsFile::new(generic, true).ambiguous);
    for src in [
        "while (i --> 0) f()",
        "x\n--y",
        "1 << 2",
        "a <! --b",
        "'\\u{61}'",
    ] {
        assert!(!JsFile::new(src, false).ambiguous, "{src}");
    }
}

#[test]
fn comments_end_at_each_kind_of_line_break() {
    for (src, scan) in [
        ("// a\nb", "    \nb"),
        ("// a\rb", "    \nb"),
        ("// a\u{2028}b", "    \n  b"),
        ("// a\u{2029}b", "    \n  b"),
        ("#!/bin/a `'\nb", "           \nb"),
        ("/* a\n*/ b", "    \n   b"),
        ("/* a", "    "),
        ("a\u{feff}b", "a   b"),
    ] {
        let file = JsFile::new(src, false);
        assert_eq!(file.scan, scan, "{src:?}");
        assert!(!file.ambiguous, "{src:?}");
    }
}

#[test]
fn template_interpolations_stay_code() {
    for (src, code) in [
        ("`a${b}c`;", "(b);"),
        ("`${ {a: `}${b}`} }`;", "({a:(b)});"),
        ("`${/}`/}`;", "();"),
        ("`\\${a`;", ";"),
        ("`$${a}`", "(a)"),
        ("`a${b", "(b"),
    ] {
        let file = JsFile::new(src, false);
        assert_eq!(file.scan.len(), src.len());
        let scan: String = file.scan.split_whitespace().collect();
        assert_eq!(scan, code, "{src}");
        assert!(!file.ambiguous, "{src}");
    }
}

/// A long line is not read again from each slash or blank in it.
#[test]
fn long_lines_are_read_once() {
    for part in ["=/[", "a ", "a/ "] {
        let started = std::time::Instant::now();
        JsFile::new(&part.repeat(200_000), false);
        assert!(started.elapsed().as_secs() < 5, "{part}");
    }
}

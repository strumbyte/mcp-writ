use super::*;

fn brace_block_span(src: &str, start: usize) -> Option<BraceBlockSpan> {
    brace_block_span_with_function(src, start, None)
}

#[test]
fn delimiter_scan_treats_keyword_and_update_prefixed_slash_as_regex() {
    for src in [
        r"(return /\)/.test(y))",
        r"(case /\)/.test(y))",
        r"(count += /\)/)",
        r"(count = ++ /\)/)",
        r"(count = -- /\)/)",
    ] {
        assert_eq!(
            find_matching(src, 0, '(', ')'),
            Some(src.len() - 1),
            "{src}"
        );
    }
}

#[test]
fn delimiter_scan_uses_token_context_for_division() {
    for src in [
        "(myreturn / 2)",
        "(lowercase / 2)",
        "(obj.return / 2)",
        "(obj.case / 2)",
        "(obj.else / 2)",
        "(obj.do / 2)",
        "(value = { else: 1, do: 2 } / 2)",
        "(count++ / 2)",
        "(count-- / 2)",
        "(obj.count++ / 2)",
        "(obj.return++ / 2)",
        "(obj.case-- / 2)",
        "(arr[0]++ / 2)",
        "((count)-- / 2)",
        "(async / 2)",
        "({} / 2)",
        "(value = { nested: {} } / 2)",
        r#"(value = { text: "{" } / 2)"#,
        r#"(value = { text: `${{ nested: 1 }}` } / 2)"#,
    ] {
        assert_eq!(
            find_matching(src, 0, '(', ')'),
            Some(src.len() - 1),
            "{src}"
        );
    }
}

#[test]
fn delimiter_scan_still_treats_operator_prefixed_slash_as_regex() {
    let src = r"(value = /\)/)";
    assert_eq!(find_matching(src, 0, '(', ')'), Some(src.len() - 1));
}

#[test]
fn spread_does_not_make_following_return_a_property() {
    for src in [
        r"([...[]]; return /\)/.test(y))",
        r"({...{}}; return /\)/.test(y))",
        r"([.../\)/]; return 1)",
    ] {
        assert_eq!(
            find_matching(src, 0, '(', ')'),
            Some(src.len() - 1),
            "{src}"
        );
    }

    let src = r#"{ const values = [...[]]; return /\}/.test(y); after(); } trail"#;
    let close_end = src.find("} trail").expect("outer close exists") + 1;
    let span = brace_block_span(src, 0).expect("source starts with a brace");
    assert_eq!(span.end, close_end, "{src}");
    assert_eq!(span.body_end + 1, span.end, "{src}");
}

#[test]
fn else_and_do_allow_statement_regex() {
    for src in [
        r"(if (x) { a(); } else /\)/.test(y))",
        r"(if (x) { a(); } else/\)/.test(y))",
        r"(if (x) { a(); } else/* note */ /\)/.test(y))",
        r"(do /\)/.test(y); while (x))",
        r"(do/\)/.test(y); while (x))",
    ] {
        assert_eq!(
            find_matching(src, 0, '(', ')'),
            Some(src.len() - 1),
            "{src}"
        );
    }

    for src in [
        r#"{ if (x) { a(); } else /\{/.test(y); after(); } trail"#,
        r#"{ do /\{/.test(y); while (x); after(); } trail"#,
    ] {
        let close_end = src.find("} trail").expect("outer close exists") + 1;
        let span = brace_block_span(src, 0).expect("source starts with a brace");
        assert_eq!(span.end, close_end, "{src}");
        assert_eq!(span.body_end + 1, span.end, "{src}");
    }

    for body in [r"else /\{/", r"do /\{/"] {
        let src = format!("{body}; after()");
        assert_eq!(scan_js_expression_until(&src, 0), body.len(), "{src}");
    }
}

#[test]
fn else_block_close_still_allows_statement_regex() {
    let src = r#"{ if (x) { a(); } else { b(); } /\{/.test(y); after(); } trail"#;
    let close_end = src.find("} trail").expect("outer close exists") + 1;
    let span = brace_block_span(src, 0).expect("source starts with a brace");
    assert_eq!(span.end, close_end, "{src}");
    assert_eq!(span.body_end + 1, span.end, "{src}");
}

#[test]
fn contextual_keyword_identifiers_use_division() {
    for src in [
        "(of / 2)",
        "(of/2)",
        "(yield/2)",
        "(await/2)",
        "(value = of / 2)",
        "(obj.of / 2)",
        "(for (of / 2;;) {})",
        "(for (x = of / 2;;) {})",
        "(for (x + of / 2;;) {})",
        "(for (; of / 2;) {})",
        "(for (;; of / 2) {})",
        "(of /* note */ / 2)",
        "(yield / 2)",
        "(await / 2)",
        "(yield /* note */ / 2)",
        "(await /* note */ / 2)",
        "(value = yield / 2)",
        "(value = await / 2)",
    ] {
        assert_eq!(
            find_matching(src, 0, '(', ')'),
            Some(src.len() - 1),
            "{src}"
        );
    }

    for body in ["of / 2", "yield / 2", "await / 2"] {
        let src = format!("{{ {body}; after(); }} trail");
        let close_end = src.find("} trail").expect("outer close exists") + 1;
        let span = brace_block_span(&src, 0).expect("source starts with a brace");
        assert_eq!(span.end, close_end, "{src}");
        assert_eq!(span.body_end + 1, span.end, "{src}");
    }
}

#[test]
fn of_after_for_loop_binding_still_allows_regex() {
    for src in [
        r"(for (x of /\)/.test(y)) {})",
        r"(for (x of/\)/.test(y)) {})",
        r"(for (x of/* binding end */ /\)/.test(y)) {})",
        r"(for (x /* binding */ of /\)/.test(y)) {})",
        r"(for (let x of /\)/.test(y)) {})",
        r"(for (const [x] of /\)/.test(y)) {})",
        r"(for (const {x} of /\)/.test(y)) {})",
        r"(for (of of /\)/.test(y)) {})",
        r"(for (let of of /\)/.test(y)) {})",
        r"(async function f() { for await (x of /\)/.test(y)) {} })",
    ] {
        assert_eq!(
            find_matching(src, 0, '(', ')'),
            Some(src.len() - 1),
            "{src}"
        );
    }

    for src in [
        r#"{ for (x of /\\{/.test(y)) { nested("{"); } after(); } trail"#,
        r#"{ for (x of xs) { nested("{"); } /\\{/.test(y); after(); } trail"#,
    ] {
        let close_end = src.find("} trail").expect("outer close exists") + 1;
        let span = brace_block_span(src, 0).expect("source starts with a brace");
        assert_eq!(span.end, close_end, "{src}");
        assert_eq!(span.body_end + 1, span.end, "{src}");
    }
}

#[test]
fn await_and_yield_regexes_require_matching_function_context() {
    for src in [
        r"(async function f() { await /[)]/.test(y); })",
        r"(async function f(): Promise<void> { await /[)]/.test(y); })",
        r"(async function f() { await/[)]/.test(y); })",
        r"(function* f() { yield /[)]/.test(y); })",
        r"(async function* f() { await /[)]/.test(y); yield /[)]/.test(y); })",
        r"(function outer() { async function inner() { await /[)]/.test(y); } })",
        r"(async function outer() { function* inner() { yield /[)]/.test(y); } })",
        r"(async () => await /[)]/.test(y))",
        r"(async x => await /[)]/.test(y))",
        r"(async x /* arrow */ => await /[)]/.test(y))",
        r"(async (): void => await /[)]/.test(y))",
        r"(async (): Promise<void> => await /[)]/.test(y))",
        r"(async (): Array<string | null> => await /[)]/.test(y))",
        r"(async (): { value: string } => await /[)]/.test(y))",
        r"(async x => await foo(/[)]/.test(y), 2))",
        r"(x => async y => await /[)]/.test(y))",
        r"(async x => ({ value: await /[)]/.test(y) }))",
        r"(async function f() { `${await /[)]/.test(y)}`; })",
        r"(function f() { g(async x => await /[)]/.test(y), 2); })",
        r"(function f() { const g = async () => await /[)]/.test(y); })",
        r"(function f() { const g = async () => { await /[)]/.test(y); }; })",
        r"(async function f() { const g = () => await / 2; await /[)]/.test(y); })",
        r"(const obj = { async run() { await /[)]/.test(y); } })",
        r"(const obj = { *gen() { yield /[)]/.test(y); } })",
        r"(const obj = { async *both() { await /[)]/.test(y); yield /[)]/.test(y); } })",
        r"(const obj = { async run(): Promise<void> { await /[)]/.test(y); } })",
        r"(const obj = { async run(): { value: string } { await /[)]/.test(y); } })",
        r"(class C { async run() { await /[)]/.test(y); } *gen() { yield /[)]/.test(y); } })",
        r"(class C { static async run() { await /[)]/.test(y); } })",
        r"(const obj = { async /* prefix */ run() { await /[)]/.test(y); } })",
        r"(const obj = { * /* prefix */ gen() { yield /[)]/.test(y); } })",
        r#"(const obj = { async "run"() { await /[)]/.test(y); } })"#,
        r#"(const obj = { *"gen"() { yield /[)]/.test(y); } })"#,
        r"(class C { async #run() { await /[)]/.test(y); } })",
        r"(class C { *#gen() { yield /[)]/.test(y); } })",
        r"(class C { async *#both() { await /[)]/.test(y); yield /[)]/.test(y); } })",
        r"(const obj = { async [name]() { await /[)]/.test(y); } })",
        r"(const obj = { async [name(1)]() { await /[)]/.test(y); } })",
        r#"(const obj = { *['gen']() { yield /[)]/.test(y); } })"#,
        r#"(class C { async *['both']() { await /[)]/.test(y); yield /[)]/.test(y); } })"#,
        r"(class C { f = async () => { await /[)]/.test(y); } })",
        r"(const obj = { f: async () => await /[)]/.test(y) })",
    ] {
        assert_eq!(
            find_matching(src, 0, '(', ')'),
            Some(src.len() - 1),
            "{src}"
        );
    }

    for src in [
        r"(await / 2)",
        r"(yield / 2)",
        r"(async function f() { yield / 2; })",
        r"(function* f() { await / 2; })",
        r"(async function f() { obj.await / 2; obj.yield / 2; })",
        r"(async function f() { function inner() { await / 2; } })",
        r"(function* f() { function inner() { yield / 2; } })",
        r"(function f() { g(async x => await /[)]/.test(y), await / 2); })",
        r"(function f() { const g = async x => await /[)]/.test(y); await / 2; })",
        r"(async x => (function() { await / 2; }))",
        r"(async x => y => await / 2)",
        r"(async function f() { const g = () => { await / 2; }; })",
        r"(function f() { `${await / 2}`; })",
        r"(async function outer() { const obj = { run() { await / 2; } }; })",
        r"(async function outer() { class C { run() { await / 2; } } })",
        r"(async function outer() { class C { #run() { await / 2; } } })",
        r#"(async function outer() { class C { ['run']() { await / 2; } } })"#,
    ] {
        assert_eq!(
            find_matching(src, 0, '(', ')'),
            Some(src.len() - 1),
            "{src}"
        );
    }
}

#[test]
fn ecmascript_identifier_properties_include_id_only_codepoints() {
    assert!(is_ident_start('\u{037a}'));
    assert!(is_ident_continue_char('\u{037a}'));
    assert!(!is_ident_start('\u{200c}'));
    assert!(!is_ident_start('\u{200d}'));
    assert!(is_ident_continue_char('\u{200c}'));
    assert!(is_ident_continue_char('\u{200d}'));
}

#[test]
fn unicode_identifier_suffixes_do_not_become_keywords() {
    for src in [
        "(πreturn / 2)",
        "(πreturn/2)",
        "(πcase / 2)",
        "(returnπ / 2)",
        "(π\u{2003}return /\\)/)",
        "(return\u{2003}/\\)/)",
    ] {
        assert_eq!(
            find_matching(src, 0, '(', ')'),
            Some(src.len() - 1),
            "{src}"
        );
    }

    for body in ["πreturn / 2", "πcase / 2"] {
        let src = format!("{{ {body}; after(); }} trail");
        let close_end = src.find("} trail").expect("outer close exists") + 1;
        let span = brace_block_span(&src, 0).expect("source starts with a brace");
        assert_eq!(span.end, close_end, "{src}");
        assert_eq!(span.body_end + 1, span.end, "{src}");

        let src = format!("{body}; after()");
        assert_eq!(scan_js_expression_until(&src, 0), body.len(), "{src}");
    }
}

#[test]
fn brace_scan_uses_token_context_for_division() {
    for body in ["myreturn / 2", "{} / 2", "count++ / 2", "count-- / 2"] {
        let src = format!("{{ const x = {body}; }};");
        let close_end = src.rfind('}').expect("outer close exists") + 1;
        let span = brace_block_span(&src, 0).expect("source starts with a brace");
        assert_eq!(span.end, close_end, "{src}");
        assert_eq!(span.body_end + 1, span.end, "{src}");
    }
}

#[test]
fn scans_skip_regex_after_statement_block() {
    let src = r#"(if (x) { s = "{"; } /* comment */ /\)/.test(y))"#;
    assert_eq!(find_matching(src, 0, '(', ')'), Some(src.len() - 1));

    let src = r#"{ if (x) { s = "{"; } /* comment */ /\\{/.test(y); } trail"#;
    let close_end = src.find("} trail").expect("outer close exists") + 1;
    let span = brace_block_span(src, 0).expect("source starts with a brace");
    assert_eq!(span.end, close_end, "{src}");
    assert_eq!(span.body_end + 1, span.end, "{src}");
}

#[test]
fn comment_before_object_open_does_not_make_following_slash_regex() {
    for body in [
        "value = /* object */ { nested: {} } / 2",
        "value = // object\n { nested: {} } / 2",
        "value = /* object */ function() /* body */ { nested(\"{\"); } / 2",
        "value = function named() /* body */ { nested(\"{\"); } / 2",
        "value = function({ nested: {} }) { nested(\"{\"); } / 2",
        "value = async function() /* body */ { nested(\"{\"); } / 2",
        "value = function* named() { nested(\"{\"); } / 2",
        "value = /* object */ class /* body */ { m() { nested(\"{\"); } } / 2",
        "value = class Named { m() { nested(\"{\"); } } / 2",
        "value = class Named extends Base /* body */ { m() { nested(\"{\"); } } / 2",
        "value = class extends mix({ nested: {} }) { m() { nested(\"{\"); } } / 2",
        "value = class Outer extends class Inner {} { m() { nested(\"{\"); } } / 2",
    ] {
        let src = format!("{{ const {body}; after(); }} trail");
        let close_end = src.find("} trail").expect("outer close exists") + 1;
        let span = brace_block_span(&src, 0).expect("source starts with a brace");
        assert_eq!(span.end, close_end, "{src}");
        assert_eq!(span.body_end + 1, span.end, "{src}");

        let src = format!("({body})");
        assert_eq!(
            find_matching(&src, 0, '(', ')'),
            Some(src.len() - 1),
            "{src}"
        );

        let src = format!("{body}; after()");
        assert_eq!(scan_js_expression_until(&src, 0), body.len(), "{src}");
    }
}

#[test]
fn function_and_class_declarations_still_allow_following_regex() {
    for body in [
        "function declared() { nested(\"{\"); }",
        "async function declared() { nested(\"{\"); }",
        "class Declared { m() { nested(\"{\"); } }",
    ] {
        let src = format!("{{ {body} /\\{{/.test(y); after(); }} trail");
        let close_end = src.find("} trail").expect("outer close exists") + 1;
        let span = brace_block_span(&src, 0).expect("source starts with a brace");
        assert_eq!(span.end, close_end, "{src}");
        assert_eq!(span.body_end + 1, span.end, "{src}");
    }
}

#[test]
fn identifier_after_statement_brace_makes_following_slash_division() {
    for body in [
        "if (ready) {} x/2",
        "if (ready) {} x / 2",
        "if (ready) {} x /* comment */ / 2",
    ] {
        let src = format!("{{ {body}; after(); }} trail");
        let close_end = src.find("} trail").expect("outer close exists") + 1;
        let span = brace_block_span(&src, 0).expect("source starts with a brace");
        assert_eq!(span.end, close_end, "{src}");
        assert_eq!(span.body_end + 1, span.end, "{src}");
    }
}

#[test]
fn direct_statement_brace_regex_survives_whitespace_and_comments() {
    for body in [
        "if (ready) {} /\\{/.test(y)",
        "if (ready) {} /* comment */ /\\{/.test(y)",
        "if (ready) {} // comment\n /\\{/.test(y)",
    ] {
        let src = format!("{{ {body}; after(); }} trail");
        let close_end = src.find("} trail").expect("outer close exists") + 1;
        let span = brace_block_span(&src, 0).expect("source starts with a brace");
        assert_eq!(span.end, close_end, "{src}");
        assert_eq!(span.body_end + 1, span.end, "{src}");
    }
}

#[test]
fn label_and_case_colons_allow_following_statement_block() {
    for body in [
        "label: { nested(\"{\"); } /\\{/.test(y)",
        "switch (kind) { case 1: { nested(\"{\"); } /\\{/.test(y) }",
        "switch (kind) { default: { nested(\"{\"); } /\\{/.test(y) }",
        "switch (kind) { case 1: foo()\n default: { nested(\"{\"); } /\\{/.test(y) }",
        "switch (kind) { case ready ? 1 : { nested: {} }: { nested(\"{\"); } /\\{/.test(y) }",
        "switch (kind) { case ready ? .5 : 1: { nested(\"{\"); } /\\{/.test(y) }",
        "switch (kind) { case value?.kind: { nested(\"{\"); } /\\{/.test(y) }",
        "switch (kind) { case value ?? fallback: { nested(\"{\"); } /\\{/.test(y) }",
        "switch (kind) { case [ready ? 1 : 2]: { nested(\"{\"); } /\\{/.test(y) }",
    ] {
        let src = format!("{{ {body}; after(); }} trail");
        let close_end = src.find("} trail").expect("outer close exists") + 1;
        let span = brace_block_span(&src, 0).expect("source starts with a brace");
        assert_eq!(span.end, close_end, "{src}");
        assert_eq!(span.body_end + 1, span.end, "{src}");
    }
}

#[test]
fn object_and_conditional_colons_keep_expression_braces() {
    for body in [
        "value = { label: {} } / 2",
        "value = { case: {}, default: {} } / 2",
        "value = ready ? { a: {} } : { b: {} } / 2",
    ] {
        let src = format!("{{ const {body}; after(); }} trail");
        let close_end = src.find("} trail").expect("outer close exists") + 1;
        let span = brace_block_span(&src, 0).expect("source starts with a brace");
        assert_eq!(span.end, close_end, "{src}");
        assert_eq!(span.body_end + 1, span.end, "{src}");
    }
}

#[test]
fn comments_around_postfix_update_do_not_make_following_slash_regex() {
    for body in [
        "count++ / 2",
        "count /* note */ ++ / 2",
        "count /* note */ -- / 2",
        "count++ /* note */ / 2",
        "count++ // note =\n / 2",
        "value = \"http://example\" / 2",
        "count = ++ /* note */ /\\{/.test(y)",
    ] {
        let src = format!("{{ {body}; after(); }} trail");
        let close_end = src.find("} trail").expect("outer close exists") + 1;
        let span = brace_block_span(&src, 0).expect("source starts with a brace");
        assert_eq!(span.end, close_end, "{src}");
        assert_eq!(span.body_end + 1, span.end, "{src}");
    }
}

#[test]
fn repeated_division_slashes_use_scanner_state() {
    for count in [500usize, 1000, 2000, 20000] {
        let body = format!("x{}", "/1".repeat(count));
        let src = format!("{{ {body}; after(); }} trail");
        let close_end = src.find("} trail").expect("outer close exists") + 1;
        let span = brace_block_span(&src, 0).expect("source starts with a brace");
        assert_eq!(span.end, close_end);
        assert_eq!(span.body_end + 1, span.end);
    }
}

#[test]
fn regex_character_class_slashes_do_not_hide_following_division() {
    for body in [
        "const re = /[//]/; x / 2",
        "const re = /[//]/g; x / 2",
        "const re = /[a//b]/; x / 2",
    ] {
        let src = format!("{{ {body}; after(); }} trail");
        let close_end = src.find("} trail").expect("outer close exists") + 1;
        let span = brace_block_span(&src, 0).expect("source starts with a brace");
        assert_eq!(span.end, close_end, "{src}");
        assert_eq!(span.body_end + 1, span.end, "{src}");

        let src = format!("({body})");
        assert_eq!(
            find_matching(&src, 0, '(', ')'),
            Some(src.len() - 1),
            "{src}"
        );
    }
}

#[test]
fn trailing_line_comments_preserve_following_regex_context() {
    for body in [
        "value = // regex\n /\\{/.test(y)",
        "return // regex\n /\\{/.test(y)",
        "count = ++ // regex\n /\\{/.test(y)",
    ] {
        let src = format!("{{ {body}; after(); }} trail");
        let close_end = src.find("} trail").expect("outer close exists") + 1;
        let span = brace_block_span(&src, 0).expect("source starts with a brace");
        assert_eq!(span.end, close_end, "{src}");
        assert_eq!(span.body_end + 1, span.end, "{src}");
    }

    let padding = "x".repeat(2048);
    let body = format!("value = // {padding}\n /\\{{/.test(y)");
    let src = format!("{{ {body}; after(); }} trail");
    let close_end = src.find("} trail").expect("outer close exists") + 1;
    let span = brace_block_span(&src, 0).expect("source starts with a brace");
    assert_eq!(span.end, close_end, "{src}");
    assert_eq!(span.body_end + 1, span.end, "{src}");
}

#[test]
fn ts_return_annotation_preserves_function_expression_close() {
    for body in [
        "value = function(): Result { nested(\"{\"); } / 2",
        "value = function named(): Promise<Result> { nested(\"{\"); } / 2",
        "value = function(): { ok: boolean } { nested(\"{\"); } / 2",
        "value = function(): Promise<{ ok: boolean }> { nested(\"{\"); } / 2",
        "value = async function() /* ret */ : /* type */ Result /* body */ { nested(\"{\"); } / 2",
        "value = function(): Result | { ok: boolean } { nested(\"{\"); } / 2",
        "value = function(): () => Result { nested(\"{\"); } / 2",
    ] {
        let src = format!("{{ const {body}; after(); }} trail");
        let close_end = src.find("} trail").expect("outer close exists") + 1;
        let span = brace_block_span(&src, 0).expect("source starts with a brace");
        assert_eq!(span.end, close_end, "{src}");
        assert_eq!(span.body_end + 1, span.end, "{src}");
    }
}

#[test]
fn ts_return_annotation_keeps_function_declarations_statement_close() {
    for body in [
        "function declared(): Result { nested(\"{\"); }",
        "function declared(): Promise<{ ok: boolean }> { nested(\"{\"); }",
    ] {
        let src = format!("{{ {body} /\\{{/.test(y); after(); }} trail");
        let close_end = src.find("} trail").expect("outer close exists") + 1;
        let span = brace_block_span(&src, 0).expect("source starts with a brace");
        assert_eq!(span.end, close_end, "{src}");
        assert_eq!(span.body_end + 1, span.end, "{src}");
    }
}

/// TS postfix non-null assertion: `n!` after an expression atom ends
/// the expression, so a following slash is division — the same rule as
/// the `count++` postfix update operators.
#[test]
fn delimiter_scan_treats_ts_postfix_nonnull_slash_as_division() {
    for src in [
        "(n! / 2)",
        "(obj.count! / 2)",
        "(arr[0]! / 2)",
        "((count)! / 2)",
        "(n!! / 2)",
    ] {
        assert_eq!(
            find_matching(src, 0, '(', ')'),
            Some(src.len() - 1),
            "{src}"
        );
    }
}

/// Prefix logical-not still admits a regex: `!/re/` applies `!` to
/// the literal, in expression-expected position or after another `!`.
#[test]
fn delimiter_scan_treats_prefix_not_slash_as_regex() {
    for src in [
        r"(!/\)/.test(y))",
        r"(x = !/\)/)",
        r"(!!/\)/.test(y))",
        r"(return !/\)/.test(y))",
        r"(if (x) !/\)/.test(y))",
        r"(while (x) !/\)/.test(y))",
        r"(a != /\)/)",
        r"(a !== /\)/)",
    ] {
        assert_eq!(
            find_matching(src, 0, '(', ')'),
            Some(src.len() - 1),
            "{src}"
        );
    }
}

#[test]
fn initializer_type_argument_ranges_keep_extended_boundary() {
    let src = "factory<A,B>(value), next";
    let scan = scan_js_initializer_until_with_function(src, 0, None);
    assert_eq!(scan.end, src.find(", next").expect("boundary"), "{src}");
    assert!(!scan.unresolved, "{src}");
    assert_eq!(
        scan.type_ranges,
        vec![(
            src.find('<').expect("type args open"),
            src.find('>').expect("type args close") + 1,
        )],
        "{src}"
    );
}

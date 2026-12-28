use super::super::tests::bind_js;
use super::*;

fn nested_inline_registrations(depth: usize, filler_bytes: usize) -> String {
    let mut src = String::new();
    for i in 0..depth {
        src.push_str(&format!("server.tool(\"t{i}\", () => {{\n"));
    }
    src.push_str("const filler = \"");
    src.push_str(&"x".repeat(filler_bytes));
    src.push_str("\";\n");
    for _ in 0..depth {
        src.push_str("});\n");
    }
    src
}

fn nested_compound_registrations(depth: usize, filler_bytes: usize) -> String {
    let mut src = String::new();
    for i in 0..depth {
        src.push_str(&format!("server.tool(\"t{i}\", wrap("));
    }
    src.push('"');
    src.push_str(&"x".repeat(filler_bytes));
    src.push('"');
    for _ in 0..depth {
        src.push_str("))");
    }
    src.push(';');
    src
}

fn classify_last_arg(src: &str) -> (ArgClass, usize, usize) {
    let args = top_level_args(src);
    let &(lo, hi) = args
        .ranges
        .last()
        .expect("the splitter keeps a trailing arg");
    (classify_arg(src, lo, hi), lo, hi)
}

#[test]
fn inline_body_span_cannot_cross_argument_end() {
    for filler in [
        "// {",
        "// }",
        "/* { */",
        "/* } */",
        "const re = /{/;",
        "const re = /}/;",
    ] {
        let src = format!(", () => {{\n{filler}\n}});\nserver.tool(\"later\", () => {{}});");
        let (class, lo, hi) = classify_last_arg(&src);
        let ArgClass::Inline {
            body_start,
            body_end,
            ..
        } = class
        else {
            panic!("brace callback must classify inline for filler {filler:?}");
        };
        assert!(body_start >= lo, "body starts before its argument");
        assert!(
            body_end <= hi,
            "body end {body_end} crosses argument end {hi} for filler {filler:?}"
        );
    }
}

#[test]
fn mismatched_brace_depth_cannot_cross_argument_end() {
    let src = ", () => {\n{ ]\n});\nserver.tool(\"later\", () => {});";
    let (class, _, hi) = classify_last_arg(src);
    if let ArgClass::Inline { body_end, .. } = class {
        assert!(
            body_end <= hi,
            "body end {body_end} crosses argument end {hi}"
        );
    }
}

#[test]
fn unterminated_block_comment_does_not_escape_argument_end() {
    let src = ", () => 1 /*";
    let (class, _, hi) = classify_last_arg(src);
    let ArgClass::Inline { body_end, .. } = class else {
        panic!("expression callback must classify inline");
    };
    assert_eq!(hi, src.len());
    assert!(
        body_end <= hi,
        "body end {body_end} crosses argument end {hi}"
    );
}

#[test]
fn mismatched_delimiters_do_not_pull_callback_body_from_after_argument_end() {
    let src = ", ((x]] => 1) ) => { child_process.exec(\"x\"); }";
    let (class, _, hi) = classify_last_arg(src);
    if let ArgClass::Inline { body_end, .. } = class {
        assert!(
            body_end <= hi,
            "body end {body_end} crosses argument end {hi}"
        );
    }
}

#[test]
fn arrow_parameter_matching_follows_template_and_regex_atoms() {
    for params in [
        "value = `((`",
        "value = `))`",
        "value = /\\(/",
        "value = /\\)/",
    ] {
        let src = format!(", ({params}) => child_process.exec(value));");
        let (class, _, _) = classify_last_arg(&src);
        assert!(
            matches!(class, ArgClass::Inline { .. }),
            "parameter default {params:?} must not hide the arrow callback"
        );
    }
}

/// The copied-body counter is a hard upper bound: a small injected
/// budget exercises the same production charging path without allocating
/// the full 32 MiB production allowance.
#[test]
fn inline_copies_stop_before_exceeding_the_body_budget() {
    let body_budget = 4 * 1024;
    let src = nested_inline_registrations(16, 1024);
    let (bindings, _) = bind_js_with_limits(&src, 1024 * 1024, body_budget);
    let retained: usize = bindings.iter().map(|b| b.body.len()).sum();
    assert!(
        retained <= body_budget,
        "copied inline bodies exceeded the budget: {retained} > {body_budget}"
    );
    let handler = bindings
        .iter()
        .find(|b| {
            b.tool_name != "<unbound>"
                && b.warning
                    .as_deref()
                    .is_some_and(|w| w.contains("retained-body budget"))
        })
        .expect("a named over-budget handler must be diagnosed");
    assert!(
        !handler.bound && handler.body.is_empty(),
        "the named over-budget handler must be empty and Unbound: {handler:?}"
    );
}

/// Overlapping inline bodies are retained once per nested registration
/// unless the binder charges them to an input-linear aggregate budget
/// before copying.
#[test]
fn nested_inline_callback_retention_stays_linear_in_source_size() {
    let src = nested_inline_registrations(96, 512 * 1024);
    let bindings = bind_js(&src);
    let retained: usize = bindings.iter().map(|b| b.body.len()).sum();
    let linear_bound = RETAINED_BODY_INPUT_MULTIPLIER * src.len();
    assert!(
        linear_bound < MAX_FUNCTION_BODY_BYTES,
        "this fixture must exercise the input-linear bound below the absolute ceiling"
    );
    assert!(
        retained <= linear_bound,
        "retained inline bodies must stay linear in the source size: \
             {retained} bytes retained from {} source bytes",
        src.len()
    );
    assert!(
        bindings.iter().any(|b| b.bound && !b.body.is_empty()),
        "the in-budget prefix must still be analyzed rather than denying every body"
    );
    assert!(
        bindings.iter().any(|b| b
            .warning
            .as_deref()
            .is_some_and(|w| w.contains("retained-body budget"))),
        "budget exhaustion must be visible: {bindings:?}"
    );
}

/// The registration-count cap must not silently drop the first registration
/// past it: the diagnostic record is extra, Unbound, and cannot displace a
/// retained binding.
#[test]
fn binding_cap_exhaustion_is_extra_unbound_and_visible() {
    let mut src = String::new();
    for i in 0..=MAX_TOOL_BINDINGS {
        src.push_str(&format!("server.tool(\"t{i}\", () => {{}});\n"));
    }
    let bindings = bind_js(&src);
    assert_eq!(bindings.len(), MAX_TOOL_BINDINGS + 1);
    let note = bindings.last().expect("bindings include the analysis note");
    assert_eq!(note.tool_name, "<unbound>");
    assert!(!note.bound);
    let expected = format!("{MAX_TOOL_BINDINGS}-binding limit");
    assert!(
        note.warning
            .as_deref()
            .is_some_and(|w| w.contains(&expected)),
        "the cap reason must be visible: {note:?}"
    );
}

/// A `.tool` token without a call argument list is not a registration:
/// after the cap fills, it must not manufacture a truncation diagnostic.
#[test]
fn non_call_tool_tokens_do_not_trigger_binding_cap() {
    let mut src = String::new();
    for i in 0..MAX_TOOL_BINDINGS {
        src.push_str(&format!("server.tool(\"t{i}\", () => {{}});\n"));
    }
    src.push_str("server.tool;\n");
    let bindings = bind_js(&src);
    assert_eq!(
        bindings.len(),
        MAX_TOOL_BINDINGS,
        "a non-call token must not add the analysis note: {:?}",
        bindings.last()
    );
}

/// The production parse-work ceiling is input-linear as well as absolutely
/// capped: this small fixture must exhaust long before the 128 MiB ceiling
/// that applies only to a maximum-sized source.
#[test]
fn nested_compound_registration_scans_are_linear_in_source_size() {
    let src = nested_compound_registrations(32, 16 * 1024);
    let bindings = bind_js(&src);
    let expected_limit = PARSE_WORK_INPUT_MULTIPLIER * src.len();
    assert!(
        expected_limit < MAX_JS_BIND_PARSE_WORK_BYTES,
        "this fixture must exercise the input-linear bound below the absolute ceiling"
    );
    let expected_limit_text = expected_limit.to_string();
    assert!(
        bindings
            .iter()
            .any(|b| b.warning.as_deref().is_some_and(
                |w| w.contains("parse work budget") && w.contains(&expected_limit_text)
            )),
        "parse exhaustion must use the input-linear limit {expected_limit}: {bindings:?}"
    );
}

/// Compound callbacks retain no body at all, so only parse-work accounting
/// stops nested registrations from rescanning their overlapping suffixes.
#[test]
fn nested_compound_registration_scans_stop_at_parse_budget() {
    let src = nested_compound_registrations(32, 16 * 1024);
    let (bindings, _) = bind_js_with_limits(&src, 64 * 1024, 1024 * 1024);
    assert!(
        bindings.len() < 16,
        "the parse budget must stop the overlapping rescan early: {} bindings",
        bindings.len()
    );
    assert!(
        bindings.iter().any(|b| b
            .warning
            .as_deref()
            .is_some_and(|w| w.contains("parse work budget"))),
        "parse exhaustion must be visible on a binding: {bindings:?}"
    );
    let note = bindings.last().expect("bindings include the analysis note");
    assert!(!note.bound, "the analysis note stays denied: {note:?}");
    assert!(
        note.warning
            .as_deref()
            .is_some_and(|w| w.contains("analysis is incomplete")),
        "parse exhaustion must become an analysis-level incomplete record: {note:?}"
    );
}

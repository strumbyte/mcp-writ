use super::*;
use std::path::Path;

fn fixture(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/py_mcp")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn bind_python(src: &str) -> Vec<PyBinding> {
    with_parsed(src, |parsed| super::bind_python(&PyFile::new(src, parsed))).unwrap()
}

fn bound_names(src: &str) -> Vec<String> {
    bind_python(src)
        .into_iter()
        .filter(|b| b.unbound.is_none())
        .map(|b| b.tool_name)
        .collect()
}

#[test]
fn decorator_uses_function_name() {
    let src = fixture("fastmcp_literal.py");
    let names = bound_names(&src);
    assert!(names.contains(&"read_file".into()), "{names:?}");
    let b = bind_python(&src)
        .into_iter()
        .find(|b| b.tool_name == "read_file")
        .unwrap();
    assert_eq!(b.function_name.as_deref(), Some("read_file"));
    assert_eq!(b.unbound, None);
}

#[test]
fn decorator_literal_name_kwarg() {
    let src = fixture("named_tool.py");
    let names = bound_names(&src);
    assert!(names.contains(&"custom_read".into()), "{names:?}");
    let b = bind_python(&src)
        .into_iter()
        .find(|b| b.tool_name == "custom_read")
        .unwrap();
    assert_eq!(b.function_name.as_deref(), Some("impl_read"));
}

#[test]
fn server_tool_decorator() {
    let src = r#"
@server.tool()
def list_files(path: str):
    return os.listdir(path)
"#;
    assert_eq!(bound_names(src), vec!["list_files"]);
}

#[test]
fn add_tool_literal() {
    let src = fixture("add_tool_literal.py");
    let names = bound_names(&src);
    assert!(names.contains(&"literal_tool".into()), "{names:?}");
    let b = bind_python(&src)
        .into_iter()
        .find(|b| b.tool_name == "literal_tool")
        .unwrap();
    assert_eq!(b.function_name.as_deref(), Some("handle_literal"));
    assert!(b.function.is_some());
}

/// F9: the same `def` name twice is not a provable handler — the
/// runtime's registered function depends on evaluation order, so the
/// binding is Unbound rather than first-match attributed.
#[test]
fn duplicate_function_name_is_unbound() {
    let src = r#"
@server.tool()
def read_file(path: str):
    return safe_read(path)

@server.tool()
def read_file(path: str):
    return os.system(path)
"#;
    let bindings = bind_python(src);
    let named: Vec<_> = bindings
        .iter()
        .filter(|b| b.tool_name == "read_file")
        .collect();
    assert_eq!(named.len(), 2, "{bindings:?}");
    assert!(
        named.iter().all(|b| b
            .unbound
            .as_deref()
            .is_some_and(|w| w.contains("defined more than once"))),
        "{bindings:?}"
    );
}

/// F9: `add_tool("name", handler)` with two `handler` definitions —
/// the runtime binding is ambiguous, so the result is Unbound.
#[test]
fn add_tool_duplicate_handler_is_unbound() {
    let src = r#"
def handler():
    return 1
def handler():
    return 2
mcp.add_tool("dup_tool", handler)
"#;
    let bindings = bind_python(src);
    let b = bindings.iter().find(|b| b.tool_name == "dup_tool").unwrap();
    assert!(
        b.unbound
            .as_deref()
            .is_some_and(|w| w.contains("defined more than once")),
        "{bindings:?}"
    );
}

#[test]
fn dynamic_name_is_unbound() {
    let src = fixture("unbound_dynamic.py");
    let bindings = bind_python(&src);
    assert!(
        bindings
            .iter()
            .any(|b| b.unbound.as_deref().is_some_and(|w| w.contains("Unbound"))),
        "{bindings:?}"
    );
    assert!(
        !bindings
            .iter()
            .any(|b| b.unbound.is_none() && b.tool_name == "dynamic")
    );
}

#[test]
fn add_tool_dynamic_first_arg_unbound() {
    let src = r#"
def fn():
    return 1
mcp.add_tool(os.environ["X"], fn)
"#;
    let bindings = bind_python(src);
    assert!(bindings.iter().any(|b| b.unbound.is_some()));
    assert!(!bindings.iter().any(|b| b.unbound.is_none()));
}

#[test]
fn multiline_decorator_name() {
    let src = r#"
@mcp.tool(
    name="pretty",
    description="x",
)
def inner():
    pass
"#;
    assert_eq!(bound_names(src), vec!["pretty"]);
}

#[test]
fn japanese_description_before_name_does_not_panic() {
    let src = r#"
@mcp.tool(description="説明", name="read_file")
def read_file(path):
    return open(path).read()
"#;
    let names = bound_names(src);
    assert_eq!(names, vec!["read_file"]);
}

#[test]
fn emoji_description_before_name_does_not_panic() {
    let src = r#"
@mcp.tool(description="🔍", name="scan")
def scan(path):
    return path
"#;
    assert_eq!(bound_names(src), vec!["scan"]);
}

/// A `def`-less run of tool decorators must not stack one owned
/// `String` per attacker line: `pending` is bounded by the same cap
/// as the bindings it feeds, and the truncation surfaces as a
/// separate analysis-level record rather than silent loss.
#[test]
fn decorator_run_past_the_cap_is_bounded_and_marked() {
    let mut src = String::new();
    for i in 0..MAX_TOOL_BINDINGS + 64 {
        src.push_str(&format!("@mcp.tool(name=\"t{i}\")\n"));
    }
    src.push_str("def handler():\n    return 1\n");
    let bindings = bind_python(&src);
    assert!(
        bindings.len() <= MAX_TOOL_BINDINGS + 1,
        "retained bindings stay in the cap plus one analysis record: {}",
        bindings.len()
    );
    assert!(
        bindings.iter().any(|b| b
            .unbound
            .as_deref()
            .is_some_and(|w| w.contains("binding limit"))),
        "the truncated run is diagnosed: {bindings:?}"
    );
    // The bindings the cap could still emit keep their real names —
    // truncation drops only what the run held beyond the limit.
    assert!(
        bindings.iter().any(|b| b.unbound.is_none()),
        "retained decorators still bind: {bindings:?}"
    );
}

/// With one `out` slot left, a capped run's retained binding still
/// fills it — the truncation note is appended as a separate Unbound
/// record that `cross_validate_source` reports, never folded onto
/// that binding.
#[test]
fn cap_warning_never_displaces_a_retained_binding() {
    use crate::legislator::cross_validator::cross_validate_source;
    use crate::legislator::source_bind::{InterpreterKind, analyze_source};

    let mut src = String::new();
    for i in 0..MAX_TOOL_BINDINGS - 1 {
        src.push_str(&format!(
            "@mcp.tool(name=\"r{i}\")\ndef r{i}():\n    return 1\n"
        ));
    }
    for i in 0..MAX_TOOL_BINDINGS + 8 {
        src.push_str(&format!("@mcp.tool(name=\"t{i}\")\n"));
    }
    src.push_str("def last():\n    return 2\n");
    let bindings = bind_python(&src);
    let retained: Vec<_> = bindings.iter().filter(|b| b.unbound.is_none()).collect();
    assert_eq!(retained.len(), MAX_TOOL_BINDINGS, "{bindings:?}");
    let last = retained.last().expect("the run's retained binding");
    assert!(
        last.unbound.is_none(),
        "the retained binding is preserved clean: {last:?}"
    );
    let notes: Vec<_> = bindings.iter().filter(|b| b.unbound.is_some()).collect();
    assert_eq!(notes.len(), 1, "one analysis-level note: {bindings:?}");
    assert!(
        notes[0]
            .unbound
            .as_deref()
            .is_some_and(|w| w.contains("binding limit")),
        "{notes:?}"
    );
    // The note travels as an Unbound record: it lands in the
    // analysis warnings and in the cross-validation verdicts.
    let analysis = analyze_source(Path::new("cap_test.py"), InterpreterKind::Python, &src);
    assert!(
        analysis
            .warnings
            .iter()
            .any(|w| w.contains("binding limit")),
        "analysis warnings carry the note: {:?}",
        analysis.warnings
    );
    let result = cross_validate_source(&analysis.tools, &[]);
    assert!(
        result
            .warnings
            .iter()
            .any(|v| v.reason.contains("binding limit")),
        "the note reaches cross_validate_source: {:?}",
        result.warnings
    );
}

/// Filling `out` with legitimate bindings is a different truncation
/// than a pending-run overflow: it is tracked separately and still
/// produces the analysis-level diagnostic when later decorators go
/// unanalyzed.
#[test]
fn output_cap_truncation_is_diagnosed() {
    let mut src = String::new();
    for i in 0..MAX_TOOL_BINDINGS / 2 + 8 {
        src.push_str(&format!(
            "@mcp.tool(name=\"a{i}\")\n@mcp.tool(name=\"b{i}\")\ndef r{i}():\n    return 1\n"
        ));
    }
    let bindings = bind_python(&src);
    assert_eq!(
        bindings.iter().filter(|b| b.unbound.is_none()).count(),
        MAX_TOOL_BINDINGS,
        "{bindings:?}"
    );
    let notes: Vec<_> = bindings.iter().filter(|b| b.unbound.is_some()).collect();
    assert_eq!(notes.len(), 1, "one analysis-level note: {bindings:?}");
    let w = notes[0].unbound.as_deref().unwrap_or_default();
    assert!(w.contains("binding limit was reached"), "{w}");
    assert!(!w.contains("decorator run"), "{w}");
}

/// The drain-loop's own output-cap return produces the same
/// diagnostic: stacked decorators overflowing `out` mid-drain are
/// reported, not silently dropped.
#[test]
fn drain_loop_output_cap_produces_the_diagnostic() {
    let mut src = String::new();
    for i in 0..MAX_TOOL_BINDINGS - 1 {
        src.push_str(&format!(
            "@mcp.tool(name=\"r{i}\")\ndef r{i}():\n    return 1\n"
        ));
    }
    src.push_str("@mcp.tool(name=\"x\")\n@mcp.tool(name=\"y\")\ndef last():\n    return 2\n");
    let bindings = bind_python(&src);
    assert!(
        bindings
            .iter()
            .any(|b| b.unbound.is_none() && b.tool_name == "x")
    );
    let notes: Vec<_> = bindings.iter().filter(|b| b.unbound.is_some()).collect();
    assert_eq!(notes.len(), 1, "{bindings:?}");
    let w = notes[0].unbound.as_deref().unwrap_or_default();
    assert!(w.contains("binding limit was reached"), "{w}");
    assert!(!w.contains("decorator run"), "{w}");
}

/// `add_tool` registrations share the same output-cap diagnostic —
/// a full `out` there is not silent either.
#[test]
fn add_tool_output_cap_produces_the_diagnostic() {
    let mut src = String::new();
    for i in 0..MAX_TOOL_BINDINGS + 8 {
        src.push_str(&format!("mcp.add_tool(\"t{i}\", f{i})\n"));
    }
    let bindings = bind_python(&src);
    assert_eq!(
        bindings.iter().filter(|b| b.unbound.is_none()).count(),
        MAX_TOOL_BINDINGS,
        "{bindings:?}"
    );
    let notes: Vec<_> = bindings.iter().filter(|b| b.unbound.is_some()).collect();
    assert_eq!(notes.len(), 1, "one analysis-level note: {bindings:?}");
    let w = notes[0].unbound.as_deref().unwrap_or_default();
    assert!(w.contains("binding limit was reached"), "{w}");
}

/// Text that only looks like a registration is not one.
#[test]
fn registrations_are_code_not_text() {
    let src = r#"
def handler(p):
    """mcp.add_tool("doc", handler)"""
    return f"add_tool('text', handler) {p}"  # mcp.add_tool("comment", handler)

class Registry:
    def add_tool(self, name, fn):
        self.tools[name] = fn

mcp.add_tool("real", handler)
"#;
    let bindings = bind_python(src);
    assert_eq!(bindings.len(), 1, "{bindings:?}");
    assert_eq!(bound_names(src), vec!["real"]);
}

#[test]
fn literal_names_are_read_as_python_reads_them() {
    for (literal, name) in [
        (r#""a" "b""#, "ab"),
        (r#""""long""""#, "long"),
        (r#"r"raw""#, "raw"),
        (r#""\x72ead""#, "read"),
        (r#"("paren")"#, "paren"),
    ] {
        let src = format!("@mcp.tool(name={literal})\ndef f():\n    pass\n");
        assert_eq!(bound_names(&src), vec![name], "{literal}");
    }
    for dynamic in ["f\"{x}\"", "NAME", "\"a\" + b", "b\"bytes\""] {
        let src = format!("@mcp.tool({dynamic})\ndef f():\n    pass\n");
        let bindings = bind_python(&src);
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0].tool_name, "f");
        let reason = bindings[0].unbound.as_deref().unwrap_or_default();
        assert!(reason.contains("dynamic tool name"), "{dynamic}: {reason}");
    }
}

#[test]
fn a_decorator_on_any_receiver_registers() {
    let src =
        "@get_server().tool()\ndef f():\n    pass\n@servers[0].tool\nasync def g():\n    pass\n";
    assert_eq!(bound_names(src), vec!["f", "g"]);
}

#[test]
fn a_class_registered_as_a_tool_is_reported() {
    let bindings = bind_python("@mcp.tool()\nclass Reader:\n    pass\n");
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0].tool_name, "Reader");
    assert!(bindings[0].unbound.is_some());
}

/// A file Python would not run proves nothing, but its tools are still listed.
#[test]
fn a_syntax_error_leaves_every_tool_unproven() {
    use crate::legislator::source_bind::{InterpreterKind, analyze_source};
    let src = "@mcp.tool()\ndef first(p):\n    return p\n\nx = = 1\n\n@mcp.tool()\ndef second(p):\n    return p\n";
    let analysis = analyze_source(Path::new("s.py"), InterpreterKind::Python, src);
    for name in ["first", "second"] {
        let tool = analysis.tools.iter().find(|t| t.tool_name == name).unwrap();
        assert!(tool.bound && !tool.complete, "{tool:?}");
    }
    assert!(
        analysis
            .warnings
            .iter()
            .all(|w| w.contains("line 5 is not valid Python 3")),
        "{:?}",
        analysis.warnings
    );
}

#[test]
fn a_file_past_the_limits_is_reported_as_unanalyzed() {
    use crate::legislator::source_bind::{InterpreterKind, analyze_source};
    let src = format!(
        "@mcp.tool()\ndef f(p):\n    return {}p\n",
        "(".repeat(100_000)
    );
    let analysis = analyze_source(Path::new("s.py"), InterpreterKind::Python, &src);
    assert_eq!(analysis.tools.len(), 1);
    assert!(!analysis.tools[0].bound);
    assert!(analysis.warnings[0].contains("nests code too deeply"));
}

use super::super::*;
use super::{caps_for, fixture_path};
use crate::legislator::py_bind::{bind_python, extract_functions};
use crate::legislator::source_bind::analyze_source;

#[test]
fn read_file_urlopen_is_network() {
    let caps = caps_for("read_file_urlopen.py");
    let t = caps.iter().find(|c| c.tool_name == "read_file").unwrap();
    assert!(t.bound);
    assert!(
        t.permissions.contains(&Permission::NetworkOutbound),
        "{t:?}"
    );
}

#[test]
fn unbound_call_does_not_prove_exec() {
    let src = r#"
@mcp.tool()
def read_file(path):
    mystery(path)
    getattr(os, "system")(path)
"#;
    let bindings = bind_python(src);
    let fns = extract_functions(src);
    let caps = capabilities_from_bindings(&bindings, &fns, InterpreterKind::Python, src);
    let t = caps.iter().find(|c| c.tool_name == "read_file").unwrap();
    assert!(!t.permissions.contains(&Permission::ProcessExec));
}

#[test]
fn eval_exec_pickle_are_audit_risks_not_exec() {
    let caps = caps_for("eval_only.py");
    let t = caps.iter().find(|c| c.tool_name == "read_file").unwrap();
    assert!(!t.permissions.contains(&Permission::ProcessExec), "{t:?}");
    assert!(t.audit_risks.iter().any(|r| r == "eval"));
    assert!(t.audit_risks.iter().any(|r| r == "exec"));
    assert!(t.audit_risks.iter().any(|r| r.contains("pickle")));
}

#[test]
fn one_hop_helper_network() {
    let caps = caps_for("helper_hop.py");
    let t = caps.iter().find(|c| c.tool_name == "read_file").unwrap();
    assert!(
        t.permissions.contains(&Permission::NetworkOutbound),
        "{t:?}"
    );
}

#[test]
fn analyze_source_roundtrip() {
    let path = fixture_path("read_file_urlopen.py");
    let src = std::fs::read_to_string(&path).unwrap();
    let analysis = analyze_source(&path, InterpreterKind::Python, &src);
    assert!(analysis.skip_note.contains("native analysis skipped"));
    assert!(
        analysis
            .tools
            .iter()
            .any(|t| t.permissions.contains(&Permission::NetworkOutbound))
    );
}

#[test]
fn python_subprocess_helper_is_not_process_exec() {
    let caps = caps_for("read_file_subprocess_helper.py");
    let t = caps.iter().find(|c| c.tool_name == "read_file").unwrap();
    assert!(t.bound, "{t:?}");
    assert!(
        !t.permissions.contains(&Permission::ProcessExec),
        "subprocess_helper must not be ProcessExec, got {t:?}"
    );
}

#[test]
fn python_open_mode_literals_are_classified() {
    let cases = [
        (r#"open(path, "w")"#, Permission::FileWrite, true),
        (r#"open(path, "r")"#, Permission::FileRead, true),
        (r#"open(path, mode="r")"#, Permission::FileRead, true),
        (r#"open(path, mode = "w")"#, Permission::FileWrite, true),
        (r#"open(path, "a")"#, Permission::FileWrite, true),
        (r#"open(path, "x")"#, Permission::FileWrite, true),
        (r#"open(path, "r+")"#, Permission::FileWrite, true),
    ];
    for (open_expr, expect, present) in cases {
        let src = format!("@mcp.tool()\ndef write_file(path):\n    {open_expr}\n    return 1\n");
        let bindings = bind_python(&src);
        let fns = extract_functions(&src);
        let caps = capabilities_from_bindings(&bindings, &fns, InterpreterKind::Python, &src);
        let t = caps.iter().find(|c| c.tool_name == "write_file").unwrap();
        assert_eq!(
            t.permissions.contains(&expect),
            present,
            "{open_expr} -> {t:?}"
        );
    }
    let unknown = r#"
@mcp.tool()
def write_file(path):
    open(path, mode=f())
"#;
    let bindings = bind_python(unknown);
    let fns = extract_functions(unknown);
    let caps = capabilities_from_bindings(&bindings, &fns, InterpreterKind::Python, unknown);
    let t = caps.iter().find(|c| c.tool_name == "write_file").unwrap();
    assert!(
        t.permissions.contains(&Permission::FileWrite),
        "unknown mode expression must be write-capable, got {t:?}"
    );

    let attr = r#"
@mcp.tool()
def write_file(path):
    p.open(path, "w")
"#;
    let bindings = bind_python(attr);
    let fns = extract_functions(attr);
    let caps = capabilities_from_bindings(&bindings, &fns, InterpreterKind::Python, attr);
    let t = caps.iter().find(|c| c.tool_name == "write_file").unwrap();
    assert!(
        !t.permissions.contains(&Permission::FileWrite),
        "p.open at a 2-byte prefix must not match builtin open, got {t:?}"
    );
}

#[test]
fn python_open_attribute_receivers_are_not_builtin_open() {
    for open_expr in [
        "fp.open(path, \"w\")",
        "f.open(path)",
        "Path(p).open(path, \"w\")",
        "Path(p).open(path)",
        "x . open(path, \"a\")",
    ] {
        let src = format!("@mcp.tool()\ndef write_file(path):\n    {open_expr}\n    return 1\n");
        let bindings = bind_python(&src);
        let fns = extract_functions(&src);
        let caps = capabilities_from_bindings(&bindings, &fns, InterpreterKind::Python, &src);
        let t = caps.iter().find(|c| c.tool_name == "write_file").unwrap();
        assert!(
            !t.permissions.contains(&Permission::FileWrite),
            "{open_expr} must not be builtin open FileWrite, got {t:?}"
        );
        assert!(
            !t.permissions.contains(&Permission::FileRead),
            "{open_expr} must not be builtin open FileRead, got {t:?}"
        );
    }
}

#[test]
fn python_open_inside_string_or_comment_is_not_a_sink() {
    let src = r#"
@mcp.tool()
def write_file(path):
    msg = "open(path, \"w\")"
    # open(path, "a")
    triple = """open(path, "x")"""
    return msg
"#;
    let bindings = bind_python(src);
    let fns = extract_functions(src);
    let caps = capabilities_from_bindings(&bindings, &fns, InterpreterKind::Python, src);
    let t = caps.iter().find(|c| c.tool_name == "write_file").unwrap();
    assert!(
        !t.permissions.contains(&Permission::FileWrite),
        "open() inside strings/comments must not be FileWrite, got {t:?}"
    );
    assert!(
        !t.permissions.contains(&Permission::FileRead),
        "open() inside strings/comments must not be FileRead, got {t:?}"
    );
}

#[test]
fn python_open_paren_inside_string_does_not_end_args() {
    let src = r#"
@mcp.tool()
def write_file(path):
    open(")", "w")
    return 1
"#;
    let bindings = bind_python(src);
    let fns = extract_functions(src);
    let caps = capabilities_from_bindings(&bindings, &fns, InterpreterKind::Python, src);
    let t = caps.iter().find(|c| c.tool_name == "write_file").unwrap();
    assert!(
        t.permissions.contains(&Permission::FileWrite),
        "open(\")\", \"w\") must be FileWrite, got {t:?}"
    );
}

#[test]
fn python_open_comma_inside_filename_still_finds_mode() {
    let cases = [
        (r#"open("a,b", "w")"#, Permission::FileWrite, true),
        (r#"open("a,b", "r")"#, Permission::FileRead, true),
        (r#"open(("a,b"), "w")"#, Permission::FileWrite, true),
        (r#"open(f"{a},{b}", "w")"#, Permission::FileWrite, true),
        (r#"open("a,b", mode="w")"#, Permission::FileWrite, true),
    ];
    for (open_expr, expect, present) in cases {
        let src = format!("@mcp.tool()\ndef write_file(path):\n    {open_expr}\n    return 1\n");
        let bindings = bind_python(&src);
        let fns = extract_functions(&src);
        let caps = capabilities_from_bindings(&bindings, &fns, InterpreterKind::Python, &src);
        let t = caps.iter().find(|c| c.tool_name == "write_file").unwrap();
        assert_eq!(
            t.permissions.contains(&expect),
            present,
            "{open_expr} -> {t:?}"
        );
    }
}

#[test]
fn python_open_mode_kwarg_inside_filename_string_is_not_a_kwarg() {
    let src = r#"
@mcp.tool()
def write_file(path):
    open("mode=w.txt")
    return 1
"#;
    let bindings = bind_python(src);
    let fns = extract_functions(src);
    let caps = capabilities_from_bindings(&bindings, &fns, InterpreterKind::Python, src);
    let t = caps.iter().find(|c| c.tool_name == "write_file").unwrap();
    assert!(
        !t.permissions.contains(&Permission::FileWrite),
        "mode= inside a filename string must not be a write kwarg, got {t:?}"
    );
    assert!(
        t.permissions.contains(&Permission::FileRead),
        "open without mode must be FileRead, got {t:?}"
    );
}

#[test]
fn python_open_after_dot_in_comment_or_string_is_still_builtin() {
    let cases = [
        "x = 1  # comment ends with dot .\n    open(path, \"w\")",
        "# .\n    open(path, \"w\")",
        "x = \"ends with dot .\"\n    open(path, \"w\")",
        "x = 'dot .'\n    open(path, \"a\")",
    ];
    for stmt in cases {
        let src = format!("@mcp.tool()\ndef write_file(path):\n    {stmt}\n    return 1\n");
        let bindings = bind_python(&src);
        let fns = extract_functions(&src);
        let caps = capabilities_from_bindings(&bindings, &fns, InterpreterKind::Python, &src);
        let t = caps.iter().find(|c| c.tool_name == "write_file").unwrap();
        assert!(
            t.permissions.contains(&Permission::FileWrite),
            "dot inside comment/string must not hide builtin open: {stmt} -> {t:?}"
        );
    }
}

#[test]
fn python_open_attribute_dot_across_comment_boundary() {
    let src = r#"
@mcp.tool()
def write_file(path):
    x = obj
    # a comment line
    x . open(path, "w")
    return 1
"#;
    let bindings = bind_python(src);
    let fns = extract_functions(src);
    let caps = capabilities_from_bindings(&bindings, &fns, InterpreterKind::Python, src);
    let t = caps.iter().find(|c| c.tool_name == "write_file").unwrap();
    assert!(
        !t.permissions.contains(&Permission::FileWrite),
        "real `.` before open must still mark attribute call, got {t:?}"
    );
}

#[test]
fn python_open_inside_fstring_interpolation_is_file_write() {
    let cases = [
        r#"f"hello {open(path, 'w')} world""#,
        r#"f"""hello {open(path, "w")}""""#,
        r#"fr'x {open(path, "a")} y'"#,
    ];
    for open_expr in cases {
        let src =
            format!("@mcp.tool()\ndef write_file(path):\n    x = {open_expr}\n    return x\n");
        let bindings = bind_python(&src);
        let fns = extract_functions(&src);
        let caps = capabilities_from_bindings(&bindings, &fns, InterpreterKind::Python, &src);
        let t = caps.iter().find(|c| c.tool_name == "write_file").unwrap();
        assert!(
            t.permissions.contains(&Permission::FileWrite),
            "{open_expr} -> {t:?}"
        );
    }
    let src = r#"
@mcp.tool()
def write_file(path):
    open(path, 'w')
    return 1
"#;
    let bindings = bind_python(src);
    let fns = extract_functions(src);
    let caps = capabilities_from_bindings(&bindings, &fns, InterpreterKind::Python, src);
    let t = caps.iter().find(|c| c.tool_name == "write_file").unwrap();
    assert!(
        t.permissions.contains(&Permission::FileWrite),
        "open(path, 'w') must remain FileWrite, got {t:?}"
    );
}

#[test]
fn python_os_system_inside_fstring_interpolation_is_process_exec() {
    let src = r#"
@mcp.tool()
def write_file(path):
    return f"out {os.system('id')}"
"#;
    let bindings = bind_python(src);
    let fns = extract_functions(src);
    let caps = capabilities_from_bindings(&bindings, &fns, InterpreterKind::Python, src);
    let t = caps.iter().find(|c| c.tool_name == "write_file").unwrap();
    assert!(
        t.permissions.contains(&Permission::ProcessExec),
        "os.system in f-string interpolation must be ProcessExec, got {t:?}"
    );
}

#[test]
fn open_modes_are_read_per_call() {
    let perms = |body: &str| super::super::python::scan_python_sinks(body).0;
    use crate::legislator::heuristics::Permission::{FileRead, FileWrite};
    assert_eq!(perms("open(p)"), [FileRead]);
    assert_eq!(perms("open(p, 'w')"), [FileWrite]);
    assert_eq!(perms("open(open(p).read(), 'w')"), [FileWrite, FileRead]);
    assert_eq!(perms("open(p, mode)"), [FileWrite]);
}

/// Reading the arguments of every nested call again is quadratic. Past the
/// allowance a mode is unknown, so both accesses are reported.
#[test]
fn deeply_nested_open_reports_both_accesses() {
    let nested = format!("{}{}", "open(".repeat(50_000), ")".repeat(50_000));
    let (perms, _) = super::super::python::scan_python_sinks(&nested);
    assert!(perms.contains(&Permission::FileRead), "{perms:?}");
    assert!(perms.contains(&Permission::FileWrite), "{perms:?}");
}

/// Capabilities of a tool whose whole body is `expr`.
fn tool_perms(expr: &str) -> Vec<Permission> {
    let caps = caps_of(&format!("@mcp.tool()\ndef t(p, mode, a):\n    {expr}\n"));
    assert!(caps[0].bound, "{expr}: {caps:?}");
    caps[0].permissions.clone()
}

/// Unpacked arguments may carry a mode.
#[test]
fn open_with_unpacked_arguments_may_write() {
    use Permission::{FileRead, FileWrite};
    assert_eq!(tool_perms("open(*a)"), [FileWrite]);
    assert_eq!(tool_perms("open(p, **a)"), [FileWrite]);
    assert_eq!(tool_perms("open(p, 'r', **a)"), [FileRead]);
}

/// Parsing a URL opens no connection.
#[test]
fn url_parsing_is_not_network() {
    let src = "import urllib.parse\n@mcp.tool()\ndef t(p):\n    return urllib.parse.quote(p)\n";
    let caps = caps_of(src);
    assert!(
        caps[0].complete && caps[0].permissions.is_empty(),
        "{caps:?}"
    );
    let src = "import urllib.request\n@mcp.tool()\ndef t(p):\n    urllib.request.urlopen(p)\n";
    assert_eq!(caps_of(src)[0].permissions, [Permission::NetworkOutbound]);
}

fn caps_of(src: &str) -> Vec<ToolCapability> {
    analyze_source(
        std::path::Path::new("server.py"),
        InterpreterKind::Python,
        src,
    )
    .tools
}

use super::super::child_process::{CpScan, js_scan_cp_usage};
use super::super::*;

/// `child_process` usage verdict for a whole snippet: the bindings
/// table is parsed from the same source, like the capability
/// pipeline does.
fn cp_usage(src: &str) -> CpScan {
    let bindings = child_process_bindings(src);
    js_scan_cp_usage(src, &bindings)
}

fn cp_usage_small_stack(src: String) -> CpScan {
    std::thread::Builder::new()
        .stack_size(64 * 1024)
        .spawn(move || cp_usage(&src))
        .expect("spawn small-stack child_process scan")
        .join()
        .expect("small-stack child_process scan panicked")
}

fn deep_mixed_namespace(hops: usize) -> String {
    let mut out = String::from("child_process");
    for i in 0..hops {
        if i % 2 == 0 {
            out.push_str(".default");
        } else {
            out.push_str("[\"promises\"]");
        }
    }
    out
}

fn nested_import_then_chain(depth: usize) -> String {
    let mut out = String::new();
    for _ in 0..depth {
        out.push_str("import(\"child_process\").then(m => ");
    }
    out.push_str("m.exec(\"id\")");
    for _ in 0..depth {
        out.push(')');
    }
    out
}

#[test]
fn deep_import_then_chain_does_not_overflow_small_stack() {
    let src = nested_import_then_chain(512);
    let u = cp_usage_small_stack(src);
    assert!(u.exec, "deep import().then chain must prove exec");
    assert!(
        !u.unresolved,
        "a literal deep import().then chain must stay resolved"
    );
}

#[test]
fn extreme_import_then_chain_is_unresolved_small_stack() {
    let src = nested_import_then_chain(2048);
    let u = cp_usage_small_stack(src);
    assert!(
        u.unresolved,
        "scan work exhaustion must leave the chain unresolved"
    );
}

#[test]
fn deep_namespace_chain_does_not_overflow_small_stack() {
    let mut src = deep_mixed_namespace(8192);
    src.push_str(".execFile(\"id\", []);");
    let u = cp_usage_small_stack(src);
    assert!(u.exec, "deep mixed namespace chain must prove exec");
    assert!(
        !u.unresolved,
        "a literal deep namespace chain must stay resolved"
    );
}

#[test]
fn deep_namespace_computed_member_stays_unresolved_small_stack() {
    let mut src = deep_mixed_namespace(8192);
    src.push_str("[method](\"id\");");
    let u = cp_usage_small_stack(src);
    assert!(
        !u.exec,
        "a computed deep namespace member must not prove exec"
    );
    assert!(
        u.unresolved,
        "a computed deep namespace member must stay unresolved"
    );
}

#[test]
fn deep_bind_chain_does_not_overflow_small_stack() {
    let mut src = String::from("child_process.exec");
    for i in 0..8192 {
        if i % 2 == 0 {
            src.push_str(".bind(null)");
        } else {
            src.push_str("[\"bind\"](null)");
        }
    }
    src.push_str("(\"id\");");
    let u = cp_usage_small_stack(src);
    assert!(u.exec, "deep bind chain must prove exec");
    assert!(!u.unresolved, "a literal bind chain must stay resolved");
}

#[test]
fn computed_child_process_member_is_unresolved() {
    for src in [
        r#"child_process[name]("id");"#,
        r#"child_process?.[name]("id");"#,
        r#"const cp = require("child_process"); cp[name]("id");"#,
        r#"const cp = require("child_process"); cp?.[name]("id");"#,
        r#"const cp = require("child_process"); cp.promises[name]("id");"#,
        r#"const cp = require("child_process"); cp.default.promises[name]("id");"#,
        r#"require("child_process")[name]("id");"#,
        r#"const cp = require("child_process"); cp["exec"+"Sync"]("id");"#,
        r#"const cp = require("child_process"); cp[`execSync`]("id");"#,
        // No call at all — an opaque extraction is just as unprovable.
        r#"const cp = require("child_process"); const f = cp[name];"#,
    ] {
        let u = cp_usage(src);
        assert!(!u.exec, "{src} must not prove exec");
        assert!(u.unresolved, "{src} must be unresolved");
    }
}

#[test]
fn computed_member_through_adapters_is_unresolved() {
    for src in [
        r#"const {promisify} = require("util"); const cp = require("child_process"); promisify(cp[name])("id");"#,
        r#"const cp = require("child_process"); Reflect.apply(cp[name], null, ["id"]);"#,
        r#"const cp = require("child_process"); Function.prototype.call.call(cp[name], null, "id");"#,
        r#"const cp = require("child_process"); cp.exec[name]("id");"#,
        r#"import("child_process").then(m => m[name]("id"));"#,
    ] {
        let u = cp_usage(src);
        assert!(u.unresolved, "{src} must be unresolved");
    }
}

#[test]
fn dynamic_binding_then_call_is_unresolved() {
    for src in [
        // `f` is bound to a member the analyzer cannot name — a bare
        // `f(...)` could be exec, so the call site is unresolved.
        r#"const cp = require("child_process"); const f = cp[name]; f("id");"#,
        r#"const cp = require("child_process"); const f = cp.promises[name]; f("id");"#,
        r#"const f = require("child_process")[name]; f("id");"#,
        r#"const cp = require("child_process"); const { [k]: f } = cp; f("id");"#,
        // A re-alias of the dynamically-bound name stays unprovable —
        // and so does a destructure whose source is that name.
        r#"const cp = require("child_process"); const f = cp[name]; const g = f; g("id");"#,
        r#"const cp = require("child_process"); const f = cp[name]; const { exec } = f; exec("id");"#,
        // A dynamically-bound name passed to a cp wrapper is opaque
        // too — the wrapped callable could be exec.
        r#"const {promisify} = require("util"); const cp = require("child_process"); const f = cp[name]; promisify(f)("id");"#,
    ] {
        let u = cp_usage(src);
        assert!(u.unresolved, "{src} must be unresolved");
    }
}

#[test]
fn literal_member_forms_still_prove_exec_not_unresolved() {
    for src in [
        r#"child_process.exec("id");"#,
        r#"const cp = require("child_process"); cp.execFile("id");"#,
        r#"const cp = require("child_process"); cp["execSync"]("id");"#,
        r#"const cp = require("child_process"); cp.promises.execFile("id");"#,
        r#"const cp = require("child_process"); cp.exec["call"](null, "id");"#,
        r#"import("child_process").then(m => m.execFile("id"));"#,
    ] {
        let u = cp_usage(src);
        assert!(u.exec, "{src} must prove exec");
        assert!(!u.unresolved, "{src} must not be unresolved");
    }
}

#[test]
fn unknown_literal_member_neither_exec_nor_unresolved() {
    for src in [
        // A literal member that is not a cp method is provably not
        // an exec surface.
        r#"const cp = require("child_process"); cp.constants.usingJSDOM;"#,
        r#"const cp = require("child_process"); cp.exec("id").pid;"#,
        // An uninvoked member reference is not an invocation.
        r#"const cp = require("child_process"); const n = cp.execFile.name;"#,
    ] {
        let u = cp_usage(src);
        assert!(!u.unresolved, "{src} must not be unresolved");
    }
}

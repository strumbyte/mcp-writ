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
fn import_then_parameter_initializers_prove_exec() {
    for src in [
        r#"import("child_process").then((m, run = m.exec("id")) => 1);"#,
        r#"import("child_process").then((m: any, run = m.exec("id")) => 1);"#,
        r#"import("child_process").then(function (m, run = m.execFile("id", [])) { return 1; });"#,
        r#"import("child_process").then(({ exec }, run = exec("id")) => 1);"#,
        r#"import("child_process").then((m, { run = m.exec("id") } = {}) => 1);"#,
        r#"import("child_process").then((m, [run = m.exec("id")] = []) => 1);"#,
        r#"import("child_process").then((m, { value } = m.exec("id")) => 1);"#,
        r#"import("child_process").then((m, [value] = m.exec("id")) => 1);"#,
    ] {
        let u = cp_usage(src);
        assert!(u.exec, "{src} must prove exec");
        assert!(!u.unresolved, "{src} must not be unresolved");
    }
}

#[test]
fn import_then_parameter_type_annotation_is_not_scanned_as_executable() {
    for src in [
        r#"import("child_process").then(({ exec }, run: { exec(command: string): void }) => 1);"#,
        r#"import("child_process").then(({ exec }, run: Foo<{ exec(): void }, string>) => 1);"#,
        r#"import("child_process").then(({ exec }, run: Foo<{ exec(): void }, string>, next = 1) => 1);"#,
        r#"import("child_process").then(({ exec }, run: (command: string) => { exec(command: string): void }) => 1);"#,
    ] {
        let u = cp_usage(src);
        assert!(!u.exec, "{src} must not prove exec");
        assert!(!u.unresolved, "{src} must not be unresolved");
    }
}

#[test]
fn import_then_typed_rest_parameter_is_not_unresolved() {
    for src in [
        r#"import("child_process").then((m, ...rest: any[]) => 1);"#,
        r#"import("child_process").then(({ exec }, ...rest: { exec(): void }[]) => 1);"#,
    ] {
        let u = cp_usage(src);
        assert!(!u.exec, "{src} must not prove exec");
        assert!(!u.unresolved, "{src} must not be unresolved");
    }
}

#[test]
fn import_then_rest_parameter_optional_marker_and_default_are_not_accepted() {
    for src in [
        r#"import("child_process").then((m, ...rest?: any[]) => 1);"#,
        r#"import("child_process").then((m, ...rest = m.exec("id")) => 1);"#,
    ] {
        let u = cp_usage(src);
        assert!(!u.exec, "{src} must not prove exec");
        assert!(u.unresolved, "{src} must be unresolved");
    }
}

#[test]
fn import_then_parameter_generic_type_default_is_not_scanned_as_executable() {
    for src in [
        r#"import("child_process").then(({ exec }, run: <T = { exec(): void }>() => void) => 1);"#,
        r#"import("child_process").then(({ exec }, run: <T = { exec(): void }, U = string>() => void) => 1);"#,
    ] {
        let u = cp_usage(src);
        assert!(!u.exec, "{src} must not prove exec");
        assert!(!u.unresolved, "{src} must not be unresolved");
    }
}

#[test]
fn import_then_parameter_default_after_type_annotation_proves_exec() {
    let src =
        r#"import("child_process").then(({ exec }, run: () => void = () => exec("id")) => 1);"#;
    let u = cp_usage(src);
    assert!(u.exec, "{src} must prove exec");
    assert!(!u.unresolved, "{src} must not be unresolved");
}

#[test]
fn import_then_parameter_computed_keys_prove_exec() {
    for src in [
        r#"const cp = require("child_process"); import("child_process").then((m, {[cp.exec("id")]: value} = {}) => 1);"#,
        r#"const cp = require("child_process"); import("child_process").then(({[cp.exec("id")]: value}, m) => 1);"#,
        r#"import("child_process").then((m, {[m.exec("id")]: value} = {}) => 1);"#,
        r#"import("child_process").then((m, { nested: {[m.exec("id")]: value} } = {}) => 1);"#,
        r#"import("child_process").then((m, [{[m.exec("id")]: value}] = []) => 1);"#,
    ] {
        let u = cp_usage(src);
        assert!(u.exec, "{src} must prove exec");
        assert!(!u.unresolved, "{src} must not be unresolved");
    }
}

#[test]
fn import_then_parameter_initializer_type_arguments_preserve_commas() {
    for src in [
        r#"const cp = require("child_process"); import("child_process").then((m, run = factory<A,B>(cp.exec("id"))) => 1);"#,
        r#"const cp = require("child_process"); import("child_process").then((m, run = factory<A,B>(cp.exec("id")), other = 1) => 1);"#,
        r#"const cp = require("child_process"); import("child_process").then((m, run = factory<A, B>(cp.exec("id"))) => 1);"#,
        r#"const cp = require("child_process"); import("child_process").then((m, run = factory<Vec<A,B>>(cp.exec("id"))) => 1);"#,
        r#"const cp = require("child_process"); import("child_process").then((m, run = factory<{x: Vec<A,B>}, C>(cp.exec("id"))) => 1);"#,
        r#"const cp = require("child_process"); import("child_process").then((m, run = factory<A, {x: Vec<A,B>}, C>(cp.exec("id"))) => 1);"#,
        r#"const cp = require("child_process"); import("child_process").then((m, run = factory<(x: A) => B, C>(cp.exec("id"))) => 1);"#,
        r#"const cp = require("child_process"); import("child_process").then((m, run = async <T = string, U = number>(x: T) => cp.exec("id")) => 1);"#,
        r#"const cp = require("child_process"); import("child_process").then((m, run = factory<A>(cp.exec("id"))) => 1);"#,
    ] {
        let u = cp_usage(src);
        assert!(u.exec, "{src} must prove exec");
        assert!(!u.unresolved, "{src} must not be unresolved");
    }
}

#[test]
fn import_then_parameter_comparison_before_comma_stays_resolved() {
    let src = r#"import("child_process").then((m, run = a < b, c = 1) => 1);"#;
    let u = cp_usage(src);
    assert!(!u.exec, "{src} must not prove exec");
    assert!(!u.unresolved, "{src} must not be unresolved");
}

#[test]
fn import_then_comparison_before_computed_key_pattern_stays_resolved() {
    let src = r#"const cp = require("child_process"); import("child_process").then((m, run = a < b, {[k >(cp.exec("id"))]: value} = {}) => 1);"#;
    let u = cp_usage(src);
    assert!(u.exec, "{src} must prove exec");
    assert!(!u.unresolved, "{src} must not be unresolved");
}

#[test]
fn import_then_parameter_unproven_initializer_boundary_is_unresolved() {
    for src in [
        r#"import("child_process").then((m, run = factory<A,B>, x = 1) => 1);"#,
        r#"import("child_process").then((m, run = factory<A,B,C>, x = 1) => 1);"#,
        r#"import("child_process").then((m, run = factory<A,{x: string}>, x = 1) => 1);"#,
    ] {
        let u = cp_usage(src);
        assert!(u.unresolved, "{src} must be unresolved");
    }
}

#[test]
fn import_then_parameter_computed_key_scan_is_budgeted() {
    use super::super::child_process::js_scan_cp_usage_with_function;
    use crate::legislator::source_bind::FunctionFlavor;
    use std::rc::Rc;

    let key = r#"[cp.exec("id")]"#;
    let literal = format!("\"{}\"", "x".repeat(key.len() - 2));
    let init = format!(
        "const cp = require(\"child_process\"); import(\"child_process\").then((m, {{{key}: value}} = {{}}) => 1);"
    );
    let base = format!(
        "const cp = require(\"child_process\"); import(\"child_process\").then((m, {{{literal}: value}} = {{}}) => 1);"
    );
    assert_eq!(init.len(), base.len());

    fn consumption(src: &str) -> (CpScan, u64) {
        let bindings = Rc::new(child_process_bindings(src));
        let budget = 64 * 1024 * 1024u64;
        let mut work_left = budget;
        let scan =
            js_scan_cp_usage_with_function(src, &bindings, FunctionFlavor::NORMAL, &mut work_left);
        (scan, budget - work_left)
    }

    let (base_scan, base_consumed) = consumption(&base);
    let (init_scan, init_consumed) = consumption(&init);
    assert!(!base_scan.unresolved, "baseline scan must complete");
    assert!(init_scan.exec, "ample computed-key scan must prove exec");
    assert!(
        !init_scan.unresolved,
        "ample computed-key scan must complete"
    );
    assert!(
        init_consumed > base_consumed + 1,
        "computed-key scanning must consume shared scan work: init {init_consumed}, base {base_consumed}"
    );

    let bindings = Rc::new(child_process_bindings(&init));
    let mut work_left = base_consumed + 1;
    let limited =
        js_scan_cp_usage_with_function(&init, &bindings, FunctionFlavor::NORMAL, &mut work_left);
    assert!(
        limited.unresolved,
        "a budget too small for the computed-key scan must fail closed"
    );
}

#[test]
fn import_then_parameter_initializer_scan_is_budgeted() {
    use super::super::child_process::js_scan_cp_usage_with_function;
    use crate::legislator::source_bind::FunctionFlavor;
    use std::rc::Rc;

    let initializer = r#"= m.exec("id")"#;
    let blank = " ".repeat(initializer.len());
    let init = format!(r#"import("child_process").then((m, x {initializer}) => 1);"#);
    let base = format!(r#"import("child_process").then((m, x {blank}) => 1);"#);
    assert_eq!(init.len(), base.len());

    fn consumption(src: &str) -> (CpScan, u64) {
        let bindings = Rc::new(child_process_bindings(src));
        let budget = 64 * 1024 * 1024u64;
        let mut work_left = budget;
        let scan =
            js_scan_cp_usage_with_function(src, &bindings, FunctionFlavor::NORMAL, &mut work_left);
        (scan, budget - work_left)
    }

    let (base_scan, base_consumed) = consumption(&base);
    let (init_scan, init_consumed) = consumption(&init);
    assert!(!base_scan.unresolved, "baseline scan must complete");
    assert!(init_scan.exec, "ample initializer scan must prove exec");
    assert!(
        !init_scan.unresolved,
        "ample initializer scan must complete"
    );
    assert!(
        init_consumed > base_consumed + 1,
        "initializer scanning must consume shared scan work: init {init_consumed}, base {base_consumed}"
    );

    let bindings = Rc::new(child_process_bindings(&init));
    let mut work_left = base_consumed + 1;
    let limited =
        js_scan_cp_usage_with_function(&init, &bindings, FunctionFlavor::NORMAL, &mut work_left);
    assert!(
        limited.unresolved,
        "a budget too small for the initializer scan must fail closed"
    );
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

fn nested_promisify_chain(depth: usize) -> String {
    let mut out = String::from("const cp = require(\"child_process\");");
    for _ in 0..depth {
        out.push_str("util.promisify(");
    }
    out.push_str("cp.exec");
    for _ in 0..depth {
        out.push(')');
    }
    out.push_str("(\"id\");");
    out
}

fn cp_bind_chain(depth: usize) -> String {
    let mut out = String::from("const cp = require(\"child_process\");cp.exec");
    for _ in 0..depth {
        out.push_str(".bind(null,cp.exec)");
    }
    out.push_str("(\"id\");");
    out
}

/// Nested promisify positions each start a forward scan over the whole
/// remaining nest — quadratic work the scan-work budget must actually
/// see. At moderate depth the scan completes and proves exec; past the
/// budget the scan stops early and reports unresolved rather than
/// burning quadratic time. (Uncharged, depth 3200 cost seconds of CPU
/// in a release build from a ~50 KiB input.)
#[test]
fn nested_promisify_scan_is_budgeted() {
    let u = cp_usage(&nested_promisify_chain(24));
    assert!(u.exec, "moderate promisify nesting must prove exec");
    assert!(
        !u.unresolved,
        "moderate promisify nesting must stay resolved"
    );

    let u = cp_usage_small_stack(nested_promisify_chain(3000));
    assert!(
        u.unresolved,
        "hostile promisify nesting must exhaust the scan-work budget"
    );
}

/// cp receivers nested inside bind-adapter args re-walk the chain
/// tail once per position — the same quadratic shape through the
/// invoke check's adapter walk.
#[test]
fn cp_bind_chain_scan_is_budgeted() {
    let u = cp_usage(&cp_bind_chain(24));
    assert!(u.exec, "moderate bind chain must prove exec");
    assert!(!u.unresolved, "moderate bind chain must stay resolved");

    let u = cp_usage_small_stack(cp_bind_chain(3000));
    assert!(
        u.unresolved,
        "hostile bind chain must exhaust the scan-work budget"
    );
}

fn unclosed_bind_chain(depth: usize) -> String {
    let mut out = String::from("const cp = require(\"child_process\");");
    for _ in 0..depth {
        out.push_str("cp.exec.bind(null;");
    }
    out
}

/// A `.bind(` whose paren never closes makes `find_matching` walk to
/// the end of input and fail — that walk is attacker-sized work and
/// must charge the budget, or one failing walk per receiver position
/// multiplies into quadratic uncharged scanning.
#[test]
fn unclosed_bind_adapter_walk_is_budgeted() {
    use super::super::child_process::js_scan_cp_usage_with_function;
    use crate::legislator::source_bind::FunctionFlavor;
    use std::rc::Rc;

    let src = unclosed_bind_chain(16);
    let bindings = Rc::new(child_process_bindings(&src));
    let mut work_left = 2 * src.len() as u64;
    let u = js_scan_cp_usage_with_function(&src, &bindings, FunctionFlavor::NORMAL, &mut work_left);
    assert!(
        u.unresolved,
        "unmatched adapter parens re-scan to end of input per receiver position; \
         failing walks must charge the scan-work budget"
    );
}

/// `cp[name]` — a computed key that is not a string literal — scans
/// nothing forward: `take_string` fails on the first byte. Charging
/// the remaining body as if an unterminated string had been scanned
/// lets a handful of benign computed accesses burn the whole budget
/// and falsely deny the tool.
#[test]
fn non_string_computed_key_scan_is_not_overcharged() {
    use super::super::child_process::js_scan_cp_usage_with_function;
    use crate::legislator::source_bind::FunctionFlavor;
    use std::rc::Rc;

    let mut src = String::from("const cp = require(\"child_process\");");
    for _ in 0..100 {
        src.push_str("cp[name];");
    }
    let bindings = Rc::new(child_process_bindings(&src));
    let budget = 64 * 1024 * 1024u64;
    let mut work_left = budget;
    let u = js_scan_cp_usage_with_function(&src, &bindings, FunctionFlavor::NORMAL, &mut work_left);
    assert!(
        u.unresolved,
        "computed keys are still unprovable members: {u:?}"
    );
    let consumed = budget - work_left;
    assert!(
        consumed < 4 * src.len() as u64,
        "a non-string computed key scans nothing forward: consumed {consumed} \
         for a {} byte body",
        src.len()
    );
}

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
fn deep_invoked_arrow_default_chain_does_not_overflow_small_stack() {
    let mut run = String::from("Math.abs");
    for _ in 0..128 {
        run = format!("(x => ({run}))()");
    }
    let src = format!("import(\"child_process\").then((m, run = {run}) => run(\"id\"));");
    let u = cp_usage_small_stack(src);
    assert!(
        !u.exec,
        "a clean nested invoked arrow chain must not prove exec"
    );
    assert!(
        !u.unresolved,
        "a clean nested invoked arrow chain must stay resolved"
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
        r#"import("child_process").then((m, { value } = { result: m.exec("id") }) => 1);"#,
        r#"import("child_process").then((m, [value] = [m.exec("id")]) => 1);"#,
    ] {
        let u = cp_usage(src);
        assert!(u.exec, "{src} must prove exec");
        assert!(!u.unresolved, "{src} must not be unresolved");
    }
}

#[test]
fn import_then_parameter_generic_invocation_across_type_arguments_proves_exec() {
    for src in [
        r#"import("child_process").then(({ exec }, run = exec<string>("id")) => 1);"#,
        r#"import("child_process").then(({ exec }, run = exec<{ value: string }, string>("id")) => 1);"#,
        r#"import("child_process").then(({ exec }, { value } = exec<string>("id")) => 1);"#,
        r#"import("child_process").then((m, run = m.exec<string>("id")) => 1);"#,
        r#"const cp = require("child_process"); import("child_process").then((m, run = cp.exec<string>("id")) => 1);"#,
        r#"const cp = require("child_process"); import("child_process").then((m, {[cp.exec<string>("id")]: value} = {}) => 1);"#,
    ] {
        let u = cp_usage(src);
        assert!(u.exec, "{src} must prove exec");
        assert!(!u.unresolved, "{src} must not be unresolved");
    }
}

#[test]
fn import_then_masked_parameter_initializer_nested_then_proves_exec() {
    let src = r#"import("child_process").then((m, run = identity<{ value: string }>(import("child_process").then((n) => n.exec("id")))) => 1);"#;
    let u = cp_usage(src);
    assert!(u.exec, "{src} must prove exec");
    assert!(!u.unresolved, "{src} must not be unresolved");
}

#[test]
fn import_then_parameter_default_aliases_prove_exec() {
    for src in [
        r#"import("child_process").then((m, run = m.exec, next = run("id")) => 1);"#,
        r#"import("child_process").then((m, run = m.exec) => run("id"));"#,
        r#"import("child_process").then((m, { run = m.exec, next = run("id") } = {}) => 1);"#,
        r#"import("child_process").then((m, { foo: run = m.exec, next = run("id") } = {}) => 1);"#,
        r#"import("child_process").then((m, [, run = m.exec, next = run("id")] = []) => 1);"#,
        r#"import("child_process").then(({ exec }, run = exec, next = run("id")) => 1);"#,
        r#"import("child_process").then((m, run = m.exec.bind(null), next = run("id")) => 1);"#,
        r#"import("child_process").then((m, run = m["exec"], next = run("id")) => 1);"#,
        r#"import("child_process").then((m, run = m?.exec, next = run("id")) => 1);"#,
        r#"import("child_process").then((m, first = m.exec, second = first, next = second("id")) => 1);"#,
        r#"import("child_process").then(({ exec }, run = exec<string>, next = run("id")) => 1);"#,
        r#"import("child_process").then((m, run = m.exec<string>, next = run("id")) => 1);"#,
        r#"import("child_process").then((m, run = m.exec, next = run<string>("id")) => 1);"#,
        r#"import("child_process").then((m, run = m.exec, {[run("id")]: value} = {}) => 1);"#,
    ] {
        let u = cp_usage(src);
        assert!(u.exec, "{src} must prove exec");
        assert!(!u.unresolved, "{src} must not be unresolved");
    }
}

#[test]
fn import_then_parameter_default_type_assertions_still_bind_exec() {
    for src in [
        r#"import("child_process").then((m, run = m.exec as any, next = run("id")) => 1);"#,
        r#"import("child_process").then((m, run = m.exec satisfies Function, next = run("id")) => 1);"#,
        r#"import("child_process").then((m, run = <any>m.exec, next = run("id")) => 1);"#,
    ] {
        let u = cp_usage(src);
        assert!(u.exec, "{src} must prove exec");
        assert!(!u.unresolved, "{src} must not be unresolved");
    }
}

#[test]
fn nested_parameter_shadowing_does_not_use_outer_default_alias() {
    for shadowed in [
        r#"import("child_process").then((m, run = m.exec) => [Math.abs].map(run => run(-1)));"#,
        r#"import("child_process").then((m, run = m.exec) => [Math.abs].map((run) => run(-1)));"#,
        r#"import("child_process").then((m, run = m.exec) => [Math.abs].map((run) => { return run(-1); }));"#,
        r#"import("child_process").then((m, run = m.exec) => [Math.abs].map(async run => run(-1)));"#,
        r#"import("child_process").then((m, run = m.exec) => [Math.abs].map((run, value = run(-1)) => value));"#,
        r#"import("child_process").then((m, run = m.exec) => [Math.abs].map(({ run }) => run(-1)));"#,
        r#"import("child_process").then((m, run = m.exec) => [Math.abs].map(([run]) => run(-1)));"#,
        r#"import("child_process").then((m, run = m.exec) => [Math.abs].map((...run) => run(-1)));"#,
        r#"import("child_process").then((m, run = m.exec) => [Math.abs].map(function (run) { return run(-1); }));"#,
        r#"import("child_process").then(({ run }) => run(-1));"#,
        r#"import("child_process").then((m, run = m.exec) => import("child_process").then(({ run }) => run(-1)));"#,
        r#"import("child_process").then((m, run = m.exec) => import("child_process").then((again, run) => run(-1)));"#,
    ] {
        let u = cp_usage(shadowed);
        assert!(
            !u.exec,
            "{shadowed} must not use the outer alias inside the shadowing parameter scope"
        );
        assert!(!u.unresolved, "{shadowed} must not be unresolved");
    }

    let outer = r#"import("child_process").then((m, run = m.exec) => { [Math.abs].map(run => run(-1)); run("id"); });"#;
    let u = cp_usage(outer);
    assert!(u.exec, "{outer} must still prove the unshadowed outer call");
    assert!(!u.unresolved, "{outer} must not be unresolved");

    let unshadowed =
        r#"import("child_process").then((m, run = m.exec) => [Math.abs].map(value => run("id")));"#;
    let u = cp_usage(unshadowed);
    assert!(
        u.exec,
        "{unshadowed} must still prove the outer alias in a non-shadowing arrow"
    );
    assert!(!u.unresolved, "{unshadowed} must not be unresolved");

    for direct in [
        r#"import("child_process").then((m, run = m.exec) => [Math.abs].map(run => m.exec("id")));"#,
        r#"import("child_process").then((m, run = m.exec) => [Math.abs].map((run, value = m.exec("id")) => value));"#,
    ] {
        let u = cp_usage(direct);
        assert!(
            u.exec,
            "{direct} must still prove unshadowed child_process use inside the nested scope"
        );
        assert!(!u.unresolved, "{direct} must not be unresolved");
    }
}

#[test]
fn nested_parameter_default_bindings_follow_source_order() {
    for src in [
        r#"import("child_process").then((m, run = m.exec) => [Math.abs].map((run = m.exec, next = run("id")) => next));"#,
        r#"import("child_process").then((m, run = m.exec) => [Math.abs].map((run = m.exec) => run("id")));"#,
        r#"import("child_process").then((m, run = m.exec) => [Math.abs].map(({ run = m.exec, next = run("id") } = {}) => next));"#,
        r#"import("child_process").then((m) => [Math.abs].map((run = m.exec, next = run("id")) => next));"#,
        r#"import("child_process").then((m, run = m.exec) => [Math.abs].map(async (run = m.exec, next = run("id")) => next));"#,
        r#"import("child_process").then((m, run = m.exec) => [Math.abs].map(function (run = m.exec, next = run("id")) { return next; }));"#,
        r#"const f = (cp = require("child_process"), run = cp.exec) => run("id");"#,
        r#"const f = function (cp = require("child_process"), run = cp.exec) { return run("id"); };"#,
        r#"const f = (cp = require("child_process"), again = cp, next = again.exec("id")) => next;"#,
        r#"const f = (cp = require("child_process"), run = cp.exec as any, next = run("id")) => next;"#,
        r#"const f = (cp = require("child_process"), run = cp.exec.bind(null), next = run("id")) => next;"#,
    ] {
        let u = cp_usage(src);
        assert!(u.exec, "{src} must prove exec");
        assert!(!u.unresolved, "{src} must not be unresolved");
    }

    for src in [
        r#"import("child_process").then((m, run = m.exec) => [Math.abs].map((next = run("id"), run = m.exec) => next));"#,
        r#"import("child_process").then((m, run = m.exec) => [Math.abs].map((run = Math.abs, next = run(-1)) => next));"#,
        r#"const cp = require("child_process"); const f = (cp = Math.abs) => cp.exec("id");"#,
    ] {
        let u = cp_usage(src);
        assert!(!u.exec, "{src} must not prove exec");
        assert!(!u.unresolved, "{src} must not be unresolved");
    }

    for src in [
        r#"import("child_process").then((m, run = m.exec) => [Math.abs].map((run = m[name], next = run("id")) => next));"#,
        r#"import("child_process").then((m) => [Math.abs].map(({ value } = m.exec) => 1));"#,
    ] {
        let u = cp_usage(src);
        assert!(!u.exec, "{src} must not prove exec");
        assert!(u.unresolved, "{src} must be unresolved");
    }
}

#[test]
fn import_then_rejected_cp_default_alias_is_unresolved() {
    for src in [
        r#"import("child_process").then((m, run = m.exec || Math.abs) => run("id"));"#,
        r#"import("child_process").then((m, run = Math.abs || m.exec) => run("id"));"#,
        r#"import("child_process").then((m, run = m.exec ?? Math.abs) => run("id"));"#,
        r#"import("child_process").then((m, run = m.exec && Math.abs) => run("id"));"#,
        r#"import("child_process").then((m, run = m.promises.exec || Math.abs) => run("id"));"#,
        r#"import("child_process").then(({ exec }, run = exec || Math.abs) => run("id"));"#,
        r#"import("child_process").then((m, run = (m.exec || Math.abs) as any) => run("id"));"#,
        r#"import("child_process").then((m, run = (m.exec || Math.abs)!) => run("id"));"#,
        r#"import("child_process").then((m, run = (m.exec || Math.abs).bind(null)) => run("id"));"#,
        r#"import("child_process").then((m, run = <any>(m.exec || Math.abs)) => run("id"));"#,
        r#"import("child_process").then((m, run = false ? m.exec : Math.abs) => run("id"));"#,
        r#"import("child_process").then((m, run = false ? Math.abs : m.exec) => run("id"));"#,
        r#"import("child_process").then((m, run = Math.abs || (false ? m.exec : Math.abs)) => run("id"));"#,
        r#"import("child_process").then((m, run = x ??= m.exec) => run("id"));"#,
        r#"import("child_process").then((m, run = m.exec ||= Math.abs) => run("id"));"#,
        r#"import("child_process").then((m, run = m.exec &&= Math.abs) => run("id"));"#,
        r#"import("child_process").then((m, run = m.exec ??= Math.abs) => run("id"));"#,
        r#"import("child_process").then((m, run = x ||= false ? m.exec : Math.abs) => run("id"));"#,
        r#"import("child_process").then((m, run = m.exec ||= false ? Math.abs : Math.abs) => run("id"));"#,
        r#"import("child_process").then((m, run = (x ||= m.exec) ? x : Math.abs) => run("id"));"#,
        r#"import("child_process").then((m, run = false ? x => x || Math.abs : m.exec) => run("id"));"#,
        r#"import("child_process").then((m, run = false ? m.exec : x => x || Math.abs) => run("id"));"#,
        r#"import("child_process").then((m, run = outer ? x => inner ? Math.abs : Math.abs : m.exec) => run("id"));"#,
        r#"import("child_process").then((m, run = outer ? x => y => y || Math.abs : m.exec) => run("id"));"#,
        r#"import("child_process").then((m, run = outer ? x => (y): void => y || Math.abs : m.exec) => run("id"));"#,
        r#"import("child_process").then((m, run = outer ? (y): void => y : m.exec) => run("id"));"#,
        r#"import("child_process").then((m, run = outer ? (y): Foo extends Bar ? X : Y => y : m.exec) => run("id"));"#,
        r#"import("child_process").then((m, run = outer ? (y): void => y ?? Math.abs : m.exec) => run("id"));"#,
        r#"import("child_process").then((m, run = outer ? (y): void => inner ? Math.abs : Math.abs : m.exec) => run("id"));"#,
        r#"import("child_process").then((m, run = (x = m.exec) ? x : Math.abs) => run("id"));"#,
        r#"import("child_process").then((m, run = (x ??= m.exec) ? x : Math.abs) => run("id"));"#,
        r#"import("child_process").then((m, run = (x => x, y = m.exec) ? Math.abs : Math.abs) => run("id"));"#,
    ] {
        let u = cp_usage(src);
        assert!(!u.exec, "{src} must not prove exec");
        assert!(
            u.unresolved,
            "{src} must be unresolved when the rejected default can supply a cp function"
        );
    }
}

#[test]
fn import_then_non_cp_logical_operands_stay_clean() {
    for src in [
        r#"import("child_process").then((m, run = m.void || Math.abs) => run(-1));"#,
        r#"import("child_process").then((m, run = Math.abs || m.void) => run(-1));"#,
        r#"import("child_process").then((m, run = false ? m.void : Math.abs) => run(-1));"#,
    ] {
        let u = cp_usage(src);
        assert!(!u.exec, "{src} must not prove exec");
        assert!(!u.unresolved, "{src} must not be unresolved");
    }
}

#[test]
fn import_then_concise_arrow_default_operators_do_not_supply_exec() {
    for src in [
        r#"import("child_process").then((m, run = x => x || m.exec) => run("id"));"#,
        r#"import("child_process").then((m, run = (x) => x || m.exec) => run("id"));"#,
        r#"import("child_process").then((m, run = (x): void => x || m.exec) => run("id"));"#,
        r#"import("child_process").then((m, run = (x): Foo extends Bar ? X : Y => x || m.exec) => run("id"));"#,
        r#"import("child_process").then((m, run = async x => x && m.exec) => run("id"));"#,
        r#"import("child_process").then((m, run = x => y => y || m.exec) => run("id"));"#,
        r#"import("child_process").then((m, run = x => x ?? m.exec) => run("id"));"#,
        r#"import("child_process").then((m, run = x => false ? m.exec : Math.abs) => run("id"));"#,
        r#"import("child_process").then((m, run = x => false ? Math.abs : m.exec) => run("id"));"#,
        r#"import("child_process").then((m, run = x => x = m.exec) => run("id"));"#,
        r#"import("child_process").then((m, run = x => x ??= m.exec) => run("id"));"#,
        r#"import("child_process").then((m, run = x ||= false ? (y => y || m.exec) : Math.abs) => run("id"));"#,
        r#"import("child_process").then((m, run = x => (x, y = m.exec)) => run("id"));"#,
        r#"import("child_process").then((m, run = (x => x ??= m.exec) ? Math.abs : Math.abs) => run("id"));"#,
        r#"import("child_process").then((m, run = false ? x => x || m.exec : Math.abs) => run("id"));"#,
        r#"import("child_process").then((m, run = false ? (x => x || m.exec) : Math.abs) => run("id"));"#,
        r#"import("child_process").then((m, run = false ? Math.abs : x => x || m.exec) => run("id"));"#,
        r#"import("child_process").then((m, run = x => outer ? inner ? m.exec : Math.abs : Math.abs) => run("id"));"#,
    ] {
        let u = cp_usage(src);
        assert!(!u.exec, "{src} must not prove exec");
        assert!(
            !u.unresolved,
            "{src} must not treat operators inside a concise arrow body as default suppliers"
        );
    }
}

#[test]
fn import_then_concise_arrow_default_invocations_still_prove_exec() {
    for src in [
        r#"import("child_process").then((m, run = x => m.exec("id")) => 1);"#,
        r#"import("child_process").then((m, run = (x): void => m.exec("id")) => 1);"#,
        r#"import("child_process").then((m, run = x => x || m.exec("id")) => 1);"#,
        r#"import("child_process").then((m, run = x => false ? m.exec("id") : Math.abs) => 1);"#,
    ] {
        let u = cp_usage(src);
        assert!(u.exec, "{src} must prove exec inside the arrow body");
        assert!(!u.unresolved, "{src} must not be unresolved");
    }
}

#[test]
fn import_then_invoked_arrow_default_assignments_can_supply_exec() {
    for src in [
        r#"import("child_process").then((m, run = (x => x = m.exec)()) => run("id"));"#,
        r#"import("child_process").then((m, run = ((x) => x = m.exec)()) => run("id"));"#,
        r#"import("child_process").then((m, run = ((x): void => x = m.exec)()) => run("id"));"#,
        r#"import("child_process").then((m, run = ((x = m.exec) => x)()) => run("id"));"#,
    ] {
        let u = cp_usage(src);
        assert!(
            u.unresolved,
            "{src} must be unresolved when an invoked arrow assignment can supply exec"
        );
    }

    for src in [
        r#"import("child_process").then((m, run = (() => x = m.exec || Math.abs)()) => run("id"));"#,
        r#"import("child_process").then((m, run = (x => x = m.exec || Math.abs)()) => run("id"));"#,
        r#"import("child_process").then((m, run = (x => x ||= m.exec || Math.abs)()) => run("id"));"#,
        r#"import("child_process").then((m, run = (x => x &&= m.exec || Math.abs)()) => run("id"));"#,
        r#"import("child_process").then((m, run = (x => x ??= m.exec || Math.abs)()) => run("id"));"#,
        r#"import("child_process").then((m, run = (x => (x = m.exec || Math.abs))()) => run("id"));"#,
        r#"import("child_process").then((m, run = (x => x = flag ? m.exec : Math.abs)()) => run("id"));"#,
        r#"import("child_process").then((m, run = flag ? (x => x = m.exec || Math.abs)() : Math.abs) => run("id"));"#,
        r#"import("child_process").then((m, run = flag ? Math.abs : (x => x = m.exec || Math.abs)()) => run("id"));"#,
        r#"import("child_process").then((m, run = (x => x = m.exec || Math.abs).call(null)) => run("id"));"#,
        r#"import("child_process").then((m, run = (x => x = m.exec || Math.abs).apply(null, [])) => run("id"));"#,
        r#"import("child_process").then((m, run = (x => x = m.exec || Math.abs).bind(null)()) => run("id"));"#,
        r#"import("child_process").then((m, run = (x => x = m.exec || Math.abs)?.()) => run("id"));"#,
        r#"import("child_process").then((m, run = ((x = m.exec) => x || Math.abs)()) => run("id"));"#,
        r#"import("child_process").then((m, run = (x => x = m.exec || Math.abs)() as any) => run("id"));"#,
        r#"import("child_process").then((m, run = (x => x = m.exec || Math.abs)()!) => run("id"));"#,
        r#"import("child_process").then((m, run = (x => x = m.exec || Math.abs)().bind(null)) => run("id"));"#,
        r#"import("child_process").then((m, run = (x => (y => y = m.exec || Math.abs)())()) => run("id"));"#,
        r#"import("child_process").then((m, run = ((x = (y => y = m.exec || Math.abs)()) => x)()) => run("id"));"#,
    ] {
        let u = cp_usage(src);
        assert!(!u.exec, "{src} must not prove exec");
        assert!(
            u.unresolved,
            "{src} must be unresolved when an invoked arrow assignment can supply exec"
        );
    }

    for src in [
        r#"import("child_process").then((m, run = (x => x = m.exec || Math.abs)) => run("id"));"#,
        r#"import("child_process").then((m, run = (x => x = m.exec || Math.abs)() ? Math.abs : Math.abs) => run("id"));"#,
        r#"import("child_process").then((m, run = (x => y => y = m.exec || Math.abs)()) => run("id"));"#,
        r#"import("child_process").then((m, run = (x => x = m.exec || Math.abs)() + other) => run("id"));"#,
        r#"import("child_process").then((m, run = ((m) => x = m.exec || Math.abs)()) => run("id"));"#,
        r#"import("child_process").then((m, run = ((x = (y => y = m.exec || Math.abs)) => x)()) => run("id"));"#,
        r#"import("child_process").then((m, run = ((x = <m.exec>Math.abs) => x)()) => run("id"));"#,
        r#"import("child_process").then((m, run = ((x = Math.abs) => x)()) => run("id"));"#,
    ] {
        let u = cp_usage(src);
        assert!(!u.exec, "{src} must not prove exec");
        assert!(
            !u.unresolved,
            "{src} must stay clean when the arrow assignment is not an invoked result supplier"
        );
    }
}

#[test]
fn import_then_conditional_colon_after_non_params_is_not_arrow_return_type() {
    for src in [
        r#"import("child_process").then((m, run = m.exec ? (x + y) : z => z) => run("id"));"#,
        r#"import("child_process").then((m, run = m.exec ? (0) : z => z) => run("id"));"#,
        r#"import("child_process").then((m, run = m.exec ? (x.y) : z => z) => run("id"));"#,
        r#"import("child_process").then((m, run = m.exec ? (x) : z => z) => run("id"));"#,
        r#"import("child_process").then((m, run = m.exec ? (x) : z => /:/.test(z)) => run("id"));"#,
        r#"import("child_process").then((m, run = m.exec ? (x) : z => ":") => run("id"));"#,
        r#"import("child_process").then((m, run = m.exec ? (x) : z => (y): void => y) => run("id"));"#,
        r#"import("child_process").then((m, run = m.exec ? f(x) : z => z) => run("id"));"#,
        r#"import("child_process").then((m, run = m.exec ? obj?.(x) : z => z) => run("id"));"#,
        r#"import("child_process").then((m, run = m.exec ? a > (x) : z => z) => run("id"));"#,
        r#"import("child_process").then((m, run = m.exec ? a == (x) : z => z) => run("id"));"#,
        r#"import("child_process").then((m, run = m.exec ? a ?? (x) : z => z) => run("id"));"#,
    ] {
        let u = cp_usage(src);
        assert!(!u.exec, "{src} must not prove exec");
        assert!(
            !u.unresolved,
            "{src} must preserve the conditional colon and ignore the m.exec condition"
        );
    }

    for src in [
        r#"import("child_process").then((m, run = flag ? (m.exec) : x => x) => run("id"));"#,
        r#"import("child_process").then((m, run = flag ? (x, m.exec) : y => y) => run("id"));"#,
        r#"import("child_process").then((m, run = flag ? (x + y) : (m.exec)) => run("id"));"#,
        r#"import("child_process").then((m, run = flag ? f(x) : (m.exec)) => run("id"));"#,
        r#"import("child_process").then((m, run = flag ? a > (x) : (m.exec)) => run("id"));"#,
        r#"import("child_process").then((m, run = flag ? (x = m.exec) : z => z) => run("id"));"#,
    ] {
        let u = cp_usage(src);
        assert!(!u.exec, "{src} must not prove exec");
        assert!(
            u.unresolved,
            "{src} must inspect the conditional branch instead of reading its colon as a return type"
        );
    }
}

#[test]
fn import_then_comment_before_conditional_arrow_params_keeps_return_type() {
    for default in [
        "flag ? /* c */ (y): void => y : m.exec",
        "flag ? // c\n (y): void => y : m.exec",
        "flag ? /* a */ /* b */ (y): void => y : m.exec",
        "flag ? async /* c */ (y): void => y : m.exec",
        "flag ? /* c */ async (y): void => y : m.exec",
        "flag ? x => /* c */ (y): void => y : m.exec",
        "flag ? /* c */ (y): void => inner ? Math.abs : Math.abs : m.exec",
        "flag ? Math.abs : other ? /* c */ (y): void => y : m.exec",
    ] {
        let src = format!("import(\"child_process\").then((m, run = {default}) => run(\"id\"));");
        let u = cp_usage(&src);
        assert!(!u.exec, "{src} must not prove exec");
        assert!(
            u.unresolved,
            "{src} must inspect the branch after the typed arrow"
        );
    }

    for default in [
        "m.exec ? /* c */ (x) : z => z",
        "m.exec ? f /* ? */ (x) : z => z",
        "m.exec ? f // ?\n (x) : z => z",
        "m.exec ? obj. /* c */ async /* c */ (x) : z => z",
        "m.exec ? a > /* c */ (x) : z => z",
        "m.exec ? a ?? /* c */ (x) : z => z",
        "m.exec ? \"? /* c */\" (x) : z => z",
        "m.exec ? /? \\/*/ (x) : z => z",
    ] {
        let src = format!("import(\"child_process\").then((m, run = {default}) => run(\"id\"));");
        let u = cp_usage(&src);
        assert!(!u.exec, "{src} must not prove exec");
        assert!(
            !u.unresolved,
            "{src} must preserve the conditional colon after a non-parameter parenthesis"
        );
    }
}

#[test]
fn import_then_conditional_default_does_not_bind_exec() {
    for src in [
        r#"import("child_process").then((m, run = m.exec ? Math.abs : Math.abs) => run(-1));"#,
        r#"import("child_process").then((m, run = x ||= m.exec || flag ? Math.abs : Math.abs) => run(-1));"#,
        r#"import("child_process").then((m, run = (m.exec ? Math.abs : Math.abs)) => run(-1));"#,
        r#"import("child_process").then((m, run = (m.exec ? Math.abs : Math.abs) as any) => run(-1));"#,
        r#"import("child_process").then((m, run = (m.exec ? Math.abs : Math.abs)!) => run(-1));"#,
        r#"import("child_process").then((m, run = (m.exec ? Math.abs : Math.abs).bind(null)) => run(-1));"#,
        r#"import("child_process").then((m, run = Math.abs || (m.exec ? Math.abs : Math.abs)) => run(-1));"#,
        r#"import("child_process").then((m, run = <any>(m.exec ? Math.abs : Math.abs)) => run(-1));"#,
        r#"import("child_process").then((m, run = m.exec ? (x = Math.abs) : Math.abs) => run(-1));"#,
    ] {
        let u = cp_usage(src);
        assert!(
            !u.exec,
            "{src} must not bind a conditional value from its m.exec prefix"
        );
        assert!(!u.unresolved, "{src} must not be unresolved");
    }
}

#[test]
fn import_then_object_key_after_comment_is_not_cp_reference() {
    let src = r#"import("child_process").then(({exec}, {a} = { /*k*/ exec: 1 }) => 1);"#;
    let u = cp_usage(src);
    assert!(!u.exec, "{src} must not prove exec");
    assert!(
        !u.unresolved,
        "{src} must recognize the object key after the block comment"
    );
}

#[test]
fn import_then_initializer_starts_in_expression_context() {
    let src = r#"const cp = require("child_process"); import("child_process").then((m, x = function(){} / cp.exec("id") / 2) => 1);"#;
    let u = cp_usage(src);
    assert!(u.exec, "{src} must prove exec");
    assert!(!u.unresolved, "{src} must not be unresolved");
}

#[test]
fn import_then_parameter_default_aliases_feed_body_assignments() {
    let src =
        r#"import("child_process").then((m, run = m.exec) => { const call = run; call("id"); });"#;
    let u = cp_usage(src);
    assert!(u.exec, "{src} must prove exec");
    assert!(!u.unresolved, "{src} must not be unresolved");

    let module = r#"import("child_process").then((m, again = m) => { const cp2 = again; cp2.exec("id"); });"#;
    let u = cp_usage(module);
    assert!(u.exec, "{module} must prove exec");
    assert!(!u.unresolved, "{module} must not be unresolved");

    let isolated =
        r#"import("child_process").then((m, next = run("id")) => { const run = m.exec; });"#;
    let u = cp_usage(isolated);
    assert!(
        !u.exec,
        "{isolated} must not use a body declaration in an initializer snapshot"
    );
    assert!(!u.unresolved, "{isolated} must not be unresolved");
}

#[test]
fn import_then_parameter_default_bindings_follow_source_order() {
    let ordered = r#"import("child_process").then((m, run = m.exec, next = run("id")) => 1);"#;
    let u = cp_usage(ordered);
    assert!(u.exec, "{ordered} must prove exec");
    assert!(!u.unresolved, "{ordered} must not be unresolved");

    let reversed = r#"import("child_process").then((m, next = run("id"), run = m.exec) => 1);"#;
    let u = cp_usage(reversed);
    assert!(
        !u.exec,
        "{reversed} must not prove exec before run is bound"
    );
    assert!(!u.unresolved, "{reversed} must not be unresolved");
}

#[test]
fn import_then_parameter_default_module_aliases_prove_exec() {
    for src in [
        r#"import("child_process").then((m, again = m, next = again.exec("id")) => 1);"#,
        r#"import("child_process").then((m, promises = m.promises, next = promises.exec("id")) => 1);"#,
        r#"import("child_process").then((m, run = m.promises.exec, next = run("id")) => 1);"#,
    ] {
        let u = cp_usage(src);
        assert!(u.exec, "{src} must prove exec");
        assert!(!u.unresolved, "{src} must not be unresolved");
    }
}

#[test]
fn import_then_parameter_default_dynamic_binding_is_unresolved() {
    let src = r#"import("child_process").then((m, run = m[name], next = run("id")) => 1);"#;
    let u = cp_usage(src);
    assert!(u.unresolved, "{src} must be unresolved");
}

#[test]
fn import_then_unbindable_parameter_default_is_unresolved() {
    for src in [
        r#"import("child_process").then((m, { run: { nested } = m.exec } = {}) => 1);"#,
        r#"import("child_process").then((m, { value } = m.exec) => 1);"#,
        r#"import("child_process").then((m, [value] = m.exec) => 1);"#,
        r#"import("child_process").then((m, { exec } = m) => 1);"#,
        r#"import("child_process").then((m, { exec } = { exec: m.exec }) => 1);"#,
        r#"import("child_process").then((m, [exec] = [m.exec]) => 1);"#,
        r#"import("child_process").then((m, { cp } = { cp: m }) => 1);"#,
        r#"import("child_process").then((m, [cp] = [m]) => 1);"#,
        r#"import("child_process").then((m, run = m.exec, { value } = { value: run }) => 1);"#,
    ] {
        let u = cp_usage(src);
        assert!(!u.exec, "{src} must not prove exec");
        assert!(u.unresolved, "{src} must be unresolved");
    }
}

#[test]
fn import_then_unrelated_unbindable_parameter_defaults_are_clean() {
    for src in [
        r#"import("child_process").then((m, { value } = {}) => 1);"#,
        r#"import("child_process").then((m, [value] = []) => 1);"#,
        r#"import("child_process").then((m, { value } = { value: other }) => 1);"#,
        r#"import("child_process").then((m, [value] = [other]) => 1);"#,
        r#"import("child_process").then((m, { value } = { text: "m.exec" }) => 1);"#,
        r#"import("child_process").then((m, { value } = { text: `m.exec` }) => 1);"#,
        r#"import("child_process").then((m, { value } = { m: other }) => 1);"#,
    ] {
        let u = cp_usage(src);
        assert!(!u.exec, "{src} must not prove exec");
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
fn import_then_nested_pattern_initializers_prove_exec() {
    for src in [
        r#"import("child_process").then(({ exec, nested: { run = exec("id") } = {} } = {}) => 1);"#,
        r#"import("child_process").then(({ exec, nested: [run = exec("id")] = [] } = {}) => 1);"#,
        r#"import("child_process").then(({ exec, "run": value = exec("id") } = {}) => 1);"#,
        r#"import("child_process").then(({ exec, 0: value = exec("id") } = {}) => 1);"#,
    ] {
        let u = cp_usage(src);
        assert!(u.exec, "{src} must prove exec");
        assert!(!u.unresolved, "{src} must not be unresolved");
    }
}

#[test]
fn import_then_typed_arrow_callback_return_type_proves_exec() {
    for src in [
        r#"import("child_process").then((m): void => { m.exec("id"); });"#,
        r#"import("child_process").then((m): void => { const run = m.exec; run("id"); });"#,
        r#"import("child_process").then(({ exec }): void => { exec("id"); });"#,
        r#"import("child_process").then(async (m): Promise<void> => { m.exec("id"); });"#,
        r#"import("child_process").then((m): { value: string } => m.exec("id"));"#,
        r#"import("child_process").then((m): () => void => { m.exec("id"); });"#,
        r#"import("child_process").then((m): <T>(value: T) => void => { m.exec("id"); });"#,
        r#"import("child_process").then((m): new () => Widget => { m.exec("id"); });"#,
        r#"import("child_process").then((m): abstract new () => Widget => { m.exec("id"); });"#,
        r#"import("child_process").then((m): asserts m is Foo => { m.exec("id"); });"#,
        r#"import("child_process").then((m): m is Foo => { m.exec("id"); });"#,
        r#"import("child_process").then((m): (Foo | Bar) => { m.exec("id"); });"#,
        r#"import("child_process").then((m): (keyof Foo) => { m.exec("id"); });"#,
        r#"import("child_process").then((m): (Foo[]) => { m.exec("id"); });"#,
        r#"import("child_process").then((m): (Foo<T>) => { m.exec("id"); });"#,
        r#"import("child_process").then((m): (readonly Foo[]) => { m.exec("id"); });"#,
        r#"import("child_process").then((m): ((Foo)) => { m.exec("id"); });"#,
        r#"import("child_process").then((m): (Foo extends Bar ? X : Y) => { m.exec("id"); });"#,
        r#"import("child_process").then((m): Foo extends Bar ? () => void : void => { m.exec("id"); });"#,
        r#"import("child_process").then((m): Foo extends Bar ? X : () => void => { m.exec("id"); });"#,
    ] {
        let u = cp_usage(src);
        assert!(u.exec, "{src} must prove exec");
        assert!(!u.unresolved, "{src} must not be unresolved");
    }
}

#[test]
fn import_then_arrow_return_type_is_not_scanned_as_executable() {
    for src in [
        r#"import("child_process").then((m): { exec(): void } => 1);"#,
        r#"import("child_process").then((m): Promise<{ exec(): void }> => 1);"#,
        r#"import("child_process").then((m): ({ exec(): void } | null) => 1);"#,
        r#"import("child_process").then((m): () => { exec(): void } => 1);"#,
        r#"import("child_process").then((m, run = flag ? (x): Foo extends Bar ? m.exec : Baz => x : Math.abs) => run("id"));"#,
        r#"import("child_process").then((m, run = flag ? async (x): Foo extends Bar ? m.exec : Baz => x : Math.abs) => run("id"));"#,
    ] {
        let u = cp_usage(src);
        assert!(!u.exec, "{src} must not prove exec");
        assert!(!u.unresolved, "{src} must not be unresolved");
    }
}

#[test]
fn import_then_pattern_type_arguments_are_not_scanned_as_executable() {
    for src in [
        r#"import("child_process").then(({ exec }, run = identity<{ exec(): void }, string>(null)) => 1);"#,
        r#"import("child_process").then(({ exec }, run = identity<{ exec(): void }>(null)) => 1);"#,
        r#"import("child_process").then(({ exec }, run = identity<Promise<{ exec(): void }>>(null)) => 1);"#,
        r#"import("child_process").then(({ exec, run = identity<{ exec(): void }, string>(null) } = {}) => 1);"#,
        r#"import("child_process").then(({ exec, [identity<{ exec(): void }, string>(null)]: value } = {}) => 1);"#,
        r#"import("child_process").then(({ exec, run = identity<{ exec(cmd: string): void; other: string }, string>(null) } = {}) => 1);"#,
        r#"import("child_process").then(({ exec, run = identity<Promise<{ exec(): void }>, string>(null) } = {}) => 1);"#,
        r#"import("child_process").then(({ exec, run = identity<() => { exec(): void }, string>(null) } = {}) => 1);"#,
        r#"import("child_process").then(({ exec, run = identity<<T>(value: T) => { exec(): void }, string>(null) } = {}) => 1);"#,
        r#"import("child_process").then(({ exec, run = identity<{
            exec(): void
            other: string
        }, string>(null) } = {}) => 1);"#,
        r#"import("child_process").then(({ exec, run = identity<{ exec(): void }, string>(null) + identity<{ exec(): void }, number>(null) } = {}) => 1);"#,
    ] {
        let u = cp_usage(src);
        assert!(!u.exec, "{src} must not prove exec");
        assert!(!u.unresolved, "{src} must not be unresolved");
    }
}

#[test]
fn import_then_pattern_type_argument_call_arguments_still_prove_exec() {
    for src in [
        r#"import("child_process").then(({ exec, run = identity<{ exec(): void }, string>(exec("id")) } = {}) => 1);"#,
        r#"import("child_process").then(({ exec, run = identity<{ exec(): void }>(exec("id")) } = {}) => 1);"#,
        r#"import("child_process").then(({ exec, [identity<{ exec(): void }, string>(exec("id"))]: value } = {}) => 1);"#,
    ] {
        let u = cp_usage(src);
        assert!(u.exec, "{src} must prove exec");
        assert!(!u.unresolved, "{src} must not be unresolved");
    }
}

#[test]
fn import_then_comparison_with_object_call_is_not_masked_as_type_arguments() {
    let src = r#"const cp = require("child_process"); import("child_process").then((m, run = a < { m: cp.exec("id") } > (x), next = 1) => 1);"#;
    let u = cp_usage(src);
    assert!(u.exec, "{src} must prove exec");
    assert!(!u.unresolved, "{src} must not be unresolved");
}

#[test]
fn import_then_generic_prefix_comparison_is_not_masked_as_type_params() {
    let src = r#"const cp = require("child_process"); import("child_process").then((m, run = async < cp.exec("id"), T = 1 > (x), next = 1) => 1);"#;
    let u = cp_usage(src);
    assert!(u.exec, "{src} must prove exec");
    assert!(!u.unresolved, "{src} must not be unresolved");
}

#[test]
fn import_then_comparison_with_following_parameter_default_is_not_masked() {
    let src = r#"const cp = require("child_process"); import("child_process").then((m, run = identity < cp.exec("id"), x = 1 > (y), next = 1) => 1);"#;
    let u = cp_usage(src);
    assert!(u.exec, "{src} must prove exec");
    assert!(!u.unresolved, "{src} must not be unresolved");
}

#[test]
fn import_then_comparison_before_type_argument_close_still_proves_exec() {
    let src = r#"const cp = require("child_process"); import("child_process").then((m, run = a < cp.exec("id"), string > (x), next = 1) => 1);"#;
    let u = cp_usage(src);
    assert!(u.exec, "{src} must prove exec");
    assert!(!u.unresolved, "{src} must not be unresolved");
}

#[test]
fn import_then_single_operand_comparison_still_proves_exec() {
    let src = r#"const cp = require("child_process"); import("child_process").then((m, run = a < cp.exec("id") > (x), next = 1) => 1);"#;
    let u = cp_usage(src);
    assert!(u.exec, "{src} must prove exec");
    assert!(!u.unresolved, "{src} must not be unresolved");
}

#[test]
fn import_then_comparison_with_class_method_body_still_proves_exec() {
    let src = r#"const cp = require("child_process"); import("child_process").then((m, run = a < cp.exec("id"), class C { exec(): void {} }, string > (x), next = 1) => 1);"#;
    let u = cp_usage(src);
    assert!(u.exec, "{src} must prove exec");
}

#[test]
fn import_then_completed_async_comparison_stays_resolved() {
    for src in [
        r#"import("child_process").then((m, run = async < limit, next = 1) => 1);"#,
        r#"import("child_process").then((m, run = async < limit) => 1);"#,
        r#"import("child_process").then((m, run = async <T, U = 1) => 1);"#,
        r#"import("child_process").then((m, run = async <T, U) => 1);"#,
        r#"import("child_process").then((m, run = async < limit == value, next = 1) => 1);"#,
        r#"import("child_process").then((m, run = async < limit != value, next = 1) => 1);"#,
    ] {
        let u = cp_usage(src);
        assert!(!u.exec, "{src} must not prove exec");
        assert!(!u.unresolved, "{src} must not be unresolved");
    }
}

#[test]
fn import_then_completed_async_comparison_following_parameter_proves_exec() {
    let src = r#"const cp = require("child_process"); import("child_process").then((m, run = async < limit, next = cp.exec("id")) => 1);"#;
    let u = cp_usage(src);
    assert!(u.exec, "{src} must prove exec");
    assert!(!u.unresolved, "{src} must not be unresolved");
}

#[test]
fn import_then_completed_generic_prefix_does_not_stay_pending() {
    for src in [
        r#"import("child_process").then((m, run = async <T>(x: T) => a < b, next = 1) => 1);"#,
        r#"import("child_process").then((m, run = async <T = string, U = number>(x: T) => a < b, next = 1) => 1);"#,
    ] {
        let u = cp_usage(src);
        assert!(!u.exec, "{src} must not prove exec");
        assert!(!u.unresolved, "{src} must not be unresolved");
    }
}

#[test]
fn import_then_unfinished_generic_prefix_stays_unresolved() {
    for src in [
        r#"import("child_process").then((m, run = async <T, U(x: T) => a, next = 1) => 1);"#,
        r#"import("child_process").then((m, run = async <T, U(x: T) => a) => 1);"#,
    ] {
        let u = cp_usage(src);
        assert!(u.unresolved, "{src} must be unresolved");
    }
}

#[test]
fn import_then_unfinished_generic_prefix_evidence_stays_unresolved() {
    for src in [
        r#"import("child_process").then((m, run = async <T extends Foo, next = 1) => 1);"#,
        r#"import("child_process").then((m, run = async <T = Foo, next = 1) => 1);"#,
        r#"import("child_process").then((m, run = async <T extends Foo) => 1);"#,
        r#"import("child_process").then((m, run = async <T = Foo) => 1);"#,
    ] {
        let u = cp_usage(src);
        assert!(u.unresolved, "{src} must be unresolved");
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
fn import_then_parameter_default_binding_scan_is_budgeted() {
    use super::super::child_process::js_scan_cp_usage_with_function;
    use crate::legislator::source_bind::FunctionFlavor;
    use std::rc::Rc;

    let init = r#"import("child_process").then((m, run = m.exec, next = run("id")) => 1);"#;
    let base = r#"import("child_process").then((m, run = m.void, next = run("id")) => 1);"#;
    assert_eq!(init.len(), base.len());

    fn consumption(src: &str) -> (CpScan, u64) {
        let bindings = Rc::new(child_process_bindings(src));
        let budget = 64 * 1024 * 1024u64;
        let mut work_left = budget;
        let scan =
            js_scan_cp_usage_with_function(src, &bindings, FunctionFlavor::NORMAL, &mut work_left);
        (scan, budget - work_left)
    }

    let (base_scan, base_consumed) = consumption(base);
    let (init_scan, init_consumed) = consumption(init);
    assert!(!base_scan.unresolved, "baseline scan must complete");
    assert!(init_scan.exec, "ample default-binding scan must prove exec");
    assert!(
        !init_scan.unresolved,
        "ample default-binding scan must complete"
    );
    assert!(
        init_consumed > base_consumed + 1,
        "default-binding classification must consume shared scan work: init {init_consumed}, base {base_consumed}"
    );

    let bindings = Rc::new(child_process_bindings(init));
    let mut work_left = base_consumed + 1;
    let limited =
        js_scan_cp_usage_with_function(init, &bindings, FunctionFlavor::NORMAL, &mut work_left);
    assert!(
        limited.unresolved,
        "a budget too small for default-binding classification must fail closed"
    );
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
fn initializer_preparation_failure_is_unresolved_without_later_work() {
    use super::super::child_process::js_scan_cp_usage_with_function;
    use crate::legislator::source_bind::FunctionFlavor;
    use std::rc::Rc;

    const INITIALIZER: &str = "identity<string>(0)";
    let nested = format!(
        "const cp = require(\"child_process\"); const f = (cp, {{[{INITIALIZER}]: value}}) => {{}}"
    );
    let then_callback =
        format!("import(\"child_process\").then((m, {{[{INITIALIZER}]: value}}) => {{}}");

    fn assert_preparation_failure_is_unresolved(src: &str) {
        let bindings = Rc::new(child_process_bindings(src));
        let budget = 64 * 1024 * 1024u64;
        let mut work_left = budget;
        let ample =
            js_scan_cp_usage_with_function(src, &bindings, FunctionFlavor::NORMAL, &mut work_left);
        assert!(!ample.unresolved, "ample scan must complete: {src}");
        let ample_consumed = budget - work_left;

        // Masking the type arguments costs twice the initializer length and
        // scanning the masked copy costs the length once more. Leaving one
        // byte short of the masking cost therefore fails preparation after
        // every earlier scan step, while the empty body and the end of input
        // give the scanner no later work in which to notice exhaustion.
        let mut work_left = ample_consumed - INITIALIZER.len() as u64 - 1;
        let limited =
            js_scan_cp_usage_with_function(src, &bindings, FunctionFlavor::NORMAL, &mut work_left);
        assert!(
            limited.unresolved,
            "failed initializer preparation must fail closed even when the budget is exactly exhausted: {src}"
        );
    }

    assert_preparation_failure_is_unresolved(&nested);
    assert_preparation_failure_is_unresolved(&then_callback);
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

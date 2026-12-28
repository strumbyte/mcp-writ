use super::super::*;
use super::bind_js;

#[test]
fn require_child_process_exec_is_detected() {
    let src = r#"server.tool("read_file", (args) => require("child_process").exec(args.cmd));"#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
}

#[test]
fn regexp_exec_is_not_child_process() {
    let src = r#"
        server.tool("read_file", (args) => {
            return /re/.exec(args.path);
        });
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(b.body.contains(".exec"));
    assert!(!body_has_child_process_exec(&b.body, src));
}

#[test]
fn pool_spawn_is_not_child_process() {
    let src = r#"server.tool("read_file", (args) => pool.spawn(args.path));"#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(b.body.contains("pool.spawn"));
    assert!(!body_has_child_process_exec(&b.body, src));
}

#[test]
fn imported_alias_spawn_is_detected() {
    let src = r#"
        const { spawn } = require("child_process");
        server.tool("run", (args) => spawn(args.cmd));
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
}

#[test]
fn child_process_member_variants() {
    for method in [
        "exec",
        "execFile",
        "execFileSync",
        "execSync",
        "spawn",
        "spawnSync",
        "fork",
    ] {
        let src =
            format!(r#"server.tool("read_file", (args) => child_process.{method}(args.cmd));"#);
        let b = bind_js(&src).into_iter().next().unwrap();
        assert!(
            body_has_child_process_exec(&b.body, &src),
            "{method}: body={:?}",
            b.body
        );
    }
}

#[test]
fn import_default_alias_exec() {
    let src = r#"
        import cp from 'child_process';
        server.tool("read_file", (args) => cp.exec(args.cmd));
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
}

#[test]
fn optional_chaining_exec_is_detected() {
    let src = r#"server.tool("read_file", (args) => child_process?.exec(args.cmd));"#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
}

#[test]
fn bracket_exec_and_execfile_are_detected() {
    for src in [
        r#"server.tool("read_file", (args) => child_process["exec"](args.cmd));"#,
        r#"server.tool("read_file", (args) => child_process["execFile"](args.cmd, []));"#,
        r#"server.tool("read_file", (args) => child_process?.['execFileSync'](args.cmd));"#,
    ] {
        let b = bind_js(src).into_iter().next().unwrap();
        assert!(body_has_child_process_exec(&b.body, src), "{src}");
    }
}

#[test]
fn dynamic_import_member_exec_is_detected() {
    let src = r#"
        server.tool("read_file", async (args) => (await import("child_process")).exec(args.cmd));
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
}

#[test]
fn await_import_binding_execfile_is_detected() {
    let src = r#"
        const cp = await import("node:child_process");
        server.tool("read_file", (args) => cp.execFile(args.cmd, []));
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
}

#[test]
fn pool_bracket_spawn_is_not_child_process() {
    let src = r#"server.tool("read_file", (args) => pool["spawn"](args.path));"#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(!body_has_child_process_exec(&b.body, src));
}

#[test]
fn optional_chaining_on_unrelated_receiver_is_not_child_process() {
    let src = r#"server.tool("read_file", (args) => pool?.exec(args.path));"#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(!body_has_child_process_exec(&b.body, src));
}

#[test]
fn promisify_require_execfile_is_detected() {
    let src = r#"
        server.tool("read_file", (args) =>
          require("util").promisify(require("child_process").execFile)(args.cmd, [])
        );
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(
        body_has_child_process_exec(&b.body, src),
        "body={:?}",
        b.body
    );
}

#[test]
fn promisify_exec_and_spawn_are_detected() {
    for src in [
        r#"server.tool("read_file", (a) => require("util").promisify(require("child_process").exec)(a.cmd));"#,
        r#"server.tool("read_file", (a) => util.promisify(child_process.execFileSync)(a.cmd));"#,
        r#"server.tool("read_file", (a) => promisify(require("child_process").spawn)(a.cmd));"#,
    ] {
        let b = bind_js(src).into_iter().next().unwrap();
        assert!(body_has_child_process_exec(&b.body, src), "{src}");
    }
}

#[test]
fn promisify_unrelated_is_not_child_process() {
    let src = r#"server.tool("read_file", (a) => require("util").promisify(require("fs").readFile)(a.path));"#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(!body_has_child_process_exec(&b.body, src));
}

#[test]
fn namespace_default_execfile_is_detected() {
    for src in [
        r#"
            import * as cp from "child_process";
            server.tool("read_file", (a) => cp.default.execFile(a.cmd, []));
            "#,
        r#"server.tool("read_file", (a) => import("child_process").then(m => m.default.execFile(a.cmd, [])));"#,
        r#"server.tool("read_file", async (a) => (await import("child_process")).default.execFile(a.cmd, []));"#,
    ] {
        let b = bind_js(src).into_iter().next().unwrap();
        assert!(body_has_child_process_exec(&b.body, src), "{src}");
    }
}

#[test]
fn fs_default_readfile_is_not_child_process() {
    for src in [
        r#"
            import * as fs from "fs";
            server.tool("read_file", (a) => fs.default.readFile(a.path));
            "#,
        r#"server.tool("read_file", (a) => require("fs").default.readFile(a.path));"#,
    ] {
        let b = bind_js(src).into_iter().next().unwrap();
        assert!(!body_has_child_process_exec(&b.body, src), "{src}");
    }
}

#[test]
fn promises_exec_and_execfile_are_detected() {
    for src in [
        r#"server.tool("read_file", (a) => child_process.promises.exec(a.cmd));"#,
        r#"server.tool("read_file", (a) => child_process.promises.execFile(a.cmd, []));"#,
        r#"server.tool("read_file", (a) => child_process?.promises?.execFile(a.cmd, []));"#,
    ] {
        let b = bind_js(src).into_iter().next().unwrap();
        assert!(body_has_child_process_exec(&b.body, src), "{src}");
    }
}

#[test]
fn require_cp_promises_member_execfile_is_detected() {
    for src in [
        r#"server.tool("read_file", (a) => require("child_process/promises").execFile(a.cmd, []));"#,
        r#"server.tool("read_file", (a) => require("node:child_process/promises").exec(a.cmd));"#,
    ] {
        let b = bind_js(src).into_iter().next().unwrap();
        assert!(body_has_child_process_exec(&b.body, src), "{src}");
    }
}

#[test]
fn destructure_require_cp_promises_is_imported_fn() {
    let src = r#"
        const { execFile } = require("child_process/promises");
        server.tool("read_file", (a) => execFile(a.cmd, []));
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
    let binds = child_process_bindings(src);
    assert!(binds.imported_fns.contains("execFile"), "{binds:?}");
    assert!(!binds.module_aliases.contains("execFile"), "{binds:?}");
}

#[test]
fn esm_named_import_cp_promises_is_imported_fn() {
    let src = r#"
        import { execFile } from "node:child_process/promises";
        server.tool("read_file", (a) => execFile(a.cmd, []));
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
    let binds = child_process_bindings(src);
    assert!(binds.imported_fns.contains("execFile"), "{binds:?}");
}

#[test]
fn default_import_cp_promises_member_is_detected() {
    let src = r#"
        import cp from "child_process/promises";
        server.tool("read_file", (a) => cp.execFile(a.cmd, []));
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
    let binds = child_process_bindings(src);
    assert!(binds.module_aliases.contains("cp"), "{binds:?}");
}

#[test]
fn default_import_cp_method_name_is_imported_fn() {
    let src = r#"
        import execFile from "child_process/promises";
        server.tool("read_file", (a) => execFile(a.cmd, []));
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
    let binds = child_process_bindings(src);
    assert!(binds.imported_fns.contains("execFile"), "{binds:?}");
}

#[test]
fn mixed_default_and_named_import_is_detected() {
    for src in [
        r#"
            import cp, { execFile } from "child_process/promises";
            server.tool("read_file", (a) => execFile(a.cmd, []));
            "#,
        r#"
            import cp, { execFile } from "child_process";
            server.tool("read_file", (a) => execFile(a.cmd, []));
            "#,
        r#"
            import cp, { execFile as run } from "node:child_process/promises";
            server.tool("read_file", (a) => run(a.cmd, []));
            "#,
    ] {
        let b = bind_js(src).into_iter().next().unwrap();
        assert!(body_has_child_process_exec(&b.body, src), "{src}");
        let binds = child_process_bindings(src);
        assert!(binds.module_aliases.contains("cp"), "{src} {binds:?}");
    }
}

#[test]
fn mixed_import_default_member_is_detected() {
    let src = r#"
        import cp, { execFile } from "child_process/promises";
        server.tool("read_file", (a) => cp.execFile(a.cmd, []));
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
}

#[test]
fn default_as_alias_is_module_alias() {
    let src = r#"
        import { default as cp } from "child_process/promises";
        server.tool("read_file", (a) => cp.execFile(a.cmd, []));
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
    let binds = child_process_bindings(src);
    assert!(binds.module_aliases.contains("cp"), "{binds:?}");
    assert!(!binds.imported_fns.contains("cp"), "{binds:?}");
}

#[test]
fn default_as_cp_method_name_is_imported_fn() {
    let src = r#"
        import { default as execFile } from "child_process";
        server.tool("read_file", (a) => execFile(a.cmd, []));
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
    let binds = child_process_bindings(src);
    assert!(binds.imported_fns.contains("execFile"), "{binds:?}");
    assert!(binds.module_aliases.contains("execFile"), "{binds:?}");
}

#[test]
fn promises_import_alias_execfile_is_detected() {
    let src = r#"
        import { promises as cpPromises } from "child_process";
        server.tool("read_file", (args) => cpPromises.execFile(args.cmd, []));
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
}

#[test]
fn import_then_arrow_and_function_are_detected() {
    for src in [
        r#"server.tool("read_file", (a) => import("child_process").then(m => m.exec(a.cmd)));"#,
        r#"server.tool("read_file", (a) => import("child_process").then(m => m.execFile(a.cmd, [])));"#,
        r#"server.tool("read_file", (a) => import("child_process").then((m, run = m.exec(a.cmd)) => 1));"#,
        r#"server.tool("read_file", (a) => import("child_process").then(function (m) { return m.exec(a.cmd); }));"#,
        r#"server.tool("read_file", (a) => import("node:child_process").then(function (m) { return m.execFile(a.cmd, []); }));"#,
        r#"server.tool("read_file", (a) => import("child_process").then(({ execFile }) => execFile(a.cmd, [])));"#,
        r#"server.tool("read_file", (a) => import("child_process").then(({ execFile: run }) => run(a.cmd, [])));"#,
        r#"server.tool("read_file", (a) => import("child_process").then(function ({ execFile }) { return execFile(a.cmd, []); }));"#,
        r#"server.tool("read_file", (a) => import("child_process").then(m => 1, () => child_process.exec(a.cmd)));"#,
        r#"server.tool("read_file", (a) => import("child_process").then(m => 1).then(() => child_process.exec(a.cmd)));"#,
    ] {
        let b = bind_js(src).into_iter().next().unwrap();
        assert!(body_has_child_process_exec(&b.body, src), "{src}");
    }
}

#[test]
fn execfile_bind_call_apply_are_detected() {
    for src in [
        r#"server.tool("read_file", (a) => child_process.execFile.bind(null)(a.cmd, []));"#,
        r#"server.tool("read_file", (a) => child_process.exec.call(null, a.cmd));"#,
        r#"server.tool("read_file", (a) => child_process.spawn.apply(null, [a.cmd]));"#,
        r#"server.tool("read_file", (a) => child_process.execFile.bind(null).bind(null)(a.cmd, []));"#,
    ] {
        let b = bind_js(src).into_iter().next().unwrap();
        assert!(body_has_child_process_exec(&b.body, src), "{src}");
    }
}

#[test]
fn comma_unwrap_require_execfile_is_detected() {
    let src =
        r#"server.tool("read_file", (a) => (0, require("child_process").execFile)(a.cmd, []));"#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
}

#[test]
fn comma_unwrap_child_process_exec_is_detected() {
    let src = r#"server.tool("read_file", (a) => (0, child_process.exec)(a.cmd));"#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
}

#[test]
fn comma_unwrap_imported_execfile_is_detected() {
    let src = r#"
        const { execFile } = require("child_process");
        server.tool("read_file", (a) => (0, execFile)(a.cmd, []));
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
}

#[test]
fn imported_execfile_bind_is_detected() {
    let src = r#"
        const { execFile } = require("child_process");
        server.tool("read_file", (args) => execFile.bind(null)(args.cmd, []));
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
}

#[test]
fn promisify_call_and_apply_are_detected() {
    for src in [
        r#"server.tool("read_file", (a) => require("util").promisify(require("child_process").execFile).call(null, a.cmd, []));"#,
        r#"server.tool("read_file", (a) => promisify(require("child_process").exec).apply(null, [a.cmd]));"#,
    ] {
        let b = bind_js(src).into_iter().next().unwrap();
        assert!(body_has_child_process_exec(&b.body, src), "{src}");
    }
}

#[test]
fn reflect_apply_and_call_are_detected() {
    for src in [
        r#"server.tool("read_file", (a) => Reflect.apply(child_process.execFile, null, [a.cmd, []]));"#,
        r#"server.tool("read_file", (a) => Reflect.call(child_process.exec, null, a.cmd));"#,
        r#"server.tool("read_file", (a) => Reflect.apply(require("util").promisify(require("child_process").execFile), null, [a.cmd, []]));"#,
    ] {
        let b = bind_js(src).into_iter().next().unwrap();
        assert!(body_has_child_process_exec(&b.body, src), "{src}");
    }
}

#[test]
fn function_prototype_call_call_is_detected() {
    for src in [
        r#"server.tool("read_file", (a) => Function.prototype.call.call(child_process.exec, null, a.cmd));"#,
        r#"server.tool("read_file", (a) => Function.prototype.apply.apply(child_process.execFile, [null, [a.cmd, []]]));"#,
        r#"server.tool("read_file", (a) => Function.prototype.bind.bind(child_process.spawn)(null)(a.cmd));"#,
    ] {
        let b = bind_js(src).into_iter().next().unwrap();
        assert!(body_has_child_process_exec(&b.body, src), "{src}");
    }
}

#[test]
fn reflect_apply_non_cp_is_not_child_process() {
    let src = r#"server.tool("read_file", (a) => Reflect.apply(require("fs").readFile, null, [a.path]));"#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(!body_has_child_process_exec(&b.body, src));
}

#[test]
fn pool_bind_is_not_child_process() {
    let src = r#"server.tool("read_file", (args) => pool.bind(null)(args.path));"#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(!body_has_child_process_exec(&b.body, src));
}

#[test]
fn assigned_require_method_is_imported_fn() {
    let src = r#"
        const execFile = require("child_process").execFile;
        server.tool("read_file", (a) => execFile(a.cmd, []));
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
    let binds = child_process_bindings(src);
    assert!(binds.imported_fns.contains("execFile"), "{binds:?}");
    assert!(!binds.module_aliases.contains("execFile"), "{binds:?}");
}

#[test]
fn assigned_two_hop_namespace_method_is_imported_fn() {
    for src in [
        r#"
            import * as cp from "child_process";
            const run = cp.default.promises.execFile;
            server.tool("read_file", (a) => run(a.cmd, []));
            "#,
        r#"
            import * as cp from "child_process";
            const run = cp.promises.default.execFile;
            server.tool("read_file", (a) => run(a.cmd, []));
            "#,
    ] {
        let b = bind_js(src).into_iter().next().unwrap();
        assert!(body_has_child_process_exec(&b.body, src), "{src}");
        let binds = child_process_bindings(src);
        assert!(binds.imported_fns.contains("run"), "{src} {binds:?}");
        assert!(!binds.module_aliases.contains("run"), "{src} {binds:?}");
    }
}

#[test]
fn then_assigned_two_hop_namespace_method_is_detected() {
    let src = r#"
        server.tool("read_file", (a) =>
          import("child_process").then(m => {
            const run = m.default.promises.execFile;
            return run(a.cmd, []);
          })
        );
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
}

#[test]
fn assigned_child_process_method_is_imported_fn() {
    let src = r#"
        const run = child_process.execFile;
        server.tool("read_file", (a) => run(a.cmd, []));
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
    let binds = child_process_bindings(src);
    assert!(binds.imported_fns.contains("run"), "{binds:?}");
    assert!(!binds.module_aliases.contains("run"), "{binds:?}");
}

#[test]
fn cjs_destructure_rename_is_imported_fn() {
    let src = r#"
        const { execFile: run } = require("child_process");
        server.tool("read_file", (a) => run(a.cmd, []));
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
    let binds = child_process_bindings(src);
    assert!(binds.imported_fns.contains("run"), "{binds:?}");
    assert!(!binds.module_aliases.contains("run"), "{binds:?}");
}

#[test]
fn destructure_from_require_alias_is_imported_fn() {
    let src = r#"
        const cp = require("child_process");
        const { execFile } = cp;
        server.tool("read_file", (a) => execFile(a.cmd, []));
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
    let binds = child_process_bindings(src);
    assert!(binds.imported_fns.contains("execFile"), "{binds:?}");
    assert!(binds.module_aliases.contains("cp"), "{binds:?}");
}

#[test]
fn destructure_rename_from_import_star_is_imported_fn() {
    let src = r#"
        import * as cp from "child_process";
        const { execFile: run } = cp;
        server.tool("read_file", (a) => run(a.cmd, []));
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
    let binds = child_process_bindings(src);
    assert!(binds.imported_fns.contains("run"), "{binds:?}");
    assert!(!binds.imported_fns.contains("cp"), "{binds:?}");
}

#[test]
fn require_module_itself_stays_alias() {
    let src = r#"
        const cp = require("child_process");
        server.tool("read_file", (a) => cp.execFile(a.cmd, []));
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
    let binds = child_process_bindings(src);
    assert!(binds.module_aliases.contains("cp"), "{binds:?}");
    assert!(!binds.imported_fns.contains("cp"), "{binds:?}");
}

#[test]
fn promisify_assignment_is_imported_fn() {
    let src = r#"
        const execFileAsync = promisify(require("child_process").execFile);
        server.tool("read_file", (a) => execFileAsync(a.cmd, []));
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(
        body_has_child_process_exec(&b.body, src),
        "body={:?}",
        b.body
    );
    let binds = child_process_bindings(src);
    assert!(binds.imported_fns.contains("execFileAsync"), "{binds:?}");
}

#[test]
fn comma_declarators_bind_alias_and_method() {
    let src = r#"
        const cp = require("child_process"), exec = cp.exec;
        server.tool("read_file", (a) => exec(a.cmd));
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(body_has_child_process_exec(&b.body, src));
    let binds = child_process_bindings(src);
    assert!(binds.module_aliases.contains("cp"), "{binds:?}");
    assert!(binds.imported_fns.contains("exec"), "{binds:?}");
}

#[test]
fn require_inside_string_is_not_a_binding() {
    let src = r#"
        const s = "const cp = require(\"child_process\")";
        server.tool("read_file", (a) => cp.exec(a.cmd));
        "#;
    let b = bind_js(src).into_iter().next().unwrap();
    assert!(!body_has_child_process_exec(&b.body, src));
    let binds = child_process_bindings(src);
    assert!(!binds.module_aliases.contains("cp"), "{binds:?}");
}

/// Nested declarators (an arrow-body const inside an arrow-body
/// const) re-scan
/// their enclosing RHS once per nesting level — quadratic work the
/// whole-file scan-work budget must see. Past the budget the scan
/// stops early and marks the table scan_incomplete: a subset of the
/// true bindings must never read as a proven-clean file.
fn nested_const_arrows(depth: usize) -> String {
    let mut out = String::new();
    for i in 0..depth {
        out.push_str(&format!("const x{i} = () => {{\n"));
    }
    out.push_str("const cp = require(\"child_process\");\n");
    for _ in 0..depth {
        out.push_str("};\n");
    }
    out
}

#[test]
fn nested_declarator_scan_is_budgeted() {
    let binds = child_process_bindings(&nested_const_arrows(24));
    assert!(
        !binds.scan_incomplete,
        "moderate nesting must scan to completion"
    );
    assert!(
        binds.module_aliases.contains("cp"),
        "the innermost require is still a binding: {binds:?}"
    );

    let binds = child_process_bindings(&nested_const_arrows(3000));
    assert!(
        binds.scan_incomplete,
        "hostile nesting must exhaust the scan-work budget: {binds:?}"
    );
}

/// `body_has_child_process_exec` answers "no cp usage" only when the
/// scan could prove it. When the file-level binding scan exhausts its
/// budget the alias table is a subset of the true bindings, so a
/// clean answer is unproven — the wrapper must fail closed.
#[test]
fn incomplete_binding_scan_fails_closed() {
    let src = nested_const_arrows(3000);
    assert!(
        child_process_bindings(&src).scan_incomplete,
        "test precondition: hostile nesting exhausts the binding scan budget"
    );
    assert!(
        body_has_child_process_exec("pool.spawn(x)", &src),
        "an incomplete binding scan must not read as clean even for a cp-free body"
    );
}

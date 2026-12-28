//! Whatever a tool does with `child_process`, it can run programs. No form of
//! use may be lost, and a member named at run time leaves the tool unproven.

use super::super::*;
use crate::legislator::source_bind::{InterpreterKind, analyze_source};
use std::path::Path;

const REQUIRE: &str = "const cp = require(\"child_process\");";
const PROMISIFY: &str = "const { promisify } = require(\"util\");";

/// The tool whose handler is `body`, in a file that starts with `prelude`.
fn tool(prelude: &str, body: &str) -> ToolCapability {
    let src = format!("{prelude}\nserver.tool(\"t\", {{}}, async (a) => {{ {body} }});\n");
    analyze_source(Path::new("server.ts"), InterpreterKind::Node, &src)
        .tools
        .into_iter()
        .find(|t| t.tool_name == "t")
        .unwrap_or_else(|| panic!("no tool in:\n{src}"))
}

fn assert_exec(prelude: &str, body: &str) {
    let t = tool(prelude, body);
    let exec = t.permissions.contains(&Permission::ProcessExec);
    assert!(exec, "{prelude}\n{body}\n{t:?}");
}

#[test]
fn every_way_to_the_module_is_exec() {
    for import in [
        REQUIRE,
        "const cp = require('node:child_process');",
        "const cp = require(\"child_process/promises\");",
        "const a1 = 1, cp = require(\"child_process\");",
        "let cp; cp = require(\"child_process\");",
        "const first = require(\"child_process\"); const cp = first;",
        "import cp from \"child_process\";",
        "import * as cp from \"node:child_process\";",
        "import { default as cp } from \"child_process\";",
        "import cp, { spawn } from \"child_process\";",
        "import cp = require(\"child_process\");",
        "const cp = await import(\"child_process\");",
        "const cp = __importStar(require(\"child_process\"));",
        "const { promises: cp } = require(\"child_process\");",
    ] {
        assert_exec(import, "cp.exec(a.c);");
    }
    for import in [
        "const { exec: run } = require(\"child_process\");",
        "const run = require(\"child_process\").exec;",
        "const run = require(\"child_process\").default.promises.exec;",
        "const run = require(\"util\").promisify(require(\"child_process\").exec);",
        "const cp = require(\"child_process\"); const { exec: run } = cp;",
        "import * as cp from \"child_process\"; const { exec: run } = cp;",
        "import { exec as run } from \"child_process\";",
        "import { execFile as run } from \"child_process/promises\";",
        "import run, { type ChildProcess } from \"child_process\";",
    ] {
        assert_exec(import, "run(a.c);");
        assert_exec(import, "const go = run; go(a.c);");
    }
}

#[test]
fn every_use_of_the_module_is_exec() {
    for body in [
        "cp.exec(a.c);",
        "cp.fork(a.c);",
        "cp.spawnSync(a.c);",
        "cp?.exec?.(a.c);",
        "cp[\"execSync\"](a.c);",
        "cp?.['execFile'](a.c);",
        "cp.default.promises.execFile(a.c);",
        "cp.exec.bind(null).bind(null)(a.c);",
        "cp.exec[\"call\"](null, a.c);",
        "cp.spawn.apply(null, [a.c]);",
        "(0, cp.exec)(a.c);",
        "Reflect.apply(cp.exec, null, [a.c]);",
        "Function.prototype.call.call(cp.exec, null, a.c);",
        "promisify(cp.exec)(a.c);",
        "return `x ${cp.exec(a.c)}`;",
        "const run = a.x ? cp.exec : Math.abs; run(a.c);",
        "const run = a.x || cp.exec; run(a.c);",
        "let run; run ??= cp.exec; run(a.c);",
        "const { [a.k]: run } = cp; run(a.c);",
        "const f = (run = cp.exec) => run(a.c); f();",
        "const f = (m, { run = m.exec } = {}) => run(a.c); f(cp);",
        "[a.c].forEach(cp.execSync);",
        "[cp].map((m) => m.exec(a.c));",
        "class C { run = cp.exec; } new C().run(a.c);",
        "const run = cp.exec<string>; run(a.c);",
        "const run = cp.exec as any; run(a.c);",
        "if (a.x < 1) cp.exec(a.c); else if (a.x > 2) 1;",
        "const r = /[//]/; cp.exec(a.c);",
        "require(\"child_process\").exec(a.c);",
        "(await import(\"child_process\")).default.exec(a.c);",
        "import(\"child_process\").then((m) => m.exec(a.c));",
        "import(\"child_process\").then(({ exec: run }) => run(a.c));",
        "import(\"child_process\").then(function (m) { return m.exec(a.c); });",
        "import(\"child_process\").then((m, run = m.exec) => run(a.c));",
        "import(\"child_process\").then((m): Promise<{ x: any }> => m.exec(a.c));",
        "let m; import(\"child_process\").then((x) => { m = x; }); m.exec(a.c);",
        // Of no harm by itself, and not told apart.
        "return cp.exec.name;",
    ] {
        assert_exec(&format!("{REQUIRE}\n{PROMISIFY}"), body);
    }
}

#[test]
fn names_with_unusual_letters_are_followed() {
    for name in ["cp\u{37a}", "\u{37a}cp", "$c", "_"] {
        assert_exec(
            &format!("const {name} = require(\"child_process\");"),
            &format!("{name}.exec(a.c);"),
        );
    }
}

#[test]
fn a_member_named_at_run_time_is_unproven() {
    for body in [
        "cp[a.m](a.c);",
        "cp?.[a.m](a.c);",
        "cp.promises[a.m](a.c);",
        "cp.exec[a.m](a.c);",
        "cp[\"exec\" + a.m](a.c);",
        "cp[`exec`](a.c);",
        "cp[\"e\\x78ec\"](a.c);",
        "const run = cp[a.m]; run(a.c);",
        "require(\"child_process\")[a.m](a.c);",
        "promisify(cp[a.m])(a.c);",
        "Reflect.apply(cp[a.m], null, [a.c]);",
        // These lead to `Function`, which runs any code.
        "cp.exec.constructor(a.c)();",
        "cp[\"constructor\"][\"constructor\"](a.c)();",
        "cp[\"con\\x73tructor\"][\"constructor\"](a.c)();",
    ] {
        let t = tool(&format!("{REQUIRE}\n{PROMISIFY}"), body);
        assert!(t.bound && !t.complete, "{body}\n{t:?}");
    }
}

#[test]
fn other_things_of_the_same_name_are_not_exec() {
    for (prelude, body) in [
        ("", "return /a/.exec(a.c);"),
        ("", "const re = /a/g; return re?.exec(a.c);"),
        (
            "const pool = require(\"./pool\");",
            "pool.spawn(a.c); pool[\"exec\"](a.c); pool.fork.bind(null)(a.c);",
        ),
        ("", "return require(\"fs\").default.readFile(a.p);"),
        ("", "return `child_process.exec(\"id\")`;"),
        ("const s = 'require(\"child_process\").exec';", "return s;"),
        ("// const cp = require(\"child_process\");", "cp.exec(a.c);"),
        // Imported and used elsewhere, not by this tool.
        (REQUIRE, "return a.c;"),
        (
            "import type { ChildProcess } from \"child_process\";",
            "const type = /a/; return type.exec(a.c);",
        ),
    ] {
        let t = tool(prelude, body);
        assert!(
            t.bound && !t.permissions.contains(&Permission::ProcessExec),
            "{prelude}\n{body}\n{t:?}"
        );
    }
}

/// Deep nesting takes neither the stack nor quadratic time.
#[test]
fn deep_chains_are_followed() {
    let started = std::time::Instant::now();
    let deep = [
        format!("cp{}.exec(a.c);", ".default[\"promises\"]".repeat(4096)),
        format!("cp.exec{}(a.c);", ".bind(null)".repeat(4096)),
        format!(
            "{}m.exec(a.c){};",
            "import(\"child_process\").then(m => ".repeat(4096),
            ")".repeat(4096)
        ),
        format!(
            "{}cp.exec{}(a.c);",
            "promisify(".repeat(4096),
            ")".repeat(4096)
        ),
    ];
    let scan = move || {
        for body in &deep {
            assert_exec(&format!("{REQUIRE}\n{PROMISIFY}"), body);
        }
    };
    std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(scan)
        .expect("a thread with a small stack")
        .join()
        .expect("each chain is exec");
    assert!(started.elapsed().as_secs() < 30);
}

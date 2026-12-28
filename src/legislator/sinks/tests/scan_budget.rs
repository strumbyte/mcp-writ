use super::super::reach::{MAX_SCAN_WORK_BYTES, ToolScan};
use super::super::*;
use super::caps_of;
use crate::legislator::py_bind::bind_python;

fn cache_with_budget(bytes: u64) -> ScanCache {
    ScanCache {
        work_left: bytes,
        ..ScanCache::new()
    }
}

/// Scan the handler of each tool of `source` against one cache.
fn scan_tools(source: &str, cache: &mut ScanCache) -> Vec<ToolScan> {
    let file = PyFile::parse(source);
    let (bindings, functions) = bind_python(&file);
    let scope = python_scope(&file, &functions);
    let context = FileContext {
        code: Code::Python(&file),
        scope: &scope,
    };
    let scan = |b: &ToolBinding| {
        let handler = Handler {
            body: b.body.clone(),
            params: b.params.clone(),
            flavor: FunctionFlavor::NORMAL,
            unresolved_name: None,
        };
        scan_handler(&handler, &context, cache)
    };
    bindings.iter().map(scan).collect()
}

/// One shared handler costs its scan once: a second registration spends
/// nothing. The same text elsewhere in the file is other code.
#[test]
fn body_cache_keys_by_location() {
    let one = "@mcp.tool(\"a\")\ndef a(path):\n    return open(path, 'w')\n";
    let mut cache = ScanCache::new();
    scan_tools(one, &mut cache);
    let spent = MAX_SCAN_WORK_BYTES - cache.work_left;
    assert!(spent > 0);

    let twice = one.replace("def a", "@mcp.tool(\"b\")\ndef a");
    let mut cache = ScanCache::new();
    let scans = scan_tools(&twice, &mut cache);
    assert_eq!(scans.len(), 2);
    assert_eq!(scans[0].perms, scans[1].perms);
    assert_eq!(cache.bodies.len(), 1);
    let extra = 2 * "@mcp.tool(\"b\")\n".len() as u64;
    assert!(
        MAX_SCAN_WORK_BYTES - cache.work_left <= spent + extra,
        "a cache hit must not charge the work budget"
    );

    let copy = format!("{one}{}", one.replace("def a", "def b"));
    let mut cache = ScanCache::new();
    scan_tools(&copy, &mut cache);
    assert_eq!(cache.bodies.len(), 2);
}

/// K registrations over one handler all carry its full capability
/// result — the shared-body memoization must neither rescan per
/// binding nor truncate under the work budget.
#[test]
fn stacked_decorators_on_one_handler_share_the_scan() {
    let mut src = String::new();
    for i in 0..64 {
        src.push_str(&format!("@mcp.tool(name=\"t{i}\")\n"));
    }
    src.push_str("def handler(path):\n    return open(path, 'w').write('x')\n");
    let caps = caps_of(&src);
    let bound = caps
        .iter()
        .filter(|c| c.permissions.contains(&Permission::FileWrite))
        .count();
    assert_eq!(bound, 64, "{caps:?}");
    assert!(
        caps.iter().all(|c| c.warning.is_none()),
        "shared-body scans must not carry truncation warnings: {caps:?}"
    );
}

/// Work-budget exhaustion must not pass partial permissions off as
/// a complete scan — the tool reports hit_limit and stays denied, and so
/// does a second binding over the same handler.
#[test]
fn work_budget_exhaustion_marks_scan_hit_limit() {
    let src = "@mcp.tool(\"a\")\n@mcp.tool(\"b\")\ndef h(path):\n    return open(path, 'w')\n";
    // Less than the body; then enough for one pass over it but not for both.
    for budget in [4, 40] {
        let mut cache = cache_with_budget(budget);
        for scan in scan_tools(src, &mut cache) {
            assert!(scan.hit_limit, "a spent budget must report hit_limit");
            assert!(scan.perms.is_empty());
        }
        assert!(cache.bodies.is_empty());
    }
}

/// Helpers a handler does not reach cost it nothing.
#[test]
fn many_helpers_do_not_multiply_handler_work() {
    let mut src = String::from("@mcp.tool()\ndef t(p):\n    h0()\n");
    for i in 0..256 {
        src.push_str(&format!("def h{i}():\n    pass\n"));
    }
    let mut cache = ScanCache::new();
    let scans = scan_tools(&src, &mut cache);
    assert!(!scans[0].hit_limit);
    assert_eq!(cache.bodies.len(), 2, "only the handler and h0 are scanned");
}

/// A long helper chain is followed to its end; running out of budget
/// midway marks the tool rather than dropping the rest of the chain.
#[test]
fn helper_chain_exhausting_the_budget_marks_hit_limit() {
    let mut src = String::from("import os\n@mcp.tool()\ndef t(p):\n    h0()\n");
    for i in 0..63 {
        src.push_str(&format!("def h{i}():\n    h{}()\n", i + 1));
    }
    src.push_str("def h63():\n    os.system(x)\n");
    let full = scan_tools(&src, &mut ScanCache::new());
    assert!(full[0].perms.contains(&Permission::ProcessExec));
    assert!(!full[0].hit_limit);
    let cut = scan_tools(&src, &mut cache_with_budget(1000));
    assert!(cut[0].hit_limit);
}

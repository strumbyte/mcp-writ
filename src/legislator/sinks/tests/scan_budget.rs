use super::super::reach::{MAX_SCAN_WORK_BYTES, ToolScan};
use super::super::*;
use super::python_caps;
use crate::legislator::py_bind::Parsed;
use crate::legislator::refs::FileScope;

fn cache_with_budget(bytes: u64) -> ScanCache {
    ScanCache {
        work_left: bytes,
        ..ScanCache::new()
    }
}

/// Scan the first function of `source`.
fn scan_python(source: &str, cache: &mut ScanCache) -> ToolScan {
    let parsed = Parsed::new(source).unwrap();
    let file = PyFile::new(source, &parsed);
    let context = FileContext::new(FileCode::Python(&file), &file.scope);
    let handler = Handler::Code(Code::Python(file.functions[0].unit()));
    scan_handler(&handler, &context, cache)
}

/// The body cache memoizes on the `Rc` allocation, not on hashing
/// the text: one shared handler costs its scan once, cache hits
/// spend nothing, and identical text under a different allocation
/// is a different identity — never conflated.
#[test]
fn body_cache_keys_by_allocation_identity() {
    let cp_bindings = std::rc::Rc::new(
        crate::legislator::js_bind::child_process_bindings_with_work("", &mut u64::MAX.clone()),
    );
    let scope = FileScope::default();
    let code = FileCode::JavaScript {
        source: "",
        functions: &[],
        cp_bindings: &cp_bindings,
    };
    let file = FileContext::new(code, &scope);
    let scan = |body: &str, cache: &mut ScanCache| {
        let handler = Handler::Code(Code::JavaScript {
            body,
            params: "path",
            flavor: FunctionFlavor::NORMAL,
            kind: None,
        });
        scan_handler(&handler, &file, cache)
    };
    let mut cache = ScanCache::new();
    let body: std::rc::Rc<str> = std::rc::Rc::from("return fetch(path)");
    let first = scan(&body, &mut cache);
    let spent = MAX_SCAN_WORK_BYTES - cache.work_left;
    assert!(spent > 0);
    let second = scan(&body, &mut cache);
    assert_eq!(first.perms, [Permission::NetworkOutbound]);
    assert_eq!(first.perms, second.perms);
    assert_eq!(cache.bodies.len(), 1, "one shared allocation scans once");
    assert_eq!(
        MAX_SCAN_WORK_BYTES - cache.work_left,
        spent,
        "a cache hit must not charge the work budget"
    );
    let other: std::rc::Rc<str> = std::rc::Rc::from("return fetch(path)");
    scan(&other, &mut cache);
    assert_eq!(
        cache.bodies.len(),
        2,
        "identical text in a second allocation is a distinct identity"
    );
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
    let caps = python_caps(&src);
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
/// a complete scan — the tool reports hit_limit and stays denied.
#[test]
fn work_budget_exhaustion_marks_scan_hit_limit() {
    let mut cache = cache_with_budget(4); // smaller than the body
    let scan = scan_python("def t(path):\n    return open(path, 'w')\n", &mut cache);
    assert!(scan.hit_limit, "a spent budget must report hit_limit");
    assert!(scan.perms.is_empty());
}

/// Helpers a handler does not reach cost it nothing.
#[test]
fn many_helpers_do_not_multiply_handler_work() {
    let mut src = String::from("def t(path):\n    h0()\n");
    for i in 0..256 {
        src.push_str(&format!("def h{i}():\n    pass\n"));
    }
    let mut cache = ScanCache::new();
    let scan = scan_python(&src, &mut cache);
    assert!(
        !scan.hit_limit,
        "helper membership must not rescan the body"
    );
    assert_eq!(cache.bodies.len(), 2, "only the handler and h0 are scanned");
}

/// A body whose reference scan did not fit the budget is never cached:
/// a second binding over the same handler must fail the same way, not
/// read a sink-only result as complete.
#[test]
fn partial_scan_is_not_replayed_as_complete() {
    let src = "def t(path):\n    h0()";
    // Room for exactly the sink scan — the reference scan must fail.
    let mut cache = cache_with_budget(src.len() as u64);
    for _ in 0..2 {
        let scan = scan_python(src, &mut cache);
        assert!(scan.hit_limit);
        assert!(cache.bodies.is_empty());
    }
}

/// A long helper chain is followed to its end; running out of budget
/// midway marks the tool rather than dropping the rest of the chain.
#[test]
fn helper_chain_exhausting_the_budget_marks_hit_limit() {
    let mut src = String::from("def t(path):\n    h0()\n");
    for i in 0..63 {
        src.push_str(&format!("def h{i}():\n    h{}()\n", i + 1));
    }
    src.push_str("def h63():\n    os.system(x)\n");
    let full = scan_python(&src, &mut ScanCache::new());
    assert!(full.perms.contains(&Permission::ProcessExec));
    assert!(!full.hit_limit);
    let cut = scan_python(&src, &mut cache_with_budget(1000));
    assert!(cut.hit_limit);
}

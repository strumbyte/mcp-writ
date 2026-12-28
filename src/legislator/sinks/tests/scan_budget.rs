use super::super::reach::{MAX_SCAN_WORK_BYTES, ToolScan};
use super::super::*;
use crate::legislator::py_bind::{bind_python, extract_functions};
use crate::legislator::refs::FileScope;

fn cache_with_budget(bytes: u64) -> ScanCache {
    ScanCache {
        work_left: bytes,
        ..ScanCache::new()
    }
}

fn scan_python(body: &str, functions: &[SourceFunction], cache: &mut ScanCache) -> ToolScan {
    let scope = FileScope::default();
    let file = FileContext::new(InterpreterKind::Python, "", functions, &scope, None);
    scan_handler(
        &Handler {
            body,
            params: "path",
            flavor: FunctionFlavor::NORMAL,
            unresolved_name: None,
        },
        &file,
        cache,
    )
}

fn helper(name: String, body: &str) -> SourceFunction {
    SourceFunction {
        name,
        body: body.into(),
        params: "".into(),
        top_level: true,
        function_flavor: FunctionFlavor::NORMAL,
    }
}

/// The body cache memoizes on the `Rc` allocation, not on hashing
/// the text: one shared handler costs its scan once, cache hits
/// spend nothing, and identical text under a different allocation
/// is a different identity — never conflated.
#[test]
fn body_cache_keys_by_allocation_identity() {
    let mut cache = ScanCache::new();
    let body: std::rc::Rc<str> = std::rc::Rc::from("return open(path, 'w')");
    let first = scan_python(&body, &[], &mut cache);
    let spent = MAX_SCAN_WORK_BYTES - cache.work_left;
    assert!(spent > 0);
    let second = scan_python(&body, &[], &mut cache);
    assert_eq!(first.perms, second.perms);
    assert_eq!(cache.bodies.len(), 1, "one shared allocation scans once");
    assert_eq!(
        MAX_SCAN_WORK_BYTES - cache.work_left,
        spent,
        "a cache hit must not charge the work budget"
    );
    let other: std::rc::Rc<str> = std::rc::Rc::from("return open(path, 'w')");
    scan_python(&other, &[], &mut cache);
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
    let bindings = bind_python(&src);
    let fns = extract_functions(&src);
    let caps = capabilities_from_bindings(&bindings, &fns, InterpreterKind::Python, &src);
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
    let scan = scan_python("return open(path, 'w')\n", &[], &mut cache);
    assert!(scan.hit_limit, "a spent budget must report hit_limit");
    assert!(scan.perms.is_empty());
}

/// Helpers a handler does not reach cost it nothing.
#[test]
fn many_helpers_do_not_multiply_handler_work() {
    let helpers: Vec<SourceFunction> = (0..256)
        .map(|i| helper(format!("h{i}"), "    pass\n"))
        .collect();
    let mut cache = ScanCache::new();
    let scan = scan_python("    h0()\n", &helpers, &mut cache);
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
    let body: std::rc::Rc<str> = std::rc::Rc::from("    h0()\n");
    // Room for exactly the sink scan — the reference scan must fail.
    let mut cache = cache_with_budget(body.len() as u64);
    for _ in 0..2 {
        let scan = scan_python(&body, &[], &mut cache);
        assert!(scan.hit_limit);
        assert!(cache.bodies.is_empty());
    }
}

/// A long helper chain is followed to its end; running out of budget
/// midway marks the tool rather than dropping the rest of the chain.
#[test]
fn helper_chain_exhausting_the_budget_marks_hit_limit() {
    let helpers: Vec<SourceFunction> = (0..64)
        .map(|i| {
            let body = if i == 63 {
                "    os.system(x)\n".to_string()
            } else {
                format!("    h{}()\n", i + 1)
            };
            helper(format!("h{i}"), &body)
        })
        .collect();
    let full = scan_python("    h0()\n", &helpers, &mut ScanCache::new());
    assert!(full.perms.contains(&Permission::ProcessExec));
    assert!(!full.hit_limit);
    let cut = scan_python("    h0()\n", &helpers, &mut cache_with_budget(1000));
    assert!(cut.hit_limit);
}

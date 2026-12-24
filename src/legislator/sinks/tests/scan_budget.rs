use super::super::*;
use crate::legislator::py_bind::{bind_python, extract_functions};

/// The body cache memoizes on the `Rc` allocation, not on hashing
/// the text: one shared handler costs its scan once, cache hits
/// spend nothing, and identical text under a different allocation
/// is a different identity — never conflated.
#[test]
fn body_cache_keys_by_allocation_identity() {
    let mut cache = ScanCache::new();
    let fns: Vec<SourceFunction> = Vec::new();
    let body: std::rc::Rc<str> = std::rc::Rc::from("return open(path, 'w')");
    let (p1, ..) = scan_with_one_hop(
        &body,
        FunctionFlavor::NORMAL,
        &fns,
        InterpreterKind::Python,
        None,
        &mut cache,
    );
    let spent = MAX_SCAN_WORK_BYTES - cache.work_left;
    assert!(spent > 0);
    let (p2, ..) = scan_with_one_hop(
        &body,
        FunctionFlavor::NORMAL,
        &fns,
        InterpreterKind::Python,
        None,
        &mut cache,
    );
    assert_eq!(p1, p2);
    assert_eq!(cache.bodies.len(), 1, "one shared allocation scans once");
    assert_eq!(
        MAX_SCAN_WORK_BYTES - cache.work_left,
        spent,
        "a cache hit must not charge the work budget"
    );
    let other: std::rc::Rc<str> = std::rc::Rc::from("return open(path, 'w')");
    scan_with_one_hop(
        &other,
        FunctionFlavor::NORMAL,
        &fns,
        InterpreterKind::Python,
        None,
        &mut cache,
    );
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
    let mut cache = ScanCache::with_budget(4); // smaller than the body
    let (perms, _risks, _dynamic, hit_limit) = scan_with_one_hop(
        "def handler():\n    return open(path, 'w')\n",
        FunctionFlavor::NORMAL,
        &[],
        InterpreterKind::Python,
        None,
        &mut cache,
    );
    assert!(hit_limit, "a spent budget must report hit_limit");
    assert!(perms.is_empty());
}

/// The callee-name index makes helper membership a set lookup —
/// helper count no longer multiplies handler-length work against
/// the budget, so many helpers over one handler do not truncate.
#[test]
fn many_helpers_do_not_multiply_handler_work() {
    let src = String::from("def handler(path):\n    h0()\n");
    let helpers: Vec<SourceFunction> = (0..256)
        .map(|i| SourceFunction {
            name: format!("h{i}"),
            body: format!("def h{i}():\n    pass\n").into(),
            top_level: true,
            function_flavor: FunctionFlavor::NORMAL,
        })
        .collect();
    let mut cache = ScanCache::new();
    let (_p, _r, _d, hit_limit) = scan_with_one_hop(
        &src,
        FunctionFlavor::NORMAL,
        &helpers,
        InterpreterKind::Python,
        None,
        &mut cache,
    );
    assert!(!hit_limit, "helper membership must not rescale the body");
    assert!(cache.work_left > MAX_SCAN_WORK_BYTES / 2);
}

/// A callee-name index lost to the budget must stay lost on a
/// cache hit: the first scan's `hit_limit` marks its own tool, and
/// the cached `calls` set is empty either way — without the
/// recorded flag a second binding over the same body would read
/// the partial scan as complete.
#[test]
fn index_budget_failure_survives_the_body_cache() {
    let body: std::rc::Rc<str> = std::rc::Rc::from("def handler():\n    h0()\n");
    // Room for exactly the body scan — the index spend must fail.
    let mut cache = ScanCache::with_budget(body.len() as u64);
    let fns: Vec<SourceFunction> = Vec::new();
    let (_p, _r, _d, first) = scan_with_one_hop(
        &body,
        FunctionFlavor::NORMAL,
        &fns,
        InterpreterKind::Python,
        None,
        &mut cache,
    );
    assert!(first, "index spend failure marks the first scan");
    let (_p, _r, _d, second) = scan_with_one_hop(
        &body,
        FunctionFlavor::NORMAL,
        &fns,
        InterpreterKind::Python,
        None,
        &mut cache,
    );
    assert_eq!(cache.bodies.len(), 1, "second scan is a cache hit");
    assert!(
        second,
        "a cache hit on an unindexed body must stay incomplete"
    );
}

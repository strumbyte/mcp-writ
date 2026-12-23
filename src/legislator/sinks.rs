use crate::legislator::heuristics::Permission;
use crate::legislator::js_bind::{ChildProcessBindings, read_js_ident};
use crate::legislator::source_bind::{
    FunctionFlavor, InterpreterKind, SourceFunction, ToolBinding,
};

mod python;
use python::scan_python_sinks;

/// Per-tool Capability derived from bound handler sinks (not ELF-shaped).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCapability {
    pub tool_name: String,
    pub permissions: Vec<Permission>,
    pub bound: bool,
    /// `true` only when the scan covered the handler *and* every
    /// reachable helper without a construct the analyzer cannot
    /// resolve (computed `child_process` member calls, dynamic cp
    /// bindings) or a work-budget exit. `false` means `permissions` /
    /// `audit_risks` are partial — callers must treat the tool as
    /// unproven (denied pending review), never as allowed.
    pub complete: bool,
    pub audit_risks: Vec<String>,
    pub warning: Option<String>,
}

/// Cumulative sink-scan work budget (bytes scanned) for one source
/// analysis: bindings × helpers would otherwise multiply attacker-sized
/// bodies into quadratic rescan work. Exhaustion marks the analysis
/// partial — emitted warnings say so rather than silently dropping
/// helper sinks.
const MAX_SCAN_WORK_BYTES: u64 = 256 * 1024 * 1024;

/// One handler body fully scanned: sink results plus the set of
/// callee names indexed once, so helper membership probes are set
/// lookups rather than per-helper body rescans.
#[derive(Clone)]
struct BodyScan {
    perms: Vec<Permission>,
    risks: Vec<String>,
    /// A `child_process` receiver carried a member access the analyzer
    /// could not resolve — the body's capability is unproven.
    dynamic_cp: bool,
    calls: std::rc::Rc<std::collections::HashSet<String>>,
    /// The callee-name index could not be built within the work
    /// budget — `calls` is empty and helper membership is unproven.
    /// Recorded here because a cache hit otherwise loses the failure
    /// that produced the empty set and reads the scan as complete.
    calls_incomplete: bool,
}

/// One helper body fully scanned (helpers never inline their own
/// callees, so no call index is kept).
type HelperScan = (Vec<Permission>, Vec<String>, bool);

struct ScanCache {
    /// Whole-binding results keyed by handler *identity*: the body's
    /// `(data pointer, len, function flavor)`. `ToolBinding.body` is `Rc<str>` — K
    /// bindings over one shared handler share a single allocation — so
    /// the memoization the map exists for needs no content compare.
    /// Keying on `&str` text instead would run a full-body hash on
    /// every probe, before `spend()` is ever charged — thousands of
    /// registrations on one large handler would multiply CPU entirely
    /// outside the work budget.
    bodies: std::collections::HashMap<(usize, usize, FunctionFlavor), BodyScan>,
    /// Helper-body results keyed by position in `functions`.
    helpers: std::collections::HashMap<usize, HelperScan>,
    /// Bytes of scanning left before the analysis declares itself partial.
    work_left: u64,
}

impl ScanCache {
    fn new() -> Self {
        Self {
            bodies: std::collections::HashMap::new(),
            helpers: std::collections::HashMap::new(),
            work_left: MAX_SCAN_WORK_BYTES,
        }
    }

    /// Spend `n` bytes of scan work; returns false once the budget is
    /// gone — the caller marks *its own* tool incomplete rather than
    /// treating the partial result as proven.
    fn spend(&mut self, n: usize) -> bool {
        if self.work_left < n as u64 {
            self.work_left = 0;
            return false;
        }
        self.work_left -= n as u64;
        true
    }
}

pub fn capabilities_from_bindings(
    bindings: &[ToolBinding],
    functions: &[SourceFunction],
    language: InterpreterKind,
    source: &str,
) -> Vec<ToolCapability> {
    // The child_process binding table is file-scoped — parse it once;
    // re-deriving it inside every per-binding body scan was quadratic
    // in the number of registrations on hostile-sized sources.
    let cp_bindings = match language {
        InterpreterKind::Node | InterpreterKind::Npx => {
            Some(crate::legislator::js_bind::child_process_bindings(source))
        }
        InterpreterKind::Python => None,
    };
    let ambiguous_top_level_await_slash = cp_bindings
        .as_ref()
        .is_some_and(|bindings| bindings.ambiguous_top_level_await_slash);
    let mut cache = ScanCache::new();
    bindings
        .iter()
        .map(|b| {
            if !b.bound {
                return ToolCapability {
                    tool_name: b.tool_name.clone(),
                    permissions: Vec::new(),
                    bound: false,
                    complete: false,
                    audit_risks: Vec::new(),
                    warning: b.warning.clone(),
                };
            }
            let (permissions, audit_risks, dynamic_cp, hit_limit) = scan_with_one_hop(
                &b.body,
                b.function_flavor,
                functions,
                language,
                cp_bindings.as_ref(),
                &mut cache,
            );
            // Completeness is mandatory per-tool state: a scan that met
            // an unresolvable construct or ran out of budget must never
            // emit its partial permissions as a proven capability.
            let mut notes = Vec::new();
            if ambiguous_top_level_await_slash {
                notes.push(
                    "top-level await followed by `/` is ambiguous; child_process analysis is incomplete",
                );
            }
            if dynamic_cp {
                notes.push("unresolved dynamic child_process invocation");
            }
            if hit_limit {
                notes.push("capability scan truncated");
            }
            let complete = notes.is_empty();
            let warning = match (b.warning.clone(), complete) {
                (Some(w), false) => Some(format!("{w}; {}", notes.join("; "))),
                (None, false) => Some(notes.join("; ")),
                (w, true) => w,
            };
            ToolCapability {
                tool_name: b.tool_name.clone(),
                permissions,
                bound: true,
                complete,
                audit_risks,
                warning,
            }
        })
        .collect()
}

/// `(permissions, audit_risks, dynamic_cp, hit_limit)` — the last two
/// are the scan's self-reported incompleteness: a `child_process`
/// receiver it could not resolve, or a work-budget exit that left
/// helpers unscanned.
fn scan_with_one_hop<'a>(
    body: &'a str,
    function_flavor: FunctionFlavor,
    functions: &'a [SourceFunction],
    language: InterpreterKind,
    cp_bindings: Option<&ChildProcessBindings>,
    cache: &mut ScanCache,
) -> (Vec<Permission>, Vec<String>, bool, bool) {
    // Handler identity, not content: every `body` here is a deref of a
    // live `Rc<str>` field, so equal pointers with equal lengths are
    // provably the same allocation — and distinct live allocations can
    // never share one.
    let key = (body.as_ptr() as usize, body.len(), function_flavor);
    let mut hit_limit = false;
    let (mut perms, mut risks, mut dynamic_cp, calls) = if let Some(hit) = cache.bodies.get(&key) {
        // A cached scan may carry an unindexed `calls` set — the
        // failure that produced it must mark this tool too.
        hit_limit |= hit.calls_incomplete;
        (
            hit.perms.clone(),
            hit.risks.clone(),
            hit.dynamic_cp,
            hit.calls.clone(),
        )
    } else if cache.spend(body.len()) {
        let (p, r, d) = match language {
            InterpreterKind::Python => {
                let (p, r) = scan_python_sinks(body);
                (p, r, false)
            }
            InterpreterKind::Node | InterpreterKind::Npx => {
                scan_js_sinks(body, cp_bindings, function_flavor)
            }
        };
        // The callee-name index is one extra pass over the same
        // body — still charged to the budget, and its loss marks
        // the tool incomplete (membership could not be proven).
        // The flag is stored on the cached scan so a cache hit
        // replays the same incompleteness instead of silently
        // presenting the empty index as a proven one.
        let mut calls_incomplete = false;
        let calls = if cache.spend(body.len()) {
            std::rc::Rc::new(collect_called_names(body))
        } else {
            calls_incomplete = true;
            std::rc::Rc::new(std::collections::HashSet::new())
        };
        hit_limit = calls_incomplete;
        let body_scan = BodyScan {
            perms: p.clone(),
            risks: r.clone(),
            dynamic_cp: d,
            calls: calls.clone(),
            calls_incomplete,
        };
        cache.bodies.insert(key, body_scan);
        (p, r, d, calls)
    } else {
        return (Vec::new(), Vec::new(), false, true);
    };
    for (idx, helper) in functions.iter().enumerate() {
        // Membership is a set lookup — indexed once per handler instead
        // of rescanned per helper, so helper count no longer multiplies
        // body-length work against the budget.
        if !calls.contains(&helper.name) {
            continue;
        }
        let (hp, hr, hd) = if let Some(hit) = cache.helpers.get(&idx) {
            hit.clone()
        } else if cache.spend(helper.body.len()) {
            let r = match language {
                InterpreterKind::Python => {
                    let (p, r) = scan_python_sinks(&helper.body);
                    (p, r, false)
                }
                InterpreterKind::Node | InterpreterKind::Npx => {
                    scan_js_sinks(&helper.body, cp_bindings, helper.function_flavor)
                }
            };
            cache.helpers.insert(idx, r.clone());
            r
        } else {
            hit_limit = true;
            break;
        };
        dynamic_cp |= hd;
        merge_perms(&mut perms, hp);
        for r in hr {
            if !risks.contains(&r) {
                risks.push(r);
            }
        }
    }
    (perms, risks, dynamic_cp, hit_limit)
}

fn merge_perms(dst: &mut Vec<Permission>, extra: Vec<Permission>) {
    for p in extra {
        if !dst.contains(&p) {
            dst.push(p);
        }
    }
}

/// Identifier tokens directly followed by `(` — the helper-membership
/// index scanned once per handler body. Like the old probe, there is
/// no string/comment elision, so it can only over-approximate call
/// sites — a superset that scans extra helpers, never fewer.
fn collect_called_names(body: &str) -> std::collections::HashSet<String> {
    let mut names = std::collections::HashSet::new();
    let mut i = 0;
    while i < body.len() {
        let Some(c) = body.get(i..).and_then(|rest| rest.chars().next()) else {
            break;
        };
        let (name, end) = read_js_ident(body, i);
        if name.is_empty() {
            i += c.len_utf8();
            continue;
        }
        if body[end..].trim_start().starts_with('(') {
            names.insert(name);
        }
        i = end;
    }
    names
}

fn contains_call(body: &str, name: &str) -> bool {
    let bytes = body.as_bytes();
    let n = name.as_bytes();
    let mut i = 0;
    while i + n.len() < bytes.len() {
        if &bytes[i..i + n.len()] == n {
            let before_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            let after = i + n.len();
            if before_ok {
                let rest = body[after..].trim_start();
                if rest.starts_with('(') {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

/// `(permissions, audit_risks, unresolved_cp)` — the last flag means
/// a `child_process` receiver carried a member access the analyzer
/// could not resolve, so the body's capability is unproven.
fn scan_js_sinks(
    body: &str,
    cp_bindings: Option<&ChildProcessBindings>,
    function_flavor: FunctionFlavor,
) -> (Vec<Permission>, Vec<String>, bool) {
    let scan = strip_js_strings_and_comments(body);
    let mut perms = Vec::new();
    let mut risks = Vec::new();
    let mut unresolved_cp = false;

    if let Some(bindings) = cp_bindings {
        let usage = crate::legislator::js_bind::js_scan_cp_usage_with_function(
            body,
            bindings,
            function_flavor,
        );
        if usage.exec {
            push_perm(&mut perms, Permission::ProcessExec);
        }
        unresolved_cp = usage.unresolved;
    }
    if contains_substr(&scan, "writeFile")
        || contains_substr(&scan, "appendFile")
        || contains_substr(&scan, "writeFileSync")
    {
        push_perm(&mut perms, Permission::FileWrite);
    }
    if contains_substr(&scan, "readFile") || contains_substr(&scan, "readFileSync") {
        push_perm(&mut perms, Permission::FileRead);
    }
    if contains_substr(&scan, "http.")
        || contains_substr(&scan, "https.")
        || contains_call(&scan, "fetch")
        || contains_substr(&scan, "axios")
        || contains_substr(&scan, "node-fetch")
        || contains_substr(&scan, "net.")
    {
        push_perm(&mut perms, Permission::NetworkOutbound);
    }
    if contains_call(&scan, "eval") {
        push_risk(&mut risks, "eval");
    }
    (perms, risks, unresolved_cp)
}

fn push_perm(perms: &mut Vec<Permission>, p: Permission) {
    if !perms.contains(&p) {
        perms.push(p);
    }
}

fn push_risk(risks: &mut Vec<String>, r: &str) {
    if !risks.iter().any(|x| x == r) {
        risks.push(r.to_string());
    }
}

fn contains_substr(s: &str, pat: &str) -> bool {
    s.contains(pat)
}

fn strip_js_strings_and_comments(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let bytes = source.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            out.push(' ');
            out.push(' ');
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            out.push(' ');
            out.push(' ');
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                out.push(if bytes[i] == b'\n' { '\n' } else { ' ' });
                i += 1;
            }
            i = i.saturating_add(2);
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' || bytes[i] == b'`' {
            let q = bytes[i];
            out.push(' ');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    out.push(' ');
                    i += 1;
                    if i < bytes.len() {
                        out.push(if bytes[i] == b'\n' { '\n' } else { ' ' });
                        i += 1;
                    }
                    continue;
                }
                if bytes[i] == q {
                    out.push(' ');
                    i += 1;
                    break;
                }
                out.push(if bytes[i] == b'\n' { '\n' } else { ' ' });
                i += 1;
            }
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests;

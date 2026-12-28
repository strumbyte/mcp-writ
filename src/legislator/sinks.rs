use crate::legislator::heuristics::Permission;
use crate::legislator::js_bind::{ChildProcessBindings, js_scope};
use crate::legislator::py_bind::{PyBinding, PyFile};
use crate::legislator::source_bind::{
    FunctionFlavor, MAX_SOURCE_FUNCTIONS, SourceFunction, ToolBinding,
};

mod names;
mod python;
mod reach;
use reach::{Code, FileCode, FileContext, Handler, ScanCache, ToolScan, scan_handler};

/// Per-tool Capability derived from bound handler sinks (not ELF-shaped).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCapability {
    pub tool_name: String,
    pub permissions: Vec<Permission>,
    pub bound: bool,
    /// `true` only when the scan covered the handler *and* all same-file
    /// code it reaches, and every name in it resolved to something the
    /// analyzer understands. An unknown import or undefined callee, a
    /// computed `child_process` member, a file past a declaration cap, or a
    /// work-budget exit all clear it. `false` means `permissions` /
    /// `audit_risks` are partial — callers must treat the tool as
    /// unproven (denied pending review), never as allowed.
    pub complete: bool,
    pub audit_risks: Vec<String>,
    pub warning: Option<String>,
}

impl ToolCapability {
    pub(crate) fn unbound(tool_name: &str, warning: Option<String>) -> Self {
        Self {
            tool_name: tool_name.to_string(),
            permissions: Vec::new(),
            bound: false,
            complete: false,
            audit_risks: Vec::new(),
            warning,
        }
    }

    /// `caveats` hold for every tool of the file.
    ///
    /// Completeness is mandatory per-tool state: a scan that met an
    /// unresolvable construct or ran out of budget must never emit its partial
    /// permissions as a proven capability.
    fn scanned(
        tool_name: &str,
        binding_warning: Option<&str>,
        caveats: &[String],
        scan: ToolScan,
    ) -> Self {
        let mut notes = caveats.to_vec();
        if scan.dynamic_cp {
            notes.push("unresolved dynamic child_process invocation".into());
        }
        if scan.hit_limit {
            notes.push("capability scan truncated".into());
        }
        notes.extend(scan.unresolved_summary());
        let complete = notes.is_empty();
        let warnings: Vec<&str> = binding_warning
            .into_iter()
            .chain(notes.iter().map(String::as_str))
            .collect();
        Self {
            tool_name: tool_name.to_string(),
            permissions: scan.perms,
            bound: true,
            complete,
            audit_risks: scan.risks,
            warning: (!warnings.is_empty()).then(|| warnings.join("; ")),
        }
    }
}

/// A name defined twice may have its second definition past the cap, so even a
/// handler whose names all resolve is unproven in such a file.
const DECLARATIONS_TRUNCATED: &str = "file exceeds the declaration limit; analysis is incomplete";

pub(crate) fn python_capabilities(
    bindings: &[PyBinding],
    file: &PyFile<'_>,
) -> Vec<ToolCapability> {
    let mut caveats: Vec<String> = Vec::new();
    if file.scope.truncated || file.functions_truncated {
        caveats.push(DECLARATIONS_TRUNCATED.into());
    }
    caveats.extend(file.syntax_error.map(str::to_string));
    let context = FileContext::new(FileCode::Python(file), &file.scope);
    let mut cache = ScanCache::new();
    bindings
        .iter()
        .map(|b| {
            if b.unbound.is_some() {
                return ToolCapability::unbound(&b.tool_name, b.unbound.clone());
            }
            let handler = match (b.function, &b.function_name) {
                (Some(index), _) => Handler::Code(Code::Python(file.functions[index].unit())),
                (None, name) => Handler::Name(name.as_deref().unwrap_or(&b.tool_name)),
            };
            let scan = scan_handler(&handler, &context, &mut cache);
            ToolCapability::scanned(&b.tool_name, None, &caveats, scan)
        })
        .collect()
}

pub(crate) fn js_capabilities(
    bindings: &[ToolBinding],
    functions: &[SourceFunction],
    source: &str,
) -> Vec<ToolCapability> {
    let unbound = |b: &ToolBinding| ToolCapability::unbound(&b.tool_name, b.warning.clone());
    if bindings.iter().all(|b| !b.bound) {
        // No handler to resolve: skip the file-wide tables.
        return bindings.iter().map(unbound).collect();
    }
    let mut cache = ScanCache::new();
    // The child_process binding table is file-scoped — parse it once;
    // re-deriving it inside every per-binding body scan was quadratic
    // in the number of registrations on hostile-sized sources. The scan
    // runs under the shared work budget: nested declarators re-scan
    // their enclosing expressions once per nesting level, and every
    // per-body cp scan below draws from the same budget, so attacker
    // input cannot multiply scan work past one file-level cap.
    let cp_bindings = std::rc::Rc::new(
        crate::legislator::js_bind::child_process_bindings_with_work(source, &mut cache.work_left),
    );
    let scope = js_scope(source, &mut cache.work_left);
    let mut caveats: Vec<String> = Vec::new();
    if cp_bindings.ambiguous_top_level_await_slash {
        caveats.push(
            "top-level await followed by `/` is ambiguous; child_process analysis is incomplete"
                .into(),
        );
    }
    if cp_bindings.unclosed_regex {
        caveats.push(
            "a `/` in the file reads as an unclosed regex literal; analysis is incomplete".into(),
        );
    }
    if cp_bindings.scan_incomplete {
        caveats.push(
            "child_process binding scan exhausted its work budget; analysis is incomplete".into(),
        );
    }
    if scope.truncated || functions.len() >= MAX_SOURCE_FUNCTIONS {
        caveats.push(DECLARATIONS_TRUNCATED.into());
    }
    let file = FileContext::new(
        FileCode::JavaScript {
            source,
            functions,
            cp_bindings: &cp_bindings,
        },
        &scope,
    );
    bindings
        .iter()
        .map(|b| {
            if !b.bound {
                return unbound(b);
            }
            // The binder leaves the body empty when the registered name has
            // no function definition in the file (an import, a wrapped or
            // concise-arrow variable, a definition past a cap).
            let unresolved_name = b.function_name.as_deref().filter(|name| {
                b.body.is_empty() && !functions.iter().any(|f| f.top_level && f.name == *name)
            });
            let handler = match unresolved_name {
                Some(name) => Handler::Name(name),
                None => Handler::Code(Code::JavaScript {
                    body: &b.body,
                    params: &b.params,
                    flavor: b.function_flavor,
                    kind: None,
                }),
            };
            let scan = scan_handler(&handler, &file, &mut cache);
            ToolCapability::scanned(&b.tool_name, b.warning.as_deref(), &caveats, scan)
        })
        .collect()
}

fn merge_perms(dst: &mut Vec<Permission>, extra: Vec<Permission>) {
    for p in extra {
        if !dst.contains(&p) {
            dst.push(p);
        }
    }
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
/// could not resolve, so the body's capability is unproven. `scan` is `body`
/// with comments and literals blanked.
fn scan_js_sinks(
    body: &str,
    scan: &str,
    cp_bindings: &std::rc::Rc<ChildProcessBindings>,
    function_flavor: FunctionFlavor,
    work_left: &mut u64,
) -> (Vec<Permission>, Vec<String>, bool) {
    let mut perms = Vec::new();
    let mut risks = Vec::new();

    let usage = crate::legislator::js_bind::js_scan_cp_usage_with_function(
        body,
        cp_bindings,
        function_flavor,
        work_left,
    );
    if usage.exec {
        push_perm(&mut perms, Permission::ProcessExec);
    }
    // Most effects are attributed through the import they come from; these
    // names also cover file handles and injected clients.
    if scan.contains("writeFile") || scan.contains("appendFile") {
        push_perm(&mut perms, Permission::FileWrite);
    }
    if scan.contains("readFile") {
        push_perm(&mut perms, Permission::FileRead);
    }
    if contains_member_root(scan, "http")
        || contains_member_root(scan, "https")
        || contains_member_root(scan, "net")
        || contains_call(scan, "fetch")
        || scan.contains("axios")
    {
        push_perm(&mut perms, Permission::NetworkOutbound);
    }
    if contains_call(scan, "eval") {
        push_risk(&mut risks, "eval");
    }
    (perms, risks, usage.unresolved)
}

/// `root.` as a whole identifier — `net.` but not `subnet.`.
fn contains_member_root(scan: &str, root: &str) -> bool {
    scan.match_indices(root).any(|(at, _)| {
        (at == 0 || !is_ident_byte(scan.as_bytes()[at - 1]))
            && scan.as_bytes().get(at + root.len()) == Some(&b'.')
    })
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

#[cfg(test)]
mod tests;

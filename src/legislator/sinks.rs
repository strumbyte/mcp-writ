use crate::legislator::heuristics::Permission;
use crate::legislator::js_bind::{ChildProcessBindings, js_scope};
use crate::legislator::py_bind::python_scope;
use crate::legislator::source_bind::{
    FunctionFlavor, InterpreterKind, MAX_SOURCE_FUNCTIONS, SourceFunction, ToolBinding,
};

mod names;
mod python;
mod reach;
use reach::{FileContext, Handler, ScanCache, scan_handler};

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

fn unbound_capability(b: &ToolBinding) -> ToolCapability {
    ToolCapability {
        tool_name: b.tool_name.clone(),
        permissions: Vec::new(),
        bound: false,
        complete: false,
        audit_risks: Vec::new(),
        warning: b.warning.clone(),
    }
}

pub fn capabilities_from_bindings(
    bindings: &[ToolBinding],
    functions: &[SourceFunction],
    language: InterpreterKind,
    source: &str,
) -> Vec<ToolCapability> {
    if bindings.iter().all(|b| !b.bound) {
        // No handler to resolve: skip the file-wide tables.
        return bindings.iter().map(unbound_capability).collect();
    }
    let mut cache = ScanCache::new();
    // The child_process binding table is file-scoped — parse it once;
    // re-deriving it inside every per-binding body scan was quadratic
    // in the number of registrations on hostile-sized sources. The scan
    // runs under the shared work budget: nested declarators re-scan
    // their enclosing expressions once per nesting level, and every
    // per-body cp scan below draws from the same budget, so attacker
    // input cannot multiply scan work past one file-level cap.
    let cp_bindings = match language {
        InterpreterKind::Node | InterpreterKind::Npx => Some(std::rc::Rc::new(
            crate::legislator::js_bind::child_process_bindings_with_work(
                source,
                &mut cache.work_left,
            ),
        )),
        InterpreterKind::Python => None,
    };
    let ambiguous_top_level_await_slash = cp_bindings
        .as_ref()
        .is_some_and(|bindings| bindings.ambiguous_top_level_await_slash);
    let unclosed_regex = cp_bindings.as_ref().is_some_and(|b| b.unclosed_regex);
    let bindings_scan_incomplete = cp_bindings
        .as_ref()
        .is_some_and(|bindings| bindings.scan_incomplete);
    let scope = match language {
        InterpreterKind::Python => python_scope(source),
        InterpreterKind::Node | InterpreterKind::Npx => js_scope(source, &mut cache.work_left),
    };
    // A name defined twice may have its second definition past the cap, so
    // even a handler whose names all resolve is unproven here.
    let declarations_truncated = scope.truncated || functions.len() >= MAX_SOURCE_FUNCTIONS;
    let file = FileContext::new(language, source, functions, &scope, cp_bindings.as_ref());
    bindings
        .iter()
        .map(|b| {
            if !b.bound {
                return unbound_capability(b);
            }
            // The binder leaves the body empty when the registered name has
            // no function definition in the file (an import, a wrapped or
            // concise-arrow variable, a definition past a cap).
            let unresolved_name = b.function_name.as_deref().filter(|name| {
                b.body.is_empty() && !functions.iter().any(|f| f.top_level && f.name == *name)
            });
            let scan = scan_handler(
                &Handler {
                    body: &b.body,
                    params: &b.params,
                    flavor: b.function_flavor,
                    unresolved_name,
                },
                &file,
                &mut cache,
            );
            // Completeness is mandatory per-tool state: a scan that met
            // an unresolvable construct or ran out of budget must never
            // emit its partial permissions as a proven capability.
            let mut notes: Vec<String> = Vec::new();
            if ambiguous_top_level_await_slash {
                notes.push(
                    "top-level await followed by `/` is ambiguous; child_process analysis is incomplete"
                        .into(),
                );
            }
            if unclosed_regex {
                notes.push(
                    "a `/` in the file reads as an unclosed regex literal; analysis is incomplete"
                        .into(),
                );
            }
            if bindings_scan_incomplete {
                notes.push(
                    "child_process binding scan exhausted its work budget; analysis is incomplete"
                        .into(),
                );
            }
            if declarations_truncated {
                notes.push("file exceeds the declaration limit; analysis is incomplete".into());
            }
            if scan.dynamic_cp {
                notes.push("unresolved dynamic child_process invocation".into());
            }
            if scan.hit_limit {
                notes.push("capability scan truncated".into());
            }
            notes.extend(scan.unresolved_summary());
            let complete = notes.is_empty();
            let warning = match (b.warning.clone(), complete) {
                (Some(w), false) => Some(format!("{w}; {}", notes.join("; "))),
                (None, false) => Some(notes.join("; ")),
                (w, true) => w,
            };
            ToolCapability {
                tool_name: b.tool_name.clone(),
                permissions: scan.perms,
                bound: true,
                complete,
                audit_risks: scan.risks,
                warning,
            }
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
    cp_bindings: Option<&std::rc::Rc<ChildProcessBindings>>,
    function_flavor: FunctionFlavor,
    work_left: &mut u64,
) -> (Vec<Permission>, Vec<String>, bool) {
    let mut perms = Vec::new();
    let mut risks = Vec::new();
    let mut unresolved_cp = false;

    if let Some(bindings) = cp_bindings {
        let usage = crate::legislator::js_bind::js_scan_cp_usage_with_function(
            body,
            bindings,
            function_flavor,
            work_left,
        );
        if usage.exec {
            push_perm(&mut perms, Permission::ProcessExec);
        }
        unresolved_cp = usage.unresolved;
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
    (perms, risks, unresolved_cp)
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

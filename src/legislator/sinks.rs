use crate::legislator::heuristics::Permission;
use crate::legislator::js_bind::{
    ChildProcessBindings, blank_inert_js, child_process_bindings_with_work, js_scope,
};
use crate::legislator::py_bind::{PyFile, python_scope};
use crate::legislator::source_bind::{
    FunctionFlavor, MAX_SOURCE_FUNCTIONS, SourceFunction, ToolBinding,
};

mod names;
mod reach;
use reach::{Code, FileContext, Handler, ScanCache, scan_handler};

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

pub(crate) fn python_capabilities(
    file: &PyFile<'_>,
    bindings: &[ToolBinding],
    functions: &[SourceFunction],
) -> Vec<ToolCapability> {
    if bindings.iter().all(|b| !b.bound) {
        // No handler to resolve: skip the file-wide tables.
        return bindings.iter().map(unbound_capability).collect();
    }
    let scope = python_scope(file, functions);
    let file = FileContext {
        code: Code::Python(file),
        scope: &scope,
    };
    capabilities(bindings, &file, &mut ScanCache::new(), &[])
}

pub(crate) fn js_capabilities(
    source: &str,
    bindings: &[ToolBinding],
    functions: &[SourceFunction],
) -> Vec<ToolCapability> {
    if bindings.iter().all(|b| !b.bound) {
        return bindings.iter().map(unbound_capability).collect();
    }
    let mut cache = ScanCache::new();
    // The child_process binding table is file-scoped, so it is parsed once,
    // under the same work budget as the scans of the bodies: nested
    // declarators re-scan their enclosing expressions once per nesting level.
    let cp = std::rc::Rc::new(child_process_bindings_with_work(
        source,
        &mut cache.work_left,
    ));
    let mut notes = Vec::new();
    if cp.ambiguous_top_level_await_slash {
        notes.push(
            "top-level await followed by `/` is ambiguous; child_process analysis is incomplete",
        );
    }
    if cp.unclosed_regex {
        notes.push("a `/` in the file reads as an unclosed regex literal; analysis is incomplete");
    }
    if cp.scan_incomplete {
        notes.push("child_process binding scan exhausted its work budget; analysis is incomplete");
    }
    let scan = blank_inert_js(source, FunctionFlavor::NORMAL);
    let scope = js_scope(source, &scan, functions, &mut cache.work_left);
    let file = FileContext {
        code: Code::Js {
            source,
            scan: &scan,
            cp: &cp,
        },
        scope: &scope,
    };
    capabilities(bindings, &file, &mut cache, &notes)
}

/// `file_notes` say what keeps every tool of the file from being proven.
fn capabilities(
    bindings: &[ToolBinding],
    file: &FileContext<'_>,
    cache: &mut ScanCache,
    file_notes: &[&str],
) -> Vec<ToolCapability> {
    let functions = file.scope.functions;
    // A name defined twice may have its second definition past the cap, so
    // even a handler whose names all resolve is unproven here.
    let declarations_truncated = file.scope.truncated || functions.len() >= MAX_SOURCE_FUNCTIONS;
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
                    body: b.body.clone(),
                    params: b.params.clone(),
                    flavor: b.function_flavor,
                    unresolved_name,
                },
                file,
                cache,
            );
            // Completeness is mandatory per-tool state: a scan that met
            // an unresolvable construct or ran out of budget must never
            // emit its partial permissions as a proven capability.
            let mut notes: Vec<String> = file_notes.iter().map(|n| n.to_string()).collect();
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
                audit_risks: scan.risks.iter().map(|r| r.to_string()).collect(),
                warning,
            }
        })
        .collect()
}

fn push_new<T: PartialEq>(list: &mut Vec<T>, item: T) {
    if !list.contains(&item) {
        list.push(item);
    }
}

fn merge<T: PartialEq + Clone>(list: &mut Vec<T>, extra: &[T]) {
    for item in extra {
        push_new(list, item.clone());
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
    bindings: &std::rc::Rc<ChildProcessBindings>,
    function_flavor: FunctionFlavor,
    work_left: &mut u64,
) -> (Vec<Permission>, Vec<&'static str>, bool) {
    let mut perms = Vec::new();
    let mut risks = Vec::new();

    let usage = crate::legislator::js_bind::js_scan_cp_usage_with_function(
        body,
        bindings,
        function_flavor,
        work_left,
    );
    if usage.exec {
        push_new(&mut perms, Permission::ProcessExec);
    }
    // Most effects are attributed through the import they come from; these
    // names also cover file handles and injected clients.
    if scan.contains("writeFile") || scan.contains("appendFile") {
        push_new(&mut perms, Permission::FileWrite);
    }
    if scan.contains("readFile") {
        push_new(&mut perms, Permission::FileRead);
    }
    if contains_member_root(scan, "http")
        || contains_member_root(scan, "https")
        || contains_member_root(scan, "net")
        || contains_call(scan, "fetch")
        || scan.contains("axios")
    {
        push_new(&mut perms, Permission::NetworkOutbound);
    }
    if contains_call(scan, "eval") {
        push_new(&mut risks, "eval");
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

#[cfg(test)]
mod tests;

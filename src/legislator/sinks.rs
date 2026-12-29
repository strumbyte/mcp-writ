use crate::legislator::heuristics::Permission;
use crate::legislator::js_bind::{AMBIGUOUS_NOTE, JsFile, js_scope};
use crate::legislator::py_bind::{PyFile, python_scope};
use crate::legislator::source_bind::{MAX_SOURCE_FUNCTIONS, SourceFunction, ToolBinding};

mod names;
mod reach;
use reach::{Code, FileContext, Handler, ScanCache, scan_handler};

/// Per-tool Capability derived from bound handler sinks (not ELF-shaped).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCapability {
    pub tool_name: String,
    pub permissions: Vec<Permission>,
    /// `Some` when the tool uses a database library that keeps its data in
    /// files, with those of `permissions` that nothing else in the tool needs.
    pub database_files: Option<Vec<Permission>>,
    pub bound: bool,
    /// `true` only when the scan covered the handler *and* all same-file
    /// code it reaches, and every name in it resolved to something the
    /// analyzer understands. An unknown import or undefined callee, a
    /// computed module member, a file past a declaration cap, or a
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
        database_files: None,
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
    file: &JsFile<'_>,
    bindings: &[ToolBinding],
    functions: &[SourceFunction],
) -> Vec<ToolCapability> {
    if bindings.iter().all(|b| !b.bound) {
        return bindings.iter().map(unbound_capability).collect();
    }
    let mut cache = ScanCache::new();
    let mut notes = Vec::new();
    if file.ambiguous {
        notes.push(AMBIGUOUS_NOTE);
    }
    let scope = js_scope(file, functions, &mut cache.work_left);
    let file = FileContext {
        code: Code::Js(file),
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
            let (permissions, database_files) = split_database_files(scan.perms);
            ToolCapability {
                tool_name: b.tool_name.clone(),
                permissions,
                database_files,
                bound: true,
                complete,
                audit_risks: scan.risks.iter().map(|r| r.to_string()).collect(),
                warning,
            }
        })
        .collect()
}

/// The scan records a file database as [`Permission::DatabaseAccess`]. What it
/// takes from the system is reading and writing files.
fn split_database_files(mut perms: Vec<Permission>) -> (Vec<Permission>, Option<Vec<Permission>>) {
    let Some(at) = perms.iter().position(|p| *p == Permission::DatabaseAccess) else {
        return (perms, None);
    };
    perms.remove(at);
    let only: Vec<Permission> = [Permission::FileRead, Permission::FileWrite]
        .into_iter()
        .filter(|p| !perms.contains(p))
        .collect();
    perms.extend(only.iter().cloned());
    (perms, Some(only))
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

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

/// What `scan`, a body with comments and literals blanked, shows by itself.
fn scan_js_sinks(scan: &str, perms: &mut Vec<Permission>, risks: &mut Vec<&'static str>) {
    // Most effects are attributed through the import they come from; these
    // names also cover file handles and injected clients.
    if scan.contains("writeFile") || scan.contains("appendFile") {
        push_new(perms, Permission::FileWrite);
    }
    if scan.contains("readFile") {
        push_new(perms, Permission::FileRead);
    }
    if ["http", "https", "net"]
        .iter()
        .any(|root| followed_by(scan, root, |rest| rest.starts_with('.')))
        || followed_by(scan, "fetch", is_call)
        || scan.contains("axios")
    {
        push_new(perms, Permission::NetworkOutbound);
    }
    if followed_by(scan, "eval", is_call) {
        push_new(risks, "eval");
    }
}

fn is_call(rest: &str) -> bool {
    rest.trim_start().starts_with('(')
}

/// `name` where a name starts (`net` but not `subnet`), with `next` true for
/// the text after it.
fn followed_by(scan: &str, name: &str, next: impl Fn(&str) -> bool) -> bool {
    scan.match_indices(name).any(|(at, _)| {
        (at == 0 || !is_ident_byte(scan.as_bytes()[at - 1])) && next(&scan[at + name.len()..])
    })
}

#[cfg(test)]
mod tests;

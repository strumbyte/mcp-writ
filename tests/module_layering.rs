//! Static check of the module dependency direction documented in
//! `docs/modules.md` ("Dependency direction").
//!
//! Every `crate::<module>` or `mcp_writ::<module>` reference under `src/`
//! is collected — including grouped imports (`use crate::{a, b};`), nested
//! trees (`use crate::{a::x, b::y};`), `pub use crate::…` re-exports, and
//! `super::` chains long enough to reach the crate root — and must point
//! at the same module or a lower layer. Layer-0 modules are the shared
//! leaves: any module may reference them, and leaves may reference one
//! another (see the runbook's "葉同士なので許容する").
//!
//! A second test rejects constructs that would hide a dependency from the
//! reference scan: `#[path]` attributes, `include!`, `extern crate`, and
//! crate-root glob imports (`use crate::*` / `use mcp_writ::*`).
//!
//! Uses only `std` and the existing `regex-lite` dependency.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use regex_lite::Regex;

/// Layer table — keep in sync with `docs/modules.md`.
///
/// Lower numbers are deeper layers. `main`/`lib`/`bin` are the crate roots
/// and binaries; they sit at the top and may reference everything.
const LAYERS: &[(&str, u8)] = &[
    ("error", 0),
    ("termutil", 0),
    ("pathutil", 0),
    ("fspriv", 0),
    ("trusted_path", 0),
    ("tool_def", 0),
    ("framing", 0),
    ("protocol", 0),
    ("audit_log", 0),
    ("secret_paths", 0),
    ("testutil", 0),
    ("workload", 0),
    ("execution", 0),
    ("enforcement", 0),
    ("fsoverlap", 0),
    ("schema_spec", 0),
    ("linux_syscalls", 0),
    ("elf_magic", 0),
    ("pe_magic", 0),
    ("guest_report", 0),
    ("stop_signal", 0),
    // Measurement façade (`measure` feature): leaf counters every
    // instrumented site may reference — sits with the other shared
    // leaves, like `testutil`.
    ("measure", 0),
    ("policy", 1),
    ("dnsgate", 2),
    ("verifier", 2),
    ("inspector", 2),
    ("auditor", 3),
    ("warden", 3),
    ("legislator", 4),
    ("runtime", 5),
    ("container", 5),
    ("cli", 6),
    ("commands", 7),
    ("lib", 8),
    ("main", 8),
    ("bin", 8),
    // Boundary-fuzzing adapter: wraps attacker-input parsers for the
    // fuzz crate — an entry-point-adjacent façade, so it sits with
    // the crate roots.
    ("fuzz", 8),
];

/// Allowed `(source_module, target_module)` edges that violate the rule.
/// Must stay empty; an entry requires a comment explaining why.
const EXCEPTIONS: &[(&str, &str)] = &[];

/// Module-system constructs that would hide a dependency from the
/// reference scan — `#[path]` mounts a file outside the `mod` tree,
/// `include!` splices foreign source inline, `extern crate` sidesteps
/// `use`. `(pattern, description)` pairs matched against stripped source.
const FORBIDDEN: &[(&str, &str)] = &[
    (r"#\s*\[\s*path\b", "#[path] attribute"),
    (r"\binclude\s*!", "include! macro"),
    (r"\bextern\s+crate\b", "extern crate declaration"),
    (r"\bcrate\s*::\s*\*", "crate::* glob import"),
    (r"\bmcp_writ\s*::\s*\*", "mcp_writ::* glob import"),
];

/// Top-level module name for a `src/`-relative path:
/// `src/foo.rs` → `foo`, `src/foo/…` → `foo`, `src/bin/x.rs` → `bin`.
fn module_of(path: &Path) -> String {
    let mut comps = path.components();
    let first = comps.next().expect("non-empty relative path");
    let s = first.as_os_str().to_string_lossy();
    if s.ends_with(".rs") {
        s.trim_end_matches(".rs").to_string()
    } else {
        s.into_owned()
    }
}

/// Remove `//` line comments, nested `/* … */` block comments, string
/// literals (`"…"`, `b"…"`), raw strings (`r"…"`, `r#"…"#`, …), and char
/// literals (`'x'`, `'\n'`, `'\u{…}'`). Kept text is replaced by spaces so
/// byte offsets of real code stay stable for error messages.
fn strip_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = vec![b' '; bytes.len()];
    let mut i = 0;
    let n = bytes.len();
    let blank = |out: &mut [u8], from: usize, to: usize| {
        for (b, &orig) in out[from..to].iter_mut().zip(&bytes[from..to]) {
            *b = if orig == b'\n' { orig } else { b' ' };
        }
    };
    while i < n {
        // line comment
        if bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            let mut j = i;
            while j < n && bytes[j] != b'\n' {
                j += 1;
            }
            blank(&mut out, i, j);
            i = j;
            continue;
        }
        // block comment (Rust nests them)
        if bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            let mut j = i + 2;
            let mut depth = 1;
            while j < n && depth > 0 {
                if bytes[j] == b'/' && j + 1 < n && bytes[j + 1] == b'*' {
                    depth += 1;
                    j += 2;
                } else if bytes[j] == b'*' && j + 1 < n && bytes[j + 1] == b'/' {
                    depth -= 1;
                    j += 2;
                } else {
                    j += 1;
                }
            }
            blank(&mut out, i, j.min(n));
            i = j;
            continue;
        }
        // raw string: r"…", r#"…"#, r##"…"##, … (also br"…" / br#"…"#)
        let mut k = i;
        if bytes[k] == b'b' && k + 1 < n && bytes[k + 1] == b'r' {
            k += 1;
        }
        if bytes[k] == b'r' {
            let mut h = k + 1;
            while h < n && bytes[h] == b'#' {
                h += 1;
            }
            if h < n && bytes[h] == b'"' {
                // candidate raw string — but only if `r` is not part of an
                // identifier (e.g. `parser` ends with `r`).
                let ident_before =
                    i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
                if !ident_before {
                    let hashes = h - (k + 1);
                    let mut j = h + 1;
                    loop {
                        if j >= n {
                            break;
                        }
                        if bytes[j] == b'"' {
                            let mut ok = true;
                            for m in 0..hashes {
                                if j + 1 + m >= n || bytes[j + 1 + m] != b'#' {
                                    ok = false;
                                    break;
                                }
                            }
                            if ok {
                                j += 1 + hashes;
                                break;
                            }
                        }
                        j += 1;
                    }
                    blank(&mut out, i, j.min(n));
                    i = j;
                    continue;
                }
            }
        }
        // byte / plain string literal: b"…" or "…" with \-escapes.
        let str_start = if bytes[i] == b'b' && i + 1 < n && bytes[i + 1] == b'"' {
            let ident_before =
                i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if ident_before { None } else { Some(i + 1) }
        } else if bytes[i] == b'"' {
            Some(i)
        } else {
            None
        };
        if let Some(q) = str_start {
            let mut j = q + 1;
            while j < n {
                if bytes[j] == b'\\' {
                    j += 2;
                    continue;
                }
                if bytes[j] == b'"' {
                    j += 1;
                    break;
                }
                j += 1;
            }
            blank(&mut out, i, j.min(n));
            i = j;
            continue;
        }
        // char literal: 'x', '\n', '\u{1f600}' — never contains `crate::`,
        // but a '"' inside would confuse string tracking, so consume it.
        if bytes[i] == b'\'' {
            let mut j = i + 1;
            let mut is_char = false;
            if j < n && bytes[j] == b'\\' {
                // escape sequence
                j += 1;
                if j < n && bytes[j] == b'u' && j + 1 < n && bytes[j + 1] == b'{' {
                    j += 2;
                    while j < n && bytes[j] != b'}' {
                        j += 1;
                    }
                    j += 1; // consume '}'
                } else if j < n && bytes[j] == b'x' {
                    j += 3; // \xNN
                } else {
                    j += 1; // \n \t \r \\ \' \" \0
                }
                if j < n && bytes[j] == b'\'' {
                    is_char = true;
                    j += 1;
                }
            } else if j + 1 < n && bytes[j + 1] == b'\'' {
                is_char = true;
                j += 2;
            }
            if is_char {
                blank(&mut out, i, j);
                i = j;
                continue;
            }
            // lifetime or label — fall through, keep the char
        }
        out[i] = bytes[i];
        i += 1;
    }
    String::from_utf8(out).expect("blanked source stays valid UTF-8")
}

/// Collect referenced top-level module names from `crate::` and
/// `mcp_writ::` paths in already-stripped source, plus `super::` chains
/// long enough to reach the crate root. `crate::{a, b::c}` expands to `a`
/// and `b`. Each hit is `(module, root keyword, offset)`.
///
/// `file_depth` is the file's own module depth (see [`module_depth`]). A
/// run of `super::` segments at file scope needs exactly `file_depth`
/// steps to reach `crate`; a longer run reaches it only from inside a
/// deeper inline `mod`, and a shorter run never does. Since the scanner
/// cannot tell where a `use` sits, `run >= file_depth` is treated as
/// potentially root-reaching — the conservative direction — and the
/// following identifier is collected as a candidate top-level module.
/// Callers must not flag `super`-rooted names missing from LAYERS: inside
/// an inline `mod` the same chain resolves to a sibling submodule instead.
fn collect_crate_refs(src: &str, file_depth: usize) -> Vec<(String, &'static str, usize)> {
    let mut out = Vec::new();
    let keyword = Regex::new(r"\b(?:crate|mcp_writ)\s*::\s*").unwrap();
    let ident = Regex::new(r"^[a-zA-Z_][a-zA-Z0-9_]*").unwrap();
    let bytes = src.as_bytes();
    for m in keyword.find_iter(src) {
        // Only a keyword at the start of a path names this crate —
        // `dep::mcp_writ::x` is a foreign module that shares the name.
        // The `::` is a foreign qualifier only when an identifier
        // precedes it: a bare `::mcp_writ::x` is an absolute path into
        // this crate, and a keyword (`use ::mcp_writ::x`) is no qualifier.
        let mut k = m.start();
        while k > 0 && bytes[k - 1].is_ascii_whitespace() {
            k -= 1;
        }
        if k >= 2 && bytes[k - 2] == b':' && bytes[k - 1] == b':' {
            let mut j = k - 2;
            while j > 0 && bytes[j - 1].is_ascii_whitespace() {
                j -= 1;
            }
            let mut e = j;
            while e > 0 && (bytes[e - 1].is_ascii_alphanumeric() || bytes[e - 1] == b'_') {
                e -= 1;
            }
            if e < j && !is_contextual_keyword(&src[e..j]) {
                continue;
            }
        }
        let root = if m.as_str().starts_with("mcp_writ") {
            "mcp_writ"
        } else {
            "crate"
        };
        collect_path_tails(src, m.end(), root, &ident, &mut out);
    }
    // `super::` chains that can reach the crate root — see the doc above
    // for the depth comparison.
    let super_chain = Regex::new(r"\b(?:super\s*::\s*)+").unwrap();
    let super_kw = Regex::new(r"\bsuper\b").unwrap();
    for m in super_chain.find_iter(src) {
        if super_kw.find_iter(m.as_str()).count() < file_depth {
            continue;
        }
        collect_path_tails(src, m.end(), "super", &ident, &mut out);
    }
    out
}

/// A token that can precede `::` textually but never qualifies a path —
/// `use ::mcp_writ::x`, `return ::mcp_writ::f()`. Path-segment keywords
/// (`self`, `super`, `crate`, `Self`) are deliberately absent: they are
/// real qualifiers (`self::mcp_writ` is a sibling module, not the crate).
fn is_contextual_keyword(token: &str) -> bool {
    matches!(
        token,
        "as" | "async"
            | "await"
            | "become"
            | "box"
            | "break"
            | "const"
            | "continue"
            | "do"
            | "dyn"
            | "else"
            | "enum"
            | "extern"
            | "false"
            | "final"
            | "fn"
            | "for"
            | "if"
            | "impl"
            | "in"
            | "let"
            | "loop"
            | "macro"
            | "match"
            | "mod"
            | "move"
            | "mut"
            | "override"
            | "priv"
            | "pub"
            | "ref"
            | "return"
            | "static"
            | "struct"
            | "trait"
            | "true"
            | "try"
            | "type"
            | "typeof"
            | "unsafe"
            | "unsized"
            | "use"
            | "virtual"
            | "where"
            | "while"
            | "yield"
    )
}

/// Parse the path tail after a `root::` prefix: a `{a, b::c}` group
/// expands to each top-level item's first ident; otherwise the first
/// ident is taken. Emits `(name, root, offset)` triples.
fn collect_path_tails(
    src: &str,
    pos: usize,
    root: &'static str,
    ident: &Regex,
    out: &mut Vec<(String, &'static str, usize)>,
) {
    let bytes = src.as_bytes();
    let rest = &src[pos..];
    if rest.starts_with('{') {
        // use-tree group: each top-level comma item's first ident is a
        // module name. Find the matching close brace.
        let mut depth = 0;
        let mut j = pos;
        while j < bytes.len() {
            match bytes[j] {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
            j += 1;
        }
        let inner = &src[pos + 1..j.min(bytes.len())];
        // split on top-level commas (depth 0)
        let mut depth = 0;
        let mut item_start = 0;
        let ibytes = inner.as_bytes();
        for (idx, &b) in ibytes.iter().enumerate() {
            match b {
                b'{' => depth += 1,
                b'}' => depth -= 1,
                b',' if depth == 0 => {
                    if let Some(name) = first_ident(&inner[item_start..idx], ident) {
                        out.push((name, root, pos + 1 + item_start));
                    }
                    item_start = idx + 1;
                }
                _ => {}
            }
        }
        if let Some(name) = first_ident(&inner[item_start..], ident) {
            out.push((name, root, pos + 1 + item_start));
        }
    } else if let Some(name) = first_ident(rest, ident) {
        out.push((name, root, pos));
    }
}

/// First identifier in `s`, skipping `self`/`super`/`crate`/`as`-style
/// keywords that never name a `src/` module.
fn first_ident(s: &str, ident: &Regex) -> Option<String> {
    let s = s.trim_start();
    let m = ident.find(s)?;
    let name = m.as_str();
    if matches!(name, "self" | "super" | "crate") {
        return None;
    }
    Some(name.to_string())
}

/// `super` steps from file scope to the crate root — the file's own module
/// depth: `src/foo.rs` → 1, `src/foo/bar.rs` → 2, `src/foo/mod.rs` → 1
/// (`mod.rs` is its directory's own module and adds no level).
fn module_depth(rel: &Path) -> usize {
    let mut n = rel.components().count();
    if rel.file_name().is_some_and(|f| f == "mod.rs") {
        n -= 1;
    }
    n
}

fn layer_of(name: &str) -> Option<u8> {
    LAYERS.iter().find(|(m, _)| *m == name).map(|(_, l)| *l)
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read src dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// `(description, byte offset)` for each `FORBIDDEN` construct in
/// already-stripped source, ordered by position.
fn forbidden_hits(stripped: &str) -> Vec<(&'static str, usize)> {
    let mut out = Vec::new();
    for (pat, desc) in FORBIDDEN {
        for m in Regex::new(pat).unwrap().find_iter(stripped) {
            out.push((*desc, m.start()));
        }
    }
    out.sort_by_key(|h| h.1);
    out
}

#[test]
fn module_references_only_point_downward() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);
    files.sort();
    assert!(!files.is_empty(), "no sources under {}", src_dir.display());

    let exceptions: BTreeSet<(&str, &str)> = EXCEPTIONS.iter().copied().collect();
    let mut violations = Vec::new();
    let mut unknown_sources = Vec::new();

    for file in &files {
        let rel = file.strip_prefix(&src_dir).unwrap();
        let module = module_of(rel);
        let Some(src_layer) = layer_of(&module) else {
            unknown_sources.push(format!(
                "{}: module '{module}' is missing from the LAYERS table",
                rel.display()
            ));
            continue;
        };
        let text = fs::read_to_string(file).expect("read source file");
        let stripped = strip_comments_and_strings(&text);
        let depth = module_depth(rel);
        for (target, root, offset) in collect_crate_refs(&stripped, depth) {
            if target == module {
                continue;
            }
            let Some(target_layer) = layer_of(&target) else {
                if root == "super" {
                    // From inside a deeper inline `mod` the same chain
                    // resolves to a sibling submodule of this module — a
                    // name outside LAYERS cannot be proven a crate-root
                    // reference, so skip it.
                    continue;
                }
                violations.push(format!(
                    "{}: '{module}' references unknown module '{root}::{target}'",
                    rel.display()
                ));
                continue;
            };
            if target_layer == 0 || target_layer < src_layer {
                continue;
            }
            if exceptions.contains(&(module.as_str(), target.as_str())) {
                continue;
            }
            let line = stripped[..offset].matches('\n').count() + 1;
            violations.push(format!(
                "{}:{line}: layer-{src_layer} module '{module}' references \
                 layer-{target_layer} '{root}::{target}' (upward or same-layer)",
                rel.display()
            ));
        }
    }

    assert!(
        unknown_sources.is_empty(),
        "modules missing from the LAYERS table:\n{}",
        unknown_sources.join("\n")
    );
    assert!(
        violations.is_empty(),
        "dependency-direction violations (see docs/modules.md):\n{}",
        violations.join("\n")
    );
}

#[test]
fn no_module_system_bypasses() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);
    files.sort();

    let mut violations = Vec::new();
    for file in &files {
        let rel = file.strip_prefix(&src_dir).unwrap();
        let text = fs::read_to_string(file).expect("read source file");
        let stripped = strip_comments_and_strings(&text);
        for (desc, offset) in forbidden_hits(&stripped) {
            let line = stripped[..offset].matches('\n').count() + 1;
            violations.push(format!("{}:{line}: forbidden {desc}", rel.display()));
        }
    }
    assert!(
        violations.is_empty(),
        "constructs that hide dependencies from the layer scan:\n{}",
        violations.join("\n")
    );
}

// ---- unit tests for the scanner itself ----

#[test]
fn refs_direct_path() {
    let refs = collect_crate_refs("use crate::verifier::hash::foo;", 1);
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].0, "verifier");
}

#[test]
fn refs_grouped_import() {
    let refs = collect_crate_refs("use crate::{auditor, verifier};", 1);
    let names: Vec<&str> = refs.iter().map(|r| r.0.as_str()).collect();
    assert_eq!(names, ["auditor", "verifier"]);
}

#[test]
fn refs_nested_use_tree() {
    let refs = collect_crate_refs("use crate::{auditor::checker, verifier::hash};", 1);
    let names: Vec<&str> = refs.iter().map(|r| r.0.as_str()).collect();
    assert_eq!(names, ["auditor", "verifier"]);
}

#[test]
fn refs_deeply_nested_and_pub_use() {
    let src = "pub use crate::{a::{x, y}, b};\nlet _ = crate::c::f();";
    let refs = collect_crate_refs(src, 1);
    let names: Vec<&str> = refs.iter().map(|r| r.0.as_str()).collect();
    assert_eq!(names, ["a", "b", "c"]);
}

#[test]
fn comments_and_strings_do_not_count() {
    let src = concat!(
        "/// doc mention crate::warden::spawn should not count\n",
        "// line comment crate::warden::x\n",
        "/* block crate::warden::y */ let s = \"crate::warden::z\";\n",
        "let r = r#\"crate::warden::raw\"#;\n",
        "let c = '\"';\n",
        "use crate::policy::Policy;\n",
    );
    let stripped = strip_comments_and_strings(src);
    let refs = collect_crate_refs(&stripped, 1);
    let names: Vec<&str> = refs.iter().map(|r| r.0.as_str()).collect();
    assert_eq!(names, ["policy"]);
}

#[test]
fn block_comments_nest() {
    let src = "/* outer /* inner crate::warden::x */ still comment */ use crate::policy::P;";
    let refs = collect_crate_refs(&strip_comments_and_strings(src), 1);
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].0, "policy");
}

#[test]
fn masked_regions_keep_newlines() {
    let src = "/* a\nb\ncrate::warden::x */ crate::policy::P;";
    let stripped = strip_comments_and_strings(src);
    assert_eq!(
        stripped.matches('\n').count(),
        src.matches('\n').count(),
        "masked bytes must keep original newlines so line numbers stay accurate"
    );
    let refs = collect_crate_refs(&stripped, 1);
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].0, "policy");
}

#[test]
fn refs_crate_name_form() {
    // `mcp_writ::` self-references (the form binaries must use) are
    // collected under the same rule as `crate::`.
    let refs = collect_crate_refs("use mcp_writ::verifier::hash::foo;", 1);
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].0, "verifier");
    assert_eq!(refs[0].1, "mcp_writ");

    let refs = collect_crate_refs("use mcp_writ::{auditor, verifier};", 1);
    let names: Vec<&str> = refs.iter().map(|r| r.0.as_str()).collect();
    assert_eq!(names, ["auditor", "verifier"]);
}

#[test]
fn foreign_path_segments_do_not_count() {
    // `dep::mcp_writ::x` names a module inside another crate, not this
    // one — the keyword only counts at the start of a path.
    assert!(collect_crate_refs("use dep::mcp_writ::thing;", 1).is_empty());
    assert!(collect_crate_refs("use dep :: mcp_writ :: thing;", 1).is_empty());
    assert!(collect_crate_refs("use dep::crate::thing;", 1).is_empty());

    // A leading `::` is not a foreign qualifier — `::mcp_writ::x` is an
    // absolute path into this crate, in `use` trees and expressions.
    let refs = collect_crate_refs("use ::mcp_writ::auditor::x;", 1);
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].0, "auditor");
    let refs = collect_crate_refs("fn f() -> ::mcp_writ::policy::T { x }", 1);
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].0, "policy");
    let refs = collect_crate_refs("::mcp_writ::auditor::x", 1);
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].0, "auditor");
}

#[test]
fn forbidden_constructs_are_flagged() {
    let stripped = strip_comments_and_strings(concat!(
        "#[path = \"x.rs\"] mod x;\n",
        "mod y { include!(\"y.rs\"); }\n",
        "extern crate z;\n",
    ));
    let descs: Vec<&str> = forbidden_hits(&stripped).iter().map(|h| h.0).collect();
    assert_eq!(
        descs,
        [
            "#[path] attribute",
            "include! macro",
            "extern crate declaration"
        ]
    );
}

#[test]
fn bypass_lookalikes_do_not_count() {
    // Data-embedding macros embed bytes, not code; a `path` variable or a
    // `#[cfg]` attribute is unrelated; comment and string mentions are
    // stripped before the scan.
    let src = concat!(
        "let s = include_str!(\"f.txt\");\n",
        "let b = include_bytes!(\"f.bin\");\n",
        "#[cfg(unix)] let path = \"x\";\n",
        "// #[path = \"m.rs\"] include!(\"n.rs\") extern crate o;\n",
        "let c = \"#[path] include! extern crate\";\n",
    );
    assert!(forbidden_hits(&strip_comments_and_strings(src)).is_empty());
}

#[test]
fn crate_root_globs_are_flagged() {
    let stripped = strip_comments_and_strings(concat!(
        "use crate::*;\n",
        "use mcp_writ::*;\n",
        "use crate::util::*;\n", // module-level glob is a normal ref, not a bypass
    ));
    let descs: Vec<&str> = forbidden_hits(&stripped).iter().map(|h| h.0).collect();
    assert_eq!(descs, ["crate::* glob import", "mcp_writ::* glob import"]);
}

#[test]
fn refs_super_chain_reaching_root() {
    // `src/warden/plan.rs` sits at depth 2: `super::super` at file scope is
    // `crate`, so the following ident is a top-level module reference.
    let refs = collect_crate_refs("use super::super::auditor::x;", 2);
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].0, "auditor");
    assert_eq!(refs[0].1, "super");

    // A shorter chain stays inside the file's own module.
    assert!(collect_crate_refs("use super::checker::x;", 2).is_empty());

    // A longer chain can reach root only from inside a deeper inline
    // `mod` — still collected (conservative direction).
    let refs = collect_crate_refs("use super::super::super::verifier::x;", 2);
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].0, "verifier");

    // Grouped form.
    let refs = collect_crate_refs("use super::super::{auditor, verifier::hash};", 2);
    let names: Vec<&str> = refs.iter().map(|r| r.0.as_str()).collect();
    assert_eq!(names, ["auditor", "verifier"]);

    // Whitespace between segments is tolerated.
    let refs = collect_crate_refs("use super :: super :: auditor::x;", 2);
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].0, "auditor");
}

#[test]
fn module_depth_counts() {
    assert_eq!(module_depth(Path::new("lib.rs")), 1);
    assert_eq!(module_depth(Path::new("warden.rs")), 1);
    assert_eq!(module_depth(Path::new("warden/mod.rs")), 1);
    assert_eq!(module_depth(Path::new("warden/plan.rs")), 2);
    assert_eq!(module_depth(Path::new("inspector/profile/mod.rs")), 2);
}

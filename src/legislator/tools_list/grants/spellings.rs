//! Path-spelling normalization, coverage, and exact policy-text conversion.

use std::io;
use std::path::{Path, PathBuf};

/// Windows overlap comparisons fold components by *typed* prefix kind:
/// a verbatim `\\?\C:` and its plain `C:` spelling name the same object,
/// as do `\\?\UNC\srv\shr` and `\\srv\shr`, so the pair must fold onto
/// one component vector — comparing the raw prefix text would split on
/// spelling alone and miss containment whenever exactly one side is
/// verbatim (canonicalize's output is always verbatim; operator
/// spellings usually are not). Case folds the way the filesystem does.
#[cfg(target_os = "windows")]
pub(super) fn fold_overlap_components(p: &Path) -> Vec<String> {
    use std::path::{Component, Prefix};
    p.components()
        .map(|c| match c {
            Component::Prefix(pr) => match pr.kind() {
                Prefix::Disk(b) | Prefix::VerbatimDisk(b) => {
                    format!("\\{}", (b as char).to_ascii_lowercase())
                }
                Prefix::UNC(s, n) | Prefix::VerbatimUNC(s, n) => format!(
                    "\\\\{}\\{}",
                    s.to_string_lossy().to_lowercase(),
                    n.to_string_lossy().to_lowercase()
                ),
                Prefix::Verbatim(s) | Prefix::DeviceNS(s) => {
                    format!("\\\\.\\{}", s.to_string_lossy().to_lowercase())
                }
            },
            other => other.as_os_str().to_string_lossy().to_lowercase(),
        })
        .collect()
}

/// Component-wise coverage for resolved paths. `path_covers` compares
/// raw components, but secrets enumerated under a canonicalized parent
/// carry `\\?\` verbatim prefixes while spelled grants may not — fold
/// verbatim prefixes onto their plain spellings (and case-fold, the
/// same rule the filesystem applies) so the comparison never splits on
/// spelling alone.
#[cfg(target_os = "windows")]
pub(in crate::legislator::tools_list) fn resolved_path_covers(grant: &Path, target: &Path) -> bool {
    let g = fold_overlap_components(grant);
    let t = fold_overlap_components(target);
    t.len() >= g.len() && t[..g.len()] == g[..]
}

#[cfg(not(target_os = "windows"))]
pub(in crate::legislator::tools_list) fn resolved_path_covers(grant: &Path, target: &Path) -> bool {
    crate::fsoverlap::path_covers(grant, target)
}

/// Path components in the shape overlap checks need: root/prefix syntax
/// stays distinct from ordinary components, and case folds exactly the
/// way the host filesystem does. Unlike string prefix matching this
/// never treats `/a/b` as a child of `/a`. Windows folds through the
/// typed-prefix normalization shared with `resolved_path_covers` — a
/// canonicalized scanned path is verbatim while a deny may be spelled
/// plain, and both sides of every comparison pass through this same
/// fold, so the shapes only need to be consistent, not literal.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(in crate::legislator::tools_list) fn overlap_components(path: &Path) -> Vec<String> {
    #[cfg(target_os = "windows")]
    {
        fold_overlap_components(path)
    }
    #[cfg(not(target_os = "windows"))]
    {
        path.components()
            .map(|component| match component {
                std::path::Component::RootDir => "/".to_string(),
                other => fold_component(&other.as_os_str().to_string_lossy()),
            })
            .collect()
    }
}

/// Whether a whole-component glob pattern can intersect `candidate`'s
/// recursive tree, component-wise. Exact paths (no `*`/`**` component)
/// are not answered here — the ancestor pass owns them.
///
/// The recursive grant covers every entry at-or-beneath the candidate,
/// including entries created after the scan, so the question is purely
/// structural: can some path matching the pattern exist at-or-beneath
/// the candidate, or match at-or-above it (the deny then covers the
/// whole collapsed subtree)? The match shapes are a small NFA over the
/// pattern components — `*` consumes exactly one arbitrary component,
/// `**` any number — simulated against the candidate's literal chain:
///
/// - A candidate component contradicting a literal pattern position
///   kills that path through the machine (`root/pkg/docs` against
///   `root/*/private`: the third component would have to be the literal
///   `private`, so nothing beneath `pkg/docs` can ever match — the
///   trees are genuinely disjoint).
/// - Surviving positions after the candidate is consumed always
///   complete: literal tail components can be created by name beneath
///   the candidate, `*` takes any single component, `**` needs none —
///   and the recursive grant covers those future entries.
/// - A position reaching the pattern end partway through the candidate
///   means the pattern matches an ancestor of the candidate — the deny
///   then covers the collapsed subtree itself.
///
/// Uncertainty still seals, never widens: filesystem existence is not
/// second-guessed, only component-shape impossibility unseals.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(in crate::legislator::tools_list) fn glob_pattern_seals_candidate(
    candidate: &[String],
    pattern: &[String],
) -> bool {
    if !pattern.iter().any(|c| c == "*" || c == "**") {
        return false;
    }
    // Epsilon closure: a `**` position may also be skipped entirely, so
    // every position following a live `**` is live as well. One forward
    // pass suffices — the closure only propagates toward the end.
    fn close(pattern: &[String], positions: &mut [bool]) {
        for i in 0..pattern.len() {
            if positions[i] && pattern[i] == "**" {
                positions[i + 1] = true;
            }
        }
    }
    let len = pattern.len();
    let mut positions = vec![false; len + 1];
    positions[0] = true;
    close(pattern, &mut positions);
    // A pattern of nothing but `**` matches every path — every candidate
    // intersects.
    if positions[len] {
        return true;
    }
    for component in candidate {
        let mut next = vec![false; len + 1];
        for i in 0..len {
            if !positions[i] {
                continue;
            }
            match pattern[i].as_str() {
                "*" => next[i + 1] = true,
                "**" => next[i] = true,
                literal => {
                    if literal == component {
                        next[i + 1] = true;
                    }
                }
            }
        }
        close(pattern, &mut next);
        if next[len] {
            return true;
        }
        positions = next;
        if !positions.iter().any(|live| *live) {
            return false;
        }
    }
    positions.iter().any(|live| *live)
}

/// Canonicalize as much of `spelled` as exists, reattaching the
/// unresolved suffix: `canonicalize` fails the whole path when any
/// component is missing, but a deny naming a not-yet-created leaf
/// still covers that leaf once it exists — collapsing a scanned
/// ancestor would grant it. Only absence components are stripped;
/// any other resolution failure (a permission error mid-chain) falls
/// back to the spelling as-is, which simply never matches a scanned
/// path — the fail-safe direction.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(super) fn canonicalize_deepest(spelled: &Path) -> PathBuf {
    // Policy path spellings are process-cwd-relative when relative. Anchor
    // before the missing-component walk; otherwise a not-yet-existing deny
    // such as `future/private` stays relative and can never seal the absolute
    // scanned tree it refers to. This is resolution, not canonicalization:
    // symlink/venv-style spellings remain unresolved until the filesystem
    // walk below.
    let anchored;
    let spelled = if spelled.is_absolute() {
        spelled
    } else if let Ok(cwd) = std::env::current_dir() {
        anchored = cwd.join(spelled);
        &anchored
    } else {
        spelled
    };
    // A wildcard component is not a filesystem name. Resolve the literal
    // prefix before the first whole-component wildcard as a path, then
    // reattach the glob suffix lexically. Windows reports a wildcard in
    // the middle of a path as an invalid name rather than a missing leaf,
    // so the error-driven strip loop below otherwise leaves a junctioned
    // deny spelling unresolved and unable to seal its canonical candidate.
    let mut literal_prefix = PathBuf::new();
    let mut glob_suffix = Vec::new();
    let mut in_glob = false;
    for component in spelled.components() {
        let text = component.as_os_str().to_string_lossy();
        if !in_glob && (text == "*" || text == "**") {
            in_glob = true;
        }
        if in_glob {
            glob_suffix.push(component.as_os_str().to_os_string());
        } else {
            literal_prefix.push(component);
        }
    }
    if in_glob {
        let mut out = canonicalize_deepest(&literal_prefix);
        for component in glob_suffix {
            out.push(component);
        }
        return out;
    }
    let mut suffix = Vec::new();
    let mut cursor = spelled;
    loop {
        match cursor.canonicalize() {
            Ok(canon) => {
                let mut out = canon;
                for component in suffix.iter().rev() {
                    out.push(component);
                }
                return out;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let Some(name) = cursor.file_name() else {
                    return spelled.to_path_buf();
                };
                suffix.push(name.to_os_string());
                cursor = cursor.parent().unwrap_or(Path::new(""));
            }
            Err(_) => return spelled.to_path_buf(),
        }
    }
}

/// Exact conversion of a carved native path into the UTF-8 string
/// policy. Lossy substitution is never acceptable for an enforcement
/// spelling: it can rename the object or collapse distinct names. The
/// string policy cannot represent non-Unicode Unix/Windows names, so
/// their presence fails the carve closed instead.
pub(super) fn exact_policy_path(path: &Path) -> Result<String, String> {
    let text = path.to_str().ok_or_else(|| {
        format!(
            "path '{}' is not representable exactly as UTF-8 policy text",
            path.display()
        )
    })?;
    if crate::fsoverlap::glob_base(text) != Some(text) {
        return Err(format!(
            "path '{text}' contains a policy wildcard component"
        ));
    }
    Ok(text.to_owned())
}

pub(super) fn fold_component(component: &str) -> String {
    if crate::execution::TargetOs::host().paths_case_insensitive() {
        component.to_ascii_lowercase()
    } else {
        component.to_string()
    }
}

/// Lexical components under the host's separator rules, with `.`/`..`
/// folded but no symlink or glob interpretation. This mirrors the
/// validator's component model for non-wildcard spellings.
pub(super) fn spelling_components(spelling: &str) -> Vec<String> {
    let owned;
    let unified = if crate::execution::TargetOs::host().separates_backslash() {
        owned = spelling.replace('\\', "/");
        owned.as_str()
    } else {
        spelling
    };
    let mut out = Vec::new();
    for component in unified.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            other => out.push(fold_component(other)),
        }
    }
    out
}

pub(super) fn has_whole_component_wildcard(spelling: &str) -> bool {
    let owned;
    let unified = if crate::execution::TargetOs::host().separates_backslash() {
        owned = spelling.replace('\\', "/");
        owned.as_str()
    } else {
        spelling
    };
    unified
        .split('/')
        .any(|component| component == "*" || component == "**")
}

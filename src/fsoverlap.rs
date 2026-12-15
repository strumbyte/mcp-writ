//! Path-overlap checks for filesystem grant spellings: reduce a policy
//! path — possibly glob-suffixed, relative, or naming a file that does
//! not exist yet — to a comparable absolute path, then test whether one
//! spelling's subtree covers another.
//!
//! Used wherever a launch must prove a workload's write grants cannot
//! reach a protected path: the audit sink (`audit_log::sink_guard`) and
//! the cgroup-lifetime/control plane (`warden::cgroup`). Both are
//! fail-closed consumers — an unresolvable spelling is treated as
//! "cannot be proven disjoint", never as "safe".

use std::path::{Component, Path, PathBuf};

/// True when `grant` is `target` or an ancestor of it — a write grant
/// on `grant` reaches `target`. Component-wise comparison, so
/// `/var/log/audit` never covers `/var/log/audit.jsonl`; on Windows the
/// fold is case-insensitive (the filesystem is) and normalizes a
/// leading `\\?\`/`\\?\UNC\` verbatim prefix — a canonicalized path and
/// its plain spelling name the same object, so comparing only the
/// stored form would miss containment whenever one side is verbatim
/// and the other is not.
/// Whether two spellings name the same path components under the host's
/// spelling rules. On Windows this folds case and the ordinary/verbatim
/// prefix forms; it performs no symlink resolution.
pub fn path_spellings_equal(left: &Path, right: &Path) -> bool {
    #[cfg(target_os = "windows")]
    {
        path_covers(left, right) && path_covers(right, left)
    }
    #[cfg(not(target_os = "windows"))]
    {
        left == right
    }
}

pub fn path_covers(grant: &Path, target: &Path) -> bool {
    #[cfg(target_os = "windows")]
    {
        let fold = |p: &Path| {
            p.components()
                .enumerate()
                .map(|(i, c)| {
                    let s = c.as_os_str().to_string_lossy().to_lowercase();
                    if i == 0 {
                        // `\\?\UNC\srv\shr` ≡ `\\srv\shr`, `\\?\C:` ≡ `C:`.
                        if let Some(rest) = s.strip_prefix(r"\\?\unc\") {
                            return format!(r"\\{rest}");
                        }
                        s.strip_prefix(r"\\?\").map(String::from).unwrap_or(s)
                    } else {
                        s
                    }
                })
                .collect::<Vec<_>>()
        };
        let g = fold(grant);
        let t = fold(target);
        t.len() >= g.len() && t[..g.len()] == g[..]
    }
    #[cfg(not(target_os = "windows"))]
    {
        target.starts_with(grant)
    }
}

/// Reduce a grant/path spelling to a comparable absolute path:
/// trailing glob wildcards reduce to the real base directory (the same
/// reduction the Landlock/AppContainer/SBPL grant builders apply), the
/// result is absolutized against the cwd, and the deepest existing
/// ancestor is canonicalized so symlinks in the surviving prefix are
/// resolved on both sides. `None` when the spelling cannot be made
/// absolute or carries an unresolvable mid-path glob.
pub fn resolve_grant_spelling(spelling: &str) -> Option<PathBuf> {
    grant_spellings(spelling).map(|(resolved, _lexical)| resolved)
}

pub struct ResolvedDenyPattern {
    pub literal_prefix: PathBuf,
    pub wildcard_suffix: Option<String>,
}

pub fn resolve_deny_pattern_parts(spelling: &str) -> Option<ResolvedDenyPattern> {
    let Some(wildcard_start) = first_whole_component_wildcard(spelling) else {
        return resolve_grant_spelling(spelling).map(|resolved| ResolvedDenyPattern {
            literal_prefix: resolved,
            wildcard_suffix: None,
        });
    };
    let prefix = literal_prefix_before_wildcard(spelling, wildcard_start);
    let resolved = resolve_grant_spelling(if prefix.is_empty() { "." } else { prefix })?;
    Some(ResolvedDenyPattern {
        literal_prefix: resolved,
        wildcard_suffix: Some(spelling[wildcard_start..].to_owned()),
    })
}

pub fn resolve_deny_pattern_spelling(spelling: &str) -> Option<PathBuf> {
    let parts = resolve_deny_pattern_parts(spelling)?;
    let Some(suffix) = parts.wildcard_suffix else {
        return Some(parts.literal_prefix);
    };
    let mut out = parts.literal_prefix.to_string_lossy().into_owned();
    if !out
        .as_bytes()
        .last()
        .is_some_and(|byte| deny_pattern_separator(*byte))
    {
        out.push(std::path::MAIN_SEPARATOR);
    }
    out.push_str(&suffix);
    Some(PathBuf::from(out))
}

fn first_whole_component_wildcard(spelling: &str) -> Option<usize> {
    let mut component_start = 0;
    for (index, byte) in spelling.bytes().enumerate() {
        if !deny_pattern_separator(byte) {
            continue;
        }
        if matches!(&spelling[component_start..index], "*" | "**") {
            return Some(component_start);
        }
        component_start = index + 1;
    }
    matches!(&spelling[component_start..], "*" | "**").then_some(component_start)
}

fn literal_prefix_before_wildcard(spelling: &str, wildcard_start: usize) -> &str {
    if wildcard_start == 0 {
        return "";
    }
    let mut end = wildcard_start;
    if deny_pattern_separator(spelling.as_bytes()[end - 1]) {
        let without_separator = &spelling[..end - 1];
        if !without_separator.is_empty()
            && Path::new(without_separator).is_absolute()
            && !ends_in_drive_prefix(without_separator)
        {
            end -= 1;
        }
    }
    &spelling[..end]
}

fn deny_pattern_separator(byte: u8) -> bool {
    byte == b'/' || (crate::execution::TargetOs::host().separates_backslash() && byte == b'\\')
}

fn ends_in_drive_prefix(spelling: &str) -> bool {
    if !crate::execution::TargetOs::host().separates_backslash() {
        return false;
    }
    let bytes = spelling.as_bytes();
    bytes.len() >= 2
        && bytes[bytes.len() - 1] == b':'
        && bytes[bytes.len() - 2].is_ascii_alphabetic()
        && (bytes.len() == 2 || deny_pattern_separator(bytes[bytes.len() - 3]))
}

/// Both comparable spellings of a grant path: `(resolved, lexical)`.
/// The resolved form follows symlinks to the real directory; the
/// lexical form keeps the caller's written ancestors (`.`,`..`
/// collapsed, links unfollowed). A coverage check that also refuses a
/// protected path spelled *through* a writable link must compare like
/// with like on both forms — on hosts where an ancestor is a system
/// symlink (macOS `/var` → `/private/var`, `/tmp` → `/private/tmp`)
/// the two differ, and only the lexical-vs-lexical comparison names
/// the directory chain the caller wrote.
pub fn grant_spellings(spelling: &str) -> Option<(PathBuf, PathBuf)> {
    let base = glob_base(spelling)?;
    let path = Path::new(base);
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    Some((canonicalize_deep(&abs), lexical_normalize(&abs)))
}

/// Collapse `.`/`..` components lexically — no filesystem access, no
/// symlink resolution. The spelled path keeps its link components
/// verbatim so a comparison still names the directories a caller
/// spelled, not whatever the links point at today.
fn lexical_normalize(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

/// Absolutize `path` against the cwd without collapsing `.`/`..` or
/// resolving links. Lexically removing a parent component before a
/// symlink is incorrect: the kernel resolves the link first and then
/// interprets `..` beneath the link target.
pub fn absolutize_verbatim(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(path),
            Err(_) => path.to_path_buf(),
        }
    }
}

/// Total symlink expansions one ordered resolution may perform before
/// the traversal is reported as unproven. The kernel itself refuses a
/// resolution past its own ceiling (`ELOOP` after 40 total traversals
/// on Linux, a similar reparse budget on Windows), so anything beyond
/// this point cannot resolve anyway. A per-branch depth cap is not
/// sufficient: a doubling link tree (`a` → `b/../b`, `b` → `c/../c`,
/// …) revisits the same links across sibling branches without ever
/// forming a cycle — the `..` pops resolution back to where the next
/// link exists, so every level doubles the expansions below it —
/// turning depth-bounded recursion into exponential work. The shared
/// total budget — decremented once per expansion, across every
/// recursive call — keeps the traversal linear in the spelling no
/// matter how links nest.
const SYMLINK_EXPANSION_BUDGET: u32 = 64;

/// Whether resolving `path` traverses a link or object located inside
/// `root`, or whether that traversal cannot be proven safe. The
/// spelling's components are inspected in filesystem-resolution order —
/// a `..` pops a *resolved* component, never a spelled one, so
/// `a_link/../x` where `a_link` points inside `root` still counts as
/// traversing it, and a link target carrying `..` resolves against the
/// link's real parent rather than its spelling. An intermediate inside
/// `root` is repointable by the workload and redirects whatever reads
/// through `path` on the next open. A link cycle — or a traversal whose
/// total expansion count passes the kernel's own ceiling — cannot
/// establish a safe resolution and is reported as a conflict rather
/// than passing uninspected.
///
/// `root` must be an absolute, component-normalized spelling. The
/// resolved form returned by [`grant_spellings`] is preferred; callers
/// can also evaluate the lexical grant spelling when they need the
/// caller-written chain.
pub(crate) fn resolution_enters_or_unproven(root: &Path, path: &Path) -> bool {
    let spelled = if path.is_absolute() {
        path.to_path_buf()
    } else {
        match std::env::current_dir().and_then(|d| d.canonicalize()) {
            Ok(cwd) => cwd.join(path),
            // No base to resolve `..` against — no safe traversal.
            Err(_) => return true,
        }
    };
    let mut budget = SYMLINK_EXPANSION_BUDGET;
    resolve_ordered(
        root,
        PathBuf::new(),
        spelled.components(),
        &mut std::collections::HashSet::new(),
        &mut budget,
    )
    .is_none()
}

/// Resolve `comps` against `base` in filesystem order, returning the
/// resolved location — `None` the moment a component, a link, or a
/// link target lands inside `root`, or traversal cannot be proven safe
/// (a link cycle, or exhaustion of the shared expansion budget).
/// `base` is canonical and link-free by construction: every `Normal`
/// component is probed for a link before it joins, and a followed link
/// resumes at its resolved target — so `..` always pops a resolved
/// component. `budget` is the total expansion allowance shared by
/// every recursive expansion of this resolution, not a per-branch
/// depth: a doubling link tree revisits the same link objects across
/// sibling branches without cycling, and only a shared total keeps
/// that shape linear.
fn resolve_ordered(
    root: &Path,
    mut base: PathBuf,
    comps: std::path::Components<'_>,
    expanding: &mut std::collections::HashSet<PathBuf>,
    budget: &mut u32,
) -> Option<PathBuf> {
    for comp in comps {
        match comp {
            std::path::Component::Prefix(_) => base = PathBuf::from(comp.as_os_str()),
            // `RootDir` follows `Prefix` on Windows (`C:` + `\`) —
            // append, so the drive is not lost.
            std::path::Component::RootDir => base.push(comp.as_os_str()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                base.pop();
            }
            std::path::Component::Normal(name) => {
                let cand = base.join(name);
                if path_covers(root, &cand) {
                    return None;
                }
                match std::fs::read_link(&cand) {
                    Ok(target) => {
                        // A cycle cannot resolve — and cannot be proven
                        // disjoint either.
                        if !expanding.insert(cand.clone()) {
                            return None;
                        }
                        // Each followed link is one kernel traversal.
                        // Exhaustion means the resolution is past the
                        // kernel's own ceiling — or inside a doubling
                        // link tree whose remaining work grows
                        // exponentially — so no safe traversal can be
                        // established either way.
                        if *budget == 0 {
                            return None;
                        }
                        *budget -= 1;
                        let tbase = if target.is_absolute() {
                            PathBuf::new()
                        } else {
                            base.clone()
                        };
                        let resolved =
                            resolve_ordered(root, tbase, target.components(), expanding, budget);
                        expanding.remove(&cand);
                        base = resolved?;
                    }
                    Err(_) => base = cand,
                }
            }
        }
    }
    Some(base)
}

/// Absolutize `path` against the cwd and collapse `.`/`..` — the
/// *spelled* form of the path, with no symlink resolution. Kept
/// alongside the canonical target wherever a protected-path check must
/// also refuse a symlink sitting inside a writable directory.
pub fn absolutize_lexical(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(path),
            Err(_) => path.to_path_buf(),
        }
    };
    lexical_normalize(&abs)
}

/// Canonicalize the deepest existing ancestor of `path` and rejoin the
/// remaining tail — equivalent to `canonicalize` when the path exists,
/// and a stable, symlink-resolved spelling for not-yet-created files.
/// Nonexistent prefixes stay as written.
fn canonicalize_deep(path: &Path) -> PathBuf {
    // Lexically collapse `.`/`..` first so the ancestor walk sees real
    // names even when intermediate components do not exist.
    let normalized = lexical_normalize(path);
    let mut probe = normalized.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        match probe.canonicalize() {
            Ok(c) => {
                let mut out = c;
                for t in tail.iter().rev() {
                    out.push(t);
                }
                return out;
            }
            Err(_) => match probe.file_name() {
                Some(name) => {
                    tail.push(name.to_os_string());
                    match probe.parent() {
                        Some(p) => probe = p,
                        None => return normalized,
                    }
                }
                None => return normalized,
            },
        }
    }
}

/// True when terminal-glob stripping consumes the entire spelling
/// (`/*`, `/**`, `/*/*`…): the grant builders reduce such a root glob
/// to an empty base directory and skip it, so the spelling contributes
/// nothing to the workload's effective write surface. Distinguishes the
/// provably-empty case from a spelling that is merely unresolvable
/// (mid-path wildcards), which `glob_base` reports identically as
/// `None` — fail-closed consumers may skip the former but must keep
/// refusing the latter.
pub fn reduces_to_empty_base(spelling: &str) -> bool {
    let mut p = spelling;
    if p.is_empty() {
        return false;
    }
    loop {
        if let Some(rest) = p.strip_suffix("/**") {
            p = rest;
        } else if let Some(rest) = p.strip_suffix("/*") {
            p = rest;
        } else {
            break;
        }
        if p.is_empty() {
            return true;
        }
    }
    false
}

/// Strip trailing glob wildcards (`/**`, `/*`, a bare `*`) so the
/// comparison uses the real directory the grant builder would open —
/// the same reduction `landlock_impl`'s `landlock_base_path` performs.
/// `None` for empty spellings or mid-path wildcards (a glob that cannot
/// reduce to a base directory); callers treat `None` as "cannot be
/// proven disjoint".
pub fn glob_base(spelling: &str) -> Option<&str> {
    // The spelling is literal path content: trimming here would make a
    // trailing-space component indistinguishable from its unspaced sibling
    // (significant on Unix and inside a Windows `\?\` verbatim path).
    let mut p = spelling;
    if p.is_empty() {
        return None;
    }
    // Only whole-component terminal wildcards reduce to a base. A
    // partial-component star (`/a/foo*`) is a literal character under
    // the Auditor's grammar, not a prefix grant on `foo`.
    loop {
        if let Some(rest) = p.strip_suffix("/**") {
            p = rest;
            continue;
        }
        if let Some(rest) = p.strip_suffix("/*") {
            p = rest;
            continue;
        }
        break;
    }
    // The wildcard scan skips a Windows `\\?\` verbatim prefix: its `?`
    // is namespace syntax, never a glob component. The spelled form is
    // kept whole rather than re-spelled without the prefix — a stripped
    // `\\?\…\audit.` would resolve to the *different* object `…\audit`
    // (non-verbatim resolution normalizes the trailing dot), and
    // `\\?\Volume{guid}\…` would degrade to a relative path resolved
    // against the cwd. Keeping the prefix lets `canonicalize` resolve
    // the same object the caller pins or mounts.
    if p.is_empty() {
        None
    } else {
        // Intra-component `*`/`?` are literal filename characters in
        // the policy grammar. Only a component that is exactly `*` or
        // `**` is pattern syntax and makes the base unresolvable. Skip
        // a Windows verbatim prefix before inspecting components — its
        // `?` is namespace syntax, never a glob.
        let skip = verbatim_prefix_len(p);
        let tail = &p[skip..];
        let owned;
        let unified = if crate::execution::TargetOs::host().separates_backslash() {
            owned = tail.replace('\\', "/");
            owned.as_str()
        } else {
            tail
        };
        if unified
            .split('/')
            .any(|component| component == "*" || component == "**")
        {
            None
        } else {
            Some(p)
        }
    }
}

/// Byte length of a `\\?\` verbatim prefix, or 0 — only the NT
/// backslash form (`canonicalize`'s output spelling and the form the
/// Win32/NT object manager treats as verbatim) is skipped; a `/`-spelled
/// variant keeps its components visible to the wildcard check.
/// `\\?\UNC\…` is covered by the `\\?\` form: the `UNC\server\share`
/// body still names literal components.
#[cfg(target_os = "windows")]
fn verbatim_prefix_len(s: &str) -> usize {
    usize::from(s.starts_with(r"\\?\")) * 4
}

#[cfg(not(target_os = "windows"))]
fn verbatim_prefix_len(_s: &str) -> usize {
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn symlink_dir(target: &Path, link: &Path) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link)
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_dir(target, link)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (target, link);
            Err(std::io::Error::other("symlinks unsupported on this OS"))
        }
    }

    /// Create `link` pointing at `target`, going through the shared
    /// prerequisite gate: only a recognized host symlink gap skips —
    /// any other creation error fails the test as a broken fixture.
    fn symlink_dir_or_skip(target: &Path, link: &Path) -> bool {
        crate::testutil::symlink_fixture_available(symlink_dir(target, link))
    }

    /// A doubling link tree — `l0` → `l1/../l1`, `l1` → `l2/../l2`, … —
    /// revisits the same link objects across sibling branches without
    /// ever forming a cycle. The `..` after each doubled hop is what
    /// makes the shape dangerous: it pops resolution back to the tree
    /// root, so the repeated component is looked up where the link
    /// actually exists and every level doubles the expansion count of
    /// the level below (resolving through `l0` expands 2^7-1 = 127
    /// links) — exponential under a per-branch depth cap, and past the
    /// kernel's own traversal ceiling. The shared total budget must
    /// terminate the traversal as unproven; with every component
    /// outside `root`, a completed resolution would instead report no
    /// conflict.
    #[test]
    fn doubling_link_tree_exhausts_the_shared_budget() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("grant");
        let tree = dir.path().join("tree");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::create_dir_all(tree.join("leaf")).unwrap();

        // l0 → l1/../l1, …, l5 → l6/../l6, l6 → leaf/../leaf — the
        // deepest level lands on a real directory so resolution never
        // dies early on a missing component.
        for level in 0..=6u8 {
            let link = tree.join(format!("l{level}"));
            let base_name = if level == 6 {
                "leaf".to_string()
            } else {
                format!("l{}", level + 1)
            };
            let relative = std::path::PathBuf::from(&base_name)
                .join("..")
                .join(&base_name);
            if !symlink_dir_or_skip(&relative, &link) {
                return;
            }
        }

        let probe = tree.join("l0").join("x");
        assert!(
            resolution_enters_or_unproven(&root, &probe),
            "a doubling link tree must end unproven once the shared budget is exhausted"
        );
    }

    /// Ordinary resolution must survive the budget: a short link chain
    /// well under the ceiling resolves linearly, and with nothing under
    /// `root` the traversal is proven disjoint rather than unproven.
    #[test]
    fn ordinary_link_chain_still_resolves() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("grant");
        let tree = dir.path().join("tree");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(tree.join("real")).unwrap();
        if !symlink_dir_or_skip(Path::new("real"), &tree.join("link")) {
            return;
        }

        let probe = tree.join("link").join("x");
        assert!(
            !resolution_enters_or_unproven(&root, &probe),
            "a short honest chain outside the root must resolve as disjoint"
        );
    }

    /// Cycle rejection is preserved: `a` ↔ `a` can never resolve, so
    /// the traversal is unproven rather than disjoint.
    #[test]
    fn link_cycle_is_unproven() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("grant");
        std::fs::create_dir_all(&root).unwrap();
        if !symlink_dir_or_skip(Path::new("a"), &dir.path().join("a")) {
            return;
        }

        let probe = dir.path().join("a").join("x");
        assert!(
            resolution_enters_or_unproven(&root, &probe),
            "a link cycle must be unproven"
        );
    }
}

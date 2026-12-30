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

#[cfg(target_os = "windows")]
type AliasLookupCache = crate::fspriv::OnDiskEntryLookupCache;

/// The spelling Windows filesystem resolution compares for `path`:
/// ordinary-path trailing dot/space normalization plus the on-disk
/// long name of every existing component, which folds both case-only
/// spellings and 8.3 aliases without following the final reparse
/// object. Existing-component lookup is skipped when the path still
/// carries `..`: resolving parent components requires filesystem-order
/// traversal (a symlink changes what they pop), and
/// [`resolution_enters_or_unproven`] performs that ordered walk. An
/// absent component keeps its normalized spelling — it has no 8.3 alias
/// yet, and descendants beneath it cannot already exist through that
/// chain. A parent that exists but cannot be enumerated makes the result
/// unproven: overlap comparison fails closed rather than compare an
/// unchecked spelling, while exact-equality consumers decline to treat
/// the spelling as proven identity.
#[cfg(target_os = "windows")]
fn windows_comparable_path(path: &Path, alias_cache: &mut AliasLookupCache) -> (PathBuf, bool) {
    windows_comparable_path_while(path, alias_cache, |_, _| true)
        .expect("an unconditional walk completes")
}

/// [`windows_comparable_path`] that stops with `None` as soon as `keep`
/// refuses a component, given its index and its comparable name. Nothing
/// below that component is looked up on disk.
#[cfg(target_os = "windows")]
fn windows_comparable_path_while(
    path: &Path,
    alias_cache: &mut AliasLookupCache,
    mut keep: impl FnMut(usize, &std::ffi::OsStr) -> bool,
) -> Option<(PathBuf, bool)> {
    let mut query_existing = !path
        .components()
        .any(|component| matches!(component, Component::ParentDir));
    let verbatim = crate::fspriv::windows_verbatim_path(path);
    let components = path.components().collect::<Vec<_>>();
    let last_index = components.len().saturating_sub(1);
    let mut proven = true;
    let mut out = PathBuf::new();
    let mut kept = 0;
    for (index, component) in components.into_iter().enumerate() {
        match component {
            Component::Normal(name) => {
                let normalized = if verbatim {
                    name.to_os_string()
                } else {
                    crate::fspriv::windows_trimmed_component(name, index == last_index)
                };
                if normalized.is_empty() {
                    continue;
                }
                out.push(&normalized);
                if query_existing {
                    // Parent enumeration applies 8.3 alias lookup and
                    // exact-case folding without imposing final-component
                    // trailing-dot rules on an intermediate component.
                    // Querying the incrementally rebuilt path keeps the
                    // operation component-wise: a final junction keeps
                    // its own directory-entry name rather than being
                    // collapsed into its target. Once one component is
                    // absent its descendants cannot already exist through
                    // this chain, so no further alias proof is needed.
                    if let Some(parent) = out.parent().map(Path::to_path_buf) {
                        match alias_cache.lookup(&parent, &normalized) {
                            Ok(Some(on_disk)) => out.set_file_name(on_disk),
                            Ok(None) => query_existing = false,
                            Err(_) => {
                                query_existing = false;
                                proven = false;
                            }
                        }
                    }
                }
            }
            Component::CurDir => continue,
            other => out.push(other.as_os_str()),
        }
        // The standard library adds a root to a UNC or verbatim prefix, so the
        // last component of `out` is not the prefix that was just pushed.
        let last = match component {
            Component::Prefix(prefix) => prefix.as_os_str(),
            _ => out.components().next_back()?.as_os_str(),
        };
        if !keep(kept, last) {
            return None;
        }
        kept += 1;
    }
    Some((out, proven))
}

/// Case- and prefix-folded form of the component at `index` of a
/// comparable path.
#[cfg(target_os = "windows")]
fn windows_folded_component(index: usize, component: &std::ffi::OsStr) -> String {
    let s = component.to_string_lossy().to_lowercase();
    if index == 0 {
        // `\\?\UNC\srv\shr` ≡ `\\srv\shr`, `\\?\C:` ≡ `C:`.
        if let Some(rest) = s.strip_prefix(r"\\?\unc\") {
            return format!(r"\\{rest}");
        }
        s.strip_prefix(r"\\?\").map(String::from).unwrap_or(s)
    } else {
        s
    }
}

#[cfg(target_os = "windows")]
fn windows_folded_components(path: &Path) -> Vec<String> {
    path.components()
        .enumerate()
        .map(|(index, component)| windows_folded_component(index, component.as_os_str()))
        .collect()
}

/// Component-wise Windows containment after the caller has already
/// placed both sides in comparable form. Kept separate so ordered
/// resolution does not repeat the filesystem query for the invariant
/// root at every component.
#[cfg(target_os = "windows")]
fn windows_path_covers_normalized(grant: &Path, target: &Path) -> bool {
    let g = windows_folded_components(grant);
    let t = windows_folded_components(target);
    t.len() >= g.len() && t[..g.len()] == g[..]
}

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
    left == right || SpellingMatcher::new(left).matches(right)
}

/// [`path_spellings_equal`] for one path against many candidates.
///
/// A discovery scan holds tens of thousands of paths, and proving a Windows
/// spelling enumerates every directory above it. Each candidate is dropped at
/// its first component that differs from the target, so only directories the
/// two share are enumerated, once each for the life of the matcher. Build one
/// per lookup: it must not carry a directory snapshot into a later one.
pub struct SpellingMatcher<'a> {
    target: &'a Path,
    #[cfg(target_os = "windows")]
    alias_cache: AliasLookupCache,
    /// The target's comparable components, `Some(None)` when unproven.
    #[cfg(target_os = "windows")]
    folded: Option<Option<Vec<String>>>,
}

impl<'a> SpellingMatcher<'a> {
    pub fn new(target: &'a Path) -> Self {
        Self {
            target,
            #[cfg(target_os = "windows")]
            alias_cache: AliasLookupCache::default(),
            #[cfg(target_os = "windows")]
            folded: None,
        }
    }

    pub fn matches(&mut self, candidate: &Path) -> bool {
        if self.target == candidate {
            return true;
        }
        #[cfg(target_os = "windows")]
        {
            // Exact-equality consumers use this to select already-proven
            // evidence. An unproven alias lookup must not manufacture equality;
            // fail-closed overlap consumers get the opposite treatment in
            // `path_covers`.
            let alias_cache = &mut self.alias_cache;
            let target = self.target;
            let Some(folded) = self.folded.get_or_insert_with(|| {
                let (path, proven) = windows_comparable_path(target, alias_cache);
                proven.then(|| windows_folded_components(&path))
            }) else {
                return false;
            };
            windows_comparable_path_while(candidate, alias_cache, |index, component| {
                folded
                    .get(index)
                    .is_some_and(|wanted| *wanted == windows_folded_component(index, component))
            })
            .is_some_and(|(path, proven)| proven && windows_folded_components(&path) == *folded)
        }
        #[cfg(not(target_os = "windows"))]
        {
            false
        }
    }
}

pub fn path_covers(grant: &Path, target: &Path) -> bool {
    #[cfg(target_os = "windows")]
    {
        let mut alias_cache = AliasLookupCache::default();
        let (grant, grant_proven) = windows_comparable_path(grant, &mut alias_cache);
        let (target, target_proven) = windows_comparable_path(target, &mut alias_cache);
        if !grant_proven || !target_proven {
            // Overlap callers interpret `true` as "cannot be proven
            // disjoint". An alias lookup that itself cannot be proven must
            // stay on that side rather than silently compare the unchecked
            // spelling.
            return true;
        }
        windows_path_covers_normalized(&grant, &target)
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
    resolve_deny_parts_before(spelling, first_whole_component_wildcard(spelling))
}

/// [`resolve_deny_pattern_parts`] for a deny of version 4, where a wildcard
/// can also stand for a part of a name.
pub(crate) fn resolve_deny_names_parts(spelling: &str) -> Option<ResolvedDenyPattern> {
    let backslash = crate::execution::TargetOs::host().separates_backslash();
    let start = crate::pathutil::first_wildcard_name(spelling, backslash);
    resolve_deny_parts_before(spelling, start)
}

fn resolve_deny_parts_before(
    spelling: &str,
    wildcard_start: Option<usize>,
) -> Option<ResolvedDenyPattern> {
    let Some(wildcard_start) = wildcard_start else {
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
    resolve_deny_pattern_parts(spelling).map(ResolvedDenyPattern::into_path)
}

impl ResolvedDenyPattern {
    pub(crate) fn into_path(self) -> PathBuf {
        let parts = self;
        let Some(suffix) = parts.wildcard_suffix else {
            return parts.literal_prefix;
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
        PathBuf::from(out)
    }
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
    #[cfg(target_os = "windows")]
    {
        // This helper only produces a spelled form for a later
        // comparison; the comparison itself re-runs the alias proof and
        // fails closed if enumeration cannot prove it.
        let mut alias_cache = AliasLookupCache::default();
        windows_comparable_path(&normalized, &mut alias_cache).0
    }
    #[cfg(not(target_os = "windows"))]
    {
        normalized
    }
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

struct OrderedResolutionState {
    expanding: std::collections::HashSet<PathBuf>,
    budget: u32,
    #[cfg(target_os = "windows")]
    alias_cache: AliasLookupCache,
}

impl OrderedResolutionState {
    fn new() -> Self {
        Self {
            expanding: std::collections::HashSet::new(),
            budget: SYMLINK_EXPANSION_BUDGET,
            #[cfg(target_os = "windows")]
            alias_cache: AliasLookupCache::default(),
        }
    }
}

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
    let mut state = OrderedResolutionState::new();
    #[cfg(target_os = "windows")]
    let (root, root_proven) = windows_comparable_path(root, &mut state.alias_cache);
    #[cfg(target_os = "windows")]
    if !root_proven {
        return true;
    }
    #[cfg(not(target_os = "windows"))]
    let root = root.to_path_buf();
    let comps = ordered_components(&spelled);
    resolve_ordered(&root, PathBuf::new(), &comps, &mut state).is_none()
}

/// One path component carried through ordered resolution. Normal
/// components record whether they are the final component of the
/// spelling being resolved: ordinary Win32 trailing dot/space folding
/// applies only there, while intermediate trailing spaces and multi-dot
/// suffixes remain literal directory names.
enum OrderedComponent {
    Prefix(std::ffi::OsString),
    RootDir(std::ffi::OsString),
    CurDir,
    ParentDir,
    Normal {
        name: std::ffi::OsString,
        final_component: bool,
    },
}

fn ordered_components(path: &Path) -> Vec<OrderedComponent> {
    let components = path.components().collect::<Vec<_>>();
    let final_component_index = components
        .last()
        .and_then(|last| matches!(last, Component::Normal(_)).then_some(components.len() - 1));
    components
        .into_iter()
        .enumerate()
        .map(|(index, component)| match component {
            Component::Prefix(prefix) => {
                OrderedComponent::Prefix(prefix.as_os_str().to_os_string())
            }
            Component::RootDir => OrderedComponent::RootDir(component.as_os_str().to_os_string()),
            Component::CurDir => OrderedComponent::CurDir,
            Component::ParentDir => OrderedComponent::ParentDir,
            Component::Normal(name) => OrderedComponent::Normal {
                name: name.to_os_string(),
                final_component: Some(index) == final_component_index,
            },
        })
        .collect()
}

/// The comparable path reached by adding one ordinary component in
/// ordered resolution. Unlike [`windows_comparable_path`] called on the
/// partial path, this preserves whether the component was intermediate
/// or final in the caller's original spelling.
#[cfg(target_os = "windows")]
fn windows_ordered_component_path(
    base: &Path,
    name: &std::ffi::OsStr,
    final_component: bool,
    alias_cache: &mut AliasLookupCache,
) -> (PathBuf, bool) {
    let normalized = if crate::fspriv::windows_verbatim_path(base) {
        name.to_os_string()
    } else {
        crate::fspriv::windows_trimmed_component(name, final_component)
    };
    if normalized.is_empty() {
        return (base.to_path_buf(), true);
    }
    let mut cand = base.join(&normalized);
    match alias_cache.lookup(base, &normalized) {
        Ok(Some(on_disk)) => cand.set_file_name(on_disk),
        Ok(None) => {}
        Err(_) => return (cand, false),
    }
    (cand, true)
}

/// Resolve `comps` against `base` in filesystem order, returning the
/// resolved location — `None` the moment a component, a link, or a
/// link target lands inside `root`, or traversal cannot be proven safe
/// (a link cycle, or exhaustion of the shared expansion budget).
/// `base` is canonical and link-free by construction: every `Normal`
/// component is probed for a link before it joins, and a followed link
/// resumes at its resolved target — so `..` always pops a resolved
/// component. `state.budget` is the total expansion allowance shared by
/// every recursive expansion of this resolution, not a per-branch
/// depth: a doubling link tree revisits the same link objects across
/// sibling branches without cycling, and only a shared total keeps
/// that shape linear.
fn resolve_ordered(
    root: &Path,
    mut base: PathBuf,
    comps: &[OrderedComponent],
    state: &mut OrderedResolutionState,
) -> Option<PathBuf> {
    for (index, comp) in comps.iter().enumerate() {
        match comp {
            OrderedComponent::Prefix(prefix) => base = PathBuf::from(prefix),
            // `RootDir` follows `Prefix` on Windows (`C:` + `\`) —
            // append, so the drive is not lost.
            OrderedComponent::RootDir(root_dir) => base.push(root_dir),
            OrderedComponent::CurDir => {}
            OrderedComponent::ParentDir => {
                base.pop();
            }
            OrderedComponent::Normal {
                name,
                final_component,
            } => {
                #[cfg(target_os = "windows")]
                let (cand, component_proven) = windows_ordered_component_path(
                    base.as_path(),
                    name,
                    *final_component,
                    &mut state.alias_cache,
                );
                #[cfg(target_os = "windows")]
                if !component_proven {
                    return None;
                }
                #[cfg(not(target_os = "windows"))]
                let cand = {
                    let _ = final_component;
                    base.join(name)
                };
                #[cfg(target_os = "windows")]
                let enters_root = windows_path_covers_normalized(root, &cand);
                #[cfg(not(target_os = "windows"))]
                let enters_root = path_covers(root, &cand);
                if enters_root {
                    return None;
                }
                match std::fs::read_link(&cand) {
                    Ok(target) => {
                        // A cycle cannot resolve — and cannot be proven
                        // disjoint either.
                        if !state.expanding.insert(cand.clone()) {
                            return None;
                        }
                        // Each followed link is one kernel traversal.
                        // Exhaustion means the resolution is past the
                        // kernel's own ceiling — or inside a doubling
                        // link tree whose remaining work grows
                        // exponentially — so no safe traversal can be
                        // established either way.
                        if state.budget == 0 {
                            return None;
                        }
                        state.budget -= 1;
                        let tbase = if target.is_absolute() {
                            PathBuf::new()
                        } else {
                            base.clone()
                        };
                        let mut target_components = ordered_components(&target);
                        if index + 1 < comps.len() {
                            // A link target followed by more of the
                            // caller's spelling is intermediate even
                            // where its own final component would fold
                            // as a leaf in isolation.
                            for component in &mut target_components {
                                if let OrderedComponent::Normal {
                                    final_component, ..
                                } = component
                                {
                                    *final_component = false;
                                }
                            }
                        }
                        let resolved = resolve_ordered(root, tbase, &target_components, state);
                        state.expanding.remove(&cand);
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

    /// Ordinary Win32 resolution folds one terminal dot in a component,
    /// so the dotted alias of an existing directory is the same object
    /// for containment purposes. This is the lexical half of the
    /// sink-guard bypass: without the fold `w.` can spell a traversal
    /// through writable `w` while comparing unequal to it. Trailing
    /// spaces and multi-dot suffixes are literal object names instead —
    /// folding those spellings would collapse distinct directories.
    #[cfg(windows)]
    #[test]
    fn windows_single_terminal_dot_folds_in_plain_paths() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("work");
        std::fs::create_dir(&root).unwrap();
        let child = root.join("child.txt");
        std::fs::write(&child, b"x").unwrap();

        let aliased_root = dir.path().join("work.");
        assert!(
            path_covers(&root, &aliased_root.join("child.txt")),
            "ordinary single-terminal-dot alias `work.` must compare as the same root"
        );
        // As an intermediate component, only the one-terminal-dot form
        // folds. Trailing spaces and multi-dot suffixes can name real
        // distinct directories and must not collapse into `work`.
        let child = Path::new("child.txt");
        for literal in ["work ", "work..", "work .", "work. "] {
            assert!(
                !path_spellings_equal(&root.join(child), &dir.path().join(literal).join(child)),
                "ordinary intermediate literal component '{literal}' must not collapse to `work`"
            );
        }

        // The same suffixes fold when they are the final component —
        // ordinary `child.txt...` or `child.txt ` really does open
        // `child.txt`, even if verbatim-created literal siblings exist.
        for alias in [
            "child.txt.",
            "child.txt..",
            "child.txt...",
            "child.txt ",
            "child.txt .",
            "child.txt. ",
        ] {
            assert!(
                path_spellings_equal(&root.join("child.txt"), &root.join(alias)),
                "ordinary final-component alias '{alias}' must fold to `child.txt`"
            );
        }
    }

    /// An intermediate component ending in exactly one dot loses that
    /// one dot even when a space precedes it. The result can therefore
    /// enter a literal trailing-space grant root even though the spelled
    /// component itself never collapses all the way to the dotless base.
    #[cfg(windows)]
    #[test]
    fn windows_intermediate_terminal_dot_maps_to_trailing_space_literal() {
        let dir = tempfile::tempdir().unwrap();
        for (spelled, literal_name) in [("grant .", "grant "), ("grant. .", "grant. ")] {
            let literal = dir.path().join(literal_name);
            let verbatim_root = PathBuf::from(format!(r"\\?\{}", literal.display()));
            std::fs::create_dir(&verbatim_root).unwrap();
            let probe = dir.path().join(spelled).join("protected.txt");
            assert!(
                path_covers(&verbatim_root, &probe),
                "intermediate `{spelled}` must normalize into literal `{literal_name}`"
            );
            assert!(
                resolution_enters_or_unproven(&verbatim_root, &probe),
                "ordered resolution must see the same literal trailing-space root"
            );
        }
    }

    /// A share's root and a path with `..` need no lookup on disk, so no server
    /// is contacted.
    #[cfg(windows)]
    #[test]
    fn windows_prefix_spellings_name_the_same_path() {
        for (left, right) in [
            (r"\\server\share\a\..\b", r"\\SERVER\Share\A\..\B"),
            (r"\\server\share\", r"\\?\UNC\server\Share\"),
            (r"C:\", r"\\?\c:\"),
        ] {
            let (left, right) = (Path::new(left), Path::new(right));
            assert!(path_spellings_equal(left, right), "{left:?} {right:?}");
            assert!(path_spellings_equal(right, left), "{right:?} {left:?}");
        }
        assert!(!path_spellings_equal(
            Path::new(r"\\server\share\"),
            Path::new(r"\\server\other\")
        ));
    }

    /// The verbatim namespace is the deliberate exception: a trailing
    /// dot there is literal filename content, not ordinary Win32
    /// normalization. Folding it away would confuse two distinct
    /// objects, so the comparable forms must remain different.
    #[cfg(windows)]
    #[test]
    fn windows_verbatim_trailing_dot_stays_literal() {
        let dir = tempfile::tempdir().unwrap();
        let literal = dir.path().join("literal.");
        let verbatim_literal = PathBuf::from(format!(r"\\?\{}", literal.display()));
        std::fs::create_dir(&verbatim_literal).unwrap();

        let ordinary_alias = dir.path().join("literal.");
        assert!(
            !path_spellings_equal(&ordinary_alias, &verbatim_literal),
            "plain `literal.` normalizes to `literal`, while verbatim `literal.` stays literal"
        );
    }

    /// A component made only of dots and spaces is not `.` or `..`
    /// navigation when it is intermediate: it can be a literal object
    /// created through the verbatim namespace, and ordinary resolution
    /// still reaches that object. In final position the ordinary Win32
    /// trailing-character fold erases it and the path names the parent.
    #[cfg(windows)]
    #[test]
    fn windows_dot_space_only_component_position_decides_fold() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("base");
        std::fs::create_dir(&base).unwrap();

        for literal in ["...", ".. ", ". ", " . "] {
            assert!(
                !path_spellings_equal(
                    &base.join(literal).join("child.txt"),
                    &base.join("child.txt")
                ),
                "ordinary intermediate literal component '{literal}' must not collapse to its parent"
            );
            assert!(
                path_spellings_equal(&base.join(literal), &base),
                "ordinary final dot/space-only component '{literal}' must fold away"
            );
        }
    }

    /// An existing component's 8.3 alias is only another spelling of
    /// the same directory entry. Fold it to the on-disk long name before
    /// containment so `YUZAME~1.AZU` cannot bypass a grant comparison
    /// written with the long profile name. Volumes may have 8.3 name
    /// generation disabled; the fixture skips there because no alias
    /// exists to exercise.
    #[cfg(windows)]
    #[test]
    fn windows_8dot3_alias_folds_to_the_long_component() {
        use std::os::windows::ffi::OsStringExt;
        use windows::Win32::Storage::FileSystem::GetShortPathNameW;
        use windows::core::HSTRING;

        fn short_spelling(path: &Path) -> Option<PathBuf> {
            let input = HSTRING::from(path.as_os_str());
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let len = unsafe { GetShortPathNameW(&input, None) } as usize;
            if len == 0 {
                return None;
            }
            let mut wide = vec![0u16; len];
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let written = unsafe { GetShortPathNameW(&input, Some(&mut wide)) } as usize;
            if written == 0 || written >= len {
                return None;
            }
            Some(PathBuf::from(std::ffi::OsString::from_wide(
                &wide[..written],
            )))
        }

        let profile = std::env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .filter(|path| path.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let outer = tempfile::Builder::new()
            .prefix("mcp-writ-alias-")
            .tempdir_in(profile)
            .unwrap();
        let root = outer
            .path()
            .join("very-long-component-name-for-8dot3-alias");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("policy.kdl"), b"policy").unwrap();
        let Some(short_root) = short_spelling(&root) else {
            crate::testutil::skip_unless_required(
                "GetShortPathNameW returned no short spelling on this host",
            );
            return;
        };
        if short_root == root || short_root.file_name() == root.file_name() {
            crate::testutil::skip_unless_required(
                "8.3 short-name generation is disabled for this fixture volume",
            );
            return;
        }

        assert!(
            path_spellings_equal(&root, &short_root),
            "the long root '{}' and its 8.3 spelling '{}' must be proven equal; \
             a fail-closed `path_covers` result is not evidence of the alias fold",
            root.display(),
            short_root.display()
        );
        // One matcher answers for every candidate, whatever came before.
        let long_target = root.join("policy.kdl");
        let mut matcher = SpellingMatcher::new(&long_target);
        assert!(!matcher.matches(&root));
        assert!(!matcher.matches(&short_root.join("other.kdl")));
        assert!(matcher.matches(&short_root.join("policy.kdl")));
        assert!(!matcher.matches(&long_target.join("below")));
        assert!(matcher.matches(&root.join("POLICY.KDL")));
        let target = short_root.join("policy.kdl");
        assert!(
            path_covers(&root, &target),
            "the 8.3 spelling '{}' must fold to the long grant root '{}': short='{}'",
            target.display(),
            root.display(),
            short_root.display()
        );
    }

    /// Alias normalization is fail-closed when a parent cannot be
    /// enumerated as a directory: overlap comparison treats the proof gap
    /// as coverage rather than silently comparing the unchecked spelling,
    /// while exact-equality consumers do not manufacture proven identity.
    #[cfg(windows)]
    #[test]
    fn windows_unproven_alias_lookup_fails_closed_without_fake_equality() {
        let dir = tempfile::tempdir().unwrap();
        let grant = dir.path().join("grant");
        std::fs::create_dir(&grant).unwrap();
        let file_parent = dir.path().join("not-a-directory");
        std::fs::write(&file_parent, b"x").unwrap();
        let probe = file_parent.join("child.txt");

        assert!(
            path_covers(&grant, &probe),
            "an unprovable parent enumeration must stay on the conflict side"
        );
        let verbatim_probe = PathBuf::from(format!(r"\\?\{}", probe.display()));
        assert!(
            !path_spellings_equal(&probe, &verbatim_probe),
            "the same unproven object must not become exact proven identity"
        );
    }

    /// Ordered resolution must keep a dot-only intermediate component
    /// literal when more of the caller's spelling follows it. If that
    /// component were folded away as a final-component alias, the two
    /// `..` components below would pop one directory too many and the
    /// traversal into the writable root would escape detection.
    #[cfg(windows)]
    #[test]
    fn windows_dot_only_intermediate_component_preserves_parent_pop() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside-root");
        let root = dir.path().join("w");
        std::fs::create_dir(&outside).unwrap();
        std::fs::create_dir(&root).unwrap();
        let literal = outside.join("...");
        let verbatim_literal = PathBuf::from(format!(r"\\?\{}", literal.display()));
        std::fs::create_dir(&verbatim_literal).unwrap();

        let probe = outside
            .join("...")
            .join("..")
            .join("..")
            .join("w")
            .join("protected.txt");
        assert!(
            resolution_enters_or_unproven(&root, &probe),
            "the literal `...` component must remain one resolved directory level"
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

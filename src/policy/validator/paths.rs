//! FS-path spellings: normalization and subsumption for the allow/deny
//! lists. All comparisons run under explicit target-OS path rules - the
//! workload may target a different OS than the host running this check.

use crate::execution::TargetOs;

/// Fold `//?/C:/…` and `//?/UNC/server/share/…` onto the ordinary Win32
/// spelling only when every component has the same meaning outside the
/// verbatim namespace. Canonicalization emits the first form for ordinary
/// local paths, so deny comparisons must recognize that alias. Verbatim
/// paths whose components rely on verbatim semantics — trailing dots or
/// spaces, reserved device names, dot components, or extra colons — keep
/// their prefix rather than being equated with a different Win32 object.
fn fold_safe_windows_verbatim_prefix(unified: &str) -> std::borrow::Cow<'_, str> {
    let Some(rest) = unified.strip_prefix("//?/") else {
        return unified.into();
    };
    let ordinary = if rest.len() >= 2
        && rest.as_bytes()[0].is_ascii_alphabetic()
        && rest.as_bytes()[1] == b':'
    {
        rest.to_string()
    } else if rest
        .as_bytes()
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"UNC/"))
    {
        let unc = &rest[4..];
        let mut parts = unc.split('/').filter(|part| !part.is_empty());
        if parts.next().is_none() || parts.next().is_none() {
            return unified.into();
        }
        format!("//{unc}")
    } else {
        return unified.into();
    };
    let safe = ordinary
        .split('/')
        .filter(|part| !part.is_empty())
        .enumerate()
        .all(|(index, component)| {
            if index == 0 && is_drive_prefix(component, TargetOs::Windows) {
                return true;
            }
            if component == "." || component == ".." || component.contains(':') {
                return false;
            }
            if component.ends_with('.') || component.ends_with(' ') {
                return false;
            }
            let stem = component
                .split_once('.')
                .map_or(component, |(stem, _)| stem);
            !matches!(
                stem.to_ascii_uppercase().as_str(),
                "CON"
                    | "PRN"
                    | "AUX"
                    | "NUL"
                    | "COM1"
                    | "COM2"
                    | "COM3"
                    | "COM4"
                    | "COM5"
                    | "COM6"
                    | "COM7"
                    | "COM8"
                    | "COM9"
                    | "COM¹"
                    | "COM²"
                    | "COM³"
                    | "LPT1"
                    | "LPT2"
                    | "LPT3"
                    | "LPT4"
                    | "LPT5"
                    | "LPT6"
                    | "LPT7"
                    | "LPT8"
                    | "LPT9"
                    | "LPT¹"
                    | "LPT²"
                    | "LPT³"
            )
        });
    if safe {
        ordinary.into()
    } else {
        unified.into()
    }
}

/// Normalize a filesystem path for allowlist/subpath comparison using the
/// path rules of the OS this process runs on. See `normalize_fs_pattern_for`.
pub fn normalize_fs_pattern(path: &str) -> String {
    normalize_fs_pattern_for(path, TargetOs::host())
}

/// Normalize a filesystem path for allowlist/subpath comparison under the
/// path rules of `os`:
/// - `\` counts as a separator only on Windows targets; on POSIX targets it
///   stays a literal filename character
/// - Strips trailing wildcards (e.g. '/**', '/*')
/// - Resolves '.' and '..' segments
/// - Strips trailing '/' (except root "/")
///
/// This is target-side *pattern* normalization — it never touches the host
/// filesystem (`pathutil` stays responsible for resolving host paths).
pub(crate) fn normalize_fs_pattern_for(path: &str, os: TargetOs) -> String {
    let unified = if os.separates_backslash() {
        let unified = path.replace('\\', "/");
        fold_safe_windows_verbatim_prefix(&unified).into_owned()
    } else {
        path.to_string()
    };
    let trimmed = if let Some(stripped) = unified.strip_suffix("/**") {
        stripped
    } else if let Some(stripped) = unified.strip_suffix("/*") {
        stripped
    } else if unified == "*" {
        // A bare `*` is the historical everything spelling.
        ""
    } else {
        // A `*`/`?` inside a component is a literal character under the
        // Auditor's whole-component wildcard grammar — `/a/foo*` names
        // the literal entry `foo*`, never the entry `foo`.
        unified.as_str()
    };

    // Manual component walk: `std::path::Path::components` would apply the
    // *build host's* prefix/separator rules, which is exactly the mistake
    // this function must not make when validating for another OS. `/`
    // always separates here; a `X:` drive prefix is just a component.
    let mut segments: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() {
            if segments.is_empty() {
                segments.push("");
            }
            continue;
        }
        if seg == "." {
            continue;
        }
        if seg == ".." {
            // `..` pops a regular segment but cannot climb past the
            // anchors: the root marker ("") or — on Windows targets — a
            // drive prefix (`C:`). Relative patterns collapse too, so
            // `a/../b` normalizes to `b`; popping only past index 1 would
            // leave the `a` behind.
            let anchored = segments
                .last()
                .is_some_and(|top| top.is_empty() || is_drive_prefix(top, os));
            if !anchored {
                segments.pop();
            }
            continue;
        }
        segments.push(seg);
    }
    if segments.is_empty() || (segments.len() == 1 && segments[0].is_empty()) {
        return "/".to_string();
    }
    segments.join("/")
}

/// `X:` drive-prefix component under the target's separator rules — a
/// `..` anchor on Windows targets only (`C:` is a normal component on
/// POSIX targets).
fn is_drive_prefix(seg: &str, os: TargetOs) -> bool {
    os.separates_backslash()
        && seg.len() == 2
        && seg.as_bytes()[0].is_ascii_alphabetic()
        && seg.as_bytes()[1] == b':'
}

/// True when `covering` names the same normalized entity as `covered`
/// or a path at-or-above it — i.e. `covered` is `covering` itself or a
/// descendant, so a grant of `covering` would also deliver `covered`.
///
/// Landlock rulesets are strictly additive within a layer (Linux Kernel documentation:
/// <https://docs.kernel.org/userspace-api/landlock.html#layers-of-file-path-access-rights>).
/// When a parent directory is allowed (or exact same path is allowed), a deny rule for a sub-path
/// beneath it cannot be carved out by Landlock. Such conflicting policies cannot provide kernel-level
/// confinement against compromised servers, so they are rejected at load/validation time.
///
/// Compatibility wrapper using the path rules of this process's OS; target-aware
/// validation goes through `covers_or_same_for`.
pub fn covers_or_same(covering: &str, covered: &str) -> bool {
    covers_or_same_for(covering, covered, TargetOs::host())
}

/// Deny-wins coverage in the opposite direction: `deny` covers `allow`
/// when the deny pattern names the same normalized entity or prefixes
/// the allow spelling (`deny /a` covers `allow /a/b`). Additive OS
/// rulesets have no negative rules, so a covered allow must not produce
/// a grant — merge-time pruning and the runtime builders use this.
pub fn deny_pattern_covers(deny: &str, allow: &str) -> bool {
    path_covers(deny, allow, TargetOs::host())
}

/// How a deny compares one name of a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DenyNames {
    /// Up to version 3: `*` and `**` are wildcards, every other name is
    /// itself, `*.pem` included.
    Whole,
    /// Version 4, against the path of a file: `*` and `?` also stand for a
    /// part of a name.
    Partial,
    /// [`Partial`](Self::Partial), against what another rule spells. Its
    /// wildcards are not characters of a name.
    PartialOfRule,
}

/// Whether any path matched by `deny` can exist at-or-beneath the
/// recursive grant root `grant`. Literal descendants use the ordinary
/// coverage relation; whole-component `*` consumes exactly one component
/// and `**` any number, so a literal component already fixed by the
/// recursive root can disprove an apparent descendant pattern.
#[cfg(any(target_os = "windows", target_os = "linux"))]
pub(crate) fn deny_pattern_intersects_recursive_grant(deny: &str, grant: &str) -> bool {
    deny_pattern_intersects_recursive_grant_for(deny, grant, TargetOs::host())
}

pub(crate) fn deny_pattern_intersects_recursive_grant_for(
    deny: &str,
    grant: &str,
    os: TargetOs,
) -> bool {
    deny_can_match_below(deny, grant, os, DenyNames::Whole)
}

/// [`deny_pattern_intersects_recursive_grant_for`], with a choice of how
/// names compare.
pub(crate) fn deny_can_match_below(
    deny: &str,
    grant: &str,
    os: TargetOs,
    names: DenyNames,
) -> bool {
    let candidate = grant_root_components(grant, os);
    deny_pattern_intersects_grant_components(deny, &candidate, os, names)
}

#[cfg(target_os = "linux")]
pub(crate) fn deny_pattern_intersects_literal_recursive_grant(deny: &str, grant: &str) -> bool {
    deny_pattern_intersects_literal_recursive_grant_for(deny, grant, TargetOs::host())
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn deny_pattern_intersects_literal_recursive_grant_for(
    deny: &str,
    grant: &str,
    os: TargetOs,
) -> bool {
    let candidate = pattern_components(grant, os);
    deny_pattern_intersects_grant_components(deny, &candidate, os, DenyNames::Whole)
}

fn deny_pattern_intersects_grant_components(
    deny: &str,
    candidate: &[String],
    os: TargetOs,
    names: DenyNames,
) -> bool {
    let pattern = pattern_components(deny, os);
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
    close(&pattern, &mut positions);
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
                name => {
                    if name_covers(name, component, os, names) {
                        next[i + 1] = true;
                    }
                }
            }
        }
        close(&pattern, &mut next);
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

/// Components of a recursive grant root. A terminal `/**` is the policy's
/// recursion marker; interior and single-star components are literals because
/// the operating system opens the grant root literally rather than expanding
/// it as a glob.
fn grant_root_components(path: &str, os: TargetOs) -> Vec<String> {
    let mut components = pattern_components(path, os);
    if components.last().is_some_and(|last| last == "**") {
        components.pop();
    } else if components.len() == 1 && components[0] == "*" {
        components.clear();
    }
    components
}

pub(crate) fn landlock_grant_base(path: &str) -> Option<&str> {
    let mut p = path;
    if p.is_empty() {
        return None;
    }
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
    if p.is_empty()
        || p.split('/')
            .any(|component| component == "*" || component == "**")
    {
        None
    } else {
        Some(p)
    }
}

/// [`covers_or_same`] under the path rules of `os`. The first operand is a
/// literal recursive grant root; wildcard expansion applies only to the deny
/// side supplied as the second operand.
pub(crate) fn covers_or_same_for(covering: &str, covered: &str, os: TargetOs) -> bool {
    let covering_parts = pattern_components(covering, os);
    let covered_parts = pattern_components(covered, os);
    let covering_interior_pattern = covering_parts
        .iter()
        .position(|part| part == "*" || part == "**")
        .is_some_and(|index| index + 1 < covering_parts.len());
    let covered_pattern = covered_parts.iter().any(|part| part == "*" || part == "**");
    if covering_interior_pattern || covered_pattern {
        return path_covers(covering, covered, os);
    }
    let root = grant_root_components(covering, os);
    covered_parts.len() >= root.len()
        && covered_parts
            .iter()
            .zip(root.iter())
            .all(|(covered, root)| path_seg_eq(covered, root, os))
}

/// Compare path components under the target's filesystem case rules:
/// case-insensitive on Windows and default-APFS macOS, case-sensitive
/// otherwise.
fn path_seg_eq(a: &str, b: &str, os: TargetOs) -> bool {
    if os.paths_case_insensitive() {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

/// Whether `pattern`, a name other than `*` and `**`, covers `name`.
fn name_covers(pattern: &str, name: &str, os: TargetOs, names: DenyNames) -> bool {
    if names == DenyNames::Whole || !pattern.contains(['*', '?']) {
        return path_seg_eq(pattern, name, os);
    }
    crate::pathutil::wildcard_name_matches(
        pattern,
        name,
        os.paths_case_insensitive(),
        names == DenyNames::PartialOfRule,
    )
}

/// [`name_covers`] for any component of a pattern but `**`.
fn component_covers(pattern: &str, name: &str, os: TargetOs, names: DenyNames) -> bool {
    if pattern == "*" {
        // One name, while the `**` of a rule stands for any number.
        return !(names == DenyNames::PartialOfRule && name == "**");
    }
    name_covers(pattern, name, os, names)
}

pub(super) fn pattern_components(path: &str, os: TargetOs) -> Vec<String> {
    let unified = if os.separates_backslash() {
        let unified = path.replace('\\', "/");
        fold_safe_windows_verbatim_prefix(&unified).into_owned()
    } else {
        path.to_string()
    };
    let mut segments: Vec<String> = Vec::new();
    for comp in unified.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            // Same anchor rule as `normalize_fs_pattern_for`: `..` cannot
            // pop a Windows drive prefix, so `C:/../x` stays rooted at the
            // `C:` component instead of collapsing to a relative `x`.
            if let Some(top) = segments.last()
                && !is_drive_prefix(top, os)
            {
                segments.pop();
            }
            continue;
        }
        segments.push(comp.to_string());
    }
    segments
}

#[cfg(target_os = "linux")]
pub(crate) fn deny_pattern_with_literal_prefix_covers(
    literal_prefix: &str,
    wildcard_suffix: Option<&str>,
    target: &str,
) -> bool {
    deny_pattern_with_literal_prefix_covers_for(
        literal_prefix,
        wildcard_suffix,
        target,
        TargetOs::host(),
    )
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn deny_pattern_with_literal_prefix_covers_for(
    literal_prefix: &str,
    wildcard_suffix: Option<&str>,
    target: &str,
    os: TargetOs,
) -> bool {
    let prefix_parts = pattern_components(literal_prefix, os);
    let target_parts = pattern_components(target, os);
    let (fixed_prefix_len, suffix_parts) = match wildcard_suffix {
        None => (prefix_parts.len(), Vec::new()),
        Some(suffix) => literal_suffix_after_prefix(&prefix_parts, suffix, os),
    };
    if target_parts.len() < fixed_prefix_len
        || !prefix_parts[..fixed_prefix_len]
            .iter()
            .zip(target_parts.iter())
            .all(|(prefix, target)| path_seg_eq(prefix, target, os))
    {
        return false;
    }
    let remainder = &target_parts[fixed_prefix_len..];
    pattern_components_cover(&suffix_parts, remainder, os, DenyNames::Whole)
}

#[cfg(any(target_os = "linux", test))]
fn literal_suffix_after_prefix(
    prefix_parts: &[String],
    suffix: &str,
    os: TargetOs,
) -> (usize, Vec<String>) {
    let unified = if os.separates_backslash() {
        suffix.replace('\\', "/")
    } else {
        suffix.to_string()
    };
    let mut stack: Vec<(bool, String)> = prefix_parts
        .iter()
        .cloned()
        .map(|part| (true, part))
        .collect();
    for component in unified.split('/') {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".." {
            if stack
                .last()
                .is_some_and(|(_, top)| !is_drive_prefix(top, os))
            {
                stack.pop();
            }
            continue;
        }
        stack.push((false, component.to_string()));
    }
    let fixed_prefix_len = stack
        .iter()
        .take_while(|(fixed_prefix, _)| *fixed_prefix)
        .count();
    let suffix_parts = stack
        .into_iter()
        .skip(fixed_prefix_len)
        .map(|(_, part)| part)
        .collect();
    (fixed_prefix_len, suffix_parts)
}

fn pattern_components_cover(
    pattern_parts: &[String],
    text_parts: &[String],
    os: TargetOs,
    names: DenyNames,
) -> bool {
    if pattern_parts.is_empty() {
        return true;
    }
    let mut next = vec![true; text_parts.len() + 1];
    for pattern_index in (0..pattern_parts.len()).rev() {
        let mut current = vec![false; text_parts.len() + 1];
        for text_index in (0..=text_parts.len()).rev() {
            current[text_index] = if pattern_parts[pattern_index] == "**" {
                next[text_index] || (text_index < text_parts.len() && current[text_index + 1])
            } else {
                text_index < text_parts.len()
                    && component_covers(
                        &pattern_parts[pattern_index],
                        &text_parts[text_index],
                        os,
                        names,
                    )
                    && next[text_index + 1]
            };
        }
        next = current;
    }
    next[0]
}

/// True when the allow pattern covers the denied path.
///
/// `*` matches exactly one component. `**` matches any number of
/// components, including zero; components after an interior `**` still
/// have to match. Once the whole allow pattern has matched, a denied
/// path continuing beneath that point is covered as a descendant.
pub(crate) fn path_covers(allowed: &str, denied: &str, os: TargetOs) -> bool {
    deny_covers(allowed, denied, os, DenyNames::Whole)
}

/// [`path_covers`], with a choice of how names compare.
pub(crate) fn deny_covers(allowed: &str, denied: &str, os: TargetOs, names: DenyNames) -> bool {
    let allow_parts = pattern_components(allowed, os);
    let deny_parts = pattern_components(denied, os);
    if allow_parts.is_empty() {
        return is_root_path_spelling(allowed, os);
    }
    let fixed_prefix = allow_parts
        .iter()
        .take_while(|part| *part != "*" && *part != "**")
        .count();
    if fixed_prefix > deny_parts.len() {
        return false;
    }
    for index in 0..fixed_prefix {
        if !name_covers(&allow_parts[index], &deny_parts[index], os, names) {
            return false;
        }
    }
    let allow_parts = &allow_parts[fixed_prefix..];
    let deny_parts = &deny_parts[fixed_prefix..];
    if allow_parts.is_empty() {
        return true;
    }
    // Bottom-up wildcard dynamic programming: no recursion depth grows with
    // the length of a policy-supplied path.
    pattern_components_cover(allow_parts, deny_parts, os, names)
}

fn is_root_path_spelling(path: &str, os: TargetOs) -> bool {
    !path.is_empty() && normalize_fs_pattern_for(path, os) == "/"
}

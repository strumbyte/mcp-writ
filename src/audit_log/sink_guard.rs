//! Audit-sink protection: the launch must refuse an `--audit-log` path
//! a sandboxed workload can write. A workload with write authority over
//! its own audit file — or a parent directory of it, where it could
//! rename/unlink/replace the file — can rewrite or erase the evidence
//! the fail-closed audit path exists to keep. The check runs before the
//! sink opens so the refusal never depends on the file it protects.
//!
//! Coverage is the *effective* write surface —
//! [`Policy::write_grant_spellings`], the same enumeration the OS grant
//! builders (Landlock, AppContainer DACL, SBPL, PSEC) reduce to write
//! access. Glob spellings reduce to their real base directory, the same
//! reduction the grant builders apply. A root glob (`/*`, `/**`) reduces
//! to an empty base every builder skips — it grants nothing and cannot
//! cover the sink. A glob that cannot be reduced any other way
//! (mid-path wildcards) still counts — unresolvable means "could
//! cover", which stays on the refuse side.
//!
//! The private per-launch TMPDIR grant is intentionally not checked:
//! it is minted at spawn time and cannot be named by an `--audit-log`
//! argument taken earlier.

use std::path::Path;

use crate::fsoverlap::{grant_spellings, path_covers, resolve_grant_spelling};

/// `Some(conflict)` when `audit_path` falls under a write grant the
/// workload will receive — the launch must refuse. `write_grants` is the
/// workload's effective write-grant spellings
/// (`Policy::write_grant_spellings`), enumerated by the caller so this
/// leaf does not depend on `policy`. The returned text names the
/// conflicting grant and the resolved sink path.
pub fn audit_sink_write_conflict(
    write_grants: impl IntoIterator<Item = String>,
    audit_path: &Path,
) -> Option<String> {
    protected_path_write_conflict(write_grants, audit_path, "audit sink")
}

/// `Some(conflict)` when `snapshot_path` falls under a write grant the
/// workload will receive — the launch must refuse. A workload that can
/// write or rename its own `--allowlist` snapshot mints the grants its
/// own egress depends on, which is exactly the privilege the snapshot
/// contract takes away.
pub fn snapshot_write_conflict(
    write_grants: impl IntoIterator<Item = String>,
    snapshot_path: &Path,
) -> Option<String> {
    protected_path_write_conflict(write_grants, snapshot_path, "allowlist snapshot")
}

/// `Some(conflict)` when `report_path` falls under a write grant the
/// workload will receive — the launch must refuse. The `--report`
/// destination is launch output the caller reads back as evidence; a
/// workload that can write (or a parent it can rename/replace) can
/// fabricate or destroy it, so the overlap is refused rather than
/// trusted.
pub fn report_write_conflict(
    write_grants: impl IntoIterator<Item = String>,
    report_path: &Path,
) -> Option<String> {
    protected_path_write_conflict(write_grants, report_path, "launch report")
}

/// `Some(conflict)` when `source_path` falls under a write grant the
/// workload will receive — the launch must refuse. Policy sources are
/// read by every *later* launch of the same policy: a workload whose
/// grant covers one (or a replaceable parent) can rewrite the rules
/// its next launch runs under — a persistent self-grant.
pub fn policy_source_write_conflict(
    write_grants: impl IntoIterator<Item = String>,
    source_path: &Path,
) -> Option<String> {
    protected_path_write_conflict(write_grants, source_path, "policy source")
}

/// Shared coverage check: `Some(conflict)` when `protected_path`
/// (resolved the way a grant spelling resolves) falls under any
/// workload write grant, or when a grant spelling cannot be proven
/// disjoint. `label` names the protected object in the diagnostic.
fn protected_path_write_conflict(
    write_grants: impl IntoIterator<Item = String>,
    protected_path: &Path,
    label: &str,
) -> Option<String> {
    // The object's own open reports an unresolvable path; nothing to
    // compare against here.
    let protected = resolve_grant_spelling(&protected_path.to_string_lossy())?;
    // The verbatim spelling is compared alongside the resolved target:
    // a protected path named through a symlink inside a writable
    // directory resolves outside the grant today, yet the workload can
    // repoint the link and seize the spelled location on the next open.
    // `..` must not be collapsed away either: the kernel resolves each
    // link first and only then interprets the parent component beneath
    // the link target, so a writable directory that appears only in a
    // canceled-away portion of the spelling can still control resolution.
    let spelled = crate::fsoverlap::absolutize_verbatim(protected_path);
    for grant in write_grants {
        let Some((g, g_spelled)) = grant_spellings(&grant) else {
            // A root-glob spelling (`/*`, `/**`) reduces to an empty
            // base — every grant builder skips it, so it contributes
            // nothing to the workload's effective write surface and
            // cannot cover the protected path. Other unresolvable
            // spellings (mid-path wildcards) cannot be proven
            // disjoint — refuse rather than assume.
            if crate::fsoverlap::reduces_to_empty_base(&grant) {
                continue;
            }
            return Some(format!(
                "grant '{grant}' cannot be resolved against {label} '{}'",
                protected.display()
            ));
        };
        // Compare like with like: resolved grant against the resolved
        // target, lexical grant against the verbatim spelling — a
        // system-symlinked ancestor (macOS `/var` → `/private/var`)
        // makes the resolved and lexical prefixes differ, and mixing
        // the bases misses the spelled location under the grant. The
        // ordered-resolution check then catches paths that enter the
        // grant only transiently, including spellings whose `..` would
        // lexically erase the hop.
        if path_covers(&g, &protected)
            || path_covers(&g, &spelled)
            || path_covers(&g_spelled, &spelled)
            || crate::fsoverlap::resolution_enters_or_unproven(&g, &spelled)
            || crate::fsoverlap::resolution_enters_or_unproven(&g_spelled, &spelled)
        {
            return Some(format!(
                "grant '{grant}' (resolves to '{}') covers {label} '{}'",
                g.display(),
                protected.display()
            ));
        }
    }
    None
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

    fn symlink_dir_or_skip(target: &Path, link: &Path) -> bool {
        crate::testutil::symlink_fixture_available(symlink_dir(target, link))
    }

    /// Exercise only the ordered-resolution leg: the spelled path never
    /// carries the grant as a lexical prefix and its final object is
    /// outside it, but a link outside the grant has a target that
    /// transiently enters the grant before its own `..` escapes again.
    fn assert_outside_link_transient_conflict(dir: &Path, prefix: &str) {
        let writable = dir.join(format!("{prefix}-writable"));
        let outside = dir.join(format!("{prefix}-outside"));
        let shared = dir.join(format!("{prefix}-shared"));
        let writable_child = writable.join("child");
        std::fs::create_dir_all(&writable_child).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::write(shared.join("base.kdl"), b"policy").unwrap();
        let link = outside.join("link");
        let link_target = Path::new("..")
            .join(writable.file_name().unwrap())
            .join("child")
            .join("..")
            .join("..")
            .join(shared.file_name().unwrap());
        if !symlink_dir_or_skip(&link_target, &link) {
            return;
        }
        let spelled = link.join("base.kdl");

        let canonical = std::fs::canonicalize(&spelled).unwrap();
        assert!(
            !canonical.starts_with(std::fs::canonicalize(&writable).unwrap()),
            "the fixture's final object must resolve outside the grant"
        );
        let grant = writable.to_string_lossy().into_owned();
        let (resolved_grant, lexical_grant) = grant_spellings(&grant).unwrap();
        let protected = resolve_grant_spelling(&spelled.to_string_lossy()).unwrap();
        let verbatim = crate::fsoverlap::absolutize_verbatim(&spelled);
        assert!(
            !path_covers(&resolved_grant, &protected)
                && !path_covers(&resolved_grant, &verbatim)
                && !path_covers(&lexical_grant, &verbatim),
            "direct comparisons must be disjoint so only ordered resolution can see the traversal"
        );
        assert!(
            crate::fsoverlap::resolution_enters_or_unproven(&resolved_grant, &verbatim),
            "ordered resolution must see the outside link enter the grant"
        );

        assert!(
            policy_source_write_conflict(vec![grant], &spelled).is_some(),
            "a spelled path transiently resolving through the grant must conflict"
        );
    }

    #[test]
    fn write_grant_covering_audit_parent_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let grant_root = dir.path().join("work");
        std::fs::create_dir_all(&grant_root).unwrap();
        let audit = grant_root.join("audit.jsonl");

        let grants = vec![grant_root.to_string_lossy().into_owned()];

        let conflict = audit_sink_write_conflict(grants, &audit);
        assert!(conflict.is_some(), "audit under a write grant must refuse");
    }

    #[test]
    fn audit_outside_grants_is_clean() {
        let dir = tempfile::tempdir().unwrap();
        let grant_root = dir.path().join("work");
        let audit_dir = dir.path().join("audit");
        std::fs::create_dir_all(&grant_root).unwrap();
        std::fs::create_dir_all(&audit_dir).unwrap();
        let audit = audit_dir.join("audit.jsonl");

        let grants = vec![grant_root.to_string_lossy().into_owned()];

        assert!(audit_sink_write_conflict(grants, &audit).is_none());
    }

    #[test]
    fn exact_file_grant_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let audit = dir.path().join("audit.jsonl");
        std::fs::write(&audit, b"").unwrap();

        let grants = vec![audit.to_string_lossy().into_owned()];

        assert!(audit_sink_write_conflict(grants, &audit).is_some());
    }

    #[test]
    fn sibling_spelling_does_not_conflict() {
        // `audit` and `audit.jsonl` share a string prefix but not a
        // path-component prefix — the common false positive.
        let dir = tempfile::tempdir().unwrap();
        let grant = dir.path().join("audit");
        std::fs::create_dir_all(&grant).unwrap();
        let audit = dir.path().join("audit.jsonl");

        let grants = vec![grant.to_string_lossy().into_owned()];

        assert!(audit_sink_write_conflict(grants, &audit).is_none());
    }

    #[test]
    fn glob_grant_conflicts_through_its_base() {
        let dir = tempfile::tempdir().unwrap();
        let grant_root = dir.path().join("work");
        std::fs::create_dir_all(&grant_root).unwrap();
        let audit = grant_root.join("sub").join("audit.jsonl");

        let grants = vec![format!("{}/**", grant_root.display())];

        assert!(audit_sink_write_conflict(grants, &audit).is_some());
    }

    #[test]
    fn multiple_grants_any_conflict_reports() {
        let dir = tempfile::tempdir().unwrap();
        let grant_root = dir.path().join("tooldir");
        std::fs::create_dir_all(&grant_root).unwrap();
        let audit = grant_root.join("audit.jsonl");

        let grants = vec![
            dir.path().join("elsewhere").to_string_lossy().into_owned(),
            grant_root.to_string_lossy().into_owned(),
        ];

        assert!(audit_sink_write_conflict(grants, &audit).is_some());
    }

    #[test]
    fn root_glob_grant_does_not_conflict() {
        // `/*` and `/**` reduce to an empty base — every grant builder
        // skips them, so they contribute nothing to the effective
        // write surface. They must not refuse an otherwise-clean sink.
        let dir = tempfile::tempdir().unwrap();
        let audit = dir.path().join("audit.jsonl");

        for spelling in ["/*", "/**", "/*/*"] {
            let grants = vec![spelling.to_string()];
            assert!(
                audit_sink_write_conflict(grants, &audit).is_none(),
                "root glob '{spelling}' grants nothing and must not conflict"
            );
        }
    }

    #[test]
    fn unresolvable_mid_path_glob_still_refuses() {
        // A mid-path wildcard cannot be reduced to a base at all —
        // it cannot be proven disjoint from the sink and stays on the
        // refuse side.
        let dir = tempfile::tempdir().unwrap();
        let audit = dir.path().join("audit.jsonl");

        let grants = vec!["/var/*/audit".to_string()];
        assert!(audit_sink_write_conflict(grants, &audit).is_some());
    }

    #[test]
    fn snapshot_under_write_grant_conflicts() {
        // The allowlist snapshot is a protected object exactly like
        // the audit sink: a grant covering it (directly or through a
        // replaceable parent) must refuse the launch.
        let dir = tempfile::tempdir().unwrap();
        let grant_root = dir.path().join("work");
        std::fs::create_dir_all(&grant_root).unwrap();
        let snapshot = grant_root.join("allowlist.json");

        let grants = vec![grant_root.to_string_lossy().into_owned()];
        let conflict = snapshot_write_conflict(grants, &snapshot);
        assert!(conflict.is_some());
        assert!(conflict.unwrap().contains("allowlist snapshot"));

        // A snapshot outside every grant is clean.
        let elsewhere = dir.path().join("private");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let snapshot = elsewhere.join("allowlist.json");
        let grants = vec![grant_root.to_string_lossy().into_owned()];
        assert!(snapshot_write_conflict(grants, &snapshot).is_none());
    }

    /// A spelled source path that passes through a symlink inside a
    /// writable directory resolves outside the grant — yet the
    /// workload can repoint the link and own what a later launch
    /// reads through the spelling. The lexical comparison must still
    /// refuse.
    #[cfg(unix)]
    #[test]
    fn policy_source_through_writable_symlink_dir_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let writable = dir.path().join("writable");
        let real = dir.path().join("real");
        std::fs::create_dir_all(&writable).unwrap();
        std::fs::create_dir_all(&real).unwrap();
        let target = real.join("policy.kdl");
        std::fs::write(&target, b"policy").unwrap();
        std::os::unix::fs::symlink(&real, writable.join("link")).unwrap();
        let spelled = writable.join("link").join("policy.kdl");

        let grants = vec![writable.to_string_lossy().into_owned()];
        assert!(
            policy_source_write_conflict(grants.clone(), &spelled).is_some(),
            "a spelled path through a writable symlink dir must conflict"
        );
        // The canonical target sits outside the grant — clean.
        assert!(policy_source_write_conflict(grants, &target).is_none());

        assert_outside_link_transient_conflict(dir.path(), "ordered");
    }

    /// A spelled source can pass through the writable tree and then
    /// escape it lexically through `..`. The canceled-away component is
    /// still part of filesystem resolution: replacing it with a link
    /// changes where the following `..` lands, so coverage must refuse.
    #[test]
    fn policy_source_dotdot_through_write_grant_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let writable = dir.path().join("writable");
        std::fs::create_dir_all(writable.join("policies")).unwrap();
        std::fs::create_dir_all(dir.path().join("shared")).unwrap();
        let target = dir.path().join("shared").join("base.kdl");
        std::fs::write(&target, b"policy").unwrap();
        let spelled = writable
            .join("policies")
            .join("..")
            .join("..")
            .join("shared")
            .join("base.kdl");

        // Sanity: the final object is honestly outside the writable grant.
        let resolved = std::fs::canonicalize(&spelled).unwrap();
        assert!(!resolved.starts_with(std::fs::canonicalize(&writable).unwrap()));
        let grants = vec![writable.to_string_lossy().into_owned()];
        assert!(
            policy_source_write_conflict(grants, &spelled).is_some(),
            "a verbatim spelling traversing the writable tree must conflict even when .. escapes it"
        );

        assert_outside_link_transient_conflict(dir.path(), "ordered");
    }

    /// Windows ordinary-path regression for the trailing-dot bypass:
    /// `writable.` resolves as `writable`, so a protected spelling that
    /// transiently enters it must conflict even when `..` later escapes
    /// to a disjoint object. The verbatim exception is tested in
    /// `fsoverlap`; this leg proves the guard consumes the fold.
    #[cfg(windows)]
    #[test]
    fn policy_source_trailing_dot_transient_write_grant_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let writable = dir.path().join("writable");
        std::fs::create_dir_all(writable.join("policies")).unwrap();
        std::fs::create_dir_all(dir.path().join("shared")).unwrap();
        let target = dir.path().join("shared").join("base.kdl");
        std::fs::write(&target, b"policy").unwrap();
        let dotted = dir.path().join("writable.");
        let spelled = dotted
            .join("policies")
            .join("..")
            .join("..")
            .join("shared")
            .join("base.kdl");

        let grants = vec![writable.to_string_lossy().into_owned()];
        assert!(
            policy_source_write_conflict(grants, &spelled).is_some(),
            "a trailing-dot alias through the writable tree must conflict"
        );

        assert_outside_link_transient_conflict(dir.path(), "ordered");
    }

    #[test]
    fn no_grants_never_conflicts() {
        // `Policy::write_grant_spellings` already drops denied spellings;
        // an empty effective list cannot conflict.
        let dir = tempfile::tempdir().unwrap();
        let audit = dir.path().join("audit.jsonl");

        assert!(audit_sink_write_conflict(Vec::new(), &audit).is_none());
    }
}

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

/// `Some(conflict)` when a host enforcement artifact falls under a
/// workload write grant. Runners, relays, and the launcher executable
/// are authority for later sessions exactly like policy sources are
/// for later policy loads.
pub fn enforcement_artifact_write_conflict(
    write_grants: impl IntoIterator<Item = String>,
    artifact_path: &Path,
) -> Option<String> {
    protected_path_write_conflict(write_grants, artifact_path, "enforcement artifact")
}

/// `Some(conflict)` when a workload write grant overlaps the reserved
/// runner-installation tree in either direction. Unlike a single
/// protected file, the tree itself is reserved: a grant to one leaf in
/// it is still write authority over a runner name the next launch may
/// auto-discover, even when that file does not exist yet.
pub fn runner_tree_write_conflict(
    write_grants: impl IntoIterator<Item = String>,
    runner_dir: &Path,
) -> Option<String> {
    // A protected path the resolver cannot reduce is not "clear": with
    // no resolved form the comparisons below cannot prove disjointness,
    // so the first grant that needs judging reports the overlap as
    // unproven — the same refuse side unresolvable grant spellings take.
    let protected = resolve_grant_spelling(&runner_dir.to_string_lossy());
    let spelled = crate::fsoverlap::absolutize_verbatim(runner_dir);
    for grant in write_grants {
        let Some(protected) = protected.as_ref() else {
            return Some(format!(
                "runner directory '{}' cannot be resolved — overlap with grant '{grant}' is unproven",
                runner_dir.display()
            ));
        };
        let Some((g, g_spelled)) = grant_spellings(&grant) else {
            if crate::fsoverlap::reduces_to_empty_base(&grant) {
                continue;
            }
            return Some(format!(
                "grant '{grant}' cannot be resolved against runner directory '{}'",
                protected.display()
            ));
        };
        let grant_forms = [&g, &g_spelled];
        let protected_forms = [protected, &spelled];
        let static_overlap = grant_forms.iter().any(|g| {
            protected_forms
                .iter()
                .any(|p| path_covers(g, p) || path_covers(p, g))
        });
        // Ordered resolution is directional. A protected spelling that
        // traverses the grant is replaceable by the workload, and a
        // grant spelling that traverses the reserved tree reaches a
        // runner even when its final lexical path appears outside it.
        let resolution_overlap = crate::fsoverlap::resolution_enters_or_unproven(&g, &spelled)
            || crate::fsoverlap::resolution_enters_or_unproven(&g_spelled, &spelled)
            || crate::fsoverlap::resolution_enters_or_unproven(protected, &g_spelled)
            || crate::fsoverlap::resolution_enters_or_unproven(protected, &g);
        if static_overlap || resolution_overlap {
            return Some(format!(
                "grant '{grant}' (resolves to '{}') overlaps reserved runner directory '{}'",
                g.display(),
                protected.display()
            ));
        }
    }
    None
}

/// Shared coverage check: `Some(conflict)` when `protected_path`
/// (resolved the way a grant spelling resolves) falls under any
/// workload write grant, or when a grant spelling cannot be proven
/// disjoint. `label` names the protected object in the diagnostic.
pub(crate) fn protected_path_write_conflict(
    write_grants: impl IntoIterator<Item = String>,
    protected_path: &Path,
    label: &str,
) -> Option<String> {
    // A protected path the resolver cannot reduce is not "clear": an
    // unresolvable spelling (a mid-path wildcard-shaped component, or a
    // relative path with no cwd to absolutize against) leaves the
    // resolved-target comparison below without its input, so overlap
    // cannot be proven and the first grant that needs judging reports
    // it — the same refuse side unresolvable grant spellings take. A
    // legitimate sink is never spelled that way; a workload-controlled
    // one must not pass uninspected.
    let protected = resolve_grant_spelling(&protected_path.to_string_lossy());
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
        let Some(protected) = protected.as_ref() else {
            return Some(format!(
                "{label} '{}' cannot be resolved — overlap with grant '{grant}' is unproven",
                protected_path.display()
            ));
        };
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
        if path_covers(&g, protected)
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

    /// A protected path the resolver cannot reduce — here a literal `*`
    /// component, a legal Unix filename the grant-spelling grammar cannot
    /// represent — must report overlap as unproven once any grant needs
    /// judging, never silently clear.
    #[test]
    fn unresolvable_protected_path_reports_unproven() {
        let dir = tempfile::tempdir().unwrap();
        let grant_root = dir.path().join("work");
        std::fs::create_dir_all(&grant_root).unwrap();
        let audit = dir.path().join("*").join("audit.jsonl");

        let grants = vec![grant_root.to_string_lossy().into_owned()];
        let conflict = audit_sink_write_conflict(grants, &audit);
        assert!(
            conflict.is_some(),
            "an unresolvable protected path must report unproven, not clear"
        );
        assert!(
            conflict.unwrap().contains("unproven"),
            "the diagnostic must name the unproven overlap"
        );

        // With no write grants there is nothing to be disjoint from —
        // vacuously clean, no matter how the protected spelling reduces.
        assert!(audit_sink_write_conflict(Vec::new(), &audit).is_none());
    }

    /// The runner-directory reservation is held to the same standard:
    /// an unresolvable tree spelling cannot prove disjointness and must
    /// not wave a grant through.
    #[test]
    fn unresolvable_runner_directory_reports_unproven() {
        let dir = tempfile::tempdir().unwrap();
        let grant_root = dir.path().join("work");
        std::fs::create_dir_all(&grant_root).unwrap();
        let runner_dir = dir.path().join("*").join("runners");

        let grants = vec![grant_root.to_string_lossy().into_owned()];
        assert!(
            runner_tree_write_conflict(grants, &runner_dir).is_some(),
            "an unresolvable runner directory must report unproven, not clear"
        );
        assert!(runner_tree_write_conflict(Vec::new(), &runner_dir).is_none());
    }

    /// A workload write grant spelled through a directory symlink that
    /// resolves into the installation tree must conflict: the grant
    /// never names the reserved objects lexically, yet its effective
    /// write surface covers both the runner directory the next launch
    /// may auto-discover and the launcher executable itself — the
    /// replacement path admission exists to refuse.
    #[test]
    fn grant_through_directory_symlink_cannot_cover_enforcement_artifacts() {
        let dir = tempfile::tempdir().unwrap();
        let install = dir.path().join("install");
        let runners = install.join("runners");
        std::fs::create_dir_all(&runners).unwrap();
        let launcher = install.join(if cfg!(windows) {
            "mcp-writ.exe"
        } else {
            "mcp-writ"
        });
        std::fs::write(&launcher, b"").unwrap();
        let shared = dir.path().join("shared");
        std::fs::create_dir_all(&shared).unwrap();
        let link = shared.join("link");
        if !symlink_dir_or_skip(&install, &link) {
            return;
        }

        // Fixture proof: resolution — never the lexical spelling — is
        // what lands the grant inside the installation tree.
        let canonical_grant = std::fs::canonicalize(&link).unwrap();
        assert!(
            canonical_grant.starts_with(std::fs::canonicalize(&install).unwrap()),
            "the fixture's resolved grant must land inside the install tree"
        );
        assert!(
            !link.starts_with(&install),
            "the fixture's lexical grant must not name the install tree"
        );

        let grant = link.to_string_lossy().into_owned();
        assert!(
            runner_tree_write_conflict([grant.clone()], &runners).is_some(),
            "a grant resolving into the reserved runner tree must conflict"
        );
        assert!(
            enforcement_artifact_write_conflict([grant], &launcher).is_some(),
            "a grant resolving over the launcher executable must conflict"
        );
    }
}

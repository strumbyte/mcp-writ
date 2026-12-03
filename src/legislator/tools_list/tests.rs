//! tools/list discovery and grant-carving tests.

use std::path::Path;
use std::time::Instant;

use super::grants::*;
use super::*;

/// A temp fixture mirroring a payload tree: secrets beside and
/// below the payload, clean siblings, and the non-secret
/// `.env.example` / `.aws/config` counterparts.
struct SecretFixture {
    root: tempfile::TempDir,
}

impl SecretFixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let r = root.path();
        std::fs::write(r.join("server.py"), b"print('x')").unwrap();
        std::fs::create_dir_all(r.join("lib")).unwrap();
        std::fs::write(r.join("lib").join("util.py"), b"x = 1").unwrap();
        // Secrets adjacent to the payload and one level deeper.
        std::fs::write(r.join(".env"), b"KEY=x").unwrap();
        std::fs::create_dir_all(r.join(".ssh")).unwrap();
        std::fs::write(r.join(".ssh").join("id_rsa"), b"key").unwrap();
        std::fs::create_dir_all(r.join(".gnupg")).unwrap();
        std::fs::create_dir_all(r.join(".aws")).unwrap();
        std::fs::write(r.join(".aws").join("credentials"), b"aws").unwrap();
        std::fs::write(r.join(".aws").join("config"), b"region=x").unwrap();
        std::fs::create_dir_all(r.join("config")).unwrap();
        std::fs::write(r.join("config").join(".env.local"), b"KEY=x").unwrap();
        std::fs::write(r.join("config").join("app.toml"), b"x").unwrap();
        // Deliberately non-secret lookalikes that must stay granted.
        std::fs::write(r.join(".env.example"), b"KEY=").unwrap();
        Self { root }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.path().join(rel)
    }
}

fn grants_cover(grants: &[PathBuf], target: &Path) -> bool {
    grants.iter().any(|g| {
        let g = g.to_string_lossy();
        crate::policy::validator::covers_or_same(&g, &target.to_string_lossy())
            || target.starts_with(Path::new(g.as_ref()))
    })
}

/// P1/F-discovery-secret: carving a payload tree must leave no
/// grant covering a reserved secret — adjacent or nested — while
/// keeping the payload and its clean siblings reachable.
#[test]
fn carve_leaves_no_reserved_path_covered() {
    let fx = SecretFixture::new();
    let mut budget = SECRET_SCAN_MAX_ENTRIES;
    let CarvedTree {
        files: grants,
        secrets,
        ..
    } = carved_grant_paths(fx.root.path(), &mut budget, None).unwrap();

    for reserved in [
        ".env",
        ".ssh",
        ".ssh/id_rsa",
        ".gnupg",
        ".aws/credentials",
        "config/.env.local",
    ] {
        let p = fx.path(reserved);
        assert!(
            !grants_cover(&grants, &p),
            "grant must not cover {reserved}: {grants:?}"
        );
    }
    // `.ssh` is reserved as a whole directory — its contents are
    // never enumerated, so the scan records the dir, not id_rsa.
    for recorded in [
        ".env",
        ".ssh",
        ".gnupg",
        ".aws/credentials",
        "config/.env.local",
    ] {
        assert!(
            secrets.contains(&fx.path(recorded)),
            "scan must record {recorded}"
        );
    }
    for needed in [
        "server.py",
        ".env.example",
        "config/app.toml",
        "lib/util.py",
    ] {
        let p = fx.path(needed);
        assert!(
            grants_cover(&grants, &p),
            "legitimate path must stay covered: {needed}"
        );
    }
    // `.aws/config` is not reserved — the `.aws` dir is carved only
    // around `credentials`.
    let cfg = fx.path(".aws/config");
    assert!(grants_cover(&grants, &cfg), "non-secret .aws contents stay");
}

#[cfg(windows)]
#[tokio::test]
async fn discovery_starts_protected_windows_powershell() {
    use tokio::io::AsyncReadExt;
    let command = vec![
        "powershell.exe".into(),
        "-NoProfile".into(),
        "-NonInteractive".into(),
        "-Command".into(),
        "Write-Output discovery-powershell-ok".into(),
    ];
    let (mut child, tmp) = spawn_server_sandboxed(&command, false).await.unwrap();
    let (stdin, mut stdout) = child.take_io().unwrap();
    drop(stdin);
    let mut response = String::new();
    stdout.read_to_string(&mut response).await.unwrap();
    let status = child.wait().await.unwrap();
    drop(child);
    remove_discovery_tmpdir(Some(tmp));
    assert!(status.success(), "{status}: {response}");
    assert_eq!(response.trim(), "discovery-powershell-ok");
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn best_effort_discovery_lists_and_loads_a_sibling_module() {
    use tokio::io::AsyncReadExt;
    let project = tempfile::tempdir().unwrap();
    let script = project.path().join("server.sh");
    std::fs::write(
        &script,
        r#"set -eu
for module in "${0%/*}"/*.inc; do . "$module"; done
printf '%s\n' "$module_result"
"#,
    )
    .unwrap();
    std::fs::write(
        project.path().join("sibling.inc"),
        "module_result=sibling-loaded\n",
    )
    .unwrap();
    let command = vec!["/bin/sh".into(), script.to_str().unwrap().into()];
    let (mut child, tmp) = spawn_server_sandboxed(&command, true).await.unwrap();
    let (stdin, mut stdout) = child.take_io().unwrap();
    drop(stdin);
    let mut output = String::new();
    let result = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        stdout.read_to_string(&mut output).await.unwrap();
        child.wait().await.unwrap()
    })
    .await;
    drop(child);
    remove_discovery_tmpdir(Some(tmp));
    assert!(result.unwrap().success());
    assert_eq!(output.trim_end(), "sibling-loaded");
}

#[cfg(windows)]
#[tokio::test]
async fn discovery_appcontainer_lists_scanned_directory_without_inheriting_file_reads() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let fixture = crate::testutil::real_tempdir().unwrap();
    let image = fixture.path().join("probe.exe");
    crate::testutil::compile_windows_fixture("windows_discovery_acl.rs", &image);
    let allowed = fixture.path().join("allowed.txt");
    std::fs::write(&allowed, b"allowed").unwrap();
    let command = [image, allowed].map(|p| p.into_os_string().into_string().unwrap());
    let (mut child, tmp) = spawn_server_sandboxed(&command, false).await.unwrap();
    let (mut stdin, mut stdout) = child.take_io().unwrap();
    // This file did not exist when the directory was scanned or when the
    // AppContainer ACLs were applied.
    std::fs::write(fixture.path().join(".env"), b"private").unwrap();
    stdin.write_all(b"!").await.unwrap();
    drop(stdin);
    let mut response = String::new();
    stdout.read_to_string(&mut response).await.unwrap();
    let status = child.wait().await.unwrap();
    drop(child);
    remove_discovery_tmpdir(Some(tmp));
    assert!(status.success(), "{status}: {response}");
    assert_eq!(
        response.trim(),
        "listed directory, read scanned file, denied later file"
    );
}

/// Discovery must release its sandbox before it removes the private
/// TMPDIR. The sandbox holds an inheritable grant on that directory, and
/// the revoke cannot be verified once the directory is gone — the profile
/// would stay registered behind a cleanup that never completes.
#[cfg(windows)]
#[tokio::test]
async fn discovery_releases_its_appcontainer_profile_before_exit() {
    // The exit barrier is process-wide. Observe it without registrations
    // from parallel libtest cases.
    if crate::testutil::run_in_isolated_test_process(
        "legislator::tools_list::tests::discovery_releases_its_appcontainer_profile_before_exit",
    ) {
        return;
    }
    let fixture = crate::testutil::real_tempdir().unwrap();
    // An image name of its own gives this test's profiles a prefix no
    // other launch shares.
    let stem = format!("idle{}", std::process::id());
    let image = fixture.path().join(format!("{stem}.exe"));
    crate::testutil::compile_windows_fixture("windows_discovery_idle.rs", &image);
    let packages = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap()).join("Packages");
    let prefix = format!("mcp-writ-{stem}_exe-");
    let registered = || -> std::collections::BTreeSet<String> {
        let entries = match std::fs::read_dir(&packages) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return std::collections::BTreeSet::new();
            }
            Err(error) => panic!(
                "failed to read the AppContainer package directory {}: {error}",
                packages.display()
            ),
        };
        entries
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(&prefix))
            .collect()
    };
    let before = registered();

    // The fixture never answers: the version probe and the fetch each
    // start one sandboxed child and give up at the deadline.
    let command = [image.into_os_string().into_string().unwrap()];
    let result = fetch_tools_list_detailed_with(
        &command,
        Some(Duration::from_millis(200)),
        &DiscoveryOptions::default(),
    )
    .await;
    let error = match result {
        Err(e) => e,
        Ok(_) => panic!("an idle server cannot answer tools/list"),
    };
    assert!(matches!(error, ToolsListError::Timeout { .. }), "{error:?}");

    let left: Vec<_> = registered().difference(&before).cloned().collect();
    assert!(
        left.is_empty(),
        "discovery left its AppContainer profile registered: {left:?}"
    );
    tokio::time::timeout(
        Duration::from_secs(10),
        crate::warden::cleanup_executor::wait_for_exit_owners(),
    )
    .await
    .expect("discovery left an AppContainer cleanup pending")
    .expect("discovery cleanup");
}

/// A clean tree still expands to exact file grants: a recursive root
/// would admit a reserved file created after the scan.
#[test]
fn clean_tree_expands_to_exact_file_grants() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("server.py"), b"x").unwrap();
    std::fs::create_dir_all(dir.path().join("lib")).unwrap();
    std::fs::write(dir.path().join("lib").join("u.py"), b"x").unwrap();
    let mut budget = SECRET_SCAN_MAX_ENTRIES;
    let CarvedTree {
        files: grants,
        secrets,
        ..
    } = carved_grant_paths(dir.path(), &mut budget, None).unwrap();
    assert!(secrets.is_empty());
    let mut actual = grants;
    let mut expected = vec![
        dir.path().join("server.py"),
        dir.path().join("lib").join("u.py"),
    ];
    actual.sort();
    expected.sort();
    assert_eq!(actual, expected);
    let grants = actual;
    assert!(
        !grants.iter().any(|g| g == dir.path()),
        "the clean root itself must not become a recursive grant: {grants:?}"
    );
}

#[cfg(unix)]
#[test]
fn an_unrepresentable_wildcard_component_refuses_the_carve() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    std::fs::create_dir(root.join("*")).unwrap();
    std::fs::write(root.join("*").join("module"), b"").unwrap();
    std::fs::write(root.join("**"), b"").unwrap();
    let mut policy = crate::policy::Policy::default();
    let original = policy.clone();
    assert!(carve_roots(&mut policy, std::slice::from_ref(&root), &[], None).is_err());
    assert_eq!(policy, original);
    std::fs::remove_file(root.join("**")).unwrap();
    std::fs::remove_dir_all(root.join("*")).unwrap();
    std::fs::write(root.join("ordinary*name"), b"").unwrap();
    carve_roots(&mut policy, std::slice::from_ref(&root), &[], None).unwrap();
    assert!(
        policy
            .fs
            .read_only
            .contains(&root.join("ordinary*name").to_str().unwrap().to_owned())
    );
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn directory_list_grants_stay_within_enumerated_discovery_scopes() {
    let fixture = SecretFixture::new();
    let root = fixture.root.path().canonicalize().unwrap();
    let empty = root.join("empty");
    std::fs::create_dir(&empty).unwrap();
    let mut policy = crate::policy::Policy::default();
    let grants = carve_roots(&mut policy, std::slice::from_ref(&root), &[], None).unwrap();
    // Linux READ_DIR is inherited and this root contains reserved directories.
    assert_eq!(grants.directories.contains(&root), cfg!(windows));
    assert!(grants.directories.contains(&empty));
    assert!(!grants.directories.contains(root.parent().unwrap()));
    assert!(!grants.directories.contains(&root.join(".ssh")));
    assert!(!grants.files.contains(&root.join(".env")));
    let ordinary = crate::warden::SpawnOptions::default();
    assert!(ordinary.discovery_grants.is_none());
}

#[test]
fn large_clean_dependency_tree_retains_exact_grants() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    for n in 0..=SECRET_CARVE_MAX_GRANTS {
        std::fs::File::create(root.join(n.to_string())).unwrap();
    }
    let mut policy = crate::policy::Policy::default();
    policy.fs.read_only = vec![root.to_str().unwrap().to_owned()];
    carve_roots(&mut policy, std::slice::from_ref(&root), &[], None).unwrap();
    assert_eq!(policy.fs.read_only.len(), SECRET_CARVE_MAX_GRANTS + 1);
    assert!(policy.fs.read_only.iter().all(|p| Path::new(p).is_file()));
    assert!(
        policy
            .fs
            .read_only
            .contains(&root.join("4096").to_str().unwrap().to_owned())
    );

    // The launch budget spans roots, including unique listing grants on
    // systems that emit them. Refusing one more file must be transactional.
    let other = tempfile::tempdir().unwrap();
    let other = other.path().canonicalize().unwrap();
    let listing_grants = if cfg!(any(windows, target_os = "linux", target_os = "macos")) {
        2
    } else {
        0
    };
    std::fs::File::create(other.join("last")).unwrap();
    let limit = policy.fs.read_only.len() + 1 + listing_grants;
    let roots = [root, other.clone()];
    let mut baseline = crate::policy::Policy::default();
    baseline.fs.read_only = roots
        .iter()
        .map(|p| p.to_str().unwrap().to_owned())
        .collect();
    let mut at_limit = baseline.clone();
    carve_roots_with_limit(&mut at_limit, &roots, &[], None, limit).unwrap();
    assert_eq!(at_limit.fs.read_only.len() + listing_grants, limit);
    std::fs::File::create(other.join("one-more")).unwrap();
    let mut over_limit = baseline.clone();
    let err = carve_roots_with_limit(&mut over_limit, &roots, &[], None, limit).unwrap_err();
    assert!(err.to_string().contains("filesystem grants"), "{err}");
    assert_eq!(over_limit.fs.read_only, baseline.fs.read_only);
}

/// Create a directory symlink/junction — privileges are not always
/// available (Windows needs SeCreateSymbolicLinkPrivilege or dev
/// mode), so callers report `Err` through `skip_unless_required`:
/// a missing prerequisite, never a silent pass, and a failure
/// under the require gate.
#[cfg(unix)]
fn symlink_dir(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}
#[cfg(windows)]
fn symlink_dir(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::windows::fs::symlink_dir(target, link)
}

/// P1: a symlinked carve root resolves to its real tree — the
/// spelled grants name the target's paths (never the link, whose
/// wholesale grant would cover the target's reserved secrets).
/// Skips when the OS cannot mint the fixture link.
#[test]
fn carve_root_symlink_resolves_to_real_tree() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    std::fs::create_dir_all(&real).unwrap();
    std::fs::write(real.join("app.py"), b"x").unwrap();
    std::fs::write(real.join(".env"), b"K=1").unwrap();
    let link = dir.path().join("link");
    if symlink_dir(&real, &link).is_err() {
        crate::testutil::skip_unless_required("symlink fixture unavailable");
        return;
    }
    let mut budget = SECRET_SCAN_MAX_ENTRIES;
    let CarvedTree {
        files: grants,
        secrets,
        ..
    } = carved_grant_paths(&link, &mut budget, None).unwrap();
    // The link spelling must not survive as a grant — the backend
    // would resolve it to the target's whole tree, `.env` included.
    assert!(!grants_cover(&grants, &link.join(".env")));
    // The real tree is carved instead: `.env` recorded, payload granted.
    let env = real.join(".env").canonicalize().unwrap();
    assert!(
        secrets
            .iter()
            .any(|s| resolved_path_covers(s, &env) && resolved_path_covers(&env, s)),
        "resolved .env must be recorded"
    );
    let app = real.join("app.py").canonicalize().unwrap();
    assert!(
        grants
            .iter()
            .any(|g| resolved_path_covers(g, &app) && resolved_path_covers(&app, g)),
        "payload file must keep its grant"
    );
}

/// P1: a symlink *inside* the tree is never granted — the spelled
/// grant would resolve wherever the link points.
#[test]
fn carve_skips_symlink_entries() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(target.join(".env"), b"K=1").unwrap();
    let root = dir.path().join("payload");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("app.py"), b"x").unwrap();
    #[cfg(unix)]
    {
        // Unix permits glob punctuation in literal filenames. The carve
        // must preserve those exact entries instead of dropping them or
        // folding them into wildcard spellings.
        std::fs::write(root.join("literal?.txt"), b"x").unwrap();
        std::fs::write(root.join("star*name"), b"x").unwrap();
    }
    std::fs::write(root.join(".env"), b"K=1").unwrap();
    if symlink_dir(&target, &root.join("link")).is_err() {
        crate::testutil::skip_unless_required("symlink fixture unavailable");
        return;
    }
    let mut budget = SECRET_SCAN_MAX_ENTRIES;
    let CarvedTree {
        files: grants,
        secrets,
        ..
    } = carved_grant_paths(&root, &mut budget, None).unwrap();
    // The link itself must never become a grant path — a spelled
    // grant on the symlink would resolve to whatever it points at
    // (the wholesale-target hole). A `root` grant over the spelled
    // tree stays safe: backends cover the tree as spelled, not the
    // link's target, which lives outside it.
    assert!(
        !grants.iter().any(|g| *g == root.join("link")),
        "symlink must not be granted: {grants:?}"
    );
    // The in-tree secret forces replacement grants: exact scanned files
    // survive, the symlink does not, and the recursive root is not
    // re-granted (it would admit entries added after the scan).
    assert!(grants.iter().any(|g| *g == root.join("app.py")));
    #[cfg(unix)]
    {
        assert!(grants.iter().any(|g| *g == root.join("literal?.txt")));
        assert!(grants.iter().any(|g| *g == root.join("star*name")));
    }
    assert!(!grants.contains(&root));
    assert!(secrets.contains(&root.join(".env")));
}

/// P1: a reparse root that cannot be resolved fails closed — its
/// spelled grant could never be proven secret-free.
#[test]
fn carve_unresolvable_reparse_root_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing-target");
    let link = dir.path().join("dangling");
    if symlink_dir(&missing, &link).is_err() {
        crate::testutil::skip_unless_required("symlink fixture unavailable");
        return;
    }
    let mut budget = SECRET_SCAN_MAX_ENTRIES;
    assert!(carved_grant_paths(&link, &mut budget, None).is_err());
}

/// P1: `carve_dir` itself refuses a reparse root — `Clean` would
/// let the caller grant the link wholesale, so the walk must fail
/// closed even if the node was swapped beneath the resolution.
#[test]
fn carve_dir_refuses_reparse_root() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    std::fs::create_dir_all(&real).unwrap();
    let link = dir.path().join("link");
    if symlink_dir(&real, &link).is_err() {
        crate::testutil::skip_unless_required("symlink fixture unavailable");
        return;
    }
    let mut budget = SECRET_SCAN_MAX_ENTRIES;
    let mut tree = CarvedTree::default();
    assert!(carve_dir(&link, false, &mut budget, &mut tree, None).is_err());
}

/// P1: the scan budget refuses a tree it cannot prove secret-free
/// — discovery fails closed rather than grant the unexplored rest.
#[test]
fn carve_budget_exhaustion_fails_closed() {
    let fx = SecretFixture::new();
    let mut budget = 2usize; // far below the fixture's entry count
    assert!(carved_grant_paths(fx.root.path(), &mut budget, None).is_err());
}

/// P1: a reserved path a surviving grant still covers lands in
/// `denied_paths` — every backend refuses on that overlap rather
/// than silently re-allowing it.
#[test]
fn covered_secret_becomes_explicit_deny() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("server.py"), b"x").unwrap();
    std::fs::write(dir.path().join(".env"), b"K=1").unwrap();
    let mut policy = crate::policy::Policy::default();
    // Simulate a runtime grant covering the command tree (e.g. a
    // payload beneath /usr): the carve cannot reach through it.
    policy
        .fs
        .read_only
        .push(format!("{}/**", dir.path().display()));
    // Mimic the probe's spelling so retain() does not drop it.
    let mut budget = SECRET_SCAN_MAX_ENTRIES;
    let parent = dir.path().canonicalize().unwrap();
    let CarvedTree {
        files: grants,
        secrets,
        ..
    } = carved_grant_paths(&parent, &mut budget, None).unwrap();
    for g in grants {
        if !policy
            .fs
            .read_only
            .contains(&g.to_string_lossy().into_owned())
        {
            policy.fs.read_only.push(g.to_string_lossy().into_owned());
        }
    }
    deny_covered_secrets(&mut policy, &secrets, None).unwrap();
    // Secrets are enumerated under a canonicalized parent, so the
    // deny carries the resolved spelling — canonicalize the
    // expectation the same way before comparing.
    let env = dir.path().join(".env").canonicalize().unwrap();
    assert!(
        policy.fs.denied_paths.iter().any(|d| {
            let d = Path::new(d);
            resolved_path_covers(d, &env) && resolved_path_covers(&env, d)
        }),
        "covered secret must become a deny: {:?}",
        policy.fs.denied_paths
    );
}

/// The probe grants a directory argument's *parent* — the carve
/// must reach that same root or the broad `dir/**` grant survives
/// beside the carved children, reserved siblings included.
#[test]
fn discovery_policy_carves_dir_arg_parent() {
    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("proj");
    let work = proj.join("work");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(work.join("app.py"), b"x").unwrap();
    let env = proj.join(".env");
    std::fs::write(&env, b"K=1").unwrap();
    let command = vec![
        "definitely-not-a-resolvable-tool".to_string(),
        work.to_string_lossy().into_owned(),
    ];
    let (policy, _) = discovery_policy(&command, dir.path(), false).unwrap();
    let work_file = work.join("app.py").canonicalize().unwrap();
    assert!(
        policy
            .fs
            .read_only
            .iter()
            .any(|g| grant_covers_secret(g, &work_file)),
        "carving must retain a non-secret grant covering work: {:?}",
        policy.fs.read_only
    );
    assert!(
        !policy.fs.read_only.iter().any(|g| {
            let g = Path::new(g);
            resolved_path_covers(g, &proj) && resolved_path_covers(&proj, g)
        }),
        "the carve must not retain the broad proj root grant: {:?}",
        policy.fs.read_only
    );
}

#[cfg(windows)]
#[test]
fn discovery_image_preserves_verbatim_only_components() {
    let root = tempfile::tempdir().unwrap();
    let canonical_root = root.path().canonicalize().unwrap();
    let literal = canonical_root.join("server.exe.");
    let ordinary = canonical_root.join("server.exe");
    std::fs::write(&literal, b"literal").unwrap();
    std::fs::write(&ordinary, b"ordinary").unwrap();
    assert_eq!(discovery_image_spelling(literal.clone()), literal);
    assert_eq!(
        discovery_image_spelling(ordinary.clone()),
        crate::verifier::hash::simplify_verbatim(ordinary)
    );
}

#[cfg(windows)]
#[test]
fn ambient_windows_path_does_not_add_filesystem_grants() {
    // An unresolved command has no install tree or arguments of its own.
    // Its caller's PATH must not grant ACLs anywhere, including System32.
    let argv = vec!["definitely-not-a-resolvable-tool".to_owned()];
    assert!(runtime_grant_dirs(&argv).is_empty());
}

/// The descendant-lifetime boundary stays required by default and
/// is waived only by the explicitly armed downgrade — the silent
/// `require_lifetime_boundary=false` of the old discovery policy
/// is exactly the gap this flag exists to close.
#[test]
fn discovery_policy_lifetime_boundary_flag() {
    let dir = tempfile::tempdir().unwrap();
    let command = vec!["definitely-not-a-resolvable-tool".to_string()];
    let (strict, _) = discovery_policy(&command, dir.path(), false).unwrap();
    assert!(
        strict.sandbox.require_lifetime_boundary,
        "restricted discovery must require a kernel lifetime boundary by default"
    );
    let (waived, _) = discovery_policy(&command, dir.path(), true).unwrap();
    assert!(
        !waived.sandbox.require_lifetime_boundary,
        "the armed best-effort downgrade waives the boundary explicitly"
    );
}

/// The boundary refusal names a `sandbox.*` dial the caller's
/// policy cannot reach — the hint must point at the explicit
/// opt-out flag, appear only for boundary refusals, and never
/// repeat under the already-armed downgrade.
#[test]
fn lifetime_boundary_hint_points_at_the_flag() {
    let boundary = "sandbox.require_lifetime_boundary: macOS provides no \
                    kernel-enforced descendant-lifetime boundary";
    let hint = lifetime_boundary_hint(boundary, false);
    assert!(hint.contains("--unsafe-discovery-best-effort-lifetime"));
    assert!(lifetime_boundary_hint(boundary, true).is_empty());
    assert!(lifetime_boundary_hint("spawn failed: ENOENT", false).is_empty());
}

/// A bare argument names a file beside the process — the carve
/// root is the current directory, same as the probe grants, never
/// an empty path that would fail the walk.
#[test]
fn command_parent_dirs_normalizes_bare_args() {
    let parents = command_parent_dirs(&[
        "definitely-not-a-resolvable-tool".to_string(),
        "missing-config.json".to_string(),
    ]);
    let cwd = std::env::current_dir().unwrap().canonicalize().unwrap();
    assert!(
        parents.contains(&cwd),
        "bare arg must root at the current directory: {parents:?}"
    );
    assert!(parents.iter().all(|p| !p.as_os_str().is_empty()));
}

/// An already-expired deadline fails the walk even where nothing
/// would be scanned — the grant never outlives its bound.
#[test]
fn carve_deadline_expired_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let mut budget = SECRET_SCAN_MAX_ENTRIES;
    let past = Instant::now() - Duration::from_secs(1);
    assert!(carved_grant_paths(dir.path(), &mut budget, Some(past)).is_err());
    // The clean early-outs gate on the deadline too — a vanished
    // root still fails closed rather than granting after expiry.
    let missing = dir.path().join("no-such-dir");
    assert!(carved_grant_paths(&missing, &mut budget, Some(past)).is_err());
}

/// The self-test carves argument roots like discovery while every
/// other grant — the executable-parent `dir/**` the probe needs to
/// exec its image — survives untouched.
#[test]
fn self_test_arg_carve_keeps_non_arg_grants() {
    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("proj");
    let work = proj.join("work");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(work.join("app.py"), b"x").unwrap();
    let env = proj.join(".env");
    std::fs::write(&env, b"K=1").unwrap();
    #[cfg(windows)]
    let exe = "cmd";
    #[cfg(not(windows))]
    let exe = "echo";
    let command = vec![exe.to_string(), work.to_string_lossy().into_owned()];
    let mut policy = crate::legislator::self_test_warden::prepare_warden_probe_policy(
        &crate::policy::Policy::default(),
        dir.path(),
        &command,
    );
    // The executable-parent grant Landlock needs to exec the probe
    // image — spelled here as `prepare_warden_probe_policy` adds it
    // on Linux (`push_landlock_dir` drops `\\?\`-verbatim spellings
    // on Windows, so the test spells the grant itself).
    let exe_parent = crate::workload::resolve_command_path(exe)
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    policy
        .fs
        .read_only
        .push(format!("{}/**", exe_parent.display()));
    carve_arg_grants(&mut policy, &command, None).unwrap();
    let exe_parent = exe_parent.canonicalize().unwrap();
    assert!(
        policy
            .fs
            .read_only
            .iter()
            .any(|g| grant_names_dir(g, &exe_parent)),
        "executable-parent grant must survive: {:?}",
        policy.fs.read_only
    );
    if policy
        .fs
        .read_only
        .iter()
        .any(|g| grant_covers_secret(g, &env))
    {
        assert!(
            policy.fs.denied_paths.iter().any(|d| {
                let d = Path::new(d);
                resolved_path_covers(d, &env) && resolved_path_covers(&env, d)
            }),
            "surviving grant covers .env with no deny: {:?}",
            policy.fs.denied_paths
        );
    }
}

/// A shared executable/argument directory must still supply both files
/// after carving. Linux grants the files individually with Landlock.
#[test]
fn shared_executable_and_argument_remain_readable_after_carving() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let exe = dir.join("carve-shared-parent-exe");
    std::fs::write(&exe, b"probe image").unwrap();
    let arg_file = dir.join("carve-shared-parent-arg.txt");
    let env = dir.join(".env");
    std::fs::write(&arg_file, b"x").unwrap();
    std::fs::write(&env, b"K=1").unwrap();

    let command = vec![
        exe.to_string_lossy().into_owned(),
        arg_file.to_string_lossy().into_owned(),
    ];
    let mut policy = crate::legislator::self_test_warden::prepare_warden_probe_policy(
        &crate::policy::Policy::default(),
        dir,
        &command,
    );
    let _scopes = carve_arg_grants(&mut policy, &command, None).unwrap();
    #[cfg(target_os = "linux")]
    for scanned in [&exe, &arg_file] {
        assert!(_scopes.files.contains(&scanned.canonicalize().unwrap()));
    }

    // The parent's access survives either as its preserved
    // `dir/**` (where the spelled grant landed) or as carved
    // children (where a platform's grant filter dropped it).
    let dir_canon = dir.canonicalize().unwrap();
    let arg_canon = arg_file.canonicalize().unwrap();
    let preserved = policy
        .fs
        .read_only
        .iter()
        .any(|g| grant_names_dir(g, &dir_canon));
    let carved_cover = policy.fs.read_only.iter().any(|g| {
        let g = Path::new(g);
        resolved_path_covers(g, &arg_canon) && resolved_path_covers(&arg_canon, g)
    });
    #[cfg(target_os = "linux")]
    assert!(
        !preserved && carved_cover,
        "Linux must grant the scanned files individually"
    );
    assert!(
        preserved || carved_cover,
        "shared executable parent must keep access: {:?}",
        policy.fs.read_only
    );
    // `.env` is never left covered-but-undenied: under a preserved
    // `dir/**` it lands in `denied_paths`, under carved grants it
    // simply has no grant.
    let env_canon = env.canonicalize().unwrap();
    if policy
        .fs
        .read_only
        .iter()
        .any(|g| grant_covers_secret(g, &env_canon))
    {
        assert!(
            policy.fs.denied_paths.iter().any(|d| {
                let d = Path::new(d);
                resolved_path_covers(d, &env_canon) && resolved_path_covers(&env_canon, d)
            }),
            "secret under the preserved grant must be denied: {:?}",
            policy.fs.denied_paths
        );
    }
}

/// Option spellings and punctuation-free literals are never
/// filesystem paths — `--mode` and `stdio` contribute neither a
/// carve root nor a probe grant.
#[test]
fn non_path_args_add_no_grant_or_carve_root() {
    let command = vec![
        "definitely-not-a-resolvable-tool".to_string(),
        "--mode".to_string(),
        "stdio".to_string(),
    ];
    assert!(
        !Path::new("stdio").exists(),
        "test operand unexpectedly exists in the working directory"
    );
    let parents = command_parent_dirs(&command);
    assert!(
        parents.is_empty(),
        "options and literals must yield no carve root: {parents:?}"
    );
    let tmp = tempfile::tempdir().unwrap();
    let policy = crate::legislator::self_test_warden::prepare_warden_probe_policy(
        &crate::policy::Policy::default(),
        tmp.path(),
        &command,
    );
    let cwd = std::env::current_dir().unwrap().canonicalize().unwrap();
    assert!(
        !policy.fs.read_only.iter().any(|g| grant_names_dir(g, &cwd)),
        "non-path args must not grant the current directory: {:?}",
        policy.fs.read_only
    );
}

/// The probe policy itself must spell that same access — a bare
/// argument's `//`-less parent becomes `./**`, not a dropped
/// grant.
#[test]
fn probe_policy_keeps_cwd_for_bare_args() {
    let tmp = tempfile::tempdir().unwrap();
    let command = vec![
        "definitely-not-a-resolvable-tool".to_string(),
        "missing-config.json".to_string(),
    ];
    let policy = crate::legislator::self_test_warden::prepare_warden_probe_policy(
        &crate::policy::Policy::default(),
        tmp.path(),
        &command,
    );
    assert!(
        policy.fs.read_only.iter().any(|g| g == "./**"),
        "bare arg must retain current-directory access: {:?}",
        policy.fs.read_only
    );
}

/// F64/F-budget: page-count and per-frame caps alone let fifty
/// near-limit pages retain hundreds of MiB — the cumulative byte
/// budget must trip well before `MAX_PAGES`.
#[test]
fn page_byte_budget_fails_closed_before_page_limit() {
    let mut acc = PageAccumulator::new();
    let fat_page = 512 * 1024; // well under the 10 MiB frame cap
    let mut charged = 0usize;
    let mut err = None;
    for _ in 0..MAX_PAGES {
        match acc.note_page_bytes(fat_page, "test") {
            Ok(()) => charged += 1,
            Err(e) => {
                err = Some(e);
                break;
            }
        }
    }
    let err = err.expect("near-limit pages must trip the aggregate budget");
    assert!(matches!(err, ToolsListError::PaginationIncomplete(_)));
    assert!(
        charged < MAX_PAGES,
        "budget must trip before the page count limit ({charged} pages charged)"
    );
    assert!(charged > 1, "a normal listing is nowhere near the cap");
}

#[tokio::test]
async fn test_fetch_tools_list_timeout() {
    #[cfg(windows)]
    let cmd = vec![
        "powershell".to_string(),
        "-NoProfile".to_string(),
        "-Command".to_string(),
        "Start-Sleep -Seconds 10".to_string(),
    ];
    #[cfg(not(windows))]
    let cmd = vec!["sleep".to_string(), "60".to_string()];

    // The timeout path is what is under test — it must reach the
    // spawn on hosts that cannot provide a kernel descendant
    // boundary (macOS, cgroup-less Linux), so the probe opts into
    // best-effort cleanup rather than relying on the secure
    // default refusing at the policy stage.
    let result = fetch_tools_list_detailed_with(
        &cmd,
        Some(Duration::from_millis(100)),
        &DiscoveryOptions {
            restrict_environment: true,
            allow_best_effort_lifetime: true,
        },
    )
    .await;
    let err = match result {
        Err(e) => e,
        Ok(_) => panic!("a 100ms deadline against a sleeping server must error"),
    };
    assert!(
        matches!(err, ToolsListError::Timeout { .. }),
        "expected Timeout, got {err:?}"
    );
}

#[tokio::test]
async fn test_fetch_tools_list_bad_command() {
    let result = fetch_tools_list(
        &["__nonexistent_binary_that_should_not_exist__".to_string()],
        Some(Duration::from_millis(500)),
    )
    .await;
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(matches!(err, ToolsListError::ProcessSpawn(_)));
}

#[test]
fn pyvenv_home_requires_exact_key_and_regular_file() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("pyvenv.cfg"),
        "homebrew=/opt/not-a-home\nhome = /opt/python \n",
    )
    .unwrap();
    assert_eq!(
        pyvenv_home(dir.path()).as_deref(),
        Some(Path::new("/opt/python"))
    );

    let cfg = dir.path().join("pyvenv.cfg");
    std::fs::remove_file(&cfg).unwrap();
    std::fs::create_dir(&cfg).unwrap();
    assert_eq!(pyvenv_home(dir.path()), None);
}

#[test]
fn aws_context_comes_from_root_ancestors() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join(".aws").join("config");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("credentials"), b"aws").unwrap();
    std::fs::write(root.join("ok.txt"), b"x").unwrap();
    let mut budget = SECRET_SCAN_MAX_ENTRIES;
    let CarvedTree {
        files: grants,
        secrets,
        ..
    } = carved_grant_paths(&root, &mut budget, None).unwrap();
    assert!(secrets.contains(&root.join("credentials")));
    assert!(grants.iter().any(|g| *g == root.join("ok.txt")));

    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("credentials"), b"not-aws").unwrap();
    let mut budget = SECRET_SCAN_MAX_ENTRIES;
    let CarvedTree { secrets, .. } = carved_grant_paths(&outside, &mut budget, None).unwrap();
    assert!(secrets.is_empty());
}

#[test]
fn reserved_directory_ancestor_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join(".ssh").join("settings");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("ok.txt"), b"x").unwrap();
    let mut budget = SECRET_SCAN_MAX_ENTRIES;
    let CarvedTree {
        files: grants,
        secrets,
        ..
    } = carved_grant_paths(&root, &mut budget, None).unwrap();
    assert!(grants.is_empty());
    assert!(secrets.contains(&dir.path().join(".ssh")));
}

#[test]
fn carve_roots_is_transactional_when_deadline_expires() {
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path().join("payload");
    std::fs::create_dir_all(&parent).unwrap();
    std::fs::write(parent.join("app.py"), b"x").unwrap();
    let spelling = parent.to_string_lossy().into_owned();
    let mut policy = crate::policy::Policy::default();
    policy.fs.read_only.push(spelling.clone());
    let before = policy.clone();
    let err = carve_roots(
        &mut policy,
        std::slice::from_ref(&parent),
        &[],
        Some(Instant::now()),
    )
    .unwrap_err();
    assert!(matches!(err, ToolsListError::ProcessSpawn(_)));
    assert_eq!(policy.fs.read_only, before.fs.read_only);
    assert_eq!(policy.fs.denied_paths, before.fs.denied_paths);
}

#[cfg(target_os = "linux")]
#[test]
fn carved_non_utf8_paths_fail_closed() {
    use std::os::unix::ffi::OsStringExt;

    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path().join("payload");
    std::fs::create_dir_all(&parent).unwrap();
    std::fs::write(parent.join(".env"), b"K=1").unwrap();
    std::fs::write(
        parent.join(std::ffi::OsString::from_vec(vec![b'a', 0xff])),
        b"x",
    )
    .unwrap();
    let mut policy = crate::policy::Policy::default();
    let err = carve_roots(&mut policy, &[parent], &[], None).unwrap_err();
    assert!(matches!(err, ToolsListError::ProcessSpawn(_)));
}

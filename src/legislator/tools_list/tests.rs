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
    if crate::testutil::run_in_isolated_test_process_with_env(
        "legislator::tools_list::tests::discovery_starts_protected_windows_powershell",
        &[("MCP_WRIT_WINDOWS_LPAC", std::ffi::OsStr::new("0"))],
    ) {
        return;
    }
    use tokio::io::AsyncReadExt;
    let command = vec![
        "powershell.exe".into(),
        "-NoProfile".into(),
        "-NonInteractive".into(),
        "-Command".into(),
        // Windows PowerShell stops looking for its own cmdlets when the module
        // path holds a module the AppContainer cannot read, and hosts such as
        // hosted CI images install some. Search only the ones it ships with.
        r#"$env:PSModulePath = "$PSHOME\Modules"; Write-Output discovery-powershell-ok"#.into(),
    ];
    let (mut child, tmp) = spawn_server_sandboxed(&command, false).await.unwrap();
    let (stdin, mut stdout) = child.take_io().unwrap();
    drop(stdin);
    let mut response = String::new();
    stdout.read_to_string(&mut response).await.unwrap();
    let status = child.wait().await.unwrap();
    drop(child);
    // The isolated test process exits as soon as this test returns. Drain the
    // drop-time owner while the private TMPDIR still exists; grant revocation
    // cannot be verified after that directory is gone.
    let cleanup_drain = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        crate::warden::cleanup_executor::wait_for_exit_owners(),
    )
    .await;
    assert!(
        matches!(&cleanup_drain, Ok(Ok(()))),
        "Windows sandbox cleanup did not finish: {cleanup_drain:?}"
    );
    drop(tmp);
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
    drop(tmp);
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
    drop(tmp);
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
    let file_count = if cfg!(target_os = "macos") {
        64
    } else {
        SECRET_CARVE_MAX_GRANTS + 1
    };
    for n in 0..file_count {
        std::fs::File::create(root.join(n.to_string())).unwrap();
    }
    // Exactness is the contract while the tree fits the budget — spell
    // one well past it so no platform's count pressure applies. The
    // smaller macOS fixture keeps this count assertion out of the separate
    // SBPL byte-pressure pass.
    let generous = SECRET_CARVE_MAX_GRANTS + 100;
    let mut policy = crate::policy::Policy::default();
    policy.fs.read_only = vec![root.to_str().unwrap().to_owned()];
    carve_roots_with_limit(
        &mut policy,
        std::slice::from_ref(&root),
        &[],
        None,
        generous,
    )
    .unwrap();
    assert_eq!(policy.fs.read_only.len(), file_count);
    assert!(policy.fs.read_only.iter().all(|p| Path::new(p).is_file()));
    assert!(
        policy.fs.read_only.contains(
            &root
                .join((file_count - 1).to_string())
                .to_str()
                .unwrap()
                .to_owned()
        )
    );

    // The launch budget spans roots, including unique listing grants on
    // systems that emit them. A clean tree at exactly its cost still
    // collapses nothing — pressure starts one grant past the budget.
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
}

/// The budget refusal is what an uncollapsible tree produces: a reserved
/// name at the root seals every recursive spelling, the exact carve
/// cannot shrink, and crossing the budget must refuse transactionally —
/// the half-planned policy is never reusable by a retry.
#[test]
fn over_budget_uncollapsible_tree_refuses_transactionally() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    // `.env` at the root seals the only directory the flat files could
    // ever collapse into — nothing in this tree is collapsible.
    std::fs::write(root.join(".env"), b"K=1").unwrap();
    for n in 0..8 {
        std::fs::File::create(root.join(format!("module_{n}"))).unwrap();
    }
    let listing_grants = if cfg!(any(windows, target_os = "macos")) {
        1
    } else {
        0
    };
    // Exact cost: 8 files + the root's own listing grant where the backend
    // emits one. Linux suppresses that listing because the reserved `.env`
    // ancestor must never become listable through the carve.
    let full_cost = 8 + listing_grants;
    let mut fits = crate::policy::Policy::default();
    fits.fs.read_only = vec![root.to_str().unwrap().to_owned()];
    carve_roots_with_limit(&mut fits, std::slice::from_ref(&root), &[], None, full_cost).unwrap();
    assert!(
        fits.fs
            .read_only
            .contains(&root.join("module_0").to_str().unwrap().to_owned()),
        "an exact carve within budget keeps its files: {:?}",
        fits.fs.read_only
    );
    let mut over = crate::policy::Policy::default();
    over.fs.read_only = vec![root.to_str().unwrap().to_owned()];
    let err = carve_roots_with_limit(
        &mut over,
        std::slice::from_ref(&root),
        &[],
        None,
        full_cost - 1,
    )
    .unwrap_err();
    assert!(err.to_string().contains("filesystem grants"), "{err}");
    assert_eq!(over.fs.read_only, vec![root.to_str().unwrap().to_owned()]);
}

/// Budget pressure collapses a large secret-free tree into one recursive
/// grant instead of thousands of literals — the only way a full
/// interpreter tree fits the macOS seatbelt profile compiler. Savings
/// grow monotonically with containment, so the largest-first greedy
/// always takes a clean scan root whole before any subtree of it, and
/// the collapsed grant spells the directory itself, never a `/**`
/// respelling.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
#[test]
fn clean_tree_collapses_secret_free_subtrees_under_budget_pressure() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let nested = root.join("lib").join("deep");
    std::fs::create_dir_all(&nested).unwrap();
    for n in 0..6 {
        std::fs::File::create(nested.join(format!("mod_{n}.py"))).unwrap();
    }
    std::fs::File::create(root.join("top.py")).unwrap();
    // Cost without collapse: 7 files + 3 listings (root, lib, deep) = 10.
    // A budget of 5 forces the pressure; collapsing the clean root whole
    // saves 8 (7 files + 2 strict-descendant listings − the recursive
    // entry), landing the plan at 2 grants.
    let mut policy = crate::policy::Policy::default();
    policy.fs.read_only = vec![format!("{}/**", root.to_str().unwrap())];
    let grants =
        carve_roots_with_limit(&mut policy, std::slice::from_ref(&root), &[], None, 5).unwrap();
    let collapsed_entry = root.to_str().unwrap().to_owned();
    assert!(
        policy.fs.read_only.contains(&collapsed_entry),
        "collapsed root must spell its plain recursive grant: {:?}",
        policy.fs.read_only
    );
    assert!(
        !policy.fs.read_only.iter().any(|g| g.contains("**")),
        "the recursive grant is the plain scanned path, not a glob: {:?}",
        policy.fs.read_only
    );
    assert!(grants.collapsed.contains(&root));
    assert!(!grants.collapsed.contains(&nested));
    // Files beneath it no longer carry exact grants — the recursive
    // entry covers them all.
    for file in std::iter::once(root.join("top.py"))
        .chain((0..6).map(|n| nested.join(format!("mod_{n}.py"))))
    {
        assert!(
            !policy
                .fs
                .read_only
                .contains(&file.to_str().unwrap().to_owned()),
            "collapsed-away file must lose its exact entry: {file:?}"
        );
        assert!(!grants.files.contains(&file));
        #[cfg(windows)]
        {
            let opened = std::fs::File::open(&file).unwrap();
            let identity = crate::fspriv::file_identity(&opened).unwrap();
            assert_eq!(
                grants.file_identities.get(&file),
                Some(&identity),
                "collapse must retain the exact file's scan identity for identity-bound fallback"
            );
        }
    }
    // Strict-descendant listings fold into the recursive grant; the
    // collapsed root itself stays listed.
    assert!(grants.directories.contains(&root));
    assert!(!grants.directories.contains(&nested));
    assert!(!grants.directories.contains(&root.join("lib")));
    // But its files are still covered — by the recursive entry.
    let lib_file = nested.join("mod_0.py");
    assert!(
        policy
            .fs
            .read_only
            .iter()
            .any(|g| grant_covers_secret(g, &lib_file)),
        "collapsed subtree must still reach its files: {:?}",
        policy.fs.read_only
    );

    // The same tree under a generous budget collapses nothing.
    let mut exact = crate::policy::Policy::default();
    exact.fs.read_only = vec![format!("{}/**", root.to_str().unwrap())];
    let grants =
        carve_roots_with_limit(&mut exact, std::slice::from_ref(&root), &[], None, 100).unwrap();
    assert!(grants.collapsed.is_empty());
    assert!(
        exact
            .fs
            .read_only
            .contains(&nested.join("mod_0.py").to_str().unwrap().to_owned()),
        "no budget pressure must keep exact-file semantics: {:?}",
        exact.fs.read_only
    );
}

/// A deny naming a leaf that does not exist yet must seal the same
/// collapse candidate it would if created: the recursive grant covers
/// post-scan additions, so the forward-looking deny is exactly the one
/// collapse must not overrun. Resolution strips the missing suffix,
/// canonicalizes the deepest existing ancestor, and reattaches it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn missing_leaf_deny_seals_the_same_collapse_candidate() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().canonicalize().unwrap();
    let root_a = base.join("root_a");
    let protected = root_a.join("protected");
    let nested_a = root_a.join("nested");
    std::fs::create_dir_all(&protected).unwrap();
    std::fs::create_dir_all(&nested_a).unwrap();
    for n in 0..8 {
        std::fs::File::create(nested_a.join(format!("a_{n}.py"))).unwrap();
    }
    let root_b = base.join("root_b");
    let nested_b = root_b.join("lib").join("deep");
    std::fs::create_dir_all(&nested_b).unwrap();
    for n in 0..6 {
        std::fs::File::create(nested_b.join(format!("mod_{n}.py"))).unwrap();
    }
    std::fs::File::create(root_b.join("top.py")).unwrap();
    // `future` does not exist — the deny is forward-looking — and the
    // spelling reaches it through a symlinked ancestor, so neither a
    // plain comparison nor a whole-path canonicalize can place it
    // inside the scanned tree without deepest-ancestor reconstruction.
    let link = base.join("link");
    std::os::unix::fs::symlink(&base, &link).unwrap();
    let spelled_deny = link
        .join("root_a")
        .join("protected")
        .join("future")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(!protected.join("future").exists());
    assert_ne!(spelled_deny, protected.join("future").to_str().unwrap());
    let mut policy = crate::policy::Policy::default();
    policy.fs.read_only = vec![
        format!("{}/**", root_a.to_str().unwrap()),
        format!("{}/**", root_b.to_str().unwrap()),
    ];
    policy.fs.denied_paths = vec![spelled_deny];
    let grants = carve_roots_with_limit(
        &mut policy,
        &[root_a.clone(), root_b.clone()],
        &[],
        None,
        14,
    )
    .unwrap();
    assert!(
        !grants.collapsed.contains(&root_a),
        "the forward-looking deny must seal root_a against collapse: {:?}",
        grants.collapsed
    );
    assert!(
        grants.collapsed.contains(&root_b),
        "the clean sibling is where the budget pressure lands: {:?}",
        grants.collapsed
    );
}

/// Windows junctions resolve to the scan root without needing symlink
/// privilege. A deny spelled through that junction must still seal the
/// intersecting candidate under count pressure, leaving the clean sibling
/// as the only selectable collapse.
#[cfg(windows)]
#[test]
fn junction_spelled_deny_seals_the_same_collapse_candidate() {
    let dir = tempfile::tempdir().unwrap();
    let plain_base = dir.path().to_path_buf();
    let base = plain_base.canonicalize().unwrap();
    let root_a = base.join("root_a");
    let protected = root_a.join("protected");
    let nested_a = root_a.join("nested");
    std::fs::create_dir_all(&protected).unwrap();
    std::fs::create_dir_all(&nested_a).unwrap();
    std::fs::File::create(protected.join("x.py")).unwrap();
    for n in 0..8 {
        std::fs::File::create(nested_a.join(format!("a_{n}.py"))).unwrap();
    }
    let root_b = base.join("root_b");
    let nested_b = root_b.join("lib").join("deep");
    std::fs::create_dir_all(&nested_b).unwrap();
    for n in 0..6 {
        std::fs::File::create(nested_b.join(format!("mod_{n}.py"))).unwrap();
    }
    std::fs::File::create(root_b.join("top.py")).unwrap();

    let junction = plain_base.join("junction-a");
    let status = std::process::Command::new("cmd")
        .args([
            "/c",
            "mklink",
            "/J",
            junction.to_str().unwrap(),
            plain_base.join("root_a").to_str().unwrap(),
        ])
        .output()
        .expect("run mklink");
    if !status.status.success() {
        crate::testutil::skip_unless_required("junction fixture unavailable");
        return;
    }
    for spelled_deny in [
        junction.join("protected"),
        junction.join("*").join("protected"),
    ] {
        let spelled_deny = spelled_deny.to_str().unwrap().to_owned();
        assert_ne!(
            spelled_deny,
            protected.to_str().unwrap(),
            "the deny must be spelled through the junction, not canonically"
        );
        let mut policy = crate::policy::Policy::default();
        policy.fs.read_only = vec![
            format!("{}/**", root_a.to_str().unwrap()),
            format!("{}/**", root_b.to_str().unwrap()),
        ];
        policy.fs.denied_paths = vec![spelled_deny.clone()];
        let grants = carve_roots_with_limit(
            &mut policy,
            &[root_a.clone(), root_b.clone()],
            &[],
            None,
            14,
        )
        .unwrap();
        assert!(
            !grants.collapsed.contains(&root_a),
            "the junction-spelled deny {spelled_deny} must seal root_a against collapse: {:?}",
            grants.collapsed
        );
        assert!(
            grants.collapsed.contains(&root_b),
            "the clean sibling is where the budget pressure lands for {spelled_deny}: {:?}",
            grants.collapsed
        );
    }
}

/// A deny spelled through a symlinked ancestor must seal the same
/// collapse candidate its canonical spelling would: scanned paths are
/// canonical, so comparing the spelled deny verbatim would never match
/// and the recursive grant would silently re-allow the denied subtree.
/// Here the larger saver is sealed by the symlinked deny, so budget
/// pressure must fall through to the clean sibling instead.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn symlinked_deny_spelling_seals_the_same_collapse_candidate() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().canonicalize().unwrap();
    let root_a = base.join("root_a");
    let protected = root_a.join("protected");
    let nested_a = root_a.join("nested");
    std::fs::create_dir_all(&protected).unwrap();
    std::fs::create_dir_all(&nested_a).unwrap();
    std::fs::File::create(protected.join("x.py")).unwrap();
    for n in 0..8 {
        std::fs::File::create(nested_a.join(format!("a_{n}.py"))).unwrap();
    }
    let root_b = base.join("root_b");
    let nested_b = root_b.join("lib").join("deep");
    std::fs::create_dir_all(&nested_b).unwrap();
    for n in 0..6 {
        std::fs::File::create(nested_b.join(format!("mod_{n}.py"))).unwrap();
    }
    std::fs::File::create(root_b.join("top.py")).unwrap();
    // The deny names the protected subtree through a symlinked spelling
    // of the scan root's parent — canonicalizing it lands back inside
    // root_a exactly where the scan walks.
    let link = base.join("link");
    std::os::unix::fs::symlink(&base, &link).unwrap();
    let spelled_deny = link
        .join("root_a")
        .join("protected")
        .to_str()
        .unwrap()
        .to_owned();
    assert_ne!(
        spelled_deny,
        protected.to_str().unwrap(),
        "the deny must be spelled through the link, not canonically"
    );
    let mut policy = crate::policy::Policy::default();
    policy.fs.read_only = vec![
        format!("{}/**", root_a.to_str().unwrap()),
        format!("{}/**", root_b.to_str().unwrap()),
    ];
    policy.fs.denied_paths = vec![spelled_deny];
    // Cost: 16 files + 6 listings = 22. root_a would save 10, root_b 8 —
    // a budget of 14 fits exactly one collapse, so the selection order
    // decides which tree collapses.
    let grants = carve_roots_with_limit(
        &mut policy,
        &[root_a.clone(), root_b.clone()],
        &[],
        None,
        14,
    )
    .unwrap();
    assert!(
        !grants.collapsed.contains(&root_a),
        "the symlinked deny must seal root_a against collapse: {:?}",
        grants.collapsed
    );
    assert!(
        grants.collapsed.contains(&root_b),
        "the clean sibling is where the budget pressure lands: {:?}",
        grants.collapsed
    );
}

/// The count budget is only a proxy for the seatbelt compiler's byte
/// ceiling: deep unshared ancestor chains cost directory and metadata
/// lines far beyond what their entry count suggests. A count-compliant
/// plan whose rendered shape is over the ceiling must keep collapsing
/// clean subtrees instead of reaching the backend's hard refusal.
#[cfg(target_os = "macos")]
#[test]
fn byte_over_budget_clean_tree_collapses_even_when_count_fits() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    for chain in 0..60 {
        let mut cursor = root.join(format!("chain_{chain:02}"));
        std::fs::create_dir(&cursor).unwrap();
        for depth in 0..30 {
            cursor = cursor.join(format!("segment_{depth:02}_abcdefghijkl"));
            std::fs::create_dir(&cursor).unwrap();
        }
        std::fs::File::create(cursor.join("module.py")).unwrap();
    }
    // 1,861 directory listings + 60 exact files = 1,921 grants, inside
    // the macOS count budget of 2,048 — yet the deep, mostly unshared
    // path text renders far past the 640 KiB SBPL compile ceiling.
    let mut policy = crate::policy::Policy::default();
    policy.fs.read_only = vec![format!("{}/**", root.to_str().unwrap())];
    let grants =
        carve_roots_with_limit(&mut policy, std::slice::from_ref(&root), &[], None, 2_048).unwrap();
    assert!(
        grants.collapsed.contains(&root),
        "byte pressure must collapse the clean scan root even though the count fits: {:?}",
        grants.collapsed
    );
    assert!(grants.files.is_empty());
}

/// When every byte-reducing candidate is sealed, the carve must not
/// invent a new legislator-side refusal: it keeps the exact plan and
/// leaves the backend's existing oversize-profile refusal as the final
/// fail-closed gate — which the real spawn-side renderer must then
/// actually raise.
#[cfg(target_os = "macos")]
#[test]
fn byte_over_budget_uncollapsible_tree_keeps_backend_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    std::fs::write(root.join(".env"), b"K=1").unwrap();
    // Filename length is what must carry the profile over the ceiling:
    // 252 bytes of name (four short of the filesystem's 255-byte limit)
    // make every exact-file rule at least 72 + 253 = 325 bytes even with
    // a zero-length scan root, so 2,040 files render past 640 KiB no
    // matter how short the host's tempdir chain happens to be.
    let padding = "x".repeat(240);
    for n in 0..2_040 {
        std::fs::File::create(root.join(format!("module_{n:04}_{padding}"))).unwrap();
    }
    // 2,040 exact files + the root listing = 2,041 grants, still inside
    // the count budget. The root is sealed by `.env`, so no safe collapse
    // remains even though the long literal paths render over the ceiling.
    let mut policy = crate::policy::Policy::default();
    policy.fs.read_only = vec![format!("{}/**", root.to_str().unwrap())];
    let grants =
        carve_roots_with_limit(&mut policy, std::slice::from_ref(&root), &[], None, 2_048).unwrap();
    assert!(grants.collapsed.is_empty());
    assert!(
        policy
            .fs
            .read_only
            .iter()
            .any(|g| { g.starts_with(root.join("module_0000_").to_str().unwrap()) }),
        "the exact plan must remain for the backend to judge: {:?}",
        policy.fs.read_only.first()
    );
    // The backend gate the carve defers to is real: rendered through the
    // spawn-side builder with these discovery scopes, the exact plan is
    // refused at the compile ceiling rather than compiled into a hang.
    let err = crate::warden::macos_sandbox::generate_sbpl_for_spawn(
        &policy,
        "/private/tmp/mcp-writ-byte-ceiling-test",
        &[],
        Some(&grants),
    )
    .expect_err("the real renderer must refuse the oversize profile");
    assert!(
        err.to_string().contains("compile ceiling"),
        "the refusal must be the byte-ceiling gate, not another failure: {err}"
    );
}

/// A mid-path glob deny intersects every collapse candidate whose tree
/// can contain a match. `<root>/*/private` never prefix-matches `pkg`
/// literally, but a recursive `pkg` grant would cover exactly the private
/// subtree the pattern denies — so `pkg` stays exact while the disjoint
/// clean subtree still satisfies the count budget.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
#[test]
fn glob_deny_seals_intersecting_collapse_candidates() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().canonicalize().unwrap();
    let root = base.join("root");
    let pkg = root.join("pkg");
    let disjoint = base.join("disjoint");
    std::fs::create_dir_all(pkg.join("private")).unwrap();
    std::fs::create_dir_all(&disjoint).unwrap();
    for n in 0..8 {
        std::fs::File::create(pkg.join(format!("payload_{n}.py"))).unwrap();
    }
    for n in 0..6 {
        std::fs::File::create(disjoint.join(format!("mod_{n}.py"))).unwrap();
    }
    let mut policy = crate::policy::Policy::default();
    policy.fs.read_only = vec![
        format!("{}/**", root.to_str().unwrap()),
        format!("{}/**", disjoint.to_str().unwrap()),
    ];
    policy.fs.denied_paths = vec![root.join("*").join("private").to_str().unwrap().to_owned()];
    // Cost: 14 files + 4 listings = 18. The intersecting pkg tree would
    // save 8; once sealed, the truly disjoint sibling root saves exactly
    // 5 and lands the merged plan on the budget of 13. (Another child of
    // `root` would not be disjoint at all: `<root>/*/private` can match
    // beneath it too.)
    let grants = carve_roots_with_limit(
        &mut policy,
        &[root.clone(), disjoint.clone()],
        &[],
        None,
        13,
    )
    .unwrap();
    assert!(
        !grants.collapsed.contains(&pkg),
        "the glob-denied tree must stay exact: {:?}",
        grants.collapsed
    );
    assert!(
        grants.collapsed.contains(&disjoint),
        "the disjoint clean tree must still absorb the budget pressure: {:?}",
        grants.collapsed
    );
}

/// Component-aware intersection: `<root>/*/private` matches exactly one
/// component deep, so a match can exist beneath `pkg` (`pkg/private` is
/// one) but never beneath `pkg/docs` — a path there carries at least
/// `<root>/pkg/docs/…` and the literal `private` component can never sit
/// in the pattern's third position. The disjoint deeper tree must stay
/// collapsible while every candidate that can contain a match — `root`,
/// `pkg`, and the denied `private` dir itself — stays exact.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
#[test]
fn glob_deny_seals_only_genuinely_intersecting_candidates() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().canonicalize().unwrap();
    let root = base.join("root");
    let pkg = root.join("pkg");
    let docs = pkg.join("docs");
    std::fs::create_dir_all(pkg.join("private")).unwrap();
    std::fs::create_dir_all(&docs).unwrap();
    for n in 0..8 {
        std::fs::File::create(pkg.join(format!("payload_{n}.py"))).unwrap();
    }
    for n in 0..6 {
        std::fs::File::create(docs.join(format!("doc_{n}.py"))).unwrap();
    }
    let mut policy = crate::policy::Policy::default();
    policy.fs.read_only = vec![format!("{}/**", root.to_str().unwrap())];
    policy.fs.denied_paths = vec![root.join("*").join("private").to_str().unwrap().to_owned()];
    // Cost: 14 files + 4 listings (root, pkg, private, docs) = 18. The
    // only unsealed positive-saving candidate is `docs`: collapsing it
    // saves its 6 files minus the recursive entry — exactly 5 — landing
    // the plan on the budget of 13.
    let grants =
        carve_roots_with_limit(&mut policy, std::slice::from_ref(&root), &[], None, 13).unwrap();
    assert!(
        grants.collapsed.contains(&docs),
        "the genuinely disjoint deeper tree must collapse: {:?}",
        grants.collapsed
    );
    for sealed in [&root, &pkg, &pkg.join("private")] {
        assert!(
            !grants.collapsed.contains(sealed),
            "a candidate that can contain a match must stay exact: {sealed:?} in {:?}",
            grants.collapsed
        );
    }
    // The exact payload grants survive the pressure — the carve never
    // widened over the denied shape to fit the budget.
    assert!(
        policy
            .fs
            .read_only
            .contains(&pkg.join("payload_0.py").to_str().unwrap().to_owned()),
        "pkg payload files keep exact grants: {:?}",
        policy.fs.read_only
    );
}

/// Renderer/planner alignment for the disjoint shape above: the same
/// policy and discovery scopes must pass through the spawn-side SBPL
/// builder. SBPL file denies are not emitted for `denied_paths` at all —
/// the profile is deny-default and overlapping allows are refused — so a
/// genuinely disjoint recursive allow needs no deny interaction to remain
/// safe. Pin both halves: rendering succeeds, and no rule mentions the
/// statically impossible private subtree.
#[cfg(target_os = "macos")]
#[test]
fn glob_deny_disjoint_collapse_renders_without_overlap() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().canonicalize().unwrap();
    let root = base.join("root");
    let pkg = root.join("pkg");
    let docs = pkg.join("docs");
    std::fs::create_dir_all(pkg.join("private")).unwrap();
    std::fs::create_dir_all(&docs).unwrap();
    for n in 0..8 {
        std::fs::File::create(pkg.join(format!("payload_{n}.py"))).unwrap();
    }
    for n in 0..6 {
        std::fs::File::create(docs.join(format!("doc_{n}.py"))).unwrap();
    }
    let mut policy = crate::policy::Policy::default();
    policy.fs.read_only = vec![format!("{}/**", root.to_str().unwrap())];
    policy.fs.denied_paths = vec![root.join("*").join("private").to_str().unwrap().to_owned()];
    let grants =
        carve_roots_with_limit(&mut policy, std::slice::from_ref(&root), &[], None, 13).unwrap();
    assert!(grants.collapsed.contains(&docs));

    let sbpl = crate::warden::macos_sandbox::generate_sbpl_for_spawn(
        &policy,
        "/private/tmp/mcp-writ-glob-disjoint-test",
        &[],
        Some(&grants),
    )
    .expect("a genuinely disjoint collapse must render");
    let regular_rule = format!(
        "(allow file-read* (require-all (subpath \"{}\") (vnode-type REGULAR-FILE)))",
        docs.display()
    );
    let directory_rule = format!(
        "(allow file-read* (require-all (subpath \"{}\") (vnode-type DIRECTORY)))",
        docs.display()
    );
    assert!(
        sbpl.contains(&regular_rule),
        "the collapsed docs tree must keep regular-file reads: {regular_rule}\n{sbpl}"
    );
    assert!(
        sbpl.contains(&directory_rule),
        "the collapsed docs tree must keep directory reads: {directory_rule}\n{sbpl}"
    );
    let exact_rule = format!(
        "(allow file-read* (require-all (literal \"{}\") (vnode-type REGULAR-FILE)))",
        pkg.join("payload_0.py").display()
    );
    assert!(
        sbpl.contains(&exact_rule),
        "the intersecting pkg tree must stay exact: {exact_rule}\n{sbpl}"
    );
    let deny_lines: Vec<_> = sbpl
        .lines()
        .filter(|line| line.starts_with("(deny"))
        .collect();
    assert_eq!(
        deny_lines,
        [
            "(deny default)",
            "(deny process-info*)",
            "(deny file-clone (vnode-type DIRECTORY))",
        ],
        "only the denies of every profile: denied_paths are enforced by deny-default plus overlap refusal, not emitted file denies"
    );
    let private = pkg.join("private");
    assert!(
        !sbpl.contains(private.to_string_lossy().as_ref()),
        "no allow or ancestor rule may mention the impossible private subtree: {private:?}\n{sbpl}"
    );
}

/// Direct component-level checks of the glob-intersection machine:
/// sealing is exact in both directions — a match inside the candidate's
/// recursive tree, or the pattern matching at-or-above the candidate —
/// and everything genuinely disjoint stays collapsible.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
#[test]
fn glob_intersection_matches_only_possible_shapes() {
    fn comps(spelling: &str) -> Vec<String> {
        overlap_components(Path::new(spelling))
    }
    fn seals(candidate: &str, pattern: &str) -> bool {
        glob_pattern_seals_candidate(&comps(candidate), &comps(pattern))
    }
    // The finding's canonical shapes: exactly-one-component-deep matches.
    assert!(seals("/root/pkg", "/root/*/private"));
    assert!(!seals("/root/pkg/docs", "/root/*/private"));
    // Exact match at the candidate, and a match above the candidate —
    // both cover the collapsed subtree.
    assert!(seals("/root/pkg/private", "/root/*/private"));
    assert!(seals("/root/pkg/private/deep", "/root/*/private"));
    // The shallow ancestors can contain a match; disjoint trees cannot.
    assert!(seals("/root", "/root/*/private"));
    assert!(seals("/", "/root/*/private"));
    assert!(!seals("/other", "/root/*/private"));
    assert!(!seals("/roota", "/root/*/private"));
    // `**` absorbs any depth, so every tree beneath the literal prefix
    // intersects — and only those.
    assert!(seals("/root/a/b/c", "/root/**/private"));
    assert!(seals("/root", "/root/**/private"));
    assert!(!seals("/elsewhere/a", "/root/**/private"));
    // A trailing shape the candidate already contains in full.
    assert!(seals("/a/b/c", "/a/*/c"));
    assert!(!seals("/a/b/d", "/a/*/c"));
    // A leading `*` matches exactly one component: two-component shapes
    // only, never deeper trees.
    assert!(seals("/x", "/*/private"));
    assert!(!seals("/x/y", "/*/private"));
    // Non-glob patterns are exact paths — the ancestor pass owns them.
    assert!(!seals("/root/pkg", "/root/pkg/private"));
}

/// Canonicalized scan paths are verbatim (`\\?\C:\…`) while operator
/// denies are usually spelled plain (`C:\…`): both fold onto the same
/// component vector, so a plain deny seals the same collapse candidate
/// its verbatim spelling would — and UNC spellings fold the same way.
#[cfg(windows)]
#[test]
fn overlap_components_folds_verbatim_and_plain_prefixes() {
    assert_eq!(
        overlap_components(Path::new(r"C:\root\pkg")),
        overlap_components(Path::new(r"\\?\C:\root\pkg")),
    );
    assert_eq!(
        overlap_components(Path::new(r"\\server\share\root")),
        overlap_components(Path::new(r"\\?\UNC\server\share\root")),
    );
    // The fold is case-insensitive the way the filesystem is, across
    // the prefix boundary too.
    assert_eq!(
        overlap_components(Path::new(r"c:\Root\PKG")),
        overlap_components(Path::new(r"\\?\C:\root\pkg")),
    );
    // …and the sealing machine answers mixed spellings identically:
    // a glob deny spelled plain still seals a verbatim scan candidate.
    let plain_pattern = overlap_components(Path::new(r"C:\root\*\private"));
    let verbatim_candidate = overlap_components(Path::new(r"\\?\C:\root\pkg"));
    assert!(glob_pattern_seals_candidate(
        &verbatim_candidate,
        &plain_pattern
    ));
    let verbatim_pattern = overlap_components(Path::new(r"\\?\C:\root\*\private"));
    let plain_candidate = overlap_components(Path::new(r"C:\root\pkg"));
    assert!(glob_pattern_seals_candidate(
        &plain_candidate,
        &verbatim_pattern
    ));
    // Genuine disjointness is unchanged by the fold: a sibling prefix
    // text never collapses into containment.
    assert!(!glob_pattern_seals_candidate(
        &overlap_components(Path::new(r"C:\root\pkg\docs")),
        &plain_pattern
    ));
}

/// The collapse never trades away the scan-time secret exclusion — the
/// invariant the whole carve exists for. A `.env` seals its ancestor
/// chain, so the root keeps exact-file siblings while the clean subtree
/// still collapses, and no spelled grant covers the secret.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
#[test]
fn collapse_preserves_exact_secret_exclusion() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let secreted = root.join("config");
    let clean = root.join("lib");
    std::fs::create_dir_all(&secreted).unwrap();
    std::fs::create_dir_all(&clean).unwrap();
    std::fs::write(secreted.join(".env"), b"K=1").unwrap();
    std::fs::write(secreted.join("app.toml"), b"x").unwrap();
    for n in 0..6 {
        std::fs::File::create(clean.join(format!("mod_{n}.py"))).unwrap();
    }
    std::fs::File::create(root.join("server.py")).unwrap();
    let mut policy = crate::policy::Policy::default();
    policy.fs.read_only = vec![root.to_str().unwrap().to_owned()];
    // Cost without collapse: 8 files + 3 listings = 11. Collapsing the
    // clean `lib` subtree saves exactly its 6 files minus the recursive
    // entry — the plan lands at the budget of 6 and no further.
    let grants =
        carve_roots_with_limit(&mut policy, std::slice::from_ref(&root), &[], None, 6).unwrap();
    // The clean subtree collapses; the sealed root and the secret's own
    // directory never do.
    assert!(grants.collapsed.contains(&clean));
    assert!(!grants.collapsed.contains(&root));
    assert!(!grants.collapsed.contains(&secreted));
    assert!(
        !policy
            .fs
            .read_only
            .contains(&root.to_str().unwrap().to_owned()),
        "the sealed root must never become a recursive grant: {:?}",
        policy.fs.read_only
    );
    // Exact siblings of the secret survive beside it.
    assert!(
        policy
            .fs
            .read_only
            .contains(&secreted.join("app.toml").to_str().unwrap().to_owned()),
        "non-secret sibling keeps its exact grant: {:?}",
        policy.fs.read_only
    );
    // No grant — exact, recursive, or pre-existing — covers the secret.
    let env = secreted.join(".env");
    assert!(
        !policy
            .fs
            .read_only
            .iter()
            .any(|g| grant_covers_secret(g, &env)),
        "no grant may cover the secret: {:?}",
        policy.fs.read_only
    );
    assert!(!grants.files.contains(&env));
    // And the exclusion reaches the files the collapse itself granted:
    // a lib file is covered by the recursive entry, the secret is not.
    let lib_file = clean.join("mod_0.py");
    assert!(
        policy
            .fs
            .read_only
            .iter()
            .any(|g| grant_covers_secret(g, &lib_file)),
        "collapsed subtree must still reach its files: {:?}",
        policy.fs.read_only
    );
}

/// Create a directory symlink/junction — privileges are not always
/// available (Windows needs SeCreateSymbolicLinkPrivilege or dev
/// mode), so callers pass the result to
/// `testutil::symlink_fixture_available`: a missing prerequisite is a
/// reported skip (a failure under the require gate), and any other
/// creation error fails the test.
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
    if !crate::testutil::symlink_fixture_available(symlink_dir(&real, &link)) {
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
    if !crate::testutil::symlink_fixture_available(symlink_dir(&target, &root.join("link"))) {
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
    if !crate::testutil::symlink_fixture_available(symlink_dir(&missing, &link)) {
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
    if !crate::testutil::symlink_fixture_available(symlink_dir(&real, &link)) {
        return;
    }
    let mut budget = SECRET_SCAN_MAX_ENTRIES;
    let mut tree = CarvedTree::default();
    assert!(carve_dir(&link, false, &mut budget, &mut tree, None).is_err());
}

/// Other launches remove their records from the store at any time, so no
/// exact grant may be planned on them.
#[cfg(windows)]
#[test]
fn carve_leaves_out_the_recovery_store() {
    let dir = tempfile::tempdir().unwrap();
    // Another start directory's store, by its default name.
    let store = dir.path().join(".mcp-writ-appcontainer-recovery");
    std::fs::create_dir(&store).unwrap();
    std::fs::write(store.join("fixture.journal"), b"fixture").unwrap();
    let kept = dir.path().join("server.py");
    std::fs::write(&kept, b"fixture").unwrap();
    let mut budget = SECRET_SCAN_MAX_ENTRIES;
    let mut tree = CarvedTree::default();
    carve_dir(dir.path(), false, &mut budget, &mut tree, None).unwrap();
    assert_eq!(tree.files, [kept]);
    assert_eq!(tree.directories, [dir.path()]);
    assert_eq!(tree.ungrantable, [store]);
}

/// A store under any configured name is left out too, and seals its ancestors
/// against a recursive grant even before the launch creates it.
#[cfg(windows)]
#[test]
fn configured_recovery_store_seals_recursive_grants_above_it() {
    const NAME: &str =
        "legislator::tools_list::tests::configured_recovery_store_seals_recursive_grants_above_it";
    let fixture = tempfile::tempdir().unwrap();
    if crate::testutil::run_in_isolated_test_process_with_env(
        NAME,
        &[(
            "MCP_WRIT_ACL_RECOVERY_DIR",
            fixture.path().join("Launch Records").as_os_str(),
        )],
    ) {
        return;
    }
    let store = PathBuf::from(std::env::var_os("MCP_WRIT_ACL_RECOVERY_DIR").unwrap());
    let root = store.parent().unwrap().canonicalize().unwrap();
    let store = root.join("launch records");
    let lib = root.join("lib");
    std::fs::create_dir(&lib).unwrap();
    for n in 0..6 {
        std::fs::write(lib.join(format!("mod_{n}.py")), b"").unwrap();
    }
    crate::warden::recover_host_appcontainers();
    for exists in [false, true] {
        if exists {
            std::fs::create_dir(&store).unwrap();
            std::fs::write(store.join("fixture.journal"), b"fixture").unwrap();
        }
        let mut policy = crate::policy::Policy::default();
        policy.fs.read_only = vec![format!("{}/**", root.to_str().unwrap())];
        let grants =
            carve_roots_with_limit(&mut policy, std::slice::from_ref(&root), &[], None, 5).unwrap();
        assert_eq!(
            Vec::from_iter(&grants.collapsed),
            [&lib],
            "store exists: {exists}"
        );
        assert!(
            !policy
                .fs
                .read_only
                .iter()
                .any(|g| grant_covers_secret(g, &store)),
            "{:?}",
            policy.fs.read_only
        );
    }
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

#[test]
fn mid_path_wildcard_beneath_secret_becomes_explicit_deny() {
    let dir = tempfile::tempdir().unwrap();
    let ssh = dir.path().join(".ssh");
    std::fs::create_dir_all(&ssh).unwrap();
    std::fs::write(ssh.join("id_rsa"), b"key").unwrap();
    let mut policy = crate::policy::Policy::default();
    policy
        .fs
        .read_only
        .push(format!("{}/*/config", ssh.display()));
    deny_covered_secrets(&mut policy, std::slice::from_ref(&ssh), None).unwrap();
    assert!(
        policy.fs.denied_paths.iter().any(|d| {
            let d = Path::new(d);
            resolved_path_covers(d, &ssh) && resolved_path_covers(&ssh, d)
        }),
        "a wildcard wholly beneath `.ssh` must still force the outer deny: {:?}",
        policy.fs.denied_paths
    );
}

/// A server that works on a directory gets that directory alone. Its parent,
/// often the home directory, is neither scanned nor readable. A directory
/// that is the program keeps its parent.
#[test]
fn a_directory_argument_does_not_open_its_parent() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().canonicalize().unwrap();
    let docs = home.join("docs");
    std::fs::create_dir_all(docs.join("sub")).unwrap();
    std::fs::write(home.join("server.js"), b"").unwrap();
    let roots = |command: &[&Path]| {
        let command: Vec<String> = command
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        let resolved = Path::new(&command[0]).to_path_buf();
        super::arg_dirs(&command, Some(&resolved))
    };
    let (node, uv, native) = (Path::new("node"), Path::new("uv"), Path::new("mcp-files"));
    let script = home.join("server.js");
    assert_eq!(roots(&[native, &docs]), std::slice::from_ref(&docs));
    assert_eq!(roots(&[node, &script, &docs]), [home.clone(), docs.clone()]);
    assert_eq!(roots(&[node, &docs]), std::slice::from_ref(&home));
    assert_eq!(
        roots(&[node, &docs, &docs.join("sub")]),
        [home.clone(), docs.join("sub")]
    );
    // `npx` starts a package, which works on the directory, or an
    // interpreter, which runs it.
    let (npx, yes) = (Path::new("npx"), Path::new("-y"));
    let package = Path::new("server-files");
    let only_docs = std::slice::from_ref(&docs);
    assert_eq!(roots(&[npx, yes, package, &docs]), only_docs);
    let scoped = roots(&[npx, yes, Path::new("@scope/server-files"), &docs]);
    assert!(scoped.contains(&docs) && !scoped.contains(&home));
    assert_eq!(roots(&[npx, node, &docs]), std::slice::from_ref(&home));
    // What a launcher makes of its arguments is not known.
    assert_eq!(roots(&[uv, &docs]), std::slice::from_ref(&home));
    // A file's neighbors may belong to it, such as a database journal.
    assert_eq!(roots(&[native, &script]), std::slice::from_ref(&home));
    #[cfg(unix)]
    {
        // Links count for where they lead, and `/etc` holds the probe path.
        std::os::unix::fs::symlink(&docs, home.join("link")).unwrap();
        assert_eq!(
            roots(&[native, &home.join("link")]),
            std::slice::from_ref(&docs)
        );
        assert!(roots(&[native, Path::new("/etc")]).is_empty());
    }
}

/// A directory reserved for secrets stays closed when it is the argument.
#[test]
fn a_secret_directory_argument_is_not_granted() {
    let dir = tempfile::tempdir().unwrap();
    let ssh = dir.path().canonicalize().unwrap().join(".ssh");
    std::fs::create_dir(&ssh).unwrap();
    let key = ssh.join("id_rsa");
    std::fs::write(&key, b"k").unwrap();
    let command = [
        "definitely-not-a-resolvable-tool".to_string(),
        ssh.to_string_lossy().into_owned(),
    ];
    let tmp = tempfile::tempdir().unwrap();
    let (policy, _, _) = discovery_policy(&command, tmp.path(), false, None, None, &[]).unwrap();
    assert!(
        !policy
            .fs
            .read_only
            .iter()
            .any(|g| grant_covers_secret(g, &key)),
        "{:?}",
        policy.fs.read_only
    );
}

/// The carve must reach the root the probe grants or the broad `dir/**`
/// grant survives beside the carved children, reserved siblings included.
#[test]
fn discovery_policy_carves_dir_arg() {
    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("proj");
    let work = proj.join("work");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(work.join("app.py"), b"x").unwrap();
    let env = proj.join(".env");
    std::fs::write(&env, b"K=1").unwrap();
    let command = vec![
        "definitely-not-a-resolvable-tool".to_string(),
        proj.to_string_lossy().into_owned(),
    ];
    let (policy, _, _) = discovery_policy(&command, dir.path(), false, None, None, &[]).unwrap();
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

/// The launch resolves its image once and then plans the sandbox on a
/// blocking worker. If PATH or a shim points somewhere else by the time
/// that worker runs, read-root planning must still use the retained image:
/// the freshly resolving tree is not the interpreter the child will exec.
/// The fixture models that race directly — PATH now resolves image B while
/// `resolved_image` carries image A — and the retained install's stdlib
/// must be the one the policy reaches.
#[test]
fn discovery_read_roots_use_retained_image_resolution() {
    const NAME: &str =
        "legislator::tools_list::tests::discovery_read_roots_use_retained_image_resolution";
    const FIXTURE_ENV: &str = "MCP_WRIT_RETAINED_IMAGE_FIXTURE";
    let argv0 = "mcpwrit-retained-resolution-probe";
    let exe_name = if cfg!(windows) {
        format!("{argv0}.exe")
    } else {
        argv0.to_owned()
    };

    if std::env::var("MCP_WRIT_ISOLATED_LIBTEST").as_deref() != Ok(NAME) {
        let fixture = tempfile::tempdir().unwrap();
        let base = fixture.path();
        let mut image_paths = Vec::new();
        for install in ["retained", "current"] {
            let root = base.join(install);
            let bin = root.join("bin");
            let lib = root.join("lib");
            std::fs::create_dir_all(&bin).unwrap();
            std::fs::create_dir_all(&lib).unwrap();
            let image = bin.join(&exe_name);
            std::fs::write(&image, b"image").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&image, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            std::fs::write(lib.join("stdlib.py"), b"# runtime\n").unwrap();
            image_paths.push(image);
        }
        let current_image = image_paths[1].canonicalize().unwrap();
        let current_bin = current_image.parent().unwrap().to_path_buf();
        assert!(crate::testutil::run_in_isolated_test_process_with_env(
            NAME,
            &[
                ("PATH", current_bin.as_os_str()),
                (FIXTURE_ENV, base.as_os_str()),
            ],
        ));
        return;
    }

    let base = std::path::PathBuf::from(std::env::var_os(FIXTURE_ENV).unwrap());
    let retained_image = base
        .join("retained")
        .join("bin")
        .join(&exe_name)
        .canonicalize()
        .unwrap();
    let current_image = base
        .join("current")
        .join("bin")
        .join(&exe_name)
        .canonicalize()
        .unwrap();
    let command = vec![argv0.to_owned()];
    assert_eq!(
        crate::workload::resolve_command_path(argv0).unwrap(),
        current_image,
        "the fixture must model a later resolution landing on image B"
    );
    let discovery_tmp = tempfile::tempdir().unwrap();
    let planned = discovery_policy(
        &command,
        discovery_tmp.path(),
        false,
        Some(&retained_image),
        Some(&retained_image),
        &[],
    );
    let (policy, _, _) = planned.unwrap();

    let retained_stdlib = base
        .join("retained")
        .join("lib")
        .join("stdlib.py")
        .canonicalize()
        .unwrap();
    assert!(
        policy
            .fs
            .read_only
            .iter()
            .any(|grant| grant_covers_secret(grant, &retained_stdlib)),
        "the retained image's install tree must be readable: {:?}",
        policy.fs.read_only
    );
    let current_stdlib = base
        .join("current")
        .join("lib")
        .join("stdlib.py")
        .canonicalize()
        .unwrap();
    assert!(
        !policy
            .fs
            .read_only
            .iter()
            .any(|grant| grant_covers_secret(grant, &current_stdlib)),
        "the later resolution's install tree must not be planned for image A: {:?}",
        policy.fs.read_only
    );
}

/// Discovery deliberately builds its probe skeleton with an empty argv so
/// the builder cannot re-resolve the launch image. That skeleton must be
/// empty of the ambient PATH surface too: when PATH is part of a real
/// discovery plan, `command_discovery_roots` emits and carves it itself.
/// This keeps a stale skeleton grant from surviving beside the carve if the
/// process environment changes between the two reads.
#[cfg(not(windows))]
#[test]
fn empty_probe_skeleton_leaves_path_surface_to_discovery_carve() {
    // PATH is process-global; run the mutation in a private libtest
    // process rather than racing unrelated tests that resolve commands.
    if crate::testutil::run_in_isolated_test_process(
        "legislator::tools_list::tests::empty_probe_skeleton_leaves_path_surface_to_discovery_carve",
    ) {
        return;
    }
    let _env = crate::warden::lock_process_env();
    let path_fixture = tempfile::tempdir().unwrap();
    let probe_tmp = tempfile::tempdir().unwrap();
    let path_dir = path_fixture.path().join("path-bin");
    std::fs::create_dir(&path_dir).unwrap();
    let helper = path_dir.join("helper");
    std::fs::write(&helper, b"helper").unwrap();
    let secret = path_dir.join(".env");
    std::fs::write(&secret, b"K=1").unwrap();

    let old_path = std::env::var_os("PATH").unwrap_or_default();
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::set_var("PATH", path_dir.as_os_str());
    }
    let skeleton = crate::legislator::self_test_warden::prepare_warden_probe_policy(
        &crate::policy::Policy::default(),
        probe_tmp.path(),
        &[],
    );
    let command = vec!["definitely-not-a-resolvable-tool".to_string()];
    let planned = discovery_policy(&command, probe_tmp.path(), false, None, None, &[]);
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::set_var("PATH", &old_path);
    }

    let helper = helper.canonicalize().unwrap();
    assert!(
        !skeleton
            .fs
            .read_only
            .iter()
            .any(|grant| grant_covers_secret(grant, &helper)),
        "the empty probe skeleton must not import PATH as a runtime grant: {:?}",
        skeleton.fs.read_only
    );

    let (policy, _, _) = planned.unwrap();
    assert!(
        policy
            .fs
            .read_only
            .iter()
            .any(|grant| grant_covers_secret(grant, &helper)),
        "discovery's own plan must still reach the PATH helper surface: {:?}",
        policy.fs.read_only
    );
    let secret = secret.canonicalize().unwrap();
    assert!(
        !policy
            .fs
            .read_only
            .iter()
            .any(|grant| grant_covers_secret(grant, &secret)),
        "the PATH surface must be carved around its reserved names: {:?}",
        policy.fs.read_only
    );
    let path_dir = path_dir.canonicalize().unwrap();
    assert!(
        !policy
            .fs
            .read_only
            .iter()
            .any(|grant| grant_names_dir(grant, &path_dir)),
        "no uncarved broad PATH-root grant may survive: {:?}",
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
    let (strict, _, _) = discovery_policy(&command, dir.path(), false, None, None, &[]).unwrap();
    assert!(
        strict.sandbox.require_lifetime_boundary,
        "restricted discovery must require a kernel lifetime boundary by default"
    );
    let (waived, _, _) = discovery_policy(&command, dir.path(), true, None, None, &[]).unwrap();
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
    super::carve_arg_grants(&mut policy, &command, None).unwrap();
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
    let _scopes = super::carve_arg_grants(&mut policy, &command, None).unwrap();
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
            helpers: Vec::new(),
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
    let result = fetch_tools_list_detailed_with(
        &["__nonexistent_binary_that_should_not_exist__".to_string()],
        Some(Duration::from_millis(500)),
        &DiscoveryOptions::default(),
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

/// A venv interpreter selected through its symlinked spelling keeps the
/// venv prefix (where its packages live) even when the canonical image is
/// the base install. The base install's own prefix still comes from the
/// canonicalized `pyvenv.cfg` home.
#[cfg(unix)]
#[test]
fn interpreter_prefixes_keep_selected_venv_and_canonical_base() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base-real");
    let base_bin = base.join("bin");
    std::fs::create_dir_all(&base_bin).unwrap();
    let image = base_bin.join("python").canonicalize().unwrap_or_else(|_| {
        std::fs::write(base_bin.join("python"), b"image").unwrap();
        base_bin.join("python").canonicalize().unwrap()
    });
    let home_link = dir.path().join("base-link");
    std::os::unix::fs::symlink(&base, &home_link).unwrap();

    let venv = dir.path().join("venv");
    let venv_bin = venv.join("bin");
    std::fs::create_dir_all(&venv_bin).unwrap();
    let selected = venv_bin.join("python");
    std::os::unix::fs::symlink(&image, &selected).unwrap();
    std::fs::write(
        venv.join("pyvenv.cfg"),
        format!("home = {}\n", home_link.join("bin").display()),
    )
    .unwrap();

    let command = vec!["python".to_string()];
    let roots = interpreter_prefix_dirs_for_image(&command, Some(&image), Some(&selected));
    assert!(
        roots
            .iter()
            .any(|root| root == &venv.canonicalize().unwrap()),
        "selected venv prefix missing: {roots:?}"
    );
    assert!(
        roots
            .iter()
            .any(|root| root == &base.canonicalize().unwrap()),
        "canonical base prefix missing: {roots:?}"
    );
}

#[cfg(all(unix, target_os = "macos"))]
fn copy_tree_for_venv_fixture(
    source: &std::path::Path,
    target: &std::path::Path,
) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(source)?;
    if meta.file_type().is_symlink() {
        std::os::unix::fs::symlink(std::fs::read_link(source)?, target)?;
    } else if meta.is_dir() {
        std::fs::create_dir(target)?;
        for entry in std::fs::read_dir(source)? {
            let entry = entry?;
            copy_tree_for_venv_fixture(&entry.path(), &target.join(entry.file_name()))?;
        }
    } else if meta.is_file() {
        std::fs::copy(source, target)?;
    }
    Ok(())
}

/// Xcode's command-line Python is relocation-safe (`@executable_path/../Python3`)
/// but its installed ancestry is group-writable, so the secret carve correctly
/// refuses recursive collapse there. Copy the small framework into the test's
/// private tree: the launch contract is then exercised through the real Python
/// installation without weakening the replaceable-ancestry security gate.
#[cfg(all(unix, target_os = "macos"))]
fn relocated_xcode_python_fixture(dir: &std::path::Path) -> Option<std::path::PathBuf> {
    let source = std::path::Path::new(
        "/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9",
    );
    if !source.is_dir() {
        return None;
    }
    let target = dir.join("python-runtime");
    copy_tree_for_venv_fixture(source, &target).ok()?;
    let python = target.join("bin/python3.9");
    std::process::Command::new(&python)
        .args(["-c", "import venv"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .ok()?
        .success()
        .then_some(python)
}

/// Runtime fixture for the spelling-preservation contract: launching the
/// venv's own `bin/python` spelling through the sandboxed discovery path
/// must put the process inside the venv — `sys.prefix` is the venv and a
/// package installed only there imports — while launching the canonical base
/// interpreter spelling must NOT see that package. The positive launch goes
/// through `spawn_server_sandboxed` so the Warden argv/image handoff itself is
/// covered; the direct negative control shows what preserving the spelling
/// protects. Skipped when no python3 with venv support is available.
///
/// The relative spelling has discovery scan the working directory, so the test
/// has one of its own, where nothing else comes and goes.
#[cfg(unix)]
#[tokio::test]
async fn venv_spelling_imports_venv_only_package_and_reports_venv_prefix() {
    if crate::testutil::run_in_isolated_test_process(
        "legislator::tools_list::tests::venv_spelling_imports_venv_only_package_and_reports_venv_prefix",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    std::env::set_current_dir(dir.path()).unwrap();
    let cwd = std::env::current_dir().unwrap();
    #[cfg(target_os = "macos")]
    let relocated = relocated_xcode_python_fixture(dir.path());
    #[cfg(not(target_os = "macos"))]
    let relocated: Option<std::path::PathBuf> = None;
    let python3 = relocated
        .as_ref()
        .map(|python| python.as_os_str())
        .or_else(|| {
            ["/usr/bin/python3", "python3"]
                .into_iter()
                .map(std::ffi::OsStr::new)
                .find(|candidate| {
                    std::process::Command::new(candidate)
                        .args(["-c", "import venv"])
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .status()
                        .map(|status| status.success())
                        .unwrap_or(false)
                })
        });
    let Some(python3) = python3 else {
        eprintln!("python3 with venv support unavailable; skipping");
        return;
    };
    let venv = cwd.join("venv");
    let created = std::process::Command::new(python3)
        .args(["-m", "venv"])
        .arg(&venv)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    if !created.map(|status| status.success()).unwrap_or(false) {
        eprintln!("venv creation unavailable; skipping");
        return;
    }
    // A package that exists ONLY inside the venv.
    let marker = "mcp_writ_venv_only_marker";
    let site = std::process::Command::new(venv.join("bin/python"))
        .args([
            "-c",
            "import sysconfig; print(sysconfig.get_paths()['purelib'])",
        ])
        .output()
        .expect("query venv site-packages");
    assert!(site.status.success());
    let purelib = String::from_utf8_lossy(&site.stdout).trim().to_string();
    std::fs::write(
        std::path::Path::new(&purelib).join(format!("{marker}.py")),
        "VALUE = 1\n",
    )
    .unwrap();

    let probe_source = format!(
        "import sys\nprint(sys.prefix)\ntry:\n import {marker}\n print('import-ok')\nexcept ImportError:\n print('import-fail')"
    );
    let run = |program: &std::path::Path| {
        std::process::Command::new(program)
            .args(["-c", &probe_source])
            .output()
            .expect("spawn interpreter")
    };
    let selected = venv.join("bin/python");
    let canonical = selected.canonicalize().unwrap();
    let relative_selected = selected.strip_prefix(&cwd).unwrap().to_path_buf();
    let command = vec![
        relative_selected.to_str().unwrap().to_owned(),
        "-c".to_owned(),
        probe_source.clone(),
    ];
    let (mut child, tmp) = spawn_server_sandboxed(&command, true).await.unwrap();
    let (stdin, mut stdout) = child.take_io().unwrap();
    drop(stdin);
    use tokio::io::AsyncReadExt;
    let mut venv_out = String::new();
    let status = tokio::time::timeout(std::time::Duration::from_secs(15), async {
        stdout.read_to_string(&mut venv_out).await.unwrap();
        child.wait().await.unwrap()
    })
    .await
    .expect("sandboxed venv probe timed out");
    drop(child);
    drop(tmp);
    assert!(status.success(), "{status}: {venv_out}");
    assert!(
        venv_out.contains("import-ok"),
        "venv spelling must import the venv-only package through the Warden launch path: {venv_out}"
    );
    assert!(
        venv_out.lines().next().is_some_and(|prefix| {
            std::path::Path::new(prefix)
                .canonicalize()
                .is_ok_and(|p| p == venv.canonicalize().unwrap())
        }),
        "venv spelling must report the venv as sys.prefix: {venv_out}"
    );
    if canonical != selected {
        let base_out = String::from_utf8_lossy(&run(&canonical).stdout).to_string();
        assert!(
            base_out.contains("import-fail"),
            "canonical base spelling must NOT see the venv-only package —              this is exactly what the spelling preservation protects: {base_out}"
        );
    }
}

/// A copied interpreter inside the venv has no symlinked base-install path
/// to canonicalize back to. The base prefix must therefore come solely from
/// `pyvenv.cfg`'s `home` entry.
#[cfg(unix)]
#[test]
fn interpreter_prefixes_use_pyvenv_home_for_copied_image() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("copied-base");
    let base_bin = base.join("bin");
    std::fs::create_dir_all(&base_bin).unwrap();
    std::fs::write(base_bin.join("python"), b"base image").unwrap();

    let venv = dir.path().join("copy-venv");
    let venv_bin = venv.join("bin");
    std::fs::create_dir_all(&venv_bin).unwrap();
    let copied = venv_bin.join("python");
    std::fs::copy(base_bin.join("python"), &copied).unwrap();
    std::fs::write(
        venv.join("pyvenv.cfg"),
        format!(
            "home = {}
",
            base_bin.display()
        ),
    )
    .unwrap();

    let command = vec!["python".to_string()];
    let roots = interpreter_prefix_dirs_for_image(&command, Some(&copied), Some(&copied));
    let canonical_base = base.canonicalize().unwrap();
    assert!(
        roots.iter().any(|root| root == &canonical_base),
        "pyvenv.cfg base prefix missing for copied image: {roots:?}"
    );
    assert!(
        roots
            .iter()
            .any(|root| root == &venv.canonicalize().unwrap()),
        "copied image's venv prefix missing: {roots:?}"
    );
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
fn nested_reserved_root_records_the_outer_secret_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let ssh = dir.path().join(".ssh");
    let root = ssh.join(".env.local").join("lib");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("module.py"), b"x").unwrap();
    std::fs::write(ssh.join("id_rsa"), b"key").unwrap();

    let mut budget = SECRET_SCAN_MAX_ENTRIES;
    let CarvedTree {
        files: grants,
        secrets,
        ..
    } = carved_grant_paths(&root, &mut budget, None).unwrap();
    assert!(grants.is_empty());
    assert_eq!(secrets, vec![ssh.clone()]);

    // A surviving recursive grant over `.ssh` must be denied at the outer
    // boundary, not merely at the nested `.env.local` component. The outer
    // deny is what makes the overlap refusal cover `id_rsa` as well.
    let mut policy = crate::policy::Policy::default();
    policy.fs.read_only.push(format!("{}/**", ssh.display()));
    deny_covered_secrets(&mut policy, &secrets, None).unwrap();
    assert!(
        policy.fs.denied_paths.iter().any(|d| {
            let d = Path::new(d);
            resolved_path_covers(d, &ssh) && resolved_path_covers(&ssh, d)
        }),
        "outer reserved directory must become the deny: {:?}",
        policy.fs.denied_paths
    );
    assert!(
        !policy
            .fs
            .denied_paths
            .iter()
            .any(|d| d.contains(".env.local")),
        "the nested inner name must not narrow the secret boundary: {:?}",
        policy.fs.denied_paths
    );
    assert!(
        crate::policy::validator::validate_policy(&policy).is_err(),
        "the outer deny must make the covering recursive grant fail closed"
    );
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

#[test]
fn discovery_scan_mode_records_a_missing_root_as_unscanned_evidence() {
    let fixture = tempfile::tempdir().unwrap();
    let missing = fixture.path().join("pkg").join("lib");
    let mut discovery_budget = SECRET_SCAN_MAX_ENTRIES;
    let discovery =
        carved_grant_paths_for_discovery(&missing, &mut discovery_budget, None, true, None)
            .unwrap();
    assert!(discovery.unscanned.contains(&missing));

    // The legacy direct-carve contract intentionally keeps a vanished
    // root clean: its spelled grant names nothing that exists to hide a
    // secret. Discovery planning uses the stricter evidence mode above.
    let mut legacy_budget = SECRET_SCAN_MAX_ENTRIES;
    let legacy = carved_grant_paths(&missing, &mut legacy_budget, None).unwrap();
    assert!(legacy.unscanned.is_empty());
}

#[test]
fn discovery_scan_mode_records_a_non_directory_root_as_unscanned_evidence() {
    let fixture = tempfile::tempdir().unwrap();
    let file = fixture.path().join("not-a-directory");
    std::fs::write(&file, b"payload").unwrap();
    let mut discovery_budget = SECRET_SCAN_MAX_ENTRIES;
    let discovery =
        carved_grant_paths_for_discovery(&file, &mut discovery_budget, None, true, None).unwrap();
    assert!(discovery.unscanned.contains(&file));

    let mut legacy_budget = SECRET_SCAN_MAX_ENTRIES;
    let legacy = carved_grant_paths(&file, &mut legacy_budget, None).unwrap();
    assert!(legacy.unscanned.is_empty());
}

#[cfg(unix)]
#[test]
fn permission_denied_child_is_unscanned_and_siblings_still_scan() {
    if crate::fspriv::running_as_root() {
        crate::testutil::skip_unless_required("permission bits are not enforced for root");
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let denied = root.join("denied");
    std::fs::create_dir(&denied).unwrap();
    std::fs::write(root.join("readable.txt"), b"payload").unwrap();
    std::fs::set_permissions(&denied, std::fs::Permissions::from_mode(0o0)).unwrap();
    let scan = {
        let mut budget = SECRET_SCAN_MAX_ENTRIES;
        carved_grant_paths_for_discovery(&root, &mut budget, None, true, None)
    };
    std::fs::set_permissions(&denied, std::fs::Permissions::from_mode(0o755)).unwrap();
    let discovery = scan.unwrap();
    assert!(discovery.unscanned.contains(&denied));
    assert!(discovery.files.contains(&root.join("readable.txt")));
}

#[cfg(windows)]
#[test]
fn permission_denied_child_is_unscanned_and_siblings_still_scan() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let denied = root.join("denied");
    std::fs::create_dir(&denied).unwrap();
    std::fs::write(root.join("readable.txt"), b"payload").unwrap();
    crate::testutil::set_dacl_from_sddl(&denied, "D:P(D;;GR;;;WD)(A;;FA;;;WD)");
    let scan = {
        let mut budget = SECRET_SCAN_MAX_ENTRIES;
        carved_grant_paths_for_discovery(&root, &mut budget, None, true, None)
    };
    crate::testutil::set_dacl_from_sddl(&denied, "D:P(A;OICI;FA;;;WD)");
    let discovery = scan.unwrap();
    assert!(discovery.unscanned.contains(&denied));
    assert!(discovery.files.contains(&root.join("readable.txt")));
}

#[cfg(windows)]
#[test]
fn permission_denied_discovery_root_is_unscanned_not_fatal() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    std::fs::write(root.join("payload.txt"), b"payload").unwrap();
    crate::testutil::set_dacl_from_sddl(&root, "D:P(D;;GR;;;WD)(A;;FA;;;WD)");
    let scan = {
        let mut budget = SECRET_SCAN_MAX_ENTRIES;
        carved_grant_paths_for_discovery(&root, &mut budget, None, true, None)
    };
    crate::testutil::set_dacl_from_sddl(&root, "D:P(A;OICI;FA;;;WD)");
    let discovery = scan.unwrap();
    assert!(discovery.unscanned.contains(&root));
    assert!(discovery.files.is_empty());
}

#[cfg(windows)]
struct ProtectedScanFixture {
    _temp: tempfile::TempDir,
    root: std::path::PathBuf,
    ambient: std::path::PathBuf,
    runtime: std::path::PathBuf,
    nested_dir: std::path::PathBuf,
    nested_file: std::path::PathBuf,
    host_granted: std::path::PathBuf,
    package_only: std::path::PathBuf,
    blocked: std::path::PathBuf,
}

/// A miniature of a protected OS runtime tree: the fixture owner cannot
/// write the root DACL, representative package-readable descendants prove
/// their existing user+package access without host WRITE_DAC, one file is
/// package-inaccessible but host-grantable, and one directory is neither
/// package-readable nor grantable. The owner WRITE_DAC deny is intentional
/// — it reproduces the protected-system shape without administrative rights.
#[cfg(windows)]
fn protected_scan_fixture() -> ProtectedScanFixture {
    let temp = tempfile::tempdir().unwrap();
    let root_plain = temp.path().join("protected-runtime");
    std::fs::create_dir(&root_plain).unwrap();
    crate::testutil::set_dacl_from_sddl(
        &root_plain,
        "D:P(D;;WD;;;OW)(A;;FA;;;WD)(A;;GRGX;;;AC)(A;OICI;FA;;;WD)(A;OICI;GRGX;;;AC)",
    );

    let nested_dir_plain = root_plain.join("module");
    std::fs::create_dir(&nested_dir_plain).unwrap();
    std::fs::write(nested_dir_plain.join("script.ps1"), b"write-host fixture").unwrap();
    std::fs::write(root_plain.join("ambient.txt"), b"ambient").unwrap();
    std::fs::write(root_plain.join("runtime.exe"), b"fixture").unwrap();
    std::fs::write(root_plain.join("host-granted.txt"), b"grant me").unwrap();
    std::fs::write(root_plain.join("package-only.txt"), b"package half only").unwrap();
    let blocked_plain = root_plain.join("blocked");
    std::fs::create_dir(&blocked_plain).unwrap();
    std::fs::write(blocked_plain.join("hidden.txt"), b"unreachable").unwrap();
    crate::testutil::set_dacl_from_sddl(
        root_plain.join("host-granted.txt").as_path(),
        "D:P(A;;FA;;;WD)",
    );
    // AppContainer access is an intersection of user/group rights and
    // package rights. This fixture grants the package half plus just
    // enough user access for the scanner's metadata open
    // (READ_CONTROL|FILE_READ_ATTRIBUTES|SYNCHRONIZE), but not the file
    // data access the child would need. It must not count as reachable.
    crate::testutil::set_dacl_from_sddl(
        root_plain.join("package-only.txt").as_path(),
        "D:P(D;;WD;;;OW)(A;;0x120080;;;WD)(A;;GRGX;;;AC)",
    );
    crate::testutil::set_dacl_from_sddl(&blocked_plain, "D:P(D;;WD;;;OW)(A;;FA;;;WD)");
    // Positive entries exercise the existing-access branch rather than the
    // host-WRITE_DAC branch: the owner retains ordinary file access, the
    // package SID receives read/execute, and only WRITE_DAC is denied. The
    // hidden child is deliberately reachable even though its parent is not
    // a valid grant object; the scan must still descend and retain it.
    let existing_access_dacl = "D:P(D;;WD;;;OW)(A;;FA;;;WD)(A;;GRGX;;;AC)";
    for path in [
        nested_dir_plain.as_path(),
        root_plain.join("ambient.txt").as_path(),
        root_plain.join("runtime.exe").as_path(),
        nested_dir_plain.join("script.ps1").as_path(),
        blocked_plain.join("hidden.txt").as_path(),
    ] {
        crate::testutil::set_dacl_from_sddl(path, existing_access_dacl);
    }

    let root = root_plain.canonicalize().unwrap();
    ProtectedScanFixture {
        _temp: temp,
        ambient: root.join("ambient.txt"),
        runtime: root.join("runtime.exe"),
        nested_dir: root.join("module"),
        nested_file: root.join("module").join("script.ps1"),
        host_granted: root.join("host-granted.txt"),
        package_only: root.join("package-only.txt"),
        blocked: root.join("blocked"),
        root,
    }
}

#[cfg(windows)]
fn host_write_dac_is_denied(path: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;

    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .is_err()
}

#[cfg(windows)]
fn scan_protected_fixture(fixture: &ProtectedScanFixture) -> CarvedTree {
    let mut budget = SECRET_SCAN_MAX_ENTRIES;
    carved_grant_paths_for_discovery(&fixture.root, &mut budget, None, true, None).unwrap()
}

#[cfg(windows)]
#[test]
fn protected_scan_keeps_package_readable_exact_evidence() {
    if crate::testutil::run_in_isolated_test_process_with_env(
        "legislator::tools_list::tests::protected_scan_keeps_package_readable_exact_evidence",
        &[("MCP_WRIT_WINDOWS_LPAC", std::ffi::OsStr::new("0"))],
    ) {
        return;
    }
    let fixture = protected_scan_fixture();
    let scan = scan_protected_fixture(&fixture);

    assert!(scan.directories.contains(&fixture.root));
    assert!(scan.directories.contains(&fixture.nested_dir));
    assert!(
        host_write_dac_is_denied(&fixture.nested_dir),
        "the positive directory fixture must exercise existing access, not host WRITE_DAC"
    );
    assert!(
        host_write_dac_is_denied(&fixture.runtime),
        "the positive native-image fixture must exercise existing access, not host WRITE_DAC"
    );
    assert!(
        scan.directory_identities
            .iter()
            .any(|(path, _)| path == &fixture.root)
    );
    assert!(
        scan.directory_identities
            .iter()
            .any(|(path, _)| path == &fixture.nested_dir)
    );
    for path in [&fixture.ambient, &fixture.runtime, &fixture.nested_file] {
        assert!(
            scan.files.contains(path),
            "package-readable objects keep exact scan/grant evidence: {}",
            path.display()
        );
        assert!(
            scan.file_identities
                .iter()
                .any(|(scanned, _)| scanned == path),
            "scan identity evidence must remain for exact object binding: {}",
            path.display()
        );
        assert!(
            !scan.unscanned.contains(path),
            "package-readable objects are reachable scan evidence: {}",
            path.display()
        );
    }
    assert!(
        scan.files.contains(&fixture.host_granted),
        "a host-grantable non-package file must keep its exact grant"
    );
    assert!(
        scan.ungrantable.contains(&fixture.package_only),
        "a package ACE without the user half of the AppContainer access intersection must fail closed"
    );
    assert!(
        scan.ungrantable.contains(&fixture.blocked),
        "a non-package object whose DACL the host cannot write must fail closed"
    );
    assert!(
        !scan.unscanned.contains(&fixture.blocked),
        "the host can enumerate the blocked directory, so its subtree is not unknown scan evidence"
    );
    assert!(
        scan.files.contains(&fixture.blocked.join("hidden.txt")),
        "an ungrantable directory must not suppress exact evidence for its scanned reachable children"
    );
    assert!(
        scan.file_identities
            .iter()
            .any(|(path, _)| path == &fixture.blocked.join("hidden.txt")),
        "children scanned through an ungrantable directory retain object identity evidence"
    );
    assert!(
        !scan.directories.contains(&fixture.blocked),
        "the blocked directory itself must not become a listing grant"
    );
}

#[cfg(windows)]
#[test]
fn protected_scan_plan_keeps_children_of_ungrantable_directory() {
    if crate::testutil::run_in_isolated_test_process_with_env(
        "legislator::tools_list::tests::protected_scan_plan_keeps_children_of_ungrantable_directory",
        &[("MCP_WRIT_WINDOWS_LPAC", std::ffi::OsStr::new("0"))],
    ) {
        return;
    }
    let fixture = protected_scan_fixture();
    let mut policy = crate::policy::Policy::default();
    policy.fs.read_only = vec![format!("{}/**", fixture.root.display())];
    let scopes = carve_roots(&mut policy, std::slice::from_ref(&fixture.root), &[], None).unwrap();
    let hidden = fixture.blocked.join("hidden.txt");

    assert!(
        scopes.files.contains(&hidden),
        "planner output must retain exact evidence below a scanned ungrantable directory"
    );
    assert!(scopes.file_identities.contains_key(&hidden));
    assert!(scopes.ungrantable.contains(&fixture.blocked));
    assert!(
        !scopes.unscanned.contains(&fixture.blocked),
        "the enumerable blocked directory must not filter its proven children as unscanned"
    );
    assert!(
        !scopes.directories.contains(&fixture.blocked),
        "the ungrantable directory itself still receives no listing grant"
    );
}

#[cfg(windows)]
#[test]
fn selected_image_with_foreign_package_family_deny_keeps_exact_evidence() {
    let fixture = tempfile::tempdir().unwrap();
    let root_plain = fixture.path().join("protected-runtime");
    std::fs::create_dir(&root_plain).unwrap();
    crate::testutil::set_dacl_from_sddl(
        &root_plain,
        "D:P(D;;WD;;;OW)(A;;FA;;;WD)(A;;GRGX;;;AC)(A;OICI;FA;;;WD)(A;OICI;GRGX;;;AC)",
    );
    let image_plain = root_plain.join("runtime.exe");
    let sibling_plain = root_plain.join("sibling.exe");
    let exact_denied_plain = root_plain.join("exact-denied.exe");
    for path in [&image_plain, &sibling_plain, &exact_denied_plain] {
        std::fs::write(path, b"fixture").unwrap();
    }
    let foreign_family_deny = "D:P(D;;WD;;;OW)(D;;GR;;;S-1-15-2-2)(A;;FA;;;WD)(A;;GRGX;;;AC)";
    crate::testutil::set_dacl_from_sddl(&image_plain, foreign_family_deny);
    crate::testutil::set_dacl_from_sddl(&sibling_plain, foreign_family_deny);
    crate::testutil::set_dacl_from_sddl(
        &exact_denied_plain,
        "D:P(D;;WD;;;OW)(D;;GR;;;AC)(A;;FA;;;WD)(A;;GRGX;;;AC)",
    );
    let image = image_plain.canonicalize().unwrap();
    let sibling = sibling_plain.canonicalize().unwrap();
    let exact_denied = exact_denied_plain.canonicalize().unwrap();
    assert!(host_write_dac_is_denied(&image));
    assert!(host_write_dac_is_denied(&sibling));

    let tmp = tempfile::tempdir().unwrap();
    let command = vec![image.to_string_lossy().into_owned()];
    let (policy, scopes, _) =
        discovery_policy(&command, tmp.path(), false, Some(&image), Some(&image), &[]).unwrap();
    assert!(
        scopes.files.contains(&image),
        "a foreign package-family deny alone must leave the selected image on the launch-token path: {scopes:?}"
    );
    assert!(scopes.file_identities.contains_key(&image));
    assert!(
        scopes.ungrantable.contains(&image),
        "the conservative ungrantable marker must remain while exact evidence routes to the token check: {scopes:?}"
    );
    assert!(
        policy
            .fs
            .read_only
            .contains(&image.to_string_lossy().into_owned()),
        "the exact image grant must remain in the discovery policy: {:?}",
        policy.fs.read_only
    );
    assert!(
        !scopes.files.contains(&sibling),
        "an optional entry with the same ACL must keep the protected-root omission: {scopes:?}"
    );
    assert!(scopes.ungrantable.contains(&sibling));

    let exact_command = vec![exact_denied.to_string_lossy().into_owned()];
    let (_exact_policy, exact_scopes, _) = discovery_policy(
        &exact_command,
        tmp.path(),
        false,
        Some(&exact_denied),
        Some(&exact_denied),
        &[],
    )
    .unwrap();
    assert!(
        !exact_scopes.files.contains(&exact_denied),
        "a deny naming ALL_APPLICATION_PACKAGES itself is still a static blocker: {exact_scopes:?}"
    );
    assert!(exact_scopes.ungrantable.contains(&exact_denied));
}

#[cfg(windows)]
#[tokio::test]
async fn foreign_package_family_deny_image_launches_through_discovery_handoff() {
    use crate::enforcement::{ControlState, FsAccess, GrantOrigin, GrantSubject};

    if crate::testutil::run_in_isolated_test_process_with_env(
        "legislator::tools_list::tests::foreign_package_family_deny_image_launches_through_discovery_handoff",
        &[("MCP_WRIT_WINDOWS_LPAC", std::ffi::OsStr::new("0"))],
    ) {
        return;
    }
    if !crate::testutil::require_appcontainer() {
        return;
    }
    let fixture = crate::testutil::real_tempdir().unwrap();
    let image_plain = fixture.path().join("foreign-deny-idle.exe");
    crate::testutil::compile_windows_fixture("windows_discovery_idle.rs", &image_plain);
    let foreign_package_sid =
        "S-1-15-2-3624051433-2125753784-1421327430-1801930383-2724848160-1098775576-1666854775";
    crate::testutil::set_dacl_from_sddl(
        &image_plain,
        &format!("D:P(D;;WD;;;OW)(D;;GRGX;;;{foreign_package_sid})(A;;FA;;;WD)(A;;GRGX;;;AC)"),
    );
    let image = image_plain.canonicalize().unwrap();
    assert!(
        host_write_dac_is_denied(&image),
        "the fixture must exercise the WRITE_DAC-free existing-access path"
    );
    let before = crate::testutil::stored_dacl_sddl(&image);
    assert!(
        before.contains(foreign_package_sid),
        "the fixture DACL must carry the foreign package deny: {before}"
    );
    let command = vec![image_plain.into_os_string().into_string().unwrap()];

    let (mut child, tmp, report) = spawn_server_sandboxed_with_report(&command, false)
        .await
        .map_err(|e| e.to_string())
        .unwrap();
    let (stdin, _stdout) = child.take_io().unwrap();
    drop(stdin);
    let status = tokio::time::timeout(std::time::Duration::from_secs(10), child.wait())
        .await
        .expect("the foreign-package-deny image timed out")
        .unwrap();
    assert!(status.success(), "{status}");
    assert_eq!(
        crate::testutil::stored_dacl_sddl(&image),
        before,
        "the unrelated foreign-package deny must not force an ACL mutation"
    );
    let cleanup = child.finish_windows_sandbox().await;
    assert!(
        cleanup.is_ok(),
        "Windows sandbox cleanup failed: {cleanup:?}"
    );
    drop(child);
    drop(tmp);

    let image_grant = report
        .plan
        .grants
        .iter()
        .find(|grant| {
            grant.origin == GrantOrigin::Runtime
                && matches!(
                    &grant.subject,
                    GrantSubject::FsPath { path, access: FsAccess::Execute }
                        if path == &image.to_string_lossy()
                )
        })
        .expect("carved image report entry");
    assert_eq!(image_grant.state, ControlState::Verified, "{image_grant:?}");
    assert!(
        image_grant.reason.as_deref().is_some_and(|r| {
            r.contains("ACL grant was not written") && r.contains("existing permissions verified")
        }),
        "the image must pass by launch-token verification rather than an ACL write: {image_grant:?}"
    );
}

#[cfg(windows)]
#[test]
fn writable_scan_keeps_ungrantable_exact_evidence() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let target_plain = fixture.path().join("payload.txt");
    std::fs::write(&target_plain, b"payload").unwrap();
    // The scan can read metadata, but the object is neither package-readable
    // nor writable by the owner. Because the scan root itself is writable,
    // this is a caller payload tree rather than a protected OS runtime: the
    // exact evidence must remain so grant application fails closed instead
    // of silently dropping a file the policy asked for.
    crate::testutil::set_dacl_from_sddl(&target_plain, "D:P(D;;WD;;;OW)(A;;0x120080;;;WD)");
    let target = target_plain.canonicalize().unwrap();

    let mut budget = SECRET_SCAN_MAX_ENTRIES;
    let scan = carved_grant_paths_for_discovery(&root, &mut budget, None, true, None).unwrap();
    assert!(scan.files.contains(&target));
    assert!(scan.file_identities.iter().any(|(path, _)| path == &target));
    assert!(!scan.unscanned.contains(&target));
}

#[cfg(windows)]
#[test]
fn payload_scan_root_disables_protected_runtime_filter() {
    let fixture = tempfile::tempdir().unwrap();
    let root_plain = fixture.path().join("payload-root");
    std::fs::create_dir(&root_plain).unwrap();
    std::fs::write(root_plain.join("payload.txt"), b"payload").unwrap();
    // The payload directory is host-enumerable but not ACL-writable, like
    // an installed read-only payload. The payload itself is neither
    // package-readable nor host-grantable.
    crate::testutil::set_dacl_from_sddl(&root_plain, "D:P(D;;WD;;;OW)(A;;FA;;;WD)(A;;GRGX;;;AC)");
    crate::testutil::set_dacl_from_sddl(
        root_plain.join("payload.txt").as_path(),
        "D:P(D;;WD;;;OW)(A;;0x120080;;;WD)",
    );
    let root = root_plain.canonicalize().unwrap();
    let payload = root.join("payload.txt");

    let mut filtered_policy = crate::policy::Policy::default();
    let filtered =
        carve_roots(&mut filtered_policy, std::slice::from_ref(&root), &[], None).unwrap();
    assert!(
        !filtered.files.contains(&payload),
        "the protected-runtime filter alone would omit this object"
    );
    assert!(filtered.ungrantable.contains(&payload));

    let mut payload_policy = crate::policy::Policy::default();
    let scopes = carve_roots_with_payload_roots(
        &mut payload_policy,
        std::slice::from_ref(&root),
        &[],
        None,
        std::slice::from_ref(&root),
    )
    .unwrap();
    assert!(
        scopes.files.contains(&payload),
        "a required payload root must retain exact evidence and fail closed in grant application"
    );
    assert!(scopes.file_identities.contains_key(&payload));
    assert!(
        !scopes.ungrantable.contains(&payload),
        "the object remains mandatory exact evidence rather than optional runtime evidence"
    );
}

#[cfg(windows)]
#[test]
fn overlapping_payload_scan_survives_optional_unscanned_boundary() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let blocked_plain = fixture.path().join("blocked");
    std::fs::create_dir(&blocked_plain).unwrap();
    let payload_root_plain = blocked_plain.join("payload-dir");
    std::fs::create_dir(&payload_root_plain).unwrap();
    let payload_plain = payload_root_plain.join("payload.txt");
    std::fs::write(&payload_plain, b"payload").unwrap();
    // The optional ancestor scan can open metadata but cannot enumerate
    // `blocked`. The strict payload scan starts beneath it; ordinary Windows
    // bypass-traverse behavior still lets the pinned root scan prove that
    // smaller tree exactly.
    crate::testutil::set_dacl_from_sddl(&blocked_plain, "D:P(D;;WD;;;OW)(A;;0x120080;;;WD)");
    crate::testutil::set_dacl_from_sddl(&payload_root_plain, "D:P(A;;FA;;;WD)");
    crate::testutil::set_dacl_from_sddl(&payload_plain, "D:P(A;;FA;;;WD)");
    let payload_root = payload_root_plain.canonicalize().unwrap();
    let payload = payload_plain.canonicalize().unwrap();

    let mut policy = crate::policy::Policy::default();
    let scopes = carve_roots_with_payload_roots(
        &mut policy,
        &[root.clone(), payload_root.clone()],
        &[],
        None,
        std::slice::from_ref(&payload_root),
    )
    .unwrap();
    assert!(
        scopes
            .unscanned
            .contains(&blocked_plain.canonicalize().unwrap()),
        "the optional ancestor scan must still record its own unknown boundary: {scopes:?}"
    );
    assert!(
        scopes.files.contains(&payload),
        "strict payload scan evidence must not be suppressed by the optional boundary: {scopes:?}"
    );
    assert!(
        scopes.directories.contains(&payload_root),
        "the strict scan root's listing evidence must survive as well: {scopes:?}"
    );
    assert!(
        policy
            .fs
            .read_only
            .contains(&payload.to_string_lossy().into_owned()),
        "the required payload must remain spelled in the discovery policy: {:?}",
        policy.fs.read_only
    );
    assert!(scopes.file_identities.contains_key(&payload));
}

#[cfg(windows)]
#[tokio::test]
async fn overlapping_unscanned_ancestor_still_launches_exact_payload_image() {
    if crate::testutil::run_in_isolated_test_process_with_env(
        "legislator::tools_list::tests::overlapping_unscanned_ancestor_still_launches_exact_payload_image",
        [("MCP_WRIT_WINDOWS_LPAC", std::ffi::OsStr::new("0"))].as_slice(),
    ) {
        return;
    }

    let fixture = crate::testutil::real_tempdir().unwrap();
    let base_plain = fixture.path().join("base");
    let blocked_plain = base_plain.join("blocked");
    let payload_plain = blocked_plain.join("payload");
    let bin_plain = payload_plain.join("bin");
    std::fs::create_dir_all(&bin_plain).unwrap();
    let blocked = blocked_plain.canonicalize().unwrap();
    let image_plain = bin_plain.join("python.exe");
    crate::testutil::compile_windows_fixture("windows_discovery_idle.rs", &image_plain);
    let script_plain = payload_plain.join("server.py");
    std::fs::write(&script_plain, b"# workload entry point\n").unwrap();
    let pyvenv_plain = payload_plain.join("pyvenv.cfg");
    std::fs::write(&pyvenv_plain, format!("home = {}\n", base_plain.display())).unwrap();
    crate::testutil::set_dacl_from_sddl(&blocked_plain, "D:P(D;;WD;;;OW)(A;;0x120080;;;WD)");
    crate::testutil::set_dacl_from_sddl(&payload_plain, "D:P(A;;FA;;;WD)");
    crate::testutil::set_dacl_from_sddl(&bin_plain, "D:P(A;;FA;;;WD)");
    crate::testutil::set_dacl_from_sddl(&script_plain, "D:P(A;;FA;;;WD)");
    crate::testutil::set_dacl_from_sddl(&pyvenv_plain, "D:P(A;;FA;;;WD)");
    crate::testutil::set_dacl_from_sddl(&image_plain, "D:P(D;;WD;;;OW)(A;;FA;;;WD)(A;;GRGX;;;AC)");
    let image = image_plain.canonicalize().unwrap();
    let script = script_plain.canonicalize().unwrap();
    let command = vec![
        image.to_string_lossy().into_owned(),
        script.to_string_lossy().into_owned(),
    ];
    let (_policy, scopes, _) = discovery_policy(
        &command,
        fixture.path(),
        false,
        Some(&image),
        Some(&image),
        &[],
    )
    .unwrap();
    assert!(
        scopes.unscanned.contains(&blocked),
        "the optional install-prefix scan must still record its unknown boundary: {scopes:?}"
    );
    assert!(
        scopes.files.contains(&image),
        "the strict payload scan must retain exact image evidence through that boundary: {scopes:?}"
    );

    let (mut child, tmp) = spawn_server_sandboxed(&command, false)
        .await
        .map_err(|e| e.to_string())
        .unwrap();
    let (stdin, _stdout) = child.take_io().unwrap();
    drop(stdin);
    let status = tokio::time::timeout(std::time::Duration::from_secs(10), child.wait())
        .await
        .expect("the exact overlap image timed out")
        .unwrap();
    drop(child);
    drop(tmp);
    assert!(status.success(), "{status}");
}

#[cfg(windows)]
#[test]
fn overlapping_payload_scan_survives_optional_ungrantable_record() {
    let fixture = tempfile::tempdir().unwrap();
    let protected_plain = fixture.path().join("protected");
    std::fs::create_dir(&protected_plain).unwrap();
    crate::testutil::set_dacl_from_sddl(&protected_plain, "D:P(D;;WD;;;OW)(A;;FA;;;WD)");
    let payload_root_plain = protected_plain.join("payload-dir");
    std::fs::create_dir(&payload_root_plain).unwrap();
    let payload_plain = payload_root_plain.join("payload.txt");
    std::fs::write(&payload_plain, b"payload").unwrap();
    crate::testutil::set_dacl_from_sddl(&payload_root_plain, "D:P(A;;FA;;;WD)");
    crate::testutil::set_dacl_from_sddl(&payload_plain, "D:P(D;;WD;;;OW)(A;;0x120080;;;WD)");
    let protected_root = protected_plain.canonicalize().unwrap();
    let payload_root = payload_root_plain.canonicalize().unwrap();
    let payload = payload_plain.canonicalize().unwrap();

    let mut policy = crate::policy::Policy::default();
    let scopes = carve_roots_with_payload_roots(
        &mut policy,
        &[protected_root.clone(), payload_root.clone()],
        &[],
        None,
        std::slice::from_ref(&payload_root),
    )
    .unwrap();
    assert!(
        scopes.ungrantable.contains(&payload),
        "the optional protected-root scan must expose the overlap this test merges: {scopes:?}"
    );
    assert!(
        scopes.files.contains(&payload),
        "strict exact evidence must win over the optional ungrantable marker: {scopes:?}"
    );
    assert!(scopes.file_identities.contains_key(&payload));
    assert!(scopes.directories.contains(&payload_root));
    assert!(
        policy
            .fs
            .read_only
            .contains(&payload.to_string_lossy().into_owned()),
        "the merged grant plan must carry the payload into grant application: {:?}",
        policy.fs.read_only
    );
}

#[cfg(windows)]
#[test]
fn discovery_policy_keeps_required_payload_evidence_in_protected_root() {
    let fixture = tempfile::tempdir().unwrap();
    let bin = fixture.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let exe_plain = bin.join("server.exe");
    std::fs::write(&exe_plain, b"fixture").unwrap();
    let payload_root_plain = fixture.path().join("payload-root");
    std::fs::create_dir(&payload_root_plain).unwrap();
    let payload_plain = payload_root_plain.join("payload.txt");
    std::fs::write(&payload_plain, b"payload").unwrap();
    crate::testutil::set_dacl_from_sddl(
        &payload_root_plain,
        "D:P(D;;WD;;;OW)(A;;FA;;;WD)(A;;GRGX;;;AC)",
    );
    crate::testutil::set_dacl_from_sddl(&payload_plain, "D:P(D;;WD;;;OW)(A;;0x120080;;;WD)");
    let exe = exe_plain.canonicalize().unwrap();
    let payload = payload_plain.canonicalize().unwrap();
    let command = vec![
        exe.to_string_lossy().into_owned(),
        payload.to_string_lossy().into_owned(),
    ];

    let (_policy, scopes, _) =
        discovery_policy(&command, fixture.path(), false, Some(&exe), Some(&exe), &[]).unwrap();
    assert!(
        scopes.files.contains(&payload),
        "the command argument's payload must remain mandatory exact evidence: {scopes:?}"
    );
    assert!(scopes.file_identities.contains_key(&payload));
}

#[cfg(windows)]
#[test]
fn discovery_policy_keeps_node_modules_evidence_in_protected_root() {
    let fixture = tempfile::tempdir().unwrap();
    let bin = fixture.path().join("bin");
    let project = fixture.path().join("project");
    let src = project.join("src");
    let node_modules = project.join("node_modules");
    std::fs::create_dir(&bin).unwrap();
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir(&node_modules).unwrap();
    let exe_plain = bin.join("server.exe");
    let script_plain = src.join("server.js");
    let payload_plain = node_modules.join("dependency.js");
    std::fs::write(&exe_plain, b"fixture").unwrap();
    std::fs::write(&script_plain, b"require('./dependency')").unwrap();
    crate::testutil::set_dacl_from_sddl(&node_modules, "D:P(D;;WD;;;OW)(A;;FA;;;WD)(A;;GRGX;;;AC)");
    std::fs::write(&payload_plain, b"module.exports = 1").unwrap();
    crate::testutil::set_dacl_from_sddl(&payload_plain, "D:P(D;;WD;;;OW)(A;;0x120080;;;WD)");
    let exe = exe_plain.canonicalize().unwrap();
    let script = script_plain.canonicalize().unwrap();
    let payload = payload_plain.canonicalize().unwrap();
    let command = vec![
        exe.to_string_lossy().into_owned(),
        script.to_string_lossy().into_owned(),
    ];

    let (_policy, scopes, _) =
        discovery_policy(&command, fixture.path(), false, Some(&exe), Some(&exe), &[]).unwrap();
    assert!(
        scopes.files.contains(&payload),
        "node_modules evidence outside the direct argument parent must stay mandatory: {scopes:?}"
    );
    assert!(scopes.file_identities.contains_key(&payload));
    assert!(
        !scopes.ungrantable.contains(&payload),
        "a workload dependency must not remain optional ungrantable evidence: {scopes:?}"
    );
}

#[cfg(windows)]
#[tokio::test]
async fn node_modules_metadata_dependency_fails_before_resume() {
    if crate::testutil::run_in_isolated_test_process_with_env(
        "legislator::tools_list::tests::node_modules_metadata_dependency_fails_before_resume",
        [("MCP_WRIT_WINDOWS_LPAC", std::ffi::OsStr::new("0"))].as_slice(),
    ) {
        return;
    }

    let fixture = crate::testutil::real_tempdir().unwrap();
    let bin = fixture.path().join("bin");
    let project = fixture.path().join("project");
    let src = project.join("src");
    let node_modules = project.join("node_modules");
    std::fs::create_dir(&bin).unwrap();
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir(&node_modules).unwrap();
    let image_plain = bin.join("probe.exe");
    crate::testutil::compile_windows_fixture("windows_discovery_idle.rs", &image_plain);
    let script_plain = src.join("server.js");
    let payload_plain = node_modules.join("dependency.js");
    std::fs::write(&script_plain, b"require('./dependency')").unwrap();
    crate::testutil::set_dacl_from_sddl(&node_modules, "D:P(D;;WD;;;OW)(A;;FA;;;WD)(A;;GRGX;;;AC)");
    std::fs::write(&payload_plain, b"module.exports = 1").unwrap();
    crate::testutil::set_dacl_from_sddl(&payload_plain, "D:P(D;;WD;;;OW)(A;;0x120080;;;WD)");
    let image = image_plain.canonicalize().unwrap();
    let script = script_plain.canonicalize().unwrap();
    let command = vec![
        image.to_string_lossy().into_owned(),
        script.to_string_lossy().into_owned(),
    ];

    match spawn_server_sandboxed(&command, false).await {
        Ok((child, tmp)) => {
            drop(child);
            drop(tmp);
            panic!("a metadata-only node_modules dependency must not reach resume");
        }
        Err(err) => {
            let text = err.to_string();
            assert!(
                text.contains("grant-application"),
                "the mandatory dependency check must keep its pre-resume stage: {text}"
            );
            assert!(
                text.contains("dependency.js"),
                "the failure must name the exact dependency evidence, not an unrelated root: {text}"
            );
        }
    }
}

#[cfg(windows)]
#[test]
fn protected_scan_lpac_keeps_exact_evidence_for_token_verifier() {
    if crate::testutil::run_in_isolated_test_process_with_env(
        "legislator::tools_list::tests::protected_scan_lpac_keeps_exact_evidence_for_token_verifier",
        &[("MCP_WRIT_WINDOWS_LPAC", std::ffi::OsStr::new("1"))],
    ) {
        return;
    }
    let fixture = protected_scan_fixture();
    let scan = scan_protected_fixture(&fixture);

    assert!(
        !scan.unscanned.contains(&fixture.root),
        "LPAC must fail closed in the launch-token verifier, not discard scan evidence"
    );
    assert!(scan.files.contains(&fixture.ambient));
    assert!(scan.files.contains(&fixture.runtime));
    assert!(
        scan.ungrantable.contains(&fixture.blocked),
        "the unusable optional subtree is still scan-filtered"
    );
    assert!(
        scan.files.contains(&fixture.blocked.join("hidden.txt")),
        "LPAC classification must not suppress exact evidence for scanned reachable children"
    );
}

#[cfg(windows)]
#[test]
fn permission_denied_preserved_root_grant_does_not_survive() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    std::fs::write(root.join("payload.txt"), b"payload").unwrap();
    crate::testutil::set_dacl_from_sddl(&root, "D:P(D;;GR;;;WD)(A;;FA;;;WD)");

    let mut policy = crate::policy::Policy::default();
    policy.fs.read_only = vec![format!("{}/**", root.display())];
    let preserve = [root.clone()];
    let carve = carve_roots_with_limit(
        &mut policy,
        std::slice::from_ref(&root),
        &preserve,
        None,
        100,
    );
    crate::testutil::set_dacl_from_sddl(&root, "D:P(A;OICI;FA;;;WD)");
    carve.unwrap();
    assert!(
        !policy
            .fs
            .read_only
            .iter()
            .any(|grant| grant_names_dir(grant, &root)),
        "a root the scan could not enumerate must not keep recursive access: {:?}",
        policy.fs.read_only
    );
}

#[cfg(windows)]
#[test]
fn incomplete_scan_does_not_keep_a_preserved_recursive_grant() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let denied = root.join("denied");
    std::fs::create_dir(&denied).unwrap();
    let payload = root.join("payload.txt");
    std::fs::write(&payload, b"payload").unwrap();
    crate::testutil::set_dacl_from_sddl(&denied, "D:P(D;;GR;;;WD)(A;;FA;;;WD)");

    let mut policy = crate::policy::Policy::default();
    policy.fs.read_only = vec![format!("{}/**", root.display())];
    let preserve = [root.clone()];
    let carve = carve_roots_with_limit(
        &mut policy,
        std::slice::from_ref(&root),
        &preserve,
        None,
        100,
    );
    crate::testutil::set_dacl_from_sddl(&denied, "D:P(A;OICI;FA;;;WD)");
    carve.unwrap();
    assert!(
        !policy
            .fs
            .read_only
            .iter()
            .any(|grant| grant_names_dir(grant, &root)),
        "an incomplete scan must not leave the recursive grant behind: {:?}",
        policy.fs.read_only
    );
    assert!(
        policy
            .fs
            .read_only
            .contains(&payload.to_string_lossy().into_owned()),
        "readable siblings must remain exact grants: {:?}",
        policy.fs.read_only
    );
}

#[cfg(windows)]
#[test]
fn unwritable_descendant_seals_ancestor_collapse_candidates() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let pkg = root.join("pkg");
    let protected = pkg.join("protected");
    let lib = root.join("lib");
    std::fs::create_dir_all(&protected).unwrap();
    std::fs::create_dir(&lib).unwrap();
    for n in 0..8 {
        std::fs::write(pkg.join(format!("payload_{n}.py")), b"x = 1").unwrap();
    }
    for n in 0..6 {
        std::fs::write(lib.join(format!("mod_{n}.py")), b"x = 1").unwrap();
    }
    crate::testutil::set_dacl_from_sddl(&protected, "D:P(D;;WD;;;OW)(A;;FA;;;WD)");

    let mut policy = crate::policy::Policy::default();
    policy.fs.read_only = vec![format!("{}/**", root.display())];
    let grants =
        carve_roots_with_limit(&mut policy, std::slice::from_ref(&root), &[], None, 13).unwrap();
    assert!(grants.collapsed.contains(&lib));
    for sealed in [&root, &pkg, &protected] {
        assert!(
            !grants.collapsed.contains(sealed),
            "an unwritable descendant must seal its collapse ancestors: {sealed:?} in {:?}",
            grants.collapsed
        );
    }
}

#[cfg(windows)]
#[test]
fn secret_elsewhere_does_not_prevent_safe_collapse_or_fallback_evidence() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let lib = root.join("lib");
    std::fs::create_dir(&lib).unwrap();
    std::fs::write(root.join(".env"), b"KEY=x").unwrap();
    let file_count = SECRET_CARVE_MAX_GRANTS + 1;
    for n in 0..file_count {
        std::fs::write(lib.join(format!("payload_{n}.py")), b"x = 1").unwrap();
    }
    let mut policy = crate::policy::Policy::default();
    policy.fs.read_only = vec![format!("{}/**", root.display())];
    let grants =
        carve_roots_with_limit(&mut policy, std::slice::from_ref(&root), &[], None, 64).unwrap();
    assert!(grants.collapsed.contains(&lib));
    assert!(!grants.collapsed.contains(&root));
    let (files, directories) = grants.collapsed_exact.get(&lib).unwrap();
    assert_eq!(files.len(), file_count);
    assert!(files.contains(&lib.join("payload_0.py")));
    assert!(directories.contains(&lib));
    let env = root.join(".env").to_string_lossy().into_owned();
    assert!(
        policy
            .fs
            .read_only
            .iter()
            .all(|grant| !crate::policy::validator::covers_or_same(grant, &env)),
        "the reserved secret must not be granted: {:?}",
        policy.fs.read_only
    );
}

#[tokio::test]
async fn a_runtime_change_discards_the_answer_and_gets_one_more_attempt() {
    let changed = || Err(ToolsListError::RuntimeChanged(PathBuf::from("lib/os.pyc")));
    for (outcomes, attempts, answer) in [
        (vec![Ok(1)], 1, Some(1)),
        (vec![changed(), Ok(2)], 2, Some(2)),
        (vec![changed(), changed(), Ok(3)], 2, None),
    ] {
        let mut outcomes = outcomes.into_iter();
        let mut made = 0;
        let result = repeat_once_if_runtime_changed(|| {
            made += 1;
            std::future::ready(outcomes.next().unwrap())
        })
        .await;
        assert_eq!(made, attempts);
        match (result, answer) {
            (Ok(got), Some(expected)) => assert_eq!(got, expected),
            (Err(error), None) => {
                let message = error.to_string();
                assert!(message.contains("lib/os.pyc"), "{message}");
                assert!(message.contains("run the command again"), "{message}");
            }
            (result, _) => panic!("{result:?} after {made} attempts"),
        }
    }

    let mut made = 0;
    let other = repeat_once_if_runtime_changed(|| {
        made += 1;
        std::future::ready(Err::<(), _>(ToolsListError::ParseError("bad".into())))
    })
    .await;
    assert!(matches!(other, Err(ToolsListError::ParseError(_))));
    assert_eq!(made, 1);
}

#[test]
fn only_a_changed_path_makes_a_refused_launch_repeatable() {
    use crate::error::{SandboxStage, WardenError};
    let changed = WardenError::ScannedPathChanged {
        path: PathBuf::from("lib/os.pyc"),
        detail: "gone".into(),
    };
    assert!(matches!(
        sandboxed_spawn_error(changed, false),
        ToolsListError::RuntimeChanged(path) if path == Path::new("lib/os.pyc")
    ));
    let refused = WardenError::sandbox_setup(SandboxStage::Prepare, "no Landlock");
    let error = sandboxed_spawn_error(refused, false);
    assert!(matches!(error, ToolsListError::ProcessSpawn(_)));
    assert!(error.to_string().contains("no Landlock"), "{error}");
}

/// Discovery runs a server nobody has reviewed. The macOS profile already
/// names the system files a program needs, so the policy adds no system tree
/// to them, least of all `/dev` with the user's other terminals.
#[cfg(target_os = "macos")]
#[test]
fn discovery_grants_no_system_tree_on_macos() {
    let tmpdir = tempfile::tempdir().unwrap();
    let command = ["/bin/sh".to_string()];
    let sh = Path::new("/bin/sh");
    let (policy, _, _) =
        grants::discovery_policy(&command, tmpdir.path(), false, Some(sh), Some(sh), &[]).unwrap();
    for path in ["/dev/ttys000", "/usr/local/etc/file", "/etc/ssl/file"] {
        assert!(
            !policy
                .fs
                .read_only
                .iter()
                .any(|grant| crate::policy::validator::covers_or_same(grant, path)),
            "{path}: {:?}",
            policy.fs.read_only
        );
    }
}

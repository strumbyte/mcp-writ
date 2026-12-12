//! Focused checks for the shared `open_path_server` fixture cache. The
//! cache-policy legs inject a synthetic artifact so they exercise miss,
//! hit, race, interruption, and corruption behavior without paying for
//! repeated rustc builds; the prebuild leg performs the one real build.

#[path = "common/open_path_fixture.rs"]
mod open_path_fixture;

use std::path::PathBuf;

use open_path_fixture::{
    OpenPathFixtureIdentity, OpenPathFixtureOrigin,
    ensure_open_path_fixture_at_root_with_test_artifact,
    ensure_open_path_fixture_at_root_with_test_build,
};

fn test_identity() -> OpenPathFixtureIdentity {
    open_path_fixture::open_path_fixture_identity_for_test(
        b"open path fixture source",
        b"rustc 1.99.0 test\nbinary: rustc\nhost: test-target\n",
        "test-target",
        "-O",
    )
}

fn artifact_bytes() -> &'static [u8] {
    b"synthetic open-path fixture artifact"
}

struct RootGuard(PathBuf);

impl RootGuard {
    fn new(label: &str) -> Self {
        Self(
            open_path_fixture::create_write_restricted_private_dir(label)
                .unwrap_or_else(|e| panic!("create write-restricted cache test root: {e}")),
        )
    }

    fn from_path(path: PathBuf) -> Self {
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for RootGuard {
    fn drop(&mut self) {
        #[allow(clippy::permissions_set_readonly_false)]
        fn writable(path: &std::path::Path) {
            if let Ok(meta) = std::fs::symlink_metadata(path) {
                if meta.is_dir() {
                    if let Ok(entries) = std::fs::read_dir(path) {
                        for entry in entries.flatten() {
                            writable(&entry.path());
                        }
                    }
                } else if meta.is_file() {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ =
                            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
                    }
                    #[cfg(windows)]
                    {
                        let mut perms = meta.permissions();
                        perms.set_readonly(false);
                        let _ = std::fs::set_permissions(path, perms);
                    }
                }
            }
        }
        writable(&self.0);
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Option<std::process::Child>);

impl ChildGuard {
    fn new(child: std::process::Child) -> Self {
        Self(Some(child))
    }

    fn wait_with_output(mut self) -> std::io::Result<std::process::Output> {
        let child = self.0.take().expect("child still owned by guard");
        child.wait_with_output()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let Some(mut child) = self.0.take() else {
            return;
        };
        match child.try_wait() {
            Ok(Some(_)) => {}
            _ => {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

fn wait_for_path(
    path: &std::path::Path,
    timeout: std::time::Duration,
    description: &str,
) -> Result<(), String> {
    let started = std::time::Instant::now();
    while !path.is_file() {
        if started.elapsed() >= timeout {
            return Err(format!(
                "timed out waiting for {description} at {}",
                path.display()
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    Ok(())
}

fn ensure_with_test_artifact(
    root: &std::path::Path,
    identity: &OpenPathFixtureIdentity,
) -> open_path_fixture::OpenPathFixture {
    ensure_open_path_fixture_at_root_with_test_artifact(root, identity, artifact_bytes())
        .unwrap_or_else(|e| panic!("fixture cache operation failed: {e}"))
}

fn assert_readonly_artifact(path: &std::path::Path) {
    let meta = std::fs::symlink_metadata(path).expect("artifact metadata");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(meta.mode() & 0o222, 0, "artifact must not be writable");
        assert_ne!(meta.mode() & 0o111, 0, "artifact must stay executable");
    }
    #[cfg(windows)]
    assert!(meta.permissions().readonly(), "artifact must be readonly");
}

#[allow(clippy::permissions_set_readonly_false)]
fn make_writable(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .expect("make cached artifact writable for corruption leg");
    }
    #[cfg(windows)]
    {
        let mut perms = std::fs::metadata(path)
            .expect("artifact metadata")
            .permissions();
        perms.set_readonly(false);
        std::fs::set_permissions(path, perms).expect("clear readonly attribute");
    }
}

#[test]
fn process_lookup_revalidates_and_repairs_shared_fixture() {
    const CHILD_ENV: &str = "MCP_WRIT_OPEN_PATH_REVALIDATE_CHILD";

    if std::env::var_os(CHILD_ENV).is_some() {
        let first = open_path_fixture::compiled_open_path_fixture_detailed()
            .unwrap_or_else(|e| panic!("first real fixture lookup failed: {e}"));
        assert_eq!(
            first.origin,
            OpenPathFixtureOrigin::CacheBuilt,
            "the isolated override cache must build the first fixture"
        );
        let original = std::fs::read(&first.path).expect("read original fixture");
        let original_permissions = std::fs::metadata(&first.path)
            .expect("artifact metadata before corruption")
            .permissions();
        make_writable(&first.path);
        let mut corrupted = original.clone();
        corrupted[0] ^= 1;
        std::fs::write(&first.path, &corrupted).expect("corrupt cached fixture byte");
        std::fs::set_permissions(&first.path, original_permissions)
            .expect("restore cached fixture permissions");

        let second = open_path_fixture::compiled_open_path_fixture_detailed()
            .unwrap_or_else(|e| panic!("second real fixture lookup failed: {e}"));
        assert_eq!(second.path, first.path);
        assert_eq!(
            second.origin,
            OpenPathFixtureOrigin::CacheBuilt,
            "the second lookup must repair the rejected cache entry"
        );
        assert!(
            std::fs::read(&second.path).expect("read repaired fixture") != corrupted,
            "the repaired fixture must not reuse the corrupted bytes"
        );
        return;
    }

    let root = RootGuard::new("revalidate-process-cache");
    let exe = std::env::current_exe().expect("current test binary");
    let child = std::process::Command::new(&exe)
        .arg("process_lookup_revalidates_and_repairs_shared_fixture")
        .arg("--exact")
        .arg("--nocapture")
        .env(CHILD_ENV, "1")
        .env(open_path_fixture::OPEN_PATH_FIXTURE_CACHE_ENV, root.path())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn cache revalidation child");
    let output = ChildGuard::new(child)
        .wait_with_output()
        .expect("wait for cache revalidation child");
    assert!(
        output.status.success(),
        "cache revalidation child failed: {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn process_lookup_reuses_retained_staging_without_compiling_again() {
    const CHILD_ENV: &str = "MCP_WRIT_OPEN_PATH_STAGING_REUSE_CHILD";
    const LOG_ENV: &str = "MCP_WRIT_RUSTC_COMPILE_LOG";
    const REAL_RUSTC_ENV: &str = "MCP_WRIT_REAL_RUSTC";

    if std::env::var_os(CHILD_ENV).is_some() {
        let log = PathBuf::from(std::env::var_os(LOG_ENV).expect("rustc compile log path"));
        let compile_count = || {
            std::fs::read_to_string(&log)
                .map(|text| text.lines().count())
                .unwrap_or(0)
        };
        let first = open_path_fixture::compiled_open_path_fixture_detailed()
            .unwrap_or_else(|e| panic!("first cache fixture lookup failed: {e}"));
        assert_eq!(first.origin, OpenPathFixtureOrigin::CacheBuilt);
        let hit = open_path_fixture::compiled_open_path_fixture_detailed()
            .unwrap_or_else(|e| panic!("cache-hit fixture lookup failed: {e}"));
        assert_eq!(hit.origin, OpenPathFixtureOrigin::CacheHit);
        assert_eq!(hit.path, first.path);

        let final_dir = first
            .path
            .parent()
            .expect("cache artifact parent")
            .to_path_buf();
        let preserved = final_dir
            .parent()
            .expect("cache root")
            .join("preserved-final-entry");
        std::fs::rename(&final_dir, &preserved).expect("move valid cache entry aside");
        std::fs::write(&final_dir, b"not a cache entry").expect("block final cache entry");

        let second = open_path_fixture::compiled_open_path_fixture_detailed()
            .unwrap_or_else(|e| panic!("staging fallback lookup failed: {e}"));
        assert_eq!(second.origin, OpenPathFixtureOrigin::PrivateFallback);
        assert_ne!(second.path, first.path);
        let compiles_before_reuse = compile_count();
        let third = open_path_fixture::compiled_open_path_fixture_detailed()
            .unwrap_or_else(|e| panic!("retained staging lookup failed: {e}"));
        assert_eq!(third.origin, OpenPathFixtureOrigin::PrivateFallback);
        assert_eq!(third.path, second.path);
        assert_eq!(
            compile_count(),
            compiles_before_reuse,
            "reusing a retained staging fixture must not compile again"
        );
        return;
    }

    let root = RootGuard::from_path(
        open_path_fixture::create_write_restricted_executable_private_dir("staging-reuse-cache")
            .unwrap_or_else(|e| panic!("create executable staging-reuse test root: {e}")),
    );
    let wrapper_bin = root.path().join("wrapper-bin");
    std::fs::create_dir(&wrapper_bin).expect("create rustc wrapper directory");
    let real_rustc = std::env::var_os("PATH")
        .map(|path| {
            std::env::split_paths(&path)
                .filter_map(|dir| {
                    let candidate = dir.join(format!("rustc{}", std::env::consts::EXE_SUFFIX));
                    candidate.is_file().then_some(candidate)
                })
                .next()
                .expect("find real rustc in PATH")
        })
        .expect("PATH must contain rustc");
    let wrapper_source = root.path().join("rustc-wrapper.rs");
    std::fs::write(
        &wrapper_source,
        r#"use std::ffi::OsStr;
use std::io::Write;

fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.iter().any(|arg| arg == OsStr::new("-o")) {
        if let Some(log) = std::env::var_os("MCP_WRIT_RUSTC_COMPILE_LOG") {
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(log)
            {
                let _ = writeln!(file, "compile");
            }
        }
    }
    let real = std::env::var_os("MCP_WRIT_REAL_RUSTC").expect("real rustc path");
    let status = std::process::Command::new(real)
        .args(&args)
        .status()
        .expect("run real rustc");
    std::process::exit(status.code().unwrap_or(1));
}
"#,
    )
    .expect("write rustc wrapper source");
    let wrapper_rustc = wrapper_bin.join(format!("rustc{}", std::env::consts::EXE_SUFFIX));
    let build = std::process::Command::new(&real_rustc)
        .arg("-O")
        .arg("-o")
        .arg(&wrapper_rustc)
        .arg(&wrapper_source)
        .output()
        .expect("run rustc for wrapper helper");
    assert!(
        build.status.success(),
        "build rustc wrapper helper: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    let mut path_entries = vec![wrapper_bin];
    if let Some(path) = std::env::var_os("PATH") {
        path_entries.extend(std::env::split_paths(&path));
    }
    let child_path = std::env::join_paths(path_entries).expect("build child PATH");
    let compile_log = root.path().join("rustc-compiles.log");
    std::fs::write(&compile_log, b"").expect("create empty compile log");

    let exe = std::env::current_exe().expect("current test binary");
    let child = std::process::Command::new(&exe)
        .arg("process_lookup_reuses_retained_staging_without_compiling_again")
        .arg("--exact")
        .arg("--nocapture")
        .env(CHILD_ENV, "1")
        .env(LOG_ENV, &compile_log)
        .env(REAL_RUSTC_ENV, &real_rustc)
        .env(open_path_fixture::OPEN_PATH_FIXTURE_CACHE_ENV, root.path())
        .env("PATH", child_path)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn staging reuse child");
    let output = ChildGuard::new(child)
        .wait_with_output()
        .expect("wait for staging reuse child");
    assert!(
        output.status.success(),
        "staging reuse child failed: {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn process_lookup_reuses_and_cleans_valid_private_fallback() {
    const CHILD_ENV: &str = "MCP_WRIT_OPEN_PATH_PRIVATE_CHILD";
    const RESULT_ENV: &str = "MCP_WRIT_OPEN_PATH_PRIVATE_RESULT";

    if std::env::var_os(CHILD_ENV).is_some() {
        let first = open_path_fixture::compiled_open_path_fixture_detailed()
            .unwrap_or_else(|e| panic!("first private fixture lookup failed: {e}"));
        assert_eq!(first.origin, OpenPathFixtureOrigin::PrivateFallback);
        assert!(first.path.is_file(), "first private fixture must exist");
        let second = open_path_fixture::compiled_open_path_fixture_detailed()
            .unwrap_or_else(|e| panic!("second private fixture lookup failed: {e}"));
        assert_eq!(second.origin, OpenPathFixtureOrigin::PrivateFallback);
        assert_eq!(
            second.path, first.path,
            "a validated private fixture should be reused within the process"
        );
        let result = std::env::var_os(RESULT_ENV).expect("private result path");
        std::fs::write(result, first.path.display().to_string()).expect("write private result");
        return;
    }

    let root = RootGuard::new("private-reuse-cache");
    let rejected_cache_root = root.path().join("cache-root-is-a-file");
    std::fs::write(&rejected_cache_root, b"not a directory").expect("write rejected cache root");
    let result = root.path().join("private-fixture-path");
    let private_parent = root.path().join("private-parent");
    std::fs::create_dir(&private_parent).expect("create private parent");
    let exe = std::env::current_exe().expect("current test binary");
    let child = std::process::Command::new(&exe)
        .arg("process_lookup_reuses_and_cleans_valid_private_fallback")
        .arg("--exact")
        .arg("--nocapture")
        .env(CHILD_ENV, "1")
        .env(RESULT_ENV, &result)
        .env(
            open_path_fixture::OPEN_PATH_FIXTURE_CACHE_ENV,
            &rejected_cache_root,
        )
        .env("LOCALAPPDATA", "not-absolute")
        .env("USERPROFILE", "not-absolute")
        .env("HOME", "not-absolute")
        .env("XDG_CACHE_HOME", "not-absolute")
        .env("TMP", &private_parent)
        .env("TEMP", &private_parent)
        .env("TMPDIR", &private_parent)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn private fixture reuse child");
    let output = ChildGuard::new(child)
        .wait_with_output()
        .expect("wait for private fixture reuse child");
    assert!(
        output.status.success(),
        "private fixture reuse child failed: {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let path = PathBuf::from(
        std::fs::read_to_string(&result)
            .expect("read private fixture result")
            .trim(),
    );
    assert!(
        !path.exists(),
        "process exit must clean the retained private fallback artifact"
    );
}

#[test]
fn compile_failure_preserves_compiler_and_fallback_prerequisite_diagnostics() {
    const CHILD_ENV: &str = "MCP_WRIT_OPEN_PATH_FAKE_RUSTC_CHILD";

    if std::env::var_os(CHILD_ENV).is_some() {
        let err = open_path_fixture::compiled_open_path_fixture_detailed()
            .expect_err("the fake rustc must make the fixture build fail");
        assert!(
            matches!(
                err,
                open_path_fixture::OpenPathFixtureError::CompileFailed(_)
            ),
            "a compiler failure must remain CompileFailed even when fallback allocation fails: {err}"
        );
        let text = err.to_string();
        assert!(
            text.contains("intentional fake rustc failure"),
            "compiler diagnostic missing from: {text}"
        );
        assert!(
            text.contains("no write-restricted private fixture directory"),
            "fallback allocation diagnostic missing from: {text}"
        );
        assert!(
            text.contains("previous cache-root compiler diagnostics"),
            "cache-root diagnostic separator missing from: {text}"
        );
        return;
    }

    let root = RootGuard::new("compile-failure-diagnostic-cache");
    let cache = root.path().join("cache");
    let blocked_parent = root.path().join("blocked-private-parent");
    std::fs::write(&blocked_parent, b"not a directory").expect("write blocked private parent");
    let fake_bin = root.path().join("fake-bin");
    std::fs::create_dir(&fake_bin).expect("create fake rustc directory");
    let fake_source = root.path().join("fake-rustc.rs");
    std::fs::write(
        &fake_source,
        r#"fn main() {
    if std::env::args().any(|arg| arg == "-vV") {
        println!("rustc 1.99.0 fake\nbinary: rustc\nhost: fake-target\n");
        return;
    }
    eprintln!("intentional fake rustc failure");
    std::process::exit(73);
}
"#,
    )
    .expect("write fake rustc source");
    let fake_rustc = fake_bin.join(if cfg!(windows) { "rustc.exe" } else { "rustc" });
    let build = std::process::Command::new("rustc")
        .arg("-O")
        .arg("-o")
        .arg(&fake_rustc)
        .arg(&fake_source)
        .output()
        .expect("run rustc for fake rustc helper");
    assert!(
        build.status.success(),
        "build fake rustc helper: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    let mut path_entries = vec![fake_bin];
    if let Some(path) = std::env::var_os("PATH") {
        path_entries.extend(std::env::split_paths(&path));
    }
    let child_path = std::env::join_paths(path_entries).expect("build child PATH");

    let exe = std::env::current_exe().expect("current test binary");
    let child = std::process::Command::new(&exe)
        .arg("compile_failure_preserves_compiler_and_fallback_prerequisite_diagnostics")
        .arg("--exact")
        .arg("--nocapture")
        .env(CHILD_ENV, "1")
        .env(open_path_fixture::OPEN_PATH_FIXTURE_CACHE_ENV, &cache)
        .env("PATH", child_path)
        .env("LOCALAPPDATA", &blocked_parent)
        .env("USERPROFILE", &blocked_parent)
        .env("HOME", &blocked_parent)
        .env("XDG_CACHE_HOME", &blocked_parent)
        .env("TMP", &blocked_parent)
        .env("TEMP", &blocked_parent)
        .env("TMPDIR", &blocked_parent)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn compile-failure diagnostic child");
    let output = ChildGuard::new(child)
        .wait_with_output()
        .expect("wait for compile-failure diagnostic child");
    assert!(
        output.status.success(),
        "compile-failure diagnostic child failed: {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn prebuilds_shared_open_path_fixture() {
    let fixture = open_path_fixture::compiled_open_path_fixture_detailed()
        .unwrap_or_else(|e| panic!("real fixture prebuild failed: {e}"));
    assert!(fixture.path.is_file(), "prebuilt fixture must exist");
    if fixture.origin == OpenPathFixtureOrigin::PrivateFallback {
        eprintln!("shared fixture cache unavailable; real fixture used the private fallback");
    }
}

#[test]
fn parallel_first_build_publishes_one_valid_artifact() {
    let root = RootGuard::new("parallel-cache");
    let identity = test_identity();
    let stale = root.path().join("mcp-writ-open-path-interrupted-build");
    std::fs::create_dir(&stale).expect("create stale build directory");
    std::fs::write(stale.join("partial"), b"interrupted").expect("write stale partial output");

    let mut results = Vec::new();
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..4 {
            handles.push(scope.spawn(|| ensure_with_test_artifact(root.path(), &identity)));
        }
        for handle in handles {
            results.push(handle.join().expect("parallel builder thread"));
        }
    });

    let first = results[0].clone();
    assert!(
        results.iter().all(|fixture| fixture.path == first.path),
        "all parallel builders must use the same published artifact"
    );
    assert_eq!(
        results
            .iter()
            .filter(|fixture| fixture.origin == OpenPathFixtureOrigin::CacheBuilt)
            .count(),
        1,
        "exactly one parallel caller should build"
    );
    assert_eq!(
        results
            .iter()
            .filter(|fixture| fixture.origin == OpenPathFixtureOrigin::CacheHit)
            .count(),
        3,
        "the remaining parallel callers should consume the completed publication"
    );
    assert_eq!(
        first
            .path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str()),
        Some(identity.fingerprint()),
        "published directory must be content-addressed"
    );
    assert_eq!(
        std::fs::read(&first.path).expect("read synthetic artifact"),
        artifact_bytes()
    );
    assert_readonly_artifact(&first.path);

    let hit = ensure_with_test_artifact(root.path(), &identity);
    assert_eq!(hit.origin, OpenPathFixtureOrigin::CacheHit);
    assert_eq!(hit.path, first.path);
}

#[test]
fn parallel_first_build_across_processes_publishes_one_valid_artifact() {
    const CHILD_ROOT_ENV: &str = "MCP_WRIT_OPEN_PATH_FIXTURE_TEST_CHILD_ROOT";
    const CHILD_RESULT_ENV: &str = "MCP_WRIT_OPEN_PATH_FIXTURE_TEST_CHILD_RESULT";
    const CHILD_INDEX_ENV: &str = "MCP_WRIT_OPEN_PATH_FIXTURE_TEST_CHILD_INDEX";
    const BUILD_MARKER_ENV: &str = "MCP_WRIT_OPEN_PATH_FIXTURE_TEST_BUILD_MARKER_DIR";
    const ATTEMPT_MARKER_ENV: &str = "MCP_WRIT_OPEN_PATH_FIXTURE_TEST_ATTEMPT_MARKER_DIR";
    const STARTED_FILE_ENV: &str = "MCP_WRIT_OPEN_PATH_FIXTURE_TEST_STARTED_FILE";
    const RELEASE_FILE_ENV: &str = "MCP_WRIT_OPEN_PATH_FIXTURE_TEST_RELEASE_FILE";
    const TEST_NAME: &str = "parallel_first_build_across_processes_publishes_one_valid_artifact";

    if let Some(root) = std::env::var_os(CHILD_ROOT_ENV) {
        let result = std::env::var_os(CHILD_RESULT_ENV).expect("child result path");
        let marker_dir = std::env::var_os(BUILD_MARKER_ENV).expect("child marker directory");
        let attempt_dir =
            std::env::var_os(ATTEMPT_MARKER_ENV).expect("child attempt marker directory");
        let index = std::env::var(CHILD_INDEX_ENV).expect("child index");
        let started_file =
            PathBuf::from(std::env::var_os(STARTED_FILE_ENV).expect("builder-started marker path"));
        let release_file =
            PathBuf::from(std::env::var_os(RELEASE_FILE_ENV).expect("builder-release marker path"));
        let attempt = PathBuf::from(&attempt_dir).join(format!("attempt-{index}"));
        std::fs::write(&attempt, std::process::id().to_string())
            .map_err(|e| format!("write child attempt marker {}: {e}", attempt.display()))
            .expect("write child attempt marker");
        let builder_started = started_file.clone();
        let builder_release = release_file.clone();
        let fixture = ensure_open_path_fixture_at_root_with_test_build(
            std::path::Path::new(&root),
            &test_identity(),
            move |out, _src| {
                let marker =
                    PathBuf::from(&marker_dir).join(format!("builder-{}", std::process::id()));
                std::fs::write(&marker, b"")
                    .map_err(|e| format!("write test build marker {}: {e}", marker.display()))?;
                std::fs::write(&builder_started, std::process::id().to_string()).map_err(|e| {
                    format!(
                        "write builder-started marker {}: {e}",
                        builder_started.display()
                    )
                })?;
                wait_for_path(
                    &builder_release,
                    std::time::Duration::from_secs(30),
                    "the parent-controlled builder release",
                )?;
                std::fs::write(out, artifact_bytes())
                    .map_err(|e| format!("write test artifact: {e}"))
            },
        )
        .unwrap_or_else(|e| panic!("cross-process fixture cache operation failed: {e}"));
        std::fs::write(
            result,
            format!("{:?}\n{}", fixture.origin, fixture.path.display()),
        )
        .expect("write child fixture result");
        return;
    }

    let root = RootGuard::new("parallel-process-cache");
    let results_dir = RootGuard::new("parallel-process-results");
    let marker_dir = RootGuard::new("parallel-process-build-markers");
    let sync_dir = RootGuard::new("parallel-process-sync");
    let started_file = sync_dir.path().join("builder-started");
    let release_file = sync_dir.path().join("release-builder");
    let exe = std::env::current_exe().expect("current test binary");
    let spawn_child = |index: usize| {
        let result = results_dir.path().join(format!("child-{index}.txt"));
        let child = std::process::Command::new(&exe)
            .arg(TEST_NAME)
            .arg("--exact")
            .arg("--nocapture")
            .env(CHILD_ROOT_ENV, root.path())
            .env(CHILD_RESULT_ENV, &result)
            .env(CHILD_INDEX_ENV, index.to_string())
            .env(BUILD_MARKER_ENV, marker_dir.path())
            .env(ATTEMPT_MARKER_ENV, sync_dir.path())
            .env(STARTED_FILE_ENV, &started_file)
            .env(RELEASE_FILE_ENV, &release_file)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn cache test child");
        (index, result, ChildGuard::new(child))
    };

    let mut children = vec![spawn_child(0)];
    wait_for_path(
        &started_file,
        std::time::Duration::from_secs(10),
        "the first child to enter the cache builder",
    )
    .unwrap_or_else(|e| panic!("first cache builder did not start: {e}"));
    for index in 1..3 {
        children.push(spawn_child(index));
    }
    for index in 0..3 {
        wait_for_path(
            &sync_dir.path().join(format!("attempt-{index}")),
            std::time::Duration::from_secs(10),
            "the child cache-lock attempt marker",
        )
        .unwrap_or_else(|e| panic!("cache test child {index} did not attempt the lock: {e}"));
    }

    let marker_count = || {
        std::fs::read_dir(marker_dir.path())
            .expect("read build marker directory")
            .count()
    };
    let observation_started = std::time::Instant::now();
    loop {
        assert_eq!(
            marker_count(),
            1,
            "a waiting child entered the builder before the parent released the first builder"
        );
        if observation_started.elapsed() >= std::time::Duration::from_millis(300) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    std::fs::write(&release_file, b"").expect("release the first cache builder");

    let mut outcomes = Vec::new();
    for (index, result, child) in children {
        let output = child.wait_with_output().expect("wait for cache test child");
        assert!(
            output.status.success(),
            "cache test child {index} failed: {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let text = std::fs::read_to_string(&result).expect("read child fixture result");
        let mut lines = text.lines();
        let origin = lines.next().expect("child origin").to_owned();
        let path = PathBuf::from(lines.next().expect("child artifact path"));
        outcomes.push((origin, path));
    }

    assert_eq!(
        marker_count(),
        1,
        "the cross-process cache lock must admit exactly one builder"
    );

    let first_path = outcomes[0].1.clone();
    assert!(
        outcomes.iter().all(|(_, path)| *path == first_path),
        "all cross-process builders must use the same published artifact"
    );
    assert_eq!(
        outcomes
            .iter()
            .filter(|(origin, _)| origin == "CacheBuilt")
            .count(),
        1,
        "exactly one cross-process caller should build: {outcomes:?}"
    );
    assert_eq!(
        outcomes
            .iter()
            .filter(|(origin, _)| origin == "CacheHit")
            .count(),
        2,
        "the remaining cross-process callers should consume the completed publication: {outcomes:?}"
    );
    assert_eq!(
        first_path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str()),
        Some(test_identity().fingerprint()),
        "published directory must be content-addressed"
    );
    assert_eq!(
        std::fs::read(&first_path).expect("read synthetic artifact"),
        artifact_bytes()
    );
    assert_readonly_artifact(&first_path);
}

#[test]
fn identity_inputs_change_the_cache_key() {
    let base = test_identity();
    let source_changed = open_path_fixture::open_path_fixture_identity_for_test(
        b"open path fixture source changed",
        b"rustc 1.99.0 test\nbinary: rustc\nhost: test-target\n",
        "test-target",
        "-O",
    );
    let compiler_changed = open_path_fixture::open_path_fixture_identity_for_test(
        b"open path fixture source",
        b"rustc 1.99.1 test\nbinary: rustc\nhost: test-target\n",
        "test-target",
        "-O",
    );
    let target_changed = open_path_fixture::open_path_fixture_identity_for_test(
        b"open path fixture source",
        b"rustc 1.99.0 test\nbinary: rustc\nhost: test-target\n",
        "other-target",
        "-O",
    );
    let flags_changed = open_path_fixture::open_path_fixture_identity_for_test(
        b"open path fixture source",
        b"rustc 1.99.0 test\nbinary: rustc\nhost: test-target\n",
        "test-target",
        "-C opt-level=3",
    );
    for changed in [
        source_changed,
        compiler_changed,
        target_changed,
        flags_changed,
    ] {
        assert_ne!(changed.fingerprint(), base.fingerprint());
    }
}

#[test]
fn changed_identity_inputs_publish_separate_entries() {
    let root = RootGuard::new("identity-cache");
    let identities = [
        test_identity(),
        open_path_fixture::open_path_fixture_identity_for_test(
            b"changed source",
            b"rustc 1.99.0 test\nbinary: rustc\nhost: test-target\n",
            "test-target",
            "-O",
        ),
        open_path_fixture::open_path_fixture_identity_for_test(
            b"open path fixture source",
            b"rustc 1.99.1 test\nbinary: rustc\nhost: test-target\n",
            "test-target",
            "-O",
        ),
        open_path_fixture::open_path_fixture_identity_for_test(
            b"open path fixture source",
            b"rustc 1.99.0 test\nbinary: rustc\nhost: test-target\n",
            "other-target",
            "-O",
        ),
        open_path_fixture::open_path_fixture_identity_for_test(
            b"open path fixture source",
            b"rustc 1.99.0 test\nbinary: rustc\nhost: test-target\n",
            "test-target",
            "-C opt-level=3",
        ),
    ];
    let mut published = std::collections::HashSet::new();
    for identity in &identities {
        let fixture = ensure_with_test_artifact(root.path(), identity);
        assert_eq!(
            fixture
                .path
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str()),
            Some(identity.fingerprint())
        );
        assert!(published.insert(fixture.path));
    }
    assert_eq!(published.len(), identities.len());
}

#[test]
fn corrupted_cache_entry_is_not_reused() {
    let root = RootGuard::new("corrupt-cache");
    let identity = test_identity();
    let first = ensure_with_test_artifact(root.path(), &identity);
    let original_permissions = std::fs::metadata(&first.path)
        .expect("artifact metadata before corruption")
        .permissions();
    make_writable(&first.path);
    let mut corrupted = std::fs::read(&first.path).expect("read artifact before corruption");
    corrupted[0] ^= 1;
    std::fs::write(&first.path, &corrupted).expect("corrupt cached artifact byte");
    std::fs::set_permissions(&first.path, original_permissions)
        .expect("restore cached artifact read-only permissions");

    let recovered = ensure_with_test_artifact(root.path(), &identity);
    assert_eq!(
        recovered.path, first.path,
        "the replacement build must be published at the content-addressed entry"
    );
    assert_eq!(recovered.origin, OpenPathFixtureOrigin::CacheBuilt);
    assert_eq!(
        std::fs::read(&recovered.path).expect("read recovered artifact"),
        artifact_bytes(),
        "the recovered artifact must be a fresh validated build"
    );
    assert_readonly_artifact(&recovered.path);
}

#[test]
fn partial_final_entry_is_not_treated_as_complete() {
    let root = RootGuard::new("partial-cache");
    let identity = test_identity();
    let final_dir = root.path().join(identity.fingerprint());
    std::fs::create_dir(&final_dir).expect("create partial final entry");
    std::fs::write(
        final_dir.join(format!("open_path_server{}", std::env::consts::EXE_SUFFIX)),
        artifact_bytes(),
    )
    .expect("write partial artifact without identity metadata");

    let fixture = ensure_with_test_artifact(root.path(), &identity);
    assert_eq!(
        fixture.path.parent(),
        Some(final_dir.as_path()),
        "the partial entry must be replaced by a complete validated publication"
    );
    assert_eq!(fixture.origin, OpenPathFixtureOrigin::CacheBuilt);
    assert_eq!(
        std::fs::read(&fixture.path).expect("read replacement artifact"),
        artifact_bytes()
    );
    assert_readonly_artifact(&fixture.path);
}

#[test]
fn cache_build_uses_the_identity_source_snapshot() {
    const SNAPSHOT_SOURCE: &[u8] = b"identity source snapshot bytes";
    let root = RootGuard::new("snapshot-cache");
    let identity = open_path_fixture::open_path_fixture_identity_for_test(
        SNAPSHOT_SOURCE,
        b"rustc 1.99.0 test\nbinary: rustc\nhost: test-target\n",
        "test-target",
        "-O",
    );
    let fixture =
        ensure_open_path_fixture_at_root_with_test_build(root.path(), &identity, |out, source| {
            let actual = std::fs::read(source)
                .map_err(|e| format!("read source snapshot {}: {e}", source.display()))?;
            if actual.as_slice() != SNAPSHOT_SOURCE {
                return Err("builder did not receive the identity source snapshot".to_owned());
            }
            std::fs::write(out, artifact_bytes()).map_err(|e| format!("write test artifact: {e}"))
        })
        .unwrap_or_else(|e| panic!("snapshot cache operation failed: {e}"));
    assert_eq!(fixture.origin, OpenPathFixtureOrigin::CacheBuilt);
    let snapshot = fixture
        .path
        .parent()
        .expect("cache artifact parent")
        .join("open_path_server.rs");
    assert_eq!(
        std::fs::read(snapshot).expect("read retained source snapshot"),
        SNAPSHOT_SOURCE
    );
}

#[cfg(unix)]
fn set_unix_mode(path: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .expect("set test directory mode");
}

#[cfg(unix)]
fn unix_mode(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path)
        .expect("test directory metadata")
        .mode()
        & 0o777
}

#[cfg(unix)]
#[test]
fn group_writable_cache_root_is_rejected_without_tightening_it() {
    let parent = RootGuard::new("cache-root-mode");
    let root = parent.path().join("cache");
    std::fs::create_dir(&root).expect("create cache root");
    set_unix_mode(&root, 0o770);

    let err = ensure_open_path_fixture_at_root_with_test_artifact(
        &root,
        &test_identity(),
        artifact_bytes(),
    )
    .expect_err("a group-writable existing cache root must be rejected");
    assert!(matches!(
        err,
        open_path_fixture::OpenPathFixtureError::CacheUnavailable(_)
    ));
    assert_eq!(
        unix_mode(&root),
        0o770,
        "root preparation must not tighten an existing directory in place"
    );
}

#[cfg(unix)]
#[test]
fn non_sticky_group_writable_cache_ancestor_is_rejected() {
    let parent = RootGuard::new("cache-ancestor-mode");
    let shared = parent.path().join("shared");
    std::fs::create_dir(&shared).expect("create shared ancestor");
    set_unix_mode(&shared, 0o770);
    let root = shared.join("cache");
    std::fs::create_dir(&root).expect("create cache root");
    set_unix_mode(&root, 0o700);

    let err = ensure_open_path_fixture_at_root_with_test_artifact(
        &root,
        &test_identity(),
        artifact_bytes(),
    )
    .expect_err("a replaceable cache-root ancestor must be rejected");
    assert!(matches!(
        err,
        open_path_fixture::OpenPathFixtureError::CacheUnavailable(_)
    ));
    assert!(
        err.to_string().contains("write-restricted ancestry"),
        "the rejection must come from ancestry validation: {err}"
    );
    assert_eq!(unix_mode(&shared), 0o770);
}

#[cfg(unix)]
#[test]
fn unpublished_staging_fallback_is_removed_with_the_fixture() {
    let root = RootGuard::new("fallback-cleanup-cache");
    let identity = test_identity();
    let final_dir = root.path().join(identity.fingerprint());
    let target = root.path().join("foreign-final-target");
    std::fs::create_dir(&target).expect("create final-link target");
    std::os::unix::fs::symlink(&target, &final_dir).expect("create final-entry symlink");

    let fixture = ensure_with_test_artifact(root.path(), &identity);
    assert_eq!(fixture.origin, OpenPathFixtureOrigin::PrivateFallback);
    let staging = fixture
        .path
        .parent()
        .expect("fallback artifact parent")
        .to_path_buf();
    let hardlink = root.path().join("hardlinked-fixture-artifact");
    std::fs::hard_link(&fixture.path, &hardlink).expect("hard-link fallback artifact");
    assert!(staging.is_dir(), "fallback staging exists while retained");
    drop(fixture);
    assert!(
        !staging.exists(),
        "dropping the last fallback fixture must remove unpublished staging"
    );
    assert_eq!(
        unix_mode(&hardlink),
        0o500,
        "cleanup must not chmod the hard-linked regular artifact"
    );
}

#[cfg(target_os = "linux")]
fn run_lock_is_noexec() -> bool {
    std::fs::read_to_string("/proc/mounts")
        .map(|mounts| {
            mounts.lines().any(|line| {
                let mut fields = line.split_whitespace();
                let _source = fields.next();
                let target = fields.next();
                let _fstype = fields.next();
                let options = fields.next().unwrap_or_default();
                target == Some("/run/lock") && options.split(',').any(|option| option == "noexec")
            })
        })
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
#[test]
fn private_fallback_skips_noexec_parent_and_uses_later_parent() {
    const CHILD_ENV: &str = "MCP_WRIT_OPEN_PATH_NOEXEC_PARENT_CHILD";
    const HOME_ENV: &str = "MCP_WRIT_OPEN_PATH_NOEXEC_HOME";
    const RESULT_ENV: &str = "MCP_WRIT_OPEN_PATH_NOEXEC_RESULT";

    if std::env::var_os(CHILD_ENV).is_some() {
        let fixture = open_path_fixture::compiled_open_path_fixture_detailed()
            .unwrap_or_else(|e| panic!("private fallback with noexec temp parent failed: {e}"));
        assert_eq!(fixture.origin, OpenPathFixtureOrigin::PrivateFallback);
        let home = PathBuf::from(std::env::var_os(HOME_ENV).expect("fallback home path"));
        assert!(
            fixture.path.starts_with(&home),
            "fallback must use the later executable home parent: {}",
            fixture.path.display()
        );
        let result = std::env::var_os(RESULT_ENV).expect("noexec fallback result path");
        std::fs::write(result, fixture.path.display().to_string()).expect("write fallback result");
        return;
    }

    if !run_lock_is_noexec() {
        eprintln!("skipping noexec fallback-parent leg: /run/lock is not a noexec mount");
        return;
    }
    let root = RootGuard::from_path(
        open_path_fixture::create_write_restricted_executable_private_dir(
            "noexec-fallback-parent-cache",
        )
        .unwrap_or_else(|e| panic!("create executable fallback-parent test root: {e}")),
    );
    let rejected_override = root.path().join("override-is-a-file");
    std::fs::write(&rejected_override, b"not a directory").expect("write rejected override");
    let home = root.path().join("home");
    let default_cache = home
        .join(".cache")
        .join("mcp-writ")
        .join("open-path-fixture");
    std::fs::create_dir_all(default_cache.parent().expect("default cache parent"))
        .expect("create default cache parent");
    std::fs::write(&default_cache, b"not a directory").expect("write rejected default cache root");
    let result = root.path().join("fallback-path");
    let exe = std::env::current_exe().expect("current test binary");
    let child = std::process::Command::new(&exe)
        .arg("private_fallback_skips_noexec_parent_and_uses_later_parent")
        .arg("--exact")
        .arg("--nocapture")
        .env(CHILD_ENV, "1")
        .env(HOME_ENV, &home)
        .env(RESULT_ENV, &result)
        .env("TMPDIR", "/run/lock")
        .env("HOME", &home)
        .env_remove("XDG_CACHE_HOME")
        .env(
            open_path_fixture::OPEN_PATH_FIXTURE_CACHE_ENV,
            &rejected_override,
        )
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn noexec fallback-parent child");
    let output = ChildGuard::new(child)
        .wait_with_output()
        .expect("wait for noexec fallback-parent child");
    assert!(
        output.status.success(),
        "noexec fallback-parent child failed: {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let path = PathBuf::from(
        std::fs::read_to_string(&result)
            .expect("read noexec fallback result")
            .trim(),
    );
    assert!(
        !path.exists(),
        "process exit must clean the fallback built in the later parent"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn noexec_cache_root_is_rejected() {
    if !run_lock_is_noexec() {
        eprintln!("skipping noexec cache-root leg: /run/lock is not a noexec mount");
        return;
    }
    let root_path = PathBuf::from("/run/lock")
        .join(format!("mcp-writ-open-path-noexec-{}", std::process::id()));
    std::fs::create_dir(&root_path).expect("create noexec cache root probe");
    set_unix_mode(&root_path, 0o700);
    let _root = RootGuard::from_path(root_path.clone());

    let err = ensure_open_path_fixture_at_root_with_test_artifact(
        &root_path,
        &test_identity(),
        artifact_bytes(),
    )
    .expect_err("a noexec cache root must be rejected");
    assert!(matches!(
        err,
        open_path_fixture::OpenPathFixtureError::CacheUnavailable(_)
    ));
    assert!(
        err.to_string().contains("noexec"),
        "the rejection must identify the noexec mount: {err}"
    );
}

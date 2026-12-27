//! Focused checks for the shared `open_path_server` fixture cache. The
//! cache-policy legs inject a synthetic artifact so they exercise miss,
//! hit, race, interruption, and corruption behavior without paying for
//! repeated rustc builds; the prebuild leg performs the one real build.

#[allow(dead_code)]
#[path = "common/env.rs"]
mod env;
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

fn parent_rustup_home() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("RUSTUP_HOME") {
        return Some(PathBuf::from(home));
    }
    static RESOLVED: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    RESOLVED
        .get_or_init(|| -> Option<PathBuf> {
            fn valid_home_dir(var: &str) -> bool {
                std::env::var_os(var)
                    .map(PathBuf::from)
                    .is_some_and(|path| path.is_absolute() && path.is_dir())
            }

            let mut probe = std::process::Command::new("rustc");
            probe.args(["--print", "sysroot"]);
            for var in ["HOME", "USERPROFILE"] {
                if !valid_home_dir(var) {
                    probe.env_remove(var);
                }
            }
            let output = probe.output().ok()?;
            if !output.status.success() {
                return None;
            }
            let text = String::from_utf8(output.stdout).ok()?;
            let sysroot = PathBuf::from(text.trim());
            let toolchains = sysroot.parent()?;
            if toolchains.file_name() != Some(std::ffi::OsStr::new("toolchains")) {
                return None;
            }
            toolchains.parent().map(|home| home.to_path_buf())
        })
        .clone()
}

fn probe_default_rustup_toolchain() -> Result<PathBuf, String> {
    let output = std::process::Command::new("rustc")
        .args(["--print", "sysroot"])
        .env_remove("RUSTUP_HOME")
        .env_remove("HOME")
        .env_remove("USERPROFILE")
        .env("RUSTUP_AUTO_INSTALL", "0")
        .output()
        .map_err(|e| format!("spawn rustc probe: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "rustc --print sysroot exited with {:?}: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let stdout = String::from_utf8(output.stdout)
        .map_err(|_| "rustc sysroot output is not UTF-8".to_owned())?;
    let sysroot = PathBuf::from(stdout.trim());
    if sysroot.parent().and_then(|parent| parent.file_name())
        != Some(std::ffi::OsStr::new("toolchains"))
    {
        return Err(format!(
            "rustc sysroot {} is not a rustup toolchain",
            sysroot.display()
        ));
    }
    Ok(sysroot)
}

fn preserve_rustup_home(command: &mut std::process::Command) {
    if let Some(home) = parent_rustup_home() {
        command.env("RUSTUP_HOME", home);
    }
}

struct RootGuard(PathBuf);

impl RootGuard {
    fn new(label: &str) -> Self {
        Self(
            open_path_fixture::create_write_restricted_executable_private_dir(label)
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

/// Apply a protected DACL spelled in SDDL to a Windows fixture path.
/// The cache-policy tests need exact trustee/right combinations that the
/// host's inherited ACLs cannot provide portably.
#[cfg(windows)]
fn set_dacl_from_sddl(path: &std::path::Path, sddl: &str) {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SE_FILE_OBJECT, SetNamedSecurityInfoW,
    };
    use windows::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    use windows::core::HSTRING;

    let mut sd = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(sddl), 1, &mut sd, None)
    }
    .unwrap_or_else(|e| panic!("SDDL '{sddl}' must parse: {e}"));
    let mut present = windows::core::BOOL(0);
    let mut defaulted = windows::core::BOOL(0);
    let mut dacl: *mut ACL = std::ptr::null_mut();
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) }
        .unwrap_or_else(|e| panic!("GetSecurityDescriptorDacl: {e}"));
    assert!(present.as_bool(), "fixture SDDL must carry a DACL");
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let result = unsafe {
        SetNamedSecurityInfoW(
            &HSTRING::from(path.to_string_lossy().as_ref()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(dacl),
            None,
        )
    };
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let _ = LocalFree(Some(HLOCAL(sd.0)));
    }
    result
        .ok()
        .unwrap_or_else(|e| panic!("SetNamedSecurityInfoW for '{}': {e}", path.display()));
}

#[cfg(target_os = "macos")]
fn chmod_plus_acl(path: &std::path::Path, ace: &str) {
    let output = std::process::Command::new("chmod")
        .arg("+a")
        .arg(ace)
        .arg(path)
        .output()
        .expect("spawn chmod for macOS ACL fixture");
    assert!(
        output.status.success(),
        "chmod +a '{ace}' failed for '{}': {}",
        path.display(),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn process_lookup_lease_survives_cache_repair() {
    const CHILD_ENV: &str = "MCP_WRIT_OPEN_PATH_LEASE_REPAIR_CHILD";

    if std::env::var_os(CHILD_ENV).is_some() {
        let cache_root = PathBuf::from(
            std::env::var_os(open_path_fixture::OPEN_PATH_FIXTURE_CACHE_ENV)
                .expect("lease test cache root"),
        );
        let accepted = open_path_fixture::compiled_open_path_fixture_detailed()
            .unwrap_or_else(|e| panic!("initial leased fixture lookup failed: {e}"));
        assert_eq!(accepted.origin, OpenPathFixtureOrigin::CacheBuilt);
        assert!(
            !accepted.path.starts_with(&cache_root),
            "the process-facing helper must return a process-private lease, not the cache entry: {}",
            accepted.path.display()
        );
        let accepted_bytes = std::fs::read(&accepted.path).expect("read accepted lease");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_ne!(
                std::fs::symlink_metadata(&accepted.path)
                    .expect("leased artifact metadata")
                    .mode()
                    & 0o111,
                0,
                "the leased artifact must remain executable"
            );
        }
        let probe = std::process::Command::new(&accepted.path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .expect("spawn the leased fixture executable");
        assert!(
            probe.status.success(),
            "the leased fixture must exit cleanly on stdin EOF: {:?}",
            probe.status
        );

        let manifest = cache_root.join(&accepted.fingerprint).join("identity.txt");
        make_writable(&manifest);
        std::fs::write(&manifest, b"corrupted fixture identity").expect("corrupt fixture identity");

        let repaired = open_path_fixture::compiled_open_path_fixture_detailed()
            .unwrap_or_else(|e| panic!("repairing leased fixture lookup failed: {e}"));
        assert_eq!(repaired.origin, OpenPathFixtureOrigin::CacheBuilt);
        assert!(
            accepted.path.is_file(),
            "cache repair must not remove the lease already accepted by this process"
        );
        assert_eq!(
            std::fs::read(&accepted.path).expect("read lease after cache repair"),
            accepted_bytes,
            "cache repair must not replace the bytes already leased by this process"
        );
        return;
    }

    let parent = RootGuard::new("lease-repair-parent");
    let cache_root = parent.path().join("cache");
    let exe = std::env::current_exe().expect("current test binary"); // nosemgrep: rust.lang.security.current-exe.current-exe
    let child = std::process::Command::new(&exe)
        .arg("process_lookup_lease_survives_cache_repair")
        .arg("--exact")
        .arg("--nocapture")
        .env(CHILD_ENV, "1")
        .env(open_path_fixture::OPEN_PATH_FIXTURE_CACHE_ENV, &cache_root)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn lease repair child");
    let output = ChildGuard::new(child)
        .wait_with_output()
        .expect("wait for lease repair child");
    assert!(
        output.status.success(),
        "lease repair child failed: {}
stdout:
{}
stderr:
{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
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
        let cache_root = PathBuf::from(
            std::env::var_os(open_path_fixture::OPEN_PATH_FIXTURE_CACHE_ENV)
                .expect("cache override root"),
        );
        let cache_artifact = cache_root
            .join(&first.fingerprint)
            .join(first.path.file_name().expect("fixture artifact name"));
        let cache_permissions = std::fs::metadata(&cache_artifact)
            .expect("cache artifact metadata before corruption")
            .permissions();
        make_writable(&cache_artifact);
        let mut corrupted = original.clone();
        corrupted[0] ^= 1;
        std::fs::write(&cache_artifact, &corrupted).expect("corrupt cached fixture byte");
        std::fs::set_permissions(&cache_artifact, cache_permissions)
            .expect("restore cached fixture permissions");

        let second = open_path_fixture::compiled_open_path_fixture_detailed()
            .unwrap_or_else(|e| panic!("second real fixture lookup failed: {e}"));
        assert_eq!(second.path, first.path);
        assert_eq!(
            std::fs::read(&first.path).expect("read the accepted fixture lease"),
            original,
            "repairing the cache must not replace the already accepted image"
        );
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
    let exe = std::env::current_exe().expect("current test binary"); // nosemgrep: rust.lang.security.current-exe.current-exe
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
                .unwrap_or_else(|e| panic!("read rustc compile log {}: {e}", log.display()))
                .lines()
                .count()
        };
        let first = open_path_fixture::compiled_open_path_fixture_detailed()
            .unwrap_or_else(|e| panic!("first cache fixture lookup failed: {e}"));
        assert_eq!(first.origin, OpenPathFixtureOrigin::CacheBuilt);
        let first_compiles = compile_count();
        assert_ne!(
            first_compiles, 0,
            "the first cache publication must record at least one compile"
        );
        let hit = open_path_fixture::compiled_open_path_fixture_detailed()
            .unwrap_or_else(|e| panic!("cache-hit fixture lookup failed: {e}"));
        assert_eq!(hit.origin, OpenPathFixtureOrigin::CacheHit);
        assert_eq!(hit.path, first.path);
        assert_eq!(
            compile_count(),
            first_compiles,
            "the cache hit must lease the published fixture without compiling again"
        );

        let final_dir = PathBuf::from(
            std::env::var_os(open_path_fixture::OPEN_PATH_FIXTURE_CACHE_ENV)
                .expect("cache override root"),
        )
        .join(&first.fingerprint);
        let preserved = final_dir
            .parent()
            .expect("cache root")
            .join("preserved-final-entry");
        std::fs::rename(&final_dir, &preserved).expect("move valid cache entry aside");
        std::fs::write(&final_dir, b"not a cache entry").expect("block final cache entry");

        let compiles_before_staging = compile_count();
        let second = open_path_fixture::compiled_open_path_fixture_detailed()
            .unwrap_or_else(|e| panic!("staging fallback lookup failed: {e}"));
        assert_eq!(second.origin, OpenPathFixtureOrigin::PrivateFallback);
        assert_ne!(second.path, first.path);
        let compiles_before_reuse = compile_count();
        assert!(
            compiles_before_reuse > compiles_before_staging,
            "the staging fallback must record at least one compile"
        );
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
    let wrapper_sysroot = root
        .path()
        .join("wrapper-rustup-home")
        .join("toolchains")
        .join("wrapper-target");
    let wrapper_bin = wrapper_sysroot.join("bin");
    std::fs::create_dir_all(&wrapper_bin).expect("create rustc wrapper directory");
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
    if args.len() == 2
        && args[0].as_os_str() == OsStr::new("--print")
        && args[1].as_os_str() == OsStr::new("sysroot")
    {
        let sysroot = std::env::var_os("MCP_WRIT_RUSTC_WRAPPER_SYSROOT")
            .expect("rustc wrapper sysroot");
        println!("{}", sysroot.to_string_lossy());
        return;
    }
    if args.iter().any(|arg| arg == OsStr::new("-o")) {
        if let Some(log) = std::env::var_os("MCP_WRIT_RUSTC_COMPILE_LOG") {
            let log = std::path::PathBuf::from(log);
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log)
                .unwrap_or_else(|e| panic!("open rustc compile log {}: {e}", log.display()));
            writeln!(file, "compile")
                .unwrap_or_else(|e| panic!("write rustc compile log {}: {e}", log.display()));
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

    let exe = std::env::current_exe().expect("current test binary"); // nosemgrep: rust.lang.security.current-exe.current-exe
    let child = std::process::Command::new(&exe)
        .arg("process_lookup_reuses_retained_staging_without_compiling_again")
        .arg("--exact")
        .arg("--nocapture")
        .env(CHILD_ENV, "1")
        .env(LOG_ENV, &compile_log)
        .env(REAL_RUSTC_ENV, &real_rustc)
        .env("MCP_WRIT_RUSTC_WRAPPER_SYSROOT", &wrapper_sysroot)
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

    // Nested below `invalid_home_...`'s root this directory holds a linker
    // output, and link.exe opens no path of 260 characters or more.
    let root = RootGuard::new("reuse");
    let rejected_cache_root = root.path().join("cache-root-is-a-file");
    std::fs::write(&rejected_cache_root, b"not a directory").expect("write rejected cache root");
    let result = root.path().join("private-fixture-path");
    let private_parent = root.path().join("private");
    std::fs::create_dir(&private_parent).expect("create private parent");
    let exe = std::env::current_exe().expect("current test binary"); // nosemgrep: rust.lang.security.current-exe.current-exe
    let mut child_command = std::process::Command::new(&exe);
    child_command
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
        .env("TMPDIR", &private_parent);
    preserve_rustup_home(&mut child_command);
    let child = child_command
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
fn invalid_home_rustup_inference_supports_preserved_child_proxy_resolution() {
    const INVALID_PARENT_ENV: &str = "MCP_WRIT_OPEN_PATH_INVALID_HOME_RUSTUP_PARENT";
    const TARGET_TEST: &str = "process_lookup_reuses_and_cleans_valid_private_fallback";

    if std::env::var_os(INVALID_PARENT_ENV).is_some() {
        assert!(
            std::env::var_os("RUSTUP_HOME").is_none(),
            "the invalid-home rustup leg must start with RUSTUP_HOME unset"
        );
        let Some(inferred) = parent_rustup_home() else {
            env::skip_e2e_test("rustc is not a rustup proxy");
            return;
        };
        assert!(
            inferred.is_absolute(),
            "the inferred rustup home must be absolute: {}",
            inferred.display()
        );
        assert!(
            inferred.join("toolchains").is_dir(),
            "the inferred rustup home must contain installed toolchains: {}",
            inferred.display()
        );

        let mut probe = std::process::Command::new("rustc");
        probe.args(["--print", "sysroot"]);
        preserve_rustup_home(&mut probe);
        let probe_output = probe
            .output()
            .expect("probe rustup proxy with the preserved home");
        assert!(
            probe_output.status.success(),
            "rustup proxy resolution failed with the preserved home: {}\nstderr:\n{}",
            probe_output.status,
            String::from_utf8_lossy(&probe_output.stderr)
        );
        let stdout = String::from_utf8(probe_output.stdout).expect("rustup sysroot utf8");
        let sysroot = PathBuf::from(stdout.trim());
        assert!(
            sysroot.starts_with(inferred.join("toolchains")),
            "the rustup proxy sysroot must come from the inferred home: sysroot={}, home={}",
            sysroot.display(),
            inferred.display()
        );

        let exe = std::env::current_exe().expect("current test binary"); // nosemgrep: rust.lang.security.current-exe.current-exe
        let mut target_command = std::process::Command::new(&exe);
        target_command
            .arg(TARGET_TEST)
            .arg("--exact")
            .arg("--nocapture")
            .env_remove("RUSTUP_HOME")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let child = target_command
            .spawn()
            .expect("spawn invalid-home target-test child");
        let output = ChildGuard::new(child)
            .wait_with_output()
            .expect("wait for invalid-home target-test child");
        assert!(
            output.status.success(),
            "invalid-home target test failed: {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    if let Err(reason) = probe_default_rustup_toolchain() {
        env::skip_e2e_test(&format!(
            "default rustup installation cannot resolve the selected toolchain: {reason}"
        ));
        return;
    }

    let root = RootGuard::new("nohome");
    let invalid_home = root.path().join("home-is-a-file");
    std::fs::write(&invalid_home, b"not a directory").expect("write invalid home file");
    let exe = std::env::current_exe().expect("current test binary"); // nosemgrep: rust.lang.security.current-exe.current-exe
    let mut child_command = std::process::Command::new(&exe);
    child_command
        .arg("invalid_home_rustup_inference_supports_preserved_child_proxy_resolution")
        .arg("--exact")
        .arg("--nocapture")
        .env(INVALID_PARENT_ENV, "1")
        .env("HOME", &invalid_home)
        .env("USERPROFILE", &invalid_home)
        .env("TMP", root.path())
        .env("TEMP", root.path())
        .env("TMPDIR", root.path())
        .env("RUSTUP_AUTO_INSTALL", "0")
        .env_remove("RUSTUP_HOME")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let child = child_command
        .spawn()
        .expect("spawn invalid-home rustup parent");
    let output = ChildGuard::new(child)
        .wait_with_output()
        .expect("wait for invalid-home rustup parent");
    assert!(
        output.status.success(),
        "invalid-home rustup parent failed: {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
#[test]
fn invalid_retained_private_fixture_is_not_returned() {
    const CHILD_ENV: &str = "MCP_WRIT_OPEN_PATH_INVALID_PRIVATE_CHILD";

    if std::env::var_os(CHILD_ENV).is_some() {
        let first = open_path_fixture::compiled_open_path_fixture_detailed()
            .unwrap_or_else(|e| panic!("first private fixture lookup failed: {e}"));
        assert_eq!(first.origin, OpenPathFixtureOrigin::PrivateFallback);
        let first_path = first.path.clone();
        drop(first);
        let private_parent = PathBuf::from(std::env::var_os("TMPDIR").expect("private parent"));
        set_unix_mode(&private_parent, 0o770);

        let err = open_path_fixture::compiled_open_path_fixture_detailed().expect_err(
            "a retained fixture under a newly group-writable ancestor must not be returned",
        );
        assert!(
            first_path.is_file(),
            "the retired fixture owner must keep the artifact live while the rejection is checked: {err}"
        );
        return;
    }

    let root = RootGuard::new("invalid-private-cache");
    let rejected_cache_root = root.path().join("cache-root-is-a-file");
    std::fs::write(&rejected_cache_root, b"not a directory").expect("write rejected cache root");
    let private_parent = root.path().join("private-parent");
    std::fs::create_dir(&private_parent).expect("create private parent");
    let exe = std::env::current_exe().expect("current test binary"); // nosemgrep: rust.lang.security.current-exe.current-exe
    let mut child_command = std::process::Command::new(&exe);
    child_command
        .arg("invalid_retained_private_fixture_is_not_returned")
        .arg("--exact")
        .arg("--nocapture")
        .env(CHILD_ENV, "1")
        .env(
            open_path_fixture::OPEN_PATH_FIXTURE_CACHE_ENV,
            &rejected_cache_root,
        )
        .env("USERPROFILE", "not-absolute")
        .env("HOME", "not-absolute")
        .env("XDG_CACHE_HOME", "not-absolute")
        .env("TMPDIR", &private_parent);
    preserve_rustup_home(&mut child_command);
    let child = child_command
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn invalid retained-fixture child");
    let output = ChildGuard::new(child)
        .wait_with_output()
        .expect("wait for invalid retained-fixture child");
    assert!(
        output.status.success(),
        "invalid retained-fixture child failed: {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(windows)]
#[test]
fn add_only_write_cache_root_is_rejected() {
    let parent = RootGuard::new("cache-root-add-only");
    let cache = parent.path().join("cache");
    std::fs::create_dir(&cache).expect("create cache root fixture");
    // 0x2 is FILE_WRITE_DATA, the object-mask bit that means
    // FILE_ADD_FILE on a directory. The trustee cannot replace the root
    // or its entries, but it can plant a file inside a cache entry unless
    // the cache uses a content-write DACL rather than the ancestor-only
    // replacement check.
    set_dacl_from_sddl(&cache, "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;0x2;;;WD)");
    let err = ensure_open_path_fixture_at_root_with_test_artifact(
        &cache,
        &test_identity(),
        artifact_bytes(),
    )
    .expect_err("a cache root with an add-only Everyone grant must be rejected");
    assert!(
        matches!(
            err,
            open_path_fixture::OpenPathFixtureError::CacheUnavailable(_)
        ),
        "add-only access must be a cache-availability rejection: {err}"
    );
    assert!(
        err.to_string().contains("grants write access"),
        "the rejection must identify the write grant: {err}"
    );
}

#[cfg(windows)]
#[test]
fn inherit_only_write_grants_do_not_make_new_cache_dirs_unusable() {
    let parent = RootGuard::new("aci");
    let shared = parent.path().join("shared");
    std::fs::create_dir(&shared).expect("create inherit-only ACL parent");
    // The Everyone grant is inherit-only, so it does not apply to `shared`
    // itself. Cache descendants must be created with a protected DACL that
    // blocks it from the first instant rather than repaired after creation.
    set_dacl_from_sddl(&shared, "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;OICIIO;FA;;;WD)");
    let root = shared.join("missing").join("cache");

    let fixture = ensure_open_path_fixture_at_root_with_test_artifact(
        &root,
        &test_identity(),
        artifact_bytes(),
    )
    .unwrap_or_else(|e| panic!("cache creation under an inherit-only grant failed: {e}"));
    assert_eq!(fixture.origin, OpenPathFixtureOrigin::CacheBuilt);
    for dir in [shared.join("missing"), root] {
        assert!(
            !mcp_writ::fspriv::dir_dacl_grants_content_write(&dir, true)
                .expect("query created cache directory DACL"),
            "the inherited Everyone grant must not reach {}",
            dir.display()
        );
    }
}

/// A cache root beyond MAX_PATH still carries the same security contract:
/// owner/DACL validation, creation-time inheritance protection, artifact
/// validation, and post-create restriction all operate through object
/// handles instead of the legacy name-based security APIs.
#[cfg(windows)]
#[test]
fn long_cache_root_security_validation_uses_object_handles() {
    use std::os::windows::ffi::OsStrExt;

    let parent = RootGuard::new("lcr");
    let mut root = parent.path().join("cache");
    for _ in 0..8 {
        root = root.join("component-name-padding-the-cache-path-past-max-path");
    }
    root = root.join("cache-root");
    assert!(
        root.as_os_str().encode_wide().count() > 260,
        "cache root fixture must exceed MAX_PATH: {}",
        root.display()
    );

    let fixture = ensure_open_path_fixture_at_root_with_test_artifact(
        &root,
        &test_identity(),
        artifact_bytes(),
    )
    .unwrap_or_else(|e| panic!("fixture creation below a long cache root failed: {e}"));
    assert_eq!(fixture.origin, OpenPathFixtureOrigin::CacheBuilt);
    assert!(
        fixture.path.is_file(),
        "the validated artifact must be readable below the long cache root: {}",
        fixture.path.display()
    );
}

#[cfg(windows)]
#[test]
fn unc_cache_root_is_rejected_before_use() {
    for root in [
        r"\\127.0.0.1\mcp-writ-unavailable-share\cache",
        r"\\?\UNC\127.0.0.1\mcp-writ-unavailable-share\cache",
        r"//127.0.0.1/mcp-writ-unavailable-share/cache",
        r"\\?\C:\mcp-writ-cache-override",
    ] {
        let err = ensure_open_path_fixture_at_root_with_test_artifact(
            std::path::Path::new(root),
            &test_identity(),
            artifact_bytes(),
        )
        .expect_err("a UNC or device-namespace cache root must be rejected before use");
        assert!(
            matches!(
                err,
                open_path_fixture::OpenPathFixtureError::CacheUnavailable(_)
            ),
            "UNC rejection must be a cache-availability failure: {err}"
        );
        assert!(
            err.to_string().contains("UNC or device-namespace"),
            "the rejection must identify the remote/device path class: {err}"
        );
    }
}

#[cfg(windows)]
#[test]
fn cached_child_file_write_grant_is_rejected_even_with_replaceable_opt_out() {
    const CHILD_ENV: &str = "MCP_WRIT_OPEN_PATH_CHILD_DACL_TEST";
    const ROOT_ENV: &str = "MCP_WRIT_OPEN_PATH_CHILD_DACL_ROOT";

    if std::env::var_os(CHILD_ENV).is_some() {
        let root = PathBuf::from(std::env::var_os(ROOT_ENV).expect("child DACL test root"));
        let identity = test_identity();
        let first = ensure_with_test_artifact(&root, &identity);
        assert_eq!(first.origin, OpenPathFixtureOrigin::CacheBuilt);
        set_dacl_from_sddl(&first.path, "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;0x2;;;WD)");
        std::fs::read(&first.path)
            .expect("the owner-retained test DACL must still allow reading the artifact");
        let second = ensure_with_test_artifact(&root, &identity);
        assert_eq!(
            second.origin,
            OpenPathFixtureOrigin::CacheBuilt,
            "a cached child file granting Everyone write access must be rejected and repaired"
        );
        return;
    }

    let root = RootGuard::new("cache-child-file-acl");
    let exe = std::env::current_exe().expect("current test binary"); // nosemgrep: rust.lang.security.current-exe.current-exe
    let child = std::process::Command::new(&exe)
        .arg("cached_child_file_write_grant_is_rejected_even_with_replaceable_opt_out")
        .arg("--exact")
        .arg("--nocapture")
        .env(CHILD_ENV, "1")
        .env(ROOT_ENV, root.path())
        .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn child-file DACL test child");
    let output = ChildGuard::new(child)
        .wait_with_output()
        .expect("wait for child-file DACL test child");
    assert!(
        output.status.success(),
        "child-file DACL test child failed: {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_acl_write_grant_on_cache_root_is_rejected() {
    let parent = RootGuard::new("macos-cache-root-acl");
    let cache = parent.path().join("cache");
    std::fs::create_dir(&cache).expect("create cache root fixture");
    chmod_plus_acl(
        &cache,
        "group:everyone allow add_file,delete_child,writesecurity",
    );

    let err = ensure_open_path_fixture_at_root_with_test_artifact(
        &cache,
        &test_identity(),
        artifact_bytes(),
    )
    .expect_err("a cache root with an extended-ACL write grant must be rejected");
    assert!(matches!(
        err,
        open_path_fixture::OpenPathFixtureError::CacheUnavailable(_)
    ));
    assert!(
        err.to_string()
            .contains("ACL entry granting write or control access"),
        "the rejection must identify the ACL write grant: {err}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_acl_write_grant_on_cache_ancestor_is_rejected_before_creation() {
    let parent = RootGuard::new("macos-cache-ancestor-acl");
    let shared = parent.path().join("shared");
    std::fs::create_dir(&shared).expect("create shared ancestor");
    chmod_plus_acl(
        &shared,
        "group:everyone allow add_file,delete_child,writesecurity",
    );
    let root = shared.join("missing").join("cache");

    let err = ensure_open_path_fixture_at_root_with_test_artifact(
        &root,
        &test_identity(),
        artifact_bytes(),
    )
    .expect_err("a cache ancestor with an extended-ACL write grant must be rejected");
    assert!(matches!(
        err,
        open_path_fixture::OpenPathFixtureError::CacheUnavailable(_)
    ));
    assert!(
        err.to_string()
            .contains("ACL entry granting write or control access"),
        "the rejection must identify the ACL write grant: {err}"
    );
    assert!(
        std::fs::symlink_metadata(shared.join("missing")).is_err(),
        "the rejected override must not leave newly created directories behind"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_inherit_only_acl_write_grant_is_rejected() {
    let parent = RootGuard::new("macos-cache-inherited-acl");
    let cache = parent.path().join("cache");
    std::fs::create_dir(&cache).expect("create cache root fixture");
    chmod_plus_acl(
        &cache,
        "group:everyone allow add_file,delete_child,file_inherit,directory_inherit,only_inherit",
    );

    let err = ensure_open_path_fixture_at_root_with_test_artifact(
        &cache,
        &test_identity(),
        artifact_bytes(),
    )
    .expect_err("an inherit-only extended-ACL write grant must reject created cache entries");
    assert!(matches!(
        err,
        open_path_fixture::OpenPathFixtureError::CacheUnavailable(_)
    ));
    assert!(
        err.to_string().contains("ACL grants access"),
        "the rejection must identify the inherited ACL grant: {err}"
    );
}

/// Owner-only is a confidentiality boundary as well as an integrity one:
/// a read grant inherited from a permissive parent overrides the 0700
/// mode on Darwin, so a newly created cache directory must be refused —
/// and cleaned up — rather than silently trusted.
#[cfg(target_os = "macos")]
#[test]
fn macos_inherited_read_acl_makes_new_cache_dirs_unusable() {
    let parent = RootGuard::new("macos-cache-inherited-read-acl");
    let shared = parent.path().join("shared");
    std::fs::create_dir(&shared).expect("create shared ancestor");
    chmod_plus_acl(
        &shared,
        "group:everyone allow read,file_inherit,directory_inherit,only_inherit",
    );
    let root = shared.join("missing").join("cache");

    let err = ensure_open_path_fixture_at_root_with_test_artifact(
        &root,
        &test_identity(),
        artifact_bytes(),
    )
    .expect_err("an inherited extended-ACL read grant must reject new cache directories");
    assert!(matches!(
        err,
        open_path_fixture::OpenPathFixtureError::CacheUnavailable(_)
    ));
    assert!(
        err.to_string().contains("ACL grants access"),
        "the rejection must identify the ACL access grant: {err}"
    );
    assert!(
        std::fs::symlink_metadata(shared.join("missing")).is_err(),
        "the rejected creation must not leave newly created directories behind"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_deny_only_acl_does_not_make_cache_root_unusable() {
    let parent = RootGuard::new("macos-cache-deny-only-acl");
    let cache = parent.path().join("cache");
    std::fs::create_dir(&cache).expect("create cache root fixture");
    chmod_plus_acl(
        &cache,
        "user:daemon deny add_file,delete_child,writesecurity",
    );

    let fixture = ensure_with_test_artifact(&cache, &test_identity());
    assert_eq!(fixture.origin, OpenPathFixtureOrigin::CacheBuilt);
    assert_eq!(
        std::fs::read(&fixture.path).expect("read deny-only ACL cache artifact"),
        artifact_bytes()
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_cached_file_acl_write_grant_is_rejected_even_with_replaceable_opt_out() {
    const CHILD_ENV: &str = "MCP_WRIT_OPEN_PATH_MACOS_FILE_ACL_CHILD";
    const ROOT_ENV: &str = "MCP_WRIT_OPEN_PATH_MACOS_FILE_ACL_ROOT";

    if std::env::var_os(CHILD_ENV).is_some() {
        let root = PathBuf::from(std::env::var_os(ROOT_ENV).expect("macOS file ACL test root"));
        let identity = test_identity();
        let first = ensure_with_test_artifact(&root, &identity);
        assert_eq!(first.origin, OpenPathFixtureOrigin::CacheBuilt);
        chmod_plus_acl(&first.path, "group:everyone allow write,writesecurity");
        std::fs::read(&first.path)
            .expect("the owner-retained test ACL must still allow reading the artifact");
        let second = ensure_with_test_artifact(&root, &identity);
        assert_eq!(
            second.origin,
            OpenPathFixtureOrigin::CacheBuilt,
            "a cached child file granting write access through an extended ACL must be rejected and repaired"
        );
        return;
    }

    let root = RootGuard::new("macos-cache-child-file-acl");
    let exe = std::env::current_exe().expect("current test binary"); // nosemgrep: rust.lang.security.current-exe.current-exe
    let child = std::process::Command::new(&exe)
        .arg("macos_cached_file_acl_write_grant_is_rejected_even_with_replaceable_opt_out")
        .arg("--exact")
        .arg("--nocapture")
        .env(CHILD_ENV, "1")
        .env(ROOT_ENV, root.path())
        .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn macOS child-file ACL test child");
    let output = ChildGuard::new(child)
        .wait_with_output()
        .expect("wait for macOS child-file ACL test child");
    assert!(
        output.status.success(),
        "macOS child-file ACL test child failed: {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(windows)]
#[test]
fn cleanup_preserves_readonly_attribute_on_hardlinked_artifact() {
    let root = RootGuard::new("hardlink-cleanup-cache");
    let identity = test_identity();
    let first = ensure_with_test_artifact(root.path(), &identity);
    assert_eq!(first.origin, OpenPathFixtureOrigin::CacheBuilt);
    let hardlink = root.path().join("hardlinked-fixture-artifact");
    std::fs::hard_link(&first.path, &hardlink).expect("hard-link cached artifact");
    assert!(
        std::fs::metadata(&hardlink)
            .expect("hardlink metadata before repair")
            .permissions()
            .readonly(),
        "the test artifact must begin read-only"
    );

    let entry_dir = first.path.parent().expect("cache entry directory");
    let manifest = entry_dir.join("identity.txt");
    make_writable(&manifest);
    std::fs::write(&manifest, b"corrupted fixture identity").expect("corrupt fixture identity");
    let second = ensure_with_test_artifact(root.path(), &identity);
    assert_eq!(
        second.origin,
        OpenPathFixtureOrigin::CacheBuilt,
        "the rejected cache entry must be repaired while the hard-linked artifact exists"
    );
    assert!(
        std::fs::metadata(&hardlink)
            .expect("hardlink metadata after repair")
            .permissions()
            .readonly(),
        "cleanup must not clear the read-only attribute shared with the external hardlink"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_deployment_target_changes_the_fixture_identity() {
    const CHILD_ENV: &str = "MCP_WRIT_OPEN_PATH_MACOS_TARGET_CHILD";
    const RESULT_ENV: &str = "MCP_WRIT_OPEN_PATH_MACOS_TARGET_RESULT";

    if std::env::var_os(CHILD_ENV).is_some() {
        let result = std::env::var_os(RESULT_ENV).expect("macOS identity result path");
        std::fs::write(result, test_identity().fingerprint()).expect("write macOS identity");
        return;
    }

    let root = RootGuard::new("macos-deployment-identity");
    let exe = std::env::current_exe().expect("current test binary"); // nosemgrep: rust.lang.security.current-exe.current-exe
    let fingerprint_with_env = |value: Option<&str>, label: &str| {
        let result = root.path().join(format!("identity-{label}"));
        let mut command = std::process::Command::new(&exe);
        command
            .arg("macos_deployment_target_changes_the_fixture_identity")
            .arg("--exact")
            .arg("--nocapture")
            .env(CHILD_ENV, "1")
            .env(RESULT_ENV, &result)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        match value {
            Some(value) => command.env("MACOSX_DEPLOYMENT_TARGET", value),
            None => command.env_remove("MACOSX_DEPLOYMENT_TARGET"),
        };
        let output = ChildGuard::new(
            command
                .spawn()
                .expect("spawn macOS deployment identity child"),
        )
        .wait_with_output()
        .expect("wait for macOS deployment identity child");
        assert!(
            output.status.success(),
            "macOS deployment identity child failed: {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        std::fs::read_to_string(result).expect("read macOS identity fingerprint")
    };

    let unset = fingerprint_with_env(None, "unset");
    let twelve = fingerprint_with_env(Some("12.0"), "twelve");
    let thirteen = fingerprint_with_env(Some("13.0"), "thirteen");
    assert_ne!(unset, twelve);
    assert_ne!(twelve, thirteen);
}

#[test]
fn parallel_private_fallback_lookup_returns_one_live_fixture() {
    const CHILD_ENV: &str = "MCP_WRIT_OPEN_PATH_PARALLEL_PRIVATE_CHILD";

    if std::env::var_os(CHILD_ENV).is_some() {
        let mut results = Vec::new();
        std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for _ in 0..8 {
                handles.push(scope.spawn(|| {
                    open_path_fixture::compiled_open_path_fixture_detailed()
                        .map(|fixture| fixture.path)
                }));
            }
            for handle in handles {
                results.push(
                    handle
                        .join()
                        .expect("parallel private fixture lookup thread")
                        .unwrap_or_else(|e| panic!("parallel private fixture lookup failed: {e}")),
                );
            }
        });
        assert_eq!(results.len(), 8);
        assert!(
            results.iter().all(|path| path == &results[0]),
            "all parallel private fallback lookups must return the retained live artifact: {results:?}"
        );
        assert!(
            results[0].is_file(),
            "the retained private fallback artifact must still exist"
        );
        return;
    }

    let root = RootGuard::new("parallel-private-cache");
    let rejected_cache_root = root.path().join("cache-root-is-a-file");
    std::fs::write(&rejected_cache_root, b"not a directory").expect("write rejected cache root");
    let private_parent = root.path().join("private-parent");
    std::fs::create_dir(&private_parent).expect("create private parent");
    let exe = std::env::current_exe().expect("current test binary"); // nosemgrep: rust.lang.security.current-exe.current-exe
    let mut child_command = std::process::Command::new(&exe);
    child_command
        .arg("parallel_private_fallback_lookup_returns_one_live_fixture")
        .arg("--exact")
        .arg("--nocapture")
        .env(CHILD_ENV, "1")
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
        .env("TMPDIR", &private_parent);
    preserve_rustup_home(&mut child_command);
    let child = child_command
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn parallel private fallback child");
    let output = ChildGuard::new(child)
        .wait_with_output()
        .expect("wait for parallel private fallback child");
    assert!(
        output.status.success(),
        "parallel private fallback child failed: {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
#[test]
fn umask_002_created_cache_dirs_remain_owner_private() {
    const CHILD_ENV: &str = "MCP_WRIT_OPEN_PATH_UMASK_CHILD";
    const ROOT_ENV: &str = "MCP_WRIT_OPEN_PATH_UMASK_ROOT";

    if std::env::var_os(CHILD_ENV).is_some() {
        // The regression is specific to process-wide umask state, so it is
        // confined to this single-test child process.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            libc::umask(0o002);
        }
        let root = PathBuf::from(std::env::var_os(ROOT_ENV).expect("umask cache root path"));
        let fixture = ensure_with_test_artifact(&root, &test_identity());
        assert_eq!(fixture.origin, OpenPathFixtureOrigin::CacheBuilt);
        let entry_dir = fixture.path.parent().expect("cache entry directory");
        use std::os::unix::fs::MetadataExt;
        for dir in [root.as_path(), entry_dir] {
            assert_eq!(
                std::fs::symlink_metadata(dir)
                    .unwrap_or_else(|e| panic!("stat {}: {e}", dir.display()))
                    .mode()
                    & 0o777,
                0o700,
                "{} must be owner-private even under umask 002",
                dir.display()
            );
        }
        return;
    }

    let parent = RootGuard::new("umask-cache-parent");
    let missing_parent = parent.path().join("missing-parent");
    let cache = missing_parent.join("cache");
    let exe = std::env::current_exe().expect("current test binary"); // nosemgrep: rust.lang.security.current-exe.current-exe
    let child = std::process::Command::new(&exe)
        .arg("umask_002_created_cache_dirs_remain_owner_private")
        .arg("--exact")
        .arg("--nocapture")
        .env(CHILD_ENV, "1")
        .env(ROOT_ENV, &cache)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn umask cache child");
    let output = ChildGuard::new(child)
        .wait_with_output()
        .expect("wait for umask cache child");
    assert!(
        output.status.success(),
        "umask cache child failed: {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    use std::os::unix::fs::MetadataExt;
    for dir in [&missing_parent, &cache] {
        assert_eq!(
            std::fs::symlink_metadata(dir)
                .unwrap_or_else(|e| panic!("stat {}: {e}", dir.display()))
                .mode()
                & 0o777,
            0o700,
            "{} must be created owner-private",
            dir.display()
        );
    }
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
    let fake_sysroot = root
        .path()
        .join("fake-rustup-home")
        .join("toolchains")
        .join("fake-target");
    let fake_bin = fake_sysroot.join("bin");
    std::fs::create_dir_all(&fake_bin).expect("create fake rustc directory");
    let fake_source = root.path().join("fake-rustc.rs");
    std::fs::write(
        &fake_source,
        r#"fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() == 2 && args[0] == "--print" && args[1] == "sysroot" {
        let sysroot = std::env::var_os("MCP_WRIT_FAKE_RUSTC_SYSROOT")
            .expect("fake rustc sysroot");
        println!("{}", sysroot.to_string_lossy());
        return;
    }
    if args.iter().any(|arg| arg == "-vV") {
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

    let exe = std::env::current_exe().expect("current test binary"); // nosemgrep: rust.lang.security.current-exe.current-exe
    let mut child_command = std::process::Command::new(&exe);
    child_command
        .arg("compile_failure_preserves_compiler_and_fallback_prerequisite_diagnostics")
        .arg("--exact")
        .arg("--nocapture")
        .env(CHILD_ENV, "1")
        .env(open_path_fixture::OPEN_PATH_FIXTURE_CACHE_ENV, &cache)
        .env("PATH", child_path)
        .env("MCP_WRIT_FAKE_RUSTC_SYSROOT", &fake_sysroot)
        .env("LOCALAPPDATA", &blocked_parent)
        .env("USERPROFILE", &blocked_parent)
        .env("HOME", &blocked_parent)
        .env("XDG_CACHE_HOME", &blocked_parent)
        .env("TMP", &blocked_parent)
        .env("TEMP", &blocked_parent)
        .env("TMPDIR", &blocked_parent);
    preserve_rustup_home(&mut child_command);
    let child = child_command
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
fn cache_unavailability_survives_when_private_fallback_allocation_fails() {
    const CHILD_ENV: &str = "MCP_WRIT_OPEN_PATH_CACHE_DIAGNOSTIC_CHILD";
    const EXPECTED_ENV: &str = "MCP_WRIT_OPEN_PATH_CACHE_DIAGNOSTIC_EXPECTED";

    if std::env::var_os(CHILD_ENV).is_some() {
        let err = open_path_fixture::compiled_open_path_fixture_detailed()
            .expect_err("both the cache roots and private fallback must fail");
        assert!(
            matches!(
                err,
                open_path_fixture::OpenPathFixtureError::Prerequisite(_)
            ),
            "a non-compile cache/fallback failure must not be misclassified as rustc failure: {err}"
        );
        let text = err.to_string();
        assert!(
            !text.contains(
                "open-path fixture prerequisite unavailable: open-path fixture prerequisite unavailable"
            ),
            "fallback diagnostic prefix must not be duplicated: {text}"
        );
        assert!(
            text.contains("no write-restricted private fixture directory"),
            "fallback allocation diagnostic missing from: {text}"
        );
        assert!(
            text.contains("previous cache-root availability diagnostics"),
            "cache-root diagnostic separator missing from: {text}"
        );
        let expected = std::env::var(EXPECTED_ENV).expect("expected cache diagnostic detail");
        assert!(
            text.contains(&expected),
            "cache-root validation detail '{expected}' missing from: {text}"
        );
        return;
    }

    let root = RootGuard::new("cache-availability-diagnostic");
    let cache = root.path().join("cache-override-is-a-file");
    std::fs::write(&cache, b"not a directory").expect("write rejected cache override");
    let blocked_parent = root.path().join("blocked-private-parent");
    std::fs::write(&blocked_parent, b"not a directory").expect("write blocked private parent");
    let exe = std::env::current_exe().expect("current test binary"); // nosemgrep: rust.lang.security.current-exe.current-exe
    let run_case = |cache_override: &std::path::Path, expected: &str, label: &str| {
        let mut child_command = std::process::Command::new(&exe);
        child_command
            .arg("cache_unavailability_survives_when_private_fallback_allocation_fails")
            .arg("--exact")
            .arg("--nocapture")
            .env(CHILD_ENV, "1")
            .env(EXPECTED_ENV, expected)
            .env(
                open_path_fixture::OPEN_PATH_FIXTURE_CACHE_ENV,
                cache_override,
            )
            .env("LOCALAPPDATA", &blocked_parent)
            .env("USERPROFILE", &blocked_parent)
            .env("HOME", &blocked_parent)
            .env("XDG_CACHE_HOME", &blocked_parent)
            .env("TMP", &blocked_parent)
            .env("TEMP", &blocked_parent)
            .env("TMPDIR", &blocked_parent);
        preserve_rustup_home(&mut child_command);
        let child = child_command
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn cache-availability diagnostic child");
        let output = ChildGuard::new(child)
            .wait_with_output()
            .expect("wait for cache-availability diagnostic child");
        assert!(
            output.status.success(),
            "{label} diagnostic child failed: {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    };
    run_case(&cache, "not a plain directory", "file-cache-override");
    run_case(
        std::path::Path::new("mcp-writ-relative-cache-override"),
        "is not absolute",
        "relative-cache-override",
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
    let exe = std::env::current_exe().expect("current test binary"); // nosemgrep: rust.lang.security.current-exe.current-exe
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
fn cached_artifact_without_owner_execute_is_rebuilt() {
    let root = RootGuard::new("artifact-owner-exec-cache");
    let identity = test_identity();
    let first = ensure_with_test_artifact(root.path(), &identity);
    assert_eq!(first.origin, OpenPathFixtureOrigin::CacheBuilt);
    set_unix_mode(&first.path, 0o401);

    let second = ensure_with_test_artifact(root.path(), &identity);
    assert_eq!(
        second.origin,
        OpenPathFixtureOrigin::CacheBuilt,
        "an artifact with only a non-owner execute bit must not be reused"
    );
    assert_eq!(unix_mode(&second.path), 0o500);
}

#[cfg(windows)]
#[test]
fn rejected_missing_cache_suffix_is_not_created() {
    let parent = RootGuard::new("cache-precreation-ancestor");
    let shared = parent.path().join("shared");
    std::fs::create_dir(&shared).expect("create shared ancestor");
    // DELETE on a directory is replacement authority over its entries, so
    // the missing cache suffix must be rejected before anything is created.
    set_dacl_from_sddl(&shared, "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;0x10000;;;WD)");
    let root = shared.join("missing").join("cache");

    let err = ensure_open_path_fixture_at_root_with_test_artifact(
        &root,
        &test_identity(),
        artifact_bytes(),
    )
    .expect_err("an unsafe existing ancestor must reject the missing cache root");
    assert!(matches!(
        err,
        open_path_fixture::OpenPathFixtureError::CacheUnavailable(_)
    ));
    assert!(
        std::fs::symlink_metadata(shared.join("missing")).is_err(),
        "the rejected override must not leave newly created directories behind"
    );
}

#[cfg(unix)]
#[test]
fn rejected_missing_cache_suffix_is_not_created() {
    let parent = RootGuard::new("cache-precreation-ancestor");
    let shared = parent.path().join("shared");
    std::fs::create_dir(&shared).expect("create shared ancestor");
    set_unix_mode(&shared, 0o770);
    let root = shared.join("missing").join("cache");

    let err = ensure_open_path_fixture_at_root_with_test_artifact(
        &root,
        &test_identity(),
        artifact_bytes(),
    )
    .expect_err("an unsafe existing ancestor must reject the missing cache root");
    assert!(matches!(
        err,
        open_path_fixture::OpenPathFixtureError::CacheUnavailable(_)
    ));
    assert!(
        std::fs::symlink_metadata(shared.join("missing")).is_err(),
        "the rejected override must not leave newly created directories behind"
    );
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
fn noexec_probe_dir() -> PathBuf {
    std::env::var_os("MCP_WRIT_OPEN_PATH_NOEXEC_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/lock"))
}

#[cfg(target_os = "linux")]
fn path_is_noexec(path: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt;

    let probe =
        std::ffi::CString::new(path.as_os_str().as_bytes()).expect("noexec probe path has no NUL");
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::statvfs(probe.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return false;
    }
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { stat.assume_init() }.f_flag & libc::ST_NOEXEC != 0
}

#[cfg(target_os = "linux")]
fn noexec_probe_dir_or_skip(leg: &str) -> Option<PathBuf> {
    let dir = noexec_probe_dir();
    if path_is_noexec(&dir) {
        return Some(dir);
    }
    env::skip_e2e_test(&format!(
        "{leg}: {} is not on a noexec mount",
        dir.display()
    ));
    None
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

    let Some(noexec_dir) = noexec_probe_dir_or_skip("noexec fallback-parent leg") else {
        return;
    };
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
    let exe = std::env::current_exe().expect("current test binary"); // nosemgrep: rust.lang.security.current-exe.current-exe
    let mut child_command = std::process::Command::new(&exe);
    child_command
        .arg("private_fallback_skips_noexec_parent_and_uses_later_parent")
        .arg("--exact")
        .arg("--nocapture")
        .env(CHILD_ENV, "1")
        .env(HOME_ENV, &home)
        .env(RESULT_ENV, &result)
        .env("TMPDIR", &noexec_dir)
        .env("HOME", &home)
        .env_remove("XDG_CACHE_HOME")
        .env(
            open_path_fixture::OPEN_PATH_FIXTURE_CACHE_ENV,
            &rejected_override,
        );
    preserve_rustup_home(&mut child_command);
    let child = child_command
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
fn rejected_missing_cache_suffix_on_noexec_is_not_created() {
    let Some(noexec_dir) = noexec_probe_dir_or_skip("noexec precreation leg") else {
        return;
    };
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let missing = noexec_dir.join(format!(
        "mcp-writ-open-path-noexec-missing-{}-{nanos}",
        std::process::id()
    ));
    let root_path = missing.join("cache");

    let err = ensure_open_path_fixture_at_root_with_test_artifact(
        &root_path,
        &test_identity(),
        artifact_bytes(),
    )
    .expect_err("a missing cache suffix on noexec storage must be rejected");
    assert!(matches!(
        err,
        open_path_fixture::OpenPathFixtureError::CacheUnavailable(_)
    ));
    assert!(
        err.to_string().contains("is on a noexec mount"),
        "the precreation rejection must identify the noexec mount: {err}"
    );
    assert!(
        std::fs::symlink_metadata(&missing).is_err(),
        "the rejected noexec override must not leave newly created directories behind"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn noexec_cache_root_is_rejected() {
    let Some(noexec_dir) = noexec_probe_dir_or_skip("noexec cache-root leg") else {
        return;
    };
    let root_path = noexec_dir.join(format!("mcp-writ-open-path-noexec-{}", std::process::id()));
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
        err.to_string().contains("is on a noexec mount"),
        "the rejection must identify the noexec mount: {err}"
    );
}

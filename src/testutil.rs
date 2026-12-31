//! Helpers shared by `#[cfg(test)]` modules across the crate.

use std::path::PathBuf;

pub(crate) const ISOLATED_TEST_POLICY_APPROVAL_ENV: &str = "MCP_WRIT_POLICY_APPROVAL_SHA256";
pub(crate) const ISOLATED_TEST_REPLACEABLE_PATHS_ENV: &str = "MCP_WRIT_ALLOW_REPLACEABLE_PATHS";

/// Path of the test binary Cargo already launched. Re-opening or re-spawning
/// it does not extend trust beyond the binary Cargo is already executing, and
/// it is never used to discover production trusted artifacts.
pub(crate) fn current_test_exe() -> PathBuf {
    std::env::current_exe() // nosemgrep: rust.lang.security.current-exe.current-exe
        .expect("current test executable")
}

/// Run exactly this test with a fresh process-wide registry. In the worker
/// return false so the caller executes the real assertions.
pub(crate) fn run_in_isolated_test_process(name: &str) -> bool {
    run_in_isolated_test_process_with_env(name, &[])
}

pub(crate) fn run_in_isolated_test_process_with_env(
    name: &str,
    envs: &[(&str, &std::ffi::OsStr)],
) -> bool {
    const MARKER: &str = "MCP_WRIT_ISOLATED_LIBTEST";
    if std::env::var(MARKER).as_deref() == Ok(name) {
        return false;
    }
    let mut command = std::process::Command::new(current_test_exe());
    command.args(["--exact", name, "--nocapture"]);
    command.env_remove(ISOLATED_TEST_POLICY_APPROVAL_ENV);
    command.env_remove(ISOLATED_TEST_REPLACEABLE_PATHS_ENV);
    for (key, value) in envs {
        command.env(key, value);
    }
    command.env(MARKER, name);
    let out = command.output().unwrap();
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
        "{name}: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    true
}

/// For a test of rules on paths, not of who may replace them: on a Windows
/// machine other accounts may be able to write to the drive or the temporary
/// folder, and every path there is then refused. Runs the test in a process
/// that accepts this, like [`run_in_isolated_test_process`]. Elsewhere the
/// test runs as it is.
pub(crate) fn accept_replaceable_paths_on_windows(name: &str) -> bool {
    cfg!(windows)
        && run_in_isolated_test_process_with_env(
            name,
            &[(
                ISOLATED_TEST_REPLACEABLE_PATHS_ENV,
                std::ffi::OsStr::new("1"),
            )],
        )
}

/// Strip the verbatim `\\?\`/`\\?\UNC\` prefix Windows `canonicalize`
/// adds — device-namespace spellings break `current_dir` and policy
/// authorization.
#[cfg(windows)]
fn plain_spelling(path: PathBuf) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else {
        s.strip_prefix(r"\\?\").map(PathBuf::from).unwrap_or(path)
    }
}

/// Real spelling of the system temp dir, resolving platform links such
/// as macOS's `/var` → `/private/var`. Paths under `$TMPDIR` are handed
/// to the audit sink and other strict `O_NOFOLLOW` ancestor walks, which
/// refuse any linked component — tests must spell them the way the
/// filesystem actually lays them out.
pub(crate) fn real_temp_base() -> PathBuf {
    let base = std::env::temp_dir() // nosemgrep: rust.lang.security.temp-dir.temp-dir
        .canonicalize()
        .unwrap_or_else(|_| std::env::temp_dir()); // nosemgrep: rust.lang.security.temp-dir.temp-dir
    #[cfg(windows)]
    let base = plain_spelling(base);
    base
}

/// `tempfile::tempdir()` rooted at [`real_temp_base`].
pub(crate) fn real_tempdir() -> std::io::Result<tempfile::TempDir> {
    tempfile::Builder::new().tempdir_in(real_temp_base())
}

/// A real schema file must be outside the caller's cwd for traversal
/// tests. A checkout-local TMPDIR instead needs a sibling of the checkout.
pub(crate) fn tempdir_outside_cwd() -> tempfile::TempDir {
    let cwd = std::env::current_dir().unwrap().canonicalize().unwrap();
    let temp = std::env::temp_dir().canonicalize().unwrap(); // nosemgrep: rust.lang.security.temp-dir.temp-dir
    let base = if temp.starts_with(&cwd) {
        cwd.parent().expect("fixture needs a location outside cwd")
    } else {
        &temp
    };
    tempfile::Builder::new()
        .prefix("mcp-writ-schema-")
        .tempdir_in(base)
        .expect("create an out-of-tree schema fixture")
}

#[cfg(windows)]
pub(crate) fn compile_windows_fixture(source: &str, output: &std::path::Path) {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(source);
    let build =
        std::process::Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .arg("--edition=2021")
            .arg(source)
            .arg("-o")
            .arg(output)
            .output()
            .expect("compile Windows fixture");
    assert!(
        build.status.success(),
        "compile Windows fixture: {}",
        String::from_utf8_lossy(&build.stderr)
    );
}

/// Report a skipped test — `SKIP:` on stderr, like
/// `tests/common::skip_e2e_test` — or fail it outright when the
/// verification job marks unexecuted tests as failures
/// (`MCP_WRIT_REQUIRE_E2E_TESTS=1`). That env is set at workflow level
/// on every CI verification job, so it also covers the
/// `cargo test --lib --bins` unit-test legs: a lib test that cannot
/// build its fixture is an unexecuted test too and must not pass
/// silently there.
pub(crate) fn skip_unless_required(reason: &str) {
    assert!(
        std::env::var("MCP_WRIT_REQUIRE_E2E_TESTS").as_deref() != Ok("1"),
        "test prerequisite failed: {reason} (MCP_WRIT_REQUIRE_E2E_TESTS=1)"
    );
    eprintln!("SKIP: {reason}");
}

/// Whether a symlink creation error is a recognized host prerequisite
/// gap — the host refuses or cannot represent symlinks — as opposed to
/// a broken fixture.
///
/// On Windows three raw answers mean the host cannot create the link
/// here, and std maps every one of them to `ErrorKind::Uncategorized`,
/// never to `ErrorKind::Unsupported`:
/// - `ERROR_PRIVILEGE_NOT_HELD` (1314): developer mode off and no
///   `SeCreateSymbolicLinkPrivilege`.
/// - `ERROR_NOT_SUPPORTED` (50) and `ERROR_INVALID_FUNCTION` (1): the
///   filesystem or filter driver cannot represent reparse points. The
///   create spell is identical on every host, so these answers can only
///   be about the device, not the call.
fn is_symlink_prerequisite_gap(error: &std::io::Error) -> bool {
    /// `ERROR_INVALID_FUNCTION`, `ERROR_NOT_SUPPORTED`,
    /// `ERROR_PRIVILEGE_NOT_HELD` — see the doc comment above.
    const WINDOWS_INVALID_FUNCTION: i32 = 1;
    const WINDOWS_NOT_SUPPORTED: i32 = 50;
    const WINDOWS_PRIVILEGE_NOT_HELD: i32 = 1314;

    matches!(
        error.kind(),
        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::Unsupported
    ) || (cfg!(windows)
        && matches!(
            error.raw_os_error(),
            Some(WINDOWS_INVALID_FUNCTION | WINDOWS_NOT_SUPPORTED | WINDOWS_PRIVILEGE_NOT_HELD)
        ))
}

/// Whether a fixture symlink was created. Only a recognized prerequisite
/// gap — the host refuses or cannot represent symlinks (on Windows:
/// developer mode off and no `SeCreateSymbolicLinkPrivilege`) — is
/// reported through [`skip_unless_required`]. Any other creation error is
/// a broken fixture and fails the test, so it can never read as a skip.
pub(crate) fn symlink_fixture_available(created: std::io::Result<()>) -> bool {
    let Err(error) = created else {
        return true;
    };
    assert!(
        is_symlink_prerequisite_gap(&error),
        "unexpected symlink fixture failure — not a known prerequisite gap: {error}"
    );
    skip_unless_required(&format!("symlink fixture unavailable: {error}"));
    false
}

/// A `TempDir` under a root every ancestor of which passes
/// [`crate::fspriv::require_parent_write_restricted`] — the
/// authorization layer's own demand on any path a test asks it to
/// resolve. `%TEMP%` is not such a root on hosts that share it with
/// lower-trust workers (a sandbox fleet granting `Modify` on the temp
/// dir makes every fixture beneath it unauthorizable — the refusal is
/// the contract working, not a testable resolution). Falls back to the
/// user's home/profile directory — owner-locked by default on unix and
/// Windows alike — and returns `None` when no restricted root
/// exists, which callers treat as "this environment cannot run the
/// test" via [`skip_unless_required`].
pub(crate) fn restricted_tempdir() -> Option<tempfile::TempDir> {
    let mut candidates = vec![real_temp_base()];
    for var in ["USERPROFILE", "HOME"] {
        if let Some(home) = std::env::var_os(var).map(PathBuf::from)
            && !candidates.contains(&home)
        {
            candidates.push(home);
        }
    }
    for base in candidates {
        // `tempdir_in` spells the returned path through `base` as given —
        // canonicalize it first so a symlinked env spelling (a linked
        // $HOME, macOS `/var` → `/private/var`) cannot leave a link
        // component in the fixture path `resolve_for_authorization`
        // walks.
        let Ok(base) = base.canonicalize() else {
            eprintln!("restricted tempdir: cannot canonicalize {}", base.display());
            continue;
        };
        #[cfg(windows)]
        let base = plain_spelling(base);
        // A UNC root — a roaming-profile %TEMP%/%USERPROFILE%, or a
        // junction canonicalized onto a share — can pass the DACL probe
        // below yet is never authorizable: `resolve_for_authorization`
        // refuses `\\server\share` before any lookup. Treat it as no
        // candidate so callers take the optional-skip path.
        #[cfg(windows)]
        if base.to_string_lossy().starts_with(r"\\") {
            eprintln!("restricted tempdir: {} is a UNC path", base.display());
            continue;
        }
        let dir = match tempfile::Builder::new().tempdir_in(&base) {
            Ok(dir) => dir,
            Err(e) => {
                eprintln!(
                    "restricted tempdir: cannot create under {}: {e}",
                    base.display()
                );
                continue;
            }
        };
        let real = dir
            .path()
            .canonicalize()
            .unwrap_or_else(|_| dir.path().to_path_buf());
        // Inherited broad grants (a shared %TEMP%, an
        // `Authenticated Users:(OI)(CI)(M)` volume root) make the new
        // dir itself shared-writable — pin it owner-only first so the
        // ancestry probe below measures the parents, not inheritance.
        if let Err(e) = crate::fspriv::restrict_owner_only(&real) {
            eprintln!(
                "restricted tempdir: cannot restrict {}: {e}",
                real.display()
            );
            continue;
        }
        // Probe a *child* path so the fixture dir itself counts among
        // the ancestors the write-restriction walk inspects.
        if crate::fspriv::require_parent_write_restricted(&real.join("probe")).is_ok() {
            return Some(dir);
        }
    }
    None
}

/// Argument-string corpus shared by the PR-03 differential tests —
/// exercises every branch the classification fast paths must preserve:
/// opaque tokens (the fast path's domain), single-punctuation boundary
/// variants, encodings, Unicode confusables, controls, NUL, and
/// selector spellings for each key vocabulary.
pub(crate) fn argument_classification_corpus() -> Vec<String> {
    let mut v: Vec<String> = [
        // Opaque ASCII tokens — the fast path's domain.
        "hello",
        "prod-server",
        "a1_-+=,;x",
        "UPPER",
        "  padded  ",
        "x y",
        "[bracket]",
        "{opaque}",
        "tok#frag",
        "tok?query",
        "*wild*",
        "line1'quote",
        "say\"hi",
        // One selector-significant byte inside an opaque token.
        "a.b",
        "..",
        ".",
        ".env",
        ".ENV",
        ".env.local",
        ".env.example",
        ".ssh",
        ".gnupg",
        ".aws",
        "credentials",
        "id_rsa",
        "a..b",
        "10.0.0.1",
        "256.1.1.1",
        "1.2.3.4.5",
        "v1.2",
        "a/b",
        "./rel",
        "../up",
        "/etc/passwd",
        "/etc/shadow",
        "/etc/sudoers",
        "/private/etc/passwd",
        "etc/passwd",
        "a\\b",
        "C:\\x",
        "C:/x",
        "\\\\server\\share",
        "/workspace/notes.txt",
        "/workspace/.env",
        "/home/user/.aws/credentials",
        "/home/u/.aws/config",
        "/w/.ssh/id_rsa",
        "x:y",
        "h:80",
        "C:x",
        "a:b:c",
        ":8080",
        "[::1]",
        "[::1]:443",
        "[::g]",
        "[]:80",
        "~",
        "~/x",
        "~root/x",
        "$V",
        "$V/x",
        "u@h",
        "@scope",
        "a%b",
        "%41",
        "%GG",
        "%",
        "%%",
        "%00",
        "a%0Ab",
        "%252e",
        "%2e%2e/x",
        "%66ile:///etc/passwd",
        "file:///etc/passwd",
        "FILE:///ETC/PASSWD",
        "file://localhost/etc/passwd",
        "file://127.0.0.1/etc/passwd",
        "file://[::1]/etc/passwd",
        "file://evil.com/etc/passwd",
        "file:etc/passwd",
        "file:./etc/passwd",
        "file:../etc/passwd",
        "file:////host/share",
        "file://localhost//host/share",
        "file://localhost/etc/passwd?x=1",
        "file:///etc/passwd#frag",
        "file \t://localhost/etc/passwd",
        "file%0A://localhost/etc/passwd",
        "file%250B://localhost/etc/passwd",
        "file\u{00A0}://localhost/etc/passwd",
        "\u{FB01}le:///etc/passwd",
        "f\u{0456}le:///etc/passwd",
        "%EF%BD%86ile:///etc/passwd",
        "%66ile%0A://localhost/etc/passwd",
        // NFKC introduces the `%` escape *after* the bounded decode ran
        // (fullwidth `％` → `%`) — only a second normalization pass
        // reveals the `file:` URI / `..` path underneath.
        "\u{ff05}66ile://localhost/etc/passwd",
        "\u{ff05}2e\u{ff05}2e/x",
        "https://example.com",
        "http://h/x",
        "ftp://h",
        "a://b",
        "//host/share",
        "//a",
        "://",
        "x://y",
        // Network shapes.
        "localhost",
        "example.com",
        "sub.example.com",
        "a-b.example.com",
        "127.0.0.1",
        "::1",
        "1.2.3.4",
        "hostname",
        // Non-dotted IPv4 spellings (`inet_aton` accepts them, Rust's
        // `IpAddr` does not) — plain tokens that still route through
        // the key vocabulary's host-vs-URL call, not the value-shape
        // host/socket test.
        "2130706433",
        "0x7f000001",
        // Payload-ish.
        "read ./report.txt",
        "hello world",
        "line\nbreak",
        "tab\tsep",
        "{\"j\":1}",
        "[1,2]",
        // Controls / edge bytes.
        "",
        " ",
        "   ",
        "\t",
        "\n",
        "a\u{0001}b",
        "a\u{007f}b",
        "a\u{0085}b",
        "a\u{2028}b",
        "a\u{2029}b",
        "a\0b",
        "\0",
        // Unicode.
        "caf\u{00e9}",
        "\u{ff21}\u{ff22}",
        "\u{200b}x",
        "x\u{00a0}y",
        "\u{ff0f}etc\u{ff0f}passwd",
        "\u{ff45}\u{ff54}\u{ff43}\u{ff0f}\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff44}",
        "n\u{0303}ame",
        "e\u{0301}",
        "\u{034f}x",
        "\u{feff}x",
        "\u{180e}x",
        "$.items[0]",
        "$[0]",
        "$",
        "$.x",
        "x$",
        "$x",
        "$[",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    // Size-scaled boundary variants — the byte-scan fast path must not
    // change the verdict at any length.
    for prefix in ["A", "A B", "-", "_", "[", "x"] {
        for tail in [
            "", ".", "/", "\\", ":", "~", "$", "%", "@", "..", "x", "\u{ff41}",
        ] {
            v.push(format!("{}{}{}", prefix.repeat(700), tail, "z".repeat(9)));
        }
    }
    v.push("A".repeat(4096));
    v.push(format!("{}.env", "A".repeat(500)));
    v.push(format!("{}/x", "A".repeat(500)));
    v.push(format!("file://localhost/{}", "A".repeat(500)));
    v.push(format!("{}.env{}", "%".repeat(30), "A".repeat(500)));
    v
}

/// Set `dir`'s DACL from an SDDL string as a protected DACL, so the
/// fixture's trust state is exactly the spelled one regardless of the
/// ACEs the parent would otherwise hand down. Applying it propagates
/// to existing children (their inherited ACEs are stripped), so
/// fixtures that need a readable child apply the DACL before creating
/// the child and give the ACEs OI/CI inheritance.
#[cfg(windows)]
pub(crate) fn set_dacl_from_sddl(dir: &std::path::Path, sddl: &str) {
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
            &HSTRING::from(dir.to_string_lossy().as_ref()),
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
        .unwrap_or_else(|e| panic!("SetNamedSecurityInfoW for '{}': {e}", dir.display()));
}

#[cfg(windows)]
pub(crate) fn stored_dacl_sddl(path: &std::path::Path) -> String {
    use std::ffi::c_void;
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{
        DACL_SECURITY_INFORMATION, GetFileSecurityW, PSECURITY_DESCRIPTOR,
    };
    use windows::core::HSTRING;

    let name = HSTRING::from(path.as_os_str());
    let mut needed = 0u32;
    // SAFETY: the sized buffer owns the self-relative descriptor until the
    // string conversion returns; only the converted PWSTR is LocalFree'd.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let _ = GetFileSecurityW(&name, DACL_SECURITY_INFORMATION.0, None, 0, &mut needed);
        let mut buf = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
        let sd = PSECURITY_DESCRIPTOR(buf.as_mut_ptr() as *mut c_void);
        GetFileSecurityW(
            &name,
            DACL_SECURITY_INFORMATION.0,
            Some(sd),
            (buf.len() * size_of::<usize>()) as u32,
            &mut needed,
        )
        .expect("read stored DACL");
        let mut text = windows::core::PWSTR::null();
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            None,
        )
        .expect("format stored DACL");
        let sddl = text.to_string().expect("SDDL is UTF-16");
        LocalFree(Some(HLOCAL(text.0.cast())));
        sddl
    }
}

/// The prerequisite every AppContainer spawn test shares: a
/// throwaway AppContainer profile must be creatable —
/// `CreateAppContainerProfile` is the privilege/capability-sensitive call
/// the launch relies on. Probed once per test binary through the raw API so
/// the *HRESULT* classifies the failure (a `WardenError` would have flattened
/// the code into its `detail` text): only a recognized prerequisite gap is
/// reported through `skip_unless_required` (a failure under the require
/// gate), never a launch verdict. Any other probe error is a broken test
/// environment and fails the test outright. The probe result is cached, but
/// the skip is reported by every caller: each unexecuted test names itself
/// with its own `SKIP:` line instead of passing silently after the first.
#[cfg(windows)]
pub(crate) fn require_appcontainer() -> bool {
    use windows::Win32::Security::FreeSid;
    use windows::Win32::Security::Isolation::{
        CreateAppContainerProfile, DeleteAppContainerProfile,
    };

    /// HRESULT_FROM_WIN32 of the recognized prerequisite gaps:
    /// `0x80070005` E_ACCESSDENIED and `0x80070522`
    /// ERROR_PRIVILEGE_NOT_HELD (a restricted agent/limited user
    /// cannot create profiles — the documented host requirement),
    /// `0x80070032` ERROR_NOT_SUPPORTED (feature unavailable on
    /// this host). Everything else — OOM, API misuse, service
    /// faults — is unexpected and must not be skippable.
    const PREREQUISITE_CODES: [u32; 3] = [0x8007_0005, 0x8007_0522, 0x8007_0032];

    static PROBE: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
    let probed = PROBE.get_or_init(|| {
        // Random per probe creation, not pid-only: pid reuse must never
        // make cleanup delete a profile left by an earlier process. The
        // spelling stays below the API's 64-character profile-name limit.
        let name = windows::core::HSTRING::from(format!(
            "mcp-writ-prereq-probe-{}",
            uuid::Uuid::new_v4().simple()
        ));
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let sid = match unsafe { CreateAppContainerProfile(&name, &name, &name, None) } {
            Ok(sid) => sid,
            Err(e) => {
                if PREREQUISITE_CODES.contains(&(e.code().0 as u32)) {
                    return Err(format!("AppContainer profile creation unavailable: {e}"));
                }
                panic!(
                    "unexpected AppContainer probe failure — not a known \
                     prerequisite gap, the test environment is broken: {e}"
                );
            }
        };
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let deleted = unsafe { DeleteAppContainerProfile(&name) };
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let _ = FreeSid(sid);
        }
        if let Err(e) = deleted {
            if PREREQUISITE_CODES.contains(&(e.code().0 as u32)) {
                return Err(format!(
                    "AppContainer probe profile deletion unavailable: {e}"
                ));
            }
            panic!(
                "unexpected AppContainer probe cleanup failure — the test \
                 profile may remain installed and prerequisite success is \
                 not cached: {e}"
            );
        }
        Ok(())
    });
    match probed {
        Ok(()) => true,
        Err(reason) => {
            skip_unless_required(reason);
            false
        }
    }
}

#[cfg(test)]
mod isolated_process_tests {
    use super::{
        ISOLATED_TEST_POLICY_APPROVAL_ENV, ISOLATED_TEST_REPLACEABLE_PATHS_ENV,
        run_in_isolated_test_process, run_in_isolated_test_process_with_env,
    };

    const PARENT: &str =
        "testutil::isolated_process_tests::approval_digest_is_not_forwarded_to_isolated_child";
    const CHILD: &str =
        "testutil::isolated_process_tests::approval_digest_is_absent_in_isolated_child";
    const EXPLICIT: &str =
        "testutil::isolated_process_tests::explicit_isolated_env_can_set_approval_digest";
    const ZERO_DIGEST: &str =
        "sha256:0000000000000000000000000000000000000000000000000000000000000000";

    #[test]
    fn approval_digest_is_absent_in_isolated_child() {
        if run_in_isolated_test_process(CHILD) {
            return;
        }
        assert!(std::env::var_os(ISOLATED_TEST_POLICY_APPROVAL_ENV).is_none());
        assert!(std::env::var_os(ISOLATED_TEST_REPLACEABLE_PATHS_ENV).is_none());
    }

    #[test]
    fn approval_digest_is_not_forwarded_to_isolated_child() {
        if run_in_isolated_test_process_with_env(
            PARENT,
            &[
                (
                    ISOLATED_TEST_POLICY_APPROVAL_ENV,
                    std::ffi::OsStr::new(ZERO_DIGEST),
                ),
                (
                    ISOLATED_TEST_REPLACEABLE_PATHS_ENV,
                    std::ffi::OsStr::new("1"),
                ),
            ],
        ) {
            return;
        }
        assert!(run_in_isolated_test_process(CHILD));
    }

    #[test]
    fn explicit_isolated_env_can_set_approval_digest() {
        if run_in_isolated_test_process_with_env(
            EXPLICIT,
            &[(
                ISOLATED_TEST_POLICY_APPROVAL_ENV,
                std::ffi::OsStr::new(ZERO_DIGEST),
            )],
        ) {
            return;
        }
        assert_eq!(
            std::env::var(ISOLATED_TEST_POLICY_APPROVAL_ENV).as_deref(),
            Ok(ZERO_DIGEST)
        );
    }
}

#[cfg(test)]
mod symlink_fixture_tests {
    use super::{is_symlink_prerequisite_gap, symlink_fixture_available};

    #[test]
    fn created_symlink_is_available() {
        assert!(symlink_fixture_available(Ok(())));
    }

    #[test]
    #[should_panic(expected = "unexpected symlink fixture failure")]
    fn unrecognized_creation_error_is_never_a_skip() {
        symlink_fixture_available(Err(std::io::Error::from(std::io::ErrorKind::NotFound)));
    }

    #[test]
    fn refusal_errors_are_prerequisite_gaps() {
        for error in [
            std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            std::io::Error::from(std::io::ErrorKind::Unsupported),
        ] {
            assert!(is_symlink_prerequisite_gap(&error), "{error:?}");
        }
    }

    /// `ERROR_INVALID_FUNCTION`, `ERROR_NOT_SUPPORTED`, and
    /// `ERROR_PRIVILEGE_NOT_HELD` reach std as uncategorized errors —
    /// classification must key on the raw code, not the kind.
    #[cfg(windows)]
    #[test]
    fn windows_uncapable_filesystem_errors_are_prerequisite_gaps() {
        for raw in [1, 50, 1314] {
            assert!(
                is_symlink_prerequisite_gap(&std::io::Error::from_raw_os_error(raw)),
                "raw os error {raw}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_operational_errors_are_not_prerequisite_gaps() {
        // `ERROR_ALREADY_EXISTS` / `ERROR_FILE_NOT_FOUND` are fixture or
        // host-layout breakage, never a host that cannot represent links.
        for raw in [183, 2] {
            assert!(
                !is_symlink_prerequisite_gap(&std::io::Error::from_raw_os_error(raw)),
                "raw os error {raw}"
            );
        }
    }
}

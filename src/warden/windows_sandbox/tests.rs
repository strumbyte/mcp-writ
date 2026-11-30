//! Windows AppContainer sandbox tests.

use super::*;
use crate::policy::default_policy;

/// The prerequisite every spawn in this module shares: a throwaway
/// AppContainer profile must be creatable — `CreateAppContainerProfile`
/// is the privilege/capability-sensitive call the launch relies on.
/// Probed once per test binary through the raw API so the *HRESULT*
/// classifies the failure (a `WardenError` would have flattened the
/// code into its `detail` text): only a recognized prerequisite gap
/// is reported through `skip_unless_required` (a failure under the
/// require gate), never a launch verdict. Any other probe error is
/// a broken test environment and fails the test outright. Beyond
/// the probe every spawn below is `expect`ed — a spawn, wait, or
/// read that fails after the prerequisite held is a real test
/// failure, not a skip.
fn require_appcontainer() -> bool {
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

    static PROBE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *PROBE.get_or_init(|| {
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
                    crate::testutil::skip_unless_required(&format!(
                        "AppContainer profile creation unavailable: {e}"
                    ));
                    return false;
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
                crate::testutil::skip_unless_required(&format!(
                    "AppContainer probe profile deletion unavailable: {e}"
                ));
                return false;
            }
            panic!(
                "unexpected AppContainer probe cleanup failure — the test                      profile may remain installed and prerequisite success is                      not cached: {e}"
            );
        }
        true
    })
}

#[test]
fn test_spawn_sandboxed_with_default_policy() {
    if !require_appcontainer() {
        return;
    }
    let policy = default_policy();
    let mut grants = Vec::new();
    let child = spawn_sandboxed(
        &policy,
        None,
        "cmd.exe",
        &["/c".to_string(), "echo hello".to_string()],
        &SpawnOptions::default(),
        &mut grants,
    )
    .map_err(WinSpawnError::into_warden_error)
    .expect("sandboxed spawn must succeed once the AppContainer probe passed");
    let status = child.wait().expect("should wait");
    // Process ran successfully inside the sandbox
    assert!(status.success());
}

/// A write under an ungranted path must be denied — with a positive
/// control first: the same spawn, same fixture dir, granted
/// read-write, must leave its file, so the later absence is the
/// sandbox's denial and not a fixture that never ran.
#[test]
fn test_sandbox_blocks_write_outside_allowed() {
    if !require_appcontainer() {
        return;
    }
    // Policy has no read_write paths → all writes should be blocked.
    // The redirect target is unquoted — argv-escaped `\"` does not
    // survive `cmd /c` parsing — and a `>` filename ends at the
    // first whitespace, so the fixture path must be whitespace-free:
    // with a spaced TEMP the redirect would write to a truncated
    // path and the deny assertion would hold vacuously.
    let fixture = match tempfile::Builder::new().prefix("mcp_writ_deny_").tempdir() {
        Ok(d) => d,
        Err(_) => {
            crate::testutil::skip_unless_required("fixture tempdir unavailable");
            return;
        }
    };
    let tmp = fixture.path().to_path_buf();
    if tmp.to_string_lossy().contains(char::is_whitespace) {
        crate::testutil::skip_unless_required("fixture path contains whitespace");
        return;
    }
    let allowed_file = tmp.join(format!("allowed-{}.txt", uuid::Uuid::new_v4().simple()));
    let test_file = tmp.join("denied.txt");

    // Positive control — the grant makes the fixture dir writable
    // inside the container, proving the workload ran and the write
    // path works before the denial is judged.
    let mut granted_policy = default_policy();
    granted_policy
        .fs
        .read_write
        .push(tmp.to_string_lossy().into_owned());
    let mut grants = Vec::new();
    let control = spawn_sandboxed(
        &granted_policy,
        None,
        "cmd.exe",
        &[
            "/c".to_string(),
            format!("echo ok > {}", allowed_file.display()),
        ],
        &SpawnOptions::default(),
        &mut grants,
    )
    .map_err(WinSpawnError::into_warden_error)
    .expect("granted control spawn must succeed once the probe passed");
    let control_status = control.wait().expect("granted control must be waitable");
    assert!(
        control_status.success(),
        "granted control must exit successfully — a failing control cannot prove write access: {control_status}"
    );
    // Release the control before the denial probe — `wait` only
    // joins the process; the sandbox (and its granted ACE) lives
    // until the child drops. AppContainer profile names are unique
    // per launch so a stale ACE could never reach a different
    // SID, but dropping the grant here keeps the deny verdict
    // independent of how profile naming evolves — the scope
    // pattern `acl_grant_allows_write_and_drop_restores_denial`
    // uses for the same reason.
    drop(control);
    assert!(
        allowed_file.exists(),
        "write to a granted path must succeed — the fixture is broken otherwise"
    );

    let policy = default_policy();
    let mut grants = Vec::new();
    let probe = spawn_sandboxed(
        &policy,
        None,
        "cmd.exe",
        &[
            "/c".to_string(),
            format!("echo denied > {}", test_file.display()),
        ],
        &SpawnOptions::default(),
        &mut grants,
    )
    .map_err(WinSpawnError::into_warden_error)
    .expect("deny probe spawn must succeed once the probe passed");
    probe.wait().expect("deny probe must be waitable");
    let blocked = !test_file.exists();
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(blocked, "sandbox should block writes outside allowed paths");
}

#[test]
fn restricted_env_does_not_inherit_sentinel_and_uses_private_tmp() {
    use std::io::Read;

    if !require_appcontainer() {
        return;
    }
    let _env = crate::warden::env::lock_process_env();
    let sentinel_key = "MCP_WRIT_R04_SENTINEL";
    let original_sentinel = std::env::var_os(sentinel_key);
    struct RestoreEnv(&'static str, Option<std::ffi::OsString>);
    impl Drop for RestoreEnv {
        fn drop(&mut self) {
            // Safety: restoration runs while the process-env lock guard is
            // still alive (drop order), so no concurrent test observes it.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                match &self.1 {
                    Some(value) => std::env::set_var(self.0, value),
                    None => std::env::remove_var(self.0),
                }
            }
        }
    }
    let _restore = RestoreEnv(sentinel_key, original_sentinel);
    // Safety: test-only process env; unique key unused by product code.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::set_var(sentinel_key, "inherited");
    }
    let tmp = std::env::temp_dir().join(format!("mcp_writ_r04_tmp_{}", std::process::id())); // nosemgrep: rust.lang.security.temp-dir.temp-dir
    let _ = std::fs::create_dir_all(&tmp);
    let opts = SpawnOptions {
        restrict_environment: true,
        allowed_names: Vec::new(),
        tmpdir: Some(tmp.clone()),
        ..Default::default()
    };
    let policy = default_policy();
    let mut grants = Vec::new();
    let mut child = spawn_sandboxed(
        &policy,
        None,
        "cmd.exe",
        &[
            // `/v` makes `!VAR!` expand when each command runs, after
            // `chcp` selects UTF-8 — otherwise cmd's default OEM output
            // encoding cannot be consumed by `read_to_string` when the
            // profile path is non-ASCII.
            "/v".to_string(),
            "/c".to_string(),
            format!("chcp 65001>nul& echo SENTINEL=!{sentinel_key}!& echo TEMP=!TEMP!"),
        ],
        &opts,
        &mut grants,
    )
    .map_err(WinSpawnError::into_warden_error)
    .expect("sandboxed spawn must succeed once the probe passed");
    drop(child.stdin.take());
    let mut stdout = child.stdout.take().expect("stdout");
    child.wait().expect("the env probe child must be waitable");
    let mut buf = String::new();
    stdout.read_to_string(&mut buf).expect(
        "the child's response must be captured — a lost response cannot prove non-inheritance",
    );
    let sentinel = buf
        .lines()
        .find_map(|line| line.strip_prefix("SENTINEL="))
        .expect("the env probe must emit a complete SENTINEL= line");
    assert_ne!(
        sentinel, "inherited",
        "restricted env must not inherit sentinel, got {buf:?}"
    );
    // Two private-temp outcomes are both correct: our TMP/TEMP
    // override points at `tmp`, but once LOCALAPPDATA is in the
    // block (required for AppContainer spawn) CreateProcessW
    // remaps TMP/TEMP to the container-private `Packages\<name>\
    // AC\Temp` — a private temp directory managed by the OS.
    let temp = buf
        .lines()
        .find_map(|line| line.strip_prefix("TEMP="))
        .expect("the env probe must emit a complete TEMP= line");
    let tmp_s = tmp.to_string_lossy();
    let exact_tmp = temp.eq_ignore_ascii_case(&tmp_s);
    let normalized_temp = temp.replace('/', "\\").to_ascii_lowercase();
    let local_app_data = std::env::var("LOCALAPPDATA")
        .expect("LOCALAPPDATA must be present for the AppContainer spawn")
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    let package_prefix = format!("{local_app_data}\\packages\\mcp-writ-cmd_exe-");
    let container_tmp =
        normalized_temp.ends_with("\\ac\\temp") && normalized_temp.starts_with(&package_prefix);
    assert!(
        exact_tmp || container_tmp,
        "child TEMP must equal the supplied private tmpdir {tmp_s} or be a complete              AppContainer package path ending in AC\\Temp, got TEMP={temp:?} in {buf:?}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A granted path is writable inside the container, and dropping the
/// sandbox revokes the grant: a second container (same profile name,
/// hence the same AppContainer SID) with no grant is denied again.
/// Phase 1 is the positive control — without it a DACL write that
/// never took effect would pass phase 2 vacuously.
///
/// The redirect target is passed unquoted (a `>` filename ends at
/// the first whitespace) — argv-escaped `\"` inside `/c` tails does
/// not round-trip, so a quoted path would fail on a syntax error,
/// not on the ACL. The fixture path must be whitespace-free; the
/// test skips when TEMP is not.
#[test]
fn acl_grant_allows_write_and_drop_restores_denial() {
    if !require_appcontainer() {
        return;
    }
    let fixture = tempfile::Builder::new()
        .prefix("mcp_writ_acl_")
        .tempdir()
        .expect("fixture tempdir");
    let tmp = fixture.path().to_path_buf();
    if tmp.to_string_lossy().contains(char::is_whitespace) {
        crate::testutil::skip_unless_required("fixture path contains whitespace");
        return;
    }
    std::fs::create_dir_all(&tmp).expect("fixture dir");
    let nested = tmp.join("nested");
    std::fs::create_dir_all(&nested).expect("nested fixture dir");
    let preexisting = nested.join("preexisting.txt");
    std::fs::write(&preexisting, "original").expect("seed preexisting file");
    let write = |file: &PathBuf| -> String { format!("echo ok > {}", file.display()) };
    let dacl_text = |path: &std::path::Path| {
        let out = std::process::Command::new("icacls")
            .arg(path)
            .output()
            .expect("icacls must run on the fixture dir");
        assert!(
            out.status.success(),
            "icacls must read the fixture DACL: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let original_dacl = dacl_text(&tmp);
    let original_preexisting_dacl = dacl_text(&preexisting);

    // Phase 1 — the policy grant makes the fixture dir writable
    // inside the container (proves the ACE was actually written, not
    // merely that the API reported success).
    let probe_granted = tmp.join("granted.txt");
    let granted_root_dacl: String;
    let granted_preexisting_dacl: String;
    {
        let mut policy = default_policy();
        policy
            .fs
            .read_write
            .push(tmp.to_string_lossy().into_owned());
        let mut grants = Vec::new();
        let child = spawn_sandboxed(
            &policy,
            None,
            "cmd.exe",
            &[
                "/c".to_string(),
                format!("{} & {}", write(&probe_granted), write(&preexisting)),
            ],
            &SpawnOptions::default(),
            &mut grants,
        )
        .map_err(WinSpawnError::into_warden_error)
        .expect("granted-phase spawn must succeed once the probe passed");
        child.wait().expect("the granted child must be waitable");
        granted_root_dacl = dacl_text(&tmp);
        granted_preexisting_dacl = dacl_text(&preexisting);
        // The grant must be visible as a verified per-path
        // entry in the apply record.
        assert!(grants.iter().any(|g| {
            matches!(&g.subject, GrantSubject::FsPath { path, .. }
                if path == &tmp.to_string_lossy())
                && g.state == ControlState::Verified
        }));
    }
    assert!(
        probe_granted.exists(),
        "write to a granted path must succeed inside the container"
    );
    assert_eq!(
        std::fs::read_to_string(&preexisting)
            .expect("read preexisting file")
            .trim_end()
            .to_string(),
        "ok",
        "the recursive grant must reach a pre-existing descendant file"
    );

    // Phase 2 — same spawn without the grant must be denied again:
    // the restored DACL no longer carries the container ACE. A spawn
    // error here cannot prove restore, so it fails the test.
    let probe_restored = tmp.join("restored.txt");
    {
        let policy = default_policy();
        let mut grants = Vec::new();
        let child = spawn_sandboxed(
            &policy,
            None,
            "cmd.exe",
            &[
                "/c".to_string(),
                format!(
                    "{} & echo bad > {}",
                    write(&probe_restored),
                    preexisting.display()
                ),
            ],
            &SpawnOptions::default(),
            &mut grants,
        )
        .map_err(WinSpawnError::into_warden_error)
        .expect("deny-phase spawn must succeed once the probe passed");
        child.wait().expect("the deny child must be waitable");
    }
    let leaked = probe_restored.exists();
    let restored_dacl = dacl_text(&tmp);
    let restored_preexisting_dacl = dacl_text(&preexisting);
    let preexisting_after = std::fs::read_to_string(&preexisting)
        .expect("read preexisting file")
        .trim_end()
        .to_string();
    let _ = std::fs::remove_dir_all(&tmp);
    assert_eq!(
        restored_dacl, original_dacl,
        "dropping the granted sandbox must restore the fixture DACL exactly"
    );
    assert!(
        !leaked,
        "DACL restore failed — a container without the grant could still write"
    );
    assert_eq!(
        preexisting_after, "ok",
        "DACL restore left a propagated descendant grant behind"
    );
    // The explicit grant is inserted before the first inherited ACE while all
    // pre-existing ACEs keep their relative order. Identify it as the ACE line
    // present during the grant but absent from the original DACL.
    let original_root_lines: std::collections::HashSet<&str> = original_dacl.lines().collect();
    let added_root_line = granted_root_dacl
        .lines()
        .find(|line| line.contains(":(") && !original_root_lines.contains(line))
        .expect("granted root DACL must contain an added ACE line");
    let added_pos = granted_root_dacl
        .find(added_root_line)
        .expect("added ACE position");
    let first_inherited_pos = granted_root_dacl
        .find(":(I)(")
        .expect("inherited ACE position");
    assert!(
        added_pos < first_inherited_pos,
        "explicit sandbox ACE must precede inherited ACEs: {granted_root_dacl}"
    );

    // Windows inheritance propagation may canonicalize the order of inherited
    // ACEs on descendants. Exact descendant text equality is therefore too
    // strong; the security-relevant proof is that every ACE line added during
    // the first sandbox's grant is absent after that sandbox is dropped. This
    // cannot be satisfied by denial for the second launch's fresh profile SID.
    let original_lines: std::collections::HashSet<&str> =
        original_preexisting_dacl.lines().collect();
    let added_lines: Vec<&str> = granted_preexisting_dacl
        .lines()
        .filter(|line| line.contains(":(I)(") && !original_lines.contains(line))
        .collect();
    assert!(
        !added_lines.is_empty(),
        "the granted-phase descendant DACL must show newly propagated ACEs"
    );
    for line in added_lines {
        assert!(
            !restored_preexisting_dacl.contains(line),
            "propagated ACE from the original profile survived drop: {line}"
        );
    }
}

/// Descendant creation is not blocked by policy: children of an
/// AppContainer process normally inherit the container token, the
/// spawn applies no `PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY`,
/// and `KILL_ON_JOB_CLOSE` only kills the job's members on close —
/// it does not prevent creation. Empirically, though, a workload
/// spawned under this launch configuration cannot create a child:
/// it inherits a working directory outside the container's grants,
/// has no console, and receives only the stdio pipe handles, so the
/// inner `cmd` launch is denied. The test asserts the observed
/// denial under these launch conditions — an inner `cmd` spawned by
/// the workload must neither produce output nor exit successfully —
/// not a child-process-restriction guarantee.
#[test]
fn sandboxed_workload_cannot_spawn_children() {
    use std::io::Read;

    if !require_appcontainer() {
        return;
    }
    let policy = default_policy();
    let mut grants = Vec::new();
    let mut child = spawn_sandboxed(
        &policy,
        None,
        "cmd.exe",
        &["/c".to_string(), "cmd /c echo CHILD_OK".to_string()],
        &SpawnOptions::default(),
        &mut grants,
    )
    .map_err(WinSpawnError::into_warden_error)
    .expect("sandboxed spawn must succeed once the probe passed");
    let mut out = String::new();
    child
        .stdout
        .take()
        .expect("stdout")
        .read_to_string(&mut out)
        .expect("the child's response must be captured — an unread stream cannot prove denial");
    let status = child.wait().expect("wait");
    assert!(
        !out.contains("CHILD_OK"),
        "a descendant ran inside the container — the observed launch \
         conditions must keep denying it: {out:?}"
    );
    assert!(
        !status.success(),
        "workload spawning a child must fail under these launch \
         conditions, got success exit: {status:?}"
    );
}

/// `try_wait` reports a natural exit (with its real exit code) and
/// `None` while the process still runs — without forcing a kill.
#[test]
fn try_wait_reports_running_and_natural_exit() {
    if !require_appcontainer() {
        return;
    }
    let policy = default_policy();
    let mut grants = Vec::new();
    let child = spawn_sandboxed(
        &policy,
        None,
        "cmd.exe",
        &["/c".to_string(), "exit /b 7".to_string()],
        &SpawnOptions::default(),
        &mut grants,
    )
    .map_err(WinSpawnError::into_warden_error)
    .expect("sandboxed spawn must succeed once the probe passed");
    let mut status = None;
    for _ in 0..100 {
        match child.try_wait() {
            Ok(Some(s)) => {
                status = Some(s);
                break;
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(50)),
            Err(e) => panic!("try_wait failed: {e}"),
        }
    }
    assert_eq!(status.and_then(|s| s.code()), Some(7));

    // A `cmd` blocked reading our stdin pipe reports None until it
    // is killed — deterministic, unlike timer-based sleepers that
    // die early inside a container without console input.
    let mut grants = Vec::new();
    let running = spawn_sandboxed(
        &policy,
        None,
        "cmd.exe",
        &["/q".to_string()],
        &SpawnOptions::default(),
        &mut grants,
    )
    .map_err(WinSpawnError::into_warden_error)
    .expect("second spawn must succeed once the probe passed");
    assert!(running.try_wait().expect("try_wait").is_none());
    running.kill().expect("kill");
    let mut observed = false;
    for _ in 0..100 {
        if matches!(running.try_wait(), Ok(Some(_))) {
            observed = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(observed, "killed child never reported an exit status");
}

/// The `WardenError` a caller receives keeps the fine-grained
/// pipeline stage label in its text — the coarse `SandboxStage`
/// alone would not name the abort site.
#[test]
fn into_warden_error_preserves_stage_label() {
    let err = WinSpawnError {
        stage: WinStage::Job,
        source: WardenError::sandbox_setup(
            crate::error::SandboxStage::Apply,
            "AssignProcessToJobObject".to_string(),
        ),
    };
    let WardenError::SandboxSetup { detail, .. } = err.into_warden_error() else {
        panic!("expected SandboxSetup");
    };
    assert!(detail.contains("job-assignment"), "{detail}");

    // `ProcessSpawn` has no detail field — the label is folded into
    // the wrapped io::Error message.
    let err = WinSpawnError {
        stage: WinStage::CreateProcess,
        source: WardenError::ProcessSpawn(std::io::Error::from_raw_os_error(2)),
    };
    let warden_err = err.into_warden_error();
    assert!(
        warden_err.to_string().contains("create-process"),
        "{warden_err}"
    );
}

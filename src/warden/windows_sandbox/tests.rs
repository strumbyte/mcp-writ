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
fn open_egress_without_inbound_listen_is_rejected_before_profile_creation() {
    let mut policy = default_policy();
    policy.network.outbound.deny_all_others = false;
    policy.network.inbound.allow_listen = false;
    let mut grants = Vec::new();
    let err = match spawn_sandboxed(
        &policy,
        None,
        "cmd.exe",
        &["/c".into(), "exit".into(), "0".into()],
        &SpawnOptions::default(),
        &mut grants,
    ) {
        Ok(_) => panic!("unrestricted egress without inbound listen must not launch"),
        Err(err) => err,
    };
    assert_eq!(
        err.stage,
        crate::warden::windows_sandbox::WinStage::PolicyCheck
    );
    assert!(
        err.source
            .to_string()
            .contains("privateNetworkClientServer is bidirectional"),
        "{}",
        err.source
    );
}

#[test]
fn capabilityless_inbound_listen_is_rejected_before_profile_creation() {
    let mut policy = default_policy();
    assert!(policy.network.outbound.deny_all_others);
    policy.network.inbound.allow_listen = true;
    let mut grants = Vec::new();
    let err = match spawn_sandboxed(
        &policy,
        None,
        "cmd.exe",
        &["/c".into(), "exit".into(), "0".into()],
        &SpawnOptions::default(),
        &mut grants,
    ) {
        Ok(_) => panic!("capability-less inbound listen must not launch unverified"),
        Err(err) => err,
    };
    assert_eq!(
        err.stage,
        crate::warden::windows_sandbox::WinStage::PolicyCheck
    );
    let message = err.source.to_string();
    assert!(message.contains("client-outbound only"), "{message}");
    assert!(message.contains("host-dependent"), "{message}");
}

#[test]
fn inbound_listen_alone_does_not_request_client_loopback_exemption() {
    let mut policy = default_policy();
    policy.network.inbound.allow_listen = true;
    let intents = grant_intents(&policy, None, "cmd.exe", &SpawnOptions::default());
    assert!(
        !intents.iter().any(|(grant, _)| {
            matches!(
                &grant.subject,
                GrantSubject::Rule { kind, .. } if *kind == "loopback_exemption"
            )
        }),
        "inbound listen must not use the client-outbound exemption"
    );
}

#[test]
fn http_loopback_intent_is_visible_but_never_planned() {
    let mut policy = default_policy();
    policy.transport.type_ = TransportType::Http;
    let intents = grant_intents(&policy, None, "cmd.exe", &SpawnOptions::default());
    let (grant, apply) = intents
        .iter()
        .find(|(grant, _)| {
            matches!(
                &grant.subject,
                GrantSubject::Rule { kind, .. } if *kind == "loopback_exemption"
            )
        })
        .expect("HTTP keeps a visible loopback intent");
    assert_eq!(grant.state, ControlState::Skipped, "{grant:?}");
    assert!(
        grant
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("server-inbound"),
        "{grant:?}"
    );
    assert!(
        apply.is_none(),
        "a refused HTTP launch must not plan the client-outbound exemption"
    );
}

#[test]
fn exact_fallback_acl_write_success_stays_pending_until_token_check() {
    let path = std::path::PathBuf::from(r"C:\fixture\payload.txt");
    for aborted in [false, true] {
        let grant = exact_fallback_grant(&path, false, &Ok(true), aborted);
        assert_eq!(grant.state, ControlState::Planned, "{grant:?}");
        let reason = grant.reason.as_deref().unwrap_or_default();
        assert!(reason.contains("ACL"), "{reason}");
        assert!(
            !reason.contains("existing permissions verified"),
            "{reason}"
        );
    }
    let existing = exact_fallback_grant(&path, false, &Ok(false), false);
    assert_eq!(existing.state, ControlState::Skipped, "{existing:?}");
    let failed = exact_fallback_grant(&path, false, &Err("write failed".into()), false);
    assert_eq!(failed.state, ControlState::Failed, "{failed:?}");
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

fn run_write_probe(
    policy: &Policy,
    image: &std::path::Path,
    target: &std::path::Path,
    mode: &str,
) -> String {
    use std::io::Read;
    let mut child = spawn_sandboxed(
        policy,
        Some(image),
        image.to_str().expect("probe image path"),
        &[
            mode.into(),
            target.to_str().expect("probe file path").into(),
            "checked".into(),
        ],
        &SpawnOptions::default(),
        &mut Vec::new(),
    )
    .map_err(WinSpawnError::into_warden_error)
    .expect("spawn write probe");
    drop(child.stdin.take()); // EOF releases the fixture's write attempt.
    let mut response = String::new();
    child
        .stdout
        .take()
        .expect("probe stdout")
        .read_to_string(&mut response)
        .expect("read write result");
    let status = child.wait().expect("wait for write probe");
    assert!(
        status.success(),
        "write probe failed: {status}, stdout={response:?}"
    );
    response
}

/// The same probe must create the same file when granted, then report
/// the kernel's access-denied result when launched without the grant.
#[test]
fn test_sandbox_blocks_write_outside_allowed() {
    if !require_appcontainer() {
        return;
    }

    let fixture = tempfile::tempdir().expect("create writable fixture");
    let binaries = tempfile::tempdir().expect("create separate probe directory");
    let image = binaries.path().join("write_probe.exe");
    // Reuse the same raw OS error protocol as the Hyper-V descendant probe.
    crate::testutil::compile_windows_fixture("hyperv/hyperv_probe_server.rs", &image);
    let target = fixture.path().join("write result.txt");
    let mut policy = default_policy();
    policy
        .fs
        .read_write
        .push(fixture.path().to_string_lossy().into_owned());
    assert_eq!(
        run_write_probe(&policy, &image, &target, "--write-check").trim(),
        "child_write=ok"
    );
    assert_eq!(std::fs::read(&target).expect("granted write"), b"checked");
    std::fs::remove_file(&target).expect("reset target for the same create attempt");

    assert_eq!(
        run_write_probe(&default_policy(), &image, &target, "--write-check").trim(),
        "child_write=denied:5"
    );
    assert!(!target.exists(), "denied create must leave no file");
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
    let fixture = tempfile::Builder::new()
        .prefix("mcp_writ_r04_tmp_")
        .tempdir()
        .expect("isolated env-probe tempdir");
    let tmp = fixture.path().to_path_buf();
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
    // The sandbox still pins `tmp`; its revoke cannot be verified once the
    // directory is gone. Finish this child's own sandbox instead of waiting
    // on the process-wide owner registry: unrelated tests may legitimately
    // have pending or failed owners. The timeout covers only this child.
    let (cleanup, child) = crate::warden::cleanup_executor::handle()
        .block_on(async {
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                tokio::task::spawn_blocking(move || {
                    let result = child.finish_sandbox();
                    (result, child)
                }),
            )
            .await
        })
        .expect("timed out waiting for this child's sandbox cleanup")
        .expect("join this child's sandbox cleanup");
    cleanup.expect("fixture ACL cleanup completes before the temporary tree is removed");
    drop(child);
    drop(fixture);
}

/// A granted path is writable inside the container, and dropping the
/// sandbox removes its ACEs. A fresh container without the grant must
/// be denied, and the original DACL must be restored.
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
    let ace_lines = |output: &str, path: &std::path::Path| {
        let prefix = path.to_string_lossy().into_owned();
        output
            .lines()
            .filter_map(|line| {
                let line = line.trim_end();
                if !line.contains(":(") {
                    return None;
                }
                let ace = line.strip_prefix(prefix.as_str()).unwrap_or(line);
                Some(ace.trim_start().to_string())
            })
            .collect::<Vec<_>>()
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
    let binaries = tempfile::tempdir().expect("separate probe directory");
    let image = binaries.path().join("write_probe.exe");
    crate::testutil::compile_windows_fixture("hyperv/hyperv_probe_server.rs", &image);
    for (target, mode) in [
        (&probe_restored, "--write-check"),
        (&preexisting, "--overwrite-check"),
    ] {
        assert_eq!(
            run_write_probe(&default_policy(), &image, target, mode).trim(),
            "child_write=denied:5",
            "restored DACL must deny the write on {}",
            target.display()
        );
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
    // A fixture created under a parent without SE_DACL_AUTO_INHERITED stores
    // plain copies of the parent's ACEs and validly has no inherited ACE.
    // When the original DACL does carry inherited ACEs, the grant must keep
    // exactly those ACEs in their original order.
    let original_inherited: Vec<String> = ace_lines(&original_dacl, &tmp)
        .into_iter()
        .filter(|line| line.contains(":(I)("))
        .collect();
    let granted_inherited: Vec<String> = ace_lines(&granted_root_dacl, &tmp)
        .into_iter()
        .filter(|line| line.contains(":(I)("))
        .collect();
    assert_eq!(
        granted_inherited, original_inherited,
        "granted DACL must retain the original inherited ACEs in order: {granted_root_dacl}"
    );
    if let Some(first_inherited_pos) = granted_root_dacl.find(":(I)(") {
        assert!(
            added_pos < first_inherited_pos,
            "explicit sandbox ACE must precede inherited ACEs: {granted_root_dacl}"
        );
    }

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

#[test]
fn discovery_grants_the_scanned_image_for_both_program_spellings() {
    let cwd = std::env::current_dir().unwrap();
    let fixture = tempfile::tempdir_in(&cwd).unwrap();
    let image = fixture.path().join("fixture.exe");
    std::fs::write(&image, b"fixture").unwrap();
    let relative = image.strip_prefix(&cwd).unwrap();
    let canonical = image.canonicalize().unwrap();
    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.files.insert(canonical.clone());
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };
    for program in [Some(relative), None] {
        let intents = grant_intents(
            &Policy::default(),
            program,
            relative.to_str().unwrap(),
            &opts,
        );
        assert!(intents.iter().any(|(grant, apply)| matches!(
            &grant.subject,
            GrantSubject::FsPath {
                access: FsAccess::Execute,
                ..
            }
        ) && matches!(apply, Some(WinApply::CarvedFile(path)) if path == &canonical)));
    }
    let unscanned = SpawnOptions {
        discovery_grants: Some(Default::default()),
        ..Default::default()
    };
    let intents = grant_intents(&Policy::default(), Some(relative), "", &unscanned);
    assert!(intents.iter().any(|(_, apply)| matches!(apply, Some(WinApply::GrantPath { path, read_only: true }) if path == relative)));
}

#[test]
fn discovery_exact_native_images_require_execute_access() {
    let fixture = tempfile::tempdir().unwrap();
    let dll = fixture.path().join("python312.dll");
    std::fs::write(&dll, b"native runtime dependency").unwrap();
    let dll = dll.canonicalize().unwrap();
    let dll_text = dll.to_string_lossy().into_owned();
    let data = fixture.path().join("stdlib.zip");
    std::fs::write(&data, b"data").unwrap();
    let data = data.canonicalize().unwrap();
    let data_text = data.to_string_lossy().into_owned();
    let mut policy = Policy::default();
    policy
        .fs
        .read_only
        .extend([dll_text.clone(), data_text.clone()]);
    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.files.extend([dll, data]);
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };

    let intents = grant_intents(&policy, None, "", &opts);
    let access_for = |name: &str| {
        intents
            .iter()
            .filter_map(|(grant, apply)| match (&grant.subject, apply) {
                (GrantSubject::FsPath { path, access }, Some(WinApply::CarvedFile(_)))
                    if path == name =>
                {
                    Some(*access)
                }
                _ => None,
            })
            .next()
            .unwrap_or_else(|| panic!("missing carved intent for {name}"))
    };
    assert_eq!(access_for(&dll_text), FsAccess::Execute);
    assert_eq!(access_for(&data_text), FsAccess::Read);
}

#[test]
fn collapsed_discovery_directory_uses_the_identity_checked_recursive_grant() {
    let fixture = tempfile::tempdir().unwrap();
    let collapsed = fixture.path().join("tree");
    std::fs::create_dir(&collapsed).unwrap();
    let collapsed = collapsed.canonicalize().unwrap();
    let collapsed_text = collapsed.to_string_lossy().into_owned();
    let mut policy = Policy::default();
    policy.fs.read_only.push(collapsed_text.clone());
    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.collapsed.insert(collapsed.clone());
    // A post-scan disappearance must still reach the identity-checked
    // discovery path — falling through to `path.exists()` would turn the
    // race into a silent missing-path skip instead of a launch refusal.
    std::fs::remove_dir(&collapsed).unwrap();
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };
    let intents = grant_intents(&policy, None, "", &opts);
    assert!(intents.iter().any(|(grant, apply)| {
        matches!(
            &grant.subject,
            GrantSubject::FsPath {
                path,
                access: FsAccess::Read,
            } if path == &collapsed_text
        ) && matches!(apply, Some(WinApply::CollapsedDirectory(path)) if path == &collapsed)
    }));
    assert!(!intents.iter().any(|(_, apply)| {
        matches!(apply, Some(WinApply::GrantPath { path, .. }) if path == &collapsed)
    }));
}

#[test]
fn bare_discovery_uses_the_pinned_path_image() {
    if crate::testutil::run_in_isolated_test_process(
        "warden::windows_sandbox::tests::bare_discovery_uses_the_pinned_path_image",
    ) {
        return;
    }
    let current = crate::testutil::current_test_exe();
    let sibling = tempfile::Builder::new()
        .prefix("rf09-image-")
        .suffix(".exe")
        .tempfile_in(current.parent().unwrap())
        .unwrap()
        .into_temp_path();
    let fixture = tempfile::tempdir().unwrap();
    let name = sibling.file_name().unwrap().to_str().unwrap();
    let image = fixture.path().join(name);
    let command = crate::trusted_path::system32_path("cmd.exe").unwrap();
    std::fs::write(&sibling, b"controlled, inert application-directory fixture").unwrap();
    std::fs::copy(&command, &image).unwrap();
    let prior = std::env::var_os("PATH").unwrap();
    let path = std::env::join_paths(
        std::iter::once(fixture.path().to_owned()).chain(std::env::split_paths(&prior)),
    )
    .unwrap();
    // SAFETY: this test runs alone in a private Windows test process.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { std::env::set_var("PATH", path) };
    let canonical = image.canonicalize().unwrap();
    assert_eq!(
        crate::workload::resolve_command_path(name).unwrap(),
        canonical
    );
    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.files.insert(canonical);
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };
    let mut grants = Vec::new();
    let child = spawn_sandboxed(
        &Policy::default(),
        None,
        name,
        &["/d".into(), "/c".into(), "exit 23".into()],
        &opts,
        &mut grants,
    )
    .map_err(|e| e.to_string())
    .unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(23));
    assert!(
        grants
            .iter()
            .any(|grant| grant.origin == GrantOrigin::Runtime
                && matches!(
                    grant.subject,
                    GrantSubject::FsPath {
                        access: FsAccess::Execute,
                        ..
                    }
                )
                && grant.state == ControlState::Verified)
    );
}

#[test]
fn access_check_abort_records_each_carved_grant() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let files = ["readable", "denied", "unreached", "written"].map(|name| root.join(name));
    let mut policy = Policy::default();
    let mut scopes = crate::warden::DiscoveryGrants::default();
    for (i, file) in files.iter().enumerate() {
        std::fs::write(file, b"fixture").unwrap();
        if i == 3 {
            // No owner WRITE_DAC deny: the carve ACE write itself succeeds,
            // but the launch-token check either never runs (missing image) or
            // stops at the earlier denial. The grant must remain pending.
            crate::testutil::set_dacl_from_sddl(file, "D:P(A;;FA;;;WD)");
        } else {
            let packages = if i == 1 {
                ""
            } else {
                "(A;;GR;;;AC)(A;;GR;;;S-1-15-2-2)"
            };
            crate::testutil::set_dacl_from_sddl(
                file,
                &format!("D:P(D;;WD;;;OW)(A;;FA;;;WD){packages}"),
            );
        }
        policy.fs.read_only.push(file.to_str().unwrap().into());
        scopes.files.insert(file.clone());
    }
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };
    let cmd = crate::trusted_path::system32_path("cmd.exe").unwrap();
    for (image, expected) in [
        (
            cmd,
            [
                ControlState::Verified,
                ControlState::Failed,
                ControlState::Skipped,
                ControlState::Planned,
            ],
        ),
        (
            root.join("missing.exe"),
            [
                ControlState::Skipped,
                ControlState::Skipped,
                ControlState::Skipped,
                ControlState::Planned,
            ],
        ),
    ] {
        let mut grants = Vec::new();
        assert!(
            spawn_sandboxed(
                &policy,
                Some(&image),
                image.to_str().unwrap(),
                &[],
                &opts,
                &mut grants
            )
            .is_err()
        );
        for (path, expected) in files.iter().zip(expected) {
            let grant = grants.iter().find(|grant| matches!(&grant.subject, GrantSubject::FsPath {path: p, access: FsAccess::Read} if p == path.to_str().unwrap())).unwrap();
            assert_eq!(grant.state, expected, "{grant:?}");
            let reason = grant.reason.as_ref().unwrap();
            match expected {
                ControlState::Skipped => assert!(
                    reason.contains("require the suspended-token access check"),
                    "{reason}"
                ),
                ControlState::Failed => {
                    assert!(reason.contains(path.to_str().unwrap()), "{reason}")
                }
                ControlState::Planned => {
                    assert!(reason.contains("ACL grant written"), "{reason}")
                }
                _ => {}
            }
        }
    }
}

#[test]
fn collapsed_preflight_failure_falls_back_to_scan_time_exact_grants() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let protected = root.join("protected");
    std::fs::create_dir(&protected).unwrap();
    let payload = protected.join("payload.txt");
    std::fs::write(&payload, b"exact fallback").unwrap();
    let python_dll = protected.join("python312.dll");
    std::fs::write(&python_dll, b"native dependency fixture").unwrap();
    crate::testutil::set_dacl_from_sddl(&protected, "D:P(A;OICI;FA;;;WD)");

    let (_pinned, identity) = crate::fspriv::open_dir_pinned(&root).unwrap();
    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.collapsed.insert(root.clone());
    scopes.collapsed_exact.insert(
        root.clone(),
        (
            vec![payload.clone(), python_dll.clone()],
            vec![root.clone(), protected.clone()],
        ),
    );
    scopes.collapsed_identities.insert(root.clone(), identity);
    let mut policy = Policy::default();
    policy
        .fs
        .read_only
        .push(root.to_string_lossy().into_owned());
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };
    let cmd = crate::trusted_path::system32_path("cmd.exe").unwrap();
    let mut grants = Vec::new();
    let child = spawn_sandboxed(
        &policy,
        Some(&cmd),
        cmd.to_str().unwrap(),
        &["/d".into(), "/c".into(), "exit 0".into()],
        &opts,
        &mut grants,
    )
    .map_err(|e| e.to_string())
    .unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(0));

    let recursive = grants
        .iter()
        .find(|grant| {
            matches!(
                &grant.subject,
                GrantSubject::FsPath { path, access: FsAccess::Read }
                    if path == &root.to_string_lossy()
            )
        })
        .expect("collapsed recursive report entry");
    assert_eq!(recursive.state, ControlState::Skipped, "{recursive:?}");
    assert!(
        recursive
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("exact grants")),
        "{recursive:?}"
    );
    for (path, access) in [
        (&payload, FsAccess::Read),
        (&python_dll, FsAccess::Execute),
        (&protected, FsAccess::Traverse),
        (&root, FsAccess::Traverse),
    ] {
        assert!(
            grants.iter().any(|grant| matches!(
                &grant.subject,
                GrantSubject::FsPath { path: p, access: a }
                    if p == &path.to_string_lossy() && *a == access
            ) && grant
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("fallback"))),
            "missing exact fallback report for {}: {grants:?}",
            path.display()
        );
    }
    let dll_fallback = grants
        .iter()
        .find(|grant| {
            matches!(
                &grant.subject,
                GrantSubject::FsPath { path: p, access: FsAccess::Execute }
                    if p == &python_dll.to_string_lossy()
            )
        })
        .expect("python312.dll exact fallback report");
    assert_eq!(
        dll_fallback.state,
        ControlState::Verified,
        "{dll_fallback:?}"
    );
    assert!(
        dll_fallback
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("existing permissions verified")),
        "{dll_fallback:?}"
    );
}

#[test]
fn collapsed_tree_image_still_uses_the_exact_bound_carved_file() {
    let cwd = std::env::current_dir().unwrap();
    let fixture = tempfile::tempdir_in(&cwd).unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let spelled_image = fixture.path().join("server.exe");
    std::fs::write(&spelled_image, b"fixture").unwrap();
    let relative = spelled_image.strip_prefix(&cwd).unwrap().to_path_buf();
    let image = spelled_image.canonicalize().unwrap();
    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.collapsed.insert(root.clone());
    scopes
        .collapsed_exact
        .insert(root, (vec![image.clone()], Vec::new()));
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };
    for program in [relative.as_path(), image.as_path()] {
        let intents = grant_intents(
            &Policy::default(),
            Some(program),
            program.to_str().unwrap(),
            &opts,
        );
        assert!(intents.iter().any(|(grant, apply)| matches!(
            &grant.subject,
            GrantSubject::FsPath {
                access: FsAccess::Execute,
                ..
            }
        ) && matches!(apply, Some(WinApply::CarvedFile(path)) if path == &image)));
    }
}

#[test]
fn collapsed_exact_fallback_refuses_a_replaced_root() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let nested = root.join("nested");
    std::fs::create_dir(&nested).unwrap();
    std::fs::write(nested.join("payload.txt"), b"recursive").unwrap();
    let identity = {
        let (pinned, identity) = crate::fspriv::open_dir_pinned(&root).unwrap();
        drop(pinned);
        identity
    };
    std::fs::remove_dir_all(&root).unwrap();
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(nested.join("payload.txt"), b"replacement").unwrap();

    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.collapsed.insert(root.clone());
    scopes.collapsed_exact.insert(
        root.clone(),
        (vec![nested.join("payload.txt")], vec![root.clone(), nested]),
    );
    scopes.collapsed_identities.insert(root.clone(), identity);
    let mut policy = Policy::default();
    policy
        .fs
        .read_only
        .push(root.to_string_lossy().into_owned());
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };
    let cmd = crate::trusted_path::system32_path("cmd.exe").unwrap();
    let mut grants = Vec::new();
    let err = spawn_sandboxed(
        &policy,
        Some(&cmd),
        cmd.to_str().unwrap(),
        &["/d".into(), "/c".into(), "exit 0".into()],
        &opts,
        &mut grants,
    )
    .err()
    .expect("a replaced collapsed root must not use pathname exact fallback");
    assert!(
        err.to_string().contains("object changed since discovery"),
        "{err}"
    );
}

#[test]
fn collapsed_recursive_grant_is_verified_by_the_suspended_token_check() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    // Pin the fixture's inheritance shape instead of inheriting the host
    // temp tree's: descendants must be auto-inherited for the recursive
    // grant preflight, and a data-drive temp root whose DACL never went
    // through automatic inheritance would otherwise force the exact-grant
    // fallback this test exists to stay off. `WD` does not cover an
    // AppContainer token, so the suspended-token check still proves the
    // propagated container ACE.
    crate::testutil::set_dacl_from_sddl(&root, "D:P(A;OICI;FA;;;WD)");
    let nested = root.join("nested");
    std::fs::create_dir(&nested).unwrap();
    std::fs::write(nested.join("payload.txt"), b"recursive").unwrap();

    let (_pinned, identity) = crate::fspriv::open_dir_pinned(&root).unwrap();
    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.collapsed.insert(root.clone());
    scopes.collapsed_exact.insert(
        root.clone(),
        (vec![nested.join("payload.txt")], vec![root.clone(), nested]),
    );
    scopes.collapsed_identities.insert(root.clone(), identity);
    let mut policy = Policy::default();
    policy
        .fs
        .read_only
        .push(root.to_string_lossy().into_owned());
    let opts = SpawnOptions {
        discovery_grants: Some(scopes),
        ..Default::default()
    };
    let cmd = crate::trusted_path::system32_path("cmd.exe").unwrap();
    let mut grants = Vec::new();
    let child = spawn_sandboxed(
        &policy,
        Some(&cmd),
        cmd.to_str().unwrap(),
        &["/d".into(), "/c".into(), "exit 0".into()],
        &opts,
        &mut grants,
    )
    .map_err(|e| e.to_string())
    .unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(0));
    let recursive = grants
        .iter()
        .find(|grant| {
            matches!(
                &grant.subject,
                GrantSubject::FsPath { path, access: FsAccess::Read }
                    if path == &root.to_string_lossy()
            )
        })
        .expect("collapsed recursive report entry");
    assert_eq!(recursive.state, ControlState::Verified, "{recursive:?}");
    assert!(
        recursive
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("recursive access verified")),
        "{recursive:?}"
    );
}

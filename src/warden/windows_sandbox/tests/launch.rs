//! Launch integration tests for Windows AppContainer sandboxing.

use crate::enforcement::{ControlState, GrantSubject, ProcessGrant};
use crate::error::WardenError;
use crate::policy::{Policy, default_policy};
use crate::warden::SpawnOptions;

use super::super::{WinSpawnError, WinStage, spawn_sandboxed};
use super::require_appcontainer;

pub(super) fn stored_dacl_sddl(path: &std::path::Path) -> String {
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

fn sddl_allow_trustees(sddl: &str) -> std::collections::BTreeSet<String> {
    sddl_allow_aces(sddl)
        .keys()
        .filter_map(|ace| ace.split(';').nth(5).map(str::to_owned))
        .collect()
}

fn sddl_allow_aces(sddl: &str) -> std::collections::BTreeMap<String, usize> {
    let mut aces = std::collections::BTreeMap::new();
    let mut rest = sddl;
    while let Some(start) = rest.find('(') {
        let tail = &rest[start + 1..];
        let Some(end) = tail.find(')') else {
            break;
        };
        let ace = &tail[..end];
        if ace.split(';').next() == Some("A") {
            *aces.entry(ace.to_string()).or_insert(0) += 1;
        }
        rest = &tail[end + 1..];
    }
    aces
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
        &["/d".to_string(), "/c".to_string(), "echo hello".to_string()],
        &SpawnOptions::default(),
        &mut grants,
    )
    .map_err(WinSpawnError::into_warden_error)
    .expect("sandboxed spawn must succeed once the AppContainer probe passed");
    // `cmd /c echo` exits at once; a child that never does must fail the
    // test rather than block it in an unbounded WaitForSingleObject.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let status = loop {
        match child.try_wait().expect("should wait") {
            Some(status) => break status,
            None if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            None => {
                let killed = child.kill();
                panic!(
                    "the sandboxed child did not exit within 10 seconds; kill result: {killed:?}"
                );
            }
        }
    };
    // Process ran successfully inside the sandbox
    assert!(status.success(), "sandboxed child failed: {status}");
}

fn run_write_probe(
    policy: &Policy,
    image: &std::path::Path,
    target: &std::path::Path,
    mode: &str,
) -> (String, Vec<ProcessGrant>, super::super::WindowsChild) {
    use std::io::Read;
    let mut grants = Vec::new();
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
        &mut grants,
    )
    .map_err(WinSpawnError::into_warden_error)
    .expect("spawn write probe");
    drop(child.stdin.take()); // EOF releases the fixture's write attempt.
    enum ProbeOutput {
        Chunk(Vec<u8>),
        Done(std::io::Result<()>),
    }
    let mut stdout = child.stdout.take().expect("probe stdout");
    let (output_tx, output_rx) = std::sync::mpsc::sync_channel(64);
    let output_thread = std::thread::spawn(move || {
        loop {
            let mut chunk = [0u8; 512];
            match stdout.read(&mut chunk) {
                Ok(0) => {
                    let _ = output_tx.send(ProbeOutput::Done(Ok(())));
                    break;
                }
                Ok(len) => {
                    if output_tx
                        .send(ProbeOutput::Chunk(chunk[..len].to_vec()))
                        .is_err()
                    {
                        break;
                    }
                }
                Err(error) => {
                    let _ = output_tx.send(ProbeOutput::Done(Err(error)));
                    break;
                }
            }
        }
    });
    // Stdout collection and process reap share one deadline. A fixture that
    // wedges after writing a partial answer must not leave the test blocked
    // in either a pipe read or WaitForSingleObject.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut response = Vec::new();
    let mut output_done = None;
    let mut status = None;
    let mut killed = false;
    const MAX_CHUNKS_PER_BATCH: usize = 16;
    const MAX_CAPTURED_OUTPUT: usize = 64 * 1024;
    let mut wait_error = None;
    loop {
        for _ in 0..MAX_CHUNKS_PER_BATCH {
            let Ok(event) = output_rx.try_recv() else {
                break;
            };
            match event {
                ProbeOutput::Chunk(chunk) => {
                    let remaining = MAX_CAPTURED_OUTPUT.saturating_sub(response.len());
                    response.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
                }
                ProbeOutput::Done(result) => output_done = Some(result),
            }
        }
        if status.is_none() && wait_error.is_none() {
            match child.try_wait() {
                Ok(Some(done)) => status = Some(done),
                Ok(None) => {}
                Err(error) => {
                    wait_error = Some(error);
                    if !killed {
                        killed = true;
                        let _ = child.kill();
                    }
                }
            }
        }
        if output_done.is_some() && (status.is_some() || wait_error.is_some()) {
            break;
        }
        if std::time::Instant::now() >= deadline {
            if !killed {
                killed = true;
                let _ = child.kill();
            }
            // Killing the child closes its end of the pipe; allow only a short
            // bounded drain inside the same watchdog before reporting partial output.
            if std::time::Instant::now() >= deadline + std::time::Duration::from_secs(2) {
                panic!(
                    "write probe timed out; killed={killed}, status={status:?}, partial stdout={:?}",
                    String::from_utf8_lossy(&response)
                );
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    output_thread
        .join()
        .expect("join write-probe stdout reader");
    if let Some(error) = wait_error {
        panic!(
            "write probe try_wait failed: {error}; partial stdout={:?}",
            String::from_utf8_lossy(&response)
        );
    }
    output_done
        .expect("probe stdout completion")
        .expect("read write result");
    let status = status.expect("wait for write probe");
    let response = String::from_utf8(response).expect("write probe stdout must be UTF-8");
    assert!(
        status.success(),
        "write probe failed: {status}, stdout={response:?}"
    );
    (response, grants, child)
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
    let (response, _, child) = run_write_probe(&policy, &image, &target, "--write-check");
    assert_eq!(response.trim(), "child_write=ok");
    drop(child);
    assert_eq!(std::fs::read(&target).expect("granted write"), b"checked");
    std::fs::remove_file(&target).expect("reset target for the same create attempt");

    let (response, _, child) = run_write_probe(&default_policy(), &image, &target, "--write-check");
    assert_eq!(response.trim(), "child_write=denied:5");
    drop(child);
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
            "/d".to_string(),
            "/v".to_string(),
            "/c".to_string(),
            format!(
                "chcp 65001>nul& echo SENTINEL=!{sentinel_key}!& echo TEMP=!TEMP!& echo TMP=!TMP!"
            ),
        ],
        &opts,
        &mut grants,
    )
    .map_err(WinSpawnError::into_warden_error)
    .expect("sandboxed spawn must succeed once the probe passed");
    drop(child.stdin.take());
    let mut stdout = child.stdout.take().expect("stdout");
    // `cmd /c` should exit immediately, but a regression in environment
    // construction or process creation must not leave this test blocked in
    // an unbounded WaitForSingleObject. Poll with deadlines, kill after the
    // first timeout, and use a second bounded wait for the reap.
    let wait_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let wait_result = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if std::time::Instant::now() < wait_deadline => {
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Ok(None) => {
                let kill_result = child.kill();
                let reap_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                let reap_result = loop {
                    match child.try_wait() {
                        Ok(Some(status)) => break Ok(status),
                        Ok(None) if std::time::Instant::now() < reap_deadline => {
                            std::thread::sleep(std::time::Duration::from_millis(25));
                        }
                        Ok(None) => {
                            break Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "the env probe child did not exit after being killed",
                            ));
                        }
                        Err(e) => break Err(e),
                    }
                };
                panic!(
                    "the env probe child timed out; kill result: {kill_result:?}, reap result: {reap_result:?}"
                );
            }
            Err(e) => break Err(e),
        }
    };
    let status = wait_result.expect("the env probe child must be waitable");
    assert!(
        status.success(),
        "the env probe child must exit successfully before its output is trusted: {status}"
    );
    let (stdout_tx, stdout_rx) = std::sync::mpsc::sync_channel(1);
    let stdout_thread = std::thread::spawn(move || {
        let mut buf = String::new();
        let result = stdout.read_to_string(&mut buf).map(|_| buf);
        let _ = stdout_tx.send(result);
    });
    let buf = match stdout_rx.recv_timeout(std::time::Duration::from_secs(2)) {
        Ok(result) => result.expect(
            "the child's response must be captured — a lost response cannot prove non-inheritance",
        ),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            // A descendant can inherit the stdout writer and keep it open after
            // the leader exits. Terminate the Job, then allow only a bounded
            // final drain instead of blocking this launch path forever.
            child.kill().expect("kill stdout-inheriting env probe job");
            stdout_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("env probe stdout did not close after job termination")
                .expect("read env probe stdout after job termination")
        }
        Err(error) => panic!("env probe stdout reader disconnected: {error}"),
    };
    stdout_thread.join().expect("join env probe stdout reader");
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
    let tmp_s = tmp.to_string_lossy().into_owned();
    let local_app_data = std::env::var("LOCALAPPDATA")
        .expect("LOCALAPPDATA must be present for the AppContainer spawn")
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    let expected_container_tmp = {
        let sandbox = child.sandbox.lock().expect("child sandbox state");
        let sandbox = sandbox.as_ref().expect("child owns its sandbox profile");
        format!(
            "{local_app_data}\\packages\\{}\\ac\\temp",
            sandbox.profile_name.to_ascii_lowercase()
        )
    };
    for key in ["TEMP", "TMP"] {
        let prefix = format!("{key}=");
        let value = buf
            .lines()
            .find_map(|line| line.strip_prefix(&prefix))
            .unwrap_or_else(|| panic!("the env probe must emit a complete {key}= line"));
        let exact_tmp = value.eq_ignore_ascii_case(&tmp_s);
        let normalized = value.replace('/', "\\").to_ascii_lowercase();
        assert!(
            exact_tmp || normalized == expected_container_tmp,
            "child {key} must equal the supplied private tmpdir {tmp_s} or this child's exact AppContainer package temp path {expected_container_tmp}, got {key}={value:?} in {buf:?}"
        );
    }
    // The sandbox still pins `tmp`; its revoke cannot be verified once the
    // directory is gone. Finish this child's own sandbox instead of waiting
    // on the process-wide owner registry: unrelated tests may legitimately
    // have pending or failed owners. The timeout covers only this child.
    let (cleanup, child, fixture) = crate::warden::cleanup_executor::handle()
        .block_on(async {
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                tokio::task::spawn_blocking(move || {
                    let result = child.finish_sandbox();
                    (result, child, fixture)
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

/// Wait for every cleanup owner in this test's isolated process. The
/// machine-wide ACL mutex can make a correct revocation take far longer
/// than the few milliseconds it needs on an idle host, so this barrier is
/// deliberately tied to cleanup completion rather than wall-clock polling.
pub(super) fn wait_for_isolated_cleanup_owners(context: &str) {
    let cleanup = crate::warden::cleanup_executor::handle().block_on(async {
        tokio::time::timeout(
            std::time::Duration::from_secs(120),
            crate::warden::cleanup_executor::wait_for_exit_owners(),
        )
        .await
    });
    match cleanup {
        Ok(Ok(())) => {}
        Ok(Err(error)) => panic!("cleanup owner failed while {context}: {error}"),
        Err(_) => panic!("timed out waiting for cleanup owners while {context}"),
    }
}

/// A granted path is writable inside the container, and dropping the
/// sandbox removes its ACEs. A fresh container without the grant must
/// be denied, and the original DACL must be restored.
/// Phase 1 is the positive control — without it a DACL write that
/// never took effect would pass phase 2 vacuously.
///
/// The probe executable receives each target as its own argv element, so
/// whitespace in TEMP is ordinary data rather than cmd-redirection syntax.
#[test]
fn acl_grant_allows_write_and_drop_restores_denial() {
    if crate::testutil::run_in_isolated_test_process(
        "warden::windows_sandbox::tests::launch::acl_grant_allows_write_and_drop_restores_denial",
    ) {
        return;
    }
    if !require_appcontainer() {
        return;
    }
    let fixture = tempfile::Builder::new()
        .prefix("mcp_writ_acl_")
        .tempdir()
        .expect("fixture tempdir");
    let tmp = fixture.path().to_path_buf();
    std::fs::create_dir_all(&tmp).expect("fixture dir");
    let nested = tmp.join("nested");
    std::fs::create_dir_all(&nested).expect("nested fixture dir");
    let preexisting = nested.join("preexisting.txt");
    std::fs::write(&preexisting, "seeded").expect("seed preexisting file");
    let binaries = tempfile::tempdir().expect("separate probe directory");
    let image = binaries.path().join("write_probe.exe");
    crate::testutil::compile_windows_fixture("hyperv/hyperv_probe_server.rs", &image);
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
    let original_preexisting_sddl = stored_dacl_sddl(&preexisting);

    // Phase 1 — the policy grant makes the fixture dir writable
    // inside the container (proves the ACE was actually written, not
    // merely that the API reported success).
    let probe_granted = tmp.join("granted.txt");
    let granted_root_dacl: String;
    let granted_preexisting_sddl: String;
    {
        let mut policy = default_policy();
        policy
            .fs
            .read_write
            .push(tmp.to_string_lossy().into_owned());
        let (created_response, grants, created_child) =
            run_write_probe(&policy, &image, &probe_granted, "--write-check");
        assert_eq!(created_response.trim(), "child_write=ok");
        let (overwrite_response, _, overwrite_child) =
            run_write_probe(&policy, &image, &preexisting, "--overwrite-check");
        assert_eq!(overwrite_response.trim(), "child_write=ok");
        // Capture the live granted shape before either child owner revokes
        // its profile ACE. The probe targets were independent argv elements,
        // so this phase does not depend on whitespace-free shell syntax.
        granted_root_dacl = dacl_text(&tmp);
        granted_preexisting_sddl = stored_dacl_sddl(&preexisting);
        // The grant must be visible as a verified per-path
        // entry in the apply record.
        assert!(grants.iter().any(|g| {
            matches!(&g.subject, GrantSubject::FsPath { path, .. }
                if path == &tmp.to_string_lossy())
                && g.state == ControlState::Verified
        }));
        created_child
            .finish_sandbox()
            .expect("create probe sandbox cleanup");
        drop(created_child);
        // Exercise the ordinary owner-drop path: the fixture outlives this
        // child while the deferred teardown owner performs revocation.
        drop(overwrite_child);
        let original_trustees = sddl_allow_trustees(&original_preexisting_sddl);
        let granted_trustees = sddl_allow_trustees(&granted_preexisting_sddl);
        let added_during_grant: Vec<String> = granted_trustees
            .difference(&original_trustees)
            .cloned()
            .collect();
        assert!(
            !added_during_grant.is_empty(),
            "the recursive grant must add at least one trustee to the descendant DACL"
        );
        let descendants_clean = || {
            let current = sddl_allow_trustees(&stored_dacl_sddl(&preexisting));
            !added_during_grant
                .iter()
                .any(|trustee| current.contains(trustee))
        };
        // Process isolation makes the process-wide owner registry specific
        // to this fixture. The bounded barrier allows transient machine-wide
        // mutex contention without treating slow cleanup as failed cleanup.
        wait_for_isolated_cleanup_owners("revoking the dropped write probe's grants");
        assert_eq!(
            dacl_text(&tmp),
            original_dacl,
            "dropped child's root ACEs did not disappear with its cleanup owner"
        );
        assert!(
            descendants_clean(),
            "dropped child's descendant ACEs did not disappear with its cleanup owner"
        );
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
        "checked",
        "the recursive grant must reach a pre-existing descendant file"
    );

    // Phase 2 — same spawn without the grant must be denied again:
    // the restored DACL no longer carries the container ACE. A spawn
    // error here cannot prove restore, so it fails the test.
    let probe_restored = tmp.join("restored.txt");
    for (target, mode) in [
        (&probe_restored, "--write-check"),
        (&preexisting, "--overwrite-check"),
    ] {
        let (response, _, child) = run_write_probe(&default_policy(), &image, target, mode);
        assert_eq!(
            response.trim(),
            "child_write=denied:5",
            "restored DACL must deny the write on {}",
            target.display()
        );
        drop(child);
    }
    let leaked = probe_restored.exists();
    let restored_dacl = dacl_text(&tmp);
    let restored_preexisting_sddl = stored_dacl_sddl(&preexisting);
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
        preexisting_after, "checked",
        "DACL restore left a propagated descendant grant behind"
    );
    // The explicit grant is inserted before the first inherited ACE while all
    // pre-existing ACEs keep their relative order. Identify it as the ACE line
    // present during the grant but absent from the original DACL.
    let original_root_lines: std::collections::HashSet<&str> = original_dacl.lines().collect();
    let added_root_lines: Vec<&str> = granted_root_dacl
        .lines()
        .filter(|line| line.contains(":(") && !original_root_lines.contains(line))
        .collect();
    assert!(
        !added_root_lines.is_empty(),
        "granted root DACL must contain added ACE lines"
    );
    let added_positions: Vec<usize> = added_root_lines
        .iter()
        .map(|line| granted_root_dacl.find(line).expect("added ACE position"))
        .collect();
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
        for added_pos in added_positions {
            assert!(
                added_pos < first_inherited_pos,
                "explicit sandbox ACEs must precede inherited ACEs: {granted_root_dacl}"
            );
        }
    }

    // Windows inheritance propagation may canonicalize the order of inherited
    // ACEs on descendants. Exact descendant text equality is therefore too
    // strong; the security-relevant proof is that every ACE line added during
    // the first sandbox's grant is absent after that sandbox is dropped. This
    // cannot be satisfied by denial for the second launch's fresh profile SID.
    let original_trustees = sddl_allow_trustees(&original_preexisting_sddl);
    let granted_trustees = sddl_allow_trustees(&granted_preexisting_sddl);
    let added_trustees: Vec<String> = granted_trustees
        .difference(&original_trustees)
        .cloned()
        .collect();
    assert!(
        !added_trustees.is_empty(),
        "the granted-phase descendant DACL must show newly propagated ACEs: {granted_preexisting_sddl}"
    );
    let restored_trustees = sddl_allow_trustees(&restored_preexisting_sddl);
    for trustee in added_trustees {
        assert!(
            !restored_trustees.contains(&trustee),
            "an allow ACE for granted trustee {trustee} survived drop: {restored_preexisting_sddl}"
        );
    }
    assert_eq!(
        sddl_allow_aces(&restored_preexisting_sddl),
        sddl_allow_aces(&original_preexisting_sddl),
        "drop must restore the descendant's complete allow-ACE multiset, including access masks: original={original_preexisting_sddl} restored={restored_preexisting_sddl}"
    );
    wait_for_isolated_cleanup_owners("finishing the denial probes' sandbox profiles");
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
        &["/d".to_string(), "/c".to_string(), "exit /b 7".to_string()],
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
        &["/d".to_string(), "/q".to_string()],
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

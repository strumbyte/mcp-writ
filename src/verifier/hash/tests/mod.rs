use super::pin::open_pinned;
use super::*;
use std::path::PathBuf;

fn make_test_dir(label: &str) -> PathBuf {
    let id = std::process::id();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = crate::testutil::real_temp_base().join(format!("mcp_writ_hash_{label}_{id}_{ts}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_hash_file_empty() {
    let dir = make_test_dir("empty");
    let path = dir.join("empty.bin");
    std::fs::write(&path, b"").unwrap();

    let hash = hash_file(&path).unwrap();
    // SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    assert_eq!(
        hash,
        "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_hash_file_known_input() {
    let dir = make_test_dir("known");
    let path = dir.join("abc.txt");
    std::fs::write(&path, b"abc").unwrap();

    let hash = hash_file(&path).unwrap();
    // SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    assert_eq!(
        hash,
        "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_hash_file_larger_than_buffer() {
    let dir = make_test_dir("large");
    let path = dir.join("large.bin");
    // Create a file larger than the 8KB buffer
    let data = vec![0xABu8; 32768]; // 32KB
    std::fs::write(&path, &data).unwrap();

    let hash = hash_file(&path).unwrap();
    assert!(hash.starts_with("sha256:"));
    assert_eq!(hash.len(), 7 + 64); // "sha256:" + 64 hex chars

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_hash_file_nonexistent() {
    let result = hash_file(Path::new("/nonexistent/path/file.bin"));
    assert!(result.is_err());
}

#[test]
fn test_hash_file_format() {
    let dir = make_test_dir("format");
    let path = dir.join("test.txt");
    std::fs::write(&path, b"test data").unwrap();

    let hash = hash_file(&path).unwrap();
    assert!(hash.starts_with("sha256:"));
    let hex_part = &hash[7..];
    assert_eq!(hex_part.len(), 64);
    assert!(hex_part.chars().all(|c| c.is_ascii_hexdigit()));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_verify_hash_match() {
    let dir = make_test_dir("verify_match");
    let path = dir.join("abc.txt");
    std::fs::write(&path, b"abc").unwrap();

    let expected = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    assert!(verify_hash(&path, expected).unwrap());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_verify_hash_mismatch() {
    let dir = make_test_dir("verify_mismatch");
    let path = dir.join("abc.txt");
    std::fs::write(&path, b"abc").unwrap();

    let wrong = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
    assert!(!verify_hash(&path, wrong).unwrap());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_verify_hash_file_not_found() {
    let result = verify_hash(
        Path::new("/nonexistent"),
        "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    );
    assert!(result.is_err());
}

#[test]
fn test_hash_file_deterministic() {
    let dir = make_test_dir("deterministic");
    let path = dir.join("data.bin");
    std::fs::write(&path, b"deterministic test content").unwrap();

    let hash1 = hash_file(&path).unwrap();
    let hash2 = hash_file(&path).unwrap();
    assert_eq!(hash1, hash2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_hash_target_as_str() {
    assert_eq!(HashTarget::Binary.as_str(), "binary");
    assert_eq!(HashTarget::Lockfile.as_str(), "lockfile");
    assert_eq!(HashTarget::Entrypoint.as_str(), "entrypoint");
    assert_eq!(HashTarget::DockerManifest.as_str(), "docker-manifest");
}

#[test]
fn test_hash_target_display() {
    assert_eq!(format!("{}", HashTarget::Binary), "binary");
    assert_eq!(format!("{}", HashTarget::Lockfile), "lockfile");
}

#[test]
fn test_verify_error_display_mismatch() {
    let err = VerifyError::Mismatch {
        hash_type: HashType::Binary,
        target: "/bin/server".to_string(),
        expected: "sha256:aaa".to_string(),
        actual: "sha256:bbb".to_string(),
    };
    let msg = err.to_string();
    assert!(msg.contains("binary-hash"));
    assert!(msg.contains("/bin/server"));
    assert!(msg.contains("sha256:aaa"));
    assert!(msg.contains("sha256:bbb"));
}

#[test]
fn test_verify_error_display_file_error() {
    let err = VerifyError::FileError {
        hash_type: HashType::Lockfile,
        target: "package-lock.json".to_string(),
        error: io::Error::new(io::ErrorKind::NotFound, "not found"),
    };
    let msg = err.to_string();
    assert!(msg.contains("lockfile-hash"));
    assert!(msg.contains("package-lock.json"));
}

#[test]
fn test_spawn_pin_accepts_stable_path() {
    let dir = make_test_dir("pin_ok");
    let exe = dir.join("server.bin");
    std::fs::write(&exe, b"verified bytes").unwrap();

    let exe_file = open_pinned(&exe).unwrap();
    let pin = SpawnPin::for_test(exe_file);
    assert!(pin.verify_spawn_path(&exe).is_ok());

    drop(pin);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A pathname retargeted to a different object while the pin is
/// held must fail the final identity check — the swap-detection
/// half of the hash-to-exec guard. On Windows the held share mode
/// blocks the rename outright, so this exercises Unix semantics.
#[cfg(unix)]
#[test]
fn test_spawn_pin_detects_renamed_swap() {
    let dir = make_test_dir("pin_swap");
    let exe = dir.join("server.bin");
    std::fs::write(&exe, b"good").unwrap();

    let exe_file = open_pinned(&exe).unwrap();
    let pin = SpawnPin::for_test(exe_file);
    std::fs::rename(&exe, dir.join("original.bin")).unwrap();
    std::fs::write(&exe, b"evil").unwrap();

    assert!(
        pin.verify_spawn_path(&exe).is_err(),
        "a pathname swapped to a different object must fail"
    );

    drop(pin);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Renaming the parent directory away and recreating it swaps every
/// path beneath it at once — even when the replacement leaf is a
/// byte-for-byte copy, the pathname now resolves to a different
/// object, so the pin's identity re-check must fail. The scan report
/// called out parent-directory replacement as a distinct swap shape;
/// the detection primitive is the same full-path re-resolution, but
/// the geometry is its own test. Windows cannot perform this swap
/// against a pinned tree at all (the held share mode blocks the
/// parent rename), so this exercises Unix semantics.
#[cfg(unix)]
#[test]
fn test_spawn_pin_detects_parent_directory_replacement() {
    let dir = make_test_dir("pin_parent_swap");
    let sub = dir.join("sub");
    std::fs::create_dir(&sub).unwrap();
    let exe = sub.join("server.bin");
    std::fs::write(&exe, b"good").unwrap();

    let exe_file = open_pinned(&exe).unwrap();
    let pin = SpawnPin::for_test(exe_file);
    std::fs::rename(&sub, dir.join("sub-original")).unwrap();
    std::fs::create_dir(&sub).unwrap();
    // Verbatim bytes in the replacement tree: content equality must
    // not satisfy the pin — the object identity differs.
    std::fs::write(&exe, b"good").unwrap();

    assert!(
        pin.verify_spawn_path(&exe).is_err(),
        "a parent-directory replacement must fail the identity check"
    );

    drop(pin);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A held fd does not block writers on Unix — a rewrite through
/// the same inode leaves device+inode intact, so the recorded
/// metadata stamp is what catches the swapped bytes.
#[cfg(unix)]
#[test]
fn test_spawn_pin_detects_in_place_rewrite() {
    let dir = make_test_dir("pin_rewrite");
    let exe = dir.join("server.bin");
    std::fs::write(&exe, b"good").unwrap();

    let exe_file = open_pinned(&exe).unwrap();
    let pin = SpawnPin::for_test(exe_file);
    // Truncate-and-rewrite keeps the inode — only the stamp differs.
    std::fs::write(&exe, b"evil").unwrap();

    assert!(
        pin.verify_spawn_path(&exe).is_err(),
        "an in-place rewrite of the pinned object must fail"
    );

    drop(pin);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The fd-exec plan snapshots the pinned bytes into an immutable object
/// and re-hashes the snapshot — a rewrite between pin creation and the
/// plan must fail closed rather than exec the new bytes.
#[cfg(unix)]
#[test]
fn test_fd_exec_plan_snapshot_binds_verified_bytes() {
    let dir = make_test_dir("pin_snap");
    let exe = dir.join("server.bin");
    std::fs::write(&exe, b"good").unwrap();

    let exe_file = open_pinned(&exe).unwrap();
    let pin = SpawnPin::for_test(exe_file);
    let argv = vec!["server".to_string()];
    let plan = pin.fd_exec_plan(&argv, &exe).unwrap();
    // The exec target spells the snapshot whose bytes equal the
    // verified content — prove it by hashing through the plan's path.
    use std::io::{Read, Seek};
    let mut staged = String::new();
    let mut staged_file = std::fs::File::open(plan.exe_path()).unwrap();
    // Rewind before reading: `/dev/fd/N` has dup semantics — an open
    // shares the snapshot's file description, which the digest pass
    // left at EOF. Both live spellings (Linux `/proc/self/fd/N`
    // re-open, macOS staged path) open a fresh description, so the
    // seek is a harmless no-op there; it stays because a shared-offset
    // spelling silently reads "" without it.
    staged_file.seek(std::io::SeekFrom::Start(0)).unwrap();
    staged_file.read_to_string(&mut staged).unwrap();
    assert_eq!(staged, "good");
    drop(plan);
    let _ = std::fs::remove_dir_all(&dir);

    // Mutate the pinned object after pin creation: the snapshot's
    // re-hash must fail the plan rather than bind the new bytes.
    let dir = make_test_dir("pin_snap_race");
    let exe = dir.join("server.bin");
    std::fs::write(&exe, b"good").unwrap();
    let exe_file = open_pinned(&exe).unwrap();
    let pin = SpawnPin::for_test(exe_file);
    std::fs::write(&exe, b"evil").unwrap();
    assert!(
        pin.fd_exec_plan(&argv, &exe).is_err(),
        "post-pin mutation must fail the snapshot digest check"
    );
    drop(pin);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
fn write_executable(path: &std::path::Path, body: &[u8]) {
    use std::os::unix::fs::PermissionsExt;

    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(unix)]
fn assert_shebang_exec_refused(err: VerifyError) {
    match err {
        VerifyError::UnboundWorkload { reason, .. } => {
            assert!(reason.contains("#!"), "{reason}");
            assert!(reason.contains("interpreter"), "{reason}");
        }
        other => panic!("expected UnboundWorkload for a shebang executable, got {other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn test_fd_exec_plan_rejects_shebang_executable_bytes() {
    for body in [
        &b"#!/usr/bin/env helper\nprint(1)\n"[..],
        &b"#!/tmp/attacker-interpreter\nprint(1)\n"[..],
    ] {
        let dir = make_test_dir("pin_shebang_exec");
        let exe = dir.join("server");
        write_executable(&exe, body);

        let pin = SpawnPin::for_test(open_pinned(&exe).unwrap());
        let argv = vec![exe.to_string_lossy().into_owned()];
        let err = match pin.fd_exec_plan(&argv, &exe) {
            Err(err) => err,
            Ok(_) => panic!("a shebang executable snapshot must refuse"),
        };
        assert_shebang_exec_refused(err);

        drop(pin);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn test_stale_native_route_rejects_shebang_replacement_at_snapshot() {
    let dir = make_test_dir("pin_shebang_toctou");
    let exe = dir.join("server");
    write_executable(&exe, b"native decoy");
    let resolution = crate::workload::resolve_launch(&exe.to_string_lossy(), true).unwrap();
    assert!(crate::workload::same_file(&resolution.exe, &exe));

    std::fs::rename(&exe, dir.join("decoy")).unwrap();
    write_executable(&exe, b"#!/usr/bin/env helper\nprint(1)\n");
    let entries = vec![HashEntry {
        server_name: "s".to_string(),
        hash_type: HashType::Binary,
        hash_value: hash_file(&exe).unwrap(),
        target: exe.to_string_lossy().into_owned(),
        approved: None,
    }];
    let argv = resolution.into_argv(&[exe.to_string_lossy().into_owned()]);
    let logger = AuditLogger::to_tracing();
    let mut verified = VerifiedWorkload::new();
    verified
        .verify_server_hashes("s", &entries, &logger)
        .unwrap();
    bind_launched_workload(
        &argv,
        &resolution.exe,
        &entries,
        &logger,
        Some(&mut verified),
    )
    .unwrap();
    let pin = reverify_immediately_before_spawn(
        &argv,
        &resolution.exe,
        &entries,
        &logger,
        Some(&mut verified),
    )
    .unwrap();

    let err = match pin.fd_exec_plan(&argv, &resolution.exe) {
        Err(err) => err,
        Ok(_) => panic!("the stale native route must not snapshot-exec a shebang"),
    };
    assert_shebang_exec_refused(err);

    drop(pin);
    let _ = logger.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn test_shebang_interpreter_entrypoint_policy_still_plans_exec() {
    const NAME: &str =
        "verifier::hash::tests::test_shebang_interpreter_entrypoint_policy_still_plans_exec";
    if crate::testutil::run_in_isolated_test_process_with_env(
        NAME,
        &[(
            "MCP_WRIT_ALLOW_REPLACEABLE_PATHS",
            std::ffi::OsStr::new("1"),
        )],
    ) {
        return;
    }
    let dir = make_test_dir("pin_shebang_correct");
    let interpreter = dir.join("python3");
    let script = dir.join("server.py");
    write_executable(&interpreter, b"interpreter bytes");
    write_executable(
        &script,
        format!("#!{}\nprint(1)\n", interpreter.display()).as_bytes(),
    );

    let resolution = crate::workload::resolve_launch(&script.to_string_lossy(), true).unwrap();
    assert!(crate::workload::same_file(&resolution.exe, &interpreter));
    let entries = binary_and_entrypoint_entries(&interpreter, &script);
    let argv = resolution.into_argv(&[script.to_string_lossy().into_owned()]);
    let logger = AuditLogger::to_tracing();
    let mut verified = VerifiedWorkload::new();
    verified
        .verify_server_hashes("s", &entries, &logger)
        .unwrap();
    bind_launched_workload(
        &argv,
        &resolution.exe,
        &entries,
        &logger,
        Some(&mut verified),
    )
    .unwrap();
    let pin = reverify_immediately_before_spawn(
        &argv,
        &resolution.exe,
        &entries,
        &logger,
        Some(&mut verified),
    )
    .unwrap();
    let plan = pin.fd_exec_plan(&argv, &resolution.exe).unwrap();
    assert_eq!(plan.entrypoint_exec_mode(), Some("path"));

    drop(plan);
    drop(pin);
    let _ = logger.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// A payload-bound entrypoint launches by its *real path* — never an
/// fd or staged spelling — because the interpreter opens, realpaths,
/// and resolves imports relative to that name. The exe still gets the
/// snapshot spelling, and the payload argv position is re-spelled to
/// the resolved path the pin verified.
#[cfg(unix)]
#[test]
fn test_fd_exec_plan_entrypoint_launches_by_real_path() {
    let dir = make_test_dir("pin_entrypath");
    let exe = dir.join("interp.bin");
    let script = dir.join("server.mjs");
    std::fs::write(&exe, b"interp bytes").unwrap();
    std::fs::write(&script, b"import './tools.mjs'\n").unwrap();

    let exe_file = open_pinned(&exe).unwrap();
    let entry_file = open_pinned(&script).unwrap();
    let pin = SpawnPin::for_test_with_entry(exe_file, entry_file, script.clone());
    let argv = vec!["node".to_string(), script.to_string_lossy().into_owned()];
    let plan = pin.fd_exec_plan(&argv, &exe).unwrap();

    // The exe still rides the snapshot spelling — memfd fd on Linux,
    // owner-only staged path elsewhere — never the workload pathname.
    assert_ne!(
        plan.exe_path(),
        exe.as_path(),
        "the exe must keep its snapshot exec spelling"
    );
    assert_eq!(
        plan.exe_exec_mode(),
        if cfg!(target_os = "linux") {
            "fd"
        } else {
            "staged"
        }
    );
    assert_eq!(plan.entrypoint_exec_mode(), Some("path"));

    // The payload arg is re-spelled to the resolved real path — an
    // interpreter-readable spelling with its real directory intact.
    let rewritten = plan.exec_argv(&argv);
    assert_eq!(rewritten[0], "node");
    assert_eq!(rewritten[1], script.display().to_string());
    assert!(
        !rewritten[1].starts_with("/proc/self/fd") && !rewritten[1].starts_with("/dev/fd"),
        "the entrypoint must not be spelled through an fd path: {:?}",
        rewritten[1]
    );

    drop(plan);
    drop(pin);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The real-path spelling still stands behind the pin's last check: a
/// payload script swapped or rewritten after pin creation fails the
/// launch the same way the exe check does.
#[cfg(unix)]
#[test]
fn test_spawn_pin_entrypoint_swap_fails() {
    let dir = make_test_dir("pin_entryswap");
    let exe = dir.join("interp.bin");
    let script = dir.join("server.mjs");
    std::fs::write(&exe, b"interp bytes").unwrap();
    std::fs::write(&script, b"entry").unwrap();

    let exe_file = open_pinned(&exe).unwrap();
    let entry_file = open_pinned(&script).unwrap();
    let pin = SpawnPin::for_test_with_entry(exe_file, entry_file, script.clone());
    assert!(pin.verify_spawn_path(&exe).is_ok());

    // A rename retargeting the entry path — caught by the held-object
    // identity check on the entrypoint half.
    std::fs::rename(&script, dir.join("original.mjs")).unwrap();
    std::fs::write(&script, b"evil").unwrap();
    assert!(
        pin.verify_spawn_path(&exe).is_err(),
        "a swapped payload path must fail the last check"
    );
    drop(pin);
    let _ = std::fs::remove_dir_all(&dir);

    // An in-place rewrite keeps the inode — the stamp catches it.
    let dir = make_test_dir("pin_entryrewrite");
    let exe = dir.join("interp.bin");
    let script = dir.join("server.mjs");
    std::fs::write(&exe, b"interp bytes").unwrap();
    std::fs::write(&script, b"entry").unwrap();
    let pin = SpawnPin::for_test_with_entry(
        open_pinned(&exe).unwrap(),
        open_pinned(&script).unwrap(),
        script.clone(),
    );
    std::fs::write(&script, b"evil").unwrap();
    assert!(
        pin.verify_spawn_path(&exe).is_err(),
        "an in-place rewrite of the payload must fail the last check"
    );
    drop(pin);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The re-verifier resolves the argv payload spelling (`.`
/// components included), then re-spells argv with the *clean*
/// normalized path — an argv of `./server.py` must not surface in the
/// child as `/cwd/./server.py`. `..` is deliberately not collapsed:
/// a lexical pop could name a different object across symlinks.
#[cfg(unix)]
#[tokio::test]
async fn test_reverify_respells_normalized_entrypoint_path() {
    if crate::testutil::run_in_isolated_test_process(
        "verifier::hash::tests::test_reverify_respells_normalized_entrypoint_path",
    ) {
        return;
    }
    // Safety: isolated test process; the downgrade is deliberate so this
    // test exercises argv respelling rather than the immutability gate.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::set_var("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1");
    }
    let dir = make_test_dir("pin_norm");
    let exe = dir.join("python3");
    let script = dir.join("server.py");
    std::fs::write(&exe, b"interp bytes").unwrap();
    std::fs::write(&script, b"entry").unwrap();

    let entries = vec![
        HashEntry {
            server_name: "s".to_string(),
            hash_type: HashType::Binary,
            hash_value: hash_file(&exe).unwrap(),
            target: exe.to_string_lossy().into_owned(),
            approved: None,
        },
        HashEntry {
            server_name: "s".to_string(),
            hash_type: HashType::Entrypoint,
            hash_value: hash_file(&script).unwrap(),
            target: script.to_string_lossy().into_owned(),
            approved: None,
        },
    ];
    let spelled = format!("{}/./server.py", dir.display());
    let argv = vec!["python3".to_string(), spelled];
    let logger = AuditLogger::to_tracing();
    let pin = reverify_immediately_before_spawn(&argv, &exe, &entries, &logger, None).unwrap();
    let plan = pin.fd_exec_plan(&argv, &exe).unwrap();
    let rewritten = plan.exec_argv(&argv);
    assert_eq!(rewritten[1], script.display().to_string());
    drop(plan);
    drop(pin);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The re-verifier holds the interpreter's *spelled* payload path —
/// not only its canonicalized target — to the trusted-source gate:
/// a fully trusted script reached through a shared-writable ancestor
/// is refused, because the child's open after spawn would re-resolve
/// the retargetable spelling. A link under a write-restricted
/// directory cannot be swapped by a lower-trust principal and stays
/// acceptable.
#[cfg(unix)]
#[tokio::test]
async fn test_reverify_rejects_payload_spelled_through_shared_dir() {
    // The refusal premise is environmental: an inherited
    // `MCP_WRIT_ALLOW_REPLACEABLE_PATHS` downgrade would turn the
    // expected rejections into acceptances, so the body runs in an
    // isolated process with the variable stripped rather than racing
    // the shared test process's environment.
    if crate::testutil::run_in_isolated_test_process(
        "verifier::hash::tests::test_reverify_rejects_payload_spelled_through_shared_dir",
    ) {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let dir = make_test_dir("pin_shared_spell");
    // Restrictive fixture modes keep the trusted-source gate the
    // only variable under test — a permissive process umask must not
    // make the directory or script group-writable.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let exe = dir.join("python3");
    let script = dir.join("server.py");
    std::fs::write(&exe, b"interp bytes").unwrap();
    std::fs::write(&script, b"entry").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o644)).unwrap();
    let shared = dir.join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
    let link = shared.join("link.py");
    std::os::unix::fs::symlink(&script, &link).unwrap();

    let entries = vec![
        HashEntry {
            server_name: "s".to_string(),
            hash_type: HashType::Binary,
            hash_value: hash_file(&exe).unwrap(),
            target: exe.to_string_lossy().into_owned(),
            approved: None,
        },
        HashEntry {
            server_name: "s".to_string(),
            hash_type: HashType::Entrypoint,
            hash_value: hash_file(&script).unwrap(),
            target: script.to_string_lossy().into_owned(),
            approved: None,
        },
    ];
    let logger = AuditLogger::to_tracing();
    let argv = vec!["python3".to_string(), link.to_string_lossy().into_owned()];
    assert!(
        reverify_immediately_before_spawn(&argv, &exe, &entries, &logger, None).is_err(),
        "a payload spelling through a replaceable ancestor must refuse"
    );

    // A write-restricted parent is no longer sufficient by itself on a
    // native launch: the private test root is still owned by the same
    // uid admitted workloads run under, so the spelling remains inside
    // their replacement domain and must be refused; the namespaced copy
    // mount does not lift that contract.
    let private_link = dir.join("private_link.py");
    std::os::unix::fs::symlink(&script, &private_link).unwrap();
    let argv = vec![
        "python3".to_string(),
        private_link.to_string_lossy().into_owned(),
    ];
    assert!(
        reverify_immediately_before_spawn(&argv, &exe, &entries, &logger, None).is_err(),
        "a user-controlled replacement chain must refuse even when its parent is not shared"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
fn binary_and_entrypoint_entries(
    exe: &std::path::Path,
    script: &std::path::Path,
) -> Vec<HashEntry> {
    vec![
        HashEntry {
            server_name: "s".to_string(),
            hash_type: HashType::Binary,
            hash_value: hash_file(exe).unwrap(),
            target: exe.to_string_lossy().into_owned(),
            approved: None,
        },
        HashEntry {
            server_name: "s".to_string(),
            hash_type: HashType::Entrypoint,
            hash_value: hash_file(script).unwrap(),
            target: script.to_string_lossy().into_owned(),
            approved: None,
        },
    ]
}

/// Native Unix user ownership is inside the workload's own control
/// domain: even a mode-0644 script in an otherwise private user tree
/// cannot prove immutability against another admitted workload sharing
/// that uid, so the pin must fail closed.
#[cfg(unix)]
#[tokio::test]
async fn test_native_reverify_rejects_user_owned_entrypoint() {
    // Same isolation premise as the shared-dir spelling test: the
    // refusal must hold with the replaceable-paths downgrade stripped
    // from the environment, not merely in shells that never set it.
    if crate::testutil::run_in_isolated_test_process(
        "verifier::hash::tests::test_native_reverify_rejects_user_owned_entrypoint",
    ) {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let dir = make_test_dir("pin_user_owned");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let exe = dir.join("python3");
    let script = dir.join("server.py");
    std::fs::write(&exe, b"interp bytes").unwrap();
    std::fs::write(&script, b"entry").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o644)).unwrap();
    let entries = binary_and_entrypoint_entries(&exe, &script);
    let argv = vec!["python3".to_string(), script.to_string_lossy().into_owned()];
    let logger = AuditLogger::to_tracing();
    let err = match reverify_immediately_before_spawn(&argv, &exe, &entries, &logger, None) {
        Err(err) => err,
        Ok(_) => panic!("a user-owned entrypoint must be rejected on a native Unix launch"),
    };
    let text = err.to_string();
    if crate::fspriv::running_as_root() {
        assert!(text.contains("uid 0"), "{text}");
    } else {
        assert!(
            text.contains("cannot prove that no admitted workload can replace"),
            "{text}"
        );
        assert!(text.contains("instead of root"), "{text}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Regression coverage for the namespaced rename race: there is no
/// handoff flag a caller can use to exempt a user-owned script from the
/// immutability gate. The in-namespace copy mount is defense in depth
/// only because host-side renames move the dentry a bind mount follows.
#[cfg(unix)]
#[tokio::test]
async fn test_user_owned_entrypoint_has_no_namespaced_exception() {
    if crate::testutil::run_in_isolated_test_process(
        "verifier::hash::tests::test_user_owned_entrypoint_has_no_namespaced_exception",
    ) {
        return;
    }
    let dir = make_test_dir("pin_handoff_user");
    let exe = dir.join("python3");
    let script = dir.join("server.py");
    std::fs::write(&exe, b"interp bytes").unwrap();
    std::fs::write(&script, b"entry").unwrap();
    let entries = binary_and_entrypoint_entries(&exe, &script);
    let argv = vec!["python3".to_string(), script.to_string_lossy().into_owned()];
    let logger = AuditLogger::to_tracing();
    let err = match reverify_immediately_before_spawn(&argv, &exe, &entries, &logger, None) {
        Err(err) => err,
        Ok(_) => panic!("a user-owned entrypoint must remain rejected on every Unix route"),
    };
    assert!(
        err.to_string()
            .contains("cannot prove that no admitted workload can replace")
            || err.to_string().contains("uid 0"),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Fixture-selection evidence for the root-controlled acceptance test,
/// written independently of the verifier under test: ownership and
/// mode bits read straight out of `lstat`/`stat`. Selecting through
/// `require_root_controlled_file` would let a verifier regression
/// silently empty the fixture set and read as a pass — with
/// independent evidence the same regression fails the test loudly.
/// Stricter than the production contract in one place (canonical
/// chains are expected to carry no symlinks at all), which is safe for
/// selection: a fixture passing here must be accepted by a correct
/// verifier.
#[cfg(unix)]
fn independently_root_controlled(path: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    let Ok(resolved) = std::fs::canonicalize(path) else {
        return false;
    };
    let Ok(leaf) = std::fs::metadata(&resolved) else {
        return false;
    };
    if !leaf.is_file() || leaf.uid() != 0 || leaf.mode() & 0o022 != 0 {
        return false;
    }
    selection_chain_ok(&resolved, true) && selection_chain_ok(path, false)
}

/// The chain half of the fixture-selection evidence: mirrors the
/// production replacement-chain contract — root ownership, mode bits,
/// macOS extended-ACL write/control grants, and *intermediate symlink
/// target chains* — read straight out of `lstat`/`readlink` plus the
/// low-level ACL primitive rather than the verifier under test. The
/// ancestors-only walk this replaces could select a fixture whose
/// root-owned link resolves into user-writable ancestry, which a
/// correct verifier must refuse — the positive test would then read
/// red on a healthy verifier, or worse, pass against one missing its
/// target-chain walk. Selection-side strictness stays safe: anything
/// passing here is inside the contract a correct verifier accepts.
#[cfg(unix)]
fn selection_chain_ok(start: &std::path::Path, canonical: bool) -> bool {
    use std::os::unix::fs::MetadataExt;

    let mut visited = std::collections::HashSet::new();
    let mut pending = vec![(start.components().collect::<std::path::PathBuf>(), 0u32)];
    while let Some((current, depth)) = pending.pop() {
        if depth > 40 || current.as_os_str().is_empty() || !visited.insert(current.clone()) {
            if depth > 40 {
                return false;
            }
            continue;
        }
        let Ok(md) = std::fs::symlink_metadata(&current) else {
            return false;
        };
        if md.uid() != 0 {
            return false;
        }
        // The macOS extended-ACL evidence uses the same leaf primitive
        // the contract composes — the circularity the test must avoid
        // is selecting through the *verifier* (the chain walk and its
        // composition), not the primitive that reads one object's ACL.
        // An unreadable ACL disqualifies rather than reasons further.
        #[cfg(target_os = "macos")]
        let acl_blocks = crate::fspriv::path_acl_grants_nonroot_write(&current).unwrap_or(true);
        if md.file_type().is_symlink() {
            // Spelled chains carry links (`/bin/sh` → `dash` on
            // Debian); a link in the *canonical* chain is impossible by
            // construction — treat it as disqualifying rather than
            // reason about it. The link target's chain is walked with
            // the same contract the verifier would apply: ownership,
            // modes, and ACLs along the resolution, not just at the
            // link object itself.
            if canonical {
                return false;
            }
            #[cfg(target_os = "macos")]
            if acl_blocks {
                return false;
            }
            let Ok(target) = std::fs::read_link(&current) else {
                return false;
            };
            let resolved = if target.is_absolute() {
                target
            } else {
                match current.parent() {
                    Some(base) if !base.as_os_str().is_empty() => base.join(&target),
                    _ => target,
                }
            };
            pending.push((resolved.components().collect(), depth + 1));
        } else {
            let mode = md.mode() & 0o1777;
            if mode & 0o022 != 0 && !(md.is_dir() && mode & 0o1000 != 0) {
                return false;
            }
            #[cfg(target_os = "macos")]
            if acl_blocks {
                return false;
            }
        }
        if let Some(parent) = current.parent() {
            pending.push((parent.to_path_buf(), depth));
        }
    }
    true
}

/// Positive native control where the host provides a root-controlled
/// executable object: the leaf and its resolved/spelled replacement
/// chains are outside every non-root workload's control. This test is
/// necessarily skipped when the suite itself runs as uid 0 — the new
/// contract refuses native root launches because root workloads can
/// replace even root-owned files — and on rare systems without a
/// suitable root-owned `/bin` object.
#[cfg(unix)]
#[tokio::test]
async fn test_native_reverify_accepts_root_controlled_entrypoint_when_unprivileged() {
    // The acceptance must be the verifier's own decision: an inherited
    // replaceable-paths downgrade would accept even a broken chain, so
    // the body runs with the variable stripped.
    if crate::testutil::run_in_isolated_test_process(
        "verifier::hash::tests::test_native_reverify_accepts_root_controlled_entrypoint_when_unprivileged",
    ) {
        return;
    }
    if crate::fspriv::running_as_root() {
        crate::testutil::skip_unless_required(
            "the suite runs as uid 0, and native root launches are refused by contract",
        );
        return;
    }
    let script = ["/bin/sh", "/usr/bin/env", "/bin/echo"]
        .iter()
        .map(PathBuf::from)
        .find(|path| path.is_file() && independently_root_controlled(path));
    let Some(script) = script else {
        crate::testutil::skip_unless_required(
            "no root-controlled fixture among /bin/sh, /usr/bin/env, /bin/echo on this host",
        );
        return;
    };
    let dir = make_test_dir("pin_root_controlled");
    let exe = dir.join("python3");
    std::fs::write(&exe, b"interp bytes").unwrap();
    let entries = binary_and_entrypoint_entries(&exe, &script);
    let argv = vec!["python3".to_string(), script.to_string_lossy().into_owned()];
    let logger = AuditLogger::to_tracing();
    reverify_immediately_before_spawn(&argv, &exe, &entries, &logger, None)
        .expect("a root-controlled entrypoint chain is immutable to non-root workloads");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The argv-spelling contrast for the native gate: the *same*
/// root-controlled target object must pass when the argv spelling
/// reaches it directly, and refuse when reached through a
/// user-controlled link. The refusal-only fixtures cannot separate
/// "spawn evaluates the argv spelling's replacement chain" from
/// "spawn rejects user-owned targets wholesale" — only the paired
/// acceptance of the identical bytes through the clean spelling
/// isolates the spelling check itself.
#[cfg(unix)]
#[tokio::test]
async fn test_native_reverify_distinguishes_argv_spelling() {
    if crate::testutil::run_in_isolated_test_process(
        "verifier::hash::tests::test_native_reverify_distinguishes_argv_spelling",
    ) {
        return;
    }
    if crate::fspriv::running_as_root() {
        crate::testutil::skip_unless_required(
            "the suite runs as uid 0, and native root launches are refused by contract",
        );
        return;
    }
    let script = ["/bin/sh", "/usr/bin/env", "/bin/echo"]
        .iter()
        .map(PathBuf::from)
        .find(|path| path.is_file() && independently_root_controlled(path));
    let Some(script) = script else {
        crate::testutil::skip_unless_required(
            "no root-controlled fixture among /bin/sh, /usr/bin/env, /bin/echo on this host",
        );
        return;
    };
    let dir = make_test_dir("pin_argv_spell");
    let exe = dir.join("python3");
    std::fs::write(&exe, b"interp bytes").unwrap();
    let entries = binary_and_entrypoint_entries(&exe, &script);
    let logger = AuditLogger::to_tracing();

    // Positive control: the clean spelling of the root-controlled
    // object must be accepted — without it the refusal below says
    // nothing about which path the verifier examined.
    let argv_direct = vec!["python3".to_string(), script.to_string_lossy().into_owned()];
    reverify_immediately_before_spawn(&argv_direct, &exe, &entries, &logger, None)
        .expect("the directly spelled root-controlled target must be accepted");

    // The identical target object reached through a user-controlled
    // spelling: the resolved chain is the same root-controlled chain
    // the direct case just passed, so a refusal here can only come
    // from evaluating the argv spelling itself.
    let link = dir.join("spelled.py");
    std::os::unix::fs::symlink(&script, &link).unwrap();
    let argv_linked = vec!["python3".to_string(), link.to_string_lossy().into_owned()];
    assert!(
        reverify_immediately_before_spawn(&argv_linked, &exe, &entries, &logger, None).is_err(),
        "the same target reached through a user-controlled spelling must refuse"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The workload-uid parameter — not the verifier process's own euid —
/// is what the entrypoint immutability gate reads. The ebpf launch
/// demotes a root invoker to the invoking user before exec, so a
/// privileged verifier must not judge immutability against uid 0.
/// This fixture drives `for_workload` with explicit uids from an
/// unprivileged process: uid 0 must refuse even though the process
/// itself is not root, and the launcher's own uid must accept — the
/// pair proving the parameter wires the decision.
#[cfg(unix)]
#[tokio::test]
async fn test_native_reverify_for_workload_uid_reads_workload_uid() {
    if crate::testutil::run_in_isolated_test_process(
        "verifier::hash::tests::test_native_reverify_for_workload_uid_reads_workload_uid",
    ) {
        return;
    }
    if crate::fspriv::running_as_root() {
        crate::testutil::skip_unless_required(
            "the suite runs as uid 0, so the unprivileged positive control cannot run",
        );
        return;
    }
    let script = ["/bin/sh", "/usr/bin/env", "/bin/echo"]
        .iter()
        .map(PathBuf::from)
        .find(|path| path.is_file() && independently_root_controlled(path));
    let Some(script) = script else {
        crate::testutil::skip_unless_required(
            "no root-controlled fixture among /bin/sh, /usr/bin/env, /bin/echo on this host",
        );
        return;
    };
    let dir = make_test_dir("pin_workload_uid");
    let exe = dir.join("python3");
    std::fs::write(&exe, b"interp bytes").unwrap();
    let entries = binary_and_entrypoint_entries(&exe, &script);
    let argv = vec!["python3".to_string(), script.to_string_lossy().into_owned()];
    let logger = AuditLogger::to_tracing();

    // A workload that will exec as uid 0 must be refused — the process
    // running this test is unprivileged, so the refusal can only come
    // from the workload uid parameter.
    let err =
        reverify_immediately_before_spawn_for_workload(&argv, &exe, &entries, &logger, None, 0);
    assert!(
        err.is_err(),
        "a workload exec'ing as uid 0 must be refused even from an unprivileged verifier"
    );

    // Positive control with the launcher's own uid — same fixture,
    // same process — must accept, isolating the uid as the decision
    // input rather than any ambient property of the launch.
    let euid = crate::fspriv::launcher_uid();
    reverify_immediately_before_spawn_for_workload(&argv, &exe, &entries, &logger, None, euid)
        .expect("a workload exec'ing as the launcher uid must pass the root-controlled fixture");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Linux namespaced handoff: a payload-bound plan carries a CLOEXEC
/// dup of the pinned entrypoint — `entrypoint_bind_pin` names the
/// descriptor, the resolved path init mounts the verified copy over,
/// and the digest init re-checks the bytes against, so the mount
/// anchors the pinned content rather than whatever the path happens
/// to name inside the namespace.
#[cfg(target_os = "linux")]
#[test]
fn test_fd_exec_plan_entrypoint_bind_pin_names_verified_object() {
    use std::os::unix::fs::MetadataExt;

    let dir = make_test_dir("pin_entrybind");
    let exe = dir.join("interp.bin");
    let script = dir.join("server.mjs");
    std::fs::write(&exe, b"interp bytes").unwrap();
    std::fs::write(&script, b"entry").unwrap();

    let pin = SpawnPin::for_test_with_entry(
        open_pinned(&exe).unwrap(),
        open_pinned(&script).unwrap(),
        script.clone(),
    );
    let argv = vec!["node".to_string(), script.to_string_lossy().into_owned()];
    let plan = pin.fd_exec_plan(&argv, &exe).unwrap();

    let Some((fd, target, sha)) = plan.entrypoint_bind_pin() else {
        panic!("a payload-bound pin must carry the namespaced bind-mount fd");
    };
    assert!(fd > 2);
    assert_eq!(target, script.as_path());
    // The digest the init re-check enforces is the script's content
    // hash — the same gate the parent's verify applied.
    assert_eq!(sha, hash_bytes(b"entry"));
    // The dup names the same object as the script — the property the
    // staged-copy mount relies on.
    let held = std::fs::metadata(format!("/proc/self/fd/{fd}")).unwrap();
    let named = std::fs::metadata(&script).unwrap();
    assert_eq!(held.dev(), named.dev());
    assert_eq!(held.ino(), named.ino());
    // It is *not* in the exe uncloak list — other launch routes must
    // not inherit a descriptor they never asked for.
    assert!(!plan.uncloak_fds().contains(&fd));

    drop(plan);
    drop(pin);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An exe-only pin has no entrypoint to bind-mount — the handoff
/// stays absent.
#[cfg(target_os = "linux")]
#[test]
fn test_fd_exec_plan_exe_only_has_no_bind_pin() {
    let dir = make_test_dir("pin_nobind");
    let exe = dir.join("server.bin");
    std::fs::write(&exe, b"verified bytes").unwrap();

    let pin = SpawnPin::for_test(open_pinned(&exe).unwrap());
    let argv = vec!["server".to_string()];
    let plan = pin.fd_exec_plan(&argv, &exe).unwrap();
    assert!(plan.entrypoint_bind_pin().is_none());
    drop(plan);
    drop(pin);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The Windows entrypoint argv keeps the script's real path — the pin
/// (session-held share mode) is the guarantee, not a staged copy.
#[cfg(windows)]
#[test]
fn test_entrypoint_exec_argv_respells_real_path() {
    let dir = make_test_dir("pin_entrywin");
    let exe = dir.join("interp.exe");
    let script = dir.join("server.mjs");
    std::fs::write(&exe, b"interp bytes").unwrap();
    std::fs::write(&script, b"entry").unwrap();

    let pin = SpawnPin::for_test_with_entry(
        open_pinned(&exe).unwrap(),
        open_pinned(&script).unwrap(),
        script.clone(),
    );
    let argv = vec!["node".to_string(), script.to_string_lossy().into_owned()];
    let rewritten = pin.entrypoint_exec_argv(&argv, &exe).unwrap();
    assert_eq!(rewritten[1], script.display().to_string());
    drop(pin);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A cwd-joined payload path keeps no `\\?\` prefix — the argv
/// re-spelling hands the interpreter an ordinary spelling it can
/// realpath and resolve imports against.
#[cfg(windows)]
#[test]
fn test_simplify_verbatim_strips_prefix() {
    use super::pin::simplify_verbatim;
    assert_eq!(
        simplify_verbatim(PathBuf::from(r"\\?\C:\work\server.mjs")),
        PathBuf::from(r"C:\work\server.mjs")
    );
    assert_eq!(
        simplify_verbatim(PathBuf::from(r"\\?\UNC\srv\share\server.mjs")),
        PathBuf::from(r"\\srv\share\server.mjs")
    );
    // Ordinary spellings pass through untouched.
    assert_eq!(
        simplify_verbatim(PathBuf::from(r"C:\work\server.mjs")),
        PathBuf::from(r"C:\work\server.mjs")
    );
}

/// Windows pins carry no write/delete share: while the handle is
/// held the OS itself refuses the rename a swap needs.
#[cfg(windows)]
#[test]
fn test_spawn_pin_blocks_rename_while_held() {
    let dir = make_test_dir("pin_locked");
    let exe = dir.join("server.bin");
    std::fs::write(&exe, b"good").unwrap();

    let exe_file = open_pinned(&exe).unwrap();
    let pin = SpawnPin::for_test(exe_file);
    assert!(std::fs::rename(&exe, dir.join("moved.bin")).is_err());
    assert!(pin.verify_spawn_path(&exe).is_ok());

    drop(pin);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_hash_open_file_matches_path_hash() {
    let dir = make_test_dir("open_hash");
    let path = dir.join("f.bin");
    std::fs::write(&path, b"same bytes").unwrap();
    let mut file = open_pinned(&path).unwrap();
    assert_eq!(
        hash_open_file(&mut file).unwrap(),
        hash_file(&path).unwrap()
    );
    drop(file);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The verified-workload pipeline: verify mints a held pin per
/// launch-identity target, and bind plus reverify prove those pins by
/// held-object identity and stamp — the pathname re-reads are gone,
/// while the spawn pin keeps the same shape and the same checks.
#[tokio::test]
async fn test_verified_workload_carries_pins_across_stages() {
    if crate::testutil::run_in_isolated_test_process(
        "verifier::hash::tests::test_verified_workload_carries_pins_across_stages",
    ) {
        return;
    }
    // Safety: isolated test process; the downgrade is deliberate because
    // this pipeline test is not measuring the immutability gate.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::set_var("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1");
    }
    let dir = make_test_dir("wl_carry");
    let exe = dir.join("python3");
    let script = dir.join("server.py");
    std::fs::write(&exe, b"interp bytes").unwrap();
    std::fs::write(&script, b"entry").unwrap();

    let entries = vec![
        HashEntry {
            server_name: "s".to_string(),
            hash_type: HashType::Binary,
            hash_value: hash_file(&exe).unwrap(),
            target: exe.to_string_lossy().into_owned(),
            approved: None,
        },
        HashEntry {
            server_name: "s".to_string(),
            hash_type: HashType::Entrypoint,
            hash_value: hash_file(&script).unwrap(),
            target: script.to_string_lossy().into_owned(),
            approved: None,
        },
    ];
    let argv = vec!["python3".to_string(), script.to_string_lossy().into_owned()];
    let logger = AuditLogger::to_tracing();
    let mut verified = VerifiedWorkload::new();
    verified
        .verify_server_hashes("s", &entries, &logger)
        .expect("verify mints the held pins");
    bind_launched_workload(&argv, &exe, &entries, &logger, Some(&mut verified))
        .expect("bind proves the held pins fresh");
    // The pin-pipeline focus is not the trusted-source gate; this test
    // therefore runs under the explicit replaceable-paths downgrade.
    let pin =
        reverify_immediately_before_spawn(&argv, &exe, &entries, &logger, Some(&mut verified))
            .expect("reverify consumes the pins into the spawn pin");
    assert!(pin.verify_spawn_path(&exe).is_ok());

    drop(pin);
    let _ = logger.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// A workload pin fails closed when the object changes after verify:
/// the same-inode rewrite moves the held handle's stamp, and the
/// re-hash that the stamp summons decides the mismatch — the stamp
/// detects, it does not substitute for the digest.
#[cfg(unix)]
#[tokio::test]
async fn test_verified_workload_tamper_between_stages_fails() {
    let dir = make_test_dir("wl_tamper");
    let exe = dir.join("server.bin");
    std::fs::write(&exe, b"good").unwrap();
    let entries = vec![HashEntry {
        server_name: "s".to_string(),
        hash_type: HashType::Binary,
        hash_value: hash_file(&exe).unwrap(),
        target: exe.to_string_lossy().into_owned(),
        approved: None,
    }];
    let argv = vec![exe.to_string_lossy().into_owned()];
    let logger = AuditLogger::to_tracing();
    let mut verified = VerifiedWorkload::new();
    verified
        .verify_server_hashes("s", &entries, &logger)
        .unwrap();

    std::fs::write(&exe, b"evil").unwrap();
    assert!(
        bind_launched_workload(&argv, &exe, &entries, &logger, Some(&mut verified)).is_err(),
        "a post-verify rewrite must fail the bind's freshness proof"
    );

    let _ = logger.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// The stamp shortcut refuses a stamp whose recorded ctime sits inside
/// the filesystem's timestamp-granularity window — a same-tick rewrite
/// could merge into it — and trusts one provably older.
#[cfg(unix)]
#[test]
fn test_stamp_timestamp_window_gate() {
    use super::pin::FileStamp;
    use std::time::{SystemTime, UNIX_EPOCH};

    let now = SystemTime::now();
    let secs = now.duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    let stamp = FileStamp {
        size: 4,
        mtime: secs,
        mtime_nsec: 0,
        ctime: secs,
        ctime_nsec: 0,
        recorded: now,
        ctime_kernel_owned: true,
    };
    // ctime at the record instant — a write in the same tick would be
    // indistinguishable, so the stamp cannot stand for content.
    assert!(!stamp.outside_timestamp_window());
    // ctime an hour behind the record — any later write lands in a
    // strictly newer tick, so the stamp stands.
    let old = FileStamp {
        ctime: secs - 3600,
        ..stamp
    };
    assert!(old.outside_timestamp_window());
    // The same old ctime without the clock guarantee — a filesystem
    // whose ctime can be restored (fuse/network/vfat-class) never gets
    // the digest check skipped.
    let untrusted_clock = FileStamp {
        ctime_kernel_owned: false,
        ..old
    };
    assert!(!untrusted_clock.outside_timestamp_window());
    // A ctime *after* the recorded wall clock (clock skew or a fs that
    // reports future times) also fails closed to the re-hash path.
    let future = FileStamp {
        ctime: secs + 3600,
        ..stamp
    };
    assert!(!future.outside_timestamp_window());
}

/// The fs-type gate: kernel-managed filesystems own their ctime;
/// fuse/network/unknown magics do not — the guarantee is denied unless
/// positively identified.
#[cfg(target_os = "linux")]
#[test]
fn test_ftype_owns_ctime() {
    use super::pin::ftype_owns_ctime;
    // ext4 / tmpfs / overlayfs own their clock — the stamp may stand.
    assert!(ftype_owns_ctime(0xEF53));
    assert!(ftype_owns_ctime(0x0102_1994));
    assert!(ftype_owns_ctime(0x794C_7630));
    // FUSE, NFS, 9P and anything unidentified do not — re-hash instead.
    assert!(!ftype_owns_ctime(0x6573_5546));
    assert!(!ftype_owns_ctime(0x6969));
    assert!(!ftype_owns_ctime(0x0102_1997));
    assert!(!ftype_owns_ctime(0));
    assert!(!ftype_owns_ctime(-1));
}

/// A pathname retargeted to a different object between verify and bind
/// re-pins on the object now named and re-hashes it — the pathname-read
/// judgment the held pin replaces, still fail-closed on new bytes.
#[cfg(unix)]
#[tokio::test]
async fn test_verified_workload_retargeted_path_fails() {
    let dir = make_test_dir("wl_retarget");
    let exe = dir.join("server.bin");
    std::fs::write(&exe, b"good").unwrap();
    let entries = vec![HashEntry {
        server_name: "s".to_string(),
        hash_type: HashType::Binary,
        hash_value: hash_file(&exe).unwrap(),
        target: exe.to_string_lossy().into_owned(),
        approved: None,
    }];
    let argv = vec![exe.to_string_lossy().into_owned()];
    let logger = AuditLogger::to_tracing();
    let mut verified = VerifiedWorkload::new();
    verified
        .verify_server_hashes("s", &entries, &logger)
        .unwrap();

    std::fs::rename(&exe, dir.join("original.bin")).unwrap();
    std::fs::write(&exe, b"evil").unwrap();
    assert!(
        bind_launched_workload(&argv, &exe, &entries, &logger, Some(&mut verified)).is_err(),
        "a retargeted path must re-hash into a mismatch"
    );

    let _ = logger.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// A retarget whose new object carries identical bytes re-anchors the
/// pin — the same digest proves the same bytes, and the launch's
/// freshness chain continues on the object now named.
#[cfg(unix)]
#[tokio::test]
async fn test_verified_workload_retarget_same_bytes_reanchors() {
    let dir = make_test_dir("wl_reanchor");
    let exe = dir.join("server.bin");
    std::fs::write(&exe, b"good").unwrap();
    let entries = vec![HashEntry {
        server_name: "s".to_string(),
        hash_type: HashType::Binary,
        hash_value: hash_file(&exe).unwrap(),
        target: exe.to_string_lossy().into_owned(),
        approved: None,
    }];
    let argv = vec![exe.to_string_lossy().into_owned()];
    let logger = AuditLogger::to_tracing();
    let mut verified = VerifiedWorkload::new();
    verified
        .verify_server_hashes("s", &entries, &logger)
        .unwrap();

    std::fs::rename(&exe, dir.join("original.bin")).unwrap();
    std::fs::write(&exe, b"good").unwrap();
    bind_launched_workload(&argv, &exe, &entries, &logger, Some(&mut verified))
        .expect("identical bytes re-anchor the pin");
    let pin =
        reverify_immediately_before_spawn(&argv, &exe, &entries, &logger, Some(&mut verified))
            .expect("reverify keeps the re-anchored pin");
    assert!(pin.verify_spawn_path(&exe).is_ok());

    drop(pin);
    let _ = logger.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// The pinless callers keep the historical pathname re-hash — a
/// rewrite between the entry hash and bind is still caught by the
/// second read rather than a held object.
#[cfg(unix)]
#[tokio::test]
async fn test_pinless_bind_still_detects_rewrites() {
    let dir = make_test_dir("pinless_tamper");
    let exe = dir.join("server.bin");
    std::fs::write(&exe, b"good").unwrap();
    let entries = vec![HashEntry {
        server_name: "s".to_string(),
        hash_type: HashType::Binary,
        hash_value: hash_file(&exe).unwrap(),
        target: exe.to_string_lossy().into_owned(),
        approved: None,
    }];
    let argv = vec![exe.to_string_lossy().into_owned()];
    let logger = AuditLogger::to_tracing();

    std::fs::write(&exe, b"evil").unwrap();
    assert!(
        bind_launched_workload(&argv, &exe, &entries, &logger, None).is_err(),
        "the pinless bind's pathname re-read must still catch a rewrite"
    );

    let _ = logger.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

mod integration_tests;

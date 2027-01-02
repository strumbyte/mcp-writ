//! Container artifact, runner, and build-context helper tests.

use super::*;
use std::fs;

fn make_temp_dir(label: &str) -> PathBuf {
    // nosemgrep: rust.lang.security.temp-dir.temp-dir
    let dir = std::env::temp_dir().join(format!(
        "mcp_writ_common_test_{label}_{}",
        crate::fspriv::unique_suffix()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Pin the exact effective policy a `copy_policy` test is about to export.
/// The fixtures are user-owned even under a write-restricted root, so the
/// host-side export provenance gate would correctly refuse them without an
/// operator approval digest.
fn approve_policy_for_target(path: &Path, target: &crate::execution::ExecutionTarget) {
    let policy = crate::policy::loader::load_policy_for_target(path, target)
        .unwrap()
        .bind_to_server(None)
        .unwrap();
    let digest = crate::policy::authority::document_hash_for_approval(&policy).unwrap();
    // Safety: every caller runs in an isolated test process, so no
    // sibling test can observe this process-environment mutation.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::set_var(crate::policy::authority::POLICY_APPROVAL_SHA256_ENV, digest);
    }
}

// -- inspect_error_is_absent -------------------------------------------------

/// Engine-specific "the inspected reference does not exist" answers
/// confirm removal — the only inspect outcomes allowed to.
#[test]
fn test_inspect_error_absent_engine_not_found() {
    // docker: object inspect + image inspect answers
    assert!(inspect_error_is_absent("Error: No such object: 4f2c"));
    assert!(inspect_error_is_absent(
        "Error response from daemon: No such image: img:latest"
    ));
    assert!(inspect_error_is_absent("Error: No such container: abc"));
    // podman
    assert!(inspect_error_is_absent("Error: no such container \"abc\""));
    assert!(inspect_error_is_absent("Error: no such image \"img\""));
    assert!(inspect_error_is_absent("Error: image not known"));
    // buildah
    assert!(inspect_error_is_absent(
        "error locating item named \"img\": image not known"
    ));
    // wslc
    assert!(inspect_error_is_absent("WSLC_E_CONTAINER_NOT_FOUND"));
    assert!(inspect_error_is_absent("WSLC_E_IMAGE_NOT_FOUND"));
    // apple container
    assert!(inspect_error_is_absent("Error: container not found: abc"));
}

/// Broad or unrelated failures must never be read as "gone" — a
/// removal confirmed off these would claim teardown that never
/// happened.
#[test]
fn test_inspect_error_absent_rejects_generic_failures() {
    for text in [
        // missing executable / shell-level spawn failure
        "sh: 1: docker: not found",
        "docker: no such file or directory",
        "executable file not found in $PATH",
        // daemon / socket connection failures
        "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?",
        "error during connect: open //./pipe/docker_engine: The system cannot find the file specified.",
        // dns / network
        "dial tcp: lookup registry: host not known",
        // permissions
        "Got permission denied while trying to connect",
        // generic non-zero without a not-found fact
        "",
        "Error: unknown flag: --inspect",
        "Error: invalid reference format",
    ] {
        assert!(
            !inspect_error_is_absent(text),
            "must not classify as absent: {text:?}"
        );
    }
}

// -- BuildContext ----------------------------------------------------------

#[test]
fn test_build_context_creates_dir() {
    let ctx = BuildContext::new("test_create").unwrap();
    assert!(ctx.dir().exists());
    ctx.cleanup();
}

#[test]
fn test_build_context_write_dockerfile() {
    let ctx = BuildContext::new("test_df").unwrap();
    let content = "FROM alpine:3.19\nRUN echo hello\n";
    let path = ctx.write_dockerfile(content).unwrap();
    assert!(path.exists());
    assert_eq!(fs::read_to_string(&path).unwrap(), content);
    ctx.cleanup();
}

/// A [`BoundRunner`] over a test file — format checks are
/// irrelevant to the staging contract being tested.
fn bound_runner_for_test(path: &Path) -> BoundRunner {
    let artifact = BoundArtifact::bind(path, "runner binary").unwrap();
    let analysis = analyze_runner_bytes(path, &artifact.bytes).unwrap();
    BoundRunner { artifact, analysis }
}

#[test]
fn test_build_context_copy_runner() {
    let tmp = make_temp_dir("copy_runner");
    let runner = tmp.join("fake-runner");
    fs::write(&runner, "binary data").unwrap();
    let runner = bound_runner_for_test(&runner);

    let ctx = BuildContext::new("test_cp_runner").unwrap();
    #[cfg(windows)]
    crate::fspriv::permit_replaceable_path(&ctx.dir().join("mcp-secure-runner"));
    ctx.copy_runner(&runner, "mcp-secure-runner").unwrap();
    assert!(ctx.dir().join("mcp-secure-runner").exists());

    ctx.cleanup();
    let _ = fs::remove_dir_all(&tmp);
}

// -- BoundArtifact ------------------------------------------------------

/// F65: bytes are bound at validation — swapping the source path's
/// object afterwards cannot change what staging writes.
#[test]
fn test_bound_artifact_stages_validated_bytes_after_swap() {
    let tmp = make_temp_dir("bound_swap");
    let source = tmp.join("runner");
    fs::write(&source, b"validated bytes").unwrap();
    let bound = BoundArtifact::bind(&source, "runner binary").unwrap();
    assert_eq!(bound.digest, sha256_hex(b"validated bytes"));

    // The classic F65 race: the source is replaced between
    // validation and staging.
    fs::write(&source, b"substituted bytes").unwrap();
    let dst = tmp.join("staged").join("runner");
    #[cfg(windows)]
    crate::fspriv::permit_replaceable_path(&dst);
    bound.stage_to(&dst, true).unwrap();
    assert_eq!(fs::read(&dst).unwrap(), b"validated bytes");

    let _ = fs::remove_dir_all(&tmp);
}

/// F65: a link at the source name is refused at bind time — the
/// target's bytes must never be read into the staged copy.
#[cfg(unix)]
#[test]
fn test_bound_artifact_refuses_symlink_source() {
    let tmp = make_temp_dir("bound_link");
    let secret = tmp.join("secret");
    fs::write(&secret, b"do not stage").unwrap();
    let link = tmp.join("runner");
    std::os::unix::fs::symlink(&secret, &link).unwrap();

    let err = BoundArtifact::bind(&link, "runner binary").unwrap_err();
    assert!(
        err.to_string().contains("link or non-regular"),
        "expected link refusal, got: {err}"
    );

    let _ = fs::remove_dir_all(&tmp);
}

/// F65: the staged digest is re-verified — an unreadable staged
/// copy fails closed rather than reaching the build context.
#[test]
fn test_bound_artifact_stage_into_missing_parent_ok() {
    let tmp = make_temp_dir("bound_stage");
    let bound = BoundArtifact::from_bytes(tmp.join("runner"), b"payload".to_vec());
    let dst = tmp.join("deep").join("nested").join("runner");
    #[cfg(windows)]
    crate::fspriv::permit_replaceable_path(&dst);
    bound.stage_to(&dst, false).unwrap();
    assert_eq!(fs::read(&dst).unwrap(), b"payload");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        bound.stage_to(&dst, true).unwrap();
        assert_eq!(
            fs::metadata(&dst).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }
    let _ = fs::remove_dir_all(&tmp);
}

// -- stage_crt_dlls -------------------------------------------------------

/// Explicit `--crt-dll` bytes bind at resolve time: swapping the
/// file afterwards cannot desync the staged copy.
#[test]
fn test_stage_crt_dlls_binds_explicit_bytes() {
    let tmp = make_temp_dir("crt_bind");
    let dll = tmp.join("vcruntime140.dll");
    fs::write(&dll, synthetic_pe_bytes()).unwrap();
    let analysis = RunnerAnalysis {
        format: RunnerFormat::Pe {
            arch: TargetArch::X86_64,
            redist_dlls: vec!["vcruntime140.dll".to_string()],
        },
        caps: None,
    };
    let staged = stage_crt_dlls(
        &crate::container::guest_layout::WINDOWS,
        &analysis,
        &TargetArch::X86_64,
        std::slice::from_ref(&dll),
    )
    .unwrap();
    assert_eq!(staged.len(), 1);
    assert_eq!(staged[0].file_name(), "vcruntime140.dll");
    assert_eq!(staged[0].bytes[..], synthetic_pe_bytes()[..]);

    // The F65 race — a swapped source still stages the validated bytes.
    fs::write(&dll, b"substituted").unwrap();
    let dst = tmp.join("out.dll");
    #[cfg(windows)]
    crate::fspriv::permit_replaceable_path(&dst);
    staged[0].stage_to(&dst, false).unwrap();
    assert_eq!(fs::read(&dst).unwrap(), synthetic_pe_bytes());
    let _ = fs::remove_dir_all(&tmp);
}

/// A non-PE or wrong-arch DLL is refused — a script or foreign
/// binary must never reach the build context under a CRT name.
#[test]
fn test_stage_crt_dlls_refuses_invalid_explicit() {
    let tmp = make_temp_dir("crt_bad");
    let analysis = RunnerAnalysis {
        format: RunnerFormat::Pe {
            arch: TargetArch::X86_64,
            redist_dlls: vec!["vcruntime140.dll".to_string()],
        },
        caps: None,
    };
    for (label, bytes, arch, expect) in [
        (
            "non-pe",
            b"MZ-nope".to_vec(),
            TargetArch::X86_64,
            "not a parseable PE",
        ),
        (
            "wrong-arch",
            synthetic_pe_bytes(),
            TargetArch::Aarch64,
            "targets x86_64",
        ),
    ] {
        let dll = tmp.join(format!("{label}.dll"));
        fs::write(&dll, &bytes).unwrap();
        // Rename to the required basename for the explicit match.
        let named = tmp.join("vcruntime140.dll");
        fs::rename(&dll, &named).unwrap();
        let err = stage_crt_dlls(
            &crate::container::guest_layout::WINDOWS,
            &analysis,
            &arch,
            std::slice::from_ref(&named),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains(expect),
            "{label}: expected '{expect}', got {err}"
        );
        fs::remove_file(&named).unwrap();
    }
    let _ = fs::remove_dir_all(&tmp);
}

/// F65: an explicit CRT path that is a link is refused outright —
/// the secret it could point at is never staged.
#[cfg(unix)]
#[test]
fn test_stage_crt_dlls_refuses_symlink() {
    let tmp = make_temp_dir("crt_link");
    let secret = tmp.join("secret.dll");
    fs::write(&secret, synthetic_pe_bytes()).unwrap();
    let link = tmp.join("vcruntime140.dll");
    std::os::unix::fs::symlink(&secret, &link).unwrap();
    let analysis = RunnerAnalysis {
        format: RunnerFormat::Pe {
            arch: TargetArch::X86_64,
            redist_dlls: vec!["vcruntime140.dll".to_string()],
        },
        caps: None,
    };
    let err = stage_crt_dlls(
        &crate::container::guest_layout::WINDOWS,
        &analysis,
        &TargetArch::X86_64,
        &[link],
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("link or non-regular"),
        "expected link refusal, got: {err}"
    );
    let _ = fs::remove_dir_all(&tmp);
}

/// F78-shaped: a configured digest pin authenticates the bound
/// bytes; a forged file with matching markers but different bytes
/// is refused when the pin names the release digest.
#[test]
fn test_digest_pin_enforces_env() {
    let _env = crate::warden::lock_process_env();
    let tmp = make_temp_dir("pin_env");
    let genuine = tmp.join("runner");
    fs::write(&genuine, b"genuine").unwrap();
    let bound = BoundArtifact::bind(&genuine, "runner binary").unwrap();
    const PIN: &str = "MCP_WRIT_TEST_PIN";

    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::set_var(PIN, sha256_hex(b"genuine"));
    }
    check_digest_pin(&bound, PIN).unwrap();

    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::set_var(PIN, "a".repeat(64));
    }
    let err = check_digest_pin(&bound, PIN).unwrap_err();
    assert!(err.to_string().contains("does not match"), "got: {err}");

    // A malformed pin fails closed too — never silently skipped.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::set_var(PIN, "not-hex");
    }
    assert!(check_digest_pin(&bound, PIN).is_err());
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::remove_var(PIN);
    }
    check_digest_pin(&bound, PIN).unwrap();

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn test_build_context_copy_policy() {
    if crate::testutil::run_in_isolated_test_process(
        "container::common::tests::test_build_context_copy_policy",
    ) {
        return;
    }
    // `copy_policy` loads and binds the source — the trusted-source
    // gate applies, so the fixture must sit under a write-
    // restricted root, not shared %TEMP%.
    let Some(tmp) = crate::testutil::restricted_tempdir() else {
        crate::testutil::skip_unless_required("no write-restricted root for policy fixture");
        return;
    };
    let policy = tmp.path().join("test.kdl");
    fs::write(&policy, "policy version=1").unwrap();

    let target = crate::execution::ExecutionTarget::linux_container(None, None);
    approve_policy_for_target(&policy, &target);
    let ctx = BuildContext::new("test_cp_policy").unwrap();
    ctx.copy_policy(&policy, &target).unwrap();
    assert!(ctx.dir().join("policy.kdl").exists());

    ctx.cleanup();
}

#[test]
fn a_policy_of_several_processes_needs_a_runner_for_them() {
    if crate::testutil::run_in_isolated_test_process(
        "container::common::tests::a_policy_of_several_processes_needs_a_runner_for_them",
    ) {
        return;
    }
    let Some(tmp) = crate::testutil::restricted_tempdir() else {
        crate::testutil::skip_unless_required("no write-restricted root for policy fixture");
        return;
    };
    let policy = tmp.path().join("test.kdl");
    fs::write(
        &policy,
        r#"policy version=4
server "s" {
    workers "split" control="a"
    tool "a" { filesystem { allow "/srv/a" } }
    tool "b" { filesystem { allow "/srv/b" } }
}
"#,
    )
    .unwrap();
    let target = crate::execution::ExecutionTarget::linux_container(None, None);
    approve_policy_for_target(&policy, &target);
    let ctx = BuildContext::new("workers").unwrap();
    let copy = |caps: Option<&str>| {
        let caps = caps.map(|cap| crate::guest_report::RunnerCaps {
            version: "0.5.0".to_string(),
            capabilities: vec![cap.to_string()],
        });
        ctx.copy_policy_for_server(&policy, None, &target, caps.as_ref())
    };
    for old in [None, Some("guest-report-1")] {
        let err = copy(old).unwrap_err().to_string();
        assert!(err.contains("workers-1"), "{err}");
    }
    copy(Some("workers-1")).unwrap();

    let text = fs::read_to_string(&policy).unwrap();
    let text = text.replace(
        "tool \"b\" { ",
        "tool \"b\" { network { allow host=\"example.com\" port=443 }; ",
    );
    fs::write(&policy, text).unwrap();
    approve_policy_for_target(&policy, &target);
    let err = copy(Some("workers-1")).unwrap_err().to_string();
    assert!(err.contains("destinations-1"), "{err}");
}

#[test]
fn test_build_context_copy_file() {
    let tmp = make_temp_dir("copy_file");
    let src_file = tmp.join("app.js");
    fs::write(&src_file, "console.log('hello')").unwrap();

    let ctx = BuildContext::new("test_cp_file").unwrap();
    assert_eq!(
        ctx.copy_file(&src_file, "app.js").unwrap(),
        CopyOutcome::Copied
    );
    assert!(ctx.dir().join("app.js").exists());

    ctx.cleanup();
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn test_build_context_copy_dir() {
    let tmp = make_temp_dir("copy_dir");
    let src_dir = tmp.join("src");
    fs::create_dir_all(src_dir.join("sub")).unwrap();
    fs::write(src_dir.join("main.py"), "print('hi')").unwrap();
    fs::write(src_dir.join("sub/helper.py"), "pass").unwrap();

    let ctx = BuildContext::new("test_cp_dir").unwrap();
    assert_eq!(ctx.copy_file(&src_dir, "src").unwrap(), CopyOutcome::Copied);
    assert!(ctx.dir().join("src/main.py").exists());
    assert!(ctx.dir().join("src/sub/helper.py").exists());

    ctx.cleanup();
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn test_build_context_cleanup_removes_dir() {
    let ctx = BuildContext::new("test_cleanup").unwrap();
    let dir = ctx.dir().to_path_buf();
    assert!(dir.exists());
    ctx.cleanup();
    assert!(!dir.exists());
}

// -- analyze_runner_binary -------------------------------------------------

// Minimal ELF64 (little-endian, x86-64) that goblin::elf::Elf::parse accepts.
// With `interp`, one PT_INTERP program header is appended at e_phoff = 64,
// which is how a dynamically linked ELF declares its interpreter.
fn elf64_bytes(interp: Option<&[u8]>) -> Vec<u8> {
    let mut buf = Vec::new();
    // e_ident: magic, ELFCLASS64, ELFDATA2LSB, EV_CURRENT, ELFOSABI_NONE
    buf.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    buf.extend_from_slice(&[0u8; 8]);
    // e_type: ET_EXEC, e_machine: EM_X86_64, e_version: EV_CURRENT
    buf.extend_from_slice(&2u16.to_le_bytes());
    buf.extend_from_slice(&62u16.to_le_bytes());
    buf.extend_from_slice(&1u32.to_le_bytes());
    // e_entry
    buf.extend_from_slice(&0u64.to_le_bytes());
    // e_phoff: program headers follow the 64-byte header when present
    buf.extend_from_slice(&(if interp.is_some() { 64u64 } else { 0 }).to_le_bytes());
    // e_shoff: no section headers
    buf.extend_from_slice(&0u64.to_le_bytes());
    // e_flags, e_ehsize, e_phentsize, e_phnum
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&64u16.to_le_bytes());
    buf.extend_from_slice(&56u16.to_le_bytes());
    buf.extend_from_slice(&(if interp.is_some() { 1u16 } else { 0 }).to_le_bytes());
    // e_shentsize, e_shnum, e_shstrndx
    buf.extend_from_slice(&64u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());

    if let Some(interp) = interp {
        // One PT_INTERP program header pointing at the interpreter path.
        let interp_offset = 64u64 + 56;
        buf.extend_from_slice(&3u32.to_le_bytes()); // p_type: PT_INTERP
        buf.extend_from_slice(&4u32.to_le_bytes()); // p_flags: R
        buf.extend_from_slice(&interp_offset.to_le_bytes()); // p_offset
        buf.extend_from_slice(&0u64.to_le_bytes()); // p_vaddr
        buf.extend_from_slice(&0u64.to_le_bytes()); // p_paddr
        buf.extend_from_slice(&(interp.len() as u64).to_le_bytes()); // p_filesz
        buf.extend_from_slice(&(interp.len() as u64).to_le_bytes()); // p_memsz
        buf.extend_from_slice(&1u64.to_le_bytes()); // p_align
        buf.extend_from_slice(interp);
    }
    buf
}

#[test]
fn test_analyze_runner_accepts_static_elf() {
    let tmp = make_temp_dir("static_runner_ok");
    let runner = tmp.join("runner");
    fs::write(&runner, elf64_bytes(None)).unwrap();

    let analysis = analyze_runner_binary(&runner).unwrap();
    match analysis.format {
        RunnerFormat::Elf { arch } => assert_eq!(arch, TargetArch::X86_64),
        other => panic!("expected Elf format, got {other:?}"),
    }
    assert!(analysis.caps.is_none());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn test_analyze_runner_rejects_dynamic_elf() {
    let tmp = make_temp_dir("static_runner_dyn");
    let runner = tmp.join("runner");
    fs::write(&runner, elf64_bytes(Some(b"/lib64/ld-linux-x86-64.so.2\0"))).unwrap();

    let err = analyze_runner_binary(&runner).unwrap_err();
    assert!(err.to_string().contains("statically linked"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn test_analyze_runner_warns_and_passes_non_elf() {
    let tmp = make_temp_dir("static_runner_nonelf");
    let runner = tmp.join("runner");
    fs::write(&runner, "#!/bin/sh\necho hi").unwrap();

    // Unrecognized input is `Unknown` — warned, not failed — so a
    // runner we cannot type-check still gets its marker scanned.
    let analysis = analyze_runner_binary(&runner).unwrap();
    assert!(matches!(analysis.format, RunnerFormat::Unknown));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn test_analyze_runner_warns_and_passes_truncated_elf() {
    let tmp = make_temp_dir("static_runner_trunc");
    let runner = tmp.join("runner");
    fs::write(&runner, [0x7f, b'E', b'L', b'F', 2, 1]).unwrap();

    let analysis = analyze_runner_binary(&runner).unwrap();
    assert!(matches!(analysis.format, RunnerFormat::Unknown));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn test_analyze_runner_missing_file_errors() {
    let err = analyze_runner_binary(Path::new("/nonexistent/mcp-secure-runner")).unwrap_err();
    assert!(err.to_string().contains("failed to read"));
}

// -- check_runner_for_guest ------------------------------------------------

/// A minimal synthetic PE for the cross-format checks — `pe_magic`'s
/// own tests cover the parse details; this only needs MZ magic plus
/// a parseable header, so reuse its constructor shape.
fn synthetic_pe_bytes() -> Vec<u8> {
    // Same minimal layout as pe_magic::tests::synthetic_pe (x86_64,
    // no imports): DOS header, PE sig, COFF, PE32+ optional header.
    let e_lfanew: u32 = 0x80;
    let opt_size: u16 = 0xF0;
    let mut b = vec![0u8; 0x400];
    b[0] = b'M';
    b[1] = b'Z';
    b[0x3C..0x40].copy_from_slice(&e_lfanew.to_le_bytes());
    let coff = e_lfanew as usize + 4;
    b[e_lfanew as usize..coff].copy_from_slice(b"PE\0\0");
    b[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    b[coff + 16..coff + 18].copy_from_slice(&opt_size.to_le_bytes());
    let opt = coff + 20;
    b[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
    b[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    b
}

#[test]
fn check_runner_format_refuses_elf_for_windows() {
    let tmp = make_temp_dir("elf_for_windows");
    let runner = tmp.join("runner");
    fs::write(&runner, elf64_bytes(None)).unwrap();
    let analysis = analyze_runner_binary(&runner).unwrap();
    let err = check_runner_for_guest(
        &runner,
        &analysis,
        &crate::container::guest_layout::WINDOWS,
        &TargetArch::X86_64,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("ELF"),
        "expected ELF mismatch error, got: {err}"
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn check_runner_format_refuses_pe_for_linux() {
    let tmp = make_temp_dir("pe_for_linux");
    let runner = tmp.join("runner.exe");
    fs::write(&runner, synthetic_pe_bytes()).unwrap();
    let analysis = analyze_runner_binary(&runner).unwrap();
    assert!(matches!(analysis.format, RunnerFormat::Pe { .. }));
    let err = check_runner_for_guest(
        &runner,
        &analysis,
        &crate::container::guest_layout::LINUX,
        &TargetArch::X86_64,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("PE"),
        "expected PE mismatch error, got: {err}"
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn check_runner_format_accepts_pe_for_windows() {
    let tmp = make_temp_dir("pe_for_windows");
    let runner = tmp.join("runner.exe");
    fs::write(&runner, synthetic_pe_bytes()).unwrap();
    let analysis = analyze_runner_binary(&runner).unwrap();
    check_runner_for_guest(
        &runner,
        &analysis,
        &crate::container::guest_layout::WINDOWS,
        &TargetArch::X86_64,
    )
    .expect("amd64 PE must serve a windows/amd64 image");
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn check_runner_format_refuses_arch_mismatch() {
    let tmp = make_temp_dir("arch_mismatch");
    let runner = tmp.join("runner.exe");
    fs::write(&runner, synthetic_pe_bytes()).unwrap(); // amd64 PE
    let analysis = analyze_runner_binary(&runner).unwrap();
    let err = check_runner_for_guest(
        &runner,
        &analysis,
        &crate::container::guest_layout::WINDOWS,
        &TargetArch::Aarch64,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("architecture"),
        "expected arch mismatch error, got: {err}"
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn check_runner_format_accepts_matching_elf() {
    let tmp = make_temp_dir("elf_for_linux");
    let runner = tmp.join("runner");
    fs::write(&runner, elf64_bytes(None)).unwrap();
    let analysis = analyze_runner_binary(&runner).unwrap();
    check_runner_for_guest(
        &runner,
        &analysis,
        &crate::container::guest_layout::LINUX,
        &TargetArch::X86_64,
    )
    .expect("amd64 ELF must serve a linux/amd64 image");
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn check_runner_format_refuses_unknown_format() {
    let tmp = make_temp_dir("unknown_runner_format");
    let runner = tmp.join("runner");
    fs::write(&runner, "#!/bin/sh\necho hi\n").unwrap();
    let analysis = analyze_runner_binary(&runner).unwrap();
    assert!(matches!(analysis.format, RunnerFormat::Unknown));

    let err = check_runner_for_guest(
        &runner,
        &analysis,
        &crate::container::guest_layout::LINUX,
        &TargetArch::X86_64,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("neither a parseable ELF nor PE"),
        "unknown formats must be refused explicitly: {err}"
    );
    let _ = fs::remove_dir_all(&tmp);
}

/// Finding-2 validation: even when a script is executable and carries a
/// runner-looking name, an auto-discovered unknown format is refused
/// before image build/run staging rather than warned through. The
/// fixture lives in a write-restricted installation root so provenance
/// passes and the refusal measured here is the format check's — an
/// untrusted location is refused earlier, before format analysis.
#[test]
fn auto_discovered_script_runner_is_refused_without_digest_pin() {
    let Some(tmp) = crate::testutil::restricted_tempdir() else {
        crate::testutil::skip_unless_required("no write-restricted root for runner fixture");
        return;
    };
    let runners = tmp.path().join("runners");
    fs::create_dir_all(&runners).unwrap();
    let runner = runners.join("mcp-secure-runner-linux-amd64");
    fs::write(&runner, "#!/bin/sh\necho forged\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let err = validate_resolved_runner(
        &runner,
        &crate::container::guest_layout::LINUX,
        &TargetArch::X86_64,
        false,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("neither a parseable ELF nor PE"),
        "the auto-discovered script must not be accepted: {err}"
    );
}

/// Finding-2 validation: once the approved digest names the genuine
/// runner, replacing the file before launch fails the digest check during
/// validation — before any staging copy is made.
#[test]
fn replaced_pinned_runner_fails_digest_before_staging() {
    const NAME: &str =
        "container::common::tests::replaced_pinned_runner_fails_digest_before_staging";
    if crate::testutil::run_in_isolated_test_process(NAME) {
        return;
    }
    let tmp = make_temp_dir("runner_digest_replacement");
    let runner = tmp.join("runner");
    let genuine = elf64_bytes(None);
    fs::write(&runner, &genuine).unwrap();
    // Safety: this test executes in an isolated process.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::set_var("MCP_WRIT_RUNNER_SHA256", sha256_hex(&genuine));
    }

    let mut replacement = genuine.clone();
    replacement.push(0);
    fs::write(&runner, replacement).unwrap();
    let err = validate_resolved_runner(
        &runner,
        &crate::container::guest_layout::LINUX,
        &TargetArch::X86_64,
        false,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("does not match"),
        "replacement bytes must fail the approved digest: {err}"
    );
    let _ = fs::remove_dir_all(&tmp);
}

/// Packaged-installation provenance is the alternative to a digest pin:
/// a format-valid auto-discovered runner under a write-restricted store
/// remains usable without forcing operators of signed/release installs
/// to configure a digest for the bundled artifact.
#[test]
fn trusted_auto_runner_provenance_is_accepted_without_pin() {
    const NAME: &str =
        "container::common::tests::trusted_auto_runner_provenance_is_accepted_without_pin";
    if crate::testutil::run_in_isolated_test_process(NAME) {
        return;
    }
    let Some(tmp) = crate::testutil::restricted_tempdir() else {
        crate::testutil::skip_unless_required("no write-restricted root for runner fixture");
        return;
    };
    let runner = tmp.path().join("runner");
    fs::write(&runner, elf64_bytes(None)).unwrap();
    // Safety: this test executes in an isolated process.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::remove_var("MCP_WRIT_RUNNER_SHA256");
    }

    validate_resolved_runner(
        &runner,
        &crate::container::guest_layout::LINUX,
        &TargetArch::X86_64,
        false,
    )
    .expect("a format-valid runner in a trusted installation store must pass");
}

/// Overrides are outside the packaged installation contract, so trusted
/// path provenance is not enough: the operator must approve exact bytes.
#[test]
fn runner_override_requires_digest_pin() {
    const NAME: &str = "container::common::tests::runner_override_requires_digest_pin";
    if crate::testutil::run_in_isolated_test_process(NAME) {
        return;
    }
    let tmp = make_temp_dir("runner_override_pin");
    let runner = tmp.join("custom-runner");
    fs::write(&runner, elf64_bytes(None)).unwrap();
    // Safety: this test executes in an isolated process.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        std::env::remove_var("MCP_WRIT_RUNNER_SHA256");
    }

    let err = validate_resolved_runner(
        &runner,
        &crate::container::guest_layout::LINUX,
        &TargetArch::X86_64,
        true,
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("requires an MCP_WRIT_RUNNER_SHA256 digest pin"),
        "an unpinned override must be refused: {err}"
    );
    let _ = fs::remove_dir_all(&tmp);
}

// -- validate_policy_path -------------------------------------------------

#[test]
fn test_validate_policy_path_exists() {
    let tmp = make_temp_dir("validate_policy");
    let policy = tmp.join("policy.kdl");
    fs::write(&policy, "test").unwrap();

    let result = validate_policy_path(Some(&policy), "policy.kdl");
    assert!(result.is_ok());
    assert_eq!(result.unwrap(), policy);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn test_validate_policy_path_not_found() {
    let result = validate_policy_path(Some(Path::new("/nonexistent/policy.kdl")), "policy.kdl");
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("not found"));
}

// -- write_dockerfile_to_path ---------------------------------------------

#[test]
fn test_write_dockerfile_to_path() {
    let tmp = make_temp_dir("write_df_path");
    let out = tmp.join("Dockerfile");
    #[cfg(windows)]
    crate::fspriv::permit_replaceable_path(&out);
    let result = write_dockerfile_to_path(&out, "FROM alpine\n");
    assert!(result.is_ok());
    assert_eq!(fs::read_to_string(&out).unwrap(), "FROM alpine\n");

    let _ = fs::remove_dir_all(&tmp);
}

// -- copy_dir_recursive: symlink handling ---------------------------------

#[cfg(unix)]
#[test]
fn test_copy_dir_recursive_skips_symlinks() {
    let tmp = make_temp_dir("symlink_skip");
    let src = tmp.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("real.txt"), "real content").unwrap();

    // Create a symlink inside the source dir
    std::os::unix::fs::symlink("/etc/passwd", src.join("evil_link")).unwrap();

    let dst = tmp.join("dst");
    copy_dir_recursive(&src, &dst).unwrap();

    // Real file should be copied
    assert!(dst.join("real.txt").exists());
    // Symlink should be skipped
    assert!(!dst.join("evil_link").exists());

    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
#[test]
fn test_copy_dir_recursive_skips_circular_symlinks() {
    let tmp = make_temp_dir("circular_link");
    let src = tmp.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("file.txt"), "data").unwrap();

    // Create circular symlink: src/loop -> src
    std::os::unix::fs::symlink(&src, src.join("loop")).unwrap();

    let dst = tmp.join("dst");
    // Should succeed without infinite loop
    copy_dir_recursive(&src, &dst).unwrap();

    assert!(dst.join("file.txt").exists());
    assert!(!dst.join("loop").exists());

    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
#[test]
fn test_copy_file_skips_symlink_at_root() {
    let tmp = make_temp_dir("copy_file_symlink");
    let ctx = BuildContext::new("copy_file_test").unwrap();
    let target_file = tmp.join("secret.txt");
    fs::write(&target_file, "secret").unwrap();

    let link_file = tmp.join("symlink_to_secret");
    std::os::unix::fs::symlink(&target_file, &link_file).unwrap();

    // Copy symlink directly via copy_file
    assert_eq!(
        ctx.copy_file(&link_file, "copied_link").unwrap(),
        CopyOutcome::SkippedSymlink
    );

    // Copied link should not exist in build context!
    assert!(!ctx.dir().join("copied_link").exists());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn test_copy_policy_exports_self_contained_kdl() {
    if crate::testutil::run_in_isolated_test_process(
        "container::common::tests::test_copy_policy_exports_self_contained_kdl",
    ) {
        return;
    }
    // Same trusted-source gate as `copy_policy` above — the
    // extends/schema tree must live under a write-restricted root.
    let Some(tmp) = crate::testutil::restricted_tempdir() else {
        crate::testutil::skip_unless_required("no write-restricted root for policy fixture");
        return;
    };
    let tmp = tmp.path();
    let parent_kdl = tmp.join("parent.kdl");
    fs::write(
        &parent_kdl,
        r#"policy version=1
defaults {
filesystem {
    allow "/base/path" mode="read"
}
}
server "test" {
tool "parent_tool"
}
"#,
    )
    .unwrap();

    let schema_file = tmp.join("schema.json");
    fs::write(&schema_file, r#"{"type":"object"}"#).unwrap();

    let child_kdl = tmp.join("child.kdl");
    fs::write(
        &child_kdl,
        r#"policy version=1
extends "parent.kdl"
server "test" {
tool "child_tool" args_schema="@schema.json"
}
"#,
    )
    .unwrap();

    let ctx = BuildContext::new("self_contained_test").unwrap();
    let target = crate::execution::ExecutionTarget::linux_container(None, None);
    approve_policy_for_target(&child_kdl, &target);
    ctx.copy_policy(&child_kdl, &target).unwrap();

    let generated_policy_file = ctx.dir().join("policy.kdl");
    assert!(generated_policy_file.exists());
    let content = fs::read_to_string(&generated_policy_file).unwrap();

    // Must not contain extends
    assert!(!content.contains("extends"));
    // Must contain parent_tool and child_tool
    assert!(content.contains("parent_tool"));
    assert!(content.contains("child_tool"));
    // Must contain inlined schema instead of @schema.json
    assert!(!content.contains("@schema.json"));
    assert!(content.contains(r#"{\"type\":\"object\"}"#));

    // It must be parseable by load_policy without parent.kdl or schema.json
    let loaded = crate::policy::loader::load_policy(&generated_policy_file).unwrap();
    assert_eq!(loaded.tools.len(), 2);
    assert_eq!(loaded.fs.read_only, vec!["/base/path"]);
}

#[test]
fn docker_builds_a_local_image_from_a_temporary_tag() {
    let id = format!("sha256:{}", "ab".repeat(32));
    // The classic image store records no digest for it, the containerd one
    // the image id.
    for bound in [id.clone(), format!("app@{id}")] {
        let base = BuildBase::new("docker", bound.clone(), Some(&id));
        assert!(base.from.starts_with("mcp-writ-base-"), "{}", base.from);
        assert_eq!(base.tagged.as_deref(), Some(id.as_str()));
        let other = BuildBase::new("docker", bound, Some(&id));
        assert_ne!(base.from, other.from);
    }

    let registry = format!("app@sha256:{}", "cd".repeat(32));
    for (engine, bound, image_id) in [
        ("docker", &registry, Some(id.as_str())),
        ("docker", &registry, None),
        ("podman", &id, Some(id.as_str())),
    ] {
        let base = BuildBase::new(engine, bound.clone(), image_id);
        assert_eq!(&base.from, bound, "{engine}");
        assert!(base.tagged.is_none(), "{engine}");
    }
}

#[test]
fn an_image_name_is_a_tag_or_a_repository_digest() {
    for (json, expected) in [
        (r#"[{"RepoTags":["a:1"],"RepoDigests":[]}]"#, true),
        (r#"[{"RepoTags":[],"RepoDigests":["a@sha256:0"]}]"#, true),
        (
            r#"[{"RepoTags":[],"RepoDigests":["<none>@sha256:0"]}]"#,
            false,
        ),
        (r#"[{"RepoTags":null}]"#, false),
        ("[]", false),
        ("", false),
    ] {
        assert_eq!(image_has_name(json), expected, "{json}");
    }
}

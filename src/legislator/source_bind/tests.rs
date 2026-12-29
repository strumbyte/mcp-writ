use super::*;

#[test]
fn python_script_payload_matches_hash_helper() {
    let argv = vec!["python".into(), "server.py".into()];
    assert_eq!(crate::workload::first_payload_arg(&argv), Some("server.py"));
    let d = discover_from_argv(&argv);
    assert!(d.skips_native_elf());
    match d.kind {
        PayloadKind::Source { interpreter, path } => {
            assert_eq!(interpreter, InterpreterKind::Python);
            assert_eq!(path, PathBuf::from("server.py"));
        }
        other => panic!("expected Source, got {other:?}"),
    }
}

#[test]
fn python3_and_versioned_interpreters() {
    for cmd in [
        "python3",
        "python3.12",
        "/usr/bin/python3",
        "C:\\Python\\python.exe",
        "py",
        "py.exe",
        "C:\\Windows\\py.exe",
        "pythonw",
        "pyw",
        "PYTHON.EXE",
        "py.eXe",
    ] {
        let argv = vec![cmd.into(), "app.py".into()];
        assert!(
            matches!(
                discover_from_argv(&argv).kind,
                PayloadKind::Source {
                    interpreter: InterpreterKind::Python,
                    ..
                }
            ),
            "{cmd}"
        );
    }
    let launcher = discover_from_argv(&["py".into(), "-3".into(), "server.py".into()]);
    match launcher.kind {
        PayloadKind::Source {
            interpreter: InterpreterKind::Python,
            path,
        } => {
            assert_eq!(path, PathBuf::from("server.py"));
        }
        other => panic!("expected Source for py -3 server.py, got {other:?}"),
    }
    assert_eq!(
        crate::workload::first_payload_arg(&["py".into(), "-3".into(), "server.py".into()]),
        Some("server.py")
    );
}

#[test]
fn node_and_npx_skip_elf() {
    let node = discover_from_argv(&["node".into(), "index.js".into()]);
    assert!(matches!(
        node.kind,
        PayloadKind::Source {
            interpreter: InterpreterKind::Node,
            ..
        }
    ));
    let npx = discover_from_argv(&["npx".into(), "@scope/pkg".into()]);
    assert!(npx.skips_native_elf());
    assert!(matches!(npx.kind, PayloadKind::Unresolved { .. }));
    let mixed_case = discover_from_argv(&["Node.ExE".into(), "index.js".into()]);
    assert!(matches!(
        mixed_case.kind,
        PayloadKind::Source {
            interpreter: InterpreterKind::Node,
            ..
        }
    ));
}

#[cfg(unix)]
#[test]
fn delegating_launcher_script_ignores_its_own_shebang() {
    // A launcher spelled `env` that is itself a script: the kernel
    // runs the script's interpreter, but that interpreter never
    // binds the workload `env` resolves to — the discovery must
    // stay Unresolved rather than Source.
    let dir = tempfile::tempdir().expect("tempdir");
    let script = dir.path().join("env");
    std::fs::write(&script, "#!/bin/sh\n").expect("write script");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let argv = vec![script.to_string_lossy().to_string()];
    match discover_from_argv(&argv).kind {
        PayloadKind::Unresolved { .. } => {}
        other => panic!("expected Unresolved for delegating launcher, got {other:?}"),
    }

    // Contrast: the same shebang on a non-delegating name still
    // classifies as interpreter source.
    let runner = dir.path().join("runner");
    std::fs::write(&runner, "#!/usr/bin/env python3\n").expect("write runner");
    std::fs::set_permissions(&runner, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let argv = vec![runner.to_string_lossy().to_string()];
    match discover_from_argv(&argv).kind {
        PayloadKind::Source {
            interpreter: InterpreterKind::Python,
            ..
        } => {}
        other => panic!("expected Source for shebang script, got {other:?}"),
    }
}

#[test]
fn inline_eval_is_not_parsed() {
    for argv in [
        vec!["python".into(), "-c".into(), "print(1)".into()],
        vec!["python3".into(), "--command".into(), "print(1)".into()],
        vec!["node".into(), "--eval".into(), "1".into()],
        vec!["node".into(), "-e".into(), "1".into()],
        vec!["node".into(), "-p".into(), "1".into()],
        vec!["node".into(), "--print".into(), "1".into()],
    ] {
        let d = discover_from_argv(&argv);
        assert!(
            matches!(d.kind, PayloadKind::InlineEval { .. }),
            "{argv:?} -> {:?}",
            d.kind
        );
        assert!(d.skips_native_elf());
    }
}

#[test]
fn delegating_launchers_are_flagged() {
    for argv0 in [
        "env",
        "/usr/bin/env",
        "env.exe",
        "py",
        "C:\\Windows\\py.exe",
        "pyw",
        "npx",
        "npx.EXE",
        "PY.eXe",
        "Env.ExE",
        // Exec wrappers
        "nice",
        "nohup",
        "timeout",
        "gtimeout",
        "setsid",
        "stdbuf",
        "chrt",
        "taskset",
        "ionice",
        "sudo",
        "doas",
        // Package runners
        "bunx",
        "uvx",
        "pipx",
        "pnpx",
        // Subcommand-based selection
        "uv",
        "poetry",
        "pipenv",
        "pdm",
        "hatch",
        "conda",
        "npm",
        "pnpm",
        "yarn",
        "deno",
        "bun",
        "docker",
        "podman",
    ] {
        assert!(
            delegating_launcher_reason(&CommandNames::new(argv0, None)).is_some(),
            "{argv0} must be flagged as a delegating launcher"
        );
    }
    for argv0 in ["python", "python3", "node", "server.py", "/bin/sh"] {
        assert!(
            delegating_launcher_reason(&CommandNames::new(argv0, None)).is_none(),
            "{argv0} is a direct interpreter or file, not a delegating launcher"
        );
    }
}

#[test]
fn env_launcher_marks_workload_not_fully_bound() {
    let argv = vec![
        "env".into(),
        "FOO=1".into(),
        "python3".into(),
        "server.py".into(),
    ];
    let discovery = discover_from_argv(&argv);
    let w = workload_hashes(&argv, &discovery, None);
    assert!(
        w.unbound_reasons.iter().any(|r| r.contains("env")),
        "env launch must carry a reason: {:?}",
        w.unbound_reasons
    );
    // The hash model cannot express a pin on the command env selects:
    // binary-hash targets the spawned argv[0] and entrypoint-hash must
    // match the executable or first payload argument.
    assert!(w.entrypoint.is_none());
}

/// Direct-exec'd `#!` scripts resolve to the interpreter launch the
/// kernel performs: `binary-hash` pins that interpreter (never the
/// script) and `entrypoint-hash` pins the script payload — a fully
/// bound launch with no caveat. Unix-only: non-Unix platforms have no
/// shebang launch semantics — a script argv[0] is exec'd verbatim.
#[cfg(unix)]
#[test]
fn shebang_script_binds_interpreter_and_payload() {
    // The expansion needs a real interpreter to resolve to — the same
    // prerequisite the interpreted-workload e2e carries.
    if crate::workload::resolve_command_path("python3").is_err() {
        return;
    }
    let dir = std::env::temp_dir() // nosemgrep: rust.lang.security.temp-dir.temp-dir
        .join(format!(
            "mcp_writ_envshebang_{}",
            crate::fspriv::unique_suffix()
        ));
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("server.py");
    std::fs::write(&script, "#!/usr/bin/env python3\nprint(1)\n").unwrap();

    // Direct exec: argv[0] is the script — the launch expands through
    // the shebang to the resolved interpreter, so the draft binds both.
    let argv = vec![script.to_string_lossy().into_owned()];
    let w = workload_hashes(&argv, &discover_from_argv(&argv), None);
    let binary = w.binary.as_ref().expect("binary pin on the interpreter");
    assert!(
        !crate::workload::same_file(Path::new(&binary.target), &script),
        "binary-hash must pin the interpreter, not the script: {binary:?}"
    );
    assert!(
        w.entrypoint.is_some(),
        "the script payload is entrypoint-pinned: {w:?}"
    );
    assert!(
        !w.unbound_reasons.iter().any(|r| r.contains("shebang")),
        "a bound shebang launch carries no caveat: {:?}",
        w.unbound_reasons
    );

    // Indirect exec (`python3 server.py`) binds the same way — the
    // shebang is inert there and must not draw a caveat.
    let argv = vec!["python3".into(), script.to_string_lossy().into_owned()];
    let w = workload_hashes(&argv, &discover_from_argv(&argv), None);
    assert!(
        !w.unbound_reasons.iter().any(|r| r.contains("shebang")),
        "{:?}",
        w.unbound_reasons
    );

    // Fixed shebang (no env): the interpreter is named directly — still
    // fully bound.
    std::fs::write(&script, "#!/usr/bin/python3\nprint(1)\n").unwrap();
    let argv = vec![script.to_string_lossy().into_owned()];
    let w = workload_hashes(&argv, &discover_from_argv(&argv), None);
    assert!(
        w.binary.is_some() && w.entrypoint.is_some(),
        "fixed shebang binds interpreter and script: {w:?}"
    );
    assert!(
        !w.unbound_reasons.iter().any(|r| r.contains("shebang")),
        "{:?}",
        w.unbound_reasons
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// A shebang interpreter outside the modeled grammars (`sh`, `bash`)
/// pins the interpreter image while its script payload stays unbound —
/// the draft records the reason rather than looking fully bound.
/// Unix-only: non-Unix platforms have no shebang launch semantics.
#[cfg(unix)]
#[test]
fn unmodeled_shebang_marks_payload_unbound() {
    for interp in ["sh", "bash"] {
        if crate::workload::resolve_command_path(interp).is_err() {
            continue;
        }
        let dir = std::env::temp_dir().join(format!(
            "mcp_writ_native_shebang_{}_{}",
            interp,
            crate::fspriv::unique_suffix()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        // Extensionless + unrecognized interpreter → Native discovery.
        let script = dir.join("entrypoint");
        std::fs::write(&script, format!("#!/usr/bin/env {interp}\necho hi\n")).unwrap();
        let argv = vec![script.to_string_lossy().into_owned()];
        let w = workload_hashes(&argv, &discover_from_argv(&argv), None);
        let binary = w.binary.as_ref().expect("binary pin on the interpreter");
        assert!(
            !crate::workload::same_file(Path::new(&binary.target), &script),
            "binary-hash must pin the '{interp}' interpreter, not the script: {binary:?}"
        );
        assert!(
            w.unbound_reasons
                .iter()
                .any(|r| r.contains("entrypoint-hash not emitted")),
            "the script payload must be flagged unbound for '{interp}': {:?}",
            w.unbound_reasons
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // No shebang → a plain file is exec'd verbatim — no caveat.
    let dir = std::env::temp_dir().join(format!(
        "mcp_writ_native_shebang_plain_{}",
        crate::fspriv::unique_suffix()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("entrypoint");
    std::fs::write(&script, "echo hi\n").unwrap();
    let argv = vec![script.to_string_lossy().into_owned()];
    let w = workload_hashes(&argv, &discover_from_argv(&argv), None);
    assert!(
        !w.unbound_reasons.iter().any(|r| r.contains("shebang")),
        "{:?}",
        w.unbound_reasons
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn shebang_interpreter_parses_command_token() {
    let dir = std::env::temp_dir().join(format!(
        "mcp_writ_shebang_{}",
        crate::fspriv::unique_suffix()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    // Extensionless so only the shebang can identify the language.
    let script = dir.join("entrypoint");
    let kind_of = |body: &str| {
        std::fs::write(&script, body).unwrap();
        discover_from_path(&script).kind
    };

    // Fixed interpreter shebangs.
    assert_eq!(
        kind_of("#!/usr/bin/python3 -u\nprint(1)\n"),
        PayloadKind::Source {
            interpreter: InterpreterKind::Python,
            path: script.clone(),
        }
    );
    assert_eq!(
        kind_of("#!/usr/bin/node\nconsole.log(1)\n"),
        PayloadKind::Source {
            interpreter: InterpreterKind::Node,
            path: script.clone(),
        }
    );

    // env delegation: plain, -S with options, and VAR=val assignments.
    assert!(matches!(
        kind_of("#!/usr/bin/env python3\n"),
        PayloadKind::Source {
            interpreter: InterpreterKind::Python,
            ..
        }
    ));
    assert!(matches!(
        kind_of("#!/usr/bin/env -S python3 -u\n"),
        PayloadKind::Source {
            interpreter: InterpreterKind::Python,
            ..
        }
    ));
    assert!(matches!(
        kind_of("#!/usr/bin/env -S FOO=1 node --harmony\n"),
        PayloadKind::Source {
            interpreter: InterpreterKind::Node,
            ..
        }
    ));
    assert!(matches!(
        kind_of("#!/usr/bin/env -i -u PATH node\n"),
        PayloadKind::Source {
            interpreter: InterpreterKind::Node,
            ..
        }
    ));

    // Substrings in hook paths, options, or eval text must not classify.
    let hook = dir.join("python-hooks").join("run");
    std::fs::create_dir_all(hook.parent().unwrap()).unwrap();
    std::fs::write(&hook, "#!/bin/sh\nexit 0\n").unwrap();
    assert_eq!(discover_from_path(&hook).kind, PayloadKind::Native);
    assert_eq!(
        kind_of("#!/usr/bin/env -S bash -c 'echo python'\n"),
        PayloadKind::Native
    );
    assert_eq!(kind_of("#!/opt/python-tools/run.sh\n"), PayloadKind::Native);
    assert_eq!(kind_of("#!/usr/bin/env -S deno run\n"), PayloadKind::Native);

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
fn return_promptly<T>(f: impl FnOnce() -> T + Send + 'static) -> T
where
    T: Send + 'static,
{
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(std::time::Duration::from_secs(5))
        .expect("special-file probe did not return promptly")
}

#[cfg(unix)]
fn make_fifo(path: &Path) {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    // Safety: `path` is a live NUL-terminated path buffer for the
    // duration of the call; mkfifo only reads it.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let rc = unsafe { libc::mkfifo(path.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());
}

#[cfg(unix)]
#[test]
fn extensionless_special_files_do_not_block_discovery_or_hashing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fifo = dir.path().join("entrypoint");
    make_fifo(&fifo);
    let linked = dir.path().join("linked-entrypoint");
    std::os::unix::fs::symlink(&fifo, &linked).expect("symlink");

    for target in [fifo, linked, PathBuf::from("/dev/null")] {
        let display = target.to_string_lossy().into_owned();
        let inspect_path = target.clone();
        let kind = return_promptly(move || discover_from_path(&inspect_path).kind);
        assert_eq!(kind, PayloadKind::Native, "{display}");

        let argv = vec![display.clone()];
        let argv_for_discovery = argv.clone();
        let kind = return_promptly(move || discover_from_argv(&argv_for_discovery).kind);
        assert_eq!(kind, PayloadKind::Native, "{display}");

        let argv_for_hashes = argv.clone();
        let hashes = return_promptly(move || {
            let discovery = discover_from_argv(&argv_for_hashes);
            workload_hashes(&argv_for_hashes, &discovery, None)
        });
        assert!(hashes.binary.is_none(), "{display}");
        assert!(
            hashes
                .unbound_reasons
                .iter()
                .any(|reason| reason.contains("cannot resolve")),
            "{display}: {:?}",
            hashes.unbound_reasons
        );
    }
}

#[cfg(unix)]
#[test]
fn extensionless_shebang_script_through_symlink_is_source_payload() {
    let dir = tempfile::tempdir().expect("tempdir");
    let real = dir.path().join("real-entrypoint");
    std::fs::write(&real, "#!/usr/bin/env python3\nprint(1)\n").unwrap();
    let link = dir.path().join("linked-entrypoint");
    std::os::unix::fs::symlink(&real, &link).expect("symlink");

    match discover_from_path(&link).kind {
        PayloadKind::Source { interpreter, path } => {
            assert_eq!(interpreter, InterpreterKind::Python);
            assert_eq!(path, link);
        }
        other => panic!("expected Source for linked shebang script, got {other:?}"),
    }
}

#[test]
fn shebang_line_uses_only_the_first_line() {
    let dir = std::env::temp_dir().join(format!(
        "mcp_writ_shebang_bytes_{}",
        crate::fspriv::unique_suffix()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("entrypoint");

    // Invalid UTF-8 after the shebang line must not hide it — a bundled
    // script can carry binary payloads past line one.
    std::fs::write(&script, b"#!/usr/bin/env python3\n\xff\xfebinary\xff").unwrap();
    assert!(matches!(
        discover_from_path(&script).kind,
        PayloadKind::Source {
            interpreter: InterpreterKind::Python,
            ..
        }
    ));

    // CRLF endings lose the carriage return before token parsing.
    std::fs::write(&script, b"#!/usr/bin/env node\r\nconsole.log(1)\r\n").unwrap();
    assert!(matches!(
        discover_from_path(&script).kind,
        PayloadKind::Source {
            interpreter: InterpreterKind::Node,
            ..
        }
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn extensionless_shebang_script_is_a_source_payload() {
    let dir = std::env::temp_dir().join(format!(
        "mcp_writ_extless_{}",
        crate::fspriv::unique_suffix()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    // PATH-installed entry scripts (`mcp-server-git`, …) are commonly
    // extensionless with an env shebang.
    let script = dir.join("mcp-server");
    std::fs::write(&script, "#!/usr/bin/env python3\nprint(1)\n").unwrap();

    let argv = vec![script.to_string_lossy().into_owned()];
    let d = discover_from_argv(&argv);
    match &d.kind {
        PayloadKind::Source { interpreter, path } => {
            assert_eq!(*interpreter, InterpreterKind::Python);
            assert_eq!(
                path,
                &crate::workload::resolve_command_path(&argv[0]).unwrap()
            );
        }
        other => panic!("expected Source for shebang script, got {other:?}"),
    }

    // Direct exec: the launch expands through the env shebang to the
    // PATH-resolved interpreter — binary-hash pins it and
    // entrypoint-hash pins the script, so the launch is fully bound.
    let w = workload_hashes(&argv, &d, None);
    if crate::workload::resolve_command_path("python3").is_ok() {
        assert!(
            w.binary.is_some() && w.entrypoint.is_some(),
            "env shebang launch binds interpreter and script: {w:?}"
        );
        assert!(
            !w.unbound_reasons.iter().any(|r| r.contains("shebang")),
            "{:?}",
            w.unbound_reasons
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn option_operands_are_not_the_payload() {
    // Value-taking options consume the next token; pinning it would bind
    // a preload module or flag value while the real script stays unpinned.
    for (argv, expected) in [
        (
            vec![
                "node".into(),
                "--require".into(),
                "stub.cjs".into(),
                "index.js".into(),
            ],
            "index.js",
        ),
        (
            vec![
                "node".into(),
                "--preserve-symlinks".into(),
                "--loader".into(),
                "ts-loader.mjs".into(),
                "server.js".into(),
            ],
            "server.js",
        ),
        (
            vec![
                "python".into(),
                "-W".into(),
                "ignore".into(),
                "-X".into(),
                "utf8".into(),
                "server.py".into(),
            ],
            "server.py",
        ),
    ] {
        let d = discover_from_argv(&argv);
        match d.kind {
            PayloadKind::Source { path, .. } => {
                assert_eq!(path, PathBuf::from(expected), "{argv:?}")
            }
            other => panic!("expected Source for {argv:?}, got {other:?}"),
        }
    }
}

#[test]
fn inline_eval_reason_without_known_interpreter() {
    // `sh -c` / `perl -e` are Native for discovery, but the runtime
    // refuses the launch — the draft must carry the reason instead of
    // looking fully bound.
    for argv in [
        vec!["sh".into(), "-c".into(), "exec node server.js".into()],
        vec!["perl".into(), "-e".into(), "1".into()],
        vec!["ruby".into(), "-e".into(), "puts 1".into()],
    ] {
        let w = workload_hashes(&argv, &discover_from_argv(&argv), None);
        assert!(
            w.unbound_reasons
                .iter()
                .any(|r| r.contains("inline evaluation")),
            "{argv:?} -> {:?}",
            w.unbound_reasons
        );
        assert!(w.entrypoint.is_none());
    }
}

#[test]
fn unresolvable_payload_args_get_unbound_reason() {
    // `perl --unknown-option script.pl` is Native for discovery, but
    // the unknown long option makes the payload boundary ambiguous —
    // the draft still carries an unbound-entrypoint reason that names
    // the blocking option.
    let argv = vec!["perl".into(), "--unknown-option".into(), "script.pl".into()];
    let w = workload_hashes(&argv, &discover_from_argv(&argv), None);
    assert!(
        w.unbound_reasons
            .iter()
            .any(|r| r.contains("'--unknown-option'") && r.contains("ambiguous")),
        "{:?}",
        w.unbound_reasons
    );
    // Bare interpreter: no arguments, nothing to bind, no reason.
    let argv = vec!["perl".into()];
    let w = workload_hashes(&argv, &discover_from_argv(&argv), None);
    assert!(
        !w.unbound_reasons
            .iter()
            .any(|r| r.contains("payload cannot be identified")),
        "{:?}",
        w.unbound_reasons
    );
}

#[test]
fn module_flag_is_unresolved() {
    for argv in [
        vec!["python".into(), "-m".into(), "http.server".into()],
        vec!["python".into(), "-m".into()],
        vec!["node".into(), "-m".into(), "mod".into()],
    ] {
        let d = discover_from_argv(&argv);
        assert!(
            matches!(d.kind, PayloadKind::Unresolved { .. }),
            "{argv:?} -> {:?}",
            d.kind
        );
    }
    let d = discover_from_argv(&["python".into(), "-m".into(), "http.server".into()]);
    match d.kind {
        PayloadKind::Unresolved { reason } => {
            assert!(reason.contains("-m"), "{reason}")
        }
        other => panic!("expected Unresolved, got {other:?}"),
    }
    // The attached `-m<module>` spelling lands on the same reason —
    // `first_payload_arg_index` ends its scan at that token.
    let d = discover_from_argv(&["python".into(), "-mhttp.server".into(), "8080".into()]);
    match d.kind {
        PayloadKind::Unresolved { reason } => {
            assert!(reason.contains("-m"), "{reason}")
        }
        other => panic!("expected Unresolved, got {other:?}"),
    }
    // A live `-m` inside a cluster names the module on the next token
    // (`-Bm http.server`); `-Wm` is not a module flag — there `m` is
    // `-W`'s operand value.
    let d = discover_from_argv(&["python".into(), "-Bm".into(), "http.server".into()]);
    match d.kind {
        PayloadKind::Unresolved { reason } => {
            assert!(reason.contains("-m"), "{reason}")
        }
        other => panic!("expected Unresolved, got {other:?}"),
    }
    assert!(!crate::workload::python_cluster_names_module("-Wm"));
}

#[test]
fn discover_reports_ambiguous_payload_boundary() {
    // An unrecognized long option on a modeled family may consume the
    // script token — the reason names the option and the ambiguity.
    let d = discover_from_argv(&["node".into(), "--not-a-node-flag".into(), "srv.js".into()]);
    match d.kind {
        PayloadKind::Unresolved { reason } => {
            assert!(reason.contains("--not-a-node-flag"), "{reason}");
            assert!(reason.contains("ambiguous"), "{reason}");
        }
        other => panic!("expected Unresolved, got {other:?}"),
    }
    // No blocker named when there is simply no payload token.
    let d = discover_from_argv(&["node".into()]);
    match d.kind {
        PayloadKind::Unresolved { reason } => {
            assert!(reason.contains("no source payload"), "{reason}")
        }
        other => panic!("expected Unresolved, got {other:?}"),
    }
}

#[test]
fn payload_flag_after_script_is_not_inline_eval() {
    let argv = vec![
        "python".into(),
        "server.py".into(),
        "--command".into(),
        "payload".into(),
    ];
    assert!(!crate::workload::argv_contains_inline_eval(&argv));
    assert!(matches!(
        discover_from_argv(&argv).kind,
        PayloadKind::Source { .. }
    ));
}

#[test]
fn node_preload_flags_get_unbound_reason() {
    let dir = std::env::temp_dir().join(format!(
        "mcp_writ_preload_{}",
        crate::fspriv::unique_suffix()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("index.js");
    std::fs::write(&script, "console.log(1)\n").unwrap();

    for flag in ["--require", "-r"] {
        let argv = vec![
            "node".into(),
            flag.into(),
            "stub.cjs".into(),
            script.to_string_lossy().into_owned(),
        ];
        let w = workload_hashes(&argv, &discover_from_argv(&argv), None);
        assert!(
            w.unbound_reasons.iter().any(|r| r.contains("preload")),
            "{flag}: {:?}",
            w.unbound_reasons
        );
    }
    let argv = vec!["node".into(), script.to_string_lossy().into_owned()];
    let w = workload_hashes(&argv, &discover_from_argv(&argv), None);
    assert!(
        !w.unbound_reasons.iter().any(|r| r.contains("preload")),
        "{:?}",
        w.unbound_reasons
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn native_binary_stays_native() {
    let d = discover_from_argv(&["/usr/local/bin/mcp-native".into()]);
    assert_eq!(d.kind, PayloadKind::Native);
    assert!(!d.skips_native_elf());
}

#[test]
fn shebang_script_inspect() {
    let dir = std::env::temp_dir().join(format!(
        "mcp_writ_shebang_{}",
        crate::fspriv::unique_suffix()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("mcp-server");
    std::fs::write(&path, "#!/usr/bin/env python3\nprint(1)\n").unwrap();
    let d = discover_from_path(&path);
    assert!(matches!(
        d.kind,
        PayloadKind::Source {
            interpreter: InterpreterKind::Python,
            ..
        }
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn inspect_interpreter_binary_is_unresolved() {
    let d = discover_from_path(Path::new("/usr/bin/python3"));
    assert!(matches!(d.kind, PayloadKind::Unresolved { .. }));
    assert!(d.skips_native_elf());
}

#[test]
fn inspect_py_extension() {
    let d = discover_from_path(Path::new("tests/fixtures/py_mcp/fastmcp_literal.py"));
    assert!(matches!(
        d.kind,
        PayloadKind::Source {
            interpreter: InterpreterKind::Python,
            ..
        }
    ));
    assert_eq!(
        native_skip_note(Path::new("server.py")),
        "native analysis skipped; source payload = server.py"
    );
}

#[test]
fn direct_script_argv0() {
    let d = discover_from_argv(&["./server.py".into()]);
    assert!(matches!(
        d.kind,
        PayloadKind::Source {
            interpreter: InterpreterKind::Python,
            ..
        }
    ));
}

/// F1 (TOCTOU): the `entrypoint-hash` line must pin the digest of the
/// bytes the analysis actually consumed — never a second pathname read
/// taken after live discovery executed the payload. A payload that
/// rewrites itself during discovery still gets the analysis-time pin
/// (and fails closed at `run` when its current bytes differ).
#[test]
fn analyzed_digest_pins_analyzed_bytes_not_a_second_read() {
    let dir = std::env::temp_dir() // nosemgrep: rust.lang.security.temp-dir.temp-dir
        .join(format!(
            "mcp_writ_toctou_{}",
            crate::fspriv::unique_suffix()
        ));
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("server.py");
    let analyzed_bytes = b"# analyzed version\n";
    std::fs::write(&script, analyzed_bytes).unwrap();

    let analyzed = AnalyzedDigest {
        path: std::fs::canonicalize(&script).unwrap(),
        digest: crate::verifier::hash::hash_bytes(analyzed_bytes),
        binds_launch_image: false,
    };

    // The payload swapped its own bytes — what a hostile server does
    // while tools/list discovery runs it — before hashing runs.
    std::fs::write(&script, b"# rewritten during discovery\n").unwrap();

    let discovery = PayloadDiscovery {
        kind: PayloadKind::Source {
            interpreter: InterpreterKind::Python,
            path: script.clone(),
        },
    };
    let w = workload_hashes(
        &["python3".into(), script.to_string_lossy().into_owned()],
        &discovery,
        Some(&analyzed),
    );
    let entry = w
        .entrypoint
        .as_ref()
        .expect("the analyzed payload must still pin");
    assert_eq!(
        entry.hash_value, analyzed.digest,
        "the pin covers the analyzed bytes"
    );
    assert_ne!(
        entry.hash_value,
        crate::verifier::hash::hash_file(&script).unwrap(),
        "a second read would have certified the swapped content"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The same binding refuses to pin when the analyzed path and the
/// hash-time resolution name different objects — a PATH or filesystem
/// swap that moved the launch target.
#[test]
fn analyzed_digest_refused_when_payload_resolution_drifted() {
    let dir = std::env::temp_dir() // nosemgrep: rust.lang.security.temp-dir.temp-dir
        .join(format!(
            "mcp_writ_toctou_drift_{}",
            crate::fspriv::unique_suffix()
        ));
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("server.py");
    let other = dir.join("other.py");
    std::fs::write(&script, b"# current\n").unwrap();
    std::fs::write(&other, b"# analyzed\n").unwrap();

    let analyzed = AnalyzedDigest {
        path: std::fs::canonicalize(&other).unwrap(),
        digest: crate::verifier::hash::hash_bytes(b"# analyzed\n"),
        binds_launch_image: false,
    };
    let discovery = PayloadDiscovery {
        kind: PayloadKind::Source {
            interpreter: InterpreterKind::Python,
            path: script.clone(),
        },
    };
    let w = workload_hashes(
        &["python3".into(), script.to_string_lossy().into_owned()],
        &discovery,
        Some(&analyzed),
    );
    assert!(
        w.entrypoint.is_none(),
        "drifted analysis must not pin: {w:?}"
    );
    assert!(
        w.unbound_reasons
            .iter()
            .any(|r| r.contains("cannot be bound")),
        "the drift is recorded as an unbound reason: {:?}",
        w.unbound_reasons
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The argv[0] image the analysis already read is pinned from its digest
/// when it still resolves to the same object — `binds_launch_image`
/// marks that identity.
#[test]
fn analyzed_launch_image_binds_the_binary_pin() {
    let dir = std::env::temp_dir() // nosemgrep: rust.lang.security.temp-dir.temp-dir
        .join(format!(
            "mcp_writ_toctou_bin_{}",
            crate::fspriv::unique_suffix()
        ));
    std::fs::create_dir_all(&dir).unwrap();
    let exe = dir.join("server.bin");
    std::fs::write(&exe, b"analyzed image").unwrap();

    let analyzed = AnalyzedDigest {
        path: std::fs::canonicalize(&exe).unwrap(),
        digest: crate::verifier::hash::hash_bytes(b"analyzed image"),
        binds_launch_image: true,
    };
    // Mutate after analysis: the pin still names the analyzed bytes.
    std::fs::write(&exe, b"post-discovery image").unwrap();

    let argv = vec![exe.to_string_lossy().into_owned()];
    let discovery = discover_from_argv(&argv);
    let w = workload_hashes(&argv, &discovery, Some(&analyzed));
    let binary = w.binary.as_ref().expect("the launch image must pin");
    assert_eq!(binary.hash_value, analyzed.digest);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `workload_hashes` carries the path facts the runtime seeds need:
/// the resolved launch image (what `binary-hash` names), the resolved
/// payload (what `entrypoint-hash` names), and the uncanonicalized
/// `argv[0]` spelling a venv layout keys on.
#[test]
fn workload_hashes_carry_resolved_and_spelled_paths() {
    if crate::workload::resolve_command_path("python3").is_err() {
        return;
    }
    let dir = std::env::temp_dir() // nosemgrep: rust.lang.security.temp-dir.temp-dir
        .join(format!(
            "mcp_writ_seedpaths_{}",
            crate::fspriv::unique_suffix()
        ));
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("server.py");
    std::fs::write(&script, "print(1)\n").unwrap();

    let argv = vec!["python3".into(), script.to_string_lossy().into_owned()];
    let w = workload_hashes(&argv, &discover_from_argv(&argv), None);
    let interp = w
        .interpreter_path
        .clone()
        .expect("the launch image resolved");
    let spelled = w.spelled_path.clone().expect("the argv0 spelling resolved");
    assert!(interp.is_absolute() && spelled.is_absolute(), "{w:?}");
    assert!(
        crate::workload::same_file(&interp, &spelled),
        "spelled and resolved name the same image: {w:?}"
    );
    let payload = w.payload_path.clone().expect("the payload resolved");
    assert!(
        crate::workload::same_file(&payload, &script),
        "payload_path names the payload the pin binds: {w:?}"
    );

    // `-m` leaves the payload unbound but the launch paths still
    // resolve — and the launch still runs CPython, so the family is
    // read from argv: `-m` is how the real Python servers start and
    // their drafts need the same interpreter-derived seeds.
    let argv = vec!["python3".into(), "-m".into(), "somemod".into()];
    let w = workload_hashes(&argv, &discover_from_argv(&argv), None);
    assert_eq!(w.interpreter, Some(InterpreterKind::Python), "{w:?}");
    assert!(w.interpreter_path.is_some(), "{w:?}");
    assert!(w.spelled_path.is_some(), "{w:?}");
    assert!(w.payload_path.is_none(), "{w:?}");

    // A launch naming no modeled family (`env` delegates argv[0])
    // stays family-less: nothing classifies it, nothing seeds.
    let argv = vec![
        "env".into(),
        "FOO=1".into(),
        "python3".into(),
        "s.py".into(),
    ];
    let w = workload_hashes(&argv, &discover_from_argv(&argv), None);
    assert_eq!(w.interpreter, None, "{w:?}");

    let _ = std::fs::remove_dir_all(&dir);
}

/// A venv `bin/python` symlink resolves to the base image for the pin,
/// but the spelled path keeps the venv location — where the
/// interpreter's own prefix discovery (`pyvenv.cfg`, the
/// `site-packages` layout) starts from. Unix-only: symlink creation.
#[cfg(unix)]
#[test]
fn spelled_path_keeps_the_venv_symlink_location() {
    let Ok(base) = crate::workload::resolve_command_path("python3") else {
        return;
    };
    let dir = std::env::temp_dir() // nosemgrep: rust.lang.security.temp-dir.temp-dir
        .join(format!(
            "mcp_writ_venvspell_{}",
            crate::fspriv::unique_suffix()
        ));
    let venv_bin = dir.join(".venv/bin");
    std::fs::create_dir_all(&venv_bin).unwrap();
    let link = venv_bin.join("python");
    std::os::unix::fs::symlink(&base, &link).unwrap();
    let script = dir.join("server.py");
    std::fs::write(&script, "print(1)\n").unwrap();

    let argv = vec![
        link.to_string_lossy().into_owned(),
        script.to_string_lossy().into_owned(),
    ];
    let w = workload_hashes(&argv, &discover_from_argv(&argv), None);
    assert_eq!(
        w.interpreter,
        Some(InterpreterKind::Python),
        "venv python argv0 classifies as Python: {w:?}"
    );
    assert_eq!(
        w.spelled_path.as_deref(),
        Some(link.as_path()),
        "the spelled path is the venv link, not its target: {w:?}"
    );
    assert!(
        w.interpreter_path
            .as_deref()
            .is_some_and(|p| crate::workload::same_file(p, &base)),
        "the resolved path follows the symlink to the base image: {w:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// `../venv/bin/python` keeps the venv symlink but not the `..`: read grants
/// are derived from this path, and a `..` in one would name another tree.
#[cfg(unix)]
#[test]
fn spelled_launch_path_resolves_parent_refs_but_not_the_executable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = std::fs::canonicalize(dir.path()).unwrap();
    for d in ["work", "venv/bin", "base"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    std::fs::copy("/bin/sh", root.join("base/python3")).unwrap();
    std::os::unix::fs::symlink(root.join("base/python3"), root.join("venv/bin/python")).unwrap();
    let argv0 = root.join("work/../venv/bin/python");
    let argv = vec![argv0.to_string_lossy().into_owned()];
    let hashes = workload_hashes(&argv, &discover_from_argv(&argv), None);
    assert_eq!(hashes.spelled_path, Some(root.join("venv/bin/python")));
    assert_eq!(hashes.interpreter_path, Some(root.join("base/python3")));
}

/// A JavaScript file that costs more look-ahead than its limit proves
/// nothing: every tool found so far is incomplete, and the file says why.
#[test]
fn javascript_past_its_work_limit_is_incomplete() {
    let source = r#"server.tool("a", () => 1); server.tool("b", () => 2);"#;
    let at =
        |work| analyze_source_within(Path::new("server.js"), InterpreterKind::Node, source, work);
    let whole = at(MIN_JS_LEX_WORK_BYTES);
    assert_eq!(whole.tools.len(), 2);
    assert!(whole.tools.iter().all(|t| t.bound && t.complete));
    for work in 0..source.len() / 2 {
        let cut = at(work);
        assert!(cut.tools.iter().all(|t| !t.complete), "limit {work}");
        assert_eq!(
            cut.warnings
                .iter()
                .filter(|w| w.contains("work limit"))
                .count(),
            1,
            "limit {work}: {:?}",
            cut.warnings
        );
    }
}

/// Each of these costs the square of its length: every look-ahead runs to the
/// end of the file and starts again at the next token. Reaching the limit
/// shows that the look-ahead is counted.
#[test]
fn repeated_unclosed_javascript_reaches_the_work_limit() {
    let reached = |unit: &str| {
        let source = unit.repeat(64 * 1024 / unit.len());
        let limit = source.len() * LEX_WORK_INPUT_MULTIPLIER;
        analyze_source_within(Path::new("s.js"), InterpreterKind::Node, &source, limit)
            .warnings
            .iter()
            .any(|w| w.contains("work limit"))
    };
    let uncounted: Vec<&str> = [
        "function a(",
        "async function a(",
        "const a = (",
        "function a(): {",
        "\\\"",
    ]
    .into_iter()
    .filter(|unit| !reached(unit))
    .collect();
    assert_eq!(uncounted, Vec::<&str>::new());
}

#[test]
fn work_limit_ends_with_the_analysis() {
    let hostile = "function a(".repeat(1000);
    let path = Path::new("s.js");
    analyze_source_within(path, InterpreterKind::Node, &hostile, 1);
    let clean = r#"server.tool("a", () => 1);"#;
    let after = js_bind::bind_js(&js_bind::JsFile::new(clean, false)).0;
    assert!(after.iter().any(|b| b.bound), "{after:?}");
}

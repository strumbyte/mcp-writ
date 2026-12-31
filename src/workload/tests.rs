//! Workload command-resolution and interpreter-grammar tests.

use super::*;

#[test]
fn test_inline_eval_ignores_payload_args() {
    let argv = vec![
        "python".into(),
        "server.py".into(),
        "--command".into(),
        "payload".into(),
    ];
    assert!(!argv_contains_inline_eval(&argv));
    let argv = vec!["python".into(), "-c".into(), "print(1)".into()];
    assert!(argv_contains_inline_eval(&argv));
    // Node's print-eval and perl's feature-eval classify as inline eval;
    // the same spellings on other families are not evaluation.
    let argv = vec!["node".into(), "-p".into(), "1+1".into()];
    assert!(argv_contains_inline_eval(&argv));
    // `-pe` is node's combined print-eval form (`-ep`/`-pie` are not
    // valid options) — the next argument is code, not a payload file.
    let argv = vec!["node".into(), "-pe".into(), "console.log(1)".into()];
    assert!(argv_contains_inline_eval(&argv));
    assert_eq!(first_payload_arg(&argv), Some("console.log(1)"));
    let argv = vec!["node".into(), "--print".into(), "1+1".into()];
    assert!(argv_contains_inline_eval(&argv));
    let argv = vec!["perl".into(), "-E".into(), "say 1".into()];
    assert!(argv_contains_inline_eval(&argv));
    let argv = vec!["perl".into(), "-p".into(), "script.pl".into()];
    assert!(!argv_contains_inline_eval(&argv));
    assert_eq!(first_payload_arg(&argv), Some("script.pl"));
    let argv = vec!["python".into(), "-E".into(), "server.py".into()];
    assert!(!argv_contains_inline_eval(&argv));
    assert_eq!(first_payload_arg(&argv), Some("server.py"));
}

#[test]
fn test_inline_eval_attached_and_equals_forms() {
    // Equals spellings on modeled interpreter families.
    for argv in [
        vec!["node".into(), "--eval=x".into()],
        vec!["node".into(), "--command=x".into()],
    ] {
        assert!(argv_contains_inline_eval(&argv), "{argv:?}");
    }
    // Model-unknown argv0: eval spellings are plain arguments — a
    // native binary's `-c config.yaml` / `--eval=x` is not inline eval.
    for argv in [
        vec!["someserver".into(), "--eval=x".into()],
        vec!["someserver".into(), "-c".into(), "config.yaml".into()],
    ] {
        assert!(!argv_contains_inline_eval(&argv), "{argv:?}");
    }
    // On non-Python/Node families the bare letters are other options:
    // `sh -e` is errexit, `perl -c` / `ruby -c` are syntax checks —
    // their eval spellings come from the cluster parsers. Node's
    // `-c`/`--check` is a syntax check too: the script stays the
    // payload, so the launch binds instead of reading as eval.
    for argv in [
        vec!["sh".into(), "-e".into(), "script.sh".into()],
        vec!["perl".into(), "-c".into(), "script.pl".into()],
        vec!["ruby".into(), "-c".into(), "script.rb".into()],
        vec!["node".into(), "-c".into(), "server.js".into()],
        vec!["node".into(), "--check".into(), "server.js".into()],
    ] {
        assert!(!argv_contains_inline_eval(&argv), "{argv:?}");
    }
    for argv in [
        vec!["node".into(), "-c".into(), "server.js".into()],
        vec!["node".into(), "--check".into(), "server.js".into()],
    ] {
        assert_eq!(first_payload_arg(&argv), Some("server.js"), "{argv:?}");
    }
    // `+`-prefixed shell options are flags too — `+e` disables
    // errexit and `+o`/`+O` take an operand — so a `+` token must
    // not become the payload boundary and hide a later `-c`.
    for argv in [
        vec!["bash".into(), "+e".into(), "-c".into(), "x".into()],
        vec![
            "bash".into(),
            "+o".into(),
            "errexit".into(),
            "-c".into(),
            "x".into(),
        ],
        vec![
            "bash".into(),
            "+eo".into(),
            "pipefail".into(),
            "-c".into(),
            "x".into(),
        ],
    ] {
        assert!(argv_contains_inline_eval(&argv), "{argv:?}");
    }
    // PowerShell and cmd take their command strings through their own
    // spellings; `pwsh -File` is a payload, not eval.
    for argv in [
        vec!["pwsh".into(), "-c".into(), "x".into()],
        vec!["powershell.exe".into(), "-Command".into(), "x".into()],
        vec!["pwsh".into(), "-EncodedCommand".into(), "eA==".into()],
        // Unambiguous prefixes bind too — `-Comm`, `-Enc`, and a
        // `:`-attached operand on an abbreviated name.
        vec!["pwsh".into(), "-Comm".into(), "x".into()],
        vec!["pwsh".into(), "-EN".into(), "eA==".into()],
        vec!["pwsh".into(), "-Command:x".into()],
        // `-ec`/`-cwa` are documented aliases that are not prefixes of
        // their canonical names; `-CommandWithArgs` runs its operand.
        vec!["pwsh".into(), "-ec".into(), "eA==".into()],
        vec!["pwsh".into(), "-cwa".into(), "x".into()],
        vec!["pwsh".into(), "-CommandWithArgs".into(), "x".into()],
        vec!["cmd".into(), "/c".into(), "dir".into()],
        vec!["cmd.exe".into(), "/K".into(), "dir".into()],
        // `/r` runs the command too, and the switch accepts the
        // command text concatenated onto it.
        vec!["cmd".into(), "/R".into(), "dir".into()],
        vec!["cmd".into(), "/cdir".into()],
    ] {
        assert!(argv_contains_inline_eval(&argv), "{argv:?}");
    }
    let argv = vec!["pwsh".into(), "-File".into(), "server.ps1".into()];
    assert!(!argv_contains_inline_eval(&argv));
    // Windows PowerShell (`powershell.exe`, unlike `pwsh`) binds a
    // positional non-script argument as an implicit `-Command`.
    for argv in [
        vec!["powershell".into(), "Get-Process".into()],
        vec![
            "powershell.exe".into(),
            "-NoProfile".into(),
            "Get-Process".into(),
        ],
    ] {
        assert!(argv_contains_inline_eval(&argv), "{argv:?}");
    }
    // `pwsh` keeps requiring `-Command`, a `.ps1` payload is always a
    // script, and `-File` marks its operand a file at any extension.
    for argv in [
        vec!["pwsh".into(), "Get-Process".into()],
        vec!["powershell".into(), "server.ps1".into()],
        vec!["powershell".into(), "SERVER.PS1".into()],
        vec!["powershell".into(), "-File".into(), "bootstrap".into()],
    ] {
        assert!(!argv_contains_inline_eval(&argv), "{argv:?}");
    }
    // Operand-taking options must not swallow the eval flag — their
    // operand is consumed, but the scan continues past it. PowerShell
    // parameters match case-insensitively (`-EP`, `-WD`); ruby's
    // `-C`/`-X`/`-E` take their operand like `-I`/`-r` do.
    for argv in [
        vec![
            "pwsh".into(),
            "-EP".into(),
            "Bypass".into(),
            "-c".into(),
            "x".into(),
        ],
        vec![
            "pwsh".into(),
            "-WorkingDirectory".into(),
            "dir".into(),
            "-Command".into(),
            "x".into(),
        ],
        // An abbreviated operand-taking flag (`-Work` →
        // `-WorkingDirectory`) must consume its operand the same way,
        // or `dir` would pose as the payload and hide `-c`. `-WD` and
        // `-Of` are documented aliases that are not prefixes of the
        // canonical names.
        vec![
            "pwsh".into(),
            "-Work".into(),
            "dir".into(),
            "-c".into(),
            "x".into(),
        ],
        vec![
            "pwsh".into(),
            "-WD".into(),
            "dir".into(),
            "-c".into(),
            "x".into(),
        ],
        vec![
            "pwsh".into(),
            "-Of".into(),
            "Text".into(),
            "-c".into(),
            "x".into(),
        ],
        vec![
            "ruby".into(),
            "-C".into(),
            "dir".into(),
            "-e".into(),
            "x".into(),
        ],
        vec![
            "ruby".into(),
            "-X".into(),
            "dir".into(),
            "-e".into(),
            "x".into(),
        ],
        vec![
            "ruby".into(),
            "-E".into(),
            "utf-8".into(),
            "-e".into(),
            "x".into(),
        ],
    ] {
        assert!(argv_contains_inline_eval(&argv), "{argv:?}");
    }
    // A cluster whose trailing letter takes an operand consumes the
    // next token — the eval scan must reach past it to a later flag.
    for argv in [
        vec![
            "bash".into(),
            "-eo".into(),
            "pipefail".into(),
            "-c".into(),
            "echo hi".into(),
        ],
        vec![
            "python".into(),
            "-BW".into(),
            "ignore".into(),
            "-c".into(),
            "print(1)".into(),
        ],
    ] {
        assert!(argv_contains_inline_eval(&argv), "{argv:?}");
    }
    // Attached/clustered CPython spellings (`-c'x'`, `-Ec'x'`).
    for argv in [
        vec!["python".into(), "-cprint(1)".into()],
        vec!["python".into(), "-Ecprint(1)".into()],
        vec!["python".into(), "-Bdc".into(), "print(1)".into()],
    ] {
        assert!(argv_contains_inline_eval(&argv), "{argv:?}");
    }
    // `-Wignore` / `-X dev` style operands are not eval.
    let argv = vec!["python".into(), "-Wignore".into(), "server.py".into()];
    assert!(!argv_contains_inline_eval(&argv));
    // Node's `--print=`; bare `-p`/`--print` stay scoped to node.
    let argv = vec!["node".into(), "--print=1+1".into()];
    assert!(argv_contains_inline_eval(&argv));
    let argv = vec!["perl".into(), "--print".into(), "script.pl".into()];
    assert!(!argv_contains_inline_eval(&argv));
    // perl concatenated eval (`-e'x'`, `-pe'x'`, `-nE'x'`); `-M`/`-I`
    // operands end the flag run (`-MTime::HiRes` is not eval).
    for argv in [
        vec!["perl".into(), "-eprint 1".into()],
        vec!["perl".into(), "-pes/x/y/".into()],
        vec!["perl".into(), "-nEsay 1".into()],
        vec!["perl".into(), "-wleprint 1".into()],
    ] {
        assert!(argv_contains_inline_eval(&argv), "{argv:?}");
    }
    for argv in [
        vec!["perl".into(), "-MTime::HiRes".into(), "script.pl".into()],
        vec!["perl".into(), "-Ilib".into(), "script.pl".into()],
    ] {
        assert!(!argv_contains_inline_eval(&argv), "{argv:?}");
    }
    // ruby clustered `-e`; `-Eutf-8` is encoding, not eval.
    for argv in [
        vec!["ruby".into(), "-eputs 1".into()],
        vec!["ruby".into(), "-weputs 1".into()],
    ] {
        assert!(argv_contains_inline_eval(&argv), "{argv:?}");
    }
    let argv = vec!["ruby".into(), "-Eutf-8".into(), "server.rb".into()];
    assert!(!argv_contains_inline_eval(&argv));
    // POSIX shells cluster options and `-c` takes the command string:
    // `-ec`/`-lc`/`-xc` and the attached `-c'x'` are inline eval.
    for argv in [
        vec!["sh".into(), "-ec".into(), "echo hi".into()],
        vec!["bash".into(), "-lc".into(), "echo hi".into()],
        vec!["dash".into(), "-xc".into(), "echo hi".into()],
        vec!["zsh".into(), "-cecho hi".into()],
    ] {
        assert!(argv_contains_inline_eval(&argv), "{argv:?}");
    }
    // `-o`/`-O` take an operand, so a `c` inside their token tail is
    // the option's value, not a flag; and `-o` consumes the next argv
    // token, leaving a later `-c` detectable.
    for argv in [
        vec!["bash".into(), "-oc".into(), "echo hi".into()],
        vec!["bash".into(), "-Ox".into(), "script.sh".into()],
        // `sh -ex script.sh` runs the file with errexit+xtrace — no `c`.
        vec!["sh".into(), "-ex".into(), "script.sh".into()],
    ] {
        assert!(!argv_contains_inline_eval(&argv), "{argv:?}");
    }
    let argv = vec![
        "sh".into(),
        "-o".into(),
        "errexit".into(),
        "-c".into(),
        "echo hi".into(),
    ];
    assert!(argv_contains_inline_eval(&argv));
    // Non-interpreter argv0: attached single-dash spellings are not
    // assumed eval (a Go-style `-config` is a file operand, not code).
    let argv = vec!["myserver".into(), "-config.yaml".into()];
    assert!(!argv_contains_inline_eval(&argv));
}

#[test]
fn test_resolved_exe_second_grammar_spelling() {
    // A renamed alias: argv[0] is uninformative, but the resolved
    // image's file name names the interpreter family.
    let resolved = Path::new("/usr/bin/python3.12");
    let argv = vec!["worker".into(), "-c".into(), "print(1)".into()];
    assert!(argv_contains_inline_eval_with_exe(&argv, Some(resolved)));
    // The spelled argv[0] alone sees no modeled family.
    assert!(!argv_contains_inline_eval(&argv));

    let argv = vec!["worker".into(), "server.py".into()];
    assert_eq!(
        first_payload_arg_with_exe(&argv, Some(resolved)),
        Some("server.py")
    );

    // Node preload flags under the resolved name.
    let node = Path::new("/usr/bin/node");
    let argv = vec![
        "worker".into(),
        "-r".into(),
        "stub.cjs".into(),
        "index.js".into(),
    ];
    assert!(node_preload_flags_present_with_exe(&argv, Some(node)));
    assert_eq!(
        first_payload_arg_with_exe(&argv, Some(node)),
        Some("index.js")
    );
}

#[test]
fn test_resolved_exe_conflicting_grammar_fails_closed() {
    // Cross-family disagreement fails closed: a shell reads `-o x`
    // as an option operand while python reads `x` as the payload —
    // the boundary is ambiguous, not guessed.
    let bash = Path::new("/bin/bash");
    let argv = vec!["python3".into(), "-o".into(), "x".into()];
    assert_eq!(first_payload_arg_index_with_exe(&argv, Some(bash)), None);
    assert!(payload_boundary_blocker_with_exe(&argv, Some(bash)).is_some());

    // Eval under EITHER reading still classifies as eval — the
    // spelled grammar's `-c` reads eval even though the resolved
    // image names python.
    let python = Path::new("/usr/bin/python3.12");
    let argv = vec!["bash".into(), "-c".into(), "echo hi".into()];
    assert!(argv_contains_inline_eval_with_exe(&argv, Some(python)));

    // A module spelling under the resolved python grammar.
    let argv = vec!["worker".into(), "-m".into(), "http.server".into()];
    assert!(payload_is_module_with_exe(&argv, Some(python)));
}

#[test]
fn test_node_preload_flags() {
    // Separated and equals spellings before the payload.
    for argv in [
        vec![
            "node".into(),
            "-r".into(),
            "stub.cjs".into(),
            "index.js".into(),
        ],
        vec![
            "node".into(),
            "--require".into(),
            "stub.cjs".into(),
            "index.js".into(),
        ],
        vec![
            "node".into(),
            "--require=stub.cjs".into(),
            "index.js".into(),
        ],
        vec!["node".into(), "--import=mod.mjs".into(), "index.js".into()],
        vec![
            "node".into(),
            "--loader".into(),
            "ts-node".into(),
            "index.js".into(),
        ],
        vec![
            "node".into(),
            "--experimental-loader=esm.mjs".into(),
            "index.js".into(),
        ],
    ] {
        assert!(node_preload_flags_present(&argv), "{argv:?}");
    }
    // A `--require` after the payload is the script's own argument, and
    // the flags are node-only.
    let argv = vec![
        "node".into(),
        "server.js".into(),
        "--require".into(),
        "x".into(),
    ];
    assert!(!node_preload_flags_present(&argv));
    let argv = vec![
        "ruby".into(),
        "-r".into(),
        "json".into(),
        "server.rb".into(),
    ];
    assert!(!node_preload_flags_present(&argv));
    let argv = vec!["node".into(), "index.js".into()];
    assert!(!node_preload_flags_present(&argv));
}

#[test]
fn test_python_attached_module_is_payload_boundary() {
    // `python -m<mod>` glues the module to the flag — the module token
    // is the executable payload, and later tokens are its arguments.
    let argv = vec!["python".into(), "-mhttp.server".into(), "8080".into()];
    assert_eq!(first_payload_arg(&argv), Some("-mhttp.server"));
    assert!(!argv_contains_inline_eval(&argv));
    // The separated spelling keeps resolving to the module name.
    let argv = vec!["python".into(), "-m".into(), "http.server".into()];
    assert_eq!(first_payload_arg(&argv), Some("http.server"));
    // Scoped to CPython — perl's `-m` consumes its operand separately.
    let argv = vec!["perl".into(), "-mFoo".into(), "script.pl".into()];
    assert_eq!(first_payload_arg(&argv), Some("script.pl"));
}

#[test]
fn test_first_payload_arg_skips_option_operands() {
    // `node --require stub.cjs index.js`: the preload is --require's
    // operand — the payload is the script after it.
    let argv = vec![
        "node".into(),
        "--require".into(),
        "stub.cjs".into(),
        "index.js".into(),
    ];
    assert_eq!(first_payload_arg(&argv), Some("index.js"));
    let argv = vec![
        "node".into(),
        "-r".into(),
        "stub.cjs".into(),
        "--watch".into(),
        "index.js".into(),
    ];
    assert_eq!(first_payload_arg(&argv), Some("index.js"));
    // `--flag=value` carries its operand inline.
    let argv = vec![
        "node".into(),
        "--require=stub.cjs".into(),
        "index.js".into(),
    ];
    assert_eq!(first_payload_arg(&argv), Some("index.js"));
    // CPython `-W` / `-X` take an operand; attached `-Wignore` does not
    // consume the next token.
    let argv = vec![
        "python".into(),
        "-W".into(),
        "ignore".into(),
        "server.py".into(),
    ];
    assert_eq!(first_payload_arg(&argv), Some("server.py"));
    let argv = vec!["python".into(), "-Wignore".into(), "server.py".into()];
    assert_eq!(first_payload_arg(&argv), Some("server.py"));
    // `-m` is not in the table: after its operand the remaining tokens
    // are the module's own arguments, so `-c` there is not inline eval.
    let argv = vec![
        "python".into(),
        "-m".into(),
        "mod".into(),
        "-c".into(),
        "x".into(),
    ];
    assert_eq!(first_payload_arg(&argv), Some("mod"));
    assert!(!argv_contains_inline_eval(&argv));
    // An operand-skipping flag still delimits the eval scan.
    let argv = vec![
        "python".into(),
        "-W".into(),
        "ignore".into(),
        "-c".into(),
        "print(1)".into(),
    ];
    assert!(argv_contains_inline_eval(&argv));
    // Clustered spellings whose final letter takes an operand consume
    // the next token too — the operand is not the payload.
    let argv = vec![
        "bash".into(),
        "-eo".into(),
        "pipefail".into(),
        "script.sh".into(),
    ];
    assert_eq!(first_payload_arg(&argv), Some("script.sh"));
    let argv = vec![
        "python".into(),
        "-BW".into(),
        "ignore".into(),
        "server.py".into(),
    ];
    assert_eq!(first_payload_arg(&argv), Some("server.py"));
    // A cluster ending in a live `-m` bounds the scan at the module
    // name on the next token, like bare `-m` does.
    let argv = vec![
        "python".into(),
        "-Bm".into(),
        "http.server".into(),
        "8080".into(),
    ];
    assert_eq!(first_payload_arg(&argv), Some("http.server"));
    assert!(python_cluster_names_module("-Bm"));
    // `-Wm` is `-W` with attached operand `m`, not a module flag.
    assert!(!python_cluster_names_module("-Wm"));
    let argv = vec!["python".into(), "-Wm".into(), "server.py".into()];
    assert_eq!(first_payload_arg(&argv), Some("server.py"));
    // `-cm` is `-c` with the command string `m` — eval, not a module
    // flag; the token must not become a payload boundary that hides
    // the eval letter from the scan.
    assert!(!python_cluster_names_module("-cm"));
    let argv = vec!["python".into(), "-cm".into()];
    assert!(argv_contains_inline_eval(&argv));
    // An attached module name may itself end in `m` — `-Bmplatform`
    // is `-B` + module `platform`, so the boundary stays on the
    // token; only a live `m` as the body's final byte moves it to
    // the next argument.
    let argv = vec!["python".into(), "-mplatform".into(), "8080".into()];
    assert_eq!(first_payload_arg_index(&argv), Some(1));
    let argv = vec!["python".into(), "-Bmplatform".into(), "8080".into()];
    assert_eq!(first_payload_arg_index(&argv), Some(1));
    let argv = vec!["python".into(), "-mm".into(), "8080".into()];
    assert_eq!(first_payload_arg_index(&argv), Some(1));
}

#[test]
fn test_interpreter_specific_operand_flags() {
    // `perl -I lib -e 'code'`: -I consumes `lib`, so the scan must reach
    // `-e` — otherwise inline eval runs unpinned at `run` time too.
    let argv = vec![
        "perl".into(),
        "-I".into(),
        "lib".into(),
        "-e".into(),
        "print 1".into(),
    ];
    assert!(argv_contains_inline_eval(&argv));
    let argv = vec!["perl".into(), "-I".into(), "lib".into(), "script.pl".into()];
    assert_eq!(first_payload_arg(&argv), Some("script.pl"));
    // perl `-M`/`-m` take a module operand but option scanning continues.
    let argv = vec![
        "perl".into(),
        "-M".into(),
        "Foo".into(),
        "-e".into(),
        "print 1".into(),
    ];
    assert!(argv_contains_inline_eval(&argv));
    let argv = vec![
        "ruby".into(),
        "-I".into(),
        "lib".into(),
        "-e".into(),
        "puts 1".into(),
    ];
    assert!(argv_contains_inline_eval(&argv));
    // Versioned Ruby names (Debian `ruby3.3`, `ruby2.7`) get the same
    // operand handling.
    let argv = vec![
        "ruby3.3".into(),
        "-I".into(),
        "lib".into(),
        "-e".into(),
        "puts 1".into(),
    ];
    assert!(argv_contains_inline_eval(&argv));
    // A non-version suffix (`rubyfoo`) must not match.
    let argv = vec!["rubyfoo".into(), "-I".into(), "lib".into()];
    assert_eq!(first_payload_arg(&argv), Some("lib"));
    // CPython's `-I` is a flag (isolated mode), not operand-taking.
    let argv = vec!["python".into(), "-I".into(), "server.py".into()];
    assert_eq!(first_payload_arg(&argv), Some("server.py"));
    // CPython 2's `-Q` division flag consumes the next token — its
    // operand must not pose as the payload and hide a later `-c`.
    let argv = vec![
        "python2".into(),
        "-Q".into(),
        "new".into(),
        "-c".into(),
        "x".into(),
    ];
    assert!(argv_contains_inline_eval(&argv));
    // perl `-Ilib` (attached) does not consume the next token.
    let argv = vec!["perl".into(), "-Ilib".into(), "script.pl".into()];
    assert_eq!(first_payload_arg(&argv), Some("script.pl"));
    // Operand tables are per family: spellings that take an operand
    // on Node/CPython are plain flags elsewhere — `bash -r` is
    // restricted mode and `perl -W` is warnings, so the next token
    // stays the payload script.
    let argv = vec!["bash".into(), "-r".into(), "script.sh".into()];
    assert_eq!(first_payload_arg(&argv), Some("script.sh"));
    let argv = vec!["perl".into(), "-W".into(), "script.pl".into()];
    assert_eq!(first_payload_arg(&argv), Some("script.pl"));
}

#[test]
fn test_unknown_long_option_fails_closed_as_unbound() {
    // A `--long` option with no `=value` on a family whose option
    // grammar is modeled may consume the next token — the payload
    // boundary is ambiguous, so the workload reports unbound.
    for argv in [
        vec!["node".into(), "--unknown-opt".into(), "server.js".into()],
        vec!["python3".into(), "--unknown-opt".into(), "server.py".into()],
        vec!["bash".into(), "--unknown-opt".into(), "server.sh".into()],
        vec!["perl".into(), "--unknown-opt".into(), "server.pl".into()],
        vec!["ruby".into(), "--unknown-opt".into(), "server.rb".into()],
    ] {
        assert_eq!(first_payload_arg_index(&argv), None, "{argv:?}");
    }
    // …and a later inline-eval flag cannot bypass the refusal: an
    // unbound boundary widens the eval scan to the whole argv.
    let argv = vec![
        "node".into(),
        "--unknown-opt".into(),
        "server.js".into(),
        "--eval".into(),
        "x".into(),
    ];
    assert_eq!(first_payload_arg_index(&argv), None);
    assert!(argv_contains_inline_eval(&argv));
    // `--flag=value` carries its operand inline — unambiguous.
    let argv = vec!["node".into(), "--unknown-opt=1".into(), "server.js".into()];
    assert_eq!(first_payload_arg_index(&argv), Some(2));
    // Recognized valueless and operand-taking long options still bind.
    let argv = vec![
        "node".into(),
        "--preserve-symlinks".into(),
        "server.js".into(),
    ];
    assert_eq!(first_payload_arg_index(&argv), Some(2));
    let argv = vec!["node".into(), "--watch".into(), "server.js".into()];
    assert_eq!(first_payload_arg_index(&argv), Some(2));
    // Node `--no-<flag>` boolean negations are valueless by prefix —
    // they do not consume the script token.
    let argv = vec![
        "node".into(),
        "--no-network-family-autoselection".into(),
        "server.js".into(),
    ];
    assert_eq!(first_payload_arg_index(&argv), Some(2));
    // Common valueless flags keep the boundary unambiguous.
    for flag in [
        "--permission",
        "--allow-child-process",
        "--disallow-code-generation-from-strings",
        "--trace-uncaught",
        "--abort-on-uncaught-exception",
    ] {
        let argv = vec!["node".into(), flag.into(), "server.js".into()];
        assert_eq!(first_payload_arg_index(&argv), Some(2), "{flag}");
    }
    // `payload_boundary_blocker` names the option behind an ambiguous
    // boundary; a plain no-payload argv reports no blocker.
    let argv = vec!["node".into(), "--unknown-opt".into(), "server.js".into()];
    assert_eq!(
        payload_boundary_blocker(&argv).as_deref(),
        Some("--unknown-opt")
    );
    let argv = vec!["node".into(), "server.js".into()];
    assert_eq!(payload_boundary_blocker(&argv), None);
    // The negation prefix stays Node-scoped: on a modeled non-Node
    // family an unrecognized `--no-*` still fails closed.
    let argv = vec![
        "python3".into(),
        "--no-something".into(),
        "server.py".into(),
    ];
    assert_eq!(first_payload_arg_index(&argv), None);
    let argv = vec![
        "node".into(),
        "--require".into(),
        "stub.cjs".into(),
        "server.js".into(),
    ];
    assert_eq!(first_payload_arg_index(&argv), Some(3));
    // Unknown argv0 keeps the lenient boundary — not a modeled family.
    let argv = vec![
        "someserver".into(),
        "--unknown-opt".into(),
        "payload".into(),
    ];
    assert_eq!(first_payload_arg_index(&argv), Some(2));
}

#[test]
fn test_interpreter_from_command() {
    assert_eq!(
        interpreter_from_command("python3"),
        Some(InterpreterKind::Python)
    );
    assert_eq!(
        interpreter_from_command("python3.12"),
        Some(InterpreterKind::Python)
    );
    // CPython 2.x and PyPy spellings share the Python option grammar.
    for name in ["python2", "python2.7", "pypy", "pypy2", "pypy3", "pypy3.10"] {
        assert_eq!(
            interpreter_from_command(name),
            Some(InterpreterKind::Python),
            "{name}"
        );
    }
    for name in ["python2", "pypy3"] {
        let argv = vec![name.into(), "-c".into(), "print(1)".into()];
        assert!(argv_contains_inline_eval(&argv), "{name}");
    }
    assert_eq!(
        interpreter_from_command("C:\\tools\\python.exe"),
        Some(InterpreterKind::Python)
    );
    assert_eq!(
        interpreter_from_command("py"),
        Some(InterpreterKind::Python)
    );
    assert_eq!(
        interpreter_from_command("/usr/bin/node"),
        Some(InterpreterKind::Node)
    );
    assert_eq!(interpreter_from_command("npx"), Some(InterpreterKind::Npx));
    assert_eq!(interpreter_from_command("server"), None);
}

/// The `command_stem`-keyed predicates must normalize `C:\...\x.exe`
/// spellings on every host — `Path::file_name` alone would keep the
/// whole backslash path as the stem on POSIX, splitting the family
/// classification from `interpreter_from_command`'s.
#[test]
fn test_command_stem_normalizes_windows_path_spellings() {
    assert!(is_perl_command(r"C:\tools\perl.exe"));
    assert!(is_ruby_command(r"C:\Ruby33\bin\ruby3.3.exe"));
    assert!(is_shell_command(r"C:\WINDOWS\system32\bash.EXE"));
    assert!(is_powershell_command(r"C:\tools\pwsh.exe"));
    assert!(is_cmd_command(r"C:\WINDOWS\system32\cmd.exe"));
    // Mixed separators and a bare name keep working.
    assert!(is_perl_command("C:/tools/perl.EXE"));
    assert!(!is_perl_command(r"C:\tools\python.exe"));
}

#[cfg(unix)]
#[test]
fn test_is_executable_file_needs_an_exec_bit() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("probe");
    std::fs::write(&file, "#!/bin/sh\n").expect("write");

    // A regular file without any execute bit is not runnable — a
    // shell skips it, so PATH resolution must too.
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("chmod 644");
    assert!(!is_executable_file(&file));

    for mode in [0o111, 0o755, 0o700] {
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).expect("chmod");
        assert!(is_executable_file(&file), "mode {mode:o}");
    }

    assert!(!is_executable_file(&dir.path().join("missing")));
    assert!(!is_executable_file(dir.path())); // not a regular file
}

#[cfg(unix)]
#[test]
fn test_resolve_launch_expands_shebang() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");
    let script = dir.path().join("entry");
    std::fs::write(&script, "#!/bin/sh -e\necho hi\n").expect("write script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");

    // expand_shebang=false keeps the historical direct-exec contract.
    let plain = resolve_launch(&script.to_string_lossy(), false).expect("resolve");
    assert!(same_file(&plain.exe, &script));
    assert_eq!(plain.argv_head, vec![script.to_string_lossy().into_owned()]);

    // expand_shebang=true resolves to the launch the kernel performs:
    // the interpreter is the exec image, the script its payload.
    let res = resolve_launch(&script.to_string_lossy(), true).expect("resolve");
    let argv = res.into_argv(&[script.to_string_lossy().into_owned(), "x".into()]);
    assert!(
        same_file(&res.exe, Path::new("/bin/sh")),
        "exe must be the shebang interpreter, got {}",
        res.exe.display()
    );
    assert_eq!(argv.len(), 4);
    assert_eq!(argv[1], "-e");
    assert_eq!(argv[2], script.to_string_lossy().into_owned());
    assert_eq!(argv[3], "x");
}

#[cfg(unix)]
#[test]
fn test_resolve_launch_env_shebang_resolves_via_path() {
    let selected = match resolve_command_path("python3") {
        Ok(path) => path,
        Err(e) => {
            crate::testutil::skip_unless_required(&format!(
                "python3 interpreter prerequisite absent on this host: {e}"
            ));
            return;
        }
    };
    // A PATH-selected script wrapper has its own shebang and would make
    // this fixture exercise nested-interpreter rejection instead of the
    // env-shebang expansion under test. Treat such hosts as lacking a
    // suitable python3 prerequisite.
    if std::fs::read(&selected)
        .map(|bytes| bytes.starts_with(b"#!"))
        .unwrap_or(true)
    {
        crate::testutil::skip_unless_required(&format!(
            "PATH-selected python3 is a script wrapper or unreadable, not a native interpreter: {}",
            selected.display()
        ));
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let script = dir.path().join("server.py");
    std::fs::write(&script, "#!/usr/bin/env python3\nprint(1)\n").expect("write");

    let res = resolve_launch(&script.to_string_lossy(), true).expect("resolve");
    let argv = res.into_argv(&[script.to_string_lossy().into_owned()]);
    assert_eq!(argv[0], "python3");
    assert_eq!(argv[1], script.to_string_lossy().into_owned());
    assert!(
        res.exe
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("python3")),
        "exe must be the env-selected interpreter, got {}",
        res.exe.display()
    );

    // `--split-string=S` carries its value after `=` like env's
    // own getopt, then the string splits into command + argv.
    std::fs::write(
        &script,
        "#!/usr/bin/env --split-string=python3 -V\nprint(1)\n",
    )
    .expect("write");
    let res = resolve_launch(&script.to_string_lossy(), true).expect("resolve");
    let argv = res.into_argv(&[script.to_string_lossy().into_owned()]);
    assert_eq!(argv[0], "python3");
    assert_eq!(argv[1], "-V");
    assert!(
        res.exe
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("python3")),
        "exe must be the env-selected interpreter, got {}",
        res.exe.display()
    );

    // A separate token after `--split-string` is NOT the `=` form:
    // the kernel hands `env` one argv element, so getopt sees the
    // unknown option `split-string python3` and `env` errors — the
    // resolver fails closed the same way.
    std::fs::write(&script, "#!/usr/bin/env --split-string python3\nprint(1)\n").expect("write");
    let err = match resolve_launch(&script.to_string_lossy(), true) {
        Err(e) => e,
        Ok(_) => panic!("a space-separated `--split-string` value must refuse"),
    };
    assert!(
        err.to_string().contains("unsupported 'env' option"),
        "unexpected refusal reason: {err}"
    );

    // An env option spelling the resolver cannot model fails closed.
    std::fs::write(&script, "#!/usr/bin/env -i python3\nprint(1)\n").expect("write");
    assert!(resolve_launch(&script.to_string_lossy(), true).is_err());

    // A longer name sharing the option's prefix is not the option —
    // getopt rejects it outright, so the resolver fails closed too.
    std::fs::write(&script, "#!/usr/bin/env --split-stringfoo\nprint(1)\n").expect("write");
    let err = match resolve_launch(&script.to_string_lossy(), true) {
        Err(e) => e,
        Ok(_) => panic!("a `--split-stringfoo` spelling must refuse"),
    };
    assert!(
        err.to_string().contains("unsupported 'env' option"),
        "unexpected refusal reason: {err}"
    );
}

/// `env <name>` resolves like `env` itself resolves it: a bare name
/// goes through PATH, an absolute spelling is used verbatim, and a
/// relative spelling carrying a path separator refuses — `env`
/// would exec it against the child's cwd, so a PATH join would pin
/// a file `env` never runs.
#[cfg(unix)]
#[test]
fn test_resolve_launch_env_command_separator_refuses() {
    let dir = tempfile::tempdir().expect("tempdir");
    let script = dir.path().join("entry");

    for line in ["#!/usr/bin/env sub/tool\n", "#!/usr/bin/env -S sub/tool\n"] {
        std::fs::write(&script, line).expect("write");
        let err = match resolve_launch(&script.to_string_lossy(), true) {
            Err(e) => e,
            Ok(_) => {
                panic!("a separator-carrying relative env command must refuse")
            }
        };
        assert!(
            err.to_string().contains("plain command name"),
            "line {line:?}: unexpected refusal reason: {err}"
        );
    }

    // An absolute env command is the file env execs directly.
    if let Some(sh) = search_path("sh") {
        std::fs::write(&script, format!("#!/usr/bin/env {}\n", sh.display())).expect("write");
        let res = resolve_launch(&script.to_string_lossy(), true).expect("resolve");
        assert!(
            same_file(&res.exe, &sh),
            "exe must be the env command's absolute spelling: {}",
            res.exe.display()
        );
    }
}

#[cfg(unix)]
#[test]
fn test_resolve_launch_no_shebang_is_direct() {
    let dir = tempfile::tempdir().expect("tempdir");
    let exe = dir.path().join("server.bin");
    std::fs::write(&exe, b"\x7fELF placeholder").expect("write");
    let res = resolve_launch(&exe.to_string_lossy(), true).expect("resolve");
    assert!(same_file(&res.exe, &exe));
    assert_eq!(res.argv_head, vec![exe.to_string_lossy().into_owned()]);
}

#[cfg(unix)]
#[test]
fn test_resolve_launch_refuses_nested_shebang_interpreter() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");

    // The interpreter the payload's shebang names is itself a `#!`
    // script (a shim delegating onward). The kernel would select a
    // third image at exec — outside the hash boundary — so a pinned
    // launch must refuse instead of pinning the middle hop.
    let shim = dir.path().join("shim");
    std::fs::write(&shim, "#!/bin/sh\nexec real \"$@\"\n").expect("write shim");
    std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).expect("chmod shim");

    let script = dir.path().join("entry");
    std::fs::write(&script, format!("#!{} -x\necho hi\n", shim.display())).expect("write script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
        .expect("chmod script");

    let err = match resolve_launch(&script.to_string_lossy(), true) {
        Err(e) => e,
        Ok(_) => panic!("nested shebang interpreter must refuse a pinned launch"),
    };
    assert!(
        err.to_string().contains("nested"),
        "unexpected refusal reason: {err}"
    );

    // The unpinned contract still resolves: the kernel expands the
    // whole chain at exec time, so nothing here needs to model it.
    let plain = resolve_launch(&script.to_string_lossy(), false).expect("unpinned resolve");
    assert!(same_file(&plain.exe, &script));
}

/// An interpreter whose own shebang is CRLF-terminated delegates
/// to a file the resolver cannot name — the kernel keeps the `\r`
/// in the interpreter path it execs — so the nested probe refuses
/// rather than strip and model a different file.
#[cfg(unix)]
#[test]
fn test_resolve_launch_refuses_cr_terminated_interpreter() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");

    let shim = dir.path().join("shim");
    std::fs::write(&shim, b"#!/bin/sh\r\n").expect("write shim");
    std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).expect("chmod shim");

    let script = dir.path().join("entry");
    std::fs::write(&script, format!("#!{}\necho hi\n", shim.display())).expect("write script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
        .expect("chmod script");

    let err = match resolve_launch(&script.to_string_lossy(), true) {
        Err(e) => e,
        Ok(_) => panic!("a CR-terminated interpreter shebang must refuse"),
    };
    assert!(
        err.to_string().contains("CR-terminated"),
        "unexpected refusal reason: {err}"
    );
}

/// An interpreter whose first bytes open with `#!` but whose line
/// cannot be parsed (invalid UTF-8) is a script the resolver cannot
/// model — the launch must refuse rather than treat the failed
/// parse as "no shebang" and pin a script as the exec image.
#[cfg(unix)]
#[test]
fn test_resolve_launch_refuses_unparseable_shebang_interpreter() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");

    let shim = dir.path().join("shim");
    std::fs::write(&shim, b"#!\xff\xfe\n").expect("write shim");
    std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).expect("chmod shim");

    let script = dir.path().join("entry");
    std::fs::write(&script, format!("#!{}\necho hi\n", shim.display())).expect("write script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
        .expect("chmod script");

    let err = match resolve_launch(&script.to_string_lossy(), true) {
        Err(e) => e,
        Ok(_) => panic!("an interpreter with an unparseable `#!` line must refuse"),
    };
    assert!(
        err.to_string().contains("cannot be parsed"),
        "unexpected refusal reason: {err}"
    );
}

/// An interpreter that cannot be read cannot be proven shebang-free —
/// the probe failure refuses the launch, never "no shebang". (Root
/// reads through permission bits, so the leg only holds for a real
/// user.)
#[cfg(unix)]
#[test]
fn test_resolve_launch_refuses_unreadable_interpreter() {
    if crate::fspriv::running_as_root() {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");

    let shim = dir.path().join("shim");
    std::fs::write(&shim, b"#!/bin/sh\n").expect("write shim");
    std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o111)).expect("chmod shim");

    let script = dir.path().join("entry");
    std::fs::write(&script, format!("#!{}\necho hi\n", shim.display())).expect("write script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
        .expect("chmod script");

    let err = match resolve_launch(&script.to_string_lossy(), true) {
        Err(e) => e,
        Ok(_) => panic!("an unreadable interpreter must refuse"),
    };
    assert!(
        err.to_string().contains("cannot be probed"),
        "unexpected refusal reason: {err}"
    );
}

/// A leaf whose `#!` line cannot be parsed (invalid UTF-8 in the
/// first line) is a script the resolver cannot model — the kernel
/// parses the raw `#!` bytes at exec whatever UTF-8 says and would
/// select an interpreter this resolution never hashed or pinned,
/// so the launch refuses rather than fall through to "no shebang"
/// and exec the script directly.
#[cfg(unix)]
#[test]
fn test_resolve_launch_refuses_unparseable_leaf() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");
    let script = dir.path().join("entry");
    std::fs::write(&script, b"#!\xff\xfe\n").expect("write script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
        .expect("chmod script");

    let err = match resolve_launch(&script.to_string_lossy(), true) {
        Err(e) => e,
        Ok(_) => panic!("a leaf with an unparseable `#!` line must refuse"),
    };
    assert!(
        err.to_string().contains("cannot be parsed"),
        "unexpected refusal reason: {err}"
    );
}

/// A leaf that cannot be read cannot be proven shebang-free — the
/// kernel parses `#!` from bytes the launcher could not see, so
/// the probe failure refuses rather than resolving a native exec.
/// (The pin would fail hashing it anyway; the early refusal is the
/// honest reason. Root reads through permission bits, so the leg
/// only holds for a real user.)
#[cfg(unix)]
#[test]
fn test_resolve_launch_refuses_unreadable_leaf() {
    if crate::fspriv::running_as_root() {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");
    let script = dir.path().join("entry");
    std::fs::write(&script, b"#!/bin/sh\n").expect("write script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o111))
        .expect("chmod script");

    let err = match resolve_launch(&script.to_string_lossy(), true) {
        Err(e) => e,
        Ok(_) => panic!("an unreadable leaf must refuse"),
    };
    assert!(
        err.to_string().contains("cannot be probed"),
        "unexpected refusal reason: {err}"
    );
}

/// The kernel's `#!` separators are space and tab only — any other
/// byte stays inside the interpreter token. `#!{i}\u{a0}x` execs a
/// single file named `i x`, never `i` with argument `x`, so the
/// resolver must not subdivide it into an interp it can validate
/// while the kernel execs a different image.
#[cfg(unix)]
#[test]
fn test_resolve_launch_nonblank_separator_stays_in_token() {
    use std::os::unix::fs::PermissionsExt;
    let Some(sh) = search_path("sh") else {
        return; // no `sh` on PATH here — nothing to assert
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let script = dir.path().join("entry");
    // NBSP is `char::is_whitespace` but not a kernel separator:
    // the interpreter token is the whole `{sh}\u{a0}x` spelling,
    // which cannot resolve.
    std::fs::write(&script, format!("#!{}\u{a0}x\n", sh.display())).expect("write script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
        .expect("chmod script");

    let err = match resolve_launch(&script.to_string_lossy(), true) {
        Err(e) => e,
        Ok(_) => panic!("a nonblank separator must keep the interpreter token whole"),
    };
    assert!(
        err.to_string().contains("cannot be resolved"),
        "unexpected refusal reason: {err}"
    );
}

#[test]
fn launchers_that_need_child_processes_are_named() {
    let note = |argv0: &str, exe: &str| needs_child_processes(argv0, Path::new(exe));
    for (argv0, exe) in [
        ("npx", "/usr/lib/node_modules/npm/bin/npx-cli.js"),
        ("uv", "/usr/bin/uv"),
        ("server", "/usr/bin/timeout"),
        ("env", "/usr/bin/timeout"),
        ("cmd.exe", "C:/Windows/System32/cmd.exe"),
    ] {
        let text = note(argv0, exe).unwrap_or_else(|| panic!("{argv0}"));
        assert!(text.contains("process { allow }"), "{text}");
    }
    for (argv0, exe) in [
        ("python3", "/usr/bin/python3.12"),
        ("node", "/usr/bin/node"),
        ("env", "/usr/bin/env"),
        ("deno", "/usr/bin/deno"),
        ("server", "/opt/server"),
    ] {
        assert_eq!(note(argv0, exe), None, "{argv0}");
    }
}

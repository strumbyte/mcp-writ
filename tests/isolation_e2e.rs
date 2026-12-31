//! `policy version=4` launches on Linux: what a server can open when a part
//! of an allowed range is denied, and which policies do not start.
#![cfg(target_os = "linux")]

mod common;

use std::ffi::OsString;
use std::io::Read as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const SYSCALLS: &str = r#""read" "write" "close" "openat" "open"
    "newfstatat" "stat" "fstat" "lstat" "statx" "lseek" "mmap" "mprotect" "munmap" "brk"
    "rt_sigaction" "rt_sigprocmask" "rt_sigreturn" "rt_sigsuspend" "ioctl" "pread64" "pwrite64"
    "readv" "writev" "getcwd" "chdir" "fcntl" "dup" "dup2" "dup3" "pipe" "pipe2" "clone"
    "clone3" "fork" "vfork" "execve" "exit" "exit_group" "wait4" "waitid" "kill" "getpid"
    "getppid" "getuid" "getgid" "geteuid" "getegid" "getgroups" "getpgrp" "gettid" "setsid"
    "sigaltstack" "futex" "nanosleep" "clock_gettime" "clock_nanosleep" "getrandom" "prctl"
    "arch_prctl" "set_tid_address" "set_robust_list" "sched_getaffinity" "madvise" "prlimit64"
    "getrlimit" "rseq" "getdents64" "access" "faccessat" "faccessat2" "readlink" "readlinkat"
    "fadvise64" "copy_file_range" "sendfile" "rename" "renameat" "renameat2" "unlink" "unlinkat"
    "symlink" "symlinkat" "link" "linkat" "mkdir" "umask" "uname" "sysinfo" "sched_yield" "poll""#;

/// Outside `/tmp` and `/run`, which the namespaced route covers.
fn tempdir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("writ-v4-")
        .tempdir_in("/var/tmp")
        .expect("temporary directory")
}

fn write(path: impl AsRef<Path>, text: &str) {
    let path = path.as_ref();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// `filesystem` goes into `runtime`, next to what a shell needs.
fn policy(dir: &Path, filesystem: &str, server: &str) -> PathBuf {
    policy_for(dir, "process { allow }", filesystem, server)
}

fn policy_for(dir: &Path, process: &str, filesystem: &str, server: &str) -> PathBuf {
    let path = dir.join("policy.kdl");
    let syscalls = SYSCALLS.split_whitespace().collect::<Vec<_>>().join(" ");
    let text = format!(
        r#"policy version=4
defaults {{ syscalls {{ allow {syscalls}; }} }}
logging fail_closed=#false
sandbox require_lifetime_boundary=#false
runtime {{
    {process}
    filesystem {{
        allow "/bin" mode="exec"
        allow "/usr" mode="exec"
        allow "/lib" mode="exec"
        allow "/lib64" mode="exec"
        allow "/etc"
        allow "/dev/null" mode="write"
        {filesystem}
    }}
}}
server "s" {{
    {server}
}}
"#
    );
    std::fs::write(&path, text).unwrap();
    path
}

fn launch(dir: &Path, policy: &Path, mechanism: &str, script: &str) -> Child {
    launch_after("", dir, policy, mechanism, script)
}

/// `first` runs in the shell that then becomes mcp-writ.
fn launch_after(first: &str, dir: &Path, policy: &Path, mechanism: &str, script: &str) -> Child {
    write(dir.join("server.sh"), script);
    let server = ["/bin/sh".into(), dir.join("server.sh").into()];
    launch_server(first, dir, policy, mechanism, &server)
}

fn launch_server(
    first: &str,
    dir: &Path,
    policy: &Path,
    mechanism: &str,
    server: &[OsString],
) -> Child {
    // A policy without a digest is one the launch refuses anyway.
    let digest = mcp_writ::policy::loader::load_policy(policy)
        .ok()
        .and_then(|p| p.bind_to_server(Some("s")).ok())
        .and_then(|p| mcp_writ::policy::authority::effective_hash_for_approval(&p).ok())
        .unwrap_or_default();
    Command::new("/bin/sh")
        .args(["-c", &format!("{first}\nexec \"$@\""), "sh"])
        .arg(env!("CARGO_BIN_EXE_mcp-writ"))
        .args(["run", "--server", "s", "--linux-mechanism", mechanism])
        .arg("--policy")
        .arg(policy)
        .arg("--report")
        .arg(dir.join("report.json"))
        .arg("--")
        .args(server)
        .current_dir(dir)
        .env_remove("MCP_WRIT_SKIP_SANDBOX")
        .env_remove("MCP_WRIT_ALLOW_REPLACEABLE_PATHS")
        .env(
            mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV,
            digest,
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start mcp-writ")
}

fn finish(mut child: Child) -> (bool, String) {
    let mut text = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    (child.wait().unwrap().success(), text)
}

fn wait_for(path: &Path, child: &mut Child) {
    let limit = Instant::now() + Duration::from_secs(60);
    while !path.exists() {
        assert!(Instant::now() < limit, "{} never appeared", path.display());
        if child.try_wait().unwrap().is_some() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The mechanisms this machine can start; the namespaced one needs user
/// namespaces.
fn mechanisms(dir: &Path, policy: &Path) -> Vec<&'static str> {
    let mut out = vec!["native"];
    let (ok, text) = finish(launch(dir, policy, "namespaced", "exit 0\n"));
    if ok {
        out.push("namespaced");
    } else {
        assert!(text.contains("launch refused"), "{text}");
        common::skip_e2e_test(&format!("namespaced route: {text}"));
    }
    out
}

/// `NAME yes` or `NAME no` for each command.
fn probes(list: &[(&str, &str)]) -> String {
    list.iter()
        .map(|(name, command)| {
            format!(
                "if ( {command} ) >/dev/null 2>&1; then echo \"{name} yes\" >&2; \
                 else echo \"{name} no\" >&2; fi\n"
            )
        })
        .collect()
}

fn expect(text: &str, expected: &[(&str, bool)]) {
    for (name, allowed) in expected {
        let line = format!("{name} {}", if *allowed { "yes" } else { "no" });
        assert!(
            text.lines().any(|l| l == line),
            "expected '{line}':\n{text}"
        );
    }
}

#[test]
fn a_denied_part_stays_closed_while_the_server_runs() {
    let dir = tempdir();
    let d = dir.path().display().to_string();
    let rules = format!(
        r#"allow "{d}/server.sh"
        allow "{d}/data"
        allow "{d}/out" mode="write"
        allow "{d}/tools" mode="exec"
        deny "{d}/data/secret"
        deny "{d}/data/later"
        deny "{d}/out/keep/key"
        deny "/**/.env"
        deny "{d}/data/**/*.pem""#
    );
    std::fs::create_dir_all(dir.path().join("out")).unwrap();
    let policy = policy(dir.path(), &rules, r#"tool "t""#);
    let first = [
        ("read_neighbour", "cat data/app/ok"),
        ("read_below", "cat data/app/sub/deep"),
        ("read_env", "cat data/app/.env"),
        ("read_secret", "cat data/secret/k"),
        ("read_pem", "cat data/certs/server.pem"),
        ("read_beside_pem", "cat data/certs/server.pem.txt"),
        ("list_split", "ls data/app"),
        ("write_read_only", "echo x > data/app/sub/new"),
        ("run_from_read", "data/app/prog"),
        ("run_from_write", "out/work/prog"),
        ("run_from_exec", "tools/prog"),
        ("write_new", "echo x > out/work/new"),
        ("overwrite_beside", "echo x > out/keep/other"),
        ("create_beside", "echo x > out/keep/new"),
        ("write_key", "echo x > out/keep/key"),
        ("rename_parent", "mv out/keep out/moved"),
        (
            "link_to_secret",
            "ln -s ../../data/secret/k out/work/l && cat out/work/l",
        ),
        (
            "hard_link_to_env",
            "ln data/app/.env out/work/h && cat out/work/h",
        ),
    ];
    let second = [
        ("still_neighbour", "cat data/app/ok"),
        ("replaced_env", "cat data/app/.env"),
        ("new_pem_beside", "cat data/certs/new.pem"),
        ("later_literal", "cat data/later"),
        ("replaced_neighbour", "cat data/app/swapped"),
        ("later_below", "cat data/app/sub/later"),
    ];
    let script = format!(
        "cd {d}\n{}: > out/work/ready\nwhile [ ! -e out/work/go ]; do sleep 0.05; done\n{}",
        probes(&first),
        probes(&second)
    );
    let prepare = || {
        let _ = std::fs::remove_dir_all(dir.path().join("data"));
        let _ = std::fs::remove_dir_all(dir.path().join("out"));
        for name in [
            "data/app/ok",
            "data/app/swapped",
            "data/app/.env",
            "data/app/sub/deep",
            "data/secret/k",
            "data/certs/server.pem",
            "data/certs/server.pem.txt",
            "out/keep/key",
            "out/keep/other",
            "out/work/old",
        ] {
            write(dir.path().join(name), name);
        }
        std::fs::create_dir_all(dir.path().join("tools")).unwrap();
        let program = std::fs::canonicalize("/bin/true").unwrap();
        for folder in ["data/app", "out/work", "tools"] {
            std::fs::copy(&program, dir.path().join(folder).join("prog")).unwrap();
        }
    };
    prepare();
    for mechanism in mechanisms(dir.path(), &policy) {
        prepare();
        let mut child = launch(dir.path(), &policy, mechanism, &script);
        wait_for(&dir.path().join("out/work/ready"), &mut child);
        // What the host does while the server runs.
        for name in ["data/app/.env", "data/app/swapped"] {
            write(dir.path().join("data/app/tmp"), "replaced");
            std::fs::rename(dir.path().join("data/app/tmp"), dir.path().join(name)).unwrap();
        }
        write(dir.path().join("data/later"), "later");
        write(dir.path().join("data/certs/new.pem"), "later");
        write(dir.path().join("data/app/sub/later"), "later");
        write(dir.path().join("out/work/go"), "");
        let (ok, text) = finish(child);
        assert!(ok, "{mechanism}: {text}");
        expect(
            &text,
            &[
                ("read_neighbour", true),
                ("read_below", true),
                ("read_env", false),
                ("read_secret", false),
                ("read_pem", false),
                ("read_beside_pem", true),
                ("list_split", true),
                ("write_read_only", false),
                ("run_from_read", false),
                ("run_from_write", false),
                ("run_from_exec", true),
                ("write_new", true),
                ("overwrite_beside", true),
                ("create_beside", false),
                ("write_key", false),
                ("rename_parent", false),
                ("link_to_secret", false),
                ("hard_link_to_env", false),
                ("still_neighbour", true),
                ("replaced_env", false),
                // Its folder already had one, so it was granted by entry.
                ("new_pem_beside", false),
                ("later_literal", false),
                // The price of leaving something out of a folder.
                ("replaced_neighbour", false),
                ("later_below", true),
            ],
        );
        let report = std::fs::read_to_string(dir.path().join("report.json")).unwrap();
        assert!(report.contains("granted entry by entry"), "{report}");
        assert!(
            report.contains(r#""name":"t""#),
            "the tool is listed: {report}"
        );
    }
}

#[test]
fn another_name_of_a_denied_file_stops_the_launch() {
    let dir = tempdir();
    let d = dir.path().display().to_string();
    write(dir.path().join("data/secret/k"), "k");
    write(dir.path().join("data/pub/ok"), "ok");
    let rules = format!("allow \"{d}/server.sh\"\nallow \"{d}/data\"\ndeny \"{d}/data/secret\"\n");
    let policy = policy(dir.path(), &rules, r#"tool "t""#);
    let key = dir.path().join("data/secret/k");
    std::fs::hard_link(&key, dir.path().join("outside")).unwrap();
    let script = probes(&[("read", &format!("cat {d}/data/pub/ok"))]);
    let (ok, text) = finish(launch(dir.path(), &policy, "native", &script));
    assert!(ok, "a name outside the range is harmless: {text}");
    expect(&text, &[("read", true)]);

    std::fs::hard_link(&key, dir.path().join("data/pub/alias")).unwrap();
    let (ok, text) = finish(launch(dir.path(), &policy, "native", &script));
    assert!(!ok && !text.contains("read yes"), "{text}");
    assert!(text.contains("hard link"), "{text}");
    assert!(text.contains("data/pub/alias"), "{text}");
}

#[test]
fn what_is_not_enforced_yet_does_not_start() {
    let dir = tempdir();
    let d = dir.path().display().to_string();
    let rules = format!("allow \"{d}/server.sh\"\n");
    let split = format!(
        "workers \"split\" control=\"a\"\ntool \"a\" {{ filesystem {{ allow \"{d}/a\" }} }}\n\
         tool \"b\" {{ filesystem {{ allow \"{d}/b\" }} }}"
    );
    let shared = split.replace("\"split\" control=\"a\"", "\"shared\"");
    let start = |rules: &str, server: &str| {
        let path = policy(dir.path(), rules, server);
        finish(launch(dir.path(), &path, "native", "echo started >&2\n"))
    };
    for (server, reason) in [
        (split.as_str(), "separate processes"),
        (
            r#"tool "t" { network { allow host="a.test" } }"#,
            "network access",
        ),
    ] {
        let (ok, text) = start(&rules, server);
        assert!(!ok && !text.contains("started"), "{text}");
        assert!(text.contains(reason), "{reason}: {text}");
    }
    let (ok, text) = start(&rules, &shared);
    assert!(ok && text.contains("started"), "{text}");
}

/// The file whose presence turns the test below into the server it starts.
const SERVER_MARK: &str = "act-as-server";

#[test]
fn child_processes_start_only_where_allowed() {
    if Path::new(SERVER_MARK).exists() {
        return try_to_start_processes();
    }
    let dir = tempdir();
    // This only starts the test binary again; it decides nothing about trust.
    // nosemgrep: rust.lang.security.current-exe.current-exe
    let exe = std::env::current_exe().unwrap();
    let rules = format!("allow \"{}\" mode=\"exec\"", exe.display());
    let name = "child_processes_start_only_where_allowed";
    let server: Vec<OsString> = vec![
        exe.into(),
        "--exact".into(),
        name.into(),
        "--nocapture".into(),
    ];
    let start =
        |mechanism, path: &Path| finish(launch_server("", dir.path(), path, mechanism, &server));
    let script = format!("allow \"{}\"", dir.path().join("server.sh").display());
    let probe = policy(dir.path(), &script, r#"tool "t""#);
    let mechanisms = mechanisms(dir.path(), &probe);
    // An old kernel or a filter around the test may not offer it.
    let has_clone3 = end_child(clone3());
    std::fs::write(dir.path().join(SERVER_MARK), "").unwrap();
    for mechanism in mechanisms {
        for (process, tool, allowed) in [
            ("", r#"tool "t""#, false),
            ("process { allow }", r#"tool "t""#, true),
            ("", r#"tool "t" { process { allow } }"#, true),
        ] {
            let path = policy_for(dir.path(), process, &rules, tool);
            let (_, text) = start(mechanism, &path);
            eprintln!("--- {mechanism} {process:?} {tool:?}\n{text}");
            expect(
                &text,
                &[
                    ("thread", true),
                    ("fork", allowed),
                    ("clone", allowed),
                    ("spawn", allowed),
                    ("clone3", allowed && has_clone3),
                    ("replace", true),
                    ("spawn_after_replace", allowed),
                ],
            );
        }
    }
}

/// A fork through `clone3`.
fn clone3() -> libc::c_long {
    // SAFETY: `clone_args` is a structure of integers.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let mut args: libc::clone_args = unsafe { std::mem::zeroed() };
    args.exit_signal = libc::SIGCHLD as u64;
    // SAFETY: the size is that of the structure passed.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::syscall(libc::SYS_clone3, &raw const args, size_of_val(&args)) }
}

/// Ends the child of a call that returned twice, and waits for it in the
/// parent. Returns whether there was one.
fn end_child(pid: libc::c_long) -> bool {
    if pid == 0 {
        // SAFETY: nothing of the copied process is used.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::_exit(0) };
    }
    if pid > 0 {
        // SAFETY: waits for the child just created.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::waitpid(pid as libc::pid_t, std::ptr::null_mut(), 0) };
    }
    pid > 0
}

/// Runs inside the sandbox, on a thread of the test harness.
fn try_to_start_processes() {
    let report = |name: &str, ok: bool| eprintln!("{name} {}", if ok { "yes" } else { "no" });
    let twice = |name: &str, pid: libc::c_long| {
        let error = std::io::Error::last_os_error().raw_os_error();
        report(name, end_child(pid));
        error
    };
    report("thread", std::thread::spawn(|| 7).join().unwrap() == 7);
    // SAFETY: the child only calls `_exit`.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    twice("fork", libc::c_long::from(unsafe { libc::fork() }));
    // SAFETY: a clone without a stack of its own is a fork.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    twice("clone", unsafe {
        libc::syscall(libc::SYS_clone, libc::SIGCHLD, 0, 0, 0, 0)
    });
    let pid = clone3();
    let error = twice("clone3", pid);
    assert!(pid > 0 || error == Some(libc::ENOSYS), "{error:?}");
    report("spawn", Command::new("/bin/true").status().is_ok());
    // The right to run a program stays: it was needed for the launch.
    let error = Command::new("/bin/sh")
        .args([
            "-c",
            "echo replace yes >&2; trap 'echo spawn_after_replace no >&2' EXIT; \
             /bin/true && trap - EXIT && echo spawn_after_replace yes >&2",
        ])
        .exec();
    eprintln!("replace no: {error}");
}

/// `plan` says what each mechanism would have to write, and `check` which
/// allow is without effect.
#[test]
fn the_plan_counts_what_a_launch_would_write() {
    let dir = tempdir();
    let d = dir.path().display().to_string();
    for name in ["data/.env", "data/a", "data/b/c", "data/b/d"] {
        write(dir.path().join(name), name);
    }
    let path = dir.path().join("policy.kdl");
    let policy = |rest: &str| {
        let text = format!(
            "policy version=4\nruntime {{\n process {{ allow }}\n filesystem {{\n  \
             allow \"{d}/data\"\n{rest}\n }}\n}}\nserver \"s\" {{ tool \"t\" }}\n"
        );
        std::fs::write(&path, text).unwrap();
    };
    let run = |command: &str| {
        let output = Command::new(env!("CARGO_BIN_EXE_mcp-writ"))
            .args([command, "--server", "s", "--policy"])
            .arg(&path)
            .args(if command == "plan" {
                &["--", "/bin/sh"][..]
            } else {
                &[]
            })
            .current_dir(dir.path())
            .output()
            .unwrap();
        (
            String::from_utf8(output.stdout).unwrap(),
            String::from_utf8(output.stderr).unwrap(),
        )
    };
    let count = |report: &str, mechanism: &str| -> Option<(usize, String)> {
        let start = report.find(r#""counts":["#)?;
        let entry = &report[start..];
        let entry = &entry[entry.find(&format!(r#""mechanism":"{mechanism}","unit""#))?..];
        let entry = &entry[..entry.find('}')?];
        let field = |name: &str| {
            let rest = &entry[entry.find(&format!("\"{name}\":"))? + name.len() + 3..];
            Some(rest[..rest.find(',').unwrap_or(rest.len())].to_string())
        };
        Some((field("count")?.parse().ok()?, field("status")?))
    };
    policy(&format!("  deny \"{d}/data/.env\""));
    let (report, summary) = run("plan");
    // `data` itself, `a` and `b`.
    assert_eq!(count(&report, "linux").unwrap(), (3, r#""within""#.into()));
    // And what is in `b`.
    assert_eq!(count(&report, "appcontainer").unwrap().0, 5, "{report}");
    assert_eq!(count(&report, "psec").unwrap().0, 1);
    assert!(count(&report, "macos").unwrap().0 > 0);
    assert!(
        summary.contains("linux 3 of 100000 Landlock rules"),
        "{summary}"
    );
    let (report, _) = run("check");
    assert!(
        report.contains(r#""counts":[]"#),
        "check does not scan: {report}"
    );

    policy(&format!("  deny \"{d}/**\""));
    let (report, _) = run("check");
    assert!(report.contains(r#""kind":"cancelled-allow""#), "{report}");
    assert!(report.contains("policy.kdl:6 covers it"), "{report}");
}

/// More entries than the launcher may hold open, and `plan` names the
/// number that the launch then uses.
#[test]
fn a_launch_grants_what_the_plan_counted() {
    let dir = tempdir();
    let d = dir.path().display().to_string();
    for index in 0..400 {
        write(dir.path().join(format!("data/f{index}")), "x");
    }
    write(dir.path().join("data/.env"), "x");
    let rules = format!("allow \"{d}/data\"\ndeny \"{d}/data/.env\"\nallow \"{d}/server.sh\"");
    let policy = policy(dir.path(), &rules, r#"tool "t""#);
    let script = probes(&[
        ("first", &format!("cat {d}/data/f0")),
        ("last", &format!("cat {d}/data/f399")),
        ("env", &format!("cat {d}/data/.env")),
    ]);
    let child = launch_after("ulimit -n 200", dir.path(), &policy, "native", &script);
    let (ok, text) = finish(child);
    assert!(ok, "{text}");
    expect(&text, &[("first", true), ("last", true), ("env", false)]);
    let report = std::fs::read_to_string(dir.path().join("report.json")).unwrap();
    // The folder's own rule and one for each file.
    assert!(report.contains("entry by entry, 401 grants"), "{report}");

    let output = Command::new(env!("CARGO_BIN_EXE_mcp-writ"))
        .args(["plan", "--server", "s", "--policy"])
        .arg(&policy)
        .args(["--", "/bin/sh"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    let summary = String::from_utf8(output.stderr).unwrap();
    // `/dev/null`, `/etc`, the script and those programs folders that exist
    // under their own name.
    let whole = ["/bin", "/usr", "/lib", "/lib64", "/etc", "/dev/null"]
        .iter()
        .filter(|path| Path::new(path).exists())
        .count()
        + 1;
    let expected = format!("linux {} of 100000 Landlock rules", 401 + whole);
    assert!(summary.contains(&expected), "{expected}: {summary}");
}

#[test]
fn folders_the_scan_cannot_enter_stay_closed() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempdir();
    let d = dir.path().display().to_string();
    write(dir.path().join("data/shut/.env"), "k");
    write(dir.path().join("data/blind/.env"), "k");
    write(dir.path().join("data/ok"), "ok");
    let mode = |name: &str, mode| {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(dir.path().join(name), mode).unwrap();
    };
    mode("data/shut", 0o000);
    mode("data/blind", 0o100);
    // The kernel's own folder is part of the range and is not scanned.
    let rules =
        format!("allow \"{d}/data\"\nallow \"/proc\"\ndeny \"/**/.env\"\nallow \"{d}/server.sh\"");
    let policy = policy(dir.path(), &rules, r#"tool "t""#);
    let script = probes(&[
        ("read", &format!("cat {d}/data/ok")),
        ("proc", "cat /proc/self/status"),
        (
            "shut",
            &format!("chmod 700 {d}/data/shut; cat {d}/data/shut/.env"),
        ),
        ("blind", &format!("cat {d}/data/blind/.env")),
    ]);
    let started = finish(launch(dir.path(), &policy, "native", &script));
    mode("data/shut", 0o700);
    mode("data/blind", 0o700);
    let (ok, text) = started;
    assert!(ok, "{text}");
    expect(
        &text,
        &[
            ("read", true),
            ("proc", true),
            ("shut", false),
            ("blind", false),
        ],
    );
    let report = std::fs::read_to_string(dir.path().join("report.json")).unwrap();
    assert!(
        report.contains("not kept in this kernel folder"),
        "{report}"
    );
}

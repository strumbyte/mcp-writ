//! A server whose tools run in several processes, on Linux and Windows: what
//! one process can reach of another, and how they start and end together.
#![cfg(any(target_os = "linux", windows))]

mod common;

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

const LIMIT: Duration = Duration::from_secs(60);

#[cfg(target_os = "linux")]
const SYSCALLS: &str = r#""read" "write" "close" "openat" "open"
    "newfstatat" "stat" "fstat" "lstat" "statx" "lseek" "mmap" "mprotect" "munmap" "mremap" "brk"
    "rt_sigaction" "rt_sigprocmask" "rt_sigreturn" "ioctl" "pread64" "readv" "writev" "getcwd"
    "fcntl" "dup" "dup2" "dup3" "pipe2" "execve" "exit" "exit_group" "kill" "getpid" "getppid"
    "getuid" "getgid" "geteuid" "getegid" "gettid" "sigaltstack" "futex" "clock_gettime"
    "getrandom" "prctl" "arch_prctl" "set_tid_address" "set_robust_list" "sched_getaffinity"
    "madvise" "prlimit64" "getrlimit" "rseq" "getdents64" "access" "faccessat" "faccessat2"
    "readlink" "readlinkat" "fadvise64" "uname" "sysinfo" "poll" "memfd_create" "ftruncate"
    "socket" "bind" "listen" "connect" "getsockname" "setsockopt" "getsockopt""#;

/// `a` is the control worker's tool; `b` and `c` have a process each.
const TOOLS: &str = r#"workers "split" control="a"
    tool "a" { filesystem { allow "DIR/a" argument=#false } }
    tool "b" { filesystem { allow "DIR/b" argument=#false; deny "DIR/b/secret" } }
    tool "c" { filesystem { allow "DIR/c" argument=#false } }"#;

struct Setup {
    /// The folder, spelled as programs expect it.
    root: PathBuf,
    policy: PathBuf,
    /// The program, and its arguments before the folder.
    server: Vec<PathBuf>,
    #[cfg(windows)]
    inherited: Vec<String>,
    _dir: tempfile::TempDir,
}

#[cfg(target_os = "linux")]
fn install_server(root: &Path) -> Vec<PathBuf> {
    let script = root.join("server.py");
    let source = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/mcp_servers/workers.py"
    );
    std::fs::copy(source, &script).unwrap();
    vec!["python3".into(), script]
}

/// Under a name of its own, by which its processes are found.
#[cfg(windows)]
fn install_server(root: &Path) -> Vec<PathBuf> {
    static IMAGE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    let image = root.join(format!("w{}.exe", uuid::Uuid::new_v4().simple()));
    let bytes = IMAGE.get_or_init(|| {
        let built = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .args(["--edition=2021", "-o"])
            .arg(&image)
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/windows_isolation/worker_server.rs"
            ))
            .output()
            .expect("run rustc");
        let errors = String::from_utf8_lossy(&built.stderr);
        assert!(built.status.success(), "{errors}");
        std::fs::read(&image).unwrap()
    });
    std::fs::write(&image, bytes).unwrap();
    vec![image]
}

/// What the server needs beside its tools.
#[cfg(target_os = "linux")]
fn base_policy(server: &[PathBuf]) -> String {
    let syscalls = SYSCALLS.split_whitespace().collect::<Vec<_>>().join(" ");
    format!(
        r#"defaults {{ syscalls {{ allow {syscalls}; }} }}
sandbox require_lifetime_boundary=#false
runtime {{
    filesystem {{
        allow "/bin" mode="exec"
        allow "/usr" mode="exec"
        allow "/lib" mode="exec"
        allow "/lib64" mode="exec"
        allow "/etc"
        allow "{}"
    }}
}}"#,
        server[1].display()
    )
}

#[cfg(windows)]
fn base_policy(server: &[PathBuf]) -> String {
    let image = server[0].display().to_string().replace('\\', "/");
    format!(r#"runtime {{ filesystem {{ allow "{image}" mode="exec"; }} }}"#)
}

#[cfg(target_os = "linux")]
const MECHANISMS: (&str, &[&str]) = ("--linux-mechanism", &["native", "namespaced"]);
#[cfg(windows)]
const MECHANISMS: (&str, &[&str]) = ("--windows-mechanism", &["appcontainer"]);

impl Setup {
    fn new(server: &str) -> Self {
        let mut dir = tempfile::Builder::new();
        dir.prefix("writ-workers-");
        // Outside `/tmp` and `/run`, which the namespaced route covers.
        #[cfg(target_os = "linux")]
        let dir = dir.tempdir_in("/var/tmp").unwrap();
        #[cfg(windows)]
        let dir = dir.tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let root = PathBuf::from(root.to_str().unwrap().trim_start_matches(r"\\?\"));
        for name in ["a", "b", "c"] {
            std::fs::create_dir(root.join(name)).unwrap();
            std::fs::write(root.join(name).join("file"), name).unwrap();
        }
        std::fs::write(root.join("b/secret"), "secret").unwrap();
        let program = install_server(&root);
        let text = format!(
            "policy version=4\nlogging fail_closed=#false\n{}\nserver \"s\" {{\n{}\n}}\n",
            base_policy(&program),
            server.replace("DIR", &root.display().to_string().replace('\\', "/")),
        );
        let policy = root.join("policy.kdl");
        std::fs::write(&policy, text).unwrap();
        #[allow(unused_mut)] // only Windows adds to it
        let mut setup = Self {
            root,
            policy,
            server: program,
            #[cfg(windows)]
            inherited: Vec::new(),
            _dir: dir,
        };
        #[cfg(windows)]
        {
            setup.inherited = setup.all_container_entries("");
            // icacls puts the path before the first and flags after each.
            for sid in &mut setup.inherited {
                *sid = sid.split(':').next().unwrap().to_string();
            }
        }
        setup
    }

    fn command(&self, command: &str, options: &[&str], server: &[&str]) -> Command {
        let digest = mcp_writ::policy::loader::load_policy(&self.policy)
            .and_then(|p| p.bind_to_server(Some("s")))
            .ok()
            .and_then(|p| mcp_writ::policy::authority::effective_hash_for_approval(&p).ok())
            .unwrap_or_default();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_mcp-writ"));
        cmd.args([command, "--server", "s"])
            .args(options)
            .arg("--policy")
            .arg(&self.policy)
            .arg("--")
            .args(&self.server)
            .arg(&self.root)
            .args(server)
            .current_dir(&self.root)
            .env_remove("MCP_WRIT_SKIP_SANDBOX")
            .env(
                mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV,
                digest,
            );
        #[cfg(windows)]
        cmd.env("MCP_WRIT_ACL_RECOVERY_DIR", self.root.join("recovery"))
            .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1");
        cmd
    }

    fn start(&self, mechanism: &str, server: &[&str]) -> Session<'_> {
        let report = self.root.join("report.json");
        let audit = self.root.join("audit.jsonl");
        for old in [&report, &audit] {
            let _ = std::fs::remove_file(old);
        }
        let options = [
            MECHANISMS.0,
            mechanism,
            "--report",
            report.to_str().unwrap(),
            "--audit-log",
            audit.to_str().unwrap(),
        ];
        let mut child = self
            .command("run", &options, server)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (sender, lines) = channel();
        let output = BufReader::new(child.stdout.take().unwrap());
        std::thread::spawn(move || {
            for line in output.lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let (sender, errors) = channel();
        let mut stderr = child.stderr.take().unwrap();
        std::thread::spawn(move || {
            let mut text = Vec::new();
            let _ = stderr.read_to_end(&mut text);
            let _ = sender.send(String::from_utf8_lossy(&text).into_owned());
        });
        Session {
            setup: self,
            input: child.stdin.take(),
            child,
            lines,
            errors,
            next: 0,
        }
    }

    /// The mechanisms this machine can keep the processes apart with.
    fn mechanisms(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        for mechanism in MECHANISMS.1.iter().copied() {
            let mut session = self.start(mechanism, &[]);
            if session.handshake().is_some() {
                assert!(session.finish().success);
                out.push(mechanism);
                continue;
            }
            let end = session.finish();
            assert!(end.stderr.contains("launch refused"), "{}", end.stderr);
            common::skip_e2e_test(&format!("{mechanism}: {}", end.stderr));
        }
        out
    }

    /// How many processes run the server itself.
    #[cfg(windows)]
    fn servers(&self) -> usize {
        self.processes().len()
    }

    #[cfg(windows)]
    fn processes(&self) -> Vec<String> {
        let name = self.server[0].file_name().unwrap().to_str().unwrap();
        let output = Command::new("tasklist")
            .args(["/fo", "csv", "/nh", "/fi", &format!("imagename eq {name}")])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        let lines = text.lines().filter(|line| line.contains(name));
        lines.map(str::to_owned).collect()
    }

    /// Which SIDs of containers and grants the permissions of a folder name.
    #[cfg(windows)]
    fn container_entries(&self, name: &str) -> Vec<String> {
        let mut sids = self.all_container_entries(name);
        // Those that the temporary folder had before.
        sids.retain(|sid| !self.inherited.iter().any(|old| sid.starts_with(old)));
        sids
    }

    #[cfg(windows)]
    fn all_container_entries(&self, name: &str) -> Vec<String> {
        let output = Command::new("icacls")
            .arg(self.root.join(name))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        let sids = text.split_whitespace().filter(|w| w.contains("S-1-15-"));
        sids.map(str::to_owned).collect()
    }

    /// How many processes run the server itself.
    #[cfg(target_os = "linux")]
    fn servers(&self) -> usize {
        let is_server = |line: &&String| line.split(' ').next().unwrap().contains("python3");
        self.processes().iter().filter(is_server).count()
    }

    /// The command lines of the server's processes, with those that only
    /// set up or watch a sandbox.
    #[cfg(target_os = "linux")]
    fn processes(&self) -> Vec<String> {
        let script = self.server[1].display().to_string();
        std::fs::read_dir("/proc")
            .unwrap()
            .flatten()
            .filter_map(|entry| std::fs::read(entry.path().join("cmdline")).ok())
            .map(|line| String::from_utf8_lossy(&line).replace('\0', " "))
            .filter(|line| line.contains(&script) && !line.contains("--policy"))
            .collect()
    }
}

struct Session<'a> {
    setup: &'a Setup,
    child: Child,
    input: Option<ChildStdin>,
    lines: Receiver<String>,
    errors: Receiver<String>,
    next: u32,
}

struct End {
    success: bool,
    stderr: String,
    report: String,
    audit: String,
}

impl Session<'_> {
    fn send(&mut self, frame: &str) {
        // The guard may be gone already; the answer then stays away.
        let _ = writeln!(self.input.as_mut().unwrap(), "{frame}");
    }

    /// The answer to the request with this ID, or `None` at the end of the
    /// session.
    fn answer(&self, id: &str) -> Option<String> {
        let wanted = format!("\"id\":{id}");
        let end = Instant::now() + LIMIT;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) if line.replace(": ", ":").contains(&wanted) => return Some(line),
                Ok(_) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return None,
                Err(e) => panic!("no answer to {id}: {e}"),
            }
        }
    }

    fn handshake(&mut self) -> Option<()> {
        self.send(common::INIT_REQUEST);
        self.answer("\"init\"")?;
        self.send(common::INITIALIZED_NOTIF);
        self.send(r#"{"jsonrpc":"2.0","id":"list","method":"tools/list","params":{}}"#);
        self.answer("\"list\"").map(drop)
    }

    fn ask(&mut self, tool: &str, arguments: &str) -> Option<String> {
        self.next += 1;
        let id = self.next;
        self.send(&format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{tool}","arguments":{{{arguments}}}}}}}"#
        ));
        self.answer(&id.to_string())
    }

    /// The process that answered, and what it said.
    fn call(&mut self, tool: &str, arguments: &str) -> (u32, String) {
        let Some(answer) = self.ask(tool, arguments) else {
            panic!("no answer: {}", self.errors.recv_timeout(LIMIT).unwrap());
        };
        let text = answer
            .split("\"text\"")
            .nth(2)
            .or_else(|| answer.split("\"text\"").nth(1))
            .unwrap_or_else(|| panic!("{answer}"));
        let text = text.split('"').nth(1).unwrap();
        let (pid, said) = text.split_once(' ').unwrap_or_else(|| panic!("{answer}"));
        (pid.parse().unwrap(), said.to_string())
    }

    fn finish(mut self) -> End {
        drop(self.input.take());
        self.wait()
    }

    fn wait(mut self) -> End {
        let limit = Instant::now() + LIMIT;
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < limit, "the session did not end");
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(self.setup.processes(), [""; 0], "a process was left behind");
        let read = |name| std::fs::read_to_string(self.setup.root.join(name));
        End {
            success: status.success(),
            stderr: self.errors.recv_timeout(LIMIT).unwrap(),
            report: read("report.json").unwrap_or_default(),
            audit: read("audit.jsonl").unwrap_or_default(),
        }
    }
}

impl End {
    /// Status and exit code of each worker in the report.
    fn workers(&self) -> Vec<(String, String, String)> {
        let json = nojson::RawJson::parse(&self.report).unwrap();
        let text = |value: nojson::RawJsonValue<'_, '_>, name: &str| {
            let member = value.to_member(name).unwrap().required().unwrap();
            member.as_raw_str().trim_matches('"').to_string()
        };
        json.value()
            .to_member("workers")
            .unwrap()
            .required()
            .unwrap()
            .to_array()
            .unwrap()
            .map(|w| (text(w, "name"), text(w, "status"), text(w, "exit_code")))
            .collect()
    }

    fn statuses(&self) -> Vec<String> {
        let workers = self.workers().into_iter();
        workers
            .map(|(name, status, _)| format!("{name} {status}"))
            .collect()
    }

    /// The kinds of the events about `worker`, in order.
    fn events(&self, worker: &str) -> Vec<String> {
        let wanted = format!(r#""worker":"{worker}""#);
        self.audit
            .lines()
            .filter(|line| line.contains(&wanted))
            .map(|line| {
                let rest = line.split(r#""event_type":""#).nth(1).unwrap();
                rest.split('"').next().unwrap().to_string()
            })
            .collect()
    }

    fn count(&self, event: &str) -> usize {
        let wanted = format!(r#""event_type":"{event}""#);
        self.audit.lines().filter(|l| l.contains(&wanted)).count()
    }
}

#[test]
fn each_process_reaches_only_what_its_tool_may() {
    let setup = Setup::new(TOOLS);
    for mechanism in setup.mechanisms() {
        let mut session = setup.start(mechanism, &[]);
        session.handshake().unwrap();
        assert_eq!(setup.servers(), 1, "{mechanism}: only the first runs");

        let (a, _) = session.call("a", "");
        for (tool, file, expected) in [
            ("a", "a", "ok"),
            ("a", "b", "PermissionError"),
            ("b", "b", "ok"),
            ("b", "a", "PermissionError"),
            ("b", "c", "PermissionError"),
        ] {
            let (_, said) = session.call(tool, &format!(r#""op":"read","name":"{file}""#));
            assert_eq!(said, expected, "{mechanism}: {tool} reads {file}");
        }
        assert_eq!(setup.servers(), 2, "{mechanism}: 'c' was not called");

        let (b, reached) = session.call("b", &format!(r#""op":"kill","pid":{a}"#));
        if mechanism != "namespaced" {
            assert_ne!(a, b);
            assert_eq!(reached, "PermissionError");
            let (_, reached) = session.call("a", &format!(r#""op":"kill","pid":{b}"#));
            assert_eq!(reached, "PermissionError");
        } else if a != b {
            // A PID namespace of its own.
            assert_eq!(reached, "ProcessLookupError");
        }
        #[cfg(target_os = "linux")]
        capabilities_and_abstract_sockets(mechanism, &mut session);

        let end = session.finish();
        assert!(end.success, "{mechanism}: {}", end.stderr);
        assert_eq!(end.statuses(), ["a exited", "b exited", "c not_started"]);
        assert_eq!(end.events("b"), ["worker.started", "worker.stopped"]);
        assert_eq!(end.events("c"), [""; 0]);
        for once in ["session.started", "server.connected", "session.ended"] {
            assert_eq!(end.count(once), 1, "{once}: {}", end.audit);
        }
        #[cfg(windows)]
        for name in ["", "a", "b", "c"] {
            assert_eq!(setup.container_entries(name), [""; 0], "{name}");
        }
    }
}

#[cfg(target_os = "linux")]
fn capabilities_and_abstract_sockets(mechanism: &str, session: &mut Session) {
    // CAP_SYS_PTRACE and CAP_PERFMON.
    for (tool, cap) in [("a", 19), ("a", 38), ("b", 19), ("b", 38)] {
        let (_, held) = session.call(tool, &format!(r#""op":"bounding","cap":{cap}"#));
        assert!(
            held == "0" || mechanism == "namespaced" || !is_root(),
            "{tool} holds {cap}"
        );
    }
    let name = format!(r#""name":"writ-{}""#, std::process::id());
    session.call("b", &format!(r#""op":"bind",{name}"#));
    let (_, joined) = session.call("a", &format!(r#""op":"connect",{name}"#));
    assert_ne!(
        joined, "ok",
        "{mechanism}: an abstract socket connects them"
    );
}

/// Without a rule on the network a process may have such a socket, and only
/// its own Landlock domain keeps the others away from it.
#[cfg(target_os = "linux")]
#[test]
fn an_abstract_socket_stays_within_its_process() {
    let setup = Setup::new(&format!(
        "runtime {{ network {{ allow host=\"*\" }} }}\n{TOOLS}"
    ));
    if !setup.mechanisms().contains(&"native") {
        return;
    }
    let mut session = setup.start("native", &[]);
    session.handshake().unwrap();
    let name = format!(r#""name":"writ-open-{}""#, std::process::id());
    let (_, said) = session.call("b", &format!(r#""op":"bind",{name}"#));
    assert_eq!(said, "ok");
    let (_, said) = session.call("b", &format!(r#""op":"connect",{name}"#));
    assert_eq!(said, "ok", "its own process reaches it");
    let (_, said) = session.call("a", &format!(r#""op":"connect",{name}"#));
    assert_eq!(said, "PermissionError");
    let end = session.finish();
    assert!(end.success, "{}", end.stderr);
}

#[cfg(target_os = "linux")]
fn is_root() -> bool {
    // Safety: cannot fail and touches no memory.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::geteuid() == 0 }
}

#[test]
fn shared_tools_have_one_process_with_all_permissions() {
    let shared = TOOLS.replace(r#""split" control="a""#, r#""shared""#);
    let setup = Setup::new(&shared);
    let mut session = setup.start(MECHANISMS.1[0], &[]);
    session.handshake().unwrap();
    for file in ["a", "b", "c"] {
        let (_, said) = session.call("a", &format!(r#""op":"read","name":"{file}""#));
        assert_eq!(said, "ok", "{file}");
    }
    let (a, _) = session.call("a", "");
    let (b, _) = session.call("b", "");
    assert_eq!(a, b);
    let end = session.finish();
    assert!(end.success, "{}", end.stderr);
    assert_eq!(end.statuses(), ["shared exited"]);
}

#[test]
fn a_process_that_ends_takes_the_session_with_it() {
    let setup = Setup::new(TOOLS);
    for mechanism in setup.mechanisms() {
        for gone in ["a", "b"] {
            let mut session = setup.start(mechanism, &[]);
            session.handshake().unwrap();
            session.call("b", "");
            session.call("c", "");
            assert_eq!(setup.servers(), 3);
            assert_eq!(session.ask(gone, r#""op":"exit""#), None);
            // Its input stays open: the client does not end the session.
            let input = session.input.take();
            let end = session.wait();
            drop(input);
            if gone == "b" {
                assert!(!end.success, "{mechanism}: {}", end.stderr);
                assert_eq!(end.workers()[1].2, "3", "{}", end.report);
                // The session failed; this one had been started.
                assert_eq!(end.statuses()[0], "a exited", "{}", end.report);
            }
            assert_eq!(end.count("session.ended"), 1);
            for worker in ["b", "c"] {
                assert_eq!(end.events(worker), ["worker.started", "worker.stopped"]);
            }
        }
    }
}

/// Nothing is left of a launch that was killed, once another one has run.
#[cfg(windows)]
#[test]
fn a_killed_launch_leaves_neither_processes_nor_permissions() {
    let setup = Setup::new(TOOLS);
    for mechanism in setup.mechanisms() {
        let mut session = setup.start(mechanism, &[]);
        session.handshake().unwrap();
        session.call("b", "");
        assert_eq!(setup.servers(), 2);
        assert!(!setup.container_entries("a").is_empty());
        assert!(!setup.container_entries("b").is_empty());
        session.child.kill().unwrap();
        let input = session.input.take();
        // Their job ends the processes, a moment after its last handle.
        let limit = Instant::now() + LIMIT;
        while setup.servers() > 0 {
            assert!(Instant::now() < limit, "the processes did not end");
            std::thread::sleep(Duration::from_millis(50));
        }
        session.wait();
        drop(input);

        let mut session = setup.start(mechanism, &[]);
        session.handshake().unwrap();
        let end = session.finish();
        assert!(end.success, "{}", end.stderr);
        for name in ["", "a", "b", "c"] {
            assert_eq!(setup.container_entries(name), [""; 0], "{name}");
        }
        assert!(!setup.root.join("recovery").exists(), "a record is left");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_stop_signal_ends_every_process() {
    let setup = Setup::new(TOOLS);
    for mechanism in setup.mechanisms() {
        let mut session = setup.start(mechanism, &[]);
        session.handshake().unwrap();
        session.call("b", "");
        assert_eq!(setup.servers(), 2);
        // Safety: the child has not been waited for.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::kill(session.child.id() as i32, libc::SIGTERM) };
        let input = session.input.take();
        let end = session.wait();
        drop(input);
        assert!(!end.success);
        assert_eq!(end.events("b"), ["worker.started", "worker.stopped"]);
        assert_eq!(end.count("guard.stopped"), 1, "{}", end.audit);
    }
}

#[test]
fn a_process_that_does_not_fit_gets_no_calls() {
    let setup = Setup::new(TOOLS);
    for mechanism in setup.mechanisms() {
        // It defines its tools in another way.
        let mut session = setup.start(mechanism, &["mismatch"]);
        session.handshake().unwrap();
        let refused = session.ask("b", "").unwrap();
        assert!(refused.contains("\"error\""), "{refused}");
        assert_eq!(setup.servers(), 1);
        session.call("a", "");
        session.call("c", "");
        let end = session.finish();
        assert_eq!(end.statuses(), ["a exited", "b failed", "c exited"]);
        assert_eq!(end.events("b"), ["worker.error"]);

        // A denied file got another name after the launch.
        let mut session = setup.start(mechanism, &[]);
        session.handshake().unwrap();
        let link = setup.root.join("b/link");
        std::fs::hard_link(setup.root.join("b/secret"), &link).unwrap();
        let refused = session.ask("b", "");
        std::fs::remove_file(&link).unwrap();
        let refused = refused.unwrap();
        assert!(refused.contains("could not be started"), "{refused}");
        assert_eq!(setup.servers(), 1);
        session.call("a", "");
        let end = session.finish();
        assert_eq!(
            end.statuses(),
            ["a exited", "b failed", "c not_started"],
            "{}",
            end.stderr
        );
        assert_eq!(end.events("b"), ["worker.error"]);
    }
}

/// What stops one of the processes stops the launch, and `plan` says it too.
#[test]
fn a_process_that_cannot_start_stops_the_launch() {
    let setup = Setup::new(TOOLS);
    let plan = |mechanism| {
        let output = setup
            .command("plan", &[MECHANISMS.0, mechanism], &[])
            .output()
            .unwrap();
        String::from_utf8(output.stdout).unwrap()
    };
    for mechanism in setup.mechanisms() {
        let report = plan(mechanism);
        assert!(report.contains(r#""status":"ready""#), "{report}");

        let link = setup.root.join("b/link");
        std::fs::hard_link(setup.root.join("b/secret"), &link).unwrap();
        let mut session = setup.start(mechanism, &[]);
        assert!(session.handshake().is_none());
        let end = session.finish();
        let report = plan(mechanism);
        std::fs::remove_file(&link).unwrap();
        assert!(!end.success);
        assert!(end.stderr.contains("worker 'b'"), "{}", end.stderr);
        assert_eq!(
            end.statuses(),
            ["a failed", "b not_started", "c not_started"]
        );
        assert!(report.contains(r#""status":"blocked""#), "{report}");
        assert!(report.contains("worker 'b'"), "{report}");
    }
}

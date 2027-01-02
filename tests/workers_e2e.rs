//! A server whose tools run in several processes: what one process can reach
//! of another, and how they start and end together.
#![cfg(any(target_os = "linux", target_os = "macos", windows))]

mod common;

use mcp_writ::policy::kdl_loader::load_kdl_policy_document_scanned_rules;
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
    "fcntl" "dup" "dup2" "dup3" "pipe2" "execve" "exit" "exit_group" "kill" "clone" "clone3" "getpid" "getppid"
    "getuid" "getgid" "geteuid" "getegid" "gettid" "sigaltstack" "futex" "clock_gettime"
    "getrandom" "prctl" "arch_prctl" "set_tid_address" "set_robust_list" "sched_getaffinity"
    "madvise" "prlimit64" "getrlimit" "rseq" "getdents64" "access" "faccessat" "faccessat2"
    "readlink" "readlinkat" "fadvise64" "uname" "sysinfo" "poll" "memfd_create" "ftruncate"
    "link" "linkat" "rename" "renameat" "renameat2" "socket" "bind" "listen" "connect" "getsockname" "setsockopt" "getsockopt" "recvfrom""#;

/// `a` is the control worker's tool; `b` and `c` have a process each.
const TOOLS: &str = r#"workers "split" control="a"
    tool "a" { filesystem { allow "DIR/a" argument=#false } }
    tool "b" { filesystem { allow "DIR/b" argument=#false; deny "DIR/b/secret" } }
    tool "c" { filesystem { allow "DIR/c" argument=#false } }"#;

struct Setup {
    /// The folder, spelled as programs expect it.
    root: PathBuf,
    policy: PathBuf,
    server: PathBuf,
    /// What runs the server, if that is a script.
    #[cfg(target_os = "macos")]
    interpreter: Option<PathBuf>,
    #[cfg(windows)]
    inherited: Vec<String>,
    _dir: tempfile::TempDir,
}

/// Under a name of its own, by which its processes are found.
fn install_server(root: &Path) -> PathBuf {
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&image, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    image
}

/// What the server needs beside its tools.
#[cfg(target_os = "linux")]
fn base_policy(server: &Path) -> String {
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
        allow "{}" mode="exec"
    }}
}}"#,
        server.display()
    )
}

#[cfg(not(target_os = "linux"))]
fn base_policy(server: &Path) -> String {
    let image = server.display().to_string().replace('\\', "/");
    let runtime = format!(r#"runtime {{ filesystem {{ allow "{image}" mode="exec"; }} }}"#);
    if cfg!(target_os = "macos") {
        format!("sandbox require_lifetime_boundary=#false\n{runtime}")
    } else {
        runtime
    }
}

#[cfg(target_os = "linux")]
const MECHANISMS: (&str, &[&str]) = ("--linux-mechanism", &["native", "namespaced"]);
#[cfg(windows)]
const MECHANISMS: (&str, &[&str]) = ("--windows-mechanism", &["appcontainer", "psec"]);
/// There is no other to choose.
#[cfg(target_os = "macos")]
const MECHANISMS: (&str, &[&str]) = ("", &["sandbox-exec"]);

fn choose(mechanism: &str) -> Vec<&str> {
    match MECHANISMS.0 {
        "" => Vec::new(),
        option => vec![option, mechanism],
    }
}

/// Shown for a test that passes too, unlike what `eprintln!` writes.
fn record(text: &str) {
    let _ = writeln!(std::io::stderr(), "RECORD: {text}");
}

impl Setup {
    fn new(server: &str) -> Self {
        Self::with_server(server, install_server)
    }

    /// `install` puts the server into the folder that it gets.
    fn with_server(server: &str, install: impl FnOnce(&Path) -> PathBuf) -> Self {
        let mut dir = tempfile::Builder::new();
        dir.prefix("writ-workers-");
        // Outside `/tmp` and `/run`, which the namespaced route covers.
        #[cfg(target_os = "linux")]
        let dir = dir.tempdir_in("/var/tmp").unwrap();
        #[cfg(not(target_os = "linux"))]
        let dir = dir.tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let root = PathBuf::from(root.to_str().unwrap().trim_start_matches(r"\\?\"));
        for name in ["a", "b", "c"] {
            std::fs::create_dir(root.join(name)).unwrap();
            std::fs::write(root.join(name).join("file"), name).unwrap();
        }
        std::fs::write(root.join("b/secret"), "secret").unwrap();
        let program = install(&root);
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
            #[cfg(target_os = "macos")]
            interpreter: None,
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
        // As `policy resolve` does: the mechanism is not known to the document.
        let digest = load_kdl_policy_document_scanned_rules(&self.policy, "", None)
            .and_then(|(p, _)| p.bind_to_server(Some("s")))
            .ok()
            .and_then(|p| mcp_writ::policy::authority::effective_hash_for_approval(&p).ok())
            .unwrap_or_default();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_mcp-writ"));
        cmd.args([command, "--server", "s"])
            .args(options)
            .arg("--policy")
            .arg(&self.policy)
            .arg("--");
        #[cfg(target_os = "macos")]
        {
            let mut path = vec![self.root.clone()];
            path.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
            cmd.env("PATH", std::env::join_paths(path).unwrap());
            cmd.args(&self.interpreter);
        }
        cmd.arg(&self.server)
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

    /// What the server answers to one line, with nothing that limits it.
    fn say_outside(&self, line: &str) -> String {
        let mut child = Command::new(&self.server)
            .arg(&self.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "{line}").unwrap();
        let output = child.wait_with_output().unwrap();
        String::from_utf8(output.stdout).unwrap().trim().to_string()
    }

    fn start(&self, mechanism: &str, server: &[&str]) -> Session<'_> {
        self.start_with(mechanism, &[], server)
    }

    fn start_with(&self, mechanism: &str, more: &[&str], server: &[&str]) -> Session<'_> {
        let report = self.root.join("report.json");
        let audit = self.root.join("audit.jsonl");
        for old in [&report, &audit] {
            let _ = std::fs::remove_file(old);
        }
        let mut options = choose(mechanism);
        options.extend(more);
        options.extend(["--report", report.to_str().unwrap()]);
        options.extend(["--audit-log", audit.to_str().unwrap()]);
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
        self.mechanisms_of(MECHANISMS.1)
    }

    fn mechanisms_of(&self, mechanisms: &[&'static str]) -> Vec<&'static str> {
        let mut out = Vec::new();
        for mechanism in mechanisms.iter().copied() {
            let mut session = self.start(mechanism, &[]);
            if session.handshake().is_some() {
                assert!(session.finish().success);
                record(&format!("{mechanism} starts the server"));
                out.push(mechanism);
                continue;
            }
            let end = session.finish();
            if mechanism == "psec" && end.stderr.contains("capability-probe") {
                assert!(
                    std::env::var("MCP_WRIT_REQUIRE_WINISO_TESTS").as_deref() != Ok("1"),
                    "{}",
                    end.stderr
                );
                record(&format!("this Windows has no PSEC: {}", end.stderr));
                continue;
            }
            assert!(end.stderr.contains("launch refused"), "{}", end.stderr);
            common::skip_e2e_test(&format!("{mechanism}: {}", end.stderr));
        }
        out
    }

    #[cfg(windows)]
    fn processes(&self) -> Vec<String> {
        let name = self.server.file_name().unwrap().to_str().unwrap();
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
    fn servers(&self) -> usize {
        let name = self.server.file_name().unwrap().to_str().unwrap();
        let is_server = |line: &&String| line.split([' ', ',']).next().unwrap().contains(name);
        self.processes().iter().filter(is_server).count()
    }

    /// The command lines of the server's processes, with those that only
    /// set up or watch a sandbox.
    #[cfg(target_os = "linux")]
    fn processes(&self) -> Vec<String> {
        let lines = std::fs::read_dir("/proc")
            .unwrap()
            .flatten()
            .filter_map(|entry| std::fs::read(entry.path().join("cmdline")).ok())
            .map(|line| String::from_utf8_lossy(&line).replace('\0', " "));
        self.of_server(lines)
    }

    #[cfg(target_os = "macos")]
    fn processes(&self) -> Vec<String> {
        let output = Command::new("/bin/ps")
            .args(["-axww", "-o", "command="])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        self.of_server(text.lines().map(str::to_owned))
    }

    #[cfg(unix)]
    fn of_server(&self, lines: impl Iterator<Item = String>) -> Vec<String> {
        let image = self.server.display().to_string();
        lines
            .filter(|line| line.contains(&image) && !line.contains("--policy"))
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
        let (_, held) = session.call(tool, &format!(r#""op":"bounding","pid":{cap}"#));
        assert!(
            held == "0" || mechanism == "namespaced" || !is_root(),
            "{tool} holds {cap}"
        );
    }
    let name = format!(r#""name":"writ-{}""#, std::process::id());
    let (_, bound) = session.call("b", &format!(r#""op":"bind",{name}"#));
    assert_ne!(bound, "ok", "{mechanism}: the policy allows no such socket");
    let (_, joined) = session.call("a", &format!(r#""op":"connect",{name}"#));
    assert_ne!(
        joined, "ok",
        "{mechanism}: an abstract socket connects them"
    );
}

/// A server that names a socket it needs may create such sockets, and only
/// the Landlock domain of each process keeps the others away from them.
/// Before Landlock ABI 9 (Linux 7.1) no policy that starts allows any.
#[cfg(target_os = "linux")]
#[test]
fn an_abstract_socket_stays_within_its_process() {
    let setup = Setup::new(&format!(
        "runtime {{ network {{ allow unix=\"DIR/service.sock\" }} }}\n{TOOLS}"
    ));
    // The rule is bound to the socket that exists at the start.
    let service = setup.root.join("service.sock");
    let _service = std::os::unix::net::UnixListener::bind(service).unwrap();
    let mut session = setup.start("native", &[]);
    if session.handshake().is_none() {
        let end = session.finish();
        assert!(end.stderr.contains("launch refused"), "{}", end.stderr);
        assert!(
            end.stderr.contains("needs Landlock ABI v9"),
            "{}",
            end.stderr
        );
        record("native refuses a named socket on this kernel");
        return;
    }
    let name = format!(r#""name":"writ-named-{}""#, std::process::id());
    let (_, said) = session.call("b", &format!(r#""op":"bind",{name}"#));
    assert_eq!(said, "ok");
    let (_, said) = session.call("b", &format!(r#""op":"connect",{name}"#));
    assert_eq!(said, "ok", "its own process reaches it");
    let (_, said) = session.call("a", &format!(r#""op":"connect",{name}"#));
    assert_eq!(said, "PermissionError");
    let end = session.finish();
    assert!(end.success, "{}", end.stderr);
    record("native keeps an abstract socket within its process");
}

#[cfg(target_os = "linux")]
fn is_root() -> bool {
    // Safety: cannot fail and touches no memory.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::geteuid() == 0 }
}

#[test]
fn a_process_writes_only_to_its_own_temporary_folder() {
    let setup = Setup::new(TOOLS);
    for mechanism in setup.mechanisms() {
        let mut session = setup.start(mechanism, &[]);
        session.handshake().unwrap();
        let (_, private) = session.call("a", r#""op":"temp""#);
        // An error where a process gets no folder.
        if private.bytes().all(|b| b.is_ascii_hexdigit()) {
            let open = format!(r#""op":"open","hex":"{private}""#);
            assert_eq!(session.call("a", &open).1, "ok", "{mechanism}");
            assert_ne!(session.call("b", &open).1, "ok", "{mechanism}: {private}");
        } else if cfg!(target_os = "macos") {
            panic!("no temporary folder: {private}");
        }
        for (tool, folder) in [("a", "b"), ("b", "a"), ("b", "b")] {
            let (_, said) = session.call(tool, &format!(r#""op":"write","name":"{folder}""#));
            assert_eq!(said, "PermissionError", "{mechanism}: {tool} in {folder}");
        }
        let end = session.finish();
        assert!(end.success, "{mechanism}: {}", end.stderr);
    }
}

#[test]
fn a_process_without_the_permission_starts_no_other() {
    let setup = Setup::new(TOOLS);
    let program = setup.root.join("a/program.exe");
    std::fs::copy(&setup.server, program).unwrap();
    for mechanism in setup.mechanisms() {
        let mut session = setup.start(mechanism, &[]);
        session.handshake().unwrap();
        assert_eq!(session.call("a", r#""op":"thread""#).1, "ok");
        // The first is not allowed to run a program from there either.
        let (_, started) = session.call("a", r#""op":"start","name":"a""#);
        assert_ne!(started, "ok", "{mechanism}");
        #[cfg(target_os = "macos")]
        assert_ne!(session.call("a", r#""op":"fork""#).1, "ok");
        let end = session.finish();
        #[cfg(target_os = "macos")]
        assert!(
            end.stderr.contains("macOS does not keep programs"),
            "{}",
            end.stderr
        );
        assert!(end.success, "{mechanism}: {}", end.stderr);
    }
}

#[cfg(target_os = "macos")]
#[test]
fn a_process_does_not_see_the_arguments_of_another() {
    let setup = Setup::new(TOOLS);
    let mut session = setup.start(MECHANISMS.1[0], &[]);
    session.handshake().unwrap();
    let (a, _) = session.call("a", "");
    let (b, _) = session.call("b", "");
    for (tool, other) in [("a", b), ("b", a)] {
        let (_, read) = session.call(tool, &format!(r#""op":"arguments","pid":{other}"#));
        assert_ne!(read, "ok", "'{tool}' reads the arguments of the other");
    }
    assert!(session.finish().success);
}

/// A copy of a folder has other paths than the ones that are closed.
#[cfg(target_os = "macos")]
#[test]
fn a_folder_with_a_closed_place_is_not_copied_at_once() {
    let setup = Setup::new(TOOLS);
    let mut session = setup.start(MECHANISMS.1[0], &[]);
    session.handshake().unwrap();
    // The folder of the server's code holds those of the tools; that of 'b'
    // holds a denied file.
    for (tool, from, open, closed) in [
        ("a", setup.root.clone(), "a/file", "b/file"),
        ("b", setup.root.join("b"), "file", "secret"),
    ] {
        let (_, private) = session.call(tool, r#""op":"temp""#);
        let bytes: Vec<u8> = (0..private.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&private[at..at + 2], 16).unwrap())
            .collect();
        let private = PathBuf::from(String::from_utf8(bytes).unwrap());
        let copy = |from: &Path, name: &str| {
            let to = private.with_file_name(name);
            let both = PathBuf::from(format!("{}\n{}", from.display(), to.display()));
            (on_path("clone", &both), to)
        };
        let (clone, to) = copy(&from, "all");
        assert_eq!(session.call(tool, &clone).1, "PermissionError", "{tool}");
        let (_, said) = session.call(tool, &on_path("open", &to.join(closed)));
        assert_ne!(said, "ok", "{tool} reads {closed} in a copy");
        // One file can still be copied so, unless it is closed.
        let (clone, _) = copy(&from.join(open), "one");
        assert_eq!(session.call(tool, &clone).1, "ok", "{tool}");
        let (clone, _) = copy(&from.join(closed), "two");
        assert_eq!(session.call(tool, &clone).1, "PermissionError", "{tool}");
    }
    assert!(session.finish().success);
}

/// A server of an older version has one process, but the user has others.
#[cfg(target_os = "macos")]
#[test]
fn an_older_version_sees_no_other_process_and_copies_no_folder() {
    let setup = Setup::new(TOOLS);
    let dir = setup.root.display();
    let policy = format!(
        r#"policy version=3
logging fail_closed=#false
sandbox require_lifetime_boundary=#false
defaults {{ filesystem {{ allow "{dir}/a"; allow "{dir}/c" mode="write" }} }}
server "s" {{
    tool "a" {{
        filesystem replace=#true {{ allow none=#true; require-path #false }}
        arguments {{ opaque "path" }}
    }}
}}
"#
    );
    std::fs::write(&setup.policy, policy).unwrap();
    let mut session = setup.start(MECHANISMS.1[0], &[]);
    session.handshake().unwrap();
    let (own, _) = session.call("a", "");
    for (process, open) in [(own, true), (std::process::id(), false)] {
        let (_, read) = session.call("a", &format!(r#""op":"arguments","pid":{process}"#));
        assert_eq!(read == "ok", open, "the arguments of {process}: {read}");
    }
    let mut copy = |from: &str, to: &str| {
        let [from, to] = [from, to].map(|name| setup.root.join(name));
        let both = PathBuf::from(format!("{}\n{}", from.display(), to.display()));
        session.call("a", &on_path("clone", &both)).1
    };
    assert_eq!(copy("a", "c/all"), "PermissionError");
    assert_eq!(copy("a/file", "c/one"), "ok");
    assert!(session.finish().success);
}

/// A folder is the same under every spelling that opens it.
#[cfg(any(target_os = "macos", windows))]
#[test]
fn another_spelling_of_a_folder_keeps_it_apart() {
    let setup = Setup::new(&TOOLS.replace("DIR/b\"", "DIR/B\""));
    if !setup.root.join("B/file").exists() {
        record("this volume tells upper from lower case");
        return;
    }
    for mechanism in setup.mechanisms() {
        let mut session = setup.start(mechanism, &[]);
        session.handshake().unwrap();
        for name in ["b", "B"] {
            let read = format!(r#""op":"read","name":"{name}""#);
            assert_eq!(session.call("b", &read).1, "ok", "{mechanism}: {name}");
            let (_, said) = session.call("a", &read);
            assert_eq!(said, "PermissionError", "{mechanism}: {name}");
        }
        assert!(session.finish().success);
    }
}

/// The argument of a tool that is a path. The Auditor reads no path in it, so
/// only the process decides.
fn on_path(op: &str, path: &Path) -> String {
    let bytes = path.to_str().unwrap().bytes();
    let hex: String = bytes.map(|byte| format!("{byte:02x}")).collect();
    format!(r#""op":"{op}","hex":"{hex}""#)
}

/// The part of an allowed folder that is denied stays closed, whatever the
/// server does with the names around it.
#[test]
fn a_denied_part_stays_closed_in_a_folder_the_server_may_write() {
    let setup = Setup::new(
        r#"workers "split" control="a"
    tool "a" { filesystem { allow "DIR/a" argument=#false } }
    tool "b" { filesystem { allow "DIR/b" mode="write" argument=#false; deny "DIR/b/in/private"; deny "DIR/b/k\u{e4}se"; deny "DIR/b/**/.env" } }
    tool "c" { filesystem { allow "DIR/c" argument=#false } }"#,
    );
    let at = |name: &str| setup.root.join("b").join(name);
    for folder in ["in/private", "old"] {
        std::fs::create_dir_all(at(folder)).unwrap();
    }
    for name in ["in/private/file", "in/open", "k\u{e4}se", "old/.env"] {
        std::fs::write(at(name), "text").unwrap();
    }
    for mechanism in setup.mechanisms() {
        let mut session = setup.start(mechanism, &[]);
        session.handshake().unwrap();
        let mut said = |op: &str, path: &Path| session.call("b", &on_path(op, path)).1;
        assert_eq!(said("open", &at("in/open")), "ok", "{mechanism}");
        // The same place in other spellings, and with another name.
        std::fs::write(at("in/.env"), "made after the launch").unwrap();
        for name in [
            "in/private/file",
            "IN/Private/FILE",
            "k\u{e4}se",
            "ka\u{308}se",
            "in/.env",
            "in/.ENV",
        ] {
            // Elsewhere the launch settles which files are open.
            if mechanism != "sandbox-exec" && name.to_lowercase().ends_with(".env") {
                continue;
            }
            assert_ne!(said("open", &at(name)), "ok", "{mechanism}: {name}");
        }
        // Another file takes the name, as when the user saves it again. The
        // tests for Linux are in `isolation_e2e`.
        if cfg!(not(target_os = "linux")) {
            for name in ["in/private/file", "k\u{e4}se", "old/.env"] {
                let new = at("new");
                std::fs::write(&new, "new").unwrap();
                let replaced = std::fs::rename(&new, at(name)).is_ok();
                // With PSEC the guard holds a file that is denied by name.
                let held = mechanism == "psec" && name == "k\u{e4}se";
                assert_eq!(replaced, !held, "{mechanism}: {name}");
                assert_eq!(
                    said("open", &at(name)),
                    "PermissionError",
                    "{mechanism}: {name}"
                );
                assert_ne!(said("make", &at(name)), "ok", "{mechanism}: {name}");
            }
            assert_eq!(said("open", &at("in/open")), "ok", "{mechanism}");
        }
        let link = |from: &str, to: &str| {
            PathBuf::from(format!("{}\n{}", at(from).display(), at(to).display()))
        };
        said("link", &link("in/private/file", "link"));
        assert_ne!(said("open", &at("link")), "ok", "{mechanism}: a link");
        let moved = said("rename", &link("in", "moved"));
        assert_ne!(
            said("open", &at("moved/private/file")),
            "ok",
            "{mechanism}: moved: {moved}"
        );
        assert!(session.finish().success);
        let _ = std::fs::rename(at("moved"), at("in"));
        let _ = std::fs::remove_file(at("link"));
        std::fs::remove_file(at("in/.env")).unwrap();
    }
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
#[test]
fn a_killed_launch_leaves_neither_processes_nor_permissions() {
    let setup = Setup::new(TOOLS);
    for mechanism in setup.mechanisms() {
        let mut session = setup.start(mechanism, &[]);
        session.handshake().unwrap();
        session.call("b", "");
        assert_eq!(setup.servers(), 2);
        #[cfg(windows)]
        for name in ["a", "b"] {
            let none = setup.container_entries(name).is_empty();
            assert_eq!(none, mechanism == "psec", "{mechanism}: {name}");
        }
        session.child.kill().unwrap();
        let input = session.input.take();
        // The system or the cleanup owner ends the processes a moment later.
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
        #[cfg(windows)]
        for name in ["", "a", "b", "c"] {
            assert_eq!(setup.container_entries(name), [""; 0], "{name}");
        }
        assert!(!setup.root.join("recovery").exists(), "a record is left");
    }
}

#[cfg(unix)]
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

/// Two processes may use one folder, each in its own way, and the end of one
/// takes nothing from the other.
#[test]
fn a_shared_folder_stays_open_when_one_process_ends() {
    let setup = Setup::new(
        r#"workers "split" control="a"
    tool "a" { filesystem { allow "DIR/a" argument=#false; allow "DIR/c" mode="write" argument=#false } }
    tool "b" { filesystem { allow "DIR/a" argument=#false; allow "DIR/b" argument=#false; allow "DIR/c" argument=#false } }
    tool "c" { filesystem { allow "DIR/c" argument=#false } }"#,
    );
    let (read, write) = (r#""op":"read","name":"c""#, r#""op":"write","name":"c""#);
    for mechanism in setup.mechanisms() {
        let mut session = setup.start(mechanism, &[]);
        session.handshake().unwrap();
        for (tool, arguments, expected) in [
            ("a", write, "ok"),
            ("b", read, "ok"),
            ("b", write, "PermissionError"),
            ("c", write, "PermissionError"),
        ] {
            let (_, said) = session.call(tool, arguments);
            assert_eq!(said, expected, "{mechanism}: {tool} {arguments}");
        }
        assert!(session.finish().success);

        // Here 'b' is started, does not fit and is ended again.
        let mut session = setup.start(mechanism, &["mismatch"]);
        session.handshake().unwrap();
        assert_eq!(session.call("c", read).1, "ok", "{mechanism}");
        assert!(session.ask("b", "").unwrap().contains("\"error\""));
        let limit = Instant::now() + LIMIT;
        while setup.servers() > 2 {
            assert!(Instant::now() < limit, "'b' did not end");
            std::thread::sleep(Duration::from_millis(50));
        }
        for (tool, arguments) in [
            ("a", write),
            ("a", r#""op":"read","name":"a""#),
            ("c", read),
        ] {
            let (_, said) = session.call(tool, arguments);
            assert_eq!(said, "ok", "{mechanism}: {tool} {arguments}");
        }
        let end = session.finish();
        assert_eq!(end.statuses(), ["a exited", "b failed", "c exited"]);
    }
}

/// `dial` of the server, in a form the Auditor sees no destination in: what
/// is refused here is refused by the system.
fn dial(address: impl std::fmt::Display) -> String {
    let hex: String = address
        .to_string()
        .bytes()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!(r#""op":"dial","hex":"{hex}""#)
}

/// A port at `ip` where every connection gets one byte.
fn answering_port(ip: std::net::IpAddr) -> u16 {
    let listener = std::net::TcpListener::bind((ip, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = stream.write_all(b"!");
        }
    });
    port
}

/// A socket at an address of this machine that is reached without a loopback
/// device. No packet is sent for it.
fn outer_socket() -> Option<std::net::UdpSocket> {
    use std::net::{Ipv4Addr, UdpSocket};
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let route = socket.connect((Ipv4Addr::new(203, 0, 113, 1), 53));
    route.is_ok().then_some(socket)
}

/// Only the process of a tool that may connect can, and only to where that
/// tool may.
#[cfg(unix)]
#[test]
fn each_process_connects_only_to_where_its_tool_may() {
    use std::net::SocketAddr;
    let Some(probe) = outer_socket() else {
        return common::skip_e2e_test("no route for an IPv4 address");
    };
    let ip = probe.local_addr().unwrap().ip();
    let [first, second] = [(); 2].map(|()| answering_port(ip));
    // The native route limits ports, the other ones destinations too.
    let mechanisms: &[_] = if cfg!(target_os = "macos") {
        &[("sandbox-exec", ip.to_string())]
    } else {
        &[("native", "*".to_string()), ("namespaced", ip.to_string())]
    };
    for (mechanism, host) in mechanisms {
        let setup = Setup::new(&format!(
            r#"workers "split" control="a"
    tool "a" {{}}
    tool "b" {{ network {{ allow host="{host}" port={first} argument=#false }} }}
    tool "c" {{ network {{ allow host="{host}" port={second} argument=#false }} }}"#
        ));
        if !setup.mechanisms_of(&[mechanism]).contains(mechanism) {
            continue;
        }
        let mut session = setup.start(mechanism, &[]);
        session.handshake().unwrap();
        for (tool, port, reached) in [
            ("a", first, false),
            ("a", second, false),
            ("b", first, true),
            ("b", second, false),
            ("c", first, false),
            ("c", second, true),
        ] {
            let (_, said) = session.call(tool, &dial(SocketAddr::new(ip, port)));
            assert_eq!(said == "ok", reached, "{mechanism}: {tool} {port}: {said}");
            if !reached && (*mechanism == "native" || tool == "a" && cfg!(target_os = "macos")) {
                assert_eq!(said, "PermissionError");
            }
        }
        // The same port of a machine that the tool may not reach.
        let elsewhere = SocketAddr::from(([198, 51, 100, 7], first));
        if *mechanism != "native" {
            assert_ne!(session.call("b", &dial(elsewhere)).1, "ok");
        }
        if *mechanism == "sandbox-exec" {
            // The way around the proxy is closed.
            let past = dial(SocketAddr::new(ip, first)).replace("dial", "dial_past");
            assert_eq!(session.call("b", &past).1, "PermissionError");
            // So is the proxy of another process.
            let proxies = ["b", "c"].map(|tool| session.call(tool, r#""op":"proxy""#).1);
            assert_ne!(proxies[0], proxies[1]);
            for (tool, other) in [("a", 0), ("b", 1), ("c", 0)] {
                let other = dial(&proxies[other]).replace("dial", "dial_past");
                assert_eq!(session.call(tool, &other).1, "PermissionError", "{tool}");
            }
            // And UDP, which gets out of a process without a sandbox.
            let to = probe.local_addr().unwrap();
            assert_eq!(setup.say_outside(&format!("datagram {to}")), "ok");
            for tool in ["a", "b", "c"] {
                let sent = dial(to).replace("dial", "datagram");
                assert_eq!(session.call(tool, &sent).1, "PermissionError", "{tool}");
            }
            // A program that knows no proxy is taken to the one of its process.
            for (tool, port, expected) in [
                ("a", first, "PermissionError"),
                ("b", first, "ok"),
                ("b", second, "PermissionError"),
                ("c", first, "PermissionError"),
                ("c", second, "ok"),
            ] {
                let plain = dial(SocketAddr::new(ip, port)).replace("dial", "dial_plain");
                assert_eq!(session.call(tool, &plain).1, expected, "{tool} {port}");
            }
        }
        let end = session.finish();
        assert!(end.success, "{mechanism}: {}", end.stderr);
        assert_eq!(end.statuses(), ["a exited", "b exited", "c exited"]);
        if *mechanism != "native" {
            let found = |event: &str, worker: &str, address: SocketAddr| {
                let parts = [
                    format!(r#""event_type":"{event}""#),
                    format!(r#""worker":"{worker}""#),
                    format!("dest={} port={}", address.ip(), address.port()),
                ];
                end.audit
                    .lines()
                    .any(|line| parts.iter().all(|part| line.contains(part)))
            };
            for (event, worker, address) in [
                ("sandbox.network_denied", "b", elsewhere),
                ("sandbox.network_allowed", "b", SocketAddr::new(ip, first)),
                ("sandbox.network_allowed", "c", SocketAddr::new(ip, second)),
            ] {
                assert!(
                    found(event, worker, address),
                    "{event} {worker}: {}",
                    end.audit
                );
            }
        }
        if *mechanism == "sandbox-exec" {
            let numbers = r#""connect_proxy":{"proxy_lost":false,"stats":{"accepted":2,"#;
            assert_eq!(end.report.matches(numbers).count(), 2, "{}", end.report);
        }
    }
}

/// One process for all tools connects to where any of them may, and no
/// further.
#[cfg(target_os = "macos")]
#[test]
fn one_process_for_all_tools_connects_only_to_where_they_may() {
    use std::net::SocketAddr;
    let Some(probe) = outer_socket() else {
        return common::skip_e2e_test("no route for an IPv4 address");
    };
    let to = probe.local_addr().unwrap();
    let [open, closed] = [(); 2].map(|()| SocketAddr::new(to.ip(), answering_port(to.ip())));
    let network = format!(
        r#"network {{ allow host="{}" port={} argument=#false }}"#,
        open.ip(),
        open.port()
    );
    let same = ["a", "b", "c"].map(|tool| format!("    tool \"{tool}\" {{ {network} }}"));
    let shared = format!(
        r#"workers "shared"
    tool "a" {{}}
    tool "b" {{ {network} }}
    tool "c" {{}}"#
    );
    for server in [same.join("\n"), shared] {
        let setup = Setup::new(&server);
        let mut session = setup.start(MECHANISMS.1[0], &[]);
        session.handshake().unwrap();
        for (op, address, expected) in [
            ("dial", open, "ok"),
            ("dial", closed, "status 403"),
            ("dial_past", open, "PermissionError"),
            ("dial_past", closed, "PermissionError"),
            ("dial_plain", open, "ok"),
            ("dial_plain", closed, "PermissionError"),
            ("datagram", to, "PermissionError"),
        ] {
            let (_, said) = session.call("a", &dial(address).replace("dial", op));
            assert_eq!(said, expected, "{server}: {op} {address}");
        }
        let end = session.finish();
        assert!(end.success, "{}", end.stderr);
        assert_eq!(end.statuses().len(), 1, "{}", end.report);
    }
}

/// So does a program that a shell or a script starts, although macOS takes the
/// library away from both.
#[cfg(target_os = "macos")]
#[test]
fn a_program_started_by_a_shell_connects_only_to_where_its_tool_may() {
    use std::net::SocketAddr;
    let Some(probe) = outer_socket() else {
        return common::skip_e2e_test("no route for an IPv4 address");
    };
    let ip = probe.local_addr().unwrap().ip();
    let [open, closed] = [(); 2].map(|()| SocketAddr::new(ip, answering_port(ip)));
    let setup = Setup::new(&format!(
        r#"workers "split" control="a"
    tool "a" {{}}
    tool "b" {{
        process {{ allow }}
        network {{ allow host="{ip}" port={} argument=#false }}
    }}"#,
        open.port()
    ));
    let mut session = setup.start(MECHANISMS.1[0], &[]);
    session.handshake().unwrap();
    for way in ["shell", "part", "found", "script"] {
        for (address, expected) in [(open, "ok"), (closed, "PermissionError")] {
            let asked = dial(format!("{way} {address}")).replace("dial", "dial_by");
            assert_eq!(session.call("b", &asked).1, expected, "{way} {address}");
        }
    }
    let end = session.finish();
    assert!(end.success, "{}", end.stderr);
}

/// Answers a call with whether it could connect, as `net.connect` does it.
#[cfg(target_os = "macos")]
const IN_NODE: &str = r#"#!/usr/bin/env node
const said = (id, result) => console.log(JSON.stringify({ jsonrpc: "2.0", id, result }));
require("readline").createInterface({ input: process.stdin }).on("line", line => {
    const { id, method, params } = JSON.parse(line);
    if (method === "initialize") {
        said(id, {
            protocolVersion: params.protocolVersion,
            capabilities: { tools: {} },
            serverInfo: { name: "node", version: "1" },
        });
    } else if (method === "tools/list") {
        const inputSchema = { type: "object", properties: { hex: { type: "string" } } };
        said(id, { tools: [{ name: "b", description: "Connects.", inputSchema }] });
    } else if (method === "tools/call") {
        const [host, port] = Buffer.from(params.arguments.hex, "hex").toString().split(" ");
        let text = "refused";
        const socket = require("net").connect(Number(port), host);
        socket.on("data", () => { text = "ok"; socket.destroy(); });
        socket.on("error", () => {});
        socket.on("close", () => {
            said(id, { content: [{ type: "text", text: `${process.pid} ${text}` }] });
        });
    }
});
"#;

/// Starts the server beside it as `npx` does.
#[cfg(target_os = "macos")]
const LIKE_NPX: &str = r#"
const { dirname, basename } = require("path");
const env = { ...process.env, PATH: dirname(__filename) + "/bin:" + process.env.PATH };
const name = basename(__filename, ".js");
const server = require("child_process").spawn("sh", ["-c", name], { stdio: "inherit", env });
server.on("exit", code => process.exit(code ?? 1));
"#;

#[cfg(target_os = "macos")]
const IN_PYTHON: &str = r#"
import json, os, socket, sys
def said(id, result):
    print(json.dumps({"jsonrpc": "2.0", "id": id, "result": result}), flush=True)
for line in sys.stdin:
    message = json.loads(line)
    id, method = message.get("id"), message["method"]
    if method == "initialize":
        said(id, {"protocolVersion": message["params"]["protocolVersion"],
                  "capabilities": {"tools": {}},
                  "serverInfo": {"name": "python", "version": "1"}})
    elif method == "tools/list":
        schema = {"type": "object", "properties": {"hex": {"type": "string"}}}
        said(id, {"tools": [{"name": "b", "description": "Connects.", "inputSchema": schema}]})
    elif method == "tools/call":
        host, port = bytes.fromhex(message["params"]["arguments"]["hex"]).decode().split(" ")
        try:
            with socket.create_connection((host, int(port)), 5) as s:
                text = "ok" if s.recv(1) else "refused"
        except OSError:
            text = "refused"
        said(id, {"content": [{"type": "text", "text": f"{os.getpid()} {text}"}]})
"#;

/// The Python that `/usr/bin/python3` starts.
#[cfg(target_os = "macos")]
const REAL_PYTHON: &str = "/Library/Developer/CommandLineTools/usr/bin/python3";

/// Whether the system loads a library into `program`, without mcp-writ.
#[cfg(target_os = "macos")]
fn takes_a_library(program: &str) -> bool {
    let dir = common::real_tempdir();
    let library = dir.path().join("probe.dylib");
    std::fs::write(dir.path().join("probe.rs"), "").unwrap();
    let built = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--crate-type=cdylib", "-o"])
        .args([&library, &dir.path().join("probe.rs")])
        .output()
        .expect("run rustc");
    assert!(built.status.success(), "{built:?}");
    let output = Command::new(program)
        .args(["-c", "pass"])
        .env("DYLD_INSERT_LIBRARIES", &library)
        .env("DYLD_PRINT_LIBRARIES", "1")
        .output()
        .unwrap();
    let loaded = String::from_utf8_lossy(&output.stderr).contains("probe.dylib");
    output.status.success() && loaded
}

/// The same for servers in Node.js and Python, with the functions of theirs
/// that read no proxy settings.
#[cfg(target_os = "macos")]
#[test]
fn servers_that_know_no_proxy_connect_only_to_where_they_may() {
    let Some(probe) = outer_socket() else {
        return common::skip_e2e_test("no route for an IPv4 address");
    };
    let ip = probe.local_addr().unwrap().ip();
    let [open, closed] = [(); 2].map(|()| answering_port(ip));
    let in_a_shell = LIKE_NPX.replace("\"-c\", name", "\"-c\", \"cd . && \" + name");
    assert_ne!(in_a_shell, LIKE_NPX);
    let of_macos = Path::new("/usr/bin/python3");
    for (what, interpreter, text) in [
        ("node", "node", IN_NODE),
        ("like npx", "node", LIKE_NPX),
        ("like npx with two commands", "node", &in_a_shell),
        ("python3", "python3", IN_PYTHON),
        ("python3 of macOS", "", IN_PYTHON),
    ] {
        let found = if interpreter.is_empty() {
            // What is there only starts this one.
            let real = Path::new(REAL_PYTHON);
            real.exists().then(|| of_macos.to_path_buf())
        } else {
            std::env::split_paths(&std::env::var_os("PATH").unwrap())
                .map(|folder| folder.join(interpreter))
                .find(|path| path.is_file())
                .filter(|path| !path.starts_with("/usr/bin"))
        };
        let Some(interpreter) = found else {
            record(&format!("{what}: not tried, because it is not installed"));
            continue;
        };
        let tool = format!(
            r#"tool "b" {{
        process {{ allow }}
        network {{ allow host="{ip}" port={open} argument=#false }}
    }}"#
        );
        let mut setup = Setup::with_server(&tool, |root| {
            use std::os::unix::fs::PermissionsExt as _;
            let name = format!("w{}", uuid::Uuid::new_v4().simple());
            let code = root.join("code");
            std::fs::create_dir_all(code.join("bin")).unwrap();
            let behind = code.join("bin").join(&name);
            std::fs::write(&behind, IN_NODE).unwrap();
            std::fs::set_permissions(&behind, std::fs::Permissions::from_mode(0o755)).unwrap();
            let server = code.join(name + ".js");
            std::fs::write(&server, text).unwrap();
            server
        });
        let policy = std::fs::read_to_string(&setup.policy).unwrap();
        let code = setup.root.join("code").display().to_string();
        let server = setup.server.display().to_string();
        std::fs::write(&setup.policy, policy.replace(&server, &code)).unwrap();
        setup.interpreter = Some(interpreter.clone());
        let mut session = setup.start(MECHANISMS.1[0], &[]);
        if session.handshake().is_none() {
            panic!("{what}: {}", session.finish().stderr);
        }
        let said = [
            (ip.to_string(), open),
            (ip.to_string(), closed),
            ("name.invalid".into(), open),
        ]
        .map(|(host, port)| {
            let asked = dial(format!("{host} {port}")).replace(r#""op":"dial","#, "");
            session.call("b", &asked).1
        });
        let end = session.finish();
        assert!(end.success, "{what}: {}", end.stderr);
        // Whether it loads the library depends on how Apple signed it.
        if interpreter == of_macos && !takes_a_library(REAL_PYTHON) {
            assert_eq!(said, ["refused"; 3], "{what}: {}", end.stderr);
            record(&format!("{what}: loads no library and reached nothing"));
            continue;
        }
        let expected = ["ok", "refused", "refused"];
        assert_eq!(said, expected, "{what}: {}", end.stderr);
        // The name reached the proxy, which judged it.
        assert!(end.audit.contains("name.invalid"), "{what}: {}", end.audit);
        record(&format!(
            "{what}: {} reached its destination",
            interpreter.display()
        ));
    }
}

/// A port of this machine is reached without the proxy, which does not go
/// there.
#[cfg(target_os = "macos")]
#[test]
fn a_process_with_a_proxy_still_reaches_the_ports_of_this_machine_it_may() {
    let ip = std::net::Ipv4Addr::LOCALHOST.into();
    let port = answering_port(ip);
    let address = std::net::SocketAddr::new(ip, port);
    let setup = Setup::new(&format!(
        r#"workers "split" control="a"
    tool "a" {{ network {{ allow host="192.0.2.1" argument=#false }} }}
    tool "b" {{ network {{
        allow host="192.0.2.1" argument=#false
        allow host="localhost" port={port} argument=#false
    }} }}"#
    ));
    let mut session = setup.start(MECHANISMS.1[0], &[]);
    session.handshake().unwrap();
    let past = dial(address).replace("dial", "dial_past");
    assert_eq!(session.call("a", &past).1, "PermissionError");
    assert_eq!(session.call("b", &past).1, "ok");
    for tool in ["a", "b"] {
        assert_eq!(session.call(tool, &dial(address)).1, "status 403");
    }
    let end = session.finish();
    assert!(end.success, "{}", end.stderr);
}

/// `*` and host names do not stand for a private address, which may be a
/// service of the local network that nobody thought of. A rule that names the
/// address opens it, also beside a `*` with a port. A `*` for every port takes
/// the place of all other rules, so beside it the address stays closed.
#[cfg(target_os = "macos")]
#[test]
fn a_private_address_is_reached_only_where_a_rule_names_it() {
    let ip = outer_socket().map(|probe| probe.local_addr().unwrap().ip());
    let Some(std::net::IpAddr::V4(ip)) = ip.filter(|ip| match ip {
        std::net::IpAddr::V4(ip) => ip.is_private(),
        std::net::IpAddr::V6(_) => false,
    }) else {
        return common::skip_e2e_test("no private IPv4 address");
    };
    let port = answering_port(ip.into());
    let address = dial(std::net::SocketAddr::new(ip.into(), port));
    for (everything, named) in [
        (
            format!(r#"allow host="*" port={port} argument=#false"#),
            "ok",
        ),
        (
            r#"allow host="*" argument=#false; deny host="a.test""#.to_string(),
            "status 403",
        ),
    ] {
        let setup = Setup::new(&format!(
            r#"workers "split" control="a"
    tool "a" {{}}
    tool "b" {{ network {{ {everything} }} }}
    tool "c" {{ network {{ {everything}; allow cidr="{ip}/32" port={port} argument=#false }} }}"#
        ));
        let mut session = setup.start(MECHANISMS.1[0], &[]);
        session.handshake().unwrap();
        assert_eq!(session.call("b", &address).1, "status 403", "{everything}");
        assert_eq!(session.call("c", &address).1, named, "{everything}");
        let end = session.finish();
        assert!(end.success, "{}", end.stderr);
    }
}

/// A port of this machine is open on all loopback addresses, and the proxy is
/// not asked, so a `deny` for one of them stops the launch. Where every
/// destination is allowed but for the `deny`, the port stays closed.
#[cfg(target_os = "macos")]
#[test]
fn a_deny_for_this_machine_is_not_lost_beside_its_port() {
    let ip = std::net::Ipv4Addr::LOCALHOST.into();
    let port = answering_port(ip);
    let with = |network: &str| {
        Setup::new(&format!(
            r#"workers "split" control="a"
    tool "a" {{ filesystem {{ allow "DIR/a" mode="write" argument=#false }} }}
    tool "b" {{ network {{
        {network}
        allow host="localhost" port={port} argument=#false
        deny cidr="127.0.0.0/8"
    }} }}"#
        ))
    };
    for network in ["", r#"allow host="192.0.2.1" argument=#false"#] {
        let setup = with(network);
        let mut session = setup.start(MECHANISMS.1[0], &["mark"]);
        assert!(session.handshake().is_none(), "{network}");
        let end = session.finish();
        assert!(!end.success);
        for part in ["worker 'b' ", "127.0.0.0/8", "all loopback addresses"] {
            assert!(end.stderr.contains(part), "{network}: {}", end.stderr);
        }
        assert!(!setup.root.join("a/started").exists(), "{network}");
    }
    let setup = with(r#"allow host="*" argument=#false"#);
    let mut session = setup.start(MECHANISMS.1[0], &[]);
    session.handshake().unwrap();
    let address = std::net::SocketAddr::new(ip, port);
    let past = dial(address).replace("dial", "dial_past");
    assert_eq!(session.call("b", &past).1, "PermissionError");
    assert_eq!(session.call("b", &dial(address)).1, "status 403");
    let end = session.finish();
    assert!(end.success, "{}", end.stderr);
}

/// Nothing answers at the address, so a process that may connect waits in
/// vain, and one that may not is refused at once.
#[cfg(windows)]
#[test]
fn only_the_process_of_a_tool_that_may_connect_gets_out() {
    let address = "192.0.2.1:443";
    for (mechanism, rules) in [
        (
            "appcontainer",
            r#"allow host="*" argument=#false; inbound allow=#true"#,
        ),
        ("psec", r#"allow host="192.0.2.1" argument=#false"#),
    ] {
        let setup = Setup::new(&format!(
            r#"workers "split" control="a"
    tool "a" {{}}
    tool "b" {{ network {{ {rules} }} }}"#
        ));
        if !setup.mechanisms_of(&[mechanism]).contains(&mechanism) {
            continue;
        }
        let mut session = setup.start(mechanism, &[]);
        session.handshake().unwrap();
        for (tool, refused) in [("a", true), ("b", false)] {
            let (_, said) = session.call(tool, &dial(address));
            assert_eq!(
                said == "PermissionError",
                refused,
                "{mechanism}: {tool}: {said}"
            );
        }
        if mechanism == "psec" {
            let (_, said) = session.call("b", &dial("192.0.2.2:443"));
            assert_eq!(said, "PermissionError", "another destination");
        }
        let end = session.finish();
        assert!(end.success, "{mechanism}: {}", end.stderr);
    }
}

/// Where each tool may go is its own: PSEC refuses what only another tool may
/// reach. Nothing answers, so what is allowed ends without an answer.
#[cfg(windows)]
#[test]
fn each_process_gets_only_the_destinations_of_its_tool() {
    let [first, second] = ["192.0.2.1", "198.51.100.7"];
    for (workers, open) in [
        (
            "workers \"split\" control=\"a\"",
            [("b", first), ("c", second)].as_slice(),
        ),
        ("workers \"shared\"", &[("a", first), ("a", second)]),
    ] {
        let setup = Setup::new(&format!(
            r#"{workers}
    tool "a" {{}}
    tool "b" {{ network {{ allow host="{first}" argument=#false }} }}
    tool "c" {{ network {{ allow host="{second}" argument=#false }} }}"#
        ));
        if !setup.mechanisms_of(&["psec"]).contains(&"psec") {
            return;
        }
        let mut session = setup.start("psec", &[]);
        session.handshake().unwrap();
        let tools: &[_] = if open[0].0 == "a" {
            &["a"]
        } else {
            &["a", "b", "c"]
        };
        for tool in tools {
            for address in [first, second, "203.0.113.9"] {
                let (_, said) = session.call(tool, &dial(format!("{address}:443")));
                let refused = !open.contains(&(*tool, address));
                assert_eq!(
                    said == "PermissionError",
                    refused,
                    "{workers}: {tool} {address}: {said}"
                );
            }
        }
        let end = session.finish();
        assert!(end.success, "{}", end.stderr);
    }
}

/// A process without network permissions reaches only the proxy that was
/// opened for it, and that connects to where its tool may go.
#[cfg(windows)]
#[test]
fn each_process_gets_out_only_through_its_own_proxy() {
    use std::net::{Ipv4Addr, SocketAddr};
    let Some(probe) = outer_socket() else {
        return common::skip_e2e_test("no route for an IPv4 address");
    };
    let ip = probe.local_addr().unwrap().ip();
    let [first, second] = [(); 2].map(|()| answering_port(ip));
    let here = answering_port(Ipv4Addr::LOCALHOST.into());
    let setup = Setup::new(&format!(
        r#"workers "split" control="a"
    tool "a" {{}}
    tool "b" {{ network {{ allow host="{ip}" port={first} argument=#false }} }}
    tool "c" {{ network {{
        allow host="{ip}" port={second} argument=#false
        allow host="localhost" port={here} argument=#false
    }} }}"#
    ));
    if setup.mechanisms_of(&["appcontainer"]).is_empty() {
        return;
    }
    let to = |port: u16| SocketAddr::new(ip, port).to_string();
    let elsewhere = SocketAddr::from(([198, 51, 100, 7], first));
    let mut session = setup.start("appcontainer", &[]);
    session.handshake().unwrap();
    for (tool, address, expected) in [
        ("b", to(first), "ok"),
        ("b", to(second), "status 403"),
        ("b", elsewhere.to_string(), "status 403"),
        ("b", format!("localhost:{here}"), "status 403"),
        ("b", format!("name.invalid:{first}"), "status 403"),
        ("c", to(first), "status 403"),
        ("c", to(second), "ok"),
        ("c", format!("localhost:{here}"), "ok"),
        ("c", format!("127.0.0.1:{here}"), "ok"),
        ("c", format!("localhost:{first}"), "status 403"),
    ] {
        assert_eq!(
            session.call(tool, &dial(&address)).1,
            expected,
            "{tool} {address}"
        );
    }

    // Each process reaches its own proxy and no other listener here.
    let proxies = ["b", "c"].map(|tool| session.call(tool, r#""op":"proxy""#).1);
    assert_ne!(proxies[0], proxies[1]);
    assert_eq!(session.call("a", r#""op":"proxy""#).1, "none");
    let here = format!("127.0.0.1:{here}");
    for address in [&to(first), &to(second), &here, &proxies[0], &proxies[1]] {
        // An ordinary program does not reach the proxies either.
        let outside = setup.say_outside(&format!("knock {address}"));
        assert_eq!(
            outside == "ok",
            !proxies.contains(address),
            "{address}: {outside}"
        );
        for (tool, own) in [("a", None), ("b", Some(0)), ("c", Some(1))] {
            let reached = own.is_some_and(|own| &proxies[own] == address);
            let knock = dial(address).replace("dial", "knock");
            let (_, said) = session.call(tool, &knock);
            assert_eq!(said == "ok", reached, "{tool} {address}: {said}");
        }
    }

    // UDP gets out of a process without a sandbox only.
    let inbox = std::net::UdpSocket::bind((ip, 0)).unwrap();
    let limit = std::time::Duration::from_secs(3);
    inbox.set_read_timeout(Some(limit)).unwrap();
    let address = inbox.local_addr().unwrap();
    assert_eq!(setup.say_outside(&format!("datagram {address}")), "ok");
    inbox.recv(&mut [0]).unwrap();
    for tool in ["a", "b", "c"] {
        let sent = dial(address).replace("dial", "datagram");
        let (_, said) = session.call(tool, &sent);
        record(&format!("datagram from {tool}: {said}"));
    }
    assert!(inbox.recv(&mut [0]).is_err(), "a datagram got out");

    let end = session.finish();
    assert!(end.success, "{}", end.stderr);
    assert_eq!(end.statuses(), ["a exited", "b exited", "c exited"]);
    for (event, worker, port) in [
        ("sandbox.network_allowed", "b", first),
        ("sandbox.network_denied", "b", second),
        ("sandbox.network_allowed", "c", second),
        ("sandbox.network_denied", "c", first),
    ] {
        let parts = [
            format!(r#""event_type":"{event}""#),
            format!(r#""worker":"{worker}""#),
            format!("dest={ip} port={port}"),
        ];
        let mut lines = end.audit.lines();
        assert!(
            lines.any(|line| parts.iter().all(|part| line.contains(part))),
            "{event} {worker}: {}",
            end.audit
        );
    }
    let intact = r#""connect_proxy":{"proxy_lost":false,"#;
    assert_eq!(end.report.matches(intact).count(), 2, "{}", end.report);
    assert_eq!(setup.servers(), 0);
    for name in ["a", "b", "c"] {
        let left = setup.container_entries(name);
        assert!(left.is_empty(), "{name}: {left:?}");
    }
}

/// A question for a name server could carry data out, so none of them is
/// answered inside, also not by the service of Windows that asks for others.
#[cfg(windows)]
#[test]
fn no_process_gets_names_looked_up() {
    let setup = Setup::new(
        r#"workers "split" control="a"
    tool "a" {}
    tool "b" { network { allow host="192.0.2.1" argument=#false } }"#,
    );
    if setup.mechanisms_of(&["appcontainer"]).is_empty() {
        return;
    }
    let questions = [("lookup", "example.com:80"), ("query", "example.com")];
    for (op, name) in questions {
        let said = setup.say_outside(&format!("{op} {name}"));
        if said != "ok" {
            return common::skip_e2e_test(&format!("no names are looked up here: {op}: {said}"));
        }
    }
    let mut session = setup.start("appcontainer", &[]);
    session.handshake().unwrap();
    for tool in ["a", "b"] {
        for (op, name) in questions {
            let (_, said) = session.call(tool, &dial(name).replace("dial", op));
            record(&format!("{op} in {tool}: {said}"));
            assert_ne!(said, "ok", "{op} in {tool}");
        }
    }
    let end = session.finish();
    assert!(end.success, "{}", end.stderr);
}

/// Two services of macOS connect for whoever asks them: one looks up names, the
/// other fetches what the URLs in a certificate name. Only the tool that the
/// policy lets have certificates checked reaches the second.
#[cfg(target_os = "macos")]
#[test]
fn no_service_of_the_system_connects_for_a_process_that_may_not() {
    for (setting, check) in [("", false), ("system-certificate-check allow=#true", true)] {
        let setup = Setup::new(&format!(
            r#"workers "split" control="a"
    tool "a" {{}}
    tool "b" {{ network {{ allow host="localhost" port=9 argument=#false }} }}
    tool "c" {{ network {{ allow host="192.0.2.1" argument=#false; {setting} }} }}"#
        ));
        if setup.mechanisms().is_empty() {
            return;
        }
        let asks = [
            ("com.apple.mDNSResponder", [false; 3]),
            ("com.apple.dnssd.service", [false; 3]),
            ("com.apple.trustd", [false, false, check]),
            ("com.apple.trustd.agent", [false, false, check]),
            // One that every process may use, or the others would prove nothing.
            ("com.apple.logd", [true; 3]),
        ];
        let mut session = setup.start("sandbox-exec", &[]);
        session.handshake().unwrap();
        for (name, expected) in asks {
            let outside = setup.say_outside(&format!("service {name}"));
            record(&format!("service {name} outside: {outside}"));
            for (tool, reached) in ["a", "b", "c"].into_iter().zip(expected) {
                let (_, said) = session.call(tool, &dial(name).replace("dial", "service"));
                assert_eq!(said == "ok", reached, "{name} in {tool}, {setting}: {said}");
                assert!(!reached || outside == "ok", "{name}: {outside}");
            }
        }
        // The library of a process with a proxy answers by itself, so only the
        // others show whether a name is looked up.
        let name = "example.com:80";
        if setup.say_outside(&format!("lookup {name}")) == "ok" {
            for tool in ["a", "b"] {
                let (_, said) = session.call(tool, &dial(name).replace("dial", "lookup"));
                assert_ne!(said, "ok", "lookup in {tool}");
            }
        } else {
            record("SKIP: no names are looked up here");
        }
        let end = session.finish();
        assert!(end.success, "{}", end.stderr);
    }
}

/// The proxy carries only TCP, and nothing else lets a process out: a server
/// outside this computer gets no datagram of it, or its answer does not arrive.
/// The process that may reach everything and accept connections has no proxy.
#[cfg(windows)]
#[test]
fn no_process_behind_a_proxy_exchanges_datagrams() {
    let setup = Setup::new(
        r#"workers "split" control="a"
    tool "a" {}
    tool "b" { network { allow host="*" argument=#false } }
    tool "c" { network { allow host="*" argument=#false; inbound allow=#true } }"#,
    );
    if setup.mechanisms_of(&["appcontainer"]).is_empty() {
        return;
    }
    // Public name servers.
    let servers = ["1.1.1.1:53", "8.8.8.8:53"];
    let answers = |server: &&str| setup.say_outside(&format!("exchange {server}")) == "ok";
    let Some(server) = servers.into_iter().find(answers) else {
        return common::skip_e2e_test("no name server outside answers over UDP");
    };
    let mut session = setup.start("appcontainer", &[]);
    session.handshake().unwrap();
    for (tool, out) in [("a", false), ("b", false), ("c", true)] {
        let ask = dial(server).replace("dial", "exchange");
        let (_, said) = session.call(tool, &ask);
        record(&format!("exchange from {tool}: {said}"));
        assert_eq!(said == "ok", out, "{tool} {server}: {said}");
    }
    let end = session.finish();
    assert!(end.success, "{}", end.stderr);
}

/// Windows asks a web server for the files below `\\host@port\`, and does so
/// outside of the process that opens one. It asks for no process without
/// network capabilities.
///
/// For a minute it does not ask again where it found no such folder, whoever
/// opens one. So each process has a server of its own and is the first to try
/// it, and a program outside then shows that this server would be asked.
#[cfg(windows)]
#[test]
fn no_process_has_windows_ask_a_web_server_for_a_file() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let setup = Setup::new(
        r#"workers "split" control="a"
    tool "a" {}
    tool "b" { network { allow host="*" argument=#false } }"#,
    );
    if setup.mechanisms_of(&["appcontainer"]).is_empty() {
        return;
    }
    let web_server = || {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let came = std::sync::Arc::new(AtomicUsize::new(0));
        let count = came.clone();
        std::thread::spawn(move || {
            for stream in server.incoming().map_while(Result::ok) {
                count.fetch_add(1, Ordering::SeqCst);
                let _ = (&stream).write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
            }
        });
        (format!(r"\\127.0.0.1@{port}\DavWWWRoot\file"), came)
    };
    let (file, came) = web_server();
    setup.say_outside(&format!("open {file}"));
    if came.load(Ordering::SeqCst) == 0 {
        // Not `skip_e2e_test`: the WebClient service is missing on a server
        // and, elsewhere, runs only after something has asked for it.
        return record("SKIP: no WebClient service runs, so nothing would ask");
    }
    let mut session = setup.start("appcontainer", &[]);
    session.handshake().unwrap();
    for tool in ["a", "b"] {
        let (file, came) = web_server();
        let (_, said) = session.call(tool, &on_path("open", Path::new(&file)));
        let asked = came.load(Ordering::SeqCst);
        setup.say_outside(&format!("open {file}"));
        let then = came.load(Ordering::SeqCst);
        record(&format!(
            "a file of a web server in {tool}: {said}, asked {asked}, then outside {then}"
        ));
        assert_ne!(said, "ok", "{tool}");
        assert_eq!(asked, 0, "{tool}: {said}");
        assert_ne!(then, 0, "{tool}: nobody would have been asked: {said}");
    }
    let end = session.finish();
    assert!(end.success, "{}", end.stderr);
}

/// What is allowed also carries data. The peers are outside this computer,
/// whose own addresses a container cannot reach, and send something first.
#[cfg(windows)]
#[test]
#[ignore = "needs two peers: MCP_WRIT_TEST_PEERS=<IPv4:port>,<IPv4:port>"]
fn an_allowed_connection_carries_data() {
    let peers = std::env::var("MCP_WRIT_TEST_PEERS").expect("MCP_WRIT_TEST_PEERS");
    let (first, second) = peers.split_once(',').expect("two peers");
    let host = |peer: &str| peer.split(':').next().unwrap().to_string();
    assert_ne!(host(first), host(second));
    let one = |peer: &str| format!(r#"allow host="{}" argument=#false"#, host(peer));
    let all = r#"allow host="*" argument=#false; inbound allow=#true"#.to_string();
    for (mechanism, b, c, open) in [
        (
            "appcontainer",
            all,
            String::new(),
            [("b", first), ("b", second)],
        ),
        (
            "psec",
            one(first),
            one(second),
            [("b", first), ("c", second)],
        ),
    ] {
        let setup = Setup::new(&format!(
            r#"workers "split" control="a"
    tool "a" {{}}
    tool "b" {{ network {{ {b} }} }}
    tool "c" {{ network {{ {c} }} }}"#
        ));
        if !setup.mechanisms_of(&[mechanism]).contains(&mechanism) {
            continue;
        }
        let mut session = setup.start(mechanism, &[]);
        session.handshake().unwrap();
        for tool in ["a", "b", "c"] {
            for peer in [first, second] {
                let (_, said) = session.call(tool, &dial(peer));
                let wanted = if open.contains(&(tool, peer)) {
                    "ok"
                } else {
                    "PermissionError"
                };
                assert_eq!(said, wanted, "{mechanism}: {tool} {peer}");
            }
        }
        let end = session.finish();
        assert!(end.success, "{mechanism}: {}", end.stderr);
    }
}

/// A rule that one of the processes could not have stops all of them, with
/// what to write instead.
#[test]
fn a_network_rule_that_cannot_be_kept_stops_the_launch() {
    let setup = Setup::new(
        r#"workers "split" control="a"
    tool "a" { filesystem { allow "DIR/a" mode="write" argument=#false } }
    tool "b" { network { inbound allow=#true } }"#,
    );
    for mechanism in MECHANISMS.1.iter().copied() {
        let mut session = setup.start(mechanism, &["mark"]);
        assert!(session.handshake().is_none());
        let end = session.finish();
        assert!(!end.success);
        assert!(!setup.root.join("a/started").exists(), "{mechanism}");
        if mechanism == "psec" {
            // Refused when the policy is loaded.
            assert!(end.stderr.contains("no ingress rules"), "{}", end.stderr);
            continue;
        }
        for part in ["worker 'b' ", "accept connections", "remove 'inbound"] {
            assert!(end.stderr.contains(part), "{mechanism}: {}", end.stderr);
        }
        assert_eq!(end.statuses(), ["a failed", "b not_started"]);
        let plan = setup.command("plan", &choose(mechanism), &[]).output();
        let plan = String::from_utf8(plan.unwrap().stdout).unwrap();
        assert!(plan.contains(r#""status":"blocked""#), "{plan}");
        assert!(plan.contains("worker 'b' "), "{plan}");
    }
}

/// A `deny` that the mechanism would lose stops the launch. One that it
/// keeps holds for its own tool only.
#[test]
#[cfg(target_os = "linux")]
fn a_deny_beside_an_open_port_is_kept_or_stops_the_launch() {
    let Some(probe) = outer_socket() else {
        return common::skip_e2e_test("no route for an IPv4 address");
    };
    let ip = probe.local_addr().unwrap().ip();
    let port = answering_port(ip);
    let peer = std::net::SocketAddr::new(ip, port);
    let setup = Setup::new(&format!(
        r#"workers "split" control="a"
    tool "a" {{ filesystem {{ allow "DIR/a" mode="write" argument=#false }} }}
    tool "b" {{ network {{ allow host="*" port={port} argument=#false; deny cidr="{ip}/32" }} }}
    tool "c" {{ network {{ allow host="*" port={port} argument=#false }} }}"#
    ));
    let mut session = setup.start("native", &["mark"]);
    assert!(session.handshake().is_none());
    let end = session.finish();
    assert!(!end.success);
    assert!(end.stderr.contains(&format!("{ip}/32")), "{}", end.stderr);
    assert!(!setup.root.join("a/started").exists());

    if setup.mechanisms_of(&["namespaced"]).is_empty() {
        return;
    }
    let mut session = setup.start("namespaced", &[]);
    session.handshake().unwrap();
    assert_eq!(session.call("c", &dial(peer)).1, "ok");
    assert_ne!(session.call("b", &dial(peer)).1, "ok");
    let end = session.finish();
    assert!(end.success, "{}", end.stderr);
    let denied = |line: &&str| {
        line.contains(r#""event_type":"sandbox.network_denied""#)
            && line.contains(r#""worker":"b""#)
    };
    let audit = std::fs::read_to_string(setup.root.join("audit.jsonl")).unwrap();
    assert!(audit.lines().any(|line| denied(&line)), "{audit}");
}

/// Two tools may connect anywhere and only one of them may accept
/// connections. Where a mechanism cannot keep the two apart, none of the
/// processes starts. One process for all tools may do both.
#[test]
fn tools_that_differ_only_in_accepting_connections() {
    let tools = r#"
    tool "a" { filesystem { allow "DIR/a" mode="write" argument=#false } }
    tool "b" { network { allow host="*" argument=#false; inbound allow=#true } }
    tool "c" { network { allow host="*" argument=#false } }"#;
    for (workers, count) in [
        ("workers \"split\" control=\"a\"", 3),
        ("workers \"shared\"", 1),
    ] {
        let setup = Setup::new(&format!("{workers}{tools}"));
        for mechanism in MECHANISMS.1.iter().copied() {
            let reason = match (mechanism, count) {
                // Refused when the policy is loaded.
                ("psec", _) => "cannot express unrestricted outbound egress",
                ("native" | "namespaced", _) => "cannot be allowed to accept connections",
                _ => "",
            };
            let case = format!("{mechanism}, {workers}");
            if reason.is_empty() {
                if !setup.mechanisms_of(&[mechanism]).contains(&mechanism) {
                    continue;
                }
                let mut session = setup.start(mechanism, &[]);
                session.handshake().unwrap();
                let mut processes = ["a", "b", "c"].map(|tool| session.call(tool, "").0);
                processes.sort_unstable();
                let distinct = 1 + processes.windows(2).filter(|p| p[0] != p[1]).count();
                assert_eq!(distinct, count, "{case}");
                // Nothing answers, and one that may not connect is told at once.
                #[cfg(windows)]
                for tool in ["a", "b", "c"] {
                    let (_, said) = session.call(tool, &dial("192.0.2.1:443"));
                    let refused = count == 3 && tool == "a";
                    assert_eq!(said == "PermissionError", refused, "{case}: {tool}: {said}");
                }
                let end = session.finish();
                assert!(end.success, "{case}: {}", end.stderr);
                continue;
            }
            let mut session = setup.start(mechanism, &["mark"]);
            assert!(session.handshake().is_none(), "{case}");
            let end = session.finish();
            assert!(!end.success, "{case}");
            assert!(end.stderr.contains(reason), "{case}: {}", end.stderr);
            assert!(!setup.root.join("a/started").exists(), "{case}");
            if mechanism != "psec" {
                let plan = setup.command("plan", &choose(mechanism), &[]).output();
                let plan = String::from_utf8(plan.unwrap().stdout).unwrap();
                assert!(plan.contains(r#""status":"blocked""#), "{case}: {plan}");
            }
        }
    }
}

/// What stops one of the processes stops the launch, and `plan` says it too.
#[test]
fn a_process_that_cannot_start_stops_the_launch() {
    let setup = Setup::new(TOOLS);
    let plan = |mechanism| {
        let output = setup
            .command("plan", &choose(mechanism), &[])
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

/// The folder of the server's code is open to every process. A file of one
/// tool must not be readable there by another name.
#[cfg(target_os = "macos")]
#[test]
fn a_second_name_in_the_folder_of_the_code_stops_the_launch() {
    let setup = Setup::new(TOOLS);
    let alias = setup.root.join("alias");
    std::fs::hard_link(setup.root.join("c/file"), &alias).unwrap();
    let mut session = setup.start(MECHANISMS.1[0], &[]);
    assert!(session.handshake().is_none());
    let end = session.finish();
    assert!(end.stderr.contains("a hard link that"), "{}", end.stderr);
    std::fs::remove_file(&alias).unwrap();

    // Made after the launch, it stops the process that starts then.
    let mut session = setup.start(MECHANISMS.1[0], &[]);
    session.handshake().unwrap();
    std::fs::hard_link(setup.root.join("c/file"), &alias).unwrap();
    let refused = session.ask("b", "").unwrap();
    assert!(refused.contains("could not be started"), "{refused}");
    session.finish();
}

/// The server leaves a mark as soon as it runs.
#[cfg(target_os = "macos")]
#[test]
fn a_later_process_that_cannot_start_keeps_the_first_from_starting() {
    let setup = Setup::new(&TOOLS.replace(r#""DIR/a""#, r#""DIR/a" mode="write""#));
    let mark = setup.root.join("a/started");
    let link = setup.root.join("b/link");
    std::fs::hard_link(setup.root.join("b/secret"), &link).unwrap();
    let mut session = setup.start(MECHANISMS.1[0], &["mark"]);
    assert!(session.handshake().is_none());
    let end = session.finish();
    assert!(end.stderr.contains("worker 'b'"), "{}", end.stderr);
    assert!(!mark.exists(), "a process ran: {}", end.stderr);

    std::fs::remove_file(&link).unwrap();
    let mut session = setup.start(MECHANISMS.1[0], &["mark"]);
    session.handshake().unwrap();
    assert!(mark.exists(), "the mark shows that a process ran");
    assert!(session.finish().success);
}

/// Without a sandbox there is nothing the boundary would be needed for.
#[cfg(target_os = "macos")]
#[test]
fn a_dry_run_needs_no_boundary() {
    let setup = Setup::new(TOOLS);
    let text = std::fs::read_to_string(&setup.policy).unwrap();
    let text = text.replace("sandbox require_lifetime_boundary=#false\n", "");
    std::fs::write(&setup.policy, text).unwrap();
    let mut session = setup.start(MECHANISMS.1[0], &[]);
    assert!(session.handshake().is_none());
    let end = session.finish();
    assert!(
        end.stderr.contains("require_lifetime_boundary"),
        "{}",
        end.stderr
    );

    let mut session = setup.start_with(MECHANISMS.1[0], &["--dry-run"], &[]);
    session.handshake().unwrap();
    let (a, _) = session.call("a", "");
    let (b, said) = session.call("b", r#""op":"read","name":"a""#);
    assert_ne!(a, b);
    assert_eq!(said, "ok", "'b' runs without a sandbox");
    assert!(session.finish().success);
}

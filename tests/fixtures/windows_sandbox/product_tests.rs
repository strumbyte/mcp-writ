//! Acceptance through the actual command/payload product path.
use super::*;
use std::io::{BufRead, BufReader};

#[cfg(windows)]
#[test]
fn stop_barrier_forwards_status_and_cancellation_to_the_cli() {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };

    let Some(wrapper) = compiled_fixture("wsb_stop_barrier.rs", "wsb-stop-barrier.exe") else {
        return;
    };
    let dir = tempfile::tempdir_in(test_root()).unwrap();
    let marker = dir.path().join("cli.pid");
    let shell = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let script = "[IO.File]::WriteAllText($env:WSB_FIXTURE_READY, [string]$PID); \
                  [Console]::ReadLine() | Out-Null; exit 23";
    for cancel in [false, true] {
        let child = Command::new(&wrapper)
            .env("WSB_FIXTURE_REAL_CLI", &shell)
            .env("WSB_FIXTURE_READY", &marker)
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut adapter = ProcGuard(child);
        let deadline = Instant::now() + Duration::from_secs(15);
        let pid = loop {
            if let Some(pid) = std::fs::read_to_string(&marker)
                .ok()
                .and_then(|s| s.parse().ok())
            {
                break pid;
            }
            assert!(
                adapter.0.try_wait().unwrap().is_none() && Instant::now() < deadline,
                "real CLI did not publish its PID"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        // SAFETY: acquire a new, non-inheritable handle to this live fixture
        // process. OwnedHandle closes it after the final wait.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let cli = unsafe {
            OwnedHandle::from_raw_handle(OpenProcess(PROCESS_SYNCHRONIZE, false, pid).unwrap().0)
        };
        // SAFETY: the closure borrows the live SYNCHRONIZE handle.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let wait = |millis| unsafe { WaitForSingleObject(HANDLE(cli.as_raw_handle()), millis) };
        assert_eq!(wait(0), WAIT_TIMEOUT);
        if cancel {
            adapter.0.kill().unwrap();
        } else {
            drop(adapter.0.stdin.take());
        }
        assert_eq!(wait(5_000), WAIT_OBJECT_0);
        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(status) = adapter.0.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "adapter did not finish");
            std::thread::sleep(Duration::from_millis(10));
        };
        if !cancel {
            assert_eq!(status.code(), Some(23));
        }
        std::fs::remove_file(&marker).unwrap();
    }
}

struct Product {
    child: ProcGuard,
    input: Option<std::process::ChildStdin>,
    output: std::sync::mpsc::Receiver<String>,
    dirs: WsbDirs,
    state: PathBuf,
    started: Instant,
}

impl Product {
    fn launch() -> Option<Self> {
        Self::launch_policy(sandbox_policy())
    }
    fn launch_policy(policy_text: String) -> Option<Self> {
        Self::launch_with_cli(policy_text, None)
    }
    fn launch_with_cli(policy_text: String, stop_barrier: Option<&Path>) -> Option<Self> {
        if let Some(reason) = check_sandbox_prereqs() {
            common::skip_wsb_test(&reason);
            return None;
        }
        if let Some(reason) = product_wsb_resolvable() {
            common::skip_wsb_test(&reason);
            return None;
        }
        let probe = compiled_probe()?;
        let dirs = session_dirs();
        std::fs::copy(probe, dirs.ro.join("server.exe")).unwrap();
        let policy = dirs._root.path().join("policy.kdl");
        std::fs::write(&policy, policy_text).unwrap();
        let state = dirs._root.path().join("state");
        std::fs::create_dir(&state).unwrap();
        host_memory_snapshot(&dirs.rw, "before");
        let started = Instant::now();
        let mut host = Command::new(env!("CARGO_BIN_EXE_mcp-writ"));
        if let Some(cli) = stop_barrier {
            host.env("MCP_WRIT_WSB_EXE", cli)
                .env("WSB_FIXTURE_REAL_CLI", wsb_cli())
                .env("WSB_FIXTURE_SESSION_ROOT", &state);
        }
        let mut child = host
            .args(["run", "--isolation", "windows-sandbox", "--sandbox-payload"])
            .arg(&dirs.ro)
            .arg("--sandbox-state")
            .arg(&state)
            .arg("--sandbox-runtime")
            .arg(
                Path::new(env!("CARGO_BIN_EXE_mcp-writ-wsb-relay"))
                    .parent()
                    .unwrap(),
            )
            .arg("--policy")
            .arg(policy)
            .arg("--report")
            .arg(dirs.rw.join("host-report.json"))
            .args(["--", "server.exe"])
            // Product must keep enforcement even when this host override exists.
            .env("MCP_WRIT_SKIP_SANDBOX", "1")
            // Session fixtures stage under `target\`, whose checkout ACL
            // can grant another principal replace access — host-ACL
            // dependent, not what the product contract exercises.
            .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(std::fs::File::create(dirs.rw.join("product-stderr.log")).unwrap())
            .spawn()
            .unwrap();
        let input = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        let (tx, output) = std::sync::mpsc::sync_channel(8);
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else {
                    break;
                };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Some(Self {
            child: ProcGuard(child),
            input,
            output,
            dirs,
            state,
            started,
        })
    }
    fn send(&mut self, text: &str) {
        writeln!(self.input.as_mut().unwrap(), "{text}").unwrap();
        self.input.as_mut().unwrap().flush().unwrap();
    }
    fn read(&self) -> String {
        let line = self
            .output
            .recv_timeout(Duration::from_secs(45))
            .unwrap_or_else(|e| {
                panic!(
                    "product response: {e}; stderr={}",
                    std::fs::read_to_string(self.dirs.rw.join("product-stderr.log"))
                        .unwrap_or_default()
                )
            });
        let json = nojson::RawJson::parse(&line).expect("MCP stdout must be pure JSON");
        assert_eq!(
            json.value()
                .to_member("jsonrpc")
                .unwrap()
                .required()
                .unwrap()
                .as_string_str()
                .unwrap(),
            "2.0"
        );
        line
    }
    fn rpc(&mut self, text: &str) -> String {
        self.send(text);
        self.read()
    }
    fn initialize(&mut self) {
        let response = self.rpc(&request(0, "initialize", r#"{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"pr24-product","version":"1"}}"#));
        assert!(response.contains("\"result\""), "{response}");
        self.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        let list = self.rpc(&request(1, "tools/list", "{}"));
        assert!(list.contains("net_probe"), "{list}");
    }
    fn session_dir(&self) -> PathBuf {
        std::fs::read_dir(&self.state)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path()
    }
    fn id(&self) -> String {
        std::fs::read_to_string(self.session_dir().join("unit-id")).unwrap()
    }
    fn finish(&mut self) -> i32 {
        self.input.take();
        assert!(
            wait_until(30, || self.child.0.try_wait().unwrap().is_some()),
            "product did not terminate"
        );
        self.child.0.wait().unwrap().code().unwrap()
    }
    fn retain(&self) {
        // Retain evidence, excluding command payloads and credentials.
        if let Ok(entries) = std::fs::read_dir(self.state.clone()) {
            for entry in entries.flatten() {
                let session = entry.path();
                for file in ["launch-report.json", "unit-id"] {
                    let _ = std::fs::copy(session.join(file), self.dirs.rw.join(file));
                }
                copy_evidence(&session.join("rw"), &self.dirs.rw);
            }
        }
    }
}

fn copy_evidence(src: &Path, dst: &Path) {
    let Ok(entries) = std::fs::read_dir(src) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        // The same fixed records retained by WsbDirs. Never preserve relay-hello
        // or arbitrary workspace/RPC payloads as validation evidence.
        if ["report", "logs"].iter().any(|n| name == *n) && entry.path().is_dir() {
            std::fs::create_dir_all(dst.join(&name)).unwrap();
            for file in std::fs::read_dir(entry.path()).unwrap().flatten() {
                if file.file_type().unwrap().is_file() {
                    let _ = std::fs::copy(file.path(), dst.join(&name).join(file.file_name()));
                }
            }
        } else if ["relay-status.txt", "agent.log", "stderr.log"]
            .iter()
            .any(|n| name == *n)
        {
            let _ = std::fs::copy(entry.path(), dst.join(name));
        }
    }
}

impl Drop for Product {
    fn drop(&mut self) {
        self.input.take();
        // A failed assertion must not leak the VM, even if the host process
        // itself is no longer able to run its guard.
        let _ = self.child.0.kill();
        let _ = self.child.0.wait();
        if let Ok(entries) = std::fs::read_dir(&self.state) {
            for entry in entries.flatten() {
                if let Ok(id) = std::fs::read_to_string(entry.path().join("unit-id"))
                    && uuid::Uuid::parse_str(&id).is_ok()
                {
                    let _ = cli_output(
                        &wsb_cli(),
                        &["stop", "--id", &id, "--raw"],
                        Duration::from_secs(15),
                    );
                }
            }
        }
        let _ = wait_until(10, || sandbox_pids().is_ok_and(|p| p.is_empty()));
        self.retain();
    }
}

#[test]
fn wsb_product_stdio_restart_and_controls() {
    let _lock = VM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for sample in 0..3 {
        let Some(mut p) = Product::launch() else {
            return;
        };
        p.initialize();
        let contact = p.started.elapsed().as_secs_f64();
        assert!(contact < 30.0, "first contact budget: {contact}s");
        let identity = p.rpc(&tool_call(
            2,
            "vm_identity",
            r#"{"path":"C:/relay-rw/workspace"}"#,
        ));
        assert!(
            identity.contains("appcontainer=true") && identity.contains("in_job=true"),
            "{identity}"
        );
        std::fs::write(p.dirs.rw.join("guest-identity.json"), &identity).unwrap();
        let (guest_total_physical_bytes, _) = guest_memory_bytes(&identity);
        let memory_mib = guest_total_physical_bytes as f64 / (1024.0 * 1024.0);
        host_memory_snapshot(&p.dirs.rw, "during");
        for (id, name, args, required) in [
            (
                3,
                "create_file",
                r#"{"path":"C:/relay-rw/workspace/product.txt","content":"pr24"}"#,
                "result",
            ),
            (
                4,
                "read_file",
                r#"{"path":"C:/relay-rw/workspace/product.txt"}"#,
                "pr24",
            ),
            (
                5,
                "create_file",
                r#"{"path":"C:/Windows/pr24-denied.txt"}"#,
                "os error 5",
            ),
            (
                6,
                "net_probe",
                // `addr` omitted — the probe defaults to 192.0.2.1:80; a
                // read_only tool may not carry host/URL arguments.
                r#"{"path":"C:/relay-rw/workspace"}"#,
                "10013",
            ),
            (
                7,
                "env_probe",
                r#"{"path":"C:/relay-rw/workspace"}"#,
                "mcp_vars_present=[]",
            ),
            (8, "exec_shell", r#"{"cmd":"whoami"}"#, "error"),
            (
                9,
                "read_file",
                r#"{"path":"C:/relay-rw/workspace/.ssh/id_rsa"}"#,
                "error",
            ),
        ] {
            let response = p.rpc(&tool_call(id, name, args));
            assert!(response.contains(required), "{name}: {response}");
        }
        let unknown = p.rpc(&request(10, "unknown/request", "{}"));
        assert!(unknown.contains("error"), "{unknown}");
        let large = "z".repeat(900 * 1024);
        let echoed = p.rpc(&tool_call(
            11,
            "echo",
            &format!(r#"{{"path":"C:/relay-rw/workspace","text":"{large}"}}"#),
        ));
        assert!(echoed.contains(&large), "large JSON-RPC frame changed");
        let mut times = Vec::new();
        for id in 100..130 {
            let start = Instant::now();
            assert!(
                p.rpc(&tool_call(
                    id,
                    "echo",
                    r#"{"path":"C:/relay-rw/workspace","text":"ping"}"#
                ))
                .contains("ping")
            );
            times.push(start.elapsed().as_secs_f64() * 1000.0);
        }
        times.sort_by(f64::total_cmp);
        let p95 = times[28];
        assert!(p95 < 20.0, "RPC p95 budget: {p95}ms");
        // An independent product invocation must refuse the existing VM.
        let other = Command::new(env!("CARGO_BIN_EXE_mcp-writ"))
            .args(["run", "--isolation", "windows-sandbox", "--", "server.exe"])
            .output()
            .unwrap();
        assert!(!other.status.success());
        assert!(String::from_utf8_lossy(&other.stderr).contains("existing Windows Sandbox"));
        let stop = Instant::now();
        assert_eq!(
            p.finish(),
            0,
            "{}",
            std::fs::read_to_string(p.dirs.rw.join("product-stderr.log")).unwrap()
        );
        let stop_s = stop.elapsed().as_secs_f64();
        host_memory_snapshot(&p.dirs.rw, "after");
        assert!(stop_s < 10.0, "stop budget: {stop_s}s");
        assert!(
            !listed_ids(
                &cli_output(&wsb_cli(), &["list", "--raw"], Duration::from_secs(15)).unwrap()
            )
            .unwrap()
            .contains(&uuid::Uuid::parse_str(&p.id()).unwrap())
        );
        assert!(
            !p.session_dir().join("ro").exists(),
            "staging/credentials must be removed"
        );
        p.retain();
        let report = std::fs::read_to_string(p.dirs.rw.join("host-report.json")).unwrap();
        assert!(
            report.contains("\"configured\":\"windows-sandbox\"")
                && report.contains("\"verified\":\"windows-sandbox\""),
            "{report}"
        );
        assert!(report.contains("\"state\":\"received\"") && report.contains("cleanup confirmed"));
        assert_report(
            &p.dirs,
            nojson::RawJson::parse(&report)
                .unwrap()
                .value()
                .to_member("launch_id")
                .unwrap()
                .required()
                .unwrap()
                .as_string_str()
                .unwrap(),
        );
        assert_audit(&p.dirs);
        std::fs::write(p.dirs.rw.join("metrics.json"), format!(r#"{{"tier":"product","sample":{sample},"contact_s":{contact},"rpc_p95_ms":{p95},"stop_s":{stop_s},"memory_mib":{memory_mib}}}"#)).unwrap();
        eprintln!(
            "PR24 product sample={sample} contact={contact:.3}s rpc_p95={p95:.3}ms stop={stop_s:.3}s"
        );
    }
}

#[test]
fn wsb_product_abnormal_exit_and_external_stop() {
    let _lock = VM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for external in [false, true] {
        let Some(mut p) = Product::launch() else {
            return;
        };
        p.initialize();
        if external {
            cli_output(
                &wsb_cli(),
                &["stop", "--id", &p.id(), "--raw"],
                Duration::from_secs(15),
            )
            .unwrap();
            assert!(
                wait_until(20, || p.child.0.try_wait().unwrap().is_some()),
                "external VM stop must terminate the host while stdin remains open"
            );
            assert_ne!(p.finish(), 0);
        } else {
            p.send(&tool_call(
                3,
                "exit_child",
                r#"{"path":"C:/relay-rw/workspace","code":3}"#,
            ));
            assert_eq!(p.finish(), 3);
        }
        let report = std::fs::read_to_string(p.dirs.rw.join("host-report.json")).unwrap();
        assert!(report.contains("cleanup confirmed"), "{report}");
    }
}

#[test]
fn wsb_product_missing_audit_fails_closed() {
    let _lock = VM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(reason) = check_sandbox_prereqs() {
        common::skip_wsb_test(&reason);
        return;
    }
    let Some(wrapper) = compiled_fixture("wsb_stop_barrier.rs", "wsb-stop-barrier.exe") else {
        return;
    };
    // The explicit CLI binding requires caller-trusted ancestors. Shared
    // build trees can be writable by other users, so stage just this tiny
    // executable under the user's profile and remove it with the TempDir.
    let trusted = tempfile::Builder::new()
        .prefix("mcp-writ-wsb-test-")
        .tempdir_in(std::env::var_os("USERPROFILE").expect("Windows user profile"))
        .unwrap();
    let cli = trusted.path().join("stop-barrier.exe");
    std::fs::copy(wrapper, &cli).unwrap();
    let Some(mut p) = Product::launch_with_cli(sandbox_policy(), Some(&cli)) else {
        return;
    };
    p.initialize();
    let rw = p.session_dir().join("rw");
    assert_ne!(p.finish(), 0);
    assert!(rw.join("logs/audit.moved").is_file());
    let final_guest_report = std::fs::read_to_string(rw.join("report/report.json")).unwrap();
    let final_json = nojson::RawJson::parse(&final_guest_report).unwrap();
    let result = final_json
        .value()
        .to_member("result")
        .unwrap()
        .required()
        .unwrap();
    assert_eq!(
        result
            .to_member("exit_code")
            .unwrap()
            .required()
            .unwrap()
            .as_raw_str(),
        "0"
    );
    assert_eq!(
        result
            .to_member("status")
            .unwrap()
            .required()
            .unwrap()
            .as_raw_str(),
        r#""exited""#
    );
    let report = std::fs::read_to_string(p.dirs.rw.join("host-report.json")).unwrap();
    assert!(
        report.contains("required guest audit file is missing")
            && report.contains("cleanup confirmed")
            && report.contains(final_guest_report.trim()),
        "{report}"
    );
}

#[test]
fn wsb_product_v2_wire_and_missing_report() {
    let _lock = VM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let policy = sandbox_policy()
        .replace("policy version=1", "policy version=2")
        .replace(
            "server \"wsb-probe\" {",
            "server \"wsb-probe\" {\n mcp { allow \"elicitation/create\" }\n",
        );
    let Some(mut p) = Product::launch_policy(policy) else {
        return;
    };
    let modern_call = |id: i64, text: &str, caps: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"echo","arguments":{{"path":"C:/relay-rw/workspace","text":"{text}"}},"_meta":{{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{caps}}}}}}}"#
        )
    };
    let list = p.rpc(&request(
        0,
        "tools/list",
        &format!("{{{}}}", common::META_2026),
    ));
    assert!(list.contains("echo"), "{list}");
    let valid = p.rpc(&modern_call(1, "pr24/mrtr", r#"{"elicitation":{}}"#));
    assert!(
        valid.contains("input_required"),
        "explicit rule + original-request capability must pass: {valid}"
    );
    let denied = p.rpc(&modern_call(2, "pr24/mrtr", "{}"));
    assert!(
        denied.contains("-32001") && !denied.contains("input_required"),
        "{denied}"
    );
    let normal = p.rpc(&modern_call(3, "pr24/server-request", "{}"));
    assert!(
        normal.contains("pr24/server-request") && !normal.contains("sampling/createMessage"),
        "unsolicited server request leaked: {normal}"
    );
    let recovery = p.rpc(&modern_call(4, "still-usable", "{}"));
    assert!(recovery.contains("still-usable"), "{recovery}");
    let report_dir = p.session_dir().join("rw/report");
    std::fs::rename(
        &report_dir,
        report_dir.with_file_name("report-before-failure"),
    )
    .unwrap();
    std::fs::write(report_dir, "deliberate invalid report channel").unwrap();
    assert_ne!(p.finish(), 0);
    let report = std::fs::read_to_string(p.dirs.rw.join("host-report.json")).unwrap();
    assert!(
        report.contains("\"state\":\"missing\"") || report.contains("\"state\":\"invalid\""),
        "{report}"
    );
}

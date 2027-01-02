//! `generate-policy --policy-version 4`: what the draft says about a server
//! whose tools need different permissions, and that the server runs once the
//! edits that the draft names are made.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use mcp_writ::policy::isolation::ISOLATION_VERSION;

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/v4_draft");
const FILES: [&str; 4] = [
    "server.py",
    "mcp/__init__.py",
    "mcp/server/__init__.py",
    "mcp/server/fastmcp.py",
];

/// The server in a folder of its own, beside `data` and `notes`.
struct Server {
    root: PathBuf,
    python: &'static str,
    _dir: tempfile::TempDir,
}

impl Server {
    fn new() -> Option<Self> {
        let python = if cfg!(windows) { "py" } else { "python3" };
        if mcp_writ::workload::resolve_command_path(python).is_err() {
            common::skip_e2e_test("v4 draft: no Python on PATH");
            return None;
        }
        let Some(dir) = common::restricted_tempdir() else {
            common::skip_e2e_test("v4 draft: no write-restricted temp root");
            return None;
        };
        let root = common::plain_spelling(&dir.path().canonicalize().unwrap());
        for folder in ["app/mcp/server", "app/notes", "data"] {
            std::fs::create_dir_all(root.join(folder)).unwrap();
        }
        for file in FILES {
            std::fs::copy(Path::new(FIXTURE).join(file), root.join("app").join(file)).unwrap();
        }
        Some(Self {
            root,
            python,
            _dir: dir,
        })
    }

    #[cfg(unix)]
    fn path(&self, name: &str) -> String {
        common::policy_path_str(&self.root.join(name))
    }

    fn command(&self, arguments: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_mcp-writ"));
        command
            .args(arguments)
            .args(["--", self.python])
            .arg(self.root.join("app/server.py"))
            .current_dir(&self.root)
            .env_remove("MCP_WRIT_SKIP_SANDBOX");
        command
    }

    fn draft(&self, options: &[&str]) -> String {
        let out = self.root.join("draft.kdl");
        let mut arguments = vec!["generate-policy", "--policy-version", "4", "--output"];
        arguments.push(out.to_str().unwrap());
        arguments.extend(options);
        let output = self.command(&arguments).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        std::fs::read_to_string(&out).unwrap()
    }
}

fn load(kdl: &str) -> mcp_writ::policy::Policy {
    mcp_writ::policy::kdl_loader::parse_kdl_policy(kdl).unwrap_or_else(|e| panic!("{e}\n{kdl}"))
}

/// The line of `tool` in `kdl`, and the edits that the comments above it name.
fn tool_and_edits<'a>(kdl: &'a str, tool: &str) -> (&'a str, Vec<&'a str>) {
    let lines: Vec<&str> = kdl.lines().collect();
    let start = format!("tool \"{tool}\"");
    let at = lines
        .iter()
        .position(|line| line.trim_start().starts_with(&start))
        .unwrap_or_else(|| panic!("no {start}: {kdl}"));
    let edits = lines[..at]
        .iter()
        .rev()
        .take_while(|line| line.trim_start().starts_with("// "))
        .filter_map(|line| Some(line.split_once("e.g. {")?.1.rsplit_once('}')?.0.trim()))
        .collect();
    (lines[at], edits)
}

#[test]
fn the_draft_gives_each_tool_only_what_its_code_shows() {
    let Some(server) = Server::new() else {
        return;
    };
    let kdl = server.draft(&[]);
    let policy = load(&kdl);
    assert_eq!(policy.version, ISOLATION_VERSION);
    // `py` starts the Python that runs the server.
    let launcher = cfg!(windows).then_some(true);
    assert_eq!(policy.runtime_process, launcher, "{kdl}");
    assert!(!kdl.contains("server-defaults"), "{kdl}");
    for (name, edits, starts_programs) in [
        (
            "read_file",
            vec![r#"filesystem { allow "/data/**" mode="read" }"#],
            false,
        ),
        (
            "write_file",
            vec![r#"filesystem { allow "/data/**" mode="write" }"#],
            false,
        ),
        ("run_command", vec![], true),
    ] {
        let tool = policy.tools.iter().find(|t| t.name == name).unwrap();
        assert!(tool.allowed, "{kdl}");
        assert_eq!(tool.process_exec_allowed, starts_programs, "{name}: {kdl}");
        assert!(!tool.fs_explicit && !tool.network_explicit, "{name}: {kdl}");
        assert_eq!(tool_and_edits(&kdl, name).1, edits, "{name}: {kdl}");
    }
}

/// Live discovery, the edits as the draft words them, then `run`.
#[cfg(unix)]
#[test]
fn the_server_runs_once_the_edits_in_the_draft_are_made() {
    use std::io::Write as _;
    use std::process::Stdio;

    #[cfg(target_os = "linux")]
    if !common::native_boundary_or_skip() {
        return;
    }
    let Some(server) = Server::new() else {
        return;
    };
    let draft = server.draft(&[
        "--live-discovery",
        "--unsafe-discovery-best-effort-lifetime",
    ]);
    let mut edited = draft.replacen(
        "\nserver \"auto-generated\"",
        &format!(
            "\n{}server \"auto-generated\"",
            common::sandbox_waiver_node("")
        ),
        1,
    );
    let (data, notes) = (server.path("data"), server.path("app/notes"));
    for (tool, folder, more) in [
        ("read_file", &data, ""),
        ("write_file", &data, r#"opaque "/params/arguments/text""#),
        ("add_note", &notes, r#"opaque "/params/arguments/text""#),
        (
            "run_command",
            &data,
            r#"opaque "/params/arguments/command""#,
        ),
    ] {
        let (line, edits) = tool_and_edits(&draft, tool);
        let mut body = edits
            .join("; ")
            .replace("/data/**", &format!("{folder}/**"));
        if !more.is_empty() {
            assert!(
                draft.contains(&format!("arguments {{ {more} }}")),
                "{draft}"
            );
            body.push_str(&format!("; arguments {{ {more} }}"));
        }
        let closed = match line.strip_suffix(" { process { allow } }") {
            Some(head) => format!(
                "{head} {{ process {{ allow }}; {} }}",
                body.trim_matches([';', ' '])
            ),
            None => format!("{line} {{ {body} }}"),
        };
        edited = edited.replacen(line, &closed, 1);
    }
    // No tool has only what all others have too, which the draft says to settle
    // like this.
    assert!(draft.contains(r#"control="tool name""#), "{draft}");
    let edited = edited.replacen(
        "\n    workers \"split\"\n",
        "\n    workers \"split\" control=\"read_file\"\n",
        1,
    );
    let policy = server.root.join("policy.kdl");
    std::fs::write(&policy, &edited).unwrap();
    std::fs::write(server.root.join("data/in.txt"), "the input").unwrap();

    let calls = [
        ("read_file", format!(r#"{{"path":"{data}/in.txt"}}"#)),
        (
            "write_file",
            format!(r#"{{"path":"{data}/out.txt","text":"the output"}}"#),
        ),
        ("add_note", r#"{"text":"remember"}"#.to_string()),
        ("run_command", r#"{"command":"print(6 * 7)"}"#.to_string()),
        // Its process may start programs, and has no data.
        (
            "run_command",
            format!(r#"{{"command":"open('{data}/in.txt')"}}"#),
        ),
        // Each has paths of its own, and none of the server's.
        ("read_file", format!(r#"{{"path":"{notes}/all.txt"}}"#)),
        ("read_file", r#"{"path":"/proc/self/environ"}"#.to_string()),
    ];
    let initialize = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","#,
        r#""capabilities":{},"clientInfo":{"name":"test","version":"0"}}}"#,
        "\n"
    );
    let mut input = String::from(concat!(
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        "\n"
    ));
    for (at, (tool, arguments)) in calls.iter().enumerate() {
        input.push_str(&format!(
            r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"name":"{tool}","arguments":{arguments}}}}}"#,
            10 + at
        ));
        input.push('\n');
    }
    let report = server.root.join("report.json");
    let digest = common::fixture_approval_digest(&policy, None);
    let mut child = server
        .command(&[
            "run",
            "--policy",
            policy.to_str().unwrap(),
            "--report",
            report.to_str().unwrap(),
            "--audit-log",
            &server.path("audit.jsonl"),
        ])
        .env(
            mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV,
            digest,
        )
        // The draft pins `server.py`, which lies in a temporary folder here.
        .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The pipe stays open until every answer is there.
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(initialize.as_bytes()).unwrap();
    let (sender, lines) = std::sync::mpsc::channel();
    let output = std::io::BufReader::new(child.stdout.take().unwrap());
    std::thread::spawn(move || {
        use std::io::BufRead as _;
        for line in output.lines().map_while(Result::ok) {
            let _ = sender.send(line);
        }
    });
    let mut answers: Vec<String> = Vec::new();
    while answers.len() < calls.len() + 2 {
        match lines.recv_timeout(std::time::Duration::from_secs(60)) {
            Ok(line) => answers.push(line),
            Err(_) => break,
        }
        // Everything else has to wait for the answer to `initialize`.
        if answers.len() == 1 {
            stdin.write_all(input.as_bytes()).unwrap();
        }
    }
    drop(stdin);
    let end = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&end.stderr);
    let answer = |at: usize| {
        let id = format!("\"id\":{}", 10 + at);
        answers
            .iter()
            .find(|line| line.replace(": ", ":").contains(&id))
            .unwrap_or_else(|| panic!("no answer to {:?}: {answers:#?}\n{stderr}", calls[at]))
    };
    for (at, text) in [(0, "the input"), (1, "written"), (2, "noted"), (3, "42")] {
        assert!(answer(at).contains(text), "{}\n{stderr}", answer(at));
    }
    assert!(answer(4).contains("Permission"), "{}", answer(4));
    for at in [5, 6] {
        assert!(answer(at).contains("\"error\""), "{}", answer(at));
    }
    let written = std::fs::read_to_string(server.root.join("data/out.txt")).unwrap();
    assert_eq!(written, "the output");
    let noted = std::fs::read_to_string(server.root.join("app/notes/all.txt")).unwrap();
    assert_eq!(noted, "remember");
    let report = std::fs::read_to_string(report).unwrap();
    let json = nojson::RawJson::parse(report.trim()).unwrap();
    let workers = json.value().to_member("workers").unwrap().required();
    let mut started = Vec::new();
    for worker in workers.unwrap().to_array().unwrap() {
        let member = |name| worker.to_member(name).unwrap().required().unwrap();
        assert_eq!(member("status").as_raw_str(), "\"exited\"", "{report}");
        started.push(member("tools").as_raw_str());
    }
    started.sort();
    let each = ["add_note", "read_file", "run_command", "write_file"];
    assert_eq!(
        started,
        each.map(|tool| format!("[\"{tool}\"]")),
        "{report}"
    );
}

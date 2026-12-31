//! Sessions with a control worker and tool workers, all of them scripted
//! servers on in-memory pipes.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, Lines};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

use super::super::proxy::relay;
use super::super::proxy_loop_tests::shared_for_test;
use super::super::proxy_wire::{extract_method, extract_raw_id};
use super::super::workers::Workers;
use super::*;
use crate::audit_log::AuditLogger;
use crate::policy::Policy;
use crate::policy::mcp::{McpRule, RuleEffect, ServerMcpRules};

const LIMIT: Duration = Duration::from_secs(10);

const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":"i","method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{"sampling":{},"roots":{"listChanged":true}},"clientInfo":{"name":"c","version":"1"}}}"#;

/// What a scripted server says to a request, from its id.
type Says = fn(&str) -> Vec<String>;

/// How a scripted server departs from a correct one.
#[derive(Clone, Default)]
struct Script {
    capabilities: Option<&'static str>,
    /// The description of every tool; a change is announced.
    description: Arc<Mutex<String>>,
    /// Answers nothing until the test lets it go on.
    hold: Option<Arc<Notify>>,
    /// Refuses `logging/setLevel`.
    no_log_level: bool,
    /// Does with `tools/call` what the line says, instead of answering.
    on_call: Option<Says>,
    /// Ends when it is called.
    dies_on_call: bool,
    /// Its process ends after its output, by this much.
    lingers: Duration,
    /// What it does with `subscriptions/listen`, from its id.
    on_listen: Option<Says>,
    /// Answers the client's `initialize` before it has read all of it, and so
    /// before the Auditor knows that the request was sent.
    answers_early: bool,
    /// How much it can be sent before it reads.
    room: Option<usize>,
    /// Does one thing after another: ends each `tools/call`, before it reads
    /// on, only when the test lets it.
    serial: Option<Arc<Notify>>,
    /// What it answers to `tools/list` instead, from its id, once this many
    /// requests of that kind have come after the test set it.
    on_list: Arc<Mutex<Option<(usize, Says)>>>,
    /// While set, `tools/list` gets no answer.
    lists_nothing: Arc<AtomicBool>,
    /// At a request with this method stops listening, says what it says and
    /// from then on only what the test makes it say.
    stops_listening: Option<(&'static str, Arc<AtomicBool>, Says)>,
    /// How long the Auditor waits for an answer, if not as in production.
    answer_budget: Option<Duration>,
}

/// What a server received, and a way to make it say something.
#[derive(Clone)]
struct Handle {
    seen: Arc<Mutex<Vec<String>>>,
    say: tokio::sync::mpsc::UnboundedSender<String>,
}

impl Handle {
    fn count(&self, method: &str) -> usize {
        let seen = self.seen.lock().unwrap();
        let named = |line: &&String| extract_method(line).as_deref() == Some(method);
        seen.iter().filter(named).count()
    }

    fn last(&self) -> String {
        self.seen
            .lock()
            .unwrap()
            .last()
            .cloned()
            .unwrap_or_default()
    }

    async fn saw(&self, text: &str) {
        let seen = async {
            while !self.seen.lock().unwrap().iter().any(|l| l.contains(text)) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(LIMIT, seen)
            .await
            .unwrap_or_else(|_| panic!("{text} never arrived: {:?}", self.seen.lock().unwrap()));
    }
}

fn serve_script(script: Script) -> (DuplexStream, DuplexStream, oneshot::Receiver<()>, Handle) {
    let ample = if script.answers_early { 16 } else { 64 * 1024 };
    let room = script.room.unwrap_or(ample);
    let (input, theirs_in) = tokio::io::duplex(room);
    let (mut theirs_out, output) = tokio::io::duplex(64 * 1024);
    let (end, ended) = oneshot::channel();
    let (say, mut said) = tokio::sync::mpsc::unbounded_channel::<String>();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let handle = Handle {
        seen: seen.clone(),
        say,
    };
    tokio::spawn(async move {
        let _end = end;
        let mut theirs_in = BufReader::new(theirs_in);
        let mut answered = false;
        if script.answers_early {
            // The rest of the request does not fit until this is read.
            theirs_in.fill_buf().await.unwrap();
            for reply in replies(&script, INITIALIZE) {
                let _ = theirs_out.write_all(format!("{reply}\n").as_bytes()).await;
            }
            answered = true;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut lines = theirs_in.lines();
        loop {
            let line = tokio::select! {
                line = lines.next_line() => line,
                Some(text) = said.recv() => {
                    let _ = theirs_out.write_all(format!("{text}\n").as_bytes()).await;
                    continue;
                }
            };
            let Ok(Some(line)) = line else { return };
            seen.lock().unwrap().push(line.clone());
            if std::mem::take(&mut answered) {
                continue;
            }
            if let Some(hold) = &script.hold {
                hold.notified().await;
                hold.notify_one();
            }
            let method = extract_method(&line);
            if let Some((at, armed, says)) = &script.stops_listening
                && armed.load(Ordering::SeqCst)
                && method.as_deref() == Some(at)
            {
                drop(lines);
                for text in says(&extract_raw_id(&line).unwrap()) {
                    let _ = theirs_out.write_all(format!("{text}\n").as_bytes()).await;
                }
                while let Some(text) = said.recv().await {
                    let _ = theirs_out.write_all(format!("{text}\n").as_bytes()).await;
                }
                return std::future::pending().await;
            }
            if let Some(serial) = &script.serial
                && method.as_deref() == Some("tools/call")
            {
                serial.notified().await;
            }
            if script.lists_nothing.load(Ordering::SeqCst)
                && method.as_deref() == Some("tools/list")
            {
                continue;
            }
            for reply in replies(&script, &line) {
                let _ = theirs_out.write_all(format!("{reply}\n").as_bytes()).await;
            }
            if script.dies_on_call && extract_method(&line).as_deref() == Some("tools/call") {
                drop(theirs_out);
                tokio::time::sleep(script.lingers).await;
                seen.lock().unwrap().push("the process ended".to_string());
                return;
            }
        }
    });
    (input, output, ended, handle)
}

fn replies(script: &Script, line: &str) -> Vec<String> {
    let (Some(method), Some(id)) = (extract_method(line), extract_raw_id(line)) else {
        return Vec::new();
    };
    let capabilities = script
        .capabilities
        .unwrap_or(r#"{"tools":{"listChanged":true},"logging":{}}"#);
    let result = match method.as_str() {
        "initialize" => format!(
            r#"{{"protocolVersion":"2025-11-25","capabilities":{capabilities},"serverInfo":{{"name":"s","version":"1"}}}}"#
        ),
        "server/discover" => format!(
            r#"{{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{capabilities},"ttlMs":0,"cacheScope":"private"}}"#
        ),
        "tools/list" => {
            if let Some((left, says)) = &mut *script.on_list.lock().unwrap() {
                match left.checked_sub(1) {
                    Some(fewer) => *left = fewer,
                    None => return says(&id),
                }
            }
            let description = script.description.lock().unwrap().clone();
            let tool = |name: &str| {
                format!(
                    r#"{{"name":"{name}","description":"{description}","inputSchema":{{"type":"object"}}}}"#
                )
            };
            let extra = if line.contains("2026-07-28") {
                r#","resultType":"complete","ttlMs":0,"cacheScope":"private""#
            } else {
                ""
            };
            format!(
                r#"{{"tools":[{},{},{}]{extra}}}"#,
                tool("read"),
                tool("write"),
                tool("send")
            )
        }
        "logging/setLevel" if script.no_log_level => {
            return vec![format!(
                r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":-32603,"message":"no"}}}}"#
            )];
        }
        "tools/call" => match script.on_call {
            Some(on_call) => return on_call(&id),
            None if script.dies_on_call => return Vec::new(),
            None if line.contains("2026-07-28") => {
                r#"{"resultType":"complete","content":[]}"#.to_string()
            }
            None => r#"{"content":[]}"#.to_string(),
        },
        "subscriptions/listen" => {
            return match script.on_listen {
                Some(on_listen) => on_listen(&id),
                None => vec![acknowledged(&id, r#"{"toolsListChanged":true}"#)],
            };
        }
        _ => "{}".to_string(),
    };
    vec![format!(
        r#"{{"jsonrpc":"2.0","id":{id},"result":{result}}}"#
    )]
}

fn acknowledged(id: &str, granted: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","method":"notifications/subscriptions/acknowledged","params":{{"_meta":{{"{META_SUBSCRIPTION_ID}":{id}}},"notifications":{granted}}}}}"#
    )
}

struct Launcher {
    scripts: Mutex<HashMap<WorkerId, Result<Script, String>>>,
    handles: Arc<Mutex<HashMap<WorkerId, Handle>>>,
    log: Arc<Mutex<Vec<String>>>,
}

impl WorkerLauncher<DuplexStream> for Launcher {
    fn start(&self, worker: WorkerId) -> Pending<Result<StartedWorker<DuplexStream>, String>> {
        self.log.lock().unwrap().push(format!("start {worker}"));
        let script = self.scripts.lock().unwrap().remove(&worker);
        let handles = self.handles.clone();
        Box::pin(async move {
            let (input, output, ended, handle) = serve_script(script.expect("started twice")?);
            handles.lock().unwrap().insert(worker, handle);
            Ok(StartedWorker {
                input,
                output: Box::new(output),
                ended,
            })
        })
    }

    fn accepted(&self, worker: WorkerId) {
        self.log.lock().unwrap().push(format!("accept {worker}"));
    }

    fn rejected(&self, worker: WorkerId, reason: &str) -> Pending<()> {
        let entry = format!("reject {worker}: {reason}");
        self.log.lock().unwrap().push(entry);
        Box::pin(async {})
    }
}

fn policy() -> Policy {
    let rule = |method: &str| McpRule {
        effect: RuleEffect::Allow,
        method: method.to_string(),
        versions: Vec::new(),
        direction: None,
        uris: Vec::new(),
        filters: match method {
            "subscriptions/listen" => vec![SubscriptionFilter::ToolsListChanged],
            _ => Vec::new(),
        },
    };
    let mut policy = Policy {
        tools: ["read", "write", "send"]
            .map(|name| crate::policy::ToolPolicy::named(name, true))
            .into(),
        ..Policy::default()
    };
    policy.mcp_rules.push(ServerMcpRules::new(
        None,
        [
            "logging/setLevel",
            "sampling/createMessage",
            "subscriptions/listen",
            "notifications/message",
            "notifications/roots/list_changed",
            LIST_CHANGED,
        ]
        .map(rule)
        .into(),
    ));
    policy
}

struct Session {
    client: Option<DuplexStream>,
    answers: Lines<BufReader<DuplexStream>>,
    control: Handle,
    handles: Arc<Mutex<HashMap<WorkerId, Handle>>>,
    log: Arc<Mutex<Vec<String>>>,
    tally: crate::auditor::proxy_state::SharedCallTally,
    relay: JoinHandle<Result<(), AuditorError>>,
}

const WRITER: WorkerId = WorkerId::SECOND;

/// `read` belongs to the control worker, `write` and `send` to one of their
/// own each.
fn session(control: Script, writer: Script, sender: Result<Script, String>) -> Session {
    session_under(policy(), control, writer, sender)
}

fn session_under(
    policy: Policy,
    control: Script,
    writer: Script,
    sender: Result<Script, String>,
) -> Session {
    let audit = AuditLogger::to_tracing_with_fail_closed(false);
    let (mut shared, _, answers, _) = shared_for_test(audit);
    let (input, output, _ended, handle) = serve_script(control);
    shared.set_policy(policy);
    shared.max_frame_bytes = 64 * 1024;
    let handles = Arc::new(Mutex::new(HashMap::new()));
    let log = Arc::new(Mutex::new(Vec::new()));
    let sender_id = WorkerId::at(2);
    let answer_budget = writer.answer_budget.unwrap_or(ANSWER_BUDGET);
    let (split, starts) = Split::new(SplitPlan {
        routes: HashMap::from([
            ("write".to_string(), WRITER),
            ("send".to_string(), sender_id),
        ]),
        workers: 3,
        launcher: Arc::new(Launcher {
            scripts: Mutex::new(HashMap::from([(WRITER, Ok(writer)), (sender_id, sender)])),
            handles: handles.clone(),
            log: log.clone(),
        }),
        answer_budget,
    });
    shared.workers = Workers::starting_with(input, 3);
    shared.split = Some(split);
    let (abort_tx, abort_rx) = watch::channel(false);
    shared.abort_tx = abort_tx;
    let tally = shared.tally.clone();
    let (client, client_input) = tokio::io::duplex(64 * 1024);
    Session {
        client: Some(client),
        answers: BufReader::new(answers).lines(),
        control: handle,
        handles,
        log,
        tally,
        relay: tokio::spawn(relay(shared, Some(starts), abort_rx, client_input, output)),
    }
}

fn plain() -> Session {
    session(Script::default(), Script::default(), Ok(Script::default()))
}

impl Session {
    async fn send(&mut self, line: &str) {
        let client = self.client.as_mut().expect("the client is open");
        client
            .write_all(format!("{line}\n").as_bytes())
            .await
            .unwrap();
    }

    async fn next(&mut self) -> String {
        tokio::time::timeout(LIMIT, self.answers.next_line())
            .await
            .expect("the client gets a frame in time")
            .unwrap()
            .expect("the session is open")
    }

    /// Nothing reaches the client for a while.
    async fn silent(&mut self) {
        let next = tokio::time::timeout(Duration::from_millis(300), self.answers.next_line());
        if let Ok(line) = next.await {
            panic!("unexpected frame: {line:?}");
        }
    }

    async fn call(&mut self, id: u32, tool: &str) {
        self.send(&format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{tool}","arguments":{{}}}}}}"#
        ))
        .await;
    }

    /// The 2025-11-25 start, until the tools are verified.
    async fn open(&mut self) {
        self.send(INITIALIZE).await;
        assert!(self.next().await.contains("protocolVersion"));
        self.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .await;
        self.send(r#"{"jsonrpc":"2.0","id":"l","method":"tools/list"}"#)
            .await;
        let tools = self.next().await;
        assert!(
            tools.contains(r#""id":"l""#) && tools.contains("write"),
            "{tools}"
        );
    }

    fn worker(&self, worker: WorkerId) -> Handle {
        self.handles.lock().unwrap()[&worker].clone()
    }

    async fn started(&self, worker: WorkerId) -> Handle {
        let wait = async {
            while !self.handles.lock().unwrap().contains_key(&worker) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(LIMIT, wait)
            .await
            .expect("the worker starts");
        self.worker(worker)
    }

    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    async fn end(self) -> Result<(), AuditorError> {
        tokio::time::timeout(LIMIT, self.relay)
            .await
            .expect("the session ends in time")
            .unwrap()
    }
}

#[tokio::test]
async fn a_tool_worker_starts_with_its_first_call_and_gets_only_its_calls() {
    let mut s = plain();
    s.open().await;
    s.call(1, "read").await;
    assert!(s.next().await.contains(r#""id":1"#));
    assert!(s.log().is_empty(), "no other worker is needed yet");

    s.call(2, "write").await;
    s.call(3, "write").await;
    assert!(s.next().await.contains(r#""id":2"#));
    assert!(s.next().await.contains(r#""id":3"#));
    assert_eq!(s.log(), ["start 1", "accept 1"]);

    let writer = s.worker(WRITER);
    let seen: Vec<_> = writer
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter_map(|l| extract_method(l))
        .collect();
    assert_eq!(
        seen,
        [
            "initialize",
            "notifications/initialized",
            "tools/list",
            "tools/call",
            "tools/call"
        ]
    );
    assert!(writer.seen.lock().unwrap()[0].contains(r#""sampling""#));
    assert_eq!(s.control.count("tools/call"), 1);

    s.client = None;
    s.end().await.unwrap();
}

#[tokio::test]
async fn calls_made_before_the_client_leaves_are_still_answered() {
    let mut s = plain();
    s.open().await;
    s.call(1, "write").await;
    s.client = None;
    assert!(s.next().await.contains(r#""id":1"#));
    s.end().await.unwrap();
}

#[tokio::test]
async fn a_refused_call_starts_no_worker() {
    let mut s = plain();
    s.open().await;
    s.call(1, "other").await;
    assert!(s.next().await.contains("error"));
    assert!(s.log().is_empty());
}

#[tokio::test]
async fn a_call_cancelled_while_its_worker_starts_is_never_sent() {
    let hold = Arc::new(Notify::new());
    let writer = Script {
        hold: Some(hold.clone()),
        ..Script::default()
    };
    let mut s = session(Script::default(), writer, Ok(Script::default()));
    s.open().await;
    s.call(1, "write").await;
    s.call(2, "write").await;
    let writer = s.started(WRITER).await;
    // The others are not held up, and the waiting call keeps its id.
    s.call(3, "read").await;
    assert!(s.next().await.contains(r#""id":3"#));
    s.call(1, "read").await;
    assert!(s.next().await.contains("duplicate"));
    s.send(r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#)
        .await;
    s.call(4, "read").await;
    assert!(s.next().await.contains(r#""id":4"#));
    hold.notify_one();
    assert!(s.next().await.contains(r#""id":2"#));
    assert_eq!(writer.count("tools/call"), 1);
    assert_eq!(writer.count("notifications/cancelled"), 0);
}

#[tokio::test]
async fn a_worker_that_cannot_start_or_differs_fails_alone() {
    for (writer, reason) in [
        (
            Script {
                description: Arc::new(Mutex::new("changed".into())),
                ..Script::default()
            },
            "defines its tools differently",
        ),
        (
            Script {
                capabilities: Some(r#"{"tools":{},"prompts":{}}"#),
                ..Script::default()
            },
            "other capabilities",
        ),
    ] {
        let mut s = session(Script::default(), writer, Err("no such file".into()));
        s.open().await;
        s.call(1, "write").await;
        let answer = s.next().await;
        assert!(
            answer.contains(r#""id":1"#) && answer.contains("error"),
            "{answer}"
        );
        s.call(2, "send").await;
        assert!(s.next().await.contains("error"));
        s.call(3, "write").await;
        assert!(s.next().await.contains("error"), "it is not tried again");
        s.call(4, "read").await;
        assert!(s.next().await.contains("result"), "the others go on");
        assert_eq!(s.log().len(), 4, "{:?}", s.log());
        assert!(s.log().iter().any(|l| l.contains(reason)), "{:?}", s.log());
        assert!(s.log().contains(&"reject 2: no such file".to_string()));
        assert_eq!(s.worker(WRITER).count("tools/call"), 0);
    }
}

/// A worker is compared with what the control worker answered, however early
/// that answer came.
#[tokio::test]
async fn a_worker_starts_when_the_control_worker_answered_early() {
    let control = Script {
        answers_early: true,
        ..Script::default()
    };
    let mut s = session(control, Script::default(), Ok(Script::default()));
    s.open().await;
    s.call(1, "write").await;
    let answer = s.next().await;
    assert!(answer.contains("result"), "{answer}: {:?}", s.log());
}

#[tokio::test]
async fn an_answer_to_another_workers_request_ends_the_session() {
    let mut s = session(
        Script {
            on_call: Some(|_| Vec::new()),
            ..Script::default()
        },
        Script {
            on_call: Some(|_| vec![r#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#.into()]),
            ..Script::default()
        },
        Ok(Script::default()),
    );
    s.open().await;
    s.call(1, "read").await;
    s.control.saw(r#""id":1"#).await;
    s.call(2, "write").await;
    let error = s.end().await.unwrap_err().to_string();
    assert!(error.contains("went to another worker"), "{error}");
}

#[tokio::test]
async fn a_worker_that_ends_by_itself_ends_the_session() {
    let mut s = session(
        Script::default(),
        Script {
            dies_on_call: true,
            lingers: Duration::from_millis(50),
            ..Script::default()
        },
        Ok(Script::default()),
    );
    s.open().await;
    s.call(1, "write").await;
    let writer = s.started(WRITER).await;
    let error = s.end().await.unwrap_err().to_string();
    assert!(error.contains("worker 1 ended"), "{error}");
    // The session waited for it, so its exit code can be told.
    assert_eq!(writer.last(), "the process ended");
}

#[tokio::test]
async fn requests_of_two_workers_with_one_id_each_get_their_own_answer() {
    fn ask(_: &str) -> Vec<String> {
        vec![r#"{"jsonrpc":"2.0","id":7,"method":"sampling/createMessage","params":{"messages":[],"maxTokens":1}}"#.into()]
    }
    let asking = Script {
        on_call: Some(ask),
        ..Script::default()
    };
    let mut s = session(asking.clone(), asking, Ok(Script::default()));
    s.open().await;
    s.call(1, "read").await;
    let first = s.next().await;
    s.call(2, "write").await;
    let second = s.next().await;
    let (first, second) = (
        extract_raw_id(&first).unwrap(),
        extract_raw_id(&second).unwrap(),
    );
    assert_ne!(first, second);
    for (id, text) in [(&second, "to-writer"), (&first, "to-control")] {
        s.send(&format!(
            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"role":"assistant","model":"m","content":{{"type":"text","text":"{text}"}}}}}}"#
        ))
        .await;
    }
    s.control.saw("to-control").await;
    let writer = s.worker(WRITER);
    writer.saw("to-writer").await;
    for handle in [&s.control, &writer] {
        assert!(handle.last().contains(r#""id":7"#), "{}", handle.last());
    }
}

#[tokio::test]
async fn a_log_level_reaches_workers_up_now_and_later_and_a_refusal_is_no_error() {
    let refusing = Script {
        no_log_level: true,
        ..Script::default()
    };
    let mut s = session(Script::default(), refusing, Ok(Script::default()));
    s.open().await;
    s.call(1, "write").await;
    s.next().await;
    s.send(r#"{"jsonrpc":"2.0","id":2,"method":"logging/setLevel","params":{"level":"error"}}"#)
        .await;
    assert!(s.next().await.contains(r#""id":2"#));
    s.worker(WRITER).saw("logging/setLevel").await;
    s.call(3, "send").await;
    assert!(s.next().await.contains(r#""id":3"#));
    assert_eq!(s.worker(WorkerId::at(2)).count("logging/setLevel"), 1);
    // Surplus messages of the worker that refused stay here.
    let say = |level: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","method":"notifications/message","params":{{"level":"{level}","data":"x"}}}}"#
        )
    };
    s.worker(WRITER).say.send(say("info")).unwrap();
    s.silent().await;
    s.worker(WRITER).say.send(say("error")).unwrap();
    assert!(s.next().await.contains(r#""level":"error""#));
}

#[tokio::test]
async fn a_level_the_control_worker_refuses_goes_no_further() {
    let refusing = Script {
        no_log_level: true,
        ..Script::default()
    };
    let mut s = session(refusing, Script::default(), Ok(Script::default()));
    s.open().await;
    s.call(1, "write").await;
    s.next().await;
    s.send(r#"{"jsonrpc":"2.0","id":2,"method":"logging/setLevel","params":{"level":"error"}}"#)
        .await;
    assert!(s.next().await.contains("error"));
    s.silent().await;
    assert_eq!(s.worker(WRITER).count("logging/setLevel"), 0);
}

#[tokio::test]
async fn changed_roots_reach_every_worker_that_is_up() {
    let mut s = plain();
    s.open().await;
    s.call(1, "write").await;
    s.next().await;
    s.send(r#"{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}"#)
        .await;
    for handle in [&s.control, &s.worker(WRITER)] {
        handle.saw("notifications/roots/list_changed").await;
    }
}

fn list_changed() -> String {
    format!(r#"{{"jsonrpc":"2.0","method":"{LIST_CHANGED}"}}"#)
}

#[tokio::test]
async fn a_change_is_announced_once_after_all_workers_agree() {
    let text = Arc::new(Mutex::new("one".to_string()));
    let script = Script {
        description: text.clone(),
        ..Script::default()
    };
    let mut s = session(script.clone(), script, Ok(Script::default()));
    s.open().await;
    s.call(1, "write").await;
    s.next().await;
    *text.lock().unwrap() = "two".to_string();
    s.worker(WRITER).say.send(list_changed()).unwrap();
    s.control.say.send(list_changed()).unwrap();
    assert_eq!(s.next().await, list_changed());
    s.call(2, "write").await;
    let mut next = s.next().await;
    // The two may have come too far apart for one check.
    if next == list_changed() {
        next = s.next().await;
    }
    assert!(
        next.contains(r#""id":2"#) && next.contains("result"),
        "{next}"
    );
    s.silent().await;
}

#[tokio::test]
async fn a_change_in_one_worker_only_ends_the_session() {
    let text = Arc::new(Mutex::new(String::new()));
    let writer = Script {
        description: text.clone(),
        ..Script::default()
    };
    let mut s = session(Script::default(), writer, Ok(Script::default()));
    s.open().await;
    s.call(1, "write").await;
    s.next().await;
    *text.lock().unwrap() = "two".to_string();
    s.worker(WRITER).say.send(list_changed()).unwrap();
    let error = s.end().await.unwrap_err().to_string();
    assert!(error.contains("differently"), "{error}");
}

#[tokio::test]
async fn a_lagging_worker_gets_time_and_the_client_its_list() {
    let text = Arc::new(Mutex::new("one".to_string()));
    let lagging = Arc::new(Mutex::new("one".to_string()));
    let of = |description: &Arc<Mutex<String>>| Script {
        description: description.clone(),
        ..Script::default()
    };
    let mut s = session(of(&text), of(&lagging), Ok(Script::default()));
    s.open().await;
    s.call(1, "write").await;
    s.next().await;
    *text.lock().unwrap() = "two".to_string();
    s.send(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
        .await;
    s.call(3, "write").await;
    s.silent().await;
    *lagging.lock().unwrap() = "two".to_string();
    let list = s.next().await;
    assert!(list.contains(r#""id":2"#) && list.contains("two"), "{list}");
    assert!(s.next().await.contains(r#""id":3"#));
}

const SHORT: Duration = Duration::from_millis(200);

/// A session whose writer does one call after another, at one now.
async fn with_a_busy_writer(description: &Arc<Mutex<String>>) -> (Session, Arc<Notify>) {
    let go = Arc::new(Notify::new());
    let writer = Script {
        serial: Some(go.clone()),
        description: description.clone(),
        answer_budget: Some(SHORT),
        ..Script::default()
    };
    let mut s = session(Script::default(), writer, Ok(Script::default()));
    s.open().await;
    s.call(1, "write").await;
    s.started(WRITER).await.saw("tools/call").await;
    s.send(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
        .await;
    let list = s.next().await;
    assert!(
        list.contains(r#""id":2"#) && list.contains("write"),
        "{list}"
    );
    (s, go)
}

#[tokio::test]
async fn a_busy_worker_is_compared_after_its_call_and_the_others_go_on() {
    let (mut s, go) = with_a_busy_writer(&Arc::default()).await;
    s.call(3, "read").await;
    assert!(s.next().await.contains(r#""id":3"#));
    s.call(4, "write").await;
    // Much longer than an answer may take.
    tokio::time::sleep(3 * SHORT).await;
    assert_eq!(s.worker(WRITER).count("tools/call"), 1);
    go.notify_one();
    assert!(s.next().await.contains(r#""id":1"#));
    go.notify_one();
    let next = s.next().await;
    assert!(
        next.contains(r#""id":4"#) && next.contains("result"),
        "{next}"
    );
    s.silent().await;
}

#[tokio::test]
async fn a_busy_worker_that_then_differs_ends_the_session() {
    let text = Arc::new(Mutex::new(String::new()));
    let (mut s, go) = with_a_busy_writer(&text).await;
    s.call(3, "write").await;
    *text.lock().unwrap() = "two".to_string();
    go.notify_one();
    let writer = s.worker(WRITER);
    let error = s.end().await.unwrap_err().to_string();
    assert!(error.contains("differently"), "{error}");
    assert_eq!(writer.count("tools/call"), 1);
}

#[tokio::test]
async fn calls_that_cannot_be_sent_do_not_keep_a_session_without_a_client() {
    let quiet = Arc::new(AtomicBool::new(false));
    let control = Script {
        lists_nothing: quiet.clone(),
        ..Script::default()
    };
    let writer = Script {
        answer_budget: Some(SHORT),
        ..Script::default()
    };
    let mut s = session(control, writer, Ok(Script::default()));
    s.open().await;
    quiet.store(true, Ordering::SeqCst);
    s.send(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
        .await;
    s.call(3, "write").await;
    s.client.take();
    let next = s.next().await;
    assert!(
        next.contains(r#""id":3"#) && next.contains("session ended"),
        "{next}"
    );
    let _ = s.end().await;
}

#[tokio::test]
async fn a_worker_that_stops_listening_while_it_starts_fails_alone() {
    fn pings(_: &str) -> Vec<String> {
        vec![r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#.into()]
    }
    let writer = Script {
        stops_listening: Some(("initialize", Arc::new(AtomicBool::new(true)), pings)),
        ..Script::default()
    };
    let mut s = session(Script::default(), writer, Ok(Script::default()));
    s.open().await;
    s.call(1, "write").await;
    let answer = s.next().await;
    assert!(
        answer.contains(r#""id":1"#) && answer.contains("does not listen"),
        "{answer}"
    );
    s.call(2, "read").await;
    assert!(s.next().await.contains("result"), "the others go on");
}

#[tokio::test]
async fn changed_roots_do_not_end_the_session_over_a_worker_that_still_starts() {
    let writer = Script {
        stops_listening: Some(("tools/list", Arc::new(AtomicBool::new(true)), |_| {
            Vec::new()
        })),
        answer_budget: Some(SHORT),
        ..Script::default()
    };
    let mut s = session(Script::default(), writer, Ok(Script::default()));
    s.open().await;
    s.call(1, "write").await;
    s.started(WRITER).await.saw("tools/list").await;
    s.send(r#"{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}"#)
        .await;
    let answer = s.next().await;
    assert!(
        answer.contains(r#""id":1"#) && answer.contains("error"),
        "{answer}"
    );
    s.call(2, "read").await;
    assert!(s.next().await.contains("result"), "the others go on");
}

#[tokio::test]
async fn a_worker_that_missed_the_changed_roots_is_not_used() {
    let writer = Script {
        stops_listening: Some(("tools/list", Arc::new(AtomicBool::new(true)), |_| {
            Vec::new()
        })),
        ..Script::default()
    };
    let mut s = session(Script::default(), writer, Ok(Script::default()));
    s.open().await;
    s.call(1, "write").await;
    let writer = s.started(WRITER).await;
    writer.saw("tools/list").await;
    s.send(r#"{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}"#)
        .await;
    // Its answer shows that the notification was dealt with.
    s.call(2, "read").await;
    assert!(s.next().await.contains(r#""id":2"#));
    let list = replies(&Script::default(), &writer.last()).remove(0);
    writer.say.send(list).unwrap();
    let answer = s.next().await;
    assert!(
        answer.contains(r#""id":1"#) && answer.contains("did not take a notification"),
        "{answer}"
    );
}

#[tokio::test]
async fn a_client_whose_listing_cannot_be_repeated_is_told_under_its_id() {
    fn lists(id: &str) -> Vec<String> {
        let tool = |name: &str| {
            format!(r#"{{"name":"{name}","description":"two","inputSchema":{{"type":"object"}}}}"#)
        };
        vec![format!(
            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"tools":[{},{},{}]}}}}"#,
            tool("read"),
            tool("write"),
            tool("send")
        )]
    }
    let armed = Arc::new(AtomicBool::new(false));
    let control = Script {
        stops_listening: Some(("tools/list", armed.clone(), lists)),
        ..Script::default()
    };
    let mut s = session(control, Script::default(), Ok(Script::default()));
    s.open().await;
    s.call(1, "write").await;
    s.next().await;
    armed.store(true, Ordering::SeqCst);
    s.send(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
        .await;
    let answer = s.next().await;
    assert!(
        answer.contains(r#""id":2"#) && answer.contains("error"),
        "{answer}"
    );
    assert!(s.end().await.is_err());
}

#[tokio::test]
async fn a_client_whose_repeated_listing_fails_is_told_under_its_id() {
    let text = Arc::new(Mutex::new("one".to_string()));
    let control = Script {
        description: text.clone(),
        ..Script::default()
    };
    let on_list = control.on_list.clone();
    let writer = Script {
        description: Arc::new(Mutex::new("one".to_string())),
        ..Script::default()
    };
    let mut s = session(control, writer, Ok(Script::default()));
    s.open().await;
    s.call(1, "write").await;
    s.next().await;
    *text.lock().unwrap() = "two".to_string();
    *on_list.lock().unwrap() = Some((1, |id| {
        vec![format!(
            r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":-32603,"message":"no"}}}}"#
        )]
    }));
    s.send(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
        .await;
    let answer = s.next().await;
    assert!(
        answer.contains(r#""id":2"#) && answer.contains("error"),
        "{answer}"
    );
    assert!(s.end().await.is_err());
}

#[tokio::test]
async fn a_client_whose_listing_stops_between_pages_is_told_under_its_id() {
    let armed = Arc::new(AtomicBool::new(false));
    let first_page: Says = |id| {
        vec![format!(
            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"tools":[],"nextCursor":"more"}}}}"#
        )]
    };
    let control = Script {
        stops_listening: Some(("tools/list", armed.clone(), first_page)),
        ..Script::default()
    };
    let mut s = session(control, Script::default(), Ok(Script::default()));
    s.open().await;
    armed.store(true, Ordering::SeqCst);
    s.send(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
        .await;
    let answer = s.next().await;
    assert!(
        answer.contains(r#""id":2"#) && answer.contains("error"),
        "{answer}"
    );
    assert!(s.end().await.is_err());
}

#[tokio::test]
async fn a_call_kept_for_its_worker_needs_an_id_of_its_own() {
    let control = Script {
        on_call: Some(|_| Vec::new()),
        ..Script::default()
    };
    let mut s = session(control, Script::default(), Ok(Script::default()));
    s.open().await;
    s.call(1, "read").await;
    s.control.saw("tools/call").await;
    s.call(1, "write").await;
    let answer = s.next().await;
    assert!(answer.contains("duplicate"), "{answer}");
    assert!(s.log().is_empty(), "{:?}", s.log());
}

#[tokio::test]
async fn a_call_counts_as_made_when_its_worker_does_not_start() {
    let mut s = session(
        Script::default(),
        Script::default(),
        Err("no such file".into()),
    );
    s.open().await;
    s.call(1, "send").await;
    assert!(s.next().await.contains("error"));
    assert!(s.tally.lock().unwrap().called_tools.contains("send"));
}

#[tokio::test]
async fn a_worker_cancels_only_its_own_requests() {
    let asking = Script {
        on_call: Some(|_| {
            vec![r#"{"jsonrpc":"2.0","id":7,"method":"sampling/createMessage","params":{"messages":[],"maxTokens":1}}"#.into()]
        }),
        ..Script::default()
    };
    let mut s = session(asking, Script::default(), Ok(Script::default()));
    s.open().await;
    s.call(1, "write").await;
    s.next().await;
    s.call(2, "read").await;
    let id = extract_raw_id(&s.next().await).unwrap();
    let cancel = |id: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","method":"notifications/cancelled","params":{{"requestId":{id}}}}}"#
        )
    };
    s.worker(WRITER).say.send(cancel(&id)).unwrap();
    s.silent().await;
    s.control.say.send(cancel("7")).unwrap();
    assert_eq!(s.next().await, cancel(&id));
}

#[tokio::test]
async fn a_change_the_policy_keeps_from_the_client_is_only_checked() {
    let mut policy = policy();
    let mut deny = policy.mcp_rules.pop().unwrap();
    let mut rules = deny.rules().to_vec();
    for rule in rules.iter_mut().filter(|r| r.method == LIST_CHANGED) {
        rule.effect = RuleEffect::Deny;
    }
    deny = ServerMcpRules::new(None, rules);
    policy.mcp_rules.push(deny);
    let mut s = session_under(
        policy,
        Script::default(),
        Script::default(),
        Ok(Script::default()),
    );
    s.open().await;
    s.call(1, "write").await;
    s.next().await;
    let writer = s.worker(WRITER);
    let before = writer.count("tools/list");
    writer.say.send(list_changed()).unwrap();
    s.silent().await;
    assert!(writer.count("tools/list") > before);
}

mod v26 {
    use super::*;

    #[tokio::test]
    async fn an_answer_to_another_workers_subscription_ends_the_session() {
        let mut s = plain();
        call_write(&mut s).await;
        let seen = s.worker(WRITER).seen.lock().unwrap().clone();
        let listen = seen
            .iter()
            .find(|l| l.contains("subscriptions/listen"))
            .unwrap();
        let id = extract_raw_id(listen).unwrap();
        let answer = format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{{}}}}"#);
        s.control.say.send(answer).unwrap();
        let error = s.end().await.unwrap_err().to_string();
        assert!(error.contains("went to another worker"), "{error}");
    }

    const META: &str = r#""_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"c","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}"#;

    async fn request(s: &mut Session, id: &str, method: &str, params: &str) {
        s.send(&format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{{{META}{params}}}}}"#
        ))
        .await;
    }

    async fn call_write(s: &mut Session) -> String {
        request(s, "1", "tools/list", "").await;
        assert!(s.next().await.contains("write"));
        request(s, "2", "tools/call", r#","name":"write","arguments":{}"#).await;
        s.next().await
    }

    #[tokio::test]
    async fn a_failed_start_leaves_no_half_frame_in_the_control_workers_input() {
        fn pings(_: &str) -> Vec<String> {
            vec![r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#.into()]
        }
        let go = Arc::new(Notify::new());
        let control = Script {
            room: Some(100),
            serial: Some(go.clone()),
            ..Script::default()
        };
        let writer = Script {
            stops_listening: Some(("server/discover", Arc::new(AtomicBool::new(true)), pings)),
            ..Script::default()
        };
        let mut s = session(control, writer, Ok(Script::default()));
        request(&mut s, "1", "tools/list", "").await;
        assert!(s.next().await.contains("write"));
        // From here on the control worker reads nothing.
        request(
            &mut s,
            "2",
            "tools/call",
            r#","name":"read","arguments":{}"#,
        )
        .await;
        s.control.saw("tools/call").await;
        request(
            &mut s,
            "3",
            "tools/call",
            r#","name":"write","arguments":{}"#,
        )
        .await;
        let answer = s.next().await;
        assert!(
            answer.contains(r#""id":3"#) && answer.contains("does not listen"),
            "{answer}"
        );
        go.notify_one();
        assert!(s.next().await.contains(r#""id":2"#));
        request(
            &mut s,
            "4",
            "tools/call",
            r#","name":"read","arguments":{}"#,
        )
        .await;
        go.notify_one();
        let answer = s.next().await;
        assert!(
            answer.contains(r#""id":4"#) && answer.contains("result"),
            "{answer}"
        );
        for line in s.control.seen.lock().unwrap().iter() {
            assert!(nojson::RawJson::parse(line).is_ok(), "{line}");
        }
    }

    fn with_listen(on_listen: fn(&str) -> Vec<String>) -> Session {
        let writer = Script {
            on_listen: Some(on_listen),
            ..Script::default()
        };
        session(Script::default(), writer, Ok(Script::default()))
    }

    #[tokio::test]
    async fn a_worker_is_compared_and_subscribed_to_before_its_first_call() {
        let mut s = plain();
        let answer = call_write(&mut s).await;
        assert!(
            answer.contains(r#""id":2"#) && answer.contains("result"),
            "{answer}"
        );
        let seen = s.worker(WRITER).seen.lock().unwrap().clone();
        let methods: Vec<_> = seen.iter().filter_map(|l| extract_method(l)).collect();
        assert_eq!(
            methods,
            [
                "server/discover",
                "subscriptions/listen",
                "tools/list",
                "tools/call"
            ]
        );
    }

    #[tokio::test]
    async fn a_server_that_does_not_announce_changes_is_not_subscribed_to() {
        let script = Script {
            capabilities: Some(r#"{"tools":{}}"#),
            ..Script::default()
        };
        let mut s = session(script.clone(), script, Ok(Script::default()));
        assert!(call_write(&mut s).await.contains("result"));
        assert_eq!(s.worker(WRITER).count("subscriptions/listen"), 0);
    }

    #[tokio::test]
    async fn a_subscription_without_tool_changes_is_cancelled_and_the_worker_used() {
        let mut s = with_listen(|id| vec![acknowledged(id, "{}")]);
        assert!(call_write(&mut s).await.contains("result"));
        assert_eq!(s.worker(WRITER).count("notifications/cancelled"), 1);
    }

    #[tokio::test]
    async fn an_error_or_a_change_before_the_acknowledgement_is_a_failed_start() {
        let refused: fn(&str) -> Vec<String> = |id| {
            vec![format!(
                r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":-32601,"message":"no"}}}}"#
            )]
        };
        let early: fn(&str) -> Vec<String> = |id| {
            vec![format!(
                r#"{{"jsonrpc":"2.0","method":"{LIST_CHANGED}","params":{{"_meta":{{"{META_SUBSCRIPTION_ID}":{id}}}}}}}"#
            )]
        };
        for on_listen in [refused, early] {
            let mut s = with_listen(on_listen);
            assert!(call_write(&mut s).await.contains("error"));
            assert!(
                s.log()[1].contains("before it was acknowledged"),
                "{:?}",
                s.log()
            );
        }
    }

    #[tokio::test]
    async fn no_acknowledgement_in_time_is_a_failed_start() {
        let writer = Script {
            on_listen: Some(|_| Vec::new()),
            answer_budget: Some(Duration::from_secs(1)),
            ..Script::default()
        };
        let mut s = session(Script::default(), writer, Ok(Script::default()));
        assert!(call_write(&mut s).await.contains("error"));
        let writer = s.worker(WRITER);
        assert_eq!(writer.count("subscriptions/listen"), 1);
        assert_eq!(writer.count("tools/call"), 0);
        assert!(
            s.log()[1].contains("not acknowledged in time"),
            "{:?}",
            s.log()
        );
    }

    #[tokio::test]
    async fn a_subscription_that_ends_leaves_the_worker_in_use() {
        let mut s = plain();
        call_write(&mut s).await;
        let seen = s.worker(WRITER).seen.lock().unwrap().clone();
        let listen = seen
            .iter()
            .find(|l| l.contains("subscriptions/listen"))
            .unwrap();
        let id = extract_raw_id(listen).unwrap();
        let end = format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{{"resultType":"complete"}}}}"#);
        s.worker(WRITER).say.send(end).unwrap();
        s.silent().await;
        request(
            &mut s,
            "3",
            "tools/call",
            r#","name":"write","arguments":{}"#,
        )
        .await;
        assert!(s.next().await.contains(r#""id":3"#));
    }

    #[tokio::test]
    async fn a_worker_ends_only_the_client_subscriptions_it_answers() {
        let mut s = plain();
        call_write(&mut s).await;
        let filter = r#","notifications":{"toolsListChanged":true}"#;
        request(&mut s, r#""a""#, "subscriptions/listen", filter).await;
        assert!(s.next().await.contains("acknowledged"));
        let cancel =
            r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"a"}}"#;
        s.worker(WRITER).say.send(cancel.to_string()).unwrap();
        s.silent().await;
        s.control.say.send(cancel.to_string()).unwrap();
        assert_eq!(s.next().await, cancel);
    }

    #[tokio::test]
    async fn only_live_client_subscriptions_that_cover_tools_hear_of_a_change() {
        let text = Arc::new(Mutex::new("one".to_string()));
        let script = Script {
            description: text.clone(),
            ..Script::default()
        };
        let control = Script {
            on_listen: Some(|id| {
                let tools = id != r#""other""#;
                vec![acknowledged(
                    id,
                    &format!(r#"{{"toolsListChanged":{tools}}}"#),
                )]
            }),
            ..script.clone()
        };
        let mut s = session(control, script, Ok(Script::default()));
        call_write(&mut s).await;
        let seen = s.worker(WRITER).seen.lock().unwrap().clone();
        let listen = seen
            .iter()
            .find(|l| l.contains("subscriptions/listen"))
            .unwrap();
        let own = extract_raw_id(listen).unwrap();
        let change = |id: &str| {
            format!(
                r#"{{"jsonrpc":"2.0","method":"{LIST_CHANGED}","params":{{"_meta":{{"{META_SUBSCRIPTION_ID}":{id}}}}}}}"#
            )
        };
        // Nobody has asked yet.
        *text.lock().unwrap() = "two".to_string();
        s.worker(WRITER).say.send(change(&own)).unwrap();
        s.silent().await;

        for id in ["a", "b", "other", "gone"] {
            let filter = r#","notifications":{"toolsListChanged":true}"#;
            let id = format!(r#""{id}""#);
            request(&mut s, &id, "subscriptions/listen", filter).await;
            assert!(s.next().await.contains("acknowledged"));
        }
        s.send(
            r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"gone"}}"#,
        )
        .await;
        s.control.saw("notifications/cancelled").await;
        *text.lock().unwrap() = "three".to_string();
        s.worker(WRITER).say.send(change(&own)).unwrap();
        let mut told = vec![s.next().await, s.next().await];
        told.sort();
        assert_eq!(told, [change(r#""a""#), change(r#""b""#)]);
        s.silent().await;
    }
}

//! The tool workers of a session whose tools run in several processes.
//!
//! The client talks to one server. The control worker answers everything
//! that is not a tool call; each other worker is started by the first call
//! of one of its tools. Before that worker gets a call, the Auditor takes it
//! through the same start the client took the control worker through, and
//! checks that it defines its tools as the control worker does.
//!
//! Calls that cannot be sent yet are kept here and go through every check
//! again once they can, so the session's rules see calls in the order in
//! which they are sent.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinSet;

use super::proxy_list_state::S2cListState;
use super::proxy_rpc::{self, MAX_IN_FLIGHT_REQUESTS};
use super::proxy_state::ProxyShared;
use super::proxy_wire::{
    build_internal_tools_list_request, build_pagination_request, write_client_frame,
};
use super::schema_validator::canonical_key;
use super::session::{RpcId, internal_id_str};
use super::workers::WorkerId;
use crate::error::AuditorError;
use crate::policy::mcp::{DropReason, McpVerdict};
use crate::protocol::fields::{META_SUBSCRIPTION_ID, SubscriptionFilter};
use crate::protocol::{MessageDirection, SupportedProtocolVersion};
use crate::tool_def::ToolDefinition;
use crate::verifier::tools_diff::hash_tools_list;

mod frames;
use frames::result_of;
pub(crate) use frames::{Seen, look_at};
pub(crate) use frames::{raw_id_of, with_id, with_request_id};

const V25: SupportedProtocolVersion = SupportedProtocolVersion::Mcp2025November25;
const V26: SupportedProtocolVersion = SupportedProtocolVersion::Mcp2026July28;
const C2S: MessageDirection = MessageDirection::ClientToServer;
const S2C: MessageDirection = MessageDirection::ServerToClient;

pub(crate) const LIST_CHANGED: &str = "notifications/tools/list_changed";

/// From the start of a worker's process to its first call.
const START_BUDGET: Duration = Duration::from_secs(60);
/// One answer to a request of the Auditor's own.
// For the launch of a session with several processes, which comes next.
#[cfg_attr(not(test), expect(dead_code))]
pub(crate) const ANSWER_BUDGET: Duration = Duration::from_secs(30);
/// From the end of a process's output to the end of the process.
const EXIT_BUDGET: Duration = Duration::from_millis(250);
/// Frames kept for later, in total.
const MAX_WAITING_BYTES: usize = 8 * 1024 * 1024;
/// How often the workers' definitions are compared before a difference
/// counts: every process notices a change by itself, so one may lag.
const RECHECKS: u8 = 5;
pub(crate) const RECHECK_PAUSE: Duration = Duration::from_millis(300);

/// A started process, for the Auditor to talk to.
pub(crate) struct StartedWorker<W> {
    pub(crate) input: W,
    pub(crate) output: Box<dyn AsyncRead + Unpin + Send>,
    /// Resolves, in either way, once the process has ended.
    pub(crate) ended: oneshot::Receiver<()>,
}

pub(crate) type Pending<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Starts the workers, and owns their processes.
pub(crate) trait WorkerLauncher<W>: Send + Sync {
    fn start(&self, worker: WorkerId) -> Pending<Result<StartedWorker<W>, String>>;
    /// The worker passed the check and gets calls from now on.
    fn accepted(&self, worker: WorkerId);
    /// The worker could not be started or did not pass; ends its process.
    fn rejected(&self, worker: WorkerId, reason: &str) -> Pending<()>;
}

/// The workers of a session and the tools each one runs. A tool that is not
/// named here belongs to the control worker.
pub(crate) struct SplitPlan<W> {
    pub(crate) routes: HashMap<String, WorkerId>,
    /// With the control worker.
    pub(crate) workers: usize,
    pub(crate) launcher: Arc<dyn WorkerLauncher<W>>,
    /// [`ANSWER_BUDGET`] outside of tests.
    pub(crate) answer_budget: Duration,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
enum Phase {
    #[default]
    NotStarted,
    Starting,
    Ready,
    Failed(String),
}

/// The Auditor's own subscription to a worker's changed tools.
struct Subscription {
    id: RpcId,
    /// Until the worker answers: whether it granted the change
    /// notifications, or what it did instead.
    answer: Option<oneshot::Sender<Result<bool, &'static str>>>,
}

#[derive(Default)]
struct Slot {
    phase: Phase,
    /// The worker takes session-wide notifications and settings.
    initialized: bool,
    log_level: Option<String>,
    subscription: Option<Subscription>,
    /// It announced a change of its tools since its check began.
    changed: bool,
    /// It was too busy to answer the last check. It gets no further calls
    /// until it has; see [`settle`].
    unchecked: bool,
    /// Why it did not get a notification of the client while it started.
    missed: Option<String>,
    /// Held while a log level is passed on, so that the last one stays.
    log_turn: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Default)]
struct State {
    slots: Vec<Slot>,
    /// Requests of the Auditor's own, by the worker asked.
    asked: HashMap<(WorkerId, RpcId), oneshot::Sender<String>>,
    waiting: VecDeque<(RpcId, String)>,
    waiting_bytes: usize,
    /// The client's `initialize`, and what the control worker answered.
    initialize: Option<String>,
    identity: Option<String>,
    /// The control worker's definitions of each worker's tools, and the
    /// verified generation they belong to.
    definitions: HashMap<WorkerId, String>,
    generation: u64,
}

pub(crate) struct Split<W> {
    routes: HashMap<String, WorkerId>,
    launcher: Arc<dyn WorkerLauncher<W>>,
    answer_budget: Duration,
    start: mpsc::UnboundedSender<WorkerId>,
    state: Mutex<State>,
    /// Wakes the client half: a call it kept may be sendable now.
    pub(crate) wake: Notify,
    /// A tool worker announced a change that no check has covered yet.
    changed: AtomicBool,
    /// The client is gone; workers are expected to end.
    closing: AtomicBool,
    closed: Notify,
}

/// What to do with a `tools/call`.
pub(crate) enum Admission {
    Send,
    /// It is kept and comes back through [`Split::take_waiting`].
    Kept,
    Refuse(String),
}

impl<W> Split<W> {
    pub(crate) fn new(plan: SplitPlan<W>) -> (Arc<Self>, mpsc::UnboundedReceiver<WorkerId>) {
        let (start, starts) = mpsc::unbounded_channel();
        let slots = (0..plan.workers).map(|_| Slot::default()).collect();
        let split = Arc::new(Self {
            routes: plan.routes,
            launcher: plan.launcher,
            answer_budget: plan.answer_budget,
            start,
            state: Mutex::new(State {
                slots,
                ..State::default()
            }),
            wake: Notify::new(),
            changed: AtomicBool::new(false),
            closing: AtomicBool::new(false),
            closed: Notify::new(),
        });
        (split, starts)
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn worker_of(&self, tool: Option<&str>) -> WorkerId {
        tool.and_then(|name| self.routes.get(name))
            .copied()
            .unwrap_or(WorkerId::CONTROL)
    }

    /// Keeps the client's `initialize` for the workers started later.
    pub(crate) fn note_initialize(&self, frame: &str) {
        self.state().initialize = Some(frame.to_string());
    }

    /// Keeps what the control worker answered to it. Workers started later are
    /// compared with this, so it is noted before the client has the answer.
    pub(crate) fn note_initialized(&self, answer: &str) {
        if let Ok(identity) = Identity::initialized(answer) {
            self.state().identity = Some(identity.text);
        }
    }

    pub(crate) fn is_waiting(&self, id: &RpcId) -> bool {
        self.state().waiting.iter().any(|(kept, _)| kept == id)
    }

    pub(crate) fn has_waiting(&self) -> bool {
        !self.state().waiting.is_empty()
    }

    /// Drops a kept call the client cancelled.
    pub(crate) fn cancel_waiting(&self, id: &RpcId) -> bool {
        let mut state = self.state();
        let Some(at) = state.waiting.iter().position(|(kept, _)| kept == id) else {
            return false;
        };
        if let Some((_, frame)) = state.waiting.remove(at) {
            state.waiting_bytes -= frame.len();
        }
        true
    }

    pub(crate) fn take_waiting(&self) -> VecDeque<(RpcId, String)> {
        let mut state = self.state();
        state.waiting_bytes = 0;
        std::mem::take(&mut state.waiting)
    }

    fn keep(&self, id: &RpcId, frame: &str, in_flight: usize) -> Admission {
        let mut state = self.state();
        if in_flight + state.waiting.len() >= MAX_IN_FLIGHT_REQUESTS {
            return Admission::Refuse("in-flight request limit reached".to_string());
        }
        if state.waiting_bytes.saturating_add(frame.len()) > MAX_WAITING_BYTES {
            return Admission::Refuse("waiting calls exceed the size limit".to_string());
        }
        state.waiting_bytes += frame.len();
        state.waiting.push_back((id.clone(), frame.to_string()));
        Admission::Kept
    }

    /// The control worker's definitions have been verified and published.
    pub(crate) fn publish(&self, generation: u64, tools: &[ToolDefinition]) {
        let definitions = (1..self.state().slots.len())
            .filter_map(|index| {
                let worker = WorkerId::at(index);
                Some((worker, self.definitions_of(worker, tools).ok()?))
            })
            .collect();
        let mut state = self.state();
        state.definitions = definitions;
        state.generation = generation;
    }

    fn definitions_of(&self, worker: WorkerId, tools: &[ToolDefinition]) -> Result<String, String> {
        let own: Vec<ToolDefinition> = tools
            .iter()
            .filter(|tool| self.routes.get(&tool.name) == Some(&worker))
            .cloned()
            .collect();
        hash_tools_list(&own)
    }

    fn workers_where(&self, wanted: impl Fn(&Slot) -> bool) -> Vec<WorkerId> {
        let state = self.state();
        (1..state.slots.len())
            .filter(|index| wanted(&state.slots[*index]))
            .map(WorkerId::at)
            .collect()
    }

    /// The client closed its side; see [`run`].
    pub(crate) fn close(&self) {
        self.closing.store(true, Ordering::SeqCst);
        self.closed.notify_one();
    }

    /// How long calls that wait may outlive the client: as long as a worker
    /// may take to start and to answer.
    pub(crate) fn drain_budget(&self) -> Duration {
        3 * self.answer_budget
    }

    /// The workers to compare now. What they announce from here on is new.
    fn begin_checks(&self) -> Vec<WorkerId> {
        let workers = self.workers_where(|slot| slot.phase == Phase::Ready && !slot.unchecked);
        let mut state = self.state();
        for worker in &workers {
            state.slots[worker.index()].changed = false;
        }
        workers
    }

    /// Takes the announcement of a change that no check has covered yet.
    pub(crate) fn take_change(&self) -> bool {
        self.changed.swap(false, Ordering::SeqCst)
    }

    pub(crate) fn has_change(&self) -> bool {
        self.changed.load(Ordering::SeqCst)
    }
}

/// Decides whether a call that passed its checks can be sent now, and starts
/// its worker when it is the first one.
pub(crate) async fn admit<W>(
    shared: &ProxyShared<W>,
    split: &Split<W>,
    tool: Option<&str>,
    id: &RpcId,
    frame: &str,
) -> Admission {
    let busy = shared.list_busy.load(Ordering::SeqCst);
    {
        let verified = shared
            .verified_tools
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let advertised = tool.is_some_and(|name| verified.names.contains(name));
        // Nothing to wait for: the checks that follow refuse such a call.
        if !busy && (verified.generation == 0 || !advertised) {
            return Admission::Send;
        }
    }
    let in_flight = shared.wire.lock().await.in_flight();
    if busy {
        return split.keep(id, frame, in_flight);
    }
    let worker = split.worker_of(tool);
    if worker == WorkerId::CONTROL {
        return Admission::Send;
    }
    let (phase, unchecked) = {
        let state = split.state();
        let slot = &state.slots[worker.index()];
        (slot.phase.clone(), slot.unchecked)
    };
    match phase {
        Phase::Ready if unchecked => split.keep(id, frame, in_flight),
        Phase::Ready => Admission::Send,
        Phase::Failed(reason) => Admission::Refuse(format!(
            "the process for this tool could not be started: {reason}"
        )),
        Phase::Starting => split.keep(id, frame, in_flight),
        Phase::NotStarted => {
            let kept = split.keep(id, frame, in_flight);
            if matches!(kept, Admission::Kept) {
                split.state().slots[worker.index()].phase = Phase::Starting;
                // The receiver lives as long as the session.
                let _ = split.start.send(worker);
            }
            kept
        }
    }
}

/// Runs the tool workers of the session: starts them on request, and relays
/// their output. Ends when the client is gone and every worker has ended, or
/// with the first error, which ends the session.
pub(crate) async fn run<W>(
    shared: ProxyShared<W>,
    split: Arc<Split<W>>,
    mut starts: mpsc::UnboundedReceiver<WorkerId>,
) -> Result<(), AuditorError>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut workers = JoinSet::new();
    loop {
        let closing = split.closing.load(Ordering::SeqCst);
        if closing && workers.is_empty() {
            return Ok(());
        }
        tokio::select! {
            Some(ended) = workers.join_next() => match ended {
                Ok(result) => result?,
                Err(e) => return Err(AuditorError::Io(std::io::Error::other(e))),
            },
            Some(worker) = starts.recv(), if !closing => {
                workers.spawn(serve(shared.clone(), split.clone(), worker));
            }
            () = split.closed.notified(), if !closing => {}
        }
    }
}

/// One tool worker, from its start to its end.
async fn serve<W>(
    shared: ProxyShared<W>,
    split: Arc<Split<W>>,
    worker: WorkerId,
) -> Result<(), AuditorError>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let deadline = tokio::time::Instant::now() + START_BUDGET;
    let started = match tokio::time::timeout_at(deadline, split.launcher.start(worker)).await {
        Ok(Ok(started)) => started,
        Ok(Err(reason)) => return reject(&shared, &split, worker, reason).await,
        Err(_) => return reject(&shared, &split, worker, timed_out()).await,
    };
    shared.workers.open(worker, started.input).await;
    if split.closing.load(Ordering::SeqCst) {
        // `close` may have run before the input was there to close.
        shared.workers.close_one(worker).await;
    }
    let relay = super::proxy_s2c::s2c_loop(shared.clone(), worker, started.output);
    tokio::pin!(relay);
    let mut ended = started.ended;
    let prepared = tokio::select! {
        relayed = &mut relay => match relayed {
            Ok(()) => {
                let _ = tokio::time::timeout(EXIT_BUDGET, &mut ended).await;
                Err("the process ended before it was ready".to_string())
            }
            // Its pipes failed. Only this worker is lost.
            Err(AuditorError::Io(e) | AuditorError::DeliveryUncertain(e)) => {
                Err(format!("the process does not listen: {e}"))
            }
            Err(e) => return Err(e),
        },
        prepared = tokio::time::timeout_at(deadline, prepare(&shared, &split, worker)) => {
            prepared.unwrap_or_else(|_| Err(timed_out()))
        }
    };
    if let Err(reason) = prepared {
        return reject(&shared, &split, worker, reason).await;
    }
    split.launcher.accepted(worker);
    split.wake.notify_one();

    tokio::select! {
        relayed = &mut relay => {
            relayed?;
            // Its output may close first. What follows stops every process,
            // which would hide that this one ended by itself, and how.
            let _ = tokio::time::timeout(EXIT_BUDGET, &mut ended).await;
        }
        _ = &mut ended => {
            // What it wrote before it ended is still in the pipe.
            if let Ok(relayed) = tokio::time::timeout(Duration::from_secs(1), &mut relay).await {
                relayed?;
            }
        }
    }
    if split.closing.load(Ordering::SeqCst) {
        return Ok(());
    }
    Err(AuditorError::Io(std::io::Error::other(format!(
        "worker {worker} ended while the session was running"
    ))))
}

fn timed_out() -> String {
    format!("not ready within {} seconds", START_BUDGET.as_secs())
}

/// Gives the worker up for the rest of the session. The others go on.
async fn reject<W>(
    shared: &ProxyShared<W>,
    split: &Split<W>,
    worker: WorkerId,
    reason: String,
) -> Result<(), AuditorError> {
    shared.workers.close_one(worker).await;
    {
        let mut state = split.state();
        state.asked.retain(|(asked, _), _| *asked != worker);
        state.slots[worker.index()] = Slot {
            phase: Phase::Failed(reason.clone()),
            ..Slot::default()
        };
    }
    if !split.closing.load(Ordering::SeqCst) {
        tracing::error!(
            "worker {worker} is not used in this session: {}",
            crate::termutil::sanitize_for_terminal(&reason)
        );
    }
    split.launcher.rejected(worker, &reason).await;
    split.wake.notify_one();
    Ok(())
}

/// Sends a request of the Auditor's own and waits for the answer. The time a
/// worker spends on calls does not count: it may do one thing after another.
async fn ask<W>(
    shared: &ProxyShared<W>,
    split: &Split<W>,
    worker: WorkerId,
    frame: impl FnOnce(u64) -> Result<String, String>,
) -> Result<String, String>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let number = shared.next_internal_id.fetch_add(1, Ordering::Relaxed);
    let key = (worker, RpcId::internal(number));
    let frame = frame(number)?;
    let (answer, mut answered) = oneshot::channel();
    split.state().asked.insert(key.clone(), answer);
    let result = async {
        // On its own: whoever asks may be given up at any point, but a frame
        // that was begun has to be ended before the next one.
        let (workers, wait) = (shared.workers.clone(), split.answer_budget);
        let sent =
            tokio::spawn(async move { workers.send_within(worker, &frame, wait).await }).await;
        sent.map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        loop {
            let busy = shared.wire.lock().await.is_busy(worker);
            match tokio::time::timeout(split.answer_budget, &mut answered).await {
                Ok(Ok(line)) => return Ok(line),
                Ok(Err(_)) => return Err("the process is gone".to_string()),
                Err(_) if busy && !split.closing.load(Ordering::SeqCst) => {}
                Err(_) => return Err("no answer in time".to_string()),
            }
        }
    }
    .await;
    split.state().asked.remove(&key);
    result
}

fn own_request(version: SupportedProtocolVersion, number: u64, method: &str) -> String {
    crate::protocol::build_meta_request_with_str_id(
        &internal_id_str(number),
        method,
        None,
        version.as_str(),
    )
}

/// Takes a started worker to the point where it can be given calls.
async fn prepare<W>(
    shared: &ProxyShared<W>,
    split: &Arc<Split<W>>,
    worker: WorkerId,
) -> Result<(), String>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let version = shared.wire.lock().await.passive_version();
    if version == V26 {
        let discover = |of| {
            ask(shared, split, of, move |number| {
                Ok(own_request(V26, number, "server/discover"))
            })
        };
        let (own, control) = tokio::join!(discover(worker), discover(WorkerId::CONTROL));
        let own = Identity::discovered(&own.map_err(|e| format!("server/discover: {e}"))?)?;
        let control = Identity::discovered(
            &control.map_err(|e| format!("server/discover of the control worker: {e}"))?,
        )?;
        if own.text != control.text {
            return Err("it reports other versions or capabilities than the control worker".into());
        }
        if own.announces_changes {
            subscribe(shared, split, worker).await?;
        }
    } else {
        let (initialize, identity) = {
            let state = split.state();
            (state.initialize.clone(), state.identity.clone())
        };
        let initialize = initialize.ok_or("the client has not initialized the session")?;
        let answer = ask(shared, split, worker, |number| {
            with_id(&initialize, &quoted(number)).ok_or_else(|| "unusable initialize".to_string())
        })
        .await
        .map_err(|e| format!("initialize: {e}"))?;
        if Some(Identity::initialized(&answer)?.text) != identity {
            return Err(
                "it reports another version or other capabilities than the control worker".into(),
            );
        }
        shared
            .workers
            .send(
                worker,
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            )
            .await
            .map_err(|e| e.to_string())?;
        split.state().slots[worker.index()].initialized = true;
        sync_log_level(shared, split, worker).await;
    }
    compare_definitions(shared, split, worker).await
}

fn quoted(number: u64) -> String {
    format!("\"{}\"", internal_id_str(number))
}

/// Version and capabilities of a server, in a form that can be compared.
struct Identity {
    text: String,
    announces_changes: bool,
}

impl Identity {
    fn initialized(answer: &str) -> Result<Self, String> {
        Self::read(answer, "protocolVersion")
    }

    fn discovered(answer: &str) -> Result<Self, String> {
        Self::read(answer, "supportedVersions")
    }

    fn read(answer: &str, version: &str) -> Result<Self, String> {
        let json = nojson::RawJson::parse(answer).map_err(|e| e.to_string())?;
        let result = result_of(json.value()).ok_or("it answered with an error")?;
        let member = |name: &str| result.to_member(name).ok().and_then(|m| m.optional());
        let version = member(version).ok_or("its answer names no protocol version")?;
        let capabilities = member("capabilities");
        let announces_changes = capabilities
            .and_then(|c| c.to_member("tools").ok()?.optional())
            .and_then(|t| t.to_member("listChanged").ok()?.optional())
            .is_some_and(|v| v.as_raw_str() == "true");
        Ok(Self {
            text: format!(
                "{} {}",
                canonical_key(version, 0),
                capabilities.map_or_else(String::new, |c| canonical_key(c, 0))
            ),
            announces_changes,
        })
    }
}

/// Subscribes to changes of the worker's tools (2026-07-28).
async fn subscribe<W>(
    shared: &ProxyShared<W>,
    split: &Split<W>,
    worker: WorkerId,
) -> Result<(), String>
where
    W: AsyncWrite + Unpin,
{
    let number = shared.next_internal_id.fetch_add(1, Ordering::Relaxed);
    let (answer, answered) = oneshot::channel();
    split.state().slots[worker.index()].subscription = Some(Subscription {
        id: RpcId::internal(number),
        answer: Some(answer),
    });
    let frame = own_request(V26, number, "subscriptions/listen").replacen(
        r#""params":{"#,
        r#""params":{"notifications":{"toolsListChanged":true},"#,
        1,
    );
    let send = |frame: String| async move {
        let sent = shared
            .workers
            .send_within(worker, &frame, split.answer_budget);
        sent.await.map_err(|e| e.to_string())
    };
    send(frame).await?;
    let granted = match tokio::time::timeout(split.answer_budget, answered).await {
        Ok(Ok(Ok(granted))) => granted,
        Ok(Ok(Err(reason))) => return Err(format!("subscriptions/listen: {reason}")),
        Ok(Err(_)) => return Err("the process is gone".to_string()),
        Err(_) => return Err("subscriptions/listen: not acknowledged in time".to_string()),
    };
    if !granted {
        split.state().slots[worker.index()].subscription = None;
        send(format!(
            r#"{{"jsonrpc":"2.0","method":"notifications/cancelled","params":{{"requestId":{}}}}}"#,
            quoted(number)
        ))
        .await?;
    }
    Ok(())
}

/// Checks a new worker's tools against the control worker's and, if nothing
/// changed meanwhile, lets calls through to it.
async fn compare_definitions<W>(
    shared: &ProxyShared<W>,
    split: &Split<W>,
    worker: WorkerId,
) -> Result<(), String>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    loop {
        // The caller's deadline bounds the wait.
        while shared.list_busy.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let (generation, expected) = {
            let mut state = split.state();
            state.slots[worker.index()].changed = false;
            (state.generation, state.definitions.get(&worker).cloned())
        };
        let found = definitions(shared, split, worker).await?;
        // Under the epoch no check of all workers can begin, so this worker
        // is either ready before the next one or compared after it.
        let _epoch = shared.list_epoch.lock().await;
        let mut state = split.state();
        if let Some(reason) = &state.slots[worker.index()].missed {
            return Err(format!("it did not take a notification: {reason}"));
        }
        let moved = shared.list_busy.load(Ordering::SeqCst)
            || state.generation != generation
            || state.slots[worker.index()].changed;
        if moved {
            continue;
        }
        if Some(found) != expected {
            return Err("it defines its tools differently from the control worker".to_string());
        }
        state.slots[worker.index()].phase = Phase::Ready;
        return Ok(());
    }
}

/// The worker's present definitions of its own tools.
async fn definitions<W>(
    shared: &ProxyShared<W>,
    split: &Split<W>,
    worker: WorkerId,
) -> Result<String, String>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let template = shared.last_list_template.lock().await.clone();
    let mut pages = S2cListState::for_worker(worker);
    let mut cursor: Option<String> = None;
    loop {
        let line = ask(shared, split, worker, |number| {
            Ok(match &cursor {
                Some(cursor) => build_pagination_request(&template, number, cursor),
                None => build_internal_tools_list_request(&template, number),
            })
        })
        .await
        .map_err(|e| format!("tools/list: {e}"))?;
        let page = crate::protocol::tools_list::parse_tools_list_response_page(&line)
            .map_err(|e| format!("tools/list: {}", e.0))?;
        pages.note_page_bytes(line.len())?;
        pages.append_page(page.tools)?;
        cursor = page.next_cursor.filter(|c| !c.trim().is_empty());
        match &cursor {
            Some(cursor) => pages.record_cursor(cursor)?,
            None => return split.definitions_of(worker, &pages.take_completed_pages().0),
        }
    }
}

/// The outcome of [`recheck`].
pub(crate) enum Recheck {
    Same,
    /// Ask every worker once more; one may be behind.
    Again,
    Failed(String),
}

/// Compares every worker in use with the control worker's new definitions.
/// `round` counts the comparisons since the last one that agreed.
///
/// A worker that is at a call and does not answer meanwhile is left out: the
/// others go on, and it gets no further calls until it was compared.
pub(crate) async fn recheck<W>(
    shared: &ProxyShared<W>,
    split: &Arc<Split<W>>,
    tools: &[ToolDefinition],
    round: u8,
) -> Recheck
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut checks = Vec::new();
    for worker in split.begin_checks() {
        let (shared, split) = (shared.clone(), split.clone());
        let check = async move { definitions(&shared, &split, worker).await };
        checks.push((worker, tokio::spawn(check)));
    }
    let deadline = tokio::time::Instant::now() + split.answer_budget;
    let mut differs = None;
    for (worker, mut check) in checks {
        let found = match tokio::time::timeout_at(deadline, &mut check).await {
            Ok(found) => found,
            Err(_) if shared.wire.lock().await.is_busy(worker) => {
                split.state().slots[worker.index()].unchecked = true;
                tokio::spawn(settle(shared.clone(), split.clone(), worker, check));
                continue;
            }
            // It has no call to wait for, so the check ends by itself.
            Err(_) => check.await,
        };
        let expected = split.definitions_of(worker, tools);
        match (found, expected) {
            (Ok(Ok(found)), Ok(expected)) if found == expected => {}
            (Ok(Ok(_)), Ok(_)) => differs = Some(worker),
            (Ok(Err(reason)), _) | (_, Err(reason)) => {
                return Recheck::Failed(format!("worker {worker}: {reason}"));
            }
            (Err(e), _) => return Recheck::Failed(e.to_string()),
        }
    }
    match differs {
        None => Recheck::Same,
        Some(_) if round + 1 < RECHECKS => Recheck::Again,
        Some(worker) => Recheck::Failed(format!(
            "worker {worker} defines its tools differently from the control worker"
        )),
    }
}

/// Ends the check of a worker that was too busy for [`recheck`]. If it defines
/// its tools as published, its calls go on. Otherwise everyone is checked once
/// more, which also finds out what is wrong with it.
async fn settle<W>(
    shared: ProxyShared<W>,
    split: Arc<Split<W>>,
    worker: WorkerId,
    check: tokio::task::JoinHandle<Result<String, String>>,
) {
    let found = check.await.ok().and_then(Result::ok);
    let _epoch = shared.list_epoch.lock().await;
    let agrees = {
        let mut state = split.state();
        let published = state.definitions.get(&worker).cloned();
        let slot = &mut state.slots[worker.index()];
        slot.unchecked = false;
        found.is_some() && found == published && !slot.changed
    };
    // A listing under way may already have left it out.
    if agrees && !shared.list_busy.load(Ordering::SeqCst) {
        split.wake.notify_one();
    } else {
        check_everyone(&shared, &split);
    }
}

/// A tool worker announced a change.
async fn announce_change<W>(shared: &ProxyShared<W>, split: &Split<W>) {
    let _epoch = shared.list_epoch.lock().await;
    check_everyone(shared, split);
}

/// Holds the calls and lets the control worker's half check every worker. The
/// caller holds the list epoch.
fn check_everyone<W>(shared: &ProxyShared<W>, split: &Split<W>) {
    split.changed.store(true, Ordering::SeqCst);
    shared.list_busy.store(true, Ordering::SeqCst);
    shared.list_kick.notify_one();
}

/// Sends the confirmed log level to a worker that has another one. A failure
/// costs surplus messages, which the Auditor drops, so it is only recorded.
async fn sync_log_level<W>(shared: &ProxyShared<W>, split: &Split<W>, worker: WorkerId)
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let turn = split.state().slots[worker.index()].log_turn.clone();
    let _turn = turn.lock().await;
    let confirmed = shared.wire.lock().await.log_level().map(str::to_string);
    let Some(level) = confirmed else { return };
    {
        let mut state = split.state();
        let slot = &mut state.slots[worker.index()];
        if slot.log_level.as_ref() == Some(&level) {
            return;
        }
        slot.log_level = Some(level.clone());
    }
    let answer = ask(shared, split, worker, |number| {
        Ok(nojson::object(|f| {
            f.member("jsonrpc", "2.0")?;
            f.member("id", internal_id_str(number))?;
            f.member("method", "logging/setLevel")?;
            f.member("params", nojson::object(|p| p.member("level", &level)))
        })
        .to_string())
    })
    .await;
    let failure = match answer {
        Err(reason) => reason,
        Ok(line) => match nojson::RawJson::parse(&line) {
            Ok(json) if result_of(json.value()).is_some() => return,
            _ => "answered with an error".to_string(),
        },
    };
    note(
        shared,
        C2S,
        "logging/setLevel",
        format!("worker={worker} failed={failure}"),
    );
}

/// The control worker accepted a log level: pass it on.
pub(crate) fn pass_on_log_level<W>(shared: &ProxyShared<W>, split: &Arc<Split<W>>)
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    for worker in split.workers_where(|slot| slot.initialized) {
        let (shared, split) = (shared.clone(), split.clone());
        tokio::spawn(async move { sync_log_level(&shared, &split, worker).await });
    }
}

/// Sends a client notification to every tool worker that is up. One that
/// cannot take it while it still starts is not used.
pub(crate) async fn broadcast<W>(
    shared: &ProxyShared<W>,
    split: &Split<W>,
    frame: &str,
) -> Result<(), AuditorError>
where
    W: AsyncWrite + Unpin,
{
    for worker in split.workers_where(|slot| slot.initialized) {
        let sent = shared
            .workers
            .send_within(worker, frame, split.answer_budget);
        if let Err(e) = sent.await {
            let mut state = split.state();
            let slot = &mut state.slots[worker.index()];
            match slot.phase {
                Phase::Ready => return Err(e),
                Phase::Starting => slot.missed = Some(e.to_string()),
                Phase::NotStarted | Phase::Failed(_) => {}
            }
        }
    }
    Ok(())
}

/// Records something about a worker that does not end it.
fn note<W>(shared: &ProxyShared<W>, direction: MessageDirection, method: &str, text: String) {
    let _ = proxy_rpc::audit_decision(
        &shared.audit,
        direction,
        "worker",
        Some(method),
        None,
        V25,
        McpVerdict::Drop(DropReason::Shape),
        false,
        shared.dry_run,
        Some(text),
    );
}

/// Tells the client that the tools changed, in the Auditor's own words: once,
/// or once for each of its subscriptions that covers it.
pub(crate) async fn announce_to_client<W>(shared: &ProxyShared<W>) -> Result<(), AuditorError>
where
    W: AsyncWrite + Unpin,
{
    let (version, subscriptions) = {
        let wire = shared.wire.lock().await;
        (wire.passive_version(), wire.tool_change_subscriptions())
    };
    let frames = if version == V26 {
        subscriptions
            .iter()
            .map(|id| {
                format!(
                    r#"{{"jsonrpc":"2.0","method":"{LIST_CHANGED}","params":{{"_meta":{{"{META_SUBSCRIPTION_ID}":{}}}}}}}"#,
                    raw_id_of(id)
                )
            })
            .collect()
    } else {
        vec![format!(r#"{{"jsonrpc":"2.0","method":"{LIST_CHANGED}"}}"#)]
    };
    let checked = || Some("all workers checked".to_string());
    for frame in frames {
        let verdict = verdict_on(shared, version, &frame).await;
        if !matches!(verdict, McpVerdict::Allow(_)) {
            proxy_rpc::audit_decision(
                &shared.audit,
                S2C,
                "notification",
                Some(LIST_CHANGED),
                None,
                version,
                verdict,
                false,
                shared.dry_run,
                checked(),
            )?;
            continue;
        }
        proxy_rpc::audit_forwarded_decision(
            &shared.audit,
            S2C,
            "notification",
            Some(LIST_CHANGED),
            None,
            version,
            verdict,
            shared.dry_run,
            checked(),
        )
        .await?;
        write_client_frame(&shared.client_out, &frame).await?;
    }
    Ok(())
}

/// What the policy says to the announcement, as to one of the server's own.
async fn verdict_on<W>(
    shared: &ProxyShared<W>,
    version: SupportedProtocolVersion,
    frame: &str,
) -> McpVerdict {
    let Ok(json) = nojson::RawJson::parse(frame) else {
        return McpVerdict::Drop(DropReason::Shape);
    };
    let ext = proxy_rpc::extract_notification(json.value(), LIST_CHANGED);
    let wire = shared.wire.lock().await;
    let subscription = ext.subscription_id.as_ref();
    let message = proxy_rpc::notification_message(
        version,
        S2C,
        LIST_CHANGED,
        &ext,
        Default::default(),
        Default::default(),
        None,
        subscription.and_then(|id| wire.subscription_facts(id)),
    );
    shared.policy.decide_mcp(&message, &wire.session_facts())
}

#[cfg(test)]
mod tests;

//! Carries out the reported calls of a process.
//!
//! No call is handed back to the kernel once its destination was judged: the
//! process could change the address in between. The supervisor makes it
//! itself, on the socket of the process and with the address it judged.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tokio::sync::watch;

use crate::dnsgate::DynamicAllowList;
use crate::execution::DestinationStats;
use crate::policy::EgressProto;
use crate::warden::flow_gate::FlowGate;
use crate::warden::ip_eval::IpVerdict;
use crate::warden::unotify::notif::{
    notif_resp_continue, notif_resp_error, notif_resp_result, notify_id_valid, notify_send,
};

use super::dns::{self, NameServer, SERVERS};
use super::pool::Pool;
use super::remote::{self, Control, Header, MMSGHDR, Parts};
use super::socket::{Kind, Named, Place, RawAddr, Socket, parse};

/// How much of a stream is moved at once.
const CHUNK: usize = 256 * 1024;
/// More than any datagram or message of a local socket can carry.
const MAX_WHOLE: usize = 1024 * 1024;
/// How often a waiting call looks whether its thread still exists.
const TICK: Duration = Duration::from_millis(500);
/// Sockets and destinations remembered at once. The oldest is forgotten.
const REMEMBERED: usize = 1024;
/// A refused datagram is recorded once in this time for each destination.
const REPEATED: Duration = Duration::from_secs(60);
/// Refused datagrams recorded in one second.
const DENIALS_PER_SECOND: u32 = 32;

/// How long the record of a refused call may hold up the end.
const LAST_RECORD: Duration = Duration::from_secs(1);

/// Open sockets passed over at most to find one that can be forgotten.
const PASSED_OVER: usize = 16;

/// A socket that asked name servers.
#[derive(Clone, Copy)]
pub(super) struct Asking {
    /// Each server has its own place, so that an answer shows which of them
    /// was asked.
    servers: [Option<Place>; SERVERS],
    /// The process and its descriptor.
    at: (u32, u64),
}

impl Asking {
    /// Whether the process still has the socket `cookie` there.
    fn is_open(&self, cookie: u64) -> bool {
        Socket::pin(self.at).is_ok_and(|socket| socket.cookie == cookie)
    }
}

/// What all threads of one supervisor share.
pub(super) struct Supervisor {
    pub(super) listener: OwnedFd,
    /// An `eventfd` that becomes readable, and stays so, when it is over.
    pub(super) over: OwnedFd,
    /// Whether it is over, for what waits for the audit log.
    pub(super) stopped: watch::Sender<bool>,
    pub(super) runtime: tokio::runtime::Handle,
    pub(super) gate: FlowGate,
    pub(super) grants: Arc<DynamicAllowList>,
    pub(super) names: Option<NameServer>,
    pub(super) pool: Arc<Pool>,
    pub(super) redirected: Mutex<Recent<u64, Asking>>,
    pub(super) flows: Mutex<Flows>,
    pub(super) stats: Counters,
}

#[derive(Default)]
pub(super) struct Counters {
    pub(super) tcp_allowed: AtomicU64,
    pub(super) tcp_denied: AtomicU64,
    pub(super) udp_flows: AtomicU64,
    pub(super) udp_denied: AtomicU64,
    pub(super) udp_audit_suppressed: AtomicU64,
    pub(super) name_server_calls: AtomicU64,
}

impl Counters {
    pub(super) fn snapshot(&self) -> DestinationStats {
        let get = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        DestinationStats {
            tcp_allowed: get(&self.tcp_allowed),
            tcp_denied: get(&self.tcp_denied),
            udp_flows: get(&self.udp_flows),
            udp_denied: get(&self.udp_denied),
            udp_audit_suppressed: get(&self.udp_audit_suppressed),
            name_server_calls: get(&self.name_server_calls),
        }
    }
}

fn count(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// A map that forgets its oldest entries.
pub(super) struct Recent<K, V> {
    map: HashMap<K, V>,
    order: VecDeque<K>,
}

impl<K, V> Default for Recent<K, V> {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }
}

impl<K: std::hash::Hash + Eq + Copy, V> Recent<K, V> {
    /// Makes room for one more, if it can without an entry to `keep`.
    fn make_room(&mut self, keep: impl Fn(&K, &V) -> bool) {
        if self.order.len() < REMEMBERED {
            return;
        }
        for _ in 0..PASSED_OVER {
            let Some(oldest) = self.order.pop_front() else {
                return;
            };
            if !self
                .map
                .get(&oldest)
                .is_some_and(|value| keep(&oldest, value))
            {
                self.map.remove(&oldest);
                return;
            }
            self.order.push_back(oldest);
        }
    }

    /// Returns what was there.
    fn insert(&mut self, key: K, value: V) -> Option<V> {
        let before = self.map.insert(key, value);
        if before.is_none() {
            self.order.push_back(key);
            if self.order.len() > REMEMBERED
                && let Some(oldest) = self.order.pop_front()
            {
                self.map.remove(&oldest);
            }
        }
        before
    }
}

/// What the audit log already knows about datagrams.
#[derive(Default)]
pub(super) struct Flows {
    /// By socket, and whether it was allowed the last time.
    seen: Recent<(u64, IpAddr, u16), bool>,
    denied: Recent<(IpAddr, u16), Instant>,
    second: Option<(Instant, u32)>,
}

impl Flows {
    /// Whether an allowed datagram is the first one.
    fn allow(&mut self, socket: u64, to: &Place) -> bool {
        self.seen.insert((socket, to.ip, to.port), true) != Some(true)
    }

    fn forget(&mut self, socket: u64, to: &Place) {
        if let Some(allowed) = self.seen.map.get_mut(&(socket, to.ip, to.port)) {
            *allowed = false;
        }
    }

    /// Whether a refused datagram is to be recorded, or `None` if it would be,
    /// but for the limit.
    fn deny(&mut self, socket: u64, to: &Place, now: Instant) -> Option<bool> {
        let turned = self.seen.map.get(&(socket, to.ip, to.port)) == Some(&true);
        if turned {
            self.seen.insert((socket, to.ip, to.port), false);
        }
        let last = self.denied.map.get(&(to.ip, to.port));
        if !turned && last.is_some_and(|last| now.duration_since(*last) < REPEATED) {
            return Some(false);
        }
        let (since, used) = match self.second {
            Some((since, used)) if now.duration_since(since) < Duration::from_secs(1) => {
                (since, used)
            }
            _ => (now, 0),
        };
        if used >= DENIALS_PER_SECOND {
            return None;
        }
        self.second = Some((since, used + 1));
        self.denied.insert((to.ip, to.port), now);
        Some(true)
    }
}

fn lock<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(|e| e.into_inner())
}

impl Supervisor {
    fn is_over(&self) -> bool {
        *self.stopped.borrow()
    }

    /// Waits for the audit log, but not for longer than `grace` once it is
    /// over: a log that takes nothing more must not keep a process alive.
    fn recorded<T>(&self, record: impl Future<Output = T>, grace: Duration) -> Option<T> {
        let mut stopped = self.stopped.subscribe();
        self.runtime.block_on(async {
            tokio::select! {
                biased;
                done = record => Some(done),
                () = async {
                    let _ = stopped.wait_for(|stopped| *stopped).await;
                    tokio::time::sleep(grace).await;
                } => None,
            }
        })
    }

    /// Where the question of a socket to the server `to` goes.
    fn redirect(&self, names: &NameServer, socket: &Socket, to: &Place) -> SocketAddr {
        let mut redirected = lock(&self.redirected);
        let before = redirected.map.get(&socket.cookie).copied();
        let mut asked = before.unwrap_or_else(|| {
            redirected.make_room(|cookie, asking| asking.is_open(*cookie));
            let (tid, fd) = socket.at;
            Asking {
                servers: [None; SERVERS],
                // The thread may end before the process does.
                at: (remote::leader(tid).unwrap_or(tid), fd),
            }
        });
        let servers = &mut asked.servers;
        let known = servers.iter().position(|server| *server == Some(*to));
        let free = || servers.iter().position(Option::is_none);
        // C libraries use up to three.
        let at = known.or_else(free).unwrap_or(SERVERS - 1);
        servers[at] = Some(*to);
        redirected.insert(socket.cookie, asked);
        names.udp[at]
    }

    /// Whether the process may use this destination. Records the decision.
    fn judge(&self, socket: &Socket, to: &Place, sending: bool) -> Result<(), i32> {
        let proto = match socket.kind {
            Kind::Tcp => EgressProto::Tcp,
            Kind::Udp => EgressProto::Udp,
            Kind::Local | Kind::Other => return Err(libc::EACCES),
        };
        let verdict = if dns::is_name_server(proto, to.ip, to.port) {
            IpVerdict::Deny {
                decision: "name-server-of-another-process",
                rule: None,
            }
        } else {
            self.gate.verdict(to.ip, proto, to.port)
        };
        let udp = proto == EgressProto::Udp;
        match verdict {
            IpVerdict::Allow { basis, rule } => {
                if udp {
                    if !lock(&self.flows).allow(socket.cookie, to) {
                        return Ok(());
                    }
                    count(&self.stats.udp_flows);
                }
                let authorized = self
                    .gate
                    .authorize(proto, to.ip, to.port, basis, rule.as_deref());
                let recorded = self.recorded(authorized, Duration::ZERO);
                if !matches!(recorded, Some(Ok(()))) {
                    // The next datagram needs the record too.
                    lock(&self.flows).forget(socket.cookie, to);
                    return Err(libc::EACCES);
                }
                if !udp {
                    count(&self.stats.tcp_allowed);
                }
                Ok(())
            }
            IpVerdict::Deny { decision, rule } => {
                count(if udp {
                    &self.stats.udp_denied
                } else {
                    &self.stats.tcp_denied
                });
                // To sort the addresses of a name, the C library connects UDP
                // sockets to them, which sends nothing.
                let sorting = udp && !sending && {
                    let endpoint = self.gate.judged_endpoint(to.ip);
                    !self.grants.names_for(&endpoint).is_empty()
                };
                let record = !udp
                    || (!sorting
                        && match lock(&self.flows).deny(socket.cookie, to, Instant::now()) {
                            Some(record) => record,
                            None => {
                                count(&self.stats.udp_audit_suppressed);
                                false
                            }
                        });
                if record {
                    let denied = self
                        .gate
                        .denied(proto, to.ip, to.port, decision, rule.as_deref());
                    self.recorded(denied, LAST_RECORD);
                }
                Err(libc::EACCES)
            }
        }
    }

    /// The address the kernel gets for an allowed destination.
    fn admit(&self, socket: &Socket, to: &Place, sending: bool) -> Result<RawAddr, i32> {
        if self.is_over() {
            return Err(libc::EACCES);
        }
        let to = match &self.names {
            Some(names) if to.port == dns::PORT => {
                count(&self.stats.name_server_calls);
                match socket.kind {
                    Kind::Tcp => Place::from(names.tcp),
                    Kind::Udp => Place::from(self.redirect(names, socket, to)),
                    Kind::Local | Kind::Other => return Err(libc::EACCES),
                }
            }
            _ => {
                self.judge(socket, to, sending)?;
                *to
            }
        };
        // It may have ended while the record was written.
        if self.is_over() {
            return Err(libc::EACCES);
        }
        Ok(to.raw(socket.v6))
    }
}

/// A call of the process that waits for its answer. It gets one in any case.
pub(super) struct Call {
    own: Arc<Supervisor>,
    id: u64,
    pid: u32,
    nr: libc::c_long,
    args: [u64; 6],
    answered: bool,
}

/// How waiting for a socket ended.
enum Waited {
    Ready,
    TimedOut,
    /// Nobody needs the result.
    Over,
}

impl Call {
    pub(super) fn new(own: &Arc<Supervisor>, notification: &libc::seccomp_notif) -> Self {
        Self {
            own: own.clone(),
            id: notification.id,
            pid: notification.pid,
            nr: libc::c_long::from(notification.data.nr),
            args: notification.data.args,
            answered: false,
        }
    }

    fn send(&mut self, answer: &libc::seccomp_notif_resp) {
        self.answered = true;
        // An error means that the thread is gone.
        let _ = notify_send(self.own.listener.as_raw_fd(), answer);
    }

    fn answer(mut self, result: Result<usize, i32>) {
        let id = self.id;
        self.send(&match result {
            Ok(value) => notif_resp_result(id, value as i64),
            Err(errno) => notif_resp_error(id, errno),
        });
    }

    /// Lets the kernel do it. Only for calls that send nothing.
    fn proceed(mut self) {
        let id = self.id;
        self.send(&notif_resp_continue(id));
    }

    /// Whether the thread still waits, and so whether what was read through
    /// its id really came from it.
    fn check(&self) -> Result<(), i32> {
        if notify_id_valid(self.own.listener.as_raw_fd(), self.id) {
            Ok(())
        } else {
            Err(libc::EINTR)
        }
    }

    fn int(&self, arg: usize) -> i32 {
        self.args[arg] as i32
    }

    fn socket(&self) -> Result<Socket, i32> {
        let socket = Socket::pin((self.pid, self.args[0]));
        self.check()?;
        socket
    }

    fn wait(&self, fd: RawFd, events: i16, until: Option<Instant>) -> Waited {
        loop {
            if self.own.is_over() || self.check().is_err() {
                return Waited::Over;
            }
            let left = match until {
                Some(until) => until.saturating_duration_since(Instant::now()).min(TICK),
                None => TICK,
            };
            if left.is_zero() {
                return Waited::TimedOut;
            }
            let poll = |fd, events| libc::pollfd {
                fd,
                events,
                revents: 0,
            };
            let mut fds = [
                poll(fd, events),
                poll(self.own.over.as_raw_fd(), libc::POLLIN),
            ];
            let limit = left.as_millis().max(1) as i32;
            // Safety: `fds` is live for the call.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, limit) };
            if n > 0 && fds[0].revents != 0 {
                return Waited::Ready;
            }
        }
    }

    /// Hands the call to a thread that may wait.
    fn later(self, job: impl FnOnce(Self) + Send + 'static) {
        let pool = self.own.pool.clone();
        pool.run(Box::new(move || job(self)));
    }

    pub(super) fn handle(self) {
        match self.nr {
            libc::SYS_connect => self.connect(),
            libc::SYS_sendto | libc::SYS_sendmsg => self.send_one(),
            libc::SYS_sendmmsg => self.send_many(),
            libc::SYS_recvfrom | libc::SYS_recvmsg | libc::SYS_recvmmsg => self.receive(),
            _ => self.answer(Err(libc::ENOSYS)),
        }
    }

    // ---- connect ---------------------------------------------------------

    fn connect(self) {
        match self.read_connect() {
            Err(errno) => self.answer(Err(errno)),
            Ok((socket, Named::Nothing)) => {
                let result = socket.connect(&RawAddr::none());
                self.answer(as_result(result));
            }
            Ok((socket, Named::To(to))) if socket.kind == Kind::Udp => {
                let result = self
                    .own
                    .admit(&socket, &to, false)
                    .and_then(|raw| as_result(socket.connect(&raw)));
                self.answer(result);
            }
            // Its record is written to disk first, which takes a while too.
            Ok((socket, Named::To(to))) => self.later(move |call| {
                let result = call.connect_tcp(&socket, &to);
                call.answer(result);
            }),
        }
    }

    fn read_connect(&self) -> Result<(Socket, Named), i32> {
        let socket = self.socket()?;
        if !matches!(socket.kind, Kind::Tcp | Kind::Udp) {
            return Err(libc::EACCES);
        }
        let len = usize::try_from(self.int(2)).map_err(|_| libc::EINVAL)?;
        let name = remote::read_vec(self.pid, self.args[1], len.min(128))?;
        self.check()?;
        let named = parse(&name, socket.kind, socket.v6, false)?;
        Ok((socket, named))
    }

    fn connect_tcp(&self, socket: &Socket, to: &Place) -> Result<usize, i32> {
        self.check()?;
        let to = self.own.admit(socket, to, false)?;
        let result = socket.connect(&to);
        if result != libc::EINPROGRESS || !socket.waits(0) {
            return as_result(result);
        }
        let until = socket
            .timeout(libc::SO_SNDTIMEO)
            .map(|t| Instant::now() + t);
        match self.wait(socket.raw(), libc::POLLOUT, until) {
            // The second call reports how the first one ended.
            Waited::Ready => as_result(socket.connect(&to)),
            Waited::TimedOut => Err(libc::EINPROGRESS),
            Waited::Over => Err(libc::EINTR),
        }
    }

    // ---- sending ---------------------------------------------------------

    fn send_one(self) {
        let transfer = self.socket().and_then(|socket| {
            let socket = Arc::new(socket);
            let message = if self.nr == libc::SYS_sendto {
                self.outgoing_sendto()
            } else {
                Header::read(self.pid, self.args[1])
                    .and_then(|header| self.outgoing(&header, &socket, self.int(2)))
            };
            self.transfer(&socket, message?)
        });
        match transfer {
            Err(errno) => self.answer(Err(errno)),
            Ok(transfer) => self.carry(transfer, |_, result| result),
        }
    }

    /// Sends what can be sent at once, and the rest from another thread if the
    /// process expects to wait. `done` turns the result into an answer.
    fn carry(
        self,
        mut transfer: Transfer,
        done: impl FnOnce(&Self, Result<usize, i32>) -> Result<usize, i32> + Send + 'static,
    ) {
        if let Some(result) = transfer.step(&self) {
            let result = done(&self, result);
            return self.answer(result);
        }
        if !transfer.socket.waits(transfer.flags) {
            let result = done(&self, transfer.so_far(libc::EAGAIN));
            return self.answer(result);
        }
        self.later(move |call| {
            let limit = transfer.socket.timeout(libc::SO_SNDTIMEO);
            let result = loop {
                let until = limit.map(|t| Instant::now() + t);
                match call.wait(transfer.socket.raw(), libc::POLLOUT, until) {
                    Waited::Ready => {}
                    Waited::TimedOut => break transfer.so_far(libc::EAGAIN),
                    Waited::Over => break transfer.so_far(libc::EINTR),
                }
                if let Some(result) = transfer.step(&call) {
                    break result;
                }
            };
            let result = done(&call, result);
            call.answer(result);
        });
    }

    fn outgoing_sendto(&self) -> Result<Outgoing, i32> {
        let len = usize::try_from(self.int(5)).map_err(|_| libc::EINVAL)?;
        let name = remote::read_vec(self.pid, self.args[4], len.min(128))?;
        Ok(Outgoing {
            name: (len > 0).then_some(name),
            parts: Parts::one(self.args[1], self.args[2]),
            control: Control::default(),
            flags: self.int(3),
        })
    }

    fn outgoing(&self, header: &Header, socket: &Socket, flags: i32) -> Result<Outgoing, i32> {
        Ok(Outgoing {
            name: header.read_name(self.pid)?,
            parts: Parts::read(self.pid, header)?,
            control: Control::read(self.pid, header, socket.kind == Kind::Local)?,
            flags,
        })
    }

    /// Judges where a message goes.
    fn transfer(&self, socket: &Arc<Socket>, message: Outgoing) -> Result<Transfer, i32> {
        let Outgoing {
            name,
            parts,
            control,
            flags,
        } = message;
        // It connects with the address of a send. The filter refuses it too.
        if flags & libc::MSG_FASTOPEN != 0 {
            return Err(libc::EOPNOTSUPP);
        }
        // The pages of the process are not the ones that are sent.
        if flags & libc::MSG_ZEROCOPY != 0 {
            return Err(libc::ENOBUFS);
        }
        let body = if socket.whole {
            if parts.len() > MAX_WHOLE {
                return Err(libc::EMSGSIZE);
            }
            Body::Whole(parts.copy_in(self.pid, 0, parts.len())?)
        } else {
            Body::Stream { parts, sent: 0 }
        };
        self.check()?;
        let to = match (socket.kind, name) {
            (Kind::Other, _) => return Err(libc::EACCES),
            (Kind::Local, Some(_)) => return Err(libc::EISCONN),
            // The kernel does not look at it either.
            (Kind::Tcp, _) | (_, None) => None,
            (Kind::Udp, Some(name)) => match parse(&name, socket.kind, socket.v6, true)? {
                Named::Nothing => None,
                Named::To(to) => Some(self.own.admit(socket, &to, true)?),
            },
        };
        Ok(Transfer {
            socket: socket.clone(),
            to,
            control,
            flags,
            body,
        })
    }

    fn send_many(self) {
        let socket = match self.socket() {
            Ok(socket) => Arc::new(socket),
            Err(errno) => return self.answer(Err(errno)),
        };
        let messages = (self.args[2] as u32 as usize).min(remote::MAX_PARTS);
        for at in 0..messages {
            let slot = self.args[1].wrapping_add((at * MMSGHDR) as u64);
            let sent = Header::read(self.pid, slot)
                .and_then(|header| self.outgoing(&header, &socket, self.int(3)))
                .and_then(|message| self.transfer(&socket, message));
            let report = move |call: &Self, result: Result<usize, i32>| {
                let len = result? as u32;
                remote::write(call.pid, slot + remote::MSGHDR as u64, &len.to_ne_bytes())?;
                Ok(at + 1)
            };
            // An error counts only if it is about the first.
            let or_before = move |result: Result<usize, i32>| match result {
                Err(_) if at > 0 => Ok(at),
                result => result,
            };
            let mut transfer = match sent {
                Ok(transfer) => transfer,
                Err(errno) => return self.answer(or_before(Err(errno))),
            };
            // A part of it may be on its way already, so it is brought to its
            // end. The process may be told that not all messages were sent.
            let Some(result) = transfer.step(&self) else {
                return self.carry(transfer, move |call, result| {
                    or_before(report(call, result))
                });
            };
            let whole = result == Ok(transfer.len());
            let result = report(&self, result);
            // What follows a part would not fit to it.
            if !whole || result.is_err() {
                return self.answer(or_before(result));
            }
        }
        self.answer(Ok(messages));
    }

    // ---- receiving -------------------------------------------------------

    /// Only an answer of the name server needs a hand: resolvers compare its
    /// source with the server they asked.
    fn receive(self) {
        if lock(&self.own.redirected).map.is_empty() {
            return self.proceed();
        }
        let flags = match self.nr {
            libc::SYS_recvmsg => self.int(2),
            _ => self.int(3),
        };
        let Ok(socket) = self.socket() else {
            return self.proceed();
        };
        // One that waits already when its socket asks for the first time shows
        // the address of the name server here. To prevent that, each receive
        // of any socket would have to wait here, where no signal ends it.
        let asked = lock(&self.own.redirected).map.contains_key(&socket.cookie);
        if !asked || flags & libc::MSG_ERRQUEUE != 0 {
            return self.proceed();
        }
        let incoming = match self.incoming(socket, flags) {
            Ok(incoming) => incoming,
            Err(errno) => return self.answer(Err(errno)),
        };
        let result = incoming.take(&self);
        if result != Err(libc::EAGAIN) || !incoming.socket.waits(flags) {
            return self.answer(result);
        }
        self.later(move |call| {
            let limit = incoming.socket.timeout(libc::SO_RCVTIMEO);
            let until = limit.map(|t| Instant::now() + t);
            let result = loop {
                match call.wait(incoming.socket.raw(), libc::POLLIN, until) {
                    Waited::Ready => match incoming.take(&call) {
                        Err(libc::EAGAIN) => {}
                        result => break result,
                    },
                    Waited::TimedOut => break Err(libc::EAGAIN),
                    Waited::Over => break Err(libc::EINTR),
                }
            };
            call.answer(result);
        });
    }

    fn incoming(&self, socket: Socket, flags: i32) -> Result<Incoming, i32> {
        let slots = match self.nr {
            libc::SYS_recvfrom => {
                let mut room = [0u8; 4];
                remote::read(self.pid, self.args[5], &mut room)?;
                vec![Slot {
                    parts: Parts::one(self.args[1], self.args[2]),
                    name: self.args[4],
                    room: i32::from_ne_bytes(room),
                    header: None,
                    len_at: Some(self.args[5]),
                }]
            }
            libc::SYS_recvmsg => vec![self.slot(self.args[1])?],
            _ => {
                let messages = (self.args[2] as u32 as usize).min(remote::MAX_PARTS);
                (0..messages)
                    .map(|at| self.slot(self.args[1].wrapping_add((at * MMSGHDR) as u64)))
                    .collect::<Result<_, _>>()?
            }
        };
        self.check()?;
        Ok(Incoming {
            socket,
            flags,
            many: self.nr == libc::SYS_recvmmsg,
            slots,
        })
    }

    fn slot(&self, at: u64) -> Result<Slot, i32> {
        let header = Header::read(self.pid, at)?;
        Ok(Slot {
            parts: Parts::read(self.pid, &header)?,
            name: header.name,
            room: header.name_len,
            header: Some(at),
            len_at: None,
        })
    }
}

impl Drop for Call {
    fn drop(&mut self) {
        if !self.answered {
            let id = self.id;
            self.send(&notif_resp_error(id, libc::EAGAIN));
        }
    }
}

fn as_result(errno: i32) -> Result<usize, i32> {
    if errno == 0 { Ok(0) } else { Err(errno) }
}

/// A message as the process gave it.
struct Outgoing {
    name: Option<Vec<u8>>,
    parts: Parts,
    control: Control,
    flags: i32,
}

/// A message on its way to an allowed destination.
struct Transfer {
    socket: Arc<Socket>,
    to: Option<RawAddr>,
    control: Control,
    flags: i32,
    body: Body,
}

enum Body {
    Whole(Vec<u8>),
    /// Read from the process as it is sent.
    Stream {
        parts: Parts,
        sent: usize,
    },
}

impl Transfer {
    fn len(&self) -> usize {
        match &self.body {
            Body::Whole(data) => data.len(),
            Body::Stream { parts, .. } => parts.len(),
        }
    }

    /// `None` if the socket takes no more for now.
    fn step(&mut self, call: &Call) -> Option<Result<usize, i32>> {
        // What the kernel keeps to itself is not passed on.
        const KNOWN: i32 = libc::MSG_OOB
            | libc::MSG_DONTROUTE
            | libc::MSG_EOR
            | libc::MSG_MORE
            | libc::MSG_CONFIRM;
        let flags = self.flags & KNOWN;
        match &mut self.body {
            Body::Whole(data) => {
                match self
                    .socket
                    .send(self.to.as_ref(), data, &self.control, flags)
                {
                    Err(libc::EAGAIN) => None,
                    result => Some(result),
                }
            }
            Body::Stream { parts, sent } => {
                let left = parts.len() - *sent;
                let data = parts.copy_in(call.pid, *sent, left.min(CHUNK));
                let moved = data
                    .and_then(|data| call.check().map(|()| data))
                    .and_then(|data| self.socket.send(None, &data, &self.control, flags));
                match moved {
                    Ok(n) => {
                        *sent += n;
                        self.control = Control::default();
                        (*sent == parts.len()).then_some(Ok(*sent))
                    }
                    Err(libc::EAGAIN) => None,
                    Err(errno) => Some(self.so_far(errno)),
                }
            }
        }
    }

    /// The result if nothing more is sent, because of `errno`.
    fn so_far(&self, errno: i32) -> Result<usize, i32> {
        match self.body {
            Body::Stream { sent, .. } if sent > 0 => Ok(sent),
            _ => Err(errno),
        }
    }
}

/// Where one received message goes.
struct Slot {
    parts: Parts,
    name: u64,
    room: i32,
    /// The `struct msghdr` to fill in.
    header: Option<u64>,
    /// Where `recvfrom` wants the length of the address.
    len_at: Option<u64>,
}

struct Incoming {
    socket: Socket,
    flags: i32,
    many: bool,
    slots: Vec<Slot>,
}

impl Incoming {
    fn take(&self, call: &Call) -> Result<usize, i32> {
        for (at, slot) in self.slots.iter().enumerate() {
            match self.take_one(call, slot) {
                Ok(n) if !self.many => return Ok(n),
                Ok(n) => {
                    let header = slot.header.unwrap_or_default();
                    let at = header + remote::MSGHDR as u64;
                    remote::write(call.pid, at, &(n as u32).to_ne_bytes())?;
                }
                Err(errno) if at == 0 => return Err(errno),
                Err(_) => return Ok(at),
            }
        }
        Ok(self.slots.len())
    }

    fn take_one(&self, call: &Call, slot: &Slot) -> Result<usize, i32> {
        let flags = self.flags & (libc::MSG_PEEK | libc::MSG_TRUNC);
        let got = self.socket.receive(slot.parts.len().min(65_535), flags)?;
        slot.parts.copy_out(call.pid, &got.data)?;
        let names = call.own.names.as_ref();
        let v6 = self.socket.v6;
        let server = names.and_then(|names| {
            let mut all = names.udp.iter();
            let at = all.position(|at| got.from == Place::from(*at).raw(v6))?;
            // Another thread may have asked it while this one waited.
            lock(&call.own.redirected)
                .map
                .get(&self.socket.cookie)?
                .servers[at]
        });
        let from = server.map_or(got.from, |server| server.raw(v6));
        let (pid, name) = (call.pid, from.bytes());
        if slot.name != 0 {
            let room = usize::try_from(slot.room).map_err(|_| libc::EINVAL)?;
            remote::write(pid, slot.name, &name[..name.len().min(room)])?;
            if let Some(at) = slot.len_at {
                remote::write(pid, at, &(name.len() as i32).to_ne_bytes())?;
            }
        }
        if let Some(header) = slot.header {
            let len = if slot.name == 0 { 0 } else { name.len() as i32 };
            remote::write(pid, header + 8, &len.to_ne_bytes())?;
            remote::write(pid, header + 40, &0u64.to_ne_bytes())?;
            remote::write(pid, header + 48, &got.flags.to_ne_bytes())?;
        }
        Ok(got.result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place(at: &str) -> Place {
        Place::from(at.parse::<std::net::SocketAddr>().unwrap())
    }

    #[test]
    fn a_datagram_flow_is_recorded_once() {
        let (mut flows, now) = (Flows::default(), Instant::now());
        let to = place("192.0.2.1:443");
        assert!(flows.allow(1, &to));
        assert!(!flows.allow(1, &to));
        // Another socket is another flow, and so is another port.
        assert!(flows.allow(2, &to));
        assert!(flows.allow(1, &place("192.0.2.1:444")));
        // The record could not be written.
        flows.forget(1, &to);
        assert!(flows.allow(1, &to));
        // The grant ran out, and came back.
        assert_eq!(flows.deny(1, &to, now), Some(true));
        assert_eq!(flows.deny(1, &to, now), Some(false));
        assert!(flows.allow(1, &to));
        assert_eq!(flows.deny(1, &to, now), Some(true));
    }

    #[test]
    fn refused_datagrams_cannot_flood_the_log() {
        let (mut flows, now) = (Flows::default(), Instant::now());
        let to = |port: u32| place(&format!("192.0.2.1:{port}"));
        for port in 1..=DENIALS_PER_SECOND {
            assert_eq!(flows.deny(1, &to(port), now), Some(true));
        }
        assert_eq!(flows.deny(1, &to(1000), now), None);
        let later = now + Duration::from_secs(2);
        assert_eq!(flows.deny(1, &to(1000), later), Some(true));
        assert_eq!(flows.deny(1, &to(1000), later + REPEATED), Some(true));
    }

    #[test]
    fn the_oldest_entry_is_forgotten() {
        let mut recent = Recent::default();
        for key in 0..=REMEMBERED {
            assert_eq!(recent.insert(key, ()), None);
        }
        assert_eq!(recent.map.len(), REMEMBERED);
        assert!(!recent.map.contains_key(&0));
        assert!(recent.map.contains_key(&REMEMBERED));
    }

    #[test]
    fn what_is_still_used_is_kept() {
        let mut recent = Recent::default();
        for key in 0..REMEMBERED {
            recent.make_room(|_, _| unreachable!());
            recent.insert(key, ());
        }
        for key in REMEMBERED..3 * REMEMBERED {
            recent.make_room(|key, ()| *key == 0);
            recent.insert(key, ());
        }
        assert_eq!(recent.map.len(), REMEMBERED);
        assert!(recent.map.contains_key(&0));
        assert!(!recent.map.contains_key(&1));
        // There is a limit even if all are used.
        recent.make_room(|_, ()| true);
        recent.insert(3 * REMEMBERED, ());
        assert_eq!(recent.map.len(), REMEMBERED);
        assert_eq!(recent.order.len(), REMEMBERED);
    }
}

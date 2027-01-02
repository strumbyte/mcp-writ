//! A process under the supervisor, without the rest of the sandbox. The
//! process is this test binary again, which does what `SCENARIO` names.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::*;
use crate::audit_log::AuditLogger;
use crate::policy::{EgressProto, EgressRule};

const SCENARIO: &str = "MCP_WRIT_TEST_DESTINATIONS";
const PORTS: &str = "MCP_WRIT_TEST_DESTINATIONS_PORTS";

fn rule(allow: bool, dest: EgressDest, port: Option<u16>, proto: EgressProto) -> EgressRule {
    EgressRule {
        allow,
        dest,
        port,
        proto,
    }
}

fn policy(rules: Vec<EgressRule>) -> Policy {
    let mut policy = Policy::default();
    let outbound = &mut policy.network.outbound;
    outbound.deny_all_others = true;
    outbound.egress_rules = rules;
    policy.syscalls.allowed.push("execve".to_string());
    policy.sandbox.require_lifetime_boundary = false;
    policy
}

fn local(port: u16, proto: EgressProto) -> EgressRule {
    let here = EgressDest::Cidr("127.0.0.0/8".to_string());
    rule(true, here, Some(port), proto)
}

/// What a scenario left behind.
struct Outcome {
    audit: String,
    session: DestinationSession,
}

/// A machine without what the supervisor needs, unless tests have to run.
fn skipped() -> bool {
    let why = unavailable();
    if let Some(why) = &why {
        crate::testutil::skip_unless_required(why);
    }
    why.is_some()
}

struct Log {
    audit: AuditLogger,
    path: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

impl Log {
    fn new() -> Self {
        let dir = crate::testutil::real_tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        Self {
            audit: AuditLogger::to_file(&path).unwrap(),
            path,
            _dir: dir,
        }
    }
}

/// A scenario that runs. It ends with its owner.
struct Started {
    child: tokio::process::Child,
    runtime: DestinationsRuntime,
}

fn begin(
    scenario: &str,
    policy: &Policy,
    upstream: Option<SocketAddr>,
    ports: &[u16],
    log: &Log,
) -> Started {
    let route = Route::new(policy, upstream);
    let mut bits = crate::warden::linux_spawn::prepare_linux_child_sandbox(policy).unwrap();
    let ctx = EgressLaunchCtx {
        launch_id: uuid::Uuid::now_v7(),
        upstream: None,
        audit: log.audit.clone(),
        policy_ctx: None,
    };
    let start = starter(policy, &route, ctx);
    let pull = crate::warden::unotify::handoff::enable_pulled(&mut bits, route.filter(), start);
    let pull = pull.unwrap();
    let filter = bits.unotify.take().unwrap();
    // nosemgrep: rust.lang.security.current-exe.current-exe
    let mut command = Command::new(std::env::current_exe().unwrap());
    let ports: Vec<String> = ports.iter().map(u16::to_string).collect();
    command
        .args(["warden::destinations::tests::scenario", "--exact"])
        .args(["--nocapture", "--test-threads=1"])
        .env(SCENARIO, scenario)
        .env(PORTS, ports.join(","))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Safety: system calls only.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            filter.apply()
        });
    }
    let mut command = tokio::process::Command::from(command);
    let child = command.kill_on_drop(true).spawn().unwrap();
    drop(command);
    Started {
        child,
        runtime: pull.finish().unwrap(),
    }
}

/// Runs `scenario` with these rules, and with a name server that asks
/// `upstream`. It has to end well.
async fn run(
    scenario: &str,
    policy: &Policy,
    upstream: Option<SocketAddr>,
    ports: &[u16],
) -> Outcome {
    let log = Log::new();
    let Started { child, mut runtime } = begin(scenario, policy, upstream, ports, &log);
    let output = tokio::time::timeout(Duration::from_secs(60), child.wait_with_output()).await;
    let output = output.expect("the process hangs").unwrap();
    let said = [&output.stdout[..], &output.stderr[..]].concat();
    let said = String::from_utf8_lossy(&said).into_owned();
    assert!(
        output.status.success(),
        "{said}\n{}",
        std::fs::read_to_string(&log.path).unwrap()
    );
    assert!(said.contains("1 passed"), "{said}");

    // Nobody is left to supervise, which is no loss.
    let ended = runtime.state.wait_for(|state| *state != State::Running);
    let ended = tokio::time::timeout(Duration::from_secs(10), ended).await;
    assert_eq!(*ended.unwrap().unwrap(), State::Finished);
    assert!(!runtime.has_failed());
    runtime.stop().await;
    let session = runtime.session();
    drop(runtime);
    let _ = log.audit.shutdown().await;
    let audit = std::fs::read_to_string(&log.path).unwrap();
    Outcome { audit, session }
}

/// Runs in the supervised process.
#[test]
fn scenario() {
    let Ok(name) = std::env::var(SCENARIO) else {
        return;
    };
    let ports = std::env::var(PORTS).unwrap();
    let ports: Vec<u16> = ports.split(',').map(|p| p.parse().unwrap()).collect();
    match name.as_str() {
        "tcp" => tcp(&ports),
        "udp" => udp(&ports),
        "messages" => messages(&ports),
        "names" => names(&ports),
        "threads" => threads(&ports),
        "pairs" => pairs(),
        "streams" => streams(&ports),
        "denied name" => denied_name(&ports),
        "many sockets" => many_sockets(&ports),
        "held" => held(&ports),
        other => panic!("no scenario {other}"),
    }
}

fn errno<T>(result: io::Result<T>) -> i32 {
    result.map_or_else(|e| e.raw_os_error().unwrap_or(-1), |_| 0)
}

fn at(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// The ports: an echo, one that is not allowed, one where nobody listens, one
/// that only accepts.
fn tcp(ports: &[u16]) {
    let mut stream = TcpStream::connect(at(ports[0])).unwrap();
    assert_eq!(stream.peer_addr().unwrap(), at(ports[0]));
    stream.write_all(b"hello").unwrap();
    let mut said = [0; 5];
    stream.read_exact(&mut said).unwrap();
    assert_eq!(&said, b"hello");
    // Connected already.
    let raw = stream.as_raw_fd();
    let again = connect(raw, &at(ports[0]));
    assert_eq!(again, libc::EISCONN);

    assert_eq!(errno(TcpStream::connect(at(ports[1]))), libc::EACCES);
    assert_eq!(errno(TcpStream::connect(at(ports[2]))), libc::ECONNREFUSED);
    let mapped = format!("[::ffff:127.0.0.1]:{}", ports[1]);
    let mapped = errno(TcpStream::connect(&*mapped));
    // Not every machine has IPv6.
    assert!(
        matches!(mapped, libc::EACCES | libc::EAFNOSUPPORT),
        "{mapped}"
    );
    let limit = Duration::from_secs(5);
    TcpStream::connect_timeout(&at(ports[0]), limit).unwrap();

    // More than the buffers of both sides hold.
    let data = vec![7u8; 8 * 1024 * 1024];
    let mut echo = TcpStream::connect(at(ports[0])).unwrap();
    let mut back = echo.try_clone().unwrap();
    let reader = std::thread::spawn(move || {
        let mut all = vec![0u8; 8 * 1024 * 1024];
        back.read_exact(&mut all).unwrap();
        all
    });
    let halves = data.split_at(data.len() / 2);
    let sent = send_message(echo.as_raw_fd(), None, &[halves.0, halves.1], 0);
    assert_eq!(sent, Ok(data.len()));
    assert!(reader.join().unwrap() == data);
    echo.flush().unwrap();

    // Nobody reads: what fits is sent, and then there is an error.
    let full = TcpStream::connect(at(ports[3])).unwrap();
    full.set_nonblocking(true).unwrap();
    let sent = send_message(full.as_raw_fd(), None, &[&data], 0).unwrap();
    assert!(sent > 0 && sent < data.len(), "{sent}");
    while send_message(full.as_raw_fd(), None, &[&data], 0).is_ok() {}
    let sent = send_message(full.as_raw_fd(), None, &[&data], 0);
    assert_eq!(sent, Err(libc::EAGAIN));
    full.set_nonblocking(false).unwrap();
    full.set_write_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let before = Instant::now();
    let sent = send_message(full.as_raw_fd(), None, &[&data], 0);
    assert_eq!(sent, Err(libc::EAGAIN));
    assert!(before.elapsed() >= Duration::from_millis(200));
}

/// The ports: an echo, and one that is not allowed.
fn udp(ports: &[u16]) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut said = [0; 16];
    for _ in 0..3 {
        assert_eq!(socket.send_to(b"one", at(ports[0])).unwrap(), 3);
        assert_eq!(socket.recv_from(&mut said).unwrap(), (3, at(ports[0])));
    }
    assert_eq!(errno(socket.send_to(b"one", at(ports[1]))), libc::EACCES);
    assert_eq!(errno(socket.connect(at(ports[1]))), libc::EACCES);
    // Without an address, the kernel takes this machine.
    let nowhere = SocketAddr::from(([0, 0, 0, 0], ports[1]));
    assert_eq!(errno(socket.send_to(b"one", nowhere)), libc::EACCES);
    // `connect` is judged, and what follows goes there.
    socket.connect(at(ports[0])).unwrap();
    assert_eq!(socket.send(b"two").unwrap(), 3);
    assert_eq!(socket.recv(&mut said).unwrap(), 3);
    assert_eq!(errno(socket.send_to(b"one", at(ports[1]))), libc::EACCES);
    // AF_UNSPEC undoes it.
    let none = [0u8; 16];
    // Safety: the address is live for the call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let rc = unsafe { libc::connect(socket.as_raw_fd(), none.as_ptr().cast(), 16) };
    assert_eq!(rc, 0);
    assert_eq!(errno(socket.send(b"two")), libc::EDESTADDRREQ);
    let long = vec![0u8; 70_000];
    assert_eq!(errno(socket.send_to(&long, at(ports[0]))), libc::EMSGSIZE);
}

/// `sendmsg` and `sendmmsg`, which can name a destination for each message.
fn messages(ports: &[u16]) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let fd = socket.as_raw_fd();
    let mut said = [0; 16];
    let parts: [&[u8]; 3] = [b"o", b"", b"ne"];
    assert_eq!(send_message(fd, Some(at(ports[0])), &parts, 0), Ok(3));
    assert_eq!(socket.recv_from(&mut said).unwrap(), (3, at(ports[0])));
    assert_eq!(&said[..3], b"one");
    let refused = send_message(fd, Some(at(ports[1])), &parts, 0);
    assert_eq!(refused, Err(libc::EACCES));

    // The third is refused, so two are sent and the fourth is not tried.
    let to = [ports[0], ports[0], ports[1], ports[0]].map(|port| raw(&at(port)));
    let data = *b"abcd";
    let mut iov: Vec<libc::iovec> = (0..4)
        .map(|n| libc::iovec {
            iov_base: (&raw const data[n]).cast_mut().cast(),
            iov_len: 1,
        })
        .collect();
    let mut all: Vec<libc::mmsghdr> = (0..4)
        .map(|n| {
            let mut message = header(Some(&to[n]), &mut iov[n..=n]);
            message.msg_flags = -1;
            libc::mmsghdr {
                msg_hdr: message,
                msg_len: 99,
            }
        })
        .collect();
    // Safety: everything the messages name is live for the call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sent = unsafe { libc::sendmmsg(fd, all.as_mut_ptr(), 4, 0) };
    assert_eq!(sent, 2);
    assert_eq!(all[1].msg_len, 1);
    assert_eq!(all[2].msg_len, 99);
    for expected in [b"a", b"b"] {
        assert_eq!(socket.recv(&mut said).unwrap(), 1);
        assert_eq!(&said[..1], expected);
    }
    // Safety: as above.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sent = unsafe { libc::sendmmsg(fd, all[2..].as_mut_ptr(), 2, 0) };
    assert_eq!(sent, -1);
    let e = io::Error::last_os_error();
    assert_eq!(e.raw_os_error(), Some(libc::EACCES));
}

/// Several messages at once on a connection. What the first call does not
/// send is sent by a second one, as a program would do it.
fn streams(ports: &[u16]) {
    let stream = TcpStream::connect(at(ports[0])).unwrap();
    let data: Vec<u8> = (0..3_000_000u32).map(|n| (n / 7) as u8).collect();
    let mut back = stream.try_clone().unwrap();
    let expected = data.clone();
    let reader = std::thread::spawn(move || {
        let mut all = vec![0u8; expected.len()];
        back.read_exact(&mut all).unwrap();
        assert!(all == expected, "the data arrived otherwise");
    });
    // The second is more than is moved at once.
    let parts = [&data[..5], &data[5..2_000_000], &data[2_000_000..]];
    let mut iov = parts.map(|part| libc::iovec {
        iov_base: part.as_ptr().cast_mut().cast(),
        iov_len: part.len(),
    });
    let [one, two, three] = &mut iov;
    let mut all = [one, two, three].map(|iov| libc::mmsghdr {
        msg_hdr: header(None, std::slice::from_mut(iov)),
        msg_len: 0,
    });
    let mut sent = 0;
    while sent < all.len() {
        let (rest, count) = (&mut all[sent..], parts.len() - sent);
        // Safety: everything the messages name is live for the call.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let n = unsafe { libc::sendmmsg(stream.as_raw_fd(), rest.as_mut_ptr(), count as _, 0) };
        assert!(n > 0, "{}", io::Error::last_os_error());
        sent += n as usize;
    }
    let lengths = all.map(|message| message.msg_len as usize);
    assert_eq!(lengths, parts.map(<[u8]>::len));
    reader.join().unwrap();
}

/// Every name but one, and two servers that one socket asks.
fn denied_name(_: &[u16]) {
    let server = |last| SocketAddr::from(([192, 0, 2, last], dns::PORT));
    assert_eq!(ask(server(53), "allowed.test"), [192, 0, 2, 7]);
    assert!(ask(server(53), "denied.test").is_empty());
    assert!(ask_tcp(server(53), "denied.test").is_empty());

    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let servers = [server(53), server(54)];
    for (id, server) in servers.iter().enumerate() {
        let mut question = query("allowed.test");
        question[1] = id as u8;
        socket.send_to(&question, server).unwrap();
    }
    for _ in servers {
        let mut answer = [0; 512];
        let (_, from) = socket.recv_from(&mut answer).unwrap();
        assert_eq!(from, servers[usize::from(answer[1])]);
    }

    // A server that is asked while another thread waits already.
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let question = query("allowed.test");
    socket.send_to(&question, servers[0]).unwrap();
    let (_, from) = socket.recv_from(&mut [0; 512]).unwrap();
    assert_eq!(from, servers[0]);
    std::thread::scope(|scope| {
        let waits = scope.spawn(|| socket.recv_from(&mut [0; 512]).unwrap().1);
        std::thread::sleep(Duration::from_millis(200));
        socket.send_to(&question, servers[1]).unwrap();
        assert_eq!(waits.join().unwrap(), servers[1]);
    });
}

/// A socket that stays open while many others ask. The thread that connected
/// it does not stay.
fn many_sockets(_: &[u16]) {
    let server = SocketAddr::from(([192, 0, 2, 53], dns::PORT));
    let connected = move || {
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        socket.connect(server).unwrap();
        socket
    };
    let socket = std::thread::spawn(connected).join().unwrap();
    for _ in 0..1100 {
        connected();
    }
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    socket.send(&query("allowed.test")).unwrap();
    let (_, from) = socket.recv_from(&mut [0; 512]).unwrap();
    assert_eq!(from, server);
}

/// The audit log takes nothing, and then it is over.
fn held(ports: &[u16]) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    assert_eq!(errno(socket.send_to(b"one", at(ports[0]))), libc::EACCES);
}

/// The port is the one of a name server that the process may not use.
fn names(ports: &[u16]) {
    let servers = [at(dns::PORT), SocketAddr::from(([192, 0, 2, 53], 53))];
    for server in servers {
        assert_eq!(ask(server, "allowed.test"), [192, 0, 2, 7]);
        assert_eq!(ask_tcp(server, "allowed.test"), [192, 0, 2, 7]);
        assert!(ask(server, "other.test").is_empty());
    }
    // What the C library makes of it.
    let found: Vec<_> = ("allowed.test", 443).to_socket_addrs().unwrap().collect();
    assert_eq!(found, [SocketAddr::from(([192, 0, 2, 7], 443))]);
    assert!(("other.test", 443).to_socket_addrs().is_err());

    // The answer opened the address, at the port of the rule.
    let go = |to: &str| {
        let limit = Duration::from_millis(50);
        errno(TcpStream::connect_timeout(&to.parse().unwrap(), limit))
    };
    assert_ne!(go("192.0.2.7:443"), libc::EACCES);
    assert_eq!(go("192.0.2.7:80"), libc::EACCES);
    assert_eq!(go("192.0.2.8:443"), libc::EACCES);
    assert_eq!(errno(TcpStream::connect(at(ports[0]))), libc::EACCES);

    // A receive that waits, on a socket that asked before, ends with a signal
    // or a timeout like any other.
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.send_to(&query("allowed.test"), servers[1]).unwrap();
    let mut said = [0; 512];
    let (_, from) = socket.recv_from(&mut said).unwrap();
    assert_eq!(from, servers[1]);
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    assert_eq!(errno(socket.recv_from(&mut said)), libc::EAGAIN);
}

/// Many calls at once, of which some wait.
fn threads(ports: &[u16]) {
    let port = ports[0];
    let all: Vec<_> = (0..16)
        .map(|_| {
            std::thread::spawn(move || {
                for _ in 0..8 {
                    let mut stream = TcpStream::connect(at(port)).unwrap();
                    stream.write_all(b"x").unwrap();
                    stream.read_exact(&mut [0]).unwrap();
                }
            })
        })
        .collect();
    for thread in all {
        thread.join().unwrap();
    }
}

/// Messages between two sockets of the process, with a descriptor.
fn pairs() {
    let mut pair = [0; 2];
    let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    // Safety: `pair` is live for the call, and its descriptors are owned.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let [one, other] = unsafe {
        assert_eq!(
            libc::socketpair(libc::AF_UNIX, kind, 0, pair.as_mut_ptr()),
            0
        );
        pair.map(|fd| OwnedFd::from_raw_fd(fd))
    };
    let (mut read, mut write) = io::pipe().unwrap();
    crate::warden::unotify::handoff::send_listener(one.as_raw_fd(), write.as_raw_fd()).unwrap();
    write.write_all(b"1").unwrap();
    drop(write);
    let mut data = 0u8;
    let mut iov = [libc::iovec {
        iov_base: (&raw mut data).cast(),
        iov_len: 1,
    }];
    let mut control = [0u64; 8];
    let mut message = header(None, &mut iov);
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = size_of_val(&control) as _;
    // Safety: everything the message names is live for the call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let got = unsafe {
        assert_eq!(libc::recvmsg(other.as_raw_fd(), &mut message, 0), 1);
        let header = libc::CMSG_FIRSTHDR(&message);
        assert_eq!((*header).cmsg_type, libc::SCM_RIGHTS);
        OwnedFd::from_raw_fd(libc::CMSG_DATA(header).cast::<i32>().read_unaligned())
    };
    std::fs::File::from(got).write_all(b"2").unwrap();
    let mut said = String::new();
    read.read_to_string(&mut said).unwrap();
    assert_eq!(said, "12");

    // With nobody at the other end.
    drop(other);
    let sent = send_message(one.as_raw_fd(), None, &[b"x"], libc::MSG_NOSIGNAL);
    assert_eq!(sent, Err(libc::EPIPE));
}

fn raw(to: &SocketAddr) -> libc::sockaddr_in {
    let SocketAddr::V4(to) = to else {
        panic!("not an IPv4 address");
    };
    // Safety: all zeroes is a valid address.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let mut raw: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    raw.sin_family = libc::AF_INET as _;
    raw.sin_port = to.port().to_be();
    raw.sin_addr.s_addr = u32::from_ne_bytes(to.ip().octets());
    raw
}

fn connect(fd: i32, to: &SocketAddr) -> i32 {
    let to = raw(to);
    // Safety: the address is live for the call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let rc = unsafe { libc::connect(fd, (&raw const to).cast(), size_of_val(&to) as _) };
    if rc == 0 {
        0
    } else {
        errno::<()>(Err(io::Error::last_os_error()))
    }
}

fn header(to: Option<&libc::sockaddr_in>, iov: &mut [libc::iovec]) -> libc::msghdr {
    // Safety: all zeroes is an empty message.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    if let Some(to) = to {
        message.msg_name = std::ptr::from_ref(to).cast_mut().cast();
        message.msg_namelen = size_of_val(to) as _;
    }
    message.msg_iov = iov.as_mut_ptr();
    message.msg_iovlen = iov.len() as _;
    message
}

fn send_message(
    fd: i32,
    to: Option<SocketAddr>,
    parts: &[&[u8]],
    flags: i32,
) -> Result<usize, i32> {
    let to = to.as_ref().map(raw);
    let mut iov: Vec<_> = parts
        .iter()
        .map(|part| libc::iovec {
            iov_base: part.as_ptr().cast_mut().cast(),
            iov_len: part.len(),
        })
        .collect();
    let message = header(to.as_ref(), &mut iov);
    // Safety: everything the message names is live for the call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sent = unsafe { libc::sendmsg(fd, &message, flags) };
    usize::try_from(sent).map_err(|_| errno::<()>(Err(io::Error::last_os_error())))
}

/// A question for the IPv4 address of `name`.
fn query(name: &str) -> Vec<u8> {
    let mut out = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend(label.as_bytes());
    }
    out.extend([0, 0, 1, 0, 1]);
    out
}

/// The address at the end of an answer, or nothing for an error.
fn address(answer: &[u8]) -> Vec<u8> {
    assert_eq!(answer[..2], [0x12, 0x34]);
    match answer[3] & 0xf {
        0 => answer[answer.len() - 4..].to_vec(),
        _ => Vec::new(),
    }
}

fn ask(server: SocketAddr, name: &str) -> Vec<u8> {
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    socket.connect(server).unwrap();
    socket.send(&query(name)).unwrap();
    let mut answer = [0; 512];
    let (len, from) = socket.recv_from(&mut answer).unwrap();
    assert_eq!(from, server);
    address(&answer[..len])
}

fn ask_tcp(server: SocketAddr, name: &str) -> Vec<u8> {
    let mut stream = TcpStream::connect(server).unwrap();
    let query = query(name);
    stream
        .write_all(&(query.len() as u16).to_be_bytes())
        .unwrap();
    stream.write_all(&query).unwrap();
    let mut len = [0; 2];
    stream.read_exact(&mut len).unwrap();
    let mut answer = vec![0; u16::from_be_bytes(len).into()];
    stream.read_exact(&mut answer).unwrap();
    address(&answer)
}

fn tcp_echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            std::thread::spawn(move || {
                let mut back = stream.try_clone().unwrap();
                io::copy(&mut stream, &mut back)
            });
        }
    });
    port
}

fn udp_echo() -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut data = [0; 2048];
        loop {
            let (len, from) = socket.recv_from(&mut data).unwrap();
            socket.send_to(&data[..len], from).unwrap();
        }
    });
    port
}

/// Answers every question for an IPv4 address with 192.0.2.7.
fn upstream() -> SocketAddr {
    let (socket, listener) = loop {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        if let Ok(socket) = UdpSocket::bind(listener.local_addr().unwrap()) {
            break (socket, listener);
        }
    };
    let at = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut data = [0; 2048];
        loop {
            let (len, from) = socket.recv_from(&mut data).unwrap();
            socket.send_to(&answer(&data[..len]), from).unwrap();
        }
    });
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut len = [0; 2];
            stream.read_exact(&mut len).unwrap();
            let mut query = vec![0; u16::from_be_bytes(len).into()];
            stream.read_exact(&mut query).unwrap();
            let answer = answer(&query);
            let len = (answer.len() as u16).to_be_bytes();
            stream.write_all(&[&len[..], &answer].concat()).unwrap();
        }
    });
    at
}

fn answer(query: &[u8]) -> Vec<u8> {
    // One question, and no additional record.
    let end = 12 + query[12..].iter().position(|b| *b == 0).unwrap() + 5;
    let mut answer = query[..end].to_vec();
    answer[2..4].copy_from_slice(&[0x81, 0x80]);
    answer[6..12].copy_from_slice(&[0; 6]);
    if query[end - 4..end] == [0, 1, 0, 1] {
        answer[7] = 1;
        answer.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
    }
    answer
}

/// A port that nobody uses, or that is not allowed.
fn unused() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_sent_twice() {
    if skipped() {
        return;
    }
    let ports = [tcp_echo()];
    let policy = policy(vec![local(ports[0], EgressProto::Tcp)]);
    run("streams", &policy, None, &ports).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_denied_name_is_not_answered_beside_every_other() {
    if skipped() {
        return;
    }
    let host = |name: &str| EgressDest::Host(name.to_string());
    let mut policy = policy(vec![
        rule(true, host("*"), Some(443), EgressProto::Tcp),
        rule(false, host("denied.test"), None, EgressProto::Any),
    ]);
    policy.network.outbound.denied_hosts = vec!["denied.test".to_string()];
    let out = run("denied name", &policy, Some(upstream()), &[1]).await;
    assert!(out.audit.contains("name=denied.test"), "{}", out.audit);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_socket_in_use_is_not_forgotten() {
    if skipped() {
        return;
    }
    let host = EgressDest::Host("allowed.test".to_string());
    let policy = policy(vec![rule(true, host, Some(443), EgressProto::Tcp)]);
    run("many sockets", &policy, Some(upstream()), &[1]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_log_that_takes_nothing_does_not_hold_up_the_end() {
    if skipped() {
        return;
    }
    let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
    let ports = [echo.local_addr().unwrap().port()];
    let policy = policy(vec![local(ports[0], EgressProto::Udp)]);
    let log = Log::new();
    let hold = log.audit.hold();
    let mut started = begin("held", &policy, None, &ports, &log);
    let waits = async {
        while started.runtime.session().stats.udp_flows == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let waits = tokio::time::timeout(Duration::from_secs(30), waits).await;
    waits.expect("the process does not send");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let stopped = tokio::time::timeout(Duration::from_secs(10), started.runtime.stop()).await;
    stopped.expect("it does not end");
    drop(hold);
    let output = tokio::time::timeout(Duration::from_secs(30), started.child.wait_with_output());
    let output = output.await.expect("the process hangs").unwrap();
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{said}");
    echo.set_nonblocking(true).unwrap();
    assert_eq!(errno(echo.recv_from(&mut [0; 8])), libc::EAGAIN);
}

/// The process would run without anybody to answer its calls.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_does_not_start_without_its_supervisor() {
    if skipped() {
        return;
    }
    let policy = policy(Vec::new());
    let mut bits = crate::warden::linux_spawn::prepare_linux_child_sandbox(&policy).unwrap();
    let program = filter::program(false);
    let pull = crate::warden::unotify::handoff::enable_pulled(&mut bits, program, |_| {
        Err::<(), _>(io::Error::other("expected in this test"))
    });
    let pull = pull.unwrap();
    let apply = bits.unotify.take().unwrap();
    let dir = crate::testutil::real_tempdir().unwrap();
    let mark = dir.path().join("ran");
    let mut command = Command::new("touch");
    command.arg(&mark);
    // Safety: system calls only.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            apply.apply()
        });
    }
    assert!(command.spawn().is_err());
    assert_eq!(
        pull.finish().unwrap_err().to_string(),
        "expected in this test"
    );
    assert!(!mark.exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_goes_only_where_it_may() {
    if skipped() {
        return;
    }
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let ports = [
        tcp_echo(),
        tcp_echo(),
        unused(),
        silent.local_addr().unwrap().port(),
    ];
    let rules = [0, 2, 3].map(|n| local(ports[n], EgressProto::Tcp));
    let out = run("tcp", &policy(rules.to_vec()), None, &ports).await;
    assert!(out.session.stats.tcp_denied > 0);
    assert!(!out.session.supervisor_lost);
    assert!(
        out.audit.contains("sandbox.network_allowed"),
        "{}",
        out.audit
    );
    assert!(
        out.audit.contains("sandbox.network_denied"),
        "{}",
        out.audit
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn every_datagram_is_judged() {
    if skipped() {
        return;
    }
    let ports = [udp_echo(), udp_echo()];
    let policy = policy(vec![local(ports[0], EgressProto::Udp)]);
    let (one, other) = tokio::join!(
        run("udp", &policy, None, &ports),
        run("messages", &policy, None, &ports),
    );
    // One record each for a destination, however often it is used.
    for (out, denied) in [(one, 4), (other, 3)] {
        let stats = out.session.stats;
        assert_eq!((stats.udp_flows, stats.udp_denied), (1, denied));
        let records = |kind: &str| out.audit.matches(kind).count();
        assert_eq!(records("sandbox.network_allowed"), 1, "{}", out.audit);
        assert_eq!(records("sandbox.network_denied"), 1, "{}", out.audit);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_name_opens_its_address_for_this_process_only() {
    if skipped() {
        return;
    }
    let name = EgressDest::Host("allowed.test".to_string());
    let here = EgressDest::Cidr("127.0.0.0/8".to_string());
    let rules = vec![
        rule(true, name, Some(443), EgressProto::Tcp),
        rule(true, here, None, EgressProto::Tcp),
    ];
    let policy = policy(rules);
    // The name server of another process, which the rules would allow.
    let other = another_name_server(&policy);
    let out = run("names", &policy, Some(upstream()), &[other.tcp.port()]).await;
    assert!(out.session.stats.name_server_calls > 8, "{:?}", out.session);
    assert!(
        out.audit.contains("name-server-of-another-process"),
        "{}",
        out.audit
    );
}

fn another_name_server(policy: &Policy) -> dns::NameServer {
    let outbound = Arc::new(policy.network.outbound.clone());
    let grants = Arc::new(DynamicAllowList::new(1));
    let id = uuid::Uuid::now_v7();
    let core = QueryCore::new(
        GateConfig::default(),
        outbound,
        Vec::new(),
        grants,
        AuditLogger::to_tracing(),
        id,
        None,
    );
    dns::NameServer::start(core.unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn calls_do_not_hold_up_each_other() {
    if skipped() {
        return;
    }
    let ports = [tcp_echo()];
    let policy = policy(vec![local(ports[0], EgressProto::Tcp)]);
    let (many, pair) = tokio::join!(
        run("threads", &policy, None, &ports),
        run("pairs", &policy, None, &ports),
    );
    assert_eq!(many.session.stats.tcp_allowed, 16 * 8);
    assert_eq!(pair.session.stats, Default::default());
}

#[test]
fn what_cannot_be_kept_is_refused() {
    let upstream = Some(at(5353));
    let said = |rules: Vec<EgressRule>, upstream| {
        let policy = policy(rules);
        violations(&policy, &Route::new(&policy, upstream))
    };
    let name = || {
        rule(
            true,
            EgressDest::Host("a.test".into()),
            None,
            EgressProto::Tcp,
        )
    };
    assert!(said(vec![name()], upstream).is_empty());
    assert!(said(vec![name()], None)[0].contains("name server"));
    let socket = rule(true, EgressDest::Unix("/s".into()), None, EgressProto::Any);
    assert!(said(vec![socket], upstream)[0].contains("Unix socket"));
    // Without a name there is no name server of its own.
    let port = || local(53, EgressProto::Udp);
    assert!(said(vec![port()], upstream).is_empty());
    assert!(said(vec![port(), name()], upstream)[0].contains("port 53"));
    // A denied name needs one only if the process could ask for it.
    let any = |port| rule(true, EgressDest::Host("*".into()), port, EgressProto::Any);
    let denied = || EgressRule {
        allow: false,
        ..name()
    };
    assert!(said(vec![any(None), denied()], upstream).is_empty());
    assert!(said(vec![any(None), denied()], None)[0].contains("name server"));
    assert!(said(vec![any(Some(443)), denied()], None).is_empty());

    let mut ring = policy(vec![name()]);
    ring.syscalls.allowed.push("io_uring_enter".to_string());
    let found = violations(&ring, &Route::new(&ring, upstream));
    assert!(found[0].contains("io_uring_enter"), "{found:?}");
}

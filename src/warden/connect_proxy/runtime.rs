//! The proxy of one process that `run` starts: it is made before the
//! process, and judges only by the rules of that process.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::{Notify, watch};
use tokio::task::AbortHandle;

use super::{
    ConnectProxy, ConnectProxyConfig, PROXY_ENV_VARS, PROXY_USER, ProxyEndpoint, ProxyStats,
    expected_auth, new_proxy_token,
};
use crate::dnsgate::DynamicAllowList;
use crate::error::{SandboxStage, WardenError};
use crate::execution::{ConnectProxySession, ConnectProxyStats};
use crate::policy::Policy;
use crate::warden::{EgressLaunchCtx, FlowGate, IpLayerEvaluator};

/// Ends with its owner.
pub(crate) struct ConnectProxyRuntime {
    task: AbortHandle,
    stop: Arc<Notify>,
    /// Closed when the proxy is gone, for whatever reason.
    ended: watch::Receiver<()>,
    stopped: bool,
    lost: AtomicBool,
    stats: Arc<ProxyStats>,
    /// Loaded into the process, which needs its file for as long as it runs.
    #[cfg(target_os = "macos")]
    pub(crate) library: Option<crate::warden::macos_proxy::library::Library>,
}

/// Starts the proxy for a process that gets the rules of `policy`. Needs a
/// Tokio runtime.
pub(crate) fn start(
    policy: &Policy,
    ctx: EgressLaunchCtx,
) -> Result<(ProxyEndpoint, ConnectProxyRuntime), WardenError> {
    let failed = |what: &str, e: String| {
        WardenError::sandbox_setup(SandboxStage::Prepare, format!("CONNECT proxy: {what}: {e}"))
    };
    let outbound = &policy.network.outbound;
    let evaluator =
        IpLayerEvaluator::new_connect_proxy(outbound).map_err(|e| failed("network rules", e))?;
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .and_then(|listener| {
            listener.set_nonblocking(true)?;
            tokio::net::TcpListener::from_std(listener)
        })
        .map_err(|e| failed("cannot listen on 127.0.0.1", e.to_string()))?;
    let addr = listener
        .local_addr()
        .map_err(|e| failed("its address is unknown", e.to_string()))?;
    let endpoint = ProxyEndpoint {
        addr,
        token: new_proxy_token(), // nosemgrep: codacy.yaml.security.hard-coded-tokens
    };
    let grants = Arc::new(DynamicAllowList::new(
        crate::dnsgate::server::DEFAULT_MAX_GRANTS,
    ));
    let gate = FlowGate::new(
        evaluator,
        grants.clone(),
        ctx.audit,
        ctx.launch_id,
        ctx.policy_ctx,
    );
    let stats = Arc::new(ProxyStats::default());
    let proxy = Arc::new(ConnectProxy::new(ConnectProxyConfig {
        listener,
        expected_auth: expected_auth(&endpoint.token),
        gate,
        grants,
        outbound: Arc::new(outbound.clone()),
        stats: stats.clone(),
    }));
    let (running, ended) = watch::channel(());
    let stop = Arc::new(Notify::new());
    let asked = stop.clone();
    let task = tokio::spawn(async move {
        let _running = running;
        proxy.run_until(asked.notified()).await;
    });
    Ok((
        endpoint,
        ConnectProxyRuntime {
            task: task.abort_handle(),
            stop,
            ended,
            stopped: false,
            lost: AtomicBool::new(false),
            stats,
            #[cfg(target_os = "macos")]
            library: None,
        },
    ))
}

impl ConnectProxyRuntime {
    /// Returns when the proxy ends by itself. One that was stopped counts as
    /// running on: its process is being stopped too.
    pub(crate) fn ended(&self) -> impl Future<Output = ()> + Send + use<> {
        let mut ended = self.ended.clone();
        let stopped = self.stopped;
        async move {
            if stopped {
                std::future::pending::<()>().await;
            }
            while ended.changed().await.is_ok() {}
        }
    }

    pub(crate) fn has_ended(&self) -> bool {
        !self.stopped && self.ended.has_changed().is_err()
    }

    /// Its process outlived it.
    pub(crate) fn mark_lost(&self) {
        self.lost.store(true, Ordering::Relaxed);
    }

    pub(crate) fn is_lost(&self) -> bool {
        self.lost.load(Ordering::Relaxed)
    }

    /// Ends it as if it had failed.
    #[cfg(test)]
    pub(crate) fn fail(&self) {
        self.task.abort();
    }

    /// Nothing is judged, connected or passed on after this. Open connections
    /// are cut off, whatever their ends do.
    pub(crate) async fn stop(&mut self) {
        self.stopped = true;
        self.stop.notify_one();
        while self.ended.changed().await.is_ok() {}
    }

    pub(crate) fn session(&self) -> ConnectProxySession {
        let stats = &self.stats;
        let sum = |counters: &[&std::sync::atomic::AtomicU64]| {
            counters.iter().map(|c| c.load(Ordering::Relaxed)).sum()
        };
        ConnectProxySession {
            proxy_lost: self.is_lost(),
            stats: ConnectProxyStats {
                accepted: sum(&[&stats.accepted]),
                denied: sum(&[&stats.denied_name, &stats.denied_ip]),
                denied_protected: sum(&[&stats.denied_protected]),
                rejected_requests: sum(&[
                    &stats.denied_auth,
                    &stats.rejected_method,
                    &stats.rejected_head,
                ]),
                resolve_failed: sum(&[&stats.resolve_failed]),
                dial_failed: sum(&[&stats.dial_failed]),
                refused_by_limits: sum(&[
                    &stats.grant_refused,
                    &stats.denied_audit,
                    &stats.rejected_saturated,
                ]),
                bytes_to_workload: sum(&[&stats.bytes_to_workload]),
                bytes_from_workload: sum(&[&stats.bytes_from_workload]),
            },
        }
    }
}

impl Drop for ConnectProxyRuntime {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Tells the process where its proxy is, and to use it for everything.
pub(crate) fn apply_proxy_env(cmd: &mut tokio::process::Command, endpoint: &ProxyEndpoint) {
    let url = format!("http://{PROXY_USER}:{}@{}", endpoint.token, endpoint.addr);
    for key in PROXY_ENV_VARS {
        cmd.env(key, &url);
    }
    cmd.env_remove("no_proxy").env_remove("NO_PROXY");
}

/// The same for the process of a worker, also if it runs on Node.js. With
/// `direct_loopback` it is told to connect to this machine by itself, which the
/// proxy never does; the sandbox opens only the ports that the policy names.
pub(crate) fn apply_worker_proxy_env(
    cmd: &mut tokio::process::Command,
    endpoint: &ProxyEndpoint,
    direct_loopback: bool,
) {
    apply_proxy_env(cmd, endpoint);
    // Without it Node.js does not read the variables. `macos-proxy-run` leaves
    // it out: with no exception for this machine, Node.js would no longer
    // reach the local ports that it may use there.
    cmd.env("NODE_USE_ENV_PROXY", "1");
    if direct_loopback {
        for key in ["no_proxy", "NO_PROXY"] {
            cmd.env(key, "localhost,127.0.0.1,::1");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_log::AuditLogger;
    use crate::policy::{EgressDest, EgressProto, EgressRule};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    fn only_to(ip: IpAddr, port: u16) -> Policy {
        let mut policy = Policy::default();
        let outbound = &mut policy.network.outbound;
        outbound.deny_all_others = true;
        outbound.egress_rules = vec![EgressRule {
            allow: true,
            dest: EgressDest::Host(ip.to_string()),
            proto: EgressProto::Tcp,
            port: Some(port),
        }];
        policy
    }

    fn ctx(audit: &AuditLogger, worker: &str) -> EgressLaunchCtx {
        EgressLaunchCtx {
            launch_id: uuid::Uuid::now_v7(),
            upstream: None,
            audit: audit.for_worker(worker),
            policy_ctx: None,
        }
    }

    /// The proxy refuses loopback, so a destination needs another address of
    /// this machine. No packet is sent to find it.
    fn own_address() -> Option<IpAddr> {
        let probe = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        if probe.connect((Ipv4Addr::new(203, 0, 113, 1), 53)).is_err() {
            eprintln!("skipped: no route for an IPv4 address");
            return None;
        }
        Some(probe.local_addr().unwrap().ip())
    }

    /// The status line, and with it the byte the destination sent.
    async fn connect(to: &ProxyEndpoint, token: &str, dest: SocketAddr) -> String {
        let head = format!(
            "CONNECT {dest} HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n",
            expected_auth(token)
        );
        answer(to.addr, &head).await
    }

    async fn answer(proxy: SocketAddr, head: &str) -> String {
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        stream.write_all(head.as_bytes()).await.unwrap();
        let mut said = Vec::new();
        stream.read_to_end(&mut said).await.unwrap();
        let said = String::from_utf8(said).unwrap();
        let status = said.split(' ').nth(1).unwrap();
        format!("{status}{}", if said.ends_with('!') { "!" } else { "" })
    }

    /// Two processes with different rules: neither proxy serves the
    /// destination of the other, nor the other process.
    #[tokio::test]
    async fn each_proxy_serves_one_process_by_its_own_rules() {
        let Some(ip) = own_address() else {
            return;
        };
        let mut dests = Vec::new();
        for _ in 0..2 {
            let listener = TcpListener::bind((ip, 0)).await.unwrap();
            dests.push(listener.local_addr().unwrap());
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let _ = stream.write_all(b"!").await;
                }
            });
        }
        let dir = crate::testutil::real_tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = AuditLogger::to_file(&path).unwrap();
        let (first, mut b) = start(&only_to(ip, dests[0].port()), ctx(&audit, "b")).unwrap();
        let (second, mut c) = start(&only_to(ip, dests[1].port()), ctx(&audit, "c")).unwrap();

        assert_eq!(connect(&first, &first.token, dests[0]).await, "200!");
        assert_eq!(connect(&first, &first.token, dests[1]).await, "403");
        assert_eq!(connect(&second, &second.token, dests[0]).await, "403");
        assert_eq!(connect(&second, &second.token, dests[1]).await, "200!");
        assert_eq!(connect(&second, &first.token, dests[1]).await, "407");
        let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, dests[0].port()));
        assert_eq!(connect(&first, &first.token, loopback).await, "403");

        for (runtime, denied, protected, rejected) in [(&b, 1, 1, 0), (&c, 1, 0, 1)] {
            let session = runtime.session();
            assert_eq!(session.stats.accepted, 1);
            assert_eq!(session.stats.denied, denied);
            assert_eq!(session.stats.denied_protected, protected);
            assert_eq!(session.stats.rejected_requests, rejected);
            assert!(!session.proxy_lost && !runtime.has_ended());
        }
        b.stop().await;
        c.stop().await;
        assert!(!b.has_ended());
        assert!(TcpStream::connect(first.addr).await.is_err());
        audit.shutdown().await.unwrap();
        let log = std::fs::read_to_string(&path).unwrap();
        for (event, worker, dest) in [
            ("sandbox.network_allowed", "b", dests[0]),
            ("sandbox.network_denied", "b", dests[1]),
            ("sandbox.network_denied", "c", dests[0]),
            ("sandbox.network_allowed", "c", dests[1]),
        ] {
            let parts = [
                format!(r#""event_type":"{event}""#),
                format!(r#""worker":"{worker}""#),
                format!("dest={} port={}", dest.ip(), dest.port()),
            ];
            assert!(
                log.lines()
                    .any(|line| parts.iter().all(|part| line.contains(part))),
                "{event} {worker}: {log}"
            );
        }
    }

    /// A plain `http://` request is judged like a `CONNECT`, and reaches the
    /// destination without the credential of the proxy.
    #[tokio::test]
    async fn a_plain_request_is_judged_and_passed_on() {
        let Some(ip) = own_address() else {
            return;
        };
        let mut dests = Vec::new();
        let (heard, mut requests) = tokio::sync::mpsc::unbounded_channel();
        for _ in 0..2 {
            let listener = TcpListener::bind((ip, 0)).await.unwrap();
            dests.push(listener.local_addr().unwrap());
            let heard = heard.clone();
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let mut request = vec![0; 1024];
                    let mut got = 0;
                    while !request[..got].ends_with(b"body") {
                        got += stream.read(&mut request[got..]).await.unwrap();
                    }
                    request.truncate(got);
                    heard.send(String::from_utf8(request).unwrap()).unwrap();
                    let answer = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n!";
                    stream.write_all(answer).await.unwrap();
                }
            });
        }
        let audit = AuditLogger::to_tracing();
        let (proxy, runtime) = start(&only_to(ip, dests[0].port()), ctx(&audit, "b")).unwrap();
        let ask = |target: String, token: String| async move {
            let head = format!(
                "POST {target} HTTP/1.1\r\nHost: elsewhere.test\r\nContent-Length: 4\r\n\
                 Proxy-Authorization: {}\r\n\r\nbody",
                expected_auth(&token)
            );
            answer(proxy.addr, &head).await
        };
        let url = |dest: SocketAddr| format!("http://{dest}/x?y");
        let token = || proxy.token.clone();
        assert_eq!(ask(url(dests[0]), token()).await, "200!");
        assert_eq!(ask(url(dests[1]), token()).await, "403");
        assert_eq!(ask(url(dests[0]), "wrong".into()).await, "407");
        let encrypted = format!("https://{}/", dests[0]);
        assert_eq!(ask(encrypted, token()).await, "405");
        assert_eq!(ask("http://user@a.test/".into(), token()).await, "400");

        let expected = format!(
            "POST /x?y HTTP/1.1\r\nHost: {}\r\nContent-Length: 4\r\n\
             Connection: close\r\n\r\nbody",
            dests[0]
        );
        assert_eq!(requests.try_recv().unwrap(), expected);
        assert!(requests.try_recv().is_err());
        let stats = runtime.session().stats;
        assert_eq!(
            (stats.accepted, stats.denied, stats.rejected_requests),
            (1, 1, 3)
        );
    }

    /// Only one request goes to the destination. What the program sends after
    /// it, at once or later, has the credential of the proxy in it and may be
    /// for another destination.
    #[tokio::test]
    async fn nothing_after_a_plain_request_is_passed_on() {
        let Some(ip) = own_address() else {
            return;
        };
        let listener = TcpListener::bind((ip, 0)).await.unwrap();
        let dest = listener.local_addr().unwrap();
        let audit = AuditLogger::to_tracing();
        let (proxy, _runtime) = start(&only_to(ip, dest.port()), ctx(&audit, "b")).unwrap();
        let auth = format!("Proxy-Authorization: {}", expected_auth(&proxy.token));
        let next = format!("GET http://a.test/ HTTP/1.1\r\n{auth}\r\n\r\n");
        for (framing, body) in [
            ("", ""),
            ("Content-Length: 4\r\n", "body"),
            (
                "Transfer-Encoding: chunked\r\n",
                "4\r\nbody\r\na;x=y\r\n0123456789\r\n0\r\n\r\n",
            ),
        ] {
            let mut client = TcpStream::connect(proxy.addr).await.unwrap();
            let sent =
                format!("POST http://{dest}/ HTTP/1.1\r\n{auth}\r\n{framing}\r\n{body}{next}");
            client.write_all(sent.as_bytes()).await.unwrap();
            let (mut server, _) = listener.accept().await.unwrap();
            let expected = format!(
                "POST / HTTP/1.1\r\nHost: {dest}\r\n{framing}Connection: close\r\n\r\n{body}"
            );
            let mut got = vec![0; expected.len()];
            server.read_exact(&mut got).await.unwrap();
            assert_eq!(String::from_utf8(got).unwrap(), expected);
            client.write_all(next.as_bytes()).await.unwrap();
            client.shutdown().await.unwrap();
            let mut more = String::new();
            server.read_to_string(&mut more).await.unwrap();
            assert_eq!(more, "", "{framing}");
            // The answer still arrives.
            server.write_all(b"HTTP/1.1 200 OK\r\n\r\n!").await.unwrap();
            drop(server);
            let mut said = String::new();
            client.read_to_string(&mut said).await.unwrap();
            assert!(said.ends_with('!'), "{said}");
        }
    }

    /// A program may keep its connections until it is stopped. What went
    /// through them is counted all the same.
    #[tokio::test]
    async fn the_bytes_of_an_open_connection_are_counted() {
        let Some(ip) = own_address() else {
            return;
        };
        let listener = TcpListener::bind((ip, 0)).await.unwrap();
        let dest = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut got = [0; 9];
            stream.read_exact(&mut got).await.unwrap();
            stream.write_all(b"pong").await.unwrap();
            // Stays open.
            let _ = stream.read(&mut got).await;
        });
        let audit = AuditLogger::to_tracing();
        let (proxy, mut runtime) = start(&only_to(ip, dest.port()), ctx(&audit, "b")).unwrap();
        let mut stream = TcpStream::connect(proxy.addr).await.unwrap();
        // The first bytes come along with the request.
        let head = format!(
            "CONNECT {dest} HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\nearly",
            expected_auth(&proxy.token)
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        let mut answer = vec![0; b"HTTP/1.1 200 Connection Established\r\n\r\n".len()];
        stream.read_exact(&mut answer).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut pong = [0; 4];
        stream.read_exact(&mut pong).await.unwrap();
        runtime.stop().await;
        let stats = runtime.session().stats;
        assert_eq!((stats.bytes_from_workload, stats.bytes_to_workload), (9, 4));
    }

    /// The process is signalled only after its proxy was stopped, so that must
    /// not wait for either end of a connection. No task of a connection is left
    /// then, not even one that was busy on another thread.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_stop_ends_busy_connections_and_leaves_no_task() {
        let Some(ip) = own_address() else {
            return;
        };
        let listener = TcpListener::bind((ip, 0)).await.unwrap();
        let dest = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move { while stream.write_all(&[0; 4096]).await.is_ok() {} });
            }
        });
        let audit = AuditLogger::to_tracing();
        for _ in 0..20 {
            let (proxy, mut runtime) = start(&only_to(ip, dest.port()), ctx(&audit, "b")).unwrap();
            let head = format!(
                "CONNECT {dest} HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n",
                expected_auth(&proxy.token)
            );
            let mut readers = Vec::new();
            for _ in 0..8 {
                let mut stream = TcpStream::connect(proxy.addr).await.unwrap();
                stream.write_all(head.as_bytes()).await.unwrap();
                let mut some = vec![0; 4096];
                stream.read_exact(&mut some).await.unwrap();
                readers.push(tokio::spawn(async move {
                    while stream.read(&mut some).await.is_ok_and(|n| n > 0) {}
                }));
            }
            let limit = std::time::Duration::from_secs(10);
            tokio::time::timeout(limit, runtime.stop()).await.unwrap();
            assert_eq!(Arc::strong_count(&runtime.stats), 1);
            for reader in readers {
                reader.await.unwrap();
            }
        }
    }

    /// The library for programs that know nothing of proxies, tried where
    /// tests run: names and addresses go to the proxy, and a program that
    /// must not wait gets no answer of the proxy to read.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_program_that_knows_no_proxy_is_taken_to_it() {
        let Some(ip) = own_address() else {
            return;
        };
        let mut ports = Vec::new();
        for at in [ip, ip, Ipv4Addr::LOCALHOST.into()] {
            let listener = TcpListener::bind((at, 0)).await.unwrap();
            ports.push(listener.local_addr().unwrap().port());
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let _ = stream.write_all(b"!").await;
                }
            });
        }
        let dir = crate::testutil::real_tempdir().unwrap();
        let library = crate::warden::macos_proxy::library::build_for_tests(dir.path());

        let path = dir.path().join("audit.jsonl");
        let audit = AuditLogger::to_file(&path).unwrap();
        let mut policy = only_to(ip, ports[0]);
        policy.network.outbound.egress_rules.push(EgressRule {
            allow: true,
            dest: EgressDest::Host("a.invalid".into()),
            proto: EgressProto::Tcp,
            port: Some(443),
        });
        let (proxy, runtime) = start(&policy, ctx(&audit, "b")).unwrap();
        // With a time limit, Python does not let `connect` wait.
        let script = r#"
import socket, sys
for host, port in zip(sys.argv[1::2], sys.argv[2::2]):
    for limit in (None, 30):
        try:
            with socket.create_connection((host, int(port)), limit) as s:
                print(s.recv(9).decode() or "end")
        except OSError as e:
            print(type(e).__name__)
for host, service, flags in [
    ("localhost", 443, socket.AI_NUMERICHOST),
    ("a.invalid", 443, socket.AI_NUMERICHOST),
    ("localhost", "http", socket.AI_NUMERICSERV),
    ("a.invalid", "http", socket.AI_NUMERICSERV),
    ("a.invalid", "443", socket.AI_NUMERICSERV | socket.AI_CANONNAME),
]:
    try:
        found = socket.getaddrinfo(host, service, type=socket.SOCK_STREAM, flags=flags)
        print(len(found), found[0][3] != "", found[0][4][1])
    except OSError as e:
        print(type(e).__name__)
"#;
        let mut program = tokio::process::Command::new("python3");
        program.args(["-I", "-c", script]);
        for (host, port) in [
            (ip.to_string().as_str(), ports[0]),
            (ip.to_string().as_str(), ports[1]),
            ("A.invalid.", 443),
            ("b.invalid", 443),
            ("localhost", ports[2]),
        ] {
            program.args([host, &port.to_string()]);
        }
        apply_worker_proxy_env(&mut program, &proxy, false);
        program.env("LD_PRELOAD", &library);
        let Ok(said) = program.output().await else {
            crate::testutil::skip_unless_required("python3 is needed");
            return;
        };
        let said = String::from_utf8(said.stdout).unwrap();
        let said: Vec<_> = said.lines().collect();
        assert_eq!(
            said,
            [
                "!",
                "!",
                "PermissionError",
                "ConnectionResetError",
                "ConnectionRefusedError",
                "ConnectionResetError",
                "PermissionError",
                "ConnectionResetError",
                "!",
                "!",
                "gaierror",
                "gaierror",
                "gaierror",
                "gaierror",
                "1 True 443",
            ]
        );
        // The connection to this machine did not come to the proxy.
        assert_eq!(runtime.session().stats.accepted, 2);
        audit.shutdown().await.unwrap();
        let log = std::fs::read_to_string(&path).unwrap();
        for name in ["a.invalid", "b.invalid"] {
            assert_eq!(log.lines().filter(|l| l.contains(name)).count(), 2, "{log}");
        }
    }

    /// A proxy that ends by itself is noticed; one that is stopped is not
    /// taken for lost.
    #[tokio::test]
    async fn only_an_end_by_itself_counts_as_lost() {
        let audit = AuditLogger::to_tracing();
        let policy = only_to(Ipv4Addr::new(192, 0, 2, 1).into(), 443);
        let (_, runtime) = start(&policy, ctx(&audit, "b")).unwrap();
        assert!(!runtime.has_ended());
        runtime.fail();
        runtime.ended().await;
        assert!(runtime.has_ended());

        let (_, mut runtime) = start(&policy, ctx(&audit, "b")).unwrap();
        runtime.stop().await;
        assert!(!runtime.has_ended());
        let waited = std::time::Duration::from_millis(20);
        assert!(tokio::time::timeout(waited, runtime.ended()).await.is_err());
    }

    #[test]
    fn a_process_learns_the_proxy_and_which_addresses_go_around_it() {
        let endpoint = ProxyEndpoint {
            addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 18099)),
            token: "t0ken".into(), // nosemgrep: codacy.yaml.security.hard-coded-tokens
        };
        for worker in [None, Some(false), Some(true)] {
            let mut cmd = tokio::process::Command::new("server");
            match worker {
                Some(direct) => apply_worker_proxy_env(&mut cmd, &endpoint, direct),
                None => apply_proxy_env(&mut cmd, &endpoint),
            }
            // On Windows two names that differ only in case are one variable.
            let env = |wanted: &str| {
                let same =
                    |key: &str| key == wanted || cfg!(windows) && key.eq_ignore_ascii_case(wanted);
                cmd.as_std()
                    .get_envs()
                    .find(|(key, _)| same(key.to_str().unwrap()))
                    .map(|(_, value)| value.map(|v| v.to_str().unwrap()))
            };
            for key in PROXY_ENV_VARS {
                let url = "http://mcpwrit:t0ken@127.0.0.1:18099";
                assert_eq!(env(key), Some(Some(url)));
            }
            assert_eq!(env("NODE_USE_ENV_PROXY"), worker.map(|_| Some("1")));
            let direct = worker == Some(true);
            for key in ["no_proxy", "NO_PROXY"] {
                let around = direct.then_some("localhost,127.0.0.1,::1");
                assert_eq!(env(key), Some(around));
            }
        }
    }
}

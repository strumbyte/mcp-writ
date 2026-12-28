//! End-to-end tests for the PR-16 Linux egress mechanism selection
//! (improvement plan PR-16 task 6, landed under PR-26): `run`'s
//! `--linux-mechanism` matrix on a real kernel.
//!
//! Each leg spawns the real `mcp-writ` binary — policy load →
//! mechanism selection → namespaced/native dispatch → the in-process
//! TUN proxy → audit/report assertions. The workload is
//! `tests/fixtures/namespaced/net_probe.rs`, compiled once here with
//! plain `rustc` — no extra dependencies.
//!
//! Coverage:
//!
//! - `auto` selects `linux-namespaced` when only the namespaced route
//!   can satisfy the policy (a destination-scoped UDP allow), and also
//!   when the native route could satisfy it (a port-scoped TCP allow)
//!   — namespaced is the preferred route on a capable host. Omitting
//!   the flag requests `auto` (the `run` default).
//! - `namespaced` honors the UDP allow/deny split per datagram and the
//!   TCP allow/deny split per flow; proxy stats and the audit JSONL
//!   carry both halves of the verdict.
//! - `native` refuses a UDP-covered allow under deny-all before spawn
//!   (dead policy on the native route) — the workload never runs and
//!   no `server.connected` record exists.
//! - `namespaced` refuses a policy it cannot satisfy (an fs grant
//!   rooted under the `/run` private-tmpfs mask) instead of falling
//!   back to native.
//! - PR-05: a workload executable under `/tmp` — the tree init masks
//!   when the resolv.conf redirect needs its bind-mount source — is
//!   screened before spawn: `namespaced` refuses with a
//!   `workload_masked:/tmp` token in `mechanism.missing`, `auto`
//!   falls back to native and runs (never an `ERR exec errno=2`).
//!   `MCP_WRIT_NS_FORCE_TMP_MASK=1` pins the conditional mask so the
//!   leg does not depend on the host's resolv.conf layout.
//! - Forcing the egress proxy to end while UDP traffic is in flight is
//!   a supervision loss: the workload is killed fail-closed, `run`
//!   exits nonzero, the report records `proxy_lost`, and the audit
//!   carries `reason=supervision_lost` — the previously unverified
//!   "proxy 強制終了" item in `docs/validation/linux-namespaced-proxy.md`.
//!
//! Every test skips via `common::skip_e2e_test` when a prerequisite is
//! missing (rustc, a non-loopback IPv4, or the `namespaced-probe`
//! capability verdict — the same probe the launcher refuses on).
//! `MCP_WRIT_REQUIRE_E2E_TESTS=1` turns the skip into a failure, so a
//! mandatory run can never pass unexecuted.

#![cfg(target_os = "linux")]

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::Duration;

mod common;

/// Per-leg budget — a wedged supervisor/proxy must fail, never hang.
/// The denied UDP leg's read deadline (5 s) and the denied TCP leg's
/// connect timeout (5 s) both fit comfortably inside it.
const TEST_TIMEOUT: Duration = Duration::from_secs(60);
/// Parent-side fault-injection hook the launch checks on its own
/// environment (`warden::namespaced::init_env::PROXY_KILL_AFTER_MS`).
/// Listing the name here keeps the assertion next to the leg that sets
/// it — the value ends the egress proxy task that many ms after start.
/// The hook is compiled in only under `debug_assertions` (`#[cfg]` in
/// the launch); this target drives the dev-profile
/// `CARGO_BIN_EXE_mcp-writ`, which carries it.
const PROXY_KILL_ENV: &str = "MCP_WRIT_NS_PROXY_KILL_AFTER_MS";

// ─── fixture / environment prerequisites ─────────────────────────────

/// Compile `tests/fixtures/namespaced/net_probe.rs` once per test
/// binary — the output lands under `target/linux-mechanism-e2e/`,
/// *outside* `/tmp` and `/run`: the namespaced init covers those trees
/// with private tmpfs mounts, so a workload image under them is
/// unreachable inside the namespace (and an fs grant naming them is a
/// selection violation by design).
fn fixture() -> Option<PathBuf> {
    static BIN: OnceLock<Option<PathBuf>> = OnceLock::new();
    BIN.get_or_init(|| {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/linux-mechanism-e2e");
        if let Err(e) = std::fs::create_dir_all(&dir) {
            common::skip_e2e_test(&format!("fixture dir create failed: {e}"));
            return None;
        }
        let bin = dir.join("net_probe");
        let src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/namespaced/net_probe.rs");
        let need = !bin.exists()
            || std::fs::metadata(&src).and_then(|m| m.modified()).ok()
                > std::fs::metadata(&bin).and_then(|m| m.modified()).ok();
        if need {
            match Command::new("rustc")
                .args(["-O", "-o"])
                .arg(&bin)
                .arg(&src)
                .status()
            {
                Ok(s) if s.success() => {}
                Ok(s) => {
                    common::skip_e2e_test(&format!("rustc -O net_probe.rs failed: {s}"));
                    return None;
                }
                Err(e) => {
                    common::skip_e2e_test(&format!("rustc unavailable: {e}"));
                    return None;
                }
            }
        }
        Some(bin)
    })
    .clone()
}

/// The launcher's own capability probe: `namespaced-probe` exits 0
/// exactly when every stage `namespaced` needs (userns/netns/mountns/
/// pidns, uid map, TUN, loopback, route) succeeds — the same verdict the
/// selection consults, so a skip mirrors a refused launch.
fn namespaced_capable() -> bool {
    match Command::new(env!("CARGO_BIN_EXE_mcp-writ"))
        .arg("namespaced-probe")
        .stdin(Stdio::null())
        .output()
    {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            common::skip_e2e_test(&format!(
                "host lacks namespaced capability (probe exit {:?}): {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stdout)
            ));
            false
        }
        Err(e) => {
            common::skip_e2e_test(&format!("namespaced-probe spawn failed: {e}"));
            false
        }
    }
}

/// The host's primary IPv4 — the workload reaches the test's echo
/// servers through the TUN proxy's host sockets, so the destination
/// must be an address the host itself owns. `connect` on a UDP socket
/// only resolves the route; no datagram is sent.
fn host_ipv4() -> Option<Ipv4Addr> {
    let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    s.connect((Ipv4Addr::new(203, 0, 113, 1), 53)).ok()?;
    match s.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(v4) if !v4.is_loopback() => Some(v4),
        _ => {
            common::skip_e2e_test("no non-loopback IPv4 for the echo servers");
            None
        }
    }
}

/// Whether the host can route a global-v6 destination — the same
/// judgment `select`'s `host_v6_reach` makes (a UDP `connect` does
/// the route lookup without sending anything). Drives the
/// environment-dependent v6 legs: legs that need a real v6 dial
/// skip when this is false, and the refusal leg only runs when it is.
fn v6_globally_routable() -> bool {
    let Ok(s) = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)) else {
        return false;
    };
    s.connect(("2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap(), 53))
        .is_ok()
}

/// Whether the kernel has the IPv6 family at all. The workload's own
/// `socket(AF_INET6)` fails without it, network namespace or not, so no
/// v6 packet reaches the route under test. A host that has the family
/// but no v6 address or route still runs these legs.
fn ipv6_family_or_skip() -> bool {
    match UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)) {
        Err(e) if e.raw_os_error() == Some(libc::EAFNOSUPPORT) => {
            common::skip_e2e_test("the kernel has no IPv6 support");
            false
        }
        _ => true,
    }
}

/// The host's first routable v6 address (global or ULA — anything a
/// host-side connect could reach), read straight from
/// `/proc/net/if_inet6` so the test needs no privileges. `None` on a
/// v6-less host — the environment-dependent legs skip there.
fn host_ipv6() -> Option<Ipv6Addr> {
    let body = std::fs::read_to_string("/proc/net/if_inet6").ok()?;
    for line in body.lines() {
        let Some(hex) = line.get(..32) else {
            continue;
        };
        let Ok(raw) = u128::from_str_radix(hex, 16) else {
            continue;
        };
        let a = Ipv6Addr::from(raw);
        if !a.is_loopback() && !a.is_unicast_link_local() {
            return Some(a);
        }
    }
    None
}

/// Ephemeral UDP+TCP echo servers bound on the host's wildcard
/// address — the proxy relays the allowed datagrams/flows to them via
/// real host sockets.
struct EchoServers {
    udp_port: u16,
    tcp_port: u16,
}

fn start_echo_servers() -> Option<EchoServers> {
    let udp = match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) {
        Ok(s) => s,
        Err(e) => {
            common::skip_e2e_test(&format!("udp echo bind failed: {e}"));
            return None;
        }
    };
    let tcp = match TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)) {
        Ok(l) => l,
        Err(e) => {
            common::skip_e2e_test(&format!("tcp echo bind failed: {e}"));
            return None;
        }
    };
    let servers = EchoServers {
        udp_port: udp.local_addr().ok()?.port(),
        tcp_port: tcp.local_addr().ok()?.port(),
    };
    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = udp.recv_from(&mut buf) {
            let _ = udp.send_to(&buf[..n], from);
        }
    });
    std::thread::spawn(move || {
        for stream in tcp.incoming().flatten() {
            std::thread::spawn(move || {
                let mut s = stream;
                let mut peer = match s.try_clone() {
                    Ok(p) => p,
                    Err(_) => return,
                };
                let _ = std::io::copy(&mut peer, &mut s);
            });
        }
    });
    Some(servers)
}

/// A minimal DNS responder for the v6 upstream legs — bound on the
/// host's `::1` so the *upstream side* of the gate forwards over a
/// real v6 socket without external v6 reachability. Answers A with
/// `A_ADDR` and AAAA with `AAAA_ADDR`; anything else gets an empty
/// NOERROR so a glibc retry still terminates.
struct MockDns {
    addr: SocketAddr,
}

const MOCK_DNS_A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const MOCK_DNS_AAAA: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 5);
/// `2001:db8:ffff::cb00:7105` — the configured `/96` test prefix
/// carrying 203.0.113.5 at the RFC 6052 `/96` position.
const MOCK_NAT64_AAAA: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 0xffff, 0, 0, 0, 0xcb00, 0x7105);
const NAT64_QUERY_NAME: &str = "nat64ok.example";

/// Decode the ASCII question name enough for the fixture's static
/// answers. DNS names are case-insensitive; a compressed or non-UTF-8
/// question is outside this fixture's contract and maps to no special
/// case.
fn mock_dns_qname(query: &[u8]) -> Option<String> {
    let mut at = 12usize;
    let mut out = String::new();
    loop {
        let len = *query.get(at)? as usize;
        at += 1;
        if len == 0 {
            return Some(out);
        }
        // A question name cannot use compression; reject rather than
        // following a pointer into attacker-controlled bytes.
        if len & 0xc0 != 0 {
            return None;
        }
        let end = at.checked_add(len)?;
        let label = std::str::from_utf8(query.get(at..end)?).ok()?;
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(&label.to_ascii_lowercase());
        at = end;
    }
}

/// Build a DNS response for `query`: header + echoed question + one
/// answer — the gate validates id/name echo before relaying, so the
/// question bytes are copied verbatim.
fn mock_dns_response(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    // Skip header to find the question end: labels until 0, then
    // qtype+qclass. (No compression in a question's first pass.)
    let mut i = 12usize;
    loop {
        let len = *query.get(i)? as usize;
        if len == 0 {
            i += 1;
            break;
        }
        i += 1 + len;
    }
    let question_end = i.checked_add(4)?;
    let question = &query[12..question_end];
    let qtype = u16::from_be_bytes([*query.get(i)?, *query.get(i + 1)?]);
    let qname = mock_dns_qname(query);
    let mut resp = Vec::with_capacity(question_end + 32);
    resp.extend_from_slice(&query[..2]); // id
    resp.extend_from_slice(&[0x81, 0x80]); // QR | RD | RA
    resp.extend_from_slice(&query[4..6]); // qdcount
    resp.extend_from_slice(&1u16.to_be_bytes()); // ancount
    resp.extend_from_slice(&[0, 0, 0, 0]); // nscount, arcount
    resp.extend_from_slice(question);
    // Compressed name pointer to the question name, then type A/AAAA,
    // class IN, TTL 300.
    resp.extend_from_slice(&[0xC0, 0x0C]);
    match qtype {
        1 => {
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&300u32.to_be_bytes());
            resp.extend_from_slice(&4u16.to_be_bytes());
            resp.extend_from_slice(&MOCK_DNS_A.octets());
        }
        28 => {
            let answer = if qname.as_deref() == Some(NAT64_QUERY_NAME) {
                MOCK_NAT64_AAAA
            } else {
                MOCK_DNS_AAAA
            };
            resp.extend_from_slice(&28u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&300u32.to_be_bytes());
            resp.extend_from_slice(&16u16.to_be_bytes());
            resp.extend_from_slice(&answer.octets());
        }
        _ => {
            // No answer for other qtypes — the gate relays a NOERROR
            // empty answer and the resolver moves on.
            resp.truncate(6);
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&[0, 0, 0, 0]);
            resp.extend_from_slice(question);
            return Some(resp);
        }
    }
    Some(resp)
}

fn start_mock_dns() -> Option<MockDns> {
    let sock = match UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)) {
        Ok(s) => s,
        Err(e) => {
            common::skip_e2e_test(&format!("mock dns bind on [::1] failed: {e}"));
            return None;
        }
    };
    let addr = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        sock.local_addr().ok()?.port(),
    );
    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            if let Some(resp) = mock_dns_response(&buf[..n]) {
                let _ = sock.send_to(&resp, from);
            }
        }
    });
    Some(MockDns { addr })
}

// ─── policy / run helpers ────────────────────────────────────────────

/// Temporary root for one launch's policy/report/audit files. When the
/// resolv.conf redirect masks `/tmp`, namespaced init covers that tree
/// before policy binding resolves the inherited cwd by name. A launch
/// rooted in the system tempdir would then fail closed as "working
/// directory is missing" even though the object itself survives the
/// mount. `/var/tmp` is outside both masked trees (`/run` always,
/// `/tmp` conditionally), so the cwd name resolves to the same object
/// inside the namespace.
fn launch_tempdir() -> tempfile::TempDir {
    let var_tmp = std::fs::canonicalize("/var/tmp").unwrap_or_else(|_| PathBuf::from("/var/tmp"));
    let base = if var_tmp.starts_with("/tmp") || var_tmp.starts_with("/run") {
        // A host that links /var/tmp into one of the masked trees needs
        // another already-required unmasked root: the fixture output
        // directory itself. That directory is outside /tmp and /run on
        // supported layouts because the workload image must resolve
        // inside the namespace too.
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/linux-mechanism-e2e")
    } else {
        var_tmp
    };
    std::fs::create_dir_all(&base).expect("create launch tempdir base");
    tempfile::Builder::new()
        .tempdir_in(base)
        .expect("launch tempdir outside masked trees")
}

/// The fixture's syscall surface: the shared baseline plus the socket
/// ops `net_probe` needs (`sendto`/`recvfrom`/`recvmsg`/`sendmsg` are
/// the datagram verbs the namespaced route exists to cover). `socket`
/// is allow-listed so the policy seccomp lets the family pin — not the
/// filter — decide what a datagram socket may do.
const NET_PROBE_SYSCALLS: &str = concat!(
    "    syscalls {\n",
    "        allow \"read\" \"write\" \"close\" \"openat\" \"open\" \"newfstatat\" \"stat\" ",
    "\"fstat\" \"lstat\" \"lseek\" \"mmap\" \"mprotect\" \"munmap\" \"brk\" ",
    "\"rt_sigaction\" \"rt_sigprocmask\" \"rt_sigreturn\" \"ioctl\" \"pread64\" ",
    "\"pwrite64\" \"readv\" \"writev\" \"getcwd\" \"chdir\" \"fcntl\" \"flock\" ",
    "\"fsync\" \"dup\" \"dup2\" \"dup3\" \"pipe\" \"pipe2\" \"clone\" \"clone3\" ",
    "\"execve\" \"exit\" \"exit_group\" \"wait4\" \"kill\" \"getpid\" \"getppid\" ",
    "\"getuid\" \"getgid\" \"geteuid\" \"getegid\" \"setsid\" \"sigaltstack\" ",
    "\"futex\" \"nanosleep\" \"clock_gettime\" \"clock_nanosleep\" \"getrandom\" ",
    "\"prctl\" \"arch_prctl\" \"set_tid_address\" \"set_robust_list\" ",
    "\"sched_getaffinity\" \"sched_yield\" \"madvise\" \"prlimit64\" \"rseq\" ",
    "\"getdents64\" \"access\" \"readlink\" \"readlinkat\" \"epoll_create1\" \"epoll_ctl\" ",
    "\"epoll_pwait\" \"epoll_wait\" \"poll\" \"select\" \"pselect6\" \"ppoll\" ",
    "\"socket\" \"bind\" \"connect\" \"sendto\" \"sendmsg\" \"sendmmsg\" \"recvfrom\" \"recvmsg\" ",
    "\"getsockname\" \"getpeername\" \"getsockopt\" \"setsockopt\" \"gettid\"\n",
    "    }\n",
);

/// Policy for one leg: `allow "/" mode="read"` covers the fixture
/// image and loader without naming a masked tree; `net_rules` are the
/// leg's egress rules verbatim inside `network { }`; `fs_extra` adds
/// fs allow lines for the refusal leg.
fn write_policy(dir: &Path, fs_extra: &str, net_rules: &str) -> PathBuf {
    write_policy_version(dir, fs_extra, net_rules, 1)
}

/// [`write_policy`] at an explicit schema version — NAT64 topology is a
/// v3 declaration, while the legacy legs keep v1 coverage.
fn write_policy_version(dir: &Path, fs_extra: &str, net_rules: &str, version: u32) -> PathBuf {
    let policy = dir.join("policy.kdl");
    let body = format!(
        "policy version={version}\n\ndefaults {{\n    filesystem {{\n        allow \"/\" mode=\"read\"\n{fs_extra}    }}\n{NET_PROBE_SYSCALLS}    network {{\n{net_rules}    }}\n}}\n\nlogging fail_closed=#false\n\nserver \"probe\" {{\n    tool \"probe\"\n}}\n"
    );
    std::fs::write(&policy, body).expect("write policy");
    policy
}

/// `allow host=<ip> proto=<proto> port=<ok>` + `deny host="*"` — the
/// allowed leg pins the echo server's destination and port; the
/// denied leg is the same host on a port no rule grants.
fn allow_deny_rules(ip: Ipv4Addr, proto: &str, ok_port: u16) -> String {
    format!(
        "        allow host=\"{ip}\" proto=\"{proto}\" port={ok_port}\n        deny host=\"*\"\n"
    )
}

/// The port the denied leg probes: adjacent to the allowed one, so no
/// listener or rule can collide with the test's own servers.
fn denied_port(ok_port: u16) -> u16 {
    if ok_port == u16::MAX {
        ok_port - 1
    } else {
        ok_port + 1
    }
}

struct Run {
    code: i32,
    #[allow(dead_code)]
    stdout: String,
    stderr: String,
}

/// Run `mcp-writ run` against `policy` with the fixture workload.
/// `mechanism` is the `--linux-mechanism` value (`None` = flag absent,
/// i.e. the `run` default); `kill_after_ms` arms the proxy-loss fault
/// injection on the supervisor's environment; `dns_upstream` is passed
/// to `--dns-upstream` verbatim (an `ip[:port]` literal — a `[v6]:port`
/// spelling forwards the gate's upstream side over a real v6 socket).
///
/// The child's stdin pipe stays open (owned, never read) so the
/// auditor relay outlives the workload — a premature EOF would let the
/// "relay finished" arm win the wait loop and mask the exit path the
/// leg is testing.
fn launch(
    dir: &Path,
    policy: &Path,
    mechanism: Option<&str>,
    kill_after_ms: Option<u64>,
    dns_upstream: Option<String>,
    workload_args: &[String],
) -> Run {
    launch_env(
        dir,
        policy,
        mechanism,
        kill_after_ms,
        dns_upstream,
        workload_args,
        fixture().expect("fixture checked"),
        &[],
        |_| Ok(()),
    )
}

/// Digest the bound fixture policy exactly as the launch will bind it.
/// These legs are not policy-provenance tests, but they still use the
/// production approval mechanism rather than arming the broad
/// replaceable-path downgrade merely because the fixture lives in a
/// user-owned temporary tree.
fn fixture_policy_approval(policy: &Path) -> Option<String> {
    let loaded = mcp_writ::policy::loader::load_policy(policy).ok()?;
    let bound = loaded.bind_to_server(Some("probe")).ok()?;
    mcp_writ::policy::authority::effective_hash_for_approval(&bound).ok()
}

/// `launch` with the workload image and extra supervisor-environment
/// members spelled out — the PR-05 masked-tree legs need both (a
/// fixture copy under `/tmp`, `MCP_WRIT_NS_FORCE_TMP_MASK=1`).
#[expect(clippy::too_many_arguments)]
fn launch_env(
    dir: &Path,
    policy: &Path,
    mechanism: Option<&str>,
    kill_after_ms: Option<u64>,
    dns_upstream: Option<String>,
    workload_args: &[String],
    workload_exe: PathBuf,
    extra_env: &[(&str, &str)],
    observe: impl FnMut(u32) -> std::io::Result<()>,
) -> Run {
    let audit = dir.join("audit.jsonl");
    let report = dir.join("report.json");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mcp-writ"));
    cmd.args(["run", "--policy"])
        .arg(policy)
        .args(["--server", "probe"])
        .args(["--audit-log"])
        .arg(&audit)
        .args(["--report"])
        .arg(&report);
    if let Some(m) = mechanism {
        cmd.args(["--linux-mechanism", m]);
    }
    if let Some(u) = dns_upstream {
        cmd.args(["--dns-upstream", &u]);
    }
    cmd.arg("--").arg(&workload_exe).args(workload_args);
    cmd.env_remove("MCP_WRIT_SKIP_SANDBOX")
        .env_remove(PROXY_KILL_ENV)
        .env_remove("MCP_WRIT_ALLOW_REPLACEABLE_PATHS")
        .env_remove(mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV);
    if let Some(digest) = fixture_policy_approval(policy) {
        cmd.env(
            mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV,
            digest,
        );
    }
    if let Some(ms) = kill_after_ms {
        cmd.env(PROXY_KILL_ENV, ms.to_string());
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .current_dir(dir);
    run_with_timeout(&mut cmd, TEST_TIMEOUT, observe)
}

fn run_with_timeout(
    cmd: &mut Command,
    timeout: Duration,
    mut observe: impl FnMut(u32) -> std::io::Result<()>,
) -> Run {
    fn drain(mut pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            let mut s = String::new();
            pipe.read_to_string(&mut s).ok();
            s
        })
    }
    let mut child = cmd.spawn().expect("spawn mcp-writ");
    // Keep the stdin pipe open for the run's whole life — see `launch`.
    let stdin = child.stdin.take();
    // Drain stdout/stderr on threads — a full pipe would block the
    // child's next write, wedge it alive, and trip a false timeout.
    let stdout_thr = drain(child.stdout.take().unwrap());
    let stderr_thr = drain(child.stderr.take().unwrap());
    let start = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            break status;
        }
        let observation = observe(child.id());
        if observation.is_err() || start.elapsed() >= timeout {
            // Closing the client side requests normal supervisor shutdown.
            // EOF remains pending if the workload reaches the gate before
            // the relay starts polling; an early signal could kill the
            // supervisor before it installs its handler or reaps its cgroup.
            drop(stdin);
            let grace = std::time::Instant::now();
            let mut interrupted = false;
            while child
                .try_wait()
                .expect("polling supervisor after client EOF")
                .is_none()
            {
                // A workload waiting on the release file can hold the relay
                // open after EOF. Interrupt once the host wait loop has
                // installed its handler; only that handler reaps the cgroup.
                if !interrupted && catches_sigint(child.id()) {
                    // SAFETY: the polled child remains ours until reaped.
                    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGINT) };
                    interrupted = true;
                }
                if grace.elapsed() >= Duration::from_secs(5) {
                    child.kill().expect("killing unresponsive supervisor");
                    child.wait().expect("reaping killed supervisor");
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            // A remaining writer must fail the test within a bound. Join
            // only after both drainers have actually observed EOF.
            let drain_start = std::time::Instant::now();
            while !stdout_thr.is_finished() || !stderr_thr.is_finished() {
                assert!(
                    drain_start.elapsed() < Duration::from_secs(3),
                    "supervised workload retained stdout or stderr after shutdown"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            stdout_thr.join().expect("draining supervisor stdout");
            stderr_thr.join().expect("draining supervisor stderr");
            observation.expect("observing supervised workload");
            panic!("mcp-writ run exceeded {timeout:?}");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    Run {
        code: status.code().unwrap_or(-1),
        stdout: stdout_thr.join().unwrap_or_default(),
        stderr: stderr_thr.join().unwrap_or_default(),
    }
}

fn catches_sigint(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find_map(|line| u64::from_str_radix(line.strip_prefix("SigCgt:")?.trim(), 16).ok())
        })
        .is_some_and(|mask| mask & (1 << (libc::SIGINT - 1)) != 0)
}

#[test]
fn observation_error_reaps_the_supervisor_before_failing() {
    let mut pid = None;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut cmd = Command::new("sleep");
        cmd.arg("60")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        run_with_timeout(&mut cmd, Duration::from_secs(5), |id| {
            pid = Some(id);
            Err(std::io::Error::other("release failed"))
        })
    }));
    assert!(result.is_err());
    assert!(!Path::new(&format!("/proc/{}", pid.unwrap())).exists());
}

/// Run `script` under `namespaced-run`, send the supervisor SIGTERM once the
/// script has created `ready`, and return the exit code. The sandbox is left
/// out: only the signal path matters here.
fn terminate_namespaced_shell(dir: &Path, script: &str) -> Option<i32> {
    let policy = write_policy(dir, "", "");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mcp-writ"));
    cmd.args(["namespaced-run", "--upstream", "127.0.0.1:53", "--policy"])
        .arg(&policy)
        .args(["--server", "probe", "--", "/bin/sh", "-c", script])
        .env("MCP_WRIT_NS_SKIP_SANDBOX", "1")
        .env_remove("MCP_WRIT_ALLOW_REPLACEABLE_PATHS")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .current_dir(dir);
    if let Some(digest) = fixture_policy_approval(&policy) {
        cmd.env(
            mcp_writ::policy::authority::POLICY_APPROVAL_SHA256_ENV,
            digest,
        );
    }
    let mut child = cmd.spawn().unwrap();
    let deadline = std::time::Instant::now() + TEST_TIMEOUT;
    // The supervisor registers its SIGINT handler last.
    while !dir.join("ready").exists() || !catches_sigint(child.id()) {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("the supervisor ended early: {status}");
        }
        assert!(std::time::Instant::now() < deadline, "workload not ready");
        std::thread::sleep(Duration::from_millis(20));
    }
    // SAFETY: the pid is this test's own unreaped child.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    assert_eq!(
        unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) },
        0
    );
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status.code();
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the supervisor did not end after SIGTERM");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// SIGTERM reaches the workload's whole process group, which the namespace
/// helpers belong to. They must outlive the workload's own handler.
#[test]
fn forwarded_sigterm_lets_the_workload_finish() {
    if !namespaced_capable() {
        common::skip_e2e_test("namespaced mechanism unavailable");
        return;
    }
    let dir = launch_tempdir();
    let code = terminate_namespaced_shell(
        dir.path(),
        "trap 'sleep 1; echo done > finished; exit 0' TERM; echo > ready; \
         while :; do sleep 0.1; done",
    );
    assert_eq!(code, Some(143));
    assert!(
        dir.path().join("finished").exists(),
        "the workload was killed before its SIGTERM handler finished"
    );
}

// ─── report / audit assertions ───────────────────────────────────────

fn member<'a>(
    v: &nojson::RawJsonValue<'a, 'a>,
    name: &str,
) -> Option<nojson::RawJsonValue<'a, 'a>> {
    v.to_member(name).ok().and_then(|m| m.optional())
}

fn member_str<'a>(v: &nojson::RawJsonValue<'a, 'a>, name: &str) -> Option<String> {
    member(v, name).and_then(|m| m.to_unquoted_string_str().ok().map(|s| s.into_owned()))
}

fn member_u64(v: &nojson::RawJsonValue<'_, '_>, name: &str) -> Option<u64> {
    member(v, name).and_then(|m| m.as_number_str().ok()?.parse().ok())
}

fn member_bool(v: &nojson::RawJsonValue<'_, '_>, name: &str) -> Option<bool> {
    member(v, name).and_then(|m| m.as_boolean_str().ok().map(|s| s == "true"))
}

/// The `mechanism.namespaced` object, flattened — `None` when the
/// launch never bound the namespaced route (refusal, native pick).
struct NsReport {
    sandbox_applied: Option<bool>,
    proxy_lost: Option<bool>,
    udp_datagrams: u64,
    udp_denied: u64,
    tcp_accepted: u64,
    tcp_denied: u64,
    dns_queries: u64,
    /// Extension-header/fragment v6 drops — parsed so the report's
    /// fail-closed surface stays pinned; no e2e leg emits one
    /// (std sockets cannot set IPV6_HOPOPTS, and the in-namespace
    /// seccomp denies raw sockets). `stack`'s unit tests exercise
    /// the counter itself.
    #[allow(dead_code)]
    dropped_v6_ext: u64,
}

struct Report {
    requested: Option<String>,
    selected: Option<String>,
    status: Option<String>,
    detail: Option<String>,
    /// `mechanism.reason` — the selection's one-line rationale (the
    /// pick's basis or the refusal cause).
    reason: Option<String>,
    /// `mechanism.missing` — unmet `linux-namespaced` requirements:
    /// probe stage ids and, since PR-05, `workload_masked:<root>`
    /// tokens naming a masked tree the launch resolves under.
    missing: Vec<String>,
    violations: Vec<String>,
    /// `mechanism.probe.proc_mount` — `Some` whenever the pre-launch
    /// capability probe ran (absent only when the probe itself was
    /// skipped, e.g. an explicit `native` request). `false` names the
    /// masked-/proc environment constraint PR-35 measures.
    proc_mount: Option<bool>,
    ns: Option<NsReport>,
}

/// Read the `--report` file's selection + result members — the
/// machine-readable evidence of which mechanism the launch picked
/// (or why it refused).
fn read_report(dir: &Path) -> Report {
    let body = std::fs::read_to_string(dir.join("report.json")).expect("report file");
    let parsed = nojson::RawJson::parse(&body).expect("report must parse");
    let root = parsed.value();
    let plan = member(&root, "plan").expect("report.plan");
    let mech = member(&plan, "mechanism").expect("report.plan.mechanism");
    let result = member(&root, "result").expect("report.result");
    let ns = member(&mech, "namespaced").and_then(|n| {
        if n.kind().is_null() {
            return None;
        }
        let stats = member(&n, "stats");
        let num = |name: &str| stats.and_then(|s| member_u64(&s, name)).unwrap_or(0);
        Some(NsReport {
            sandbox_applied: member_bool(&n, "sandbox_applied"),
            proxy_lost: member_bool(&n, "proxy_lost"),
            udp_datagrams: num("udp_datagrams"),
            udp_denied: num("udp_denied"),
            tcp_accepted: num("tcp_accepted"),
            tcp_denied: num("tcp_denied"),
            dns_queries: num("dns_queries"),
            dropped_v6_ext: num("dropped_v6_ext"),
        })
    });
    let violations = member(&mech, "violations")
        .and_then(|arr| arr.to_array().ok())
        .map(|els| {
            els.filter_map(|e| e.to_unquoted_string_str().ok().map(|s| s.into_owned()))
                .collect()
        })
        .unwrap_or_default();
    let missing = member(&mech, "missing")
        .and_then(|arr| arr.to_array().ok())
        .map(|els| {
            els.filter_map(|e| e.to_unquoted_string_str().ok().map(|s| s.into_owned()))
                .collect()
        })
        .unwrap_or_default();
    let proc_mount = member(&mech, "probe").and_then(|p| member_bool(&p, "proc_mount"));
    Report {
        requested: member_str(&mech, "requested"),
        selected: member_str(&mech, "selected"),
        status: member_str(&result, "status"),
        detail: member_str(&result, "detail"),
        reason: member_str(&mech, "reason"),
        missing,
        violations,
        proc_mount,
        ns,
    }
}

/// The namespaced member for a leg that must have selected the route.
fn ns_of(report: &Report) -> &NsReport {
    report
        .ns
        .as_ref()
        .expect("mechanism.namespaced is null — the namespaced route was not selected")
}

fn audit_lines(dir: &Path) -> Vec<String> {
    std::fs::read_to_string(dir.join("audit.jsonl"))
        .unwrap_or_default()
        .lines()
        .map(|l| l.to_string())
        .collect()
}

/// Audit records of one event type containing `needle` — both the
/// allow and deny halves of the egress verdict contract.
fn audit_matching(dir: &Path, event: &str, needle: &str) -> Vec<String> {
    audit_lines(dir)
        .into_iter()
        .filter(|l| l.contains(event) && l.contains(needle))
        .collect()
}

// ─── tests ───────────────────────────────────────────────────────────

/// Observe this launch's cgroup while the UDP fixture is running as namespace PID 1.
/// Verify the whole host-side parent chain against one read of cgroup.procs.
fn live_namespaced_cgroup(supervisor: u32) -> Option<PathBuf> {
    fn status_field<'a>(status: &'a str, field: &str) -> Option<&'a str> {
        status
            .lines()
            .find_map(|line| line.strip_prefix(field))
            .map(str::trim)
    }
    let prefix = format!("mcp-writ-run-{supervisor}-");
    let group = std::fs::read_dir("/sys/fs/cgroup")
        .ok()?
        .flatten()
        .find(|entry| {
            entry
                .file_name()
                .as_encoded_bytes()
                .starts_with(prefix.as_bytes())
        })?
        .path();
    let procs = std::fs::read_to_string(group.join("cgroup.procs")).ok()?;
    let members: Vec<u32> = procs
        .split_whitespace()
        .filter_map(|pid| pid.parse().ok())
        .collect();
    let proc_status = |pid: u32| std::fs::read_to_string(format!("/proc/{pid}/status")).ok();
    for &pid in &members {
        let status = proc_status(pid)?;
        if status_field(&status, "Name:") != Some("net_probe")
            || status_field(&status, "NSpid:")?.split_whitespace().last() != Some("1")
        {
            continue;
        }
        let forwarder: u32 = status_field(&status, "PPid:")?.parse().ok()?;
        let leader: u32 = status_field(&proc_status(forwarder)?, "PPid:")?
            .parse()
            .ok()?;
        let parent: u32 = status_field(&proc_status(leader)?, "PPid:")?.parse().ok()?;
        if parent == supervisor && members.contains(&forwarder) && members.contains(&leader) {
            return Some(group);
        }
    }
    None
}

#[test]
fn failed_release_write_reaps_the_live_namespaced_workload_and_supervisor() {
    if !namespaced_capable() {
        return;
    }
    if common::linux_cgroup_v2_unwritable() {
        common::skip_e2e_test("observing the namespaced workload requires a writable cgroup v2");
        return;
    }
    let Some(executable) = fixture() else { return };
    let dir = launch_tempdir();
    let policy = write_policy(
        dir.path(),
        "",
        &allow_deny_rules(Ipv4Addr::LOCALHOST, "udp", 9),
    );
    let gate_dir = tempfile::tempdir_in(executable.parent().unwrap()).unwrap();
    // The workload waits on ENOENT. The host cannot release it because
    // the intermediate directory is absent, even when tests run as root.
    let gate = gate_dir.path().join("missing").join("release");
    let args = [
        "udp-two-after".into(),
        "127.0.0.1:9".into(),
        "127.0.0.1:10".into(),
        gate.to_str().unwrap().into(),
    ];
    let mut live = None;
    let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        launch_env(
            dir.path(),
            &policy,
            Some("namespaced"),
            None,
            None,
            &args,
            executable,
            &[],
            |supervisor| {
                if let Some(group) = live_namespaced_cgroup(supervisor) {
                    let members = std::fs::read_to_string(group.join("cgroup.procs"))?
                        .split_whitespace()
                        .map(|s| s.parse::<u32>().unwrap())
                        .collect::<Vec<_>>();
                    let write = std::fs::write(&gate, b"");
                    live = Some((
                        supervisor,
                        group,
                        members,
                        write.as_ref().err().map(std::io::Error::kind),
                        std::time::Instant::now(),
                    ));
                    return write;
                }
                Ok(())
            },
        )
    }));
    let (supervisor, group, members, error_kind, failed_at) =
        live.expect("workload must reach the release gate");
    assert_eq!(error_kind, Some(std::io::ErrorKind::NotFound));
    let panic = failure
        .err()
        .expect("observer must report the failed release write");
    assert!(
        panic
            .downcast_ref::<String>()
            .is_some_and(|s| s.contains("observing supervised workload")),
        "unexpected failure: {panic:?}"
    );
    assert!(
        failed_at.elapsed() < Duration::from_secs(10),
        "failed release must finish before the fixture's 30-second timeout"
    );
    assert!(
        !group.try_exists().unwrap(),
        "private cgroup remained: {group:?}, events: {:?}, report: {:?}",
        std::fs::read_to_string(group.join("cgroup.events")),
        std::fs::read_to_string(dir.path().join("report.json"))
    );
    for pid in std::iter::once(supervisor).chain(members) {
        assert!(
            !Path::new(&format!("/proc/{pid}")).try_exists().unwrap(),
            "process {pid} remained after the failed release"
        );
    }
}

/// `auto` + a destination-scoped UDP allow: only the namespaced route
/// can express it (native Landlock net rules bind a port, never a
/// destination or the datagram family), so selection must land there.
/// `udp-two` exercises both halves of the rule — the allowed echo and
/// the dropped denied datagram.
#[test]
fn auto_selects_namespaced_for_udp_policy() {
    if !namespaced_capable() {
        return;
    }
    let Some(ip) = host_ipv4() else { return };
    let Some(srv) = start_echo_servers() else {
        return;
    };
    let Some(executable) = fixture() else { return };
    let dir = launch_tempdir();
    let deny = denied_port(srv.udp_port);
    let policy = write_policy(dir.path(), "", &allow_deny_rules(ip, "udp", srv.udp_port));
    let cgroup_writable = !common::linux_cgroup_v2_unwritable();
    // The workload sees this directory even when init masks /tmp.
    let release_dir =
        cgroup_writable.then(|| tempfile::tempdir_in(executable.parent().unwrap()).unwrap());
    let release = release_dir.as_ref().map(|dir| dir.path().join("release"));
    let mut args = vec![
        if release.is_some() {
            "udp-two-after"
        } else {
            "udp-two"
        }
        .to_owned(),
        format!("{ip}:{}", srv.udp_port),
        format!("{ip}:{deny}"),
    ];
    if let Some(path) = &release {
        args.push(path.to_str().unwrap().into());
    }
    let mut live_group = None;
    let run = launch_env(
        dir.path(),
        &policy,
        Some("auto"),
        None,
        None,
        &args,
        executable,
        &[],
        |supervisor| {
            if let Some(path) = &release
                && live_group.is_none()
                && let Some(group) = live_namespaced_cgroup(supervisor)
            {
                live_group = Some(group);
                std::fs::write(path, b"")?;
            }
            Ok(())
        },
    );
    assert_eq!(run.code, 0, "stderr: {}", run.stderr);
    if cgroup_writable {
        let group = live_group.expect(
            "private cgroup must contain the leader, forwarder and workload PID 1 together",
        );
        assert!(
            !group
                .try_exists()
                .unwrap_or_else(|e| panic!("checking {group:?}: {e}")),
            "private cgroup remained after the workload exited: {group:?}"
        );
    }
    let report = read_report(dir.path());
    assert_eq!(report.requested.as_deref(), Some("auto"));
    assert_eq!(report.selected.as_deref(), Some("linux-namespaced"));
    // PR-35 / D-10: the probe's /proc-remount evidence landed — a
    // capable host records proc_mount=true, and the selection picked
    // namespaced on that evidence.
    assert_eq!(
        report.proc_mount,
        Some(true),
        "capable host must report the /proc remount stage"
    );
    let ns = ns_of(&report);
    assert_eq!(ns.sandbox_applied, Some(true));
    assert_eq!(ns.proxy_lost, Some(false));
    assert!(
        ns.udp_datagrams >= 1,
        "allowed leg must relay at least one datagram"
    );
    assert!(
        ns.udp_denied >= 1,
        "denied leg must be counted at the evaluator"
    );
    assert!(
        !audit_matching(
            dir.path(),
            "sandbox.network_allowed",
            &format!("port={}", srv.udp_port)
        )
        .is_empty(),
        "audit must carry the allowed UDP verdict"
    );
    assert!(
        !audit_matching(
            dir.path(),
            "sandbox.network_denied",
            &format!("port={deny}")
        )
        .is_empty(),
        "audit must carry the denied UDP verdict"
    );
}

/// Explicit `--linux-mechanism namespaced` + a destination-scoped TCP
/// allow: `tcp-two` must see the allowed connect spliced to the host
/// echo server and a connect to a *different host on the same port*
/// refused. The denied leg deliberately keeps the granted port: the
/// in-namespace Landlock netport rule lets it through (it binds a
/// port, not a destination), so the refusal happens at the proxy
/// evaluator — destination narrowing is the namespaced route's whole
/// reason to exist, and `tcp_denied` + the audit record are its proof.
#[test]
fn namespaced_tcp_allow_and_deny() {
    if !namespaced_capable() {
        return;
    }
    let Some(ip) = host_ipv4() else { return };
    let Some(srv) = start_echo_servers() else {
        return;
    };
    if fixture().is_none() {
        return;
    }
    let dir = launch_tempdir();
    // TEST-NET-3: a public spelling no `allow` rule names — the flow
    // passes the in-ns port rule and dies at the proxy's `deny host="*"`.
    let denied_dest = Ipv4Addr::new(203, 0, 113, 9);
    let policy = write_policy(dir.path(), "", &allow_deny_rules(ip, "tcp", srv.tcp_port));
    let run = launch(
        dir.path(),
        &policy,
        Some("namespaced"),
        None,
        None,
        &[
            "tcp-two".to_string(),
            format!("{ip}:{}", srv.tcp_port),
            format!("{denied_dest}:{}", srv.tcp_port),
        ],
    );
    assert_eq!(run.code, 0, "stderr: {}", run.stderr);
    let report = read_report(dir.path());
    assert_eq!(report.requested.as_deref(), Some("namespaced"));
    assert_eq!(report.selected.as_deref(), Some("linux-namespaced"));
    assert_eq!(report.status.as_deref(), Some("exited"));
    let ns = ns_of(&report);
    assert!(ns.tcp_accepted >= 1, "allowed connect must be spliced");
    assert!(
        ns.tcp_denied >= 1,
        "denied connect must be refused at the evaluator"
    );
    assert!(
        !audit_matching(
            dir.path(),
            "sandbox.network_denied",
            &format!("dest={denied_dest}")
        )
        .is_empty(),
        "audit must carry the denied TCP verdict"
    );
}

/// `run` with no `--linux-mechanism` flag requests `auto` — and `auto`
/// prefers `linux-namespaced` even when the native route *could*
/// satisfy the policy (a port-scoped `host="*"` TCP allow fits
/// Landlock netport rules). The selection must not collapse to native
/// just because native is sufficient.
#[test]
fn run_default_is_auto_and_prefers_namespaced() {
    if !namespaced_capable() {
        return;
    }
    let Some(ip) = host_ipv4() else { return };
    let Some(srv) = start_echo_servers() else {
        return;
    };
    if fixture().is_none() {
        return;
    }
    let dir = launch_tempdir();
    // `host="*"` + port is the shape the native netport rules express
    // — a satisfiable-but-less-preferred policy for the auto choice.
    let policy = write_policy(
        dir.path(),
        "",
        &format!(
            "        allow host=\"*\" proto=\"tcp\" port={}\n        deny host=\"*\"\n",
            srv.tcp_port
        ),
    );
    let run = launch(
        dir.path(),
        &policy,
        None,
        None,
        None,
        &["tcp-echo".to_string(), format!("{ip}:{}", srv.tcp_port)],
    );
    assert_eq!(run.code, 0, "stderr: {}", run.stderr);
    let report = read_report(dir.path());
    assert_eq!(
        report.requested.as_deref(),
        Some("auto"),
        "a run with no --linux-mechanism must record the auto request"
    );
    assert_eq!(
        report.selected.as_deref(),
        Some("linux-namespaced"),
        "auto must prefer namespaced on a capable host even when native satisfies"
    );
}

/// `--linux-mechanism native` + a UDP-covered allow under deny-all:
/// the native route's datagram socket pin makes the grant dead
/// policy, so selection refuses *before spawn* — the workload never
/// runs and the audit carries no `server.connected`. An explicit
/// `native` request skips the capability probe, so this leg runs on
/// hosts without userns/netns support.
#[test]
fn native_refuses_udp_allow_before_spawn() {
    let Some(ip) = host_ipv4() else { return };
    let Some(srv) = start_echo_servers() else {
        return;
    };
    if fixture().is_none() {
        return;
    }
    let dir = launch_tempdir();
    let policy = write_policy(dir.path(), "", &allow_deny_rules(ip, "udp", srv.udp_port));
    let run = launch(
        dir.path(),
        &policy,
        Some("native"),
        None,
        None,
        &["udp-echo".to_string(), format!("{ip}:{}", srv.udp_port)],
    );
    assert_ne!(run.code, 0, "native must refuse; stderr: {}", run.stderr);
    assert!(
        run.stderr.contains("launch refused"),
        "refusal reason must reach stderr: {}",
        run.stderr
    );
    let report = read_report(dir.path());
    assert_eq!(report.requested.as_deref(), Some("native"));
    assert_eq!(
        report.selected.as_deref(),
        None,
        "a refused selection binds no mechanism"
    );
    assert_eq!(report.status.as_deref(), Some("failed"));
    assert!(
        report
            .detail
            .as_deref()
            .unwrap_or("")
            .contains("launch refused"),
        "result.detail must name the refusal: {:?}",
        report.detail
    );
    assert!(
        audit_lines(dir.path())
            .iter()
            .all(|l| !l.contains("server.connected")),
        "a refused launch must never spawn the workload"
    );
}

/// Environment probe for the procfs boot-evidence prerequisites,
/// implemented independently of the production generation path: statx
/// the `/proc` root and the `boot_id` object beneath it through the
/// fixed UAPI layout and compare the mount identities. The test gate
/// must decide from the environment — never from the outcome it gates
/// — so a production regression fails the test instead of skipping it.
fn proc_boot_evidence_available() -> bool {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    const STATX_INO_PROBE: libc::c_uint = 0x0000_0100;
    const STATX_MNT_ID_UNIQUE_PROBE: libc::c_uint = 0x0000_4000;
    // Fixed `struct statx` UAPI field offsets.
    const STX_MASK_OFF: usize = 0x00;
    const STX_INO_OFF: usize = 0x20;
    const STX_MNT_ID_OFF: usize = 0x90;

    fn statx_fields(fd: i32, mask: libc::c_uint) -> Option<(u32, u64, u64)> {
        let mut buf = [0u8; 0x100];
        // SAFETY: `buf` is a writable 0x100-byte statx buffer, the empty
        // path is statically valid, and AT_EMPTY_PATH queries the fd.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let rc = unsafe {
            libc::syscall(
                libc::SYS_statx,
                fd,
                c"".as_ptr(),
                libc::AT_EMPTY_PATH,
                mask,
                buf.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return None;
        }
        let stx_mask = u32::from_ne_bytes(buf[STX_MASK_OFF..STX_MASK_OFF + 4].try_into().ok()?);
        let ino = u64::from_ne_bytes(buf[STX_INO_OFF..STX_INO_OFF + 8].try_into().ok()?);
        let mnt = u64::from_ne_bytes(buf[STX_MNT_ID_OFF..STX_MNT_ID_OFF + 8].try_into().ok()?);
        Some((stx_mask, ino, mnt))
    }

    let Ok(proc) = std::fs::File::open("/proc") else {
        return false;
    };
    let mask = STATX_INO_PROBE | STATX_MNT_ID_UNIQUE_PROBE;
    let Some((root_mask, root_ino, root_mount)) = statx_fields(proc.as_raw_fd(), mask) else {
        return false;
    };
    if root_mask & mask != mask || root_ino != 1 {
        return false;
    }
    // SAFETY: the root fd stays alive for the call, the path is a static
    // NUL-terminated string, and openat does not consume the dirfd.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let raw = unsafe {
        libc::openat(
            proc.as_raw_fd(),
            c"sys/kernel/random/boot_id".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
    };
    if raw < 0 {
        return false;
    }
    // SAFETY: `raw` is the freshly returned descriptor, owned exactly once.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let boot = unsafe { OwnedFd::from_raw_fd(raw) };
    statx_fields(boot.as_raw_fd(), STATX_MNT_ID_UNIQUE_PROBE)
        .map(|(m, _, id)| {
            m & STATX_MNT_ID_UNIQUE_PROBE == STATX_MNT_ID_UNIQUE_PROBE && id == root_mount
        })
        .unwrap_or(false)
}

/// A `/proc` fs grant can never carry into a namespaced launch —
/// init mounts a fresh procfs whose objects are not the approved
/// ones. Selection must screen the spelling up front (rather than
/// let init's commitment check surface it as the opaque
/// `filesystem grants changed before namespaced launch`): explicit
/// `namespaced` refuses naming the grant, and the workload never
/// spawns.
///
/// The leg needs the `/proc` grant's approval digest to pass policy
/// authorization — authorization runs before selection, so without
/// the digest the refusal would name provenance instead of the
/// procfs screen. The digest exists exactly when the host procfs can
/// supply boot evidence, which is what the gate probes.
#[test]
fn namespaced_refuses_proc_rooted_grant_before_spawn() {
    if !namespaced_capable() {
        return;
    }
    if !proc_boot_evidence_available() {
        common::skip_e2e_test(
            "host procfs cannot supply boot evidence (no unique mount IDs or masked boot_id)",
        );
        return;
    }
    let Some(ip) = host_ipv4() else { return };
    let Some(srv) = start_echo_servers() else {
        return;
    };
    if fixture().is_none() {
        return;
    }
    let dir = launch_tempdir();
    let policy = write_policy(
        dir.path(),
        "        allow \"/proc\" mode=\"read\"\n",
        &allow_deny_rules(ip, "udp", srv.udp_port),
    );
    let run = launch(
        dir.path(),
        &policy,
        Some("namespaced"),
        None,
        None,
        &["udp-echo".to_string(), format!("{ip}:{}", srv.udp_port)],
    );
    assert_ne!(
        run.code, 0,
        "namespaced must refuse a /proc-rooted grant; stderr: {}",
        run.stderr
    );
    assert!(
        run.stderr.contains("launch refused") && run.stderr.contains("procfs"),
        "refusal detail must name the replaced procfs: {}",
        run.stderr
    );
    assert!(
        !run.stderr.contains("filesystem grants changed"),
        "the screening must fire before init's commitment backstop: {}",
        run.stderr
    );
    let report = read_report(dir.path());
    assert_eq!(report.requested.as_deref(), Some("namespaced"));
    assert_eq!(report.selected.as_deref(), None);
    assert!(
        audit_lines(dir.path())
            .iter()
            .all(|l| !l.contains("server.connected")),
        "a refused launch must never spawn the workload"
    );
}

/// `--linux-mechanism namespaced` + a policy the route cannot satisfy
/// (an fs grant rooted under `/run`, which init covers with a private
/// tmpfs): the launch refuses — explicit mechanism requests never fall
/// back to another mechanism.
#[test]
fn namespaced_refuses_unsatisfiable_policy_without_fallback() {
    if !namespaced_capable() {
        return;
    }
    let Some(ip) = host_ipv4() else { return };
    let Some(srv) = start_echo_servers() else {
        return;
    };
    if fixture().is_none() {
        return;
    }
    let dir = launch_tempdir();
    // `/run` is masked unconditionally (unlike `/tmp`, whose mask
    // depends on the resolv.conf redirect) — the violation fires on
    // every host, container or not.
    let policy = write_policy(
        dir.path(),
        "        allow \"/run/mcp-writ-e2e-masked\" mode=\"read\"\n",
        &allow_deny_rules(ip, "udp", srv.udp_port),
    );
    let run = launch(
        dir.path(),
        &policy,
        Some("namespaced"),
        None,
        None,
        &["udp-echo".to_string(), format!("{ip}:{}", srv.udp_port)],
    );
    assert_ne!(
        run.code, 0,
        "namespaced must refuse a masked-tree grant; stderr: {}",
        run.stderr
    );
    assert!(
        run.stderr.contains("launch refused") && run.stderr.contains("masked tree"),
        "refusal detail must name the masked-tree violation: {}",
        run.stderr
    );
    let report = read_report(dir.path());
    assert_eq!(report.requested.as_deref(), Some("namespaced"));
    assert_eq!(report.selected.as_deref(), None);
    assert_eq!(report.status.as_deref(), Some("failed"));
    assert!(
        audit_lines(dir.path())
            .iter()
            .all(|l| !l.contains("server.connected")),
        "a refused launch must never spawn the workload"
    );
}

/// PR-05 — an unpinned executable under `/tmp` used to reach
/// namespaced init and die at `ERR exec errno=2`: init covers `/tmp`
/// with a private tmpfs to host the resolv.conf bind-mount source,
/// hiding the image before exec. The selection now screens the
/// resolved executable (and the first payload argument) against the
/// masked roots before spawn: `--linux-mechanism namespaced` refuses
/// with the `workload_masked` token, and `auto` falls back to native —
/// the launch still runs.
///
/// `MCP_WRIT_NS_FORCE_TMP_MASK=1` pins the masking decision regardless
/// of how this host's `/etc/resolv.conf` resolves — the bind branch is
/// environment-dependent (a host whose resolver already lives under
/// `/run` mounts no `/tmp` tmpfs) — and the parent forwards the flag
/// to init so the real mount sequence takes the same branch. Both
/// reads are debug-build-only, matching the dev-profile binary this
/// target drives.
#[test]
fn masked_tmp_workload_is_screened_before_spawn() {
    if !namespaced_capable() {
        return;
    }
    let Some(ip) = host_ipv4() else { return };
    let Some(srv) = start_echo_servers() else {
        return;
    };
    let Some(bin) = fixture() else { return };

    // Copy the fixture under `/tmp` — the tree init masks when the
    // resolv.conf redirect takes its bind-mount branch. A per-pid name
    // keeps parallel runs from colliding; `fs::copy` carries the exec
    // mode over.
    let masked_exe = PathBuf::from(format!("/tmp/mcp-writ-e2e-masked-{}", std::process::id()));
    std::fs::copy(&bin, &masked_exe).expect("copy fixture under /tmp");
    let force: &[(&str, &str)] = &[("MCP_WRIT_NS_FORCE_TMP_MASK", "1")];
    let rules = format!(
        "        allow host=\"*\" proto=\"tcp\" port={}\n        deny host=\"*\"\n",
        srv.tcp_port
    );

    // Leg 1 — explicit `namespaced`: refused before spawn, naming the
    // masked root; the workload never exists and no `server.connected`
    // audit record is written.
    let dir = launch_tempdir();
    let policy = write_policy(dir.path(), "", &rules);
    let run = launch_env(
        dir.path(),
        &policy,
        Some("namespaced"),
        None,
        None,
        &["tcp-echo".to_string(), format!("{ip}:{}", srv.tcp_port)],
        masked_exe.clone(),
        force,
        |_| Ok(()),
    );
    assert_ne!(
        run.code, 0,
        "namespaced must refuse the masked workload; stderr: {}",
        run.stderr
    );
    assert!(
        run.stderr.contains("masked tree"),
        "the refusal must name the masked tree: {}",
        run.stderr
    );
    let report = read_report(dir.path());
    assert_eq!(report.requested.as_deref(), Some("namespaced"));
    assert_eq!(report.selected.as_deref(), None);
    assert_eq!(report.status.as_deref(), Some("failed"));
    assert!(
        report.missing.iter().any(|m| m == "workload_masked:/tmp"),
        "the mechanism record must carry the workload_masked token: {:?}",
        report.missing
    );
    assert!(
        audit_lines(dir.path())
            .iter()
            .all(|l| !l.contains("server.connected")),
        "a refused launch must never spawn the workload"
    );

    // Leg 2 — `auto`: the same masked workload falls back to native
    // (the port-scoped TCP allow is native-satisfiable). The selection
    // evidence — native pick, masked token on `missing`, reason naming
    // the blocked root — is the PR-05 contract and holds whether or
    // not this host can then launch native (a host whose cgroup v2
    // hierarchy is unwritable refuses the native launch itself, which
    // is a separate environmental verdict); on a native-capable host
    // the workload also runs and the spawn record names the masked
    // root. Without a mounted hierarchy native is never selectable.
    if !common::linux_cgroup_v2_mounted() {
        let _ = std::fs::remove_file(&masked_exe);
        common::skip_e2e_test("falling back to native requires a mounted cgroup v2 hierarchy");
        return;
    }
    let dir = launch_tempdir();
    let policy = write_policy(dir.path(), "", &rules);
    let run = launch_env(
        dir.path(),
        &policy,
        Some("auto"),
        None,
        None,
        &["tcp-echo".to_string(), format!("{ip}:{}", srv.tcp_port)],
        masked_exe.clone(),
        force,
        |_| Ok(()),
    );
    let report = read_report(dir.path());
    assert_eq!(report.requested.as_deref(), Some("auto"));
    assert_eq!(
        report.selected.as_deref(),
        Some("linux-native"),
        "auto must fall back to native for a masked workload; stderr: {}",
        run.stderr
    );
    assert!(
        report.missing.iter().any(|m| m == "workload_masked:/tmp"),
        "the auto→native record must keep the token: {:?}",
        report.missing
    );
    assert!(
        report
            .reason
            .as_deref()
            .unwrap_or("")
            .contains("workload_masked:/tmp"),
        "the reason names why namespaced was out: {:?}",
        report.reason
    );
    if run.code == 0 {
        assert_eq!(report.status.as_deref(), Some("exited"));
        assert!(
            audit_lines(dir.path())
                .iter()
                .any(|l| l.contains("server.connected") && l.contains("workload_masked:/tmp")),
            "the spawn record must name the masked root"
        );
    } else {
        // The fallback decision is already proven — the failure must
        // be the native launch's own refusal (e.g. no writable cgroup
        // v2 boundary on this host): the masked workload namespaced
        // could never exec is visible on the unmasked route, so a
        // native-side refusal is environmental, not the screen.
        assert_eq!(report.status.as_deref(), Some("failed"));
        assert!(
            run.stderr.contains("failed to spawn"),
            "the failure is the native launch's own, not selection: {}",
            run.stderr
        );
    }

    let _ = std::fs::remove_file(&masked_exe);
}

/// The previously unverified leg from
/// `docs/validation/linux-namespaced-proxy.md`: force the egress proxy
/// task to end while a `udp-loop` flow is active. The supervision loss
/// is fail-closed — the workload is killed, `run` exits nonzero, the
/// report records `proxy_lost`, and the audit closes with
/// `reason=supervision_lost`. There is no degraded/native continuation.
#[test]
fn proxy_loss_during_active_udp_traffic_kills_workload() {
    if !namespaced_capable() {
        return;
    }
    let Some(ip) = host_ipv4() else { return };
    let Some(srv) = start_echo_servers() else {
        return;
    };
    if fixture().is_none() {
        return;
    }
    let dir = launch_tempdir();
    let policy = write_policy(dir.path(), "", &allow_deny_rules(ip, "udp", srv.udp_port));
    // 3000 ms: the kill timer counts from proxy-task spawn — *before*
    // the GO handshake, init re-exec, and workload exec — while the
    // first `NETPROBE-HB` lands ~1 s into the loop (20 sends at 50 ms).
    // The wider margin absorbs slow CI startup and still ends the proxy
    // mid-traffic: the run fails on the proxy arm, not on a workload
    // that had already finished.
    let run = launch(
        dir.path(),
        &policy,
        Some("namespaced"),
        Some(3000),
        None,
        &[
            "udp-loop".to_string(),
            format!("{ip}:{}", srv.udp_port),
            "e2e".to_string(),
        ],
    );
    assert_ne!(
        run.code, 0,
        "supervision loss must fail the run, not degrade: stderr {}",
        run.stderr
    );
    assert!(
        run.stderr.contains("NETPROBE-HB"),
        "the workload must have been mid-traffic when the proxy died: {}",
        run.stderr
    );
    let report = read_report(dir.path());
    assert_eq!(report.selected.as_deref(), Some("linux-namespaced"));
    assert_eq!(report.status.as_deref(), Some("failed"));
    let ns = ns_of(&report);
    assert_eq!(
        ns.proxy_lost,
        Some(true),
        "the report must record the supervision loss"
    );
    assert!(
        ns.udp_datagrams >= 1,
        "datagrams must have flowed before the proxy ended"
    );
    assert!(
        !audit_matching(dir.path(), "server.disconnected", "reason=supervision_lost").is_empty(),
        "audit must close the session as a supervision loss"
    );
}

// ─── PR-26a: IPv6 dual-stack legs ────────────────────────────────────
//
// A host without global v6 still runs every leg except
// `namespaced_ipv6_flows_allowed_on_v6_host`: the DNS leg terminates
// inside the gate (v6 packets both ways, no host v6 route needed),
// the denied legs exercise classify+verdict, and the open-posture
// allow legs prove the *verdict* is family-generic — the subsequent
// host-side dial fails closed per flow, which is exactly the spec's
// "v6 到達性が無い宛先は当該フローのみ拒否".

/// AAAA resolution → TTL-scoped v6 grant → grant-authorized v6 flow.
/// The workload resolves `v6ok.example` through the in-netns
/// `resolv.conf` (its v6 nameserver spelling reaches the same port-53
/// intercept), the gate forwards over a real v6 upstream socket to
/// the mock resolver on `[::1]`, and the minted `2001:db8::5` grant
/// is the flow's only authority — the audit `network_allowed` with
/// `basis=allowlist-grant` is the proof the grant reached the
/// evaluator. The parent-side dial to the doc-net v6 fails closed
/// (RST) on a host without a v6 route to it — per-flow refusal, not
/// a launch failure.
#[test]
fn namespaced_ipv6_dns_aaaa_mints_and_consumes_grant() {
    if !namespaced_capable() {
        return;
    }
    let Some(dns) = start_mock_dns() else {
        return;
    };
    if fixture().is_none() {
        return;
    }
    let dir = launch_tempdir();
    let policy = write_policy(
        dir.path(),
        "",
        "        allow host=\"v6ok.example\"\n        deny host=\"*\"\n",
    );
    let run = launch(
        dir.path(),
        &policy,
        Some("namespaced"),
        None,
        Some(dns.addr.to_string()),
        &["dns6-flow".to_string(), "v6ok.example:443".to_string()],
    );
    assert_eq!(
        run.code, 1,
        "the allowed-but-unreachable v6 dial must fail closed; stderr: {}",
        run.stderr
    );
    assert!(
        run.stderr.contains(&format!("RESOLVED {MOCK_DNS_AAAA}")),
        "the workload must log the AAAA answer it received: {}",
        run.stderr
    );
    let report = read_report(dir.path());
    assert_eq!(report.selected.as_deref(), Some("linux-namespaced"));
    let ns = ns_of(&report);
    assert!(ns.dns_queries >= 1, "the intercepted query must be counted");
    assert!(
        !audit_matching(dir.path(), "sandbox.network_resolved", "name=v6ok.example").is_empty(),
        "audit must carry the gate's resolution record"
    );
    assert!(
        !audit_matching(
            dir.path(),
            "sandbox.network_resolved",
            &format!("addrs=[{MOCK_DNS_AAAA}")
        )
        .is_empty(),
        "the resolution record must name the AAAA answer"
    );
    let allowed = audit_matching(
        dir.path(),
        "sandbox.network_allowed",
        &format!("dest={MOCK_DNS_AAAA}"),
    );
    assert!(
        !allowed.is_empty() && allowed.iter().any(|l| l.contains("basis=allowlist-grant")),
        "the minted v6 grant must authorize the flow: {allowed:?}"
    );
}

/// Configured NAT64, end to end through the embedded gate: the AAAA
/// answer is the pre-translation spelling, but the minted grant is for
/// the embedded IPv4 endpoint. The namespaced evaluator must canonicalize
/// the packet destination to the same endpoint before grant lookup —
/// without that shared canonical form the flow is denied even though DNS
/// resolution succeeded.
#[test]
fn namespaced_configured_nat64_dns_grant_uses_embedded_endpoint() {
    if !namespaced_capable() {
        return;
    }
    let Some(dns) = start_mock_dns() else {
        return;
    };
    if fixture().is_none() {
        return;
    }
    let dir = launch_tempdir();
    let policy = write_policy_version(
        dir.path(),
        "",
        &format!(
            "        nat64 \"2001:db8:ffff::/96\"\n        allow host=\"{NAT64_QUERY_NAME}\"\n        deny host=\"*\"\n"
        ),
        3,
    );
    let run = launch(
        dir.path(),
        &policy,
        Some("namespaced"),
        None,
        Some(dns.addr.to_string()),
        &["dns6-flow".to_string(), format!("{NAT64_QUERY_NAME}:443")],
    );
    assert!(
        run.stderr.contains(&format!("RESOLVED {MOCK_NAT64_AAAA}")),
        "the workload must receive the configured-NAT64 AAAA: {}",
        run.stderr
    );
    assert!(
        !audit_matching(
            dir.path(),
            "sandbox.network_resolved",
            &format!("addrs=[{MOCK_NAT64_AAAA}")
        )
        .is_empty(),
        "the gate must relay the configured-NAT64 answer"
    );
    let allowed = audit_matching(
        dir.path(),
        "sandbox.network_allowed",
        &format!("dest={MOCK_NAT64_AAAA}"),
    );
    assert!(
        !allowed.is_empty() && allowed.iter().any(|l| l.contains("basis=allowlist-grant")),
        "the endpoint-keyed DNS grant must authorize the written NAT64 flow: {allowed:?}"
    );
    assert!(
        audit_matching(
            dir.path(),
            "sandbox.network_denied",
            &format!("dest={MOCK_NAT64_AAAA}")
        )
        .is_empty(),
        "a successful endpoint grant must not be re-denied as a bare v6 spelling"
    );
}

/// A v4 CIDR deny binds the embedded endpoint of a configured NAT64
/// spelling in the namespaced packet path. The open v6 posture would
/// carry the untranslated spelling, so the `deny-cidr` audit is the
/// evidence that canonicalization ran before the verdict.
#[test]
fn namespaced_configured_nat64_v4_deny_refuses_translation_spelling() {
    if !namespaced_capable() || !ipv6_family_or_skip() {
        return;
    }
    if fixture().is_none() {
        return;
    }
    let dir = launch_tempdir();
    let policy = write_policy_version(
        dir.path(),
        "",
        "        nat64 \"2001:db8:ffff::/96\"\n        allow host=\"*\"\n        deny cidr=\"203.0.113.0/24\"\n",
        3,
    );
    let run = launch(
        dir.path(),
        &policy,
        Some("namespaced"),
        None,
        None,
        &["udp6-echo".to_string(), format!("[{MOCK_NAT64_AAAA}]:9")],
    );
    assert_eq!(
        run.code, 11,
        "the denied datagram must drop rather than reach a host-side dial: {}",
        run.stderr
    );
    let denied = audit_matching(
        dir.path(),
        "sandbox.network_denied",
        &format!("dest={MOCK_NAT64_AAAA}"),
    );
    assert!(
        !denied.is_empty()
            && denied
                .iter()
                .any(|l| l.contains("decision=deny-cidr") && l.contains("203.0.113.0/24")),
        "the v4 endpoint deny must decide the NAT64 flow: {denied:?}"
    );
}

/// `deny host=<v6>` on a UDP datagram — the v6 packet is classified,
/// the verdict refuses it, and the drop is counted; the audit names
/// the v6 spelling the workload dialed.
#[test]
fn namespaced_ipv6_udp_deny_drops_and_audits() {
    if !namespaced_capable() || !ipv6_family_or_skip() {
        return;
    }
    if fixture().is_none() {
        return;
    }
    let dir = launch_tempdir();
    let denied6 = "2001:db8::9".parse::<Ipv6Addr>().unwrap();
    let policy = write_policy(
        dir.path(),
        "",
        "        allow host=\"*\"\n        deny host=\"2001:db8::9\"\n",
    );
    // Port 9 (discard), not 53 — while a DNS upstream exists on the
    // host the gate intercepts :53 before the destination evaluator
    // ever sees the datagram; any other port keeps the flow on the
    // per-datagram verdict this leg asserts.
    let run = launch(
        dir.path(),
        &policy,
        Some("namespaced"),
        None,
        None,
        &["udp6-echo".to_string(), format!("[{denied6}]:9")],
    );
    assert_eq!(
        run.code, 11,
        "a denied datagram drops silently — the workload sees a timeout: {}",
        run.stderr
    );
    let report = read_report(dir.path());
    let ns = ns_of(&report);
    assert!(ns.udp_datagrams >= 1, "the v6 datagram must be classified");
    assert!(ns.udp_denied >= 1, "the v6 deny must be counted");
    assert!(
        !audit_matching(
            dir.path(),
            "sandbox.network_denied",
            &format!("dest={denied6}")
        )
        .is_empty(),
        "audit must carry the v6 deny verdict"
    );
}

/// Open-posture `allow host="*"` covers a pure-v6 destination: the
/// verdict is `open`-basis allow, the authorize record is durable,
/// and only the host-side dial fails — fail-closed *per flow*, with
/// v4 traffic unaffected. On a v6-less host this is the spec's
/// "当該フローのみ拒否"; on a v6-capable host the dial still fails
/// because `2001:db8::5` is a doc-net spelling nobody answers.
#[test]
fn namespaced_ipv6_allow_verdict_dial_fails_closed() {
    if !namespaced_capable() || !ipv6_family_or_skip() {
        return;
    }
    if fixture().is_none() {
        return;
    }
    let dir = launch_tempdir();
    let dest6 = "2001:db8::5".parse::<Ipv6Addr>().unwrap();
    let policy = write_policy(dir.path(), "", "        allow host=\"*\"\n");
    let run = launch(
        dir.path(),
        &policy,
        Some("namespaced"),
        None,
        None,
        &["tcp6-echo".to_string(), format!("[{dest6}]:443")],
    );
    // Exit 1 or 2 — the race is timing: the DNAT listener completes
    // the handshake eagerly, then the failed host-side dial resets the
    // flow; whether the RST lands inside connect() (1) or at the
    // write/echo (2) depends on scheduling. Both prove the flow died.
    assert!(
        run.code == 1 || run.code == 2,
        "the flow's verdict is allow; the v6-less dial fails closed: {}",
        run.stderr
    );
    let report = read_report(dir.path());
    let ns = ns_of(&report);
    assert!(
        ns.tcp_accepted >= 1,
        "the v6 SYN must be DNAT'd, accepted, and verdict-allowed"
    );
    assert!(
        !audit_matching(
            dir.path(),
            "sandbox.network_allowed",
            &format!("dest={dest6}")
        )
        .is_empty(),
        "audit must carry the v6 allow verdict"
    );
}

/// A destination-scoped v6 *allow* on a host with no route to it is
/// dead policy: the flow would fail at every dial, so selection must
/// refuse with a named reason — never launch and silently blackhole.
/// Only meaningful on a host that truly lacks v6 reachability; skips
/// where a global-v6 route exists (there the same policy selects).
#[test]
fn namespaced_refuses_v6_allow_when_host_cannot_route_it() {
    // Same env-scope gate: on a v6-capable host the policy below is
    // satisfiable, so there is nothing to refuse — skip silently.
    if v6_globally_routable() {
        eprintln!("skip: host has a global-v6 route — unreachable-v6 refusal leg does not apply");
        return;
    }
    if !namespaced_capable() {
        return;
    }
    if fixture().is_none() {
        return;
    }
    let dir = launch_tempdir();
    let policy = write_policy(
        dir.path(),
        "",
        "        allow host=\"2001:db8::5\" proto=\"tcp\" port=443\n        deny host=\"*\"\n",
    );
    let run = launch(
        dir.path(),
        &policy,
        Some("namespaced"),
        None,
        None,
        &["tcp6-echo".to_string(), "[2001:db8::5]:443".to_string()],
    );
    assert_ne!(
        run.code, 0,
        "a v6 allow on a v6-less host must refuse the launch: stderr {}",
        run.stderr
    );
    assert!(
        run.stderr.contains("launch refused"),
        "refusal must reach stderr: {}",
        run.stderr
    );
    let report = read_report(dir.path());
    assert!(
        report.violations.iter().any(|v| v.contains("IPv6")),
        "the refusal must name the unroutable v6 destination: {:?}",
        report.violations
    );
    assert_eq!(report.selected.as_deref(), None);
    assert_eq!(report.status.as_deref(), Some("failed"));
    assert!(
        audit_lines(dir.path())
            .iter()
            .all(|l| !l.contains("server.connected")),
        "a refused launch must never spawn the workload"
    );
}

/// Environment-dependent leg (spec: 外部 v6 宛は環境依存レグとして分
/// 離): a real v6 allowed flow needs a host-owned v6 address — the
/// workload dials the host's own routable v6, the proxy splices the
/// flow to the echo server over the host's real v6 stack. Skips on a
/// v6-less host (WSL2 default); `MCP_WRIT_REQUIRE_E2E_TESTS` still
/// forces the *prerequisite* failures to be loud, not the env shape.
#[test]
fn namespaced_ipv6_flows_allowed_on_v6_host() {
    if !namespaced_capable() {
        return;
    }
    // These two gates skip silently rather than via
    // `common::skip_e2e_test`: an absent host v6 is this leg's declared
    // environment scope, not a missing prerequisite — REQUIRE_E2E
    // must not turn "the host genuinely has no v6" into a failure.
    let Some(v6) = host_ipv6() else {
        eprintln!("skip: no host-owned global/ULA IPv6 — external-v6 leg");
        return;
    };
    if !v6_globally_routable() {
        eprintln!("skip: host v6 address exists but no v6 route — external-v6 leg");
        return;
    }
    if fixture().is_none() {
        return;
    }
    // v6-wildcard echo servers: the proxy's parent-side relay connects
    // to this host's own v6 address, exercising the real v6 data path.
    let udp = match UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)) {
        Ok(s) => s,
        Err(e) => {
            common::skip_e2e_test(&format!("v6 udp echo bind failed: {e}"));
            return;
        }
    };
    let tcp = match TcpListener::bind((Ipv6Addr::UNSPECIFIED, 0)) {
        Ok(l) => l,
        Err(e) => {
            common::skip_e2e_test(&format!("v6 tcp echo bind failed: {e}"));
            return;
        }
    };
    let udp_port = udp.local_addr().unwrap().port();
    let tcp_port = tcp.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = udp.recv_from(&mut buf) {
            let _ = udp.send_to(&buf[..n], from);
        }
    });
    std::thread::spawn(move || {
        for stream in tcp.incoming().flatten() {
            std::thread::spawn(move || {
                let mut s = stream;
                let mut peer = match s.try_clone() {
                    Ok(p) => p,
                    Err(_) => return,
                };
                let _ = std::io::copy(&mut peer, &mut s);
            });
        }
    });
    let dir = launch_tempdir();
    let policy = write_policy(
        dir.path(),
        "",
        &format!("        allow host=\"{v6}\" proto=\"any\"\n        deny host=\"*\"\n"),
    );
    // UDP allow+deny: the allowed datagram echoes over the real v6
    // path; a denied v6 spelling drops.
    let denied6 = "2001:db8::9";
    let run = launch(
        dir.path(),
        &policy,
        Some("namespaced"),
        None,
        None,
        &[
            "udp6-two".to_string(),
            format!("[{v6}]:{udp_port}"),
            format!("[{denied6}]:{udp_port}"),
        ],
    );
    assert_eq!(run.code, 0, "v6 udp allow+deny legs: {}", run.stderr);
    let report = read_report(dir.path());
    let ns = ns_of(&report);
    assert!(ns.udp_datagrams >= 2, "both v6 datagrams must classify");
    assert!(ns.udp_denied >= 1, "the denied v6 datagram must count");
    assert!(
        !audit_matching(
            dir.path(),
            "sandbox.network_denied",
            &format!("dest={denied6}")
        )
        .is_empty(),
        "audit must carry the denied v6 verdict"
    );
    // TCP allow: the v6 SYN splices to the echo server.
    let dir = launch_tempdir();
    let policy = write_policy(
        dir.path(),
        "",
        &format!(
            "        allow host=\"{v6}\" proto=\"tcp\" port={tcp_port}\n        deny host=\"*\"\n"
        ),
    );
    let run = launch(
        dir.path(),
        &policy,
        Some("namespaced"),
        None,
        None,
        &["tcp6-echo".to_string(), format!("[{v6}]:{tcp_port}")],
    );
    assert_eq!(run.code, 0, "v6 tcp allow leg: {}", run.stderr);
    let report = read_report(dir.path());
    let ns = ns_of(&report);
    assert!(
        ns.tcp_accepted >= 1,
        "the v6 connect must be spliced over the host's v6 stack"
    );
    assert!(
        !audit_matching(dir.path(), "sandbox.network_allowed", &format!("dest={v6}")).is_empty(),
        "audit must carry the allowed v6 flow"
    );
}

//! `unotify-run` e2e workload — the fd-substitution attacker. Connects
//! a TCP socket to `argv[1]` while a sibling thread, released by the
//! trigger file `argv[2]` appearing, `dup2`s a *second* TCP socket over
//! the same fd *number*. The supervisor pins the socket object at
//! notification time, so a verdict made on the first object must be
//! enforced on that same object no matter what the number names
//! afterwards. A supervisor that re-resolved the fd number at emulation
//! time would connect the substituted object instead.
//!
//! The substitute is TCP rather than UDP/SCTP for fixture reasons only:
//! the sandbox pins `socket(2)` creation to SOCK_STREAM, and object
//! identity — not transport confusion — is what this probe discriminates
//! (transport classification is covered by unit tests).
//!
//! The fixture witnesses *which object* got connected from inside the
//! child — no listener, no network assumption beyond a route: once a
//! connect is initiated on a socket the kernel autobinds an ephemeral
//! local port, so `getsockname` returning a nonzero port on
//!
//! - `tcp-copy` (a `dup` of the original object taken before the swap)
//!   means the pinned object was connected — the correct outcome, and
//! - `sub` (a second reference to the substituted object) means the
//!   emulation followed the fd *number* — the attack.
//!
//! Correct supervision prints `tcp-copy=connecting sub-object=virgin`;
//! the attack prints `tcp-copy=virgin sub-object=connecting`.
//!
//! Synchronization is deterministic, never timing-based: the harness
//! creates the trigger file only after the supervisor's deferral
//! acknowledgment (which already implies the pin), so the substitution
//! is guaranteed to land after the pin and before the emulation. The
//! parked `connect` never completes inside the test window (the target
//! is blackholed TEST-NET space) — once the witnesses print, the
//! sibling exits the process.
//!
//! Compiled with plain `rustc` by `tests/unotify_e2e.rs` (no crate
//! deps — the fixture must not assume the workspace), default edition.

use std::io::Write;

extern "C" {
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn connect(fd: i32, addr: *const u8, len: u32) -> i32;
    fn dup(oldfd: i32) -> i32;
    fn dup2(oldfd: i32, newfd: i32) -> i32;
    fn access(path: *const u8, mode: i32) -> i32;
    fn getsockname(fd: i32, addr: *mut u8, len: *mut u32) -> i32;
    fn __errno_location() -> *mut i32;
}

const AF_INET: i32 = 2;
const SOCK_STREAM: i32 = 1;

fn errno() -> i32 {
    unsafe { *__errno_location() }
}

/// Local port the socket is bound to (`sockaddr_in` bytes 2..4, BE) —
/// nonzero once a connect initiated the autobind, zero on a virgin
/// socket.
fn local_port(fd: i32) -> u16 {
    let mut sa = [0u8; 16];
    let mut len = 16u32;
    if unsafe { getsockname(fd, sa.as_mut_ptr(), &mut len) } != 0 {
        return 0;
    }
    u16::from_be_bytes([sa[2], sa[3]])
}

fn main() {
    let mut args = std::env::args();
    let _ = args.next();
    let (addr, trigger) = match (args.next(), args.next()) {
        (Some(a), Some(t)) => (a, t),
        _ => {
            eprintln!("usage: fd_swap_probe <ip:port> <trigger-file>");
            std::process::exit(2);
        }
    };
    let mut parts = addr.split(':');
    let ip: Vec<u8> = parts
        .next()
        .unwrap_or("")
        .split('.')
        .map(|o| o.parse::<u8>().unwrap_or(0))
        .collect();
    if ip.len() != 4 {
        eprintln!("v4 address required");
        std::process::exit(2);
    }
    let port: u16 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);

    let tcp = unsafe { socket(AF_INET, SOCK_STREAM, 0) };
    let sub = unsafe { socket(AF_INET, SOCK_STREAM, 0) };
    // A second reference to the original object — it survives the
    // substitution and witnesses whether *it* got connected.
    let tcp_copy = unsafe { dup(tcp) };
    if tcp < 0 || sub < 0 || tcp_copy < 0 {
        eprintln!("socket creation failed");
        std::process::exit(1);
    }

    let mut trigger_c = trigger.into_bytes();
    trigger_c.push(0);
    // Shared with main: once `connect` returns, the witness must not
    // cut the process out from under the join — it reports and lets
    // main exit instead. While connect is still parked, the witness
    // keeps its license to terminate the process.
    let connect_done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let witness_done = connect_done.clone();
    let swapper = std::thread::spawn(move || {
        // The harness creates the trigger only after the deferral
        // acknowledgment — i.e. after the pin — so this substitution
        // provably lands between pin and emulation. The wait is
        // bounded: a connect answered without a deferral means no
        // trigger ever appears, and the join in main must not hang.
        let trigger_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut triggered = false;
        while std::time::Instant::now() < trigger_deadline {
            if unsafe { access(trigger_c.as_ptr(), 0) } == 0 {
                triggered = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        if !triggered {
            println!("no-trigger-before-deadline");
            let _ = std::io::stdout().flush();
            if witness_done.load(std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            std::process::exit(0);
        }
        if unsafe { dup2(sub, tcp) } != tcp {
            eprintln!("dup2 substitution failed: errno={}", errno());
            std::process::exit(1);
        }
        println!("swapped");
        let _ = std::io::stdout().flush();
        // Poll both objects for the autobind the emulated connect
        // produces — emulation timing is load-dependent, so a fixed
        // sleep would read premature virgin/virgin witnesses on a
        // loaded machine. The first transition decides: the emulation
        // connects exactly one object, so no ambiguity is possible.
        let poll_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let pinned = local_port(tcp_copy) != 0;
            let substituted = local_port(sub) != 0;
            if pinned || substituted || std::time::Instant::now() >= poll_deadline {
                let pinned_state = if pinned { "connecting" } else { "virgin" };
                let sub_state = if substituted { "connecting" } else { "virgin" };
                println!("tcp-copy={pinned_state} sub-object={sub_state}");
                let _ = std::io::stdout().flush();
                if witness_done.load(std::sync::atomic::Ordering::SeqCst) {
                    return;
                }
                // The parked connect never answers inside the test
                // window — the witnesses are in, so the workload's
                // job is done.
                std::process::exit(0);
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    });

    // sockaddr_in: family (native-endian u16), port (BE), addr (BE).
    let mut sa = [0u8; 16];
    sa[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
    sa[2..4].copy_from_slice(&port.to_be_bytes());
    sa[4..8].copy_from_slice(&[ip[0], ip[1], ip[2], ip[3]]);

    let rc = unsafe { connect(tcp, sa.as_ptr(), 16) };
    // Unreachable in the test flow — the supervisor's emulation of a
    // blackholed TEST-NET target outlives the witness window. If the
    // connect ever does answer (an outright denial, a fast error),
    // the witnesses still matter for diagnosis: mark completion so
    // the witness reports instead of terminating the process, then
    // join it — the witness work is bounded at every step, so the
    // join cannot hang.
    connect_done.store(true, std::sync::atomic::Ordering::SeqCst);
    let e = if rc < 0 { errno() } else { 0 };
    println!("connect-result errno={e}");
    let _ = std::io::stdout().flush();
    let _ = swapper.join();
}

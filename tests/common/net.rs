//! Loopback addresses for listeners that a test starts itself.

use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};

/// A UDP and a TCP socket on one loopback port, as the DNS gate has them.
/// `None` when the host has no such port.
///
/// Windows can reserve whole blocks of ports for one transport (`netsh int
/// ipv4 show excludedportrange`), and the ports the system itself picks
/// follow each other, so all of them can lie in one block. The candidates
/// here are far apart, and below the range systems pick from.
pub fn bind_udp_tcp() -> Option<(UdpSocket, TcpListener)> {
    const FIRST: u32 = 10_000;
    const COUNT: u32 = 22_000;
    // Shares no factor with COUNT, so every port has its turn.
    const STEP: u32 = 13_597;
    static TURN: AtomicU32 = AtomicU32::new(0);
    (0..64).find_map(|_| {
        let turn = TURN.fetch_add(1, Ordering::Relaxed) % COUNT;
        let port = FIRST + (std::process::id() % COUNT + turn * STEP) % COUNT;
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port as u16));
        let udp = UdpSocket::bind(addr).ok()?;
        Some((udp, TcpListener::bind(addr).ok()?))
    })
}

/// An address [`bind_udp_tcp`] just found free, for a gate that binds it
/// itself. Another process can still take the port before that.
pub fn free_udp_tcp_addr() -> Option<SocketAddr> {
    bind_udp_tcp()?.0.local_addr().ok()
}

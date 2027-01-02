//! The name server of one supervised process. Everything the process sends to
//! port 53 comes here instead, so that an allowed name opens the addresses it
//! has, for this process only.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::{AbortHandle, JoinSet};

use crate::dnsgate::server::{QueryCore, read_frame, write_frame};

/// The port that is redirected.
pub(super) const PORT: u16 = 53;

const MAX_CONNECTIONS: usize = 32;
const IDLE: Duration = Duration::from_secs(30);

/// The name servers of all supervised processes here. A process may use its
/// own only, and only by asking for port 53.
static IN_USE: Mutex<Vec<u16>> = Mutex::new(Vec::new());

pub(super) struct NameServer {
    pub(super) udp: SocketAddr,
    pub(super) tcp: SocketAddr,
    tasks: [AbortHandle; 2],
}

impl NameServer {
    /// Needs a Tokio runtime.
    pub(super) fn start(core: QueryCore) -> std::io::Result<Self> {
        let local = (Ipv4Addr::LOCALHOST, 0);
        let udp = std::net::UdpSocket::bind(local)?;
        udp.set_nonblocking(true)?;
        let tcp = std::net::TcpListener::bind(local)?;
        tcp.set_nonblocking(true)?;
        let (udp, tcp) = (UdpSocket::from_std(udp)?, TcpListener::from_std(tcp)?);
        let addresses = (udp.local_addr()?, tcp.local_addr()?);
        in_use().extend([addresses.0.port(), addresses.1.port()]);
        let core = Arc::new(core);
        Ok(Self {
            udp: addresses.0,
            tcp: addresses.1,
            tasks: [
                tokio::spawn(datagrams(udp, core.clone())).abort_handle(),
                tokio::spawn(connections(tcp, core)).abort_handle(),
            ],
        })
    }
}

impl Drop for NameServer {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        let own = [self.udp.port(), self.tcp.port()];
        for port in own {
            let mut all = in_use();
            if let Some(at) = all.iter().position(|p| *p == port) {
                all.swap_remove(at);
            }
        }
    }
}

fn in_use() -> std::sync::MutexGuard<'static, Vec<u16>> {
    IN_USE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether a name server of a supervised process listens on this port of the
/// machine.
pub(super) fn is_name_server(port: u16) -> bool {
    in_use().contains(&port)
}

async fn datagrams(socket: UdpSocket, core: Arc<QueryCore>) {
    let socket = Arc::new(socket);
    let mut asked = JoinSet::new();
    let mut packet = vec![0u8; 4096];
    loop {
        while asked.try_join_next().is_some() {}
        // An error is about a packet that was sent before.
        let Ok((len, from)) = socket.recv_from(&mut packet).await else {
            continue;
        };
        let (query, socket, core) = (packet[..len].to_vec(), socket.clone(), core.clone());
        asked.spawn(async move {
            if let Some(answer) = core.answer(&query, from, false).await {
                let _ = socket.send_to(&answer, from).await;
            }
        });
    }
}

async fn connections(listener: TcpListener, core: Arc<QueryCore>) {
    let mut open = JoinSet::new();
    loop {
        while open.try_join_next().is_some() {}
        if open.len() >= MAX_CONNECTIONS {
            open.join_next().await;
            continue;
        }
        match listener.accept().await {
            Ok((stream, from)) => {
                open.spawn(connection(stream, from, core.clone()));
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}

async fn connection(mut stream: TcpStream, from: SocketAddr, core: Arc<QueryCore>) {
    while let Ok(Some(query)) = tokio::time::timeout(IDLE, read_frame(&mut stream)).await {
        let Some(answer) = core.answer(&query, from, true).await else {
            return;
        };
        if write_frame(&mut stream, &answer).await.is_err() {
            return;
        }
    }
}

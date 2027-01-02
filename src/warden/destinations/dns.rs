//! The name server of one supervised process. Everything the process sends to
//! port 53 comes here instead, so that an allowed name opens the addresses it
//! has, for this process only.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::{AbortHandle, JoinSet};

use crate::dnsgate::server::{QueryCore, read_frame, write_frame};
use crate::policy::EgressProto;

/// The port that is redirected.
pub(super) const PORT: u16 = 53;

/// How many name servers one UDP socket can ask and tell apart.
pub(super) const SERVERS: usize = 3;

const MAX_CONNECTIONS: usize = 32;
const IDLE: Duration = Duration::from_secs(30);

/// The name servers of all supervised processes here. A process may use its
/// own only, and only by asking for port 53.
static IN_USE: Mutex<Vec<(EgressProto, SocketAddr)>> = Mutex::new(Vec::new());

pub(super) struct NameServer {
    /// All answer alike.
    pub(super) udp: [SocketAddr; SERVERS],
    pub(super) tcp: SocketAddr,
    tasks: Vec<AbortHandle>,
}

impl NameServer {
    /// Needs a Tokio runtime.
    pub(super) fn start(core: QueryCore) -> std::io::Result<Self> {
        let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let listener = std::net::TcpListener::bind(local)?;
        listener.set_nonblocking(true)?;
        let listener = TcpListener::from_std(listener)?;
        let (mut sockets, mut udp) = (Vec::new(), [local; SERVERS]);
        for at in &mut udp {
            let socket = std::net::UdpSocket::bind(local)?;
            socket.set_nonblocking(true)?;
            *at = socket.local_addr()?;
            sockets.push(UdpSocket::from_std(socket)?);
        }
        let mut own = Self {
            udp,
            tcp: listener.local_addr()?,
            tasks: Vec::new(),
        };
        in_use().extend(own.addresses());
        let core = Arc::new(core);
        for socket in sockets {
            let task = tokio::spawn(datagrams(socket, core.clone()));
            own.tasks.push(task.abort_handle());
        }
        let task = tokio::spawn(connections(listener, core));
        own.tasks.push(task.abort_handle());
        Ok(own)
    }

    fn addresses(&self) -> Vec<(EgressProto, SocketAddr)> {
        let udp = self.udp.map(|at| (EgressProto::Udp, at));
        [&udp[..], &[(EgressProto::Tcp, self.tcp)]].concat()
    }
}

impl Drop for NameServer {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        let own = self.addresses();
        in_use().retain(|at| !own.contains(at));
    }
}

fn in_use() -> std::sync::MutexGuard<'static, Vec<(EgressProto, SocketAddr)>> {
    IN_USE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether a name server of a supervised process listens there.
pub(super) fn is_name_server(proto: EgressProto, ip: IpAddr, port: u16) -> bool {
    in_use().contains(&(proto, SocketAddr::new(ip, port)))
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
        // Nor may a process that does not read keep its place for ever.
        let written = tokio::time::timeout(IDLE, write_frame(&mut stream, &answer)).await;
        if !matches!(written, Ok(Ok(()))) {
            return;
        }
    }
}

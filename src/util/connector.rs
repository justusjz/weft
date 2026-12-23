//! Who opens the node's TCP connections: the node itself, or, in the
//! sandbox, the privileged parent (see `privsep`), which hands over the
//! socket while it's still connecting. The node then needs neither
//! `socket` nor `connect` for TCP, so a compromised node can't reach
//! anything the parent wouldn't connect to, whatever the kernel enforces
//! (Landlock's TCP rules need Linux 6.7).

use std::{
    fmt, io,
    net::{SocketAddr, TcpStream},
    sync::Arc,
    time::{Duration, Instant},
};

use crossbeam_channel::{Receiver, Sender};

/// The answer to a request: its ID, and the socket, still connecting.
pub type Connected = (u64, io::Result<TcpStream>);

/// Asks for a connection to an address, under an ID that comes back with
/// the answer.
pub type Ask = Arc<dyn Fn(u64, SocketAddr) -> io::Result<()> + Send + Sync>;

#[derive(Clone, Default)]
pub enum Connector {
    /// Connect ourselves.
    #[default]
    Direct,
    /// Ask someone else (the parent); the answers come back separately,
    /// to whoever asked (see `Connected`).
    Broker(Ask),
}

impl fmt::Debug for Connector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Connector::Direct => "Direct",
            Connector::Broker(_) => "Broker",
        })
    }
}

/// Start a non-blocking TCP connection to `addr`, which stays out of the
/// tunnel (see `sys::underlay`).
pub fn connect(addr: SocketAddr) -> io::Result<TcpStream> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    crate::sys::underlay::exempt(&socket, addr);
    socket.set_nonblocking(true)?;
    match socket.connect(&addr.into()) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {}
        Err(e) => return Err(e),
    }
    Ok(TcpStream::from(socket))
}

/// A blocking connection through a broker, for a client that asks for
/// one connection at a time (the enrollment thread): ask, and wait for
/// the answer and for the connection to be established, within `timeout`.
/// Answers to earlier requests that timed out are dropped.
pub struct Blocking {
    ask: Ask,
    answers: Receiver<Connected>,
    next_id: std::sync::atomic::AtomicU64,
}

impl fmt::Debug for Blocking {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Blocking")
    }
}

impl Blocking {
    /// A client of `ask`, whose answers arrive at the receiver this
    /// returns the sender of.
    pub fn new(ask: Ask) -> (Blocking, Sender<Connected>) {
        let (tx, answers) = crossbeam_channel::bounded(4);
        let blocking = Blocking {
            ask,
            answers,
            next_id: Default::default(),
        };
        (blocking, tx)
    }

    /// One that connects itself (see `connect`).
    pub fn direct() -> Blocking {
        let (tx, answers) = crossbeam_channel::bounded(1);
        Blocking {
            ask: Arc::new(move |id, addr| {
                // one at a time: there's room for the answer
                let _ = tx.try_send((id, connect(addr)));
                Ok(())
            }),
            answers,
            next_id: Default::default(),
        }
    }

    /// A connected (blocking) socket to `addr`.
    pub fn connect(&self, addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
        let deadline = Instant::now() + timeout;
        let id = self
            .next_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        (self.ask)(id, addr)?;
        let socket = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.answers.recv_timeout(left) {
                Ok((answer, result)) if answer == id => break result?,
                // for an earlier request
                Ok(_) => continue,
                Err(_) => return Err(io::ErrorKind::TimedOut.into()),
            }
        };
        wait_connected(&socket, deadline)?;
        socket.set_nonblocking(false)?;
        Ok(socket)
    }
}

/// Wait until the non-blocking `socket` connected (or failed), at most
/// until `deadline`.
pub fn wait_connected(socket: &TcpStream, deadline: Instant) -> io::Result<()> {
    use crate::sys::stream as sys_stream;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let mut entries = [sys_stream::entry(socket, false, true)];
        sys_stream::wait(&mut entries, left)?;
        if sys_stream::writable(&entries[0]) {
            break;
        }
    }
    if let Some(e) = socket.take_error()? {
        return Err(e);
    }
    // not connected after all (e.g. refused, on some systems)
    socket.peer_addr()?;
    Ok(())
}

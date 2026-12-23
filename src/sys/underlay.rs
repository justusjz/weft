//! Keeping Weft's own packets, to its peers and servers, in the underlying
//! network while the system's default route goes into the TUN device (see
//! `sys::default_route`): else they would go into a tunnel, which sends
//! them again.
//!
//! On Linux, every socket gets a mark when it's made, which the policy
//! rules look for. On macOS and Windows, sockets are bound to the
//! underlying network's interface while there's such a route: whoever sets
//! it up says to which (`set`), and again when the computer moves to
//! another network. On Android and iOS, the system does this for a VPN app;
//! FreeBSD has no such routes yet.

use std::{
    io,
    net::{SocketAddr, TcpStream, UdpSocket},
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use socket2::{Domain, Protocol, SockRef, Socket, Type};

/// The interfaces (by index) that Weft's own sockets are bound to, for
/// each address family; none: whatever the system's routes say.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Underlay {
    pub v4: Option<u32>,
    pub v6: Option<u32>,
}

#[cfg(target_os = "linux")]
pub use super::imp::underlay::MARK;

/// The loopback interface's index, on macOS and Windows alike.
const LOOPBACK: u32 = 1;

impl Underlay {
    /// With an interface for both families, given those the system has a
    /// default route through: a socket that isn't bound would send into the
    /// tunnel. A family the network doesn't have fails at once on the other
    /// one's interface, and without any network, on the loopback interface.
    pub fn complete(self) -> Underlay {
        Underlay {
            v4: self.v4.or(self.v6).or(Some(LOOPBACK)),
            v6: self.v6.or(self.v4).or(Some(LOOPBACK)),
        }
    }
}

struct State {
    underlay: Underlay,
    sockets: Vec<Weak<UdpSocket>>,
}

static STATE: Mutex<State> = Mutex::new(State {
    underlay: Underlay { v4: None, v6: None },
    sockets: Vec::new(),
});

/// Start a non-blocking TCP connection to `addr`, out of the tunnel.
pub fn connect(addr: SocketAddr) -> io::Result<TcpStream> {
    let socket = tcp_socket(addr)?;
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

/// Like `TcpStream::connect_timeout`, out of the tunnel.
pub fn connect_timeout(addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    let socket = tcp_socket(addr)?;
    socket.connect_timeout(&addr.into(), timeout)?;
    Ok(TcpStream::from(socket))
}

fn tcp_socket(addr: SocketAddr) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    exempt(&socket, addr);
    Ok(socket)
}

/// Keep a socket of ours that's about to connect to `to` out of the tunnel.
/// This machine itself (e.g. a proxy on it) isn't behind it.
pub fn exempt<'s>(socket: impl Into<SockRef<'s>>, to: SocketAddr) {
    if to.ip().is_loopback() {
        return;
    }
    let underlay = STATE.lock().unwrap_or_else(|e| e.into_inner()).underlay;
    let kind = if to.is_ipv4() { Kind::V4 } else { Kind::V6 };
    apply(&socket.into(), kind, underlay);
}

/// Keep a bound UDP socket out of the tunnel, for as long as it lives.
pub fn follow(socket: &Arc<UdpSocket>) {
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    apply(&SockRef::from(&**socket), Kind::of(socket), state.underlay);
    state.sockets.retain(|s| s.strong_count() > 0);
    state.sockets.push(Arc::downgrade(socket));
}

/// The underlying network's interfaces are these now.
pub fn set(underlay: Underlay) {
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state.underlay = underlay;
    state.sockets.retain(|s| s.strong_count() > 0);
    for socket in state.sockets.iter().filter_map(Weak::upgrade) {
        apply(&SockRef::from(&*socket), Kind::of(&socket), underlay);
    }
}

/// What a socket sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    V4,
    V6,
    /// Both: a dual-stack socket.
    Dual,
}

impl Kind {
    fn of(socket: &UdpSocket) -> Kind {
        match socket.local_addr() {
            Ok(SocketAddr::V4(_)) => Kind::V4,
            _ => match SockRef::from(socket).only_v6() {
                Ok(true) => Kind::V6,
                _ => Kind::Dual,
            },
        }
    }
}

fn apply(socket: &SockRef, kind: Kind, underlay: Underlay) {
    if let Err(e) = super::imp::underlay::apply(socket, kind, underlay) {
        crate::limited!(
            log::Level::Warn,
            error:% = e;
            "can't keep a socket of Weft's own out of the tunnel"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_unbound() {
        let underlay = |v4, v6| Underlay { v4, v6 }.complete();
        let both = |v4, v6| Underlay {
            v4: Some(v4),
            v6: Some(v6),
        };
        assert_eq!(underlay(Some(4), Some(6)), both(4, 6));
        assert_eq!(underlay(Some(4), None), both(4, 4));
        assert_eq!(underlay(None, Some(6)), both(6, 6));
        assert_eq!(underlay(None, None), both(1, 1));
    }

    #[test]
    fn socket_kinds() {
        let v4 = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        assert_eq!(Kind::of(&v4), Kind::V4);
        follow(&v4);
        // still sends, whether we may mark it or not
        v4.send_to(b"x", v4.local_addr().unwrap()).unwrap();
        if let Ok(v6) = UdpSocket::bind("[::]:0") {
            assert_ne!(Kind::of(&v6), Kind::V4);
        }
    }
}

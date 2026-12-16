//! WebSocket connections to lighthouses and relays (see
//! docs/wire-format.md, WebSocket Paths): the thread that owns them
//! (`io`, Unix only for now), and what a node needs to open them
//! (`client`).

pub mod client;
#[cfg(unix)]
mod io;

#[cfg(unix)]
#[allow(unused_imports)]
pub use io::{Listener, WebSocketIo, WebSocketStats};

/// Bind the listener for WebSocket connections (`websocket_listen`).
pub fn bind(addr: std::net::SocketAddr) -> std::io::Result<std::net::TcpListener> {
    std::net::TcpListener::bind(addr).map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!("can't listen for WebSocket connections on {addr}: {e}"),
        )
    })
}

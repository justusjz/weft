//! WebSocket connections to lighthouses and relays (see
//! docs/wire-format.md, WebSocket Paths): the thread that owns them
//! (`io`), and what a node needs to open them
//! (`client`).

pub mod client;
mod io;

#[allow(unused_imports)]
pub use io::{Listener, WebSocketIo, max_connections};

crate::util::counters::counters! {
    /// The WebSocket thread's counters, for `weft status`.
    pub struct WebSocketStats, shared as SharedWebSocketStats {
        /// Connections open now.
        pub open: u64,
        pub accepted: u64,
        /// Connections closed right away, at the limit.
        pub refused: u64,
        /// Connections no tunnel used yet, closed at the limit for newer
        /// ones.
        pub evicted: u64,
        /// Requests answered with 404.
        pub rejected: u64,
        /// Connections we opened, and those that failed before they were
        /// open.
        pub connected: u64,
        pub connect_failed: u64,
        pub closed: u64,
        pub received: u64,
        /// Received datagrams dropped: no buffer, or the pipeline was full.
        pub receive_dropped: u64,
        pub sent: u64,
        /// Datagrams for connections that are gone, or whose buffer is
        /// full.
        pub send_dropped: u64,
        /// Outputs for the thread dropped because its queue was full.
        pub queue_dropped: u64,
    }
}

/// Bind the listener for WebSocket connections (`websocket_listen`). On
/// Linux, those it accepts inherit its mark, so that answers don't go into
/// the tunnel either.
pub fn bind(addr: std::net::SocketAddr) -> std::io::Result<std::net::TcpListener> {
    let listener = std::net::TcpListener::bind(addr).map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!("can't listen for WebSocket connections on {addr}: {e}"),
        )
    })?;
    crate::sys::underlay::exempt(&listener, addr);
    Ok(listener)
}

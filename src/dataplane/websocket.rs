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

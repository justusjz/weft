//! TCP sockets for the WebSocket connections (see `dataplane::websocket`).
//!
//! Each backend offers:
//! - `PollEntry`, made with `entry(socket, read, write)`: a socket to wait
//!   for; `readable(entry)` and `writable(entry)` after waiting (also when
//!   the socket failed or closed: reading or writing then tells)
//! - `wait(entries, timeout)`: wait until one of `entries` is ready, or
//!   `timeout` has passed; may also return early
//! - `limit_unsent(socket, bytes)`: keep what the kernel queues for sending
//!   but hasn't sent small, where the system can
//! - `descriptor_limit()`: raise the limit of open descriptors as far as
//!   allowed, and return it (before the sandbox)

#[cfg(windows)]
pub use super::imp::stream::{
    PollEntry, descriptor_limit, entry, limit_unsent, readable, wait, writable,
};
#[cfg(unix)]
pub use super::unix::stream::{
    PollEntry, descriptor_limit, entry, limit_unsent, readable, wait, writable,
};

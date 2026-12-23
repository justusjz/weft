//! How the desktop app reaches the service (see `service`): a Unix socket,
//! or on Windows a named pipe, that every user of the computer may connect
//! to. Unlike the nodes' local API (`sys::api`), it says who connected, and
//! the service decides what they may do.
//!
//! Each backend offers:
//! - `DEFAULT`: the socket's path, or the pipe's name
//! - `Listener::bind(name)`; fails if another service listens there already
//! - `listener.accept()`: waits for the next client, returns the connection,
//!   and its `User` if the system already says (Windows only does after a
//!   read)
//! - `stream.user()`: the client's `User`, after its request was read
//! - `connect(name)`: the app's side; fails if the service isn't run by
//!   root (on Windows: SYSTEM or Administrators), since anyone could
//!   listen there while it isn't running
//! - `Stream`: what both get, `Read` and `Write`, with `set_timeout`
//! - `user_id(name)`: a user's ID by name, and `user_name(id)`

pub use super::imp::service::{DEFAULT, Listener, Stream, connect, user_id, user_name};

/// Who connected, as the system says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    /// The user's ID: a number, on Windows a security identifier (SID).
    pub id: String,
    /// Root, or on Windows an elevated administrator or SYSTEM.
    pub admin: bool,
    /// At the computer: the user logged in at its screen (macOS), or
    /// interactively (Windows, also through Remote Desktop). Linux: polkit
    /// knows (see `service::auth`), FreeBSD doesn't say: false.
    pub present: bool,
    /// The process that connected, where the system says (Linux).
    pub pid: Option<u32>,
}

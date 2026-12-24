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
    pub pid: Option<Process>,
}

/// A process by its ID and its start time (in clock ticks since the system
/// started, as polkit takes it), since IDs are used again: read as soon as
/// the connection is accepted, not when its request has come, which the
/// client decides, and could wait with until another process has its ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Process {
    pub id: u32,
    pub start: u64,
}

#[cfg(target_os = "linux")]
impl Process {
    /// The process that has `id` now.
    pub fn now(id: u32) -> std::io::Result<Process> {
        let stat = std::fs::read_to_string(format!("/proc/{id}/stat"))?;
        let start = start_time(&stat)
            .ok_or_else(|| std::io::Error::other(format!("/proc/{id}/stat: no start time")))?;
        Ok(Process { id, start })
    }
}

/// Field 22 of `/proc/<pid>/stat`. The program's name, field 2, is in
/// parentheses, and may hold spaces and parentheses itself.
#[cfg(target_os = "linux")]
fn start_time(stat: &str) -> Option<u64> {
    let (_, rest) = stat.rsplit_once(')')?;
    rest.split_whitespace().nth(19)?.parse().ok()
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn start_times() {
    let stat = "42 (a) b) S 1 42 42 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 12345 1 2 3";
    assert_eq!(start_time(stat), Some(12345));
    assert_eq!(start_time("42 (x"), None);
    let own = Process::now(std::process::id()).unwrap();
    assert!(own.start > 0);
    assert_eq!(Process::now(own.id).unwrap(), own);
}

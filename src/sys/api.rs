//! The local API's transport: a Unix socket, on Windows a named pipe, that
//! only root (on Windows SYSTEM and elevated Administrators) can use. What
//! goes over it is `node::api`'s business.
//!
//! Each backend offers:
//! - `DEFAULT`: the default name (`local_api`): a socket's path, or a
//!   pipe's name
//! - `Listener::bind(name)`: listen; fails if another running node listens
//!   there already. Before the sandbox
//! - `Listener::from_handle(handle)`: one the privileged parent bound and
//!   handed over (see `node::privsep`), which it gets as `sys::channel::borrow`
//! - `listener.handle()`, whose `close()` makes `accept` return `None`, and
//!   ends the connection being served
//! - `listener.accept()`: the next client allowed in (others are turned
//!   away and logged), or `None` once closed
//! - `connection.read_line(max)`: the request, a line without its newline,
//!   within `TIMEOUT`
//! - `connection.finish(response)`: send the response within `TIMEOUT`,
//!   and end the connection
//! - `Client::connect(name)`, `client.request(line)`: the command line's
//!   side, waiting at most `CLIENT_TIMEOUT` for the answer

use std::{
    io::{self, BufRead, BufReader, Read, Write},
    time::Duration,
};

pub use super::imp::api::{Client, DEFAULT, Listener};

/// How long the node waits for a client to send its request, or to take
/// the response: clients are local, so they're fast unless stuck.
pub const TIMEOUT: Duration = Duration::from_secs(5);

/// How long a client waits for the response: a reload reads files.
pub const CLIENT_TIMEOUT: Duration = Duration::from_secs(30);

/// Most bytes of a response a client takes.
const MAX_RESPONSE: u64 = 16 << 20;

/// The client's side of a request: send `line` and a newline, and read the
/// response's line (without the newline).
pub(super) fn exchange(mut stream: impl Read + Write, line: &[u8]) -> io::Result<Vec<u8>> {
    stream.write_all(&[line, b"\n"].concat())?;
    let mut response = Vec::new();
    BufReader::new(stream.take(MAX_RESPONSE)).read_until(b'\n', &mut response)?;
    if response.pop() != Some(b'\n') {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the node ended the connection without a complete answer",
        ));
    }
    Ok(response)
}

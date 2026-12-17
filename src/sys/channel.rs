//! The channel between the privileged parent and the unprivileged node
//! (see `node::privsep`): messages of bytes, and with them the handles of
//! open files, sockets and devices (file descriptors on Unix). What the
//! messages say is `node::privsep`'s business.
//!
//! Each backend offers:
//! - `OwnedHandle`: a handle received (`OwnedFd` on Unix); `Passed`: one
//!   to send, from `borrow`, `borrow_socket` or a borrowed handle (`From`);
//!   `BorrowedFd` on Unix, while on Windows sockets travel differently from
//!   other handles
//! - `Channel::pair()`: the parent's end, and the node's (`NodeEnd`), for
//!   `sys::process::spawn_node` to give the node as its standard input
//!   (and output, on Windows)
//! - `Channel::from_stdio()`: the node takes its end from there, failing
//!   if it's not one (someone ran the node mode by hand)
//! - `Channel::test_pair()`: both ends in this process (for tests)
//! - `channel.send(message, handles)`: one message, with at most `MAX_FDS`
//!   handles; on Windows, handles need the node's process (`set_peer`,
//!   which `spawn_node` does), and the parent takes none from the node
//! - `channel.recv(max)`: the next message (at most `max` bytes, wiped when
//!   dropped) with its handles, or `None` once the other end closed
//! - `channel.close()`: stop sending, so that the other end's `recv`
//!   returns `None`; ours does too (on Windows once the other end closes in
//!   turn, which both sides do)
//! - `borrow(value)`, `borrow_socket(socket)`: something to send;
//!   `socket(handle)`: a UDP socket received as a handle (on Windows, the
//!   sender keeps its own copy until the node ends: the node may take the
//!   socket over only once it uses it); on Unix, `tcp_listener(handle)`:
//!   a TCP listener received as a handle (the WebSocket listener), and
//!   `tcp_stream(handle)`: a TCP connection the parent opened

pub use super::imp::channel::{
    Channel, MAX_FDS, OwnedHandle, Passed, borrow, borrow_socket, socket,
};
#[cfg(unix)]
pub use super::imp::channel::{tcp_listener, tcp_stream};

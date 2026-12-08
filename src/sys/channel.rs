//! The channel between the privileged parent and the unprivileged node
//! (see `node::privsep`): messages of bytes, and with them the handles of
//! open files, sockets and devices. What the messages say is
//! `node::privsep`'s business.
//!
//! Each backend offers `Channel`, with:
//! - `Channel::pair()`: the parent's end and the node's
//! - `channel.into_fd()` (Unix): the node's end, for its standard input;
//!   `Channel::from_stdin()`: the node takes it from there, failing if it's
//!   not one (someone ran the node mode by hand)
//! - `channel.send(message, handles)`: one message, with at most
//!   `MAX_FDS` handles
//! - `channel.recv(max)`: the next message (at most `max` bytes, wiped when
//!   dropped) with its handles, or `None` once the other end closed
//! - `channel.close()`: close both ways, so that the other end's `recv`
//!   returns `None`, and ours too (also one waiting in another thread)

pub use super::imp::channel::{Channel, MAX_FDS};

//! UDP: the system calls behind `dataplane::udp`, and what they report.
//!
//! Each backend offers:
//! - `bind(addr)`: a dual-stack socket bound to `addr`, set
//!   up for the data plane: local addresses and ECN of received datagrams
//!   reported, sent as ECT(0), never fragmented (path MTU discovery is
//!   ours), receive coalescing where available, large buffers, and the
//!   port shared with further sockets (`MAX_SOCKETS`)
//! - `MAX_SOCKETS`: how many sockets can share a port, with the system
//!   spreading peers across them (`None`: any number)
//! - `CAN_SEND_CE`: whether `SendMsg::ecn` may be CE
//! - `gso_supported(socket)`: whether `SendMsg::segment_size` may be used
//! - `recv_batch(socket, bufs)`, `send_batch(socket, msgs)`,
//!   `recv_errors(socket, bufs)`: see their descriptions below
//! - `send_error(err)`, `reports_earlier_send(err)`: what an error means
//!
//! `recv_batch(socket, bufs)` receives up to `bufs.len()` (at most
//! `MAX_BATCH`) datagrams, one per buffer, without blocking (`WouldBlock` if
//! none is waiting). Entry `i` of the result belongs to `bufs[i]`; `None`
//! means it was truncated or malformed and must be dropped.
//!
//! `send_batch(socket, msgs)` sends `msgs` (1 to `MAX_BATCH`) and returns
//! how many were sent, at least one; an error belongs to the first.
//!
//! `recv_errors(socket, bufs)` reads errors the system queued for earlier
//! sends, up to one per buffer, without blocking (`WouldBlock` if there are
//! none); each buffer receives what the error quotes of the datagram.
//! Where the system queues none, it always reports `WouldBlock`.

use std::net::{Ipv6Addr, SocketAddrV6};

pub use super::imp::udp::{
    CAN_SEND_CE, MAX_SOCKETS, bind, gso_supported, recv_batch, recv_errors, reports_earlier_send,
    send_batch, send_error,
};

/// ECN codepoints (the two low bits of the traffic class / TOS byte).
pub const ECN_NOT_ECT: u8 = 0;
pub const ECN_ECT0: u8 = 2;
pub const ECN_CE: u8 = 3;

/// Most messages per call.
pub const MAX_BATCH: usize = 64;

/// What we learned about a received message besides its data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecvMeta {
    /// Bytes received into the buffer.
    pub len: usize,
    /// IPv4 sources as IPv4-mapped addresses.
    pub src: SocketAddrV6,
    /// The size of each datagram, if the system coalesced several.
    pub segment_size: Option<usize>,
    /// The local address the message arrived at.
    pub local: Option<Ipv6Addr>,
    /// The ECN field (two bits).
    pub ecn: u8,
}

/// A message to send.
#[derive(Clone, Copy, Debug)]
pub struct SendMsg<'a> {
    /// IPv4 destinations as IPv4-mapped addresses.
    pub dst: SocketAddrV6,
    pub data: &'a [u8],
    /// Segmentation offload: the system splits `data` into datagrams of
    /// this size (only if `gso_supported`).
    pub segment_size: Option<u16>,
    /// The local address to send from.
    pub local: Option<Ipv6Addr>,
    /// An ECN field other than the socket's default ECT(0).
    pub ecn: Option<u8>,
}

/// An error the system queued for a datagram we sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueuedError {
    /// Where the datagram went (IPv4 as IPv4-mapped; for errors that arose
    /// locally with IPv4, the port may be 0).
    pub dst: SocketAddrV6,
    /// Set if the datagram was too big.
    pub too_big: Option<TooBig>,
    /// Bytes of the datagram the error quotes (at the start of its buffer).
    pub quoted: usize,
}

/// A datagram was too big for the path, or for our own interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooBig {
    /// The largest IP packet that fits.
    pub mtu: usize,
    /// Whether our own interface refused it, rather than the network.
    pub local: bool,
}

/// What a failed send means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// Too big for the interface (details follow as a queued error, where
    /// the system queues them).
    TooBig,
    /// The system or network card couldn't segment it, or the segments are
    /// larger than the interface's MTU.
    Segmentation,
    /// Anything else, e.g. unreachable, out of buffers, or a local address
    /// that can't be used.
    Other,
}

//! TUN devices on iOS: the system's is behind `NEPacketTunnelFlow`, without
//! a descriptor, so the bridge (`ios/native`) hands us one end of a socket
//! pair and carries the packets between the two. They look as on macOS,
//! each after its address family (see `unix::bsd_tun`).

use std::io;

pub use crate::sys::unix::bsd_tun::{Device, Reader};
use crate::{
    sys::tun::{Created, Route},
    util::prefix::Prefix,
};

/// The system creates the device, for the app's extension.
pub fn create(
    _name: Option<&str>,
    _addresses: &[Prefix],
    _routes: &[Route],
    _mtu: u16,
    _queues: usize,
) -> io::Result<Created> {
    Err(io::ErrorKind::Unsupported.into())
}

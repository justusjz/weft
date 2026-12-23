//! Weft's own sockets are bound to the underlying network's interface
//! (`IP_BOUND_IF`) while the default route goes into the TUN device: each
//! interface with a network has a default route of its own on macOS, for
//! the sockets bound to it.

use std::{io, num::NonZeroU32};

use socket2::SockRef;

use crate::sys::underlay::{Kind, Underlay};

pub fn apply(socket: &SockRef, kind: Kind, underlay: Underlay) -> io::Result<()> {
    let index = |interface: Option<u32>| interface.and_then(NonZeroU32::new);
    match kind {
        Kind::V4 => socket.bind_device_by_index_v4(index(underlay.v4)),
        Kind::V6 => socket.bind_device_by_index_v6(index(underlay.v6)),
        // one interface for both: mostly it's the same
        Kind::Dual => socket.bind_device_by_index_v6(index(underlay.v4.or(underlay.v6))),
    }
}

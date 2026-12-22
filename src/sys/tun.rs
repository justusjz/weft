//! TUN devices: the system calls behind `dataplane::tun`.
//!
//! Each backend offers `Device`, one queue of a TUN device, with:
//! - `reader()`: the queue's one `Reader`, for the thread that reads it
//!   (on Windows, its position in the ring; a second one panics)
//! - `read(reader, buf)`: read one packet into `buf` without blocking: its
//!   length, or `None` if there is none right now
//! - `write(pieces)`: write one packet, given in pieces (at most 3), from
//!   any thread, without waiting for another; returns whether it was
//!   written (a packet that can't be is dropped)
//! - `wait_readable(stop)`: wait until a packet may be waiting, or `stop`
//!   is set
//!
//! and `create(...)`, which creates a device we own, with our addresses and
//! routes (see `Created`). The Linux backend also has `Device::from_fd`, a
//! device someone else set up (Android's `VpnService`), and so do the BSD
//! ones (iOS); and all but Android and iOS `device.handles()` and
//! `Device::from_handles(handles)`, to hand a device to another process
//! (the node, see `node::privsep`): one file descriptor on Unix, a section
//! and two events on Windows.

use std::io;

use crate::util::prefix::Prefix;

pub use super::imp::tun::{Device, Reader};

/// A route to a device we created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    /// No host bits set.
    pub prefix: Prefix,
    /// Another route to the same prefix wins, e.g. to a LAN the system is
    /// connected to: with a high metric, or not set at all where routes
    /// have none (macOS, FreeBSD).
    pub yields: bool,
}

/// A device we created.
pub struct Created {
    /// One per queue (each for a separate I/O thread).
    pub queues: Vec<Device>,
    /// Whether every read and write starts with a virtio-net header, and
    /// reads may be TCP superpackets (TSO).
    pub vnet_hdr: bool,
    /// With `vnet_hdr`: whether the device also takes UDP superpackets.
    pub udp_offload: bool,
    pub name: String,
}

/// Create the TUN device with `queues` queues, the given addresses (from
/// our certificate) and routes.
pub fn create(
    name: Option<&str>,
    addresses: &[Prefix],
    routes: &[Route],
    mtu: u16,
    queues: usize,
) -> io::Result<Created> {
    super::imp::tun::create(name, addresses, routes, mtu, queues)
}

/// Set the MTU of the device named `name`, one we created (not on
/// Android and iOS), on reload.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn set_mtu(name: &str, mtu: u16) -> io::Result<()> {
    super::imp::tun::set_mtu(name, mtu)
}

/// Set `route` to the device named `name`, one we created, on reload.
/// Already there is fine.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn add_route(name: &str, route: Route) -> io::Result<()> {
    super::imp::tun::add_route(name, route)
}

/// Remove `route` from the device named `name`, on reload.
/// Already gone is fine.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn delete_route(name: &str, route: Route) -> io::Result<()> {
    super::imp::tun::delete_route(name, route)
}

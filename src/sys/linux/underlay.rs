//! Weft's own sockets have a mark, which the rules for a default route
//! through the TUN device leave out (see `default_route`). It does nothing
//! while there are none. The sandboxed node keeps a capability for it (see
//! `node::sandbox`).

use std::io;

use socket2::SockRef;

use crate::sys::underlay::{Kind, Underlay};

/// "we", in the bits Kubernetes, Docker and Tailscale don't use for theirs.
pub const MARK: u32 = 0x7765_0000;

pub fn apply(socket: &SockRef, _: Kind, _: Underlay) -> io::Result<()> {
    // Android routes a VPN app's own packets around its VPN
    if cfg!(target_os = "android") {
        return Ok(());
    }
    match socket.set_mark(MARK) {
        // then there's no such route either: the node refuses it (see
        // `node::sandbox::missing_capability`), or couldn't set it up
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        result => result,
    }
}

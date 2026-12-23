//! iOS keeps a packet tunnel extension's own packets out of its tunnel.

use std::io;

use socket2::SockRef;

use crate::sys::underlay::{Kind, Underlay};

pub fn apply(_: &SockRef, _: Kind, _: Underlay) -> io::Result<()> {
    Ok(())
}

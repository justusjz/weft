//! Nothing to do: there are no default routes yet (see `default_route`).

use std::io;

use socket2::SockRef;

use crate::sys::underlay::{Kind, Underlay};

pub fn apply(_: &SockRef, _: Kind, _: Underlay) -> io::Result<()> {
    Ok(())
}

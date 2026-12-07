//! TUN devices on Windows: not there yet (Wintun to come).

use std::io;

use super::event::StopEvent;
use crate::{sys::tun::Created, util::prefix::Prefix};

/// No devices yet: a type without values.
pub enum Device {}

impl Device {
    pub fn read(&self, _buf: &mut [u8]) -> io::Result<Option<usize>> {
        match *self {}
    }

    pub fn write(&self, _pieces: &[&[u8]]) -> bool {
        match *self {}
    }

    pub fn wait_readable(&self, _stop: &StopEvent) -> io::Result<()> {
        match *self {}
    }
}

pub fn create(
    _name: Option<&str>,
    _addresses: &[Prefix],
    _routes: &[Prefix],
    _mtu: u16,
    _queues: usize,
) -> io::Result<Created> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TUN devices aren't supported on Windows yet",
    ))
}

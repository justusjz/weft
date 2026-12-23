//! The system's network interfaces and their addresses, for finding our own
//! in local networks (see `node::interfaces`).
//!
//! Each backend offers `list()`: the interfaces that are up and connected
//! and have addresses, without the loopback one.

use crate::util::prefix::Prefix;

pub use super::imp::interfaces::list;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    /// On Windows, the adapter's description, e.g. the driver's name.
    pub description: String,
    /// Not a network with neighbors: a tunnel or another point-to-point
    /// link, or mobile data.
    pub tunnel: bool,
    /// Its addresses, with their networks' lengths.
    pub addrs: Vec<Prefix>,
}

//! A default route through the Wintun adapter: as two halves, which are
//! more specific than the system's own default route, whatever its metric.
//! They go with the adapter, however we went.

use std::io;

use super::{ipconfig, tun::luid};
use crate::sys::{default_route::Family, tun::Route, underlay::Underlay};

pub const BINDS: bool = true;

pub fn check() -> Result<(), String> {
    Ok(())
}

pub fn add(name: &str, family: Family) -> io::Result<()> {
    let luid = luid(name)?;
    for prefix in family.halves() {
        if ipconfig::has_other_route(luid, prefix)? {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("another interface has a route to {prefix}"),
            ));
        }
    }
    keep(name, family).map(|_| ())
}

pub fn keep(name: &str, family: Family) -> io::Result<bool> {
    let luid = luid(name)?;
    for prefix in family.halves() {
        let route = Route {
            prefix,
            yields: false,
        };
        // already there is fine
        ipconfig::add_route(luid, route)?;
    }
    Ok(false)
}

pub fn delete(name: &str, family: Family) -> io::Result<()> {
    let luid = luid(name)?;
    for prefix in family.halves() {
        let route = Route {
            prefix,
            yields: false,
        };
        ipconfig::delete_route(luid, route)?;
    }
    Ok(())
}

/// `underlay` sets nothing up.
pub fn release() {}

pub fn underlay(name: &str) -> io::Result<Underlay> {
    let luid = luid(name)?;
    Ok(Underlay {
        v4: ipconfig::default_interface(luid, Family::V4)?,
        v6: ipconfig::default_interface(luid, Family::V6)?,
    })
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    use super::*;

    /// Which there are depends on the machine.
    #[test]
    fn finds_default_interfaces() {
        for family in Family::ALL {
            let found = ipconfig::default_interface(NET_LUID_LH::default(), family).unwrap();
            assert_ne!(found, Some(0));
        }
    }
}

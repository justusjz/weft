//! The network interfaces on Unix, with `getifaddrs`.

use std::{io, net::IpAddr};

use nix::{ifaddrs::getifaddrs, net::if_::InterfaceFlags, sys::socket::SockaddrStorage};

use crate::{sys::interfaces::Interface, util::prefix::Prefix};

fn ip(addr: &SockaddrStorage) -> Option<IpAddr> {
    if let Some(v4) = addr.as_sockaddr_in() {
        return Some(v4.ip().into());
    }
    addr.as_sockaddr_in6().map(|v6| v6.ip().into())
}

pub fn list() -> io::Result<Vec<Interface>> {
    let mut list: Vec<Interface> = Vec::new();
    for entry in getifaddrs()? {
        let flags = entry.flags;
        if !flags.contains(InterfaceFlags::IFF_UP | InterfaceFlags::IFF_RUNNING)
            || flags.contains(InterfaceFlags::IFF_LOOPBACK)
        {
            continue;
        }
        // others are e.g. link-layer addresses
        let Some(addr) = entry.address.as_ref().and_then(ip) else {
            continue;
        };
        let len = match entry.netmask.as_ref().and_then(ip) {
            Some(IpAddr::V4(mask)) => mask.to_bits().leading_ones(),
            Some(IpAddr::V6(mask)) => mask.to_bits().leading_ones(),
            // only the address itself
            None if addr.is_ipv4() => 32,
            None => 128,
        };
        let Some(addr) = Prefix::new(addr, len as u8) else {
            continue;
        };
        match list.iter_mut().find(|i| i.name == entry.interface_name) {
            Some(interface) => interface.addrs.push(addr),
            None => list.push(Interface {
                name: entry.interface_name,
                description: String::new(),
                tunnel: flags.contains(InterfaceFlags::IFF_POINTOPOINT),
                addrs: vec![addr],
            }),
        }
    }
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_interfaces() {
        // whatever there is here: at least nothing the kernel wouldn't have
        for interface in list().unwrap() {
            assert!(!interface.name.is_empty());
            assert!(!interface.addrs.is_empty());
            assert!(interface.addrs.iter().all(|a| !a.addr().is_loopback()));
        }
    }
}

//! The network adapters on Windows, with `GetAdaptersAddresses`.

#![allow(unsafe_code)]

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr,
};

use windows_sys::{
    Win32::{
        Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA},
        NetworkManagement::{
            IpHelper::{
                GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
                GetAdaptersAddresses, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211,
                IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH,
            },
            Ndis::IfOperStatusUp,
        },
        Networking::WinSock::{
            AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
        },
    },
    core::PWSTR,
};

use crate::{sys::interfaces::Interface, util::prefix::Prefix};

/// # Safety
/// `text` is null or a string that ends with 0.
unsafe fn string(text: PWSTR) -> String {
    if text.is_null() {
        return String::new();
    }
    // SAFETY: as the caller promises
    unsafe {
        let len = (0..).take_while(|&i| *text.add(i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(text, len))
    }
}

/// # Safety
/// `address` is one that Windows filled in.
unsafe fn ip(address: &SOCKET_ADDRESS) -> Option<IpAddr> {
    // SAFETY: the address's family says which structure it is
    unsafe {
        match address.lpSockaddr.as_ref()?.sa_family {
            AF_INET => {
                let addr = ptr::read_unaligned(address.lpSockaddr.cast::<SOCKADDR_IN>());
                Some(Ipv4Addr::from(addr.sin_addr.S_un.S_addr.to_ne_bytes()).into())
            }
            AF_INET6 => {
                let addr = ptr::read_unaligned(address.lpSockaddr.cast::<SOCKADDR_IN6>());
                Some(Ipv6Addr::from(addr.sin6_addr.u.Byte).into())
            }
            _ => None,
        }
    }
}

pub fn list() -> io::Result<Vec<Interface>> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size = 16 * 1024u32;
    // aligned for the structures; larger if there's more now than when it
    // was asked
    let mut buffer: Vec<u64> = Vec::new();
    for _ in 0..4 {
        buffer = vec![0; (size as usize).div_ceil(8)];
        // SAFETY: a buffer of `size` bytes
        match unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.into(),
                flags,
                ptr::null(),
                buffer.as_mut_ptr().cast(),
                &mut size,
            )
        } {
            0 => break,
            ERROR_BUFFER_OVERFLOW => buffer.clear(),
            ERROR_NO_DATA => return Ok(Vec::new()),
            e => return Err(io::Error::from_raw_os_error(e as i32)),
        }
    }
    if buffer.is_empty() {
        return Err(io::Error::other("the network adapters keep changing"));
    }
    let mut list = Vec::new();
    let mut next = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    // SAFETY: the lists Windows wrote into the buffer, which end with null
    unsafe {
        while let Some(adapter) = next.as_ref() {
            next = adapter.Next;
            if adapter.OperStatus != IfOperStatusUp || adapter.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
                continue;
            }
            let mut addrs = Vec::new();
            let mut unicast = adapter.FirstUnicastAddress.cast_const();
            while let Some(entry) = unicast.as_ref() {
                unicast = entry.Next;
                addrs.extend(
                    ip(&entry.Address).and_then(|ip| Prefix::new(ip, entry.OnLinkPrefixLength)),
                );
            }
            if addrs.is_empty() {
                continue;
            }
            list.push(Interface {
                name: string(adapter.FriendlyName),
                description: string(adapter.Description),
                // Wintun's and other tunnels have types of their own, as
                // has mobile data
                tunnel: !matches!(adapter.IfType, IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211),
                addrs,
            });
        }
    }
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_adapters() {
        for interface in list().unwrap() {
            assert!(!interface.name.is_empty() && !interface.addrs.is_empty());
            assert!(interface.addrs.iter().all(|a| !a.addr().is_loopback()));
        }
    }
}

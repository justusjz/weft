//! Weft's own sockets send through the underlying network's interface
//! (`IP_UNICAST_IF`, `IPV6_UNICAST_IF`) while the default route goes into
//! the TUN device: Windows then only looks at that interface's routes.

#![allow(unsafe_code)]

use std::{io, os::windows::io::AsRawSocket};

use socket2::SockRef;
use windows_sys::Win32::Networking::WinSock::{
    IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET, SOCKET_ERROR, setsockopt,
};

use crate::sys::underlay::{Kind, Underlay};

pub fn apply(socket: &SockRef, kind: Kind, underlay: Underlay) -> io::Result<()> {
    // 0 is none, as before; for IPv4 in network byte order
    if kind != Kind::V6 {
        let index = underlay.v4.unwrap_or(0).to_be();
        set(socket, IPPROTO_IP, IP_UNICAST_IF, index)?;
    }
    if kind != Kind::V4 {
        let index = underlay.v6.unwrap_or(0);
        set(socket, IPPROTO_IPV6, IPV6_UNICAST_IF, index)?;
    }
    Ok(())
}

fn set(socket: &SockRef, level: i32, name: i32, value: u32) -> io::Result<()> {
    // SAFETY: an open socket, and a live u32, whose size is passed along
    let result = unsafe {
        setsockopt(
            socket.as_raw_socket() as SOCKET,
            level,
            name,
            (&raw const value).cast(),
            size_of::<u32>() as i32,
        )
    };
    if result == SOCKET_ERROR {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

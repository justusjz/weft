//! TUN devices on macOS: `utun`, a kernel control socket, which goes away
//! with its routes when the socket is closed. Packets, addresses and routes
//! as on FreeBSD (`unix::bsd_tun`).

use std::{io, os::fd::AsRawFd};

use nix::{
    errno::Errno,
    fcntl::{FcntlArg, FdFlag, fcntl},
    sys::socket::{
        AddressFamily, SockFlag, SockProtocol, SockType, SysControlAddr, connect, getpeername,
        socket,
    },
};

pub use crate::sys::unix::bsd_tun::{Device, Reader, add_route, delete_route, set_mtu};
use crate::{
    sys::{
        tun::{Created, Route},
        unix::bsd_tun::configure,
    },
    util::prefix::Prefix,
};

const UTUN_CONTROL: &str = "com.apple.net.utun_control";

/// The `utun` unit for a name: `utun3` is unit 4; none (0) lets the kernel
/// choose.
fn unit(name: Option<&str>) -> io::Result<u32> {
    let Some(name) = name else {
        return Ok(0);
    };
    name.strip_prefix("utun")
        .and_then(|n| n.parse::<u32>().ok())
        .and_then(|n| n.checked_add(1))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("tun_name must be utun followed by a number on macOS, not {name}"),
            )
        })
}

pub fn create(
    name: Option<&str>,
    addresses: &[Prefix],
    routes: &[Route],
    mtu: u16,
    queues: usize,
) -> io::Result<Created> {
    if queues != 1 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "utun has one queue: tun_queues must be 1 on macOS",
        ));
    }
    let unit = unit(name)?;
    let fd = socket(
        AddressFamily::System,
        SockType::Datagram,
        SockFlag::empty(),
        SockProtocol::KextControl,
    )?;
    let addr = SysControlAddr::from_name(fd.as_raw_fd(), UTUN_CONTROL, unit)?;
    connect(fd.as_raw_fd(), &addr).map_err(|e| match e {
        Errno::EPERM | Errno::EACCES => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "creating the utun device needs root",
        ),
        Errno::EBUSY => io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} is in use", name.unwrap_or("the utun device")),
        ),
        e => e.into(),
    })?;
    let unit = getpeername::<SysControlAddr>(fd.as_raw_fd())?.unit();
    let interface = format!("utun{}", unit - 1);
    fcntl(&fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
    // the device, and its routes, go away when its socket is closed
    let device = Device::new(fd, None)?;
    configure(&interface, addresses, routes, mtu)?;
    Ok(Created {
        queues: vec![device],
        vnet_hdr: false,
        udp_offload: false,
        name: interface,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units_from_names() {
        assert_eq!(unit(None).unwrap(), 0);
        assert_eq!(unit(Some("utun0")).unwrap(), 1);
        assert_eq!(unit(Some("utun7")).unwrap(), 8);
        assert!(unit(Some("weft")).is_err());
        assert!(unit(Some("utun")).is_err());
    }
}

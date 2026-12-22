//! TUN devices on Linux (created by us, with virtio-net headers and
//! offloads) and Android (handed to us by `VpnService`), read and written
//! with plain `read`/`write` on their file descriptors.

use std::{
    io::{self, IoSlice},
    os::fd::{AsFd, BorrowedFd, OwnedFd},
};

use arrayvec::ArrayVec;
use nix::{
    errno::Errno,
    fcntl::{FcntlArg, OFlag, fcntl},
    poll::{PollFd, PollFlags, PollTimeout, poll},
    sys::uio::writev,
};

use super::event::StopEvent;
#[cfg(target_os = "linux")]
use crate::{
    sys::tun::{Created, Route},
    util::prefix::Prefix,
};

/// One queue of a TUN device (non-blocking).
pub struct Device(OwnedFd);

impl Device {
    /// A device someone else set up, e.g. Android's `VpnService`.
    pub fn from_fd(fd: OwnedFd) -> io::Result<Device> {
        let flags = OFlag::from_bits_retain(fcntl(&fd, FcntlArg::F_GETFL)?);
        fcntl(&fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
        Ok(Device(fd))
    }

    /// A device handed over as its handles (`handles`): one descriptor.
    pub fn from_handles(handles: Vec<OwnedFd>) -> io::Result<Device> {
        let Ok([fd]) = <[OwnedFd; 1]>::try_from(handles) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a TUN queue takes one descriptor",
            ));
        };
        Device::from_fd(fd)
    }

    /// The handles to give another process the device.
    pub fn handles(&self) -> Vec<BorrowedFd<'_>> {
        vec![self.as_fd()]
    }

    /// The reader of the queue: nothing to keep, the kernel has it.
    pub fn reader(&self) -> Reader {
        Reader(())
    }

    pub fn read(&self, _: &mut Reader, buf: &mut [u8]) -> io::Result<Option<usize>> {
        loop {
            match nix::unistd::read(self, buf) {
                Ok(n) => return Ok(Some(n)),
                Err(Errno::EAGAIN) => return Ok(None),
                Err(Errno::EINTR) => continue,
                Err(err) => return Err(err.into()),
            }
        }
    }

    /// One `write`, or `writev` for several pieces, retrying on `EINTR`.
    /// The kernel may reject a packet, or the queue may be full (`EAGAIN`
    /// on the non-blocking descriptor).
    pub fn write(&self, pieces: &[&[u8]]) -> bool {
        let slices: ArrayVec<IoSlice, 3> = pieces.iter().map(|p| IoSlice::new(p)).collect();
        loop {
            let result = match pieces {
                [packet] => nix::unistd::write(self, packet),
                _ => writev(self, &slices),
            };
            match result {
                Ok(_) => return true,
                Err(Errno::EINTR) => continue,
                Err(_) => return false,
            }
        }
    }

    pub fn wait_readable(&self, stop: &StopEvent) -> io::Result<()> {
        let mut fds = [
            PollFd::new(self.as_fd(), PollFlags::POLLIN),
            PollFd::new(stop.as_fd(), PollFlags::POLLIN),
        ];
        loop {
            match poll(&mut fds, PollTimeout::NONE) {
                Ok(_) => return Ok(()),
                Err(Errno::EINTR) => continue,
                Err(err) => return Err(err.into()),
            }
        }
    }
}

/// The reader of a queue (see `Device::reader`).
pub struct Reader(());

impl AsFd for Device {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

/// Create the device with `IFF_VNET_HDR` and TSO/checksum offload, and
/// UDP segmentation offload if the kernel has it. Fails if offloading
/// isn't available, since the data plane relies on virtio-net headers here.
#[cfg(target_os = "linux")]
pub fn create(
    name: Option<&str>,
    addresses: &[Prefix],
    routes: &[Route],
    mtu: u16,
    queues: usize,
) -> io::Result<Created> {
    use super::{netlink, tun_ioctl};

    let multi_queue = queues > 1;
    let (first, name) = tun_ioctl::open_queue(name, multi_queue)?;
    // the offloads apply to the whole device, so once is enough
    tun_ioctl::set_offload(first.as_fd(), tun_ioctl::TCP_OFFLOADS).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("TUN offload (IFF_VNET_HDR with TSO) is not available: {e}"),
        )
    })?;
    let udp_offload = tun_ioctl::set_offload(
        first.as_fd(),
        tun_ioctl::TCP_OFFLOADS | tun_ioctl::UDP_OFFLOADS,
    )
    .is_ok();
    let mut all = vec![Device(first)];
    for _ in 1..queues {
        let (queue, _) = tun_ioctl::open_queue(Some(&name), multi_queue)?;
        all.push(Device(queue));
    }
    // up before the routes, which the kernel refuses on a link that's down
    let index = nix::net::if_::if_nametoindex(name.as_str())?;
    netlink::set_mtu_and_up(index, mtu)?;
    for network in addresses {
        netlink::add_address(index, network.addr(), network.len()).map_err(|e| {
            io::Error::new(e.kind(), format!("can't add the address {network}: {e}"))
        })?;
    }
    for &route in routes {
        match netlink::add_route(index, route) {
            // another network's (of a second node) that yields as well
            Err(e) if route.yields && e.raw_os_error() == Some(libc::EEXIST) => {}
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!("can't add the route to {}: {e}", route.prefix),
                ));
            }
            Ok(()) => {}
        }
    }
    Ok(Created {
        queues: all,
        vnet_hdr: true,
        udp_offload,
        name,
    })
}

/// Set the MTU of the device named `name` (one we created), on reload.
#[cfg(target_os = "linux")]
pub fn set_mtu(name: &str, mtu: u16) -> io::Result<()> {
    let index = nix::net::if_::if_nametoindex(name)?;
    super::netlink::set_mtu(index, mtu)
}

/// Set `route` to the device named `name`, on reload. Already there is
/// fine.
#[cfg(target_os = "linux")]
pub fn add_route(name: &str, route: Route) -> io::Result<()> {
    let index = nix::net::if_::if_nametoindex(name)?;
    match super::netlink::add_route(index, route) {
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Ok(()),
        result => result,
    }
}

/// Remove `route` from the device named `name`, on reload.
/// Already gone is fine.
#[cfg(target_os = "linux")]
pub fn delete_route(name: &str, route: Route) -> io::Result<()> {
    let index = nix::net::if_::if_nametoindex(name)?;
    match super::netlink::delete_route(index, route) {
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => Ok(()),
        result => result,
    }
}

/// On Android, the app's `VpnService` creates the device.
#[cfg(target_os = "android")]
pub fn create(
    _name: Option<&str>,
    _addresses: &[crate::util::prefix::Prefix],
    _routes: &[crate::sys::tun::Route],
    _mtu: u16,
    _queues: usize,
) -> io::Result<crate::sys::tun::Created> {
    Err(io::ErrorKind::Unsupported.into())
}

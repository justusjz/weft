//! TUN devices on Linux (created with `tun-rs`, with virtio-net headers
//! and offloads) and Android (handed to us by `VpnService`), read and
//! written with plain `read`/`write` on their file descriptors.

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
use crate::{sys::tun::Created, util::prefix::Prefix};

/// One queue of a TUN device.
pub enum Device {
    #[cfg(target_os = "linux")]
    Created(tun_rs::SyncDevice),
    Given(OwnedFd),
}

impl Device {
    /// A device someone else set up, e.g. Android's `VpnService`.
    pub fn from_fd(fd: OwnedFd) -> io::Result<Device> {
        let flags = OFlag::from_bits_retain(fcntl(&fd, FcntlArg::F_GETFL)?);
        fcntl(&fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
        Ok(Device::Given(fd))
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

    pub fn read(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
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

impl AsFd for Device {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            #[cfg(target_os = "linux")]
            Device::Created(device) => device.as_fd(),
            Device::Given(fd) => fd.as_fd(),
        }
    }
}

/// Create the device with `IFF_VNET_HDR` and TSO/checksum offload (via
/// `tun-rs`). Fails if offloading isn't available, since the data plane
/// relies on virtio-net headers here.
#[cfg(target_os = "linux")]
pub fn create(
    name: Option<&str>,
    addresses: &[Prefix],
    routes: &[Prefix],
    mtu: u16,
    queues: usize,
) -> io::Result<Created> {
    use super::netlink;
    use std::net::{IpAddr, Ipv4Addr};
    use tun_rs::DeviceBuilder;

    let mut builder = DeviceBuilder::new()
        .mtu(mtu)
        .offload(true)
        .multi_queue(queues > 1);
    // the builder takes one IPv4 address; further ones are added below
    let ipv4: Vec<(Ipv4Addr, u8)> = addresses
        .iter()
        .filter_map(|n| match n.addr() {
            IpAddr::V4(a) => Some((a, n.len())),
            IpAddr::V6(_) => None,
        })
        .collect();
    if let Some(&(addr, len)) = ipv4.first() {
        builder = builder.ipv4(addr, len, None);
    }
    for network in addresses {
        if let IpAddr::V6(addr) = network.addr() {
            builder = builder.ipv6(addr, network.len());
        }
    }
    if let Some(name) = name {
        builder = builder.name(name);
    }
    let first = builder.build_sync()?;
    for &(addr, len) in ipv4.iter().skip(1) {
        netlink::add_ipv4_address(first.if_index()?, addr, len)?;
    }
    for &route in routes {
        netlink::add_route(first.if_index()?, route).map_err(|e| {
            io::Error::new(e.kind(), format!("can't add the route to {route}: {e}"))
        })?;
    }
    if !first.tcp_gso() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TUN offload (IFF_VNET_HDR with TSO) is not available",
        ));
    }
    let name = first.name()?;
    let udp_offload = first.udp_gso();
    let mut all = Vec::with_capacity(queues);
    for _ in 1..queues {
        all.push(first.try_clone()?);
    }
    all.insert(0, first);
    let queues = all
        .into_iter()
        .map(|device| {
            device.set_nonblocking(true)?;
            Ok(Device::Created(device))
        })
        .collect::<io::Result<_>>()?;
    Ok(Created {
        queues,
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

/// Route `prefix` to the device named `name`, on reload. Already there is
/// fine.
#[cfg(target_os = "linux")]
pub fn add_route(name: &str, prefix: Prefix) -> io::Result<()> {
    let index = nix::net::if_::if_nametoindex(name)?;
    match super::netlink::add_route(index, prefix) {
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Ok(()),
        result => result,
    }
}

/// Remove the route to `prefix` from the device named `name`, on reload.
/// Already gone is fine.
#[cfg(target_os = "linux")]
pub fn delete_route(name: &str, prefix: Prefix) -> io::Result<()> {
    let index = nix::net::if_::if_nametoindex(name)?;
    match super::netlink::delete_route(index, prefix) {
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => Ok(()),
        result => result,
    }
}

/// On Android, the app's `VpnService` creates the device.
#[cfg(target_os = "android")]
pub fn create(
    _name: Option<&str>,
    _addresses: &[crate::util::prefix::Prefix],
    _routes: &[crate::util::prefix::Prefix],
    _mtu: u16,
    _queues: usize,
) -> io::Result<crate::sys::tun::Created> {
    Err(io::ErrorKind::Unsupported.into())
}

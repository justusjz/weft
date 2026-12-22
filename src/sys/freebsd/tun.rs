//! TUN devices on FreeBSD: `tun(4)`, opened through `/dev/tun` (a new
//! device) or `/dev/tunN`. Packets carry the address family in front
//! (`TUNSIFHEAD`), so that IPv4 and IPv6 share the device; addresses, MTU
//! and routes are set as on macOS (see `unix::bsd_tun`). A `tun_name` other
//! than `tunN` renames the interface.
//!
//! A `tun` interface outlives its descriptor unless it's transient
//! (`TUNSTRANSIENT`, FreeBSD 15 and later), which we ask for: then it goes
//! away when the last descriptor is closed, even after a crash. Where it
//! can't be, the device destroys the interface when dropped.
//!
//! The ioctls are behind a safe API: each gets a live value of the type it
//! takes.

#![allow(unsafe_code)]

use std::{
    ffi::CStr,
    fs::OpenOptions,
    io,
    os::fd::{AsRawFd, OwnedFd},
};

pub use crate::sys::unix::bsd_tun::{Device, Reader, add_route, delete_route, set_mtu};
use crate::{
    sys::{
        tun::{Created, Route},
        unix::bsd_tun::{configure, rename_interface},
    },
    util::prefix::Prefix,
};

nix::ioctl_read!(tun_get_name, b't', 93, libc::ifreq);
nix::ioctl_write_ptr!(tun_set_head, b't', 96, libc::c_int);
nix::ioctl_write_ptr!(tun_set_transient, b't', 98, libc::c_int);

/// The device node for a name: `/dev/tunN` for `tunN`, else a new device
/// (`/dev/tun`), renamed afterwards.
fn device_path(name: Option<&str>) -> io::Result<(String, bool)> {
    let Some(name) = name else {
        return Ok(("/dev/tun".into(), false));
    };
    // the name and its terminating NUL must fit
    if name.is_empty()
        || name.len() >= libc::IFNAMSIZ
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid interface name {name:?}"),
        ));
    }
    if let Some(n) = name.strip_prefix("tun")
        && !n.is_empty()
        && n.bytes().all(|b| b.is_ascii_digit())
    {
        return Ok((format!("/dev/{name}"), false));
    }
    Ok(("/dev/tun".into(), true))
}

/// The interface's current name.
fn interface_name(fd: &OwnedFd) -> io::Result<String> {
    // SAFETY: ifreq is plain old data, for which all zeroes is valid
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    // SAFETY: TUNGIFNAME writes an ifreq, which `req` is
    unsafe { tun_get_name(fd.as_raw_fd(), &mut req) }?;
    let bytes: Vec<u8> = req.ifr_name.iter().map(|&c| c as u8).collect();
    let name = CStr::from_bytes_until_nul(&bytes)
        .map_err(|_| io::Error::other("the interface's name isn't terminated"))?;
    Ok(name.to_string_lossy().into_owned())
}

/// Set an int flag through `ioctl`.
fn set_flag(
    fd: &OwnedFd,
    ioctl: unsafe fn(libc::c_int, *const libc::c_int) -> nix::Result<libc::c_int>,
) -> nix::Result<()> {
    let on: libc::c_int = 1;
    // SAFETY: both flags take a pointer to an int, which `on` is, and
    // only read it
    unsafe { ioctl(fd.as_raw_fd(), &on) }?;
    Ok(())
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
            "a tun device has one queue: tun_queues must be 1 on FreeBSD",
        ));
    }
    let (path, rename) = device_path(name)?;
    let fd: OwnedFd = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::EACCES | libc::EPERM) => io::Error::new(
                io::ErrorKind::PermissionDenied,
                "creating the tun device needs root",
            ),
            Some(libc::EBUSY) => io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} is in use", name.unwrap_or("the tun device")),
            ),
            _ => io::Error::new(e.kind(), format!("can't open {path}: {e}")),
        })?
        .into();
    set_flag(&fd, tun_set_head)?;
    let transient = set_flag(&fd, tun_set_transient).is_ok();
    let created = interface_name(&fd)?;
    // from here on, the interface goes away with the device
    let mut device = Device::new(fd, (!transient).then(|| created.clone()))?;
    let interface = match name {
        Some(name) if rename => {
            rename_interface(&created, name).map_err(|e| {
                io::Error::new(e.kind(), format!("can't name the tun device {name}: {e}"))
            })?;
            device.renamed(name);
            name.to_string()
        }
        _ => created,
    };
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
    fn device_paths() {
        assert_eq!(device_path(None).unwrap(), ("/dev/tun".into(), false));
        assert_eq!(
            device_path(Some("tun7")).unwrap(),
            ("/dev/tun7".into(), false)
        );
        assert_eq!(
            device_path(Some("weft0")).unwrap(),
            ("/dev/tun".into(), true)
        );
        assert_eq!(device_path(Some("tun")).unwrap(), ("/dev/tun".into(), true));
        assert!(device_path(Some("")).is_err());
        assert!(device_path(Some("../x")).is_err());
        assert!(device_path(Some("a-very-long-name0")).is_err());
    }
}

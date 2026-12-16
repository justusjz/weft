//! The two ioctls that create a TUN device queue, behind a safe API:
//! `TUNSETIFF`, which attaches a descriptor of `/dev/net/tun` to a device
//! (creating it if needed), and `TUNSETOFFLOAD`. Everything else about the
//! device goes through rtnetlink (see `netlink`).

#![allow(unsafe_code)]

use std::{
    ffi::CStr,
    fs::OpenOptions,
    io,
    os::{
        fd::{AsRawFd, BorrowedFd, OwnedFd},
        unix::fs::OpenOptionsExt,
    },
};

/// Offloads for virtio-net headers: checksums and TCP segmentation
/// (TSO), which every Linux with `IFF_VNET_HDR` has.
pub const TCP_OFFLOADS: libc::c_uint = libc::TUN_F_CSUM | libc::TUN_F_TSO4 | libc::TUN_F_TSO6;
/// UDP segmentation (USO), since Linux 6.2.
pub const UDP_OFFLOADS: libc::c_uint = libc::TUN_F_USO4 | libc::TUN_F_USO6;

/// Open a queue of the TUN device named `name`, creating the device if it
/// doesn't exist, or of a new device the kernel names (`None`). Each read
/// and write starts with a virtio-net header (`IFF_VNET_HDR`), without
/// packet information (`IFF_NO_PI`). Only with `multi_queue` can further
/// queues be opened, with the same flags. Returns the (non-blocking)
/// descriptor and the device's name.
pub fn open_queue(name: Option<&str>, multi_queue: bool) -> io::Result<(OwnedFd, String)> {
    // SAFETY: ifreq is plain old data, for which all zeroes is valid
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    if let Some(name) = name {
        // the name and its terminating NUL must fit
        if name.is_empty() || name.len() >= libc::IFNAMSIZ || name.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid interface name {name:?}"),
            ));
        }
        for (to, &from) in req.ifr_name.iter_mut().zip(name.as_bytes()) {
            *to = from as libc::c_char;
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/net/tun")
        .map_err(|e| io::Error::new(e.kind(), format!("can't open /dev/net/tun: {e}")))?;
    let fd = OwnedFd::from(file);
    let flags = libc::IFF_TUN
        | libc::IFF_NO_PI
        | libc::IFF_VNET_HDR
        | if multi_queue {
            libc::IFF_MULTI_QUEUE
        } else {
            0
        };
    req.ifr_ifru.ifru_flags = flags as libc::c_short;
    // SAFETY: TUNSETIFF reads and writes the ifreq, which outlives the
    // call, on a descriptor we own
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNSETIFF, &mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // the kernel wrote the device's name back, NUL terminated (c_char is i8
    // on x86-64, u8 on AArch64)
    #[allow(clippy::unnecessary_cast)]
    let name: Vec<u8> = req.ifr_name.iter().map(|&c| c as u8).collect();
    let name = CStr::from_bytes_until_nul(&name)
        .ok()
        .and_then(|n| n.to_str().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad interface name"))?
        .to_owned();
    Ok((fd, name))
}

/// Set the offloads (`TUN_F_*`) the TUN device of `fd` accepts, i.e. which
/// superpackets it may hand us. They apply to the whole device.
pub fn set_offload(fd: BorrowedFd, offloads: libc::c_uint) -> io::Result<()> {
    // SAFETY: TUNSETOFFLOAD takes its argument by value
    let result = unsafe {
        libc::ioctl(
            fd.as_raw_fd(),
            libc::TUNSETOFFLOAD,
            libc::c_ulong::from(offloads),
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_names() {
        for name in ["", "a-name-too-long!", "nul\0"] {
            let err = open_queue(Some(name), false).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{name:?}");
        }
    }
}

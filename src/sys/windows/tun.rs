//! TUN devices on Windows: a Wintun adapter and its session (see
//! `wintun`). Packets are plain IP packets, without virtio-net headers or
//! offloads, and there is one queue.
//!
//! The adapter's GUID is derived from its name, so that Windows recognizes
//! it as the same network every time (and keeps, for example, its firewall
//! profile). Wintun removes the adapter when we close it, or when the
//! process ends.

use std::{ffi::OsStr, io, slice};

use aws_lc_rs::digest::{SHA256, digest};
use windows_sys::{
    Win32::{
        Foundation::{
            ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_HANDLE_EOF, ERROR_NO_MORE_ITEMS,
            GetLastError, HANDLE, WAIT_FAILED,
        },
        NetworkManagement::Ndis::NET_LUID_LH,
        System::Threading::{INFINITE, WaitForMultipleObjects},
    },
    core::GUID,
};

use super::{
    event::StopEvent,
    ipconfig,
    wintun::{self, Wintun, wide},
};
use crate::{sys::tun::Created, util::prefix::Prefix};

/// The adapter's name if the configuration doesn't give one.
const DEFAULT_NAME: &str = "weft";
/// The size of each of the session's rings (Wintun allows 128 KiB to
/// 64 MiB): about 6000 full-sized packets, like WireGuard's.
const RING_CAPACITY: u32 = 0x80_0000;
/// ERROR_ALREADY_EXISTS as an HRESULT.
const HRESULT_ALREADY_EXISTS: u32 = 0x8007_00b7;
/// The largest IP packet Wintun takes.
const MAX_PACKET: usize = 0xffff;

/// The adapter, removed when dropped.
struct Adapter {
    wintun: &'static Wintun,
    handle: wintun::Adapter,
}

impl Drop for Adapter {
    fn drop(&mut self) {
        // SAFETY: a live adapter we created, closed once
        unsafe { (self.wintun.close_adapter)(self.handle) };
    }
}

/// The one queue of a Wintun adapter: its session.
pub struct Device {
    wintun: &'static Wintun,
    session: wintun::Session,
    read_event: HANDLE,
    // dropped after the session, which needs it
    _adapter: Adapter,
}

// SAFETY: Wintun's receive, release, allocate and send functions are
// thread-safe (wintun.h); the handles are only used through them, and the
// session lives as long as `Device`
unsafe impl Send for Device {}
// SAFETY: as above
unsafe impl Sync for Device {}

impl Drop for Device {
    fn drop(&mut self) {
        // SAFETY: a live session, ended once; nothing uses it anymore
        unsafe { (self.wintun.end_session)(self.session) };
    }
}

impl Device {
    pub fn read(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        let mut size = 0u32;
        // SAFETY: a live session, and a live value to write to
        let packet = unsafe { (self.wintun.receive_packet)(self.session, &mut size) };
        if packet.is_null() {
            // SAFETY: no preconditions
            return match unsafe { GetLastError() } {
                ERROR_NO_MORE_ITEMS => Ok(None),
                ERROR_HANDLE_EOF => Err(io::Error::other("the Wintun adapter went away")),
                error => Err(io::Error::from_raw_os_error(error as i32)),
            };
        }
        let size = size as usize;
        // a packet too big for the buffer (Wintun's are at most 64 KiB,
        // as are our buffers): dropped, read as empty
        let n = if size <= buf.len() {
            // SAFETY: Wintun hands out `size` readable bytes, ours until
            // released below
            buf[..size].copy_from_slice(unsafe { slice::from_raw_parts(packet, size) });
            size
        } else {
            0
        };
        // SAFETY: the packet received above, released once
        unsafe { (self.wintun.release_receive_packet)(self.session, packet) };
        Ok(Some(n))
    }

    /// Write one packet. If the ring is full, it's dropped, like a write
    /// to a full TUN queue on Linux.
    pub fn write(&self, pieces: &[&[u8]]) -> bool {
        let len: usize = pieces.iter().map(|p| p.len()).sum();
        if len == 0 || len > MAX_PACKET {
            return false;
        }
        // SAFETY: a live session
        let packet = unsafe { (self.wintun.allocate_send_packet)(self.session, len as u32) };
        if packet.is_null() {
            return false;
        }
        // SAFETY: Wintun hands out `len` writable bytes, ours until sent
        let out = unsafe { slice::from_raw_parts_mut(packet, len) };
        let mut at = 0;
        for piece in pieces {
            out[at..at + piece.len()].copy_from_slice(piece);
            at += piece.len();
        }
        // SAFETY: the packet allocated above, sent once
        unsafe { (self.wintun.send_packet)(self.session, packet) };
        true
    }

    pub fn wait_readable(&self, stop: &StopEvent) -> io::Result<()> {
        let handles = [self.read_event, stop.as_raw_handle()];
        // SAFETY: live event handles (the session's, which it manages, and
        // the stop event's)
        if unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) } == WAIT_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// The adapter's GUID, from its name: the same name gives the same
/// network to Windows every time.
fn adapter_guid(name: &str) -> GUID {
    let hash = digest(&SHA256, format!("weft tun adapter {name}").as_bytes());
    let mut bytes: [u8; 16] = hash.as_ref()[..16].try_into().unwrap();
    // an RFC 9562 UUID of version 8 (custom)
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    GUID::from_u128(u128::from_be_bytes(bytes))
}

/// The LUID of the adapter named `name`.
fn luid(name: &str) -> io::Result<NET_LUID_LH> {
    let alias = wide(OsStr::new(name));
    // SAFETY: a plain C union of integers, for which all-zero is valid
    let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
    // SAFETY: a zero-terminated string, and a live value to write to
    let error = unsafe {
        windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceAliasToLuid(
            alias.as_ptr(),
            &mut luid,
        )
    };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    Ok(luid)
}

/// Set the MTU of the adapter named `name` (one we created), on reload.
pub fn set_mtu(name: &str, mtu: u16) -> io::Result<()> {
    ipconfig::set_mtu(luid(name)?, mtu)
}

/// Route `prefix` to the adapter named `name`, on reload.
pub fn add_route(name: &str, prefix: Prefix) -> io::Result<()> {
    ipconfig::add_route(luid(name)?, prefix)
}

/// Remove the route to `prefix` from the adapter named `name`, on reload.
pub fn delete_route(name: &str, prefix: Prefix) -> io::Result<()> {
    ipconfig::delete_route(luid(name)?, prefix)
}

pub fn create(
    name: Option<&str>,
    addresses: &[Prefix],
    routes: &[Prefix],
    mtu: u16,
    queues: usize,
) -> io::Result<Created> {
    if queues != 1 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Wintun has one queue: tun_queues must be 1 on Windows",
        ));
    }
    let name = name.unwrap_or(DEFAULT_NAME);
    let wintun = wintun::wintun()?;
    let guid = adapter_guid(name);
    let wide_name = wide(OsStr::new(name));
    let tunnel_type = wide(OsStr::new("Weft"));
    // SAFETY: zero-terminated strings and a live GUID
    let handle =
        unsafe { (wintun.create_adapter)(wide_name.as_ptr(), tunnel_type.as_ptr(), &guid) };
    if handle.is_null() {
        // SAFETY: no preconditions
        let error = unsafe { GetLastError() };
        if error == ERROR_ACCESS_DENIED {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "creating the TUN adapter needs Administrator rights",
            ));
        }
        // Wintun reports it as an HRESULT
        if error == ERROR_ALREADY_EXISTS || error == HRESULT_ALREADY_EXISTS {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "a network adapter named {name} already exists: is Weft already running \
                     (with the same tun_name)?"
                ),
            ));
        }
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    let adapter = Adapter { wintun, handle };
    // SAFETY: a plain C union of integers, for which all-zero is valid
    let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
    // SAFETY: a live adapter, and a live value to write to
    unsafe { (wintun.get_adapter_luid)(adapter.handle, &mut luid) };
    ipconfig::set_mtu(luid, mtu)?;
    for &address in addresses {
        ipconfig::add_address(luid, address).map_err(|e| {
            io::Error::new(e.kind(), format!("can't add the address {address}: {e}"))
        })?;
    }
    for &route in routes {
        ipconfig::add_route(luid, route).map_err(|e| {
            io::Error::new(e.kind(), format!("can't add the route to {route}: {e}"))
        })?;
    }
    // SAFETY: a live adapter, and a capacity Wintun allows
    let session = unsafe { (wintun.start_session)(adapter.handle, RING_CAPACITY) };
    if session.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a live session; the event belongs to it
    let read_event = unsafe { (wintun.get_read_wait_event)(session) };
    let device = Device {
        wintun,
        session,
        read_event,
        _adapter: adapter,
    };
    Ok(Created {
        queues: vec![device],
        vnet_hdr: false,
        udp_offload: false,
        name: name.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_is_stable_and_per_name() {
        let a = adapter_guid("weft");
        assert_eq!(adapter_guid("weft").data1, a.data1);
        assert_ne!(adapter_guid("other").data1, a.data1);
        // version 8
        assert_eq!(a.data3 >> 12, 8);
    }
}

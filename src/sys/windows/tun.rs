//! TUN devices on Windows: a Wintun adapter, and its session's rings (see
//! `rings`), registered by whoever created the adapter: this process, or
//! the privileged parent, which hands the node the rings (see
//! `node::privsep`). Packets are plain IP packets, without virtio-net
//! headers or offloads, and there is one queue.
//!
//! The adapter's GUID is derived from its name, so that Windows recognizes
//! it as the same network every time (and keeps, for example, its firewall
//! profile). Wintun removes the adapter when we close it, or when the
//! process ends.

use std::{
    ffi::OsStr,
    io, mem,
    os::windows::io::{BorrowedHandle, FromRawHandle, OwnedHandle},
    ptr,
};

use aws_lc_rs::digest::{SHA256, digest};
use windows_sys::{
    Win32::{
        Devices::DeviceAndDriverInstallation::{
            CM_GET_DEVICE_INTERFACE_LIST_PRESENT, CM_Get_Device_Interface_List_SizeW,
            CM_Get_Device_Interface_ListW, CR_SUCCESS, DICS_FLAG_GLOBAL, DIGCF_PRESENT, DIREG_DRV,
            GUID_DEVCLASS_NET, SP_DEVINFO_DATA, SetupDiDestroyDeviceInfoList,
            SetupDiEnumDeviceInfo, SetupDiGetClassDevsW, SetupDiGetDeviceInstanceIdW,
            SetupDiOpenDevRegKey,
        },
        Foundation::{
            ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, GENERIC_READ, GENERIC_WRITE, GetLastError,
            INVALID_HANDLE_VALUE,
        },
        NetworkManagement::Ndis::NET_LUID_LH,
        Storage::FileSystem::{
            CreateFileW, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        },
        System::Registry::{KEY_READ, RegCloseKey, RegQueryValueExW},
    },
    core::GUID,
};

pub use super::rings::Reader;
use super::{
    event::StopEvent,
    ipconfig,
    rings::Rings,
    wintun::{self, Wintun, wide},
};
use crate::{sys::tun::Created, util::prefix::Prefix};

/// The adapter's name if the configuration doesn't give one.
const DEFAULT_NAME: &str = "weft";
/// ERROR_ALREADY_EXISTS as an HRESULT.
const HRESULT_ALREADY_EXISTS: u32 = 0x8007_00b7;
/// `GUID_DEVINTERFACE_NET`: the device interface of network adapters.
const GUID_DEVINTERFACE_NET: GUID = GUID::from_u128(0xcac88484_7515_4c03_82e6_71a87abac361);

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

// SAFETY: Wintun's adapter functions are thread-safe; the handle is only
// closed when dropped
unsafe impl Send for Adapter {}
// SAFETY: as above
unsafe impl Sync for Adapter {}

/// What keeps the session going, in the process that registered the
/// rings: the adapter's device file (closing it ends the session), and the
/// adapter.
struct Owner {
    _device: OwnedHandle,
    _adapter: Adapter,
}

/// The one queue of a Wintun adapter: its session's rings.
pub struct Device {
    // first: closing the device file ends the session before the rings'
    // memory goes
    _owner: Option<Owner>,
    rings: Rings,
}

impl Device {
    /// The rings of a device the privileged parent created, from the
    /// handles `handles` gave it (section, then the two events).
    pub fn from_handles(handles: Vec<OwnedHandle>) -> io::Result<Device> {
        let Ok([section, readable, written]) = <[OwnedHandle; 3]>::try_from(handles) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a Wintun session takes three handles",
            ));
        };
        Ok(Device {
            _owner: None,
            rings: Rings::from_handles(section, readable, written)?,
        })
    }

    /// The handles to give another process the device (see `from_handles`).
    pub fn handles(&self) -> Vec<BorrowedHandle<'_>> {
        self.rings.handles().into()
    }

    /// The one reader of the queue (see `Rings::reader`).
    pub fn reader(&self) -> Reader {
        self.rings.reader()
    }

    pub fn read(&self, reader: &mut Reader, buf: &mut [u8]) -> io::Result<Option<usize>> {
        self.rings.read(reader, buf)
    }

    /// Write one packet. If the ring is full, it's dropped, like a write
    /// to a full TUN queue on Linux.
    pub fn write(&self, pieces: &[&[u8]]) -> bool {
        self.rings.write(pieces)
    }

    pub fn wait_readable(&self, stop: &StopEvent) -> io::Result<()> {
        self.rings.wait_readable(stop)
    }
}

/// Open the device file of the network adapter whose instance GUID
/// (`NetCfgInstanceId`) is `guid`, as Wintun finds it for its own sessions
/// (`AdapterGetDeviceObjectFileName`): through the adapter's device
/// instance, its interface of class `GUID_DEVINTERFACE_NET`.
fn open_device(guid: &GUID) -> io::Result<OwnedHandle> {
    let want = format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4[0],
        guid.data4[1],
        guid.data4[2],
        guid.data4[3],
        guid.data4[4],
        guid.data4[5],
        guid.data4[6],
        guid.data4[7]
    );
    // SAFETY: the network class, present devices only
    let set = unsafe {
        SetupDiGetClassDevsW(
            &GUID_DEVCLASS_NET,
            ptr::null(),
            ptr::null_mut(),
            DIGCF_PRESENT,
        )
    };
    if set == INVALID_HANDLE_VALUE as isize {
        return Err(io::Error::last_os_error());
    }
    struct Set(windows_sys::Win32::Devices::DeviceAndDriverInstallation::HDEVINFO);
    impl Drop for Set {
        fn drop(&mut self) {
            // SAFETY: a list we got, destroyed once
            unsafe { SetupDiDestroyDeviceInfoList(self.0) };
        }
    }
    let set = Set(set);
    for index in 0.. {
        // SAFETY: plain data, for which all-zero is valid
        let mut info: SP_DEVINFO_DATA = unsafe { mem::zeroed() };
        info.cbSize = size_of::<SP_DEVINFO_DATA>() as u32;
        // SAFETY: a live list, and a live value to fill in
        if unsafe { SetupDiEnumDeviceInfo(set.0, index, &mut info) } == 0 {
            break;
        }
        // SAFETY: a live list and device
        let key =
            unsafe { SetupDiOpenDevRegKey(set.0, &info, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_READ) };
        if key == INVALID_HANDLE_VALUE as _ {
            continue;
        }
        let mut value = [0u16; 64];
        let mut len = (value.len() * 2) as u32;
        let name = wide(OsStr::new("NetCfgInstanceId"));
        // SAFETY: an open key, a zero-terminated name, and a buffer of `len`
        // bytes
        let result = unsafe {
            RegQueryValueExW(
                key,
                name.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                value.as_mut_ptr() as *mut u8,
                &mut len,
            )
        };
        // SAFETY: the key we opened, closed once
        unsafe { RegCloseKey(key) };
        if result != 0 {
            continue;
        }
        let got = String::from_utf16_lossy(&value[..(len as usize / 2).min(value.len())]);
        if !got.trim_end_matches('\0').eq_ignore_ascii_case(&want) {
            continue;
        }
        let mut id = [0u16; 512];
        // SAFETY: a live list and device, and a buffer of the size given
        if unsafe {
            SetupDiGetDeviceInstanceIdW(
                set.0,
                &info,
                id.as_mut_ptr(),
                id.len() as u32,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut size = 0u32;
        // SAFETY: a zero-terminated instance ID
        let result = unsafe {
            CM_Get_Device_Interface_List_SizeW(
                &mut size,
                &GUID_DEVINTERFACE_NET,
                id.as_ptr(),
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
            )
        };
        if result != CR_SUCCESS || size == 0 {
            return Err(io::Error::other(
                "the Wintun adapter has no device interface",
            ));
        }
        let mut list = vec![0u16; size as usize];
        // SAFETY: as above, and a buffer of `size` characters
        let result = unsafe {
            CM_Get_Device_Interface_ListW(
                &GUID_DEVINTERFACE_NET,
                id.as_ptr(),
                list.as_mut_ptr(),
                size,
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
            )
        };
        if result != CR_SUCCESS {
            return Err(io::Error::other(
                "can't get the Wintun adapter's device interface",
            ));
        }
        // the first of the zero-terminated paths, zero-terminated
        let end = list.iter().position(|&c| c == 0).unwrap_or(list.len() - 1);
        list.truncate(end);
        list.push(0);
        // SAFETY: a zero-terminated path; no security attributes or
        // template, both optional
        let device = unsafe {
            CreateFileW(
                list.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if device == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a new handle that nothing else owns
        return Ok(unsafe { OwnedHandle::from_raw_handle(device) });
    }
    Err(io::Error::other(format!(
        "the Wintun adapter {want} wasn't found"
    )))
}

/// The adapter's GUID, from its name: the same name gives the same
/// network to Windows every time.
pub(super) fn adapter_guid(name: &str) -> GUID {
    let hash = digest(&SHA256, format!("weft tun adapter {name}").as_bytes());
    let mut bytes: [u8; 16] = hash.as_ref()[..16].try_into().unwrap();
    // an RFC 9562 UUID of version 8 (custom)
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    GUID::from_u128(u128::from_be_bytes(bytes))
}

/// The LUID of the adapter named `name`.
pub(super) fn luid(name: &str) -> io::Result<NET_LUID_LH> {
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
    // the session: our rings, registered on the adapter's device file
    let rings = Rings::new()?;
    let device = open_device(&guid)?;
    rings.register(&device)?;
    let device = Device {
        _owner: Some(Owner {
            _device: device,
            _adapter: adapter,
        }),
        rings,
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

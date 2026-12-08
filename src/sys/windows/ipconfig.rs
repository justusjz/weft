//! Configuring the TUN adapter's IP: addresses, routes and MTU, through
//! the IP Helper API (like `ip addr add`, `ip route add`/`del` and `ip link
//! set mtu` on Linux).

use std::{
    io, mem,
    net::IpAddr,
    thread,
    time::{Duration, Instant},
};

use windows_sys::Win32::{
    Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, WIN32_ERROR},
    NetworkManagement::{
        IpHelper::{
            CreateIpForwardEntry2, CreateUnicastIpAddressEntry, DeleteIpForwardEntry2,
            GetIpInterfaceEntry, InitializeIpForwardEntry, InitializeIpInterfaceEntry,
            InitializeUnicastIpAddressEntry, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
            MIB_UNICASTIPADDRESS_ROW, SetIpInterfaceEntry,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{ADDRESS_FAMILY, AF_INET, AF_INET6, IpDadStatePreferred, SOCKADDR_INET},
};

use crate::util::prefix::Prefix;

/// How long to wait for a new adapter's IP interfaces to appear.
const APPEAR_TIMEOUT: Duration = Duration::from_secs(5);

fn check(result: WIN32_ERROR) -> io::Result<()> {
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    Ok(())
}

fn family(ip: IpAddr) -> ADDRESS_FAMILY {
    match ip {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    }
}

fn sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    // SAFETY: a plain C union of integers, for which all-zero is valid
    let mut addr: SOCKADDR_INET = unsafe { mem::zeroed() };
    match ip {
        IpAddr::V4(v4) => {
            addr.Ipv4.sin_family = AF_INET;
            // the address in network byte order, as it is in memory
            addr.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
        }
        IpAddr::V6(v6) => {
            addr.Ipv6.sin6_family = AF_INET6;
            addr.Ipv6.sin6_addr.u.Byte = v6.octets();
        }
    }
    addr
}

/// Add one of our addresses, with its on-link prefix (which also routes
/// that network to the adapter). Already there is fine.
pub fn add_address(luid: NET_LUID_LH, address: Prefix) -> io::Result<()> {
    // SAFETY: a plain C struct, which Initialize then fills in
    let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { mem::zeroed() };
    // SAFETY: a live row
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceLuid = luid;
    row.Address = sockaddr(address.addr());
    row.OnLinkPrefixLength = address.len();
    // ours alone: no duplicate address detection to wait for
    row.DadState = IpDadStatePreferred;
    // SAFETY: a live, initialized row
    match unsafe { CreateUnicastIpAddressEntry(&row) } {
        ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
        result => check(result),
    }
}

/// The route to `prefix` through the adapter (on-link: no next hop).
fn route_row(luid: NET_LUID_LH, prefix: Prefix) -> MIB_IPFORWARD_ROW2 {
    // SAFETY: a plain C struct, which Initialize then fills in
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { mem::zeroed() };
    // SAFETY: a live row
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = luid;
    row.DestinationPrefix.Prefix = sockaddr(prefix.addr());
    row.DestinationPrefix.PrefixLength = prefix.len();
    row.NextHop.si_family = family(prefix.addr());
    row.Metric = 0;
    row
}

/// Route `prefix` to the adapter (on-link: no next hop). Already there is
/// fine.
pub fn add_route(luid: NET_LUID_LH, prefix: Prefix) -> io::Result<()> {
    let row = route_row(luid, prefix);
    // SAFETY: a live, initialized row
    match unsafe { CreateIpForwardEntry2(&row) } {
        ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
        result => check(result),
    }
}

/// Remove the route to `prefix` from the adapter. Already gone is fine.
pub fn delete_route(luid: NET_LUID_LH, prefix: Prefix) -> io::Result<()> {
    let row = route_row(luid, prefix);
    // SAFETY: a live, initialized row
    match unsafe { DeleteIpForwardEntry2(&row) } {
        ERROR_NOT_FOUND => Ok(()),
        result => check(result),
    }
}

/// Set the adapter's MTU for IPv4 and IPv6, waiting for a new adapter's IP
/// interfaces to appear.
pub fn set_mtu(luid: NET_LUID_LH, mtu: u16) -> io::Result<()> {
    for family in [AF_INET6, AF_INET] {
        // SAFETY: a plain C struct, which Initialize then fills in
        let mut row: MIB_IPINTERFACE_ROW = unsafe { mem::zeroed() };
        // SAFETY: a live row
        unsafe { InitializeIpInterfaceEntry(&mut row) };
        row.Family = family;
        row.InterfaceLuid = luid;
        let start = Instant::now();
        loop {
            // SAFETY: a live row with the family and LUID set
            match unsafe { GetIpInterfaceEntry(&mut row) } {
                ERROR_NOT_FOUND if start.elapsed() < APPEAR_TIMEOUT => {
                    thread::sleep(Duration::from_millis(50));
                }
                result => {
                    check(result)?;
                    break;
                }
            }
        }
        row.NlMtu = u32::from(mtu);
        // SetIpInterfaceEntry rejects IPv4 rows that keep it
        if family == AF_INET {
            row.SitePrefixLength = 0;
        }
        // SAFETY: a live row, as GetIpInterfaceEntry filled it in
        check(unsafe { SetIpInterfaceEntry(&mut row) })?;
    }
    Ok(())
}

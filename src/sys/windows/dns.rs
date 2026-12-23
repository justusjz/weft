//! The system's DNS on Windows: rules in the Name Resolution Policy Table
//! (NRPT), which send the names in some zones to servers of their own, as
//! `Add-DnsClientNrptRule` adds them. The DNS client reads them from the
//! registry; not from its own key, though, once there are rules from a group
//! policy (e.g. a company's): then ours have to be with those.
//!
//! The rules would outlive us. They say whose they are, so that those of a
//! Weft that was killed can be told and removed (`recover`), and they're
//! volatile: a restart of Windows removes them in any case.

#![allow(unsafe_code)]

use std::{
    ffi::OsStr,
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6},
    ptr,
};

use windows_sys::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, WIN32_ERROR},
    NetworkManagement::{
        IpHelper::{
            GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
            GAA_FLAG_SKIP_UNICAST, GetAdaptersAddresses, GetIfEntry2, IF_TYPE_SOFTWARE_LOOPBACK,
            IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2,
        },
        Ndis::IfOperStatusUp,
    },
    Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
    },
    System::{
        GroupPolicy::RefreshPolicyEx,
        LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
        Registry::{
            HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_DWORD, REG_MULTI_SZ,
            REG_OPTION_NON_VOLATILE, REG_OPTION_VOLATILE, REG_SZ, RRF_RT_REG_MULTI_SZ,
            RRF_RT_REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegEnumKeyExW,
            RegGetValueW, RegOpenKeyExW, RegSetValueExW,
        },
    },
};

use super::{
    ipconfig,
    tun::{adapter_guid, luid},
    wintun::{function, wide},
};
use crate::{node::resolver, sys::tun::Route, util::prefix::Prefix};

/// The rules stay in the registry.
pub const STAYS: bool = true;

/// The DNS client's own rules, and a group policy's.
const LOCAL: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
const POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
/// Starts the comment of our rules; the adapter's name follows.
const COMMENT: &str = "Weft: ";
/// Windows ignores a rule for more names.
const NAMES_PER_RULE: usize = 50;
/// `ConfigOptions`: the rule has DNS servers.
const GENERIC_SERVERS: u32 = 8;
/// `RefreshPolicyEx`: also what hasn't changed.
const RP_FORCE: u32 = 1;

fn check_error(result: WIN32_ERROR) -> io::Result<()> {
    match result {
        0 => Ok(()),
        error => Err(io::Error::from_raw_os_error(error as i32)),
    }
}

fn text(s: &str) -> Vec<u16> {
    wide(OsStr::new(s))
}

/// An open registry key.
struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: a key we opened, closed once
        unsafe { RegCloseKey(self.0) };
    }
}

impl Key {
    /// Create `path` in HKEY_LOCAL_MACHINE, or open it.
    fn create(path: &str, volatile: bool) -> io::Result<Key> {
        let mut key: HKEY = ptr::null_mut();
        let options = match volatile {
            true => REG_OPTION_VOLATILE,
            false => REG_OPTION_NON_VOLATILE,
        };
        // SAFETY: a zero-terminated path, and a live value for the key
        check_error(unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                text(path).as_ptr(),
                0,
                ptr::null(),
                options,
                KEY_READ | KEY_WRITE,
                ptr::null(),
                &mut key,
                ptr::null_mut(),
            )
        })?;
        Ok(Key(key))
    }

    /// Open `path` in HKEY_LOCAL_MACHINE, if it exists.
    fn open(path: &str) -> io::Result<Option<Key>> {
        let mut key: HKEY = ptr::null_mut();
        // SAFETY: a zero-terminated path, and a live value for the key
        match unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                text(path).as_ptr(),
                0,
                KEY_READ,
                &mut key,
            )
        } {
            ERROR_FILE_NOT_FOUND => Ok(None),
            result => check_error(result).map(|()| Some(Key(key))),
        }
    }

    /// The names of the keys in it.
    fn keys(&self) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        loop {
            // a key's name has at most 255 characters
            let mut name = [0u16; 256];
            let mut len = name.len() as u32;
            // SAFETY: an open key, and a buffer of `len` characters
            match unsafe {
                RegEnumKeyExW(
                    self.0,
                    names.len() as u32,
                    name.as_mut_ptr(),
                    &mut len,
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            } {
                ERROR_NO_MORE_ITEMS => return Ok(names),
                result => check_error(result)?,
            }
            names.push(String::from_utf16_lossy(&name[..len as usize]));
        }
    }

    fn set(&self, name: &str, kind: u32, data: &[u8]) -> io::Result<()> {
        // SAFETY: an open key, a zero-terminated name, and data of the
        // length given
        check_error(unsafe {
            RegSetValueExW(
                self.0,
                text(name).as_ptr(),
                0,
                kind,
                data.as_ptr(),
                data.len() as u32,
            )
        })
    }

    fn set_number(&self, name: &str, value: u32) -> io::Result<()> {
        self.set(name, REG_DWORD, &value.to_le_bytes())
    }

    fn set_text(&self, name: &str, value: &str) -> io::Result<()> {
        self.set(name, REG_SZ, &bytes(&text(value)))
    }

    /// Texts, each zero-terminated, and one more zero.
    fn set_texts(&self, name: &str, values: &[String]) -> io::Result<()> {
        let mut all: Vec<u16> = values.iter().flat_map(|v| text(v)).collect();
        all.push(0);
        self.set(name, REG_MULTI_SZ, &bytes(&all))
    }

    /// The texts of a value (one, or several); none if it isn't there, or
    /// something else.
    fn texts(&self, name: &str) -> Vec<String> {
        let name = text(name);
        let kinds = RRF_RT_REG_SZ | RRF_RT_REG_MULTI_SZ;
        let mut size = 0u32;
        // SAFETY: an open key, a zero-terminated name, and only the size
        // asked for
        let sized = unsafe {
            RegGetValueW(
                self.0,
                ptr::null(),
                name.as_ptr(),
                kinds,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut size,
            )
        };
        if sized != 0 {
            return Vec::new();
        }
        let mut data = vec![0u16; (size as usize).div_ceil(2)];
        // SAFETY: as above, and a buffer of at least `size` bytes
        let read = unsafe {
            RegGetValueW(
                self.0,
                ptr::null(),
                name.as_ptr(),
                kinds,
                ptr::null_mut(),
                data.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if read != 0 {
            return Vec::new();
        }
        data.truncate(size as usize / 2);
        data.split(|&c| c == 0)
            .filter(|t| !t.is_empty())
            .map(String::from_utf16_lossy)
            .collect()
    }
}

fn bytes(text: &[u16]) -> Vec<u8> {
    text.iter().flat_map(|c| c.to_le_bytes()).collect()
}

/// Remove a rule; already gone is fine.
fn delete(table: &str, rule: &str) -> io::Result<()> {
    // SAFETY: a zero-terminated path
    match unsafe {
        RegDeleteTreeW(
            HKEY_LOCAL_MACHINE,
            text(&format!(r"{table}\{rule}")).as_ptr(),
        )
    } {
        ERROR_FILE_NOT_FOUND => Ok(()),
        result => check_error(result),
    }
}

/// A rule in the table `table`: its key's name, and the adapter whose it
/// is if it's one of ours.
fn rules(table: &str) -> io::Result<Vec<(String, Option<String>)>> {
    let Some(key) = Key::open(table)? else {
        return Ok(Vec::new());
    };
    let mut rules = Vec::new();
    for name in key.keys()? {
        let rule = Key::open(&format!(r"{table}\{name}"))?;
        let comments = rule.map(|r| r.texts("Comment")).unwrap_or_default();
        let adapter = comments
            .first()
            .and_then(|c| c.strip_prefix(COMMENT))
            .map(Into::into);
        rules.push((name, adapter));
    }
    Ok(rules)
}

/// The table the DNS client reads.
fn table() -> io::Result<&'static str> {
    let theirs = rules(POLICY)?.iter().any(|(_, adapter)| adapter.is_none());
    Ok(if theirs { POLICY } else { LOCAL })
}

/// The names of each of the rules for `zones`. The dot in front: the zone
/// and all names below it.
fn names(zones: &[String]) -> Vec<Vec<String>> {
    zones
        .chunks(NAMES_PER_RULE)
        .map(|zones| zones.iter().map(|z| format!(".{z}")).collect())
        .collect()
}

/// The key of rule `index` for the adapter `name`: always the same.
fn rule_key(name: &str, index: usize) -> String {
    let id = adapter_guid(&format!("{name} dns {index}"));
    let [a, b, c, d, e, f, g, h] = id.data4;
    format!(
        "{{{:08X}-{:04X}-{:04X}-{a:02X}{b:02X}-{c:02X}{d:02X}{e:02X}{f:02X}{g:02X}{h:02X}}}",
        id.data1, id.data2, id.data3
    )
}

pub fn check() -> Result<(), String> {
    Ok(())
}

pub fn set(name: &str, servers: &[IpAddr], zones: &[String]) -> io::Result<()> {
    let table = table()?;
    remove(|adapter| adapter == name)?;
    // the table itself stays
    drop(Key::create(table, false)?);
    let servers: Vec<String> = servers.iter().map(ToString::to_string).collect();
    for (index, names) in names(zones).iter().enumerate() {
        let rule = Key::create(&format!(r"{table}\{}", rule_key(name, index)), true)?;
        // first: so that it's known as ours, whatever happens
        rule.set_text("Comment", &format!("{COMMENT}{name}"))?;
        rule.set_text("DisplayName", "Weft")?;
        rule.set_number("Version", 2)?;
        rule.set_text("IPSECCARestriction", "")?;
        rule.set_text("GenericDNSServers", &servers.join(";"))?;
        rule.set_number("ConfigOptions", GENERIC_SERVERS)?;
        rule.set_texts("Name", names)?;
    }
    refresh(table);
    Ok(())
}

/// Set the rules again if a group policy's came, went, or replaced them.
pub fn keep(name: &str, servers: &[IpAddr], zones: &[String]) -> io::Result<bool> {
    let table = table()?;
    for (index, names) in names(zones).iter().enumerate() {
        let rule = Key::open(&format!(r"{table}\{}", rule_key(name, index)))?;
        if rule.is_none_or(|r| r.texts("Name") != *names) {
            set(name, servers, zones)?;
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn clear(name: &str) -> io::Result<()> {
    remove(|adapter| adapter == name).map(|_| ())
}

/// An adapter goes away with the process that created it.
pub fn recover() -> io::Result<bool> {
    remove(|adapter| !is_up(adapter))
}

/// Whether the adapter is there, with a program that uses it: Windows
/// goes on knowing the names of those that are gone.
fn is_up(adapter: &str) -> bool {
    let Ok(luid) = luid(adapter) else {
        return false;
    };
    let mut row = MIB_IF_ROW2 {
        InterfaceLuid: luid,
        ..Default::default()
    };
    // SAFETY: a live row, with the LUID it's looked up by
    unsafe { GetIfEntry2(&mut row) == 0 && row.OperStatus == IfOperStatusUp }
}

/// Remove our rules for those adapters `of` picks; whether there were any.
fn remove(of: impl Fn(&str) -> bool) -> io::Result<bool> {
    let mut any = false;
    for table in [LOCAL, POLICY] {
        let mut removed = false;
        for (rule, adapter) in rules(table)? {
            if adapter.is_some_and(|a| of(&a)) {
                delete(table, &rule)?;
                removed = true;
            }
        }
        if removed {
            refresh(table);
            any = true;
        }
    }
    Ok(any)
}

/// Have the DNS client notice other rules in `table`, and forget answers
/// from before.
fn refresh(table: &str) {
    if table == POLICY {
        // SAFETY: no pointers
        if unsafe { RefreshPolicyEx(1, RP_FORCE) } == 0 {
            log::warn!(error:% = io::Error::last_os_error(); "can't have Windows apply the DNS rules");
        }
    }
    // what `ipconfig /flushdns` calls
    let dnsapi = "dnsapi.dll";
    // SAFETY: a zero-terminated name, from the system's directory only
    let module = unsafe {
        LoadLibraryExW(
            text(dnsapi).as_ptr(),
            ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if module.is_null() {
        return;
    }
    type Flush = unsafe extern "system" fn() -> i32;
    // SAFETY: BOOL DnsFlushResolverCache(void)
    let flush = unsafe { function::<Flush>(module, dnsapi, "DnsFlushResolverCache") };
    if let Ok(flush) = flush {
        // SAFETY: the module stays loaded
        unsafe { flush() };
    }
}

/// The address `at`, at port 53.
///
/// # Safety
///
/// `at` must be a socket address as Windows gives it.
unsafe fn server(at: &SOCKET_ADDRESS) -> Option<SocketAddr> {
    if at.lpSockaddr.is_null() {
        return None;
    }
    // SAFETY: every socket address starts with its family, by which the
    // others are read
    unsafe {
        match (*at.lpSockaddr).sa_family {
            AF_INET => {
                let addr = ptr::read_unaligned(at.lpSockaddr.cast::<SOCKADDR_IN>());
                let ip = addr.sin_addr.S_un.S_addr.to_ne_bytes();
                Some((ip, 53).into())
            }
            AF_INET6 => {
                let addr = ptr::read_unaligned(at.lpSockaddr.cast::<SOCKADDR_IN6>());
                let ip = Ipv6Addr::from(addr.sin6_addr.u.Byte);
                Some(SocketAddrV6::new(ip, 53, 0, addr.Anonymous.sin6_scope_id).into())
            }
            _ => None,
        }
    }
}

/// `fec0:0:0:ffff::1` to `::3`: what Windows gives adapters that have no
/// DNS servers; nobody is there.
fn is_placeholder(server: &SocketAddr) -> bool {
    matches!(server.ip(), IpAddr::V6(ip) if ip.segments()[0] & 0xffc0 == 0xfec0)
}

/// The DNS servers of the adapters that lead anywhere (all that are up, if
/// none has a gateway), the preferred adapter's first.
pub fn servers() -> Vec<SocketAddr> {
    let flags = GAA_FLAG_INCLUDE_GATEWAYS
        | GAA_FLAG_SKIP_UNICAST
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST;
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
            _ => return Vec::new(),
        }
    }
    if buffer.is_empty() {
        return Vec::new();
    }
    // whether it has a gateway, its metric and servers
    let mut adapters: Vec<(bool, u32, Vec<SocketAddr>)> = Vec::new();
    let mut next = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    // SAFETY: the lists Windows wrote into the buffer, which end with null
    unsafe {
        while let Some(adapter) = next.as_ref() {
            next = adapter.Next;
            if adapter.OperStatus != IfOperStatusUp || adapter.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
                continue;
            }
            let mut servers = Vec::new();
            let mut server_at = adapter.FirstDnsServerAddress.cast_const();
            while let Some(entry) = server_at.as_ref() {
                server_at = entry.Next;
                servers.extend(server(&entry.Address));
            }
            let metric = adapter.Ipv4Metric.min(adapter.Ipv6Metric);
            adapters.push((!adapter.FirstGatewayAddress.is_null(), metric, servers));
        }
    }
    preferred(adapters)
}

/// `servers` from its adapters: whether each has a gateway, its metric and
/// servers.
fn preferred(mut adapters: Vec<(bool, u32, Vec<SocketAddr>)>) -> Vec<SocketAddr> {
    for (_, _, servers) in &mut adapters {
        servers.retain(|s| !is_placeholder(s));
        *servers = resolver::usual_servers(servers);
    }
    adapters.retain(|(_, _, servers)| !servers.is_empty());
    if adapters.iter().any(|(gateway, _, _)| *gateway) {
        adapters.retain(|(gateway, _, _)| *gateway);
    }
    adapters.sort_by_key(|(_, metric, _)| *metric);
    let mut found = Vec::new();
    for server in adapters.into_iter().flat_map(|(_, _, servers)| servers) {
        if !found.contains(&server) {
            found.push(server);
        }
    }
    found
}

/// Route `address`, our resolver's, to the adapter `name`. `AlreadyExists`
/// if another adapter has it: Windows would take both.
pub fn add_route(name: &str, address: IpAddr) -> io::Result<()> {
    let luid = luid(name)?;
    if ipconfig::has_other_host_route(luid, address)? {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("another adapter has a route to {address}"),
        ));
    }
    ipconfig::add_route(luid, host_route(address))
}

/// Undo `add_route`; already gone is fine.
pub fn delete_route(name: &str, address: IpAddr) -> io::Result<()> {
    ipconfig::delete_route(luid(name)?, host_route(address))
}

fn host_route(address: IpAddr) -> Route {
    Route {
        prefix: Prefix::host(address),
        yields: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_for_zones() {
        let zones: Vec<String> = (0..64).map(|i| format!("z{i}.example")).collect();
        let rules = names(&zones);
        assert_eq!(rules.iter().map(Vec::len).collect::<Vec<_>>(), [50, 14]);
        assert_eq!(rules[1][0], ".z50.example");
        assert_eq!(rule_key("weft", 0), rule_key("weft", 0));
        assert_ne!(rule_key("weft", 0), rule_key("weft", 1));
        assert_ne!(rule_key("weft", 0), rule_key("home", 0));
        assert_eq!(rule_key("weft", 0).len(), 38);
    }

    #[test]
    fn servers_of_the_preferred_adapter_first() {
        let list = |servers: &[&str]| servers.iter().map(|s| s.parse().unwrap()).collect();
        let placeholder = list(&["[fec0:0:0:ffff::1]:53", "[fec0:0:0:ffff::2]:53"]);
        let adapters = vec![
            (false, 5, list(&["192.0.2.9:53"])),
            (true, 50, list(&["192.0.2.2:53", "192.0.2.1:53"])),
            (true, 1, placeholder),
            (true, 25, list(&["192.0.2.1:53", "100.100.100.53:53"])),
        ];
        let want: Vec<SocketAddr> = list(&["192.0.2.1:53", "192.0.2.2:53"]);
        assert_eq!(preferred(adapters.clone()), want);
        // none leads anywhere
        let want: Vec<SocketAddr> = list(&["192.0.2.9:53"]);
        assert_eq!(preferred(adapters[..1].to_vec()), want);
    }

    /// The system's own: whatever they are, reading them works.
    #[test]
    fn reads_the_adapters() {
        for server in servers() {
            assert_eq!(server.port(), 53);
            assert!(!is_placeholder(&server));
        }
    }
}

//! IP prefixes and small sets of them.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

/// An IPv4 or IPv6 prefix. An address only matches prefixes of its own
/// family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Prefix {
    addr: IpAddr,
    len: u8,
}

impl Prefix {
    /// The prefix of `addr`'s first `len` bits, or `None` if `len` is too
    /// long for the address family.
    pub fn new(addr: IpAddr, len: u8) -> Option<Prefix> {
        (len <= max_len(addr)).then_some(Prefix { addr, len })
    }

    /// The prefix that matches only `addr`.
    pub fn host(addr: impl Into<IpAddr>) -> Prefix {
        let addr = addr.into();
        Prefix {
            addr,
            len: max_len(addr),
        }
    }

    pub fn is_ipv4(&self) -> bool {
        self.addr.is_ipv4()
    }

    pub fn contains(&self, addr: IpAddr) -> bool {
        match (self.addr, addr) {
            (IpAddr::V6(prefix), IpAddr::V6(addr)) => self.contains_v6(prefix, addr),
            (IpAddr::V4(prefix), IpAddr::V4(addr)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.len)).unwrap_or(0);
                u32::from(addr) & mask == u32::from(prefix) & mask
            }
            _ => false,
        }
    }

    fn contains_v6(&self, prefix: Ipv6Addr, addr: Ipv6Addr) -> bool {
        let mask = u128::MAX
            .checked_shl(128 - u32::from(self.len))
            .unwrap_or(0);
        u128::from(addr) & mask == u128::from(prefix) & mask
    }
}

fn max_len(addr: IpAddr) -> u8 {
    match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

impl FromStr for Prefix {
    type Err = String;

    fn from_str(s: &str) -> Result<Prefix, String> {
        let invalid = || format!("invalid IP prefix: {s}");
        let (addr, len) = s.split_once('/').ok_or_else(invalid)?;
        let addr: IpAddr = addr.parse().map_err(|_| invalid())?;
        let len: u8 = len.parse().map_err(|_| invalid())?;
        Prefix::new(addr, len).ok_or_else(invalid)
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

impl From<Ipv6Addr> for Prefix {
    fn from(addr: Ipv6Addr) -> Prefix {
        Prefix::host(addr)
    }
}

impl From<Ipv4Addr> for Prefix {
    fn from(addr: Ipv4Addr) -> Prefix {
        Prefix::host(addr)
    }
}

/// A few prefixes, e.g. the addresses a peer may send from. Lookups go
/// through all of them, which is fastest for the handful a set holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrefixSet(Box<[Prefix]>);

impl PrefixSet {
    pub fn new(prefixes: impl IntoIterator<Item = Prefix>) -> PrefixSet {
        let mut prefixes: Vec<Prefix> = prefixes.into_iter().collect();
        prefixes.dedup();
        PrefixSet(prefixes.into())
    }

    pub fn contains(&self, addr: IpAddr) -> bool {
        self.0.iter().any(|p| p.contains(addr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn ipv6() {
        let p: Prefix = "fd00::/120".parse().unwrap();
        assert!(p.contains(ip("fd00::ff")));
        assert!(!p.contains(ip("fd00::100")));
        let all: Prefix = "::/0".parse().unwrap();
        assert!(all.contains(ip("fd00::2")));
        let one = Prefix::host(ip("fd00::2"));
        assert_eq!(one.to_string(), "fd00::2/128");
        assert!(one.contains(ip("fd00::2")) && !one.contains(ip("fd00::3")));
        assert!("fd00::/129".parse::<Prefix>().is_err());
        assert!("fd00::".parse::<Prefix>().is_err());
        assert_eq!(p.to_string(), "fd00::/120");
    }

    #[test]
    fn ipv4() {
        let p: Prefix = "10.1.0.0/16".parse().unwrap();
        assert!(p.contains(ip("10.1.255.3")));
        assert!(!p.contains(ip("10.2.0.1")));
        let all: Prefix = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains(ip("192.0.2.1")));
        assert!(Prefix::host(ip("10.0.0.1")).contains(ip("10.0.0.1")));
        assert!(!Prefix::host(ip("10.0.0.1")).contains(ip("10.0.0.2")));
        assert!("10.0.0.0/33".parse::<Prefix>().is_err());
        assert_eq!(Prefix::host(ip("10.0.0.1")).to_string(), "10.0.0.1/32");
    }

    #[test]
    fn families_dont_mix() {
        // ::/0 must not match IPv4, nor 0.0.0.0/0 IPv6 (not even mapped)
        let v6: Prefix = "::/0".parse().unwrap();
        let v4: Prefix = "0.0.0.0/0".parse().unwrap();
        assert!(!v6.contains(ip("10.0.0.1")));
        assert!(!v4.contains(ip("::ffff:10.0.0.1")));
    }

    #[test]
    fn sets() {
        let set = PrefixSet::new([Prefix::host(ip("fd00::1")), "10.0.0.0/8".parse().unwrap()]);
        assert!(set.contains(ip("fd00::1")));
        assert!(set.contains(ip("10.9.9.9")));
        assert!(!set.contains(ip("fd00::2")));
        assert!(!PrefixSet::default().contains(ip("fd00::1")));
    }
}

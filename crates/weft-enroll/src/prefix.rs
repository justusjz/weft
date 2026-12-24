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

    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    // the prefix length, not a collection's: no `is_empty`
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> u8 {
        self.len
    }

    /// The prefix with all host bits cleared: its network.
    pub fn network(self) -> Prefix {
        let addr = match self.addr {
            IpAddr::V6(a) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.len))
                    .unwrap_or(0);
                IpAddr::V6(Ipv6Addr::from_bits(a.to_bits() & mask))
            }
            IpAddr::V4(a) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.len)).unwrap_or(0);
                IpAddr::V4(Ipv4Addr::from_bits(a.to_bits() & mask))
            }
        };
        Prefix {
            addr,
            len: self.len,
        }
    }

    /// The wire form: the address in 16 bytes (IPv4 as IPv4-mapped), then
    /// the prefix length counted over those 128 bits (an IPv4 /24 is /120).
    pub fn to_wire(self) -> [u8; 17] {
        let mut out = [0u8; 17];
        let (addr, len) = match self.addr {
            IpAddr::V6(a) => (a, self.len),
            IpAddr::V4(a) => (a.to_ipv6_mapped(), self.len + 96),
        };
        out[..16].copy_from_slice(&addr.octets());
        out[16] = len;
        out
    }

    /// Decode the wire form. An IPv4-mapped address is IPv4, and its prefix
    /// length must cover the mapping's 96 bits.
    pub fn from_wire(bytes: &[u8]) -> Option<Prefix> {
        let bytes: &[u8; 17] = bytes.try_into().ok()?;
        let addr = Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[..16]).unwrap());
        let len = bytes[16];
        match addr.to_ipv4_mapped() {
            Some(v4) if len >= 96 => Prefix::new(v4.into(), len - 96),
            Some(_) => None,
            None => Prefix::new(addr.into(), len),
        }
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

    /// Whether every address of `other` is in this prefix.
    pub fn covers(&self, other: Prefix) -> bool {
        other.len >= self.len && self.contains(other.addr)
    }

    fn contains_v6(&self, prefix: Ipv6Addr, addr: Ipv6Addr) -> bool {
        let mask = u128::MAX
            .checked_shl(128 - u32::from(self.len))
            .unwrap_or(0);
        u128::from(addr) & mask == u128::from(prefix) & mask
    }
}

/// An address in the 16-byte form used on the wire: IPv4 as IPv4-mapped.
pub fn to_mapped(addr: IpAddr) -> Ipv6Addr {
    match addr {
        IpAddr::V6(a) => a,
        IpAddr::V4(a) => a.to_ipv6_mapped(),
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

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = Prefix> {
        self.0.iter().copied()
    }

    /// Whether `addr` is in one of the prefixes and a single host's: not
    /// multicast, nor the broadcast address of an IPv4 network (all host
    /// bits set, for /30 and shorter).
    pub fn contains_unicast(&self, addr: IpAddr) -> bool {
        if addr.is_multicast() {
            return false;
        }
        let broadcast = |p: &Prefix| match addr {
            IpAddr::V4(a) if p.addr.is_ipv4() && p.len <= 30 => {
                let mask = u32::MAX.checked_shl(32 - u32::from(p.len)).unwrap_or(0);
                u32::from(a) | mask == u32::MAX
            }
            _ => false,
        };
        self.0.iter().any(|p| p.contains(addr) && !broadcast(p))
    }
}

/// Comma-separated, e.g. for logs.
impl fmt::Display for PrefixSet {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        for (i, prefix) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            write!(f, "{prefix}")?;
        }
        Ok(())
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
    fn wire_form() {
        for text in [
            "fd00::2/64",
            "10.42.0.7/24",
            "0.0.0.0/0",
            "::/0",
            "fd00::1/128",
        ] {
            let p: Prefix = text.parse().unwrap();
            assert_eq!(Prefix::from_wire(&p.to_wire()), Some(p), "{text}");
        }
        let v4 = "10.42.0.7/24".parse::<Prefix>().unwrap().to_wire();
        assert_eq!(&v4[..12], &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]);
        assert_eq!(v4[16], 120);
        // a mapped address with a prefix shorter than the mapping
        let mut short = v4;
        short[16] = 95;
        assert_eq!(Prefix::from_wire(&short), None);
        let mut long = v4;
        long[16] = 129;
        assert_eq!(Prefix::from_wire(&long), None);
        assert_eq!(Prefix::from_wire(&v4[..16]), None);
        assert_eq!(
            to_mapped(ip("10.0.0.1")),
            "::ffff:10.0.0.1".parse::<Ipv6Addr>().unwrap()
        );
    }

    #[test]
    fn networks() {
        let n = |s: &str| s.parse::<Prefix>().unwrap().network().to_string();
        assert_eq!(n("10.1.2.3/16"), "10.1.0.0/16");
        assert_eq!(n("10.1.2.3/0"), "0.0.0.0/0");
        assert_eq!(n("10.1.2.3/32"), "10.1.2.3/32");
        assert_eq!(n("fd00::1:2/112"), "fd00::1:0/112");
        assert_eq!(n("fd00::1/0"), "::/0");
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

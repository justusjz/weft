//! Segments: broadcast domains in the overlay (see "Segments" in
//! docs/configuration.md), and the multicast and broadcast destinations
//! that belong to them, as bundles carry them.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    str::FromStr,
};

use super::{
    cert::{MAX_SEGMENT_NAME, MAX_SEGMENTS},
    prefix::Prefix,
};

/// Segments the enrollment server's settings define at most.
pub const MAX_DEFINED: usize = 256;
/// Destinations of a segment in a bundle at most.
pub const MAX_FORWARD: usize = 16;
/// Nodes in a segment at most: lighthouses list no more.
pub const MAX_NODES: usize = 32;

/// A UDP destination that belongs to a segment: an address, and a port or
/// any port.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Forward {
    pub addr: IpAddr,
    pub port: Option<u16>,
}

impl Forward {
    pub fn matches(&self, dst: IpAddr, port: u16) -> bool {
        self.addr == dst && self.port.is_none_or(|p| p == port)
    }

    /// Whether segments can carry it, for a node with addresses in
    /// `networks`: a multicast address, 255.255.255.255, or the broadcast
    /// address of one of the networks.
    pub fn is_possible(&self, networks: &[Prefix]) -> bool {
        match self.addr {
            IpAddr::V6(v6) => v6.is_multicast(),
            IpAddr::V4(v4) => {
                v4.is_multicast()
                    || v4.is_broadcast()
                    || networks.iter().any(|n| broadcast(*n) == Some(v4))
            }
        }
    }
}

/// An IPv4 network's broadcast address (a /31 or /32 has none).
fn broadcast(network: Prefix) -> Option<Ipv4Addr> {
    match network.addr() {
        IpAddr::V4(a) if network.len() < 31 => Some(Ipv4Addr::from_bits(
            a.to_bits() | (u32::MAX >> network.len()),
        )),
        _ => None,
    }
}

impl FromStr for Forward {
    type Err = String;

    /// `224.0.0.167:53317`, `[ff02::fb]:5353`, or an address alone for
    /// any port.
    fn from_str(text: &str) -> Result<Forward, String> {
        if let Ok(addr) = text.parse::<SocketAddr>() {
            return Ok(Forward {
                addr: addr.ip(),
                port: Some(addr.port()),
            });
        }
        let addr: IpAddr = text
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse()
            .map_err(|_| format!("{text:?} is neither an address nor an address with a port"))?;
        Ok(Forward { addr, port: None })
    }
}

impl fmt::Display for Forward {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.port {
            Some(port) => SocketAddr::new(self.addr, port).fmt(f),
            None => self.addr.fmt(f),
        }
    }
}

/// A segment as the enrollment server defines it, and a bundle has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    pub name: String,
    pub forward: Vec<Forward>,
}

/// What's wrong with a segment's name, if anything. Stricter than in
/// certificates (`cert::valid_segments`): devices show their users
/// commands with the names (`weft accept <name>`), to copy into a shell,
/// where other characters could mean something.
pub fn check_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_SEGMENT_NAME {
        return Err(format!(
            "segment {name:?}: names have 1 to {MAX_SEGMENT_NAME} bytes"
        ));
    }
    let allowed = |c: char| c.is_alphanumeric() || "-_. ".contains(c);
    if name.trim() != name || name.starts_with('-') || !name.chars().all(allowed) {
        return Err(format!(
            "segment {name:?}: names have letters, digits, '-', '_', '.' and spaces, and don't \
             start with '-' or a space, nor end with one"
        ));
    }
    Ok(())
}

/// What's wrong with `segments`, if anything, as far as that doesn't
/// depend on the networks (see `Forward::is_possible`).
pub fn validate(segments: &[Segment]) -> Result<(), String> {
    for (i, segment) in segments.iter().enumerate() {
        let name = &segment.name;
        check_name(name)?;
        if segments[..i].iter().any(|s| s.name == *name) {
            return Err(format!("segment {name:?} is there twice"));
        }
        if segment.forward.len() > MAX_FORWARD {
            return Err(format!(
                "segment {name:?}: at most {MAX_FORWARD} destinations"
            ));
        }
        for (i, f) in segment.forward.iter().enumerate() {
            if matches!(f.addr, IpAddr::V6(v6) if !v6.is_multicast()) {
                return Err(format!(
                    "segment {name:?}: {f} is neither a multicast nor a broadcast address"
                ));
            }
            if f.port == Some(0) {
                return Err(format!("segment {name:?}: {f}: there's no port 0"));
            }
            if segment.forward[..i].contains(f) {
                return Err(format!("segment {name:?} has {f} twice"));
            }
        }
    }
    Ok(())
}

/// `validate`, and at most as many as a certificate lists: a bundle's.
pub(crate) fn validate_bundle(segments: &[Segment]) -> Result<(), String> {
    if segments.len() > MAX_SEGMENTS {
        return Err(format!("at most {MAX_SEGMENTS} segments"));
    }
    validate(segments)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn forward(s: &str) -> Forward {
        s.parse().unwrap()
    }

    #[test]
    fn parses_forward_entries() {
        assert_eq!(
            forward("224.0.0.167:53317"),
            Forward {
                addr: "224.0.0.167".parse().unwrap(),
                port: Some(53317)
            }
        );
        assert_eq!(forward("224.0.0.251").port, None);
        assert_eq!(forward("[ff02::fb]:5353").port, Some(5353));
        assert_eq!(forward("ff02::fb").port, None);
        assert_eq!(forward("[ff02::fb]").port, None);
        assert!("224.0.0.1:x".parse::<Forward>().is_err());
        assert!("localsend".parse::<Forward>().is_err());
        assert_eq!(
            forward("224.0.0.167:53317").to_string(),
            "224.0.0.167:53317"
        );
        assert_eq!(forward("[ff02::fb]:5353").to_string(), "[ff02::fb]:5353");
    }

    #[test]
    fn possible_destinations() {
        let networks = ["fd00::1/64", "10.42.0.7/24", "10.9.0.1/32"].map(|p| p.parse().unwrap());
        for (text, possible) in [
            ("224.0.0.251:5353", true),
            ("255.255.255.255", true),
            ("10.42.0.255:137", true),
            ("[ff02::fb]:5353", true),
            ("10.42.0.7", false),
            ("10.9.0.1", false),
            ("10.43.0.255", false),
            ("192.0.2.1:53", false),
            ("fd00::1", false),
        ] {
            assert_eq!(forward(text).is_possible(&networks), possible, "{text}");
        }
    }

    #[test]
    fn validates() {
        let segment = |name: &str, list: &[&str]| Segment {
            name: name.into(),
            forward: list.iter().map(|f| forward(f)).collect(),
        };
        let friends = segment("friends", &["224.0.0.167:53317", "224.0.0.167"]);
        assert_eq!(
            validate(&[friends.clone(), segment("Büro-tv 2", &[])]),
            Ok(())
        );
        assert!(validate(&[friends.clone(), friends]).is_err());
        for bad in [
            "",
            " a",
            "-a",
            "a/b",
            "a=b",
            "a,b",
            "a\nb",
            "$(a)",
            "a'b",
            &"x".repeat(65),
        ] {
            assert!(validate(&[segment(bad, &[])]).is_err(), "{bad:?}");
        }
        for bad in ["fd00::1", "224.0.0.1:0"] {
            assert!(validate(&[segment("a", &[bad])]).is_err(), "{bad}");
        }
        assert!(validate(&[segment("a", &["224.0.0.1", "224.0.0.1"])]).is_err());
        let many: Vec<String> = (0..17).map(|i| format!("224.0.1.{i}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(validate(&[segment("a", &many[..16])]), Ok(()));
        assert!(validate(&[segment("a", &many)]).is_err());
        let five: Vec<Segment> = (0..5).map(|i| segment(&format!("s{i}"), &[])).collect();
        assert_eq!(validate_bundle(&five[..4]), Ok(()));
        assert!(validate_bundle(&five).is_err());
    }
}

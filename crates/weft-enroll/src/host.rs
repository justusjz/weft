//! Host addresses as in `[hosts]` and bundles: an IP address or host name
//! with port, or a WebSocket URL.

use std::{fmt, net::SocketAddr};

const MAX_NAME_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;

/// A host name and the port to use with its addresses.
pub type Name = (String, u16);

/// An entry in `[hosts]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostAddr {
    Ip(SocketAddr),
    /// A host name and port, `"name:port"`.
    Name(Name),
    /// A `wss://` (or `ws://`) URL, for lighthouses and relays.
    WebSocket(WsUrl),
}

impl HostAddr {
    pub fn parse(text: &str) -> Result<HostAddr, String> {
        if text.starts_with("wss://") || text.starts_with("ws://") {
            return WsUrl::parse(text).map(HostAddr::WebSocket);
        }
        Self::parse_udp(text)
    }

    /// An IP address or host name, with port.
    pub fn parse_udp(text: &str) -> Result<HostAddr, String> {
        if let Ok(addr) = text.parse() {
            return Ok(HostAddr::Ip(addr));
        }
        let invalid = || {
            format!(
                "{text:?} is neither an IP address with port (\"192.0.2.1:4242\", \
                 \"[2001:db8::1]:4242\"), a host name with port (\"weft.example.org:4242\") \
                 nor a WebSocket URL (\"wss://weft.example.org/path\")"
            )
        };
        let (name, port) = text.rsplit_once(':').ok_or_else(invalid)?;
        let port: u16 = port.parse().map_err(|_| invalid())?;
        // names made of digits and dots are mistyped IPv4 addresses
        if !is_valid_name(name)
            || port == 0
            || name.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        {
            return Err(invalid());
        }
        Ok(HostAddr::Name((name.to_ascii_lowercase(), port)))
    }
}

impl fmt::Display for HostAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostAddr::Ip(addr) => write!(f, "{addr}"),
            HostAddr::Name((name, port)) => write!(f, "{name}:{port}"),
            HostAddr::WebSocket(url) => write!(f, "{url}"),
        }
    }
}

/// A `ws://` or `wss://` URL: no user, password or fragment.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WsUrl {
    pub tls: bool,
    /// A host name, an IPv4 address, or an IPv6 address (without the
    /// brackets of the URL).
    pub host: String,
    pub port: u16,
    /// The path and query, at least "/".
    pub path: String,
}

impl WsUrl {
    pub fn parse(url: &str) -> Result<WsUrl, String> {
        let invalid = |why: &str| format!("invalid WebSocket URL {url:?}: {why}");
        let (tls, rest) = if let Some(rest) = url.strip_prefix("wss://") {
            (true, rest)
        } else if let Some(rest) = url.strip_prefix("ws://") {
            (false, rest)
        } else {
            return Err(invalid("must start with wss:// (or ws://)"));
        };
        if rest.contains('#') {
            return Err(invalid("no fragment allowed"));
        }
        let (authority, path) = match rest.find(['/', '?']) {
            Some(at) => (&rest[..at], &rest[at..]),
            None => (rest, "/"),
        };
        let path = if path.starts_with('?') {
            format!("/{path}")
        } else {
            path.to_string()
        };
        if authority.contains('@') {
            return Err(invalid("no user or password allowed"));
        }
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (host, after) = v6.split_once(']').ok_or_else(|| invalid("unclosed ["))?;
            if host.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(invalid("not an IPv6 address in [ ]"));
            }
            (host, after.strip_prefix(':'))
        } else {
            match authority.rsplit_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            }
        };
        let valid_name = |h: &str| {
            !h.is_empty()
                && h.len() <= 253
                && h.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        };
        if !authority.starts_with('[') && !valid_name(host) {
            return Err(invalid("not a host name or address"));
        }
        let port = match port {
            None => {
                if tls {
                    443
                } else {
                    80
                }
            }
            Some(p) => p
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| invalid("not a port"))?,
        };
        if path.bytes().any(|b| !(b.is_ascii_graphic())) {
            return Err(invalid("the path must be printable ASCII without spaces"));
        }
        Ok(WsUrl {
            tls,
            host: host.to_ascii_lowercase(),
            port,
            path,
        })
    }

    /// The host and port as in `Host` and `CONNECT` (with the port only
    /// if it isn't the scheme's default, for `Host`).
    pub fn authority(&self, always_port: bool) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default = if self.tls { 443 } else { 80 };
        if always_port || self.port != default {
            format!("{host}:{}", self.port)
        } else {
            host
        }
    }
}

impl fmt::Display for WsUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = if self.tls { "wss" } else { "ws" };
        write!(f, "{scheme}://{}{}", self.authority(false), self.path)
    }
}

/// Whether `name` is a host name we look up: labels of letters, digits,
/// hyphens and underscores (some internal names have them), separated by
/// dots, at most 63 characters each and 253 in total.
pub fn is_valid_name(name: &str) -> bool {
    name.len() <= MAX_NAME_LEN
        && name.split('.').all(|label| {
            (1..=MAX_LABEL_LEN).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let url = WsUrl::parse("wss://Relay.Example.com/weft").unwrap();
        assert_eq!(
            url,
            WsUrl {
                tls: true,
                host: "relay.example.com".into(),
                port: 443,
                path: "/weft".into()
            }
        );
        assert_eq!(url.to_string(), "wss://relay.example.com/weft");
        assert_eq!(WsUrl::parse("ws://10.0.0.1:8080").unwrap().path, "/");
        let v6 = WsUrl::parse("wss://[2001:db8::1]:8443?x=1").unwrap();
        assert_eq!(
            (v6.host.as_str(), v6.port, v6.path.as_str()),
            ("2001:db8::1", 8443, "/?x=1")
        );
        assert_eq!(v6.to_string(), "wss://[2001:db8::1]:8443/?x=1");
        for bad in [
            "https://relay.example.com/",
            "wss://user@relay.example.com/",
            "wss://relay.example.com:0/",
            "wss://relay.example.com:65536/",
            "wss://[relay]/",
            "wss:///weft",
            "wss://relay.example.com/a b",
            "wss://relay.example.com/#top",
            "wss://rel_ay/",
        ] {
            assert!(WsUrl::parse(bad).is_err(), "{bad}");
        }
    }
}

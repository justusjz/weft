//! The TOML configuration file.

use std::{
    collections::BTreeMap,
    net::{Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
};

use serde::Deserialize;

use crate::controlplane::message::MAX_ADDRS;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Underlay address to listen on.
    pub listen: SocketAddr,
    pub certificate: PathBuf,
    pub key: PathBuf,
    /// Trusted CAs.
    pub ca: Vec<PathBuf>,
    /// Prefix length of the overlay network.
    #[serde(default = "default_prefix")]
    pub prefix: u8,
    pub tun_name: Option<String>,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    /// Overlay addresses of the lighthouses.
    #[serde(default)]
    pub lighthouses: Vec<Ipv6Addr>,
    #[serde(default)]
    pub am_lighthouse: bool,
    /// Underlay addresses to report to the lighthouses, in addition to the
    /// one they see (e.g. port forwardings).
    #[serde(default)]
    pub advertise: Vec<SocketAddr>,
    #[serde(default = "one")]
    pub threads: usize,
    #[serde(default = "one")]
    pub udp_sockets: usize,
    #[serde(default = "one")]
    pub tun_queues: usize,
    /// How long a tunnel lives before it's replaced, in seconds.
    #[serde(default = "default_tunnel_lifetime")]
    pub tunnel_lifetime: u64,
    /// Static underlay addresses of peers (all are tried at once).
    #[serde(default)]
    pub hosts: BTreeMap<Ipv6Addr, Vec<SocketAddr>>,
    /// Inbound firewall rules.
    #[serde(default)]
    pub inbound: Vec<FirewallRule>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FirewallRule {
    pub proto: Protocol,
    pub port: Option<u16>,
    pub groups: Vec<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Any,
    Icmp,
    Tcp,
    Udp,
}

fn default_prefix() -> u8 {
    64
}

fn default_mtu() -> u16 {
    1420
}

fn default_tunnel_lifetime() -> u64 {
    15 * 60
}

fn one() -> usize {
    1
}

impl Config {
    pub fn parse(text: &str) -> Result<Config, String> {
        let config: Config = toml::from_str(text).map_err(|e| e.to_string())?;
        config.validate()?;
        Ok(config)
    }

    pub fn load(path: &Path) -> Result<Config, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Config::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    fn validate(&self) -> Result<(), String> {
        if self.ca.is_empty() {
            return Err("at least one CA must be configured".into());
        }
        if self.prefix > 128 {
            return Err("prefix must be at most 128".into());
        }
        if self.tunnel_lifetime < 10 {
            return Err("tunnel_lifetime must be at least 10 seconds".into());
        }
        if self.threads == 0 || self.udp_sockets == 0 || self.tun_queues == 0 {
            return Err("threads, udp_sockets and tun_queues must be at least 1".into());
        }
        if self.advertise.len() > MAX_ADDRS {
            return Err(format!("at most {MAX_ADDRS} addresses can be advertised"));
        }
        if !self.am_lighthouse {
            for lighthouse in &self.lighthouses {
                if !self.hosts.contains_key(lighthouse) {
                    return Err(format!("lighthouse {lighthouse} needs an entry in [hosts]"));
                }
            }
        }
        if let Some(rule) = self
            .inbound
            .iter()
            .find(|r| r.port.is_some() && matches!(r.proto, Protocol::Any | Protocol::Icmp))
        {
            return Err(format!(
                "a port only makes sense for tcp or udp rules: {rule:?}"
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = r#"
listen = "[::]:4242"
certificate = "/etc/weft/host.crt"
key = "/etc/weft/host.key"
ca = ["/etc/weft/ca.pub"]
prefix = 64
tun_name = "weft0"
mtu = 1420
lighthouses = ["fd00::1"]
am_lighthouse = false
advertise = ["203.0.113.5:4242"]
threads = 4
udp_sockets = 1
tun_queues = 1

[hosts]
"fd00::1" = ["203.0.113.10:4242"]
"fd00::2" = ["198.51.100.7:4242", "[2001:db8::7]:4242"]

[[inbound]]
proto = "tcp"
port = 22
groups = ["admins"]

[[inbound]]
proto = "icmp"
groups = ["servers", "admins"]
"#;

    #[test]
    fn parses_the_documented_example() {
        let c = Config::parse(EXAMPLE).unwrap();
        assert_eq!(c.listen, "[::]:4242".parse().unwrap());
        assert_eq!(c.ca, [PathBuf::from("/etc/weft/ca.pub")]);
        assert_eq!(c.threads, 4);
        assert_eq!(c.lighthouses, ["fd00::1".parse::<Ipv6Addr>().unwrap()]);
        assert_eq!(c.advertise, ["203.0.113.5:4242".parse().unwrap()]);
        assert_eq!(c.hosts[&"fd00::2".parse().unwrap()].len(), 2);
        assert_eq!(
            c.inbound[0],
            FirewallRule {
                proto: Protocol::Tcp,
                port: Some(22),
                groups: vec!["admins".into()]
            }
        );
        assert_eq!(c.inbound[1].port, None);
    }

    #[test]
    fn minimal_config_uses_defaults() {
        let c = Config::parse(
            r#"
listen = "0.0.0.0:4242"
certificate = "a.crt"
key = "a.key"
ca = ["ca.pub"]
"#,
        )
        .unwrap();
        assert_eq!(
            (c.prefix, c.mtu, c.threads, c.udp_sockets, c.tun_queues),
            (64, 1420, 1, 1, 1)
        );
        assert!(c.hosts.is_empty() && c.inbound.is_empty() && !c.am_lighthouse);
    }

    #[test]
    fn rejects_mistakes() {
        let with = |extra: &str| Config::parse(&format!("{EXAMPLE}\n{extra}"));
        // typo in a key
        assert!(Config::parse(&EXAMPLE.replace("threads", "thread")).is_err());
        // lighthouse without host entry
        assert!(
            Config::parse(
                &EXAMPLE.replace("lighthouses = [\"fd00::1\"]", "lighthouses = [\"fd00::9\"]")
            )
            .is_err()
        );
        // port on an icmp rule
        assert!(with("[[inbound]]\nproto = \"icmp\"\nport = 1\ngroups = []").is_err());
        assert!(with("[[inbound]]\nproto = \"sctp\"\ngroups = []").is_err());
        assert!(Config::parse(&EXAMPLE.replace("threads = 4", "threads = 0")).is_err());
    }
}

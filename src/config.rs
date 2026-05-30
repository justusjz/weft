use std::{
    collections::BTreeMap,
    fmt::Display,
    fs,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
    str::FromStr,
};

use serde::Deserialize;

use crate::{
    certificate::{Certificate, CertificateTBS},
    crypto,
    pem::decode_pem,
};

#[derive(Deserialize)]
struct ListenConfig {
    host: String,
    port: u16,
}

#[derive(Deserialize)]
struct RawPkiConfig {
    ca: String,
    certificate: String,
    key: String,
}

#[derive(Deserialize)]
struct RawLighthouseConfig {
    am_lighthouse: bool,
    hosts: Vec<String>,
}

#[derive(Deserialize, PartialEq, Copy, Clone)]
pub enum FirewallProtocol {
    #[serde(rename = "any")]
    Any,
    #[serde(rename = "icmp")]
    Icmp,
    #[serde(rename = "udp")]
    Udp,
    #[serde(rename = "tcp")]
    Tcp,
}

impl Display for FirewallProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self {
            FirewallProtocol::Any => write!(f, "any"),
            FirewallProtocol::Icmp => write!(f, "icmp"),
            FirewallProtocol::Udp => write!(f, "udp"),
            FirewallProtocol::Tcp => write!(f, "tcp"),
        }
    }
}

#[derive(Deserialize)]
pub struct FirewallRule {
    pub port: Option<u16>,
    pub proto: FirewallProtocol,
    pub groups: Vec<String>,
}

#[derive(Deserialize)]
pub struct FirewallConfig {
    pub inbound: Vec<FirewallRule>,
}

#[derive(Deserialize)]
struct RawConfig {
    pki: RawPkiConfig,
    listen: ListenConfig,
    lighthouse: RawLighthouseConfig,
    static_host_map: BTreeMap<String, Vec<String>>,
    firewall: FirewallConfig,
}

pub struct PkiConfig {
    pub ca: crypto::SignaturePublicKey,
    pub certificate_bytes: Vec<u8>,
    pub certificate_tbs: CertificateTBS,
    pub key: crypto::SignatureSecretKey,
}

pub struct LighthouseConfig {
    pub am_lighthouse: bool,
    pub hosts: Vec<Ipv6Addr>,
}

pub struct Config {
    path: String,
    pub pki: PkiConfig,
    pub listen: SocketAddrV4,
    pub lighthouse: LighthouseConfig,
    pub static_host_map: BTreeMap<Ipv6Addr, Vec<SocketAddr>>,
    pub firewall: FirewallConfig,
}

impl Config {
    /// Reload the config from disk, typically in response to a SIGHUP.
    /// Returns true if the certificate changed, which requires recreating all tunnels.
    pub fn reload(&mut self) -> bool {
        let old_config = std::mem::replace(self, Config::load(&self.path));
        return old_config.pki.certificate_bytes != self.pki.certificate_bytes;
    }

    pub fn load(path: &str) -> Config {
        let content = fs::read_to_string(path).unwrap();
        let raw: RawConfig = serde_json::from_str(&content).unwrap();
        let ca = crypto::SignaturePublicKey::from_pem(&fs::read_to_string(&raw.pki.ca).unwrap())
            .unwrap();
        let certificate_bytes = decode_pem(
            &fs::read_to_string(&raw.pki.certificate).unwrap(),
            "CERTIFICATE",
        )
        .unwrap();
        let certificate_tbs = Certificate::from_bytes(&certificate_bytes, &ca).unwrap();
        let key = crypto::SignatureSecretKey::from_pem(&fs::read_to_string(&raw.pki.key).unwrap())
            .unwrap();
        Config {
            path: path.to_owned(),
            listen: SocketAddrV4::new(
                Ipv4Addr::from_str(&raw.listen.host).unwrap(),
                raw.listen.port,
            ),
            pki: PkiConfig {
                ca,
                certificate_bytes,
                certificate_tbs,
                key,
            },
            static_host_map: raw
                .static_host_map
                .iter()
                .map(|(addr, hosts)| {
                    (
                        Ipv6Addr::from_str(&addr).unwrap(),
                        hosts
                            .iter()
                            .map(|host| SocketAddr::from_str(host).unwrap())
                            .collect(),
                    )
                })
                .collect(),
            lighthouse: LighthouseConfig {
                am_lighthouse: raw.lighthouse.am_lighthouse,
                hosts: raw
                    .lighthouse
                    .hosts
                    .iter()
                    .map(|host| Ipv6Addr::from_str(host).unwrap())
                    .collect(),
            },
            firewall: raw.firewall,
        }
    }

    pub fn get_static_underlay_addr(&self, overlay_ip: &Ipv6Addr) -> Option<SocketAddr> {
        self.static_host_map
            .get(overlay_ip)
            .and_then(|hosts| Some(hosts[0].clone()))
    }
}

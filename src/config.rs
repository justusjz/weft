use std::{
    collections::BTreeMap,
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
    str::FromStr,
};

use serde::Deserialize;

use crate::{certificate::Certificate, hybrid};

#[derive(Deserialize)]
struct StaticHost {
    host: String,
    port: u16,
}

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
struct RawConfig {
    pki: RawPkiConfig,
    listen: ListenConfig,
    static_host_map: BTreeMap<String, StaticHost>,
}

pub struct PkiConfig {
    pub ca: hybrid::SignaturePublicKey,
    pub certificate: Certificate,
    pub key: hybrid::SignatureSecretKey,
}

pub struct Config {
    path: String,
    pub pki: PkiConfig,
    pub listen: SocketAddrV4,
    pub static_host_map: BTreeMap<Ipv6Addr, SocketAddr>,
}

impl Config {
    /// Reload the config from disk, typically in response to a SIGHUP.
    /// Returns true if the certificate changed, which requires recreating all tunnels.
    pub fn reload(&mut self) -> bool {
        let old_config = std::mem::replace(self, Config::load(&self.path));
        return old_config.pki.certificate != self.pki.certificate;
    }

    pub fn load(path: &str) -> Config {
        let content = fs::read_to_string(path).unwrap();
        let raw: RawConfig = serde_json::from_str(&content).unwrap();
        let ca = hybrid::SignaturePublicKey::from_pem(&fs::read_to_string(&raw.pki.ca).unwrap());
        let certificate =
            Certificate::from_pem(&fs::read_to_string(&raw.pki.certificate).unwrap(), &ca);
        let key = hybrid::SignatureSecretKey::from_pem(&fs::read_to_string(&raw.pki.key).unwrap());
        Config {
            path: path.to_owned(),
            listen: SocketAddrV4::new(
                Ipv4Addr::from_str(&raw.listen.host).unwrap(),
                raw.listen.port,
            ),
            pki: PkiConfig {
                ca,
                certificate,
                key,
            },
            static_host_map: raw
                .static_host_map
                .iter()
                .map(|(addr, host)| {
                    (
                        Ipv6Addr::from_str(&addr).unwrap(),
                        SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::from_str(&host.host).unwrap()),
                            host.port,
                        ),
                    )
                })
                .collect(),
        }
    }

    pub fn get_underlay_addr(&self, overlay_ip: &Ipv6Addr) -> Option<SocketAddr> {
        self.static_host_map
            .get(overlay_ip)
            .and_then(|s| Some(s.clone()))
    }
}

use std::{
    collections::BTreeMap,
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
    str::FromStr,
};

use pqcrypto::{
    sign::mldsa65,
    traits::sign::{PublicKey, SecretKey},
};
use serde::Deserialize;

use crate::certificate::{Certificate, decode_pem};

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
    ip: String,
    pki: RawPkiConfig,
    listen: ListenConfig,
    static_host_map: BTreeMap<String, StaticHost>,
}

pub struct PkiConfig {
    pub ca: mldsa65::PublicKey,
    pub certificate: Certificate,
    pub key: mldsa65::SecretKey,
}

pub struct Config {
    pub ip: Ipv6Addr,
    pub pki: PkiConfig,
    pub listen: SocketAddrV4,
    pub static_host_map: BTreeMap<Ipv6Addr, SocketAddr>,
}

impl Config {
    pub fn load(path: &str) -> Config {
        let content = fs::read_to_string(path).unwrap();
        let raw: RawConfig = serde_json::from_str(&content).unwrap();
        let ca = mldsa65::PublicKey::from_bytes(&decode_pem(
            &fs::read_to_string(&raw.pki.ca).unwrap(),
            "CA",
        ))
        .unwrap();
        let certificate = Certificate::from_bytes(
            &decode_pem(
                &fs::read_to_string(&raw.pki.certificate).unwrap(),
                "CERTIFICATE",
            ),
            &ca,
        );
        let key = mldsa65::SecretKey::from_bytes(&decode_pem(
            &fs::read_to_string(&raw.pki.key).unwrap(),
            "SECRET KEY",
        ))
        .unwrap();
        Config {
            ip: Ipv6Addr::from_str(&raw.ip).unwrap(),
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

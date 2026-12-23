//! The reference server's configuration, in its database (see `store`):
//! the network's settings (`NetworkSettings`, a TOML document, as the
//! keys were in the old configuration file, but the OIDC client secret),
//! the CA, and, sealed (see `seal`), the CA's key and the OIDC client
//! secret. Every replica reads them at its start.
//!
//! What only matters to one replica (where it listens, its TLS files, its
//! lighthouse) are command-line options instead (see `cli`).
//!
//! `import` takes a configuration file of the old form (`server.toml`)
//! into a new database.

use std::{
    collections::BTreeMap,
    io,
    net::{IpAddr, Ipv6Addr},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::enroll::store::Transaction as _;
use crate::{
    controlplane::{cert::TrustAnchor, sign::SigningKey},
    enroll::{
        message::{Blocked, BlockedEntry, parse_hex, parse_hex_bytes, valid_server},
        oidc::OidcConfig,
        seal::Sealer,
        segments::{Forward, Segment},
        server::{AddressRange, DeviceId, ServedRoute, Settings},
        store::{Store, Tx},
    },
    node::{
        cli::{load_ca_key, parse_duration},
        config::HostAddr,
        files::{self, KdfParams},
        passphrase,
    },
    util::prefix::Prefix,
};

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn overlay_address(text: &str) -> io::Result<Ipv6Addr> {
    text.parse::<IpAddr>()
        .map(crate::util::prefix::to_mapped)
        .map_err(|_| invalid(format!("{text:?} is no address")))
}

/// The network's settings, as the database keeps them.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSettings {
    /// The server's URL, exactly as in invites.
    pub url: String,
    /// Networks to allocate addresses from, e.g. ["fd00::/64",
    /// "10.42.0.0/24"]: each device gets one address in each.
    pub networks: Vec<String>,
    /// Addresses or prefixes never allocated, e.g. nodes configured
    /// outside the server (lighthouses, relays and hosts are skipped
    /// anyway).
    #[serde(default)]
    pub reserved: Vec<String>,
    #[serde(default = "default_certificate_lifetime")]
    pub certificate_lifetime: String,
    #[serde(default = "default_bundle_lifetime")]
    pub bundle_lifetime: String,
    #[serde(default = "default_poll_interval")]
    pub poll_interval: String,
    /// As `poll_interval`, for machines: how soon changes to their
    /// firewall rules and routes take effect. Only written if it's set
    /// (default: 1m), so that versions from before it can still read the
    /// settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_poll_interval: Option<String>,
    /// Lighthouses and relays besides the replicas' own.
    #[serde(default)]
    pub lighthouses: Vec<String>,
    #[serde(default)]
    pub relays: Vec<String>,
    /// Further CAs devices trust (PEM), e.g. an offline one for nodes
    /// configured by hand.
    #[serde(default)]
    pub extra_cas: Vec<String>,
    /// Signing users in with OpenID Connect (see `oidc`), the client
    /// secret inline; without it, devices enroll with enrollment codes
    /// only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<OidcConfig>,
    /// Split DNS for the devices: `[[dns.forward]]`, as in a node's.
    #[serde(default)]
    pub dns: ServerDns,
    /// Underlay addresses of hosts (lighthouses, relays), as in a node's
    /// `[hosts]`.
    #[serde(default)]
    pub hosts: BTreeMap<String, Vec<String>>,
    /// Blocked certificates and keys, as in a node's `[[blocked]]`.
    #[serde(default)]
    pub blocked: Vec<crate::node::config::Blocked>,
    /// Networks the server's own lighthouse or a machine serves as a
    /// gateway (see `ServedRoute`): `[[routes]]` with `prefix`, `groups`
    /// and `gateway`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<RouteSetting>,
    /// The segments devices can be in (see `Settings::segments`):
    /// `[[segments]]` with `name` and `forward`, as in a node's
    /// `[segments.<name>]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub segments: Vec<SegmentSetting>,
}

/// A `[[segments]]` entry of the settings.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SegmentSetting {
    pub name: String,
    /// Multicast and broadcast destinations, e.g. `"224.0.0.167:53317"`.
    #[serde(default)]
    pub forward: Vec<String>,
}

/// A `[[routes]]` entry of the settings.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RouteSetting {
    /// E.g. `"192.168.1.0/24"`.
    pub prefix: String,
    /// Who gets it: devices in one of them (all, if empty).
    #[serde(default)]
    pub groups: Vec<String>,
    /// The machines that serve it, by their device IDs, the preferred ones
    /// first; without any, the replicas' own lighthouses do. A single one
    /// may be there by itself, as it's written (settings from before there
    /// were several have that).
    #[serde(
        default,
        rename = "gateway",
        alias = "gateways",
        with = "one_or_more",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub gateways: Vec<String>,
}

/// A list of strings, or a string by itself for a list with one.
mod one_or_more {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Deserialize)]
    #[serde(untagged, expecting = "expected a string, or a list of them")]
    enum OneOrMore {
        One(String),
        More(Vec<String>),
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
        // the web interface may send null
        Ok(match Option::<OneOrMore>::deserialize(d)? {
            None => Vec::new(),
            Some(OneOrMore::One(text)) => vec![text],
            Some(OneOrMore::More(list)) => list,
        })
    }

    pub fn serialize<S: Serializer>(list: &[String], s: S) -> Result<S::Ok, S::Error> {
        match list {
            [one] => one.serialize(s),
            list => list.serialize(s),
        }
    }
}

impl RouteSetting {
    /// The `gateways`' IDs; Err: one that's given isn't an ID.
    pub fn gateways(&self) -> Result<Vec<DeviceId>, String> {
        self.gateways
            .iter()
            .map(|text| {
                parse_hex_bytes(text)
                    .and_then(|id| DeviceId::try_from(id.as_slice()).ok())
                    .ok_or_else(|| format!("{text:?} is no device ID"))
            })
            .collect()
    }
}

/// The settings' `[dns]`.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerDns {
    /// The zone of the devices' names, which the replicas' own lighthouses
    /// answer for (see `Settings::hostname_zone`); empty: none. Only
    /// written if it's another than the default, so that versions from
    /// before it can still read the settings.
    #[serde(default = "default_zone", skip_serializing_if = "is_default_zone")]
    pub zone: String,
    #[serde(default)]
    pub forward: Vec<crate::node::resolver::zones::Forward>,
}

impl Default for ServerDns {
    fn default() -> ServerDns {
        ServerDns {
            zone: default_zone(),
            forward: Vec::new(),
        }
    }
}

fn default_zone() -> String {
    "internal".into()
}
fn is_default_zone(zone: &str) -> bool {
    zone == default_zone()
}

/// Devices a user may enroll by signing in, at once.
const MAX_DEVICES_PER_USER: usize = 16;
/// `machine_poll_interval` by default.
const MACHINE_POLL_INTERVAL: u64 = 60;

fn default_certificate_lifetime() -> String {
    "30d".into()
}
fn default_bundle_lifetime() -> String {
    "3d".into()
}
fn default_poll_interval() -> String {
    "1h".into()
}

impl NetworkSettings {
    /// The settings for `Server`, with `ca` (whose key signs) first.
    pub fn settings(&self, ca: TrustAnchor) -> io::Result<Settings> {
        if !valid_server(&self.url) {
            return Err(invalid(format!(
                "url {:?}: must be an https URL (http only for loopback addresses)",
                self.url
            )));
        }
        let mut cas = vec![ca];
        for pem in &self.extra_cas {
            cas.push(files::decode_ca(pem)?);
        }
        let networks = self
            .networks
            .iter()
            .map(|n| {
                n.parse::<Prefix>()
                    .map(AddressRange::new)
                    .map_err(|e| invalid(format!("networks: {n:?}: {e}")))
            })
            .collect::<io::Result<Vec<_>>>()?;
        let reserved = self
            .reserved
            .iter()
            .map(|n| {
                n.parse::<Prefix>()
                    .or_else(|_| n.parse::<IpAddr>().map(Prefix::host))
                    .map_err(|_| invalid(format!("reserved: {n:?} is no address or prefix")))
            })
            .collect::<io::Result<Vec<_>>>()?;
        if networks.is_empty() {
            return Err(invalid("networks: at least one is needed"));
        }
        let duration = |name: &str, text: &str| {
            parse_duration(text).map_err(|e| invalid(format!("{name}: {e}")))
        };
        let hosts = self
            .hosts
            .iter()
            .map(|(address, endpoints)| {
                let mut urls = 0;
                for endpoint in endpoints {
                    let entry =
                        HostAddr::parse(endpoint).map_err(|e| invalid(format!("hosts: {e}")))?;
                    urls += usize::from(matches!(entry, HostAddr::WebSocket(_)));
                }
                if urls > 1 {
                    return Err(invalid(format!(
                        "hosts: more than one WebSocket URL for {address}"
                    )));
                }
                Ok((overlay_address(address)?, endpoints.clone()))
            })
            .collect::<io::Result<Vec<_>>>()?;
        let blocked = self
            .blocked
            .iter()
            .map(|b| {
                let hash = |text: &str| {
                    parse_hex(text)
                        .ok_or_else(|| invalid(format!("blocked: {text:?} isn't 64 hex digits")))
                };
                let what = match (&b.certificate, &b.key) {
                    (Some(id), None) => Blocked::Certificate(hash(id)?),
                    (None, Some(key)) => Blocked::Key(hash(key)?),
                    _ => return Err(invalid("blocked: each entry has certificate or key")),
                };
                Ok(BlockedEntry {
                    what,
                    not_after: None,
                })
            })
            .collect::<io::Result<Vec<_>>>()?;
        let routes = self
            .routes
            .iter()
            .map(|r| {
                let prefix: Prefix = r
                    .prefix
                    .trim()
                    .parse()
                    .map_err(|e| invalid(format!("routes: {:?}: {e}", r.prefix)))?;
                Ok(ServedRoute {
                    prefix,
                    groups: r.groups.clone(),
                    gateways: r
                        .gateways()
                        .map_err(|e| invalid(format!("routes: {}: {e}", r.prefix)))?,
                })
            })
            .collect::<io::Result<Vec<_>>>()?;
        let segments = self
            .segments
            .iter()
            .map(|s| {
                let forward = s
                    .forward
                    .iter()
                    .map(|f| f.trim().parse::<Forward>())
                    .collect::<Result<_, _>>()
                    .map_err(|e| invalid(format!("segment {:?}: {e}", s.name)))?;
                Ok(Segment {
                    name: s.name.clone(),
                    forward,
                })
            })
            .collect::<io::Result<Vec<_>>>()?;
        let settings = Settings {
            url: self.url.clone(),
            cas,
            networks,
            reserved,
            certificate_lifetime: duration("certificate_lifetime", &self.certificate_lifetime)?,
            bundle_lifetime: duration("bundle_lifetime", &self.bundle_lifetime)?,
            poll_interval: duration("poll_interval", &self.poll_interval)?.max(60),
            machine_poll_interval: match &self.machine_poll_interval {
                Some(text) => duration("machine_poll_interval", text)?.max(60),
                None => MACHINE_POLL_INTERVAL,
            },
            max_devices_per_user: MAX_DEVICES_PER_USER,
            lighthouses: self
                .lighthouses
                .iter()
                .map(|a| overlay_address(a))
                .collect::<io::Result<_>>()?,
            relays: self
                .relays
                .iter()
                .map(|a| overlay_address(a))
                .collect::<io::Result<_>>()?,
            hosts,
            blocked,
            dns_forward: self.dns.forward.clone(),
            hostname_zone: Some(self.dns.zone.clone()).filter(|z| !z.is_empty()),
            routes,
            segments,
        };
        settings.check().map_err(invalid)?;
        Ok(settings)
    }

    /// How often users are checked with the provider (seconds).
    pub fn check_interval(&self) -> io::Result<u64> {
        match &self.oidc {
            Some(oidc) => parse_duration(&oidc.check_interval)
                .map_err(|e| invalid(format!("oidc.check_interval: {e}"))),
            None => Ok(3600),
        }
    }
}

/// The secret that encrypts the CA key: the first line of `path`.
pub fn read_secret(path: &Path) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
    files::warn_if_exposed_path(path);
    let secret = passphrase::from_file(path)?;
    if secret.is_empty() {
        return Err(invalid(format!("{}: no secret", path.display())));
    }
    Ok(secret)
}

/// Open the database's data key with `secret` (see `seal`), or make one
/// if it has none yet (as the first replica does, or `import`). Argon2
/// takes its time, outside of any transaction.
pub fn open_data_key(store: &mut Store, secret: &[u8]) -> io::Result<()> {
    let existing = store.begin()?.meta("data_key")?;
    if let Some(wrapped) = existing {
        store.set_sealer(Sealer::unlock(&wrapped, secret)?);
        return Ok(());
    }
    let (sealer, wrapped) = Sealer::create(secret, KdfParams::DEFAULT)?;
    let tx = store.begin()?;
    match tx.meta("data_key")? {
        // another replica got there first: its key
        Some(theirs) => {
            drop(tx);
            store.set_sealer(Sealer::unlock(&theirs, secret)?);
        }
        None => {
            tx.set_meta("data_key", &wrapped)?;
            tx.commit()?;
            store.set_sealer(sealer);
        }
    }
    Ok(())
}

/// Whether the database has the network's configuration.
pub fn configured(tx: &Tx) -> io::Result<bool> {
    Ok(tx.meta("settings")?.is_some())
}

/// Networks to suggest for a new one: a random unique local /64
/// (RFC 4193: fd, a random 40-bit global ID, subnet 0), and a random /24 in
/// 10.0.0.0/8.
pub fn suggested_networks() -> Vec<String> {
    let mut random = [0u8; 7];
    aws_lc_rs::rand::fill(&mut random).expect("system randomness unavailable");
    let ula = format!(
        "fd{:02x}:{:02x}{:02x}:{:02x}{:02x}::/64",
        random[0], random[1], random[2], random[3], random[4]
    );
    let ipv4 = format!("10.{}.{}.0/24", random[5], random[6]);
    vec![ula, ipv4]
}

/// A new network: a new CA called `name` (its key made here), and settings
/// with `url` and `networks` and the defaults otherwise, checked.
pub fn new_network(
    name: &str,
    url: &str,
    networks: Vec<String>,
) -> io::Result<(NetworkSettings, TrustAnchor, SigningKey)> {
    let name = name.trim();
    if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
        return Err(invalid(
            "the CA's name: at most 64 characters, not empty, no control characters",
        ));
    }
    let settings = NetworkSettings {
        url: url.trim().trim_end_matches('/').to_owned(),
        networks: networks.iter().map(|n| n.trim().to_owned()).collect(),
        reserved: Vec::new(),
        certificate_lifetime: default_certificate_lifetime(),
        bundle_lifetime: default_bundle_lifetime(),
        poll_interval: default_poll_interval(),
        machine_poll_interval: None,
        routes: Vec::new(),
        segments: Vec::new(),
        lighthouses: Vec::new(),
        relays: Vec::new(),
        extra_cas: Vec::new(),
        oidc: None,
        dns: ServerDns::default(),
        hosts: BTreeMap::new(),
        blocked: Vec::new(),
    };
    // as `weft ca` by default
    let key = SigningKey::generate_for(crate::controlplane::sign::MLDSA65_P384)
        .expect("a known algorithm");
    let ca = TrustAnchor {
        public_key: key.public_key().clone(),
        name: Some(name.to_owned()),
        not_after: None,
    };
    settings.settings(ca.clone())?;
    Ok((settings, ca, key))
}

const CA_KEY: &[u8] = b"ca key";
const CLIENT_SECRET: &[u8] = b"oidc client secret";

/// The network's configuration in the database: its settings (with the
/// OIDC client secret), CA and the CA's key. None if there is none yet.
pub fn load(tx: &Tx) -> io::Result<Option<(NetworkSettings, TrustAnchor, SigningKey)>> {
    let (Some(settings), Some(ca), Some(key)) =
        (tx.meta("settings")?, tx.meta("ca")?, tx.meta("ca_key")?)
    else {
        return Ok(None);
    };
    let sealer = tx.sealer()?;
    let text = String::from_utf8(settings).map_err(|_| invalid("settings: not UTF-8"))?;
    let mut settings: NetworkSettings =
        toml::from_str(&text).map_err(|e| invalid(format!("the settings: {e}")))?;
    if let Some(oidc) = &mut settings.oidc {
        let sealed = tx
            .meta("oidc_client_secret")?
            .ok_or_else(|| invalid("the settings have no OIDC client secret"))?;
        let secret = sealer
            .open(CLIENT_SECRET, &sealed)
            .ok_or_else(|| invalid("the OIDC client secret is malformed"))?;
        oidc.client_secret = Some(
            String::from_utf8(secret.to_vec())
                .map_err(|_| invalid("the OIDC client secret: not UTF-8"))?,
        );
    }
    let ca = files::decode_ca(&String::from_utf8_lossy(&ca))?;
    let key = sealer
        .open(CA_KEY, &key)
        .ok_or_else(|| invalid("the CA key is malformed"))?;
    let key = files::decode_key_file(&key)?;
    if key.public_key() != &ca.public_key {
        return Err(invalid("the CA key isn't the CA's"));
    }
    Ok(Some((settings, ca, key)))
}

/// Store the network's settings, checked; the OIDC client secret sealed,
/// apart from them.
pub fn store_settings(tx: &Tx, settings: &NetworkSettings, ca: &TrustAnchor) -> io::Result<()> {
    settings.settings(ca.clone())?;
    let mut value = toml::Table::try_from(settings).map_err(io::Error::other)?;
    if let Some(toml::Value::Table(oidc)) = value.get_mut("oidc") {
        oidc.remove("client_secret");
    }
    tx.set_meta(
        "settings",
        toml::to_string(&value)
            .map_err(io::Error::other)?
            .as_bytes(),
    )?;
    if let Some(secret) = settings
        .oidc
        .as_ref()
        .and_then(|o| o.client_secret.as_ref())
    {
        let sealed = tx.sealer()?.seal(CLIENT_SECRET, secret.as_bytes());
        tx.set_meta("oidc_client_secret", &sealed)?;
    }
    Ok(())
}

/// Store the CA, and its key sealed.
pub fn store_ca(tx: &Tx, ca: &TrustAnchor, key: &SigningKey) -> io::Result<()> {
    let mut encoded = Zeroizing::new(Vec::with_capacity(files::KEY_FILE_CAPACITY));
    files::encode_key_file(key, &mut encoded);
    let sealed = tx.sealer()?.seal(CA_KEY, &encoded);
    tx.set_meta("ca", files::encode_ca(ca).as_bytes())?;
    tx.set_meta("ca_key", &sealed)?;
    Ok(())
}

/// A configuration file of the old form (`server.toml`), for `import`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigFile {
    pub url: String,
    /// What's a command-line option now: only named in what `import`
    /// prints.
    pub listen: Option<String>,
    pub tls_certificate: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    #[serde(default)]
    pub forwarded: bool,
    pub ca: PathBuf,
    pub ca_key: PathBuf,
    pub passphrase_file: Option<PathBuf>,
    #[serde(default)]
    pub extra_cas: Vec<PathBuf>,
    /// The old state directory: `import` takes its files (see `legacy`).
    pub state: Option<PathBuf>,
    pub admin: Option<String>,
    pub networks: Vec<String>,
    #[serde(default)]
    pub reserved: Vec<String>,
    #[serde(default = "default_certificate_lifetime")]
    pub certificate_lifetime: String,
    #[serde(default = "default_bundle_lifetime")]
    pub bundle_lifetime: String,
    #[serde(default = "default_poll_interval")]
    pub poll_interval: String,
    pub machine_poll_interval: Option<String>,
    #[serde(default)]
    pub lighthouses: Vec<String>,
    #[serde(default)]
    pub relays: Vec<String>,
    #[serde(default)]
    pub hosts: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub blocked: Vec<crate::node::config::Blocked>,
    #[serde(default)]
    pub dns: ServerDns,
    #[serde(default)]
    pub oidc: Option<OidcConfig>,
    #[serde(default)]
    pub routes: Vec<RouteSetting>,
    #[serde(default)]
    pub segments: Vec<SegmentSetting>,
    pub lighthouse: Option<toml::Table>,
}

impl ConfigFile {
    pub fn load(path: &Path) -> io::Result<ConfigFile> {
        let text = files::read(path)?;
        toml::from_str(&text).map_err(|e| {
            let e = crate::util::text::toml_error(&text, &e);
            invalid(format!("{}: {e}", path.display()))
        })
    }

    /// The network's settings, CA and CA key from the file and the files it
    /// names.
    pub fn read(self) -> io::Result<(NetworkSettings, TrustAnchor, SigningKey)> {
        let ca = files::decode_ca(&files::read(&self.ca)?)?;
        let key = load_ca_key(&self.ca_key, self.passphrase_file.as_deref())?;
        if key.public_key() != &ca.public_key {
            return Err(invalid(format!(
                "{} isn't the key of {}",
                self.ca_key.display(),
                self.ca.display()
            )));
        }
        let extra_cas = self
            .extra_cas
            .iter()
            .map(|path| {
                let text = files::read(path)?;
                files::decode_ca(&text)?;
                Ok(text)
            })
            .collect::<io::Result<_>>()?;
        let oidc = match self.oidc {
            Some(mut oidc) => {
                if let Some(path) = oidc.client_secret_file.take() {
                    oidc.client_secret =
                        Some(crate::enroll::oidc::client_secret(&path)?.to_string());
                }
                Some(oidc)
            }
            None => None,
        };
        let settings = NetworkSettings {
            url: self.url,
            networks: self.networks,
            reserved: self.reserved,
            certificate_lifetime: self.certificate_lifetime,
            bundle_lifetime: self.bundle_lifetime,
            poll_interval: self.poll_interval,
            machine_poll_interval: self.machine_poll_interval,
            lighthouses: self.lighthouses,
            relays: self.relays,
            extra_cas,
            oidc,
            dns: self.dns,
            hosts: self.hosts,
            blocked: self.blocked,
            routes: self.routes,
            segments: self.segments,
        };
        settings.settings(ca.clone())?;
        Ok((settings, ca, key))
    }
}

/// What of a configuration file is a command-line option of `weft-server
/// run` now: the options, for `import` to print.
pub fn local_options(file: &ConfigFile) -> Vec<String> {
    let mut options = Vec::new();
    if let Some(listen) = &file.listen {
        options.push(format!("--listen {listen}"));
    }
    if let Some(path) = &file.tls_certificate {
        options.push(format!("--tls-certificate {}", path.display()));
    }
    if let Some(path) = &file.tls_key {
        options.push(format!("--tls-key {}", path.display()));
    }
    if file.forwarded {
        options.push("--forwarded".into());
    }
    if let Some(admin) = &file.admin {
        options.push(format!("--admin {admin}"));
    }
    if let Some(lighthouse) = &file.lighthouse {
        options.push("--lighthouse".into());
        for (key, value) in lighthouse {
            let value = match value {
                toml::Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            options.push(format!("--lighthouse-{} {value}", key.replace('_', "-")));
        }
    }
    options
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One gateway is written as before there were several, and lists work.
    #[test]
    fn routes_have_one_or_more_gateways() {
        let gateways = |json: &str| {
            let route: RouteSetting = serde_json::from_str(json).unwrap();
            let written = serde_json::to_string(&route).unwrap();
            assert_eq!(
                serde_json::from_str::<RouteSetting>(&written).unwrap(),
                route
            );
            (route.gateways, written)
        };
        let (none, written) = gateways(r#"{"prefix":"10.1.0.0/16","gateway":null}"#);
        assert!(none.is_empty() && !written.contains("gateway"));
        let (one, written) = gateways(r#"{"prefix":"10.1.0.0/16","gateway":"ab"}"#);
        assert_eq!(one, ["ab"]);
        assert!(written.ends_with(r#""gateway":"ab"}"#), "{written}");
        let (two, _) = gateways(r#"{"prefix":"10.1.0.0/16","gateways":["ab","cd"]}"#);
        assert_eq!(two, ["ab", "cd"]);
        let toml: RouteSetting =
            toml::from_str("prefix = \"10.1.0.0/16\"\ngateway = [\"ab\", \"cd\"]").unwrap();
        assert_eq!(toml.gateways, two);
    }

    #[test]
    fn the_zone_is_internal_unless_set() {
        let parse = |dns: &str| -> ServerDns { toml::from_str(dns).unwrap() };
        // settings from before the zone existed, and what older versions
        // can still read
        assert_eq!(parse("").zone, "internal");
        assert_eq!(ServerDns::default().zone, "internal");
        let written = toml::to_string(&ServerDns::default()).unwrap();
        assert!(!written.contains("zone"), "{written}");
        // turned off, or another one: kept
        for zone in ["", "home.arpa"] {
            let dns = parse(&format!("zone = {zone:?}"));
            assert_eq!(parse(&toml::to_string(&dns).unwrap()).zone, zone);
        }
    }
}

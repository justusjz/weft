//! Finding our own addresses in local networks, for the lighthouses to tell
//! our peers (see "Local Networks" in docs/configuration.md): from the
//! system's interfaces, leaving out those whose networks no other computer
//! is in (containers, virtual machines), and tunnels.

use std::net::{IpAddr, SocketAddr};

use serde::Deserialize;

use crate::{
    controlplane::control::LocalAddresses,
    sys::interfaces::Interface,
    util::prefix::{Prefix, to_mapped},
};

/// How often the interfaces are looked at.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub const CHECK: std::time::Duration = std::time::Duration::from_secs(2);

/// Interfaces left out by default, by name or (on Windows) description, as
/// in `exclude`. Most tunnels need no name (see `Interface::tunnel`).
const VIRTUAL: &[&str] = &[
    // containers
    "docker*",
    "podman*",
    "cni*",
    "flannel*",
    "cali*",
    "cilium*",
    "kube-*",
    "nodelocaldns",
    "weave",
    "lxc*",
    "lxdbr*",
    "incusbr*",
    "veth*",
    "ve-*",
    "vb-*",
    "vz-*",
    "epair*",
    // virtual machines
    "virbr*",
    "vnet*",
    "vmnet*",
    "vmenet*",
    "vboxnet*",
    "VirtualBox Host-Only*",
    "VMware Virtual Ethernet*",
    "vEthernet (WSL*",
    "vEthernet (Default Switch)",
    // VPNs that look like Ethernet
    "tap*",
    "zt*",
    "feth*",
    "ZeroTier*",
    "TAP-*",
    // mobile data
    "rmnet*",
    "ccmni*",
    "pdp_ip*",
    "wwan*",
    // Apple's own links between devices
    "awdl*",
    "llw*",
];

/// Names that need more than a pattern: Docker's other networks (`br-` and
/// 12 hexadecimal digits, unlike OpenWrt's `br-lan`), and macOS's bridges
/// for virtual machines and shared connections (from `bridge100` on).
fn is_virtual_bridge(name: &str) -> bool {
    let docker = name
        .strip_prefix("br-")
        .is_some_and(|id| id.len() == 12 && id.bytes().all(|b| b.is_ascii_hexdigit()));
    let macos = cfg!(target_os = "macos")
        && name
            .strip_prefix("bridge")
            .and_then(|n| n.parse::<u32>().ok())
            .is_some_and(|n| n >= 100);
    docker || macos
}

/// `[local_discovery]`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LocalDiscovery {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Interfaces and networks to leave out, besides the virtual ones.
    #[serde(default)]
    pub exclude: Vec<Pattern>,
    /// Interfaces and networks that count although they look virtual.
    #[serde(default)]
    pub include: Vec<Pattern>,
}

fn yes() -> bool {
    true
}

impl Default for LocalDiscovery {
    fn default() -> LocalDiscovery {
        LocalDiscovery {
            enabled: true,
            exclude: Vec::new(),
            include: Vec::new(),
        }
    }
}

/// An interface's name, with `*` for any characters, or a network.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(try_from = "String")]
pub enum Pattern {
    Name(String),
    Network(Prefix),
}

impl TryFrom<String> for Pattern {
    type Error = String;

    fn try_from(text: String) -> Result<Pattern, String> {
        if let Ok(network) = text.parse::<Prefix>() {
            return Ok(Pattern::Network(network));
        }
        if let Ok(addr) = text.parse::<IpAddr>() {
            return Ok(Pattern::Network(Prefix::host(addr)));
        }
        // no interface is named like that: a network with a mistake
        if text.is_empty() || text.contains('/') {
            return Err(format!(
                "{text:?} is neither an interface's name nor a network"
            ));
        }
        Ok(Pattern::Name(text))
    }
}

impl Pattern {
    fn matches(&self, interface: &Interface, addr: IpAddr) -> bool {
        match self {
            Pattern::Name(name) => named(interface, name),
            Pattern::Network(network) => network.contains(addr),
        }
    }
}

fn named(interface: &Interface, pattern: &str) -> bool {
    matches(pattern, &interface.name) || matches(pattern, &interface.description)
}

/// Whether `text` matches `pattern`, where `*` stands for any characters.
fn matches(pattern: &str, text: &str) -> bool {
    let Some((start, rest)) = pattern.split_once('*') else {
        return pattern == text;
    };
    let Some(mut text) = text.strip_prefix(start) else {
        return false;
    };
    let mut parts = rest.split('*').collect::<Vec<_>>();
    let end = parts.pop().expect("at least one part");
    // each as early as possible leaves the most for the others
    for part in parts {
        match text.find(part) {
            Some(at) => text = &text[at + part.len()..],
            None => return false,
        }
    }
    text.ends_with(end)
}

/// Our addresses in local networks, and the interfaces they're on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Selected {
    /// By interface: one address in each of its networks.
    found: Vec<(String, Prefix)>,
    pub local: LocalAddresses,
}

impl Selected {
    /// What `settings` leave of `interfaces`, for a node that listens on
    /// `listen` and whose own overlay addresses are `overlay`.
    pub fn new(
        interfaces: &[Interface],
        settings: &LocalDiscovery,
        listen: SocketAddr,
        overlay: &[Prefix],
    ) -> Selected {
        if !settings.enabled {
            return Selected::default();
        }
        let listen_ip = to_mapped(listen.ip()).to_canonical();
        // what the UDP sockets take: `[::]` both families
        let heard = |ip: IpAddr| match listen_ip {
            IpAddr::V6(any) if any.is_unspecified() => true,
            IpAddr::V4(any) if any.is_unspecified() => ip.is_ipv4(),
            only => ip == only,
        };
        let mut found: Vec<(String, Prefix)> = Vec::new();
        let mut networks = Vec::new();
        for interface in interfaces {
            let looks_virtual = interface.tunnel
                || is_virtual_bridge(&interface.name)
                || VIRTUAL.iter().any(|pattern| named(interface, pattern));
            let mut addrs = interface.addrs.clone();
            // always the same one of several
            addrs.sort_by_key(Prefix::addr);
            for addr in addrs {
                let ip = addr.addr();
                let link_local = match ip {
                    IpAddr::V4(ip) => ip.is_link_local(),
                    IpAddr::V6(ip) => ip.is_unicast_link_local(),
                };
                if ip.is_loopback()
                    || ip.is_unspecified()
                    || link_local
                    || overlay.iter().any(|o| o.contains(ip))
                {
                    continue;
                }
                if !interface.tunnel && !networks.contains(&addr.network()) {
                    networks.push(addr.network());
                }
                let is = |list: &[Pattern]| list.iter().any(|p| p.matches(interface, ip));
                if is(&settings.exclude)
                    || (looks_virtual && !is(&settings.include))
                    || !heard(ip)
                    || found.iter().any(|(name, other)| {
                        *name == interface.name && other.network() == addr.network()
                    })
                {
                    continue;
                }
                found.push((interface.name.clone(), addr));
            }
        }
        // private addresses first: lighthouses see one of the public ones
        // anyway, and only a few fit into a Report
        let mut addrs: Vec<SocketAddr> = Vec::new();
        for (_, addr) in &found {
            let addr = SocketAddr::new(addr.addr(), listen.port());
            if !addrs.contains(&addr) {
                addrs.push(addr);
            }
        }
        addrs.sort_by_key(|a| !crate::controlplane::control::is_private(a.ip()));
        Selected {
            found,
            local: LocalAddresses { addrs, networks },
        }
    }

    /// Whether we left a network since `before`, or joined another one. A
    /// new IPv6 address in the same network is neither: hosts change
    /// theirs all the time.
    pub fn moved(&self, before: &Selected) -> bool {
        let place = |(name, addr): &(String, Prefix)| match addr.addr() {
            IpAddr::V4(_) => (name.clone(), *addr),
            IpAddr::V6(_) => (name.clone(), addr.network()),
        };
        let now: Vec<_> = self.found.iter().map(place).collect();
        let then: Vec<_> = before.found.iter().map(place).collect();
        now.iter().any(|p| !then.contains(p)) || then.iter().any(|p| !now.contains(p))
    }
}

/// Watches the system's interfaces for a node on computers: in the parent,
/// as the sandboxed node can't. In the apps, the system tells of changes.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub struct Discovery {
    enabled: std::sync::atomic::AtomicBool,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl Discovery {
    pub fn new(config: &crate::node::config::Config) -> Discovery {
        Discovery {
            enabled: config.local_discovery.enabled.into(),
        }
    }

    /// Follow a reload.
    pub fn set(&self, config: &crate::node::config::Config) {
        let enabled = config.local_discovery.enabled;
        self.enabled
            .store(enabled, std::sync::atomic::Ordering::Relaxed);
    }

    /// Tell `changed` the interfaces now and whenever they change, until
    /// `stop` is dropped. Doesn't look at them while discovery is off.
    pub fn watch(
        &self,
        stop: &crossbeam_channel::Receiver<()>,
        mut changed: impl FnMut(Vec<Interface>),
    ) {
        let mut last = None;
        let mut failed = false;
        loop {
            if self.enabled.load(std::sync::atomic::Ordering::Relaxed) {
                match crate::sys::interfaces::list() {
                    Ok(list) => {
                        failed = false;
                        if last.as_ref() != Some(&list) {
                            last = Some(list.clone());
                            changed(list);
                        }
                    }
                    Err(e) if !failed => {
                        failed = true;
                        log::warn!(error:% = e; "can't list the network interfaces");
                    }
                    Err(_) => {}
                }
            }
            if stop.recv_timeout(CHECK) != Err(crossbeam_channel::RecvTimeoutError::Timeout) {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn interface(name: &str, addrs: &[&str]) -> Interface {
        Interface {
            name: name.into(),
            description: String::new(),
            tunnel: false,
            addrs: addrs.iter().map(|a| a.parse().unwrap()).collect(),
        }
    }

    fn settings(text: &str) -> LocalDiscovery {
        toml::from_str(text).unwrap()
    }

    fn select(interfaces: &[Interface], config: &str, listen: &str) -> Vec<String> {
        let overlay = ["fd00::2/64".parse().unwrap()];
        let listen = listen.parse().unwrap();
        let selected = Selected::new(interfaces, &settings(config), listen, &overlay);
        let addrs = selected.local.addrs.iter();
        addrs.map(ToString::to_string).collect()
    }

    fn computer() -> Vec<Interface> {
        let mut tunnel = interface("wg0", &["10.8.0.2/24"]);
        tunnel.tunnel = true;
        vec![
            interface(
                "eth0",
                &[
                    "2001:db8::5/64",
                    "2001:db8::4/64",
                    "192.168.1.2/24",
                    "fe80::1/64",
                ],
            ),
            interface("docker0", &["172.17.0.1/16"]),
            interface("br-0123456789ab", &["172.18.0.1/16"]),
            interface("br-lan", &["10.0.0.1/24"]),
            interface("weft0", &["fd00::2/64"]),
            tunnel,
        ]
    }

    #[test]
    fn leaves_out_what_no_peer_reaches() {
        assert_eq!(
            select(&computer(), "", "[::]:4242"),
            ["192.168.1.2:4242", "10.0.0.1:4242", "[2001:db8::4]:4242"]
        );
        // only what the sockets hear
        assert_eq!(
            select(&computer(), "", "0.0.0.0:7"),
            ["192.168.1.2:7", "10.0.0.1:7"]
        );
        assert_eq!(select(&computer(), "", "10.0.0.1:7"), ["10.0.0.1:7"]);
        assert!(select(&computer(), "", "127.0.0.1:7").is_empty());
    }

    #[test]
    fn follows_the_configuration() {
        let listen = "0.0.0.0:7";
        assert!(select(&computer(), "enabled = false", listen).is_empty());
        assert_eq!(
            select(&computer(), "exclude = [\"eth*\"]", listen),
            ["10.0.0.1:7"]
        );
        assert_eq!(
            select(&computer(), "exclude = [\"10.0.0.0/8\"]", listen),
            ["192.168.1.2:7"]
        );
        // virtual ones, if asked for, unless excluded as well
        assert_eq!(
            select(&computer(), "include = [\"docker0\", \"10.8.0.2\"]", listen),
            ["192.168.1.2:7", "172.17.0.1:7", "10.0.0.1:7", "10.8.0.2:7"]
        );
        let both = "include = [\"docker0\"]\nexclude = [\"docker*\"]";
        assert_eq!(select(&computer(), both, listen).len(), 2);
        for bad in ["\"\"", "\"10.0.0.0/33\""] {
            let text = format!("exclude = [{bad}]");
            assert!(toml::from_str::<LocalDiscovery>(&text).is_err(), "{bad}");
        }
    }

    #[test]
    fn patterns() {
        for (pattern, text) in [
            ("eth0", "eth0"),
            ("eth*", "eth"),
            ("*", ""),
            ("*0", "eth0"),
            ("e*h*0", "ethh0"),
            ("vEthernet (WSL*", "vEthernet (WSL (Hyper-V firewall))"),
        ] {
            assert!(matches(pattern, text), "{pattern} {text}");
        }
        for (pattern, text) in [
            ("eth0", "eth01"),
            ("eth*", "wlan0"),
            ("a*a", "a"),
            ("*x*0", "eth0"),
            ("", "eth0"),
        ] {
            assert!(!matches(pattern, text), "{pattern} {text}");
        }
    }

    #[test]
    fn notices_moves() {
        let select = |interfaces: &[Interface]| {
            let listen = "[::]:4242".parse().unwrap();
            Selected::new(interfaces, &LocalDiscovery::default(), listen, &[])
        };
        let home = select(&computer());
        assert!(!home.moved(&home));
        // another container network, or another IPv6 address
        let mut changed = computer();
        changed.push(interface("br-ba9876543210", &["172.19.0.1/16"]));
        changed[0].addrs[1] = "2001:db8::3/64".parse().unwrap();
        assert_ne!(select(&changed).local, home.local);
        assert!(!select(&changed).moved(&home));
        // another IPv4 address, network, or none
        changed[0].addrs[2] = "192.168.1.3/24".parse().unwrap();
        assert!(select(&changed).moved(&home));
        let mut more = computer();
        more.push(interface("wlan0", &["192.168.7.2/24"]));
        assert!(select(&more).moved(&home));
        assert!(home.moved(&select(&more)));
    }
}

//! A default route through the TUN device on macOS: as two halves, which
//! are more specific than the system's own default route, so that this one
//! stays (configd changes it with the network). They go with the device,
//! however we went.

use std::{io, net::UdpSocket, sync::Mutex};

use socket2::SockRef;
use system_configuration::{
    core_foundation::{
        base::{CFType, TCFType},
        dictionary::CFDictionary,
        propertylist::CFPropertyList,
        string::CFString,
    },
    dynamic_store::SCDynamicStoreBuilder,
};

use crate::sys::{
    default_route::Family,
    tun::{Route, add_route, delete_route},
    underlay::{Kind, Underlay},
    unix::bsd_tun::{ROUTE, route_interface, run},
};

pub const BINDS: bool = true;

pub fn check() -> Result<(), String> {
    Ok(())
}

pub fn add(name: &str, family: Family) -> io::Result<()> {
    for prefix in family.halves() {
        let route = Route {
            prefix,
            yields: false,
        };
        // says nothing if the route is another interface's: look
        add_route(name, route)?;
        if let Some(other) = route_interface(prefix)?
            && other != name
        {
            let _ = delete(name, family);
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{other} has a route to {prefix}"),
            ));
        }
    }
    Ok(())
}

/// Nobody but us takes them away.
pub fn keep(_: &str, _: Family) -> io::Result<bool> {
    Ok(false)
}

pub fn delete(name: &str, family: Family) -> io::Result<()> {
    for prefix in family.halves() {
        // `route delete` takes any interface's
        let other = route_interface(prefix)?;
        if other.is_some_and(|other| other != name) {
            continue;
        }
        let route = Route {
            prefix,
            yields: false,
        };
        delete_route(name, route)?;
    }
    Ok(())
}

/// The interface of the system's primary network, as configd says, with a
/// default route our sockets bound to it can use.
pub fn underlay(name: &str) -> io::Result<Underlay> {
    let networks = primary_networks(name)?;
    scope(networks.clone())?;
    let index = |family| {
        let network = networks.iter().find(|n| n.family == family)?;
        nix::net::if_::if_nametoindex(network.interface.as_str()).ok()
    };
    Ok(Underlay {
        v4: index(Family::V4),
        v6: index(Family::V6),
    })
}

/// The system's primary network for an address family.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Network {
    family: Family,
    interface: String,
    /// None: point to point.
    router: Option<String>,
}

/// The default routes we added for sockets bound to an interface
/// (`-ifscope`). The primary interface's own is for all sockets, and a bound
/// one finds it only while nothing is more specific, as our halves are:
/// after that, "Network is unreachable". Only sockets bound to the
/// interface use ours, so if we're killed, it does no harm; it goes with
/// the interface's network. The system has one itself for an interface that
/// was another one's second: with whether it's ours.
static SCOPED: Mutex<Vec<(Network, bool)>> = Mutex::new(Vec::new());

/// Have such a route for each of `networks`, and no others of ours. Called
/// often: runs `route` only if something changed.
fn scope(networks: Vec<Network>) -> io::Result<()> {
    let mut scoped = SCOPED.lock().unwrap_or_else(|e| e.into_inner());
    // or what the system removed, e.g. since the network was gone for a
    // moment
    let stale = |network: &Network| !networks.contains(network) || !reaches(network);
    for (network, ours) in scoped.extract_if(.., |(n, _)| stale(n)) {
        if ours {
            remove_scoped(&network);
        }
    }
    for network in networks {
        if scoped.iter().all(|(n, _)| *n != network) {
            let ours = add_scoped(&network)?;
            scoped.push((network, ours));
        }
    }
    Ok(())
}

/// Remove what `underlay` added.
pub fn release() {
    let mut scoped = SCOPED.lock().unwrap_or_else(|e| e.into_inner());
    for (network, _) in scoped.drain(..).filter(|(_, ours)| *ours) {
        remove_scoped(&network);
    }
}

/// Whether a socket bound to the network's interface has a route to the
/// Internet. Sends nothing.
fn reaches(network: &Network) -> bool {
    let probe = || -> io::Result<()> {
        // (addresses for documentation)
        let (any, to) = match network.family {
            Family::V4 => ("0.0.0.0:0", "192.0.2.1:9"),
            Family::V6 => ("[::]:0", "[2001:db8::1]:9"),
        };
        let socket = UdpSocket::bind(any)?;
        let index = nix::net::if_::if_nametoindex(network.interface.as_str())?;
        let kind = match network.family {
            Family::V4 => Kind::V4,
            Family::V6 => Kind::V6,
        };
        let underlay = Underlay {
            v4: Some(index),
            v6: Some(index),
        };
        super::underlay::apply(&SockRef::from(&socket), kind, underlay)?;
        socket.connect(to)
    };
    probe().is_ok()
}

/// Whether we added it, and not the system before.
fn add_scoped(network: &Network) -> io::Result<bool> {
    match run_scoped("add", network) {
        Ok(()) => Ok(true),
        Err(e) if e.to_string().contains("File exists") => Ok(false),
        Err(e) => Err(e),
    }
}

fn remove_scoped(network: &Network) {
    // most often the interface has no network anymore, and no routes
    if let Err(e) = run_scoped("delete", network) {
        log::debug!(error:% = e; "can't remove an interface's default route");
    }
}

fn run_scoped(what: &str, network: &Network) -> io::Result<()> {
    let family = match network.family {
        Family::V4 => "-inet",
        Family::V6 => "-inet6",
    };
    let interface = network.interface.as_str();
    let mut args = vec!["-q", "-n", what, family, "default"];
    match &network.router {
        Some(router) => args.push(router),
        None => args.extend(["-interface", interface]),
    }
    args.extend(["-ifscope", interface]);
    run(ROUTE, &args)
}

fn primary_networks(name: &str) -> io::Result<Vec<Network>> {
    let store = SCDynamicStoreBuilder::new("weft")
        .build()
        .ok_or_else(|| io::Error::other("can't connect to configd"))?;
    let network = |family| {
        let key = match family {
            Family::V4 => "State:/Network/Global/IPv4",
            Family::V6 => "State:/Network/Global/IPv6",
        };
        let global = store
            .get(key)
            .and_then(CFPropertyList::downcast_into::<CFDictionary>)?;
        let interface = text(&global, "PrimaryInterface").filter(|i| i != name)?;
        // most often fe80::1%en0, but the interface may be missing
        let router = text(&global, "Router").map(|router| {
            match router.starts_with("fe80:") && !router.contains('%') {
                true => format!("{router}%{interface}"),
                false => router,
            }
        });
        Some(Network {
            family,
            interface,
            router,
        })
    };
    Ok(Family::ALL.into_iter().filter_map(network).collect())
}

fn text(values: &CFDictionary, key: &'static str) -> Option<String> {
    let key = CFString::from_static_string(key);
    let value = values.find(key.as_concrete_TypeRef().cast())?;
    // SAFETY: a value of the dictionary's, alive as long as it, which
    // wrapping retains
    #[allow(unsafe_code)]
    let value = unsafe { CFType::wrap_under_get_rule(*value) };
    Some(value.downcast::<CFString>()?.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The interfaces are ones there are; which depends on the machine.
    #[test]
    fn finds_the_primary_networks() {
        for network in primary_networks("utun99").unwrap() {
            let index = nix::net::if_::if_nametoindex(network.interface.as_str());
            assert!(index.is_ok(), "{network:?}");
        }
    }
}

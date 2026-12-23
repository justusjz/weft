//! A default route through the TUN device on macOS: as two halves, which
//! are more specific than the system's own default route, so that this one
//! stays (configd changes it with the network). They go with the device,
//! however we went.

use std::io;

use system_configuration::{
    core_foundation::{
        base::{CFType, TCFType},
        dictionary::CFDictionary,
        propertylist::CFPropertyList,
        string::CFString,
    },
    dynamic_store::{SCDynamicStore, SCDynamicStoreBuilder},
};

use crate::sys::{
    default_route::Family,
    tun::{Route, add_route, delete_route},
    underlay::Underlay,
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
        if let Some(other) = crate::sys::unix::bsd_tun::route_interface(prefix)?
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
        let other = crate::sys::unix::bsd_tun::route_interface(prefix)?;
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

/// The interface of the system's primary network, as configd says.
pub fn underlay(name: &str) -> io::Result<Underlay> {
    let store = SCDynamicStoreBuilder::new("weft")
        .build()
        .ok_or_else(|| io::Error::other("can't connect to configd"))?;
    let index = |family: &str| -> Option<u32> {
        let interface = primary_interface(&store, family)?;
        if interface == name {
            return None;
        }
        nix::net::if_::if_nametoindex(interface.as_str()).ok()
    };
    Ok(Underlay {
        v4: index("IPv4"),
        v6: index("IPv6"),
    })
}

fn primary_interface(store: &SCDynamicStore, family: &str) -> Option<String> {
    let global = store
        .get(format!("State:/Network/Global/{family}").as_str())
        .and_then(CFPropertyList::downcast_into::<CFDictionary>)?;
    let key = CFString::from_static_string("PrimaryInterface");
    let value = global.find(key.as_concrete_TypeRef().cast())?;
    // SAFETY: a value of the dictionary's, alive as long as it, which
    // wrapping retains
    #[allow(unsafe_code)]
    let value = unsafe { CFType::wrap_under_get_rule(*value) };
    Some(value.downcast::<CFString>()?.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The interface is one there is; which depends on the machine.
    #[test]
    fn finds_the_underlay() {
        let underlay = underlay("utun99").unwrap();
        for index in [underlay.v4, underlay.v6].into_iter().flatten() {
            assert!(nix::net::if_::if_indextoname(index).is_ok());
        }
    }
}

//! The system's DNS on macOS: a resolver for the zones only ("supplemental",
//! as VPN apps set up) in the dynamic store, from which configd makes the
//! system's DNS settings (`scutil --dns` shows them). It's a session key:
//! configd removes it when our connection to it ends, so nothing stays
//! behind when we're gone, however we went.

#![allow(unsafe_code)]

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{Mutex, MutexGuard},
};

use system_configuration::{
    core_foundation::{
        array::CFArray,
        base::{CFType, TCFType},
        dictionary::CFDictionary,
        number::CFNumber,
        string::CFString,
    },
    dynamic_store::{SCDynamicStore, SCDynamicStoreBuilder},
};

pub use crate::sys::unix::bsd_tun::{
    add_host_route as add_route, delete_host_route as delete_route,
};

/// Our session's keys go with us.
pub const STAYS: bool = false;

/// Our session with configd, which has to stay open.
struct Session(SCDynamicStore);

// SAFETY: a session without callbacks or a run loop isn't tied to a thread;
// it's only used by one at a time (behind a mutex)
unsafe impl Send for Session {}

static SESSION: Mutex<Option<Session>> = Mutex::new(None);

fn session() -> MutexGuard<'static, Option<Session>> {
    SESSION.lock().unwrap_or_else(|e| e.into_inner())
}

/// The key of the interface's settings: like a network service's.
fn key(name: &str) -> String {
    format!("State:/Network/Service/dev.nefario.weft.{name}/DNS")
}

pub fn check() -> Result<(), String> {
    Ok(())
}

/// Those configd writes to `/etc/resolv.conf`: of the system's default
/// resolver, without the supplemental ones.
pub fn servers() -> Vec<SocketAddr> {
    crate::sys::system::dns_servers()
}

pub fn set(name: &str, servers: &[IpAddr], zones: &[String]) -> io::Result<()> {
    let strings = |values: Vec<String>| {
        let values: Vec<CFString> = values.iter().map(|v| CFString::new(v)).collect();
        CFArray::from_CFTypes(&values).as_CFType()
    };
    let entry = |key: &str, value: CFType| (CFString::new(key), value);
    let settings = CFDictionary::from_CFType_pairs(&[
        entry("InterfaceName", CFString::new(name).as_CFType()),
        entry(
            "ServerAddresses",
            strings(servers.iter().map(ToString::to_string).collect()),
        ),
        entry("SupplementalMatchDomains", strings(zones.to_vec())),
        // only where to ask, no search domains
        entry(
            "SupplementalMatchDomainsNoSearch",
            CFNumber::from(1).as_CFType(),
        ),
    ]);
    let mut session = session();
    let store = match session.take() {
        Some(store) => store,
        None => Session(
            SCDynamicStoreBuilder::new("weft")
                .session_keys(true)
                .build()
                .ok_or_else(|| io::Error::other("can't connect to configd"))?,
        ),
    };
    let done = store.0.set(key(name).as_str(), settings.into_untyped());
    *session = Some(store);
    if !done {
        return Err(io::Error::other("configd refused the DNS settings"));
    }
    Ok(())
}

/// configd was restarted, or someone removed ours: a new session.
pub fn keep(name: &str, servers: &[IpAddr], zones: &[String]) -> io::Result<bool> {
    {
        let mut session = session();
        let store = session.as_ref().map(|s| &s.0);
        if store.is_some_and(|s| s.get(key(name).as_str()).is_some()) {
            return Ok(false);
        }
        *session = None;
    }
    set(name, servers, zones)?;
    Ok(true)
}

pub fn clear(name: &str) -> io::Result<()> {
    if let Some(store) = session().as_ref() {
        // false if it's gone already
        store.0.remove(key(name).as_str());
    }
    Ok(())
}

pub fn recover() -> io::Result<bool> {
    Ok(false)
}

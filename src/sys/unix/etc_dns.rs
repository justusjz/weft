//! The system's DNS where programs ask the servers in `/etc/resolv.conf`:
//! through `resolvconf` where that writes the file, else by replacing it.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicBool, Ordering},
};

use super::{resolv_conf::ResolvConf, resolvconf::Resolvconf};

/// `resolvconf` didn't do it (see `Resolvconf::set`): don't try again.
static FILE_ONLY: AtomicBool = AtomicBool::new(false);

fn resolvconf(conf: &ResolvConf) -> Option<Resolvconf> {
    if FILE_ONLY.load(Ordering::Relaxed) {
        return None;
    }
    Resolvconf::find(conf)
}

pub fn check() -> Result<(), String> {
    let conf = ResolvConf::system();
    match resolvconf(&conf) {
        Some(_) => Ok(()),
        None => conf.check(),
    }
}

/// The servers without us.
pub fn servers() -> Vec<SocketAddr> {
    let conf = ResolvConf::system();
    match resolvconf(&conf) {
        Some(resolvconf) => resolvconf.servers(),
        None => conf.servers(),
    }
}

/// Have programs ask `servers`, through `interface`. Whether anything had
/// to change.
pub fn set(interface: &str, servers: &[IpAddr]) -> io::Result<bool> {
    let conf = ResolvConf::system();
    if let Some(resolvconf) = resolvconf(&conf) {
        // from when it didn't write the file
        if conf.is_ours() {
            conf.clear(interface)?;
        }
        match resolvconf.set(&conf, interface, servers) {
            Ok(changed) => return Ok(changed),
            Err(e) => {
                log::info!(reason:% = e; "replacing /etc/resolv.conf instead of asking resolvconf");
                FILE_ONLY.store(true, Ordering::Relaxed);
            }
        }
    }
    conf.set(interface, servers)
}

/// Undo `set`.
pub fn clear(interface: &str) -> io::Result<()> {
    let cleared = Resolvconf::clear(interface);
    ResolvConf::system().clear(interface)?;
    cleared
}

/// Undo what a Weft that's gone left behind; whether there was anything.
pub fn recover() -> io::Result<bool> {
    let recovered = Resolvconf::recover();
    Ok(ResolvConf::system().recover()? | recovered?)
}

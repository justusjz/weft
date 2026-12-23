//! The system's default routes through the TUN device (a full tunnel, see
//! `sys::default_route`), while the configuration has some: `0.0.0.0/0` or
//! `::/0` among the routes, its own or the network's that the user
//! accepted. Whoever created the TUN device does that, since the sandboxed
//! node can't, and tells the node which interface its sockets have to use
//! meanwhile, where they have to (see `sys::underlay`): a laptop that moves
//! to another network is noticed within seconds.

use std::{io, time::Duration};

use super::config::Config;
use crate::sys::{
    default_route::{self, Family},
    underlay::{self, Underlay},
};

/// How often to look whether the underlying network is another one, while
/// there's a default route.
pub const CHECK: Duration = Duration::from_secs(2);

/// Tells the node its underlying network's interfaces (in this process,
/// they're set already).
pub type Tell<'a> = &'a dyn Fn(Underlay) -> io::Result<()>;

pub struct FullTunnel {
    /// The TUN device's name.
    name: String,
    /// The families whose default route is ours.
    current: Vec<Family>,
    underlay: Underlay,
}

impl FullTunnel {
    /// For the device `name`. Sets nothing up yet.
    pub fn new(name: String) -> FullTunnel {
        FullTunnel {
            name,
            current: Vec::new(),
            underlay: Underlay::default(),
        }
    }

    /// The families `config` has a default route of.
    pub fn wanted(config: &Config) -> Vec<Family> {
        let defaults = config.routes.iter().filter(|r| r.prefix.len() == 0);
        let families: Vec<Family> = defaults.map(|r| Family::of(r.prefix.addr())).collect();
        Family::ALL
            .into_iter()
            .filter(|f| families.contains(f))
            .collect()
    }

    /// Set up what's `wanted`, once the node has taken the configuration.
    pub fn apply(&mut self, wanted: Vec<Family>, tell: Tell) -> io::Result<()> {
        if wanted == self.current {
            return Ok(());
        }
        let changed = self.change(wanted, tell);
        if self.current.is_empty() {
            // nobody looks for another network anymore (see `check`)
            self.use_underlay(Underlay::default(), tell)?;
            default_route::release();
        }
        changed
    }

    fn change(&mut self, wanted: Vec<Family>, tell: Tell) -> io::Result<()> {
        // Weft's own packets first: they must never go into the tunnel
        if !wanted.is_empty() {
            self.follow(tell)?;
        }
        for &family in &wanted {
            if !self.current.contains(&family) {
                default_route::add(&self.name, family).map_err(add_error)?;
                self.current.push(family);
            }
        }
        for family in self.current.clone() {
            if !wanted.contains(&family) {
                default_route::delete(&self.name, family)
                    .map_err(|e| context("can't remove the default route", e))?;
                self.current.retain(|&f| f != family);
            }
        }
        self.current = wanted;
        match self.current.is_empty() {
            true => log::info!("the default route doesn't go through the network anymore"),
            false => {
                let families = self.current.iter().map(|f| match f {
                    Family::V4 => "IPv4",
                    Family::V6 => "IPv6",
                });
                log::info!(
                    families = families.collect::<Vec<_>>().join(",").as_str();
                    "the default route goes through the network: all traffic but Weft's own and \
                     that to local networks"
                );
            }
        }
        Ok(())
    }

    /// See whether the underlying network is another one now, and whether
    /// the route is still there.
    pub fn check(&mut self, tell: Tell) {
        if self.current.is_empty() {
            return;
        }
        if let Err(e) = self.follow(tell) {
            crate::limited!(
                log::Level::Warn,
                error:% = e;
                "can't find the underlying network"
            );
        }
        for &family in &self.current {
            match default_route::keep(&self.name, family) {
                Ok(false) => {}
                Ok(true) => log::info!("the default route was removed: set up again"),
                Err(e) => crate::limited!(
                    log::Level::Warn,
                    error:% = e;
                    "can't keep the default route through the network"
                ),
            }
        }
    }

    /// How long until `check` should be called again, if at all.
    pub fn next_check(&self) -> Option<Duration> {
        (!self.current.is_empty()).then_some(CHECK)
    }

    fn follow(&mut self, tell: Tell) -> io::Result<()> {
        if !default_route::BINDS {
            return Ok(());
        }
        let underlay = default_route::underlay(&self.name)?.complete();
        self.use_underlay(underlay, tell)
    }

    fn use_underlay(&mut self, underlay: Underlay, tell: Tell) -> io::Result<()> {
        if underlay == self.underlay {
            return Ok(());
        }
        log::debug!(underlay:? = underlay; "Weft's own packets go through these interfaces");
        underlay::set(underlay);
        tell(underlay)?;
        self.underlay = underlay;
        Ok(())
    }
}

/// Some of it outlives the TUN device: the rules on Linux, the interface's
/// route on macOS.
impl Drop for FullTunnel {
    fn drop(&mut self) {
        for family in self.current.drain(..) {
            if let Err(e) = default_route::delete(&self.name, family) {
                log::warn!(error:% = e; "can't remove the default route through the network");
            }
        }
        default_route::release();
    }
}

fn add_error(e: io::Error) -> io::Error {
    match e.kind() {
        io::ErrorKind::AlreadyExists => context(
            "the default route can't go through this network, since it already goes through \
             another one on this machine: only one at a time can have it (weft reject)",
            e,
        ),
        _ => context("can't set the default route", e),
    }
}

fn context(what: &str, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wants_the_default_routes() {
        let wanted = |routes: &[&str]| {
            let mut text = String::from(
                "listen = \"0.0.0.0:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                 ca = [\"ca.crt\"]\n",
            );
            for route in routes {
                text += &format!("[[routes]]\nprefix = \"{route}\"\nvia = \"fd00::9\"\n");
            }
            let config = Config::parse(&text).unwrap();
            // the others go to the TUN device itself
            let others = config.device_routes().len();
            let families = FullTunnel::wanted(&config);
            assert_eq!(others + families.len(), routes.len());
            families
        };
        assert!(wanted(&["10.0.0.0/8", "fd01::/16"]).is_empty());
        assert_eq!(wanted(&["10.0.0.0/8", "0.0.0.0/0"]), [Family::V4]);
        assert_eq!(wanted(&["::/0", "0.0.0.0/0"]), Family::ALL);
    }
}

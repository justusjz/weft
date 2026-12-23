//! The system's DNS where only `/etc/resolv.conf` says whom programs ask:
//! Linux without systemd-resolved, and FreeBSD, unless `resolvconf` writes
//! it (see there). It can't send some names
//! elsewhere, so while there are zones, Weft's resolver takes all queries:
//! it asks the servers that were in the file before for what isn't a
//! zone's.
//!
//! The file as it was is kept next to it (`BACKUP`): a symbolic link, if
//! that's what it was, so that what its owner (e.g. Debian's `resolvconf`)
//! writes there still counts. Others write the file itself, whenever the
//! network changes (NetworkManager, DHCP clients):
//! `keep` notices, takes theirs as the new original, and puts ours back.
//!
//! Ours says which process and interface it belongs to. One that was left
//! behind (Weft was killed, or the power failed) is recognized by that, and
//! undone by `recover`.

use std::{
    fs, io,
    net::{IpAddr, SocketAddr},
    os::unix::fs::{PermissionsExt, symlink},
    path::PathBuf,
};

use nix::{
    errno::Errno,
    sys::signal::kill,
    unistd::{AccessFlags, Pid, access},
};

use crate::node::dns::parse_resolv_conf;

const NAME: &str = "resolv.conf";
const BACKUP: &str = "resolv.conf.before-weft";
/// Starts the line in ours that says whose it is.
const OWNER: &str = "# weft: ";

/// The directory with the `resolv.conf`.
pub struct ResolvConf {
    dir: PathBuf,
}

/// Who wrote ours.
#[derive(Debug, PartialEq, Eq)]
pub struct Owner {
    pub interface: String,
    pub process: i32,
}

/// Whose `text` is, if it's one of ours.
pub fn owner(text: &str) -> Option<Owner> {
    let line = text.lines().find_map(|l| l.strip_prefix(OWNER))?;
    let (interface, process) = line.split_once(' ')?;
    Some(Owner {
        interface: interface.into(),
        process: process.parse().ok()?,
    })
}

impl Owner {
    pub fn is_gone(&self) -> bool {
        nix::net::if_::if_nametoindex(self.interface.as_str()).is_err()
            || kill(Pid::from_raw(self.process), None) == Err(Errno::ESRCH)
    }
}

/// What starts all we write for others to read, there and elsewhere.
pub fn header(interface: &str, process: u32) -> String {
    format!(
        "# While Weft's network has DNS zones. Should Weft be gone and this still here:\n\
         # weft restore-dns\n{OWNER}{interface} {process}\n"
    )
}

/// Ours: `servers` are the resolver's addresses; from the original, only
/// how names are completed and servers asked.
fn contents(interface: &str, process: u32, servers: &[IpAddr], original: &str) -> String {
    let mut text = format!(
        "# Weft answers DNS queries on this system. What was here before is in\n\
         # {BACKUP}, and comes back when Weft stops.\n{}",
        header(interface, process)
    );
    for server in servers {
        text += &format!("nameserver {server}\n");
    }
    for line in original.lines() {
        let mut words = line.split_whitespace();
        match words.next() {
            Some("search" | "domain" | "sortlist") => text += &format!("{}\n", line.trim()),
            Some("options") => {
                // trust-ad was for the original servers: we ask them, and
                // the zones', over the network
                let options: Vec<&str> = words.filter(|w| *w != "trust-ad").collect();
                if !options.is_empty() {
                    text += &format!("options {}\n", options.join(" "));
                }
            }
            _ => {}
        }
    }
    text
}

impl ResolvConf {
    /// The system's.
    pub fn system() -> ResolvConf {
        ResolvConf { dir: "/etc".into() }
    }

    fn path(&self) -> PathBuf {
        self.dir.join(NAME)
    }

    fn backup(&self) -> PathBuf {
        self.dir.join(BACKUP)
    }

    pub fn read(&self) -> String {
        fs::read_to_string(self.path()).unwrap_or_default()
    }

    /// Whether it's one of ours now.
    pub fn is_ours(&self) -> bool {
        owner(&self.read()).is_some()
    }

    /// The text without us.
    pub fn original(&self) -> String {
        let text = self.read();
        match owner(&text) {
            Some(_) => fs::read_to_string(self.backup()).unwrap_or_default(),
            None => text,
        }
    }

    /// Where it leads without us, if it's a link.
    pub fn original_target(&self) -> Option<PathBuf> {
        let link = if self.is_ours() {
            self.backup()
        } else {
            self.path()
        };
        fs::read_link(&link).ok()?;
        fs::canonicalize(link).ok()
    }

    /// The servers without us.
    pub fn servers(&self) -> Vec<SocketAddr> {
        parse_resolv_conf(&self.original(), |name| {
            nix::net::if_::if_nametoindex(name).ok()
        })
    }

    /// Whether we could write it, or why not.
    pub fn check(&self) -> Result<(), String> {
        access(&self.dir, AccessFlags::W_OK).map_err(|e| {
            format!(
                "Weft can't change {}: {} isn't writable ({})",
                self.path().display(),
                self.dir.display(),
                e.desc()
            )
        })
    }

    /// Have programs ask `servers`, through `interface`. Whether anything
    /// had to change.
    pub fn set(&self, interface: &str, servers: &[IpAddr]) -> io::Result<bool> {
        let current = self.read();
        let ours = contents(interface, std::process::id(), servers, &self.original());
        if current == ours {
            return Ok(false);
        }
        if owner(&current).is_none() {
            self.save()?;
        }
        self.replace(&ours)?;
        Ok(true)
    }

    /// Keep the file as it is now for later: before it's replaced, so that
    /// there's always one.
    fn save(&self) -> io::Result<()> {
        let temporary = self.temporary();
        let _ = fs::remove_file(&temporary);
        if let Ok(target) = fs::read_link(self.path()) {
            symlink(target, &temporary)?;
        } else {
            match fs::copy(self.path(), &temporary) {
                Ok(_) => {}
                // none: nothing to come back
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return remove(&self.backup());
                }
                Err(e) => return Err(e),
            }
        }
        fs::rename(&temporary, self.backup())
    }

    fn temporary(&self) -> PathBuf {
        self.dir.join(".resolv.conf.weft-new")
    }

    /// Replace the file in one step; in place where it can't be: containers
    /// have the host's mounted there.
    fn replace(&self, text: &str) -> io::Result<()> {
        let temporary = self.temporary();
        let _ = fs::remove_file(&temporary);
        fs::write(&temporary, text)?;
        // whatever our umask is
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o644))?;
        match fs::rename(&temporary, self.path()) {
            Err(e) if e.kind() == io::ErrorKind::ResourceBusy => {
                remove(&temporary)?;
                fs::write(self.path(), text)
            }
            Err(e) => {
                let _ = remove(&temporary);
                Err(e)
            }
            Ok(()) => Ok(()),
        }
    }

    /// Undo `set` for `interface`.
    pub fn clear(&self, interface: &str) -> io::Result<()> {
        match owner(&self.read()) {
            Some(owner) if owner.interface == interface => self.restore(),
            Some(_) => Ok(()),
            // someone wrote theirs since we last looked: that stays
            None => remove(&self.backup()),
        }
    }

    fn restore(&self) -> io::Result<()> {
        if fs::symlink_metadata(self.backup()).is_err() {
            // there was none
            return match remove(&self.path()) {
                Err(e) if e.kind() == io::ErrorKind::ResourceBusy => fs::write(self.path(), ""),
                result => result,
            };
        }
        match fs::rename(self.backup(), self.path()) {
            Err(e) if e.kind() == io::ErrorKind::ResourceBusy => {
                let original = fs::read(self.backup())?;
                fs::write(self.path(), original)?;
                remove(&self.backup())
            }
            result => result,
        }
    }

    /// Undo what a Weft that's gone left behind; whether there was
    /// anything.
    pub fn recover(&self) -> io::Result<bool> {
        match owner(&self.read()) {
            Some(owner) if owner.is_gone() => self.restore().map(|()| true),
            _ => Ok(false),
        }
    }
}

/// Remove a file; already gone is fine.
fn remove(path: &std::path::Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOOPBACK: &str = if cfg!(target_os = "linux") {
        "lo"
    } else {
        "lo0"
    };

    /// A directory of the test's own, removed at the end.
    struct Dir(ResolvConf);

    impl Dir {
        fn new(test: &str) -> Dir {
            let dir = std::env::temp_dir().join(format!("weft-{test}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir(&dir).unwrap();
            Dir(ResolvConf { dir })
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0.dir);
        }
    }

    fn resolver() -> Vec<IpAddr> {
        vec![
            "fd98:fb49:5e44::53".parse().unwrap(),
            "100.100.100.53".parse().unwrap(),
        ]
    }

    fn files(conf: &ResolvConf) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&conf.dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn keeps_how_names_are_completed() {
        let text = contents(
            "weft0",
            7,
            &resolver(),
            "# a comment\nnameserver 192.0.2.1\nsearch lan example.org\n\
             options edns0 trust-ad ndots:2\noptions trust-ad\n",
        );
        let lines: Vec<&str> = text.lines().filter(|l| !l.starts_with("# ")).collect();
        assert_eq!(
            lines,
            [
                "nameserver fd98:fb49:5e44::53",
                "nameserver 100.100.100.53",
                "search lan example.org",
                "options edns0 ndots:2",
            ]
        );
        let owned = owner(&text).unwrap();
        assert_eq!((owned.interface.as_str(), owned.process), ("weft0", 7));
        assert_eq!(owner("nameserver 192.0.2.1\n"), None);
    }

    #[test]
    fn a_file_comes_back() {
        let dir = Dir::new("resolv-file");
        let conf = &dir.0;
        let before = "nameserver 192.0.2.1\nsearch lan\n";
        fs::write(conf.path(), before).unwrap();
        assert!(conf.set("weft0", &resolver()).unwrap());
        assert!(conf.is_ours());
        assert!(!conf.set("weft0", &resolver()).unwrap());
        assert_eq!(conf.servers(), ["192.0.2.1:53".parse().unwrap()]);
        let mode = fs::metadata(conf.path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o644);
        // someone else's isn't touched
        conf.clear("weft1").unwrap();
        assert!(conf.is_ours());
        conf.clear("weft0").unwrap();
        assert_eq!(conf.read(), before);
        assert_eq!(files(conf), [NAME]);
    }

    #[test]
    fn a_link_comes_back_and_its_target_counts() {
        let dir = Dir::new("resolv-link");
        let conf = &dir.0;
        let target = conf.dir.join("theirs");
        fs::write(&target, "nameserver 192.0.2.1\n").unwrap();
        symlink("theirs", conf.path()).unwrap();
        conf.set("weft0", &resolver()).unwrap();
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "nameserver 192.0.2.1\n"
        );
        // its owner has others now
        fs::write(&target, "nameserver 192.0.2.2\nsearch new\n").unwrap();
        assert_eq!(conf.servers(), ["192.0.2.2:53".parse().unwrap()]);
        assert!(conf.set("weft0", &resolver()).unwrap());
        assert!(conf.read().contains("search new\n"));
        conf.clear("weft0").unwrap();
        assert_eq!(fs::read_link(conf.path()).unwrap(), PathBuf::from("theirs"));
        assert_eq!(files(conf), [NAME, "theirs"]);
    }

    #[test]
    fn takes_what_others_write_meanwhile() {
        let dir = Dir::new("resolv-others");
        let conf = &dir.0;
        fs::write(conf.path(), "nameserver 192.0.2.1\n").unwrap();
        conf.set("weft0", &resolver()).unwrap();
        // a DHCP client on another network
        fs::write(conf.path(), "nameserver 192.0.2.2\n").unwrap();
        assert_eq!(conf.servers(), ["192.0.2.2:53".parse().unwrap()]);
        assert!(conf.set("weft0", &resolver()).unwrap());
        assert!(conf.is_ours());
        assert_eq!(conf.servers(), ["192.0.2.2:53".parse().unwrap()]);
        // and once more right before we stop: theirs stays
        fs::write(conf.path(), "nameserver 192.0.2.3\n").unwrap();
        conf.clear("weft0").unwrap();
        assert_eq!(conf.read(), "nameserver 192.0.2.3\n");
        assert_eq!(files(conf), [NAME]);
    }

    #[test]
    fn without_one_before() {
        let dir = Dir::new("resolv-none");
        let conf = &dir.0;
        conf.set("weft0", &resolver()).unwrap();
        assert!(conf.is_ours());
        assert!(conf.servers().is_empty());
        conf.clear("weft0").unwrap();
        assert!(files(conf).is_empty());
    }

    #[test]
    fn recovers_from_one_that_is_gone() {
        let dir = Dir::new("resolv-gone");
        let conf = &dir.0;
        let before = "nameserver 192.0.2.1\n";
        fs::write(conf.path(), before).unwrap();
        assert!(!conf.recover().unwrap());
        // running: an interface that's there, and this process
        conf.set(LOOPBACK, &resolver()).unwrap();
        assert!(!conf.recover().unwrap());
        // its interface is gone, or its process
        let us = std::process::id();
        for (interface, process) in [("weft-gone", us), (LOOPBACK, i32::MAX as u32)] {
            conf.replace(&contents(interface, process, &resolver(), before))
                .unwrap();
            fs::write(conf.backup(), before).unwrap();
            assert!(conf.recover().unwrap());
            assert_eq!(conf.read(), before);
            assert_eq!(files(conf), [NAME]);
        }
    }
}

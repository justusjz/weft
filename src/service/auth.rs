//! Who may do what (see `service`).
//!
//! In order:
//! - root (on Windows, SYSTEM and programs run as administrator): all.
//! - operators, whom root named with `weft service allow <user>` (as
//!   Tailscale's `--operator`): use and manage.
//! - Linux: polkit decides on the actions `dev.nefario.weft.use`,
//!   `.manage` and `.administer`. As packaged (see
//!   `dist/linux/dev.nefario.weft.policy`), whoever is logged in at the
//!   computer may use the networks, and has to type an administrator's
//!   password to manage them; administrators change that with polkit's rules.
//! - macOS and Windows: whoever is logged in at the computer may use the
//!   networks. To manage them, the app has the system ask for an
//!   administrator once, to make the user an operator.
//!
//! Without an operator or polkit (FreeBSD), only root may do anything.

use std::io;

use crate::sys::service::User;

/// What a request needs; each includes those before.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Use,
    Manage,
    Administer,
}

/// Whether `user` may. `ask`: the user did something that needs it, so
/// polkit may ask for a password (which can take minutes).
pub fn may(user: &User, operators: &[String], level: Level, ask: bool) -> bool {
    if user.admin {
        return true;
    }
    if level <= Level::Manage && operators.contains(&user.id) {
        return true;
    }
    if level == Level::Use && user.present {
        return true;
    }
    #[cfg(target_os = "linux")]
    return polkit::authorized(user, level, ask).unwrap_or_else(|e| {
        crate::limited!(log::Level::Warn, error:% = e; "can't ask polkit who may use Weft");
        false
    });
    #[cfg(not(target_os = "linux"))]
    {
        let _ = ask;
        false
    }
}

/// Whether the system can ask for a password when a user may not.
pub fn can_ask() -> bool {
    #[cfg(target_os = "linux")]
    return polkit::present();
    #[cfg(not(target_os = "linux"))]
    false
}

/// The error for a user who may not.
pub fn denied(level: Level) -> io::Error {
    let text = match level {
        Level::Use => "you aren't allowed to use Weft on this computer",
        Level::Manage => "you aren't allowed to change Weft's networks on this computer",
        Level::Administer => "only administrators may do this",
    };
    io::Error::new(io::ErrorKind::PermissionDenied, text)
}

#[cfg(target_os = "linux")]
mod polkit {
    //! polkit, through its `pkcheck`: no D-Bus library in a process that
    //! runs as root.

    use std::{
        collections::HashMap,
        io,
        path::Path,
        process::{Command, Stdio},
        sync::Mutex,
        time::{Duration, Instant},
    };

    use super::Level;
    use crate::sys::service::{Process, User};

    const PKCHECK: &str = "/usr/bin/pkcheck";

    /// How long an answer polkit gave without asking anyone counts: the app
    /// asks for the networks every few seconds.
    const CACHED: Duration = Duration::from_secs(5);

    /// Kept answers by process, its start time, user and level.
    type Key = (u32, u64, String, u8);
    static CACHE: Mutex<Option<HashMap<Key, (Instant, bool)>>> = Mutex::new(None);

    pub fn present() -> bool {
        Path::new(PKCHECK).exists()
    }

    pub fn authorized(user: &User, level: Level, ask: bool) -> io::Result<bool> {
        let Some(Process { id: pid, start }) = user.pid else {
            return Ok(false);
        };
        // the process, by its start time as well, since IDs are used again:
        // as it was when the connection was accepted, not now, after a
        // request the client took its time with. If another process has
        // the ID by now, polkit isn't asked about that one. (The process
        // may also have ended, and another taken its ID, before the start
        // time was first read: so polkit gets the user, too, whom the
        // kernel told us when the process connected.)
        if Process::now(pid)?.start != start {
            return Ok(false);
        }
        if !present() {
            return Ok(false);
        }
        let key = (pid, start, user.id.clone(), level as u8);
        if let Some(answer) = cached(&key)
            && (answer || !ask)
        {
            return Ok(answer);
        }
        let action = match level {
            Level::Use => "dev.nefario.weft.use",
            Level::Manage => "dev.nefario.weft.manage",
            Level::Administer => "dev.nefario.weft.administer",
        };
        let mut command = Command::new(PKCHECK);
        command
            .args(["--action-id", action, "--process"])
            .arg(format!("{pid},{start},{}", user.id));
        if ask {
            command.arg("--allow-user-interaction");
        }
        let output = command
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .output()?;
        // 0: yes; 1: no; 2: would have to ask; 3: the user dismissed it
        let answer = match output.status.code() {
            Some(0) => true,
            Some(1..=3) => false,
            _ => {
                return Err(io::Error::other(format!(
                    "pkcheck: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                )));
            }
        };
        let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        let cache = cache.get_or_insert_default();
        cache.retain(|_, (at, _)| at.elapsed() < CACHED);
        cache.insert(key, (Instant::now(), answer));
        Ok(answer)
    }

    fn cached(key: &Key) -> Option<bool> {
        let cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        let (at, answer) = cache.as_ref()?.get(key)?;
        (at.elapsed() < CACHED).then_some(*answer)
    }

    /// A process that has the ID of the one that connected isn't asked
    /// about (before anything else: with or without polkit here).
    #[test]
    fn another_process_with_the_id_is_nobody() {
        let own = Process::now(std::process::id()).unwrap();
        let earlier = Process {
            start: own.start - 1,
            ..own
        };
        let user = User {
            id: "1000".into(),
            admin: false,
            present: false,
            pid: Some(earlier),
        };
        for level in [Level::Use, Level::Manage, Level::Administer] {
            assert!(!authorized(&user, level, false).unwrap());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_may() {
        let user = |id: &str, admin, present| User {
            id: id.into(),
            admin,
            present,
            pid: None,
        };
        let operators = ["1000".to_owned()];
        let may = |u: &User, level| may(u, &operators, level, true);
        let root = user("0", true, false);
        assert!(may(&root, Level::Administer));
        let operator = user("1000", false, false);
        assert!(may(&operator, Level::Use));
        assert!(may(&operator, Level::Manage));
        assert!(!may(&operator, Level::Administer));
        let here = user("1001", false, true);
        assert!(may(&here, Level::Use));
        assert!(!may(&here, Level::Manage));
        let other = user("1002", false, false);
        assert!(!may(&other, Level::Use));
    }
}

//! The service's socket on Linux, macOS and FreeBSD: open to all users, in a
//! directory of its own that only root can write to, so that nobody else
//! can put a socket there.

use std::{
    fs, io,
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
        net::UnixListener,
    },
    path::Path,
    time::Duration,
};

use nix::unistd::{Uid, geteuid};

use super::api::peer_uid;
use crate::sys::service::User;

#[cfg(target_os = "linux")]
pub const DEFAULT: &str = "/run/weft-service/service.sock";
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub const DEFAULT: &str = "/var/run/weft-service/service.sock";

pub struct Listener(UnixListener);

pub struct Stream(std::os::unix::net::UnixStream);

impl Listener {
    pub fn bind(name: &str) -> io::Result<Listener> {
        let path = Path::new(name);
        let with_path = |e: io::Error| io::Error::new(e.kind(), format!("{name}: {e}"));
        if let Some(dir) = path.parent() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(dir)
                .map_err(with_path)?;
            let meta = fs::symlink_metadata(dir).map_err(with_path)?;
            let owner = meta.uid() == 0 || meta.uid() == geteuid().as_raw();
            if !meta.is_dir() || !owner || meta.mode() & 0o022 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "{}, the directory of the service's socket, must be a directory that \
                         only root can write to",
                        dir.display()
                    ),
                ));
            }
        }
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_socket() => {
                if std::os::unix::net::UnixStream::connect(path).is_ok() {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!("{name}: the service is running already"),
                    ));
                }
                // left behind
                fs::remove_file(path).map_err(with_path)?;
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{name} exists, and isn't a socket"),
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(with_path(e)),
        }
        let listener = UnixListener::bind(path).map_err(with_path)?;
        // whoever connects: what they may do is decided per request
        fs::set_permissions(path, fs::Permissions::from_mode(0o666)).map_err(with_path)?;
        Ok(Listener(listener))
    }

    pub fn accept(&self) -> io::Result<(Stream, Option<User>)> {
        let (stream, _) = self.0.accept()?;
        let stream = Stream(stream);
        let user = stream.user()?;
        Ok((stream, Some(user)))
    }
}

/// The console's owner is who is logged in at the screen.
#[cfg(target_os = "macos")]
fn present(uid: u32) -> bool {
    uid != 0 && fs::metadata("/dev/console").is_ok_and(|m| m.uid() == uid)
}

#[cfg(not(target_os = "macos"))]
fn present(_uid: u32) -> bool {
    false
}

#[cfg(target_os = "linux")]
fn peer_pid(stream: &std::os::unix::net::UnixStream) -> Option<crate::sys::service::Process> {
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
    let pid = getsockopt(stream, PeerCredentials).ok()?.pid();
    let pid = u32::try_from(pid).ok().filter(|&pid| pid != 0)?;
    // gone already: nobody polkit could say anything about
    crate::sys::service::Process::now(pid).ok()
}

#[cfg(not(target_os = "linux"))]
fn peer_pid(_stream: &std::os::unix::net::UnixStream) -> Option<crate::sys::service::Process> {
    None
}

pub fn connect(name: &str) -> io::Result<Stream> {
    let stream = std::os::unix::net::UnixStream::connect(name)?;
    let uid = peer_uid(&stream)?;
    // (in tests, a service of our own)
    if uid != 0 && uid != geteuid().as_raw() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{name}: not Weft's service: another user (ID {uid}) listens there"),
        ));
    }
    Ok(Stream(stream))
}

impl Stream {
    pub fn user(&self) -> io::Result<User> {
        let uid = peer_uid(&self.0)?;
        Ok(User {
            id: uid.to_string(),
            admin: uid == 0 || uid == geteuid().as_raw(),
            present: present(uid),
            pid: peer_pid(&self.0),
        })
    }

    /// How long a read or write may take.
    pub fn set_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.0.set_read_timeout(Some(timeout))?;
        self.0.set_write_timeout(Some(timeout))
    }
}

impl io::Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl io::Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn user_id(name: &str) -> io::Result<String> {
    let found = match name.parse::<u32>() {
        Ok(uid) => nix::unistd::User::from_uid(Uid::from_raw(uid))?,
        Err(_) => nix::unistd::User::from_name(name)?,
    };
    found.map(|u| u.uid.to_string()).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("there's no user {name:?} on this computer"),
        )
    })
}

pub fn user_name(id: &str) -> Option<String> {
    let uid = Uid::from_raw(id.parse().ok()?);
    Some(nix::unistd::User::from_uid(uid).ok()??.name)
}

//! The local API on Linux, macOS and FreeBSD: a Unix socket (mode 0600) in a
//! directory only its owner can write to (created with mode 0700). On top
//! of the file permissions, each client's user is checked: root, or the
//! user Weft runs as (the same when it runs as root).
//!
//! The socket stays behind when Weft ends (the sandbox can't delete it);
//! the next start replaces it, unless a node still listens on it.

use std::{
    fs,
    io::{self, Read, Write},
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::{
            fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::Path,
    sync::Arc,
    time::Instant,
};

use nix::{
    errno::Errno,
    fcntl::{FcntlArg, OFlag, fcntl},
    poll::{PollFd, PollFlags, PollTimeout, poll},
    sys::socket::{getsockopt, sockopt},
    unistd::geteuid,
};

use crate::sys::{
    api::{CLIENT_TIMEOUT, TIMEOUT, exchange},
    event::StopEvent,
};

#[cfg(target_os = "linux")]
pub const DEFAULT: &str = "/run/weft/weft.sock";
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub const DEFAULT: &str = "/var/run/weft/weft.sock";

pub struct Listener {
    listener: UnixListener,
    stop: Arc<StopEvent>,
    /// Our effective user, allowed in besides root (no system call for it
    /// in the sandbox).
    euid: u32,
}

impl AsFd for Listener {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.listener.as_fd()
    }
}

#[derive(Clone)]
pub struct Handle(Arc<StopEvent>);

pub struct Connection<'a> {
    stream: UnixStream,
    stop: &'a StopEvent,
}

pub struct Client(UnixStream);

fn with_path(path: &Path, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

impl Listener {
    pub fn bind(name: &str) -> io::Result<Listener> {
        let path = Path::new(name);
        let dir = match path.parent() {
            Some(dir) if path.is_absolute() && path.file_name().is_some() => dir,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("local_api must be an absolute path, not {name}"),
                ));
            }
        };
        let euid = geteuid().as_raw();
        secure_directory(dir, euid)?;
        remove_stale(path)?;
        let listener = UnixListener::bind(path).map_err(|e| with_path(path, e))?;
        // chmod follows symbolic links, but only root or we can write to
        // the directory (`secure_directory`): the socket is still ours
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| with_path(path, e))?;
        listener.set_nonblocking(true)?;
        Ok(Listener {
            listener,
            stop: Arc::new(StopEvent::new()?),
            euid,
        })
    }

    /// A listener bound by the privileged parent and handed over (see
    /// `node::privsep`).
    pub fn from_handle(fd: OwnedFd) -> io::Result<Listener> {
        let listener = UnixListener::from(fd);
        listener.set_nonblocking(true)?;
        Ok(Listener {
            listener,
            stop: Arc::new(StopEvent::new()?),
            euid: geteuid().as_raw(),
        })
    }

    pub fn handle(&self) -> Handle {
        Handle(self.stop.clone())
    }

    pub fn accept(&self) -> io::Result<Option<Connection<'_>>> {
        loop {
            if !wait(self.listener.as_fd(), PollFlags::POLLIN, &self.stop, None)? {
                return Ok(None);
            }
            let stream = match self.listener.accept() {
                Ok((stream, _)) => stream,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                            | io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            };
            let uid = match peer_uid(&stream) {
                Ok(uid) => uid,
                Err(e) => {
                    log::debug!(error:% = e; "local API: can't tell who connected");
                    continue;
                }
            };
            if uid != 0 && uid != self.euid {
                crate::limited!(
                    log::Level::Warn,
                    uid = uid;
                    "local API: turned away a user other than root (check the permissions of \
                     local_api's directory)"
                );
                continue;
            }
            // the sandbox allows fcntl, not the ioctl `set_nonblocking`
            // makes
            fcntl(&stream, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
            return Ok(Some(Connection {
                stream,
                stop: &self.stop,
            }));
        }
    }
}

impl Handle {
    pub fn close(&self) {
        self.0.set();
    }
}

impl Connection<'_> {
    pub fn read_line(&mut self, max: usize) -> io::Result<Vec<u8>> {
        let deadline = Instant::now() + TIMEOUT;
        let mut line = Vec::new();
        let mut buf = [0; 1024];
        loop {
            match (&self.stream).read(&mut buf) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "the client left before the end of its request",
                    ));
                }
                Ok(n) => {
                    let end = buf[..n].iter().position(|&b| b == b'\n');
                    line.extend_from_slice(&buf[..end.unwrap_or(n)]);
                    if line.len() > max {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "the request is too long",
                        ));
                    }
                    if end.is_some() {
                        return Ok(line);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.wait(PollFlags::POLLIN, deadline)?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }

    pub fn finish(mut self, response: &[u8]) -> io::Result<()> {
        let deadline = Instant::now() + TIMEOUT;
        let message = [response, b"\n"].concat();
        let mut rest = &message[..];
        while !rest.is_empty() {
            match (&self.stream).write(rest) {
                Ok(n) => rest = &rest[n..],
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.wait(PollFlags::POLLOUT, deadline)?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        // closing it sends the rest; the client reads to the newline
        Ok(())
    }

    fn wait(&mut self, events: PollFlags, deadline: Instant) -> io::Result<()> {
        if wait(self.stream.as_fd(), events, self.stop, Some(deadline))? {
            Ok(())
        } else {
            Err(io::Error::new(io::ErrorKind::Interrupted, "stopping"))
        }
    }
}

impl Client {
    pub fn connect(name: &str) -> io::Result<Client> {
        let stream = UnixStream::connect(name).map_err(|e| {
            let hint = match e.kind() {
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                    ": is the node running, with this local_api?"
                }
                io::ErrorKind::PermissionDenied => ": only root may use the local API",
                _ => "",
            };
            io::Error::new(e.kind(), format!("{name}: {e}{hint}"))
        })?;
        stream.set_read_timeout(Some(CLIENT_TIMEOUT))?;
        stream.set_write_timeout(Some(CLIENT_TIMEOUT))?;
        Ok(Client(stream))
    }

    pub fn request(self, line: &[u8]) -> io::Result<Vec<u8>> {
        exchange(self.0, line)
    }
}

/// The ID owners outside a user namespace show as (Linux's default
/// `kernel.overflowuid`, and `nobody` on most systems).
const OVERFLOW_UID: u32 = 65534;

/// Create `dir` (mode 0700) unless it exists, and check that only its
/// owner, root or we, can put a socket of their own in it.
fn secure_directory(dir: &Path, euid: u32) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| with_path(dir, e))?;
    // not following a symbolic link at the end
    let meta = fs::symlink_metadata(dir).map_err(|e| with_path(dir, e))?;
    if !meta.is_dir() || (meta.uid() != 0 && meta.uid() != euid) || meta.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{}, the directory of local_api's socket, must be a directory that only root \
                 can write to",
                dir.display()
            ),
        ));
    }
    // nor should anyone else be able to replace it: each directory above
    // should be root's (or ours) and closed to others, or sticky (like
    // /tmp, where only a directory's owner may rename it). In a user
    // namespace (a container), the host's root shows as the overflow ID,
    // 65534. Only a warning, so that existing setups keep starting (see
    // docs/breaking-changes.md)
    for ancestor in dir.ancestors().skip(1) {
        let Ok(meta) = fs::metadata(ancestor) else {
            continue;
        };
        let owner_ok = meta.uid() == 0 || meta.uid() == euid || meta.uid() == OVERFLOW_UID;
        let sticky = meta.mode() & 0o1000 != 0;
        if !owner_ok || (meta.mode() & 0o022 != 0 && !sticky) {
            log::warn!(
                directory:% = ancestor.display();
                "another user can replace the directory of local_api's socket, and so take \
                 weft's commands (reload) as root: move the socket under directories only \
                 root can write to"
            );
            break;
        }
    }
    Ok(())
}

/// Remove a socket left behind by a node that has ended. Fails if a node
/// still listens on it, or it isn't a socket.
fn remove_stale(path: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(with_path(path, e)),
    };
    if !meta.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} exists, and isn't a socket", path.display()),
        ));
    }
    match UnixStream::connect(path) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!(
                "another node listens on {} already: give each node its own local_api",
                path.display()
            ),
        )),
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
            fs::remove_file(path).map_err(|e| with_path(path, e))
        }
        Err(e) => Err(with_path(path, e)),
    }
}

#[cfg(target_os = "linux")]
pub(super) fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    Ok(getsockopt(stream, sockopt::PeerCredentials)?.uid())
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub(super) fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    Ok(getsockopt(stream, sockopt::LocalPeerCred)?.uid())
}

/// Wait until `fd` is ready for `events` (true), `stop` is set (false),
/// or `deadline` has passed (an error).
fn wait(
    fd: BorrowedFd,
    events: PollFlags,
    stop: &StopEvent,
    deadline: Option<Instant>,
) -> io::Result<bool> {
    loop {
        let timeout = match deadline {
            None => PollTimeout::NONE,
            Some(deadline) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "the client took too long",
                    ));
                }
                PollTimeout::try_from(left).unwrap_or(PollTimeout::MAX)
            }
        };
        let mut fds = [
            PollFd::new(fd, events),
            PollFd::new(stop.as_fd(), PollFlags::POLLIN),
        ];
        match poll(&mut fds, timeout) {
            Ok(_) => {}
            Err(Errno::EINTR) => continue,
            Err(e) => return Err(e.into()),
        }
        if fds[1].revents().is_some_and(|r| !r.is_empty()) {
            return Ok(false);
        }
        // errors and hangups too: the read or write that follows says
        if fds[0].revents().is_some_and(|r| !r.is_empty()) {
            return Ok(true);
        }
    }
}

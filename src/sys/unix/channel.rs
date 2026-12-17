//! The channel between the privileged parent and the node: a Unix stream
//! socket pair, the node's end its standard input (and output, unused). Messages are a 4-byte
//! length (big-endian) and that many bytes; file descriptors travel with a
//! message as `SCM_RIGHTS`, attached to its first byte.

#![allow(unsafe_code)]

use std::{
    io::{self, IoSlice, IoSliceMut, Read},
    net::UdpSocket,
    os::{
        fd::{AsFd, AsRawFd, FromRawFd, RawFd},
        unix::net::UnixStream,
    },
};

pub use std::os::fd::OwnedFd as OwnedHandle;

/// Something to send along with a message: any descriptor.
pub type Passed<'a> = BorrowedFd<'a>;
use std::os::fd::{BorrowedFd, OwnedFd};

use nix::{
    cmsg_space,
    sys::socket::{ControlMessage, ControlMessageOwned, MsgFlags, recvmsg, sendmsg},
};
use zeroize::Zeroizing;

/// The most file descriptors a message carries: TUN queues, UDP sockets
/// and the local API's listener, each far fewer.
pub const MAX_FDS: usize = 64;

/// A received message (wiped when dropped), with its file descriptors.
pub type Received = (Zeroizing<Vec<u8>>, Vec<OwnedFd>);

/// One end of the channel.
pub struct Channel {
    stream: UnixStream,
}

/// The node's end, for its standard input.
pub struct NodeEnd(pub OwnedFd);

impl Channel {
    /// A connected pair: the parent's end, and the node's (see
    /// `sys::process::spawn_node`).
    pub fn pair() -> io::Result<(Channel, NodeEnd)> {
        let (a, b) = UnixStream::pair()?;
        Ok((Channel { stream: a }, NodeEnd(b.into())))
    }

    /// The node's end as a channel in this process (for tests).
    #[cfg(test)]
    pub fn node(end: NodeEnd) -> Channel {
        Channel {
            stream: UnixStream::from(end.0),
        }
    }

    /// A parent's and a node's end, both in this process (for tests).
    #[cfg(test)]
    pub fn test_pair() -> (Channel, Channel) {
        let (parent, end) = Channel::pair().unwrap();
        (parent, Channel::node(end))
    }

    /// The node's end, from its standard input (where the parent put it).
    /// Fails unless that's a Unix stream socket, i.e. if someone runs the
    /// node mode by hand.
    pub fn from_stdio() -> io::Result<Channel> {
        let stdin = io::stdin().as_fd().try_clone_to_owned()?;
        let socket_type: Result<nix::sys::socket::SockType, _> =
            nix::sys::socket::getsockopt(&stdin, nix::sys::socket::sockopt::SockType);
        if socket_type != Ok(nix::sys::socket::SockType::Stream) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the node mode is only for Weft itself to start",
            ));
        }
        Ok(Channel {
            stream: UnixStream::from(stdin),
        })
    }

    /// Send one message, with `fds` (at most `MAX_FDS`).
    pub fn send(&self, message: &[u8], fds: &[BorrowedFd]) -> io::Result<()> {
        assert!(fds.len() <= MAX_FDS);
        let len = u32::try_from(message.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "message too long"))?
            .to_be_bytes();
        let raw: Vec<RawFd> = fds.iter().map(AsRawFd::as_raw_fd).collect();
        let rights = [ControlMessage::ScmRights(&raw)];
        let cmsgs: &[ControlMessage] = if raw.is_empty() { &[] } else { &rights };
        // the descriptors go with the first sendmsg, which sends at least
        // one byte; the rest of the message follows
        let mut sent = 0;
        let total = len.len() + message.len();
        while sent < total {
            let iov = if sent < len.len() {
                [IoSlice::new(&len[sent..]), IoSlice::new(message)]
            } else {
                [
                    IoSlice::new(&message[sent - len.len()..]),
                    IoSlice::new(&[]),
                ]
            };
            let flags = MsgFlags::empty();
            let result = if sent == 0 {
                sendmsg::<()>(self.stream.as_raw_fd(), &iov, cmsgs, flags, None)
            } else {
                sendmsg::<()>(self.stream.as_raw_fd(), &iov, &[], flags, None)
            };
            match result {
                Ok(n) => sent += n,
                Err(nix::errno::Errno::EINTR) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// Receive one message of at most `max` bytes, with its file
    /// descriptors; `None` once the other end is closed (between
    /// messages). The message is wiped when dropped: it may hold keys.
    pub fn recv(&self, max: usize) -> io::Result<Option<Received>> {
        let mut len = [0u8; 4];
        let mut got = 0;
        let mut fds = Vec::new();
        // the length, and the descriptors attached to its first byte
        while got < len.len() {
            let mut space = cmsg_space!([RawFd; MAX_FDS]);
            let mut iov = [IoSliceMut::new(&mut len[got..])];
            // received descriptors are close-on-exec: atomically where the
            // system can, on macOS right after (below)
            #[cfg(target_os = "linux")]
            let flags = MsgFlags::MSG_CMSG_CLOEXEC;
            #[cfg(not(target_os = "linux"))]
            let flags = MsgFlags::empty();
            let msg =
                match recvmsg::<()>(self.stream.as_raw_fd(), &mut iov, Some(&mut space), flags) {
                    Ok(msg) => msg,
                    Err(nix::errno::Errno::EINTR) => continue,
                    Err(e) => return Err(e.into()),
                };
            let truncated = msg.flags.contains(MsgFlags::MSG_CTRUNC);
            for cmsg in msg.cmsgs()? {
                if let ControlMessageOwned::ScmRights(raw) = cmsg {
                    // SAFETY: the kernel just installed these descriptors
                    // in our table, and nothing else owns them
                    fds.extend(
                        raw.into_iter()
                            .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) }),
                    );
                    #[cfg(not(target_os = "linux"))]
                    for fd in &fds {
                        use nix::fcntl::{FcntlArg, FdFlag, fcntl};
                        fcntl(fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
                    }
                }
            }
            if truncated {
                return Err(invalid("too many file descriptors in a message"));
            }
            match msg.bytes {
                0 if got == 0 && fds.is_empty() => return Ok(None),
                0 => return Err(invalid("the channel closed within a message")),
                n => got += n,
            }
        }
        let len = u32::from_be_bytes(len) as usize;
        if len > max {
            return Err(invalid(format!("a message of {len} bytes (at most {max})")));
        }
        // exactly the message's size, so that it's never copied by growing
        let mut message = Zeroizing::new(vec![0u8; len]);
        (&self.stream).read_exact(&mut message).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                invalid("the channel closed within a message")
            } else {
                e
            }
        })?;
        Ok(Some((message, fds)))
    }

    /// Close both ways: the other end's `recv` returns `None`, and so does
    /// ours (also one waiting in another thread).
    pub fn close(&self) -> io::Result<()> {
        self.stream.shutdown(std::net::Shutdown::Both)
    }
}

impl AsFd for Channel {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.stream.as_fd()
    }
}

/// A socket, as a handle to send.
pub fn borrow_socket(socket: &impl AsFd) -> BorrowedFd<'_> {
    socket.as_fd()
}

/// A socket received as a handle.
pub fn socket(handle: OwnedFd) -> UdpSocket {
    UdpSocket::from(handle)
}

/// A TCP listener received as a handle.
pub fn tcp_listener(handle: OwnedFd) -> std::net::TcpListener {
    std::net::TcpListener::from(handle)
}

/// A TCP connection received as a handle.
pub fn tcp_stream(handle: OwnedFd) -> std::net::TcpStream {
    std::net::TcpStream::from(handle)
}

/// Anything with a file descriptor, as one to send.
pub fn borrow<T: AsFd>(value: &T) -> BorrowedFd<'_> {
    value.as_fd()
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Seek, Write},
        thread,
    };

    use super::*;

    #[test]
    fn messages_with_and_without_fds() {
        let (a, end) = Channel::pair().unwrap();
        let b = Channel::node(end);
        let mut file = tempfile();
        file.write_all(b"passed").unwrap();
        a.send(b"first", &[file.as_fd()]).unwrap();
        a.send(b"", &[]).unwrap();
        let big = vec![7u8; 300_000];
        let sender = thread::spawn(move || {
            a.send(&big, &[]).unwrap();
            a
        });

        let (message, fds) = b.recv(1 << 20).unwrap().unwrap();
        assert_eq!(&message[..], b"first");
        assert_eq!(fds.len(), 1);
        // the same open file, at the same offset
        let mut passed = std::fs::File::from(fds.into_iter().next().unwrap());
        passed.rewind().unwrap();
        let mut text = String::new();
        passed.read_to_string(&mut text).unwrap();
        assert_eq!(text, "passed");

        let (message, fds) = b.recv(10).unwrap().unwrap();
        assert!(message.is_empty() && fds.is_empty());
        let (message, _) = b.recv(1 << 20).unwrap().unwrap();
        assert_eq!(message.len(), 300_000);

        let a = sender.join().unwrap();
        // too big for the receiver
        a.send(&[0; 11], &[]).unwrap();
        assert!(b.recv(10).is_err());

        // closed between messages
        let (a, end) = Channel::pair().unwrap();
        let b = Channel::node(end);
        a.close().unwrap();
        assert!(b.recv(10).unwrap().is_none());
        // closed within one
        let (a, end) = Channel::pair().unwrap();
        let b = Channel::node(end);
        (&a.stream).write_all(&[0, 0, 0, 5, 1]).unwrap();
        a.close().unwrap();
        assert!(b.recv(10).is_err());
    }

    fn tempfile() -> std::fs::File {
        let path = std::env::temp_dir().join(format!("weft-channel-{}", std::process::id()));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        std::fs::remove_file(&path).unwrap();
        file
    }
}

//! The channel between the privileged parent and the node on Windows: two
//! anonymous pipes, the node's ends its standard input and output. A
//! message is a header (its length, and how many handles come with it,
//! each 4 bytes big-endian), the handles, and the message. Each handle is
//! a byte saying what it is, and then either its value (8 bytes) or a
//! socket's `WSAPROTOCOL_INFOW`.
//!
//! Handles can't travel through a pipe: the parent duplicates them into
//! the node's process (`DuplicateHandle`, which needs a handle to it, see
//! `set_peer`) and sends their values there. Sockets go the way Winsock
//! supports (`DuplicateHandle` isn't, for them): `WSADuplicateSocketW` for
//! the node's process, whose description the node turns into its socket
//! with `WSASocketW`. The parent keeps its own until the node ends, since
//! the node may only take it over later. The parent never takes handles
//! from the node: a value from it would name one of the parent's own
//! handles, and closing that would close something else.

#![allow(unsafe_code)]

use std::{
    fs::File,
    io::{self, Read, Write},
    net::UdpSocket,
    os::windows::io::{
        AsHandle, AsRawHandle, AsRawSocket, AsSocket, BorrowedSocket, FromRawHandle, FromRawSocket,
        IntoRawHandle, RawHandle, RawSocket,
    },
    ptr,
    sync::{Mutex, Once},
};

use std::os::windows::io::BorrowedHandle;
pub use std::os::windows::io::OwnedHandle;
use windows_sys::Win32::{
    Foundation::{
        DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_BROKEN_PIPE, ERROR_NO_DATA, HANDLE,
    },
    Networking::WinSock::{
        FROM_PROTOCOL_INFO, INVALID_SOCKET, SOCKET, WSA_FLAG_NO_HANDLE_INHERIT,
        WSA_FLAG_OVERLAPPED, WSADATA, WSADuplicateSocketW, WSAPROTOCOL_INFOW, WSASocketW,
        WSAStartup,
    },
    Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType},
    System::{
        Pipes::CreatePipe,
        Threading::{GetCurrentProcess, GetProcessId},
    },
};
use zeroize::Zeroizing;

/// Something to send along with a message: a handle, or a socket (which
/// travels differently, see the module).
#[derive(Clone, Copy)]
pub enum Passed<'a> {
    Handle(BorrowedHandle<'a>),
    Socket(BorrowedSocket<'a>),
}

impl<'a> From<BorrowedHandle<'a>> for Passed<'a> {
    fn from(handle: BorrowedHandle<'a>) -> Passed<'a> {
        Passed::Handle(handle)
    }
}

/// What a handle in a message is.
const KIND_HANDLE: u8 = 0;
const KIND_SOCKET: u8 = 1;
const PROTOCOL_INFO_LEN: usize = size_of::<WSAPROTOCOL_INFOW>();

/// The most handles a message carries: the TUN device's (three), UDP
/// sockets and the local API's pipe, each far fewer.
pub const MAX_FDS: usize = 64;

/// A received message (wiped when dropped), with its handles.
pub type Received = (Zeroizing<Vec<u8>>, Vec<OwnedHandle>);

/// One end of the channel.
pub struct Channel {
    read: File,
    /// Gone once closed.
    write: Mutex<Option<File>>,
    /// The node's process, on the parent's end: where handles go.
    peer: Option<OwnedHandle>,
}

/// The node's ends of the pipes, for its standard input and output.
pub struct NodeEnd {
    pub stdin: OwnedHandle,
    pub stdout: OwnedHandle,
}

/// A new anonymous pipe: its read and write ends, not inherited.
pub(super) fn pipe() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let (mut read, mut write) = (ptr::null_mut(), ptr::null_mut());
    // SAFETY: live values to write to; no security attributes (so not
    // inheritable), and room for the messages but the first
    if unsafe { CreatePipe(&mut read, &mut write, ptr::null(), 64 * 1024) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: new handles that nothing else owns
    Ok(unsafe {
        (
            OwnedHandle::from_raw_handle(read),
            OwnedHandle::from_raw_handle(write),
        )
    })
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

impl Channel {
    /// A connected pair: the parent's end, and the node's (see
    /// `sys::process::spawn_node`).
    pub fn pair() -> io::Result<(Channel, NodeEnd)> {
        let (node_reads, parent_writes) = pipe()?;
        let (parent_reads, node_writes) = pipe()?;
        let ours = Channel {
            read: parent_reads.into(),
            write: Mutex::new(Some(parent_writes.into())),
            peer: None,
        };
        let theirs = NodeEnd {
            stdin: node_reads,
            stdout: node_writes,
        };
        Ok((ours, theirs))
    }

    /// The node's end as a channel in this process (for tests).
    #[cfg(test)]
    pub fn node(end: NodeEnd) -> Channel {
        Channel {
            read: end.stdin.into(),
            write: Mutex::new(Some(end.stdout.into())),
            peer: None,
        }
    }

    /// The node's end, from its standard input and output (where the parent
    /// put it). Fails unless they're pipes, i.e. if someone runs the node
    /// mode by hand.
    pub fn from_stdio() -> io::Result<Channel> {
        let std = |handle: BorrowedHandle| {
            let raw = handle.as_raw_handle();
            // SAFETY: GetFileType takes any handle value
            if raw.is_null() || unsafe { GetFileType(raw as HANDLE) } != FILE_TYPE_PIPE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the node mode is only for Weft itself to start",
                ));
            }
            Ok(File::from(handle.try_clone_to_owned()?))
        };
        Ok(Channel {
            read: std(io::stdin().as_handle())?,
            write: Mutex::new(Some(std(io::stdout().as_handle())?)),
            peer: None,
        })
    }

    /// The node's process, once started: handles we send go there. Also
    /// makes us refuse handles from it.
    pub fn set_peer(&mut self, process: BorrowedHandle) -> io::Result<()> {
        self.peer = Some(process.try_clone_to_owned()?);
        Ok(())
    }

    /// For tests: send handles to this process, as to a node.
    #[cfg(test)]
    fn local_peer() -> OwnedHandle {
        // SAFETY: the pseudo-handle of the current process, always valid
        let process = unsafe { BorrowedHandle::borrow_raw(GetCurrentProcess()) };
        process.try_clone_to_owned().unwrap()
    }

    /// A parent's and a node's end, both in this process, the parent's
    /// sending handles to this process (for tests).
    #[cfg(test)]
    pub fn test_pair() -> (Channel, Channel) {
        let (mut parent, end) = Channel::pair().unwrap();
        parent.peer = Some(Channel::local_peer());
        (parent, Channel::node(end))
    }

    /// Send one message, with `handles` (at most `MAX_FDS`), which needs
    /// the peer (see `set_peer`).
    pub fn send(&self, message: &[u8], handles: &[Passed]) -> io::Result<()> {
        assert!(handles.len() <= MAX_FDS);
        let len = u32::try_from(message.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "message too long"))?;
        let mut header = Vec::with_capacity(8 + 9 * handles.len());
        header.extend_from_slice(&len.to_be_bytes());
        header.extend_from_slice(&(handles.len() as u32).to_be_bytes());
        if !handles.is_empty() {
            let peer = self.peer.as_ref().ok_or_else(|| {
                io::Error::new(io::ErrorKind::Unsupported, "no process to send handles to")
            })?;
            for passed in handles {
                let handle = match passed {
                    Passed::Handle(handle) => handle,
                    Passed::Socket(socket) => {
                        header.push(KIND_SOCKET);
                        header.extend_from_slice(&duplicate_socket(*socket, peer)?);
                        continue;
                    }
                };
                header.push(KIND_HANDLE);
                let mut theirs = ptr::null_mut();
                // SAFETY: our handle, and the peer's process, which a
                // handle of ours names
                let ok = unsafe {
                    DuplicateHandle(
                        GetCurrentProcess(),
                        handle.as_raw_handle() as HANDLE,
                        peer.as_raw_handle() as HANDLE,
                        &mut theirs,
                        0,
                        0,
                        DUPLICATE_SAME_ACCESS,
                    )
                };
                if ok == 0 {
                    return Err(io::Error::last_os_error());
                }
                header.extend_from_slice(&(theirs as u64).to_be_bytes());
            }
        }
        let write = self.write.lock().unwrap_or_else(|e| e.into_inner());
        let write = write
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "the channel is closed"))?;
        write_all(write, &header)?;
        write_all(write, message)
    }

    /// Receive one message of at most `max` bytes, with its handles;
    /// `None` once the other end is closed (between messages). The message
    /// is wiped when dropped: it may hold keys.
    pub fn recv(&self, max: usize) -> io::Result<Option<Received>> {
        let mut header = [0u8; 8];
        if !read_exact(&self.read, &mut header, true)? {
            return Ok(None);
        }
        let len = u32::from_be_bytes(header[..4].try_into().unwrap()) as usize;
        let count = u32::from_be_bytes(header[4..].try_into().unwrap()) as usize;
        if count > 0 && self.peer.is_some() {
            return Err(invalid("the node sent handles"));
        }
        if count > MAX_FDS {
            return Err(invalid("too many handles in a message"));
        }
        if len > max {
            return Err(invalid(format!("a message of {len} bytes (at most {max})")));
        }
        let mut handles = Vec::with_capacity(count);
        for _ in 0..count {
            let mut kind = [0u8];
            read_exact(&self.read, &mut kind, false)?;
            match kind[0] {
                KIND_HANDLE => {
                    let mut value = [0u8; 8];
                    read_exact(&self.read, &mut value, false)?;
                    let value = u64::from_be_bytes(value) as usize as RawHandle;
                    // SAFETY: the parent duplicated it into our process for
                    // us, and nothing else owns it
                    handles.push(unsafe { OwnedHandle::from_raw_handle(value) });
                }
                KIND_SOCKET => {
                    let mut info = [0u8; PROTOCOL_INFO_LEN];
                    read_exact(&self.read, &mut info, false)?;
                    handles.push(take_socket(&info)?);
                }
                _ => return Err(invalid("an unknown kind of handle")),
            }
        }
        // exactly the message's size, so that it's never copied by growing
        let mut message = Zeroizing::new(vec![0u8; len]);
        read_exact(&self.read, &mut message, false)?;
        Ok(Some((message, handles)))
    }

    /// Stop sending: the other end's `recv` returns `None`. Ours does once
    /// the other end closes too, which both sides do when theirs does.
    pub fn close(&self) -> io::Result<()> {
        self.write.lock().unwrap_or_else(|e| e.into_inner()).take();
        Ok(())
    }
}

fn write_all(mut pipe: &File, bytes: &[u8]) -> io::Result<()> {
    pipe.write_all(bytes)
}

/// Fill `buf` from the pipe. Returns `false` if it was closed before the
/// first byte and `eof_ok`; closed later is an error.
fn read_exact(mut pipe: &File, buf: &mut [u8], eof_ok: bool) -> io::Result<bool> {
    let mut got = 0;
    while got < buf.len() {
        let n = match pipe.read(&mut buf[got..]) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                let closed = [ERROR_BROKEN_PIPE, ERROR_NO_DATA]
                    .iter()
                    .any(|&code| e.raw_os_error() == Some(code as i32));
                if !closed {
                    return Err(e);
                }
                0
            }
        };
        if n == 0 {
            if got == 0 && eof_ok {
                return Ok(false);
            }
            return Err(invalid("the channel closed within a message"));
        }
        got += n;
    }
    Ok(true)
}

/// Winsock must be started before a socket is used that std didn't create
/// (std starts it only when it creates one itself).
fn start_winsock() {
    static STARTED: Once = Once::new();
    STARTED.call_once(|| {
        let mut data = WSADATA::default();
        // SAFETY: a live value to write to; balanced by the process's end
        unsafe { WSAStartup(0x0202, &mut data) };
    });
}

/// `socket` for the process `peer`: its `WSAPROTOCOL_INFOW`, as bytes.
fn duplicate_socket(
    socket: BorrowedSocket,
    peer: &OwnedHandle,
) -> io::Result<[u8; PROTOCOL_INFO_LEN]> {
    // SAFETY: a process handle of ours
    let pid = unsafe { GetProcessId(peer.as_raw_handle() as HANDLE) };
    if pid == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut info = WSAPROTOCOL_INFOW::default();
    // SAFETY: a live socket, and a live value to write to
    if unsafe { WSADuplicateSocketW(socket.as_raw_socket() as SOCKET, pid, &mut info) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut bytes = [0u8; PROTOCOL_INFO_LEN];
    // SAFETY: plain integers and arrays of them, without padding (4-byte
    // fields throughout), copied as bytes
    unsafe {
        ptr::copy_nonoverlapping(
            (&raw const info).cast::<u8>(),
            bytes.as_mut_ptr(),
            PROTOCOL_INFO_LEN,
        )
    };
    Ok(bytes)
}

/// The socket the parent described (see `duplicate_socket`), as a handle.
fn take_socket(bytes: &[u8; PROTOCOL_INFO_LEN]) -> io::Result<OwnedHandle> {
    start_winsock();
    let mut info = WSAPROTOCOL_INFOW::default();
    // SAFETY: plain integers and arrays of them, for which any bytes are
    // valid, copied in whole
    unsafe {
        ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            (&raw mut info).cast::<u8>(),
            PROTOCOL_INFO_LEN,
        )
    };
    // SAFETY: a live description; not inherited by any process we start
    let socket = unsafe {
        WSASocketW(
            FROM_PROTOCOL_INFO,
            FROM_PROTOCOL_INFO,
            FROM_PROTOCOL_INFO,
            &info,
            0,
            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
        )
    };
    if socket == INVALID_SOCKET {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new socket that nothing else owns (a socket is a handle,
    // and `socket` turns it back into one)
    Ok(unsafe { OwnedHandle::from_raw_handle(socket as RawHandle) })
}

/// A socket, to send.
pub fn borrow_socket(socket: &impl AsSocket) -> Passed<'_> {
    Passed::Socket(socket.as_socket())
}

/// A socket received as a handle.
pub fn socket(handle: OwnedHandle) -> UdpSocket {
    start_winsock();
    // SAFETY: a socket the parent sent (see `take_socket`), which nothing
    // else owns
    unsafe { UdpSocket::from_raw_socket(handle.into_raw_handle() as RawSocket) }
}

/// Anything with a handle, as one to send.
pub fn borrow<T: AsHandle>(value: &T) -> Passed<'_> {
    Passed::Handle(value.as_handle())
}

#[cfg(test)]
mod tests {
    use std::{fs::File, io::Read, io::Write, thread};

    use super::*;

    #[test]
    fn messages_with_and_without_handles() {
        let (mut parent, end) = Channel::pair().unwrap();
        let node = Channel::node(end);
        parent.peer = Some(Channel::local_peer());
        let path = std::env::temp_dir().join(format!("weft-channel-{}", std::process::id()));
        let mut file = File::create(&path).unwrap();
        file.write_all(b"passed").unwrap();
        drop(file);
        let file = File::open(&path).unwrap();
        parent.send(b"first", &[borrow(&file)]).unwrap();
        parent.send(b"", &[]).unwrap();
        let big = vec![7u8; 300_000];
        let sender = thread::spawn(move || {
            parent.send(&big, &[]).unwrap();
            parent
        });
        let (message, handles) = node.recv(1 << 20).unwrap().unwrap();
        assert_eq!(&message[..], b"first");
        let mut passed = File::from(handles.into_iter().next().unwrap());
        let mut text = String::new();
        passed.read_to_string(&mut text).unwrap();
        assert_eq!(text, "passed");
        let (message, handles) = node.recv(10).unwrap().unwrap();
        assert!(message.is_empty() && handles.is_empty());
        let (message, _) = node.recv(1 << 20).unwrap().unwrap();
        assert_eq!(message.len(), 300_000);
        let parent = sender.join().unwrap();

        // the parent refuses handles from the node (whatever follows)
        let header = [0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 4];
        write_all(node.write.lock().unwrap().as_ref().unwrap(), &header).unwrap();
        assert!(parent.recv(10).is_err());
        // closed between messages
        drop(file);
        std::fs::remove_file(&path).unwrap();
        let (parent, end) = Channel::pair().unwrap();
        let node = Channel::node(end);
        node.close().unwrap();
        assert!(parent.recv(10).unwrap().is_none());
        // too big
        parent.send(&[0; 11], &[]).unwrap();
        assert!(node.recv(10).is_err());
    }

    #[test]
    fn sockets_and_handles_together() {
        let (parent, node) = Channel::test_pair();
        let ours = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (event, _) = Channel::pair().unwrap();
        parent
            .send(b"x", &[borrow_socket(&ours), borrow(&event.read)])
            .unwrap();
        let (_, handles) = node.recv(10).unwrap().unwrap();
        let mut handles = handles.into_iter();
        let theirs = socket(handles.next().unwrap());
        assert!(handles.next().is_some());
        // the same socket, which works as one
        let address = ours.local_addr().unwrap();
        assert_eq!(theirs.local_addr().unwrap(), address);
        drop(ours);
        let other = UdpSocket::bind("127.0.0.1:0").unwrap();
        other.send_to(b"hello", address).unwrap();
        let mut buffer = [0; 16];
        let (len, from) = theirs.recv_from(&mut buffer).unwrap();
        assert_eq!(
            (&buffer[..len], from),
            (&b"hello"[..], other.local_addr().unwrap())
        );
        // a description that isn't one
        let mut bad = vec![0, 0, 0, 1, 0, 0, 0, 1, KIND_SOCKET];
        bad.extend_from_slice(&[0; PROTOCOL_INFO_LEN]);
        bad.push(0);
        write_all(parent.write.lock().unwrap().as_ref().unwrap(), &bad).unwrap();
        assert!(node.recv(10).is_err());
    }
}

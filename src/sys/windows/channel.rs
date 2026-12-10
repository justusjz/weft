//! The channel between the privileged parent and the node on Windows: two
//! anonymous pipes, the node's ends its standard input and output. A
//! message is a header (its length, and how many handles come with it,
//! each 4 bytes big-endian), the handles' values (8 bytes each), and the
//! message.
//!
//! Handles can't travel through a pipe: the parent duplicates them into
//! the node's process (`DuplicateHandle`, which needs a handle to it, see
//! `set_peer`) and sends their values there. The parent never takes
//! handles from the node: a value from it would name one of the parent's
//! own handles, and closing that would close something else.

use std::{
    io,
    net::UdpSocket,
    os::windows::io::{
        AsHandle, AsRawHandle, AsRawSocket, FromRawHandle, FromRawSocket, IntoRawHandle, RawHandle,
        RawSocket,
    },
    ptr,
    sync::{Mutex, Once},
};

pub use std::os::windows::io::{BorrowedHandle, OwnedHandle};
use windows_sys::Win32::{
    Foundation::{
        DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_BROKEN_PIPE, ERROR_NO_DATA, HANDLE,
    },
    Networking::WinSock::{WSADATA, WSAStartup},
    Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType, ReadFile, WriteFile},
    System::{
        Console::{GetStdHandle, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE},
        Pipes::CreatePipe,
        Threading::GetCurrentProcess,
    },
};
use zeroize::Zeroizing;

/// The most handles a message carries: the TUN device's (three), UDP
/// sockets and the local API's pipe, each far fewer.
pub const MAX_FDS: usize = 64;

/// A received message (wiped when dropped), with its handles.
pub type Received = (Zeroizing<Vec<u8>>, Vec<OwnedHandle>);

/// One end of the channel.
pub struct Channel {
    read: OwnedHandle,
    /// Gone once closed.
    write: Mutex<Option<OwnedHandle>>,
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

/// Duplicate one of our handles, in this process.
fn duplicate(handle: RawHandle) -> io::Result<OwnedHandle> {
    let mut copy = ptr::null_mut();
    // SAFETY: the current process's pseudo-handle, and a handle of ours
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            handle as HANDLE,
            GetCurrentProcess(),
            &mut copy,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new handle that nothing else owns
    Ok(unsafe { OwnedHandle::from_raw_handle(copy) })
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
            read: parent_reads,
            write: Mutex::new(Some(parent_writes)),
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
            read: end.stdin,
            write: Mutex::new(Some(end.stdout)),
            peer: None,
        }
    }

    /// The node's end, from its standard input and output (where the parent
    /// put it). Fails unless they're pipes, i.e. if someone runs the node
    /// mode by hand.
    pub fn from_stdio() -> io::Result<Channel> {
        let std = |which| {
            // SAFETY: no preconditions
            let handle = unsafe { GetStdHandle(which) };
            // SAFETY: GetFileType takes any handle value
            if handle.is_null() || unsafe { GetFileType(handle) } != FILE_TYPE_PIPE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the node mode is only for Weft itself to start",
                ));
            }
            duplicate(handle)
        };
        Ok(Channel {
            read: std(STD_INPUT_HANDLE)?,
            write: Mutex::new(Some(std(STD_OUTPUT_HANDLE)?)),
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
        // SAFETY: the pseudo-handle of the current process
        duplicate(unsafe { GetCurrentProcess() }).unwrap()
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
    pub fn send(&self, message: &[u8], handles: &[BorrowedHandle]) -> io::Result<()> {
        assert!(handles.len() <= MAX_FDS);
        let len = u32::try_from(message.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "message too long"))?;
        let mut header = Vec::with_capacity(8 + 8 * handles.len());
        header.extend_from_slice(&len.to_be_bytes());
        header.extend_from_slice(&(handles.len() as u32).to_be_bytes());
        if !handles.is_empty() {
            let peer = self.peer.as_ref().ok_or_else(|| {
                io::Error::new(io::ErrorKind::Unsupported, "no process to send handles to")
            })?;
            for handle in handles {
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
        let mut values = vec![0u8; 8 * count];
        read_exact(&self.read, &mut values, false)?;
        let handles = values
            .chunks_exact(8)
            .map(|v| {
                let value = u64::from_be_bytes(v.try_into().unwrap()) as usize as RawHandle;
                // SAFETY: the parent duplicated these into our process for
                // us, and nothing else owns them
                unsafe { OwnedHandle::from_raw_handle(value) }
            })
            .collect();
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

fn write_all(handle: &OwnedHandle, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        let mut written = 0u32;
        let chunk = bytes.len().min(u32::MAX as usize) as u32;
        // SAFETY: a pipe's write end, and `chunk` readable bytes
        let ok = unsafe {
            WriteFile(
                handle.as_raw_handle() as HANDLE,
                bytes.as_ptr(),
                chunk,
                &mut written,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        bytes = &bytes[written as usize..];
    }
    Ok(())
}

/// Fill `buf` from the pipe. Returns `false` if it was closed before the
/// first byte and `eof_ok`; closed later is an error.
fn read_exact(handle: &OwnedHandle, buf: &mut [u8], eof_ok: bool) -> io::Result<bool> {
    let mut got = 0;
    while got < buf.len() {
        let mut n = 0u32;
        let want = (buf.len() - got).min(u32::MAX as usize) as u32;
        // SAFETY: a pipe's read end, and `want` writable bytes
        let ok = unsafe {
            ReadFile(
                handle.as_raw_handle() as HANDLE,
                buf[got..].as_mut_ptr(),
                want,
                &mut n,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            let e = io::Error::last_os_error();
            let closed = [ERROR_BROKEN_PIPE, ERROR_NO_DATA]
                .iter()
                .any(|&code| e.raw_os_error() == Some(code as i32));
            if !closed {
                return Err(e);
            }
            n = 0;
        }
        if n == 0 {
            if got == 0 && eof_ok {
                return Ok(false);
            }
            return Err(invalid("the channel closed within a message"));
        }
        got += n as usize;
    }
    Ok(true)
}

/// A socket, as a handle to send.
pub fn borrow_socket(socket: &UdpSocket) -> BorrowedHandle<'_> {
    // SAFETY: a socket is a handle, valid as long as `socket`
    unsafe { BorrowedHandle::borrow_raw(socket.as_raw_socket() as RawHandle) }
}

/// A socket received as a handle.
pub fn socket(handle: OwnedHandle) -> UdpSocket {
    // Winsock must be started before a socket of ours is used; std starts
    // it only when it creates one itself
    static STARTED: Once = Once::new();
    STARTED.call_once(|| {
        // SAFETY: plain data, for which all-zero is valid
        let mut data: WSADATA = unsafe { std::mem::zeroed() };
        // SAFETY: a live value to write to; balanced by the process's end
        unsafe { WSAStartup(0x0202, &mut data) };
    });
    // SAFETY: a socket handle the parent sent, which nothing else owns
    unsafe { UdpSocket::from_raw_socket(handle.into_raw_handle() as RawSocket) }
}

/// Anything with a handle, as one to send.
pub fn borrow<T: AsHandle>(value: &T) -> BorrowedHandle<'_> {
    value.as_handle()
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
        parent.send(b"first", &[file.as_handle()]).unwrap();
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

        // the parent refuses handles from the node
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
}

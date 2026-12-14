//! The local API on Windows: a named pipe that only SYSTEM and
//! Administrators can open (as with `%ProgramData%\Weft`). With UAC, an
//! administrator's programs need to run elevated, like Weft itself.
//!
//! One pipe instance, created with `FILE_FLAG_FIRST_PIPE_INSTANCE` (so no
//! other program can have created the name first, or listen on it while we
//! do), serves one client after another. All I/O is overlapped, to wait for
//! it together with the stop event, and with a timeout.

use std::{
    ffi::OsStr,
    io::{self, Read, Write},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr,
    sync::Arc,
    time::{Duration, Instant},
};

use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING,
        ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, FALSE, GENERIC_READ, GENERIC_WRITE,
        GetLastError, HANDLE, INVALID_HANDLE_VALUE, TRUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
        PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, WriteFile,
    },
    System::{
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
            PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT, WaitNamedPipeW,
        },
        Threading::{INFINITE, ResetEvent, WaitForMultipleObjects},
    },
};

use super::{
    event::{StopEvent, new_event},
    wintun::{wide, with_sddl},
};
use crate::sys::api::{CLIENT_TIMEOUT, TIMEOUT, exchange};

pub const DEFAULT: &str = r"\\.\pipe\weft";

const PREFIX: &str = r"\\.\pipe\";

/// SYSTEM and Administrators: full access; nothing inherited.
const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";

/// The pipe's buffers: requests and responses are small.
const BUFFER: u32 = 4096;

pub struct Listener {
    pipe: OwnedHandle,
    /// The pipe's I/O completion event (manual-reset).
    done: OwnedHandle,
    stop: Arc<StopEvent>,
}

impl std::os::windows::io::AsHandle for Listener {
    fn as_handle(&self) -> std::os::windows::io::BorrowedHandle<'_> {
        std::os::windows::io::AsHandle::as_handle(&self.pipe)
    }
}

#[derive(Clone)]
pub struct Handle(Arc<StopEvent>);

pub struct Connection<'a> {
    listener: &'a Listener,
}

pub struct Client {
    pipe: OwnedHandle,
    done: OwnedHandle,
    deadline: Instant,
}

fn os_error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}

fn is(e: &io::Error, code: u32) -> bool {
    e.raw_os_error() == Some(code as i32)
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "the other side took too long")
}

/// Carry out one overlapped operation on `pipe`, which `start` begins with
/// the `OVERLAPPED` it gets (returning what the function returned), and
/// wait for it to finish: the bytes transferred, or `None` if `stop` was
/// set first. Stopping, a timeout or an error cancel the operation, and
/// wait for that, so the `OVERLAPPED` outlives it.
///
/// # Safety
///
/// `start` may only begin an operation on `pipe` whose buffers stay valid
/// until this returns (borrowed by the caller, not owned by `start`).
unsafe fn overlapped(
    pipe: &OwnedHandle,
    done: &OwnedHandle,
    stop: Option<&StopEvent>,
    timeout: Option<Duration>,
    start: impl FnOnce(*mut OVERLAPPED) -> i32,
) -> io::Result<Option<u32>> {
    let pipe = pipe.as_raw_handle() as HANDLE;
    let done = done.as_raw_handle() as HANDLE;
    let mut overlapped = OVERLAPPED {
        hEvent: done,
        ..Default::default()
    };
    // the system may write to it until the operation is over: from here on
    // only through this pointer, never a reference
    let overlapped = &raw mut overlapped;
    // SAFETY: a live event object
    unsafe { ResetEvent(done) };
    if start(overlapped) == FALSE {
        // SAFETY: no preconditions
        let error = unsafe { GetLastError() };
        if error != ERROR_IO_PENDING {
            return Err(os_error(error));
        }
        let mut handles = vec![done];
        if let Some(stop) = stop {
            handles.push(stop.as_raw_handle() as HANDLE);
        }
        let ms = timeout.map_or(INFINITE, |t| {
            u32::try_from(t.as_millis()).unwrap_or(INFINITE - 1)
        });
        // SAFETY: live event objects
        let woken =
            unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), FALSE, ms) };
        if woken != WAIT_OBJECT_0 {
            let error = io::Error::last_os_error();
            // SAFETY: our pending operation; waiting for its end keeps
            // `overlapped` and the buffers alive until then
            unsafe {
                CancelIoEx(pipe, overlapped);
                let mut ignored = 0;
                GetOverlappedResult(pipe, overlapped, &mut ignored, TRUE);
            }
            return match woken {
                WAIT_TIMEOUT => Err(timed_out()),
                w if w == WAIT_OBJECT_0 + 1 => Ok(None),
                _ => Err(error),
            };
        }
    }
    let mut transferred = 0;
    // SAFETY: the operation has finished
    if unsafe { GetOverlappedResult(pipe, overlapped, &mut transferred, FALSE) } == FALSE {
        return Err(io::Error::last_os_error());
    }
    Ok(Some(transferred))
}

/// What's left until `deadline`, or a timeout error.
fn left(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(timed_out());
    }
    Ok(left)
}

fn read(
    pipe: &OwnedHandle,
    done: &OwnedHandle,
    stop: Option<&StopEvent>,
    deadline: Instant,
    buf: &mut [u8],
) -> io::Result<Option<u32>> {
    let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
    let raw = pipe.as_raw_handle() as HANDLE;
    let data = buf.as_mut_ptr();
    let timeout = left(deadline)?;
    // SAFETY: `buf`, borrowed for this call, outlives the operation
    unsafe {
        overlapped(pipe, done, stop, Some(timeout), |o| {
            ReadFile(raw, data, len, ptr::null_mut(), o)
        })
    }
}

fn write(
    pipe: &OwnedHandle,
    done: &OwnedHandle,
    stop: Option<&StopEvent>,
    deadline: Instant,
    buf: &[u8],
) -> io::Result<Option<u32>> {
    let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
    let raw = pipe.as_raw_handle() as HANDLE;
    let data = buf.as_ptr();
    let timeout = left(deadline)?;
    // SAFETY: `buf`, borrowed for this call, outlives the operation
    unsafe {
        overlapped(pipe, done, stop, Some(timeout), |o| {
            WriteFile(raw, data, len, ptr::null_mut(), o)
        })
    }
}

fn stopping() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "stopping")
}

impl Listener {
    pub fn bind(name: &str) -> io::Result<Listener> {
        if !name.starts_with(PREFIX) || name.len() == PREFIX.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("local_api must be a pipe name like {DEFAULT}, not {name}"),
            ));
        }
        let wide_name = wide(OsStr::new(name));
        let pipe = with_sddl(PIPE_SDDL, |attributes| {
            // SAFETY: a zero-terminated name, and live attributes
            unsafe {
                CreateNamedPipeW(
                    wide_name.as_ptr(),
                    PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    BUFFER,
                    BUFFER,
                    0,
                    attributes,
                )
            }
        })?;
        if pipe == INVALID_HANDLE_VALUE {
            let e = io::Error::last_os_error();
            if is(&e, ERROR_ACCESS_DENIED) || is(&e, ERROR_PIPE_BUSY) {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!(
                        "another node (or program) uses the pipe {name} already: give each node \
                         its own local_api"
                    ),
                ));
            }
            return Err(io::Error::new(e.kind(), format!("{name}: {e}")));
        }
        Ok(Listener {
            // SAFETY: a new handle that nothing else owns
            pipe: unsafe { OwnedHandle::from_raw_handle(pipe) },
            done: new_event(true)?,
            stop: Arc::new(StopEvent::new()?),
        })
    }

    /// The pipe instance the privileged parent created and handed over
    /// (see `node::privsep`).
    pub fn from_handle(pipe: OwnedHandle) -> io::Result<Listener> {
        Ok(Listener {
            pipe,
            done: new_event(true)?,
            stop: Arc::new(StopEvent::new()?),
        })
    }

    pub fn handle(&self) -> Handle {
        Handle(self.stop.clone())
    }

    pub fn accept(&self) -> io::Result<Option<Connection<'_>>> {
        let pipe = self.pipe.as_raw_handle() as HANDLE;
        loop {
            // SAFETY: our pipe, and no buffers
            let connected = unsafe {
                overlapped(&self.pipe, &self.done, Some(&self.stop), None, |o| {
                    ConnectNamedPipe(pipe, o)
                })
            };
            return match connected {
                Ok(None) => Ok(None),
                Ok(Some(_)) => Ok(Some(Connection { listener: self })),
                // connected before we waited
                Err(e) if is(&e, ERROR_PIPE_CONNECTED) => Ok(Some(Connection { listener: self })),
                // and already gone again
                Err(e) if is(&e, ERROR_NO_DATA) => {
                    // SAFETY: our pipe
                    unsafe { DisconnectNamedPipe(pipe) };
                    continue;
                }
                Err(e) => Err(e),
            };
        }
    }
}

impl Handle {
    pub fn close(&self) {
        self.0.set();
    }
}

impl Connection<'_> {
    fn read(&mut self, deadline: Instant, buf: &mut [u8]) -> io::Result<usize> {
        let l = self.listener;
        match read(&l.pipe, &l.done, Some(&l.stop), deadline, buf) {
            Ok(Some(n)) => Ok(n as usize),
            Ok(None) => Err(stopping()),
            Err(e) if is(&e, ERROR_BROKEN_PIPE) => Ok(0),
            Err(e) => Err(e),
        }
    }

    pub fn read_line(&mut self, max: usize) -> io::Result<Vec<u8>> {
        let deadline = Instant::now() + TIMEOUT;
        let mut line = Vec::new();
        let mut buf = [0; 1024];
        loop {
            let n = self.read(deadline, &mut buf)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the client left before the end of its request",
                ));
            }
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
    }

    pub fn finish(mut self, response: &[u8]) -> io::Result<()> {
        let deadline = Instant::now() + TIMEOUT;
        let message = [response, b"\n"].concat();
        let mut rest = &message[..];
        let l = self.listener;
        while !rest.is_empty() {
            match write(&l.pipe, &l.done, Some(&l.stop), deadline, rest)? {
                Some(n) => rest = &rest[n as usize..],
                None => return Err(stopping()),
            }
        }
        // disconnecting discards what the client hasn't read yet: wait for
        // it to close its end, after reading the response
        let mut buf = [0; 64];
        while self.read(deadline, &mut buf)? > 0 {}
        Ok(())
    }
}

impl Drop for Connection<'_> {
    fn drop(&mut self) {
        // SAFETY: our pipe, with no operation pending
        unsafe { DisconnectNamedPipe(self.listener.pipe.as_raw_handle() as HANDLE) };
    }
}

impl Client {
    pub fn connect(name: &str) -> io::Result<Client> {
        let deadline = Instant::now() + CLIENT_TIMEOUT;
        let wide_name = wide(OsStr::new(name));
        loop {
            // SAFETY: a zero-terminated name. Identification only: a pipe
            // that isn't Weft's can't act as us
            let pipe = unsafe {
                CreateFileW(
                    wide_name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    ptr::null_mut(),
                )
            };
            if pipe != INVALID_HANDLE_VALUE {
                return Ok(Client {
                    // SAFETY: a new handle that nothing else owns
                    pipe: unsafe { OwnedHandle::from_raw_handle(pipe) },
                    done: new_event(true)?,
                    deadline,
                });
            }
            let e = io::Error::last_os_error();
            // the node is busy with another client
            if is(&e, ERROR_PIPE_BUSY) {
                let ms = u32::try_from(left(deadline)?.as_millis()).unwrap_or(INFINITE - 1);
                // SAFETY: a zero-terminated name
                unsafe { WaitNamedPipeW(wide_name.as_ptr(), ms) };
                continue;
            }
            let hint = if is(&e, ERROR_FILE_NOT_FOUND) {
                ": is the node running, with this local_api?"
            } else if is(&e, ERROR_ACCESS_DENIED) {
                ": only Administrators (elevated) may use the local API"
            } else {
                ""
            };
            return Err(io::Error::new(e.kind(), format!("{name}: {e}{hint}")));
        }
    }

    pub fn request(self, line: &[u8]) -> io::Result<Vec<u8>> {
        exchange(self, line)
    }
}

impl Read for Client {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match read(&self.pipe, &self.done, None, self.deadline, buf) {
            Ok(n) => Ok(n.unwrap_or(0) as usize),
            Err(e) if is(&e, ERROR_BROKEN_PIPE) => Ok(0),
            Err(e) => Err(e),
        }
    }
}

impl Write for Client {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(write(&self.pipe, &self.done, None, self.deadline, buf)?.unwrap_or(0) as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

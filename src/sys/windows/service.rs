//! The service's named pipe on Windows: every user logged in interactively
//! may open it, and each client gets an instance of its own (made after the
//! one before has a client). Who the client is comes from its token, which
//! the pipe lends us (as identification only, which the app allows).

#![allow(unsafe_code)]

use std::{
    ffi::OsStr,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    ptr,
    sync::Mutex,
    time::{Duration, Instant},
};

use windows_sys::Win32::{
    Foundation::{
        ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_NO_DATA, ERROR_PIPE_BUSY,
        ERROR_PIPE_CONNECTED, FALSE, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree, TRUE,
    },
    Security::{
        Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW},
        CheckTokenMembership, CreateWellKnownSid, GetTokenInformation, LookupAccountNameW,
        LookupAccountSidW, PSID, RevertToSelf, SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_USER,
        TokenUser, WinBuiltinAdministratorsSid, WinInteractiveSid,
    },
    Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
        SECURITY_IDENTIFICATION,
    },
    System::{
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, ImpersonateNamedPipeClient,
            PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
            PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, WaitNamedPipeW,
        },
        Threading::{GetCurrentThread, OpenThreadToken},
    },
};

use super::{
    api::{overlapped, read, write},
    event::Event,
    wintun::{owned_by_us, wide, with_sddl},
};
use crate::sys::service::User;

pub const DEFAULT: &str = r"\\.\pipe\weft-service";

/// What clients open the pipe with: reading and writing (and reading its
/// owner), but not making instances of it (FILE_CREATE_PIPE_INSTANCE,
/// 0x4), with which they could answer other clients.
const CLIENT_ACCESS: u32 = 0x0012_019b;

/// SYSTEM and Administrators: everything. Users logged in interactively:
/// `CLIENT_ACCESS`.
const SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;IU)";

const BUFFER: u32 = 65536;

pub struct Listener {
    name: Vec<u16>,
    /// The instance the next client connects to.
    next: Mutex<OwnedHandle>,
}

pub struct Stream {
    pipe: OwnedHandle,
    done: Event,
    timeout: Mutex<Duration>,
    /// The service's end: disconnects when dropped.
    ours: bool,
}

fn is(e: &io::Error, code: u32) -> bool {
    e.raw_os_error() == Some(code as i32)
}

fn instance(name: &[u16], first: bool) -> io::Result<OwnedHandle> {
    let first = if first {
        FILE_FLAG_FIRST_PIPE_INSTANCE
    } else {
        0
    };
    let pipe = with_sddl(SDDL, |attributes| {
        // SAFETY: a zero-terminated name, and live attributes
        unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | first,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                BUFFER,
                BUFFER,
                0,
                attributes,
            )
        }
    })?;
    if pipe == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new handle that nothing else owns
    Ok(unsafe { OwnedHandle::from_raw_handle(pipe) })
}

impl Listener {
    pub fn bind(name: &str) -> io::Result<Listener> {
        let wide_name = wide(OsStr::new(name));
        let next = instance(&wide_name, true).map_err(|e| {
            io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("{name}: {e}: is the service running already?"),
            )
        })?;
        Ok(Listener {
            name: wide_name,
            next: Mutex::new(next),
        })
    }

    pub fn accept(&self) -> io::Result<(Stream, Option<User>)> {
        let mut next = self.next.lock().unwrap_or_else(|e| e.into_inner());
        let done = Event::new(true)?;
        let raw = next.as_raw_handle() as HANDLE;
        // SAFETY: our pipe, and no buffers
        let connected =
            unsafe { overlapped(&next, &done, None, None, |o| ConnectNamedPipe(raw, o)) };
        match connected {
            Ok(_) => {}
            // connected before we waited
            Err(e) if is(&e, ERROR_PIPE_CONNECTED) => {}
            Err(e) => {
                // e.g. already gone again (ERROR_NO_DATA)
                // SAFETY: our pipe
                unsafe { DisconnectNamedPipe(raw) };
                return Err(if is(&e, ERROR_NO_DATA) {
                    io::Error::new(io::ErrorKind::ConnectionAborted, "the client left")
                } else {
                    e
                });
            }
        }
        let fresh = instance(&self.name, false)?;
        let stream = Stream {
            pipe: std::mem::replace(&mut next, fresh),
            done,
            timeout: Mutex::new(Duration::from_secs(5)),
            ours: true,
        };
        // a client can only be impersonated once we've read what it sent
        Ok((stream, None))
    }
}

/// Who the client is, after a read: this thread takes on its identity for a moment.
fn client(stream: &Stream) -> io::Result<User> {
    // SAFETY: our connected pipe
    if unsafe { ImpersonateNamedPipeClient(stream.pipe.as_raw_handle() as HANDLE) } == FALSE {
        return Err(io::Error::last_os_error());
    }
    let mut token = ptr::null_mut();
    // SAFETY: a live out pointer; as ourselves (TRUE), since the client may
    // not open its own token
    let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &mut token) };
    let error = io::Error::last_os_error();
    // SAFETY: no arguments
    if unsafe { RevertToSelf() } == FALSE {
        // going on as someone else isn't safe
        std::process::abort();
    }
    if opened == FALSE {
        return Err(error);
    }
    // SAFETY: a new handle that nothing else owns
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    Ok(User {
        id: sid(&token)?,
        // not of an administrator's program that isn't elevated: there, the
        // group only denies
        admin: member(&token, WinBuiltinAdministratorsSid)?,
        present: member(&token, WinInteractiveSid)?,
        pid: None,
    })
}

fn member(token: &OwnedHandle, group: i32) -> io::Result<bool> {
    let mut sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut size = SECURITY_MAX_SID_SIZE;
    let mut result = FALSE;
    // SAFETY: a buffer of `size` bytes, enough for any SID; a live token and
    // out pointer
    if unsafe {
        CreateWellKnownSid(group, ptr::null_mut(), sid.as_mut_ptr().cast(), &mut size) == FALSE
            || CheckTokenMembership(
                token.as_raw_handle() as HANDLE,
                sid.as_mut_ptr().cast(),
                &mut result,
            ) == FALSE
    } {
        return Err(io::Error::last_os_error());
    }
    Ok(result != FALSE)
}

/// The SID of the token's user, as text.
fn sid(token: &OwnedHandle) -> io::Result<String> {
    // aligned for TOKEN_USER; a SID has at most 68 bytes
    let mut buffer = [0u64; 32];
    let mut size = 0;
    // SAFETY: a live token, and a buffer of the size given
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle() as HANDLE,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut size,
        )
    } == FALSE
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: filled in as a TOKEN_USER above, and aligned for one; its SID
    // points into the live buffer
    sid_text(unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid })
}

/// `sid` must point to a live SID.
fn sid_text(sid: PSID) -> io::Result<String> {
    let mut text = ptr::null_mut();
    // SAFETY: a live SID (see above) and out pointer
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == FALSE {
        return Err(io::Error::last_os_error());
    }
    let mut length = 0;
    // SAFETY: a zero-terminated string from the system, freed below
    let result = unsafe {
        while *text.add(length) != 0 {
            length += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(text, length))
    };
    // SAFETY: allocated by the system above, not used anymore
    unsafe { LocalFree(text as HLOCAL) };
    Ok(result)
}

pub fn connect(name: &str) -> io::Result<Stream> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let wide_name = wide(OsStr::new(name));
    loop {
        // identification only: a pipe that isn't Weft's can't act as us
        let opened: io::Result<File> = OpenOptions::new()
            .access_mode(CLIENT_ACCESS)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(name);
        match opened {
            Ok(pipe) if !owned_by_us(&pipe)? => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{name}: not Weft's service: another program has taken its name"),
                ));
            }
            Ok(pipe) => {
                return Ok(Stream {
                    pipe: pipe.into(),
                    done: Event::new(true)?,
                    timeout: Mutex::new(Duration::from_secs(5)),
                    ours: false,
                });
            }
            Err(e) if is(&e, ERROR_PIPE_BUSY) && Instant::now() < deadline => {
                // SAFETY: a zero-terminated name
                unsafe { WaitNamedPipeW(wide_name.as_ptr(), 1000) };
            }
            Err(e) if is(&e, ERROR_FILE_NOT_FOUND) => {
                return Err(io::Error::new(io::ErrorKind::NotFound, e));
            }
            Err(e) => return Err(e),
        }
    }
}

impl Stream {
    pub fn user(&self) -> io::Result<User> {
        client(self)
    }

    /// How long a read or write may take.
    pub fn set_timeout(&self, timeout: Duration) -> io::Result<()> {
        *self.timeout.lock().unwrap_or_else(|e| e.into_inner()) = timeout;
        Ok(())
    }

    fn deadline(&self) -> Instant {
        Instant::now() + *self.timeout.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match read(&self.pipe, &self.done, None, self.deadline(), buf) {
            Ok(n) => Ok(n.unwrap_or(0) as usize),
            Err(e) if is(&e, ERROR_BROKEN_PIPE) => Ok(0),
            Err(e) => Err(e),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(write(&self.pipe, &self.done, None, self.deadline(), buf)?.unwrap_or(0) as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        if self.ours {
            // disconnecting discards what the client hasn't read yet: wait
            // for it to close its end, for a moment
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut buf = [0; 64];
            while read(&self.pipe, &self.done, None, deadline, &mut buf)
                .is_ok_and(|n| n.is_some_and(|n| n > 0))
            {}
            // SAFETY: our pipe, with no operation pending
            unsafe { DisconnectNamedPipe(self.pipe.as_raw_handle() as HANDLE) };
        }
    }
}

/// The SID of the user called `name` (or with this SID).
pub fn user_id(name: &str) -> io::Result<String> {
    if name.starts_with("S-1-") {
        return match user_name(name) {
            Some(_) => Ok(name.to_owned()),
            None => Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("there's no user {name}"),
            )),
        };
    }
    let wide_name = wide(OsStr::new(name));
    // aligned for a SID
    let mut sid = [0u32; SECURITY_MAX_SID_SIZE as usize / 4];
    let mut size = size_of_val(&sid) as u32;
    let mut domain = [0u16; 256];
    let mut domain_size = domain.len() as u32;
    let mut kind = 0;
    // SAFETY: a zero-terminated name, and live buffers of the sizes given
    if unsafe {
        LookupAccountNameW(
            ptr::null(),
            wide_name.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut size,
            domain.as_mut_ptr(),
            &mut domain_size,
            &mut kind,
        )
    } == FALSE
    {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(e.kind(), format!("user {name:?}: {e}")));
    }
    sid_text(sid.as_mut_ptr().cast())
}

pub fn user_name(id: &str) -> Option<String> {
    let text = wide(OsStr::new(id));
    let mut sid = ptr::null_mut();
    // SAFETY: a zero-terminated string and a live out pointer
    if unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut sid) } == FALSE {
        return None;
    }
    let mut name = [0u16; 257];
    let mut name_size = name.len() as u32;
    let mut domain = [0u16; 256];
    let mut domain_size = domain.len() as u32;
    let mut kind = 0;
    // SAFETY: a live SID, and live buffers of the sizes given
    let found = unsafe {
        LookupAccountSidW(
            ptr::null(),
            sid,
            name.as_mut_ptr(),
            &mut name_size,
            domain.as_mut_ptr(),
            &mut domain_size,
            &mut kind,
        )
    } != FALSE;
    // SAFETY: allocated by the system above, not used anymore
    unsafe { LocalFree(sid as HLOCAL) };
    found.then(|| String::from_utf16_lossy(&name[..name_size as usize]))
}

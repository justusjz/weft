//! One window and one icon per user: another start tells the running one,
//! over a local socket that only this user can use, and ends.
//!
//! On Windows, that's a named pipe, and names of pipes are everyone's to
//! take when nobody listens on them: ours is random, in a file of the
//! user's, only the user may open the pipe, and a start only tells a pipe
//! that is this user's. What it tells may be an invite.

use std::{
    io::{self, BufRead, BufReader, Read, Write},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

#[cfg(unix)]
use interprocess::local_socket::Name;
#[cfg(any(unix, test))]
use interprocess::local_socket::Stream;
use interprocess::local_socket::{Listener, ListenerOptions, prelude::*};

#[derive(Clone, Copy)]
pub enum Role {
    Window,
    Tray,
}

pub enum Claim {
    /// This is the one: messages of later starts come in here.
    First(Listener),
    /// There's one, and it got the message.
    Told,
}

fn file(role: Role) -> io::Result<PathBuf> {
    let name = match role {
        Role::Window => "weft-window",
        Role::Tray => "weft-tray",
    };
    // each user's own; elsewhere TMPDIR may be everyone's
    let private = match () {
        _ if cfg!(windows) => "LOCALAPPDATA",
        _ if cfg!(target_os = "macos") => "TMPDIR",
        _ => "XDG_RUNTIME_DIR",
    };
    let private = std::env::var_os(private).map(PathBuf::from);
    let dir = match private.filter(|dir| dir.is_absolute() && dir.is_dir()) {
        Some(dir) => dir,
        None => {
            let home = std::env::home_dir().ok_or_else(|| io::Error::other("no home directory"))?;
            let dir = home.join(".cache");
            std::fs::create_dir_all(&dir)?;
            dir
        }
    };
    Ok(dir.join(name))
}

#[cfg(unix)]
fn socket(role: Role, _new: bool) -> io::Result<Name<'static>> {
    use interprocess::local_socket::GenericFilePath;
    file(role)?.to_fs_name::<GenericFilePath>()
}

#[cfg(unix)]
fn running(role: Role) -> io::Result<Stream> {
    socket(role, false).and_then(Stream::connect)
}

#[cfg(unix)]
fn options(role: Role) -> io::Result<ListenerOptions<'static>> {
    Ok(ListenerOptions::new().name(socket(role, true)?))
}

/// The name of the pipe this process listens on.
#[cfg(windows)]
static OURS: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// The pipe of the one that runs, if it is one of this user's: after its
/// end, anyone may have made a pipe with the name it left in the file.
#[cfg(windows)]
fn running(role: Role) -> io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
    const ERROR_PIPE_BUSY: i32 = 231;
    let name = std::fs::read_to_string(file(role)?)?;
    let path = format!(r"\\.\pipe\{name}");
    let mut tries = 0;
    let pipe = loop {
        let mut options = std::fs::OpenOptions::new();
        // whoever listens can't act as this user
        options
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_IDENTIFICATION);
        match options.open(&path) {
            // it's with another start right now
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && tries < 40 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            opened => break opened?,
        }
    };
    if !weft::desktop::owned_like_ours(&pipe)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "another user has taken the pipe's name",
        ));
    }
    Ok(pipe)
}

/// A pipe with a new name, which only its owner may open: this user.
#[cfg(windows)]
fn options(role: Role) -> io::Result<ListenerOptions<'static>> {
    use interprocess::{
        local_socket::GenericNamespaced,
        os::windows::{local_socket::ListenerOptionsExt, security_descriptor::SecurityDescriptor},
    };
    use std::hash::{BuildHasher, RandomState};
    let random = || RandomState::new().hash_one(std::process::id());
    let name = format!("weft-{:016x}{:016x}", random(), random());
    // OW: the owner's rights
    let only_owner =
        widestring::U16CString::from_str("D:P(A;;GA;;;OW)").map_err(io::Error::other)?;
    let options = ListenerOptions::new()
        .name(name.clone().to_ns_name::<GenericNamespaced>()?)
        .security_descriptor(SecurityDescriptor::deserialize(&only_owner)?);
    std::fs::write(file(role)?, &name)?;
    let _ = OURS.set(name);
    Ok(options)
}

/// At the end: the name isn't ours anymore. Unless another start has
/// written its own meanwhile.
pub fn release(role: Role) {
    #[cfg(windows)]
    if let (Ok(file), Some(ours)) = (file(role), OURS.get())
        && std::fs::read_to_string(&file).is_ok_and(|name| name == *ours)
    {
        let _ = std::fs::remove_file(file);
    }
    #[cfg(unix)]
    let _ = role;
}

/// Be the only one in this role, or tell the one there is.
pub fn claim(role: Role, message: &str) -> io::Result<Claim> {
    if let Ok(mut stream) = running(role) {
        stream.write_all(message.replace('\n', " ").as_bytes())?;
        stream.write_all(b"\n")?;
        // it has read it
        let _ = stream.read(&mut [0]);
        return Ok(Claim::Told);
    }
    // left by one that crashed
    #[cfg(unix)]
    let _ = std::fs::remove_file(file(role)?);
    Ok(Claim::First(options(role)?.create_sync()?))
}

/// Pass the messages on, on a thread of its own. Each start has another
/// one: one that says nothing doesn't keep the next ones waiting.
pub fn listen(listener: Listener, told: impl FnMut(String) + Send + 'static) {
    let told = Arc::new(Mutex::new(told));
    let _ = std::thread::Builder::new()
        .name("instance".into())
        .spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else {
                    std::thread::sleep(Duration::from_secs(1));
                    continue;
                };
                let told = told.clone();
                let one = std::thread::Builder::new().name("instance".into());
                let _ = one.spawn(move || {
                    let mut line = String::new();
                    let read = BufReader::new((&stream).take(16 << 10)).read_line(&mut line);
                    if read.is_ok() {
                        let _ = (&stream).write_all(b"\n");
                        let mut told = told.lock().unwrap_or_else(|e| e.into_inner());
                        told(line.trim().to_owned());
                    }
                });
            }
        });
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;

    /// A start that connects and says nothing is in nobody's way.
    #[test]
    fn a_silent_start_keeps_nobody_waiting() {
        let name = format!("weft-test-{}", std::process::id());
        #[cfg(unix)]
        let name = {
            use interprocess::local_socket::GenericFilePath;
            let path = std::env::temp_dir().join(name);
            let _ = std::fs::remove_file(&path);
            path.to_fs_name::<GenericFilePath>().unwrap().into_owned()
        };
        #[cfg(windows)]
        let name = {
            use interprocess::local_socket::GenericNamespaced;
            name.to_ns_name::<GenericNamespaced>().unwrap()
        };
        let listener = ListenerOptions::new()
            .name(name.clone())
            .create_sync()
            .unwrap();
        let (tell, told) = mpsc::channel();
        listen(listener, move |message| tell.send(message).unwrap());
        let _silent = Stream::connect(name.clone()).unwrap();
        let mut stream = Stream::connect(name).unwrap();
        stream.write_all(b"weft://enroll?x\n").unwrap();
        let told = told.recv_timeout(Duration::from_secs(10));
        assert_eq!(told.as_deref(), Ok("weft://enroll?x"));
    }
}

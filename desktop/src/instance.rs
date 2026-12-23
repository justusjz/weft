//! One window and one icon per user: another start tells the running one,
//! over a local socket that only this user can use, and ends.

use std::{
    io::{self, BufRead, BufReader, Read, Write},
    path::PathBuf,
    time::Duration,
};

use interprocess::local_socket::{Listener, ListenerOptions, Name, Stream, prelude::*};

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

/// Names of pipes are everyone's to take: ours is random, and written into
/// a file of the user's.
#[cfg(windows)]
fn socket(role: Role, new: bool) -> io::Result<Name<'static>> {
    use interprocess::local_socket::GenericNamespaced;
    use std::hash::{BuildHasher, RandomState};
    let file = file(role)?;
    let name = match new {
        false => std::fs::read_to_string(&file)?,
        true => {
            let random = || RandomState::new().hash_one(std::process::id());
            let name = format!("weft-{:016x}{:016x}", random(), random());
            std::fs::write(&file, &name)?;
            name
        }
    };
    name.to_ns_name::<GenericNamespaced>()
}

/// Be the only one in this role, or tell the one there is.
pub fn claim(role: Role, message: &str) -> io::Result<Claim> {
    if let Ok(mut stream) = socket(role, false).and_then(Stream::connect) {
        stream.write_all(message.replace('\n', " ").as_bytes())?;
        stream.write_all(b"\n")?;
        // it has read it
        let _ = stream.read(&mut [0]);
        return Ok(Claim::Told);
    }
    // left by one that crashed
    #[cfg(unix)]
    let _ = std::fs::remove_file(file(role)?);
    let options = ListenerOptions::new().name(socket(role, true)?);
    Ok(Claim::First(options.create_sync()?))
}

/// Pass the messages on, on a thread of its own.
pub fn listen(listener: Listener, mut told: impl FnMut(String) + Send + 'static) {
    let _ = std::thread::Builder::new()
        .name("instance".into())
        .spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else {
                    std::thread::sleep(Duration::from_secs(1));
                    continue;
                };
                let mut line = String::new();
                let read = BufReader::new((&stream).take(16 << 10)).read_line(&mut line);
                if read.is_ok() {
                    let _ = (&stream).write_all(b"\n");
                    told(line.trim().to_owned());
                }
            }
        });
}

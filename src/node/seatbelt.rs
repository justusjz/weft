//! The sandbox the node enters on macOS (see `privsep`), once it has its
//! utun device and sockets from the privileged parent, before it starts
//! any thread: it stops being root (it becomes `nobody`), and enters a
//! Seatbelt profile (`sandbox_init`, the mechanism behind macOS's app
//! sandbox, which Chrome and Firefox use for their processes too) that
//! allows only what the node does while running: sending and receiving on
//! sockets, and the few things the C library needs. No files, no programs.
//!
//! Seatbelt checks access when something is opened, so the descriptors the
//! node already has (the utun device, the sockets, the channel to the
//! parent, standard error) keep working.
//!
//! `sandbox_init` has been deprecated since macOS 10.8, with no replacement
//! for a process that sandboxes itself (App Sandbox is the same mechanism,
//! but set up by the system for a signed app from its start, which doesn't
//! fit a node started by its own parent). Should a future macOS drop it,
//! the call fails and so does the node's start: it never runs without its
//! sandbox (`sandbox = false` is the way out). A macOS app would use a
//! Network Extension instead.

#![allow(unsafe_code)]

use std::{
    ffi::{CStr, CString, c_char, c_int},
    io, ptr,
};

use nix::unistd::{Gid, Uid, User, setgid, setuid};

/// The profile, in Seatbelt's profile language (SBPL): deny everything
/// but what's listed.
const PROFILE: &str = r#"
(version 1)
(deny default)
; datagrams to and from peers and DNS servers, on the sockets the node
; has (the parent's, and the DNS client's from before the sandbox), and
; the TCP connections it opens (to WebSocket URLs, the enrollment server
; and DNS servers): IP only, so that no Unix socket of another program (a
; local daemon's) can be reached
(allow network-outbound (remote ip "*:*"))
(allow network-inbound (local ip "*:*"))
; the C library and Rust's standard library read a few (e.g. the CPU
; count), and randomness may come from a device
(allow sysctl-read)
(allow file-read-data (literal "/dev/urandom") (literal "/dev/random"))
(allow file-read-metadata (literal "/dev/urandom") (literal "/dev/random"))
; signals only to itself
(allow signal (target self))
"#;

unsafe extern "C" {
    /// `sandbox.h` (deprecated, but what Chrome, Firefox and OpenSSH use):
    /// with `flags` 0, `profile` is a profile in SBPL.
    fn sandbox_init(profile: *const c_char, flags: u64, errorbuf: *mut *mut c_char) -> c_int;
    fn sandbox_free_error(errorbuf: *mut c_char);
}

fn error(what: &str, e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!(
        "can't enter the sandbox ({what}: {e}). Only to debug, set sandbox = false"
    ))
}

/// Enter the sandbox: become `nobody` (if root), then the Seatbelt
/// profile.
pub fn enter() -> io::Result<()> {
    if Uid::effective().is_root() {
        drop_root()?;
    }
    seatbelt()
}

/// Become `nobody`, for good: no supplementary groups, and the real, the
/// effective and the saved IDs all changed (`setuid` as root does that).
fn drop_root() -> io::Result<()> {
    let (uid, gid) = match User::from_name("nobody") {
        Ok(Some(user)) => (user.uid, user.gid),
        // nobody and nogroup, as macOS has them
        _ => (Uid::from_raw(u32::MAX - 1), Gid::from_raw(u32::MAX - 1)),
    };
    // nix has no setgroups for Apple's systems
    // SAFETY: one group ID, from a live value
    if unsafe { libc::setgroups(1, &gid.as_raw()) } != 0 {
        return Err(error("setgroups", io::Error::last_os_error()));
    }
    setgid(gid).map_err(|e| error("setgid", e))?;
    setuid(uid).map_err(|e| error("setuid", e))?;
    // and no way back
    if setuid(Uid::from_raw(0)).is_ok() {
        return Err(error("setuid", "still able to become root"));
    }
    Ok(())
}

fn seatbelt() -> io::Result<()> {
    let profile = CString::new(PROFILE).expect("no NUL in the profile");
    let mut errorbuf: *mut c_char = ptr::null_mut();
    // SAFETY: a NUL-terminated profile, and a live value for the error
    let result = unsafe { sandbox_init(profile.as_ptr(), 0, &mut errorbuf) };
    if result != 0 {
        let message = if errorbuf.is_null() {
            "unknown error".to_string()
        } else {
            // SAFETY: sandbox_init set a NUL-terminated message, ours to
            // free once
            unsafe {
                let message = CStr::from_ptr(errorbuf).to_string_lossy().into_owned();
                sandbox_free_error(errorbuf);
                message
            }
        };
        return Err(error("Seatbelt", message));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        io::{Read, Write},
        net::{TcpListener, TcpStream, UdpSocket},
        os::unix::{
            net::{UnixListener, UnixStream},
            process::ExitStatusExt,
        },
        process::Command,
    };

    use super::*;

    const CHILD: &str = "WEFT_SEATBELT_TEST";

    /// Runs in a child process (the sandbox applies to the whole process):
    /// enters the profile, then checks what it allows and forbids.
    #[test]
    fn seatbelt_child() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        // a socket from before, as the node has from the parent
        let before = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        // the channel to the parent, and a TCP connection, both from before
        let (mut channel, mut parent) = UnixStream::pair().unwrap();
        let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut tcp = TcpStream::connect(tcp_listener.local_addr().unwrap()).unwrap();
        let (mut tcp_peer, _) = tcp_listener.accept().unwrap();
        // another program's Unix socket
        let path = std::env::temp_dir().join(format!("weft-seatbelt-{}.sock", std::process::id()));
        let _ = fs::remove_file(&path);
        let daemon = UnixListener::bind(&path).unwrap();
        assert!(fs::read_to_string("/etc/hosts").is_ok());
        seatbelt().unwrap();
        // the channel and the connection still work, both ways
        channel.write_all(b"up").unwrap();
        parent.read_exact(&mut [0u8; 2]).unwrap();
        parent.write_all(b"down").unwrap();
        channel.read_exact(&mut [0u8; 4]).unwrap();
        tcp.write_all(b"ws").unwrap();
        tcp_peer.read_exact(&mut [0u8; 2]).unwrap();
        tcp_peer.write_all(b"sw").unwrap();
        tcp.read_exact(&mut [0u8; 2]).unwrap();
        // and a new connection, opened inside
        let timeout = std::time::Duration::from_secs(5);
        let mut opened =
            TcpStream::connect_timeout(&tcp_listener.local_addr().unwrap(), timeout).unwrap();
        opened.set_nodelay(true).unwrap();
        opened.set_read_timeout(Some(timeout)).unwrap();
        let (mut accepted, _) = tcp_listener.accept().unwrap();
        opened.write_all(b"new").unwrap();
        accepted.read_exact(&mut [0u8; 3]).unwrap();
        accepted.write_all(b"wen").unwrap();
        opened.read_exact(&mut [0u8; 3]).unwrap();
        // but no other program's Unix socket
        assert!(
            UnixStream::connect(&path).is_err(),
            "connected to a Unix socket"
        );
        drop(daemon);
        // datagrams on it, both ways
        before.send_to(b"out", peer.local_addr().unwrap()).unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(peer.recv(&mut buf).unwrap(), 3);
        peer.send_to(b"in", before.local_addr().unwrap()).unwrap();
        assert_eq!(before.recv(&mut buf).unwrap(), 2);
        // randomness, threads, the CPU count
        let mut random = [0u8; 16];
        aws_lc_rs::rand::fill(&mut random).unwrap();
        std::thread::spawn(|| ()).join().unwrap();
        assert!(std::thread::available_parallelism().is_ok());
        // no files, no programs
        assert!(fs::read_to_string("/etc/hosts").is_err());
        assert!(fs::write(std::env::temp_dir().join("weft-seatbelt"), "no").is_err());
        assert!(Command::new("/bin/echo").output().is_err());
        eprintln!("checks passed");
        std::process::exit(0);
    }

    #[test]
    fn seatbelt_allows_sockets_and_forbids_files() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "node::seatbelt::tests::seatbelt_child",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("checks passed"),
            "{:?}: {stderr}",
            output.status.signal()
        );
        assert!(output.status.success(), "{stderr}");
    }

    /// As root (CI runs these with sudo): the node stops being root for
    /// good.
    #[test]
    #[ignore = "needs root"]
    fn macos_root_drop_to_nobody() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "node::seatbelt::tests::drop_child",
                "--nocapture",
                "--ignored",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stderr.contains("dropped"),
            "{stderr}"
        );
    }

    #[test]
    #[ignore = "a child of macos_root_drop_to_nobody"]
    fn drop_child() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        assert!(Uid::effective().is_root());
        enter().unwrap();
        assert!(!Uid::effective().is_root() && !Uid::current().is_root());
        assert!(fs::read_to_string("/etc/hosts").is_err());
        eprintln!("dropped");
        std::process::exit(0);
    }
}

//! Starting the node's process on Linux, macOS and FreeBSD.

use std::{
    io,
    os::unix::process::CommandExt,
    process::{Command, ExitStatus, Stdio},
};

use super::channel::{Channel, NodeEnd};

pub struct Child(std::process::Child);

impl Child {
    pub fn kill(&mut self) -> io::Result<()> {
        self.0.kill()
    }

    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        self.0.wait()
    }

    /// Something to kill the node with from another thread. Only until
    /// `wait` returns: then its process ID may be someone else's.
    pub fn killer(&self) -> Killer {
        Killer(nix::unistd::Pid::from_raw(self.0.id() as i32))
    }
}

/// Kills the node (see `Child::killer`).
pub struct Killer(nix::unistd::Pid);

impl Killer {
    pub fn kill(&self) {
        let _ = nix::sys::signal::kill(self.0, nix::sys::signal::Signal::SIGKILL);
    }
}

/// Start the node, with `end` as its standard input.
pub fn spawn_node(end: NodeEnd, _channel: &mut Channel) -> io::Result<Child> {
    // the same executable, even if it was replaced since (an upgrade)
    #[cfg(target_os = "linux")]
    let exe = std::path::PathBuf::from("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
    let exe = std::env::current_exe()?;
    Command::new(exe)
        .arg("node")
        .stdin(Stdio::from(end.0))
        .process_group(0)
        .spawn()
        .map(Child)
}

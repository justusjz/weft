//! Starting the node's process on Linux, macOS and FreeBSD.

use std::{
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::process::CommandExt,
    process::{ChildStderr, Command, ExitStatus, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

use super::channel::{Channel, NodeEnd};

pub struct Child(std::process::Child, Option<mpsc::Receiver<()>>);

impl Child {
    pub fn kill(&mut self) -> io::Result<()> {
        self.0.kill()
    }

    /// Whether the node exits within `timeout` (then `wait` won't block).
    pub fn exits_within(&mut self, timeout: Duration) -> io::Result<bool> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if self.0.try_wait()?.is_some() {
                return Ok(true);
            }
            if std::time::Instant::now() >= deadline {
                return Ok(false);
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        let status = self.0.wait()?;
        // its last log lines, as long as nothing else holds its standard
        // error open
        if let Some(logged) = self.1.take() {
            let _ = logged.recv_timeout(Duration::from_secs(1));
        }
        Ok(status)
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

/// Start the node, with `end` as its standard input. Its log lines come
/// through us (see `relay_log`); it has no standard output.
pub fn spawn_node(end: NodeEnd, _channel: &mut Channel) -> io::Result<Child> {
    // the same executable, even if it was replaced since (an upgrade)
    #[cfg(target_os = "linux")]
    let exe = std::path::PathBuf::from("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
    let exe = std::env::current_exe()?;
    let mut child = Command::new(exe)
        .arg("node")
        .stdin(Stdio::from(end.0))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()?;
    let logged = child.stderr.take().map(relay_log).transpose()?;
    Ok(Child(child, logged))
}

/// Longer log lines are cut into lines of this length.
const MAX_LOG_LINE: u64 = 16 * 1024;

/// Copy the node's log lines to our standard error, on a thread of their
/// own until the node closes it. Our standard error may be root's
/// terminal, and a compromised node could write control sequences to it:
/// they're escaped (see `for_terminal`; a no-op for its own log lines,
/// which logfmt escapes already). The receiver disconnects when it's done.
fn relay_log(from: ChildStderr) -> io::Result<mpsc::Receiver<()>> {
    let (done, logged) = mpsc::channel::<()>();
    thread::Builder::new()
        .name("node log".into())
        .spawn(move || {
            let _done = done;
            let mut reader = BufReader::new(from);
            let mut line = Vec::new();
            loop {
                line.clear();
                match (&mut reader)
                    .take(MAX_LOG_LINE)
                    .read_until(b'\n', &mut line)
                {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
                let text = String::from_utf8_lossy(&line);
                let text = text.strip_suffix('\n').unwrap_or(&text);
                let text = crate::util::text::for_terminal(text);
                // one write per line, so that ours don't cut into it
                let _ = io::stderr().write_all(format!("{text}\n").as_bytes());
            }
        })?;
    Ok(logged)
}

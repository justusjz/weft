//! The terminal on Linux, macOS and FreeBSD: /dev/tty, with echoing turned off by
//! termios.

use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
};

use nix::sys::termios::{LocalFlags, SetArg, Termios, tcgetattr, tcsetattr};

pub struct HiddenInput {
    tty: File,
    original: Termios,
}

impl HiddenInput {
    pub fn open(prompt: &str) -> io::Result<HiddenInput> {
        let mut tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
        tty.write_all(prompt.as_bytes())?;
        let original = tcgetattr(&tty)?;
        let mut silent = original.clone();
        silent.local_flags.remove(LocalFlags::ECHO);
        // the newline still shows
        silent.local_flags.insert(LocalFlags::ECHONL);
        tcsetattr(&tty, SetArg::TCSAFLUSH, &silent)?;
        Ok(HiddenInput { tty, original })
    }
}

impl Read for HiddenInput {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.tty.read(buf)
    }
}

impl Drop for HiddenInput {
    fn drop(&mut self) {
        let _ = tcsetattr(&self.tty, SetArg::TCSAFLUSH, &self.original);
    }
}

/// Terminals here understand escape codes.
pub fn escape_codes() -> bool {
    std::io::IsTerminal::is_terminal(&std::io::stdout())
}

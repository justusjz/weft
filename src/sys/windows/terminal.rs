//! The console on Windows: `CONIN$` with echoing turned off, read as
//! UTF-16 (`ReadConsoleW`) and turned into UTF-8, so that a passphrase
//! gives the same bytes as on other systems, whatever the console's code
//! page.

#![allow(unsafe_code)]

use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::windows::io::AsRawHandle,
    ptr,
};

use windows_sys::Win32::System::Console::{
    CONSOLE_MODE, ENABLE_ECHO_INPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode,
    ReadConsoleW, SetConsoleMode,
};
use zeroize::Zeroizing;

/// UTF-16 units read per call.
const CHUNK: usize = 256;

pub struct HiddenInput {
    input: File,
    output: File,
    original: CONSOLE_MODE,
    /// Read but not yet returned, as UTF-8. Never grows beyond its first
    /// allocation (one chunk is at most 3 * CHUNK bytes, and it's only
    /// refilled once empty), so no copy is left behind.
    pending: Zeroizing<Vec<u8>>,
    /// The first half of a surrogate pair whose second half is still to
    /// come.
    high: Option<u16>,
}

impl HiddenInput {
    pub fn open(prompt: &str) -> io::Result<HiddenInput> {
        let input = OpenOptions::new().read(true).write(true).open("CONIN$")?;
        let mut output = OpenOptions::new().write(true).open("CONOUT$")?;
        output.write_all(prompt.as_bytes())?;
        let mut original: CONSOLE_MODE = 0;
        // SAFETY: a live console handle, and a live value to write to
        if unsafe { GetConsoleMode(input.as_raw_handle(), &mut original) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a live console handle
        if unsafe { SetConsoleMode(input.as_raw_handle(), original & !ENABLE_ECHO_INPUT) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(HiddenInput {
            input,
            output,
            original,
            pending: Zeroizing::new(Vec::with_capacity(4 * CHUNK)),
            high: None,
        })
    }

    /// Read more from the console into `pending`. Returns `false` at the
    /// end of the input.
    fn fill(&mut self) -> io::Result<bool> {
        let mut units = Zeroizing::new([0u16; CHUNK]);
        let mut read: u32 = 0;
        // SAFETY: a live console handle, and a live buffer of CHUNK units
        let ok = unsafe {
            ReadConsoleW(
                self.input.as_raw_handle(),
                units.as_mut_ptr().cast(),
                CHUNK as u32,
                &mut read,
                ptr::null(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let read = (read as usize).min(CHUNK);
        if read == 0 {
            return Ok(false);
        }
        // one allocation (the iterator knows its length), wiped when dropped
        let units: Zeroizing<Vec<u16>> = Zeroizing::new(
            self.high
                .take()
                .into_iter()
                .chain(units[..read].iter().copied())
                .collect(),
        );
        let mut end = units.len();
        if (0xd800..0xdc00).contains(&units[end - 1]) {
            // a pair split across reads: keep its first half for the next
            self.high = Some(units[end - 1]);
            end -= 1;
        }
        let mut utf8 = [0u8; 4];
        for c in char::decode_utf16(units[..end].iter().copied()) {
            let c = c.unwrap_or(char::REPLACEMENT_CHARACTER);
            self.pending
                .extend_from_slice(c.encode_utf8(&mut utf8).as_bytes());
        }
        utf8.fill(0);
        Ok(true)
    }
}

impl Read for HiddenInput {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.pending.is_empty() {
            if !self.fill()? {
                return Ok(0);
            }
        }
        let n = buf.len().min(self.pending.len());
        buf[..n].copy_from_slice(&self.pending[..n]);
        // shift the rest down in place, and wipe what's left behind
        let len = self.pending.len();
        self.pending.copy_within(n.., 0);
        self.pending[len - n..].fill(0);
        self.pending.truncate(len - n);
        Ok(n)
    }
}

impl Drop for HiddenInput {
    fn drop(&mut self) {
        // SAFETY: a live console handle
        unsafe { SetConsoleMode(self.input.as_raw_handle(), self.original) };
        // the Enter that ended the line didn't show
        let _ = self.output.write_all(b"\r\n");
    }
}

/// Turns on escape codes for standard output (Windows 10 and later).
pub fn escape_codes() -> bool {
    let stdout = io::stdout();
    if !io::IsTerminal::is_terminal(&stdout) {
        return false;
    }
    let handle = stdout.as_raw_handle();
    let mut mode: CONSOLE_MODE = 0;
    // SAFETY: standard output's handle, and a live value to write to
    if unsafe { GetConsoleMode(handle, &mut mode) } == 0 {
        return false;
    }
    // SAFETY: standard output's handle, a console
    unsafe { SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0 }
}

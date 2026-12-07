//! Reading passphrases, for encrypted CA keys.

use std::{
    io::{self, Read},
    path::Path,
};

use zeroize::Zeroizing;

use crate::{node::files::read_secret, sys::terminal::HiddenInput};

/// Longest passphrase we accept, in bytes.
const MAX_LEN: usize = 1024;

/// Read a passphrase from the terminal, without echoing it.
pub fn prompt(prompt: &str) -> io::Result<Zeroizing<Vec<u8>>> {
    read_line(&mut HiddenInput::open(prompt)?)
}

/// Read a line into a buffer allocated once (no copies left behind).
fn read_line(input: &mut impl Read) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_LEN));
    let mut byte = Zeroizing::new([0u8; 1]);
    loop {
        if input.read(&mut byte[..])? == 0 || byte[0] == b'\n' {
            break;
        }
        if line.len() == MAX_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "passphrase too long",
            ));
        }
        line.push(byte[0]);
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(line)
}

/// Read a passphrase from a file (its first line).
pub fn from_file(path: &Path) -> io::Result<Zeroizing<Vec<u8>>> {
    let text = read_secret(path)?;
    read_line(&mut text.as_bytes())
}

/// The passphrase for an existing key: from `file`, or the terminal.
pub fn existing(file: Option<&Path>) -> io::Result<Zeroizing<Vec<u8>>> {
    match file {
        Some(path) => from_file(path),
        None => prompt("passphrase for the CA key: "),
    }
}

/// A passphrase for a new key: from `file`, or asked twice on the terminal.
pub fn new(file: Option<&Path>) -> io::Result<Zeroizing<Vec<u8>>> {
    let passphrase = match file {
        Some(path) => from_file(path)?,
        None => {
            let first = prompt("passphrase for the new CA key: ")?;
            let second = prompt("again: ")?;
            if first != second {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the passphrases don't match",
                ));
            }
            first
        }
    };
    if passphrase.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty passphrase (use --unencrypted for an unencrypted key)",
        ));
    }
    Ok(passphrase)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines() {
        assert_eq!(&**read_line(&mut &b"secret\nrest"[..]).unwrap(), b"secret");
        assert_eq!(&**read_line(&mut &b"secret\r\n"[..]).unwrap(), b"secret");
        assert_eq!(
            &**read_line(&mut &b"no newline"[..]).unwrap(),
            b"no newline"
        );
        assert!(read_line(&mut &[b'x'; MAX_LEN + 1][..]).is_err());
        assert_eq!(read_line(&mut &[b'x'; MAX_LEN][..]).unwrap().len(), MAX_LEN);
    }
}

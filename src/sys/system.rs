//! The system's settings Weft reads, and its files.
//!
//! Each backend offers:
//! - `dns_servers()`: the system's DNS servers, if any (read now)
//! - `hosts_file()`: the path of the hosts file
//! - `DNS_SETTINGS`: where users set the system's DNS servers, for messages
//! - `restrict(options, secret)`: make a file created with `options`
//!   readable only by its owner if `secret`, else readable by all; and
//!   `protect(file, secret)` right after opening it (on Windows, where the
//!   access rights can only be set on the open file)
//! - `secure_state(dir, files)`: create the directory `dir` for an
//!   enrollment's state (parents too) if it doesn't exist, and make sure
//!   that only the system's administrators can get at it and at `files` in
//!   it (on Unix, the files' own modes do that, see `restrict`)
//! - `check_state(paths)`, `read_state(path)`: before Weft trusts what is in
//!   a state directory, on Windows: that it's the administrators' own, and
//!   not what a user put there while the directory let them

#[cfg(windows)]
pub use super::imp::system::own_as_administrators;
pub use super::imp::system::{
    DNS_SETTINGS, check_state, dns_servers, hosts_file, protect, read_state, restrict, secure_state,
};

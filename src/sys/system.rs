//! The system's settings Weft reads, and its files.
//!
//! Each backend offers:
//! - `dns_servers()`: the system's DNS servers, if any (read now)
//! - `hosts_file()`: the path of the hosts file
//! - `DNS_SETTINGS`: where users set the system's DNS servers, for messages
//! - `restrict(options, secret)`: make a file created with `options`
//!   readable only by its owner if `secret`, else readable by all

pub use super::imp::system::{DNS_SETTINGS, dns_servers, hosts_file, restrict};

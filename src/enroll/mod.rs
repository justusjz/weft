//! The enrollment protocol (see docs/enrollment.md): how devices join a
//! network, renew their certificates and get the network's part of their
//! configuration (a bundle) from a server.
//!
//! - `message`: the messages, their encoding and their checks.
//! - `server`: the server side, without HTTP.
//! - `client`: the device side, over any transport.
//! - `state`: an enrolled device's files.
//! - `https`: the client's transport.
//! - `http`: the reference server's HTTP (not on Android).

pub mod client;
#[cfg(not(target_os = "android"))]
pub mod http;
pub mod https;
pub mod message;
pub mod server;
pub mod state;

//! The enrollment protocol (see docs/enrollment.md): how devices join a
//! network, renew their certificates and get the network's part of their
//! configuration (a bundle) from a server.
//!
//! - `message`: the messages, their encoding and their checks.

pub mod message;

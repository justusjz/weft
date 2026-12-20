//! The enrollment protocol (see docs/enrollment.md): how devices join a
//! network, renew their certificates and get the network's part of their
//! configuration (a bundle) from a server.
//!
//! - `message`: the messages, their encoding and their checks (from the
//!   weft-enroll crate, crates/weft-enroll).
//! - `server`: the server side, without HTTP (also from weft-enroll).
//! - `store`: its database in SQLite (not on Android).
//! - `settings`: the reference server's configuration in it.
//! - `seal`: the secrets in it.
//! - `legacy`: the state files of servers before it, for the import.
//! - `client`: the device side, over any transport.
//! - `state`: an enrolled device's files.
//! - `https`: the client's transport.
//! - `http`: the reference server's HTTP (not on Android).
//! - `reference`: the reference server, `weft server` (not on Android).
//! - `lighthouse`: its own lighthouse, a child process (not on Android).
//! - `oidc`, `users`: its sign-in with OpenID Connect, and its users.
//! - `web`: its web interface.
//! - `cli`: `weft enroll` and `weft server`.
//! - `agent`: the enrolled node's thread that polls and renews.
//! - `embedded`: enrollment for apps that store the state themselves
//!   (Android).

pub mod agent;
#[cfg(not(target_os = "android"))]
pub mod cli;
pub mod client;
pub mod embedded;
#[cfg(not(target_os = "android"))]
pub mod http;
pub mod https;
#[cfg(not(target_os = "android"))]
pub mod legacy;
#[cfg(not(target_os = "android"))]
pub mod lighthouse;
pub use crate::weft_enroll::message;
#[cfg(not(target_os = "android"))]
pub mod oidc;
#[cfg(not(target_os = "android"))]
pub mod reference;
#[cfg(not(target_os = "android"))]
pub mod seal;
#[cfg(not(target_os = "android"))]
pub use crate::weft_enroll::server;
#[cfg(not(target_os = "android"))]
pub mod settings;
pub mod state;
#[cfg(not(target_os = "android"))]
pub mod store;
#[cfg(not(target_os = "android"))]
pub mod users;
#[cfg(not(target_os = "android"))]
pub mod web;

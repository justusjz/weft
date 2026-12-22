//! The enrollment protocol (see docs/enrollment.md): how devices join a
//! network, renew their certificates and get the network's part of their
//! configuration (a bundle) from a server.
//!
//! - `message`: the messages, their encoding and their checks (from the
//!   weft-enroll crate, crates/weft-enroll).
//! - `server`: the server side, without HTTP (also from weft-enroll).
//! - `client`: the device side, over any transport.
//! - `state`: an enrolled device's files.
//! - `https`: the client's transport.
//! - `cli`: `weft enroll` and `weft reauth`.
//!
//! The reference server, the `weft-server` binary, only with the feature
//! `server` (see Cargo.toml), so that clients don't carry it:
//! - `store`: its database in SQLite.
//! - `settings`: its configuration in it.
//! - `seal`: the secrets in it.
//! - `legacy`: the state files of servers before it, for the import.
//! - `http`: its HTTP.
//! - `reference`: the server itself.
//! - `lighthouse`: its own lighthouse, a child process.
//! - `oidc`, `users`: its sign-in with OpenID Connect, and its users.
//! - `web`: its web interface; `passkeys`: signing in to it with them.
//! - `server_cli`: its command line, `weft-server`.
//! - `agent`: the enrolled node's thread that polls and renews.
//! - `embedded`: enrollment for apps that store the state themselves
//!   (Android, iOS).

pub mod agent;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod cli;
pub mod client;
pub mod embedded;
#[cfg(feature = "server")]
pub mod http;
pub mod https;
#[cfg(feature = "server")]
pub mod legacy;
#[cfg(feature = "server")]
pub mod lighthouse;
pub use crate::weft_enroll::message;
#[cfg(feature = "server")]
pub mod oidc;
#[cfg(feature = "server")]
pub mod passkeys;
#[cfg(feature = "server")]
pub mod reference;
#[cfg(feature = "server")]
pub mod seal;
pub use crate::weft_enroll::segments;
#[cfg(feature = "server")]
pub use crate::weft_enroll::server;
#[cfg(feature = "server")]
pub mod server_cli;
#[cfg(feature = "server")]
pub mod settings;
pub mod state;
#[cfg(feature = "server")]
pub mod store;
#[cfg(feature = "server")]
pub mod users;
#[cfg(feature = "server")]
pub mod web;

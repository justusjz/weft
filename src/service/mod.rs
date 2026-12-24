//! The service behind the desktop app: `weft service run`, as root (on
//! Windows as SYSTEM), so that the app itself needs no rights at all. It
//! connects and disconnects this computer's networks (see `runner`), joins
//! new ones, and changes their settings, for whoever may (see `auth`):
//!
//! - **Use**: see the networks, their state and their peers, connect and
//!   disconnect them, sign in again. For who sits at the computer (as with
//!   Wi-Fi), and operators.
//! - **Manage**: join and leave networks, and decide what they may do here
//!   (routes, DNS zones, segments, firewall rules). For operators, and on
//!   Linux whoever proves to be an administrator (polkit asks).
//! - **Administer**: import a configuration (which can name any file on
//!   the computer). Only for administrators; naming operators needs
//!   root itself (`weft service allow`).
//!
//! The networks are those of the command line: `/var/lib/weft/<name>`, run
//! as `weft@<name>` with systemd, else as processes of the service's. The
//! app talks to the service over a socket (`sys::service`), one request
//! and answer per connection, in lines of JSON like the nodes' local API
//! (`api`).

pub mod api;
mod auth;
pub mod cli;
pub(crate) mod network;
mod runner;
mod server;
mod store;

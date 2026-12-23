//! Setting up the system's DNS so that it asks Weft's resolver (see
//! `node::resolver`) for the names in some zones. Not on Android and iOS,
//! where the app does that.
//!
//! A backend offers:
//! - `check()`: whether it can on this system, or why not
//! - `servers()`: the DNS servers of the system's networks, for what the
//!   zones' servers don't know; never the resolver itself because of `set`
//! - `set(name, servers, zones)` and `clear(name)`: have the system ask
//!   `servers` through the interface `name`, one we created, for the names
//!   in `zones`: only for those where the system can tell names apart, else
//!   for all
//! - `keep(name, servers, zones)`: `set` again if someone else undid it;
//!   whether they had. Every few seconds, so it has to be cheap
//! - `STAYS`: whether what `set` did outlives the interface and us, so that
//!   it has to be cleared when stopping
//! - `recover()`: undo what a Weft that's gone left behind (killed, or a
//!   power failure); whether there was anything
//! - `add_route(name, address)` and `delete_route(name, address)`: route
//!   the resolver's address to the interface; `AlreadyExists` if another
//!   interface has it

pub use super::imp::dns::{
    STAYS, add_route, check, clear, delete_route, keep, recover, servers, set,
};

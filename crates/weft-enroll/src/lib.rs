//! Weft's enrollment protocol (see docs/enrollment.md in the Weft
//! repository), for enrollment servers of one's own: everything but HTTP,
//! storage and signing users in.
//!
//! - `sign`: signature algorithms, keys.
//! - `cert`: certificates and trust anchors.
//! - `files`: key, CA and certificate files (e.g. the CA's key).
//! - `cbor`: the strict CBOR codec everything is encoded with.
//! - `prefix`: IP prefixes.
//! - `host`: host addresses (`[hosts]`, lighthouses and relays).
//! - `zones`: split DNS (`[[dns.forward]]`), as bundles carry it.
//! - `segments`: broadcast domains, as bundles carry them.
//! - `message`: the protocol's messages, their encoding and checks.
//! - `server`: the server side, without HTTP: a state machine on a
//!   database.
//! - `storage`: that database's records, and the traits it implements.
//!
//! The API is not stable: depend on a pinned revision.

pub mod cbor;
pub mod cert;
pub mod files;
pub mod host;
// for Weft's own `limited!`, not part of the API
#[doc(hidden)]
pub mod log_limit;
pub mod message;
pub mod prefix;
pub mod segments;
pub mod server;
pub mod sign;
pub mod storage;
pub mod text;
pub mod zones;

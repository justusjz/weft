//! Weft's enrollment protocol (see docs/enrollment.md in the Weft
//! repository), for enrollment servers of one's own: everything but HTTP,
//! storage and signing users in.
//!
//! - `sign`: signature algorithms, keys.
//! - `cert`: certificates and trust anchors.
//! - `cbor`: the strict CBOR codec everything is encoded with.
//! - `prefix`: IP prefixes.
//! - `host`: host addresses (`[hosts]`, lighthouses and relays).
//! - `zones`: split DNS (`[[dns.forward]]`), as bundles carry it.
//! - `message`: the protocol's messages, their encoding and checks.
//!
//! The API is not stable: depend on a pinned revision.

pub mod cbor;
pub mod cert;
pub mod host;
pub mod message;
pub mod prefix;
pub mod sign;
pub mod zones;

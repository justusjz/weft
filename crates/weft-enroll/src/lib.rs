//! Weft's enrollment protocol (see docs/enrollment.md in the Weft
//! repository), for enrollment servers of one's own: everything but HTTP,
//! storage and signing users in.
//!
//! - `sign`: signature algorithms, keys.
//! - `cert`: certificates and trust anchors.
//! - `cbor`: the strict CBOR codec everything is encoded with.
//! - `prefix`: IP prefixes.
//!
//! The API is not stable: depend on a pinned revision.

pub mod cbor;
pub mod cert;
pub mod prefix;
pub mod sign;

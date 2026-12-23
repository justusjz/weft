//! Weft as a library, for its binaries (`src/main.rs`, and with the feature
//! `server` `src/bin/weft-server.rs`), the bridges of
//! the apps for Android (`android/native`) and iOS (`ios/native`) and, with `cfg(fuzzing)` (set by
//! cargo-fuzz), the fuzz targets in `fuzz/`. The modules stay private and
//! only what these need is exported, so that the compiler still warns
//! about unused code: in a library, everything public counts as used.

// Unsafe code is only allowed where it's encapsulated behind a safe API:
// the reorder ring (util::reorder), the system calls of the backends in
// sys (sys::linux::udp, sys::windows), seccomp's log mode (node::sandbox::notify) and the
// vendored C code of eFrodoKEM, HQC and sntrup (controlplane::frodo,
// controlplane::hqc, controlplane::sntrup, and controlplane::valgrind for
// their constant-time check).
#![deny(unsafe_code)]
// hax (verification/hax) builds with an older nightly, from before these
// were stabilized
#![cfg_attr(hax, feature(atomic_try_update, isolate_most_least_significant_one))]
// Without the command line (Android, iOS), what only it uses (generating keys,
// issuing certificates, ...) is unused: Linux builds still catch dead code.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

// The enrollment protocol's crate (crates/weft-enroll), which Weft's own
// modules re-export. For hax (verification/hax), whose ProVerif backend
// can't read the fields of other crates' structs, its source is a module
// of this crate instead: so it uses `super::`, never `crate::`, for its own
// modules.
#[cfg(not(hax))]
use ::weft_enroll;
#[cfg(hax)]
#[allow(unexpected_cfgs)]
#[path = "../crates/weft-enroll/src/lib.rs"]
mod weft_enroll;

mod controlplane;
mod dataplane;
mod enroll;
mod node;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod service;
mod sys;
mod util;

#[cfg(all(feature = "insecure-test-mode", target_os = "linux"))]
mod test_mode;

// also in tests, which check that the targets accept their seeds
#[cfg(any(fuzzing, test))]
pub mod fuzz;

// For the Android and iOS apps: check a configuration, and run a node on a TUN
// device it was handed.
pub use node::{
    SystemInfo,
    config::Config,
    inbound,
    instance::{Interface, Node, Prepared, Tun, inspect, zones},
    logging::message as log_message,
    resolver::{Ask, Question, Record, Upstream},
};
pub use util::prefix::Prefix;
// For the Android and iOS apps: enrolling, with the state kept by the app.
pub use enroll::embedded as enrollment;

/// For the desktop app: what it asks the service (see `service`), and how.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub use service::api as desktop;

/// Run the command line interface.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub fn run() -> std::io::Result<()> {
    node::cli::main()
}

/// Run the command line interface of the enrollment server, `weft-server`.
#[cfg(feature = "server")]
pub fn run_server() -> std::io::Result<()> {
    enroll::server_cli::main()
}

/// An error of `run`, as shown on the terminal: it may hold text from the
/// node or a server (see `util::text`).
pub fn error_text(err: &std::io::Error) -> String {
    util::text::for_terminal(&err.to_string()).into_owned()
}

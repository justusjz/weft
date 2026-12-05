//! Weft as a library, only for its binary (`src/main.rs`) and, with
//! `cfg(fuzzing)` (set by cargo-fuzz), the fuzz targets in `fuzz/`. The
//! modules stay private, so that the compiler still warns about unused code:
//! in a library, everything public counts as used.

// Unsafe code is only allowed where it's encapsulated behind a safe API:
// the reorder ring (util::reorder), the UDP system calls
// (dataplane::udp_sys), seccomp's log mode (node::sandbox::notify) and the
// vendored C code of HQC and sntrup (controlplane::hqc, controlplane::sntrup).
#![deny(unsafe_code)]

mod controlplane;
mod dataplane;
mod node;
mod util;

#[cfg(all(feature = "insecure-test-mode", target_os = "linux"))]
mod test_mode;

// also in tests, which check that the targets accept their seeds
#[cfg(any(fuzzing, test))]
pub mod fuzz;

/// Run the command line interface.
#[cfg(target_os = "linux")]
pub fn run() -> std::io::Result<()> {
    node::cli::main()
}

//! Complete nodes on a simulated network, driven by a sequence of
//! operations: traffic, time, loss, corruption, replay, injection,
//! rekeys, reloads, restarts. Checks integrity and liveness.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| weft::fuzz::net(data));

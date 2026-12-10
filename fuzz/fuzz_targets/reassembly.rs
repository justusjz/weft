//! Reassembly of fragmented IPv6 packets: what completes is exactly the
//! packet that was split.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| weft::fuzz::reassembly(data));

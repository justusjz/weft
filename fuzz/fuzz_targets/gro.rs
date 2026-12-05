//! Coalescing (receive path) against segmentation (send path).

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| weft::fuzz::gro(data));

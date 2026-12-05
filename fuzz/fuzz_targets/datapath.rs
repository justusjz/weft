//! Two nodes' send and receive paths with a tunnel between them: TUN reads
//! with arbitrary offloads, and arbitrary or corrupted datagrams.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| weft::fuzz::datapath(data));

//! The enrollment server's HTTP request parser: in chunks, within limits,
//! one Content-Length.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| weft::fuzz::http(data));

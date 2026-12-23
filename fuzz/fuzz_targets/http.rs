//! The enrollment server's HTTP: in chunks, within limits, one request with
//! a Content-Length or no body.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| weft::fuzz::http(data));

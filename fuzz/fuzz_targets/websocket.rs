//! The WebSocket frame decoder: in chunks as all at once, within limits.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| weft::fuzz::websocket(data));

//! Message 2 to an initiator, or message 3 to a responder.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| weft::fuzz::handshake(data));

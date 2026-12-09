//! The CBOR codec: decoding, and re-encoding deterministically.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| weft::fuzz::cbor(data));

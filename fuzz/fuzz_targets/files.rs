//! Local files: configuration, keys, CAs, certificates, PSKs,
//! resolv.conf, /etc/hosts.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| weft::fuzz::files(data));

//! A responder's handshake transport with two paths, driven by a sequence
//! of operations: packets on either path (well-formed ones with the right
//! handshake ID, and arbitrary bytes), message 2 once message 1 arrived,
//! and time passing.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use weft::fuzz::{Transport, ack, fragment};

#[derive(Arbitrary, Debug)]
enum Op {
    Fragment {
        message: u8,
        index: u16,
        count: u16,
        payload: Vec<u8>,
        path: bool,
        validated: bool,
    },
    Ack {
        message: u8,
        count: u16,
        bitmap: Vec<u8>,
        path: bool,
        validated: bool,
    },
    Raw(bool, Vec<u8>),
    Reply(u32),
    Advance(u16),
}

fuzz_target!(|ops: Vec<Op>| {
    let mut transport = Transport::default();
    for op in ops {
        match op {
            Op::Fragment {
                message,
                index,
                count,
                payload,
                path,
                validated,
            } => transport.packet(
                path,
                &fragment(message, index, count, &payload, path, validated),
            ),
            Op::Ack {
                message,
                count,
                bitmap,
                path,
                validated,
            } => transport.packet(path, &ack(message, count, &bitmap, path, validated)),
            Op::Raw(path, bytes) => transport.packet(path, &bytes),
            Op::Reply(len) => transport.reply(len),
            Op::Advance(ms) => transport.advance(ms),
        }
    }
});

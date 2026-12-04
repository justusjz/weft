//! A responder's handshake transport, driven by a sequence of operations:
//! packets (well-formed ones with the right handshake ID, and arbitrary
//! bytes), message 2 once message 1 arrived, and time passing.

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
        validated: bool,
    },
    Ack {
        message: u8,
        count: u16,
        bitmap: Vec<u8>,
        validated: bool,
    },
    Raw(Vec<u8>),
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
                validated,
            } => transport.packet(&fragment(message, index, count, &payload, validated)),
            Op::Ack {
                message,
                count,
                bitmap,
                validated,
            } => transport.packet(&ack(message, count, &bitmap, validated)),
            Op::Raw(bytes) => transport.packet(&bytes),
            Op::Reply(len) => transport.reply(len),
            Op::Advance(ms) => transport.advance(ms),
        }
    }
});

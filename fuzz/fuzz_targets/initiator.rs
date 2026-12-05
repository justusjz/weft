//! An initiator's handshake transport with two paths, driven by a sequence
//! of operations: packets from the responder (well-formed ones with the
//! right handshake ID and any token, and arbitrary bytes), message 3 once
//! message 2 arrived, endpoints going away, and time passing.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use weft::fuzz::{InitiatorTransport, ack_with, fragment_with};

#[derive(Arbitrary, Debug)]
enum Op {
    Fragment {
        message: u8,
        index: u16,
        count: u16,
        payload: Vec<u8>,
        path: u8,
        token: [u8; 16],
    },
    Ack {
        message: u8,
        count: u16,
        bitmap: Vec<u8>,
        path: u8,
        token: [u8; 16],
    },
    Raw(u8, Vec<u8>),
    Reply(u16),
    Confirm,
    Remove(bool),
    Advance(u16),
}

fuzz_target!(|ops: Vec<Op>| {
    let mut transport = InitiatorTransport::default();
    for op in ops {
        match op {
            Op::Fragment {
                message,
                index,
                count,
                payload,
                path,
                token,
            } => transport.packet(path, &fragment_with(message, index, count, &payload, token)),
            Op::Ack {
                message,
                count,
                bitmap,
                path,
                token,
            } => transport.packet(path, &ack_with(message, count, &bitmap, token)),
            Op::Raw(path, bytes) => transport.packet(path, &bytes),
            Op::Reply(len) => transport.reply(len),
            Op::Confirm => transport.confirm(),
            Op::Remove(path) => transport.remove(path),
            Op::Advance(ms) => transport.advance(ms),
        }
    }
});

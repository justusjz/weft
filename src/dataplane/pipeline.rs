//! Types that flow through the data plane pipeline:
//!
//! ```text
//! I/O thread ──Work──▶ work queue ──▶ worker ──Output──▶ reorder ring ──▶ Sink
//! ```
//!
//! Each I/O input queue (a UDP socket or a TUN queue) has one `Pipeline`:
//! a reorder ring, plus the sink its drainer writes to. Results from the
//! UDP input go to TUN and vice versa.

use std::{net::SocketAddr, sync::Arc};

use arrayvec::ArrayVec;

use crate::{
    dataplane::buffer::{Buffer, BufferPool},
    util::reorder::{Producer, ReorderRing, Ticket},
};

/// The maximum number of messages in one work item.
pub const MAX_MESSAGES: usize = 32;

/// One message read by an I/O thread, in its own receive buffer.
pub struct Message {
    pub buf: Buffer,
    pub meta: MessageMeta,
}

pub enum MessageMeta {
    /// A UDP message. If the kernel coalesced several datagrams (GRO), they
    /// are all `segment_size` long, except possibly the last one. Otherwise,
    /// `segment_size` is the length of the single datagram.
    Udp { src: SocketAddr, segment_size: u16 },
    /// A TUN read, starting with a virtio-net header.
    Tun,
}

/// A unit of work: consecutive messages from one input queue, processed by
/// one worker. The ticket reserves the work's place in the reorder ring.
pub struct Work {
    pub pipeline: &'static Pipeline,
    pub ticket: Ticket,
    pub messages: ArrayVec<Message, MAX_MESSAGES>,
}

/// Length prefix of each record in an `Output` (internal, never sent).
const RECORD_PREFIX: usize = 4;

/// The result of one work item: a sequence of records in an output buffer,
/// each of which is written to the sink as is (e.g. one TUN write each).
/// Records are length-prefixed inside the buffer, so building an output
/// never allocates.
pub struct Output {
    buf: Buffer,
}

impl Output {
    pub fn new(pool: &'static BufferPool) -> Option<Output> {
        Some(Output { buf: pool.get()? })
    }

    /// Append a record of `len` bytes and return it for writing, or `None`
    /// if it doesn't fit anymore.
    pub fn push(&mut self, len: usize) -> Option<&mut [u8]> {
        let start = self.buf.len();
        let end = start.checked_add(RECORD_PREFIX + len)?;
        if end > self.buf.capacity() || len > u32::MAX as usize {
            return None;
        }
        let spare = self.buf.spare_mut();
        spare[start..start + RECORD_PREFIX].copy_from_slice(&(len as u32).to_le_bytes());
        self.buf.set_len(end);
        Some(&mut self.buf[start + RECORD_PREFIX..end])
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Iterate over all records in order.
    pub fn records(&self) -> Records<'_> {
        Records { rest: &self.buf }
    }
}

pub struct Records<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Records<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        if self.rest.is_empty() {
            return None;
        }
        let (prefix, rest) = self.rest.split_at(RECORD_PREFIX);
        let len = u32::from_le_bytes(prefix.try_into().unwrap()) as usize;
        let (record, rest) = rest.split_at(len);
        self.rest = rest;
        Some(record)
    }
}

/// Where a pipeline's results go. Called by the drainer of the reorder ring,
/// never concurrently for the same pipeline, with outputs in input order.
pub trait Sink: Send + Sync {
    fn write(&self, outputs: &mut dyn Iterator<Item = Output>);
}

pub struct Pipeline {
    pub ring: Arc<ReorderRing<Output>>,
    pub sink: Box<dyn Sink>,
}

impl Pipeline {
    /// Create a pipeline for one input queue. Like buffer pools, pipelines
    /// live for the whole process, so work items refer to them by `'static`
    /// reference. Returns the producer for the input queue's I/O thread.
    pub fn new(capacity: usize, sink: Box<dyn Sink>) -> (&'static Pipeline, Producer<Output>) {
        let (ring, producer) = ReorderRing::new(capacity);
        (Box::leak(Box::new(Pipeline { ring, sink })), producer)
    }

    /// Complete a work item: hand its output (or `None` if nothing is left
    /// to write) to the ring, and write whatever became ready to the sink.
    pub fn complete(&self, ticket: Ticket, output: Option<Output>) {
        let output = output.filter(|o| !o.is_empty());
        self.ring
            .complete(ticket, output, |batch| self.sink.write(batch));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_roundtrip() {
        let pool = BufferPool::new(1, 32);
        let mut out = Output::new(pool).unwrap();
        out.push(3).unwrap().copy_from_slice(b"abc");
        out.push(0).unwrap();
        out.push(5).unwrap().copy_from_slice(b"hello");
        let records: Vec<&[u8]> = out.records().collect();
        assert_eq!(records, [&b"abc"[..], b"", b"hello"]);
        // 3 + 0 + 5 bytes plus 3 prefixes = 20; 13 bytes left, minus a prefix
        assert!(out.push(10).is_none());
        assert!(out.push(8).is_some());
    }
}

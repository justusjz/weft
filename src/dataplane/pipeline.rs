//! Types that flow through the data plane pipeline:
//!
//! ```text
//! I/O thread ──Work──▶ work queue ──▶ worker ──Output──▶ reorder ring ──▶ Sink
//! ```
//!
//! Each I/O input queue (a UDP socket or a TUN queue) has one `Pipeline`:
//! a reorder ring, plus the sink its drainer writes to. Results from the
//! UDP input go to TUN and vice versa.

use crate::dataplane::endpoint::{Endpoint, UdpEndpoint};
use std::{
    net::{Ipv6Addr, SocketAddr},
    sync::Arc,
};

use arrayvec::ArrayVec;

use crate::{
    dataplane::buffer::{Buffer, BufferPool},
    util::reorder::{Producer, ReorderRing, Ticket},
};

/// The maximum number of messages in one work item.
pub const MAX_MESSAGES: usize = 32;

/// One message read by an I/O thread, in its own receive buffer.
pub struct Message<'a> {
    pub buf: Buffer<'a>,
    pub meta: MessageMeta,
}

pub enum MessageMeta {
    /// A UDP message. If the kernel coalesced several datagrams (GRO), they
    /// are all `segment_size` long, except possibly the last one. Otherwise,
    /// `segment_size` is the length of the single datagram.
    /// `ecn` is the outer ECN field.
    Udp {
        src: UdpEndpoint,
        segment_size: u16,
        ecn: u8,
    },
    /// A TUN read, starting with a virtio-net header.
    Tun,
}

/// A unit of work: consecutive messages from one input queue, processed by
/// one worker. The ticket reserves the work's place in the reorder ring.
pub struct Work<'n, 'a> {
    pub pipeline: &'n Pipeline<'a>,
    pub ticket: Ticket,
    pub messages: ArrayVec<Message<'a>, MAX_MESSAGES>,
}

/// Messages for the control thread, produced by workers.
#[derive(Debug, PartialEq, Eq)]
pub enum ControlEvent {
    /// A handshake packet (unauthenticated), with the address it came from.
    Handshake { src: Endpoint, packet: Vec<u8> },
    /// A control message received over an established tunnel. `message` is
    /// the CBOR payload, after the `0x10` type byte.
    Message { tunnel: u32, message: Vec<u8> },
    /// A Probe arrived through `tunnel` from `src`: answer it along that
    /// path (see `Message::Probe`), with its sequence number if it has one.
    Probe {
        tunnel: u32,
        src: Endpoint,
        seq: Option<u32>,
    },
    /// A datagram we sent to `dst` was too big: the path (or our own
    /// interface, if `local`) takes IP packets of at most `mtu` bytes.
    /// `quote` is the start of the datagram, as the ICMP error quoted it
    /// (empty for local errors). From the socket's error queue.
    TooBig {
        dst: SocketAddr,
        mtu: usize,
        quote: Vec<u8>,
        local: bool,
    },
    /// Packets for this overlay address are waiting in the pending table,
    /// but there is no tunnel yet. Sent once per new pending entry.
    NeedTunnel { overlay: Ipv6Addr },
}

/// Length prefix of each record in an `Output` (internal, never sent).
const RECORD_PREFIX: usize = 4;

/// The result of one work item: a sequence of records in an output buffer,
/// each of which is written to the sink as is (e.g. one TUN write each).
/// Records are length-prefixed inside the buffer, so building an output
/// never allocates.
pub struct Output<'a> {
    buf: Buffer<'a>,
    /// Offset of the last record's length prefix.
    last_record: usize,
}

impl<'a> Output<'a> {
    pub fn new(pool: &'a BufferPool) -> Option<Output<'a>> {
        Some(Output {
            buf: pool.get()?,
            last_record: 0,
        })
    }

    /// Append a record of `len` bytes and return it for writing, or `None`
    /// if it doesn't fit anymore.
    pub fn push(&mut self, len: usize) -> Option<&mut [u8]> {
        self.push_many::<1>(&[len])?.pop()
    }

    /// Append several records at once and return them as separate slices,
    /// or `None` (appending nothing) if they don't all fit.
    pub fn push_many<const N: usize>(&mut self, lens: &[usize]) -> Option<ArrayVec<&mut [u8], N>> {
        if lens.is_empty() || lens.len() > N {
            return None;
        }
        let start = self.buf.len();
        let mut end = start;
        for &len in lens {
            if len > u32::MAX as usize {
                return None;
            }
            end = end.checked_add(RECORD_PREFIX + len)?;
        }
        if end > self.buf.capacity() {
            return None;
        }
        self.buf.set_len(end);
        let mut records = ArrayVec::new();
        let mut rest = &mut self.buf[start..end];
        let mut offset = start;
        for &len in lens {
            let (record, tail) = rest.split_at_mut(RECORD_PREFIX + len);
            record[..RECORD_PREFIX].copy_from_slice(&(len as u32).to_le_bytes());
            self.last_record = offset;
            offset += RECORD_PREFIX + len;
            records.push(&mut record[RECORD_PREFIX..]);
            rest = tail;
        }
        Some(records)
    }

    /// Shorten the last record by `by` bytes.
    pub fn shrink_last(&mut self, by: usize) {
        let at = self.last_record;
        let len = u32::from_le_bytes(self.buf[at..at + RECORD_PREFIX].try_into().unwrap()) as usize;
        assert!(by <= len, "shrinking record beyond its length");
        self.buf[at..at + RECORD_PREFIX].copy_from_slice(&((len - by) as u32).to_le_bytes());
        let new_len = self.buf.len() - by;
        self.buf.set_len(new_len);
    }

    /// The last record, for patching it in place.
    pub fn last_mut(&mut self) -> Option<&mut [u8]> {
        if self.buf.is_empty() {
            return None;
        }
        let at = self.last_record;
        let len = u32::from_le_bytes(self.buf[at..at + RECORD_PREFIX].try_into().unwrap()) as usize;
        Some(&mut self.buf[at + RECORD_PREFIX..at + RECORD_PREFIX + len])
    }

    /// Grow the last record by `additional` bytes and return the new tail
    /// for writing, or `None` if it doesn't fit.
    pub fn extend_last(&mut self, additional: usize) -> Option<&mut [u8]> {
        if self.buf.is_empty() {
            return None;
        }
        let start = self.buf.len();
        let end = start.checked_add(additional)?;
        let at = self.last_record;
        let len = u32::from_le_bytes(self.buf[at..at + RECORD_PREFIX].try_into().unwrap()) as usize;
        let new_len = u32::try_from(len + additional).ok()?;
        if end > self.buf.capacity() {
            return None;
        }
        self.buf.set_len(end);
        self.buf[at..at + RECORD_PREFIX].copy_from_slice(&new_len.to_le_bytes());
        Some(&mut self.buf[start..end])
    }

    /// The current end of the output, to roll back to with `truncate`.
    pub fn mark(&self) -> OutputMark {
        OutputMark {
            len: self.buf.len(),
            last_record: self.last_record,
        }
    }

    /// Remove all records appended after `mark` was taken.
    pub fn truncate(&mut self, mark: OutputMark) {
        self.buf.set_len(mark.len);
        self.last_record = mark.last_record;
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Iterate over all records in order.
    pub fn records(&self) -> Records<'_> {
        Records { rest: &self.buf }
    }
}

#[derive(Clone, Copy)]
pub struct OutputMark {
    len: usize,
    last_record: usize,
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
    fn write(&self, outputs: &mut dyn Iterator<Item = Output<'_>>);
}

/// What a work item produced: output for the pipeline's sink, and output
/// for its side sink (see `Pipeline::side`). Both leave through the same
/// ring slot, so each stream stays in order.
pub struct Completed<'a> {
    main: Option<Output<'a>>,
    side: Option<Output<'a>>,
}

/// The producer side of a pipeline, held by its input's I/O thread.
pub type PipelineProducer<'a> = Producer<Completed<'a>>;

pub struct Pipeline<'a> {
    pub ring: Arc<ReorderRing<Completed<'a>>>,
    pub sink: Box<dyn Sink>,
    /// A second sink, for the occasional output that goes the other way:
    /// datagrams a relay forwards (UDP inputs, back to UDP), and Packet Too
    /// Big messages (TUN inputs, back to TUN).
    pub side: Option<Box<dyn Sink>>,
}

impl<'a> Pipeline<'a> {
    /// A pipeline that lives for the rest of the process, for tests.
    #[cfg(any(test, fuzzing, feature = "insecure-test-mode"))]
    pub fn leaked(
        capacity: usize,
        sink: Box<dyn Sink>,
        side: Option<Box<dyn Sink>>,
    ) -> (&'static Pipeline<'a>, PipelineProducer<'a>) {
        let (pipeline, producer) = Pipeline::with_side(capacity, sink, side);
        (Box::leak(Box::new(pipeline)), producer)
    }

    /// Create a pipeline for one input queue, with an optional side sink.
    /// Like buffers with their pools, work items refer to their pipeline by
    /// plain reference. Returns the producer for the input queue's I/O
    /// thread.
    pub fn with_side(
        capacity: usize,
        sink: Box<dyn Sink>,
        side: Option<Box<dyn Sink>>,
    ) -> (Pipeline<'a>, PipelineProducer<'a>) {
        let (ring, producer) = ReorderRing::new(capacity);
        (Pipeline { ring, sink, side }, producer)
    }

    /// Complete a work item: hand its output (or `None` if nothing is left
    /// to write) to the ring, and write whatever became ready to the sink.
    pub fn complete(&self, ticket: Ticket, output: Option<Output<'a>>) {
        self.complete_with_side(ticket, output, None);
    }

    /// Like `complete`, with output for the side sink.
    pub fn complete_with_side(
        &self,
        ticket: Ticket,
        output: Option<Output<'a>>,
        side: Option<Output<'a>>,
    ) {
        let main = output.filter(|o| !o.is_empty());
        let side = side.filter(|o| !o.is_empty());
        let item = (main.is_some() || side.is_some()).then_some(Completed { main, side });
        self.ring.complete(ticket, item, |batch| {
            let mut mains = batch.filter_map(|completed| {
                if let (Some(side), Some(sink)) = (completed.side, &self.side) {
                    sink.write(&mut std::iter::once(side));
                }
                completed.main
            });
            self.sink.write(&mut mains)
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_roundtrip() {
        let pool = BufferPool::leaked(1, 32);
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

    #[test]
    fn push_many_shrink_and_truncate() {
        let pool = BufferPool::leaked(1, 64);
        let mut out = Output::new(pool).unwrap();
        out.push(2).unwrap().copy_from_slice(b"ab");
        let mark = out.mark();
        {
            let mut records = out.push_many::<4>(&[3, 4]).unwrap();
            records[0].copy_from_slice(b"cde");
            records[1].copy_from_slice(b"fghi");
        }
        out.shrink_last(2);
        let records: Vec<&[u8]> = out.records().collect();
        assert_eq!(records, [&b"ab"[..], b"cde", b"fg"]);
        // all or nothing
        assert!(out.push_many::<4>(&[10, 100]).is_none());
        assert_eq!(out.records().count(), 3);
        out.truncate(mark);
        let records: Vec<&[u8]> = out.records().collect();
        assert_eq!(records, [&b"ab"[..]]);
        // shrinking now applies to "ab" again
        out.shrink_last(1);
        assert_eq!(out.records().collect::<Vec<_>>(), [&b"a"[..]]);
    }

    #[test]
    fn extend_and_patch_last() {
        let pool = BufferPool::leaked(1, 32);
        let mut out = Output::new(pool).unwrap();
        assert!(out.last_mut().is_none());
        assert!(out.extend_last(1).is_none());
        out.push(1).unwrap().copy_from_slice(b"a");
        out.push(2).unwrap().copy_from_slice(b"bc");
        out.extend_last(3).unwrap().copy_from_slice(b"def");
        out.last_mut().unwrap()[0] = b'B';
        let records: Vec<&[u8]> = out.records().collect();
        assert_eq!(records, [&b"a"[..], b"Bcdef"]);
        // 1 + 5 bytes plus 2 prefixes = 14 used, 18 left
        assert!(out.extend_last(19).is_none());
        assert!(out.extend_last(18).is_some());
    }
}

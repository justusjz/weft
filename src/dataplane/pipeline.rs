//! Types that flow through the data plane pipeline:
//!
//! ```text
//! I/O thread ──Work──▶ work queue ──▶ worker ──Output──▶ reorder ring ──▶ Sink
//! ```
//!
//! Each I/O input queue (a UDP socket or a TUN queue) has one `Pipeline`:
//! a reorder ring, plus the sink its drainer writes to. Results from the
//! UDP input go to TUN and vice versa.

use crate::dataplane::endpoint::{Direct, Endpoint, StreamId};
use std::{
    net::{Ipv6Addr, SocketAddr},
    sync::Arc,
};

use arrayvec::ArrayVec;

use crate::dataplane::stream::StreamSender;

use crate::{
    dataplane::{
        buffer::{Buffer, BufferPool},
        fragment::Reassembly,
    },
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
    /// Received datagrams: a UDP message, or a datagram from a WebSocket
    /// connection (one per message, with `ecn` Not-ECT). If the kernel
    /// coalesced several datagrams (GRO), they are all `segment_size` long,
    /// except possibly the last one. Otherwise, `segment_size` is the
    /// length of the single datagram. `ecn` is the outer ECN field.
    Datagrams {
        src: Direct,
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
    /// A WebSocket connection closed: it's no path anymore.
    StreamClosed { id: StreamId },
    /// Packets for this overlay address are waiting in the pending table,
    /// but there is no tunnel yet. Sent once per new pending entry.
    NeedTunnel { overlay: Ipv6Addr },
}

/// Length prefix of each record in an `Output` (internal, never sent).
const RECORD_PREFIX: usize = 4;
/// Set in a length prefix: the record is a fragment, for the drainer to
/// reassemble (see `Output::push_fragment`), not for the sink.
const FRAGMENT_RECORD: u32 = 1 << 31;

/// A record's length and whether it's a fragment, from its prefix.
fn record_len(prefix: &[u8]) -> (usize, bool) {
    let raw = u32::from_le_bytes(prefix.try_into().unwrap());
    (
        (raw & !FRAGMENT_RECORD) as usize,
        raw & FRAGMENT_RECORD != 0,
    )
}

/// The result of one work item: a sequence of records in an output buffer,
/// each of which is written to the sink as is (e.g. one TUN write each).
/// Records are length-prefixed inside the buffer, so building an output
/// never allocates.
pub struct Output<'a> {
    buf: Buffer<'a>,
    /// Offset of the last record's length prefix.
    last_record: usize,
    /// Whether any fragment records were pushed.
    fragments: bool,
}

impl<'a> Output<'a> {
    pub fn new(pool: &'a BufferPool) -> Option<Output<'a>> {
        Some(Output {
            buf: pool.get()?,
            last_record: 0,
            fragments: false,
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
            if len >= FRAGMENT_RECORD as usize {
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

    /// Append a fragment record of `len` bytes and return it for writing,
    /// or `None` if it doesn't fit. Sinks don't see it (`records` skips
    /// it): it's for the drainer of a receive pipeline, which reassembles
    /// fragments in order (see `Drainer`). Nothing may be appended to it
    /// afterwards (`extend_last`), e.g. by GRO.
    pub fn push_fragment(&mut self, len: usize) -> Option<&mut [u8]> {
        let at = self.buf.len();
        self.push(len)?;
        let tagged = (len as u32 | FRAGMENT_RECORD).to_le_bytes();
        self.buf[at..at + RECORD_PREFIX].copy_from_slice(&tagged);
        self.fragments = true;
        Some(&mut self.buf[at + RECORD_PREFIX..at + RECORD_PREFIX + len])
    }

    /// Rewrite the last record's length, keeping whether it's a fragment.
    fn set_last_len(&mut self, len: usize) {
        let at = self.last_record;
        let (_, fragment) = record_len(&self.buf[at..at + RECORD_PREFIX]);
        let raw = len as u32 | if fragment { FRAGMENT_RECORD } else { 0 };
        self.buf[at..at + RECORD_PREFIX].copy_from_slice(&raw.to_le_bytes());
    }

    /// Shorten the last record by `by` bytes.
    pub fn shrink_last(&mut self, by: usize) {
        let at = self.last_record;
        let (len, _) = record_len(&self.buf[at..at + RECORD_PREFIX]);
        assert!(by <= len, "shrinking record beyond its length");
        self.set_last_len(len - by);
        let new_len = self.buf.len() - by;
        self.buf.set_len(new_len);
    }

    /// The last record, for patching it in place.
    pub fn last_mut(&mut self) -> Option<&mut [u8]> {
        if self.buf.is_empty() {
            return None;
        }
        let at = self.last_record;
        let (len, _) = record_len(&self.buf[at..at + RECORD_PREFIX]);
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
        let (len, _) = record_len(&self.buf[at..at + RECORD_PREFIX]);
        let new_len = len + additional;
        if new_len >= FRAGMENT_RECORD as usize || end > self.buf.capacity() {
            return None;
        }
        self.buf.set_len(end);
        self.set_last_len(new_len);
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

    /// Whether fragment records were pushed (see `push_fragment`).
    pub fn has_fragments(&self) -> bool {
        self.fragments
    }

    /// Iterate over the records for the sink, in order (not fragments).
    pub fn records(&self) -> Records<'_> {
        Records {
            rest: &self.buf,
            which: Some(false),
        }
    }

    /// Iterate over the fragment records, in order.
    #[cfg(test)]
    pub fn fragment_records(&self) -> Records<'_> {
        Records {
            rest: &self.buf,
            which: Some(true),
        }
    }

    /// Iterate over all records in order, each with whether it's a
    /// fragment.
    pub fn all_records(&self) -> impl Iterator<Item = (bool, &[u8])> {
        let mut records = Records {
            rest: &self.buf,
            which: None,
        };
        std::iter::from_fn(move || records.next_with_kind())
    }
}

#[derive(Clone, Copy)]
pub struct OutputMark {
    len: usize,
    last_record: usize,
}

pub struct Records<'a> {
    rest: &'a [u8],
    /// Which records: fragments, the others, or all.
    which: Option<bool>,
}

impl<'a> Records<'a> {
    fn next_with_kind(&mut self) -> Option<(bool, &'a [u8])> {
        loop {
            if self.rest.is_empty() {
                return None;
            }
            let (prefix, rest) = self.rest.split_at(RECORD_PREFIX);
            let (len, fragment) = record_len(prefix);
            let (record, rest) = rest.split_at(len);
            self.rest = rest;
            if self.which.is_none_or(|which| which == fragment) {
                return Some((fragment, record));
            }
        }
    }
}

impl<'a> Iterator for Records<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        self.next_with_kind().map(|(_, record)| record)
    }
}

/// Where a pipeline's results go. Called by the drainer of the reorder ring,
/// never concurrently for the same pipeline, with outputs in input order.
/// `streams` is the pipeline's way to the WebSocket connections, if there
/// are any: for send groups to them (see `dataplane::stream`).
pub trait Sink<'a>: Send + Sync {
    fn write(
        &self,
        outputs: &mut dyn Iterator<Item = Output<'a>>,
        streams: Option<&mut StreamSender<'a>>,
    );
}

/// What the drainer of a receive pipeline does with the fragment records in
/// the outputs it drains (see `Output::push_fragment`), in order, with the
/// pipeline's reassembly state. Never called concurrently for the same
/// pipeline.
pub trait Drainer<'a> {
    /// Reassemble the fragments in `output`, and return what goes to the
    /// sink in its place: its other records, with each packet that became
    /// complete where its last fragment was, so that the order stays.
    fn reassemble(&mut self, reassembly: &mut Reassembly, output: Output<'a>)
    -> Option<Output<'a>>;
    /// Output for the side sink that came of it (e.g. firewall
    /// rejections), once a batch is drained.
    fn side(&mut self) -> Option<Output<'a>>;
}

/// For pipelines whose outputs have no fragments.
struct NoFragments;

impl<'a> Drainer<'a> for NoFragments {
    fn reassemble(&mut self, _: &mut Reassembly, output: Output<'a>) -> Option<Output<'a>> {
        Some(output)
    }

    fn side(&mut self) -> Option<Output<'a>> {
        None
    }
}

/// The drainer's state of a pipeline: reassembly, for receive pipelines,
/// and the way to the WebSocket connections, for the one sink of a pipeline
/// that sends datagrams: the side sink of a receive pipeline (forwarding as
/// a relay), the main sink otherwise.
pub struct DrainState<'a> {
    reassembly: Option<Box<Reassembly>>,
    streams: Option<StreamSender<'a>>,
}

/// What a work item produced: output for the pipeline's sink, and output
/// for its side sink (see `Pipeline::side`). Both leave through the same
/// ring slot, so each stream stays in order.
pub struct Completed<'a> {
    main: Option<Output<'a>>,
    side: Option<Output<'a>>,
}

/// The producer side of a pipeline, held by its input's I/O thread.
pub type PipelineProducer<'a> = Producer<Completed<'a>, DrainState<'a>>;

pub struct Pipeline<'a> {
    pub ring: Arc<ReorderRing<Completed<'a>, DrainState<'a>>>,
    pub sink: Box<dyn Sink<'a>>,
    /// A second sink, for the occasional output that goes the other way:
    /// datagrams a relay forwards (UDP inputs, back to UDP), and Packet Too
    /// Big messages (TUN inputs, back to TUN).
    pub side: Option<Box<dyn Sink<'a>>>,
}

impl<'a> Pipeline<'a> {
    /// A pipeline that lives for the rest of the process, for tests; it
    /// reassembles fragments, like a receive pipeline.
    #[cfg(any(test, fuzzing, feature = "insecure-test-mode"))]
    pub fn leaked(
        capacity: usize,
        sink: Box<dyn Sink<'a>>,
        side: Option<Box<dyn Sink<'a>>>,
    ) -> (&'static Pipeline<'a>, PipelineProducer<'a>) {
        let (pipeline, producer) = Pipeline::receiving(capacity, sink, side, None);
        (Box::leak(Box::new(pipeline)), producer)
    }

    /// Like `with_side`, for a receive pipeline (from a UDP socket): its
    /// drainer reassembles fragments (see `complete_drained`).
    pub fn receiving(
        capacity: usize,
        sink: Box<dyn Sink<'a>>,
        side: Option<Box<dyn Sink<'a>>>,
        streams: Option<StreamSender<'a>>,
    ) -> (Pipeline<'a>, PipelineProducer<'a>) {
        let state = DrainState {
            reassembly: Some(Reassembly::new()),
            streams,
        };
        let (ring, producer) = ReorderRing::with_state(capacity, state);
        (Pipeline { ring, sink, side }, producer)
    }

    /// Create a pipeline for one input queue, with an optional side sink,
    /// and the way to the WebSocket connections for its sinks.
    /// Like buffers with their pools, work items refer to their pipeline by
    /// plain reference. Returns the producer for the input queue's I/O
    /// thread.
    pub fn with_side(
        capacity: usize,
        sink: Box<dyn Sink<'a>>,
        side: Option<Box<dyn Sink<'a>>>,
        streams: Option<StreamSender<'a>>,
    ) -> (Pipeline<'a>, PipelineProducer<'a>) {
        let state = DrainState {
            reassembly: None,
            streams,
        };
        let (ring, producer) = ReorderRing::with_state(capacity, state);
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
        self.complete_drained(ticket, output, side, &mut NoFragments);
    }

    /// Like `complete_with_side`. If this makes the caller the drainer, and
    /// the pipeline is a receive pipeline, `drainer` reassembles the
    /// fragments in the drained outputs (only those that have any).
    pub fn complete_drained(
        &self,
        ticket: Ticket,
        output: Option<Output<'a>>,
        side: Option<Output<'a>>,
        drainer: &mut dyn Drainer<'a>,
    ) {
        let main = output.filter(|o| !o.is_empty());
        let side = side.filter(|o| !o.is_empty());
        let item = (main.is_some() || side.is_some()).then_some(Completed { main, side });
        self.ring.complete(ticket, item, |batch, state| {
            let DrainState {
                reassembly,
                streams,
            } = state;
            let (mut main_streams, mut side_streams) = if reassembly.is_some() {
                (None, streams.as_mut())
            } else {
                (streams.as_mut(), None)
            };
            let mut reassembly = reassembly.as_deref_mut();
            let mut mains = batch.filter_map(|completed| {
                if let (Some(side), Some(sink)) = (completed.side, &self.side) {
                    sink.write(&mut std::iter::once(side), side_streams.as_deref_mut());
                }
                let main = completed.main?;
                match &mut reassembly {
                    Some(reassembly) if main.has_fragments() => {
                        drainer.reassemble(reassembly, main)
                    }
                    _ => Some(main),
                }
            });
            self.sink.write(&mut mains, main_streams);
            if let (Some(side), Some(sink)) = (drainer.side(), &self.side) {
                sink.write(&mut std::iter::once(side), side_streams);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragment_records_are_kept_apart() {
        let pool = BufferPool::leaked(1, 64);
        let mut out = Output::new(pool).unwrap();
        out.push(3).unwrap().copy_from_slice(b"abc");
        out.push_fragment(4).unwrap().copy_from_slice(b"frag");
        out.push(2).unwrap().copy_from_slice(b"de");
        // growing and shrinking the last record keeps what it is
        out.push_fragment(1).unwrap().copy_from_slice(b"x");
        out.extend_last(2).unwrap().copy_from_slice(b"yz");
        out.shrink_last(1);
        let records: Vec<&[u8]> = out.records().collect();
        assert_eq!(records, [&b"abc"[..], b"de"]);
        let fragments: Vec<&[u8]> = out.fragment_records().collect();
        assert_eq!(fragments, [&b"frag"[..], b"xy"]);
    }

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

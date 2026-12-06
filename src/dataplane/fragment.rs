//! Fragments of IPv6 packets for paths that take less than 1280 bytes (see
//! "Fragmented Packets" in docs/wire-format.md).
//!
//! IPv6 requires links that can't carry 1280-byte packets in one piece to
//! fragment and reassemble them below IPv6 (RFC 8200, section 5). A tunnel
//! whose path takes less is such a link: an IPv6 packet of at most 1280
//! bytes that's larger than the tunnel's limit is split into fragments,
//! each the payload of its own data packet:
//!
//! ```text
//! 0x30 (more follow) or 0x31 (last) | packet ID (u24) | offset (u16) | length (u16) | data
//! ```
//!
//! all little-endian. The receiver reassembles them per tunnel, after
//! decrypting them, so only the peer can fill its buffers.
//!
//! Reassembly needs the fragments in the order they arrived, and only
//! happens where the order was restored: when a receive pipeline's reorder
//! ring is drained (see `pipeline::Drainer`). Workers decrypt fragments in
//! parallel, and pass them on as records of their output; whoever drains
//! the ring reassembles them, one at a time. So the state needs no
//! synchronization, and a few slots per tunnel are plenty: a packet's
//! fragments arrive one after another. It's allocated once per ring, with a
//! fixed size, like the data plane's buffers.

use crate::dataplane::firewall::TICKS_PER_SECOND;

/// Payload type of a fragment that more fragments follow.
pub const MORE: u8 = 0x30;
/// Payload type of the last fragment of a packet.
pub const LAST: u8 = 0x31;
/// The type byte, packet ID, offset and length.
pub const HEADER_LEN: usize = 8;
/// The largest packet sent in fragments: IPv6's minimum MTU. Larger ones
/// get Packet Too Big instead.
pub const MAX_PACKET: usize = 1280;
/// Packet IDs have 24 bits.
const ID_MASK: u32 = 0x00ff_ffff;

/// Packets being reassembled per tunnel at a time.
const SLOTS: usize = 4;
/// Tunnels whose fragments a ring reassembles at once (about 6 KB each):
/// beyond it, the one that received a fragment least recently loses its
/// packets in progress.
const TUNNELS: usize = 64;
/// How long a packet may take to arrive in full.
const TIMEOUT_TICKS: u64 = TICKS_PER_SECOND;

/// Split `packet` into fragments with packet ID `id` (its low 24 bits), each
/// with header at most `limit` bytes, as few as possible and of about equal
/// size, and call `send` with each. `buf` must hold `limit` bytes.
pub fn split(
    packet: &[u8],
    id: u32,
    limit: usize,
    buf: &mut [u8],
    mut send: impl FnMut(&mut [u8]),
) {
    debug_assert!(packet.len() <= MAX_PACKET && limit > HEADER_LEN);
    let room = limit - HEADER_LEN;
    let count = packet.len().div_ceil(room).max(1);
    let per = packet.len().div_ceil(count);
    let id = (id & ID_MASK).to_le_bytes();
    for (i, data) in packet.chunks(per).enumerate() {
        let offset = i * per;
        let last = offset + data.len() == packet.len();
        buf[0] = if last { LAST } else { MORE };
        buf[1..4].copy_from_slice(&id[..3]);
        buf[4..6].copy_from_slice(&(offset as u16).to_le_bytes());
        buf[6..8].copy_from_slice(&(data.len() as u16).to_le_bytes());
        buf[HEADER_LEN..HEADER_LEN + data.len()].copy_from_slice(data);
        send(&mut buf[..HEADER_LEN + data.len()]);
    }
}

/// A fragment, parsed from a decrypted payload.
#[derive(Debug, PartialEq, Eq)]
pub struct Fragment<'a> {
    pub id: u32,
    pub offset: usize,
    pub last: bool,
    pub data: &'a [u8],
}

/// Parse a payload whose high nibble is 3. `None` if it's malformed: an
/// unknown type, too short, or with padding that isn't all zeros.
pub fn parse(payload: &[u8]) -> Option<Fragment<'_>> {
    let header = payload.get(..HEADER_LEN)?;
    let last = match header[0] {
        MORE => false,
        LAST => true,
        _ => return None,
    };
    let id = u32::from_le_bytes([header[1], header[2], header[3], 0]);
    let offset = usize::from(u16::from_le_bytes([header[4], header[5]]));
    let len = usize::from(u16::from_le_bytes([header[6], header[7]]));
    let (data, padding) = payload[HEADER_LEN..].split_at_checked(len)?;
    padding.iter().all(|&b| b == 0).then_some(Fragment {
        id,
        offset,
        last,
        data,
    })
}

/// What became of a fragment.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Stored; the packet isn't complete yet.
    Stored,
    /// The packet is complete: `len` bytes, copied to the caller's buffer;
    /// `ce` if any of its fragments was marked.
    Complete { len: usize, ce: bool },
    /// The fragment didn't fit the packet (beyond 1280 bytes, overlapping
    /// another fragment, past where the packet ends, or empty): the whole
    /// packet is dropped.
    Dropped,
}

/// A packet being reassembled.
struct Slot {
    open: bool,
    id: u32,
    /// When its first fragment arrived.
    started: u64,
    buf: [u8; MAX_PACKET],
    /// Which bytes arrived, one bit each.
    have: [u64; MAX_PACKET / 64],
    /// How many bytes arrived.
    received: usize,
    /// Where the packet ends, once the last fragment arrived.
    end: Option<usize>,
    /// The furthest any fragment reached.
    reach: usize,
    /// Whether any fragment arrived marked as congestion experienced.
    ce: bool,
}

impl Slot {
    const EMPTY: Slot = Slot {
        open: false,
        id: 0,
        started: 0,
        buf: [0; MAX_PACKET],
        have: [0; MAX_PACKET / 64],
        received: 0,
        end: None,
        reach: 0,
        ce: false,
    };

    fn start(&mut self, id: u32, tick: u64) {
        self.open = true;
        self.id = id;
        self.started = tick;
        self.have = [0; MAX_PACKET / 64];
        self.received = 0;
        self.end = None;
        self.reach = 0;
        self.ce = false;
    }

    fn add(&mut self, fragment: &Fragment, ce: bool, out: &mut [u8]) -> Outcome {
        let start = fragment.offset;
        let end = start + fragment.data.len();
        let fits = !fragment.data.is_empty()
            && end <= MAX_PACKET
            && self
                .end
                .is_none_or(|e| end <= e && (!fragment.last || end == e))
            && (!fragment.last || (self.end.is_none() && end >= self.reach))
            && (start..end).all(|i| self.have[i / 64] & (1 << (i % 64)) == 0);
        if !fits {
            self.open = false;
            return Outcome::Dropped;
        }
        for i in start..end {
            self.have[i / 64] |= 1 << (i % 64);
        }
        self.buf[start..end].copy_from_slice(fragment.data);
        self.received += fragment.data.len();
        self.reach = self.reach.max(end);
        self.ce |= ce;
        if fragment.last {
            self.end = Some(end);
        }
        match self.end {
            Some(len) if self.received == len => {
                out[..len].copy_from_slice(&self.buf[..len]);
                self.open = false;
                Outcome::Complete { len, ce: self.ce }
            }
            _ => Outcome::Stored,
        }
    }
}

/// The packets in progress of one tunnel.
struct Entry {
    /// The tunnel's local ID, if the entry is in use.
    tunnel: Option<u32>,
    /// When it last got a fragment.
    used: u64,
    slots: [Slot; SLOTS],
}

/// Reassembly for one receive pipeline (see the module documentation).
pub struct Reassembly {
    entries: Box<[Entry]>,
}

impl Reassembly {
    /// Allocate it, once per pipeline.
    pub fn new() -> Box<Reassembly> {
        let entries = (0..TUNNELS)
            .map(|_| Entry {
                tunnel: None,
                used: 0,
                slots: [Slot::EMPTY; SLOTS],
            })
            .collect();
        Box::new(Reassembly { entries })
    }

    /// Add a fragment that arrived at `tick` through the tunnel with local
    /// ID `tunnel`, marked `ce` or not. A complete packet is copied into
    /// `out`, which must hold `MAX_PACKET` bytes.
    pub fn add(
        &mut self,
        tunnel: u32,
        fragment: &Fragment,
        ce: bool,
        tick: u64,
        out: &mut [u8],
    ) -> Outcome {
        let entry = self.entry(tunnel, tick);
        // packets that took too long are given up
        for slot in &mut entry.slots {
            if slot.open && tick.saturating_sub(slot.started) > TIMEOUT_TICKS {
                slot.open = false;
            }
        }
        let id = fragment.id & ID_MASK;
        let index = match entry.slots.iter().position(|s| s.open && s.id == id) {
            Some(index) => index,
            None => {
                // a free slot, or else the oldest packet's
                let index =
                    entry.slots.iter().position(|s| !s.open).unwrap_or_else(|| {
                        (0..SLOTS).min_by_key(|&i| entry.slots[i].started).unwrap()
                    });
                entry.slots[index].start(id, tick);
                index
            }
        };
        entry.slots[index].add(fragment, ce, out)
    }

    /// The entry of `tunnel`: its own, or a free one, or else the one used
    /// least recently.
    fn entry(&mut self, tunnel: u32, tick: u64) -> &mut Entry {
        let index = self
            .entries
            .iter()
            .position(|e| e.tunnel == Some(tunnel))
            .unwrap_or_else(|| {
                let index = self
                    .entries
                    .iter()
                    .position(|e| e.tunnel.is_none())
                    .unwrap_or_else(|| {
                        (0..self.entries.len())
                            .min_by_key(|&i| self.entries[i].used)
                            .unwrap()
                    });
                let entry = &mut self.entries[index];
                entry.tunnel = Some(tunnel);
                for slot in &mut entry.slots {
                    slot.open = false;
                }
                index
            });
        let entry = &mut self.entries[index];
        entry.used = tick;
        entry
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fragments(packet: &[u8], id: u32, limit: usize) -> Vec<Vec<u8>> {
        let mut buf = vec![0; limit];
        let mut out = Vec::new();
        split(packet, id, limit, &mut buf, |f| out.push(f.to_vec()));
        out
    }

    fn packet(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 7 + 3) as u8).collect()
    }

    #[test]
    fn splits_into_few_fragments_of_about_equal_size() {
        let p = packet(1280);
        let f = fragments(&p, 0x0123_4567, 1189);
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].len(), HEADER_LEN + 640);
        assert_eq!(f[1].len(), HEADER_LEN + 640);
        assert_eq!(&f[0][..8], &[MORE, 0x67, 0x45, 0x23, 0, 0, 0x80, 2]);
        assert_eq!(&f[1][..8], &[LAST, 0x67, 0x45, 0x23, 0x80, 2, 0x80, 2]);
        // the smallest limit: three
        let f = fragments(&p, 1, 461);
        assert_eq!(f.len(), 3);
        assert!(f.iter().all(|f| f.len() <= 461));
        // sizes differ by at most one... or the remainder
        let f = fragments(&packet(1001), 1, 508);
        let lens: Vec<_> = f.iter().map(|f| f.len() - HEADER_LEN).collect();
        assert_eq!(lens, [334, 334, 333]);
    }

    #[test]
    fn parses_what_it_splits() {
        let p = packet(1000);
        let f = fragments(&p, 5, 600);
        let mut padded = f[1].clone();
        padded.extend([0; 7]);
        let parsed = parse(&padded).unwrap();
        assert_eq!(
            parsed,
            Fragment {
                id: 5,
                offset: 500,
                last: true,
                data: &p[500..],
            }
        );
        // padding must be zeros, the type known, the length within
        padded.push(1);
        assert_eq!(parse(&padded), None);
        let mut other = f[0].clone();
        other[0] = 0x32;
        assert_eq!(parse(&other), None);
        assert_eq!(parse(&f[0][..f[0].len() - 1]), None);
        assert_eq!(parse(&f[0][..7]), None);
    }

    fn add_all(r: &mut Reassembly, frags: &[Vec<u8>], tick: u64, out: &mut [u8]) -> Vec<Outcome> {
        frags
            .iter()
            .map(|f| r.add(7, &parse(f).unwrap(), false, tick, out))
            .collect()
    }

    #[test]
    fn reassembles_in_any_order() {
        let p = packet(1280);
        let mut f = fragments(&p, 9, 461);
        f.reverse();
        let mut r = Reassembly::new();
        let mut out = [0; MAX_PACKET];
        let outcomes = add_all(&mut r, &f, 0, &mut out);
        assert_eq!(
            outcomes,
            [
                Outcome::Stored,
                Outcome::Stored,
                Outcome::Complete {
                    len: 1280,
                    ce: false
                }
            ]
        );
        assert_eq!(&out[..], &p[..]);
    }

    #[test]
    fn a_congestion_mark_on_any_fragment_marks_the_packet() {
        let p = packet(900);
        let f = fragments(&p, 1, 500);
        let mut r = Reassembly::new();
        let mut out = [0; MAX_PACKET];
        assert_eq!(
            r.add(7, &parse(&f[0]).unwrap(), true, 0, &mut out),
            Outcome::Stored
        );
        assert_eq!(
            r.add(7, &parse(&f[1]).unwrap(), false, 0, &mut out),
            Outcome::Complete { len: 900, ce: true }
        );
        // and the mark doesn't stay for the slot's next packet
        let f = fragments(&p, 2, 500);
        assert_eq!(
            add_all(&mut r, &f, 0, &mut out)[1],
            Outcome::Complete {
                len: 900,
                ce: false
            }
        );
    }

    #[test]
    fn drops_packets_whose_fragments_dont_fit() {
        let mut out = [0; MAX_PACKET];
        let frag = |offset: u16, len: u16, last: bool| {
            let mut b = vec![if last { LAST } else { MORE }, 1, 0, 0];
            b.extend(offset.to_le_bytes());
            b.extend(len.to_le_bytes());
            b.extend(vec![0xab; usize::from(len)]);
            b
        };
        let cases: Vec<Vec<Vec<u8>>> = vec![
            // overlapping
            vec![frag(0, 600, false), frag(599, 600, true)],
            // beyond 1280 bytes
            vec![frag(1000, 281, true)],
            // past where the last fragment said the packet ends
            vec![frag(100, 500, true), frag(600, 10, false)],
            // a last fragment that ends before data that arrived
            vec![frag(600, 600, false), frag(0, 500, true)],
            // two last fragments
            vec![frag(600, 600, true), frag(0, 600, true)],
            // no data
            vec![frag(0, 0, false)],
        ];
        for case in cases {
            let mut r = Reassembly::new();
            let outcomes = add_all(&mut r, &case, 0, &mut out);
            assert_eq!(outcomes.last(), Some(&Outcome::Dropped), "{outcomes:?}");
            // the packet is gone: a valid fragment starts it over
            assert_eq!(
                add_all(&mut r, &[frag(0, 100, false)], 0, &mut out),
                [Outcome::Stored]
            );
        }
        // a duplicate drops the packet, too (the replay window keeps the
        // peer's own duplicates out)
        let mut r = Reassembly::new();
        let f = fragments(&packet(1000), 3, 600);
        let dup = [f[0].clone(), f[0].clone()];
        assert_eq!(add_all(&mut r, &dup, 0, &mut out)[1], Outcome::Dropped);
    }

    #[test]
    fn at_most_four_packets_per_tunnel_for_at_most_a_second() {
        let mut out = [0; MAX_PACKET];
        let mut r = Reassembly::new();
        let firsts: Vec<_> = (0..5).map(|id| fragments(&packet(1000), id, 600)).collect();
        for (id, f) in firsts.iter().enumerate() {
            let tick = id as u64;
            assert_eq!(
                r.add(7, &parse(&f[0]).unwrap(), false, tick, &mut out),
                Outcome::Stored
            );
        }
        // the fifth replaced the oldest, the first: its rest starts over
        assert_eq!(
            r.add(7, &parse(&firsts[0][1]).unwrap(), false, 5, &mut out),
            Outcome::Stored
        );
        // the third completes
        assert_eq!(
            r.add(7, &parse(&firsts[2][1]).unwrap(), false, 5, &mut out),
            Outcome::Complete {
                len: 1000,
                ce: false
            }
        );
        // after a second, the rest is forgotten
        let later = 5 + TIMEOUT_TICKS + 1;
        assert_eq!(
            r.add(7, &parse(&firsts[3][1]).unwrap(), false, later, &mut out),
            Outcome::Stored
        );
        assert_eq!(r.entries[0].slots.iter().filter(|s| s.open).count(), 1);
    }

    #[test]
    fn tunnels_reassemble_apart_and_the_least_recent_one_goes() {
        let mut out = [0; MAX_PACKET];
        let mut r = Reassembly::new();
        let f = fragments(&packet(1000), 1, 600);
        let first = parse(&f[0]).unwrap();
        let rest = parse(&f[1]).unwrap();
        // the same packet ID from two tunnels: two packets
        assert_eq!(r.add(1, &first, false, 0, &mut out), Outcome::Stored);
        assert_eq!(r.add(2, &first, false, 0, &mut out), Outcome::Stored);
        assert!(matches!(
            r.add(1, &rest, false, 1, &mut out),
            Outcome::Complete { .. }
        ));
        // more tunnels than entries: tunnel 2's is used least recently
        for tunnel in 3..3 + TUNNELS as u32 - 1 {
            assert_eq!(r.add(tunnel, &first, false, 2, &mut out), Outcome::Stored);
        }
        assert_eq!(r.add(100, &first, false, 3, &mut out), Outcome::Stored);
        assert_eq!(r.add(2, &rest, false, 3, &mut out), Outcome::Stored);
    }
}

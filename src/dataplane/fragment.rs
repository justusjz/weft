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

/// A packet being reassembled.
struct Slot {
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

/// Reassembly for one tunnel.
#[derive(Default)]
pub struct Reassembly {
    slots: Vec<Slot>,
}

impl Reassembly {
    /// Add a fragment that arrived at `tick`, marked `ce` or not. A complete
    /// packet is copied into `out`, which must hold `MAX_PACKET` bytes.
    pub fn add(&mut self, fragment: &Fragment, ce: bool, tick: u64, out: &mut [u8]) -> Outcome {
        let expired = |slot: &Slot| tick.saturating_sub(slot.started) > TIMEOUT_TICKS;
        self.slots.retain(|slot| !expired(slot));
        let index = match self.slots.iter().position(|s| s.id == fragment.id) {
            Some(index) => index,
            None => {
                if self.slots.len() >= SLOTS {
                    // a further one replaces the oldest
                    let oldest = (0..self.slots.len())
                        .min_by_key(|&i| self.slots[i].started)
                        .unwrap();
                    self.slots.swap_remove(oldest);
                }
                self.slots.push(Slot {
                    id: fragment.id,
                    started: tick,
                    buf: [0; MAX_PACKET],
                    have: [0; MAX_PACKET / 64],
                    received: 0,
                    end: None,
                    reach: 0,
                    ce: false,
                });
                self.slots.len() - 1
            }
        };
        let slot = &mut self.slots[index];
        let start = fragment.offset;
        let end = start + fragment.data.len();
        let fits = !fragment.data.is_empty()
            && end <= MAX_PACKET
            && slot
                .end
                .is_none_or(|e| end <= e && (!fragment.last || end == e))
            && (!fragment.last || end >= slot.reach)
            && (start..end).all(|i| slot.have[i / 64] & (1 << (i % 64)) == 0);
        if !fits {
            self.slots.swap_remove(index);
            return Outcome::Dropped;
        }
        for i in start..end {
            slot.have[i / 64] |= 1 << (i % 64);
        }
        slot.buf[start..end].copy_from_slice(fragment.data);
        slot.received += fragment.data.len();
        slot.reach = slot.reach.max(end);
        slot.ce |= ce;
        if fragment.last {
            slot.end = Some(end);
        }
        match slot.end {
            Some(len) if slot.received == len => {
                out[..len].copy_from_slice(&slot.buf[..len]);
                let ce = slot.ce;
                self.slots.swap_remove(index);
                Outcome::Complete { len, ce }
            }
            _ => Outcome::Stored,
        }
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
            .map(|f| r.add(&parse(f).unwrap(), false, tick, out))
            .collect()
    }

    #[test]
    fn reassembles_in_any_order() {
        let p = packet(1280);
        let mut f = fragments(&p, 9, 461);
        f.reverse();
        let mut r = Reassembly::default();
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
        assert!(r.slots.is_empty());
    }

    #[test]
    fn a_congestion_mark_on_any_fragment_marks_the_packet() {
        let p = packet(900);
        let f = fragments(&p, 1, 500);
        let mut r = Reassembly::default();
        let mut out = [0; MAX_PACKET];
        assert_eq!(
            r.add(&parse(&f[0]).unwrap(), true, 0, &mut out),
            Outcome::Stored
        );
        assert_eq!(
            r.add(&parse(&f[1]).unwrap(), false, 0, &mut out),
            Outcome::Complete { len: 900, ce: true }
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
            let mut r = Reassembly::default();
            let outcomes = add_all(&mut r, &case, 0, &mut out);
            assert_eq!(outcomes.last(), Some(&Outcome::Dropped), "{outcomes:?}");
            assert!(r.slots.is_empty());
        }
        // a duplicate drops the packet, too (the replay window keeps the
        // peer's own duplicates out)
        let mut r = Reassembly::default();
        let f = fragments(&packet(1000), 3, 600);
        let dup = [f[0].clone(), f[0].clone()];
        assert_eq!(add_all(&mut r, &dup, 0, &mut out)[1], Outcome::Dropped);
    }

    #[test]
    fn at_most_four_packets_for_at_most_a_second() {
        let mut out = [0; MAX_PACKET];
        let mut r = Reassembly::default();
        let firsts: Vec<_> = (0..5).map(|id| fragments(&packet(1000), id, 600)).collect();
        for (id, f) in firsts.iter().enumerate() {
            let tick = id as u64;
            assert_eq!(
                r.add(&parse(&f[0]).unwrap(), false, tick, &mut out),
                Outcome::Stored
            );
        }
        // the fifth replaced the oldest, the first
        assert_eq!(r.slots.len(), SLOTS);
        assert!(r.slots.iter().all(|s| s.id != 0));
        assert_eq!(
            r.add(&parse(&firsts[0][1]).unwrap(), false, 5, &mut out),
            Outcome::Stored
        );
        // the second completes
        assert_eq!(
            r.add(&parse(&firsts[2][1]).unwrap(), false, 5, &mut out),
            Outcome::Complete {
                len: 1000,
                ce: false
            }
        );
        // after a second, the rest is forgotten
        let later = 5 + TIMEOUT_TICKS + 1;
        assert_eq!(
            r.add(&parse(&firsts[3][1]).unwrap(), false, later, &mut out),
            Outcome::Stored
        );
        assert_eq!(r.slots.len(), 1);
    }
}

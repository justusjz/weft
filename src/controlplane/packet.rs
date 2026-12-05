//! Encoding and decoding of handshake transport packets (see
//! `docs/wire-format.md`, "Handshake Packets").

pub const OUTER_PACKET_TYPE_HANDSHAKE: u8 = 1;
pub const HEADER_LEN: usize = 28;
/// The most payload a fragment may carry. Senders use it for every fragment
/// except the last one of a message.
pub const FRAGMENT_PAYLOAD: usize = 1200;
/// The payload of fragments when one of a handshake's paths goes through a
/// relay: a relayed handshake packet then carries 1100 + 32 bytes, its relayed
/// datagram 1151 (1152 padded), the outer data packet 1184, which fits into
/// an IPv6 packet of 1232 bytes, within the minimum MTU of 1280.
pub const RELAYED_FRAGMENT_PAYLOAD: usize = 1100;
/// The least payload of a fragment that isn't a message's last one.
/// Receivers accept any size in between, the same for all of a message's
/// fragments but the last, so that senders can use smaller fragments on
/// paths that need them (see "Fragments" in docs/wire-format.md).
pub const MIN_FRAGMENT_PAYLOAD: usize = 512;
/// The largest handshake packet: a full fragment.
pub const MAX_PACKET_LEN: usize = HEADER_LEN + 4 + FRAGMENT_PAYLOAD;
const _: () = assert!(MAX_PACKET_LEN == 1232);

pub type HandshakeId = [u8; 8];
/// The responder's proof that the initiator receives packets at an
/// endpoint (see "Tokens" in docs/wire-format.md).
pub type Token = [u8; 16];

/// No token (yet).
pub const NO_TOKEN: Token = [0; 16];

const KIND_FRAGMENT: u8 = 0;
const KIND_ACK: u8 = 1;
const KIND_COOKIE: u8 = 2;
const KIND_REJECT: u8 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// Message number: 1, 2 or 3.
    pub message: u8,
    pub handshake_id: HandshakeId,
    pub token: Token,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Body<'a> {
    Fragment {
        index: u16,
        count: u16,
        payload: &'a [u8],
    },
    Ack {
        count: u16,
        bitmap: &'a [u8],
    },
    Cookie,
    /// The responder won't continue the handshake (unauthenticated).
    Reject {
        reason: u8,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet<'a> {
    pub header: Header,
    pub body: Body<'a>,
}

/// Number of fragments needed for a message of `len` bytes, with `size`
/// bytes per fragment (at least one).
pub fn fragment_count(len: usize, size: usize) -> usize {
    len.div_ceil(size).max(1)
}

/// Length of the ACK bitmap for a message with `count` fragments.
pub fn bitmap_len(count: u16) -> usize {
    usize::from(count).div_ceil(8)
}

impl<'a> Packet<'a> {
    /// Parse a handshake packet. Returns `None` for anything malformed.
    pub fn parse(data: &'a [u8]) -> Option<Packet<'a>> {
        // the reserved byte must be zero, so that a later version can give
        // it a meaning we don't silently misread
        if data.len() < HEADER_LEN || data[0] != OUTER_PACKET_TYPE_HANDSHAKE || data[3] != 0 {
            return None;
        }
        let message = data[2];
        if !(1..=3).contains(&message) {
            return None;
        }
        let header = Header {
            message,
            handshake_id: data[4..12].try_into().unwrap(),
            token: data[12..28].try_into().unwrap(),
        };
        let rest = &data[HEADER_LEN..];
        let body = match data[1] {
            KIND_FRAGMENT => {
                let (fields, payload) = rest.split_at_checked(4)?;
                let index = u16::from_le_bytes([fields[0], fields[1]]);
                let count = u16::from_le_bytes([fields[2], fields[3]]);
                let last = count.checked_sub(1)?;
                // whether all fragments but the last have the same size
                // is up to the reassembly
                let valid_len = if index < last {
                    (MIN_FRAGMENT_PAYLOAD..=FRAGMENT_PAYLOAD).contains(&payload.len())
                } else {
                    index == last
                        && payload.len() <= FRAGMENT_PAYLOAD
                        && (count == 1 || !payload.is_empty())
                };
                if !valid_len {
                    return None;
                }
                Body::Fragment {
                    index,
                    count,
                    payload,
                }
            }
            KIND_ACK => {
                let (fields, bitmap) = rest.split_at_checked(2)?;
                let count = u16::from_le_bytes([fields[0], fields[1]]);
                if count == 0 || bitmap.len() != bitmap_len(count) {
                    return None;
                }
                // the bits past the last fragment are reserved, too
                let used = (u32::from(count) - 1) % 8 + 1;
                if bitmap[bitmap.len() - 1].checked_shr(used).unwrap_or(0) != 0 {
                    return None;
                }
                Body::Ack { count, bitmap }
            }
            KIND_COOKIE if rest.is_empty() => Body::Cookie,
            KIND_REJECT if rest.len() == 1 => Body::Reject { reason: rest[0] },
            _ => return None,
        };
        Some(Packet { header, body })
    }

    /// Append the encoded packet to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let kind = match self.body {
            Body::Fragment { .. } => KIND_FRAGMENT,
            Body::Ack { .. } => KIND_ACK,
            Body::Cookie => KIND_COOKIE,
            Body::Reject { .. } => KIND_REJECT,
        };
        out.extend_from_slice(&[OUTER_PACKET_TYPE_HANDSHAKE, kind, self.header.message, 0]);
        out.extend_from_slice(&self.header.handshake_id);
        out.extend_from_slice(&self.header.token);
        match self.body {
            Body::Fragment {
                index,
                count,
                payload,
            } => {
                out.extend_from_slice(&index.to_le_bytes());
                out.extend_from_slice(&count.to_le_bytes());
                out.extend_from_slice(payload);
            }
            Body::Ack { count, bitmap } => {
                out.extend_from_slice(&count.to_le_bytes());
                out.extend_from_slice(bitmap);
            }
            Body::Cookie => {}
            Body::Reject { reason } => out.push(reason),
        }
    }

    pub fn to_vec(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MAX_PACKET_LEN);
        self.encode(&mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> Header {
        Header {
            message: 2,
            handshake_id: [1; 8],
            token: [3; 16],
        }
    }

    #[test]
    fn roundtrips() {
        let payload = [9u8; FRAGMENT_PAYLOAD];
        let bitmap = [0b1010_0101, 0b1];
        let packets = [
            Packet {
                header: header(),
                body: Body::Fragment {
                    index: 0,
                    count: 3,
                    payload: &payload,
                },
            },
            Packet {
                header: header(),
                body: Body::Fragment {
                    index: 2,
                    count: 3,
                    payload: &payload[..5],
                },
            },
            Packet {
                header: header(),
                body: Body::Ack {
                    count: 9,
                    bitmap: &bitmap,
                },
            },
            Packet {
                header: header(),
                body: Body::Cookie,
            },
            Packet {
                header: header(),
                body: Body::Reject { reason: 2 },
            },
        ];
        for p in packets {
            let bytes = p.to_vec();
            assert!(bytes.len() <= MAX_PACKET_LEN);
            assert_eq!(Packet::parse(&bytes), Some(p));
        }
    }

    #[test]
    fn header_layout() {
        let bytes = Packet {
            header: header(),
            body: Body::Cookie,
        }
        .to_vec();
        assert_eq!(bytes.len(), HEADER_LEN);
        assert_eq!(&bytes[..4], &[1, 2, 2, 0]);
        assert_eq!(&bytes[4..12], &[1; 8]);
        assert_eq!(&bytes[12..28], &[3; 16]);
    }

    #[test]
    fn rejects_malformed() {
        let full = [0u8; FRAGMENT_PAYLOAD];
        let fragment = |index, count, payload: &[u8]| {
            Packet {
                header: header(),
                body: Body::Fragment {
                    index,
                    count,
                    payload,
                },
            }
            .to_vec()
        };
        // a non-last fragment must be full
        assert!(Packet::parse(&fragment(0, 2, &full[..10])).is_none());
        // index out of range, zero count, oversized payload
        assert!(Packet::parse(&fragment(2, 2, &full[..10])).is_none());
        assert!(Packet::parse(&fragment(0, 0, &full[..10])).is_none());
        let mut big = fragment(0, 1, &full);
        big.push(0);
        assert!(Packet::parse(&big).is_none());
        // wrong bitmap length
        let ack = Packet {
            header: header(),
            body: Body::Ack {
                count: 9,
                bitmap: &[0],
            },
        }
        .to_vec();
        assert!(Packet::parse(&ack).is_none());
        // bits past the last fragment must be zero: 9 fragments use one bit
        // of the second byte, 8 all bits of the only one
        let ack = |count: u16, bitmap: &[u8]| {
            Packet {
                header: header(),
                body: Body::Ack { count, bitmap },
            }
            .to_vec()
        };
        assert!(Packet::parse(&ack(9, &[0xff, 0x01])).is_some());
        assert!(Packet::parse(&ack(9, &[0xff, 0x02])).is_none());
        assert!(Packet::parse(&ack(8, &[0xff])).is_some());
        assert!(Packet::parse(&ack(1, &[0x01])).is_some());
        assert!(Packet::parse(&ack(1, &[0x81])).is_none());
        // bad outer type, kind, message number, truncation
        let mut p = fragment(0, 1, b"x");
        p[0] = 3;
        assert!(Packet::parse(&p).is_none());
        let mut p = fragment(0, 1, b"x");
        p[1] = 7;
        assert!(Packet::parse(&p).is_none());
        let mut p = fragment(0, 1, b"x");
        p[2] = 4;
        assert!(Packet::parse(&p).is_none());
        // the reserved byte must be zero
        let mut p = fragment(0, 1, b"x");
        p[3] = 1;
        assert!(Packet::parse(&p).is_none());
        assert!(Packet::parse(&fragment(0, 1, b"x")[..HEADER_LEN + 2]).is_none());
        // cookie packets have no body
        let mut c = Packet {
            header: header(),
            body: Body::Cookie,
        }
        .to_vec();
        c.push(0);
        assert!(Packet::parse(&c).is_none());
    }

    #[test]
    fn counts() {
        assert_eq!(fragment_count(0, FRAGMENT_PAYLOAD), 1);
        assert_eq!(fragment_count(FRAGMENT_PAYLOAD, FRAGMENT_PAYLOAD), 1);
        assert_eq!(fragment_count(FRAGMENT_PAYLOAD + 1, FRAGMENT_PAYLOAD), 2);
        assert_eq!(bitmap_len(1), 1);
        assert_eq!(bitmap_len(8), 1);
        assert_eq!(bitmap_len(9), 2);
    }
}

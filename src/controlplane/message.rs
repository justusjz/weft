//! Control messages sent through tunnels (see `docs/wire-format.md`,
//! "Control Messages"): a payload starting with the type byte `0x10`,
//! followed by a CBOR map with integer keys.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

use arrayvec::ArrayVec;

use crate::{
    controlplane::cert::MAX_SEGMENT_NAME, dataplane::multicast::MAX_NODES, util::cbor::Value,
};

/// The first payload byte of a control message.
pub const PAYLOAD_TYPE: u8 = 0x10;

const KEY_TYPE: u64 = 0;
const KEY_OVERLAY: u64 = 1;
const KEY_ADDRS: u64 = 2;
const KEY_RELAYS: u64 = 3;
const KEY_NODE: u64 = 4;
const KEY_SEQ: u64 = 5;
const KEY_SIZE: u64 = 6;
const KEY_INTERVAL: u64 = 7;
const KEY_ADDR: u64 = 8;
const KEY_SEGMENT: u64 = 9;
const KEY_MEMBERS: u64 = 10;
const KEY_CONNECT: u64 = 11;

const TYPE_REPORT: u64 = 1;
const TYPE_QUERY: u64 = 2;
const TYPE_ANSWER: u64 = 3;
const TYPE_PUNCH: u64 = 4;
const TYPE_RELAY_REGISTER: u64 = 5;
const TYPE_NOT_A_RELAY: u64 = 6;
const TYPE_CLOSE: u64 = 7;
const TYPE_PROBE: u64 = 8;
const TYPE_PROBE_ACK: u64 = 9;
const TYPE_RELAY_TOO_BIG: u64 = 10;
const TYPE_REPORT_ACK: u64 = 11;
const TYPE_SEGMENT_QUERY: u64 = 12;
const TYPE_SEGMENT_ANSWER: u64 = 13;

/// Encoded size of an underlay address: IPv6 (IPv4 as IPv4-mapped) and
/// the port in big endian.
const ADDR_LEN: usize = 18;
/// At most this many addresses (underlay addresses, or overlay addresses of
/// relays) per list. Initiators try all of a peer's addresses and relays at
/// once, so this also bounds how many destinations a node can make others
/// send handshakes to (see "Lighthouses" in docs/wire-format.md). Receivers
/// ignore further entries rather than dropping the message, so that a later
/// version can raise the limit.
pub const MAX_ADDRS: usize = 8;

/// At most this many members per SegmentAnswer: as many nodes as a
/// segment has (see `multicast::MAX_NODES`; lighthouses leave out the
/// asking node, so they send one less). Receivers ignore further entries,
/// as for the other lists.
pub const MAX_SEGMENT_MEMBERS: usize = MAX_NODES;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// Node → lighthouse: underlay addresses we can be reached at, in
    /// addition to the one the lighthouse sees, and our relays. `interval`:
    /// seconds until our next Report.
    Report {
        addrs: Vec<SocketAddr>,
        relays: Vec<Ipv6Addr>,
        interval: u32,
    },
    /// Lighthouse → node: the answer to a Report, which the lighthouse
    /// kept. `addr`: where it came from, as the lighthouse sees it (`None`
    /// if the tunnel is relayed).
    ReportAck { addr: Option<SocketAddr> },
    /// Node → lighthouse: where can `overlay` be reached? With `connect`,
    /// the node can't send UDP: have `overlay` connect to it (see "Reverse
    /// Connects" in docs/wire-format.md).
    Query { overlay: Ipv6Addr, connect: bool },
    /// Lighthouse → node: `overlay` (as queried) belongs to the node `node`
    /// (its overlay address), which can be reached at `addrs` and through
    /// `relays` (both empty if unknown).
    Answer {
        overlay: Ipv6Addr,
        node: Ipv6Addr,
        addrs: Vec<SocketAddr>,
        relays: Vec<Ipv6Addr>,
    },
    /// Lighthouse → node: `overlay` at `addrs` is about to contact you;
    /// send it a few packets so that your NAT lets its handshake in. With
    /// `connect`, it can't: connect to it yourself, at `addrs` and through
    /// `relays` (its relays).
    Punch {
        overlay: Ipv6Addr,
        addrs: Vec<SocketAddr>,
        relays: Vec<Ipv6Addr>,
        connect: bool,
    },
    /// Node → relay: I use you as my relay; forward datagrams to me.
    RelayRegister,
    /// Relay → node: I'm not a relay (answer to `RelayRegister`).
    NotARelay,
    /// Either way: I removed the tunnel this arrived on (shutting down, or
    /// you're not trusted anymore); remove it too.
    Close,
    /// Either way: answer right away along the path this arrived on,
    /// without moving the tunnel there (see "Path Migration" in
    /// docs/wire-format.md): with a keepalive, or with a `ProbeAck` if it
    /// has a sequence number (see "Path MTU").
    Probe { seq: Option<u32> },
    /// The answer to a Probe with a sequence number.
    ProbeAck { seq: u32 },
    /// Relay → node: my tunnel to `overlay` takes at most `size` bytes of
    /// inner datagram (see "Through Relays" in docs/wire-format.md).
    RelayTooBig { overlay: Ipv6Addr, size: u16 },
    /// Node → lighthouse: who is in `segment` (which my certificate
    /// lists)?
    SegmentQuery { segment: String },
    /// Lighthouse → node: the other members of `segment` (overlay
    /// addresses), at most `MAX_SEGMENT_MEMBERS`; empty if the node isn't
    /// one of the segment's members itself.
    SegmentAnswer {
        segment: String,
        members: Vec<Ipv6Addr>,
    },
}

/// The longest encoding of a RelayTooBig (see `relay_too_big`).
pub const RELAY_TOO_BIG_LEN: usize = 1 + 1 + 2 + 2 + 16 + 1 + 3;

/// A RelayTooBig, encoded like `Message::encode` does, without allocating:
/// relays send it from the data plane.
pub fn relay_too_big(overlay: Ipv6Addr, size: u16) -> ArrayVec<u8, RELAY_TOO_BIG_LEN> {
    let mut out = ArrayVec::new();
    // the type byte, a map of 3: type 10, overlay (bytes of 16), size
    out.extend([PAYLOAD_TYPE, 0xa3]);
    out.extend([KEY_TYPE as u8, TYPE_RELAY_TOO_BIG as u8]);
    out.extend([KEY_OVERLAY as u8, 0x50]);
    out.extend(overlay.octets());
    out.push(KEY_SIZE as u8);
    // an unsigned integer in its shortest form
    match size {
        0..24 => out.push(size as u8),
        24..256 => out.extend([0x18, size as u8]),
        _ => out.extend([0x19, (size >> 8) as u8, size as u8]),
    }
    out
}

/// The sequence number of a decrypted payload (including the type byte)
/// that is a Probe, which must not move the tunnel's endpoint: `Some(None)`
/// for a Probe without one, `None` for anything else.
pub fn probe_seq(payload: &[u8]) -> Option<Option<u32>> {
    if payload.first() != Some(&PAYLOAD_TYPE) {
        return None;
    }
    match Message::decode(&payload[1..])? {
        Message::Probe { seq } => Some(seq),
        _ => None,
    }
}

/// Whether a decrypted payload (including the type byte) is a ProbeAck,
/// which doesn't count as data.
pub fn is_probe_ack(payload: &[u8]) -> bool {
    payload.first() == Some(&PAYLOAD_TYPE)
        && matches!(
            Message::decode(&payload[1..]),
            Some(Message::ProbeAck { .. })
        )
}

fn decode_seq(value: Option<&Value>) -> Option<u32> {
    value?.as_uint()
}

fn encode_addr(addr: &SocketAddr) -> Value<'static> {
    let ip = match addr {
        SocketAddr::V4(a) => a.ip().to_ipv6_mapped(),
        SocketAddr::V6(a) => *a.ip(),
    };
    let mut bytes = Vec::with_capacity(ADDR_LEN);
    bytes.extend_from_slice(&ip.octets());
    bytes.extend_from_slice(&addr.port().to_be_bytes());
    bytes.into()
}

fn decode_addr(value: &Value) -> Option<SocketAddr> {
    let bytes: &[u8; ADDR_LEN] = value.as_bytes()?.try_into().ok()?;
    let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[..16]).unwrap());
    let port = u16::from_be_bytes([bytes[16], bytes[17]]);
    Some(match ip.to_ipv4_mapped() {
        Some(v4) => SocketAddr::new(v4.into(), port),
        None => SocketAddrV6::new(ip, port, 0, 0).into(),
    })
}

fn encode_addrs(addrs: &[SocketAddr]) -> Value<'static> {
    Value::Array(addrs.iter().take(MAX_ADDRS).map(encode_addr).collect())
}

fn decode_addrs(value: Option<&Value>) -> Option<Vec<SocketAddr>> {
    let array = value?.as_array()?;
    let mut addrs: Vec<SocketAddr> = array
        .iter()
        .take(MAX_ADDRS)
        .map(decode_addr)
        .collect::<Option<_>>()?;
    addrs.retain(is_usable);
    Some(addrs)
}

/// Whether `addr` can be a destination at all: not unspecified, multicast
/// or broadcast, and not port 0. Addresses that pass are taken as they
/// are, loopback and private ones included (other nodes on the same host
/// or LAN use them).
pub fn is_usable(addr: &SocketAddr) -> bool {
    let ip = addr.ip();
    addr.port() != 0
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && ip != IpAddr::V4(Ipv4Addr::BROADCAST)
}

fn encode_overlays(overlays: &[Ipv6Addr]) -> Value<'static> {
    Value::Array(
        overlays
            .iter()
            .take(MAX_ADDRS)
            .map(|o| o.octets().to_vec().into())
            .collect(),
    )
}

/// An optional list of overlay addresses (absent: empty).
fn decode_overlays(value: Option<&Value>) -> Option<Vec<Ipv6Addr>> {
    let Some(value) = value else {
        return Some(Vec::new());
    };
    let array = value.as_array()?;
    array
        .iter()
        .take(MAX_ADDRS)
        .map(|v| decode_overlay(Some(v)))
        .collect()
}

fn decode_overlay(value: Option<&Value>) -> Option<Ipv6Addr> {
    let bytes: [u8; 16] = value?.as_bytes()?.try_into().ok()?;
    Some(Ipv6Addr::from(bytes))
}

impl Message {
    /// The full payload, including the type byte.
    pub fn encode(&self) -> Vec<u8> {
        let mut fields = Vec::new();
        let mut field = |key: u64, value: Value<'static>| fields.push((Value::from(key), value));
        match self {
            Message::Report {
                addrs,
                relays,
                interval,
            } => {
                field(KEY_TYPE, TYPE_REPORT.into());
                field(KEY_ADDRS, encode_addrs(addrs));
                if !relays.is_empty() {
                    field(KEY_RELAYS, encode_overlays(relays));
                }
                field(KEY_INTERVAL, u64::from(*interval).into());
            }
            Message::Query { overlay, connect } => {
                field(KEY_TYPE, TYPE_QUERY.into());
                field(KEY_OVERLAY, overlay.octets().to_vec().into());
                if *connect {
                    field(KEY_CONNECT, true.into());
                }
            }
            Message::Answer {
                overlay,
                node,
                addrs,
                relays,
            } => {
                field(KEY_TYPE, TYPE_ANSWER.into());
                field(KEY_OVERLAY, overlay.octets().to_vec().into());
                if node != overlay {
                    field(KEY_NODE, node.octets().to_vec().into());
                }
                field(KEY_ADDRS, encode_addrs(addrs));
                if !relays.is_empty() {
                    field(KEY_RELAYS, encode_overlays(relays));
                }
            }
            Message::Punch {
                overlay,
                addrs,
                relays,
                connect,
            } => {
                field(KEY_TYPE, TYPE_PUNCH.into());
                field(KEY_OVERLAY, overlay.octets().to_vec().into());
                field(KEY_ADDRS, encode_addrs(addrs));
                if !relays.is_empty() {
                    field(KEY_RELAYS, encode_overlays(relays));
                }
                if *connect {
                    field(KEY_CONNECT, true.into());
                }
            }
            Message::RelayRegister => field(KEY_TYPE, TYPE_RELAY_REGISTER.into()),
            Message::NotARelay => field(KEY_TYPE, TYPE_NOT_A_RELAY.into()),
            Message::Close => field(KEY_TYPE, TYPE_CLOSE.into()),
            Message::Probe { seq } => {
                field(KEY_TYPE, TYPE_PROBE.into());
                if let Some(seq) = seq {
                    field(KEY_SEQ, u64::from(*seq).into());
                }
            }
            Message::ProbeAck { seq } => {
                field(KEY_TYPE, TYPE_PROBE_ACK.into());
                field(KEY_SEQ, u64::from(*seq).into());
            }
            Message::ReportAck { addr } => {
                field(KEY_TYPE, TYPE_REPORT_ACK.into());
                if let Some(addr) = addr {
                    field(KEY_ADDR, encode_addr(addr));
                }
            }
            Message::RelayTooBig { overlay, size } => {
                field(KEY_TYPE, TYPE_RELAY_TOO_BIG.into());
                field(KEY_OVERLAY, overlay.octets().to_vec().into());
                field(KEY_SIZE, u64::from(*size).into());
            }
            Message::SegmentQuery { segment } => {
                field(KEY_TYPE, TYPE_SEGMENT_QUERY.into());
                field(KEY_SEGMENT, Value::from(segment.clone()));
            }
            Message::SegmentAnswer { segment, members } => {
                field(KEY_TYPE, TYPE_SEGMENT_ANSWER.into());
                field(KEY_SEGMENT, Value::from(segment.clone()));
                field(
                    KEY_MEMBERS,
                    Value::Array(
                        members
                            .iter()
                            .take(MAX_SEGMENT_MEMBERS)
                            .map(|m| m.octets().to_vec().into())
                            .collect(),
                    ),
                );
            }
        }
        let mut out = vec![PAYLOAD_TYPE];
        Value::Map(fields).encode_into(&mut out);
        out
    }

    /// Decode a message from the payload after the type byte, which may be
    /// padded with zeros. Returns `None` for malformed messages and unknown
    /// types; unknown keys are ignored.
    pub fn decode(body: &[u8]) -> Option<Message> {
        let value = Value::decode_padded(body)?;
        let get = |key: u64| value.get_uint_key(key);
        let kind: u64 = get(KEY_TYPE)?.as_uint()?;
        Some(match kind {
            TYPE_REPORT => Message::Report {
                addrs: decode_addrs(get(KEY_ADDRS))?,
                relays: decode_overlays(get(KEY_RELAYS))?,
                interval: get(KEY_INTERVAL)?.as_uint()?,
            },
            TYPE_QUERY => Message::Query {
                overlay: decode_overlay(get(KEY_OVERLAY))?,
                connect: decode_connect(get(KEY_CONNECT))?,
            },
            TYPE_ANSWER => {
                let overlay = decode_overlay(get(KEY_OVERLAY))?;
                let node = match get(KEY_NODE) {
                    Some(node) => decode_overlay(Some(node))?,
                    None => overlay,
                };
                Message::Answer {
                    overlay,
                    node,
                    addrs: decode_addrs(get(KEY_ADDRS))?,
                    relays: decode_overlays(get(KEY_RELAYS))?,
                }
            }
            TYPE_PUNCH => Message::Punch {
                overlay: decode_overlay(get(KEY_OVERLAY))?,
                addrs: decode_addrs(get(KEY_ADDRS))?,
                relays: decode_overlays(get(KEY_RELAYS))?,
                connect: decode_connect(get(KEY_CONNECT))?,
            },
            TYPE_RELAY_REGISTER => Message::RelayRegister,
            TYPE_NOT_A_RELAY => Message::NotARelay,
            TYPE_CLOSE => Message::Close,
            TYPE_PROBE => Message::Probe {
                seq: match get(KEY_SEQ) {
                    Some(seq) => Some(decode_seq(Some(seq))?),
                    None => None,
                },
            },
            TYPE_PROBE_ACK => Message::ProbeAck {
                seq: decode_seq(get(KEY_SEQ))?,
            },
            TYPE_RELAY_TOO_BIG => Message::RelayTooBig {
                overlay: decode_overlay(get(KEY_OVERLAY))?,
                size: get(KEY_SIZE)?.as_uint()?,
            },
            TYPE_REPORT_ACK => Message::ReportAck {
                addr: match get(KEY_ADDR) {
                    Some(addr) => Some(decode_addr(addr)?),
                    None => None,
                },
            },
            TYPE_SEGMENT_QUERY => Message::SegmentQuery {
                segment: decode_segment(get(KEY_SEGMENT))?,
            },
            TYPE_SEGMENT_ANSWER => Message::SegmentAnswer {
                segment: decode_segment(get(KEY_SEGMENT))?,
                members: get(KEY_MEMBERS)?
                    .as_array()?
                    .iter()
                    .take(MAX_SEGMENT_MEMBERS)
                    .map(|v| decode_overlay(Some(v)))
                    .collect::<Option<_>>()?,
            },
            _ => return None,
        })
    }
}

/// `connect`: `true`, or absent (no). Anything else is malformed.
fn decode_connect(value: Option<&Value>) -> Option<bool> {
    match value {
        None => Some(false),
        Some(value) => value.as_bool().filter(|&b| b),
    }
}

/// A segment's name: text of 1 to `MAX_SEGMENT_NAME` bytes, as in
/// certificates.
fn decode_segment(value: Option<&Value>) -> Option<String> {
    let name = value?.as_text()?;
    (1..=MAX_SEGMENT_NAME)
        .contains(&name.len())
        .then(|| name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(m: Message) {
        let bytes = m.encode();
        assert_eq!(bytes[0], PAYLOAD_TYPE);
        assert_eq!(Message::decode(&bytes[1..]), Some(m));
    }

    #[test]
    fn segment_limits() {
        // further members are ignored, as in the other lists
        let many: Vec<Ipv6Addr> = (1..=40u16)
            .map(|i| Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, i))
            .collect();
        let mut fields = vec![
            (Value::from(KEY_TYPE), Value::from(TYPE_SEGMENT_ANSWER)),
            (Value::from(KEY_SEGMENT), Value::from("friends")),
            (
                Value::from(KEY_MEMBERS),
                Value::Array(many.iter().map(|m| m.octets().to_vec().into()).collect()),
            ),
        ];
        let decoded = Message::decode(&Value::Map(fields.clone()).encode());
        assert_eq!(
            decoded,
            Some(Message::SegmentAnswer {
                segment: "friends".into(),
                members: many[..MAX_SEGMENT_MEMBERS].to_vec(),
            })
        );
        // names as in certificates
        for name in [String::new(), "x".repeat(MAX_SEGMENT_NAME + 1)] {
            fields[1].1 = Value::from(name);
            assert_eq!(Message::decode(&Value::Map(fields.clone()).encode()), None);
        }
    }

    #[test]
    fn roundtrips() {
        let addrs: Vec<SocketAddr> = vec![
            "192.0.2.1:4242".parse().unwrap(),
            "[2001:db8::1]:4243".parse().unwrap(),
        ];
        let relays: Vec<Ipv6Addr> = vec!["fd00::5".parse().unwrap(), "fd00::6".parse().unwrap()];
        roundtrip(Message::Report {
            addrs: addrs.clone(),
            relays: relays.clone(),
            interval: 10,
        });
        roundtrip(Message::Report {
            addrs: vec![],
            relays: vec![],
            interval: 0,
        });
        roundtrip(Message::ReportAck {
            addr: Some(addrs[0]),
        });
        roundtrip(Message::ReportAck {
            addr: Some(addrs[1]),
        });
        roundtrip(Message::ReportAck { addr: None });
        roundtrip(Message::Query {
            overlay: "fd00::7".parse().unwrap(),
            connect: false,
        });
        roundtrip(Message::Query {
            overlay: "fd00::7".parse().unwrap(),
            connect: true,
        });
        roundtrip(Message::Answer {
            overlay: "fd00::7".parse().unwrap(),
            node: "fd00::7".parse().unwrap(),
            addrs: addrs.clone(),
            relays,
        });
        roundtrip(Message::Answer {
            overlay: "fd00::7".parse().unwrap(),
            node: "fd00::7".parse().unwrap(),
            addrs: addrs.clone(),
            relays: vec![],
        });
        // asked for another of the node's addresses, e.g. an IPv4 one
        roundtrip(Message::Answer {
            overlay: "::ffff:10.42.0.7".parse().unwrap(),
            node: "fd00::7".parse().unwrap(),
            addrs: addrs.clone(),
            relays: vec![],
        });
        roundtrip(Message::Punch {
            overlay: "fd00::8".parse().unwrap(),
            addrs: addrs.clone(),
            relays: vec![],
            connect: false,
        });
        roundtrip(Message::Punch {
            overlay: "fd00::8".parse().unwrap(),
            addrs,
            relays: vec!["fd00::5".parse().unwrap()],
            connect: true,
        });
        roundtrip(Message::SegmentQuery {
            segment: "friends".into(),
        });
        roundtrip(Message::SegmentAnswer {
            segment: "friends".into(),
            members: vec![
                "fd00::7".parse().unwrap(),
                "::ffff:10.42.0.8".parse().unwrap(),
            ],
        });
        roundtrip(Message::SegmentAnswer {
            segment: "friends".into(),
            members: vec![],
        });
        roundtrip(Message::RelayRegister);
        roundtrip(Message::NotARelay);
        roundtrip(Message::Close);
        roundtrip(Message::Probe { seq: None });
        roundtrip(Message::Probe { seq: Some(0) });
        roundtrip(Message::Probe {
            seq: Some(u32::MAX),
        });
        roundtrip(Message::ProbeAck { seq: 7 });
        roundtrip(Message::RelayTooBig {
            overlay: "fd00::9".parse().unwrap(),
            size: 1300,
        });
        roundtrip(Message::RelayTooBig {
            overlay: "fd00::9".parse().unwrap(),
            size: u16::MAX,
        });
    }

    #[test]
    fn relay_too_big_is_encoded_without_allocating() {
        let overlay: Ipv6Addr = "fd00::9".parse().unwrap();
        for size in [0, 23, 24, 255, 256, 1300, u16::MAX] {
            let message = Message::RelayTooBig { overlay, size };
            assert_eq!(
                relay_too_big(overlay, size).as_slice(),
                message.encode(),
                "{size}"
            );
        }
    }

    #[test]
    fn padding_is_ignored() {
        let mut bytes = Message::Close.encode();
        bytes.extend([0; 12]);
        assert_eq!(Message::decode(&bytes[1..]), Some(Message::Close));
        let probe = Message::Probe { seq: Some(3) }.encode();
        assert_eq!(probe_seq(&[&probe[..], &[0; 1200]].concat()), Some(Some(3)));
        bytes.push(1);
        assert_eq!(Message::decode(&bytes[1..]), None);
    }

    #[test]
    fn probes_are_recognized() {
        assert_eq!(
            probe_seq(&Message::Probe { seq: None }.encode()),
            Some(None)
        );
        assert_eq!(
            probe_seq(&Message::Probe { seq: Some(5) }.encode()),
            Some(Some(5))
        );
        // however they are encoded
        let mut extra = vec![PAYLOAD_TYPE];
        extra.extend(encode_map(vec![(0.into(), 8.into()), (9.into(), 1.into())]));
        assert_eq!(probe_seq(&extra), Some(None));
        assert_eq!(probe_seq(&Message::Close.encode()), None);
        assert_eq!(probe_seq(&Message::ProbeAck { seq: 5 }.encode()), None);
        assert_eq!(probe_seq(&[]), None);
        assert_eq!(probe_seq(&[0x60, 0, 0, 0]), None);
        assert!(is_probe_ack(&Message::ProbeAck { seq: 5 }.encode()));
        assert!(!is_probe_ack(&Message::Probe { seq: Some(5) }.encode()));
        // a sequence number that doesn't fit makes the Probe malformed
        let mut big = vec![PAYLOAD_TYPE];
        big.extend(encode_map(vec![
            (0.into(), 8.into()),
            (5.into(), (1u64 << 32).into()),
        ]));
        assert_eq!(probe_seq(&big), None);
    }

    /// What a node from before sequence numbers did with a Probe: it only
    /// looked at the type, so it still answers (with a keepalive).
    /// `connect` is `true` or absent; nodes that don't know it see a
    /// plain Query.
    #[test]
    fn connect_is_true_or_absent() {
        let query = |connect: Value<'static>| {
            Value::Map(vec![
                (Value::from(KEY_TYPE), Value::from(TYPE_QUERY)),
                (Value::from(KEY_OVERLAY), Value::from(vec![0xfd; 16])),
                (Value::from(KEY_CONNECT), connect),
            ])
            .encode()
        };
        assert!(matches!(
            Message::decode(&query(true.into())),
            Some(Message::Query { connect: true, .. })
        ));
        assert_eq!(Message::decode(&query(false.into())), None);
        assert_eq!(Message::decode(&query(1.into())), None);
        let encoded = Message::Query {
            overlay: "fd00::7".parse().unwrap(),
            connect: true,
        }
        .encode();
        let value = Value::decode_padded(&encoded[1..]).unwrap();
        assert_eq!(value.get_uint_key(KEY_CONNECT), Some(&Value::Bool(true)));
    }

    #[test]
    fn old_nodes_see_a_probe() {
        let probe = Message::Probe { seq: Some(9) }.encode();
        let value = Value::decode_padded(&probe[1..]).unwrap();
        let map = value.as_map().unwrap();
        assert!(
            map.iter()
                .any(|(k, v)| *k == Value::from(0) && *v == Value::from(8))
        );
    }

    /// An Answer as nodes up to 0.1.6 encoded it (with ciborium): keys in
    /// the order they were added, 0, 1, 4, 2, 3. Newer nodes sort them, and
    /// only accept them sorted (since 0.2.0).
    #[test]
    fn rejects_the_old_key_order() {
        let old = "a500030150fd0000000000000000000000000000070450fd000000000000000000\
                   00000000000802815200000000000000000000ffffc00002011092038150fd0000\
                   00000000000000000000000005";
        let bytes: Vec<u8> = (0..old.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&old[i..i + 2], 16).unwrap())
            .collect();
        let message = Message::Answer {
            overlay: "fd00::7".parse().unwrap(),
            node: "fd00::8".parse().unwrap(),
            addrs: vec!["192.0.2.1:4242".parse().unwrap()],
            relays: vec!["fd00::5".parse().unwrap()],
        };
        assert_eq!(Message::decode(&bytes), None);
        // the same map, sorted
        let encoded = message.encode();
        assert_ne!(encoded[1..], bytes[..]);
        assert_eq!(encoded.len(), 1 + bytes.len());
        assert!(Value::decode_deterministic(&encoded[1..]).is_some());
        assert_eq!(Message::decode(&encoded[1..]), Some(message));
    }

    #[test]
    fn layout() {
        let bytes = Message::Query {
            overlay: "fd00::7".parse().unwrap(),
            connect: false,
        }
        .encode();
        // 0x10, map(2), 0: 2, 1: bytes(16)
        assert_eq!(&bytes[..6], &[0x10, 0xa2, 0x00, 0x02, 0x01, 0x50]);
        assert_eq!(bytes.len(), 6 + 16);
    }

    fn encode_map(fields: Vec<(Value, Value)>) -> Vec<u8> {
        Value::Map(fields).encode()
    }

    #[test]
    fn rejects_malformed_and_ignores_unknown_keys() {
        let overlay = Value::from(vec![0xfd; 16]);
        // unknown key: fine
        let m = encode_map(vec![
            (0.into(), 2.into()),
            (1.into(), overlay.clone()),
            (99.into(), "future".into()),
        ]);
        assert!(matches!(Message::decode(&m), Some(Message::Query { .. })));
        // unknown type, missing field, wrong lengths
        for fields in [
            vec![(0.into(), 99.into()), (1.into(), overlay.clone())],
            vec![(0.into(), 2.into())],
            vec![(0.into(), 2.into()), (1.into(), Value::from(vec![0; 4]))],
            vec![
                (0.into(), 1.into()),
                (2.into(), Value::Array(vec![Value::from(vec![0; 17])])),
            ],
            // a size that doesn't fit
            vec![
                (0.into(), 10.into()),
                (1.into(), overlay.clone()),
                (6.into(), 65536.into()),
            ],
            vec![(0.into(), 10.into()), (1.into(), overlay.clone())],
        ] {
            assert_eq!(Message::decode(&encode_map(fields)), None);
        }
        // entries past the limit are ignored, whatever they contain
        let addr: SocketAddr = "203.0.113.5:4242".parse().unwrap();
        let mut many = vec![encode_addr(&addr); MAX_ADDRS];
        many.push(Value::from("from a later version"));
        let mut relays = vec![Value::from(vec![1; 16]); MAX_ADDRS];
        relays.push(Value::Uint(7));
        let m = encode_map(vec![
            (0.into(), 1.into()),
            (2.into(), Value::Array(many)),
            (3.into(), Value::Array(relays)),
            (7.into(), 10.into()),
        ]);
        let Some(Message::Report {
            addrs,
            relays,
            interval,
        }) = Message::decode(&m)
        else {
            panic!("not decoded");
        };
        assert_eq!(addrs, vec![addr; MAX_ADDRS]);
        assert_eq!(relays.len(), MAX_ADDRS);
        assert_eq!(interval, 10);
        // no interval (as nodes before 0.1.2 sent), or one that isn't one
        let no_interval = encode_map(vec![(0.into(), 1.into()), (2.into(), Value::Array(vec![]))]);
        assert_eq!(Message::decode(&no_interval), None);
        for bad in [Value::from("10"), Value::Uint(1 << 32)] {
            let m = encode_map(vec![
                (0.into(), 1.into()),
                (2.into(), Value::Array(vec![])),
                (7.into(), bad),
            ]);
            assert_eq!(Message::decode(&m), None);
        }
        assert_eq!(Message::decode(b"\xff"), None);
    }

    #[test]
    fn drops_addresses_nobody_can_send_to() {
        let usable: Vec<SocketAddr> = [
            "203.0.113.5:4242",
            "10.0.0.1:4242",
            "127.0.0.1:4242",
            "[::1]:4242",
        ]
        .iter()
        .map(|a| a.parse().unwrap())
        .collect();
        let unusable: Vec<SocketAddr> = [
            "0.0.0.0:4242",
            "[::]:4242",
            "224.0.0.1:4242",
            "[ff02::1]:4242",
            "255.255.255.255:4242",
            "10.0.0.1:0",
        ]
        .iter()
        .map(|a| a.parse().unwrap())
        .collect();
        let all: Vec<SocketAddr> = usable.iter().chain(&unusable).copied().collect();
        assert!(all.len() > MAX_ADDRS);
        // encode by hand, since encoding stops at MAX_ADDRS
        for chunk in [&all[..4], &all[4..]] {
            let addrs = Value::Array(chunk.iter().map(encode_addr).collect());
            let m = encode_map(vec![
                (0.into(), 1.into()),
                (2.into(), addrs),
                (7.into(), 10.into()),
            ]);
            let Some(Message::Report { addrs, .. }) = Message::decode(&m) else {
                panic!("not decoded");
            };
            let expected: Vec<_> = chunk
                .iter()
                .filter(|a| usable.contains(a))
                .copied()
                .collect();
            assert_eq!(addrs, expected);
        }
    }
}

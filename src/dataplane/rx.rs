//! Receive path: encrypted UDP datagrams → IP packets for TUN.
//!
//! For every datagram in a work item, the worker looks up the tunnel by the
//! ID in the header, authenticates and decrypts it in place, checks the
//! inner packet, and copies it into the output buffer, prefixed with a
//! virtio-net header (TUN is always opened with `IFF_VNET_HDR`). Handshake
//! packets and control messages are passed on to the control thread.
//!
//! Coalescing into TUN superpackets (GRO) is not implemented yet; every
//! packet is written on its own, with a "no segmentation" header. Since
//! packets are authenticated, the header marks their checksums as valid, so
//! the kernel doesn't verify them again.

use std::net::{Ipv6Addr, SocketAddr};

use crossbeam_channel::Sender;

use crate::dataplane::{
    buffer::BufferPool,
    pipeline::{ControlEvent, MessageMeta, Output, Work},
    table::TunnelTable,
    tunnel::{DataTunnel, OUTER_PACKET_TYPE_DATA, RecvError, decode_header},
};

/// Length of the virtio-net header in front of every TUN read and write
/// (`struct virtio_net_hdr`, without `num_buffers`).
pub const VIRTIO_NET_HDR_LEN: usize = 10;
/// virtio-net header flag: the packet's checksums are known to be valid.
const VIRTIO_NET_HDR_F_DATA_VALID: u8 = 2;

const OUTER_PACKET_TYPE_INITIATE: u8 = 1;
const OUTER_PACKET_TYPE_RESPOND: u8 = 2;

const IPV6_HEADER_LEN: usize = 40;

/// Per-worker drop counters. Not shared, so counting costs nothing.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct RxStats {
    pub delivered: u64,
    pub malformed: u64,
    pub unknown_tunnel: u64,
    pub closed: u64,
    pub replayed: u64,
    pub auth_failed: u64,
    /// IP packet with a source address not allowed for its tunnel.
    pub spoofed: u64,
    /// Unknown inner packet type, or IPv4 (not routable yet).
    pub unsupported: u64,
    pub control_dropped: u64,
    /// Output buffer pool exhausted or output full.
    pub no_space: u64,
}

pub struct RxContext<'a> {
    pub table: &'a TunnelTable,
    pub output_pool: &'static BufferPool,
    /// Never blocks the data plane: if the control thread falls behind,
    /// its events are dropped (and counted).
    pub control: &'a Sender<ControlEvent>,
    /// The current coarse timestamp, read once per work item.
    pub tick: u64,
    pub stats: &'a mut RxStats,
}

/// Process a work item of UDP messages and complete it in its pipeline.
pub fn handle_udp_work(work: Work, ctx: &mut RxContext) {
    let Work {
        pipeline,
        ticket,
        mut messages,
    } = work;
    let Some(mut output) = Output::new(ctx.output_pool) else {
        // Waiting here could deadlock: outputs are only returned once the
        // ring drains, which might need this very ticket. So drop the work.
        ctx.stats.no_space += messages.len() as u64;
        pipeline.complete(ticket, None);
        return;
    };
    for message in messages.iter_mut() {
        let MessageMeta::Udp { src, segment_size } = message.meta else {
            unreachable!("UDP work with non-UDP message");
        };
        let segment_size = (segment_size as usize).max(1);
        for datagram in message.buf.chunks_mut(segment_size) {
            handle_datagram(src, datagram, &mut output, ctx);
        }
    }
    // return the receive buffers to their pool before waiting in the ring
    drop(messages);
    pipeline.complete(ticket, Some(output));
}

fn handle_datagram(src: SocketAddr, datagram: &mut [u8], output: &mut Output, ctx: &mut RxContext) {
    match datagram.first() {
        Some(&OUTER_PACKET_TYPE_DATA) => {}
        Some(&OUTER_PACKET_TYPE_INITIATE | &OUTER_PACKET_TYPE_RESPOND) => {
            let event = ControlEvent::Handshake {
                src,
                packet: datagram.to_vec(),
            };
            if ctx.control.try_send(event).is_err() {
                ctx.stats.control_dropped += 1;
            }
            return;
        }
        _ => {
            ctx.stats.malformed += 1;
            return;
        }
    }
    let Some((id, _)) = decode_header(datagram) else {
        ctx.stats.malformed += 1;
        return;
    };
    let (table, tick) = (ctx.table, ctx.tick);
    let result = table.with_id(id, |tunnel| {
        let payload = tunnel.open(datagram)?;
        tunnel.touch_rx(tick);
        // the peer roamed: answer to wherever its authenticated packets
        // come from now, like WireGuard does
        if tunnel.endpoint() != src {
            tunnel.set_endpoint(src);
        }
        Ok(deliver(tunnel, payload, output, ctx))
    });
    match result {
        None => ctx.stats.unknown_tunnel += 1,
        Some(Ok(())) => {}
        Some(Err(RecvError::Malformed)) => ctx.stats.malformed += 1,
        Some(Err(RecvError::Closed)) => ctx.stats.closed += 1,
        Some(Err(RecvError::Replayed)) => ctx.stats.replayed += 1,
        Some(Err(RecvError::AuthFailed)) => ctx.stats.auth_failed += 1,
    }
}

/// Handle an authenticated, decrypted payload.
fn deliver(tunnel: &DataTunnel, payload: &[u8], output: &mut Output, ctx: &mut RxContext) {
    let Some(&first) = payload.first() else {
        // an empty payload is a keepalive
        return;
    };
    match first >> 4 {
        6 => {
            let packet = match check_ipv6(payload, tunnel.peer_overlay()) {
                Ok(packet) => packet,
                Err(Ipv6Error::Malformed) => {
                    ctx.stats.malformed += 1;
                    return;
                }
                Err(Ipv6Error::Spoofed) => {
                    ctx.stats.spoofed += 1;
                    return;
                }
            };
            match output.push(VIRTIO_NET_HDR_LEN + packet.len()) {
                Some(record) => {
                    // No segmentation. The packet was authenticated, so only
                    // the peer could have produced it: tell the kernel not to
                    // verify its checksums again.
                    record[..VIRTIO_NET_HDR_LEN].fill(0);
                    record[0] = VIRTIO_NET_HDR_F_DATA_VALID;
                    record[VIRTIO_NET_HDR_LEN..].copy_from_slice(packet);
                    ctx.stats.delivered += 1;
                }
                None => ctx.stats.no_space += 1,
            }
        }
        1 if first == 0x10 => {
            let event = ControlEvent::Message {
                tunnel: tunnel.id().raw(),
                message: payload[1..].to_vec(),
            };
            if ctx.control.try_send(event).is_err() {
                ctx.stats.control_dropped += 1;
            }
        }
        // IPv4 needs external routes; compressed IPv6 and relaying are
        // reserved but not implemented
        _ => ctx.stats.unsupported += 1,
    }
}

enum Ipv6Error {
    /// Truncated header, or the payload length doesn't fit.
    Malformed,
    /// The source address is not allowed for this tunnel.
    Spoofed,
}

/// Validate an IPv6 packet: complete header, consistent length, and a
/// source address allowed for the tunnel. Returns the packet without any
/// trailing padding.
fn check_ipv6(payload: &[u8], allowed_src: Ipv6Addr) -> Result<&[u8], Ipv6Error> {
    if payload.len() < IPV6_HEADER_LEN {
        return Err(Ipv6Error::Malformed);
    }
    let payload_len = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    let packet = payload
        .get(..IPV6_HEADER_LEN + payload_len)
        .ok_or(Ipv6Error::Malformed)?;
    let src = Ipv6Addr::from_octets(packet[8..24].try_into().unwrap());
    if src != allowed_src {
        return Err(Ipv6Error::Spoofed);
    }
    Ok(packet)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        dataplane::{
            aead::{AeadAlgorithm, KEY_LEN, TAG_LEN},
            buffer::RECV_BUF_SIZE,
            pipeline::{MAX_MESSAGES, Message, Pipeline, Sink},
            tunnel::{DataTunnelParams, HEADER_LEN, OVERHEAD, TunnelId},
        },
        util::reorder::Producer,
    };
    use arrayvec::ArrayVec;
    use crossbeam_channel::{Receiver, bounded};
    use std::sync::{Arc, Mutex};
    use zeroize::Zeroizing;

    const PEER: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
    const US: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
    const OUR_ID: TunnelId = TunnelId::from_raw(0x0000_0007);
    const PEER_ID: TunnelId = TunnelId::from_raw(0x0000_0009);

    /// Collects everything the drainer writes, one Vec per record.
    #[derive(Clone, Default)]
    struct CaptureSink(Arc<Mutex<Vec<Vec<u8>>>>);

    impl Sink for CaptureSink {
        fn write(&self, outputs: &mut dyn Iterator<Item = Output>) {
            let mut written = self.0.lock().unwrap();
            for output in outputs {
                written.extend(output.records().map(|r| r.to_vec()));
            }
        }
    }

    struct Setup {
        table: TunnelTable,
        /// The peer's side of the tunnel, for encrypting test packets.
        peer: DataTunnel,
        recv_pool: &'static BufferPool,
        output_pool: &'static BufferPool,
        pipeline: &'static Pipeline,
        producer: Producer<Output>,
        captured: CaptureSink,
        control_tx: Sender<ControlEvent>,
        control_rx: Receiver<ControlEvent>,
        stats: RxStats,
    }

    fn endpoint() -> SocketAddr {
        "[2001:db8::2]:4242".parse().unwrap()
    }

    fn setup() -> Setup {
        let k1 = Zeroizing::new([1u8; KEY_LEN]);
        let k2 = Zeroizing::new([2u8; KEY_LEN]);
        let params = |id,
                      remote_id,
                      overlay,
                      send: &Zeroizing<[u8; KEY_LEN]>,
                      recv: &Zeroizing<[u8; KEY_LEN]>| {
            DataTunnelParams {
                id,
                remote_id,
                peer_overlay: overlay,
                endpoint: endpoint(),
                algorithm: AeadAlgorithm::ChaCha20Poly1305,
                send_key: send.clone(),
                recv_key: recv.clone(),
                max_ciphertext_len: 1400,
            }
        };
        let table = TunnelTable::new();
        table.insert(Arc::new(DataTunnel::new(params(
            OUR_ID, PEER_ID, PEER, &k1, &k2,
        ))));
        let peer = DataTunnel::new(params(PEER_ID, OUR_ID, US, &k2, &k1));
        let captured = CaptureSink::default();
        let (pipeline, producer) = Pipeline::new(16, Box::new(captured.clone()));
        let (control_tx, control_rx) = bounded(16);
        Setup {
            table,
            peer,
            recv_pool: BufferPool::new(8, RECV_BUF_SIZE),
            output_pool: BufferPool::new(4, crate::dataplane::buffer::OUTPUT_BUF_SIZE),
            pipeline,
            producer,
            captured,
            control_tx,
            control_rx,
            stats: RxStats::default(),
        }
    }

    fn ipv6_packet(src: Ipv6Addr, body: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; IPV6_HEADER_LEN];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(body.len() as u16).to_be_bytes());
        p[6] = 17; // UDP
        p[7] = 64;
        p[8..24].copy_from_slice(&src.octets());
        p[24..40].copy_from_slice(&US.octets());
        p.extend_from_slice(body);
        p
    }

    /// Encrypt `payload` from the peer's side into a datagram.
    fn seal(s: &Setup, payload: &[u8]) -> Vec<u8> {
        let mut d = vec![0u8; HEADER_LEN];
        d.extend_from_slice(payload);
        d.extend_from_slice(&[0u8; TAG_LEN]);
        s.peer.seal(s.peer.reserve_counters(1).unwrap(), &mut d);
        d
    }

    /// One message per entry; entries are concatenated like GRO would if
    /// `segment_size` is given.
    fn run(s: &mut Setup, src: SocketAddr, datagrams: &[Vec<u8>], segment_size: Option<usize>) {
        let mut messages = ArrayVec::<Message, MAX_MESSAGES>::new();
        let mut push = |bytes: &[u8], seg: usize| {
            let mut buf = s.recv_pool.get().unwrap();
            buf.spare_mut()[..bytes.len()].copy_from_slice(bytes);
            buf.set_len(bytes.len());
            messages.push(Message {
                buf,
                meta: MessageMeta::Udp {
                    src,
                    segment_size: seg as u16,
                },
            });
        };
        match segment_size {
            Some(seg) => push(&datagrams.concat(), seg),
            None => datagrams.iter().for_each(|d| push(d, d.len())),
        }
        let work = Work {
            pipeline: s.pipeline,
            ticket: s.producer.reserve().unwrap(),
            messages,
        };
        let mut ctx = RxContext {
            table: &s.table,
            output_pool: s.output_pool,
            control: &s.control_tx,
            tick: 1,
            stats: &mut s.stats,
        };
        handle_udp_work(work, &mut ctx);
    }

    fn captured(s: &Setup) -> Vec<Vec<u8>> {
        s.captured.0.lock().unwrap().clone()
    }

    fn with_vnet_header(packet: &[u8]) -> Vec<u8> {
        let mut r = vec![0u8; VIRTIO_NET_HDR_LEN];
        r[0] = VIRTIO_NET_HDR_F_DATA_VALID;
        r.extend_from_slice(packet);
        r
    }

    #[test]
    fn delivers_ipv6_packets() {
        let mut s = setup();
        let p1 = ipv6_packet(PEER, b"first");
        let p2 = ipv6_packet(PEER, b"second");
        let d = [seal(&s, &p1), seal(&s, &p2)];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(captured(&s), [with_vnet_header(&p1), with_vnet_header(&p2)]);
        assert_eq!(s.stats.delivered, 2);
        // buffers went back to their pools
        assert_eq!(s.recv_pool.available(), 8);
        assert_eq!(s.output_pool.available(), 4);
    }

    #[test]
    fn splits_gro_messages_into_segments() {
        let mut s = setup();
        let packets: Vec<_> = (0..5u8).map(|i| ipv6_packet(PEER, &[i; 100])).collect();
        let datagrams: Vec<_> = packets.iter().map(|p| seal(&s, p)).collect();
        let segment_size = datagrams[0].len();
        // last segment shorter, as GRO allows
        let mut datagrams = datagrams;
        let short = ipv6_packet(PEER, &[9; 10]);
        datagrams.push(seal(&s, &short));
        run(&mut s, endpoint(), &datagrams, Some(segment_size));
        let mut expected: Vec<_> = packets.iter().map(|p| with_vnet_header(p)).collect();
        expected.push(with_vnet_header(&short));
        assert_eq!(captured(&s), expected);
    }

    #[test]
    fn drops_spoofed_source() {
        let mut s = setup();
        let other: Ipv6Addr = "fd00::99".parse().unwrap();
        let d = [seal(&s, &ipv6_packet(other, b"evil"))];
        run(&mut s, endpoint(), &d, None);
        assert!(captured(&s).is_empty());
        assert_eq!(s.stats.spoofed, 1);
    }

    #[test]
    fn drops_inconsistent_ipv6_length() {
        let mut s = setup();
        let mut p = ipv6_packet(PEER, b"body");
        p[4..6].copy_from_slice(&100u16.to_be_bytes());
        let d = [seal(&s, &p)];
        run(&mut s, endpoint(), &d, None);
        assert!(captured(&s).is_empty());
        assert_eq!(s.stats.malformed, 1);
    }

    #[test]
    fn trims_padding_after_ipv6_packet() {
        let mut s = setup();
        let p = ipv6_packet(PEER, b"body");
        let mut padded = p.clone();
        padded.extend_from_slice(&[0; 7]);
        let d = [seal(&s, &padded)];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(captured(&s), [with_vnet_header(&p)]);
    }

    #[test]
    fn drops_unsupported_and_reserved_types() {
        let mut s = setup();
        let mut v4 = vec![0x45u8; 20];
        v4[0] = 0x45;
        let d = [
            seal(&s, &v4),
            seal(&s, &[0x00; 48]),
            seal(&s, &[0x20; 48]),
            seal(&s, &[0xf0; 48]),
        ];
        run(&mut s, endpoint(), &d, None);
        assert!(captured(&s).is_empty());
        assert_eq!(s.stats.unsupported, 4);
    }

    #[test]
    fn keepalive_is_accepted_but_not_delivered() {
        let mut s = setup();
        let d = [seal(&s, &[])];
        run(&mut s, endpoint(), &d, None);
        assert!(captured(&s).is_empty());
        assert_eq!(s.stats, RxStats::default());
        let tunnel_rx = s.table.with_id(OUR_ID, |t| t.last_rx()).unwrap();
        assert_eq!(tunnel_rx, 1);
    }

    #[test]
    fn forwards_control_messages_and_handshakes() {
        let mut s = setup();
        let d = [
            seal(&s, &[0x10, 0xa0]),
            vec![1, 2, 3],
            seal(&s, &[0x11, 0xa0]),
        ];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(
            s.control_rx.try_recv().unwrap(),
            ControlEvent::Message {
                tunnel: OUR_ID.raw(),
                message: vec![0xa0]
            }
        );
        assert_eq!(
            s.control_rx.try_recv().unwrap(),
            ControlEvent::Handshake {
                src: endpoint(),
                packet: vec![1, 2, 3]
            }
        );
        // low nibble of a control message must be zero
        assert!(s.control_rx.try_recv().is_err());
        assert_eq!(s.stats.unsupported, 1);
    }

    #[test]
    fn counts_bad_datagrams() {
        let mut s = setup();
        let good = seal(&s, &ipv6_packet(PEER, b"x"));
        let mut tampered = seal(&s, &ipv6_packet(PEER, b"z"));
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        let mut unknown = seal(&s, &ipv6_packet(PEER, b"y"));
        unknown[4] = 0x55;
        let d = [
            good.clone(),
            good,
            tampered,
            unknown,
            vec![OUTER_PACKET_TYPE_DATA; OVERHEAD - 1],
            vec![0x77; 40],
        ];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(s.stats.delivered, 1);
        assert_eq!(s.stats.replayed, 1);
        assert_eq!(s.stats.auth_failed, 1);
        assert_eq!(s.stats.unknown_tunnel, 1);
        assert_eq!(s.stats.malformed, 2);
    }

    #[test]
    fn updates_endpoint_on_roaming() {
        let mut s = setup();
        let roamed: SocketAddr = "[2001:db8::3]:5000".parse().unwrap();
        let d = [seal(&s, &ipv6_packet(PEER, b"x"))];
        run(&mut s, roamed, &d, None);
        assert_eq!(s.table.with_id(OUR_ID, |t| t.endpoint()), Some(roamed));
        // a forged packet from elsewhere does not move the endpoint
        let mut forged = seal(&s, &ipv6_packet(PEER, b"y"));
        forged[HEADER_LEN] ^= 1;
        run(&mut s, endpoint(), &[forged], None);
        assert_eq!(s.table.with_id(OUR_ID, |t| t.endpoint()), Some(roamed));
    }

    #[test]
    fn drops_work_when_output_pool_is_empty() {
        let mut s = setup();
        let held: Vec<_> = (0..4).map(|_| s.output_pool.get().unwrap()).collect();
        let d = [seal(&s, &ipv6_packet(PEER, b"x"))];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(s.stats.no_space, 1);
        drop(held);
        // the ring moved past the dropped ticket
        let d = [seal(&s, &ipv6_packet(PEER, b"y"))];
        run(&mut s, endpoint(), &d, None);
        assert_eq!(captured(&s).len(), 1);
    }
}

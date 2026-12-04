//! Coalescing received packets into TUN superpackets (GRO).
//!
//! While the receive worker appends decrypted IPv6 packets to its output,
//! consecutive segments of the same flow are merged into the last record,
//! which then becomes a superpacket for TUN: TCP segments become a TSO
//! superpacket (`GSO_TCPV6`), UDP datagrams a USO one (`GSO_UDP_L4`). The
//! kernel processes one large packet instead of many small ones, TUN sees
//! one write instead of many, and a receiving socket with `UDP_GRO` gets the
//! whole batch at once.
//!
//! The merge rules follow Linux GRO: same flow and identical headers except
//! for the length and checksum fields (and for TCP, the sequence number and
//! PSH); for TCP, consecutive sequence numbers and only ACK/PSH segments
//! with payload; all segments of the same size, except a smaller last one.
//! PSH or a smaller segment closes the superpacket. Only the last record is
//! ever extended, so packet order is preserved.
//!
//! Every TCP or UDP packet directly after the IPv6 header is written with
//! `NEEDS_CSUM` and a partial checksum, merged or not: the sender may have
//! left it partial (see `segment`), and the kernel completes it only if the
//! packet leaves the host again. That also spares the kernel verifying the
//! checksum: TUN ignores `DATA_VALID`, so without `NEEDS_CSUM`, it checks
//! every packet's checksum on delivery. Other packets carry no flags.

use crate::dataplane::{
    pipeline::Output,
    rx::VIRTIO_NET_HDR_LEN,
    segment::{IPPROTO_TCP, IPPROTO_UDP, Transport, pseudo_header_sum, set_partial_checksum},
};

/// virtio-net header flags and GSO types used here.
const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;
const VIRTIO_NET_HDR_GSO_UDP_L4: u8 = 5;

const IPV6_HEADER_LEN: usize = 40;
const UDP_HEADER_LEN: usize = 8;

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;
const TCP_URG: u8 = 0x20;
const TCP_ECE: u8 = 0x40;
const TCP_CWR: u8 = 0x80;

/// The largest IPv6 payload length (without jumbograms).
const MAX_IPV6_PAYLOAD: usize = 65_535;

/// The most datagrams the kernel accepts in one USO superpacket
/// (`UDP_MAX_SEGMENTS`; later kernels allow more).
const MAX_UDP_SEGMENTS: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Proto {
    Tcp,
    Udp,
}

/// A TCP segment or UDP datagram that may be coalesced.
struct Segment {
    proto: Proto,
    /// Length of the TCP or UDP header.
    header_len: usize,
    payload_len: usize,
    /// TCP only.
    seq: u32,
    psh: bool,
}

/// Check whether `packet` (a validated IP packet) can take part in
/// coalescing: only IPv6 so far. UDP only if `udp` is set, i.e. the TUN
/// device takes USO.
fn parse_segment(packet: &[u8], udp: bool) -> Option<Segment> {
    if packet[0] >> 4 != 6 {
        return None;
    }
    match packet[6] {
        IPPROTO_TCP => parse_tcp(packet),
        IPPROTO_UDP if udp => parse_udp(packet),
        _ => None,
    }
}

fn parse_tcp(packet: &[u8]) -> Option<Segment> {
    if packet.len() < IPV6_HEADER_LEN + 20 {
        return None;
    }
    let tcp = &packet[IPV6_HEADER_LEN..];
    let header_len = usize::from(tcp[12] >> 4) * 4;
    if header_len < 20 || header_len > tcp.len() {
        return None;
    }
    let flags = tcp[13];
    let forbidden = TCP_FIN | TCP_SYN | TCP_RST | TCP_URG | TCP_ECE | TCP_CWR;
    if flags & TCP_ACK == 0 || flags & forbidden != 0 {
        return None;
    }
    let payload_len = tcp.len() - header_len;
    if payload_len == 0 {
        return None;
    }
    Some(Segment {
        proto: Proto::Tcp,
        header_len,
        payload_len,
        seq: u32::from_be_bytes(tcp[4..8].try_into().unwrap()),
        psh: flags & TCP_PSH != 0,
    })
}

fn parse_udp(packet: &[u8]) -> Option<Segment> {
    let udp = &packet[IPV6_HEADER_LEN..];
    if udp.len() <= UDP_HEADER_LEN {
        return None;
    }
    // the UDP length must match the IPv6 payload length, or merging would
    // change what the receiver sees
    if usize::from(u16::from_be_bytes([udp[4], udp[5]])) != udp.len() {
        return None;
    }
    Some(Segment {
        proto: Proto::Udp,
        header_len: UDP_HEADER_LEN,
        payload_len: udp.len() - UDP_HEADER_LEN,
        seq: 0,
        psh: false,
    })
}

/// The superpacket currently open at the end of the output.
struct Open {
    proto: Proto,
    /// IPv6 and TCP/UDP header of the first segment, for comparison.
    header: [u8; IPV6_HEADER_LEN + 60],
    header_len: usize,
    /// Payload size of every segment except possibly the last.
    gso_size: usize,
    next_seq: u32,
    segments: usize,
    /// TCP/UDP payload bytes in the superpacket so far.
    payload_len: usize,
}

impl Open {
    fn header(&self) -> &[u8] {
        &self.header[..IPV6_HEADER_LEN + self.header_len]
    }

    /// Whether `packet` continues this superpacket.
    fn accepts(&self, packet: &[u8], segment: &Segment) -> bool {
        if segment.proto != self.proto
            || segment.header_len != self.header_len
            || segment.payload_len > self.gso_size
            || self.header_len + self.payload_len + segment.payload_len > MAX_IPV6_PAYLOAD
        {
            return false;
        }
        let ours = self.header();
        let theirs = &packet[..ours.len()];
        let ip = IPV6_HEADER_LEN;
        // IPv6: everything but the payload length
        let same_ip = ours[..4] == theirs[..4] && ours[6..ip] == theirs[6..ip];
        match self.proto {
            Proto::Tcp => {
                segment.seq == self.next_seq
                    && same_ip
                    // TCP: ports, ack, data offset, window, urgent pointer,
                    // options; not the sequence number and checksum, and
                    // flags except PSH
                    && ours[ip..ip + 4] == theirs[ip..ip + 4]
                    && ours[ip + 8..ip + 13] == theirs[ip + 8..ip + 13]
                    && ours[ip + 13] & !TCP_PSH == theirs[ip + 13] & !TCP_PSH
                    && ours[ip + 14..ip + 16] == theirs[ip + 14..ip + 16]
                    && ours[ip + 18..] == theirs[ip + 18..]
            }
            // UDP: the ports; not the length and checksum
            Proto::Udp => {
                self.segments < MAX_UDP_SEGMENTS
                    && same_ip
                    && ours[ip..ip + 4] == theirs[ip..ip + 4]
            }
        }
    }
}

/// Builds the output of a receive work item, coalescing where possible.
pub struct Coalescer {
    open: Option<Open>,
    /// Whether UDP datagrams may be merged (the TUN device takes USO).
    udp: bool,
    /// Segments merged into a previous one.
    pub coalesced: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct NoSpace;

impl Coalescer {
    /// A coalescer for one output. TCP segments are always merged, UDP
    /// datagrams only if `udp` is set.
    pub fn new(udp: bool) -> Coalescer {
        Coalescer {
            open: None,
            udp,
            coalesced: 0,
        }
    }

    /// Append a validated IP packet to `output`, merging it into the last
    /// record if it continues a superpacket there.
    pub fn append(&mut self, output: &mut Output, packet: &[u8]) -> Result<(), NoSpace> {
        let segment = parse_segment(packet, self.udp);
        if let (Some(open), Some(segment)) = (&self.open, &segment)
            && open.accepts(packet, segment)
            && self.extend(output, packet, segment)
        {
            return Ok(());
        }
        self.open = None;
        let record = output
            .push(VIRTIO_NET_HDR_LEN + packet.len())
            .ok_or(NoSpace)?;
        let (vnet, ip) = record.split_at_mut(VIRTIO_NET_HDR_LEN);
        vnet.fill(0);
        ip.copy_from_slice(packet);
        // a single packet: no segmentation. A TCP or UDP checksum may be
        // partial, and is completed by the kernel only if needed.
        if let Some(transport) = Transport::parse(packet) {
            vnet[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
            vnet[6..8].copy_from_slice(&(IPV6_HEADER_LEN as u16).to_ne_bytes());
            vnet[8..10].copy_from_slice(&(transport.csum_offset() as u16).to_ne_bytes());
            set_partial_checksum(ip, transport);
        }
        if let Some(segment) = segment
            && !segment.psh
        {
            let mut header = [0u8; IPV6_HEADER_LEN + 60];
            let len = IPV6_HEADER_LEN + segment.header_len;
            header[..len].copy_from_slice(&packet[..len]);
            self.open = Some(Open {
                proto: segment.proto,
                header,
                header_len: segment.header_len,
                gso_size: segment.payload_len,
                next_seq: segment.seq.wrapping_add(segment.payload_len as u32),
                segments: 1,
                payload_len: segment.payload_len,
            });
        }
        Ok(())
    }

    /// Merge `packet` into the open superpacket (the last record). Returns
    /// `false` if the output has no room left.
    fn extend(&mut self, output: &mut Output, packet: &[u8], segment: &Segment) -> bool {
        let open = self.open.as_mut().unwrap();
        let payload = &packet[IPV6_HEADER_LEN + segment.header_len..];
        let Some(tail) = output.extend_last(payload.len()) else {
            return false;
        };
        tail.copy_from_slice(payload);
        open.segments += 1;
        open.payload_len += segment.payload_len;
        open.next_seq = open.next_seq.wrapping_add(segment.payload_len as u32);
        self.coalesced += 1;

        let (gso_type, proto, csum_offset) = match open.proto {
            Proto::Tcp => (VIRTIO_NET_HDR_GSO_TCPV6, IPPROTO_TCP, 16),
            Proto::Udp => (VIRTIO_NET_HDR_GSO_UDP_L4, IPPROTO_UDP, 6),
        };
        let record = output.last_mut().unwrap();
        let (vnet, ip) = record.split_at_mut(VIRTIO_NET_HDR_LEN);
        if open.segments == 2 {
            // the record becomes a superpacket, which the kernel segments if
            // it has to (NEEDS_CSUM and the checksum location are already
            // set from the first segment)
            let hdr_len = (IPV6_HEADER_LEN + open.header_len) as u16;
            vnet[1] = gso_type;
            vnet[2..4].copy_from_slice(&hdr_len.to_ne_bytes());
            vnet[4..6].copy_from_slice(&(open.gso_size as u16).to_ne_bytes());
        }
        let l4_len = open.header_len + open.payload_len;
        ip[4..6].copy_from_slice(&(l4_len as u16).to_be_bytes());
        let l4 = IPV6_HEADER_LEN;
        match open.proto {
            Proto::Tcp if segment.psh => ip[l4 + 13] |= TCP_PSH,
            Proto::Tcp => {}
            // the kernel derives each datagram's length from the total
            Proto::Udp => ip[l4 + 4..l4 + 6].copy_from_slice(&(l4_len as u16).to_be_bytes()),
        }
        let partial = pseudo_header_sum(ip, proto, l4_len);
        ip[l4 + csum_offset..l4 + csum_offset + 2].copy_from_slice(&partial.to_be_bytes());

        // PSH or a short segment ends the superpacket
        if segment.psh || segment.payload_len < open.gso_size {
            self.open = None;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane::buffer::{BufferPool, OUTPUT_BUF_SIZE};
    use std::net::Ipv6Addr;
    use tun_rs::VirtioNetHdr;

    const SRC: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
    const DST: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);

    struct Tcp {
        seq: u32,
        flags: u8,
        payload: Vec<u8>,
        src_port: u16,
        options: Vec<u8>,
        hop_limit: u8,
    }

    fn tcp(seq: u32, payload: &[u8]) -> Tcp {
        Tcp {
            seq,
            flags: TCP_ACK,
            payload: payload.to_vec(),
            src_port: 1000,
            options: Vec::new(),
            hop_limit: 64,
        }
    }

    fn sum16(data: &[u8], mut sum: u64) -> u64 {
        let mut chunks = data.chunks_exact(2);
        for pair in &mut chunks {
            sum += u64::from(u16::from_be_bytes([pair[0], pair[1]]));
        }
        if let [last] = chunks.remainder() {
            sum += u64::from(*last) << 8;
        }
        sum
    }

    fn fold(mut sum: u64) -> u16 {
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum as u16
    }

    impl Tcp {
        fn build(&self) -> Vec<u8> {
            let mut t = vec![0u8; 20];
            t[0..2].copy_from_slice(&self.src_port.to_be_bytes());
            t[2..4].copy_from_slice(&2000u16.to_be_bytes());
            t[4..8].copy_from_slice(&self.seq.to_be_bytes());
            t[8..12].copy_from_slice(&77u32.to_be_bytes());
            t[12] = ((20 + self.options.len()) / 4 << 4) as u8;
            t[13] = self.flags;
            t[14..16].copy_from_slice(&500u16.to_be_bytes());
            t.extend_from_slice(&self.options);
            t.extend_from_slice(&self.payload);
            let mut p = vec![0u8; IPV6_HEADER_LEN];
            p[0] = 0x60;
            p[4..6].copy_from_slice(&(t.len() as u16).to_be_bytes());
            p[6] = IPPROTO_TCP;
            p[7] = self.hop_limit;
            p[8..24].copy_from_slice(&SRC.octets());
            p[24..40].copy_from_slice(&DST.octets());
            p.extend_from_slice(&t);
            // a valid full checksum, as the peer's stack produced it
            let csum = !fold(sum16(
                &p[40..],
                u64::from(pseudo_header_sum(&p, IPPROTO_TCP, t.len())),
            ));
            p[56..58].copy_from_slice(&csum.to_be_bytes());
            p
        }
    }

    fn run(packets: &[Vec<u8>]) -> (Vec<Vec<u8>>, u64) {
        run_with(true, packets)
    }

    fn run_with(udp: bool, packets: &[Vec<u8>]) -> (Vec<Vec<u8>>, u64) {
        let mut out = Output::new(BufferPool::new(1, OUTPUT_BUF_SIZE)).unwrap();
        let mut c = Coalescer::new(udp);
        for p in packets {
            c.append(&mut out, p).unwrap();
        }
        (out.records().map(<[u8]>::to_vec).collect(), c.coalesced)
    }

    fn vnet(record: &[u8]) -> VirtioNetHdr {
        VirtioNetHdr::decode(record).unwrap()
    }

    #[test]
    fn merges_consecutive_segments() {
        let p: Vec<Vec<u8>> = (0..4u32)
            .map(|i| tcp(1000 + i * 100, &[i as u8; 100]).build())
            .collect();
        let (records, coalesced) = run(&p);
        assert_eq!((records.len(), coalesced), (1, 3));
        let r = &records[0];
        let h = vnet(r);
        assert_eq!(h.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
        assert_eq!(h.gso_type, VIRTIO_NET_HDR_GSO_TCPV6);
        assert_eq!(
            (h.hdr_len, h.gso_size, h.csum_start, h.csum_offset),
            (60, 100, 40, 16)
        );
        let ip = &r[VIRTIO_NET_HDR_LEN..];
        assert_eq!(u16::from_be_bytes([ip[4], ip[5]]) as usize, 20 + 400);
        assert_eq!(u32::from_be_bytes(ip[44..48].try_into().unwrap()), 1000);
        let payload: Vec<u8> = (0..4u8).flat_map(|i| [i; 100]).collect();
        assert_eq!(&ip[60..], &payload[..]);
        // the checksum field holds the folded pseudo-header sum
        let partial = u16::from_be_bytes([ip[56], ip[57]]);
        assert_eq!(partial, pseudo_header_sum(ip, IPPROTO_TCP, 420));
    }

    /// Check that `record` holds `packet` unsegmented, with its checksum
    /// at `csum_offset` left to the kernel.
    fn assert_partial(record: &[u8], packet: &[u8], csum_offset: usize) {
        let h = vnet(record);
        assert_eq!((h.flags, h.gso_type), (VIRTIO_NET_HDR_F_NEEDS_CSUM, 0));
        assert_eq!((h.csum_start, h.csum_offset), (40, csum_offset as u16));
        let ip = &record[VIRTIO_NET_HDR_LEN..];
        let at = 40 + csum_offset;
        assert_eq!(&ip[..at], &packet[..at]);
        assert_eq!(&ip[at + 2..], &packet[at + 2..]);
        let partial = u16::from_be_bytes([ip[at], ip[at + 1]]);
        assert_eq!(partial, pseudo_header_sum(ip, ip[6], ip.len() - 40));
    }

    #[test]
    fn single_segment_stays_plain() {
        let p = tcp(1, b"x").build();
        let (records, _) = run(std::slice::from_ref(&p));
        assert_partial(&records[0], &p, 16);
    }

    #[test]
    fn other_packets_stay_unchanged() {
        let mut p = udp(b"x");
        p[6] = 59; // no next header
        let (records, _) = run(std::slice::from_ref(&p));
        assert_eq!(vnet(&records[0]).flags, 0);
        assert_eq!(&records[0][VIRTIO_NET_HDR_LEN..], &p[..]);
    }

    #[test]
    fn short_or_psh_segment_ends_superpacket() {
        let mut last = tcp(300, &[3; 100]);
        last.flags |= TCP_PSH;
        let p = vec![
            tcp(100, &[1; 100]).build(),
            tcp(200, &[2; 100]).build(),
            last.build(),
            tcp(400, &[4; 100]).build(),
            tcp(500, &[5; 50]).build(),
            tcp(550, &[6; 50]).build(),
        ];
        let (records, coalesced) = run(&p);
        // [100, 200, 300+PSH] [400, 500 (short)] [550]
        assert_eq!(records.len(), 3);
        assert_eq!(coalesced, 3);
        let first = &records[0][VIRTIO_NET_HDR_LEN..];
        assert_ne!(first[53] & TCP_PSH, 0, "PSH carried over");
        assert_eq!(u16::from_be_bytes([first[4], first[5]]), 320);
        assert_eq!(
            u16::from_be_bytes([
                records[1][VIRTIO_NET_HDR_LEN + 4],
                records[1][VIRTIO_NET_HDR_LEN + 5]
            ]),
            170
        );
    }

    #[test]
    fn does_not_merge_mismatches() {
        let base = || tcp(100, &[1; 100]);
        let mut other_port = tcp(200, &[2; 100]);
        other_port.src_port = 1001;
        let mut other_options = tcp(200, &[2; 100]);
        other_options.options = vec![1, 1, 1, 1];
        let mut other_hop = tcp(200, &[2; 100]);
        other_hop.hop_limit = 63;
        let mut fin = tcp(200, &[2; 100]);
        fin.flags |= TCP_FIN;
        let cases = [
            tcp(250, &[2; 100]), // gap in sequence numbers
            tcp(200, &[2; 101]), // larger than the first segment
            tcp(200, &[]),       // no payload
            other_port,
            other_options,
            other_hop,
            fin,
        ];
        for (i, case) in cases.into_iter().enumerate() {
            let (records, coalesced) = run(&[base().build(), case.build()]);
            assert_eq!((records.len(), coalesced), (2, 0), "case {i}");
        }
        // a congestion mark (CE in the traffic class) must neither get lost
        // nor spread to other segments
        let mut marked = tcp(200, &[2; 100]).build();
        marked[1] |= 0x30;
        let (records, coalesced) = run(&[base().build(), marked]);
        assert_eq!((records.len(), coalesced), (2, 0), "CE");
    }

    #[test]
    fn non_tcp_packet_interrupts() {
        let mut udp = tcp(0, b"").build();
        udp[6] = 17;
        let p = vec![
            tcp(100, &[1; 100]).build(),
            udp,
            tcp(200, &[2; 100]).build(),
        ];
        let (records, coalesced) = run(&p);
        assert_eq!((records.len(), coalesced), (3, 0));
    }

    #[test]
    fn respects_ipv6_payload_limit() {
        // 1400-byte segments: at most 46 fit into 65535 bytes of TCP
        let p: Vec<Vec<u8>> = (0..50u32)
            .map(|i| tcp(i * 1400, &[0; 1400]).build())
            .collect();
        let (records, coalesced) = run(&p);
        assert_eq!(records.len(), 2);
        assert_eq!(coalesced, 48);
        let first = &records[0][VIRTIO_NET_HDR_LEN..];
        assert_eq!(
            u16::from_be_bytes([first[4], first[5]]) as usize,
            20 + 46 * 1400
        );
    }

    fn udp_from(src_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut u = vec![0u8; UDP_HEADER_LEN];
        u[0..2].copy_from_slice(&src_port.to_be_bytes());
        u[2..4].copy_from_slice(&4433u16.to_be_bytes());
        u[4..6].copy_from_slice(&((UDP_HEADER_LEN + payload.len()) as u16).to_be_bytes());
        u.extend_from_slice(payload);
        let mut p = vec![0u8; IPV6_HEADER_LEN];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(u.len() as u16).to_be_bytes());
        p[6] = IPPROTO_UDP;
        p[7] = 64;
        p[8..24].copy_from_slice(&SRC.octets());
        p[24..40].copy_from_slice(&DST.octets());
        p.extend_from_slice(&u);
        let csum = !fold(sum16(
            &p[40..],
            u64::from(pseudo_header_sum(&p, IPPROTO_UDP, u.len())),
        ));
        p[46..48].copy_from_slice(&csum.to_be_bytes());
        p
    }

    fn udp(payload: &[u8]) -> Vec<u8> {
        udp_from(1000, payload)
    }

    #[test]
    fn merges_udp_datagrams() {
        let p: Vec<Vec<u8>> = (0..3u8)
            .map(|i| udp(&[i; 100]))
            .chain([udp(&[9; 40])])
            .collect();
        let (records, coalesced) = run(&p);
        assert_eq!((records.len(), coalesced), (1, 3));
        let r = &records[0];
        let h = vnet(r);
        assert_eq!(h.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
        assert_eq!(h.gso_type, VIRTIO_NET_HDR_GSO_UDP_L4);
        assert_eq!(
            (h.hdr_len, h.gso_size, h.csum_start, h.csum_offset),
            (48, 100, 40, 6)
        );
        let ip = &r[VIRTIO_NET_HDR_LEN..];
        let udp_len = 8 + 340;
        assert_eq!(u16::from_be_bytes([ip[4], ip[5]]) as usize, udp_len);
        assert_eq!(u16::from_be_bytes([ip[44], ip[45]]) as usize, udp_len);
        assert_eq!(&ip[40..44], &p[0][40..44], "ports");
        let payload: Vec<u8> = (0..3u8).flat_map(|i| [i; 100]).chain([9; 40]).collect();
        assert_eq!(&ip[48..], &payload[..]);
        let partial = u16::from_be_bytes([ip[46], ip[47]]);
        assert_eq!(partial, pseudo_header_sum(ip, IPPROTO_UDP, udp_len));
    }

    #[test]
    fn udp_needs_uso() {
        let p: Vec<Vec<u8>> = (0..3u8).map(|i| udp(&[i; 100])).collect();
        let (records, coalesced) = run_with(false, &p);
        assert_eq!((records.len(), coalesced), (3, 0));
        for (r, p) in records.iter().zip(&p) {
            assert_partial(r, p, 6);
        }
        // TCP is still merged
        let p: Vec<Vec<u8>> = (0..2u32).map(|i| tcp(i * 100, &[0; 100]).build()).collect();
        assert_eq!(run_with(false, &p).1, 1);
    }

    #[test]
    fn udp_short_datagram_ends_superpacket() {
        let p = vec![
            udp(&[1; 100]),
            udp(&[2; 60]),
            udp(&[3; 60]),
            udp(&[4; 100]), // larger than the open superpacket's size
            udp(&[5; 100]),
        ];
        let (records, coalesced) = run(&p);
        // [100, 60 (short)] [60] [100, 100]: 100 is too large to follow 60
        assert_eq!(records.len(), 3);
        assert_eq!(coalesced, 2);
        assert_eq!(
            vnet(&records[1]).gso_type,
            0,
            "a single datagram stays plain"
        );
    }

    #[test]
    fn does_not_merge_udp_mismatches() {
        let mut marked = udp(&[2; 100]);
        marked[1] |= 0x30;
        let mut bad_len = udp(&[2; 100]);
        bad_len[45] -= 1;
        let cases = [
            udp_from(1001, &[2; 100]), // other flow
            udp(&[]),                  // no payload
            marked,                    // congestion mark
            bad_len,                   // UDP length doesn't match IPv6
            tcp(0, &[2; 100]).build(),
        ];
        for (i, case) in cases.into_iter().enumerate() {
            let (records, coalesced) = run(&[udp(&[1; 100]), case]);
            assert_eq!((records.len(), coalesced), (2, 0), "case {i}");
        }
        // nor a UDP datagram into a TCP superpacket
        let (records, _) = run(&[tcp(0, &[1; 100]).build(), udp(&[2; 100])]);
        assert_eq!(records.len(), 2);
    }

    #[test]
    fn respects_udp_segment_limit() {
        let p: Vec<Vec<u8>> = (0..MAX_UDP_SEGMENTS + 1).map(|_| udp(&[0; 10])).collect();
        let (records, coalesced) = run(&p);
        assert_eq!(records.len(), 2);
        assert_eq!(coalesced as usize, MAX_UDP_SEGMENTS - 1);
    }
}

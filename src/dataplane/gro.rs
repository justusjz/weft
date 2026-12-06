//! Coalescing received packets into TUN superpackets (GRO).
//!
//! While the receive worker appends decrypted IP packets to its output,
//! consecutive segments of the same flow are merged into the last record,
//! which then becomes a superpacket for TUN: TCP segments become a TSO
//! superpacket (`GSO_TCPV4` or `GSO_TCPV6`), UDP datagrams a USO one
//! (`GSO_UDP_L4`). The kernel processes one large packet instead of many
//! small ones, TUN sees one write instead of many, and a receiving socket
//! with `UDP_GRO` gets the whole batch at once.
//!
//! The merge rules follow Linux GRO: same flow and identical headers except
//! for the length and checksum fields (and for TCP, the sequence number and
//! PSH); for TCP, consecutive sequence numbers and only ACK/PSH segments
//! with payload; all segments of the same size, except a smaller last one.
//! PSH or a smaller segment closes the superpacket. Only the last record is
//! ever extended, so packet order is preserved.
//!
//! Every TCP or UDP packet directly after the IP header (see `Transport`) is
//! written with `NEEDS_CSUM` and a partial checksum, merged or not: the
//! sender may have left it partial (see `segment`), and the kernel completes
//! it only if the packet leaves the host again. That also spares the kernel verifying the
//! checksum: TUN ignores `DATA_VALID`, so without `NEEDS_CSUM`, it checks
//! every packet's checksum on delivery. Other packets carry no flags.

use crate::dataplane::{
    pipeline::Output,
    rx::VIRTIO_NET_HDR_LEN,
    segment::{
        IPPROTO_TCP, IPPROTO_UDP, Transport, pseudo_header_sum, set_ip_length, set_partial_checksum,
    },
    vnet::{
        VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_TCPV6,
        VIRTIO_NET_HDR_GSO_UDP_L4,
    },
};

/// The longest IP header: IPv4 with 40 bytes of options.
const MAX_IP_HEADER_LEN: usize = 60;

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;
const TCP_URG: u8 = 0x20;
const TCP_ECE: u8 = 0x40;
const TCP_CWR: u8 = 0x80;

/// IPv4's Don't Fragment flag, in the byte at offset 6.
const IPV4_DF: u8 = 0x40;

/// The largest value of the IP length fields: IPv6's payload length
/// (without jumbograms), IPv4's total length.
const MAX_IP_LENGTH: usize = 65_535;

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
    /// Length of the IP header.
    ip_len: usize,
    /// Length of the TCP or UDP header.
    header_len: usize,
    payload_len: usize,
    /// TCP only.
    seq: u32,
    psh: bool,
    /// IPv4 only: the identification field.
    id: Option<u16>,
}

impl Segment {
    /// What the IP length field would say for a packet with these headers
    /// and `payload_len` bytes of payload.
    fn ip_length(&self, payload_len: usize) -> usize {
        let ip = if self.id.is_some() { self.ip_len } else { 0 };
        ip + self.header_len + payload_len
    }
}

/// Check whether `packet` (a validated IP packet) can take part in
/// coalescing. UDP only if `udp` is set, i.e. the TUN device takes USO.
/// IPv4 only with Don't Fragment: the kernel numbers the segments of a
/// superpacket consecutively, so merging needs consecutive IDs, and those
/// only matter for packets that may be fragmented.
fn parse_segment(packet: &[u8], udp: bool) -> Option<Segment> {
    let transport = Transport::parse(packet)?;
    let id = if transport.is_ipv4() {
        if packet[6] & IPV4_DF == 0 {
            return None;
        }
        Some(u16::from_be_bytes([packet[4], packet[5]]))
    } else {
        None
    };
    let l4 = &packet[transport.ip_len..];
    let header_len = transport.header_len;
    let payload_len = l4.len() - header_len;
    match transport.proto {
        IPPROTO_TCP => {
            let flags = l4[13];
            let forbidden = TCP_FIN | TCP_SYN | TCP_RST | TCP_URG | TCP_ECE | TCP_CWR;
            if flags & TCP_ACK == 0 || flags & forbidden != 0 || payload_len == 0 {
                return None;
            }
            Some(Segment {
                proto: Proto::Tcp,
                ip_len: transport.ip_len,
                header_len,
                payload_len,
                seq: u32::from_be_bytes(l4[4..8].try_into().unwrap()),
                psh: flags & TCP_PSH != 0,
                id,
            })
        }
        IPPROTO_UDP if udp => {
            // the UDP length must match the IP packet's, or merging would
            // change what the receiver sees
            if payload_len == 0 || usize::from(u16::from_be_bytes([l4[4], l4[5]])) != l4.len() {
                return None;
            }
            Some(Segment {
                proto: Proto::Udp,
                ip_len: transport.ip_len,
                header_len,
                payload_len,
                seq: 0,
                psh: false,
                id,
            })
        }
        _ => None,
    }
}

/// The superpacket currently open at the end of the output.
struct Open {
    proto: Proto,
    /// IP and TCP/UDP header of the first segment, for comparison.
    header: [u8; MAX_IP_HEADER_LEN + 60],
    ip_len: usize,
    header_len: usize,
    /// Payload size of every segment except possibly the last.
    gso_size: usize,
    next_seq: u32,
    /// IPv4: the ID the next segment must have.
    next_id: Option<u16>,
    segments: usize,
    /// TCP/UDP payload bytes in the superpacket so far.
    payload_len: usize,
}

impl Open {
    fn header(&self) -> &[u8] {
        &self.header[..self.ip_len + self.header_len]
    }

    /// Whether `packet` continues this superpacket.
    fn accepts(&self, packet: &[u8], segment: &Segment) -> bool {
        if segment.proto != self.proto
            || segment.ip_len != self.ip_len
            || segment.header_len != self.header_len
            || segment.payload_len > self.gso_size
            || segment.id != self.next_id
            || segment.ip_length(self.payload_len + segment.payload_len) > MAX_IP_LENGTH
        {
            return false;
        }
        let ours = self.header();
        let theirs = &packet[..ours.len()];
        let ip = self.ip_len;
        let same_ip = if self.next_id.is_some() {
            // IPv4: everything but the total length, ID and checksum
            ours[..2] == theirs[..2]
                && ours[6..10] == theirs[6..10]
                && ours[12..ip] == theirs[12..ip]
        } else {
            // IPv6: everything but the payload length
            ours[..4] == theirs[..4] && ours[6..ip] == theirs[6..ip]
        };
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

/// Which superpackets the TUN device takes, and so what is coalesced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunOffload {
    /// None: plain packets, without virtio-net headers (e.g. Android).
    None,
    /// TCP superpackets (TSO).
    Tcp,
    /// TCP and UDP superpackets (TSO and USO, Linux 6.2+).
    TcpUdp,
}

/// Builds the output of a receive work item, coalescing where possible.
pub struct Coalescer {
    open: Option<Open>,
    offload: TunOffload,
    /// Segments merged into a previous one.
    pub coalesced: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct NoSpace;

impl Coalescer {
    /// A coalescer for one output, merging what the TUN device takes.
    /// Records always start with a virtio-net header; for a device
    /// without them, the TUN sink completes and strips it (see `tun`).
    pub fn new(offload: TunOffload) -> Coalescer {
        Coalescer {
            open: None,
            offload,
            coalesced: 0,
        }
    }

    /// Stop merging into the last record: something else follows it.
    pub fn end_superpacket(&mut self) {
        self.open = None;
    }

    /// Append a validated IP packet to `output`, merging it into the last
    /// record if it continues a superpacket there.
    pub fn append(&mut self, output: &mut Output, packet: &[u8]) -> Result<(), NoSpace> {
        let segment = match self.offload {
            TunOffload::None => None,
            TunOffload::Tcp => parse_segment(packet, false),
            TunOffload::TcpUdp => parse_segment(packet, true),
        };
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
            vnet[6..8].copy_from_slice(&(transport.ip_len as u16).to_ne_bytes());
            vnet[8..10].copy_from_slice(&(transport.csum_offset() as u16).to_ne_bytes());
            set_partial_checksum(ip, transport);
        }
        if let Some(segment) = segment
            && !segment.psh
        {
            let mut header = [0u8; MAX_IP_HEADER_LEN + 60];
            let len = segment.ip_len + segment.header_len;
            header[..len].copy_from_slice(&packet[..len]);
            self.open = Some(Open {
                proto: segment.proto,
                header,
                ip_len: segment.ip_len,
                header_len: segment.header_len,
                gso_size: segment.payload_len,
                next_seq: segment.seq.wrapping_add(segment.payload_len as u32),
                next_id: segment.id.map(|id| id.wrapping_add(1)),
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
        let payload = &packet[open.ip_len + segment.header_len..];
        let Some(tail) = output.extend_last(payload.len()) else {
            return false;
        };
        tail.copy_from_slice(payload);
        open.segments += 1;
        open.payload_len += segment.payload_len;
        open.next_seq = open.next_seq.wrapping_add(segment.payload_len as u32);
        open.next_id = open.next_id.map(|id| id.wrapping_add(1));
        self.coalesced += 1;

        let ipv4 = open.next_id.is_some();
        let (gso_type, proto, csum_offset) = match open.proto {
            Proto::Tcp if ipv4 => (VIRTIO_NET_HDR_GSO_TCPV4, IPPROTO_TCP, 16),
            Proto::Tcp => (VIRTIO_NET_HDR_GSO_TCPV6, IPPROTO_TCP, 16),
            Proto::Udp => (VIRTIO_NET_HDR_GSO_UDP_L4, IPPROTO_UDP, 6),
        };
        let record = output.last_mut().unwrap();
        let (vnet, ip) = record.split_at_mut(VIRTIO_NET_HDR_LEN);
        if open.segments == 2 {
            // the record becomes a superpacket, which the kernel segments if
            // it has to (NEEDS_CSUM and the checksum location are already
            // set from the first segment)
            let hdr_len = (open.ip_len + open.header_len) as u16;
            vnet[1] = gso_type;
            vnet[2..4].copy_from_slice(&hdr_len.to_ne_bytes());
            vnet[4..6].copy_from_slice(&(open.gso_size as u16).to_ne_bytes());
        }
        let l4 = open.ip_len;
        let l4_len = open.header_len + open.payload_len;
        set_ip_length(ip, l4, l4 + l4_len);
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

    const IPV6_HEADER_LEN: usize = 40;
    const UDP_HEADER_LEN: usize = 8;
    use crate::dataplane::vnet::VirtioNetHdr;
    use std::net::Ipv6Addr;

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
        run_with(TunOffload::TcpUdp, packets)
    }

    fn run_with(offload: TunOffload, packets: &[Vec<u8>]) -> (Vec<Vec<u8>>, u64) {
        let mut out = Output::new(BufferPool::leaked(1, OUTPUT_BUF_SIZE)).unwrap();
        let mut c = Coalescer::new(offload);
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
        let (records, coalesced) = run_with(TunOffload::Tcp, &p);
        assert_eq!((records.len(), coalesced), (3, 0));
        for (r, p) in records.iter().zip(&p) {
            assert_partial(r, p, 6);
        }
        // TCP is still merged
        let p: Vec<Vec<u8>> = (0..2u32).map(|i| tcp(i * 100, &[0; 100]).build()).collect();
        assert_eq!(run_with(TunOffload::Tcp, &p).1, 1);
    }

    /// Without offloads, nothing is merged, but checksums are still left
    /// partial for the TUN sink to complete.
    #[test]
    fn nothing_merged_without_offload() {
        let p: Vec<Vec<u8>> = (0..3u8).map(|i| udp(&[i; 100])).collect();
        let (records, coalesced) = run_with(TunOffload::None, &p);
        assert_eq!((records.len(), coalesced), (3, 0));
        for (r, p) in records.iter().zip(&p) {
            assert_partial(r, p, 6);
        }
        let p: Vec<Vec<u8>> = (0..3u32).map(|i| tcp(i * 100, &[0; 100]).build()).collect();
        let (records, coalesced) = run_with(TunOffload::None, &p);
        assert_eq!((records.len(), coalesced), (3, 0));
        assert!(records.iter().all(|r| vnet(r).gso_type == 0));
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

    /// A TCP segment over IPv4 with Don't Fragment and ID `id`, with a
    /// valid header checksum and a full TCP checksum.
    fn tcp_v4(seq: u32, id: u16, payload: &[u8]) -> Vec<u8> {
        let v6 = tcp(seq, payload).build();
        let t = &v6[IPV6_HEADER_LEN..];
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&((20 + t.len()) as u16).to_be_bytes());
        p[4..6].copy_from_slice(&id.to_be_bytes());
        p[6] = IPV4_DF;
        p[8] = 64;
        p[9] = IPPROTO_TCP;
        p[12..16].copy_from_slice(&[10, 42, 0, 2]);
        p[16..20].copy_from_slice(&[10, 42, 0, 1]);
        crate::dataplane::segment::set_ipv4_header_checksum(&mut p);
        p.extend_from_slice(t);
        // the checksum the IPv6 packet had doesn't fit anymore
        p[36..38].fill(0);
        let csum = !fold(sum16(
            &p[20..],
            u64::from(pseudo_header_sum(&p, IPPROTO_TCP, t.len())),
        ));
        p[36..38].copy_from_slice(&csum.to_be_bytes());
        p
    }

    fn ipv4_header_valid(ip: &[u8]) -> bool {
        fold(sum16(&ip[..20], 0)) == 0xffff
    }

    #[test]
    fn merges_ipv4_segments() {
        let p: Vec<Vec<u8>> = (0..4u16)
            .map(|i| tcp_v4(1000 + u32::from(i) * 100, 7 + i, &[i as u8; 100]))
            .collect();
        let (records, coalesced) = run(&p);
        assert_eq!((records.len(), coalesced), (1, 3));
        let r = &records[0];
        let h = vnet(r);
        assert_eq!(h.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
        assert_eq!(h.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
        assert_eq!(
            (h.hdr_len, h.gso_size, h.csum_start, h.csum_offset),
            (40, 100, 20, 16)
        );
        let ip = &r[VIRTIO_NET_HDR_LEN..];
        // the total length covers everything, the first segment's ID stays
        assert_eq!(usize::from(u16::from_be_bytes([ip[2], ip[3]])), ip.len());
        assert_eq!(ip.len(), 20 + 20 + 400);
        assert_eq!(u16::from_be_bytes([ip[4], ip[5]]), 7);
        assert!(ipv4_header_valid(ip));
        let payload: Vec<u8> = (0..4u8).flat_map(|i| [i; 100]).collect();
        assert_eq!(&ip[40..], &payload[..]);
        let partial = u16::from_be_bytes([ip[36], ip[37]]);
        assert_eq!(partial, pseudo_header_sum(ip, IPPROTO_TCP, 420));
    }

    #[test]
    fn single_ipv4_segment_gets_a_partial_checksum() {
        let p = tcp_v4(1000, 7, b"alone");
        let mut psh = p.clone();
        psh[33] |= TCP_PSH;
        let (records, _) = run(&[psh.clone()]);
        let h = vnet(&records[0]);
        assert_eq!((h.flags, h.gso_type), (VIRTIO_NET_HDR_F_NEEDS_CSUM, 0));
        assert_eq!((h.csum_start, h.csum_offset), (20, 16));
        let ip = &records[0][VIRTIO_NET_HDR_LEN..];
        assert_eq!(&ip[..36], &psh[..36]);
        assert_eq!(&ip[38..], &psh[38..]);
        assert_eq!(
            u16::from_be_bytes([ip[36], ip[37]]),
            pseudo_header_sum(ip, IPPROTO_TCP, ip.len() - 20)
        );
    }

    #[test]
    fn does_not_merge_ipv4_mismatches() {
        let first = tcp_v4(1000, 7, &[1; 100]);
        // IDs not consecutive
        let (records, _) = run(&[first.clone(), tcp_v4(1100, 9, &[2; 100])]);
        assert_eq!(records.len(), 2);
        // without Don't Fragment
        let mut no_df = tcp_v4(1100, 8, &[2; 100]);
        no_df[6] = 0;
        crate::dataplane::segment::set_ipv4_header_checksum(&mut no_df);
        let (records, _) = run(&[first.clone(), no_df]);
        assert_eq!(records.len(), 2);
        // another TTL
        let mut ttl = tcp_v4(1100, 8, &[2; 100]);
        ttl[8] = 63;
        crate::dataplane::segment::set_ipv4_header_checksum(&mut ttl);
        let (records, _) = run(&[first.clone(), ttl]);
        assert_eq!(records.len(), 2);
        // IPv6 after IPv4, with the same ports and sequence numbers
        let (records, _) = run(&[first, tcp(1100, &[2; 100]).build()]);
        assert_eq!(records.len(), 2);
    }

    #[test]
    fn ipv4_fragments_keep_their_checksums() {
        let mut first = tcp_v4(1000, 7, &[1; 100]);
        first[6] |= 0x20; // more fragments
        crate::dataplane::segment::set_ipv4_header_checksum(&mut first);
        let (records, _) = run(&[first.clone()]);
        let h = vnet(&records[0]);
        assert_eq!((h.flags, h.gso_type), (0, 0));
        assert_eq!(&records[0][VIRTIO_NET_HDR_LEN..], &first[..]);
    }

    #[test]
    fn respects_ipv4_total_length_limit() {
        // segments of 1000 bytes: 65 of them fit (65535 - 40 = 65495)
        let p: Vec<Vec<u8>> = (0..66u16)
            .map(|i| tcp_v4(u32::from(i) * 1000, i, &[i as u8; 1000]))
            .collect();
        let (records, _) = run(&p);
        assert_eq!(records.len(), 2);
        let ip = &records[0][VIRTIO_NET_HDR_LEN..];
        assert_eq!(ip.len(), 40 + 65_000);
        assert_eq!(usize::from(u16::from_be_bytes([ip[2], ip[3]])), ip.len());
    }
}

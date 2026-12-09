//! TCP and UDP checksums inside the tunnel, and segmenting superpackets.
//!
//! When TCP or UDP directly follows the fixed IPv6 header, or the IPv4
//! header of an unfragmented packet, Weft leaves its checksum partial: the
//! field holds only the pseudo-header sum, as the kernel hands it over with
//! checksum offload. The AEAD already protects the whole packet, so the
//! sender doesn't compute a checksum the receiver would ignore anyway. The
//! receiver writes every such packet to TUN with `NEEDS_CSUM` (see `gro`),
//! so the kernel completes the checksum only if the packet leaves the host
//! again. Other packets (other protocols, extension headers in front, IPv4
//! fragments) keep complete checksums.
//!
//! Superpackets may also come with IPv6 extension headers in front; their
//! segments get complete checksums (see `split_complete`).

const IPV6_HEADER_LEN: usize = 40;
const IPV4_MIN_HEADER_LEN: usize = 20;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
// IPv6 extension headers a superpacket may carry in front of TCP or UDP:
// hop-by-hop options, routing, and destination options. Not fragment
// headers, nor AH, which covers the payload.
const IPPROTO_HOPOPTS: u8 = 0;
const IPPROTO_ROUTING: u8 = 43;
const IPPROTO_DSTOPTS: u8 = 60;
const UDP_HEADER_LEN: usize = 8;

const TCP_FIN: u8 = 0x01;
const TCP_PSH: u8 = 0x08;
const TCP_CWR: u8 = 0x80;

/// A TCP or UDP header directly after the fixed IPv6 header, or after the
/// IPv4 header (with any options) of an unfragmented packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transport {
    pub proto: u8,
    pub ipv4: bool,
    /// Length of the IP header in front: 40, or IPv4's with options (or,
    /// from `parse_extended`, IPv6's with extension headers).
    pub ip_len: usize,
    /// Length of the TCP or UDP header.
    pub header_len: usize,
}

impl Transport {
    /// Parse the transport header of an IP packet whose checksum may be
    /// left partial, or `None` for anything else.
    pub fn parse(packet: &[u8]) -> Option<Transport> {
        let (proto, ip_len) = match packet.first()? >> 4 {
            6 if packet.len() >= IPV6_HEADER_LEN => (packet[6], IPV6_HEADER_LEN),
            4 if packet.len() >= IPV4_MIN_HEADER_LEN => {
                // a fragment's checksum covers the reassembled packet
                if u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0 {
                    return None;
                }
                (packet[9], usize::from(packet[0] & 0x0f) * 4)
            }
            _ => return None,
        };
        if ip_len < IPV4_MIN_HEADER_LEN {
            return None;
        }
        Transport::at(packet, proto, ip_len)
    }

    /// Like `parse`, but an IPv6 packet's TCP or UDP header may also follow
    /// hop-by-hop, routing or destination options headers. For superpackets,
    /// which `split_complete` cuts.
    pub fn parse_extended(packet: &[u8]) -> Option<Transport> {
        if packet.first()? >> 4 != 6 || packet.len() < IPV6_HEADER_LEN {
            return Transport::parse(packet);
        }
        let (mut proto, mut ip_len) = (packet[6], IPV6_HEADER_LEN);
        while let IPPROTO_HOPOPTS | IPPROTO_ROUTING | IPPROTO_DSTOPTS = proto {
            let header = packet.get(ip_len..ip_len + 2)?;
            proto = header[0];
            ip_len += (usize::from(header[1]) + 1) * 8;
        }
        Transport::at(packet, proto, ip_len)
    }

    /// The TCP or UDP header (`proto`) at `ip_len` into `packet`.
    fn at(packet: &[u8], proto: u8, ip_len: usize) -> Option<Transport> {
        let l4 = packet.get(ip_len..)?;
        let (header_len, min) = match proto {
            IPPROTO_TCP if l4.len() >= 20 => (usize::from(l4[12] >> 4) * 4, 20),
            IPPROTO_UDP => (UDP_HEADER_LEN, UDP_HEADER_LEN),
            _ => return None,
        };
        (header_len >= min && header_len <= l4.len()).then_some(Transport {
            proto,
            ipv4: packet[0] >> 4 == 4,
            ip_len,
            header_len,
        })
    }

    pub fn is_ipv4(self) -> bool {
        self.ipv4
    }

    /// Offset of the checksum field within the transport header.
    pub fn csum_offset(self) -> usize {
        if self.proto == IPPROTO_TCP { 16 } else { 6 }
    }

    /// Offset of the checksum field within the packet.
    pub fn csum_at(self) -> usize {
        self.ip_len + self.csum_offset()
    }

    /// Length of the IP and transport headers.
    pub fn headers_len(self) -> usize {
        self.ip_len + self.header_len
    }
}

/// Write the header checksum of an IPv4 packet (whose header length is
/// valid).
pub fn set_ipv4_header_checksum(packet: &mut [u8]) {
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    packet[10..12].fill(0);
    let mut sum: u32 = 0;
    for pair in packet[..header_len].chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
}

/// Set the length field of an IP packet's header to `len` bytes in all.
/// For IPv4, also the header checksum.
pub fn set_ip_length(packet: &mut [u8], len: usize) {
    if packet[0] >> 4 == 4 {
        packet[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        set_ipv4_header_checksum(packet);
    } else {
        // IPv6's payload length counts extension headers too
        packet[4..6].copy_from_slice(&((len - IPV6_HEADER_LEN) as u16).to_be_bytes());
    }
}

/// The folded (not inverted) pseudo-header sum for an IP packet with
/// `l4_len` bytes of transport header and data: a partial checksum, as the
/// kernel expects it in the checksum field with `NEEDS_CSUM`.
pub fn pseudo_header_sum(packet: &[u8], proto: u8, l4_len: usize) -> u16 {
    let addresses = if packet[0] >> 4 == 4 {
        &packet[12..20]
    } else {
        &packet[8..40]
    };
    let mut sum: u64 = 0;
    for pair in addresses.chunks_exact(2) {
        sum += u64::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    sum += l4_len as u64;
    sum += u64::from(proto);
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// The Internet checksum of `data`, with `sum` added (e.g. a pseudo-header).
pub fn checksum(data: &[u8], mut sum: u64) -> u16 {
    let mut chunks = data.chunks_exact(2);
    for pair in &mut chunks {
        sum += u64::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    if let [last] = chunks.remainder() {
        sum += u64::from(*last) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Write the partial checksum into a packet with `transport`.
pub fn set_partial_checksum(packet: &mut [u8], transport: Transport) {
    let l4_len = packet.len() - transport.ip_len;
    let at = transport.csum_at();
    let partial = pseudo_header_sum(packet, transport.proto, l4_len);
    packet[at..at + 2].copy_from_slice(&partial.to_be_bytes());
}

/// Cut a TSO/USO superpacket into segments of `gso_size` bytes of payload,
/// each written to `slots[i][offset..]` with its own headers and a partial
/// checksum. Returns the length of every segment's packet in `sizes`, and
/// the number of segments, or `None` if the slots don't fit them.
pub fn split(
    packet: &[u8],
    transport: Transport,
    gso_size: usize,
    slots: &mut [&mut [u8]],
    sizes: &mut [usize],
    offset: usize,
) -> Option<usize> {
    let headers_len = transport.headers_len();
    let payload = packet.get(headers_len..).filter(|p| !p.is_empty())?;
    if gso_size == 0 {
        return None;
    }
    let count = payload.len().div_ceil(gso_size);
    if count > slots.len() || count > sizes.len() {
        return None;
    }
    let l4 = transport.ip_len;
    let seq = (transport.proto == IPPROTO_TCP)
        .then(|| u32::from_be_bytes(packet[l4 + 4..l4 + 8].try_into().unwrap()));
    // IPv4: like Linux, the segments' IDs count up from the superpacket's
    let id = transport
        .is_ipv4()
        .then(|| u16::from_be_bytes([packet[4], packet[5]]));
    for (i, data) in payload.chunks(gso_size).enumerate() {
        let len = headers_len + data.len();
        let out = slots[i].get_mut(offset..offset + len)?;
        out[..headers_len].copy_from_slice(&packet[..headers_len]);
        out[headers_len..].copy_from_slice(data);
        let l4_len = len - l4;
        if let Some(id) = id {
            out[4..6].copy_from_slice(&id.wrapping_add(i as u16).to_be_bytes());
        }
        set_ip_length(out, len);
        match seq {
            Some(seq) => {
                let seq = seq.wrapping_add((i * gso_size) as u32);
                out[l4 + 4..l4 + 8].copy_from_slice(&seq.to_be_bytes());
                // like Linux: CWR only on the first segment, FIN and PSH
                // only on the last
                if i > 0 {
                    out[l4 + 13] &= !TCP_CWR;
                }
                if i + 1 < count {
                    out[l4 + 13] &= !(TCP_FIN | TCP_PSH);
                }
            }
            None => out[l4 + 4..l4 + 6].copy_from_slice(&(l4_len as u16).to_be_bytes()),
        }
        set_partial_checksum(out, transport);
        sizes[i] = len;
    }
    Some(count)
}

/// Like `split`, but completing every segment's checksum: for superpackets
/// with IPv6 extension headers (see `Transport::parse_extended`), whose
/// checksums the receiver doesn't leave partial.
///
/// The checksum field of the superpacket must hold the kernel's partial
/// sum, over the pseudo-header with the superpacket's transport length.
/// Each segment's is adjusted to its own length, like Linux's GSO does: the
/// addresses stay as the kernel summed them, which matters with a routing
/// header, whose final destination is in the pseudo-header rather than the
/// IPv6 destination.
pub fn split_complete(
    packet: &[u8],
    transport: Transport,
    gso_size: usize,
    slots: &mut [&mut [u8]],
    sizes: &mut [usize],
    offset: usize,
) -> Option<usize> {
    let at = transport.csum_at();
    let field = u16::from_be_bytes(packet.get(at..at + 2)?.try_into().unwrap());
    let total_l4 = packet.len() - transport.ip_len;
    let count = split(packet, transport, gso_size, slots, sizes, offset)?;
    for (slot, &len) in slots.iter_mut().zip(&sizes[..count]) {
        let out = &mut slot[offset..offset + len];
        let l4_len = len - transport.ip_len;
        // ones' complement: subtract the old length by adding its complement
        let sum = u64::from(field)
            + u64::from(!(total_l4 >> 16) as u16)
            + u64::from(!(total_l4 as u16))
            + (l4_len >> 16) as u64
            + u64::from(l4_len as u16);
        out[at..at + 2].fill(0);
        // a computed 0 is sent as 0xffff (required for UDP, where 0 means
        // "no checksum")
        let checksum = match checksum(&out[transport.ip_len..], sum) {
            0 => 0xffff,
            c => c,
        };
        out[at..at + 2].copy_from_slice(&checksum.to_be_bytes());
    }
    Some(count)
}

/// The options of an IPv4 header (between the fixed header and
/// `header_len`) that every fragment must repeat: those with the "copied"
/// flag (RFC 791). Returns them padded to a multiple of 4 bytes, or `None`
/// if the options are malformed.
fn copied_options(options: &[u8]) -> Option<Vec<u8>> {
    let mut copied = Vec::new();
    let mut rest = options;
    while let Some(&kind) = rest.first() {
        let len = match kind {
            // end of the options; no-operation
            0 => break,
            1 => 1,
            _ => usize::from(*rest.get(1)?),
        };
        if len < 1 || (kind > 1 && len < 2) || len > rest.len() {
            return None;
        }
        if kind & 0x80 != 0 {
            copied.extend_from_slice(&rest[..len]);
        }
        rest = &rest[len..];
    }
    copied.resize(copied.len().next_multiple_of(4), 0);
    Some(copied)
}

/// Fragment an IPv4 packet (which may be a fragment itself) into fragments
/// of at most `mtu` bytes, passing each to `emit`. Returns `false`, before
/// emitting anything, if the packet is malformed or `mtu` too small for
/// any data.
pub fn fragment_ipv4(packet: &[u8], mtu: usize, mut emit: impl FnMut(&mut [u8])) -> bool {
    if packet.len() < IPV4_MIN_HEADER_LEN {
        return false;
    }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if header_len < IPV4_MIN_HEADER_LEN || total_len < header_len || total_len > packet.len() {
        return false;
    }
    let Some(copied) = copied_options(&packet[IPV4_MIN_HEADER_LEN..header_len]) else {
        return false;
    };
    let field = u16::from_be_bytes([packet[6], packet[7]]);
    let (more, offset) = (field & 0x2000 != 0, usize::from(field & 0x1fff) * 8);
    let data = &packet[header_len..total_len];
    // the first fragment keeps all options, the others only the copied ones
    let later_header_len = IPV4_MIN_HEADER_LEN + copied.len();
    let per_fragment = |header: usize| mtu.saturating_sub(header) / 8 * 8;
    if per_fragment(header_len) == 0 || per_fragment(later_header_len) == 0 {
        return false;
    }
    let mut buf = vec![0u8; mtu];
    let mut at = 0;
    while at < data.len() {
        let header = if at == 0 {
            header_len
        } else {
            later_header_len
        };
        let len = per_fragment(header).min(data.len() - at);
        let last = at + len == data.len();
        let out = &mut buf[..header + len];
        out[..IPV4_MIN_HEADER_LEN].copy_from_slice(&packet[..IPV4_MIN_HEADER_LEN]);
        if at == 0 {
            out[IPV4_MIN_HEADER_LEN..header]
                .copy_from_slice(&packet[IPV4_MIN_HEADER_LEN..header_len]);
        } else {
            out[IPV4_MIN_HEADER_LEN..header].copy_from_slice(&copied);
        }
        out[0] = 0x40 | (header / 4) as u8;
        let field = (((offset + at) / 8) as u16) | if last && !more { 0 } else { 0x2000 };
        out[6..8].copy_from_slice(&field.to_be_bytes());
        out[header..].copy_from_slice(&data[at..at + len]);
        set_ip_length(out, header + len);
        emit(out);
        at += len;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv6(proto: u8, l4: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; IPV6_HEADER_LEN];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(l4.len() as u16).to_be_bytes());
        p[6] = proto;
        p[7] = 64;
        p[8] = 0xfd;
        p[23] = 1;
        p[24] = 0xfd;
        p[39] = 2;
        p.extend_from_slice(l4);
        p
    }

    #[test]
    fn parses_transport_headers() {
        let mut tcp = vec![0u8; 32];
        tcp[12] = 8 << 4; // 32 bytes with options
        let t = Transport::parse(&ipv6(IPPROTO_TCP, &tcp)).unwrap();
        assert_eq!((t.header_len, t.csum_at(), t.headers_len()), (32, 56, 72));
        let u = Transport::parse(&ipv6(IPPROTO_UDP, &[0; 8])).unwrap();
        assert_eq!((u.header_len, u.csum_at()), (8, 46));
        // too short, bad data offset, other protocols
        assert!(Transport::parse(&ipv6(IPPROTO_UDP, &[0; 7])).is_none());
        tcp[12] = 9 << 4;
        assert!(Transport::parse(&ipv6(IPPROTO_TCP, &tcp)).is_none());
        tcp[12] = 4 << 4;
        assert!(Transport::parse(&ipv6(IPPROTO_TCP, &tcp)).is_none());
        assert!(Transport::parse(&ipv6(0, &tcp)).is_none());
    }

    /// IPv6 `transport` behind extension headers, each given as its next
    /// header field's value and length in 8-byte units (beyond the first 8).
    fn with_extensions(proto: u8, extensions: &[(u8, u8)], transport: &[u8]) -> Vec<u8> {
        let mut l4 = Vec::new();
        for (i, &(_, units)) in extensions.iter().enumerate() {
            let next = extensions.get(i + 1).map_or(proto, |e| e.0);
            let mut header = vec![0u8; (usize::from(units) + 1) * 8];
            header[0] = next;
            header[1] = units;
            l4.extend_from_slice(&header);
        }
        l4.extend_from_slice(transport);
        ipv6(extensions.first().map_or(proto, |e| e.0), &l4)
    }

    #[test]
    fn parses_after_extension_headers() {
        let mut tcp = vec![0u8; 20];
        tcp[12] = 5 << 4;
        let exts = [(IPPROTO_HOPOPTS, 0), (IPPROTO_DSTOPTS, 1)];
        let p = with_extensions(IPPROTO_TCP, &exts, &tcp);
        assert!(Transport::parse(&p).is_none());
        let t = Transport::parse_extended(&p).unwrap();
        assert_eq!((t.proto, t.ip_len, t.header_len), (IPPROTO_TCP, 64, 20));
        assert!(!t.is_ipv4());
        // without extension headers, the same as `parse`
        let plain = ipv6(IPPROTO_TCP, &tcp);
        assert_eq!(Transport::parse_extended(&plain), Transport::parse(&plain));
        // a fragment header, AH, a truncated chain
        let fragment = with_extensions(IPPROTO_TCP, &[(IPPROTO_ROUTING, 0), (44, 0)], &tcp);
        assert!(Transport::parse_extended(&fragment).is_none());
        let ah = with_extensions(IPPROTO_TCP, &[(51, 1)], &tcp);
        assert!(Transport::parse_extended(&ah).is_none());
        assert!(Transport::parse_extended(&p[..60]).is_none());
        assert!(Transport::parse_extended(&p[..41]).is_none());
    }

    #[test]
    fn completes_checksums_after_extension_headers() {
        let mut udp = vec![0u8; 8];
        udp.extend((0..251u32).map(|i| i as u8));
        let mut p = with_extensions(IPPROTO_UDP, &[(IPPROTO_ROUTING, 2)], &udp);
        let t = Transport::parse_extended(&p).unwrap();
        assert_eq!(t.ip_len, 64);
        // with a routing header, the pseudo-header holds the final
        // destination, not the IPv6 destination
        let with_final = |packet: &[u8]| {
            let mut copy = packet.to_vec();
            copy[24..40].copy_from_slice(&[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]);
            copy
        };
        let total = p.len() - 64;
        let partial = pseudo_header_sum(&with_final(&p), IPPROTO_UDP, total);
        p[70..72].copy_from_slice(&partial.to_be_bytes());
        let mut bufs = vec![vec![0u8; 2 + 72 + 100]; 3];
        let mut slots: Vec<&mut [u8]> = bufs.iter_mut().map(|b| &mut b[..]).collect();
        let mut sizes = [0; 3];
        assert_eq!(
            split_complete(&p, t, 100, &mut slots, &mut sizes, 2),
            Some(3)
        );
        assert_eq!(sizes, [172, 172, 123]);
        for (i, buf) in bufs.iter().enumerate() {
            let s = &buf[2..2 + sizes[i]];
            let l4_len = sizes[i] - 64;
            // the payload length counts the routing header
            assert_eq!(u16::from_be_bytes([s[4], s[5]]) as usize, sizes[i] - 40);
            assert_eq!(u16::from_be_bytes([s[68], s[69]]) as usize, l4_len);
            assert_eq!(&s[40..64], &p[40..64]);
            let pseudo = pseudo_header_sum(&with_final(s), IPPROTO_UDP, l4_len);
            assert_eq!(checksum(&s[64..], u64::from(pseudo)), 0, "segment {i}");
            assert_eq!(&s[72..], &udp[8 + i * 100..(8 + (i + 1) * 100).min(259)]);
        }
    }

    #[test]
    fn splits_udp_with_partial_checksums() {
        let mut udp = vec![0u8; 8];
        udp.extend((0..250u32).map(|i| i as u8));
        let p = ipv6(IPPROTO_UDP, &udp);
        let t = Transport::parse(&p).unwrap();
        let mut bufs = vec![vec![0u8; 3 + 48 + 100]; 3];
        let mut slots: Vec<&mut [u8]> = bufs.iter_mut().map(|b| &mut b[..]).collect();
        let mut sizes = [0; 3];
        assert_eq!(split(&p, t, 100, &mut slots, &mut sizes, 3), Some(3));
        assert_eq!(sizes, [148, 148, 98]);
        for (i, buf) in bufs.iter().enumerate() {
            let s = &buf[3..3 + sizes[i]];
            let l4_len = sizes[i] - 40;
            assert_eq!(u16::from_be_bytes([s[4], s[5]]) as usize, l4_len);
            assert_eq!(u16::from_be_bytes([s[44], s[45]]) as usize, l4_len);
            let partial = u16::from_be_bytes([s[46], s[47]]);
            assert_eq!(partial, pseudo_header_sum(s, IPPROTO_UDP, l4_len));
            assert_eq!(&s[48..], &udp[8 + i * 100..(8 + (i + 1) * 100).min(258)]);
        }
        // a slot too small
        let mut small = [0u8; 100];
        let mut slots: Vec<&mut [u8]> = vec![&mut small[..]];
        assert_eq!(split(&p, t, 100, &mut slots, &mut sizes, 0), None);
    }

    fn ipv4(proto: u8, options: usize, l4: &[u8]) -> Vec<u8> {
        let header_len = IPV4_MIN_HEADER_LEN + options;
        let mut p = vec![0u8; header_len];
        p[0] = 0x40 | (header_len / 4) as u8;
        p[2..4].copy_from_slice(&((header_len + l4.len()) as u16).to_be_bytes());
        p[4..6].copy_from_slice(&0xfffeu16.to_be_bytes());
        p[6] = 0x40;
        p[8] = 64;
        p[9] = proto;
        p[12..16].copy_from_slice(&[10, 42, 0, 2]);
        p[16..20].copy_from_slice(&[10, 42, 0, 1]);
        set_ipv4_header_checksum(&mut p);
        p.extend_from_slice(l4);
        p
    }

    fn ipv4_header_valid(p: &[u8]) -> bool {
        let header_len = usize::from(p[0] & 0x0f) * 4;
        let mut copy = p[..header_len].to_vec();
        set_ipv4_header_checksum(&mut copy);
        copy[..] == p[..header_len]
    }

    #[test]
    fn parses_ipv4_transport_headers() {
        let t = Transport::parse(&ipv4(IPPROTO_TCP, 0, &[0x50; 20])).unwrap();
        assert!(t.is_ipv4());
        assert_eq!((t.ip_len, t.csum_at(), t.headers_len()), (20, 36, 40));
        // options move the transport header
        let u = Transport::parse(&ipv4(IPPROTO_UDP, 8, &[0; 8])).unwrap();
        assert_eq!((u.ip_len, u.csum_at()), (28, 34));
        // fragments, first or not, keep complete checksums
        let mut first = ipv4(IPPROTO_UDP, 0, &[0; 8]);
        first[6] |= 0x20;
        assert!(Transport::parse(&first).is_none());
        let mut later = ipv4(IPPROTO_UDP, 0, &[0; 8]);
        later[7] = 1;
        assert!(Transport::parse(&later).is_none());
        // a header length below 20 or beyond the packet
        let mut short = ipv4(IPPROTO_UDP, 0, &[0; 8]);
        short[0] = 0x44;
        assert!(Transport::parse(&short).is_none());
        let mut long = ipv4(IPPROTO_UDP, 0, &[0; 8]);
        long[0] = 0x4f;
        assert!(Transport::parse(&long).is_none());
    }

    #[test]
    fn splits_ipv4_tcp() {
        let mut tcp = vec![0u8; 20];
        tcp[4..8].copy_from_slice(&100u32.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = 0x18; // PSH | ACK
        tcp.extend((0..250u32).map(|i| i as u8));
        let p = ipv4(IPPROTO_TCP, 4, &tcp);
        let t = Transport::parse(&p).unwrap();
        let mut bufs = vec![vec![0u8; 24 + 20 + 100]; 3];
        let mut slots: Vec<&mut [u8]> = bufs.iter_mut().map(|b| &mut b[..]).collect();
        let mut sizes = [0; 3];
        assert_eq!(split(&p, t, 100, &mut slots, &mut sizes, 0), Some(3));
        assert_eq!(sizes, [144, 144, 94]);
        for (i, buf) in bufs.iter().enumerate() {
            let s = &buf[..sizes[i]];
            assert_eq!(usize::from(u16::from_be_bytes([s[2], s[3]])), sizes[i]);
            // IDs count up, wrapping
            let id = u16::from_be_bytes([s[4], s[5]]);
            assert_eq!(id, 0xfffeu16.wrapping_add(i as u16));
            assert!(ipv4_header_valid(s));
            assert_eq!(&s[20..24], &p[20..24], "options are kept");
            let seq = u32::from_be_bytes(s[28..32].try_into().unwrap());
            assert_eq!(seq, 100 + 100 * i as u32);
            assert_eq!(s[37] & TCP_PSH != 0, i == 2);
            let partial = u16::from_be_bytes([s[40], s[41]]);
            assert_eq!(partial, pseudo_header_sum(s, IPPROTO_TCP, sizes[i] - 24));
        }
    }

    /// Run `fragment_ipv4` and collect the fragments.
    fn fragments(packet: &[u8], mtu: usize) -> Option<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        fragment_ipv4(packet, mtu, |f| out.push(f.to_vec())).then_some(out)
    }

    fn fragment_field(p: &[u8]) -> (bool, usize) {
        let field = u16::from_be_bytes([p[6], p[7]]);
        (field & 0x2000 != 0, usize::from(field & 0x1fff) * 8)
    }

    #[test]
    fn fragments_ipv4() {
        let data: Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
        let mut p = ipv4(IPPROTO_UDP, 0, &data);
        p[6] = 0;
        set_ipv4_header_checksum(&mut p);
        let f = fragments(&p, 420).unwrap();
        // 400 bytes of data each (a multiple of 8), then the rest
        let lens: Vec<usize> = f.iter().map(Vec::len).collect();
        assert_eq!(lens, [420, 420, 220]);
        let fields: Vec<(bool, usize)> = f.iter().map(|f| fragment_field(f)).collect();
        assert_eq!(fields, [(true, 0), (true, 400), (false, 800)]);
        for frag in &f {
            assert!(ipv4_header_valid(frag));
            assert_eq!(
                usize::from(u16::from_be_bytes([frag[2], frag[3]])),
                frag.len()
            );
            assert_eq!(&frag[4..6], &p[4..6]);
            // TTL, protocol and addresses; the checksum differs
            assert_eq!(&frag[8..10], &p[8..10]);
            assert_eq!(&frag[12..20], &p[12..20]);
        }
        let joined: Vec<u8> = f.iter().flat_map(|f| f[20..].to_vec()).collect();
        assert_eq!(joined, data);
    }

    #[test]
    fn fragments_keep_copied_options_and_offsets() {
        let data = vec![7u8; 100];
        // options: a copied one (type 0x94, router alert, 4 bytes), one
        // that's not copied (0x07, record route, 7 bytes), a NOP and EOL
        let mut p = ipv4(IPPROTO_UDP, 16, &data);
        p[20..36].copy_from_slice(&[0x94, 4, 0, 0, 0x07, 7, 4, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
        // already a fragment at offset 80, with more to come
        p[6..8].copy_from_slice(&(0x2000u16 | 10).to_be_bytes());
        set_ipv4_header_checksum(&mut p);
        let f = fragments(&p, 36 + 56).unwrap();
        assert_eq!(f[0].len(), 36 + 56);
        assert_eq!(&f[0][20..36], &p[20..36], "the first has all options");
        assert_eq!(f[1][0] & 0x0f, 6, "the others only the copied one");
        assert_eq!(&f[1][20..24], &[0x94, 4, 0, 0]);
        assert_eq!(f[1].len(), 24 + 44);
        // the last fragment of a fragment keeps its "more fragments"
        assert_eq!(fragment_field(&f[0]), (true, 80));
        assert_eq!(fragment_field(&f[1]), (true, 136));
        assert!(f.iter().all(|f| ipv4_header_valid(f)));
        // malformed options, a total length beyond the packet, no room
        let mut bad = p.clone();
        bad[21] = 40;
        assert!(fragments(&bad, 92).is_none());
        let mut long = p.clone();
        long[2..4].copy_from_slice(&2000u16.to_be_bytes());
        assert!(fragments(&long, 92).is_none());
        assert!(fragments(&p, 40).is_none());
    }
}

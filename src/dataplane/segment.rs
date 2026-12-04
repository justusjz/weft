//! TCP and UDP checksums inside the tunnel, and segmenting superpackets.
//!
//! When TCP or UDP directly follows the fixed IPv6 header, Weft leaves its
//! checksum partial: the field holds only the pseudo-header sum, as the
//! kernel hands it over with checksum offload. The AEAD already protects the
//! whole packet, so the sender doesn't compute a checksum the receiver would
//! ignore anyway. The receiver writes every such packet to TUN with
//! `NEEDS_CSUM` (see `gro`), so the kernel completes the checksum only if the
//! packet leaves the host again. Other packets (other protocols, or
//! extension headers in front) keep complete checksums.

const IPV6_HEADER_LEN: usize = 40;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
const UDP_HEADER_LEN: usize = 8;

const TCP_FIN: u8 = 0x01;
const TCP_PSH: u8 = 0x08;
const TCP_CWR: u8 = 0x80;

/// A TCP or UDP header directly after the fixed IPv6 header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transport {
    pub proto: u8,
    /// Length of the TCP or UDP header.
    pub header_len: usize,
}

impl Transport {
    /// Parse the transport header of an IPv6 packet whose checksum may be
    /// left partial, or `None` for anything else (IPv4 packets, too, for
    /// now: they keep complete checksums).
    pub fn parse(packet: &[u8]) -> Option<Transport> {
        if packet.first()? >> 4 != 6 {
            return None;
        }
        let l4 = packet.get(IPV6_HEADER_LEN..)?;
        let (header_len, min) = match packet[6] {
            IPPROTO_TCP if l4.len() >= 20 => (usize::from(l4[12] >> 4) * 4, 20),
            IPPROTO_UDP => (UDP_HEADER_LEN, UDP_HEADER_LEN),
            _ => return None,
        };
        (header_len >= min && header_len <= l4.len()).then_some(Transport {
            proto: packet[6],
            header_len,
        })
    }

    /// Offset of the checksum field within the transport header.
    pub fn csum_offset(self) -> usize {
        if self.proto == IPPROTO_TCP { 16 } else { 6 }
    }

    /// Offset of the checksum field within the packet.
    pub fn csum_at(self) -> usize {
        IPV6_HEADER_LEN + self.csum_offset()
    }

    /// Length of the IPv6 and transport headers.
    pub fn headers_len(self) -> usize {
        IPV6_HEADER_LEN + self.header_len
    }
}

/// The folded (not inverted) pseudo-header sum for an IPv6 packet with
/// `l4_len` bytes of transport header and data: a partial checksum, as the
/// kernel expects it in the checksum field with `NEEDS_CSUM`.
pub fn pseudo_header_sum(packet: &[u8], proto: u8, l4_len: usize) -> u16 {
    let mut sum: u64 = 0;
    for pair in packet[8..40].chunks_exact(2) {
        sum += u64::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    sum += l4_len as u64;
    sum += u64::from(proto);
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// Write the partial checksum into a packet with `transport`.
pub fn set_partial_checksum(packet: &mut [u8], transport: Transport) {
    let l4_len = packet.len() - IPV6_HEADER_LEN;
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
    let l4 = IPV6_HEADER_LEN;
    let seq = (transport.proto == IPPROTO_TCP)
        .then(|| u32::from_be_bytes(packet[l4 + 4..l4 + 8].try_into().unwrap()));
    for (i, data) in payload.chunks(gso_size).enumerate() {
        let len = headers_len + data.len();
        let out = slots[i].get_mut(offset..offset + len)?;
        out[..headers_len].copy_from_slice(&packet[..headers_len]);
        out[headers_len..].copy_from_slice(data);
        let l4_len = len - IPV6_HEADER_LEN;
        out[4..6].copy_from_slice(&(l4_len as u16).to_be_bytes());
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
}

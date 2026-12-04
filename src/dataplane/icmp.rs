//! ICMP error messages we generate ourselves: Packet Too Big (ICMPv4:
//! Fragmentation Needed) for packets too large for a relayed tunnel, and
//! Destination Unreachable for packets the firewall rejects. Errors go from
//! the original packet's destination back to its source.

/// IPv6's minimum MTU: no link may be smaller, and no ICMPv6 error larger.
pub const IPV6_MIN_MTU: usize = 1280;
/// ICMPv4 errors are at most this large (RFC 1812, 4.3.2.3).
const IPV4_MAX_ERROR_LEN: usize = 576;

const DESTINATION_UNREACHABLE: u8 = 1;
/// Destination Unreachable: communication administratively prohibited.
const ADMINISTRATIVELY_PROHIBITED: u8 = 1;
const PACKET_TOO_BIG: u8 = 2;

const ICMPV4_DESTINATION_UNREACHABLE: u8 = 3;
const ICMPV4_FRAGMENTATION_NEEDED: u8 = 4;
const ICMPV4_ADMINISTRATIVELY_PROHIBITED: u8 = 13;

const IPV6_HEADER_LEN: usize = 40;
const IPV4_HEADER_LEN: usize = 20;
const ICMP_HEADER_LEN: usize = 8;
const NEXT_ICMPV6: u8 = 58;
const PROTO_ICMP: u8 = 1;

fn is_ipv4(original: &[u8]) -> bool {
    original[0] >> 4 == 4
}

/// Destination Unreachable (administratively prohibited) about `original`,
/// a validated IPv4 or IPv6 packet.
pub fn prohibited(original: &[u8]) -> Vec<u8> {
    if is_ipv4(original) {
        error_v4(
            original,
            ICMPV4_DESTINATION_UNREACHABLE,
            ICMPV4_ADMINISTRATIVELY_PROHIBITED,
            0,
        )
    } else {
        error(
            original,
            DESTINATION_UNREACHABLE,
            ADMINISTRATIVELY_PROHIBITED,
            0,
        )
    }
}

/// Packet Too Big, or for IPv4 Fragmentation Needed, about `original`: the
/// path towards its destination takes packets of at most `mtu` bytes.
pub fn too_big(original: &[u8], mtu: usize) -> Vec<u8> {
    if is_ipv4(original) {
        // the next-hop MTU is in the lower 16 bits
        error_v4(
            original,
            ICMPV4_DESTINATION_UNREACHABLE,
            ICMPV4_FRAGMENTATION_NEEDED,
            mtu.min(0xffff) as u32,
        )
    } else {
        error(original, PACKET_TOO_BIG, 0, mtu as u32)
    }
}

/// The Internet checksum of `data`, with `sum` added (e.g. a pseudo-header).
fn checksum(data: &[u8], mut sum: u64) -> u16 {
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

/// An ICMPv4 error about `original` (an IPv4 packet, at least its header):
/// `field` is the 32 bits after the checksum. Quotes as much of the original
/// as fits into 576 bytes.
fn error_v4(original: &[u8], kind: u8, code: u8, field: u32) -> Vec<u8> {
    let quoted = original
        .len()
        .min(IPV4_MAX_ERROR_LEN - IPV4_HEADER_LEN - ICMP_HEADER_LEN);
    let len = IPV4_HEADER_LEN + ICMP_HEADER_LEN + quoted;
    let mut packet = vec![0u8; len];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = PROTO_ICMP;
    packet[12..16].copy_from_slice(&original[16..20]);
    packet[16..20].copy_from_slice(&original[12..16]);
    let header_sum = checksum(&packet[..IPV4_HEADER_LEN], 0);
    packet[10..12].copy_from_slice(&header_sum.to_be_bytes());
    let icmp = &mut packet[IPV4_HEADER_LEN..];
    icmp[0] = kind;
    icmp[1] = code;
    icmp[4..8].copy_from_slice(&field.to_be_bytes());
    icmp[ICMP_HEADER_LEN..].copy_from_slice(&original[..quoted]);
    let sum = checksum(icmp, 0);
    icmp[2..4].copy_from_slice(&sum.to_be_bytes());
    packet
}

/// An ICMPv6 error about `original` (an IPv6 packet, at least its header):
/// `field` is the 32 bits after the checksum (the MTU for Packet Too Big,
/// unused otherwise). Quotes as much of the original as fits into IPv6's
/// minimum MTU.
fn error(original: &[u8], kind: u8, code: u8, field: u32) -> Vec<u8> {
    let quoted = original
        .len()
        .min(IPV6_MIN_MTU - IPV6_HEADER_LEN - ICMP_HEADER_LEN);
    let icmp_len = ICMP_HEADER_LEN + quoted;
    let mut packet = vec![0u8; IPV6_HEADER_LEN + icmp_len];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
    packet[6] = NEXT_ICMPV6;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&original[24..40]);
    packet[24..40].copy_from_slice(&original[8..24]);
    let icmp = &mut packet[IPV6_HEADER_LEN..];
    icmp[0] = kind;
    icmp[1] = code;
    icmp[4..8].copy_from_slice(&field.to_be_bytes());
    icmp[ICMP_HEADER_LEN..].copy_from_slice(&original[..quoted]);
    // checksum over the pseudo-header and the ICMP message
    let mut sum: u64 = packet[8..40]
        .chunks_exact(2)
        .chain(packet[IPV6_HEADER_LEN..].chunks(2))
        .map(|w| u64::from(u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)])))
        .sum();
    sum += icmp_len as u64 + u64::from(NEXT_ICMPV6);
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    packet[IPV6_HEADER_LEN + 2..IPV6_HEADER_LEN + 4]
        .copy_from_slice(&(!(sum as u16)).to_be_bytes());
    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    fn original(len: usize) -> Vec<u8> {
        let mut p = vec![0x5au8; len];
        p[0] = 0x60;
        p[8..24].copy_from_slice(&[0xfd; 16]);
        p[24..40].copy_from_slice(&[0xfe; 16]);
        p
    }

    fn checksum_valid(packet: &[u8]) -> bool {
        let mut sum: u64 = packet[8..40]
            .chunks_exact(2)
            .chain(packet[40..].chunks(2))
            .map(|w| u64::from(u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)])))
            .sum();
        sum += (packet.len() - 40) as u64 + 58;
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum == 0xffff
    }

    #[test]
    fn errors_go_back_and_quote_the_original() {
        for len in [48, 333, 1400, 9000] {
            let orig = original(len);
            let e = error(
                &orig,
                DESTINATION_UNREACHABLE,
                ADMINISTRATIVELY_PROHIBITED,
                0,
            );
            assert!(e.len() <= IPV6_MIN_MTU);
            assert_eq!(&e[8..24], &orig[24..40]);
            assert_eq!(&e[24..40], &orig[8..24]);
            assert_eq!((e[6], e[40], e[41]), (58, 1, 1));
            assert_eq!(usize::from(u16::from_be_bytes([e[4], e[5]])), e.len() - 40);
            assert_eq!(&e[48..], &orig[..e.len() - 48]);
            assert!(checksum_valid(&e), "len {len}");
        }
        let ptb = error(&original(1500), PACKET_TOO_BIG, 0, 1371);
        assert_eq!(u32::from_be_bytes(ptb[44..48].try_into().unwrap()), 1371);
        assert!(checksum_valid(&ptb));
    }

    fn original_v4(len: usize) -> Vec<u8> {
        let mut p = vec![0x5au8; len];
        p[0] = 0x45;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[10, 0, 0, 2]);
        p
    }

    #[test]
    fn icmpv4_errors_go_back_and_quote_the_original() {
        for len in [28, 333, 1400, 9000] {
            let orig = original_v4(len);
            let e = prohibited(&orig);
            assert!(e.len() <= IPV4_MAX_ERROR_LEN);
            assert_eq!(e.len(), (28 + len).min(576));
            assert_eq!(e[0], 0x45);
            assert_eq!(usize::from(u16::from_be_bytes([e[2], e[3]])), e.len());
            assert_eq!((e[9], e[20], e[21]), (1, 3, 13));
            assert_eq!(&e[12..16], &[10, 0, 0, 2]);
            assert_eq!(&e[16..20], &[10, 0, 0, 1]);
            assert_eq!(&e[28..], &orig[..e.len() - 28]);
            // both checksums: the header's, and the ICMP message's
            assert_eq!(checksum(&e[..20], 0), 0, "len {len}");
            assert_eq!(checksum(&e[20..], 0), 0, "len {len}");
        }
        let frag = too_big(&original_v4(1500), 1371);
        assert_eq!((frag[20], frag[21]), (3, 4));
        assert_eq!(u32::from_be_bytes(frag[24..28].try_into().unwrap()), 1371);
        assert_eq!(checksum(&frag[20..], 0), 0);
    }

    #[test]
    fn helpers_pick_the_family() {
        let v6 = prohibited(&original(100));
        assert_eq!((v6[0] >> 4, v6[40], v6[41]), (6, 1, 1));
        let ptb = too_big(&original(1500), 1300);
        assert_eq!(
            (ptb[40], u32::from_be_bytes(ptb[44..48].try_into().unwrap())),
            (2, 1300)
        );
    }
}

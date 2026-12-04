//! ICMPv6 error messages we generate ourselves: Packet Too Big for packets
//! too large for a relayed tunnel, and Destination Unreachable for packets
//! the firewall rejects.

/// IPv6's minimum MTU: no link may be smaller, and no ICMPv6 error larger.
pub const IPV6_MIN_MTU: usize = 1280;

pub const DESTINATION_UNREACHABLE: u8 = 1;
/// Destination Unreachable: communication administratively prohibited.
pub const ADMINISTRATIVELY_PROHIBITED: u8 = 1;
pub const PACKET_TOO_BIG: u8 = 2;

const IPV6_HEADER_LEN: usize = 40;
const ICMP_HEADER_LEN: usize = 8;
const NEXT_ICMPV6: u8 = 58;

/// An ICMPv6 error about `original` (an IPv6 packet, at least its header),
/// from its destination back to its source: `field` is the 32 bits after
/// the checksum (the MTU for Packet Too Big, unused otherwise). Quotes as
/// much of the original as fits into IPv6's minimum MTU.
pub fn error(original: &[u8], kind: u8, code: u8, field: u32) -> Vec<u8> {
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
}

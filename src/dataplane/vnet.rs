//! The virtio-net header in front of every TUN read and write (`struct
//! virtio_net_hdr`, without `num_buffers`), in the host's byte order.
//! On Android, the TUN thread adds a zeroed one to every packet (see
//! `tun`).

use std::io;

pub const VIRTIO_NET_HDR_LEN: usize = 10;

pub const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
pub const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
pub const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
pub const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;
pub const VIRTIO_NET_HDR_GSO_UDP_L4: u8 = 5;
pub const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioNetHdr {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
}

impl VirtioNetHdr {
    /// Read the header at the start of `buf`.
    pub fn decode(buf: &[u8]) -> io::Result<VirtioNetHdr> {
        let Some(b) = buf.first_chunk::<VIRTIO_NET_HDR_LEN>() else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "too short"));
        };
        let u16_at = |i: usize| u16::from_ne_bytes([b[i], b[i + 1]]);
        Ok(VirtioNetHdr {
            flags: b[0],
            gso_type: b[1],
            hdr_len: u16_at(2),
            gso_size: u16_at(4),
            csum_start: u16_at(6),
            csum_offset: u16_at(8),
        })
    }

    #[cfg(test)]
    pub fn encode(&self) -> [u8; VIRTIO_NET_HDR_LEN] {
        let mut b = [0u8; VIRTIO_NET_HDR_LEN];
        b[0] = self.flags;
        b[1] = self.gso_type;
        b[2..4].copy_from_slice(&self.hdr_len.to_ne_bytes());
        b[4..6].copy_from_slice(&self.gso_size.to_ne_bytes());
        b[6..8].copy_from_slice(&self.csum_start.to_ne_bytes());
        b[8..10].copy_from_slice(&self.csum_offset.to_ne_bytes());
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout() {
        let h = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
            hdr_len: 60,
            gso_size: 1400,
            csum_start: 40,
            csum_offset: 16,
        };
        let bytes = h.encode();
        let ne = |v: u16| v.to_ne_bytes();
        let expected = [[1, 4], ne(60), ne(1400), ne(40), ne(16)].concat();
        assert_eq!(bytes[..], expected[..]);
        assert_eq!(VirtioNetHdr::decode(&bytes).unwrap(), h);
        assert!(VirtioNetHdr::decode(&bytes[..9]).is_err());
    }
}

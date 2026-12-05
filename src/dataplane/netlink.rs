//! The one netlink request Weft needs: adding an IPv4 address to the TUN
//! device. The ioctl that `tun_rs` uses sets an interface's only (primary)
//! IPv4 address, so further ones go through rtnetlink, like `ip addr add`.

use std::{io, net::Ipv4Addr};

use nix::sys::socket::{
    AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, recv, sendto, socket,
};

const NLMSG_HEADER_LEN: usize = 16;
const IFADDRMSG_LEN: usize = 8;
const RTATTR_HEADER_LEN: usize = 4;

/// The request for `RTM_NEWADDR`: add `addr`/`prefix_len` to the interface
/// `if_index`, failing if it's there already.
fn new_address_request(if_index: u32, addr: Ipv4Addr, prefix_len: u8, seq: u32) -> Vec<u8> {
    let attr = |kind: u16| {
        let mut a = Vec::with_capacity(RTATTR_HEADER_LEN + 4);
        a.extend_from_slice(&((RTATTR_HEADER_LEN + 4) as u16).to_ne_bytes());
        a.extend_from_slice(&kind.to_ne_bytes());
        a.extend_from_slice(&addr.octets());
        a
    };
    // on a point-to-point link, IFA_ADDRESS would be the peer's address;
    // TUN isn't one here, so both are ours, as `ip addr add` sends them
    let attrs = [attr(libc::IFA_LOCAL), attr(libc::IFA_ADDRESS)].concat();
    let len = NLMSG_HEADER_LEN + IFADDRMSG_LEN + attrs.len();
    let flags = libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_EXCL | libc::NLM_F_CREATE;
    let mut m = Vec::with_capacity(len);
    m.extend_from_slice(&(len as u32).to_ne_bytes());
    m.extend_from_slice(&libc::RTM_NEWADDR.to_ne_bytes());
    m.extend_from_slice(&(flags as u16).to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes()); // to the kernel
    // ifaddrmsg: family, prefix length, flags, scope (universe), index
    m.extend_from_slice(&[libc::AF_INET as u8, prefix_len, 0, libc::RT_SCOPE_UNIVERSE]);
    m.extend_from_slice(&if_index.to_ne_bytes());
    m.extend_from_slice(&attrs);
    m
}

/// The result in the kernel's answer to request `seq`: its acknowledgement
/// (an error message with code 0) or error.
fn parse_ack(answer: &[u8], seq: u32) -> io::Result<()> {
    let malformed = || io::Error::new(io::ErrorKind::InvalidData, "unexpected netlink answer");
    let header = answer.get(..NLMSG_HEADER_LEN + 4).ok_or_else(malformed)?;
    let kind = u16::from_ne_bytes([header[4], header[5]]);
    let answered = u32::from_ne_bytes(header[8..12].try_into().unwrap());
    if kind != libc::NLMSG_ERROR as u16 || answered != seq {
        return Err(malformed());
    }
    match i32::from_ne_bytes(header[16..20].try_into().unwrap()) {
        0 => Ok(()),
        code => Err(io::Error::from_raw_os_error(-code)),
    }
}

/// Add an IPv4 address to the interface with index `if_index`.
pub fn add_ipv4_address(if_index: u32, addr: Ipv4Addr, prefix_len: u8) -> io::Result<()> {
    let fd = socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkRoute,
    )?;
    let seq = 1;
    let request = new_address_request(if_index, addr, prefix_len, seq);
    sendto(
        std::os::fd::AsRawFd::as_raw_fd(&fd),
        &request,
        &NetlinkAddr::new(0, 0),
        MsgFlags::empty(),
    )?;
    let mut answer = [0u8; 1024];
    let n = recv(
        std::os::fd::AsRawFd::as_raw_fd(&fd),
        &mut answer,
        MsgFlags::empty(),
    )?;
    parse_ack(&answer[..n], seq)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_layout() {
        let m = new_address_request(7, Ipv4Addr::new(10, 42, 0, 2), 24, 5);
        assert_eq!(m.len(), 40);
        assert_eq!(u32::from_ne_bytes(m[0..4].try_into().unwrap()), 40);
        assert_eq!(u16::from_ne_bytes([m[4], m[5]]), libc::RTM_NEWADDR);
        assert_eq!(u32::from_ne_bytes(m[8..12].try_into().unwrap()), 5);
        assert_eq!(&m[16..20], &[libc::AF_INET as u8, 24, 0, 0]);
        assert_eq!(u32::from_ne_bytes(m[20..24].try_into().unwrap()), 7);
        // IFA_LOCAL and IFA_ADDRESS, both our address
        for (at, kind) in [(24, libc::IFA_LOCAL), (32, libc::IFA_ADDRESS)] {
            assert_eq!(u16::from_ne_bytes([m[at], m[at + 1]]), 8);
            assert_eq!(u16::from_ne_bytes([m[at + 2], m[at + 3]]), kind);
            assert_eq!(&m[at + 4..at + 8], &[10, 42, 0, 2]);
        }
    }

    #[test]
    fn acks_and_errors() {
        let answer = |seq: u32, code: i32| {
            let mut a = vec![0u8; 36];
            a[0..4].copy_from_slice(&36u32.to_ne_bytes());
            a[4..6].copy_from_slice(&(libc::NLMSG_ERROR as u16).to_ne_bytes());
            a[8..12].copy_from_slice(&seq.to_ne_bytes());
            a[16..20].copy_from_slice(&code.to_ne_bytes());
            a
        };
        assert!(parse_ack(&answer(1, 0), 1).is_ok());
        let exists = parse_ack(&answer(1, -libc::EEXIST), 1).unwrap_err();
        assert_eq!(exists.raw_os_error(), Some(libc::EEXIST));
        assert!(parse_ack(&answer(2, 0), 1).is_err());
        assert!(parse_ack(&[0; 10], 1).is_err());
    }
}

//! `recvmmsg` and `sendmmsg` with per-message control messages: the only
//! socket system calls Weft makes itself, since no safe wrapper offers
//! control messages per message in a batch (`nix`'s `sendmmsg` shares one
//! set among all messages). Also reading the socket's error queue (with
//! `recvmmsg`), and the socket options for path MTU discovery, which
//! `nix` doesn't offer.
//!
//! This module, the reorder ring and seccomp's log mode are the only places
//! with `unsafe` code.
//! Its API is safe: every buffer the kernel gets is a live Rust buffer of
//! the stated size, control buffers are checked for room before writing
//! and every control message for its length before reading, and anything
//! malformed is reported as a dropped message rather than trusted.

#![allow(unsafe_code)]

use std::{
    io, mem,
    net::{Ipv6Addr, SocketAddrV6, UdpSocket},
    os::fd::AsRawFd,
};

use arrayvec::ArrayVec;

/// Most messages per call.
pub const MAX_BATCH: usize = 64;

/// Room for our control messages: UDP_GRO or UDP_SEGMENT, IPV6_PKTINFO and
/// the traffic class or TOS. `u64` for the alignment of `cmsghdr`.
type ControlBuffer = [u64; 16];

/// What we learned about a received message besides its data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecvMeta {
    /// Bytes received into the buffer.
    pub len: usize,
    pub src: SocketAddrV6,
    /// The size of each datagram, if the kernel coalesced several (UDP_GRO).
    pub segment_size: Option<usize>,
    /// The local address the message arrived at (IPV6_PKTINFO).
    pub local: Option<Ipv6Addr>,
    /// The ECN field (two bits).
    pub ecn: u8,
}

/// Receive up to `bufs.len()` messages, one per buffer, without blocking
/// (`WouldBlock` if none is waiting). Entry `i` of the result belongs to
/// `bufs[i]`; `None` means the message was truncated or malformed and must
/// be dropped.
pub fn recvmmsg(
    socket: &UdpSocket,
    bufs: &mut [&mut [u8]],
) -> io::Result<ArrayVec<Option<RecvMeta>, MAX_BATCH>> {
    recv_with(socket, bufs, 0, received)
}

/// An error the kernel queued for a datagram we sent (`IPV6_RECVERR`), e.g.
/// an ICMP Packet Too Big that came back for it, or a send that exceeded
/// the interface's MTU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketError {
    /// Where the datagram went (IPv4 as IPv4-mapped; for errors that
    /// arose locally with IPv4, the port may be 0).
    pub dst: SocketAddrV6,
    pub errno: i32,
    /// `SO_EE_ORIGIN_*`: where the error came from.
    pub origin: u8,
    /// The ICMP type and code, for errors from ICMP.
    pub icmp_type: u8,
    pub icmp_code: u8,
    /// For `EMSGSIZE`: the MTU (the largest IP packet).
    pub info: u32,
    /// Bytes of the datagram the error quotes (at the start of its buffer).
    pub quoted: usize,
}

/// Read errors from the socket's error queue, up to one per buffer, without
/// blocking (`WouldBlock` if there are none). Each buffer receives what
/// the error quotes of the datagram. Reading them also clears the error
/// the socket reports otherwise (with the next send or receive).
pub fn recv_errors(
    socket: &UdpSocket,
    bufs: &mut [&mut [u8]],
) -> io::Result<ArrayVec<Option<SocketError>, MAX_BATCH>> {
    recv_with(socket, bufs, libc::MSG_ERRQUEUE, queued_error)
}

/// `recvmmsg` into `bufs` with `flags` (and `MSG_DONTWAIT`), each message
/// parsed with `parse`.
fn recv_with<T>(
    socket: &UdpSocket,
    bufs: &mut [&mut [u8]],
    flags: libc::c_int,
    parse: fn(&libc::mmsghdr, &libc::sockaddr_in6) -> Option<T>,
) -> io::Result<ArrayVec<Option<T>, MAX_BATCH>> {
    assert!(bufs.len() <= MAX_BATCH, "too many buffers");
    let count = bufs.len();
    // SAFETY: these are plain C structs of integers and pointers, for which
    // all-zero is a valid value
    let mut names: [libc::sockaddr_in6; MAX_BATCH] = unsafe { mem::zeroed() };
    let mut iovs: [libc::iovec; MAX_BATCH] = unsafe { mem::zeroed() };
    let mut msgs: [libc::mmsghdr; MAX_BATCH] = unsafe { mem::zeroed() };
    let mut controls = [ControlBuffer::default(); MAX_BATCH];
    for (i, buf) in bufs.iter_mut().enumerate() {
        iovs[i] = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let hdr = &mut msgs[i].msg_hdr;
        hdr.msg_name = (&raw mut names[i]).cast();
        hdr.msg_namelen = mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        hdr.msg_iov = &raw mut iovs[i];
        hdr.msg_iovlen = 1;
        hdr.msg_control = controls[i].as_mut_ptr().cast();
        hdr.msg_controllen = mem::size_of::<ControlBuffer>() as _;
    }
    let n = loop {
        // SAFETY: the first `count` headers point to live buffers of the
        // given sizes (names, iovecs pointing into `bufs`, controls), which
        // outlive the call
        let n = unsafe {
            libc::recvmmsg(
                socket.as_raw_fd(),
                msgs.as_mut_ptr(),
                count as libc::c_uint,
                (libc::MSG_WAITFORONE | libc::MSG_DONTWAIT | flags) as _,
                std::ptr::null_mut(),
            )
        };
        if n >= 0 {
            break n as usize;
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    };
    assert!(n <= count, "kernel reported more messages than requested");
    Ok(msgs[..n]
        .iter()
        .zip(&names)
        .map(|(msg, name)| parse(msg, name))
        .collect())
}

fn queued_error(msg: &libc::mmsghdr, name: &libc::sockaddr_in6) -> Option<SocketError> {
    let hdr = &msg.msg_hdr;
    // the quoted datagram may well be cut off; the error isn't
    if hdr.msg_flags & libc::MSG_CTRUNC != 0
        || hdr.msg_namelen as usize != mem::size_of::<libc::sockaddr_in6>()
        || name.sin6_family != libc::AF_INET6 as libc::sa_family_t
    {
        return None;
    }
    let data = control_messages(hdr).find_map(|(level, kind, data)| {
        let error = (level, kind) == (libc::IPPROTO_IPV6, libc::IPV6_RECVERR)
            || (level, kind) == (libc::IPPROTO_IP, libc::IP_RECVERR);
        error.then_some(data)
    })?;
    // struct sock_extended_err: errno (u32), origin, type, code, pad (u8
    // each), info (u32), data (u32); the offender's address follows
    let err = data.get(..16)?;
    let u32_at = |i: usize| u32::from_ne_bytes(err[i..i + 4].try_into().unwrap());
    Some(SocketError {
        dst: SocketAddrV6::new(
            Ipv6Addr::from_octets(name.sin6_addr.s6_addr),
            u16::from_be(name.sin6_port),
            0,
            name.sin6_scope_id,
        ),
        errno: i32::try_from(u32_at(0)).ok()?,
        origin: err[4],
        icmp_type: err[5],
        icmp_code: err[6],
        info: u32_at(8),
        quoted: msg.msg_len as usize,
    })
}

/// Set the socket options for path MTU discovery (see `udp::bind_one`):
/// never fragment, send with Don't Fragment, ignore the kernel's path MTU
/// cache (`IP(V6)_PMTUDISC_PROBE`), and queue errors for us to read
/// (`IP(V6)_RECVERR`), for IPv6 and for IPv4 (as IPv4-mapped addresses on
/// this socket).
pub fn set_path_mtu_options(socket: &impl AsRawFd) -> io::Result<()> {
    let options = [
        (
            libc::IPPROTO_IPV6,
            libc::IPV6_MTU_DISCOVER,
            libc::IPV6_PMTUDISC_PROBE,
        ),
        (
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_PROBE,
        ),
        (libc::IPPROTO_IPV6, libc::IPV6_RECVERR, 1),
        (libc::IPPROTO_IP, libc::IP_RECVERR, 1),
    ];
    for (level, name, value) in options {
        let value: libc::c_int = value;
        // SAFETY: `value` is a live c_int, and its size is passed along
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                name,
                (&raw const value).cast(),
                mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn received(msg: &libc::mmsghdr, name: &libc::sockaddr_in6) -> Option<RecvMeta> {
    let hdr = &msg.msg_hdr;
    if hdr.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
        || hdr.msg_namelen as usize != mem::size_of::<libc::sockaddr_in6>()
        || name.sin6_family != libc::AF_INET6 as libc::sa_family_t
    {
        return None;
    }
    let mut meta = RecvMeta {
        len: msg.msg_len as usize,
        src: SocketAddrV6::new(
            Ipv6Addr::from_octets(name.sin6_addr.s6_addr),
            u16::from_be(name.sin6_port),
            0,
            name.sin6_scope_id,
        ),
        segment_size: None,
        local: None,
        ecn: 0,
    };
    for (level, kind, data) in control_messages(hdr) {
        match (level, kind) {
            (libc::SOL_UDP, libc::UDP_GRO) => {
                meta.segment_size = usize::try_from(read_int(data)?).ok();
            }
            (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                let addr = data.get(..16)?;
                meta.local = Some(Ipv6Addr::from_octets(addr.try_into().unwrap()));
            }
            (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) => meta.ecn = (read_int(data)? & 3) as u8,
            // IPv4: a single byte
            (libc::IPPROTO_IP, libc::IP_TOS) => meta.ecn = data.first()? & 3,
            _ => {}
        }
    }
    Some(meta)
}

fn read_int(data: &[u8]) -> Option<libc::c_int> {
    Some(libc::c_int::from_ne_bytes(
        data.get(..4)?.try_into().unwrap(),
    ))
}

/// The control messages of a received message, as (level, type, data).
fn control_messages(hdr: &libc::msghdr) -> impl Iterator<Item = (i32, i32, &[u8])> {
    // SAFETY: the kernel filled in the control buffer `hdr` points to;
    // CMSG_FIRSTHDR and CMSG_NXTHDR stay within `msg_controllen`
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(hdr) };
    std::iter::from_fn(move || {
        if cmsg.is_null() {
            return None;
        }
        // SAFETY: `cmsg` is non-null and within the control buffer, which
        // has room for a full header there (CMSG_FIRSTHDR/NXTHDR check)
        let (level, kind, len, data) = unsafe {
            (
                (*cmsg).cmsg_level,
                (*cmsg).cmsg_type,
                (*cmsg).cmsg_len as usize,
                libc::CMSG_DATA(cmsg),
            )
        };
        let header = data as usize - cmsg as usize;
        // msg_controllen is a usize with glibc, but a u32 with musl
        #[allow(clippy::unnecessary_cast)]
        let end = hdr.msg_control as usize + hdr.msg_controllen as usize;
        let data_len = len.checked_sub(header)?;
        if data as usize + data_len > end {
            // a length beyond the buffer: stop rather than trust it
            return None;
        }
        // SAFETY: `data .. data + data_len` lies within the control buffer
        let data = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), data_len) };
        // SAFETY: as above
        cmsg = unsafe { libc::CMSG_NXTHDR(hdr, cmsg) };
        Some((level, kind, data))
    })
}

/// A message for `sendmmsg`.
#[derive(Clone, Copy, Debug)]
pub struct SendMsg<'a> {
    /// IPv4 destinations as IPv4-mapped addresses.
    pub dst: SocketAddrV6,
    pub data: &'a [u8],
    /// For UDP GSO: the kernel splits `data` into datagrams of this size.
    pub segment_size: Option<u16>,
    /// The local address to send from (IPV6_PKTINFO).
    pub local: Option<Ipv6Addr>,
    /// An ECN field other than the socket's default.
    pub ecn: Option<u8>,
}

/// Send `msgs` (at most `MAX_BATCH`). Returns how many were sent, at least
/// one; an error belongs to the first message.
pub fn sendmmsg(socket: &UdpSocket, msgs: &[SendMsg]) -> io::Result<usize> {
    assert!(
        !msgs.is_empty() && msgs.len() <= MAX_BATCH,
        "invalid batch size"
    );
    // SAFETY: plain C structs, for which all-zero is a valid value
    let mut names: [libc::sockaddr_in6; MAX_BATCH] = unsafe { mem::zeroed() };
    let mut iovs: [libc::iovec; MAX_BATCH] = unsafe { mem::zeroed() };
    let mut hdrs: [libc::mmsghdr; MAX_BATCH] = unsafe { mem::zeroed() };
    let mut controls = [ControlBuffer::default(); MAX_BATCH];
    for (i, msg) in msgs.iter().enumerate() {
        names[i].sin6_family = libc::AF_INET6 as libc::sa_family_t;
        names[i].sin6_port = msg.dst.port().to_be();
        names[i].sin6_addr.s6_addr = msg.dst.ip().octets();
        names[i].sin6_scope_id = msg.dst.scope_id();
        iovs[i] = libc::iovec {
            // the kernel only reads from it
            iov_base: msg.data.as_ptr().cast_mut().cast(),
            iov_len: msg.data.len(),
        };
        let hdr = &mut hdrs[i].msg_hdr;
        hdr.msg_name = (&raw mut names[i]).cast();
        hdr.msg_namelen = mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        hdr.msg_iov = &raw mut iovs[i];
        hdr.msg_iovlen = 1;
        let mut cmsgs = ArrayVec::<(i32, i32, ArrayVec<u8, 20>), 3>::new();
        if let Some(size) = msg.segment_size {
            cmsgs.push((libc::SOL_UDP, libc::UDP_SEGMENT, bytes(&size.to_ne_bytes())));
        }
        if let Some(local) = msg.local {
            // in6_pktinfo: the address, then the interface index (0: any)
            let mut info = bytes(&local.octets());
            info.extend(0u32.to_ne_bytes());
            cmsgs.push((libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, info));
        }
        if let Some(ecn) = msg.ecn {
            // IPv4 destinations go through the IPv4 stack
            let (level, kind) = if msg.dst.ip().to_ipv4_mapped().is_some() {
                (libc::IPPROTO_IP, libc::IP_TOS)
            } else {
                (libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
            };
            let value: libc::c_int = ecn.into();
            cmsgs.push((level, kind, bytes(&value.to_ne_bytes())));
        }
        write_control(hdr, &mut controls[i], &cmsgs);
    }
    loop {
        // SAFETY: the first `msgs.len()` headers point to live buffers of
        // the given sizes (names, iovecs pointing into `msgs`, controls),
        // which outlive the call; the kernel doesn't write to the data
        let n = unsafe {
            libc::sendmmsg(
                socket.as_raw_fd(),
                hdrs.as_mut_ptr(),
                msgs.len() as libc::c_uint,
                0,
            )
        };
        if n > 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

fn bytes(data: &[u8]) -> ArrayVec<u8, 20> {
    data.iter().copied().collect()
}

/// Write control messages into `buffer` and point `hdr` at them.
fn write_control(
    hdr: &mut libc::msghdr,
    buffer: &mut ControlBuffer,
    cmsgs: &[(i32, i32, ArrayVec<u8, 20>)],
) {
    if cmsgs.is_empty() {
        return;
    }
    // SAFETY: CMSG_SPACE is a pure size computation
    let len: usize = cmsgs
        .iter()
        .map(|(_, _, data)| unsafe { libc::CMSG_SPACE(data.len() as u32) } as usize)
        .sum();
    assert!(
        len <= mem::size_of::<ControlBuffer>(),
        "control buffer too small"
    );
    hdr.msg_control = buffer.as_mut_ptr().cast();
    hdr.msg_controllen = len as _;
    // SAFETY: `hdr` points to `buffer`, zeroed and aligned for cmsghdr, with
    // `msg_controllen` covering exactly the space of these messages
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(hdr) };
    for (level, kind, data) in cmsgs {
        assert!(!cmsg.is_null(), "control buffer too small");
        // SAFETY: `cmsg` is non-null, so CMSG_FIRSTHDR/NXTHDR found room for
        // a header and, by the size computation above, for its data
        unsafe {
            (*cmsg).cmsg_level = *level;
            (*cmsg).cmsg_type = *kind;
            (*cmsg).cmsg_len = libc::CMSG_LEN(data.len() as u32) as _;
            std::ptr::copy_nonoverlapping(data.as_ptr(), libc::CMSG_DATA(cmsg), data.len());
            cmsg = libc::CMSG_NXTHDR(hdr, cmsg);
        }
    }
}

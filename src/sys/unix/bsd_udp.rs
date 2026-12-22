//! UDP on macOS (and iOS) and FreeBSD: `recvmsg` and `sendmsg`, one message per call
//! (macOS has no `recvmmsg`/`sendmmsg`; neither has receive coalescing or
//! send segmentation), with the local address and ECN field of each
//! datagram as control messages.
//!
//! On a dual-stack socket, both report IPv4 datagrams like IPv6 ones: the
//! local address as an IPv4-mapped `IPV6_PKTINFO`, the TOS as
//! `IPV6_TCLASS`; the IPv4 forms are understood too. On FreeBSD, a socket
//! for an IPv4 address is an IPv4 socket (see `bind_ipv4`).
//!
//! Neither queues errors for earlier sends: path MTU discovery relies on
//! probing alone here.
//!
//! The API is safe: every buffer the system gets is a live Rust buffer of
//! the stated size, and control messages are checked as on Linux (see
//! `unix::cmsg`); anything malformed is reported as a dropped message.

#![allow(unsafe_code)]

use std::{
    io, mem,
    net::{Ipv4Addr, Ipv6Addr, SocketAddrV6, UdpSocket},
    os::fd::AsRawFd,
};

use arrayvec::ArrayVec;
use socket2::{Domain, Protocol, SockAddr, SockAddrStorage, Socket, Type};

use crate::sys::udp::{ECN_ECT0, MAX_BATCH, QueuedError, RecvMeta, SendError, SendMsg};
use crate::sys::unix::cmsg::{ControlBuffer, bytes, control_messages, write_control};

/// macOS's `SO_REUSEPORT` doesn't spread peers across sockets.
pub const MAX_SOCKETS: Option<usize> = Some(1);

/// What we ask for; macOS caps socket buffers at `kern.ipc.maxsockbuf`
/// (8 MiB by default, including overhead), so smaller sizes are tried
/// until one is accepted.
const SOCKET_BUFFER_SIZES: [usize; 4] = [8 << 20, 4 << 20, 2 << 20, 1 << 20];

/// Set a socket option; the error names it (`what`).
fn set_int(
    socket: &impl AsRawFd,
    what: &str,
    level: i32,
    name: i32,
    value: libc::c_int,
) -> io::Result<()> {
    // SAFETY: a live c_int, whose size is passed along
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
        let err = io::Error::last_os_error();
        return Err(io::Error::new(err.kind(), format!("{what}: {err}")));
    }
    Ok(())
}

/// The largest socket buffers the system takes.
fn set_buffer_sizes(socket: &Socket) {
    for size in SOCKET_BUFFER_SIZES {
        if socket.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }
    for size in SOCKET_BUFFER_SIZES {
        if socket.set_send_buffer_size(size).is_ok() {
            break;
        }
    }
}

/// A dual-stack socket bound to `addr`, set up as described in `sys::udp`.
/// On FreeBSD, an IPv4 address gets an IPv4 socket (see `bind_ipv4`).
pub fn bind(addr: SocketAddrV6) -> io::Result<UdpSocket> {
    #[cfg(target_os = "freebsd")]
    if let Some(ip) = addr.ip().to_ipv4_mapped() {
        return bind_ipv4(std::net::SocketAddrV4::new(ip, addr.port()));
    }
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_only_v6(false)?;
    set_buffer_sizes(&socket);
    // the local address and ECN field of received datagrams (IPv4 ones
    // too, on this socket)
    set_int(
        &socket,
        "IPV6_RECVPKTINFO",
        libc::IPPROTO_IPV6,
        libc::IPV6_RECVPKTINFO,
        1,
    )?;
    set_int(
        &socket,
        "IPV6_RECVTCLASS",
        libc::IPPROTO_IPV6,
        libc::IPV6_RECVTCLASS,
        1,
    )?;
    // send as ECT(0) by default
    set_int(
        &socket,
        "IPV6_TCLASS",
        libc::IPPROTO_IPV6,
        libc::IPV6_TCLASS,
        ECN_ECT0.into(),
    )?;
    // never fragment (path MTU discovery is ours): for IPv6, and if macOS
    // takes it on this socket, for IPv4 too; otherwise it may fragment
    // IPv4 datagrams, and probing is less exact there
    set_int(
        &socket,
        "IPV6_DONTFRAG",
        libc::IPPROTO_IPV6,
        libc::IPV6_DONTFRAG,
        1,
    )?;
    let _ = set_int(
        &socket,
        "IP_DONTFRAG",
        libc::IPPROTO_IP,
        libc::IP_DONTFRAG,
        1,
    );
    socket.bind(&SockAddr::from(addr))?;
    // bound to an IPv4 address, the socket reports IPv4 datagrams in their
    // IPv4 forms, if at all: ask for them too, where macOS takes them
    if addr.ip().to_ipv4_mapped().is_some() {
        let _ = set_int(
            &socket,
            "IP_RECVDSTADDR",
            libc::IPPROTO_IP,
            libc::IP_RECVDSTADDR,
            1,
        );
        let _ = set_int(&socket, "IP_RECVTOS", libc::IPPROTO_IP, libc::IP_RECVTOS, 1);
        let _ = set_int(
            &socket,
            "IP_TOS",
            libc::IPPROTO_IP,
            libc::IP_TOS,
            ECN_ECT0.into(),
        );
    }
    Ok(socket.into())
}

/// An IPv4 socket bound to `addr`. On FreeBSD, an IPv6 socket bound to an
/// IPv4(-mapped) address reports neither the local address nor the ECN
/// field of what it receives, and takes no IPv4 options; an IPv4 socket
/// does both, with the IPv4 forms of the control messages.
#[cfg(target_os = "freebsd")]
fn bind_ipv4(addr: std::net::SocketAddrV4) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    set_buffer_sizes(&socket);
    set_int(
        &socket,
        "IP_RECVDSTADDR",
        libc::IPPROTO_IP,
        libc::IP_RECVDSTADDR,
        1,
    )?;
    set_int(&socket, "IP_RECVTOS", libc::IPPROTO_IP, libc::IP_RECVTOS, 1)?;
    set_int(
        &socket,
        "IP_TOS",
        libc::IPPROTO_IP,
        libc::IP_TOS,
        ECN_ECT0.into(),
    )?;
    set_int(
        &socket,
        "IP_DONTFRAG",
        libc::IPPROTO_IP,
        libc::IP_DONTFRAG,
        1,
    )?;
    socket.bind(&SockAddr::from(addr))?;
    Ok(socket.into())
}

/// macOS and FreeBSD have no send segmentation.
pub fn gso_supported(_socket: &UdpSocket) -> bool {
    false
}

/// What a failed send means.
pub fn send_error(err: &io::Error) -> SendError {
    match err.raw_os_error() {
        Some(libc::EMSGSIZE) => SendError::TooBig,
        Some(libc::EOPNOTSUPP) => SendError::Segmentation,
        _ => SendError::Other,
    }
}

/// Whether an error from a receive is one for an earlier send: they come
/// from the network, and are never a reason to stop.
pub fn reports_earlier_send(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(
            libc::ECONNREFUSED
                | libc::EHOSTUNREACH
                | libc::ENETUNREACH
                | libc::EHOSTDOWN
                | libc::ENETDOWN
        )
    )
}

/// Receive a batch (see `sys::udp`): one `recvmsg` per buffer, until none
/// is waiting.
pub fn recv_batch(
    socket: &UdpSocket,
    bufs: &mut [&mut [u8]],
) -> io::Result<ArrayVec<Option<RecvMeta>, MAX_BATCH>> {
    assert!(bufs.len() <= MAX_BATCH, "too many buffers");
    let mut metas = ArrayVec::new();
    for buf in bufs.iter_mut() {
        match recv_one(socket, buf) {
            Ok(meta) => metas.push(meta),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            // the next call reports it again, if it lasts
            Err(_) if !metas.is_empty() => break,
            Err(e) => return Err(e),
        }
    }
    if metas.is_empty() {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    Ok(metas)
}

fn recv_one(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<Option<RecvMeta>> {
    // room for either form of the sender's address: on a socket bound to
    // an IPv4 address, macOS reports IPv4 senders as `sockaddr_in`
    let mut name = SockAddrStorage::zeroed();
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut control = ControlBuffer::default();
    // SAFETY: a plain C struct, for which all-zero is a valid value
    let mut hdr: libc::msghdr = unsafe { mem::zeroed() };
    // SockAddrStorage is a transparent sockaddr_storage
    hdr.msg_name = (&raw mut name).cast();
    hdr.msg_namelen = name.size_of();
    hdr.msg_iov = &raw mut iov;
    hdr.msg_iovlen = 1;
    hdr.msg_control = control.as_mut_ptr().cast();
    hdr.msg_controllen = ControlBuffer::LEN as libc::socklen_t;
    let n = loop {
        // SAFETY: `hdr` points to live buffers of the given sizes (name, the
        // iovec into `buf`, control), which outlive the call
        let n = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut hdr, libc::MSG_DONTWAIT) };
        if n >= 0 {
            break n as usize;
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    };
    // (never more than the storage, whatever the system says)
    let name_len = hdr
        .msg_namelen
        .min(mem::size_of::<libc::sockaddr_storage>() as _);
    // SAFETY: the system wrote an address of `msg_namelen` bytes into the
    // storage, at most its size
    let src = unsafe { SockAddr::new(name, name_len) }.as_socket();
    let control = control.received(hdr.msg_controllen as usize);
    Ok(src.and_then(|src| received(&hdr, control, src, n.min(buf.len()))))
}

fn received(
    hdr: &libc::msghdr,
    control: &[u8],
    src: std::net::SocketAddr,
    len: usize,
) -> Option<RecvMeta> {
    if hdr.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        return None;
    }
    let src = match src {
        std::net::SocketAddr::V6(v6) => v6,
        std::net::SocketAddr::V4(v4) => {
            SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0)
        }
    };
    let mut meta = RecvMeta {
        len,
        src,
        segment_size: None,
        local: None,
        ecn: 0,
    };
    for (level, kind, data) in control_messages(control) {
        match (level, kind) {
            // in6_pktinfo: the address, then the interface index
            (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                meta.local = Some(Ipv6Addr::from_octets(data.get(..16)?.try_into().unwrap()));
            }
            // in_pktinfo: the interface index, the local address it was
            // sent to, then the destination (FreeBSD has none)
            #[cfg(target_vendor = "apple")]
            (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                let addr: [u8; 4] = data.get(8..12)?.try_into().unwrap();
                meta.local = Some(Ipv4Addr::from(addr).to_ipv6_mapped());
            }
            (libc::IPPROTO_IP, libc::IP_RECVDSTADDR) => {
                let addr: [u8; 4] = data.get(..4)?.try_into().unwrap();
                meta.local = Some(Ipv4Addr::from(addr).to_ipv6_mapped());
            }
            (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) => {
                meta.ecn = (read_int(data)? & 3) as u8;
            }
            // IPv4: a single byte
            (libc::IPPROTO_IP, libc::IP_RECVTOS | libc::IP_TOS) => meta.ecn = data.first()? & 3,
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

/// Send a batch (see `sys::udp`), one `sendmsg` per message.
pub fn send_batch(socket: &UdpSocket, msgs: &[SendMsg]) -> io::Result<usize> {
    assert!(
        !msgs.is_empty() && msgs.len() <= MAX_BATCH,
        "invalid batch size"
    );
    // an IPv4 socket (see `bind_ipv4`) takes IPv4 addresses
    let ipv4 = cfg!(target_os = "freebsd") && socket.local_addr()?.is_ipv4();
    for (i, msg) in msgs.iter().enumerate() {
        if let Err(err) = send_one(socket, ipv4, msg) {
            if i == 0 {
                return Err(err);
            }
            // the error belongs to the first message of the next call
            return Ok(i);
        }
    }
    Ok(msgs.len())
}

/// Send one message, on an IPv4 socket if `ipv4`.
fn send_one(socket: &UdpSocket, ipv4: bool, msg: &SendMsg) -> io::Result<()> {
    // no segmentation here (`gso_supported`): refused like a system that
    // can't segment, so that the datagrams go out one by one instead
    if msg.segment_size.is_some() {
        return Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP));
    }
    let name = match (ipv4, msg.dst.ip().to_ipv4_mapped()) {
        (false, _) => SockAddr::from(msg.dst),
        (true, Some(ip)) => SockAddr::from(std::net::SocketAddrV4::new(ip, msg.dst.port())),
        (true, None) => return Err(io::Error::from_raw_os_error(libc::EAFNOSUPPORT)),
    };
    let mut iov = libc::iovec {
        // the system only reads from it
        iov_base: msg.data.as_ptr().cast_mut().cast(),
        iov_len: msg.data.len(),
    };
    // SAFETY: a plain C struct, for which all-zero is a valid value
    let mut hdr: libc::msghdr = unsafe { mem::zeroed() };
    // the system only reads the address
    hdr.msg_name = name.as_ptr().cast_mut().cast();
    hdr.msg_namelen = name.len();
    hdr.msg_iov = &raw mut iov;
    hdr.msg_iovlen = 1;
    let mut cmsgs = ArrayVec::<(i32, i32, ArrayVec<u8, 20>), 1>::new();
    match (msg.local, ipv4) {
        (None, _) => {}
        // in6_pktinfo: the address, then the interface index (0: any)
        (Some(local), false) => {
            let mut info = bytes(&local.octets());
            info.extend(0u32.to_ne_bytes());
            cmsgs.push((libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, info));
        }
        // an in_addr; an IPv6 address can't be the source here
        #[cfg(target_os = "freebsd")]
        (Some(local), true) => {
            if let Some(local) = local.to_ipv4_mapped() {
                cmsgs.push((
                    libc::IPPROTO_IP,
                    libc::IP_SENDSRCADDR,
                    bytes(&local.octets()),
                ));
            }
        }
        #[cfg(not(target_os = "freebsd"))]
        (Some(_), true) => unreachable!("IPv4 sockets are FreeBSD's"),
    }
    let mut control = ControlBuffer::default();
    let len = write_control(&mut control, &cmsgs);
    hdr.msg_control = control.send_ptr(len);
    hdr.msg_controllen = len as _;
    loop {
        // SAFETY: `hdr` points to live buffers of the given sizes (name, the
        // iovec into `msg.data`, control), which outlive the call; the
        // system doesn't write to the data
        let n = unsafe { libc::sendmsg(socket.as_raw_fd(), &hdr, 0) };
        if n >= 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// macOS queues no errors: there are never any to read.
pub fn recv_errors(
    _socket: &UdpSocket,
    _bufs: &mut [&mut [u8]],
) -> io::Result<ArrayVec<Option<QueuedError>, MAX_BATCH>> {
    Err(io::ErrorKind::WouldBlock.into())
}

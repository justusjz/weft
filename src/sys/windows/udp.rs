//! UDP on Windows: `WSARecvMsg` and `WSASendMsg`, one message per call
//! (Windows has no `recvmmsg`/`sendmmsg`), with receive coalescing (URO,
//! like Linux's GRO) and send segmentation (USO, like GSO) where the
//! system has them, the local address and the ECN field of each datagram.
//!
//! The socket stays blocking, so that a send waits for room in its buffer,
//! as on Linux. Only the socket's own input thread receives from it, so a
//! receive can't block once `WSAPoll` has seen something waiting.
//!
//! Windows queues no errors for earlier sends: path MTU discovery relies
//! on probing alone here.
//!
//! The API is safe: the system only gets live Rust buffers of the stated
//! sizes, and control messages are built and parsed as plain bytes, with
//! every length checked; anything malformed is reported as a dropped
//! message rather than trusted.

use std::{
    io, mem,
    net::{Ipv4Addr, Ipv6Addr, SocketAddrV6, UdpSocket},
    os::windows::io::AsRawSocket,
    ptr,
    sync::OnceLock,
};

use arrayvec::ArrayVec;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use windows_sys::{
    Win32::Networking::WinSock::{
        IP_DONTFRAGMENT, IP_ECN, IP_MTU_DISCOVER, IP_PKTINFO, IP_PMTUDISC_PROBE, IP_RECVECN,
        IPPROTO_IP, IPPROTO_IPV6, IPPROTO_UDP, IPV6_DONTFRAG, IPV6_ECN, IPV6_MTU_DISCOVER,
        IPV6_PKTINFO, IPV6_RECVECN, LPFN_WSARECVMSG, MSG_CTRUNC, MSG_TRUNC,
        SIO_GET_EXTENSION_FUNCTION_POINTER, SIO_UDP_CONNRESET, SIO_UDP_NETRESET, SOCKADDR, SOCKET,
        SOCKET_ERROR, UDP_COALESCED_INFO, UDP_RECV_MAX_COALESCED_SIZE, UDP_SEND_MSG_SIZE, WSABUF,
        WSAECONNRESET, WSAEHOSTUNREACH, WSAEINVAL, WSAEMSGSIZE, WSAENETDOWN, WSAENETRESET,
        WSAENETUNREACH, WSAEOPNOTSUPP, WSAGetLastError, WSAID_WSARECVMSG, WSAIoctl, WSAMSG,
        WSASendMsg, getsockopt, setsockopt,
    },
    core::GUID,
};

use super::wait::readable;
use crate::sys::udp::{ECN_ECT0, MAX_BATCH, QueuedError, RecvMeta, SendError, SendMsg};

/// Windows refuses to let applications send CE (`WSAEINVAL`); ECT(0) and
/// ECT(1) are fine.
pub const CAN_SEND_CE: bool = false;

/// Windows has no `SO_REUSEPORT` that spreads peers across sockets.
pub const MAX_SOCKETS: Option<usize> = Some(1);

const SOCKET_BUFFER_SIZE: usize = 8 << 20;
/// The largest coalesced message we ask for: what fits into a buffer.
const MAX_COALESCED: u32 = 65_527;
const AF_INET6: u16 = 23;
/// `sizeof(SOCKADDR_IN6)`.
const SOCKADDR_IN6_LEN: usize = 28;

/// Room for our control messages (each a 16-byte header and its data,
/// padded to 8 bytes): coalescing or segment size, local address, ECN.
/// `u64` for the alignment of `WSACMSGHDR`.
type ControlBuffer = [u64; 16];
const CMSG_HEADER: usize = 16;

/// A `SOCKADDR_IN6`, as bytes, aligned for the system.
#[repr(C, align(8))]
struct Name([u8; 32]);

fn wsa_error() -> io::Error {
    // SAFETY: no preconditions
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

fn raw(socket: &impl AsRawSocket) -> SOCKET {
    socket.as_raw_socket() as SOCKET
}

fn set_int(socket: &impl AsRawSocket, level: i32, name: i32, value: u32) -> io::Result<()> {
    // SAFETY: a live u32, whose size is passed along
    let result = unsafe {
        setsockopt(
            raw(socket),
            level,
            name,
            (&raw const value).cast(),
            mem::size_of::<u32>() as i32,
        )
    };
    if result == SOCKET_ERROR {
        return Err(wsa_error());
    }
    Ok(())
}

/// Turn off a `SIO_UDP_*` behavior.
fn ioctl_off(socket: &impl AsRawSocket, code: u32) -> io::Result<()> {
    let off: u32 = 0;
    let mut returned = 0u32;
    // SAFETY: a live input value of the given size, no output
    let result = unsafe {
        WSAIoctl(
            raw(socket),
            code,
            (&raw const off).cast(),
            mem::size_of::<u32>() as u32,
            ptr::null_mut(),
            0,
            &mut returned,
            ptr::null_mut(),
            None,
        )
    };
    if result == SOCKET_ERROR {
        return Err(wsa_error());
    }
    Ok(())
}

/// `WSARecvMsg`, which Windows only hands out through an ioctl.
type RecvMsgFn = unsafe extern "system" fn(
    SOCKET,
    *mut WSAMSG,
    *mut u32,
    *mut windows_sys::Win32::System::IO::OVERLAPPED,
    windows_sys::Win32::Networking::WinSock::LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32;

static RECV_MSG: OnceLock<RecvMsgFn> = OnceLock::new();

fn recv_msg_fn(socket: &impl AsRawSocket) -> io::Result<RecvMsgFn> {
    if let Some(f) = RECV_MSG.get() {
        return Ok(*f);
    }
    let guid: GUID = WSAID_WSARECVMSG;
    let mut f: LPFN_WSARECVMSG = None;
    let mut returned = 0u32;
    // SAFETY: a live GUID as input and a live function pointer as output,
    // with their sizes
    let result = unsafe {
        WSAIoctl(
            raw(socket),
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            (&raw const guid).cast(),
            mem::size_of::<GUID>() as u32,
            (&raw mut f).cast(),
            mem::size_of::<LPFN_WSARECVMSG>() as u32,
            &mut returned,
            ptr::null_mut(),
            None,
        )
    };
    if result == SOCKET_ERROR {
        return Err(wsa_error());
    }
    let f = f.ok_or_else(|| io::Error::other("no WSARecvMsg"))?;
    Ok(*RECV_MSG.get_or_init(|| f))
}

/// A dual-stack socket bound to `addr`, set up as described in `sys::udp`.
pub fn bind(addr: SocketAddrV6) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_only_v6(false)?;
    socket.set_recv_buffer_size(SOCKET_BUFFER_SIZE)?;
    socket.set_send_buffer_size(SOCKET_BUFFER_SIZE)?;
    // an ICMP Port Unreachable or Time Exceeded for something we sent would
    // otherwise make the next receive fail: anyone could do that to us
    ioctl_off(&socket, SIO_UDP_CONNRESET)?;
    ioctl_off(&socket, SIO_UDP_NETRESET)?;
    // the local address and ECN field of received datagrams, for IPv6 and
    // for IPv4 (as IPv4-mapped addresses on this socket)
    set_int(&socket, IPPROTO_IPV6, IPV6_PKTINFO, 1)?;
    set_int(&socket, IPPROTO_IP, IP_PKTINFO, 1)?;
    set_int(&socket, IPPROTO_IPV6, IPV6_RECVECN, 1)?;
    set_int(&socket, IPPROTO_IP, IP_RECVECN, 1)?;
    // never fragment, and ignore the system's path MTU cache (path MTU
    // discovery is ours); without probe mode (older Windows), at least
    // never fragment
    if set_int(
        &socket,
        IPPROTO_IPV6,
        IPV6_MTU_DISCOVER,
        IP_PMTUDISC_PROBE as u32,
    )
    .is_err()
        || set_int(
            &socket,
            IPPROTO_IP,
            IP_MTU_DISCOVER,
            IP_PMTUDISC_PROBE as u32,
        )
        .is_err()
    {
        set_int(&socket, IPPROTO_IPV6, IPV6_DONTFRAG, 1)?;
        set_int(&socket, IPPROTO_IP, IP_DONTFRAGMENT, 1)?;
    }
    // receive coalescing, where the system has it (Windows 11): without,
    // every datagram arrives on its own
    let _ = set_int(
        &socket,
        IPPROTO_UDP,
        UDP_RECV_MAX_COALESCED_SIZE,
        MAX_COALESCED,
    );
    socket.bind(&SockAddr::from(addr))?;
    let socket: UdpSocket = socket.into();
    recv_msg_fn(&socket)?;
    Ok(socket)
}

/// Whether the system can segment sends (`UDP_SEND_MSG_SIZE`).
pub fn gso_supported(socket: &UdpSocket) -> bool {
    let mut value = 0u32;
    let mut len = mem::size_of::<u32>() as i32;
    // SAFETY: a live u32 and its size
    let result = unsafe {
        getsockopt(
            raw(socket),
            IPPROTO_UDP,
            UDP_SEND_MSG_SIZE,
            (&raw mut value).cast(),
            &mut len,
        )
    };
    result != SOCKET_ERROR
}

/// What a failed send means.
pub fn send_error(err: &io::Error) -> SendError {
    match err.raw_os_error() {
        Some(WSAEMSGSIZE) => SendError::TooBig,
        Some(WSAEINVAL | WSAEOPNOTSUPP) => SendError::Segmentation,
        _ => SendError::Other,
    }
}

/// Whether an error from a receive is one for an earlier send. With
/// `SIO_UDP_CONNRESET` and `SIO_UDP_NETRESET` off, these shouldn't come;
/// if they do, they come from the network and are no reason to stop.
pub fn reports_earlier_send(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(WSAECONNRESET | WSAENETRESET | WSAEHOSTUNREACH | WSAENETUNREACH | WSAENETDOWN)
    )
}

/// Receive a batch (see `sys::udp`): one message per buffer, as long as
/// something is waiting.
pub fn recv_batch(
    socket: &UdpSocket,
    bufs: &mut [&mut [u8]],
) -> io::Result<ArrayVec<Option<RecvMeta>, MAX_BATCH>> {
    assert!(bufs.len() <= MAX_BATCH, "too many buffers");
    let recv_msg = recv_msg_fn(socket)?;
    let mut metas = ArrayVec::new();
    for buf in bufs.iter_mut() {
        if !readable(socket)? {
            break;
        }
        match recv_one(recv_msg, socket, buf) {
            Ok(meta) => metas.push(meta),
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

fn recv_one(
    recv_msg: RecvMsgFn,
    socket: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<Option<RecvMeta>> {
    let mut name = Name([0; 32]);
    let mut control = ControlBuffer::default();
    let mut data = WSABUF {
        len: u32::try_from(buf.len()).unwrap_or(u32::MAX),
        buf: buf.as_mut_ptr(),
    };
    let mut msg = WSAMSG {
        name: name.0.as_mut_ptr().cast::<SOCKADDR>(),
        namelen: name.0.len() as i32,
        lpBuffers: &mut data,
        dwBufferCount: 1,
        Control: WSABUF {
            len: mem::size_of::<ControlBuffer>() as u32,
            buf: control.as_mut_ptr().cast(),
        },
        dwFlags: 0,
    };
    let mut received = 0u32;
    // SAFETY: `msg` points to live buffers of the given sizes (name, data
    // in `buf`, control), which outlive the call; no overlapped I/O
    let result = unsafe { recv_msg(raw(socket), &mut msg, &mut received, ptr::null_mut(), None) };
    if result == SOCKET_ERROR {
        let err = wsa_error();
        // truncated: dropped, like on Linux
        if err.raw_os_error() == Some(WSAEMSGSIZE) {
            return Ok(None);
        }
        return Err(err);
    }
    if msg.dwFlags & (MSG_TRUNC | MSG_CTRUNC) != 0 {
        return Ok(None);
    }
    let mut control_bytes = [0u8; mem::size_of::<ControlBuffer>()];
    for (bytes, word) in control_bytes.chunks_mut(8).zip(&control) {
        bytes.copy_from_slice(&word.to_ne_bytes());
    }
    let control_len = (msg.Control.len as usize).min(control_bytes.len());
    Ok(received_meta(
        &name.0,
        msg.namelen,
        &control_bytes[..control_len],
        (received as usize).min(buf.len()),
    ))
}

/// What a received message's name and control messages say, or `None` if
/// they're malformed.
fn received_meta(name: &[u8], namelen: i32, control: &[u8], len: usize) -> Option<RecvMeta> {
    let mut meta = RecvMeta {
        len,
        src: parse_name(name, namelen)?,
        segment_size: None,
        local: None,
        ecn: 0,
    };
    for (level, kind, data) in control_messages(control) {
        match (level, kind) {
            (IPPROTO_UDP, k) if k == UDP_COALESCED_INFO as i32 => {
                meta.segment_size = Some(read_u32(data)? as usize);
            }
            // IN6_PKTINFO: the address, then the interface index
            (IPPROTO_IPV6, IPV6_PKTINFO) => {
                meta.local = Some(Ipv6Addr::from(<[u8; 16]>::try_from(data.get(..16)?).ok()?));
            }
            // IN_PKTINFO: the IPv4 address, then the interface index
            (IPPROTO_IP, IP_PKTINFO) => {
                let v4 = Ipv4Addr::from(<[u8; 4]>::try_from(data.get(..4)?).ok()?);
                meta.local = Some(v4.to_ipv6_mapped());
            }
            (IPPROTO_IPV6, IPV6_ECN) | (IPPROTO_IP, IP_ECN) => {
                meta.ecn = (read_u32(data)? & 3) as u8;
            }
            _ => {}
        }
    }
    Some(meta)
}

fn read_u32(data: &[u8]) -> Option<u32> {
    Some(u32::from_ne_bytes(data.get(..4)?.try_into().ok()?))
}

/// A `SOCKADDR_IN6` from its bytes: family, port (big-endian), flow info,
/// address, scope ID.
fn parse_name(name: &[u8], len: i32) -> Option<SocketAddrV6> {
    if usize::try_from(len).ok()? < SOCKADDR_IN6_LEN
        || u16::from_ne_bytes([name[0], name[1]]) != AF_INET6
    {
        return None;
    }
    Some(SocketAddrV6::new(
        Ipv6Addr::from(<[u8; 16]>::try_from(&name[8..24]).ok()?),
        u16::from_be_bytes([name[2], name[3]]),
        0,
        u32::from_ne_bytes(name[24..28].try_into().ok()?),
    ))
}

fn write_name(dst: SocketAddrV6) -> Name {
    let mut name = Name([0; 32]);
    name.0[0..2].copy_from_slice(&AF_INET6.to_ne_bytes());
    name.0[2..4].copy_from_slice(&dst.port().to_be_bytes());
    name.0[8..24].copy_from_slice(&dst.ip().octets());
    name.0[24..28].copy_from_slice(&dst.scope_id().to_ne_bytes());
    name
}

/// Pad to the alignment of `WSACMSGHDR` (8 bytes on 64-bit Windows).
fn align(len: usize) -> usize {
    len.div_ceil(8) * 8
}

/// The control messages in `bytes`, as (level, type, data): each a header
/// (`cmsg_len` as a usize, level, type) followed by its data, padded.
fn control_messages(bytes: &[u8]) -> impl Iterator<Item = (i32, i32, &[u8])> {
    let mut at = 0;
    std::iter::from_fn(move || {
        let header = bytes.get(at..at + CMSG_HEADER)?;
        let len = usize::from_ne_bytes(header[..8].try_into().unwrap());
        let level = i32::from_ne_bytes(header[8..12].try_into().unwrap());
        let kind = i32::from_ne_bytes(header[12..16].try_into().unwrap());
        // a length beyond the buffer: stop rather than trust it
        let data = bytes.get(at + CMSG_HEADER..at.checked_add(len)?)?;
        at = align(at + len.max(CMSG_HEADER));
        Some((level, kind, data))
    })
}

/// Append a control message to `out`.
fn push_control(
    out: &mut ArrayVec<u8, { mem::size_of::<ControlBuffer>() }>,
    level: i32,
    kind: i32,
    data: &[u8],
) {
    let len = CMSG_HEADER + data.len();
    out.extend((len as u64).to_ne_bytes());
    out.extend(level.to_ne_bytes());
    out.extend(kind.to_ne_bytes());
    out.extend(data.iter().copied());
    while out.len() % 8 != 0 {
        out.push(0);
    }
}

/// Send a batch (see `sys::udp`), one `WSASendMsg` per message.
pub fn send_batch(socket: &UdpSocket, msgs: &[SendMsg]) -> io::Result<usize> {
    assert!(
        !msgs.is_empty() && msgs.len() <= MAX_BATCH,
        "invalid batch size"
    );
    for (i, msg) in msgs.iter().enumerate() {
        if let Err(err) = send_one(socket, msg) {
            if i == 0 {
                return Err(err);
            }
            // the error belongs to the first message of the next call
            return Ok(i);
        }
    }
    Ok(msgs.len())
}

fn send_one(socket: &UdpSocket, msg: &SendMsg) -> io::Result<()> {
    let mut name = write_name(msg.dst);
    let mut cmsgs = ArrayVec::<u8, { mem::size_of::<ControlBuffer>() }>::new();
    if let Some(size) = msg.segment_size {
        push_control(
            &mut cmsgs,
            IPPROTO_UDP,
            UDP_SEND_MSG_SIZE,
            &u32::from(size).to_ne_bytes(),
        );
    }
    let v4 = msg.dst.ip().to_ipv4_mapped().is_some();
    if let Some(local) = msg.local {
        match local.to_ipv4_mapped() {
            // IN_PKTINFO: the address, then the interface index (0: any)
            Some(local) => {
                let mut info = [0u8; 8];
                info[..4].copy_from_slice(&local.octets());
                push_control(&mut cmsgs, IPPROTO_IP, IP_PKTINFO, &info);
            }
            None => {
                let mut info = [0u8; 20];
                info[..16].copy_from_slice(&local.octets());
                push_control(&mut cmsgs, IPPROTO_IPV6, IPV6_PKTINFO, &info);
            }
        }
    }
    // the socket has no default ECN field: every datagram says it
    let ecn = u32::from(msg.ecn.unwrap_or(ECN_ECT0));
    let (level, kind) = if v4 {
        (IPPROTO_IP, IP_ECN)
    } else {
        (IPPROTO_IPV6, IPV6_ECN)
    };
    push_control(&mut cmsgs, level, kind, &ecn.to_ne_bytes());
    // aligned for WSACMSGHDR
    let mut control = ControlBuffer::default();
    for (word, chunk) in control.iter_mut().zip(cmsgs.chunks(8)) {
        let mut bytes = [0u8; 8];
        bytes[..chunk.len()].copy_from_slice(chunk);
        *word = u64::from_ne_bytes(bytes);
    }
    let mut data = WSABUF {
        len: u32::try_from(msg.data.len())
            .map_err(|_| io::Error::from_raw_os_error(WSAEMSGSIZE))?,
        // the system only reads from it
        buf: msg.data.as_ptr().cast_mut(),
    };
    let wsamsg = WSAMSG {
        name: name.0.as_mut_ptr().cast::<SOCKADDR>(),
        namelen: SOCKADDR_IN6_LEN as i32,
        lpBuffers: &mut data,
        dwBufferCount: 1,
        Control: WSABUF {
            len: cmsgs.len() as u32,
            buf: control.as_mut_ptr().cast(),
        },
        dwFlags: 0,
    };
    let mut sent = 0u32;
    // SAFETY: `wsamsg` points to live buffers of the given sizes (name,
    // data, control), which outlive the call; the system doesn't write to
    // the data; no overlapped I/O
    let result = unsafe { WSASendMsg(raw(socket), &wsamsg, 0, &mut sent, ptr::null_mut(), None) };
    if result == SOCKET_ERROR {
        return Err(wsa_error());
    }
    Ok(())
}

/// Windows queues no errors: there are never any to read.
pub fn recv_errors(
    _socket: &UdpSocket,
    _bufs: &mut [&mut [u8]],
) -> io::Result<ArrayVec<Option<QueuedError>, MAX_BATCH>> {
    Err(io::ErrorKind::WouldBlock.into())
}

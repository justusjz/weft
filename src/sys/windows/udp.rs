//! UDP on Windows: not there yet.

use std::{
    io,
    net::{SocketAddrV6, UdpSocket},
};

use arrayvec::ArrayVec;

use crate::sys::udp::{MAX_BATCH, QueuedError, RecvMeta, SendError, SendMsg};

/// Windows has no `SO_REUSEPORT` that spreads peers across sockets.
pub const MAX_SOCKETS: Option<usize> = Some(1);

fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "the data plane's UDP sockets aren't supported on Windows yet",
    )
}

pub fn bind(_addr: SocketAddrV6) -> io::Result<UdpSocket> {
    Err(unsupported())
}

pub fn gso_supported(_socket: &UdpSocket) -> bool {
    false
}

pub fn recv_batch(
    _socket: &UdpSocket,
    _bufs: &mut [&mut [u8]],
) -> io::Result<ArrayVec<Option<RecvMeta>, MAX_BATCH>> {
    Err(unsupported())
}

pub fn recv_errors(
    _socket: &UdpSocket,
    _bufs: &mut [&mut [u8]],
) -> io::Result<ArrayVec<Option<QueuedError>, MAX_BATCH>> {
    Err(io::ErrorKind::WouldBlock.into())
}

pub fn send_batch(_socket: &UdpSocket, _msgs: &[SendMsg]) -> io::Result<usize> {
    Err(unsupported())
}

pub fn send_error(_err: &io::Error) -> SendError {
    SendError::Other
}

pub fn reports_earlier_send(_err: &io::Error) -> bool {
    false
}

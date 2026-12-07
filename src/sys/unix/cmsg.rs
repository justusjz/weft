//! Control messages (`cmsg`) of `recvmsg` and `sendmsg`, for the Unix UDP
//! backends: read from and written to buffers we own, with every length
//! checked against the buffer.

#![allow(unsafe_code)]

use std::mem;

use arrayvec::ArrayVec;

/// Room for our control messages: segmentation or coalescing, the local
/// address, and the traffic class or TOS. `u64` for the alignment of
/// `cmsghdr`.
pub type ControlBuffer = [u64; 16];

/// The control messages of a received message, as (level, type, data).
pub fn control_messages(hdr: &libc::msghdr) -> impl Iterator<Item = (i32, i32, &[u8])> {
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

pub fn bytes(data: &[u8]) -> ArrayVec<u8, 20> {
    data.iter().copied().collect()
}

/// Write control messages into `buffer` and point `hdr` at them.
pub fn write_control(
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

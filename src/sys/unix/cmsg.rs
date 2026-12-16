//! Control messages (`cmsg`) of `recvmsg` and `sendmsg`, for the Unix UDP
//! backends: parsed from and built in plain byte buffers, in safe code, by
//! the layout of `struct cmsghdr` (checked against libc's `CMSG_*` in the
//! tests). What the kernel wrote is only ever read as bytes, every length
//! checked against the buffer: no pointer is made from it.

use std::mem::{offset_of, size_of};

use arrayvec::ArrayVec;

/// Room for our control messages: segmentation or coalescing, the local
/// address, and the traffic class or TOS. Aligned for `cmsghdr`.
#[derive(Clone, Copy)]
#[repr(C, align(8))]
pub struct ControlBuffer([u8; 128]);

impl Default for ControlBuffer {
    fn default() -> ControlBuffer {
        ControlBuffer([0; 128])
    }
}

impl ControlBuffer {
    pub const LEN: usize = 128;

    /// For `msg_control`.
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.0.as_mut_ptr()
    }

    /// For `msg_control` when sending `len` bytes of control messages:
    /// null if there are none (FreeBSD refuses a buffer of 0 bytes).
    pub fn send_ptr(&mut self, len: usize) -> *mut libc::c_void {
        if len == 0 {
            std::ptr::null_mut()
        } else {
            self.0.as_mut_ptr().cast()
        }
    }

    /// The control messages the kernel wrote, `len` bytes (its
    /// `msg_controllen`), as far as they're in the buffer.
    pub fn received(&self, len: usize) -> &[u8] {
        &self.0[..len.min(Self::LEN)]
    }
}

/// `CMSG_ALIGN`: control messages are aligned to a `size_t`, on macOS to
/// 4 bytes.
const ALIGN: usize = if cfg!(target_vendor = "apple") {
    4
} else {
    size_of::<usize>()
};
/// `CMSG_LEN(0)`: where a message's data starts.
const HEADER: usize = align(size_of::<libc::cmsghdr>());
/// `cmsg_len`: a `size_t` on Linux (also with musl, whose padding is the
/// kernel's upper half), a `socklen_t` on the BSDs and macOS.
const LEN_AT: usize = offset_of!(libc::cmsghdr, cmsg_len);
const LEN_SIZE: usize = offset_of!(libc::cmsghdr, cmsg_level) - LEN_AT;
const LEVEL_AT: usize = offset_of!(libc::cmsghdr, cmsg_level);
const TYPE_AT: usize = offset_of!(libc::cmsghdr, cmsg_type);

const _: () = assert!(LEN_SIZE == 4 || LEN_SIZE == 8);
const _: () = assert!(ControlBuffer::LEN.is_multiple_of(ALIGN));

const fn align(len: usize) -> usize {
    len.div_ceil(ALIGN) * ALIGN
}

fn int_at(bytes: &[u8], at: usize) -> i32 {
    i32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// The control messages in `control` (see `ControlBuffer::received`), as
/// (level, type, data). Stops at the first one that doesn't fit.
pub fn control_messages(control: &[u8]) -> impl Iterator<Item = (i32, i32, &[u8])> {
    let mut at = 0usize;
    std::iter::from_fn(move || {
        let header = control.get(at..at.checked_add(HEADER)?)?;
        let len = &header[LEN_AT..LEN_AT + LEN_SIZE];
        let len = match LEN_SIZE {
            4 => u32::from_ne_bytes(len.try_into().unwrap()) as usize,
            _ => u64::from_ne_bytes(len.try_into().unwrap()) as usize,
        };
        // shorter than a header, or longer than what's there: stop
        let data = control.get(at + HEADER..at.checked_add(len)?)?;
        let message = (int_at(header, LEVEL_AT), int_at(header, TYPE_AT), data);
        at = align(at + len);
        Some(message)
    })
}

pub fn bytes(data: &[u8]) -> ArrayVec<u8, 20> {
    data.iter().copied().collect()
}

/// Write control messages, as (level, type, data), into `buffer`: their
/// length, for `msg_controllen`.
///
/// # Panics
///
/// If they don't fit.
pub fn write_control(buffer: &mut ControlBuffer, cmsgs: &[(i32, i32, ArrayVec<u8, 20>)]) -> usize {
    buffer.0.fill(0);
    let mut at = 0;
    for (level, kind, data) in cmsgs {
        let len = HEADER + data.len();
        let space = align(len);
        let message = buffer
            .0
            .get_mut(at..at + space)
            .expect("control buffer too small");
        let (short, long) = ((len as u32).to_ne_bytes(), (len as u64).to_ne_bytes());
        let len_bytes: &[u8] = if LEN_SIZE == 4 { &short } else { &long };
        message[LEN_AT..LEN_AT + LEN_SIZE].copy_from_slice(len_bytes);
        message[LEVEL_AT..LEVEL_AT + 4].copy_from_slice(&level.to_ne_bytes());
        message[TYPE_AT..TYPE_AT + 4].copy_from_slice(&kind.to_ne_bytes());
        message[HEADER..len].copy_from_slice(data);
        at += space;
    }
    at
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(unsafe_code)]
    fn layout_is_libcs() {
        // SAFETY: pure size computations
        unsafe {
            assert_eq!(HEADER, libc::CMSG_LEN(0) as usize);
            assert_eq!(HEADER + 3, libc::CMSG_LEN(3) as usize);
            assert_eq!(ALIGN, (libc::CMSG_SPACE(1) - libc::CMSG_SPACE(0)) as usize);
            assert_eq!(align(HEADER + 20), libc::CMSG_SPACE(20) as usize);
        }
    }

    /// What we write, libc's macros read, and the other way around.
    #[test]
    #[allow(unsafe_code)]
    fn written_and_read_like_libc() {
        let mut buffer = ControlBuffer::default();
        let cmsgs = [
            (1, 2, bytes(&[7, 8, 9])),
            (libc::IPPROTO_IPV6, 50, bytes(&[1; 20])),
        ];
        let len = write_control(&mut buffer, &cmsgs);
        // SAFETY: pure size computations
        assert_eq!(len, unsafe { libc::CMSG_SPACE(3) + libc::CMSG_SPACE(20) }
            as usize);
        // SAFETY: all-zero is a valid msghdr
        let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
        hdr.msg_control = buffer.as_mut_ptr().cast();
        hdr.msg_controllen = len as _;
        let mut seen = Vec::new();
        // SAFETY: a buffer of `len` bytes we filled in
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&hdr);
            while !cmsg.is_null() {
                let data_len = (*cmsg).cmsg_len as usize - HEADER;
                let data = std::slice::from_raw_parts(libc::CMSG_DATA(cmsg), data_len);
                seen.push(((*cmsg).cmsg_level, (*cmsg).cmsg_type, data.to_vec()));
                cmsg = libc::CMSG_NXTHDR(&hdr, cmsg);
            }
        }
        let ours: Vec<_> = control_messages(buffer.received(len))
            .map(|(level, kind, data)| (level, kind, data.to_vec()))
            .collect();
        let expected: Vec<_> = cmsgs.iter().map(|(l, k, d)| (*l, *k, d.to_vec())).collect();
        assert_eq!(seen, expected);
        assert_eq!(ours, expected);
    }

    #[test]
    fn malformed_messages_stop_the_parsing() {
        let mut buffer = ControlBuffer::default();
        let len = write_control(
            &mut buffer,
            &[(1, 2, bytes(&[7; 4])), (3, 4, bytes(&[5; 4]))],
        );
        let first = align(HEADER + 4);
        // the last one's padding may be missing, not its data
        assert_eq!(
            control_messages(buffer.received(first + HEADER + 4)).count(),
            2
        );
        assert_eq!(
            control_messages(buffer.received(first + HEADER + 3)).count(),
            1
        );
        // a length beyond the buffer, or shorter than a header
        for bad in [len as u64 + 1, HEADER as u64 - 1, u64::MAX] {
            let mut broken = buffer;
            let at = first + LEN_AT;
            match LEN_SIZE {
                4 => broken.0[at..at + 4].copy_from_slice(&(bad as u32).to_ne_bytes()),
                _ => broken.0[at..at + 8].copy_from_slice(&bad.to_ne_bytes()),
            }
            assert_eq!(control_messages(broken.received(len)).count(), 1);
        }
        assert_eq!(control_messages(&[]).count(), 0);
    }

    /// No control messages: no buffer either, which FreeBSD's `sendmsg`
    /// would refuse (EINVAL).
    #[test]
    fn nothing_to_send_is_no_buffer() {
        let mut buffer = ControlBuffer::default();
        let len = write_control(&mut buffer, &[]);
        assert_eq!(len, 0);
        assert!(buffer.send_ptr(len).is_null());
        let len = write_control(&mut buffer, &[(1, 2, bytes(&[3]))]);
        assert!(!buffer.send_ptr(len).is_null());
    }
}

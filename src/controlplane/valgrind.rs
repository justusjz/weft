//! The constant-time check of the vendored C code (`WEFT_VALGRIND=1`, see
//! `vendor/README.md`): randomness is marked secret, and memcheck reports
//! every branch and memory access that depends on it, unless the C code
//! declassified it (libntruprime does, for values that are public anyway).

#![allow(unsafe_code)]

unsafe extern "C" {
    fn weft_ct_secret(p: *mut u8, len: usize);
    fn weft_ct_public(p: *mut u8, len: usize);
}

pub fn secret(buf: &mut [u8]) {
    // SAFETY: a client request about `buf`'s own bytes
    unsafe { weft_ct_secret(buf.as_mut_ptr(), buf.len()) }
}

pub fn public(buf: &mut [u8]) {
    // SAFETY: as above
    unsafe { weft_ct_public(buf.as_mut_ptr(), buf.len()) }
}

//! HQC-3 (HQC-192), version 5.1 of the HQC specification, from the vendored
//! C code in `vendor/hqc` (see `vendor/README.md`). On x86-64 with AVX2 the
//! AVX2 build runs, otherwise the portable one; both give the same results
//! (they pass the same official known-answer tests).
//!
//! Keys are ephemeral, so the API is minimal: generate a key pair,
//! encapsulate to a public key, decapsulate once.

#![allow(unsafe_code)]

use std::ffi::c_int;

use zeroize::Zeroizing;

pub const PUBLIC_KEY_LEN: usize = 4514;
pub const CIPHERTEXT_LEN: usize = 8978;
pub const SHARED_SECRET_LEN: usize = 32;
const SECRET_KEY_LEN: usize = 32;

/// Bits of the vectors `s` (in public keys) and `u` (in ciphertexts):
/// `n = 35851`. They take 4482 bytes, so the top 5 bits of their last byte
/// are padding.
const VECTOR_BYTES: usize = 4482;
const PADDING_MASK: u8 = 0xf8;
/// `s` follows a 32-byte seed in the public key; `u` starts the ciphertext.
const PUBLIC_KEY_PADDING_BYTE: usize = 32 + VECTOR_BYTES - 1;
const CIPHERTEXT_PADDING_BYTE: usize = VECTOR_BYTES - 1;

mod ffi {
    unsafe extern "C" {
        pub fn weft_hqc3_ref_hqc_kem_keygen(ek: *mut u8, dk: *mut u8) -> i8;
        pub fn weft_hqc3_ref_hqc_kem_encaps(k: *mut u8, c: *mut u8, ek: *const u8) -> i8;
        pub fn weft_hqc3_ref_hqc_kem_decaps(k: *mut u8, dk: *const u8, c: *const u8) -> i8;
    }

    #[cfg(target_arch = "x86_64")]
    unsafe extern "C" {
        pub fn weft_hqc3_avx2_hqc_kem_keygen(ek: *mut u8, dk: *mut u8) -> i8;
        pub fn weft_hqc3_avx2_hqc_kem_encaps(k: *mut u8, c: *mut u8, ek: *const u8) -> i8;
        pub fn weft_hqc3_avx2_hqc_kem_decaps(k: *mut u8, dk: *const u8, c: *const u8) -> i8;
    }
}

/// The C code's source of randomness (`vendor/hqc/weft/randombytes.c`).
#[unsafe(no_mangle)]
extern "C" fn weft_hqc_randombytes(out: *mut u8, len: usize) -> c_int {
    // SAFETY: the C code passes a buffer of `len` writable bytes
    let buf = unsafe { std::slice::from_raw_parts_mut(out, len) };
    #[cfg(test)]
    let filled = crate::controlplane::kat::fill_from_test_rng(buf);
    #[cfg(not(test))]
    let filled = false;
    if !filled && aws_lc_rs::rand::fill(buf).is_err() {
        return -1;
    }
    #[cfg(weft_valgrind)]
    crate::controlplane::valgrind::secret(buf);
    0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Build {
    Portable,
    #[cfg(target_arch = "x86_64")]
    Avx2,
}

impl Build {
    /// The fastest build this CPU runs.
    fn best() -> Build {
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx")
            && std::arch::is_x86_feature_detected!("avx2")
            && std::arch::is_x86_feature_detected!("bmi1")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
        {
            return Build::Avx2;
        }
        Build::Portable
    }

    fn generate(self) -> (SecretKey, Vec<u8>) {
        let mut public = vec![0u8; PUBLIC_KEY_LEN];
        let mut secret = SecretKey(Zeroizing::new([0u8; SECRET_KEY_LEN]));
        let (ek, dk) = (public.as_mut_ptr(), secret.0.as_mut_ptr());
        // SAFETY: the buffers have the sizes the C code expects
        // (CRYPTO_PUBLICKEYBYTES, CRYPTO_SECRETKEYBYTES)
        let result = unsafe {
            match self {
                Build::Portable => ffi::weft_hqc3_ref_hqc_kem_keygen(ek, dk),
                #[cfg(target_arch = "x86_64")]
                Build::Avx2 => ffi::weft_hqc3_avx2_hqc_kem_keygen(ek, dk),
            }
        };
        assert_eq!(result, 0, "HQC key generation failed (no randomness)");
        (secret, public)
    }

    fn encapsulate(
        self,
        public_key: &[u8],
    ) -> Result<(Vec<u8>, Zeroizing<[u8; SHARED_SECRET_LEN]>), Invalid> {
        // (the size, by type, for the C code)
        let public_key: &[u8; PUBLIC_KEY_LEN] = public_key.try_into().map_err(|_| Invalid)?;
        if public_key[PUBLIC_KEY_PADDING_BYTE] & PADDING_MASK != 0 {
            return Err(Invalid);
        }
        let mut ciphertext = vec![0u8; CIPHERTEXT_LEN];
        let mut secret = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
        let (k, c, ek) = (
            secret.as_mut_ptr(),
            ciphertext.as_mut_ptr(),
            public_key.as_ptr(),
        );
        // SAFETY: the buffers have the sizes the C code expects
        // (CRYPTO_BYTES, CRYPTO_CIPHERTEXTBYTES, CRYPTO_PUBLICKEYBYTES)
        let result = unsafe {
            match self {
                Build::Portable => ffi::weft_hqc3_ref_hqc_kem_encaps(k, c, ek),
                #[cfg(target_arch = "x86_64")]
                Build::Avx2 => ffi::weft_hqc3_avx2_hqc_kem_encaps(k, c, ek),
            }
        };
        assert_eq!(result, 0, "HQC encapsulation failed (no randomness)");
        Ok((ciphertext, secret))
    }

    fn decapsulate(
        self,
        secret_key: &SecretKey,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>, Invalid> {
        let ciphertext: &[u8; CIPHERTEXT_LEN] = ciphertext.try_into().map_err(|_| Invalid)?;
        if ciphertext[CIPHERTEXT_PADDING_BYTE] & PADDING_MASK != 0 {
            return Err(Invalid);
        }
        let mut secret = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
        let (k, dk, c) = (
            secret.as_mut_ptr(),
            secret_key.0.as_ptr(),
            ciphertext.as_ptr(),
        );
        // SAFETY: the buffers have the sizes the C code expects
        // (CRYPTO_BYTES, CRYPTO_SECRETKEYBYTES, CRYPTO_CIPHERTEXTBYTES)
        let result = unsafe {
            match self {
                Build::Portable => ffi::weft_hqc3_ref_hqc_kem_decaps(k, dk, c),
                #[cfg(target_arch = "x86_64")]
                Build::Avx2 => ffi::weft_hqc3_avx2_hqc_kem_decaps(k, dk, c),
            }
        };
        // decapsulation rejects implicitly and never fails
        assert_eq!(result, 0, "HQC decapsulation failed");
        Ok(secret)
    }
}

/// A public key or ciphertext of the wrong length, or with padding bits
/// set. Honest peers never send one, and rejecting them keeps the portable
/// and the AVX2 build from possibly disagreeing about them.
#[derive(Debug, PartialEq, Eq)]
pub struct Invalid;

/// An HQC secret key: the 32-byte seed it's derived from.
pub struct SecretKey(Zeroizing<[u8; SECRET_KEY_LEN]>);

/// Generate a key pair. Returns the secret key and the public key.
pub fn generate() -> (SecretKey, Vec<u8>) {
    Build::best().generate()
}

/// Encapsulate to a public key. Returns the ciphertext and the shared
/// secret.
pub fn encapsulate(
    public_key: &[u8],
) -> Result<(Vec<u8>, Zeroizing<[u8; SHARED_SECRET_LEN]>), Invalid> {
    Build::best().encapsulate(public_key)
}

/// Decapsulate a ciphertext. A modified ciphertext yields an unrelated,
/// pseudorandom secret (implicit rejection), not an error.
pub fn decapsulate(
    secret_key: &SecretKey,
    ciphertext: &[u8],
) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>, Invalid> {
    Build::best().decapsulate(secret_key, ciphertext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controlplane::kat::{NistDrbg, hex, set_test_rng, sha256, unhex};

    type Kat = (&'static str, &'static str, &'static str, &'static str);
    const KAT_0: Kat = (
        "56d8770b54af7deb645c83f996580dbf5c0c82793b5a79003c61885468bdb62c",
        "7c9935a0b07694aa0c6d10e4db6b1add2fd81a25ccb148032dcd739936737f2d",
        "1358850b9b18e841139e918642725895e769b3fa365b63d11ea624a9dc34246f",
        "8b7e784fd0a71aa2ad8ba0bb603787158206af84d0c68a5334cada2f930a411f",
    );
    const KAT_1: Kat = (
        "306d57f1907dcd2ffbc0087056534cbecbe6af8bcb7c8628e6426c3997905708",
        "d60b93492a1d8c1c7ba6fc0b733137f3406cee8110a93f170e7a78658af326d9",
        "54662555b580e2443a8aa3f16799272d2339486ad74a0bb96b301842dac054cd",
        "fe63bb9ad9fda90f15adb82066728456b518d007a2f545295bdc32091f59684d",
    );

    fn builds() -> Vec<Build> {
        // only x86-64 has a second build
        #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut))]
        let mut builds = vec![Build::Portable];
        #[cfg(target_arch = "x86_64")]
        if Build::best() == Build::Avx2 {
            builds.push(Build::Avx2);
        }
        builds
    }

    /// The first entries of the official vectors (`kats/ref/hqc-3/
    /// PQCkemKAT_32.rsp` of HQC 5.1.0, gitlab.com/pqc-hqc/hqc, identical to
    /// the x86-64 ones). The large values are compared by their SHA-256.
    /// Both builds were also checked against all 100 entries.
    #[test]
    fn known_answers() {
        let cases = [
            (
                "061550234D158C5EC95595FE04EF7A25767F2E24CC2BC479D09D86DC9ABCFDE7\
                 056A8C266F9EF97ED08541DBD2E1FFA1",
                KAT_0,
            ),
            (
                "D81C4D8D734FCBFBEADE3D3F8A039FAA2A2C9957E835AD55B22E75BF57BB556A\
                 C81ADDE6AEEB4A5A875C3BFCADFA958F",
                KAT_1,
            ),
        ];
        for build in builds() {
            for (seed, (pk, sk, ct, ss)) in cases {
                let seed: [u8; 48] = unhex(seed).try_into().unwrap();
                set_test_rng(Some(NistDrbg::new(&seed)));
                let (secret, public) = build.generate();
                let (ciphertext, shared) = build.encapsulate(&public).unwrap();
                set_test_rng(None);
                assert_eq!(sha256(&public), pk, "{build:?}");
                assert_eq!(hex(&secret.0[..]), sk, "{build:?}");
                assert_eq!(sha256(&ciphertext), ct, "{build:?}");
                assert_eq!(hex(&shared[..]), ss, "{build:?}");
                let decapsulated = build.decapsulate(&secret, &ciphertext).unwrap();
                assert_eq!(hex(&decapsulated[..]), ss, "{build:?}");
            }
        }
    }

    #[test]
    fn roundtrip_and_builds_agree() {
        for _ in 0..20 {
            let (secret, public) = generate();
            // honest keys and ciphertexts have no padding bits set
            assert_eq!(public[PUBLIC_KEY_PADDING_BYTE] & PADDING_MASK, 0);
            for build in builds() {
                let (ciphertext, shared) = build.encapsulate(&public).unwrap();
                assert_eq!(ciphertext[CIPHERTEXT_PADDING_BYTE] & PADDING_MASK, 0);
                for other in builds() {
                    assert_eq!(other.decapsulate(&secret, &ciphertext).unwrap(), shared);
                }
            }
        }
    }

    /// Run under valgrind: `scripts/constant-time.sh`. Key generation,
    /// encapsulation and decapsulation, in each build, with secret
    /// randomness and a secret key; only their outputs that are public
    /// anyway are declassified before they're used. HQC's code declassifies
    /// nothing itself; for this check, `build.rs` adds the one thing that
    /// is public by HQC's design, whether the rejection sampling of the
    /// key's vectors took a candidate (see "HQC" in `vendor/README.md`).
    #[cfg(weft_valgrind)]
    #[test]
    fn constant_time() {
        use crate::controlplane::valgrind::public;
        for build in builds() {
            let (secret, mut public_key) = build.generate();
            public(&mut public_key);
            let (mut ciphertext, mut shared) = build.encapsulate(&public_key).unwrap();
            public(&mut ciphertext);
            let mut decapsulated = build.decapsulate(&secret, &ciphertext).unwrap();
            // also a ciphertext that decapsulation rejects
            ciphertext[100] ^= 1;
            let mut rejected = build.decapsulate(&secret, &ciphertext).unwrap();
            public(&mut shared[..]);
            public(&mut decapsulated[..]);
            public(&mut rejected[..]);
            assert_eq!(decapsulated, shared);
            assert_ne!(rejected, shared);
        }
    }

    #[test]
    fn implicit_rejection() {
        let (secret, public) = generate();
        let (mut ciphertext, shared) = encapsulate(&public).unwrap();
        ciphertext[100] ^= 1;
        let results: Vec<_> = builds()
            .into_iter()
            .map(|b| b.decapsulate(&secret, &ciphertext).unwrap())
            .collect();
        assert_ne!(results[0], shared);
        // deterministic, and the same in both builds
        assert!(results.iter().all(|r| *r == results[0]));
    }

    #[test]
    fn rejects_bad_lengths_and_padding() {
        let (secret, public) = generate();
        let (ciphertext, _) = encapsulate(&public).unwrap();
        assert_eq!(encapsulate(&public[1..]).err(), Some(Invalid));
        assert_eq!(decapsulate(&secret, &ciphertext[1..]).err(), Some(Invalid));
        for bit in 3..8 {
            let mut bad = public.clone();
            bad[PUBLIC_KEY_PADDING_BYTE] |= 1 << bit;
            assert_eq!(encapsulate(&bad).err(), Some(Invalid));
            let mut bad = ciphertext.clone();
            bad[CIPHERTEXT_PADDING_BYTE] |= 1 << bit;
            assert_eq!(decapsulate(&secret, &bad).err(), Some(Invalid));
        }
    }

    /// Concurrent use from several threads (the C code once kept its
    /// buffers in static variables).
    #[test]
    fn threads() {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                std::thread::spawn(|| {
                    for _ in 0..10 {
                        let (secret, public) = generate();
                        let (ciphertext, shared) = encapsulate(&public).unwrap();
                        assert_eq!(decapsulate(&secret, &ciphertext).unwrap(), shared);
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
    }
}

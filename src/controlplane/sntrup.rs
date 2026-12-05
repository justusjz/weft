//! sntrup1277 (Streamlined NTRU Prime), from the vendored C code of
//! libntruprime in `vendor/ntruprime` (see `vendor/README.md`). On x86-64
//! with AVX2 the AVX2 build runs, otherwise the portable one; both give the
//! same results.
//!
//! Keys are ephemeral, so the API is minimal: generate a key pair,
//! encapsulate to a public key, decapsulate once. sntrup decodes any byte
//! string of the right length (there are no invalid encodings), and
//! decapsulation rejects implicitly, so only lengths are checked.

#![allow(unsafe_code)]

use std::ffi::c_longlong;

use zeroize::Zeroizing;

pub const PUBLIC_KEY_LEN: usize = 2067;
pub const CIPHERTEXT_LEN: usize = 1847;
pub const SHARED_SECRET_LEN: usize = 32;
const SECRET_KEY_LEN: usize = 3059;

mod ffi {
    unsafe extern "C" {
        pub fn weft_ntru_portable_kem_sntrup1277_kem_keypair(pk: *mut u8, sk: *mut u8);
        pub fn weft_ntru_portable_kem_sntrup1277_kem_enc(c: *mut u8, k: *mut u8, pk: *const u8);
        pub fn weft_ntru_portable_kem_sntrup1277_kem_dec(k: *mut u8, c: *const u8, sk: *const u8);
    }

    #[cfg(target_arch = "x86_64")]
    unsafe extern "C" {
        pub fn weft_ntru_avx2_kem_sntrup1277_kem_keypair(pk: *mut u8, sk: *mut u8);
        pub fn weft_ntru_avx2_kem_sntrup1277_kem_enc(c: *mut u8, k: *mut u8, pk: *const u8);
        pub fn weft_ntru_avx2_kem_sntrup1277_kem_dec(k: *mut u8, c: *const u8, sk: *const u8);
    }
}

/// The C code's source of randomness (`vendor/ntruprime/weft/randombytes.h`).
/// libntruprime's interface can't report failure, so Weft aborts instead,
/// like librandombytes.
#[unsafe(no_mangle)]
extern "C" fn weft_ntru_randombytes(out: *mut u8, len: c_longlong) {
    let Ok(len) = usize::try_from(len) else {
        std::process::abort();
    };
    // SAFETY: the C code passes a buffer of `len` writable bytes
    let buf = unsafe { std::slice::from_raw_parts_mut(out, len) };
    #[cfg(test)]
    let filled = crate::controlplane::kat::fill_from_test_rng(buf);
    #[cfg(not(test))]
    let filled = false;
    if !filled && aws_lc_rs::rand::fill(buf).is_err() {
        std::process::abort();
    }
    #[cfg(weft_valgrind)]
    valgrind::secret(buf);
}

/// The constant-time check (`WEFT_VALGRIND=1`, see `vendor/README.md`): all
/// randomness is secret, and memcheck reports every branch and memory
/// access that depends on it, unless libntruprime declassified it.
#[cfg(weft_valgrind)]
mod valgrind {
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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Build {
    Portable,
    #[cfg(target_arch = "x86_64")]
    Avx2,
}

impl Build {
    /// The fastest build this CPU runs: the AVX2 build needs the
    /// instruction sets libntruprime compiles it for.
    fn best() -> Build {
        #[cfg(target_arch = "x86_64")]
        {
            use std::arch::is_x86_feature_detected as has;
            if has!("sse3")
                && has!("ssse3")
                && has!("sse4.1")
                && has!("sse4.2")
                && has!("popcnt")
                && has!("avx")
                && has!("bmi1")
                && has!("bmi2")
                && has!("avx2")
                && has!("fma")
            {
                return Build::Avx2;
            }
        }
        Build::Portable
    }

    fn generate(self) -> (SecretKey, Vec<u8>) {
        let mut public = vec![0u8; PUBLIC_KEY_LEN];
        let mut secret = SecretKey(Zeroizing::new(vec![0u8; SECRET_KEY_LEN]));
        let (pk, sk) = (public.as_mut_ptr(), secret.0.as_mut_ptr());
        // SAFETY: the buffers have the sizes the C code expects
        // (PUBLICKEYBYTES, SECRETKEYBYTES)
        unsafe {
            match self {
                Build::Portable => ffi::weft_ntru_portable_kem_sntrup1277_kem_keypair(pk, sk),
                #[cfg(target_arch = "x86_64")]
                Build::Avx2 => ffi::weft_ntru_avx2_kem_sntrup1277_kem_keypair(pk, sk),
            }
        }
        (secret, public)
    }

    fn encapsulate(
        self,
        public_key: &[u8],
    ) -> Result<(Vec<u8>, Zeroizing<[u8; SHARED_SECRET_LEN]>), Invalid> {
        if public_key.len() != PUBLIC_KEY_LEN {
            return Err(Invalid);
        }
        let mut ciphertext = vec![0u8; CIPHERTEXT_LEN];
        let mut secret = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
        let (c, k, pk) = (
            ciphertext.as_mut_ptr(),
            secret.as_mut_ptr(),
            public_key.as_ptr(),
        );
        // SAFETY: the buffers have the sizes the C code expects
        // (CIPHERTEXTBYTES, BYTES, PUBLICKEYBYTES)
        unsafe {
            match self {
                Build::Portable => ffi::weft_ntru_portable_kem_sntrup1277_kem_enc(c, k, pk),
                #[cfg(target_arch = "x86_64")]
                Build::Avx2 => ffi::weft_ntru_avx2_kem_sntrup1277_kem_enc(c, k, pk),
            }
        }
        Ok((ciphertext, secret))
    }

    fn decapsulate(
        self,
        secret_key: &SecretKey,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>, Invalid> {
        if ciphertext.len() != CIPHERTEXT_LEN {
            return Err(Invalid);
        }
        let mut secret = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
        let (k, c, sk) = (
            secret.as_mut_ptr(),
            ciphertext.as_ptr(),
            secret_key.0.as_ptr(),
        );
        // SAFETY: the buffers have the sizes the C code expects
        // (BYTES, CIPHERTEXTBYTES, SECRETKEYBYTES)
        unsafe {
            match self {
                Build::Portable => ffi::weft_ntru_portable_kem_sntrup1277_kem_dec(k, c, sk),
                #[cfg(target_arch = "x86_64")]
                Build::Avx2 => ffi::weft_ntru_avx2_kem_sntrup1277_kem_dec(k, c, sk),
            }
        }
        Ok(secret)
    }
}

/// A public key or ciphertext of the wrong length.
#[derive(Debug, PartialEq, Eq)]
pub struct Invalid;

/// An sntrup1277 secret key (which also holds the public key and the
/// implicit-rejection value).
pub struct SecretKey(Zeroizing<Vec<u8>>);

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

    fn builds() -> Vec<Build> {
        let mut builds = vec![Build::Portable];
        #[cfg(target_arch = "x86_64")]
        if Build::best() == Build::Avx2 {
            builds.push(Build::Avx2);
        }
        builds
    }

    /// Run `f` with the C code's randomness from the NIST DRBG seeded with
    /// `seed`.
    fn with_drbg<T>(seed: &[u8; 48], f: impl FnOnce() -> T) -> T {
        set_test_rng(Some(NistDrbg::new(seed)));
        let result = f();
        set_test_rng(None);
        result
    }

    #[test]
    fn roundtrip() {
        for build in builds() {
            let (secret, public) = build.generate();
            let (ciphertext, shared) = build.encapsulate(&public).unwrap();
            assert_eq!(build.decapsulate(&secret, &ciphertext).unwrap(), shared);
        }
    }

    /// Both builds compute the same, also on arbitrary inputs: random byte
    /// strings as public keys and ciphertexts.
    #[test]
    fn builds_agree() {
        let builds = builds();
        for i in 0..20u8 {
            let seed = [i; 48];
            let mut junk = vec![0u8; PUBLIC_KEY_LEN];
            aws_lc_rs::rand::fill(&mut junk).unwrap();
            let results: Vec<_> = builds
                .iter()
                .map(|build| {
                    with_drbg(&seed, || {
                        let (secret, public) = build.generate();
                        let (ciphertext, shared) = build.encapsulate(&public).unwrap();
                        let (junk_ciphertext, junk_shared) = build.encapsulate(&junk).unwrap();
                        let rejected = build.decapsulate(&secret, &junk[..CIPHERTEXT_LEN]).unwrap();
                        (
                            public,
                            ciphertext,
                            *shared,
                            junk_ciphertext,
                            *junk_shared,
                            *rejected,
                        )
                    })
                })
                .collect();
            assert!(results.iter().all(|r| *r == results[0]));
        }
    }

    /// Run under valgrind: `scripts/sntrup-constant-time.sh`. Key
    /// generation, encapsulation and decapsulation with secret randomness
    /// and a secret key; only their outputs that are public anyway are
    /// declassified before they're used.
    #[cfg(weft_valgrind)]
    #[test]
    fn constant_time() {
        use super::valgrind::public;
        for build in builds() {
            let (secret, mut public_key) = build.generate();
            public(&mut public_key);
            let (mut ciphertext, mut shared) = build.encapsulate(&public_key).unwrap();
            public(&mut ciphertext);
            let mut decapsulated = build.decapsulate(&secret, &ciphertext).unwrap();
            // also a ciphertext that decapsulation rejects
            ciphertext[0] ^= 1;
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
        let rejected = decapsulate(&secret, &ciphertext).unwrap();
        assert_ne!(rejected, shared);
        assert_eq!(decapsulate(&secret, &ciphertext).unwrap(), rejected);
    }

    #[test]
    fn rejects_bad_lengths() {
        let (secret, public) = generate();
        let (ciphertext, _) = encapsulate(&public).unwrap();
        assert_eq!(encapsulate(&public[1..]).err(), Some(Invalid));
        assert_eq!(decapsulate(&secret, &ciphertext[1..]).err(), Some(Invalid));
    }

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

    /// The NIST known-answer vectors. Entry 0 is checked against PQClean's
    /// published `nistkat-sha256` for sntrup1277 (the SHA-256 of the entry as
    /// its `nistkat` test prints it), entry 1 by the SHA-256 of its values.
    /// All 100 entries were also compared with PQClean's independent
    /// implementation (SUPERCOP 20210604): identical in both builds.
    #[test]
    fn known_answers() {
        let up = |b: &[u8]| hex(b).to_uppercase();
        for build in builds() {
            let mut seeds = NistDrbg::new(&std::array::from_fn(|i| i as u8));
            let mut seed = [0u8; 48];
            seeds.randombytes(&mut seed);
            let run = |seed: &[u8; 48]| {
                with_drbg(seed, || {
                    let (secret, public) = build.generate();
                    let (ciphertext, shared) = build.encapsulate(&public).unwrap();
                    assert_eq!(build.decapsulate(&secret, &ciphertext).unwrap(), shared);
                    (secret, public, ciphertext, shared)
                })
            };
            let (secret, public, ciphertext, shared) = run(&seed);
            let entry = format!(
                "count = 0\nseed = {}\npk = {}\nsk = {}\nct = {}\nss = {}\n",
                up(&seed),
                up(&public),
                up(&secret.0),
                up(&ciphertext),
                up(&shared[..])
            );
            assert_eq!(
                sha256(entry.as_bytes()),
                "d87346476ee6d70d6a8b27f811bf3cf20c1bd2b2d836f64c9c83348d5769865a",
                "{build:?}"
            );
            let seed: [u8; 48] = unhex(
                "D81C4D8D734FCBFBEADE3D3F8A039FAA2A2C9957E835AD55B22E75BF57BB556A\
                 C81ADDE6AEEB4A5A875C3BFCADFA958F",
            )
            .try_into()
            .unwrap();
            let (secret, public, ciphertext, shared) = run(&seed);
            assert_eq!(
                sha256(&public),
                "acae75359566cce088a43a60b6eb641ba694edd9d0f51b0fb39268cca031ec2e"
            );
            assert_eq!(
                sha256(&secret.0),
                "4008701b60baece0dc43d0e3877123eb917475224040e759e221ad13c44925e9"
            );
            assert_eq!(
                sha256(&ciphertext),
                "90144b7460e824069bc3c1a3a07e352b8f7332139e340c512bffd3d2470c2fb5"
            );
            assert_eq!(
                hex(&shared[..]),
                "41a52ad9784f495ec602f97299a655d5ce41d5eaa1a74e5203f90f9cced1e4a9"
            );
        }
    }
}

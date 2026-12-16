//! eFrodoKEM-976-SHAKE (ephemeral FrodoKEM), from the vendored C code of
//! liboqs in `vendor/frodokem` (see `vendor/README.md`). Like liboqs, the
//! C code picks its implementation at runtime: on x86-64 AVX2 or AVX-512
//! code where the CPU has it, otherwise the portable code. All give the
//! same results (they pass the same official known-answer tests).
//!
//! eFrodoKEM is only secure if a key pair decapsulates a single ciphertext,
//! so the API is minimal: generate a key pair, encapsulate to a public key,
//! decapsulate once (the secret key is consumed). FrodoKEM decodes any byte
//! string of the right length (every 16-bit value is a valid coefficient),
//! and decapsulation rejects implicitly, so only lengths are checked.

#![allow(unsafe_code)]

use std::ffi::c_int;

use zeroize::Zeroizing;

pub const PUBLIC_KEY_LEN: usize = 15632;
pub const CIPHERTEXT_LEN: usize = 15744;
pub const SHARED_SECRET_LEN: usize = 24;
const SECRET_KEY_LEN: usize = 31296;

mod ffi {
    unsafe extern "C" {
        pub fn weft_frodo_OQS_KEM_efrodokem_976_shake_keypair(pk: *mut u8, sk: *mut u8) -> i32;
        pub fn weft_frodo_OQS_KEM_efrodokem_976_shake_encaps(
            ct: *mut u8,
            ss: *mut u8,
            pk: *const u8,
        ) -> i32;
        pub fn weft_frodo_OQS_KEM_efrodokem_976_shake_decaps(
            ss: *mut u8,
            ct: *const u8,
            sk: *const u8,
        ) -> i32;
    }
}

/// The C code's source of randomness (`OQS_randombytes` in
/// `vendor/frodokem/weft/glue.c`). liboqs's interface can't report
/// failure, so Weft aborts instead, like liboqs.
#[unsafe(no_mangle)]
extern "C" fn weft_frodo_randombytes(out: *mut u8, len: usize) {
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
    crate::controlplane::valgrind::secret(buf);
}

/// What the C code may use (`OQS_CPU_has_extension` in
/// `vendor/frodokem/weft/glue.c`): 0 only portable code, 1 also AVX2, 2
/// also AVX-512. liboqs counts AVX-512 if the CPU has AVX-512F, BW and DQ;
/// its SHA-3 code also uses AVX-512VL, which Weft requires too. In tests,
/// `WEFT_FRODO_CPU` can lower it, to test the other code.
#[unsafe(no_mangle)]
extern "C" fn weft_frodo_cpu_level() -> c_int {
    static LEVEL: std::sync::OnceLock<c_int> = std::sync::OnceLock::new();
    *LEVEL.get_or_init(|| {
        #[cfg(test)]
        if let Some(cap) = std::env::var("WEFT_FRODO_CPU")
            .ok()
            .and_then(|v| v.parse().ok())
        {
            return cpu_level().min(cap);
        }
        cpu_level()
    })
}

fn cpu_level() -> c_int {
    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::is_x86_feature_detected as has;
        if has!("avx") && has!("avx2") {
            if has!("avx512f") && has!("avx512bw") && has!("avx512dq") && has!("avx512vl") {
                return 2;
            }
            return 1;
        }
    }
    0
}

/// A public key or ciphertext of the wrong length.
#[derive(Debug, PartialEq, Eq)]
pub struct Invalid;

/// An eFrodoKEM secret key (with a copy of the public key, as the C code
/// lays it out), wiped when dropped.
pub struct SecretKey(Zeroizing<Vec<u8>>);

/// Generate a key pair. Returns the secret key and the public key.
pub fn generate() -> (SecretKey, Vec<u8>) {
    let mut public = vec![0u8; PUBLIC_KEY_LEN];
    let mut secret = SecretKey(Zeroizing::new(vec![0u8; SECRET_KEY_LEN]));
    // SAFETY: the buffers have the sizes the C code expects
    // (CRYPTO_PUBLICKEYBYTES, CRYPTO_SECRETKEYBYTES)
    let result = unsafe {
        ffi::weft_frodo_OQS_KEM_efrodokem_976_shake_keypair(
            public.as_mut_ptr(),
            secret.0.as_mut_ptr(),
        )
    };
    assert_eq!(result, 0, "eFrodoKEM key generation failed");
    (secret, public)
}

/// Encapsulate to a public key. Returns the ciphertext and the shared
/// secret.
pub fn encapsulate(
    public_key: &[u8],
) -> Result<(Vec<u8>, Zeroizing<[u8; SHARED_SECRET_LEN]>), Invalid> {
    // (the size, by type, for the C code)
    let public_key: &[u8; PUBLIC_KEY_LEN] = public_key.try_into().map_err(|_| Invalid)?;
    let mut ciphertext = vec![0u8; CIPHERTEXT_LEN];
    let mut secret = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
    // SAFETY: the buffers have the sizes the C code expects
    // (CRYPTO_CIPHERTEXTBYTES, CRYPTO_BYTES, CRYPTO_PUBLICKEYBYTES)
    let result = unsafe {
        ffi::weft_frodo_OQS_KEM_efrodokem_976_shake_encaps(
            ciphertext.as_mut_ptr(),
            secret.as_mut_ptr(),
            public_key.as_ptr(),
        )
    };
    assert_eq!(result, 0, "eFrodoKEM encapsulation failed");
    Ok((ciphertext, secret))
}

/// Decapsulate a ciphertext, consuming the secret key: eFrodoKEM keys must
/// never see a second ciphertext. A modified ciphertext yields an
/// unrelated, pseudorandom secret (implicit rejection), not an error.
pub fn decapsulate(
    secret_key: SecretKey,
    ciphertext: &[u8],
) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>, Invalid> {
    decapsulate_with(&secret_key, ciphertext)
}

fn decapsulate_with(
    secret_key: &SecretKey,
    ciphertext: &[u8],
) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>, Invalid> {
    let ciphertext: &[u8; CIPHERTEXT_LEN] = ciphertext.try_into().map_err(|_| Invalid)?;
    let mut secret = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
    // SAFETY: the buffers have the sizes the C code expects
    // (CRYPTO_BYTES, CRYPTO_CIPHERTEXTBYTES, CRYPTO_SECRETKEYBYTES)
    let result = unsafe {
        ffi::weft_frodo_OQS_KEM_efrodokem_976_shake_decaps(
            secret.as_mut_ptr(),
            ciphertext.as_ptr(),
            secret_key.0.as_ptr(),
        )
    };
    // decapsulation rejects implicitly and never fails; unlike the
    // `frodo-kem` crate's, it doesn't hand out the decrypted message
    assert_eq!(result, 0, "eFrodoKEM decapsulation failed");
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controlplane::kat::{NistDrbg, hex, set_test_rng, sha256, unhex};

    /// seed, then the SHA-256 of pk, sk and ct, and ss
    type Kat = (
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
    );
    const KATS: [Kat; 2] = [
        (
            "061550234D158C5EC95595FE04EF7A25767F2E24CC2BC479D09D86DC9ABCFDE7\
             056A8C266F9EF97ED08541DBD2E1FFA1",
            "949ce76aae38decd41e232062362adb89246bacefe221f80325d454902631ce4",
            "3d5a3a150feed64a861f7e87d4ee83b135c8b1be439e1421c419bf86ac15dc50",
            "df8422bfdae4e313552254d4c291eb17f0c60d5c46013a26792145a4c46f4b0e",
            "a98165539a4aad979023d67b435d316f007c86eeafdb63c7",
        ),
        (
            "D81C4D8D734FCBFBEADE3D3F8A039FAA2A2C9957E835AD55B22E75BF57BB556A\
             C81ADDE6AEEB4A5A875C3BFCADFA958F",
            "5f473615b73d38b3201e7b5b12e3e08e7f27cf8b232878712ad7d02b9821e341",
            "50c0eb929b09242a728056773252bec206fe8f076ad37f08a5a17557921d8ea6",
            "8b53caf5f7bca82671ec7c04a6a751e8b51186fbae89739f89b9ae0d858cb656",
            "a096bd2b6a731d97b2fc51110c30d6328a13b577ec5510c5",
        ),
    ];
    /// What decapsulating the first entry's ciphertext with its first bit
    /// flipped gives (implicit rejection): SHAKE256(c || s, 24) with `s` the
    /// first 24 bytes of the secret key, computed with Python's hashlib.
    const REJECTED_0: &str = "f02034b4cd7122d23b8352cb8c25f266843d5d73824685cc";

    /// The first entries of the official vectors from the FrodoKEM team
    /// (`eFrodoKEM/KAT/PQCkemKAT_31296_shake.rsp` in
    /// github.com/microsoft/PQCrypto-LWEKE). The large values are compared
    /// by their SHA-256. The portable, AVX2 and AVX-512 code were also
    /// checked against all 100 entries. Runs with the best code this CPU
    /// has; `every_cpu_level` runs it with the others.
    #[test]
    fn known_answers() {
        for (i, (seed, pk, sk, ct, ss)) in KATS.into_iter().enumerate() {
            let seed: [u8; 48] = unhex(seed).try_into().unwrap();
            set_test_rng(Some(NistDrbg::new(&seed)));
            let (secret, public) = generate();
            let (mut ciphertext, shared) = encapsulate(&public).unwrap();
            set_test_rng(None);
            assert_eq!(sha256(&public), pk);
            assert_eq!(sha256(&secret.0), sk);
            assert_eq!(sha256(&ciphertext), ct);
            assert_eq!(hex(&shared[..]), ss);
            assert_eq!(
                hex(&decapsulate_with(&secret, &ciphertext).unwrap()[..]),
                ss
            );
            if i == 0 {
                ciphertext[0] ^= 1;
                let rejected = decapsulate(secret, &ciphertext).unwrap();
                assert_eq!(hex(&rejected[..]), REJECTED_0);
            }
        }
    }

    /// `known_answers` with each lower CPU level (`WEFT_FRODO_CPU`), in a
    /// process of its own: liboqs picks its SHA-3 code once per process.
    #[test]
    fn every_cpu_level() {
        if std::env::var_os("WEFT_FRODO_CPU").is_some() {
            return;
        }
        for level in 0..cpu_level() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "controlplane::frodo::tests::known_answers",
                    "--exact",
                    "--test-threads=1",
                ])
                .env("WEFT_FRODO_CPU", level.to_string())
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "level {level}: {stdout}{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn roundtrip() {
        for _ in 0..5 {
            let (secret, public) = generate();
            let (ciphertext, shared) = encapsulate(&public).unwrap();
            assert_eq!(decapsulate(secret, &ciphertext).unwrap(), shared);
        }
    }

    #[test]
    fn implicit_rejection() {
        let (secret, public) = generate();
        let (mut ciphertext, shared) = encapsulate(&public).unwrap();
        // in C1 and in C2
        for at in [100, CIPHERTEXT_LEN - 1] {
            ciphertext[at] ^= 1;
            let rejected = decapsulate_with(&secret, &ciphertext).unwrap();
            assert_ne!(rejected, shared);
            // deterministic
            assert_eq!(decapsulate_with(&secret, &ciphertext).unwrap(), rejected);
            ciphertext[at] ^= 1;
        }
    }

    #[test]
    fn rejects_bad_lengths() {
        let (secret, public) = generate();
        let (ciphertext, _) = encapsulate(&public).unwrap();
        assert_eq!(encapsulate(&public[1..]).err(), Some(Invalid));
        let mut longer = public.clone();
        longer.push(0);
        assert_eq!(encapsulate(&longer).err(), Some(Invalid));
        assert_eq!(
            decapsulate_with(&secret, &ciphertext[1..]).err(),
            Some(Invalid)
        );
        assert_eq!(decapsulate(secret, &[]).err(), Some(Invalid));
    }

    /// Concurrent use from several threads (liboqs's SHA-3 picks its code
    /// once, behind `pthread_once`).
    #[test]
    fn threads() {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                std::thread::spawn(|| {
                    for _ in 0..3 {
                        let (secret, public) = generate();
                        let (ciphertext, shared) = encapsulate(&public).unwrap();
                        assert_eq!(decapsulate(secret, &ciphertext).unwrap(), shared);
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
    }

    /// Every global symbol of the vendored C libraries has Weft's prefix
    /// (`vendor/frodokem/weft/namespace.h` and the others), so that none
    /// clashes with another copy of liboqs, XKCP, HQC or libntruprime.
    /// Needs `nm`; skipped without it. Not on Windows, where the libraries
    /// are named differently, and their objects also define the inline
    /// functions of Microsoft's C headers (`printf`, ...), which the linker
    /// merges.
    #[cfg(not(windows))]
    #[test]
    fn symbols_are_prefixed() {
        let dir = std::path::Path::new(env!("OUT_DIR"));
        let mut checked = 0;
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap();
            if !(name.starts_with("libweft_") && name.ends_with(".a")) {
                continue;
            }
            let Ok(output) = std::process::Command::new("nm")
                .args(["-g", "--defined-only"])
                .arg(&path)
                .output()
            else {
                eprintln!("no nm, not checking symbols");
                return;
            };
            assert!(output.status.success(), "nm {name}");
            for line in String::from_utf8(output.stdout).unwrap().lines() {
                if let [_, _, symbol] = line.split_whitespace().collect::<Vec<_>>()[..] {
                    // Mach-O puts an underscore in front of C names
                    let symbol = if cfg!(target_vendor = "apple") {
                        symbol.strip_prefix('_').unwrap_or(symbol)
                    } else {
                        symbol
                    };
                    // (AddressSanitizer's own, with WEFT_SANITIZE)
                    if symbol.contains("_asan_") {
                        continue;
                    }
                    assert!(symbol.starts_with("weft_"), "{name}: {symbol}");
                }
            }
            checked += 1;
        }
        assert!(checked >= 3, "found only {checked} libraries");
    }

    /// Run under valgrind: `scripts/constant-time.sh`, which runs it with
    /// each CPU level valgrind supports (`WEFT_FRODO_CPU`; valgrind has no
    /// AVX-512). Key generation, encapsulation and decapsulation with secret
    /// randomness and a secret key; only their outputs that are public
    /// anyway are declassified before they're used. liboqs's eFrodoKEM
    /// declassifies nothing itself.
    #[cfg(weft_valgrind)]
    #[test]
    fn constant_time() {
        use crate::controlplane::valgrind::public;
        let (secret, mut public_key) = generate();
        public(&mut public_key);
        let (mut ciphertext, mut shared) = encapsulate(&public_key).unwrap();
        public(&mut ciphertext);
        let mut decapsulated = decapsulate_with(&secret, &ciphertext).unwrap();
        // also a ciphertext that decapsulation rejects
        ciphertext[0] ^= 1;
        let mut rejected = decapsulate(secret, &ciphertext).unwrap();
        public(&mut shared[..]);
        public(&mut decapsulated[..]);
        public(&mut rejected[..]);
        assert_eq!(decapsulated, shared);
        assert_ne!(rejected, shared);
    }
}

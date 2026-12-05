//! KEM suites and the key schedule (see `docs/wire-format.md`,
//! "Algorithms" and "Key Schedule").
//!
//! A suite is an ordered list of component KEMs plus a hash. Public keys
//! and ciphertexts are the concatenations of the components', shared secrets
//! likewise. The same generic construction is used for every suite: the
//! shared secrets go into HKDF-Extract, the transcript into HKDF-Expand.

use std::convert::Infallible;

use aws_lc_rs::{
    agreement, digest, hkdf,
    kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768},
};
use zeroize::{Zeroize, Zeroizing};

use crate::controlplane::psk::PSK_LEN;

const MLKEM768_PUBLIC_KEY_LEN: usize = 1184;
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
const X25519_LEN: usize = 32;
const EFRODO976_PUBLIC_KEY_LEN: usize = 15632;
const EFRODO976_CIPHERTEXT_LEN: usize = 15744;
/// Uncompressed point: `0x04 || x || y`.
const P384_LEN: usize = 97;

const EFRODO976: frodo_kem::Algorithm = frodo_kem::Algorithm::EphemeralFrodoKem976Shake;

const SALT: &[u8] = b"weft v1";
const LABEL_I_TO_R: &[u8] = b"weft v1 initiator to responder";
const LABEL_R_TO_I: &[u8] = b"weft v1 responder to initiator";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    /// ML-KEM-768 and X25519, with SHA-256.
    MlKem768X25519,
    /// eFrodoKEM-976-SHAKE and P-384, with SHA-384.
    EFrodo976P384,
}

#[derive(Debug, PartialEq, Eq)]
pub enum KemError {
    /// Wrong length or otherwise invalid public key or ciphertext.
    Invalid,
    /// X25519 produced an all-zero result (a low-order point).
    LowOrderPoint,
}

impl Suite {
    /// All known suites.
    pub const ALL: [Suite; 2] = [Suite::MlKem768X25519, Suite::EFrodo976P384];

    /// The suite's name in the configuration and in logs.
    pub fn name(self) -> &'static str {
        match self {
            Suite::MlKem768X25519 => "mlkem768-x25519",
            Suite::EFrodo976P384 => "efrodo976-p384",
        }
    }

    pub fn from_name(name: &str) -> Option<Suite> {
        Suite::ALL.into_iter().find(|s| s.name() == name)
    }

    pub fn from_id(id: u16) -> Option<Suite> {
        match id {
            1 => Some(Suite::MlKem768X25519),
            2 => Some(Suite::EFrodo976P384),
            _ => None,
        }
    }

    pub fn id(self) -> u16 {
        match self {
            Suite::MlKem768X25519 => 1,
            Suite::EFrodo976P384 => 2,
        }
    }

    pub fn public_key_len(self) -> usize {
        match self {
            Suite::MlKem768X25519 => MLKEM768_PUBLIC_KEY_LEN + X25519_LEN,
            Suite::EFrodo976P384 => EFRODO976_PUBLIC_KEY_LEN + P384_LEN,
        }
    }

    pub fn ciphertext_len(self) -> usize {
        match self {
            Suite::MlKem768X25519 => MLKEM768_CIPHERTEXT_LEN + X25519_LEN,
            Suite::EFrodo976P384 => EFRODO976_CIPHERTEXT_LEN + P384_LEN,
        }
    }

    /// The suite's hash over a sequence of byte strings, used for
    /// transcripts: each part is prefixed with its length (8 bytes,
    /// little-endian), so that no two different sequences hash the same
    /// input, however their bytes are split.
    pub fn hash(self, parts: &[&[u8]]) -> Vec<u8> {
        let algorithm = match self {
            Suite::MlKem768X25519 => &digest::SHA256,
            Suite::EFrodo976P384 => &digest::SHA384,
        };
        let mut ctx = digest::Context::new(algorithm);
        for part in parts {
            ctx.update(&(part.len() as u64).to_le_bytes());
            ctx.update(part);
        }
        ctx.finish().as_ref().to_vec()
    }

    fn hkdf(self) -> hkdf::Algorithm {
        match self {
            Suite::MlKem768X25519 => hkdf::HKDF_SHA256,
            Suite::EFrodo976P384 => hkdf::HKDF_SHA384,
        }
    }

    /// Generate an ephemeral key pair (initiator). Returns the secret and
    /// the public key for message 1.
    pub fn generate(self) -> (EphemeralSecret, Vec<u8>) {
        match self {
            Suite::MlKem768X25519 => {
                let mlkem = DecapsulationKey::generate(&ML_KEM_768).expect("ML-KEM key generation");
                let x25519 = agreement::PrivateKey::generate(&agreement::X25519)
                    .expect("X25519 key generation");
                let mut public = mlkem
                    .encapsulation_key()
                    .and_then(|k| k.key_bytes())
                    .expect("ML-KEM public key")
                    .as_ref()
                    .to_vec();
                public.extend_from_slice(
                    x25519
                        .compute_public_key()
                        .expect("X25519 public key")
                        .as_ref(),
                );
                (
                    EphemeralSecret {
                        suite: self,
                        inner: Inner::MlKem768X25519 { mlkem, x25519 },
                    },
                    public,
                )
            }
            Suite::EFrodo976P384 => {
                let (frodo_public, frodo) = EFRODO976.generate_keypair(&mut SystemRng);
                let p384 = agreement::PrivateKey::generate(&agreement::ECDH_P384)
                    .expect("P-384 key generation");
                let mut public = frodo_public.value().to_vec();
                public.extend_from_slice(
                    p384.compute_public_key()
                        .expect("P-384 public key")
                        .as_ref(),
                );
                (
                    EphemeralSecret {
                        suite: self,
                        inner: Inner::EFrodo976P384 {
                            frodo: FrodoSecret(frodo),
                            p384,
                        },
                    },
                    public,
                )
            }
        }
    }

    /// Encapsulate to an ephemeral public key (responder). Returns the
    /// ciphertext for message 2 and the shared secrets.
    pub fn encapsulate(self, public_key: &[u8]) -> Result<(Vec<u8>, SharedSecrets), KemError> {
        if public_key.len() != self.public_key_len() {
            return Err(KemError::Invalid);
        }
        match self {
            Suite::MlKem768X25519 => {
                let (mlkem_key, x25519_key) = public_key.split_at(MLKEM768_PUBLIC_KEY_LEN);
                let mlkem =
                    EncapsulationKey::new(&ML_KEM_768, mlkem_key).map_err(|_| KemError::Invalid)?;
                let (mlkem_ct, mlkem_ss) = mlkem.encapsulate().map_err(|_| KemError::Invalid)?;
                let ours = agreement::PrivateKey::generate(&agreement::X25519)
                    .expect("X25519 key generation");
                let x25519_ss = x25519(&ours, x25519_key)?;
                let mut ciphertext = mlkem_ct.as_ref().to_vec();
                ciphertext.extend_from_slice(
                    ours.compute_public_key()
                        .expect("X25519 public key")
                        .as_ref(),
                );
                let secrets = concat_secrets(&[mlkem_ss.as_ref(), &x25519_ss[..]]);
                Ok((
                    ciphertext,
                    SharedSecrets {
                        suite: self,
                        secrets,
                    },
                ))
            }
            Suite::EFrodo976P384 => {
                let (frodo_key, p384_key) = public_key.split_at(EFRODO976_PUBLIC_KEY_LEN);
                let frodo = EFRODO976
                    .encryption_key_from_bytes(frodo_key)
                    .map_err(|_| KemError::Invalid)?;
                let (frodo_ct, frodo_ss) = EFRODO976
                    .encapsulate_with_rng(&frodo, &mut SystemRng)
                    .map_err(|_| KemError::Invalid)?;
                let ours = agreement::PrivateKey::generate(&agreement::ECDH_P384)
                    .expect("P-384 key generation");
                let p384_ss = p384(&ours, p384_key)?;
                let mut ciphertext = frodo_ct.value().to_vec();
                ciphertext.extend_from_slice(
                    ours.compute_public_key()
                        .expect("P-384 public key")
                        .as_ref(),
                );
                let frodo_ss = Zeroizing::new(frodo_ss);
                let secrets = concat_secrets(&[frodo_ss.value(), &p384_ss[..]]);
                Ok((
                    ciphertext,
                    SharedSecrets {
                        suite: self,
                        secrets,
                    },
                ))
            }
        }
    }
}

/// Concatenate shared secrets into a single allocation of the right size:
/// growing a `Vec` would reallocate and leave a copy of the first secrets in
/// freed memory, which `Zeroizing` can't reach.
fn concat_secrets(parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let len = parts.iter().map(|p| p.len()).sum();
    let mut secrets = Zeroizing::new(Vec::with_capacity(len));
    for part in parts {
        secrets.extend_from_slice(part);
    }
    debug_assert_eq!(secrets.capacity(), len, "reallocated");
    secrets
}

/// X25519 with the all-zero check.
fn x25519(ours: &agreement::PrivateKey, theirs: &[u8]) -> Result<Zeroizing<[u8; 32]>, KemError> {
    let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, theirs);
    let secret = agreement::agree(ours, peer, KemError::LowOrderPoint, |ss| {
        Ok(Zeroizing::new(
            <[u8; 32]>::try_from(ss).map_err(|_| KemError::Invalid)?,
        ))
    })?;
    if secret.iter().all(|&b| b == 0) {
        return Err(KemError::LowOrderPoint);
    }
    Ok(secret)
}

/// ECDH on P-384. Points must be uncompressed and on the curve; the shared
/// secret is the x-coordinate. P-384 has no small subgroups, so a valid
/// point can't force a known result.
fn p384(ours: &agreement::PrivateKey, theirs: &[u8]) -> Result<Zeroizing<[u8; 48]>, KemError> {
    if theirs.len() != P384_LEN || theirs[0] != 0x04 {
        return Err(KemError::Invalid);
    }
    let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P384, theirs);
    agreement::agree(ours, peer, KemError::Invalid, |ss| {
        Ok(Zeroizing::new(
            <[u8; 48]>::try_from(ss).map_err(|_| KemError::Invalid)?,
        ))
    })
}

/// Randomness for `frodo-kem`, from aws-lc's system RNG.
struct SystemRng;

impl rand_core::TryRng for SystemRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        aws_lc_rs::rand::fill(dst).expect("system RNG");
        Ok(())
    }
}

impl rand_core::TryCryptoRng for SystemRng {}

/// An eFrodoKEM secret key. `frodo-kem` only marks its keys as
/// `ZeroizeOnDrop` without implementing `Drop`, so we zeroize them ourselves.
struct FrodoSecret(frodo_kem::DecryptionKey);

impl Drop for FrodoSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The initiator's ephemeral secret. Used for exactly one decapsulation:
/// eFrodoKEM is only secure if a key pair never sees a second ciphertext.
pub struct EphemeralSecret {
    suite: Suite,
    inner: Inner,
}

enum Inner {
    MlKem768X25519 {
        mlkem: DecapsulationKey<aws_lc_rs::kem::AlgorithmId>,
        x25519: agreement::PrivateKey,
    },
    EFrodo976P384 {
        frodo: FrodoSecret,
        p384: agreement::PrivateKey,
    },
}

impl EphemeralSecret {
    /// Decapsulate the responder's ciphertext. Only call this once the
    /// responder's signature over the ciphertext was verified.
    pub fn decapsulate(self, ciphertext: &[u8]) -> Result<SharedSecrets, KemError> {
        if ciphertext.len() != self.suite.ciphertext_len() {
            return Err(KemError::Invalid);
        }
        let secrets = match self.inner {
            Inner::MlKem768X25519 {
                mlkem,
                x25519: ours,
            } => {
                let (mlkem_ct, x25519_ct) = ciphertext.split_at(MLKEM768_CIPHERTEXT_LEN);
                let mlkem_ss = mlkem
                    .decapsulate(Ciphertext::from(mlkem_ct))
                    .map_err(|_| KemError::Invalid)?;
                let x25519_ss = x25519(&ours, x25519_ct)?;
                concat_secrets(&[mlkem_ss.as_ref(), &x25519_ss[..]])
            }
            Inner::EFrodo976P384 { frodo, p384: ours } => {
                let (frodo_ct, p384_ct) = ciphertext.split_at(EFRODO976_CIPHERTEXT_LEN);
                let frodo_ct = EFRODO976
                    .ciphertext_from_bytes(frodo_ct)
                    .map_err(|_| KemError::Invalid)?;
                let (frodo_ss, message) = EFRODO976
                    .decapsulate(&frodo.0, &frodo_ct)
                    .map_err(|_| KemError::Invalid)?;
                // the decrypted message is as secret as the shared secret
                drop(Zeroizing::new(message));
                let frodo_ss = Zeroizing::new(frodo_ss);
                let p384_ss = p384(&ours, p384_ct)?;
                concat_secrets(&[frodo_ss.value(), &p384_ss[..]])
            }
        };
        Ok(SharedSecrets {
            suite: self.suite,
            secrets,
        })
    }
}

/// The components' shared secrets, concatenated in the suite's order.
pub struct SharedSecrets {
    suite: Suite,
    secrets: Zeroizing<Vec<u8>>,
}

/// The two data keys of a tunnel.
pub struct DataKeys {
    pub initiator_to_responder: Zeroizing<[u8; 32]>,
    pub responder_to_initiator: Zeroizing<[u8; 32]>,
}

impl SharedSecrets {
    /// Derive the data keys, given the PSK if the handshake used one and the
    /// hash of the full transcript (`H(msg1, msg2)`). Consumes the secrets.
    pub fn derive(self, psk: Option<&[u8; PSK_LEN]>, transcript_hash: &[u8]) -> DataKeys {
        // salt = "weft v1" [|| psk], in a buffer that is wiped
        let mut salt = Zeroizing::new([0u8; SALT.len() + PSK_LEN]);
        salt[..SALT.len()].copy_from_slice(SALT);
        let salt_len = match psk {
            Some(psk) => {
                salt[SALT.len()..].copy_from_slice(psk);
                salt.len()
            }
            None => SALT.len(),
        };
        let prk = hkdf::Salt::new(self.suite.hkdf(), &salt[..salt_len]).extract(&self.secrets);
        let expand = |label: &[u8]| {
            let mut key = Zeroizing::new([0u8; 32]);
            prk.expand(&[label, transcript_hash], KeyLen32)
                .and_then(|okm| okm.fill(key.as_mut()))
                .expect("HKDF output length is valid");
            key
        };
        DataKeys {
            initiator_to_responder: expand(LABEL_I_TO_R),
            responder_to_initiator: expand(LABEL_R_TO_I),
        }
    }
}

struct KeyLen32;

impl hkdf::KeyType for KeyLen32 {
    fn len(&self) -> usize {
        32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUITES: [Suite; 2] = Suite::ALL;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn ids() {
        for suite in SUITES {
            assert_eq!(Suite::from_id(suite.id()), Some(suite));
        }
        assert_eq!(Suite::MlKem768X25519.id(), 1);
        assert_eq!(Suite::EFrodo976P384.id(), 2);
        assert_eq!(Suite::from_id(0), None);
        assert_eq!(Suite::from_id(3), None);
    }

    #[test]
    fn names() {
        for suite in SUITES {
            assert_eq!(Suite::from_name(suite.name()), Some(suite));
        }
        assert_eq!(Suite::MlKem768X25519.name(), "mlkem768-x25519");
        assert_eq!(Suite::EFrodo976P384.name(), "efrodo976-p384");
        assert_eq!(Suite::from_name("1"), None);
    }

    #[test]
    fn hash_frames_its_parts() {
        for suite in [Suite::MlKem768X25519, Suite::EFrodo976P384] {
            let h = |parts: &[&[u8]]| suite.hash(parts);
            assert_ne!(h(&[b"ab", b"c"]), h(&[b"a", b"bc"]));
            assert_ne!(h(&[b"abc"]), h(&[b"abc", b""]));
            assert_ne!(h(&[b""]), h(&[]));
            // the documented encoding
            let algorithm = match suite {
                Suite::MlKem768X25519 => &digest::SHA256,
                Suite::EFrodo976P384 => &digest::SHA384,
            };
            let framed = [
                &[2, 0, 0, 0, 0, 0, 0, 0][..],
                b"ab",
                &[1, 0, 0, 0, 0, 0, 0, 0],
                b"c",
            ]
            .concat();
            assert_eq!(
                h(&[b"ab", b"c"]),
                digest::digest(algorithm, &framed).as_ref()
            );
        }
    }

    #[test]
    fn shared_secrets_are_one_allocation() {
        let secrets = concat_secrets(&[&[1; 32], &[2; 48]]);
        assert_eq!(secrets.len(), 80);
        assert_eq!(secrets.capacity(), 80);
    }

    #[test]
    fn lengths() {
        assert_eq!(Suite::MlKem768X25519.hash(&[b"x"]).len(), 32);
        assert_eq!(Suite::EFrodo976P384.hash(&[b"x"]).len(), 48);
        // as documented in docs/wire-format.md
        assert_eq!(Suite::EFrodo976P384.public_key_len(), 15729);
        assert_eq!(Suite::EFrodo976P384.ciphertext_len(), 15841);
    }

    #[test]
    fn both_sides_derive_the_same_keys() {
        for suite in SUITES {
            let (secret, public) = suite.generate();
            assert_eq!(public.len(), suite.public_key_len());
            let (ciphertext, responder) = suite.encapsulate(&public).unwrap();
            assert_eq!(ciphertext.len(), suite.ciphertext_len());
            let initiator = secret.decapsulate(&ciphertext).unwrap();
            assert_eq!(&initiator.secrets[..], &responder.secrets[..]);
            let th = suite.hash(&[b"transcript"]);
            let (a, b) = (initiator.derive(None, &th), responder.derive(None, &th));
            assert_eq!(a.initiator_to_responder, b.initiator_to_responder);
            assert_eq!(a.responder_to_initiator, b.responder_to_initiator);
            // one key per direction
            assert_ne!(a.initiator_to_responder, a.responder_to_initiator);
        }
    }

    #[test]
    fn secret_lengths() {
        // eFrodoKEM-976: 24 bytes, P-384: 48 bytes
        let suite = Suite::EFrodo976P384;
        let (secret, public) = suite.generate();
        let (ciphertext, _) = suite.encapsulate(&public).unwrap();
        assert_eq!(secret.decapsulate(&ciphertext).unwrap().secrets.len(), 72);
    }

    /// Known answers, computed independently with Python's hmac/hashlib:
    /// guard the labels, salt, order and hash of the key schedule, without
    /// and with a PSK (32 bytes of 9).
    #[test]
    fn key_schedule_known_answer() {
        // (suite, length of each component's secret, keys)
        let cases = [
            (
                Suite::MlKem768X25519,
                [32, 32],
                None,
                "0480c535fe71ff9e0ce3bcc2948fdfece7c7840773b1d48001faa3134ef3e418",
                "bbf5be43297c5394e174e9c03aa8f10065ba33028024ad79c16fd86476841464",
            ),
            (
                Suite::MlKem768X25519,
                [32, 32],
                Some([9u8; PSK_LEN]),
                "e2ae0c69cd926dcbd9cdacd4a3bd9c7292cf19bab6f222038527edec0f3f34b7",
                "fbf9878530b2979f37d1e2d8ee2cb4d271ac71d981201dc900bf1bf5b6549bbd",
            ),
            (
                Suite::EFrodo976P384,
                [24, 48],
                None,
                "1574cb3cea5970da452688024f65f4f8ac0725ba2520df2478d5bbec12bb18d5",
                "fd27f48ddec41b7bcbc5028dedc208b78b37b2796e43c4ea94faeb940c1f75cb",
            ),
            (
                Suite::EFrodo976P384,
                [24, 48],
                Some([9u8; PSK_LEN]),
                "14ac901e4a3ce7f852cf4c43edfdb0f591e367d94bd0fd58dcba2dac63e981a1",
                "131ce330ed34f13ded837cd396cba73a858cb74a0fd6dd1220f043457c3ccb07",
            ),
        ];
        for (suite, [first, second], psk, i_to_r, r_to_i) in cases {
            let mut secrets = vec![1u8; first];
            secrets.extend(std::iter::repeat_n(2u8, second));
            // a transcript hash of the suite's length
            let th = vec![3u8; suite.hash(&[]).len()];
            let keys = SharedSecrets {
                suite,
                secrets: Zeroizing::new(secrets),
            }
            .derive(psk.as_ref(), &th);
            assert_eq!(hex(&keys.initiator_to_responder[..]), i_to_r);
            assert_eq!(hex(&keys.responder_to_initiator[..]), r_to_i);
        }
    }

    #[test]
    fn keys_depend_on_the_transcript() {
        for suite in SUITES {
            let (secret, public) = suite.generate();
            let (ciphertext, responder) = suite.encapsulate(&public).unwrap();
            let initiator = secret.decapsulate(&ciphertext).unwrap();
            let a = initiator.derive(None, &suite.hash(&[b"one transcript"]));
            let b = responder.derive(None, &suite.hash(&[b"another transcript"]));
            assert_ne!(a.initiator_to_responder, b.initiator_to_responder);
        }
    }

    #[test]
    fn modified_ciphertext_gives_different_secrets() {
        for suite in SUITES {
            let (secret, public) = suite.generate();
            let (mut ciphertext, responder) = suite.encapsulate(&public).unwrap();
            // both PQ KEMs reject implicitly: a modified ciphertext yields a
            // pseudorandom, different secret instead of an error
            ciphertext[0] ^= 1;
            let initiator = secret.decapsulate(&ciphertext).unwrap();
            assert_ne!(&initiator.secrets[..], &responder.secrets[..]);
        }
    }

    #[test]
    fn rejects_bad_lengths() {
        for suite in SUITES {
            let (secret, public) = suite.generate();
            assert_eq!(
                suite.encapsulate(&public[1..]).err(),
                Some(KemError::Invalid)
            );
            assert_eq!(secret.decapsulate(&[0; 10]).err(), Some(KemError::Invalid));
        }
    }

    #[test]
    fn rejects_low_order_x25519_points() {
        let suite = Suite::MlKem768X25519;
        let (secret, public) = suite.generate();
        let (ciphertext, _) = suite.encapsulate(&public).unwrap();
        // replace the X25519 share with the point of order 1 (u = 1) and
        // the all-zero encoding
        for point in [[0u8; 32], {
            let mut p = [0u8; 32];
            p[0] = 1;
            p
        }] {
            let mut bad = ciphertext.clone();
            bad[MLKEM768_CIPHERTEXT_LEN..].copy_from_slice(&point);
            let (secret, _) = suite.generate();
            assert_eq!(
                secret.decapsulate(&bad).err(),
                Some(KemError::LowOrderPoint)
            );
        }
        drop(secret);
        let mut bad_public = public.clone();
        bad_public[MLKEM768_PUBLIC_KEY_LEN..].fill(0);
        assert_eq!(
            suite.encapsulate(&bad_public).err(),
            Some(KemError::LowOrderPoint)
        );
    }

    #[test]
    fn rejects_invalid_p384_points() {
        let suite = Suite::EFrodo976P384;
        let (_, public) = suite.generate();
        let (ciphertext, _) = suite.encapsulate(&public).unwrap();
        let mut off_curve = ciphertext[EFRODO976_CIPHERTEXT_LEN..].to_vec();
        off_curve[96] ^= 1;
        // compressed prefix padded to the fixed length
        let mut compressed = ciphertext[EFRODO976_CIPHERTEXT_LEN..].to_vec();
        compressed[0] = 0x02;
        for point in [off_curve, compressed, vec![0; P384_LEN]] {
            let mut bad = ciphertext.clone();
            bad[EFRODO976_CIPHERTEXT_LEN..].copy_from_slice(&point);
            let (secret, _) = suite.generate();
            assert_eq!(secret.decapsulate(&bad).err(), Some(KemError::Invalid));
            let mut bad_public = public.clone();
            bad_public[EFRODO976_PUBLIC_KEY_LEN..].copy_from_slice(&point);
            assert_eq!(
                suite.encapsulate(&bad_public).err(),
                Some(KemError::Invalid)
            );
        }
    }

    /// The NIST AES-256 CTR DRBG used to generate the official known-answer
    /// test vectors (`rng.c` in the NIST PQC submission package).
    struct NistDrbg {
        key: [u8; 32],
        v: [u8; 16],
    }

    impl NistDrbg {
        fn new(seed: &[u8; 48]) -> NistDrbg {
            let mut drbg = NistDrbg {
                key: [0; 32],
                v: [0; 16],
            };
            drbg.update(Some(seed));
            drbg
        }

        fn block(&mut self) -> [u8; 16] {
            use aws_lc_rs::cipher::{AES_256, EncryptingKey, UnboundCipherKey};
            for byte in self.v.iter_mut().rev() {
                *byte = byte.wrapping_add(1);
                if *byte != 0 {
                    break;
                }
            }
            let key =
                EncryptingKey::ecb(UnboundCipherKey::new(&AES_256, &self.key).unwrap()).unwrap();
            let mut block = self.v;
            key.encrypt(&mut block).unwrap();
            block
        }

        fn update(&mut self, provided: Option<&[u8; 48]>) {
            let mut temp = [0u8; 48];
            for chunk in temp.chunks_mut(16) {
                chunk.copy_from_slice(&self.block());
            }
            if let Some(provided) = provided {
                temp.iter_mut().zip(provided).for_each(|(t, p)| *t ^= p);
            }
            self.key.copy_from_slice(&temp[..32]);
            self.v.copy_from_slice(&temp[32..]);
        }
    }

    impl rand_core::TryRng for NistDrbg {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            unimplemented!("the KEM only uses fill_bytes")
        }

        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            unimplemented!("the KEM only uses fill_bytes")
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            for chunk in dst.chunks_mut(16) {
                let block = self.block();
                chunk.copy_from_slice(&block[..chunk.len()]);
            }
            self.update(None);
            Ok(())
        }
    }

    impl rand_core::TryCryptoRng for NistDrbg {}

    fn sha256(bytes: &[u8]) -> String {
        hex(digest::digest(&digest::SHA256, bytes).as_ref())
    }

    /// Entry `count = 0` of the official eFrodoKEM-976-SHAKE vectors from the
    /// FrodoKEM team, `eFrodoKEM/KAT/PQCkemKAT_31296_shake.rsp` in
    /// github.com/microsoft/PQCrypto-LWEKE. The large values are compared by
    /// their SHA-256.
    #[test]
    fn efrodo976_known_answer() {
        let seed: [u8; 48] = (0..48)
            .map(|i| {
                u8::from_str_radix(
                    &"061550234D158C5EC95595FE04EF7A25767F2E24CC2BC479D09D86DC9ABCFDE7056A8C266F9EF97ED08541DBD2E1FFA1"[2 * i..2 * i + 2],
                    16,
                )
                .unwrap()
            })
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let mut rng = NistDrbg::new(&seed);
        let (pk, sk) = EFRODO976.generate_keypair(&mut rng);
        let (ct, ss) = EFRODO976.encapsulate_with_rng(&pk, &mut rng).unwrap();
        assert_eq!(
            sha256(pk.value()),
            "949ce76aae38decd41e232062362adb89246bacefe221f80325d454902631ce4"
        );
        assert_eq!(
            sha256(sk.value()),
            "3d5a3a150feed64a861f7e87d4ee83b135c8b1be439e1421c419bf86ac15dc50"
        );
        assert_eq!(
            sha256(ct.value()),
            "df8422bfdae4e313552254d4c291eb17f0c60d5c46013a26792145a4c46f4b0e"
        );
        assert_eq!(
            hex(ss.value()),
            "a98165539a4aad979023d67b435d316f007c86eeafdb63c7"
        );
        let (decapsulated, _) = EFRODO976.decapsulate(&sk, &ct).unwrap();
        assert_eq!(decapsulated.value(), ss.value());
        assert_eq!(pk.value().len(), EFRODO976_PUBLIC_KEY_LEN);
        assert_eq!(ct.value().len(), EFRODO976_CIPHERTEXT_LEN);
    }
}

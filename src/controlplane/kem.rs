//! KEM suites and the key schedule (see `docs/wire-format.md`,
//! "Algorithms" and "Key Schedule").
//!
//! A suite is an ordered list of component KEMs plus a hash. Public keys
//! and ciphertexts are the concatenations of the components', shared secrets
//! likewise. The same generic construction is used for every suite, in one
//! of three key schedules: suites 1 to 5 put the concatenated shared secrets
//! into HKDF-Extract; suites 6 to 9 (the "v2" suites) XOR one HMAC per
//! component, keyed by its shared secret, over the transcript hash; suites
//! 10 to 13 (the "v3" suites) do the same over the messages themselves.
//! All derive the data keys with HKDF-Expand, suites 1 to 9 over the
//! transcript hash, suites 10 to 13 from the labels alone.
//!
//! What the handshake's signatures and HMACs cover is the suite's
//! `transcript`: the hash of the messages for suites 1 to 9, the messages
//! themselves (length-prefixed) for suites 10 to 13, so that those rely on
//! no property of the hash function but HMAC's.

use aws_lc_rs::{
    agreement, digest, hkdf, hmac,
    kem::{AlgorithmId, Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768, ML_KEM_1024},
};
use zeroize::Zeroizing;

use crate::controlplane::{frodo, hqc, psk::PSK_LEN, sntrup};

const MLKEM768_PUBLIC_KEY_LEN: usize = 1184;
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
const MLKEM1024_PUBLIC_KEY_LEN: usize = 1568;
const MLKEM1024_CIPHERTEXT_LEN: usize = 1568;
const X25519_LEN: usize = 32;
/// Uncompressed point: `0x04 || x || y`.
const P384_LEN: usize = 97;

const SALT: &[u8] = b"weft v1";
/// The tag of the PSK's term in the XOR key schedule; component `i` (from
/// 1) uses `i`.
const PSK_TAG: u8 = 0xff;
/// The longest hash output of any suite (SHA-384).
const MAX_HASH_LEN: usize = 48;
const LABEL_I_TO_R: &[u8] = b"weft v1 initiator to responder";
const LABEL_R_TO_I: &[u8] = b"weft v1 responder to initiator";
const LABEL_I_TO_R_V3: &[u8] = b"weft v3 initiator to responder";
const LABEL_R_TO_I_V3: &[u8] = b"weft v3 responder to initiator";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    /// ML-KEM-768 and X25519, with SHA-256.
    MlKem768X25519,
    /// eFrodoKEM-976-SHAKE and P-384, with SHA-384.
    EFrodo976P384,
    /// ML-KEM-1024 and P-384, with SHA-384. The default.
    MlKem1024P384,
    /// eFrodoKEM-976-SHAKE, HQC-192 and P-384, with SHA-384.
    EFrodo976Hqc192P384,
    /// sntrup1277, HQC-192 and P-384, with SHA-384.
    Sntrup1277Hqc192P384,
    /// Suite 2 with the XOR key schedule.
    EFrodo976P384V2,
    /// Suite 3 with the XOR key schedule.
    MlKem1024P384V2,
    /// Suite 4 with the XOR key schedule.
    EFrodo976Hqc192P384V2,
    /// Suite 5 with the XOR key schedule.
    Sntrup1277Hqc192P384V2,
    /// Suite 6 over the messages instead of their hash.
    EFrodo976P384V3,
    /// Suite 7 over the messages instead of their hash.
    MlKem1024P384V3,
    /// Suite 8 over the messages instead of their hash.
    EFrodo976Hqc192P384V3,
    /// Suite 9 over the messages instead of their hash.
    Sntrup1277Hqc192P384V3,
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
    pub const ALL: [Suite; 13] = [
        Suite::MlKem768X25519,
        Suite::EFrodo976P384,
        Suite::MlKem1024P384,
        Suite::EFrodo976Hqc192P384,
        Suite::Sntrup1277Hqc192P384,
        Suite::EFrodo976P384V2,
        Suite::MlKem1024P384V2,
        Suite::EFrodo976Hqc192P384V2,
        Suite::Sntrup1277Hqc192P384V2,
        Suite::EFrodo976P384V3,
        Suite::MlKem1024P384V3,
        Suite::EFrodo976Hqc192P384V3,
        Suite::Sntrup1277Hqc192P384V3,
    ];

    /// The suite's name in the configuration and in logs.
    pub fn name(self) -> &'static str {
        match self {
            Suite::MlKem768X25519 => "mlkem768-x25519",
            Suite::EFrodo976P384 => "efrodo976-p384",
            Suite::MlKem1024P384 => "mlkem1024-p384",
            Suite::EFrodo976Hqc192P384 => "efrodo976-hqc192-p384",
            Suite::Sntrup1277Hqc192P384 => "sntrup1277-hqc192-p384",
            Suite::EFrodo976P384V2 => "efrodo976-p384-v2",
            Suite::MlKem1024P384V2 => "mlkem1024-p384-v2",
            Suite::EFrodo976Hqc192P384V2 => "efrodo976-hqc192-p384-v2",
            Suite::Sntrup1277Hqc192P384V2 => "sntrup1277-hqc192-p384-v2",
            Suite::EFrodo976P384V3 => "efrodo976-p384-v3",
            Suite::MlKem1024P384V3 => "mlkem1024-p384-v3",
            Suite::EFrodo976Hqc192P384V3 => "efrodo976-hqc192-p384-v3",
            Suite::Sntrup1277Hqc192P384V3 => "sntrup1277-hqc192-p384-v3",
        }
    }

    pub fn from_name(name: &str) -> Option<Suite> {
        Suite::ALL.into_iter().find(|s| s.name() == name)
    }

    pub fn from_id(id: u16) -> Option<Suite> {
        Suite::ALL.into_iter().find(|s| s.id() == id)
    }

    pub fn id(self) -> u16 {
        match self {
            Suite::MlKem768X25519 => 1,
            Suite::EFrodo976P384 => 2,
            Suite::MlKem1024P384 => 3,
            Suite::EFrodo976Hqc192P384 => 4,
            Suite::Sntrup1277Hqc192P384 => 5,
            Suite::EFrodo976P384V2 => 6,
            Suite::MlKem1024P384V2 => 7,
            Suite::EFrodo976Hqc192P384V2 => 8,
            Suite::Sntrup1277Hqc192P384V2 => 9,
            Suite::EFrodo976P384V3 => 10,
            Suite::MlKem1024P384V3 => 11,
            Suite::EFrodo976Hqc192P384V3 => 12,
            Suite::Sntrup1277Hqc192P384V3 => 13,
        }
    }

    /// The suite with the same components and hash, and the original key
    /// schedule: a v2 or v3 suite differs from it only in the key schedule
    /// (and a v3 suite also in its transcript).
    fn base(self) -> Suite {
        match self {
            Suite::EFrodo976P384V2 | Suite::EFrodo976P384V3 => Suite::EFrodo976P384,
            Suite::MlKem1024P384V2 | Suite::MlKem1024P384V3 => Suite::MlKem1024P384,
            Suite::EFrodo976Hqc192P384V2 | Suite::EFrodo976Hqc192P384V3 => {
                Suite::EFrodo976Hqc192P384
            }
            Suite::Sntrup1277Hqc192P384V2 | Suite::Sntrup1277Hqc192P384V3 => {
                Suite::Sntrup1277Hqc192P384
            }
            other => other,
        }
    }

    /// Whether the suite uses the XOR key schedule.
    fn xor_schedule(self) -> bool {
        self.base() != self
    }

    /// Whether the suite's transcript is the messages themselves rather
    /// than their hash (the v3 suites).
    pub fn direct_transcript(self) -> bool {
        matches!(
            self,
            Suite::EFrodo976P384V3
                | Suite::MlKem1024P384V3
                | Suite::EFrodo976Hqc192P384V3
                | Suite::Sntrup1277Hqc192P384V3
        )
    }

    /// The component KEMs, in the order of their keys, ciphertexts and
    /// shared secrets.
    fn components(self) -> &'static [Component] {
        match self.base() {
            Suite::MlKem768X25519 => &[Component::MlKem768, Component::X25519],
            Suite::EFrodo976P384 => &[Component::EFrodo976, Component::P384],
            Suite::MlKem1024P384 => &[Component::MlKem1024, Component::P384],
            Suite::EFrodo976Hqc192P384 => {
                &[Component::EFrodo976, Component::Hqc192, Component::P384]
            }
            Suite::Sntrup1277Hqc192P384 => {
                &[Component::Sntrup1277, Component::Hqc192, Component::P384]
            }
            _ => unreachable!("not a base suite"),
        }
    }

    pub fn public_key_len(self) -> usize {
        self.components().iter().map(|c| c.public_key_len()).sum()
    }

    pub fn ciphertext_len(self) -> usize {
        self.components().iter().map(|c| c.ciphertext_len()).sum()
    }

    /// An empty buffer for the shared secrets, allocated once with the right
    /// size: growing a `Vec` would reallocate and leave a copy of the first
    /// secrets in freed memory, which `Zeroizing` can't reach.
    fn secrets_buffer(self) -> Zeroizing<Vec<u8>> {
        let len = self.components().iter().map(|c| c.secret_len()).sum();
        Zeroizing::new(Vec::with_capacity(len))
    }

    fn digest(self) -> &'static digest::Algorithm {
        match self.base() {
            Suite::MlKem768X25519 => &digest::SHA256,
            _ => &digest::SHA384,
        }
    }

    /// The suite's hash over a sequence of byte strings, used for
    /// transcripts: each part is prefixed with its length (8 bytes,
    /// little-endian), so that no two different sequences hash the same
    /// input, however their bytes are split.
    pub fn hash(self, parts: &[&[u8]]) -> Vec<u8> {
        let mut ctx = digest::Context::new(self.digest());
        for part in parts {
            ctx.update(&(part.len() as u64).to_le_bytes());
            ctx.update(part);
        }
        ctx.finish().as_ref().to_vec()
    }

    /// What the handshake's signatures and the key schedule cover for the
    /// messages `a` and `b`: `H(a, b)` (see `hash`) for suites 1 to 9, and
    /// for the v3 suites the input of that hash itself,
    /// `len(a) || a || len(b) || b`, which relies on no property of `H`.
    pub fn transcript(self, a: &[u8], b: &[u8]) -> Vec<u8> {
        if !self.direct_transcript() {
            return self.hash(&[a, b]);
        }
        let mut out = Vec::with_capacity(16 + a.len() + b.len());
        for part in [a, b] {
            out.extend_from_slice(&(part.len() as u64).to_le_bytes());
            out.extend_from_slice(part);
        }
        out
    }

    fn hkdf(self) -> hkdf::Algorithm {
        match self.base() {
            Suite::MlKem768X25519 => hkdf::HKDF_SHA256,
            _ => hkdf::HKDF_SHA384,
        }
    }

    fn hmac(self) -> hmac::Algorithm {
        match self.base() {
            Suite::MlKem768X25519 => hmac::HMAC_SHA256,
            _ => hmac::HMAC_SHA384,
        }
    }

    /// Generate an ephemeral key pair (initiator). Returns the secret and
    /// the public key for message 1.
    pub fn generate(self) -> (EphemeralSecret, Vec<u8>) {
        let mut public = Vec::with_capacity(self.public_key_len());
        let components = self
            .components()
            .iter()
            .map(|c| c.generate(&mut public))
            .collect();
        debug_assert_eq!(public.len(), self.public_key_len());
        (
            EphemeralSecret {
                suite: self,
                components,
            },
            public,
        )
    }

    /// Encapsulate to an ephemeral public key (responder). Returns the
    /// ciphertext for message 2 and the shared secrets.
    pub fn encapsulate(self, public_key: &[u8]) -> Result<(Vec<u8>, SharedSecrets), KemError> {
        if public_key.len() != self.public_key_len() {
            return Err(KemError::Invalid);
        }
        let mut ciphertext = Vec::with_capacity(self.ciphertext_len());
        let mut secrets = self.secrets_buffer();
        let mut rest = public_key;
        for component in self.components() {
            let (key, tail) = rest.split_at(component.public_key_len());
            rest = tail;
            component.encapsulate(key, &mut ciphertext, &mut secrets)?;
        }
        debug_assert_eq!(ciphertext.len(), self.ciphertext_len());
        debug_assert_eq!(secrets.len(), secrets.capacity(), "reallocated");
        Ok((
            ciphertext,
            SharedSecrets {
                suite: self,
                secrets,
            },
        ))
    }
}

/// A component KEM of a suite. Elliptic curves act as KEMs: the public key
/// is the initiator's ephemeral public value, the ciphertext the
/// responder's, the shared secret the Diffie-Hellman result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Component {
    MlKem768,
    MlKem1024,
    EFrodo976,
    Sntrup1277,
    /// HQC-3 of the HQC 5.1 specification.
    Hqc192,
    X25519,
    P384,
}

impl Component {
    fn public_key_len(self) -> usize {
        match self {
            Component::MlKem768 => MLKEM768_PUBLIC_KEY_LEN,
            Component::MlKem1024 => MLKEM1024_PUBLIC_KEY_LEN,
            Component::EFrodo976 => frodo::PUBLIC_KEY_LEN,
            Component::Sntrup1277 => sntrup::PUBLIC_KEY_LEN,
            Component::Hqc192 => hqc::PUBLIC_KEY_LEN,
            Component::X25519 => X25519_LEN,
            Component::P384 => P384_LEN,
        }
    }

    fn ciphertext_len(self) -> usize {
        match self {
            Component::MlKem768 => MLKEM768_CIPHERTEXT_LEN,
            Component::MlKem1024 => MLKEM1024_CIPHERTEXT_LEN,
            Component::EFrodo976 => frodo::CIPHERTEXT_LEN,
            Component::Sntrup1277 => sntrup::CIPHERTEXT_LEN,
            Component::Hqc192 => hqc::CIPHERTEXT_LEN,
            Component::X25519 => X25519_LEN,
            Component::P384 => P384_LEN,
        }
    }

    fn secret_len(self) -> usize {
        match self {
            Component::MlKem768 | Component::MlKem1024 | Component::X25519 => 32,
            Component::Sntrup1277 => sntrup::SHARED_SECRET_LEN,
            Component::Hqc192 => hqc::SHARED_SECRET_LEN,
            Component::EFrodo976 => 24,
            Component::P384 => 48,
        }
    }

    fn mlkem(self) -> &'static aws_lc_rs::kem::Algorithm<AlgorithmId> {
        match self {
            Component::MlKem768 => &ML_KEM_768,
            Component::MlKem1024 => &ML_KEM_1024,
            _ => unreachable!("not ML-KEM"),
        }
    }

    fn ecdh(self) -> &'static agreement::Algorithm {
        match self {
            Component::X25519 => &agreement::X25519,
            Component::P384 => &agreement::ECDH_P384,
            _ => unreachable!("not an elliptic curve"),
        }
    }

    /// Generate a key pair, appending the public key to `public`.
    fn generate(self, public: &mut Vec<u8>) -> ComponentSecret {
        match self {
            Component::MlKem768 | Component::MlKem1024 => {
                let key = DecapsulationKey::generate(self.mlkem()).expect("ML-KEM key generation");
                public.extend_from_slice(
                    key.encapsulation_key()
                        .and_then(|k| k.key_bytes())
                        .expect("ML-KEM public key")
                        .as_ref(),
                );
                ComponentSecret::MlKem(key)
            }
            Component::EFrodo976 => {
                let (secret, frodo_public) = frodo::generate();
                public.extend_from_slice(&frodo_public);
                ComponentSecret::EFrodo976(secret)
            }
            Component::Sntrup1277 => {
                let (secret, sntrup_public) = sntrup::generate();
                public.extend_from_slice(&sntrup_public);
                ComponentSecret::Sntrup1277(secret)
            }
            Component::Hqc192 => {
                let (secret, hqc_public) = hqc::generate();
                public.extend_from_slice(&hqc_public);
                ComponentSecret::Hqc192(secret)
            }
            Component::X25519 | Component::P384 => {
                let key =
                    agreement::PrivateKey::generate(self.ecdh()).expect("ECDH key generation");
                public
                    .extend_from_slice(key.compute_public_key().expect("ECDH public key").as_ref());
                ComponentSecret::Ecdh(self, key)
            }
        }
    }

    /// Encapsulate to `public_key` (already of the right length), appending
    /// the ciphertext to `ciphertext` and the shared secret to `secrets`.
    fn encapsulate(
        self,
        public_key: &[u8],
        ciphertext: &mut Vec<u8>,
        secrets: &mut Zeroizing<Vec<u8>>,
    ) -> Result<(), KemError> {
        match self {
            Component::MlKem768 | Component::MlKem1024 => {
                let key = EncapsulationKey::new(self.mlkem(), public_key)
                    .map_err(|_| KemError::Invalid)?;
                let (ct, ss) = key.encapsulate().map_err(|_| KemError::Invalid)?;
                ciphertext.extend_from_slice(ct.as_ref());
                secrets.extend_from_slice(ss.as_ref());
            }
            Component::EFrodo976 => {
                let (ct, ss) = frodo::encapsulate(public_key).map_err(|_| KemError::Invalid)?;
                ciphertext.extend_from_slice(&ct);
                secrets.extend_from_slice(&ss[..]);
            }
            Component::Sntrup1277 => {
                let (ct, ss) = sntrup::encapsulate(public_key).map_err(|_| KemError::Invalid)?;
                ciphertext.extend_from_slice(&ct);
                secrets.extend_from_slice(&ss[..]);
            }
            Component::Hqc192 => {
                let (ct, ss) = hqc::encapsulate(public_key).map_err(|_| KemError::Invalid)?;
                ciphertext.extend_from_slice(&ct);
                secrets.extend_from_slice(&ss[..]);
            }
            Component::X25519 | Component::P384 => {
                let ours =
                    agreement::PrivateKey::generate(self.ecdh()).expect("ECDH key generation");
                ecdh(self, &ours, public_key, secrets)?;
                ciphertext.extend_from_slice(
                    ours.compute_public_key().expect("ECDH public key").as_ref(),
                );
            }
        }
        Ok(())
    }
}

/// Diffie-Hellman with the checks of the curve, appending the shared secret
/// to `secrets`.
fn ecdh(
    curve: Component,
    ours: &agreement::PrivateKey,
    theirs: &[u8],
    secrets: &mut Zeroizing<Vec<u8>>,
) -> Result<(), KemError> {
    match curve {
        Component::X25519 => secrets.extend_from_slice(&x25519(ours, theirs)?[..]),
        Component::P384 => secrets.extend_from_slice(&p384(ours, theirs)?[..]),
        _ => unreachable!("not an elliptic curve"),
    }
    Ok(())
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

/// The initiator's ephemeral secret. Used for exactly one decapsulation:
/// eFrodoKEM is only secure if a key pair never sees a second ciphertext.
pub struct EphemeralSecret {
    suite: Suite,
    /// One per component, in the suite's order.
    components: Vec<ComponentSecret>,
}

enum ComponentSecret {
    MlKem(DecapsulationKey<AlgorithmId>),
    EFrodo976(frodo::SecretKey),
    Sntrup1277(sntrup::SecretKey),
    Hqc192(hqc::SecretKey),
    Ecdh(Component, agreement::PrivateKey),
}

impl ComponentSecret {
    /// Decapsulate `ciphertext` (already of the right length), appending
    /// the shared secret to `secrets`.
    fn decapsulate(
        self,
        ciphertext: &[u8],
        secrets: &mut Zeroizing<Vec<u8>>,
    ) -> Result<(), KemError> {
        match self {
            ComponentSecret::MlKem(key) => {
                let ss = key
                    .decapsulate(Ciphertext::from(ciphertext))
                    .map_err(|_| KemError::Invalid)?;
                secrets.extend_from_slice(ss.as_ref());
            }
            ComponentSecret::EFrodo976(key) => {
                let ss = frodo::decapsulate(key, ciphertext).map_err(|_| KemError::Invalid)?;
                secrets.extend_from_slice(&ss[..]);
            }
            ComponentSecret::Sntrup1277(key) => {
                let ss = sntrup::decapsulate(&key, ciphertext).map_err(|_| KemError::Invalid)?;
                secrets.extend_from_slice(&ss[..]);
            }
            ComponentSecret::Hqc192(key) => {
                let ss = hqc::decapsulate(&key, ciphertext).map_err(|_| KemError::Invalid)?;
                secrets.extend_from_slice(&ss[..]);
            }
            ComponentSecret::Ecdh(curve, ours) => ecdh(curve, &ours, ciphertext, secrets)?,
        }
        Ok(())
    }
}

impl EphemeralSecret {
    /// Decapsulate the responder's ciphertext. Only call this once the
    /// responder's signature over the ciphertext was verified.
    pub fn decapsulate(self, ciphertext: &[u8]) -> Result<SharedSecrets, KemError> {
        if ciphertext.len() != self.suite.ciphertext_len() {
            return Err(KemError::Invalid);
        }
        let mut secrets = self.suite.secrets_buffer();
        let mut rest = ciphertext;
        for (component, secret) in self.suite.components().iter().zip(self.components) {
            let (ct, tail) = rest.split_at(component.ciphertext_len());
            rest = tail;
            secret.decapsulate(ct, &mut secrets)?;
        }
        debug_assert_eq!(secrets.len(), secrets.capacity(), "reallocated");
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
    /// suite's transcript of messages 1 and 2 (`Suite::transcript`: their
    /// hash, or for the v3 suites the messages themselves). Consumes the
    /// secrets.
    pub fn derive(self, psk: Option<&[u8; PSK_LEN]>, transcript: &[u8]) -> DataKeys {
        let prk = if self.suite.xor_schedule() {
            self.xor_prk(psk, transcript)
        } else {
            self.concat_prk(psk)
        };
        // the v3 suites' prk is bound to the messages already, and used for
        // nothing but these two expansions: the labels set the keys apart
        let (info, i_to_r, r_to_i): (&[u8], _, _) = if self.suite.direct_transcript() {
            (&[], LABEL_I_TO_R_V3, LABEL_R_TO_I_V3)
        } else {
            (transcript, LABEL_I_TO_R, LABEL_R_TO_I)
        };
        let expand = |label: &[u8]| {
            let mut key = Zeroizing::new([0u8; 32]);
            prk.expand(&[label, info], KeyLen32)
                .and_then(|okm| okm.fill(key.as_mut()))
                .expect("HKDF output length is valid");
            key
        };
        DataKeys {
            initiator_to_responder: expand(i_to_r),
            responder_to_initiator: expand(r_to_i),
        }
    }
}

impl SharedSecrets {
    /// The key schedule of suites 1 to 5:
    /// `HKDF-Extract(salt = "weft v1" [|| psk], ikm = ss_1 || ... || ss_n)`.
    fn concat_prk(&self, psk: Option<&[u8; PSK_LEN]>) -> hkdf::Prk {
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
        // HKDF-Extract is HMAC(salt, ikm) (RFC 5869), done here rather than
        // by `hkdf::Salt`, which keeps a copy of the salt, and so of the
        // PSK, that it never wipes (HMAC keys are wiped when dropped)
        let algorithm = self.suite.hmac();
        let len = algorithm.digest_algorithm().output_len();
        let mut prk = Zeroizing::new([0u8; MAX_HASH_LEN]);
        hmac::sign_to_buffer(
            &hmac::Key::new(algorithm, &salt[..salt_len]),
            &self.secrets,
            &mut prk[..len],
        )
        .expect("HMAC output buffer has the hash's length");
        hkdf::Prk::new_less_safe(self.suite.hkdf(), &prk[..len])
    }

    /// The XOR key schedule of the v2 and v3 suites, with `H` the suite's
    /// hash and `t` the suite's transcript (`th = H(msg1, msg2)` for the v2
    /// suites, `len(msg1) || msg1 || len(msg2) || msg2` for the v3 suites):
    ///
    /// ```text
    /// K = HMAC_H(ss_1, 1 || t) xor ... xor HMAC_H(ss_n, n || t)
    ///     [xor HMAC_H(psk, 0xff || t)]
    /// ```
    ///
    /// `K` (of the hash's length) is the pseudorandom key for HKDF-Expand,
    /// and used for nothing else. The keys stay secret if any one component
    /// or the PSK is secure, assuming only that HMAC is a PRF (pseudorandom
    /// keys) or PRF-ODH (Diffie-Hellman results); see
    /// `verification/cryptoverif`.
    fn xor_prk(&self, psk: Option<&[u8; PSK_LEN]>, transcript: &[u8]) -> hkdf::Prk {
        let algorithm = self.suite.hmac();
        let len = algorithm.digest_algorithm().output_len();
        debug_assert!(self.suite.direct_transcript() || transcript.len() == len);
        // tag || t, public
        let mut input = Vec::with_capacity(1 + transcript.len());
        input.push(0);
        input.extend_from_slice(transcript);
        let mut k = Zeroizing::new([0u8; MAX_HASH_LEN]);
        let mut term = Zeroizing::new([0u8; MAX_HASH_LEN]);
        let mut add = |key: &[u8], tag: u8| {
            input[0] = tag;
            hmac::sign_to_buffer(&hmac::Key::new(algorithm, key), &input, &mut term[..len])
                .expect("HMAC output buffer has the hash's length");
            for (k, t) in k[..len].iter_mut().zip(&term[..len]) {
                *k ^= t;
            }
        };
        let mut rest = &self.secrets[..];
        for (component, tag) in self.suite.components().iter().zip(1u8..) {
            let (secret, tail) = rest.split_at(component.secret_len());
            rest = tail;
            add(secret, tag);
        }
        debug_assert!(rest.is_empty());
        if let Some(psk) = psk {
            add(psk, PSK_TAG);
        }
        hkdf::Prk::new_less_safe(self.suite.hkdf(), &k[..len])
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
    use crate::controlplane::kat::hex;

    const SUITES: [Suite; 13] = Suite::ALL;

    #[test]
    fn ids() {
        for suite in SUITES {
            assert_eq!(Suite::from_id(suite.id()), Some(suite));
        }
        assert_eq!(Suite::MlKem768X25519.id(), 1);
        assert_eq!(Suite::EFrodo976P384.id(), 2);
        assert_eq!(Suite::MlKem1024P384.id(), 3);
        assert_eq!(Suite::EFrodo976Hqc192P384.id(), 4);
        assert_eq!(Suite::Sntrup1277Hqc192P384.id(), 5);
        assert_eq!(Suite::EFrodo976P384V2.id(), 6);
        assert_eq!(Suite::MlKem1024P384V2.id(), 7);
        assert_eq!(Suite::EFrodo976Hqc192P384V2.id(), 8);
        assert_eq!(Suite::Sntrup1277Hqc192P384V2.id(), 9);
        assert_eq!(Suite::EFrodo976P384V3.id(), 10);
        assert_eq!(Suite::MlKem1024P384V3.id(), 11);
        assert_eq!(Suite::EFrodo976Hqc192P384V3.id(), 12);
        assert_eq!(Suite::Sntrup1277Hqc192P384V3.id(), 13);
        assert_eq!(Suite::from_id(0), None);
        assert_eq!(Suite::from_id(14), None);
    }

    #[test]
    fn names() {
        for suite in SUITES {
            assert_eq!(Suite::from_name(suite.name()), Some(suite));
        }
        assert_eq!(Suite::MlKem768X25519.name(), "mlkem768-x25519");
        assert_eq!(Suite::EFrodo976P384.name(), "efrodo976-p384");
        assert_eq!(Suite::MlKem1024P384.name(), "mlkem1024-p384");
        assert_eq!(Suite::EFrodo976Hqc192P384.name(), "efrodo976-hqc192-p384");
        assert_eq!(Suite::Sntrup1277Hqc192P384.name(), "sntrup1277-hqc192-p384");
        assert_eq!(Suite::EFrodo976P384V2.name(), "efrodo976-p384-v2");
        assert_eq!(Suite::MlKem1024P384V2.name(), "mlkem1024-p384-v2");
        assert_eq!(
            Suite::EFrodo976Hqc192P384V2.name(),
            "efrodo976-hqc192-p384-v2"
        );
        assert_eq!(
            Suite::Sntrup1277Hqc192P384V2.name(),
            "sntrup1277-hqc192-p384-v2"
        );
        assert_eq!(Suite::EFrodo976P384V3.name(), "efrodo976-p384-v3");
        assert_eq!(Suite::MlKem1024P384V3.name(), "mlkem1024-p384-v3");
        assert_eq!(
            Suite::EFrodo976Hqc192P384V3.name(),
            "efrodo976-hqc192-p384-v3"
        );
        assert_eq!(
            Suite::Sntrup1277Hqc192P384V3.name(),
            "sntrup1277-hqc192-p384-v3"
        );
        assert_eq!(Suite::from_name("1"), None);
    }

    #[test]
    fn hash_frames_its_parts() {
        for suite in SUITES {
            let h = |parts: &[&[u8]]| suite.hash(parts);
            assert_ne!(h(&[b"ab", b"c"]), h(&[b"a", b"bc"]));
            assert_ne!(h(&[b"abc"]), h(&[b"abc", b""]));
            assert_ne!(h(&[b""]), h(&[]));
            // the documented encoding
            let algorithm = match suite {
                Suite::MlKem768X25519 => &digest::SHA256,
                _ => &digest::SHA384,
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
    fn transcripts() {
        for suite in SUITES {
            let t = |a: &[u8], b: &[u8]| suite.transcript(a, b);
            assert_ne!(t(b"ab", b"c"), t(b"a", b"bc"));
            assert_ne!(t(b"", b"x"), t(b"x", b""));
            if suite.direct_transcript() {
                // the messages themselves, framed as for the hash
                let framed = [
                    &[2, 0, 0, 0, 0, 0, 0, 0][..],
                    b"ab",
                    &[1, 0, 0, 0, 0, 0, 0, 0],
                    b"c",
                ]
                .concat();
                assert_eq!(t(b"ab", b"c"), framed);
                assert!(suite.xor_schedule());
            } else {
                assert_eq!(t(b"ab", b"c"), suite.hash(&[b"ab", b"c"]));
            }
        }
        let direct: Vec<Suite> = SUITES
            .into_iter()
            .filter(|s| s.direct_transcript())
            .collect();
        assert_eq!(
            direct,
            [
                Suite::EFrodo976P384V3,
                Suite::MlKem1024P384V3,
                Suite::EFrodo976Hqc192P384V3,
                Suite::Sntrup1277Hqc192P384V3,
            ]
        );
    }

    #[test]
    fn lengths() {
        assert_eq!(Suite::MlKem768X25519.hash(&[b"x"]).len(), 32);
        assert_eq!(Suite::EFrodo976P384.hash(&[b"x"]).len(), 48);
        assert_eq!(Suite::MlKem1024P384.hash(&[b"x"]).len(), 48);
        // as documented in docs/wire-format.md
        assert_eq!(Suite::EFrodo976P384.public_key_len(), 15729);
        assert_eq!(Suite::EFrodo976P384.ciphertext_len(), 15841);
        assert_eq!(Suite::MlKem1024P384.public_key_len(), 1665);
        assert_eq!(Suite::MlKem1024P384.ciphertext_len(), 1665);
        assert_eq!(Suite::EFrodo976Hqc192P384.hash(&[b"x"]).len(), 48);
        assert_eq!(Suite::EFrodo976Hqc192P384.public_key_len(), 20243);
        assert_eq!(Suite::EFrodo976Hqc192P384.ciphertext_len(), 24819);
        assert_eq!(Suite::Sntrup1277Hqc192P384.hash(&[b"x"]).len(), 48);
        assert_eq!(Suite::Sntrup1277Hqc192P384.public_key_len(), 6678);
        assert_eq!(Suite::Sntrup1277Hqc192P384.ciphertext_len(), 10922);
        // the v2 and v3 suites only differ in the key schedule (and the v3
        // suites in their transcript)
        for suite in SUITES {
            let base = suite.base();
            assert_eq!(suite.xor_schedule(), base != suite);
            assert_eq!(suite.components(), base.components());
            assert_eq!(suite.hash(&[b"x"]), base.hash(&[b"x"]));
            assert_eq!(suite.public_key_len(), base.public_key_len());
            assert_eq!(suite.ciphertext_len(), base.ciphertext_len());
        }
        assert_eq!(Suite::MlKem1024P384V2.base(), Suite::MlKem1024P384);
        assert_eq!(Suite::MlKem1024P384V3.base(), Suite::MlKem1024P384);
        assert_eq!(
            Suite::Sntrup1277Hqc192P384V3.base(),
            Suite::Sntrup1277Hqc192P384
        );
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
            let th = suite.transcript(b"message 1", b"message 2");
            let (a, b) = (initiator.derive(None, &th), responder.derive(None, &th));
            assert_eq!(a.initiator_to_responder, b.initiator_to_responder);
            assert_eq!(a.responder_to_initiator, b.responder_to_initiator);
            // one key per direction
            assert_ne!(a.initiator_to_responder, a.responder_to_initiator);
        }
    }

    #[test]
    fn secret_lengths() {
        // ML-KEM and X25519: 32 bytes, eFrodoKEM-976: 24, P-384: 48
        for (suite, len) in [
            (Suite::MlKem768X25519, 64),
            (Suite::EFrodo976P384, 72),
            (Suite::MlKem1024P384, 80),
            (Suite::EFrodo976Hqc192P384, 104),
            (Suite::Sntrup1277Hqc192P384, 112),
            (Suite::EFrodo976P384V2, 72),
            (Suite::MlKem1024P384V2, 80),
            (Suite::EFrodo976Hqc192P384V2, 104),
            (Suite::Sntrup1277Hqc192P384V2, 112),
            (Suite::EFrodo976P384V3, 72),
            (Suite::MlKem1024P384V3, 80),
            (Suite::EFrodo976Hqc192P384V3, 104),
            (Suite::Sntrup1277Hqc192P384V3, 112),
        ] {
            let (secret, public) = suite.generate();
            let (ciphertext, responder) = suite.encapsulate(&public).unwrap();
            assert_eq!(responder.secrets.len(), len);
            assert_eq!(responder.secrets.capacity(), len);
            assert_eq!(secret.decapsulate(&ciphertext).unwrap().secrets.len(), len);
        }
    }

    /// Known answers, computed independently with Python's hmac/hashlib:
    /// guard the labels, salt, order and hash of the key schedule, without
    /// and with a PSK (32 bytes of 9). For the v2 suites, from the formula
    /// in docs/wire-format.md, with HKDF-Expand written out as the single
    /// HMAC call it is for 32 bytes:
    /// `HMAC(K, label || th || 0x01)[..32]`; for the v3 suites, with their
    /// own labels, over a transcript of 100 bytes of 3 (any length goes),
    /// and without the transcript in Expand: `HMAC(K, label || 0x01)[..32]`.
    #[test]
    fn key_schedule_known_answer() {
        // (suite, length of each component's secret, PSK, keys)
        type Case = (
            Suite,
            &'static [usize],
            Option<[u8; PSK_LEN]>,
            &'static str,
            &'static str,
        );
        let cases: [Case; 24] = [
            (
                Suite::MlKem768X25519,
                &[32, 32],
                None,
                "0480c535fe71ff9e0ce3bcc2948fdfece7c7840773b1d48001faa3134ef3e418",
                "bbf5be43297c5394e174e9c03aa8f10065ba33028024ad79c16fd86476841464",
            ),
            (
                Suite::MlKem768X25519,
                &[32, 32],
                Some([9u8; PSK_LEN]),
                "e2ae0c69cd926dcbd9cdacd4a3bd9c7292cf19bab6f222038527edec0f3f34b7",
                "fbf9878530b2979f37d1e2d8ee2cb4d271ac71d981201dc900bf1bf5b6549bbd",
            ),
            (
                Suite::EFrodo976P384,
                &[24, 48],
                None,
                "1574cb3cea5970da452688024f65f4f8ac0725ba2520df2478d5bbec12bb18d5",
                "fd27f48ddec41b7bcbc5028dedc208b78b37b2796e43c4ea94faeb940c1f75cb",
            ),
            (
                Suite::EFrodo976P384,
                &[24, 48],
                Some([9u8; PSK_LEN]),
                "14ac901e4a3ce7f852cf4c43edfdb0f591e367d94bd0fd58dcba2dac63e981a1",
                "131ce330ed34f13ded837cd396cba73a858cb74a0fd6dd1220f043457c3ccb07",
            ),
            (
                Suite::MlKem1024P384,
                &[32, 48],
                None,
                "9e1a057679a835177f484614ef1735e67689910e394acca0351133636a72b689",
                "f5a27e28535676bad259b7b2d42e7b0a54d62fec1dd4655eaf4cdb2ce5f5d679",
            ),
            (
                Suite::MlKem1024P384,
                &[32, 48],
                Some([9u8; PSK_LEN]),
                "0993a19744e87f9dbf8ac00150f7699233bdd1ee32de3d39b4e66ccd87cadfe9",
                "b341ccb4f1bae6de92177127365ea6ffe541c5b0aada5de5f32691927684aae3",
            ),
            (
                Suite::EFrodo976Hqc192P384,
                &[24, 32, 48],
                None,
                "202b627cb75f66f50e8c3767bff14455aacc189afe76ef8c7bd5bd30784952b8",
                "b7f1d6d072b17d595fdb20c7dda137b56bb67a05e62b2ad6c731dd5a5370760b",
            ),
            (
                Suite::Sntrup1277Hqc192P384,
                &[32, 32, 48],
                None,
                "3544d514e133e3a9d08e29f871ede4b7606de748bcdabce0976d7f7eeb8b64e9",
                "88cff9315d5e885572f49bceefd887b34948d827ceaed78c09e9530774d6db06",
            ),
            (
                Suite::EFrodo976P384V2,
                &[24, 48],
                None,
                "2fddcc665c72e5b8304b69c7bc66b597fbabb662e6497a249326605f2e5a52d9",
                "29af25f34c911554dfdefbb6d720eff337a52b813b62cc03e727a957b56432d0",
            ),
            (
                Suite::EFrodo976P384V2,
                &[24, 48],
                Some([9u8; PSK_LEN]),
                "2a3037da1610c01cc680aecbd616c8a28579a7cb14c7c24c38b4b182ee9e89cf",
                "88f888d7bb27663ae7b287e52a9881ae429fc3e9e417c1aae5a00f928b47fc8b",
            ),
            (
                Suite::MlKem1024P384V2,
                &[32, 48],
                None,
                "cc69049c7096f2b911a0b7f62dc78fe150ba5e77e6365c72e564c75dd1b6f356",
                "883f943b0dbc15e15baec66851f800a361f6591b95a2140ad766418c2bc2baa7",
            ),
            (
                Suite::MlKem1024P384V2,
                &[32, 48],
                Some([9u8; PSK_LEN]),
                "4083b18ab4eb7622b1bf5a7a44150d37cf6253e699b870a384f775fc4cb2e3ac",
                "7ac3455ad17530784e3ec73ac17ab72d95f9b48df4d2a53904d4014d7ea4c354",
            ),
            (
                Suite::EFrodo976Hqc192P384V2,
                &[24, 32, 48],
                None,
                "f9a48de94b620d57b7a7adb5463676b8975de117a8bcda2cb4e284efa8820927",
                "796377f89cf8dd6b2086e72696292bb6c1465285ed8f0a39e4fcc29c57c13146",
            ),
            (
                Suite::EFrodo976Hqc192P384V2,
                &[24, 32, 48],
                Some([9u8; PSK_LEN]),
                "fac147631ce23924ed1afdc65f4b1be9b9a4c690d2b676bc83cba6683e9a5eee",
                "0137e4411637876e44da9d2d3938edb264d3bbf5475c8b9a72f42b1fdae50213",
            ),
            (
                Suite::Sntrup1277Hqc192P384V2,
                &[32, 32, 48],
                None,
                "d57c91d006abe5f7da2392fb2f9c4fe994089f2b26fb6171b7a2c8df75c10b26",
                "6824651429111af74802a37cf16cbee99a2fe9a48948b5e6f7b52262350fd0e3",
            ),
            (
                Suite::Sntrup1277Hqc192P384V2,
                &[32, 32, 48],
                Some([9u8; PSK_LEN]),
                "570bf5d5eca596998cbd22e373f410193d037bcb74c6800aa00f955e67ae270e",
                "552b66c3059f41aee66a67cf0369649a9b7120983474b21878afa5cfc89c96f7",
            ),
            (
                Suite::EFrodo976P384V3,
                &[24, 48],
                None,
                "003cf4322ac3b4ce91440783fa0bf9a1e295e84ffeeef0001d30edec58e3e158",
                "8500a1ba6aac03012ef230a8f8af53b0f2a536b98d7caf3023bbfe57fbc19132",
            ),
            (
                Suite::EFrodo976P384V3,
                &[24, 48],
                Some([9u8; PSK_LEN]),
                "5539a86b77e6d1699cf02a1dba036f0511ecbe70337fcfda4620d7e095e7edfa",
                "b5a0c7340b03da7017b669557cd8337a138232f27de47f75b89cc2723498597c",
            ),
            (
                Suite::MlKem1024P384V3,
                &[32, 48],
                None,
                "c1d6b9c172346dd9ac193b10a06aa38e1550b11796d866c3e547d1800b666155",
                "57e2a2ff77a5168e17623f8989ee20f2efaf2bf4b33efb96de2c6db7312e87b7",
            ),
            (
                Suite::MlKem1024P384V3,
                &[32, 48],
                Some([9u8; PSK_LEN]),
                "a96bd99ce2d3fc1a0ae83a69c63533d0818a86e180cd81b34242c141bb66ae7a",
                "068abf5da8e7b83d59ad726110ac6f525d8f4dbdfa362cd1f8a45135735ced77",
            ),
            (
                Suite::EFrodo976Hqc192P384V3,
                &[24, 32, 48],
                None,
                "64ce0422b6c0beedfa63c795ed1e490ca115899fd1a413656493668c499aa881",
                "6da306f607e24c12a45480d7dd6fd24a275fea678a5afbd304d0ad0e2393d9e2",
            ),
            (
                Suite::EFrodo976Hqc192P384V3,
                &[24, 32, 48],
                Some([9u8; PSK_LEN]),
                "134e0e86b1ea692b50991d7bbdf217728dbccf8c3d5c6d06da72b3e4db71d286",
                "45474214364a1eda17917c29b2349f33b9938d87668860dd02a5af8558b89526",
            ),
            (
                Suite::Sntrup1277Hqc192P384V3,
                &[32, 32, 48],
                None,
                "6200a15aca5117b4ffe352b2b8906884738b80678836eea464fba5f31008e1e5",
                "56e7c1f88ec9545f3902929c52a37ebcecc46d5d9683841dbd9ab6617baa9b40",
            ),
            (
                Suite::Sntrup1277Hqc192P384V3,
                &[32, 32, 48],
                Some([9u8; PSK_LEN]),
                "a84c36f43dd6a56095e924e1d4e8b331e0a136bd6ddcb067fcd50b5d33814899",
                "3374838985ec1bcfd7ea9097e5dc1648bcdfe1bb92b59242ecb1cf3bbded267c",
            ),
        ];
        for (suite, lengths, psk, i_to_r, r_to_i) in cases {
            // component i's secret is all bytes i + 1
            let secrets: Vec<u8> = lengths
                .iter()
                .zip(1u8..)
                .flat_map(|(&len, byte)| std::iter::repeat_n(byte, len))
                .collect();
            // a transcript hash of the suite's length, or for the v3
            // suites, messages of 100 bytes
            let th = match suite.direct_transcript() {
                true => vec![3u8; 100],
                false => vec![3u8; suite.hash(&[]).len()],
            };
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
            let a = initiator.derive(None, &suite.transcript(b"one", b"transcript"));
            let b = responder.derive(None, &suite.transcript(b"another", b"transcript"));
            assert_ne!(a.initiator_to_responder, b.initiator_to_responder);
        }
    }

    #[test]
    fn modified_ciphertext_gives_different_secrets() {
        for suite in SUITES {
            let (secret, public) = suite.generate();
            let (mut ciphertext, responder) = suite.encapsulate(&public).unwrap();
            // the PQ KEMs reject implicitly: a modified ciphertext yields a
            // pseudorandom, different secret instead of an error
            ciphertext[0] ^= 1;
            let initiator = secret.decapsulate(&ciphertext).unwrap();
            assert_ne!(&initiator.secrets[..], &responder.secrets[..]);
        }
        // also in HQC, the middle component of suite 4
        let suite = Suite::EFrodo976Hqc192P384;
        let (secret, public) = suite.generate();
        let (mut ciphertext, responder) = suite.encapsulate(&public).unwrap();
        ciphertext[frodo::CIPHERTEXT_LEN + 100] ^= 1;
        let initiator = secret.decapsulate(&ciphertext).unwrap();
        // eFrodoKEM's secret is unchanged, HQC's differs
        assert_eq!(initiator.secrets[..24], responder.secrets[..24]);
        assert_ne!(initiator.secrets[24..56], responder.secrets[24..56]);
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
        // P-384 is the last component of these suites
        for suite in [
            Suite::EFrodo976P384,
            Suite::MlKem1024P384,
            Suite::EFrodo976Hqc192P384,
            Suite::Sntrup1277Hqc192P384,
        ] {
            let (_, public) = suite.generate();
            let (ciphertext, _) = suite.encapsulate(&public).unwrap();
            let ct_at = ciphertext.len() - P384_LEN;
            let pk_at = public.len() - P384_LEN;
            let mut off_curve = ciphertext[ct_at..].to_vec();
            off_curve[96] ^= 1;
            // compressed prefix padded to the fixed length
            let mut compressed = ciphertext[ct_at..].to_vec();
            compressed[0] = 0x02;
            for point in [off_curve, compressed, vec![0; P384_LEN]] {
                let mut bad = ciphertext.clone();
                bad[ct_at..].copy_from_slice(&point);
                let (secret, _) = suite.generate();
                assert_eq!(secret.decapsulate(&bad).err(), Some(KemError::Invalid));
                let mut bad_public = public.clone();
                bad_public[pk_at..].copy_from_slice(&point);
                assert_eq!(
                    suite.encapsulate(&bad_public).err(),
                    Some(KemError::Invalid)
                );
            }
        }
    }
}

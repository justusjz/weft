//! Key, CA and certificate files: PEM-style text (base64 of CBOR between
//! `-----BEGIN <LABEL>-----` and `-----END <LABEL>-----`), as `weft ca`
//! and `weft keygen` write them. A CA's key, e.g. for `server::Server`:
//! `decode_key(LABEL_CA_PRIVATE_KEY, ..)`, or `decrypt_key` for an
//! encrypted one (see `is_encrypted_key`).

use std::{
    fs,
    io::{self, Read},
    path::Path,
};

use aws_lc_rs::{
    aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey},
    rand,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use zeroize::{Zeroize, Zeroizing};

use super::{
    cbor::{Fields, Value},
    cert::{Certificate, TrustAnchor},
    sign::{PublicKey, SigningKey},
};

pub const LABEL_PRIVATE_KEY: &str = "WEFT PRIVATE KEY";
pub const LABEL_CA_PRIVATE_KEY: &str = "WEFT CA PRIVATE KEY";
pub const LABEL_ENCRYPTED_CA_PRIVATE_KEY: &str = "WEFT ENCRYPTED CA PRIVATE KEY";
pub const LABEL_CA: &str = "WEFT CA";
pub const LABEL_CERTIFICATE: &str = "WEFT CERTIFICATE";
pub const LABEL_PUBLIC_KEY: &str = "WEFT PUBLIC KEY";

// All files are CBOR maps with text keys, strict: no unknown fields.

/// Append a private key file to `out`: the algorithm and the seeds the key
/// derives from, written straight from the key, so that the seeds are only
/// copied into `out`.
pub fn encode_key_file(key: &SigningKey, out: &mut Vec<u8>) {
    Value::map([
        ("algorithm", u64::from(key.public_key().algorithm()).into()),
        ("seeds", key.seeds().into()),
    ])
    .encode_into(out);
}

/// The key in a private key file, made straight from the seeds in `bytes`.
pub fn decode_key_file(bytes: &[u8]) -> io::Result<SigningKey> {
    let value = parse(bytes, &["algorithm", "seeds"], "private key")?;
    let f = fields(&value);
    let read = || Some((f.get("algorithm")?.as_uint()?, f.get("seeds")?.as_bytes()?));
    let (algorithm, seeds) = read().ok_or_else(|| malformed("private key"))?;
    SigningKey::from_seeds(algorithm, seeds)
        .map_err(|e| invalid(format!("invalid private key: {e:?}")))
}

/// An encrypted key file: the encoded `KeyFile`, encrypted with
/// ChaCha20-Poly1305 under a key derived from a passphrase with Argon2id
/// (version 1.3). The version fixes these algorithms.
struct EncryptedKeyFile {
    version: u64,
    /// Argon2id parameters: memory in KiB, iterations, lanes.
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    salt: Vec<u8>,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
}

const ENCRYPTED_KEY_FIELDS: [&str; 7] = [
    "version",
    "memory_kib",
    "iterations",
    "parallelism",
    "salt",
    "nonce",
    "ciphertext",
];

impl EncryptedKeyFile {
    fn encode(&self) -> Vec<u8> {
        Value::map([
            ("version", self.version.into()),
            ("memory_kib", u64::from(self.memory_kib).into()),
            ("iterations", u64::from(self.iterations).into()),
            ("parallelism", u64::from(self.parallelism).into()),
            ("salt", self.salt.as_slice().into()),
            ("nonce", self.nonce.as_slice().into()),
            ("ciphertext", self.ciphertext.as_slice().into()),
        ])
        .encode()
    }

    fn decode(bytes: &[u8]) -> io::Result<EncryptedKeyFile> {
        let value = parse(bytes, &ENCRYPTED_KEY_FIELDS, "encrypted key")?;
        let f = fields(&value);
        let read = || {
            Some(EncryptedKeyFile {
                version: f.get("version")?.as_uint()?,
                memory_kib: f.get("memory_kib")?.as_uint()?,
                iterations: f.get("iterations")?.as_uint()?,
                parallelism: f.get("parallelism")?.as_uint()?,
                salt: f.get("salt")?.as_bytes()?.to_vec(),
                nonce: f.get("nonce")?.as_bytes()?.to_vec(),
                ciphertext: f.get("ciphertext")?.as_bytes()?.to_vec(),
            })
        };
        read().ok_or_else(|| malformed("encrypted key"))
    }
}

const ENCRYPTED_KEY_VERSION: u64 = 1;
const TAG_LEN: usize = 16;
/// Associated data: binds the ciphertext to its purpose.
const ENCRYPTED_KEY_AAD: &[u8] = b"weft encrypted CA private key v1";

/// Argon2id parameters for encrypting keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl KdfParams {
    /// About a second on current hardware, and 256 MiB of memory: cheap
    /// for signing a certificate, expensive for guessing passphrases.
    pub const DEFAULT: KdfParams = KdfParams {
        memory_kib: 256 * 1024,
        iterations: 3,
        parallelism: 1,
    };

    /// Whether decrypting with these parameters is reasonable, so that a
    /// broken or malicious file can't make us allocate unbounded memory.
    pub fn plausible(&self) -> bool {
        self.memory_kib <= 4 * 1024 * 1024 && self.iterations <= 64 && self.parallelism <= 16
    }

    /// Derive the encryption key from a passphrase. Argon2's memory is ours,
    /// so that it's wiped afterwards: the key can be computed from it.
    pub fn derive(&self, passphrase: &[u8], salt: &[u8]) -> io::Result<Zeroizing<[u8; 32]>> {
        let params =
            argon2::Params::new(self.memory_kib, self.iterations, self.parallelism, Some(32))
                .map_err(|e| invalid(format!("invalid Argon2 parameters: {e}")))?;
        let argon2 =
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        let mut memory = Zeroizing::new(vec![
            argon2::Block::default();
            argon2.params().block_count()
        ]);
        let mut key = Zeroizing::new([0u8; 32]);
        argon2
            .hash_password_into_with_memory(passphrase, salt, &mut key[..], &mut memory[..])
            .map_err(|e| invalid(format!("key derivation failed: {e}")))?;
        Ok(key)
    }
}

fn chacha(key: &[u8; 32]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).expect("valid key length"))
}

/// Encrypt a CA key with a passphrase.
pub fn encrypt_key(key: &SigningKey, passphrase: &[u8], params: KdfParams) -> io::Result<String> {
    let mut salt = vec![0u8; 16];
    let mut nonce = [0u8; NONCE_LEN];
    rand::fill(&mut salt).expect("system randomness unavailable");
    rand::fill(&mut nonce).expect("system randomness unavailable");
    // room for the tag too, so that sealing in place doesn't reallocate
    let mut data = Zeroizing::new(Vec::with_capacity(KEY_FILE_CAPACITY + TAG_LEN));
    encode_key_file(key, &mut data);
    let encryption_key = params.derive(passphrase, &salt)?;
    chacha(&encryption_key)
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(ENCRYPTED_KEY_AAD),
            &mut *data,
        )
        .expect("encryption can't fail");
    assert_eq!(data.capacity(), KEY_FILE_CAPACITY + TAG_LEN, "reallocated");
    let encrypted = EncryptedKeyFile {
        version: ENCRYPTED_KEY_VERSION,
        memory_kib: params.memory_kib,
        iterations: params.iterations,
        parallelism: params.parallelism,
        salt,
        nonce: nonce.to_vec(),
        ciphertext: data.to_vec(),
    };
    Ok(encode_pem(LABEL_ENCRYPTED_CA_PRIVATE_KEY, &encrypted.encode()).to_string())
}

/// Whether `text` holds an encrypted CA key.
pub fn is_encrypted_key(text: &str) -> bool {
    text.contains(&format!("-----BEGIN {LABEL_ENCRYPTED_CA_PRIVATE_KEY}-----"))
}

/// The KDF parameters of an encrypted CA key, e.g. to show them.
pub fn encrypted_key_params(text: &str) -> io::Result<KdfParams> {
    let file = decode_encrypted(text)?;
    Ok(KdfParams {
        memory_kib: file.memory_kib,
        iterations: file.iterations,
        parallelism: file.parallelism,
    })
}

fn decode_encrypted(text: &str) -> io::Result<EncryptedKeyFile> {
    let file = EncryptedKeyFile::decode(&decode_pem(LABEL_ENCRYPTED_CA_PRIVATE_KEY, text)?)?;
    if file.version != ENCRYPTED_KEY_VERSION {
        return Err(invalid(format!(
            "unknown encrypted key version {}",
            file.version
        )));
    }
    Ok(file)
}

/// A CA's key from its file, as `weft ca` and `weft encrypt-key` write
/// it: encrypted, with the passphrase from `passphrase` (only called then),
/// or not (`LABEL_CA_PRIVATE_KEY`).
pub fn decode_ca_key(
    text: &str,
    passphrase: impl FnOnce() -> io::Result<Zeroizing<Vec<u8>>>,
) -> io::Result<SigningKey> {
    if is_encrypted_key(text) {
        decrypt_key(text, &passphrase()?)
    } else {
        decode_key(LABEL_CA_PRIVATE_KEY, text)
    }
}

/// Decrypt a CA key encrypted by `encrypt_key`.
pub fn decrypt_key(text: &str, passphrase: &[u8]) -> io::Result<SigningKey> {
    let file = decode_encrypted(text)?;
    let params = KdfParams {
        memory_kib: file.memory_kib,
        iterations: file.iterations,
        parallelism: file.parallelism,
    };
    if !params.plausible() {
        return Err(invalid(format!("implausible Argon2 parameters {params:?}")));
    }
    let nonce: [u8; NONCE_LEN] = file
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| invalid("invalid nonce length"))?;
    let encryption_key = params.derive(passphrase, &file.salt)?;
    let mut data = Zeroizing::new(file.ciphertext.clone());
    let plain = chacha(&encryption_key)
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(ENCRYPTED_KEY_AAD),
            &mut data[..],
        )
        .map_err(|_| invalid("wrong passphrase (or the key file was modified)"))?;
    decode_key_file(plain)
}

/// Room for an encoded `KeyFile` (the longest seeds are 96 bytes), so that
/// encoding never reallocates and leaves copies of the seeds behind.
pub const KEY_FILE_CAPACITY: usize = 256;

pub fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// Encode `data` as PEM. The result is wiped when dropped, and built in a
/// single allocation, since `data` may be a secret key.
pub fn encode_pem(label: &str, data: &[u8]) -> Zeroizing<String> {
    let encoded = Zeroizing::new(STANDARD.encode(data));
    let begin = format!("-----BEGIN {label}-----\n");
    let end = format!("-----END {label}-----\n");
    let len = begin.len() + encoded.len() + encoded.len().div_ceil(64) + end.len();
    let mut out = Zeroizing::new(String::with_capacity(len));
    out.push_str(&begin);
    for line in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str(&end);
    assert_eq!(out.capacity(), len, "reallocated");
    out
}

/// Decode PEM. The result, and the intermediate copies, are wiped when
/// dropped, since the contents may be a secret key.
pub fn decode_pem(label: &str, text: &str) -> io::Result<Zeroizing<Vec<u8>>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text
        .find(&begin)
        .ok_or_else(|| invalid(format!("no {label} found")))?
        + begin.len();
    let stop = text[start..]
        .find(&end)
        .ok_or_else(|| invalid(format!("unterminated {label}")))?
        + start;
    let mut body = Zeroizing::new(String::with_capacity(stop - start));
    body.extend(text[start..stop].chars().filter(|c| !c.is_whitespace()));
    STANDARD
        .decode(body.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| invalid(format!("invalid base64 in {label}")))
}

fn malformed(what: &str) -> io::Error {
    invalid(format!("malformed {what}"))
}

/// Decode the map in `bytes`: a file of type `what` (for the error), with
/// text keys and no fields but `known`.
fn parse<'a>(bytes: &'a [u8], known: &[&str], what: &str) -> io::Result<Value<'a>> {
    Value::decode(bytes)
        .filter(|v| v.fields().is_some_and(|f| f.only(known)))
        .ok_or_else(|| malformed(what))
}

/// The fields of a map `parse` returned.
fn fields<'v, 'a>(value: &'v Value<'a>) -> Fields<'v, 'a> {
    value.fields().expect("checked by parse")
}

pub fn encode_key(label: &str, key: &SigningKey) -> Zeroizing<String> {
    let mut encoded = Zeroizing::new(Vec::with_capacity(KEY_FILE_CAPACITY));
    encode_key_file(key, &mut encoded);
    assert_eq!(encoded.capacity(), KEY_FILE_CAPACITY, "reallocated");
    encode_pem(label, &encoded)
}

pub fn decode_key(label: &str, text: &str) -> io::Result<SigningKey> {
    decode_key_file(&decode_pem(label, text)?)
}

/// A node's public key, to take to the CA for signing.
pub fn encode_public_key(key: &PublicKey) -> String {
    let file = Value::map([
        ("algorithm", u64::from(key.algorithm()).into()),
        ("key", key.key().into()),
    ]);
    encode_pem(LABEL_PUBLIC_KEY, &file.encode()).to_string()
}

pub fn decode_public_key(text: &str) -> io::Result<PublicKey> {
    let bytes = decode_pem(LABEL_PUBLIC_KEY, text)?;
    let value = parse(&bytes, &["algorithm", "key"], "public key")?;
    let f = fields(&value);
    let read = || Some((f.get("algorithm")?.as_uint()?, f.get("key")?.as_bytes()?));
    let (algorithm, key) = read().ok_or_else(|| malformed("public key"))?;
    PublicKey::new(algorithm, key.to_vec())
        .map_err(|e| invalid(format!("invalid public key: {e:?}")))
}

pub fn encode_ca(anchor: &TrustAnchor) -> String {
    let mut file = Value::map([
        ("algorithm", u64::from(anchor.public_key.algorithm()).into()),
        ("key", anchor.public_key.key().into()),
        ("name", anchor.name.as_deref().unwrap_or_default().into()),
    ]);
    // left out without an expiry
    if let Some(not_after) = anchor.not_after {
        file.as_map_mut()
            .unwrap()
            .push(("not_after".into(), not_after.into()));
    }
    encode_pem(LABEL_CA, &file.encode()).to_string()
}

pub fn decode_ca(text: &str) -> io::Result<TrustAnchor> {
    let bytes = decode_pem(LABEL_CA, text)?;
    let known = ["algorithm", "key", "name", "not_after"];
    let value = parse(&bytes, &known, "CA")?;
    let f = fields(&value);
    let read = || {
        // no expiry: left out (or null, which 0.1.6 also read)
        let not_after = match f.get("not_after") {
            None | Some(Value::Null) => None,
            Some(v) => Some(v.as_uint()?),
        };
        Some((
            f.get("algorithm")?.as_uint()?,
            f.get("key")?.as_bytes()?,
            f.get("name")?.as_text()?,
            not_after,
        ))
    };
    let (algorithm, key, name, not_after) = read().ok_or_else(|| malformed("CA"))?;
    let public_key = PublicKey::new(algorithm, key.to_vec())
        .map_err(|e| invalid(format!("invalid CA key: {e:?}")))?;
    Ok(TrustAnchor {
        public_key,
        name: Some(name.to_owned()).filter(|n| !n.is_empty()),
        not_after,
    })
}

pub fn encode_certificate(certificate: &Certificate) -> String {
    encode_pem(LABEL_CERTIFICATE, certificate.as_bytes()).to_string()
}

pub fn decode_certificate(text: &str) -> io::Result<Certificate> {
    Certificate::decode(&decode_pem(LABEL_CERTIFICATE, text)?)
        .map_err(|e| invalid(format!("invalid certificate: {e:?}")))
}

pub fn read(path: &Path) -> io::Result<String> {
    fs::read_to_string(path)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))
}

/// Read a file with a secret key: into a buffer of the file's size (one
/// allocation, so no copies are left behind), wiped when dropped.
pub fn read_secret(path: &Path) -> io::Result<Zeroizing<String>> {
    let context = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", path.display()));
    let mut file = fs::File::open(path).map_err(context)?;
    let len = file.metadata().map_err(context)?.len() as usize;
    // one spare byte, so that reading to the end doesn't grow the buffer
    let mut bytes = Zeroizing::new(Vec::with_capacity(len + 1));
    file.read_to_end(&mut bytes).map_err(context)?;
    match String::from_utf8(std::mem::take(&mut *bytes)) {
        Ok(text) => Ok(Zeroizing::new(text)),
        Err(e) => {
            e.into_bytes().zeroize();
            Err(invalid(format!("{}: not UTF-8", path.display())))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::{Tbs, TrustAnchors};

    /// Cheap parameters, so that tests stay fast.
    const TEST_KDF: KdfParams = KdfParams {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    };

    /// Re-encode an encrypted key file after changing it.
    fn modify(text: &str, f: impl FnOnce(&mut EncryptedKeyFile)) -> String {
        let mut file = decode_encrypted(text).unwrap();
        f(&mut file);
        encode_pem(LABEL_ENCRYPTED_CA_PRIVATE_KEY, &file.encode()).to_string()
    }

    #[test]
    fn encrypted_keys() {
        use crate::sign::SLHDSA128S_P384;
        for key in [
            SigningKey::generate(),
            SigningKey::generate_for(SLHDSA128S_P384).unwrap(),
        ] {
            let text = encrypt_key(&key, b"correct horse", TEST_KDF).unwrap();
            assert!(is_encrypted_key(&text));
            assert_eq!(encrypted_key_params(&text).unwrap(), TEST_KDF);
            let restored = decrypt_key(&text, b"correct horse").unwrap();
            assert_eq!(restored.seeds(), key.seeds());
            // the plaintext isn't in the file
            assert!(decode_key(LABEL_CA_PRIVATE_KEY, &text).is_err());
            let error = decrypt_key(&text, b"wrong horse").err().unwrap();
            assert!(error.to_string().contains("wrong passphrase"));
            // fresh salt and nonce every time
            assert_ne!(encrypt_key(&key, b"correct horse", TEST_KDF).unwrap(), text);
        }
    }

    #[test]
    fn ca_keys_encrypted_or_not() {
        let key = SigningKey::generate();
        let encrypted = encrypt_key(&key, b"pw", TEST_KDF).unwrap();
        let pw = || Ok(Zeroizing::new(b"pw".to_vec()));
        let decoded = decode_ca_key(&encrypted, pw).unwrap();
        assert_eq!(decoded.seeds(), key.seeds());
        let wrong = || Ok(Zeroizing::new(b"wrong".to_vec()));
        assert!(decode_ca_key(&encrypted, wrong).is_err());
        let plain = encode_key(LABEL_CA_PRIVATE_KEY, &key);
        let decoded = decode_ca_key(&plain, || panic!("asked for a passphrase")).unwrap();
        assert_eq!(decoded.seeds(), key.seeds());
        assert!(decode_ca_key(&encode_key(LABEL_PRIVATE_KEY, &key), pw).is_err());
    }

    #[test]
    fn modified_encrypted_keys_are_rejected() {
        let key = SigningKey::generate();
        let text = encrypt_key(&key, b"pw", TEST_KDF).unwrap();
        let rejected = |text: &str| decrypt_key(text, b"pw").is_err();
        assert!(rejected(&modify(&text, |f| f.ciphertext[0] ^= 1)));
        assert!(rejected(&modify(&text, |f| f.salt[0] ^= 1)));
        assert!(rejected(&modify(&text, |f| f.nonce[0] ^= 1)));
        assert!(rejected(&modify(&text, |f| f.iterations = 2)));
        assert!(rejected(&modify(&text, |f| f.version = 2)));
        // parameters that would make us allocate too much aren't tried
        let huge = modify(&text, |f| f.memory_kib = u32::MAX);
        assert!(
            decrypt_key(&huge, b"pw")
                .err()
                .unwrap()
                .to_string()
                .contains("implausible")
        );
        assert!(rejected(&modify(&text, |f| f.parallelism = 1000)));
    }

    #[test]
    fn pem_roundtrip() {
        let data: Vec<u8> = (0..=255).collect();
        let pem = encode_pem("WEFT TEST", &data);
        assert!(pem.lines().all(|l| l.len() <= 64 || l.starts_with("-----")));
        assert_eq!(*decode_pem("WEFT TEST", &pem).unwrap(), data);
        assert!(decode_pem("WEFT OTHER", &pem).is_err());
        // surrounding text and whitespace are fine
        let noisy = format!("comment\n{}\n", pem.replace('\n', "\r\n"));
        assert_eq!(*decode_pem("WEFT TEST", &noisy).unwrap(), data);
    }

    #[test]
    fn key_ca_and_certificate_files() {
        let ca_key = SigningKey::generate();
        let text = encode_key(LABEL_CA_PRIVATE_KEY, &ca_key);
        let restored = decode_key(LABEL_CA_PRIVATE_KEY, &text).unwrap();
        assert_eq!(restored.public_key(), ca_key.public_key());
        // a CA key is not a host key
        assert!(decode_key(LABEL_PRIVATE_KEY, &text).is_err());

        let anchor = TrustAnchor {
            public_key: ca_key.public_key().clone(),
            name: Some("Test CA".into()),
            not_after: Some(2_000_000_000),
        };
        let ca = decode_ca(&encode_ca(&anchor)).unwrap();
        assert_eq!(ca.public_key, anchor.public_key);
        assert_eq!(ca.name.as_deref(), Some("Test CA"));
        assert_eq!(ca.not_after, Some(2_000_000_000));

        // the node's key stays on the node; only its public key travels
        let host = SigningKey::generate();
        let public = decode_public_key(&encode_public_key(host.public_key())).unwrap();
        assert_eq!(&public, host.public_key());
        assert!(decode_public_key(&encode_ca(&anchor)).is_err());
        let cert = Certificate::issue(
            Tbs {
                name: "web1".into(),
                addresses: vec![
                    crate::prefix::Prefix::new(
                        "fd00::2".parse::<std::net::Ipv6Addr>().unwrap().into(),
                        64,
                    )
                    .unwrap(),
                ],
                groups: vec!["servers".into()],
                segments: vec![],
                hostnames: vec![],
                issued_at: 1_000,
                not_after: 1_999_999_999,
                public_key: host.public_key().clone(),
            },
            &ca_key,
        );
        let decoded = decode_certificate(&encode_certificate(&cert)).unwrap();
        assert_eq!(decoded, cert);
        assert!(
            decoded
                .verify(&TrustAnchors::new([ca]), 1_800_000_000)
                .is_ok()
        );
    }
}

//! Key, CA and certificate files: PEM-style text (base64 of CBOR between
//! `-----BEGIN <LABEL>-----` and `-----END <LABEL>-----`).

use std::{
    fs,
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::controlplane::{
    cert::{Certificate, TrustAnchor},
    sign::{PublicKey, SigningKey},
};

pub const LABEL_PRIVATE_KEY: &str = "WEFT PRIVATE KEY";
pub const LABEL_CA_PRIVATE_KEY: &str = "WEFT CA PRIVATE KEY";
pub const LABEL_CA: &str = "WEFT CA";
pub const LABEL_CERTIFICATE: &str = "WEFT CERTIFICATE";
pub const LABEL_PUBLIC_KEY: &str = "WEFT PUBLIC KEY";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    algorithm: u16,
    #[serde(with = "serde_bytes")]
    seeds: Vec<u8>,
}

impl Drop for KeyFile {
    fn drop(&mut self) {
        self.seeds.zeroize();
    }
}

/// Room for an encoded `KeyFile` (the longest seeds are 96 bytes), so that
/// encoding never reallocates and leaves copies of the seeds behind.
const KEY_FILE_CAPACITY: usize = 256;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicKeyFile {
    algorithm: u16,
    #[serde(with = "serde_bytes")]
    key: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CaFile {
    algorithm: u16,
    #[serde(with = "serde_bytes")]
    key: Vec<u8>,
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    not_after: Option<u64>,
}

fn invalid(msg: impl Into<String>) -> io::Error {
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

fn cbor<T: Serialize>(value: &T) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).expect("CBOR encoding into a Vec can't fail");
    out
}

fn from_cbor<T: serde::de::DeserializeOwned>(bytes: &[u8], what: &str) -> io::Result<T> {
    crate::util::cbor::decode(bytes).ok_or_else(|| invalid(format!("malformed {what}")))
}

/// Write a new file; never overwrites an existing one. Secret files are
/// only readable by their owner.
pub fn write_new(path: &Path, contents: &str, secret: bool) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(if secret { 0o600 } else { 0o644 })
        .open(path)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
    file.write_all(contents.as_bytes())
}

pub fn encode_key(label: &str, key: &SigningKey) -> Zeroizing<String> {
    let file = KeyFile {
        algorithm: key.public_key().algorithm(),
        seeds: key.seeds().to_vec(),
    };
    let mut encoded = Zeroizing::new(Vec::with_capacity(KEY_FILE_CAPACITY));
    ciborium::into_writer(&file, &mut *encoded).expect("CBOR encoding into a Vec can't fail");
    assert_eq!(encoded.capacity(), KEY_FILE_CAPACITY, "reallocated");
    encode_pem(label, &encoded)
}

pub fn decode_key(label: &str, text: &str) -> io::Result<SigningKey> {
    let file: KeyFile = from_cbor(&decode_pem(label, text)?, "private key")?;
    SigningKey::from_seeds(file.algorithm, &file.seeds)
        .map_err(|e| invalid(format!("invalid private key: {e:?}")))
}

/// A node's public key, to take to the CA for signing.
pub fn encode_public_key(key: &PublicKey) -> String {
    encode_pem(
        LABEL_PUBLIC_KEY,
        &cbor(&PublicKeyFile {
            algorithm: key.algorithm(),
            key: key.key().to_vec(),
        }),
    )
    .to_string()
}

pub fn decode_public_key(text: &str) -> io::Result<PublicKey> {
    let file: PublicKeyFile = from_cbor(&decode_pem(LABEL_PUBLIC_KEY, text)?, "public key")?;
    PublicKey::new(file.algorithm, file.key)
        .map_err(|e| invalid(format!("invalid public key: {e:?}")))
}

pub fn encode_ca(anchor: &TrustAnchor) -> String {
    encode_pem(
        LABEL_CA,
        &cbor(&CaFile {
            algorithm: anchor.public_key.algorithm(),
            key: anchor.public_key.key().to_vec(),
            name: anchor.name.clone().unwrap_or_default(),
            not_after: anchor.not_after,
        }),
    )
    .to_string()
}

pub fn decode_ca(text: &str) -> io::Result<TrustAnchor> {
    let file: CaFile = from_cbor(&decode_pem(LABEL_CA, text)?, "CA")?;
    let public_key = PublicKey::new(file.algorithm, file.key)
        .map_err(|e| invalid(format!("invalid CA key: {e:?}")))?;
    Ok(TrustAnchor {
        public_key,
        name: Some(file.name).filter(|n| !n.is_empty()),
        not_after: file.not_after,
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

/// Format Unix seconds as a UTC date and time (YYYY-MM-DD HH:MM:SS).
pub fn format_time(unix: u64) -> String {
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    // civil date from days since 1970-01-01 (Howard Hinnant's algorithm)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controlplane::cert::{Tbs, TrustAnchors};

    /// Key files of every algorithm fit `KEY_FILE_CAPACITY` (`encode_key`
    /// asserts that it never reallocates), and read back through
    /// `read_secret`.
    #[test]
    fn key_files_of_all_algorithms() {
        use crate::controlplane::sign::{MLDSA44_ED25519, SLHDSA128F_P384, SLHDSA128S_P384};
        let dir = std::env::temp_dir().join(format!("weft-key-files-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        for algorithm in [MLDSA44_ED25519, SLHDSA128F_P384, SLHDSA128S_P384] {
            let key = SigningKey::generate_for(algorithm).unwrap();
            let path = dir.join(format!("{algorithm}.key"));
            let _ = fs::remove_file(&path);
            write_new(&path, &encode_key(LABEL_PRIVATE_KEY, &key), true).unwrap();
            let restored = decode_key(LABEL_PRIVATE_KEY, &read_secret(&path).unwrap()).unwrap();
            assert_eq!(restored.public_key(), key.public_key());
            assert_eq!(restored.seeds(), key.seeds());
        }
        fs::remove_dir_all(&dir).unwrap();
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
                address: "fd00::2".parse().unwrap(),
                groups: vec!["servers".into()],
                not_before: 1_000,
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

    #[test]
    fn times() {
        assert_eq!(format_time(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_time(951_782_400), "2000-02-29 00:00:00 UTC");
        assert_eq!(format_time(1_800_000_000), "2027-01-15 08:00:00 UTC");
    }
}

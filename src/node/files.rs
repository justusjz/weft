//! Key, CA and certificate files (see weft-enroll's `files`), and
//! pre-shared key files, which hold the 32 bytes of the key itself.

use std::{
    fs,
    io::{self, Write},
    path::Path,
};

use zeroize::Zeroizing;

use crate::controlplane::psk::{PSK_LEN, Psk};
pub use crate::weft_enroll::files::*;

pub const LABEL_PSK: &str = "WEFT PRE-SHARED KEY";

/// Write a new file; never overwrites an existing one. Secret files are
/// only readable by their owner.
pub fn write_new(path: &Path, contents: &str, secret: bool) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    crate::sys::system::restrict(&mut options, secret);
    let context = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", path.display()));
    let mut file = options.open(path).map_err(context)?;
    crate::sys::system::protect(&file, secret).map_err(context)?;
    file.write_all(contents.as_bytes())
}

pub fn encode_psk(psk: &Psk) -> Zeroizing<String> {
    encode_pem(LABEL_PSK, psk.key())
}

pub fn decode_psk(text: &str) -> io::Result<Psk> {
    let bytes = decode_pem(LABEL_PSK, text)?;
    let mut key = Zeroizing::new([0u8; PSK_LEN]);
    if bytes.len() != PSK_LEN {
        return Err(invalid(format!("a pre-shared key has {PSK_LEN} bytes")));
    }
    key.copy_from_slice(&bytes);
    Ok(Psk::new(key))
}

/// Warn if others than the file's owner (and root) may read or change a
/// secret's file, or if the owner is someone else than us or root: like
/// SSH, but only a warning, since container platforms often mount secrets
/// readable by all (Kubernetes: 0644 by default), where nobody else is.
#[cfg(unix)]
pub fn warn_if_exposed(path: &Path, metadata: &fs::Metadata) {
    use std::os::unix::fs::MetadataExt;
    let mode = metadata.mode() & 0o777;
    let owner = metadata.uid();
    let us = nix::unistd::geteuid().as_raw();
    if mode & 0o077 != 0 || (owner != 0 && owner != us) {
        log::warn!(
            path:% = path.display(),
            mode:% = format!("{mode:o}"),
            owner;
            "secret readable or writable by others: make it owned by root (or us) and chmod 600"
        );
    }
}

#[cfg(not(unix))]
pub fn warn_if_exposed(_: &Path, _: &fs::Metadata) {}

/// `warn_if_exposed` for the file at `path`, if there is one.
pub fn warn_if_exposed_path(path: &Path) {
    if let Ok(metadata) = fs::metadata(path) {
        warn_if_exposed(path, &metadata);
    }
}

/// Format Unix seconds as a UTC date and time (YYYY-MM-DD HH:MM:SS), or
/// "never" for `NEVER`.
pub fn format_time(unix: u64) -> String {
    if unix == crate::controlplane::cert::NEVER {
        return "never".into();
    }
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
    use crate::controlplane::sign::SigningKey;

    /// Key files of every algorithm fit `KEY_FILE_CAPACITY` (`encode_key`
    /// asserts that it never reallocates), and read back through
    /// `read_secret`.
    #[test]
    fn key_files_of_all_algorithms() {
        use crate::controlplane::sign::{
            MLDSA44_ED25519, MLDSA65_P384, SLHDSA128F_P384, SLHDSA128S_P384,
        };
        let dir = std::env::temp_dir().join(format!("weft-key-files-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        for algorithm in [
            MLDSA44_ED25519,
            SLHDSA128F_P384,
            SLHDSA128S_P384,
            MLDSA65_P384,
        ] {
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

    /// Files written by 0.1.6, which encoded CBOR with ciborium (map keys
    /// in field order), read as before (see src/testdata/0.1.6/README.md).
    #[test]
    fn reads_files_from_0_1_6() {
        use crate::controlplane::cert::TrustAnchors;
        macro_rules! fixture {
            ($name:literal) => {
                include_str!(concat!("../testdata/0.1.6/", $name))
            };
        }
        let ca_key = decode_key(LABEL_CA_PRIVATE_KEY, fixture!("ca.key")).unwrap();
        let ca = decode_ca(fixture!("ca.crt")).unwrap();
        assert_eq!(&ca.public_key, ca_key.public_key());
        assert_eq!(ca.name.as_deref(), Some("fixture CA"));
        assert_eq!(ca.not_after, None);
        let encrypted = fixture!("ca-encrypted.key");
        let decrypted = decrypt_key(encrypted, fixture!("passphrase").trim().as_bytes()).unwrap();
        assert_eq!(decrypted.seeds(), ca_key.seeds());

        let node_key = decode_key(LABEL_PRIVATE_KEY, fixture!("node.key")).unwrap();
        let node_pub = decode_public_key(fixture!("node.pub")).unwrap();
        assert_eq!(&node_pub, node_key.public_key());

        let cert = decode_certificate(fixture!("node.crt")).unwrap();
        let tbs = cert.tbs();
        assert_eq!(tbs.name, "node-a");
        assert_eq!(
            tbs.addresses,
            [
                "fd00::2/64".parse().unwrap(),
                "10.42.0.2/24".parse().unwrap()
            ]
        );
        assert_eq!(tbs.groups, ["ops", "web"]);
        assert_eq!(tbs.public_key, node_pub);
        assert!(cert.unknown_fields().is_empty());
        let anchors = TrustAnchors::new([ca]);
        assert_eq!(cert.verify(&anchors, tbs.issued_at), Ok(tbs));
        // the ID is the hash of the TBS as it was written
        let unsigned = decode_certificate(fixture!("unsigned.crt")).unwrap();
        let id: String = unsigned.id().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            id,
            "1eebb68f67b3f0e94da051cf5ae1bb2508992a4244bddb01b91f11723cab4e55"
        );
        assert_eq!(unsigned.issuer(), None);
        assert_eq!(unsigned.tbs().name, "node-u");
        let pinned = TrustAnchors::new([]).with_pinned([*unsigned.id()]);
        assert!(unsigned.verify(&pinned, tbs.issued_at).is_ok());
    }

    #[test]
    fn psk_files() {
        let psk = Psk::generate();
        let restored = decode_psk(&encode_psk(&psk)).unwrap();
        assert_eq!(restored.key(), psk.key());
        assert_eq!(restored.id(), psk.id());
        assert!(decode_psk(&encode_pem(LABEL_PSK, &[0; 31])).is_err());
        assert!(decode_psk(&encode_pem(LABEL_PRIVATE_KEY, &[0; 32])).is_err());
    }

    #[test]
    fn times() {
        assert_eq!(format_time(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_time(951_782_400), "2000-02-29 00:00:00 UTC");
        assert_eq!(format_time(1_800_000_000), "2027-01-15 08:00:00 UTC");
        assert_eq!(format_time(u64::MAX), "never");
    }
}

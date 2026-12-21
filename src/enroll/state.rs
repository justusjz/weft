//! An enrolled device's state directory: its key, the new key during a
//! renewal, and its bundle, each in its own file, each written atomically
//! (a temporary file, renamed over the old one).
//!
//! The order of writes makes every crash recoverable:
//! - enrolling: the key, then the bundle (a key without a bundle is just
//!   an unfinished enrollment);
//! - renewing: the new key (`new-key`), then the Renew, then the bundle
//!   with the new certificate, then `new-key` renamed to `key`. A bundle
//!   whose certificate is for `new-key` means the last step is missing,
//!   and `load` does it.

use std::{
    fs, io,
    io::Write,
    path::{Path, PathBuf},
};

use crate::{
    controlplane::sign::SigningKey,
    enroll::message::{Networks, SignedBundle, Signers, networks},
    node::files::{LABEL_PRIVATE_KEY, decode_key, decode_pem, encode_key, encode_pem, read_secret},
};

pub const LABEL_BUNDLE: &str = "WEFT BUNDLE";

pub const KEY: &str = "key";
pub const NEW_KEY: &str = "new-key";
pub const BUNDLE: &str = "bundle";
/// All of them, as `read_files` reads them.
pub const FILES: [&str; 3] = [BUNDLE, KEY, NEW_KEY];

/// What a state directory holds.
// loaded once
#[allow(clippy::large_enum_variant)]
pub enum Loaded {
    /// Enrolled.
    Active {
        key: SigningKey,
        /// A renewal in progress.
        new_key: Option<SigningKey>,
        bundle: SignedBundle,
    },
    /// The server removed the device (the stored bundle says so).
    Removed,
}

fn invalid(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn path(dir: &Path, name: &str) -> PathBuf {
    dir.join(name)
}

/// Write `contents` to `dir/name` atomically.
fn write(dir: &Path, name: &str, contents: &[u8], secret: bool) -> io::Result<()> {
    let target = path(dir, name);
    let temporary = path(dir, &format!(".{name}.tmp"));
    let context = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", temporary.display()));
    let _ = fs::remove_file(&temporary);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    crate::sys::system::restrict(&mut options, secret);
    let mut file = options.open(&temporary).map_err(context)?;
    crate::sys::system::protect(&file, secret).map_err(context)?;
    file.write_all(contents).map_err(context)?;
    file.sync_all().map_err(context)?;
    drop(file);
    fs::rename(&temporary, &target)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", target.display())))?;
    // the rename itself, where directories can be synced
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

fn read_key(dir: &Path, name: &str) -> io::Result<Option<SigningKey>> {
    let path = path(dir, name);
    match read_secret(&path) {
        Ok(text) => decode_key(LABEL_PRIVATE_KEY, &text)
            .map(Some)
            .map_err(|e| invalid(format!("{}: {e}", path.display()))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Decode a stored bundle, without checking it.
pub fn decode_bundle(text: &str) -> io::Result<SignedBundle> {
    let bytes = decode_pem(LABEL_BUNDLE, text)?;
    SignedBundle::decode(&bytes).map_err(|e| invalid(format!("{e:?}")))
}

/// The enrollment server of the bundle stored in `dir` (for `weft reauth`,
/// which mustn't take the node's word for it).
pub fn server(dir: &Path) -> io::Result<String> {
    let bundle_path = path(dir, BUNDLE);
    let text = fs::read_to_string(&bundle_path)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", bundle_path.display())))?;
    Ok(decode_bundle(&text)?.bundle().server.clone())
}

pub fn encode_bundle(bundle: &SignedBundle) -> String {
    encode_pem(LABEL_BUNDLE, bundle.as_bytes()).to_string()
}

/// Whether `dir` holds an enrollment (finished or not).
/// Create `dir` if needed, and make sure only administrators can get at
/// it and the files in it (on Windows, where new files take the
/// directory's access rights: one that `weft enroll` created before
/// inherited those of `%ProgramData%`, which let Users read the key).
pub fn secure(dir: &Path) -> io::Result<()> {
    let files: Vec<&str> = FILES.into_iter().chain([".write-check.tmp"]).collect();
    crate::sys::system::secure_state(dir, &files)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", dir.display())))
}

/// Whether new files can be stored in `dir`: renewals, blocklist updates
/// and removals only apply once their bundle is stored, so a node whose
/// state directory is read-only (e.g. systemd's `ProtectSystem=strict`
/// without `StateDirectory=`, or a read-only mount) would never apply
/// them.
pub fn check_writable(dir: &Path) -> io::Result<()> {
    let probe = path(dir, ".write-check.tmp");
    let _ = fs::remove_file(&probe);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    crate::sys::system::restrict(&mut options, false);
    let result = options.open(&probe).and_then(|_| fs::remove_file(&probe));
    result.map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "{}: {e}: the enrollment's state directory must be writable, or renewals, \
                 blocklist updates and removals never apply (with systemd: StateDirectory= or \
                 ReadWritePaths=; in a container: a writable mount)",
                dir.display()
            ),
        )
    })
}

pub fn exists(dir: &Path) -> bool {
    path(dir, BUNDLE).exists() || path(dir, KEY).exists()
}

/// Load the state, finishing a renewal whose bundle was stored.
pub fn load(dir: &Path) -> io::Result<Loaded> {
    let bundle_path = path(dir, BUNDLE);
    let text = fs::read_to_string(&bundle_path)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", bundle_path.display())))?;
    let bundle =
        decode_bundle(&text).map_err(|e| invalid(format!("{}: {e}", bundle_path.display())))?;
    let Some(network) = &bundle.bundle().network else {
        return Ok(Loaded::Removed);
    };
    // the stored bundle must still pass the checks it passed when stored
    let certified = &network.certificate.tbs().public_key;
    let keys = [certified];
    bundle
        .check(&crate::enroll::message::Expect {
            cas: Signers::Own,
            server: &bundle.bundle().server,
            device: None,
            serial: None,
            keys: &keys,
            now: 0,
            // checked when it was stored
            networks: crate::enroll::message::Networks::Any,
        })
        .map_err(|e| invalid(format!("{}: {e:?}", bundle_path.display())))?;
    let key = read_key(dir, KEY)?;
    let new_key = read_key(dir, NEW_KEY)?;
    match (key, new_key) {
        (_, Some(new_key)) if new_key.public_key() == certified => {
            fs::rename(path(dir, NEW_KEY), path(dir, KEY))?;
            Ok(Loaded::Active {
                key: new_key,
                new_key: None,
                bundle,
            })
        }
        (Some(key), new_key) if key.public_key() == certified => Ok(Loaded::Active {
            key,
            new_key,
            bundle,
        }),
        _ => Err(invalid(format!(
            "{}: the bundle's certificate isn't for the stored key",
            dir.display()
        ))),
    }
}

/// Store a finished enrollment.
pub fn store_enrollment(dir: &Path, key: &SigningKey, bundle: &SignedBundle) -> io::Result<()> {
    secure(dir)?;
    let _ = fs::remove_file(path(dir, NEW_KEY));
    write(
        dir,
        KEY,
        encode_key(LABEL_PRIVATE_KEY, key).as_bytes(),
        true,
    )?;
    store_bundle(dir, bundle)
}

/// Store the new key of a renewal, before sending it.
pub fn store_new_key(dir: &Path, key: &SigningKey) -> io::Result<()> {
    write(
        dir,
        NEW_KEY,
        encode_key(LABEL_PRIVATE_KEY, key).as_bytes(),
        true,
    )
}

/// The network's name: that of the CA that signed the certificate, else
/// of any CA with one (the server's setup names it).
pub fn network_name(bundle: &SignedBundle) -> Option<String> {
    let network = bundle.bundle().network.as_ref()?;
    let issuer = network.certificate.issuer();
    network
        .cas
        .iter()
        .find(|ca| Some(&ca.public_key.fingerprint()) == issuer)
        .and_then(|ca| ca.name.clone())
        .or_else(|| network.cas.iter().find_map(|ca| ca.name.clone()))
}

/// Whether `bundle` has a certificate that hasn't expired at `now`.
pub fn certificate_valid(bundle: &SignedBundle, now: u64) -> bool {
    bundle
        .bundle()
        .network
        .as_ref()
        .is_some_and(|n| n.certificate.tbs().not_after > now)
}

/// Check a bundle from the server (as the client did) against the stored
/// state, and store it: for the parent of a sandboxed node, which doesn't
/// trust the node's checks. Returns it.
pub fn store_checked(dir: &Path, bytes: &[u8], now: u64) -> io::Result<SignedBundle> {
    let Loaded::Active {
        key,
        new_key,
        bundle: current,
    } = load(dir)?
    else {
        return Err(invalid("the device was removed already".into()));
    };
    let bundle = SignedBundle::decode(bytes).map_err(|e| invalid(format!("{e:?}")))?;
    let current = current.bundle();
    let cas = current.network.as_ref().map_or(&[][..], |n| &n.cas);
    let mut keys = vec![key.public_key()];
    keys.extend(new_key.as_ref().map(SigningKey::public_key));
    let pinned = current
        .network
        .as_ref()
        .map(|n| networks(n.certificate.tbs()));
    bundle
        .check(&crate::enroll::message::Expect {
            cas: Signers::These(cas),
            server: &current.server,
            device: Some(&current.device),
            serial: Some(current.serial),
            keys: &keys,
            now,
            networks: pinned.as_deref().map_or(Networks::Any, Networks::Same),
        })
        .map_err(|e| invalid(format!("the new bundle: {e:?}")))?;
    store_bundle(dir, &bundle)?;
    Ok(bundle)
}

/// Store a new bundle (already checked). If its certificate is for the new
/// key, the renewal is finished: the new key becomes the key. If it's a
/// removal, the keys are deleted.
pub fn store_bundle(dir: &Path, bundle: &SignedBundle) -> io::Result<()> {
    write(dir, BUNDLE, encode_bundle(bundle).as_bytes(), false)?;
    match &bundle.bundle().network {
        None => {
            for name in [KEY, NEW_KEY] {
                match fs::remove_file(path(dir, name)) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                    _ => {}
                }
            }
        }
        Some(network) => {
            if let Some(new_key) = read_key(dir, NEW_KEY)?
                && new_key.public_key() == &network.certificate.tbs().public_key
            {
                fs::rename(path(dir, NEW_KEY), path(dir, KEY))?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        controlplane::cert::{Certificate, Tbs, TrustAnchor},
        enroll::message::{Bundle, Network},
    };

    fn bundle(ca: &SigningKey, key: &SigningKey, serial: u64, removed: bool) -> SignedBundle {
        let anchor = TrustAnchor {
            public_key: ca.public_key().clone(),
            name: None,
            not_after: None,
        };
        let certificate = Certificate::issue(
            Tbs {
                name: "laptop".into(),
                addresses: vec!["fd00::5/64".parse().unwrap()],
                groups: vec![],
                segments: vec![],
                issued_at: 0,
                not_after: 100,
                public_key: key.public_key().clone(),
            },
            ca,
        );
        SignedBundle::issue(
            Bundle {
                server: "https://weft.example.com".into(),
                device: vec![1],
                serial,
                issued_at: 0,
                expires: 100,
                network: (!removed).then(|| Network {
                    certificate,
                    cas: vec![anchor],
                    blocked: vec![],
                    lighthouses: vec![],
                    relays: vec![],
                    hosts: vec![],
                    dns_forward: Vec::new(),
                    routes: Vec::new(),
                    renew_after: 50,
                    poll_interval: 3600,
                }),
                notices: vec![],
            },
            ca,
        )
        .unwrap()
    }

    fn dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "weft-state-test-{}-{}",
            std::process::id(),
            hex::random()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn read_only_state_directories_are_refused() {
        let dir = dir();
        check_writable(&dir).unwrap();
        assert!(!dir.join(".write-check.tmp").exists());
        #[cfg(unix)]
        if !nix::unistd::geteuid().is_root() {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
            let e = check_writable(&dir).unwrap_err();
            assert!(e.to_string().contains("must be writable"), "{e}");
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    mod hex {
        pub fn random() -> String {
            let mut b = [0u8; 8];
            aws_lc_rs::rand::fill(&mut b).unwrap();
            crate::enroll::message::hex(&b)
        }
    }

    #[test]
    fn enroll_renew_and_remove() {
        let dir = dir();
        let ca = SigningKey::generate();
        let key = SigningKey::generate();
        store_enrollment(&dir, &key, &bundle(&ca, &key, 1, false)).unwrap();
        let Loaded::Active { key: loaded, .. } = load(&dir).unwrap() else {
            panic!()
        };
        assert_eq!(loaded.public_key(), key.public_key());

        // a renewal interrupted after storing the new key
        let new_key = SigningKey::generate();
        store_new_key(&dir, &new_key).unwrap();
        let Loaded::Active {
            key: loaded,
            new_key: Some(pending),
            ..
        } = load(&dir).unwrap()
        else {
            panic!()
        };
        assert_eq!(loaded.public_key(), key.public_key());
        assert_eq!(pending.public_key(), new_key.public_key());

        // the new bundle finishes it
        store_bundle(&dir, &bundle(&ca, &new_key, 2, false)).unwrap();
        let Loaded::Active {
            key: loaded,
            new_key: None,
            ..
        } = load(&dir).unwrap()
        else {
            panic!()
        };
        assert_eq!(loaded.public_key(), new_key.public_key());

        // the bundle stored, but not the rename: load finishes it
        let newer = SigningKey::generate();
        store_new_key(&dir, &newer).unwrap();
        write(
            &dir,
            BUNDLE,
            encode_bundle(&bundle(&ca, &newer, 3, false)).as_bytes(),
            false,
        )
        .unwrap();
        let Loaded::Active { key: loaded, .. } = load(&dir).unwrap() else {
            panic!()
        };
        assert_eq!(loaded.public_key(), newer.public_key());
        assert!(!path(&dir, NEW_KEY).exists());

        store_bundle(&dir, &bundle(&ca, &newer, 4, true)).unwrap();
        assert!(matches!(load(&dir).unwrap(), Loaded::Removed));
        assert!(!path(&dir, KEY).exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_bundle_for_another_key_is_an_error() {
        let dir = dir();
        let ca = SigningKey::generate();
        let key = SigningKey::generate();
        let other = SigningKey::generate();
        store_enrollment(&dir, &key, &bundle(&ca, &other, 1, false)).unwrap();
        assert!(load(&dir).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}

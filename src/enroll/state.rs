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
//!
//! Beside them, the user's decisions on what the network offers and may do
//! (see `Decisions`), which only the user changes.

use std::{
    fs, io,
    io::Write,
    path::{Path, PathBuf},
};

use crate::{
    controlplane::sign::SigningKey,
    enroll::{
        message::{Networks, SignedBundle, Signers, networks},
        segments::{self, Forward},
    },
    node::{
        files::{LABEL_PRIVATE_KEY, decode_key, decode_pem, encode_key, encode_pem, read_secret},
        resolver::zones,
    },
    util::prefix::Prefix,
};

pub const LABEL_BUNDLE: &str = "WEFT BUNDLE";

pub const KEY: &str = "key";
pub const NEW_KEY: &str = "new-key";
pub const BUNDLE: &str = "bundle";
pub const DECISIONS: &str = "accepted.toml";
/// All of them, as `read_files` reads them.
pub const FILES: [&str; 4] = [BUNDLE, KEY, NEW_KEY, DECISIONS];

/// Which of the routes in its bundles the device uses (see "Routes" in
/// docs/enrollment.md): those the user accepted, not those they rejected,
/// and none they haven't decided on yet. By prefix: the network's gateway
/// may change, the decision stays.
///
/// The same for what its segments carry (see "Segments" there): by segment
/// and destination; and for its DNS zones (see "Split DNS" there): by name,
/// whatever servers they have.
///
/// And whether it's a machine (see "Machines" there).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Decisions {
    /// The user agreed, when enrolling, that the server manages the
    /// device's firewall: only then do the rules in its bundles count, and
    /// routes that aren't decided on are accepted. The server can't set
    /// it, and only enrolling again changes it.
    pub machine: bool,
    pub accepted_routes: Vec<Prefix>,
    pub rejected_routes: Vec<Prefix>,
    pub accepted_segments: Vec<Carried>,
    pub rejected_segments: Vec<Carried>,
    pub accepted_zones: Vec<Zone>,
    pub rejected_zones: Vec<Zone>,
}

/// A split-DNS zone's name, e.g. `internal`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Zone(String);

impl std::str::FromStr for Zone {
    type Err = String;

    /// Also as people write it: in any case, and with a trailing dot.
    fn from_str(text: &str) -> Result<Zone, String> {
        let name = text.strip_suffix('.').unwrap_or(text).to_ascii_lowercase();
        match zones::is_valid(&name) {
            true => Ok(Zone(name)),
            false => Err(format!("{text:?} isn't a DNS zone ({})", zones::SYNTAX)),
        }
    }
}

impl std::fmt::Display for Zone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A destination a segment carries, e.g. `friends=224.0.0.167:53317`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Carried {
    pub segment: String,
    pub destination: Forward,
}

impl std::str::FromStr for Carried {
    type Err = String;

    fn from_str(text: &str) -> Result<Carried, String> {
        let (segment, destination) = text
            .split_once('=')
            .ok_or_else(|| format!("{text:?} isn't <segment>=<destination>"))?;
        segments::check_name(segment)?;
        Ok(Carried {
            segment: segment.to_owned(),
            destination: destination.parse()?,
        })
    }
}

impl std::fmt::Display for Carried {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}={}", self.segment, self.destination)
    }
}

/// `Decisions` in the file.
#[derive(serde::Serialize, serde::Deserialize)]
struct DecisionsFile {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    machine: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    accepted_routes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rejected_routes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    accepted_segments: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rejected_segments: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    accepted_zones: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rejected_zones: Vec<String>,
}

/// What the user decided on a route, a zone, or what a segment carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Accepted,
    Rejected,
    Undecided,
}

impl Decisions {
    /// The file's text; entries that aren't what they should be are left out,
    /// with a warning (a mistake in the file mustn't keep the node from running).
    pub fn parse(text: &str) -> Result<Decisions, String> {
        let file: DecisionsFile = toml::from_str(text).map_err(|e| e.to_string())?;
        fn entries<T: std::str::FromStr<Err = String>>(list: Vec<String>) -> Vec<T> {
            list.into_iter()
                .filter_map(|text| {
                    text.parse()
                        .inspect_err(|e| {
                            log::warn!(entry = text.as_str(), error:% = e; "left out an entry of accepted.toml");
                        })
                        .ok()
                })
                .collect()
        }
        let prefixes = |list| {
            let prefixes = entries::<Prefix>(list).into_iter();
            prefixes.map(Prefix::network).collect()
        };
        Ok(Decisions {
            machine: file.machine,
            accepted_routes: prefixes(file.accepted_routes),
            rejected_routes: prefixes(file.rejected_routes),
            accepted_segments: entries(file.accepted_segments),
            rejected_segments: entries(file.rejected_segments),
            accepted_zones: entries(file.accepted_zones),
            rejected_zones: entries(file.rejected_zones),
        })
    }

    /// Read them from `dir` (none decided without the file).
    pub fn load(dir: &Path) -> io::Result<Decisions> {
        let file = path(dir, DECISIONS);
        match fs::read_to_string(&file) {
            Ok(text) => {
                Decisions::parse(&text).map_err(|e| invalid(format!("{}: {e}", file.display())))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Decisions::default()),
            Err(e) => Err(io::Error::new(e.kind(), format!("{}: {e}", file.display()))),
        }
    }

    /// Store them in `dir`, atomically.
    pub fn store(&self, dir: &Path) -> io::Result<()> {
        let text = format!(
            "# Which of the network's routes and DNS zones, and of what its segments carry,\n\
             # this device uses: weft accept and weft reject\n\
             # write this file. machine: weft enroll wrote it, enroll again to change it.\n{}",
            self.text()
        );
        write(dir, DECISIONS, text.as_bytes(), OWNER_ONLY)
    }

    /// The file's text (without the comment), as `parse` reads it.
    pub fn text(&self) -> String {
        fn strings<T: ToString>(list: &[T]) -> Vec<String> {
            list.iter().map(T::to_string).collect()
        }
        let file = DecisionsFile {
            machine: self.machine,
            accepted_routes: strings(&self.accepted_routes),
            rejected_routes: strings(&self.rejected_routes),
            accepted_segments: strings(&self.accepted_segments),
            rejected_segments: strings(&self.rejected_segments),
            accepted_zones: strings(&self.accepted_zones),
            rejected_zones: strings(&self.rejected_zones),
        };
        toml::to_string(&file).expect("strings serialize")
    }

    /// The decisions of a device that enrolls as a machine.
    pub fn machine() -> Decisions {
        Decisions {
            machine: true,
            ..Decisions::default()
        }
    }

    pub fn route(&self, prefix: Prefix) -> Decision {
        if self.rejected_routes.contains(&prefix) {
            Decision::Rejected
        } else if self.accepted_routes.contains(&prefix) {
            Decision::Accepted
        } else {
            Decision::Undecided
        }
    }

    /// Accept (or reject) the route to `prefix` from now on.
    pub fn decide_route(&mut self, prefix: Prefix, accept: bool) {
        self.accepted_routes.retain(|p| *p != prefix);
        self.rejected_routes.retain(|p| *p != prefix);
        match accept {
            true => self.accepted_routes.push(prefix),
            false => self.rejected_routes.push(prefix),
        }
    }

    pub fn carried(&self, carried: &Carried) -> Decision {
        if self.rejected_segments.contains(carried) {
            Decision::Rejected
        } else if self.accepted_segments.contains(carried) {
            Decision::Accepted
        } else {
            Decision::Undecided
        }
    }

    /// Accept (or reject) what a segment carries from now on.
    pub fn decide_carried(&mut self, carried: Carried, accept: bool) {
        self.accepted_segments.retain(|c| *c != carried);
        self.rejected_segments.retain(|c| *c != carried);
        match accept {
            true => self.accepted_segments.push(carried),
            false => self.rejected_segments.push(carried),
        }
    }

    /// By its name in lowercase, as in a bundle.
    pub fn zone(&self, zone: &str) -> Decision {
        if self.rejected_zones.iter().any(|z| z.0 == zone) {
            Decision::Rejected
        } else if self.accepted_zones.iter().any(|z| z.0 == zone) {
            Decision::Accepted
        } else {
            Decision::Undecided
        }
    }

    /// Accept (or reject) a DNS zone from now on.
    pub fn decide_zone(&mut self, zone: Zone, accept: bool) {
        self.accepted_zones.retain(|z| *z != zone);
        self.rejected_zones.retain(|z| *z != zone);
        match accept {
            true => self.accepted_zones.push(zone),
            false => self.rejected_zones.push(zone),
        }
    }
}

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

/// Whether the files that hold no keys (the bundle, and what the user
/// decided) are for their owner alone as well. On Unix: anyone on the
/// machine could read them otherwise, and with them who's in the network,
/// where its routes go, and a machine's firewall rules. Only Weft reads
/// them, as the user it runs as. On Windows the directory's access rights
/// keep others out (see `secure`).
const OWNER_ONLY: bool = cfg!(unix);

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

/// Store a finished enrollment, with what the user decided on it. Without
/// decisions, an earlier enrollment's go: what they allowed that network
/// (being its machine, above all) isn't allowed this one.
pub fn store_enrollment(
    dir: &Path,
    key: &SigningKey,
    bundle: &SignedBundle,
    decisions: Option<&Decisions>,
) -> io::Result<()> {
    secure(dir)?;
    let _ = fs::remove_file(path(dir, NEW_KEY));
    match decisions {
        Some(decisions) => decisions.store(dir)?,
        None => match fs::remove_file(path(dir, DECISIONS)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        },
    }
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
    write(dir, BUNDLE, encode_bundle(bundle).as_bytes(), OWNER_ONLY)?;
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

    #[test]
    fn decisions() {
        let dir = dir();
        assert_eq!(Decisions::load(&dir).unwrap(), Decisions::default());
        let mut decisions = Decisions::default();
        let (a, b) = (
            "10.77.0.0/16".parse().unwrap(),
            "fd77::/48".parse().unwrap(),
        );
        decisions.decide_route(a, true);
        decisions.decide_route(b, false);
        decisions.store(&dir).unwrap();
        let loaded = Decisions::load(&dir).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(loaded, decisions);
        assert_eq!(loaded.route(a), Decision::Accepted);
        assert_eq!(loaded.route(b), Decision::Rejected);
        assert_eq!(
            loaded.route("10.0.0.0/8".parse().unwrap()),
            Decision::Undecided
        );
        // changed minds
        decisions.decide_route(a, false);
        assert_eq!(decisions.route(a), Decision::Rejected);
        assert_eq!(decisions.accepted_routes, []);
        // what isn't a prefix is left out; host bits are dropped
        let parsed = Decisions::parse(
            "accepted_routes = [\"10.77.1.2/16\", \"nonsense\"]\nrejected_routes = []\n",
        )
        .unwrap();
        assert_eq!(parsed.accepted_routes, [a]);
        assert!(Decisions::parse("accepted_routes = 5").is_err());
        // what segments carry: by segment and destination
        let mut decisions = Decisions::default();
        let friends: Carried = "friends=224.0.0.167:53317".parse().unwrap();
        let tv: Carried = "tv 2=224.0.0.167:53317".parse().unwrap();
        decisions.decide_carried(friends.clone(), true);
        assert_eq!(decisions.carried(&tv), Decision::Undecided);
        decisions.decide_carried(tv.clone(), true);
        decisions.decide_carried(tv.clone(), false);
        assert_eq!(decisions.carried(&friends), Decision::Accepted);
        assert_eq!(decisions.carried(&tv), Decision::Rejected);
        assert_eq!(Decisions::parse(&decisions.text()), Ok(decisions));
        let parsed = Decisions::parse("accepted_segments = [\"a\", \"a=x\", \"a=ff02::fb\"]");
        assert_eq!(parsed.unwrap().accepted_segments.len(), 1);
        // zones: by name
        let mut decisions = Decisions::default();
        decisions.decide_zone("Internal.".parse().unwrap(), true);
        decisions.decide_zone("example.org".parse().unwrap(), true);
        decisions.decide_zone("example.org".parse().unwrap(), false);
        assert_eq!(decisions.zone("internal"), Decision::Accepted);
        assert_eq!(decisions.zone("a.internal"), Decision::Undecided);
        assert_eq!(decisions.zone("example.org"), Decision::Rejected);
        assert_eq!(Decisions::parse(&decisions.text()), Ok(decisions));
        let parsed = Decisions::parse("accepted_zones = [\"lan\", \"no zone\", \"\", \"a/b\"]");
        assert_eq!(parsed.unwrap().accepted_zones.len(), 1);
        // a machine stays one, whatever is decided on its routes
        let mut decisions = Decisions::machine();
        decisions.decide_route("10.0.0.0/8".parse().unwrap(), false);
        assert_eq!(Decisions::parse(&decisions.text()), Ok(decisions));
        assert!(!Decisions::parse("").unwrap().machine);
    }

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
                hostnames: vec![],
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
                    segments: Vec::new(),
                    renew_after: 50,
                    poll_interval: 3600,
                    machine: None,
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

    /// Dec 24 review: the bundle and the decisions say what the network
    /// looks like, and were readable by everyone on the machine.
    #[cfg(unix)]
    #[test]
    fn stored_files_are_the_owners_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = dir();
        let (shared, invite) = crate::enroll::client::tests::setup(1_000_000);
        let mut client = crate::enroll::client::Client::new(crate::enroll::client::tests::Direct(
            shared.clone(),
        ));
        let key = SigningKey::generate();
        let enrollment = client
            .enroll(&invite, key, "laptop", "linux", 1_000_000)
            .unwrap();
        let crate::enroll::client::Enrollment::Pending(pending) = enrollment else {
            panic!()
        };
        let code = {
            let (server, _) = &mut *shared.borrow_mut();
            let user = crate::enroll::client::tests::user();
            server
                .signed_in(&pending.enrollment, user, 1_000_000)
                .unwrap()
        };
        let bundle = client
            .collect(&pending, Some(&code), 1_000_000)
            .unwrap()
            .unwrap();
        store_bundle(&dir, &bundle).unwrap();
        Decisions::default().store(&dir).unwrap();
        for name in [BUNDLE, DECISIONS] {
            let mode = fs::metadata(dir.join(name)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{name}");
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
        store_enrollment(&dir, &key, &bundle(&ca, &key, 1, false), None).unwrap();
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

        // what an enrollment allowed its network doesn't outlive it
        let machine = Decisions::machine();
        let first = bundle(&ca, &key, 1, false);
        store_enrollment(&dir, &key, &first, Some(&machine)).unwrap();
        assert_eq!(Decisions::load(&dir).unwrap(), machine);
        store_enrollment(&dir, &key, &first, None).unwrap();
        assert_eq!(Decisions::load(&dir).unwrap(), Decisions::default());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The desktop service shows a network whose node may be renewing:
    /// it leaves the keys where they are.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn showing_a_network_finishes_no_renewal() {
        let dir = dir();
        let ca = SigningKey::generate();
        let key = SigningKey::generate();
        store_enrollment(&dir, &key, &bundle(&ca, &key, 1, false), None).unwrap();
        // the new bundle stored, but not the rename yet
        let new_key = SigningKey::generate();
        store_new_key(&dir, &new_key).unwrap();
        let renewed = bundle(&ca, &new_key, 2, false);
        write(&dir, BUNDLE, encode_bundle(&renewed).as_bytes(), false).unwrap();
        let text = format!("listen = \"[::]:0\"\nenrollment = {:?}\n", dir.display());
        let config = crate::node::config::Config::parse(&text).unwrap();
        let mut shown = crate::service::api::Network::default();
        crate::service::network::fill_from(&mut shown, config, false, None).unwrap();
        assert!(shown.enrollment.is_some());
        assert!(path(&dir, NEW_KEY).exists());
        // which the node does
        store_bundle(&dir, &renewed).unwrap();
        assert!(!path(&dir, NEW_KEY).exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_bundle_for_another_key_is_an_error() {
        let dir = dir();
        let ca = SigningKey::generate();
        let key = SigningKey::generate();
        let other = SigningKey::generate();
        store_enrollment(&dir, &key, &bundle(&ca, &other, 1, false), None).unwrap();
        assert!(load(&dir).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}

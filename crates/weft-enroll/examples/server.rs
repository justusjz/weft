//! A server of one's own, end to end in one process: the CA's key, the
//! server on `MemoryStorage`, and a device that enrolls with an
//! enrollment code and gets its bundle. `cargo run --example server
//! [<CA key file>]` (with a passphrase in WEFT_PASSPHRASE if it's
//! encrypted); without one, it makes a new CA.

use std::{
    error::Error,
    time::{SystemTime, UNIX_EPOCH},
};

use weft_enroll::{
    cert::TrustAnchor,
    files,
    message::{Answer, Body, Request, SignedBundle},
    server::{AddressRange, Check, Context, Directory, Grant, Server, Settings},
    sign::{MLDSA65_P384, SigningKey},
    storage::{MemoryStorage, Result},
};

/// Who may renew: a real server asks its identity provider (or its own
/// user database, in the same transaction `tx`).
struct Everyone;

impl<T> Directory<T> for Everyone {
    fn check(&mut self, _tx: &T, _user: &str) -> Result<Check> {
        Ok(Check::Allowed { groups: vec![] })
    }
}

fn main() -> std::result::Result<(), Box<dyn Error>> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();

    // the CA's key: from its file, as `weft ca` wrote it
    let ca = match std::env::args().nth(1) {
        Some(path) => files::decode_ca_key(&files::read_secret(path.as_ref())?, || {
            let passphrase = std::env::var("WEFT_PASSPHRASE").unwrap_or_default();
            Ok(passphrase.into_bytes().into())
        })?,
        None => SigningKey::generate_for(MLDSA65_P384)?,
    };
    let anchor = TrustAnchor {
        public_key: ca.public_key().clone(),
        name: Some("example".into()),
        not_after: None,
    };

    let url = "https://weft.example.com";
    let settings = Settings {
        url: url.into(),
        cas: vec![anchor],
        // devices get addresses in fd00:1::/48 (and so reach all of it),
        // allocated from fd00:1:0:2::/64 only; and one in 10.10.0.0/24
        networks: vec![
            AddressRange {
                network: "fd00:1::/48".parse()?,
                pool: Some("fd00:1:0:2::/64".parse()?),
            },
            AddressRange::new("10.10.0.0/24".parse()?),
        ],
        reserved: vec![],
        certificate_lifetime: 30 * 86400,
        bundle_lifetime: 7 * 86400,
        poll_interval: 3600,
        machine_poll_interval: 60,
        max_devices_per_user: 16,
        lighthouses: vec!["fd00:1::1".parse()?],
        relays: vec![],
        hosts: vec![(
            "fd00:1::1".parse()?,
            vec!["lighthouse.example.com:4242".into()],
        )],
        blocked: vec![],
        dns_forward: vec![],
        hostname_zone: None,
        routes: vec![],
        segments: vec![],
    };
    settings.check()?;
    let mut server = Server::new(settings, ca, Everyone, MemoryStorage::new())?;

    // an admin makes an invite with a code
    let grant = Grant {
        name: "printer".into(),
        groups: vec!["devices".into()],
        user: None,
        addresses: None,
        machine: false,
        expires: now + 86400,
    };
    // Err: what's wrong with the grant's fixed addresses
    let code = server.create_code(grant, now)??;
    println!("invite: {}", server.invite(Some(code.clone())).encode());

    // a device enrolls with it: what arrives as the body of a POST to
    // <url>/v1/enroll goes into `handle`, its answer goes back with status
    // 200 and Content-Type application/cbor
    let key = SigningKey::generate_for(MLDSA65_P384)?;
    let body = Body::Enroll {
        name: "printer".into(),
        platform: "linux".into(),
        code: Some(code),
        machine: false,
    };
    let mut request = Request::new(url, now, key.public_key(), body);
    let context = Context {
        now,
        ip: Some("192.0.2.7".parse()?),
    };
    let mut answer = server.handle(&request.sign(&key, None), &context);
    // the first request of a device carries no challenge: the server asks
    // for one, and the client sends the request again with it
    if let (Answer::Error { .. }, Some(challenge)) = Answer::decode_with(&answer)? {
        request.challenge = Some(challenge);
        answer = server.handle(&request.sign(&key, None), &context);
    }
    let Answer::Ok { bundle } = Answer::decode(&answer)? else {
        return Err("not enrolled".into());
    };
    let bundle = SignedBundle::decode(&bundle)?;
    println!("enrolled: {:?}", bundle.bundle());
    for device in server.devices()? {
        println!("device {}: {:?}", device.name, device.addresses);
    }
    // and every minute or so, upkeep
    server.maintain(now)?;
    Ok(())
}

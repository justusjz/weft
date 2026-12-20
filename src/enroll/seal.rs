//! The reference server's secrets in its database: the CA key, the OIDC
//! client secret and the users' refresh tokens, each sealed with
//! ChaCha20-Poly1305 under one random data key, with what it is (and whose)
//! as associated data, so that a sealed value can't stand in for another.
//!
//! The data key is in the database too (meta `data_key`), sealed under a
//! key derived from the secret file (`--secret-file`) with Argon2id: a
//! replica derives it once at its start, outside of any transaction. A
//! new secret only needs the data key sealed again.

use std::io;

use aws_lc_rs::{
    aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey},
    rand,
};
use zeroize::Zeroizing;

use crate::{node::files::KdfParams, util::cbor::Value};

/// The format of `data_key`; it fixes Argon2id (v1.3) and
/// ChaCha20-Poly1305.
const VERSION: u64 = 1;
const DATA_KEY_AAD: &[u8] = b"weft server data key v1";
/// Before each value's purpose in its associated data.
const VALUE_AAD: &[u8] = b"weft server sealed value v1\0";
const TAG_LEN: usize = 16;

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn aead(key: &[u8; 32]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).expect("valid key length"))
}

fn nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    rand::fill(&mut nonce).expect("system randomness unavailable");
    nonce
}

/// The data key: seals and opens values.
pub struct Sealer(LessSafeKey);

impl Sealer {
    /// A new data key, and it sealed under `secret` (for meta `data_key`).
    pub fn create(secret: &[u8], params: KdfParams) -> io::Result<(Sealer, Vec<u8>)> {
        let mut key = Zeroizing::new([0u8; 32]);
        rand::fill(&mut key[..]).expect("system randomness unavailable");
        let mut salt = [0u8; 16];
        rand::fill(&mut salt).expect("system randomness unavailable");
        let wrapping = params.derive(secret, &salt)?;
        let nonce = nonce();
        let mut data = Vec::with_capacity(32 + TAG_LEN);
        data.extend_from_slice(&key[..]);
        aead(&wrapping)
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(DATA_KEY_AAD),
                &mut data,
            )
            .expect("encryption can't fail");
        let wrapped = Value::map([
            ("version", VERSION.into()),
            ("memory_kib", u64::from(params.memory_kib).into()),
            ("iterations", u64::from(params.iterations).into()),
            ("parallelism", u64::from(params.parallelism).into()),
            ("salt", salt.as_slice().into()),
            ("nonce", nonce.as_slice().into()),
            ("ciphertext", data.as_slice().into()),
        ])
        .encode();
        Ok((Sealer(aead(&key)), wrapped))
    }

    /// The data key sealed in `wrapped` (from meta `data_key`), with the
    /// secret it was sealed under.
    pub fn unlock(wrapped: &[u8], secret: &[u8]) -> io::Result<Sealer> {
        let malformed = || invalid("the database's data key is malformed");
        let value = Value::decode(wrapped).ok_or_else(malformed)?;
        let f = value.fields().ok_or_else(malformed)?;
        if f.get("version").and_then(Value::as_uint::<u64>) != Some(VERSION) {
            return Err(invalid("the database's data key has an unknown version"));
        }
        let read = || {
            Some((
                KdfParams {
                    memory_kib: f.get("memory_kib")?.as_uint()?,
                    iterations: f.get("iterations")?.as_uint()?,
                    parallelism: f.get("parallelism")?.as_uint()?,
                },
                f.get("salt")?.as_bytes()?,
                <[u8; NONCE_LEN]>::try_from(f.get("nonce")?.as_bytes()?).ok()?,
                f.get("ciphertext")?.as_bytes()?,
            ))
        };
        let (params, salt, nonce, ciphertext) = read().ok_or_else(malformed)?;
        if !params.plausible() {
            return Err(invalid(format!(
                "the database's data key: implausible Argon2 parameters {params:?}"
            )));
        }
        let wrapping = params.derive(secret, salt)?;
        let mut data = Zeroizing::new(ciphertext.to_vec());
        let key = aead(&wrapping)
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(DATA_KEY_AAD),
                &mut data[..],
            )
            .map_err(|_| {
                invalid(
                    "can't open the database's data key: is --secret-file the one it was \
                     stored with?",
                )
            })?;
        let key: &[u8; 32] = (&*key).try_into().map_err(|_| malformed())?;
        Ok(Sealer(aead(key)))
    }

    /// A data key for tests.
    #[cfg(test)]
    pub fn random() -> Sealer {
        let mut key = [0u8; 32];
        rand::fill(&mut key).unwrap();
        Sealer(aead(&key))
    }

    fn aad(purpose: &[u8]) -> Vec<u8> {
        [VALUE_AAD, purpose].concat()
    }

    /// `plain` sealed, for `purpose` (what it is, and whose): a random
    /// nonce, the ciphertext and the tag.
    pub fn seal(&self, purpose: &[u8], plain: &[u8]) -> Vec<u8> {
        let nonce = nonce();
        let mut out = Vec::with_capacity(NONCE_LEN + plain.len() + TAG_LEN);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(plain);
        let tag = self
            .0
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(Sealer::aad(purpose)),
                &mut out[NONCE_LEN..],
            )
            .expect("encryption can't fail");
        out.extend_from_slice(tag.as_ref());
        out
    }

    /// What `seal` sealed for `purpose`; None if it's been changed, or was
    /// sealed for another purpose or under another key.
    pub fn open(&self, purpose: &[u8], sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let nonce = <[u8; NONCE_LEN]>::try_from(sealed.get(..NONCE_LEN)?).ok()?;
        let mut data = Zeroizing::new(sealed[NONCE_LEN..].to_vec());
        let len = self
            .0
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(Sealer::aad(purpose)),
                &mut data[..],
            )
            .ok()?
            .len();
        data.truncate(len);
        Some(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: KdfParams = KdfParams {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    };

    #[test]
    fn seal_and_open() {
        let (sealer, wrapped) = Sealer::create(b"secret", FAST).unwrap();
        let sealed = sealer.seal(b"token\0alice", b"r1");
        assert_eq!(&**sealer.open(b"token\0alice", &sealed).unwrap(), b"r1");
        // bound to its purpose, and whole
        assert!(sealer.open(b"token\0bob", &sealed).is_none());
        let mut changed = sealed.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(sealer.open(b"token\0alice", &changed).is_none());
        assert!(sealer.open(b"token\0alice", &sealed[..10]).is_none());
        // the same data key from the database, with the secret only
        let again = Sealer::unlock(&wrapped, b"secret").unwrap();
        assert_eq!(&**again.open(b"token\0alice", &sealed).unwrap(), b"r1");
        assert!(Sealer::unlock(&wrapped, b"other").is_err());
        assert!(Sealer::random().open(b"token\0alice", &sealed).is_none());
    }
}

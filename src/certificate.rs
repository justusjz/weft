use std::{
    cmp::min,
    net::Ipv6Addr,
    time::{Duration, SystemTime},
};

use base64::{Engine, prelude::BASE64_STANDARD};
use pqcrypto::{
    sign::mldsa65,
    traits::sign::{DetachedSignature, PublicKey},
};

pub struct Certificate {
    raw: Vec<u8>,
    pub ip: Ipv6Addr,
    pub not_after: SystemTime,
    pub public_key: mldsa65::PublicKey,
}

pub struct CertificateOptions {
    pub ip: Ipv6Addr,
    pub not_after: SystemTime,
    pub public_key: mldsa65::PublicKey,
}

impl Certificate {
    pub fn bytes() -> usize {
        return 24 + mldsa65::public_key_bytes() + mldsa65::signature_bytes();
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    pub fn sign(options: CertificateOptions, ca_secret_key: &mldsa65::SecretKey) -> Vec<u8> {
        let mut result = Vec::new();
        result.extend_from_slice(&options.ip.octets());
        result.extend_from_slice(&u64::to_le_bytes(
            options
                .not_after
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        ));
        result.extend_from_slice(options.public_key.as_bytes());
        let signature = mldsa65::detached_sign(&result, ca_secret_key);
        result.extend_from_slice(signature.as_bytes());
        result
    }

    pub fn from_bytes(bytes: &[u8], ca_public_key: &mldsa65::PublicKey) -> Certificate {
        let ip = Ipv6Addr::from_octets(bytes[0..16].try_into().unwrap());
        let not_after = SystemTime::UNIX_EPOCH
            + Duration::from_secs(u64::from_le_bytes(bytes[16..24].try_into().unwrap()));
        let mut offset = 24;
        let public_key =
            mldsa65::PublicKey::from_bytes(&bytes[offset..offset + mldsa65::public_key_bytes()])
                .unwrap();
        offset += mldsa65::public_key_bytes();
        let signature = mldsa65::DetachedSignature::from_bytes(
            &bytes[offset..offset + mldsa65::signature_bytes()],
        )
        .unwrap();
        if !mldsa65::verify_detached_signature(&signature, &bytes[0..offset], ca_public_key).is_ok()
        {
            panic!("invalid certificate signature");
        }
        Certificate {
            raw: bytes.to_vec(),
            ip,
            not_after,
            public_key,
        }
    }
}

pub fn encode_pem(data: &[u8], label: &str) -> String {
    let raw = BASE64_STANDARD.encode(data);
    let mut result = format!("----- BEGIN OVERLAY {} -----\n", label);
    let mut index = 0;
    while index < raw.len() {
        let chunk = &raw[index..min(index + 64, raw.len())];
        result += &format!("{}\n", chunk);
        index += 64;
    }
    result += &format!("----- END OVERLAY {} -----\n", label);
    result
}

pub fn decode_pem(data: &str, label: &str) -> Vec<u8> {
    let begin = format!("----- BEGIN OVERLAY {} -----\n", label);
    let end = format!("----- END OVERLAY {} -----\n", label);
    if !data.starts_with(&begin) || !data.ends_with(&end) {
        panic!("invalid PEM input: expected {}", label)
    }
    let stripped = &data[begin.len()..data.len() - end.len()].replace("\n", "");
    BASE64_STANDARD.decode(&stripped).unwrap()
}

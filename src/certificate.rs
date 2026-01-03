use std::{
    cmp::min,
    net::Ipv6Addr,
    time::{Duration, SystemTime},
};

use base64::{Engine, prelude::BASE64_STANDARD};

use crate::{hybrid, reader::Reader};

pub struct Certificate {
    raw: Vec<u8>,
    pub ip: Ipv6Addr,
    pub not_after: SystemTime,
    pub public_key: hybrid::SignaturePublicKey,
}

pub struct CertificateOptions {
    pub ip: Ipv6Addr,
    pub not_after: SystemTime,
    pub public_key: hybrid::SignaturePublicKey,
}

impl Certificate {
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    pub fn sign(
        options: CertificateOptions,
        ca_secret_key: &hybrid::SignatureSecretKey,
    ) -> Vec<u8> {
        let mut result = Vec::new();
        result.extend_from_slice(&options.ip.octets());
        result.extend_from_slice(&u64::to_le_bytes(
            options
                .not_after
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        ));
        result.extend_from_slice(&options.public_key.as_bytes());
        let signature = ca_secret_key.sign(&result);
        result.extend_from_slice(&signature);
        result
    }

    pub fn from_bytes(bytes: &[u8], ca_public_key: &hybrid::SignaturePublicKey) -> Certificate {
        let mut reader = Reader::new(bytes);
        let ip = Ipv6Addr::from_octets(reader.read(16).try_into().unwrap());
        let not_after = SystemTime::UNIX_EPOCH
            + Duration::from_secs(u64::from_le_bytes(reader.read(8).try_into().unwrap()));
        if not_after.lt(&SystemTime::now()) {
            panic!("certificate is expired")
        }
        let public_key =
            hybrid::SignaturePublicKey::from_bytes(reader.read(hybrid::public_key_bytes()));
        let tbs = reader.read_up_to_here();
        let signature = reader.read(hybrid::signature_bytes());
        if !ca_public_key.verify(signature, tbs).is_ok() {
            panic!("invalid certificate signature")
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

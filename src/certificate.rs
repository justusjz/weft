use std::{
    net::Ipv6Addr,
    time::{Duration, SystemTime},
};

use crate::{
    hybrid,
    pem::{decode_pem, encode_pem},
    reader::Reader,
};

/// A parsed certificate, including the raw certificate data.
#[derive(PartialEq)]
pub struct Certificate {
    raw: Vec<u8>,
    pub ip: Ipv6Addr,
    pub not_after: SystemTime,
    pub public_key: hybrid::SignaturePublicKey,
}

/// All certificate contents, but without a signature.
pub struct CertificateOptions {
    pub ip: Ipv6Addr,
    pub not_after: SystemTime,
    pub public_key: hybrid::SignaturePublicKey,
}

#[derive(Debug)]
pub enum CertificateError {
    InvalidEncoding,
    InvalidSignature,
    Expired,
}

impl Certificate {
    /// Serialize this certificate as raw bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// Use the given certificate `options` and the CA secret key
    /// to construct a signed certificate.
    pub fn sign(
        options: CertificateOptions,
        ca_secret_key: &hybrid::SignatureSecretKey,
    ) -> Certificate {
        let mut result = Vec::new();
        // append raw certificate data to byte vector
        result.extend_from_slice(&options.ip.octets());
        result.extend_from_slice(&u64::to_le_bytes(
            options
                .not_after
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        ));
        result.extend_from_slice(&options.public_key.as_bytes());
        // sign everything up to here
        let signature = ca_secret_key.sign(&result);
        // and finally append the signature itself to the certificate
        result.extend_from_slice(&signature);
        Certificate {
            ip: options.ip,
            not_after: options.not_after,
            public_key: options.public_key,
            raw: result,
        }
    }

    /// Parse `bytes` as a certificate, and validate it using `ca_public_key`. If the certificate
    /// does not have a valid signature or is expired, this function panics.
    pub fn from_bytes(
        bytes: &[u8],
        ca_public_key: &hybrid::SignaturePublicKey,
    ) -> Result<Certificate, CertificateError> {
        // read the raw certificate data first
        // TODO: this won't work easily once we have dynamically sized fields (e.g., group names)
        let mut reader = Reader::new(bytes);
        let ip_bytes = match reader.read(16) {
            Some(bytes) => bytes,
            None => return Err(CertificateError::InvalidEncoding),
        };
        let not_after_bytes = match reader.read(8) {
            Some(bytes) => bytes,
            None => return Err(CertificateError::InvalidEncoding),
        };
        // unwrap here is safe, because ip_bytes and not_after_bytes always contain exactly 16 bytes
        let ip = Ipv6Addr::from_octets(ip_bytes.try_into().unwrap());
        let not_after = SystemTime::UNIX_EPOCH
            + Duration::from_secs(u64::from_le_bytes(not_after_bytes.try_into().unwrap()));
        if not_after.lt(&SystemTime::now()) {
            return Err(CertificateError::Expired);
        }

        let public_key_bytes = match reader.read(hybrid::signature_public_key_bytes()) {
            Some(bytes) => bytes,
            None => return Err(CertificateError::InvalidEncoding),
        };
        let public_key = match hybrid::SignaturePublicKey::from_bytes(public_key_bytes) {
            Ok(pk) => pk,
            Err(_) => return Err(CertificateError::InvalidEncoding),
        };

        // all data up to here is the To-Be-Signed part of the certificate
        let tbs = reader.read_up_to_here();
        let signature = match reader.read(hybrid::signature_bytes()) {
            Some(bytes) => bytes,
            None => return Err(CertificateError::InvalidEncoding),
        };
        // verify the certificate's signature against the CA public key
        if !ca_public_key.verify(signature, tbs).is_ok() {
            return Err(CertificateError::InvalidSignature);
        }
        Ok(Certificate {
            raw: bytes.to_vec(),
            ip,
            not_after,
            public_key,
        })
    }

    /// Parse a PEM-encoded certificate. Panics if the certificate is not valid or expired.
    pub fn from_pem(
        pem: &str,
        ca_public_key: &hybrid::SignaturePublicKey,
    ) -> Result<Certificate, CertificateError> {
        let bytes = match decode_pem(pem, "CERTIFICATE") {
            Ok(bytes) => bytes,
            Err(_) => return Err(CertificateError::InvalidEncoding),
        };
        Certificate::from_bytes(&bytes, ca_public_key)
    }

    /// Encode the certificate as PEM.
    pub fn as_pem(&self) -> String {
        encode_pem(&self.as_bytes(), "CERTIFICATE")
    }
}

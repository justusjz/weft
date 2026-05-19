use std::{net::Ipv6Addr, time::SystemTime};

use serde::{Deserialize, Serialize};

use crate::{
    hybrid,
    pem::{decode_pem, encode_pem},
};

const CERTIFICATE_V1: u8 = 1;

#[derive(Serialize, Deserialize)]
pub struct RawCertificateTBS {
    pub ip: Ipv6Addr,
    pub not_after: SystemTime,
    pub groups: Vec<String>,
    #[serde(with = "serde_bytes")]
    pub public_key: Vec<u8>,
}

pub struct CertificateTBS {
    pub ip: Ipv6Addr,
    pub not_after: SystemTime,
    pub groups: Vec<String>,
    pub public_key: hybrid::SignaturePublicKey,
}

#[derive(Serialize, Deserialize)]
pub struct Certificate {
    pub envelope_version: u8,
    #[serde(with = "serde_bytes")]
    pub tbs: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

#[derive(Debug)]
pub enum CertificateError {
    InvalidEncoding,
    InvalidSignature,
    Expired,
}

impl Certificate {
    /// Serialize this certificate as raw bytes.
    pub fn as_bytes(&self) -> Vec<u8> {
        let mut cert = Vec::new();
        ciborium::into_writer(self, &mut cert).unwrap();
        cert
    }

    /// Use the given certificate `options` and the CA secret key
    /// to construct a signed certificate.
    pub fn sign(
        options: CertificateTBS,
        ca_secret_key: &hybrid::SignatureSecretKey,
    ) -> Certificate {
        let mut tbs = Vec::new();
        ciborium::into_writer(
            &RawCertificateTBS {
                ip: options.ip,
                not_after: options.not_after,
                groups: options.groups,
                public_key: options.public_key.as_bytes(),
            },
            &mut tbs,
        )
        .unwrap();
        let signature = ca_secret_key.sign(&tbs);
        Certificate {
            envelope_version: CERTIFICATE_V1,
            tbs,
            signature,
        }
    }

    /// Parse `bytes` as a certificate, and validate it using `ca_public_key`. If the certificate
    /// does not have a valid signature or is expired, this function panics.
    pub fn from_bytes(
        bytes: &[u8],
        ca_public_key: &hybrid::SignaturePublicKey,
    ) -> Result<CertificateTBS, CertificateError> {
        let cert: Certificate = match ciborium::from_reader(bytes) {
            Ok(cert) => cert,
            Err(_) => return Err(CertificateError::InvalidEncoding),
        };
        // verify the certificate's signature against the CA public key
        if !ca_public_key.verify(&cert.signature, &cert.tbs).is_ok() {
            return Err(CertificateError::InvalidSignature);
        }
        let tbs: RawCertificateTBS = match ciborium::from_reader(&cert.tbs as &[u8]) {
            Ok(tbs) => tbs,
            Err(_) => return Err(CertificateError::InvalidEncoding),
        };
        if tbs.not_after.lt(&SystemTime::now()) {
            return Err(CertificateError::Expired);
        }
        let public_key = match hybrid::SignaturePublicKey::from_bytes(&tbs.public_key) {
            Ok(pk) => pk,
            Err(_) => return Err(CertificateError::InvalidEncoding),
        };
        Ok(CertificateTBS {
            ip: tbs.ip,
            not_after: tbs.not_after,
            groups: tbs.groups,
            public_key,
        })
    }

    /// Parse a PEM-encoded certificate. Panics if the certificate is not valid or expired.
    pub fn from_pem(
        pem: &str,
        ca_public_key: &hybrid::SignaturePublicKey,
    ) -> Result<CertificateTBS, CertificateError> {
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

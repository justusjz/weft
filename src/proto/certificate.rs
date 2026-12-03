use std::{net::Ipv6Addr, time::SystemTime};

use serde::{Deserialize, Serialize};

use crate::crypto::{SigningKey, VerifyingKey};

#[derive(Serialize, Deserialize)]
pub struct CertificateTBS {
    pub ip: Ipv6Addr,
    pub not_after: SystemTime,
    pub groups: Vec<String>,
    pub verifying_key: VerifyingKey,
}

#[derive(Serialize, Deserialize)]
pub struct Certificate {
    pub tbs: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub sig: Vec<u8>,
}

impl Certificate {
    pub fn sign(tbs: CertificateTBS, ca_key: &SigningKey) -> Certificate {
        let mut tbs_bytes = Vec::new();
        ciborium::into_writer(&tbs, &mut tbs_bytes).unwrap();
        let sig = ca_key.sign(&tbs_bytes);
        Certificate {
            tbs: tbs_bytes,
            sig: sig,
        }
    }

    pub fn verify(&self, ca_key: &VerifyingKey) -> Result<CertificateTBS, String> {
        if !ca_key.verify(&self.tbs, &self.sig) {
            return Err("Invalid certificate signature".to_owned());
        }
        let tbs: CertificateTBS =
            ciborium::from_reader(self.tbs.as_slice()).map_err(|e| e.to_string())?;
        // BUG(handshake): comparison is inverted, this rejects valid and accepts
        // expired certificates. Must be `tbs.not_after < SystemTime::now()`.
        if tbs.not_after > SystemTime::now() {
            return Err("Certificate expired".to_owned());
        }
        Ok(tbs)
    }
}

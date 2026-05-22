use std::net::{Ipv6Addr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::packet::INNER_PACKET_TYPE_MSG;

#[derive(Serialize, Deserialize)]
pub enum ControlMessage {
    #[serde(rename = "lighthouse-ping")]
    LighthousePing,
    #[serde(rename = "lighthouse-query")]
    LighthouseQuery { overlay_ip: Ipv6Addr },
    #[serde(rename = "lighthouse-response")]
    LighthouseResponse {
        overlay_ip: Ipv6Addr,
        addrs: Vec<SocketAddr>,
    },
}

impl ControlMessage {
    pub fn decode(bytes: &[u8]) -> Result<ControlMessage, ()> {
        let msg: ControlMessage = match ciborium::from_reader(bytes) {
            Ok(msg) => msg,
            Err(_) => return Err(()),
        };
        Ok(msg)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut result = Vec::new();
        ciborium::into_writer(&self, &mut result).unwrap();
        result.insert(0, INNER_PACKET_TYPE_MSG);
        result
    }
}

use std::net::{SocketAddr, UdpSocket};

use chacha20poly1305::{KeyInit, aead::Aead};

use crate::{packet::OUTER_PACKET_TYPE_DATA, tunnel::HandshakeReadyState};

/// Encapsulate `packet` using the keys in `ready_state` and send it
/// to `underlay_addr` via the `udp` socket.
pub fn encapsulate_packet(
    packet: &[u8],
    udp: &UdpSocket,
    ready_state: &mut HandshakeReadyState,
    underlay_addr: SocketAddr,
) {
    let cipher = chacha20poly1305::ChaCha20Poly1305::new(&ready_state.local_key);
    let counter = ready_state.counter;
    ready_state.counter += 1;
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[4..12].copy_from_slice(&u64::to_le_bytes(counter));
    let nonce = chacha20poly1305::Nonce::from_slice(&nonce_bytes);
    let encrypted = cipher.encrypt(nonce, packet.as_ref()).unwrap();
    let mut packet = Vec::<u8>::new();
    // packet type
    packet.push(OUTER_PACKET_TYPE_DATA);
    // reserved
    packet.push(0);
    packet.push(0);
    packet.push(0);
    // tunnel ID
    packet.extend_from_slice(&ready_state.remote_tunnel_id.to_le_bytes());
    // nonce
    packet.extend_from_slice(&counter.to_le_bytes());
    // actual data
    // TODO: we can eliminate this copy here
    packet.extend_from_slice(&encrypted);
    udp.send_to(&packet, underlay_addr).unwrap();
}

pub fn decapsulate_packet(packet: &[u8], ready_state: &mut HandshakeReadyState) -> Option<Vec<u8>> {
    let counter = u64::from_le_bytes(packet[8..16].try_into().unwrap());
    if !ready_state.replay_window.is_fresh(counter) {
        return None;
    }
    let cipher = chacha20poly1305::ChaCha20Poly1305::new(&ready_state.remote_key);
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[4..12].copy_from_slice(&u64::to_le_bytes(counter));
    let nonce = chacha20poly1305::Nonce::from_slice(&nonce_bytes);
    let content = match cipher.decrypt(nonce, &packet[16..]) {
        Ok(content) => content,
        _ => {
            return None;
        }
    };
    ready_state.replay_window.mark(counter);
    Some(content)
}

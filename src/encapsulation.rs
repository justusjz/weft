use std::net::{Ipv6Addr, SocketAddr, UdpSocket};

use chacha20poly1305::{KeyInit, aead::Aead};
use tun_rs::SyncDevice;

use crate::{HandshakeReadyState, Ipv6Packet, replay::ReplayWindow};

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
    packet.push(5);
    // reserved
    packet.push(0);
    packet.push(0);
    packet.push(0);
    // tunnel ID
    packet.extend_from_slice(&u32::to_le_bytes(ready_state.remote_tunnel_id));
    // nonce
    packet.extend_from_slice(&u64::to_le_bytes(counter));
    // actual data
    packet.extend_from_slice(&encrypted);
    udp.send_to(&packet, underlay_addr).unwrap();
}

pub fn decapsulate_packet(
    packet: &[u8],
    tun: &SyncDevice,
    ready_state: &mut HandshakeReadyState,
    local_overlay_ip: Ipv6Addr,
) -> bool {
    let counter = u64::from_le_bytes(packet[8..16].try_into().unwrap());
    if !ready_state.replay_window.is_fresh(counter) {
        return true;
    }
    let cipher = chacha20poly1305::ChaCha20Poly1305::new(&ready_state.remote_key);
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[4..12].copy_from_slice(&u64::to_le_bytes(counter));
    let nonce = chacha20poly1305::Nonce::from_slice(&nonce_bytes);
    let content = cipher.decrypt(nonce, &packet[16..]).unwrap();
    if content.len() == 0 {
        // keepalive packet
        println!("debug: received keepalive from {}", ready_state.remote_ip);
        return true;
    }
    let packet = Ipv6Packet {
        src_addr: ready_state.remote_ip,
        dst_addr: local_overlay_ip,
        basic_header: &content[0..8],
        content: &content[8..],
    };
    tun.send(&packet.as_bytes()).unwrap();
    ready_state.replay_window.mark(counter);
    return false;
}

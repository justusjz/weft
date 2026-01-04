use std::net::{Ipv6Addr, SocketAddr, UdpSocket};

use chacha20poly1305::{KeyInit, aead::Aead};
use tun_rs::SyncDevice;

use crate::{Ipv6Packet, TunnelSharedSecret, replay::ReplayWindow};

pub fn encapsulate_packet(
    packet: &[u8],
    udp: &UdpSocket,
    shared_secret: &mut TunnelSharedSecret,
    underlay_addr: SocketAddr,
    remote_tunnel_id: u32,
) {
    let cipher = chacha20poly1305::ChaCha20Poly1305::new(&shared_secret.local_key);
    let counter = shared_secret.counter;
    shared_secret.counter += 1;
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
    packet.extend_from_slice(&u32::to_le_bytes(remote_tunnel_id));
    // nonce
    packet.extend_from_slice(&u64::to_le_bytes(counter));
    // actual data
    packet.extend_from_slice(&encrypted);
    udp.send_to(&packet, underlay_addr).unwrap();
}

pub fn decapsulate_packet(
    packet: &[u8],
    tun: &SyncDevice,
    shared_secret: &TunnelSharedSecret,
    local_overlay_ip: Ipv6Addr,
    replay_window: &mut ReplayWindow,
) {
    let counter = u64::from_le_bytes(packet[8..16].try_into().unwrap());
    if !replay_window.is_fresh(counter) {
        return;
    }
    let cipher = chacha20poly1305::ChaCha20Poly1305::new(&shared_secret.remote_key);
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[4..12].copy_from_slice(&u64::to_le_bytes(counter));
    let nonce = chacha20poly1305::Nonce::from_slice(&nonce_bytes);
    let content = cipher.decrypt(nonce, &packet[16..]).unwrap();
    let packet = Ipv6Packet {
        src_addr: shared_secret.remote_addr,
        dst_addr: local_overlay_ip,
        basic_header: &content[0..8],
        content: &content[8..],
    };
    tun.send(&packet.as_bytes()).unwrap();
    replay_window.mark(counter);
}

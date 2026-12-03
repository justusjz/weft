use std::{
    io::ErrorKind,
    net::{Ipv6Addr, SocketAddr, UdpSocket},
    str::FromStr,
    time::SystemTime,
};

use chacha20poly1305::{AeadInOut, Tag, aead::inout::InOutBuf};
use ml_dsa::KeyInit;
use polling::{Event, Events, Poller};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tun_rs::SyncDevice;

use crate::util::replay::ReplayWindow;

const UDP_KEY: usize = 1;
const TUN_KEY: usize = 2;
const SIGNAL_KEY: usize = 3;

fn make_udp_socket(addr: SocketAddr) -> UdpSocket {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP)).unwrap();
    socket.set_reuse_port(true).unwrap();
    socket.set_recv_buffer_size(8 << 20).unwrap();
    socket.set_nonblocking(true).unwrap();
    socket.bind(&SockAddr::from(addr)).unwrap();
    socket.into()
}

const OUTER_PACKET_TYPE_DATA: u8 = 3;

/*
 * 24 bytes buffer
 * 8 bytes outer header
 * 8 bytes inner header
 * n bytes payload
 * 16 bytes tag
 *
 * Copy inner header to 0..8, copy inferred source and destination
 * address to 8..40, the payload is already decrypted, so we can just
 * send 0..40+n via TUN, done.
 */

fn u24_from_le_bytes(data: &[u8; 3]) -> u32 {
    let bytes = [data[0], data[1], data[2], 0];
    u32::from_le_bytes(bytes)
}

struct ReceiveTunnel {
    not_after: SystemTime,
    replay_window: ReplayWindow,
    /// The shared key our peer uses to encrypt packets for us.
    key: chacha20poly1305::Key,
}

impl ReceiveTunnel {
    pub fn receive_packet<'a>(&self, data: &'a mut [u8]) -> bool {
        if self.not_after < SystemTime::now() || data.len() < 24 {
            // tunnel expired or packet too short
            return false;
        }
        // TODO: still the old 8-byte header with a 32-bit counter; moves to the
        // 16-byte header with a 64-bit counter (docs/wire-format.md) in the data plane rework
        let counter = u32::from_le_bytes(data[4..8].try_into().unwrap());
        if !self.replay_window.is_fresh(u64::from(counter)) {
            // packet with this counter was already received, drop it
            // this is just a cheap pre-check to prevent unnecessary work
            return false;
        }
        let cipher = chacha20poly1305::ChaCha20Poly1305::new(&self.key);
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[0..4].copy_from_slice(&u32::to_le_bytes(counter));
        let nonce = chacha20poly1305::Nonce::from(nonce_bytes);
        let (header, rest) = data.split_at_mut(8);
        let (payload, tag) = rest.split_at_mut(rest.len() - 16);
        let tag = Tag::try_from(&*tag).unwrap();
        match cipher.decrypt_inout_detached(&nonce, header, InOutBuf::from(&mut *payload), &tag) {
            Ok(()) => {}
            Err(_) => return false,
        };
        if !self.replay_window.mark(u64::from(counter)) {
            // packet with this counter was already received, drop it
            return false;
        }
        // TODO: where do we handle keepalives?
        return true;
    }
}

pub fn handle_incoming_packet(
    src_addr: &SocketAddr,
    data: &mut [u8],
    receive_tunnels: &[ReceiveTunnel],
    tun: &SyncDevice,
) {
    let outer_type = data[24];
    if outer_type == OUTER_PACKET_TYPE_DATA {
        let local_tunnel_id = u24_from_le_bytes(&data[25..28].try_into().unwrap()) as usize;
        if local_tunnel_id >= receive_tunnels.len() {
            // tunnel does not exist, drop packet
            return;
        }
        let tunnel = &receive_tunnels[local_tunnel_id];
        if !tunnel.receive_packet(&mut data[24..]) {
            return;
        }
        let inner_packet_type = data[32];
        if inner_packet_type & 0x10 == 0 {
            // only all zero (compressed IPv6) is supported for now
            assert_eq!(inner_packet_type & 0xf0, 0);
            // copy IPv6 header to beginning
            data.copy_within(32..40, 0);
            // fix up IPv6 version
            data[0] &= 0x0f;
            data[0] |= 0x60;
            // add IPv6 source and destination address
            let src_addr = Ipv6Addr::from_str("").unwrap();
            let dst_addr = Ipv6Addr::from_str("").unwrap();
            data[8..24].copy_from_slice(&src_addr.octets());
            data[24..40].copy_from_slice(&dst_addr.octets());
            // the decrypted data is already written to the right place,
            // we just need to cut off the auth tag
            tun.send(&data[0..data.len() - 16]).unwrap();
        }
    } else {
        // invalid packet, drop it
        return;
    }
}

pub fn handle_outgoing_packet() {}

pub fn run_worker(_id: usize, tun: SyncDevice) {
    tun.set_nonblocking(true).unwrap();
    let udp = make_udp_socket(SocketAddr::from_str("[::]:4242").unwrap());
    udp.set_nonblocking(true).unwrap();
    let poller = Poller::new().unwrap();
    unsafe {
        poller.add(&udp, Event::readable(UDP_KEY)).unwrap();
        poller.add(&tun, Event::readable(TUN_KEY)).unwrap();
    }
    let mut events = Events::new();
    loop {
        poller.wait(&mut events, None).unwrap();
        for ev in events.iter() {
            match ev.key {
                UDP_KEY => {
                    let mut buf = [0u8; 1524];
                    loop {
                        match udp.recv_from(&mut buf[24..]) {
                            Ok((len, src_addr)) => {
                                if len < 16 {
                                    continue;
                                }
                                handle_incoming_packet(&src_addr, &mut buf[..24 + len], &[], &tun);
                            }
                            Err(e) => {
                                if e.kind() == ErrorKind::WouldBlock {
                                    break;
                                }
                                panic!("error while reading UDP socket: {}", e)
                            }
                        }
                    }
                    poller.modify(&udp, Event::readable(UDP_KEY)).unwrap();
                }
                TUN_KEY => {
                    let mut buf: [u8; 1400] = [0; 1400];
                    loop {
                        match tun.recv(&mut buf) {
                            Ok(len) => {
                                // transmit this packet via UDP
                                handle_outgoing_packet();
                                /*let packet = Ipv6Packet::parse(&buf[0..len]);
                                let mut content = Vec::new();
                                content.push(
                                    INNER_PACKET_TYPE_DATA
                                        | (packet.basic_header[0] & !MASK_INNER_PACKET_TYPE),
                                );
                                content.extend_from_slice(&packet.basic_header[1..]);
                                content.extend_from_slice(packet.content);
                                tunnel_manager.send_packet(
                                    &packet.dst_addr,
                                    &content,
                                    true,
                                    &udp,
                                    &config,
                                );*/
                            }
                            Err(e) => {
                                if e.kind() == ErrorKind::WouldBlock {
                                    break;
                                }
                                panic!("error while reading TUN device: {}", e)
                            }
                        }
                    }
                    poller.modify(&tun, Event::readable(TUN_KEY)).unwrap();
                }
                _ => panic!("invalid poller key {}", ev.key),
            }
        }
    }
}

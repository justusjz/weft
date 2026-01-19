use chrono::{DateTime, Utc};
use core::net::SocketAddr;
use hkdf::Hkdf;
use polling::{Event, Events, Poller};
use rand_core::RngCore;
use sha2::Sha256;
use std::{
    collections::BTreeMap,
    fs,
    io::ErrorKind,
    net::{Ipv6Addr, UdpSocket},
    path::PathBuf,
    str::FromStr,
    time::{Duration, SystemTime},
};
use tun_rs::DeviceBuilder;

mod certificate;
mod config;
mod encapsulation;
mod hybrid;
mod pem;
mod reader;
mod reliable;
mod replay;
mod transcript;

use config::Config;

use crate::{
    certificate::{Certificate, CertificateOptions},
    encapsulation::{decapsulate_packet, encapsulate_packet},
    reader::Reader,
    reliable::{OutgoingPacket, PartialIncomingPacket},
    replay::ReplayWindow,
    transcript::Transcript,
};

use clap::Parser;
use clap::Subcommand;

#[derive(Parser)]
#[command(name = "overlay")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Run {
        #[arg(long)]
        config: PathBuf,
    },
    Ca,
    Sign {
        #[arg(long)]
        ip: String,
        #[arg(long)]
        duration: u32,
    },
    Print {
        #[arg(long)]
        path: String,
    },
}

struct Ipv6Packet<'a> {
    src_addr: Ipv6Addr,
    dst_addr: Ipv6Addr,
    basic_header: &'a [u8],
    content: &'a [u8],
}

impl<'a> Ipv6Packet<'a> {
    fn parse(packet: &'a [u8]) -> Ipv6Packet<'a> {
        Ipv6Packet {
            src_addr: Ipv6Addr::from_octets(packet[8..24].try_into().unwrap()),
            dst_addr: Ipv6Addr::from_octets(packet[24..40].try_into().unwrap()),
            basic_header: &packet[0..8],
            content: &packet[40..],
        }
    }

    fn as_bytes(&self) -> Vec<u8> {
        let mut packet = Vec::new();
        packet.resize(40 + self.content.len(), 0);
        packet[0..8].copy_from_slice(self.basic_header);
        packet[8..24].copy_from_slice(&self.src_addr.octets());
        packet[24..40].copy_from_slice(&self.dst_addr.octets());
        packet[40..].copy_from_slice(self.content);
        packet
    }
}

const UDP_KEY: usize = 1;
const TUN_KEY: usize = 2;

#[derive(Clone, Copy, PartialEq)]
enum TunnelRole {
    Initiator,
    Responder,
}

struct HandshakeReadyState {
    local_key: chacha20poly1305::Key,
    remote_key: chacha20poly1305::Key,
    counter: u64,
    remote_tunnel_id: u32,
    remote_ip: Ipv6Addr,
}

enum HandshakeState {
    Pending,
    Initiate {
        secret_key: hybrid::KemSecretKey,
        transcript: Transcript,
    },
    Ready(HandshakeReadyState),
}

impl HandshakeReadyState {
    fn new(
        hkdf: &Hkdf<Sha256>,
        role: TunnelRole,
        remote_tunnel_id: u32,
        remote_cert: &Certificate,
    ) -> HandshakeReadyState {
        let mut initiator_key_raw = [0u8; 32];
        let mut responder_key_raw = [0u8; 32];
        hkdf.expand(b"initiator", &mut initiator_key_raw).unwrap();
        hkdf.expand(b"responder", &mut responder_key_raw).unwrap();
        let initiator_key = chacha20poly1305::Key::clone_from_slice(&initiator_key_raw);
        let responder_key = chacha20poly1305::Key::clone_from_slice(&responder_key_raw);
        HandshakeReadyState {
            local_key: if role == TunnelRole::Initiator {
                initiator_key
            } else {
                responder_key
            },
            remote_key: if role == TunnelRole::Initiator {
                responder_key
            } else {
                initiator_key
            },
            counter: 0,
            remote_tunnel_id,
            remote_ip: remote_cert.ip,
        }
    }
}

struct Tunnel {
    role: TunnelRole,
    handshake_state: HandshakeState,
    underlay_addr: SocketAddr,
    local_tunnel_id: u32,
    handshake_id: u128,
    incoming: PartialIncomingPacket,
    outgoing: Option<OutgoingPacket>,
    outgoing_queue: Vec<Vec<u8>>,
    replay_window: ReplayWindow,
}

impl Tunnel {
    fn get_timeout(&self) -> Option<SystemTime> {
        self.outgoing
            .as_ref()
            .and_then(|o| Some(o.get_next_timeout()))
    }

    fn retransmit(&mut self, socket: &UdpSocket, addr: SocketAddr) {
        let outgoing = match &mut self.outgoing {
            None => return,
            Some(outgoing) => outgoing,
        };
        if outgoing.get_next_timeout().le(&SystemTime::now()) {
            outgoing.retransmit(socket, addr);
        }
    }

    fn add_fragment(
        &mut self,
        fragment: &[u8],
        socket: &UdpSocket,
        addr: SocketAddr,
        config: &Config,
        tunnel_ids: &mut BTreeMap<Ipv6Addr, u32>,
    ) {
        let incoming_packet = match self.incoming.add_fragment(fragment) {
            None => {
                return;
            }
            Some(packet) => packet,
        };
        match &mut self.handshake_state {
            HandshakeState::Pending => {
                if incoming_packet.tag != 1 {
                    // not an init packet, ignore
                    return;
                }
                let mut reader = Reader::new(&incoming_packet.data);
                let remote_tunnel_id = reader.read_u32();

                let remote_public_key =
                    hybrid::KemPublicKey::from_bytes(reader.read(hybrid::kem_public_key_bytes()));
                let remote_transcript_signature = reader.read(hybrid::signature_bytes());
                let remote_certificate = Certificate::from_bytes(reader.read_all(), &config.pki.ca);

                let mut transcript = Transcript::new();

                transcript.update(&u128::to_le_bytes(incoming_packet.handshake_id));
                transcript.update(&remote_public_key.as_bytes());
                transcript.update(remote_certificate.as_bytes());

                if !transcript
                    .is_valid_signature(remote_transcript_signature, &remote_certificate.public_key)
                {
                    panic!("invalid transcript signature from initiator");
                }

                transcript.update(remote_transcript_signature);

                let (hkdf, ciphertext) = remote_public_key.encapsulate();
                let mut packet = Vec::new();

                transcript.update(&ciphertext);
                transcript.update(config.pki.certificate.as_bytes());
                let local_transcript_signature = transcript.sign(&config.pki.key);

                packet.extend_from_slice(&u32::to_le_bytes(self.local_tunnel_id));

                packet.extend_from_slice(&ciphertext);
                packet.extend_from_slice(&local_transcript_signature);
                packet.extend_from_slice(config.pki.certificate.as_bytes());

                let outgoing = OutgoingPacket::new(packet, 2, self.handshake_id, socket, addr);
                self.outgoing = Some(outgoing);
                self.handshake_state = HandshakeState::Ready(HandshakeReadyState::new(
                    &hkdf,
                    self.role,
                    remote_tunnel_id,
                    &remote_certificate,
                ));
            }
            HandshakeState::Initiate {
                secret_key,
                transcript,
            } => {
                if incoming_packet.tag != 2 {
                    // not a respond packet, ignore
                    return;
                }
                let mut reader = Reader::new(&incoming_packet.data);

                let remote_tunnel_id = reader.read_u32();

                let ciphertext = reader.read(hybrid::kem_ciphertext_bytes());
                let remote_transcript_signature = reader.read(hybrid::signature_bytes());
                let remote_certificate = Certificate::from_bytes(reader.read_all(), &config.pki.ca);

                transcript.update(ciphertext);
                transcript.update(remote_certificate.as_bytes());

                if !transcript
                    .is_valid_signature(remote_transcript_signature, &remote_certificate.public_key)
                {
                    panic!("invalid transcript signature from responder");
                }

                let hkdf = secret_key.decapsulate(&ciphertext);

                self.send_ready(self.handshake_id, socket, addr);

                let mut ready_state = HandshakeReadyState::new(
                    &hkdf,
                    self.role,
                    remote_tunnel_id,
                    &remote_certificate,
                );
                // we now have the shared_secret, so we can process the outgoing packet queue
                for packet in &self.outgoing_queue {
                    encapsulate_packet(packet, socket, &mut ready_state, self.underlay_addr);
                }
                self.outgoing_queue.clear();
                self.handshake_state = HandshakeState::Ready(ready_state);
            }
            HandshakeState::Ready(_) => {
                // TODO: I think we might want to authenticate these ready messages?
                if self.role == TunnelRole::Initiator {
                    // send ready to prevent any further messages
                    self.send_ready(self.handshake_id, socket, addr);
                }
                // else, nothing to do
            }
        }
    }

    fn send_ready(&self, handshake_id: u128, socket: &UdpSocket, addr: SocketAddr) {
        let mut buf = Vec::new();
        buf.push(4); // ready packet
        buf.push(0);
        buf.push(0);
        buf.push(0);
        buf.extend_from_slice(&u128::to_le_bytes(handshake_id));
        socket.send_to(&buf, addr).unwrap();
    }
}

fn generate_handshake_id() -> u128 {
    let mut bytes = [0u8; 16];
    rand_core::OsRng.fill_bytes(&mut bytes);
    u128::from_le_bytes(bytes)
}

fn main() {
    let cli = Cli::parse();
    let config_path = match cli.command {
        Command::Ca => {
            let (public_key, secret_key) = hybrid::generate_signature_keypair();
            fs::write("ca.key", secret_key.as_pem()).unwrap();
            fs::write("ca.crt", public_key.as_pem()).unwrap();
            return;
        }
        Command::Sign { ip, duration } => {
            let (public_key, secret_key) = hybrid::generate_signature_keypair();
            let ca_secret_key =
                hybrid::SignatureSecretKey::from_pem(&fs::read_to_string("ca.key").unwrap());
            let cert = Certificate::sign(
                CertificateOptions {
                    ip: Ipv6Addr::from_str(&ip).unwrap(),
                    not_after: SystemTime::now() + Duration::from_secs(duration as u64),
                    public_key,
                },
                &ca_secret_key,
            );
            fs::write("out.key", secret_key.as_pem()).unwrap();
            fs::write("out.crt", cert.as_pem()).unwrap();
            return;
        }
        Command::Print { path } => {
            let ca = hybrid::SignaturePublicKey::from_pem(&fs::read_to_string("ca.crt").unwrap());
            let certificate = Certificate::from_pem(&fs::read_to_string(path).unwrap(), &ca);
            let not_after: DateTime<Utc> = certificate.not_after.into();
            println!("IP: {}", certificate.ip);
            println!("Not After: {:?}", not_after);
            return;
        }
        Command::Run { config } => config,
    };
    let config = Config::load(&config_path.to_str().unwrap());
    let poller = Poller::new().unwrap();
    let udp = UdpSocket::bind(config.listen).unwrap();
    udp.set_nonblocking(true).unwrap();
    let tun = DeviceBuilder::new()
        .ipv6(config.pki.certificate.ip, 64)
        .mtu(1400)
        .build_sync()
        .unwrap();
    tun.set_nonblocking(true).unwrap();
    unsafe {
        poller.add(&udp, Event::readable(UDP_KEY)).unwrap();
        poller.add(&tun, Event::readable(TUN_KEY)).unwrap();
    }
    let mut tunnels: BTreeMap<u32, Tunnel> = BTreeMap::new();
    let mut tunnel_ids: BTreeMap<Ipv6Addr, u32> = BTreeMap::new();
    let mut tunnel_handshakes: BTreeMap<u128, u32> = BTreeMap::new();
    let mut tunnel_id_counter = 0;
    loop {
        let mut events = Events::new();
        let mut next_wakeup = None;
        for tunnel in tunnels.values() {
            if let Some(timeout) = tunnel.get_timeout() {
                match next_wakeup {
                    None => {
                        next_wakeup = Some(timeout);
                    }
                    Some(next_wakeup_time) => {
                        next_wakeup = Some(next_wakeup_time.min(timeout));
                    }
                }
            }
        }
        poller
            .wait(
                &mut events,
                next_wakeup.and_then(|next_wakeup| {
                    Some(next_wakeup.duration_since(SystemTime::now()).unwrap())
                }),
            )
            .unwrap();
        for ev in events.iter() {
            match ev.key {
                UDP_KEY => {
                    let mut buf = [0u8; 1400];
                    loop {
                        match udp.recv_from(&mut buf) {
                            Ok((len, src_addr)) => {
                                let tag = buf[0];
                                if tag == 5 {
                                    let tunnel_id =
                                        u32::from_le_bytes(buf[4..8].try_into().unwrap());
                                    // data packet, transmit via TUN directly
                                    let tunnel = tunnels.get_mut(&tunnel_id).unwrap();
                                    let ready_state = match &tunnel.handshake_state {
                                        HandshakeState::Ready(ready_state) => ready_state,
                                        _ => {
                                            println!("handshake not yet complete, dropping packet");
                                            continue;
                                        }
                                    };
                                    decapsulate_packet(
                                        &buf[0..len],
                                        &tun,
                                        ready_state,
                                        config.pki.certificate.ip,
                                        &mut tunnel.replay_window,
                                    );
                                    continue;
                                }
                                let handshake_id =
                                    u128::from_le_bytes(buf[4..20].try_into().unwrap());
                                let local_tunnel_id = match tunnel_handshakes.get(&handshake_id) {
                                    // tunnel already created
                                    Some(local_tunnel_id) => *local_tunnel_id,
                                    None => {
                                        if tag != 1 {
                                            panic!(
                                                "cannot create a new tunnel for fragment with tag {}",
                                                tag
                                            );
                                        }
                                        // init packet, create new tunnel
                                        let local_tunnel_id = tunnel_id_counter;
                                        tunnel_id_counter += 1;
                                        tunnels.insert(
                                            local_tunnel_id,
                                            Tunnel {
                                                role: TunnelRole::Responder,
                                                handshake_state: HandshakeState::Pending,
                                                underlay_addr: src_addr,
                                                handshake_id,
                                                outgoing: None,
                                                incoming: PartialIncomingPacket::Empty,
                                                local_tunnel_id,
                                                outgoing_queue: Vec::new(),
                                                replay_window: ReplayWindow::new(),
                                            },
                                        );
                                        tunnel_handshakes.insert(handshake_id, local_tunnel_id);
                                        local_tunnel_id
                                    }
                                };
                                let tunnel = tunnels.get_mut(&local_tunnel_id).unwrap();
                                tunnel.add_fragment(
                                    &buf[0..len],
                                    &udp,
                                    src_addr,
                                    &config,
                                    &mut tunnel_ids,
                                );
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
                                let packet = Ipv6Packet::parse(&buf[0..len]);
                                let mut content = Vec::new();
                                content.extend_from_slice(packet.basic_header);
                                content.extend_from_slice(packet.content);
                                if let Some(tunnel_id) = tunnel_ids.get(&packet.dst_addr) {
                                    // tunnel already open
                                    let tunnel = tunnels.get_mut(tunnel_id).unwrap();
                                    let ready_state = match &mut tunnel.handshake_state {
                                        HandshakeState::Ready(ready_state) => ready_state,
                                        _ => {
                                            // handshake still pending, queue packet
                                            // TODO: limit length maybe?
                                            tunnel.outgoing_queue.push(content);
                                            continue;
                                        }
                                    };
                                    encapsulate_packet(
                                        &content,
                                        &udp,
                                        ready_state,
                                        tunnel.underlay_addr,
                                    );
                                } else {
                                    let underlay_addr = match config
                                        .get_underlay_addr(&packet.dst_addr)
                                    {
                                        Some(underlay_addr) => underlay_addr,
                                        None => {
                                            println!(
                                                "did not find underlay addr for {}, dropping packet",
                                                packet.dst_addr
                                            );
                                            continue;
                                        }
                                    };
                                    // create a new tunnel
                                    println!("creating new tunnel to {}", packet.dst_addr);
                                    let tunnel_id = tunnel_id_counter;
                                    tunnel_id_counter += 1;

                                    let handshake_id = generate_handshake_id();
                                    let (public_key, secret_key) = hybrid::generate_kem_keypair();
                                    let mut transcript = Transcript::new();

                                    let public_key_bytes = public_key.as_bytes();

                                    transcript.update(&u128::to_le_bytes(handshake_id));
                                    transcript.update(&public_key_bytes);
                                    transcript.update(config.pki.certificate.as_bytes());

                                    let transcript_signature = transcript.sign(&config.pki.key);

                                    transcript.update(&transcript_signature);

                                    let mut packet_data = Vec::new();
                                    packet_data.extend_from_slice(&u32::to_le_bytes(tunnel_id));
                                    packet_data.extend_from_slice(&public_key_bytes);
                                    packet_data.extend_from_slice(&transcript_signature);
                                    packet_data
                                        .extend_from_slice(config.pki.certificate.as_bytes());

                                    let outgoing_packet = OutgoingPacket::new(
                                        packet_data,
                                        1,
                                        handshake_id,
                                        &udp,
                                        underlay_addr,
                                    );
                                    tunnels.insert(
                                        tunnel_id,
                                        Tunnel {
                                            role: TunnelRole::Initiator,
                                            handshake_state: HandshakeState::Initiate {
                                                secret_key,
                                                transcript,
                                            },
                                            underlay_addr,
                                            handshake_id,
                                            outgoing: Some(outgoing_packet),
                                            incoming: PartialIncomingPacket::Empty,
                                            local_tunnel_id: tunnel_id,
                                            outgoing_queue: vec![content],
                                            replay_window: ReplayWindow::new(),
                                        },
                                    );
                                    tunnel_ids.insert(packet.dst_addr, tunnel_id);
                                    tunnel_handshakes.insert(handshake_id, tunnel_id);
                                }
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
        for tunnel in tunnels.values_mut() {
            tunnel.retransmit(&udp, tunnel.underlay_addr);
        }
    }
}

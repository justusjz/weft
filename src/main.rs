use chrono::{DateTime, Utc};
use core::net::SocketAddr;
use hkdf::Hkdf;
use polling::{Event, Events, Poller};
use rand_core::RngCore;
use sha2::Sha256;
use std::{
    cmp::max,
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

#[derive(PartialEq)]
enum TunnelRole {
    Initiator,
    Responder,
}

enum HandshakeState {
    Pending,
    Initiate {
        secret_key: hybrid::KemSecretKey,
        local_timestamp: u64,
    },
    Respond {
        hkdf: Hkdf<Sha256>,
        remote_tunnel_id: u32,
        timestamp: u64,
        unauthenticated_ip: Ipv6Addr,
    },
    Finish,
    Ready,
}

pub struct TunnelSharedSecret {
    local_key: chacha20poly1305::Key,
    remote_key: chacha20poly1305::Key,
    counter: u64,
    remote_addr: Ipv6Addr,
    remote_tunnel_id: u32,
    /// the combined timestamp from both peers
    timestamp: u64,
}

impl TunnelSharedSecret {
    fn new(
        hkdf: &Hkdf<Sha256>,
        certificate: &Certificate,
        role: TunnelRole,
        remote_tunnel_id: u32,
        timestamp: u64,
    ) -> TunnelSharedSecret {
        let mut initiator_key_raw = [0u8; 32];
        let mut responder_key_raw = [0u8; 32];
        hkdf.expand(b"initiator", &mut initiator_key_raw).unwrap();
        hkdf.expand(b"responder", &mut responder_key_raw).unwrap();
        let initiator_key = chacha20poly1305::Key::clone_from_slice(&initiator_key_raw);
        let responder_key = chacha20poly1305::Key::clone_from_slice(&responder_key_raw);
        TunnelSharedSecret {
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
            remote_addr: certificate.ip,
            remote_tunnel_id,
            timestamp,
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
    transcript: Transcript,
    // TODO: this should potentially be more of a
    // general finished tunnel state, including the
    // shared secret, but also the tunnel IDs and more
    shared_secret: Option<TunnelSharedSecret>,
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
        handshake_timestamps: &mut HandshakeTimestamps,
    ) {
        let incoming_packet = match self.incoming.add_fragment(fragment) {
            None => {
                return;
            }
            Some(packet) => packet,
        };
        match &self.handshake_state {
            HandshakeState::Pending => {
                if incoming_packet.tag != 1 {
                    // not an init packet, ignore
                    return;
                }
                let mut reader = Reader::new(&incoming_packet.data);
                let remote_tunnel_id = reader.read_u32();
                let remote_handshake_timestamp = reader.read_u64();
                let unauthenticated_ip = Ipv6Addr::from_octets(reader.read(16).try_into().unwrap());
                let public_key =
                    hybrid::KemPublicKey::from_bytes(reader.read(hybrid::kem_public_key_bytes()));

                self.transcript
                    .update(&u128::to_le_bytes(incoming_packet.handshake_id));
                self.transcript
                    .update(&u64::to_le_bytes(remote_handshake_timestamp));
                self.transcript.update(&unauthenticated_ip.octets());
                self.transcript.update(&public_key.as_bytes());

                let (hkdf, ciphertext) = public_key.encapsulate();
                let mut packet = Vec::new();

                let handshake_timestamp = handshake_timestamps.get(unauthenticated_ip);

                self.transcript
                    .update(&u64::to_le_bytes(handshake_timestamp));
                self.transcript.update(&ciphertext);
                self.transcript.update(config.pki.certificate.as_bytes());
                let transcript_signature = self.transcript.sign(&config.pki.key);
                self.transcript.update(&transcript_signature);

                packet.extend_from_slice(&u32::to_le_bytes(self.local_tunnel_id));
                packet.extend_from_slice(&u64::to_le_bytes(handshake_timestamp));

                packet.extend_from_slice(&ciphertext);
                packet.extend_from_slice(&transcript_signature);
                packet.extend_from_slice(config.pki.certificate.as_bytes());

                let outgoing = OutgoingPacket::new(packet, 2, self.handshake_id, socket, addr);
                self.outgoing = Some(outgoing);
                self.handshake_state = HandshakeState::Respond {
                    hkdf,
                    remote_tunnel_id,
                    timestamp: max(remote_handshake_timestamp, handshake_timestamp),
                    unauthenticated_ip,
                };
            }
            HandshakeState::Initiate {
                secret_key,
                local_timestamp,
            } => {
                if incoming_packet.tag != 2 {
                    // not a respond packet, ignore
                    return;
                }
                let local_timestamp = *local_timestamp;
                let mut reader = Reader::new(&incoming_packet.data);

                let remote_tunnel_id = reader.read_u32();
                let remote_handshake_timestamp = reader.read_u64();

                let ciphertext = reader.read(hybrid::kem_ciphertext_bytes());
                let remote_transcript_signature = reader.read(hybrid::signature_bytes());
                let remote_certificate = Certificate::from_bytes(reader.read_all(), &config.pki.ca);

                self.transcript
                    .update(&u64::to_le_bytes(remote_handshake_timestamp));
                self.transcript.update(ciphertext);
                self.transcript.update(remote_certificate.as_bytes());

                if !self
                    .transcript
                    .is_valid_signature(remote_transcript_signature, &remote_certificate.public_key)
                {
                    panic!("invalid transcript signature from responder");
                }
                self.transcript.update(remote_transcript_signature);

                let hkdf = secret_key.decapsulate(&ciphertext);

                self.transcript.update(config.pki.certificate.as_bytes());
                let transcript_signature = self.transcript.sign(&config.pki.key);

                let mut packet = Vec::new();
                packet.extend_from_slice(&transcript_signature);
                packet.extend_from_slice(config.pki.certificate.as_bytes());

                let outgoing = OutgoingPacket::new(packet, 3, self.handshake_id, socket, addr);
                self.outgoing = Some(outgoing);

                let handshake_timestamp = max(remote_handshake_timestamp, local_timestamp);
                handshake_timestamps.update(remote_certificate.ip, handshake_timestamp);

                self.handshake_state = HandshakeState::Finish;
                self.shared_secret = Some(TunnelSharedSecret::new(
                    &hkdf,
                    &remote_certificate,
                    TunnelRole::Initiator,
                    remote_tunnel_id,
                    handshake_timestamp,
                ));
                let shared_secret = self.shared_secret.as_mut().unwrap();

                // we now have the shared_secret, so we can process the outgoing packet queue
                for packet in &self.outgoing_queue {
                    encapsulate_packet(
                        packet,
                        socket,
                        shared_secret,
                        self.underlay_addr,
                        shared_secret.remote_tunnel_id,
                    );
                }
                self.outgoing_queue.clear();
            }
            HandshakeState::Respond {
                hkdf,
                remote_tunnel_id,
                timestamp,
                unauthenticated_ip,
            } => {
                if incoming_packet.tag != 3 {
                    // not a finish packet, ignore
                    return;
                }
                let mut reader = Reader::new(&incoming_packet.data);
                let remote_transcript_signature = reader.read(hybrid::signature_bytes());
                let remote_certificate = Certificate::from_bytes(reader.read_all(), &config.pki.ca);

                self.transcript.update(remote_certificate.as_bytes());
                if !self
                    .transcript
                    .is_valid_signature(remote_transcript_signature, &remote_certificate.public_key)
                {
                    panic!("invalid transcript signature from initiator");
                }

                if *unauthenticated_ip != remote_certificate.ip {
                    panic!("certificate contains different IP than init message");
                }

                handshake_timestamps.update(remote_certificate.ip, *timestamp);

                /*
                 * TODO: only do this if the handshake timestamp is actually larger
                 * than the current one! also, make sure that we update the tunnel
                 * ID even as the initiator, since they can initiate new tunnels
                 * while still keeping the old one as primary, too
                 */
                tunnel_ids.insert(remote_certificate.ip, *remote_tunnel_id);

                self.send_ready(self.handshake_id, socket, addr);
                println!(
                    "Finished handshake for local tunnel {}, remote tunnel {} (responder)",
                    self.local_tunnel_id, *remote_tunnel_id
                );
                self.outgoing = None;
                self.shared_secret = Some(TunnelSharedSecret::new(
                    &hkdf,
                    &remote_certificate,
                    TunnelRole::Responder,
                    *remote_tunnel_id,
                    *timestamp,
                ));
                self.handshake_state = HandshakeState::Ready;
            }
            HandshakeState::Finish => {
                if incoming_packet.tag != 4 {
                    // not a ready packet, ignore
                    return;
                }
                self.outgoing = None;
                self.handshake_state = HandshakeState::Ready {};
            }
            HandshakeState::Ready => {
                if self.role == TunnelRole::Responder {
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

struct HandshakeTimestamps {
    counters: BTreeMap<Ipv6Addr, u64>,
}

impl HandshakeTimestamps {
    fn new() -> HandshakeTimestamps {
        HandshakeTimestamps {
            counters: BTreeMap::new(),
        }
    }

    /// Get the handshake timestamp to use for responding
    /// to a handshake initiation. These timestamps are
    /// guaranteed to be larger than any timestamp used
    /// for initiation and any timestamp of a completed
    /// handshake, but NOT larger than any timestamp
    /// used for responding.
    fn get(&self, addr: Ipv6Addr) -> u64 {
        match self.counters.get(&addr) {
            Some(counter) => *counter,
            None => 0,
        }
    }

    /// Get the handshake timestamp to use for responding
    /// to a handshake initiation. These timestamps are
    /// guaranteed to be larger than any timestamp used
    /// for initiation and any timestamp of a completed
    /// handshake, but NOT larger than any timestamp
    /// used for responding.
    fn get_initiation(&mut self, addr: Ipv6Addr) -> u64 {
        match self.counters.get_mut(&addr) {
            Some(counter) => {
                let result = *counter;
                *counter += 1;
                result
            }
            None => {
                self.counters.insert(addr, 1);
                0
            }
        }
    }

    /// Update the timestamp to something greater than the
    /// timestamp of a completed handshake.
    fn update(&mut self, addr: Ipv6Addr, other: u64) {
        match self.counters.get_mut(&addr) {
            Some(counter) => {
                *counter = max(*counter, other) + 1;
            }
            None => {
                self.counters.insert(addr, other + 1);
            }
        }
    }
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
    let mut handshake_timestamps = HandshakeTimestamps::new();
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
                                    let shared_secret = match &tunnel.shared_secret {
                                        Some(shared_secret) => shared_secret,
                                        None => {
                                            println!("handshake not yet complete, dropping packet");
                                            continue;
                                        }
                                    };
                                    decapsulate_packet(
                                        &buf[0..len],
                                        &tun,
                                        shared_secret,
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
                                                transcript: Transcript::new(),
                                                shared_secret: None,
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
                                    &mut handshake_timestamps,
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
                                    let shared_secret = match &mut tunnel.shared_secret {
                                        Some(shared_secret) => shared_secret,
                                        None => {
                                            // handshake still pending, queue packet
                                            // TODO: limit length maybe?
                                            tunnel.outgoing_queue.push(content);
                                            continue;
                                        }
                                    };
                                    encapsulate_packet(
                                        &content,
                                        &udp,
                                        shared_secret,
                                        tunnel.underlay_addr,
                                        shared_secret.remote_tunnel_id,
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

                                    let handshake_timestamp =
                                        handshake_timestamps.get_initiation(packet.dst_addr);

                                    let handshake_id = generate_handshake_id();
                                    let (public_key, secret_key) = hybrid::generate_kem_keypair();
                                    let mut transcript = Transcript::new();

                                    let public_key_bytes = public_key.as_bytes();

                                    transcript.update(&u128::to_le_bytes(handshake_id));
                                    transcript.update(&u64::to_le_bytes(handshake_timestamp));
                                    transcript.update(&config.pki.certificate.ip.octets());
                                    transcript.update(&public_key_bytes);

                                    let mut packet_data = Vec::new();
                                    packet_data.extend_from_slice(&u32::to_le_bytes(tunnel_id));
                                    packet_data
                                        .extend_from_slice(&u64::to_le_bytes(handshake_timestamp));
                                    packet_data
                                        .extend_from_slice(&config.pki.certificate.ip.octets());
                                    packet_data.extend_from_slice(&public_key_bytes);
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
                                                local_timestamp: handshake_timestamp,
                                            },
                                            underlay_addr,
                                            handshake_id,
                                            outgoing: Some(outgoing_packet),
                                            incoming: PartialIncomingPacket::Empty,
                                            local_tunnel_id: tunnel_id,
                                            transcript,
                                            shared_secret: None,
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

use chrono::{DateTime, Utc};
use core::net::SocketAddr;
use polling::{Event, Events, Poller};
use pqcrypto::{
    kem::mlkem768,
    sign::mldsa65,
    traits::{
        kem::{Ciphertext, PublicKey as MlkemPublicKey, SharedSecret},
        sign::{DetachedSignature, PublicKey as MldsaPublicKey, SecretKey},
    },
};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    cmp::min,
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
mod transcript;

use config::Config;

use crate::{
    certificate::{Certificate, CertificateOptions, decode_pem, encode_pem},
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

struct Ipv6Packet {
    src_addr: Ipv6Addr,
    dst_addr: Ipv6Addr,
}

impl Ipv6Packet {
    fn parse(packet: &[u8]) -> Ipv6Packet {
        Ipv6Packet {
            src_addr: Ipv6Addr::from_octets(packet[8..24].try_into().unwrap()),
            dst_addr: Ipv6Addr::from_octets(packet[24..40].try_into().unwrap()),
        }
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
        secret_key: mlkem768::SecretKey,
    },
    Respond {
        shared_secret: mlkem768::SharedSecret,
    },
    Finish {
        shared_secret: mlkem768::SharedSecret,
    },
    Ready {
        shared_secret: mlkem768::SharedSecret,
    },
}

struct OutgoingPacket {
    data: Vec<u8>,
    tag: u8,
    handshake_id: u128,
    tunnel_id: u32,
    last_transmit: SystemTime,
    timeout: Duration,
}

impl OutgoingPacket {
    fn send(&self, socket: &UdpSocket, dst: SocketAddr) {
        let mut index = 0;
        let mut offset = 0;
        let total = (self.data.len() as f32 / RELIABLE_CHUNK_SIZE as f32).ceil() as u8;
        while offset < self.data.len() {
            let end = min(offset + RELIABLE_CHUNK_SIZE, self.data.len());
            let mut packet = Vec::<u8>::new();
            // support multiple different packet types?
            // packet type
            packet.push(self.tag);
            // sequence number
            packet.push(index as u8);
            // total length
            packet.push(total);
            // reserved
            packet.push(0);
            // tunnel ID
            packet.extend_from_slice(&u32::to_le_bytes(self.tunnel_id));
            // handshake identifier
            packet.extend_from_slice(&u128::to_le_bytes(self.handshake_id));
            // actual data
            packet.extend_from_slice(&self.data[offset..end]);
            socket.send_to(&packet, dst).unwrap();
            println!(
                "Sent fragment {} to {} for handshake {} (tag {}) (timeout {:?})",
                index, dst, self.handshake_id, self.tag, self.timeout,
            );
            index += 1;
            offset += RELIABLE_CHUNK_SIZE;
        }
    }

    fn retransmit(&mut self, socket: &UdpSocket, dst: SocketAddr) {
        self.send(socket, dst);
        self.last_transmit = SystemTime::now();
        self.timeout *= 2;
    }

    fn get_next_timeout(&self) -> SystemTime {
        self.last_transmit.checked_add(self.timeout).unwrap()
    }
}

enum IncomingPacket {
    Empty,
    Incoming {
        tag: u8,
        total_fragments: usize,
        fragments: Vec<Option<Vec<u8>>>,
    },
}

struct FullIncomingPacket {
    tag: u8,
    tunnel_id: u32,
    handshake_id: u128,
    data: Vec<u8>,
}

impl IncomingPacket {
    fn add_fragment(&mut self, fragment: &[u8]) -> Option<FullIncomingPacket> {
        let new_tag = fragment[0];
        let seq = fragment[1] as usize;
        let total = fragment[2] as usize;
        let tunnel_id = u32::from_le_bytes(fragment[4..8].try_into().unwrap());
        let handshake_id = u128::from_le_bytes(fragment[8..24].try_into().unwrap());
        let data = fragment[24..].to_vec();
        if new_tag == 4 {
            println!("Received ready for handshake {}", handshake_id);
            // ready packet, this is always just a single packet
            return Some(FullIncomingPacket {
                tag: 4,
                tunnel_id,
                handshake_id,
                data,
            });
        }
        if new_tag == 5 {
            panic!("attempted to reassemble data packet");
        }
        match self {
            IncomingPacket::Empty => {
                if total == 1 {
                    // this is the only packet, we're already done
                    return Some(FullIncomingPacket {
                        tag: new_tag,
                        tunnel_id,
                        handshake_id,
                        data,
                    });
                }
                println!(
                    "Received first fragment for handshake {} (tag {})",
                    handshake_id, new_tag
                );
                let mut fragments = vec![None; total];
                fragments[seq] = Some(data);
                *self = IncomingPacket::Incoming {
                    tag: new_tag,
                    total_fragments: total,
                    fragments: fragments,
                };
                None
            }
            IncomingPacket::Incoming {
                tag,
                total_fragments,
                fragments,
            } => {
                let tag = *tag;
                if *total_fragments != total {
                    panic!("total fragment mismatch");
                }
                if tag != new_tag {
                    panic!("fragment tag mismatch");
                }
                println!(
                    "Received fragment {} for handshake {} (tag {})",
                    seq, handshake_id, new_tag
                );
                fragments[seq] = Some(data);
                if fragments.iter().all(|f| f.is_some()) {
                    println!(
                        "Received all fragments for handshake {} (tag {})",
                        handshake_id, new_tag
                    );
                    let mut result = Vec::new();
                    for frag in fragments {
                        result.extend_from_slice(frag.as_ref().unwrap());
                    }
                    *self = IncomingPacket::Empty;
                    // all fragments received
                    Some(FullIncomingPacket {
                        tag,
                        tunnel_id,
                        handshake_id,
                        data: result,
                    })
                } else {
                    None
                }
            }
        }
    }
}

struct Tunnel {
    expires_at: Option<SystemTime>,
    role: TunnelRole,
    handshake_state: HandshakeState,
    underlay_addr: SocketAddr,
    local_tunnel_id: u32,
    remote_tunnel_id: Option<u32>,
    handshake_id: u128,
    incoming: IncomingPacket,
    outgoing: Option<OutgoingPacket>,
    transcript: Transcript,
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
    ) {
        let incoming_packet = match self.incoming.add_fragment(fragment) {
            None => {
                return;
            }
            Some(packet) => packet,
        };
        match self.handshake_state {
            HandshakeState::Pending => {
                if incoming_packet.tag != 1 {
                    // not an init packet, ignore
                    return;
                }
                // we are responder, encapsulate a key
                let public_key = mlkem768::PublicKey::from_bytes(&incoming_packet.data).unwrap();
                self.transcript.update(public_key.as_bytes());

                let (shared_secret, ciphertext) = mlkem768::encapsulate(&public_key);
                println!(
                    "Encapsulated secret {:?} for local tunnel {}, remote tunnel {}",
                    shared_secret.as_bytes(),
                    self.local_tunnel_id,
                    incoming_packet.tunnel_id
                );
                let mut packet = Vec::new();

                packet.extend_from_slice(ciphertext.as_bytes());
                self.transcript.update(ciphertext.as_bytes());

                packet.extend_from_slice(config.pki.certificate.as_bytes());
                self.transcript.update(config.pki.certificate.as_bytes());

                let transcript_signature = self.transcript.sign(&config.pki.key);

                packet.extend_from_slice(transcript_signature.as_bytes());
                self.transcript.update(transcript_signature.as_bytes());

                let outgoing = OutgoingPacket {
                    data: packet,
                    tunnel_id: self.local_tunnel_id,
                    tag: 2, // handshake respond
                    handshake_id: self.handshake_id,
                    last_transmit: SystemTime::now(),
                    timeout: Duration::from_secs(1),
                };

                outgoing.send(socket, addr);
                self.outgoing = Some(outgoing);
                self.handshake_state = HandshakeState::Respond { shared_secret };
            }
            HandshakeState::Initiate { secret_key } => {
                if incoming_packet.tag != 2 {
                    // not a respond packet, ignore
                    return;
                }
                self.remote_tunnel_id = Some(incoming_packet.tunnel_id);
                // we are initiator, decapsulate the key
                let ciphertext = mlkem768::Ciphertext::from_bytes(
                    &incoming_packet.data[0..mlkem768::ciphertext_bytes()],
                )
                .unwrap();
                self.transcript.update(ciphertext.as_bytes());

                let mut offset = mlkem768::ciphertext_bytes();
                let remote_certificate = Certificate::from_bytes(
                    &incoming_packet.data[offset..offset + Certificate::bytes()],
                    &config.pki.ca,
                );
                self.transcript.update(remote_certificate.as_bytes());

                offset += Certificate::bytes();
                let remote_transcript_signature = mldsa65::DetachedSignature::from_bytes(
                    &incoming_packet.data[offset..offset + mldsa65::signature_bytes()],
                )
                .unwrap();
                if !self.transcript.is_valid_signature(
                    &remote_transcript_signature,
                    &remote_certificate.public_key,
                ) {
                    panic!("invalid transcript signature from responder");
                }
                self.transcript
                    .update(remote_transcript_signature.as_bytes());

                let shared_secret = mlkem768::decapsulate(&ciphertext, &secret_key);
                println!(
                    "Decapsulated secret {:?} for local tunnel {}, remote tunnel {}",
                    shared_secret.as_bytes(),
                    self.local_tunnel_id,
                    self.remote_tunnel_id.unwrap()
                );

                let mut packet = Vec::new();

                packet.extend_from_slice(config.pki.certificate.as_bytes());
                self.transcript.update(config.pki.certificate.as_bytes());

                let transcript_signature = self.transcript.sign(&config.pki.key);
                packet.extend_from_slice(transcript_signature.as_bytes());

                let outgoing = OutgoingPacket {
                    data: packet,
                    tag: 3, // handshake finish
                    tunnel_id: self.remote_tunnel_id.unwrap(),
                    handshake_id: self.handshake_id,
                    last_transmit: SystemTime::now(),
                    timeout: Duration::from_secs(1),
                };

                outgoing.send(socket, addr);
                self.outgoing = Some(outgoing);
                self.handshake_state = HandshakeState::Finish { shared_secret };
            }
            HandshakeState::Respond { shared_secret } => {
                if incoming_packet.tag != 3 {
                    // not a finish packet, ignore
                    return;
                }
                let offset = Certificate::bytes();
                let remote_certificate =
                    Certificate::from_bytes(&incoming_packet.data[0..offset], &config.pki.ca);
                self.transcript.update(remote_certificate.as_bytes());

                let remote_transcript_signature = mldsa65::DetachedSignature::from_bytes(
                    &incoming_packet.data[offset..offset + mldsa65::signature_bytes()],
                )
                .unwrap();
                if !self.transcript.is_valid_signature(
                    &remote_transcript_signature,
                    &remote_certificate.public_key,
                ) {
                    panic!("invalid transcript signature from initiator");
                }

                self.send_ready(self.handshake_id, socket, addr);
                println!(
                    "Finished handshake for local tunnel {}, remote tunnel {} (responder)",
                    self.local_tunnel_id,
                    self.remote_tunnel_id.unwrap()
                );
                self.outgoing = None;
                self.handshake_state = HandshakeState::Ready { shared_secret };
            }
            HandshakeState::Finish { shared_secret } => {
                if incoming_packet.tag != 4 {
                    // not a ready packet, ignore
                    return;
                }
                println!(
                    "Finished handshake for local tunnel {}, remote tunnel {} (initiator)",
                    self.local_tunnel_id,
                    self.remote_tunnel_id.unwrap()
                );
                self.outgoing = None;
                self.handshake_state = HandshakeState::Ready { shared_secret };
            }
            HandshakeState::Ready { shared_secret: _ } => {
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
        // TODO: is it actually correct to transmit the remote tunnel ID here?
        // since we are still sending the handshake ID, it's not needed for
        // authentication. We don't need to send our own tunnel ID either, the
        // client should have already learned that
        buf.extend_from_slice(&u32::to_le_bytes(self.remote_tunnel_id.unwrap()));
        buf.extend_from_slice(&u128::to_le_bytes(handshake_id));
        socket.send_to(&buf, addr).unwrap();
    }
}

const RELIABLE_CHUNK_SIZE: usize = 200;

fn generate_handshake_id() -> u128 {
    let sys_rand = SystemRandom::new();
    let mut bytes = [0u8; 16];
    sys_rand.fill(&mut bytes).unwrap();
    u128::from_le_bytes(bytes)
}

fn main() {
    let cli = Cli::parse();
    let config_path = match cli.command {
        Command::Ca => {
            let (public_key, secret_key) = mldsa65::keypair();
            fs::write("ca.key", encode_pem(secret_key.as_bytes(), "SECRET KEY")).unwrap();
            fs::write("ca.crt", encode_pem(public_key.as_bytes(), "CA")).unwrap();
            return;
        }
        Command::Sign { ip, duration } => {
            let (public_key, secret_key) = mldsa65::keypair();
            let ca_secret_key_content =
                decode_pem(&fs::read_to_string("ca.key").unwrap(), "SECRET KEY");
            let ca_secret_key = mldsa65::SecretKey::from_bytes(&ca_secret_key_content).unwrap();
            let cert = Certificate::sign(
                CertificateOptions {
                    ip: Ipv6Addr::from_str(&ip).unwrap(),
                    not_after: SystemTime::now() + Duration::from_secs(duration as u64),
                    public_key,
                },
                &ca_secret_key,
            );
            fs::write("out.key", encode_pem(secret_key.as_bytes(), "SECRET KEY")).unwrap();
            fs::write("out.crt", encode_pem(&cert, "CERTIFICATE")).unwrap();
            return;
        }
        Command::Print { path } => {
            let ca = mldsa65::PublicKey::from_bytes(&decode_pem(
                &fs::read_to_string("ca.crt").unwrap(),
                "CA",
            ))
            .unwrap();
            let certificate = Certificate::from_bytes(
                &decode_pem(&fs::read_to_string(path).unwrap(), "CERTIFICATE"),
                &ca,
            );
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
        .ipv6(Ipv6Addr::from_str("fd8d:e4a5:781e:5d80::1").unwrap(), 64)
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
                                println!("Received packet with tag {} from {}", tag, src_addr);
                                let tunnel_id = u32::from_le_bytes(buf[4..8].try_into().unwrap());
                                if tag == 5 {
                                    // data packet, transmit via tunnel directly
                                    let tunnel = tunnels.get(&tunnel_id).unwrap();
                                    // TODO: actually transmit the packet
                                    continue;
                                }
                                let handshake_id =
                                    u128::from_le_bytes(buf[8..24].try_into().unwrap());
                                if tag == 1 {}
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
                                                expires_at: Some(
                                                    SystemTime::now()
                                                        .checked_add(Duration::from_secs(10))
                                                        .unwrap(),
                                                ),
                                                role: TunnelRole::Responder,
                                                handshake_state: HandshakeState::Pending,
                                                underlay_addr: src_addr,
                                                handshake_id,
                                                outgoing: None,
                                                incoming: IncomingPacket::Empty,
                                                local_tunnel_id,
                                                remote_tunnel_id: Some(tunnel_id),
                                                transcript: Transcript::new(),
                                            },
                                        );
                                        tunnel_handshakes.insert(handshake_id, local_tunnel_id);
                                        local_tunnel_id
                                    }
                                };
                                let tunnel = tunnels.get_mut(&local_tunnel_id).unwrap();
                                // TODO: we should probably validate the src_addr here
                                tunnel.add_fragment(&buf[0..len], &udp, src_addr, &config);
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
                                if let Some(tunnel_id) = tunnel_ids.get(&packet.dst_addr) {
                                    // tunnel already open
                                    let tunnel = tunnels.get(tunnel_id).unwrap();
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
                                    let (public_key, secret_key) = mlkem768::keypair();
                                    let mut transcript = Transcript::new();
                                    transcript.update(public_key.as_bytes());
                                    let outgoing_packet = OutgoingPacket {
                                        data: public_key.as_bytes().to_vec(),
                                        tag: 1, // handshake init
                                        handshake_id,
                                        tunnel_id,
                                        last_transmit: SystemTime::now(),
                                        timeout: Duration::from_secs(1),
                                    };
                                    outgoing_packet.send(&udp, underlay_addr);
                                    tunnels.insert(
                                        tunnel_id,
                                        Tunnel {
                                            expires_at: Some(
                                                SystemTime::now()
                                                    .checked_add(Duration::from_secs(10))
                                                    .unwrap(),
                                            ),
                                            role: TunnelRole::Initiator,
                                            handshake_state: HandshakeState::Initiate {
                                                secret_key,
                                            },
                                            underlay_addr,
                                            handshake_id,
                                            outgoing: Some(outgoing_packet),
                                            incoming: IncomingPacket::Empty,
                                            local_tunnel_id: tunnel_id,
                                            remote_tunnel_id: None,
                                            transcript,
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

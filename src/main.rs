use chrono::{DateTime, Utc};
use core::net::SocketAddr;
use hkdf::Hkdf;
use polling::{Event, Events, Poller};
use rand_core::RngCore;
use sha2::Sha256;
use signal_hook::consts::SIGHUP;
use std::{
    collections::BTreeMap,
    fs,
    io::{ErrorKind, Read},
    net::{Ipv6Addr, UdpSocket},
    os::unix::net::UnixStream,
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
const SIGNAL_KEY: usize = 3;

// the amount of time until a handshake is given up
const HANDSHAKE_TIMEOUT: Duration = Duration::from_mins(1);
// HANDSHAKE_TIMEOUT + TUNNEL_TIMEOUT is the absolute maximum lifetime of a tunnel
const TUNNEL_TIMEOUT: Duration = Duration::from_mins(14);
// the amount of time before the tunnel death that a rekey is attempted by the initiator
const REKEY_AT: Duration = Duration::from_mins(1);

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
    remote_certificate_not_after: SystemTime,
    replay_window: ReplayWindow,
    send_keepalive_timeout: Option<SystemTime>,
    recv_keepalive_timeout: Option<SystemTime>,
}

enum HandshakeState {
    Pending,
    Initiate {
        secret_key: hybrid::KemSecretKey,
        transcript: Transcript,
    },
    Ready(HandshakeReadyState),
}

impl HandshakeState {
    pub fn get_timeout(&self) -> Option<SystemTime> {
        match &self {
            HandshakeState::Ready(ready_state) => ready_state
                .recv_keepalive_timeout
                .min(ready_state.send_keepalive_timeout),
            _ => None,
        }
    }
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
            remote_certificate_not_after: remote_cert.not_after,
            recv_keepalive_timeout: None,
            send_keepalive_timeout: None,
            replay_window: ReplayWindow::new(),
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
    timestamp: Option<u64>,
    deprecated: bool,
    death_time: SystemTime,
    has_rekeyed: bool,
    is_dead: bool,
}

impl Tunnel {
    pub fn initiate(
        config: &Config,
        tunnel_id_counter: &mut u32,
        overlay_ip: Ipv6Addr,
        underlay_addr: SocketAddr,
        queue: Vec<Vec<u8>>,
        udp: &UdpSocket,
        tunnels: &mut BTreeMap<u32, Tunnel>,
        tunnel_ids: &mut TunnelIdTracker,
        tunnel_handshakes: &mut BTreeMap<u128, u32>,
    ) {
        println!("creating new tunnel to {}", overlay_ip);
        let tunnel_id = *tunnel_id_counter;
        *tunnel_id_counter += 1;

        let handshake_id = generate_handshake_id();
        let timestamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let (public_key, secret_key) = hybrid::generate_kem_keypair();
        let mut transcript = Transcript::new();

        let public_key_bytes = public_key.as_bytes();

        transcript.update(&u128::to_le_bytes(handshake_id));
        transcript.update(&u64::to_le_bytes(timestamp));
        transcript.update(&public_key_bytes);
        transcript.update(config.pki.certificate.as_bytes());

        let transcript_signature = transcript.sign(&config.pki.key);

        transcript.update(&transcript_signature);

        let mut packet_data = Vec::new();
        packet_data.extend_from_slice(&u32::to_le_bytes(tunnel_id));
        packet_data.extend_from_slice(&u64::to_le_bytes(timestamp));
        packet_data.extend_from_slice(&public_key_bytes);
        packet_data.extend_from_slice(&transcript_signature);
        packet_data.extend_from_slice(config.pki.certificate.as_bytes());

        let outgoing_packet =
            OutgoingPacket::new(packet_data, 1, handshake_id, &udp, underlay_addr);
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
                outgoing_queue: queue,
                timestamp: Some(timestamp),
                deprecated: false,
                death_time: SystemTime::now() + HANDSHAKE_TIMEOUT,
                has_rekeyed: false,
                is_dead: false,
            },
        );
        tunnel_ids.add(overlay_ip, tunnel_id);
        tunnel_handshakes.insert(handshake_id, tunnel_id);
    }

    fn notify_received_packet(&mut self, is_keepalive: bool) {
        let ready_state = match &mut self.handshake_state {
            HandshakeState::Ready(ready_state) => ready_state,
            _ => {
                return;
            }
        };
        // we got a packet, our tunnel is alive
        ready_state.recv_keepalive_timeout = None;
        if !is_keepalive && !self.deprecated && ready_state.send_keepalive_timeout.is_none() {
            // we have to send a packet within 5 seconds
            ready_state.send_keepalive_timeout = Some(SystemTime::now() + Duration::from_secs(5));
        }
    }

    /// Send a packet over this tunnel.
    /// Returns true if a rekey should be performed. A rekey will never be
    /// requested when sending keepalive packets.
    fn send_packet(&mut self, content: &[u8], udp: &UdpSocket) -> bool {
        let ready_state = match &mut self.handshake_state {
            HandshakeState::Ready(ready_state) => ready_state,
            _ => {
                // handshake still pending, queue packet
                // TODO: limit length maybe?
                self.outgoing_queue.push(content.to_vec());
                return false;
            }
        };
        if ready_state.remote_certificate_not_after < SystemTime::now() {
            self.is_dead = true;
            return false;
        }
        encapsulate_packet(&content, &udp, ready_state, self.underlay_addr);
        // we sent a packet, we don't need to send another one for now
        ready_state.send_keepalive_timeout = None;
        if content.len() > 0 {
            if ready_state.recv_keepalive_timeout.is_none() {
                // we sent a non-keepalive packet, expect a packet within 10 seconds
                ready_state.recv_keepalive_timeout =
                    Some(SystemTime::now() + Duration::from_secs(10));
            }
            let time_left = self
                .death_time
                .duration_since(SystemTime::now())
                .unwrap_or(Duration::ZERO);
            if !self.has_rekeyed && time_left < REKEY_AT && self.role == TunnelRole::Initiator {
                // request rekey
                self.has_rekeyed = true;
                return true;
            }
        }
        false
    }

    fn get_timeout(&self) -> SystemTime {
        *[
            self.outgoing
                .as_ref()
                .and_then(|o| Some(o.get_next_timeout())),
            self.handshake_state.get_timeout(),
            Some(self.death_time),
        ]
        .iter()
        .flatten()
        .min()
        .unwrap()
    }

    /// Process pending timeouts.
    /// Afterwards, check tunnel.is_dead to determine whether to remove the tunnel.
    fn handle_timeout(&mut self, udp: &UdpSocket) {
        let now = SystemTime::now();
        if self.death_time.le(&now) {
            match &self.handshake_state {
                HandshakeState::Ready(_) => println!("tunnel died after maximum time"),
                _ => println!("handshake timed out"),
            }
            self.is_dead = true;
            return;
        }
        match &mut self.handshake_state {
            HandshakeState::Ready(ready_state) => {
                if ready_state
                    .recv_keepalive_timeout
                    .is_some_and(|t| t.le(&now))
                {
                    // we didn't receive a packet within 10 seconds, terminate the tunnel
                    println!("tunnel with {} is dead", ready_state.remote_ip);
                    self.is_dead = true;
                    return;
                }
                if ready_state
                    .send_keepalive_timeout
                    .is_some_and(|t| t.le(&now))
                {
                    // we don't have real traffic to send, send a keepalive
                    println!("debug: sending keepalive!");
                    self.send_packet(&[], udp);
                }
            }
            _ => {}
        }
        match &mut self.outgoing {
            Some(outgoing) => {
                if outgoing.get_next_timeout().le(&now) {
                    outgoing.retransmit(udp, self.underlay_addr);
                }
            }
            None => {}
        };
    }

    fn add_fragment(
        &mut self,
        fragment: &[u8],
        socket: &UdpSocket,
        addr: SocketAddr,
        config: &Config,
        tunnel_ids: &mut TunnelIdTracker,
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
                let remote_timestamp = reader.read_u64();
                let remote_public_key =
                    hybrid::KemPublicKey::from_bytes(reader.read(hybrid::kem_public_key_bytes()));
                let remote_transcript_signature = reader.read(hybrid::signature_bytes());
                let remote_certificate = Certificate::from_bytes(reader.read_all(), &config.pki.ca);

                let now = SystemTime::now();
                if (SystemTime::UNIX_EPOCH + Duration::from_secs(remote_timestamp))
                    .duration_since(now)
                    .unwrap_or_else(|e| e.duration())
                    > Duration::from_secs(60)
                {
                    panic!("handshake timestamp is off by more than 60 seconds");
                }

                let mut transcript = Transcript::new();

                transcript.update(&u128::to_le_bytes(incoming_packet.handshake_id));
                transcript.update(&u64::to_le_bytes(remote_timestamp));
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
                self.timestamp = Some(remote_timestamp);
                self.death_time += TUNNEL_TIMEOUT;

                tunnel_ids.add(remote_certificate.ip, self.local_tunnel_id);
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
                self.death_time += TUNNEL_TIMEOUT;

                self.outgoing = None;
            }
            HandshakeState::Ready(_) => {
                // TODO: I think we might want to authenticate these ready messages?
                if self.role == TunnelRole::Initiator {
                    // send ready to prevent any further messages
                    self.send_ready(self.handshake_id, socket, addr);
                }
                self.outgoing = None;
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

struct TunnelIdTracker {
    tunnel_ids: BTreeMap<Ipv6Addr, Vec<u32>>,
}

impl TunnelIdTracker {
    pub fn new() -> TunnelIdTracker {
        TunnelIdTracker {
            tunnel_ids: BTreeMap::new(),
        }
    }

    pub fn add(&mut self, addr: Ipv6Addr, tunnel_id: u32) {
        self.tunnel_ids.entry(addr).or_default().push(tunnel_id);
    }

    pub fn get(&self, addr: &Ipv6Addr, tunnels: &BTreeMap<u32, Tunnel>) -> Option<u32> {
        let tunnel_ids = self.tunnel_ids.get(addr)?;
        tunnel_ids
            .iter()
            .map(|tunnel_id| (tunnel_id, tunnels.get(tunnel_id).unwrap()))
            .max_by(|(_, left), (_, right)| {
                // tunnels are only added to this struct once the timestamp is known
                left.timestamp
                    .unwrap()
                    .cmp(&right.timestamp.unwrap())
                    .then(left.handshake_id.cmp(&right.handshake_id))
            })
            .and_then(|(tunnel_id, _)| Some(*tunnel_id))
    }

    pub fn cleanup(&mut self, tunnels: &BTreeMap<u32, Tunnel>) {
        self.tunnel_ids.retain(|_addr, ids| {
            ids.retain(|id| tunnels.contains_key(id));
            ids.len() > 0
        });
    }

    /// Clear the entire tunnel ID tracker. This is useful when changing
    /// the certificate, since all tunnels are deprecated then and should
    /// not be used anymore for sending packets.
    pub fn clear(&mut self) {
        self.tunnel_ids.clear();
    }
}

fn main() {
    let (mut signal_read_end, signal_write_end) = UnixStream::pair().unwrap();
    signal_read_end.set_nonblocking(true).unwrap();
    signal_hook::low_level::pipe::register(SIGHUP, signal_write_end).unwrap();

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
    let mut config = Config::load(&config_path.to_str().unwrap());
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
        poller
            .add(&signal_read_end, Event::readable(SIGNAL_KEY))
            .unwrap();
    }
    // all tunnels that are currently alive
    let mut tunnels: BTreeMap<u32, Tunnel> = BTreeMap::new();
    // mapping from overlay IPs to tunnel IDs
    let mut tunnel_ids = TunnelIdTracker::new();
    // mapping from handshake IDs to tunnel IDs
    let mut tunnel_handshakes: BTreeMap<u128, u32> = BTreeMap::new();
    let mut tunnel_id_counter = 0;
    loop {
        let mut events = Events::new();
        let next_wakeup = tunnels.values().map(|t| t.get_timeout()).min();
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
                                    let ready_state = match &mut tunnel.handshake_state {
                                        HandshakeState::Ready(ready_state) => ready_state,
                                        _ => {
                                            println!("handshake not yet complete, dropping packet");
                                            continue;
                                        }
                                    };
                                    let is_keepalive = decapsulate_packet(
                                        &buf[0..len],
                                        &tun,
                                        ready_state,
                                        config.pki.certificate.ip,
                                    );
                                    // TODO: I'm not sure if we should call this for packets that fail authentication
                                    tunnel.notify_received_packet(is_keepalive);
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
                                                timestamp: None,
                                                deprecated: false,
                                                death_time: SystemTime::now() + HANDSHAKE_TIMEOUT,
                                                has_rekeyed: false,
                                                is_dead: false,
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
                                if let Some(tunnel_id) = tunnel_ids.get(&packet.dst_addr, &tunnels)
                                {
                                    // tunnel already open
                                    let tunnel = tunnels.get_mut(&tunnel_id).unwrap();
                                    let perform_rekey = tunnel.send_packet(&content, &udp);
                                    if perform_rekey {
                                        let ready_state = match &tunnel.handshake_state {
                                            HandshakeState::Ready(ready_state) => ready_state,
                                            _ => panic!(
                                                "attempted rekey on tunnel that is not alive"
                                            ),
                                        };
                                        Tunnel::initiate(
                                            &config,
                                            &mut tunnel_id_counter,
                                            ready_state.remote_ip,
                                            tunnel.underlay_addr,
                                            vec![],
                                            &udp,
                                            &mut tunnels,
                                            &mut tunnel_ids,
                                            &mut tunnel_handshakes,
                                        );
                                    }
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
                                    Tunnel::initiate(
                                        &config,
                                        &mut tunnel_id_counter,
                                        packet.dst_addr,
                                        underlay_addr,
                                        vec![content],
                                        &udp,
                                        &mut tunnels,
                                        &mut tunnel_ids,
                                        &mut tunnel_handshakes,
                                    );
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
                SIGNAL_KEY => {
                    let mut buf = [0u8; 10];
                    loop {
                        match signal_read_end.read(&mut buf) {
                            Ok(_) => {
                                println!("received SIGHUP, reloading config...");
                                if config.reload() {
                                    println!("certificate changed, deprecated all tunnels");
                                    // mark all tunnels as deprecated so no keepalives are sent anymore
                                    for tunnel in tunnels.values_mut() {
                                        tunnel.deprecated = true;
                                    }
                                    // remove all IP to tunnel mappings
                                    tunnel_ids.clear();
                                }
                            }
                            Err(e) => {
                                if e.kind() == ErrorKind::WouldBlock {
                                    break;
                                }
                                panic!("error while reading signal pipe: {}", e);
                            }
                        }
                    }
                    poller
                        .modify(&signal_read_end, Event::readable(SIGNAL_KEY))
                        .unwrap();
                }
                _ => panic!("invalid poller key {}", ev.key),
            }
        }
        tunnels.retain(|_id, tunnel| {
            tunnel.handle_timeout(&udp);
            !tunnel.is_dead
        });
        tunnel_ids.cleanup(&tunnels);
        tunnel_handshakes.retain(|_handshake_id, tunnel_id| tunnels.contains_key(tunnel_id));
    }
}

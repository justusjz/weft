use std::{
    collections::BTreeMap,
    net::{Ipv6Addr, SocketAddr, UdpSocket},
    time::{Duration, SystemTime},
};

use hkdf::Hkdf;
use rand_core::RngCore;
use sha2::Sha256;

use crate::{
    certificate::{Certificate, CertificateError, CertificateTBS},
    config::Config,
    conntrack::Conntrack,
    encapsulation::{decapsulate_packet, encapsulate_packet},
    firewall::{PacketConnData, passes_firewall, passes_static_firewall},
    hybrid,
    manager::{
        INNER_PACKET_TYPE_DATA, OUTER_PACKET_TYPE_INITIATE, OUTER_PACKET_TYPE_READY,
        OUTER_PACKET_TYPE_RESPOND, TunnelIdTracker,
    },
    reader::Reader,
    reliable::{OutgoingPacket, PartialIncomingPacket},
    replay::ReplayWindow,
    transcript::Transcript,
};

/// Generate a secure 128 bit number for use as a handshake ID
fn generate_handshake_id() -> u128 {
    let mut bytes = [0u8; 16];
    rand_core::OsRng.fill_bytes(&mut bytes);
    u128::from_le_bytes(bytes)
}

/// The amount of time until a handshake is given up.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_mins(1);
/// HANDSHAKE_TIMEOUT + TUNNEL_TIMEOUT is the absolute maximum lifetime of a tunnel.
const TUNNEL_TIMEOUT: Duration = Duration::from_mins(14);
/// The amount of time before the tunnel death that a rekey is attempted by the initiator.
const REKEY_AT: Duration = Duration::from_mins(1);
/// The amount of time before a lighthouse query is retried.
const LIGHTHOUSE_QUERY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq)]
pub enum TunnelRole {
    Initiator {
        /// The overlay IP address the initiator wants to talk to.
        /// If we peer returns a certificate that does not match
        /// this IP, we cancel the handshake.
        /// TODO: check that this is actually verified!
        desired_ip: Ipv6Addr,
    },
    Responder,
}

pub struct HandshakeReadyState {
    /// The shared secret key used for encrypting inbound packets
    /// by our peer, which we can use to decrypt packets again.
    pub local_key: chacha20poly1305::Key,
    /// The shared secret key we use for encrypting outbound packets
    /// we want to send to our peer.
    pub remote_key: chacha20poly1305::Key,
    /// Nonce counter for packets we're sending.
    pub counter: u64,
    pub remote_tunnel_id: u32,
    pub remote_cert: CertificateTBS,
    /// Replay window to detect duplicates in received data.
    pub replay_window: ReplayWindow,
    /// The amount of time until we need to send a keepalive to keep
    /// the tunnel open. This is set only when we receive a non-keepalive
    /// packet from our peer, and is cleared immediately once we send a
    /// packet again (keepalive or not). When this expires, we send a
    /// keepalive. Always `None` for deprecated tunnels.
    send_keepalive_timeout: Option<SystemTime>,
    /// The amount of time until we need to receive a packet/keepalive
    /// from our peer. This is set only when we send a non-keepalive packet
    /// to our peer. If this expires, we consider the tunnel to be dead.
    /// This is set for deprecated tunnels like normal.
    recv_keepalive_timeout: Option<SystemTime>,
}

pub enum HandshakeState {
    /// The handshake has not started yet, we're waiting on
    /// response to our lighthouse query to learn the underlay
    /// IP address. This state is only valid for the initiator
    /// role.
    Discovering,
    /// We detected a packet for this handshake, but we haven't
    /// yet received a full handshake message, and are just
    /// waiting. This state is only valid for the responder role.
    Pending,
    /// We sent off the initiate message, with the following secret
    /// key and current transcript, and are waiting for response
    /// from the responder. This state is only valid for the
    /// initiator role.
    Initiate {
        /// The ephemeral KEM secret key we use to secure this handshake.
        secret_key: hybrid::KemSecretKey,
        /// The transcript containing our handshake message until now,
        /// used to later verify that the responder received everything
        /// correctly.
        transcript: Transcript,
    },
    /// The handshake is complete, and we can start sending data. This
    /// state is valid for both initiator and responder roles.
    Ready(HandshakeReadyState),
}

impl HandshakeState {
    pub fn get_timeout(&self) -> Option<SystemTime> {
        match self {
            HandshakeState::Ready(ready_state) => [
                ready_state.recv_keepalive_timeout,
                ready_state.send_keepalive_timeout,
            ]
            .iter()
            .flatten()
            .min()
            .and_then(|s| Some(*s)),
            _ => None,
        }
    }
}

impl HandshakeReadyState {
    /// Construct the handshake ready state data from an HKDF,
    /// which is derived from the exchanged shared secrets during
    /// the handshake.
    fn new(
        hkdf: &Hkdf<Sha256>,
        role: TunnelRole,
        remote_tunnel_id: u32,
        remote_cert: CertificateTBS,
    ) -> HandshakeReadyState {
        let mut initiator_key_raw = [0u8; 32];
        let mut responder_key_raw = [0u8; 32];
        hkdf.expand(b"initiator", &mut initiator_key_raw).unwrap();
        hkdf.expand(b"responder", &mut responder_key_raw).unwrap();
        let initiator_key = chacha20poly1305::Key::clone_from_slice(&initiator_key_raw);
        let responder_key = chacha20poly1305::Key::clone_from_slice(&responder_key_raw);
        HandshakeReadyState {
            local_key: match role {
                TunnelRole::Initiator { desired_ip: _ } => initiator_key,
                TunnelRole::Responder => responder_key,
            },
            remote_key: match role {
                TunnelRole::Initiator { desired_ip: _ } => responder_key,
                TunnelRole::Responder => initiator_key,
            },
            counter: 0,
            remote_tunnel_id,
            remote_cert,
            // initially, the tunnel is assumed to be alive, we don't
            // need to send any keepalives
            recv_keepalive_timeout: None,
            send_keepalive_timeout: None,
            replay_window: ReplayWindow::new(),
        }
    }
}

pub struct UnderlayConnection {
    /// The underlay IP address of the peer we're
    /// communicating with.
    pub underlay_addr: SocketAddr,
    /// A partial incoming packet. We have only received
    /// some fragments, not the full packet yet.
    pub incoming: PartialIncomingPacket,
    /// A pending outgoing handshake packet that has
    /// been sent already, but not yet acknowledged.
    /// We keep sending this regularly.
    pub outgoing: Option<OutgoingPacket>,
}

pub struct Tunnel {
    pub role: TunnelRole,
    pub handshake_state: HandshakeState,
    pub local_tunnel_id: u32,
    pub handshake_id: u128,
    /// Packets that should be sent from our host as soon as the
    /// tunnel is open. These are not yet encrypted or similar.
    pub outgoing_queue: Vec<Vec<u8>>,
    pub retry_lighthouse_query: Option<SystemTime>,
    pub timestamp: Option<u64>,
    /// Whether the tunnel is deprecated. If it is deprecated, we
    /// don't send keepalives anymore (and don't send any normal
    /// packets through it either), which causes our peer to drop
    /// the tunnel (and potentially re-negotiate another one).
    pub deprecated: bool,
    /// After this time, the tunnel is considered dead. Increases
    /// after a successful handshake to 15 minutes after initiation
    /// (on the initiator's side).
    pub death_time: SystemTime,
    /// Whether a rekey has already been initiated. Afterwards, a
    /// rekey is not attempted a second time.
    pub has_rekeyed: bool,
    pub is_dead: bool,
    pub underlay: Option<UnderlayConnection>,
}

pub struct RecvPacketResult<'a> {
    pub content: Vec<u8>,
    pub remote_cert: &'a CertificateTBS,
}

impl Tunnel {
    pub fn initiate_new(
        tunnel_id_counter: &mut u32,
        tunnels: &mut BTreeMap<u32, Tunnel>,
        tunnel_handshakes: &mut BTreeMap<u128, u32>,
        desired_ip: Ipv6Addr,
        queue: Vec<Vec<u8>>,
    ) -> u32 {
        let local_tunnel_id = *tunnel_id_counter;
        *tunnel_id_counter += 1;
        let handshake_id = generate_handshake_id();
        let timestamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        tunnels.insert(
            local_tunnel_id,
            Tunnel {
                role: TunnelRole::Initiator { desired_ip },
                handshake_state: HandshakeState::Discovering,
                underlay: None,
                handshake_id,
                local_tunnel_id,
                outgoing_queue: queue,
                timestamp: Some(timestamp),
                deprecated: false,
                death_time: SystemTime::now() + HANDSHAKE_TIMEOUT,
                retry_lighthouse_query: Some(SystemTime::now() + LIGHTHOUSE_QUERY_TIMEOUT),
                has_rekeyed: false,
                is_dead: false,
            },
        );
        tunnel_handshakes.insert(handshake_id, local_tunnel_id);
        local_tunnel_id
    }

    /// Handle the lighthouse's response to our query. This starts the
    /// handshake. Only has an effect if called on the initiator while
    /// in state `HandshakeState::Discovering`.
    pub fn handle_lighthouse_response(
        &mut self,
        overlay_ip: Ipv6Addr,
        underlay_addr: SocketAddr,
        config: &Config,
        udp: &UdpSocket,
    ) {
        match (&self.handshake_state, &self.role) {
            (HandshakeState::Discovering, TunnelRole::Initiator { desired_ip }) => {
                if overlay_ip != *desired_ip {
                    // wrong overlay IP
                    return;
                }

                println!(
                    "resolved peer {} to underlay address {}",
                    desired_ip, underlay_addr
                );

                // start the handshake
                let (public_key, secret_key) = hybrid::generate_kem_keypair();
                let mut transcript = Transcript::new();

                let public_key_bytes = public_key.as_bytes();

                // TODO: why are we not storing the local tunnel ID here?
                transcript.update(&u128::to_le_bytes(self.handshake_id));
                transcript.update(&u64::to_le_bytes(self.timestamp.unwrap()));
                transcript.update(&public_key_bytes);
                transcript.update(&config.pki.certificate_bytes);

                let transcript_signature = transcript.sign(&config.pki.key);

                transcript.update(&transcript_signature);

                let mut packet_data = Vec::new();
                packet_data.extend_from_slice(&u32::to_le_bytes(self.local_tunnel_id));
                packet_data.extend_from_slice(&u64::to_le_bytes(self.timestamp.unwrap()));
                packet_data.extend_from_slice(&public_key_bytes);
                packet_data.extend_from_slice(&transcript_signature);
                packet_data.extend_from_slice(&config.pki.certificate_bytes);
                self.underlay = Some(UnderlayConnection {
                    underlay_addr,
                    incoming: PartialIncomingPacket::Empty {
                        expected_tag: OUTER_PACKET_TYPE_RESPOND,
                    },
                    outgoing: Some(OutgoingPacket::new(
                        packet_data,
                        OUTER_PACKET_TYPE_INITIATE,
                        self.handshake_id,
                        udp,
                        underlay_addr,
                    )),
                });
                self.handshake_state = HandshakeState::Initiate {
                    secret_key,
                    transcript,
                };
                // we don't need to query the lighthouse a second time
                self.retry_lighthouse_query = None;
            }
            _ => {
                // we aren't expecting a response
                return;
            }
        }
    }

    pub fn recv_packet<'a>(
        &'a mut self,
        packet: &[u8],
        conntrack: &mut Conntrack,
        config: &Config,
    ) -> Option<RecvPacketResult<'a>> {
        let ready_state = match &mut self.handshake_state {
            HandshakeState::Ready(ready_state) => ready_state,
            _ => {
                // handshake still pending, drop packet
                return None;
            }
        };
        if ready_state.remote_cert.not_after < SystemTime::now() {
            // the peer's certificate expired, drop this packet and mark
            // the tunnel as dead
            self.is_dead = true;
            return None;
        }
        let content = match decapsulate_packet(packet, ready_state) {
            Some(content) => content,
            None => {
                // invalid packet
                return None;
            }
        };
        // we got a packet, our tunnel is alive
        ready_state.recv_keepalive_timeout = None;
        let is_keepalive = content.len() == 0;
        if !is_keepalive && !self.deprecated && ready_state.send_keepalive_timeout.is_none() {
            // we have to send a packet within 5 seconds
            ready_state.send_keepalive_timeout = Some(SystemTime::now() + Duration::from_secs(5));
        }
        // check firewall, be careful with keepalives
        if !is_keepalive && content[0] == INNER_PACKET_TYPE_DATA {
            // TODO: this could panic
            let conn_data = PacketConnData::extract(&content[1..9], &content[9..]);
            if !passes_firewall(
                &config.firewall.inbound,
                &ready_state.remote_cert,
                conn_data,
                conntrack,
            ) {
                // packet doesn't pass firewall
                println!(
                    "packet from peer {} did not pass firewall",
                    ready_state.remote_cert.ip
                );
                return None;
            }
        }
        if is_keepalive {
            None
        } else {
            Some(RecvPacketResult {
                content,
                remote_cert: &ready_state.remote_cert,
            })
        }
    }

    fn send_packet_internal(
        packet: &[u8],
        udp: &UdpSocket,
        ready_state: &mut HandshakeReadyState,
        underlay_addr: SocketAddr,
        conntrack: &mut Conntrack,
        config: &Config,
    ) {
        // pay attention to keepalives
        if packet.len() > 0 && packet[0] == INNER_PACKET_TYPE_DATA {
            // TODO: this may panic
            let conn_data = PacketConnData::extract(&packet[1..9], &packet[9..]);
            // check if return packet would pass through static firewall
            if !passes_static_firewall(
                &config.firewall.inbound,
                &ready_state.remote_cert,
                conn_data.swap(),
            ) {
                // otherwise, add a conntrack rule
                conntrack.insert_outgoing(ready_state.remote_cert.ip, conn_data);
            }
        }

        encapsulate_packet(packet, udp, ready_state, underlay_addr);
    }

    /// Send a packet over this tunnel.
    /// Returns true if a rekey should be performed. A rekey will never be
    /// requested when sending keepalive packets.
    #[must_use]
    pub fn send_packet(
        &mut self,
        content: &[u8],
        udp: &UdpSocket,
        conntrack: &mut Conntrack,
        config: &Config,
    ) -> bool {
        let ready_state = match &mut self.handshake_state {
            HandshakeState::Ready(ready_state) => ready_state,
            _ => {
                // handshake still pending, queue packet
                // TODO: limit length maybe?
                self.outgoing_queue.push(content.to_vec());
                return false;
            }
        };
        if ready_state.remote_cert.not_after < SystemTime::now() {
            // remote certificate expired, do not send this packet
            self.is_dead = true;
            // also do not request a rekey, that is the task of the peer
            // (they would trigger a rekey anyways if their certificate changed)
            return false;
        }
        Tunnel::send_packet_internal(
            &content,
            &udp,
            ready_state,
            self.underlay.as_ref().unwrap().underlay_addr,
            conntrack,
            config,
        );
        // we sent a packet, we don't need to send a keepalive for now
        ready_state.send_keepalive_timeout = None;
        if content.len() > 0 {
            if ready_state.recv_keepalive_timeout.is_none() {
                // we sent a non-keepalive packet, expect a packet within 10 seconds
                ready_state.recv_keepalive_timeout =
                    Some(SystemTime::now() + Duration::from_secs(10));
            }
            // check whether we should request a rekey
            let time_left = self
                .death_time
                .duration_since(SystemTime::now())
                .unwrap_or(Duration::ZERO);
            if !self.has_rekeyed
                && time_left < REKEY_AT
                && let TunnelRole::Initiator { desired_ip: _ } = self.role
            {
                // request rekey
                self.has_rekeyed = true;
                return true;
            }
        }
        // rekeys are never requested for keepalives, otherwise the tunnel
        // would possibly be renewed by accident
        false
    }

    pub fn get_timeout(&self) -> SystemTime {
        *[
            // resending handshake packets
            self.underlay
                .as_ref()
                .and_then(|o| o.outgoing.as_ref())
                .and_then(|o| Some(o.get_next_timeout())),
            // send and recv keepalive timeouts
            self.handshake_state.get_timeout(),
            // lighthouse query timeouts
            self.retry_lighthouse_query,
            // maximum tunnel lifetime
            Some(self.death_time),
        ]
        .iter()
        .flatten()
        .min()
        .unwrap()
    }

    /// Process pending timeouts.
    /// Afterwards, check tunnel.is_dead to determine whether to remove the tunnel.
    /// Returns true if the lighthouse query timer expired.
    #[must_use]
    pub fn handle_timeout(
        &mut self,
        udp: &UdpSocket,
        conntrack: &mut Conntrack,
        config: &Config,
    ) -> bool {
        let now = SystemTime::now();
        // handle tunnel timeouts
        if self.death_time.le(&now) {
            match &self.handshake_state {
                HandshakeState::Ready(_) => println!("tunnel died after maximum time"),
                _ => println!("handshake timed out"),
            }
            self.is_dead = true;
            return false;
        }
        // handle keepalives
        match &mut self.handshake_state {
            HandshakeState::Ready(ready_state) => {
                if ready_state
                    .recv_keepalive_timeout
                    .is_some_and(|t| t.le(&now))
                {
                    // we didn't receive a packet within 10 seconds, terminate the tunnel
                    println!("tunnel with {} is dead", ready_state.remote_cert.ip);
                    self.is_dead = true;
                    return false;
                }
                if ready_state
                    .send_keepalive_timeout
                    .is_some_and(|t| t.le(&now))
                {
                    // we don't have real traffic to send, send a keepalive
                    println!("debug: sending keepalive!");
                    // this is a keepalive, it can never trigger a rekey
                    let _ = self.send_packet(&[], udp, conntrack, config);
                    // we don't need to reset `send_keepalive_timeout` here, that's
                    // handled by `send_packet` already
                }
            }
            // no keepalives for tunnels that haven't finished the handshake
            _ => {}
        }
        // handle reliable handshake packet sending
        match self.underlay.as_mut() {
            Some(underlay) => {
                let underlay_addr = underlay.underlay_addr;
                if let Some(outgoing) = &mut underlay.outgoing {
                    if outgoing.get_next_timeout().le(&now) {
                        outgoing.retransmit(udp, underlay_addr);
                    }
                }
            }
            None => {}
        }
        // handle lighthouse query timeouts
        match self.retry_lighthouse_query {
            Some(retry_lighthouse_query) => retry_lighthouse_query.le(&now),
            None => false,
        }
    }

    pub fn add_fragment(
        &mut self,
        fragment: &[u8],
        socket: &UdpSocket,
        addr: SocketAddr,
        config: &Config,
        tunnel_ids: &mut TunnelIdTracker,
        conntrack: &mut Conntrack,
    ) {
        let underlay = match self.underlay.as_mut() {
            Some(underlay) => underlay,
            None => return,
        };
        let underlay_addr = underlay.underlay_addr;
        // `underlay.incoming` handles reassembly of the handshake packet
        let incoming_packet = match underlay.incoming.add_fragment(fragment) {
            Some(packet) => packet,
            None => return,
        };
        match &mut self.handshake_state {
            HandshakeState::Discovering => {
                // still discovering, ignore all packets
                return;
            }
            HandshakeState::Pending => {
                if incoming_packet.tag != OUTER_PACKET_TYPE_INITIATE {
                    // not an init packet, ignore
                    return;
                }
                println!("Received handshake step 1");
                let mut reader = Reader::new(&incoming_packet.data);
                let remote_tunnel_id = match reader.read_u32() {
                    Some(id) => id,
                    None => return,
                };
                let remote_timestamp = match reader.read_u64() {
                    Some(timestamp) => timestamp,
                    None => return,
                };
                let remote_kem_public_key_bytes = match reader.read(hybrid::kem_public_key_bytes())
                {
                    Some(bytes) => bytes,
                    None => return,
                };
                let remote_public_key =
                    match hybrid::KemPublicKey::from_bytes(remote_kem_public_key_bytes) {
                        Ok(pk) => pk,
                        Err(_) => return,
                    };
                let remote_transcript_signature = match reader.read(hybrid::signature_bytes()) {
                    Some(bytes) => bytes,
                    None => return,
                };
                let remote_cert_bytes = reader.read_all();
                let remote_certificate =
                    match Certificate::from_bytes(remote_cert_bytes, &config.pki.ca) {
                        Ok(cert) => cert,
                        Err(err) => {
                            match err {
                                CertificateError::Expired => {
                                    println!("remote certificate of peer is expired")
                                }
                                CertificateError::InvalidEncoding => {
                                    println!("remote certificate of peer is invalid")
                                }
                                CertificateError::InvalidSignature => println!(
                                    "remote certificate of peer does not have a valid signature"
                                ),
                            }
                            return;
                        }
                    };

                let now = SystemTime::now();
                if (SystemTime::UNIX_EPOCH + Duration::from_secs(remote_timestamp))
                    .duration_since(now)
                    .unwrap_or_else(|e| e.duration())
                    > Duration::from_secs(60)
                {
                    println!("received handshake timestamp that is off by more than 60 seconds");
                    return;
                }

                let mut transcript = Transcript::new();

                transcript.update(&u128::to_le_bytes(incoming_packet.handshake_id));
                transcript.update(&u64::to_le_bytes(remote_timestamp));
                transcript.update(&remote_public_key.as_bytes());
                transcript.update(remote_cert_bytes);

                if !transcript
                    .is_valid_signature(remote_transcript_signature, &remote_certificate.public_key)
                {
                    println!("invalid transcript signature from initiator");
                    return;
                }

                transcript.update(remote_transcript_signature);

                let (hkdf, ciphertext) = remote_public_key.encapsulate();
                let mut packet = Vec::new();

                transcript.update(&ciphertext);
                transcript.update(&config.pki.certificate_bytes);
                let local_transcript_signature = transcript.sign(&config.pki.key);

                packet.extend_from_slice(&u32::to_le_bytes(self.local_tunnel_id));

                packet.extend_from_slice(&ciphertext);
                packet.extend_from_slice(&local_transcript_signature);
                packet.extend_from_slice(&config.pki.certificate_bytes);

                let outgoing = OutgoingPacket::new(
                    packet,
                    OUTER_PACKET_TYPE_RESPOND,
                    self.handshake_id,
                    socket,
                    addr,
                );
                underlay.outgoing = Some(outgoing);
                underlay.incoming = PartialIncomingPacket::Empty {
                    expected_tag: OUTER_PACKET_TYPE_READY,
                };
                let remote_ip = remote_certificate.ip;
                self.handshake_state = HandshakeState::Ready(HandshakeReadyState::new(
                    &hkdf,
                    self.role,
                    remote_tunnel_id,
                    remote_certificate,
                ));
                self.timestamp = Some(remote_timestamp);
                self.death_time += TUNNEL_TIMEOUT;

                tunnel_ids.add(remote_ip, self.local_tunnel_id);
            }
            HandshakeState::Initiate {
                secret_key,
                transcript,
            } => {
                if incoming_packet.tag != OUTER_PACKET_TYPE_RESPOND {
                    // not a respond packet, ignore
                    return;
                }
                println!("Received handshake step 2");
                // our initiation was received
                underlay.outgoing = None;
                let mut reader = Reader::new(&incoming_packet.data);

                let remote_tunnel_id = match reader.read_u32() {
                    Some(id) => id,
                    None => return,
                };
                let ciphertext = match reader.read(hybrid::kem_ciphertext_bytes()) {
                    Some(bytes) => bytes,
                    None => return,
                };
                let remote_transcript_signature = match reader.read(hybrid::signature_bytes()) {
                    Some(bytes) => bytes,
                    None => return,
                };
                let remote_cert_bytes = reader.read_all();
                let remote_certificate =
                    match Certificate::from_bytes(remote_cert_bytes, &config.pki.ca) {
                        Ok(cert) => cert,
                        Err(err) => {
                            match err {
                                CertificateError::Expired => {
                                    println!("remote certificate of peer is expired")
                                }
                                CertificateError::InvalidEncoding => {
                                    println!("remote certificate of peer is invalid")
                                }
                                CertificateError::InvalidSignature => println!(
                                    "remote certificate of peer does not have a valid signature"
                                ),
                            }
                            return;
                        }
                    };

                transcript.update(ciphertext);
                transcript.update(remote_cert_bytes);

                if !transcript
                    .is_valid_signature(remote_transcript_signature, &remote_certificate.public_key)
                {
                    panic!("invalid transcript signature from responder");
                }
                let desired_ip = match self.role {
                    TunnelRole::Initiator { desired_ip } => desired_ip,
                    _ => panic!("cannot be in handshake state initiate with different tunnel role"),
                };
                if remote_certificate.ip != desired_ip {
                    panic!(
                        "desired peer is {}, but handshaked with peer {}",
                        desired_ip, remote_certificate.ip
                    );
                }

                let hkdf = match secret_key.decapsulate(&ciphertext) {
                    Ok(hkdf) => hkdf,
                    Err(_) => return,
                };

                self.send_ready(self.handshake_id, socket, addr);
                let remote_ip = remote_certificate.ip;
                let mut ready_state = HandshakeReadyState::new(
                    &hkdf,
                    self.role,
                    remote_tunnel_id,
                    remote_certificate,
                );
                // we now have the shared_secret, so we can process the outgoing packet queue
                for packet in &self.outgoing_queue {
                    Tunnel::send_packet_internal(
                        packet,
                        socket,
                        &mut ready_state,
                        underlay_addr,
                        conntrack,
                        config,
                    );
                }
                self.outgoing_queue.clear();
                self.handshake_state = HandshakeState::Ready(ready_state);
                self.death_time += TUNNEL_TIMEOUT;
                // this tunnel is ready for sending
                tunnel_ids.add(remote_ip, self.local_tunnel_id);
            }
            HandshakeState::Ready(ready_state) => {
                // TODO: I think we might want to authenticate these ready messages?
                if incoming_packet.tag == OUTER_PACKET_TYPE_READY
                    && self.role == TunnelRole::Responder
                {
                    // handshake is complete, stop retransmitting
                    underlay.outgoing = None;
                    // this tunnel is ready for sending
                    tunnel_ids.add(ready_state.remote_cert.ip, ready_state.remote_tunnel_id);
                }
                if let TunnelRole::Initiator { desired_ip: _ } = self.role {
                    // send ready to prevent any further messages
                    self.send_ready(self.handshake_id, socket, addr);
                }
            }
        }
    }

    fn send_ready(&self, handshake_id: u128, socket: &UdpSocket, addr: SocketAddr) {
        let mut buf = Vec::new();
        buf.push(OUTER_PACKET_TYPE_READY); // ready packet
        buf.push(0);
        buf.push(1);
        buf.push(0);
        buf.extend_from_slice(&u128::to_le_bytes(handshake_id));
        socket.send_to(&buf, addr).unwrap();
    }
}

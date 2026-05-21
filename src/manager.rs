use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv6Addr, SocketAddr, UdpSocket},
    str::FromStr,
    time::{Duration, SystemTime},
};

use tun_rs::SyncDevice;

use crate::{
    Ipv6Packet,
    conntrack::Conntrack,
    firewall::PacketConnData,
    reliable::PartialIncomingPacket,
    tunnel::{Tunnel, TunnelRole, UnderlayConnection},
};
use crate::{config::Config, tunnel::HandshakeState};
use crate::{firewall::evaluate_firewall, tunnel::HANDSHAKE_TIMEOUT};

pub struct TunnelIdTracker {
    tunnel_ids: BTreeMap<Ipv6Addr, BTreeSet<u32>>,
}

impl TunnelIdTracker {
    pub fn new() -> TunnelIdTracker {
        TunnelIdTracker {
            tunnel_ids: BTreeMap::new(),
        }
    }

    pub fn add(&mut self, addr: Ipv6Addr, local_tunnel_id: u32) {
        self.tunnel_ids
            .entry(addr)
            .or_default()
            .insert(local_tunnel_id);
    }

    /// Retrieve the tunnel ID with the highest timestamp (and then handshake ID)
    /// for this overlay IP address.
    pub fn get(&self, addr: &Ipv6Addr, tunnels: &BTreeMap<u32, Tunnel>) -> Option<u32> {
        let tunnel_ids = self.tunnel_ids.get(addr)?;
        tunnel_ids
            .iter()
            .map(|local_tunnel_id| (local_tunnel_id, tunnels.get(local_tunnel_id).unwrap()))
            .max_by(|(_, left), (_, right)| {
                // tunnels are only added to this struct once the timestamp is known
                left.timestamp
                    .unwrap()
                    .cmp(&right.timestamp.unwrap())
                    .then(left.handshake_id.cmp(&right.handshake_id))
            })
            .and_then(|(local_tunnel_id, _)| Some(*local_tunnel_id))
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

pub struct TunnelManager {
    hostmap: BTreeMap<Ipv6Addr, SocketAddr>,
    tunnels: BTreeMap<u32, Tunnel>,
    tunnel_ids: TunnelIdTracker,
    tunnel_handshakes: BTreeMap<u128, u32>,
    tunnel_id_counter: u32,
    next_lighthouse_ping: Option<SystemTime>,
    conntrack: Conntrack,
}

pub const OUTER_PACKET_TYPE_INITIATE: u8 = 1;
pub const OUTER_PACKET_TYPE_RESPOND: u8 = 2;
pub const OUTER_PACKET_TYPE_READY: u8 = 4;
pub const OUTER_PACKET_TYPE_DATA: u8 = 5;

const INNER_PACKET_TYPE_DATA: u8 = 0;
const INNER_PACKET_TYPE_PING: u8 = 1;
const INNER_PACKET_TYPE_QUERY: u8 = 2;
const INNER_PACKET_TYPE_RESPONSE: u8 = 3;

const LIGHTHOUSE_PING_INTERVAL: Duration = Duration::from_secs(10);

impl TunnelManager {
    pub fn new(config: &Config) -> TunnelManager {
        TunnelManager {
            hostmap: BTreeMap::new(),
            tunnels: BTreeMap::new(),
            tunnel_ids: TunnelIdTracker::new(),
            tunnel_handshakes: BTreeMap::new(),
            tunnel_id_counter: 0,
            next_lighthouse_ping: if config.lighthouse.am_lighthouse {
                None
            } else {
                Some(SystemTime::now() + Duration::from_secs(1))
            },
            conntrack: Conntrack::new(),
        }
    }

    pub fn get_timeout(&self) -> Option<SystemTime> {
        [
            self.next_lighthouse_ping,
            self.tunnels.values().map(|t| t.get_timeout()).min(),
            Some(self.conntrack.get_timeout()),
        ]
        .iter()
        .flatten()
        .min()
        .and_then(|s| Some(*s))
    }

    pub fn notify_cert_reload(&mut self) {
        // mark all tunnels as deprecated, so we don't send keepalives anymore
        for tunnel in self.tunnels.values_mut() {
            tunnel.deprecated = true;
        }
        self.tunnel_ids.clear();
    }

    pub fn handle_timeout(&mut self, udp: &UdpSocket, config: &Config) {
        if let Some(next_lighthouse_ping) = self.next_lighthouse_ping {
            if next_lighthouse_ping.le(&SystemTime::now()) {
                println!("Lighthouse ping");
                let mut packet = Vec::new();
                packet.push(INNER_PACKET_TYPE_PING);
                for lighthouse in &config.lighthouse.hosts {
                    self.send_packet(lighthouse, &packet, false, udp, config);
                }
                self.next_lighthouse_ping = Some(SystemTime::now() + LIGHTHOUSE_PING_INTERVAL)
            }
        }
        let mut pending_lighthouse_queries = BTreeSet::new();
        // handle timeouts for all tunnels
        for tunnel in self.tunnels.values_mut() {
            // `handle_timeout` returns true if the lighthouse query timer for this tunnel expired
            if tunnel.handle_timeout(udp) {
                match tunnel.role {
                    TunnelRole::Initiator { desired_ip } => {
                        pending_lighthouse_queries.insert(desired_ip);
                    }
                    _ => panic!("tunnel with role responder asked for lighthouse query"),
                }
            }
        }
        // resend expired lighthouse queries
        for desired_ip in pending_lighthouse_queries {
            self.send_query(&desired_ip, udp, config);
        }
        // handle expired conntrack entries
        self.conntrack.handle_timeout();
        // remove all dead tunnels
        self.tunnels.retain(|_id, tunnel| !tunnel.is_dead);
        // remove dangling overlay IP -> tunnel ID mappings
        self.tunnel_ids.cleanup(&self.tunnels);
        // remove dangling tunnel handshakes
        self.tunnel_handshakes
            .retain(|_handshake_id, local_tunnel_id| self.tunnels.contains_key(local_tunnel_id));
    }

    /// Perform a rekey of the specified tunnel ID. A rekey simply creates
    /// a new tunnel with the same peer, but starts fresh. The old tunnel
    /// keeps working.
    fn rekey(
        &mut self,
        local_tunnel_id: u32,
        overlay_ip: Ipv6Addr,
        config: &Config,
        udp: &UdpSocket,
    ) {
        let tunnel = self.tunnels.get_mut(&local_tunnel_id).unwrap();
        let underlay_addr = tunnel.underlay.as_ref().unwrap().underlay_addr;
        // initiate new tunnel
        let local_tunnel_id = Tunnel::initiate_new(
            &mut self.tunnel_id_counter,
            &mut self.tunnels,
            &mut self.tunnel_handshakes,
            overlay_ip,
            Vec::new(),
        );
        // fake lighthouse response, since we know the result already
        self.tunnels
            .get_mut(&local_tunnel_id)
            .unwrap()
            .handle_lighthouse_response(overlay_ip, underlay_addr, config, udp);
        // the tunnel is not yet added to the tunnel ID tracker, so we keep using
        // the old tunnel until this is ready
    }

    pub fn send_packet(
        &mut self,
        overlay_ip: &Ipv6Addr,
        packet: &[u8],
        allow_lookup: bool,
        udp: &UdpSocket,
        config: &Config,
    ) {
        if *overlay_ip == Ipv6Addr::from_str("ff02::2").unwrap() {
            // drop all routers request
            return;
        }
        if packet[0] == INNER_PACKET_TYPE_DATA {
            // TODO: only do this if there is no static firewall rule allowing
            // response packets to this already, otherwise we're just trashing
            // our conntrack table
            self.conntrack.insert_outgoing(
                *overlay_ip,
                PacketConnData::extract(&packet[1..9], &packet[9..]),
            );
        }
        // check the tunnel ID map, find the tunnel ID with the highest rank (highest
        // timestamp, then highest handshake ID as tiebreaker)
        if let Some(local_tunnel_id) = self.tunnel_ids.get(overlay_ip, &self.tunnels) {
            // we already have a tunnel to this destination
            let tunnel = self.tunnels.get_mut(&local_tunnel_id).unwrap();
            // `send_packet` returns true if a rekey is necessary, which is the case
            // if the tunnel has been open too long (> 14 minutes)
            let perform_rekey = tunnel.send_packet(packet, udp);
            if perform_rekey {
                self.rekey(local_tunnel_id, *overlay_ip, config, udp);
            }
        } else {
            // otherwise, create a new tunnel
            let local_tunnel_id = Tunnel::initiate_new(
                &mut self.tunnel_id_counter,
                &mut self.tunnels,
                &mut self.tunnel_handshakes,
                *overlay_ip,
                // queue the current packet immediately
                vec![packet.to_vec()],
            );
            if let Some(underlay_addr) = config.get_static_underlay_addr(overlay_ip) {
                // fake the lighthouse response, since the target has a static underlay address
                self.tunnels
                    .get_mut(&local_tunnel_id)
                    .unwrap()
                    .handle_lighthouse_response(*overlay_ip, underlay_addr, config, udp);
            } else if config.lighthouse.am_lighthouse
                && let Some(underlay_addr) = self.hostmap.get(overlay_ip)
            {
                // we're a lighthouse, and the peer already reported to us
                // fake lighthouse response
                self.tunnels
                    .get_mut(&local_tunnel_id)
                    .unwrap()
                    .handle_lighthouse_response(*overlay_ip, *underlay_addr, config, udp);
            } else if !config.lighthouse.am_lighthouse && allow_lookup {
                // send query to lighthouses (can only be done by non-lighthouses)
                self.send_query(overlay_ip, udp, config);
            } else {
                panic!(
                    "no underlay address in config for {}, but lookup is forbidden",
                    overlay_ip
                );
            };
            // this is the only tunnel to the destination, use it for queueing
            // despite it not being ready yet
            self.tunnel_ids.add(*overlay_ip, local_tunnel_id);
        }
    }

    /// Query the lighthouse to learn the underlay IP address of the peer
    /// identified by `query_overlay_ip`.
    fn send_query(&mut self, query_overlay_ip: &Ipv6Addr, udp: &UdpSocket, config: &Config) {
        if config.lighthouse.am_lighthouse {
            panic!("cannot call send_query for lighthouses");
        }
        if config.lighthouse.hosts.len() == 0 {
            panic!("cannot call send_query when lighthouse.hosts is empty");
        }
        let mut packet = Vec::new();
        packet.push(INNER_PACKET_TYPE_QUERY);
        packet.extend_from_slice(&query_overlay_ip.octets());
        for lighthouse in &config.lighthouse.hosts {
            self.send_packet(lighthouse, &packet, false, udp, config);
        }
    }

    pub fn handle_incoming_packet(
        &mut self,
        src_addr: SocketAddr,
        packet: &[u8],
        udp: &UdpSocket,
        tun: &SyncDevice,
        config: &Config,
    ) {
        let outer_type = packet[0];
        if outer_type == OUTER_PACKET_TYPE_DATA {
            // this is a data packet, look up the tunnel and decrypt
            let local_tunnel_id = u32::from_le_bytes(packet[4..8].try_into().unwrap());
            // TODO: this unwrap can panic in some cases
            let tunnel = self.tunnels.get_mut(&local_tunnel_id).unwrap();
            let result = match tunnel.recv_packet(packet) {
                Some(content) => content,
                None => return,
            };
            let remote_ip = result.remote_cert.ip;
            let message_type = result.content[0];
            if message_type == INNER_PACKET_TYPE_DATA {
                // TODO: this can actually panic
                if !evaluate_firewall(
                    &config.firewall.inbound,
                    result.remote_cert,
                    &result.content[1..9],
                    &result.content[9..],
                    &self.conntrack,
                ) {
                    // packet doesn't pass firewall
                    println!("packet from peer {} did not pass firewall", remote_ip);
                    return;
                }
                // just a data packet, deliver to TUN directly
                let packet = Ipv6Packet {
                    src_addr: remote_ip,
                    dst_addr: config.pki.certificate_tbs.ip,
                    basic_header: &result.content[1..9],
                    content: &result.content[9..],
                };
                tun.send(&packet.as_bytes()).unwrap();
            } else if message_type == INNER_PACKET_TYPE_PING {
                // we received a lighthouse ping
                if !config.lighthouse.am_lighthouse {
                    println!(
                        "received lighthouse ping from {}, but I am not a lighthouse",
                        remote_ip
                    );
                    return;
                }
                // save underlay address to dynamic hostmap for future lookups
                println!("Received ping from {}, underlay {}", remote_ip, src_addr);
                // TODO: what about dual IPv4/IPv6?
                self.hostmap.insert(remote_ip, src_addr);
            } else if message_type == INNER_PACKET_TYPE_QUERY {
                // respond with underlay address from dynamic hostmap
                if !config.lighthouse.am_lighthouse {
                    println!(
                        "received lighthouse query from {}, but I am not a lighthouse",
                        remote_ip
                    );
                    return;
                }
                let parsed_ip = Ipv6Addr::from_octets(result.content[1..17].try_into().unwrap());
                let underlay_addr = self.hostmap.get(&parsed_ip).unwrap();
                let mut response_packet = Vec::new();
                response_packet.push(INNER_PACKET_TYPE_RESPONSE);
                response_packet.extend_from_slice(&parsed_ip.octets());
                // TODO: we might want to choose a different encoding?
                response_packet.extend_from_slice(underlay_addr.to_string().as_bytes());
                let rekey = tunnel.send_packet(&response_packet, udp);
                if rekey {
                    self.rekey(local_tunnel_id, remote_ip, config, udp);
                }
            } else if message_type == INNER_PACKET_TYPE_RESPONSE {
                // we received a response to one of our lighthouse queries
                if !config.lighthouse.hosts.contains(&remote_ip) {
                    println!(
                        "received lighthouse response from non-lighthouse host {}",
                        remote_ip
                    );
                    return;
                }
                if result.content.len() < 18 {
                    println!("lighthouse response was too short");
                    return;
                }
                // this unwrap is safe, content always has length 18 at least
                let query_overlay_ip =
                    Ipv6Addr::from_octets(result.content[1..17].try_into().unwrap());
                let underlay_addr_raw = match str::from_utf8(&result.content[17..]) {
                    Ok(addr) => addr,
                    Err(_) => {
                        println!("lighthouse response contained illegal underlay address");
                        return;
                    }
                };
                let underlay_addr = match SocketAddr::from_str(underlay_addr_raw) {
                    Ok(addr) => addr,
                    Err(_) => {
                        println!("lighthouse response contained illegal underlay address");
                        return;
                    }
                };
                // let every tunnel handle this lighthouse response, they check themselves
                // if they expected this response
                for tunnel in self.tunnels.values_mut() {
                    tunnel.handle_lighthouse_response(query_overlay_ip, underlay_addr, config, udp);
                }
            }
            return;
        }
        // otherwise, it's a handshake packet
        let handshake_id = u128::from_le_bytes(packet[4..20].try_into().unwrap());
        let local_tunnel_id = match self.tunnel_handshakes.get(&handshake_id) {
            // tunnel already created
            Some(local_tunnel_id) => *local_tunnel_id,
            None => {
                if outer_type != OUTER_PACKET_TYPE_INITIATE {
                    println!(
                        "received unexpected handshake packet with outer type {}",
                        outer_type
                    );
                    return;
                }
                // initiate packet, create new tunnel
                let local_tunnel_id = self.tunnel_id_counter;
                self.tunnel_id_counter += 1;
                self.tunnels.insert(
                    local_tunnel_id,
                    Tunnel {
                        role: TunnelRole::Responder,
                        handshake_state: HandshakeState::Pending,
                        underlay: Some(UnderlayConnection {
                            incoming: PartialIncomingPacket::Empty {
                                expected_tag: OUTER_PACKET_TYPE_INITIATE,
                            },
                            outgoing: None,
                            underlay_addr: src_addr,
                        }),
                        handshake_id,
                        local_tunnel_id,
                        outgoing_queue: Vec::new(),
                        timestamp: None,
                        deprecated: false,
                        death_time: SystemTime::now() + HANDSHAKE_TIMEOUT,
                        retry_lighthouse_query: None,
                        has_rekeyed: false,
                        is_dead: false,
                    },
                );
                self.tunnel_handshakes.insert(handshake_id, local_tunnel_id);
                local_tunnel_id
            }
        };
        let tunnel = self.tunnels.get_mut(&local_tunnel_id).unwrap();
        // the tunnel handles the fragment itself, reassembles it, and performs
        // the necessary handshake steps
        tunnel.add_fragment(packet, udp, src_addr, config, &mut self.tunnel_ids);
    }
}

use crate::{
    certificate::CertificateTBS,
    config::{FirewallProtocol, FirewallRule},
    conntrack::Conntrack,
};

#[derive(PartialEq, Eq, Debug, Copy, Clone, PartialOrd, Ord, Hash)]
pub enum PacketConnData {
    Invalid,
    Icmp,
    Udp { src_port: u16, dst_port: u16 },
    Tcp { src_port: u16, dst_port: u16 },
}

impl PacketConnData {
    /// Swap source and destination ports if
    /// the protocol is UDP or TCP.
    pub fn swap(&self) -> PacketConnData {
        match self {
            PacketConnData::Udp { src_port, dst_port } => PacketConnData::Udp {
                src_port: *dst_port,
                dst_port: *src_port,
            },
            PacketConnData::Tcp { src_port, dst_port } => PacketConnData::Tcp {
                src_port: *dst_port,
                dst_port: *src_port,
            },
            other => *other,
        }
    }

    pub fn extract(basic_header: &[u8], content: &[u8]) -> PacketConnData {
        // TODO: pay attention, this may panic
        let next_header = basic_header[6];
        // TODO: we need to parse extension headers
        match next_header {
            6 => {
                let src_port = ((content[0] as u16) << 8) | content[1] as u16;
                let dst_port = ((content[2] as u16) << 8) | content[3] as u16;
                PacketConnData::Tcp { src_port, dst_port }
            }
            17 => {
                let src_port = ((content[0] as u16) << 8) | content[1] as u16;
                let dst_port = ((content[2] as u16) << 8) | content[3] as u16;
                PacketConnData::Udp { src_port, dst_port }
            }
            58 => PacketConnData::Icmp,
            _ => PacketConnData::Invalid,
        }
    }
}

pub fn passes_static_firewall(
    rules: &Vec<FirewallRule>,
    remote_cert: &CertificateTBS,
    conn_data: PacketConnData,
) -> bool {
    for rule in rules {
        match conn_data {
            PacketConnData::Icmp => {
                if rule.proto != FirewallProtocol::Any && rule.proto != FirewallProtocol::Icmp {
                    // proto mismatch
                    continue;
                }
            }
            PacketConnData::Udp {
                src_port: _,
                dst_port: actual_port,
            } => {
                if rule.proto != FirewallProtocol::Any && rule.proto != FirewallProtocol::Udp {
                    // proto mismatch
                    continue;
                }
                match rule.port {
                    Some(expected_port) => {
                        if actual_port != expected_port {
                            // port mismatch
                            continue;
                        }
                    }
                    _ => {}
                }
            }
            PacketConnData::Tcp {
                src_port: _,
                dst_port: actual_port,
            } => {
                if rule.proto != FirewallProtocol::Any && rule.proto != FirewallProtocol::Tcp {
                    // proto mismatch
                    continue;
                }
                match rule.port {
                    Some(expected_port) => {
                        if actual_port != expected_port {
                            // port mismatch
                            continue;
                        }
                    }
                    _ => {}
                }
            }
            PacketConnData::Invalid => continue,
        }
        // proto and port match, check groups
        for group in &remote_cert.groups {
            if rule.groups.contains(group) {
                return true;
            }
        }
    }
    return false;
}

pub fn passes_firewall(
    rules: &Vec<FirewallRule>,
    remote_cert: &CertificateTBS,
    conn_data: PacketConnData,
    conntrack: &Conntrack,
) -> bool {
    if conntrack.is_allowed(remote_cert.ip, conn_data) {
        // allow any packet that belongs to an existing connection
        return true;
    }
    passes_static_firewall(rules, remote_cert, conn_data)
}

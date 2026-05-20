use crate::{
    certificate::CertificateTBS,
    config::{FirewallProtocol, FirewallRule},
};

#[derive(PartialEq, Debug)]
enum PacketFirewallData {
    Invalid,
    Icmp,
    Udp(u16),
    Tcp(u16),
}

fn extract_firewall_data(basic_header: &[u8], content: &[u8]) -> PacketFirewallData {
    // TODO: pay attention, this may panic
    let next_header = basic_header[6];
    println!("Extracted next header: {}", next_header);
    // TODO: we need to parse extension headers
    match next_header {
        6 => {
            let port = ((content[2] as u16) << 8) | content[3] as u16;
            PacketFirewallData::Tcp(port as u16)
        }
        17 => {
            let port = ((content[2] as u16) << 8) | content[3] as u16;
            PacketFirewallData::Udp(port)
        }
        58 => PacketFirewallData::Icmp,
        _ => PacketFirewallData::Invalid,
    }
}

pub fn evaluate_firewall(
    rules: &Vec<FirewallRule>,
    remote_cert: &CertificateTBS,
    basic_header: &[u8],
    content: &[u8],
) -> bool {
    /*
     * TODO: This works pretty well already, with one major flaw:
     * Return traffic is blocked by default. We need to set up
     * some kind of conntracking to allow return traffic in all
     * cases.
     */
    let result = extract_firewall_data(basic_header, content);
    for rule in rules {
        match result {
            PacketFirewallData::Icmp => {
                if rule.proto != FirewallProtocol::Any && rule.proto != FirewallProtocol::Icmp {
                    // proto mismatch
                    continue;
                }
            }
            PacketFirewallData::Udp(actual_port) => {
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
            PacketFirewallData::Tcp(actual_port) => {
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
            PacketFirewallData::Invalid => continue,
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

use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs,
    net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, UdpSocket},
    str::FromStr,
    sync::Arc,
    thread,
};
use tun_rs::DeviceBuilder;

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

#[derive(Deserialize)]
struct StaticHost {
    host: String,
    port: u16,
}

#[derive(Deserialize)]
struct ListenConfig {
    host: String,
    port: u16,
}

#[derive(Deserialize)]
struct RawConfig {
    ip: String,
    listen: ListenConfig,
    static_host_map: BTreeMap<String, StaticHost>,
}

struct Config {
    ip: Ipv6Addr,
    listen: SocketAddrV4,
    static_host_map: BTreeMap<Ipv6Addr, SocketAddrV4>,
}

impl Config {
    fn load(path: &str) -> Config {
        let content = fs::read_to_string(path).unwrap();
        let raw: RawConfig = serde_json::from_str(&content).unwrap();
        Config {
            ip: Ipv6Addr::from_str(&raw.ip).unwrap(),
            listen: SocketAddrV4::new(
                Ipv4Addr::from_str(&raw.listen.host).unwrap(),
                raw.listen.port,
            ),
            static_host_map: raw
                .static_host_map
                .iter()
                .map(|(addr, host)| {
                    (
                        Ipv6Addr::from_str(&addr).unwrap(),
                        SocketAddrV4::new(Ipv4Addr::from_str(&host.host).unwrap(), host.port),
                    )
                })
                .collect(),
        }
    }

    fn get_underlay_addr(&self, overlay_ip: &Ipv6Addr) -> Option<SocketAddrV4> {
        self.static_host_map
            .get(overlay_ip)
            .and_then(|s| Some(s.clone()))
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let config = Config::load(&args[1]);
    let socket1 = Arc::new(UdpSocket::bind(config.listen).unwrap());
    let socket2 = socket1.clone();
    let dev1 = Arc::new(
        DeviceBuilder::new()
            .ipv6(config.ip, 64)
            .mtu(1400)
            .build_sync()
            .unwrap(),
    );
    let dev2 = dev1.clone();
    let thread_in = thread::spawn(move || {
        let mut buf = [0; 1400];
        loop {
            let amount = dev1.recv(&mut buf).unwrap();
            let packet = Ipv6Packet::parse(&buf[0..amount]);
            println!(
                "Outgoing packet from {} to {}",
                packet.src_addr, packet.dst_addr
            );
            if let Some(underlay_addr) = config.get_underlay_addr(&packet.dst_addr) {
                socket1.send_to(&buf[0..amount], underlay_addr).unwrap();
            } else {
                println!("Dropping packet to {}", packet.dst_addr);
            }
        }
    });
    thread::spawn(move || {
        let mut buf = [0; 1400];
        loop {
            let amount = socket2.recv(&mut buf).unwrap();
            let packet = Ipv6Packet::parse(&buf[0..amount]);
            println!(
                "Incoming packet from {} to {}",
                packet.src_addr, packet.dst_addr
            );
            dev2.send(&buf[0..amount]).unwrap();
        }
    });
    thread_in.join().unwrap();
}

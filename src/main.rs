use std::thread;

use signal_hook::{
    consts::{SIGHUP, SIGINT, SIGTERM},
    iterator::Signals,
};
use tun_rs::DeviceBuilder;

use crate::worker::run_worker;

mod crypto;
mod dataplane;
mod proto;
mod util;
mod worker;

fn main() {
    let concurrency = 4;
    let tun = DeviceBuilder::new()
        .ipv6("fd00::1", 64)
        .mtu(1400)
        .multi_queue(true)
        .build_sync()
        .unwrap();
    // spawn workers, each with their own TUN queue
    let mut handles = Vec::new();
    for id in 0..concurrency - 1 {
        let new_tun = tun.try_clone().unwrap();
        handles.push(thread::spawn(move || {
            run_worker(id, new_tun);
        }));
    }
    handles.push(thread::spawn(move || {
        run_worker(concurrency - 1, tun);
    }));
    // handle signals on the main thread
    let mut signals = Signals::new([SIGHUP, SIGINT, SIGTERM]).unwrap();
    for sig in signals.forever() {
        match sig {
            SIGHUP => panic!("SIGHUP handling not yet implemented"),
            SIGINT | SIGTERM => panic!("SIGINT/SIGTERM handling not yet implemented"),
            _ => panic!("received invalid signal {}", sig),
        }
    }
}

/*use base64::{Engine, prelude::BASE64_STANDARD};
use polling::{Event, Events, Poller};
use signal_hook::consts::SIGHUP;
use std::{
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
mod conntrack;
mod control;
mod crypto;
mod encapsulation;
mod firewall;
mod handshake;
mod manager;
mod packet;
mod pem;
mod reliable;
mod replay;
mod tunnel;
mod util;

use config::Config;

use crate::{
    certificate::{Certificate, CertificateTBS},
    crypto::SigType,
    manager::TunnelManager,
    packet::{INNER_PACKET_TYPE_DATA, MASK_INNER_PACKET_TYPE},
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
    Ca {
        #[arg(long)]
        sigtype: Option<String>,
    },
    Sign {
        #[arg(long)]
        ip: String,
        #[arg(long)]
        duration: u32,
        #[arg(long)]
        output: String,
        #[arg(long)]
        groups: String,
        #[arg(long)]
        sigtype: Option<String>,
    },
    Print {
        #[arg(long)]
        path: String,
    },
    Debug {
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
        if self.basic_header[0] & MASK_INNER_PACKET_TYPE != INNER_PACKET_TYPE_DATA {
            panic!("expected inner packet type of data when encoding IPv6 packet")
        }
        let mut packet = Vec::new();
        packet.resize(40 + self.content.len(), 0);
        packet[0..8].copy_from_slice(self.basic_header);
        packet[8..24].copy_from_slice(&self.src_addr.octets());
        packet[24..40].copy_from_slice(&self.dst_addr.octets());
        packet[40..].copy_from_slice(self.content);
        // add IPv6 version back
        packet[0] = 96 | (packet[0] & !MASK_INNER_PACKET_TYPE);
        packet
    }
}

const UDP_KEY: usize = 1;
const TUN_KEY: usize = 2;
const SIGNAL_KEY: usize = 3;

fn main() {
    let (mut signal_read_end, signal_write_end) = UnixStream::pair().unwrap();
    signal_read_end.set_nonblocking(true).unwrap();
    signal_hook::low_level::pipe::register(SIGHUP, signal_write_end).unwrap();
    let cli = Cli::parse();
    let config_path = match cli.command {
        Command::Ca { sigtype } => {
            let (public_key, secret_key) = crypto::generate_signature_keypair(
                SigType::from_str(&sigtype.unwrap_or("mldsa65ed25519".to_owned())).unwrap(),
            );
            fs::write("ca.key", secret_key.as_pem()).unwrap();
            fs::write("ca.crt", public_key.as_pem()).unwrap();
            return;
        }
        Command::Sign {
            ip,
            duration,
            output,
            groups,
            sigtype,
        } => {
            let (public_key, secret_key) = crypto::generate_signature_keypair(
                SigType::from_str(&sigtype.unwrap_or("mldsa65ed25519".to_owned())).unwrap(),
            );
            let ca_secret_key =
                crypto::SignatureSecretKey::from_pem(&fs::read_to_string("ca.key").unwrap())
                    .unwrap();
            let cert = Certificate::sign(
                CertificateTBS {
                    ip: Ipv6Addr::from_str(&ip).unwrap(),
                    not_after: SystemTime::now() + Duration::from_secs(duration as u64),
                    public_key,
                    groups: groups.split(",").map(|g| g.to_owned()).collect(),
                },
                &ca_secret_key,
            );
            fs::write(format!("{}.key", output), secret_key.as_pem()).unwrap();
            fs::write(format!("{}.crt", output), cert.as_pem()).unwrap();
            return;
        }
        Command::Print { path } => {
            let ca = crypto::SignaturePublicKey::from_pem(&fs::read_to_string("ca.crt").unwrap())
                .unwrap();
            let certificate =
                Certificate::from_pem(&fs::read_to_string(path).unwrap(), &ca).unwrap();
            println!("IP: {}", certificate.ip);
            println!("Not After: {:?}", certificate.not_after);
            println!("Groups: {}", certificate.groups.join(","));
            return;
        }
        Command::Run { config } => config,
        Command::Debug { path } => {
            let lines: Vec<String> = fs::read_to_string(path)
                .unwrap()
                .split("\n")
                .map(|s| s.to_owned())
                .collect();
            let pem = &lines[1..lines.len() - 2];
            let bytes = BASE64_STANDARD.decode(pem.join("")).unwrap();
            let raw: ciborium::Value = ciborium::from_reader(bytes.as_slice()).unwrap();
            println!("{}", serde_json::to_string_pretty(&raw).unwrap());
            return;
        }
    };
    let mut config = Config::load(&config_path.to_str().unwrap());
    let poller = Poller::new().unwrap();
    let udp = UdpSocket::bind(config.listen).unwrap();
    udp.set_nonblocking(true).unwrap();
    let tun = DeviceBuilder::new()
        .ipv6(config.pki.certificate_tbs.ip, 64)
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
    let mut tunnel_manager = TunnelManager::new(&config);
    loop {
        let mut events = Events::new();
        let next_wakeup = tunnel_manager.get_timeout();
        poller
            .wait(
                &mut events,
                next_wakeup.and_then(|next_wakeup| {
                    Some(
                        next_wakeup
                            .duration_since(SystemTime::now())
                            .unwrap_or(Duration::ZERO),
                    )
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
                                tunnel_manager.handle_incoming_packet(
                                    src_addr,
                                    &buf[0..len],
                                    &udp,
                                    &tun,
                                    &config,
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
                                );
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
                                    tunnel_manager.notify_cert_reload();
                                    // TODO: shouldn't we also update our IP on the TUN device?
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
        tunnel_manager.handle_timeout(&udp, &config);
    }
}*/

use std::{
    io::ErrorKind,
    net::{SocketAddr, UdpSocket},
    str::FromStr,
    time::{Duration, SystemTime},
};

use polling::{Event, Events, Poller};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tun_rs::SyncDevice;

const UDP_KEY: usize = 1;
const TUN_KEY: usize = 2;
const SIGNAL_KEY: usize = 3;

fn make_udp_socket(addr: SocketAddr) -> UdpSocket {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP)).unwrap();
    socket.set_reuse_port(true).unwrap();
    socket.set_recv_buffer_size(8 << 20).unwrap();
    socket.set_nonblocking(true).unwrap();
    socket.bind(&SockAddr::from(addr)).unwrap();
    socket.into()
}

pub fn run_worker(_id: usize, tun: SyncDevice) {
    tun.set_nonblocking(true).unwrap();
    let udp = make_udp_socket(SocketAddr::from_str("[::]:4242").unwrap());
    udp.set_nonblocking(true).unwrap();
    let poller = Poller::new().unwrap();
    unsafe {
        poller.add(&udp, Event::readable(UDP_KEY)).unwrap();
        poller.add(&tun, Event::readable(TUN_KEY)).unwrap();
    }
    let mut events = Events::new();
    /*let next_wakeup = tunnel_manager.get_timeout();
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
    tunnel_manager.handle_timeout(&udp, &config);*/
}

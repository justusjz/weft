use std::{
    cmp::min,
    net::{SocketAddr, UdpSocket},
    time::{Duration, SystemTime},
};

use crate::reader::Reader;

pub struct OutgoingPacket {
    data: Vec<u8>,
    tag: u8,
    handshake_id: u128,
    last_transmit: SystemTime,
    attempts: u8,
}

const CHUNK_SIZE: usize = 1000;

impl OutgoingPacket {
    pub fn new(
        data: Vec<u8>,
        tag: u8,
        handshake_id: u128,
        udp: &UdpSocket,
        dst: SocketAddr,
    ) -> OutgoingPacket {
        let mut packet = OutgoingPacket {
            data,
            tag,
            handshake_id,
            last_transmit: SystemTime::now(),
            attempts: 0,
        };
        packet.retransmit(udp, dst);
        packet
    }

    pub fn retransmit(&mut self, udp: &UdpSocket, dst: SocketAddr) {
        let mut index = 0;
        let mut offset = 0;
        let total = self.data.len() / CHUNK_SIZE
            + if self.data.len() % CHUNK_SIZE == 0 {
                0
            } else {
                1
            };
        while offset < self.data.len() {
            let end = min(offset + CHUNK_SIZE, self.data.len());
            let mut packet = Vec::<u8>::new();
            // packet type
            packet.push(self.tag);
            // sequence number
            packet.push(index as u8);
            // total length
            packet.push(total as u8);
            // reserved
            packet.push(0);
            // handshake ID
            packet.extend_from_slice(&u128::to_le_bytes(self.handshake_id));
            // actual data
            packet.extend_from_slice(&self.data[offset..end]);
            udp.send_to(&packet, dst).unwrap();
            index += 1;
            offset += CHUNK_SIZE;
        }
        self.last_transmit = SystemTime::now();
        self.attempts += 1;
    }

    pub fn get_next_timeout(&self) -> SystemTime {
        self.last_transmit + Duration::from_secs(5)
    }
}

pub enum PartialIncomingPacket {
    Empty,
    Incoming {
        tag: u8,
        total_fragments: usize,
        fragments: Vec<Option<Vec<u8>>>,
    },
}

pub struct IncomingPacket {
    pub tag: u8,
    pub handshake_id: u128,
    pub data: Vec<u8>,
}

/*
 * TODO: we need to make sure that we don't get confused by duplicate packets
 * when reassembling
 */

impl PartialIncomingPacket {
    pub fn add_fragment(&mut self, fragment: &[u8]) -> Option<IncomingPacket> {
        let mut reader = Reader::new(fragment);
        let new_tag = reader.read_u8();
        let seq = reader.read_u8() as usize;
        let total = reader.read_u8() as usize;
        // skip reserved
        reader.read_u8();
        let handshake_id = reader.read_u128();
        let data = reader.read_all().to_vec();
        if new_tag == 4 {
            println!("Received ready for handshake {}", handshake_id);
            // ready packet, this is always just a single packet
            return Some(IncomingPacket {
                tag: 4,
                handshake_id,
                data,
            });
        }
        if new_tag == 5 {
            panic!("attempted to reassemble data packet");
        }
        match self {
            PartialIncomingPacket::Empty => {
                if total == 1 {
                    // this is the only packet, we're already done
                    return Some(IncomingPacket {
                        tag: new_tag,
                        handshake_id,
                        data,
                    });
                }
                let mut fragments = vec![None; total];
                fragments[seq] = Some(data);
                *self = PartialIncomingPacket::Incoming {
                    tag: new_tag,
                    total_fragments: total,
                    fragments: fragments,
                };
                None
            }
            PartialIncomingPacket::Incoming {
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
                fragments[seq] = Some(data);
                if fragments.iter().all(|f| f.is_some()) {
                    let mut result = Vec::new();
                    for frag in fragments {
                        result.extend_from_slice(frag.as_ref().unwrap());
                    }
                    *self = PartialIncomingPacket::Empty;
                    // all fragments received
                    Some(IncomingPacket {
                        tag,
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

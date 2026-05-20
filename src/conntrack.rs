use std::{collections::BTreeSet, net::Ipv6Addr};

use crate::firewall::PacketConnData;

pub struct Conntrack {
    // TODO: this definitely needs to be optimized
    conns: BTreeSet<(Ipv6Addr, PacketConnData)>,
}

impl Conntrack {
    pub fn new() -> Conntrack {
        Conntrack {
            conns: BTreeSet::new(),
        }
    }

    pub fn insert_outgoing(&mut self, dst_ip: Ipv6Addr, conn_data: PacketConnData) {
        self.conns.insert((dst_ip, conn_data));
    }

    pub fn is_allowed(&self, src_ip: Ipv6Addr, conn_data: PacketConnData) -> bool {
        // swap the ports here, because the destination port now
        // is the source port in the packet we sent
        self.conns.contains(&(src_ip, conn_data.swap()))
    }
}

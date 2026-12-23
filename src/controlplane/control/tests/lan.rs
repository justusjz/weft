//! Nodes in the same local network, and strangers there (see `local`).

use crate::controlplane::packet::{Body, Header};

use super::{super::LocalAddresses, *};

fn local(addr: &str) -> LocalAddresses {
    let addr: SocketAddr = addr.parse().unwrap();
    LocalAddresses {
        addrs: vec![addr],
        networks: vec![Prefix::new(addr.ip(), 24).unwrap().network()],
    }
}

/// `lighthouse_net` with A at 192.168.2.10 and B at 192.168.3.10, who know
/// these addresses: in the same network behind one NAT that doesn't do
/// hairpinning, or each behind its own.
fn lan_net(together: bool, f: impl Fn(usize, &mut NodeSpec)) -> Sim {
    let mut sim = lighthouse_net(|i, s| {
        if together && i == 2 {
            // the same public address as A's
            s.public = Some("198.51.100.2:30003");
        }
        f(i, s);
    });
    if together {
        sim.lan = vec![1, 2];
        sim.hairpin = false;
    }
    let now = sim.now;
    for i in [1, 2] {
        let addr = sim.nodes[i].spec.addr;
        sim.nodes[i].control.set_local(local(addr), false, now);
    }
    sim.advance(Duration::from_secs(1));
    sim
}

fn remote(sim: &Sim, i: usize, j: usize) -> Option<SocketAddr> {
    path(sim, i, j)?.remote()
}

fn handshakes(stranger: &Stranger) -> usize {
    stranger.got.iter().filter(|w| is_handshake(w)).count()
}

/// Answers like a responder that got everything, with a wrong message 2 on
/// top: whatever can be forged with the handshake's ID.
fn forge(packet: &Packet) -> Vec<Vec<u8>> {
    let Body::Fragment { count, .. } = packet.body else {
        return vec![];
    };
    let header = |message| Header {
        message,
        handshake_id: packet.header.handshake_id,
        token: [7; 16],
    };
    let bitmap = vec![0xff; usize::from(count).div_ceil(8)];
    let ack = Packet {
        header: header(1),
        body: Body::Ack {
            count,
            bitmap: &bitmap,
        },
    };
    let message_2 = Packet {
        header: header(2),
        body: Body::Fragment {
            index: 0,
            count: 1,
            payload: b"garbage",
        },
    };
    vec![ack.to_vec(), message_2.to_vec()]
}

/// Only acknowledges, and then says nothing.
fn stall(packet: &Packet) -> Vec<Vec<u8>> {
    let mut answers = forge(packet);
    answers.truncate(1);
    answers
}

#[test]
fn neighbors_connect_in_their_network() {
    // no hairpinning, no relay: there's no other way
    let mut sim = lan_net(true, |_, _| {});
    sim.send(1, 2, b"hello B");
    sim.advance(Duration::from_millis(200));
    assert_eq!(sim.payloads(2), [b"hello B".to_vec()]);
    assert_eq!(remote(&sim, 1, 2), Some(addr("192.168.3.10:4242")));
    assert_eq!(remote(&sim, 2, 1), Some(addr("192.168.2.10:4242")));
    // rekeys stay there
    sim.reload(1, true, |_| {});
    sim.advance(Duration::from_secs(2));
    sim.send(1, 2, b"again");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(2).len(), 2);
    assert_eq!(remote(&sim, 1, 2), Some(addr("192.168.3.10:4242")));
}

#[test]
fn one_handshake_over_all_transports() {
    // with hairpinning, both ways work: still one tunnel, and neither side
    // counts a failure
    let mut sim = lan_net(true, |_, _| {});
    sim.hairpin = true;
    sim.send(1, 2, b"hello B");
    sim.advance(Duration::from_millis(500));
    assert_eq!(sim.payloads(2), [b"hello B".to_vec()]);
    assert_eq!(remote(&sim, 1, 2), Some(addr("192.168.3.10:4242")));
    sim.advance(Duration::from_secs(60));
    assert_eq!((sim.tunnels(1, 2), sim.tunnels(2, 1)), (1, 1));
    for i in [1, 2] {
        let control = &sim.nodes[i].control;
        assert!(control.handshake_counters.failed.is_empty());
        assert!(control.handshake_counters.refused.is_empty());
        assert!(control.sessions.is_empty());
        assert!(control.initiators.is_empty() && control.responders.is_empty());
    }
    // to the lighthouse, and one to B
    assert_eq!(sim.nodes[1].control.handshake_counters.started, 2);
}

#[test]
fn both_connecting_at_once_agree() {
    let mut sim = lan_net(true, |_, _| {});
    sim.hairpin = true;
    sim.send(1, 2, b"hello B");
    sim.send(2, 1, b"hello A");
    sim.advance(Duration::from_secs(30));
    assert_eq!(sim.payloads(2), [b"hello B".to_vec()]);
    assert_eq!(sim.payloads(1), [b"hello A".to_vec()]);
    let (a, b) = (sim.route(1, 2).unwrap(), sim.route(2, 1).unwrap());
    assert_eq!(a, (b.1, b.0));
    assert_eq!(remote(&sim, 1, 2), Some(addr("192.168.3.10:4242")));
    assert!(sim.nodes[1].control.sessions.is_empty());
    assert!(sim.nodes[2].control.sessions.is_empty());
}

#[test]
fn strangers_get_no_handshake() {
    // B is elsewhere, and its private address someone else's in A's network
    let mut sim = lan_net(false, |_, _| {});
    sim.lan = vec![1];
    sim.stranger = Some(Stranger {
        addr: addr("192.168.3.10:4242"),
        got: vec![],
        answer: forge,
    });
    sim.send(1, 2, b"hello B");
    sim.advance(Duration::from_secs(1));
    assert_eq!(sim.payloads(2), [b"hello B".to_vec()]);
    assert_eq!(remote(&sim, 1, 2), Some(addr("198.51.100.3:30003")));
    sim.reload(1, true, |_| {});
    sim.advance(Duration::from_secs(120));
    // at most Probes, which it can't read, and PUNCH packets
    let stranger = sim.stranger.as_ref().unwrap();
    assert_eq!(handshakes(stranger), 0);
    assert!(!stranger.got.is_empty() && stranger.got.len() <= 50);
    assert_eq!(remote(&sim, 1, 2), Some(addr("198.51.100.3:30003")));
}

#[test]
fn strangers_cant_spoil_a_handshake() {
    for answer in [forge, stall] {
        let mut sim = lan_net(true, |_, _| {});
        // B has another address, which is the stranger's here
        let stranger = addr("192.168.3.66:4242");
        let mut both = local("192.168.3.10:4242");
        both.addrs.insert(0, stranger);
        let now = sim.now;
        sim.nodes[2].control.set_local(both, false, now);
        sim.advance(Duration::from_secs(1));
        sim.stranger = Some(Stranger {
            addr: stranger,
            got: vec![],
            answer,
        });
        sim.send(1, 2, b"hello B");
        sim.advance(Duration::from_millis(200));
        assert!(handshakes(sim.stranger.as_ref().unwrap()) > 0);
        assert_eq!(sim.payloads(2), [b"hello B".to_vec()]);
        assert_eq!(remote(&sim, 1, 2), Some(addr("192.168.3.10:4242")));
        sim.advance(Duration::from_secs(60));
        assert!(sim.nodes[1].control.sessions.is_empty());
        assert!(sim.nodes[1].control.handshake_counters.failed.is_empty());
    }
}

#[test]
fn strangers_alone_dont_keep_us_waiting() {
    // B is gone: the handshake ends in time, although someone answers
    let mut sim = lan_net(true, |_, _| {});
    sim.stranger = Some(Stranger {
        addr: addr("192.168.3.10:4242"),
        got: vec![],
        answer: stall,
    });
    sim.off = vec![2];
    sim.send(1, 2, b"hello B");
    // two rounds: it starts over with smaller fragments
    sim.advance(Duration::from_secs(60));
    let control = &sim.nodes[1].control;
    assert!(control.sessions.is_empty());
    assert!(control.initiators.is_empty());
    assert!(control.orphaned_pending().is_empty());
}

#[test]
fn tunnels_move_into_the_local_network() {
    // B joins A's network while they have a tunnel over the internet
    let mut sim = lan_net(false, |_, _| {});
    sim.send(1, 2, b"hello B");
    sim.advance(Duration::from_secs(60));
    assert_eq!(remote(&sim, 1, 2), Some(addr("198.51.100.3:30003")));
    sim.lan = vec![1, 2];
    sim.nodes[2].public = Some(addr("198.51.100.2:30003"));
    sim.nodes[2].addr = addr("192.168.2.11:4242");
    let now = sim.now;
    sim.nodes[2]
        .control
        .set_local(local("192.168.2.11:4242"), true, now);
    sim.pump(2);
    sim.advance(Duration::from_secs(5));
    sim.send(2, 1, b"moved");
    sim.advance(Duration::from_secs(1));
    assert_eq!(remote(&sim, 2, 1), Some(addr("192.168.2.10:4242")));
    assert_eq!(remote(&sim, 1, 2), Some(addr("192.168.2.11:4242")));
    assert_eq!(sim.tunnels(1, 2), 1);
    // nothing to look for anymore
    sim.advance(Duration::from_secs(1));
    assert!(
        sim.nodes[2].control.peers[&sim.nodes[1].overlay]
            .probing
            .is_none()
    );
}

#[test]
fn reports_have_the_local_addresses() {
    let sim = lan_net(true, |i, s| {
        if i == 2 {
            s.lighthouse.advertise = vec![addr("203.0.113.9:1"), addr("192.168.3.10:4242")];
        }
    });
    let records = &sim.nodes[0].control.records;
    assert_eq!(
        records[&sim.nodes[1].overlay].addrs,
        [addr("192.168.2.10:4242")]
    );
    assert_eq!(
        records[&sim.nodes[2].overlay].addrs,
        [addr("203.0.113.9:1"), addr("192.168.3.10:4242")]
    );
}

#[test]
fn addresses_through_tunnels_are_left_out() {
    let mut sim = lan_net(true, |i, s| {
        if i == 1 {
            s.routes = vec![("192.168.3.0/24", "fd00::3"), ("0.0.0.0/0", "fd00::3")];
        }
    });
    let control = &sim.nodes[1].control;
    // in the overlay, in a network behind a gateway, or our own
    assert!(!control.reachable(addr("[fd00::3]:4242")));
    assert!(!control.reachable(addr("192.168.3.10:4242")));
    assert!(!control.reachable(addr("192.168.2.10:4242")));
    // on another port, it's another node on this computer
    assert!(control.reachable(addr("192.168.2.10:4243")));
    assert!(control.reachable(addr("192.168.2.77:4242")));
    assert!(control.reachable(addr("8.8.8.8:4242")));
    // unless we're in that network ourselves
    let now = sim.now;
    let mut both = local("192.168.2.10:4242");
    both.networks.push("192.168.3.0/24".parse().unwrap());
    sim.nodes[1].control.set_local(both, false, now);
    assert!(sim.nodes[1].control.reachable(addr("192.168.3.10:4242")));
}

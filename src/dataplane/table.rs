//! Tunnel lookup tables, shared between the control thread (the only
//! writer) and all workers (readers).
//!
//! - Receive side: tunnel ID → tunnel. We assign our own IDs, so the slot
//!   index in the ID is a direct index into a two-level array of
//!   `ArcSwapOption` slots. A lookup is a bounds check, at most two atomic
//!   loads, and a comparison of the full ID (which includes the generation).
//!   This path is hit by unauthenticated packets, so it does no hashing.
//! - Send side: any of the peer's addresses → tunnel, in a lock-free
//!   `papaya` hash map.
//!
//! Readers never bump a reference count: both lookups hand the tunnel to a
//! closure while a guard keeps it alive.

use crate::dataplane::endpoint::Endpoint;
use std::{
    collections::VecDeque,
    net::{IpAddr, Ipv6Addr},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
};

use arc_swap::ArcSwapOption;
use crossbeam_queue::ArrayQueue;

use crate::{
    controlplane::transport::ReassemblyBudget,
    dataplane::tunnel::{DataTunnel, TunnelId},
};

const CHUNK_BITS: u32 = 12;
const CHUNK_SIZE: usize = 1 << CHUNK_BITS;
const CHUNKS: usize = 1 << (TunnelId::INDEX_BITS - CHUNK_BITS);

type Chunk = Box<[ArcSwapOption<DataTunnel>]>;

pub struct TunnelTable {
    /// Chunks of slots, allocated on first use.
    chunks: Box<[OnceLock<Chunk>]>,
    by_address: papaya::HashMap<IpAddr, Arc<DataTunnel>>,
    /// Queues for data that arrives for a tunnel the responder is still
    /// finishing, see `reserve_early`.
    early: papaya::HashMap<TunnelId, Arc<EarlyQueue>>,
}

/// At most this many packets and bytes are queued per handshake.
const EARLY_PACKETS: usize = 32;
const EARLY_BYTES: usize = 64 * 1024;

/// Data that arrived before its tunnel was installed.
pub struct EarlyPacket {
    pub src: Endpoint,
    pub datagram: Vec<u8>,
}

struct EarlyQueue {
    packets: ArrayQueue<EarlyPacket>,
    bytes: AtomicUsize,
    /// Where the queued bytes are also charged (the responders' budget):
    /// anyone can start a handshake and fill its queue.
    budget: Option<ReassemblyBudget>,
}

impl EarlyQueue {
    /// The queued packets, their bytes given back: the budget carries
    /// exactly the packets in the queue (a push that fails undoes itself),
    /// so whoever takes a packet out gives its bytes back.
    fn take(&self) -> Vec<EarlyPacket> {
        let packets: Vec<EarlyPacket> = std::iter::from_fn(|| self.packets.pop()).collect();
        let bytes = packets.iter().map(|p| p.datagram.len()).sum();
        self.bytes.fetch_sub(bytes, Ordering::Relaxed);
        if let Some(budget) = &self.budget {
            budget.release_charged(bytes);
        }
        packets
    }
}

impl Drop for EarlyQueue {
    fn drop(&mut self) {
        // pushed after `take_early`, while the map still handed it out
        self.take();
    }
}

impl Default for TunnelTable {
    fn default() -> Self {
        Self::new()
    }
}

impl TunnelTable {
    pub fn new() -> TunnelTable {
        TunnelTable {
            chunks: (0..CHUNKS).map(|_| OnceLock::new()).collect(),
            by_address: papaya::HashMap::new(),
            early: papaya::HashMap::new(),
        }
    }

    /// Control thread only: the responder sent message 2 with tunnel ID
    /// `id`, but can only install the tunnel once message 3 arrived. Data
    /// the initiator sends right after message 3 can overtake it, so queue
    /// such data until then.
    /// What's queued is also charged to `budget`, if given.
    pub fn reserve_early(&self, id: TunnelId, budget: Option<ReassemblyBudget>) {
        self.early.pin().insert(
            id,
            Arc::new(EarlyQueue {
                packets: ArrayQueue::new(EARLY_PACKETS),
                bytes: AtomicUsize::new(0),
                budget,
            }),
        );
    }

    /// Queue a data packet for a reserved tunnel ID. Returns `false` if the
    /// ID isn't reserved or its queue is full.
    pub fn push_early(&self, id: TunnelId, src: Endpoint, datagram: &[u8]) -> bool {
        let early = self.early.pin();
        let Some(queue) = early.get(&id) else {
            return false;
        };
        let len = datagram.len();
        let reserved = queue.bytes.fetch_add(len, Ordering::Relaxed);
        if reserved + len > EARLY_BYTES {
            queue.bytes.fetch_sub(len, Ordering::Relaxed);
            return false;
        }
        if let Some(budget) = &queue.budget
            && !budget.charge_bytes(len)
        {
            queue.bytes.fetch_sub(len, Ordering::Relaxed);
            return false;
        }
        let packet = EarlyPacket {
            src,
            datagram: datagram.to_vec(),
        };
        if queue.packets.push(packet).is_err() {
            queue.bytes.fetch_sub(len, Ordering::Relaxed);
            if let Some(budget) = &queue.budget {
                budget.release_charged(len);
            }
            return false;
        }
        true
    }

    /// Control thread only: end the reservation and return what was
    /// queued, in arrival order.
    pub fn take_early(&self, id: TunnelId) -> Vec<EarlyPacket> {
        match self.early.pin().remove(&id) {
            // the map frees the queue only later: the bytes go back now
            Some(queue) => queue.take(),
            None => Vec::new(),
        }
    }

    fn slot(&self, id: TunnelId) -> Option<&ArcSwapOption<DataTunnel>> {
        let index = id.index() as usize;
        let chunk = self.chunks[index >> CHUNK_BITS].get()?;
        Some(&chunk[index & (CHUNK_SIZE - 1)])
    }

    /// Look up a tunnel by our local tunnel ID (from a received packet's
    /// header) and run `f` on it. Returns `None` if there is no tunnel
    /// with exactly this ID, including the generation.
    pub fn with_id<R>(&self, id: TunnelId, f: impl FnOnce(&DataTunnel) -> R) -> Option<R> {
        let guard = self.slot(id)?.load();
        match guard.as_deref() {
            Some(tunnel) if tunnel.id() == id => Some(f(tunnel)),
            _ => None,
        }
    }

    /// Look up the tunnel to the peer with the address `overlay`, in the
    /// 16-byte form (IPv4 as IPv4-mapped): usually its overlay address,
    /// but any of its own addresses will do. Runs `f` on it.
    pub fn with_overlay<R>(
        &self,
        overlay: &Ipv6Addr,
        f: impl FnOnce(&DataTunnel) -> R,
    ) -> Option<R> {
        self.with_address(overlay.to_canonical(), f)
    }

    /// Look up the tunnel to the peer with the address `addr` (any of its
    /// own) and run `f` on it.
    pub fn with_address<R>(&self, addr: IpAddr, f: impl FnOnce(&DataTunnel) -> R) -> Option<R> {
        let map = self.by_address.pin();
        map.get(&addr).map(|tunnel| f(tunnel))
    }

    /// Control thread only: make a tunnel reachable by its ID. Its ID must
    /// come from the `IdAllocator`, so the slot is free.
    pub fn insert(&self, tunnel: Arc<DataTunnel>) {
        let index = tunnel.id().index() as usize;
        let chunk = self.chunks[index >> CHUNK_BITS]
            .get_or_init(|| (0..CHUNK_SIZE).map(|_| ArcSwapOption::empty()).collect());
        let previous = chunk[index & (CHUNK_SIZE - 1)].swap(Some(tunnel));
        assert!(previous.is_none(), "tunnel slot {index} already in use");
    }

    /// Control thread only: send traffic for the tunnel's peer through this
    /// tunnel from now on. Replaces any previous tunnel for that peer, e.g.
    /// after a make-before-break rekey.
    pub fn route(&self, tunnel: Arc<DataTunnel>) {
        debug_assert!(self.with_id(tunnel.id(), |_| ()).is_some());
        let map = self.by_address.pin();
        for &addr in tunnel.addresses() {
            map.insert(addr, tunnel.clone());
        }
    }

    /// Control thread only: remove a tunnel from both lookups. The address
    /// routes are only removed if they still point to this tunnel, so removing
    /// the old tunnel after a rekey keeps the new one routed. The ID may
    /// be released to the `IdAllocator` afterwards.
    pub fn remove(&self, id: TunnelId) -> Option<Arc<DataTunnel>> {
        let slot = self.slot(id)?;
        let current = slot.load();
        if current.as_ref().is_none_or(|tunnel| tunnel.id() != id) {
            return None;
        }
        drop(current);
        let tunnel = slot.swap(None)?;
        let map = self.by_address.pin();
        for addr in tunnel.addresses() {
            let _ = map.remove_if(addr, |_, routed| routed.id() == id);
        }
        drop(map);
        Some(tunnel)
    }
}

/// Hands out local tunnel IDs. Owned by the control thread.
///
/// Freed slots are reused first-in-first-out, and only once enough of them
/// have piled up, so a slot usually stays empty for a while before it's
/// reused. On top of that, the generation in the ID changes on every reuse,
/// so late packets for a previous tunnel in the slot are rejected without
/// decrypting them.
pub struct IdAllocator {
    /// The current generation of every slot handed out so far.
    generations: Vec<u32>,
    free: VecDeque<u32>,
    /// Keep at least this many freed slots unused before reusing them,
    /// unless there are no fresh slots left.
    quarantine: usize,
}

impl Default for IdAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl IdAllocator {
    const DEFAULT_QUARANTINE: usize = 1024;

    pub fn new() -> IdAllocator {
        Self::with_quarantine(Self::DEFAULT_QUARANTINE)
    }

    fn with_quarantine(quarantine: usize) -> IdAllocator {
        IdAllocator {
            generations: Vec::new(),
            free: VecDeque::new(),
            quarantine,
        }
    }

    /// Allocate an ID, or `None` if all slots are in use.
    pub fn allocate(&mut self) -> Option<TunnelId> {
        let fresh_left = self.generations.len() <= TunnelId::MAX_INDEX as usize;
        let index = if self.free.len() > self.quarantine || !fresh_left {
            self.free.pop_front()?
        } else {
            self.generations.push(0);
            (self.generations.len() - 1) as u32
        };
        Some(TunnelId::new(index, self.generations[index as usize]))
    }

    /// Release an ID once its tunnel was removed from the table.
    pub fn release(&mut self, id: TunnelId) {
        let generation = &mut self.generations[id.index() as usize];
        assert_eq!(*generation, id.generation(), "releasing stale tunnel ID");
        *generation = (*generation + 1) & TunnelId::MAX_GENERATION;
        self.free.push_back(id.index());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane::{aead::AeadAlgorithm, tunnel::DataTunnelParams};
    use std::sync::atomic::{AtomicBool, Ordering};
    use zeroize::Zeroizing;

    fn tunnel(id: TunnelId, overlay: u128) -> Arc<DataTunnel> {
        Arc::new(DataTunnel::new(params(id, overlay)))
    }

    fn params(id: TunnelId, overlay: u128) -> DataTunnelParams {
        DataTunnelParams {
            id,
            remote_id: TunnelId::from_raw(1),
            peer_overlay: Ipv6Addr::from_bits(overlay),
            addresses: vec![Ipv6Addr::from_bits(overlay).into()],
            routed: vec![],
            endpoint: "[::1]:4242".parse::<std::net::SocketAddr>().unwrap().into(),
            algorithm: AeadAlgorithm::ChaCha20Poly1305,
            send_key: Zeroizing::new([0; 32]),
            recv_key: Zeroizing::new([0; 32]),
            max_ciphertext_len: 1400,
            segments: vec![],
            rules: crate::dataplane::firewall::PeerRules::allow_all(),
        }
    }

    fn ip(n: u128) -> Ipv6Addr {
        Ipv6Addr::from_bits(n)
    }

    #[test]
    fn lookup_by_id_checks_generation() {
        let table = TunnelTable::new();
        let id = TunnelId::new(5000, 3);
        table.insert(tunnel(id, 1));
        assert_eq!(table.with_id(id, |t| t.id()), Some(id));
        // same slot, different generation
        assert_eq!(table.with_id(TunnelId::new(5000, 4), |_| ()), None);
        // slot in an allocated chunk, but empty
        assert_eq!(table.with_id(TunnelId::new(5001, 3), |_| ()), None);
        // slot in a chunk that was never allocated
        assert_eq!(
            table.with_id(TunnelId::new(TunnelId::MAX_INDEX, 0), |_| ()),
            None
        );
    }

    #[test]
    fn route_and_remove() {
        let table = TunnelTable::new();
        let id = TunnelId::new(1, 0);
        let t = tunnel(id, 7);
        table.insert(t.clone());
        assert_eq!(table.with_overlay(&ip(7), |_| ()), None);
        table.route(t);
        assert_eq!(table.with_overlay(&ip(7), |t| t.id()), Some(id));
        assert!(table.remove(id).is_some());
        assert_eq!(table.with_id(id, |_| ()), None);
        assert_eq!(table.with_overlay(&ip(7), |_| ()), None);
        assert!(table.remove(id).is_none());
    }

    #[test]
    fn reachable_by_every_address() {
        let table = TunnelTable::new();
        let id = TunnelId::new(1, 0);
        let v4: IpAddr = "10.42.0.7".parse().unwrap();
        let t = Arc::new(DataTunnel::new(DataTunnelParams {
            addresses: vec![ip(7).into(), v4],
            routed: vec![],
            ..params(id, 7)
        }));
        table.insert(t.clone());
        table.route(t);
        assert_eq!(table.with_overlay(&ip(7), |t| t.id()), Some(id));
        assert_eq!(table.with_address(v4, |t| t.id()), Some(id));
        table.remove(id).unwrap();
        assert_eq!(table.with_address(v4, |_| ()), None);
        assert_eq!(table.with_overlay(&ip(7), |_| ()), None);
    }

    #[test]
    fn make_before_break() {
        let table = TunnelTable::new();
        let (old, new) = (TunnelId::new(1, 0), TunnelId::new(2, 0));
        let t = tunnel(old, 7);
        table.insert(t.clone());
        table.route(t);
        // new tunnel to the same peer takes over the route
        let t = tunnel(new, 7);
        table.insert(t.clone());
        table.route(t);
        assert_eq!(table.with_overlay(&ip(7), |t| t.id()), Some(new));
        // removing the old tunnel keeps the new route
        table.remove(old).unwrap();
        assert_eq!(table.with_overlay(&ip(7), |t| t.id()), Some(new));
    }

    #[test]
    fn early_queue() {
        let table = TunnelTable::new();
        let id = TunnelId::new(3, 0);
        let src: Endpoint = "[::1]:1".parse::<std::net::SocketAddr>().unwrap().into();
        // not reserved: nothing is queued
        assert!(!table.push_early(id, src, b"x"));
        table.reserve_early(id, None);
        assert!(table.push_early(id, src, b"first"));
        assert!(table.push_early(id, src, b"second"));
        // another ID is unaffected
        assert!(!table.push_early(TunnelId::new(3, 1), src, b"x"));
        let queued: Vec<Vec<u8>> = table
            .take_early(id)
            .into_iter()
            .map(|p| p.datagram)
            .collect();
        assert_eq!(queued, [b"first".to_vec(), b"second".to_vec()]);
        // the reservation ends with take_early
        assert!(!table.push_early(id, src, b"x"));
        assert!(table.take_early(id).is_empty());
    }

    #[test]
    fn early_queue_is_bounded() {
        let table = TunnelTable::new();
        let id = TunnelId::new(3, 0);
        let src: Endpoint = "[::1]:1".parse::<std::net::SocketAddr>().unwrap().into();
        table.reserve_early(id, None);
        let mut queued = 0;
        while table.push_early(id, src, &[0; 1500]) {
            queued += 1;
        }
        // 32 packets would be 48000 bytes, which fits into 64 KiB
        assert_eq!(queued, EARLY_PACKETS);
        let id = TunnelId::new(4, 0);
        table.reserve_early(id, None);
        assert!(table.push_early(id, src, &[0; 60_000]));
        assert!(!table.push_early(id, src, &[0; 10_000]));
        assert!(table.push_early(id, src, &[0; 1_000]));
    }

    /// Queued bytes come from the responders' budget too, and go back
    /// with the queue.
    #[test]
    fn early_queue_charges_the_budget() {
        let table = TunnelTable::new();
        let budget = ReassemblyBudget::new(5_000);
        let src: Endpoint = "[::1]:1".parse::<std::net::SocketAddr>().unwrap().into();
        let (a, b) = (TunnelId::new(3, 0), TunnelId::new(4, 0));
        table.reserve_early(a, Some(budget.clone()));
        table.reserve_early(b, Some(budget.clone()));
        assert!(table.push_early(a, src, &[0; 3_000]));
        assert!(!table.push_early(b, src, &[0; 3_000]));
        assert!(table.push_early(b, src, &[0; 2_000]));
        assert_eq!(budget.used(), 5_000);
        assert_eq!(table.take_early(a).len(), 1);
        assert_eq!(budget.used(), 2_000);
        drop(table);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    #[should_panic(expected = "already in use")]
    fn insert_into_used_slot_panics() {
        let table = TunnelTable::new();
        table.insert(tunnel(TunnelId::new(1, 0), 1));
        table.insert(tunnel(TunnelId::new(1, 1), 2));
    }

    #[test]
    fn allocator_quarantines_and_bumps_generation() {
        let mut a = IdAllocator::with_quarantine(2);
        let ids: Vec<_> = (0..4).map(|_| a.allocate().unwrap()).collect();
        assert_eq!(
            ids.iter().map(|id| id.index()).collect::<Vec<_>>(),
            [0, 1, 2, 3]
        );
        a.release(ids[0]);
        a.release(ids[1]);
        // only two freed slots: still below the quarantine, use a fresh one
        assert_eq!(a.allocate().unwrap().index(), 4);
        a.release(ids[2]);
        // now three freed: reuse the oldest, with a new generation
        assert_eq!(a.allocate().unwrap(), TunnelId::new(0, 1));
    }

    #[test]
    fn allocator_reuses_when_fresh_slots_run_out() {
        let mut a = IdAllocator::with_quarantine(usize::MAX);
        a.generations = vec![0; TunnelId::MAX_INDEX as usize];
        let last = a.allocate().unwrap();
        assert_eq!(last.index(), TunnelId::MAX_INDEX);
        assert_eq!(a.allocate(), None);
        a.release(last);
        assert_eq!(a.allocate(), Some(TunnelId::new(TunnelId::MAX_INDEX, 1)));
    }

    #[test]
    fn generation_wraps() {
        let mut a = IdAllocator::with_quarantine(0);
        let mut id = a.allocate().unwrap();
        for _ in 0..=TunnelId::MAX_GENERATION {
            a.release(id);
            id = a.allocate().unwrap();
        }
        assert_eq!(id, TunnelId::new(0, 0));
    }

    #[test]
    #[should_panic(expected = "stale")]
    fn double_release_panics() {
        let mut a = IdAllocator::new();
        let id = a.allocate().unwrap();
        a.release(id);
        a.release(id);
    }

    /// Readers race with the control thread inserting, rerouting and
    /// removing tunnels. A reader must only ever see the tunnel it asked for.
    #[test]
    fn concurrent_readers_and_writer() {
        let table = TunnelTable::new();
        let done = AtomicBool::new(false);
        std::thread::scope(|s| {
            for _ in 0..4 {
                let (table, done) = (&table, &done);
                s.spawn(move || {
                    while !done.load(Ordering::Relaxed) {
                        for index in 0..64 {
                            for generation in 0..4 {
                                let id = TunnelId::new(index * 1000, generation);
                                if let Some(found) = table.with_id(id, |t| t.id()) {
                                    assert_eq!(found, id);
                                }
                            }
                            if let Some(overlay) =
                                table.with_overlay(&ip(index as u128), |t| t.peer_overlay())
                            {
                                assert_eq!(overlay, ip(index as u128));
                            }
                        }
                    }
                });
            }
            // cycle through 64 slots spread over several chunks, replacing
            // each slot's tunnel with a new generation every time
            for round in 0..20_000u32 {
                let index = (round % 64) * 1000;
                let generation = (round / 64) % 4;
                if round >= 64 {
                    let previous = TunnelId::new(index, ((round / 64) + 3) % 4);
                    table.remove(previous).unwrap();
                }
                let t = tunnel(TunnelId::new(index, generation), (index / 1000) as u128);
                table.insert(t.clone());
                table.route(t);
            }
            done.store(true, Ordering::Relaxed);
        });
    }
}

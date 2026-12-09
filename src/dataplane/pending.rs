//! Packets waiting for a tunnel.
//!
//! When a worker has a packet for an overlay address without a tunnel, it
//! copies the packet into a buffer from a dedicated pool and queues it per
//! peer. Only creating a peer's entry notifies the control thread, which
//! then establishes the tunnel, takes the queued packets and sends them.
//!
//! An entry stands for a request the control thread received: later packets
//! only queue themselves. So the entry is created before the request is
//! sent (the control thread may handle the request, and clear the entry,
//! right away), and removed again if the request can't be sent, so that the
//! next packet asks again.
//!
//! The dedicated pool keeps queued packets from holding receive buffers:
//! otherwise traffic to many unreachable addresses could exhaust the
//! receive pool and stall the I/O threads.

use std::{net::Ipv6Addr, sync::Arc};

use crossbeam_queue::ArrayQueue;

use crate::dataplane::buffer::{Buffer, BufferPool};

pub struct PendingTable<'p> {
    peers: papaya::HashMap<Ipv6Addr, Arc<ArrayQueue<Buffer<'p>>>>,
    pool: &'p BufferPool,
    per_peer: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Enqueued {
    /// This packet created the peer's entry, so the control thread must be
    /// told that a tunnel is needed.
    pub new_peer: bool,
    /// Whether the packet was queued. If not, the pool was exhausted.
    pub queued: bool,
    /// Whether an older packet was dropped to make room.
    pub evicted: bool,
}

impl<'p> PendingTable<'p> {
    /// Queue at most `per_peer` packets per peer (dropping the oldest when
    /// full), in buffers from `pool`.
    pub fn new(pool: &'p BufferPool, per_peer: usize) -> PendingTable<'p> {
        PendingTable {
            peers: papaya::HashMap::new(),
            pool,
            per_peer: per_peer.max(1),
        }
    }

    /// Queue a copy of `message` for `peer`.
    pub fn enqueue(&self, peer: Ipv6Addr, message: &[u8]) -> Enqueued {
        let peers = self.peers.pin();
        let (queue, new_peer) =
            match peers.try_insert_with(peer, || Arc::new(ArrayQueue::new(self.per_peer))) {
                Ok(queue) => (queue, true),
                Err(queue) => (queue, false),
            };
        let mut result = Enqueued {
            new_peer,
            queued: false,
            evicted: false,
        };
        if message.len() > self.pool.buf_size() {
            return result;
        }
        let Some(mut buf) = self.pool.get() else {
            return result;
        };
        buf.spare_mut()[..message.len()].copy_from_slice(message);
        buf.set_len(message.len());
        result.queued = true;
        result.evicted = queue.force_push(buf).is_some();
        result
    }

    /// Control thread only: remove the peer's entry and return its queued
    /// packets, oldest first. A packet a worker queues concurrently may be
    /// lost, which only affects packets sent while the tunnel comes up.
    pub fn take(&self, peer: &Ipv6Addr) -> Vec<Buffer<'p>> {
        let peers = self.peers.pin();
        let Some(queue) = peers.remove(peer) else {
            return Vec::new();
        };
        std::iter::from_fn(|| queue.pop()).collect()
    }

    /// Remove the peer's entry, dropping its packets: for the worker that
    /// created it, if the control thread couldn't be told. Packets other
    /// workers queued meanwhile are dropped too; the next packet creates a
    /// new entry and asks again.
    pub fn abandon(&self, peer: &Ipv6Addr) {
        drop(self.take(peer));
    }

    /// The pool its copies come from (for the fuzz harness, which reuses
    /// pools across runs).
    #[cfg(fuzzing)]
    pub fn pool(&self) -> &'p BufferPool {
        self.pool
    }

    #[cfg(test)]
    pub fn contains(&self, peer: &Ipv6Addr) -> bool {
        self.peers.pin().contains_key(peer)
    }

    /// The peers with an entry (for the simulation's check that each one
    /// still stands for a request, see `Control::orphaned_pending`).
    #[cfg(any(test, fuzzing))]
    pub fn peers(&self) -> Vec<Ipv6Addr> {
        self.peers.pin().keys().copied().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u128) -> Ipv6Addr {
        Ipv6Addr::from_bits(n)
    }

    #[test]
    fn first_packet_creates_entry() {
        let t = PendingTable::new(BufferPool::leaked(8, 64), 4);
        let r = t.enqueue(ip(1), b"a");
        assert_eq!(
            r,
            Enqueued {
                new_peer: true,
                queued: true,
                evicted: false
            }
        );
        assert!(!t.enqueue(ip(1), b"b").new_peer);
        assert!(t.enqueue(ip(2), b"c").new_peer);
        let taken: Vec<Vec<u8>> = t.take(&ip(1)).iter().map(|b| b.to_vec()).collect();
        assert_eq!(taken, [b"a".to_vec(), b"b".to_vec()]);
        assert!(!t.contains(&ip(1)));
        // a new packet after taking starts over
        assert!(t.enqueue(ip(1), b"d").new_peer);
    }

    #[test]
    fn drops_oldest_when_full() {
        let pool = BufferPool::leaked(8, 64);
        let t = PendingTable::new(pool, 2);
        t.enqueue(ip(1), b"1");
        t.enqueue(ip(1), b"2");
        assert!(t.enqueue(ip(1), b"3").evicted);
        let taken: Vec<Vec<u8>> = t.take(&ip(1)).iter().map(|b| b.to_vec()).collect();
        assert_eq!(taken, [b"2".to_vec(), b"3".to_vec()]);
        drop(taken);
        assert_eq!(pool.available(), 8);
    }

    #[test]
    fn exhausted_pool_drops_but_still_reports_new_peer() {
        let t = PendingTable::new(BufferPool::leaked(1, 64), 4);
        assert!(t.enqueue(ip(1), b"a").queued);
        let r = t.enqueue(ip(2), b"b");
        assert_eq!(
            r,
            Enqueued {
                new_peer: true,
                queued: false,
                evicted: false
            }
        );
        // too large for the pool's buffers
        let r = t.enqueue(ip(3), &[0; 65]);
        assert!(r.new_peer && !r.queued);
    }
}

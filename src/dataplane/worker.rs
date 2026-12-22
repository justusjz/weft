//! Worker threads: take work items from the shared queue and process them.

use std::{
    net::Ipv6Addr,
    time::{Duration, Instant},
};

use crossbeam_channel::Sender;

use crate::util::work_queue;
use crossbeam_utils::CachePadded;

use crate::dataplane::addressing::Addressing;
use crate::dataplane::{
    buffer::BufferPool,
    endpoint::StreamIds,
    firewall::Conntrack,
    gro::TunOffload,
    pending::PendingTable,
    pipeline::{ControlEvent, MessageMeta, Work},
    relay::RelayState,
    resolver::{ResolverTap, ServeTap, ZoneTap},
    rx::{RxContext, RxStats, SharedRxStats, handle_udp_work},
    table::TunnelTable,
    tx::{FRAGMENT_SCRATCH, SharedTxStats, TxContext, TxStats, handle_tun_work},
};

/// Resolution of the coarse timestamps stored in tunnels.
pub const TICK: Duration = Duration::from_millis(100);

/// State shared by all workers.
pub struct Shared<'a> {
    pub table: TunnelTable,
    pub conntrack: Conntrack,
    pub relay: RelayState,
    pub pending: PendingTable<'a>,
    pub output_pool: &'a BufferPool,
    /// Control messages (authenticated) and requests for tunnels: the
    /// control thread handles these before handshake packets.
    pub control: Sender<ControlEvent>,
    /// Handshake packets (unauthenticated), in their own channel, so that a
    /// flood of them can't crowd out the events above.
    pub handshakes: Sender<ControlEvent>,
    pub our_overlay: Ipv6Addr,
    /// Our own addresses, served networks and routes.
    pub addressing: Addressing,
    /// Which superpackets the TUN device takes.
    pub tun_offload: TunOffload,
    /// Ticks are counted from here.
    pub epoch: Instant,
    /// Each worker's counters, by its ID (see `counters`).
    pub counters: Box<[CachePadded<Counters>]>,
    /// IDs for WebSocket connections, from the WebSocket thread (accepted
    /// ones) and the control thread (those it opens).
    pub stream_ids: StreamIds,
    /// With `[dns] resolver`: where its packets go.
    pub resolver: Option<ResolverTap>,
    /// With zones' servers in the overlay: where their replies go.
    pub zone_tap: Option<ZoneTap>,
    /// With `[dns.serve]`: where peers' DNS queries go.
    pub serve_tap: Option<ServeTap>,
    /// With `gateway_proxy`: where packets to networks we serve go.
    pub gateway_tap: Option<crate::dataplane::gateway::GatewayTap>,
}

/// A worker's counters, published after every work item: one writer, plain
/// stores to a cache line of its own (see `util::counters`).
#[derive(Default, Debug)]
pub struct Counters {
    pub rx: SharedRxStats,
    pub tx: SharedTxStats,
}

/// Counter slots for `workers` workers.
pub fn counters(workers: usize) -> Box<[CachePadded<Counters>]> {
    (0..workers).map(|_| CachePadded::default()).collect()
}

impl Shared<'_> {
    pub fn tick(&self) -> u64 {
        (self.epoch.elapsed().as_nanos() / TICK.as_nanos()) as u64
    }
}

/// Process work until the queue is closed. If `report` is set, the
/// worker's counters are printed to stderr at that interval.
pub fn run<'a>(
    id: usize,
    work: work_queue::Receiver<Work<'_, 'a>>,
    shared: &Shared<'a>,
    report: Option<Duration>,
) {
    let mut rx = RxStats::default();
    let mut tx = TxStats::default();
    // for cutting superpackets into segments before fragmenting them
    let mut scratch = vec![0; FRAGMENT_SCRATCH];
    let mut last_report = Instant::now();
    let work = work.register();
    for item in work.iter() {
        let tick = shared.tick();
        match item.messages.first().map(|m| &m.meta) {
            Some(MessageMeta::Datagrams { .. }) => handle_udp_work(
                item,
                &mut RxContext {
                    table: &shared.table,
                    conntrack: &shared.conntrack,
                    output_pool: shared.output_pool,
                    control: &shared.control,
                    handshakes: &shared.handshakes,
                    relay: &shared.relay,
                    addressing: &shared.addressing,
                    forward: None,
                    tick,
                    tun_offload: shared.tun_offload,
                    stats: &mut rx,
                    received: Default::default(),
                    rule_hits: Default::default(),
                    peer: Default::default(),
                    inbound_run: Default::default(),
                    zone_tap: shared.zone_tap.as_ref(),
                    serve_tap: shared.serve_tap.as_ref(),
                    gateway_tap: shared.gateway_tap.as_ref(),
                },
            ),
            Some(MessageMeta::Tun) => handle_tun_work(
                item,
                &mut TxContext {
                    table: &shared.table,
                    conntrack: &shared.conntrack,
                    pending: &shared.pending,
                    output_pool: shared.output_pool,
                    control: &shared.control,
                    addressing: &shared.addressing,
                    side: None,
                    scratch: &mut scratch,
                    tick,
                    stats: &mut tx,
                    rule_hits: Default::default(),
                    resolver: shared.resolver.as_ref(),
                },
            ),
            None => item.pipeline.complete(item.ticket, None),
        }
        if let Some(slot) = shared.counters.get(id) {
            slot.rx.publish(&rx);
            slot.tx.publish(&tx);
        }
        if let Some(interval) = report
            && last_report.elapsed() >= interval
        {
            eprintln!("worker {id}: rx {rx:?}");
            eprintln!("worker {id}: tx {tx:?}");
            last_report = Instant::now();
        }
    }
}

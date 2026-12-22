//! Static-key test mode: runs the data plane with a single, preconfigured
//! tunnel, so it can be benchmarked before the control plane is ported.
//!
//! INSECURE: both peers derive their keys from a shared passphrase, there
//! is no handshake, no forward secrecy and no rekeying. Only built with the
//! `insecure-test-mode` feature.

use std::{
    io,
    net::{Ipv6Addr, SocketAddr},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use aws_lc_rs::hkdf;
use crossbeam_channel::bounded;
use signal_hook::{
    consts::{SIGINT, SIGTERM},
    iterator::Signals,
};
use zeroize::Zeroizing;

use crate::dataplane::addressing::Addressing;
use crate::dataplane::{
    aead::{AeadAlgorithm, KEY_LEN, TAG_LEN},
    buffer::{BufferPool, OUTPUT_BUF_SIZE, RECV_BUF_SIZE},
    firewall::{Conntrack, PeerRules, Rules},
    pending::PendingTable,
    pipeline::Pipeline,
    table::TunnelTable,
    tun::{TunInput, TunSink, create_device},
    tunnel::{DataTunnel, DataTunnelParams, TunnelId},
    udp::{UdpInput, UdpSink, bind_sockets, gso_supported},
    worker::{self, Shared},
};
use crate::util::{
    prefix::{Prefix, PrefixSet},
    stop::Stop,
    work_queue,
};

/// Capacity of every reorder ring, in work items.
const RING_CAPACITY: usize = 256;
const PENDING_BUFFERS: usize = 256;
const PENDING_PER_PEER: usize = 16;

#[derive(clap::Args)]
pub struct Args {
    /// Our overlay address.
    #[arg(long)]
    overlay: Ipv6Addr,
    /// Prefix length of the overlay network.
    #[arg(long, default_value_t = 64)]
    prefix: u8,
    /// The peer's overlay address.
    #[arg(long)]
    peer: Ipv6Addr,
    /// The peer's underlay address.
    #[arg(long)]
    peer_endpoint: SocketAddr,
    /// Local underlay address to listen on.
    #[arg(long, default_value = "[::]:4242")]
    listen: SocketAddr,
    /// Passphrase both peers derive their keys from. INSECURE.
    #[arg(long)]
    insecure_static_key: String,
    /// Number of UDP sockets (and UDP I/O threads), sharing the port.
    #[arg(long, default_value_t = 1)]
    udp_sockets: usize,
    /// Number of TUN queues (and TUN I/O threads).
    #[arg(long, default_value_t = 1)]
    tun_queues: usize,
    /// Number of worker threads.
    #[arg(long, default_value_t = 1)]
    threads: usize,
    /// MTU of the TUN device.
    #[arg(long, default_value_t = 1420)]
    mtu: u16,
    /// Name of the TUN device.
    #[arg(long)]
    tun_name: Option<String>,
    /// Print worker counters every this many seconds.
    #[arg(long)]
    stats: Option<u64>,
    /// The tunnel's AEAD: chacha20-poly1305 or aes-256-gcm. Both sides
    /// must use the same.
    #[arg(long, default_value = "chacha20-poly1305", value_parser = parse_aead)]
    aead: AeadAlgorithm,
    /// The firewall: allow-all, or no-rules (like a node without rules:
    /// nothing comes in but the replies to our connections, which takes
    /// conntrack).
    #[arg(long, default_value = "allow-all", value_parser = ["allow-all", "no-rules"])]
    firewall: String,
}

fn parse_aead(name: &str) -> Result<AeadAlgorithm, String> {
    AeadAlgorithm::from_name(name).ok_or_else(|| {
        let names: Vec<_> = AeadAlgorithm::ALL.iter().map(|a| a.name()).collect();
        format!("unknown AEAD {name:?} (known: {})", names.join(", "))
    })
}

/// Derive the key for packets sent from `from` to `to`.
fn derive_key(passphrase: &str, from: Ipv6Addr, to: Ipv6Addr) -> Zeroizing<[u8; KEY_LEN]> {
    struct KeyLen;
    impl hkdf::KeyType for KeyLen {
        fn len(&self) -> usize {
            KEY_LEN
        }
    }
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(passphrase.as_bytes());
    let info: [&[u8]; 3] = [b"weft insecure test mode key", &from.octets(), &to.octets()];
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    prk.expand(&info, KeyLen)
        .and_then(|okm| okm.fill(key.as_mut()))
        .expect("valid key length");
    key
}

pub fn run(args: Args) -> io::Result<()> {
    let invalid = |msg: &str| io::Error::new(io::ErrorKind::InvalidInput, msg.to_owned());
    if args.udp_sockets == 0 || args.tun_queues == 0 || args.threads == 0 {
        return Err(invalid(
            "--udp-sockets, --tun-queues and --threads must be at least 1",
        ));
    }
    if args.overlay == args.peer {
        return Err(invalid("--overlay and --peer must differ"));
    }
    eprintln!("WARNING: running in insecure test mode with static keys");

    let devices = create_device(
        args.tun_name.as_deref(),
        &[Prefix::new(args.overlay.into(), args.prefix)
            .ok_or_else(|| invalid("--prefix is too long"))?],
        &[],
        args.mtu,
        args.tun_queues,
    )?;
    let sockets = bind_sockets(args.listen, args.udp_sockets)?;
    eprintln!(
        "listening on port {}, TUN device {}",
        sockets[0].local_addr()?.port(),
        devices[0].name.clone().unwrap_or_default()
    );

    let inputs = args.udp_sockets + args.tun_queues;
    // every I/O thread holds up to 32 receive buffers, plus work in flight
    let recv_pool = BufferPool::leaked(512 + 64 * inputs, RECV_BUF_SIZE);
    // enough for every ring slot plus one per worker, so outputs never run out
    let output_pool = BufferPool::leaked(inputs * RING_CAPACITY + args.threads, OUTPUT_BUF_SIZE);
    // a queue per input: its reorder ring keeps at most RING_CAPACITY
    // items in flight
    let (work_txs, work_rx) = work_queue::bounded(RING_CAPACITY, inputs, args.threads);
    let mut work_txs = work_txs.into_iter();
    let (control_tx, control_rx) = bounded(1024);
    let (handshakes_tx, handshakes_rx) = bounded(1024);
    let (errors_tx, _errors_rx) = bounded(crate::controlplane::control::ERRORS_CAPACITY);

    // the single static tunnel, with the same fixed ID on both sides
    let id = TunnelId::new(1, 0);
    let tunnel = Arc::new(DataTunnel::new(DataTunnelParams {
        id,
        remote_id: id,
        peer_overlay: args.peer,
        addresses: vec![args.peer.into()],
        routed: vec![],
        endpoint: args.peer_endpoint.into(),
        algorithm: args.aead,
        send_key: derive_key(&args.insecure_static_key, args.overlay, args.peer),
        recv_key: derive_key(&args.insecure_static_key, args.peer, args.overlay),
        max_ciphertext_len: args.mtu as usize + TAG_LEN,
        rules: match args.firewall.as_str() {
            "no-rules" => Rules::default().for_addresses(
                &[args.peer.into()],
                &[],
                &PrefixSet::new([Prefix::host(args.overlay)]),
            ),
            _ => PeerRules::allow_all(),
        },
        segments: vec![],
    }));
    let table = TunnelTable::new();
    table.insert(tunnel.clone());
    table.route(tunnel);

    let shared: &'static Shared = Box::leak(Box::new(Shared {
        table,
        relay: Default::default(),
        // as large as a node's (with no-rules, our connections are tracked)
        conntrack: Conntrack::new(65_536, 4_096),
        pending: PendingTable::new(
            BufferPool::leaked(PENDING_BUFFERS, RECV_BUF_SIZE),
            PENDING_PER_PEER,
        ),
        output_pool,
        control: control_tx,
        handshakes: handshakes_tx,
        our_overlay: args.overlay,
        addressing: Addressing::own(PrefixSet::new([Prefix::host(args.overlay)])),
        tun_offload: devices[0].offload,
        epoch: Instant::now(),
        counters: crate::dataplane::worker::counters(args.threads),
        stream_ids: Default::default(),
        resolver: None,
        zone_tap: None,
        serve_tap: None,
        gateway_tap: None,
    }));

    // UDP socket i writes received packets to TUN queue i % tun_queues,
    // TUN queue j sends through socket j % udp_sockets
    // test mode ends with the process
    let stop: &'static Stop = Box::leak(Box::new(Stop::new()?));
    for (i, socket) in sockets.iter().enumerate() {
        let sink = TunSink::new(devices[i % devices.len()].clone());
        let (pipeline, producer) = Pipeline::leaked(RING_CAPACITY, Box::new(sink), None);
        let input = UdpInput::new(
            socket.try_clone()?,
            recv_pool,
            pipeline,
            producer,
            work_txs.next().expect("a work queue per input"),
            errors_tx.clone(),
            stop,
        );
        thread::Builder::new()
            .name(format!("udp-{i}"))
            .spawn(move || input.run().expect("UDP I/O thread failed"))?;
    }
    for (j, device) in devices.iter().enumerate() {
        let socket = &sockets[j % sockets.len()];
        let sink = UdpSink::new(socket.try_clone()?, gso_supported(socket));
        let (pipeline, producer) = Pipeline::leaked(RING_CAPACITY, Box::new(sink), None);
        let input = TunInput::new(
            device.clone(),
            recv_pool,
            pipeline,
            producer,
            work_txs.next().expect("a work queue per input"),
            stop,
        );
        thread::Builder::new()
            .name(format!("tun-{j}"))
            .spawn(move || input.run().expect("TUN I/O thread failed"))?;
    }
    drop(work_txs);

    let report = args.stats.map(Duration::from_secs);
    for id in 0..args.threads {
        let work_rx = work_rx.clone();
        thread::Builder::new()
            .name(format!("worker-{id}"))
            .spawn(move || worker::run(id, work_rx, shared, report))?;
    }

    // placeholder control thread: there's no control plane in test mode
    thread::Builder::new()
        .name("control".into())
        .spawn(move || {
            loop {
                crossbeam_channel::select! {
                    recv(control_rx) -> event => match event {
                        Ok(event) => eprintln!("control event (ignored in test mode): {event:?}"),
                        Err(_) => return,
                    },
                    recv(handshakes_rx) -> event => match event {
                        Ok(event) => eprintln!("control event (ignored in test mode): {event:?}"),
                        Err(_) => return,
                    },
                }
            }
        })?;

    let mut signals = Signals::new([SIGINT, SIGTERM])?;
    if let Some(signal) = signals.forever().next() {
        eprintln!("received signal {signal}, exiting");
    }
    Ok(())
}

//! Datagrams for WebSocket connections, on their way from the sinks to the
//! thread that owns the connections (see docs/wire-format.md, WebSocket
//! Paths).
//!
//! A UDP sink sends what goes to UDP addresses itself, and hands outputs
//! that also hold send groups for WebSocket connections to that thread as
//! they are: it takes those groups out, and the buffer goes back to its
//! pool once it's done. Every sender has a queue of its own (`util::spmc`),
//! into which it writes an output before publishing it, so the thread
//! never waits for a sender, and a sender never waits for the thread: if
//! its queue is full, the output is dropped, as a full UDP socket would
//! drop it. The senders are the pipelines' drainers, one at a time per
//! pipeline, which hold their `StreamSender` in the pipeline's drain state,
//! and the control thread.
//!
//! The control thread also sends the thread commands (open a connection,
//! close one) through a queue of its own, the same way.
//!
//! Waking: the thread announces that it's about to wait (`sleeping`), looks
//! at the queues once more, and waits for its doorbell among its sockets.
//! A sender pushes its output, then rings the doorbell if the thread
//! sleeps. A `SeqCst` fence on both sides makes sure that at least one of
//! them sees the other (as in `util::work_queue`). The doorbell is a pair
//! of connected Unix stream sockets, which the thread waits for with its
//! other sockets; it only costs a system call when the thread actually
//! sleeps. Not datagram sockets: a pair of those is connected too, but
//! `sendto` with an address (or another `connect`) still reaches any Unix
//! datagram socket by its path, as root in the sandbox (see
//! `node::sandbox`), which a connected stream socket can't. Not UDP over
//! loopback: a firewall that blocks UDP may block that
//! too, and such networks are where WebSocket connections are used.
//! On Windows, which has no such pairs that `WSAPoll` takes, it is a
//! loopback UDP socket connected to itself, as the stop event's socket
//! (see `sys::windows::event`), which the thread waits for anyway: Windows
//! firewalls generally leave loopback alone, and if one doesn't, stopping
//! breaks as well.

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering, fence},
    },
};

use crate::{
    dataplane::{endpoint::StreamId, pipeline::Output, websocket::client::Target},
    util::spmc,
};

/// Outputs a sender may have waiting.
pub const QUEUE_CAPACITY: usize = 16;
/// Commands the control thread may have waiting.
const COMMAND_CAPACITY: usize = 64;

/// What the control thread asks of the WebSocket thread.
#[derive(Debug, PartialEq, Eq)]
pub enum StreamCommand {
    /// Open connection `id` (numbered by the control thread, from the
    /// shared `StreamIds`).
    Connect { id: StreamId, target: Target },
    /// Close connection `id`.
    Close { id: StreamId },
    /// A tunnel uses accepted connection `id`: keep it beyond the time a
    /// connection has for its first handshake.
    Keep { id: StreamId },
}

/// The control thread's end for commands.
pub struct CommandSender {
    producer: spmc::Producer<StreamCommand>,
    doorbell: Arc<Doorbell>,
}

impl CommandSender {
    /// Send `command`. Returns `false` if the queue is full (the thread
    /// is stuck, or the control thread sends far too much).
    pub fn send(&mut self, command: StreamCommand) -> bool {
        let sent = self.producer.push(command).is_ok();
        if sent {
            self.doorbell.ring();
        }
        sent
    }
}

#[cfg(unix)]
type BellSocket = std::os::unix::net::UnixStream;
#[cfg(not(unix))]
type BellSocket = std::net::UdpSocket;

/// Wakes the thread while it waits.
pub struct Doorbell {
    sleeping: AtomicBool,
    /// Rung through `ring`, waited for at `socket`.
    ring: BellSocket,
    socket: BellSocket,
}

impl Doorbell {
    pub fn new() -> io::Result<Doorbell> {
        #[cfg(unix)]
        let (ring, socket) = BellSocket::pair()?;
        #[cfg(not(unix))]
        let (ring, socket) = {
            let socket = crate::sys::event::connected_to_itself()?;
            (socket.try_clone()?, socket)
        };
        ring.set_nonblocking(true)?;
        socket.set_nonblocking(true)?;
        Ok(Doorbell {
            sleeping: AtomicBool::new(false),
            ring,
            socket,
        })
    }

    /// For the thread to wait on: readable once rung.
    pub fn socket(&self) -> &BellSocket {
        &self.socket
    }

    /// The thread is about to wait: look at the queues once more after
    /// this, and only wait if they are empty.
    pub fn sleep(&self) {
        self.sleeping.store(true, Ordering::Relaxed);
        fence(Ordering::SeqCst);
    }

    /// The thread woke up: take back `sleep`, and empty the socket.
    pub fn awake(&self) {
        self.sleeping.store(false, Ordering::Relaxed);
        let mut buf = [0u8; 8];
        while self.rung(&mut buf).is_ok_and(|n| n > 0) {}
    }

    /// What's in the socket.
    fn rung(&self, buf: &mut [u8]) -> io::Result<usize> {
        #[cfg(unix)]
        return io::Read::read(&mut &self.socket, buf);
        #[cfg(not(unix))]
        return self.socket.recv(buf);
    }

    /// Wake the thread if it sleeps. Never blocks: if the socket's buffer
    /// is full, it's readable anyway.
    pub fn ring(&self) {
        fence(Ordering::SeqCst);
        if self.sleeping.load(Ordering::Relaxed) && self.sleeping.swap(false, Ordering::Relaxed) {
            #[cfg(unix)]
            let _ = io::Write::write(&mut &self.ring, &[0]);
            #[cfg(not(unix))]
            let _ = self.ring.send(&[0]);
        }
    }
}

/// One sender's end.
pub struct StreamSender<'a> {
    producer: spmc::Producer<Output<'a>>,
    doorbell: Arc<Doorbell>,
    stats: Arc<StreamStats>,
}

/// Counters of all senders.
#[derive(Default, Debug)]
pub struct StreamStats {
    /// Outputs dropped because the sender's queue was full.
    pub dropped: AtomicU64,
}

impl<'a> StreamSender<'a> {
    /// Hand `output` to the thread, or drop it if our queue is full.
    pub fn send(&mut self, output: Output<'a>) {
        if self.producer.push(output).is_err() {
            self.stats.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.doorbell.ring();
    }
}

/// The thread's end: all senders' queues.
pub struct StreamReceiver<'a> {
    queues: Vec<spmc::Arc<spmc::Queue<Output<'a>>>>,
    commands: spmc::Arc<spmc::Queue<StreamCommand>>,
    /// Where `try_recv` looks first, round robin.
    next: usize,
    pub doorbell: Arc<Doorbell>,
    pub stats: Arc<StreamStats>,
}

impl<'a> StreamReceiver<'a> {
    /// The next output of any sender, round robin.
    pub fn try_recv(&mut self) -> Option<Output<'a>> {
        for i in 0..self.queues.len() {
            let index = (self.next + i) % self.queues.len();
            if let Some(output) = self.queues[index].pop() {
                self.next = (index + 1) % self.queues.len();
                return Some(output);
            }
        }
        None
    }

    /// The control thread's next command.
    pub fn command(&self) -> Option<StreamCommand> {
        self.commands.pop()
    }
}

/// `senders` senders, the control thread's command sender, and the
/// receiver.
#[cfg(test)]
pub fn channel<'a>(
    senders: usize,
) -> io::Result<(Vec<StreamSender<'a>>, CommandSender, StreamReceiver<'a>)> {
    Ok(channel_with(Arc::new(Doorbell::new()?), senders))
}

/// Like `channel`, with a doorbell made before (e.g. before the sandbox,
/// which doesn't allow binding sockets).
pub fn channel_with<'a>(
    doorbell: Arc<Doorbell>,
    senders: usize,
) -> (Vec<StreamSender<'a>>, CommandSender, StreamReceiver<'a>) {
    let stats = Arc::new(StreamStats::default());
    let (producers, queues) = (0..senders)
        .map(|_| spmc::bounded(QUEUE_CAPACITY))
        .unzip::<_, _, Vec<_>, Vec<_>>();
    let senders = producers
        .into_iter()
        .map(|producer| StreamSender {
            producer,
            doorbell: doorbell.clone(),
            stats: stats.clone(),
        })
        .collect();
    let (producer, commands) = spmc::bounded(COMMAND_CAPACITY);
    let command_sender = CommandSender {
        producer,
        doorbell: doorbell.clone(),
    };
    let receiver = StreamReceiver {
        queues,
        commands,
        next: 0,
        doorbell,
        stats,
    };
    (senders, command_sender, receiver)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane::buffer::BufferPool;

    #[test]
    fn outputs_arrive_round_robin_and_full_queues_drop() {
        let pool = BufferPool::leaked(64, 64);
        let (mut senders, _, mut receiver) = channel(2).unwrap();
        let output = |byte: u8| {
            let mut out = Output::new(pool).unwrap();
            out.push(1).unwrap()[0] = byte;
            out
        };
        let first = |out: Output| out.records().next().unwrap()[0];
        senders[0].send(output(1));
        senders[0].send(output(2));
        senders[1].send(output(3));
        let got: Vec<u8> = std::iter::from_fn(|| receiver.try_recv())
            .map(first)
            .collect();
        assert_eq!(got, [1, 3, 2]);

        for i in 0..QUEUE_CAPACITY + 1 {
            senders[1].send(output(i as u8));
        }
        assert_eq!(receiver.stats.dropped.load(Ordering::Relaxed), 1);
        assert_eq!(
            std::iter::from_fn(|| receiver.try_recv()).count(),
            QUEUE_CAPACITY
        );
    }

    #[test]
    fn doorbell_rings_only_while_sleeping() {
        let doorbell = Doorbell::new().unwrap();
        let mut buf = [0u8; 8];
        doorbell.ring();
        assert!(doorbell.rung(&mut buf).is_err());
        doorbell.sleep();
        doorbell.ring();
        // once per sleep
        doorbell.ring();
        assert_eq!(doorbell.rung(&mut buf).unwrap(), 1);
        assert!(doorbell.rung(&mut buf).is_err());
        doorbell.sleep();
        doorbell.ring();
        doorbell.awake();
        assert!(doorbell.rung(&mut buf).is_err());
    }
}

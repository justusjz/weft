//! DNS over TCP to the zones' servers (outside the overlay), for queries
//! that came over TCP: a pool of threads that each ask one server at a
//! time, blocking, while the resolver's thread goes on.

use std::{
    collections::HashMap,
    io::{self, ErrorKind, Read, Write},
    net::{SocketAddr, TcpStream},
    thread,
    time::{Duration, Instant},
};

use crossbeam_channel::{Receiver, Sender, bounded};

use crate::util::connector::{self, Connected, Connector, wait_connected};

/// At most this many threads, so this many queries to servers over TCP at
/// once; more wait for one (as long as they're still worth asking).
pub const WORKERS: usize = 16;

/// How long a server gets over TCP, with the handshake.
pub const TRY: Duration = Duration::from_secs(2);

/// A query for a server, under our `id`, for the waiting query `key`;
/// given up at `until`.
pub struct Job {
    pub key: u64,
    pub id: u16,
    pub server: SocketAddr,
    pub msg: Vec<u8>,
    pub until: Instant,
}

/// The server's reply to a `Job`, or `None`: it failed (no connection, a
/// closed one, or no reply in time).
#[derive(Debug, PartialEq, Eq)]
pub struct Done {
    pub key: u64,
    pub id: u16,
    pub server: SocketAddr,
    pub reply: Option<Vec<u8>>,
}

/// The threads, started as they're needed (up to `WORKERS`); they end
/// once the pool is gone and they're done with their query.
///
/// They connect themselves, or whoever the `Connector` asks does (the
/// parent, for the sandboxed node): then a query waits here for its socket.
pub struct Pool {
    connector: Connector,
    /// The queries waiting for their sockets, by the request's ID.
    connecting: HashMap<u64, Job>,
    next_id: u64,
    jobs: Sender<(Job, Option<TcpStream>)>,
    jobs_rx: Receiver<(Job, Option<TcpStream>)>,
    done_tx: Sender<Done>,
    /// The replies.
    pub done: Receiver<Done>,
    workers: usize,
}

impl Pool {
    pub fn new(connector: Connector) -> Pool {
        let (jobs, jobs_rx) = bounded(WORKERS);
        let (done_tx, done) = bounded(WORKERS);
        Pool {
            connector,
            connecting: HashMap::new(),
            next_id: 0,
            jobs,
            jobs_rx,
            done_tx,
            done,
            workers: 0,
        }
    }

    /// Ask the server of `job`; `false` if that can't go (too many wait).
    pub fn send(&mut self, job: Job) -> bool {
        let Connector::Broker(ask) = &self.connector else {
            return self.start(job, None);
        };
        let now = Instant::now();
        self.connecting.retain(|_, job| job.until > now);
        self.next_id += 1;
        let asked = ask(self.next_id, job.server).is_ok();
        if asked {
            self.connecting.insert(self.next_id, job);
        }
        asked
    }

    /// The answer to a request for a socket: its query goes on, or the
    /// result says that it failed.
    pub fn connected(&mut self, (id, socket): Connected) -> Option<Done> {
        // or given up already
        let job = self.connecting.remove(&id)?;
        let failed = Done {
            key: job.key,
            id: job.id,
            server: job.server,
            reply: None,
        };
        let started = socket.is_ok_and(|socket| self.start(job, Some(socket)));
        (!started).then_some(failed)
    }

    /// Hand `job` to a thread, with its socket if there is one already
    /// (still connecting).
    fn start(&mut self, job: Job, socket: Option<TcpStream>) -> bool {
        if self.workers < WORKERS {
            let (jobs, done) = (self.jobs_rx.clone(), self.done_tx.clone());
            let spawned = thread::Builder::new()
                .name("resolver-tcp".into())
                .spawn(move || work(&jobs, &done));
            if spawned.is_ok() {
                self.workers += 1;
            }
        }
        self.workers > 0 && self.jobs.try_send((job, socket)).is_ok()
    }
}

fn work(jobs: &Receiver<(Job, Option<TcpStream>)>, done: &Sender<Done>) {
    while let Ok((job, socket)) = jobs.recv() {
        let stream = match socket {
            Some(socket) => wait_connected(&socket, job.until)
                .and_then(|()| socket.set_nonblocking(false))
                .map(|()| socket),
            None => connect(job.server, job.until),
        };
        let reply = stream.and_then(|s| ask(s, &job.msg, job.until)).ok();
        let done_job = Done {
            key: job.key,
            id: job.id,
            server: job.server,
            reply,
        };
        if done.send(done_job).is_err() {
            return;
        }
    }
}

fn connect(server: SocketAddr, until: Instant) -> io::Result<TcpStream> {
    let socket = connector::connect(server)?;
    wait_connected(&socket, until)?;
    socket.set_nonblocking(false)?;
    Ok(socket)
}

/// Ask over the connection `stream`, until `until` at most: one query, its
/// reply.
fn ask(mut stream: TcpStream, msg: &[u8], until: Instant) -> io::Result<Vec<u8>> {
    let len = u16::try_from(msg.len()).map_err(|_| ErrorKind::InvalidInput)?;
    let mut framed = Vec::with_capacity(2 + msg.len());
    framed.extend(len.to_be_bytes());
    framed.extend(msg);
    stream.set_write_timeout(Some(left(until)?))?;
    stream.write_all(&framed)?;
    let mut len = [0; 2];
    read_full(&mut stream, &mut len, until)?;
    let mut reply = vec![0; usize::from(u16::from_be_bytes(len))];
    read_full(&mut stream, &mut reply, until)?;
    Ok(reply)
}

/// The time left until `until`; an error once it's up.
fn left(until: Instant) -> io::Result<Duration> {
    until
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| ErrorKind::TimedOut.into())
}

/// Fill `buf` from `stream`, until `until` at most.
fn read_full(stream: &mut TcpStream, buf: &mut [u8], until: Instant) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        stream.set_read_timeout(Some(left(until)?))?;
        match stream.read(&mut buf[filled..]) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// A server that answers one query with `reply(query)`, in pieces.
    fn server(reply: fn(&[u8]) -> Vec<u8>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut len = [0; 2];
            stream.read_exact(&mut len).unwrap();
            let mut query = vec![0; usize::from(u16::from_be_bytes(len))];
            stream.read_exact(&mut query).unwrap();
            let msg = reply(&query);
            let mut framed = (msg.len() as u16).to_be_bytes().to_vec();
            framed.extend(msg);
            for piece in framed.chunks(3) {
                stream.write_all(piece).unwrap();
                thread::sleep(Duration::from_millis(1));
            }
        });
        address
    }

    #[test]
    fn asks_over_tcp() {
        let address = server(|q| [q, &[0xaa; 600][..]].concat());
        let until = Instant::now() + TRY;
        let ask = |server, msg: &[u8], until| super::ask(connect(server, until)?, msg, until);
        let reply = ask(address, b"query", until).unwrap();
        assert_eq!(&reply[..5], b"query");
        assert_eq!(reply.len(), 605);
        // a server that doesn't answer in time
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let until = Instant::now() + Duration::from_millis(50);
        let error = ask(silent.local_addr().unwrap(), b"query", until).unwrap_err();
        assert!(
            matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
            "{error}"
        );
        // or isn't there
        drop(silent);
        let closed = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        assert!(ask(closed, b"query", Instant::now() + TRY).is_err());
    }

    #[test]
    fn pool_hands_back_replies() {
        let mut pool = Pool::new(Connector::Direct);
        let address = server(|q| q.to_vec());
        let job = Job {
            key: 7,
            id: 9,
            server: address,
            msg: b"hello".to_vec(),
            until: Instant::now() + TRY,
        };
        assert!(pool.send(job));
        let done = pool.done.recv_timeout(TRY).unwrap();
        assert_eq!((done.key, done.id), (7, 9));
        assert_eq!(done.reply.as_deref(), Some(&b"hello"[..]));
    }

    /// With sockets from someone else, as in the sandbox.
    #[test]
    fn pool_takes_given_sockets() {
        let (asked_tx, asked) = bounded(4);
        let ask = move |id, addr| asked_tx.send((id, addr)).map_err(io::Error::other);
        let mut pool = Pool::new(Connector::Broker(std::sync::Arc::new(ask)));
        let address = server(|q| q.to_vec());
        let job = |key| Job {
            key,
            id: 9,
            server: address,
            msg: b"hello".to_vec(),
            until: Instant::now() + TRY,
        };
        assert!(pool.send(job(1)) && pool.send(job(2)));
        let (first, to) = asked.recv().unwrap();
        assert_eq!(to, address);
        let (second, _) = asked.recv().unwrap();
        // out of order, and one fails
        let socket = TcpStream::connect(address).unwrap();
        socket.set_nonblocking(true).unwrap();
        assert_eq!(pool.connected((second, Ok(socket))), None);
        let failed = pool.connected((first, Err(ErrorKind::ConnectionRefused.into())));
        assert_eq!(failed.map(|d| (d.key, d.reply)), Some((1, None)));
        let done = pool.done.recv_timeout(TRY).unwrap();
        assert_eq!((done.key, done.reply.as_deref()), (2, Some(&b"hello"[..])));
        // one nobody waits for
        assert_eq!(pool.connected((99, Err(ErrorKind::TimedOut.into()))), None);
    }
}

//! Privilege separation: a privileged parent and an unprivileged node, in
//! separate processes.
//!
//! The parent reads the configuration and the files it refers to, creates
//! the TUN device and binds the sockets, and starts the node (the same
//! executable again, in the hidden node mode) with all of that. The node
//! reads no files and can't change the system: it runs the tunnels. The
//! only thing it can ask of the parent is a reload (for the local API,
//! which it serves); the parent then reads the configuration itself. The
//! parent handles the stop signals and SIGHUP, and tells the node.
//!
//! This module is the protocol between the two: the messages, as CBOR
//! over `sys::channel`. Each direction has its own message type, and the
//! parent takes only small messages from the node. `parent` and `node` run
//! each side.

pub mod node;
pub mod parent;

use std::{
    io,
    path::{Path, PathBuf},
    sync::Mutex,
};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::DeserializeOwned};
use zeroize::Zeroizing;

use super::{SystemInfo, config::Config, files, invalid};
use crate::sys::channel::{BorrowedHandle, Channel, OwnedHandle};

/// The largest message the node takes from the parent: the configuration
/// and its files, far smaller.
pub const MAX_TO_NODE: usize = 16 << 20;
/// The largest message the parent takes from the node.
pub const MAX_TO_PARENT: usize = 64 << 10;

/// From the parent to the node.
#[derive(Debug, Serialize, Deserialize)]
pub enum ToNode {
    /// Run. The handles come with it: the TUN device's queues, then the
    /// UDP sockets, then the local API's listener.
    Start(Box<Start>),
    /// The configuration read again: apply it, and answer `Reloaded`.
    Reload(Box<Loaded>),
    /// The answer to the node's `ReloadRequest`.
    ReloadAnswer(Result<(), String>),
    /// Stop (send Close to the peers), and exit.
    Stop,
}

/// From the node to the parent.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToParent {
    /// Running.
    Started,
    /// Whether the `Reload` worked.
    Reloaded(Result<(), String>),
    /// The local API asks for a reload: read the configuration again, and
    /// answer with `ReloadAnswer`.
    ReloadRequest,
}

/// What `ToNode::Start` says besides `Loaded`.
#[derive(Debug, Serialize, Deserialize)]
pub struct Start {
    pub loaded: Loaded,
    pub tun: TunInfo,
    /// How many UDP sockets come with the message.
    pub sockets: usize,
}

/// The TUN device the parent created (`sys::tun::Created`, without the
/// queues, which come as handles).
#[derive(Debug, Serialize, Deserialize)]
pub struct TunInfo {
    pub queues: usize,
    /// How many handles each queue takes (see `sys::tun`).
    pub handles_per_queue: usize,
    pub vnet_hdr: bool,
    pub udp_offload: bool,
    pub name: String,
}

/// Everything the node needs from the file system and the system: the
/// configuration's text, the files it refers to, and `SystemInfo`.
#[derive(Debug, Serialize, Deserialize)]
pub struct Loaded {
    pub config: Secret,
    /// Each file's text, by its path as the configuration has it.
    pub files: Vec<(PathBuf, Secret)>,
    pub system: SystemInfo,
}

impl Loaded {
    /// The parent's side: read the configuration file, the files it refers
    /// to and `SystemInfo`. Also returns the configuration, with the files
    /// read.
    pub fn read(path: &Path) -> io::Result<(Loaded, Config)> {
        let context = |e: String| invalid(format!("{}: {e}", path.display()));
        let text = files::read_secret(path)?;
        let mut config = Config::parse(&text).map_err(context)?;
        let mut read = Vec::new();
        config.read_files(|file| {
            let text = files::read_secret(file)?;
            read.push((file.to_path_buf(), Secret(text.clone())));
            Ok(text)
        })?;
        let system = SystemInfo::read(&config)?;
        let loaded = Loaded {
            config: Secret(text),
            files: read,
            system,
        };
        Ok((loaded, config))
    }

    /// The node's side: the configuration, with the files' texts from here.
    pub fn config(&self) -> io::Result<Config> {
        let mut config = Config::parse(&self.config.0).map_err(invalid)?;
        config.read_files(|path| {
            self.files
                .iter()
                .find(|(p, _)| p == path)
                .map(|(_, text)| text.0.clone())
                .ok_or_else(|| invalid(format!("{}: not sent by the parent", path.display())))
        })?;
        Ok(config)
    }
}

/// A text that may hold a key, wiped when dropped. Decoded right from
/// `decode`'s scratch buffer into an allocation of its size, so that no
/// copies are left behind.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(pub Zeroizing<String>);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<secret>")
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = Secret;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a text")
            }
            fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<Secret, E> {
                Ok(Secret(Zeroizing::new(text.to_owned())))
            }
            fn visit_string<E: serde::de::Error>(self, text: String) -> Result<Secret, E> {
                Ok(Secret(Zeroizing::new(text)))
            }
        }
        d.deserialize_str(Visitor)
    }
}

/// Encode a message: into a buffer of exactly its size (measured first),
/// so that it's never copied by growing; wiped when dropped.
fn encode<T: Serialize>(message: &T) -> io::Result<Zeroizing<Vec<u8>>> {
    struct Count(usize);
    impl io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    ciborium::into_writer(message, &mut count).map_err(io::Error::other)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(count.0));
    ciborium::into_writer(message, &mut *bytes).map_err(io::Error::other)?;
    debug_assert_eq!(bytes.len(), count.0);
    Ok(bytes)
}

/// Decode a message, all of `bytes`. The scratch buffer is as big as the
/// message, so that every text is decoded from it whole (see `Secret`);
/// it's wiped afterwards.
fn decode<T: DeserializeOwned>(bytes: &[u8]) -> io::Result<T> {
    let mut scratch = Zeroizing::new(vec![0u8; bytes.len()]);
    let mut rest = bytes;
    let message = ciborium::de::from_reader_with_buffer(&mut rest, &mut scratch)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    if !rest.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing bytes after a message",
        ));
    }
    Ok(message)
}

/// One side of the channel: messages sent from any thread (each whole),
/// received by one.
pub struct Link {
    channel: Channel,
    sending: Mutex<()>,
}

impl Link {
    pub fn new(channel: Channel) -> Link {
        Link {
            channel,
            sending: Mutex::new(()),
        }
    }

    /// Send a message, with `fds`.
    pub fn send<T: Serialize>(&self, message: &T, fds: &[BorrowedHandle]) -> io::Result<()> {
        let bytes = encode(message)?;
        let _one = self.sending.lock().unwrap_or_else(|e| e.into_inner());
        self.channel.send(&bytes, fds)
    }

    /// Receive a message of at most `max` bytes, with its file descriptors;
    /// `None` once the other end closed (or after `close`).
    pub fn recv<T: DeserializeOwned>(
        &self,
        max: usize,
    ) -> io::Result<Option<(T, Vec<OwnedHandle>)>> {
        match self.channel.recv(max)? {
            Some((bytes, fds)) => Ok(Some((decode(&bytes)?, fds))),
            None => Ok(None),
        }
    }

    /// Close the channel both ways: our `recv` returns `None`, and so does
    /// the other side's.
    pub fn close(&self) {
        let _ = self.channel.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = "listen = \"[::]:4242\"\ncertificate = \"a.crt\"\nkey = \"a.key\"\n\
                          ca = [\"ca.crt\"]\n";

    fn loaded() -> Loaded {
        Loaded {
            config: Secret(Zeroizing::new(CONFIG.into())),
            files: ["a.crt", "a.key", "ca.crt"]
                .map(|p| {
                    (
                        PathBuf::from(p),
                        Secret(Zeroizing::new(format!("text of {p}"))),
                    )
                })
                .into(),
            system: SystemInfo {
                dns_servers: vec!["192.0.2.53:53".parse().unwrap()],
                hosts: "192.0.2.1 example\n".into(),
            },
        }
    }

    #[test]
    fn messages_round_trip() {
        let (parent, node) = Channel::test_pair();
        let (parent, node) = (Link::new(parent), Link::new(node));
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let start = ToNode::Start(Box::new(Start {
            loaded: loaded(),
            tun: TunInfo {
                queues: 1,
                handles_per_queue: 1,
                vnet_hdr: true,
                udp_offload: false,
                name: "weft".into(),
            },
            sockets: 2,
        }));
        let handle = crate::sys::channel::borrow_socket(&socket);
        parent.send(&start, &[handle]).unwrap();
        let (got, fds) = node.recv::<ToNode>(MAX_TO_NODE).unwrap().unwrap();
        assert_eq!(fds.len(), 1);
        let ToNode::Start(start) = got else {
            panic!("{got:?}")
        };
        assert_eq!(start.sockets, 2);
        assert_eq!(start.tun.name, "weft");
        assert_eq!(start.loaded.files[1].1.0.as_str(), "text of a.key");
        assert_eq!(start.loaded.system.hosts, "192.0.2.1 example\n");

        for message in [
            ToParent::Started,
            ToParent::ReloadRequest,
            ToParent::Reloaded(Err("x".into())),
        ] {
            node.send(&message, &[]).unwrap();
            let (got, _) = parent.recv::<ToParent>(MAX_TO_PARENT).unwrap().unwrap();
            assert_eq!(got, message);
        }
        // closing ends the other side, which then closes too (as both do)
        parent.close();
        assert!(node.recv::<ToNode>(MAX_TO_NODE).unwrap().is_none());
        node.close();
        assert!(parent.recv::<ToParent>(MAX_TO_PARENT).unwrap().is_none());

        // after an error, the channel is out of step (and the parent kills
        // the node): a new pair for each
        let pair = || {
            let (parent, node) = Channel::test_pair();
            (Link::new(parent), Link::new(node))
        };
        // the parent takes nothing big from the node
        let (parent, node) = pair();
        // from another thread: more than a pipe holds
        let sender = std::thread::spawn(move || {
            let big = ToParent::Reloaded(Err("x".repeat(MAX_TO_PARENT)));
            let _ = node.send(&big, &[]);
        });
        assert!(parent.recv::<ToParent>(MAX_TO_PARENT).is_err());
        drop(parent);
        sender.join().unwrap();
        // nor anything else than its messages
        let (parent, node) = pair();
        node.channel.send(b"\x01\x02", &[]).unwrap();
        assert!(parent.recv::<ToParent>(MAX_TO_PARENT).is_err());
        // a message and something after it
        let mut bytes = encode(&ToParent::Started).unwrap().to_vec();
        bytes.push(0);
        assert!(decode::<ToParent>(&bytes).is_err());
    }

    #[test]
    fn exact_sizes() {
        // each secret decoded into an allocation of its size, and the
        // encoded message in one of its size
        let bytes = encode(&loaded()).unwrap();
        assert_eq!(bytes.capacity(), bytes.len());
        let decoded: Loaded = decode(&bytes).unwrap();
        for (_, text) in &decoded.files {
            assert_eq!(text.0.capacity(), text.0.len());
        }
        assert_eq!(decoded.config.0.capacity(), CONFIG.len());
        // and no secrets in debug output
        assert!(!format!("{decoded:?}").contains("text of"));
    }

    #[test]
    fn config_from_loaded() {
        let config = loaded().config().unwrap();
        assert_eq!(config.key.read_secret().unwrap().as_str(), "text of a.key");
        assert_eq!(config.key.path(), Some(Path::new("a.key")));
        // a file the parent didn't send
        let mut partial = loaded();
        partial.files.pop();
        assert!(partial.config().is_err());
    }

    #[test]
    fn parent_reads_everything() {
        let dir = std::env::temp_dir().join(format!("weft-loaded-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = |name: &str| dir.join(name).display().to_string();
        let text = format!(
            "listen = \"[::]:4242\"\ncertificate = {:?}\nkey = {:?}\nca = [{:?}]\n",
            path("a.crt"),
            path("a.key"),
            path("ca.crt")
        );
        std::fs::write(dir.join("weft.toml"), &text).unwrap();
        for name in ["a.crt", "a.key", "ca.crt"] {
            std::fs::write(dir.join(name), format!("text of {name}")).unwrap();
        }
        let (loaded, config) = Loaded::read(&dir.join("weft.toml")).unwrap();
        assert_eq!(loaded.config.0.as_str(), text);
        assert_eq!(loaded.files.len(), 3);
        assert_eq!(config.ca[0].read().unwrap(), "text of ca.crt");
        // the node gets the same, without the files
        std::fs::remove_dir_all(&dir).unwrap();
        let node = loaded.config().unwrap();
        assert_eq!(node.key.read_secret().unwrap().as_str(), "text of a.key");
        // no host names: nothing from the system
        assert!(loaded.system.hosts.is_empty());
        assert!(Loaded::read(&dir.join("weft.toml")).is_err());
    }
}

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
//!
//! Both sides are always the same executable, so the encoding can change
//! freely between versions. Each message is a map with text keys: `type`
//! (the variant, e.g. `"start"`) and its fields; a result is an `error`
//! text, left out for success. Unknown fields are rejected.

pub mod node;
pub mod parent;

use std::{
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Mutex,
};

use zeroize::Zeroizing;

use super::{SystemInfo, config::Config, files, invalid};
use crate::sys::{
    channel::{Channel, OwnedHandle, Passed},
    underlay::Underlay,
};
use crate::util::cbor::{Fields, Value};

/// The largest message the node takes from the parent: the configuration
/// and its files, far smaller.
pub const MAX_TO_NODE: usize = 16 << 20;
/// The largest message the parent takes from the node: a bundle from the
/// enrollment server (at most 1 MiB, `enroll::message::MAX_ANSWER`).
pub const MAX_TO_PARENT: usize = 2 << 20;

/// From the parent to the node.
#[derive(Debug)]
pub enum ToNode {
    /// The first message: lock memory (or not), before the keys arrive
    /// with `Start` or `Wait`.
    Protect { lock_memory: bool },
    /// Run. The handles come with it: the TUN device's queues, then the
    /// UDP sockets, then the WebSocket listener (if `Start::websocket`),
    /// then the local API's listener.
    Start(Box<Start>),
    /// Don't run yet: an enrolled node whose certificate expired only runs
    /// its enrollment thread and the local API (its listener comes with it),
    /// until the parent stored a bundle with a valid certificate and says
    /// `Stop`. Then the parent starts a new node.
    Wait(Box<Loaded>),
    /// The configuration read again: apply it, and answer `Reloaded`.
    Reload(Box<Loaded>),
    /// The answer to the node's `ReloadRequest`.
    ReloadAnswer(Result<(), String>),
    /// How a reload went, whoever asked (before the `ReloadAnswer`, if the
    /// node did): for `weft status`.
    Reloaded(Result<(), String>),
    /// The answer to `StoreKey` and `StoreBundle`.
    Stored(Result<(), String>),
    /// Stop (send Close to the peers), and exit.
    Stop,
    /// The answer to `ToParent::Connect`: on success, the socket comes
    /// with it, still connecting.
    Connected {
        requester: Requester,
        id: u64,
        result: Result<(), String>,
    },
    /// The answer to `ToParent::Open`: on success, the socket comes with
    /// it.
    Opened { id: u64, result: Result<(), String> },
    /// The DNS servers of the system's networks are others now (see
    /// `system_dns`).
    UsualServers(Vec<SocketAddr>),
    /// The node's own sockets have to use these interfaces from now on (see
    /// `node::full_tunnel`).
    Underlay(Underlay),
}

/// The sockets the gateway proxy asks for (see `ToParent::Open`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketKind {
    /// Connecting (non-blocking).
    Tcp,
    /// Connected.
    Udp,
    /// An ICMP datagram socket, connected: for pings.
    Ping,
}

impl SocketKind {
    fn name(self) -> &'static str {
        match self {
            SocketKind::Tcp => "tcp",
            SocketKind::Udp => "udp",
            SocketKind::Ping => "ping",
        }
    }

    fn from_value(value: &Value) -> Option<SocketKind> {
        match value.as_text()? {
            "tcp" => Some(SocketKind::Tcp),
            "udp" => Some(SocketKind::Udp),
            "ping" => Some(SocketKind::Ping),
            _ => None,
        }
    }
}

/// Who in the node asked for a TCP connection (see `ToParent::Connect`),
/// so that the answer finds its way back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Requester {
    /// The WebSocket thread: a connection to a relay or lighthouse (or the
    /// proxy in front of them).
    WebSocket,
    /// The enrollment thread: a connection to the enrollment server.
    Enrollment,
    /// The DNS resolver: a connection to a DNS server.
    Resolver,
}

impl Requester {
    fn name(self) -> &'static str {
        match self {
            Requester::WebSocket => "websocket",
            Requester::Enrollment => "enrollment",
            Requester::Resolver => "resolver",
        }
    }

    fn from_value(value: &Value) -> Option<Requester> {
        match value.as_text()? {
            "websocket" => Some(Requester::WebSocket),
            "enrollment" => Some(Requester::Enrollment),
            "resolver" => Some(Requester::Resolver),
            _ => None,
        }
    }
}

/// From the node to the parent.
#[derive(Debug, PartialEq, Eq)]
pub enum ToParent {
    /// Running.
    Started,
    /// Whether the `Reload` worked.
    Reloaded(Result<(), String>),
    /// The local API asks for a reload: read the configuration again, and
    /// answer with `ReloadAnswer`.
    ReloadRequest,
    /// An enrolled node's renewal: store this new key (see
    /// `enroll::state`), and answer with `Stored`.
    StoreKey(Secret),
    /// An enrolled node's new bundle from the enrollment server: check it,
    /// store it, answer with `Stored`, and reload (or stop the node if it
    /// says the device was removed).
    StoreBundle(Vec<u8>),
    /// Open a TCP connection to `addr`, and answer with `Connected`. The
    /// node can't connect itself (see `sandbox`); the parent only connects
    /// to the ports the node may use.
    Connect {
        requester: Requester,
        id: u64,
        addr: SocketAddr,
    },
    /// The gateway proxy's socket `id` (see `node::gateway`) to `addr`, in
    /// a network the node serves; answer with `Opened`. The parent only
    /// opens sockets to the networks served with `gateway_proxy`.
    Open {
        id: u64,
        kind: SocketKind,
        addr: SocketAddr,
    },
}

/// What `ToNode::Start` says besides `Loaded`.
#[derive(Debug)]
pub struct Start {
    pub loaded: Loaded,
    pub tun: TunInfo,
    /// How many UDP sockets come with the message.
    pub sockets: usize,
    /// Whether the WebSocket listener comes with it.
    pub websocket: bool,
}

/// The TUN device the parent created (`sys::tun::Created`, without the
/// queues, which come as handles).
#[derive(Debug)]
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
#[derive(Debug)]
pub struct Loaded {
    pub config: Secret,
    /// Each file's text, by its path as the configuration has it.
    pub files: Vec<(PathBuf, Secret)>,
    /// `Config::no_resolver`.
    pub no_resolver: Option<String>,
    /// `Config::no_default_route`.
    pub no_default_route: Option<String>,
    pub system: SystemInfo,
}

impl Loaded {
    /// The parent's side: read the configuration file, the files it refers
    /// to and `SystemInfo`. Also returns the configuration, with the files
    /// read.
    /// `before_files` runs once the configuration is parsed, before any
    /// file it refers to is read: to lock memory before reading keys.
    pub fn read(
        path: &Path,
        before_files: impl FnOnce(&Config) -> io::Result<()>,
    ) -> io::Result<(Loaded, Config)> {
        let context = |e: String| invalid(format!("{}: {e}", path.display()));
        let text = files::read_secret(path)?;
        let mut config = Config::parse(&text).map_err(context)?;
        before_files(&config)?;
        config.set_system_dns(super::resolver::check().err());
        config.no_default_route = crate::sys::default_route::check().err();
        config.finish_renewal();
        config.warn_exposed_secrets();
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
            no_resolver: config.no_resolver.clone(),
            no_default_route: config.no_default_route.clone(),
            system,
        };
        Ok((loaded, config))
    }

    /// The node's side: the configuration, with the files' texts from here.
    pub fn config(&self) -> io::Result<Config> {
        let mut config = Config::parse(&self.config.0).map_err(invalid)?;
        config.set_system_dns(self.no_resolver.clone());
        config.no_default_route.clone_from(&self.no_default_route);
        config.read_files(|path| {
            self.files
                .iter()
                .find(|(p, _)| p == path)
                .map(|(_, text)| text.0.clone())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("{}: not sent by the parent", path.display()),
                    )
                })
        })?;
        Ok(config)
    }
}

/// The TCP ports the node may connect to (see `ToParent::Connect`): its
/// WebSocket URLs' (or their proxy's), and an enrolled node's enrollment
/// server's (or the proxy's), and with its resolver, DNS servers'.
pub fn tcp_ports(config: &Config) -> Vec<u16> {
    use crate::node::config::HostAddr;
    let mut ports = config.websocket_ports();
    if let Some(enrolled) = &config.enrolled {
        let port = match &config.proxy {
            Some(HostAddr::Ip(addr)) => Some(addr.port()),
            Some(HostAddr::Name((_, port))) => Some(*port),
            Some(HostAddr::WebSocket(url)) => Some(url.port),
            None => crate::enroll::message::server_host_port(&enrolled.bundle.bundle().server)
                .map(|(_, port)| port),
        };
        ports.extend(port);
    }
    if config.runs_resolver() {
        ports.push(53);
        ports.extend(config.dns_servers.iter().map(SocketAddr::port));
    }
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// A text that may hold a key, wiped when dropped. Decoded right from the
/// received message (itself wiped) into an allocation of its size, so that
/// no copies are left behind.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(pub Zeroizing<String>);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<secret>")
    }
}

/// A message, and its CBOR map (see the module documentation).
pub trait Message: Sized {
    fn to_value(&self) -> io::Result<Value<'_>>;
    /// `None` if the map isn't one of our messages.
    fn from_value(value: &Value) -> Option<Self>;
}

/// The fields of a map with text keys and no fields but `known`.
fn strict<'v, 'a>(value: &'v Value<'a>, known: &[&str]) -> Option<Fields<'v, 'a>> {
    value.fields().filter(|f| f.only(known))
}

/// A message of type `kind` with `fields`.
fn message<'a>(kind: &'a str, fields: impl IntoIterator<Item = (&'a str, Value<'a>)>) -> Value<'a> {
    Value::map(std::iter::once(("type", kind.into())).chain(fields))
}

/// The `error` field for `result`: none for success.
fn error_field(result: &Result<(), String>) -> Option<(&str, Value<'_>)> {
    result.as_ref().err().map(|e| ("error", e.as_str().into()))
}

fn addresses(addresses: &[SocketAddr]) -> Value<'_> {
    Value::Array(addresses.iter().map(|a| a.to_string().into()).collect())
}

fn addresses_from(value: &Value) -> Option<Vec<SocketAddr>> {
    let addresses = value.as_array()?.iter();
    addresses.map(|a| a.as_text()?.parse().ok()).collect()
}

fn result_from(fields: Fields) -> Option<Result<(), String>> {
    match fields.get("error") {
        None => Some(Ok(())),
        Some(e) => Some(Err(e.as_text()?.to_owned())),
    }
}

impl Message for ToNode {
    fn to_value(&self) -> io::Result<Value<'_>> {
        Ok(match self {
            ToNode::Start(start) => message(
                "start",
                [
                    ("loaded", start.loaded.to_value()?),
                    ("tun", start.tun.to_value()),
                    ("sockets", (start.sockets as u64).into()),
                    ("websocket", start.websocket.into()),
                ],
            ),
            ToNode::Wait(loaded) => message("wait", [("loaded", loaded.to_value()?)]),
            ToNode::Reload(loaded) => message("reload", [("loaded", loaded.to_value()?)]),
            ToNode::ReloadAnswer(result) => message("reload_answer", error_field(result)),
            ToNode::Reloaded(result) => message("reloaded", error_field(result)),
            ToNode::Stored(result) => message("stored", error_field(result)),
            ToNode::Stop => message("stop", []),
            ToNode::Protect { lock_memory } => {
                message("protect", [("lock_memory", (*lock_memory).into())])
            }
            ToNode::Connected {
                requester,
                id,
                result,
            } => message(
                "connected",
                [("requester", requester.name().into()), ("id", (*id).into())]
                    .into_iter()
                    .chain(error_field(result)),
            ),
            ToNode::Opened { id, result } => message(
                "opened",
                [("id", (*id).into())]
                    .into_iter()
                    .chain(error_field(result)),
            ),
            ToNode::UsualServers(servers) => {
                message("usual_servers", [("servers", addresses(servers))])
            }
            ToNode::Underlay(Underlay { v4, v6 }) => {
                let index = |name, index: &Option<u32>| index.map(|i| (name, u64::from(i).into()));
                message(
                    "underlay",
                    index("v4", v4).into_iter().chain(index("v6", v6)),
                )
            }
        })
    }

    fn from_value(value: &Value) -> Option<ToNode> {
        let kind = value.fields()?.get("type")?.as_text()?;
        Some(match kind {
            "start" => {
                let f = strict(value, &["type", "loaded", "tun", "sockets", "websocket"])?;
                ToNode::Start(Box::new(Start {
                    loaded: Loaded::from_value(f.get("loaded")?)?,
                    tun: TunInfo::from_value(f.get("tun")?)?,
                    sockets: f.get("sockets")?.as_uint()?,
                    websocket: f.get("websocket")?.as_bool()?,
                }))
            }
            "wait" => {
                let f = strict(value, &["type", "loaded"])?;
                ToNode::Wait(Box::new(Loaded::from_value(f.get("loaded")?)?))
            }
            "reload" => {
                let f = strict(value, &["type", "loaded"])?;
                ToNode::Reload(Box::new(Loaded::from_value(f.get("loaded")?)?))
            }
            "reload_answer" => {
                ToNode::ReloadAnswer(result_from(strict(value, &["type", "error"])?)?)
            }
            "reloaded" => ToNode::Reloaded(result_from(strict(value, &["type", "error"])?)?),
            "stored" => ToNode::Stored(result_from(strict(value, &["type", "error"])?)?),
            "stop" => {
                strict(value, &["type"])?;
                ToNode::Stop
            }
            "protect" => {
                let f = strict(value, &["type", "lock_memory"])?;
                ToNode::Protect {
                    lock_memory: f.get("lock_memory")?.as_bool()?,
                }
            }
            "connected" => {
                let f = strict(value, &["type", "requester", "id", "error"])?;
                ToNode::Connected {
                    requester: Requester::from_value(f.get("requester")?)?,
                    id: f.get("id")?.as_uint()?,
                    result: result_from(f)?,
                }
            }
            "opened" => {
                let f = strict(value, &["type", "id", "error"])?;
                ToNode::Opened {
                    id: f.get("id")?.as_uint()?,
                    result: result_from(f)?,
                }
            }
            "usual_servers" => {
                let f = strict(value, &["type", "servers"])?;
                ToNode::UsualServers(addresses_from(f.get("servers")?)?)
            }
            "underlay" => {
                let f = strict(value, &["type", "v4", "v6"])?;
                let index = |name| match f.get(name) {
                    Some(index) => index.as_uint().map(Some),
                    None => Some(None),
                };
                ToNode::Underlay(Underlay {
                    v4: index("v4")?,
                    v6: index("v6")?,
                })
            }
            _ => return None,
        })
    }
}

impl Message for ToParent {
    fn to_value(&self) -> io::Result<Value<'_>> {
        Ok(match self {
            ToParent::Started => message("started", []),
            ToParent::Reloaded(result) => message("reloaded", error_field(result)),
            ToParent::ReloadRequest => message("reload_request", []),
            ToParent::StoreKey(key) => message("store_key", [("key", key.0.as_str().into())]),
            ToParent::StoreBundle(bundle) => {
                message("store_bundle", [("bundle", Value::Bytes(bundle.into()))])
            }
            ToParent::Connect {
                requester,
                id,
                addr,
            } => message(
                "connect",
                [
                    ("requester", requester.name().into()),
                    ("id", (*id).into()),
                    ("addr", addr.to_string().into()),
                ],
            ),
            ToParent::Open { id, kind, addr } => message(
                "open",
                [
                    ("id", (*id).into()),
                    ("kind", kind.name().into()),
                    ("addr", addr.to_string().into()),
                ],
            ),
        })
    }

    fn from_value(value: &Value) -> Option<ToParent> {
        let kind = value.fields()?.get("type")?.as_text()?;
        Some(match kind {
            "started" => {
                strict(value, &["type"])?;
                ToParent::Started
            }
            "reloaded" => ToParent::Reloaded(result_from(strict(value, &["type", "error"])?)?),
            "reload_request" => {
                strict(value, &["type"])?;
                ToParent::ReloadRequest
            }
            "store_key" => {
                let f = strict(value, &["type", "key"])?;
                ToParent::StoreKey(Secret::from(f.get("key")?)?)
            }
            "store_bundle" => {
                let f = strict(value, &["type", "bundle"])?;
                ToParent::StoreBundle(f.get("bundle")?.as_bytes()?.to_vec())
            }
            "connect" => {
                let f = strict(value, &["type", "requester", "id", "addr"])?;
                ToParent::Connect {
                    requester: Requester::from_value(f.get("requester")?)?,
                    id: f.get("id")?.as_uint()?,
                    addr: f.get("addr")?.as_text()?.parse().ok()?,
                }
            }
            "open" => {
                let f = strict(value, &["type", "id", "kind", "addr"])?;
                ToParent::Open {
                    id: f.get("id")?.as_uint()?,
                    kind: SocketKind::from_value(f.get("kind")?)?,
                    addr: f.get("addr")?.as_text()?.parse().ok()?,
                }
            }
            _ => return None,
        })
    }
}

impl TunInfo {
    fn to_value(&self) -> Value<'_> {
        Value::map([
            ("queues", (self.queues as u64).into()),
            ("handles_per_queue", (self.handles_per_queue as u64).into()),
            ("vnet_hdr", self.vnet_hdr.into()),
            ("udp_offload", self.udp_offload.into()),
            ("name", self.name.as_str().into()),
        ])
    }

    fn from_value(value: &Value) -> Option<TunInfo> {
        let known = [
            "queues",
            "handles_per_queue",
            "vnet_hdr",
            "udp_offload",
            "name",
        ];
        let f = strict(value, &known)?;
        Some(TunInfo {
            queues: f.get("queues")?.as_uint()?,
            handles_per_queue: f.get("handles_per_queue")?.as_uint()?,
            vnet_hdr: f.get("vnet_hdr")?.as_bool()?,
            udp_offload: f.get("udp_offload")?.as_bool()?,
            name: f.get("name")?.as_text()?.to_owned(),
        })
    }
}

impl Loaded {
    /// Fails for a path that isn't UTF-8 (they come from the configuration,
    /// which is).
    fn to_value(&self) -> io::Result<Value<'_>> {
        let files = self
            .files
            .iter()
            .map(|(path, text)| {
                let path = path
                    .to_str()
                    .ok_or_else(|| invalid(format!("{}: not UTF-8", path.display())))?;
                Ok(Value::Array(vec![path.into(), text.0.as_str().into()]))
            })
            .collect::<io::Result<_>>()?;
        let system = Value::map([
            ("dns_servers", addresses(&self.system.dns_servers)),
            ("hosts", self.system.hosts.as_str().into()),
            ("usual_servers", addresses(&self.system.usual_servers)),
        ]);
        let reasons = [
            ("no_resolver", &self.no_resolver),
            ("no_default_route", &self.no_default_route),
        ];
        let fields = [
            ("config", self.config.0.as_str().into()),
            ("files", Value::Array(files)),
            ("system", system),
        ];
        Ok(Value::map(
            fields.into_iter().chain(
                reasons
                    .into_iter()
                    .filter_map(|(name, reason)| Some((name, reason.as_deref()?.into()))),
            ),
        ))
    }

    fn from_value(value: &Value) -> Option<Loaded> {
        let f = strict(
            value,
            &[
                "config",
                "files",
                "system",
                "no_resolver",
                "no_default_route",
            ],
        )?;
        let files = f
            .get("files")?
            .as_array()?
            .iter()
            .map(|file| match file.as_array()? {
                [path, text] => Some((PathBuf::from(path.as_text()?), Secret::from(text)?)),
                _ => None,
            })
            .collect::<Option<_>>()?;
        let system = strict(f.get("system")?, &["dns_servers", "hosts", "usual_servers"])?;
        let reason = |name| match f.get(name) {
            None => Some(None),
            Some(reason) => reason.as_text().map(|r| Some(r.to_owned())),
        };
        Some(Loaded {
            config: Secret::from(f.get("config")?)?,
            files,
            no_resolver: reason("no_resolver")?,
            no_default_route: reason("no_default_route")?,
            system: SystemInfo {
                dns_servers: addresses_from(system.get("dns_servers")?)?,
                hosts: system.get("hosts")?.as_text()?.to_owned(),
                usual_servers: addresses_from(system.get("usual_servers")?)?,
            },
        })
    }
}

impl Secret {
    /// From a text: copied once, into an allocation of its size.
    fn from(value: &Value) -> Option<Secret> {
        Some(Secret(Zeroizing::new(value.as_text()?.to_owned())))
    }
}

/// Encode a message: into a buffer of exactly its size, so that it's never
/// copied by growing; wiped when dropped.
fn encode<T: Message>(message: &T) -> io::Result<Zeroizing<Vec<u8>>> {
    let value = message.to_value()?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(value.encoded_len()));
    value.encode_into(&mut bytes);
    debug_assert_eq!(bytes.len(), bytes.capacity());
    Ok(bytes)
}

/// Decode a message, all of `bytes`. Texts are borrowed from `bytes` until
/// they're copied into their own allocations (see `Secret`).
fn decode<T: Message>(bytes: &[u8]) -> io::Result<T> {
    Value::decode(bytes)
        .and_then(|value| T::from_value(&value))
        .ok_or_else(|| invalid("malformed message"))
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
    pub fn send<T: Message>(&self, message: &T, fds: &[Passed]) -> io::Result<()> {
        let bytes = encode(message)?;
        let _one = self.sending.lock().unwrap_or_else(|e| e.into_inner());
        self.channel.send(&bytes, fds)
    }

    /// Receive a message of at most `max` bytes, with its file descriptors;
    /// `None` once the other end closed (or after `close`).
    pub fn recv<T: Message>(&self, max: usize) -> io::Result<Option<(T, Vec<OwnedHandle>)>> {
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
                usual_servers: vec!["[fe80::1%3]:53".parse().unwrap()],
            },
            no_resolver: Some("no DNS".into()),
            no_default_route: Some("no route".into()),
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
            websocket: true,
        }));
        let handle = crate::sys::channel::borrow_socket(&socket);
        parent.send(&start, &[handle]).unwrap();
        let (got, fds) = node.recv::<ToNode>(MAX_TO_NODE).unwrap().unwrap();
        assert_eq!(fds.len(), 1);
        let ToNode::Start(start) = got else {
            panic!("{got:?}")
        };
        assert_eq!(start.sockets, 2);
        assert!(start.websocket);
        assert_eq!(start.tun.name, "weft");
        assert_eq!(start.loaded.files[1].1.0.as_str(), "text of a.key");
        assert_eq!(start.loaded.system.hosts, "192.0.2.1 example\n");
        assert_eq!(
            start.loaded.system.usual_servers,
            loaded().system.usual_servers
        );
        assert_eq!(start.loaded.no_resolver.as_deref(), Some("no DNS"));
        assert_eq!(start.loaded.no_default_route.as_deref(), Some("no route"));

        for (v4, v6) in [(None, None), (Some(4), None), (Some(4), Some(1 << 20))] {
            let sent = Underlay { v4, v6 };
            parent.send(&ToNode::Underlay(sent), &[]).unwrap();
            let (got, _) = node.recv::<ToNode>(MAX_TO_NODE).unwrap().unwrap();
            assert!(
                matches!(got, ToNode::Underlay(got) if got == sent),
                "{got:?}"
            );
        }

        for message in [
            ToParent::Started,
            ToParent::ReloadRequest,
            ToParent::Reloaded(Err("x".into())),
            ToParent::StoreKey(Secret(Zeroizing::new("key".into()))),
            ToParent::StoreBundle(vec![1, 2, 3]),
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
    fn every_message_round_trips() {
        for message in [
            ToParent::Started,
            ToParent::ReloadRequest,
            ToParent::Reloaded(Ok(())),
            ToParent::Reloaded(Err("bad".into())),
            ToParent::Connect {
                requester: Requester::WebSocket,
                id: 7,
                addr: "[2001:db8::1]:443".parse().unwrap(),
            },
            ToParent::Connect {
                requester: Requester::Enrollment,
                id: u64::MAX,
                addr: "192.0.2.1:8443".parse().unwrap(),
            },
            ToParent::Connect {
                requester: Requester::Resolver,
                id: 8,
                addr: "192.0.2.53:53".parse().unwrap(),
            },
            ToParent::Open {
                id: 9,
                kind: SocketKind::Tcp,
                addr: "192.168.1.7:22".parse().unwrap(),
            },
            ToParent::Open {
                id: 10,
                kind: SocketKind::Ping,
                addr: "[2001:db8::7]:0".parse().unwrap(),
            },
            ToParent::Open {
                id: 11,
                kind: SocketKind::Udp,
                addr: "192.168.1.7:53".parse().unwrap(),
            },
        ] {
            let bytes = encode(&message).unwrap();
            assert_eq!(decode::<ToParent>(&bytes).unwrap(), message);
        }
        for message in [
            ToNode::Stop,
            ToNode::Protect { lock_memory: true },
            ToNode::Protect { lock_memory: false },
            ToNode::ReloadAnswer(Ok(())),
            ToNode::ReloadAnswer(Err("busy".into())),
            ToNode::Reloaded(Ok(())),
            ToNode::Reloaded(Err("bad".into())),
            ToNode::Reload(Box::new(loaded())),
            ToNode::Connected {
                requester: Requester::WebSocket,
                id: 7,
                result: Ok(()),
            },
            ToNode::Connected {
                requester: Requester::Enrollment,
                id: 8,
                result: Err("refused".into()),
            },
            ToNode::Opened {
                id: 9,
                result: Ok(()),
            },
            ToNode::Opened {
                id: 10,
                result: Err("not served".into()),
            },
            ToNode::UsualServers(vec!["192.0.2.53:53".parse().unwrap()]),
        ] {
            let bytes = encode(&message).unwrap();
            let again = encode(&decode::<ToNode>(&bytes).unwrap()).unwrap();
            assert_eq!(again, bytes);
        }
        // unknown types and fields, and a result that isn't a text
        for value in [
            message("restart", []),
            message("started", [("extra", Value::Uint(1))]),
            message("reloaded", [("error", Value::Uint(1))]),
            Value::map([("kind", "started".into())]),
            message(
                "connect",
                [
                    ("requester", "dns".into()),
                    ("id", Value::Uint(1)),
                    ("addr", "192.0.2.1:443".into()),
                ],
            ),
            message(
                "connect",
                [
                    ("requester", "websocket".into()),
                    ("id", Value::Uint(1)),
                    ("addr", "not an address".into()),
                ],
            ),
        ] {
            assert!(decode::<ToParent>(&value.encode()).is_err());
        }
    }

    #[test]
    fn exact_sizes() {
        // each secret decoded into an allocation of its size, and the
        // encoded message in one of its size
        let bytes = encode(&ToNode::Reload(Box::new(loaded()))).unwrap();
        assert_eq!(bytes.capacity(), bytes.len());
        let ToNode::Reload(decoded) = decode(&bytes).unwrap() else {
            panic!("not a reload");
        };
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
        assert_eq!(
            config.key.as_ref().unwrap().read_secret().unwrap().as_str(),
            "text of a.key"
        );
        assert_eq!(
            config.key.as_ref().unwrap().path(),
            Some(Path::new("a.key"))
        );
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
        let (loaded, config) = Loaded::read(&dir.join("weft.toml"), |_| Ok(())).unwrap();
        assert_eq!(loaded.config.0.as_str(), text);
        assert_eq!(loaded.files.len(), 3);
        assert_eq!(config.ca[0].read().unwrap(), "text of ca.crt");
        // the node gets the same, without the files
        std::fs::remove_dir_all(&dir).unwrap();
        let node = loaded.config().unwrap();
        assert_eq!(
            node.key.as_ref().unwrap().read_secret().unwrap().as_str(),
            "text of a.key"
        );
        // no host names: nothing from the system
        assert!(loaded.system.hosts.is_empty());
        assert!(Loaded::read(&dir.join("weft.toml"), |_| Ok(())).is_err());
    }
}

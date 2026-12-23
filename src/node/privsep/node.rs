//! The unprivileged node (see `privsep`), started by the parent as `weft
//! node` with the channel on its standard input: takes the configuration,
//! the TUN device, the sockets and the local API's listener from the
//! parent, enters the sandbox, and runs. It serves the local API, asking
//! the parent for reloads, and applies the configurations the parent
//! sends, until the parent tells it to stop (or goes away).

use std::{io, thread, time::Duration};

use crossbeam_channel::{Receiver, Sender, bounded};

use super::{Link, Loaded, MAX_TO_NODE, Secret, Start, ToNode, ToParent};
use crate::{
    controlplane::sign::SigningKey,
    enroll::{
        agent::{self, Agent, Store},
        https::{self, Https},
        message::SignedBundle,
    },
    node::{
        api::{self, Request, Response},
        config::Sandbox,
        daemon::protect_memory,
        files,
        instance::{Node, Prepared, Tun},
        invalid, logging,
    },
    sys::{
        self,
        channel::{self, Channel, OwnedHandle},
    },
};

/// How long the local API waits for the parent's answer to a reload
/// (which waits for us at most 30 seconds).
const ANSWER_TIMEOUT: Duration = Duration::from_secs(40);

/// Run the node. Errors are logged, and end the process.
pub fn run() -> io::Result<()> {
    logging::init();
    if let Err(e) = run_node() {
        log::error!("{e}");
        std::process::exit(1);
    }
    Ok(())
}

fn run_node() -> io::Result<()> {
    let link = Link::new(Channel::from_stdio()?);
    sys::signals::leave_to_parent()?;
    // started as /proc/self/exe: called "exe" otherwise
    #[cfg(target_os = "linux")]
    let _ = nix::sys::prctl::set_name(c"weft");
    // memory first, then the keys (the parent warned already if memory
    // isn't locked)
    match link.recv::<ToNode>(MAX_TO_NODE)? {
        Some((ToNode::Protect { lock_memory }, fds)) if fds.is_empty() => {
            protect_memory(lock_memory, true)?;
        }
        Some(_) => return Err(invalid("the parent didn't start with Protect")),
        None => return Err(invalid("the parent went away")),
    }
    let (start, fds) = match link.recv::<ToNode>(MAX_TO_NODE)? {
        Some((ToNode::Start(start), fds)) => (*start, fds),
        Some((ToNode::Wait(loaded), fds)) => return wait(&link, *loaded, fds),
        Some(_) => return Err(invalid("the parent didn't start with Start or Wait")),
        None => return Err(invalid("the parent went away")),
    };
    let Start {
        loaded,
        tun,
        sockets,
        websocket,
    } = start;
    if fds.len() != tun.queues * tun.handles_per_queue + sockets + usize::from(websocket) + 1 {
        return Err(invalid(format!(
            "{} handles from the parent, for {} queues, {sockets} sockets and {} WebSocket \
             listeners",
            fds.len(),
            tun.queues,
            usize::from(websocket)
        )));
    }
    let mut fds = fds.into_iter();
    let queues: Vec<Vec<OwnedHandle>> = (0..tun.queues)
        .map(|_| fds.by_ref().take(tun.handles_per_queue).collect())
        .collect();
    let sockets = fds.by_ref().take(sockets).map(channel::socket).collect();
    // only on Unix (see `Config::check`)
    #[cfg(unix)]
    let websocket = websocket.then(|| channel::tcp_listener(fds.next().expect("counted")));
    #[cfg(not(unix))]
    let websocket = match websocket {
        true => {
            return Err(invalid(
                "a WebSocket listener, which this system doesn't support",
            ));
        }
        false => None,
    };
    let api = sys::api::Listener::from_handle(fds.next().expect("counted"))?;

    let config = loaded.config()?;
    logging::set_level(config.log_level);
    // an enrolled node talks to the enrollment server, with the system's
    // root certificates, read before the sandbox, and looks up its name
    // itself
    let agent = config.enrolled.as_ref().map(Agent::new).transpose()?;
    let https = agent
        .is_some()
        .then(|| enrollment_client(&config, &loaded))
        .transpose()?;
    let (sandbox, lock_memory) = (config.sandbox, config.lock_memory);
    let tcp = super::connects(&config) || websocket.is_some();
    let prepared = Prepared::with_sockets(
        config,
        &loaded.system,
        Tun::Given {
            queues,
            vnet_hdr: tun.vnet_hdr,
            udp_offload: tun.udp_offload,
            name: tun.name,
        },
        sockets,
        websocket,
    )?;
    drop(loaded);
    // before any thread starts, so that they all inherit it
    enter_sandbox(sandbox, lock_memory, tcp, true)?;
    let node = prepared.start()?;
    link.send(&ToParent::Started, &[])?;

    let api_handle = api.handle();
    let (answers_tx, answers) = bounded::<Result<(), String>>(1);
    let (stored_tx, stored) = bounded::<Result<(), String>>(1);
    let (stop_agent, commands) = bounded(4);
    // `weft reauth`, through the local API to the enrollment thread
    let reauth = agent.as_ref().map(|_| stop_agent.clone());
    let sign_in = agent.as_ref().map(Agent::sign_in).unwrap_or_default();
    thread::scope(|scope| {
        let link = &link;
        let node = &node;
        let spawned = thread::Builder::new()
            .name("api".into())
            .spawn_scoped(scope, move || {
                api::serve(&api, |request| match request {
                    Request::Reload => {
                        // an answer that came too late for an earlier request
                        while answers.try_recv().is_ok() {}
                        if let Err(e) = link.send(&ToParent::ReloadRequest, &[]) {
                            return Response::error(e.to_string());
                        }
                        match answers.recv_timeout(ANSWER_TIMEOUT) {
                            Ok(Ok(())) => Response::ok(),
                            Ok(Err(e)) => Response::error(e),
                            Err(_) => Response::error("no answer from the parent"),
                        }
                    }
                    Request::Status => Response::status_of(node.status().map(|mut status| {
                        sign_in.fill(&mut status);
                        status
                    })),
                    Request::Hostmap => Response::hostmap_of(node.hostmap()),
                    Request::Relay => Response::relay_of(node.relay()),
                    Request::Conntrack { peer } => Response::conntrack_of(node.conntrack(peer)),
                    request @ (Request::Reauth | Request::ReauthCode { .. } | Request::Refresh) => {
                        agent::api_reauth(reauth.as_ref(), request)
                    }
                })
            })
            .and_then(|_| {
                thread::Builder::new()
                    .name("parent".into())
                    .spawn_scoped(scope, move || serve(link, node, &answers_tx, &stored_tx))
            })
            .and_then(|_| match agent.zip(https) {
                Some((agent, https)) => thread::Builder::new()
                    .name("enroll".into())
                    .spawn_scoped(scope, move || {
                        let store = ParentStore { link, stored };
                        if let Err(e) = agent::run(agent, https, store, &commands) {
                            log::error!(error:% = e; "enrollment failed");
                        }
                    })
                    .map(|_| ()),
                None => Ok(()),
            });
        // stopped by the parent, or by an error
        let result = spawned.and_then(|_| node.wait());
        api_handle.close();
        let _ = stop_agent.send(agent::Command::Stop);
        link.close();
        result
    })
}

/// The enrollment thread's HTTPS client, made before the sandbox: the
/// system's root certificates are files.
fn enrollment_client(config: &crate::node::config::Config, loaded: &Loaded) -> io::Result<Https> {
    Ok(Https::node(
        &https::system_roots()?,
        crate::node::enrollment_lookup(config, &loaded.system),
        &config.enrollment_proxy(),
    ))
}

/// Enter the sandbox; with `tcp`, using TCP connections, and with `tunnel`,
/// with a TUN device (see `sandbox::enter`).
fn enter_sandbox(sandbox: Sandbox, lock_memory: bool, tcp: bool, tunnel: bool) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    crate::node::sandbox::enter(lock_memory, sandbox == Sandbox::Log, tcp, tunnel)?;
    #[cfg(target_os = "macos")]
    crate::node::seatbelt::enter()?;
    // never without the sandbox (`check_supported` refuses it before)
    #[cfg(target_os = "freebsd")]
    Err::<(), _>(invalid("no sandbox for the node on FreeBSD yet"))?;
    #[cfg(not(target_os = "linux"))]
    let _ = (sandbox, lock_memory, tcp, tunnel);
    Ok(())
}

/// An enrolled node whose certificate expired (see `ToNode::Wait`): only
/// the enrollment thread and the local API, in the sandbox, until the
/// parent says stop (once it stored a valid certificate).
fn wait(link: &Link, loaded: Loaded, fds: Vec<OwnedHandle>) -> io::Result<()> {
    let [api]: [OwnedHandle; 1] = fds.try_into().map_err(|fds: Vec<_>| {
        invalid(format!("{} handles from the parent, for one", fds.len()))
    })?;
    let api = sys::api::Listener::from_handle(api)?;
    let config = loaded.config()?;
    logging::set_level(config.log_level);
    let enrolled = config
        .enrolled
        .as_ref()
        .ok_or_else(|| invalid("told to wait, but not enrolled"))?;
    let agent = Agent::new(enrolled)?;
    let https = enrollment_client(&config, &loaded)?;
    enter_sandbox(config.sandbox, config.lock_memory, true, false)?;
    drop((config, loaded));

    let api_handle = api.handle();
    let (stored_tx, stored) = bounded::<Result<(), String>>(1);
    let (stop_agent, commands) = bounded(4);
    let reauth = stop_agent.clone();
    thread::scope(|scope| {
        let api = &api;
        let spawned = thread::Builder::new()
            .name("api".into())
            .spawn_scoped(scope, move || {
                api::serve(api, |request| match request {
                    request @ (Request::Reauth | Request::ReauthCode { .. } | Request::Refresh) => {
                        agent::api_reauth(Some(&reauth), request)
                    }
                    _ => Response::error(crate::node::WAITING),
                })
            })
            .and_then(|_| {
                thread::Builder::new()
                    .name("enroll".into())
                    .spawn_scoped(scope, move || {
                        let store = ParentStore { link, stored };
                        if let Err(e) = agent::run(agent, https, store, &commands) {
                            log::error!(error:% = e; "enrollment failed");
                        }
                    })
            });
        let result = spawned.and_then(|_| serve_waiting(link, &stored_tx));
        let _ = stop_agent.send(agent::Command::Stop);
        api_handle.close();
        link.close();
        result
    })
}

/// The parent's messages while waiting, until it says stop (or goes away).
fn serve_waiting(link: &Link, stored: &Sender<Result<(), String>>) -> io::Result<()> {
    loop {
        match link.recv::<ToNode>(MAX_TO_NODE)? {
            None | Some((ToNode::Stop, _)) => return Ok(()),
            Some((ToNode::Stored(result), _)) => {
                let _ = stored.try_send(result);
            }
            Some(_) => return Err(invalid("a message the parent can't send while waiting")),
        }
    }
}

/// Where an enrolled node's thread stores: with the parent, which checks
/// a bundle again before it stores it, and then reloads.
struct ParentStore<'a> {
    link: &'a Link,
    stored: Receiver<Result<(), String>>,
}

impl ParentStore<'_> {
    fn send(&self, message: &ToParent) -> io::Result<()> {
        // an answer that came too late for an earlier request
        while self.stored.try_recv().is_ok() {}
        self.link.send(message, &[])?;
        match self.stored.recv_timeout(ANSWER_TIMEOUT) {
            Ok(result) => result.map_err(io::Error::other),
            Err(_) => Err(io::Error::other("no answer from the parent")),
        }
    }
}

impl Store for ParentStore<'_> {
    fn new_key(&mut self, key: &SigningKey) -> io::Result<()> {
        let text = files::encode_key(files::LABEL_PRIVATE_KEY, key);
        self.send(&ToParent::StoreKey(Secret(text)))
    }

    fn bundle(&mut self, bundle: &SignedBundle) -> io::Result<()> {
        self.send(&ToParent::StoreBundle(bundle.as_bytes().to_vec()))
    }
}

/// Take the parent's messages until it closes the channel, or says stop.
fn serve(
    link: &Link,
    node: &Node,
    answers: &Sender<Result<(), String>>,
    stored: &Sender<Result<(), String>>,
) {
    loop {
        let (message, _) = match link.recv::<ToNode>(MAX_TO_NODE) {
            Ok(Some(received)) => received,
            Ok(None) => {
                // after our own close, or the parent is gone: either way, stop
                node.stop();
                return;
            }
            Err(e) => {
                log::error!(error:% = e; "a bad message from the parent, stopping");
                node.stop();
                return;
            }
        };
        match message {
            ToNode::Reload(loaded) => {
                let result = loaded.config().and_then(|config| {
                    let level = config.log_level;
                    node.reload(config)?;
                    Ok(level)
                });
                let result = match result {
                    Ok(level) => {
                        logging::set_level(level);
                        Ok(())
                    }
                    Err(e) => Err(e.to_string()),
                };
                if link.send(&ToParent::Reloaded(result), &[]).is_err() {
                    node.stop();
                    return;
                }
            }
            ToNode::Reloaded(result) => node.reloaded(result),
            ToNode::ReloadAnswer(result) => {
                let _ = answers.try_send(result);
            }
            ToNode::Stored(result) => {
                let _ = stored.try_send(result);
            }
            ToNode::UsualServers(servers) => node.usual_servers(servers),
            ToNode::Underlay(underlay) => sys::underlay::set(underlay),
            ToNode::Interfaces(interfaces) => node.interfaces(interfaces),
            ToNode::Stop => {
                node.stop();
                return;
            }
            ToNode::Start(_) | ToNode::Wait(_) | ToNode::Protect { .. } => {
                log::error!("the parent sent Start or Protect twice, stopping");
                node.stop();
                return;
            }
        }
    }
}

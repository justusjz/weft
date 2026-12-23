//! The unprivileged node (see `privsep`), started by the parent as `weft
//! node` with the channel on its standard input: takes the configuration,
//! the TUN device, the sockets and the local API's listener from the
//! parent, enters the sandbox, and runs. It serves the local API, asking
//! the parent for reloads, and applies the configurations the parent
//! sends, until the parent tells it to stop (or goes away).

use std::{io, sync::Arc, thread, time::Duration};

use crossbeam_channel::{Receiver, Sender, bounded};

use super::{Link, Loaded, MAX_TO_NODE, Requester, Secret, Start, ToNode, ToParent};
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
    util::connector::Connected,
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
    // shared with the threads that ask the parent for connections
    let link = Arc::new(Link::new(Channel::from_stdio()?));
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
    let (https, enrollment_answers) = match agent {
        Some(_) => {
            let (https, answers) = enrollment_client(
                &link,
                crate::node::enrollment_lookup(&config, &loaded.system),
                &config.enrollment_proxy(),
            )?;
            (Some(https), answers)
        }
        None => (None, None),
    };
    let (sandbox, lock_memory) = (config.sandbox, config.lock_memory);
    // TCP: connections the parent opens for us, or accepted ones
    // and the gateway proxy's connections, also opened by the parent
    let tcp =
        !super::tcp_ports(&config).is_empty() || websocket.is_some() || config.uses_gateway_proxy();
    #[allow(unused_mut)]
    let mut prepared = Prepared::with_sockets(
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
    #[cfg(unix)]
    prepared.set_connector(crate::util::connector::Connector::Broker(ask_parent(
        &link,
        Requester::WebSocket,
    )));
    #[cfg(unix)]
    prepared.set_resolver_connector(crate::util::connector::Connector::Broker(ask_parent(
        &link,
        Requester::Resolver,
    )));
    #[cfg(target_os = "linux")]
    prepared.set_gateway_open(ask_parent_open(&link));
    // before any thread starts, so that they all inherit it
    enter_sandbox(sandbox, lock_memory, tcp)?;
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
                    .spawn_scoped(scope, move || {
                        serve(
                            link,
                            node,
                            &answers_tx,
                            &stored_tx,
                            enrollment_answers.as_ref(),
                        )
                    })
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

/// How the node asks the parent for TCP connections, for `requester`
/// (see `ToParent::Connect`).
#[cfg(unix)]
fn ask_parent(link: &Arc<Link>, requester: Requester) -> crate::util::connector::Ask {
    let link = link.clone();
    Arc::new(move |id, addr| {
        let message = ToParent::Connect {
            requester,
            id,
            addr,
        };
        link.send(&message, &[])
    })
}

/// How the gateway proxy asks the parent for its sockets (see
/// `ToParent::Open`).
#[cfg(target_os = "linux")]
fn ask_parent_open(link: &Arc<Link>) -> crate::node::gateway::Open {
    let link = link.clone();
    Arc::new(move |id, kind, addr| link.send(&ToParent::Open { id, kind, addr }, &[]))
}

/// The enrollment thread's HTTPS client, through `proxy`: on Unix with
/// connections from the parent, whose answers go to the sender this
/// returns.
fn enrollment_client(
    link: &Arc<Link>,
    lookup: Option<crate::node::dns::Blocking>,
    proxy: &crate::enroll::https::Proxy,
) -> io::Result<(Https, Option<Sender<Connected>>)> {
    let roots = https::system_roots()?;
    #[cfg(unix)]
    {
        let (tcp, answers) =
            crate::util::connector::Blocking::new(ask_parent(link, Requester::Enrollment));
        Ok((
            Https::brokered(&roots, lookup, Arc::new(tcp), proxy),
            Some(answers),
        ))
    }
    #[cfg(not(unix))]
    {
        let _ = link;
        let tcp = Arc::new(crate::util::connector::Blocking::direct());
        Ok((Https::brokered(&roots, lookup, tcp, proxy), None))
    }
}

/// An answer to `ToParent::Connect`, with the socket that came with it.
fn connected(id: u64, result: Result<(), String>, fds: Vec<OwnedHandle>) -> Connected {
    let socket = match (result, <[OwnedHandle; 1]>::try_from(fds)) {
        #[cfg(unix)]
        (Ok(()), Ok([fd])) => Ok(channel::tcp_stream(fd)),
        (Ok(()), _) => Err(io::Error::other("no socket from the parent")),
        (Err(e), _) => Err(io::Error::other(e)),
    };
    (id, socket)
}

/// Enter the sandbox; with `tcp`, using TCP connections (opened by the
/// parent, or accepted), see `sandbox::enter`.
fn enter_sandbox(sandbox: Sandbox, lock_memory: bool, tcp: bool) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    crate::node::sandbox::enter(lock_memory, sandbox == Sandbox::Log, tcp)?;
    #[cfg(target_os = "macos")]
    crate::node::seatbelt::enter()?;
    // never without the sandbox (`check_supported` refuses it before)
    #[cfg(target_os = "freebsd")]
    Err::<(), _>(invalid("no sandbox for the node on FreeBSD yet"))?;
    #[cfg(not(target_os = "linux"))]
    let _ = (sandbox, lock_memory, tcp);
    Ok(())
}

/// An enrolled node whose certificate expired (see `ToNode::Wait`): only
/// the enrollment thread and the local API, in the sandbox, until the
/// parent says stop (once it stored a valid certificate).
fn wait(link: &Arc<Link>, loaded: Loaded, fds: Vec<OwnedHandle>) -> io::Result<()> {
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
    let (https, answers) = enrollment_client(
        link,
        crate::node::enrollment_lookup(&config, &loaded.system),
        &config.enrollment_proxy(),
    )?;
    let tcp = agent.server().is_some();
    enter_sandbox(config.sandbox, config.lock_memory, tcp)?;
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
        let result = spawned.and_then(|_| serve_waiting(link, &stored_tx, answers.as_ref()));
        let _ = stop_agent.send(agent::Command::Stop);
        api_handle.close();
        link.close();
        result
    })
}

/// The parent's messages while waiting, until it says stop (or goes away).
fn serve_waiting(
    link: &Link,
    stored: &Sender<Result<(), String>>,
    enrollment: Option<&Sender<Connected>>,
) -> io::Result<()> {
    loop {
        match link.recv::<ToNode>(MAX_TO_NODE)? {
            None | Some((ToNode::Stop, _)) => return Ok(()),
            Some((ToNode::Stored(result), _)) => {
                let _ = stored.try_send(result);
            }
            Some((
                ToNode::Connected {
                    requester: Requester::Enrollment,
                    id,
                    result,
                },
                fds,
            )) => {
                if let Some(enrollment) = enrollment {
                    let _ = enrollment.try_send(connected(id, result, fds));
                }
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
    enrollment: Option<&Sender<Connected>>,
) {
    loop {
        let (message, fds) = match link.recv::<ToNode>(MAX_TO_NODE) {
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
            ToNode::Connected {
                requester,
                id,
                result,
            } => {
                let (id, socket) = connected(id, result, fds);
                match requester {
                    Requester::WebSocket => node.connected(id, socket),
                    Requester::Resolver => node.resolver_connected(id, socket),
                    Requester::Enrollment => {
                        if let Some(enrollment) = enrollment {
                            let _ = enrollment.try_send((id, socket));
                        }
                    }
                }
            }
            ToNode::Opened { id, result } => {
                #[cfg(target_os = "linux")]
                {
                    let socket = match (result, <[OwnedHandle; 1]>::try_from(fds)) {
                        (Ok(()), Ok([fd])) => Ok(fd),
                        (Ok(()), _) => Err(io::Error::other("no socket from the parent")),
                        (Err(e), _) => Err(io::Error::other(e)),
                    };
                    node.gateway_opened(id, socket);
                }
                #[cfg(not(target_os = "linux"))]
                let _ = (id, result);
            }
            ToNode::UsualServers(servers) => node.usual_servers(servers),
            ToNode::Underlay(underlay) => sys::underlay::set(underlay),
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

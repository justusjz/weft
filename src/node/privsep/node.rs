//! The unprivileged node (see `privsep`), started by the parent as `weft
//! node` with the channel on its standard input: takes the configuration,
//! the TUN device, the sockets and the local API's listener from the
//! parent, enters the sandbox, and runs. It serves the local API, asking
//! the parent for reloads, and applies the configurations the parent
//! sends, until the parent tells it to stop (or goes away).

use std::{io, thread, time::Duration};

use crossbeam_channel::{Sender, bounded};

use super::{Link, MAX_TO_NODE, Start, ToNode, ToParent};
use crate::{
    node::{
        api::{self, Request, Response},
        daemon::protect_memory,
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
    let (start, fds) = match link.recv::<ToNode>(MAX_TO_NODE)? {
        Some((ToNode::Start(start), fds)) => (*start, fds),
        Some(_) => return Err(invalid("the parent didn't start with Start")),
        None => return Err(invalid("the parent went away")),
    };
    let Start {
        loaded,
        tun,
        sockets,
    } = start;
    if fds.len() != tun.queues * tun.handles_per_queue + sockets + 1 {
        return Err(invalid(format!(
            "{} handles from the parent, for {} queues and {sockets} sockets",
            fds.len(),
            tun.queues
        )));
    }
    let mut fds = fds.into_iter();
    let queues: Vec<Vec<OwnedHandle>> = (0..tun.queues)
        .map(|_| fds.by_ref().take(tun.handles_per_queue).collect())
        .collect();
    let sockets = fds.by_ref().take(sockets).map(channel::socket).collect();
    let api = sys::api::Listener::from_handle(fds.next().expect("counted"))?;

    let config = loaded.config()?;
    logging::set_level(config.log_level);
    // the parent warned already if memory isn't locked
    protect_memory(config.lock_memory, true)?;
    let (sandbox, lock_memory) = (config.sandbox, config.lock_memory);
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
    )?;
    drop(loaded);
    // before any thread starts, so that they all inherit it
    #[cfg(target_os = "linux")]
    crate::node::sandbox::enter(lock_memory, sandbox == crate::node::config::Sandbox::Log)?;
    #[cfg(target_os = "macos")]
    crate::node::seatbelt::enter()?;
    // never without the sandbox (`check_supported` refuses it before)
    #[cfg(target_os = "freebsd")]
    Err::<(), _>(invalid("no sandbox for the node on FreeBSD yet"))?;
    #[cfg(not(target_os = "linux"))]
    let _ = (sandbox, lock_memory);
    let node = prepared.start()?;
    link.send(&ToParent::Started, &[])?;

    let api_handle = api.handle();
    let (answers_tx, answers) = bounded::<Result<(), String>>(1);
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
                    Request::Status => Response::status_of(node.status()),
                    Request::Hostmap => Response::hostmap_of(node.hostmap()),
                    Request::Relay => Response::relay_of(node.relay()),
                    Request::Conntrack { peer } => Response::conntrack_of(node.conntrack(peer)),
                })
            })
            .and_then(|_| {
                thread::Builder::new()
                    .name("parent".into())
                    .spawn_scoped(scope, move || serve(link, node, &answers_tx))
            });
        // stopped by the parent, or by an error
        let result = spawned.and_then(|_| node.wait());
        api_handle.close();
        link.close();
        result
    })
}

/// Take the parent's messages until it closes the channel, or says stop.
fn serve(link: &Link, node: &Node, answers: &Sender<Result<(), String>>) {
    loop {
        let message = match link.recv::<ToNode>(MAX_TO_NODE) {
            Ok(Some((message, _))) => message,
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
            ToNode::Stop => {
                node.stop();
                return;
            }
            ToNode::Start(_) => {
                log::error!("the parent sent Start twice, stopping");
                node.stop();
                return;
            }
        }
    }
}

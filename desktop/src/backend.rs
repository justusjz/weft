//! Where the app's requests go: Weft's service, or (`--demo`, and in the
//! tests) an imitation that keeps everything in memory.

use std::{
    collections::BTreeMap,
    io,
    sync::{Mutex, MutexGuard},
};

use weft::desktop::{
    self, Enrollment, Join, Network, Networks, NoticeStatus, OfferedDestination, OfferedRoute,
    OfferedZone, PeerState, PeerStatus, Request, Response, RouteState, Rule, State, Status,
    Traffic,
};

pub trait Backend: Send + Sync {
    /// Blocks, maybe for long: not on the window's thread.
    fn request(&self, request: &Request) -> io::Result<Response>;
}

pub struct Service;

impl Backend for Service {
    fn request(&self, request: &Request) -> io::Result<Response> {
        desktop::request(request)
    }
}

/// The imitation: a few networks, whose buttons work.
pub struct Demo(
    Mutex<Networks>,
    /// The joins that were cancelled.
    Mutex<Vec<String>>,
);

impl Demo {
    /// As someone who may manage them, or not.
    pub fn new(manage: bool) -> Demo {
        let route = |prefix: &str, via: &str, state| OfferedRoute {
            prefix: prefix.into(),
            via: via.into(),
            backups: Vec::new(),
            state,
            public: false,
            reason: None,
        };
        let home = Network {
            name: "home".into(),
            label: "Home".into(),
            state: State::Connected,
            autostart: true,
            removable: true,
            enrollment: Some(Enrollment {
                server: "https://weft.example.org".into(),
                notices: vec![NoticeStatus {
                    id: 3,
                    time: 1_798_000_000,
                    text: "New device living-room-tv joined".into(),
                }],
                routes: vec![
                    route("192.168.1.0/24", "10.42.0.1", RouteState::Accepted),
                    route("192.168.77.0/24", "10.42.0.7", RouteState::Undecided),
                ],
                segments: vec![OfferedDestination {
                    segment: "family".into(),
                    destination: "224.0.0.167:53317".into(),
                    state: RouteState::Accepted,
                    reason: None,
                }],
                zones: vec![OfferedZone {
                    zone: "internal".into(),
                    servers: vec!["10.42.0.1".into()],
                    state: RouteState::Accepted,
                    public: false,
                    reason: None,
                }],
                ..Enrollment::default()
            }),
            addresses: vec!["fd42:7ab2:91c0::12/64".into(), "10.42.0.12/24".into()],
            groups: vec!["family".into(), "laptops".into()],
            device: "thinkpad".into(),
            expires: Some(1_800_000_000),
            inbound: vec![
                Rule {
                    proto: "tcp".into(),
                    port: Some("53317".into()),
                    groups: None,
                    cidrs: None,
                    local_cidrs: None,
                },
                Rule {
                    proto: "tcp".into(),
                    port: Some("22".into()),
                    groups: Some(vec!["admins".into()]),
                    cidrs: None,
                    local_cidrs: None,
                },
            ],
            error: None,
        };
        let work = Network {
            name: "example-corp".into(),
            label: "Example Corp".into(),
            state: State::Stopped,
            removable: true,
            enrollment: Some(Enrollment {
                server: "https://vpn.corp.example.com".into(),
                routes: vec![OfferedRoute {
                    public: true,
                    ..route("203.0.113.0/24", "10.80.0.1", RouteState::Undecided)
                }],
                ..Enrollment::default()
            }),
            addresses: vec!["10.80.3.4/16".into()],
            groups: vec!["engineering".into()],
            device: "jo-laptop".into(),
            expires: Some(1_799_000_000),
            ..Network::default()
        };
        let lab = Network {
            name: "lab".into(),
            label: "lab".into(),
            state: State::Failed,
            autostart: true,
            error: Some("tun_name: the device lab0 exists already".into()),
            addresses: vec!["fd00:1ab::5/64".into()],
            device: "thinkpad".into(),
            ..Network::default()
        };
        let networks = Networks {
            version: env!("CARGO_PKG_VERSION").into(),
            manage,
            unlock: true,
            user: "1000".into(),
            networks: vec![work, home, lab],
        };
        Demo(Mutex::new(networks), Mutex::default())
    }

    /// For tests: what a request changed.
    pub fn networks(&self) -> MutexGuard<'_, Networks> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn cancelled(&self) -> MutexGuard<'_, Vec<String>> {
        self.1.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn peers() -> Status {
        let peer = |name: &str, address: &str, v6: &str, path: Option<&str>| PeerStatus {
            address: v6.into(),
            name: Some(name.into()),
            addresses: vec![v6.into(), address.into()],
            state: PeerState::Up,
            path: path.map(Into::into),
            groups: vec!["family".into()],
            up_for: Some(5400),
            received_ago: Some(3),
            suite: Some("X-Wing".into()),
            ..PeerStatus::default()
        };
        let mut status = Status {
            uptime: 5423,
            peers: vec![
                PeerStatus {
                    lighthouse: true,
                    relay: true,
                    ..peer(
                        "gateway",
                        "10.42.0.1",
                        "fd42:7ab2:91c0::1",
                        Some("203.0.113.7:4242"),
                    )
                },
                peer(
                    "living-room-tv",
                    "10.42.0.31",
                    "fd42:7ab2:91c0::31",
                    Some("192.168.1.40:4242"),
                ),
                peer(
                    "pixel",
                    "10.42.0.23",
                    "fd42:7ab2:91c0::23",
                    Some("relay fd42:7ab2:91c0::1"),
                ),
                PeerStatus {
                    state: PeerState::Unreachable,
                    ..peer("nas", "10.42.0.7", "fd42:7ab2:91c0::7", None)
                },
            ],
            ..Status::default()
        };
        for (i, peer) in status.peers.iter_mut().enumerate() {
            peer.traffic = Some(Traffic {
                received_bytes: 7_340_000 * (i as u64 + 1),
                sent_bytes: 912_000 * (i as u64 + 2),
                ..Traffic::default()
            });
        }
        status
    }

    fn answer(&self, request: &Request) -> Result<Response, String> {
        let mut all = self.networks();
        let manages = !matches!(
            request,
            Request::Networks
                | Request::Status { .. }
                | Request::Log { .. }
                | Request::Connect { .. }
                | Request::Disconnect { .. }
                | Request::Refresh { .. }
                | Request::Reauth { .. }
                | Request::ReauthCode { .. }
        );
        if manages && !all.manage {
            if matches!(request, Request::Unlock) {
                all.manage = true;
                return Ok(Response::ok());
            }
            return Ok(Response {
                denied: true,
                ..Response::error("you aren't allowed to change Weft's networks on this computer")
            });
        }
        let mut networks: BTreeMap<String, &mut Network> = all
            .networks
            .iter_mut()
            .map(|n| (n.name.clone(), n))
            .collect();
        let mut get = |name: &String| networks.remove(name).ok_or(format!("no network {name:?}"));
        match request {
            Request::Networks => {
                drop(networks);
                return Ok(Response {
                    networks: Some(all.clone()),
                    ..Response::ok()
                });
            }
            Request::Unlock => {}
            Request::JoinCancel { join } => self.cancelled().push(join.clone()),
            Request::Status { network } => {
                let network = get(network)?;
                if network.state != State::Connected {
                    return Err("it isn't connected".into());
                }
                return Ok(Response {
                    status: Some(Box::new(Demo::peers())),
                    ..Response::ok()
                });
            }
            Request::Log { .. } => {
                return Ok(Response {
                    log: Some(
                        "2026-12-23T08:00:00.000Z INFO started name=thinkpad port=4242\n\
                         2026-12-23T08:00:00.120Z INFO tunnel established name=gateway\n"
                            .into(),
                    ),
                    ..Response::ok()
                });
            }
            Request::Connect { network } => {
                let network = get(network)?;
                network.state = State::Connected;
                network.autostart = true;
                network.error = None;
            }
            Request::Disconnect { network } => {
                let network = get(network)?;
                network.state = State::Stopped;
                network.autostart = false;
            }
            Request::Refresh { .. } => {
                return Ok(Response {
                    refreshed: Some("unchanged".into()),
                    ..Response::ok()
                });
            }
            Request::Reauth { .. } => {
                return Ok(Response {
                    url: Some("https://weft.example.org/reauth".into()),
                    ..Response::ok()
                });
            }
            Request::ReauthCode { network, code } => {
                check_code(code)?;
                if let Some(enrollment) = &mut get(network)?.enrollment {
                    enrollment.sign_in = false;
                }
            }
            Request::Join { .. } => {
                return Ok(Response {
                    join: Some(Join::SignIn {
                        join: "1".into(),
                        url: "https://friends.example.net/enroll".into(),
                    }),
                    ..Response::ok()
                });
            }
            Request::JoinCode { code, .. } => {
                check_code(code.as_deref().unwrap_or_default())?;
                let mut friends = Demo::new(true).networks().networks[1].clone();
                friends.name = "friends".into();
                friends.label = "Friends".into();
                friends.state = State::Stopped;
                friends.inbound.clear();
                drop(networks);
                all.networks.push(friends);
                return Ok(Response {
                    join: Some(Join::Done {
                        network: "friends".into(),
                    }),
                    ..Response::ok()
                });
            }
            Request::Decide {
                network,
                offers,
                accept,
            } => {
                let state = match accept {
                    true => RouteState::Accepted,
                    false => RouteState::Rejected,
                };
                let enrollment = get(network)?.enrollment.as_mut().ok_or("not enrolled")?;
                for r in &mut enrollment.routes {
                    if offers.contains(&r.prefix) {
                        r.state = state;
                    }
                }
                for z in &mut enrollment.zones {
                    if offers.contains(&z.zone) {
                        z.state = state;
                    }
                }
                for d in &mut enrollment.segments {
                    if offers.contains(&format!("{}={}", d.segment, d.destination)) {
                        d.state = state;
                    }
                }
            }
            Request::AddRule {
                network,
                proto,
                port,
                groups,
            } => {
                let split = |g: &String| g.split(',').map(|g| g.trim().to_owned()).collect();
                get(network)?.inbound.push(Rule {
                    proto: proto.clone(),
                    port: port.clone(),
                    groups: groups.as_ref().map(split),
                    cidrs: None,
                    local_cidrs: None,
                });
            }
            Request::RemoveRule { network, index, .. } => {
                get(network)?.inbound.remove(*index);
            }
            Request::Rename { network, label } => get(network)?.label = label.clone(),
            Request::Delete { network } => {
                drop(networks);
                all.networks.retain(|n| n.name != *network);
            }
            Request::Import { label, .. } => {
                drop(networks);
                all.networks.push(Network {
                    name: "imported".into(),
                    label: label.clone(),
                    removable: true,
                    ..Network::default()
                });
                return Ok(Response {
                    join: Some(Join::Done {
                        network: "imported".into(),
                    }),
                    ..Response::ok()
                });
            }
        }
        Ok(Response::ok())
    }
}

fn check_code(code: &str) -> Result<(), String> {
    match code.eq_ignore_ascii_case("ACDEFH") {
        true => Ok(()),
        false => Err("Wrong code.".into()),
    }
}

impl Backend for Demo {
    fn request(&self, request: &Request) -> io::Result<Response> {
        let code = matches!(
            request,
            Request::JoinCode { .. } | Request::ReauthCode { .. }
        );
        Ok(self.answer(request).unwrap_or_else(|e| Response {
            again: code,
            ..Response::error(e)
        }))
    }
}

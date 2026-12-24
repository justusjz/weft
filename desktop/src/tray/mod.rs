//! The icon in the panel (on macOS in the menu bar): a menu to connect and
//! disconnect networks, and notifications. A process of its own, which
//! starts with the session, stays small, and starts the window when it's
//! wanted.

use std::{
    process::{Command, Stdio},
    sync::{Arc, mpsc},
    time::Duration,
};

use weft::desktop::{Networks, Request, State};

use crate::{
    backend::Backend,
    instance::{self, Claim, Role},
    news::{Memory, News},
};

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[path = "status_notifier.rs"]
mod imp;
#[cfg(any(windows, target_os = "macos"))]
#[path = "native.rs"]
mod imp;

const REFRESH: Duration = Duration::from_secs(5);

/// What the menu shows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Menu {
    /// Below the pointer, and at the top.
    pub summary: String,
    pub connected: bool,
    pub networks: Vec<Item>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub name: String,
    pub text: String,
    pub on: bool,
}

/// What a click in it wants.
pub enum Click {
    Open,
    Switch {
        network: String,
        on: bool,
    },
    /// It's being opened: look again.
    #[cfg_attr(any(windows, target_os = "macos"), expect(dead_code))]
    Update,
}

impl Menu {
    fn of(networks: Option<&Networks>) -> Menu {
        let Some(networks) = networks else {
            return Menu {
                summary: "Weft's service doesn't answer".into(),
                ..Menu::default()
            };
        };
        let connected: Vec<&str> = networks
            .networks
            .iter()
            .filter(|n| n.state == State::Connected)
            .map(|n| n.label.as_str())
            .collect();
        Menu {
            summary: match connected.is_empty() {
                true => "Not connected".into(),
                false => format!("Connected: {}", connected.join(", ")),
            },
            connected: !connected.is_empty(),
            networks: networks
                .networks
                .iter()
                .map(|n| Item {
                    name: n.name.clone(),
                    text: match n.state {
                        State::Connected | State::Stopped => n.label.clone(),
                        State::Connecting => format!("{} (connecting…)", n.label),
                        State::Failed => format!("{} (can't connect)", n.label),
                    },
                    on: n.state != State::Stopped,
                })
                .collect(),
        }
    }
}

/// Until the user quits it, or at once if there is one already.
pub fn run(backend: Arc<dyn Backend>, remember: bool) -> Result<(), String> {
    match instance::claim(Role::Tray, "") {
        Ok(Claim::Told) => return Ok(()),
        Ok(Claim::First(listener)) => instance::listen(listener, |_| {}),
        Err(e) => return Err(e.to_string()),
    }
    let (clicks, clicked) = mpsc::channel();
    let ran = imp::run(clicks, move |show| {
        std::thread::Builder::new()
            .name("networks".into())
            .spawn(move || follow(&*backend, &clicked, show, remember))
            .map(|_| ())
            .map_err(|e| e.to_string())
    });
    instance::release(Role::Tray);
    ran
}

/// Keep the menu up to date, and do what's clicked.
fn follow(
    backend: &dyn Backend,
    clicked: &mpsc::Receiver<Click>,
    show: impl Fn(Menu),
    remember: bool,
) {
    let mut memory = match remember {
        true => Memory::load(),
        false => Memory::default(),
    };
    let mut shown = None;
    loop {
        let networks = backend.request(&Request::Networks).ok();
        let networks = networks.and_then(|r| r.networks);
        let menu = Menu::of(networks.as_ref());
        if shown.as_ref() != Some(&menu) {
            show(menu.clone());
            shown = Some(menu);
        }
        if let Some(networks) = &networks {
            for news in memory.news(networks) {
                notify(news);
            }
        }
        match clicked.recv_timeout(REFRESH) {
            Ok(Click::Open) => open_window(),
            Ok(Click::Switch { network, on }) => {
                let request = match on {
                    true => Request::Connect { network },
                    false => Request::Disconnect { network },
                };
                let failure = match backend.request(&request) {
                    Ok(response) if response.ok => None,
                    Ok(response) => Some(response.error.unwrap_or_default()),
                    Err(e) => Some(e.to_string()),
                };
                if let Some(failure) = failure {
                    notify(News {
                        title: "Weft".into(),
                        text: crate::format::sentence(&failure),
                    });
                }
                shown = None;
            }
            Ok(Click::Update) | Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        }
    }
}

pub fn open_window() {
    start(&[]);
}

/// Another process of this app.
pub fn start(args: &[&str]) {
    let Ok(program) = std::env::current_exe() else {
        return;
    };
    let mut command = Command::new(program);
    command.args(args).stdin(Stdio::null());
    imp::prepare(&mut command);
    if let Ok(mut child) = command.spawn() {
        std::thread::spawn(move || child.wait());
    }
}

fn notify(news: News) {
    // showing it, and waiting for a click on it, may block
    std::thread::spawn(move || {
        let mut notification = notify_rust::Notification::new();
        notification
            .appname("Weft")
            .summary(&news.title)
            .body(&news.text);
        imp::show(notification);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Demo;

    #[test]
    fn says_what_is_connected() {
        let demo = Demo::new(true);
        let menu = Menu::of(Some(&demo.networks()));
        assert_eq!(menu.summary, "Connected: Home");
        assert!(menu.connected);
        let items: Vec<_> = menu.networks.iter().map(|i| (&*i.text, i.on)).collect();
        assert_eq!(
            items,
            [
                ("Example Corp", false),
                ("Home", true),
                ("lab (can't connect)", true)
            ]
        );
        assert!(!Menu::of(None).connected);
    }
}

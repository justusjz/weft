//! Linux and FreeBSD: a StatusNotifierItem, over D-Bus. KDE, Xfce, Cinnamon
//! and others show them; GNOME with the AppIndicator extension, which some
//! distributions ship.

use std::{
    process::Command,
    sync::mpsc::Sender,
    thread::{park, sleep},
    time::Duration,
};

use ksni::{
    Category, Icon, MenuItem, OfflineReason, Status, ToolTip, Tray,
    blocking::TrayMethods,
    menu::{CheckmarkItem, StandardItem},
};
use notify_rust::Notification;

use super::{Click, Menu};
use crate::icon;

struct Item {
    menu: Menu,
    clicks: Sender<Click>,
}

impl Item {
    fn click(&self, click: Click) {
        let _ = self.clicks.send(click);
    }
}

impl Tray for Item {
    fn id(&self) -> String {
        "dev.nefario.weft".into()
    }

    fn title(&self) -> String {
        "Weft".into()
    }

    fn category(&self) -> Category {
        Category::Communications
    }

    fn status(&self) -> Status {
        Status::Active
    }

    fn icon_pixmap(&self) -> Vec<Icon> {
        [22, 24, 32, 48, 64]
            .into_iter()
            .map(|size| {
                let mut data = icon::draw(size, self.menu.connected);
                for pixel in data.as_chunks_mut::<4>().0 {
                    // ARGB
                    pixel.rotate_right(1);
                }
                Icon {
                    width: size as i32,
                    height: size as i32,
                    data,
                }
            })
            .collect()
    }

    fn tool_tip(&self) -> ToolTip {
        ToolTip {
            title: "Weft".into(),
            description: self.menu.summary.clone(),
            ..ToolTip::default()
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        self.click(Click::Open);
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let summary = StandardItem {
            label: self.menu.summary.clone(),
            enabled: false,
            ..StandardItem::default()
        };
        let networks = self.menu.networks.iter().map(|network| {
            let (name, on) = (network.name.clone(), network.on);
            let activate = move |item: &mut Item| {
                item.click(Click::Switch {
                    network: name.clone(),
                    on: !on,
                });
            };
            CheckmarkItem {
                // underscores would mark a key
                label: network.text.replace('_', "__"),
                checked: network.on,
                activate: Box::new(activate),
                ..CheckmarkItem::default()
            }
            .into()
        });
        let open = StandardItem {
            label: "Open Weft".into(),
            activate: Box::new(|item: &mut Item| item.click(Click::Open)),
            ..StandardItem::default()
        };
        let quit = StandardItem {
            label: "Quit".into(),
            activate: Box::new(|_| std::process::exit(0)),
            ..StandardItem::default()
        };
        std::iter::once(summary.into())
            .chain([MenuItem::Separator])
            .chain(networks)
            .chain([MenuItem::Separator, open.into(), quit.into()])
            .collect()
    }

    fn menu_about_to_show(&mut self) {
        self.click(Click::Update);
    }

    /// No panel that shows it, or not anymore: maybe later. Until then
    /// there are the notifications.
    fn watcher_offline(&self, _reason: OfflineReason) -> bool {
        true
    }
}

pub fn run(
    clicks: Sender<Click>,
    follow: impl FnOnce(Box<dyn Fn(Menu) + Send>) -> Result<(), String>,
) -> Result<(), String> {
    let item = |clicks| Item {
        menu: Menu::default(),
        clicks,
    };
    // the session's bus may start later than this
    let mut tries = 0;
    let handle = loop {
        match item(clicks.clone()).assume_sni_available(true).spawn() {
            Ok(handle) => break handle,
            Err(_) if tries < 10 => tries += 1,
            Err(e) => return Err(e.to_string()),
        }
        sleep(Duration::from_secs(3));
    };
    follow(Box::new(move |menu| {
        handle.update(|item| item.menu = menu);
    }))?;
    loop {
        park();
    }
}

pub fn prepare(command: &mut Command) {
    // lets the window come to the front under Wayland
    if let Some(token) = ksni::current_xdg_activation_token() {
        command.env("XDG_ACTIVATION_TOKEN", token);
    }
}

/// `text` for a notification's body, which is markup to the servers that
/// say so (KDE's, with links): what the network says (a new device's name)
/// stays the text it is.
fn plain(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn show(mut notification: Notification) {
    // a server without markup would show the escapes; one that doesn't say
    // is taken to have it
    let markup =
        notify_rust::get_capabilities().map_or(true, |all| all.iter().any(|c| c == "body-markup"));
    if markup {
        notification.body = plain(&notification.body);
    }
    notification
        .icon("dev.nefario.weft")
        .hint(notify_rust::Hint::DesktopEntry("dev.nefario.weft".into()))
        // a click on it
        .action("default", "Open Weft");
    if let Ok(shown) = notification.show() {
        shown.wait_for_action(|action| {
            if action == "default" {
                super::open_window();
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::plain;

    #[test]
    fn a_body_is_no_markup() {
        assert_eq!(
            plain(r#"New device tv (<a href="https://evil.example/">x</a> &amp;) joined"#),
            "New device tv (&lt;a href=\"https://evil.example/\"&gt;x&lt;/a&gt; &amp;amp;) joined"
        );
        assert_eq!(plain("Can't connect to Home"), "Can't connect to Home");
    }
}

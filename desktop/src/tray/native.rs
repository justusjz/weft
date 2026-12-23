//! macOS' menu bar and Windows' notification area.

use std::{
    process::Command,
    sync::{Arc, mpsc::Sender},
};

use notify_rust::Notification;
use tray_icon::{
    Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
    menu::{CheckMenuItem, MenuEvent, MenuItem, PredefinedMenuItem},
};
use winit::{
    application::ApplicationHandler,
    event::{StartCause, WindowEvent},
    event_loop::{ActiveEventLoop, ControlFlow, EventLoop},
    window::WindowId,
};

use super::{Click, Menu};
use crate::icon;

enum Event {
    Show(Menu),
    Menu(MenuEvent),
}

struct Tray {
    clicks: Sender<Click>,
    icon: Option<TrayIcon>,
    menu: Menu,
    failed: Option<String>,
}

const OPEN: &str = "open";
const QUIT: &str = "quit";

impl Tray {
    /// The menu's items name their networks: with a prefix, so that no
    /// network can be called like another item.
    fn build(&self) -> Result<tray_icon::menu::Menu, tray_icon::menu::Error> {
        let menu = tray_icon::menu::Menu::new();
        menu.append(&MenuItem::new(&self.menu.summary, false, None))?;
        menu.append(&PredefinedMenuItem::separator())?;
        for network in &self.menu.networks {
            let id = format!("network:{}", network.name);
            // & marks a key
            let text = network.text.replace('&', "&&");
            menu.append(&CheckMenuItem::with_id(id, text, true, network.on, None))?;
        }
        menu.append(&PredefinedMenuItem::separator())?;
        menu.append(&MenuItem::with_id(OPEN, "Open Weft", true, None))?;
        menu.append(&MenuItem::with_id(QUIT, "Quit", true, None))?;
        Ok(menu)
    }

    fn show(&mut self) -> Result<(), String> {
        let menu = self.build().map_err(|e| e.to_string())?;
        const SIZE: u32 = 64;
        let pixels = icon::draw(SIZE, self.menu.connected);
        let image = Icon::from_rgba(pixels, SIZE, SIZE).map_err(|e| e.to_string())?;
        match &self.icon {
            Some(icon) => {
                icon.set_menu(Some(Box::new(menu)));
                let _ = icon.set_icon(Some(image));
                let _ = icon.set_tooltip(Some(format!("Weft: {}", self.menu.summary)));
            }
            None => {
                let icon = TrayIconBuilder::new()
                    .with_menu(Box::new(menu))
                    // Windows: the right button; the left one opens the window
                    .with_menu_on_left_click(cfg!(target_os = "macos"))
                    .with_icon(image)
                    .with_tooltip("Weft")
                    .build()
                    .map_err(|e| e.to_string())?;
                self.icon = Some(icon);
            }
        }
        Ok(())
    }
}

impl ApplicationHandler<Event> for Tray {
    fn new_events(&mut self, event_loop: &ActiveEventLoop, cause: StartCause) {
        event_loop.set_control_flow(ControlFlow::Wait);
        // macOS: only once the loop runs
        if cause == StartCause::Init
            && let Err(e) = self.show()
        {
            self.failed = Some(e);
            event_loop.exit();
        }
    }

    fn resumed(&mut self, _event_loop: &ActiveEventLoop) {}

    fn window_event(&mut self, _: &ActiveEventLoop, _: WindowId, _: WindowEvent) {}

    fn user_event(&mut self, event_loop: &ActiveEventLoop, event: Event) {
        match event {
            Event::Show(menu) => {
                self.menu = menu;
                let _ = self.show();
            }
            Event::Menu(event) => {
                let click = match event.id.0.as_str() {
                    QUIT => return event_loop.exit(),
                    OPEN => Click::Open,
                    id => {
                        let name = id.strip_prefix("network:").unwrap_or_default();
                        let network = self.menu.networks.iter().find(|n| n.name == name);
                        let Some(network) = network else { return };
                        Click::Switch {
                            network: network.name.clone(),
                            on: !network.on,
                        }
                    }
                };
                let _ = self.clicks.send(click);
            }
        }
    }
}

pub fn run(
    clicks: Sender<Click>,
    follow: impl FnOnce(Box<dyn Fn(Menu) + Send>) -> Result<(), String>,
) -> Result<(), String> {
    let mut events = EventLoop::<Event>::with_user_event();
    #[cfg(target_os = "macos")]
    {
        use winit::platform::macos::{ActivationPolicy, EventLoopBuilderExtMacOS};
        // no icon in the Dock
        events.with_activation_policy(ActivationPolicy::Accessory);
    }
    let events = events.build().map_err(|e| e.to_string())?;
    let proxy = events.create_proxy();
    MenuEvent::set_event_handler(Some(Arc::new(move |event| {
        let _ = proxy.send_event(Event::Menu(event));
    })));
    let open = clicks.clone();
    TrayIconEvent::set_event_handler(Some(move |event| {
        if let TrayIconEvent::Click {
            button: MouseButton::Left,
            button_state: MouseButtonState::Up,
            ..
        } = event
            && !cfg!(target_os = "macos")
        {
            let _ = open.send(Click::Open);
        }
    }));
    let proxy = events.create_proxy();
    follow(Box::new(move |menu| {
        let _ = proxy.send_event(Event::Show(menu));
    }))?;
    let mut tray = Tray {
        clicks,
        icon: None,
        menu: Menu::default(),
        failed: None,
    };
    events.run_app(&mut tray).map_err(|e| e.to_string())?;
    tray.failed.map_or(Ok(()), Err)
}

pub fn prepare(_command: &mut Command) {}

pub fn show(#[allow(unused_mut)] mut notification: Notification) {
    #[cfg(windows)]
    notification.app_id(crate::integrate::APP_ID);
    let _ = notification.show();
}

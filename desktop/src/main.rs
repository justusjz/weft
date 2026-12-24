//! The desktop app: a window for this computer's networks, and an icon in
//! the panel. Both ask Weft's service (`weft::desktop`), and may only do
//! what it lets this user do.

// no console window
#![cfg_attr(windows, windows_subsystem = "windows")]

mod app;
#[cfg(test)]
mod app_tests;
mod backend;
mod dialogs;
mod elevate;
mod format;
mod icon;
mod instance;
#[cfg(windows)]
mod integrate;
mod news;
mod theme;
mod tray;
mod widgets;

use std::{process::ExitCode, sync::Arc};

use app::App;
use backend::{Backend, Demo, Service};
use eframe::egui::{IconData, ViewportBuilder};
use instance::{Claim, Role};

const USAGE: &str = "\
Usage: weft-desktop [--demo] [--tray | <invite>]

  <invite>  Join a network: weft://enroll?... or a join link
  --tray    Only the icon in the panel, and notifications
  --demo    Imitate Weft's service, with a few networks";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("weft-desktop: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let (mut demo, mut only_tray, mut invite) = (false, false, None);
    for arg in std::env::args_os().skip(1) {
        let arg = arg.into_string().map_err(|_| USAGE)?;
        match arg.as_str() {
            "--demo" => demo = true,
            "--tray" => only_tray = true,
            "--version" => {
                println!("weft-desktop {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            _ if arg.starts_with('-') || invite.is_some() => return Err(USAGE.into()),
            _ => invite = Some(arg),
        }
    }
    let backend: Arc<dyn Backend> = match demo {
        true => Arc::new(Demo::new(true)),
        false => Arc::new(Service),
    };
    #[cfg(windows)]
    if let Err(e) = integrate::set_up() {
        eprintln!("weft-desktop: {e}");
    }
    if only_tray {
        return tray::run(backend, !demo);
    }
    let message = invite.clone().unwrap_or_default();
    let listener = match instance::claim(Role::Window, &message) {
        Ok(Claim::Told) => return Ok(()),
        Ok(Claim::First(listener)) => Some(listener),
        Err(e) => {
            // a second window is better than none
            eprintln!("weft-desktop: {e}");
            None
        }
    };
    if !demo {
        // if there's none yet
        tray::start(&["--tray"]);
    }
    const ICON: u32 = 128;
    let window = ViewportBuilder::default()
        .with_title("Weft")
        // the name of the .desktop file
        .with_app_id("dev.nefario.weft")
        .with_inner_size([940.0, 720.0])
        .with_min_inner_size([640.0, 420.0])
        .with_icon(IconData {
            rgba: icon::draw(ICON, true),
            width: ICON,
            height: ICON,
        });
    let options = eframe::NativeOptions {
        viewport: window,
        ..eframe::NativeOptions::default()
    };
    let ran = eframe::run_native(
        "dev.nefario.weft",
        options,
        Box::new(move |cc| {
            let app = App::new(&cc.egui_ctx, backend, invite);
            if let Some(listener) = listener {
                let inbox = app.inbox();
                instance::listen(listener, move |invite| {
                    inbox.raise(Some(invite).filter(|i| !i.is_empty()));
                });
            }
            Ok(Box::new(app))
        }),
    );
    instance::release(Role::Window);
    ran.map_err(|e| e.to_string())
}

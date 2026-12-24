//! The window, driven through its accessibility tree, with the imitated
//! service. With `WEFT_SCREENSHOTS=<directory>` (and Vulkan, e.g. Mesa's
//! lavapipe), it's also drawn into files there.

use std::{sync::Arc, thread::sleep, time::Duration};

use eframe::egui::{Key, Theme, accesskit::Role};
use egui_kittest::{Harness, kittest::Queryable as _};
use weft::desktop::{RouteState, State};

use crate::{app::App, backend::Demo};

struct Window {
    harness: Harness<'static, App>,
    demo: Arc<Demo>,
}

impl Window {
    fn new(demo: Demo, invite: Option<&str>) -> Window {
        Window::themed(demo, invite, Theme::Light)
    }

    fn themed(demo: Demo, invite: Option<&str>, theme: Theme) -> Window {
        let demo = Arc::new(demo);
        let backend = demo.clone();
        let invite = invite.map(Into::into);
        let mut builder = Harness::builder()
            .with_size([1000.0, 760.0])
            .with_pixels_per_point(2.0)
            .with_theme(theme);
        if std::env::var_os("WEFT_SCREENSHOTS").is_some() {
            builder = builder.wgpu();
        }
        let harness = builder.build_eframe(move |cc| App::new(&cc.egui_ctx, backend, invite));
        let mut window = Window { harness, demo };
        window.wait("Networks");
        window
    }

    /// Until the text is there: answers come from other threads.
    fn wait(&mut self, label: &str) {
        for _ in 0..200 {
            self.harness.run_steps(2);
            if self.harness.query_all_by_label(label).next().is_some() {
                self.harness.run_steps(2);
                return;
            }
            sleep(Duration::from_millis(20));
        }
        panic!("{label:?} doesn't show up");
    }

    /// Until the service has it.
    fn until(&mut self, what: impl Fn(&Demo) -> bool) {
        for _ in 0..200 {
            self.harness.run_steps(2);
            if what(&self.demo) {
                return;
            }
            sleep(Duration::from_millis(20));
        }
        panic!("it doesn't happen");
    }

    fn click(&mut self, label: &str) {
        self.wait(label);
        let found = self.harness.query_all_by_label(label).last();
        found.expect("just seen").click();
        self.harness.run_steps(3);
    }

    fn button(&mut self, label: &str) {
        self.wait(label);
        let button = self
            .harness
            .query_all_by_role_and_label(Role::Button, label)
            .last()
            .unwrap_or_else(|| panic!("no button {label:?}"));
        // it may be further down the page
        button.scroll_to_me();
        self.harness.run_steps(20);
        self.harness
            .query_all_by_role_and_label(Role::Button, label)
            .last()
            .expect("just seen")
            .click();
        self.harness.run_steps(3);
    }

    fn type_into(&mut self, label: &str, text: &str) {
        self.wait(label);
        let field = self.harness.get_by_role_and_label(Role::TextInput, label);
        field.focus();
        field.type_text(text);
        self.harness.run_steps(3);
    }

    fn shot(&mut self, name: &str) {
        let Some(dir) = std::env::var_os("WEFT_SCREENSHOTS") else {
            return;
        };
        // animations, and fonts at their first use
        self.harness.run_steps(12);
        let image = self.harness.render().expect("no picture");
        let path = std::path::Path::new(&dir).join(format!("{name}.png"));
        image.save(path).expect("can't save it");
    }
}

fn state(demo: &Demo, name: &str) -> Option<State> {
    let networks = demo.networks();
    let network = networks.networks.iter().find(|n| n.name == name);
    network.map(|n| n.state)
}

#[test]
fn shows_and_switches_networks() {
    let mut window = Window::new(Demo::new(true), None);
    window.wait("Other devices");
    window.wait("living-room-tv");
    window.shot("main");
    window.click("Connect Home");
    window.until(|d| state(d, "home") == Some(State::Stopped));
    window.click("Connect Example Corp");
    window.until(|d| state(d, "example-corp") == Some(State::Connected));
    window.click("Show lab");
    window.wait("tun_name: the device lab0 exists already.");
    window.shot("failed");
    window.button("Show the log");
    window.wait("Log");
    window.shot("log");
    window.harness.key_press(Key::Escape);
    window.harness.run_steps(3);
    assert!(window.harness.query_by_label("Log").is_none());
}

#[test]
fn looks_right_in_the_dark() {
    let mut window = Window::themed(Demo::new(true), None, Theme::Dark);
    window.wait("living-room-tv");
    window.shot("main-dark");
}

#[test]
fn joins_a_network() {
    let invite = "weft://enroll?server=https://friends.example.net";
    let mut window = Window::new(Demo::new(true), Some(invite));
    window.wait("Join this network?");
    window.shot("join-confirm");
    window.button("Join");
    window.type_into("Code", "WRONG1");
    window.shot("join-code");
    window.button("Continue");
    window.wait("Wrong code.");
    window.type_into("Code", "acdefh");
    window.button("Continue");
    window.wait("Joined Friends");
    window.shot("joined");
    window.button("Use");
    window.until(|d| {
        let networks = d.networks();
        let friends = networks.networks.iter().find(|n| n.name == "friends");
        let enrollment = friends.and_then(|n| n.enrollment.as_ref());
        enrollment.is_some_and(|e| e.routes[0].state == RouteState::Accepted)
    });
    window.button("Connect");
    window.until(|d| state(d, "friends") == Some(State::Connected));
    window.wait("Friends");
}

#[test]
fn refuses_bad_invites() {
    let mut window = Window::new(Demo::new(true), None);
    window.wait("living-room-tv");
    window.button("Join a network");
    window.type_into("Invite", "https://example.org/");
    window.shot("join");
    window.button("Continue");
    let dialog = |w: &Window| {
        w.harness
            .query_by_label_contains("isn't a valid invite")
            .is_some()
    };
    window.harness.run_steps(3);
    assert!(dialog(&window));
}

/// Another start's invite, while the user signs in for this one's.
#[test]
fn another_invite_cancels_the_join() {
    let invite = "weft://enroll?server=https://friends.example.net";
    let mut window = Window::new(Demo::new(true), Some(invite));
    window.button("Join");
    window.wait("Code");
    assert!(window.demo.cancelled().is_empty());
    let other = "weft://enroll?server=https://others.example.net";
    window.harness.state().inbox().raise(Some(other.into()));
    window.until(|d| *d.cancelled() == ["1"]);
    window.wait("Join this network?");
    window.wait("https://others.example.net");
}

#[test]
fn rules_come_and_go() {
    let mut window = Window::new(Demo::new(true), None);
    window.wait("Other devices");
    window.button("Add a rule…");
    window.type_into("Port, or range (8000-8999)", "8080");
    window.click("Only from groups");
    window.type_into("Groups, separated by commas", "friends");
    window.shot("rule");
    window.button("Add");
    let rules = |d: &Demo| d.networks().networks[1].inbound.len();
    window.until(|d| rules(d) == 3);
    window.wait("TCP 8080");
    window.button("Remove");
    window.until(|d| rules(d) == 2);
}

#[test]
fn renames_and_deletes() {
    let mut window = Window::new(Demo::new(true), None);
    window.wait("Other devices");
    window.button("Options");
    window.shot("options");
    window.button("Rename…");
    window.type_into("Name, only on this computer", " sweet home");
    window.button("Rename");
    window.until(|d| d.networks().networks[1].label == "Home sweet home");
    window.button("Options");
    window.button("Delete…");
    window.shot("delete");
    window.button("Delete");
    window.until(|d| state(d, "home").is_none());
}

#[test]
fn asks_for_an_administrator() {
    let mut window = Window::new(Demo::new(false), None);
    window.wait("Unlock");
    window.shot("locked");
    window.button("Unlock");
    window.until(|d| d.networks().manage);
}

#[test]
fn signs_in_again() {
    let demo = Demo::new(true);
    let sign_in = |d: &Demo| {
        let networks = d.networks();
        let enrollment = networks.networks[1].enrollment.as_ref();
        enrollment.is_some_and(|e| e.sign_in)
    };
    if let Some(enrollment) = &mut demo.networks().networks[1].enrollment {
        enrollment.sign_in = true;
    }
    let mut window = Window::new(demo, None);
    window.wait("Sign in again");
    window.button("Sign in again");
    window.type_into("Code", "ACDEFH");
    window.shot("reauth");
    window.button("Continue");
    window.until(|d| !sign_in(d));
}

#[test]
fn welcomes() {
    let demo = Demo::new(true);
    demo.networks().networks.clear();
    let mut window = Window::new(demo, None);
    window.wait("Welcome to Weft");
    window.shot("welcome");
}

//! The window: the networks on the left, the chosen one on the right, and
//! dialogs for what takes more than a click. Requests to the service run on
//! threads of their own, because some take long; the state is asked for
//! again every two seconds.

use std::{
    collections::HashSet,
    io,
    sync::{
        Arc,
        mpsc::{Receiver, Sender, channel},
    },
    time::{Duration, Instant},
};

use eframe::egui::{
    self, Align, CentralPanel, Color32, Context, Frame, Label, Layout, Margin, Panel, RichText,
    ScrollArea, Sense, Stroke, Ui,
};
use weft::desktop::{
    Enrollment, Network, Networks, PeerState, PeerStatus, Request, Response, RouteState, State,
    Status,
};

use crate::{
    backend::Backend,
    dialogs::Dialog,
    elevate::{self, Task},
    format,
    theme::{Colors, colors, set_up, strong},
    widgets::{banner, card, copyable, dot, field, muted, primary, small, split, switch},
};

const REFRESH: Duration = Duration::from_secs(2);
const TOAST: Duration = Duration::from_secs(6);
/// How much further than the fingers on a touchpad the content moves on
/// Linux, as in GTK's apps.
#[cfg(target_os = "linux")]
const TOUCHPAD_SPEED: f32 = 2.5;

/// What an answer from the service is for.
pub enum Purpose {
    Networks,
    Status(String),
    /// Connecting or disconnecting it.
    Switch(String),
    /// Nothing to do but to say this, and to show failures.
    Say(&'static str),
    Refresh,
    /// Goes to the dialog that's open.
    Dialog,
}

enum Event {
    Answer(Purpose, io::Result<Box<Response>>),
    /// Another start of the app: come to the front, maybe with an invite.
    Raise(Option<String>),
    /// A program that ran as an administrator has ended.
    Elevated(io::Result<()>),
}

/// For other threads: what they send wakes the window.
#[derive(Clone)]
pub struct Inbox {
    events: Sender<Event>,
    ctx: Context,
}

impl Inbox {
    fn send(&self, event: Event) {
        let _ = self.events.send(event);
        self.ctx.request_repaint();
    }

    pub fn raise(&self, invite: Option<String>) {
        self.send(Event::Raise(invite));
    }
}

/// What buttons did, for after the frame: while it's drawn, the state is
/// borrowed.
pub enum Action {
    Ask(Purpose, Request),
    Open(Dialog),
    Close,
    Select(String),
    Elevate(Task),
}

pub struct App {
    backend: Arc<dyn Backend>,
    inbox: Inbox,
    events: Receiver<Event>,
    networks: Option<Networks>,
    /// Why the service doesn't answer.
    unreachable: Option<String>,
    selected: Option<String>,
    status: Option<(String, Box<Status>)>,
    dialog: Option<Dialog>,
    /// Networks whose switch waits for the service.
    switching: HashSet<String>,
    toast: Option<(String, bool, Instant)>,
    asked: Option<Instant>,
    asking: usize,
    /// An administrator's password may be asked for right now.
    elevating: bool,
}

impl App {
    pub fn new(ctx: &Context, backend: Arc<dyn Backend>, invite: Option<String>) -> App {
        set_up(ctx);
        let (sender, events) = channel();
        App {
            backend,
            inbox: Inbox {
                events: sender,
                ctx: ctx.clone(),
            },
            events,
            networks: None,
            unreachable: None,
            selected: None,
            status: None,
            dialog: invite.map(Dialog::join),
            switching: HashSet::new(),
            toast: None,
            asked: None,
            asking: 0,
            elevating: false,
        }
    }

    pub fn inbox(&self) -> Inbox {
        self.inbox.clone()
    }

    fn ask(&mut self, purpose: Purpose, request: Request) {
        if matches!(purpose, Purpose::Networks | Purpose::Status(_)) {
            self.asking += 1;
        }
        let backend = self.backend.clone();
        let inbox = self.inbox.clone();
        let started = std::thread::Builder::new()
            .name("request".into())
            .spawn(move || {
                let answer = backend.request(&request);
                inbox.send(Event::Answer(purpose, answer.map(Box::new)));
            });
        if let Err(e) = started {
            self.say(e.to_string(), true);
        }
    }

    fn say(&mut self, text: String, failed: bool) {
        self.toast = Some((text, failed, Instant::now()));
    }

    /// Ask for the state again, now.
    fn update(&mut self) {
        self.asked = Some(Instant::now());
        self.ask(Purpose::Networks, Request::Networks);
        let connected = self.networks.iter().flat_map(|n| &n.networks);
        let mut connected = connected.filter(|n| n.state == State::Connected);
        if let Some(network) = connected.find(|n| Some(&n.name) == self.selected.as_ref()) {
            let network = network.name.clone();
            self.ask(
                Purpose::Status(network.clone()),
                Request::Status { network },
            );
        }
    }

    fn events(&mut self, ctx: &Context) {
        while let Ok(event) = self.events.try_recv() {
            match event {
                Event::Answer(purpose, answer) => self.answered(purpose, answer.map(|r| *r)),
                Event::Raise(invite) => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                    if let Some(invite) = invite {
                        // a join it was in the middle of ends at the service too
                        let before = self.dialog.replace(Dialog::join(invite));
                        if let Some(request) = before.and_then(|d| d.abandoned()) {
                            self.ask(Purpose::Say(""), request);
                        }
                    }
                }
                Event::Elevated(result) => {
                    self.elevating = false;
                    if let Err(e) = result {
                        self.say(e.to_string(), true);
                    }
                    self.update();
                }
            }
        }
    }

    fn answered(&mut self, purpose: Purpose, answer: io::Result<Response>) {
        if matches!(purpose, Purpose::Networks | Purpose::Status(_)) {
            self.asking = self.asking.saturating_sub(1);
        }
        let failure = match &answer {
            Ok(response) if response.ok => None,
            Ok(response) => Some(format::sentence(
                response.error.as_deref().unwrap_or("it failed"),
            )),
            Err(e) => Some(format::sentence(&e.to_string())),
        };
        let response = answer.unwrap_or_default();
        match purpose {
            Purpose::Networks => match (failure, response.networks) {
                (None, Some(networks)) => {
                    self.unreachable = None;
                    self.show(networks);
                }
                (failure, _) => {
                    self.unreachable = Some(failure.unwrap_or_default());
                    self.networks = None;
                }
            },
            Purpose::Status(network) => {
                // a failure: it disconnects or connects
                self.status = response.status.map(|status| (network, status));
            }
            Purpose::Switch(network) => {
                self.switching.remove(&network);
                if let Some(failure) = failure {
                    self.say(failure, true);
                }
                self.update();
            }
            Purpose::Say(text) => {
                match failure {
                    Some(failure) => self.say(failure, true),
                    None if text.is_empty() => {}
                    None => self.say(text.into(), false),
                }
                self.update();
            }
            Purpose::Refresh => {
                match (failure, response.refreshed.as_deref()) {
                    (Some(failure), _) => {
                        self.say(format!("Can't check for updates: {failure}"), true);
                    }
                    (None, Some("updated")) => self.say("Got a new configuration.".into(), false),
                    (None, Some("too_soon")) => self.say(
                        "Checked less than a minute ago. Try again in a moment.".into(),
                        false,
                    ),
                    (None, _) => self.say("Nothing new.".into(), false),
                }
                self.update();
            }
            Purpose::Dialog => {
                let Some(dialog) = &mut self.dialog else {
                    return;
                };
                if let Some(action) = dialog.answered(failure, response) {
                    self.act(action);
                }
                self.update();
            }
        }
    }

    fn show(&mut self, networks: Networks) {
        let exists = |name: &String| networks.networks.iter().any(|n| n.name == *name);
        if !self.selected.as_ref().is_some_and(exists) {
            let connected = networks
                .networks
                .iter()
                .find(|n| n.state == State::Connected);
            let first = connected.or(networks.networks.first());
            self.selected = first.map(|n| n.name.clone());
            if connected.is_some() {
                // its peers, right away
                self.asked = None;
            }
        }
        self.networks = Some(networks);
    }

    fn act(&mut self, action: Action) {
        match action {
            Action::Ask(purpose, request) => {
                if let Purpose::Switch(network) = &purpose {
                    self.switching.insert(network.clone());
                }
                self.ask(purpose, request);
            }
            Action::Open(dialog) => {
                if let Some(request) = dialog.first_request() {
                    self.ask(Purpose::Dialog, request);
                }
                self.dialog = Some(dialog);
            }
            Action::Close => {
                if let Some(request) = self.dialog.take().and_then(|d| d.abandoned()) {
                    self.ask(Purpose::Say(""), request);
                }
            }
            Action::Select(network) => {
                self.dialog = None;
                self.selected = Some(network);
                self.status = None;
                self.update();
            }
            Action::Elevate(task) => {
                self.elevating = true;
                let inbox = self.inbox.clone();
                std::thread::spawn(move || inbox.send(Event::Elevated(elevate::run(&task))));
            }
        }
    }
}

/// On Wayland, egui gets how far the fingers moved, and moves the content just
/// as far, which is slow; the other systems speed it up themselves. A mouse
/// wheel comes in lines, not points, also with X11.
#[cfg(target_os = "linux")]
fn speed_up_touchpad(events: &mut [egui::Event]) {
    for event in events {
        if let egui::Event::MouseWheel {
            unit: egui::MouseWheelUnit::Point,
            delta,
            modifiers,
            ..
        } = event
            // that zooms
            && !modifiers.command
        {
            *delta *= TOUCHPAD_SPEED;
        }
    }
}

impl eframe::App for App {
    #[cfg(target_os = "linux")]
    fn raw_input_hook(&mut self, _ctx: &Context, input: &mut egui::RawInput) {
        speed_up_touchpad(&mut input.events);
    }

    fn logic(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        self.events(ctx);
        // no new questions while the service still thinks about the last ones
        if self.asking == 0 && self.asked.is_none_or(|asked| asked.elapsed() >= REFRESH) {
            self.update();
        }
        ctx.request_repaint_after(REFRESH);
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let mut actions = Vec::new();
        let c = colors(ui);
        if let Some(networks) = &self.networks {
            Panel::left("networks")
                .resizable(false)
                .exact_size(264.0)
                .frame(Frame::new().fill(c.back).inner_margin(12))
                .show(ui, |ui| self.list(ui, networks, &mut actions));
        }
        CentralPanel::default()
            .frame(Frame::new().fill(c.back).inner_margin(Margin {
                left: 8,
                right: 0,
                top: 0,
                bottom: 0,
            }))
            .show(ui, |ui| self.page(ui, &mut actions));
        if let Some(dialog) = &mut self.dialog {
            dialog.show(ui.ctx(), self.networks.as_ref(), &mut actions);
        }
        self.toast(ui.ctx(), &c);
        for action in actions {
            self.act(action);
        }
    }

    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] {
        visuals.panel_fill.to_normalized_gamma_f32()
    }
}

/// What a network's switch and its line in the list say.
fn state_of(network: &Network, c: &Colors) -> (&'static str, Color32) {
    if network.enrollment.as_ref().is_some_and(|e| e.removed) {
        return ("Removed from the network", c.danger);
    }
    match network.state {
        State::Stopped => ("Not connected", c.muted),
        State::Connecting => ("Connecting…", c.warning),
        State::Connected => ("Connected", c.good),
        State::Failed => ("Can't connect", c.danger),
    }
}

/// What the user should look at the network for.
fn attention(network: &Network) -> Option<&'static str> {
    let enrollment = network.enrollment.as_ref()?;
    match undecided(enrollment) {
        _ if enrollment.sign_in => Some("Sign in again"),
        0 => None,
        _ => Some("New offers"),
    }
}

pub fn undecided(enrollment: &Enrollment) -> usize {
    let new = |state: &RouteState| *state == RouteState::Undecided;
    enrollment.routes.iter().filter(|r| new(&r.state)).count()
        + enrollment.zones.iter().filter(|z| new(&z.state)).count()
        + enrollment.segments.iter().filter(|s| new(&s.state)).count()
}

impl App {
    fn list(&self, ui: &mut Ui, networks: &Networks, actions: &mut Vec<Action>) {
        let c = colors(ui);
        Panel::bottom("join")
            .resizable(false)
            .show_separator_line(false)
            .frame(Frame::new().fill(c.back))
            .show(ui, |ui| {
                ui.vertical_centered_justified(|ui| {
                    if primary(ui, "Join a network", true).clicked() {
                        actions.push(Action::Open(Dialog::join(String::new())));
                    }
                });
                ui.add_space(2.0);
                ui.with_layout(Layout::top_down(Align::Center), |ui| {
                    ui.menu_button(RichText::new("More").color(c.muted), |ui| {
                        if ui.button("Import a configuration…").clicked() {
                            actions.push(Action::Open(Dialog::import()));
                        }
                        if ui.button("Who may manage networks…").clicked() {
                            actions.push(Action::Open(Dialog::Permissions));
                        }
                        if ui.button("About Weft…").clicked() {
                            actions.push(Action::Open(Dialog::About));
                        }
                    });
                });
            });
        ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            ui.add_space(4.0);
            ui.label(RichText::new("Networks").font(strong(15.0)));
            ui.add_space(4.0);
            for network in &networks.networks {
                self.entry(ui, network, actions);
            }
            if networks.networks.is_empty() {
                small(ui, "None yet.");
            }
        });
    }

    fn entry(&self, ui: &mut Ui, network: &Network, actions: &mut Vec<Action>) {
        let c = colors(ui);
        let selected = self.selected.as_ref() == Some(&network.name);
        let id = ui.scope_id().with(("network", &network.name));
        // its background needs to know whether the mouse is over it: from
        // the last frame
        let hovered = ui.ctx().read_response(id).is_some_and(|r| r.hovered());
        let frame = Frame::new()
            .corner_radius(10)
            .inner_margin(Margin::symmetric(10, 8))
            .fill(match (selected, hovered) {
                (true, _) => c.card,
                (false, true) => c.card.gamma_multiply(0.5),
                (false, false) => Color32::TRANSPARENT,
            })
            .stroke(Stroke::new(
                1.0,
                if selected {
                    c.line
                } else {
                    Color32::TRANSPARENT
                },
            ));
        let response = frame
            .show(ui, |ui| {
                split(
                    ui,
                    |ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.spacing_mut().interact_size.y = 18.0;
                        let name = RichText::new(&network.label).font(strong(14.0));
                        ui.add(Label::new(name).truncate().selectable(false));
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 5.0;
                            let (text, color) = state_of(network, &c);
                            dot(ui, color);
                            let mut text = RichText::new(text).size(12.5).color(c.muted);
                            if let Some(attention) = attention(network) {
                                text = RichText::new(attention).size(12.5).color(c.warning);
                            }
                            ui.add(Label::new(text).truncate().selectable(false));
                        });
                    },
                    |ui| self.network_switch(ui, network, actions),
                );
            })
            .response;
        // behind the switch, which was there first: it only gets the clicks
        // beside it
        let mut area = response.rect;
        area.max.x -= 56.0;
        let response = ui
            .interact(area, id, Sense::click())
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        response.widget_info(|| {
            egui::WidgetInfo::selected(
                egui::Role::ListBoxOption,
                true,
                selected,
                format!("Show {}", network.label),
            )
        });
        if response.clicked() {
            actions.push(Action::Select(network.name.clone()));
        }
        ui.add_space(2.0);
    }

    fn network_switch(&self, ui: &mut Ui, network: &Network, actions: &mut Vec<Action>) {
        let waiting = self.switching.contains(&network.name);
        // failed: it's still tried again and again
        let on = (network.state != State::Stopped) != waiting;
        let label = format!("Connect {}", network.label);
        if switch(ui, on, !waiting, &label).clicked() {
            let name = network.name.clone();
            let request = match on {
                true => Request::Disconnect {
                    network: name.clone(),
                },
                false => Request::Connect {
                    network: name.clone(),
                },
            };
            actions.push(Action::Ask(Purpose::Switch(name), request));
        }
    }

    fn page(&self, ui: &mut Ui, actions: &mut Vec<Action>) {
        let Some(networks) = &self.networks else {
            self.no_service(ui, actions);
            return;
        };
        let selected = networks
            .networks
            .iter()
            .find(|n| Some(&n.name) == self.selected.as_ref());
        let Some(network) = selected else {
            welcome(ui, actions);
            return;
        };
        ScrollArea::vertical()
            .auto_shrink(false)
            .id_salt(&network.name)
            .show(ui, |ui| {
                Frame::new()
                    .inner_margin(Margin {
                        left: 8,
                        right: 20,
                        top: 14,
                        bottom: 20,
                    })
                    .show(ui, |ui| {
                        ui.set_max_width(ui.available_width().min(720.0));
                        self.network(ui, networks, network, actions);
                    });
            });
    }

    fn no_service(&self, ui: &mut Ui, actions: &mut Vec<Action>) {
        let Some(why) = &self.unreachable else {
            ui.centered_and_justified(|ui| ui.spinner());
            return;
        };
        in_the_middle(ui, |ui| {
            ui.label(RichText::new("Weft's service doesn't answer").font(strong(20.0)));
            muted(
                ui,
                "It connects this computer to its networks, and has to run for this app to work.",
            );
            small(ui, why.clone());
            ui.add_space(8.0);
            match elevate::can(&Task::StartService) {
                true => {
                    if primary(ui, "Start the service", !self.elevating).clicked() {
                        actions.push(Action::Elevate(Task::StartService));
                    }
                }
                false => copyable(ui, "sudo weft service run"),
            }
        });
    }

    fn network(
        &self,
        ui: &mut Ui,
        networks: &Networks,
        network: &Network,
        actions: &mut Vec<Action>,
    ) {
        let c = colors(ui);
        let name = &network.name;
        split(
            ui,
            |ui| {
                ui.add(Label::new(RichText::new(&network.label).font(strong(22.0))).truncate());
                let (text, color) = state_of(network, &c);
                ui.spacing_mut().interact_size.y = 18.0;
                ui.horizontal(|ui| {
                    dot(ui, color);
                    let text = match (&self.status, network.state) {
                        (Some((of, status)), State::Connected) if of == name => {
                            format!("{text} for {}", format::duration(status.uptime))
                        }
                        _ => text.to_owned(),
                    };
                    ui.label(RichText::new(text).color(c.muted));
                });
            },
            |ui| {
                ui.menu_button("Options", |ui| menu(ui, networks, network, actions));
            },
        );
        if network.state == State::Failed || network.error.is_some() {
            let why = network.error.as_deref().unwrap_or("it ended");
            let why = format::sentence(why);
            if banner(ui, c.danger, &why, Some("Show the log")) {
                actions.push(Action::Open(Dialog::log(name)));
            }
        }
        if !networks.manage {
            self.unlock(ui, networks, actions);
        }
        if let Some(enrollment) = &network.enrollment {
            if enrollment.removed {
                banner(
                    ui,
                    c.danger,
                    "The enrollment server removed this device from the network.",
                    None,
                );
            } else if enrollment.sign_in {
                let text = "The network wants you to sign in again. Until you do, this device \
                            gets no new certificate, and leaves the network when the current one \
                            expires.";
                if banner(ui, c.warning, text, Some("Sign in again")) {
                    actions.push(Action::Open(Dialog::reauth(name)));
                }
            }
            offers(ui, networks, network, enrollment, actions);
        }
        self.device(ui, network);
        if network.state == State::Connected {
            self.peers(ui, network);
        }
        firewall(ui, network, actions);
        if let Some(enrollment) = &network.enrollment
            && !enrollment.notices.is_empty()
        {
            card(ui, "Notices", |ui| {
                for notice in enrollment.notices.iter().rev() {
                    small(ui, format::time(notice.time));
                    ui.add(Label::new(&notice.text).wrap());
                    ui.add_space(4.0);
                }
            });
        }
    }

    fn unlock(&self, ui: &mut Ui, networks: &Networks, actions: &mut Vec<Action>) {
        let c = colors(ui);
        let text = "You can connect and disconnect networks. Joining, leaving and changing them \
                    needs an administrator.";
        let allow = Task::Allow(networks.user.clone());
        let can = networks.unlock || elevate::can(&allow);
        let button = (can && !self.elevating).then_some("Unlock");
        if banner(ui, c.accent, text, button) {
            actions.push(match networks.unlock {
                true => Action::Ask(Purpose::Say(""), Request::Unlock),
                false => Action::Elevate(allow),
            });
        }
    }

    fn device(&self, ui: &mut Ui, network: &Network) {
        card(ui, "This device", |ui| {
            if !network.device.is_empty() {
                field(ui, "Name", &network.device);
            }
            for (i, address) in network.addresses.iter().enumerate() {
                let address = address.split('/').next().unwrap_or(address);
                field(ui, if i == 0 { "Addresses" } else { "" }, address);
            }
            if !network.groups.is_empty() {
                field(ui, "Groups", &network.groups.join(", "));
            }
            if let Some(enrollment) = &network.enrollment {
                field(ui, "Server", &enrollment.server);
            }
            if let Some(expires) = network.expires {
                let text = match expires > format::now() {
                    true => format::time(expires),
                    false => format!("{} (expired)", format::time(expires)),
                };
                field(ui, "Certificate until", &text);
            }
            if network.enrollment.as_ref().is_some_and(|e| e.machine) {
                small(
                    ui,
                    "A machine: the server manages its firewall, routes and DNS zones.",
                );
            }
        });
    }

    fn peers(&self, ui: &mut Ui, network: &Network) {
        let Some((of, status)) = &self.status else {
            return;
        };
        if *of != network.name {
            return;
        }
        card(ui, "Other devices", |ui| {
            if status.peers.is_empty() {
                muted(
                    ui,
                    "No tunnels to other devices yet: they open with the first packet.",
                );
            }
            for (i, peer) in status.peers.iter().enumerate() {
                if i > 0 {
                    ui.separator();
                }
                peer_line(ui, peer, &status.peers);
            }
        });
    }

    fn toast(&mut self, ctx: &Context, c: &Colors) {
        let Some((text, failed, since)) = &self.toast else {
            return;
        };
        let left = TOAST.saturating_sub(since.elapsed());
        let mut close = left.is_zero();
        ctx.request_repaint_after(left);
        egui::Area::new(egui::Id::unique("toast"))
            .order(egui::Order::Foreground)
            .anchor(egui::Align2::CENTER_BOTTOM, [0.0, -20.0])
            .show(ctx, |ui| {
                let shown = Frame::popup(ui.style())
                    .inner_margin(Margin::symmetric(16, 10))
                    .stroke(Stroke::new(1.0, if *failed { c.danger } else { c.line }))
                    .show(ui, |ui| {
                        ui.set_max_width(460.0);
                        ui.add(Label::new(text).wrap());
                    });
                close |= shown.response.interact(Sense::click()).clicked();
            });
        if close {
            self.toast = None;
        }
    }
}

fn menu(ui: &mut Ui, networks: &Networks, network: &Network, actions: &mut Vec<Action>) {
    let name = network.name.clone();
    if network.enrollment.is_some() {
        if ui.button("Check for updates").clicked() {
            let request = Request::Refresh {
                network: name.clone(),
            };
            actions.push(Action::Ask(Purpose::Refresh, request));
        }
        if ui.button("Sign in again…").clicked() {
            actions.push(Action::Open(Dialog::reauth(&name)));
        }
    }
    if ui.button("Show the log…").clicked() {
        actions.push(Action::Open(Dialog::log(&name)));
    }
    let may = networks.manage || networks.unlock;
    ui.separator();
    if ui.add_enabled(may, egui::Button::new("Rename…")).clicked() {
        actions.push(Action::Open(Dialog::Rename {
            network: name.clone(),
            label: network.label.clone(),
        }));
    }
    let delete = egui::Button::new("Delete…");
    let delete = ui
        .add_enabled(may && network.removable, delete)
        .on_disabled_hover_text(match network.removable {
            true => "This needs an administrator.",
            false => "An administrator set this network up in /etc/weft.",
        });
    if delete.clicked() {
        actions.push(Action::Open(Dialog::Delete {
            network: name,
            label: network.label.clone(),
        }));
    }
}

/// `contents` in a narrow column, a third down the page.
fn in_the_middle(ui: &mut Ui, contents: impl FnOnce(&mut Ui)) {
    ui.add_space(ui.available_height() * 0.28);
    ui.vertical_centered(|ui| {
        ui.set_max_width(420.0);
        contents(ui);
    });
}

fn welcome(ui: &mut Ui, actions: &mut Vec<Action>) {
    in_the_middle(ui, |ui| {
        ui.label(RichText::new("Welcome to Weft").font(strong(22.0)));
        ui.add_space(4.0);
        muted(
            ui,
            "Join a network with the invite you got: paste it here, or open its link in the \
             browser.",
        );
        ui.add_space(10.0);
        if primary(ui, "Join a network", true).clicked() {
            actions.push(Action::Open(Dialog::join(String::new())));
        }
    });
}

/// One thing a network offers.
struct Offer<'a> {
    title: String,
    text: String,
    state: RouteState,
    /// What's special about it.
    warning: Option<&'static str>,
    /// Why it isn't used although it's accepted.
    reason: Option<&'a str>,
    /// In `Request::Decide`.
    name: String,
}

fn list_offers(enrollment: &Enrollment) -> Vec<Offer<'_>> {
    let routes = enrollment.routes.iter().map(|r| Offer {
        title: r.prefix.clone(),
        text: format!("Addresses, reached through {}", r.through()),
        state: r.state,
        warning: match (r.prefix.ends_with("/0"), r.public) {
            (true, _) => Some(
                "A default route: all of this computer's traffic goes through the network, \
                 instead of the Internet.",
            ),
            (false, true) => Some(
                "Public addresses: traffic to them goes through the network, instead of the \
                 Internet.",
            ),
            _ => None,
        },
        reason: r.reason.as_deref(),
        name: r.prefix.clone(),
    });
    let zones = enrollment.zones.iter().map(|z| Offer {
        title: format!(".{}", z.zone.trim_matches('.')),
        text: format!(
            "Names ending in this, looked up at {}",
            z.servers.join(", ")
        ),
        state: z.state,
        warning: z
            .public
            .then_some("Public names: this network says where they lead, instead of the Internet."),
        reason: z.reason.as_deref(),
        name: z.zone.clone(),
    });
    let segments = enrollment.segments.iter().map(|s| Offer {
        title: format!("{} ({})", s.segment, s.destination),
        text: "Multicast: apps here and on the segment's other devices can find each other. \
               Also lets it through the firewall, from those devices."
            .into(),
        state: s.state,
        warning: None,
        reason: s.reason.as_deref(),
        name: format!("{}={}", s.segment, s.destination),
    });
    routes.chain(zones).chain(segments).collect()
}

/// `new`: only those the user hasn't decided on.
pub fn offer_lines(
    ui: &mut Ui,
    network: &str,
    enrollment: &Enrollment,
    enabled: bool,
    actions: &mut Vec<Action>,
) {
    let c = colors(ui);
    let decide = |offers: Vec<String>, accept| {
        Action::Ask(
            Purpose::Say(""),
            Request::Decide {
                network: network.to_owned(),
                offers,
                accept,
            },
        )
    };
    for (i, offer) in list_offers(enrollment).into_iter().enumerate() {
        if i > 0 {
            ui.separator();
        }
        split(
            ui,
            |ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.add(Label::new(RichText::new(&offer.title).font(strong(14.0))).wrap());
                small(ui, &offer.text);
                if let Some(warning) = offer.warning {
                    let warning = RichText::new(warning).size(12.5).color(c.warning);
                    ui.add(Label::new(warning).wrap());
                }
                if let Some(reason) = offer.reason {
                    let reason = format!("Left out: {reason}");
                    let reason = RichText::new(reason).size(12.5).color(c.danger);
                    ui.add(Label::new(reason).wrap());
                }
            },
            |ui| match offer.state {
                RouteState::Undecided => {
                    ui.add_enabled_ui(enabled, |ui| {
                        let button = |text| egui::Button::new(text).min_size([56.0, 30.0].into());
                        if ui.add(button("Use")).clicked() {
                            actions.push(decide(vec![offer.name.clone()], true));
                        }
                        if ui.add(button("Don't use")).clicked() {
                            actions.push(decide(vec![offer.name.clone()], false));
                        }
                    });
                }
                state => {
                    let on = state == RouteState::Accepted;
                    let label = format!("Use {}", offer.title);
                    if switch(ui, on, enabled, &label).clicked() {
                        actions.push(decide(vec![offer.name.clone()], !on));
                    }
                }
            },
        );
    }
    let new: Vec<String> = list_offers(enrollment)
        .into_iter()
        .filter(|o| o.state == RouteState::Undecided)
        .map(|o| o.name)
        .collect();
    if new.len() > 1 {
        ui.add_space(4.0);
        if ui
            .add_enabled(enabled, egui::Button::new("Use all new"))
            .clicked()
        {
            actions.push(decide(new, true));
        }
    }
}

fn offers(
    ui: &mut Ui,
    networks: &Networks,
    network: &Network,
    enrollment: &Enrollment,
    actions: &mut Vec<Action>,
) {
    if list_offers(enrollment).is_empty() {
        return;
    }
    card(ui, "Routes, names and segments", |ui| {
        small(
            ui,
            "What the network offers. Weft only uses what you accept.",
        );
        ui.add_space(4.0);
        let may = networks.manage || networks.unlock;
        // a machine's server decides
        let may = may && !enrollment.machine;
        offer_lines(ui, &network.name, enrollment, may, actions);
    });
}

fn firewall(ui: &mut Ui, network: &Network, actions: &mut Vec<Action>) {
    let machine = network.enrollment.as_ref().is_some_and(|e| e.machine);
    card(ui, "Firewall", |ui| {
        small(
            ui,
            "What other devices in the network may reach on this one. Answers to what this \
             device started always get through.",
        );
        if machine {
            small(
                ui,
                "The enrollment server's rules for this device apply too.",
            );
        }
        ui.add_space(4.0);
        if network.inbound.is_empty() {
            muted(ui, "No rules: nothing gets in.");
        }
        for (index, rule) in network.inbound.iter().enumerate() {
            split(
                ui,
                |ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.label(RichText::new(format::service(rule)).font(strong(14.0)));
                    small(ui, format::who(rule));
                },
                |ui| {
                    let remove = ui.button("Remove");
                    if remove.clicked() {
                        actions.push(Action::Ask(
                            Purpose::Say(""),
                            Request::RemoveRule {
                                network: network.name.clone(),
                                index,
                                rule: rule.clone(),
                            },
                        ));
                    }
                },
            );
            ui.separator();
        }
        if ui.button("Add a rule…").clicked() {
            actions.push(Action::Open(Dialog::rule(&network.name)));
        }
    });
}

fn peer_line(ui: &mut Ui, peer: &PeerStatus, all: &[PeerStatus]) {
    let c = colors(ui);
    let color = match peer.state {
        PeerState::Up => c.good,
        PeerState::Connecting => c.warning,
        PeerState::Unreachable | PeerState::Down => c.muted,
    };
    split(
        ui,
        |ui| {
            ui.horizontal(|ui| {
                dot(ui, color);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    let name = peer.name.as_deref().unwrap_or(&peer.address);
                    ui.add(Label::new(RichText::new(name).font(strong(14.0))).truncate());
                    small(ui, format::path(peer, all));
                });
            });
        },
        |ui| {
            ui.with_layout(Layout::top_down(Align::Max), |ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                // the one that's easier to type
                let v4 = peer.addresses.iter().find(|a| a.contains('.'));
                copyable(ui, v4.unwrap_or(&peer.address));
                if let Some(traffic) = &peer.traffic {
                    small(
                        ui,
                        format!(
                            "{} in, {} out",
                            format::bytes(traffic.received_bytes),
                            format::bytes(traffic.sent_bytes)
                        ),
                    );
                }
            });
        },
    );
}

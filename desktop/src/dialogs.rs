//! What takes more than a click: joining a network, signing in again, a
//! firewall rule, deleting.

use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Context, Id, Key, Label, Layout, Margin, Modal, OpenUrl, RichText, ScrollArea,
    TextEdit, Ui,
};
use weft::{
    desktop::{Join, Networks, Request, Response},
    enrollment::{InviteInfo, read_invite},
};

use crate::{
    app::{Action, Purpose, offer_lines, undecided},
    theme::{colors, strong},
    widgets::{copyable, dangerous, muted, primary, small},
};

/// How often to ask whether a device that waits for approval got it.
const APPROVAL: Duration = Duration::from_secs(61);

pub enum Dialog {
    Join(JoinDialog),
    Reauth(ReauthDialog),
    Rename {
        network: String,
        label: String,
    },
    Delete {
        network: String,
        label: String,
    },
    Rule(RuleDialog),
    Log {
        network: String,
        text: Option<String>,
    },
    Import {
        label: String,
        text: String,
        error: Option<String>,
        busy: bool,
    },
    Permissions,
    About,
}

pub struct JoinDialog {
    invite: String,
    step: JoinStep,
    error: Option<String>,
}

enum JoinStep {
    Invite,
    /// Whose network is it, and is that right?
    Confirm(InviteInfo),
    /// Until the service answers.
    Asking,
    SignIn(CodeEntry, String),
    Waiting {
        join: String,
        /// When to ask next; `None`: just asked.
        next: Option<Instant>,
    },
    Joined(String),
}

/// A page to sign in at, and the code it shows.
#[derive(Default)]
struct CodeEntry {
    url: String,
    code: String,
    busy: bool,
}

pub struct ReauthDialog {
    network: String,
    /// `None` until the service has it.
    entry: Option<CodeEntry>,
    error: Option<String>,
}

pub struct RuleDialog {
    network: String,
    proto: &'static str,
    port: String,
    groups: Option<String>,
    error: Option<String>,
}

impl Dialog {
    /// With an invite: it was opened as a link, or pasted.
    pub fn join(invite: String) -> Dialog {
        let mut dialog = JoinDialog {
            invite,
            step: JoinStep::Invite,
            error: None,
        };
        if !dialog.invite.is_empty() {
            dialog.check();
        }
        Dialog::Join(dialog)
    }

    pub fn reauth(network: &str) -> Dialog {
        Dialog::Reauth(ReauthDialog {
            network: network.into(),
            entry: None,
            error: None,
        })
    }

    pub fn log(network: &str) -> Dialog {
        Dialog::Log {
            network: network.into(),
            text: None,
        }
    }

    pub fn rule(network: &str) -> Dialog {
        Dialog::Rule(RuleDialog {
            network: network.into(),
            proto: "tcp",
            port: String::new(),
            groups: None,
            error: None,
        })
    }

    pub fn import() -> Dialog {
        Dialog::Import {
            label: String::new(),
            text: String::new(),
            error: None,
            busy: false,
        }
    }

    /// What to ask the service when it opens.
    pub fn first_request(&self) -> Option<Request> {
        match self {
            Dialog::Reauth(d) => Some(Request::Reauth {
                network: d.network.clone(),
            }),
            Dialog::Log { network, .. } => Some(Request::Log {
                network: network.clone(),
            }),
            _ => None,
        }
    }

    /// What to tell the service when it's closed before its end.
    pub fn abandoned(self) -> Option<Request> {
        let Dialog::Join(dialog) = self else {
            return None;
        };
        match dialog.step {
            JoinStep::SignIn(_, join) | JoinStep::Waiting { join, .. } => {
                Some(Request::JoinCancel { join })
            }
            _ => None,
        }
    }

    /// The service answered this dialog's request.
    pub fn answered(&mut self, failure: Option<String>, response: Response) -> Option<Action> {
        match self {
            Dialog::Join(dialog) => {
                dialog.answered(failure, response);
                None
            }
            Dialog::Reauth(dialog) => {
                let entry = dialog.entry.as_mut();
                match (failure, response.url, entry) {
                    (Some(failure), _, entry) => {
                        dialog.error = Some(failure);
                        if let Some(entry) = entry {
                            entry.busy = false;
                        }
                    }
                    (None, Some(url), _) => {
                        dialog.entry = Some(CodeEntry {
                            url,
                            ..CodeEntry::default()
                        });
                    }
                    (None, None, _) => return Some(Action::Close),
                }
                None
            }
            Dialog::Rule(dialog) => match failure {
                Some(failure) => {
                    dialog.error = Some(failure);
                    None
                }
                None => Some(Action::Close),
            },
            Dialog::Log { text, .. } => {
                *text = Some(failure.or(response.log).unwrap_or_default());
                None
            }
            Dialog::Import { error, busy, .. } => {
                *busy = false;
                match failure {
                    Some(failure) => {
                        *error = Some(failure);
                        None
                    }
                    None => Some(Action::Close),
                }
            }
            Dialog::Rename { .. } | Dialog::Delete { .. } | Dialog::Permissions | Dialog::About => {
                None
            }
        }
    }

    pub fn show(&mut self, ctx: &Context, networks: Option<&Networks>, actions: &mut Vec<Action>) {
        let wide = matches!(self, Dialog::Log { .. });
        let width: f32 = if wide { 640.0 } else { 440.0 };
        let modal = Modal::new(Id::unique("dialog"))
            .frame(egui::Frame::window(&ctx.global_style()).inner_margin(22))
            .show(ctx, |ui| {
                ui.set_width(width.min(ui.ctx().content_rect().width() - 60.0));
                match self {
                    Dialog::Join(dialog) => dialog.show(ui, networks, actions),
                    Dialog::Reauth(dialog) => dialog.show(ui, actions),
                    Dialog::Rename { network, label } => rename(ui, network, label, actions),
                    Dialog::Delete { network, label } => delete(ui, network, label, actions),
                    Dialog::Rule(dialog) => dialog.show(ui, actions),
                    Dialog::Log { text, .. } => log(ui, text.as_deref(), actions),
                    Dialog::Import {
                        label,
                        text,
                        error,
                        busy,
                    } => import(ui, label, text, error, busy, actions),
                    Dialog::Permissions => permissions(ui, networks, actions),
                    Dialog::About => about(ui, networks, actions),
                }
            });
        // not by a click beside it: what was typed would be lost
        if ctx.input(|i| i.key_pressed(Key::Escape)) && modal.is_top_modal {
            actions.push(Action::Close);
        }
    }
}

fn title(ui: &mut Ui, text: &str) {
    ui.add(Label::new(RichText::new(text).font(strong(18.0))).wrap());
    ui.add_space(4.0);
}

fn error_line(ui: &mut Ui, error: Option<&String>) {
    if let Some(error) = error {
        let c = colors(ui);
        ui.add(Label::new(RichText::new(error).color(c.danger)).wrap());
    }
}

/// The buttons at the end, from the right.
fn buttons(ui: &mut Ui, contents: impl FnOnce(&mut Ui)) {
    ui.add_space(10.0);
    ui.allocate_ui_with_layout(
        [ui.available_width(), 32.0].into(),
        Layout::right_to_left(Align::Center),
        contents,
    );
}

fn close(ui: &mut Ui, text: &str, actions: &mut Vec<Action>) {
    if ui.button(text).clicked() {
        actions.push(Action::Close);
    }
}

fn enter(ui: &Ui) -> bool {
    ui.input(|i| i.key_pressed(Key::Enter))
}

/// The field to type into when it opens.
fn first_field(ui: &mut Ui, field: TextEdit<'_>, label: &str) {
    let label = ui.label(label).id;
    let output = ui.add(
        field
            .desired_width(f32::INFINITY)
            .margin(Margin::symmetric(10, 8)),
    );
    let output = output.labelled_by(label);
    if ui.memory(|m| m.focused().is_none()) {
        output.request_focus();
    }
}

impl CodeEntry {
    /// Whether to go on with the code.
    fn show(&mut self, ui: &mut Ui) -> bool {
        muted(
            ui,
            "Sign in in a browser, on this device or any other. Then enter the code the page \
             shows here.",
        );
        ui.horizontal(|ui| {
            if ui.button("Open the sign-in page").clicked() {
                ui.ctx().open_url(OpenUrl::new_tab(&self.url));
            }
            if ui.button("Copy the link").clicked() {
                ui.ctx().copy_text(self.url.clone());
            }
        });
        ui.add_space(4.0);
        let field = TextEdit::singleline(&mut self.code)
            .font(strong(20.0))
            .char_limit(12);
        first_field(ui, field, "Code");
        !self.busy && !self.code.trim().is_empty() && enter(ui)
    }
}

impl JoinDialog {
    fn check(&mut self) {
        match read_invite(self.invite.trim()) {
            Ok(info) => {
                self.step = JoinStep::Confirm(info);
                self.error = None;
            }
            Err(e) => self.error = Some(format!("This isn't a valid invite: {e}")),
        }
    }

    fn answered(&mut self, failure: Option<String>, response: Response) {
        if let Some(failure) = failure {
            match &mut self.step {
                JoinStep::SignIn(entry, _) if response.again => {
                    entry.busy = false;
                    entry.code.clear();
                    self.error = Some(failure);
                }
                // the network may be gone for a moment: ask again later
                JoinStep::Waiting { next, .. } if response.again => {
                    *next = Some(Instant::now() + APPROVAL);
                    self.error = Some(failure);
                }
                step => {
                    *step = JoinStep::Invite;
                    self.error = Some(format!("Joining failed: {failure}"));
                }
            }
            return;
        }
        self.error = None;
        self.step = match response.join {
            Some(Join::SignIn { join, url }) => JoinStep::SignIn(
                CodeEntry {
                    url,
                    ..CodeEntry::default()
                },
                join,
            ),
            Some(Join::Waiting { join }) => JoinStep::Waiting {
                join,
                next: Some(Instant::now() + APPROVAL),
            },
            Some(Join::Done { network }) => JoinStep::Joined(network),
            None => JoinStep::Invite,
        };
    }

    fn show(&mut self, ui: &mut Ui, networks: Option<&Networks>, actions: &mut Vec<Action>) {
        let error = self.error.clone();
        match &mut self.step {
            JoinStep::Invite => {
                title(ui, "Join a network");
                let field = TextEdit::singleline(&mut self.invite)
                    .hint_text("weft://enroll?… or a join link");
                first_field(ui, field, "Invite");
                error_line(ui, error.as_ref());
                let filled = !self.invite.trim().is_empty();
                let mut go = filled && enter(ui);
                buttons(ui, |ui| {
                    go |= primary(ui, "Continue", filled).clicked();
                    close(ui, "Cancel", actions);
                });
                if go {
                    self.check();
                }
            }
            JoinStep::Confirm(info) => {
                title(ui, "Join this network?");
                small(ui, "Server");
                copyable(ui, &info.server);
                small(ui, "Fingerprint of its certificate authority");
                match &info.ca {
                    Some(ca) => copyable(ui, ca),
                    None => {
                        ui.label("Not given in the invite: trusted as the server says");
                    }
                }
                ui.add_space(4.0);
                muted(
                    ui,
                    "Only join networks you were invited to by someone you trust, with an invite \
                     you got from them directly.",
                );
                if info.machine {
                    let c = colors(ui);
                    ui.add_space(4.0);
                    let text = "This invite is for a machine that is managed remotely. Whoever \
                                controls the server can then open any of this computer's ports \
                                to the network's other devices, send its traffic through the \
                                network, and answer its DNS lookups of any name.";
                    ui.add(Label::new(RichText::new(text).color(c.warning)).wrap());
                }
                let machine = info.machine;
                let mut join = false;
                buttons(ui, |ui| {
                    let text = if machine { "Join as a machine" } else { "Join" };
                    join = primary(ui, text, true).clicked();
                    close(ui, "Cancel", actions);
                });
                if join {
                    self.step = JoinStep::Asking;
                    actions.push(Action::Ask(
                        Purpose::Dialog,
                        Request::Join {
                            invite: self.invite.trim().to_owned(),
                            machine,
                        },
                    ));
                }
            }
            JoinStep::Asking => {
                title(ui, "Joining…");
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Asking the server");
                });
                buttons(ui, |ui| close(ui, "Cancel", actions));
            }
            JoinStep::SignIn(entry, join) => {
                title(ui, "Sign in to join");
                let mut go = entry.show(ui);
                error_line(ui, error.as_ref());
                buttons(ui, |ui| {
                    let ready = !entry.busy && !entry.code.trim().is_empty();
                    go |= primary(ui, "Continue", ready).clicked();
                    close(ui, "Cancel", actions);
                    if entry.busy {
                        ui.spinner();
                    }
                });
                if go {
                    entry.busy = true;
                    actions.push(Action::Ask(
                        Purpose::Dialog,
                        Request::JoinCode {
                            join: join.clone(),
                            code: Some(entry.code.trim().to_owned()),
                        },
                    ));
                }
            }
            JoinStep::Waiting { join, next } => {
                title(ui, "Waiting for approval");
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Someone has to let this device in. Checked every minute.");
                });
                error_line(ui, error.as_ref());
                buttons(ui, |ui| close(ui, "Cancel", actions));
                if let Some(at) = *next {
                    let left = at.saturating_duration_since(Instant::now());
                    ui.ctx().request_repaint_after(left);
                    if left.is_zero() {
                        *next = None;
                        actions.push(Action::Ask(
                            Purpose::Dialog,
                            Request::JoinCode {
                                join: join.clone(),
                                code: None,
                            },
                        ));
                    }
                }
            }
            JoinStep::Joined(name) => {
                let network = networks
                    .iter()
                    .flat_map(|n| &n.networks)
                    .find(|n| n.name == *name);
                let label = network.map_or(name.as_str(), |n| &n.label);
                title(ui, &format!("Joined {label}"));
                if let Some(enrollment) = network.and_then(|n| n.enrollment.as_ref())
                    && !enrollment.machine
                    && (undecided(enrollment) > 0 || !enrollment.routes.is_empty())
                {
                    muted(ui, "The network also offers this. Use it?");
                    ScrollArea::vertical().max_height(280.0).show(ui, |ui| {
                        offer_lines(ui, name, enrollment, true, actions);
                    });
                }
                buttons(ui, |ui| {
                    if primary(ui, "Connect", true).clicked() {
                        actions.push(Action::Close);
                        actions.push(Action::Select(name.clone()));
                        let network = name.clone();
                        actions.push(Action::Ask(
                            Purpose::Switch(network.clone()),
                            Request::Connect { network },
                        ));
                    }
                    if ui.button("Not now").clicked() {
                        actions.push(Action::Close);
                        actions.push(Action::Select(name.clone()));
                    }
                });
            }
        }
    }
}

impl ReauthDialog {
    fn show(&mut self, ui: &mut Ui, actions: &mut Vec<Action>) {
        title(ui, "Sign in again");
        let mut go = false;
        match &mut self.entry {
            None if self.error.is_none() => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Asking the server");
                });
            }
            None => {}
            Some(entry) => go = entry.show(ui),
        }
        error_line(ui, self.error.as_ref());
        buttons(ui, |ui| {
            if let Some(entry) = &self.entry {
                let ready = !entry.busy && !entry.code.trim().is_empty();
                go |= primary(ui, "Continue", ready).clicked();
            }
            close(ui, "Cancel", actions);
        });
        if go && let Some(entry) = &mut self.entry {
            entry.busy = true;
            self.error = None;
            actions.push(Action::Ask(
                Purpose::Dialog,
                Request::ReauthCode {
                    network: self.network.clone(),
                    code: entry.code.trim().to_owned(),
                },
            ));
        }
    }
}

fn rename(ui: &mut Ui, network: &str, label: &mut String, actions: &mut Vec<Action>) {
    title(ui, "Rename the network");
    let field = TextEdit::singleline(label).char_limit(64);
    first_field(ui, field, "Name, only on this computer");
    let mut go = enter(ui);
    buttons(ui, |ui| {
        go |= primary(ui, "Rename", true).clicked();
        close(ui, "Cancel", actions);
    });
    if go {
        actions.push(Action::Close);
        actions.push(Action::Ask(
            Purpose::Say(""),
            Request::Rename {
                network: network.to_owned(),
                label: label.trim().to_owned(),
            },
        ));
    }
}

fn delete(ui: &mut Ui, network: &str, label: &str, actions: &mut Vec<Action>) {
    title(ui, &format!("Delete {label}?"));
    muted(
        ui,
        "This computer leaves the network, and its key is deleted. To come back, it needs a new \
         invite.",
    );
    buttons(ui, |ui| {
        if dangerous(ui, "Delete").clicked() {
            actions.push(Action::Close);
            actions.push(Action::Ask(
                Purpose::Say("Deleted."),
                Request::Delete {
                    network: network.to_owned(),
                },
            ));
        }
        close(ui, "Cancel", actions);
    });
}

impl RuleDialog {
    fn show(&mut self, ui: &mut Ui, actions: &mut Vec<Action>) {
        title(ui, "Let something in");
        ui.horizontal(|ui| {
            for (proto, name) in [
                ("tcp", "TCP"),
                ("udp", "UDP"),
                ("icmp", "Ping"),
                ("any", "Everything"),
            ] {
                ui.radio_value(&mut self.proto, proto, name);
            }
        });
        let ports = matches!(self.proto, "tcp" | "udp");
        if ports {
            let field = TextEdit::singleline(&mut self.port).hint_text("Every port");
            first_field(ui, field, "Port, or range (8000-8999)");
            small(ui, "To receive files with LocalSend: TCP 53317.");
        }
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if ui.radio(self.groups.is_none(), "From everyone").clicked() {
                self.groups = None;
            }
            let only = ui.radio(self.groups.is_some(), "Only from groups");
            if only.clicked() && self.groups.is_none() {
                self.groups = Some(String::new());
            }
        });
        if let Some(groups) = &mut self.groups {
            let field = TextEdit::singleline(groups).desired_width(f32::INFINITY);
            let label = ui.label("Groups, separated by commas").id;
            ui.add(field.margin(Margin::symmetric(10, 8)))
                .labelled_by(label);
        }
        error_line(ui, self.error.as_ref());
        let mut go = enter(ui);
        buttons(ui, |ui| {
            go |= primary(ui, "Add", true).clicked();
            close(ui, "Cancel", actions);
        });
        if go {
            let port = self.port.trim();
            self.error = None;
            actions.push(Action::Ask(
                Purpose::Dialog,
                Request::AddRule {
                    network: self.network.clone(),
                    proto: self.proto.into(),
                    port: (ports && !port.is_empty()).then(|| port.to_owned()),
                    groups: self.groups.clone(),
                },
            ));
        }
    }
}

fn log(ui: &mut Ui, text: Option<&str>, actions: &mut Vec<Action>) {
    title(ui, "Log");
    match text {
        None => {
            ui.spinner();
        }
        Some("") => {
            muted(ui, "Nothing yet.");
        }
        Some(text) => {
            ScrollArea::both()
                .max_height(ui.ctx().content_rect().height() - 220.0)
                .auto_shrink([false, true])
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    let text = RichText::new(text).monospace().size(12.0);
                    ui.add(Label::new(text).extend());
                });
        }
    }
    buttons(ui, |ui| {
        close(ui, "Close", actions);
        if let Some(text) = text
            && ui.button("Copy").clicked()
        {
            ui.ctx().copy_text(text.to_owned());
        }
    });
}

fn import(
    ui: &mut Ui,
    label: &mut String,
    text: &mut String,
    error: &mut Option<String>,
    busy: &mut bool,
    actions: &mut Vec<Action>,
) {
    title(ui, "Import a configuration");
    muted(
        ui,
        "A Weft configuration made elsewhere, with its certificate, key and CA inline. This needs \
         an administrator.",
    );
    if ui.button("Choose a file…").clicked() {
        let dialog = rfd::FileDialog::new().add_filter("Weft configuration", &["toml"]);
        if let Some(path) = dialog.pick_file() {
            match std::fs::read_to_string(&path) {
                Ok(read) => {
                    *text = read;
                    *error = None;
                    if label.is_empty() {
                        let stem = path.file_stem().unwrap_or_default();
                        *label = stem.to_string_lossy().into_owned();
                    }
                }
                Err(e) => *error = Some(e.to_string()),
            }
        }
    }
    if !text.is_empty() {
        let field = TextEdit::singleline(label).char_limit(64);
        first_field(ui, field, "Name");
    }
    error_line(ui, error.as_ref());
    buttons(ui, |ui| {
        let ready = !*busy && !text.is_empty() && !label.trim().is_empty();
        if primary(ui, "Import", ready).clicked() {
            *busy = true;
            *error = None;
            actions.push(Action::Ask(
                Purpose::Dialog,
                Request::Import {
                    label: label.trim().to_owned(),
                    text: text.clone(),
                },
            ));
        }
        close(ui, "Cancel", actions);
    });
}

fn permissions(ui: &mut Ui, networks: Option<&Networks>, actions: &mut Vec<Action>) {
    title(ui, "Who may do what");
    ui.label(
        "Whoever sits at this computer may see its networks, and connect and disconnect them.",
    );
    ui.label(match networks.is_some_and(|n| n.unlock) {
        true => {
            "Joining and leaving networks, their routes, names and firewall rules need an \
             administrator's password, or a user who was allowed to manage them."
        }
        false => {
            "Joining and leaving networks, their routes, names and firewall rules need a user who \
             was allowed to manage them."
        }
    });
    let manage = networks.is_some_and(|n| n.manage);
    muted(
        ui,
        match manage {
            true => "Right now, you may.",
            false => "Right now, you may not.",
        },
    );
    ui.add_space(6.0);
    small(ui, "To let a user manage networks without a password:");
    let user = networks.map_or("", |n| &n.user);
    let sudo = if cfg!(windows) { "" } else { "sudo " };
    let command = |what| format!("{sudo}weft service {what} {user}");
    copyable(ui, &command("allow"));
    small(ui, "And to take that back:");
    copyable(ui, &command("deny"));
    buttons(ui, |ui| close(ui, "Close", actions));
}

fn about(ui: &mut Ui, networks: Option<&Networks>, actions: &mut Vec<Action>) {
    title(ui, "Weft");
    let app = env!("CARGO_PKG_VERSION");
    match networks.map(|n| n.version.as_str()) {
        Some(service) if service != app => {
            ui.label(format!("App {app}, service {service}"));
            muted(
                ui,
                "They differ: restart the service, or the computer, after an update.",
            );
        }
        _ => {
            ui.label(format!("Version {app}"));
        }
    }
    ui.hyperlink_to(
        "github.com/justusjz/weft",
        "https://github.com/justusjz/weft",
    );
    buttons(ui, |ui| close(ui, "Close", actions));
}

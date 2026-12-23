//! The few widgets egui doesn't have.

use eframe::egui::{
    self, Align, Button, Color32, Frame, Label, Layout, Response, RichText, Role, Sense, Stroke,
    Ui, WidgetInfo, vec2,
};

use crate::theme::{colors, strong};

/// A switch. `label` is for screen readers.
pub fn switch(ui: &mut Ui, on: bool, enabled: bool, label: &str) -> Response {
    let c = colors(ui);
    let sense = match enabled {
        true => Sense::click(),
        false => Sense::hover(),
    };
    let (rect, response) = ui.allocate_exact_size(vec2(40.0, 22.0), sense);
    response.widget_info(|| WidgetInfo::selected(Role::Switch, enabled, on, label));
    let on = ui.ctx().animate_bool_responsive(response.id, on);
    let mut track = c.muted.gamma_multiply(0.55).lerp_to_gamma(c.accent, on);
    if !enabled {
        track = track.gamma_multiply(0.5);
    }
    let radius = rect.height() / 2.0;
    ui.painter().rect_filled(rect, radius, track);
    if response.has_focus() {
        let around = rect.expand(2.0);
        ui.painter().rect_stroke(
            around,
            radius + 2.0,
            Stroke::new(2.0, c.accent),
            egui::StrokeKind::Outside,
        );
    }
    let x = egui::lerp(rect.left() + radius..=rect.right() - radius, on);
    let center = egui::pos2(x, rect.center().y);
    ui.painter()
        .circle_filled(center, radius - 3.0, Color32::WHITE);
    match enabled {
        true => response.on_hover_cursor(egui::CursorIcon::PointingHand),
        false => response,
    }
}

/// The button that goes on.
pub fn primary(ui: &mut Ui, text: &str, enabled: bool) -> Response {
    let c = colors(ui);
    let text = RichText::new(text).color(c.on_accent);
    let button = Button::new(text).fill(c.accent).stroke(Stroke::NONE);
    ui.add_enabled(enabled, button)
}

/// One that destroys something.
pub fn dangerous(ui: &mut Ui, text: &str) -> Response {
    let c = colors(ui);
    let button = Button::new(RichText::new(text).color(c.card))
        .fill(c.danger)
        .stroke(Stroke::NONE);
    ui.add(button)
}

/// A part of the page.
pub fn card<R>(ui: &mut Ui, title: &str, contents: impl FnOnce(&mut Ui) -> R) -> R {
    let c = colors(ui);
    ui.add_space(6.0);
    Frame::new()
        .fill(c.card)
        .stroke(Stroke::new(1.0, c.line))
        .corner_radius(10)
        .inner_margin(egui::Margin::symmetric(16, 14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            if !title.is_empty() {
                ui.label(RichText::new(title).font(strong(15.0)));
                ui.add_space(2.0);
            }
            contents(ui)
        })
        .inner
}

/// Something the user should know or do, with a button for it.
pub fn banner(ui: &mut Ui, color: Color32, text: &str, button: Option<&str>) -> bool {
    ui.add_space(6.0);
    Frame::new()
        .fill(color.gamma_multiply(0.12))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.45)))
        .corner_radius(10)
        .inner_margin(egui::Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            split(
                ui,
                |ui| {
                    ui.add(Label::new(text).wrap());
                },
                |ui| button.is_some_and(|b| ui.button(b).clicked()),
            )
        })
        .inner
}

/// `left` with the space that `right`, at the other end, leaves it.
pub fn split<R>(ui: &mut Ui, left: impl FnOnce(&mut Ui), right: impl FnOnce(&mut Ui) -> R) -> R {
    ui.horizontal(|ui| {
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let result = right(ui);
            ui.with_layout(Layout::top_down(Align::Min), left);
            result
        })
        .inner
    })
    .inner
}

pub fn muted(ui: &mut Ui, text: impl Into<String>) -> Response {
    let c = colors(ui);
    ui.add(Label::new(RichText::new(text).color(c.muted)).wrap())
}

pub fn small(ui: &mut Ui, text: impl Into<String>) -> Response {
    let c = colors(ui);
    ui.add(Label::new(RichText::new(text).size(12.5).color(c.muted)).wrap())
}

/// What a value is, and the value, which a click copies.
pub fn field(ui: &mut Ui, name: &str, value: &str) {
    ui.spacing_mut().interact_size.y = 20.0;
    ui.horizontal_top(|ui| {
        let c = colors(ui);
        let start = ui.cursor().left();
        ui.label(RichText::new(name).color(c.muted));
        ui.add_space(start + 126.0 - ui.cursor().left());
        copyable(ui, value);
    });
}

pub fn copyable(ui: &mut Ui, value: &str) {
    let label = Label::new(value).wrap().sense(Sense::click());
    let response = ui
        .add(label)
        .on_hover_text("Click to copy")
        .on_hover_cursor(egui::CursorIcon::Copy);
    if response.clicked() {
        ui.ctx().copy_text(value.to_owned());
    }
}

/// The state's dot.
pub fn dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(10.0, 18.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.0, color);
}

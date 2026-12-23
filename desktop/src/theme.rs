//! The look: the colors of the enrollment server's pages, light or dark
//! as the system is, and the Inter typeface.

use std::sync::Arc;

use eframe::egui::{
    Color32, Context, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Shadow, Stroke,
    TextStyle, Theme, Ui, Visuals, vec2,
};

/// What `Visuals` has no names for.
#[derive(Clone, Copy)]
pub struct Colors {
    pub text: Color32,
    pub muted: Color32,
    /// Behind the list of networks and the cards.
    pub back: Color32,
    pub card: Color32,
    pub line: Color32,
    pub accent: Color32,
    /// Text on the accent color.
    pub on_accent: Color32,
    pub good: Color32,
    pub warning: Color32,
    pub danger: Color32,
}

const LIGHT: Colors = Colors {
    text: Color32::from_rgb(0x1d, 0x21, 0x25),
    muted: Color32::from_rgb(0x5a, 0x66, 0x71),
    back: Color32::from_rgb(0xf2, 0xf4, 0xf7),
    card: Color32::from_rgb(0xff, 0xff, 0xff),
    line: Color32::from_rgb(0xd9, 0xde, 0xe3),
    accent: Color32::from_rgb(0x25, 0x63, 0xeb),
    on_accent: Color32::WHITE,
    good: Color32::from_rgb(0x15, 0x80, 0x3d),
    warning: Color32::from_rgb(0x9a, 0x5b, 0x00),
    danger: Color32::from_rgb(0xb4, 0x23, 0x18),
};

const DARK: Colors = Colors {
    text: Color32::from_rgb(0xe6, 0xe9, 0xec),
    muted: Color32::from_rgb(0x9a, 0xa5, 0xb1),
    back: Color32::from_rgb(0x15, 0x18, 0x1b),
    card: Color32::from_rgb(0x1e, 0x22, 0x26),
    line: Color32::from_rgb(0x33, 0x3a, 0x41),
    accent: Color32::from_rgb(0x6e, 0xa0, 0xff),
    on_accent: Color32::from_rgb(0x10, 0x14, 0x1c),
    good: Color32::from_rgb(0x4a, 0xc8, 0x78),
    warning: Color32::from_rgb(0xf0, 0xb4, 0x4c),
    danger: Color32::from_rgb(0xff, 0x7a, 0x6e),
};

pub fn colors(ui: &Ui) -> Colors {
    match ui.visuals().dark_mode {
        true => DARK,
        false => LIGHT,
    }
}

/// The heavier of the two weights: headings, buttons, names.
pub fn strong(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("strong".into()))
}

pub fn set_up(ctx: &Context) {
    let mut fonts = FontDefinitions::default();
    let regular = include_bytes!("../assets/fonts/Inter-Regular.otf");
    let semibold = include_bytes!("../assets/fonts/Inter-SemiBold.otf");
    let mut add = |name: &str, data: &'static [u8]| {
        let data = Arc::new(FontData::from_static(data));
        fonts.font_data.insert(name.to_owned(), data);
    };
    add("Inter", regular);
    add("Inter SemiBold", semibold);
    // the others stay behind them, for symbols
    let proportional = fonts
        .families
        .get_mut(&FontFamily::Proportional)
        .expect("a default family");
    let fallback = proportional.clone();
    proportional.insert(0, "Inter".into());
    let mut heavy = fallback;
    heavy.insert(0, "Inter SemiBold".into());
    fonts
        .families
        .insert(FontFamily::Name("strong".into()), heavy);
    let monospace = fonts.families.entry(FontFamily::Monospace).or_default();
    if monospace.is_empty() {
        monospace.push("Inter".into());
    }
    ctx.set_fonts(fonts);

    for (theme, colors) in [(Theme::Light, LIGHT), (Theme::Dark, DARK)] {
        ctx.set_visuals_of(theme, visuals(theme, &colors));
    }
    ctx.all_styles_mut(|style| {
        let proportional = FontFamily::Proportional;
        style.text_styles = [
            (TextStyle::Small, FontId::new(12.0, proportional.clone())),
            (TextStyle::Body, FontId::new(14.0, proportional)),
            (TextStyle::Button, strong(13.5)),
            (TextStyle::Heading, strong(20.0)),
            (
                TextStyle::Monospace,
                FontId::new(13.0, FontFamily::Monospace),
            ),
        ]
        .into();
        style.spacing.item_spacing = vec2(8.0, 6.0);
        style.spacing.button_padding = vec2(12.0, 6.0);
        style.spacing.interact_size.y = 30.0;
        style.spacing.menu_margin = 6.into();
    });
}

fn visuals(theme: Theme, c: &Colors) -> Visuals {
    let mut v = theme.default_visuals();
    let radius = CornerRadius::same(8);
    v.override_text_color = Some(c.text);
    v.weak_text_color = Some(c.muted);
    v.panel_fill = c.back;
    v.window_fill = c.card;
    v.window_stroke = Stroke::new(1.0, c.line);
    v.window_corner_radius = CornerRadius::same(12);
    v.menu_corner_radius = CornerRadius::same(10);
    v.window_shadow = Shadow {
        offset: [0, 8],
        blur: 32,
        spread: 0,
        color: Color32::from_black_alpha(60),
    };
    v.popup_shadow = Shadow {
        offset: [0, 4],
        blur: 16,
        spread: 0,
        color: Color32::from_black_alpha(40),
    };
    v.extreme_bg_color = c.card;
    v.faint_bg_color = c.back;
    v.hyperlink_color = c.accent;
    v.warn_fg_color = c.warning;
    v.error_fg_color = c.danger;
    v.selection.bg_fill = c.accent.gamma_multiply(0.35);
    v.selection.stroke = Stroke::new(1.0, c.accent);
    for (state, fill, line) in [
        (&mut v.widgets.noninteractive, c.card, c.line),
        (&mut v.widgets.inactive, c.card, c.line),
        (&mut v.widgets.hovered, c.back, c.muted),
        (&mut v.widgets.active, c.line, c.muted),
        (&mut v.widgets.open, c.back, c.line),
    ] {
        state.bg_fill = fill;
        state.weak_bg_fill = fill;
        state.bg_stroke = Stroke::new(1.0, line);
        state.fg_stroke = Stroke::new(1.0, c.text);
        state.corner_radius = radius;
        state.expansion = 0.0;
    }
    v
}

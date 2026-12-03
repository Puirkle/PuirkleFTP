//! Colours and widget style shared by the client and the server app.
#![allow(dead_code)]

use eframe::egui::{self, Color32, RichText, Stroke, Vec2};

pub const ACCENT: Color32 = Color32::from_rgb(139, 92, 246);
pub const ACCENT_DIM: Color32 = Color32::from_rgb(70, 48, 130);
pub const OK: Color32 = Color32::from_rgb(52, 211, 153);
pub const WARN: Color32 = Color32::from_rgb(251, 191, 36);
pub const ERR: Color32 = Color32::from_rgb(248, 113, 113);
pub const DIR_COLOR: Color32 = Color32::from_rgb(250, 204, 21);
pub const MUTED: Color32 = Color32::from_rgb(150, 150, 170);
pub const BAR_BG: Color32 = Color32::from_rgb(28, 26, 40);
pub const PANE_BG: Color32 = Color32::from_rgb(26, 25, 36);
pub const DEEP_BG: Color32 = Color32::from_rgb(20, 19, 28);
pub const DANGER: Color32 = Color32::from_rgb(170, 45, 55);

pub fn accent_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.to_string()).color(Color32::WHITE).strong()).fill(ACCENT)
}

pub fn danger_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.to_string()).color(Color32::WHITE).strong()).fill(DANGER)
}

pub fn setup_style(ctx: &egui::Context) {
    ctx.set_theme(egui::Theme::Dark);
    ctx.style_mut_of(egui::Theme::Dark, |style| {
        use egui::{FontId, TextStyle};
        style.text_styles.insert(TextStyle::Body, FontId::proportional(14.0));
        style.text_styles.insert(TextStyle::Button, FontId::proportional(14.0));
        style.text_styles.insert(TextStyle::Small, FontId::proportional(12.0));
        style.spacing.item_spacing = Vec2::new(8.0, 6.0);
        style.spacing.button_padding = Vec2::new(10.0, 5.0);
        style.spacing.interact_size.y = 26.0;
        style.interaction.selectable_labels = false;

        let v = &mut style.visuals;
        v.panel_fill = Color32::from_rgb(22, 21, 30);
        v.window_fill = Color32::from_rgb(30, 29, 42);
        v.extreme_bg_color = Color32::from_rgb(16, 15, 22);
        v.faint_bg_color = Color32::from_rgb(31, 30, 43);
        v.selection.bg_fill = Color32::from_rgb(84, 58, 160);
        v.selection.stroke = Stroke::new(1.0_f32, Color32::WHITE);
        v.hyperlink_color = ACCENT;
        v.window_rounding = 10.0.into();
        v.menu_rounding = 8.0.into();
        for w in [
            &mut v.widgets.inactive,
            &mut v.widgets.hovered,
            &mut v.widgets.active,
            &mut v.widgets.open,
            &mut v.widgets.noninteractive,
        ] {
            w.rounding = 6.0.into();
        }
        v.widgets.inactive.weak_bg_fill = Color32::from_rgb(44, 42, 60);
        v.widgets.inactive.bg_fill = Color32::from_rgb(44, 42, 60);
        v.widgets.hovered.weak_bg_fill = Color32::from_rgb(62, 56, 92);
        v.widgets.hovered.bg_fill = Color32::from_rgb(62, 56, 92);
        v.widgets.active.weak_bg_fill = ACCENT_DIM;
    });
}

/// A 64x64 purple icon drawn in code. `server` draws a slightly different mark.
pub fn app_icon(server: bool) -> egui::IconData {
    const N: u32 = 64;
    let mut rgba = Vec::with_capacity((N * N * 4) as usize);
    let c = (N as f32 - 1.0) / 2.0;
    for y in 0..N {
        for x in 0..N {
            let dx = x as f32 - c;
            let dy = y as f32 - c;
            let r = (dx * dx + dy * dy).sqrt();
            let mark = if server {
                // three stacked bars, like a server rack
                dx.abs() < 15.0 && [-10.0f32, 0.0, 10.0].iter().any(|row| (dy - row).abs() < 3.5)
            } else {
                dx.abs() + dy.abs() < 15.0
            };
            let px = if mark {
                [255, 255, 255, 255]
            } else if r < 30.0 {
                let t = (y as f32 / N as f32 * 60.0) as u8;
                if server {
                    [40 - t / 3, 150 - t / 2, 120 - t / 2, 255]
                } else {
                    [139 - t / 2, 92 - t / 3, 246 - t / 2, 255]
                }
            } else if r < 31.5 {
                let a = ((31.5 - r) / 1.5 * 255.0) as u8;
                if server {
                    [40, 150, 120, a]
                } else {
                    [139, 92, 246, a]
                }
            } else {
                [0, 0, 0, 0]
            };
            rgba.extend_from_slice(&px);
        }
    }
    egui::IconData { rgba, width: N, height: N }
}

/// A small coloured circle (drawn, so it never shows as a missing-font box).
pub fn status_dot(ui: &mut eframe::egui::Ui, color: eframe::egui::Color32) {
    let (rect, _) = ui.allocate_exact_size(eframe::egui::vec2(10.0, 10.0), eframe::egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.0, color);
}

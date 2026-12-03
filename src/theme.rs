//! Colours and widget style shared by the client and the server app.
//! Two themes: dark (default) and light. Colours that depend on the theme are functions.
#![allow(dead_code)]

use std::sync::atomic::{AtomicBool, Ordering};

use eframe::egui::{self, Color32, RichText, Stroke, Vec2};

pub const ACCENT: Color32 = Color32::from_rgb(139, 92, 246);
pub const ACCENT_DIM: Color32 = Color32::from_rgb(70, 48, 130);
pub const DANGER: Color32 = Color32::from_rgb(170, 45, 55);

static LIGHT: AtomicBool = AtomicBool::new(false);

pub fn is_light() -> bool {
    LIGHT.load(Ordering::Relaxed)
}

fn pick(dark: (u8, u8, u8), light: (u8, u8, u8)) -> Color32 {
    let (r, g, b) = if is_light() { light } else { dark };
    Color32::from_rgb(r, g, b)
}

pub fn ok() -> Color32 {
    pick((52, 211, 153), (10, 130, 80))
}
pub fn warn() -> Color32 {
    pick((251, 191, 36), (170, 100, 0))
}
pub fn err() -> Color32 {
    pick((248, 113, 113), (200, 40, 40))
}
pub fn dir_color() -> Color32 {
    pick((250, 204, 21), (160, 110, 0))
}
pub fn muted() -> Color32 {
    pick((150, 150, 170), (100, 100, 115))
}
pub fn bar_bg() -> Color32 {
    pick((28, 26, 40), (236, 234, 244))
}
pub fn pane_bg() -> Color32 {
    pick((26, 25, 36), (246, 245, 250))
}
pub fn deep_bg() -> Color32 {
    pick((20, 19, 28), (255, 255, 255))
}
/// Background of the main area.
pub fn central_bg() -> Color32 {
    pick((19, 18, 26), (250, 249, 253))
}
/// Text that must stand out (selected tab, current folder).
pub fn strong_text() -> Color32 {
    pick((255, 255, 255), (20, 20, 30))
}
/// Ordinary log lines.
pub fn info_text() -> Color32 {
    pick((200, 200, 200), (60, 60, 70))
}
/// Server commands in the log.
pub fn cmd_text() -> Color32 {
    pick((140, 160, 220), (50, 80, 170))
}
/// Folder names in the file list.
pub fn file_dir_text() -> Color32 {
    pick((240, 236, 255), (30, 25, 60))
}
pub fn warn_banner_bg() -> Color32 {
    pick((70, 52, 20), (255, 240, 200))
}
pub fn update_bar_bg() -> Color32 {
    pick((52, 36, 100), (230, 220, 255))
}
pub fn done_color() -> Color32 {
    pick((40, 140, 100), (60, 170, 120))
}
pub fn grid_line() -> Color32 {
    pick((55, 55, 55), (215, 215, 222))
}
pub fn tab_bg(selected: bool) -> Color32 {
    match (selected, is_light()) {
        (true, false) => Color32::from_rgb(44, 40, 64),
        (false, false) => Color32::from_rgb(28, 26, 40),
        (true, true) => Color32::from_rgb(255, 255, 255),
        (false, true) => Color32::from_rgb(228, 225, 238),
    }
}

pub fn accent_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.to_string()).color(Color32::WHITE).strong()).fill(ACCENT)
}

pub fn danger_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.to_string()).color(Color32::WHITE).strong()).fill(DANGER)
}

pub fn setup_style(ctx: &egui::Context) {
    install_fonts(ctx);
    for theme in [egui::Theme::Dark, egui::Theme::Light] {
        ctx.style_mut_of(theme, |style| {
            use egui::{FontId, TextStyle};
            style.text_styles.insert(TextStyle::Body, FontId::proportional(14.0));
            style.text_styles.insert(TextStyle::Button, FontId::proportional(14.0));
            style.text_styles.insert(TextStyle::Small, FontId::proportional(12.0));
            style.spacing.item_spacing = Vec2::new(8.0, 6.0);
            style.spacing.button_padding = Vec2::new(10.0, 5.0);
            style.spacing.interact_size.y = 26.0;
            style.interaction.selectable_labels = false;
            let v = &mut style.visuals;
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
        });
    }
    ctx.style_mut_of(egui::Theme::Dark, |style| {
        let v = &mut style.visuals;
        v.panel_fill = Color32::from_rgb(22, 21, 30);
        v.window_fill = Color32::from_rgb(30, 29, 42);
        v.extreme_bg_color = Color32::from_rgb(16, 15, 22);
        v.faint_bg_color = Color32::from_rgb(31, 30, 43);
        v.selection.bg_fill = Color32::from_rgb(84, 58, 160);
        v.selection.stroke = Stroke::new(1.0_f32, Color32::WHITE);
        v.widgets.inactive.weak_bg_fill = Color32::from_rgb(44, 42, 60);
        v.widgets.inactive.bg_fill = Color32::from_rgb(44, 42, 60);
        v.widgets.hovered.weak_bg_fill = Color32::from_rgb(62, 56, 92);
        v.widgets.hovered.bg_fill = Color32::from_rgb(62, 56, 92);
        v.widgets.active.weak_bg_fill = ACCENT_DIM;
    });
    ctx.style_mut_of(egui::Theme::Light, |style| {
        let v = &mut style.visuals;
        v.panel_fill = Color32::from_rgb(243, 242, 248);
        v.window_fill = Color32::from_rgb(252, 252, 255);
        v.extreme_bg_color = Color32::WHITE;
        v.faint_bg_color = Color32::from_rgb(240, 238, 248);
        v.selection.bg_fill = Color32::from_rgb(205, 190, 250);
        v.selection.stroke = Stroke::new(1.0_f32, Color32::from_rgb(40, 20, 90));
        v.widgets.inactive.weak_bg_fill = Color32::from_rgb(228, 225, 240);
        v.widgets.inactive.bg_fill = Color32::from_rgb(228, 225, 240);
        v.widgets.hovered.weak_bg_fill = Color32::from_rgb(214, 205, 245);
        v.widgets.hovered.bg_fill = Color32::from_rgb(214, 205, 245);
        v.widgets.active.weak_bg_fill = Color32::from_rgb(196, 180, 245);
    });
    apply_theme(ctx, is_light());
}

/// Switch between the dark and the light theme.
pub fn apply_theme(ctx: &egui::Context, light: bool) {
    LIGHT.store(light, Ordering::Relaxed);
    ctx.set_theme(if light { egui::Theme::Light } else { egui::Theme::Dark });
}

/// egui's own fonts have no Thai (or other non-Latin) letters; add Windows' fonts as fallbacks
/// so Thai text and file names show properly.
fn install_fonts(ctx: &egui::Context) {
    let Some(dir) = std::env::var_os("WINDIR").map(|w| std::path::PathBuf::from(w).join("Fonts")) else { return };
    let mut fonts = egui::FontDefinitions::default();
    let mut added = Vec::new();
    for (name, file) in [
        ("leelawadee", "LeelawUI.ttf"), // Thai, Lao, Khmer
        ("tahoma", "tahoma.ttf"),       // Thai and more, on every Windows
        ("yahei", "msyh.ttc"),          // Chinese
        ("malgun", "malgun.ttf"),       // Korean
        ("meiryo", "meiryo.ttc"),       // Japanese
    ] {
        if let Ok(bytes) = std::fs::read(dir.join(file)) {
            fonts.font_data.insert(name.into(), egui::FontData::from_owned(bytes));
            added.push(name.to_string());
        }
    }
    if added.is_empty() {
        return;
    }
    for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
        if let Some(list) = fonts.families.get_mut(&family) {
            list.extend(added.iter().cloned());
        }
    }
    ctx.set_fonts(fonts);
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

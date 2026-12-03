// Hide the console window in release builds on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod ftp;
mod limit;
mod local;
mod model;
mod net;
mod remote;
mod sftp;
mod shortcut;
mod sites;
mod theme;
mod update;

use eframe::egui;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("PuirkleFTP")
            .with_inner_size([1180.0, 620.0])
            .with_min_inner_size([820.0, 480.0])
            .with_maximized(true)
            .with_drag_and_drop(true)
            .with_icon(theme::app_icon(false)),
        ..Default::default()
    };
    eframe::run_native(
        "PuirkleFTP",
        options,
        Box::new(|cc| Ok(Box::new(app::PuirkleApp::new(cc)))),
    )
}


// Hide the console window in release builds on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod ftp;
mod fzimport;
mod limit;
mod local;
mod model;
mod net;
mod remote;
mod secret;
mod sftp;
mod shortcut;
mod sites;
mod syncjob;
mod start;
mod i18n;
mod i18n_th;
mod theme;
mod update;

use eframe::egui;

fn main() -> eframe::Result<()> {
    // Started by Windows Task Scheduler for a folder sync job: no window.
    let args: Vec<String> = std::env::args().collect();
    if let Some(i) = args.iter().position(|a| a == "--sync") {
        let id = args.get(i + 1).cloned().unwrap_or_default();
        std::process::exit(syncjob::run_headless(&id));
    }
    start::run(
        "PuirkleFTP",
        || eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_title("PuirkleFTP")
                .with_inner_size([1180.0, 620.0])
                .with_min_inner_size([820.0, 480.0])
                .with_maximized(true)
                .with_drag_and_drop(true)
                .with_icon(theme::app_icon(false)),
            ..Default::default()
        },
        app::PuirkleApp::new,
    )
}


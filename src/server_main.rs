// Hide the console window in release builds on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod server;
mod theme;
mod update;

use eframe::egui;

const HELP: &str = "PuirkleFTP Server

Usage:
  PuirkleFTP-Server                     open the window
  PuirkleFTP-Server --headless          run the server without a window (Ctrl+C to stop)
  PuirkleFTP-Server --set-user NAME PASSWORD FOLDER [--read-only]
                                        add or update a user, then exit

Settings live in %APPDATA%\\PuirkleFTP\\server.json
(set PUIRKLE_SERVER_DIR to use another folder).";

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--help") | Some("-h") | Some("/?") => {
            attach_console();
            println!("{HELP}");
            return Ok(());
        }
        Some("--set-user") => {
            attach_console();
            std::process::exit(match set_user(&args[1..]) {
                Ok(m) => {
                    println!("{m}");
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            });
        }
        Some("--headless") => {
            attach_console();
            headless();
            return Ok(());
        }
        _ => {}
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("PuirkleFTP Server")
            .with_inner_size([1100.0, 660.0])
            .with_min_inner_size([760.0, 480.0])
            .with_icon(theme::app_icon(true)),
        ..Default::default()
    };
    eframe::run_native(
        "PuirkleFTP Server",
        options,
        Box::new(|cc| Ok(Box::new(server::ui::ServerApp::new(cc)))),
    )
}

/// Release builds have no console window; reuse the one we were started from.
fn attach_console() {
    #[cfg(windows)]
    {
        extern "system" {
            fn AttachConsole(pid: u32) -> i32;
        }
        const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
        unsafe {
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

fn set_user(args: &[String]) -> Result<String, String> {
    let [name, password, folder, rest @ ..] = args else {
        return Err("Usage: --set-user NAME PASSWORD FOLDER [--read-only]".into());
    };
    let read_only = rest.iter().any(|a| a == "--read-only");
    let home = std::fs::canonicalize(folder).map_err(|e| format!("Folder {folder}: {e}"))?;
    let home = home.display().to_string();
    let home = home.strip_prefix(r"\\?\").unwrap_or(&home).to_string();
    let mut cfg = server::config::ServerConfig::load();
    let pos = cfg.users.iter().position(|u| u.name.eq_ignore_ascii_case(name));
    let mut u = pos.map(|i| cfg.users[i].clone()).unwrap_or_default();
    u.name = name.clone();
    u.home = home;
    u.enabled = true;
    u.can_read = true;
    u.can_write = !read_only;
    u.can_delete = !read_only;
    u.set_password(password);
    match pos {
        Some(i) => cfg.users[i] = u,
        None => cfg.users.push(u),
    }
    cfg.save()?;
    Ok(format!("Saved user {name}"))
}

fn headless() {
    use server::ftpd::LogKind;
    let cfg = server::config::ServerConfig::load();
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = match server::ftpd::start(cfg, tx, || {}) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };
    let _keep = handle;
    for ev in rx {
        let kind = match ev.kind {
            LogKind::Info => "   ",
            LogKind::Ok => "OK ",
            LogKind::Err => "ERR",
            LogKind::Cmd => ">  ",
        };
        let who = if ev.who.is_empty() { String::new() } else { format!(" [{}]", ev.who) };
        println!("{} {kind} #{}{who} {}", ev.time, ev.session, ev.text);
    }
}
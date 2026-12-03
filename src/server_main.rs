// Hide the console window in release builds on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod server;
mod shortcut;
mod start;
mod i18n;
mod i18n_th;
mod theme;
mod update;

use eframe::egui;

const HELP: &str = "PuirkleFTP Server

Usage:
  PuirkleFTP-Server                     open the window
  PuirkleFTP-Server --headless          run the server without a window (Ctrl+C to stop)
  PuirkleFTP-Server --set-user NAME PASSWORD FOLDER [--read-only]
                                        add or update a user (FOLDER is shown as \"/\"), then exit
  PuirkleFTP-Server --install-service   install and start the Windows service (needs admin)
  PuirkleFTP-Server --uninstall-service stop and remove the Windows service (needs admin)
  PuirkleFTP-Server --start-service     start the installed Windows service (needs admin)
  PuirkleFTP-Server --stop-service      stop the Windows service (needs admin)
  PuirkleFTP-Server --open-firewall     let other computers through Windows Firewall (needs admin)
  PuirkleFTP-Server --close-firewall    remove that Windows Firewall rule (needs admin)
  PuirkleFTP-Server --reset-window-password
                                        remove the password that locks the server window
  PuirkleFTP-Server --service           used by Windows to run the service

Settings live in %ProgramData%\\PuirkleFTP\\server.json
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
            finish(set_user(&args[1..]), false);
        }
        Some("--headless") => {
            attach_console();
            headless();
            return Ok(());
        }
        Some("--service") => {
            if let Err(e) = server::service::run_dispatcher() {
                attach_console();
                eprintln!("{e}");
                std::process::exit(1);
            }
            return Ok(());
        }
        Some("--install-service") => {
            attach_console();
            finish(server::service::install(), true);
        }
        Some("--uninstall-service") => {
            attach_console();
            finish(server::service::uninstall(), true);
        }
        Some("--start-service") => {
            attach_console();
            finish(server::service::start_service(), true);
        }
        Some("--stop-service") => {
            attach_console();
            finish(server::service::stop_service(), true);
        }
        Some("--reset-window-password") => {
            attach_console();
            let mut cfg = server::config::ServerConfig::load();
            cfg.set_window_password("");
            finish(cfg.save().map(|_| "The window password was removed.".to_string()), false);
        }
        Some("--open-firewall") => {
            attach_console();
            finish(server::firewall::open(), true);
        }
        Some("--close-firewall") => {
            attach_console();
            finish(server::firewall::close(), true);
        }
        _ => {}
    }
    start::run(
        "PuirkleFTP Server",
        || eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_title("PuirkleFTP Server")
                .with_inner_size([1060.0, 600.0])
                .with_min_inner_size([760.0, 480.0])
                .with_icon(theme::app_icon(true)),
            ..Default::default()
        },
        server::ui::ServerApp::new,
    )
}

/// Print the result and exit. `for_window` also leaves it in a file, because the
/// window starts service commands elevated and cannot see their console.
fn finish(r: Result<String, String>, for_window: bool) -> ! {
    if for_window {
        let line = match &r {
            Ok(m) => format!("ok\n{m}"),
            Err(e) => format!("error\n{e}"),
        };
        let _ = std::fs::create_dir_all(server::config::config_dir());
        let _ = std::fs::write(server::service::result_file(), line);
    }
    match r {
        Ok(m) => {
            println!("{m}");
            std::process::exit(0)
        }
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1)
        }
    }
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
    use server::config::Mount;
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
    u.enabled = true;
    let root = Mount {
        virtual_path: "/".into(),
        real_path: home,
        can_read: true,
        can_write: !read_only,
        can_delete: !read_only,
    };
    u.mounts.retain(|m| server::config::normalize_vpath(&m.virtual_path).as_deref() != Some("/"));
    u.mounts.insert(0, root);
    u.set_password(password);
    match pos {
        Some(i) => cfg.users[i] = u,
        None => cfg.users.push(u),
    }
    cfg.save()?;
    Ok(format!("Saved user {name}"))
}

/// Run without a window until Ctrl+C (or the console closes).
fn headless() {
    use std::sync::atomic::AtomicBool;
    static STOP: AtomicBool = AtomicBool::new(false);
    #[cfg(windows)]
    {
        extern "system" fn on_ctrl(_kind: u32) -> i32 {
            STOP.store(true, std::sync::atomic::Ordering::SeqCst);
            // Give the loop time to stop cleanly before Windows ends the process.
            std::thread::sleep(std::time::Duration::from_secs(2));
            1
        }
        extern "system" {
            fn SetConsoleCtrlHandler(handler: Option<extern "system" fn(u32) -> i32>, add: i32) -> i32;
        }
        unsafe {
            SetConsoleCtrlHandler(Some(on_ctrl), 1);
        }
    }
    println!("Settings folder: {}", server::config::config_dir().display());
    server::runner::run(&STOP, true);
}

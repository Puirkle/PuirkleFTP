//! The PuirkleFTP Server window.

use std::net::{IpAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Color32, Layout, RichText, TextWrapMode};

use super::config::{self, ServerConfig, TlsMode, User};
use super::ftpd::{self, LogEvent, LogKind, ServerHandle};
use super::human_size;
use crate::theme::*;
use crate::update::Updater;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Dashboard,
    Users,
    Settings,
}

pub struct ServerApp {
    /// What is saved on disk (and running, for users).
    config: ServerConfig,
    /// Settings being edited on the Settings tab.
    draft: ServerConfig,
    server: Option<ServerHandle>,
    running_port: u16,
    log_tx: Sender<LogEvent>,
    log_rx: Receiver<LogEvent>,
    log: Vec<LogEvent>,
    show_commands: bool,
    tab: Tab,
    user_sel: Option<usize>,
    user_edit: User,
    new_password: String,
    show_new_password: bool,
    error: Option<String>,
    lan_ip: Option<IpAddr>,
    fingerprint: Option<String>,
    speed: (Instant, u64, u64, f64, f64),
    updater: Updater,
}

fn lan_ip() -> Option<IpAddr> {
    // "Connecting" a UDP socket sends nothing; it just picks the outgoing adapter.
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("8.8.8.8:80").ok()?;
    s.local_addr().ok().map(|a| a.ip())
}

fn fmt_age(d: Duration) -> String {
    let s = d.as_secs();
    if s >= 3600 {
        format!("{}h {:02}m", s / 3600, (s % 3600) / 60)
    } else if s >= 60 {
        format!("{}m {:02}s", s / 60, s % 60)
    } else {
        format!("{s}s")
    }
}

impl ServerApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        setup_style(&cc.egui_ctx);
        let (log_tx, log_rx) = channel();
        let config = ServerConfig::load();
        let mut app = Self {
            draft: config.clone(),
            config,
            server: None,
            running_port: 0,
            log_tx,
            log_rx,
            log: Vec::new(),
            show_commands: false,
            tab: Tab::Dashboard,
            user_sel: None,
            user_edit: User::default(),
            new_password: String::new(),
            show_new_password: false,
            error: None,
            lan_ip: lan_ip(),
            fingerprint: None,
            speed: (Instant::now(), 0, 0, 0.0, 0.0),
            updater: Updater::new("PuirkleFTP-Server.exe"),
        };
        if app.config.users.is_empty() {
            app.tab = Tab::Users;
        }
        if app.config.start_on_launch {
            app.start(&cc.egui_ctx);
        }
        if app.config.check_updates {
            app.updater.check_now(&cc.egui_ctx, false);
        }
        app
    }

    fn info(&mut self, kind: LogKind, text: impl Into<String>) {
        self.log.push(LogEvent {
            time: chrono::Local::now().format("%H:%M:%S").to_string(),
            session: 0,
            who: String::new(),
            kind,
            text: text.into(),
        });
    }

    fn start(&mut self, ctx: &egui::Context) {
        if self.server.is_some() {
            return;
        }
        let ctx2 = ctx.clone();
        match ftpd::start(self.config.clone(), self.log_tx.clone(), move || ctx2.request_repaint()) {
            Ok(h) => {
                self.running_port = self.config.port;
                self.server = Some(h);
                self.error = None;
                if self.config.users.iter().all(|u| !u.enabled) {
                    self.info(LogKind::Err, "No enabled users yet: add one on the Users tab so people can log in.");
                }
            }
            Err(e) => {
                self.info(LogKind::Err, e.clone());
                self.error = Some(e);
            }
        }
    }

    fn stop(&mut self) {
        if let Some(h) = self.server.take() {
            h.stop();
        }
    }

    fn save_config(&mut self) {
        match self.config.save() {
            Ok(()) => {
                if let Some(h) = &self.server {
                    h.update_config(self.config.clone());
                }
            }
            Err(e) => self.info(LogKind::Err, format!("Could not save settings: {e}")),
        }
    }

    // ----- header ----------------------------------------------------------

    fn header(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("header")
            .frame(egui::Frame::none().fill(BAR_BG).inner_margin(egui::Margin::symmetric(14.0, 10.0)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("PuirkleFTP Server").size(18.0).strong().color(ACCENT));
                    ui.add_space(14.0);
                    let running = self.server.is_some();
                    if running {
                        ui.label(RichText::new("●").color(OK));
                        ui.label(RichText::new(format!("Running on port {}", self.running_port)).color(OK).strong());
                    } else {
                        ui.label(RichText::new("●").color(MUTED));
                        ui.label(RichText::new("Stopped").color(MUTED).strong());
                    }
                    ui.add_space(10.0);
                    if running {
                        if ui.add(danger_button("■ Stop server")).clicked() {
                            self.stop();
                        }
                    } else if ui.add(accent_button("▶ Start server")).clicked() {
                        self.start(ctx);
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("About / Updates").clicked() {
                            self.updater.check_now(ctx, true);
                        }
                    });
                });
                if let Some(e) = &self.error {
                    ui.label(RichText::new(e).color(ERR));
                }
            });
    }

    fn tabs(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("tabs")
            .resizable(false)
            .exact_width(150.0)
            .frame(egui::Frame::none().fill(DEEP_BG).inner_margin(10.0))
            .show(ctx, |ui| {
                ui.spacing_mut().item_spacing.y = 8.0;
                for (t, label) in [(Tab::Dashboard, "📊  Dashboard"), (Tab::Users, "👤  Users"), (Tab::Settings, "⚙  Settings")] {
                    let sel = self.tab == t;
                    let text = RichText::new(label).size(15.0);
                    if ui
                        .add_sized([130.0, 32.0], egui::SelectableLabel::new(sel, if sel { text.strong() } else { text }))
                        .clicked()
                    {
                        self.tab = t;
                        if t == Tab::Settings {
                            self.draft = self.config.clone();
                            self.fingerprint = config::certificate_fingerprint();
                        }
                    }
                }
            });
    }

    // ----- log ---------------------------------------------------------------

    fn log_panel(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.log_rx.try_recv() {
            self.log.push(ev);
        }
        if self.log.len() > 5000 {
            self.log.drain(0..1000);
        }
        egui::TopBottomPanel::bottom("log")
            .resizable(true)
            .default_height(170.0)
            .min_height(70.0)
            .show(ctx, |ui| {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("📜 Log").strong());
                    ui.checkbox(&mut self.show_commands, "Show FTP commands");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Clear").clicked() {
                            self.log.clear();
                        }
                    });
                });
                ui.separator();
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        for l in self.log.iter().filter(|l| self.show_commands || l.kind != LogKind::Cmd) {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&l.time).monospace().color(MUTED));
                                if l.session > 0 {
                                    ui.label(RichText::new(format!("#{}", l.session)).monospace().color(ACCENT));
                                }
                                if !l.who.is_empty() {
                                    ui.label(RichText::new(&l.who).color(MUTED));
                                }
                                let c = match l.kind {
                                    LogKind::Info => Color32::from_gray(200),
                                    LogKind::Ok => OK,
                                    LogKind::Err => ERR,
                                    LogKind::Cmd => Color32::from_rgb(140, 160, 220),
                                };
                                ui.add(egui::Label::new(RichText::new(&l.text).color(c)).wrap_mode(TextWrapMode::Truncate));
                            });
                        }
                    });
            });
    }

    // ----- dashboard --------------------------------------------------------

    fn dashboard(&mut self, ui: &mut egui::Ui) {
        let Some(h) = &self.server else {
            ui.add_space(30.0);
            ui.vertical_centered(|ui| {
                ui.label(RichText::new("The server is stopped").size(20.0).strong());
                ui.add_space(6.0);
                if self.config.users.is_empty() {
                    ui.label("1. Add a user on the Users tab (name, password, and the folder they can see).");
                    ui.label("2. Click ▶ Start server.");
                    ui.label("3. Connect from PuirkleFTP (or any FTP program) to this PC's address.");
                } else {
                    ui.label("Click ▶ Start server at the top to let people connect.");
                }
            });
            return;
        };
        let sessions = h.sessions();
        let (down, up, total) = h.stats();

        // Speed, averaged over ~1 second.
        let (t0, d0, u0, sd, su) = self.speed;
        let dt = t0.elapsed().as_secs_f64();
        if dt >= 1.0 {
            self.speed = (Instant::now(), down, up, (down - d0) as f64 / dt, (up - u0) as f64 / dt);
        } else {
            self.speed = (t0, d0, u0, sd, su);
        }
        let (_, _, _, speed_down, speed_up) = self.speed;
        ui.ctx().request_repaint_after(Duration::from_millis(500));

        // Where to connect
        egui::Frame::none().fill(PANE_BG).rounding(8.0).inner_margin(12.0).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Connect to this server with").strong());
            let tls = match self.config.tls {
                TlsMode::Off => "FTP",
                TlsMode::Allow => "FTP or FTPS",
                TlsMode::Require => "FTPS",
            };
            let mut addrs = vec![format!("This PC:  localhost  port {}", self.running_port)];
            if let Some(ip) = self.lan_ip {
                if self.config.listen_ip != "127.0.0.1" {
                    addrs.push(format!("Your network:  {ip}  port {}", self.running_port));
                }
            }
            if !self.config.external_ip.trim().is_empty() {
                addrs.push(format!("Internet:  {}  port {} (needs port forwarding on your router)", self.config.external_ip.trim(), self.running_port));
            }
            for a in addrs {
                ui.label(RichText::new(a).monospace());
            }
            ui.label(RichText::new(format!("Protocol: {tls}. Log in with a user from the Users tab.")).color(MUTED));
        });
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            for (label, value) in [
                ("Connected now", sessions.len().to_string()),
                ("Sessions since start", total.to_string()),
                ("Downloaded by users", human_size(down)),
                ("Uploaded by users", human_size(up)),
                ("Speed", format!("⬇ {}/s  ⬆ {}/s", human_size(speed_down as u64), human_size(speed_up as u64))),
            ] {
                egui::Frame::none().fill(PANE_BG).rounding(8.0).inner_margin(10.0).show(ui, |ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(label).small().color(MUTED));
                        ui.label(RichText::new(value).size(17.0).strong());
                    });
                });
            }
        });
        ui.add_space(8.0);
        ui.label(RichText::new("Connected users").strong());
        let mut kick = None;
        egui::Frame::none().fill(PANE_BG).rounding(8.0).inner_margin(8.0).show(ui, |ui| {
            ui.set_width(ui.available_width());
            if sessions.is_empty() {
                ui.label(RichText::new("Nobody is connected.").color(MUTED));
                return;
            }
            egui::Grid::new("sessions").striped(true).num_columns(6).spacing([18.0, 6.0]).show(ui, |ui| {
                for h in ["#", "User", "Address", "Connected", "Activity", ""] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                for s in &sessions {
                    ui.label(s.id.to_string());
                    let user = if s.user.is_empty() { "(logging in)".to_string() } else { s.user.clone() };
                    ui.label(if s.secure { format!("🔒 {user}") } else { user });
                    ui.label(&s.ip);
                    ui.label(fmt_age(s.since.elapsed()));
                    match &s.transfer {
                        Some(t) => {
                            let secs = t.started.elapsed().as_secs_f64().max(0.1);
                            let arrow = if t.upload { "⬆" } else { "⬇" };
                            ui.label(format!(
                                "{arrow} {}  {}  ({}/s)",
                                t.name,
                                human_size(t.bytes),
                                human_size((t.bytes as f64 / secs) as u64)
                            ));
                        }
                        None => {
                            ui.label(RichText::new("idle").color(MUTED));
                        }
                    }
                    if ui.small_button("Kick").on_hover_text("Disconnect this user").clicked() {
                        kick = Some(s.id);
                    }
                    ui.end_row();
                }
            });
        });
        if let (Some(id), Some(h)) = (kick, &self.server) {
            h.kick(id);
        }
    }

    // ----- users -----------------------------------------------------------

    fn users(&mut self, ui: &mut egui::Ui) {
        let mut pick = None;
        let mut add = false;
        let mut remove = false;
        ui.horizontal_top(|ui| {
            ui.vertical(|ui| {
                ui.set_width(200.0);
                ui.label(RichText::new("Users").strong());
                egui::Frame::none().fill(PANE_BG).rounding(6.0).inner_margin(6.0).show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(300.0)
                        .min_scrolled_height(220.0)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            if self.config.users.is_empty() {
                                ui.label(RichText::new("No users yet.\nClick ➕ Add user.").color(MUTED));
                            }
                            for (i, u) in self.config.users.iter().enumerate() {
                                let mut text = RichText::new(format!("👤 {}", u.name));
                                if !u.enabled {
                                    text = text.color(MUTED).strikethrough();
                                }
                                if ui.selectable_label(self.user_sel == Some(i), text).clicked() {
                                    pick = Some(i);
                                }
                            }
                        });
                });
                ui.horizontal(|ui| {
                    if ui.button("➕ Add user").clicked() {
                        add = true;
                    }
                    if ui.add_enabled(self.user_sel.is_some(), egui::Button::new("🗑 Remove")).clicked() {
                        remove = true;
                    }
                });
            });
            ui.separator();
            ui.vertical(|ui| self.user_form(ui));
        });

        if let Some(i) = pick {
            self.user_sel = Some(i);
            self.user_edit = self.config.users[i].clone();
            self.new_password.clear();
        }
        if add {
            self.user_sel = None;
            self.user_edit = User {
                name: format!("user{}", self.config.users.len() + 1),
                home: dirs::document_dir()
                    .or_else(dirs::home_dir)
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
                can_delete: true,
                ..User::default()
            };
            self.new_password.clear();
        }
        if remove {
            if let Some(i) = self.user_sel.take() {
                let u = self.config.users.remove(i);
                self.save_config();
                self.info(LogKind::Info, format!("Removed user {}", u.name));
                self.user_edit = User::default();
            }
        }
    }

    fn user_form(&mut self, ui: &mut egui::Ui) {
        let editing_existing = self.user_sel.is_some();
        ui.label(RichText::new(if editing_existing { "Edit user" } else { "New user" }).strong());
        ui.add_space(4.0);
        let u = &mut self.user_edit;
        egui::Grid::new("user_form").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
            ui.label("User name");
            ui.add(egui::TextEdit::singleline(&mut u.name).desired_width(260.0));
            ui.end_row();

            ui.label("Password");
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.new_password)
                        .password(!self.show_new_password)
                        .hint_text(if u.has_password() { "(unchanged)" } else { "type a password" })
                        .desired_width(220.0),
                );
                if ui.small_button("👁").on_hover_text("Show / hide").clicked() {
                    self.show_new_password = !self.show_new_password;
                }
            });
            ui.end_row();

            ui.label("Folder");
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut u.home).desired_width(220.0));
                if ui.button("Browse…").clicked() {
                    let mut d = rfd::FileDialog::new().set_title("Folder this user can see");
                    if !u.home.is_empty() {
                        d = d.set_directory(&u.home);
                    }
                    if let Some(p) = d.pick_folder() {
                        u.home = p.display().to_string();
                    }
                }
            });
            ui.end_row();

            ui.label("Can");
            ui.vertical(|ui| {
                ui.checkbox(&mut u.can_read, "Download files and see folders");
                ui.checkbox(&mut u.can_write, "Upload files, make folders, rename");
                ui.checkbox(&mut u.can_delete, "Delete and overwrite files");
            });
            ui.end_row();

            ui.label("");
            ui.checkbox(&mut u.enabled, "Account enabled");
            ui.end_row();
        });

        let home_ok = PathBuf::from(&u.home).is_dir();
        if !u.home.trim().is_empty() && !home_ok {
            ui.label(RichText::new("⚠ That folder does not exist.").color(WARN));
        }
        let no_password = !u.has_password() && self.new_password.is_empty();
        if no_password {
            ui.label(RichText::new("⚠ Without a password anyone can log in as this user.").color(WARN));
        }
        ui.label(
            RichText::new("The user sees this folder as \"/\" and cannot go above it.")
                .small()
                .color(MUTED),
        );
        ui.add_space(8.0);
        if ui.add(accent_button("💾 Save user")).clicked() {
            let mut u = self.user_edit.clone();
            u.name = u.name.trim().to_string();
            let clash = self
                .config
                .users
                .iter()
                .enumerate()
                .any(|(i, o)| o.name.eq_ignore_ascii_case(&u.name) && Some(i) != self.user_sel);
            if u.name.is_empty() || u.name.contains(char::is_whitespace) {
                self.info(LogKind::Err, "User names cannot be empty or contain spaces.");
            } else if clash {
                self.info(LogKind::Err, format!("There is already a user called {}.", u.name));
            } else {
                if !self.new_password.is_empty() {
                    u.set_password(&self.new_password);
                    self.new_password.clear();
                }
                match self.user_sel {
                    Some(i) => self.config.users[i] = u.clone(),
                    None => {
                        self.config.users.push(u.clone());
                        self.user_sel = Some(self.config.users.len() - 1);
                    }
                }
                self.user_edit = u.clone();
                self.save_config();
                self.info(LogKind::Ok, format!("Saved user {}", u.name));
            }
        }
    }

    // ----- settings --------------------------------------------------------

    fn settings(&mut self, ui: &mut egui::Ui) {
        let d = &mut self.draft;
        egui::Grid::new("settings").num_columns(2).spacing([14.0, 10.0]).show(ui, |ui| {
            ui.label("Port");
            ui.horizontal(|ui| {
                ui.add(egui::DragValue::new(&mut d.port).range(1..=65535));
                ui.label(RichText::new("21 is the normal FTP port").small().color(MUTED));
            });
            ui.end_row();

            ui.label("Who can connect");
            egui::ComboBox::from_id_salt("listen")
                .selected_text(if d.listen_ip == "127.0.0.1" { "Only this PC" } else { "Any computer on the network" })
                .width(260.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut d.listen_ip, "0.0.0.0".to_string(), "Any computer on the network");
                    ui.selectable_value(&mut d.listen_ip, "127.0.0.1".to_string(), "Only this PC");
                });
            ui.end_row();

            ui.label("Encryption");
            ui.vertical(|ui| {
                for m in TlsMode::ALL {
                    ui.radio_value(&mut d.tls, m, m.label());
                }
            });
            ui.end_row();

            ui.label("Certificate");
            ui.vertical(|ui| {
                ui.label(RichText::new("Self-signed, made automatically. In PuirkleFTP choose \"FTPS (allow self-signed)\".").small().color(MUTED));
                if let Some(fp) = &self.fingerprint {
                    ui.label(RichText::new(format!("SHA-256: {fp}")).small().monospace());
                }
                if ui.button("Make a new certificate").clicked() {
                    match config::regenerate_certificate() {
                        Ok(()) => {
                            self.fingerprint = config::certificate_fingerprint();
                            self.log.push(LogEvent {
                                time: chrono::Local::now().format("%H:%M:%S").to_string(),
                                session: 0,
                                who: String::new(),
                                kind: LogKind::Ok,
                                text: "New certificate created (used after the server restarts)".into(),
                            });
                        }
                        Err(e) => self.error = Some(e),
                    }
                }
            });
            ui.end_row();

            ui.label("Passive ports");
            ui.horizontal(|ui| {
                ui.add(egui::DragValue::new(&mut d.passive_min).range(1024..=65535));
                ui.label("to");
                ui.add(egui::DragValue::new(&mut d.passive_max).range(1024..=65535));
            });
            ui.end_row();

            ui.label("Public IP (optional)");
            ui.vertical(|ui| {
                ui.add(egui::TextEdit::singleline(&mut d.external_ip).hint_text("only for access from the internet").desired_width(260.0));
                ui.label(
                    RichText::new("If people connect from the internet, forward the port and the passive ports on your router.")
                        .small()
                        .color(MUTED),
                );
            });
            ui.end_row();

            ui.label("Max connections");
            ui.add(egui::DragValue::new(&mut d.max_connections).range(1..=1000));
            ui.end_row();

            ui.label("Welcome message");
            ui.add(egui::TextEdit::singleline(&mut d.welcome).desired_width(320.0));
            ui.end_row();

            ui.label("");
            ui.checkbox(&mut d.start_on_launch, "Start the server when this program opens");
            ui.end_row();
            ui.label("");
            ui.checkbox(&mut d.check_updates, "Check for updates at startup");
            ui.end_row();
        });
        ui.add_space(10.0);
        let network_changed = self.draft.port != self.config.port
            || self.draft.listen_ip != self.config.listen_ip
            || self.draft.tls != self.config.tls;
        ui.horizontal(|ui| {
            if ui.add(accent_button("💾 Save settings")).clicked() {
                let users = std::mem::take(&mut self.config.users);
                self.config = self.draft.clone();
                self.config.users = users;
                if self.config.passive_min > self.config.passive_max {
                    std::mem::swap(&mut self.config.passive_min, &mut self.config.passive_max);
                }
                self.save_config();
                self.draft = self.config.clone();
                self.info(LogKind::Ok, "Settings saved");
                if network_changed && self.server.is_some() {
                    self.info(LogKind::Info, "Restarting the server to use the new port / encryption settings…");
                    self.stop();
                    self.start(ui.ctx());
                }
            }
            if ui.button("Undo changes").clicked() {
                self.draft = self.config.clone();
            }
        });
        if network_changed && self.server.is_some() {
            ui.label(RichText::new("Saving restarts the server; connected users will be disconnected.").color(WARN));
        }
        ui.add_space(6.0);
        ui.label(
            RichText::new(format!("Settings file: {}", config::config_dir().join("server.json").display()))
                .small()
                .color(MUTED),
        );
    }
}

impl eframe::App for ServerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.updater.ui(ctx, Some("Connected users will be disconnected when the server restarts."));
        self.header(ctx);
        self.tabs(ctx);
        self.log_panel(ctx);
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(Color32::from_rgb(19, 18, 26)).inner_margin(14.0))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| match self.tab {
                    Tab::Dashboard => self.dashboard(ui),
                    Tab::Users => self.users(ui),
                    Tab::Settings => self.settings(ui),
                });
            });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.stop();
    }
}

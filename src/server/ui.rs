//! The PuirkleFTP Server window.

use std::net::{IpAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::{Duration, Instant, SystemTime};

use eframe::egui::{self, Align, Layout, RichText, TextWrapMode};

use super::config::{self, normalize_vpath, AcmeCheck, Group, Mount, ServerConfig, TlsMode, User};
use super::ftpd::{self, LogEvent, LogKind, ServerHandle, SessionView};
use super::human_size;
use super::ipfilter::IpRule;
use super::runner::{self, Status};

/// Name of the Start menu shortcut.
const START_MENU_NAME: &str = "PuirkleFTP Server";
use super::acme;
use super::firewall::{self, FwState};
use super::service::{self, SvcState};
use crate::i18n::{tr, trf};
use crate::theme::*;
use crate::update::Updater;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Dashboard,
    Users,
    Groups,
    History,
    Shares,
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
    group_sel: Option<usize>,
    group_edit: Group,
    new_allow: String,
    new_deny: String,
    error: Option<String>,
    lan_ip: Option<IpAddr>,
    fingerprint: Option<String>,
    speed: (Instant, u64, u64, f64, f64),
    updater: Updater,
    /// The Windows service, checked every couple of seconds.
    svc: SvcState,
    svc_checked: Instant,
    /// What the running service reports (status.json) and its log (server.log).
    svc_status: Option<Status>,
    svc_log: Vec<LogEvent>,
    svc_read: Instant,
    /// An elevated helper we started: its flag and when.
    svc_action: Option<(String, SystemTime)>,
    /// Windows Firewall rule state, checked in the background.
    fw: FwState,
    fw_rx: Option<Receiver<FwState>>,
    /// Open the firewall as soon as the check says it is needed (set when the server starts).
    fw_auto: bool,
    /// Asked once this session already (don't show Windows' question at every start).
    fw_asked: bool,
    /// The window password was not entered yet (the server itself keeps running).
    locked: bool,
    unlock_input: String,
    unlock_error: Option<String>,
    failed_unlocks: u32,
    /// After a wrong password, wait until then before trying again.
    unlock_after: Instant,
    /// Settings tab: new window password, typed twice.
    pw_new: String,
    pw_confirm: String,
    /// The Let's Encrypt certificate on disk, and a fetch started from this window.
    acme_info: Option<acme::CertInfo>,
    acme_job: Option<Receiver<Result<String, String>>>,
    /// History tab: entries read from history.jsonl, and the filter.
    history: Vec<super::history::Entry>,
    history_filter: String,
    /// "Send a test" for alerts, running in the background.
    alert_test: Option<Receiver<Result<(), String>>>,
    /// Disk use of the selected user (measured in the background).
    usage_rx: Option<Receiver<(String, u64)>>,
    usage: Option<(String, u64)>,
    /// Share links tab.
    shares: Vec<super::shares::Share>,
    share_days: u32,
    share_max: u32,
    share_pw: String,
    /// Web administrator password, typed twice.
    adm_pw: String,
    adm_pw2: String,
    /// SFTP host key fingerprint, shown in Settings.
    sftp_fp: Option<String>,
    /// server.json as last seen, to notice changes made on the web page.
    cfg_seen: Option<SystemTime>,
    cfg_checked: Instant,
}

/// Draw a QR code (for phone authenticator apps).
fn qr_code(ui: &mut egui::Ui, text: &str, size: f32) {
    let Ok(code) = qrcode::QrCode::new(text.as_bytes()) else { return };
    let w = code.width();
    let colors = code.to_colors();
    let quiet = 2;
    let n = w + quiet * 2;
    let cell = (size / n as f32).floor().max(1.0);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(cell * n as f32, cell * n as f32), egui::Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, 4.0, egui::Color32::WHITE);
    for y in 0..w {
        for x in 0..w {
            if colors[y * w + x] == qrcode::Color::Dark {
                let min = rect.min + egui::vec2((x + quiet) as f32 * cell, (y + quiet) as f32 * cell);
                p.rect_filled(egui::Rect::from_min_size(min, egui::vec2(cell, cell)), 0.0, egui::Color32::BLACK);
            }
        }
    }
}

/// The secret in groups of four, for typing into an app by hand.
fn grouped(secret: &str) -> String {
    secret.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join(" ")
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

fn log_event(kind: LogKind, text: impl Into<String>) -> LogEvent {
    LogEvent {
        time: chrono::Local::now().format("%H:%M:%S").to_string(),
        session: 0,
        who: String::new(),
        kind,
        text: text.into(),
    }
}

/// A "KB/s" number field where 0 means "no limit".
fn speed_field(ui: &mut egui::Ui, value: &mut u64) {
    ui.add(egui::DragValue::new(value).range(0..=10_000_000).suffix(" KB/s"));
}

/// Table of folders (where they appear, the folder on this PC, and what is allowed).
fn mounts_editor(ui: &mut egui::Ui, id: &str, mounts: &mut Vec<Mount>) {
    let mut remove = None;
    egui::Frame::none().fill(pane_bg()).rounding(6.0).inner_margin(8.0).show(ui, |ui| {
        if mounts.is_empty() {
            ui.label(RichText::new(tr("No folders yet. Click ➕ Add folder.")).color(muted()));
        } else {
            egui::Grid::new(id).num_columns(6).spacing([10.0, 6.0]).show(ui, |ui| {
                ui.label(RichText::new(tr("Shown as")).strong())
                    .on_hover_text(tr("Where the folder appears: \"/\" is the top level, \"/shared\" is a folder called shared."));
                ui.label(RichText::new(tr("Folder on this PC")).strong());
                ui.label(RichText::new(tr("Download")).strong()).on_hover_text(tr("Download files and see folders"));
                ui.label(RichText::new(tr("Upload")).strong()).on_hover_text(tr("Upload files, make folders, rename"));
                ui.label(RichText::new(tr("Delete")).strong()).on_hover_text(tr("Delete and overwrite files"));
                ui.label(tr(""));
                ui.end_row();
                for (i, m) in mounts.iter_mut().enumerate() {
                    ui.add(egui::TextEdit::singleline(&mut m.virtual_path).hint_text(tr("/")).desired_width(110.0));
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut m.real_path).hint_text(tr("C:\\Folder")).desired_width(230.0));
                        if ui.button(tr("Browse…")).clicked() {
                            let mut d = rfd::FileDialog::new().set_title("Folder to share");
                            if !m.real_path.is_empty() {
                                d = d.set_directory(&m.real_path);
                            }
                            if let Some(p) = d.pick_folder() {
                                m.real_path = p.display().to_string();
                            }
                        }
                    });
                    ui.checkbox(&mut m.can_read, tr(""));
                    ui.checkbox(&mut m.can_write, tr(""));
                    ui.checkbox(&mut m.can_delete, tr(""));
                    if ui.small_button(tr("🗑")).on_hover_text(tr("Remove this folder")).clicked() {
                        remove = Some(i);
                    }
                    ui.end_row();
                }
            });
        }
        if ui.button(tr("➕ Add folder")).clicked() {
            let vp = if mounts.is_empty() { "/".to_string() } else { format!("/folder{}", mounts.len() + 1) };
            mounts.push(Mount { virtual_path: vp, can_delete: true, ..Mount::default() });
        }
    });
    if let Some(i) = remove {
        mounts.remove(i);
    }
    let mut seen: Vec<String> = Vec::new();
    for m in mounts.iter() {
        match normalize_vpath(&m.virtual_path) {
            None => {
                ui.label(RichText::new(format!("⚠ \"{}\" is not a valid name (no .., \\ or :).", m.virtual_path)).color(warn()));
            }
            Some(vp) => {
                if seen.iter().any(|s| s.eq_ignore_ascii_case(&vp)) {
                    ui.label(RichText::new(format!("⚠ Two folders are shown as \"{vp}\"; only the first is used.")).color(warn()));
                }
                seen.push(vp);
            }
        }
        if m.real_path.trim().is_empty() {
            ui.label(RichText::new(tr("⚠ Pick a folder on this PC for every row.")).color(warn()));
        } else if !PathBuf::from(&m.real_path).is_dir() {
            ui.label(RichText::new(format!("⚠ This folder does not exist: {}", m.real_path)).color(warn()));
        }
    }
}

/// Clean up folder rows before saving. Returns an error for names that cannot be used.
fn clean_mounts(mounts: &mut Vec<Mount>) -> Result<(), String> {
    for m in mounts.iter_mut() {
        m.real_path = m.real_path.trim().to_string();
        m.virtual_path = normalize_vpath(&m.virtual_path)
            .ok_or_else(|| format!("\"{}\" cannot be used as a folder name (no .., \\ or :).", m.virtual_path))?;
    }
    mounts.retain(|m| !m.real_path.is_empty());
    Ok(())
}

/// An editable list of IP addresses / ranges.
fn ip_list_editor(ui: &mut egui::Ui, id: &str, list: &mut Vec<String>, new_entry: &mut String) {
    let mut remove = None;
    ui.vertical(|ui| {
        for (i, ip) in list.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(RichText::new(ip).monospace());
                if IpRule::parse(ip).is_none() {
                    ui.label(RichText::new(tr("⚠ not valid, ignored")).color(warn()));
                }
                if ui.small_button(tr("🗑")).on_hover_text(tr("Remove")).clicked() {
                    remove = Some(i);
                }
            });
        }
        ui.horizontal(|ui| {
            let edit = ui.add(
                egui::TextEdit::singleline(new_entry)
                    .id_salt(id)
                    .hint_text(tr("e.g. 203.0.113.5 or 192.168.1.0/24"))
                    .desired_width(240.0),
            );
            let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let ok = IpRule::parse(new_entry).is_some();
            if (ui.add_enabled(ok, egui::Button::new(tr("Add"))).clicked() || (enter && ok)) && !list.contains(new_entry) {
                list.push(new_entry.trim().to_string());
                new_entry.clear();
            }
            if !new_entry.trim().is_empty() && !ok {
                ui.label(RichText::new(tr("not a valid address or range")).small().color(warn()));
            }
        });
    });
    if let Some(i) = remove {
        list.remove(i);
    }
}

impl ServerApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        setup_style(&cc.egui_ctx);
        let (log_tx, log_rx) = channel();
        let config = ServerConfig::load();
        crate::i18n::set(config.language);
        apply_theme(&cc.egui_ctx, config.light_theme);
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
            group_sel: None,
            group_edit: Group::default(),
            new_allow: String::new(),
            new_deny: String::new(),
            error: None,
            lan_ip: lan_ip(),
            fingerprint: None,
            speed: (Instant::now(), 0, 0, 0.0, 0.0),
            updater: Updater::new("PuirkleFTP-Server.exe"),
            svc: service::query(),
            svc_checked: Instant::now(),
            svc_status: None,
            svc_log: Vec::new(),
            svc_read: Instant::now() - Duration::from_secs(10),
            svc_action: None,
            fw: FwState::Checking,
            fw_rx: None,
            fw_auto: false,
            fw_asked: false,
            locked: false,
            unlock_input: String::new(),
            unlock_error: None,
            failed_unlocks: 0,
            unlock_after: Instant::now(),
            pw_new: String::new(),
            pw_confirm: String::new(),
            acme_info: acme::cert_info(),
            acme_job: None,
            history: Vec::new(),
            history_filter: String::new(),
            alert_test: None,
            usage_rx: None,
            usage: None,
            shares: Vec::new(),
            share_days: 7,
            share_max: 0,
            share_pw: String::new(),
            adm_pw: String::new(),
            adm_pw2: String::new(),
            sftp_fp: None,
            cfg_seen: std::fs::metadata(config::config_file()).and_then(|m| m.modified()).ok(),
            cfg_checked: Instant::now(),
        };
        app.locked = app.config.has_window_password();
        app.check_firewall(&cc.egui_ctx);
        if app.config.users.is_empty() {
            app.tab = Tab::Users;
        }
        if app.config.start_on_launch && !app.service_active() {
            app.start(&cc.egui_ctx);
        }
        if app.config.check_updates {
            app.updater.check_now(&cc.egui_ctx, false);
        }
        crate::shortcut::ensure(START_MENU_NAME, "PuirkleFTP Server - share folders over FTP / FTPS", true);
        app
    }

    fn info(&mut self, kind: LogKind, text: impl Into<String>) {
        self.log.push(log_event(kind, text));
    }

    /// True while the Windows service runs the server (this window then only watches it).
    fn service_active(&self) -> bool {
        matches!(self.svc, SvcState::Running | SvcState::Starting | SvcState::Stopping)
    }

    fn start(&mut self, ctx: &egui::Context) {
        if self.server.is_some() {
            return;
        }
        if self.service_active() {
            self.info(LogKind::Info, "The Windows service is already running the server.");
            return;
        }
        let ctx2 = ctx.clone();
        match ftpd::start(self.config.clone(), self.log_tx.clone(), move || ctx2.request_repaint()) {
            Ok(h) => {
                self.running_port = self.config.port;
                self.server = Some(h);
                self.error = None;
                self.fw_auto = true;
                self.auto_open_firewall();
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

    /// Users changed on the web page are written to server.json: show them here too.
    fn watch_config(&mut self) {
        if self.cfg_checked.elapsed() < Duration::from_secs(2) {
            return;
        }
        self.cfg_checked = Instant::now();
        let m = std::fs::metadata(config::config_file()).and_then(|m| m.modified()).ok();
        if m.is_some() && m != self.cfg_seen {
            self.cfg_seen = m;
            let disk = ServerConfig::load();
            self.config.users = disk.users;
            if let Some(i) = self.user_sel {
                if let Some(u) = self.config.users.get(i) {
                    if u.name.eq_ignore_ascii_case(&self.user_edit.name) {
                        self.user_edit.enabled = u.enabled;
                        self.user_edit.totp_secret = u.totp_secret.clone();
                    }
                }
            }
        }
    }

    fn save_config(&mut self) {
        match self.config.save() {
            Ok(()) => {
                self.cfg_seen = std::fs::metadata(config::config_file()).and_then(|m| m.modified()).ok();
                self.update_nginx_include();
                if let Some(h) = &self.server {
                    h.update_config(self.config.clone());
                }
            }
            Err(e) => self.info(LogKind::Err, format!("Could not save settings: {e}")),
        }
    }

    // ----- Let's Encrypt ---------------------------------------------------

    /// Fetch the certificate now. While the service runs, it does this itself (it watches the
    /// settings), so the window only fetches when the service is not running.
    fn fetch_certificate(&mut self, ctx: &egui::Context) {
        if self.service_active() {
            self.info(LogKind::Info, "The Windows service gets the certificate itself within a few seconds; watch this log.");
            return;
        }
        let (tx, rx) = channel();
        let (cfg, log_tx, ctx2) = (self.config.clone(), self.log_tx.clone(), ctx.clone());
        std::thread::spawn(move || {
            let progress = |m: String| {
                let _ = log_tx.send(log_event(LogKind::Info, m));
                ctx2.request_repaint();
            };
            let r = acme::obtain(&cfg, &progress);
            let _ = tx.send(r);
            ctx2.request_repaint();
        });
        self.acme_job = Some(rx);
    }

    fn poll_acme(&mut self, ctx: &egui::Context) {
        let Some(r) = self.acme_job.as_ref().and_then(|rx| rx.try_recv().ok()) else {
            if self.acme_job.is_some() || acme::busy() {
                ctx.request_repaint_after(Duration::from_millis(500));
            }
            return;
        };
        self.acme_job = None;
        match r {
            Ok(m) => {
                self.info(LogKind::Ok, m);
                if self.server.is_some() {
                    if let Err(e) = config::reload_certificate(&self.config) {
                        self.info(LogKind::Err, format!("Could not load the new certificate: {e}"));
                    }
                }
            }
            Err(e) => self.info(LogKind::Err, e),
        }
        self.acme_info = acme::cert_info();
        self.fingerprint = config::certificate_fingerprint(&self.config);
    }

    // ----- Window password -------------------------------------------------

    fn lock_screen(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(central_bg()).inner_margin(14.0))
            .show(ctx, |ui| {
                ui.add_space(ui.available_height() * 0.25);
                ui.vertical_centered(|ui| {
                    ui.label(RichText::new(tr("PuirkleFTP Server is locked")).size(22.0).strong());
                    ui.add_space(4.0);
                    let running = self.server.is_some() || self.service_active();
                    ui.label(
                        RichText::new(if running {
                            "The server keeps running. Enter the window password to change users and settings."
                        } else {
                            "Enter the window password to open the server window."
                        })
                        .color(muted()),
                    );
                    ui.add_space(12.0);
                    let wait = self.unlock_after.saturating_duration_since(Instant::now());
                    let r = ui.add(
                        egui::TextEdit::singleline(&mut self.unlock_input)
                            .password(true)
                            .hint_text(tr("Window password"))
                            .desired_width(260.0),
                    );
                    if !r.has_focus() && self.unlock_input.is_empty() {
                        r.request_focus();
                    }
                    let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    ui.add_space(8.0);
                    let can_try = wait.is_zero() && !self.unlock_input.is_empty();
                    let clicked = ui.add_enabled(can_try, accent_button(tr("Unlock"))).clicked();
                    if (clicked || enter) && can_try {
                        if self.config.check_window_password(&self.unlock_input) {
                            self.locked = false;
                            self.failed_unlocks = 0;
                            self.unlock_error = None;
                        } else {
                            // Slow down guessing: 1, 2, 4 … up to 30 seconds.
                            self.failed_unlocks += 1;
                            let secs = (1u64 << self.failed_unlocks.min(5)).min(30);
                            self.unlock_after = Instant::now() + Duration::from_secs(secs);
                            self.unlock_error = Some("Wrong password.".into());
                        }
                        self.unlock_input.clear();
                    }
                    if let Some(e) = &self.unlock_error {
                        ui.add_space(6.0);
                        ui.label(RichText::new(e).color(warn()));
                    }
                    if !wait.is_zero() {
                        ui.label(RichText::new(format!("Try again in {} s", wait.as_secs() + 1)).color(muted()));
                        ctx.request_repaint_after(Duration::from_millis(250));
                    }
                    ui.add_space(18.0);
                    ui.label(
                        RichText::new(tr("Forgot it? An administrator can run  PuirkleFTP-Server.exe --reset-window-password"),
                        )
                        .small()
                        .color(muted()),
                    );
                });
            });
    }

    /// Theme and language apply at once and are saved straight away.
    fn appearance_section(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new(tr("Appearance")).strong());
        egui::Frame::none().fill(pane_bg()).rounding(8.0).inner_margin(12.0).show(ui, |ui| {
            ui.set_width(ui.available_width());
            let (mut light, mut lang) = (self.config.light_theme, self.config.language);
            egui::Grid::new("look").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                ui.label(tr("Theme"));
                ui.horizontal(|ui| {
                    ui.radio_value(&mut light, false, tr("Dark"));
                    ui.radio_value(&mut light, true, tr("Light"));
                });
                ui.end_row();
                ui.label(tr("Language"));
                egui::ComboBox::from_id_salt("language").selected_text(lang.label()).show_ui(ui, |ui| {
                    for l in crate::i18n::Lang::ALL {
                        ui.selectable_value(&mut lang, l, l.label());
                    }
                });
                ui.end_row();
            });
            if (light, lang) != (self.config.light_theme, self.config.language) {
                apply_theme(ui.ctx(), light);
                crate::i18n::set(lang);
                self.config.light_theme = light;
                self.config.language = lang;
                self.draft.light_theme = light;
                self.draft.language = lang;
                self.save_config();
            }
        });
    }

    fn window_password_section(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new(tr("Window password")).strong());
        egui::Frame::none().fill(pane_bg()).rounding(8.0).inner_margin(12.0).show(ui, |ui| {
            ui.set_width(ui.available_width());
            let has = self.config.has_window_password();
            ui.label(
                RichText::new(if has {
                    "This window asks for a password when it opens, so other people using this PC cannot \
                     change users or settings. The server and the service keep running while it is locked."
                } else {
                    "Ask for a password when this window opens, so other people using this PC cannot \
                     change users or settings. The server keeps running while the window is locked."
                })
                .color(muted()),
            );
            ui.add_space(6.0);
            egui::Grid::new("window_pw").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
                ui.label(tr(if has { "New password" } else { "Password" }));
                ui.add(egui::TextEdit::singleline(&mut self.pw_new).password(true).desired_width(220.0));
                ui.end_row();
                ui.label(tr("Type it again"));
                ui.add(egui::TextEdit::singleline(&mut self.pw_confirm).password(true).desired_width(220.0));
                ui.end_row();
            });
            let mismatch = !self.pw_confirm.is_empty() && self.pw_new != self.pw_confirm;
            if mismatch {
                ui.label(RichText::new(tr("The two passwords are different.")).color(warn()));
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let ok = !self.pw_new.is_empty() && self.pw_new == self.pw_confirm;
                if ui.add_enabled(ok, accent_button(tr(if has { "Change password" } else { "Set password" }))).clicked() {
                    let pw = std::mem::take(&mut self.pw_new);
                    self.pw_confirm.clear();
                    self.config.set_window_password(&pw);
                    self.draft.window_salt = self.config.window_salt.clone();
                    self.draft.window_hash = self.config.window_hash.clone();
                    self.save_config();
                    self.info(LogKind::Ok, "Window password saved. It is asked for the next time this window opens.");
                }
                if has {
                    if ui.button(tr("Lock now")).clicked() {
                        self.locked = true;
                    }
                    if ui.add(danger_button(tr("Remove password"))).clicked() {
                        self.config.set_window_password("");
                        self.draft.window_salt.clear();
                        self.draft.window_hash.clear();
                        self.save_config();
                        self.info(LogKind::Ok, "Window password removed.");
                    }
                }
            });
        });
    }

    // ----- Windows Firewall ------------------------------------------------

    fn check_firewall(&mut self, ctx: &egui::Context) {
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(firewall::status());
            ctx.request_repaint();
        });
        self.fw = FwState::Checking;
        self.fw_rx = Some(rx);
    }

    fn poll_firewall(&mut self) {
        if let Some(state) = self.fw_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.fw = state;
            self.fw_rx = None;
            self.auto_open_firewall();
        }
    }

    /// When the server runs and the firewall keeps other computers out, open it once
    /// (Windows asks for administrator rights).
    fn auto_open_firewall(&mut self) {
        if !self.fw_auto || self.fw_asked || !self.fw.needs_opening() || self.svc_action.is_some() {
            return;
        }
        self.fw_auto = false;
        self.fw_asked = true;
        self.info(LogKind::Info, "Windows Firewall blocks other computers; opening it (Windows asks for administrator rights).");
        self.service_command("--open-firewall");
    }

    /// Run this program elevated with a service flag; Windows asks the user first.
    fn service_command(&mut self, flag: &str) {
        match service::run_elevated(flag) {
            Ok(()) => {
                self.svc_action = Some((flag.to_string(), SystemTime::now()));
                self.info(LogKind::Info, "Waiting for Windows…");
            }
            Err(e) => self.info(LogKind::Err, e),
        }
    }

    /// Check the service state, and read what a running service reports.
    fn poll_service(&mut self, ctx: &egui::Context) {
        let pending = self.svc_action.is_some();
        let every = if pending { Duration::from_millis(500) } else { Duration::from_secs(2) };
        if self.svc_checked.elapsed() >= every {
            self.svc_checked = Instant::now();
            let was_active = self.service_active();
            self.svc = service::query();
            if self.service_active() && !was_active {
                self.log.clear();
                self.svc_read = Instant::now() - Duration::from_secs(10);
                if self.server.is_some() {
                    self.stop();
                    self.info(LogKind::Info, "The Windows service is running the server now, so this window's server was stopped.");
                }
            }
            if !self.service_active() {
                self.svc_status = None;
                self.svc_log.clear();
            }
        }
        if let Some((flag, when)) = self.svc_action.clone() {
            let path = service::result_file();
            let fresh = std::fs::metadata(&path).and_then(|m| m.modified()).map(|t| t + Duration::from_secs(1) >= when).unwrap_or(false);
            if fresh {
                let text = std::fs::read_to_string(&path).unwrap_or_default();
                let (state, message) = text.split_once('\n').unwrap_or(("error", text.as_str()));
                let kind = if state.trim() == "ok" { LogKind::Ok } else { LogKind::Err };
                let message = message.trim().to_string();
                self.svc_action = None;
                self.svc_checked = Instant::now() - Duration::from_secs(10);
                self.info(kind, message);
                if matches!(flag.as_str(), "--open-firewall" | "--close-firewall" | "--install-service") {
                    self.check_firewall(ctx);
                } else {
                    // e.g. the service was just started: open the firewall if it still blocks.
                    self.auto_open_firewall();
                }
            } else if when.elapsed().map(|d| d > Duration::from_secs(60)).unwrap_or(true) {
                self.svc_action = None;
                self.info(LogKind::Err, format!("No answer from the helper ({flag}); check the service state below."));
            }
        }
        if self.service_active() && self.svc_read.elapsed() >= Duration::from_secs(1) {
            self.svc_read = Instant::now();
            self.svc_status = runner::read_status();
            self.svc_log = runner::read_log_tail(256 * 1024);
        }
        ctx.request_repaint_after(Duration::from_secs(1));
    }

    // ----- header ----------------------------------------------------------

    fn header(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("header")
            .frame(egui::Frame::none().fill(bar_bg()).inner_margin(egui::Margin::symmetric(14.0, 10.0)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(tr("PuirkleFTP Server")).size(18.0).strong().color(ACCENT));
                    ui.add_space(14.0);
                    let busy = self.svc_action.is_some();
                    if self.service_active() {
                        let port = self.svc_status.as_ref().map(|s| s.port).unwrap_or(self.config.port);
                        status_dot(ui, ok());
                        ui.label(RichText::new(trf("Running as a Windows service (port {})", &[&port])).color(ok()).strong());
                        ui.add_space(10.0);
                        if ui.add_enabled(!busy, danger_button(tr("■ Stop service"))).clicked() {
                            self.service_command("--stop-service");
                        }
                    } else if self.server.is_some() {
                        status_dot(ui, ok());
                        ui.label(RichText::new(trf("Running on port {}", &[&self.running_port])).color(ok()).strong());
                        ui.add_space(10.0);
                        if ui.add(danger_button(tr("■ Stop server"))).clicked() {
                            self.stop();
                        }
                    } else {
                        status_dot(ui, muted());
                        ui.label(RichText::new(tr("Stopped")).color(muted()).strong());
                        ui.add_space(10.0);
                        if self.svc.installed() {
                            if ui
                                .add_enabled(!busy, accent_button(tr("▶ Start service")))
                                .on_hover_text(tr("The server is installed as a Windows service; this starts it."))
                                .clicked()
                            {
                                self.service_command("--start-service");
                            }
                        } else if ui.add(accent_button(tr("▶ Start server"))).clicked() {
                            self.start(ctx);
                        }
                    }
                    if busy {
                        ui.spinner();
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button(tr("About / Updates")).clicked() {
                            self.updater.check_now(ctx, true);
                        }
                    });
                });
                if let Some(e) = &self.error {
                    ui.label(RichText::new(e).color(err()));
                }
                if let Some(st) = &self.svc_status {
                    if !st.error.is_empty() {
                        ui.label(RichText::new(format!("The service cannot listen: {}", st.error)).color(err()));
                    } else if !st.is_fresh() {
                        ui.label(RichText::new(tr("The service has not reported for a while.")).color(warn()));
                    }
                }
            });
    }

    fn tabs(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("tabs")
            .resizable(false)
            .exact_width(150.0)
            .frame(egui::Frame::none().fill(deep_bg()).inner_margin(10.0))
            .show(ctx, |ui| {
                ui.spacing_mut().item_spacing.y = 8.0;
                for (t, label) in [
                    (Tab::Dashboard, tr("📊  Dashboard")),
                    (Tab::Users, tr("👤  Users")),
                    (Tab::Groups, tr("👥  Groups")),
                    (Tab::History, tr("🕘  History")),
                    (Tab::Shares, tr("🔗  Share links")),
                    (Tab::Settings, tr("⚙  Settings")),
                ] {
                    let sel = self.tab == t;
                    let text = RichText::new(label).size(15.0);
                    if ui
                        .add_sized([130.0, 32.0], egui::SelectableLabel::new(sel, if sel { text.strong() } else { text }))
                        .clicked()
                    {
                        self.tab = t;
                        if t == Tab::History {
                            self.history = super::history::recent(5000);
                        }
                        if t == Tab::Shares {
                            self.shares = super::shares::load();
                        }
                        if t == Tab::Settings {
                            self.update_nginx_include();
                            if self.sftp_fp.is_none() {
                                self.sftp_fp = super::sftpd::fingerprint();
                            }
                            self.draft = self.config.clone();
                            self.fingerprint = config::certificate_fingerprint(&self.config);
                            self.acme_info = acme::cert_info();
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
        let service = self.service_active();
        egui::TopBottomPanel::bottom("log")
            .resizable(true)
            .default_height(170.0)
            .min_height(70.0)
            .show(ctx, |ui| {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(if service { "📜 Log (from the service)" } else { "📜 Log" }).strong());
                    ui.checkbox(&mut self.show_commands, tr("Show FTP commands"));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if !service && ui.button(tr("Clear")).clicked() {
                            self.log.clear();
                        }
                        if service {
                            ui.label(RichText::new(runner::log_file().display().to_string()).small().color(muted()));
                        }
                    });
                });
                ui.separator();
                let lines = self.svc_log.iter().chain(self.log.iter());
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        for l in lines.filter(|l| self.show_commands || l.kind != LogKind::Cmd) {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&l.time).monospace().color(muted()));
                                if l.session > 0 {
                                    ui.label(RichText::new(format!("#{}", l.session)).monospace().color(ACCENT));
                                }
                                if !l.who.is_empty() {
                                    ui.label(RichText::new(&l.who).color(muted()));
                                }
                                let c = match l.kind {
                                    LogKind::Info => info_text(),
                                    LogKind::Ok => ok(),
                                    LogKind::Err => err(),
                                    LogKind::Cmd => cmd_text(),
                                };
                                ui.add(egui::Label::new(RichText::new(&l.text).color(c)).wrap_mode(TextWrapMode::Truncate));
                            });
                        }
                    });
            });
    }

    // ----- dashboard --------------------------------------------------------

    fn dashboard(&mut self, ui: &mut egui::Ui) {
        let service = self.service_active();
        // (sessions, downloaded, uploaded, total sessions, bans, port)
        type Snapshot = (Vec<SessionView>, u64, u64, u64, Vec<(String, u64)>, u16);
        let snap: Option<Snapshot> = if service {
            let st = self.svc_status.clone().unwrap_or_default();
            Some((
                st.sessions.iter().map(|s| s.to_view()).collect(),
                st.bytes_down,
                st.bytes_up,
                st.total_sessions,
                st.bans.iter().map(|b| (b.ip.clone(), b.secs_left)).collect(),
                if st.port > 0 { st.port } else { self.config.port },
            ))
        } else {
            self.server.as_ref().map(|h| {
                let (d, u, t) = h.stats();
                (h.sessions(), d, u, t, h.bans(), self.running_port)
            })
        };
        let Some((sessions, down, up, total, bans, port)) = snap else {
            ui.add_space(30.0);
            ui.vertical_centered(|ui| {
                ui.label(RichText::new(tr("The server is stopped")).size(20.0).strong());
                ui.add_space(6.0);
                if self.config.users.is_empty() {
                    ui.label(tr("1. Add a user on the Users tab (name, password, and the folders they can see)."));
                    ui.label(if self.svc.installed() { "2. Click ▶ Start service." } else { "2. Click ▶ Start server." });
                    ui.label(tr("3. Connect from PuirkleFTP (or any FTP program) to this PC's address."));
                } else if self.svc.installed() {
                    ui.label(tr("Click ▶ Start service at the top to let people connect."));
                } else {
                    ui.label(tr("Click ▶ Start server at the top to let people connect."));
                }
            });
            return;
        };

        if self.fw.needs_opening() {
            egui::Frame::none().fill(warn_banner_bg()).rounding(8.0).inner_margin(10.0).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(tr("Windows Firewall blocks other computers from connecting.")).color(warn()).strong());
                    ui.add_enabled_ui(self.svc_action.is_none(), |ui| {
                        if ui.add(accent_button(tr("Open firewall"))).clicked() {
                            self.service_command("--open-firewall");
                        }
                    });
                });
            });
            ui.add_space(8.0);
        }

        // Speed, averaged over ~1 second.
        let (t0, d0, u0, sd, su) = self.speed;
        let dt = t0.elapsed().as_secs_f64();
        if dt >= 1.0 {
            self.speed = (Instant::now(), down, up, down.saturating_sub(d0) as f64 / dt, up.saturating_sub(u0) as f64 / dt);
        } else {
            self.speed = (t0, d0, u0, sd, su);
        }
        let (_, _, _, speed_down, speed_up) = self.speed;
        ui.ctx().request_repaint_after(Duration::from_millis(500));

        // Where to connect
        egui::Frame::none().fill(pane_bg()).rounding(8.0).inner_margin(12.0).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(tr("Connect to this server with")).strong());
            let tls = match self.config.tls {
                TlsMode::Off => "FTP",
                TlsMode::Allow => "FTP or FTPS",
                TlsMode::Require => "FTPS",
            };
            let mut addrs = vec![format!("This PC:  localhost  port {port}")];
            if let Some(ip) = self.lan_ip {
                if self.config.listen_ip != "127.0.0.1" {
                    addrs.push(format!("Your network:  {ip}  port {port}"));
                }
            }
            if !self.config.external_ip.trim().is_empty() {
                addrs.push(format!("Internet:  {}  port {port} (needs port forwarding on your router)", self.config.external_ip.trim()));
            }
            for a in addrs {
                ui.label(RichText::new(a).monospace());
            }
            ui.label(RichText::new(format!("Protocol: {tls}. Log in with a user from the Users tab.")).color(muted()));
            if self.config.sftp_enabled {
                ui.label(RichText::new(trf("SFTP: the same addresses, port {}", &[&self.config.sftp_port])).monospace());
            }
            if self.config.web_enabled {
                ui.label(RichText::new(trf("Web page: {}", &[&super::shares::base_url(&self.config, self.lan_ip)])).monospace());
            }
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
                egui::Frame::none().fill(pane_bg()).rounding(8.0).inner_margin(10.0).show(ui, |ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(label).small().color(muted()));
                        ui.label(RichText::new(value).size(17.0).strong());
                    });
                });
            }
        });
        ui.add_space(8.0);
        ui.label(RichText::new(tr("Connected users")).strong());
        let mut kick = None;
        egui::Frame::none().fill(pane_bg()).rounding(8.0).inner_margin(8.0).show(ui, |ui| {
            ui.set_width(ui.available_width());
            if sessions.is_empty() {
                ui.label(RichText::new(tr("Nobody is connected.")).color(muted()));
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
                            ui.label(RichText::new(tr("idle")).color(muted()));
                        }
                    }
                    if ui.small_button(tr("Kick")).on_hover_text(tr("Disconnect this user")).clicked() {
                        kick = Some(s.id);
                    }
                    ui.end_row();
                }
            });
        });

        ui.add_space(8.0);
        ui.label(RichText::new(tr("Banned addresses")).strong());
        let mut unban = None;
        egui::Frame::none().fill(pane_bg()).rounding(8.0).inner_margin(8.0).show(ui, |ui| {
            ui.set_width(ui.available_width());
            if bans.is_empty() {
                ui.label(RichText::new(tr("Nobody is banned. Addresses are banned after too many wrong passwords (see Settings).")).color(muted()));
                return;
            }
            egui::Grid::new("bans").striped(true).num_columns(3).spacing([18.0, 6.0]).show(ui, |ui| {
                for (ip, secs) in &bans {
                    ui.label(RichText::new(ip).monospace());
                    ui.label(format!("{} left", fmt_age(Duration::from_secs(*secs))));
                    if ui.small_button(tr("Unban")).on_hover_text(tr("Let this address connect again")).clicked() {
                        unban = Some(ip.clone());
                    }
                    ui.end_row();
                }
            });
        });

        if service {
            if let Some(id) = kick {
                if let Err(e) = runner::send_control(|c| c.kick.push(id)) {
                    self.info(LogKind::Err, format!("Could not ask the service: {e}"));
                }
            }
            if let Some(ip) = unban {
                if let Err(e) = runner::send_control(|c| c.unban.push(ip)) {
                    self.info(LogKind::Err, format!("Could not ask the service: {e}"));
                }
            }
        } else if let Some(h) = &self.server {
            if let Some(id) = kick {
                h.kick(id);
            }
            if let Some(ip) = unban {
                h.unban(&ip);
            }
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
                ui.label(RichText::new(tr("Users")).strong());
                egui::Frame::none().fill(pane_bg()).rounding(6.0).inner_margin(6.0).show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(300.0)
                        .min_scrolled_height(220.0)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            if self.config.users.is_empty() {
                                ui.label(RichText::new(tr("No users yet.\nClick ➕ Add user.")).color(muted()));
                            }
                            for (i, u) in self.config.users.iter().enumerate() {
                                let mut text = RichText::new(format!("👤 {}", u.name));
                                if !u.enabled {
                                    text = text.color(muted()).strikethrough();
                                }
                                if ui.selectable_label(self.user_sel == Some(i), text).clicked() {
                                    pick = Some(i);
                                }
                            }
                        });
                });
                ui.horizontal(|ui| {
                    if ui.button(tr("➕ Add user")).clicked() {
                        add = true;
                    }
                    if ui.add_enabled(self.user_sel.is_some(), egui::Button::new(tr("🗑 Remove"))).clicked() {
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
            // Measure the user's disk use in the background (big folders take a while).
            let u = self.user_edit.clone();
            let mounts = self.config.effective_mounts(&u);
            let (tx, rx) = std::sync::mpsc::channel();
            let ctx = ui.ctx().clone();
            std::thread::spawn(move || {
                let _ = tx.send((u.name, super::ftpd::disk_usage(&mounts)));
                ctx.request_repaint();
            });
            self.usage = None;
            self.usage_rx = Some(rx);
        }
        if let Some(r) = self.usage_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.usage = Some(r);
            self.usage_rx = None;
        }
        if add {
            self.user_sel = None;
            let docs = dirs::document_dir().or_else(dirs::home_dir).map(|p| p.display().to_string()).unwrap_or_default();
            self.user_edit = User {
                name: format!("user{}", self.config.users.len() + 1),
                mounts: vec![Mount { virtual_path: "/".into(), real_path: docs, can_delete: true, ..Mount::default() }],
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
        ui.label(RichText::new(tr(if editing_existing { "Edit user" } else { "New user" })).strong());
        ui.add_space(4.0);
        let u = &mut self.user_edit;
        let groups = &self.config.groups;
        egui::Grid::new("user_form").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
            ui.label(tr("User name"));
            ui.add(egui::TextEdit::singleline(&mut u.name).desired_width(260.0));
            ui.end_row();

            ui.label(tr("Password"));
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.new_password)
                        .password(!self.show_new_password)
                        .hint_text(tr(if u.has_password() { "(unchanged)" } else { "type a password" }))
                        .desired_width(220.0),
                );
                if ui.small_button(tr("👁")).on_hover_text(tr("Show / hide")).clicked() {
                    self.show_new_password = !self.show_new_password;
                }
            });
            ui.end_row();

            ui.label(tr("Group"));
            let shown = if u.group.trim().is_empty() { tr("(no group)").to_string() } else { u.group.clone() };
            egui::ComboBox::from_id_salt("user_group").selected_text(shown).width(200.0).show_ui(ui, |ui| {
                ui.selectable_value(&mut u.group, String::new(), tr("(no group)"));
                for g in groups {
                    ui.selectable_value(&mut u.group, g.name.clone(), &g.name);
                }
            });
            ui.end_row();

            ui.label(tr("Speed limit"));
            ui.horizontal(|ui| {
                ui.label(tr("⬇"));
                speed_field(ui, &mut u.max_down_kbps);
                ui.label(tr("⬆"));
                speed_field(ui, &mut u.max_up_kbps);
                ui.label(RichText::new(tr("0 = use the group's limit (or none)")).small().color(muted()));
            });
            ui.end_row();

            ui.label(tr("Disk quota"));
            ui.horizontal(|ui| {
                ui.add(egui::DragValue::new(&mut u.quota_mb).range(0..=100_000_000).suffix(" MB"));
                ui.label(RichText::new(tr("0 = use the group's quota (or none)")).small().color(muted()));
            });
            ui.end_row();
            if let Some((name, used)) = self.usage.as_ref().filter(|(n, _)| n.eq_ignore_ascii_case(&u.name)) {
                let _ = name;
                ui.label(tr(""));
                ui.label(RichText::new(trf("Now using {} in the folders this user can upload to", &[&crate::server::human_size(*used)])).small().color(muted()));
                ui.end_row();
            }

            ui.label(tr("Two-factor login"));
            ui.vertical(|ui| {
                if u.totp_secret.is_empty() {
                    if ui.button(tr("🔐 Turn on…")).clicked() {
                        u.totp_secret = super::totp::new_secret();
                    }
                    ui.label(RichText::new(tr("Also asks for a 6-digit code from a phone app.")).small().color(muted()));
                } else {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(tr("On")).color(ok()).strong());
                        if ui.button(tr("Turn off")).clicked() {
                            u.totp_secret.clear();
                        }
                    });
                }
            });
            ui.end_row();
            if !u.totp_secret.is_empty() {
                ui.label(tr(""));
                ui.horizontal(|ui| {
                    let name = if u.name.trim().is_empty() { "user" } else { u.name.trim() };
                    qr_code(ui, &super::totp::otpauth_uri(&u.totp_secret, name, "PuirkleFTP Server"), 150.0);
                    ui.vertical(|ui| {
                        ui.set_max_width(300.0);
                        ui.label(RichText::new(tr("Scan this with Google Authenticator, Microsoft Authenticator, 2FAS or a similar app, then click 💾 Save user.")).small());
                        ui.label(RichText::new(grouped(&u.totp_secret)).monospace().small());
                        ui.label(
                            RichText::new(tr("FTP: type the code right after the password (password123456). SFTP and the web page ask for it."))
                                .small()
                                .color(muted()),
                        );
                    });
                });
                ui.end_row();
            }

            ui.label(tr(""));
            ui.checkbox(&mut u.enabled, tr("Account enabled"));
            ui.end_row();
        });

        ui.add_space(6.0);
        ui.label(RichText::new(tr("Folders")).strong());
        mounts_editor(ui, "user_mounts", &mut u.mounts);
        let group = groups.iter().find(|g| !u.group.is_empty() && g.name.eq_ignore_ascii_case(&u.group));
        if let Some(g) = group {
            if !g.mounts.is_empty() {
                let list: Vec<&str> = g.mounts.iter().map(|m| m.virtual_path.as_str()).collect();
                ui.label(
                    RichText::new(format!("Also gets the folders of group {}: {}", g.name, list.join(", ")))
                        .small()
                        .color(muted()),
                );
            }
        } else if !u.group.is_empty() {
            ui.label(RichText::new(format!("⚠ The group \"{}\" does not exist any more.", u.group)).color(warn()));
        }
        if u.mounts.is_empty() && group.map_or(true, |g| g.mounts.is_empty()) {
            ui.label(RichText::new(tr("⚠ This user has no folders yet, so they cannot log in.")).color(warn()));
        }
        let no_password = !u.has_password() && self.new_password.is_empty();
        if no_password {
            ui.label(RichText::new(tr("⚠ Without a password anyone can log in as this user.")).color(warn()));
        }
        ui.label(
            RichText::new(tr("The user cannot go above these folders. If nothing is shown as \"/\", the top level just lists the folders."))
                .small()
                .color(muted()),
        );
        ui.add_space(8.0);
        if ui.add(accent_button(tr("💾 Save user"))).clicked() {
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
            } else if let Err(e) = clean_mounts(&mut u.mounts) {
                self.info(LogKind::Err, e);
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

    // ----- groups ----------------------------------------------------------

    fn groups(&mut self, ui: &mut egui::Ui) {
        let mut pick = None;
        let mut add = false;
        let mut remove = false;
        ui.horizontal_top(|ui| {
            ui.vertical(|ui| {
                ui.set_width(200.0);
                ui.label(RichText::new(tr("Groups")).strong());
                egui::Frame::none().fill(pane_bg()).rounding(6.0).inner_margin(6.0).show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(300.0)
                        .min_scrolled_height(220.0)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            if self.config.groups.is_empty() {
                                ui.label(RichText::new(tr("No groups yet.\nGroups give several users the same folders and speed limits.")).color(muted()));
                            }
                            for (i, g) in self.config.groups.iter().enumerate() {
                                if ui.selectable_label(self.group_sel == Some(i), format!("👥 {}", g.name)).clicked() {
                                    pick = Some(i);
                                }
                            }
                        });
                });
                ui.horizontal(|ui| {
                    if ui.button(tr("➕ Add group")).clicked() {
                        add = true;
                    }
                    if ui.add_enabled(self.group_sel.is_some(), egui::Button::new(tr("🗑 Remove"))).clicked() {
                        remove = true;
                    }
                });
            });
            ui.separator();
            ui.vertical(|ui| self.group_form(ui));
        });

        if let Some(i) = pick {
            self.group_sel = Some(i);
            self.group_edit = self.config.groups[i].clone();
        }
        if add {
            self.group_sel = None;
            self.group_edit = Group { name: format!("group{}", self.config.groups.len() + 1), ..Group::default() };
        }
        if remove {
            if let Some(i) = self.group_sel.take() {
                let g = self.config.groups.remove(i);
                for u in &mut self.config.users {
                    if u.group.eq_ignore_ascii_case(&g.name) {
                        u.group.clear();
                    }
                }
                self.save_config();
                self.info(LogKind::Info, format!("Removed group {}", g.name));
                self.group_edit = Group::default();
            }
        }
    }

    fn group_form(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new(tr(if self.group_sel.is_some() { "Edit group" } else { "New group" })).strong());
        ui.add_space(4.0);
        let g = &mut self.group_edit;
        egui::Grid::new("group_form").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
            ui.label(tr("Group name"));
            ui.add(egui::TextEdit::singleline(&mut g.name).desired_width(260.0));
            ui.end_row();
            ui.label(tr("Speed limit"));
            ui.horizontal(|ui| {
                ui.label(tr("⬇"));
                speed_field(ui, &mut g.max_down_kbps);
                ui.label(tr("⬆"));
                speed_field(ui, &mut g.max_up_kbps);
                ui.label(RichText::new(tr("per transfer, 0 = no limit")).small().color(muted()));
            });
            ui.end_row();
            ui.label(tr("Disk quota"));
            ui.horizontal(|ui| {
                ui.add(egui::DragValue::new(&mut g.quota_mb).range(0..=100_000_000).suffix(" MB"));
                ui.label(RichText::new(tr("for each member, 0 = none")).small().color(muted()));
            });
            ui.end_row();
        });
        ui.add_space(6.0);
        ui.label(RichText::new(tr("Folders for everyone in this group")).strong());
        mounts_editor(ui, "group_mounts", &mut g.mounts);
        let old_name = self.group_sel.map(|i| self.config.groups[i].name.clone());
        let members: Vec<&str> = self
            .config
            .users
            .iter()
            .filter(|u| old_name.as_deref().is_some_and(|n| u.group.eq_ignore_ascii_case(n)))
            .map(|u| u.name.as_str())
            .collect();
        ui.label(
            RichText::new(if members.is_empty() {
                "No users in this group yet. Pick the group on the Users tab.".to_string()
            } else {
                format!("Members: {}", members.join(", "))
            })
            .small()
            .color(muted()),
        );
        ui.label(
            RichText::new(tr("A user's own folders and speed limits win over the group's when both are set."))
                .small()
                .color(muted()),
        );
        ui.add_space(8.0);
        if ui.add(accent_button(tr("💾 Save group"))).clicked() {
            let mut g = self.group_edit.clone();
            g.name = g.name.trim().to_string();
            let clash = self
                .config
                .groups
                .iter()
                .enumerate()
                .any(|(i, o)| o.name.eq_ignore_ascii_case(&g.name) && Some(i) != self.group_sel);
            if g.name.is_empty() {
                self.info(LogKind::Err, "Group names cannot be empty.");
            } else if clash {
                self.info(LogKind::Err, format!("There is already a group called {}.", g.name));
            } else if let Err(e) = clean_mounts(&mut g.mounts) {
                self.info(LogKind::Err, e);
            } else {
                // Renaming a group keeps its members.
                if let Some(old) = &old_name {
                    for u in &mut self.config.users {
                        if u.group.eq_ignore_ascii_case(old) {
                            u.group = g.name.clone();
                        }
                    }
                }
                match self.group_sel {
                    Some(i) => self.config.groups[i] = g.clone(),
                    None => {
                        self.config.groups.push(g.clone());
                        self.group_sel = Some(self.config.groups.len() - 1);
                    }
                }
                self.group_edit = g.clone();
                if let Some(i) = self.user_sel {
                    self.user_edit.group = self.config.users[i].group.clone();
                }
                self.save_config();
                self.info(LogKind::Ok, format!("Saved group {}", g.name));
            }
        }
    }

    // ----- settings --------------------------------------------------------

    fn settings(&mut self, ui: &mut egui::Ui) {
        let mut fetch_now = false;
        self.poll_acme(ui.ctx());
        let d = &mut self.draft;
        egui::Grid::new("settings").num_columns(2).spacing([14.0, 10.0]).show(ui, |ui| {
            ui.label(tr("Port"));
            ui.horizontal(|ui| {
                ui.add(egui::DragValue::new(&mut d.port).range(1..=65535));
                ui.label(RichText::new(tr("21 is the normal FTP port")).small().color(muted()));
            });
            ui.end_row();

            ui.label(tr("Who can connect"));
            egui::ComboBox::from_id_salt("listen")
                .selected_text(tr(if d.listen_ip == "127.0.0.1" { "Only this PC" } else { "Any computer on the network" }))
                .width(260.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut d.listen_ip, "0.0.0.0".to_string(), tr("Any computer on the network"));
                    ui.selectable_value(&mut d.listen_ip, "127.0.0.1".to_string(), tr("Only this PC"));
                });
            ui.end_row();

            ui.label(tr("Encryption"));
            ui.vertical(|ui| {
                for m in TlsMode::ALL {
                    ui.radio_value(&mut d.tls, m, m.label());
                }
            });
            ui.end_row();

            ui.label(tr("Certificate"));
            ui.vertical(|ui| {
                let le = acme::usable(&self.config);
                if le {
                    ui.label(
                        RichText::new(tr("Let's Encrypt (trusted). In PuirkleFTP choose \"FTPS\" and connect with the domain name."))
                            .small()
                            .color(ok()),
                    );
                } else {
                    ui.label(
                        RichText::new(tr("Self-signed, made automatically. In PuirkleFTP choose \"FTPS (allow self-signed)\"."))
                            .small()
                            .color(muted()),
                    );
                }
                if let Some(fp) = &self.fingerprint {
                    ui.label(RichText::new(format!("SHA-256: {fp}")).small().monospace());
                }
                if !le && ui.button(tr("Make a new self-signed certificate")).clicked() {
                    match config::regenerate_certificate() {
                        Ok(()) => {
                            self.fingerprint = config::certificate_fingerprint(&self.config);
                            self.log.push(log_event(LogKind::Ok, "New certificate created (used after the server restarts)"));
                        }
                        Err(e) => self.error = Some(e),
                    }
                }
            });
            ui.end_row();

            ui.label(tr("Let's Encrypt"));
            ui.vertical(|ui| {
                ui.label(
                    RichText::new(
                        tr("A free certificate that every FTP program trusts, so nobody has to accept a warning. \
                         Needs a domain name that points to this server, with port 80 reaching this PC \
                         (Let's Encrypt checks the domain there). It is renewed automatically. If nginx or \
                         another web server already uses port 80, choose below how it passes the check on."),
                    )
                    .small()
                    .color(muted()),
                );
                ui.horizontal(|ui| {
                    ui.label(tr("Domain"));
                    ui.add(egui::TextEdit::singleline(&mut d.acme_domain).hint_text(tr("ftp.example.com")).desired_width(220.0));
                });
                if !d.acme_domain.trim().is_empty() {
                    if let Some(p) = acme::domain_problem(&d.acme_domain) {
                        ui.label(RichText::new(p).small().color(warn()));
                    }
                }
                ui.horizontal(|ui| {
                    ui.label(tr("E-mail"));
                    ui.add(
                        egui::TextEdit::singleline(&mut d.acme_email)
                            .hint_text(tr("optional, for expiry warnings"))
                            .desired_width(220.0),
                    );
                });
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(&mut d.acme_agreed, tr("I agree to the"));
                    ui.hyperlink_to("Let's Encrypt Subscriber Agreement", acme::SUBSCRIBER_AGREEMENT);
                });
                ui.label(RichText::new(tr("How Let's Encrypt's check on port 80 reaches this program:")).small());
                ui.radio_value(&mut d.acme_check, AcmeCheck::Port, tr("This program answers it itself, on port"));
                if d.acme_check == AcmeCheck::Port {
                    ui.horizontal(|ui| {
                        ui.add_space(24.0);
                        ui.add(egui::DragValue::new(&mut d.acme_http_port).range(1..=65535));
                        if d.acme_http_port == 80 {
                            ui.label(RichText::new(tr("80 = straight from the internet")).small().color(muted()));
                        } else {
                            ui.label(RichText::new(tr("nginx (or the router) must pass port 80 on to this port")).small().color(muted()));
                        }
                    });
                    if d.acme_http_port != 80 {
                        ui.label(
                            RichText::new(tr("Without nginx: forward the router's outside port 80 to this PC's port above."))
                                .small()
                                .color(muted()),
                        );
                    }
                }
                ui.radio_value(&mut d.acme_check, AcmeCheck::Folder, tr("nginx (or another web server) serves it from a folder: just paste the line below"));
                if d.acme_check == AcmeCheck::Folder {
                    ui.horizontal(|ui| {
                        ui.add_space(24.0);
                        ui.add(egui::TextEdit::singleline(&mut d.acme_webroot).hint_text(tr("Empty = PuirkleFTP's own folder (recommended)")).desired_width(220.0));
                        if ui.button(tr("Browse…")).clicked() {
                            if let Some(f) = rfd::FileDialog::new().pick_folder() {
                                d.acme_webroot = f.display().to_string();
                            }
                        }
                    });
                    ui.label(
                        RichText::new(tr("Leave the folder empty: the include line already points nginx at PuirkleFTP's own folder, so nothing else needs setting. Choose a folder only if your web server must serve its own."))
                            .small()
                            .color(muted()),
                    );
                }
                if acme::uses_nginx(d) {
                    ui.label(RichText::new(tr("With nginx, paste ONE of these lines once into nginx.conf, then reload nginx:")).small());
                    Self::snippet_box(
                        ui,
                        tr("If nginx has no server block for this domain yet: inside http { }, next to the other server blocks"),
                        &acme::nginx_include_line(true),
                    );
                    Self::snippet_box(
                        ui,
                        tr("If nginx already has a server block for this domain on port 80: inside that server { } block"),
                        &acme::nginx_include_line(false),
                    );
                    ui.label(
                        RichText::new(tr("PuirkleFTP Server keeps these files up to date. After changing the domain, port or folder here, save and reload nginx."))
                            .small()
                            .color(muted()),
                    );
                }
                if let Some(i) = &self.acme_info {
                    let left = i.days_left();
                    let text = format!(
                        "Certificate for {} from {}: {}",
                        i.names.join(", "),
                        if i.issuer.is_empty() { "Let's Encrypt" } else { &i.issuer },
                        if left >= 0 { format!("{left} days left") } else { "expired".into() }
                    );
                    ui.label(RichText::new(text).small().color(if left > 7 { ok() } else { warn() }));
                }
                let saved = self.config.acme_domain == d.acme_domain
                    && self.config.acme_agreed == d.acme_agreed
                    && self.config.acme_email == d.acme_email
                    && self.config.acme_check == d.acme_check
                    && self.config.acme_http_port == d.acme_http_port
                    && self.config.acme_webroot == d.acme_webroot;
                let busy = self.acme_job.is_some() || acme::busy();
                ui.horizontal(|ui| {
                    let ready = saved && d.acme_agreed && acme::domain_problem(&d.acme_domain).is_none() && !busy;
                    if ui.add_enabled(ready, egui::Button::new(tr("Get certificate now"))).clicked() {
                        fetch_now = true;
                    }
                    if busy {
                        ui.spinner();
                        ui.label(RichText::new(tr("Working… see the log below")).small().color(muted()));
                    }
                });
                if !saved {
                    ui.label(RichText::new(tr("Save the settings first.")).small().color(muted()));
                }
            });
            ui.end_row();

            ui.label(tr("Passive ports"));
            ui.horizontal(|ui| {
                ui.add(egui::DragValue::new(&mut d.passive_min).range(1024..=65535));
                ui.label(tr("to"));
                ui.add(egui::DragValue::new(&mut d.passive_max).range(1024..=65535));
            });
            ui.end_row();

            ui.label(tr("Public IP (optional)"));
            ui.vertical(|ui| {
                ui.add(egui::TextEdit::singleline(&mut d.external_ip).hint_text(tr("only for access from the internet")).desired_width(260.0));
                ui.label(
                    RichText::new(tr("If people connect from the internet, forward the port and the passive ports on your router."))
                        .small()
                        .color(muted()),
                );
            });
            ui.end_row();

            ui.label(tr("Max connections"));
            ui.add(egui::DragValue::new(&mut d.max_connections).range(1..=1000));
            ui.end_row();

            ui.label(tr("Speed limit for everyone"));
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(tr("⬇ Downloads"));
                    speed_field(ui, &mut d.max_down_kbps);
                    ui.label(tr("⬆ Uploads"));
                    speed_field(ui, &mut d.max_up_kbps);
                });
                ui.label(RichText::new(tr("Shared by all users together. 0 = no limit.")).small().color(muted()));
            });
            ui.end_row();

            ui.label(tr("Wrong passwords"));
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(tr("Ban an address after"));
                    ui.add(egui::DragValue::new(&mut d.ban_after_failed).range(0..=1000));
                    ui.label(tr("failed logins within"));
                    ui.add(egui::DragValue::new(&mut d.ban_window_minutes).range(1..=10_000).suffix(" min"));
                });
                ui.horizontal(|ui| {
                    ui.label(tr("for"));
                    ui.add(egui::DragValue::new(&mut d.ban_minutes).range(1..=1_000_000).suffix(" min"));
                    ui.label(RichText::new(tr("Set the count to 0 to never ban.")).small().color(muted()));
                });
            });
            ui.end_row();

            ui.label(tr("Blocked addresses"));
            ip_list_editor(ui, "deny_new", &mut d.deny_ips, &mut self.new_deny);
            ui.end_row();

            ui.label(tr("Only allow"));
            ui.vertical(|ui| {
                ip_list_editor(ui, "allow_new", &mut d.allow_ips, &mut self.new_allow);
                ui.label(
                    RichText::new(tr("Leave empty to allow everyone. If you add any, only those addresses can connect."))
                        .small()
                        .color(muted()),
                );
                if !d.allow_ips.is_empty() && !d.allow_ips.iter().any(|r| IpRule::parse(r).is_some_and(|r| r.matches([127, 0, 0, 1].into()))) {
                    ui.label(RichText::new(tr("⚠ This PC (127.0.0.1) is not in the list.")).color(warn()));
                }
            });
            ui.end_row();

            ui.label(tr("SFTP"));
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.checkbox(&mut d.sftp_enabled, tr("Also offer SFTP (file transfer over SSH) on port"));
                    ui.add(egui::DragValue::new(&mut d.sftp_port).range(1..=65535));
                });
                if let Some(fp) = &self.sftp_fp {
                    ui.label(RichText::new(trf("Server key: {}", &[fp])).small().monospace().color(muted()));
                }
            });
            ui.end_row();

            ui.label(tr("Web page"));
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.checkbox(&mut d.web_enabled, tr("Web page for users and share links, on port"));
                    ui.add(egui::DragValue::new(&mut d.web_port).range(1..=65535));
                });
                ui.add_enabled_ui(d.web_enabled, |ui| {
                    ui.add_enabled(d.tls != TlsMode::Off, egui::Checkbox::new(&mut d.web_https, tr("Use HTTPS (the server's certificate)")));
                    ui.checkbox(&mut d.web_users, tr("Users can sign in to see and download their files and make share links"));
                    ui.horizontal(|ui| {
                        ui.label(tr("Public address"));
                        ui.add(egui::TextEdit::singleline(&mut d.public_url).hint_text(tr("e.g. https://ftp.example.com:8080 (for share links)")).desired_width(280.0));
                    });
                });
            });
            ui.end_row();

            ui.label(tr("Allowed domain names"));
            ui.vertical(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut d.allowed_hosts)
                        .hint_text(tr("empty = any, e.g. ftp.example.com; *.files.example.com"))
                        .desired_width(360.0),
                );
                ui.label(
                    RichText::new(tr("Only people who connect with one of these names get in, e.g. ftp.example.com but not example.com. Checked for FTPS, the web page, and FTP programs that send the HOST command. The Let's Encrypt domain is always allowed, and the nginx site file answers only these names."))
                        .small()
                        .color(muted()),
                );
                ui.add_enabled(
                    !d.allowed_hosts.trim().is_empty(),
                    egui::Checkbox::new(
                        &mut d.refuse_unnamed,
                        tr("Also refuse connections that give no name (by IP address, plain FTP, SFTP), since they cannot be checked"),
                    ),
                );
            });
            ui.end_row();

            ui.label(tr("Upload rules"));
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(tr("Never allow"));
                    ui.add(egui::TextEdit::singleline(&mut d.upload_block).hint_text(tr("e.g. *.exe; *.bat; *.cmd")).desired_width(240.0));
                });
                ui.horizontal(|ui| {
                    ui.label(tr("Only allow"));
                    ui.add(egui::TextEdit::singleline(&mut d.upload_only).hint_text(tr("empty = any file, e.g. *.jpg; *.pdf")).desired_width(240.0));
                });
                ui.horizontal(|ui| {
                    ui.label(tr("Largest file"));
                    ui.add(egui::DragValue::new(&mut d.max_upload_mb).range(0..=10_000_000).suffix(" MB"));
                    ui.label(RichText::new(tr("0 = any size")).small().color(muted()));
                });
                ui.label(RichText::new(tr("Names are matched without caring about capitals; * means anything. Renaming into a blocked name is refused too.")).small().color(muted()));
            });
            ui.end_row();

            ui.label(tr("Transfer history"));
            ui.checkbox(&mut d.keep_history, tr("Keep a list of uploads, downloads and deletes (History tab)"));
            ui.end_row();

            ui.label(tr("Welcome message"));
            ui.add(egui::TextEdit::singleline(&mut d.welcome).desired_width(320.0));
            ui.end_row();

            ui.label(tr(""));
            ui.checkbox(&mut d.start_on_launch, tr("Start the server when this program opens"));
            ui.end_row();
            ui.label(tr(""));
            ui.checkbox(&mut d.check_updates, tr("Check for updates at startup"));
            ui.end_row();
        });
        ui.add_space(10.0);
        let network_changed = self.draft.port != self.config.port
            || self.draft.listen_ip != self.config.listen_ip
            || self.draft.tls != self.config.tls
            || self.draft.sftp_enabled != self.config.sftp_enabled
            || self.draft.sftp_port != self.config.sftp_port
            || self.draft.web_enabled != self.config.web_enabled
            || self.draft.web_port != self.config.web_port
            || self.draft.web_https != self.config.web_https;
        let service = self.service_active();
        ui.horizontal(|ui| {
            if ui.add(accent_button(tr("💾 Save settings"))).clicked() {
                let users = std::mem::take(&mut self.config.users);
                let groups = std::mem::take(&mut self.config.groups);
                self.config = self.draft.clone();
                self.config.users = users;
                self.config.groups = groups;
                if self.config.passive_min > self.config.passive_max {
                    std::mem::swap(&mut self.config.passive_min, &mut self.config.passive_max);
                }
                self.save_config();
                self.draft = self.config.clone();
                self.info(LogKind::Ok, tr(if service { "Settings saved; the service picks them up in a moment" } else { "Settings saved" }));
                if network_changed && self.server.is_some() {
                    self.info(LogKind::Info, "Restarting the server to use the new port / encryption settings…");
                    self.stop();
                    self.start(ui.ctx());
                }
            }
            if ui.button(tr("Undo changes")).clicked() {
                self.draft = self.config.clone();
            }
        });
        if network_changed && (self.server.is_some() || service) {
            ui.label(RichText::new(tr("Saving restarts the server; connected users will be disconnected.")).color(warn()));
        }
        ui.add_space(6.0);
        ui.label(
            RichText::new(format!("Settings file: {}", config::config_file().display()))
                .small()
                .color(muted()),
        );
        if fetch_now {
            self.fetch_certificate(ui.ctx());
        }
        ui.add_space(14.0);
        self.web_admin_section(ui);
        ui.add_space(14.0);
        self.alerts_section(ui);
        ui.add_space(14.0);
        self.appearance_section(ui);
        ui.add_space(14.0);
        self.window_password_section(ui);
        ui.add_space(14.0);
        self.firewall_section(ui);
        ui.add_space(14.0);
        self.service_section(ui);
        ui.add_space(14.0);
        let mut on = crate::shortcut::is_present(START_MENU_NAME);
        if !crate::update::installed()
            && ui
                .checkbox(&mut on, tr("Show PuirkleFTP Server in the Start menu and Windows Search"))
                .changed()
        {
            let r = if on {
                crate::shortcut::add(START_MENU_NAME, "PuirkleFTP Server - share folders over FTP / FTPS", true)
            } else {
                crate::shortcut::remove(START_MENU_NAME)
            };
            match r {
                Ok(()) if on => self.info(LogKind::Ok, "Added to the Start menu. Type \"PuirkleFTP\" in Windows Search to find it."),
                Ok(()) => self.info(LogKind::Ok, "Removed from the Start menu."),
                Err(e) => self.info(LogKind::Err, format!("Could not change the Start menu shortcut: {e}")),
            }
        }
    }

    /// Keep nginx-letsencrypt.conf in step with the saved settings.
    fn update_nginx_include(&mut self) {
        if !acme::uses_nginx(&self.config) {
            return;
        }
        match acme::write_nginx_include(&self.config) {
            Ok(true) => self.info(LogKind::Info, trf("{} updated; reload nginx", &[&config::config_dir().join("nginx-letsencrypt*.conf").display()])),
            Ok(false) => {}
            Err(e) => self.info(LogKind::Err, e),
        }
    }

    /// A few lines of configuration to copy, with a Copy button.
    fn snippet_box(ui: &mut egui::Ui, intro: &str, text: &str) {
        ui.label(RichText::new(intro).small().color(muted()));
        egui::Frame::none().fill(pane_bg()).rounding(6.0).inner_margin(8.0).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(text).monospace().small());
                if ui.small_button(tr("📋 Copy")).clicked() {
                    ui.ctx().copy_text(text.to_string());
                }
            });
        });
    }

    fn web_admin_section(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new(tr("Web page administrator")).strong());
        egui::Frame::none().fill(pane_bg()).rounding(8.0).inner_margin(12.0).show(ui, |ui| {
            ui.set_width(ui.available_width());
            let has = self.config.has_web_admin();
            ui.label(
                RichText::new(tr("With a password set, you can sign in to the web page as administrator to see connections, kick users, unban addresses, turn accounts on or off, and see the history and all share links."))
                    .color(muted()),
            );
            ui.add_space(6.0);
            egui::Grid::new("web_admin").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
                ui.label(tr(if has { "New password" } else { "Password" }));
                ui.add(egui::TextEdit::singleline(&mut self.adm_pw).password(true).desired_width(220.0));
                ui.end_row();
                ui.label(tr("Type it again"));
                ui.add(egui::TextEdit::singleline(&mut self.adm_pw2).password(true).desired_width(220.0));
                ui.end_row();
            });
            if !self.adm_pw2.is_empty() && self.adm_pw != self.adm_pw2 {
                ui.label(RichText::new(tr("The two passwords are different.")).color(warn()));
            }
            ui.horizontal(|ui| {
                let ok = self.adm_pw.len() >= 8 && self.adm_pw == self.adm_pw2;
                if ui
                    .add_enabled(ok, accent_button(tr(if has { "Change password" } else { "Set password" })))
                    .on_disabled_hover_text(tr("At least 8 characters"))
                    .clicked()
                {
                    let pw = std::mem::take(&mut self.adm_pw);
                    self.adm_pw2.clear();
                    self.config.set_web_admin_password(&pw);
                    self.save_config();
                    self.info(LogKind::Ok, tr("Web administrator password saved"));
                }
                if has && ui.add(danger_button(tr("Remove password"))).clicked() {
                    self.config.set_web_admin_password("");
                    self.config.web_admin_totp.clear();
                    self.save_config();
                    self.info(LogKind::Ok, tr("Web administrator sign-in turned off"));
                }
            });
            if has {
                ui.add_space(6.0);
                if self.config.web_admin_totp.is_empty() {
                    if ui.button(tr("🔐 Turn on two-factor login for the administrator")).clicked() {
                        self.config.web_admin_totp = super::totp::new_secret();
                        self.save_config();
                    }
                } else {
                    ui.horizontal(|ui| {
                        qr_code(ui, &super::totp::otpauth_uri(&self.config.web_admin_totp, "admin", "PuirkleFTP Server"), 140.0);
                        ui.vertical(|ui| {
                            ui.label(RichText::new(tr("Two-factor login is on. Scan this with your authenticator app.")).small());
                            ui.label(RichText::new(grouped(&self.config.web_admin_totp)).monospace().small());
                            if ui.button(tr("Turn off")).clicked() {
                                self.config.web_admin_totp.clear();
                                self.save_config();
                            }
                        });
                    });
                }
            }
            self.draft.web_admin_salt = self.config.web_admin_salt.clone();
            self.draft.web_admin_hash = self.config.web_admin_hash.clone();
            self.draft.web_admin_totp = self.config.web_admin_totp.clone();
        });
    }

    fn shares_tab(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new(tr("Share links")).strong().size(16.0));
        ui.label(
            RichText::new(tr("Anyone with a link can download that one file from the web page. Users can make links for their own files on the web page."))
                .color(muted()),
        );
        if !self.config.web_enabled {
            ui.label(RichText::new(tr("⚠ The web page is off. Turn it on under Settings, or links will not open.")).color(warn()));
        }
        ui.add_space(6.0);
        egui::Frame::none().fill(pane_bg()).rounding(8.0).inner_margin(10.0).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(tr("Ends after"));
                ui.add(egui::DragValue::new(&mut self.share_days).range(0..=3650).suffix(tr(" days")));
                ui.label(tr("Most downloads"));
                ui.add(egui::DragValue::new(&mut self.share_max).range(0..=1_000_000));
                ui.label(tr("Password"));
                ui.add(egui::TextEdit::singleline(&mut self.share_pw).password(true).hint_text(tr("optional")).desired_width(120.0));
                if ui.add(accent_button(tr("📄 Share a file on this PC…"))).clicked() {
                    if let Some(f) = rfd::FileDialog::new().pick_file() {
                        let shown = f.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                        match super::shares::create("", &f.display().to_string(), &shown, self.share_days, self.share_max, &self.share_pw) {
                            Ok(s) => {
                                let link = super::shares::link(&super::shares::base_url(&self.config, self.lan_ip), &s.token);
                                ui.ctx().copy_text(link.clone());
                                self.info(LogKind::Ok, trf("Link copied: {}", &[&link]));
                                self.share_pw.clear();
                                self.shares = super::shares::load();
                            }
                            Err(e) => self.info(LogKind::Err, e),
                        }
                    }
                }
            });
            ui.label(RichText::new(tr("0 days = never ends, 0 downloads = no limit.")).small().color(muted()));
        });
        ui.add_space(8.0);
        if self.shares.is_empty() {
            ui.label(RichText::new(tr("No share links yet.")).color(muted()));
            return;
        }
        let base = super::shares::base_url(&self.config, self.lan_ip);
        let now = chrono::Utc::now().timestamp();
        let mut remove = None;
        let mut copy = None;
        egui::Grid::new("shares").striped(true).num_columns(6).spacing([12.0, 6.0]).show(ui, |ui| {
            for h in ["File", "Made by", "Ends", "Downloads", "", ""] {
                ui.label(RichText::new(tr(h)).strong());
            }
            ui.end_row();
            let mut list: Vec<&super::shares::Share> = self.shares.iter().collect();
            list.sort_by_key(|s| std::cmp::Reverse(s.created));
            for s in list {
                let mut name = RichText::new(if s.shown_as.is_empty() { s.file_name() } else { s.shown_as.clone() });
                if s.unusable(now).is_some() {
                    name = name.strikethrough().color(muted());
                }
                let r = ui.label(name);
                if let Some(why) = s.unusable(now) {
                    r.on_hover_text(tr(why));
                } else {
                    r.on_hover_text(&s.real_path);
                }
                ui.label(if s.owner.is_empty() { tr("you").to_string() } else { s.owner.clone() });
                ui.label(if s.expires == 0 {
                    tr("never").to_string()
                } else {
                    chrono::DateTime::from_timestamp(s.expires, 0).map(|t| t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string()).unwrap_or_default()
                });
                ui.label(if s.max_downloads > 0 { format!("{} / {}", s.downloads, s.max_downloads) } else { s.downloads.to_string() });
                if ui.button(tr("📋 Copy link")).clicked() {
                    copy = Some(super::shares::link(&base, &s.token));
                }
                if ui.add(danger_button(tr("🗑"))).on_hover_text(tr("Delete")).clicked() {
                    remove = Some(s.token.clone());
                }
                ui.end_row();
            }
        });
        if let Some(link) = copy {
            ui.ctx().copy_text(link.clone());
            self.info(LogKind::Ok, trf("Link copied: {}", &[&link]));
        }
        if let Some(t) = remove {
            if let Err(e) = super::shares::delete(&t, None) {
                self.info(LogKind::Err, e);
            }
            self.shares = super::shares::load();
        }
    }

    fn alerts_section(&mut self, ui: &mut egui::Ui) {
        if let Some(rx) = &self.alert_test {
            if let Ok(r) = rx.try_recv() {
                self.alert_test = None;
                match r {
                    Ok(()) => self.info(LogKind::Ok, tr("Test notification sent")),
                    Err(e) => self.info(LogKind::Err, trf("Could not send the test notification: {}", &[&e])),
                }
            } else {
                ui.ctx().request_repaint_after(Duration::from_millis(300));
            }
        }
        ui.label(RichText::new(tr("Notifications")).strong());
        let mut test = false;
        egui::Frame::none().fill(pane_bg()).rounding(8.0).inner_margin(12.0).show(ui, |ui| {
            ui.set_width(ui.available_width());
            let a = &mut self.draft.alerts;
            egui::Grid::new("alerts").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                ui.label(tr("Discord webhook"));
                ui.add(egui::TextEdit::singleline(&mut a.discord_webhook).password(true).hint_text("https://discord.com/api/webhooks/…").desired_width(360.0));
                ui.end_row();
                ui.label(tr("Telegram bot"));
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut a.telegram_token).password(true).hint_text(tr("bot token")).desired_width(220.0));
                    ui.add(egui::TextEdit::singleline(&mut a.telegram_chat).hint_text(tr("chat id")).desired_width(130.0));
                });
                ui.end_row();
                ui.label(tr("Other webhook"));
                ui.add(egui::TextEdit::singleline(&mut a.webhook).password(true).hint_text(tr("any URL that takes JSON {\"text\": …}")).desired_width(360.0));
                ui.end_row();
                ui.label(tr("Tell me when"));
                ui.vertical(|ui| {
                    ui.checkbox(&mut a.on_ban, tr("an address is banned for wrong passwords"));
                    ui.checkbox(&mut a.on_refused, tr("an upload is refused (quota or upload rules)"));
                    ui.checkbox(&mut a.on_problem, tr("something goes wrong (e.g. the certificate cannot be renewed)"));
                    ui.checkbox(&mut a.on_login, tr("a user logs in"));
                    ui.checkbox(&mut a.on_upload, tr("a file is uploaded"));
                });
                ui.end_row();
            });
            ui.horizontal(|ui| {
                let can = a.any_target() && self.alert_test.is_none();
                if ui.add_enabled(can, egui::Button::new(tr("📨 Send a test"))).clicked() {
                    test = true;
                }
                if self.alert_test.is_some() {
                    ui.spinner();
                }
                ui.label(RichText::new(tr("Click 💾 Save settings above to keep these. LINE Notify was closed by LINE in 2025; use Telegram or Discord instead.")).small().color(muted()));
            });
        });
        if test {
            let a = self.draft.alerts.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(super::alerts::send_now(&a, "Test notification. Notifications are working."));
            });
            self.alert_test = Some(rx);
        }
    }

    // ----- history ---------------------------------------------------------

    fn history_tab(&mut self, ui: &mut egui::Ui) {
        use super::history::Action;
        ui.horizontal(|ui| {
            ui.label(RichText::new(tr("Transfer history")).strong().size(16.0));
            ui.add_space(10.0);
            ui.add(egui::TextEdit::singleline(&mut self.history_filter).hint_text(tr("Filter by user, address or file…")).desired_width(240.0));
            if ui.button(tr("🔄 Refresh")).clicked() {
                self.history = super::history::recent(5000);
            }
            if ui.button(tr("Export CSV…")).clicked() {
                if let Some(p) = rfd::FileDialog::new().set_file_name("puirkleftp-history.csv").add_filter("CSV", &["csv"]).save_file() {
                    match super::history::export_csv(&self.history, &p) {
                        Ok(()) => self.info(LogKind::Ok, trf("Saved {}", &[&p.display()])),
                        Err(e) => self.info(LogKind::Err, e.to_string()),
                    }
                }
            }
        });
        if !self.config.keep_history {
            ui.label(RichText::new(tr("History is turned off in Settings.")).color(warn()));
        }
        ui.add_space(6.0);
        let f = self.history_filter.trim().to_lowercase();
        let rows: Vec<&super::history::Entry> = self
            .history
            .iter()
            .filter(|e| f.is_empty() || e.user.to_lowercase().contains(&f) || e.ip.contains(&f) || e.path.to_lowercase().contains(&f))
            .collect();
        if rows.is_empty() {
            ui.label(RichText::new(tr("Nothing here yet. Uploads, downloads and deletes show up here.")).color(muted()));
            return;
        }
        ui.label(RichText::new(trf("{} entries (newest first)", &[&rows.len()])).small().color(muted()));
        egui_extras::TableBuilder::new(ui)
            .striped(true)
            .column(egui_extras::Column::exact(150.0))
            .column(egui_extras::Column::exact(90.0))
            .column(egui_extras::Column::exact(110.0))
            .column(egui_extras::Column::exact(105.0))
            .column(egui_extras::Column::remainder().at_least(160.0).clip(true))
            .column(egui_extras::Column::exact(80.0))
            .header(22.0, |mut h| {
                for c in ["Time", "User", "Address", "Action", "File", "Size"] {
                    h.col(|ui| {
                        ui.label(RichText::new(tr(c)).strong());
                    });
                }
            })
            .body(|body| {
                body.rows(22.0, rows.len(), |mut row| {
                    let e = rows[row.index()];
                    let when = chrono::DateTime::from_timestamp(e.time, 0)
                        .map(|t| t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string())
                        .unwrap_or_default();
                    row.col(|ui| {
                        ui.label(when);
                    });
                    row.col(|ui| {
                        ui.label(&e.user);
                    });
                    row.col(|ui| {
                        ui.label(&e.ip);
                    });
                    row.col(|ui| {
                        let (icon, col) = match (e.action, e.ok) {
                            (_, false) => ("✖", err()),
                            (Action::Upload, _) => ("⬆", ok()),
                            (Action::Download, _) => ("⬇", info_text()),
                            (Action::Delete, _) => ("🗑", warn()),
                            (Action::Refused, _) => ("⛔", err()),
                        };
                        ui.label(RichText::new(format!("{icon} {}", tr(e.action.label()))).color(col));
                    });
                    row.col(|ui| {
                        let r = ui.label(&e.path);
                        if !e.note.is_empty() {
                            r.on_hover_text(&e.note);
                        }
                    });
                    row.col(|ui| {
                        if e.bytes > 0 {
                            ui.label(crate::server::human_size(e.bytes));
                        }
                    });
                });
            });
    }

    fn firewall_section(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new(tr("Windows Firewall")).strong());
        egui::Frame::none().fill(pane_bg()).rounding(8.0).inner_margin(12.0).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new(
                    tr("Lets other computers through Windows Firewall to this program, on every port it uses \
                     (the FTP port and the passive ports). This is done automatically when the server or the \
                     service starts. A router or cloud firewall in front of this PC must be opened separately."),
                )
                .color(muted()),
            );
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(tr("State:"));
                let c = match self.fw {
                    FwState::Open => ok(),
                    FwState::Checking => info_text(),
                    _ => warn(),
                };
                ui.label(RichText::new(self.fw.label()).color(c).strong());
                if self.fw == FwState::Checking {
                    ui.spinner();
                }
            });
            ui.add_space(4.0);
            let busy = self.svc_action.is_some() || self.fw == FwState::Checking;
            ui.horizontal(|ui| {
                ui.add_enabled_ui(!busy, |ui| {
                    if self.fw == FwState::Open {
                        if ui.add(danger_button(tr("Remove rule"))).clicked() {
                            self.service_command("--close-firewall");
                        }
                    } else if ui.add(accent_button(tr("Open firewall"))).clicked() {
                        self.service_command("--open-firewall");
                    }
                    if ui.button(tr("Check again")).clicked() {
                        let ctx = ui.ctx().clone();
                        self.check_firewall(&ctx);
                    }
                });
            });
        });
    }

    fn service_section(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new(tr("Windows service")).strong());
        egui::Frame::none().fill(pane_bg()).rounding(8.0).inner_margin(12.0).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new(
                    tr("Run the server in the background whenever Windows starts, even when nobody is logged in. \
                     This window can then be closed; open it again to change users and settings."),
                )
                .color(muted()),
            );
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(tr("State:"));
                let c = match self.svc {
                    SvcState::Running => ok(),
                    SvcState::Unknown => warn(),
                    _ => info_text(),
                };
                ui.label(RichText::new(self.svc.label()).color(c).strong());
                if self.svc_action.is_some() {
                    ui.spinner();
                    ui.label(RichText::new(tr("Waiting for Windows…")).color(muted()));
                }
            });
            ui.add_space(4.0);
            let busy = self.svc_action.is_some();
            ui.horizontal(|ui| {
                ui.add_enabled_ui(!busy, |ui| {
                    if !self.svc.installed() {
                        if ui.add(accent_button(tr("Install and start"))).clicked() {
                            if self.server.is_some() {
                                self.stop();
                                self.info(LogKind::Info, "Stopped this window's server so the service can use the port.");
                            }
                            self.service_command("--install-service");
                        }
                    } else {
                        match self.svc {
                            SvcState::Running | SvcState::Starting => {
                                if ui.add(danger_button(tr("Stop"))).clicked() {
                                    self.service_command("--stop-service");
                                }
                            }
                            _ => {
                                if ui.add(accent_button(tr("Start"))).clicked() {
                                    if self.server.is_some() {
                                        self.stop();
                                    }
                                    self.fw_auto = true;
                                    self.service_command("--start-service");
                                }
                            }
                        }
                        if ui.add(danger_button(tr("Uninstall"))).clicked() {
                            self.service_command("--uninstall-service");
                        }
                    }
                });
            });
            ui.label(RichText::new(tr("These buttons need administrator rights; Windows will ask.")).small().color(muted()));
        });
    }
}

impl eframe::App for ServerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.watch_config();
        self.poll_service(ctx);
        self.updater.ui(ctx, Some("Connected users will be disconnected when the server restarts."));
        self.poll_firewall();
        if self.locked {
            self.lock_screen(ctx);
            return;
        }
        self.header(ctx);
        self.tabs(ctx);
        self.log_panel(ctx);
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(central_bg()).inner_margin(14.0))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| match self.tab {
                    Tab::Dashboard => self.dashboard(ui),
                    Tab::Users => self.users(ui),
                    Tab::Groups => self.groups(ui),
                    Tab::History => self.history_tab(ui),
                    Tab::Shares => self.shares_tab(ui),
                    Tab::Settings => self.settings(ui),
                });
            });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.stop();
    }
}

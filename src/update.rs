//! Auto-update from GitHub releases.
//!
//! On start (and from Help → Check for updates) we ask GitHub for the latest
//! release. If it is newer than this build, a banner offers to install it:
//! the new .exe is downloaded next to the running one, swapped in, and the
//! program restarts. Copies installed with PuirkleFTP-Setup.exe update by
//! downloading and running the new Setup instead (it may need admin rights).
#![allow(dead_code)]

use eframe::egui::{self, RichText};
use std::io::Read;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::thread;

use crate::i18n::tr;
use crate::theme::{accent_button, err, muted, ok, strong_text, update_bar_bg, ACCENT};

/// GitHub repository that publishes releases.
pub const REPO: &str = "Puirkle/PuirkleFTP";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Debug)]
pub struct Release {
    pub version: String,
    pub notes: String,
    pub url: String,
    pub size: u64,
}

enum Msg {
    Checked(Result<Option<Release>, String>),
    Progress(u64, u64),
    Installed(Result<PathBuf, String>),
}

#[derive(Clone)]
enum State {
    Idle,
    Checking,
    UpToDate,
    Available(Release),
    Downloading(u64, u64),
    Ready(PathBuf),
    Failed(String),
}

pub struct Updater {
    /// Release asset to download, e.g. "PuirkleFTP.exe".
    asset: &'static str,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    state: State,
    /// User clicked "Later" on the banner.
    dismissed: bool,
    /// The check was started by the user (show "up to date" etc.).
    manual: bool,
    pub show_window: bool,
}

fn parse_version(v: &str) -> Vec<u64> {
    v.trim()
        .trim_start_matches(['v', 'V'])
        .split(['.', '-'])
        .map_while(|p| p.parse().ok())
        .collect()
}

/// Asset with the installer, used by installed copies.
pub const SETUP_ASSET: &str = "PuirkleFTP-Setup.exe";

/// True when this copy was installed with PuirkleFTP-Setup.exe (its uninstaller sits next to it).
pub fn installed() -> bool {
    std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|d| d.join("unins000.exe").exists()))
        .unwrap_or(false)
}

fn is_setup(p: &std::path::Path) -> bool {
    p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("PuirkleFTP-Setup"))
}

pub fn is_newer(candidate: &str, current: &str) -> bool {
    parse_version(candidate) > parse_version(current)
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(std::time::Duration::from_secs(10))
        .user_agent(concat!("PuirkleFTP-updater/", env!("CARGO_PKG_VERSION")))
        .build()
}

fn check(asset: &str) -> Result<Option<Release>, String> {
    let url = format!("https://api.github.com/repos/{REPO}/releases/latest");
    let resp = agent()
        .get(&url)
        .set("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| match e {
            ureq::Error::Status(404, _) => "No releases published yet.".to_string(),
            other => format!("Could not reach GitHub: {other}"),
        })?;
    let json: serde_json::Value = resp.into_json().map_err(|e| e.to_string())?;
    let tag = json["tag_name"].as_str().unwrap_or_default().to_string();
    if !is_newer(&tag, VERSION) {
        return Ok(None);
    }
    let assets = json["assets"].as_array().cloned().unwrap_or_default();
    let a = assets
        .iter()
        .find(|a| a["name"].as_str() == Some(asset))
        .ok_or_else(|| format!("Release {tag} has no {asset} file"))?;
    Ok(Some(Release {
        version: tag.trim_start_matches('v').to_string(),
        notes: json["body"].as_str().unwrap_or_default().to_string(),
        url: a["browser_download_url"].as_str().unwrap_or_default().to_string(),
        size: a["size"].as_u64().unwrap_or(0),
    }))
}

fn download(rel: &Release, tx: &Sender<Msg>, ctx: &egui::Context) -> Result<Vec<u8>, String> {
    let resp = agent().get(&rel.url).call().map_err(|e| format!("Download failed: {e}"))?;
    let total = resp
        .header("Content-Length")
        .and_then(|s| s.parse().ok())
        .unwrap_or(rel.size);
    let mut reader = resp.into_reader();
    let mut data = Vec::with_capacity(total as usize);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf).map_err(|e| format!("Download failed: {e}"))?;
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
        let _ = tx.send(Msg::Progress(data.len() as u64, total));
        ctx.request_repaint();
    }
    if data.len() < 100_000 || &data[..2] != b"MZ" {
        return Err("The downloaded file is not a valid program.".into());
    }
    Ok(data)
}

fn install(rel: &Release, tx: &Sender<Msg>, ctx: &egui::Context) -> Result<PathBuf, String> {
    let data = download(rel, tx, ctx)?;
    if installed() {
        // Installed copy: keep the Setup in the temp folder and run it on restart.
        let setup = std::env::temp_dir().join(format!("PuirkleFTP-Setup-{}.exe", rel.version));
        std::fs::write(&setup, &data).map_err(|e| format!("Cannot save the update: {e}"))?;
        return Ok(setup);
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let new = exe.with_extension("exe.new");
    let old = exe.with_extension("exe.old");
    std::fs::write(&new, &data).map_err(|e| format!("Cannot save the update: {e}"))?;
    // Windows lets us rename a running exe, but not overwrite it.
    let _ = std::fs::remove_file(&old);
    std::fs::rename(&exe, &old).map_err(|e| format!("Cannot replace the program: {e}"))?;
    if let Err(e) = std::fs::rename(&new, &exe) {
        let _ = std::fs::rename(&old, &exe);
        return Err(format!("Cannot replace the program: {e}"));
    }
    Ok(exe)
}

/// Remove the previous version left behind by an update.
pub fn cleanup_old() {
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::fs::remove_file(exe.with_extension("exe.old"));
        let _ = std::fs::remove_file(exe.with_extension("exe.new"));
    }
}

impl Updater {
    pub fn new(asset: &'static str) -> Self {
        cleanup_old();
        let (tx, rx) = channel();
        Self {
            asset,
            tx,
            rx,
            state: State::Idle,
            dismissed: false,
            manual: false,
            show_window: false,
        }
    }

    pub fn check_now(&mut self, ctx: &egui::Context, manual: bool) {
        if matches!(self.state, State::Checking | State::Downloading(..)) {
            return;
        }
        self.manual = manual;
        if manual {
            self.show_window = true;
        }
        self.dismissed = false;
        self.state = State::Checking;
        let asset = if installed() { SETUP_ASSET } else { self.asset };
        let (tx, ctx) = (self.tx.clone(), ctx.clone());
        thread::spawn(move || {
            let _ = tx.send(Msg::Checked(check(asset)));
            ctx.request_repaint();
        });
    }

    fn start_install(&mut self, rel: Release, ctx: &egui::Context) {
        self.state = State::Downloading(0, rel.size);
        let (tx, ctx) = (self.tx.clone(), ctx.clone());
        thread::spawn(move || {
            let r = install(&rel, &tx, &ctx);
            let _ = tx.send(Msg::Installed(r));
            ctx.request_repaint();
        });
    }

    fn poll(&mut self) {
        while let Ok(m) = self.rx.try_recv() {
            self.state = match m {
                Msg::Checked(Ok(Some(r))) => State::Available(r),
                Msg::Checked(Ok(None)) => State::UpToDate,
                Msg::Checked(Err(e)) => State::Failed(e),
                Msg::Progress(d, t) => State::Downloading(d, t),
                Msg::Installed(Ok(p)) => State::Ready(p),
                Msg::Installed(Err(e)) => State::Failed(e),
            };
        }
    }

    fn restart(path: &PathBuf, ctx: &egui::Context) {
        let mut cmd = std::process::Command::new(path);
        if is_setup(path) {
            // Update quietly, then start this program again.
            let me = std::env::current_exe()
                .ok()
                .and_then(|e| e.file_name().map(|n| n.to_string_lossy().into_owned()))
                .unwrap_or_default();
            cmd.args(["/SILENT", "/SP-", "/NOCANCEL", "/SUPPRESSMSGBOXES"]).arg(format!("/LAUNCH={me}"));
        }
        if cmd.spawn().is_ok() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    /// Draws the "update available" banner (as a top panel) and the update window.
    /// `restart_warning` is shown before installing (e.g. "Connected users will be disconnected").
    pub fn ui(&mut self, ctx: &egui::Context, restart_warning: Option<&str>) {
        self.poll();
        let show_banner = !self.dismissed
            && matches!(self.state, State::Available(_) | State::Downloading(..) | State::Ready(_))
            || (self.manual && matches!(self.state, State::Failed(_)) && !self.dismissed && !self.show_window);
        if show_banner {
            egui::TopBottomPanel::top("update_banner")
                .frame(
                    egui::Frame::none()
                        .fill(update_bar_bg())
                        .inner_margin(egui::Margin::symmetric(12.0, 6.0)),
                )
                .show(ctx, |ui| {
                    ui.horizontal(|ui| self.banner_contents(ui, ctx, restart_warning));
                });
        }
        if self.show_window {
            let mut open = true;
            egui::Window::new(tr("Updates"))
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(format!("You have version {VERSION}."));
                    ui.add_space(6.0);
                    match self.state.clone() {
                        State::Idle | State::Checking => {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(tr("Checking GitHub for a newer version…"));
                            });
                        }
                        State::UpToDate => {
                            ui.label(RichText::new(tr("✔ You have the latest version.")).color(ok()));
                        }
                        State::Failed(e) => {
                            ui.label(RichText::new(e).color(err()));
                        }
                        _ => {
                            ui.horizontal(|ui| self.banner_contents(ui, ctx, restart_warning));
                            if let State::Available(r) = &self.state {
                                if !r.notes.trim().is_empty() {
                                    ui.add_space(6.0);
                                    ui.label(RichText::new(tr("What's new:")).strong());
                                    egui::ScrollArea::vertical().max_height(180.0).show(ui, |ui| {
                                        ui.label(r.notes.trim());
                                    });
                                }
                            }
                        }
                    }
                    ui.add_space(6.0);
                    ui.label(RichText::new(format!("Updates come from github.com/{REPO}")).small().color(muted()));
                });
            if !open {
                self.show_window = false;
            }
        }
    }

    fn banner_contents(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, restart_warning: Option<&str>) {
        match self.state.clone() {
            State::Available(r) => {
                ui.label(RichText::new(format!("⬆ PuirkleFTP {} is available", r.version)).strong().color(strong_text()));
                ui.label(RichText::new(format!("(you have {VERSION})")).color(muted()));
                if let Some(w) = restart_warning {
                    ui.label(RichText::new(w).small().color(muted()));
                }
                if ui.add(accent_button(tr("Update now"))).clicked() {
                    self.start_install(r, ctx);
                }
                if ui.button(tr("Later")).clicked() {
                    self.dismissed = true;
                    self.show_window = false;
                }
            }
            State::Downloading(d, t) => {
                ui.label(tr("Downloading update…"));
                let f = if t > 0 { d as f32 / t as f32 } else { 0.0 };
                ui.add(egui::ProgressBar::new(f).desired_width(220.0).fill(ACCENT).show_percentage());
            }
            State::Ready(p) => {
                let (text, button) = if is_setup(&p) {
                    ("✔ Update downloaded.", "Install and restart")
                } else {
                    ("✔ Update installed.", "Restart now")
                };
                ui.label(RichText::new(text).color(ok()).strong());
                if ui.add(accent_button(button)).clicked() {
                    Self::restart(&p, ctx);
                }
                if ui.button(tr("Later")).on_hover_text(tr("The new version starts next time")).clicked() {
                    self.dismissed = true;
                    self.show_window = false;
                }
            }
            State::Failed(e) => {
                ui.label(RichText::new(format!("Update failed: {e}")).color(err()));
                if ui.button(tr("OK")).clicked() {
                    self.dismissed = true;
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert!(is_newer("v0.3.0", "0.2.0"));
        assert!(is_newer("0.2.1", "0.2.0"));
        assert!(is_newer("v1.0.0", "0.9.9"));
        assert!(!is_newer("v0.2.0", "0.2.0"));
        assert!(!is_newer("v0.1.9", "0.2.0"));
        assert!(!is_newer("", "0.2.0"));
    }
}

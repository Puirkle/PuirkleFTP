//! Runs the server without a window (for `--headless` and the Windows service).
//! While running it writes `status.json` about once a second, appends to
//! `server.log`, applies changes to `server.json` live, and handles requests
//! dropped into `control.json` (kick a session, unban an address).

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};

use super::config::{config_dir, config_file, ServerConfig};
use super::ftpd::{self, LogEvent, LogKind, ServerHandle, SessionView, TransferInfo};
use super::ipfilter::Bans;

/// The log is started afresh (keeping one old copy) when it grows past this.
const LOG_LIMIT: u64 = 5 * 1024 * 1024;

pub fn status_file() -> PathBuf {
    config_dir().join("status.json")
}

pub fn log_file() -> PathBuf {
    config_dir().join("server.log")
}

pub fn control_file() -> PathBuf {
    config_dir().join("control.json")
}

// ---------------------------------------------------------------------------
// status.json
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TransferStatus {
    pub name: String,
    pub upload: bool,
    pub bytes: u64,
    pub secs: f64,
}

/// One connected client, like `SessionView` but with ages in seconds.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionStatus {
    pub id: u64,
    pub ip: String,
    pub user: String,
    pub connected_secs: u64,
    pub secure: bool,
    pub transfer: Option<TransferStatus>,
}

impl SessionStatus {
    fn from_view(s: &SessionView) -> Self {
        Self {
            id: s.id,
            ip: s.ip.clone(),
            user: s.user.clone(),
            connected_secs: s.since.elapsed().as_secs(),
            secure: s.secure,
            transfer: s.transfer.as_ref().map(|t| TransferStatus {
                name: t.name.clone(),
                upload: t.upload,
                bytes: t.bytes,
                secs: t.started.elapsed().as_secs_f64(),
            }),
        }
    }

    pub fn to_view(&self) -> SessionView {
        let ago = |secs: f64| Instant::now().checked_sub(Duration::from_secs_f64(secs.max(0.0))).unwrap_or_else(Instant::now);
        SessionView {
            id: self.id,
            ip: self.ip.clone(),
            user: self.user.clone(),
            since: ago(self.connected_secs as f64),
            secure: self.secure,
            transfer: self.transfer.as_ref().map(|t| TransferInfo {
                name: t.name.clone(),
                upload: t.upload,
                bytes: t.bytes,
                started: ago(t.secs),
            }),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BanStatus {
    pub ip: String,
    pub secs_left: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Status {
    /// The listener is up.
    pub running: bool,
    pub port: u16,
    /// Unix time of this snapshot; old snapshots mean the server is gone.
    pub updated: i64,
    /// Why the listener is not running, if it is not.
    pub error: String,
    pub sessions: Vec<SessionStatus>,
    pub bytes_down: u64,
    pub bytes_up: u64,
    pub total_sessions: u64,
    pub bans: Vec<BanStatus>,
}

impl Status {
    /// True if written in the last few seconds.
    pub fn is_fresh(&self) -> bool {
        (chrono::Utc::now().timestamp() - self.updated).abs() <= 5
    }
}

pub fn read_status() -> Option<Status> {
    let text = fs::read_to_string(status_file()).ok()?;
    serde_json::from_str(&text).ok()
}

fn write_status(st: &Status) {
    let Ok(json) = serde_json::to_string_pretty(st) else { return };
    let tmp = config_dir().join("status.json.tmp");
    if fs::write(&tmp, json).is_ok() {
        let _ = fs::rename(&tmp, status_file());
    }
}

// ---------------------------------------------------------------------------
// control.json
// ---------------------------------------------------------------------------

/// Requests from the window to a running service.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Control {
    /// Session numbers to disconnect.
    pub kick: Vec<u64>,
    /// Addresses to unban.
    pub unban: Vec<String>,
}

/// Add a request to control.json (merging with any not yet picked up).
pub fn send_control(f: impl FnOnce(&mut Control)) -> Result<(), String> {
    let path = control_file();
    let mut c: Control = fs::read_to_string(&path).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
    f(&mut c);
    let json = serde_json::to_string(&c).map_err(|e| e.to_string())?;
    fs::write(&path, json).map_err(|e| e.to_string())
}

fn take_control() -> Option<Control> {
    let path = control_file();
    let text = fs::read_to_string(&path).ok()?;
    let _ = fs::remove_file(&path);
    serde_json::from_str(&text).ok()
}

// ---------------------------------------------------------------------------
// server.log
// ---------------------------------------------------------------------------

fn kind_name(k: LogKind) -> &'static str {
    match k {
        LogKind::Info => "INFO",
        LogKind::Ok => "OK",
        LogKind::Err => "ERR",
        LogKind::Cmd => "CMD",
    }
}

/// One log line: date-time, kind, session, who, text, separated by tabs.
fn format_log_line(ev: &LogEvent) -> String {
    let date = chrono::Local::now().format("%Y-%m-%d");
    let clean = |s: &str| s.replace(['\t', '\r', '\n'], " ");
    format!("{date} {}\t{}\t#{}\t{}\t{}\n", ev.time, kind_name(ev.kind), ev.session, clean(&ev.who), clean(&ev.text))
}

pub fn parse_log_line(line: &str) -> Option<LogEvent> {
    let mut f = line.trim_end_matches(['\r', '\n']).splitn(5, '\t');
    let when = f.next()?;
    let kind = match f.next()? {
        "OK" => LogKind::Ok,
        "ERR" => LogKind::Err,
        "CMD" => LogKind::Cmd,
        _ => LogKind::Info,
    };
    let session = f.next()?.trim_start_matches('#').parse().unwrap_or(0);
    let who = f.next()?.to_string();
    let text = f.next()?.to_string();
    let time = when.split_once(' ').map(|(_, t)| t).unwrap_or(when).to_string();
    Some(LogEvent { time, session, who, kind, text })
}

/// The last lines of server.log (reading at most `max_bytes` from its end).
pub fn read_log_tail(max_bytes: u64) -> Vec<LogEvent> {
    let Ok(mut f) = File::open(log_file()) else { return Vec::new() };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(max_bytes);
    if f.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    let _ = f.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<&str> = text.lines().collect();
    if start > 0 && !lines.is_empty() {
        lines.remove(0); // probably cut in half
    }
    lines.into_iter().filter_map(parse_log_line).collect()
}

struct LogFile {
    path: PathBuf,
    file: Option<File>,
    size: u64,
}

impl LogFile {
    fn open(path: PathBuf) -> Self {
        let file = OpenOptions::new().create(true).append(true).open(&path).ok();
        let size = file.as_ref().and_then(|f| f.metadata().ok()).map(|m| m.len()).unwrap_or(0);
        Self { path, file, size }
    }

    fn write(&mut self, ev: &LogEvent) {
        if self.size > LOG_LIMIT {
            self.file = None;
            let old = self.path.with_extension("log.1");
            let _ = fs::remove_file(&old);
            let _ = fs::rename(&self.path, &old);
            *self = Self::open(self.path.clone());
        }
        let line = format_log_line(ev);
        if let Some(f) = self.file.as_mut() {
            if f.write_all(line.as_bytes()).is_ok() {
                self.size += line.len() as u64;
            }
        }
    }
}

fn print_event(ev: &LogEvent) {
    let kind = match ev.kind {
        LogKind::Info => "   ",
        LogKind::Ok => "OK ",
        LogKind::Err => "ERR",
        LogKind::Cmd => ">  ",
    };
    let who = if ev.who.is_empty() { String::new() } else { format!(" [{}]", ev.who) };
    println!("{} {kind} #{}{who} {}", ev.time, ev.session, ev.text);
}

fn modified(p: &Path) -> Option<SystemTime> {
    fs::metadata(p).and_then(|m| m.modified()).ok()
}

fn now_event(kind: LogKind, text: impl Into<String>) -> LogEvent {
    LogEvent {
        time: chrono::Local::now().format("%H:%M:%S").to_string(),
        session: 0,
        who: String::new(),
        kind,
        text: text.into(),
    }
}

// ---------------------------------------------------------------------------
// The loop
// ---------------------------------------------------------------------------

/// Run until `stop` is set. `print` also writes the log to the console.
pub fn run(stop: &AtomicBool, print: bool) {
    let _ = fs::create_dir_all(config_dir());
    let mut log = LogFile::open(log_file());
    let (tx, rx) = channel::<LogEvent>();
    let bans: Arc<Mutex<Bans>> = Arc::default();
    let emit = |log: &mut LogFile, ev: LogEvent| {
        if print {
            print_event(&ev);
        }
        log.write(&ev);
    };

    let mut cfg = match ServerConfig::try_load() {
        Ok(c) => c,
        Err(e) => {
            emit(&mut log, now_event(LogKind::Err, format!("server.json could not be read ({e}); using default settings")));
            ServerConfig::default()
        }
    };
    let mut cfg_time = modified(&config_file());
    let mut handle: Option<ServerHandle> = None;
    let mut last_try: Option<Instant> = None;
    let mut error = String::new();
    let mut last_status = Instant::now() - Duration::from_secs(10);
    let mut last_check = Instant::now();

    loop {
        let stopping = stop.load(Ordering::SeqCst);
        if !stopping && handle.is_none() && last_try.map_or(true, |t| t.elapsed() > Duration::from_secs(10)) {
            last_try = Some(Instant::now());
            match ftpd::start_with_bans(cfg.clone(), tx.clone(), || {}, bans.clone()) {
                Ok(h) => {
                    handle = Some(h);
                    error.clear();
                }
                Err(e) => {
                    emit(&mut log, now_event(LogKind::Err, format!("{e} (trying again in 10 seconds)")));
                    error = e;
                }
            }
        }

        // Settings changed on disk?
        if !stopping && last_check.elapsed() >= Duration::from_millis(900) {
            last_check = Instant::now();
            let t = modified(&config_file());
            if t != cfg_time {
                cfg_time = t;
                match ServerConfig::try_load() {
                    Ok(new) => {
                        let restart = new.port != cfg.port || new.listen_ip != cfg.listen_ip || new.tls != cfg.tls;
                        cfg = new;
                        if restart {
                            emit(&mut log, now_event(LogKind::Info, "Settings changed: restarting the listener"));
                            if let Some(h) = handle.take() {
                                h.stop();
                            }
                            last_try = None;
                        } else {
                            emit(&mut log, now_event(LogKind::Info, "Settings changed: applied"));
                            if let Some(h) = &handle {
                                h.update_config(cfg.clone());
                            }
                        }
                    }
                    Err(e) => emit(&mut log, now_event(LogKind::Err, format!("server.json could not be read ({e}); keeping the old settings"))),
                }
            }
            // Requests from the window.
            if let Some(c) = take_control() {
                for id in c.kick {
                    if let Some(h) = &handle {
                        h.kick(id);
                    }
                }
                for ip in c.unban {
                    if bans.lock().map(|mut b| b.unban(&ip)).unwrap_or(false) {
                        emit(&mut log, now_event(LogKind::Info, format!("Unbanned {ip}")));
                    }
                }
            }
        }

        if stopping {
            if let Some(h) = handle.take() {
                h.stop();
            }
        }
        while let Ok(ev) = rx.try_recv() {
            emit(&mut log, ev);
        }

        if stopping || last_status.elapsed() >= Duration::from_secs(1) {
            last_status = Instant::now();
            let mut st = Status {
                running: handle.is_some(),
                port: cfg.port,
                updated: chrono::Utc::now().timestamp(),
                error: error.clone(),
                ..Status::default()
            };
            if let Some(h) = &handle {
                st.sessions = h.sessions().iter().map(SessionStatus::from_view).collect();
                (st.bytes_down, st.bytes_up, st.total_sessions) = h.stats();
            }
            st.bans = bans
                .lock()
                .map(|mut b| b.list())
                .unwrap_or_default()
                .into_iter()
                .map(|(ip, secs_left)| BanStatus { ip, secs_left })
                .collect();
            write_status(&st);
        }
        if stopping {
            break;
        }
        thread::sleep(Duration::from_millis(250));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_lines_round_trip() {
        let ev = LogEvent { time: "12:34:56".into(), session: 7, who: "bob (1.2.3.4)".into(), kind: LogKind::Err, text: "bad\tthing".into() };
        let line = format_log_line(&ev);
        let back = parse_log_line(&line).unwrap();
        assert_eq!(back.time, "12:34:56");
        assert_eq!(back.session, 7);
        assert_eq!(back.who, "bob (1.2.3.4)");
        assert!(back.kind == LogKind::Err);
        assert_eq!(back.text, "bad thing");
    }
}

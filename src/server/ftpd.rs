//! The FTP / FTPS server engine. One thread accepts connections; every client
//! gets its own thread. Users only ever see their home folder ("/").

use super::config::{ServerConfig, TlsMode, User};
use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use rustls::{ServerConnection, StreamOwned};

// ---------------------------------------------------------------------------
// Shared state, visible to the UI
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LogKind {
    Info,
    Ok,
    Err,
    /// A command sent by a client.
    Cmd,
}

pub struct LogEvent {
    pub time: String,
    pub session: u64,
    pub who: String,
    pub kind: LogKind,
    pub text: String,
}

#[derive(Clone)]
pub struct TransferInfo {
    pub name: String,
    pub upload: bool,
    pub bytes: u64,
    pub started: Instant,
}

struct SessionSlot {
    ip: String,
    user: String,
    since: Instant,
    secure: bool,
    transfer: Option<TransferInfo>,
    stream: TcpStream,
}

/// A snapshot of one connected client, for the dashboard.
#[derive(Clone)]
pub struct SessionView {
    pub id: u64,
    pub ip: String,
    pub user: String,
    pub since: Instant,
    pub secure: bool,
    pub transfer: Option<TransferInfo>,
}

pub struct Shared {
    config: RwLock<ServerConfig>,
    sessions: Mutex<HashMap<u64, SessionSlot>>,
    log_tx: Mutex<Sender<LogEvent>>,
    repaint: Box<dyn Fn() + Send + Sync>,
    stop: AtomicBool,
    tls: Option<Arc<rustls::ServerConfig>>,
    next_id: AtomicU64,
    pub bytes_down: AtomicU64,
    pub bytes_up: AtomicU64,
    pub total_sessions: AtomicU64,
}

impl Shared {
    fn log(&self, session: u64, who: &str, kind: LogKind, text: impl Into<String>) {
        let ev = LogEvent {
            time: chrono::Local::now().format("%H:%M:%S").to_string(),
            session,
            who: who.to_string(),
            kind,
            text: text.into(),
        };
        if let Ok(tx) = self.log_tx.lock() {
            let _ = tx.send(ev);
        }
        (self.repaint)();
    }

    fn update_session(&self, id: u64, f: impl FnOnce(&mut SessionSlot)) {
        if let Ok(mut m) = self.sessions.lock() {
            if let Some(s) = m.get_mut(&id) {
                f(s);
            }
        }
    }
}

pub struct ServerHandle {
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
}

impl ServerHandle {
    pub fn sessions(&self) -> Vec<SessionView> {
        let mut v: Vec<SessionView> = self
            .shared
            .sessions
            .lock()
            .map(|m| {
                m.iter()
                    .map(|(id, s)| SessionView {
                        id: *id,
                        ip: s.ip.clone(),
                        user: s.user.clone(),
                        since: s.since,
                        secure: s.secure,
                        transfer: s.transfer.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        v.sort_by_key(|s| s.id);
        v
    }

    pub fn stats(&self) -> (u64, u64, u64) {
        (
            self.shared.bytes_down.load(Ordering::Relaxed),
            self.shared.bytes_up.load(Ordering::Relaxed),
            self.shared.total_sessions.load(Ordering::Relaxed),
        )
    }

    /// Apply changed users / welcome text to the running server.
    pub fn update_config(&self, cfg: ServerConfig) {
        if let Ok(mut c) = self.shared.config.write() {
            *c = cfg;
        }
    }

    pub fn kick(&self, id: u64) {
        if let Ok(m) = self.shared.sessions.lock() {
            if let Some(s) = m.get(&id) {
                let _ = s.stream.shutdown(Shutdown::Both);
            }
        }
        self.shared.log(id, "", LogKind::Info, "Disconnected by the administrator");
    }

    pub fn stop(mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Ok(m) = self.shared.sessions.lock() {
            for s in m.values() {
                let _ = s.stream.shutdown(Shutdown::Both);
            }
        }
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
        self.shared.log(0, "", LogKind::Info, "Server stopped");
    }
}

/// Start listening. `repaint` is called whenever there is something new to show.
pub fn start(
    cfg: ServerConfig,
    log_tx: Sender<LogEvent>,
    repaint: impl Fn() + Send + Sync + 'static,
) -> Result<ServerHandle, String> {
    let tls = match cfg.tls {
        TlsMode::Off => None,
        _ => Some(super::config::tls_config()?),
    };
    let ip: IpAddr = cfg
        .listen_ip
        .trim()
        .parse()
        .map_err(|_| format!("\"{}\" is not a valid IP address to listen on", cfg.listen_ip))?;
    let mut listeners = Vec::new();
    let v4 = TcpListener::bind((ip, cfg.port)).map_err(|e| bind_error(cfg.port, e))?;
    listeners.push(v4);
    // Also accept IPv6 clients (e.g. "localhost" resolving to ::1).
    let v6_ip: Option<IpAddr> = match ip {
        IpAddr::V4(a) if a.is_unspecified() => Some("::".parse().unwrap()),
        IpAddr::V4(a) if a.is_loopback() => Some("::1".parse().unwrap()),
        _ => None,
    };
    if let Some(v6) = v6_ip {
        if let Ok(l) = TcpListener::bind((v6, cfg.port)) {
            listeners.push(l);
        }
    }

    let shared = Arc::new(Shared {
        config: RwLock::new(cfg),
        sessions: Mutex::new(HashMap::new()),
        log_tx: Mutex::new(log_tx),
        repaint: Box::new(repaint),
        stop: AtomicBool::new(false),
        tls,
        next_id: AtomicU64::new(1),
        bytes_down: AtomicU64::new(0),
        bytes_up: AtomicU64::new(0),
        total_sessions: AtomicU64::new(0),
    });

    let mut threads = Vec::new();
    for l in listeners {
        l.set_nonblocking(true).map_err(|e| e.to_string())?;
        let sh = shared.clone();
        threads.push(
            thread::Builder::new()
                .name("ftp-accept".into())
                .spawn(move || accept_loop(l, sh))
                .map_err(|e| e.to_string())?,
        );
    }
    Ok(ServerHandle { shared, threads })
}

fn bind_error(port: u16, e: io::Error) -> String {
    match e.kind() {
        io::ErrorKind::AddrInUse => format!(
            "Port {port} is already in use by another program (maybe another FTP server). Pick another port in Settings."
        ),
        io::ErrorKind::PermissionDenied => format!("Not allowed to use port {port}. Try a port above 1024, e.g. 2121."),
        _ => format!("Cannot listen on port {port}: {e}"),
    }
}

fn accept_loop(listener: TcpListener, shared: Arc<Shared>) {
    if let Ok(a) = listener.local_addr() {
        shared.log(0, "", LogKind::Ok, format!("Listening on {a}"));
    }
    while !shared.stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, peer)) => {
                let _ = stream.set_nonblocking(false);
                let max = shared.config.read().map(|c| c.max_connections).unwrap_or(50);
                let count = shared.sessions.lock().map(|m| m.len()).unwrap_or(0);
                if count >= max {
                    let mut s = stream;
                    let _ = s.write_all(b"421 Too many users connected, please try again later.\r\n");
                    shared.log(0, &peer.ip().to_string(), LogKind::Err, "Refused: too many connections");
                    continue;
                }
                let id = shared.next_id.fetch_add(1, Ordering::SeqCst);
                let sh = shared.clone();
                let _ = thread::Builder::new()
                    .name(format!("ftp-session-{id}"))
                    .spawn(move || run_session(id, stream, peer, sh));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(60)),
            Err(_) => thread::sleep(Duration::from_millis(200)),
        }
    }
}

// ---------------------------------------------------------------------------
// Streams that may or may not be encrypted
// ---------------------------------------------------------------------------

enum Stream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ServerConnection, TcpStream>>),
    Closed,
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Stream::Plain(s) => s.read(buf),
            Stream::Tls(s) => match s.read(buf) {
                // Some clients close the TCP connection without a TLS goodbye.
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(0),
                r => r,
            },
            Stream::Closed => Ok(0),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Stream::Plain(s) => s.write(buf),
            Stream::Tls(s) => s.write(buf),
            Stream::Closed => Err(io::ErrorKind::NotConnected.into()),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Stream::Plain(s) => s.flush(),
            Stream::Tls(s) => s.flush(),
            Stream::Closed => Ok(()),
        }
    }
}

impl Stream {

    /// Wrap a TCP connection in TLS and finish the handshake right away.
    fn tls(mut tcp: TcpStream, cfg: &Arc<rustls::ServerConfig>) -> io::Result<Stream> {
        let mut conn = ServerConnection::new(cfg.clone()).map_err(io::Error::other)?;
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp)?;
        }
        Ok(Stream::Tls(Box::new(StreamOwned::new(conn, tcp))))
    }

    /// Close cleanly (TLS close_notify, then TCP shutdown).
    fn finish(self) {
        match self {
            Stream::Plain(s) => {
                let _ = s.shutdown(Shutdown::Both);
            }
            Stream::Tls(mut s) => {
                s.conn.send_close_notify();
                let _ = s.conn.complete_io(&mut s.sock);
                let _ = s.sock.shutdown(Shutdown::Write);
            }
            Stream::Closed => {}
        }
    }
}

// ---------------------------------------------------------------------------
// One client session
// ---------------------------------------------------------------------------

enum DataSetup {
    None,
    Passive(TcpListener),
    Active(SocketAddr),
}

struct Session {
    id: u64,
    shared: Arc<Shared>,
    ctrl: Stream,
    buf: Vec<u8>,
    peer: SocketAddr,
    local: SocketAddr,
    pending_user: Option<String>,
    user: Option<User>,
    failed_logins: u32,
    cwd: String,
    rest: u64,
    rename_from: Option<PathBuf>,
    prot_private: bool,
    data: DataSetup,
}

fn run_session(id: u64, tcp: TcpStream, peer: SocketAddr, shared: Arc<Shared>) {
    let Ok(local) = tcp.local_addr() else { return };
    let Ok(kick_handle) = tcp.try_clone() else { return };
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(600)));
    let _ = tcp.set_nodelay(true);
    let ip = peer.ip().to_canonical().to_string();
    if let Ok(mut m) = shared.sessions.lock() {
        m.insert(
            id,
            SessionSlot {
                ip: ip.clone(),
                user: String::new(),
                since: Instant::now(),
                secure: false,
                transfer: None,
                stream: kick_handle,
            },
        );
    }
    shared.total_sessions.fetch_add(1, Ordering::Relaxed);
    shared.log(id, &ip, LogKind::Info, "Connected");

    let mut s = Session {
        id,
        shared: shared.clone(),
        ctrl: Stream::Plain(tcp),
        buf: Vec::new(),
        peer,
        local,
        pending_user: None,
        user: None,
        failed_logins: 0,
        cwd: "/".into(),
        rest: 0,
        rename_from: None,
        prot_private: false,
        data: DataSetup::None,
    };
    let welcome = shared.config.read().map(|c| c.welcome.clone()).unwrap_or_default();
    let welcome = if welcome.trim().is_empty() { "PuirkleFTP Server ready".to_string() } else { welcome };
    if s.reply(220, welcome.lines().next().unwrap_or("ready")).is_ok() {
        if let Err(e) = s.command_loop() {
            if !matches!(e.kind(), io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset) {
                s.log(LogKind::Info, format!("Connection closed ({e})"));
            }
        }
    }
    let ctrl = std::mem::replace(&mut s.ctrl, Stream::Closed);
    ctrl.finish();
    if let Ok(mut m) = shared.sessions.lock() {
        m.remove(&id);
    }
    shared.log(id, &ip, LogKind::Info, "Disconnected");
}


impl Session {
    fn who(&self) -> String {
        match &self.user {
            Some(u) => format!("{} ({})", u.name, self.peer.ip().to_canonical()),
            None => self.peer.ip().to_canonical().to_string(),
        }
    }

    fn log(&self, kind: LogKind, text: impl Into<String>) {
        self.shared.log(self.id, &self.who(), kind, text);
    }

    fn reply(&mut self, code: u16, text: &str) -> io::Result<()> {
        let line = format!("{code} {text}\r\n");
        self.ctrl.write_all(line.as_bytes())?;
        self.ctrl.flush()
    }

    fn reply_multi(&mut self, code: u16, lines: &[String], last: &str) -> io::Result<()> {
        let mut out = String::new();
        for l in lines {
            out.push_str(&format!("{code}-{l}\r\n"));
        }
        out.push_str(&format!("{code} {last}\r\n"));
        self.ctrl.write_all(out.as_bytes())?;
        self.ctrl.flush()
    }

    fn read_line(&mut self) -> io::Result<Option<String>> {
        loop {
            if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=pos).collect();
                let s = String::from_utf8_lossy(&line).trim_end_matches(['\r', '\n']).to_string();
                return Ok(Some(s));
            }
            if self.buf.len() > 8192 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "command too long"));
            }
            let mut chunk = [0u8; 1024];
            let n = self.ctrl.read(&mut chunk)?;
            if n == 0 {
                return Ok(None);
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    fn command_loop(&mut self) -> io::Result<()> {
        while let Some(line) = self.read_line()? {
            if line.trim().is_empty() {
                continue;
            }
            let (cmd, arg) = match line.split_once(' ') {
                Some((c, a)) => (c.to_ascii_uppercase(), a.to_string()),
                None => (line.to_ascii_uppercase(), String::new()),
            };
            if cmd == "PASS" {
                self.log(LogKind::Cmd, "PASS ****");
            } else {
                self.log(LogKind::Cmd, line.clone());
            }
            if self.handle(&cmd, &arg)? {
                break;
            }
        }
        Ok(())
    }

    fn config(&self) -> ServerConfig {
        self.shared.config.read().map(|c| c.clone()).unwrap_or_default()
    }

    /// Returns Ok(true) when the client said goodbye.
    fn handle(&mut self, cmd: &str, arg: &str) -> io::Result<bool> {
        // Commands allowed before logging in.
        match cmd {
            "QUIT" => {
                self.reply(221, "Goodbye.")?;
                return Ok(true);
            }
            "AUTH" => {
                let up = arg.trim().to_ascii_uppercase();
                let Some(tls) = self.shared.tls.clone() else {
                    self.reply(502, "TLS is turned off on this server.")?;
                    return Ok(false);
                };
                if up != "TLS" && up != "SSL" && up != "TLS-C" {
                    self.reply(504, "Only AUTH TLS is supported.")?;
                    return Ok(false);
                }
                if matches!(self.ctrl, Stream::Tls(_)) {
                    self.reply(503, "Already using TLS.")?;
                    return Ok(false);
                }
                self.reply(234, "Using TLS.")?;
                let Stream::Plain(tcp) = std::mem::replace(&mut self.ctrl, Stream::Closed) else {
                    return Ok(true);
                };
                match Stream::tls(tcp, &tls) {
                    Ok(s) => {
                        self.ctrl = s;
                        self.buf.clear();
                        self.shared.update_session(self.id, |s| s.secure = true);
                        self.log(LogKind::Ok, "Secure (TLS) connection set up");
                    }
                    Err(e) => {
                        self.log(LogKind::Err, format!("TLS handshake failed: {e}"));
                        return Ok(true);
                    }
                }
                return Ok(false);
            }
            "PBSZ" => {
                self.reply(200, "PBSZ=0")?;
                return Ok(false);
            }
            "PROT" => {
                match arg.trim().to_ascii_uppercase().as_str() {
                    "P" if matches!(self.ctrl, Stream::Tls(_)) => {
                        self.prot_private = true;
                        self.reply(200, "Data connections will be encrypted.")?;
                    }
                    "C" => {
                        if self.config().tls == TlsMode::Require {
                            self.reply(534, "This server requires encrypted data connections.")?;
                        } else {
                            self.prot_private = false;
                            self.reply(200, "Data connections will not be encrypted.")?;
                        }
                    }
                    _ => self.reply(536, "Use AUTH TLS first, then PROT P.")?,
                }
                return Ok(false);
            }
            "USER" => {
                if self.config().tls == TlsMode::Require && !matches!(self.ctrl, Stream::Tls(_)) {
                    self.reply(530, "This server requires FTPS (FTP over TLS). Choose FTPS in your FTP program.")?;
                    return Ok(false);
                }
                self.user = None;
                self.pending_user = Some(arg.trim().to_string());
                self.reply(331, "Please send your password.")?;
                return Ok(false);
            }
            "PASS" => {
                let Some(name) = self.pending_user.take() else {
                    self.reply(503, "Send USER first.")?;
                    return Ok(false);
                };
                let cfg = self.config();
                let found = cfg.find_user(&name).cloned();
                match found {
                    Some(u) if u.enabled && u.check_password(arg) => {
                        let home = PathBuf::from(&u.home);
                        if u.home.trim().is_empty() || !home.is_dir() {
                            self.log(LogKind::Err, format!("Login refused: home folder of {} does not exist ({})", u.name, u.home));
                            self.reply(530, "Your home folder is not available. Ask the server owner.")?;
                            return Ok(false);
                        }
                        let display = u.name.clone();
                        self.user = Some(u);
                        self.cwd = "/".into();
                        self.shared.update_session(self.id, |s| s.user = display.clone());
                        self.log(LogKind::Ok, format!("Logged in as {display}"));
                        self.reply(230, "Logged in.")?;
                    }
                    _ => {
                        self.failed_logins += 1;
                        self.log(LogKind::Err, format!("Login failed for \"{name}\""));
                        // Slow down password guessing.
                        thread::sleep(Duration::from_millis(800 * self.failed_logins as u64));
                        self.reply(530, "Login incorrect.")?;
                        if self.failed_logins >= 4 {
                            return Ok(true);
                        }
                    }
                }
                return Ok(false);
            }
            "FEAT" => {
                let mut f = vec![
                    "Features:".to_string(),
                    " UTF8".into(),
                    " MLST type*;size*;modify*;perm*;".into(),
                    " SIZE".into(),
                    " MDTM".into(),
                    " REST STREAM".into(),
                    " EPSV".into(),
                ];
                if self.shared.tls.is_some() {
                    f.push(" AUTH TLS".into());
                    f.push(" PBSZ".into());
                    f.push(" PROT".into());
                }
                self.reply_multi(211, &f, "End")?;
                return Ok(false);
            }
            "SYST" => {
                self.reply(215, "UNIX Type: L8")?;
                return Ok(false);
            }
            "NOOP" => {
                self.reply(200, "OK")?;
                return Ok(false);
            }
            "OPTS" => {
                if arg.to_ascii_uppercase().starts_with("UTF8") {
                    self.reply(200, "UTF8 is always on.")?;
                } else {
                    self.reply(501, "Option not understood.")?;
                }
                return Ok(false);
            }
            "HELP" => {
                self.reply(214, "PuirkleFTP Server. Use an FTP program such as PuirkleFTP.")?;
                return Ok(false);
            }
            _ => {}
        }

        let Some(user) = self.user.clone() else {
            self.reply(530, "Please log in with USER and PASS.")?;
            return Ok(false);
        };

        match cmd {
            "PWD" | "XPWD" => {
                let p = self.cwd.replace('"', "\"\"");
                self.reply(257, &format!("\"{p}\" is the current folder."))?;
            }
            "CWD" | "XCWD" => {
                let v = self.resolve(arg);
                match self.real(&user, &v) {
                    Some(p) if p.is_dir() => {
                        self.cwd = v;
                        self.reply(250, "OK.")?;
                    }
                    _ => self.reply(550, "No such folder.")?,
                }
            }
            "CDUP" | "XCUP" => {
                self.cwd = self.resolve("..");
                self.reply(250, "OK.")?;
            }
            "TYPE" => self.reply(200, "Type set.")?,
            "MODE" | "STRU" => self.reply(200, "OK.")?,
            "ALLO" => self.reply(202, "No storage allocation needed.")?,
            "REST" => match arg.trim().parse::<u64>() {
                Ok(n) => {
                    self.rest = n;
                    self.reply(350, &format!("Restarting at {n}."))?;
                }
                Err(_) => self.reply(501, "Bad offset.")?,
            },
            "PASV" => self.cmd_pasv(false)?,
            "EPSV" => self.cmd_pasv(true)?,
            "PORT" => self.cmd_port(arg, false)?,
            "EPRT" => self.cmd_port(arg, true)?,
            "LIST" | "NLST" | "MLSD" => {
                if !user.can_read {
                    self.data = DataSetup::None;
                    return self.reply(550, "Permission denied.").map(|_| false);
                }
                self.cmd_list(&user, cmd, arg)?;
            }
            "MLST" => {
                let v = self.resolve(if arg.trim().is_empty() { "." } else { arg });
                match self.real(&user, &v).and_then(|p| fs::metadata(&p).ok().map(|m| (p, m))) {
                    Some((_, md)) => {
                        let line = format!(" {} {}", mlsx_facts(&md, &user), v);
                        self.reply_multi(250, &["Listing".to_string(), line], "End")?;
                    }
                    None => self.reply(550, "Not found.")?,
                }
            }
            "SIZE" => {
                let v = self.resolve(arg);
                match self.real(&user, &v).and_then(|p| fs::metadata(p).ok()) {
                    Some(md) if md.is_file() => self.reply(213, &md.len().to_string())?,
                    _ => self.reply(550, "Not a file.")?,
                }
            }
            "MDTM" => {
                let v = self.resolve(arg);
                match self.real(&user, &v).and_then(|p| fs::metadata(p).ok()) {
                    Some(md) => self.reply(213, &mlsx_time(md.modified().ok()))?,
                    None => self.reply(550, "Not found.")?,
                }
            }
            "RETR" => {
                if !user.can_read {
                    self.data = DataSetup::None;
                    return self.reply(550, "Permission denied.").map(|_| false);
                }
                self.cmd_retr(&user, arg)?;
            }
            "STOR" | "APPE" => {
                if !user.can_write {
                    self.data = DataSetup::None;
                    return self.reply(550, "Permission denied: you may not upload.").map(|_| false);
                }
                self.cmd_stor(&user, arg, cmd == "APPE")?;
            }
            "DELE" => {
                if !user.can_delete {
                    return self.reply(550, "Permission denied: you may not delete.").map(|_| false);
                }
                let v = self.resolve(arg);
                match self.real(&user, &v) {
                    Some(p) if p.is_file() => match fs::remove_file(&p) {
                        Ok(()) => {
                            self.log(LogKind::Ok, format!("Deleted {v}"));
                            self.reply(250, "Deleted.")?
                        }
                        Err(e) => self.reply(550, &format!("Cannot delete: {e}"))?,
                    },
                    _ => self.reply(550, "No such file.")?,
                }
            }
            "MKD" | "XMKD" => {
                if !user.can_write {
                    return self.reply(550, "Permission denied.").map(|_| false);
                }
                let v = self.resolve(arg);
                match self.real(&user, &v) {
                    Some(p) => match fs::create_dir(&p) {
                        Ok(()) => {
                            self.log(LogKind::Ok, format!("Created folder {v}"));
                            let q = v.replace('"', "\"\"");
                            self.reply(257, &format!("\"{q}\" created."))?
                        }
                        Err(e) => self.reply(550, &format!("Cannot create folder: {e}"))?,
                    },
                    None => self.reply(550, "Bad folder name.")?,
                }
            }
            "RMD" | "XRMD" => {
                if !user.can_delete {
                    return self.reply(550, "Permission denied.").map(|_| false);
                }
                let v = self.resolve(arg);
                if v == "/" {
                    return self.reply(550, "Cannot remove your home folder.").map(|_| false);
                }
                match self.real(&user, &v) {
                    Some(p) if p.is_dir() => match fs::remove_dir(&p) {
                        Ok(()) => {
                            self.log(LogKind::Ok, format!("Removed folder {v}"));
                            self.reply(250, "Removed.")?
                        }
                        Err(e) => self.reply(550, &format!("Cannot remove folder: {e}"))?,
                    },
                    _ => self.reply(550, "No such folder.")?,
                }
            }
            "RNFR" => {
                if !user.can_write {
                    return self.reply(550, "Permission denied.").map(|_| false);
                }
                let v = self.resolve(arg);
                match self.real(&user, &v) {
                    Some(p) if p.exists() && v != "/" => {
                        self.rename_from = Some(p);
                        self.reply(350, "Ready for RNTO.")?;
                    }
                    _ => self.reply(550, "No such file or folder.")?,
                }
            }
            "RNTO" => {
                let Some(from) = self.rename_from.take() else {
                    return self.reply(503, "Send RNFR first.").map(|_| false);
                };
                let v = self.resolve(arg);
                match self.real(&user, &v) {
                    Some(to) if v != "/" => match fs::rename(&from, &to) {
                        Ok(()) => {
                            self.log(LogKind::Ok, format!("Renamed to {v}"));
                            self.reply(250, "Renamed.")?
                        }
                        Err(e) => self.reply(550, &format!("Cannot rename: {e}"))?,
                    },
                    _ => self.reply(553, "Bad name.")?,
                }
            }
            "ABOR" => {
                self.data = DataSetup::None;
                self.reply(226, "Nothing to abort.")?;
            }
            "STAT" => self.reply(211, "PuirkleFTP Server, all good.")?,
            "SITE" => self.reply(504, "No SITE commands here.")?,
            _ => self.reply(502, "Command not implemented.")?,
        }
        Ok(false)
    }

    // ----- paths -----------------------------------------------------------

    /// Turn a client path (absolute or relative) into a clean virtual path like "/a/b".
    fn resolve(&self, arg: &str) -> String {
        let arg = arg.trim();
        let mut parts: Vec<&str> = if arg.starts_with('/') {
            Vec::new()
        } else {
            self.cwd.split('/').filter(|p| !p.is_empty()).collect()
        };
        for p in arg.split('/') {
            match p {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                other => parts.push(other),
            }
        }
        format!("/{}", parts.join("/"))
    }

    /// Map a virtual path to the real folder on this PC, never leaving the home folder.
    fn real(&self, user: &User, virt: &str) -> Option<PathBuf> {
        let mut p = PathBuf::from(&user.home);
        for part in virt.split('/').filter(|p| !p.is_empty()) {
            if part == ".." || part.contains(['\\', ':', '\0']) {
                return None;
            }
            p.push(part);
        }
        Some(p)
    }

    // ----- data connections --------------------------------------------------

    fn cmd_pasv(&mut self, extended: bool) -> io::Result<()> {
        let cfg = self.config();
        let local_ip = self.local.ip().to_canonical();
        let (lo, hi) = (cfg.passive_min.min(cfg.passive_max), cfg.passive_min.max(cfg.passive_max));
        let span = (hi - lo) as u32 + 1;
        let start = (self.id as u32).wrapping_mul(7919) % span;
        let mut listener = None;
        for i in 0..span {
            let port = lo + ((start + i) % span) as u16;
            if let Ok(l) = TcpListener::bind((local_ip, port)) {
                listener = Some(l);
                break;
            }
        }
        let Some(l) = listener else {
            self.log(LogKind::Err, format!("No free passive port between {lo} and {hi}"));
            return self.reply(425, "No free data port, try again.");
        };
        let port = l.local_addr()?.port();
        self.data = DataSetup::Passive(l);
        if extended {
            return self.reply(229, &format!("Entering Extended Passive Mode (|||{port}|)"));
        }
        let announce: Option<Ipv4Addr> = if !cfg.external_ip.trim().is_empty() && !self.peer.ip().to_canonical().is_loopback() {
            (cfg.external_ip.trim(), 0)
                .to_socket_addrs()
                .ok()
                .and_then(|mut a| a.find_map(|a| match a.ip() {
                    IpAddr::V4(v) => Some(v),
                    _ => None,
                }))
        } else {
            match local_ip {
                IpAddr::V4(v) => Some(v),
                IpAddr::V6(_) => None,
            }
        };
        match announce {
            Some(ip) => {
                let o = ip.octets();
                self.reply(
                    227,
                    &format!("Entering Passive Mode ({},{},{},{},{},{})", o[0], o[1], o[2], o[3], port >> 8, port & 0xff),
                )
            }
            None => {
                self.data = DataSetup::None;
                self.reply(425, "Use EPSV over IPv6.")
            }
        }
    }

    fn cmd_port(&mut self, arg: &str, extended: bool) -> io::Result<()> {
        let addr: Option<SocketAddr> = if extended {
            // |1|132.235.1.2|6275|
            let d = arg.chars().next().unwrap_or('|');
            let f: Vec<&str> = arg.split(d).collect();
            if f.len() >= 4 {
                f[2].parse::<IpAddr>().ok().zip(f[3].parse::<u16>().ok()).map(|(ip, p)| SocketAddr::new(ip, p))
            } else {
                None
            }
        } else {
            let n: Vec<u16> = arg.split(',').filter_map(|x| x.trim().parse().ok()).collect();
            if n.len() == 6 && n.iter().all(|&x| x <= 255) {
                let ip = Ipv4Addr::new(n[0] as u8, n[1] as u8, n[2] as u8, n[3] as u8);
                Some(SocketAddr::new(IpAddr::V4(ip), n[4] * 256 + n[5]))
            } else {
                None
            }
        };
        match addr {
            // Only connect back to the client itself (prevents "FTP bounce" abuse).
            Some(a) if a.ip().to_canonical() == self.peer.ip().to_canonical() && a.port() >= 1024 => {
                self.data = DataSetup::Active(a);
                self.reply(200, "PORT OK.")
            }
            Some(_) => self.reply(504, "Data connections may only go back to your own address."),
            None => self.reply(501, "Bad PORT address."),
        }
    }

    fn open_data(&mut self) -> io::Result<Stream> {
        let setup = std::mem::replace(&mut self.data, DataSetup::None);
        let tcp = match setup {
            DataSetup::None => return Err(io::Error::new(io::ErrorKind::NotConnected, "use PASV or PORT first")),
            DataSetup::Passive(l) => {
                l.set_nonblocking(true)?;
                let deadline = Instant::now() + Duration::from_secs(20);
                loop {
                    match l.accept() {
                        Ok((s, peer)) => {
                            if peer.ip().to_canonical() != self.peer.ip().to_canonical() {
                                self.log(LogKind::Err, format!("Rejected data connection from {}", peer.ip()));
                                continue;
                            }
                            s.set_nonblocking(false)?;
                            break s;
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            if Instant::now() > deadline {
                                return Err(io::Error::new(io::ErrorKind::TimedOut, "client never connected"));
                            }
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
            DataSetup::Active(a) => TcpStream::connect_timeout(&a, Duration::from_secs(15))?,
        };
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(120)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(120)));
        if self.prot_private {
            let tls = self.shared.tls.clone().ok_or_else(|| io::Error::other("TLS off"))?;
            Stream::tls(tcp, &tls)
        } else {
            Ok(Stream::Plain(tcp))
        }
    }

    // ----- transfers ---------------------------------------------------------

    fn cmd_list(&mut self, user: &User, cmd: &str, arg: &str) -> io::Result<()> {
        // Ignore "ls"-style flags such as -la.
        let target: String = arg
            .split_whitespace()
            .filter(|p| !p.starts_with('-'))
            .collect::<Vec<_>>()
            .join(" ");
        let v = self.resolve(if target.is_empty() { "." } else { &target });
        let Some(path) = self.real(user, &v) else {
            self.data = DataSetup::None;
            return self.reply(550, "Bad path.");
        };
        let md = match fs::metadata(&path) {
            Ok(m) => m,
            Err(_) => {
                self.data = DataSetup::None;
                return self.reply(550, "No such file or folder.");
            }
        };
        if cmd == "MLSD" && !md.is_dir() {
            self.data = DataSetup::None;
            return self.reply(501, "Not a folder.");
        }
        let mut entries: Vec<(String, fs::Metadata)> = Vec::new();
        if md.is_dir() {
            match fs::read_dir(&path) {
                Ok(rd) => {
                    for e in rd.flatten() {
                        let name = e.file_name().to_string_lossy().into_owned();
                        if let Ok(m) = fs::metadata(e.path()) {
                            entries.push((name, m));
                        }
                    }
                }
                Err(e) => {
                    self.data = DataSetup::None;
                    return self.reply(550, &format!("Cannot read folder: {e}"));
                }
            }
        } else {
            entries.push((Path::new(&path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(), md));
        }
        entries.sort_by(|a, b| a.0.to_lowercase().cmp(&b.0.to_lowercase()));
        let mut out = String::new();
        for (name, m) in &entries {
            match cmd {
                "NLST" => out.push_str(&format!("{name}\r\n")),
                "MLSD" => out.push_str(&format!("{} {name}\r\n", mlsx_facts(m, user))),
                _ => out.push_str(&format!("{} {name}\r\n", ls_line(m))),
            }
        }
        self.reply(150, "Here comes the listing.")?;
        let mut data = match self.open_data() {
            Ok(d) => d,
            Err(e) => return self.reply(425, &format!("Cannot open data connection: {e}")),
        };
        let r = data.write_all(out.as_bytes()).and_then(|_| data.flush());
        data.finish();
        match r {
            Ok(()) => self.reply(226, "Listing sent."),
            Err(e) => self.reply(426, &format!("Listing interrupted: {e}")),
        }
    }

    fn cmd_retr(&mut self, user: &User, arg: &str) -> io::Result<()> {
        let v = self.resolve(arg);
        let offset = std::mem::take(&mut self.rest);
        let Some(path) = self.real(user, &v).filter(|p| p.is_file()) else {
            self.data = DataSetup::None;
            return self.reply(550, "No such file.");
        };
        let mut file = match fs::File::open(&path) {
            Ok(f) => f,
            Err(e) => {
                self.data = DataSetup::None;
                return self.reply(550, &format!("Cannot open file: {e}"));
            }
        };
        if offset > 0 && file.seek(SeekFrom::Start(offset)).is_err() {
            self.data = DataSetup::None;
            return self.reply(550, "Cannot resume at that position.");
        }
        self.reply(150, "Sending file.")?;
        let mut data = match self.open_data() {
            Ok(d) => d,
            Err(e) => return self.reply(425, &format!("Cannot open data connection: {e}")),
        };
        let r = self.pump(&mut file, &mut data, &v, false);
        data.finish();
        self.end_transfer(r, &v, false)
    }

    fn cmd_stor(&mut self, user: &User, arg: &str, append: bool) -> io::Result<()> {
        let v = self.resolve(arg);
        let offset = std::mem::take(&mut self.rest);
        let Some(path) = self.real(user, &v).filter(|_| v != "/") else {
            self.data = DataSetup::None;
            return self.reply(553, "Bad file name.");
        };
        if path.is_dir() {
            self.data = DataSetup::None;
            return self.reply(553, "A folder with that name exists.");
        }
        if path.exists() && !user.can_delete && !append && offset == 0 {
            // Overwriting would destroy the old file: treat like delete.
            self.data = DataSetup::None;
            return self.reply(550, "Permission denied: you may not overwrite files.");
        }
        let opened = if append {
            fs::OpenOptions::new().create(true).append(true).open(&path)
        } else if offset > 0 {
            fs::OpenOptions::new().create(true).truncate(false).write(true).open(&path).and_then(|mut f| {
                f.seek(SeekFrom::Start(offset))?;
                f.set_len(offset)?;
                Ok(f)
            })
        } else {
            fs::File::create(&path)
        };
        let mut file = match opened {
            Ok(f) => f,
            Err(e) => {
                self.data = DataSetup::None;
                return self.reply(550, &format!("Cannot write file: {e}"));
            }
        };
        self.reply(150, "Ready to receive.")?;
        let mut data = match self.open_data() {
            Ok(d) => d,
            Err(e) => return self.reply(425, &format!("Cannot open data connection: {e}")),
        };
        let r = self.pump(&mut data, &mut file, &v, true).and_then(|n| file.flush().map(|_| n));
        data.finish();
        self.end_transfer(r, &v, true)
    }

    fn pump(&mut self, from: &mut dyn Read, to: &mut dyn Write, name: &str, upload: bool) -> io::Result<u64> {
        let info = TransferInfo {
            name: name.to_string(),
            upload,
            bytes: 0,
            started: Instant::now(),
        };
        self.shared.update_session(self.id, |s| s.transfer = Some(info));
        let mut buf = vec![0u8; 128 * 1024];
        let mut total = 0u64;
        let mut last = Instant::now();
        let result = loop {
            let n = match from.read(&mut buf) {
                Ok(0) => break Ok(total),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => break Err(e),
            };
            if let Err(e) = to.write_all(&buf[..n]) {
                break Err(e);
            }
            total += n as u64;
            let counter = if upload { &self.shared.bytes_up } else { &self.shared.bytes_down };
            counter.fetch_add(n as u64, Ordering::Relaxed);
            if last.elapsed() > Duration::from_millis(200) {
                last = Instant::now();
                self.shared.update_session(self.id, |s| {
                    if let Some(t) = s.transfer.as_mut() {
                        t.bytes = total;
                    }
                });
                (self.shared.repaint)();
            }
        };
        let _ = to.flush();
        self.shared.update_session(self.id, |s| s.transfer = None);
        result
    }

    fn end_transfer(&mut self, r: io::Result<u64>, name: &str, upload: bool) -> io::Result<()> {
        match r {
            Ok(n) => {
                let verb = if upload { "Received" } else { "Sent" };
                self.log(LogKind::Ok, format!("{verb} {name} ({})", crate::server::human_size(n)));
                self.reply(226, "Transfer complete.")
            }
            Err(e) => {
                self.log(LogKind::Err, format!("Transfer of {name} failed: {e}"));
                self.reply(426, &format!("Transfer failed: {e}"))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Listing formats
// ---------------------------------------------------------------------------

fn ls_line(md: &fs::Metadata) -> String {
    let (kind, perm) = if md.is_dir() { ('d', "rwxr-xr-x") } else { ('-', "rw-r--r--") };
    let size = if md.is_dir() { 0 } else { md.len() };
    // Listings use UTC, like most FTP servers; clients convert to local time.
    let when = md
        .modified()
        .ok()
        .map(chrono::DateTime::<chrono::Utc>::from)
        .unwrap_or_else(chrono::Utc::now);
    let six_months = chrono::Duration::days(180);
    let date = if chrono::Utc::now().signed_duration_since(when) < six_months {
        when.format("%b %d %H:%M").to_string()
    } else {
        when.format("%b %d  %Y").to_string()
    };
    format!("{kind}{perm} 1 ftp ftp {size:>13} {date}")
}

fn mlsx_time(t: Option<SystemTime>) -> String {
    let t = t.unwrap_or_else(SystemTime::now);
    chrono::DateTime::<chrono::Utc>::from(t).format("%Y%m%d%H%M%S").to_string()
}

fn mlsx_facts(md: &fs::Metadata, user: &User) -> String {
    let mut perm = String::new();
    if md.is_dir() {
        if user.can_read {
            perm.push_str("el");
        }
        if user.can_write {
            perm.push_str("cmf");
        }
        if user.can_delete {
            perm.push_str("dp");
        }
        format!("type=dir;modify={};perm={perm};", mlsx_time(md.modified().ok()))
    } else {
        if user.can_read {
            perm.push('r');
        }
        if user.can_write {
            perm.push_str("awf");
        }
        if user.can_delete {
            perm.push('d');
        }
        format!("type=file;size={};modify={};perm={perm};", md.len(), mlsx_time(md.modified().ok()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listing_parses_with_suppaftp() {
        let md = fs::metadata(std::env::current_exe().unwrap()).unwrap();
        let line = format!("{} my file.bin", ls_line(&md));
        let f: suppaftp::list::File = line.parse().unwrap();
        assert_eq!(f.name(), "my file.bin");
        assert_eq!(f.size() as u64, md.len());
        assert!(!f.is_directory());
    }
}

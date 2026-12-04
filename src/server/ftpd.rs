//! The FTP / FTPS server engine. One thread accepts connections; every client
//! gets its own thread. Users see the folders ("mounts") given to them and
//! their group, arranged under "/".

use super::alerts::{self, Kind as AlertKind};
use super::config::{self, ServerConfig, TlsMode, User};
use super::history::{self, Action};
use super::ipfilter::{self, Bans};
use super::limit::{self, Bucket, SharedBucket};
use super::vfs::{Node, Perms, Resolved, Vfs};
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
    bans: Arc<Mutex<Bans>>,
    /// Server-wide speed limits, shared by all transfers.
    limit_down: SharedBucket,
    limit_up: SharedBucket,
    pub bytes_down: AtomicU64,
    pub bytes_up: AtomicU64,
    pub total_sessions: AtomicU64,
    /// Disk use per user (lower-case name): when it was measured, and the bytes.
    usage: Mutex<HashMap<String, (Instant, u64)>>,
}

/// The result of checking a user name and password (FTP, SFTP or the web page).
pub enum Login {
    Ok(User),
    Wrong,
    /// Wrong, and the address is now banned.
    Banned,
    /// Right, but none of the user's folders exist.
    NoFolders,
}

impl Shared {
    /// Check a login and do the bookkeeping: log, failed-login bans, alerts.
    /// With two-factor login on, `code` is the 6-digit code; when it is None the code
    /// may be typed right after the password ("password123456") for FTP clients.
    pub fn check_login(&self, session: u64, name: &str, password: &str, code: Option<&str>, ip: IpAddr, via: &str) -> Login {
        let cfg = self.config.read().map(|c| c.clone()).unwrap_or_default();
        let who = ip.to_string();
        let ok = cfg.find_user(name).filter(|u| u.enabled).filter(|u| {
            if u.totp_secret.is_empty() {
                return u.check_password(password);
            }
            match code {
                Some(c) => u.check_password(password) && super::totp::verify(&u.totp_secret, c),
                None => super::totp::split_password_code(password)
                    .is_some_and(|(p, c)| u.check_password(p) && super::totp::verify(&u.totp_secret, c)),
            }
        });
        match ok {
            Some(u) => {
                let mounts = cfg.effective_mounts(u);
                if !mounts.iter().any(|m| Path::new(&m.real_path).is_dir()) {
                    let list: Vec<String> = mounts.iter().map(|m| m.real_path.clone()).collect();
                    let list = if list.is_empty() { "no folders set up".to_string() } else { list.join(", ") };
                    self.log(session, &who, LogKind::Err, format!("Login refused: none of the folders of {} exist ({list})", u.name));
                    return Login::NoFolders;
                }
                let who = format!("{} ({ip})", u.name);
                self.log(session, &who, LogKind::Ok, format!("Logged in as {} ({via})", u.name));
                alerts::notify(&cfg, AlertKind::Login, format!("{} logged in from {ip} ({via})", u.name));
                Login::Ok(u.clone())
            }
            None => {
                self.log(session, &who, LogKind::Err, format!("Login failed for \"{name}\" ({via})"));
                let banned = self.bans.lock().map(|mut b| b.record_failure(ip, &cfg)).unwrap_or(false);
                if banned {
                    let text = format!("Banned {ip} for {} minutes after {} failed logins (last tried user \"{name}\")", cfg.ban_minutes.max(1), cfg.ban_after_failed);
                    alerts::notify(&cfg, AlertKind::Ban, text.clone());
                    self.log(session, &who, LogKind::Err, text);
                    return Login::Banned;
                }
                Login::Wrong
            }
        }
    }

    /// May this address connect now? (IP rules, bans, connection limit.) Logs refusals.
    pub fn admit(&self, ip: IpAddr, via: &str) -> Result<(), &'static str> {
        let (max, allowed) = self.config.read().map(|c| (c.max_connections, ipfilter::is_allowed(&c, ip))).unwrap_or((50, true));
        let why = if !allowed {
            Some(("Your address is not allowed to connect to this server.", "address blocked by the IP rules"))
        } else if self.is_banned(ip) {
            Some(("Too many failed logins from your address. Try again later.", "address is banned"))
        } else if self.sessions.lock().map(|m| m.len()).unwrap_or(0) >= max {
            Some(("Too many users connected, please try again later.", "too many connections"))
        } else {
            None
        };
        match why {
            Some((to_client, log)) => {
                self.log(0, &ip.to_string(), LogKind::Err, format!("Refused ({via}): {log}"));
                Err(to_client)
            }
            None => Ok(()),
        }
    }

    /// Add a connection to the dashboard list; `stream` is used to kick it.
    pub fn register(&self, ip: IpAddr, stream: TcpStream, secure: bool) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut m) = self.sessions.lock() {
            m.insert(id, SessionSlot { ip: ip.to_string(), user: String::new(), since: Instant::now(), secure, transfer: None, stream });
        }
        self.total_sessions.fetch_add(1, Ordering::Relaxed);
        id
    }

    pub fn unregister(&self, id: u64) {
        if let Ok(mut m) = self.sessions.lock() {
            m.remove(&id);
        }
    }

    pub fn set_session_user(&self, id: u64, user: &str) {
        self.update_session(id, |s| s.user = user.to_string());
    }

    pub fn set_transfer(&self, id: u64, t: Option<TransferInfo>) {
        self.update_session(id, |s| s.transfer = t);
        (self.repaint)();
    }

    pub fn stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    pub fn logs(&self, session: u64, who: &str, kind: LogKind, text: impl Into<String>) {
        self.log(session, who, kind, text);
    }

    /// Count bytes for the dashboard and apply the server-wide and the user's speed limit.
    pub fn throttle(&self, upload: bool, user: Option<&User>, n: usize, own: &mut Bucket) {
        let cfg = self.config();
        let (ud, uu) = user.map(|u| cfg.user_limits(u)).unwrap_or((0, 0));
        let (global, rate, user_rate) = if upload { (&self.limit_up, cfg.max_up_kbps * 1024, uu) } else { (&self.limit_down, cfg.max_down_kbps * 1024, ud) };
        global.set_rate(rate);
        global.throttle(n);
        own.set_rate(user_rate);
        let wait = own.take(n);
        if !wait.is_zero() {
            thread::sleep(wait);
        }
        let counter = if upload { &self.bytes_up } else { &self.bytes_down };
        counter.fetch_add(n as u64, Ordering::Relaxed);
    }

    /// Add a line to the transfer history (if it is turned on).
    #[allow(clippy::too_many_arguments)]
    pub fn history(&self, user: &str, ip: &str, action: Action, path: &str, bytes: u64, started: Instant, ok: bool, note: &str) {
        if !self.config().keep_history {
            return;
        }
        history::record(&history::Entry {
            time: chrono::Utc::now().timestamp(),
            user: user.to_string(),
            ip: ip.to_string(),
            action,
            path: path.to_string(),
            bytes,
            secs: started.elapsed().as_secs_f64(),
            ok,
            note: note.to_string(),
        });
    }

    /// Bytes stored in the folders this user can upload to (measured at most every 5 minutes).
    pub fn used_bytes(&self, user: &User) -> u64 {
        let key = user.name.to_lowercase();
        if let Some((at, n)) = self.usage.lock().ok().and_then(|m| m.get(&key).copied()) {
            if at.elapsed() < Duration::from_secs(300) {
                return n;
            }
        }
        let n = disk_usage(&self.config().effective_mounts(user));
        if let Ok(mut m) = self.usage.lock() {
            m.insert(key, (Instant::now(), n));
        }
        n
    }

    pub fn adjust_usage(&self, user: &str, delta: i64) {
        if let Ok(mut m) = self.usage.lock() {
            if let Some(e) = m.get_mut(&user.to_lowercase()) {
                e.1 = e.1.saturating_add_signed(delta);
            }
        }
    }

    pub fn forget_usage(&self, user: &str) {
        if let Ok(mut m) = self.usage.lock() {
            m.remove(&user.to_lowercase());
        }
    }

    pub fn sessions_view(&self) -> Vec<SessionView> {
        let mut v: Vec<SessionView> = self
            .sessions
            .lock()
            .map(|m| {
                m.iter()
                    .map(|(id, s)| SessionView { id: *id, ip: s.ip.clone(), user: s.user.clone(), since: s.since, secure: s.secure, transfer: s.transfer.clone() })
                    .collect()
            })
            .unwrap_or_default();
        v.sort_by_key(|s| s.id);
        v
    }

    pub fn kick(&self, id: u64) {
        let found = match self.sessions.lock() {
            Ok(m) => m.get(&id).map(|s| s.stream.shutdown(Shutdown::Both)).is_some(),
            Err(_) => false,
        };
        if found {
            self.log(id, "", LogKind::Info, "Disconnected by the administrator");
        }
    }

    pub fn bans_list(&self) -> Vec<(String, u64)> {
        self.bans.lock().map(|mut b| b.list()).unwrap_or_default()
    }

    pub fn unban(&self, ip: &str) {
        if self.bans.lock().map(|mut b| b.unban(ip)).unwrap_or(false) {
            self.log(0, "", LogKind::Info, format!("Unbanned {ip}"));
        }
    }

    /// Replace the running settings (from the web page) and save them to disk.
    pub fn change_config(&self, f: impl FnOnce(&mut ServerConfig)) -> Result<(), String> {
        let mut cfg = ServerConfig::load();
        f(&mut cfg);
        cfg.save()?;
        if let Ok(mut c) = self.config.write() {
            *c = cfg;
        }
        Ok(())
    }

    pub fn tls_config(&self) -> Option<Arc<rustls::ServerConfig>> {
        self.tls.clone()
    }

    /// A wrong password somewhere other than a user login (web administrator, share link):
    /// counts towards the same ban.
    pub fn record_failed_login(&self, ip: IpAddr, what: &str) {
        let cfg = self.config();
        if self.bans.lock().map(|mut b| b.record_failure(ip, &cfg)).unwrap_or(false) {
            let text = format!("Banned {ip} for {} minutes after {} wrong passwords ({what})", cfg.ban_minutes.max(1), cfg.ban_after_failed);
            alerts::notify(&cfg, AlertKind::Ban, text.clone());
            self.log(0, &ip.to_string(), LogKind::Err, text);
        }
    }

    pub fn is_banned(&self, ip: IpAddr) -> bool {
        self.bans.lock().map(|mut b| b.is_banned(ip)).unwrap_or(false)
    }

    pub fn config(&self) -> ServerConfig {
        self.config.read().map(|c| c.clone()).unwrap_or_default()
    }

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
        self.shared.sessions_view()
    }

    pub fn stats(&self) -> (u64, u64, u64) {
        (
            self.shared.bytes_down.load(Ordering::Relaxed),
            self.shared.bytes_up.load(Ordering::Relaxed),
            self.shared.total_sessions.load(Ordering::Relaxed),
        )
    }

    /// Apply changed users, groups, limits and IP rules to the running server.
    pub fn update_config(&self, cfg: ServerConfig) {
        if self.shared.tls.is_some() {
            // The Let's Encrypt domain may have been set or cleared.
            let _ = super::config::reload_certificate(&cfg);
        }
        if let Ok(mut c) = self.shared.config.write() {
            *c = cfg;
        }
    }

    pub fn kick(&self, id: u64) {
        self.shared.kick(id);
    }

    /// Currently banned addresses with the seconds left.
    pub fn bans(&self) -> Vec<(String, u64)> {
        self.shared.bans_list()
    }

    pub fn unban(&self, ip: &str) {
        self.shared.unban(ip);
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
    start_with_bans(cfg, log_tx, repaint, Arc::default())
}

/// Like `start`, keeping an existing ban list (used when the listener restarts).
pub fn start_with_bans(
    cfg: ServerConfig,
    log_tx: Sender<LogEvent>,
    repaint: impl Fn() + Send + Sync + 'static,
    bans: Arc<Mutex<Bans>>,
) -> Result<ServerHandle, String> {
    let tls = match cfg.tls {
        TlsMode::Off => None,
        _ => Some(super::config::tls_config(&cfg)?),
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

    let (down, up) = (cfg.max_down_kbps * 1024, cfg.max_up_kbps * 1024);
    let shared = Arc::new(Shared {
        config: RwLock::new(cfg),
        sessions: Mutex::new(HashMap::new()),
        log_tx: Mutex::new(log_tx),
        repaint: Box::new(repaint),
        stop: AtomicBool::new(false),
        tls,
        next_id: AtomicU64::new(1),
        bans,
        limit_down: SharedBucket::new(down),
        limit_up: SharedBucket::new(up),
        bytes_down: AtomicU64::new(0),
        bytes_up: AtomicU64::new(0),
        total_sessions: AtomicU64::new(0),
        usage: Mutex::new(HashMap::new()),
    });

    if shared.tls.is_some() {
        // Let's Encrypt: fetch and renew the certificate while the server runs.
        let (a, b, c, d) = (shared.clone(), shared.clone(), shared.clone(), Arc::downgrade(&shared));
        super::acme::spawn_renewer(
            move || a.config.read().map(|c| c.clone()).unwrap_or_default(),
            move |kind, text: String| {
                if kind == LogKind::Err {
                    alerts::notify(&b.config.read().map(|c| c.clone()).unwrap_or_default(), AlertKind::Problem, text.clone());
                }
                b.log(0, "", kind, text)
            },
            move |cfg| {
                if let Err(e) = super::config::reload_certificate(cfg) {
                    alerts::notify(cfg, AlertKind::Problem, format!("Could not load the new certificate: {e}"));
                    c.log(0, "", LogKind::Err, format!("Could not load the new certificate: {e}"));
                }
            },
            // Stop with the server (also when only this thread still holds it).
            move || d.upgrade().map_or(true, |s| s.stop.load(Ordering::SeqCst)),
        );
    }

    let mut threads = Vec::new();
    {
        let c = shared.config();
        if c.sftp_enabled {
            match super::sftpd::start(shared.clone(), &c) {
                Ok(t) => threads.push(t),
                Err(e) => shared.log(0, "", LogKind::Err, format!("SFTP could not start: {e}")),
            }
        }
        if c.web_enabled {
            match super::webd::start(shared.clone(), &c) {
                Ok(t) => threads.push(t),
                Err(e) => shared.log(0, "", LogKind::Err, format!("The web page could not start: {e}")),
            }
        }
    }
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

fn refuse(stream: TcpStream, msg: &str) {
    let mut s = stream;
    let _ = s.write_all(format!("421 {msg}\r\n").as_bytes());
    let _ = s.shutdown(Shutdown::Both);
}

fn accept_loop(listener: TcpListener, shared: Arc<Shared>) {
    if let Ok(a) = listener.local_addr() {
        shared.log(0, "", LogKind::Ok, format!("Listening on {a}"));
    }
    while !shared.stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, peer)) => {
                let _ = stream.set_nonblocking(false);
                let ip = peer.ip().to_canonical();
                let (max, allowed) = shared
                    .config
                    .read()
                    .map(|c| (c.max_connections, ipfilter::is_allowed(&c, ip)))
                    .unwrap_or((50, true));
                if !allowed {
                    refuse(stream, "Your address is not allowed to connect to this server.");
                    shared.log(0, &ip.to_string(), LogKind::Err, "Refused: address blocked by the IP rules");
                    continue;
                }
                if shared.bans.lock().map(|mut b| b.is_banned(ip)).unwrap_or(false) {
                    refuse(stream, "Too many failed logins from your address. Try again later.");
                    shared.log(0, &ip.to_string(), LogKind::Err, "Refused: address is banned");
                    continue;
                }
                let count = shared.sessions.lock().map(|m| m.len()).unwrap_or(0);
                if count >= max {
                    refuse(stream, "Too many users connected, please try again later.");
                    shared.log(0, &ip.to_string(), LogKind::Err, "Refused: too many connections");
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

/// What RNFR picked: the real path and the mount it lives in.
struct RenameFrom {
    path: PathBuf,
    mount: String,
}

struct Session {
    id: u64,
    shared: Arc<Shared>,
    ctrl: Stream,
    buf: Vec<u8>,
    peer: SocketAddr,
    local: SocketAddr,
    pending_user: Option<String>,
    /// The domain name the client said it connected to (FTP HOST command).
    host_name: Option<String>,
    user: Option<User>,
    /// The logged-in user's folders, refreshed before every command.
    vfs: Vfs,
    failed_logins: u32,
    cwd: String,
    rest: u64,
    rename_from: Option<RenameFrom>,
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
        host_name: None,
        user: None,
        vfs: Vfs::default(),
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

/// Parse an MFMT / MDTM time "YYYYMMDDHHMMSS[.sss]" (UTC).
fn parse_ftp_time(s: &str) -> Option<SystemTime> {
    let digits = s.split('.').next()?;
    if digits.len() != 14 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n = |a: usize, b: usize| digits[a..b].parse::<u32>().ok();
    let date = chrono::NaiveDate::from_ymd_opt(n(0, 4)? as i32, n(4, 6)?, n(6, 8)?)?;
    let dt = date.and_hms_opt(n(8, 10)?, n(10, 12)?, n(12, 14)?)?;
    let secs = dt.and_utc().timestamp();
    if secs >= 0 {
        Some(SystemTime::UNIX_EPOCH + Duration::from_secs(secs as u64))
    } else {
        Some(SystemTime::UNIX_EPOCH - Duration::from_secs(secs.unsigned_abs()))
    }
}

const MOUNT_POINT_MSG: &str = "This is a shared folder set up by the server owner; it cannot be renamed or deleted.";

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

    /// Reply with an error and forget any prepared data connection.
    fn deny(&mut self, code: u16, text: &str) -> io::Result<()> {
        self.data = DataSetup::None;
        self.reply(code, text)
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

    /// Pick up changed settings for the logged-in user. None if the account is gone or disabled.
    fn refresh_user(&mut self) -> Option<User> {
        let name = self.user.as_ref()?.name.clone();
        let cfg = self.shared.config.read().ok()?;
        let u = cfg.find_user(&name).filter(|u| u.enabled)?.clone();
        self.vfs = Vfs::new(cfg.effective_mounts(&u));
        drop(cfg);
        self.user = Some(u.clone());
        Some(u)
    }

    fn lookup(&self, virt: &str) -> Option<Resolved> {
        self.vfs.resolve(virt)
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
            "HOST" => {
                // RFC 7151: the domain name the client wants, sent before logging in.
                if self.user.is_some() || self.pending_user.is_some() {
                    self.reply(503, "HOST must come before USER.")?;
                    return Ok(false);
                }
                let name = config::clean_host(arg);
                if name.is_empty() {
                    self.reply(501, "Which host?")?;
                } else if !self.config().host_allowed(Some(&name)) {
                    self.log(LogKind::Err, format!("Refused: connected as {name}, which is not an allowed domain"));
                    self.reply(504, "This server does not answer to that name.")?;
                } else {
                    self.host_name = Some(name);
                    self.reply(220, "Host accepted.")?;
                }
                return Ok(false);
            }
            "USER" => {
                if self.config().tls == TlsMode::Require && !matches!(self.ctrl, Stream::Tls(_)) {
                    self.reply(530, "This server requires FTPS (FTP over TLS). Choose FTPS in your FTP program.")?;
                    return Ok(false);
                }
                // The name the client used: FTP HOST, else the TLS server name (SNI).
                let name = self.host_name.clone().or_else(|| match &self.ctrl {
                    Stream::Tls(s) => s.conn.server_name().map(str::to_string),
                    _ => None,
                });
                if !self.config().host_allowed(name.as_deref()) {
                    let shown = name.clone().unwrap_or_else(|| "an IP address or without a name".into());
                    self.log(LogKind::Err, format!("Refused: connected as {shown}, which is not an allowed domain"));
                    self.reply(
                        530,
                        if name.is_some() {
                            "This server does not answer to that name."
                        } else {
                            "Connect using the server's domain name, with FTPS."
                        },
                    )?;
                    return Ok(true);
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
                let ip = self.peer.ip().to_canonical();
                match self.shared.check_login(self.id, &name, arg, None, ip, "FTP") {
                    Login::Ok(u) => {
                        let display = u.name.clone();
                        self.vfs = Vfs::new(self.config().effective_mounts(&u));
                        self.user = Some(u);
                        self.cwd = "/".into();
                        self.shared.update_session(self.id, |s| s.user = display.clone());
                        self.reply(230, "Logged in.")?;
                    }
                    Login::NoFolders => {
                        self.reply(530, "Your folders are not available. Ask the server owner.")?;
                    }
                    Login::Banned => {
                        self.reply(421, "Too many failed logins. Your address is blocked for a while.")?;
                        return Ok(true);
                    }
                    Login::Wrong => {
                        self.failed_logins += 1;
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
                    " MFMT".into(),
                    " REST STREAM".into(),
                    " EPSV".into(),
                    " HOST".into(),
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

        if self.user.is_none() {
            self.reply(530, "Please log in with USER and PASS.")?;
            return Ok(false);
        }
        if self.refresh_user().is_none() {
            self.log(LogKind::Info, "Account was removed or turned off; disconnecting");
            self.reply(421, "Your account was removed or turned off.")?;
            return Ok(true);
        }

        match cmd {
            "PWD" | "XPWD" => {
                let p = self.cwd.replace('"', "\"\"");
                self.reply(257, &format!("\"{p}\" is the current folder."))?;
            }
            "CWD" | "XCWD" => {
                let v = self.resolve(arg);
                match self.lookup(&v).map(|r| r.node) {
                    Some(Node::Virtual) => {
                        self.cwd = v;
                        self.reply(250, "OK.")?;
                    }
                    Some(Node::Real { path, .. }) if path.is_dir() => {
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
            "LIST" | "NLST" | "MLSD" => self.cmd_list(cmd, arg)?,
            "MLST" => {
                let v = self.resolve(if arg.trim().is_empty() { "." } else { arg });
                let facts = match self.lookup(&v) {
                    Some(Resolved { node: Node::Virtual, perms }) => Some(mlsx_facts(&EntryInfo::folder(), perms)),
                    Some(Resolved { node: Node::Real { path, .. }, perms }) => {
                        fs::metadata(path).ok().map(|md| mlsx_facts(&EntryInfo::of(&md), perms))
                    }
                    None => None,
                };
                match facts {
                    Some(f) => self.reply_multi(250, &["Listing".to_string(), format!(" {f} {v}")], "End")?,
                    None => self.reply(550, "Not found.")?,
                }
            }
            "SIZE" => {
                let v = self.resolve(arg);
                match self.real_path(&v).and_then(|p| fs::metadata(p).ok()) {
                    Some(md) if md.is_file() => self.reply(213, &md.len().to_string())?,
                    _ => self.reply(550, "Not a file.")?,
                }
            }
            "MDTM" => {
                let v = self.resolve(arg);
                match self.real_path(&v).and_then(|p| fs::metadata(p).ok()) {
                    Some(md) => self.reply(213, &mlsx_time(md.modified().ok()))?,
                    None => self.reply(550, "Not found.")?,
                }
            }
            "MFMT" => self.cmd_mfmt(arg)?,
            "RETR" => self.cmd_retr(arg)?,
            "STOR" | "APPE" => self.cmd_stor(arg, cmd == "APPE")?,
            "DELE" => {
                let v = self.resolve(arg);
                match self.lookup(&v) {
                    Some(Resolved { node: Node::Real { is_mount_point: true, .. }, .. }) => self.reply(550, MOUNT_POINT_MSG)?,
                    Some(Resolved { perms, .. }) if !perms.delete => self.reply(550, "Permission denied: you may not delete here.")?,
                    Some(Resolved { node: Node::Real { path, .. }, .. }) if path.is_file() => match {
                        let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                        fs::remove_file(&path).map(|_| size)
                    } {
                        Ok(size) => {
                            self.adjust_usage(-(size as i64));
                            self.record(Action::Delete, &v, size, Instant::now(), true, "");
                            self.log(LogKind::Ok, format!("Deleted {v}"));
                            self.reply(250, "Deleted.")?
                        }
                        Err(e) => self.reply(550, &format!("Cannot delete: {e}"))?,
                    },
                    _ => self.reply(550, "No such file.")?,
                }
            }
            "MKD" | "XMKD" => {
                let v = self.resolve(arg);
                match self.lookup(&v) {
                    Some(Resolved { perms, .. }) if !perms.write => self.reply(550, "Permission denied: you may not create folders here.")?,
                    Some(Resolved { node: Node::Real { path, is_mount_point: false, .. }, .. }) => match fs::create_dir(&path) {
                        Ok(()) => {
                            self.log(LogKind::Ok, format!("Created folder {v}"));
                            let q = v.replace('"', "\"\"");
                            self.reply(257, &format!("\"{q}\" created."))?
                        }
                        Err(e) => self.reply(550, &format!("Cannot create folder: {e}"))?,
                    },
                    Some(_) => self.reply(550, "That folder already exists.")?,
                    None => self.reply(550, "You cannot create a folder there.")?,
                }
            }
            "RMD" | "XRMD" => {
                let v = self.resolve(arg);
                match self.lookup(&v) {
                    Some(Resolved { node: Node::Real { is_mount_point: true, .. } | Node::Virtual, .. }) => {
                        self.reply(550, MOUNT_POINT_MSG)?
                    }
                    Some(Resolved { perms, .. }) if !perms.delete => self.reply(550, "Permission denied: you may not delete here.")?,
                    Some(Resolved { node: Node::Real { path, .. }, .. }) if path.is_dir() => match fs::remove_dir(&path) {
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
                let v = self.resolve(arg);
                match self.lookup(&v) {
                    Some(Resolved { node: Node::Real { is_mount_point: true, .. } | Node::Virtual, .. }) => {
                        self.reply(550, MOUNT_POINT_MSG)?
                    }
                    Some(Resolved { perms, .. }) if !perms.write => self.reply(550, "Permission denied: you may not rename here.")?,
                    Some(Resolved { node: Node::Real { path, mount, .. }, .. }) if path.exists() => {
                        self.rename_from = Some(RenameFrom { path, mount });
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
                match self.lookup(&v) {
                    Some(Resolved { node: Node::Real { is_mount_point: true, .. } | Node::Virtual, .. }) => {
                        self.reply(553, MOUNT_POINT_MSG)?
                    }
                    Some(Resolved { node: Node::Real { mount, .. }, .. }) if mount != from.mount => self.reply(
                        553,
                        "Cannot move between two different shared folders. Download and upload it instead.",
                    )?,
                    Some(Resolved { perms, .. }) if !perms.write => self.reply(553, "Permission denied: you may not rename here.")?,
                    // Renaming "a.txt" to "a.exe" would get round the upload rules.
                    Some(_) if from.path.is_file() && self.config().upload_refused(v.rsplit('/').next().unwrap_or("")).is_some() => {
                        let why = self.config().upload_refused(v.rsplit('/').next().unwrap_or("")).unwrap_or_default();
                        self.reply(553, &why)?
                    }
                    Some(Resolved { node: Node::Real { path: to, .. }, .. }) => match fs::rename(&from.path, &to) {
                        Ok(()) => {
                            self.log(LogKind::Ok, format!("Renamed to {v}"));
                            self.reply(250, "Renamed.")?
                        }
                        Err(e) => self.reply(550, &format!("Cannot rename: {e}"))?,
                    },
                    None => self.reply(553, "Bad name.")?,
                }
            }
            "ABOR" => {
                self.data = DataSetup::None;
                self.reply(226, "Nothing to abort.")?;
            }
            "STAT" => self.reply(211, "PuirkleFTP Server, all good.")?,
            "SITE" => {
                if arg.trim().to_ascii_uppercase().starts_with("CHMOD") {
                    self.reply(200, "Permissions are not used on this Windows server.")?;
                } else {
                    self.reply(504, "Only SITE CHMOD is understood here (and it changes nothing).")?;
                }
            }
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

    /// The real file or folder on this PC for a virtual path, never leaving the user's folders.
    fn real_path(&self, virt: &str) -> Option<PathBuf> {
        match self.lookup(virt)?.node {
            Node::Real { path, .. } => Some(path),
            Node::Virtual => None,
        }
    }

    fn cmd_mfmt(&mut self, arg: &str) -> io::Result<()> {
        let Some((when, name)) = arg.trim_start().split_once(' ') else {
            return self.reply(501, "Use: MFMT YYYYMMDDHHMMSS path");
        };
        let Some(time) = parse_ftp_time(when) else {
            return self.reply(501, "Bad time; use YYYYMMDDHHMMSS (UTC).");
        };
        let v = self.resolve(name);
        let path = match self.lookup(&v) {
            Some(Resolved { perms, .. }) if !perms.write => return self.reply(550, "Permission denied: you may not change files here."),
            Some(Resolved { node: Node::Real { path, .. }, .. }) if path.is_file() => path,
            _ => return self.reply(550, "No such file."),
        };
        match fs::OpenOptions::new().write(true).open(&path).and_then(|f| f.set_modified(time)) {
            Ok(()) => self.reply(213, &format!("Modify={}; {}", mlsx_time(Some(time)), name)),
            Err(e) => self.reply(550, &format!("Cannot change the time: {e}")),
        }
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

    fn cmd_list(&mut self, cmd: &str, arg: &str) -> io::Result<()> {
        // Ignore "ls"-style flags such as -la.
        let target: String = arg
            .split_whitespace()
            .filter(|p| !p.starts_with('-'))
            .collect::<Vec<_>>()
            .join(" ");
        let v = self.resolve(if target.is_empty() { "." } else { &target });
        let Some(Resolved { node, perms }) = self.lookup(&v) else {
            return self.deny(550, "No such file or folder.");
        };
        if !perms.read {
            return self.deny(550, "Permission denied.");
        }
        let mut entries: Vec<(String, EntryInfo)> = Vec::new();
        let is_dir = match &node {
            Node::Virtual => true,
            Node::Real { path, .. } => {
                let md = match fs::metadata(path) {
                    Ok(m) => m,
                    Err(_) => return self.deny(550, "No such file or folder."),
                };
                if md.is_dir() {
                    match fs::read_dir(path) {
                        Ok(rd) => {
                            for e in rd.flatten() {
                                let name = e.file_name().to_string_lossy().into_owned();
                                if let Ok(m) = fs::metadata(e.path()) {
                                    entries.push((name, EntryInfo::of(&m)));
                                }
                            }
                        }
                        Err(e) => return self.deny(550, &format!("Cannot read folder: {e}")),
                    }
                } else {
                    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                    entries.push((name, EntryInfo::of(&md)));
                }
                md.is_dir()
            }
        };
        if cmd == "MLSD" && !is_dir {
            return self.deny(501, "Not a folder.");
        }
        // Mount points inside this folder show up as folders (replacing real entries of the same name).
        let mut kids: Vec<(String, EntryInfo, Perms)> = Vec::new();
        if is_dir {
            for (name, real) in self.vfs.child_mounts(&v) {
                let info = real.and_then(|p| fs::metadata(p).ok()).map(|m| EntryInfo::of(&m)).unwrap_or_else(EntryInfo::folder);
                let child = format!("{}/{name}", v.trim_end_matches('/'));
                let p = self.lookup(&child).map(|r| r.perms).unwrap_or(Perms { read: true, write: false, delete: false });
                entries.retain(|(n, _)| !n.eq_ignore_ascii_case(&name));
                kids.push((name, EntryInfo { is_dir: true, ..info }, p));
            }
        }
        let mut all: Vec<(String, EntryInfo, Perms)> = entries.into_iter().map(|(n, i)| (n, i, perms)).collect();
        all.extend(kids);
        all.sort_by(|a, b| a.0.to_lowercase().cmp(&b.0.to_lowercase()));
        let mut out = String::new();
        for (name, info, p) in &all {
            match cmd {
                "NLST" => out.push_str(&format!("{name}\r\n")),
                "MLSD" => out.push_str(&format!("{} {name}\r\n", mlsx_facts(info, *p))),
                _ => out.push_str(&format!("{} {name}\r\n", ls_line(info))),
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

    fn cmd_retr(&mut self, arg: &str) -> io::Result<()> {
        let v = self.resolve(arg);
        let offset = std::mem::take(&mut self.rest);
        let path = match self.lookup(&v) {
            Some(Resolved { perms, .. }) if !perms.read => return self.deny(550, "Permission denied."),
            Some(Resolved { node: Node::Real { path, .. }, .. }) if path.is_file() => path,
            _ => return self.deny(550, "No such file."),
        };
        let mut file = match fs::File::open(&path) {
            Ok(f) => f,
            Err(e) => return self.deny(550, &format!("Cannot open file: {e}")),
        };
        if offset > 0 && file.seek(SeekFrom::Start(offset)).is_err() {
            return self.deny(550, "Cannot resume at that position.");
        }
        self.reply(150, "Sending file.")?;
        let mut data = match self.open_data() {
            Ok(d) => d,
            Err(e) => return self.reply(425, &format!("Cannot open data connection: {e}")),
        };
        let t0 = Instant::now();
        let r = self.pump(&mut file, &mut data, &v, false, None);
        data.finish();
        match &r {
            Ok(n) => self.record(Action::Download, &v, *n, t0, true, ""),
            Err(e) => self.record(Action::Download, &v, 0, t0, false, &e.to_string()),
        }
        self.end_transfer(r, &v, false)
    }

    fn cmd_stor(&mut self, arg: &str, append: bool) -> io::Result<()> {
        let v = self.resolve(arg);
        let offset = std::mem::take(&mut self.rest);
        let (path, perms) = match self.lookup(&v) {
            Some(Resolved { perms, .. }) if !perms.write => return self.deny(550, "Permission denied: you may not upload here."),
            Some(Resolved { node: Node::Real { path, is_mount_point: false, .. }, perms }) => (path, perms),
            _ => return self.deny(553, "Bad file name."),
        };
        if path.is_dir() {
            return self.deny(553, "A folder with that name exists.");
        }
        if path.exists() && !perms.delete && !append && offset == 0 {
            // Overwriting would destroy the old file: treat like delete.
            return self.deny(550, "Permission denied: you may not overwrite files.");
        }
        // Upload rules.
        let cfg = self.config();
        if let Some(why) = cfg.upload_refused(v.rsplit('/').next().unwrap_or("")) {
            self.refused(&cfg, &v, &why);
            return self.deny(553, &why);
        }
        // Quota and largest file: how many bytes this upload may write.
        let old = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let kept = if append { old } else { offset.min(old) };
        let mut room: Option<(u64, String)> = None;
        if cfg.max_upload_mb > 0 {
            let max = (cfg.max_upload_mb * 1024 * 1024).saturating_sub(kept);
            room = Some((max, format!("Files may be at most {} MB on this server.", cfg.max_upload_mb)));
        }
        let quota = self.user.as_ref().map_or(0, |u| cfg.user_quota(u));
        if quota > 0 {
            let used = self.used_bytes().saturating_sub(old - kept);
            if used >= quota {
                let why = format!("Disk quota exceeded: {} of {} used.", crate::server::human_size(used), crate::server::human_size(quota));
                self.refused(&cfg, &v, &why);
                return self.deny(552, &why);
            }
            let left = quota - used;
            if room.as_ref().map_or(true, |(r, _)| left < *r) {
                room = Some((left, format!("Disk quota exceeded ({} allowed).", crate::server::human_size(quota))));
            }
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
            Err(e) => return self.deny(550, &format!("Cannot write file: {e}")),
        };
        self.reply(150, "Ready to receive.")?;
        let mut data = match self.open_data() {
            Ok(d) => d,
            Err(e) => return self.reply(425, &format!("Cannot open data connection: {e}")),
        };
        let t0 = Instant::now();
        let r = self.pump(&mut data, &mut file, &v, true, room.as_ref().map(|r| r.0)).and_then(|n| file.flush().map(|_| n));
        data.finish();
        match &r {
            Ok(n) => {
                self.adjust_usage(kept as i64 + *n as i64 - old as i64);
                self.record(Action::Upload, &v, *n, t0, true, "");
                let who = self.user.as_ref().map(|u| u.name.clone()).unwrap_or_default();
                alerts::notify(&cfg, AlertKind::Upload, format!("{who} uploaded {v} ({})", crate::server::human_size(*n)));
            }
            Err(e) if e.kind() == io::ErrorKind::FileTooLarge => {
                // Don't keep half a file that broke the limit.
                drop(file);
                if kept == 0 {
                    let _ = fs::remove_file(&path);
                }
                self.forget_usage();
                let why = room.map(|r| r.1).unwrap_or_default();
                self.refused(&cfg, &v, &why);
                return self.reply(552, &why);
            }
            Err(e) => {
                self.forget_usage();
                self.record(Action::Upload, &v, 0, t0, false, &e.to_string());
            }
        }
        self.end_transfer(r, &v, true)
    }

    fn pump(&mut self, from: &mut dyn Read, to: &mut dyn Write, name: &str, upload: bool, max: Option<u64>) -> io::Result<u64> {
        let info = TransferInfo {
            name: name.to_string(),
            upload,
            bytes: 0,
            started: Instant::now(),
        };
        self.shared.update_session(self.id, |s| s.transfer = Some(info));

        // Speed limits: the server-wide bucket is shared; the user's is this transfer's own.
        let cfg = self.config();
        let (user_down, user_up) = self.user.as_ref().map(|u| cfg.user_limits(u)).unwrap_or((0, 0));
        let (global, global_rate, user_rate) = if upload {
            (&self.shared.limit_up, cfg.max_up_kbps * 1024, user_up)
        } else {
            (&self.shared.limit_down, cfg.max_down_kbps * 1024, user_down)
        };
        global.set_rate(global_rate);
        let mut own = Bucket::new(user_rate);

        let mut buf = vec![0u8; limit::chunk_size(&[global_rate, user_rate])];
        let mut total = 0u64;
        let mut last = Instant::now();
        let result = loop {
            let n = match from.read(&mut buf) {
                Ok(0) => break Ok(total),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => break Err(e),
            };
            if max.is_some_and(|m| total + n as u64 > m) {
                break Err(io::Error::new(io::ErrorKind::FileTooLarge, "upload limit reached"));
            }
            global.throttle(n);
            let wait = own.take(n);
            if !wait.is_zero() {
                thread::sleep(wait);
            }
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

    fn record(&self, action: Action, path: &str, bytes: u64, started: Instant, ok: bool, note: &str) {
        let user = self.user.as_ref().map(|u| u.name.clone()).unwrap_or_default();
        self.shared.history(&user, &self.peer.ip().to_canonical().to_string(), action, path, bytes, started, ok, note);
    }

    /// An upload stopped by the rules or the quota: log, history, alert.
    fn refused(&self, cfg: &ServerConfig, path: &str, why: &str) {
        self.log(LogKind::Err, format!("Upload of {path} refused: {why}"));
        self.record(Action::Refused, path, 0, Instant::now(), false, why);
        let who = self.user.as_ref().map(|u| u.name.clone()).unwrap_or_default();
        alerts::notify(cfg, AlertKind::Refused, format!("Upload of {path} by {who} refused: {why}"));
    }

    fn used_bytes(&self) -> u64 {
        self.user.as_ref().map_or(0, |u| self.shared.used_bytes(u))
    }

    fn adjust_usage(&self, delta: i64) {
        if let Some(u) = &self.user {
            self.shared.adjust_usage(&u.name, delta);
        }
    }

    fn forget_usage(&self) {
        if let Some(u) = &self.user {
            self.shared.forget_usage(&u.name);
        }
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

/// Total size of the files in the writable folders (each folder counted once).
pub fn disk_usage(mounts: &[super::config::Mount]) -> u64 {
    let mut roots: Vec<PathBuf> = mounts
        .iter()
        .filter(|m| m.can_write)
        .map(|m| fs::canonicalize(&m.real_path).unwrap_or_else(|_| PathBuf::from(&m.real_path)))
        .collect();
    roots.sort();
    roots.dedup();
    // Skip folders inside another one in the list.
    let roots: Vec<&PathBuf> = roots.iter().filter(|r| !roots.iter().any(|o| o != *r && r.starts_with(o))).collect();
    fn walk(p: &Path) -> u64 {
        let Ok(rd) = fs::read_dir(p) else { return 0 };
        rd.filter_map(|e| e.ok())
            .map(|e| match e.file_type() {
                Ok(t) if t.is_dir() => walk(&e.path()),
                Ok(t) if t.is_file() => e.metadata().map(|m| m.len()).unwrap_or(0),
                _ => 0, // links are not followed
            })
            .sum()
    }
    roots.into_iter().map(|r| walk(r)).sum()
}

// ---------------------------------------------------------------------------
// Listing formats
// ---------------------------------------------------------------------------

/// What a listing needs to know about a file or folder.
#[derive(Clone, Copy)]
struct EntryInfo {
    is_dir: bool,
    size: u64,
    modified: Option<SystemTime>,
}

impl EntryInfo {
    fn of(md: &fs::Metadata) -> Self {
        Self { is_dir: md.is_dir(), size: if md.is_dir() { 0 } else { md.len() }, modified: md.modified().ok() }
    }

    /// A folder that only exists in the user's view (mount points and the folders above them).
    fn folder() -> Self {
        Self { is_dir: true, size: 0, modified: None }
    }
}

fn ls_line(e: &EntryInfo) -> String {
    let (kind, perm) = if e.is_dir { ('d', "rwxr-xr-x") } else { ('-', "rw-r--r--") };
    // Listings use UTC, like most FTP servers; clients convert to local time.
    let when = e.modified.map(chrono::DateTime::<chrono::Utc>::from).unwrap_or_else(chrono::Utc::now);
    let six_months = chrono::Duration::days(180);
    let date = if chrono::Utc::now().signed_duration_since(when) < six_months {
        when.format("%b %d %H:%M").to_string()
    } else {
        when.format("%b %d  %Y").to_string()
    };
    format!("{kind}{perm} 1 ftp ftp {:>13} {date}", e.size)
}

fn mlsx_time(t: Option<SystemTime>) -> String {
    let t = t.unwrap_or_else(SystemTime::now);
    chrono::DateTime::<chrono::Utc>::from(t).format("%Y%m%d%H%M%S").to_string()
}

fn mlsx_facts(e: &EntryInfo, p: Perms) -> String {
    let mut perm = String::new();
    if e.is_dir {
        if p.read {
            perm.push_str("el");
        }
        if p.write {
            perm.push_str("cmf");
        }
        if p.delete {
            perm.push_str("dp");
        }
        format!("type=dir;modify={};perm={perm};", mlsx_time(e.modified))
    } else {
        if p.read {
            perm.push('r');
        }
        if p.write {
            perm.push_str("awf");
        }
        if p.delete {
            perm.push('d');
        }
        format!("type=file;size={};modify={};perm={perm};", e.size, mlsx_time(e.modified))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real FTP session against the engine: upload rules, quota, history.
    #[test]
    fn quota_rules_and_history() {
        use super::super::config::{Mount, User};
        let dir = super::super::config::test_dir().join("quota");
        let root = dir.join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("existing.bin"), vec![1u8; 200_000]).unwrap();
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let mut user = User { name: "q".into(), quota_mb: 1, ..Default::default() };
        user.set_password("pw");
        user.mounts.push(Mount { virtual_path: "/".into(), real_path: root.display().to_string(), can_delete: true, ..Default::default() });
        let cfg = ServerConfig {
            port,
            listen_ip: "127.0.0.1".into(),
            tls: TlsMode::Off,
            users: vec![user],
            upload_block: "*.exe".into(),
            passive_min: 0,
            passive_max: 0,
            ..Default::default()
        };
        let (tx, _rx) = std::sync::mpsc::channel();
        let server = start(cfg, tx, || {}).unwrap();

        let mut ftp = suppaftp::FtpStream::connect(("127.0.0.1", port)).unwrap();
        ftp.login("q", "pw").unwrap();
        // Blocked name.
        assert!(ftp.put_file("tool.EXE", &mut &b"MZ"[..]).is_err());
        assert!(!root.join("tool.EXE").exists());
        // Fits: 200 KB used + 600 KB.
        ftp.put_file("a.bin", &mut &vec![2u8; 600_000][..]).unwrap();
        // Would pass 1 MB: refused part-way, and the part is removed.
        assert!(ftp.put_file("b.bin", &mut &vec![3u8; 600_000][..]).is_err());
        assert!(!root.join("b.bin").exists());
        // Renaming into a blocked name is refused too.
        ftp.rename("a.bin", "a.exe").unwrap_err();
        // Deleting frees space, then it fits.
        ftp.rm("existing.bin").unwrap();
        ftp.put_file("b.bin", &mut &vec![3u8; 400_000][..]).unwrap();
        assert_eq!(ftp.retr_as_buffer("b.bin").unwrap().into_inner().len(), 400_000);
        let _ = ftp.quit();
        server.stop();

        let h = super::super::history::recent(100);
        let kinds: Vec<(Action, bool)> = h.iter().rev().filter(|e| e.user == "q").map(|e| (e.action, e.ok)).collect();
        assert_eq!(
            kinds,
            vec![
                (Action::Refused, false),
                (Action::Upload, true),
                (Action::Refused, false),
                (Action::Delete, true),
                (Action::Upload, true),
                (Action::Download, true),
            ]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn listing_parses_with_suppaftp() {
        let md = fs::metadata(std::env::current_exe().unwrap()).unwrap();
        let line = format!("{} my file.bin", ls_line(&EntryInfo::of(&md)));
        let f: suppaftp::list::File = line.parse().unwrap();
        assert_eq!(f.name(), "my file.bin");
        assert_eq!(f.size() as u64, md.len());
        assert!(!f.is_directory());
    }

    #[test]
    fn ftp_times() {
        let t = parse_ftp_time("20200102030405").unwrap();
        assert_eq!(mlsx_time(Some(t)), "20200102030405");
        assert_eq!(mlsx_time(parse_ftp_time("19991231235959.123")), "19991231235959");
        assert!(parse_ftp_time("2020010203040").is_none());
        assert!(parse_ftp_time("20201301000000").is_none());
    }
}

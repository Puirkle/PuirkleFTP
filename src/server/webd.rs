//! The web page: a small HTTP(S) server inside PuirkleFTP Server.
//!
//! - `/`         sign in. The administrator sees connections, bans, users,
//!               history and share links; FTP users see their files, can
//!               download them and make share links.
//! - `/s/<token>` a share link: anyone with it can download that one file.
//!
//! Sign-in uses the same checks as FTP (bans after wrong passwords, two-factor
//! codes). Sessions are kept in memory, in an HttpOnly, SameSite=Strict cookie;
//! changes also need an `X-Puirkle` header, which other sites cannot send.

use super::config::{ServerConfig, TlsMode, User};
use super::ftpd::{LogKind, Login, Shared, TransferInfo};
use super::history::Action;
use super::limit::Bucket;
use super::shares;
use super::vfs::{Node, Resolved, Vfs};
use rustls::{ServerConnection, StreamOwned};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const INDEX_HTML: &str = include_str!("web/index.html");
const APP_JS: &str = include_str!("web/app.js");
const APP_CSS: &str = include_str!("web/app.css");

/// How long a sign-in lasts without being used.
const SESSION_IDLE: Duration = Duration::from_secs(30 * 60);

#[derive(Clone, PartialEq)]
enum Role {
    Admin,
    User(String),
}

struct WebSession {
    role: Role,
    last: Instant,
}

struct Web {
    shared: Arc<Shared>,
    sessions: Mutex<HashMap<String, WebSession>>,
}

pub fn start(shared: Arc<Shared>, cfg: &ServerConfig) -> Result<JoinHandle<()>, String> {
    let ip: IpAddr = cfg.listen_ip.trim().parse().map_err(|_| format!("\"{}\" is not a valid IP address", cfg.listen_ip))?;
    let mut listeners = vec![TcpListener::bind((ip, cfg.web_port)).map_err(|e| format!("port {}: {e}", cfg.web_port))?];
    let v6: Option<IpAddr> = match ip {
        IpAddr::V4(a) if a.is_unspecified() => "::".parse().ok(),
        IpAddr::V4(a) if a.is_loopback() => "::1".parse().ok(),
        _ => None,
    };
    if let Some(v6) = v6 {
        if let Ok(l) = TcpListener::bind((v6, cfg.web_port)) {
            listeners.push(l);
        }
    }
    let https = cfg.web_https && cfg.tls != TlsMode::Off && shared.tls_config().is_some();
    for l in &listeners {
        l.set_nonblocking(true).map_err(|e| e.to_string())?;
        if let Ok(a) = l.local_addr() {
            shared.logs(0, "", LogKind::Ok, format!("Web page on {}://{a}", if https { "https" } else { "http" }));
        }
    }
    let web = Arc::new(Web { shared: shared.clone(), sessions: Mutex::new(HashMap::new()) });
    thread::Builder::new()
        .name("web-accept".into())
        .spawn(move || {
            while !web.shared.stopped() {
                let mut idle = true;
                for l in &listeners {
                    if let Ok((stream, peer)) = l.accept() {
                        idle = false;
                        let w = web.clone();
                        let _ = thread::Builder::new().name("web".into()).spawn(move || w.connection(stream, peer, https));
                    }
                }
                if idle {
                    thread::sleep(Duration::from_millis(60));
                }
            }
        })
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// HTTP plumbing
// ---------------------------------------------------------------------------

enum Conn {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ServerConnection, TcpStream>>),
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Conn::Plain(s) => s.read(buf),
            Conn::Tls(s) => match s.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(0),
                r => r,
            },
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Conn::Plain(s) => s.write(buf),
            Conn::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Conn::Plain(s) => s.flush(),
            Conn::Tls(s) => s.flush(),
        }
    }
}

struct Request {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
    ip: IpAddr,
    https: bool,
}

impl Request {
    fn header(&self, name: &str) -> &str {
        self.headers.get(name).map(String::as_str).unwrap_or("")
    }

    fn cookie(&self, name: &str) -> Option<String> {
        self.header("cookie").split(';').filter_map(|c| c.trim().split_once('=')).find(|(k, _)| *k == name).map(|(_, v)| v.to_string())
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    fn form(&self) -> HashMap<String, String> {
        parse_query(&String::from_utf8_lossy(&self.body))
    }
}

struct Reply {
    status: u16,
    content_type: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Reply {
    fn json(status: u16, v: Value) -> Reply {
        Reply { status, content_type: "application/json; charset=utf-8", headers: Vec::new(), body: v.to_string().into_bytes() }
    }
    fn error(status: u16, msg: &str) -> Reply {
        Reply::json(status, json!({ "error": msg }))
    }
    fn html(status: u16, html: String) -> Reply {
        Reply { status, content_type: "text/html; charset=utf-8", headers: Vec::new(), body: html.into_bytes() }
    }
    fn text(status: u16, ct: &'static str, s: &str) -> Reply {
        Reply { status, content_type: ct, headers: Vec::new(), body: s.as_bytes().to_vec() }
    }
}

fn status_text(code: u16) -> &'static str {
    match code {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        410 => "Gone",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        _ => "Error",
    }
}

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => match u8::from_str_radix(&s[i + 1..i + 3], 16) {
                Ok(v) => {
                    out.push(v);
                    i += 2;
                }
                Err(_) => out.push(b'%'),
            },
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query(q: &str) -> HashMap<String, String> {
    q.split('&').filter(|p| !p.is_empty()).map(|p| {
        let (k, v) = p.split_once('=').unwrap_or((p, ""));
        (url_decode(k), url_decode(v))
    }).collect()
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

fn read_request(r: &mut BufReader<&mut Conn>, ip: IpAddr, https: bool) -> io::Result<Option<Request>> {
    let mut line = String::new();
    if r.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    let mut parts = line.split_whitespace();
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else { return Err(io::ErrorKind::InvalidData.into()) };
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut headers = HashMap::new();
    let mut total = line.len();
    loop {
        let mut h = String::new();
        let n = r.read_line(&mut h)?;
        total += n;
        if n == 0 || total > 32 * 1024 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let len: usize = headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    if len > 256 * 1024 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut body = vec![0; len];
    r.read_exact(&mut body)?;
    Ok(Some(Request {
        method: method.to_string(),
        path: url_decode(path),
        query: parse_query(query),
        headers,
        body,
        ip,
        https,
    }))
}

fn write_head(c: &mut Conn, status: u16, content_type: &str, len: u64, extra: &[(String, String)]) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {len}\r\nConnection: close\r\n\
         X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'self'; img-src 'self' data:; frame-ancestors 'none'\r\nCache-Control: no-store\r\n",
        status_text(status)
    );
    for (k, v) in extra {
        head += &format!("{k}: {v}\r\n");
    }
    head += "\r\n";
    c.write_all(head.as_bytes())
}

fn send(c: &mut Conn, r: Reply) -> io::Result<()> {
    write_head(c, r.status, r.content_type, r.body.len() as u64, &r.headers)?;
    c.write_all(&r.body)?;
    c.flush()
}

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

impl Web {
    fn connection(self: Arc<Self>, tcp: TcpStream, peer: SocketAddr, https: bool) {
        let _ = tcp.set_nonblocking(false);
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(30)));
        let ip = peer.ip().to_canonical();
        if self.shared.admit(ip, "web").is_err() {
            let _ = tcp.shutdown(Shutdown::Both);
            return;
        }
        let Ok(kick) = tcp.try_clone() else { return };
        let mut conn = if https {
            let Some(cfg) = self.shared.tls_config() else { return };
            let Ok(mut c) = ServerConnection::new(cfg) else { return };
            let mut t = tcp;
            while c.is_handshaking() {
                if c.complete_io(&mut t).is_err() {
                    return;
                }
            }
            Conn::Tls(Box::new(StreamOwned::new(c, t)))
        } else {
            Conn::Plain(tcp)
        };
        let req = {
            let mut r = BufReader::new(&mut conn);
            match read_request(&mut r, ip, https) {
                Ok(Some(req)) => req,
                _ => return,
            }
        };
        let _ = self.handle(&mut conn, req, kick);
        if let Conn::Tls(s) = &mut conn {
            s.conn.send_close_notify();
            let _ = s.flush();
        }
    }

    fn handle(&self, c: &mut Conn, req: Request, kick: TcpStream) -> io::Result<()> {
        let path = req.path.clone();
        let host = req.header("host");
        if !self.shared.config().host_allowed(Some(host)) {
            self.shared.logs(0, &req.ip.to_string(), LogKind::Err, format!("Web page refused: opened as {host}, which is not an allowed domain"));
            let r = Reply::html(421, "<h1>This server does not answer to that name.</h1>".into());
            return send(c, r);
        }
        let reply = match (req.method.as_str(), path.as_str()) {
            ("GET", "/") | ("GET", "/index.html") => Reply::text(200, "text/html; charset=utf-8", INDEX_HTML),
            ("GET", "/app.js") => Reply::text(200, "text/javascript; charset=utf-8", APP_JS),
            ("GET", "/app.css") => Reply::text(200, "text/css; charset=utf-8", APP_CSS),
            ("GET", "/favicon.ico") => Reply::text(404, "text/plain", ""),
            (m, p) if p.starts_with("/s/") => return self.share_page(c, &req, m, kick),
            ("GET", "/api/download") => return self.download(c, &req, kick),
            (_, p) if p.starts_with("/api/") => self.api(&req),
            _ => Reply::html(404, "<h1>Not found</h1>".into()),
        };
        send(c, reply)
    }

    fn session(&self, req: &Request) -> Option<Role> {
        let token = req.cookie("puirkle_session")?;
        let mut m = self.sessions.lock().ok()?;
        m.retain(|_, s| s.last.elapsed() < SESSION_IDLE);
        let s = m.get_mut(&token)?;
        s.last = Instant::now();
        Some(s.role.clone())
    }

    fn new_session(&self, role: Role, https: bool) -> (String, String) {
        let mut b = [0u8; 32];
        getrandom::getrandom(&mut b).expect("random numbers");
        let token: String = b.iter().map(|x| format!("{x:02x}")).collect();
        if let Ok(mut m) = self.sessions.lock() {
            m.insert(token.clone(), WebSession { role, last: Instant::now() });
        }
        let secure = if https { "; Secure" } else { "" };
        ("Set-Cookie".into(), format!("puirkle_session={token}; Path=/; HttpOnly; SameSite=Strict{secure}"))
    }

    fn api(&self, req: &Request) -> Reply {
        let cfg = self.shared.config();
        if !req.path.starts_with("/api/") {
            return Reply::error(404, "Not found");
        }
        // Changes must come from our own page (other sites cannot add this header).
        if req.method != "GET" && req.header("x-puirkle") != "1" {
            return Reply::error(403, "Missing header");
        }
        let route = &req.path[5..];
        if route == "login" && req.method == "POST" {
            return self.login(req, &cfg);
        }
        if route == "info" {
            return Reply::json(200, json!({
                "admin_possible": cfg.has_web_admin(),
                "users_possible": cfg.web_users,
                "admin_2fa": !cfg.web_admin_totp.is_empty(),
                "language": format!("{:?}", cfg.language),
            }));
        }
        let Some(role) = self.session(req) else { return Reply::error(401, "Please sign in") };
        if route == "logout" {
            if let (Some(t), Ok(mut m)) = (req.cookie("puirkle_session"), self.sessions.lock()) {
                m.remove(&t);
            }
            return Reply::json(200, json!({ "ok": true }));
        }
        if route == "me" {
            return match &role {
                Role::Admin => Reply::json(200, json!({ "role": "admin", "name": "Administrator" })),
                Role::User(n) => Reply::json(200, json!({ "role": "user", "name": n })),
            };
        }
        match role {
            Role::Admin => self.admin_api(route, req, &cfg),
            Role::User(name) => {
                let Some(user) = cfg.find_user(&name).filter(|u| u.enabled && cfg.web_users).cloned() else {
                    return Reply::error(401, "Please sign in");
                };
                self.user_api(route, req, &cfg, &user)
            }
        }
    }

    fn login(&self, req: &Request, cfg: &ServerConfig) -> Reply {
        let b = req.json();
        let s = |k: &str| b[k].as_str().unwrap_or("").to_string();
        let (name, password, code) = (s("name"), s("password"), s("code"));
        if self.shared.is_banned(req.ip) {
            return Reply::error(429, "Too many failed sign-ins from your address. Try again later.");
        }
        if b["admin"].as_bool() == Some(true) {
            let ok = cfg.check_web_admin_password(&password) && (cfg.web_admin_totp.is_empty() || super::totp::verify(&cfg.web_admin_totp, &code));
            if !ok {
                self.shared.logs(0, &req.ip.to_string(), LogKind::Err, "Web administrator sign-in failed");
                self.shared.record_failed_login(req.ip, "web administrator");
                thread::sleep(Duration::from_millis(800));
                return Reply::error(401, "Wrong password or code.");
            }
            self.shared.logs(0, &req.ip.to_string(), LogKind::Ok, "Web administrator signed in");
            let mut r = Reply::json(200, json!({ "role": "admin" }));
            r.headers.push(self.new_session(Role::Admin, req.https));
            return r;
        }
        if !cfg.web_users {
            return Reply::error(403, "Users cannot sign in to this web page.");
        }
        let code = if code.trim().is_empty() { None } else { Some(code.as_str()) };
        match self.shared.check_login(0, &name, &password, code, req.ip, "web") {
            Login::Ok(u) => {
                let mut r = Reply::json(200, json!({ "role": "user", "name": u.name }));
                r.headers.push(self.new_session(Role::User(u.name), req.https));
                r
            }
            Login::NoFolders => Reply::error(403, "Your folders are not available. Ask the server owner."),
            Login::Banned => Reply::error(429, "Too many failed sign-ins from your address. Try again later."),
            Login::Wrong => {
                thread::sleep(Duration::from_millis(800));
                let needs = cfg.find_user(&name).is_some_and(|u| !u.totp_secret.is_empty()) && code.is_none();
                Reply::json(401, json!({ "error": "Wrong user name, password or code.", "need_code": needs }))
            }
        }
    }

    fn admin_api(&self, route: &str, req: &Request, cfg: &ServerConfig) -> Reply {
        let b = req.json();
        match (req.method.as_str(), route) {
            ("GET", "status") => {
                let sessions: Vec<Value> = self.shared.sessions_view().iter().map(|s| json!({
                    "id": s.id, "ip": s.ip, "user": s.user, "secure": s.secure,
                    "seconds": s.since.elapsed().as_secs(),
                    "transfer": s.transfer.as_ref().map(|t| json!({ "name": t.name, "upload": t.upload, "bytes": t.bytes })),
                })).collect();
                let bans: Vec<Value> = self.shared.bans_list().iter().map(|(ip, secs)| json!({ "ip": ip, "seconds": secs })).collect();
                Reply::json(200, json!({
                    "sessions": sessions,
                    "bans": bans,
                    "bytes_down": self.shared.bytes_down.load(std::sync::atomic::Ordering::Relaxed),
                    "bytes_up": self.shared.bytes_up.load(std::sync::atomic::Ordering::Relaxed),
                    "total_sessions": self.shared.total_sessions.load(std::sync::atomic::Ordering::Relaxed),
                    "ftp_port": cfg.port,
                    "sftp_port": if cfg.sftp_enabled { Some(cfg.sftp_port) } else { None },
                }))
            }
            ("POST", "kick") => {
                self.shared.kick(b["id"].as_u64().unwrap_or(0));
                Reply::json(200, json!({ "ok": true }))
            }
            ("POST", "unban") => {
                self.shared.unban(b["ip"].as_str().unwrap_or(""));
                Reply::json(200, json!({ "ok": true }))
            }
            ("GET", "users") => {
                let users: Vec<Value> = cfg.users.iter().map(|u| json!({
                    "name": u.name, "group": u.group, "enabled": u.enabled,
                    "two_factor": !u.totp_secret.is_empty(), "quota_mb": u.quota_mb,
                    "folders": cfg.effective_mounts(u).iter().map(|m| m.virtual_path.clone()).collect::<Vec<_>>(),
                })).collect();
                Reply::json(200, json!({ "users": users }))
            }
            ("POST", "user") => {
                let name = b["name"].as_str().unwrap_or("").to_string();
                let r = self.shared.change_config(|c| {
                    if let Some(u) = c.users.iter_mut().find(|u| u.name.eq_ignore_ascii_case(&name)) {
                        if let Some(e) = b["enabled"].as_bool() {
                            u.enabled = e;
                        }
                        if b["reset_2fa"].as_bool() == Some(true) {
                            u.totp_secret.clear();
                        }
                        if let Some(p) = b["password"].as_str().filter(|p| !p.is_empty()) {
                            u.set_password(p);
                        }
                    }
                });
                match r {
                    Ok(()) => {
                        self.shared.logs(0, "", LogKind::Info, format!("User {name} changed on the web page"));
                        Reply::json(200, json!({ "ok": true }))
                    }
                    Err(e) => Reply::error(500, &e),
                }
            }
            ("GET", "history") => {
                let n = req.query.get("limit").and_then(|v| v.parse().ok()).unwrap_or(500usize).min(5000);
                Reply::json(200, json!({ "entries": super::history::recent(n) }))
            }
            ("GET", "shares") => Reply::json(200, json!({ "shares": self.share_list(None, req) })),
            ("POST", "share/delete") => match shares::delete(b["token"].as_str().unwrap_or(""), None) {
                Ok(()) => Reply::json(200, json!({ "ok": true })),
                Err(e) => Reply::error(404, &e),
            },
            _ => Reply::error(404, "Not found"),
        }
    }

    fn base_url(&self, req: &Request) -> String {
        let cfg = self.shared.config();
        if !cfg.public_url.trim().is_empty() {
            return shares::base_url(&cfg, None);
        }
        let host = req.header("host");
        if host.is_empty() {
            return shares::base_url(&cfg, None);
        }
        format!("{}://{host}", if req.https { "https" } else { "http" })
    }

    fn share_list(&self, owner: Option<&str>, req: &Request) -> Vec<Value> {
        let base = self.base_url(req);
        let now = chrono::Utc::now().timestamp();
        shares::load()
            .into_iter()
            .filter(|s| owner.map_or(true, |o| s.owner.eq_ignore_ascii_case(o)))
            .map(|s| json!({
                "token": s.token, "owner": s.owner, "file": s.file_name(), "shown_as": s.shown_as,
                "created": s.created, "expires": s.expires, "downloads": s.downloads, "max_downloads": s.max_downloads,
                "password": s.has_password(), "link": shares::link(&base, &s.token),
                "problem": s.unusable(now),
            }))
            .collect()
    }

    fn user_api(&self, route: &str, req: &Request, cfg: &ServerConfig, user: &User) -> Reply {
        let vfs = Vfs::new(cfg.effective_mounts(user));
        let b = req.json();
        match (req.method.as_str(), route) {
            ("GET", "files") => {
                let v = super::sftpd::clean_path(req.query.get("path").map(String::as_str).unwrap_or("/"));
                let Some(r) = vfs.resolve(&v) else { return Reply::error(404, "No such folder") };
                if !r.perms.read {
                    return Reply::error(403, "Permission denied");
                }
                let mut items: Vec<Value> = Vec::new();
                if let Node::Real { path, .. } = &r.node {
                    let Ok(rd) = fs::read_dir(path) else { return Reply::error(404, "No such folder") };
                    for e in rd.flatten() {
                        let Ok(md) = fs::metadata(e.path()) else { continue };
                        let modified = md.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs());
                        items.push(json!({ "name": e.file_name().to_string_lossy(), "dir": md.is_dir(), "size": if md.is_dir() { 0 } else { md.len() }, "modified": modified }));
                    }
                }
                for (name, _) in vfs.child_mounts(&v) {
                    if !items.iter().any(|i| i["name"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(&name))) {
                        items.push(json!({ "name": name, "dir": true, "size": 0, "modified": null }));
                    }
                }
                Reply::json(200, json!({ "path": v, "items": items }))
            }
            ("GET", "shares") => Reply::json(200, json!({ "shares": self.share_list(Some(&user.name), req) })),
            ("POST", "share") => {
                let v = super::sftpd::clean_path(b["path"].as_str().unwrap_or(""));
                let Some(Resolved { node: Node::Real { path, .. }, perms }) = vfs.resolve(&v) else { return Reply::error(404, "No such file") };
                if !perms.read || !path.is_file() {
                    return Reply::error(403, "You can only share files you may download.");
                }
                let days = b["days"].as_u64().unwrap_or(7).min(3650) as u32;
                let max = b["max_downloads"].as_u64().unwrap_or(0).min(1_000_000) as u32;
                match shares::create(&user.name, &path.display().to_string(), &v, days, max, b["password"].as_str().unwrap_or("")) {
                    Ok(s) => {
                        self.shared.logs(0, &user.name, LogKind::Ok, format!("{} made a share link for {v}", user.name));
                        Reply::json(200, json!({ "link": shares::link(&self.base_url(req), &s.token) }))
                    }
                    Err(e) => Reply::error(400, &e),
                }
            }
            ("POST", "share/delete") => match shares::delete(b["token"].as_str().unwrap_or(""), Some(&user.name)) {
                Ok(()) => Reply::json(200, json!({ "ok": true })),
                Err(e) => Reply::error(404, &e),
            },
            _ => Reply::error(404, "Not found"),
        }
    }

    /// Send a file in chunks, counted and limited like FTP downloads.
    #[allow(clippy::too_many_arguments)]
    fn stream_file(&self, c: &mut Conn, kick: TcpStream, ip: IpAddr, who: &str, user: Option<&User>, path: &std::path::Path, shown: &str, note: &str) -> io::Result<()> {
        let mut f = match fs::File::open(path) {
            Ok(f) => f,
            Err(_) => return send(c, Reply::html(404, page("Not found", "<p>The file is no longer there.</p>"))),
        };
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "download".into());
        let ascii: String = name.chars().map(|ch| if ch.is_ascii_alphanumeric() || ".-_ ".contains(ch) { ch } else { '_' }).collect();
        let enc: String = name.bytes().map(|b| if b.is_ascii_alphanumeric() || b".-_".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect();
        write_head(c, 200, "application/octet-stream", len, &[("Content-Disposition".into(), format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{enc}"))])?;
        let id = self.shared.register(ip, kick, matches!(c, Conn::Tls(_)));
        self.shared.set_session_user(id, who);
        let started = Instant::now();
        self.shared.set_transfer(id, Some(TransferInfo { name: shown.to_string(), upload: false, bytes: 0, started }));
        let mut bucket = Bucket::new(0);
        let mut buf = vec![0u8; 64 * 1024];
        let mut sent = 0u64;
        let r: io::Result<()> = loop {
            let n = match f.read(&mut buf) {
                Ok(0) => break Ok(()),
                Ok(n) => n,
                Err(e) => break Err(e),
            };
            self.shared.throttle(false, user, n, &mut bucket);
            if let Err(e) = c.write_all(&buf[..n]) {
                break Err(e);
            }
            sent += n as u64;
        };
        let _ = c.flush();
        self.shared.set_transfer(id, None);
        self.shared.unregister(id);
        self.shared.history(who, &ip.to_string(), Action::Download, shown, sent, started, r.is_ok(), note);
        r
    }

    fn download(&self, c: &mut Conn, req: &Request, kick: TcpStream) -> io::Result<()> {
        let cfg = self.shared.config();
        let user = match self.session(req) {
            Some(Role::User(n)) => cfg.find_user(&n).filter(|u| u.enabled).cloned(),
            _ => None,
        };
        let Some(user) = user else { return send(c, Reply::error(401, "Please sign in")) };
        let v = super::sftpd::clean_path(req.query.get("path").map(String::as_str).unwrap_or(""));
        let vfs = Vfs::new(cfg.effective_mounts(&user));
        match vfs.resolve(&v) {
            Some(Resolved { node: Node::Real { path, .. }, perms }) if perms.read && path.is_file() => {
                self.shared.logs(0, &format!("{} ({})", user.name, req.ip), LogKind::Ok, format!("Web download of {v}"));
                self.stream_file(c, kick, req.ip, &user.name, Some(&user), &path, &v, "web")
            }
            _ => send(c, Reply::error(404, "No such file")),
        }
    }

    fn share_page(&self, c: &mut Conn, req: &Request, method: &str, kick: TcpStream) -> io::Result<()> {
        let token = req.path.trim_start_matches("/s/").trim_end_matches('/').to_string();
        let now = chrono::Utc::now().timestamp();
        let Some(s) = shares::find(&token) else {
            return send(c, Reply::html(404, page("Link not found", "<p>This link does not exist, or it was removed.</p>")));
        };
        if let Some(why) = s.unusable(now) {
            return send(c, Reply::html(410, page("Link not available", &format!("<p>{}</p>", html_escape(why)))));
        }
        if self.shared.is_banned(req.ip) {
            return send(c, Reply::html(429, page("Try again later", "<p>Too many wrong passwords from your address.</p>")));
        }
        let name = html_escape(&s.file_name());
        let size = fs::metadata(&s.real_path).map(|m| crate::server::human_size(m.len())).unwrap_or_default();
        let wants_file = method == "POST" || req.query.contains_key("download");
        if s.has_password() {
            let pw = if method == "POST" { req.form().get("password").cloned().unwrap_or_default() } else { String::new() };
            let form = |msg: &str| {
                page(
                    &name,
                    &format!(
                        "<p class=file>📄 {name} <span>{size}</span></p>{msg}<form method=post><label>Password<input type=password name=password autofocus required></label><button>Download</button></form>"
                    ),
                )
            };
            if method != "POST" {
                return send(c, Reply::html(200, form("")));
            }
            if !s.check_password(&pw) {
                self.shared.record_failed_login(req.ip, "share link");
                thread::sleep(Duration::from_millis(800));
                return send(c, Reply::html(401, form("<p class=err>Wrong password.</p>")));
            }
        } else if !wants_file {
            return send(c, Reply::html(200, page(&name, &format!("<p class=file>📄 {name} <span>{size}</span></p><p><a class=button href=\"?download=1\">Download</a></p>"))));
        }
        if !shares::count_download(&token) {
            return send(c, Reply::html(410, page("Link not available", "<p>This link can no longer be used.</p>")));
        }
        let who = if s.owner.is_empty() { "share link".to_string() } else { format!("share link of {}", s.owner) };
        self.shared.logs(0, &req.ip.to_string(), LogKind::Ok, format!("Share link download: {}", s.shown_as));
        self.stream_file(c, kick, req.ip, &who, None, std::path::Path::new(&s.real_path), &s.shown_as, "share link")
    }
}

/// A small page for share links.
fn page(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html><head><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\">\
         <title>{title}</title><link rel=stylesheet href=/app.css></head><body class=share><main class=card><h1>PuirkleFTP</h1>{body}</main></body></html>"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The whole web page against a running server: sign-in with two-factor login,
    /// files, share links (with a password), administrator, and FTP with "password+code".
    #[test]
    fn web_page_shares_and_two_factor() {
        use super::super::config::{Mount, User};
        let dir = super::super::config::test_dir().join("web");
        let root = dir.join("root");
        fs::create_dir_all(root.join("docs")).unwrap();
        fs::write(root.join("docs/report.txt"), b"quarterly numbers").unwrap();
        let free = || TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let (ftp_port, web_port) = (free(), free());
        let secret = super::super::totp::new_secret();
        let mut user = User { name: "web1".into(), totp_secret: secret.clone(), ..Default::default() };
        user.set_password("pw");
        user.mounts.push(Mount { virtual_path: "/".into(), real_path: root.display().to_string(), ..Default::default() });
        let mut cfg = ServerConfig {
            port: ftp_port,
            listen_ip: "127.0.0.1".into(),
            tls: TlsMode::Off,
            users: vec![user],
            web_enabled: true,
            web_port,
            passive_min: 0,
            passive_max: 0,
            ban_after_failed: 100,
            ..Default::default()
        };
        cfg.set_web_admin_password("admin-pw");
        let (tx, _rx) = std::sync::mpsc::channel();
        let server = super::super::ftpd::start(cfg.clone(), tx, || {}).unwrap();
        let base = format!("http://127.0.0.1:{web_port}");
        let agent = ureq::AgentBuilder::new().redirects(0).build();
        let post = |path: &str, body: Value, cookie: &str| {
            agent.post(&format!("{base}{path}")).set("X-Puirkle", "1").set("Cookie", cookie).send_json(body)
        };
        let status = |r: Result<ureq::Response, ureq::Error>| match r {
            Ok(r) => r.status(),
            Err(ureq::Error::Status(c, _)) => c,
            Err(e) => panic!("{e}"),
        };

        // The page and its files load.
        assert!(agent.get(&base).call().unwrap().into_string().unwrap().contains("PuirkleFTP"));
        // Without the header, changes are refused; a password without the code is not enough.
        assert_eq!(status(agent.post(&format!("{base}/api/login")).send_json(json!({ "name": "web1", "password": "pw" }))), 403);
        assert_eq!(status(post("/api/login", json!({ "name": "web1", "password": "pw" }), "")), 401);
        assert_eq!(status(agent.get(&format!("{base}/api/files")).call()), 401);
        // Password and code: signed in.
        let code = super::super::totp::current_code(&secret).unwrap();
        let r = post("/api/login", json!({ "name": "web1", "password": "pw", "code": code }), "").unwrap();
        let cookie = r.header("set-cookie").unwrap().split(';').next().unwrap().to_string();
        let files: Value = agent.get(&format!("{base}/api/files?path=%2Fdocs")).set("Cookie", &cookie).call().unwrap().into_json().unwrap();
        assert_eq!(files["items"][0]["name"], "report.txt");
        let body = agent.get(&format!("{base}/api/download?path=%2Fdocs%2Freport.txt")).set("Cookie", &cookie).call().unwrap().into_string().unwrap();
        assert_eq!(body, "quarterly numbers");

        // A share link with a password and at most one download.
        let r: Value = post("/api/share", json!({ "path": "/docs/report.txt", "days": 1, "max_downloads": 1, "password": "s3" }), &cookie).unwrap().into_json().unwrap();
        let link = r["link"].as_str().unwrap().to_string();
        assert!(link.starts_with(&format!("{base}/s/")), "{link}");
        assert!(agent.get(&link).call().unwrap().into_string().unwrap().contains("type=password"));
        assert_eq!(status(agent.post(&link).send_form(&[("password", "wrong")])), 401);
        let got = agent.post(&link).send_form(&[("password", "s3")]).unwrap();
        assert!(got.header("content-disposition").unwrap().contains("report.txt"));
        assert_eq!(got.into_string().unwrap(), "quarterly numbers");
        assert_eq!(status(agent.post(&link).send_form(&[("password", "s3")])), 410, "only one download allowed");
        let mine: Value = agent.get(&format!("{base}/api/shares")).set("Cookie", &cookie).call().unwrap().into_json().unwrap();
        assert_eq!(mine["shares"][0]["downloads"], 1);

        // Administrator: sees the user and can turn them off.
        let r = post("/api/login", json!({ "admin": true, "password": "admin-pw" }), "").unwrap();
        let admin = r.header("set-cookie").unwrap().split(';').next().unwrap().to_string();
        let users: Value = agent.get(&format!("{base}/api/users")).set("Cookie", &admin).call().unwrap().into_json().unwrap();
        assert_eq!(users["users"][0]["two_factor"], true);
        // A user's session cannot use administrator pages.
        assert_eq!(status(agent.get(&format!("{base}/api/users")).set("Cookie", &cookie).call()), 404);

        // FTP: the code goes right after the password.
        let mut ftp = suppaftp::FtpStream::connect(("127.0.0.1", ftp_port)).unwrap();
        assert!(ftp.login("web1", "pw").is_err());
        let mut ftp = suppaftp::FtpStream::connect(("127.0.0.1", ftp_port)).unwrap();
        ftp.login("web1", &format!("pw{}", super::super::totp::current_code(&secret).unwrap())).unwrap();
        let _ = ftp.quit();

        // Allowed domain names: ftp.resincore.tech gets in, resincore.tech and bare IPs do not.
        let mut c2 = cfg.clone();
        c2.allowed_hosts = "ftp.resincore.tech".into();
        c2.refuse_unnamed = true;
        server.update_config(c2);
        let http_as = |host: &str| {
            let mut s = std::net::TcpStream::connect(("127.0.0.1", web_port)).unwrap();
            write!(s, "GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").unwrap();
            let mut r = String::new();
            let _ = s.read_to_string(&mut r);
            r.split_whitespace().nth(1).unwrap_or("").to_string()
        };
        assert_eq!(http_as(&format!("ftp.resincore.tech:{web_port}")), "200");
        assert_eq!(http_as("resincore.tech"), "421");
        assert_eq!(http_as(&format!("127.0.0.1:{web_port}")), "421");
        let ftp_as = |host: Option<&str>| {
            let mut s = std::net::TcpStream::connect(("127.0.0.1", ftp_port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut r = std::io::BufReader::new(s.try_clone().unwrap());
            let mut line = String::new();
            let mut read = |r: &mut std::io::BufReader<std::net::TcpStream>| {
                line.clear();
                r.read_line(&mut line).unwrap();
                line[..3].to_string()
            };
            read(&mut r);
            let mut codes = Vec::new();
            if let Some(h) = host {
                write!(s, "HOST {h}\r\n").unwrap();
                codes.push(read(&mut r));
            }
            write!(s, "USER web1\r\n").unwrap();
            codes.push(read(&mut r));
            codes
        };
        assert_eq!(ftp_as(Some("ftp.resincore.tech")), ["220", "331"]);
        assert_eq!(ftp_as(Some("resincore.tech")), ["504", "530"]);
        assert_eq!(ftp_as(None), ["530"]);

        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn decoding() {
        assert_eq!(url_decode("a%20b+c%2Fd"), "a b c/d");
        assert_eq!(url_decode("%E0%B8%97"), "ท");
        let q = parse_query("path=%2Fphotos&x=");
        assert_eq!(q["path"], "/photos");
        assert_eq!(q["x"], "");
        assert_eq!(html_escape("<a href=\"x\">"), "&lt;a href=&quot;x&quot;&gt;");
    }
}

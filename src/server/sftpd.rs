//! SFTP (file transfer over SSH) next to FTP. Users, folders, permissions,
//! speed limits, quotas, upload rules, history, bans and two-factor login are
//! the same as for FTP. Password login only (no SSH keys); with two-factor
//! login, the code is asked for as a second step, or typed after the password.

use super::alerts::{self, Kind as AlertKind};
use super::config::{config_dir, ServerConfig, User};
use super::ftpd::{LogKind, Login, Shared, TransferInfo};
use super::history::Action;
use super::limit::Bucket;
use super::vfs::{Node, Perms, Resolved, Vfs};
use russh::keys::{HashAlg, PrivateKey};
use russh::server::{Auth, Msg, Response, Session};
use russh::{Channel, ChannelId, MethodKind, MethodSet};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, SftpString, Status, StatusCode, Version,
};
use russh_sftp::server::StatusReply;
use std::borrow::Cow;
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Host key
// ---------------------------------------------------------------------------

fn host_key_file() -> PathBuf {
    config_dir().join("sftp-host-key")
}

/// The server's SSH key, made once and kept next to server.json.
pub fn host_key() -> Result<PrivateKey, String> {
    let path = host_key_file();
    if let Ok(text) = fs::read_to_string(&path) {
        if let Ok(k) = PrivateKey::from_openssh(text.trim()) {
            return Ok(k);
        }
    }
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| e.to_string())?;
    let pair = russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&seed);
    let key = PrivateKey::from(pair);
    let text = key.to_openssh(russh::keys::ssh_key::LineEnding::LF).map_err(|e| e.to_string())?;
    if let Some(d) = path.parent() {
        let _ = fs::create_dir_all(d);
    }
    fs::write(&path, text.as_bytes()).map_err(|e| e.to_string())?;
    Ok(key)
}

/// "SHA256:…" of the host key, which clients show the first time they connect.
pub fn fingerprint() -> Option<String> {
    host_key().ok().map(|k| k.public_key().fingerprint(HashAlg::Sha256).to_string())
}

// ---------------------------------------------------------------------------
// Listener
// ---------------------------------------------------------------------------

pub fn start(shared: Arc<Shared>, cfg: &ServerConfig) -> Result<JoinHandle<()>, String> {
    let key = host_key()?;
    let ip: IpAddr = cfg.listen_ip.trim().parse().map_err(|_| format!("\"{}\" is not a valid IP address", cfg.listen_ip))?;
    let mut listeners = vec![TcpListener::bind((ip, cfg.sftp_port)).map_err(|e| format!("port {}: {e}", cfg.sftp_port))?];
    let v6: Option<IpAddr> = match ip {
        IpAddr::V4(a) if a.is_unspecified() => "::".parse().ok(),
        IpAddr::V4(a) if a.is_loopback() => "::1".parse().ok(),
        _ => None,
    };
    if let Some(v6) = v6 {
        if let Ok(l) = TcpListener::bind((v6, cfg.sftp_port)) {
            listeners.push(l);
        }
    }
    for l in &listeners {
        l.set_nonblocking(true).map_err(|e| e.to_string())?;
        if let Ok(a) = l.local_addr() {
            shared.logs(0, "", LogKind::Ok, format!("SFTP listening on {a}"));
        }
    }
    let config = Arc::new(russh::server::Config {
        server_id: russh::SshId::Standard("SSH-2.0-PuirkleFTP".into()),
        methods: MethodSet::from(&[MethodKind::Password, MethodKind::KeyboardInteractive][..]),
        auth_rejection_time: Duration::from_millis(800),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![key],
        inactivity_timeout: Some(Duration::from_secs(600)),
        max_auth_attempts: 4,
        ..Default::default()
    });
    thread::Builder::new()
        .name("sftp-accept".into())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build() {
                Ok(rt) => rt,
                Err(e) => {
                    shared.logs(0, "", LogKind::Err, format!("SFTP could not start: {e}"));
                    return;
                }
            };
            while !shared.stopped() {
                let mut idle = true;
                for l in &listeners {
                    if let Ok((stream, peer)) = l.accept() {
                        idle = false;
                        accept(&rt, &shared, &config, stream, peer);
                    }
                }
                if idle {
                    thread::sleep(Duration::from_millis(60));
                }
            }
            rt.shutdown_timeout(Duration::from_secs(2));
        })
        .map_err(|e| e.to_string())
}

fn accept(rt: &tokio::runtime::Runtime, shared: &Arc<Shared>, config: &Arc<russh::server::Config>, stream: std::net::TcpStream, peer: SocketAddr) {
    let ip = peer.ip().to_canonical();
    if shared.admit(ip, "SFTP").is_err() {
        return; // just close; SSH has no text greeting to explain
    }
    // SSH never says which domain name the client used, so with "refuse connections without
    // a name" on, SFTP cannot be checked and is refused.
    if !shared.config().host_allowed(None) {
        shared.logs(0, &ip.to_string(), LogKind::Err, "SFTP refused: only allowed domain names may connect, and SFTP cannot tell which one was used");
        return;
    }
    let Ok(kick) = stream.try_clone() else { return };
    let _ = stream.set_nodelay(true);
    let id = shared.register(ip, kick, true);
    shared.logs(id, &ip.to_string(), LogKind::Info, "Connected (SFTP)");
    let (shared, config) = (shared.clone(), config.clone());
    rt.spawn(async move {
        let handler = SshHandler { shared: shared.clone(), id, ip, user: None, password_ok: None, channels: HashMap::new() };
        let r = match tokio::net::TcpStream::from_std(stream) {
            Ok(tcp) => match russh::server::run_stream(config, tcp, handler).await {
                Ok(session) => session.await.map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            },
            Err(e) => Err(e.to_string()),
        };
        if let Err(e) = r {
            if !e.contains("Disconnect") && !e.contains("EOF") && !e.contains("closed") {
                shared.logs(id, &ip.to_string(), LogKind::Info, format!("Connection closed ({e})"));
            }
        }
        shared.unregister(id);
        shared.logs(id, &ip.to_string(), LogKind::Info, "Disconnected");
    });
}

// ---------------------------------------------------------------------------
// SSH: login and the "sftp" subsystem
// ---------------------------------------------------------------------------

struct SshHandler {
    shared: Arc<Shared>,
    id: u64,
    ip: IpAddr,
    user: Option<User>,
    /// User name and password that were right, waiting for the 2FA code.
    password_ok: Option<(String, String)>,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

fn code_prompt() -> Auth {
    Auth::Partial {
        name: Cow::Borrowed("Two-factor login"),
        instructions: Cow::Borrowed("Enter the 6-digit code from your authenticator app."),
        prompts: Cow::Owned(vec![(Cow::Borrowed("Verification code: "), true)]),
    }
}

impl SshHandler {
    fn finish_login(&mut self, r: Login) -> Auth {
        match r {
            Login::Ok(u) => {
                self.shared.set_session_user(self.id, &u.name);
                self.user = Some(u);
                Auth::Accept
            }
            Login::Banned => {
                self.shared.kick(self.id);
                Auth::reject()
            }
            Login::Wrong | Login::NoFolders => Auth::reject(),
        }
    }
}

impl russh::server::Handler for SshHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        let cfg = self.shared.config();
        // Right password for a user with two-factor login: ask for the code next.
        if let Some(u) = cfg.find_user(user).filter(|u| u.enabled && !u.totp_secret.is_empty()) {
            if u.check_password(password) {
                self.password_ok = Some((user.to_string(), password.to_string()));
                return Ok(Auth::Reject {
                    proceed_with_methods: Some(MethodSet::from(&[MethodKind::KeyboardInteractive][..])),
                    partial_success: true,
                });
            }
        }
        let r = self.shared.check_login(self.id, user, password, None, self.ip, "SFTP");
        Ok(self.finish_login(r))
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        let needs_code = self.shared.config().find_user(user).is_some_and(|u| !u.totp_secret.is_empty());
        let Some(response) = response else {
            if self.password_ok.as_ref().is_some_and(|(n, _)| n == user) {
                return Ok(code_prompt());
            }
            let mut prompts = vec![(Cow::Borrowed("Password: "), false)];
            if needs_code {
                prompts.push((Cow::Borrowed("Verification code: "), true));
            }
            return Ok(Auth::Partial { name: Cow::Borrowed(""), instructions: Cow::Borrowed(""), prompts: Cow::Owned(prompts) });
        };
        let answers: Vec<String> = response.map(|b| String::from_utf8_lossy(&b).into_owned()).collect();
        let (password, code) = match self.password_ok.take() {
            Some((n, p)) if n == user => (p, answers.first().cloned()),
            _ => (answers.first().cloned().unwrap_or_default(), answers.get(1).cloned()),
        };
        let r = self.shared.check_login(self.id, user, &password, if needs_code { Some(code.as_deref().unwrap_or("")) } else { None }, self.ip, "SFTP");
        Ok(self.finish_login(r))
    }

    async fn channel_open_session(&mut self, channel: Channel<Msg>, reply: russh::server::ChannelOpenHandle, _session: &mut Session) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn channel_eof(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        session.close(channel)?;
        Ok(())
    }

    async fn subsystem_request(&mut self, channel_id: ChannelId, name: &str, session: &mut Session) -> Result<(), Self::Error> {
        let (Some(user), true) = (self.user.clone(), name == "sftp") else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };
        let Some(channel) = self.channels.remove(&channel_id) else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };
        session.channel_success(channel_id)?;
        let vfs = Vfs::new(self.shared.config().effective_mounts(&user));
        let sftp = SftpHandler {
            shared: self.shared.clone(),
            id: self.id,
            ip: self.ip.to_string(),
            user,
            vfs,
            open: HashMap::new(),
            next: 1,
            down: Bucket::new(0),
            up: Bucket::new(0),
        };
        russh_sftp::server::run(channel.into_stream(), sftp).await;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// SFTP requests
// ---------------------------------------------------------------------------

enum Open {
    File(OpenFile),
    Dir { entries: Vec<File>, sent: bool },
}

struct OpenFile {
    file: fs::File,
    path: PathBuf,
    virt: String,
    write: bool,
    started: Instant,
    bytes: u64,
    /// Size before the upload, the part of it that stays, and the size the file may reach.
    old: u64,
    kept: u64,
    limit: Option<(u64, String)>,
    refused: Option<String>,
}

struct SftpHandler {
    shared: Arc<Shared>,
    id: u64,
    ip: String,
    user: User,
    vfs: Vfs,
    open: HashMap<String, Open>,
    next: u64,
    down: Bucket,
    up: Bucket,
}

fn fail(code: StatusCode, msg: impl Into<String>) -> StatusReply {
    code.with_message(msg)
}

fn ok(id: u32) -> Status {
    Status { id, status_code: StatusCode::Ok, error_message: "Ok".into(), language_tag: "en-US".into() }
}

/// "/a/./b/../c" or "c" → "/a/c". Always absolute, never above "/".
pub fn clean_path(p: &str) -> String {
    let p = p.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            x => parts.push(x),
        }
    }
    format!("/{}", parts.join("/"))
}

fn dir_attrs(modified: Option<SystemTime>) -> FileAttributes {
    let mut a = FileAttributes { permissions: Some(0o755), size: Some(0), ..Default::default() };
    a.set_dir(true);
    a.mtime = modified.and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs() as u32);
    a.atime = a.mtime;
    a
}

impl SftpHandler {
    fn refresh(&mut self) -> Result<(), StatusReply> {
        let cfg = self.shared.config();
        match cfg.find_user(&self.user.name).filter(|u| u.enabled) {
            Some(u) => {
                self.vfs = Vfs::new(cfg.effective_mounts(u));
                self.user = u.clone();
                Ok(())
            }
            None => {
                self.shared.kick(self.id);
                Err(fail(StatusCode::PermissionDenied, "Account was removed or turned off"))
            }
        }
    }

    fn resolve(&mut self, path: &SftpString) -> Result<(String, Resolved), StatusReply> {
        self.refresh()?;
        let v = clean_path(&path.to_string());
        let r = self.vfs.resolve(&v).ok_or_else(|| fail(StatusCode::NoSuchFile, "No such file"))?;
        Ok((v, r))
    }

    fn real(&mut self, path: &SftpString) -> Result<(String, PathBuf, Perms, bool), StatusReply> {
        match self.resolve(path)? {
            (v, Resolved { node: Node::Real { path, is_mount_point, .. }, perms }) => Ok((v, path, perms, is_mount_point)),
            _ => Err(fail(StatusCode::PermissionDenied, "This folder only holds shared folders")),
        }
    }

    fn new_handle(&mut self, o: Open) -> String {
        let h = format!("h{}", self.next);
        self.next += 1;
        self.open.insert(h.clone(), o);
        h
    }

    fn log(&self, kind: LogKind, text: impl Into<String>) {
        self.shared.logs(self.id, &format!("{} ({})", self.user.name, self.ip), kind, text);
    }

    fn refuse(&self, virt: &str, why: &str) -> StatusReply {
        let cfg = self.shared.config();
        self.log(LogKind::Err, format!("Upload of {virt} refused: {why}"));
        self.shared.history(&self.user.name, &self.ip, Action::Refused, virt, 0, Instant::now(), false, why);
        alerts::notify(&cfg, AlertKind::Refused, format!("Upload of {virt} by {} refused: {why}", self.user.name));
        fail(StatusCode::Failure, why)
    }

    fn list(&self, virt: &str, r: &Resolved) -> Result<Vec<File>, StatusReply> {
        let mut out: Vec<File> = Vec::new();
        if let Node::Real { path, .. } = &r.node {
            let rd = fs::read_dir(path).map_err(|e| fail(StatusCode::NoSuchFile, e.to_string()))?;
            for e in rd.flatten() {
                let Ok(md) = fs::metadata(e.path()) else { continue };
                out.push(File::new(e.file_name().to_string_lossy().into_owned(), FileAttributes::from(&md)));
            }
        }
        for (name, real) in self.vfs.child_mounts(virt) {
            if out.iter().any(|f| f.filename.to_string().eq_ignore_ascii_case(&name)) {
                continue;
            }
            let modified = real.and_then(|p| fs::metadata(p).ok()).and_then(|m| m.modified().ok());
            out.push(File::new(name, dir_attrs(modified)));
        }
        Ok(out)
    }
}

impl russh_sftp::server::Handler for SftpHandler {
    type Error = StatusReply;

    fn unimplemented(&self) -> Self::Error {
        StatusReply::new(StatusCode::OpUnsupported)
    }

    async fn init(&mut self, _version: u32, _ext: HashMap<String, String>) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        Ok(Name { id, files: vec![File::dummy(clean_path(&path.to_string()))] })
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let (_, r) = self.resolve(&path)?;
        let attrs = match r.node {
            Node::Virtual => dir_attrs(None),
            Node::Real { path, .. } => FileAttributes::from(&fs::metadata(&path).map_err(|_| fail(StatusCode::NoSuchFile, "No such file"))?),
        };
        Ok(Attrs { id, attrs })
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        self.stat(id, path).await
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        match self.open.get(&key) {
            Some(Open::File(f)) => Ok(Attrs { id, attrs: FileAttributes::from(&f.file.metadata().map_err(|e| fail(StatusCode::Failure, e.to_string()))?) }),
            Some(Open::Dir { .. }) => Ok(Attrs { id, attrs: dir_attrs(None) }),
            None => Err(fail(StatusCode::Failure, "Bad handle")),
        }
    }

    async fn setstat(&mut self, id: u32, path: SftpString, attrs: FileAttributes) -> Result<Status, Self::Error> {
        let (_, real, perms, _) = self.real(&path)?;
        if !perms.write {
            return Err(fail(StatusCode::PermissionDenied, "Permission denied"));
        }
        // Only the modified time can be changed (permissions mean nothing on Windows).
        if let Some(m) = attrs.mtime {
            let t = UNIX_EPOCH + Duration::from_secs(u64::from(m));
            let f = fs::File::options().write(true).open(&real).map_err(|e| fail(StatusCode::Failure, e.to_string()))?;
            f.set_modified(t).map_err(|e| fail(StatusCode::Failure, e.to_string()))?;
        }
        Ok(ok(id))
    }

    async fn fsetstat(&mut self, id: u32, handle: SftpHandle, attrs: FileAttributes) -> Result<Status, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        if let (Some(Open::File(f)), Some(m)) = (self.open.get(&key), attrs.mtime) {
            if f.write {
                let _ = f.file.set_modified(UNIX_EPOCH + Duration::from_secs(u64::from(m)));
            }
        }
        Ok(ok(id))
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
        let (v, r) = self.resolve(&path)?;
        if !r.perms.read {
            return Err(fail(StatusCode::PermissionDenied, "Permission denied"));
        }
        if let Node::Real { path, .. } = &r.node {
            if !path.is_dir() {
                return Err(fail(StatusCode::NoSuchFile, "Not a folder"));
            }
        }
        let entries = self.list(&v, &r)?;
        let h = self.new_handle(Open::Dir { entries, sent: false });
        Ok(Handle { id, handle: h.into() })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        match self.open.get_mut(&key) {
            Some(Open::Dir { entries, sent }) if !*sent => {
                *sent = true;
                Ok(Name { id, files: std::mem::take(entries) })
            }
            Some(Open::Dir { .. }) => Err(StatusReply::new(StatusCode::Eof)),
            _ => Err(fail(StatusCode::Failure, "Bad handle")),
        }
    }

    async fn open(&mut self, id: u32, filename: SftpString, pflags: OpenFlags, _attrs: FileAttributes) -> Result<Handle, Self::Error> {
        let (v, real, perms, is_mount) = self.real(&filename)?;
        let write = pflags.intersects(OpenFlags::WRITE | OpenFlags::APPEND | OpenFlags::CREATE | OpenFlags::TRUNCATE);
        if !write {
            if !perms.read {
                return Err(fail(StatusCode::PermissionDenied, "Permission denied"));
            }
            let file = fs::File::open(&real).map_err(|_| fail(StatusCode::NoSuchFile, "No such file"))?;
            if file.metadata().is_ok_and(|m| m.is_dir()) {
                return Err(fail(StatusCode::Failure, "That is a folder"));
            }
            let h = self.new_handle(Open::File(OpenFile {
                file,
                path: real,
                virt: v,
                write: false,
                started: Instant::now(),
                bytes: 0,
                old: 0,
                kept: 0,
                limit: None,
                refused: None,
            }));
            return Ok(Handle { id, handle: h.into() });
        }
        if !perms.write || is_mount {
            return Err(fail(StatusCode::PermissionDenied, "Permission denied: you may not upload here"));
        }
        let exists = real.exists();
        if real.is_dir() {
            return Err(fail(StatusCode::Failure, "A folder with that name exists"));
        }
        if exists && pflags.contains(OpenFlags::EXCLUDE) {
            return Err(fail(StatusCode::Failure, "The file already exists"));
        }
        let truncate = pflags.contains(OpenFlags::TRUNCATE);
        if exists && truncate && !perms.delete {
            return Err(fail(StatusCode::PermissionDenied, "Permission denied: you may not overwrite files"));
        }
        let cfg = self.shared.config();
        if let Some(why) = cfg.upload_refused(v.rsplit('/').next().unwrap_or("")) {
            return Err(self.refuse(&v, &why));
        }
        let old = fs::metadata(&real).map(|m| m.len()).unwrap_or(0);
        let kept = if truncate { 0 } else { old };
        // The size the file may grow to.
        let mut limit: Option<(u64, String)> = None;
        if cfg.max_upload_mb > 0 {
            limit = Some((cfg.max_upload_mb * 1024 * 1024, format!("Files may be at most {} MB on this server.", cfg.max_upload_mb)));
        }
        let quota = cfg.user_quota(&self.user);
        if quota > 0 {
            let used = self.shared.used_bytes(&self.user).saturating_sub(old - kept);
            if used >= quota {
                let why = format!("Disk quota exceeded: {} of {} used.", crate::server::human_size(used), crate::server::human_size(quota));
                return Err(self.refuse(&v, &why));
            }
            let max = kept + (quota - used);
            if limit.as_ref().map_or(true, |(l, _)| max < *l) {
                limit = Some((max, format!("Disk quota exceeded ({} allowed).", crate::server::human_size(quota))));
            }
        }
        let file = fs::File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(truncate)
            .append(pflags.contains(OpenFlags::APPEND))
            .open(&real)
            .map_err(|e| fail(StatusCode::Failure, format!("Cannot write file: {e}")))?;
        let info = TransferInfo { name: v.clone(), upload: true, bytes: 0, started: Instant::now() };
        self.shared.set_transfer(self.id, Some(info));
        let h = self.new_handle(Open::File(OpenFile { file, path: real, virt: v, write: true, started: Instant::now(), bytes: 0, old, kept, limit, refused: None }));
        Ok(Handle { id, handle: h.into() })
    }

    async fn read(&mut self, id: u32, handle: SftpHandle, offset: u64, len: u32) -> Result<Data, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        let Some(Open::File(f)) = self.open.get_mut(&key) else { return Err(fail(StatusCode::Failure, "Bad handle")) };
        if f.bytes == 0 && !f.write {
            let info = TransferInfo { name: f.virt.clone(), upload: false, bytes: 0, started: f.started };
            self.shared.set_transfer(self.id, Some(info));
        }
        let mut buf = vec![0u8; len.min(256 * 1024) as usize];
        f.file.seek(SeekFrom::Start(offset)).map_err(|e| fail(StatusCode::Failure, e.to_string()))?;
        let n = f.file.read(&mut buf).map_err(|e| fail(StatusCode::Failure, e.to_string()))?;
        if n == 0 {
            return Err(StatusReply::new(StatusCode::Eof));
        }
        buf.truncate(n);
        f.bytes += n as u64;
        let (shared, user, bucket) = (self.shared.clone(), self.user.clone(), &mut self.down);
        tokio::task::block_in_place(|| shared.throttle(false, Some(&user), n, bucket));
        Ok(Data { id, data: buf })
    }

    async fn write(&mut self, id: u32, handle: SftpHandle, offset: u64, data: Vec<u8>) -> Result<Status, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        let Some(Open::File(f)) = self.open.get_mut(&key) else { return Err(fail(StatusCode::Failure, "Bad handle")) };
        if !f.write {
            return Err(fail(StatusCode::PermissionDenied, "Opened for reading"));
        }
        if let Some((max, why)) = &f.limit {
            if offset + data.len() as u64 > *max {
                f.refused = Some(why.clone());
                return Err(fail(StatusCode::Failure, why.clone()));
            }
        }
        f.file.seek(SeekFrom::Start(offset)).map_err(|e| fail(StatusCode::Failure, e.to_string()))?;
        f.file.write_all(&data).map_err(|e| fail(StatusCode::Failure, e.to_string()))?;
        f.bytes += data.len() as u64;
        let n = data.len();
        let (shared, user, bucket) = (self.shared.clone(), self.user.clone(), &mut self.up);
        tokio::task::block_in_place(|| shared.throttle(true, Some(&user), n, bucket));
        Ok(ok(id))
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        let Some(o) = self.open.remove(&key) else { return Ok(ok(id)) };
        let Open::File(f) = o else { return Ok(ok(id)) };
        self.shared.set_transfer(self.id, None);
        let size = f.file.metadata().map(|m| m.len()).unwrap_or(0);
        drop(f.file);
        let name = &self.user.name;
        if !f.write {
            if f.bytes > 0 {
                self.shared.history(name, &self.ip, Action::Download, &f.virt, f.bytes, f.started, true, "");
                self.log(LogKind::Ok, format!("Sent {} ({})", f.virt, crate::server::human_size(f.bytes)));
            }
            return Ok(ok(id));
        }
        if let Some(why) = f.refused {
            // Don't keep half a file that broke the limit.
            if f.kept == 0 {
                let _ = fs::remove_file(&f.path);
            }
            self.shared.forget_usage(name);
            let _ = self.refuse(&f.virt, &why);
            return Err(fail(StatusCode::Failure, why));
        }
        self.shared.adjust_usage(name, size as i64 - f.old as i64);
        self.shared.history(name, &self.ip, Action::Upload, &f.virt, f.bytes, f.started, true, "");
        self.log(LogKind::Ok, format!("Received {} ({})", f.virt, crate::server::human_size(f.bytes)));
        alerts::notify(&self.shared.config(), AlertKind::Upload, format!("{name} uploaded {} ({})", f.virt, crate::server::human_size(f.bytes)));
        Ok(ok(id))
    }

    async fn remove(&mut self, id: u32, filename: SftpString) -> Result<Status, Self::Error> {
        let (v, real, perms, is_mount) = self.real(&filename)?;
        if !perms.delete || is_mount {
            return Err(fail(StatusCode::PermissionDenied, "Permission denied: you may not delete here"));
        }
        let size = fs::metadata(&real).map(|m| m.len()).unwrap_or(0);
        fs::remove_file(&real).map_err(|e| fail(StatusCode::Failure, format!("Cannot delete: {e}")))?;
        self.shared.adjust_usage(&self.user.name, -(size as i64));
        self.shared.history(&self.user.name, &self.ip, Action::Delete, &v, size, Instant::now(), true, "");
        self.log(LogKind::Ok, format!("Deleted {v}"));
        Ok(ok(id))
    }

    async fn mkdir(&mut self, id: u32, path: SftpString, _attrs: FileAttributes) -> Result<Status, Self::Error> {
        let (v, real, perms, is_mount) = self.real(&path)?;
        if !perms.write || is_mount {
            return Err(fail(StatusCode::PermissionDenied, "Permission denied: you may not create folders here"));
        }
        fs::create_dir(&real).map_err(|e| fail(StatusCode::Failure, format!("Cannot create folder: {e}")))?;
        self.log(LogKind::Ok, format!("Created folder {v}"));
        Ok(ok(id))
    }

    async fn rmdir(&mut self, id: u32, path: SftpString) -> Result<Status, Self::Error> {
        let (v, real, perms, is_mount) = self.real(&path)?;
        if !perms.delete || is_mount {
            return Err(fail(StatusCode::PermissionDenied, "Permission denied: you may not delete here"));
        }
        fs::remove_dir(&real).map_err(|e| fail(StatusCode::Failure, format!("Cannot remove folder: {e}")))?;
        self.log(LogKind::Ok, format!("Removed folder {v}"));
        Ok(ok(id))
    }

    async fn rename(&mut self, id: u32, oldpath: SftpString, newpath: SftpString) -> Result<Status, Self::Error> {
        let (_, from) = self.resolve(&oldpath)?;
        let (v, to) = self.resolve(&newpath)?;
        let (Node::Real { path: a, mount: ma, is_mount_point: false }, Node::Real { path: b, mount: mb, is_mount_point: false }) = (from.node, to.node) else {
            return Err(fail(StatusCode::PermissionDenied, "Shared folders cannot be renamed"));
        };
        if !from.perms.write || !to.perms.write {
            return Err(fail(StatusCode::PermissionDenied, "Permission denied: you may not rename here"));
        }
        if ma != mb {
            return Err(fail(StatusCode::Failure, "Cannot move between two different shared folders"));
        }
        if a.is_file() {
            if let Some(why) = self.shared.config().upload_refused(v.rsplit('/').next().unwrap_or("")) {
                return Err(fail(StatusCode::PermissionDenied, why));
            }
        }
        fs::rename(&a, &b).map_err(|e| fail(StatusCode::Failure, format!("Cannot rename: {e}")))?;
        self.log(LogKind::Ok, format!("Renamed to {v}"));
        Ok(ok(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_paths() {
        assert_eq!(clean_path(""), "/");
        assert_eq!(clean_path("."), "/");
        assert_eq!(clean_path("a/b"), "/a/b");
        assert_eq!(clean_path("/a/./b/../c/"), "/a/c");
        assert_eq!(clean_path("/../../x"), "/x");
        assert_eq!(clean_path("a\\b"), "/a/b");
    }
}

//! SFTP (file transfer over SSH), using the pure-Rust `russh` library.
//! The library is async; each connection owns a small tokio runtime and the
//! methods here block on it, so the rest of the app stays simple and threaded.

use crate::model::{FileEntry, Site};
use crate::remote::{ConnErr, RResult, RemoteError};
use std::collections::HashMap;
use std::io::{self, Read, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use russh::client;
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

impl From<russh_sftp::client::error::Error> for RemoteError {
    fn from(e: russh_sftp::client::error::Error) -> Self {
        use russh_sftp::client::error::Error as E;
        match e {
            E::Status(s) => {
                let msg = match s.status_code {
                    StatusCode::NoSuchFile => "No such file or folder".to_string(),
                    StatusCode::PermissionDenied => "Permission denied".to_string(),
                    _ if !s.error_message.is_empty() => s.error_message.clone(),
                    other => other.to_string(),
                };
                RemoteError { msg, fatal: false }
            }
            other => RemoteError { msg: other.to_string(), fatal: true },
        }
    }
}

impl From<russh::Error> for RemoteError {
    fn from(e: russh::Error) -> Self {
        RemoteError { msg: e.to_string(), fatal: true }
    }
}

// ----- host keys: trust on first use, warn loudly if one changes -----------

fn known_hosts_file() -> Option<PathBuf> {
    dirs::config_dir().map(|d| d.join("PuirkleFTP").join("known_hosts.json"))
}

fn load_known() -> HashMap<String, String> {
    known_hosts_file()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_known(known: &HashMap<String, String>) {
    if let Some(p) = known_hosts_file() {
        if let Some(dir) = p.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Ok(s) = serde_json::to_string_pretty(known) {
            let _ = std::fs::write(p, s);
        }
    }
}

struct Handler {
    expected: Option<String>,
    seen: Arc<Mutex<Option<String>>>,
}

impl client::Handler for Handler {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let fp = key.public_key().fingerprint(HashAlg::Sha256).to_string();
        if let Ok(mut s) = self.seen.lock() {
            *s = Some(fp.clone());
        }
        Ok(self.expected.as_ref().is_none_or(|e| *e == fp))
    }
}

// ----- connection -------------------------------------------------------------

pub struct SftpConn {
    rt: tokio::runtime::Runtime,
    ssh: client::Handle<Handler>,
    sftp: SftpSession,
}

fn runtime() -> Result<tokio::runtime::Runtime, ConnErr> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_name("sftp")
        .enable_all()
        .build()
        .map_err(|e| ConnErr::Other(format!("Cannot start SFTP: {e}")))
}

pub fn connect(site: &Site, addr: SocketAddr) -> Result<(SftpConn, Vec<String>), ConnErr> {
    if site.user.trim().is_empty() {
        return Err(ConnErr::Other("SFTP needs a user name.".into()));
    }
    let rt = runtime()?;
    let host = site.host.trim();
    let tcp = rt
        .block_on(async { tokio::time::timeout(Duration::from_secs(15), tokio::net::TcpStream::connect(addr)).await })
        .map_err(|_| ConnErr::Unreachable(format!("Cannot connect to {host}:{}: timed out", site.port)))?
        .map_err(|e| ConnErr::Unreachable(format!("Cannot connect to {host}:{}: {e}", site.port)))?;
    finish(site, rt, tcp)
}

/// SFTP over an already open socket (used with a proxy).
pub fn connect_stream(site: &Site, tcp: std::net::TcpStream) -> Result<(SftpConn, Vec<String>), ConnErr> {
    if site.user.trim().is_empty() {
        return Err(ConnErr::Other("SFTP needs a user name.".into()));
    }
    let rt = runtime()?;
    tcp.set_nonblocking(true).map_err(|e| ConnErr::Other(e.to_string()))?;
    let tcp = {
        let _g = rt.enter();
        tokio::net::TcpStream::from_std(tcp).map_err(|e| ConnErr::Other(e.to_string()))?
    };
    finish(site, rt, tcp)
}

fn finish(site: &Site, rt: tokio::runtime::Runtime, tcp: tokio::net::TcpStream) -> Result<(SftpConn, Vec<String>), ConnErr> {
    let host = site.host.trim().to_string();
    let user = site.user.trim().to_string();

    let id = format!("{host}:{}", site.port);
    let mut known = load_known();
    let expected = known.get(&id).cloned();
    let seen = Arc::new(Mutex::new(None));
    let handler = Handler { expected: expected.clone(), seen: seen.clone() };
    let config = Arc::new(client::Config {
        inactivity_timeout: Some(Duration::from_secs(300)),
        keepalive_interval: Some(Duration::from_secs(30)),
        ..Default::default()
    });

    let _ = tcp.set_nodelay(true);

    let connected = rt.block_on(client::connect_stream(config, tcp, handler));
    let seen_fp = seen.lock().ok().and_then(|s| s.clone());
    let mut messages = Vec::new();
    let mut ssh = match connected {
        Ok(h) => h,
        Err(e) => {
            if let (Some(exp), Some(now)) = (&expected, &seen_fp) {
                if exp != now {
                    return Err(ConnErr::Other(format!(
                        "WARNING: the host key of {id} has CHANGED. This could mean someone is intercepting \
                         the connection. Saved: {exp}  Now: {now}. If the server was really reinstalled, \
                         remove its line from {}",
                        known_hosts_file().map(|p| p.display().to_string()).unwrap_or_default()
                    )));
                }
            }
            return Err(ConnErr::Other(format!("SSH connection to {host} failed: {e}")));
        }
    };
    match (&expected, &seen_fp) {
        (None, Some(fp)) => {
            known.insert(id.clone(), fp.clone());
            save_known(&known);
            messages.push(format!("New server {id}: trusted its host key ({fp})"));
        }
        _ => messages.push(format!("Host key matches the saved one ({id})")),
    }

    // Log in: key file, then password, then (if neither given) "none".
    let key_file = site.key_file.trim().to_string();
    let password = site.password.clone();
    let ok = rt
        .block_on(async {
            if !key_file.is_empty() {
                let pass = (!password.is_empty()).then_some(password.as_str());
                let key = russh::keys::load_secret_key(&key_file, pass)
                    .map_err(|e| format!("Cannot read key file {key_file}: {e}"))?;
                let hash = ssh.best_supported_rsa_hash().await.ok().flatten().flatten();
                let r = ssh
                    .authenticate_publickey(&user, PrivateKeyWithHashAlg::new(Arc::new(key), hash))
                    .await
                    .map_err(|e| e.to_string())?;
                Ok::<bool, String>(r.success())
            } else if !password.is_empty() {
                let r = ssh.authenticate_password(&user, &password).await.map_err(|e| e.to_string())?;
                Ok(r.success())
            } else {
                let r = ssh.authenticate_none(&user).await.map_err(|e| e.to_string())?;
                Ok(r.success())
            }
        })
        .map_err(|e| ConnErr::Other(format!("Login failed for \"{user}\": {e}")))?;
    if !ok {
        return Err(ConnErr::Other(format!("Login failed for \"{user}\": wrong password or key")));
    }

    let sftp = rt
        .block_on(async {
            let ch = ssh.channel_open_session().await?;
            ch.request_subsystem(true, "sftp").await?;
            Ok::<_, russh::Error>(ch)
        })
        .map_err(|e| ConnErr::Other(format!("The server did not start SFTP: {e}")))
        .and_then(|ch| {
            rt.block_on(SftpSession::new(ch.into_stream()))
                .map_err(|e| ConnErr::Other(format!("The server did not start SFTP: {e}")))
        })?;
    sftp.set_timeout(60);
    Ok((SftpConn { rt, ssh, sftp }, messages))
}

fn join(dir: &str, name: &str) -> String {
    crate::remote::join_remote(dir, name)
}

impl SftpConn {
    pub fn home(&mut self) -> String {
        self.rt.block_on(self.sftp.canonicalize(".")).unwrap_or_else(|_| "/".into())
    }

    pub fn list(&mut self, path: &str) -> RResult<(String, Vec<FileEntry>)> {
        let real = self.rt.block_on(self.sftp.canonicalize(path)).unwrap_or_else(|_| path.to_string());
        let dir = self.rt.block_on(self.sftp.read_dir(real.clone()))?;
        let mut out = Vec::new();
        for e in dir {
            let name = e.file_name();
            if name == "." || name == ".." || name.is_empty() {
                continue;
            }
            let md = e.metadata();
            let is_link = md.is_symlink();
            // Follow links so linked folders can be opened.
            let (is_dir, size) = if is_link {
                match self.rt.block_on(self.sftp.metadata(join(&real, &name))) {
                    Ok(t) => (t.is_dir(), t.len()),
                    Err(_) => (false, 0),
                }
            } else {
                (md.is_dir(), md.len())
            };
            out.push(FileEntry {
                name,
                is_dir,
                is_link,
                size,
                modified: md.modified().ok(),
                perms: md.permissions.map(|p| p & 0o7777),
            });
        }
        Ok((real, out))
    }

    pub fn mkdir(&mut self, path: &str) -> RResult<()> {
        Ok(self.rt.block_on(self.sftp.create_dir(path))?)
    }

    pub fn remove_file(&mut self, path: &str) -> RResult<()> {
        Ok(self.rt.block_on(self.sftp.remove_file(path))?)
    }

    pub fn remove_dir(&mut self, path: &str) -> RResult<()> {
        Ok(self.rt.block_on(self.sftp.remove_dir(path))?)
    }

    pub fn rename(&mut self, from: &str, to: &str) -> RResult<()> {
        Ok(self.rt.block_on(self.sftp.rename(from, to))?)
    }

    pub fn file_size(&mut self, path: &str) -> RResult<Option<u64>> {
        match self.rt.block_on(self.sftp.metadata(path)) {
            Ok(md) if !md.is_dir() => Ok(Some(md.len())),
            Ok(_) => Ok(None),
            Err(e) => {
                let e = RemoteError::from(e);
                if e.fatal {
                    Err(e)
                } else {
                    Ok(None)
                }
            }
        }
    }

    pub fn download(
        &mut self,
        path: &str,
        offset: u64,
        out: &mut dyn Write,
        cancel: &AtomicBool,
        on_bytes: &mut dyn FnMut(u64),
    ) -> RResult<bool> {
        let rt = &self.rt;
        let mut file = rt.block_on(self.sftp.open(path))?;
        if offset > 0 {
            rt.block_on(file.seek(SeekFrom::Start(offset)))?;
        }
        let mut buf = vec![0u8; crate::limit::chunk(256 * 1024)];
        loop {
            if cancel.load(Ordering::Relaxed) {
                let _ = rt.block_on(file.shutdown());
                return Ok(false);
            }
            let n = rt.block_on(file.read(&mut buf))?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])?;
            on_bytes(n as u64);
        }
        out.flush()?;
        let _ = rt.block_on(file.shutdown());
        Ok(true)
    }

    pub fn upload(
        &mut self,
        input: &mut dyn Read,
        path: &str,
        append: bool,
        cancel: &AtomicBool,
        on_bytes: &mut dyn FnMut(u64),
    ) -> RResult<bool> {
        let rt = &self.rt;
        let flags = if append {
            OpenFlags::CREATE | OpenFlags::WRITE | OpenFlags::APPEND
        } else {
            OpenFlags::CREATE | OpenFlags::WRITE | OpenFlags::TRUNCATE
        };
        let mut file = rt.block_on(self.sftp.open_with_flags(path, flags))?;
        if append {
            let end = rt.block_on(file.metadata()).map(|m| m.len()).unwrap_or(0);
            rt.block_on(file.seek(SeekFrom::Start(end)))?;
        }
        let mut buf = vec![0u8; crate::limit::chunk(256 * 1024)];
        loop {
            if cancel.load(Ordering::Relaxed) {
                let _ = rt.block_on(file.shutdown());
                return Ok(false);
            }
            let n = match input.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            rt.block_on(file.write_all(&buf[..n]))?;
            on_bytes(n as u64);
        }
        rt.block_on(file.shutdown())?;
        Ok(true)
    }

    pub fn mtime(&mut self, path: &str) -> Option<SystemTime> {
        self.rt.block_on(self.sftp.metadata(path)).ok()?.modified().ok()
    }

    pub fn set_mtime(&mut self, path: &str, t: SystemTime) -> RResult<()> {
        let secs = t.duration_since(UNIX_EPOCH).map(|d| d.as_secs() as u32).unwrap_or(0);
        let attrs = FileAttributes { mtime: Some(secs), atime: Some(secs), ..FileAttributes::empty() };
        Ok(self.rt.block_on(self.sftp.set_metadata(path, attrs))?)
    }

    pub fn chmod(&mut self, path: &str, mode: u32) -> RResult<()> {
        let attrs = FileAttributes { permissions: Some(mode & 0o7777), ..FileAttributes::empty() };
        Ok(self.rt.block_on(self.sftp.set_metadata(path, attrs))?)
    }

    pub fn noop(&mut self) -> RResult<()> {
        self.rt.block_on(self.sftp.canonicalize("."))?;
        Ok(())
    }

    pub fn quit(self) {
        let _ = self.rt.block_on(self.sftp.close());
        let _ = self
            .rt
            .block_on(self.ssh.disconnect(russh::Disconnect::ByApplication, "bye", "en"));
        self.rt.shutdown_timeout(Duration::from_millis(500));
    }
}

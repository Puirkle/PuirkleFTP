//! One connection to a server, whatever the protocol (FTP, FTPS or SFTP).
//! The browse and transfer workers only talk to [`Remote`], so every feature
//! works the same way over all protocols.

use crate::model::{FileEntry, Protocol, Site};
use crate::sftp::SftpConn;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::ToSocketAddrs;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use suppaftp::list::File as ListFile;
use suppaftp::native_tls::TlsConnector;
use suppaftp::types::FileType;
use suppaftp::{FtpError, NativeTlsConnector, NativeTlsFtpStream, Status};

pub type Ftp = NativeTlsFtpStream;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct RemoteError {
    pub msg: String,
    /// The connection is probably dead and should be reopened.
    pub fatal: bool,
}

impl fmt::Display for RemoteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}

impl From<FtpError> for RemoteError {
    fn from(e: FtpError) -> Self {
        let fatal = matches!(e, FtpError::ConnectionError(_) | FtpError::BadResponse)
            || e.to_string().contains("421");
        RemoteError { msg: e.to_string(), fatal }
    }
}

impl From<io::Error> for RemoteError {
    fn from(e: io::Error) -> Self {
        RemoteError { msg: e.to_string(), fatal: true }
    }
}

pub type RResult<T> = Result<T, RemoteError>;


// ---------------------------------------------------------------------------
// Connection
// ---------------------------------------------------------------------------


pub enum Remote {
    Ftp(Box<Ftp>),
    Sftp(Box<SftpConn>),
}

/// Messages worth showing to the user after connecting (welcome text, host key info).
pub struct ConnectInfo {
    pub messages: Vec<String>,
}

pub fn connect(site: &Site) -> Result<(Remote, ConnectInfo), String> {
    if site.protocol == Protocol::Auto {
        return connect_auto(site);
    }
    let host = site.host.trim();
    if let Some(proxy) = crate::net::proxy() {
        let tcp = crate::net::via_proxy(&proxy, host, site.port, Duration::from_secs(20))
            .map_err(|e| format!("Cannot connect to {host}:{} through the proxy: {e}", site.port))?;
        let r = match site.protocol {
            Protocol::Sftp => crate::sftp::connect_stream(site, tcp).map(|(c, m)| (Remote::Sftp(Box::new(c)), ConnectInfo { messages: m })),
            _ => connect_ftp_stream(site, tcp, true),
        };
        return r.map_err(|e| match e {
            ConnErr::Unreachable(e) | ConnErr::Other(e) => e,
        });
    }
    let addrs: Vec<std::net::SocketAddr> = (host, site.port)
        .to_socket_addrs()
        .map_err(|e| format!("Cannot find server \"{host}\": {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("Cannot find server \"{host}\""));
    }
    // Try every address (e.g. "localhost" may be IPv6 and IPv4).
    let mut last = String::new();
    for addr in addrs {
        let r = match site.protocol {
            Protocol::Sftp => connect_sftp(site, addr),
            _ => connect_ftp(site, addr),
        };
        match r {
            Ok(v) => return Ok(v),
            Err(ConnErr::Unreachable(e)) => last = e,
            Err(ConnErr::Other(e)) => return Err(e),
        }
    }
    Err(last)
}

// --- Auto detect -----------------------------------------------------------

/// Start of the error when the server refuses AUTH TLS (it has no FTPS).
const NO_TLS: &str = "The server does not offer FTPS";
/// Start of the error when the TLS handshake fails (usually an untrusted certificate).
const TLS_FAILED: &str = "Secure (TLS) connection failed";

/// What Auto detect found per server ("host:port" as typed), so the transfer
/// connections and reconnects of this session skip the detection.
fn detected() -> &'static std::sync::Mutex<std::collections::HashMap<String, (Protocol, u16)>> {
    static M: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, (Protocol, u16)>>> =
        std::sync::OnceLock::new();
    M.get_or_init(Default::default)
}

/// What the server says first: "SSH-2.0-…" for SFTP, "220 …" for FTP.
fn greeting(site: &Site, port: u16) -> Result<String, String> {
    let host = site.host.trim();
    let mut tcp = match crate::net::proxy() {
        Some(p) => crate::net::via_proxy(&p, host, port, Duration::from_secs(15)),
        None => {
            let mut last = io::Error::new(io::ErrorKind::NotFound, "no address");
            let mut found = None;
            for addr in (host, port).to_socket_addrs().map_err(|e| format!("Cannot find server \"{host}\": {e}"))? {
                match std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(10)) {
                    Ok(s) => {
                        found = Some(s);
                        break;
                    }
                    Err(e) => last = e,
                }
            }
            found.ok_or(last)
        }
    }
    .map_err(|e| format!("Cannot connect to {host}:{port}: {e}"))?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(8)));
    let mut buf = [0u8; 64];
    let n = tcp.read(&mut buf).unwrap_or(0);
    Ok(String::from_utf8_lossy(&buf[..n]).into_owned())
}

/// Sftp when the server greets in SSH, else Ftps (to try first), and the port to use.
fn detect(site: &Site, notes: &mut Vec<String>) -> Result<(Protocol, u16), String> {
    let (hello, port) = match greeting(site, site.port) {
        Ok(h) => (h, site.port),
        Err(e) if site.port == 21 => match greeting(site, 22) {
            Ok(h) if h.starts_with("SSH-") => {
                notes.push("Port 21 is closed; found SFTP on port 22.".to_string());
                (h, 22)
            }
            _ => return Err(e),
        },
        Err(e) => return Err(e),
    };
    Ok((if hello.starts_with("SSH-") { Protocol::Sftp } else { Protocol::Ftps }, port))
}

/// Auto detect: SFTP when the server speaks SSH; otherwise FTPS, falling back to FTPS
/// that accepts the server's own (self-signed) certificate, and to plain FTP when the
/// server has no FTPS. Port 21 that is closed is tried as SFTP on port 22.
fn connect_auto(site: &Site) -> Result<(Remote, ConnectInfo), String> {
    let key = format!("{}:{}", site.host.trim().to_lowercase(), site.port);
    let known = detected().lock().unwrap().get(&key).copied();
    let mut notes = Vec::new();
    let (proto, port) = match known {
        Some(k) => k,
        None => detect(site, &mut notes)?,
    };
    let attempt = |p: Protocol| connect(&Site { protocol: p, port, ..site.clone() });
    let (result, used) = match proto {
        Protocol::Ftps => match attempt(Protocol::Ftps) {
            Err(e) if e.starts_with(TLS_FAILED) => {
                notes.push(format!(
                    "The server's certificate is not trusted ({}). Connected encrypted anyway, but the server's \
                     identity is not checked. Pick \"FTPS (TLS)\" to refuse such servers.",
                    e.trim_start_matches(TLS_FAILED).trim_start_matches(':').trim()
                ));
                (attempt(Protocol::FtpsInsecure), Protocol::FtpsInsecure)
            }
            Err(e) if e.starts_with(NO_TLS) => {
                notes.push("The server does not offer FTPS: connected with plain FTP, which is not encrypted.".to_string());
                (attempt(Protocol::Ftp), Protocol::Ftp)
            }
            r => (r, Protocol::Ftps),
        },
        p => (attempt(p), p),
    };
    let (remote, mut info) = result?;
    if known.is_none() {
        notes.insert(0, format!("Auto detect: {}.", used.label()));
        detected().lock().unwrap().insert(key, (used, port));
    }
    notes.append(&mut info.messages);
    Ok((remote, ConnectInfo { messages: notes }))
}

/// Could not reach this address (try the next one) vs. a real failure.
pub enum ConnErr {
    Unreachable(String),
    Other(String),
}

impl From<String> for ConnErr {
    fn from(s: String) -> Self {
        ConnErr::Other(s)
    }
}

fn connect_ftp(site: &Site, addr: std::net::SocketAddr) -> Result<(Remote, ConnectInfo), ConnErr> {
    let host = site.host.trim();
    let tcp = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(15))
        .map_err(|e| ConnErr::Unreachable(format!("Cannot connect to {host}:{}: {e}", site.port)))?;
    connect_ftp_stream(site, tcp, false)
}

/// Finish an FTP connection over an already open control socket.
fn connect_ftp_stream(site: &Site, tcp: std::net::TcpStream, proxied: bool) -> Result<(Remote, ConnectInfo), ConnErr> {
    let host = site.host.trim().to_string();
    let host = host.as_str();
    let ipv6 = tcp.peer_addr().map(|a| a.is_ipv6()).unwrap_or(false) && !proxied;
    let mut ftp = Ftp::connect_with_stream(tcp).map_err(|e| ConnErr::Other(format!("Cannot connect to {host}:{}: {e}", site.port)))?;
    let mut messages = Vec::new();
    let _ = ftp.get_ref().set_read_timeout(Some(Duration::from_secs(60)));
    let _ = ftp.get_ref().set_write_timeout(Some(Duration::from_secs(60)));
    if proxied {
        // Data connections go through the proxy too, to the server's name and the port it gives us.
        if site.active_mode {
            messages.push("Active mode does not work through a proxy; using passive mode.".to_string());
        }
        let (h, proxy) = (host.to_string(), crate::net::proxy());
        ftp = ftp.passive_stream_builder(move |addr| {
            let p = proxy.as_ref().ok_or(FtpError::BadResponse)?;
            crate::net::via_proxy(p, &h, addr.port(), Duration::from_secs(20)).map_err(FtpError::ConnectionError)
        });
    } else if site.active_mode && !ipv6 {
        ftp = ftp.active_mode(Duration::from_secs(30));
    } else {
        if site.active_mode {
            messages.push("Active mode needs IPv4; using passive mode.".to_string());
        }
        if ipv6 {
            ftp.set_mode(suppaftp::Mode::ExtendedPassive);
        }
        // Servers behind NAT often announce a private IP for passive mode;
        // use the control connection's address instead.
        ftp.set_passive_nat_workaround(true);
    }

    if site.protocol.is_tls() {
        let mut builder = TlsConnector::builder();
        if site.protocol == Protocol::FtpsInsecure {
            builder.danger_accept_invalid_certs(true);
            builder.danger_accept_invalid_hostnames(true);
        }
        let tls = builder.build().map_err(|e| format!("TLS setup failed: {e}"))?;
        ftp = ftp
            .into_secure(NativeTlsConnector::from(tls), host)
            .map_err(|e| match e {
                FtpError::UnexpectedResponse(r) => format!("{NO_TLS} (it answered AUTH TLS with {r})."),
                e => format!("{TLS_FAILED}: {e}"),
            })?;
    }

    if let Some(w) = ftp.get_welcome_msg() {
        messages.push(format!("Server says: {}", w.trim()));
    }
    let (user, pass) = if site.user.trim().is_empty() {
        ("anonymous", "anonymous@")
    } else {
        (site.user.trim(), site.password.as_str())
    };
    ftp.login(user, pass)
        .map_err(|e| format!("Login failed for \"{user}\": {e}"))?;
    ftp.transfer_type(FileType::Binary)
        .map_err(|e| format!("Could not switch to binary mode: {e}"))?;
    Ok((Remote::Ftp(Box::new(ftp)), ConnectInfo { messages }))
}

fn connect_sftp(site: &Site, addr: std::net::SocketAddr) -> Result<(Remote, ConnectInfo), ConnErr> {
    let (conn, messages) = crate::sftp::connect(site, addr)?;
    Ok((Remote::Sftp(Box::new(conn)), ConnectInfo { messages }))
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------
impl Remote {
    /// The folder the server puts us in after login.
    pub fn home(&mut self) -> String {
        match self {
            Remote::Ftp(f) => f.pwd().unwrap_or_else(|_| "/".into()),
            Remote::Sftp(s) => s.home(),

        }
    }

    /// List a folder. Returns the server's canonical path and the entries.
    pub fn list(&mut self, path: &str) -> RResult<(String, Vec<FileEntry>)> {
        match self {
            Remote::Ftp(ftp) => {
                ftp.cwd(path)?;
                let pwd = ftp.pwd().unwrap_or_else(|_| path.to_string());
                let lines = ftp.list(None)?;
                let mut out = Vec::with_capacity(lines.len());
                for line in lines {
                    if let Ok(f) = ListFile::from_str(&line) {
                        let name = f.name().to_string();
                        if name == "." || name == ".." || name.is_empty() {
                            continue;
                        }
                        out.push(FileEntry {
                            name,
                            is_dir: f.is_directory(),
                            is_link: f.is_symlink(),
                            size: f.size() as u64,
                            modified: Some(f.modified()),
                            perms: ftp_perms(&f),
                        });
                    }
                }
                Ok((pwd, out))
            }
            Remote::Sftp(s) => s.list(path),
        }
    }

    pub fn mkdir(&mut self, path: &str) -> RResult<()> {
        match self {
            Remote::Ftp(f) => Ok(f.mkdir(path)?),
            Remote::Sftp(s) => s.mkdir(path),
        }
    }

    pub fn remove_file(&mut self, path: &str) -> RResult<()> {
        match self {
            Remote::Ftp(f) => Ok(f.rm(path)?),
            Remote::Sftp(s) => s.remove_file(path),
        }
    }

    pub fn remove_dir(&mut self, path: &str) -> RResult<()> {
        match self {
            Remote::Ftp(f) => {
                // Some servers refuse to remove the folder we are standing in.
                let parent = parent_remote(path).unwrap_or_else(|| "/".to_string());
                let _ = f.cwd(&parent);
                Ok(f.rmdir(path)?)
            }
            Remote::Sftp(s) => s.remove_dir(path),
        }
    }

    /// Delete a folder and everything inside it.
    pub fn remove_tree(&mut self, path: &str) -> RResult<()> {
        let (_, entries) = self.list(path)?;
        for e in entries {
            let child = join_remote(path, &e.name);
            if e.is_dir && !e.is_link {
                self.remove_tree(&child)?;
            } else {
                self.remove_file(&child)?;
            }
        }
        self.remove_dir(path)
    }

    pub fn rename(&mut self, from: &str, to: &str) -> RResult<()> {
        match self {
            Remote::Ftp(f) => Ok(f.rename(from, to)?),
            Remote::Sftp(s) => s.rename(from, to),
        }
    }

    /// Size of a remote file, or `None` if it does not exist.
    pub fn file_size(&mut self, path: &str) -> RResult<Option<u64>> {
        match self {
            Remote::Ftp(f) => match f.size(path) {
                Ok(n) => Ok(Some(n as u64)),
                Err(e) => {
                    let e = RemoteError::from(e);
                    if e.fatal {
                        Err(e)
                    } else {
                        Ok(None)
                    }
                }
            },
            Remote::Sftp(s) => s.file_size(path),
        }
    }

    /// Download `path` into `out`, starting at `offset` (for resuming).
    /// Returns Ok(false) if cancelled (the connection should then be dropped).
    pub fn download(
        &mut self,
        path: &str,
        offset: u64,
        out: &mut dyn Write,
        cancel: &AtomicBool,
        on_bytes: &mut dyn FnMut(u64),
    ) -> RResult<bool> {
        match self {
            Remote::Ftp(ftp) => {
                if offset > 0 {
                    ftp.resume_transfer(offset as usize)?;
                }
                let mut stream = ftp.retr_as_stream(path)?;
                let finished = copy_with_progress(&mut stream, out, cancel, on_bytes)?;
                if !finished {
                    return Ok(false);
                }
                ftp.finalize_retr_stream(stream)?;
                Ok(true)
            }
            Remote::Sftp(s) => s.download(path, offset, out, cancel, on_bytes),
        }
    }

    /// Upload from `input` to `path`. With `append`, data is added to the end of
    /// the existing remote file (for resuming).
    pub fn upload(
        &mut self,
        input: &mut dyn Read,
        path: &str,
        append: bool,
        cancel: &AtomicBool,
        on_bytes: &mut dyn FnMut(u64),
    ) -> RResult<bool> {
        match self {
            Remote::Ftp(ftp) => {
                let mut stream = if append {
                    ftp.append_with_stream(path)?
                } else {
                    ftp.put_with_stream(path)?
                };
                let finished = copy_with_progress(input, &mut stream, cancel, on_bytes)?;
                if !finished {
                    return Ok(false);
                }
                ftp.finalize_put_stream(stream)?;
                Ok(true)
            }
            Remote::Sftp(s) => s.upload(input, path, append, cancel, on_bytes),
        }
    }

    /// When the file was last changed, if the server can tell.
    pub fn mtime(&mut self, path: &str) -> Option<SystemTime> {
        match self {
            Remote::Ftp(f) => {
                let t = f.mdtm(path).ok()?;
                Some(SystemTime::from(t.and_utc()))
            }
            Remote::Sftp(s) => s.mtime(path),
        }
    }

    /// Set a remote file's modified time (FTP: MFMT; not every server supports it).
    pub fn set_mtime(&mut self, path: &str, t: SystemTime) -> RResult<()> {
        match self {
            Remote::Ftp(f) => {
                let ts = chrono::DateTime::<chrono::Utc>::from(t).format("%Y%m%d%H%M%S");
                f.custom_command(format!("MFMT {ts} {path}"), &[Status::File, Status::CommandOk])?;
                Ok(())
            }
            Remote::Sftp(s) => s.set_mtime(path, t),
        }
    }

    /// Change Unix permissions (e.g. 0o644).
    pub fn chmod(&mut self, path: &str, mode: u32) -> RResult<()> {
        match self {
            Remote::Ftp(f) => {
                f.site(format!("CHMOD {mode:o} {path}"))?;
                Ok(())
            }
            Remote::Sftp(s) => s.chmod(path, mode),
        }
    }

    /// Keep an idle connection alive (and find out if it died).
    pub fn noop(&mut self) -> RResult<()> {
        match self {
            Remote::Ftp(f) => Ok(f.noop()?),
            Remote::Sftp(s) => s.noop(),
        }
    }

    pub fn quit(self) {
        match self {
            Remote::Ftp(mut f) => {
                let _ = f.quit();
            }
            Remote::Sftp(s) => s.quit(),

        }
    }
}

// ---------------------------------------------------------------------------
// Path helpers
// ---------------------------------------------------------------------------

pub fn join_remote(dir: &str, name: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

/// Parent folder of a remote path, or `None` when already at the root.
pub fn parent_remote(path: &str) -> Option<String> {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.rfind('/') {
        Some(0) => Some("/".to_string()),
        Some(i) => Some(trimmed[..i].to_string()),
        None => None,
    }
}

pub fn file_name_of(path: &str) -> String {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(path)
        .to_string()
}

fn ftp_perms(f: &ListFile) -> Option<u32> {
    use suppaftp::list::PosixPexQuery as Q;
    let mut m = 0;
    for (who, shift) in [(Q::Owner, 6), (Q::Group, 3), (Q::Others, 0)] {
        m |= (u32::from(f.can_read(who)) << 2 | u32::from(f.can_write(who)) << 1 | u32::from(f.can_execute(who))) << shift;
    }
    // DOS-style listings carry no permissions at all.
    (m != 0).then_some(m)
}

pub fn copy_with_progress(
    reader: &mut dyn Read,
    writer: &mut dyn Write,
    cancel: &AtomicBool,
    on_bytes: &mut dyn FnMut(u64),
) -> io::Result<bool> {
    let mut buf = vec![0u8; crate::limit::chunk(128 * 1024)];
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Ok(false);
        }
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        writer.write_all(&buf[..n])?;
        on_bytes(n as u64);
    }
    writer.flush()?;
    Ok(true)
}



#[cfg(test)]
mod tests {
    use super::*;

    /// A one-shot server that greets with `hello`; returns its port.
    fn greeter(hello: &'static str) -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let _ = s.write_all(hello.as_bytes());
                std::thread::sleep(Duration::from_millis(300));
            }
        });
        port
    }

    #[test]
    fn auto_detect_reads_the_greeting() {
        for (hello, want) in [("SSH-2.0-OpenSSH_9.6\r\n", Protocol::Sftp), ("220 Welcome\r\n", Protocol::Ftps)] {
            let port = greeter(hello);
            let site = Site { host: "127.0.0.1".into(), port, ..Site::default() };
            assert_eq!(site.protocol, Protocol::Auto, "Auto detect is the default");
            let mut notes = Vec::new();
            assert_eq!(detect(&site, &mut notes).unwrap(), (want, port), "{hello}");
        }
        // Nothing listening: a clear error, not a guess.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let site = Site { host: "127.0.0.1".into(), port: closed, ..Site::default() };
        assert!(detect(&site, &mut Vec::new()).unwrap_err().contains("Cannot connect"));
    }
}

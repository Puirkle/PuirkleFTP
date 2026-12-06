//! Shared data types used by the UI and the FTP workers.

use serde::{Deserialize, Serialize};
use std::time::SystemTime;

/// How we talk to the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Protocol {
    /// Find out when connecting: SFTP if the server speaks SSH, otherwise FTPS when the
    /// server offers it, otherwise plain FTP (see `remote::connect`).
    #[default]
    Auto,
    /// Plain FTP (no encryption).
    Ftp,
    /// Explicit FTP over TLS (AUTH TLS) with certificate verification.
    Ftps,
    /// Explicit FTP over TLS that also accepts self-signed certificates.
    FtpsInsecure,
    /// SSH File Transfer Protocol.
    Sftp,
}

impl Protocol {
    pub const ALL: [Protocol; 5] = [Protocol::Auto, Protocol::Ftp, Protocol::Ftps, Protocol::FtpsInsecure, Protocol::Sftp];

    pub fn label(self) -> &'static str {
        match self {
            Protocol::Auto => "Auto detect",
            Protocol::Ftp => "FTP",
            Protocol::Ftps => "FTPS (TLS)",
            Protocol::FtpsInsecure => "FTPS (allow self-signed)",
            Protocol::Sftp => "SFTP (SSH)",
        }
    }

    pub fn is_tls(self) -> bool {
        matches!(self, Protocol::Ftps | Protocol::FtpsInsecure)
    }

    pub fn default_port(self) -> u16 {
        match self {
            Protocol::Sftp => 22,
            _ => 21,
        }
    }
}

/// A server the user can connect to (either typed into quick-connect or saved).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Site {
    #[serde(default)]
    pub name: String,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub user: String,
    /// Encrypted for this Windows user when written to disk.
    #[serde(default, with = "crate::secret")]
    pub password: String,
    #[serde(default)]
    pub protocol: Protocol,
    /// When false, the password is never written to disk.
    #[serde(default)]
    pub save_password: bool,
    /// Folder to open on the server after connecting (empty = server default).
    #[serde(default)]
    pub remote_dir: String,
    /// Folder to open on this computer after connecting (empty = keep current).
    #[serde(default)]
    pub local_dir: String,
    /// SFTP only: private key file to log in with (password is used as its passphrase).
    #[serde(default)]
    pub key_file: String,
    /// FTP only: use active mode (the server connects back to us) instead of passive.
    #[serde(default)]
    pub active_mode: bool,
}

/// What to do when the target of a transfer already exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ExistsAction {
    #[default]
    Ask,
    Overwrite,
    OverwriteIfDifferent,
    Resume,
    Skip,
}

impl ExistsAction {
    pub const ALL: [ExistsAction; 5] = [
        ExistsAction::Ask,
        ExistsAction::Overwrite,
        ExistsAction::OverwriteIfDifferent,
        ExistsAction::Resume,
        ExistsAction::Skip,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ExistsAction::Ask => "Ask me",
            ExistsAction::Overwrite => "Overwrite",
            ExistsAction::OverwriteIfDifferent => "Overwrite if size differs",
            ExistsAction::Resume => "Resume (continue partial file)",
            ExistsAction::Skip => "Skip",
        }
    }
}

impl Default for Site {
    fn default() -> Self {
        Self {
            name: String::new(),
            host: String::new(),
            port: 21,
            user: String::new(),
            password: String::new(),
            protocol: Protocol::Auto,
            save_password: false,
            remote_dir: String::new(),
            local_dir: String::new(),
            key_file: String::new(),
            active_mode: false,
        }
    }
}

impl Site {
    pub fn display_name(&self) -> String {
        if !self.name.trim().is_empty() {
            self.name.trim().to_string()
        } else if !self.host.trim().is_empty() {
            self.host.trim().to_string()
        } else {
            "(unnamed site)".to_string()
        }
    }

    /// Accepts things people paste, like `ftp://example.com:2121/pub`.
    pub fn normalize(&mut self) {
        let mut h = self.host.trim().to_string();
        if let Some(rest) = h.strip_prefix("sftp://") {
            if self.protocol != Protocol::Sftp {
                self.protocol = Protocol::Sftp;
                if self.port == 21 {
                    self.port = 22;
                }
            }
            h = rest.to_string();
        } else if let Some(rest) = h.strip_prefix("ftps://") {
            if matches!(self.protocol, Protocol::Ftp | Protocol::Auto) {
                self.protocol = Protocol::Ftps;
            }
            h = rest.to_string();
        } else if let Some(rest) = h.strip_prefix("ftp://") {
            h = rest.to_string();
        }
        if let Some(i) = h.find('/') {
            if self.remote_dir.trim().is_empty() {
                self.remote_dir = h[i..].to_string();
            }
            h.truncate(i);
        }
        if let Some((user, host)) = h.rsplit_once('@') {
            if self.user.trim().is_empty() {
                self.user = user.to_string();
            }
            h = host.to_string();
        }
        if let Some((host, port)) = h.rsplit_once(':') {
            if let Ok(p) = port.parse::<u16>() {
                self.port = p;
                h = host.to_string();
            }
        }
        self.host = h;
    }
}

/// One row in a file list (local or remote).
#[derive(Clone, Debug)]
pub struct FileEntry {
    pub name: String,
    pub is_dir: bool,
    pub is_link: bool,
    pub size: u64,
    pub modified: Option<SystemTime>,
    /// Unix permission bits (e.g. 0o755) when the server tells us.
    pub perms: Option<u32>,
}

impl FileEntry {
    pub fn icon(&self) -> &'static str {
        if self.is_dir {
            "📁"
        } else if self.is_link {
            "🔗"
        } else {
            "📄"
        }
    }
}

/// Unix permissions as text, like `rwxr-xr-x`.
pub fn perms_text(p: u32) -> String {
    let mut s = String::with_capacity(9);
    for shift in [6, 3, 0] {
        let b = (p >> shift) & 7;
        s.push(if b & 4 != 0 { 'r' } else { '-' });
        s.push(if b & 2 != 0 { 'w' } else { '-' });
        s.push(if b & 1 != 0 { 'x' } else { '-' });
    }
    s
}

/// Optional proxy used for every connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ProxyKind {
    #[default]
    None,
    Socks5,
    Http,
}

impl ProxyKind {
    pub const ALL: [ProxyKind; 3] = [ProxyKind::None, ProxyKind::Socks5, ProxyKind::Http];
    pub fn label(self) -> &'static str {
        match self {
            ProxyKind::None => "No proxy",
            ProxyKind::Socks5 => "SOCKS5",
            ProxyKind::Http => "HTTP (CONNECT)",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Proxy {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    pub user: String,
    #[serde(with = "crate::secret")]
    pub password: String,
}

pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

pub fn format_time(t: Option<SystemTime>) -> String {
    match t {
        Some(t) => chrono::DateTime::<chrono::Local>::from(t)
            .format("%Y-%m-%d %H:%M")
            .to_string(),
        None => String::new(),
    }
}

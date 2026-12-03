//! Server settings and user accounts, stored in
//! %APPDATA%\PuirkleFTP\server.json (passwords are salted SHA-256 hashes).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum TlsMode {
    /// Plain FTP only.
    Off,
    /// Clients may use FTPS (explicit TLS) or plain FTP.
    #[default]
    Allow,
    /// Clients must use FTPS.
    Require,
}

impl TlsMode {
    pub const ALL: [TlsMode; 3] = [TlsMode::Off, TlsMode::Allow, TlsMode::Require];
    pub fn label(self) -> &'static str {
        match self {
            TlsMode::Off => "Plain FTP only",
            TlsMode::Allow => "Allow FTP and FTPS (TLS)",
            TlsMode::Require => "Require FTPS (TLS) for everyone",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct User {
    pub name: String,
    pub enabled: bool,
    /// Hex salt and hash. An empty hash means "no password needed".
    pub salt: String,
    pub hash: String,
    /// Folder on this PC the user sees as "/".
    pub home: String,
    /// Download files and list folders.
    pub can_read: bool,
    /// Upload files, create folders, rename.
    pub can_write: bool,
    /// Delete files and folders.
    pub can_delete: bool,
}

impl Default for User {
    fn default() -> Self {
        Self {
            name: String::new(),
            enabled: true,
            salt: String::new(),
            hash: String::new(),
            home: String::new(),
            can_read: true,
            can_write: true,
            can_delete: false,
        }
    }
}

const HASH_ROUNDS: u32 = 20_000;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hash_password(salt: &str, password: &str) -> String {
    let mut h = Sha256::new();
    h.update(salt.as_bytes());
    h.update(password.as_bytes());
    let mut out = h.finalize();
    for _ in 1..HASH_ROUNDS {
        let mut h = Sha256::new();
        h.update(out);
        h.update(salt.as_bytes());
        out = h.finalize();
    }
    hex(&out)
}

impl User {
    pub fn has_password(&self) -> bool {
        !self.hash.is_empty()
    }

    /// Set a new password; an empty one means anyone can log in as this user.
    pub fn set_password(&mut self, password: &str) {
        if password.is_empty() {
            self.salt.clear();
            self.hash.clear();
            return;
        }
        let mut salt = [0u8; 16];
        getrandom::getrandom(&mut salt).expect("random numbers");
        self.salt = hex(&salt);
        self.hash = hash_password(&self.salt, password);
    }

    pub fn check_password(&self, password: &str) -> bool {
        if self.hash.is_empty() {
            return true;
        }
        // Constant-time compare.
        let a = hash_password(&self.salt, password);
        a.len() == self.hash.len() && a.bytes().zip(self.hash.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub port: u16,
    /// "0.0.0.0" = all network adapters, "127.0.0.1" = this PC only.
    pub listen_ip: String,
    pub passive_min: u16,
    pub passive_max: u16,
    /// Public IP to announce in passive mode (for servers behind a router). Empty = automatic.
    pub external_ip: String,
    pub tls: TlsMode,
    pub max_connections: usize,
    pub welcome: String,
    pub start_on_launch: bool,
    pub check_updates: bool,
    pub users: Vec<User>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            port: 21,
            listen_ip: "0.0.0.0".into(),
            passive_min: 50000,
            passive_max: 50100,
            external_ip: String::new(),
            tls: TlsMode::Allow,
            max_connections: 50,
            welcome: "Welcome to PuirkleFTP Server".into(),
            start_on_launch: false,
            check_updates: true,
            users: Vec::new(),
        }
    }
}

pub fn config_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("PUIRKLE_SERVER_DIR") {
        return PathBuf::from(d);
    }
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("PuirkleFTP")
}

fn config_file() -> PathBuf {
    config_dir().join("server.json")
}

impl ServerConfig {
    pub fn load() -> Self {
        fs::read_to_string(config_file())
            .ok()
            .and_then(|s| serde_json::from_str(s.trim_start_matches('\u{feff}')).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> Result<(), String> {
        fs::create_dir_all(config_dir()).map_err(|e| e.to_string())?;
        let json = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        fs::write(config_file(), json).map_err(|e| e.to_string())
    }

    pub fn find_user(&self, name: &str) -> Option<&User> {
        self.users.iter().find(|u| u.name.eq_ignore_ascii_case(name))
    }
}

// ---------------------------------------------------------------------------
// TLS certificate (self-signed, made on first use)
// ---------------------------------------------------------------------------

fn cert_paths() -> (PathBuf, PathBuf) {
    (config_dir().join("server-cert.pem"), config_dir().join("server-key.pem"))
}

/// Create a new self-signed certificate, replacing any existing one.
pub fn regenerate_certificate() -> Result<(), String> {
    let names = vec!["localhost".to_string(), "PuirkleFTP Server".to_string()];
    let ck = rcgen::generate_simple_self_signed(names).map_err(|e| e.to_string())?;
    fs::create_dir_all(config_dir()).map_err(|e| e.to_string())?;
    let (c, k) = cert_paths();
    fs::write(&c, ck.cert.pem()).map_err(|e| e.to_string())?;
    fs::write(&k, ck.key_pair.serialize_pem()).map_err(|e| e.to_string())?;
    Ok(())
}

fn load_pem() -> Result<(Vec<rustls::pki_types::CertificateDer<'static>>, rustls::pki_types::PrivateKeyDer<'static>), String> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let (c, k) = cert_paths();
    if !c.exists() || !k.exists() {
        regenerate_certificate()?;
    }
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&c)
        .map_err(|e| format!("Cannot read certificate: {e}"))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("Bad certificate: {e}"))?;
    let key = PrivateKeyDer::from_pem_file(&k).map_err(|e| format!("Cannot read private key: {e}"))?;
    Ok((certs, key))
}

/// SHA-256 fingerprint of the certificate, as shown to users who want to verify it.
pub fn certificate_fingerprint() -> Option<String> {
    let (certs, _) = load_pem().ok()?;
    let d = Sha256::digest(certs.first()?.as_ref());
    Some(d.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":"))
}

pub fn tls_config() -> Result<Arc<rustls::ServerConfig>, String> {
    let (certs, key) = load_pem()?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("Bad certificate: {e}"))?;
    // No TLS 1.3 session tickets: an uploading client never reads them, and closing a
    // socket with unread data makes Windows reset the connection, losing the upload's end.
    cfg.send_tls13_tickets = 0;
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords() {
        let mut u = User::default();
        assert!(u.check_password("anything"));
        u.set_password("s3cret");
        assert!(u.check_password("s3cret"));
        assert!(!u.check_password("S3cret"));
        assert!(!u.check_password(""));
    }
}

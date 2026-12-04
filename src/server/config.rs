//! Server settings, user accounts and groups, stored in
//! %ProgramData%\PuirkleFTP\server.json (passwords are salted SHA-256 hashes).
//! The folder is shared by the window and the Windows service.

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

/// How Let's Encrypt's check (http://domain/.well-known/acme-challenge/…) reaches this PC.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AcmeCheck {
    /// This program answers on `acme_http_port` (80, or another port that nginx or the
    /// router passes the check on to).
    #[default]
    Port,
    /// Another web server (nginx, IIS…) serves the check from the folder `acme_webroot`.
    Folder,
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

/// A folder on this PC that a user sees at `virtual_path` (e.g. "/" or "/shared").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Mount {
    pub virtual_path: String,
    pub real_path: String,
    /// Download files and list folders.
    pub can_read: bool,
    /// Upload files, create folders, rename.
    pub can_write: bool,
    /// Delete and overwrite files and folders.
    pub can_delete: bool,
}

impl Default for Mount {
    fn default() -> Self {
        Self {
            virtual_path: "/".into(),
            real_path: String::new(),
            can_read: true,
            can_write: true,
            can_delete: false,
        }
    }
}

/// Clean up a virtual path such as "shared/" into "/shared".
/// Returns None for names that could escape a folder ("..", "\", ":", NUL).
pub fn normalize_vpath(p: &str) -> Option<String> {
    let mut parts = Vec::new();
    for part in p.trim().split('/').filter(|s| !s.is_empty()) {
        if part.chars().all(|c| c == '.') || part.contains(['\\', ':', '\0']) {
            return None;
        }
        parts.push(part);
    }
    Some(format!("/{}", parts.join("/")))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct User {
    pub name: String,
    pub enabled: bool,
    /// Hex salt and hash. An empty hash means "no password needed".
    pub salt: String,
    pub hash: String,
    /// Folders this user can see.
    pub mounts: Vec<Mount>,
    /// Name of the user's group; empty means none.
    pub group: String,
    /// Download / upload limits in KB/s; 0 means "use the group's limit".
    pub max_down_kbps: u64,
    pub max_up_kbps: u64,
    /// Most this user may store in the folders they can upload to, in MB; 0 = use the group's (or none).
    pub quota_mb: u64,
    /// Two-factor login: base32 TOTP secret (empty = off).
    pub totp_secret: String,
    /// Old (single folder) format, only read to migrate it into `mounts`.
    #[serde(skip_serializing)]
    pub home: String,
    #[serde(skip_serializing)]
    pub can_read: bool,
    #[serde(skip_serializing)]
    pub can_write: bool,
    #[serde(skip_serializing)]
    pub can_delete: bool,
}

impl Default for User {
    fn default() -> Self {
        Self {
            name: String::new(),
            enabled: true,
            salt: String::new(),
            hash: String::new(),
            mounts: Vec::new(),
            group: String::new(),
            max_down_kbps: 0,
            max_up_kbps: 0,
            quota_mb: 0,
            totp_secret: String::new(),
            home: String::new(),
            can_read: true,
            can_write: true,
            can_delete: false,
        }
    }
}

/// A set of folders and speed limits shared by several users.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Group {
    pub name: String,
    pub mounts: Vec<Mount>,
    /// Download / upload limits in KB/s; 0 means unlimited.
    pub max_down_kbps: u64,
    pub max_up_kbps: u64,
    /// Disk quota for each member, in MB; 0 = none.
    pub quota_mb: u64,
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

    /// Turn the old single "home" folder into a "/" mount.
    pub fn migrate(&mut self) {
        if self.mounts.is_empty() && !self.home.trim().is_empty() {
            self.mounts.push(Mount {
                virtual_path: "/".into(),
                real_path: self.home.clone(),
                can_read: self.can_read,
                can_write: self.can_write,
                can_delete: self.can_delete,
            });
        }
        self.home.clear();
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
    pub groups: Vec<Group>,
    /// Addresses or ranges (e.g. "10.0.0.0/8") that may never connect.
    pub deny_ips: Vec<String>,
    /// If not empty, only these addresses or ranges may connect.
    pub allow_ips: Vec<String>,
    /// Ban an address after this many failed logins (0 = never).
    pub ban_after_failed: u32,
    /// ...within this many minutes...
    pub ban_window_minutes: u64,
    /// ...for this many minutes.
    pub ban_minutes: u64,
    /// Server-wide download / upload limits in KB/s, shared by everyone (0 = unlimited).
    pub max_down_kbps: u64,
    pub max_up_kbps: u64,
    /// Password needed to open the server window (salted hash; empty = no password).
    pub window_salt: String,
    pub window_hash: String,
    /// Let's Encrypt: the server's domain name (empty = use the self-signed certificate).
    pub acme_domain: String,
    /// Contact address for Let's Encrypt (expiry warnings). Optional.
    pub acme_email: String,
    /// The administrator agreed to the Let's Encrypt Subscriber Agreement.
    pub acme_agreed: bool,
    /// ACME directory URL; empty = Let's Encrypt. (For testing against other ACME servers.)
    pub acme_directory: String,
    /// How the check reaches this PC, the port this program answers it on, and the web
    /// server folder for AcmeCheck::Folder.
    pub acme_check: AcmeCheck,
    pub acme_http_port: u16,
    pub acme_webroot: String,
    /// Window look and language.
    pub light_theme: bool,
    pub language: crate::i18n::Lang,
    /// Upload rules: file names that may not be uploaded, e.g. "*.exe; *.bat".
    pub upload_block: String,
    /// If not empty, only these names may be uploaded, e.g. "*.jpg; *.png; *.pdf".
    pub upload_only: String,
    /// Largest file that may be uploaded, in MB (0 = any size).
    pub max_upload_mb: u64,
    /// Keep a list of uploads, downloads and deletes in history.jsonl.
    pub keep_history: bool,
    pub alerts: Alerts,
    /// SFTP (file transfer over SSH) next to FTP.
    pub sftp_enabled: bool,
    pub sftp_port: u16,
    /// The web page: administration, users' files, and share links.
    pub web_enabled: bool,
    pub web_port: u16,
    /// Serve the web page over HTTPS with the server's certificate.
    pub web_https: bool,
    /// FTP users may sign in to the web page to see their files and make share links.
    pub web_users: bool,
    /// Web administrator password (salted hash; empty = no admin sign-in) and its 2FA secret.
    pub web_admin_salt: String,
    pub web_admin_hash: String,
    pub web_admin_totp: String,
    /// The address people use to reach the web page from outside, for share links,
    /// e.g. "https://ftp.example.com:8080". Empty = worked out automatically.
    pub public_url: String,
    /// Domain names people may use to connect, e.g. "ftp.example.com; *.files.example.com".
    /// Empty = any. The Let's Encrypt domain is always allowed.
    pub allowed_hosts: String,
    /// With a list: also refuse connections that give no name (an IP address, plain FTP
    /// without HOST, SFTP), which cannot be checked.
    pub refuse_unnamed: bool,
}

/// Where to send notifications, and for what.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Alerts {
    /// Discord channel webhook URL.
    pub discord_webhook: String,
    /// Telegram bot token and chat id.
    pub telegram_token: String,
    pub telegram_chat: String,
    /// Any URL that accepts a JSON POST {"text": "..."} (Slack, Teams, Google Chat, ntfy…).
    pub webhook: String,
    pub on_ban: bool,
    pub on_login: bool,
    pub on_upload: bool,
    pub on_refused: bool,
    pub on_problem: bool,
}

impl Default for Alerts {
    fn default() -> Self {
        Self {
            discord_webhook: String::new(),
            telegram_token: String::new(),
            telegram_chat: String::new(),
            webhook: String::new(),
            on_ban: true,
            on_login: false,
            on_upload: false,
            on_refused: true,
            on_problem: true,
        }
    }
}

impl Alerts {
    pub fn any_target(&self) -> bool {
        !self.discord_webhook.trim().is_empty()
            || (!self.telegram_token.trim().is_empty() && !self.telegram_chat.trim().is_empty())
            || !self.webhook.trim().is_empty()
    }
}

/// Case-insensitive match with `*` and `?`.
pub fn glob_match(pattern: &str, name: &str) -> bool {
    fn go(p: &[char], n: &[char]) -> bool {
        match (p.first(), n.first()) {
            (None, None) => true,
            (Some('*'), _) => go(&p[1..], n) || (!n.is_empty() && go(p, &n[1..])),
            (Some('?'), Some(_)) => go(&p[1..], &n[1..]),
            (Some(a), Some(b)) => a == b && go(&p[1..], &n[1..]),
            _ => false,
        }
    }
    let p: Vec<char> = pattern.trim().to_lowercase().chars().collect();
    let n: Vec<char> = name.to_lowercase().chars().collect();
    go(&p, &n)
}

/// Split "*.exe; *.bat, *.cmd" into patterns.
/// A host name as a client sent it, without port, trailing dot or capitals.
pub fn clean_host(h: &str) -> String {
    let h = h.trim();
    let h = if let Some(rest) = h.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else if h.matches(':').count() == 1 {
        h.split(':').next().unwrap_or("")
    } else {
        h
    };
    h.trim_end_matches('.').to_ascii_lowercase()
}

pub fn patterns(list: &str) -> Vec<String> {
    list.split([';', ',', ' ', '\n']).map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect()
}

impl ServerConfig {
    /// Why a file with this name may not be uploaded, if it may not.
    pub fn upload_refused(&self, name: &str) -> Option<String> {
        if let Some(p) = patterns(&self.upload_block).into_iter().find(|p| glob_match(p, name)) {
            return Some(format!("Files like {p} may not be uploaded to this server."));
        }
        let only = patterns(&self.upload_only);
        if !only.is_empty() && !only.iter().any(|p| glob_match(p, name)) {
            return Some(format!("Only these files may be uploaded: {}", only.join(" ")));
        }
        None
    }

    /// A user's disk quota in bytes (0 = none). The user's own wins over the group's.
    pub fn user_quota(&self, user: &User) -> u64 {
        let mb = if user.quota_mb > 0 { user.quota_mb } else { self.find_group(&user.group).map_or(0, |g| g.quota_mb) };
        mb * 1024 * 1024
    }

    pub fn has_window_password(&self) -> bool {
        !self.window_hash.is_empty()
    }

    /// Set the window password; an empty one removes it.
    pub fn set_window_password(&mut self, password: &str) {
        let mut tmp = User::default();
        tmp.set_password(password);
        self.window_salt = tmp.salt;
        self.window_hash = tmp.hash;
    }

    /// The allowed domain names (lower case), including the Let's Encrypt domain.
    /// (Tested in tests::allowed_domain_names.)
    /// Empty = no limit.
    pub fn host_list(&self) -> Vec<String> {
        let mut list: Vec<String> = patterns(&self.allowed_hosts)
            .into_iter()
            .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        if !list.is_empty() {
            let le = self.acme_domain.trim().trim_end_matches('.').to_ascii_lowercase();
            if !le.is_empty() && !list.contains(&le) {
                list.insert(0, le);
            }
        }
        list
    }

    /// May a client that connected using `name` (SNI, HTTP Host or FTP HOST) come in?
    /// `None`, or an IP address, means the client gave no name.
    pub fn host_allowed(&self, name: Option<&str>) -> bool {
        let list = self.host_list();
        if list.is_empty() {
            return true;
        }
        let name = name.map(clean_host).filter(|n| !n.is_empty() && n.parse::<std::net::IpAddr>().is_err());
        match name {
            None => !self.refuse_unnamed,
            Some(n) => list.iter().any(|p| {
                if let Some(rest) = p.strip_prefix("*.") {
                    n.len() > rest.len() + 1 && n.ends_with(rest) && n.as_bytes()[n.len() - rest.len() - 1] == b'.'
                } else {
                    *p == n
                }
            }),
        }
    }

    pub fn has_web_admin(&self) -> bool {
        !self.web_admin_hash.is_empty()
    }

    pub fn set_web_admin_password(&mut self, password: &str) {
        let mut tmp = User::default();
        tmp.set_password(password);
        self.web_admin_salt = tmp.salt;
        self.web_admin_hash = tmp.hash;
    }

    pub fn check_web_admin_password(&self, password: &str) -> bool {
        self.has_web_admin() && User { salt: self.web_admin_salt.clone(), hash: self.web_admin_hash.clone(), ..Default::default() }.check_password(password)
    }

    pub fn check_window_password(&self, password: &str) -> bool {
        let tmp = User { salt: self.window_salt.clone(), hash: self.window_hash.clone(), ..Default::default() };
        tmp.check_password(password)
    }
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
            groups: Vec::new(),
            deny_ips: Vec::new(),
            allow_ips: Vec::new(),
            ban_after_failed: 5,
            ban_window_minutes: 10,
            ban_minutes: 60,
            max_down_kbps: 0,
            max_up_kbps: 0,
            window_salt: String::new(),
            window_hash: String::new(),
            acme_domain: String::new(),
            acme_email: String::new(),
            acme_agreed: false,
            acme_directory: String::new(),
            acme_check: AcmeCheck::Port,
            acme_http_port: 80,
            acme_webroot: String::new(),
            light_theme: false,
            language: crate::i18n::Lang::default(),
            upload_block: String::new(),
            upload_only: String::new(),
            max_upload_mb: 0,
            keep_history: true,
            alerts: Alerts::default(),
            sftp_enabled: false,
            sftp_port: 2222,
            web_enabled: false,
            web_port: 8080,
            web_https: true,
            web_users: true,
            web_admin_salt: String::new(),
            web_admin_hash: String::new(),
            web_admin_totp: String::new(),
            public_url: String::new(),
            allowed_hosts: String::new(),
            refuse_unnamed: false,
        }
    }
}

/// Tests that start a real server share one settings folder (the environment is process-wide).
#[cfg(test)]
pub fn test_dir() -> PathBuf {
    static DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        let d = std::env::temp_dir().join(format!("puirkle-test-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::env::set_var("PUIRKLE_SERVER_DIR", &d);
        d
    })
    .clone()
}

/// The settings folder: %ProgramData%\PuirkleFTP, or PUIRKLE_SERVER_DIR if set.
pub fn config_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("PUIRKLE_SERVER_DIR") {
        return PathBuf::from(d);
    }
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    let dir = base.join("PuirkleFTP");
    static MIGRATE: std::sync::Once = std::sync::Once::new();
    MIGRATE.call_once(|| migrate_old_dir(&dir));
    dir
}

/// Copy settings from the old per-user folder (%APPDATA%\PuirkleFTP) once.
fn migrate_old_dir(new_dir: &std::path::Path) {
    let Some(old_dir) = dirs::config_dir().map(|d| d.join("PuirkleFTP")) else { return };
    if old_dir == new_dir || !old_dir.join("server.json").is_file() || new_dir.join("server.json").exists() {
        return;
    }
    if fs::create_dir_all(new_dir).is_err() {
        return;
    }
    for f in ["server.json", "server-cert.pem", "server-key.pem"] {
        let (from, to) = (old_dir.join(f), new_dir.join(f));
        if from.is_file() && !to.exists() {
            let _ = fs::copy(&from, &to);
        }
    }
}

pub fn config_file() -> PathBuf {
    config_dir().join("server.json")
}

impl ServerConfig {
    /// Load the settings; missing or broken files give the defaults.
    pub fn load() -> Self {
        Self::try_load().unwrap_or_default()
    }

    /// Load the settings, reporting a broken file instead of using defaults.
    /// A missing file gives the defaults.
    pub fn try_load() -> Result<Self, String> {
        let text = match fs::read_to_string(config_file()) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e.to_string()),
        };
        let mut cfg: Self = serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(|e| e.to_string())?;
        cfg.migrate();
        Ok(cfg)
    }

    /// Upgrade older settings files in memory.
    pub fn migrate(&mut self) {
        for u in &mut self.users {
            u.migrate();
        }
    }

    pub fn save(&self) -> Result<(), String> {
        fs::create_dir_all(config_dir()).map_err(|e| e.to_string())?;
        let json = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        // Write a temporary file first so the service never reads half a file.
        let tmp = config_dir().join("server.json.tmp");
        fs::write(&tmp, json).map_err(|e| e.to_string())?;
        fs::rename(&tmp, config_file()).map_err(|e| e.to_string())
    }

    pub fn find_user(&self, name: &str) -> Option<&User> {
        self.users.iter().find(|u| u.name.eq_ignore_ascii_case(name))
    }

    pub fn find_group(&self, name: &str) -> Option<&Group> {
        if name.trim().is_empty() {
            return None;
        }
        self.groups.iter().find(|g| g.name.eq_ignore_ascii_case(name.trim()))
    }

    /// The user's own folders plus the group's; the user's win on the same path.
    pub fn effective_mounts(&self, user: &User) -> Vec<Mount> {
        let mut out: Vec<Mount> = Vec::new();
        let group = self.find_group(&user.group).map(|g| g.mounts.as_slice()).unwrap_or(&[]);
        for m in user.mounts.iter().chain(group) {
            let Some(vp) = normalize_vpath(&m.virtual_path) else { continue };
            if out.iter().any(|o| o.virtual_path.eq_ignore_ascii_case(&vp)) {
                continue;
            }
            out.push(Mount { virtual_path: vp, ..m.clone() });
        }
        out
    }

    /// Download / upload limits for a user in bytes per second (0 = unlimited).
    /// The user's own limit wins over the group's.
    pub fn user_limits(&self, user: &User) -> (u64, u64) {
        let g = self.find_group(&user.group);
        let pick = |own: u64, grp: Option<u64>| if own > 0 { own } else { grp.unwrap_or(0) };
        (
            pick(user.max_down_kbps, g.map(|g| g.max_down_kbps)) * 1024,
            pick(user.max_up_kbps, g.map(|g| g.max_up_kbps)) * 1024,
        )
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

type Pem = (Vec<rustls::pki_types::CertificateDer<'static>>, rustls::pki_types::PrivateKeyDer<'static>);

fn load_pem_files(c: &std::path::Path, k: &std::path::Path) -> Result<Pem, String> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(c)
        .map_err(|e| format!("Cannot read certificate: {e}"))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("Bad certificate: {e}"))?;
    let key = PrivateKeyDer::from_pem_file(k).map_err(|e| format!("Cannot read private key: {e}"))?;
    Ok((certs, key))
}

/// The certificate in use: Let's Encrypt's when a domain is set and its certificate covers it,
/// otherwise the self-signed one (made on first use).
fn load_pem(cfg: &ServerConfig) -> Result<Pem, String> {
    if super::acme::usable(cfg) {
        let (c, k) = super::acme::cert_paths();
        if let Ok(p) = load_pem_files(&c, &k) {
            return Ok(p);
        }
    }
    let (c, k) = cert_paths();
    if !c.exists() || !k.exists() {
        regenerate_certificate()?;
    }
    load_pem_files(&c, &k)
}

/// SHA-256 fingerprint of the certificate, as shown to users who want to verify it.
pub fn certificate_fingerprint(cfg: &ServerConfig) -> Option<String> {
    let (certs, _) = load_pem(cfg).ok()?;
    let d = Sha256::digest(certs.first()?.as_ref());
    Some(d.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":"))
}

/// Hands out the current certificate, which can be swapped while the server runs
/// (a renewed Let's Encrypt certificate is used without restarting).
#[derive(Debug)]
struct CertSlot(std::sync::RwLock<Arc<rustls::sign::CertifiedKey>>);

impl rustls::server::ResolvesServerCert for CertSlot {
    fn resolve(&self, _hello: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.0.read().ok().map(|k| k.clone())
    }
}

static CERT_SLOT: std::sync::OnceLock<Arc<CertSlot>> = std::sync::OnceLock::new();

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn certified_key(cfg: &ServerConfig) -> Result<Arc<rustls::sign::CertifiedKey>, String> {
    let (certs, key) = load_pem(cfg)?;
    let signer = provider().key_provider.load_private_key(key).map_err(|e| format!("Bad private key: {e}"))?;
    Ok(Arc::new(rustls::sign::CertifiedKey::new(certs, signer)))
}

/// Load the certificate again (after Let's Encrypt renewed it, or the domain changed).
pub fn reload_certificate(cfg: &ServerConfig) -> Result<(), String> {
    let key = certified_key(cfg)?;
    if let Some(slot) = CERT_SLOT.get() {
        if let Ok(mut k) = slot.0.write() {
            *k = key;
        }
    }
    Ok(())
}

pub fn tls_config(cfg: &ServerConfig) -> Result<Arc<rustls::ServerConfig>, String> {
    let key = certified_key(cfg)?;
    let slot = CERT_SLOT.get_or_init(|| Arc::new(CertSlot(std::sync::RwLock::new(key.clone())))).clone();
    if let Ok(mut k) = slot.0.write() {
        *k = key;
    }
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_cert_resolver(slot);
    // No TLS 1.3 session tickets: an uploading client never reads them, and closing a
    // socket with unread data makes Windows reset the connection, losing the upload's end.
    tls.send_tls13_tickets = 0;
    Ok(Arc::new(tls))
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

    #[test]
    fn window_password() {
        let mut cfg = ServerConfig::default();
        assert!(!cfg.has_window_password());
        cfg.set_window_password("open sesame");
        assert!(cfg.has_window_password());
        assert!(cfg.check_window_password("open sesame"));
        assert!(!cfg.check_window_password("open"));
        let back: ServerConfig = serde_json::from_str(&serde_json::to_string(&cfg).unwrap()).unwrap();
        assert!(back.check_window_password("open sesame"));
        cfg.set_window_password("");
        assert!(!cfg.has_window_password());
    }

    #[test]
    fn migrates_old_user() {
        let json = r#"{"port":2121,"users":[{"name":"bob","enabled":true,"salt":"","hash":"",
            "home":"C:\\Data","can_read":true,"can_write":false,"can_delete":false}]}"#;
        let mut cfg: ServerConfig = serde_json::from_str(json).unwrap();
        cfg.migrate();
        assert_eq!(cfg.port, 2121);
        assert_eq!(cfg.ban_after_failed, 5);
        let u = &cfg.users[0];
        assert_eq!(
            u.mounts,
            vec![Mount { virtual_path: "/".into(), real_path: r"C:\Data".into(), can_read: true, can_write: false, can_delete: false }]
        );
        // The old fields are not written back.
        let out = serde_json::to_string(&cfg).unwrap();
        assert!(!out.contains("\"home\""));
        // Migrating twice changes nothing.
        let mut again: ServerConfig = serde_json::from_str(&out).unwrap();
        again.migrate();
        assert_eq!(again.users[0].mounts.len(), 1);
    }

    #[test]
    fn group_mounts_and_limits() {
        let mut cfg = ServerConfig::default();
        cfg.groups.push(Group {
            name: "Staff".into(),
            mounts: vec![
                Mount { virtual_path: "/shared".into(), real_path: "G1".into(), ..Mount::default() },
                Mount { virtual_path: "/".into(), real_path: "G0".into(), ..Mount::default() },
            ],
            max_down_kbps: 100,
            max_up_kbps: 50,
            quota_mb: 0,
        });
        let u = User {
            name: "a".into(),
            group: "staff".into(),
            mounts: vec![Mount { virtual_path: "shared/".into(), real_path: "U1".into(), ..Mount::default() }],
            max_down_kbps: 10,
            ..User::default()
        };
        let m = cfg.effective_mounts(&u);
        assert_eq!(m.len(), 2);
        assert_eq!((m[0].virtual_path.as_str(), m[0].real_path.as_str()), ("/shared", "U1"));
        assert_eq!((m[1].virtual_path.as_str(), m[1].real_path.as_str()), ("/", "G0"));
        assert_eq!(cfg.user_limits(&u), (10 * 1024, 50 * 1024));
    }

    #[test]
    fn allowed_domain_names() {
        let mut c = ServerConfig::default();
        assert!(c.host_allowed(Some("anything.com")) && c.host_allowed(None), "no list = anyone");
        c.allowed_hosts = "ftp.resincore.tech; *.files.resincore.tech".into();
        c.acme_domain = "le.resincore.tech".into();
        assert!(c.host_allowed(Some("ftp.resincore.tech")));
        assert!(c.host_allowed(Some("FTP.ResinCore.tech.:8080")));
        assert!(c.host_allowed(Some("le.resincore.tech")), "Let's Encrypt domain is allowed");
        assert!(c.host_allowed(Some("a.files.resincore.tech")));
        assert!(!c.host_allowed(Some("files.resincore.tech")), "wildcard needs a sub-name");
        assert!(!c.host_allowed(Some("resincore.tech")));
        assert!(!c.host_allowed(Some("evilftp.resincore.tech")));
        assert!(!c.host_allowed(Some("xfiles.resincore.tech")));
        assert!(c.host_allowed(None) && c.host_allowed(Some("203.0.113.5:21")) && c.host_allowed(Some("[::1]:8080")));
        c.refuse_unnamed = true;
        assert!(!c.host_allowed(None) && !c.host_allowed(Some("203.0.113.5")) && !c.host_allowed(Some("")));
        assert!(c.host_allowed(Some("ftp.resincore.tech")));
        assert_eq!(c.host_list()[0], "le.resincore.tech");
    }

    #[test]
    fn upload_rules_and_quota() {
        assert!(glob_match("*.exe", "Setup.EXE"));
        assert!(glob_match("report-??.pdf", "report-07.pdf"));
        assert!(!glob_match("*.exe", "notes.exe.txt"));
        let mut cfg = ServerConfig { upload_block: "*.exe; *.bat".into(), ..Default::default() };
        assert!(cfg.upload_refused("virus.exe").is_some());
        assert!(cfg.upload_refused("photo.jpg").is_none());
        cfg.upload_only = "*.jpg, *.png".into();
        assert!(cfg.upload_refused("photo.JPG").is_none());
        assert!(cfg.upload_refused("doc.pdf").is_some());

        cfg.groups.push(Group { name: "staff".into(), quota_mb: 100, ..Default::default() });
        let mut u = User { group: "staff".into(), ..Default::default() };
        assert_eq!(cfg.user_quota(&u), 100 << 20);
        u.quota_mb = 5;
        assert_eq!(cfg.user_quota(&u), 5 << 20);
        u.group.clear();
        u.quota_mb = 0;
        assert_eq!(cfg.user_quota(&u), 0);
    }
}
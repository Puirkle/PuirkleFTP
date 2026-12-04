//! Free, trusted certificates from Let's Encrypt (ACME protocol, HTTP-01 check).
//!
//! Let's Encrypt checks that the domain belongs to this PC by fetching
//! `http://<domain>/.well-known/acme-challenge/<token>`, so while a certificate is being
//! fetched, this program answers on port 80 (or on another port that nginx or the router passes
//! the check on to), or writes the answer into another web server's folder. The certificate is renewed automatically by
//! the running server when a third of its lifetime is left.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt, NewAccount, NewOrder,
    OrderStatus, RetryPolicy,
};
use serde::{Deserialize, Serialize};

use super::config::{config_dir, AcmeCheck, ServerConfig};
use super::ftpd::LogKind;

pub const SUBSCRIBER_AGREEMENT: &str = "https://letsencrypt.org/repository/";

pub fn cert_paths() -> (PathBuf, PathBuf) {
    (config_dir().join("letsencrypt-cert.pem"), config_dir().join("letsencrypt-key.pem"))
}

fn account_path() -> PathBuf {
    config_dir().join("letsencrypt-account.json")
}

/// The domain as Let's Encrypt wants it (lower case, no scheme, port or path).
pub fn clean_domain(d: &str) -> String {
    let d = d.trim().to_lowercase();
    let d = d.split("://").last().unwrap_or("");
    let d = d.split(['/', ':']).next().unwrap_or("");
    d.trim_end_matches('.').to_string()
}

/// Why a domain can't be used, if it can't.
pub fn domain_problem(d: &str) -> Option<&'static str> {
    let d = clean_domain(d);
    if d.is_empty() {
        return Some("Enter the domain name, for example ftp.example.com.");
    }
    if d.parse::<IpAddr>().is_ok() {
        return Some("Let's Encrypt needs a domain name, not an IP address.");
    }
    if !d.contains('.') || d.ends_with(".local") || d.ends_with(".lan") || d == "localhost" {
        return Some("Use a public domain name (for example ftp.example.com) that points to this server.");
    }
    if !d.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '*') {
        return Some("The domain name has characters that are not allowed.");
    }
    if d.starts_with("*.") {
        return Some("Wildcard names need a DNS check, which PuirkleFTP Server can't do. Use one name.");
    }
    None
}

// ---------------------------------------------------------------------------
// The current certificate
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct CertInfo {
    pub names: Vec<String>,
    pub issuer: String,
    pub not_before: SystemTime,
    pub not_after: SystemTime,
}

impl CertInfo {
    pub fn covers(&self, domain: &str) -> bool {
        let d = clean_domain(domain);
        self.names.iter().any(|n| n.eq_ignore_ascii_case(&d))
    }

    pub fn days_left(&self) -> i64 {
        match self.not_after.duration_since(SystemTime::now()) {
            Ok(d) => (d.as_secs() / 86_400) as i64,
            Err(e) => -((e.duration().as_secs() / 86_400) as i64) - 1,
        }
    }

    /// Renew when a third of the lifetime is left (30 days for today's 90-day certificates;
    /// shorter certificates are renewed proportionally sooner).
    pub fn due_for_renewal(&self) -> bool {
        let life = self.not_after.duration_since(self.not_before).unwrap_or(Duration::from_secs(90 * 86_400));
        match self.not_after.duration_since(SystemTime::now()) {
            Ok(left) => left < life / 3,
            Err(_) => true,
        }
    }
}

fn parse_cert(pem: &[u8]) -> Option<CertInfo> {
    use x509_parser::extensions::GeneralName;
    let (_, pem) = x509_parser::pem::parse_x509_pem(pem).ok()?;
    let cert = pem.parse_x509().ok()?;
    let mut names: Vec<String> = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for n in &san.value.general_names {
            if let GeneralName::DNSName(s) = n {
                names.push(s.to_lowercase());
            }
        }
    }
    let time = |t: i64| UNIX_EPOCH + Duration::from_secs(t.max(0) as u64);
    let issuer = cert
        .issuer()
        .iter_organization()
        .chain(cert.issuer().iter_common_name())
        .filter_map(|a| a.as_str().ok())
        .collect::<Vec<_>>()
        .join(", ");
    Some(CertInfo {
        names,
        issuer,
        not_before: time(cert.validity().not_before.timestamp()),
        not_after: time(cert.validity().not_after.timestamp()),
    })
}

/// The Let's Encrypt certificate on disk, if any.
pub fn cert_info() -> Option<CertInfo> {
    parse_cert(&std::fs::read(cert_paths().0).ok()?)
}

/// True when a domain is set and the certificate on disk covers it and has not expired.
pub fn usable(cfg: &ServerConfig) -> bool {
    if clean_domain(&cfg.acme_domain).is_empty() {
        return false;
    }
    cert_info().is_some_and(|i| i.covers(&cfg.acme_domain) && i.days_left() >= 0)
}

/// True when the server should fetch a (new) certificate now.
pub fn needs_certificate(cfg: &ServerConfig) -> bool {
    if !cfg.acme_agreed || domain_problem(&cfg.acme_domain).is_some() || cfg.tls == super::config::TlsMode::Off {
        return false;
    }
    match cert_info() {
        Some(i) => !i.covers(&cfg.acme_domain) || i.due_for_renewal(),
        None => true,
    }
}

// ---------------------------------------------------------------------------
// Getting a certificate
// ---------------------------------------------------------------------------

static BUSY: AtomicBool = AtomicBool::new(false);

pub fn busy() -> bool {
    BUSY.load(Ordering::SeqCst)
}

#[derive(Serialize, Deserialize)]
struct SavedAccount {
    directory: String,
    credentials: AccountCredentials,
}

fn directory(cfg: &ServerConfig) -> String {
    match cfg.acme_directory.trim() {
        "" => LetsEncrypt::Production.url().to_string(),
        "staging" => LetsEncrypt::Staging.url().to_string(),
        d => d.to_string(),
    }
}

/// The nginx lines that pass the check on to this program on `port`.
pub fn nginx_proxy_snippet(port: u16) -> String {
    format!("location ^~ /.well-known/acme-challenge/ {{\n    proxy_pass http://127.0.0.1:{port};\n}}")
}

/// The folder the check is written into (AcmeCheck::Folder): the one chosen in Settings, or
/// else this program's own folder, which the nginx include file points at, so pasting the
/// include line is all nginx needs.
pub fn webroot(cfg: &ServerConfig) -> PathBuf {
    match cfg.acme_webroot.trim() {
        "" => config_dir().join("letsencrypt-www"),
        f => PathBuf::from(f),
    }
}

/// The nginx lines that serve the check from `folder`.
pub fn nginx_folder_snippet(folder: &str) -> String {
    let f = folder.trim().replace('\\', "/");
    format!("location ^~ /.well-known/acme-challenge/ {{\n    root \"{f}\";\n    default_type text/plain;\n}}")
}

/// Whether nginx (or another web server) is part of the check with these settings.
pub fn uses_nginx(cfg: &ServerConfig) -> bool {
    cfg.acme_check == AcmeCheck::Folder || cfg.acme_http_port != 80
}

/// The files nginx includes; this program keeps them up to date with the settings.
/// `site` = false: only a `location`, for inside an existing `server { }` block for the domain.
/// `site` = true: a whole `server { }` block for the domain, for inside `http { }`.
pub fn nginx_include_path(site: bool) -> PathBuf {
    config_dir().join(if site { "nginx-letsencrypt-site.conf" } else { "nginx-letsencrypt.conf" })
}

/// The one line to paste into nginx.conf.
pub fn nginx_include_line(site: bool) -> String {
    format!("include \"{}\";", nginx_include_path(site).display().to_string().replace('\\', "/"))
}

fn nginx_location(cfg: &ServerConfig) -> String {
    match cfg.acme_check {
        AcmeCheck::Folder => nginx_folder_snippet(&webroot(cfg).display().to_string()),
        AcmeCheck::Port => nginx_proxy_snippet(if cfg.acme_http_port == 0 { 80 } else { cfg.acme_http_port }),
    }
}

/// What an include file holds for these settings.
pub fn nginx_conf(cfg: &ServerConfig, site: bool) -> String {
    let head = "# Written by PuirkleFTP Server for the Let's Encrypt check. Changes here are overwritten;\n\
                # change the settings in PuirkleFTP Server instead, then reload nginx.\n";
    if !site {
        return format!("# Include this INSIDE the server {{ }} block for the domain (port 80).\n{head}{}\n", nginx_location(cfg));
    }
    // The allowed domain names (which include the Let's Encrypt one), or just that one.
    let names = cfg.host_list();
    let domain = if names.is_empty() { clean_domain(&cfg.acme_domain) } else { names.join(" ") };
    if domain.is_empty() {
        return format!("# Include this inside http {{ }}.\n{head}# No domain is set in PuirkleFTP Server yet.\n");
    }
    let location: String = nginx_location(cfg).lines().map(|l| format!("    {l}\n")).collect();
    format!(
        "# Include this inside http {{ }}, NOT inside a server block.\n{head}\
         server {{\n    listen 80;\n    server_name {domain};\n\n{location}\n    location / {{\n        return 404;\n    }}\n}}\n"
    )
}

/// Write the include files when missing or out of date. Returns true when one changed
/// (nginx must then be reloaded).
pub fn write_nginx_include(cfg: &ServerConfig) -> Result<bool, String> {
    std::fs::create_dir_all(config_dir()).map_err(|e| e.to_string())?;
    let mut changed = false;
    for site in [false, true] {
        let path = nginx_include_path(site);
        let text = nginx_conf(cfg, site);
        if std::fs::read_to_string(&path).is_ok_and(|t| t == text) {
            continue;
        }
        write_atomic(&path, &text).map_err(|e| format!("Cannot write {}: {e}", path.display()))?;
        changed = true;
    }
    Ok(changed)
}

/// Which program is listening on a TCP port, e.g. "nginx.exe".
#[cfg(windows)]
pub fn who_uses_port(port: u16) -> Option<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = std::process::Command::new("netstat").args(["-ano", "-p", "TCP"]).creation_flags(CREATE_NO_WINDOW).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let pid = text.lines().find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        // Proto  Local  Foreign  State  PID; a listening socket has foreign address 0.0.0.0:0.
        (f.len() == 5 && f[0] == "TCP" && f[1].rsplit(':').next() == Some(&port.to_string()) && f[2].ends_with(":0"))
            .then(|| f[4].parse::<u32>().ok())
            .flatten()
    })?;
    if pid == 4 {
        return Some("Windows (IIS or another program using HTTP.sys)".into());
    }
    let out = std::process::Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let line = String::from_utf8_lossy(&out.stdout).lines().next()?.to_string();
    let name = line.split("\",\"").next()?.trim_matches('"').to_string();
    (!name.is_empty() && !name.starts_with("INFO")).then_some(name)
}

#[cfg(not(windows))]
pub fn who_uses_port(_port: u16) -> Option<String> {
    None
}

/// Answers Let's Encrypt's check while a certificate is being fetched: on a port, or by
/// writing files into another web server's folder.
struct ChallengeServer {
    tokens: Arc<Mutex<HashMap<String, String>>>,
    stop: Arc<AtomicBool>,
    /// AcmeCheck::Folder: the challenge folder and the files written there.
    folder: Option<PathBuf>,
    written: Mutex<Vec<PathBuf>>,
}

impl ChallengeServer {
    fn start(cfg: &ServerConfig) -> Result<Self, String> {
        if cfg.acme_check == AcmeCheck::Folder {
            let root = webroot(cfg);
            if !cfg.acme_webroot.trim().is_empty() && !root.is_dir() {
                return Err(format!("The web server folder {} does not exist.", root.display()));
            }
            let dir = root.join(".well-known").join("acme-challenge");
            std::fs::create_dir_all(&dir).map_err(|e| format!("Cannot write to {}: {e}", dir.display()))?;
            return Ok(Self {
                tokens: Arc::default(),
                stop: Arc::new(AtomicBool::new(true)),
                folder: Some(dir),
                written: Mutex::new(Vec::new()),
            });
        }
        // PUIRKLE_ACME_HTTP_PORT is only for tests against a local ACME server.
        let port: u16 = std::env::var("PUIRKLE_ACME_HTTP_PORT")
            .ok()
            .and_then(|p| p.parse().ok())
            .unwrap_or(if cfg.acme_http_port == 0 { 80 } else { cfg.acme_http_port });
        let v4 = TcpListener::bind(("0.0.0.0", port)).map_err(|e| match e.kind() {
            std::io::ErrorKind::AddrInUse => {
                let who = who_uses_port(port).unwrap_or_else(|| "another program".into());
                format!(
                    "Port {port} is used by {who}. Either stop it while the certificate is fetched, or under \
                     Settings → Let's Encrypt choose how it reaches this PC: let {who} pass the check on to this \
                     program on another port, or let it serve the check from its folder."
                )
            }
            _ => format!("Cannot listen on port {port} for the Let's Encrypt check: {e}"),
        })?;
        let mut listeners = vec![v4];
        if let Ok(v6) = TcpListener::bind(("::", port)) {
            listeners.push(v6);
        }
        let tokens: Arc<Mutex<HashMap<String, String>>> = Arc::default();
        let stop = Arc::new(AtomicBool::new(false));
        for l in listeners {
            l.set_nonblocking(true).map_err(|e| e.to_string())?;
            let (tokens, stop) = (tokens.clone(), stop.clone());
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    match l.accept() {
                        Ok((s, _)) => {
                            let tokens = tokens.clone();
                            std::thread::spawn(move || answer(s, &tokens));
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(50)),
                    }
                }
            });
        }
        Ok(Self { tokens, stop, folder: None, written: Mutex::new(Vec::new()) })
    }

    fn add(&self, token: &str, key_auth: &str) -> Result<(), String> {
        if let Some(dir) = &self.folder {
            if token.is_empty() || !token.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                return Err("Let's Encrypt sent an unexpected check name.".into());
            }
            let f = dir.join(token);
            std::fs::write(&f, key_auth).map_err(|e| format!("Cannot write {}: {e}", f.display()))?;
            if let Ok(mut w) = self.written.lock() {
                w.push(f);
            }
        } else if let Ok(mut t) = self.tokens.lock() {
            t.insert(token.to_string(), key_auth.to_string());
        }
        Ok(())
    }
}

impl Drop for ChallengeServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Ok(w) = self.written.lock() {
            for f in w.iter() {
                let _ = std::fs::remove_file(f);
            }
        }
    }
}

fn answer(mut s: TcpStream, tokens: &Mutex<HashMap<String, String>>) {
    let _ = s.set_nonblocking(false);
    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 8192 {
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let req = String::from_utf8_lossy(&buf);
    let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("");
    let body = path
        .strip_prefix("/.well-known/acme-challenge/")
        .and_then(|t| tokens.lock().ok()?.get(t).cloned());
    let reply = match body {
        Some(b) => format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        ),
        None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
    };
    let _ = s.write_all(reply.as_bytes());
}

fn write_atomic(path: &std::path::Path, data: &str) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

fn friendly(e: instant_acme::Error) -> String {
    match e {
        instant_acme::Error::Api(p) => {
            let detail = p.detail.clone().unwrap_or_default();
            let kind = p.r#type.clone().unwrap_or_default();
            if kind.ends_with(":rateLimited") {
                format!("Let's Encrypt's limit was reached; try again later. ({detail})")
            } else if kind.ends_with(":invalidContact") {
                format!("Let's Encrypt did not accept the e-mail address. ({detail})")
            } else {
                format!("Let's Encrypt said: {detail}")
            }
        }
        other => format!("Could not talk to Let's Encrypt: {other}"),
    }
}

const HOW_TO_FIX: &str = "Check that the domain's DNS points to this server's public IP address, and that port 80 \
    reaches this PC (open it in the router or cloud firewall; Windows Firewall is already handled).";

/// Fetch a certificate for the configured domain. `progress` gets status lines.
/// Blocking; takes up to a couple of minutes.
pub fn obtain(cfg: &ServerConfig, progress: &dyn Fn(String)) -> Result<String, String> {
    if !cfg.acme_agreed {
        return Err("Tick that you agree to the Let's Encrypt Subscriber Agreement first.".into());
    }
    if let Some(p) = domain_problem(&cfg.acme_domain) {
        return Err(p.into());
    }
    if BUSY.swap(true, Ordering::SeqCst) {
        return Err("A certificate is already being fetched.".into());
    }
    struct Done;
    impl Drop for Done {
        fn drop(&mut self) {
            BUSY.store(false, Ordering::SeqCst);
        }
    }
    let _done = Done;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(obtain_async(cfg, progress))
}

async fn obtain_async(cfg: &ServerConfig, progress: &dyn Fn(String)) -> Result<String, String> {
    let domain = clean_domain(&cfg.acme_domain);
    let dir = directory(cfg);
    std::fs::create_dir_all(config_dir()).map_err(|e| e.to_string())?;
    let builder = || match std::env::var("PUIRKLE_ACME_ROOT") {
        // Only for tests against a local ACME server with its own root certificate.
        Ok(root) => Account::builder_with_root(root),
        Err(_) => Account::builder(),
    };

    progress(format!("Getting a Let's Encrypt certificate for {domain}…"));
    let saved: Option<SavedAccount> =
        std::fs::read(account_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).filter(|s: &SavedAccount| s.directory == dir);
    let account = match saved {
        Some(s) => builder().map_err(friendly)?.from_credentials(s.credentials).await.map_err(friendly)?,
        None => {
            let email = cfg.acme_email.trim();
            let contact = format!("mailto:{email}");
            let contacts: Vec<&str> = if email.is_empty() { vec![] } else { vec![contact.as_str()] };
            let (account, credentials) = builder()
                .map_err(friendly)?
                .create(
                    &NewAccount { contact: &contacts, terms_of_service_agreed: true, only_return_existing: false },
                    dir.clone(),
                    None,
                )
                .await
                .map_err(friendly)?;
            let json = serde_json::to_string_pretty(&SavedAccount { directory: dir.clone(), credentials })
                .map_err(|e| e.to_string())?;
            write_atomic(&account_path(), &json)?;
            account
        }
    };

    if uses_nginx(cfg) {
        if write_nginx_include(cfg)? {
            progress(format!(
                "{} was updated; reload nginx if the check fails.",
                config_dir().join("nginx-letsencrypt*.conf").display()
            ));
        }
    }
    let ids = [Identifier::Dns(domain.clone())];
    let mut order = account.new_order(&NewOrder::new(&ids)).await.map_err(friendly)?;
    let server = ChallengeServer::start(cfg)?;
    {
        let mut auths = order.authorizations();
        while let Some(a) = auths.next().await {
            let mut a = a.map_err(friendly)?;
            match a.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => continue,
                other => return Err(format!("Let's Encrypt refused the domain ({other:?}).")),
            }
            let mut ch = a.challenge(ChallengeType::Http01).ok_or("Let's Encrypt offered no HTTP check for this domain.")?;
            let key_auth = ch.key_authorization().as_str().to_string();
            server.add(&ch.token, &key_auth)?;
            ch.set_ready().await.map_err(friendly)?;
        }
    }
    progress(format!("Let's Encrypt is checking http://{domain}/ …"));
    let policy = RetryPolicy::new().initial_delay(Duration::from_secs(1)).backoff(1.5).timeout(Duration::from_secs(120));
    let status = order.poll_ready(&policy).await.map_err(friendly)?;
    if status != OrderStatus::Ready {
        // Find out why the check failed.
        let mut why = Vec::new();
        let mut auths = order.authorizations();
        while let Some(Ok(a)) = auths.next().await {
            for c in &a.challenges {
                if let Some(p) = &c.error {
                    why.push(p.detail.clone().unwrap_or_default());
                }
            }
        }
        let why = if why.is_empty() { format!("{status:?}") } else { why.join(" ") };
        return Err(format!("Let's Encrypt could not check {domain}: {why}\n{HOW_TO_FIX}"));
    }
    drop(server);

    progress("The domain was checked; getting the certificate…".into());
    let key_pem = order.finalize().await.map_err(friendly)?;
    let chain_pem = order.poll_certificate(&policy).await.map_err(friendly)?;
    let (c, k) = cert_paths();
    write_atomic(&k, &key_pem)?;
    write_atomic(&c, &chain_pem)?;
    let info = parse_cert(chain_pem.as_bytes()).ok_or("The new certificate could not be read.")?;
    Ok(format!(
        "Let's Encrypt certificate for {domain} saved; valid for {} days. It is renewed automatically.",
        info.days_left()
    ))
}

/// Runs inside a running server: fetches the certificate when one is needed and renews it
/// in time. `cfg` gives the current settings, `log` reports, `installed` is called with the
/// new certificate in place. Stops when `stop` is set.
pub fn spawn_renewer(
    cfg: impl Fn() -> ServerConfig + Send + 'static,
    log: impl Fn(LogKind, String) + Send + 'static,
    installed: impl Fn(&ServerConfig) + Send + 'static,
    stop: impl Fn() -> bool + Send + 'static,
) {
    let _ = std::thread::Builder::new().name("letsencrypt".into()).spawn(move || {
        let mut next_try = std::time::Instant::now() + Duration::from_secs(3);
        let mut failures = 0u32;
        let mut last_domain = (String::new(), AcmeCheck::Port, 0u16, String::new());
        while !stop() {
            std::thread::sleep(Duration::from_secs(1));
            let c = cfg();
            // A changed domain is tried right away.
            let key = (c.acme_domain.clone(), c.acme_check, c.acme_http_port, c.acme_webroot.clone());
            if key != last_domain {
                last_domain = key;
                next_try = next_try.min(std::time::Instant::now() + Duration::from_secs(2));
                failures = 0;
            }
            if std::time::Instant::now() < next_try || busy() || !needs_certificate(&c) {
                continue;
            }
            match obtain(&c, &|m| log(LogKind::Info, m)) {
                Ok(m) => {
                    log(LogKind::Ok, m);
                    installed(&c);
                    failures = 0;
                    next_try = std::time::Instant::now() + Duration::from_secs(3600);
                }
                Err(e) => {
                    failures += 1;
                    // 1 h, 2 h, 4 h … at most a day: Let's Encrypt limits failed attempts.
                    let wait = (3600u64 << (failures - 1).min(4)).min(86_400);
                    log(LogKind::Err, format!("{e}\nTrying again in {} hour(s).", wait / 3600));
                    next_try = std::time::Instant::now() + Duration::from_secs(wait);
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains() {
        assert_eq!(clean_domain(" FTP.Example.com. "), "ftp.example.com");
        assert_eq!(clean_domain("https://ftp.example.com:21/x"), "ftp.example.com");
        assert!(domain_problem("ftp.example.com").is_none());
        assert!(domain_problem("192.168.1.5").is_some());
        assert!(domain_problem("myserver").is_some());
        assert!(domain_problem("nas.local").is_some());
        assert!(domain_problem("*.example.com").is_some());
        assert!(domain_problem("").is_some());
    }

    #[test]
    fn reads_certificate_and_renewal_time() {
        let mut p = rcgen::CertificateParams::new(vec!["ftp.example.com".to_string()]).unwrap();
        let now = std::time::SystemTime::now();
        let day = Duration::from_secs(86_400);
        p.not_before = (now - 80 * day).into();
        p.not_after = (now + 10 * day).into();
        let key = rcgen::KeyPair::generate().unwrap();
        let pem = p.clone().self_signed(&key).unwrap().pem();
        let info = parse_cert(pem.as_bytes()).unwrap();
        assert!(info.covers("FTP.example.com"));
        assert!(!info.covers("other.example.com"));
        assert!((9..=10).contains(&info.days_left()));
        assert!(info.due_for_renewal()); // 10 of 90 days left
        p.not_before = now.into();
        p.not_after = (now + 90 * day).into();
        let fresh = parse_cert(p.self_signed(&key).unwrap().pem().as_bytes()).unwrap();
        assert!(!fresh.due_for_renewal());
    }

    #[test]
    fn answers_challenge() {
        let cfg = ServerConfig { acme_http_port: 58080, ..Default::default() };
        let s = ChallengeServer::start(&cfg).unwrap();
        s.add("tok", "tok.thumb").unwrap();
        let get = |path: &str| {
            let mut c = TcpStream::connect(("127.0.0.1", 58080)).unwrap();
            write!(c, "GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
            let mut r = String::new();
            c.read_to_string(&mut r).unwrap();
            r
        };
        let ok = get("/.well-known/acme-challenge/tok");
        assert!(ok.starts_with("HTTP/1.1 200") && ok.ends_with("tok.thumb"), "{ok}");
        assert!(get("/.well-known/acme-challenge/other").starts_with("HTTP/1.1 404"));
    }

    #[test]
    fn port_in_use_names_the_program() {
        let busy = TcpListener::bind(("0.0.0.0", 0)).unwrap();
        let port = busy.local_addr().unwrap().port();
        let me = std::env::current_exe().unwrap().file_name().unwrap().to_string_lossy().to_lowercase();
        let who = who_uses_port(port).expect("netstat should find the listener").to_lowercase();
        assert_eq!(who, me);
        let cfg = ServerConfig { acme_http_port: port, ..Default::default() };
        let e = ChallengeServer::start(&cfg).err().unwrap();
        assert!(e.to_lowercase().contains(&me), "{e}");
    }

    #[test]
    fn writes_check_into_web_server_folder() {
        let root = std::env::temp_dir().join(format!("puirkle-acme-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let cfg = ServerConfig { acme_check: AcmeCheck::Folder, acme_webroot: root.display().to_string(), ..Default::default() };
        let f = root.join(".well-known").join("acme-challenge").join("tok_1");
        {
            let s = ChallengeServer::start(&cfg).unwrap();
            s.add("tok_1", "tok_1.thumb").unwrap();
            assert_eq!(std::fs::read_to_string(&f).unwrap(), "tok_1.thumb");
            assert!(s.add("../evil", "x").is_err());
        }
        assert!(!f.exists(), "the file is removed afterwards");
        let _ = std::fs::remove_dir_all(&root);
        // No folder chosen: this program's own folder, which the nginx include file points at.
        super::super::config::test_dir();
        let own = ServerConfig { acme_check: AcmeCheck::Folder, ..Default::default() };
        let f = config_dir().join("letsencrypt-www").join(".well-known").join("acme-challenge").join("tok_2");
        {
            let s = ChallengeServer::start(&own).unwrap();
            s.add("tok_2", "tok_2.thumb").unwrap();
            assert_eq!(std::fs::read_to_string(&f).unwrap(), "tok_2.thumb");
        }
        assert!(!f.exists());
        let own_root = config_dir().join("letsencrypt-www").display().to_string().replace('\\', "/");
        assert!(nginx_location(&own).contains(&format!("root \"{own_root}\";")), "{}", nginx_location(&own));
        let missing = ServerConfig { acme_check: AcmeCheck::Folder, acme_webroot: "Z:\\no\\such".into(), ..Default::default() };
        assert!(ChallengeServer::start(&missing).is_err());
        assert!(nginx_proxy_snippet(8089).contains("proxy_pass http://127.0.0.1:8089;"));
        assert!(nginx_folder_snippet("C:\\nginx\\html").contains("root \"C:/nginx/html\";"));
    }

    #[test]
    fn nginx_include_file() {
        super::super::config::test_dir();
        let mut cfg = ServerConfig { acme_http_port: 8089, ..Default::default() };
        assert!(uses_nginx(&cfg));
        assert!(!uses_nginx(&ServerConfig::default()));
        let _ = std::fs::remove_file(nginx_include_path(false));
        let _ = std::fs::remove_file(nginx_include_path(true));
        assert!(write_nginx_include(&cfg).unwrap());
        assert!(!write_nginx_include(&cfg).unwrap(), "unchanged files are not rewritten");
        let text = std::fs::read_to_string(nginx_include_path(false)).unwrap();
        assert!(text.contains("proxy_pass http://127.0.0.1:8089;") && !text.contains("server {\n"), "{text}");
        let site = std::fs::read_to_string(nginx_include_path(true)).unwrap();
        assert!(!site.contains("server {\n"), "no server block without a domain: {site}");
        cfg.acme_domain = "FTP.Example.com".into();
        assert!(write_nginx_include(&cfg).unwrap());
        let site = std::fs::read_to_string(nginx_include_path(true)).unwrap();
        assert!(site.contains("server_name ftp.example.com;") && site.contains("        proxy_pass http://127.0.0.1:8089;"), "{site}");
        cfg.allowed_hosts = "files.example.com; *.dl.example.com".into();
        assert!(write_nginx_include(&cfg).unwrap());
        let site = std::fs::read_to_string(nginx_include_path(true)).unwrap();
        assert!(site.contains("server_name ftp.example.com files.example.com *.dl.example.com;"), "{site}");
        cfg.allowed_hosts.clear();
        cfg.acme_check = AcmeCheck::Folder;
        cfg.acme_webroot = "D:\\web site".into();
        assert!(write_nginx_include(&cfg).unwrap());
        assert!(std::fs::read_to_string(nginx_include_path(false)).unwrap().contains("root \"D:/web site\";"));
        assert!(std::fs::read_to_string(nginx_include_path(true)).unwrap().contains("root \"D:/web site\";"));
        for (site, file) in [(false, "nginx-letsencrypt.conf\";"), (true, "nginx-letsencrypt-site.conf\";")] {
            let line = nginx_include_line(site);
            assert!(line.starts_with("include \"") && line.ends_with(file) && !line.contains('\\'), "{line}");
        }
    }
}

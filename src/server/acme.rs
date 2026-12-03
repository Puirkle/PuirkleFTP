//! Free, trusted certificates from Let's Encrypt (ACME protocol, HTTP-01 check).
//!
//! Let's Encrypt checks that the domain belongs to this PC by fetching
//! `http://<domain>/.well-known/acme-challenge/<token>`, so while a certificate is being
//! fetched, this program answers on port 80. The certificate is renewed automatically by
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

use super::config::{config_dir, ServerConfig};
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

/// Answers Let's Encrypt's check on port 80 while a certificate is being fetched.
struct ChallengeServer {
    tokens: Arc<Mutex<HashMap<String, String>>>,
    stop: Arc<AtomicBool>,
}

impl ChallengeServer {
    fn start() -> Result<Self, String> {
        // PUIRKLE_ACME_HTTP_PORT is only for tests against a local ACME server.
        let port: u16 = std::env::var("PUIRKLE_ACME_HTTP_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(80);
        let v4 = TcpListener::bind(("0.0.0.0", port)).map_err(|e| match e.kind() {
            std::io::ErrorKind::AddrInUse => format!(
                "Port {port} is used by another program (often IIS or another web server). Let's Encrypt checks the \
                 domain on port {port}, so stop that program while the certificate is fetched."
            ),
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
        Ok(Self { tokens, stop })
    }
}

impl Drop for ChallengeServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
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

    let ids = [Identifier::Dns(domain.clone())];
    let mut order = account.new_order(&NewOrder::new(&ids)).await.map_err(friendly)?;
    let server = ChallengeServer::start()?;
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
            if let Ok(mut t) = server.tokens.lock() {
                t.insert(ch.token.clone(), key_auth);
            }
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
        let mut last_domain = String::new();
        while !stop() {
            std::thread::sleep(Duration::from_secs(1));
            let c = cfg();
            // A changed domain is tried right away.
            if c.acme_domain != last_domain {
                last_domain = c.acme_domain.clone();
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
        std::env::set_var("PUIRKLE_ACME_HTTP_PORT", "58080");
        let s = ChallengeServer::start().unwrap();
        s.tokens.lock().unwrap().insert("tok".into(), "tok.thumb".into());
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
}

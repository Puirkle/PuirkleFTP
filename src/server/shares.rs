//! Share links: a web address that lets anyone with it download one file,
//! optionally with a password, an end date and a download limit.
//! Kept in shares.json next to server.json.

use super::config::{config_dir, ServerConfig, User};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Share {
    pub token: String,
    /// User who made it ("" = the server owner).
    pub owner: String,
    /// The file on this PC.
    pub real_path: String,
    /// What the owner saw it as (e.g. "/photos/beach.jpg"), for lists.
    pub shown_as: String,
    /// Unix seconds.
    pub created: i64,
    /// Unix seconds; 0 = never ends.
    pub expires: i64,
    /// 0 = no limit.
    pub max_downloads: u32,
    pub downloads: u32,
    pub pw_salt: String,
    pub pw_hash: String,
}

impl Share {
    pub fn file_name(&self) -> String {
        std::path::Path::new(&self.real_path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
    }

    pub fn has_password(&self) -> bool {
        !self.pw_hash.is_empty()
    }

    pub fn check_password(&self, pw: &str) -> bool {
        User { salt: self.pw_salt.clone(), hash: self.pw_hash.clone(), ..Default::default() }.check_password(pw)
    }

    /// Why it can no longer be used, if it can't.
    pub fn unusable(&self, now: i64) -> Option<&'static str> {
        if self.expires > 0 && now >= self.expires {
            Some("This link has expired.")
        } else if self.max_downloads > 0 && self.downloads >= self.max_downloads {
            Some("This link has been used as many times as allowed.")
        } else if !std::path::Path::new(&self.real_path).is_file() {
            Some("The file is no longer there.")
        } else {
            None
        }
    }
}

static LOCK: Mutex<()> = Mutex::new(());

fn file() -> PathBuf {
    config_dir().join("shares.json")
}

pub fn load() -> Vec<Share> {
    fs::read_to_string(file()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

fn save(list: &[Share]) -> Result<(), String> {
    let p = file();
    if let Some(d) = p.parent() {
        let _ = fs::create_dir_all(d);
    }
    let tmp = p.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_string_pretty(list).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    fs::rename(&tmp, &p).map_err(|e| e.to_string())
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn new_token() -> String {
    let mut b = [0u8; 18];
    getrandom::getrandom(&mut b).expect("random numbers");
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// Make a new link. `days` = 0 means it never ends; `max` = 0 means no limit.
pub fn create(owner: &str, real_path: &str, shown_as: &str, days: u32, max: u32, password: &str) -> Result<Share, String> {
    if !std::path::Path::new(real_path).is_file() {
        return Err("Only files can be shared.".into());
    }
    let mut s = Share {
        token: new_token(),
        owner: owner.to_string(),
        real_path: real_path.to_string(),
        shown_as: shown_as.to_string(),
        created: now(),
        expires: if days > 0 { now() + i64::from(days) * 86_400 } else { 0 },
        max_downloads: max,
        ..Default::default()
    };
    if !password.is_empty() {
        let mut u = User::default();
        u.set_password(password);
        s.pw_salt = u.salt;
        s.pw_hash = u.hash;
    }
    let _g = LOCK.lock();
    let mut list = load();
    // Drop links that ended more than a month ago.
    list.retain(|x| x.expires == 0 || x.expires > now() - 30 * 86_400);
    list.push(s.clone());
    save(&list)?;
    Ok(s)
}

pub fn find(token: &str) -> Option<Share> {
    load().into_iter().find(|s| s.token == token)
}

/// Remove a link. With `owner` set, only that user's links can be removed.
pub fn delete(token: &str, owner: Option<&str>) -> Result<(), String> {
    let _g = LOCK.lock();
    let mut list = load();
    let before = list.len();
    list.retain(|s| !(s.token == token && owner.map_or(true, |o| s.owner.eq_ignore_ascii_case(o))));
    if list.len() == before {
        return Err("No such link.".into());
    }
    save(&list)
}

/// Count a download; false if the link may not be used any more.
pub fn count_download(token: &str) -> bool {
    let _g = LOCK.lock();
    let mut list = load();
    let Some(s) = list.iter_mut().find(|s| s.token == token) else { return false };
    if s.unusable(now()).is_some() {
        return false;
    }
    s.downloads += 1;
    save(&list).is_ok()
}

/// The start of share links: the public address if set, otherwise worked out
/// from the domain / public IP / this PC's address and the web port.
pub fn base_url(cfg: &ServerConfig, lan_ip: Option<std::net::IpAddr>) -> String {
    let set = cfg.public_url.trim().trim_end_matches('/');
    if !set.is_empty() {
        return set.to_string();
    }
    let https = cfg.web_https && cfg.tls != super::config::TlsMode::Off;
    let host = if !cfg.acme_domain.trim().is_empty() {
        cfg.acme_domain.trim().to_string()
    } else if !cfg.external_ip.trim().is_empty() {
        cfg.external_ip.trim().to_string()
    } else {
        lan_ip.map(|i| i.to_string()).unwrap_or_else(|| "localhost".into())
    };
    format!("{}://{host}:{}", if https { "https" } else { "http" }, cfg.web_port)
}

pub fn link(base: &str, token: &str) -> String {
    format!("{}/s/{token}", base.trim_end_matches('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usable_rules() {
        let f = std::env::current_exe().unwrap().display().to_string();
        let mut s = Share { real_path: f, ..Default::default() };
        assert!(s.unusable(1000).is_none());
        s.expires = 900;
        assert!(s.unusable(1000).is_some());
        s.expires = 0;
        s.max_downloads = 2;
        s.downloads = 2;
        assert!(s.unusable(1000).is_some());
        s.real_path = "C:\\nope\\missing.bin".into();
        s.max_downloads = 0;
        assert!(s.unusable(1000).is_some());
        assert_eq!(new_token().len(), 24);
    }
}

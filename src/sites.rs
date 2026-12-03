//! Saved sites, stored as JSON in the user's config folder
//! (on Windows: %APPDATA%\PuirkleFTP\sites.json).

use crate::model::Site;
use std::fs;
use std::path::PathBuf;

pub fn sites_file() -> Option<PathBuf> {
    dirs::config_dir().map(|d| d.join("PuirkleFTP").join("sites.json"))
}

pub fn load() -> Vec<Site> {
    let Some(path) = sites_file() else {
        return Vec::new();
    };
    let Ok(text) = fs::read_to_string(path) else { return Vec::new() };
    let sites: Vec<Site> = serde_json::from_str(&text).unwrap_or_default();
    // Passwords saved as plain text by older versions: encrypt them now.
    if has_plain_password(&text) {
        let _ = save(&sites);
    }
    sites
}

/// True if a JSON file holds a "password" that is not encrypted yet.
fn has_plain_password(json: &str) -> bool {
    fn walk(v: &serde_json::Value) -> bool {
        match v {
            serde_json::Value::Object(m) => m.iter().any(|(k, v)| {
                (k == "password" && v.as_str().is_some_and(|s| !s.is_empty() && !s.starts_with("dpapi:"))) || walk(v)
            }),
            serde_json::Value::Array(a) => a.iter().any(walk),
            _ => false,
        }
    }
    serde_json::from_str::<serde_json::Value>(json).is_ok_and(|v| walk(&v))
}

pub fn save(sites: &[Site]) -> Result<(), String> {
    let path = sites_file().ok_or("Could not find a config folder")?;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let cleaned: Vec<Site> = sites
        .iter()
        .cloned()
        .map(|mut s| {
            if !s.save_password {
                s.password.clear();
            }
            s
        })
        .collect();
    let json = serde_json::to_string_pretty(&cleaned).map_err(|e| e.to_string())?;
    fs::write(&path, json).map_err(|e| e.to_string())
}

/// App preferences (on Windows: %APPDATA%\PuirkleFTP\settings.json).
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Settings {
    pub exists_action: crate::model::ExistsAction,
    pub show_log: bool,
    pub show_trees: bool,
    pub check_updates: bool,
    /// Files copied at the same time, per server tab (1–10).
    pub parallel: usize,
    /// Download / upload speed limits in KB/s (0 = no limit).
    pub limit_down_kb: u64,
    pub limit_up_kb: u64,
    /// Give copied files the same "modified" date as the original.
    pub preserve_times: bool,
    pub proxy: crate::model::Proxy,
    pub light_theme: bool,
    pub language: crate::i18n::Lang,
    /// Quick connect history, newest first (passwords encrypted like saved sites).
    pub recent: Vec<crate::model::Site>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            exists_action: crate::model::ExistsAction::Ask,
            show_log: true,
            show_trees: true,
            check_updates: true,
            parallel: 2,
            limit_down_kb: 0,
            limit_up_kb: 0,
            preserve_times: true,
            proxy: crate::model::Proxy { port: 1080, ..Default::default() },
            light_theme: false,
            language: crate::i18n::Lang::default(),
            recent: Vec::new(),
        }
    }
}

fn settings_file() -> Option<PathBuf> {
    config_path("settings.json")
}

/// A file in PuirkleFTP's config folder (%APPDATA%\PuirkleFTP on Windows).
pub fn config_path(name: &str) -> Option<PathBuf> {
    dirs::config_dir().map(|d| d.join("PuirkleFTP").join(name))
}

pub fn load_settings() -> Settings {
    let text = settings_file().and_then(|p| fs::read_to_string(p).ok());
    let s: Settings = text.as_deref().and_then(|t| serde_json::from_str(t).ok()).unwrap_or_default();
    if text.as_deref().is_some_and(has_plain_password) {
        save_settings(&s); // encrypt a proxy password saved by an older version
    }
    s
}

pub fn save_settings(s: &Settings) {
    if let Some(p) = settings_file() {
        if let Some(dir) = p.parent() {
            let _ = fs::create_dir_all(dir);
        }
        if let Ok(json) = serde_json::to_string_pretty(s) {
            let _ = fs::write(p, json);
        }
    }
}

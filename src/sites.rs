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
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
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
    settings_file()
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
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

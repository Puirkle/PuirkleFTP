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
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            exists_action: crate::model::ExistsAction::Ask,
            show_log: true,
            show_trees: true,
            check_updates: true,
        }
    }
}

fn settings_file() -> Option<PathBuf> {
    dirs::config_dir().map(|d| d.join("PuirkleFTP").join("settings.json"))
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

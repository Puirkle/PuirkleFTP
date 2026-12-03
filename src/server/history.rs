//! Transfer history: every upload, download, delete and refused upload, one JSON
//! object per line in history.jsonl next to server.json. When it passes 20 MB it
//! becomes history.old.jsonl and a new file is started.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    Upload,
    Download,
    Delete,
    /// An upload stopped by the quota or the upload rules.
    Refused,
}

impl Action {
    pub fn label(self) -> &'static str {
        match self {
            Action::Upload => "Upload",
            Action::Download => "Download",
            Action::Delete => "Delete",
            Action::Refused => "Refused",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    /// Unix seconds.
    pub time: i64,
    pub user: String,
    pub ip: String,
    pub action: Action,
    pub path: String,
    pub bytes: u64,
    pub secs: f64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

const MAX_BYTES: u64 = 20 * 1024 * 1024;

pub fn file() -> PathBuf {
    super::config::config_dir().join("history.jsonl")
}

static WRITE: Mutex<()> = Mutex::new(());

pub fn record(e: &Entry) {
    let Ok(line) = serde_json::to_string(e) else { return };
    let _guard = WRITE.lock();
    let path = file();
    if fs::metadata(&path).is_ok_and(|m| m.len() > MAX_BYTES) {
        let _ = fs::rename(&path, path.with_file_name("history.old.jsonl"));
    }
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "{line}");
    }
}

/// The last `max` entries, newest first.
pub fn recent(max: usize) -> Vec<Entry> {
    let text = fs::read_to_string(file()).unwrap_or_default();
    text.lines().rev().filter_map(|l| serde_json::from_str(l).ok()).take(max).collect()
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// Write entries as a CSV file that Excel opens (UTF-8 with BOM).
pub fn export_csv(entries: &[Entry], path: &std::path::Path) -> std::io::Result<()> {
    let mut out = String::from("\u{feff}Time,User,IP,Action,Path,Bytes,Seconds,OK,Note\r\n");
    for e in entries {
        let time = chrono::DateTime::from_timestamp(e.time, 0)
            .map(|t| t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string())
            .unwrap_or_default();
        out += &format!(
            "{time},{},{},{},{},{},{:.1},{},{}\r\n",
            csv_field(&e.user),
            csv_field(&e.ip),
            e.action.label(),
            csv_field(&e.path),
            e.bytes,
            e.secs,
            if e.ok { "yes" } else { "no" },
            csv_field(&e.note)
        );
    }
    fs::write(path, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_quotes() {
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_field("plain"), "plain");
    }
}

//! Reading folders on this computer.

use crate::model::FileEntry;
use std::fs;
use std::io;
use std::path::Path;

pub fn list_local(path: &Path) -> io::Result<Vec<FileEntry>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(path)? {
        let Ok(entry) = entry else { continue };
        let entry_path = entry.path();
        let is_link = entry.file_type().map(|t| t.is_symlink()).unwrap_or(false);
        // Follow links so linked folders behave like folders.
        let md = match fs::metadata(&entry_path).or_else(|_| entry.metadata()) {
            Ok(m) => m,
            Err(_) => continue,
        };
        out.push(FileEntry {
            name: entry.file_name().to_string_lossy().into_owned(),
            is_dir: md.is_dir(),
            is_link,
            size: if md.is_dir() { 0 } else { md.len() },
            modified: md.modified().ok(),
            perms: None,
        });
    }
    Ok(out)
}

/// Drive letters (Windows) or "/" elsewhere.
pub fn drives() -> Vec<String> {
    #[cfg(windows)]
    {
        (b'C'..=b'Z')
            .map(|c| format!("{}:\\", c as char))
            .filter(|d| Path::new(d).exists())
            .collect()
    }
    #[cfg(not(windows))]
    {
        vec!["/".to_string()]
    }
}

/// Names of the sub-folders of `path` (for the directory tree), sorted.
pub fn subdirs(path: &Path) -> Vec<String> {
    let mut out: Vec<String> = fs::read_dir(path)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| fs::metadata(e.path()).map(|m| m.is_dir()).unwrap_or(false))
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| !n.starts_with('$'))
                .collect()
        })
        .unwrap_or_default();
    out.sort_by_key(|n| n.to_lowercase());
    out
}

/// Open a file with its default program (like double-clicking it in Explorer).
pub fn open_with_default_app(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::process::Command::new("cmd")
            .args(["/C", "start", ""])
            .arg(path)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map(|_| ())
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open").arg(path).spawn().map(|_| ())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open").arg(path).spawn().map(|_| ())
    }
}

//! PuirkleFTP Server: an FTP / FTPS server with a simple window.

pub mod acme;
pub mod alerts;
pub mod config;
pub mod firewall;
pub mod history;
pub mod ftpd;
pub mod sftpd;
pub mod shares;
pub mod totp;
pub mod webd;
pub mod ipfilter;
pub mod limit;
pub mod runner;
pub mod service;
pub mod ui;
pub mod vfs;

pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

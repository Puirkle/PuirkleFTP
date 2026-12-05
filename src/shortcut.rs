//! Start menu shortcut, so the programs show up in Windows Search.
//! Created on first start (and again if the .exe moved); the user can remove it,
//! after which it is not created again until they add it back.

use std::path::PathBuf;

fn start_menu_dir() -> Option<PathBuf> {
    dirs::data_dir().map(|d| d.join("Microsoft").join("Windows").join("Start Menu").join("Programs"))
}

fn state_dir() -> Option<PathBuf> {
    dirs::config_dir().map(|d| d.join("PuirkleFTP"))
}

fn lnk_path(name: &str) -> Option<PathBuf> {
    start_menu_dir().map(|d| d.join(format!("{name}.lnk")))
}

/// Remembers which .exe the shortcut points to ("" = the user removed it).
fn marker(name: &str) -> Option<PathBuf> {
    state_dir().map(|d| d.join(format!("startmenu-{}.txt", name.replace(' ', "-"))))
}

pub fn is_present(name: &str) -> bool {
    lnk_path(name).is_some_and(|p| p.exists())
}

/// Add the shortcut at startup unless the user removed it or this is a development build.
pub fn ensure(name: &str, description: &str, server: bool) {
    let Ok(exe) = std::env::current_exe() else { return };
    let exe_s = exe.display().to_string();
    // Development builds, and installed copies (Setup made their shortcuts), are left alone.
    if exe_s.to_lowercase().contains("\\target\\") || crate::update::installed() {
        return;
    }
    let Some(m) = marker(name) else { return };
    match std::fs::read_to_string(&m) {
        Ok(s) if s.trim().is_empty() => return, // removed by the user
        Ok(s) if s.trim() == exe_s && is_present(name) => return,
        _ => {}
    }
    let (name, description) = (name.to_string(), description.to_string());
    std::thread::spawn(move || {
        let _ = add(&name, &description, server);
    });
}

/// Create (or update) the shortcut.
pub fn add(name: &str, description: &str, server: bool) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let lnk = lnk_path(name).ok_or("Start menu folder not found")?;
    let state = state_dir().ok_or("config folder not found")?;
    std::fs::create_dir_all(&state).map_err(|e| e.to_string())?;
    let icon = state.join(if server { "PuirkleFTP-Server.ico" } else { "PuirkleFTP.ico" });
    std::fs::write(&icon, ICON).map_err(|e| e.to_string())?;
    run_powershell(
        "$s = (New-Object -ComObject WScript.Shell).CreateShortcut($env:P_LNK); \
         $s.TargetPath = $env:P_EXE; $s.WorkingDirectory = Split-Path $env:P_EXE; \
         $s.Description = $env:P_DESC; $s.IconLocation = $env:P_ICO; $s.Save()",
        &[
            ("P_LNK", lnk.display().to_string()),
            ("P_EXE", exe.display().to_string()),
            ("P_DESC", description.to_string()),
            ("P_ICO", icon.display().to_string()),
        ],
    )?;
    if let Some(m) = marker(name) {
        let _ = std::fs::write(m, exe.display().to_string());
    }
    Ok(())
}

/// Remove the shortcut and don't add it again automatically.
pub fn remove(name: &str) -> Result<(), String> {
    if let Some(p) = lnk_path(name).filter(|p| p.exists()) {
        std::fs::remove_file(p).map_err(|e| e.to_string())?;
    }
    if let (Some(m), Some(d)) = (marker(name), state_dir()) {
        let _ = std::fs::create_dir_all(d);
        let _ = std::fs::write(m, "");
    }
    Ok(())
}

#[cfg(windows)]
fn run_powershell(script: &str, env: &[(&str, String)]) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = std::process::Command::new("powershell");
    cmd.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script]);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.creation_flags(CREATE_NO_WINDOW).output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

#[cfg(not(windows))]
fn run_powershell(_script: &str, _env: &[(&str, String)]) -> Result<(), String> {
    Err("Start menu shortcuts are only made on Windows".into())
}

/// The logo as a Windows icon (16-256 px), the same file the installer and the .exe use.
const ICON: &[u8] = include_bytes!("../installer/PuirkleFTP.ico");

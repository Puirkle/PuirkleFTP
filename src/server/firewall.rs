//! Windows Firewall rule that lets other computers reach the server.
//!
//! The rule allows this program (not single ports), so the FTP port, the passive ports and a
//! port changed later all work, for the window and for the Windows service alike. Reading the
//! rules needs no rights; adding or removing them needs administrator rights, so the window
//! runs this program elevated with `--open-firewall` / `--close-firewall`.

pub const RULE_NAME: &str = "PuirkleFTP Server";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FwState {
    Checking,
    /// Our rule exists, is enabled for every network type, and nothing blocks the program.
    Open,
    /// No rule yet (other computers are blocked).
    Missing,
    /// A rule blocks this program (for example after "Cancel" on Windows' own question).
    Blocked,
    /// Could not ask Windows.
    Unknown,
}

impl FwState {
    pub fn label(self) -> &'static str {
        match self {
            FwState::Checking => "Checking…",
            FwState::Open => "Open: other computers can connect",
            FwState::Missing => "Not open: other computers are blocked",
            FwState::Blocked => "Blocked by a firewall rule",
            FwState::Unknown => "Unknown",
        }
    }

    pub fn needs_opening(self) -> bool {
        matches!(self, FwState::Missing | FwState::Blocked)
    }
}

/// Inbound rules for this program: PowerShell gets them from the Windows Firewall.
const FIND_RULES: &str = "$rules = @(Get-NetFirewallApplicationFilter -Program $env:P_EXE -ErrorAction SilentlyContinue | \
     Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.Direction -eq 'Inbound' }); ";

pub fn status() -> FwState {
    let script = format!(
        "{FIND_RULES}\
         $on = @($rules | Where-Object {{ $_.Enabled -eq 'True' }}); \
         if ($on | Where-Object {{ $_.Action -eq 'Block' }}) {{ 'blocked' }} \
         elseif ($on | Where-Object {{ $_.Action -eq 'Allow' -and $_.DisplayName -eq $env:P_RULE -and $_.Profile -eq 'Any' }}) {{ 'open' }} \
         else {{ 'missing' }}"
    );
    match run(&script).as_deref().map(str::trim) {
        Ok("open") => FwState::Open,
        Ok("missing") => FwState::Missing,
        Ok("blocked") => FwState::Blocked,
        _ => FwState::Unknown,
    }
}

/// Allow this program on every network type, replacing rules that block it. Needs admin.
pub fn open() -> Result<String, String> {
    let script = format!(
        "$ErrorActionPreference = 'Stop'; {FIND_RULES}\
         $rules | Where-Object {{ $_.Action -eq 'Block' -or $_.DisplayName -eq $env:P_RULE }} | Remove-NetFirewallRule; \
         New-NetFirewallRule -DisplayName $env:P_RULE -Direction Inbound -Action Allow -Program $env:P_EXE -Profile Any \
           -Description 'Lets other computers connect to PuirkleFTP Server (FTP port and passive ports).' | Out-Null; 'ok'"
    );
    run(&script).map_err(admin_hint)?;
    Ok("Windows Firewall now lets other computers connect to PuirkleFTP Server. \
        A router or cloud firewall in front of this PC must be opened separately."
        .into())
}

/// Remove our rule for this program. Needs admin.
pub fn close() -> Result<String, String> {
    let script = format!(
        "$ErrorActionPreference = 'Stop'; {FIND_RULES}\
         $rules | Where-Object {{ $_.DisplayName -eq $env:P_RULE }} | Remove-NetFirewallRule; 'ok'"
    );
    run(&script).map_err(admin_hint)?;
    Ok("The Windows Firewall rule for PuirkleFTP Server was removed.".into())
}

fn admin_hint(e: String) -> String {
    if e.contains("Access is denied") || e.contains("0x80070005") {
        "Windows refused: administrator rights are needed to change the firewall.".into()
    } else {
        format!("Could not change the Windows Firewall: {e}")
    }
}

#[cfg(windows)]
fn run(script: &str) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
        .env("P_EXE", exe)
        .env("P_RULE", RULE_NAME)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        Err(err.lines().find(|l| !l.trim().is_empty()).unwrap_or("PowerShell failed").trim().to_string())
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn is_admin() -> bool {
        std::process::Command::new("net").arg("session").output().map(|o| o.status.success()).unwrap_or(false)
    }

    /// Adds and removes a real rule (for the test program) when run as administrator,
    /// as in CI; otherwise only checks that reading the rules works.
    #[test]
    fn open_and_close_rule() {
        assert_ne!(status(), FwState::Unknown, "could not read the firewall rules");
        if !is_admin() {
            assert!(open().unwrap_err().contains("administrator"));
            return;
        }
        open().unwrap();
        assert_eq!(status(), FwState::Open);
        open().unwrap(); // again: replaces, does not duplicate
        assert_eq!(status(), FwState::Open);
        close().unwrap();
        assert_eq!(status(), FwState::Missing);
    }
}

#[cfg(not(windows))]
fn run(_script: &str) -> Result<String, String> {
    Err("The Windows Firewall only exists on Windows".into())
}

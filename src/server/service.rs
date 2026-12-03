//! Running the server as a Windows service ("PuirkleFTPServer"), so it starts
//! at boot without anyone logged in. Installing, starting and stopping need
//! administrator rights; the window does that by running this program again
//! elevated ("runas") with the matching command-line flag.

pub const SERVICE_NAME: &str = "PuirkleFTPServer";
pub const DISPLAY_NAME: &str = "PuirkleFTP Server";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SvcState {
    NotInstalled,
    Stopped,
    Starting,
    Stopping,
    Running,
    /// Could not ask Windows.
    Unknown,
}

impl SvcState {
    pub fn label(self) -> &'static str {
        match self {
            SvcState::NotInstalled => "Not installed",
            SvcState::Stopped => "Installed, stopped",
            SvcState::Starting => "Starting…",
            SvcState::Stopping => "Stopping…",
            SvcState::Running => "Running",
            SvcState::Unknown => "Unknown",
        }
    }

    pub fn installed(self) -> bool {
        !matches!(self, SvcState::NotInstalled | SvcState::Unknown)
    }
}

/// Where an elevated helper leaves its result for the window to show.
pub fn result_file() -> std::path::PathBuf {
    super::config::config_dir().join("service-result.txt")
}

#[cfg(windows)]
pub use imp::*;

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::{OsStr, OsString};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use windows_service::service::{
        ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode, ServiceInfo,
        ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_dispatcher;
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
    const ERROR_SERVICE_EXISTS: i32 = 1073;
    const ERROR_SERVICE_NOT_ACTIVE: i32 = 1062;

    fn os_code(e: &windows_service::Error) -> Option<i32> {
        match e {
            windows_service::Error::Winapi(io) => io.raw_os_error(),
            _ => None,
        }
    }

    fn msg(e: windows_service::Error) -> String {
        match e {
            windows_service::Error::Winapi(io) if io.raw_os_error() == Some(5) => {
                "Windows refused: administrator rights are needed.".into()
            }
            windows_service::Error::Winapi(io) => io.to_string(),
            other => other.to_string(),
        }
    }

    fn manager(access: ServiceManagerAccess) -> Result<ServiceManager, String> {
        ServiceManager::local_computer(None::<&str>, access).map_err(msg)
    }

    /// Ask Windows whether the service is installed and running.
    pub fn query() -> SvcState {
        let Ok(m) = manager(ServiceManagerAccess::CONNECT) else { return SvcState::Unknown };
        match m.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
            Err(e) if os_code(&e) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => SvcState::NotInstalled,
            Err(_) => SvcState::Unknown,
            Ok(s) => match s.query_status().map(|st| st.current_state) {
                Ok(ServiceState::Running) => SvcState::Running,
                Ok(ServiceState::Stopped) => SvcState::Stopped,
                Ok(ServiceState::StartPending | ServiceState::ContinuePending) => SvcState::Starting,
                Ok(ServiceState::StopPending | ServiceState::PausePending | ServiceState::Paused) => SvcState::Stopping,
                Err(_) => SvcState::Unknown,
            },
        }
    }

    /// Register the service (automatic start, runs `<this exe> --service`) and start it.
    /// The service runs as SYSTEM, so only SYSTEM, administrators and the user who installs
    /// it may read or change the settings folder (it holds password hashes and decides which
    /// folders are shared).
    fn lock_down_config_dir() -> Result<(), String> {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let dir = super::super::config::config_dir();
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let mut grants = vec!["*S-1-5-18:(OI)(CI)F".to_string(), "*S-1-5-32-544:(OI)(CI)F".to_string()];
        if let Ok(user) = std::env::var("USERNAME") {
            let who = match std::env::var("USERDOMAIN") {
                Ok(d) if !d.is_empty() => format!("{d}\\{user}"),
                _ => user,
            };
            grants.push(format!("{who}:(OI)(CI)M"));
        }
        let mut cmd = std::process::Command::new("icacls");
        cmd.arg(&dir).args(["/inheritance:r", "/T", "/C", "/Q"]);
        for g in &grants {
            cmd.args(["/grant:r", g]);
        }
        let out = cmd.creation_flags(CREATE_NO_WINDOW).output().map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stdout).trim().to_string())
        }
    }

    pub fn install() -> Result<String, String> {
        lock_down_config_dir().map_err(|e| format!("Could not protect the settings folder: {e}"))?;
        let m = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let info = ServiceInfo {
            name: OsString::from(SERVICE_NAME),
            display_name: OsString::from(DISPLAY_NAME),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: exe,
            launch_arguments: vec![OsString::from("--service")],
            dependencies: vec![],
            account_name: None, // LocalSystem
            account_password: None,
        };
        let access = ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::CHANGE_CONFIG;
        let svc = match m.create_service(&info, access) {
            Ok(s) => s,
            Err(e) if os_code(&e) == Some(ERROR_SERVICE_EXISTS) => {
                let s = m.open_service(SERVICE_NAME, access).map_err(msg)?;
                s.change_config(&info).map_err(msg)?;
                s
            }
            Err(e) => return Err(msg(e)),
        };
        let _ = svc.set_description("Shares folders over FTP / FTPS. Settings are in %ProgramData%\\PuirkleFTP.");
        // Make sure the settings folder exists before the service looks for it.
        let _ = std::fs::create_dir_all(crate::server::config::config_dir());
        if !matches!(svc.query_status().map(|s| s.current_state), Ok(ServiceState::Running)) {
            svc.start(&[] as &[&OsStr]).map_err(msg)?;
        }
        // The service is useless if the firewall keeps everyone out; we are elevated now anyway.
        Ok(match crate::server::firewall::open() {
            Ok(_) => "The Windows service is installed and started, and Windows Firewall lets other computers connect.".into(),
            Err(e) => format!("The Windows service is installed and started. {e}"),
        })
    }

    fn wait_for(svc: &windows_service::service::Service, want: ServiceState) {
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            match svc.query_status() {
                Ok(s) if s.current_state == want => return,
                Err(_) => return,
                _ => std::thread::sleep(Duration::from_millis(250)),
            }
        }
    }

    /// Stop and remove the service.
    pub fn uninstall() -> Result<String, String> {
        let m = manager(ServiceManagerAccess::CONNECT)?;
        let access = ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE;
        let svc = match m.open_service(SERVICE_NAME, access) {
            Ok(s) => s,
            Err(e) if os_code(&e) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => return Ok("The service was not installed.".into()),
            Err(e) => return Err(msg(e)),
        };
        match svc.stop() {
            Ok(_) => wait_for(&svc, ServiceState::Stopped),
            Err(e) if os_code(&e) == Some(ERROR_SERVICE_NOT_ACTIVE) => {}
            Err(e) => return Err(msg(e)),
        }
        svc.delete().map_err(msg)?;
        Ok("The Windows service was removed.".into())
    }

    pub fn start_service() -> Result<String, String> {
        let m = manager(ServiceManagerAccess::CONNECT)?;
        let svc = m.open_service(SERVICE_NAME, ServiceAccess::START | ServiceAccess::QUERY_STATUS).map_err(msg)?;
        svc.start(&[] as &[&OsStr]).map_err(msg)?;
        wait_for(&svc, ServiceState::Running);
        Ok("The Windows service was started.".into())
    }

    pub fn stop_service() -> Result<String, String> {
        let m = manager(ServiceManagerAccess::CONNECT)?;
        let svc = m.open_service(SERVICE_NAME, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS).map_err(msg)?;
        match svc.stop() {
            Ok(_) => wait_for(&svc, ServiceState::Stopped),
            Err(e) if os_code(&e) == Some(ERROR_SERVICE_NOT_ACTIVE) => {}
            Err(e) => return Err(msg(e)),
        }
        Ok("The Windows service was stopped.".into())
    }

    /// Run this program again with administrator rights (Windows asks the user first).
    pub fn run_elevated(flag: &str) -> Result<(), String> {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;
        let wide = |s: &OsStr| -> Vec<u16> {
            use std::os::windows::ffi::OsStrExt;
            s.encode_wide().chain(std::iter::once(0)).collect()
        };
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let (verb, file, params) = (wide(OsStr::new("runas")), wide(exe.as_os_str()), wide(OsStr::new(flag)));
        // SAFETY: all strings are NUL-terminated UTF-16 buffers that outlive the call.
        let r = unsafe {
            ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), file.as_ptr(), params.as_ptr(), std::ptr::null(), SW_HIDE)
        } as isize;
        match r {
            r if r > 32 => Ok(()),
            5 => Err("Administrator rights were not given (the request was cancelled).".into()),
            r => Err(format!("Could not start the helper with administrator rights (code {r}).")),
        }
    }

    windows_service::define_windows_service!(ffi_service_main, service_main);

    /// Hand control to the Service Control Manager (used with `--service`).
    pub fn run_dispatcher() -> Result<(), String> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
            .map_err(|e| format!("{} (--service only works when Windows starts the service)", msg(e)))
    }

    fn service_main(_args: Vec<OsString>) {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let handler = move |c: ServiceControl| match c {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                flag.store(true, Ordering::SeqCst);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        let Ok(status) = service_control_handler::register(SERVICE_NAME, handler) else { return };
        let report = |state: ServiceState, accept: ServiceControlAccept| {
            let _ = status.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: state,
                controls_accepted: accept,
                exit_code: ServiceExitCode::Win32(0),
                checkpoint: 0,
                wait_hint: Duration::from_secs(10),
                process_id: None,
            });
        };
        report(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN);
        crate::server::runner::run(&stop, false);
        report(ServiceState::Stopped, ServiceControlAccept::empty());
    }
}

#[cfg(not(windows))]
pub use other::*;

#[cfg(not(windows))]
mod other {
    use super::SvcState;
    const NO: &str = "Windows services are only available on Windows.";
    pub fn query() -> SvcState {
        SvcState::NotInstalled
    }
    pub fn install() -> Result<String, String> {
        Err(NO.into())
    }
    pub fn uninstall() -> Result<String, String> {
        Err(NO.into())
    }
    pub fn start_service() -> Result<String, String> {
        Err(NO.into())
    }
    pub fn stop_service() -> Result<String, String> {
        Err(NO.into())
    }
    pub fn run_elevated(_flag: &str) -> Result<(), String> {
        Err(NO.into())
    }
    pub fn run_dispatcher() -> Result<(), String> {
        Err(NO.into())
    }
}

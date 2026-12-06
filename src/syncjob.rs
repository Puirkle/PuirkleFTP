//! Folder sync jobs: keep a folder on this computer and a folder on a saved
//! server the same, now or on a schedule.
//!
//! Jobs live in %APPDATA%\PuirkleFTP\sync_jobs.json. What each job copied last
//! time is kept in %APPDATA%\PuirkleFTP\sync\<id>.json, so later runs only copy
//! files that changed (no clock comparison between the two machines needed).
//!
//! A job can run while PuirkleFTP is open, or from Windows Task Scheduler,
//! which starts `PuirkleFTP.exe --sync <id>` without a window.

use crate::i18n::{tr, trf};
use crate::model::Site;
use crate::remote::{self, Remote};
use eframe::egui::{self, RichText};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub enum Direction {
    /// This computer → server.
    #[default]
    Upload,
    /// Server → this computer.
    Download,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub enum Schedule {
    /// Only when "Run now" is pressed.
    #[default]
    Manual,
    /// Every N minutes while PuirkleFTP is open.
    WhileOpen,
    /// Every N minutes from Windows Task Scheduler (also when PuirkleFTP is closed).
    Windows,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct SyncJob {
    pub id: String,
    pub name: String,
    /// Name of a saved site (Site Manager).
    pub site: String,
    pub local_dir: String,
    pub remote_dir: String,
    pub direction: Direction,
    /// Delete files on the receiving side that are gone from the sending side.
    pub delete_extra: bool,
    pub schedule: Schedule,
    pub every_minutes: u32,
}

impl Default for SyncJob {
    fn default() -> Self {
        Self {
            id: new_id(),
            name: String::new(),
            site: String::new(),
            local_dir: String::new(),
            remote_dir: String::new(),
            direction: Direction::Upload,
            delete_extra: false,
            schedule: Schedule::Manual,
            every_minutes: 60,
        }
    }
}

fn new_id() -> String {
    let mut b = [0u8; 6];
    let _ = getrandom::getrandom(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// What the last run did, plus the files it left in step.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct JobState {
    /// Unix seconds.
    pub last_run: Option<i64>,
    pub last_ok: bool,
    pub last_result: String,
    /// Relative path ("a/b.txt") → (size, modified seconds) of the sending side
    /// when the file was last copied or found to be in step.
    pub files: HashMap<String, (u64, i64)>,
}

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

pub fn load_jobs() -> Vec<SyncJob> {
    crate::sites::config_path("sync_jobs.json")
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

pub fn save_jobs(jobs: &[SyncJob]) -> Result<(), String> {
    let p = crate::sites::config_path("sync_jobs.json").ok_or("Could not find a config folder")?;
    if let Some(d) = p.parent() {
        fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    fs::write(p, serde_json::to_string_pretty(jobs).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

fn state_file(id: &str) -> Option<PathBuf> {
    crate::sites::config_path("sync").map(|d| d.join(format!("{id}.json")))
}

pub fn load_state(id: &str) -> JobState {
    state_file(id)
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn save_state(id: &str, st: &JobState) {
    if let Some(p) = state_file(id) {
        if let Some(d) = p.parent() {
            let _ = fs::create_dir_all(d);
        }
        if let Ok(t) = serde_json::to_string(st) {
            let _ = fs::write(p, t);
        }
    }
}

fn forget_state(id: &str) {
    if let Some(p) = state_file(id) {
        let _ = fs::remove_file(p);
    }
}

/// Append a line to %APPDATA%\PuirkleFTP\sync.log (kept under about 1 MB).
pub fn write_log(line: &str) {
    let Some(p) = crate::sites::config_path("sync.log") else { return };
    if fs::metadata(&p).is_ok_and(|m| m.len() > 1_000_000) {
        let old = p.with_extension("log.old");
        let _ = fs::rename(&p, old);
    }
    if let Some(d) = p.parent() {
        let _ = fs::create_dir_all(d);
    }
    use std::io::Write;
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(p) {
        let _ = writeln!(f, "{} {line}", chrono::Local::now().format("%Y-%m-%d %H:%M:%S"));
    }
}

fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn secs(t: Option<SystemTime>) -> i64 {
    t.and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs() as i64).unwrap_or(0)
}

// ---------------------------------------------------------------------------
// The sync itself
// ---------------------------------------------------------------------------

/// One side's view: files (relative path → size, modified) and folders.
#[derive(Default, Debug)]
struct Tree {
    files: BTreeMap<String, (u64, i64)>,
    dirs: BTreeSet<String>,
}

fn rel_join(base: &str, name: &str) -> String {
    if base.is_empty() { name.to_string() } else { format!("{base}/{name}") }
}

fn local_path(root: &Path, rel: &str) -> PathBuf {
    rel.split('/').fold(root.to_path_buf(), |p, part| p.join(part))
}

fn walk_local(root: &Path, rel: &str, out: &mut Tree, cancel: &AtomicBool) -> Result<(), String> {
    if cancel.load(Ordering::Relaxed) {
        return Err(tr("Cancelled").into());
    }
    let dir = local_path(root, rel);
    let entries = crate::local::list_local(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for e in entries {
        let r = rel_join(rel, &e.name);
        if e.is_dir {
            if e.is_link {
                continue; // don't follow linked folders (could loop)
            }
            out.dirs.insert(r.clone());
            walk_local(root, &r, out, cancel)?;
        } else if !e.name.ends_with(PART) {
            out.files.insert(r, (e.size, secs(e.modified)));
        }
    }
    Ok(())
}

fn walk_remote(conn: &mut Remote, root: &str, rel: &str, out: &mut Tree, cancel: &AtomicBool) -> Result<(), String> {
    if cancel.load(Ordering::Relaxed) {
        return Err(tr("Cancelled").into());
    }
    let path = if rel.is_empty() { root.to_string() } else { remote::join_remote(root, rel) };
    let (_, entries) = conn.list(&path).map_err(|e| format!("{path}: {e}"))?;
    for e in entries {
        let r = rel_join(rel, &e.name);
        if e.is_dir {
            if e.is_link {
                continue;
            }
            out.dirs.insert(r.clone());
            walk_remote(conn, root, &r, out, cancel)?;
        } else {
            out.files.insert(r, (e.size, secs(e.modified)));
        }
    }
    Ok(())
}

const PART: &str = ".puirkle-part";

/// Should this file be copied? `prev` is what we recorded last time.
fn needs_copy(src: (u64, i64), dst: Option<&(u64, i64)>, prev: Option<&(u64, i64)>) -> bool {
    match (dst, prev) {
        (None, _) => true,
        (Some(d), _) if d.0 != src.0 => true,
        // Same size and we copied it before: copy again only if the source changed.
        (Some(_), Some(p)) => *p != src,
        // Same size, never seen (first run on folders that already match): leave it.
        (Some(_), None) => false,
    }
}

/// Counts for the summary line.
#[derive(Default, Debug)]
pub struct Outcome {
    pub copied: usize,
    pub deleted: usize,
    pub unchanged: usize,
    pub failed: usize,
    pub bytes: u64,
    pub first_error: Option<String>,
}

impl Outcome {
    pub fn summary(&self) -> String {
        let mut s = trf("{} copied ({}), {} unchanged", &[&self.copied, &crate::model::human_size(self.bytes), &self.unchanged]);
        if self.deleted > 0 {
            s += &trf(", {} deleted", &[&self.deleted]);
        }
        if self.failed > 0 {
            s += &trf(", {} failed", &[&self.failed]);
            if let Some(e) = &self.first_error {
                s += &format!(" ({e})");
            }
        }
        s
    }
}

pub fn find_site<'a>(sites: &'a [Site], name: &str) -> Option<&'a Site> {
    sites.iter().find(|s| s.name == name).or_else(|| sites.iter().find(|s| s.display_name() == name))
}

/// Run one job to the end. `progress` gets short status text.
pub fn run(job: &SyncJob, sites: &[Site], cancel: &AtomicBool, progress: &mut dyn FnMut(String)) -> Result<Outcome, String> {
    let mut site = find_site(sites, &job.site)
        .cloned()
        .ok_or_else(|| trf("The saved site \"{}\" no longer exists", &[&job.site]))?;
    site.normalize();
    if site.password.is_empty() && site.key_file.trim().is_empty() && !site.user.trim().is_empty() && site.user != "anonymous" {
        return Err(tr("The site has no saved password; save it in the Site Manager first").into());
    }
    let local_root = PathBuf::from(job.local_dir.trim());
    if job.local_dir.trim().is_empty() {
        return Err(tr("Choose a folder on this computer").into());
    }
    match job.direction {
        Direction::Upload if !local_root.is_dir() => {
            return Err(trf("The folder {} does not exist", &[&local_root.display()]));
        }
        Direction::Download => fs::create_dir_all(&local_root).map_err(|e| format!("{}: {e}", local_root.display()))?,
        _ => {}
    }

    progress(trf("Connecting to {}…", &[&site.display_name()]));
    let (mut conn, _) = remote::connect(&site)?;
    let result = run_on(job, &mut conn, &local_root, cancel, progress);
    conn.quit();
    result
}

fn run_on(
    job: &SyncJob,
    conn: &mut Remote,
    local_root: &Path,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(String),
) -> Result<Outcome, String> {
    let mut remote_root = job.remote_dir.trim().trim_end_matches('/').to_string();
    if remote_root.is_empty() {
        remote_root = conn.home();
    }
    if remote_root.is_empty() {
        remote_root = "/".into();
    }

    progress(tr("Comparing folders…").into());
    let mut local = Tree::default();
    walk_local(local_root, "", &mut local, cancel)?;
    let mut far = Tree::default();
    if let Err(e) = walk_remote(conn, &remote_root, "", &mut far, cancel) {
        if job.direction == Direction::Download {
            return Err(e);
        }
        // Uploading into a folder that isn't there yet: create it.
        mkdirs_remote(conn, &remote_root);
        conn.list(&remote_root).map_err(|_| e)?;
    }
    let (src, dst) = match job.direction {
        Direction::Upload => (&local, &far),
        Direction::Download => (&far, &local),
    };

    let mut state = load_state(&job.id);
    let mut files = HashMap::new();
    let mut out = Outcome::default();
    let mut made: BTreeSet<String> = dst.dirs.clone();

    // Folders first, so empty ones are copied too.
    for d in &src.dirs {
        if !made.contains(d) {
            if make_dir(job.direction, conn, local_root, &remote_root, d).is_ok() {
                made.insert(d.clone());
            }
        }
    }

    let total = src.files.len();
    for (i, (rel, &meta)) in src.files.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        if !needs_copy(meta, dst.files.get(rel), state.files.get(rel)) {
            out.unchanged += 1;
            files.insert(rel.clone(), meta);
            continue;
        }
        progress(format!("{}/{}  {rel}", i + 1, total));
        // A file in the way where a folder is needed (or the other way round) is reported as failed.
        let r = match job.direction {
            Direction::Upload => upload_one(conn, local_root, &remote_root, rel, meta, cancel),
            Direction::Download => download_one(conn, local_root, &remote_root, rel, meta, cancel),
        };
        match r {
            Ok(()) => {
                out.copied += 1;
                out.bytes += meta.0;
                files.insert(rel.clone(), meta);
            }
            Err(e) => {
                out.failed += 1;
                out.first_error.get_or_insert(format!("{rel}: {e}"));
            }
        }
    }
    if cancel.load(Ordering::Relaxed) {
        // Keep what was done so the next run carries on from here.
        state.files.extend(files);
        save_state(&job.id, &state);
        return Err(tr("Cancelled").into());
    }

    if job.delete_extra {
        for rel in dst.files.keys().filter(|r| !src.files.contains_key(*r)) {
            let r = match job.direction {
                Direction::Upload => conn.remove_file(&remote::join_remote(&remote_root, rel)).map_err(|e| e.to_string()),
                Direction::Download => trash_or_delete(&local_path(local_root, rel)),
            };
            match r {
                Ok(()) => out.deleted += 1,
                Err(e) => {
                    out.failed += 1;
                    out.first_error.get_or_insert(format!("{rel}: {e}"));
                }
            }
        }
        // Deepest folders first.
        let mut extra: Vec<&String> = dst.dirs.iter().filter(|d| !src.dirs.contains(*d)).collect();
        extra.sort_by_key(|d| std::cmp::Reverse(d.matches('/').count()));
        for rel in extra {
            let r = match job.direction {
                Direction::Upload => conn.remove_dir(&remote::join_remote(&remote_root, rel)).map_err(|e| e.to_string()),
                Direction::Download => fs::remove_dir(local_path(local_root, rel)).map_err(|e| e.to_string()),
            };
            if r.is_ok() {
                out.deleted += 1;
            }
        }
    }

    state.files = files;
    save_state(&job.id, &state);
    Ok(out)
}

/// Downloaded files that are replaced or removed go to the Recycle Bin when possible.
fn trash_or_delete(p: &Path) -> Result<(), String> {
    trash::delete(p).or_else(|_| fs::remove_file(p).map_err(|e| e.to_string()).map(|_| ())).map_err(|e| e.to_string())
}

fn mkdirs_remote(conn: &mut Remote, path: &str) {
    let mut cur = String::new();
    for part in path.split('/').filter(|p| !p.is_empty()) {
        cur = format!("{cur}/{part}");
        let _ = conn.mkdir(&cur);
    }
}

fn make_dir(dir: Direction, conn: &mut Remote, local_root: &Path, remote_root: &str, rel: &str) -> Result<(), String> {
    match dir {
        Direction::Upload => conn.mkdir(&remote::join_remote(remote_root, rel)).map_err(|e| e.to_string()),
        Direction::Download => fs::create_dir_all(local_path(local_root, rel)).map_err(|e| e.to_string()),
    }
}

fn upload_one(conn: &mut Remote, local_root: &Path, remote_root: &str, rel: &str, meta: (u64, i64), cancel: &AtomicBool) -> Result<(), String> {
    let src = local_path(local_root, rel);
    let dst = remote::join_remote(remote_root, rel);
    let mut f = fs::File::open(&src).map_err(|e| e.to_string())?;
    let mut limited = Limited { inner: &mut f, cancel };
    if !conn.upload(&mut limited, &dst, false, cancel, &mut |_| {}).map_err(|e| e.to_string())? {
        return Err(tr("Cancelled").into());
    }
    if meta.1 > 0 {
        let _ = conn.set_mtime(&dst, UNIX_EPOCH + Duration::from_secs(meta.1 as u64));
    }
    Ok(())
}

fn download_one(conn: &mut Remote, local_root: &Path, remote_root: &str, rel: &str, meta: (u64, i64), cancel: &AtomicBool) -> Result<(), String> {
    let src = remote::join_remote(remote_root, rel);
    let dst = local_path(local_root, rel);
    if let Some(d) = dst.parent() {
        fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    let part = dst.with_file_name(format!("{}{PART}", dst.file_name().unwrap_or_default().to_string_lossy()));
    let result = (|| {
        let mut f = fs::File::create(&part).map_err(|e| e.to_string())?;
        let ok = conn
            .download(&src, 0, &mut f, cancel, &mut |n| crate::limit::download().take(n, cancel))
            .map_err(|e| e.to_string())?;
        if !ok {
            return Err(tr("Cancelled").to_string());
        }
        if meta.1 > 0 {
            let _ = f.set_modified(UNIX_EPOCH + Duration::from_secs(meta.1 as u64));
        }
        drop(f);
        if dst.exists() {
            let _ = trash_or_delete(&dst);
        }
        fs::rename(&part, &dst).map_err(|e| e.to_string())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&part);
    }
    result
}

/// Applies the upload speed limit from Options while reading a file.
struct Limited<'a> {
    inner: &'a mut fs::File,
    cancel: &'a AtomicBool,
}

impl std::io::Read for Limited<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        crate::limit::upload().take(n as u64, self.cancel);
        Ok(n)
    }
}

// ---------------------------------------------------------------------------
// Windows Task Scheduler
// ---------------------------------------------------------------------------

fn task_name(job: &SyncJob) -> String {
    format!("PuirkleFTP\\Sync {}", job.id)
}

#[cfg(windows)]
fn schtasks(args: &[String]) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let out = std::process::Command::new("schtasks")
        .args(args)
        .creation_flags(0x0800_0000) // no console window
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if msg.is_empty() { String::from_utf8_lossy(&out.stdout).trim().to_string() } else { msg })
    }
}

/// The schtasks /SC and /MO values for "every N minutes".
fn schedule_args(minutes: u32) -> (&'static str, u32) {
    let m = minutes.max(1);
    if m % 1440 == 0 {
        ("DAILY", (m / 1440).min(365))
    } else if m % 60 == 0 && m < 1440 {
        ("HOURLY", m / 60)
    } else {
        ("MINUTE", m.min(1439))
    }
}

/// Create or update the Task Scheduler entry for a job (runs as this Windows user, while signed in).
#[cfg(windows)]
pub fn install_task(job: &SyncJob) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let (sc, mo) = schedule_args(job.every_minutes);
    schtasks(&[
        "/Create".into(),
        "/F".into(),
        "/TN".into(),
        task_name(job),
        "/TR".into(),
        format!("\"{}\" --sync {}", exe.display(), job.id),
        "/SC".into(),
        sc.into(),
        "/MO".into(),
        mo.to_string(),
    ])
}

#[cfg(windows)]
pub fn remove_task(job: &SyncJob) {
    let _ = schtasks(&["/Delete".into(), "/F".into(), "/TN".into(), task_name(job)]);
}

#[cfg(not(windows))]
pub fn install_task(_: &SyncJob) -> Result<(), String> {
    Err("Only on Windows".into())
}

#[cfg(not(windows))]
pub fn remove_task(_: &SyncJob) {}

/// `PuirkleFTP.exe --sync <id>`: run one job without a window (Task Scheduler).
pub fn run_headless(id: &str) -> i32 {
    let settings = crate::sites::load_settings();
    crate::i18n::set(settings.language);
    crate::net::set_proxy(&settings.proxy);
    crate::limit::download().set_rate(settings.limit_down_kb * 1024);
    crate::limit::upload().set_rate(settings.limit_up_kb * 1024);
    let Some(job) = load_jobs().into_iter().find(|j| j.id == id) else {
        write_log(&format!("[{id}] no such sync job"));
        return 2;
    };
    let sites = crate::sites::load();
    let cancel = AtomicBool::new(false);
    let r = run(&job, &sites, &cancel, &mut |_| {});
    finish(&job, &r);
    i32::from(r.is_err())
}

/// Record and log the result of a run.
fn finish(job: &SyncJob, r: &Result<Outcome, String>) -> String {
    let mut st = load_state(&job.id);
    st.last_run = Some(now_secs());
    st.last_ok = r.as_ref().is_ok_and(|o| o.failed == 0);
    st.last_result = match r {
        Ok(o) => o.summary(),
        Err(e) => e.clone(),
    };
    save_state(&job.id, &st);
    write_log(&format!("[{}] {}", job.name, st.last_result));
    st.last_result
}

// ---------------------------------------------------------------------------
// Window
// ---------------------------------------------------------------------------

struct Running {
    id: String,
    cancel: Arc<AtomicBool>,
    rx: Receiver<Msg>,
    status: String,
}

enum Msg {
    Progress(String),
    Done(bool, String),
}

/// The "Folder sync" window and the while-open scheduler.
pub struct SyncManager {
    pub open: bool,
    jobs: Vec<SyncJob>,
    states: HashMap<String, JobState>,
    sel: Option<usize>,
    edit: SyncJob,
    running: Vec<Running>,
    last_check: std::time::Instant,
    started: HashMap<String, i64>,
}

impl SyncManager {
    pub fn new() -> Self {
        let jobs = load_jobs();
        let states = jobs.iter().map(|j| (j.id.clone(), load_state(&j.id))).collect();
        Self {
            open: false,
            jobs,
            states,
            sel: None,
            edit: SyncJob::default(),
            running: Vec::new(),
            last_check: std::time::Instant::now(),
            started: HashMap::new(),
        }
    }

    fn is_running(&self, id: &str) -> bool {
        self.running.iter().any(|r| r.id == id)
    }

    fn start(&mut self, job: SyncJob, sites: &[Site], ctx: &egui::Context) {
        if self.is_running(&job.id) {
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = channel();
        let sites = sites.to_vec();
        let c = cancel.clone();
        let ctx = ctx.clone();
        self.started.insert(job.id.clone(), now_secs());
        self.running.push(Running { id: job.id.clone(), cancel, rx, status: tr("Starting…").into() });
        std::thread::spawn(move || {
            let tx2 = tx.clone();
            let ctx2 = ctx.clone();
            let r = run(&job, &sites, &c, &mut |s| {
                let _ = tx2.send(Msg::Progress(s));
                ctx2.request_repaint();
            });
            let ok = r.as_ref().is_ok_and(|o| o.failed == 0);
            let text = finish(&job, &r);
            let _ = tx.send(Msg::Done(ok, format!("{}: {text}", job.name)));
            ctx.request_repaint();
        });
    }

    /// Call every frame. Returns finished runs as (ok, message) for the log.
    pub fn tick(&mut self, ctx: &egui::Context, sites: &[Site]) -> Vec<(bool, String)> {
        let mut done = Vec::new();
        let mut finished = Vec::new();
        for (i, r) in self.running.iter_mut().enumerate() {
            while let Ok(m) = r.rx.try_recv() {
                match m {
                    Msg::Progress(s) => r.status = s,
                    Msg::Done(ok, s) => {
                        done.push((ok, s));
                        finished.push(i);
                    }
                }
            }
        }
        for i in finished.into_iter().rev() {
            let r = self.running.remove(i);
            self.states.insert(r.id.clone(), load_state(&r.id));
        }
        if !self.running.is_empty() {
            ctx.request_repaint_after(Duration::from_millis(500));
        }

        // While-open schedule: check twice a minute.
        if self.last_check.elapsed() >= Duration::from_secs(30) {
            self.last_check = std::time::Instant::now();
            let now = now_secs();
            let due: Vec<SyncJob> = self
                .jobs
                .iter()
                .filter(|j| j.schedule == Schedule::WhileOpen && j.every_minutes > 0)
                .filter(|j| {
                    let last = self.states.get(&j.id).and_then(|s| s.last_run).unwrap_or(0).max(*self.started.get(&j.id).unwrap_or(&0));
                    now - last >= i64::from(j.every_minutes) * 60
                })
                .cloned()
                .collect();
            for j in due {
                self.start(j, sites, ctx);
            }
        }
        ctx.request_repaint_after(Duration::from_secs(30));
        done
    }

    /// Draw the window. Returns messages for the log as (ok, text).
    pub fn ui(&mut self, ctx: &egui::Context, sites: &[Site]) -> Vec<(bool, String)> {
        let mut msgs = Vec::new();
        if !self.open {
            return msgs;
        }
        let mut open = true;
        let mut pick = None;
        let mut new_job = false;
        let mut save = false;
        let mut delete = false;
        let mut run_now: Option<SyncJob> = None;
        let mut stop: Option<String> = None;
        let mut browse_local = false;

        egui::Window::new(tr("🔁 Folder sync"))
            .open(&mut open)
            .collapsible(false)
            .default_width(720.0)
            .show(ctx, |ui| {
                ui.horizontal_top(|ui| {
                    // Job list
                    ui.vertical(|ui| {
                        ui.set_width(250.0);
                        ui.label(RichText::new(tr("Sync jobs")).strong());
                        egui::Frame::none().fill(crate::theme::deep_bg()).rounding(6.0).inner_margin(6.0).show(ui, |ui| {
                            egui::ScrollArea::vertical().max_height(300.0).min_scrolled_height(220.0).auto_shrink([false, false]).show(ui, |ui| {
                                if self.jobs.is_empty() {
                                    ui.label(RichText::new(tr("No sync jobs yet.")).color(crate::theme::muted()));
                                }
                                for (i, j) in self.jobs.iter().enumerate() {
                                    let arrow = if j.direction == Direction::Upload { "⬆" } else { "⬇" };
                                    let st = self.states.get(&j.id);
                                    let dot = if self.is_running(&j.id) {
                                        RichText::new("⟳").color(crate::theme::ACCENT)
                                    } else {
                                        match st.and_then(|s| s.last_run.map(|_| s.last_ok)) {
                                            Some(true) => RichText::new("●").color(crate::theme::ok()),
                                            Some(false) => RichText::new("●").color(crate::theme::err()),
                                            None => RichText::new("○").color(crate::theme::muted()),
                                        }
                                    };
                                    ui.horizontal(|ui| {
                                        ui.label(dot);
                                        if ui.selectable_label(self.sel == Some(i), format!("{arrow} {}", j.name)).clicked() {
                                            pick = Some(i);
                                        }
                                    });
                                }
                            });
                        });
                        ui.horizontal(|ui| {
                            if ui.button(tr("➕ New job")).clicked() {
                                new_job = true;
                            }
                            if ui.add_enabled(self.sel.is_some(), egui::Button::new(tr("🗑 Delete"))).clicked() {
                                delete = true;
                            }
                        });
                    });
                    ui.separator();

                    // Editor
                    ui.vertical(|ui| {
                        let e = &mut self.edit;
                        egui::Grid::new("sync_edit").num_columns(2).spacing([10.0, 8.0]).show(ui, |ui| {
                            ui.label(tr("Name"));
                            ui.add(egui::TextEdit::singleline(&mut e.name).desired_width(300.0).hint_text(tr("e.g. Website backup")));
                            ui.end_row();

                            ui.label(tr("Server"));
                            egui::ComboBox::from_id_salt("sync_site")
                                .width(300.0)
                                .selected_text(if e.site.is_empty() { tr("(choose a saved site)").to_string() } else { e.site.clone() })
                                .show_ui(ui, |ui| {
                                    for s in sites {
                                        let n = if s.name.is_empty() { s.display_name() } else { s.name.clone() };
                                        ui.selectable_value(&mut e.site, n.clone(), n);
                                    }
                                });
                            ui.end_row();

                            ui.label(tr("Direction"));
                            ui.horizontal(|ui| {
                                ui.radio_value(&mut e.direction, Direction::Upload, tr("⬆ This computer → server"));
                                ui.radio_value(&mut e.direction, Direction::Download, tr("⬇ Server → this computer"));
                            });
                            ui.end_row();

                            ui.label(tr("Folder on this computer"));
                            ui.horizontal(|ui| {
                                ui.add(egui::TextEdit::singleline(&mut e.local_dir).desired_width(260.0));
                                if ui.button("📂").on_hover_text(tr("Browse…")).clicked() {
                                    browse_local = true;
                                }
                            });
                            ui.end_row();

                            ui.label(tr("Folder on the server"));
                            ui.add(egui::TextEdit::singleline(&mut e.remote_dir).desired_width(300.0).hint_text(tr("/ (empty = the server's start folder)")));
                            ui.end_row();

                            ui.label("");
                            ui.checkbox(&mut e.delete_extra, tr("Also delete files that were removed from the source"));
                            ui.end_row();

                            ui.label(tr("When"));
                            ui.vertical(|ui| {
                                ui.radio_value(&mut e.schedule, Schedule::Manual, tr("Only when I press Run now"));
                                ui.radio_value(&mut e.schedule, Schedule::WhileOpen, tr("Automatically while PuirkleFTP is open"));
                                ui.radio_value(&mut e.schedule, Schedule::Windows, tr("Automatically with Windows Task Scheduler (also when PuirkleFTP is closed)"));
                                if e.schedule != Schedule::Manual {
                                    ui.horizontal(|ui| {
                                        ui.label(tr("Every"));
                                        ui.add(egui::DragValue::new(&mut e.every_minutes).range(1..=10080).speed(1));
                                        ui.label(tr("minutes"));
                                    });
                                }
                            });
                            ui.end_row();
                        });
                        if e.delete_extra {
                            ui.label(RichText::new(tr("⚠ Files on the receiving side that are not in the source will be deleted.")).color(crate::theme::warn()));
                        }
                        if e.schedule == Schedule::Windows {
                            ui.label(
                                RichText::new(tr("Runs as your Windows account while you are signed in. Results are written to sync.log in the PuirkleFTP settings folder."))
                                    .small()
                                    .color(crate::theme::muted()),
                            );
                        }
                        ui.add_space(6.0);
                        let id = self.edit.id.clone();
                        let saved = self.jobs.iter().any(|j| j.id == id);
                        let st = self.states.get(&id);
                        if let Some(r) = self.running.iter().find(|r| r.id == id) {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(&r.status);
                            });
                        } else if let Some(st) = st.filter(|s| s.last_run.is_some()) {
                            let when = chrono::DateTime::from_timestamp(st.last_run.unwrap_or(0), 0)
                                .map(|t| t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string())
                                .unwrap_or_default();
                            let col = if st.last_ok { crate::theme::ok() } else { crate::theme::err() };
                            ui.label(RichText::new(trf("Last run {}: {}", &[&when, &st.last_result])).color(col));
                        }
                        ui.horizontal(|ui| {
                            if ui.add(crate::theme::accent_button(tr("💾 Save"))).clicked() {
                                save = true;
                            }
                            let running = self.is_running(&id);
                            if running {
                                if ui.button(tr("⏹ Stop")).clicked() {
                                    stop = Some(id.clone());
                                }
                            } else if ui.add_enabled(saved, egui::Button::new(tr("▶ Run now"))).on_disabled_hover_text(tr("Save the job first")).clicked() {
                                run_now = self.jobs.iter().find(|j| j.id == id).cloned();
                            }
                        });
                    });
                });
            });

        if browse_local {
            if let Some(d) = rfd::FileDialog::new().pick_folder() {
                self.edit.local_dir = d.display().to_string();
            }
        }
        if let Some(i) = pick {
            self.sel = Some(i);
            self.edit = self.jobs[i].clone();
        }
        if new_job {
            self.sel = None;
            self.edit = SyncJob { site: sites.first().map(|s| if s.name.is_empty() { s.display_name() } else { s.name.clone() }).unwrap_or_default(), ..Default::default() };
        }
        if delete {
            if let Some(i) = self.sel.take() {
                let j = self.jobs.remove(i);
                if j.schedule == Schedule::Windows {
                    remove_task(&j);
                }
                if let Some(r) = self.running.iter().find(|r| r.id == j.id) {
                    r.cancel.store(true, Ordering::Relaxed);
                }
                forget_state(&j.id);
                self.states.remove(&j.id);
                self.edit = SyncJob::default();
                match save_jobs(&self.jobs) {
                    Ok(()) => msgs.push((true, trf("Sync job \"{}\" deleted", &[&j.name]))),
                    Err(e) => msgs.push((false, e)),
                }
            }
        }
        if save {
            msgs.extend(self.save_edit());
        }
        if let Some(id) = stop {
            if let Some(r) = self.running.iter().find(|r| r.id == id) {
                r.cancel.store(true, Ordering::Relaxed);
            }
        }
        if let Some(j) = run_now {
            msgs.push((true, trf("Sync \"{}\" started", &[&j.name])));
            self.start(j, sites, ctx);
        }
        self.open = open;
        msgs
    }

    fn save_edit(&mut self) -> Vec<(bool, String)> {
        let mut e = self.edit.clone();
        e.name = e.name.trim().to_string();
        e.local_dir = e.local_dir.trim().to_string();
        e.remote_dir = e.remote_dir.trim().to_string();
        if e.name.is_empty() {
            e.name = format!("{} ⇄ {}", e.site, if e.remote_dir.is_empty() { "/" } else { &e.remote_dir });
        }
        if e.site.is_empty() {
            return vec![(false, tr("Choose a server for the sync job").into())];
        }
        if e.local_dir.is_empty() {
            return vec![(false, tr("Choose a folder on this computer").into())];
        }
        e.every_minutes = e.every_minutes.max(1);
        let old = self.jobs.iter().position(|j| j.id == e.id);
        // Old job was in Task Scheduler and no longer is: remove the task.
        if let Some(i) = old {
            if self.jobs[i].schedule == Schedule::Windows && e.schedule != Schedule::Windows {
                remove_task(&self.jobs[i]);
            }
            // A different folder pair is a different sync: forget what was copied.
            let o = &self.jobs[i];
            if o.local_dir != e.local_dir || o.remote_dir != e.remote_dir || o.site != e.site || o.direction != e.direction {
                forget_state(&e.id);
                self.states.remove(&e.id);
            }
        }
        let mut msgs = Vec::new();
        if e.schedule == Schedule::Windows {
            match install_task(&e) {
                Ok(()) => msgs.push((true, trf("Windows Task Scheduler will run \"{}\" every {} minutes", &[&e.name, &e.every_minutes]))),
                Err(err) => {
                    msgs.push((false, trf("Could not add the task to Windows Task Scheduler: {}", &[&err])));
                    e.schedule = Schedule::Manual;
                }
            }
        }
        match old {
            Some(i) => self.jobs[i] = e.clone(),
            None => {
                self.jobs.push(e.clone());
                self.sel = Some(self.jobs.len() - 1);
            }
        }
        self.edit = e.clone();
        match save_jobs(&self.jobs) {
            Ok(()) => msgs.push((true, trf("Sync job \"{}\" saved", &[&e.name]))),
            Err(err) => msgs.push((false, err)),
        }
        msgs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decides_what_to_copy() {
        let src = (100, 50);
        assert!(needs_copy(src, None, None), "missing on the other side");
        assert!(needs_copy(src, Some(&(99, 50)), Some(&src)), "size differs");
        assert!(!needs_copy(src, Some(&(100, 7)), Some(&src)), "copied before and unchanged");
        assert!(needs_copy(src, Some(&(100, 7)), Some(&(100, 40))), "source changed since last copy");
        assert!(!needs_copy(src, Some(&(100, 7)), None), "first run, same size: leave it");
    }

    #[test]
    fn task_schedule() {
        assert_eq!(schedule_args(15), ("MINUTE", 15));
        assert_eq!(schedule_args(120), ("HOURLY", 2));
        assert_eq!(schedule_args(1440), ("DAILY", 1));
        assert_eq!(schedule_args(0), ("MINUTE", 1));
        assert_eq!(schedule_args(90), ("MINUTE", 90));
    }

    /// `PUIRKLE_TEST_FTP=127.0.0.1:2121:user:pass cargo test sync_live -- --ignored`
    #[test]
    #[ignore]
    fn sync_live() {
        use crate::model::Protocol;
        let spec = std::env::var("PUIRKLE_TEST_FTP").expect("set PUIRKLE_TEST_FTP");
        let p: Vec<&str> = spec.splitn(4, ':').collect();
        let proto = match std::env::var("PUIRKLE_TEST_PROTO").as_deref() {
            Ok("sftp") => Protocol::Sftp,
            Ok("ftps-insecure") => Protocol::FtpsInsecure,
            Ok("auto") => Protocol::Auto,
            _ => Protocol::Ftp,
        };
        let site = Site { host: p[0].into(), port: p[1].parse().unwrap(), user: p[2].into(), password: p[3].into(), protocol: proto, ..Default::default() };
        let (mut c, _) = remote::connect(&site).expect("connect");
        let home = c.home();
        let tag = new_id();
        let remote_dir = remote::join_remote(&home, &format!("sync_{tag}"));
        let tmp = std::env::temp_dir().join(format!("puirkle-synclive-{tag}"));
        let src = tmp.join("src");
        fs::create_dir_all(src.join("sub/deeper")).unwrap();
        fs::create_dir_all(src.join("empty")).unwrap();
        fs::write(src.join("a.txt"), b"alpha").unwrap();
        fs::write(src.join("sub/b.txt"), b"bravo bravo").unwrap();
        fs::write(src.join("sub/deeper/c.bin"), vec![7u8; 300_000]).unwrap();
        let no = AtomicBool::new(false);
        let mut job = SyncJob { local_dir: src.display().to_string(), remote_dir: remote_dir.clone(), delete_extra: true, ..Default::default() };

        // First upload creates the folder and copies everything.
        let o = run_on(&job, &mut c, &src, &no, &mut |_| {}).expect("upload 1");
        assert_eq!((o.copied, o.failed), (3, 0), "{o:?}");
        // Nothing changed: nothing copied.
        let o = run_on(&job, &mut c, &src, &no, &mut |_| {}).expect("upload 2");
        assert_eq!((o.copied, o.unchanged), (0, 3), "{o:?}");
        // Change one file (same size, newer date), add one, remove one.
        std::thread::sleep(Duration::from_millis(1100));
        fs::write(src.join("a.txt"), b"ALPHA").unwrap();
        fs::write(src.join("new.txt"), b"n").unwrap();
        fs::remove_file(src.join("sub/b.txt")).unwrap();
        let o = run_on(&job, &mut c, &src, &no, &mut |_| {}).expect("upload 3");
        assert_eq!((o.copied, o.deleted, o.failed), (2, 1, 0), "{o:?}");

        // Download into an empty folder gives the same files.
        let dst = tmp.join("dst");
        fs::create_dir_all(&dst).unwrap();
        forget_state(&job.id);
        job.direction = Direction::Download;
        let o = run_on(&job, &mut c, &dst, &no, &mut |_| {}).expect("download");
        assert_eq!((o.copied, o.failed), (3, 0), "{o:?}");
        assert_eq!(fs::read(dst.join("a.txt")).unwrap(), b"ALPHA");
        assert_eq!(fs::read(dst.join("sub/deeper/c.bin")).unwrap().len(), 300_000);
        assert!(dst.join("empty").is_dir());
        assert!(!dst.join("sub/b.txt").exists());

        forget_state(&job.id);
        c.remove_tree(&remote_dir).expect("cleanup");
        c.quit();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn walks_local_folders() {
        let root = std::env::temp_dir().join(format!("puirkle-sync-{}", new_id()));
        fs::create_dir_all(root.join("a/b")).unwrap();
        fs::create_dir_all(root.join("empty")).unwrap();
        fs::write(root.join("top.txt"), b"hi").unwrap();
        fs::write(root.join("a/b/deep.txt"), b"hello").unwrap();
        fs::write(root.join("a/half.bin.puirkle-part"), b"x").unwrap();
        let mut t = Tree::default();
        walk_local(&root, "", &mut t, &AtomicBool::new(false)).unwrap();
        let _ = fs::remove_dir_all(&root);
        assert_eq!(t.files.keys().cloned().collect::<Vec<_>>(), vec!["a/b/deep.txt", "top.txt"]);
        assert_eq!(t.files["a/b/deep.txt"].0, 5);
        assert_eq!(t.dirs.iter().cloned().collect::<Vec<_>>(), vec!["a", "a/b", "empty"]);
    }
}

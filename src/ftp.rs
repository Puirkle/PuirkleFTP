//! Background workers, each with its own connection:
//!
//! * the **browse** worker lists folders and does quick operations
//!   (mkdir / rename / delete / search / permissions), so the UI never freezes;
//! * the **transfer pool** runs the upload / download queue with several
//!   connections at once, so browsing keeps working while big files are moving.
//!
//! Both work the same for FTP, FTPS and SFTP via [`Remote`].

use crate::model::{ExistsAction, FileEntry, Site};
pub use crate::remote::{file_name_of, join_remote, parent_remote};
use crate::remote::{connect, RResult, Remote};
use std::fs;
use std::io::{self, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Browse worker
// ---------------------------------------------------------------------------

pub enum BrowseCmd {
    Connect(Site),
    Disconnect,
    List(String),
    /// List a folder for the directory tree only (does not change the file list).
    Peek(String),
    Mkdir(String),
    /// (full path, is_dir)
    Delete(Vec<(String, bool)>),
    Rename { from: String, to: String },
    /// Find files and folders under `root` whose name matches `pattern`.
    Search { root: String, pattern: String, cancel: Arc<AtomicBool> },
    /// Change permissions, e.g. mode 0o644. With `recursive`, also everything inside folders.
    Chmod { items: Vec<(String, bool)>, mode: u32, recursive: bool },
}

pub enum BrowseEvent {
    Connected { messages: Vec<String> },
    Disconnected,
    Listing { path: String, entries: Vec<FileEntry> },
    /// Sub-folders of `path`, for the directory tree.
    Children { path: String, dirs: Vec<String> },
    /// Search results so far (full path, entry).
    SearchHits(Vec<(String, FileEntry)>),
    SearchDone { searched: usize, cancelled: bool },
    Info(String),
    Success(String),
    Error(String),
}

pub fn spawn_browse(ctx: eframe::egui::Context) -> (Sender<BrowseCmd>, Receiver<BrowseEvent>) {
    let (cmd_tx, cmd_rx) = channel();
    let (ev_tx, ev_rx) = channel();
    thread::Builder::new()
        .name("browse".into())
        .spawn(move || {
            BrowseWorker {
                site: None,
                conn: None,
                cwd: "/".into(),
                tx: ev_tx,
                ctx,
            }
            .run(cmd_rx)
        })
        .expect("spawn browse thread");
    (cmd_tx, ev_rx)
}

struct BrowseWorker {
    site: Option<Site>,
    conn: Option<Remote>,
    cwd: String,
    tx: Sender<BrowseEvent>,
    ctx: eframe::egui::Context,
}

impl BrowseWorker {
    fn send(&self, ev: BrowseEvent) {
        let _ = self.tx.send(ev);
        self.ctx.request_repaint();
    }

    fn ensure(&mut self) -> Result<&mut Remote, String> {
        if self.conn.is_none() {
            let site = self.site.as_ref().ok_or_else(|| "Not connected".to_string())?;
            let (c, _) = connect(site)?;
            self.conn = Some(c);
            self.send(BrowseEvent::Info("Reconnected to server".into()));
        }
        Ok(self.conn.as_mut().expect("connection present"))
    }

    /// Run an operation, transparently reconnecting once if the server dropped us.
    fn run_op<T>(&mut self, mut op: impl FnMut(&mut Remote) -> RResult<T>) -> Result<T, String> {
        let mut last = String::from("Not connected");
        for attempt in 0..2 {
            let c = self.ensure()?;
            match op(c) {
                Ok(v) => return Ok(v),
                Err(e) => {
                    last = e.msg;
                    if e.fatal {
                        self.conn = None;
                        if attempt == 0 {
                            continue;
                        }
                    }
                    return Err(last);
                }
            }
        }
        Err(last)
    }

    fn list(&mut self, path: String) {
        match self.run_op(|c| c.list(&path)) {
            Ok((p, entries)) => {
                self.cwd = p.clone();
                self.send(BrowseEvent::Listing { path: p, entries });
            }
            Err(e) => self.send(BrowseEvent::Error(format!("Cannot open \"{path}\": {e}"))),
        }
    }

    fn refresh(&mut self) {
        let cwd = self.cwd.clone();
        self.list(cwd);
    }

    fn report(&self, r: Result<(), String>, ok: String, what: &str) {
        match r {
            Ok(()) => self.send(BrowseEvent::Success(ok)),
            Err(e) => self.send(BrowseEvent::Error(format!("{what}: {e}"))),
        }
    }

    fn close(&mut self) {
        if let Some(c) = self.conn.take() {
            c.quit();
        }
    }

    /// Walk folders below `root`, reporting matches in small batches.
    fn search(&mut self, root: String, pattern: String, cancel: Arc<AtomicBool>) {
        let mut todo = vec![root];
        let mut hits = Vec::new();
        let mut searched = 0usize;
        let mut last = Instant::now();
        while let Some(dir) = todo.pop() {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let Ok((_, entries)) = self.run_op(|c| c.list(&dir)) else { continue };
            searched += 1;
            for e in entries {
                let path = join_remote(&dir, &e.name);
                if e.is_dir && !e.is_link {
                    todo.push(path.clone());
                }
                if name_matches(&pattern, &e.name) {
                    hits.push((path, e));
                }
            }
            if !hits.is_empty() && last.elapsed() > Duration::from_millis(250) {
                last = Instant::now();
                self.send(BrowseEvent::SearchHits(std::mem::take(&mut hits)));
            }
        }
        if !hits.is_empty() {
            self.send(BrowseEvent::SearchHits(hits));
        }
        self.send(BrowseEvent::SearchDone { searched, cancelled: cancel.load(Ordering::Relaxed) });
    }

    fn chmod_tree(&mut self, path: &str, is_dir: bool, mode: u32, recursive: bool) -> Result<usize, String> {
        let mut n = 0;
        if is_dir && recursive {
            let (_, entries) = self.run_op(|c| c.list(path))?;
            for e in entries {
                let child = join_remote(path, &e.name);
                n += self.chmod_tree(&child, e.is_dir && !e.is_link, mode, true)?;
            }
        }
        self.run_op(|c| c.chmod(path, mode))?;
        Ok(n + 1)
    }

    fn run(mut self, rx: Receiver<BrowseCmd>) {
        loop {
            // Wake up now and then to keep an idle connection from being closed by the server.
            let cmd = match rx.recv_timeout(Duration::from_secs(40)) {
                Ok(c) => c,
                Err(RecvTimeoutError::Timeout) => {
                    if let Some(c) = self.conn.as_mut() {
                        if c.noop().is_err() {
                            // It died; quietly reconnect next time it's needed.
                            self.conn = None;
                        }
                    }
                    continue;
                }
                Err(RecvTimeoutError::Disconnected) => break,
            };
            match cmd {
                BrowseCmd::Connect(site) => {
                    self.close();
                    self.send(BrowseEvent::Info(format!(
                        "Connecting to {}:{} ({})…",
                        site.host,
                        site.port,
                        site.protocol.label()
                    )));
                    match connect(&site) {
                        Ok((mut c, info)) => {
                            let start = if site.remote_dir.trim().is_empty() {
                                c.home()
                            } else {
                                site.remote_dir.trim().to_string()
                            };
                            self.conn = Some(c);
                            self.site = Some(site);
                            self.send(BrowseEvent::Connected { messages: info.messages });
                            self.list(start);
                        }
                        Err(e) => {
                            self.site = None;
                            self.send(BrowseEvent::Error(e));
                            self.send(BrowseEvent::Disconnected);
                        }
                    }
                }
                BrowseCmd::Disconnect => {
                    self.close();
                    self.site = None;
                    self.send(BrowseEvent::Disconnected);
                }
                BrowseCmd::List(p) => self.list(p),
                BrowseCmd::Peek(p) => {
                    if let Ok((path, entries)) = self.run_op(|c| c.list(&p)) {
                        let dirs = entries.into_iter().filter(|e| e.is_dir).map(|e| e.name).collect();
                        self.send(BrowseEvent::Children { path, dirs });
                    }
                }
                BrowseCmd::Mkdir(p) => {
                    let r = self.run_op(|c| c.mkdir(&p));
                    self.report(r, format!("Created folder {p}"), "Could not create folder");
                    self.refresh();
                }
                BrowseCmd::Delete(items) => {
                    for (p, is_dir) in items {
                        let r = if is_dir {
                            self.run_op(|c| c.remove_tree(&p))
                        } else {
                            self.run_op(|c| c.remove_file(&p))
                        };
                        self.report(r, format!("Deleted {p}"), &format!("Could not delete {p}"));
                    }
                    self.refresh();
                }
                BrowseCmd::Rename { from, to } => {
                    let r = self.run_op(|c| c.rename(&from, &to));
                    self.report(r, format!("Renamed {from} → {to}"), "Could not rename");
                    self.refresh();
                }
                BrowseCmd::Search { root, pattern, cancel } => self.search(root, pattern, cancel),
                BrowseCmd::Chmod { items, mode, recursive } => {
                    let mut total = 0;
                    for (p, is_dir) in items {
                        match self.chmod_tree(&p, is_dir, mode, recursive) {
                            Ok(n) => total += n,
                            Err(e) => self.send(BrowseEvent::Error(format!("Could not change permissions of {p}: {e}"))),
                        }
                    }
                    if total > 0 {
                        self.send(BrowseEvent::Success(format!(
                            "Permissions set to {mode:03o} on {total} item(s)"
                        )));
                    }
                    self.refresh();
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Transfer pool
// ---------------------------------------------------------------------------
//
// Each server tab has a pool of up to N workers, each with its own connection.
// A queued job (file or folder) is first *planned* (folders are listed), then
// every file in it becomes its own piece of work, so the files of one big folder
// are copied in parallel too.

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Direction {
    Upload,
    Download,
}

pub struct Job {
    pub id: u64,
    pub direction: Direction,
    pub local: PathBuf,
    pub remote: String,
    pub is_dir: bool,
    /// Always overwrite without asking (used for "open / edit" temp downloads).
    pub force_overwrite: bool,
    pub cancel: Arc<AtomicBool>,
}

/// The user's answer to [`TransferEvent::AskExists`].
pub struct ExistsAnswer {
    pub action: ExistsAction,
    /// Use this answer for every other file too (until changed in settings).
    pub always: bool,
}

pub enum TransferEvent {
    Started { id: u64 },
    Progress { id: u64, done: u64, total: u64, current: String, index: usize, count: usize },
    /// The target already exists: a worker waits for [`TransferShared::answer`] with `ask`.
    AskExists { ask: u64, id: u64, direction: Direction, target: String, source_size: u64, target_size: u64 },
    /// A question is no longer needed (answered by an "always" choice elsewhere, or cancelled).
    AskClosed { ask: u64 },
    /// The user ticked "always" in the ask dialog.
    ExistsDefaultChanged(ExistsAction),
    Finished { id: u64, direction: Direction, files: usize, skipped: usize },
    Failed { id: u64, error: String },
    Cancelled { id: u64 },
}

/// Settings and channels shared by every pool (every tab).
pub struct TransferShared {
    exists: Mutex<ExistsAction>,
    parallel: AtomicUsize,
    preserve_times: AtomicBool,
    answers: Mutex<HashMap<u64, ExistsAnswer>>,
    next_ask: AtomicU64,
    events: Mutex<Sender<TransferEvent>>,
    ctx: eframe::egui::Context,
}

impl TransferShared {
    pub fn new(ctx: eframe::egui::Context) -> (Arc<Self>, Receiver<TransferEvent>) {
        let (tx, rx) = channel();
        let s = TransferShared {
            exists: Mutex::new(ExistsAction::Ask),
            parallel: AtomicUsize::new(2),
            preserve_times: AtomicBool::new(true),
            answers: Mutex::new(HashMap::new()),
            next_ask: AtomicU64::new(1),
            events: Mutex::new(tx),
            ctx,
        };
        (Arc::new(s), rx)
    }

    pub fn set_exists(&self, a: ExistsAction) {
        *lock(&self.exists) = a;
    }

    fn exists(&self) -> ExistsAction {
        *lock(&self.exists)
    }

    /// How many files may be copied at the same time (per server tab).
    pub fn set_parallel(&self, n: usize) {
        self.parallel.store(n.clamp(1, 10), Ordering::Relaxed);
    }

    pub fn set_preserve_times(&self, on: bool) {
        self.preserve_times.store(on, Ordering::Relaxed);
    }

    pub fn answer(&self, ask: u64, a: ExistsAnswer) {
        lock(&self.answers).insert(ask, a);
    }

    fn send(&self, ev: TransferEvent) {
        let _ = lock(&self.events).send(ev);
        self.ctx.request_repaint();
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The transfer workers for one server tab.
pub struct TransferPool {
    inner: Arc<PoolInner>,
}

struct PoolInner {
    shared: Arc<TransferShared>,
    /// (generation, site): workers reconnect when the generation changes.
    site: Mutex<(u64, Option<Site>)>,
    queue: Mutex<PoolQueue>,
    cv: Condvar,
}

#[derive(Default)]
struct PoolQueue {
    work: VecDeque<Work>,
    workers: usize,
    closed: bool,
}

enum Work {
    Plan(Arc<Job>),
    File(Arc<JobRun>, usize),
}

/// A job that has been planned and whose files are being copied.
struct JobRun {
    job: Arc<Job>,
    files: Vec<FileTask>,
    total: u64,
    done: AtomicU64,
    finished: AtomicUsize,
    ok: AtomicUsize,
    skipped: AtomicUsize,
    errors: Mutex<Vec<String>>,
}

impl TransferPool {
    pub fn new(shared: Arc<TransferShared>) -> Self {
        TransferPool {
            inner: Arc::new(PoolInner {
                shared,
                site: Mutex::new((0, None)),
                queue: Mutex::new(PoolQueue::default()),
                cv: Condvar::new(),
            }),
        }
    }

    pub fn set_site(&self, site: Option<Site>) {
        let mut s = lock(&self.inner.site);
        s.0 += 1;
        s.1 = site;
    }

    pub fn run(&self, job: Job) {
        let mut q = lock(&self.inner.queue);
        q.work.push_back(Work::Plan(Arc::new(job)));
        let want = self.inner.shared.parallel.load(Ordering::Relaxed).max(1);
        while q.workers < want {
            let idx = q.workers;
            q.workers += 1;
            let inner = self.inner.clone();
            let _ = thread::Builder::new().name(format!("transfer-{idx}")).spawn(move || {
                Worker { idx, inner, conn: None, gen: 0 }.run()
            });
        }
        drop(q);
        self.inner.cv.notify_all();
    }
}

impl Drop for TransferPool {
    fn drop(&mut self) {
        lock(&self.inner.queue).closed = true;
        self.inner.cv.notify_all();
    }
}

#[derive(Clone)]
struct FileTask {
    local: PathBuf,
    remote: String,
    size: u64,
}

#[derive(Default)]
struct Plan {
    /// (local dir, remote dir) to create before copying files.
    dirs: Vec<(PathBuf, String)>,
    files: Vec<FileTask>,
}

/// What to do with one file after checking whether the target exists.
enum Decision {
    Copy { offset: u64 },
    Skip,
    Cancel,
}

struct Worker {
    idx: usize,
    inner: Arc<PoolInner>,
    conn: Option<Remote>,
    gen: u64,
}

impl Worker {
    fn shared(&self) -> &TransferShared {
        &self.inner.shared
    }

    fn ensure(&mut self) -> Result<&mut Remote, String> {
        let (gen, site) = {
            let s = lock(&self.inner.site);
            (s.0, s.1.clone())
        };
        if gen != self.gen {
            self.gen = gen;
            if let Some(c) = self.conn.take() {
                c.quit();
            }
        }
        if self.conn.is_none() {
            let site = site.ok_or_else(|| "Not connected".to_string())?;
            let (c, _) = connect(&site)?;
            self.conn = Some(c);
        }
        Ok(self.conn.as_mut().expect("connection present"))
    }

    fn run(mut self) {
        loop {
            let work = {
                let mut q = lock(&self.inner.queue);
                loop {
                    if q.closed {
                        drop(q);
                        if let Some(c) = self.conn.take() {
                            c.quit();
                        }
                        return;
                    }
                    let allowed = self.idx < self.inner.shared.parallel.load(Ordering::Relaxed).max(1);
                    if allowed {
                        if let Some(w) = q.work.pop_front() {
                            break w;
                        }
                    }
                    let (g, _) = self
                        .inner
                        .cv
                        .wait_timeout(q, Duration::from_secs(1))
                        .unwrap_or_else(|e| e.into_inner());
                    q = g;
                    // Idle and not needed right now: let the connection go.
                    if !allowed && self.conn.is_some() {
                        drop(q);
                        if let Some(c) = self.conn.take() {
                            c.quit();
                        }
                        q = lock(&self.inner.queue);
                    }
                }
            };
            match work {
                Work::Plan(job) => self.plan(job),
                Work::File(run, i) => self.file(&run, i),
            }
        }
    }

    fn plan(&mut self, job: Arc<Job>) {
        let id = job.id;
        if job.cancel.load(Ordering::SeqCst) {
            self.shared().send(TransferEvent::Cancelled { id });
            return;
        }
        self.shared().send(TransferEvent::Started { id });
        match self.make_plan(&job) {
            Err(error) => self.shared().send(TransferEvent::Failed { id, error }),
            Ok(plan) if plan.files.is_empty() => {
                self.shared().send(TransferEvent::Finished { id, direction: job.direction, files: 0, skipped: 0 })
            }
            Ok(plan) => {
                let total = plan.files.iter().map(|f| f.size).sum();
                let count = plan.files.len();
                self.shared().send(TransferEvent::Progress { id, done: 0, total, current: String::new(), index: 0, count });
                let run = Arc::new(JobRun {
                    job,
                    files: plan.files,
                    total,
                    done: AtomicU64::new(0),
                    finished: AtomicUsize::new(0),
                    ok: AtomicUsize::new(0),
                    skipped: AtomicUsize::new(0),
                    errors: Mutex::new(Vec::new()),
                });
                {
                    let mut q = lock(&self.inner.queue);
                    // Front of the queue, in order: finish this job before starting the next.
                    for i in (0..count).rev() {
                        q.work.push_front(Work::File(run.clone(), i));
                    }
                }
                self.inner.cv.notify_all();
            }
        }
    }

    fn make_plan(&mut self, job: &Job) -> Result<Plan, String> {
        // 1. Work out every file and folder involved (retry once on a stale connection).
        let mut last_err = String::new();
        let mut plan = None;
        for _ in 0..2 {
            let mut p = Plan::default();
            let c = self.ensure()?;
            match build_plan(c, job, &mut p) {
                Ok(()) => {
                    plan = Some(p);
                    break;
                }
                Err(e) => {
                    self.conn = None;
                    last_err = e;
                }
            }
        }
        let plan = plan.ok_or(last_err)?;
        // 2. Create folders.
        for (local_dir, remote_dir) in &plan.dirs {
            match job.direction {
                Direction::Download => fs::create_dir_all(local_dir)
                    .map_err(|e| format!("Cannot create folder {}: {e}", local_dir.display()))?,
                Direction::Upload => {
                    let c = self.ensure()?;
                    // Fails harmlessly if it already exists.
                    let _ = c.mkdir(remote_dir);
                }
            }
        }
        Ok(plan)
    }

    fn file(&mut self, run: &Arc<JobRun>, i: usize) {
        let job = run.job.clone();
        let task = &run.files[i];
        let count = run.files.len();
        let id = job.id;
        if !job.cancel.load(Ordering::SeqCst) {
            match self.copy_file(run, task) {
                Ok(Some(true)) => {
                    run.ok.fetch_add(1, Ordering::SeqCst);
                }
                Ok(Some(false)) => {
                    run.skipped.fetch_add(1, Ordering::SeqCst);
                    run.done.fetch_add(task.size, Ordering::SeqCst);
                }
                Ok(None) => job.cancel.store(true, Ordering::SeqCst),
                Err(e) => {
                    self.conn = None;
                    lock(&run.errors).push(format!("{}: {e}", file_name_of(&task.remote)));
                }
            }
        }
        let fin = run.finished.fetch_add(1, Ordering::SeqCst) + 1;
        if fin < count {
            self.shared().send(TransferEvent::Progress {
                id,
                done: run.done.load(Ordering::SeqCst),
                total: run.total,
                current: String::new(),
                index: fin,
                count,
            });
            return;
        }
        // Last file of the job: report the result.
        let ev = if job.cancel.load(Ordering::SeqCst) {
            TransferEvent::Cancelled { id }
        } else {
            let mut errors = std::mem::take(&mut *lock(&run.errors));
            let (files, skipped) = (run.ok.load(Ordering::SeqCst), run.skipped.load(Ordering::SeqCst));
            self.shared().send(TransferEvent::Progress {
                id,
                done: run.total,
                total: run.total,
                current: String::new(),
                index: count,
                count,
            });
            if errors.is_empty() {
                TransferEvent::Finished { id, direction: job.direction, files, skipped }
            } else if count == 1 {
                TransferEvent::Failed { id, error: errors.remove(0) }
            } else {
                TransferEvent::Failed {
                    id,
                    error: format!("{} of {} files failed. First error — {}", errors.len(), count, errors[0]),
                }
            }
        };
        self.shared().send(ev);
    }

    /// Ok(Some(true)) copied, Ok(Some(false)) skipped, Ok(None) cancelled.
    fn copy_file(&mut self, run: &JobRun, task: &FileTask) -> Result<Option<bool>, String> {
        let job = &run.job;
        let offset = match self.decide(job, task)? {
            Decision::Cancel => return Ok(None),
            Decision::Skip => return Ok(Some(false)),
            Decision::Copy { offset } => offset,
        };
        run.done.fetch_add(offset, Ordering::SeqCst);
        let (id, total, count) = (job.id, run.total, run.files.len());
        let current = file_name_of(&task.remote);
        let shared = self.inner.shared.clone();
        let limiter = match job.direction {
            Direction::Download => crate::limit::download(),
            Direction::Upload => crate::limit::upload(),
        };
        let cancel = job.cancel.clone();
        let mut last_emit = Instant::now() - Duration::from_secs(1);
        let mut on_bytes = |n: u64| {
            let done = run.done.fetch_add(n, Ordering::SeqCst) + n;
            if last_emit.elapsed() >= Duration::from_millis(100) {
                last_emit = Instant::now();
                shared.send(TransferEvent::Progress {
                    id,
                    done,
                    total,
                    current: current.clone(),
                    index: run.finished.load(Ordering::SeqCst) + 1,
                    count,
                });
            }
            limiter.take(n, &cancel);
        };
        let c = self.ensure()?;
        let finished = transfer_one(c, job.direction, task, offset, &job.cancel, &mut on_bytes)?;
        if !finished {
            // Cancelled mid-file: the data connection is in an unknown state.
            self.conn = None;
            return Ok(None);
        }
        if self.shared().preserve_times.load(Ordering::Relaxed) {
            let _ = self.keep_time(job.direction, task);
        }
        Ok(Some(true))
    }

    /// Give the copy the same "modified" time as the original (best effort).
    fn keep_time(&mut self, direction: Direction, task: &FileTask) -> Result<(), String> {
        let c = self.ensure()?;
        match direction {
            Direction::Download => {
                let t = c.mtime(&task.remote).ok_or("no time")?;
                let f = fs::OpenOptions::new().write(true).open(&task.local).map_err(|e| e.to_string())?;
                f.set_modified(t).map_err(|e| e.to_string())
            }
            Direction::Upload => {
                let t = fs::metadata(&task.local).and_then(|m| m.modified()).map_err(|e| e.to_string())?;
                c.set_mtime(&task.remote, t).map_err(|e| e.msg)
            }
        }
    }

    /// Check whether the target exists and decide what to do, asking the user if needed.
    fn decide(&mut self, job: &Job, task: &FileTask) -> Result<Decision, String> {
        if job.force_overwrite {
            return Ok(Decision::Copy { offset: 0 });
        }
        let target_size = match job.direction {
            Direction::Download => fs::metadata(&task.local).ok().filter(|m| m.is_file()).map(|m| m.len()),
            Direction::Upload => {
                let c = self.ensure()?;
                c.file_size(&task.remote).map_err(|e| e.msg)?
            }
        };
        let Some(target_size) = target_size else {
            return Ok(Decision::Copy { offset: 0 });
        };

        let mut action = self.shared().exists();
        if action == ExistsAction::Ask {
            let shared = self.inner.shared.clone();
            let ask = shared.next_ask.fetch_add(1, Ordering::SeqCst);
            let target = match job.direction {
                Direction::Download => task.local.display().to_string(),
                Direction::Upload => task.remote.clone(),
            };
            shared.send(TransferEvent::AskExists {
                ask,
                id: job.id,
                direction: job.direction,
                target,
                source_size: task.size,
                target_size,
            });
            loop {
                if job.cancel.load(Ordering::SeqCst) {
                    shared.send(TransferEvent::AskClosed { ask });
                    return Ok(Decision::Cancel);
                }
                if let Some(ans) = lock(&shared.answers).remove(&ask) {
                    action = ans.action;
                    if ans.always && action != ExistsAction::Ask {
                        shared.set_exists(action);
                        shared.send(TransferEvent::ExistsDefaultChanged(action));
                    }
                    break;
                }
                // Another question was answered with "always": use that.
                let now = shared.exists();
                if now != ExistsAction::Ask {
                    action = now;
                    shared.send(TransferEvent::AskClosed { ask });
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
        Ok(match action {
            ExistsAction::Ask | ExistsAction::Overwrite => Decision::Copy { offset: 0 },
            ExistsAction::OverwriteIfDifferent => {
                if target_size == task.size {
                    Decision::Skip
                } else {
                    Decision::Copy { offset: 0 }
                }
            }
            ExistsAction::Resume => {
                if target_size >= task.size {
                    Decision::Skip
                } else {
                    Decision::Copy { offset: target_size }
                }
            }
            ExistsAction::Skip => Decision::Skip,
        })
    }
}

fn build_plan(c: &mut Remote, job: &Job, plan: &mut Plan) -> Result<(), String> {
    match (job.direction, job.is_dir) {
        (Direction::Download, true) => plan_remote(c, &job.remote, &job.local, plan).map_err(|e| e.msg),
        (Direction::Download, false) => {
            let size = c.file_size(&job.remote).map_err(|e| e.msg)?.unwrap_or(0);
            plan.files.push(FileTask {
                local: job.local.clone(),
                remote: job.remote.clone(),
                size,
            });
            Ok(())
        }
        (Direction::Upload, true) => plan_local(&job.local, &job.remote, plan).map_err(|e| e.to_string()),
        (Direction::Upload, false) => {
            let size = fs::metadata(&job.local)
                .map_err(|e| format!("Cannot read {}: {e}", job.local.display()))?
                .len();
            plan.files.push(FileTask {
                local: job.local.clone(),
                remote: job.remote.clone(),
                size,
            });
            Ok(())
        }
    }
}

fn plan_remote(c: &mut Remote, remote: &str, local: &Path, plan: &mut Plan) -> RResult<()> {
    plan.dirs.push((local.to_path_buf(), remote.to_string()));
    let (_, entries) = c.list(remote)?;
    for e in entries {
        let r = join_remote(remote, &e.name);
        let l = local.join(&e.name);
        if e.is_dir {
            plan_remote(c, &r, &l, plan)?;
        } else {
            plan.files.push(FileTask {
                local: l,
                remote: r,
                size: e.size,
            });
        }
    }
    Ok(())
}

fn plan_local(local: &Path, remote: &str, plan: &mut Plan) -> io::Result<()> {
    plan.dirs.push((local.to_path_buf(), remote.to_string()));
    for entry in fs::read_dir(local)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let md = fs::metadata(&path)?;
        if md.is_dir() {
            plan_local(&path, &join_remote(remote, &name), plan)?;
        } else {
            plan.files.push(FileTask {
                local: path,
                remote: join_remote(remote, &name),
                size: md.len(),
            });
        }
    }
    Ok(())
}

/// Returns Ok(true) when finished, Ok(false) when cancelled.
fn transfer_one(
    c: &mut Remote,
    direction: Direction,
    task: &FileTask,
    offset: u64,
    cancel: &AtomicBool,
    on_bytes: &mut dyn FnMut(u64),
) -> Result<bool, String> {
    match direction {
        Direction::Download => {
            let mut out = if offset > 0 {
                fs::OpenOptions::new().append(true).open(&task.local)
            } else {
                fs::File::create(&task.local)
            }
            .map_err(|e| format!("Cannot write {}: {e}", task.local.display()))?;
            let finished = c
                .download(&task.remote, offset, &mut out, cancel, on_bytes)
                .map_err(|e| e.msg)?;
            if !finished && offset == 0 {
                drop(out);
                let _ = fs::remove_file(&task.local);
            }
            Ok(finished)
        }
        Direction::Upload => {
            let mut input = fs::File::open(&task.local)
                .map_err(|e| format!("Cannot read {}: {e}", task.local.display()))?;
            if offset > 0 {
                input
                    .seek(SeekFrom::Start(offset))
                    .map_err(|e| format!("Cannot read {}: {e}", task.local.display()))?;
            }
            c.upload(&mut input, &task.remote, offset > 0, cancel, on_bytes)
                .map_err(|e| e.msg)
        }
    }
}

/// Simple wildcard match (`*` and `?`), case-insensitive. Without wildcards,
/// the pattern matches any name that contains it.
pub fn name_matches(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let n: Vec<char> = name.to_lowercase().chars().collect();
    if !p.iter().any(|c| *c == '*' || *c == '?') {
        return name.to_lowercase().contains(&pattern.to_lowercase());
    }
    let (mut pi, mut ni, mut star, mut mark) = (0, 0, None, 0);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Protocol;

    #[test]
    fn remote_paths() {
        assert_eq!(join_remote("/", "a"), "/a");
        assert_eq!(join_remote("/pub", "a"), "/pub/a");
        assert_eq!(parent_remote("/pub/a"), Some("/pub".into()));
        assert_eq!(parent_remote("/pub"), Some("/".into()));
        assert_eq!(parent_remote("/"), None);
        assert_eq!(file_name_of("/pub/file.txt"), "file.txt");
    }

    #[test]
    fn wildcards() {
        assert!(name_matches("*.txt", "Notes.TXT"));
        assert!(name_matches("re?ort*", "report-2024.pdf"));
        assert!(!name_matches("*.txt", "a.txt.bak"));
        assert!(name_matches("port", "Report.pdf"));
        assert!(!name_matches("a?c", "abbc"));
    }

    #[test]
    fn normalize_urls() {
        let mut s = Site { host: "sftp://bob@example.com/home/bob".into(), ..Site::default() };
        s.normalize();
        assert_eq!(s.protocol, Protocol::Sftp);
        assert_eq!(s.port, 22);
        assert_eq!(s.user, "bob");
        assert_eq!(s.host, "example.com");
        assert_eq!(s.remote_dir, "/home/bob");
    }

    fn site_from_env(var: &str, protocol: Protocol) -> Site {
        let spec = std::env::var(var).unwrap_or_else(|_| panic!("set {var}"));
        let parts: Vec<&str> = spec.splitn(4, ':').collect();
        Site {
            host: parts[0].into(),
            port: parts[1].parse().unwrap(),
            user: parts[2].into(),
            password: parts[3].into(),
            protocol,
            ..Site::default()
        }
    }

    /// End-to-end test against a real server. The server's start folder must hold
    /// `pub/hello.txt` and `pub/sub/big.bin` (5 MB). Run with e.g.
    /// `PUIRKLE_TEST_FTP=127.0.0.1:2121:user:pass cargo test -- --ignored`
    /// (`PUIRKLE_TEST_PROTO=ftps-insecure` or `sftp` to pick another protocol).
    #[test]
    #[ignore]
    fn live_server_roundtrip() {
        let proto = match std::env::var("PUIRKLE_TEST_PROTO").as_deref() {
            Ok("sftp") => Protocol::Sftp,
            Ok("ftps-insecure") => Protocol::FtpsInsecure,
            Ok("auto") => Protocol::Auto,
            _ => Protocol::Ftp,
        };
        let site = site_from_env("PUIRKLE_TEST_FTP", proto);
        let ctx = eframe::egui::Context::default();
        let wait = Duration::from_secs(30);

        // Browse worker: connect + list
        let (btx, brx) = spawn_browse(ctx.clone());
        btx.send(BrowseCmd::Connect(site.clone())).unwrap();
        assert!(matches!(brx.recv_timeout(wait).unwrap(), BrowseEvent::Info(_)));
        match brx.recv_timeout(wait).unwrap() {
            BrowseEvent::Connected { .. } => {}
            BrowseEvent::Error(e) => panic!("connect failed: {e}"),
            _ => panic!("unexpected event"),
        }
        let BrowseEvent::Listing { path: home, entries } = brx.recv_timeout(wait).unwrap() else { panic!("no listing") };
        assert!(entries.iter().any(|e| e.name == "pub" && e.is_dir), "no pub folder in {home}");
        let pub_dir = join_remote(&home, "pub");
        let uploaded = join_remote(&home, "uploaded");
        let renamed = join_remote(&home, "renamed");

        // Transfer worker: download a whole folder, then upload it back elsewhere
        let tmp = std::env::temp_dir().join(format!("puirkle_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let (shared, trx) = TransferShared::new(ctx);
        let pool = TransferPool::new(shared.clone());
        pool.set_site(Some(site));
        let cancel = Arc::new(AtomicBool::new(false));
        let job = |id, direction, local: PathBuf, remote: &str| Job {
            id,
            direction,
            local,
            remote: remote.to_string(),
            is_dir: true,
            force_overwrite: false,
            cancel: cancel.clone(),
        };
        pool.run(job(1, Direction::Download, tmp.join("pub"), &pub_dir));
        let finish = |rx: &Receiver<TransferEvent>, answer: Option<ExistsAction>| loop {
            match rx.recv_timeout(wait).unwrap() {
                TransferEvent::Finished { files, skipped, .. } => return (files, skipped),
                TransferEvent::Failed { error, .. } => panic!("transfer failed: {error}"),
                TransferEvent::AskExists { ask, .. } => {
                    shared.answer(ask, ExistsAnswer { action: answer.expect("unexpected ask"), always: false })
                }
                _ => {}
            }
        };
        assert_eq!(finish(&trx, None), (2, 0));
        let big_path = tmp.join("pub").join("sub").join("big.bin");
        let big = fs::read(&big_path).unwrap();
        assert_eq!(big.len(), 5 * 1024 * 1024);

        // Resume: cut the local copy in half and download again with "Resume".
        fs::write(&big_path, &big[..big.len() / 2]).unwrap();
        pool.run(job(2, Direction::Download, tmp.join("pub"), &pub_dir));
        assert_eq!(finish(&trx, Some(ExistsAction::Resume)), (1, 1));
        assert_eq!(fs::read(&big_path).unwrap(), big);

        pool.run(job(3, Direction::Upload, tmp.join("pub"), &uploaded));
        assert_eq!(finish(&trx, Some(ExistsAction::Overwrite)).0, 2);

        // Verify, rename and delete via the browse worker
        btx.send(BrowseCmd::List(join_remote(&uploaded, "sub"))).unwrap();
        let BrowseEvent::Listing { entries, .. } = brx.recv_timeout(wait).unwrap() else { panic!() };
        assert_eq!(entries.iter().find(|e| e.name == "big.bin").unwrap().size, big.len() as u64);
        btx.send(BrowseCmd::Rename { from: uploaded.clone(), to: renamed.clone() }).unwrap();
        match brx.recv_timeout(wait).unwrap() {
            BrowseEvent::Success(_) => {}
            BrowseEvent::Error(e) => panic!("rename failed: {e}"),
            _ => panic!("unexpected event"),
        }
        let _ = brx.recv_timeout(wait).unwrap(); // refresh listing
        btx.send(BrowseCmd::Delete(vec![(renamed, true)])).unwrap();
        match brx.recv_timeout(wait).unwrap() {
            BrowseEvent::Success(_) => {}
            BrowseEvent::Error(e) => panic!("delete failed: {e}"),
            _ => panic!("unexpected event"),
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    fn proxy_from_env() {
        if let Ok(spec) = std::env::var("PUIRKLE_TEST_PROXY") {
            let parts: Vec<&str> = spec.split(':').collect();
            let kind = if parts[0] == "http" { crate::model::ProxyKind::Http } else { crate::model::ProxyKind::Socks5 };
            crate::net::set_proxy(&crate::model::Proxy {
                kind,
                host: parts[1].into(),
                port: parts[2].parse().unwrap(),
                user: parts.get(3).unwrap_or(&"").to_string(),
                password: parts.get(4).unwrap_or(&"").to_string(),
            });
        }
    }

    fn wait_job(rx: &Receiver<TransferEvent>, id: u64) -> (usize, usize) {
        loop {
            match rx.recv_timeout(Duration::from_secs(60)).unwrap() {
                TransferEvent::Finished { id: i, files, skipped, .. } if i == id => return (files, skipped),
                TransferEvent::Failed { id: i, error } if i == id => panic!("transfer failed: {error}"),
                TransferEvent::AskExists { .. } => panic!("unexpected ask"),
                _ => {}
            }
        }
    }

    /// Parallel transfers, kept dates, permissions, search, keep-alive and speed limits
    /// against a real server (same setup as `live_server_roundtrip`;
    /// `PUIRKLE_TEST_PROXY=socks5:host:port` or `http:host:port` to go through a proxy).
    #[test]
    #[ignore]
    fn live_features() {
        let proto = match std::env::var("PUIRKLE_TEST_PROTO").as_deref() {
            Ok("sftp") => Protocol::Sftp,
            Ok("ftps-insecure") => Protocol::FtpsInsecure,
            Ok("auto") => Protocol::Auto,
            _ => Protocol::Ftp,
        };
        let mut site = site_from_env("PUIRKLE_TEST_FTP", proto);
        site.active_mode = std::env::var("PUIRKLE_TEST_ACTIVE").is_ok();
        proxy_from_env();
        let ctx = eframe::egui::Context::default();
        let (mut c, _) = connect(&site).expect("connect");
        let home = c.home();
        c.noop().expect("noop");

        // Local folder with files dated 2020-01-02 03:04:05 UTC.
        let old = std::time::UNIX_EPOCH + Duration::from_secs(1_577_934_245);
        let tmp = std::env::temp_dir().join(format!("puirkle_feat_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let many = tmp.join("many");
        fs::create_dir_all(&many).unwrap();
        for i in 0..6 {
            let f = many.join(format!("f{i}.txt"));
            fs::write(&f, format!("file {i}").repeat(1000)).unwrap();
            fs::File::options().write(true).open(&f).unwrap().set_modified(old).unwrap();
        }

        let (shared, rx) = TransferShared::new(ctx.clone());
        shared.set_parallel(3);
        shared.set_preserve_times(true);
        shared.set_exists(ExistsAction::Overwrite);
        let pool = TransferPool::new(shared.clone());
        pool.set_site(Some(site.clone()));
        let cancel = Arc::new(AtomicBool::new(false));
        let remote_many = join_remote(&home, "feat_many");
        let job = |id, direction, local: PathBuf, remote: &str, is_dir| Job {
            id,
            direction,
            local,
            remote: remote.to_string(),
            is_dir,
            force_overwrite: false,
            cancel: cancel.clone(),
        };

        // Parallel upload of a folder, keeping dates.
        pool.run(job(1, Direction::Upload, many.clone(), &remote_many, true));
        assert_eq!(wait_job(&rx, 1), (6, 0));
        let rt = c.mtime(&join_remote(&remote_many, "f3.txt")).expect("remote mtime");
        let diff = rt.duration_since(old).unwrap_or_else(|e| e.duration());
        assert!(diff < Duration::from_secs(2), "upload date not kept: off by {diff:?}");

        // Parallel download back, keeping dates.
        let dl = tmp.join("dl");
        pool.run(job(2, Direction::Download, dl.clone(), &remote_many, true));
        assert_eq!(wait_job(&rx, 2), (6, 0));
        let lt = fs::metadata(dl.join("f5.txt")).unwrap().modified().unwrap();
        let diff = lt.duration_since(old).unwrap_or_else(|e| e.duration());
        assert!(diff < Duration::from_secs(2), "download date not kept: off by {diff:?}");
        assert_eq!(fs::read(dl.join("f2.txt")).unwrap(), fs::read(many.join("f2.txt")).unwrap());

        // Permissions.
        c.chmod(&join_remote(&remote_many, "f0.txt"), 0o600).expect("chmod");
        if proto == Protocol::Sftp {
            let (_, entries) = c.list(&remote_many).unwrap();
            // (A server on Windows can't store Unix permissions, so only check they are reported.)
            assert!(entries.iter().find(|e| e.name == "f0.txt").unwrap().perms.is_some());
        }

        // Search through the browse worker.
        let (btx, brx) = spawn_browse(ctx.clone());
        btx.send(BrowseCmd::Connect(site.clone())).unwrap();
        btx.send(BrowseCmd::Search { root: home.clone(), pattern: "f?.TXT".into(), cancel: Arc::new(AtomicBool::new(false)) })
            .unwrap();
        let mut hits = Vec::new();
        loop {
            match brx.recv_timeout(Duration::from_secs(60)).unwrap() {
                BrowseEvent::SearchHits(h) => hits.extend(h),
                BrowseEvent::SearchDone { .. } => break,
                BrowseEvent::Error(e) => panic!("{e}"),
                _ => {}
            }
        }
        assert!(hits.iter().filter(|(p, _)| p.contains("feat_many")).count() >= 6, "search found {hits:?}");

        // Speed limit: 5 MB at 1 MB/s takes about 5 seconds.
        crate::limit::download().set_rate(1024 * 1024);
        let t = Instant::now();
        pool.run(job(3, Direction::Download, tmp.join("big.bin"), &join_remote(&home, "pub/sub/big.bin"), false));
        wait_job(&rx, 3);
        let secs = t.elapsed().as_secs_f64();
        crate::limit::download().set_rate(0);
        assert!(secs > 3.8 && secs < 8.0, "limited download took {secs:.1}s");

        c.remove_tree(&remote_many).expect("cleanup");
        c.quit();
        let _ = fs::remove_dir_all(&tmp);
    }
}

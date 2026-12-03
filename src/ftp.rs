//! Background workers. Two threads, each with its own connection:
//!
//! * the **browse** worker lists folders and does quick operations
//!   (mkdir / rename / delete), so the UI never freezes;
//! * the **transfer** worker runs the upload / download queue one job at a time,
//!   so browsing keeps working while big files are moving.
//!
//! Both work the same for FTP, FTPS and SFTP via [`Remote`].

use crate::model::{ExistsAction, FileEntry, Site};
pub use crate::remote::{file_name_of, join_remote, parent_remote};
use crate::remote::{connect, RResult, Remote};
use std::fs;
use std::io::{self, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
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
}

pub enum BrowseEvent {
    Connected { messages: Vec<String> },
    Disconnected,
    Listing { path: String, entries: Vec<FileEntry> },
    /// Sub-folders of `path`, for the directory tree.
    Children { path: String, dirs: Vec<String> },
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

    fn run(mut self, rx: Receiver<BrowseCmd>) {
        while let Ok(cmd) = rx.recv() {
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
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Transfer worker
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

pub enum TransferCmd {
    SetSite(Option<Site>),
    SetExistsAction(ExistsAction),
    Run(Job),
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
    /// The target already exists: the worker waits for an [`ExistsAnswer`].
    AskExists { id: u64, direction: Direction, target: String, source_size: u64, target_size: u64 },
    /// The user ticked "always" in the ask dialog.
    ExistsDefaultChanged(ExistsAction),
    Finished { id: u64, direction: Direction, files: usize, skipped: usize },
    Failed { id: u64, error: String },
    Cancelled { id: u64 },
}

pub struct TransferHandle {
    pub tx: Sender<TransferCmd>,
    pub rx: Receiver<TransferEvent>,
    pub answer: Sender<ExistsAnswer>,
}

pub fn spawn_transfer(ctx: eframe::egui::Context) -> TransferHandle {
    let (cmd_tx, cmd_rx) = channel();
    let (ev_tx, ev_rx) = channel();
    let (ans_tx, ans_rx) = channel();
    thread::Builder::new()
        .name("transfer".into())
        .spawn(move || {
            TransferWorker {
                site: None,
                conn: None,
                exists: ExistsAction::Ask,
                answers: ans_rx,
                tx: ev_tx,
                ctx,
            }
            .run(cmd_rx)
        })
        .expect("spawn transfer thread");
    TransferHandle { tx: cmd_tx, rx: ev_rx, answer: ans_tx }
}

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

enum Outcome {
    Done { files: usize, skipped: usize },
    Cancelled,
}

/// What to do with one file after checking whether the target exists.
enum Decision {
    Copy { offset: u64 },
    Skip,
    Cancel,
}

struct TransferWorker {
    site: Option<Site>,
    conn: Option<Remote>,
    exists: ExistsAction,
    answers: Receiver<ExistsAnswer>,
    tx: Sender<TransferEvent>,
    ctx: eframe::egui::Context,
}

impl TransferWorker {
    fn send(&self, ev: TransferEvent) {
        let _ = self.tx.send(ev);
        self.ctx.request_repaint();
    }

    fn ensure(&mut self) -> Result<&mut Remote, String> {
        if self.conn.is_none() {
            let site = self.site.as_ref().ok_or_else(|| "Not connected".to_string())?;
            let (c, _) = connect(site)?;
            self.conn = Some(c);
        }
        Ok(self.conn.as_mut().expect("connection present"))
    }

    fn run(mut self, rx: Receiver<TransferCmd>) {
        while let Ok(cmd) = rx.recv() {
            match cmd {
                TransferCmd::SetSite(site) => {
                    if let Some(c) = self.conn.take() {
                        c.quit();
                    }
                    self.site = site;
                }
                TransferCmd::SetExistsAction(a) => self.exists = a,
                TransferCmd::Run(job) => {
                    if job.cancel.load(Ordering::SeqCst) {
                        self.send(TransferEvent::Cancelled { id: job.id });
                        continue;
                    }
                    self.send(TransferEvent::Started { id: job.id });
                    let ev = match self.run_job(&job) {
                        Ok(Outcome::Done { files, skipped }) => TransferEvent::Finished {
                            id: job.id,
                            direction: job.direction,
                            files,
                            skipped,
                        },
                        Ok(Outcome::Cancelled) => TransferEvent::Cancelled { id: job.id },
                        Err(error) => TransferEvent::Failed { id: job.id, error },
                    };
                    self.send(ev);
                }
            }
        }
    }

    fn run_job(&mut self, job: &Job) -> Result<Outcome, String> {
        // 1. Work out every file and folder involved (retry once on a stale connection).
        let mut plan = Plan::default();
        let mut last_err = String::new();
        let mut planned = false;
        for _ in 0..2 {
            plan = Plan::default();
            let c = self.ensure()?;
            match build_plan(c, job, &mut plan) {
                Ok(()) => {
                    planned = true;
                    break;
                }
                Err(e) => {
                    self.conn = None;
                    last_err = e;
                }
            }
        }
        if !planned {
            return Err(last_err);
        }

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

        // 3. Copy files with progress.
        let total: u64 = plan.files.iter().map(|f| f.size).sum();
        let count = plan.files.len();
        let id = job.id;
        let mut done: u64 = 0;
        let mut ok_files = 0usize;
        let mut skipped = 0usize;
        let mut errors: Vec<String> = Vec::new();

        for (i, task) in plan.files.iter().enumerate() {
            if job.cancel.load(Ordering::SeqCst) {
                return Ok(Outcome::Cancelled);
            }
            let current = file_name_of(&task.remote);
            self.send(TransferEvent::Progress {
                id,
                done,
                total,
                current: current.clone(),
                index: i + 1,
                count,
            });

            let decision = match self.decide(job, task) {
                Ok(d) => d,
                Err(e) => {
                    self.conn = None;
                    errors.push(format!("{current}: {e}"));
                    continue;
                }
            };
            let offset = match decision {
                Decision::Cancel => return Ok(Outcome::Cancelled),
                Decision::Skip => {
                    skipped += 1;
                    done += task.size;
                    continue;
                }
                Decision::Copy { offset } => offset,
            };
            done += offset;

            let tx = self.tx.clone();
            let ctx = self.ctx.clone();
            let mut last_emit = Instant::now();
            let result = match self.ensure() {
                Ok(c) => {
                    let mut on_bytes = |n: u64| {
                        done += n;
                        if last_emit.elapsed() >= Duration::from_millis(100) {
                            last_emit = Instant::now();
                            let _ = tx.send(TransferEvent::Progress {
                                id,
                                done,
                                total,
                                current: current.clone(),
                                index: i + 1,
                                count,
                            });
                            ctx.request_repaint();
                        }
                    };
                    transfer_one(c, job.direction, task, offset, &job.cancel, &mut on_bytes)
                }
                Err(e) => Err(e),
            };

            match result {
                Ok(true) => ok_files += 1,
                Ok(false) => {
                    // Cancelled mid-file: the data connection is in an unknown state.
                    self.conn = None;
                    return Ok(Outcome::Cancelled);
                }
                Err(e) => {
                    self.conn = None;
                    errors.push(format!("{current}: {e}"));
                }
            }
        }

        self.send(TransferEvent::Progress {
            id,
            done: total.max(done),
            total,
            current: String::new(),
            index: count,
            count,
        });

        if errors.is_empty() {
            Ok(Outcome::Done { files: ok_files, skipped })
        } else if count == 1 {
            Err(errors.remove(0))
        } else {
            Err(format!(
                "{} of {} files failed. First error — {}",
                errors.len(),
                count,
                errors[0]
            ))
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

        let mut action = self.exists;
        if action == ExistsAction::Ask {
            // Drop any stale answers, then ask.
            while self.answers.try_recv().is_ok() {}
            let target = match job.direction {
                Direction::Download => task.local.display().to_string(),
                Direction::Upload => task.remote.clone(),
            };
            self.send(TransferEvent::AskExists {
                id: job.id,
                direction: job.direction,
                target,
                source_size: task.size,
                target_size,
            });
            loop {
                if job.cancel.load(Ordering::SeqCst) {
                    return Ok(Decision::Cancel);
                }
                match self.answers.recv_timeout(Duration::from_millis(200)) {
                    Ok(ans) => {
                        action = ans.action;
                        if ans.always && action != ExistsAction::Ask {
                            self.exists = action;
                            self.send(TransferEvent::ExistsDefaultChanged(action));
                        }
                        break;
                    }
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => return Ok(Decision::Cancel),
                }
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
        let t = spawn_transfer(ctx);
        t.tx.send(TransferCmd::SetSite(Some(site))).unwrap();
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
        t.tx.send(TransferCmd::Run(job(1, Direction::Download, tmp.join("pub"), &pub_dir))).unwrap();
        let finish = |rx: &Receiver<TransferEvent>, answer: Option<ExistsAction>| loop {
            match rx.recv_timeout(wait).unwrap() {
                TransferEvent::Finished { files, skipped, .. } => return (files, skipped),
                TransferEvent::Failed { error, .. } => panic!("transfer failed: {error}"),
                TransferEvent::AskExists { .. } => t
                    .answer
                    .send(ExistsAnswer { action: answer.expect("unexpected ask"), always: false })
                    .unwrap(),
                _ => {}
            }
        };
        assert_eq!(finish(&t.rx, None), (2, 0));
        let big_path = tmp.join("pub").join("sub").join("big.bin");
        let big = fs::read(&big_path).unwrap();
        assert_eq!(big.len(), 5 * 1024 * 1024);

        // Resume: cut the local copy in half and download again with "Resume".
        fs::write(&big_path, &big[..big.len() / 2]).unwrap();
        t.tx.send(TransferCmd::Run(job(2, Direction::Download, tmp.join("pub"), &pub_dir))).unwrap();
        assert_eq!(finish(&t.rx, Some(ExistsAction::Resume)), (1, 1));
        assert_eq!(fs::read(&big_path).unwrap(), big);

        t.tx.send(TransferCmd::Run(job(3, Direction::Upload, tmp.join("pub"), &uploaded))).unwrap();
        assert_eq!(finish(&t.rx, Some(ExistsAction::Overwrite)).0, 2);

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
}

//! The PuirkleFTP window: quick-connect bar, two file panes, transfer queue and log.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use eframe::egui::{
    self, Align, Align2, Color32, Key, Layout, RichText, Sense, Stroke, TextWrapMode, Vec2,
};
use egui_extras::{Column, TableBuilder};

use crate::ftp::{
    self, BrowseCmd, BrowseEvent, Direction, ExistsAnswer, Job, TransferCmd, TransferEvent,
    TransferHandle,
};
use crate::local;
use crate::model::{format_time, human_size, ExistsAction, FileEntry, Protocol, Site};
use crate::sites::{self, Settings};
use crate::theme::*;
use crate::update::Updater;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Side {
    Local,
    Remote,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConnState {
    Disconnected,
    Connecting,
    Connected,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortKey {
    Name,
    Size,
    Modified,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BottomTab {
    Queued,
    Failed,
    Successful,
}

/// A remote file opened for viewing / editing: if the local copy changes,
/// we offer to upload it back (like FileZilla's "View/Edit").
struct EditWatch {
    local: PathBuf,
    remote: String,
    name: String,
    modified: Option<SystemTime>,
    /// The user has been asked about the current change already.
    asked: bool,
}

struct AskState {
    id: u64,
    direction: Direction,
    target: String,
    source_size: u64,
    target_size: u64,
    action: ExistsAction,
    always: bool,
}

/// Marker put in egui's drag-and-drop slot while dragging rows between panes.
#[derive(Clone, Copy)]
struct DragPayload(Side);

enum PaneAction {
    Open(usize),
    GoUp,
    Transfer,
    Rename,
    Delete,
    NewFolder,
    Refresh,
    /// Open with the default program (remote files are downloaded to a temp folder first).
    View(usize),
}

enum Dialog {
    NewFolder { side: Side, name: String },
    Rename { side: Side, old: String, new: String },
    Delete { side: Side, items: Vec<(String, bool)> },
    /// An opened remote file was changed locally: upload it back?
    Reupload { watch: usize },
    About,
}

#[derive(Clone, PartialEq)]
enum QStatus {
    Queued,
    Running,
    Done,
    Failed(String),
    Cancelled,
}

struct QueueItem {
    id: u64,
    direction: Direction,
    name: String,
    local: PathBuf,
    remote: String,
    is_dir: bool,
    /// Open the downloaded file when done (View/Edit).
    open_after: bool,
    skipped: usize,
    status: QStatus,
    done: u64,
    total: u64,
    current: String,
    index: usize,
    count: usize,
    started: Option<Instant>,
    elapsed: Duration,
    cancel: Arc<AtomicBool>,
}

impl QueueItem {
    fn is_active(&self) -> bool {
        matches!(self.status, QStatus::Queued | QStatus::Running)
    }
}

#[derive(Clone, Copy)]
enum LogKind {
    Info,
    Ok,
    Err,
}

struct LogLine {
    time: String,
    kind: LogKind,
    text: String,
}

// ---------------------------------------------------------------------------
// A file pane's state (list, selection, sorting, filter)
// ---------------------------------------------------------------------------

struct Pane {
    entries: Vec<FileEntry>,
    sel: BTreeSet<usize>,
    anchor: Option<usize>,
    sort: SortKey,
    asc: bool,
    path_edit: String,
    filter: String,
    /// Last clicked row and when, for our own double-click detection.
    last_click: Option<(usize, Instant)>,
}

impl Default for Pane {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            sel: BTreeSet::new(),
            anchor: None,
            sort: SortKey::Name,
            asc: true,
            path_edit: String::new(),
            filter: String::new(),
            last_click: None,
        }
    }
}

impl Pane {
    fn set_entries(&mut self, entries: Vec<FileEntry>, keep_selection: bool) {
        let keep: Vec<String> = if keep_selection {
            self.selected().into_iter().map(|e| e.name).collect()
        } else {
            Vec::new()
        };
        self.entries = entries;
        self.sel.clear();
        self.anchor = None;
        self.last_click = None;
        self.resort();
        if !keep.is_empty() {
            self.sel = self
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| keep.contains(&e.name))
                .map(|(i, _)| i)
                .collect();
        }
    }

    fn resort(&mut self) {
        let keep: Vec<String> = self.selected().into_iter().map(|e| e.name).collect();
        let (key, asc) = (self.sort, self.asc);
        self.entries.sort_by(|a, b| {
            b.is_dir.cmp(&a.is_dir).then_with(|| {
                let o = match key {
                    SortKey::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                    SortKey::Size => a.size.cmp(&b.size),
                    SortKey::Modified => a.modified.cmp(&b.modified),
                };
                if asc {
                    o
                } else {
                    o.reverse()
                }
            })
        });
        self.sel = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| keep.contains(&e.name))
            .map(|(i, _)| i)
            .collect();
        self.anchor = None;
    }

    fn selected(&self) -> Vec<FileEntry> {
        self.sel
            .iter()
            .filter_map(|&i| self.entries.get(i).cloned())
            .collect()
    }

    fn summary(&self) -> String {
        let dirs = self.entries.iter().filter(|e| e.is_dir).count();
        let files = self.entries.len() - dirs;
        let bytes: u64 = self.entries.iter().filter(|e| !e.is_dir).map(|e| e.size).sum();
        if self.sel.is_empty() {
            format!("{dirs} folders, {files} files ({})", human_size(bytes))
        } else {
            let sel_bytes: u64 = self.selected().iter().map(|e| e.size).sum();
            format!("{} selected ({})", self.sel.len(), human_size(sel_bytes))
        }
    }
}

// ---------------------------------------------------------------------------
// The app
// ---------------------------------------------------------------------------

pub struct PuirkleApp {
    // Quick connect form
    form: Site,
    port_text: String,
    show_password: bool,

    conn: ConnState,
    active_site: Option<Site>,
    browse_tx: Sender<BrowseCmd>,
    browse_rx: Receiver<BrowseEvent>,
    xfer: TransferHandle,

    local_path: PathBuf,
    local: Pane,
    drives: Vec<String>,
    local_tree: HashMap<PathBuf, Vec<String>>,
    reveal_local: bool,

    remote_path: String,
    remote_home: Option<String>,
    remote: Pane,
    remote_loading: bool,
    remote_tree: HashMap<String, Vec<String>>,
    remote_peeking: HashSet<String>,
    reveal_remote: bool,

    focus: Side,
    queue: Vec<QueueItem>,
    next_id: u64,
    log: Vec<LogLine>,
    tab: BottomTab,
    dialog: Option<Dialog>,
    ask: Option<AskState>,
    edits: Vec<EditWatch>,
    last_edit_check: Instant,

    settings: Settings,
    updater: Updater,

    // Site manager
    sites: Vec<Site>,
    show_sites: bool,
    site_sel: Option<usize>,
    site_edit: Site,
}

impl PuirkleApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        setup_style(&cc.egui_ctx);
        let (browse_tx, browse_rx) = ftp::spawn_browse(cc.egui_ctx.clone());
        let xfer = ftp::spawn_transfer(cc.egui_ctx.clone());
        let settings = sites::load_settings();
        let _ = xfer.tx.send(TransferCmd::SetExistsAction(settings.exists_action));

        let start = dirs::home_dir()
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("/"));

        let mut app = Self {
            form: Site::default(),
            port_text: "21".into(),
            show_password: false,
            conn: ConnState::Disconnected,
            active_site: None,
            browse_tx,
            browse_rx,
            xfer,
            local_path: start.clone(),
            local: Pane::default(),
            drives: local::drives(),
            local_tree: HashMap::new(),
            reveal_local: true,
            remote_path: "/".into(),
            remote_home: None,
            remote: Pane::default(),
            remote_loading: false,
            remote_tree: HashMap::new(),
            remote_peeking: HashSet::new(),
            reveal_remote: false,
            focus: Side::Local,
            queue: Vec::new(),
            next_id: 0,
            log: Vec::new(),
            tab: BottomTab::Queued,
            dialog: None,
            ask: None,
            edits: Vec::new(),
            last_edit_check: Instant::now(),
            updater: Updater::new("PuirkleFTP.exe"),
            settings,
            sites: sites::load(),
            show_sites: false,
            site_sel: None,
            site_edit: Site::default(),
        };
        app.local_go(start);
        app.log(LogKind::Info, "Welcome to PuirkleFTP! Type a server address above and press Connect.");
        if app.settings.check_updates {
            app.updater.check_now(&cc.egui_ctx, false);
        }
        app
    }

    fn save_settings(&self) {
        sites::save_settings(&self.settings);
    }

    fn set_exists_action(&mut self, a: ExistsAction) {
        self.settings.exists_action = a;
        let _ = self.xfer.tx.send(TransferCmd::SetExistsAction(a));
        self.save_settings();
    }

    // ----- logging -------------------------------------------------------

    fn log(&mut self, kind: LogKind, text: impl Into<String>) {
        self.log.push(LogLine {
            time: chrono::Local::now().format("%H:%M:%S").to_string(),
            kind,
            text: text.into(),
        });
        if self.log.len() > 2000 {
            self.log.drain(0..500);
        }
    }

    // ----- connection ----------------------------------------------------

    fn connect_with(&mut self, mut site: Site) {
        site.normalize();
        if site.host.is_empty() {
            self.log(LogKind::Err, "Please enter a server address (host) first.");
            return;
        }
        if self.conn != ConnState::Disconnected {
            self.disconnect();
        }
        if !site.local_dir.trim().is_empty() {
            self.local_go(PathBuf::from(site.local_dir.trim()));
        }
        // Reflect the parsed values back into the quick-connect bar.
        self.form.host = site.host.clone();
        self.form.port = site.port;
        self.form.user = site.user.clone();
        self.form.password = site.password.clone();
        self.form.protocol = site.protocol;
        self.port_text = site.port.to_string();

        self.conn = ConnState::Connecting;
        self.remote_home = None;
        self.remote_loading = true;
        self.active_site = Some(site.clone());
        let _ = self.browse_tx.send(BrowseCmd::Connect(site));
    }

    fn quick_connect(&mut self) {
        let mut site = self.form.clone();
        site.port = self.port_text.trim().parse().unwrap_or(site.protocol.default_port());
        site.remote_dir.clear();
        site.local_dir.clear();
        self.connect_with(site);
    }

    fn disconnect(&mut self) {
        for q in self.queue.iter().filter(|q| q.is_active()) {
            q.cancel.store(true, Ordering::SeqCst);
        }
        let _ = self.browse_tx.send(BrowseCmd::Disconnect);
        let _ = self.xfer.tx.send(TransferCmd::SetSite(None));
        self.conn = ConnState::Disconnected;
        self.active_site = None;
        self.remote.set_entries(Vec::new(), false);
        self.remote_loading = false;
    }

    // ----- events from worker threads ------------------------------------

    fn poll_events(&mut self) {
        while let Ok(ev) = self.browse_rx.try_recv() {
            match ev {
                BrowseEvent::Connected { messages } => {
                    self.conn = ConnState::Connected;
                    self.remote_tree.clear();
                    self.remote_peeking.clear();
                    self.reveal_remote = true;
                    let host = self
                        .active_site
                        .as_ref()
                        .map(|s| s.host.clone())
                        .unwrap_or_default();
                    for m in messages {
                        let kind = if m.starts_with("New server") { LogKind::Err } else { LogKind::Info };
                        self.log(kind, m);
                    }
                    self.log(LogKind::Ok, format!("Connected to {host}"));
                    let _ = self
                        .xfer.tx
                        .send(TransferCmd::SetSite(self.active_site.clone()));
                }
                BrowseEvent::Disconnected => {
                    if self.conn == ConnState::Connected {
                        self.log(LogKind::Info, "Disconnected");
                    }
                    self.conn = ConnState::Disconnected;
                    self.remote_loading = false;
                    self.remote.set_entries(Vec::new(), false);
                }
                BrowseEvent::Listing { path, entries } => {
                    if self.conn != ConnState::Connected {
                        continue;
                    }
                    self.remote_loading = false;
                    if self.remote_home.is_none() {
                        self.remote_home = Some(path.clone());
                    }
                    let same = path == self.remote_path;
                    let dirs: Vec<String> = entries.iter().filter(|e| e.is_dir).map(|e| e.name.clone()).collect();
                    self.remote_tree.insert(path.clone(), sorted(dirs));
                    // Make sure the tree can reach this folder from "/".
                    let chain = remote_chain(&path);
                    for w in chain.windows(2) {
                        if !self.remote_tree.contains_key(&w[0]) {
                            self.remote_tree.insert(w[0].clone(), vec![ftp::file_name_of(&w[1])]);
                            if self.remote_peeking.insert(w[0].clone()) {
                                let _ = self.browse_tx.send(BrowseCmd::Peek(w[0].clone()));
                            }
                        }
                    }
                    if !same {
                        self.reveal_remote = true;
                    }
                    self.remote_path = path.clone();
                    self.remote.path_edit = path;
                    self.remote.set_entries(entries, same);
                }
                BrowseEvent::Children { path, dirs } => {
                    self.remote_peeking.remove(&path);
                    self.remote_tree.insert(path, sorted(dirs));
                }
                BrowseEvent::Info(m) => self.log(LogKind::Info, m),
                BrowseEvent::Success(m) => self.log(LogKind::Ok, m),
                BrowseEvent::Error(e) => {
                    self.remote_loading = false;
                    self.remote.path_edit = self.remote_path.clone();
                    self.log(LogKind::Err, e);
                }
            }
        }

        let mut refresh_local = false;
        let mut refresh_remote = false;
        while let Ok(ev) = self.xfer.rx.try_recv() {
            match ev {
                TransferEvent::Started { id } => {
                    if let Some(q) = self.queue.iter_mut().find(|q| q.id == id) {
                        q.status = QStatus::Running;
                        q.started = Some(Instant::now());
                    }
                }
                TransferEvent::Progress { id, done, total, current, index, count } => {
                    if let Some(q) = self.queue.iter_mut().find(|q| q.id == id) {
                        q.done = done;
                        q.total = total;
                        q.current = current;
                        q.index = index;
                        q.count = count;
                    }
                }
                TransferEvent::Finished { id, direction, files, skipped } => {
                    let mut msg = None;
                    let mut open = None;
                    if let Some(q) = self.queue.iter_mut().find(|q| q.id == id) {
                        q.status = QStatus::Done;
                        q.done = q.total;
                        q.skipped = skipped;
                        q.elapsed = q.started.map(|s| s.elapsed()).unwrap_or_default();
                        let verb = match direction {
                            Direction::Upload => "Uploaded",
                            Direction::Download => "Downloaded",
                        };
                        let skip = if skipped > 0 { format!(", {skipped} skipped") } else { String::new() };
                        msg = Some(if q.is_dir {
                            format!("{verb} folder {} ({files} files{skip}, {})", q.name, human_size(q.total))
                        } else if files == 0 && skipped > 0 {
                            format!("Skipped {} (already exists)", q.name)
                        } else {
                            format!("{verb} {} ({})", q.name, human_size(q.total))
                        });
                        if q.open_after && direction == Direction::Download {
                            open = Some((q.local.clone(), q.remote.clone(), q.name.clone()));
                        }
                    }
                    if let Some(m) = msg {
                        self.log(LogKind::Ok, m);
                    }
                    if let Some((local, remote, name)) = open {
                        self.open_edited(local, remote, name);
                    } else {
                        match direction {
                            Direction::Upload => refresh_remote = true,
                            Direction::Download => refresh_local = true,
                        }
                    }
                }
                TransferEvent::AskExists { id, direction, target, source_size, target_size } => {
                    self.ask = Some(AskState {
                        id,
                        direction,
                        target,
                        source_size,
                        target_size,
                        action: ExistsAction::Overwrite,
                        always: false,
                    });
                }
                TransferEvent::ExistsDefaultChanged(a) => {
                    self.settings.exists_action = a;
                    self.save_settings();
                    self.log(LogKind::Info, format!("From now on, existing files: {}", a.label()));
                }
                TransferEvent::Failed { id, error } => {
                    let mut name = String::new();
                    if let Some(q) = self.queue.iter_mut().find(|q| q.id == id) {
                        q.status = QStatus::Failed(error.clone());
                        q.elapsed = q.started.map(|s| s.elapsed()).unwrap_or_default();
                        name = q.name.clone();
                    }
                    self.log(LogKind::Err, format!("Transfer of {name} failed: {error}"));
                    self.tab = BottomTab::Failed;
                }
                TransferEvent::Cancelled { id } => {
                    if let Some(q) = self.queue.iter_mut().find(|q| q.id == id) {
                        q.status = QStatus::Cancelled;
                    }
                    if self.ask.as_ref().is_some_and(|a| a.id == id) {
                        self.ask = None;
                    }
                }
            }
        }
        // Refresh once the last pending job of that kind is done.
        let pending = |d: Direction| self.queue.iter().any(|q| q.is_active() && q.direction == d);
        let (dl_pending, ul_pending) = (pending(Direction::Download), pending(Direction::Upload));
        if refresh_local && !dl_pending {
            self.refresh(Side::Local);
        }
        if refresh_remote && !ul_pending {
            self.refresh(Side::Remote);
        }
    }

    // ----- navigation ----------------------------------------------------

    fn pane(&self, side: Side) -> &Pane {
        match side {
            Side::Local => &self.local,
            Side::Remote => &self.remote,
        }
    }

    fn pane_mut(&mut self, side: Side) -> &mut Pane {
        match side {
            Side::Local => &mut self.local,
            Side::Remote => &mut self.remote,
        }
    }

    fn local_go(&mut self, path: PathBuf) {
        match local::list_local(&path) {
            Ok(entries) => {
                let same = path == self.local_path;
                let dirs: Vec<String> = entries.iter().filter(|e| e.is_dir).map(|e| e.name.clone()).collect();
                self.local_tree.insert(path.clone(), sorted(dirs));
                if !same {
                    self.reveal_local = true;
                }
                self.local_path = path;
                self.local.path_edit = self.local_path.display().to_string();
                self.local.set_entries(entries, same);
            }
            Err(e) => {
                self.local.path_edit = self.local_path.display().to_string();
                self.log(LogKind::Err, format!("Cannot open {}: {e}", path.display()));
            }
        }
    }

    fn remote_go(&mut self, path: String) {
        if self.conn != ConnState::Connected {
            return;
        }
        self.remote_loading = true;
        let _ = self.browse_tx.send(BrowseCmd::List(path));
    }

    fn refresh(&mut self, side: Side) {
        match side {
            Side::Local => self.local_go(self.local_path.clone()),
            Side::Remote => self.remote_go(self.remote_path.clone()),
        }
    }

    fn go_up(&mut self, side: Side) {
        match side {
            Side::Local => {
                if let Some(p) = self.local_path.parent() {
                    self.local_go(p.to_path_buf());
                }
            }
            Side::Remote => {
                if let Some(p) = ftp::parent_remote(&self.remote_path) {
                    self.remote_go(p);
                }
            }
        }
    }

    fn has_parent(&self, side: Side) -> bool {
        match side {
            Side::Local => self.local_path.parent().is_some(),
            Side::Remote => {
                self.conn == ConnState::Connected && ftp::parent_remote(&self.remote_path).is_some()
            }
        }
    }

    // ----- transfers -----------------------------------------------------

    fn enqueue(&mut self, direction: Direction, local: PathBuf, remote: String, is_dir: bool, name: String) {
        self.enqueue_full(direction, local, remote, is_dir, name, false);
    }

    fn enqueue_full(
        &mut self,
        direction: Direction,
        local: PathBuf,
        remote: String,
        is_dir: bool,
        name: String,
        open_after: bool,
    ) {
        self.next_id += 1;
        let id = self.next_id;
        let cancel = Arc::new(AtomicBool::new(false));
        self.queue.push(QueueItem {
            id,
            direction,
            name,
            local: local.clone(),
            remote: remote.clone(),
            is_dir,
            open_after,
            skipped: 0,
            status: QStatus::Queued,
            done: 0,
            total: 0,
            current: String::new(),
            index: 0,
            count: 0,
            started: None,
            elapsed: Duration::ZERO,
            cancel: cancel.clone(),
        });
        let _ = self.xfer.tx.send(TransferCmd::Run(Job {
            id,
            direction,
            local,
            remote,
            is_dir,
            force_overwrite: open_after,
            cancel,
        }));
        self.tab = BottomTab::Queued;
    }

    /// Put failed or cancelled transfers back in the queue.
    fn retry(&mut self, ids: Vec<u64>) {
        for id in ids {
            let Some(pos) = self.queue.iter().position(|q| q.id == id) else { continue };
            let q = self.queue.remove(pos);
            self.enqueue_full(q.direction, q.local, q.remote, q.is_dir, q.name, q.open_after);
        }
    }

    /// View / edit: download a remote file to a temp folder and open it.
    fn view_remote(&mut self, e: &FileEntry) {
        self.next_id += 1;
        let dir = std::env::temp_dir().join("PuirkleFTP").join(format!("edit-{}", self.next_id));
        if let Err(err) = std::fs::create_dir_all(&dir) {
            self.log(LogKind::Err, format!("Cannot create temp folder: {err}"));
            return;
        }
        let remote = ftp::join_remote(&self.remote_path, &e.name);
        self.log(LogKind::Info, format!("Opening {} …", e.name));
        self.enqueue_full(Direction::Download, dir.join(&e.name), remote, false, e.name.clone(), true);
    }

    /// Called when a View/Edit download finished: open it and watch for changes.
    fn open_edited(&mut self, local: PathBuf, remote: String, name: String) {
        match local::open_with_default_app(&local) {
            Ok(()) => {
                let modified = std::fs::metadata(&local).and_then(|m| m.modified()).ok();
                self.log(
                    LogKind::Info,
                    format!("Opened {name}. If you change and save it, PuirkleFTP offers to upload it back."),
                );
                self.edits.push(EditWatch { local, remote, name, modified, asked: false });
            }
            Err(e) => self.log(LogKind::Err, format!("Cannot open {name}: {e}")),
        }
    }

    /// Look for opened files that were saved since we last checked.
    fn check_edits(&mut self) {
        if self.last_edit_check.elapsed() < Duration::from_secs(1) || self.dialog.is_some() {
            return;
        }
        self.last_edit_check = Instant::now();
        for (i, w) in self.edits.iter_mut().enumerate() {
            let now = std::fs::metadata(&w.local).and_then(|m| m.modified()).ok();
            if now != w.modified && !w.asked {
                w.modified = now;
                w.asked = true;
                self.dialog = Some(Dialog::Reupload { watch: i });
                return;
            }
        }
    }

    fn enqueue_entry(&mut self, from: Side, e: &FileEntry) {
        let local = self.local_path.join(&e.name);
        let remote = ftp::join_remote(&self.remote_path, &e.name);
        let direction = match from {
            Side::Local => Direction::Upload,
            Side::Remote => Direction::Download,
        };
        self.enqueue(direction, local, remote, e.is_dir, e.name.clone());
    }

    fn transfer_selected(&mut self, from: Side) {
        if self.conn != ConnState::Connected {
            self.log(LogKind::Err, "Connect to a server first.");
            return;
        }
        let items = self.pane(from).selected();
        if items.is_empty() {
            self.log(LogKind::Info, "Select one or more files first.");
            return;
        }
        for e in &items {
            self.enqueue_entry(from, e);
        }
    }

    fn upload_paths(&mut self, paths: Vec<PathBuf>) {
        if self.conn != ConnState::Connected {
            self.log(LogKind::Err, "Connect to a server first, then drop files to upload them.");
            return;
        }
        for p in paths {
            let Some(name) = p.file_name().map(|n| n.to_string_lossy().into_owned()) else {
                continue;
            };
            let is_dir = p.is_dir();
            let remote = ftp::join_remote(&self.remote_path, &name);
            self.enqueue(Direction::Upload, p, remote, is_dir, name);
        }
    }

    // ----- actions from panes -------------------------------------------

    fn handle_action(&mut self, side: Side, action: PaneAction) {
        if side == Side::Remote && self.conn != ConnState::Connected {
            return;
        }
        match action {
            PaneAction::Open(idx) => {
                let Some(e) = self.pane(side).entries.get(idx).cloned() else {
                    return;
                };
                let enterable = e.is_dir || (side == Side::Remote && e.is_link);
                if enterable {
                    match side {
                        Side::Local => self.local_go(self.local_path.join(&e.name)),
                        Side::Remote => {
                            let p = ftp::join_remote(&self.remote_path, &e.name);
                            self.remote_go(p);
                        }
                    }
                } else if self.conn == ConnState::Connected {
                    self.enqueue_entry(side, &e);
                } else {
                    self.log(LogKind::Info, "Connect to a server to upload this file.");
                }
            }
            PaneAction::GoUp => self.go_up(side),
            PaneAction::Transfer => self.transfer_selected(side),
            PaneAction::Rename => {
                let sel = self.pane(side).selected();
                if let [one] = sel.as_slice() {
                    self.dialog = Some(Dialog::Rename {
                        side,
                        old: one.name.clone(),
                        new: one.name.clone(),
                    });
                }
            }
            PaneAction::Delete => {
                let sel = self.pane(side).selected();
                if !sel.is_empty() {
                    self.dialog = Some(Dialog::Delete {
                        side,
                        items: sel.iter().map(|e| (e.name.clone(), e.is_dir)).collect(),
                    });
                }
            }
            PaneAction::NewFolder => {
                self.dialog = Some(Dialog::NewFolder {
                    side,
                    name: "New folder".into(),
                })
            }
            PaneAction::Refresh => self.refresh(side),
            PaneAction::View(idx) => {
                let Some(e) = self.pane(side).entries.get(idx).cloned() else {
                    return;
                };
                match side {
                    Side::Local => {
                        if let Err(err) = local::open_with_default_app(&self.local_path.join(&e.name)) {
                            self.log(LogKind::Err, format!("Cannot open {}: {err}", e.name));
                        }
                    }
                    Side::Remote if !e.is_dir => self.view_remote(&e),
                    Side::Remote => {}
                }
            }
        }
    }

    fn valid_name(&mut self, name: &str) -> bool {
        let ok = !name.trim().is_empty() && !name.contains(['/', '\\']) && name != "." && name != "..";
        if !ok {
            self.log(LogKind::Err, format!("\"{name}\" is not a valid name."));
        }
        ok
    }

    fn apply_dialog(&mut self, dialog: Dialog) {
        match dialog {
            Dialog::NewFolder { side, name } => {
                let name = name.trim().to_string();
                if !self.valid_name(&name) {
                    return;
                }
                match side {
                    Side::Local => {
                        match std::fs::create_dir(self.local_path.join(&name)) {
                            Ok(()) => self.log(LogKind::Ok, format!("Created folder {name}")),
                            Err(e) => self.log(LogKind::Err, format!("Could not create folder: {e}")),
                        }
                        self.refresh(Side::Local);
                    }
                    Side::Remote => {
                        let p = ftp::join_remote(&self.remote_path, &name);
                        let _ = self.browse_tx.send(BrowseCmd::Mkdir(p));
                    }
                }
            }
            Dialog::Rename { side, old, new } => {
                let new = new.trim().to_string();
                if new == old || !self.valid_name(&new) {
                    return;
                }
                match side {
                    Side::Local => {
                        let r = std::fs::rename(self.local_path.join(&old), self.local_path.join(&new));
                        match r {
                            Ok(()) => self.log(LogKind::Ok, format!("Renamed {old} → {new}")),
                            Err(e) => self.log(LogKind::Err, format!("Could not rename: {e}")),
                        }
                        self.refresh(Side::Local);
                    }
                    Side::Remote => {
                        let _ = self.browse_tx.send(BrowseCmd::Rename {
                            from: ftp::join_remote(&self.remote_path, &old),
                            to: ftp::join_remote(&self.remote_path, &new),
                        });
                    }
                }
            }
            Dialog::Delete { side, items } => match side {
                Side::Local => {
                    for (name, _) in &items {
                        let p = self.local_path.join(name);
                        match trash::delete(&p) {
                            Ok(()) => self.log(LogKind::Ok, format!("Moved {name} to the Recycle Bin")),
                            Err(e) => self.log(LogKind::Err, format!("Could not delete {name}: {e}")),
                        }
                    }
                    self.refresh(Side::Local);
                }
                Side::Remote => {
                    let list = items
                        .into_iter()
                        .map(|(n, d)| (ftp::join_remote(&self.remote_path, &n), d))
                        .collect();
                    let _ = self.browse_tx.send(BrowseCmd::Delete(list));
                }
            },
            Dialog::Reupload { watch } => {
                if let Some(w) = self.edits.get(watch) {
                    let (local, remote, name) = (w.local.clone(), w.remote.clone(), w.name.clone());
                    if self.conn == ConnState::Connected {
                        self.enqueue_full(Direction::Upload, local, remote, false, name, true);
                    } else {
                        self.log(LogKind::Err, format!("Reconnect to upload {name}."));
                    }
                }
            }
            Dialog::About => {}
        }
    }

    // ----- keyboard ------------------------------------------------------

    fn shortcuts(&mut self, ctx: &egui::Context) {
        if self.dialog.is_some() || self.ask.is_some() || ctx.wants_keyboard_input() {
            return;
        }
        let side = self.focus;
        let (f5, del, back, enter, f2, all) = ctx.input(|i| {
            (
                i.key_pressed(Key::F5),
                i.key_pressed(Key::Delete),
                i.key_pressed(Key::Backspace),
                i.key_pressed(Key::Enter),
                i.key_pressed(Key::F2),
                i.modifiers.command && i.key_pressed(Key::A),
            )
        });
        if f5 {
            self.refresh(side);
        }
        if del {
            self.handle_action(side, PaneAction::Delete);
        }
        if back {
            self.handle_action(side, PaneAction::GoUp);
        }
        if f2 {
            self.handle_action(side, PaneAction::Rename);
        }
        if enter {
            let sel: Vec<usize> = self.pane(side).sel.iter().copied().collect();
            if let [one] = sel.as_slice() {
                self.handle_action(side, PaneAction::Open(*one));
            } else if !sel.is_empty() {
                self.handle_action(side, PaneAction::Transfer);
            }
        }
        if all {
            let p = self.pane_mut(side);
            p.sel = (0..p.entries.len()).collect();
        }
    }

    // ----- UI: menu bar (File / View / Transfer / Server / Help) -----------

    fn menu_bar(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("menu")
            .frame(egui::Frame::none().fill(DEEP_BG).inner_margin(egui::Margin::symmetric(8.0, 2.0)))
            .show(ctx, |ui| {
                egui::menu::bar(ui, |ui| {
                    ui.menu_button("File", |ui| {
                        if ui.button("📒 Site Manager…").clicked() {
                            self.show_sites = true;
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button("Exit").clicked() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                    });
                    ui.menu_button("View", |ui| {
                        let mut changed = ui.checkbox(&mut self.settings.show_log, "Message log").changed();
                        changed |= ui.checkbox(&mut self.settings.show_trees, "Folder trees").changed();
                        if changed {
                            self.save_settings();
                        }
                        ui.separator();
                        if ui.button("⟳ Refresh both sides   F5").clicked() {
                            self.refresh(Side::Local);
                            self.refresh(Side::Remote);
                            ui.close_menu();
                        }
                    });
                    ui.menu_button("Transfer", |ui| {
                        ui.label(RichText::new("When a file already exists:").small().color(MUTED));
                        for a in ExistsAction::ALL {
                            if ui.radio(self.settings.exists_action == a, a.label()).clicked() {
                                self.set_exists_action(a);
                                ui.close_menu();
                            }
                        }
                        ui.separator();
                        let failed: Vec<u64> = self
                            .queue
                            .iter()
                            .filter(|q| matches!(q.status, QStatus::Failed(_) | QStatus::Cancelled))
                            .map(|q| q.id)
                            .collect();
                        if ui.add_enabled(!failed.is_empty(), egui::Button::new("⟳ Retry failed transfers")).clicked() {
                            self.retry(failed);
                            ui.close_menu();
                        }
                        if ui.button("Cancel all transfers").clicked() {
                            for q in &self.queue {
                                q.cancel.store(true, Ordering::SeqCst);
                            }
                            ui.close_menu();
                        }
                    });
                    ui.menu_button("Server", |ui| {
                        if ui
                            .add_enabled(self.active_site.is_some() || !self.form.host.is_empty(), egui::Button::new("Reconnect"))
                            .clicked()
                        {
                            let site = self.active_site.clone();
                            match site {
                                Some(s) => self.connect_with(s),
                                None => self.quick_connect(),
                            }
                            ui.close_menu();
                        }
                        if ui.add_enabled(self.conn != ConnState::Disconnected, egui::Button::new("Disconnect")).clicked() {
                            self.disconnect();
                            ui.close_menu();
                        }
                    });
                    ui.menu_button("Help", |ui| {
                        if ui.button("Check for updates…").clicked() {
                            self.updater.check_now(ctx, true);
                            ui.close_menu();
                        }
                        if ui.checkbox(&mut self.settings.check_updates, "Check for updates at startup").changed() {
                            self.save_settings();
                        }
                        ui.separator();
                        if ui.button("About PuirkleFTP").clicked() {
                            self.dialog = Some(Dialog::About);
                            ui.close_menu();
                        }
                    });
                });
            });
    }

    // ----- UI: top bar ---------------------------------------------------

    fn top_bar(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("top")
            .frame(
                egui::Frame::none()
                    .fill(Color32::from_rgb(28, 26, 40))
                    .inner_margin(egui::Margin::symmetric(12.0, 10.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("PuirkleFTP").size(18.0).strong().color(ACCENT));
                    ui.add_space(12.0);

                    let editable = self.conn == ConnState::Disconnected;
                    let mut submit = false;
                    ui.add_enabled_ui(editable, |ui| {
                        ui.label("Host");
                        let r = ui.add(
                            egui::TextEdit::singleline(&mut self.form.host)
                                .hint_text("ftp.example.com or sftp://host")
                                .desired_width(170.0),
                        );
                        submit |= r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                        ui.label("User");
                        let r = ui.add(
                            egui::TextEdit::singleline(&mut self.form.user)
                                .hint_text("anonymous")
                                .desired_width(110.0),
                        );
                        submit |= r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                        ui.label("Password");
                        let r = ui.add(
                            egui::TextEdit::singleline(&mut self.form.password)
                                .password(!self.show_password)
                                .desired_width(110.0),
                        );
                        submit |= r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                        if ui
                            .small_button("👁")
                            .on_hover_text("Show / hide password")
                            .clicked()
                        {
                            self.show_password = !self.show_password;
                        }
                        ui.label("Port");
                        let r = ui.add(egui::TextEdit::singleline(&mut self.port_text).desired_width(44.0));
                        submit |= r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                        let before = self.form.protocol;
                        egui::ComboBox::from_id_salt("protocol")
                            .selected_text(self.form.protocol.label())
                            .width(120.0)
                            .show_ui(ui, |ui| {
                                for p in Protocol::ALL {
                                    ui.selectable_value(&mut self.form.protocol, p, p.label());
                                }
                            });
                        // Switch between the usual ports (21 / 22) when the protocol changes.
                        if before != self.form.protocol && self.port_text.trim() == before.default_port().to_string() {
                            self.port_text = self.form.protocol.default_port().to_string();
                        }
                    });
                    if submit && editable {
                        self.quick_connect();
                    }

                    match self.conn {
                        ConnState::Disconnected => {
                            if ui.add(accent_button("⚡ Connect")).clicked() {
                                self.quick_connect();
                            }
                        }
                        ConnState::Connecting => {
                            ui.spinner();
                            if ui.button("Cancel").clicked() {
                                self.disconnect();
                            }
                        }
                        ConnState::Connected => {
                            if ui
                                .add(egui::Button::new(RichText::new("Disconnect").color(Color32::WHITE)).fill(Color32::from_rgb(120, 40, 50)))
                                .clicked()
                            {
                                self.disconnect();
                            }
                        }
                    }
                    if ui.button("📒 Sites").on_hover_text("Saved servers").clicked() {
                        self.show_sites = !self.show_sites;
                    }
                });
            });
    }

    // ----- UI: status bar ------------------------------------------------

    fn status_bar(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::bottom("status")
            .frame(
                egui::Frame::none()
                    .fill(Color32::from_rgb(20, 19, 28))
                    .inner_margin(egui::Margin::symmetric(12.0, 4.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let (color, text) = match self.conn {
                        ConnState::Disconnected => (MUTED, "Not connected".to_string()),
                        ConnState::Connecting => (WARN, "Connecting…".to_string()),
                        ConnState::Connected => {
                            let s = self.active_site.as_ref();
                            (
                                OK,
                                format!(
                                    "Connected to {} ({})",
                                    s.map(|s| s.host.as_str()).unwrap_or(""),
                                    s.map(|s| s.protocol.label()).unwrap_or("")
                                ),
                            )
                        }
                    };
                    ui.label(RichText::new("●").color(color));
                    ui.label(RichText::new(text).color(color));
                    ui.separator();
                    let active: Vec<&QueueItem> = self.queue.iter().filter(|q| q.is_active()).collect();
                    if !active.is_empty() {
                        let left: u64 = active.iter().map(|q| q.total.saturating_sub(q.done)).sum();
                        ui.label(format!("Queue: {} item(s), {} left", active.len(), human_size(left)));
                        ui.separator();
                    }
                    if let Some(last) = self.log.last() {
                        ui.add(
                            egui::Label::new(RichText::new(&last.text).color(log_color(last.kind)))
                                .wrap_mode(TextWrapMode::Truncate),
                        );
                    }
                });
            });
    }

    // ----- UI: transfers & log --------------------------------------------

    fn log_panel(&mut self, ctx: &egui::Context) {
        if !self.settings.show_log {
            return;
        }
        egui::TopBottomPanel::top("message_log")
            .resizable(true)
            .default_height(96.0)
            .min_height(48.0)
            .frame(egui::Frame::none().fill(DEEP_BG).inner_margin(egui::Margin::symmetric(10.0, 4.0)))
            .show(ctx, |ui| {
                self.log_ui(ui);
            });
    }

    fn bottom_panel(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::bottom("queue")
            .resizable(true)
            .default_height(190.0)
            .min_height(90.0)
            .show(ctx, |ui| {
                ui.add_space(4.0);
                let queued = self.queue.iter().filter(|q| q.is_active()).count();
                let failed: Vec<u64> = self
                    .queue
                    .iter()
                    .filter(|q| matches!(q.status, QStatus::Failed(_) | QStatus::Cancelled))
                    .map(|q| q.id)
                    .collect();
                let done = self.queue.iter().filter(|q| q.status == QStatus::Done).count();
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.tab, BottomTab::Queued, format!("Queued files ({queued})"));
                    ui.selectable_value(&mut self.tab, BottomTab::Failed, format!("Failed transfers ({})", failed.len()));
                    ui.selectable_value(&mut self.tab, BottomTab::Successful, format!("Successful transfers ({done})"));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| match self.tab {
                        BottomTab::Queued => {
                            if ui.add_enabled(queued > 0, egui::Button::new("Cancel all")).clicked() {
                                for q in &self.queue {
                                    q.cancel.store(true, Ordering::SeqCst);
                                }
                            }
                            egui::ComboBox::from_id_salt("exists_action")
                                .selected_text(format!("If file exists: {}", self.settings.exists_action.label()))
                                .width(250.0)
                                .show_ui(ui, |ui| {
                                    for a in ExistsAction::ALL {
                                        if ui.selectable_label(self.settings.exists_action == a, a.label()).clicked() {
                                            self.set_exists_action(a);
                                        }
                                    }
                                });
                        }
                        BottomTab::Failed => {
                            if ui.add_enabled(!failed.is_empty(), egui::Button::new("Clear")).clicked() {
                                self.queue.retain(|q| !matches!(q.status, QStatus::Failed(_) | QStatus::Cancelled));
                            }
                            if ui.add_enabled(!failed.is_empty(), accent_button("⟳ Retry all")).clicked() {
                                self.retry(failed.clone());
                                self.tab = BottomTab::Queued;
                            }
                        }
                        BottomTab::Successful => {
                            if ui.add_enabled(done > 0, egui::Button::new("Clear")).clicked() {
                                self.queue.retain(|q| q.status != QStatus::Done);
                            }
                        }
                    });
                });
                ui.separator();
                self.queue_ui(ui);
            });
    }
    fn queue_ui(&mut self, ui: &mut egui::Ui) {
        let tab = self.tab;
        let in_tab = |q: &QueueItem| match tab {
            BottomTab::Queued => q.is_active(),
            BottomTab::Failed => matches!(q.status, QStatus::Failed(_) | QStatus::Cancelled),
            BottomTab::Successful => q.status == QStatus::Done,
        };
        if !self.queue.iter().any(in_tab) {
            ui.add_space(10.0);
            ui.vertical_centered(|ui| {
                let text = match tab {
                    BottomTab::Queued => {
                        "Nothing in the queue. Double-click a file, drag files between the two sides, \
                         or drop files from Explorer onto the window."
                    }
                    BottomTab::Failed => "No failed transfers.",
                    BottomTab::Successful => "Finished transfers show up here.",
                };
                ui.label(RichText::new(text).color(MUTED));
            });
            return;
        }
        let mut remove: Option<u64> = None;
        let mut retry: Option<u64> = None;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                // Queue in order (next one first); history newest first.
                let items: Vec<&QueueItem> = if tab == BottomTab::Queued {
                    self.queue.iter().filter(|q| in_tab(q)).collect()
                } else {
                    self.queue.iter().rev().filter(|q| in_tab(q)).collect()
                };
                for q in items {
                    ui.horizontal(|ui| {
                        let (arrow, col) = match q.direction {
                            Direction::Upload => ("⬆", ACCENT),
                            Direction::Download => ("⬇", OK),
                        };
                        ui.label(RichText::new(arrow).color(col).strong());
                        let icon = if q.is_dir { "📁" } else { "📄" };
                        ui.add_sized(
                            [200.0, 18.0],
                            egui::Label::new(format!("{icon} {}", q.name)).wrap_mode(TextWrapMode::Truncate),
                        )
                        .on_hover_text(&q.name);

                        let frac = if q.total > 0 {
                            (q.done as f32 / q.total as f32).clamp(0.0, 1.0)
                        } else if q.status == QStatus::Done {
                            1.0
                        } else {
                            0.0
                        };
                        let elapsed = match q.status {
                            QStatus::Running => q.started.map(|s| s.elapsed()).unwrap_or_default(),
                            _ => q.elapsed,
                        };
                        let speed = if elapsed.as_secs_f64() > 0.3 {
                            q.done as f64 / elapsed.as_secs_f64()
                        } else {
                            0.0
                        };
                        let (status_text, status_col) = match &q.status {
                            QStatus::Queued => ("Waiting…".to_string(), MUTED),
                            QStatus::Running => {
                                let eta = if speed > 0.0 && q.total > q.done {
                                    let secs = ((q.total - q.done) as f64 / speed) as u64;
                                    format!(" · {} left", fmt_secs(secs))
                                } else {
                                    String::new()
                                };
                                (format!("{}/s{eta}", human_size(speed as u64)), WARN)
                            }
                            QStatus::Done if q.skipped > 0 && q.count == q.skipped => ("Skipped".to_string(), MUTED),
                            QStatus::Done if q.skipped > 0 => (format!("✔ Done, {} skipped", q.skipped), OK),
                            QStatus::Done => ("✔ Done".to_string(), OK),
                            QStatus::Failed(_) => ("✖ Failed".to_string(), ERR),
                            QStatus::Cancelled => ("Cancelled".to_string(), MUTED),
                        };

                        let bar_w = (ui.available_width() - 240.0).max(80.0);
                        let bar_text = if q.count > 1 {
                            format!(
                                "{:.0}%  ·  {} / {}  ·  file {} of {}",
                                frac * 100.0,
                                human_size(q.done),
                                human_size(q.total),
                                q.index,
                                q.count
                            )
                        } else {
                            format!("{:.0}%  ·  {} / {}", frac * 100.0, human_size(q.done), human_size(q.total))
                        };
                        let bar = egui::ProgressBar::new(frac)
                            .desired_width(bar_w)
                            .fill(match q.status {
                                QStatus::Failed(_) => ERR.linear_multiply(0.6),
                                QStatus::Done => Color32::from_rgb(40, 140, 100),
                                _ => ACCENT_DIM,
                            })
                            .text(bar_text);
                        let r = ui.add(bar);
                        if !q.current.is_empty() && q.status == QStatus::Running {
                            r.on_hover_text(format!("Now: {}", q.current));
                        }
                        let lbl = ui.add_sized(
                            [170.0, 18.0],
                            egui::Label::new(RichText::new(status_text).color(status_col))
                                .wrap_mode(TextWrapMode::Truncate),
                        );
                        if let QStatus::Failed(e) = &q.status {
                            lbl.on_hover_text(e);
                        }
                        if q.is_active() {
                            if ui.small_button("✖").on_hover_text("Cancel").clicked() {
                                q.cancel.store(true, Ordering::SeqCst);
                            }
                        } else {
                            if q.status != QStatus::Done && ui.small_button("⟳").on_hover_text("Retry").clicked() {
                                retry = Some(q.id);
                            }
                            if ui.small_button("🗙").on_hover_text("Remove from list").clicked() {
                                remove = Some(q.id);
                            }
                        }
                    });
                }
            });
        if let Some(id) = remove {
            self.queue.retain(|q| q.id != id);
        }
        if let Some(id) = retry {
            self.retry(vec![id]);
        }
    }

    fn log_ui(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show(ui, |ui| {
                for l in &self.log {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(&l.time).monospace().color(MUTED));
                        ui.label(RichText::new(&l.text).color(log_color(l.kind)));
                    });
                }
            });
    }

    // ----- UI: the two file panes -------------------------------------------

    fn pane_ui(&mut self, ui: &mut egui::Ui, side: Side) {
        let pane_rect = ui.max_rect();
        let connected = self.conn == ConnState::Connected;
        let focused = self.focus == side;
        let mut action: Option<PaneAction> = None;
        let mut nav_local: Option<PathBuf> = None;
        let mut nav_remote: Option<String> = None;

        let stroke = if focused {
            Stroke::new(1.5_f32, ACCENT_DIM)
        } else {
            Stroke::new(1.0_f32, Color32::from_gray(55))
        };
        egui::Frame::none()
            .stroke(stroke)
            .rounding(8.0)
            .fill(Color32::from_rgb(26, 25, 36))
            .inner_margin(8.0)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());

                // Title row
                ui.horizontal(|ui| {
                    let (icon, title) = match side {
                        Side::Local => ("💻", "This computer".to_string()),
                        Side::Remote => (
                            "🌐",
                            match (&self.conn, &self.active_site) {
                                (ConnState::Connected, Some(s)) => format!("Server · {}", s.host),
                                _ => "Server".to_string(),
                            },
                        ),
                    };
                    ui.label(RichText::new(format!("{icon}  {title}")).size(15.0).strong());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if side == Side::Local || connected {
                            ui.label(RichText::new(self.pane(side).summary()).color(MUTED).small());
                        }
                        if side == Side::Remote && self.remote_loading {
                            ui.spinner();
                        }
                    });
                });

                // Toolbar
                let enabled = side == Side::Local || connected;
                ui.add_enabled_ui(enabled, |ui| {
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(self.has_parent(side), egui::Button::new("⬆"))
                            .on_hover_text("Up one folder (Backspace)")
                            .clicked()
                        {
                            action = Some(PaneAction::GoUp);
                        }
                        if ui.button("🏠").on_hover_text("Home folder").clicked() {
                            match side {
                                Side::Local => nav_local = dirs::home_dir(),
                                Side::Remote => nav_remote = self.remote_home.clone(),
                            }
                        }
                        if ui.button("⟳").on_hover_text("Refresh (F5)").clicked() {
                            action = Some(PaneAction::Refresh);
                        }
                        if side == Side::Local && self.drives.len() > 1 {
                            let cur = self.local_path.display().to_string();
                            let cur_drive = self
                                .drives
                                .iter()
                                .find(|d| cur.to_uppercase().starts_with(&d.to_uppercase()))
                                .cloned()
                                .unwrap_or_default();
                            egui::ComboBox::from_id_salt("drives")
                                .selected_text(cur_drive.trim_end_matches('\\'))
                                .width(52.0)
                                .show_ui(ui, |ui| {
                                    for d in &self.drives {
                                        if ui.selectable_label(*d == cur_drive, d.as_str()).clicked() {
                                            nav_local = Some(PathBuf::from(d));
                                        }
                                    }
                                });
                        }
                        let pane = self.pane_mut(side);
                        let r = ui.add(
                            egui::TextEdit::singleline(&mut pane.path_edit)
                                .desired_width(f32::INFINITY)
                                .hint_text("Type a path and press Enter"),
                        );
                        if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                            let p = pane.path_edit.trim().to_string();
                            match side {
                                Side::Local => nav_local = Some(PathBuf::from(p)),
                                Side::Remote => nav_remote = Some(p),
                            }
                        }
                    });
                    ui.add(
                        egui::TextEdit::singleline(&mut self.pane_mut(side).filter)
                            .hint_text("🔍 Filter by name…")
                            .desired_width(f32::INFINITY),
                    );
                });
                ui.add_space(2.0);

                if self.settings.show_trees && (side == Side::Local || connected) {
                    let tree_h = ((ui.available_height() - 52.0) * 0.34).clamp(60.0, 240.0);
                    egui::Frame::none()
                        .fill(DEEP_BG)
                        .rounding(6.0)
                        .inner_margin(4.0)
                        .show(ui, |ui| {
                            egui::ScrollArea::both()
                                .id_salt(("tree", side as u8))
                                .auto_shrink([false, false])
                                .min_scrolled_height(tree_h)
                                .max_height(tree_h)
                                .show(ui, |ui| {
                                    ui.spacing_mut().item_spacing.y = 2.0;
                                    match side {
                                        Side::Local => self.local_tree_ui(ui, &mut nav_local),
                                        Side::Remote => self.remote_tree_ui(ui, &mut nav_remote),
                                    }
                                });
                        });
                    ui.add_space(4.0);
                }
                let table_h = (ui.available_height() - 52.0).max(60.0);
                if side == Side::Remote && !connected {
                    let (rect, _) = ui.allocate_exact_size(
                        Vec2::new(ui.available_width(), table_h),
                        Sense::hover(),
                    );
                    let mut child = ui.new_child(
                        egui::UiBuilder::new()
                            .max_rect(rect)
                            .layout(Layout::top_down(Align::Center)),
                    );
                    child.add_space(table_h * 0.3);
                    match self.conn {
                        ConnState::Connecting => {
                            child.spinner();
                            child.label(RichText::new("Connecting…").color(WARN));
                        }
                        _ => {
                            child.label(RichText::new("🌐").size(40.0).color(ACCENT_DIM));
                            child.label(RichText::new("Not connected").size(16.0).strong());
                            child.label(
                                RichText::new("Enter a host, user and password above, then click Connect.")
                                    .color(MUTED),
                            );
                            child.add_space(6.0);
                            if child.button("📒 Open Site Manager").clicked() {
                                self.show_sites = true;
                            }
                        }
                    }
                } else {
                    let has_parent = self.has_parent(side);
                    let pane = self.pane_mut(side);
                    let a = ui
                        .push_id(("table", side as u8), |ui| {
                            file_table(ui, pane, side, has_parent, table_h, connected)
                        })
                        .inner;
                    if a.is_some() {
                        action = a;
                    }
                }

                // Bottom action bar
                ui.add_space(4.0);
                ui.add_enabled_ui(enabled, |ui| {
                    ui.horizontal(|ui| {
                        let n = self.pane(side).sel.len();
                        if ui.button("📁 New folder").clicked() {
                            action = Some(PaneAction::NewFolder);
                        }
                        if ui.add_enabled(n == 1, egui::Button::new("✏ Rename")).clicked() {
                            action = Some(PaneAction::Rename);
                        }
                        if ui.add_enabled(n > 0, egui::Button::new("🗑 Delete")).clicked() {
                            action = Some(PaneAction::Delete);
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let label = match side {
                                Side::Local => "Upload  ➡",
                                Side::Remote => "⬅  Download",
                            };
                            let hint = match side {
                                Side::Local => "Send the selected items to the server",
                                Side::Remote => "Save the selected items to this computer",
                            };
                            if ui
                                .add_enabled(connected && n > 0, accent_button(label))
                                .on_hover_text(hint)
                                .clicked()
                            {
                                action = Some(PaneAction::Transfer);
                            }
                        });
                    });
                });
            });

        // Remember which pane was used last (for keyboard shortcuts).
        if ui.rect_contains_pointer(pane_rect) && ui.input(|i| i.pointer.any_pressed()) {
            self.focus = side;
        }

        // Drop target for rows dragged from the other pane.
        if let Some(p) = egui::DragAndDrop::payload::<DragPayload>(ui.ctx()) {
            if p.0 != side && ui.rect_contains_pointer(pane_rect) {
                ui.painter()
                    .rect_stroke(pane_rect.shrink(2.0), 8.0, Stroke::new(2.5_f32, ACCENT));
                if ui.input(|i| i.pointer.any_released()) {
                    egui::DragAndDrop::clear_payload(ui.ctx());
                    self.transfer_selected(p.0);
                }
            }
        }

        if let Some(p) = nav_local {
            self.local_go(p);
        }
        if let Some(p) = nav_remote {
            self.remote_go(p);
        }
        if let Some(a) = action {
            self.handle_action(side, a);
        }
    }

    // ----- UI: "target file already exists" (like FileZilla) --------------

    fn ask_ui(&mut self, ctx: &egui::Context) {
        let Some(ask) = self.ask.as_mut() else { return };
        let mut answer: Option<Option<ExistsAction>> = None;
        egui::Window::new("Target file already exists")
            .collapsible(false)
            .resizable(false)
            .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
            .min_width(420.0)
            .show(ctx, |ui| {
                let (where_, src) = match ask.direction {
                    Direction::Download => ("on this computer", "Server file"),
                    Direction::Upload => ("on the server", "Your file"),
                };
                ui.label(format!("This file already exists {where_}:"));
                ui.label(RichText::new(&ask.target).strong());
                ui.add_space(6.0);
                egui::Grid::new("ask_sizes").num_columns(2).spacing([16.0, 4.0]).show(ui, |ui| {
                    ui.label(RichText::new(src).color(MUTED));
                    ui.label(human_size(ask.source_size));
                    ui.end_row();
                    ui.label(RichText::new("Existing file").color(MUTED));
                    ui.label(human_size(ask.target_size));
                    ui.end_row();
                });
                ui.add_space(6.0);
                ui.label("What should happen?");
                for a in [
                    ExistsAction::Overwrite,
                    ExistsAction::OverwriteIfDifferent,
                    ExistsAction::Resume,
                    ExistsAction::Skip,
                ] {
                    ui.radio_value(&mut ask.action, a, a.label());
                }
                ui.add_space(4.0);
                ui.checkbox(&mut ask.always, "Always use this action");
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.add(accent_button("OK")).clicked() {
                        answer = Some(Some(ask.action));
                    }
                    if ui.button("Cancel transfer").clicked() {
                        answer = Some(None);
                    }
                });
            });
        let Some(answer) = answer else { return };
        let ask = self.ask.take().expect("ask present");
        match answer {
            Some(action) => {
                let _ = self.xfer.answer.send(ExistsAnswer { action, always: ask.always });
            }
            None => {
                if let Some(q) = self.queue.iter().find(|q| q.id == ask.id) {
                    q.cancel.store(true, Ordering::SeqCst);
                }
            }
        }
    }

    // ----- UI: folder trees ---------------------------------------------

    fn local_tree_ui(&mut self, ui: &mut egui::Ui, nav: &mut Option<PathBuf>) {
        let reveal = std::mem::take(&mut self.reveal_local);
        let current = self.local_path.clone();
        let roots: Vec<PathBuf> = if self.drives.is_empty() {
            vec![PathBuf::from("/")]
        } else {
            self.drives.iter().map(PathBuf::from).collect()
        };
        for r in roots {
            let label = r.display().to_string();
            local_node(ui, &mut self.local_tree, &r, &label, &current, reveal, nav);
        }
    }

    fn remote_tree_ui(&mut self, ui: &mut egui::Ui, nav: &mut Option<String>) {
        let reveal = std::mem::take(&mut self.reveal_remote);
        let current = self.remote_path.clone();
        let mut need = Vec::new();
        remote_node(ui, &self.remote_tree, "/", "/", &current, reveal, nav, &mut need);
        for p in need {
            if self.remote_peeking.insert(p.clone()) {
                let _ = self.browse_tx.send(BrowseCmd::Peek(p));
            }
        }
    }

    // ----- UI: dialogs -------------------------------------------------

    fn dialog_ui(&mut self, ctx: &egui::Context) {
        let Some(mut dialog) = self.dialog.take() else {
            return;
        };
        let title = match &dialog {
            Dialog::NewFolder { .. } => "📁 New folder",
            Dialog::Rename { .. } => "✏ Rename",
            Dialog::Delete { .. } => "🗑 Delete",
            Dialog::Reupload { .. } => "File changed",
            Dialog::About => "About PuirkleFTP",
        };
        let mut result: Option<bool> = None;
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
            .min_width(320.0)
            .show(ctx, |ui| {
                let enter = ui.input(|i| i.key_pressed(Key::Enter));
                match &mut dialog {
                    Dialog::NewFolder { name, .. } => {
                        ui.label("Folder name:");
                        let r = ui.add(egui::TextEdit::singleline(name).desired_width(300.0));
                        r.request_focus();
                        if enter {
                            result = Some(true);
                        }
                    }
                    Dialog::Rename { old, new, .. } => {
                        ui.label(format!("New name for \"{old}\":"));
                        let r = ui.add(egui::TextEdit::singleline(new).desired_width(300.0));
                        r.request_focus();
                        if enter {
                            result = Some(true);
                        }
                    }
                    Dialog::Reupload { watch } => {
                        if let Some(w) = self.edits.get(*watch) {
                            ui.label(format!("\"{}\" was changed on this computer.", w.name));
                            ui.label(format!("Upload it back to {} ?", w.remote));
                        }
                    }
                    Dialog::About => {
                        ui.label(RichText::new("PuirkleFTP").size(20.0).strong().color(ACCENT));
                        ui.label(format!("Version {}", crate::update::VERSION));
                        ui.label("A simple FTP, FTPS and SFTP client.");
                        ui.label(RichText::new(format!("github.com/{}", crate::update::REPO)).color(MUTED));
                    }
                    Dialog::Delete { side, items } => {
                        ui.label(format!("Delete {} item(s)?", items.len()));
                        ui.add_space(4.0);
                        for (name, is_dir) in items.iter().take(8) {
                            let icon = if *is_dir { "📁" } else { "📄" };
                            ui.label(RichText::new(format!("  {icon} {name}")).color(MUTED));
                        }
                        if items.len() > 8 {
                            ui.label(RichText::new(format!("  …and {} more", items.len() - 8)).color(MUTED));
                        }
                        ui.add_space(4.0);
                        match side {
                            Side::Local => {
                                ui.label("They will be moved to the Recycle Bin.");
                            }
                            Side::Remote => {
                                ui.label(
                                    RichText::new("This permanently deletes them from the server (folders include everything inside).")
                                        .color(WARN),
                                );
                            }
                        }
                    }
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let (label, color) = match &dialog {
                        Dialog::Delete { .. } => ("Delete", DANGER),
                        Dialog::NewFolder { .. } => ("Create", ACCENT),
                        Dialog::Rename { .. } => ("Rename", ACCENT),
                        Dialog::Reupload { .. } => ("Upload", ACCENT),
                        Dialog::About => ("OK", ACCENT),
                    };
                    if ui
                        .add(egui::Button::new(RichText::new(label).color(Color32::WHITE).strong()).fill(color))
                        .clicked()
                    {
                        result = Some(true);
                    }
                    if !matches!(dialog, Dialog::About) && ui.button(if matches!(dialog, Dialog::Reupload { .. }) { "No" } else { "Cancel" }).clicked() {
                        result = Some(false);
                    }
                });
            });
        if ctx.input(|i| i.key_pressed(Key::Escape)) {
            result = Some(false);
        }
        if result.is_some() {
            if let Dialog::Reupload { watch } = &dialog {
                if let Some(w) = self.edits.get_mut(*watch) {
                    w.asked = false;
                }
            }
        }
        match result {
            Some(true) => self.apply_dialog(dialog),
            Some(false) => {}
            None => self.dialog = Some(dialog),
        }
    }

    // ----- UI: site manager -------------------------------------------------

    fn sites_ui(&mut self, ctx: &egui::Context) {
        if !self.show_sites {
            return;
        }
        let mut open = true;
        let mut pick: Option<usize> = None;
        let mut new_site = false;
        let mut from_quick = false;
        let mut delete = false;
        let mut save = false;
        let mut connect = false;

        egui::Window::new("📒 Site Manager")
            .open(&mut open)
            .collapsible(false)
            .default_width(640.0)
            .show(ctx, |ui| {
                ui.horizontal_top(|ui| {
                    ui.vertical(|ui| {
                        ui.set_width(190.0);
                        ui.label(RichText::new("Saved servers").strong());
                        egui::Frame::none()
                            .fill(Color32::from_rgb(20, 19, 28))
                            .rounding(6.0)
                            .inner_margin(6.0)
                            .show(ui, |ui| {
                                egui::ScrollArea::vertical()
                                    .max_height(260.0)
                                    .min_scrolled_height(200.0)
                                    .auto_shrink([false, false])
                                    .show(ui, |ui| {
                                        if self.sites.is_empty() {
                                            ui.label(RichText::new("No saved servers yet.\nClick ➕ New.").color(MUTED));
                                        }
                                        for (i, s) in self.sites.iter().enumerate() {
                                            if ui
                                                .selectable_label(self.site_sel == Some(i), format!("🌐 {}", s.display_name()))
                                                .clicked()
                                            {
                                                pick = Some(i);
                                            }
                                        }
                                    });
                            });
                        ui.horizontal(|ui| {
                            if ui.button("➕ New").clicked() {
                                new_site = true;
                            }
                            if ui.add_enabled(self.site_sel.is_some(), egui::Button::new("🗑 Delete")).clicked() {
                                delete = true;
                            }
                        });
                        if ui
                            .button("Copy from quick connect")
                            .on_hover_text("Start a new site from what is typed in the top bar")
                            .clicked()
                        {
                            from_quick = true;
                        }
                    });
                    ui.separator();
                    ui.vertical(|ui| {
                        let s = &mut self.site_edit;
                        egui::Grid::new("site_form")
                            .num_columns(2)
                            .spacing([10.0, 8.0])
                            .show(ui, |ui| {
                                ui.label("Name");
                                ui.add(egui::TextEdit::singleline(&mut s.name).hint_text("My website").desired_width(260.0));
                                ui.end_row();
                                ui.label("Protocol");
                                let before = s.protocol;
                                egui::ComboBox::from_id_salt("site_proto")
                                    .selected_text(s.protocol.label())
                                    .width(260.0)
                                    .show_ui(ui, |ui| {
                                        for p in Protocol::ALL {
                                            ui.selectable_value(&mut s.protocol, p, p.label());
                                        }
                                    });
                                if before != s.protocol && s.port == before.default_port() {
                                    s.port = s.protocol.default_port();
                                }
                                ui.end_row();
                                ui.label("Host");
                                ui.add(egui::TextEdit::singleline(&mut s.host).hint_text("ftp.example.com").desired_width(260.0));
                                ui.end_row();
                                ui.label("Port");
                                ui.add(egui::DragValue::new(&mut s.port).range(1..=65535));
                                ui.end_row();
                                ui.label("User");
                                ui.add(egui::TextEdit::singleline(&mut s.user).hint_text("anonymous").desired_width(260.0));
                                ui.end_row();
                                ui.label("Password");
                                ui.add(egui::TextEdit::singleline(&mut s.password).password(true).desired_width(260.0));
                                ui.end_row();
                                ui.label("");
                                ui.checkbox(&mut s.save_password, "Remember password")
                                    .on_hover_text("Stored unencrypted in your user profile");
                                ui.end_row();
                                if s.protocol == Protocol::Sftp {
                                    ui.label("Key file");
                                    ui.horizontal(|ui| {
                                        ui.add(
                                            egui::TextEdit::singleline(&mut s.key_file)
                                                .hint_text("(optional) private key, e.g. id_ed25519")
                                                .desired_width(200.0),
                                        );
                                        if ui.button("Browse…").clicked() {
                                            let mut dlg = rfd::FileDialog::new().set_title("Choose your SSH private key");
                                            if let Some(ssh) = dirs::home_dir().map(|h| h.join(".ssh")).filter(|p| p.is_dir()) {
                                                dlg = dlg.set_directory(ssh);
                                            }
                                            if let Some(f) = dlg.pick_file() {
                                                s.key_file = f.display().to_string();
                                            }
                                        }
                                    });
                                    ui.end_row();
                                }
                                ui.label("Server folder");
                                ui.add(egui::TextEdit::singleline(&mut s.remote_dir).hint_text("(default)").desired_width(260.0));
                                ui.end_row();
                                ui.label("Local folder");
                                ui.add(egui::TextEdit::singleline(&mut s.local_dir).hint_text("(keep current)").desired_width(260.0));
                                ui.end_row();
                            });
                        if self.site_edit.save_password {
                            ui.label(
                                RichText::new("⚠ Remembered passwords are saved as plain text on this PC.")
                                    .small()
                                    .color(WARN),
                            );
                        }
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if ui.button("💾 Save").clicked() {
                                save = true;
                            }
                            if ui.add(accent_button("⚡ Connect")).clicked() {
                                connect = true;
                            }
                        });
                    });
                });
            });

        if let Some(i) = pick {
            self.site_sel = Some(i);
            self.site_edit = self.sites[i].clone();
        }
        if new_site {
            self.site_sel = None;
            self.site_edit = Site::default();
        }
        if from_quick {
            self.site_sel = None;
            let mut s = self.form.clone();
            s.port = self.port_text.trim().parse().unwrap_or(s.protocol.default_port());
            s.normalize();
            s.name = s.host.clone();
            self.site_edit = s;
        }
        if delete {
            if let Some(i) = self.site_sel.take() {
                let s = self.sites.remove(i);
                self.persist_sites();
                self.log(LogKind::Info, format!("Removed site {}", s.display_name()));
                self.site_edit = Site::default();
            }
        }
        if save || connect {
            let mut s = self.site_edit.clone();
            s.normalize();
            if s.name.trim().is_empty() {
                s.name = s.host.clone();
            }
            self.site_edit = s.clone();
            if save {
                match self.site_sel {
                    Some(i) => self.sites[i] = s.clone(),
                    None => {
                        self.sites.push(s.clone());
                        self.site_sel = Some(self.sites.len() - 1);
                    }
                }
                self.persist_sites();
                self.log(LogKind::Ok, format!("Saved site {}", s.display_name()));
            }
            if connect {
                self.show_sites = false;
                self.connect_with(s);
                return;
            }
        }
        if !open {
            self.show_sites = false;
        }
    }

    fn persist_sites(&mut self) {
        if let Err(e) = sites::save(&self.sites) {
            self.log(LogKind::Err, format!("Could not save sites: {e}"));
        }
    }

    // ----- drag & drop extras ---------------------------------------------

    fn os_drops(&mut self, ctx: &egui::Context) {
        let dropped: Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().filter_map(|f| f.path.clone()).collect());
        if !dropped.is_empty() {
            self.upload_paths(dropped);
        }
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());
        if hovering {
            let screen = ctx.screen_rect();
            let painter = ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, egui::Id::new("drop_overlay")));
            painter.rect_filled(screen, 0.0, Color32::from_black_alpha(170));
            let text = if self.conn == ConnState::Connected {
                format!("Drop to upload to  {}", self.remote_path)
            } else {
                "Connect to a server first to upload files".to_string()
            };
            painter.text(
                screen.center(),
                Align2::CENTER_CENTER,
                text,
                egui::FontId::proportional(24.0),
                Color32::WHITE,
            );
        }
    }

    fn drag_ghost(&self, ctx: &egui::Context) {
        let Some(p) = egui::DragAndDrop::payload::<DragPayload>(ctx) else {
            return;
        };
        let Some(pos) = ctx.pointer_latest_pos() else {
            return;
        };
        let n = self.pane(p.0).sel.len();
        let text = match p.0 {
            Side::Local => format!("⬆ Upload {n} item(s)"),
            Side::Remote => format!("⬇ Download {n} item(s)"),
        };
        egui::Area::new(egui::Id::new("drag_ghost"))
            .fixed_pos(pos + Vec2::new(14.0, 10.0))
            .order(egui::Order::Tooltip)
            .interactable(false)
            .show(ctx, |ui| {
                egui::Frame::popup(ui.style()).show(ui, |ui| {
                    ui.label(RichText::new(text).strong());
                });
            });
    }
}

impl eframe::App for PuirkleApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_events();
        self.check_edits();
        self.shortcuts(ctx);

        self.menu_bar(ctx);
        self.updater.ui(ctx, Some("Transfers in progress will stop when it restarts."));
        self.top_bar(ctx);
        self.log_panel(ctx);
        self.status_bar(ctx);
        self.bottom_panel(ctx);
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(Color32::from_rgb(19, 18, 26)).inner_margin(8.0))
            .show(ctx, |ui| {
                ui.columns(2, |cols| {
                    self.pane_ui(&mut cols[0], Side::Local);
                    self.pane_ui(&mut cols[1], Side::Remote);
                });
            });

        self.sites_ui(ctx);
        self.ask_ui(ctx);
        self.dialog_ui(ctx);
        self.drag_ghost(ctx);
        self.os_drops(ctx);

        if self.queue.iter().any(|q| q.status == QStatus::Running) {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
    }
}

// ---------------------------------------------------------------------------
// The file list table (shared by both panes)
// ---------------------------------------------------------------------------

fn file_table(
    ui: &mut egui::Ui,
    pane: &mut Pane,
    side: Side,
    has_parent: bool,
    height: f32,
    connected: bool,
) -> Option<PaneAction> {
    let mods = ui.input(|i| i.modifiers);
    let filter = pane.filter.trim().to_lowercase();
    let visible: Vec<usize> = (0..pane.entries.len())
        .filter(|&i| filter.is_empty() || pane.entries[i].name.to_lowercase().contains(&filter))
        .collect();
    let offset = usize::from(has_parent);
    let mut action: Option<PaneAction> = None;
    let mut sort_click: Option<SortKey> = None;
    let transfer_label = match side {
        Side::Local => "⬆  Upload to server",
        Side::Remote => "⬇  Download to this computer",
    };

    TableBuilder::new(ui)
        .striped(true)
        .sense(Sense::click_and_drag())
        .cell_layout(Layout::left_to_right(Align::Center))
        .column(Column::remainder().at_least(140.0).clip(true))
        .column(Column::exact(80.0))
        .column(Column::exact(128.0))
        .min_scrolled_height(height)
        .max_scroll_height(height)
        .auto_shrink([false, false])
        .header(24.0, |mut header| {
            for (key, label) in [
                (SortKey::Name, "Name"),
                (SortKey::Size, "Size"),
                (SortKey::Modified, "Modified"),
            ] {
                header.col(|ui| {
                    let arrow = if pane.sort == key {
                        if pane.asc {
                            "  ⬆"
                        } else {
                            "  ⬇"
                        }
                    } else {
                        ""
                    };
                    if ui
                        .add(egui::Button::new(RichText::new(format!("{label}{arrow}")).strong()).frame(false))
                        .on_hover_text("Click to sort")
                        .clicked()
                    {
                        sort_click = Some(key);
                    }
                });
            }
        })
        .body(|body| {
            body.rows(22.0, visible.len() + offset, |mut row| {
                let r = row.index();
                if has_parent && r == 0 {
                    row.col(|ui| {
                        ui.label(RichText::new("📁  ..").color(DIR_COLOR));
                    });
                    row.col(|_| {});
                    row.col(|_| {});
                    let resp = row.response();
                    if resp.clicked() {
                        if is_double_click(&mut pane.last_click, usize::MAX) {
                            action = Some(PaneAction::GoUp);
                        }
                    }
                    resp.on_hover_text("Parent folder");
                    return;
                }
                let pos = r - offset;
                let idx = visible[pos];
                let (name, icon, is_dir, size, modified) = {
                    let e = &pane.entries[idx];
                    (e.name.clone(), e.icon(), e.is_dir, e.size, e.modified)
                };
                row.set_selected(pane.sel.contains(&idx));
                row.col(|ui| {
                    let color = if is_dir { DIR_COLOR } else { ui.visuals().text_color() };
                    ui.label(RichText::new(icon).color(color));
                    ui.add(
                        egui::Label::new(RichText::new(&name).color(if is_dir {
                            Color32::from_rgb(240, 236, 255)
                        } else {
                            ui.visuals().text_color()
                        }))
                        .wrap_mode(TextWrapMode::Truncate),
                    );
                });
                row.col(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if !is_dir {
                            ui.label(human_size(size));
                        }
                    });
                });
                row.col(|ui| {
                    ui.label(RichText::new(format_time(modified)).color(MUTED));
                });

                let resp = row.response();
                if resp.clicked() {
                    if mods.command {
                        if !pane.sel.remove(&idx) {
                            pane.sel.insert(idx);
                        }
                        pane.anchor = Some(idx);
                    } else if mods.shift {
                        let anchor_pos = pane.anchor.and_then(|a| visible.iter().position(|&v| v == a));
                        match anchor_pos {
                            Some(a) => {
                                let (lo, hi) = (a.min(pos), a.max(pos));
                                pane.sel.clear();
                                pane.sel.extend(visible[lo..=hi].iter().copied());
                            }
                            None => {
                                pane.sel.clear();
                                pane.sel.insert(idx);
                                pane.anchor = Some(idx);
                            }
                        }
                    } else {
                        pane.sel.clear();
                        pane.sel.insert(idx);
                        pane.anchor = Some(idx);
                    }
                }
                if (resp.secondary_clicked() || resp.drag_started()) && !pane.sel.contains(&idx) {
                    pane.sel.clear();
                    pane.sel.insert(idx);
                    pane.anchor = Some(idx);
                }
                if resp.clicked() && !mods.command && !mods.shift && is_double_click(&mut pane.last_click, idx) {
                    action = Some(PaneAction::Open(idx));
                }
                if connected {
                    resp.dnd_set_drag_payload(DragPayload(side));
                }
                let single = pane.sel.len() == 1;
                resp.context_menu(|ui| {
                    if is_dir && ui.button("📂  Open").clicked() {
                        action = Some(PaneAction::Open(idx));
                        ui.close_menu();
                    }
                    if !is_dir {
                        let (label, ok) = match side {
                            Side::Local => ("📂  Open with default program", true),
                            Side::Remote => ("👁  View / Edit", connected),
                        };
                        if ui.add_enabled(ok, egui::Button::new(label)).clicked() {
                            action = Some(PaneAction::View(idx));
                            ui.close_menu();
                        }
                    }
                    if ui.add_enabled(connected, egui::Button::new(transfer_label)).clicked() {
                        action = Some(PaneAction::Transfer);
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui.add_enabled(single, egui::Button::new("✏  Rename      F2")).clicked() {
                        action = Some(PaneAction::Rename);
                        ui.close_menu();
                    }
                    if ui.button("🗑  Delete      Del").clicked() {
                        action = Some(PaneAction::Delete);
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui.button("📁  New folder").clicked() {
                        action = Some(PaneAction::NewFolder);
                        ui.close_menu();
                    }
                    if ui.button("⟳  Refresh     F5").clicked() {
                        action = Some(PaneAction::Refresh);
                        ui.close_menu();
                    }
                });
            });
        });

    if let Some(k) = sort_click {
        if pane.sort == k {
            pane.asc = !pane.asc;
        } else {
            pane.sort = k;
            pane.asc = true;
        }
        pane.resort();
    }
    action
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/// Second click on the same row within 450 ms counts as a double-click.
fn is_double_click(last: &mut Option<(usize, Instant)>, row: usize) -> bool {
    let now = Instant::now();
    let double =matches!(*last, Some((r, t)) if r == row && now.duration_since(t) < Duration::from_millis(450));
    *last = if double { None } else { Some((row, now)) };
    double
}

fn log_color(kind: LogKind) -> Color32 {
    match kind {
        LogKind::Info => Color32::from_gray(200),
        LogKind::Ok => OK,
        LogKind::Err => ERR,
    }
}

fn fmt_secs(s: u64) -> String {
    if s >= 3600 {
        format!("{}h {:02}m", s / 3600, (s % 3600) / 60)
    } else if s >= 60 {
        format!("{}m {:02}s", s / 60, s % 60)
    } else {
        format!("{s}s")
    }
}

fn tree_label(ui: &mut egui::Ui, label: &str, is_cur: bool, reveal: bool) -> egui::Response {
    let text = RichText::new(format!("📁 {label}")).color(if is_cur { Color32::WHITE } else { DIR_COLOR });
    let r = ui.selectable_label(is_cur, text);
    if is_cur && reveal {
        r.scroll_to_me(Some(Align::Center));
    }
    r
}

fn local_node(
    ui: &mut egui::Ui,
    cache: &mut HashMap<PathBuf, Vec<String>>,
    path: &Path,
    label: &str,
    current: &Path,
    reveal: bool,
    nav: &mut Option<PathBuf>,
) {
    let id = egui::Id::new(("ltree", path));
    let mut state = egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), id, false);
    if reveal && current != path && current.starts_with(path) {
        state.set_open(true);
        state.store(ui.ctx());
    }
    let is_cur = path == current;
    state
        .show_header(ui, |ui| {
            if tree_label(ui, label, is_cur, reveal).clicked() {
                *nav = Some(path.to_path_buf());
            }
        })
        .body(|ui| {
            let kids = cache
                .entry(path.to_path_buf())
                .or_insert_with(|| local::subdirs(path))
                .clone();
            if kids.is_empty() {
                ui.label(RichText::new("(no folders)").small().color(MUTED));
            }
            for k in kids {
                local_node(ui, cache, &path.join(&k), &k, current, reveal, nav);
            }
        });
}

#[allow(clippy::too_many_arguments)]
fn remote_node(
    ui: &mut egui::Ui,
    cache: &HashMap<String, Vec<String>>,
    path: &str,
    label: &str,
    current: &str,
    reveal: bool,
    nav: &mut Option<String>,
    need: &mut Vec<String>,
) {
    let id = egui::Id::new(("rtree", path));
    let mut state = egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), id, false);
    let inside = current != path && (path == "/" || current.starts_with(&format!("{path}/")));
    if reveal && inside {
        state.set_open(true);
        state.store(ui.ctx());
    }
    let is_cur = path == current;
    state
        .show_header(ui, |ui| {
            if tree_label(ui, label, is_cur, reveal).clicked() {
                *nav = Some(path.to_string());
            }
        })
        .body(|ui| match cache.get(path) {
            Some(kids) => {
                if kids.is_empty() {
                    ui.label(RichText::new("(no folders)").small().color(MUTED));
                }
                for k in kids {
                    let child = ftp::join_remote(path, k);
                    remote_node(ui, cache, &child, k, current, reveal, nav, need);
                }
            }
            None => {
                ui.label(RichText::new("…").color(MUTED));
                need.push(path.to_string());
            }
        });
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort_by_key(|n| n.to_lowercase());
    v
}

/// Ancestors of a remote path, from the root down: "/a/b" → ["/", "/a", "/a/b"].
fn remote_chain(path: &str) -> Vec<String> {
    let mut out = vec!["/".to_string()];
    let mut cur = String::new();
    for part in path.split('/').filter(|p| !p.is_empty()) {
        cur.push('/');
        cur.push_str(part);
        out.push(cur.clone());
    }
    out
}
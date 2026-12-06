//! The PuirkleFTP window: quick-connect bar, two file panes, transfer queue and log.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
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
    self, BrowseCmd, BrowseEvent, Direction, ExistsAnswer, Job, TransferEvent, TransferPool, TransferShared,
};
use crate::local;
use crate::model::{format_time, human_size, perms_text, ExistsAction, FileEntry, Protocol, ProxyKind, Site};
use crate::sites::{self, Settings};
use crate::i18n::{tr, trf};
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
    ask: u64,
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
    /// Change permissions of the selected server files.
    Chmod,
}

enum Dialog {
    NewFolder { side: Side, name: String },
    Rename { side: Side, old: String, new: String },
    Delete { side: Side, items: Vec<(String, bool)> },
    /// An opened remote file was changed locally: upload it back?
    Reupload { watch: usize },
    /// Change Unix permissions on the server.
    Chmod { items: Vec<(String, bool)>, mode: u32, text: String, recursive: bool },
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
    /// The server tab that runs it.
    tab: u64,
    /// The server it belongs to (to reconnect when retrying after a restart).
    site: Option<Site>,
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
// One server tab: its own connection, workers and server-side pane
// ---------------------------------------------------------------------------

struct SearchState {
    pattern: String,
    root: String,
    results: Vec<(String, FileEntry)>,
    running: bool,
    searched: usize,
    cancel: Arc<AtomicBool>,
}

struct Tab {
    id: u64,
    // Quick connect form
    form: Site,
    port_text: String,

    conn: ConnState,
    active_site: Option<Site>,
    browse_tx: Sender<BrowseCmd>,
    browse_rx: Receiver<BrowseEvent>,
    pool: TransferPool,

    remote_path: String,
    remote_home: Option<String>,
    remote: Pane,
    remote_loading: bool,
    remote_tree: HashMap<String, Vec<String>>,
    remote_peeking: HashSet<String>,
    reveal_remote: bool,

    /// Synchronized browsing: (local base, remote base).
    sync: Option<(PathBuf, String)>,
    /// The user opened a server folder; follow on this computer when it arrives.
    sync_follow: bool,
    search: Option<SearchState>,
}

impl Tab {
    fn new(id: u64, ctx: &egui::Context, shared: &Arc<TransferShared>) -> Self {
        let (browse_tx, browse_rx) = ftp::spawn_browse(ctx.clone());
        Tab {
            id,
            form: Site::default(),
            port_text: "21".into(),
            conn: ConnState::Disconnected,
            active_site: None,
            browse_tx,
            browse_rx,
            pool: TransferPool::new(shared.clone()),
            remote_path: "/".into(),
            remote_home: None,
            remote: Pane::default(),
            remote_loading: false,
            remote_tree: HashMap::new(),
            remote_peeking: HashSet::new(),
            reveal_remote: false,
            sync: None,
            sync_follow: false,
            search: None,
        }
    }

    fn title(&self) -> String {
        match &self.active_site {
            Some(s) if !s.name.trim().is_empty() => s.name.trim().to_string(),
            Some(s) => s.host.clone(),
            None => "New tab".into(),
        }
    }
}

/// Same server, as far as reconnecting is concerned.
/// Short scheme shown in the quick connect history.
fn scheme(p: Protocol) -> &'static str {
    match p {
        Protocol::Sftp => "sftp",
        Protocol::Ftp => "ftp",
        _ => "ftps",
    }
}

fn same_server(a: &Site, b: &Site) -> bool {
    a.host.eq_ignore_ascii_case(&b.host) && a.port == b.port && a.user == b.user && a.protocol == b.protocol
}

/// A queue entry saved to disk so unfinished transfers survive a restart.
#[derive(serde::Serialize, serde::Deserialize)]
struct SavedItem {
    direction: Direction,
    name: String,
    local: PathBuf,
    remote: String,
    is_dir: bool,
    site: Site,
}

// ---------------------------------------------------------------------------
// The app
// ---------------------------------------------------------------------------

pub struct PuirkleApp {
    /// The tab on screen. Other tabs wait in `tabs` (its own slot is `None`).
    t: Tab,
    tabs: Vec<Option<Tab>>,
    cur: usize,
    next_tab: u64,
    show_password: bool,
    xfer: Arc<TransferShared>,
    xfer_rx: Receiver<TransferEvent>,

    local_path: PathBuf,
    local: Pane,
    drives: Vec<String>,
    local_tree: HashMap<PathBuf, Vec<String>>,
    reveal_local: bool,

    /// Colour files that differ between the two sides.
    compare: bool,
    /// Editing copy of the settings while the Options window is open.
    options: Option<Settings>,
    queue_dirty: bool,
    queue_saved: Instant,

    focus: Side,
    queue: Vec<QueueItem>,
    next_id: u64,
    log: Vec<LogLine>,
    tab: BottomTab,
    dialog: Option<Dialog>,
    asks: VecDeque<AskState>,
    edits: Vec<EditWatch>,
    last_edit_check: Instant,

    settings: Settings,
    updater: Updater,

    // Site manager
    sites: Vec<Site>,
    show_sites: bool,
    site_sel: Option<usize>,
    site_edit: Site,

    /// Folder sync jobs window and scheduler.
    sync_jobs: crate::syncjob::SyncManager,
}

impl PuirkleApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        setup_style(&cc.egui_ctx);
        let (xfer, xfer_rx) = TransferShared::new(cc.egui_ctx.clone());
        let settings = sites::load_settings();
        crate::i18n::set(settings.language);
        apply_theme(&cc.egui_ctx, settings.light_theme);

        let start = dirs::home_dir()
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("/"));

        let mut app = Self {
            t: Tab::new(1, &cc.egui_ctx, &xfer),
            tabs: vec![None],
            cur: 0,
            next_tab: 1,
            show_password: false,
            xfer,
            xfer_rx,
            local_path: start.clone(),
            local: Pane::default(),
            drives: local::drives(),
            local_tree: HashMap::new(),
            reveal_local: true,
            compare: false,
            options: None,
            queue_dirty: false,
            queue_saved: Instant::now(),
            focus: Side::Local,
            queue: Vec::new(),
            next_id: 0,
            log: Vec::new(),
            tab: BottomTab::Queued,
            dialog: None,
            asks: VecDeque::new(),
            edits: Vec::new(),
            last_edit_check: Instant::now(),
            updater: Updater::new("PuirkleFTP.exe"),
            settings,
            sites: sites::load(),
            show_sites: false,
            site_sel: None,
            site_edit: Site::default(),
            sync_jobs: crate::syncjob::SyncManager::new(),
        };
        app.apply_settings();
        app.local_go(start);
        app.log(LogKind::Info, tr("Welcome to PuirkleFTP! Type a server address above and press Connect."));
        app.load_queue();
        crate::shortcut::ensure("PuirkleFTP", "PuirkleFTP - simple FTP, FTPS and SFTP client", false);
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
        self.xfer.set_exists(a);
        self.save_settings();
    }

    /// Push the current settings to the workers, speed limiters and proxy.
    fn apply_settings(&mut self) {
        let s = &self.settings;
        self.xfer.set_exists(s.exists_action);
        self.xfer.set_parallel(s.parallel);
        self.xfer.set_preserve_times(s.preserve_times);
        crate::limit::download().set_rate(s.limit_down_kb * 1024);
        crate::limit::upload().set_rate(s.limit_up_kb * 1024);
        crate::net::set_proxy(&s.proxy);
        crate::i18n::set(s.language);
    }

    // ----- tabs ------------------------------------------------------------

    fn tab_count(&self) -> usize {
        self.tabs.len()
    }

    fn switch_tab(&mut self, i: usize) {
        if i == self.cur || i >= self.tabs.len() {
            return;
        }
        let Some(mut next) = self.tabs[i].take() else { return };
        std::mem::swap(&mut self.t, &mut next);
        self.tabs[self.cur] = Some(next);
        self.cur = i;
    }

    fn new_tab(&mut self, ctx: &egui::Context) {
        self.next_tab += 1;
        let tab = Tab::new(self.next_tab, ctx, &self.xfer);
        self.tabs.push(Some(tab));
        self.switch_tab(self.tabs.len() - 1);
    }

    fn close_tab(&mut self, i: usize, ctx: &egui::Context) {
        if i != self.cur {
            self.switch_tab(i);
        }
        self.disconnect();
        if self.tabs.len() == 1 {
            // Last tab: keep an empty one.
            self.next_tab += 1;
            self.t = Tab::new(self.next_tab, ctx, &self.xfer);
            return;
        }
        let to = if i + 1 < self.tabs.len() { i + 1 } else { i - 1 };
        self.switch_tab(to);
        self.tabs.remove(i);
        if self.cur > i {
            self.cur -= 1;
        }
    }

    /// Run `f` with tab `i` as the current tab (used to process background tabs).
    fn with_tab(&mut self, i: usize, f: impl FnOnce(&mut Self)) {
        if i == self.cur {
            f(self);
            return;
        }
        let Some(mut other) = self.tabs[i].take() else { return };
        std::mem::swap(&mut self.t, &mut other);
        f(self);
        std::mem::swap(&mut self.t, &mut other);
        self.tabs[i] = Some(other);
    }

    /// Switch to (or open) a tab connected to `site`.
    fn tab_for_site(&mut self, site: &Site, ctx: &egui::Context) {
        let matches = |t: &Tab| t.conn != ConnState::Disconnected && t.active_site.as_ref().is_some_and(|s| same_server(s, site));
        if matches(&self.t) {
            return;
        }
        if let Some(i) = (0..self.tabs.len()).find(|&i| self.tabs[i].as_ref().is_some_and(matches)) {
            self.switch_tab(i);
            return;
        }
        if self.t.conn != ConnState::Disconnected {
            self.new_tab(ctx);
        }
        let mut site = site.clone();
        if site.password.is_empty() {
            if let Some(saved) = self.sites.iter().find(|s| { let mut n = (*s).clone(); n.normalize(); same_server(&n, &site) }) {
                site.password = saved.password.clone();
                site.key_file = saved.key_file.clone();
            }
        }
        self.connect_with(site);
    }

    // ----- saved queue ------------------------------------------------------

    fn save_queue(&mut self) {
        self.queue_dirty = false;
        self.queue_saved = Instant::now();
        let items: Vec<SavedItem> = self
            .queue
            .iter()
            .filter(|q| !q.open_after && !matches!(q.status, QStatus::Done))
            .filter_map(|q| {
                let mut site = q.site.clone()?;
                if !site.save_password {
                    site.password.clear();
                }
                Some(SavedItem {
                    direction: q.direction,
                    name: q.name.clone(),
                    local: q.local.clone(),
                    remote: q.remote.clone(),
                    is_dir: q.is_dir,
                    site,
                })
            })
            .collect();
        if let Some(p) = sites::config_path("queue.json") {
            if items.is_empty() {
                let _ = std::fs::remove_file(p);
            } else if let Ok(json) = serde_json::to_string_pretty(&items) {
                if let Some(d) = p.parent() {
                    let _ = std::fs::create_dir_all(d);
                }
                let _ = std::fs::write(p, json);
            }
        }
    }

    fn load_queue(&mut self) {
        let items: Vec<SavedItem> = sites::config_path("queue.json")
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        if items.is_empty() {
            return;
        }
        let n = items.len();
        for it in items {
            self.next_id += 1;
            self.queue.push(QueueItem {
                id: self.next_id,
                tab: 0,
                site: Some(it.site),
                direction: it.direction,
                name: it.name,
                local: it.local,
                remote: it.remote,
                is_dir: it.is_dir,
                open_after: false,
                skipped: 0,
                status: QStatus::Failed("Not finished when PuirkleFTP was closed. Click ⟳ to continue.".into()),
                done: 0,
                total: 0,
                current: String::new(),
                index: 0,
                count: 0,
                started: None,
                elapsed: Duration::ZERO,
                cancel: Arc::new(AtomicBool::new(false)),
            });
        }
        self.tab = BottomTab::Failed;
        self.log(LogKind::Info, format!("{n} transfer(s) were not finished last time. See Failed transfers → Retry all."));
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
        if self.t.conn != ConnState::Disconnected {
            self.disconnect();
        }
        if !site.local_dir.trim().is_empty() {
            self.local_go(PathBuf::from(site.local_dir.trim()));
        }
        // Reflect the parsed values back into the quick-connect bar.
        self.t.form.host = site.host.clone();
        self.t.form.port = site.port;
        self.t.form.user = site.user.clone();
        self.t.form.password = site.password.clone();
        self.t.form.protocol = site.protocol;
        self.t.port_text = site.port.to_string();

        self.t.conn = ConnState::Connecting;
        self.t.remote_home = None;
        self.t.remote_loading = true;
        self.t.active_site = Some(site.clone());
        self.t.pool.set_site(Some(site.clone()));
        let _ = self.t.browse_tx.send(BrowseCmd::Connect(site));
    }

    fn quick_connect(&mut self) {
        let mut site = self.t.form.clone();
        site.port = self.t.port_text.trim().parse().unwrap_or(site.protocol.default_port());
        site.remote_dir.clear();
        site.local_dir.clear();
        self.connect_with(site);
        if let Some(s) = self.t.active_site.clone() {
            self.remember_recent(s);
        }
    }

    /// Put a quick-connect server at the top of the history (at most 10).
    fn remember_recent(&mut self, mut site: Site) {
        if site.host.trim().is_empty() {
            return;
        }
        site.name.clear();
        site.save_password = true;
        self.settings.recent.retain(|s| !same_server(s, &site));
        self.settings.recent.insert(0, site);
        self.settings.recent.truncate(10);
        sites::save_settings(&self.settings);
    }

    fn disconnect(&mut self) {
        let tab = self.t.id;
        for q in self.queue.iter().filter(|q| q.is_active() && q.tab == tab) {
            q.cancel.store(true, Ordering::SeqCst);
        }
        if let Some(s) = self.t.search.as_ref() {
            s.cancel.store(true, Ordering::SeqCst);
        }
        self.t.sync = None;
        let _ = self.t.browse_tx.send(BrowseCmd::Disconnect);
        self.t.pool.set_site(None);
        self.t.conn = ConnState::Disconnected;
        self.t.active_site = None;
        self.t.remote.set_entries(Vec::new(), false);
        self.t.remote_loading = false;
    }

    // ----- events from worker threads ------------------------------------

    fn poll_events(&mut self) {
        for i in 0..self.tab_count() {
            self.with_tab(i, |app| app.poll_browse());
        }
        self.poll_transfers();
    }

    fn poll_browse(&mut self) {
        while let Ok(ev) = self.t.browse_rx.try_recv() {
            match ev {
                BrowseEvent::Connected { messages } => {
                    self.t.conn = ConnState::Connected;
                    self.t.remote_tree.clear();
                    self.t.remote_peeking.clear();
                    self.t.reveal_remote = true;
                    let host = self
                        .t
                        .active_site
                        .as_ref()
                        .map(|s| s.host.clone())
                        .unwrap_or_default();
                    for m in messages {
                        let kind = if m.starts_with("New server") { LogKind::Err } else { LogKind::Info };
                        self.log(kind, m);
                    }
                    self.log(LogKind::Ok, format!("Connected to {host}"));
                }
                BrowseEvent::Disconnected => {
                    if self.t.conn == ConnState::Connected {
                        self.log(LogKind::Info, "Disconnected");
                    }
                    self.t.conn = ConnState::Disconnected;
                    self.t.remote_loading = false;
                    self.t.remote.set_entries(Vec::new(), false);
                }
                BrowseEvent::Listing { path, entries } => {
                    if self.t.conn != ConnState::Connected {
                        continue;
                    }
                    self.t.remote_loading = false;
                    if self.t.remote_home.is_none() {
                        self.t.remote_home = Some(path.clone());
                    }
                    let same = path == self.t.remote_path;
                    let dirs: Vec<String> = entries.iter().filter(|e| e.is_dir).map(|e| e.name.clone()).collect();
                    self.t.remote_tree.insert(path.clone(), sorted(dirs));
                    // Make sure the tree can reach this folder from "/".
                    let chain = remote_chain(&path);
                    for w in chain.windows(2) {
                        if !self.t.remote_tree.contains_key(&w[0]) {
                            self.t.remote_tree.insert(w[0].clone(), vec![ftp::file_name_of(&w[1])]);
                            if self.t.remote_peeking.insert(w[0].clone()) {
                                let _ = self.t.browse_tx.send(BrowseCmd::Peek(w[0].clone()));
                            }
                        }
                    }
                    if !same {
                        self.t.reveal_remote = true;
                    }
                    self.t.remote_path = path.clone();
                    self.t.remote.path_edit = path;
                    self.t.remote.set_entries(entries, same);
                    if std::mem::take(&mut self.t.sync_follow) {
                        self.sync_local_to_remote();
                    }
                }
                BrowseEvent::SearchHits(hits) => {
                    if let Some(s) = self.t.search.as_mut() {
                        s.results.extend(hits);
                    }
                }
                BrowseEvent::SearchDone { searched, cancelled } => {
                    if let Some(s) = self.t.search.as_mut() {
                        s.running = false;
                        s.searched = searched;
                        let n = s.results.len();
                        let how = if cancelled { "stopped" } else { "finished" };
                        self.log(LogKind::Info, format!("Search {how}: {n} found in {searched} folder(s)"));
                    }
                }
                BrowseEvent::Children { path, dirs } => {
                    self.t.remote_peeking.remove(&path);
                    self.t.remote_tree.insert(path, sorted(dirs));
                }
                BrowseEvent::Info(m) => self.log(LogKind::Info, m),
                BrowseEvent::Success(m) => self.log(LogKind::Ok, m),
                BrowseEvent::Error(e) => {
                    self.t.remote_loading = false;
                    self.t.remote.path_edit = self.t.remote_path.clone();
                    self.log(LogKind::Err, e);
                }
            }
        }
    }

    fn poll_transfers(&mut self) {
        let mut refresh_local = false;
        let mut refresh_remote = false;
        let tab = self.t.id;
        while let Ok(ev) = self.xfer_rx.try_recv() {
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
                    let mut here = false;
                    self.queue_dirty = true;
                    if let Some(q) = self.queue.iter_mut().find(|q| q.id == id) {
                        here = q.tab == tab;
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
                            Direction::Upload => refresh_remote |= here,
                            Direction::Download => refresh_local = true,
                        }
                    }
                }
                TransferEvent::AskExists { ask, id, direction, target, source_size, target_size } => {
                    self.asks.push_back(AskState {
                        ask,
                        id,
                        direction,
                        target,
                        source_size,
                        target_size,
                        action: ExistsAction::Overwrite,
                        always: false,
                    });
                }
                TransferEvent::AskClosed { ask } => self.asks.retain(|a| a.ask != ask),
                TransferEvent::ExistsDefaultChanged(a) => {
                    self.settings.exists_action = a;
                    self.save_settings();
                    self.log(LogKind::Info, format!("From now on, existing files: {}", a.label()));
                }
                TransferEvent::Failed { id, error } => {
                    self.queue_dirty = true;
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
                    self.queue_dirty = true;
                    if let Some(q) = self.queue.iter_mut().find(|q| q.id == id) {
                        q.status = QStatus::Cancelled;
                    }
                    self.asks.retain(|a| a.id != id);
                }
            }
        }
        // Refresh once the last pending job of that kind is done.
        let pending = |d: Direction| self.queue.iter().any(|q| q.is_active() && q.direction == d && (d == Direction::Download || q.tab == tab));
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
            Side::Remote => &self.t.remote,
        }
    }

    fn pane_mut(&mut self, side: Side) -> &mut Pane {
        match side {
            Side::Local => &mut self.local,
            Side::Remote => &mut self.t.remote,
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
        if self.t.conn != ConnState::Connected {
            return;
        }
        self.t.remote_loading = true;
        let _ = self.t.browse_tx.send(BrowseCmd::List(path));
    }

    /// Navigation started by the user (keeps synchronized browsing in step).
    fn user_go_local(&mut self, p: PathBuf) {
        self.local_go(p);
        let Some((bl, br)) = self.t.sync.clone() else { return };
        if self.t.conn != ConnState::Connected {
            return;
        }
        match self.local_path.strip_prefix(&bl) {
            Ok(rel) => {
                let mut r = br;
                for c in rel.components() {
                    r = ftp::join_remote(&r, &c.as_os_str().to_string_lossy());
                }
                if r != self.t.remote_path {
                    self.remote_go(r);
                }
            }
            Err(_) => self.log(LogKind::Info, "Synchronized browsing: this folder is outside the synchronized folders."),
        }
    }

    fn user_go_remote(&mut self, p: String) {
        self.t.sync_follow = self.t.sync.is_some();
        self.remote_go(p);
    }

    /// After a server folder opened with synchronized browsing on: open the matching local folder.
    fn sync_local_to_remote(&mut self) {
        let Some((bl, br)) = self.t.sync.clone() else { return };
        let rp = self.t.remote_path.clone();
        let base = format!("{}/", br.trim_end_matches('/'));
        let rel = if rp == br { Some("") } else { rp.strip_prefix(base.as_str()) };
        match rel {
            Some(rel) => {
                let mut l = bl;
                for part in rel.split('/').filter(|x| !x.is_empty()) {
                    l.push(part);
                }
                if l != self.local_path {
                    if l.is_dir() {
                        self.local_go(l);
                    } else {
                        self.log(LogKind::Info, format!("Synchronized browsing: {} does not exist on this computer.", l.display()));
                    }
                }
            }
            None => self.log(LogKind::Info, "Synchronized browsing: this folder is outside the synchronized folders."),
        }
    }

    fn toggle_sync(&mut self) {
        if self.t.sync.is_some() {
            self.t.sync = None;
            self.log(LogKind::Info, "Synchronized browsing is off.");
        } else if self.t.conn == ConnState::Connected {
            self.t.sync = Some((self.local_path.clone(), self.t.remote_path.clone()));
            self.log(
                LogKind::Info,
                format!("Synchronized browsing: {} ⇄ {}", self.local_path.display(), self.t.remote_path),
            );
        } else {
            self.log(LogKind::Info, "Connect to a server first.");
        }
    }

    fn refresh(&mut self, side: Side) {
        match side {
            Side::Local => self.local_go(self.local_path.clone()),
            Side::Remote => self.remote_go(self.t.remote_path.clone()),
        }
    }

    fn go_up(&mut self, side: Side) {
        match side {
            Side::Local => {
                if let Some(p) = self.local_path.parent() {
                    self.user_go_local(p.to_path_buf());
                }
            }
            Side::Remote => {
                if let Some(p) = ftp::parent_remote(&self.t.remote_path) {
                    self.user_go_remote(p);
                }
            }
        }
    }

    fn has_parent(&self, side: Side) -> bool {
        match side {
            Side::Local => self.local_path.parent().is_some(),
            Side::Remote => {
                self.t.conn == ConnState::Connected && ftp::parent_remote(&self.t.remote_path).is_some()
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
        self.queue_dirty = true;
        self.queue.push(QueueItem {
            id,
            tab: self.t.id,
            site: self.t.active_site.clone(),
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
        self.t.pool.run(Job {
            id,
            direction,
            local,
            remote,
            is_dir,
            force_overwrite: open_after,
            cancel,
        });
        self.tab = BottomTab::Queued;
    }

    /// Put failed or cancelled transfers back in the queue.
    fn retry(&mut self, ids: Vec<u64>, ctx: &egui::Context) {
        for id in ids {
            let Some(pos) = self.queue.iter().position(|q| q.id == id) else { continue };
            let q = self.queue.remove(pos);
            // Run it on a tab connected to the same server (open one if needed).
            match q.site.clone() {
                Some(site) => self.tab_for_site(&site, ctx),
                None if self.t.conn == ConnState::Disconnected => {
                    self.log(LogKind::Err, format!("Connect to the server first to retry {}.", q.name));
                    self.queue.insert(pos, q);
                    continue;
                }
                None => {}
            }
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
        let remote = ftp::join_remote(&self.t.remote_path, &e.name);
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
        let remote = ftp::join_remote(&self.t.remote_path, &e.name);
        let direction = match from {
            Side::Local => Direction::Upload,
            Side::Remote => Direction::Download,
        };
        self.enqueue(direction, local, remote, e.is_dir, e.name.clone());
    }

    fn transfer_selected(&mut self, from: Side) {
        if self.t.conn != ConnState::Connected {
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
        if self.t.conn != ConnState::Connected {
            self.log(LogKind::Err, "Connect to a server first, then drop files to upload them.");
            return;
        }
        for p in paths {
            let Some(name) = p.file_name().map(|n| n.to_string_lossy().into_owned()) else {
                continue;
            };
            let is_dir = p.is_dir();
            let remote = ftp::join_remote(&self.t.remote_path, &name);
            self.enqueue(Direction::Upload, p, remote, is_dir, name);
        }
    }

    // ----- actions from panes -------------------------------------------

    fn handle_action(&mut self, side: Side, action: PaneAction) {
        if side == Side::Remote && self.t.conn != ConnState::Connected {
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
                        Side::Local => self.user_go_local(self.local_path.join(&e.name)),
                        Side::Remote => {
                            let p = ftp::join_remote(&self.t.remote_path, &e.name);
                            self.user_go_remote(p);
                        }
                    }
                } else if self.t.conn == ConnState::Connected {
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
            PaneAction::Chmod => {
                let sel = self.t.remote.selected();
                if sel.is_empty() || side != Side::Remote {
                    return;
                }
                let mode = sel[0].perms.unwrap_or(if sel[0].is_dir { 0o755 } else { 0o644 });
                self.dialog = Some(Dialog::Chmod {
                    items: sel.iter().map(|e| (ftp::join_remote(&self.t.remote_path, &e.name), e.is_dir)).collect(),
                    mode,
                    text: format!("{mode:03o}"),
                    recursive: false,
                });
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
                        let p = ftp::join_remote(&self.t.remote_path, &name);
                        let _ = self.t.browse_tx.send(BrowseCmd::Mkdir(p));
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
                        let _ = self.t.browse_tx.send(BrowseCmd::Rename {
                            from: ftp::join_remote(&self.t.remote_path, &old),
                            to: ftp::join_remote(&self.t.remote_path, &new),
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
                        .map(|(n, d)| (ftp::join_remote(&self.t.remote_path, &n), d))
                        .collect();
                    let _ = self.t.browse_tx.send(BrowseCmd::Delete(list));
                }
            },
            Dialog::Reupload { watch } => {
                if let Some(w) = self.edits.get(watch) {
                    let (local, remote, name) = (w.local.clone(), w.remote.clone(), w.name.clone());
                    if self.t.conn == ConnState::Connected {
                        self.enqueue_full(Direction::Upload, local, remote, false, name, true);
                    } else {
                        self.log(LogKind::Err, format!("Reconnect to upload {name}."));
                    }
                }
            }
            Dialog::Chmod { items, mode, recursive, .. } => {
                let _ = self.t.browse_tx.send(BrowseCmd::Chmod { items, mode, recursive });
            }
            Dialog::About => {}
        }
    }

    // ----- keyboard ------------------------------------------------------

    fn shortcuts(&mut self, ctx: &egui::Context) {
        let (new_tab, close_tab) = ctx.input(|i| {
            (i.modifiers.command && i.key_pressed(Key::T), i.modifiers.command && i.key_pressed(Key::W))
        });
        if new_tab {
            self.new_tab(ctx);
        }
        if close_tab {
            self.close_tab(self.cur, ctx);
        }
        if self.dialog.is_some() || !self.asks.is_empty() || ctx.wants_keyboard_input() {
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
            .frame(egui::Frame::none().fill(deep_bg()).inner_margin(egui::Margin::symmetric(8.0, 2.0)))
            .show(ctx, |ui| {
                egui::menu::bar(ui, |ui| {
                    ui.menu_button(tr("File"), |ui| {
                        if ui.button(tr("📒 Site Manager…")).clicked() {
                            self.show_sites = true;
                            ui.close_menu();
                        }
                        if ui.button(tr("🔁 Folder sync…")).clicked() {
                            self.sync_jobs.open = true;
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button(tr("➕ New tab            Ctrl+T")).clicked() {
                            self.new_tab(ctx);
                            ui.close_menu();
                        }
                        if ui.button(tr("Close tab           Ctrl+W")).clicked() {
                            self.close_tab(self.cur, ctx);
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button(tr("⚙ Options…")).clicked() {
                            self.options = Some(self.settings.clone());
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button(tr("Exit")).clicked() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                    });
                    ui.menu_button(tr("View"), |ui| {
                        let mut changed = ui.checkbox(&mut self.settings.show_log, tr("Message log")).changed();
                        changed |= ui.checkbox(&mut self.settings.show_trees, tr("Folder trees")).changed();
                        if changed {
                            self.save_settings();
                        }
                        ui.separator();
                        ui.checkbox(&mut self.compare, tr("Compare folders"))
                            .on_hover_text(tr("Yellow: only on this side · Red: size differs · Green: newer than the other side"));
                        let mut sync = self.t.sync.is_some();
                        if ui
                            .checkbox(&mut sync, tr("Synchronized browsing"))
                            .on_hover_text(tr("Opening a folder on one side opens the same folder on the other side"))
                            .changed()
                        {
                            self.toggle_sync();
                        }
                        ui.separator();
                        if ui.button(tr("⟳ Refresh both sides   F5")).clicked() {
                            self.refresh(Side::Local);
                            self.refresh(Side::Remote);
                            ui.close_menu();
                        }
                    });
                    ui.menu_button(tr("Transfer"), |ui| {
                        ui.label(RichText::new(tr("When a file already exists:")).small().color(muted()));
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
                        if ui.add_enabled(!failed.is_empty(), egui::Button::new(tr("⟳ Retry failed transfers"))).clicked() {
                            self.retry(failed, ctx);
                            ui.close_menu();
                        }
                        if ui.button(tr("⚙ Speed limits and parallel transfers…")).clicked() {
                            self.options = Some(self.settings.clone());
                            ui.close_menu();
                        }
                        if ui.button(tr("Cancel all transfers")).clicked() {
                            for q in &self.queue {
                                q.cancel.store(true, Ordering::SeqCst);
                            }
                            ui.close_menu();
                        }
                    });
                    ui.menu_button(tr("Server"), |ui| {
                        if ui
                            .add_enabled(self.t.active_site.is_some() || !self.t.form.host.is_empty(), egui::Button::new(tr("Reconnect")))
                            .clicked()
                        {
                            let site = self.t.active_site.clone();
                            match site {
                                Some(s) => self.connect_with(s),
                                None => self.quick_connect(),
                            }
                            ui.close_menu();
                        }
                        if ui.add_enabled(self.t.conn != ConnState::Disconnected, egui::Button::new(tr("Disconnect"))).clicked() {
                            self.disconnect();
                            ui.close_menu();
                        }
                        ui.separator();
                        let connected = self.t.conn == ConnState::Connected;
                        if ui.add_enabled(connected, egui::Button::new(tr("🔍 Search files on the server…"))).clicked() {
                            self.open_search();
                            ui.close_menu();
                        }
                        if ui
                            .add_enabled(connected && !self.t.remote.sel.is_empty(), egui::Button::new(tr("🔒 File permissions…")))
                            .clicked()
                        {
                            self.handle_action(Side::Remote, PaneAction::Chmod);
                            ui.close_menu();
                        }
                    });
                    ui.menu_button(tr("Help"), |ui| {
                        if ui.button(tr("Check for updates…")).clicked() {
                            self.updater.check_now(ctx, true);
                            ui.close_menu();
                        }
                        if ui.checkbox(&mut self.settings.check_updates, tr("Check for updates at startup")).changed() {
                            self.save_settings();
                        }
                        let mut on = crate::shortcut::is_present("PuirkleFTP");
                        if !crate::update::installed()
                            && ui.checkbox(&mut on, tr("Show in the Start menu and Windows Search")).changed()
                        {
                            let r = if on {
                                crate::shortcut::add("PuirkleFTP", "PuirkleFTP - simple FTP, FTPS and SFTP client", false)
                            } else {
                                crate::shortcut::remove("PuirkleFTP")
                            };
                            match r {
                                Ok(()) if on => self.log(LogKind::Ok, "Added to the Start menu. Type \"PuirkleFTP\" in Windows Search to find it."),
                                Ok(()) => self.log(LogKind::Ok, "Removed from the Start menu."),
                                Err(e) => self.log(LogKind::Err, format!("Could not change the Start menu shortcut: {e}")),
                            }
                        }
                        ui.separator();
                        if ui.button(tr("About PuirkleFTP")).clicked() {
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
                    .fill(bar_bg())
                    .inner_margin(egui::Margin::symmetric(12.0, 10.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(tr("PuirkleFTP")).size(18.0).strong().color(ACCENT));
                    ui.add_space(12.0);

                    let editable = self.t.conn == ConnState::Disconnected;
                    let mut submit = false;
                    ui.add_enabled_ui(editable, |ui| {
                        ui.label(tr("Host"));
                        let r = ui.add(
                            egui::TextEdit::singleline(&mut self.t.form.host)
                                .hint_text(tr("ftp.example.com or sftp://host"))
                                .desired_width(150.0),
                        );
                        submit |= r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                        ui.label(tr("User"));
                        let r = ui.add(
                            egui::TextEdit::singleline(&mut self.t.form.user)
                                .hint_text(tr("anonymous"))
                                .desired_width(95.0),
                        );
                        submit |= r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                        ui.label(tr("Password"));
                        let r = ui.add(
                            egui::TextEdit::singleline(&mut self.t.form.password)
                                .password(!self.show_password)
                                .desired_width(95.0),
                        );
                        submit |= r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                        if ui
                            .small_button(tr("👁"))
                            .on_hover_text(tr("Show / hide password"))
                            .clicked()
                        {
                            self.show_password = !self.show_password;
                        }
                        ui.label(tr("Port"));
                        let r = ui.add(egui::TextEdit::singleline(&mut self.t.port_text).desired_width(44.0));
                        submit |= r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                        let before = self.t.form.protocol;
                        egui::ComboBox::from_id_salt("protocol")
                            .selected_text(self.t.form.protocol.label())
                            .width(120.0)
                            .show_ui(ui, |ui| {
                                for p in Protocol::ALL {
                                    ui.selectable_value(&mut self.t.form.protocol, p, p.label());
                                }
                            });
                        // Switch between the usual ports (21 / 22) when the protocol changes.
                        if before != self.t.form.protocol && self.t.port_text.trim() == before.default_port().to_string() {
                            self.t.port_text = self.t.form.protocol.default_port().to_string();
                        }
                    });
                    if submit && editable {
                        self.quick_connect();
                    }

                    match self.t.conn {
                        ConnState::Disconnected => {
                            if ui.add(accent_button(tr("⚡ Connect"))).clicked() {
                                self.quick_connect();
                            }
                        }
                        ConnState::Connecting => {
                            ui.spinner();
                            if ui.button(tr("Cancel")).clicked() {
                                self.disconnect();
                            }
                        }
                        ConnState::Connected => {
                            if ui
                                .add(egui::Button::new(RichText::new(tr("Disconnect")).color(Color32::WHITE)).fill(Color32::from_rgb(120, 40, 50)))
                                .clicked()
                            {
                                self.disconnect();
                            }
                        }
                    }
                    let mut pick: Option<Site> = None;
                    let mut clear = false;
                    ui.menu_button("▼", |ui| {
                        if self.settings.recent.is_empty() {
                            ui.label(RichText::new(tr("No recent servers yet")).color(muted()));
                        }
                        for s in &self.settings.recent {
                            let text = format!("{}://{}{}:{}", scheme(s.protocol), if s.user.is_empty() { String::new() } else { format!("{}@", s.user) }, s.host, s.port);
                            if ui.button(text).clicked() {
                                pick = Some(s.clone());
                                ui.close_menu();
                            }
                        }
                        ui.separator();
                        if ui.add_enabled(!self.settings.recent.is_empty(), egui::Button::new(tr("Clear history"))).clicked() {
                            clear = true;
                            ui.close_menu();
                        }
                    })
                    .response
                    .on_hover_text(tr("Recent servers"));
                    if clear {
                        self.settings.recent.clear();
                        sites::save_settings(&self.settings);
                    }
                    if let Some(s) = pick {
                        self.tab_for_site(&s, ctx);
                        self.remember_recent(s);
                    }
                    if ui.button(tr("📒 Sites")).on_hover_text(tr("Saved servers")).clicked() {
                        self.show_sites = !self.show_sites;
                    }
                    if ui
                        .button(tr("➕ Tab"))
                        .on_hover_text(tr("Connect to another server at the same time, in a new tab (Ctrl+T)"))
                        .clicked()
                    {
                        self.new_tab(ctx);
                    }
                });
            });
    }

    // ----- UI: status bar ------------------------------------------------

    fn status_bar(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::bottom("status")
            .frame(
                egui::Frame::none()
                    .fill(deep_bg())
                    .inner_margin(egui::Margin::symmetric(12.0, 4.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let (color, text) = match self.t.conn {
                        ConnState::Disconnected => (muted(), "Not connected".to_string()),
                        ConnState::Connecting => (warn(), "Connecting…".to_string()),
                        ConnState::Connected => {
                            let s = self.t.active_site.as_ref();
                            (
                                ok(),
                                format!(
                                    "Connected to {} ({})",
                                    s.map(|s| s.host.as_str()).unwrap_or(""),
                                    s.map(|s| s.protocol.label()).unwrap_or("")
                                ),
                            )
                        }
                    };
                    status_dot(ui, color);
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
            .default_height(58.0)
            .min_height(36.0)
            .frame(egui::Frame::none().fill(deep_bg()).inner_margin(egui::Margin::symmetric(10.0, 4.0)))
            .show(ctx, |ui| {
                self.log_ui(ui);
            });
    }

    fn bottom_panel(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::bottom("queue")
            .resizable(true)
            .default_height(150.0)
            .min_height(80.0)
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
                    ui.selectable_value(&mut self.tab, BottomTab::Queued, trf("Queued files ({})", &[&queued]));
                    ui.selectable_value(&mut self.tab, BottomTab::Failed, trf("Failed transfers ({})", &[&failed.len()]));
                    ui.selectable_value(&mut self.tab, BottomTab::Successful, trf("Successful transfers ({})", &[&done]));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| match self.tab {
                        BottomTab::Queued => {
                            if ui.add_enabled(queued > 0, egui::Button::new(tr("Cancel all"))).clicked() {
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
                            if ui.add_enabled(!failed.is_empty(), egui::Button::new(tr("Clear"))).clicked() {
                                self.queue.retain(|q| !matches!(q.status, QStatus::Failed(_) | QStatus::Cancelled));
                                self.queue_dirty = true;
                            }
                            if ui.add_enabled(!failed.is_empty(), accent_button(tr("⟳ Retry all"))).clicked() {
                                self.retry(failed.clone(), ctx);
                                self.tab = BottomTab::Queued;
                            }
                        }
                        BottomTab::Successful => {
                            if ui.add_enabled(done > 0, egui::Button::new(tr("Clear"))).clicked() {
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
                    BottomTab::Queued => tr("Nothing in the queue. Double-click a file, drag files between the two sides, \
                         or drop files from Explorer onto the window."),
                    BottomTab::Failed => tr("No failed transfers."),
                    BottomTab::Successful => tr("Finished transfers show up here."),
                };
                ui.label(RichText::new(text).color(muted()));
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
                            Direction::Download => ("⬇", ok()),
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
                            QStatus::Queued => ("Waiting…".to_string(), muted()),
                            QStatus::Running => {
                                let eta = if speed > 0.0 && q.total > q.done {
                                    let secs = ((q.total - q.done) as f64 / speed) as u64;
                                    format!(" · {} left", fmt_secs(secs))
                                } else {
                                    String::new()
                                };
                                (format!("{}/s{eta}", human_size(speed as u64)), warn())
                            }
                            QStatus::Done if q.skipped > 0 && q.count == q.skipped => ("Skipped".to_string(), muted()),
                            QStatus::Done if q.skipped > 0 => (format!("✔ Done, {} skipped", q.skipped), ok()),
                            QStatus::Done => ("✔ Done".to_string(), ok()),
                            QStatus::Failed(_) => ("✖ Failed".to_string(), err()),
                            QStatus::Cancelled => ("Cancelled".to_string(), muted()),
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
                                QStatus::Failed(_) => err().linear_multiply(0.6),
                                QStatus::Done => done_color(),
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
                            if ui.small_button(tr("✖")).on_hover_text(tr("Cancel")).clicked() {
                                q.cancel.store(true, Ordering::SeqCst);
                            }
                        } else {
                            if q.status != QStatus::Done && ui.small_button(tr("⟳")).on_hover_text(tr("Retry")).clicked() {
                                retry = Some(q.id);
                            }
                            if ui.small_button(tr("🗙")).on_hover_text(tr("Remove from list")).clicked() {
                                remove = Some(q.id);
                            }
                        }
                    });
                }
            });
        if let Some(id) = remove {
            self.queue.retain(|q| q.id != id);
            self.queue_dirty = true;
        }
        if let Some(id) = retry {
            let ctx = ui.ctx().clone();
            self.retry(vec![id], &ctx);
        }
    }

    fn log_ui(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show(ui, |ui| {
                for l in &self.log {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(&l.time).monospace().color(muted()));
                        ui.label(RichText::new(&l.text).color(log_color(l.kind)));
                    });
                }
            });
    }

    // ----- UI: the two file panes -------------------------------------------

    fn pane_ui(&mut self, ui: &mut egui::Ui, side: Side) {
        let pane_rect = ui.max_rect();
        let connected = self.t.conn == ConnState::Connected;
        let focused = self.focus == side;
        let mut action: Option<PaneAction> = None;
        let mut nav_local: Option<PathBuf> = None;
        let mut nav_remote: Option<String> = None;

        let stroke = if focused {
            Stroke::new(1.5_f32, ACCENT_DIM)
        } else {
            Stroke::new(1.0_f32, grid_line())
        };
        egui::Frame::none()
            .stroke(stroke)
            .rounding(8.0)
            .fill(pane_bg())
            .inner_margin(8.0)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());

                // Title row
                ui.horizontal(|ui| {
                    let (icon, title) = match side {
                        Side::Local => ("💻", "This computer".to_string()),
                        Side::Remote => (
                            "🌐",
                            match (&self.t.conn, &self.t.active_site) {
                                (ConnState::Connected, Some(s)) => format!("Server · {}", s.host),
                                _ => "Server".to_string(),
                            },
                        ),
                    };
                    ui.label(RichText::new(format!("{icon}  {title}")).size(15.0).strong());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if side == Side::Local || connected {
                            ui.label(RichText::new(self.pane(side).summary()).color(muted()).small());
                        }
                        if side == Side::Remote && self.t.remote_loading {
                            ui.spinner();
                        }
                    });
                });

                // Toolbar
                let enabled = side == Side::Local || connected;
                ui.add_enabled_ui(enabled, |ui| {
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(self.has_parent(side), egui::Button::new(tr("⬆")))
                            .on_hover_text(tr("Up one folder (Backspace)"))
                            .clicked()
                        {
                            action = Some(PaneAction::GoUp);
                        }
                        if ui.button(tr("🏠")).on_hover_text(tr("Home folder")).clicked() {
                            match side {
                                Side::Local => nav_local = dirs::home_dir(),
                                Side::Remote => nav_remote = self.t.remote_home.clone(),
                            }
                        }
                        if ui.button(tr("⟳")).on_hover_text(tr("Refresh (F5)")).clicked() {
                            action = Some(PaneAction::Refresh);
                        }
                        if side == Side::Remote && ui.button(tr("🔍")).on_hover_text(tr("Search files on the server")).clicked() {
                            self.open_search();
                        }
                        if side == Side::Remote && self.t.sync.is_some() {
                            ui.label(RichText::new(tr("⇄")).color(ACCENT)).on_hover_text(tr("Synchronized browsing is on"));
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
                                .hint_text(tr("Type a path and press Enter")),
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
                            .hint_text(tr("🔍 Filter by name…"))
                            .desired_width(f32::INFINITY),
                    );
                });
                ui.add_space(2.0);

                if self.settings.show_trees && (side == Side::Local || connected) {
                    let tree_h = ((ui.available_height() - 52.0) * 0.28).clamp(50.0, 180.0);
                    egui::Frame::none()
                        .fill(deep_bg())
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
                    match self.t.conn {
                        ConnState::Connecting => {
                            child.spinner();
                            child.label(RichText::new(tr("Connecting…")).color(warn()));
                        }
                        _ => {
                            child.label(RichText::new(tr("🌐")).size(40.0).color(ACCENT_DIM));
                            child.label(RichText::new(tr("Not connected")).size(16.0).strong());
                            child.label(
                                RichText::new(tr("Enter a host, user and password above, then click Connect."))
                                    .color(muted()),
                            );
                            child.add_space(6.0);
                            if child.button(tr("📒 Open Site Manager")).clicked() {
                                self.show_sites = true;
                            }
                        }
                    }
                } else {
                    let has_parent = self.has_parent(side);
                    let marks = if self.compare && connected {
                        let other = match side {
                            Side::Local => &self.t.remote,
                            Side::Remote => &self.local,
                        };
                        compare_marks(self.pane(side), other)
                    } else {
                        Vec::new()
                    };
                    let pane = self.pane_mut(side);
                    let a = ui
                        .push_id(("table", side as u8), |ui| {
                            file_table(ui, pane, side, has_parent, table_h, connected, &marks)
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
                        if ui.button(tr("📁 New folder")).clicked() {
                            action = Some(PaneAction::NewFolder);
                        }
                        if ui.add_enabled(n == 1, egui::Button::new(tr("✏ Rename"))).clicked() {
                            action = Some(PaneAction::Rename);
                        }
                        if ui.add_enabled(n > 0, egui::Button::new(tr("🗑 Delete"))).clicked() {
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
            self.user_go_local(p);
        }
        if let Some(p) = nav_remote {
            self.user_go_remote(p);
        }
        if let Some(a) = action {
            self.handle_action(side, a);
        }
    }

    // ----- UI: "target file already exists" (like FileZilla) --------------

    fn ask_ui(&mut self, ctx: &egui::Context) {
        let waiting = self.asks.len();
        let Some(ask) = self.asks.front_mut() else { return };
        let mut answer: Option<Option<ExistsAction>> = None;
        egui::Window::new(tr("Target file already exists"))
            .collapsible(false)
            .resizable(false)
            .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
            .min_width(420.0)
            .show(ctx, |ui| {
                let (where_, src) = match ask.direction {
                    Direction::Download => ("on this computer", "Server file"),
                    Direction::Upload => ("on the server", "Your file"),
                };
                if waiting > 1 {
                    ui.label(RichText::new(format!("{} questions waiting", waiting)).small().color(muted()));
                }
                ui.label(format!("This file already exists {where_}:"));
                ui.label(RichText::new(&ask.target).strong());
                ui.add_space(6.0);
                egui::Grid::new("ask_sizes").num_columns(2).spacing([16.0, 4.0]).show(ui, |ui| {
                    ui.label(RichText::new(src).color(muted()));
                    ui.label(human_size(ask.source_size));
                    ui.end_row();
                    ui.label(RichText::new(tr("Existing file")).color(muted()));
                    ui.label(human_size(ask.target_size));
                    ui.end_row();
                });
                ui.add_space(6.0);
                ui.label(tr("What should happen?"));
                for a in [
                    ExistsAction::Overwrite,
                    ExistsAction::OverwriteIfDifferent,
                    ExistsAction::Resume,
                    ExistsAction::Skip,
                ] {
                    ui.radio_value(&mut ask.action, a, a.label());
                }
                ui.add_space(4.0);
                ui.checkbox(&mut ask.always, tr("Always use this action"));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.add(accent_button(tr("OK"))).clicked() {
                        answer = Some(Some(ask.action));
                    }
                    if ui.button(tr("Cancel transfer")).clicked() {
                        answer = Some(None);
                    }
                });
            });
        let Some(answer) = answer else { return };
        let ask = self.asks.pop_front().expect("ask present");
        match answer {
            Some(action) => {
                self.xfer.answer(ask.ask, ExistsAnswer { action, always: ask.always });
                if ask.always {
                    // The other waiting questions get the same answer.
                    for other in self.asks.drain(..) {
                        self.xfer.answer(other.ask, ExistsAnswer { action, always: false });
                    }
                }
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
        let reveal = std::mem::take(&mut self.t.reveal_remote);
        let current = self.t.remote_path.clone();
        let mut need = Vec::new();
        remote_node(ui, &self.t.remote_tree, "/", "/", &current, reveal, nav, &mut need);
        for p in need {
            if self.t.remote_peeking.insert(p.clone()) {
                let _ = self.t.browse_tx.send(BrowseCmd::Peek(p));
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
            Dialog::Chmod { .. } => "🔒 File permissions",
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
                        ui.label(tr("Folder name:"));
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
                    Dialog::Chmod { items, mode, text, recursive } => {
                        if let [(p, _)] = items.as_slice() {
                            ui.label(format!("Permissions of {}", ftp::file_name_of(p)));
                        } else {
                            ui.label(format!("Permissions of {} items", items.len()));
                        }
                        ui.add_space(6.0);
                        egui::Grid::new("chmod").num_columns(4).spacing([18.0, 6.0]).show(ui, |ui| {
                            ui.label(tr(""));
                            for h in ["Read", "Write", "Run / open"] {
                                ui.label(RichText::new(h).color(muted()));
                            }
                            ui.end_row();
                            for (who, shift) in [("Owner", 6u32), ("Group", 3), ("Everyone", 0)] {
                                ui.label(who);
                                for bit in [4u32, 2, 1] {
                                    let mask = bit << shift;
                                    let mut on = *mode & mask != 0;
                                    if ui.checkbox(&mut on, tr("")).changed() {
                                        *mode = if on { *mode | mask } else { *mode & !mask };
                                        *text = format!("{:03o}", *mode);
                                    }
                                }
                                ui.end_row();
                            }
                        });
                        ui.horizontal(|ui| {
                            ui.label(tr("Number:"));
                            if ui.add(egui::TextEdit::singleline(text).desired_width(50.0)).changed() {
                                if let Ok(m) = u32::from_str_radix(text.trim(), 8) {
                                    *mode = m & 0o7777;
                                }
                            }
                            ui.label(RichText::new(perms_text(*mode)).monospace().color(muted()));
                        });
                        if items.iter().any(|(_, d)| *d) {
                            ui.checkbox(recursive, tr("Also change everything inside the folders"));
                        }
                    }
                    Dialog::About => {
                        ui.label(RichText::new(tr("PuirkleFTP")).size(20.0).strong().color(ACCENT));
                        ui.label(format!("Version {}", crate::update::VERSION));
                        ui.label(tr("A simple FTP, FTPS and SFTP client."));
                        ui.label(RichText::new(format!("github.com/{}", crate::update::REPO)).color(muted()));
                    }
                    Dialog::Delete { side, items } => {
                        ui.label(format!("Delete {} item(s)?", items.len()));
                        ui.add_space(4.0);
                        for (name, is_dir) in items.iter().take(8) {
                            let icon = if *is_dir { "📁" } else { "📄" };
                            ui.label(RichText::new(format!("  {icon} {name}")).color(muted()));
                        }
                        if items.len() > 8 {
                            ui.label(RichText::new(format!("  …and {} more", items.len() - 8)).color(muted()));
                        }
                        ui.add_space(4.0);
                        match side {
                            Side::Local => {
                                ui.label(tr("They will be moved to the Recycle Bin."));
                            }
                            Side::Remote => {
                                ui.label(
                                    RichText::new(tr("This permanently deletes them from the server (folders include everything inside)."))
                                        .color(warn()),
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
                        Dialog::Chmod { .. } => ("Apply", ACCENT),
                        Dialog::About => ("OK", ACCENT),
                    };
                    if ui
                        .add(egui::Button::new(RichText::new(label).color(Color32::WHITE).strong()).fill(color))
                        .clicked()
                    {
                        result = Some(true);
                    }
                    if !matches!(dialog, Dialog::About) && ui.button(tr(if matches!(dialog, Dialog::Reupload { .. }) { "No" } else { "Cancel" })).clicked() {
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
        let mut import_fz = false;

        egui::Window::new(tr("📒 Site Manager"))
            .open(&mut open)
            .collapsible(false)
            .default_width(640.0)
            .show(ctx, |ui| {
                ui.horizontal_top(|ui| {
                    ui.vertical(|ui| {
                        ui.set_width(190.0);
                        ui.label(RichText::new(tr("Saved servers")).strong());
                        egui::Frame::none()
                            .fill(deep_bg())
                            .rounding(6.0)
                            .inner_margin(6.0)
                            .show(ui, |ui| {
                                egui::ScrollArea::vertical()
                                    .max_height(260.0)
                                    .min_scrolled_height(200.0)
                                    .auto_shrink([false, false])
                                    .show(ui, |ui| {
                                        if self.sites.is_empty() {
                                            ui.label(RichText::new(tr("No saved servers yet.\nClick ➕ New.")).color(muted()));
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
                            if ui.button(tr("➕ New")).clicked() {
                                new_site = true;
                            }
                            if ui.add_enabled(self.site_sel.is_some(), egui::Button::new(tr("🗑 Delete"))).clicked() {
                                delete = true;
                            }
                        });
                        if ui
                            .button(tr("Copy from quick connect"))
                            .on_hover_text(tr("Start a new site from what is typed in the top bar"))
                            .clicked()
                        {
                            from_quick = true;
                        }
                        if ui
                            .button(tr("Import from FileZilla…"))
                            .on_hover_text(tr("Copy the servers saved in FileZilla's Site Manager"))
                            .clicked()
                        {
                            import_fz = true;
                        }
                    });
                    ui.separator();
                    ui.vertical(|ui| {
                        let s = &mut self.site_edit;
                        egui::Grid::new("site_form")
                            .num_columns(2)
                            .spacing([10.0, 8.0])
                            .show(ui, |ui| {
                                ui.label(tr("Name"));
                                ui.add(egui::TextEdit::singleline(&mut s.name).hint_text(tr("My website")).desired_width(260.0));
                                ui.end_row();
                                ui.label(tr("Protocol"));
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
                                ui.label(tr("Host"));
                                ui.add(egui::TextEdit::singleline(&mut s.host).hint_text(tr("ftp.example.com")).desired_width(260.0));
                                ui.end_row();
                                ui.label(tr("Port"));
                                ui.add(egui::DragValue::new(&mut s.port).range(1..=65535));
                                ui.end_row();
                                ui.label(tr("User"));
                                ui.add(egui::TextEdit::singleline(&mut s.user).hint_text(tr("anonymous")).desired_width(260.0));
                                ui.end_row();
                                ui.label(tr("Password"));
                                ui.add(egui::TextEdit::singleline(&mut s.password).password(true).desired_width(260.0));
                                ui.end_row();
                                ui.label(tr(""));
                                ui.checkbox(&mut s.save_password, tr("Remember password"))
                                    .on_hover_text(tr("Saved encrypted, readable only by your Windows account"));
                                ui.end_row();
                                if matches!(s.protocol, Protocol::Sftp | Protocol::Auto) {
                                    ui.label(tr("Key file"));
                                    ui.horizontal(|ui| {
                                        ui.add(
                                            egui::TextEdit::singleline(&mut s.key_file)
                                                .hint_text(tr("(optional) private key, e.g. id_ed25519"))
                                                .desired_width(200.0),
                                        );
                                        if ui.button(tr("Browse…")).clicked() {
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
                                if s.protocol != Protocol::Sftp {
                                    ui.label(tr("Transfer mode"));
                                    ui.horizontal(|ui| {
                                        ui.radio_value(&mut s.active_mode, false, tr("Passive (recommended)"));
                                        ui.radio_value(&mut s.active_mode, true, tr("Active"))
                                            .on_hover_text(tr("The server connects back to this PC. Only use it if passive mode does not work."));
                                    });
                                    ui.end_row();
                                }
                                ui.label(tr("Server folder"));
                                ui.add(egui::TextEdit::singleline(&mut s.remote_dir).hint_text(tr("(default)")).desired_width(260.0));
                                ui.end_row();
                                ui.label(tr("Local folder"));
                                ui.add(egui::TextEdit::singleline(&mut s.local_dir).hint_text(tr("(keep current)")).desired_width(260.0));
                                ui.end_row();
                            });
                        if self.site_edit.save_password {
                            ui.label(
                                RichText::new(tr("Remembered passwords are encrypted for your Windows account."))
                                    .small()
                                    .color(muted()),
                            );
                        }
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if ui.button(tr("💾 Save")).clicked() {
                                save = true;
                            }
                            if ui.add(accent_button(tr("⚡ Connect"))).clicked() {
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
            let mut s = self.t.form.clone();
            s.port = self.t.port_text.trim().parse().unwrap_or(s.protocol.default_port());
            s.normalize();
            s.name = s.host.clone();
            self.site_edit = s;
        }
        if import_fz {
            self.import_filezilla();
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

    /// Add FileZilla's saved servers (its own file if found, otherwise one the user picks).
    /// Servers that are already saved here (same host, port, user and protocol) are skipped.
    fn import_filezilla(&mut self) {
        let file = crate::fzimport::default_file().or_else(|| {
            rfd::FileDialog::new()
                .set_title("FileZilla's Site Manager file (sitemanager.xml, or an exported .xml)")
                .add_filter("FileZilla sites", &["xml"])
                .pick_file()
        });
        let Some(file) = file else { return };
        let text = match std::fs::read_to_string(&file) {
            Ok(t) => t,
            Err(e) => return self.log(LogKind::Err, format!("Could not read {}: {e}", file.display())),
        };
        let r = match crate::fzimport::import(&text) {
            Ok(r) => r,
            Err(e) => return self.log(LogKind::Err, e),
        };
        let same = |a: &Site, b: &Site| {
            a.host.eq_ignore_ascii_case(&b.host) && a.port == b.port && a.user == b.user && a.protocol == b.protocol
        };
        let mut added = 0;
        for s in r.sites {
            if !self.sites.iter().any(|x| same(x, &s)) {
                self.sites.push(s);
                added += 1;
            }
        }
        self.persist_sites();
        let mut msg = format!("Imported {added} server(s) from FileZilla ({}).", file.display());
        if r.locked_passwords > 0 {
            msg += &format!(
                " {} password(s) are protected by FileZilla's master password and were not copied; type them in once.",
                r.locked_passwords
            );
        }
        if r.skipped > 0 {
            msg += &format!(" {} server(s) use a protocol PuirkleFTP doesn't support and were skipped.", r.skipped);
        }
        self.log(LogKind::Ok, msg);
    }

    fn persist_sites(&mut self) {
        if let Err(e) = sites::save(&self.sites) {
            self.log(LogKind::Err, format!("Could not save sites: {e}"));
        }
    }

    // ----- UI: server tabs ---------------------------------------------------

    fn tab_bar(&mut self, ui: &mut egui::Ui) {
        let mut pick = None;
        let mut close = None;
        let mut add = false;
        ui.horizontal(|ui| {
            for i in 0..self.tabs.len() {
                let t = if i == self.cur { &self.t } else { self.tabs[i].as_ref().expect("tab") };
                let dot = match t.conn {
                    ConnState::Connected => ok(),
                    ConnState::Connecting => warn(),
                    ConnState::Disconnected => muted(),
                };
                let busy = self.queue.iter().filter(|q| q.tab == t.id && q.is_active()).count();
                let mut label = format!("🌐 {}", t.title());
                if busy > 0 {
                    label.push_str(&format!("  ({busy})"));
                }
                let selected = i == self.cur;
                egui::Frame::none()
                    .fill(tab_bg(selected))
                    .rounding(egui::Rounding { nw: 6.0, ne: 6.0, sw: 0.0, se: 0.0 })
                    .inner_margin(egui::Margin::symmetric(8.0, 3.0))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let text = RichText::new(label).color(if selected { strong_text() } else { dot });
                            if ui.add(egui::Label::new(text).sense(Sense::click())).clicked() {
                                pick = Some(i);
                            }
                            if self.tabs.len() > 1 && ui.small_button(tr("✖")).on_hover_text(tr("Close tab")).clicked() {
                                close = Some(i);
                            }
                        });
                    });
            }
            if ui.button(tr("➕")).on_hover_text(tr("New tab: connect to another server (Ctrl+T)")).clicked() {
                add = true;
            }
        });
        let ctx = ui.ctx().clone();
        if let Some(i) = close {
            self.close_tab(i, &ctx);
        } else if let Some(i) = pick {
            self.switch_tab(i);
        }
        if add {
            self.new_tab(&ctx);
        }
    }

    // ----- UI: search on the server -------------------------------------------

    fn open_search(&mut self) {
        if self.t.conn != ConnState::Connected {
            return;
        }
        let root = self.t.remote_path.clone();
        match self.t.search.as_mut() {
            Some(s) if !s.running => s.root = root,
            Some(_) => {}
            None => {
                self.t.search = Some(SearchState {
                    pattern: String::new(),
                    root,
                    results: Vec::new(),
                    running: false,
                    searched: 0,
                    cancel: Arc::new(AtomicBool::new(false)),
                })
            }
        }
    }

    fn search_ui(&mut self, ctx: &egui::Context) {
        let Some(st) = self.t.search.as_mut() else { return };
        let mut open = true;
        let mut start = false;
        let mut goto: Option<String> = None;
        let mut download: Vec<(String, FileEntry)> = Vec::new();
        egui::Window::new(tr("🔍 Search files on the server"))
            .open(&mut open)
            .default_width(640.0)
            .default_height(380.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(tr("Name"));
                    let r = ui.add(
                        egui::TextEdit::singleline(&mut st.pattern)
                            .hint_text(tr("e.g. report  or  *.jpg"))
                            .desired_width(220.0),
                    );
                    if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                        start = true;
                    }
                    ui.label(tr("in"));
                    ui.add_enabled(!st.running, egui::TextEdit::singleline(&mut st.root).desired_width(200.0));
                    if st.running {
                        ui.spinner();
                        if ui.button(tr("Stop")).clicked() {
                            st.cancel.store(true, Ordering::SeqCst);
                        }
                    } else if ui.add(accent_button(tr("Search"))).clicked() {
                        start = true;
                    }
                });
                ui.label(
                    RichText::new(tr("Searches every folder below the start folder. Use * and ? as wildcards."))
                        .small()
                        .color(muted()),
                );
                ui.separator();
                if st.results.is_empty() {
                    let text = tr(if st.running { "Searching…" } else { "No results yet." });
                    ui.label(RichText::new(text).color(muted()));
                } else {
                    ui.horizontal(|ui| {
                        ui.label(format!("{} found", st.results.len()));
                        if !st.running && st.searched > 0 {
                            ui.label(RichText::new(format!("in {} folder(s)", st.searched)).color(muted()));
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.button(tr("⬇ Download all")).on_hover_text(tr("Into the folder open on this computer")).clicked() {
                                download = st.results.clone();
                            }
                        });
                    });
                    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                        for (path, e) in &st.results {
                            ui.horizontal(|ui| {
                                ui.label(e.icon());
                                ui.add_sized(
                                    [ui.available_width() - 240.0, 18.0],
                                    egui::Label::new(path.as_str()).wrap_mode(TextWrapMode::Truncate),
                                )
                                .on_hover_text(path.as_str());
                                ui.add_sized(
                                    [70.0, 18.0],
                                    egui::Label::new(RichText::new(if e.is_dir { String::new() } else { human_size(e.size) }).color(muted())),
                                );
                                if ui.small_button(tr("📂 Show")).on_hover_text(tr("Open its folder")).clicked() {
                                    goto = Some(if e.is_dir { path.clone() } else { ftp::parent_remote(path).unwrap_or_else(|| "/".into()) });
                                }
                                if ui.small_button(tr("⬇")).on_hover_text(tr("Download")).clicked() {
                                    download.push((path.clone(), e.clone()));
                                }
                            });
                        }
                    });
                }
            });
        if start && !st.running && !st.pattern.trim().is_empty() {
            st.results.clear();
            st.running = true;
            st.searched = 0;
            st.cancel = Arc::new(AtomicBool::new(false));
            let root = if st.root.trim().is_empty() { "/".to_string() } else { st.root.trim().to_string() };
            let _ = self.t.browse_tx.send(BrowseCmd::Search {
                root,
                pattern: st.pattern.trim().to_string(),
                cancel: st.cancel.clone(),
            });
        }
        if !open {
            if let Some(s) = self.t.search.take() {
                s.cancel.store(true, Ordering::SeqCst);
            }
        }
        if let Some(p) = goto {
            self.user_go_remote(p);
        }
        for (path, e) in download {
            self.enqueue(Direction::Download, self.local_path.join(&e.name), path, e.is_dir, e.name.clone());
        }
    }

    // ----- UI: options ----------------------------------------------------------

    fn options_ui(&mut self, ctx: &egui::Context) {
        let Some(o) = self.options.as_mut() else { return };
        let mut open = true;
        let mut save = false;
        let mut cancel = false;
        egui::Window::new(tr("⚙ Options"))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(460.0)
            .show(ctx, |ui| {
                ui.label(RichText::new(tr("Transfers")).strong());
                egui::Grid::new("opt_xfer").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                    ui.label(tr("Files at the same time"));
                    ui.add(egui::Slider::new(&mut o.parallel, 1..=10))
                        .on_hover_text(tr("Per server tab. Each one uses its own connection; some servers limit how many you may open."));
                    ui.end_row();
                    ui.label(tr("Download speed limit"));
                    ui.horizontal(|ui| {
                        ui.add(egui::DragValue::new(&mut o.limit_down_kb).range(0..=10_000_000).suffix(" KB/s"));
                        ui.label(RichText::new(tr("0 = no limit")).small().color(muted()));
                    });
                    ui.end_row();
                    ui.label(tr("Upload speed limit"));
                    ui.horizontal(|ui| {
                        ui.add(egui::DragValue::new(&mut o.limit_up_kb).range(0..=10_000_000).suffix(" KB/s"));
                        ui.label(RichText::new(tr("0 = no limit")).small().color(muted()));
                    });
                    ui.end_row();
                    ui.label(tr(""));
                    ui.checkbox(&mut o.preserve_times, tr("Keep the original \"modified\" date of copied files"))
                        .on_hover_text(tr("Uploads need a server that supports MFMT (most do) or SFTP."));
                    ui.end_row();
                });
                ui.add_space(8.0);
                ui.separator();
                ui.label(RichText::new(tr("Proxy")).strong());
                egui::Grid::new("opt_proxy").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                    ui.label(tr("Type"));
                    egui::ComboBox::from_id_salt("proxy_kind")
                        .selected_text(o.proxy.kind.label())
                        .show_ui(ui, |ui| {
                            for k in ProxyKind::ALL {
                                ui.selectable_value(&mut o.proxy.kind, k, k.label());
                            }
                        });
                    ui.end_row();
                    let on = o.proxy.kind != ProxyKind::None;
                    ui.label(tr("Proxy server"));
                    ui.add_enabled_ui(on, |ui| {
                        ui.horizontal(|ui| {
                            ui.add(egui::TextEdit::singleline(&mut o.proxy.host).hint_text(tr("proxy.example.com")).desired_width(200.0));
                            ui.label(tr("Port"));
                            ui.add(egui::DragValue::new(&mut o.proxy.port).range(1..=65535));
                        });
                    });
                    ui.end_row();
                    ui.label(tr("User (optional)"));
                    ui.add_enabled(on, egui::TextEdit::singleline(&mut o.proxy.user).desired_width(200.0));
                    ui.end_row();
                    ui.label(tr("Password"));
                    ui.add_enabled(on, egui::TextEdit::singleline(&mut o.proxy.password).password(true).desired_width(200.0));
                    ui.end_row();
                });
                if o.proxy.kind != ProxyKind::None {
                    ui.label(
                        RichText::new(tr("All connections go through the proxy. FTP uses passive mode through a proxy. The proxy password is saved encrypted."))
                            .small()
                            .color(muted()),
                    );
                }
                ui.add_space(8.0);
                ui.separator();
                ui.label(RichText::new(tr("Appearance")).strong());
                egui::Grid::new("opt_look").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                    ui.label(tr("Theme"));
                    ui.horizontal(|ui| {
                        ui.radio_value(&mut o.light_theme, false, tr("Dark"));
                        ui.radio_value(&mut o.light_theme, true, tr("Light"));
                    });
                    ui.end_row();
                    ui.label(tr("Language"));
                    egui::ComboBox::from_id_salt("language").selected_text(o.language.label()).show_ui(ui, |ui| {
                        for l in crate::i18n::Lang::ALL {
                            ui.selectable_value(&mut o.language, l, l.label());
                        }
                    });
                    ui.end_row();
                });
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.add(accent_button(tr("Save"))).clicked() {
                        save = true;
                    }
                    if ui.button(tr("Cancel")).clicked() {
                        cancel = true;
                    }
                });
            });
        if save {
            if let Some(o) = self.options.take() {
                let proxy_changed = o.proxy != self.settings.proxy;
                self.settings = o;
                self.apply_settings();
                apply_theme(ctx, self.settings.light_theme);
                self.save_settings();
                self.log(LogKind::Ok, "Options saved.");
                if proxy_changed {
                    self.log(LogKind::Info, "The proxy setting applies to new connections. Reconnect to use it.");
                }
            }
        } else if cancel || !open {
            self.options = None;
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
            let text = if self.t.conn == ConnState::Connected {
                format!("Drop to upload to  {}", self.t.remote_path)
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
            .frame(egui::Frame::none().fill(central_bg()).inner_margin(8.0))
            .show(ctx, |ui| {
                if self.tabs.len() > 1 {
                    self.tab_bar(ui);
                    ui.add_space(4.0);
                }
                ui.columns(2, |cols| {
                    self.pane_ui(&mut cols[0], Side::Local);
                    self.pane_ui(&mut cols[1], Side::Remote);
                });
            });

        self.sites_ui(ctx);
        self.search_ui(ctx);
        self.options_ui(ctx);
        let mut sync_msgs = self.sync_jobs.ui(ctx, &self.sites);
        sync_msgs.extend(self.sync_jobs.tick(ctx, &self.sites));
        for (ok, m) in sync_msgs {
            self.log(if ok { LogKind::Ok } else { LogKind::Err }, m);
        }
        self.ask_ui(ctx);
        self.dialog_ui(ctx);
        self.drag_ghost(ctx);
        self.os_drops(ctx);

        if self.queue.iter().any(|q| q.status == QStatus::Running) {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
        if self.queue_dirty && self.queue_saved.elapsed() > Duration::from_secs(2) {
            self.save_queue();
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.save_queue();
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
    marks: &[Option<Color32>],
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
                        .on_hover_text(tr("Click to sort"))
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
                        ui.label(RichText::new(tr("📁  ..")).color(dir_color()));
                    });
                    row.col(|_| {});
                    row.col(|_| {});
                    let resp = row.response();
                    if resp.clicked() {
                        if is_double_click(&mut pane.last_click, usize::MAX) {
                            action = Some(PaneAction::GoUp);
                        }
                    }
                    resp.on_hover_text(tr("Parent folder"));
                    return;
                }
                let pos = r - offset;
                let idx = visible[pos];
                let (name, icon, is_dir, size, modified, perms) = {
                    let e = &pane.entries[idx];
                    (e.name.clone(), e.icon(), e.is_dir, e.size, e.modified, e.perms)
                };
                let mark = marks.get(idx).copied().flatten();
                row.set_selected(pane.sel.contains(&idx));
                row.col(|ui| {
                    let color = if is_dir { dir_color() } else { ui.visuals().text_color() };
                    ui.label(RichText::new(icon).color(color));
                    let color = match mark {
                        Some(c) => c,
                        None if is_dir => file_dir_text(),
                        None => ui.visuals().text_color(),
                    };
                    ui.add(egui::Label::new(RichText::new(&name).color(color)).wrap_mode(TextWrapMode::Truncate));
                });
                row.col(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if !is_dir {
                            ui.label(human_size(size));
                        }
                    });
                });
                row.col(|ui| {
                    ui.label(RichText::new(format_time(modified)).color(muted()));
                });

                let resp = row.response();
                let resp = match perms {
                    Some(p) => resp.on_hover_text(format!("{}  ({p:03o})", perms_text(p))),
                    None => resp,
                };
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
                    if is_dir && ui.button(tr("📂  Open")).clicked() {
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
                    if ui.add_enabled(single, egui::Button::new(tr("✏  Rename      F2"))).clicked() {
                        action = Some(PaneAction::Rename);
                        ui.close_menu();
                    }
                    if ui.button(tr("🗑  Delete      Del")).clicked() {
                        action = Some(PaneAction::Delete);
                        ui.close_menu();
                    }
                    if side == Side::Remote && ui.button(tr("🔒  File permissions…")).clicked() {
                        action = Some(PaneAction::Chmod);
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui.button(tr("📁  New folder")).clicked() {
                        action = Some(PaneAction::NewFolder);
                        ui.close_menu();
                    }
                    if ui.button(tr("⟳  Refresh     F5")).clicked() {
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

/// Colours for "Compare folders": only on this side, size differs, or newer here.
fn compare_marks(this: &Pane, other: &Pane) -> Vec<Option<Color32>> {
    let others: HashMap<&str, &FileEntry> = other.entries.iter().map(|e| (e.name.as_str(), e)).collect();
    this.entries
        .iter()
        .map(|e| match others.get(e.name.as_str()) {
            None => Some(warn()),
            Some(o) if o.is_dir != e.is_dir => Some(warn()),
            Some(_) if e.is_dir => None,
            Some(o) if o.size != e.size => Some(err()),
            Some(o) => match (e.modified, o.modified) {
                // Allow a minute of slack: many servers list times without seconds.
                (Some(a), Some(b)) if a > b + Duration::from_secs(60) => Some(ok()),
                _ => None,
            },
        })
        .collect()
}

/// Second click on the same row within 450 ms counts as a double-click.
fn is_double_click(last: &mut Option<(usize, Instant)>, row: usize) -> bool {
    let now = Instant::now();
    let double =matches!(*last, Some((r, t)) if r == row && now.duration_since(t) < Duration::from_millis(450));
    *last = if double { None } else { Some((row, now)) };
    double
}

fn log_color(kind: LogKind) -> Color32 {
    match kind {
        LogKind::Info => info_text(),
        LogKind::Ok => ok(),
        LogKind::Err => err(),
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
    let text = RichText::new(format!("📁 {label}")).color(if is_cur { strong_text() } else { dir_color() });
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
                ui.label(RichText::new(tr("(no folders)")).small().color(muted()));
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
                    ui.label(RichText::new(tr("(no folders)")).small().color(muted()));
                }
                for k in kids {
                    let child = ftp::join_remote(path, k);
                    remote_node(ui, cache, &child, k, current, reveal, nav, need);
                }
            }
            None => {
                ui.label(RichText::new(tr("…")).color(muted()));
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
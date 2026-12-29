#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod core;
mod downloader;
mod graph;
mod profile;
mod sysproxy;
mod theme;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iced::event::{self, Event, Status};
use iced::keyboard;
use iced::mouse;
use iced::widget::{
    button, canvas, checkbox, column, container, mouse_area, opaque, pick_list, row, rule,
    scrollable, space, stack, text, text_input,
};
use iced::{
    clipboard, time, window, Alignment, Color, Element, Length, Padding, Point, Size, Subscription,
    Task, Theme,
};

use core::{
    check_core_version, probe_profile_latency, resolve_core_binary, run_rcore_diagnostic,
    CoreRuntime, DiagnosticKind, LogEntry, LogLevelTag,
};
use downloader::{download_core, fetch_subscription_http};
use graph::{format_speed, format_total_bytes, GraphWindow, SpeedGraph, TrafficTracker};
use profile::{
    generate_runtime_config, parse_bulk_profiles, AppTheme, CoreEngine, PersistedState, Profile,
    RoutingMode, SubscriptionItem, SystemProxyMode,
};

fn build_window_settings() -> window::Settings {
    #[cfg(target_os = "linux")]
    let platform_specific = window::settings::PlatformSpecific {
        application_id: "rcore-gui".into(),
        ..Default::default()
    };
    #[cfg(not(target_os = "linux"))]
    let platform_specific = Default::default();

    window::Settings {
        size: Size::new(1120.0, 760.0),
        min_size: Some(Size::new(840.0, 560.0)),
        exit_on_close_request: false,
        platform_specific,
        ..Default::default()
    }
}

pub fn main() -> iced::Result {
    iced::application(App::new, App::update, App::view)
        .title(App::title)
        .subscription(App::subscription)
        .theme(App::theme)
        .window(build_window_settings())
        .run()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TopMenu {
    Program,
    Settings,
    Groups,
    Routing,
    Tools,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BottomTab {
    Logs,
    Diagnostics,
    TrafficGraph,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Modal {
    FirstRunSetup,
    CoreManager,
    BasicSettings,
    RoutingSettings,
    TunSettings,
    GroupsManager,
    NewProfile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogFilter {
    All,
    Info,
    Warn,
    Error,
    Debug,
}

const LOG_LEVELS: [&str; 6] = ["trace", "debug", "info", "warn", "error", "off"];

fn engine_key(e: CoreEngine) -> u8 {
    match e {
        CoreEngine::Rcore => 0,
        CoreEngine::SingBox => 1,
        CoreEngine::Xray => 2,
    }
}

struct App {
    state: PersistedState,
    runtime: Arc<CoreRuntime>,
    traffic: TrafficTracker,
    graph_window: GraphWindow,
    last_traffic_tick: Instant,
    open_menu: Option<TopMenu>,
    context_menu: Option<(u64, Point)>,
    active_modal: Option<Modal>,
    bottom_tab: BottomTab,
    selected_group: String,
    show_search: bool,
    search_query: String,
    new_profile_input: String,
    sub_name_input: String,
    sub_url_input: String,
    sub_header_input: String,
    socks_port_input: String,
    http_port_input: String,
    log_filter: LogFilter,
    log_snapshot: Vec<LogEntry>,
    diag_output: String,
    diag_busy: bool,
    core_versions: [(CoreEngine, String); 3],
    downloading_cores: BTreeSet<u8>,
    updating_subs: BTreeSet<usize>,
    testing_ids: BTreeSet<u64>,
    status_note: String,
    cursor_pos: Point,
    window_size: Size,
    running_profile_id: Option<u64>,
}

#[derive(Debug, Clone)]
enum Message {
    Tick,
    CloseRequested,
    CursorMoved(Point),
    WindowResized(Size),
    ToggleTopMenu(TopMenu),
    ClosePopups,
    OpenModal(Modal),
    CloseModal,
    SwitchBottomTab(BottomTab),
    SetGraphWindow(GraphWindow),
    SelectGroup(String),
    ToggleSearch,
    SearchChanged(String),
    RowLeftClick(u64),
    RowDoubleClick(u64),
    RowRightClick(u64),
    OpenRowMenu(u64),
    RequestClipboardPaste,
    ClipboardRead(Option<String>),
    CopyProfileLink(u64),
    NewProfileInputChanged(String),
    SubmitNewProfile,
    BrowseImportFile,
    ImportFileLoaded(Option<(String, String)>),
    SubNameChanged(String),
    SubUrlChanged(String),
    SubHeaderChanged(String),
    AddSubscription,
    UpdateSubscription(usize),
    UpdateCurrentGroupSub,
    UpdateAllSubscriptions,
    SubscriptionFetched(usize, Result<String, String>),
    DeleteSubscription(usize),
    DeleteCurrentGroup,
    ConnectProfile(u64),
    StopCore,
    RestartCore,
    ToggleConnect,
    DeleteProfile(u64),
    DeleteSelectedProfile,
    RunDiagnostic(u64, DiagnosticKind),
    RunDiagnosticCurrent(DiagnosticKind),
    DiagnosticFinished(u64, DiagnosticKind, Option<String>, Option<u32>, String),
    TestGroup(DiagnosticKind),
    ClearGroupTestResults,
    ProbeFinished(u64, Option<u32>, Option<String>, String),
    FinishFirstRunSetup,
    CoreSelected(CoreEngine),
    CorePathChanged(CoreEngine, String),
    BrowseCoreBinary(CoreEngine),
    CoreBinaryPicked(CoreEngine, Option<PathBuf>),
    DownloadCore(CoreEngine),
    CoreDownloadFinished(CoreEngine, Result<(PathBuf, String), String>),
    CheckCoreVersion(CoreEngine),
    CoreVersionResult(CoreEngine, String),
    RoutingModeSelected(RoutingMode),
    ToggleTun(bool),
    ToggleSystemProxy(bool),
    SystemProxyModeSelected(SystemProxyMode),
    SocksPortChanged(String),
    HttpPortChanged(String),
    ToggleAllowLan(bool),
    LogLevelSelected(String),
    DiagUrlChanged(String),
    WsUrlChanged(String),
    CustomDirectChanged(String),
    CustomProxyChanged(String),
    CustomBlockChanged(String),
    ThemeSelected(AppTheme),
    LogFilterChanged(LogFilter),
    ClearLogs,
    ClearDiag,
    GlobalShortcut(GlobalKeyAction),
}

#[derive(Debug, Clone, Copy)]
enum GlobalKeyAction {
    Paste,
    OpenFile,
    NewProfile,
    UpdateSub,
    TestGroupDelay,
    ClearGroupTests,
    TestCurrentDelay,
    TestCurrentWs,
    ConnectSelected,
    DeleteSelected,
    Escape,
}

impl App {
    fn new() -> (Self, Task<Message>) {
        let mut state = PersistedState::load();
        // Normalize legacy "Local" group name or keep user's groups intact
        let first_group = state
            .profiles
            .first()
            .map(|p| p.group.clone())
            .unwrap_or_else(|| "Default".into());
        if state.selected_profile_id.is_none() {
            state.selected_profile_id = state.profiles.first().map(|p| p.id);
        }

        let runtime = Arc::new(CoreRuntime::new());
        runtime.push_log(
            LogLevelTag::Info,
            format!(
                "[gui] rcore-gui ready — core: {} (press Ctrl+V anywhere to paste profiles)",
                state.settings.core.short_label()
            ),
        );

        let socks_port_input = state.settings.socks_port.to_string();
        let http_port_input = state.settings.http_port.to_string();
        let active_modal = if state.settings.setup_completed {
            None
        } else {
            Some(Modal::FirstRunSetup)
        };

        let core_versions = [
            (
                CoreEngine::Rcore,
                detect_initial_status(CoreEngine::Rcore, &state.settings.rcore_path),
            ),
            (
                CoreEngine::SingBox,
                detect_initial_status(CoreEngine::SingBox, &state.settings.singbox_path),
            ),
            (
                CoreEngine::Xray,
                detect_initial_status(CoreEngine::Xray, &state.settings.xray_path),
            ),
        ];

        let rcore_p = state.settings.rcore_path.clone();
        let sb_p = state.settings.singbox_path.clone();
        let xray_p = state.settings.xray_path.clone();

        let app = Self {
            state,
            runtime,
            traffic: TrafficTracker::new(),
            graph_window: GraphWindow::TwoMin,
            last_traffic_tick: Instant::now(),
            open_menu: None,
            context_menu: None,
            active_modal,
            bottom_tab: BottomTab::TrafficGraph,
            selected_group: first_group,
            show_search: false,
            search_query: String::new(),
            new_profile_input: String::new(),
            sub_name_input: String::new(),
            sub_url_input: String::new(),
            sub_header_input: "xray".into(),
            socks_port_input,
            http_port_input,
            log_filter: LogFilter::All,
            log_snapshot: Vec::new(),
            diag_output: "Select a server and run Real-Delay, WebSocket (WS), TCPing, ICMP Ping, Packet Loss, or Full Diagnostics from the row action bar, right-click menu, or Tools menu.".into(),
            diag_busy: false,
            core_versions,
            downloading_cores: BTreeSet::new(),
            updating_subs: BTreeSet::new(),
            testing_ids: BTreeSet::new(),
            status_note: "Not Running".into(),
            cursor_pos: Point::new(260.0, 200.0),
            window_size: Size::new(1120.0, 760.0),
            running_profile_id: None,
        };

        let init_tasks = Task::batch([
            Task::perform(check_core_version(CoreEngine::Rcore, rcore_p), |(e, v)| {
                Message::CoreVersionResult(e, v)
            }),
            Task::perform(check_core_version(CoreEngine::SingBox, sb_p), |(e, v)| {
                Message::CoreVersionResult(e, v)
            }),
            Task::perform(check_core_version(CoreEngine::Xray, xray_p), |(e, v)| {
                Message::CoreVersionResult(e, v)
            }),
        ]);

        (app, init_tasks)
    }

    fn title(&self) -> String {
        let prefix = if self.state.settings.system_tun {
            "[TUN] "
        } else {
            ""
        };
        format!(
            "{prefix}rcore-gui 0.3 — {}",
            self.state.settings.core.short_label()
        )
    }

    fn theme(&self) -> Theme {
        match self.state.settings.theme {
            AppTheme::TokyoNight => Theme::Dark,
            AppTheme::Dark => Theme::Dark,
            AppTheme::Light => Theme::Light,
        }
    }

    fn subscription(&self) -> Subscription<Message> {
        Subscription::batch([
            time::every(Duration::from_millis(250)).map(|_| Message::Tick),
            window::close_requests().map(|_| Message::CloseRequested),
            event::listen_with(|ev, status, _id| match ev {
                Event::Mouse(mouse::Event::CursorMoved { position }) => {
                    Some(Message::CursorMoved(position))
                }
                Event::Window(window::Event::Resized(size)) => Some(Message::WindowResized(size)),
                Event::Keyboard(keyboard::Event::KeyPressed {
                    key, modifiers, ..
                }) => {
                    // Always allow Escape to dismiss menus/modals
                    if matches!(key.as_ref(), keyboard::Key::Named(keyboard::key::Named::Escape)) {
                        return Some(Message::GlobalShortcut(GlobalKeyAction::Escape));
                    }
                    // Only intercept shortcuts when no text_input captured the keystroke
                    if status != Status::Ignored {
                        return None;
                    }
                    let cmd = modifiers.command();
                    let shift = modifiers.shift();
                    match key.as_ref() {
                        keyboard::Key::Character(c) if cmd && !shift => match c.to_ascii_lowercase().as_str() {
                            "v" => Some(Message::GlobalShortcut(GlobalKeyAction::Paste)),
                            "o" => Some(Message::GlobalShortcut(GlobalKeyAction::OpenFile)),
                            "n" => Some(Message::GlobalShortcut(GlobalKeyAction::NewProfile)),
                            "u" => Some(Message::GlobalShortcut(GlobalKeyAction::UpdateSub)),
                            _ => None,
                        },
                        keyboard::Key::Character(c) if cmd && shift => match c.to_ascii_lowercase().as_str() {
                            "g" => Some(Message::GlobalShortcut(GlobalKeyAction::TestGroupDelay)),
                            "c" => Some(Message::GlobalShortcut(GlobalKeyAction::ClearGroupTests)),
                            _ => None,
                        },
                        keyboard::Key::Named(keyboard::key::Named::F5) => {
                            Some(Message::GlobalShortcut(GlobalKeyAction::TestCurrentDelay))
                        }
                        keyboard::Key::Named(keyboard::key::Named::F6) => {
                            Some(Message::GlobalShortcut(GlobalKeyAction::TestCurrentWs))
                        }
                        keyboard::Key::Named(keyboard::key::Named::Enter) => {
                            Some(Message::GlobalShortcut(GlobalKeyAction::ConnectSelected))
                        }
                        keyboard::Key::Named(keyboard::key::Named::Delete) => {
                            Some(Message::GlobalShortcut(GlobalKeyAction::DeleteSelected))
                        }
                        _ => None,
                    }
                }
                _ => None,
            }),
        ])
    }

    fn save_state(&self) {
        if let Err(e) = self.state.save() {
            self.runtime
                .push_log(LogLevelTag::Warn, format!("[gui] failed saving state: {e}"));
        }
    }

    fn selected_profile(&self) -> Option<&Profile> {
        let id = self.state.selected_profile_id?;
        self.state.profiles.iter().find(|p| p.id == id)
    }

    fn groups_list(&self) -> Vec<String> {
        let mut set: BTreeSet<String> = BTreeSet::new();
        set.insert("Default".into());
        for s in &self.state.subscriptions {
            set.insert(s.name.clone());
        }
        for p in &self.state.profiles {
            set.insert(p.group.clone());
        }
        let mut out: Vec<String> = set.into_iter().collect();
        // Put Default first like Throne
        if let Some(pos) = out.iter().position(|g| g == "Default") {
            let def = out.remove(pos);
            out.insert(0, def);
        }
        out
    }

    fn visible_profiles(&self) -> Vec<&Profile> {
        let q = self.search_query.trim().to_ascii_lowercase();
        self.state
            .profiles
            .iter()
            .filter(|p| {
                p.group == self.selected_group
                    && (q.is_empty()
                        || p.name.to_ascii_lowercase().contains(&q)
                        || p.address.to_ascii_lowercase().contains(&q)
                        || p.protocol.to_ascii_lowercase().contains(&q))
            })
            .collect()
    }

    fn start_selected(&mut self) {
        let Some(profile) = self.selected_profile().cloned() else {
            self.status_note = "Select or paste (Ctrl+V) a profile first".into();
            self.runtime
                .push_log(LogLevelTag::Warn, "[gui] no profile selected");
            return;
        };

        let json_cfg = match generate_runtime_config(&profile, &self.state.settings) {
            Ok(j) => j,
            Err(e) => {
                let msg = format!("Config error: {e}");
                self.status_note = msg.clone();
                self.runtime
                    .push_log(LogLevelTag::Error, format!("[gui] {msg}"));
                return;
            }
        };

        self.traffic.reset_session();
        match self.runtime.start(&profile, &self.state.settings, &json_cfg) {
            Ok(_) => {
                self.running_profile_id = Some(profile.id);
                self.status_note = format!("Running: {}", profile.name);
                if self.state.settings.system_proxy {
                    self.apply_system_proxy(true);
                }
            }
            Err(e) => {
                self.running_profile_id = None;
                let msg = format!("Start failed: {e}");
                self.status_note = msg.clone();
                self.runtime
                    .push_log(LogLevelTag::Error, format!("[gui] {msg}"));
            }
        }
    }

    fn stop_active(&mut self) {
        self.runtime.stop();
        self.running_profile_id = None;
        if self.state.settings.system_proxy {
            self.apply_system_proxy(false);
        }
        self.status_note = "Not Running".into();
        self.save_state();
    }

    fn apply_system_proxy(&self, enable: bool) {
        let res = if enable {
            sysproxy::enable(
                self.state.settings.system_proxy_mode,
                self.state.settings.http_port,
                self.state.settings.socks_port,
            )
        } else {
            sysproxy::disable()
        };
        match res {
            Ok(msg) => self
                .runtime
                .push_log(LogLevelTag::Info, format!("[sysproxy] {msg}")),
            Err(e) => self
                .runtime
                .push_log(LogLevelTag::Error, format!("[sysproxy] {e}")),
        }
    }

    fn set_core_status(&mut self, engine: CoreEngine, text: String) {
        for (e, slot) in &mut self.core_versions {
            if *e == engine {
                *slot = text;
                break;
            }
        }
    }

    fn core_status(&self, engine: CoreEngine) -> &str {
        self.core_versions
            .iter()
            .find(|(e, _)| *e == engine)
            .map(|(_, v)| v.as_str())
            .unwrap_or("Checking...")
    }

    fn import_text_into_group(&mut self, raw: &str, group: &str) -> usize {
        let mut next_id = self.state.next_id.max(1);
        let added = parse_bulk_profiles(raw, group, &mut next_id);
        let count = added.len();
        if count == 0 {
            self.status_note = "Clipboard/input has no valid proxy link or sing-box JSON".into();
            self.runtime
                .push_log(LogLevelTag::Warn, format!("[gui] {}", self.status_note));
        } else {
            self.state.next_id = next_id;
            let first_id = added[0].id;
            self.state.profiles.extend(added);
            self.state.selected_profile_id = Some(first_id);
            self.selected_group = group.to_string();
            self.status_note = format!("Added {count} profile(s) to '{group}'");
            self.runtime
                .push_log(LogLevelTag::Info, format!("[gui] {}", self.status_note));
            self.save_state();
        }
        count
    }

    fn spawn_diagnostic(&mut self, profile: Profile, kind: DiagnosticKind) -> Task<Message> {
        self.testing_ids.insert(profile.id);
        self.diag_busy = true;
        self.bottom_tab = BottomTab::Diagnostics;
        self.diag_output = format!(
            "Running {} on {} ({}:{})...",
            kind.label(),
            profile.name,
            profile.address,
            profile.port
        );
        self.status_note = format!("Testing {} ({})...", profile.name, kind.label());
        let rcore_path = self.state.settings.rcore_path.clone();
        let diag_url = self.state.settings.diag_url.clone();
        let ws_url = self.state.settings.ws_url.clone();
        Task::perform(
            run_rcore_diagnostic(rcore_path, profile, kind, diag_url, ws_url),
            |(id, k, badge, ms, out)| Message::DiagnosticFinished(id, k, badge, ms, out),
        )
    }

    fn update(&mut self, msg: Message) -> Task<Message> {
        match msg {
            Message::Tick => {
                if let Ok(q) = self.runtime.logs.lock() {
                    if q.len() != self.log_snapshot.len()
                        || q.back().map(|e| e.text.as_str())
                            != self.log_snapshot.last().map(|e| e.text.as_str())
                    {
                        self.log_snapshot = q.iter().cloned().collect();
                    }
                }
                let running = self.runtime.is_running();
                if self.last_traffic_tick.elapsed() >= Duration::from_secs(1) {
                    self.last_traffic_tick = Instant::now();
                    let (d_down, d_up) = self.traffic.sample(
                        running,
                        self.state.settings.system_tun,
                        self.runtime.core_pid(),
                    );
                    if running && (d_down > 0 || d_up > 0) {
                        if let Some(rid) = self.running_profile_id {
                            if let Some(p) = self.state.profiles.iter_mut().find(|x| x.id == rid) {
                                p.rx_bytes = p.rx_bytes.saturating_add(d_down);
                                p.tx_bytes = p.tx_bytes.saturating_add(d_up);
                            }
                        }
                    }
                }
                if !running && self.running_profile_id.is_some() {
                    self.running_profile_id = None;
                    self.status_note = "Not Running".into();
                    if self.state.settings.system_proxy {
                        self.apply_system_proxy(false);
                    }
                }
                Task::none()
            }
            Message::CloseRequested => {
                self.runtime.stop();
                let _ = sysproxy::disable();
                self.save_state();
                iced::exit()
            }
            Message::CursorMoved(p) => {
                self.cursor_pos = p;
                Task::none()
            }
            Message::WindowResized(sz) => {
                self.window_size = sz;
                Task::none()
            }
            Message::ToggleTopMenu(menu) => {
                self.context_menu = None;
                self.open_menu = if self.open_menu == Some(menu) {
                    None
                } else {
                    Some(menu)
                };
                Task::none()
            }
            Message::ClosePopups => {
                self.open_menu = None;
                self.context_menu = None;
                Task::none()
            }
            Message::OpenModal(m) => {
                self.open_menu = None;
                self.context_menu = None;
                self.active_modal = Some(m);
                Task::none()
            }
            Message::CloseModal => {
                if self.active_modal == Some(Modal::FirstRunSetup) {
                    self.state.settings.setup_completed = true;
                    self.save_state();
                }
                self.active_modal = None;
                Task::none()
            }
            Message::SwitchBottomTab(t) => {
                self.bottom_tab = t;
                Task::none()
            }
            Message::SetGraphWindow(w) => {
                self.graph_window = w;
                Task::none()
            }
            Message::SelectGroup(g) => {
                self.open_menu = None;
                self.context_menu = None;
                self.selected_group = g;
                Task::none()
            }
            Message::ToggleSearch => {
                self.show_search = !self.show_search;
                if !self.show_search {
                    self.search_query.clear();
                }
                Task::none()
            }
            Message::SearchChanged(q) => {
                self.search_query = q;
                Task::none()
            }
            Message::RowLeftClick(id) => {
                self.open_menu = None;
                self.context_menu = None;
                self.state.selected_profile_id = Some(id);
                self.save_state();
                Task::none()
            }
            Message::RowDoubleClick(id) => {
                self.open_menu = None;
                self.context_menu = None;
                self.state.selected_profile_id = Some(id);
                self.save_state();
                self.start_selected();
                Task::none()
            }
            Message::RowRightClick(id) | Message::OpenRowMenu(id) => {
                self.open_menu = None;
                self.state.selected_profile_id = Some(id);
                self.context_menu = Some((id, self.cursor_pos));
                Task::none()
            }
            Message::RequestClipboardPaste => {
                self.open_menu = None;
                self.context_menu = None;
                clipboard::read().map(Message::ClipboardRead)
            }
            Message::ClipboardRead(opt) => {
                if let Some(txt) = opt {
                    if !txt.trim().is_empty() {
                        if self.active_modal == Some(Modal::NewProfile) {
                            self.new_profile_input = txt;
                        } else {
                            let grp = self.selected_group.clone();
                            self.import_text_into_group(&txt, &grp);
                        }
                    } else {
                        self.status_note = "Clipboard is empty".into();
                    }
                } else {
                    self.status_note = "Clipboard has no text".into();
                }
                Task::none()
            }
            Message::CopyProfileLink(id) => {
                self.context_menu = None;
                if let Some(p) = self.state.profiles.iter().find(|x| x.id == id) {
                    let raw = p.raw.clone();
                    self.status_note = format!("Copied '{}' to clipboard", p.name);
                    return clipboard::write(raw).discard();
                }
                Task::none()
            }
            Message::NewProfileInputChanged(v) => {
                self.new_profile_input = v;
                Task::none()
            }
            Message::SubmitNewProfile => {
                let raw = self.new_profile_input.trim().to_string();
                if !raw.is_empty() {
                    let grp = self.selected_group.clone();
                    if self.import_text_into_group(&raw, &grp) > 0 {
                        self.new_profile_input.clear();
                        self.active_modal = None;
                    }
                }
                Task::none()
            }
            Message::BrowseImportFile => {
                self.open_menu = None;
                self.context_menu = None;
                Task::perform(
                    async {
                        let handle = rfd::AsyncFileDialog::new()
                            .set_title("Import config (.json) or links (.txt)")
                            .add_filter("Configs & Links", &["json", "txt"])
                            .pick_file()
                            .await?;
                        let path = handle.path().to_path_buf();
                        let name = path
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("file")
                            .to_string();
                        let content = std::fs::read_to_string(&path).ok()?;
                        Some((name, content))
                    },
                    Message::ImportFileLoaded,
                )
            }
            Message::ImportFileLoaded(opt) => {
                if let Some((fname, content)) = opt {
                    let grp = self.selected_group.clone();
                    let n = self.import_text_into_group(&content, &grp);
                    self.runtime.push_log(
                        LogLevelTag::Info,
                        format!("[gui] imported {n} profile(s) from '{fname}'"),
                    );
                    if n > 0 && self.active_modal == Some(Modal::NewProfile) {
                        self.active_modal = None;
                    }
                }
                Task::none()
            }
            Message::SubNameChanged(v) => {
                self.sub_name_input = v;
                Task::none()
            }
            Message::SubUrlChanged(v) => {
                self.sub_url_input = v;
                Task::none()
            }
            Message::SubHeaderChanged(v) => {
                self.sub_header_input = v;
                Task::none()
            }
            Message::AddSubscription => {
                let name = {
                    let n = self.sub_name_input.trim();
                    if n.is_empty() {
                        format!("Group {}", self.groups_list().len() + 1)
                    } else {
                        n.to_string()
                    }
                };
                let url = self.sub_url_input.trim().to_string();
                let header = {
                    let h = self.sub_header_input.trim();
                    if h.is_empty() {
                        "xray".to_string()
                    } else {
                        h.to_string()
                    }
                };
                let idx = self.state.subscriptions.len();
                self.state.subscriptions.push(SubscriptionItem {
                    name: name.clone(),
                    url: url.clone(),
                    header: header.clone(),
                });
                self.selected_group = name;
                self.sub_name_input.clear();
                self.sub_url_input.clear();
                self.save_state();

                if url.starts_with("http://") || url.starts_with("https://") {
                    self.updating_subs.insert(idx);
                    return Task::perform(
                        async move {
                            fetch_subscription_http(url, header)
                                .await
                                .map_err(|e| format!("{e:#}"))
                        },
                        move |res| Message::SubscriptionFetched(idx, res),
                    );
                }
                Task::none()
            }
            Message::UpdateSubscription(idx) => {
                self.open_menu = None;
                let Some(sub) = self.state.subscriptions.get(idx).cloned() else {
                    return Task::none();
                };
                if !sub.url.starts_with("http://") && !sub.url.starts_with("https://") {
                    self.status_note = format!("Group '{}' has no subscription URL", sub.name);
                    return Task::none();
                }
                if self.updating_subs.contains(&idx) {
                    return Task::none();
                }
                self.updating_subs.insert(idx);
                self.status_note = format!("Updating subscription '{}'...", sub.name);
                self.runtime.push_log(
                    LogLevelTag::Info,
                    format!("[sub] updating '{}' ({})...", sub.name, sub.url),
                );
                Task::perform(
                    async move {
                        fetch_subscription_http(sub.url, sub.header)
                            .await
                            .map_err(|e| format!("{e:#}"))
                    },
                    move |res| Message::SubscriptionFetched(idx, res),
                )
            }
            Message::UpdateCurrentGroupSub => {
                self.open_menu = None;
                if let Some(idx) = self
                    .state
                    .subscriptions
                    .iter()
                    .position(|s| s.name == self.selected_group)
                {
                    return self.update(Message::UpdateSubscription(idx));
                }
                self.status_note = format!("Group '{}' has no subscription URL", self.selected_group);
                Task::none()
            }
            Message::UpdateAllSubscriptions => {
                self.open_menu = None;
                let mut tasks = Vec::new();
                for idx in 0..self.state.subscriptions.len() {
                    let sub = self.state.subscriptions[idx].clone();
                    if sub.url.starts_with("http://") || sub.url.starts_with("https://") {
                        self.updating_subs.insert(idx);
                        tasks.push(Task::perform(
                            async move {
                                fetch_subscription_http(sub.url, sub.header)
                                    .await
                                    .map_err(|e| format!("{e:#}"))
                            },
                            move |res| Message::SubscriptionFetched(idx, res),
                        ));
                    }
                }
                Task::batch(tasks)
            }
            Message::SubscriptionFetched(idx, res) => {
                self.updating_subs.remove(&idx);
                let Some(sub) = self.state.subscriptions.get(idx).cloned() else {
                    return Task::none();
                };
                match res {
                    Ok(body) => {
                        let group = sub.name.clone();
                        let mut next_id = self.state.next_id.max(1);
                        let parsed = parse_bulk_profiles(&body, &group, &mut next_id);
                        if parsed.is_empty() {
                            let msg = format!(
                                "Subscription '{}' returned 0 supported nodes (try header 'xray' or 'sing-box')",
                                sub.name
                            );
                            self.status_note = msg.clone();
                            self.runtime.push_log(LogLevelTag::Warn, format!("[sub] {msg}"));
                        } else {
                            self.state.next_id = next_id;
                            self.state.profiles.retain(|p| p.group != group);
                            let count = parsed.len();
                            let first_id = parsed[0].id;
                            self.state.profiles.extend(parsed);
                            if self.state.selected_profile_id.is_none() {
                                self.state.selected_profile_id = Some(first_id);
                            }
                            self.selected_group = group.clone();
                            self.status_note = format!("Updated '{group}': {count} node(s)");
                            self.runtime
                                .push_log(LogLevelTag::Info, format!("[sub] {}", self.status_note));
                            self.save_state();
                        }
                    }
                    Err(e) => {
                        self.status_note = format!("Subscription '{}' failed: {e}", sub.name);
                        self.runtime.push_log(
                            LogLevelTag::Error,
                            format!("[sub] {}", self.status_note),
                        );
                    }
                }
                Task::none()
            }
            Message::DeleteSubscription(idx) => {
                if idx < self.state.subscriptions.len() {
                    let removed = self.state.subscriptions.remove(idx);
                    self.state.profiles.retain(|p| p.group != removed.name);
                    if self.selected_group == removed.name {
                        self.selected_group = "Default".into();
                    }
                    self.save_state();
                }
                Task::none()
            }
            Message::DeleteCurrentGroup => {
                self.open_menu = None;
                let g = self.selected_group.clone();
                if g == "Default" {
                    self.state.profiles.retain(|p| p.group != "Default");
                    self.status_note = "Cleared all profiles in Default group".into();
                } else {
                    self.state.profiles.retain(|p| p.group != g);
                    self.state.subscriptions.retain(|s| s.name != g);
                    self.selected_group = "Default".into();
                    self.status_note = format!("Deleted group '{g}'");
                }
                self.save_state();
                Task::none()
            }
            Message::ConnectProfile(id) => {
                self.open_menu = None;
                self.context_menu = None;
                self.state.selected_profile_id = Some(id);
                self.save_state();
                self.start_selected();
                Task::none()
            }
            Message::StopCore => {
                self.open_menu = None;
                self.context_menu = None;
                self.stop_active();
                Task::none()
            }
            Message::RestartCore => {
                self.open_menu = None;
                self.context_menu = None;
                self.start_selected();
                Task::none()
            }
            Message::ToggleConnect => {
                self.open_menu = None;
                self.context_menu = None;
                if self.runtime.is_running() {
                    self.stop_active();
                } else {
                    self.start_selected();
                }
                Task::none()
            }
            Message::DeleteProfile(id) => {
                self.context_menu = None;
                self.state.profiles.retain(|p| p.id != id);
                if self.state.selected_profile_id == Some(id) {
                    self.state.selected_profile_id = self
                        .visible_profiles()
                        .first()
                        .map(|p| p.id)
                        .or_else(|| self.state.profiles.first().map(|p| p.id));
                }
                self.save_state();
                Task::none()
            }
            Message::DeleteSelectedProfile => {
                if let Some(id) = self.state.selected_profile_id {
                    return self.update(Message::DeleteProfile(id));
                }
                Task::none()
            }
            Message::RunDiagnostic(id, kind) => {
                self.open_menu = None;
                self.context_menu = None;
                let Some(prof) = self.state.profiles.iter().find(|p| p.id == id).cloned() else {
                    return Task::none();
                };
                self.spawn_diagnostic(prof, kind)
            }
            Message::RunDiagnosticCurrent(kind) => {
                self.open_menu = None;
                self.context_menu = None;
                let Some(prof) = self.selected_profile().cloned() else {
                    self.status_note = "Select a server first to run diagnostics".into();
                    return Task::none();
                };
                self.spawn_diagnostic(prof, kind)
            }
            Message::DiagnosticFinished(id, kind, badge, ms, out) => {
                self.testing_ids.remove(&id);
                self.diag_busy = false;
                self.diag_output = out.clone();
                if let Some(p) = self.state.profiles.iter_mut().find(|x| x.id == id) {
                    if let Some(m) = ms {
                        p.latency_ms = Some(m);
                    }
                    if let Some(b) = badge.clone() {
                        p.test_result = Some(b);
                    }
                }
                self.runtime.push_log(
                    if ms.is_some() || kind == DiagnosticKind::Info {
                        LogLevelTag::Info
                    } else {
                        LogLevelTag::Warn
                    },
                    format!(
                        "[diag] {} finished ({})",
                        kind.label(),
                        badge.unwrap_or_else(|| "done".into())
                    ),
                );
                self.status_note = format!("{} complete", kind.label());
                self.save_state();
                Task::none()
            }
            Message::TestGroup(kind) => {
                self.open_menu = None;
                self.context_menu = None;
                let list: Vec<Profile> = self.visible_profiles().into_iter().cloned().collect();
                if list.is_empty() {
                    return Task::none();
                }
                self.status_note = format!("Running {} on {} node(s)...", kind.label(), list.len());
                let rcore_path = self.state.settings.rcore_path.clone();
                let diag_url = self.state.settings.diag_url.clone();
                let ws_url = self.state.settings.ws_url.clone();
                let mut tasks = Vec::with_capacity(list.len());
                for prof in list {
                    self.testing_ids.insert(prof.id);
                    if kind == DiagnosticKind::RealDelay {
                        tasks.push(Task::perform(
                            probe_profile_latency(rcore_path.clone(), prof, diag_url.clone()),
                            |(pid, ms, badge, log)| Message::ProbeFinished(pid, ms, badge, log),
                        ));
                    } else {
                        tasks.push(Task::perform(
                            run_rcore_diagnostic(
                                rcore_path.clone(),
                                prof,
                                kind,
                                diag_url.clone(),
                                ws_url.clone(),
                            ),
                            |(pid, _, badge, ms, log)| Message::ProbeFinished(pid, ms, badge, log),
                        ));
                    }
                }
                Task::batch(tasks)
            }
            Message::ClearGroupTestResults => {
                self.open_menu = None;
                let grp = self.selected_group.clone();
                for p in &mut self.state.profiles {
                    if p.group == grp {
                        p.latency_ms = None;
                        p.test_result = None;
                    }
                }
                self.save_state();
                Task::none()
            }
            Message::ProbeFinished(id, ms, badge, log) => {
                self.testing_ids.remove(&id);
                if let Some(p) = self.state.profiles.iter_mut().find(|p| p.id == id) {
                    p.latency_ms = ms;
                    p.test_result = badge;
                }
                let first_line = log.lines().next().unwrap_or(&log).to_string();
                self.runtime.push_log(
                    if ms.is_some() {
                        LogLevelTag::Info
                    } else {
                        LogLevelTag::Warn
                    },
                    first_line,
                );
                self.save_state();
                Task::none()
            }
            Message::FinishFirstRunSetup => {
                self.state.settings.setup_completed = true;
                self.active_modal = None;
                self.save_state();
                Task::none()
            }
            Message::CoreSelected(engine) => {
                self.state.settings.core = engine;
                self.save_state();
                self.runtime.push_log(
                    LogLevelTag::Info,
                    format!("[core] switched core to {}", engine.short_label()),
                );
                if self.runtime.is_running() {
                    self.start_selected();
                }
                Task::none()
            }
            Message::CorePathChanged(engine, val) => {
                match engine {
                    CoreEngine::Rcore => self.state.settings.rcore_path = val,
                    CoreEngine::SingBox => self.state.settings.singbox_path = val,
                    CoreEngine::Xray => self.state.settings.xray_path = val,
                }
                self.save_state();
                Task::none()
            }
            Message::BrowseCoreBinary(engine) => {
                let title = format!("Select {} executable", engine.binary_name());
                Task::perform(
                    async move {
                        let picked = rfd::AsyncFileDialog::new()
                            .set_title(&title)
                            .pick_file()
                            .await;
                        picked.map(|h| h.path().to_path_buf())
                    },
                    move |path| Message::CoreBinaryPicked(engine, path),
                )
            }
            Message::CoreBinaryPicked(engine, path_opt) => {
                let Some(path) = path_opt else {
                    return Task::none();
                };
                let path_str = path.to_string_lossy().to_string();
                match engine {
                    CoreEngine::Rcore => self.state.settings.rcore_path = path_str.clone(),
                    CoreEngine::SingBox => self.state.settings.singbox_path = path_str.clone(),
                    CoreEngine::Xray => self.state.settings.xray_path = path_str.clone(),
                }
                self.state.settings.core = engine;
                self.save_state();
                Task::perform(check_core_version(engine, path_str), |(e, v)| {
                    Message::CoreVersionResult(e, v)
                })
            }
            Message::DownloadCore(engine) => {
                let k = engine_key(engine);
                if self.downloading_cores.contains(&k) {
                    return Task::none();
                }
                self.downloading_cores.insert(k);
                self.set_core_status(engine, "Downloading from GitHub Releases...".into());
                self.runtime.push_log(
                    LogLevelTag::Info,
                    format!("[core] downloading latest {}...", engine.binary_name()),
                );
                Task::perform(
                    async move {
                        download_core(engine)
                            .await
                            .map(|(_, path, msg)| (path, msg))
                            .map_err(|e| format!("{e:#}"))
                    },
                    move |res| Message::CoreDownloadFinished(engine, res),
                )
            }
            Message::CoreDownloadFinished(engine, res) => {
                self.downloading_cores.remove(&engine_key(engine));
                match res {
                    Ok((path, msg)) => {
                        let path_str = path.to_string_lossy().to_string();
                        match engine {
                            CoreEngine::Rcore => self.state.settings.rcore_path = path_str.clone(),
                            CoreEngine::SingBox => {
                                self.state.settings.singbox_path = path_str.clone()
                            }
                            CoreEngine::Xray => self.state.settings.xray_path = path_str.clone(),
                        }
                        self.state.settings.core = engine;
                        self.save_state();
                        self.status_note = msg.clone();
                        self.runtime.push_log(LogLevelTag::Info, format!("[core] {msg}"));
                        return Task::perform(check_core_version(engine, path_str), |(e, v)| {
                            Message::CoreVersionResult(e, v)
                        });
                    }
                    Err(e) => {
                        let msg = format!("Download failed: {e}");
                        self.set_core_status(engine, msg.clone());
                        self.status_note = msg.clone();
                        self.runtime.push_log(LogLevelTag::Error, format!("[core] {msg}"));
                    }
                }
                Task::none()
            }
            Message::CheckCoreVersion(engine) => {
                let p = self.state.settings.custom_path_for(engine).to_string();
                Task::perform(check_core_version(engine, p), |(e, v)| {
                    Message::CoreVersionResult(e, v)
                })
            }
            Message::CoreVersionResult(engine, ver) => {
                self.set_core_status(engine, ver);
                Task::none()
            }
            Message::RoutingModeSelected(mode) => {
                self.open_menu = None;
                self.state.settings.routing_mode = mode;
                self.save_state();
                if self.runtime.is_running() {
                    self.start_selected();
                }
                Task::none()
            }
            Message::ToggleTun(enabled) => {
                self.state.settings.system_tun = enabled;
                self.save_state();
                if self.runtime.is_running() {
                    self.start_selected();
                }
                Task::none()
            }
            Message::ToggleSystemProxy(enabled) => {
                self.state.settings.system_proxy = enabled;
                self.save_state();
                if self.runtime.is_running() {
                    self.apply_system_proxy(enabled);
                } else if !enabled {
                    self.apply_system_proxy(false);
                }
                Task::none()
            }
            Message::SystemProxyModeSelected(mode) => {
                self.state.settings.system_proxy_mode = mode;
                self.save_state();
                if self.runtime.is_running() && self.state.settings.system_proxy {
                    self.apply_system_proxy(true);
                }
                Task::none()
            }
            Message::SocksPortChanged(v) => {
                self.socks_port_input = v.clone();
                if let Ok(p) = v.trim().parse::<u16>() {
                    if p > 0 {
                        self.state.settings.socks_port = p;
                        self.save_state();
                    }
                }
                Task::none()
            }
            Message::HttpPortChanged(v) => {
                self.http_port_input = v.clone();
                if let Ok(p) = v.trim().parse::<u16>() {
                    if p > 0 {
                        self.state.settings.http_port = p;
                        self.save_state();
                    }
                }
                Task::none()
            }
            Message::ToggleAllowLan(v) => {
                self.open_menu = None;
                self.state.settings.allow_lan = v;
                self.save_state();
                Task::none()
            }
            Message::LogLevelSelected(lvl) => {
                self.state.settings.log_level = lvl;
                self.save_state();
                Task::none()
            }
            Message::DiagUrlChanged(v) => {
                self.state.settings.diag_url = v;
                self.save_state();
                Task::none()
            }
            Message::WsUrlChanged(v) => {
                self.state.settings.ws_url = v;
                self.save_state();
                Task::none()
            }
            Message::CustomDirectChanged(v) => {
                self.state.settings.custom_direct_domains = v;
                self.save_state();
                Task::none()
            }
            Message::CustomProxyChanged(v) => {
                self.state.settings.custom_proxy_domains = v;
                self.save_state();
                Task::none()
            }
            Message::CustomBlockChanged(v) => {
                self.state.settings.custom_block_domains = v;
                self.save_state();
                Task::none()
            }
            Message::ThemeSelected(t) => {
                self.state.settings.theme = t;
                self.save_state();
                Task::none()
            }
            Message::LogFilterChanged(f) => {
                self.log_filter = f;
                Task::none()
            }
            Message::ClearLogs => {
                self.runtime.clear_logs();
                self.log_snapshot.clear();
                Task::none()
            }
            Message::ClearDiag => {
                self.diag_output.clear();
                Task::none()
            }
            Message::GlobalShortcut(act) => match act {
                GlobalKeyAction::Escape => {
                    self.open_menu = None;
                    self.context_menu = None;
                    if self.active_modal.is_some() && self.active_modal != Some(Modal::FirstRunSetup)
                    {
                        self.active_modal = None;
                    }
                    Task::none()
                }
                GlobalKeyAction::Paste => self.update(Message::RequestClipboardPaste),
                GlobalKeyAction::OpenFile => self.update(Message::BrowseImportFile),
                GlobalKeyAction::NewProfile => self.update(Message::OpenModal(Modal::NewProfile)),
                GlobalKeyAction::UpdateSub => self.update(Message::UpdateCurrentGroupSub),
                GlobalKeyAction::TestGroupDelay => {
                    self.update(Message::TestGroup(DiagnosticKind::RealDelay))
                }
                GlobalKeyAction::ClearGroupTests => self.update(Message::ClearGroupTestResults),
                GlobalKeyAction::TestCurrentDelay => {
                    self.update(Message::RunDiagnosticCurrent(DiagnosticKind::RealDelay))
                }
                GlobalKeyAction::TestCurrentWs => {
                    self.update(Message::RunDiagnosticCurrent(DiagnosticKind::Ws))
                }
                GlobalKeyAction::ConnectSelected => {
                    if self.active_modal.is_none() {
                        self.start_selected();
                    }
                    Task::none()
                }
                GlobalKeyAction::DeleteSelected => {
                    if self.active_modal.is_none() {
                        return self.update(Message::DeleteSelectedProfile);
                    }
                    Task::none()
                }
            },
        }
    }

    fn view(&self) -> Element<'_, Message> {
        let base = container(
            column![
                self.view_toolbar(),
                self.view_group_bar(),
                self.view_selected_action_strip(),
                self.view_server_table(),
                self.view_bottom_panel(),
                self.view_status_bar(),
            ]
            .spacing(0),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .style(theme::app_surface);

        let mut layers = stack![base];

        // Top dropdown menu overlay (Program / Settings / Groups / Routing / Tools)
        if let Some(menu) = self.open_menu {
            layers = layers.push(self.view_top_menu_overlay(menu));
        }

        // Row context menu overlay (right-click or Actions ▾)
        if let Some((pid, pos)) = self.context_menu {
            layers = layers.push(self.view_context_menu_overlay(pid, pos));
        }

        // Modal dialog overlay (First-run Core Setup, Core Manager, Settings, Groups, New Profile)
        if let Some(modal) = self.active_modal {
            layers = layers.push(self.view_modal_overlay(modal));
        }

        layers.into()
    }

    /// Exact Throne 1.4.1 top toolbar:
    /// [Program ▾] [Settings ▾] [Groups ▾] [Routing ▾] [Tools ▾]  (▶)  [☐ Tun Mode / ☐ System Proxy [HTTP ▾]]   [Core pill]
    fn view_toolbar(&self) -> Element<'_, Message> {
        let tool_btn = |icon: &'static str, label: &'static str, menu: TopMenu| {
            let is_open = self.open_menu == Some(menu);
            button(
                column![
                    text(icon).size(17),
                    text(format!("{label} ▾")).size(11),
                ]
                .spacing(2)
                .align_x(Alignment::Center),
            )
            .width(Length::Fixed(76.0))
            .height(Length::Fixed(48.0))
            .padding([4, 6])
            .style(move |t, s| theme::toolbar_button(t, s, is_open))
            .on_press(Message::ToggleTopMenu(menu))
        };

        let running = self.runtime.is_running();
        let power_btn = button(
            container(text(if running { "■" } else { "▶" }).size(19))
                .width(Length::Fill)
                .height(Length::Fill)
                .center_x(Length::Fill)
                .center_y(Length::Fill),
        )
        .width(Length::Fixed(44.0))
        .height(Length::Fixed(44.0))
        .padding(0)
        .style(move |t, s| theme::power_button(t, s, running))
        .on_press(Message::ToggleConnect);

        let sys_toggles = column![
            checkbox(self.state.settings.system_tun)
                .label("Tun Mode")
                .on_toggle(Message::ToggleTun)
                .size(15)
                .text_size(12),
            row![
                checkbox(self.state.settings.system_proxy)
                    .label("System Proxy")
                    .on_toggle(Message::ToggleSystemProxy)
                    .size(15)
                    .text_size(12),
                pick_list(
                    &SystemProxyMode::ALL[..],
                    Some(self.state.settings.system_proxy_mode),
                    Message::SystemProxyModeSelected,
                )
                .text_size(11)
                .padding([2, 6]),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        ]
        .spacing(4);

        let core_ready = !self.core_status(self.state.settings.core).starts_with("Not found");
        let core_badge = button(
            row![
                text("●").size(10).color(if core_ready {
                    Color::from_rgb(0.22, 0.78, 0.44)
                } else {
                    Color::from_rgb(0.95, 0.45, 0.45)
                }),
                text(format!("Core: {}", self.state.settings.core.short_label())).size(11),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        )
        .padding([6, 10])
        .style(|t, s| theme::toolbar_button(t, s, false))
        .on_press(Message::OpenModal(Modal::CoreManager));

        container(
            row![
                tool_btn("▤", "Program", TopMenu::Program),
                tool_btn("⚙", "Settings", TopMenu::Settings),
                tool_btn("☰", "Groups", TopMenu::Groups),
                tool_btn("⇄", "Routing", TopMenu::Routing),
                tool_btn("✦", "Tools", TopMenu::Tools),
                space::horizontal().width(Length::Fixed(4.0)),
                power_btn,
                space::horizontal().width(Length::Fixed(6.0)),
                sys_toggles,
                space::horizontal(),
                core_badge,
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        )
        .padding([6, 10])
        .width(Length::Fill)
        .style(theme::toolbar_surface)
        .into()
    }

    /// Throne Group Tabs Strip (`[ Default ] [ Sub1 ] [ + ] ... [ search ] [ ⏷ ]`).
    fn view_group_bar(&self) -> Element<'_, Message> {
        let mut tabs = row![].spacing(2).align_y(Alignment::Center);
        for g in self.groups_list() {
            let active = self.selected_group == g;
            let g_msg = g.clone();
            tabs = tabs.push(
                button(text(g).size(12))
                    .padding([5, 13])
                    .style(move |t, s| theme::tab_button(t, s, active))
                    .on_press(Message::SelectGroup(g_msg)),
            );
        }
        tabs = tabs.push(
            button(text("+").size(12))
                .padding([5, 9])
                .style(|t, s| theme::tab_button(t, s, false))
                .on_press(Message::OpenModal(Modal::GroupsManager)),
        );

        let mut bar = row![tabs, space::horizontal()].spacing(6).align_y(Alignment::Center);
        if self.show_search {
            bar = bar.push(
                text_input("Filter address / name / protocol...", &self.search_query)
                    .on_input(Message::SearchChanged)
                    .width(Length::Fixed(220.0))
                    .size(12)
                    .padding([3, 8]),
            );
        }
        bar = bar.push(
            button(text("Paste (Ctrl+V)").size(11))
                .padding([4, 9])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::RequestClipboardPaste),
        );
        bar = bar.push(
            button(text("⏷").size(12))
                .padding([4, 9])
                .style(move |t, s| theme::range_button(t, s, self.show_search))
                .on_press(Message::ToggleSearch),
        );

        container(bar)
            .padding([5, 10])
            .width(Length::Fill)
            .into()
    }

    /// Compact quick-action strip for the left-clicked/selected profile so all `rcore`
    /// tests (Real-Delay, WS Test, TCPing, ICMP Ping, Loss, All, Info) & Actions menu are 1 left-click away.
    fn view_selected_action_strip(&self) -> Element<'_, Message> {
        let Some(sel) = self.selected_profile() else {
            return container(
                row![
                    text("Tip: Press Ctrl+V anywhere to paste share links or sing-box JSON, or click Program ▾ -> Add profile from File(s).")
                        .size(11)
                        .color(Color::from_rgb(0.60, 0.65, 0.72)),
                ]
                .align_y(Alignment::Center),
            )
            .padding([3, 12])
            .width(Length::Fill)
            .into();
        };

        let pid = sel.id;
        let is_running_this = self.runtime.is_running() && self.running_profile_id == Some(pid);

        let pill = |label: &'static str, msg: Message, accent: bool| {
            button(text(label).size(11))
                .padding([3, 8])
                .style(move |t, s| theme::action_pill(t, s, accent))
                .on_press(msg)
        };

        container(
            row![
                text(format!("Selected: {} [{}]", sel.name, sel.protocol))
                    .size(11)
                    .color(Color::from_rgb(0.75, 0.80, 0.86)),
                space::horizontal(),
                if is_running_this {
                    pill("■ Stop", Message::StopCore, false)
                } else {
                    pill("▶ Start", Message::ConnectProfile(pid), true)
                },
                pill("Real-Delay", Message::RunDiagnostic(pid, DiagnosticKind::RealDelay), false),
                pill("WS Test", Message::RunDiagnostic(pid, DiagnosticKind::Ws), false),
                pill("TCPing", Message::RunDiagnostic(pid, DiagnosticKind::Tcping), false),
                pill("Ping", Message::RunDiagnostic(pid, DiagnosticKind::Ping), false),
                pill("Loss", Message::RunDiagnostic(pid, DiagnosticKind::Loss), false),
                pill("All", Message::RunDiagnostic(pid, DiagnosticKind::All), false),
                pill("Info", Message::RunDiagnostic(pid, DiagnosticKind::Info), false),
                pill("Copy", Message::CopyProfileLink(pid), false),
                pill("Menu ▾", Message::OpenRowMenu(pid), false),
            ]
            .spacing(4)
            .align_y(Alignment::Center),
        )
        .padding([3, 10])
        .width(Length::Fill)
        .into()
    }

    /// Throne 1.4.1 Server Table (`# | Type | Address | Name | Test Result | Traffic`).
    /// Supports left-click select, double left-click connect, and right-click context menu!
    fn view_server_table(&self) -> Element<'_, Message> {
        let header = container(
            row![
                text("#").width(Length::Fixed(34.0)).size(11),
                text("Type").width(Length::Fixed(78.0)).size(11),
                text("Address").width(Length::FillPortion(3)).size(11),
                text("Name").width(Length::FillPortion(4)).size(11),
                text("Test Result").width(Length::Fixed(120.0)).size(11),
                text("Traffic").width(Length::Fixed(158.0)).size(11),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .padding([5, 10])
        .width(Length::Fill)
        .style(theme::table_header);

        let visible = self.visible_profiles();
        let running = self.runtime.is_running();
        let mut rows = column![].spacing(0);

        if visible.is_empty() {
            rows = rows.push(
                container(
                    column![
                        text("No profiles in this group yet.")
                            .size(13)
                            .color(Color::from_rgb(0.65, 0.70, 0.76)),
                        text("Press Ctrl+V to paste vless:// / vmess:// / trojan:// / ss:// / wg:// / hy2:// links or sing-box JSON, or click Program ▾ -> Add profile from File(s).")
                            .size(11)
                            .color(Color::from_rgb(0.52, 0.57, 0.63)),
                    ]
                    .spacing(6),
                )
                .padding(24)
                .width(Length::Fill),
            );
        } else {
            for (idx, p) in visible.iter().enumerate() {
                let selected = self.state.selected_profile_id == Some(p.id);
                let running_this = running && self.running_profile_id == Some(p.id);
                let is_testing = self.testing_ids.contains(&p.id);

                let test_text = if is_testing {
                    "Testing...".to_string()
                } else if let Some(ref res) = p.test_result {
                    res.clone()
                } else if let Some(ms) = p.latency_ms {
                    format!("{ms} ms")
                } else {
                    String::new()
                };
                let test_color = if is_testing {
                    Color::from_rgb(0.45, 0.75, 0.98)
                } else if test_text.contains("Fail") || test_text.contains("Timeout") || test_text.contains("Error") {
                    Color::from_rgb(0.95, 0.44, 0.44)
                } else if let Some(ms) = p.latency_ms {
                    if ms < 250 {
                        Color::from_rgb(0.28, 0.84, 0.52)
                    } else if ms < 600 {
                        Color::from_rgb(0.96, 0.76, 0.25)
                    } else {
                        Color::from_rgb(0.96, 0.45, 0.45)
                    }
                } else {
                    Color::from_rgb(0.68, 0.73, 0.80)
                };

                let traffic_str = if p.tx_bytes > 0 || p.rx_bytes > 0 {
                    format!(
                        "{}↑  {}↓",
                        format_total_bytes(p.tx_bytes),
                        format_total_bytes(p.rx_bytes)
                    )
                } else {
                    String::new()
                };

                let idx_str = if running_this {
                    "▶".to_string()
                } else {
                    format!("{}", idx + 1)
                };

                let row_inner = container(
                    row![
                        text(idx_str)
                            .width(Length::Fixed(34.0))
                            .size(12)
                            .color(if running_this {
                                Color::from_rgb(0.28, 0.86, 0.50)
                            } else {
                                Color::from_rgb(0.68, 0.72, 0.78)
                            }),
                        text(&p.protocol).width(Length::Fixed(78.0)).size(12),
                        text(format!("{}:{}", p.address, p.port))
                            .width(Length::FillPortion(3))
                            .size(12),
                        text(&p.name).width(Length::FillPortion(4)).size(12),
                        text(test_text)
                            .width(Length::Fixed(120.0))
                            .size(12)
                            .color(test_color),
                        text(traffic_str)
                            .width(Length::Fixed(158.0))
                            .size(11)
                            .color(Color::from_rgb(0.75, 0.79, 0.84)),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                )
                .padding([5, 10])
                .width(Length::Fill)
                .style(move |t| theme::table_row(t, idx, selected, running_this));

                let pid = p.id;
                let clickable_row = mouse_area(row_inner)
                    .on_press(Message::RowLeftClick(pid))
                    .on_double_click(Message::RowDoubleClick(pid))
                    .on_right_press(Message::RowRightClick(pid));

                rows = rows.push(clickable_row);
            }
        }

        container(
            container(column![header, scrollable(rows).height(Length::Fill)].spacing(0))
                .width(Length::Fill)
                .height(Length::Fill)
                .style(theme::table_surface),
        )
        .padding([0, 10])
        .width(Length::Fill)
        .height(Length::FillPortion(6))
        .into()
    }

    /// Throne Bottom Tabbed Panel: `[ Logs ] [ Diagnostics ] [ Traffic Graph ]`.
    fn view_bottom_panel(&self) -> Element<'_, Message> {
        let btab = |label: &'static str, tab: BottomTab| {
            let active = self.bottom_tab == tab;
            button(text(label).size(12))
                .padding([5, 12])
                .style(move |t, s| theme::tab_button(t, s, active))
                .on_press(Message::SwitchBottomTab(tab))
        };

        let tab_bar = row![
            btab("Logs", BottomTab::Logs),
            btab("Diagnostics", BottomTab::Diagnostics),
            btab("Traffic Graph", BottomTab::TrafficGraph),
            space::horizontal(),
        ]
        .spacing(2)
        .align_y(Alignment::Center);

        let body: Element<'_, Message> = match self.bottom_tab {
            BottomTab::TrafficGraph => self.view_traffic_graph_tab(),
            BottomTab::Logs => self.view_logs_tab(),
            BottomTab::Diagnostics => self.view_diagnostics_tab(),
        };

        container(
            column![
                tab_bar,
                container(body)
                    .padding(8)
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .style(theme::panel),
            ]
            .spacing(0),
        )
        .padding([8, 10])
        .width(Length::Fill)
        .height(Length::FillPortion(5))
        .into()
    }

    /// Pixel-faithful Throne Traffic Graph tab:
    /// Left 78%: Canvas (Y ticks, X timestamps, hatched `Stopped` overlay, Down/Up lines)
    /// Right 22%: `[ 1m ] [ 2m ] [ 5m ] [ 10m ]`, `— ↓ Down  -- ↑ Up`, `● Proxy`, `● Session`
    fn view_traffic_graph_tab(&self) -> Element<'_, Message> {
        let is_light = self.state.settings.theme == AppTheme::Light;
        let running = self.runtime.is_running();

        let chart = container(
            canvas(SpeedGraph {
                history: &self.traffic.history,
                window: self.graph_window,
                is_light,
            })
            .width(Length::Fill)
            .height(Length::Fill),
        )
        .width(Length::FillPortion(8))
        .height(Length::Fill)
        .style(theme::terminal_box);

        let mut range_row = row![].spacing(4).align_y(Alignment::Center);
        for w in GraphWindow::ALL {
            let active = self.graph_window == w;
            range_row = range_row.push(
                button(text(w.label()).size(11))
                    .padding([4, 8])
                    .style(move |t, s| theme::range_button(t, s, active))
                    .on_press(Message::SetGraphWindow(w)),
            );
        }

        let down_now = if running {
            format_speed(self.traffic.current_down_bps)
        } else {
            "—".into()
        };
        let up_now = if running {
            format_speed(self.traffic.current_up_bps)
        } else {
            "—".into()
        };

        let legend = container(
            column![
                row![space::horizontal(), range_row],
                space::vertical().height(Length::Fixed(8.0)),
                row![
                    space::horizontal(),
                    text("— ↓ Down").size(11).color(Color::from_rgb(0.75, 0.79, 0.85)),
                    space::horizontal().width(Length::Fixed(12.0)),
                    text("-- ↑ Up").size(11).color(Color::from_rgb(0.75, 0.79, 0.85)),
                ],
                row![
                    text("●").size(11).color(Color::from_rgb(0.24, 0.58, 0.94)),
                    text("Proxy").size(12),
                    space::horizontal(),
                    text(down_now).size(11).color(Color::from_rgb(0.72, 0.84, 0.96)),
                    space::horizontal().width(Length::Fixed(10.0)),
                    text(up_now).size(11).color(Color::from_rgb(0.66, 0.76, 0.88)),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
                row![
                    text("●").size(11).color(Color::from_rgb(0.54, 0.58, 0.64)),
                    text("Session").size(12),
                    space::horizontal(),
                    text(format_total_bytes(self.traffic.total_down))
                        .size(11)
                        .color(Color::from_rgb(0.66, 0.71, 0.78)),
                    space::horizontal().width(Length::Fixed(10.0)),
                    text(format_total_bytes(self.traffic.total_up))
                        .size(11)
                        .color(Color::from_rgb(0.66, 0.71, 0.78)),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
                space::vertical(),
            ]
            .spacing(8),
        )
        .padding([4, 10])
        .width(Length::Fixed(245.0))
        .height(Length::Fill);

        row![chart, rule::vertical(1), legend]
            .spacing(8)
            .height(Length::Fill)
            .into()
    }

    fn view_logs_tab(&self) -> Element<'_, Message> {
        let fbtn = |label: &'static str, f: LogFilter| {
            let active = self.log_filter == f;
            button(text(label).size(11))
                .padding([2, 8])
                .style(move |t, s| theme::range_button(t, s, active))
                .on_press(Message::LogFilterChanged(f))
        };

        let toolbar = row![
            fbtn("All", LogFilter::All),
            fbtn("Info", LogFilter::Info),
            fbtn("Warn", LogFilter::Warn),
            fbtn("Error", LogFilter::Error),
            fbtn("Debug", LogFilter::Debug),
            space::horizontal(),
            button(text("Clear").size(11))
                .padding([2, 9])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::ClearLogs),
        ]
        .spacing(4)
        .align_y(Alignment::Center);

        let mut lines = column![].spacing(2);
        for entry in &self.log_snapshot {
            let show = match self.log_filter {
                LogFilter::All => true,
                LogFilter::Info => entry.level == LogLevelTag::Info,
                LogFilter::Warn => entry.level == LogLevelTag::Warn,
                LogFilter::Error => entry.level == LogLevelTag::Error,
                LogFilter::Debug => entry.level == LogLevelTag::Debug,
            };
            if !show {
                continue;
            }
            let color = match entry.level {
                LogLevelTag::Error => Color::from_rgb(0.98, 0.45, 0.45),
                LogLevelTag::Warn => Color::from_rgb(0.96, 0.78, 0.28),
                LogLevelTag::Debug => Color::from_rgb(0.45, 0.76, 0.98),
                LogLevelTag::Info => Color::from_rgb(0.80, 0.85, 0.90),
            };
            lines = lines.push(text(&entry.text).size(11).color(color));
        }

        column![
            toolbar,
            container(scrollable(lines).height(Length::Fill).width(Length::Fill))
                .padding(6)
                .width(Length::Fill)
                .height(Length::Fill)
                .style(theme::terminal_box),
        ]
        .spacing(6)
        .into()
    }

    /// Interactive `rcore` Diagnostics Tab (Real-Delay with custom URL, WebSocket WS Test,
    /// TCPing, ICMP Ping, Packet Loss, Full Diagnostics `all`, and `info`).
    fn view_diagnostics_tab(&self) -> Element<'_, Message> {
        let dbtn = |label: &'static str, kind: DiagnosticKind| {
            button(text(label).size(11))
                .padding([3, 8])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::RunDiagnosticCurrent(kind))
        };

        let controls = row![
            text("HTTP URL:").size(11),
            text_input("https://www.google.com/", &self.state.settings.diag_url)
                .on_input(Message::DiagUrlChanged)
                .width(Length::FillPortion(3))
                .size(11)
                .padding([3, 6]),
            text("WS URL:").size(11),
            text_input("wss://echo.websocket.events", &self.state.settings.ws_url)
                .on_input(Message::WsUrlChanged)
                .width(Length::FillPortion(3))
                .size(11)
                .padding([3, 6]),
            dbtn("Real-Delay", DiagnosticKind::RealDelay),
            dbtn("WS Test", DiagnosticKind::Ws),
            dbtn("TCPing", DiagnosticKind::Tcping),
            dbtn("Ping", DiagnosticKind::Ping),
            dbtn("Loss", DiagnosticKind::Loss),
            dbtn("All", DiagnosticKind::All),
            dbtn("Info", DiagnosticKind::Info),
            button(text("Clear").size(11))
                .padding([3, 7])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::ClearDiag),
        ]
        .spacing(4)
        .align_y(Alignment::Center);

        let output_box = container(
            scrollable(
                text(&self.diag_output)
                    .size(11.5)
                    .color(if self.diag_busy {
                        Color::from_rgb(0.45, 0.78, 0.98)
                    } else {
                        Color::from_rgb(0.84, 0.88, 0.92)
                    }),
            )
            .width(Length::Fill)
            .height(Length::Fill),
        )
        .padding(8)
        .width(Length::Fill)
        .height(Length::Fill)
        .style(theme::terminal_box);

        column![controls, output_box].spacing(6).into()
    }

    /// Exact Throne bottom status strip (`Not Running` | `SOCKS / HTTP` | `Proxy: ...`).
    fn view_status_bar(&self) -> Element<'_, Message> {
        let running = self.runtime.is_running();
        let left_str = if running {
            let s = self.runtime.uptime_secs();
            let name = self
                .selected_profile()
                .map(|p| p.name.as_str())
                .unwrap_or("Active");
            format!("Running: {name}  ({:02}:{:02}:{:02})", s / 3600, (s % 3600) / 60, s % 60)
        } else {
            self.status_note.clone()
        };

        let mid_str = format!(
            "SOCKS: {}:{}  |  HTTP: {}:{}",
            self.state.settings.listen_host(),
            self.state.settings.socks_port,
            self.state.settings.listen_host(),
            self.state.settings.http_port
        );

        let right_str = if running {
            format!(
                "Proxy: ↓ {}  ↑ {}",
                format_speed(self.traffic.current_down_bps),
                format_speed(self.traffic.current_up_bps)
            )
        } else {
            format!("Core: {}", self.state.settings.core.short_label())
        };

        container(
            row![
                text(left_str)
                    .size(11.5)
                    .color(if running {
                        Color::from_rgb(0.28, 0.86, 0.50)
                    } else {
                        Color::from_rgb(0.75, 0.79, 0.84)
                    }),
                space::horizontal(),
                text(mid_str).size(11.5).color(Color::from_rgb(0.78, 0.82, 0.86)),
                space::horizontal(),
                text(right_str).size(11.5).color(Color::from_rgb(0.75, 0.79, 0.84)),
            ]
            .align_y(Alignment::Center),
        )
        .padding([5, 12])
        .width(Length::Fill)
        .style(theme::status_bar)
        .into()
    }

    fn menu_row_btn<'a>(
        label: &'a str,
        shortcut: &'a str,
        msg: Message,
        danger: bool,
    ) -> Element<'a, Message> {
        button(
            row![
                text(label).size(12),
                space::horizontal(),
                text(shortcut)
                    .size(11)
                    .color(Color::from_rgb(0.55, 0.60, 0.67)),
            ]
            .spacing(16)
            .align_y(Alignment::Center),
        )
        .width(Length::Fill)
        .padding([6, 12])
        .style(move |t, s| theme::menu_item(t, s, danger))
        .on_press(msg)
        .into()
    }

    /// Floating Throne dropdown menu directly below `Program`, `Settings`, `Groups`, `Routing`, or `Tools`.
    fn view_top_menu_overlay(&self, menu: TopMenu) -> Element<'_, Message> {
        let left_offset = match menu {
            TopMenu::Program => 10.0,
            TopMenu::Settings => 92.0,
            TopMenu::Groups => 174.0,
            TopMenu::Routing => 256.0,
            TopMenu::Tools => 338.0,
        };

        let items: Element<'_, Message> = match menu {
            TopMenu::Program => column![
                Self::menu_row_btn("New profile", "Ctrl+N", Message::OpenModal(Modal::NewProfile), false),
                Self::menu_row_btn("Add profile from clipboard", "Ctrl+V", Message::RequestClipboardPaste, false),
                Self::menu_row_btn("Add profile from File(s)", "Ctrl+O", Message::BrowseImportFile, false),
                rule::horizontal(1),
                Self::menu_row_btn(
                    if self.state.settings.allow_lan {
                        "☑ Allow other devices to connect"
                    } else {
                        "☐ Allow other devices to connect"
                    },
                    "",
                    Message::ToggleAllowLan(!self.state.settings.allow_lan),
                    false
                ),
                rule::horizontal(1),
                Self::menu_row_btn("Core Manager / Download Core...", "", Message::OpenModal(Modal::CoreManager), false),
                Self::menu_row_btn("Restart Core", "", Message::RestartCore, false),
                Self::menu_row_btn("Exit", "", Message::CloseRequested, true),
            ]
            .spacing(2)
            .into(),

            TopMenu::Settings => column![
                Self::menu_row_btn("Basic Settings", "", Message::OpenModal(Modal::BasicSettings), false),
                Self::menu_row_btn("Core Manager (rcore / sing-box / xray)", "", Message::OpenModal(Modal::CoreManager), false),
                Self::menu_row_btn("Routing Settings", "", Message::OpenModal(Modal::RoutingSettings), false),
                Self::menu_row_btn("TUN & System Proxy Settings", "", Message::OpenModal(Modal::TunSettings), false),
            ]
            .spacing(2)
            .into(),

            TopMenu::Groups => column![
                Self::menu_row_btn("Manage Groups & Subscriptions", "", Message::OpenModal(Modal::GroupsManager), false),
                Self::menu_row_btn("Add new Group / Subscription", "", Message::OpenModal(Modal::GroupsManager), false),
                Self::menu_row_btn("Delete current Group", "", Message::DeleteCurrentGroup, true),
                rule::horizontal(1),
                Self::menu_row_btn("Real-Delay Test Group", "Ctrl+Shift+G", Message::TestGroup(DiagnosticKind::RealDelay), false),
                Self::menu_row_btn("WebSocket (WS) Test Group", "", Message::TestGroup(DiagnosticKind::Ws), false),
                Self::menu_row_btn("TCPing Test Group", "", Message::TestGroup(DiagnosticKind::Tcping), false),
                Self::menu_row_btn("Packet Loss Test Group", "", Message::TestGroup(DiagnosticKind::Loss), false),
                Self::menu_row_btn("Clear Group test results", "Ctrl+Shift+C", Message::ClearGroupTestResults, false),
                rule::horizontal(1),
                Self::menu_row_btn("Update subscription", "Ctrl+U", Message::UpdateCurrentGroupSub, false),
                Self::menu_row_btn("Update all subscriptions", "", Message::UpdateAllSubscriptions, false),
            ]
            .spacing(2)
            .into(),

            TopMenu::Routing => {
                let rmode = self.state.settings.routing_mode;
                column![
                    Self::menu_row_btn("Routing Settings...", "", Message::OpenModal(Modal::RoutingSettings), false),
                    rule::horizontal(1),
                    Self::menu_row_btn(
                        if rmode == RoutingMode::RuleBypassIran { "☑ Rule: Bypass Iran (GeoIP+GeoSite)" } else { "☐ Rule: Bypass Iran (GeoIP+GeoSite)" },
                        "",
                        Message::RoutingModeSelected(RoutingMode::RuleBypassIran),
                        false
                    ),
                    Self::menu_row_btn(
                        if rmode == RoutingMode::RuleBypassLan { "☑ Rule: Bypass LAN only" } else { "☐ Rule: Bypass LAN only" },
                        "",
                        Message::RoutingModeSelected(RoutingMode::RuleBypassLan),
                        false
                    ),
                    Self::menu_row_btn(
                        if rmode == RoutingMode::Global { "☑ Global Proxy" } else { "☐ Global Proxy" },
                        "",
                        Message::RoutingModeSelected(RoutingMode::Global),
                        false
                    ),
                    Self::menu_row_btn(
                        if rmode == RoutingMode::Direct { "☑ Direct (Bypass All)" } else { "☐ Direct (Bypass All)" },
                        "",
                        Message::RoutingModeSelected(RoutingMode::Direct),
                        false
                    ),
                ]
                .spacing(2)
                .into()
            }

            TopMenu::Tools => column![
                Self::menu_row_btn("Real-Delay Test Current", "F5", Message::RunDiagnosticCurrent(DiagnosticKind::RealDelay), false),
                Self::menu_row_btn("WebSocket (WS) Test Current", "F6", Message::RunDiagnosticCurrent(DiagnosticKind::Ws), false),
                Self::menu_row_btn("TCPing Current", "", Message::RunDiagnosticCurrent(DiagnosticKind::Tcping), false),
                Self::menu_row_btn("ICMP Ping Current", "", Message::RunDiagnosticCurrent(DiagnosticKind::Ping), false),
                Self::menu_row_btn("Packet Loss Test Current", "", Message::RunDiagnosticCurrent(DiagnosticKind::Loss), false),
                Self::menu_row_btn("Full Diagnostics (All)", "", Message::RunDiagnosticCurrent(DiagnosticKind::All), false),
                Self::menu_row_btn("Inspect Profile Info", "", Message::RunDiagnosticCurrent(DiagnosticKind::Info), false),
                rule::horizontal(1),
                Self::menu_row_btn("Traffic Graph", "", Message::SwitchBottomTab(BottomTab::TrafficGraph), false),
            ]
            .spacing(2)
            .into(),
        };

        let popup = opaque(
            container(items)
                .padding(5)
                .width(Length::Fixed(275.0))
                .style(theme::popup_menu),
        );

        let positioned = container(popup)
            .padding(Padding {
                top: 58.0,
                left: left_offset,
                right: 0.0,
                bottom: 0.0,
            })
            .width(Length::Fill)
            .height(Length::Fill);

        mouse_area(positioned)
            .on_press(Message::ClosePopups)
            .into()
    }

    /// Floating Throne Row Context Menu positioned at the click cursor (clamped inside window).
    fn view_context_menu_overlay(&self, pid: u64, pos: Point) -> Element<'_, Message> {
        let menu_w = 248.0f32;
        let menu_h = 340.0f32;
        let left = pos.x.clamp(8.0, (self.window_size.width - menu_w - 12.0).max(8.0));
        let top = pos.y.clamp(58.0, (self.window_size.height - menu_h - 12.0).max(58.0));

        let items = column![
            Self::menu_row_btn("▶ Start / Connect", "Enter", Message::ConnectProfile(pid), false),
            Self::menu_row_btn("■ Stop", "", Message::StopCore, false),
            rule::horizontal(1),
            Self::menu_row_btn("Real-Delay Test", "F5", Message::RunDiagnostic(pid, DiagnosticKind::RealDelay), false),
            Self::menu_row_btn("WebSocket (WS) Test", "F6", Message::RunDiagnostic(pid, DiagnosticKind::Ws), false),
            Self::menu_row_btn("TCPing Test", "", Message::RunDiagnostic(pid, DiagnosticKind::Tcping), false),
            Self::menu_row_btn("ICMP Ping Test", "", Message::RunDiagnostic(pid, DiagnosticKind::Ping), false),
            Self::menu_row_btn("Packet Loss Test", "", Message::RunDiagnostic(pid, DiagnosticKind::Loss), false),
            Self::menu_row_btn("Full Diagnostics (All)", "", Message::RunDiagnostic(pid, DiagnosticKind::All), false),
            Self::menu_row_btn("Inspect Info", "", Message::RunDiagnostic(pid, DiagnosticKind::Info), false),
            rule::horizontal(1),
            Self::menu_row_btn("Copy Share Link", "", Message::CopyProfileLink(pid), false),
            Self::menu_row_btn("Paste Profile", "Ctrl+V", Message::RequestClipboardPaste, false),
            Self::menu_row_btn("Delete Profile", "Del", Message::DeleteProfile(pid), true),
        ]
        .spacing(1);

        let popup = opaque(
            container(items)
                .padding(5)
                .width(Length::Fixed(menu_w))
                .style(theme::popup_menu),
        );

        let positioned = container(popup)
            .padding(Padding {
                top,
                left,
                right: 0.0,
                bottom: 0.0,
            })
            .width(Length::Fill)
            .height(Length::Fill);

        mouse_area(positioned)
            .on_press(Message::ClosePopups)
            .into()
    }

    /// Centered modal overlay for First-Run Core Setup, Core Manager, Settings, Groups, and New Profile.
    fn view_modal_overlay(&self, modal: Modal) -> Element<'_, Message> {
        let content: Element<'_, Message> = match modal {
            Modal::FirstRunSetup => self.view_core_modal(true),
            Modal::CoreManager => self.view_core_modal(false),
            Modal::BasicSettings => self.view_basic_settings_modal(),
            Modal::RoutingSettings => self.view_routing_modal(),
            Modal::TunSettings => self.view_tun_modal(),
            Modal::GroupsManager => self.view_groups_modal(),
            Modal::NewProfile => self.view_new_profile_modal(),
        };

        let card = opaque(
            container(content)
                .padding(18)
                .max_width(820.0)
                .width(Length::Fill)
                .style(theme::modal_card),
        );

        let backdrop = container(card)
            .padding(32)
            .width(Length::Fill)
            .height(Length::Fill)
            .center_x(Length::Fill)
            .center_y(Length::Fill)
            .style(theme::modal_backdrop);

        if modal == Modal::FirstRunSetup {
            backdrop.into()
        } else {
            mouse_area(backdrop).on_press(Message::CloseModal).into()
        }
    }

    fn view_core_modal(&self, first_run: bool) -> Element<'_, Message> {
        let choices = [
            (
                CoreEngine::Rcore,
                "★ Recommended — Default",
                "100% pure-Rust core: VLESS+REALITY+Vision, VMess, Trojan, Shadowsocks AEAD/2022, WireGuard, Hysteria2, dual-stack TUN, .srs GeoIP/GeoSite rules, and built-in real-delay/WS/loss/ICMP diagnostics.",
                "Auto-detect rcore in cores/ folder or PATH",
            ),
            (
                CoreEngine::SingBox,
                "Compatible",
                "Upstream sing-box core: shares the exact same sing-box 1.11/1.12+ JSON configs, System TUN, and .srs rule-sets.",
                "Auto-detect sing-box in cores/ folder or PATH",
            ),
            (
                CoreEngine::Xray,
                "Compatible",
                "Xray-core: runs VLESS, VMess, Trojan, and Shadowsocks profiles with GeoIP/GeoSite routing over SOCKS5 & HTTP System Proxy.",
                "Auto-detect xray in cores/ folder or PATH",
            ),
        ];

        let mut cards = column![].spacing(10);
        for (engine, badge, desc, placeholder) in choices {
            let selected = self.state.settings.core == engine;
            let downloading = self.downloading_cores.contains(&engine_key(engine));
            let path_val = self.state.settings.custom_path_for(engine);
            let ver_str = self.core_status(engine);
            let missing = ver_str.starts_with("Not found") || ver_str.starts_with("Download failed");

            let card = container(
                column![
                    row![
                        text(engine.short_label()).size(14),
                        text(format!(" [{badge}]")).size(11).color(if engine == CoreEngine::Rcore {
                            Color::from_rgb(0.28, 0.84, 0.52)
                        } else {
                            Color::from_rgb(0.62, 0.68, 0.76)
                        }),
                        space::horizontal(),
                        text(ver_str).size(11).color(if downloading {
                            Color::from_rgb(0.42, 0.74, 0.98)
                        } else if missing {
                            Color::from_rgb(0.95, 0.46, 0.46)
                        } else {
                            Color::from_rgb(0.28, 0.84, 0.52)
                        }),
                        button(text(if downloading { "Downloading..." } else { "⬇ Download" }).size(11))
                            .padding([4, 10])
                            .style(|t, s| theme::range_button(t, s, true))
                            .on_press(Message::DownloadCore(engine)),
                        button(text(if selected { "Selected ✓" } else { "Use Core" }).size(11))
                            .padding([4, 10])
                            .style(move |t, s| theme::action_pill(t, s, selected))
                            .on_press(Message::CoreSelected(engine)),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                    text(desc).size(11.5).color(Color::from_rgb(0.70, 0.75, 0.82)),
                    row![
                        text("Binary path:").size(11.5),
                        text_input(placeholder, path_val)
                            .on_input(move |v| Message::CorePathChanged(engine, v))
                            .size(11.5)
                            .padding([4, 8]),
                        button(text("Browse...").size(11.5))
                            .padding([4, 10])
                            .style(|t, s| theme::action_pill(t, s, false))
                            .on_press(Message::BrowseCoreBinary(engine)),
                        button(text("Check").size(11.5))
                            .padding([4, 10])
                            .style(|t, s| theme::action_pill(t, s, false))
                            .on_press(Message::CheckCoreVersion(engine)),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                ]
                .spacing(6),
            )
            .padding(12)
            .width(Length::Fill)
            .style(if selected {
                theme::selected_card
            } else {
                theme::panel
            });
            cards = cards.push(card);
        }

        let title = if first_run {
            "Welcome to rcore-gui — Select Your Proxy Core"
        } else {
            "Core Manager"
        };
        let subtitle = "Download the latest binary directly from GitHub Releases, or click Browse... to select a local executable. We recommend rcore.";

        let footer_btn = if first_run {
            button(
                text(format!(
                    "Continue with {} →",
                    self.state.settings.core.short_label()
                ))
                .size(13),
            )
            .padding([8, 18])
            .style(|t, s| theme::action_pill(t, s, true))
            .on_press(Message::FinishFirstRunSetup)
        } else {
            button(text("Close").size(12))
                .padding([6, 16])
                .style(|t, s| theme::action_pill(t, s, false))
                .on_press(Message::CloseModal)
        };

        column![
            row![
                text(title).size(17),
                space::horizontal(),
                if !first_run {
                    Element::from(
                        button(text("×").size(14))
                            .padding([2, 8])
                            .style(|t, s| theme::action_pill(t, s, false))
                            .on_press(Message::CloseModal),
                    )
                } else {
                    Element::from(space::horizontal().width(Length::Fixed(1.0)))
                },
            ]
            .align_y(Alignment::Center),
            text(subtitle).size(12).color(Color::from_rgb(0.68, 0.73, 0.80)),
            rule::horizontal(1),
            scrollable(cards).height(Length::Fixed(370.0)),
            row![space::horizontal(), footer_btn].align_y(Alignment::Center),
        ]
        .spacing(10)
        .into()
    }

    fn view_basic_settings_modal(&self) -> Element<'_, Message> {
        column![
            row![
                text("Basic Settings").size(16),
                space::horizontal(),
                button(text("×").size(14))
                    .padding([2, 8])
                    .style(|t, s| theme::action_pill(t, s, false))
                    .on_press(Message::CloseModal),
            ],
            rule::horizontal(1),
            row![
                text("SOCKS5 Port:").width(Length::Fixed(120.0)).size(12),
                text_input("1080", &self.socks_port_input)
                    .on_input(Message::SocksPortChanged)
                    .width(Length::Fixed(100.0))
                    .size(12),
                text("HTTP Port:").width(Length::Fixed(90.0)).size(12),
                text_input("8080", &self.http_port_input)
                    .on_input(Message::HttpPortChanged)
                    .width(Length::Fixed(100.0))
                    .size(12),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            checkbox(self.state.settings.allow_lan)
                .label("Allow other devices on LAN to connect (listen 0.0.0.0)")
                .on_toggle(Message::ToggleAllowLan)
                .text_size(12),
            row![
                text("Log Level:").width(Length::Fixed(120.0)).size(12),
                pick_list(
                    &LOG_LEVELS[..],
                    LOG_LEVELS
                        .iter()
                        .copied()
                        .find(|l| *l == self.state.settings.log_level),
                    |s: &str| Message::LogLevelSelected(s.to_string()),
                )
                .text_size(12),
                text("Theme:").width(Length::Fixed(70.0)).size(12),
                pick_list(
                    &AppTheme::ALL[..],
                    Some(self.state.settings.theme),
                    Message::ThemeSelected,
                )
                .text_size(12),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            row![
                text("Real-Delay URL:").width(Length::Fixed(120.0)).size(12),
                text_input("https://www.gstatic.com/generate_204", &self.state.settings.diag_url)
                    .on_input(Message::DiagUrlChanged)
                    .size(12),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            row![
                text("WS Echo URL:").width(Length::Fixed(120.0)).size(12),
                text_input("wss://echo.websocket.events", &self.state.settings.ws_url)
                    .on_input(Message::WsUrlChanged)
                    .size(12),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            row![
                space::horizontal(),
                button(text("Done").size(12))
                    .padding([6, 16])
                    .style(|t, s| theme::action_pill(t, s, true))
                    .on_press(Message::CloseModal),
            ],
        ]
        .spacing(12)
        .into()
    }

    fn view_routing_modal(&self) -> Element<'_, Message> {
        column![
            row![
                text("Routing Settings").size(16),
                space::horizontal(),
                button(text("×").size(14))
                    .padding([2, 8])
                    .style(|t, s| theme::action_pill(t, s, false))
                    .on_press(Message::CloseModal),
            ],
            rule::horizontal(1),
            row![
                text("Routing Mode:").width(Length::Fixed(125.0)).size(12),
                pick_list(
                    &RoutingMode::ALL[..],
                    Some(self.state.settings.routing_mode),
                    Message::RoutingModeSelected,
                )
                .text_size(12),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            row![
                text("Direct Domains:").width(Length::Fixed(125.0)).size(12),
                text_input(
                    "e.g. .ir, local.lan (comma-separated)",
                    &self.state.settings.custom_direct_domains
                )
                .on_input(Message::CustomDirectChanged)
                .size(12),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            row![
                text("Proxy Domains:").width(Length::Fixed(125.0)).size(12),
                text_input(
                    "e.g. github.com, openai.com",
                    &self.state.settings.custom_proxy_domains
                )
                .on_input(Message::CustomProxyChanged)
                .size(12),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            row![
                text("Block Domains:").width(Length::Fixed(125.0)).size(12),
                text_input(
                    "e.g. ads.example.com",
                    &self.state.settings.custom_block_domains
                )
                .on_input(Message::CustomBlockChanged)
                .size(12),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            row![
                space::horizontal(),
                button(text("Done").size(12))
                    .padding([6, 16])
                    .style(|t, s| theme::action_pill(t, s, true))
                    .on_press(Message::CloseModal),
            ],
        ]
        .spacing(12)
        .into()
    }

    fn view_tun_modal(&self) -> Element<'_, Message> {
        column![
            row![
                text("TUN & System Proxy Settings").size(16),
                space::horizontal(),
                button(text("×").size(14))
                    .padding([2, 8])
                    .style(|t, s| theme::action_pill(t, s, false))
                    .on_press(Message::CloseModal),
            ],
            rule::horizontal(1),
            checkbox(self.state.settings.system_tun)
                .label("Enable System TUN (full OS tunnel — Linux Polkit pkexec / Windows UAC + Wintun)")
                .on_toggle(Message::ToggleTun)
                .text_size(12),
            checkbox(self.state.settings.system_proxy)
                .label("Enable OS System Proxy while connected")
                .on_toggle(Message::ToggleSystemProxy)
                .text_size(12),
            row![
                text("System Proxy Side:").width(Length::Fixed(135.0)).size(12),
                pick_list(
                    &SystemProxyMode::ALL[..],
                    Some(self.state.settings.system_proxy_mode),
                    Message::SystemProxyModeSelected,
                )
                .text_size(12),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            text("Choose HTTP Proxy only, SOCKS5 Proxy only, or HTTP + SOCKS5 simultaneously.")
                .size(11.5)
                .color(Color::from_rgb(0.65, 0.70, 0.77)),
            row![
                space::horizontal(),
                button(text("Done").size(12))
                    .padding([6, 16])
                    .style(|t, s| theme::action_pill(t, s, true))
                    .on_press(Message::CloseModal),
            ],
        ]
        .spacing(12)
        .into()
    }

    fn view_groups_modal(&self) -> Element<'_, Message> {
        let mut list = column![].spacing(6);
        for (idx, sub) in self.state.subscriptions.iter().enumerate() {
            let updating = self.updating_subs.contains(&idx);
            let node_count = self
                .state
                .profiles
                .iter()
                .filter(|p| p.group == sub.name)
                .count();
            list = list.push(
                container(
                    row![
                        column![
                            text(format!("{}  ({node_count} nodes)", sub.name)).size(13),
                            text(if sub.url.is_empty() {
                                "Local group (no subscription URL)".into()
                            } else {
                                format!("{}  [Header: {}]", sub.url, sub.header)
                            })
                            .size(11)
                            .color(Color::from_rgb(0.64, 0.70, 0.77)),
                        ]
                        .spacing(2),
                        space::horizontal(),
                        button(text(if updating { "Updating..." } else { "↻ Update" }).size(11))
                            .padding([4, 10])
                            .style(|t, s| theme::range_button(t, s, true))
                            .on_press(Message::UpdateSubscription(idx)),
                        button(text("Delete").size(11))
                            .padding([4, 10])
                            .style(|t, s| theme::menu_item(t, s, true))
                            .on_press(Message::DeleteSubscription(idx)),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                )
                .padding(8)
                .width(Length::Fill)
                .style(theme::panel),
            );
        }

        column![
            row![
                text("Manage Groups & Subscriptions").size(16),
                space::horizontal(),
                button(text("×").size(14))
                    .padding([2, 8])
                    .style(|t, s| theme::action_pill(t, s, false))
                    .on_press(Message::CloseModal),
            ],
            rule::horizontal(1),
            row![
                text_input("Group name", &self.sub_name_input)
                    .on_input(Message::SubNameChanged)
                    .width(Length::Fixed(140.0))
                    .size(12),
                text_input("Optional subscription URL (https://...)", &self.sub_url_input)
                    .on_input(Message::SubUrlChanged)
                    .on_submit(Message::AddSubscription)
                    .size(12),
                text_input("xray / sing-box", &self.sub_header_input)
                    .on_input(Message::SubHeaderChanged)
                    .width(Length::Fixed(120.0))
                    .size(12),
                button(text("+ Add").size(12))
                    .padding([5, 12])
                    .style(|t, s| theme::action_pill(t, s, true))
                    .on_press(Message::AddSubscription),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
            scrollable(list).height(Length::Fixed(240.0)),
            row![
                button(text("Update All Subscriptions").size(11.5))
                    .padding([5, 12])
                    .style(|t, s| theme::action_pill(t, s, false))
                    .on_press(Message::UpdateAllSubscriptions),
                space::horizontal(),
                button(text("Close").size(12))
                    .padding([5, 16])
                    .style(|t, s| theme::action_pill(t, s, false))
                    .on_press(Message::CloseModal),
            ],
        ]
        .spacing(10)
        .into()
    }

    fn view_new_profile_modal(&self) -> Element<'_, Message> {
        column![
            row![
                text("New Profile").size(16),
                space::horizontal(),
                button(text("×").size(14))
                    .padding([2, 8])
                    .style(|t, s| theme::action_pill(t, s, false))
                    .on_press(Message::CloseModal),
            ],
            rule::horizontal(1),
            text(format!(
                "Adding into group '{}'. Supports vless://, vmess://, trojan://, ss://, wg://, hy2://, Base64 link lists, and sing-box JSON.",
                self.selected_group
            ))
            .size(11.5)
            .color(Color::from_rgb(0.66, 0.72, 0.79)),
            text_input("Paste share link(s) or sing-box JSON here...", &self.new_profile_input)
                .on_input(Message::NewProfileInputChanged)
                .on_submit(Message::SubmitNewProfile)
                .size(12)
                .padding([8, 10]),
            row![
                button(text("Paste from Clipboard (Ctrl+V)").size(12))
                    .padding([6, 12])
                    .style(|t, s| theme::action_pill(t, s, false))
                    .on_press(Message::RequestClipboardPaste),
                button(text("Import from File... (Ctrl+O)").size(12))
                    .padding([6, 12])
                    .style(|t, s| theme::action_pill(t, s, false))
                    .on_press(Message::BrowseImportFile),
                space::horizontal(),
                button(text("Cancel").size(12))
                    .padding([6, 12])
                    .style(|t, s| theme::action_pill(t, s, false))
                    .on_press(Message::CloseModal),
                button(text("Add Profile").size(12))
                    .padding([6, 16])
                    .style(|t, s| theme::action_pill(t, s, true))
                    .on_press(Message::SubmitNewProfile),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        ]
        .spacing(12)
        .into()
    }
}

fn detect_initial_status(engine: CoreEngine, custom: &str) -> String {
    match resolve_core_binary(engine, custom) {
        Some(p) => format!("Ready ({})", p.display()),
        None => "Not found — click ⬇ Download or Browse...".into(),
    }
}
